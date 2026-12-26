//! Named substitution of secret values out of a **text sink** — a task's stdout/stderr, an error
//! message sbx composes, a log line.
//!
//! This is the second of two renderings over one needle set. The proxy substitutes **in place and
//! length-preserving** (it fills with `*`) because a changed byte count would break
//! `Content-Length`, HTTP/2 frames, and mid-stream relaying. A text sink has no such constraint —
//! the output is buffered whole before it is returned — so here a value is replaced by its
//! **name**: `${gh_token}`. That reads as what it is, tells the reader what was withheld, and
//! doubles as a placeholder a later call can reuse.
//!
//! What it is not: a boundary. Any transformation the producing command applies (hash, encrypt,
//! truncate) passes through untouched. Its real value is the dominant accident — a credential
//! echoed into an error message. The count it returns is the trustworthy signal: `${name}` in the
//! text proves nothing (the producer can print that literal itself), while the count is computed
//! host-side by the substituter.

use crate::sandbox::proxy::SecretNeedle;
use std::borrow::Borrow;

/// The floor a launch that configures none runs under: a value shorter than this many bytes is
/// never scanned for. Two independent reasons, both pointing the same way: on the wire such a
/// needle matches benign traffic and would refuse legitimate egress (a self-inflicted denial), and
/// on a text sink it would pepper the output with placeholders and *leak the value* through their
/// positions and frequency. Below the floor the credential is still used — only the scanning is
/// skipped, and loudly. `[redact] min_len` moves it.
///
/// The floor is enforced where a needle is **built** — the three places a credential becomes one —
/// rather than where it is applied. So a needle that exists is one *both* renderings scan for:
/// there is no second threshold here for a caller to pass a different value to, and none for the
/// wire and a text sink to disagree over.
///
/// What the two do decide separately is *granularity*, and the floor value does not change it: a
/// wire injection admits or declines a credential as a whole (on its plaintext length), while a
/// task credential is judged per spelling, so an encoding longer than what it encodes can be
/// admitted where the plaintext was not.
pub(crate) const MIN_LEN_DEFAULT: usize = 8;

/// How a substituted value is named in the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placeholder {
    /// `${name}` — readable, and what a reader expects. The default.
    Plain,
    /// `${name@<nonce>}` — the nonce is drawn fresh per invocation and reported out-of-band, so a
    /// placeholder in *this* output cannot have been forged by the producer (it could not predict
    /// the nonce) and one copied from an earlier result is detectably stale.
    ///
    /// Escaping the producer's own `${…}` was considered and rejected: it is imitable (the producer
    /// can print the escaped form too, and a reader that de-escapes restores the ambiguity) and it
    /// corrupts legitimate payloads, which are full of `${…}` (shell, CI YAML, templates).
    Nonced(String),
}

impl Placeholder {
    /// The text that replaces one occurrence of a needle named `name`.
    fn render(&self, name: &str) -> String {
        match self {
            Placeholder::Plain => format!("${{{name}}}"),
            Placeholder::Nonced(nonce) => format!("${{{name}@{nonce}}}"),
        }
    }
}

/// Replace every occurrence of every needle in `buf` with its name, returning the new bytes and how
/// many substitutions were made.
///
/// Operates on **bytes**, never on a lossily-decoded string: a command's output is arbitrary bytes,
/// and decoding first could split a value across a replacement character and hide it from the scan.
///
/// One walk, left to right: from where it stands it takes the occurrence that starts first, and of
/// those that start on the same byte the longest. So a value that contains another (a plaintext and
/// an encoding of it that share a prefix, two credentials where one is a substring of the other) is
/// named after the whole of it rather than being broken up by the shorter one.
///
/// Every occurrence is searched for in the **input**, and the output is written as the walk goes:
/// nothing it wrote is scanned again, neither a placeholder nor the bytes on either side of one, and
/// the count is of occurrences the producer really printed. A value may spell part of a
/// placeholder, a name and a `}` say, and scanning the rewritten text would break that placeholder
/// and count a match nobody printed.
///
/// Every needle handed in is substituted: the length floor is applied where a needle is built (see
/// [`MIN_LEN_DEFAULT`]), so a set that reached here is one this sink and the wire agree on.
///
/// The search is the needle's own [`SecretNeedle::find_in`], whose answer is the one the wire path
/// masks by — so both renderings find an occurrence by the identical rule, and an empty needle
/// (which would otherwise match at every offset while consuming nothing, and so never terminate) is
/// declined there rather than by a condition each caller could forget.
pub(crate) fn redact_named<N: Borrow<SecretNeedle>>(
    buf: &[u8],
    needles: &[N],
    placeholder: &Placeholder,
) -> (Vec<u8>, usize) {
    substitute(buf, needles, placeholder, &[])
}

/// The fewest bytes of a value left before a cut that are named as it. Fewer say next to nothing of
/// the value, and naming them would name the end of many a text that was cut on something else.
const CUT_PREFIX_MIN: usize = 4;

/// What the walk of [`substitute`] takes next: where it starts, how many bytes it covers, and which
/// needle names it.
#[derive(Clone, Copy)]
struct Found {
    at: usize,
    len: usize,
    needle: usize,
}

impl Found {
    /// Whether the walk takes this one rather than `other`: it starts first, or on the same byte
    /// and is the longer.
    fn before(self, other: Option<Found>) -> bool {
        other.is_none_or(|o| self.at < o.at || (self.at == o.at && self.len > o.len))
    }
}

/// The longest beginning of a needle that ends `buf[from..cut]`, from [`CUT_PREFIX_MIN`] bytes.
fn begun_before(needles: &[&SecretNeedle], buf: &[u8], from: usize, cut: usize) -> Option<Found> {
    let mut best: Option<Found> = None;
    for (needle, n) in needles.iter().enumerate() {
        let len = n.prefix_suffix_len(&buf[from..cut]);
        let found = Found {
            at: cut - len,
            len,
            needle,
        };
        if len >= CUT_PREFIX_MIN && found.before(best) {
            best = Some(found);
        }
    }
    best
}

/// The walk behind [`redact_named`], which documents it. `cuts` holds, in order, where `buf` may
/// have been cut short: what stands just before one is also matched against the beginning of each
/// needle, and competes with the whole occurrences under the same rule.
fn substitute<N: Borrow<SecretNeedle>>(
    buf: &[u8],
    needles: &[N],
    placeholder: &Placeholder,
    cuts: &[usize],
) -> (Vec<u8>, usize) {
    let needles: Vec<&SecretNeedle> = needles.iter().map(Borrow::borrow).collect();
    let rendered: Vec<Vec<u8>> = needles
        .iter()
        .map(|n| placeholder.render(n.name()).into_bytes())
        .collect();
    // Each needle's next occurrence at or after the walk, searched for again only once the walk has
    // gone past it. An empty needle has none: `find_in` declines it, so the walk cannot stall on it.
    let mut ahead: Vec<Option<usize>> = needles.iter().map(|n| n.find_in(buf, 0)).collect();
    // The value the next cut left the beginning of. A cut that has none is not asked about again:
    // the walk only shortens what stands before it.
    let mut cuts = cuts.iter().copied().peekable();
    let mut begun: Option<Found> = None;
    let mut out = Vec::with_capacity(buf.len());
    let mut count = 0;
    let mut i = 0;
    loop {
        if begun.is_none_or(|b| b.at < i) {
            begun = None;
            while let Some(&cut) = cuts.peek() {
                if cut >= i {
                    begun = begun_before(&needles, buf, i, cut);
                }
                if begun.is_some() {
                    break;
                }
                cuts.next();
            }
        }
        let mut best: Option<Found> = None;
        for (k, needle) in needles.iter().enumerate() {
            if ahead[k].is_some_and(|at| at < i) {
                ahead[k] = needle.find_in(buf, i);
            }
            let Some(at) = ahead[k] else { continue };
            let found = Found {
                at,
                len: needle.as_bytes().len(),
                needle: k,
            };
            if found.before(best) {
                best = Some(found);
            }
        }
        // Last, so that of two that cover the same bytes the value printed whole is the one named.
        if let Some(begun) = begun.filter(|b| b.before(best)) {
            best = Some(begun);
        }
        let Some(found) = best else { break };
        out.extend_from_slice(&buf[i..found.at]);
        out.extend_from_slice(&rendered[found.needle]);
        i = found.at + found.len;
        count += 1;
    }
    out.extend_from_slice(&buf[i..]);
    (out, count)
}

/// Substitute over a `String`, for the sinks that are already text (a log line, an error message
/// sbx composes). The result is lossy-decoded, which is safe *after* the byte-level scan.
pub(crate) fn redact_string<N: Borrow<SecretNeedle>>(
    text: &str,
    needles: &[N],
    placeholder: &Placeholder,
) -> (String, usize) {
    let (bytes, count) = redact_named(text.as_bytes(), needles, placeholder);
    (String::from_utf8_lossy(&bytes).into_owned(), count)
}

/// [`redact_string`] over a text a feed may already have cut to its length
/// ([`crate::sandbox::sanitize`], [`crate::sandbox::lens::cut`]). A value the cut fell inside has
/// left its beginning there and matches no needle, so the beginning of one, from
/// [`CUT_PREFIX_MIN`] bytes and standing right before a cut's mark, is named as the whole would be.
///
/// Every mark in the text counts as a cut. A cut value may stand anywhere in a line that is made of
/// several, and a mark that was in the text to begin with costs at most a few of its bytes shown
/// as a name. That is no price for a line somebody reads, and it is one for a command's output, which
/// nothing cut and whose bytes a caller goes on to use: a task's goes through [`redact_named`].
///
/// For a text only the host reads. Where the cage reads it back and can shape it, a name in place
/// of a beginning would tell it that a guessed one is right, a byte at a time.
pub(crate) fn redact_cut_string<N: Borrow<SecretNeedle>>(
    text: &str,
    needles: &[N],
    placeholder: &Placeholder,
) -> (String, usize) {
    let cuts: Vec<usize> = text
        .match_indices(crate::sandbox::lens::CUT)
        .map(|(at, _)| at)
        .collect();
    let (bytes, count) = substitute(text.as_bytes(), needles, placeholder, &cuts);
    (String::from_utf8_lossy(&bytes).into_owned(), count)
}

/// `needles`, each followed by the other spellings a line of a feed shows it under: with the
/// characters [`crate::sandbox::sanitize`] blanks made spaces, and as each of the two kinds of head
/// token keeps it ([`crate::sandbox::lens::head_field`], [`crate::sandbox::lens::trailing_field`]).
/// Under any of them the value is still legible and the needle no longer matches it. A value made of
/// plain characters has no other: every line shows it as it is.
pub(crate) fn as_lines_spell(needles: &[SecretNeedle]) -> Vec<SecretNeedle> {
    use crate::sandbox::{lens, observe_feed};
    let mut all: Vec<SecretNeedle> = Vec::with_capacity(needles.len());
    for needle in needles {
        let blank = observe_feed::blank(&String::from_utf8_lossy(needle.as_bytes()));
        let (head, trailing) = (lens::head_field(&blank), lens::trailing_field(&blank));
        let own = all.len();
        all.push(needle.clone());
        for spelled in [blank, head, trailing] {
            if all[own..]
                .iter()
                .all(|n| n.as_bytes() != spelled.as_bytes())
            {
                all.push(SecretNeedle::named(needle.name(), spelled.into_bytes()));
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needle(name: &str, value: &str) -> SecretNeedle {
        SecretNeedle::named(name, value.as_bytes().to_vec())
    }

    // The headline behaviour: a value becomes its own name, every occurrence, and the count is what
    // the host-side log reports.
    #[test]
    fn every_occurrence_becomes_the_name_and_is_counted() {
        let needles = vec![needle("gh_token", "ghp-abcdefgh")];
        let (out, count) = redact_named(
            b"first ghp-abcdefgh then ghp-abcdefgh done",
            &needles,
            &Placeholder::Plain,
        );
        assert_eq!(out, b"first ${gh_token} then ${gh_token} done");
        assert_eq!(count, 2);
    }

    // A registered encoding variant of the same secret carries the same name, so the reader sees one
    // credential regardless of the spelling that reached the sink.
    #[test]
    fn an_encoding_variant_renders_under_the_same_name() {
        let needles = vec![
            needle("api_key", "plaintext-value"),
            needle("api_key", "cGxhaW50ZXh0LXZhbHVl"), // its base64 form
        ];
        let (out, count) = redact_named(
            b"raw=plaintext-value b64=cGxhaW50ZXh0LXZhbHVl",
            &needles,
            &Placeholder::Plain,
        );
        assert_eq!(out, b"raw=${api_key} b64=${api_key}");
        assert_eq!(count, 2);
    }

    // The longest match wins where two start together: when one needle contains another, the
    // containing value must be named as a whole instead of being cut apart by the shorter one.
    #[test]
    fn a_longer_needle_wins_over_a_contained_shorter_one() {
        let needles = vec![
            needle("short", "abcdefgh"),
            needle("long", "abcdefgh-with-more"),
        ];
        let (out, _) = redact_named(b"v=abcdefgh-with-more", &needles, &Placeholder::Plain);
        assert_eq!(
            out, b"v=${long}",
            "the longest match names the value; the shorter needle must not fragment it"
        );
    }

    // A placeholder already written is not text a later needle may match in. A value that spells
    // part of another credential's placeholder (here its name and the closing brace) is substituted
    // where it occurs in the output, and never inside a placeholder the walk wrote, which would
    // break that placeholder and count an occurrence the output never held.
    #[test]
    fn a_placeholder_already_written_is_not_scanned_again() {
        let needles = vec![
            needle("gh_token", "ghp-abcdefgh"),
            needle("odd", "gh_token}"),
        ];
        let (out, count) = redact_named(
            b"tok=ghp-abcdefgh and gh_token}",
            &needles,
            &Placeholder::Plain,
        );
        assert_eq!(out, b"tok=${gh_token} and ${odd}");
        assert_eq!(count, 2);
    }

    // Where two values overlap without one containing the other, the walk names the one that starts
    // first and moves on past it; what it did not cover of the other stays as it was printed.
    #[test]
    fn of_two_overlapping_values_the_one_that_starts_first_is_named() {
        let needles = vec![needle("long", "ABCDEFGHIJ"), needle("early", "xxABCDEF")];
        let (out, count) = redact_named(b"v=xxABCDEFGHIJ", &needles, &Placeholder::Plain);
        assert_eq!(out, b"v=${early}GHIJ");
        assert_eq!(count, 1);
    }

    // The length floor belongs to the builders, not here: a short needle that was admitted (a
    // launch that lowered `[redact] min_len`) is substituted like any other, rather than being
    // silently declined by a second threshold this sink would apply on its own.
    #[test]
    fn a_short_needle_that_was_admitted_is_substituted() {
        let needles = vec![needle("tiny", "abcd")];
        let (out, count) = redact_named(b"v=abcd", &needles, &Placeholder::Plain);
        assert_eq!(out, b"v=${tiny}");
        assert_eq!(count, 1);
    }

    // An empty needle matches at every offset while consuming nothing. It cannot arise from a
    // resolved credential (an empty source never yields one), so this pins the termination
    // property rather than a policy: the walk declines it and returns.
    #[test]
    fn an_empty_needle_is_declined_rather_than_matching_everywhere() {
        let needles = vec![needle("empty", ""), needle("gh_token", "ghp-abcdefgh")];
        let (out, count) = redact_named(b"tok=ghp-abcdefgh", &needles, &Placeholder::Plain);
        assert_eq!(
            out, b"tok=${gh_token}",
            "only the real needle is substituted"
        );
        assert_eq!(count, 1);
    }

    // The nonce form is what makes a placeholder unforgeable for *this* output: the producer cannot
    // predict the nonce, so a `${name@nonce}` it printed itself would carry the wrong one.
    #[test]
    fn the_nonced_placeholder_carries_the_invocation_nonce() {
        let needles = vec![needle("gh_token", "ghp-abcdefgh")];
        let (out, count) = redact_named(
            b"tok=ghp-abcdefgh",
            &needles,
            &Placeholder::Nonced("a91f3c".to_string()),
        );
        assert_eq!(out, b"tok=${gh_token@a91f3c}");
        assert_eq!(count, 1);
    }

    // Arbitrary command output is not necessarily UTF-8. The scan is byte-level, so a value sitting
    // next to invalid bytes is still found — decoding first could have hidden it.
    #[test]
    fn a_value_beside_invalid_utf8_is_still_substituted() {
        let needles = vec![needle("gh_token", "ghp-abcdefgh")];
        let mut buf = vec![0xff, 0xfe];
        buf.extend_from_slice(b"ghp-abcdefgh");
        buf.push(0x80);
        let (out, count) = redact_named(&buf, &needles, &Placeholder::Plain);
        assert_eq!(count, 1);
        let mut want = vec![0xff, 0xfe];
        want.extend_from_slice(b"${gh_token}");
        want.push(0x80);
        assert_eq!(out, want);
    }

    // A value the end of a line was cut inside is named like the whole of it, the mark kept: what
    // is left of it is its beginning, which is as much of the credential as anyone would need to
    // recognise it by. Only right before a mark, and only from a few bytes on.
    #[test]
    fn the_beginning_of_a_value_before_a_cut_is_named() {
        let needles = vec![
            needle("short", "abcdefgh"),
            needle("long", "abcdefgh-with-more"),
        ];
        for (text, want, n) in [
            ("v=abcdefgh-wi…", "v=${long}…", 1),
            ("v=abcd…", "v=${short}…", 1),
            ("v=abc…", "v=abc…", 0),
            ("v=abcdef", "v=abcdef", 0),
            (
                "abcd at=1 v=abcdef… reason=abcde…",
                "abcd at=1 v=${short}… reason=${short}…",
                2,
            ),
            ("v=abcdefgh-with-more… abcdefgh…", "v=${long}… ${short}…", 2),
            ("v=abcdefghabcde…", "v=${short}${short}…", 2),
        ] {
            let (out, count) = redact_cut_string(text, &needles, &Placeholder::Plain);
            assert_eq!((out.as_str(), count), (want, n), "{text}");
        }
        // Nothing cut a command's output, so a mark in it says nothing about what stands before.
        let (out, count) = redact_string("v=abcdef…", &needles, &Placeholder::Plain);
        assert_eq!((out.as_str(), count), ("v=abcdef…", 0));
    }

    // Each spelling is one a line really holds: made by the functions that write the lines, not by
    // a second description of them.
    #[test]
    fn a_value_is_also_named_as_the_lines_spell_it() {
        use crate::sandbox::lens::{head_field, trailing_field};
        let value = "to\tken a=\u{202e}b==";
        let needles = as_lines_spell(&[needle("api_key", value)]);
        let clean = crate::sandbox::sanitize(value);
        for shown in [&clean, &head_field(&clean), &trailing_field(&clean)] {
            let (out, count) = redact_string(shown, &needles, &Placeholder::Plain);
            assert_eq!((out.as_str(), count), ("${api_key}", 1), "{shown:?}");
        }
        assert_eq!(
            as_lines_spell(&[needle("gh_token", "ghp-abcdefgh")]).len(),
            1
        );
    }

    // The string front-end is the same substitution for the sinks that are already text.
    #[test]
    fn the_string_form_substitutes_and_counts_the_same() {
        let needles = vec![needle("db_pass", "hunter2-hunter2")];
        let (out, count) = redact_string(
            "psql: error: password=hunter2-hunter2 rejected",
            &needles,
            &Placeholder::Plain,
        );
        assert_eq!(out, "psql: error: password=${db_pass} rejected");
        assert_eq!(count, 1);
    }
}

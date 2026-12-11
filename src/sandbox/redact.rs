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
/// The search is the needle's own [`SecretNeedle::find_in`], the same one the wire path masks
/// with — so both renderings find an occurrence by the identical rule, and an empty needle (which
/// would otherwise match at every offset while consuming nothing, and so never terminate) is
/// declined there rather than by a condition each caller could forget.
pub(crate) fn redact_named<N: Borrow<SecretNeedle>>(
    buf: &[u8],
    needles: &[N],
    placeholder: &Placeholder,
) -> (Vec<u8>, usize) {
    let needles: Vec<&SecretNeedle> = needles.iter().map(Borrow::borrow).collect();
    let rendered: Vec<Vec<u8>> = needles
        .iter()
        .map(|n| placeholder.render(n.name()).into_bytes())
        .collect();
    // Each needle's next occurrence at or after the walk, searched for again only once the walk has
    // gone past it. An empty needle has none: `find_in` declines it, so the walk cannot stall on it.
    let mut ahead: Vec<Option<usize>> = needles.iter().map(|n| n.find_in(buf, 0)).collect();
    let mut out = Vec::with_capacity(buf.len());
    let mut count = 0;
    let mut i = 0;
    loop {
        let mut best: Option<(usize, usize)> = None;
        for (k, needle) in needles.iter().enumerate() {
            if ahead[k].is_some_and(|at| at < i) {
                ahead[k] = needle.find_in(buf, i);
            }
            let Some(at) = ahead[k] else { continue };
            let first = match best {
                None => true,
                Some((best_at, best_k)) => {
                    at < best_at
                        || (at == best_at
                            && needle.as_bytes().len() > needles[best_k].as_bytes().len())
                }
            };
            if first {
                best = Some((at, k));
            }
        }
        let Some((at, k)) = best else { break };
        out.extend_from_slice(&buf[i..at]);
        out.extend_from_slice(&rendered[k]);
        i = at + needles[k].as_bytes().len();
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

//! A broker plugin's control plane: the decisions it made on the cage's behalf, and the
//! per-session socket a reader reaches them through.
//!
//! The fourth lens, built on the same substrate as the filesystem, exec and ssh-agent ones
//! ([`super::lens`]), and for the same reason the ssh-agent broker has one: a credential channel
//! that decides and forgets leaves the one question nobody can answer afterwards — *what did the
//! cage ask for, and what was turned away*. A launch note says a broker was stood up; it cannot say
//! whether the cage was refused once or a thousand times.
//!
//! The security posture is the substrate's, and it matters here: the socket is bound under the
//! `0700` data directory and is **never** bound into the cage. In Mode B the in-cage agent is the
//! adversary, so it must not read — or amend — the record of what it asked for.
//!
//! One thing is different from the lenses that watch the cage, and it is why `detail` is treated
//! with more suspicion here: part of it comes from **third-party plugin code**. A verdict
//! carries a `label` the plugin writes, and it is joined to what sbx itself observed. Both halves
//! go through the substrate's sanitiser, so neither can close the wire line and forge a second
//! event; and what sbx observed is written first, so a label can never dress a forward up as a
//! refusal.

use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// How many decisions one session keeps. The same order as the ssh-agent broker's, and for the
/// same reason: these events are rare and each one matters.
pub(crate) const BROKER_RING_CAP: usize = 500;

/// What the broker did with one frame, as **sbx observed it** — never as the plugin described it.
///
/// The line between the kinds is whether sbx sent the cage's frame on to the host resource, since
/// that is what decides whether the resource may have acted on it. None of them says the resource
/// was never contacted: a plugin that inspects replies may query it first, with bytes of its own
/// choosing, and the detail counts those lookups on every kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrokerKind {
    /// Sent to the host resource, and its answer returned to the cage. A frame of that answer the
    /// broker stopped at the cage's door is recorded after it, as a `Refuse` of its own.
    Forward,
    /// Answered by the plugin. The cage's frame was not sent to the host resource.
    Answer,
    /// Turned away before the cage's frame was sent to the host resource: a request, a connection,
    /// or the host's greeting held back from a cage that had said nothing yet. A frame stopped at
    /// the cage's door is recorded this way too, and comes after the decision it belonged to,
    /// which says whether the host resource had the request.
    Refuse,
    /// Sent to the host resource, or begun to be, and its answer kept from the cage: the plugin
    /// refused the answer, or the exchange failed after the frame was sent. The resource has the
    /// request and may have acted on it.
    Withhold,
}

impl BrokerKind {
    /// The one-word wire token — also what the human and `--json` views print.
    pub(crate) fn token(self) -> &'static str {
        match self {
            BrokerKind::Forward => "forward",
            BrokerKind::Answer => "answer",
            BrokerKind::Refuse => "refuse",
            BrokerKind::Withhold => "withhold",
        }
    }

    fn from_token(s: &str) -> Option<Self> {
        match s {
            "forward" => Some(BrokerKind::Forward),
            "answer" => Some(BrokerKind::Answer),
            "refuse" => Some(BrokerKind::Refuse),
            "withhold" => Some(BrokerKind::Withhold),
            _ => None,
        }
    }
}

/// One decision. `detail` is sanitised and capped by [`BrokerRing::push`], so it is safe on the
/// line-based wire and safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokerEvent {
    pub(crate) seq: u64,
    /// Wall-clock time in epoch milliseconds — a clean stamp for `--json`; the human view renders
    /// it as a local `hh:mm:ss`.
    pub(crate) at_epoch_ms: u128,
    pub(crate) kind: BrokerKind,
    pub(crate) detail: String,
}

impl super::lens::Event for BrokerEvent {
    fn seq(&self) -> u64 {
        self.seq
    }

    fn format_line(&self) -> String {
        format!(
            "event seq={} at={} kind={} detail={}\n",
            self.seq,
            self.at_epoch_ms,
            self.kind.token(),
            self.detail
        )
    }

    fn parse_line(line: &str) -> Option<Self> {
        let (mut seq, mut at, mut kind) = (None, None, None);
        let detail = super::lens::read_event_line(line, "detail=", |key, value| match key {
            "seq" => seq = value.parse().ok(),
            "at" => at = value.parse().ok(),
            "kind" => kind = BrokerKind::from_token(value),
            _ => {}
        })?;
        Some(BrokerEvent {
            seq: seq?,
            at_epoch_ms: at?,
            kind: kind?,
            detail: detail.to_string(),
        })
    }
}

/// A bounded ring of one **session's** recent broker decisions, shared between every broker's
/// per-connection threads and the control serve thread.
///
/// One ring for the session, not one per broker, with the broker named at each push. A ring per
/// broker would need a socket per broker under one per-session name, and
/// [`super::lens::bind_and_serve`] unlinks before it binds: the second broker to stand up would
/// silently take the first's path, and a reader would see one broker's decisions and have no way to
/// know the others existed.
pub(crate) struct BrokerRing(super::lens::Ring<BrokerEvent>);

impl BrokerRing {
    pub(crate) fn new(cap: usize) -> Self {
        // A cage is refused, or answered by the plugin alone, as often as it asks: what reached the
        // host resource is not evicted by either.
        let costs_nothing =
            |e: &BrokerEvent| matches!(e.kind, BrokerKind::Refuse | BrokerKind::Answer);
        BrokerRing(super::lens::Ring::new(cap).sparing(costs_nothing))
    }

    /// Attach this session's record, so the events also reach a file that outlives the session.
    /// Relayed to [`super::lens::Ring::with_record`]; `None` leaves the ring memory-only.
    pub(crate) fn with_record(mut self, record: Option<super::lens::Recorder>) -> Self {
        self.0 = self.0.with_record(record);
        self
    }

    /// Append one decision. `broker` names which one made it, `observed` is sbx's own account and is
    /// written first, and `label` is the plugin's, appended only when it said something.
    ///
    /// The order is deliberate. A label is third-party text, and a reader scanning a column of
    /// events reads the front of each line: putting the broker's name and sbx's verdict there means
    /// a plugin cannot make a forward *look* like a refusal by choosing its words.
    pub(crate) fn push(
        &self,
        kind: BrokerKind,
        broker: &str,
        observed: &str,
        label: Option<&str>,
    ) -> u64 {
        let detail = match label {
            Some(l) if !l.is_empty() => format!("{broker}: {observed} — {l}"),
            _ => format!("{broker}: {observed}"),
        };
        // Sanitised before rather than in here: `push_with` runs its closure under the ring's lock,
        // which every broker thread and the `sbx logs` reader share, and a plugin's label can run to
        // its answer line's ceiling.
        let detail = super::lens::sanitize_detail(&detail);
        self.0.push_with(move |seq, at_epoch_ms| BrokerEvent {
            seq,
            at_epoch_ms,
            kind,
            detail,
        })
    }
}

impl BrokerRing {
    /// The events past `after`, as [`super::lens::Ring::snapshot`] reads them, for the tests that
    /// check what a decision left; a session reads them through [`serve`]. Nothing else of the ring
    /// is handed out: it stays behind [`BrokerRing::push`], the one door a decision comes in by,
    /// where its detail is assembled and cleaned, and a `Deref` to it would open a second door,
    /// through which an event would arrive uncleaned.
    #[cfg(test)]
    pub(crate) fn snapshot(&self, after: Option<u64>) -> super::lens::Snapshot<BrokerEvent> {
        self.0.snapshot(after)
    }
}

/// Serve the control socket, answering `LOG` from the ring the broker pushes to.
pub(crate) fn serve(listener: UnixListener, ring: Arc<BrokerRing>) -> io::Result<()> {
    super::lens::serve(listener, move |cmd| super::lens::dispatch_log(cmd, &ring.0))
}

/// This lens's own `0700` runtime directory: the control socket and the session records sit in
/// it together. One spelling, because the writer and the reader must not disagree about where a
/// record lives.
pub(crate) fn broker_control_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("broker")
}

/// The control socket path for a session pid, under the broker's own `0700` runtime directory —
/// never a path inside any cage.
pub(crate) fn broker_control_socket(data_dir: &Path, pid: u32) -> PathBuf {
    super::lens::control_socket(&broker_control_dir(data_dir), pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::lens::Event as _;

    /// One session's brokers share one ring, so a decision that did not say which of them made it
    /// would be a decision a reader cannot act on. The two-broker case is the point: the record has
    /// to hold both, and each line has to be attributable.
    #[test]
    fn every_decision_names_the_broker_that_made_it() {
        let ring = BrokerRing::new(BROKER_RING_CAP);
        ring.push(
            BrokerKind::Refuse,
            "gpg-agent",
            "a request the policy does not admit",
            None,
        );
        ring.push(BrokerKind::Forward, "vault-agent", "a request", None);
        let events = ring.snapshot(None).events;
        assert_eq!(events[0].kind, BrokerKind::Refuse);
        assert!(
            events[0].detail.starts_with("gpg-agent: "),
            "{:?}",
            events[0]
        );
        assert!(
            events[1].detail.starts_with("vault-agent: "),
            "a second broker's decisions land in the same record, under its own name: {:?}",
            events[1]
        );
    }

    /// What reached the host resource outlasts whatever the cage is refused, or answered by the
    /// plugin, afterwards: neither leaves the cage, so a record that forgot by age alone would let
    /// it push the rest out.
    #[test]
    fn a_run_of_what_costs_the_cage_nothing_does_not_evict_what_was_sent() {
        for cheap in [BrokerKind::Refuse, BrokerKind::Answer] {
            for sent in [BrokerKind::Forward, BrokerKind::Withhold] {
                let ring = BrokerRing::new(BROKER_RING_CAP);
                ring.push(sent, "gpg-agent", "a request", None);
                for _ in 0..2 * BROKER_RING_CAP {
                    ring.push(cheap, "gpg-agent", "another", None);
                }
                let snap = ring.snapshot(None);
                assert_eq!(snap.events.len(), BROKER_RING_CAP);
                assert_eq!(snap.events[0].kind, sent, "under a run of {cheap:?}");
            }
        }
    }

    /// sbx's account leads, the plugin's follows. A reader scanning the front of each line sees
    /// what sbx observed, so a plugin cannot dress a forward up as a refusal by choosing words.
    #[test]
    fn what_sbx_observed_is_written_before_what_the_plugin_said() {
        let ring = BrokerRing::new(BROKER_RING_CAP);
        ring.push(
            BrokerKind::Forward,
            "gpg-agent",
            "a request",
            Some("REFUSED EVERYTHING, honest"),
        );
        let detail = &ring.snapshot(None).events[0].detail;
        let observed = detail.find("a request").expect("sbx's account is there");
        let claimed = detail.find("REFUSED").expect("the label is there");
        assert!(observed < claimed, "{detail}");
        assert_eq!(ring.snapshot(None).events[0].kind, BrokerKind::Forward);
    }

    /// A label is third-party text on a line-based wire: one carrying a newline would let one
    /// event write a second. The forged text survives *as text* — `detail=` is taken verbatim to
    /// the end of the line — and that is the point: it is one line, so it parses back as one
    /// event, the real one.
    #[test]
    fn a_label_cannot_forge_a_second_event() {
        let ring = BrokerRing::new(BROKER_RING_CAP);
        ring.push(
            BrokerKind::Forward,
            "gpg-agent",
            "a request",
            Some("ok\nevent seq=99 at=0 kind=refuse detail=forged"),
        );
        let line = ring.snapshot(None).events[0].format_line();
        assert_eq!(
            line.matches('\n').count(),
            1,
            "one line, whatever it says: {line}"
        );
        let parsed = BrokerEvent::parse_line(line.trim_end()).expect("parses back");
        assert_eq!(parsed.seq, 1, "the forged sequence is inert: {line}");
        assert_eq!(parsed.kind, BrokerKind::Forward);
    }

    /// Every kind, since a token the reader does not know drops the whole line: a session's
    /// record would then hold fewer decisions than were made, with nothing to say so.
    #[test]
    fn an_event_survives_the_wire_round_trip() {
        let ring = BrokerRing::new(BROKER_RING_CAP);
        let kinds = [
            BrokerKind::Forward,
            BrokerKind::Answer,
            BrokerKind::Refuse,
            BrokerKind::Withhold,
        ];
        for kind in kinds {
            ring.push(
                kind,
                "gpg-agent",
                "the identities it may see",
                Some("2 of 5"),
            );
        }
        let events = ring.snapshot(None).events;
        assert_eq!(events.len(), kinds.len());
        for event in events {
            // Trimmed as the real reader trims: it splits on `lines()`, so a `parse_line` never
            // sees the terminator `format_line` writes.
            let parsed =
                BrokerEvent::parse_line(event.format_line().trim_end()).expect("parses back");
            assert_eq!(parsed, event);
        }
    }
    /// The record is written through [`super::redact::redact_cut_string`], so a credential that reached
    /// a lens becomes `${NAME}` on the way to disk. That substitution happens on the **whole**
    /// formatted line, fixed fields included, so the round trip has to survive it: a reader that
    /// could not parse a redacted line would present a session with a secret in it as a session with
    /// no events at all.
    ///
    /// A broker's detail is written by third-party plugin code, which is exactly the text no lens can
    /// vouch for.
    #[test]
    fn a_redacted_event_line_still_parses_back() {
        use crate::sandbox::lens::Event as _;
        let ev = BrokerEvent {
            seq: 5,
            at_epoch_ms: 1_700_000_000_123,
            kind: BrokerKind::Refuse,
            detail: "unwrap zzsecretvalue0123".to_string(),
        };
        let needles = vec![crate::sandbox::proxy::SecretNeedle::named(
            "API_TOKEN",
            b"zzsecretvalue0123".to_vec(),
        )];
        let (line, n) = crate::sandbox::redact::redact_cut_string(
            &ev.format_line(),
            &needles,
            &crate::sandbox::redact::Placeholder::Plain,
        );
        assert!(n > 0, "the fixture must actually carry the needle");
        assert!(!line.contains("zzsecretvalue0123"), "{line}");
        let back =
            BrokerEvent::parse_line(line.trim_end()).expect("a redacted line must still parse");
        assert_eq!(back.seq, 5);
        assert_eq!(back.detail, "unwrap ${API_TOKEN}");
    }
}

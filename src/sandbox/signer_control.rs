//! What a signer plugin formed for the cage's requests, and the per-session socket a reader reaches
//! it through.
//!
//! The fifth lens, built on the same substrate as the filesystem, exec, ssh-agent and broker ones
//! ([`super::lens`]). It answers the question the egress lens cannot: `sbx net logs` says a request
//! was allowed and, on a refusal, that no signature could be formed — it never says *what* was put
//! on the request, or which of several declarations formed it. A credential channel that decides and
//! forgets leaves that unanswerable afterwards.
//!
//! One ring per session, not one per signer. A launch may declare several, and each event names the
//! signer that formed it: a second ring would need a second socket, and two sockets under one
//! per-session name is how a reader ends up seeing one signer and believing it saw them all.
//!
//! The security posture is the substrate's: the socket is bound under the `0700` data directory and
//! is **never** bound into the cage. In Mode B the in-cage agent is the adversary, so it must not
//! read — or amend — the record of what was signed on its behalf.
//!
//! Two things are different from the lenses that watch the cage, and both are about the text an
//! event carries. Part of it comes from **third-party plugin code**: an answer carries a label the
//! plugin writes, and a refusal carries its reason. Both are joined *after* what sbx itself observed,
//! so a plugin cannot dress a refusal up as a signature by choosing its words. And the whole detail
//! is **redacted against the launch's needles before it is capped**, because a signer is the one
//! plugin that may hold a credential in plaintext: a value echoed back in a label would otherwise
//! reach the very record the user reads to audit it.

use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::proxy::SecretNeedle;

/// How many signatures one session keeps.
///
/// A thousand, like the exec and egress rings rather than the broker's five hundred: this lens ticks
/// once per *request* to a signed host, not once per rare decision, so its rhythm is the traffic's.
pub(crate) const SIGNER_RING_CAP: usize = 1000;

/// What became of one request's credential, as **sbx observed it** — never as the plugin described
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum SignerKind {
    /// The plugin formed the headers, and they went on the request.
    Sign,
    /// The plugin could not, so the request was not sent.
    Refuse,
}

impl SignerKind {
    /// The one-word wire token — also what the human and `--json` views print.
    pub(crate) fn token(self) -> &'static str {
        match self {
            SignerKind::Sign => "sign",
            SignerKind::Refuse => "refuse",
        }
    }

    fn from_token(s: &str) -> Option<Self> {
        match s {
            "sign" => Some(SignerKind::Sign),
            "refuse" => Some(SignerKind::Refuse),
            _ => None,
        }
    }
}

/// One request's credential. `detail` is redacted and capped by [`signer_detail`], and sanitised
/// and capped again by [`SignerRing::push_detail`], so it is safe on the line-based wire and safe to
/// print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignerEvent {
    pub(crate) seq: u64,
    /// Wall-clock time in epoch milliseconds — a clean stamp for `--json`; the human view renders
    /// it as a local `hh:mm:ss`.
    pub(crate) at_epoch_ms: u128,
    pub(crate) kind: SignerKind,
    pub(crate) detail: String,
}

impl super::lens::Event for SignerEvent {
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
            "kind" => kind = SignerKind::from_token(value),
            _ => {}
        })?;
        Some(SignerEvent {
            seq: seq?,
            at_epoch_ms: at?,
            kind: kind?,
            detail: detail.to_string(),
        })
    }
}

/// A bounded ring of one session's recent signatures, shared between the proxy's request threads and
/// the control serve thread.
pub(crate) struct SignerRing(super::lens::Ring<SignerEvent>);

impl SignerRing {
    pub(crate) fn new(cap: usize) -> Self {
        // A refused request leaves nowhere, so the cage can have as many as it likes: what was
        // signed is not evicted by them.
        let costs_nothing = |e: &SignerEvent| matches!(e.kind, SignerKind::Refuse);
        SignerRing(super::lens::Ring::new(cap).sparing(costs_nothing))
    }

    /// Attach this session's record, so the events also reach a file that outlives the session.
    /// Relayed to [`super::lens::Ring::with_record`]; `None` leaves the ring memory-only.
    pub(crate) fn with_record(mut self, record: Option<super::lens::Recorder>) -> Self {
        self.0 = self.0.with_record(record);
        self
    }

    /// Append one signature or refusal whose detail [`signer_detail`] composed — already in its
    /// final order, redacted and capped. It is sanitised and capped again here, on the side that owns
    /// the ring, because it arrives from the proxy, which is to run as a process of its own.
    pub(crate) fn push_detail(&self, kind: SignerKind, detail: &str) -> u64 {
        // Sanitised before rather than in here: `push_with` runs its closure under the ring's lock,
        // which is for building the event and nothing else.
        let detail = super::lens::sanitize_detail(detail);
        self.0.push_with(move |seq, at_epoch_ms| SignerEvent {
            seq,
            at_epoch_ms,
            kind,
            detail,
        })
    }
}

/// The least of the request a feed line keeps, in characters, however long the rest of the line:
/// room for the method, the host and the start of the target. Past it, what gives way is the end
/// of the line, where the plugin's own text is.
const REQUEST_FLOOR: usize = super::lens::DETAIL_MAX / 3;

/// The feed line for one signature or refusal, redacted. sbx's own account comes first: the
/// `request` as the cage made it (method, host and target) and, on a signature, the header names
/// it `formed`. `claimed` is the plugin's — its label on an answer, its reason on a refusal — and
/// is appended only when it shows something ([`super::lens::shows_nothing`]).
///
/// The order is deliberate, and it is the broker lens's rule for the same reason: a reader scanning
/// a column of events reads the front of each line, so putting sbx's account there means a plugin
/// cannot make a refusal *look* like a signature by choosing its words.
///
/// The request is the one part of the line the cage chose, and the one that gives way when the line
/// is too long: it is cut by its end to the room the rest of the line leaves it, though never below
/// [`REQUEST_FLOOR`]. A long target would otherwise push the header names and the reason out of
/// the line, and on the host the reason is nowhere else: `sbx net logs` records a refusal as
/// `signer-refused` alone.
///
/// `needles` are the ones that mask the operator's record of the exchange, which the proxy selects
/// for it, and they are applied before anything is cut, in that order and not the other way round:
/// to the request on its own before it is cut to its room, then to the **whole** detail before it
/// is capped. A signer is the one plugin type that may be handed a credential in plaintext, so a
/// value echoed into a label is a real path to this record, and a target may carry one the cage
/// obtained for itself. A cut applied first would cut a value in half, leaving the front of it in
/// the line and no needle left to match. Composed on the proxy's side, so no value a signer was
/// handed leaves the proxy in the clear; and capped there, as the record keeps it
/// ([`super::lens::sanitize_detail`]), so what leaves the proxy is no longer than what the ring
/// holds, and the supervisor can drop anything longer on arrival.
pub(crate) fn signer_detail<N: std::borrow::Borrow<SecretNeedle>>(
    signer: &str,
    request: &str,
    formed: Option<&str>,
    claimed: Option<&str>,
    needles: &[N],
) -> String {
    let redact = |text: &str| {
        crate::sandbox::redact::redact_string(
            text,
            needles,
            &crate::sandbox::redact::Placeholder::Plain,
        )
        .0
    };
    let head = format!("{signer}: ");
    let mut tail = formed
        .map(|names| format!(" set {names}"))
        .unwrap_or_default();
    if let Some(c) = claimed.filter(|c| !super::lens::shows_nothing(c)) {
        tail.push_str(&format!(" — {c}"));
    }
    let room = super::lens::DETAIL_MAX
        .saturating_sub(head.chars().count() + redact(&tail).chars().count())
        .max(REQUEST_FLOOR);
    let request = super::lens::cut(&redact(request), room);
    super::lens::sanitize_detail(&redact(&format!("{head}{request}{tail}")))
}

// The events are already redacted and capped by `push_detail`, but a `Debug` that dumped a session's
// whole record would be noise wherever a holder of this ring renders itself. The count is what a
// reader of such a line actually wants.
impl std::fmt::Debug for SignerRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SignerRing({} events)",
            self.0.snapshot(None).events.len()
        )
    }
}

impl SignerRing {
    /// The events past `after`, as [`super::lens::Ring::snapshot`] reads them, for the tests that
    /// check what a signature left; a session reads them through [`serve`]. Nothing else of the
    /// ring is handed out: it stays behind [`SignerRing::push_detail`], the one door an event
    /// comes in by, where its detail is sanitised and capped, and a `Deref` to it would open a
    /// second door, through which an event would arrive uncleaned.
    #[cfg(test)]
    pub(crate) fn snapshot(&self, after: Option<u64>) -> super::lens::Snapshot<SignerEvent> {
        self.0.snapshot(after)
    }
}

/// Serve the control socket, answering `LOG` from the ring the proxy's signatures are recorded in.
pub(crate) fn serve(listener: UnixListener, ring: Arc<SignerRing>) -> io::Result<()> {
    super::lens::serve(listener, move |cmd| super::lens::dispatch_log(cmd, &ring.0))
}

/// The reader's end of the session's signer record, unlinked when the launch ends. Never bound into
/// any cage — the agent must not read, or amend, the record of what was signed on its behalf.
///
/// A guard of its own, like the brokers' [`super::broker::BrokerFeed`], because the record belongs
/// to the *session*: the proxy that serves the agent and the per-invocation proxies its declared
/// operations stand up all push into one ring, and unlinking its socket when any one of them goes
/// would end a reader's `--follow` while the others were still signing.
pub(crate) struct SignerFeed {
    control_uds: PathBuf,
}

impl Drop for SignerFeed {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.control_uds);
    }
}

/// The warning [`stand_up_feed`] gives when the socket `sbx logs --feed signer` reads cannot be
/// stood up: credentials are still signed, and nothing reads what was signed. The socket lies under
/// sbx's data directory, which the environment places, so it is written the way
/// [`crate::diag::visible_path`] writes it: a line break in that directory must not start a line
/// that reads as sbx's own.
fn unreadable_feed_warning(control_uds: &Path, e: &io::Error) -> String {
    format!(
        "credentials will be signed, but what was signed cannot be read (`{}`: {e}) — \
         `sbx logs --feed signer` will report no signer for this session",
        crate::diag::visible_path(control_uds)
    )
}

/// Stand up the session's signer record: the shared ring, and the socket
/// `sbx logs --feed signer` reads it through.
///
/// Called once per launch that declares a signer anywhere — in a `[[secret]]` or in a
/// `[task.<name>.inject]` — before the proxy that will push into it exists, so the first signature
/// cannot beat a reader to the socket.
///
/// The ring is returned whatever happens to the socket: signing is the point and the record is its
/// witness, so a reader that cannot be stood up degrades to signing with no reader rather than to
/// no signing. The guard is `None` then, and the warning says so.
pub(crate) fn stand_up_feed(
    layout: &crate::store::Layout,
    record: Option<&super::lens::RecordWiring>,
) -> (Arc<SignerRing>, Option<SignerFeed>) {
    let dir = signer_control_dir(layout.data_dir());
    let ring = Arc::new(
        SignerRing::new(SIGNER_RING_CAP).with_record(super::lens::open_record(record, &dir)),
    );
    let control_uds = signer_control_socket(layout.data_dir(), std::process::id());
    let served = ring.clone();
    let bound = super::lens::ensure_control_dir(&dir).and_then(|()| {
        super::lens::bind_and_serve(&control_uds, move |control| serve(control, served))
    });
    match bound {
        Ok(()) => (ring, Some(SignerFeed { control_uds })),
        Err(e) => {
            crate::diag::warn(&unreadable_feed_warning(&control_uds, &e));
            (ring, None)
        }
    }
}

/// This lens's own `0700` runtime directory: the control socket and the session records sit in
/// it together. One spelling, because the writer and the reader must not disagree about where a
/// record lives.
pub(crate) fn signer_control_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("signer")
}

/// The control socket path for a session pid, under the lens's own `0700` runtime directory — never
/// a path inside any cage.
pub(crate) fn signer_control_socket(data_dir: &Path, pid: u32) -> PathBuf {
    super::lens::control_socket(&signer_control_dir(data_dir), pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature or refusal as the proxy records one: composed and redacted, then pushed.
    fn push(
        ring: &SignerRing,
        kind: SignerKind,
        signer: &str,
        request: &str,
        formed: Option<&str>,
        claimed: Option<&str>,
        needles: &[SecretNeedle],
    ) -> u64 {
        ring.push_detail(
            kind,
            &signer_detail(signer, request, formed, claimed, needles),
        )
    }
    use crate::sandbox::lens::Event as _;

    fn ring() -> SignerRing {
        SignerRing::new(SIGNER_RING_CAP)
    }

    /// What was signed outlasts whatever is refused afterwards: a refused request is not sent, so a
    /// record that forgot by age alone would let the cage push a signature out.
    #[test]
    fn a_run_of_refusals_does_not_evict_a_signature() {
        let ring = ring();
        ring.push_detail(
            SignerKind::Sign,
            "demo-sigv4: PUT s3.example.com/bucket/key",
        );
        for _ in 0..2 * SIGNER_RING_CAP {
            ring.push_detail(SignerKind::Refuse, "demo-sigv4: GET s3.example.com/bucket");
        }
        let snap = ring.snapshot(None);
        assert_eq!(snap.events.len(), SIGNER_RING_CAP);
        assert_eq!(snap.events[0].kind, SignerKind::Sign);
    }

    /// One ring serves every declaration, so an event that did not say which one formed it would
    /// leave a reader auditing all of them.
    #[test]
    fn every_signature_names_the_signer_that_formed_it() {
        let ring = ring();
        push(
            &ring,
            SignerKind::Sign,
            "demo-sigv4",
            "PUT s3.example.com/bucket/key",
            Some("Authorization"),
            None,
            &[],
        );
        let events = ring.snapshot(None).events;
        assert_eq!(events[0].kind, SignerKind::Sign);
        assert!(events[0].detail.starts_with("demo-sigv4: "), "{events:?}");
    }

    /// sbx's account leads, the plugin's follows. A reader scanning the front of each line sees what
    /// sbx observed, so a plugin cannot dress a refusal up as a signature by choosing words.
    #[test]
    fn what_sbx_observed_is_written_before_what_the_plugin_said() {
        let ring = ring();
        push(
            &ring,
            SignerKind::Refuse,
            "demo-sigv4",
            "GET s3.example.com/bucket",
            None,
            Some("SIGNED EVERYTHING, honest"),
            &[],
        );
        let detail = &ring.snapshot(None).events[0].detail;
        let observed = detail.find("GET s3").expect("sbx's account is there");
        let claimed = detail.find("SIGNED").expect("the plugin's words are there");
        assert!(observed < claimed, "{detail}");
        assert_eq!(ring.snapshot(None).events[0].kind, SignerKind::Refuse);
    }

    /// A label is third-party text on a line-based wire: one carrying a newline would let one event
    /// write a second. The forged text survives *as text* — `detail=` is taken verbatim to the end
    /// of the line — and that is the point: it is one line, so it parses back as one event, the real
    /// one.
    #[test]
    fn a_label_cannot_forge_a_second_event() {
        let ring = ring();
        push(
            &ring,
            SignerKind::Sign,
            "demo-sigv4",
            "GET s3.example.com/bucket",
            None,
            Some("ok\nevent seq=99 at=0 kind=refuse detail=forged"),
            &[],
        );
        let line = ring.snapshot(None).events[0].format_line();
        assert_eq!(
            line.matches('\n').count(),
            1,
            "one line, whatever it says: {line}"
        );
        let parsed = SignerEvent::parse_line(line.trim_end()).expect("parses back");
        assert_eq!(parsed.seq, 1, "the forged sequence is inert: {line}");
        assert_eq!(parsed.kind, SignerKind::Sign);
    }

    /// The reason this lens redacts where the others do not: a signer may hold the credential in
    /// plaintext, so its own words are a path from the secret back to the record that audits it.
    #[test]
    fn a_credential_echoed_by_the_plugin_is_named_not_printed() {
        let ring = ring();
        let needles = vec![SecretNeedle::named(
            "aws_secret",
            b"wJalrXUtnFEMI-EXAMPLEKEY".to_vec(),
        )];
        push(
            &ring,
            SignerKind::Refuse,
            "demo-sigv4",
            "GET s3.example.com/bucket",
            None,
            Some("could not sign with wJalrXUtnFEMI-EXAMPLEKEY"),
            &needles,
        );
        let detail = &ring.snapshot(None).events[0].detail;
        assert!(!detail.contains("wJalrXUtnFEMI"), "{detail}");
        assert!(detail.contains("${aws_secret}"), "{detail}");
    }

    /// Redaction runs before the cap, never after. The filler places the credential *across* the
    /// 200-character cap: capped first, the line would keep its leading bytes and there would be no
    /// whole needle left to match. Redacted first, it becomes a name and the line ends up short
    /// enough that the cap never bites.
    #[test]
    fn a_credential_straddling_the_cap_is_still_named() {
        let ring = ring();
        let needles = vec![SecretNeedle::named(
            "aws_secret",
            b"wJalrXUtnFEMI-EXAMPLEKEY".to_vec(),
        )];
        let filler = "x".repeat(140);
        push(
            &ring,
            SignerKind::Refuse,
            "demo-sigv4",
            "GET s3.example.com/bucket",
            None,
            Some(&format!("{filler} wJalrXUtnFEMI-EXAMPLEKEY")),
            &needles,
        );
        let detail = &ring.snapshot(None).events[0].detail;
        assert!(
            !detail.contains("wJalrXUtnFEMI"),
            "not even its leading bytes survive: {detail}"
        );
        assert!(detail.contains("${aws_secret}"), "{detail}");
    }

    /// A label that shows nothing once cleaned is no label: its separator would end the line with
    /// nothing a reader can see after it. A blank, a tab and a control character are each such a
    /// label, and the last is not whitespace. So is a blank longer than the cleaning keeps, whose
    /// cleaned text ends in the `…` of its cut.
    #[test]
    fn a_label_that_shows_nothing_adds_no_separator() {
        let ring = ring();
        let long = " ".repeat(crate::sandbox::SANITIZED_CHARS + 1);
        let blanks = ["  ", "\t", "\u{1}", long.as_str()];
        for blank in blanks {
            push(
                &ring,
                SignerKind::Sign,
                "demo-sigv4",
                "GET s3.example.com/bucket",
                Some("Authorization"),
                Some(blank),
                &[],
            );
        }
        let wrong: Vec<String> = ring
            .snapshot(None)
            .events
            .iter()
            .zip(blanks)
            .filter(|(event, _)| {
                event.detail != "demo-sigv4: GET s3.example.com/bucket set Authorization"
            })
            .map(|(event, blank)| {
                let shown: String = blank.chars().take(8).collect();
                format!(
                    "{} chars {shown:?}… gave {:?}",
                    blank.chars().count(),
                    event.detail
                )
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The request is the one part of a line the cage chose, and the one that gives way when the
    /// line is too long: a long target is cut by its end to all the room the rest of the line
    /// leaves it, and the header names a signature set, the plugin's label and a refusal's reason
    /// stay whole. That room is counted on the rest as it is recorded: a credential in a label
    /// takes the room of the name it becomes, not its own.
    #[test]
    fn a_long_request_gives_way_to_what_was_formed_and_why() {
        let ring = ring();
        let request = format!("PUT bucket.s3.example.com/{}", "k".repeat(300));
        let reason = "the plugin refused to sign: no credentials for that region";
        let needles = vec![SecretNeedle::named(
            "aws_secret",
            b"wJalrXUtnFEMI-EXAMPLEKEY".to_vec(),
        )];
        let shapes = [
            (
                SignerKind::Sign,
                Some("Authorization, X-Amz-Date"),
                Some("us-east-1 s3"),
                " set Authorization, X-Amz-Date — us-east-1 s3".to_string(),
            ),
            (
                SignerKind::Refuse,
                None,
                Some(reason),
                format!(" — {reason}"),
            ),
            (
                SignerKind::Sign,
                Some("Authorization"),
                Some("signed with wJalrXUtnFEMI-EXAMPLEKEY"),
                " set Authorization — signed with ${aws_secret}".to_string(),
            ),
        ];
        for (kind, formed, claimed, _) in &shapes {
            push(
                &ring,
                *kind,
                "demo-sigv4",
                &request,
                *formed,
                *claimed,
                &needles,
            );
        }
        let events = ring.snapshot(None).events;
        let wrong: Vec<&String> = events
            .iter()
            .zip(&shapes)
            .filter(|(event, (_, _, _, end))| {
                !(event
                    .detail
                    .starts_with("demo-sigv4: PUT bucket.s3.example.com/kk")
                    && event.detail.ends_with(&format!("k…{end}"))
                    && event.detail.chars().count() == crate::sandbox::lens::DETAIL_MAX)
            })
            .map(|(event, _)| &event.detail)
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The request is redacted before it is cut, never after: a credential the cage put in its
    /// target would otherwise keep its leading bytes in the line wherever the cut ran through it,
    /// with no whole needle left to match. The two targets place their credentials half a
    /// credential apart, so that wherever the cut falls, it runs through one of them in at least
    /// one target.
    #[test]
    fn a_credential_straddling_the_request_cut_is_still_named() {
        let ring = ring();
        let secret = "wJalrXUtnFEMI-EXAMPLEKEY";
        let needles = vec![SecretNeedle::named(
            "aws_secret",
            secret.as_bytes().to_vec(),
        )];
        let targets = [
            format!("GET s3.example.com/{}", format!("{secret}/").repeat(20)),
            format!(
                "GET s3.example.com/{}{}",
                "x".repeat(12),
                format!("/{secret}").repeat(20)
            ),
        ];
        for target in &targets {
            push(
                &ring,
                SignerKind::Sign,
                "demo-sigv4",
                target,
                Some("Authorization"),
                None,
                &needles,
            );
        }
        let events = ring.snapshot(None).events;
        let wrong: Vec<&String> = events
            .iter()
            .map(|event| &event.detail)
            .filter(|detail| detail.contains(&secret[..6]) || !detail.contains("${aws_secret}"))
            .collect();
        assert!(
            wrong.is_empty(),
            "not even a credential's leading bytes survive: {wrong:#?}"
        );
    }

    /// However long the plugin's text, the line keeps the front of the request: the label gives
    /// way at the end of the line, never sbx's account of what was asked.
    #[test]
    fn a_long_label_leaves_the_request_its_front() {
        let ring = ring();
        let label = "L".repeat(1000);
        push(
            &ring,
            SignerKind::Sign,
            "demo-sigv4",
            "GET api.example.com/v1/thing",
            Some("Authorization"),
            Some(&label),
            &[],
        );
        let detail = &ring.snapshot(None).events[0].detail;
        assert!(
            detail.starts_with("demo-sigv4: GET api.example.com/v1/thing set Authorization — L"),
            "{detail}"
        );
    }

    #[test]
    fn an_event_survives_the_wire_round_trip() {
        let ring = ring();
        push(
            &ring,
            SignerKind::Sign,
            "demo-sigv4",
            "PUT s3.example.com/bucket/key?x=1",
            Some("Authorization, X-Amz-Date"),
            Some("us-east-1 s3"),
            &[],
        );
        let event = ring.snapshot(None).events[0].clone();
        // Trimmed as the real reader trims: it splits on `lines()`, so a `parse_line` never sees the
        // terminator `format_line` writes.
        let parsed = SignerEvent::parse_line(event.format_line().trim_end()).expect("parses back");
        assert_eq!(parsed, event);
    }
    /// The record is written through [`super::redact::redact_cut_string`], so a credential that reached
    /// a lens becomes `${NAME}` on the way to disk. That substitution happens on the **whole**
    /// formatted line, fixed fields included, so the round trip has to survive it: a reader that
    /// could not parse a redacted line would present a session with a secret in it as a session with
    /// no events at all.
    ///
    /// This lens already redacts at its own `push`; the record redacts again, and substituting an
    /// already-substituted line must still leave something a reader can parse.
    #[test]
    fn a_redacted_event_line_still_parses_back() {
        use crate::sandbox::lens::Event as _;
        let ev = SignerEvent {
            seq: 4,
            at_epoch_ms: 1_700_000_000_123,
            kind: SignerKind::Sign,
            detail: "GET s3.amazonaws.com zzsecretvalue0123".to_string(),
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
            SignerEvent::parse_line(line.trim_end()).expect("a redacted line must still parse");
        assert_eq!(back.seq, 4);
        assert_eq!(back.detail, "GET s3.amazonaws.com ${API_TOKEN}");
    }

    /// The warning a launch gives when the signer feed cannot be stood up names the feed's control
    /// socket, which lies under sbx's data directory: a line break in that directory is written out
    /// rather than starting a line that reads as sbx's own.
    #[test]
    fn the_feed_socket_a_signer_warning_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let data = PathBuf::from(format!("/data/o\n{FORGED}"));
        let socket = signer_control_socket(&data, 7);
        let said = unreadable_feed_warning(&socket, &io::Error::from_raw_os_error(libc::EACCES));
        assert!(said.contains("what was signed cannot be read"), "{said:?}");
        assert!(
            !said.lines().any(|l| l.starts_with(FORGED)),
            "a line of the warning reads as sbx's own: {said:?}"
        );
    }
}

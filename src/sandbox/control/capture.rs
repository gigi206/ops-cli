//! The egress **traffic capture**: the bounded store of request/response bytes `sbx net logs
//! --with-headers/--with-body` reads back, so a launch can be watched at the level of what it
//! actually sent and received rather than only which host it reached. The console reads it one
//! exchange at a time ([`Kept`]).
//!
//! Off unless a **trusted** layer asks for it (`[network] capture`), because a capture is by
//! definition the most sensitive thing the proxy holds: the plaintext of an inspected exchange.
//! Three properties make it safe to hold at all:
//!
//! - **Redacted before it leaves the proxy.** A capture is masked where it is taken
//!   ([`Capture::mask`], called by the proxy's filing), and the ring accepts nothing else: its one
//!   door, [`CaptureRing::insert`], takes a [`Masked`] capture, which only masking produces, or the
//!   proxy's report of one as the supervisor reads it ([`Masked::received`]). So the ring never
//!   holds a credential, no reader can forget to mask, and the process that holds the ring never
//!   needs the credentials at all. Masking a *complete* buffer (rather than each streamed chunk) is
//!   what makes it exact — a secret split across two reads is still one contiguous run by the time
//!   it is masked. A value the launch has since **re-resolved** is masked too
//!   ([`crate::sandbox::proxy::Credentials::masking_needles`]): a capture is filed after its
//!   exchange ends, so the credential it carries is often the one the `401` just replaced.
//! - **Bounded three ways.** Each part is capped on its own ([`CaptureCaps`]), the number of
//!   captured exchanges is capped, and the ring holds a total byte budget past which the *oldest*
//!   captures are dropped. An in-cage agent streaming gigabytes therefore costs a fixed amount of
//!   host memory, however long the session runs.
//!
//!   The budget covers what is *retained*. An exchange still in flight also holds its own buffers
//!   (a head plus at most two bodies) until it is filed, so the peak adds roughly
//!   `concurrent exchanges × (head cap + 2 × body cap)` on top. At the default 8 KiB body cap that
//!   is small; raising `capture_max_kb` to the ceiling raises it in proportion, which is why the
//!   ceiling exists and why the whole feature is trusted-only.
//! - **Never silent about what it dropped.** A part cut at its cap is stored with its `truncated`
//!   flag, and a capture evicted for the byte budget leaves its log event behind (the exchange is
//!   still listed, it simply carries no body).
//!
//! The capture lives beside the event ring rather than inside it: an event is a small, cheap,
//! always-on record, and a capture is a large, optional one keyed to it by sequence number. Keeping
//! them apart is what lets the byte budget evict a capture without touching the decision record.

use std::collections::VecDeque;
use std::sync::Mutex;

use crate::sandbox::locks::locked;
use crate::sandbox::proxy::SecretNeedle;
use crate::sandbox::proxy::{redact_cut_record_in_place, redact_record_in_place};

/// How much of each exchange a launch captures. `Off` is the default and costs nothing — no buffer
/// is ever allocated on the forwarding path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(crate) enum CaptureLevel {
    /// No capture at all.
    #[default]
    Off,
    /// The request and response **heads** only (request line, status line, headers).
    Headers,
    /// The heads plus the leading bytes of each body, up to the configured per-body cap.
    Bodies,
}

impl CaptureLevel {
    /// The config token for this level, as `sbx config show` prints it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            CaptureLevel::Off => "off",
            CaptureLevel::Headers => "headers",
            CaptureLevel::Bodies => "bodies",
        }
    }

    /// Parse a config token, returning `None` for anything else so the caller can reject it by name
    /// rather than silently falling back to a level the user did not ask for.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(CaptureLevel::Off),
            "headers" => Some(CaptureLevel::Headers),
            "bodies" => Some(CaptureLevel::Bodies),
            _ => None,
        }
    }

    /// Whether anything at all is captured — the single predicate the forwarding paths branch on, so
    /// an `off` launch pays no allocation and takes no lock.
    pub(crate) fn captures(self) -> bool {
        !matches!(self, CaptureLevel::Off)
    }

    /// Whether bodies are captured on top of the heads.
    pub(crate) fn captures_bodies(self) -> bool {
        matches!(self, CaptureLevel::Bodies)
    }
}

/// The default per-body cap, in KiB. A prompt/response body is the thing worth reading and its
/// interesting part is the front (the JSON envelope, the first SSE events), so a small default
/// keeps a whole session's capture in a few MiB.
pub(crate) const CAPTURE_BODY_KB_DEFAULT: u64 = 8;

/// The largest per-body cap a config may ask for, in KiB (1 MiB). Past this the byte budget below
/// would be spent by a handful of exchanges, which is worse than a shorter capture of many — and
/// the in-flight buffers of concurrent exchanges scale with it (see the module doc), so it also
/// bounds the peak, not only what is retained.
pub(crate) const CAPTURE_BODY_KB_MAX: u64 = 1024;

/// The most head bytes captured per direction. Generous for real headers, and it bounds the head
/// side independently of the body cap so a header flood cannot eat the body budget.
pub(crate) const CAPTURE_HEAD_MAX: usize = 32 * 1024;

/// The most exchanges the ring retains, oldest evicted first — the capture analogue of the event
/// ring's cap, an order of magnitude smaller because each entry is an order of magnitude larger.
pub(crate) const CAPTURE_RING_CAP: usize = 200;

/// The total captured bytes the ring holds across every entry. Reaching it evicts the oldest
/// captures until the newest fits, so memory is flat regardless of how long a session runs or how
/// large the per-body cap is.
pub(crate) const CAPTURE_TOTAL_BUDGET: usize = 16 * 1024 * 1024;

/// The per-part byte caps a launch captures with, derived once from the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CaptureCaps {
    /// The most head bytes kept per direction.
    pub(crate) head: usize,
    /// The most body bytes kept per direction — `0` under [`CaptureLevel::Headers`], which is what
    /// makes that level cost nothing beyond the heads.
    pub(crate) body: usize,
}

impl CaptureCaps {
    /// The caps for `level` with a per-body cap of `body_kb` KiB (clamped to
    /// [`CAPTURE_BODY_KB_MAX`], so a config value can only ever shrink the budget's reach).
    pub(crate) fn new(level: CaptureLevel, body_kb: u64) -> Self {
        CaptureCaps {
            head: CAPTURE_HEAD_MAX,
            body: if level.captures_bodies() {
                (body_kb.min(CAPTURE_BODY_KB_MAX) as usize) * 1024
            } else {
                0
            },
        }
    }
}

/// One captured part of an exchange. The four parts are stored and transported separately so a
/// reader can ask for the heads alone, and so a truncated body is flagged as its own fact rather
/// than as a truncation of "the exchange".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePart {
    /// The client's request head, exactly as it arrived — **before** any sbx credential injection,
    /// so an injected secret cannot reach the capture even in principle.
    ReqHead,
    /// The names (never the values) of the headers sbx injected into this request, one per line.
    /// Recorded so the capture does not read as if sbx forwarded the client's head verbatim.
    Injected,
    /// The leading bytes of the request body.
    ReqBody,
    /// The upstream response head (status line + headers).
    ResHead,
    /// The leading bytes of the response body.
    ResBody,
    /// The leading payload bytes the cage sent over an established WebSocket, data frames only,
    /// concatenated in order and unmasked.
    WsUp,
    /// The same for what the upstream sent back over that WebSocket.
    WsDown,
}

impl CapturePart {
    /// The wire token for this part.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            CapturePart::ReqHead => "req-head",
            CapturePart::Injected => "injected",
            CapturePart::ReqBody => "req-body",
            CapturePart::ResHead => "res-head",
            CapturePart::ResBody => "res-body",
            CapturePart::WsUp => "ws-up",
            CapturePart::WsDown => "ws-down",
        }
    }

    /// Parse a wire token back, returning `None` for an unknown one so a reader from a newer sbx
    /// simply ignores a part it does not understand.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "req-head" => Some(CapturePart::ReqHead),
            "injected" => Some(CapturePart::Injected),
            "req-body" => Some(CapturePart::ReqBody),
            "res-head" => Some(CapturePart::ResHead),
            "res-body" => Some(CapturePart::ResBody),
            "ws-up" => Some(CapturePart::WsUp),
            "ws-down" => Some(CapturePart::WsDown),
            _ => None,
        }
    }
}

/// One part's captured bytes plus whether they were cut at the cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CaptureBytes {
    pub(crate) bytes: Vec<u8>,
    /// Whether more followed than the cap allowed — rendered as an explicit marker, never dropped
    /// silently.
    pub(crate) truncated: bool,
}

impl CaptureBytes {
    /// Whether this part holds nothing at all (never captured, or captured empty).
    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty() && !self.truncated
    }

    /// The bytes' weight against the ring's budget.
    fn weight(&self) -> usize {
        self.bytes.len()
    }
}

/// One exchange's capture, keyed to the log event of the same sequence number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Capture {
    pub(crate) seq: u64,
    pub(crate) req_head: CaptureBytes,
    /// The names of the headers sbx injected, one per line. Values never appear.
    pub(crate) injected: CaptureBytes,
    pub(crate) req_body: CaptureBytes,
    pub(crate) res_head: CaptureBytes,
    pub(crate) res_body: CaptureBytes,
    /// An established WebSocket's data-frame payloads, per direction. Filed separately from the
    /// handshake above (which lands as `req_head`/`res_head` at the `101`), because a tunnel outlives
    /// its handshake by definition.
    pub(crate) ws_up: CaptureBytes,
    pub(crate) ws_down: CaptureBytes,
}

impl Capture {
    /// A capture for `seq` with every part empty.
    pub(crate) fn new(seq: u64) -> Self {
        Capture {
            seq,
            ..Default::default()
        }
    }

    /// Every non-empty part, in exchange order (request first) — the order the wire emits and the
    /// renderer prints.
    pub(crate) fn parts(&self) -> Vec<(CapturePart, &CaptureBytes)> {
        [
            (CapturePart::ReqHead, &self.req_head),
            (CapturePart::Injected, &self.injected),
            (CapturePart::ReqBody, &self.req_body),
            (CapturePart::ResHead, &self.res_head),
            (CapturePart::ResBody, &self.res_body),
            (CapturePart::WsUp, &self.ws_up),
            (CapturePart::WsDown, &self.ws_down),
        ]
        .into_iter()
        .filter(|(_, b)| !b.is_empty())
        .collect()
    }

    /// The part this capture stores under `part`, for a reader assembling one from the wire.
    pub(crate) fn part_mut(&mut self, part: CapturePart) -> &mut CaptureBytes {
        match part {
            CapturePart::ReqHead => &mut self.req_head,
            CapturePart::Injected => &mut self.injected,
            CapturePart::ReqBody => &mut self.req_body,
            CapturePart::ResHead => &mut self.res_head,
            CapturePart::ResBody => &mut self.res_body,
            CapturePart::WsUp => &mut self.ws_up,
            CapturePart::WsDown => &mut self.ws_down,
        }
    }

    /// Fold a later filing of the same exchange into this one: every part the newer capture actually
    /// carries replaces this one's, and the rest stay.
    ///
    /// A WebSocket is filed twice — the handshake when the `101` lands, the frames once the tunnel
    /// has something worth showing — and a frame filing is always a **superset** of any earlier one
    /// (the sink is snapshotted, not drained, until the tunnel ends), so replacing never loses bytes.
    fn merge(&mut self, other: Capture) {
        for (part, bytes) in [
            (CapturePart::ReqHead, other.req_head),
            (CapturePart::Injected, other.injected),
            (CapturePart::ReqBody, other.req_body),
            (CapturePart::ResHead, other.res_head),
            (CapturePart::ResBody, other.res_body),
            (CapturePart::WsUp, other.ws_up),
            (CapturePart::WsDown, other.ws_down),
        ] {
            if !bytes.is_empty() {
                *self.part_mut(part) = bytes;
            }
        }
    }

    /// Whether nothing at all was captured for this exchange.
    pub(crate) fn is_empty(&self) -> bool {
        [
            &self.req_head,
            &self.injected,
            &self.req_body,
            &self.res_head,
            &self.res_body,
            &self.ws_up,
            &self.ws_down,
        ]
        .iter()
        .all(|b| b.is_empty())
    }

    /// This capture's weight against the ring's byte budget.
    pub(crate) fn weight(&self) -> usize {
        self.req_head.weight()
            + self.injected.weight()
            + self.req_body.weight()
            + self.res_head.weight()
            + self.res_body.weight()
            + self.ws_up.weight()
            + self.ws_down.weight()
    }

    /// This capture with every `needles` value masked out of every part, as an exchange with `host`
    /// records it (a needle the cage taught the proxy on one service masks that service's record and
    /// no other, see [`SecretNeedle`]). Runs on whole parts rather than on streamed chunks, so a
    /// secret that arrived split across two reads is a contiguous run here and is masked exactly.
    ///
    /// A part cut short at its size cap may end partway into a value, and what the cut left of it is
    /// masked as well ([`redact_cut_record_in_place`]): a cap never leaves the beginning of a secret
    /// in the clear.
    pub(crate) fn mask(mut self, needles: &[SecretNeedle], host: &str) -> Masked {
        for part in [
            &mut self.req_head,
            &mut self.injected,
            &mut self.req_body,
            &mut self.res_head,
            &mut self.res_body,
            &mut self.ws_up,
            &mut self.ws_down,
        ] {
            if part.truncated {
                redact_cut_record_in_place(&mut part.bytes, needles, host);
            } else {
                redact_record_in_place(&mut part.bytes, needles, host);
            }
        }
        Masked(self)
    }
}

/// How many parts a capture carries, in the order [`Masked::into_parts`] gives them.
pub(crate) const CAPTURE_PARTS: usize = 7;

/// A capture every configured secret has been masked out of: the only form [`CaptureRing::insert`]
/// accepts. The proxy builds it with [`Capture::mask`], which is the one place a capture is masked;
/// the supervisor rebuilds the proxy's with [`Masked::received`] when it reads the proxy's report.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone, PartialEq))]
pub(crate) struct Masked(Capture);

impl Masked {
    /// The number the capture is filed under and its parts, in the order they cross the proxy's
    /// report: the request head, the injected header names, the request body, the response head,
    /// the response body, then the WebSocket's two directions.
    pub(crate) fn into_parts(self) -> (u64, [CaptureBytes; CAPTURE_PARTS]) {
        let Capture {
            seq,
            req_head,
            injected,
            req_body,
            res_head,
            res_body,
            ws_up,
            ws_down,
        } = self.0;
        (
            seq,
            [
                req_head, injected, req_body, res_head, res_body, ws_up, ws_down,
            ],
        )
    }

    /// A capture as the supervisor reads it from the proxy's report, in the order
    /// [`Self::into_parts`] gives.
    ///
    /// The proxy masked it before sending, and only the proxy can: the needles a capture is masked
    /// against include the ones it learned from the cage's own traffic, which exist nowhere else.
    /// So the supervisor holds the result of a masking it did not run. That is the same standing as
    /// every other part of the proxy's account (see [`crate::sandbox::proxy::events`]), and the
    /// reason no caller but the report's reader builds one this way.
    pub(in crate::sandbox) fn received(seq: u64, parts: [CaptureBytes; CAPTURE_PARTS]) -> Self {
        let [
            req_head,
            injected,
            req_body,
            res_head,
            res_body,
            ws_up,
            ws_down,
        ] = parts;
        Masked(Capture {
            seq,
            req_head,
            injected,
            req_body,
            res_head,
            res_body,
            ws_up,
            ws_down,
        })
    }

    /// File it under `seq` instead: the number the proxy knows an exchange by is not the ring's.
    pub(crate) fn filed_as(mut self, seq: u64) -> Self {
        self.0.seq = seq;
        self
    }

    /// Whether nothing at all was captured.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The capture's weight against a byte budget.
    pub(crate) fn weight(&self) -> usize {
        self.0.weight()
    }

    /// Whether no part is larger than the proxy can have taken at `caps`, the injected header
    /// names held to `names_max`: the request head at the head cap, the request body and each
    /// tunnel direction at the body cap, and the response's head and body together at both, since
    /// they are cut from one buffer that a response with no blank line fills with head alone.
    ///
    /// Held per part rather than in total because filings of one exchange fold part by part (see
    /// [`CaptureRing::insert`]): a total alone would let each filing carry a different part at the
    /// whole bound, and the entry they fold into grow to several captures' worth.
    pub(crate) fn fits(&self, caps: CaptureCaps, names_max: usize) -> bool {
        let c = &self.0;
        c.req_head.weight() <= caps.head
            && c.injected.weight() <= names_max
            && c.req_body.weight() <= caps.body
            && c.res_head.weight() + c.res_body.weight() <= caps.head + caps.body
            && c.res_body.weight() <= caps.body
            && c.ws_up.weight() <= caps.body
            && c.ws_down.weight() <= caps.body
    }
}

/// What a session has of the traffic of one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kept {
    /// What it captured of it.
    Whole(Box<Capture>),
    /// Nothing yet: an exchange is filed once it ends.
    Awaited,
    /// Nothing any more: it made room for later ones.
    Dropped,
    /// Nothing, for another reason: it is not of a kind sbx sees inside, or it failed before
    /// anything crossed.
    Nothing,
    /// The session no longer has the event itself.
    Forgotten,
}

impl Kept {
    /// The stable wire token for this state.
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Kept::Whole(_) => "whole",
            Kept::Awaited => "awaited",
            Kept::Dropped => "dropped",
            Kept::Nothing => "nothing",
            Kept::Forgotten => "forgotten",
        }
    }

    /// Parse the wire token back, for the reading client. `capture` is what came with it.
    pub(crate) fn parse(token: &str, capture: Capture) -> Option<Self> {
        match token {
            "whole" => Some(Kept::Whole(Box::new(capture))),
            "awaited" => Some(Kept::Awaited),
            "dropped" => Some(Kept::Dropped),
            "nothing" => Some(Kept::Nothing),
            "forgotten" => Some(Kept::Forgotten),
            _ => None,
        }
    }
}

/// The bounded store of captured exchanges, shared (via `Arc`) between the side applying what the
/// proxy reports, which [`insert`](CaptureRing::insert)s a finished exchange, and the control thread
/// that reads captures back for `sbx net logs` and for the console.
///
/// Its lock is taken through [`crate::sandbox::locks::locked`], because this ring is a record kept
/// for a reader and propagating a poisoning would destroy the one thing it is for. Each side
/// has its own reason to survive: a filing runs on the thread applying every report the proxy
/// makes, where a panic would end the log, the counters and the live view with it, and a read
/// runs on the per-connection control thread, where it would drop the socket `sbx net logs
/// --with-headers` is waiting on for the rest of the launch.
///
/// Recovery is sound because no critical section writes a value and its own qualifier as two steps
/// an unwind could separate — the caveat `sandbox::locks` names. A part's `truncated` flag
/// is settled on the forwarding side before the bytes ever reach this ring, so no recovered guard
/// can present a cut capture as whole. Two counters follow the entries a step behind them, and they
/// are the only state an unwind mid-insert could leave out of step: the byte budget, out by at most
/// one capture's weight, which shifts when the oldest is evicted and nothing else; and the eviction
/// count [`get`](CaptureRing::get) hands a reader, short by at most the one capture just evicted,
/// which would tell that reader of one loss fewer than there was. What runs between an eviction and
/// its count is a saturating subtraction of a sum of lengths held to the per-part caps, which does
/// not unwind.
pub(crate) struct CaptureRing {
    inner: Mutex<CaptureInner>,
    caps: CaptureCaps,
}

struct CaptureInner {
    /// Captures in ascending sequence order (the order they are inserted, since a sequence number is
    /// assigned when the exchange is decided and exchanges finish in no particular order — see
    /// [`CaptureRing::insert`], which keeps the invariant by inserting in place).
    entries: VecDeque<Capture>,
    bytes: usize,
    /// How many captures were dropped to stay inside the budget or the ring cap, so a reader can be
    /// told its view is partial instead of inferring completeness.
    evicted: u64,
    /// The last exchanges that took a new number once their capture was dropped
    /// ([`CaptureRing::follow`]), at most [`CAPTURE_RING_CAP`] of them. Their number is later than
    /// that of captures still held, so its age does not tell that theirs is gone.
    gone: VecDeque<u64>,
}

impl CaptureInner {
    /// Whether the capture of `seq` was dropped, as far as can be told: the oldest leave first, so
    /// what is older than all that are left may have left with them.
    fn let_go(&self, seq: u64) -> bool {
        let oldest = self.entries.front().map(|e| e.seq);
        self.gone.contains(&seq) || (self.evicted > 0 && oldest.is_some_and(|oldest| seq < oldest))
    }
}

impl CaptureRing {
    /// A ring capturing at `caps`.
    pub(crate) fn new(caps: CaptureCaps) -> Self {
        CaptureRing {
            inner: Mutex::new(CaptureInner {
                entries: VecDeque::new(),
                bytes: 0,
                evicted: 0,
                gone: VecDeque::new(),
            }),
            caps,
        }
    }

    /// How much of each exchange this ring keeps.
    pub(crate) fn level(&self) -> CaptureLevel {
        match self.caps.body {
            0 => CaptureLevel::Headers,
            _ => CaptureLevel::Bodies,
        }
    }

    /// What this ring has of the exchange `seq`, which was permitted and inspected. `awaited` says
    /// whether its capture is still to come.
    pub(crate) fn kept(&self, seq: u64, awaited: bool) -> Kept {
        let g = locked(&self.inner);
        if let Some(capture) = g.entries.iter().find(|e| e.seq == seq) {
            return Kept::Whole(Box::new(capture.clone()));
        }
        match awaited {
            true => Kept::Awaited,
            false if g.let_go(seq) => Kept::Dropped,
            false => Kept::Nothing,
        }
    }

    /// Follow an exchange the log took back in under a new number ([`super::LogRing::secret_seen`]):
    /// what is kept under `was` goes to `now`, the latest number there is, and what was dropped is
    /// told as dropped there too.
    pub(crate) fn follow(&self, was: u64, now: u64) {
        let mut g = locked(&self.inner);
        let at = g.entries.iter().position(|e| e.seq == was);
        if let Some(mut capture) = at.and_then(|at| g.entries.remove(at)) {
            capture.seq = now;
            g.entries.push_back(capture);
        } else if g.let_go(was) {
            g.gone.push_back(now);
            if g.gone.len() > CAPTURE_RING_CAP {
                g.gone.pop_front();
            }
        }
    }

    /// The per-part caps this ring was built with, so the forwarding path sizes its buffers from the
    /// same source of truth the supervisor holds each filing to ([`Masked::fits`]).
    pub(crate) fn caps(&self) -> CaptureCaps {
        self.caps
    }

    /// Store one finished exchange, already masked.
    ///
    /// This is the **only** door into the ring, and it takes nothing but a [`Masked`] capture, which
    /// is what makes the masking unmissable.
    ///
    /// An entry over the ring cap or the byte budget evicts the oldest captures (counted, not
    /// silently forgotten) until the newest fits; a capture larger than the whole budget on its own
    /// is stored anyway — it is already bounded by the per-part caps, and refusing it would silently
    /// lose the one exchange the user is most likely watching.
    pub(crate) fn insert(&self, capture: Masked) {
        let Masked(capture) = capture;
        if capture.is_empty() {
            return;
        }
        let weight = capture.weight();
        let mut g = locked(&self.inner);
        // An exchange filed more than once (a WebSocket: its handshake, then its frames) folds into
        // the entry already there rather than appearing twice.
        if let Some(at) = g.entries.iter().position(|e| e.seq == capture.seq) {
            let before = g.entries[at].weight();
            g.entries[at].merge(capture);
            let after = g.entries[at].weight();
            // Subtract first and saturate: a fold is expected to grow an entry, but the budget must
            // not depend on that holding — an underflow here would panic the control plane.
            g.bytes = g.bytes.saturating_sub(before) + after;
        } else {
            // Keep the ascending-sequence invariant without assuming completion order: the common
            // case is an append (the newest exchange finishing last), so scan from the back.
            let at = g
                .entries
                .iter()
                .rposition(|e| e.seq < capture.seq)
                .map(|i| i + 1)
                .unwrap_or(0);
            g.entries.insert(at, capture);
            g.bytes += weight;
        }
        while g.entries.len() > CAPTURE_RING_CAP
            || (g.bytes > CAPTURE_TOTAL_BUDGET && g.entries.len() > 1)
        {
            let Some(dropped) = g.entries.pop_front() else {
                break;
            };
            g.bytes = g.bytes.saturating_sub(dropped.weight());
            g.evicted += 1;
        }
    }

    /// The captures for `seqs` (those still retained), plus how many captures have been evicted over
    /// this ring's life. Cloned out under the lock so the caller renders without holding it.
    pub(crate) fn get(&self, seqs: &[u64]) -> (Vec<Capture>, u64) {
        let g = locked(&self.inner);
        let found = g
            .entries
            .iter()
            .filter(|e| seqs.contains(&e.seq))
            .cloned()
            .collect();
        (found, g.evicted)
    }
}

/// Decode standard base64 as [`crate::config::base64_encode`] writes it, returning `None` on any
/// malformed input (a bad character, a bad length, misplaced padding) — a capture that does not
/// decode is dropped rather than rendered as garbage. The capture wire is line-based and a body is
/// arbitrary binary, so it travels encoded: base64 has no byte that can end a line or be mistaken
/// for a field separator.
pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    // Padded, as the encoder writes it: whole groups of four, ending in at most two `=`.
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let capacity = s.len() / 4 * 3;
    let unpadded = s.trim_end_matches('=');
    if s.len() - unpadded.len() > 2 {
        return None;
    }
    let s = unpadded;
    let mut out = Vec::with_capacity(capacity);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding, never a dropped partial byte.
    if bits >= 6 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::proxy::{Credentials, NEEDLE_HISTORY_MAX};

    fn bytes(b: &[u8]) -> CaptureBytes {
        CaptureBytes {
            bytes: b.to_vec(),
            truncated: false,
        }
    }

    fn needle(value: &str) -> SecretNeedle {
        SecretNeedle::named("TOKEN", value.as_bytes().to_vec())
    }

    #[test]
    fn base64_round_trips_every_length_and_binary_bytes() {
        for len in 0..=32usize {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let encoded = crate::config::base64_encode(&raw);
            assert_eq!(
                base64_decode(&encoded).as_deref(),
                Some(raw.as_slice()),
                "length {len} must round-trip"
            );
        }
        // Known vectors, so an encoder bug cannot hide behind a symmetric decoder bug.
        assert_eq!(crate::config::base64_encode(b"f"), "Zg==");
        assert_eq!(crate::config::base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").as_deref(), Some(&b"foobar"[..]));
        // A body is arbitrary binary — every byte value survives.
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(
            base64_decode(&crate::config::base64_encode(&all)).as_deref(),
            Some(&all[..])
        );
    }

    #[test]
    fn base64_refuses_malformed_input_rather_than_guessing() {
        assert_eq!(base64_decode("Zm9v YmFy"), None, "a space is not base64");
        assert_eq!(base64_decode("Zm9vYmF*"), None, "an out-of-alphabet byte");
        assert_eq!(
            base64_decode("Z"),
            None,
            "a lone 6-bit group cannot be a byte"
        );
        for malformed in ["====", "Zm9vYmFy======", "Zg=", "Zg===", "Zm9vYg", "Zg=a"] {
            assert_eq!(base64_decode(malformed), None, "{malformed:?}");
        }
        assert_eq!(base64_decode("").as_deref(), Some(&b""[..]));
        assert_eq!(base64_decode("Zg==").as_deref(), Some(&b"f"[..]));
        assert_eq!(base64_decode("Zm8=").as_deref(), Some(&b"fo"[..]));
    }

    /// File `cap` into `ring` the way the proxy files one: masked against every value
    /// `credentials` has carried, as an exchange with `host`.
    fn file(ring: &CaptureRing, credentials: &Credentials, cap: Capture, host: &str) {
        ring.insert(cap.mask(&credentials.masking_needles(), host));
    }

    /// An exchange with nothing kept is told as gone only where it may be: something was let go, and
    /// it is older than all that is left.
    #[test]
    fn only_an_exchange_older_than_what_is_left_may_have_been_let_go() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Headers, 8));
        let filed = |seq| {
            let mut cap = Capture::new(seq);
            cap.req_head = bytes(b"GET / HTTP/1.1");
            ring.insert(cap.mask(&[], "api.example.com"));
        };
        filed(5);
        assert_eq!(ring.kept(4, false), Kept::Nothing, "nothing was let go");
        // Every second one, so that a number between two of them is one with nothing kept.
        for later in 1..=CAPTURE_RING_CAP as u64 {
            filed(5 + 2 * later);
        }
        assert_eq!(ring.kept(5, false), Kept::Dropped);
        assert_eq!(ring.kept(5, true), Kept::Awaited);
        assert_eq!(ring.kept(8, false), Kept::Nothing);
        assert!(matches!(ring.kept(7, false), Kept::Whole(cap) if cap.seq == 7));
    }

    /// What an exchange has kept follows it to the number the log gives it later, and stays the
    /// newest there: the next to go is another. What it had lost is told as lost under each number
    /// it takes, and what never was as never kept.
    #[test]
    fn what_is_kept_of_an_exchange_follows_its_new_number() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Headers, 8));
        let filed = |seq| {
            let mut cap = Capture::new(seq);
            cap.req_head = bytes(b"GET / HTTP/1.1");
            ring.insert(cap.mask(&[], "api.example.com"));
        };
        let whole = |seq| matches!(ring.kept(seq, false), Kept::Whole(cap) if cap.seq == seq);
        let cap = CAPTURE_RING_CAP as u64;
        ring.follow(1, 2);
        assert_eq!(ring.kept(2, false), Kept::Nothing, "nothing was let go");
        for seq in 1..=cap {
            filed(seq);
        }
        ring.follow(1, cap + 1);
        assert!(whole(cap + 1));
        assert_eq!(ring.kept(1, false), Kept::Nothing);
        filed(cap + 2);
        assert!(whole(cap + 1) && whole(3));
        assert_eq!(ring.kept(2, false), Kept::Dropped);

        ring.follow(2, cap + 4);
        assert_eq!(ring.kept(cap + 4, false), Kept::Dropped);
        ring.follow(cap + 4, cap + 5);
        assert_eq!(ring.kept(cap + 5, false), Kept::Dropped);
        assert_eq!(ring.kept(cap + 6, false), Kept::Nothing);
        // What is remembered of those is bounded.
        for n in 0..2 * cap {
            ring.follow(cap + 5, cap + 6 + n);
        }
        assert_eq!(locked(&ring.inner).gone.len(), CAPTURE_RING_CAP);
    }

    #[test]
    fn a_masked_capture_holds_no_secret_in_any_part() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        let needles = vec![needle("s3cr3t-value")];
        let mut cap = Capture::new(1);
        cap.req_head = bytes(b"POST /v1 HTTP/1.1\r\nhost: api.example.com\r\n\r\n");
        cap.req_body = bytes(br#"{"key":"s3cr3t-value"}"#);
        cap.res_body = bytes(b"echoed s3cr3t-value back");
        ring.insert(cap.mask(&needles, "api.example.com"));

        let (found, _) = ring.get(&[1]);
        let stored = &found[0];
        let body = String::from_utf8(stored.req_body.bytes.clone()).unwrap();
        assert_eq!(
            body, r#"{"key":"************"}"#,
            "the secret is masked in place, at equal length"
        );
        assert!(
            !stored
                .res_body
                .bytes
                .windows(12)
                .any(|w| w == b"s3cr3t-value"),
            "a reflected secret is masked on the response side too"
        );
    }

    /// A part cut short at its size cap may end partway into a secret, where no search for the whole
    /// value finds it: what the cut left of it is masked too, in each of the seven parts. The same
    /// bytes ending a part that is whole begin no secret there and stay as they are. Each shape is
    /// checked on its own, and every one decided the other way is named.
    #[test]
    fn a_part_cut_partway_into_a_secret_keeps_none_of_it() {
        const VALUE: &str = "s3cr3t-value-0123";
        let needles = vec![needle(VALUE)];
        type PartOf = fn(&mut Capture) -> &mut CaptureBytes;
        let parts: [(&str, PartOf); CAPTURE_PARTS] = [
            ("req_head", |c| &mut c.req_head),
            ("injected", |c| &mut c.injected),
            ("req_body", |c| &mut c.req_body),
            ("res_head", |c| &mut c.res_head),
            ("res_body", |c| &mut c.res_body),
            ("ws_up", |c| &mut c.ws_up),
            ("ws_down", |c| &mut c.ws_down),
        ];
        let mut wrong = Vec::new();
        for (name, part) in parts {
            for (truncated, want) in [(true, "kept **********"), (false, "kept s3cr3t-val")] {
                let mut cap = Capture::new(1);
                *part(&mut cap) = CaptureBytes {
                    bytes: format!("kept {}", &VALUE[..10]).into_bytes(),
                    truncated,
                };
                let mut masked = cap.mask(&needles, "api.example.com").0;
                let got = String::from_utf8_lossy(&part(&mut masked).bytes).into_owned();
                if got != want {
                    wrong.push(format!("{name}, cut={truncated}: {got:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// What a cut leaves of a value is masked by the needles that mask the record of that exchange,
    /// as the whole value is: a value the cage taught the proxy on one service is masked where a cut
    /// ends that service's record, and not where it ends the record of another host, where those
    /// bytes leaving are what the record is for. Each host is checked on its own.
    #[test]
    fn a_cut_masks_a_learned_value_in_its_own_services_record_only() {
        use crate::sandbox::proxy::Credentials;

        const VALUE: &str = "cage-chosen-value-0";
        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        assert!(
            credentials.observe("authorization", &format!("Bearer {VALUE}"), "api.test"),
            "a learned needle is the premise of this test"
        );
        let begun = &VALUE[..10];
        let mut wrong = Vec::new();
        for (host, want) in [
            ("api.test", "x=**********".to_string()),
            ("elsewhere.test", format!("x={begun}")),
        ] {
            let mut cap = Capture::new(1);
            cap.req_body = CaptureBytes {
                bytes: format!("x={begun}").into_bytes(),
                truncated: true,
            };
            let masked = cap.mask(&credentials.masking_needles(), host).0;
            let got = String::from_utf8_lossy(&masked.req_body.bytes).into_owned();
            if got != want {
                wrong.push(format!("{host}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The history is bounded, so something has to go when it fills, and what goes must never be a
    /// value sbx itself issued.
    ///
    /// The retired half of the history is what the drain takes from, and it holds two very
    /// different things: a declared credential the launch has since re-resolved, which the cage has
    /// never held and which a capture filed after that refresh still contains; and a value the cage
    /// taught the proxy and has since rotated past. The second is produced on demand, one per
    /// request, so a cage that rotates through a few hundred values would otherwise drain the
    /// history of every superseded declared token and put the next such capture into
    /// `sbx net logs --with-headers` in the clear. The cage's own leftovers go first.
    #[test]
    fn cage_churn_cannot_drain_a_superseded_declared_value_out_of_the_history() {
        use crate::sandbox::proxy::{CredentialSet, Credentials};
        const OLD: &str = "old-t0ken-value-0123";

        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            vec![needle(OLD)],
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        // The upstream rejected it and the launch re-resolved: the old value is now retired.
        credentials.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![needle("new-t0ken-value-0123")],
        });

        // The cage rotates through values of its own, each learned and then evicted by the next.
        for i in 0..(NEEDLE_HISTORY_MAX + 64) {
            credentials.observe(
                "authorization",
                &format!("Bearer cage-value-{i:0>20}"),
                "api.test",
            );
            let mut churn = Capture::new(10 + i as u64);
            churn.req_head = bytes(b"GET /x HTTP/1.1\r\n\r\n");
            file(&ring, &credentials, churn, "api.test");
        }

        // The exchange that was in flight across the refresh is filed last, still carrying the
        // value it was sent with.
        let mut late = Capture::new(99_999);
        late.req_head =
            bytes(format!("GET /v1 HTTP/1.1\r\nauthorization: Bearer {OLD}\r\n\r\n").as_bytes());
        file(&ring, &credentials, late, "api.test");

        let (found, _) = ring.get(&[99_999]);
        let head = String::from_utf8(found[0].req_head.bytes.clone()).unwrap();
        assert!(
            !head.contains(OLD) && head.contains(&"*".repeat(OLD.len())),
            "a superseded declared credential must stay masked however much the cage churns: {head}"
        );
    }

    /// A declared value that was live only between two re-resolutions, with no capture filed while
    /// it was, is still masked out of an exchange that carried it and is filed after both.
    #[test]
    fn a_value_live_only_between_two_refreshes_is_masked_in_a_later_capture() {
        use crate::sandbox::proxy::{CredentialSet, Credentials};
        const MIDDLE: &str = "middle-t0ken-value-01";

        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            vec![needle("first-t0ken-value-012")],
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        for value in [MIDDLE, "third-t0ken-value-012"] {
            credentials.replace(CredentialSet {
                injections: Vec::new(),
                needles: vec![needle(value)],
            });
        }
        let mut late = Capture::new(1);
        late.req_head =
            bytes(format!("GET /v1 HTTP/1.1\r\nauthorization: Bearer {MIDDLE}\r\n\r\n").as_bytes());
        file(&ring, &credentials, late, "api.test");

        let (found, _) = ring.get(&[1]);
        let head = String::from_utf8(found[0].req_head.bytes.clone()).unwrap();
        assert!(
            !head.contains(MIDDLE),
            "a value superseded before any filing saw it must stay masked: {head}"
        );
    }

    /// A **learned** needle is a value the cage chose. The proxy remembers whatever the cage sent in
    /// an auth header so the outbound tripwire and the response mask cover it, which is a net over
    /// the cage's own traffic. It must not also be a lever on the operator's record of that traffic:
    /// a cage that seeds values of its own choosing would otherwise decide what
    /// `sbx net logs --with-headers` can no longer show, and the seeding request looks like any
    /// other authenticated one.
    ///
    /// The service the needle was learned on is the discriminant, and it is the one `scanned_for`
    /// already draws. There, the value is the app's own credential where it lives and masking it is
    /// the whole reason it is remembered. Anywhere else, the same bytes crossing are the leak the
    /// record exists to show, and a mask over them hides exactly what the reader is looking for.
    #[test]
    fn a_learned_needle_masks_the_record_of_its_own_service_only() {
        use crate::sandbox::proxy::Credentials;

        const VALUE: &str = "cage-chosen-value-0";
        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        assert!(
            credentials.observe("authorization", &format!("Bearer {VALUE}"), "api.test"),
            "a learned needle is the premise of this test"
        );
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));

        // The service it was learned on: the app's own credential, where it belongs.
        let mut own = Capture::new(1);
        own.req_head =
            bytes(format!("GET /v1 HTTP/1.1\r\nauthorization: Bearer {VALUE}\r\n\r\n").as_bytes());
        file(&ring, &credentials, own, "api.test");

        // Anywhere else: the same bytes leaving for another host is the event the record is for.
        let mut elsewhere = Capture::new(2);
        elsewhere.req_body = bytes(format!("payload={VALUE}").as_bytes());
        file(&ring, &credentials, elsewhere, "elsewhere.test");

        let (found, _) = ring.get(&[1, 2]);
        let own = String::from_utf8(found[0].req_head.bytes.clone()).unwrap();
        assert!(
            own.contains(&"*".repeat(VALUE.len())) && !own.contains(VALUE),
            "the app's own credential is masked in the record of its own service: {own}"
        );
        let elsewhere = String::from_utf8(found[1].req_body.bytes.clone()).unwrap();
        assert_eq!(
            elsewhere,
            format!("payload={VALUE}"),
            "and a cage-chosen value cannot blank itself out of the record of where it went"
        );
    }

    /// A credential re-resolved between the exchange and its filing — a `401` refresh, the ordinary
    /// case — must not leave the superseded value in the ring. Masking against the *live* needles
    /// only, the token the exchange actually carried would be the one value left unmasked, and
    /// `sbx net logs --with-headers` would print it in cleartext.
    #[test]
    fn a_superseded_credential_is_still_masked_out_of_a_capture_filed_after_the_refresh() {
        use crate::sandbox::proxy::{CredentialSet, Credentials};

        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            vec![needle("old-t0ken-value")],
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        // The upstream rejected the old value and it was re-resolved, all while the exchange
        // below was still in flight — its capture is filed only afterwards.
        credentials.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![needle("new-t0ken-value")],
        });

        let mut cap = Capture::new(1);
        cap.req_head = bytes(b"GET /v1 HTTP/1.1\r\nauthorization: Bearer old-t0ken-value\r\n\r\n");
        cap.res_body = bytes(b"retry with new-t0ken-value please");
        file(&ring, &credentials, cap, "api.example.com");

        let (found, _) = ring.get(&[1]);
        let stored = &found[0];
        let head = String::from_utf8(stored.req_head.bytes.clone()).unwrap();
        assert!(
            head.contains("Bearer ***************"),
            "the superseded value is masked at equal length, not left in the ring: {head}"
        );
        // The live value is still masked, so this cannot be satisfied by masking the wrong set, and
        // the rest of the exchange is untouched, so it cannot be satisfied by masking everything.
        let body = String::from_utf8(stored.res_body.bytes.clone()).unwrap();
        assert_eq!(body, "retry with *************** please");
        assert!(head.starts_with("GET /v1 HTTP/1.1"), "not this: {head}");
    }

    /// A credential still in use is never trimmed out of the masking set, however long the launch
    /// runs.
    ///
    /// The set is capped, and the live values are not always the last ones in it: the merge does
    /// not re-append a value already in the history, so a credential declared once and never
    /// re-resolved keeps the index it was seeded at while a refreshing token pushes the union past
    /// the ceiling. A cap that dropped from the front would then drop the static one — and the very
    /// `insert` that dropped it would file *its* capture against the trimmed set, so that one
    /// exchange would go into the ring with the key in cleartext for `sbx net logs --with-headers`
    /// to print.
    ///
    /// Checked on every round rather than at the end, because the window is one insert wide: the
    /// round after such a drop would find the value missing from the history and re-append it at
    /// the tail, which repairs the set and hides the exchange already filed.
    #[test]
    fn a_static_credential_is_never_trimmed_out_of_the_set_that_masks_its_own_capture() {
        use crate::sandbox::proxy::{CredentialSet, Credentials};

        let credentials = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            vec![needle("static-api-k3y")],
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        // Enough refreshes to carry the union past its ceiling twice over. The static credential
        // stays declared throughout — that is the point: it is live on every one of these rounds.
        for i in 0..NEEDLE_HISTORY_MAX * 2 {
            credentials.replace(CredentialSet {
                injections: Vec::new(),
                needles: vec![
                    needle("static-api-k3y"),
                    needle(&format!("rotating-t0ken-{i:04}")),
                ],
            });
            let seq = i as u64 + 1;
            let mut cap = Capture::new(seq);
            cap.req_head =
                bytes(b"GET /v1 HTTP/1.1\r\nauthorization: Bearer static-api-k3y\r\n\r\n");
            file(&ring, &credentials, cap, "api.example.com");

            let (found, _) = ring.get(&[seq]);
            let head = String::from_utf8(found[0].req_head.bytes.clone()).unwrap();
            assert!(
                !head.contains("static-api-k3y"),
                "refresh {i}: a credential still in use must not be trimmed out of the set that \
                 masks it: {head}"
            );
            assert!(head.starts_with("GET /v1 HTTP/1.1"), "not this: {head}");
        }
    }

    #[test]
    fn the_byte_budget_evicts_the_oldest_captures_and_counts_them() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        // Each capture is a third of the budget, so the fifth leaves room for only the last three.
        let chunk = vec![b'x'; CAPTURE_TOTAL_BUDGET / 3];
        for seq in 1..=5u64 {
            let mut cap = Capture::new(seq);
            cap.res_body = bytes(&chunk);
            ring.insert(cap.mask(&[], "api.example.com"));
        }
        let (found, evicted) = ring.get(&[1, 2, 3, 4, 5]);
        let kept: Vec<u64> = found.iter().map(|c| c.seq).collect();
        assert_eq!(
            kept,
            vec![3, 4, 5],
            "the oldest captures are the ones dropped"
        );
        assert_eq!(evicted, 2, "and the drop is counted, not silent");
    }

    /// An exchange filed twice is one entry, not two: a WebSocket's handshake lands at the `101` and
    /// its transcript later, and a reader must see one line with both. The byte budget has to follow
    /// the fold, or a long session's accounting drifts until it evicts captures it should have kept.
    #[test]
    fn a_second_filing_of_the_same_exchange_folds_into_the_first() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        let mut handshake = Capture::new(4);
        handshake.req_head = bytes(b"GET /chat HTTP/1.1\r\n\r\n");
        handshake.res_head = bytes(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
        ring.insert(handshake.mask(&[], "api.example.com"));

        let mut frames = Capture::new(4);
        frames.ws_up = bytes(br#"{"from":"cage"}"#);
        frames.ws_down = bytes(br#"{"from":"server"}"#);
        ring.insert(frames.mask(&[], "api.example.com"));

        let (found, _) = ring.get(&[4]);
        assert_eq!(found.len(), 1, "one entry per exchange");
        let cap = &found[0];
        assert!(
            String::from_utf8_lossy(&cap.req_head.bytes).contains("GET /chat"),
            "the handshake survives the fold"
        );
        assert_eq!(cap.ws_up.bytes, br#"{"from":"cage"}"#);
        assert_eq!(cap.ws_down.bytes, br#"{"from":"server"}"#);

        // The budget tracks the folded entry's real size, not the sum of the two filings.
        let expected: usize = cap.parts().iter().map(|(_, b)| b.bytes.len()).sum();
        assert_eq!(ring.inner.lock().unwrap().bytes, expected);
    }

    /// A later filing of a part that already had bytes REPLACES it. That is only safe because a
    /// transcript filing is always a superset of the last (the sink is snapshotted, not drained,
    /// while the tunnel is open) — pinned here so the fold's contract is explicit.
    #[test]
    fn a_later_filing_replaces_a_part_it_carries_and_leaves_the_others_alone() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        let mut first = Capture::new(1);
        first.res_head = bytes(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
        first.ws_down = CaptureBytes {
            bytes: b"partial".to_vec(),
            truncated: true,
        };
        ring.insert(first.mask(&[], "api.example.com"));

        let mut second = Capture::new(1);
        second.ws_down = bytes(b"partial-and-the-rest");
        ring.insert(second.mask(&[], "api.example.com"));

        let (found, _) = ring.get(&[1]);
        assert_eq!(found[0].ws_down.bytes, b"partial-and-the-rest");
        assert!(
            !found[0].ws_down.truncated,
            "the superseding filing brings its own truncation state"
        );
        assert!(
            !found[0].res_head.is_empty(),
            "a part the later filing did not carry is untouched"
        );
    }

    #[test]
    fn entries_stay_in_sequence_order_even_when_exchanges_finish_out_of_order() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Headers, 8));
        // A long-running exchange (seq 1) finishes after two later ones.
        for seq in [3u64, 2, 1] {
            let mut cap = Capture::new(seq);
            cap.req_head = bytes(b"GET / HTTP/1.1\r\n\r\n");
            ring.insert(cap.mask(&[], "api.example.com"));
        }
        let (found, _) = ring.get(&[1, 2, 3]);
        let order: Vec<u64> = found.iter().map(|c| c.seq).collect();
        assert_eq!(order, vec![1, 2, 3]);
    }

    /// A panic in an unrelated holder must not cost the captures already filed, nor the ability to
    /// file more. Both sides matter and for different reasons: a filing runs on the thread applying
    /// every report the proxy makes, where a panic would end the log, the counters and the live view
    /// with it, and a read runs on the control thread answering `sbx net logs --with-headers`, which
    /// would otherwise drop that socket for the rest of the launch while the captures sat in memory.
    /// See [`crate::sandbox::locks`].
    #[test]
    fn a_poisoned_capture_ring_keeps_filing_and_reading_rather_than_panicking_again() {
        let ring = std::sync::Arc::new(CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8)));
        let mut before = Capture::new(1);
        before.req_head = bytes(b"GET /one HTTP/1.1\r\n\r\n");
        ring.insert(before.mask(&[], "api.example.com"));

        // Poison the lock the only way it can be poisoned: panic on another thread while a guard on
        // it is still held, so the unwind marks it. The assertion is the fixture's own — a body
        // that released its guard before panicking would poison nothing and prove nothing.
        fn poisoning(hold_and_panic: impl FnOnce() + Send + 'static) {
            let panicked = std::thread::spawn(hold_and_panic).join();
            assert!(
                panicked.is_err(),
                "the fixture must actually poison the lock"
            );
        }
        let poisoner = std::sync::Arc::clone(&ring);
        poisoning(move || {
            let _held = locked(&poisoner.inner);
            panic!("an unrelated holder gives up mid-flight");
        });
        assert!(
            ring.inner.lock().is_err(),
            "…and the standard take must see it poisoned"
        );

        let mut after = Capture::new(2);
        after.req_body = bytes(b"after the poisoning");
        ring.insert(after.mask(&[], "api.example.com"));

        let (found, _) = ring.get(&[1, 2]);
        let seqs: Vec<u64> = found.iter().map(|c| c.seq).collect();
        assert_eq!(
            seqs,
            vec![1, 2],
            "the capture filed before the poisoning is still readable, and a later one still files"
        );
        assert_eq!(found[1].req_body.bytes, b"after the poisoning");
    }

    #[test]
    fn an_empty_capture_is_not_stored_at_all() {
        let ring = CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 8));
        ring.insert(Capture::new(7).mask(&[], "api.example.com"));
        assert!(ring.get(&[7]).0.is_empty());
    }

    #[test]
    fn headers_level_caps_bodies_at_zero_and_bodies_level_clamps_to_the_ceiling() {
        let heads = CaptureCaps::new(CaptureLevel::Headers, 64);
        assert_eq!(heads.body, 0, "the headers level never buffers a body");
        assert_eq!(heads.head, CAPTURE_HEAD_MAX);
        let big = CaptureCaps::new(CaptureLevel::Bodies, CAPTURE_BODY_KB_MAX * 8);
        assert_eq!(
            big.body,
            CAPTURE_BODY_KB_MAX as usize * 1024,
            "a config cannot ask for more than the ceiling"
        );
    }

    #[test]
    fn levels_round_trip_through_their_config_tokens() {
        for level in [
            CaptureLevel::Off,
            CaptureLevel::Headers,
            CaptureLevel::Bodies,
        ] {
            assert_eq!(CaptureLevel::parse(level.as_str()), Some(level));
        }
        assert_eq!(CaptureLevel::parse("bodys"), None);
        assert!(!CaptureLevel::Off.captures());
        assert!(CaptureLevel::Headers.captures());
        assert!(!CaptureLevel::Headers.captures_bodies());
        assert!(CaptureLevel::Bodies.captures_bodies());
    }

    #[test]
    fn parts_round_trip_through_their_wire_tokens_and_list_in_exchange_order() {
        for part in [
            CapturePart::ReqHead,
            CapturePart::Injected,
            CapturePart::ReqBody,
            CapturePart::ResHead,
            CapturePart::ResBody,
            CapturePart::WsUp,
            CapturePart::WsDown,
        ] {
            assert_eq!(CapturePart::parse(part.as_str()), Some(part));
        }
        assert_eq!(CapturePart::parse("res-trailer"), None);

        let mut cap = Capture::new(1);
        cap.req_head = bytes(b"GET / HTTP/1.1\r\n\r\n");
        cap.res_body = bytes(b"hi");
        let listed: Vec<CapturePart> = cap.parts().into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            listed,
            vec![CapturePart::ReqHead, CapturePart::ResBody],
            "empty parts are skipped and the rest stay in exchange order"
        );
    }

    #[test]
    fn a_part_truncated_at_its_cap_is_kept_even_with_no_bytes_to_show() {
        let mut cap = Capture::new(1);
        cap.res_body = CaptureBytes {
            bytes: Vec::new(),
            truncated: true,
        };
        assert!(
            !cap.is_empty(),
            "a truncation is itself a fact worth reporting"
        );
    }
}

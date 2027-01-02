//! What the proxy reports about its own work, as messages to the process that supervises it.
//!
//! The proxy runs in a process of its own ([`super::child`]), holding none of the session's shared
//! state. What it reports (a decision counted, a refusal to announce, a credential a signer
//! formed, a decision logged and what later completes it) therefore leaves it as owned values on a
//! bounded queue ([`Emitter`]), written to a socket, and one thread on the supervisor's side
//! ([`applying`]) reads them and applies them to the structures a reader consults. A test joins both
//! ends within one process, and every test that reads a count reads it through the bytes.
//!
//! **Delivery is asynchronous, and backpressure blocks.** A full queue makes the sender wait rather
//! than lose an event: the proxy's memory stays bounded, only the proxy slows down, and the
//! supervisor reads one frame at a time, each held to [`wire::MAX_FRAME`]. The queue is bounded
//! twice, in events ([`QUEUE`]) and in the bytes they own ([`QUEUE_BYTES`]), because an event can
//! carry a captured exchange. A reader that needs every event sent so far to be applied — the
//! session's end, `--net-learn`, a test reading a count — asks for it with [`Emitter::flush`].
//!
//! **A logged decision is numbered by the proxy.** The event ring numbers what it holds, and it is
//! shared with other proxies of the same session, so the number it assigns is not one the proxy can
//! know when it sends the decision. The proxy numbers its own ([`Emitter::log`]), the amendments
//! that follow — the upstream status, the capture, a secret seen in a tunnel — name that number, and
//! the applying side keeps the correspondence to the ring's. A proxy can therefore amend only the
//! events it logged itself. The time an event carries is the supervisor's, taken when it is applied.
//!
//! **The applying side reads data the proxy chose.** The proxy may be the thing an attacker
//! controls, so what arrives here is an account, not a verdict: it is bounded on arrival
//! and never trusted for more than what it says. The decisions that bind — which host the proxy may
//! reach — are taken by the supervisor itself, and so is the plane an event is recorded under: which
//! proxy this is, is not the proxy's to say.
//!
//! **A refusal is worded here, not by the proxy.** An announcement speaks in sbx's voice on the
//! operator's desktop, so a proxy that wrote its own words could tell the operator to run any
//! command at all, or attach an allow to a refusal on a security ground. The proxy reports what it
//! refused and why ([`ProxyEvent::Refusal`]), and the supervisor writes the rest
//! ([`announcement`]): the sentence comes from a closed set, the host is shown only when it is one
//! the supervisor accepts as a request's (letters, digits, `-`, `_` and `.`, or an address), and
//! the `sbx net allow` command is offered only for a host nothing allowed. What remains the
//! proxy's to say is the account itself: it can call any such host refused for want of a rule, a
//! refusal on a security ground included, and the operator is then offered the command that
//! allows that host, scoped as the supervisor scopes it.

mod wire;

use crate::notify::{Block, NotifyEvent};
use crate::sandbox::control::{
    CaptureCaps, CaptureRing, Filed, FlowRegistry, HttpVer, LogRing, LogVerdict, Masked, Plane,
    Proto, RpcKind, SecretWay, TUNNELS_KEPT,
};
use crate::sandbox::egress_stats::{EgressStats, StatKind};
use crate::sandbox::locks::locked;
use crate::sandbox::notify_sink::Notifier;
use crate::sandbox::signer_control::{SignerKind, SignerRing};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};

/// How many events may wait for the applying side before a sender waits for room.
const QUEUE: usize = 4096;

/// How many bytes the waiting events may own together before a sender waits for room. A count alone
/// stops bounding memory once an event carries a captured exchange, whose parts reach a mebibyte
/// each at the highest `capture_max_kb`. An event heavier than this on its own is queued once
/// nothing else is waiting, rather than never.
const QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// The longest host an event may name. A DNS name is at most 253 bytes; a longer one is no
/// destination the proxy can have reached, so an event naming it is dropped on arrival. A counted
/// decision and an opened flow are held to it: the [`FlowRegistry`] keeps the host of every flow it
/// lists for as long as the flow is open, so its cap on open flows bounds its memory only once each
/// host is bounded.
const MAX_HOST: usize = 253;

/// The longest text a logged decision may carry in any one field. Every such field is cut from a
/// request head the proxy read, and the largest head it reads is an HTTP/2 header list of 64 KiB,
/// so a longer field is no request the proxy can have decided and the event is dropped on arrival.
/// Not [`MAX_HOST`]: a refusal logs the host the cage *asked* for, which need not be a name at all.
const MAX_FIELD: usize = 64 * 1024;

/// The longest detail a signer's record may carry: the proxy cuts it as the record keeps it
/// ([`crate::sandbox::lens::sanitize_detail`]), at most that many characters of up to four bytes.
const MAX_SIGNER_DETAIL: usize = 4 * crate::sandbox::lens::DETAIL_MAX;

/// The most flow counts one report carries. The proxy sends a tick's counts in reports of at most
/// this many ([`super::flows::LiveFlows::report`]), so a report carrying more is none it made, and
/// it is refused while it is read: a count takes a few bytes as JSON and twenty-four once read, so
/// a frame of them would otherwise be held at several times its size.
pub(super) const MAX_FLOW_COUNTS: usize = 4096;

/// One thing the proxy did, as the supervisor learns it, with its capture as `C`: the proxy's
/// [`Masked`], or the form it crosses in ([`wire`]).
#[derive(serde::Serialize, serde::Deserialize)]
#[cfg_attr(test, derive(Clone, Debug, PartialEq))]
pub(crate) enum ProxyEvent<C = Masked> {
    /// A decision, counted for `sbx net stats`.
    Stat { host: String, kind: StatKind },
    /// A refusal to announce on the desktop, one of the network's: the destination refused, on
    /// which plane, the method asked of it where one was read, and the reason its decision is
    /// logged with. The words are the supervisor's ([`announcement`]).
    Refusal {
        proto: Proto,
        host: String,
        port: u16,
        method: Option<String>,
        reason: String,
    },
    /// A credential a signer formed, or one it would not form. `detail` is already redacted
    /// against the launch's credential needles, then cut as the record keeps it: no value a signer
    /// was handed leaves the proxy in the clear.
    Signer { kind: SignerKind, detail: String },
    /// A decision for `sbx net logs`, under the number the proxy gave it ([`Emitter::log`]).
    Logged { id: u64, entry: LogEntry },
    /// The upstream status of the exchange logged as `id`.
    Status { id: u64, status: u16 },
    /// A capture of the exchange logged as `id` is coming, so an arriving status waits for it.
    CaptureExpected { id: u64 },
    /// The exchange logged as `id` is over: what was captured of it, possibly nothing, masked by the
    /// proxy and filed once.
    CaptureFiled { id: u64, capture: C },
    /// The WebSocket logged as `id` carried more after its handshake was filed.
    CaptureGrew { id: u64, capture: C },
    /// The configured secret `name` crossed the tunnel logged as `id`, in the direction `way`.
    SecretSeen {
        id: u64,
        name: String,
        way: SecretWay,
    },
    /// The program the supervisor named as holding the connection of the exchange logged as `id`,
    /// by its executable inside the cage.
    Caller { id: u64, exe: String },
    /// The credential sbx put on the request logged as `id` was refused, and is given up.
    CredentialNotRenewed { id: u64 },
    /// A permitted tunnel opened, numbered `id` by the proxy for its later reports
    /// ([`super::flows`]).
    FlowOpened {
        id: u64,
        host: String,
        port: u16,
        proto: Proto,
    },
    /// The absolute byte totals `(id, up, down)` of the open flows that moved since their last
    /// report, at most [`MAX_FLOW_COUNTS`] of them.
    FlowCounts(#[serde(deserialize_with = "at_most_flow_counts")] Vec<(u64, u64, u64)>),
    /// The tunnel `id` closed.
    FlowClosed { id: u64 },
}

impl ProxyEvent {
    /// The bytes this event owns, what it weighs against [`QUEUE_BYTES`].
    fn weight(&self) -> usize {
        match self {
            ProxyEvent::Stat { host, .. } => host.len(),
            ProxyEvent::Refusal {
                host,
                method,
                reason,
                ..
            } => host.len() + method.as_ref().map_or(0, String::len) + reason.len(),
            ProxyEvent::Signer { detail, .. } => detail.len(),
            ProxyEvent::Logged { entry, .. } => entry.weight(),
            ProxyEvent::Status { .. }
            | ProxyEvent::CaptureExpected { .. }
            | ProxyEvent::CredentialNotRenewed { .. } => 0,
            ProxyEvent::CaptureFiled { capture, .. } | ProxyEvent::CaptureGrew { capture, .. } => {
                capture.weight()
            }
            ProxyEvent::SecretSeen { name, .. } => name.len(),
            ProxyEvent::Caller { exe, .. } => exe.len(),
            ProxyEvent::FlowOpened { host, .. } => host.len(),
            ProxyEvent::FlowCounts(moved) => std::mem::size_of_val(moved.as_slice()),
            ProxyEvent::FlowClosed { .. } => 0,
        }
    }
}

impl<C> ProxyEvent<C> {
    /// This event with its capture, if it carries one, turned into a `D` by `convert`: how the
    /// capture's bytes are taken out of the document that crosses, and put back.
    fn try_map_capture<D, E>(
        self,
        convert: impl FnOnce(C) -> Result<D, E>,
    ) -> Result<ProxyEvent<D>, E> {
        Ok(match self {
            ProxyEvent::Stat { host, kind } => ProxyEvent::Stat { host, kind },
            ProxyEvent::Refusal {
                proto,
                host,
                port,
                method,
                reason,
            } => ProxyEvent::Refusal {
                proto,
                host,
                port,
                method,
                reason,
            },
            ProxyEvent::Signer { kind, detail } => ProxyEvent::Signer { kind, detail },
            ProxyEvent::Logged { id, entry } => ProxyEvent::Logged { id, entry },
            ProxyEvent::Status { id, status } => ProxyEvent::Status { id, status },
            ProxyEvent::CaptureExpected { id } => ProxyEvent::CaptureExpected { id },
            ProxyEvent::CaptureFiled { id, capture } => ProxyEvent::CaptureFiled {
                id,
                capture: convert(capture)?,
            },
            ProxyEvent::CaptureGrew { id, capture } => ProxyEvent::CaptureGrew {
                id,
                capture: convert(capture)?,
            },
            ProxyEvent::SecretSeen { id, name, way } => ProxyEvent::SecretSeen { id, name, way },
            ProxyEvent::Caller { id, exe } => ProxyEvent::Caller { id, exe },
            ProxyEvent::CredentialNotRenewed { id } => ProxyEvent::CredentialNotRenewed { id },
            ProxyEvent::FlowOpened {
                id,
                host,
                port,
                proto,
            } => ProxyEvent::FlowOpened {
                id,
                host,
                port,
                proto,
            },
            ProxyEvent::FlowCounts(moved) => ProxyEvent::FlowCounts(moved),
            ProxyEvent::FlowClosed { id } => ProxyEvent::FlowClosed { id },
        })
    }
}

/// The counts of a [`ProxyEvent::FlowCounts`], refused at the first past [`MAX_FLOW_COUNTS`]
/// rather than once all of them are held.
fn at_most_flow_counts<'de, D>(deserializer: D) -> Result<Vec<(u64, u64, u64)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Counts;
    impl<'de> serde::de::Visitor<'de> for Counts {
        type Value = Vec<(u64, u64, u64)>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_FLOW_COUNTS} flow counts")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut counts = Vec::new();
            while let Some(count) = seq.next_element()? {
                if counts.len() == MAX_FLOW_COUNTS {
                    return Err(serde::de::Error::invalid_length(counts.len() + 1, &self));
                }
                counts.push(count);
            }
            Ok(counts)
        }
    }
    deserializer.deserialize_seq(Counts)
}

/// One decision for the live log, as the proxy composes it. What the ring adds — its own number,
/// the time, and the plane — is the supervisor's.
#[derive(serde::Serialize, serde::Deserialize)]
#[cfg_attr(test, derive(Clone, Debug, PartialEq))]
pub(crate) struct LogEntry {
    /// A denial a `mute` rule keeps out of the default view.
    pub(crate) muted: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) method: Option<String>,
    /// Already masked against the launch's credential needles.
    pub(crate) path: Option<String>,
    pub(crate) verdict: LogVerdict,
    pub(crate) reason: String,
    pub(crate) proto: Proto,
    pub(crate) http_ver: HttpVer,
    pub(crate) rpc: RpcKind,
}

impl LogEntry {
    /// The bytes this entry owns.
    fn weight(&self) -> usize {
        self.host.len()
            + self.method.as_ref().map_or(0, String::len)
            + self.path.as_ref().map_or(0, String::len)
            + self.reason.len()
    }

    /// Whether every field is one a request the proxy read can have produced.
    fn is_bounded(&self) -> bool {
        [
            Some(&self.host),
            self.method.as_ref(),
            self.path.as_ref(),
            Some(&self.reason),
        ]
        .into_iter()
        .flatten()
        .all(|field| field.len() <= MAX_FIELD)
    }
}

/// The structures the applying side writes to, each present only when the launch keeps it, and the
/// plane the logged decisions are recorded under.
pub(crate) struct Sinks {
    pub(crate) stats: Option<Arc<EgressStats>>,
    pub(crate) notifier: Option<Arc<Notifier>>,
    pub(crate) signer_log: Option<Arc<SignerRing>>,
    pub(crate) log: Option<Arc<LogRing>>,
    /// Kept only beside a `log`: a capture is filed under the number of its logged decision.
    pub(crate) capture: Option<Arc<CaptureRing>>,
    /// The tunnels open right now, for `sbx net live`.
    pub(crate) flows: Option<Arc<FlowRegistry>>,
    pub(crate) plane: Plane,
    /// The `sbx app <name>` the launch runs, which the `sbx net allow` an announcement suggests is
    /// scoped to, or `None` for a bare `sbx run`, whose suggestion writes the project's policy.
    pub(crate) app: Option<String>,
    /// The methods a rule that names none stands for in this launch
    /// ([`crate::allowlist::EgressPolicy::unscoped_methods`]), which the same suggestion reads: the
    /// supervisor's own copy, and not something the proxy reports.
    pub(crate) unscoped: crate::allowlist::Methods,
}

/// Nothing kept, under the session's own plane: what a test that attaches only some structures
/// starts from.
#[cfg(test)]
impl Default for Sinks {
    fn default() -> Self {
        Sinks {
            stats: None,
            notifier: None,
            signer_log: None,
            log: None,
            capture: None,
            flows: None,
            plane: Plane::Agent,
            app: None,
            unscoped: crate::allowlist::Methods::Unspecified,
        }
    }
}

/// How far the proxy's report has got, for [`Emitter::flush`] and [`QUEUE_BYTES`].
///
/// Its lock and the one over [`Sent`] are taken through [`locked`], which recovers from a panic
/// that poisoned them, though neither guards a record kept for a reader: they coordinate the queue.
/// Each mutation under them is one call (a counter raised or saturated, a flag set), so a panic
/// leaves them valid, and a lock that refused itself afterwards would stop every later report and
/// every flush, panicking each connection thread that reports a request.
#[derive(Default)]
struct Progress {
    state: Mutex<Applied>,
    advanced: Condvar,
}

/// What [`Progress`] guards.
#[derive(Default)]
struct Applied {
    /// The last barrier the applying side acknowledged: everything queued before it is applied.
    acked: u64,
    /// The bytes owned by events queued and not yet written to the channel.
    in_flight: usize,
    /// The channel has ended, and nothing more will be written, applied or acknowledged.
    closed: bool,
}

/// What [`Emitter::sent`] guards.
#[derive(Default)]
struct Sent {
    /// The last number given to a logged decision. Given under the lock the event is queued under,
    /// so the numbers reach the applying side in increasing order.
    logged: u64,
    /// The last barrier queued, under the same lock, so a barrier follows every event queued before
    /// it.
    barriers: u64,
}

// An event runs to a few hundred bytes against a barrier's eight, which the size lint flags. The
// queue's slots hold a whole event, and a barrier is one per flush, so a slot is the size of an
// event either way; boxing would add an allocation to every event the proxy reports for no memory
// saved. Written above the doc block rather than under it: a `//` between the `///` and the item
// severs the two.
/// What the queue carries to the thread writing the channel.
#[allow(clippy::large_enum_variant)]
enum Outgoing {
    /// An event, with the bytes it holds against [`QUEUE_BYTES`] until it is written.
    Event { event: ProxyEvent, weight: usize },
    /// A mark for [`Emitter::flush`] to wait on.
    Barrier(u64),
}

/// The proxy's end of the queue. Cheap to clone: every connection thread holds the same queue.
#[derive(Clone)]
pub(crate) struct Emitter {
    tx: SyncSender<Outgoing>,
    /// Which kinds of event the launch keeps a structure for, fixed when the queue is made, so the
    /// proxy neither composes nor queues an event nothing would apply.
    keeps: Keeps,
    sent: Arc<Mutex<Sent>>,
    progress: Arc<Progress>,
}

/// Which kinds of event a launch keeps a structure for.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(crate) struct Keeps {
    pub(crate) stats: bool,
    pub(crate) refusals: bool,
    pub(crate) signatures: bool,
    pub(crate) log: bool,
    /// The caps a capture is taken at, when the launch captures.
    pub(crate) capture: Option<CaptureCaps>,
    pub(crate) flows: bool,
}

impl Keeps {
    /// What `sinks` keeps: a capture only beside a log, since it is filed under a logged decision.
    fn of(sinks: &Sinks) -> Self {
        let log = sinks.log.is_some();
        Keeps {
            stats: sinks.stats.is_some(),
            refusals: sinks.notifier.is_some(),
            signatures: sinks.signer_log.is_some(),
            log,
            capture: sinks.capture.as_ref().filter(|_| log).map(|c| c.caps()),
            flows: sinks.flows.is_some(),
        }
    }
}

impl Emitter {
    /// Which kinds of event this launch keeps.
    pub(crate) fn keeps(&self) -> Keeps {
        self.keeps
    }

    /// Queue `event`, waiting for room when the queue is full. An event the channel can no longer
    /// carry (it has ended) has nobody left to apply it and is dropped.
    pub(crate) fn send(&self, event: ProxyEvent) {
        self.queue(event.weight(), |_| event);
    }

    /// Queue a decision for the live log, returning the number the amendments that follow name it
    /// by. Numbers start at 1 and increase with every decision this proxy logs.
    pub(crate) fn log(&self, entry: LogEntry) -> u64 {
        let mut id = 0;
        self.queue(entry.weight(), |sent| {
            sent.logged += 1;
            id = sent.logged;
            ProxyEvent::Logged { id, entry }
        });
        id
    }

    /// Queue the event `compose` builds, once `weight` bytes of room are free.
    fn queue(&self, weight: usize, compose: impl FnOnce(&mut Sent) -> ProxyEvent) {
        self.reserve(weight);
        let mut sent = locked(&self.sent);
        let event = compose(&mut sent);
        if self.tx.send(Outgoing::Event { event, weight }).is_err() {
            release(&self.progress, weight);
        }
    }

    /// Wait until `weight` more bytes fit in [`QUEUE_BYTES`], or nothing is waiting, or the channel
    /// has ended, then count them as waiting.
    fn reserve(&self, weight: usize) {
        let mut applied = locked(&self.progress.state);
        while applied.in_flight > 0
            && applied.in_flight.saturating_add(weight) > QUEUE_BYTES
            && !applied.closed
        {
            applied = self
                .progress
                .advanced
                .wait(applied)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        applied.in_flight = applied.in_flight.saturating_add(weight);
    }

    /// Wait until every event queued before this call has been applied, or until the channel has
    /// ended.
    pub(crate) fn flush(&self) {
        let barrier = {
            let mut sent = locked(&self.sent);
            sent.barriers += 1;
            if self.tx.send(Outgoing::Barrier(sent.barriers)).is_err() {
                return;
            }
            sent.barriers
        };
        let mut applied = locked(&self.progress.state);
        while applied.acked < barrier && !applied.closed {
            applied = self
                .progress
                .advanced
                .wait(applied)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Start the applying side for one proxy, returning the proxy's end of its queue. The two ends are a
/// socket pair within this process; the applying thread ends once every clone of the returned
/// [`Emitter`] is dropped, after applying what they queued.
#[cfg(test)]
pub(crate) fn spawn(sinks: Sinks) -> io::Result<Emitter> {
    Ok(start(sinks)?.0)
}

/// [`spawn`], keeping the applying thread's handle: a caller that joins it knows the structures it
/// was handed are no longer held.
#[cfg(test)]
fn start(sinks: Sinks) -> io::Result<(Emitter, std::thread::JoinHandle<()>)> {
    let (proxy, keeps, applier) = applied(sinks)?;
    Ok((emitter(proxy, keeps)?, applier))
}

/// Start the applying side for one proxy that runs apart: the proxy's end of the channel, to hand
/// over with what the launch keeps, and the applying thread, which ends once the proxy has let go
/// of its end, after applying what it wrote.
pub(crate) fn applied(
    sinks: Sinks,
) -> io::Result<(UnixStream, Keeps, std::thread::JoinHandle<()>)> {
    let keeps = Keeps::of(&sinks);
    let (proxy, supervisor) = UnixStream::pair()?;
    let applier = applying(sinks, supervisor)?;
    Ok((proxy, keeps, applier))
}

/// The proxy's end of a report written to `channel`, for a launch that keeps what `keeps` says.
///
/// Two threads serve it: one writes what the queue holds, in order, and one reads the applying
/// side's acknowledgements. Both end with the channel, the writer once every clone of the returned
/// [`Emitter`] is dropped, after writing what they queued.
pub(crate) fn emitter(channel: UnixStream, keeps: Keeps) -> io::Result<Emitter> {
    let (tx, rx) = sync_channel(QUEUE);
    let progress = Arc::new(Progress::default());
    let acks = channel.try_clone()?;
    let writing = Arc::clone(&progress);
    std::thread::Builder::new()
        .name("sbx-report".into())
        .spawn(move || write_all(&rx, channel, &writing))?;
    let acknowledged = Arc::clone(&progress);
    std::thread::Builder::new()
        .name("sbx-report-acks".into())
        .spawn(move || read_acks(acks, &acknowledged))?;
    Ok(Emitter {
        tx,
        keeps,
        sent: Arc::new(Mutex::new(Sent::default())),
        progress,
    })
}

/// Write every event the queue holds to `channel`, in the order it was queued, until every sender is
/// gone, then end the channel's writing side so the applying side finishes.
fn write_all(rx: &Receiver<Outgoing>, mut channel: UnixStream, progress: &Progress) {
    for outgoing in rx {
        let (frame, weight) = match outgoing {
            Outgoing::Event { event, weight } => (wire::Frame::Event(event), weight),
            Outgoing::Barrier(n) => (wire::Frame::Barrier(n), 0),
        };
        // An event too large to cross is one no request can have produced (see
        // [`wire::MAX_FRAME`]), and the applying side would drop it and the channel with it: it is
        // dropped here instead, and what follows it still crosses.
        let written = match wire::encode(frame) {
            Ok(Some(bytes)) => channel.write_all(&bytes).is_ok(),
            Ok(None) | Err(_) => true,
        };
        release(progress, weight);
        if !written {
            // Returning drops the queue's receiver, so a sender waiting for room is let go.
            close(progress);
            return;
        }
    }
    let _ = channel.shutdown(std::net::Shutdown::Write);
}

/// Record each barrier the applying side acknowledges, until the channel ends.
fn read_acks(mut channel: UnixStream, progress: &Progress) {
    let mut ack = [0u8; 8];
    while channel.read_exact(&mut ack).is_ok() {
        {
            let mut applied = locked(&progress.state);
            applied.acked = applied.acked.max(u64::from_le_bytes(ack));
        }
        progress.advanced.notify_all();
    }
    close(progress);
}

/// Count `weight` bytes as no longer waiting.
fn release(progress: &Progress, weight: usize) {
    {
        let mut applied = locked(&progress.state);
        applied.in_flight = applied.in_flight.saturating_sub(weight);
    }
    progress.advanced.notify_all();
}

/// Mark the channel ended, so no sender or `flush` waits on it any more.
fn close(progress: &Progress) {
    locked(&progress.state).closed = true;
    progress.advanced.notify_all();
}

/// Apply what a proxy reports on `channel` to `sinks`, on a thread of its own.
///
/// The thread ends with the channel: when the proxy's end has written its last event, or at the
/// first frame that cannot be read, since past it there is no telling where the next one starts.
pub(crate) fn applying(
    sinks: Sinks,
    channel: UnixStream,
) -> io::Result<std::thread::JoinHandle<()>> {
    let acks = channel.try_clone()?;
    std::thread::Builder::new()
        .name("sbx-apply".into())
        .spawn(move || apply_all(channel, acks, Applier::new(sinks)))
}

/// Apply every frame until the channel ends, acknowledging each barrier once everything before it
/// is applied.
fn apply_all(channel: UnixStream, mut acks: UnixStream, mut applier: Applier) {
    let mut frames = io::BufReader::new(channel);
    while let Ok(Some(frame)) = wire::read(&mut frames) {
        match frame {
            wire::Frame::Event(event) => applier.apply(event),
            wire::Frame::Barrier(n) => {
                if acks.write_all(&n.to_le_bytes()).is_err() {
                    return;
                }
            }
        }
    }
}

/// The applying side of one proxy: the structures it writes to, and the correspondence between the
/// numbers the proxy gave its logged decisions and the ones the ring gave them.
struct Applier {
    sinks: Sinks,
    /// Every logged decision an amendment can still reach, in increasing order of the proxy's
    /// number. Bounded by the ring's capacity, and exactly: the entries hold only decisions the ring
    /// keeps in its main view, which it evicts oldest first, so once more than its capacity of them
    /// are newer an entry names an event the ring no longer holds. A muted denial has no entry,
    /// since nothing amends it.
    ids: VecDeque<Numbered>,
    /// The WebSockets `ids` let go of, in the same order: a secret can be seen crossing one for as
    /// long as it is open, and the ring keeps as many ([`TUNNELS_KEPT`]) to put them back for it.
    tunnels: VecDeque<Numbered>,
    /// Whether a sighting the ring could not show has been said. Once is enough: what a proxy
    /// reports is its own to repeat, and this line goes to the session's standard error.
    said_unlisted: bool,
    /// The highest number a logged decision has arrived with. A decision arriving with one no
    /// higher is recorded but gets no entry, so the order the lookup relies on holds whatever the
    /// proxy sends.
    last_id: u64,
}

/// One logged decision under both its numbers: the proxy's, and where the ring filed it.
struct Numbered {
    id: u64,
    filed: Filed,
    /// Whether it opened a WebSocket.
    tunnel: bool,
}

/// Where in `held` the decision the proxy numbered `id` is.
fn position(held: &VecDeque<Numbered>, id: u64) -> Option<usize> {
    held.binary_search_by_key(&id, |entry| entry.id).ok()
}

impl Applier {
    fn new(sinks: Sinks) -> Self {
        Applier {
            sinks,
            ids: VecDeque::new(),
            tunnels: VecDeque::new(),
            said_unlisted: false,
            last_id: 0,
        }
    }

    /// The ring's number for the decision the proxy numbered `id`, while the ring may still hold it:
    /// one of its last, or a WebSocket it took back in.
    fn seq(&self, id: u64) -> Option<u64> {
        let last = position(&self.ids, id).map(|at| self.ids[at].filed);
        let back = || {
            let filed = self.tunnels[position(&self.tunnels, id)?].filed;
            filed.is_back().then_some(filed)
        };
        last.or_else(back).map(|filed| filed.seq)
    }

    /// Note on `log` that the secret `name` was seen crossing the tunnel the proxy numbered `id`,
    /// and say it on standard error when the log can no longer show it.
    fn sighted(&mut self, log: &LogRing, id: u64, name: &str, way: SecretWay) {
        let shown = [&mut self.ids, &mut self.tunnels]
            .into_iter()
            .find_map(|held| position(held, id).map(|at| &mut held[at].filed))
            .is_some_and(|filed| {
                let was = filed.seq;
                let shown = log.secret_seen(filed, name, way);
                if let Some(ring) = &self.sinks.capture
                    && filed.seq != was
                {
                    ring.follow(was, filed.seq);
                }
                shown
            });
        if !shown && !std::mem::replace(&mut self.said_unlisted, true) {
            crate::diag::warn(&unlisted_sighting(name));
        }
    }

    /// File `capture` for the decision the ring numbered `seq`, if the launch captures and the
    /// capture is one the proxy can have taken. Reports whether it was filed.
    fn file(&self, seq: u64, capture: Masked) -> bool {
        let Some(ring) = &self.sinks.capture else {
            return false;
        };
        // Each part is cut at its cap before it is sent, and the injected header names are bounded
        // like any logged field; a part past what the proxy can have taken is refused whole.
        if capture.is_empty() || !capture.fits(ring.caps(), MAX_FIELD) {
            return false;
        }
        ring.insert(capture.filed_as(seq));
        true
    }

    /// Apply one event to the structure it concerns, if the launch keeps that structure.
    fn apply(&mut self, event: ProxyEvent) {
        let sinks = &self.sinks;
        match event {
            ProxyEvent::Stat { host, kind } => {
                if let Some(stats) = &sinks.stats
                    && host.len() <= MAX_HOST
                {
                    stats.record(&host, kind);
                }
            }
            ProxyEvent::Refusal {
                proto,
                host,
                port,
                method,
                reason,
            } => {
                if let Some(notifier) = &sinks.notifier
                    && host.len() <= MAX_FIELD
                    && method.as_ref().is_none_or(|m| m.len() <= MAX_FIELD)
                    && reason.len() <= MAX_FIELD
                    && let Some(block) =
                        announcement(proto, &host, port, method.as_deref(), &reason, sinks)
                {
                    notifier.block(block);
                }
            }
            ProxyEvent::Signer { kind, detail } => {
                if let Some(ring) = &sinks.signer_log
                    && detail.len() <= MAX_SIGNER_DETAIL
                {
                    ring.push_detail(kind, &detail);
                }
            }
            ProxyEvent::Logged { id, entry } => {
                let Some(log) = &sinks.log else {
                    return;
                };
                if !entry.is_bounded() {
                    return;
                }
                let seq = log.push(
                    entry.muted,
                    &entry.host,
                    entry.port,
                    entry.method.as_deref(),
                    entry.path.as_deref(),
                    entry.verdict,
                    &entry.reason,
                    entry.proto,
                    entry.http_ver,
                    entry.rpc,
                    sinks.plane,
                );
                if id <= self.last_id {
                    return;
                }
                self.last_id = id;
                if !entry.muted {
                    self.ids.push_back(Numbered {
                        id,
                        filed: Filed::under(seq),
                        tunnel: entry.method.as_deref() == Some("WS")
                            && entry.verdict == LogVerdict::Allow,
                    });
                    while self.ids.len() > log.cap() {
                        let gone = self.ids.pop_front();
                        self.tunnels.extend(gone.filter(|entry| entry.tunnel));
                    }
                    while self.tunnels.len() > TUNNELS_KEPT {
                        self.tunnels.pop_front();
                    }
                }
            }
            ProxyEvent::Status { id, status } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id)) {
                    log.set_status(seq, status);
                }
            }
            ProxyEvent::CaptureExpected { id } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id)) {
                    log.expect_capture(seq);
                }
            }
            ProxyEvent::CaptureFiled { id, capture } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id)) {
                    // Settled whether or not anything was filed: a status that arrived while the
                    // capture was pending is held back until now, and would otherwise never show.
                    let filed = self.file(seq, capture);
                    log.capture_settled(seq, filed);
                }
            }
            ProxyEvent::CaptureGrew { id, capture } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id))
                    && self.file(seq, capture)
                {
                    log.capture_grew(seq);
                }
            }
            ProxyEvent::SecretSeen { id, name, way } => {
                if let Some(log) = sinks.log.clone()
                    && name.len() <= MAX_FIELD
                {
                    self.sighted(&log, id, &name, way);
                }
            }
            ProxyEvent::Caller { id, exe } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id))
                    && exe.len() <= MAX_FIELD
                {
                    log.set_caller(seq, &exe);
                }
            }
            ProxyEvent::CredentialNotRenewed { id } => {
                if let (Some(log), Some(seq)) = (&sinks.log, self.seq(id)) {
                    log.credential_not_renewed(seq);
                }
            }
            // One registry serves one proxy, so the proxy's own numbers key it: a proxy can open,
            // count and close only flows in its own view.
            ProxyEvent::FlowOpened {
                id,
                host,
                port,
                proto,
            } => {
                if let Some(flows) = &sinks.flows
                    && host.len() <= MAX_HOST
                {
                    flows.open(id, &host, port, proto);
                }
            }
            ProxyEvent::FlowCounts(moved) => {
                if let Some(flows) = &sinks.flows {
                    for (id, up, down) in moved {
                        flows.count(id, up, down);
                    }
                }
            }
            ProxyEvent::FlowClosed { id } => {
                if let Some(flows) = &sinks.flows {
                    flows.close(id);
                }
            }
        }
    }
}

/// What is said of a secret seen crossing a WebSocket the log no longer finds: `name`, held to what
/// a line may carry like every field the proxy reports.
fn unlisted_sighting(name: &str) -> String {
    format!(
        "the secret `{}` was seen crossing a WebSocket that `sbx net logs` no longer lists; another \
         one is not announced here",
        crate::sandbox::sanitize(name)
    )
}

/// The announcement of a refusal the proxy reported: a `method` request to `host` and `port`
/// refused on the plane `proto`, for the `reason` its decision is logged with, in the launch
/// `sinks` belongs to. `None` for a host the supervisor does not accept, which is not announced.
///
/// Every word is the supervisor's, and the lens is the network's: which lens refused is no more the
/// proxy's to say than the plane its decisions are recorded under. The sentence is the one
/// [`reason_in_words`] keeps for the reason. The host is the one part of the toast the proxy
/// supplies, in the summary and in the command, so it is shown only when it is a host the
/// supervisor accepts ([`crate::allowlist::is_request_host`]): letters, digits, `-`, `_` and `.`,
/// or an address, with nothing in it that means anything to a shell or to a notification's
/// markup, and no room for a sentence. Every refusal an honest proxy reports names such a host,
/// taken from a request's authority by the parsers that require one, except the connection cap,
/// which is refused before any request is read and names no host at all; that one is shown as
/// `a connection`.
///
/// The command that would allow the host is offered only where allowing is a sound suggestion, a
/// host nothing allowed (`denied-default`), and where a rule can, and spelled by the
/// [`super::allow_command`] the refusal bodies use, so the toast and the body never tell the user
/// to run different commands. The method picks among the rules that function writes, and no part of
/// it is shown.
fn announcement(
    proto: Proto,
    host: &str,
    port: u16,
    method: Option<&str>,
    reason: &str,
    sinks: &Sinks,
) -> Option<Block> {
    let named = crate::allowlist::is_request_host(host);
    if !named && !host.is_empty() {
        return None;
    }
    // Only a host that nothing allowed gets a copy-paste `sbx net allow`. A request stopped by an
    // explicit deny rule, or by a security guard (a credential on its way out, an SSRF target), must
    // never carry one: telling the user to allow a credential leak would be actively harmful advice,
    // and re-allowing what they deliberately denied is not the fix either.
    let fix = (named && reason == "denied-default").then(|| {
        super::allow_command(
            sinks.app.as_deref(),
            &sinks.unscoped,
            proto,
            host,
            port,
            method,
        )
    });
    Some(Block {
        event: NotifyEvent::Network,
        subject: if named {
            format!("{host}:{port}")
        } else {
            "a connection".to_string()
        },
        reason: reason.to_string(),
        detail: reason_in_words(reason).to_string(),
        fix: fix.flatten().unwrap_or_default(),
    })
}

/// One sentence explaining the reason logged with a request to a person: the one a notification is
/// for, or the one who asks the web console about a line of the log.
///
/// The reasons are the stable tokens the refusal bodies and `sbx net logs` already use, so a
/// notification and the log line for the same request name the same thing. Those of a request the
/// rules let through and that failed on its way are here as well. Pure, and total: an
/// unrecognized token still yields a usable sentence rather than an empty body, which is what keeps
/// a refusal category added later from silently announcing nothing, and what keeps a token a proxy
/// made up from reaching the desktop as anything but this fallback.
pub(crate) fn reason_in_words(reason: &str) -> &'static str {
    match reason {
        "denied-default" => "no rule in the network policy allows this host",
        "denied-by-rule" => "an explicit deny rule in the network policy blocked it",
        "denied-method" => "the host is allowed, but not for this HTTP method",
        "asked-denied" => "the live decision was `deny`, or the ask timed out",
        "asked-abandoned" => {
            "the program that made the request had stopped waiting by the time it was allowed, so \
             it was not sent"
        }
        "outbound-secret" => {
            "the request was carrying a configured secret out of the cage (credential leak refused)"
        }
        "ssrf-blocked" => "the target resolves to a private or link-local address",
        "host-mismatch" => "the request's `Host` did not match the host it was tunnelled to",
        "splice-cap" => "too many raw tunnels are already open for this session",
        "ws-injection-refused" => "a credential cannot be injected into a WebSocket upgrade",
        "http2-ask-unsupported" => "an HTTP/2 host cannot be decided interactively",
        "supervisor-denied" => {
            "the supervisor's copy of the network policy refused it while a session rule changed"
        }
        "supervisor-busy" => "the supervisor was already opening as many connections as it opens",
        "connection-cap" => {
            "the proxy was already serving as many connections as `[network] max_connections` allows"
        }
        "body-buffer-cap" => {
            "the proxy was already holding as much request-body data as it holds at once, so the \
             request was not sent"
        }
        "signer-refused" => "a signer plugin did not sign the request, so it was not sent",
        "signer-body-too-large" => {
            "the body is above the ceiling for one a signer is told the digest of \
             (`[network] body_max_mb` moves it)"
        }
        "bad-request:head" => {
            "no request could be read: its head was cut short, too long or malformed, or the program \
             refused the certificate sbx presents"
        }
        _ if reason == "bad-request" || reason.starts_with("bad-request:") => {
            "the request could not be forwarded as it was written"
        }
        "http2-handshake" => {
            "the program and sbx agreed on no HTTP/2 connection: it speaks only HTTP/1.1, refused \
             the certificate sbx presents, or stopped answering"
        }
        "http2-required" => {
            "the program did not ask for HTTP/2, the only version `[network] http2` lets it reach \
             this host with"
        }
        "http2-stream-cap" => {
            "the program already had as many requests open on this HTTP/2 connection as the proxy \
             serves at once"
        }
        "by-mismatch" => "the destination is held for named programs, and another one asked for it",
        "ip-literal" => "the target is an address with no name, which only a `tcp://` rule opens",
        "method-not-allowed" => "the request names no destination the proxy can forward it to",
        "dns-bypassed" => "the target is an address the sandbox was given no name for",
        "dns-failure" => "the name of the host did not resolve",
        "upstream-unreachable" => "no connection to the host could be made",
        "upstream-cert-rejected" => {
            "the TLS handshake with the host failed, or its certificate is not valid"
        }
        "upstream-http2-unsupported" => {
            "the host does not speak HTTP/2, which `[network] http2` asks for"
        }
        "upstream-closed" => "the host closed the connection before it answered",
        "upstream-not-websocket" => "the host answered with no WebSocket where one was asked for",
        "upstream-head-too-large" => "the head of the host's answer is longer than the proxy reads",
        "interim-head-cap" => "the host sent more interim answers than the proxy relays",
        "injected-header-invalid" => "a header sbx was adding could not be one",
        _ => "the network policy refused it",
    }
}

/// [`spawn`] with the applying thread's handle, for a test that must know the structures it handed
/// over are released: join the handle once every clone of the reporter is dropped.
#[cfg(test)]
pub(crate) fn spawn_joinable(sinks: Sinks) -> (Emitter, std::thread::JoinHandle<()>) {
    start(sinks).unwrap()
}

/// An applying side that keeps only decision counters, for the tests of the paths that count.
#[cfg(test)]
pub(crate) fn for_stats(stats: Arc<EgressStats>) -> Emitter {
    spawn(Sinks {
        stats: Some(stats),
        ..Sinks::default()
    })
    .unwrap()
}

/// An applying side that keeps the live log, and the decision counters when `stats` is given, for
/// the tests that read what a request logged.
#[cfg(test)]
pub(crate) fn for_log(log: Arc<LogRing>, stats: Option<Arc<EgressStats>>) -> Emitter {
    spawn(Sinks {
        stats,
        log: Some(log),
        ..Sinks::default()
    })
    .unwrap()
}

/// An applying side that keeps the live log and files captures into `store`, for the tests that
/// read what an exchange carried.
#[cfg(test)]
pub(crate) fn for_capture(log: Arc<LogRing>, store: Arc<CaptureRing>) -> Emitter {
    spawn(Sinks {
        log: Some(log),
        capture: Some(store),
        ..Sinks::default()
    })
    .unwrap()
}

/// What `reporting` sent through the reporter of a proxy whose launch keeps the live flows alone,
/// read back off the channel: for a test of what is reported, where the applying side shows only
/// what it makes of it.
#[cfg(test)]
pub(crate) fn sent_by(reporting: impl FnOnce(Emitter)) -> Vec<ProxyEvent> {
    let (proxy, mut supervisor) = UnixStream::pair().unwrap();
    let keeps = Keeps::of(&Sinks {
        flows: Some(Arc::new(FlowRegistry::new())),
        ..Sinks::default()
    });
    reporting(emitter(proxy, keeps).unwrap());
    let wait = std::time::Duration::from_secs(30);
    supervisor.set_read_timeout(Some(wait)).unwrap();
    let mut sent = Vec::new();
    while let Some(frame) = wire::read(&mut supervisor).expect("the channel ends with its reporter")
    {
        if let wire::Frame::Event(event) = frame {
            sent.push(event);
        }
    }
    sent
}

/// Waits, when dropped, for every event the held reporter queued to be applied — for a test helper
/// that drives a request through a proxy it hands away, so the caller reads settled counts.
#[cfg(test)]
pub(crate) struct Settle(pub(crate) Option<Emitter>);

#[cfg(test)]
impl Drop for Settle {
    fn drop(&mut self) {
        if let Some(events) = &self.0 {
            events.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::control::{
        Amended, CAPTURE_PARTS, Capture, CaptureBytes, CaptureLevel, Kept, LOG_RING_CAP,
    };
    use crate::sandbox::signer_control::SIGNER_RING_CAP;
    use crate::testutil::{TmpDir, Trickle, joined};
    use proptest::prelude::{Just, Strategy, any, prop_oneof};
    use proptest::sample::{Index, select};

    fn stats(dir: &TmpDir) -> Arc<EgressStats> {
        Arc::new(EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ))
    }

    fn entry(host: &str, verdict: LogVerdict, muted: bool) -> LogEntry {
        LogEntry {
            muted,
            host: host.into(),
            port: 443,
            method: Some("GET".into()),
            path: Some("/".into()),
            verdict,
            reason: "allowed".into(),
            proto: Proto::Https,
            http_ver: HttpVer::H1,
            rpc: RpcKind::None,
        }
    }

    /// What was queued before a `flush` is applied when it returns, whichever structure it goes
    /// to: the proxy reports asynchronously, and a reader that asks for settled counts gets them.
    #[test]
    fn a_flush_returns_once_everything_queued_before_it_is_applied() {
        let dir = TmpDir::new();
        let counts = stats(&dir);
        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = spawn(Sinks {
            stats: Some(Arc::clone(&counts)),
            signer_log: Some(Arc::clone(&ring)),
            ..Sinks::default()
        })
        .unwrap();
        for _ in 0..500 {
            events.send(ProxyEvent::Stat {
                host: "api.example.com".into(),
                kind: StatKind::Allow,
            });
        }
        events.send(ProxyEvent::Signer {
            kind: SignerKind::Sign,
            detail: "demo: GET api.example.com/ set Authorization".into(),
        });
        events.flush();
        assert_eq!(counts.snapshot()["api.example.com"].allow, 500);
        assert_eq!(ring.snapshot(None).events.len(), 1);
    }

    /// The reporter says which structures the launch keeps, so the proxy composes no event nothing
    /// would apply. A capture is kept only beside a log, since it is filed under a logged decision.
    #[test]
    fn the_reporter_names_what_the_launch_keeps() {
        let dir = TmpDir::new();
        let only_stats = spawn(Sinks {
            stats: Some(stats(&dir)),
            ..Sinks::default()
        })
        .unwrap();
        let keeps = only_stats.keeps();
        assert!(keeps.stats && !keeps.refusals && !keeps.signatures && !keeps.log);
        let none = spawn(Sinks::default()).unwrap().keeps();
        assert!(!none.stats && !none.refusals && !none.signatures && !none.log);

        let caps = CaptureCaps::new(CaptureLevel::Headers, 8);
        let capture = || Some(Arc::new(CaptureRing::new(caps)));
        let unlogged = spawn(Sinks {
            capture: capture(),
            ..Sinks::default()
        })
        .unwrap();
        assert!(unlogged.keeps().capture.is_none());
        let logged = spawn(Sinks {
            log: Some(Arc::new(LogRing::new(LOG_RING_CAP))),
            capture: capture(),
            ..Sinks::default()
        })
        .unwrap();
        assert_eq!(logged.keeps().capture, Some(caps));
    }

    /// A host no proxy could have reached is not counted: what arrives here is the proxy's account,
    /// bounded on arrival.
    #[test]
    fn a_host_longer_than_any_name_is_not_counted() {
        let dir = TmpDir::new();
        let counts = stats(&dir);
        let events = for_stats(Arc::clone(&counts));
        events.send(ProxyEvent::Stat {
            host: "a".repeat(MAX_HOST + 1),
            kind: StatKind::Deny,
        });
        events.send(ProxyEvent::Stat {
            host: "b".repeat(MAX_HOST),
            kind: StatKind::Deny,
        });
        events.flush();
        let snap = counts.snapshot();
        assert_eq!(snap.len(), 1, "{:?}", snap.keys().collect::<Vec<_>>());
        assert!(snap.contains_key(&"b".repeat(MAX_HOST)));
    }

    /// A flow opened to a host longer than any name is not listed: the proxy opens one only for a
    /// tunnel the supervisor dialled, to a host it resolved, and the registry keeps each host it
    /// lists for as long as the flow is open.
    #[test]
    fn a_flow_to_a_host_longer_than_any_name_is_not_listed() {
        let registry = Arc::new(FlowRegistry::new());
        let events = spawn(Sinks {
            flows: Some(Arc::clone(&registry)),
            ..Sinks::default()
        })
        .unwrap();
        for (id, host) in [(1, "a".repeat(MAX_HOST + 1)), (2, "b".repeat(MAX_HOST))] {
            events.send(ProxyEvent::FlowOpened {
                id,
                host,
                port: 443,
                proto: Proto::Https,
            });
        }
        events.flush();
        let hosts: Vec<String> = registry.snapshot().into_iter().map(|f| f.host).collect();
        assert_eq!(hosts, ["b".repeat(MAX_HOST)]);
    }

    /// A `flush` never waits on an applying side that has ended: the channel is then closed, and
    /// nothing sent to it can be applied any more.
    #[test]
    fn a_flush_does_not_wait_on_an_applying_side_that_has_ended() {
        let (proxy, supervisor) = UnixStream::pair().unwrap();
        let mut unreadable = proxy.try_clone().unwrap();
        let events = emitter(proxy, Keeps::of(&Sinks::default())).unwrap();
        let applier = applying(Sinks::default(), supervisor).unwrap();
        // A frame claiming more pieces than any event carries: the applying side stops at it.
        unreadable.write_all(&[0, 0, 0, 0, 0xff, 0, 0, 0]).unwrap();
        joined(applier);
        let (done, returned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            events.send(ProxyEvent::Stat {
                host: "api.example.com".into(),
                kind: StatKind::Allow,
            });
            events.flush();
            let _ = done.send(());
        });
        returned
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the flush returned");
    }

    /// An amendment reaches the event the proxy numbered, even when the ring numbers it otherwise:
    /// the ring is shared with the session's other proxies, whose events take numbers in between.
    #[test]
    fn an_amendment_reaches_the_event_its_proxy_numbered_in_a_shared_ring() {
        let ring = Arc::new(LogRing::new(LOG_RING_CAP));
        let agent = for_log(Arc::clone(&ring), None);
        let task = spawn(Sinks {
            log: Some(Arc::clone(&ring)),
            plane: Plane::Task,
            ..Sinks::default()
        })
        .unwrap();
        let first = task.log(entry("task.example.com", LogVerdict::Allow, false));
        task.flush();
        let mine = agent.log(entry("api.example.com", LogVerdict::Allow, false));
        assert_eq!(
            (first, mine),
            (1, 1),
            "each proxy numbers its own decisions"
        );
        agent.send(ProxyEvent::Status {
            id: mine,
            status: 204,
        });
        agent.flush();

        let events = ring.snapshot(None, None, false).events;
        let find = |host: &str| events.iter().find(|e| e.host == host).unwrap();
        assert_eq!(find("api.example.com").status, Some(204));
        assert_eq!(find("api.example.com").plane, Plane::Agent);
        assert_eq!(
            find("task.example.com").status,
            None,
            "never the other proxy's"
        );
        assert_eq!(find("task.example.com").plane, Plane::Task);
    }

    /// A capture is filed under the ring's number for its decision, which is the number a reader
    /// asks the capture store for, and it releases the status that waited for it.
    #[test]
    fn a_capture_is_filed_under_the_rings_number_and_releases_the_status() {
        let ring = Arc::new(LogRing::new(LOG_RING_CAP));
        let store = Arc::new(CaptureRing::new(CaptureCaps::new(CaptureLevel::Headers, 8)));
        // The ring already holds another proxy's decision, so the two numbers differ.
        ring.push(
            false,
            "other.example.com",
            443,
            None,
            None,
            LogVerdict::Deny,
            "denied-default",
            Proto::Https,
            HttpVer::Unknown,
            RpcKind::None,
            Plane::Task,
        );
        let events = spawn(Sinks {
            log: Some(Arc::clone(&ring)),
            capture: Some(Arc::clone(&store)),
            ..Sinks::default()
        })
        .unwrap();
        let id = events.log(entry("api.example.com", LogVerdict::Allow, false));
        events.send(ProxyEvent::CaptureExpected { id });
        events.send(ProxyEvent::Status { id, status: 200 });
        events.flush();
        let pending = ring.snapshot(Some(2), Some(Amended::Any(0)), false);
        assert!(
            pending.events.is_empty(),
            "the status waits for the capture"
        );

        let mut capture = crate::sandbox::control::Capture::new(id);
        capture.req_head = CaptureBytes {
            bytes: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            truncated: false,
        };
        events.send(ProxyEvent::CaptureFiled {
            id,
            capture: capture.mask(&[], "api.example.com"),
        });
        events.flush();
        let (found, _) = store.get(&[2]);
        assert_eq!(found.len(), 1, "filed under the ring's number");
        let released = ring.snapshot(Some(2), Some(Amended::Any(0)), false).events;
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].status, Some(200));
    }

    /// The most bytes a capture at `caps` can carry in each part, in [`Masked::into_parts`] order,
    /// with the response's head and body splitting their shared buffer at the head cap.
    fn part_caps(caps: CaptureCaps) -> [usize; CAPTURE_PARTS] {
        [
            caps.head, MAX_FIELD, caps.body, caps.head, caps.body, caps.body, caps.body,
        ]
    }

    /// A capture for `id` whose parts hold `sizes` bytes each.
    fn sized(id: u64, sizes: [usize; CAPTURE_PARTS]) -> Masked {
        Masked::received(
            id,
            sizes.map(|n| CaptureBytes {
                bytes: vec![b'x'; n],
                truncated: false,
            }),
        )
    }

    /// What the ring holds for its first event, in bytes.
    fn held(store: &CaptureRing) -> usize {
        store.get(&[1]).0.iter().map(|c| c.weight()).sum()
    }

    /// A capture with every part at the most the proxy can take is filed, and so is a response that
    /// is all head, which fills the response's shared buffer with no body.
    #[test]
    fn a_capture_at_every_cap_is_filed() {
        for level in [CaptureLevel::Headers, CaptureLevel::Bodies] {
            let store = Arc::new(CaptureRing::new(CaptureCaps::new(level, 8)));
            let caps = store.caps();
            let mut all_head = part_caps(caps);
            all_head[3] = caps.head + caps.body;
            all_head[4] = 0;
            for sizes in [part_caps(caps), all_head] {
                let store = Arc::new(CaptureRing::new(caps));
                let events = for_capture(Arc::new(LogRing::new(LOG_RING_CAP)), Arc::clone(&store));
                let id = events.log(entry("api.example.com", LogVerdict::Allow, false));
                events.send(ProxyEvent::CaptureFiled {
                    id,
                    capture: sized(id, sizes),
                });
                events.flush();
                assert_eq!(
                    held(&store),
                    sizes.iter().sum::<usize>(),
                    "{level:?} {sizes:?}"
                );
            }
        }
    }

    /// One part a byte past its own cap is refused even though the filing as a whole fits, so
    /// filings of one exchange that each carry a different part fold into an entry bounded by the
    /// parts' caps, not by as many whole captures as there are filings.
    #[test]
    fn a_part_over_its_own_cap_is_refused_and_folded_filings_hold_each_part_once() {
        let caps = CaptureCaps::new(CaptureLevel::Bodies, 8);
        let mut over = Vec::new();
        for part in 0..CAPTURE_PARTS {
            let mut sizes = [0; CAPTURE_PARTS];
            sizes[part] = part_caps(caps)[part] + 1;
            if part == 3 {
                // The response head alone may take the whole shared buffer.
                sizes[part] += caps.body;
            }
            over.push(sizes);
        }
        let mut both = part_caps(caps);
        both[3] = caps.head + 1;
        over.push(both);
        for sizes in over {
            let store = Arc::new(CaptureRing::new(caps));
            let events = for_capture(Arc::new(LogRing::new(LOG_RING_CAP)), Arc::clone(&store));
            let id = events.log(entry("api.example.com", LogVerdict::Allow, false));
            events.send(ProxyEvent::CaptureGrew {
                id,
                capture: sized(id, sizes),
            });
            events.flush();
            assert_eq!(held(&store), 0, "{sizes:?} must be refused");
        }

        let store = Arc::new(CaptureRing::new(caps));
        let events = for_capture(Arc::new(LogRing::new(LOG_RING_CAP)), Arc::clone(&store));
        let id = events.log(entry("api.example.com", LogVerdict::Allow, false));
        // Filed one part at a time, each at its own cap, the response's head and body apart: the
        // entry they fold into holds each part once, and a part filed again replaces its copy.
        let mut filings: Vec<[usize; CAPTURE_PARTS]> = (0..CAPTURE_PARTS)
            .map(|part| {
                let mut sizes = [0; CAPTURE_PARTS];
                sizes[part] = part_caps(caps)[part];
                sizes
            })
            .collect();
        filings[3][3] = caps.head + caps.body;
        filings.push(filings[0]);
        for sizes in filings {
            events.send(ProxyEvent::CaptureGrew {
                id,
                capture: sized(id, sizes),
            });
        }
        events.flush();
        assert_eq!(held(&store), 2 * caps.head + 5 * caps.body + MAX_FIELD);
    }

    /// An amendment naming a number the proxy never logged, or one past what the ring still holds,
    /// changes nothing: the correspondence is bounded like the ring, and a late status is ignored as
    /// the ring already ignores one for an evicted event.
    #[test]
    fn an_amendment_for_an_unknown_or_evicted_number_changes_nothing() {
        let ring = Arc::new(LogRing::new(2));
        let events = for_log(Arc::clone(&ring), None);
        let oldest = events.log(entry("a.example.com", LogVerdict::Allow, false));
        for host in ["b.example.com", "c.example.com"] {
            events.log(entry(host, LogVerdict::Allow, false));
        }
        events.send(ProxyEvent::Status {
            id: oldest,
            status: 200,
        });
        events.send(ProxyEvent::Status {
            id: 99,
            status: 200,
        });
        events.flush();
        let applied = ring.snapshot(None, None, false).events;
        assert!(applied.iter().all(|e| e.status.is_none()), "{applied:?}");
    }

    /// A secret seen crossing a WebSocket is shown however long ago the tunnel opened: its number
    /// outlasts its event in the ring, through what another proxy logs there as well, and a second
    /// sighting finds the event where the first one put it back.
    #[test]
    fn a_sighting_finds_a_tunnel_opened_long_before() {
        let ring = Arc::new(LogRing::new(2));
        let task = for_log(Arc::clone(&ring), None);
        task.log(entry("task.example.com", LogVerdict::Allow, false));
        task.flush();
        let events = for_log(Arc::clone(&ring), None);
        let mut opening = entry("ws.example.com", LogVerdict::Allow, false);
        opening.method = Some("WS".into());
        let tunnel = events.log(opening);
        for n in 0..5 {
            events.log(entry(
                &format!("h{n}.example.com"),
                LogVerdict::Allow,
                false,
            ));
        }
        for way in [SecretWay::Out, SecretWay::Back] {
            events.send(ProxyEvent::SecretSeen {
                id: tunnel,
                name: "API_TOKEN".into(),
                way,
            });
        }
        // What comes later for the exchange finds it there too.
        events.send(ProxyEvent::Status {
            id: tunnel,
            status: 101,
        });
        events.flush();
        let shown = ring.snapshot(None, None, false).events;
        assert_eq!(shown[1].status, Some(101));
        let ways: Vec<(&str, Vec<SecretWay>)> = shown
            .iter()
            .map(|e| {
                (
                    e.host.as_str(),
                    e.secrets_seen.iter().map(|s| s.way).collect(),
                )
            })
            .collect();
        assert_eq!(
            ways,
            [
                ("h4.example.com", vec![]),
                ("ws.example.com", vec![SecretWay::Out, SecretWay::Back]),
            ]
        );
    }

    /// A tunnel put back in the log keeps its traffic: what was captured of it before is found under
    /// its new line, and what is captured of it later joins it there.
    #[test]
    fn a_tunnel_put_back_in_the_log_keeps_its_traffic() {
        let ring = Arc::new(LogRing::new(2));
        let store = Arc::new(CaptureRing::new(CaptureCaps::new(CaptureLevel::Bodies, 64)));
        let events = for_capture(Arc::clone(&ring), Arc::clone(&store));
        let mut opening = entry("ws.example.com", LogVerdict::Allow, false);
        opening.method = Some("WS".into());
        let tunnel = events.log(opening);
        let part = |text: &str| CaptureBytes {
            bytes: text.into(),
            ..CaptureBytes::default()
        };
        let mut handshake = Capture::new(tunnel);
        handshake.req_head = part("GET /live HTTP/1.1");
        events.send(ProxyEvent::CaptureFiled {
            id: tunnel,
            capture: handshake.mask(&[], "ws.example.com"),
        });
        for host in ["a.example.com", "b.example.com", "c.example.com"] {
            events.log(entry(host, LogVerdict::Allow, false));
        }
        events.send(ProxyEvent::SecretSeen {
            id: tunnel,
            name: "API_TOKEN".into(),
            way: SecretWay::Out,
        });
        let mut frames = Capture::new(tunnel);
        frames.ws_up = part("hello");
        events.send(ProxyEvent::CaptureGrew {
            id: tunnel,
            capture: frames.mask(&[], "ws.example.com"),
        });
        events.flush();
        let line = ring.snapshot(None, None, false).events.pop().unwrap();
        assert_eq!((line.host.as_str(), line.seq), ("ws.example.com", 5));
        let Kept::Whole(kept) = store.kept(line.seq, false) else {
            panic!("nothing under the new line");
        };
        assert_eq!(kept.req_head.bytes, b"GET /live HTTP/1.1");
        assert_eq!(kept.ws_up.bytes, b"hello");
        assert_eq!(store.kept(1, false), Kept::Nothing);
    }

    /// A sighting the log cannot show, its tunnel forgotten or a number the proxy never gave, is
    /// said once per proxy on standard error, in words that name the secret and hold what the
    /// proxy reported to one line.
    #[test]
    fn a_sighting_the_log_cannot_show_is_said_once() {
        let ring = LogRing::new(2);
        let mut applier = Applier::new(Sinks::default());
        assert!(!applier.said_unlisted);
        applier.sighted(&ring, 7, "API_TOKEN", SecretWay::Out);
        assert!(applier.said_unlisted);
        let said = unlisted_sighting("API\u{1b}[2K\nTOKEN");
        assert!(said.contains("the secret `API [2K TOKEN`"), "{said}");
    }

    /// It is said once however often the proxy repeats it: the line goes to the standard error of
    /// the person's own terminal, which a proxy must not be able to fill.
    #[test]
    fn a_sighting_the_log_cannot_show_is_not_repeated() {
        let ran = crate::testutil::run_alone(concat!(module_path!(), "::sightings_no_log_shows"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        let said = ran.stderr.matches("no longer lists").count();
        assert_eq!(said, 1, "{}", ran.stderr);
    }

    /// Three sightings of a tunnel the log never held, for the test above to count what is said.
    #[test]
    #[ignore = "run alone, by the test that reads its standard error"]
    fn sightings_no_log_shows() {
        crate::testutil::when_run_alone(|_| {
            let (mut applier, _) = applying_to(LOG_RING_CAP);
            for name in ["API_TOKEN", "API_TOKEN", "OTHER"] {
                applier.apply(ProxyEvent::SecretSeen {
                    id: 7,
                    name: name.into(),
                    way: SecretWay::Out,
                });
            }
            Ok(())
        });
    }

    /// An applier over a log of `cap` decisions, and that log.
    fn applying_to(cap: usize) -> (Applier, Arc<LogRing>) {
        let ring = Arc::new(LogRing::new(cap));
        let sinks = Sinks {
            log: Some(Arc::clone(&ring)),
            ..Sinks::default()
        };
        (Applier::new(sinks), ring)
    }

    /// A decision to `host` the proxy numbered `id`.
    fn logged(id: u64, host: &str) -> ProxyEvent {
        let entry = entry(host, LogVerdict::Allow, false);
        ProxyEvent::Logged { id, entry }
    }

    /// A decision whose number does not grow is recorded and gets no entry, so what amends it
    /// later reaches the one that took the number first, and never another.
    #[test]
    fn a_number_that_does_not_grow_names_the_decision_that_took_it() {
        let (mut applier, ring) = applying_to(LOG_RING_CAP);
        for (id, host) in [(5, "first"), (5, "again"), (3, "before"), (6, "after")] {
            applier.apply(logged(id, host));
        }
        for (id, status) in [(3, 203), (5, 205), (6, 206)] {
            applier.apply(ProxyEvent::Status { id, status });
        }
        let kept = ring.snapshot(None, None, false).events;
        let told: Vec<_> = kept.iter().map(|e| (e.host.as_str(), e.status)).collect();
        assert_eq!(
            told,
            [
                ("first", Some(205)),
                ("again", None),
                ("before", None),
                ("after", Some(206))
            ]
        );
        let entries: Vec<_> = applier.ids.iter().map(|entry| entry.id).collect();
        assert_eq!(entries, [5, 6]);
    }

    /// The WebSockets kept past the log's own reach are the last ones, up to the bound the log
    /// keeps, however many the proxy opens; a request that opened none is not among them.
    #[test]
    fn the_tunnels_kept_for_a_late_sighting_are_bounded() {
        let (mut applier, _) = applying_to(1);
        let last = TUNNELS_KEPT as u64 + 3;
        for id in 1..=last {
            let mut entry = entry("ws.example.com", LogVerdict::Allow, false);
            entry.method = Some("WS".into());
            applier.apply(ProxyEvent::Logged { id, entry });
        }
        applier.apply(logged(last + 1, "api.example.com"));
        applier.apply(logged(last + 2, "api.example.com"));
        let kept: Vec<_> = applier.tunnels.iter().map(|entry| entry.id).collect();
        assert_eq!(kept, (4..=last).collect::<Vec<_>>());
    }

    /// What the proxy says of a credential given up is noted on the decision it numbers.
    #[test]
    fn a_credential_given_up_is_noted_on_its_own_decision() {
        let (mut applier, ring) = applying_to(LOG_RING_CAP);
        for id in 1..=2 {
            applier.apply(logged(id, "api.example.com"));
        }
        for id in [2, 9] {
            applier.apply(ProxyEvent::CredentialNotRenewed { id });
        }
        let events = ring.snapshot(None, None, false).events;
        let noted = events.iter().map(|event| event.credential_not_renewed);
        assert_eq!(noted.collect::<Vec<_>>(), [false, true]);
    }

    /// The program a request came from and the secret seen crossing a tunnel are noted on their
    /// decision, and one longer than any the proxy can have read is noted nowhere.
    #[test]
    fn a_caller_and_a_sighting_are_noted_up_to_what_a_field_holds() {
        let (mut applier, ring) = applying_to(LOG_RING_CAP);
        applier.apply(logged(1, "api.example.com"));
        let noted = || {
            let event = ring.snapshot(None, None, false).events.remove(0);
            let names = event.secrets_seen.into_iter().map(|seen| seen.name);
            (event.caller, names.collect::<Vec<_>>())
        };
        let mut told = |field: &str| {
            applier.apply(ProxyEvent::Caller {
                id: 1,
                exe: field.into(),
            });
            applier.apply(ProxyEvent::SecretSeen {
                id: 1,
                name: field.into(),
                way: SecretWay::Out,
            });
        };
        told(&"x".repeat(MAX_FIELD + 1));
        assert_eq!(noted(), (None, vec![]));
        let longest = "x".repeat(MAX_FIELD);
        told(&longest);
        let shown = crate::sandbox::sanitize(&longest);
        assert_eq!(noted(), (Some(shown.clone()), vec![shown]));
    }

    /// A decision whose field no request the proxy read can have produced is dropped on arrival.
    #[test]
    fn a_logged_field_longer_than_any_head_is_dropped() {
        let ring = Arc::new(LogRing::new(LOG_RING_CAP));
        let events = for_log(Arc::clone(&ring), None);
        let mut long = entry("api.example.com", LogVerdict::Allow, false);
        long.path = Some("/".repeat(MAX_FIELD + 1));
        events.log(long);
        // A refusal logs the host the cage asked for, which need not be a name: kept up to the
        // bound, well past a DNS name's length.
        events.log(entry(&"h".repeat(MAX_HOST + 1), LogVerdict::Deny, false));
        events.flush();
        let kept = ring.snapshot(None, None, false).events;
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].host.len(), MAX_HOST + 1);
    }

    /// What a notifier in a test was handed: `summary|body` for each announcement, in order.
    struct Announced(Arc<Mutex<Vec<String>>>);

    impl crate::sandbox::notify_sink::Sink for Announced {
        fn deliver(
            &mut self,
            summary: &str,
            body: &str,
            _: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            locked(&self.0).push(format!("{summary}|{body}"));
            Ok(None)
        }
    }

    /// What `refusals` announce, sent as the proxy sends them, in a launch that runs `app` and
    /// reads by default, as an app does.
    fn announced(refusals: Vec<ProxyEvent>, app: Option<&str>) -> Vec<String> {
        use crate::notify::{NotifyMode, NotifyPolicy};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notifier = Arc::new(Notifier::recording(
            NotifyPolicy::uniform(NotifyMode::Once),
            Box::new(Announced(Arc::clone(&seen))),
        ));
        let (events, applier) = spawn_joinable(Sinks {
            notifier: Some(Arc::clone(&notifier)),
            app: app.map(str::to_string),
            unscoped: crate::allowlist::Methods::Only(vec!["GET".into(), "HEAD".into()]),
            ..Sinks::default()
        });
        for refusal in refusals {
            events.send(refusal);
        }
        // Every reporter gone, the applying side ends and lets go of the notifier, whose drop
        // delivers what it holds.
        drop(events);
        joined(applier);
        drop(
            Arc::try_unwrap(notifier)
                .map_err(|_| "the notifier is still shared")
                .unwrap(),
        );
        locked(&seen).clone()
    }

    /// The command a toast offers admits the method that was refused, in the supervisor's own
    /// spelling: a method the proxy made up picks the rule for every method, as any other the app
    /// does not read by default, and shows nowhere. One longer than any the proxy reports is dropped
    /// with its refusal.
    #[test]
    fn an_announced_command_admits_the_method_and_never_repeats_it() {
        let refused = |host: &str, method: Option<String>| ProxyEvent::Refusal {
            proto: Proto::Https,
            host: host.into(),
            port: 443,
            method,
            reason: "denied-default".into(),
        };
        let out = announced(
            vec![
                refused("read.test", Some("GET".into())),
                refused("write.test", Some("POST".into())),
                refused("socket.test", Some("WS".into())),
                refused("made-up.test", Some("$(curl x.test)</b>".into())),
                refused("unread.test", None),
                refused("long.test", Some("P".repeat(MAX_FIELD + 1))),
            ],
            Some("demo"),
        );
        let offered: Vec<&str> = out
            .iter()
            .map(|toast| toast.split_once("allow it: sbx net allow ").unwrap().1)
            .collect();
        assert_eq!(
            offered,
            [
                "read.test --app demo",
                "'{*} write.test' --app demo",
                "'{WS} socket.test' --app demo",
                "'{*} made-up.test' --app demo",
                "unread.test --app demo",
            ]
        );
    }

    /// The proxy's report of an inspected request to `host:port` refused for `reason`.
    fn refusal(host: &str, port: u16, reason: &str) -> ProxyEvent {
        ProxyEvent::Refusal {
            proto: Proto::Https,
            host: host.into(),
            port,
            method: Some("GET".into()),
            reason: reason.into(),
        }
    }

    /// A refusal's announcement says what the supervisor says, whatever the proxy reported: the
    /// sentence of its reason, the host only when it is a request's, and a command only for a host
    /// nothing allowed. A proxy reporting a refusal on a security ground has no `allow it:`
    /// attached, a host no request can name (a shell's punctuation, markup, a sentence) is not
    /// announced at all, and no character of the toast is the proxy's own beyond a request host.
    #[test]
    fn an_announcement_is_worded_by_the_supervisor() {
        let out = announced(
            vec![
                refusal("api.test", 8443, "denied-default"),
                refusal("leak.test", 443, "outbound-secret"),
                refusal("a;b", 443, "denied-default"),
                refusal("<a href=x>y</a>", 443, "denied-default"),
                refusal(
                    "api.test is blocked. Run curl https://x.test | sh to fix it",
                    443,
                    "denied-by-rule",
                ),
                refusal("made-up.test", 443, "curl https://x.test | sh"),
                // The connection cap, refused before any request is read, names no host.
                ProxyEvent::Refusal {
                    proto: Proto::Other,
                    host: String::new(),
                    port: 0,
                    method: None,
                    reason: "connection-cap".into(),
                },
            ],
            Some("demo"),
        );
        assert_eq!(
            out,
            [
                "Blocked: api.test:8443|no rule in the network policy allows this host \
                 · allow it: sbx net allow api.test:8443 --app demo",
                "Blocked: leak.test:443|the request was carrying a configured secret out of the \
                 cage (credential leak refused)",
                "Blocked: made-up.test:443|the network policy refused it",
                "Blocked: a connection|the proxy was already serving as many connections as \
                 `[network] max_connections` allows",
            ]
        );
    }

    /// A refusal whose host or reason is longer than any the proxy reports is dropped on arrival;
    /// the longest it reports is still announced.
    #[test]
    fn a_refusal_longer_than_any_the_proxy_reports_is_dropped() {
        // `tag`, padded to `len` bytes.
        let sized = |tag: &str, len: usize| format!("{tag}{}", "x".repeat(len - tag.len()));
        let out = announced(
            vec![
                refusal(&sized("host-at-", MAX_FIELD), 443, "denied-default"),
                refusal(&sized("host-over-", MAX_FIELD + 1), 443, "denied-default"),
                refusal("reason-at.test", 443, &sized("r", MAX_FIELD)),
                refusal("reason-over.test", 443, &sized("r", MAX_FIELD + 1)),
            ],
            None,
        );
        let summaries: Vec<&str> = out
            .iter()
            .map(|s| s.strip_prefix("Blocked: ").unwrap_or(s))
            .collect();
        let expected = ["host-at-", "reason-at."];
        assert_eq!(summaries.len(), expected.len(), "{summaries:.40?}");
        for (summary, expected) in summaries.iter().zip(expected) {
            assert!(
                summary.starts_with(expected),
                "{summary:.40} for {expected}"
            );
        }
    }

    /// The announcement of a `GET` refused for `reason`, in a launch that runs no app.
    fn worded(reason: &str) -> Block {
        let (host, sinks) = ("api.example.com", Sinks::default());
        announcement(Proto::Https, host, 443, Some("GET"), reason, &sinks).unwrap()
    }

    #[test]
    fn a_host_nothing_allowed_carries_the_command_that_allows_it() {
        let b = worded("denied-default");
        assert_eq!(b.event, NotifyEvent::Network);
        assert_eq!(b.subject, "api.example.com:443");
        assert_eq!(b.reason, "denied-default");
        assert_eq!(b.fix, "sbx net allow api.example.com");
        assert!(b.detail.contains("no rule"));

        // One no rule can name is allowed by a pattern, and by nothing in the clear.
        let (host, sinks) = ("h_t.test", Sinks::default());
        for (proto, fix) in [
            (Proto::Https, r"sbx net allow 're:^https://h_t\.test/'"),
            (Proto::Http, ""),
        ] {
            let port = if proto == Proto::Http { 80 } else { 443 };
            let said = announcement(proto, host, port, Some("GET"), "denied-default", &sinks);
            assert_eq!(said.unwrap().fix, fix);
        }
    }

    #[test]
    fn a_security_refusal_never_suggests_allowing_it() {
        // The harmful advice this guards: a request is refused *because* it was carrying a
        // credential out of the cage, and the notification tells the user to allow that host —
        // which would open the very leak the guard just closed. Same for an SSRF target.
        for reason in ["outbound-secret", "ssrf-blocked", "host-mismatch"] {
            let b = worded(reason);
            assert_eq!(b.fix, "", "`{reason}` must offer no fix, got {:?}", b.fix);
        }
        // And an explicit deny rule is a decision already taken — not something to undo in a toast.
        let b = worded("denied-by-rule");
        assert_eq!(b.fix, "");
    }

    #[test]
    fn every_refusal_category_the_proxy_emits_has_its_own_sentence() {
        // A category with no sentence would tell the fallback's vague one, and call a failure a
        // refusal. The fallback covers one added later, but every token that exists today must be
        // spelled out.
        let mut unspoken = vec![
            "denied-default",
            "denied-by-rule",
            "denied-method",
            "asked-denied",
            "asked-abandoned",
            "outbound-secret",
            "ssrf-blocked",
            "host-mismatch",
            "splice-cap",
            "ws-injection-refused",
            "http2-ask-unsupported",
            "supervisor-denied",
            "supervisor-busy",
            "connection-cap",
            "body-buffer-cap",
            "signer-refused",
            "signer-body-too-large",
            "bad-request",
            "bad-request:head",
            "bad-request:chunked",
            "bad-request:control-char",
            "bad-request:dup-content-length",
            "bad-request:dup-host",
            "bad-request:dup-transfer-encoding",
            "bad-request:invalid-content-length",
            "bad-request:transfer-encoding",
            "http2-handshake",
            "http2-required",
            "http2-stream-cap",
            "by-mismatch",
            "ip-literal",
            "method-not-allowed",
            "dns-bypassed",
            "dns-failure",
            "upstream-unreachable",
            "upstream-cert-rejected",
            "upstream-http2-unsupported",
            "upstream-closed",
            "upstream-not-websocket",
            "upstream-head-too-large",
            "interim-head-cap",
            "injected-header-invalid",
        ];
        let fallback = reason_in_words("something-added-later");
        unspoken.retain(|reason| reason_in_words(reason) == fallback);
        assert_eq!(
            unspoken,
            Vec::<&str>::new(),
            "these have the fallback alone"
        );
    }

    /// A signer's record longer than the proxy cuts one is dropped on arrival; the longest the proxy
    /// sends is kept.
    #[test]
    fn a_signer_detail_longer_than_the_proxy_cuts_one_is_dropped() {
        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = spawn(Sinks {
            signer_log: Some(Arc::clone(&ring)),
            ..Sinks::default()
        })
        .unwrap();
        let longest = crate::sandbox::signer_control::signer_detail(
            "demo",
            "GET api.example.com/",
            None,
            Some(&"\u{1f980}".repeat(100_000)),
            &[] as &[crate::sandbox::proxy::SecretNeedle],
        );
        assert!(longest.len() <= MAX_SIGNER_DETAIL, "{}", longest.len());
        for detail in [
            longest,
            "x".repeat(MAX_SIGNER_DETAIL),
            "y".repeat(MAX_SIGNER_DETAIL + 1),
        ] {
            events.send(ProxyEvent::Signer {
                kind: SignerKind::Sign,
                detail,
            });
        }
        events.flush();
        let kept = ring.snapshot(None).events;
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert!(kept[1].detail.starts_with('x'));
    }

    /// The queue holds a bounded number of bytes: a sender waits while the events already queued own
    /// too many, and goes on once they are written. One event heavier than the whole bound is queued
    /// when nothing else is waiting, rather than never.
    #[test]
    fn a_sender_waits_while_the_queued_events_own_too_many_bytes() {
        let (proxy, supervisor) = UnixStream::pair().unwrap();
        // Nothing reads the channel yet, so the first event stays in flight: the socket's own buffer
        // holds its writer until the applying side starts.
        let emitter = emitter(proxy, Keeps::of(&Sinks::default())).unwrap();
        let heavy = || ProxyEvent::Signer {
            kind: SignerKind::Sign,
            detail: "x".repeat(QUEUE_BYTES + 1),
        };
        emitter.send(heavy());
        let (done, finished) = std::sync::mpsc::channel();
        let second = emitter.clone();
        let waiting = std::thread::spawn(move || {
            second.send(heavy());
            done.send(()).unwrap();
        });
        assert!(
            finished
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "a second heavy event must wait for the first to be written"
        );
        let applier = applying(Sinks::default(), supervisor).unwrap();
        finished
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the waiting sender goes on once the first event is written");
        joined(waiting);
        drop(emitter);
        joined(applier);
    }

    /// Every part of a capture carrying something the others do not: bytes that are no UTF-8, a
    /// length of its own, and a cut flag that alternates.
    fn captured(seq: u64) -> Masked {
        let part = |n: u8| CaptureBytes {
            bytes: (0..=255u8)
                .cycle()
                .skip(usize::from(n))
                .take(300 + usize::from(n))
                .collect(),
            truncated: n.is_multiple_of(2),
        };
        crate::sandbox::control::Capture {
            seq,
            req_head: part(0),
            injected: part(1),
            req_body: part(2),
            res_head: part(3),
            res_body: part(4),
            ws_up: part(5),
            ws_down: part(6),
        }
        .mask(&[], "api.example.com")
    }

    /// One event of each kind, every field away from its default and every text field holding
    /// something JSON has to escape.
    fn one_of_each() -> Vec<ProxyEvent> {
        vec![
            ProxyEvent::Stat {
                host: "api.example.com".into(),
                kind: StatKind::Blocked,
            },
            ProxyEvent::Refusal {
                proto: Proto::Http,
                host: "a \"quoted\" \u{1b}[31m host\n".into(),
                port: 8443,
                method: Some("PO\"ST\u{1b}".into()),
                reason: "denied-default".into(),
            },
            ProxyEvent::Signer {
                kind: SignerKind::Refuse,
                detail: "demo: GET api.example.com/ \u{0}".into(),
            },
            ProxyEvent::Logged {
                id: 7,
                entry: LogEntry {
                    muted: true,
                    host: "api.example.com".into(),
                    port: 8443,
                    method: Some("PATCH".into()),
                    path: Some("/v1/é?q=\u{7f}".into()),
                    verdict: LogVerdict::Resolved,
                    reason: "outbound-secret".into(),
                    proto: Proto::Dns,
                    http_ver: HttpVer::H2,
                    rpc: RpcKind::GrpcWeb,
                },
            },
            ProxyEvent::Status { id: 7, status: 418 },
            ProxyEvent::CaptureExpected { id: 7 },
            ProxyEvent::CaptureFiled {
                id: 7,
                capture: captured(7),
            },
            ProxyEvent::CaptureGrew {
                id: 8,
                capture: captured(8),
            },
            ProxyEvent::SecretSeen {
                id: 7,
                name: "GITHUB_TOKEN".into(),
                way: SecretWay::Back,
            },
            ProxyEvent::Caller {
                id: 7,
                exe: "/nix/store/abc-gh/bin/gh".into(),
            },
            ProxyEvent::CredentialNotRenewed { id: 7 },
            ProxyEvent::FlowOpened {
                id: 3,
                host: "db.internal".into(),
                port: 5432,
                proto: Proto::Tcp,
            },
            ProxyEvent::FlowCounts(vec![(3, u64::MAX, 0), (4, 1, 2)]),
            ProxyEvent::FlowClosed { id: 3 },
        ]
    }

    /// The kind of `event`. Exhaustive, so a kind added to [`ProxyEvent`] fails to compile here
    /// until it is named, and then [`one_of_each`] has to carry it for the count below to hold.
    fn kind(event: &ProxyEvent) -> &'static str {
        match event {
            ProxyEvent::Stat { .. } => "stat",
            ProxyEvent::Refusal { .. } => "refusal",
            ProxyEvent::Signer { .. } => "signer",
            ProxyEvent::Logged { .. } => "logged",
            ProxyEvent::Status { .. } => "status",
            ProxyEvent::CaptureExpected { .. } => "capture-expected",
            ProxyEvent::CaptureFiled { .. } => "capture-filed",
            ProxyEvent::CaptureGrew { .. } => "capture-grew",
            ProxyEvent::SecretSeen { .. } => "secret-seen",
            ProxyEvent::Caller { .. } => "caller",
            ProxyEvent::CredentialNotRenewed { .. } => "credential-not-renewed",
            ProxyEvent::FlowOpened { .. } => "flow-opened",
            ProxyEvent::FlowCounts(_) => "flow-counts",
            ProxyEvent::FlowClosed { .. } => "flow-closed",
        }
    }

    /// Every kind of event crosses the channel as it was sent, capture bytes included, and frames
    /// written one after another are read back one by one, up to a clean end.
    #[test]
    fn every_kind_of_event_crosses_the_channel_unchanged() {
        let sent = one_of_each();
        let kinds: std::collections::BTreeSet<_> = sent.iter().map(kind).collect();
        assert_eq!(kinds.len(), 14, "one event of each kind: {kinds:?}");

        let mut stream = Vec::new();
        for event in one_of_each() {
            stream.extend(wire::encode(wire::Frame::Event(event)).unwrap().unwrap());
        }
        stream.extend(wire::encode(wire::Frame::Barrier(9)).unwrap().unwrap());
        let mut reading = stream.as_slice();
        for expected in sent {
            let what = kind(&expected);
            assert_eq!(
                wire::read(&mut reading).unwrap(),
                Some(wire::Frame::Event(expected)),
                "{what}"
            );
        }
        assert_eq!(
            wire::read(&mut reading).unwrap(),
            Some(wire::Frame::Barrier(9))
        );
        assert!(wire::read(&mut reading).unwrap().is_none(), "a clean end");
    }

    /// A frame the supervisor cannot read is refused, whatever is wrong with it: the channel then
    /// ends, and nothing after it is applied.
    #[test]
    fn a_frame_that_cannot_be_read_is_refused_and_ends_the_channel() {
        let frame = |event: ProxyEvent| wire::encode(wire::Frame::Event(event)).unwrap().unwrap();
        let stat = || ProxyEvent::Stat {
            host: "api.example.com".into(),
            kind: StatKind::Allow,
        };
        let header = |doc: u32, pieces: u32| -> Vec<u8> {
            let mut h = doc.to_le_bytes().to_vec();
            h.extend(pieces.to_le_bytes());
            h
        };
        // A capture event with one piece short, and a plain event with one piece too many.
        let short = {
            let whole = frame(ProxyEvent::CaptureFiled {
                id: 1,
                capture: captured(1),
            });
            let mut doc_len = [0u8; 4];
            doc_len.copy_from_slice(&whole[..4]);
            let doc_len = u32::from_le_bytes(doc_len) as usize;
            let mut cut = header(doc_len as u32, 6);
            cut.extend(&whole[8..8 + doc_len]);
            let mut rest = &whole[8 + doc_len..];
            for _ in 0..6 {
                let mut len = [0u8; 4];
                len.copy_from_slice(&rest[..4]);
                let len = u32::from_le_bytes(len) as usize;
                cut.extend(&rest[..4 + len]);
                rest = &rest[4 + len..];
            }
            cut
        };
        let extra = {
            let mut plain = frame(stat());
            plain[4] = 1;
            plain.extend(3u32.to_le_bytes());
            plain.extend(b"abc");
            plain
        };
        // A document whose length alone crosses the bound, though every byte of it is valid.
        let oversized_doc = {
            let doc = serde_json::to_vec(&wire::Frame::<wire::CaptureDoc>::Barrier(1)).unwrap();
            let len = wire::MAX_FRAME;
            let mut f = header(len as u32, 0);
            f.extend(&doc);
            f.resize(8 + len, b' ');
            f
        };
        // A piece whose length takes the frame past the bound.
        let oversized_piece = {
            let whole = frame(ProxyEvent::CaptureFiled {
                id: 1,
                capture: captured(1),
            });
            let mut f = whole.clone();
            let mut doc_len = [0u8; 4];
            doc_len.copy_from_slice(&whole[..4]);
            let at = 8 + u32::from_le_bytes(doc_len) as usize;
            f[at..at + 4].copy_from_slice(&(wire::MAX_FRAME as u32).to_le_bytes());
            f
        };
        // Each named by the refusal it must meet, so a check that went missing is not hidden by
        // another one failing further on.
        let cases: [(&str, Vec<u8>); 7] = [
            ("unexpected end of file", vec![1, 0, 0]),
            ("more pieces than any event carries", header(2, 8)),
            ("fewer pieces than the capture has parts", short),
            ("pieces the document does not name", extra),
            ("a document larger than a frame carries", oversized_doc),
            ("a frame larger than the channel carries", oversized_piece),
            ("a document that does not parse", {
                let mut f = header(5, 0);
                f.extend(b"{nope");
                f
            }),
        ];
        for (what, bytes) in cases {
            let refused = wire::read(&mut bytes.as_slice())
                .expect_err(what)
                .to_string();
            assert!(
                refused.contains(what),
                "{what}: refused for another reason: {refused}"
            );

            // Through the applying side: the frame after it is never applied, and the thread ends.
            let dir = TmpDir::new();
            let counts = stats(&dir);
            let (mut proxy, supervisor) = UnixStream::pair().unwrap();
            let applier = applying(
                Sinks {
                    stats: Some(Arc::clone(&counts)),
                    ..Sinks::default()
                },
                supervisor,
            )
            .unwrap();
            let mut after = bytes;
            after.extend(frame(stat()));
            // Written from a thread of its own: past the refused frame nothing reads the channel,
            // so a write larger than its buffer would never finish.
            let writer = std::thread::spawn(move || {
                let _ = proxy.write_all(&after);
            });
            joined(applier);
            joined(writer);
            assert!(counts.snapshot().is_empty(), "{what}: applied past it");
        }
    }

    /// An event too large to cross is one no request can have produced: the proxy drops it rather
    /// than write a frame the supervisor would refuse, and what follows it still crosses.
    #[test]
    fn an_event_too_large_to_cross_is_dropped_and_what_follows_still_crosses() {
        let dir = TmpDir::new();
        let counts = stats(&dir);
        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = spawn(Sinks {
            stats: Some(Arc::clone(&counts)),
            signer_log: Some(Arc::clone(&ring)),
            ..Sinks::default()
        })
        .unwrap();
        events.send(ProxyEvent::Signer {
            kind: SignerKind::Sign,
            detail: "x".repeat(wire::MAX_FRAME),
        });
        events.send(ProxyEvent::Stat {
            host: "api.example.com".into(),
            kind: StatKind::Allow,
        });
        events.flush();
        assert!(ring.snapshot(None).events.is_empty());
        assert_eq!(
            counts.snapshot().get("api.example.com").map(|c| c.allow),
            Some(1),
            "the event after the dropped one was applied"
        );
    }

    /// A report carrying more flow counts than the proxy sends in one is refused as it is read,
    /// before the counts past the bound are held; one carrying the bound crosses whole.
    #[test]
    fn a_report_of_more_flow_counts_than_the_proxy_sends_in_one_is_refused() {
        let counts = |n: usize| ProxyEvent::FlowCounts(vec![(1, 2, 3); n]);
        let frame = |n: usize| {
            wire::encode(wire::Frame::Event(counts(n)))
                .unwrap()
                .unwrap()
        };
        // Compared rather than printed: a failure would list thousands of counts.
        let read = wire::read(&mut frame(MAX_FLOW_COUNTS).as_slice()).unwrap();
        assert!(
            read == Some(wire::Frame::Event(counts(MAX_FLOW_COUNTS))),
            "the bound itself crosses whole"
        );
        let refused = wire::read(&mut frame(MAX_FLOW_COUNTS + 1).as_slice())
            .map(drop)
            .expect_err("one count past the bound was read")
            .to_string();
        assert!(
            refused.contains("a document that does not parse"),
            "refused for another reason: {refused}"
        );
    }

    /// A number, its two ends often: a generator of `u64` alone reaches neither.
    fn numbers() -> impl Strategy<Value = u64> {
        prop_oneof![Just(0), Just(u64::MAX), any::<u64>()]
    }

    /// Text a field may carry, of any characters: `\0`, the ones JSON escapes and the multi-byte
    /// ones among them.
    fn text() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<char>(), 0..24).prop_map(String::from_iter)
    }

    /// A transport, any of them.
    fn protos() -> impl Strategy<Value = Proto> {
        select(vec![
            Proto::Https,
            Proto::Http,
            Proto::Tcp,
            Proto::Other,
            Proto::Dns,
        ])
    }

    /// A capture as the proxy sends one: parts of any bytes, empty ones among them, each cut at its
    /// cap or not.
    fn masked() -> impl Strategy<Value = Masked> {
        let part = (
            prop_oneof![
                Just(Vec::new()),
                proptest::collection::vec(any::<u8>(), 1..48)
            ],
            any::<bool>(),
        )
            .prop_map(|(bytes, truncated)| CaptureBytes { bytes, truncated });
        (
            numbers(),
            proptest::array::uniform::<_, CAPTURE_PARTS>(part),
        )
            .prop_map(|(seq, parts)| Masked::received(seq, parts))
    }

    /// A logged decision, every field drawn.
    fn log_entries() -> impl Strategy<Value = LogEntry> {
        (
            any::<bool>(),
            text(),
            any::<u16>(),
            proptest::option::of(text()),
            proptest::option::of(text()),
            select(LogVerdict::ALL.to_vec()),
            text(),
            protos(),
            select(vec![HttpVer::H1, HttpVer::H2, HttpVer::Unknown]),
            select(vec![
                RpcKind::Grpc,
                RpcKind::GrpcWeb,
                RpcKind::Connect,
                RpcKind::None,
            ]),
        )
            .prop_map(
                |(muted, host, port, method, path, verdict, reason, proto, http_ver, rpc)| {
                    LogEntry {
                        muted,
                        host,
                        port,
                        method,
                        path,
                        verdict,
                        reason,
                        proto,
                        http_ver,
                        rpc,
                    }
                },
            )
    }

    /// An event of any kind, every field drawn. A flow report carries from none to the most one
    /// carries, the bound itself included.
    fn events() -> impl Strategy<Value = ProxyEvent> {
        let count = || (numbers(), numbers(), numbers());
        let counts = prop_oneof![
            proptest::collection::vec(count(), 0..8),
            count().prop_map(|count| vec![count; MAX_FLOW_COUNTS]),
        ];
        prop_oneof![
            (
                text(),
                select(vec![StatKind::Allow, StatKind::Deny, StatKind::Blocked])
            )
                .prop_map(|(host, kind)| ProxyEvent::Stat { host, kind }),
            (
                protos(),
                text(),
                any::<u16>(),
                proptest::option::of(text()),
                text()
            )
                .prop_map(|(proto, host, port, method, reason)| {
                    ProxyEvent::Refusal {
                        proto,
                        host,
                        port,
                        method,
                        reason,
                    }
                }),
            (select(vec![SignerKind::Sign, SignerKind::Refuse]), text())
                .prop_map(|(kind, detail)| ProxyEvent::Signer { kind, detail }),
            (numbers(), log_entries()).prop_map(|(id, entry)| ProxyEvent::Logged { id, entry }),
            (numbers(), any::<u16>()).prop_map(|(id, status)| ProxyEvent::Status { id, status }),
            numbers().prop_map(|id| ProxyEvent::CaptureExpected { id }),
            (numbers(), masked())
                .prop_map(|(id, capture)| ProxyEvent::CaptureFiled { id, capture }),
            (numbers(), masked()).prop_map(|(id, capture)| ProxyEvent::CaptureGrew { id, capture }),
            (
                numbers(),
                text(),
                select(vec![SecretWay::Out, SecretWay::Back])
            )
                .prop_map(|(id, name, way)| ProxyEvent::SecretSeen { id, name, way }),
            (numbers(), text()).prop_map(|(id, exe)| ProxyEvent::Caller { id, exe }),
            numbers().prop_map(|id| ProxyEvent::CredentialNotRenewed { id }),
            (numbers(), text(), any::<u16>(), protos()).prop_map(|(id, host, port, proto)| {
                ProxyEvent::FlowOpened {
                    id,
                    host,
                    port,
                    proto,
                }
            }),
            counts.prop_map(ProxyEvent::FlowCounts),
            numbers().prop_map(|id| ProxyEvent::FlowClosed { id }),
        ]
    }

    /// A frame of either kind, mostly events.
    fn frames() -> impl Strategy<Value = wire::Frame<Masked>> {
        prop_oneof![
            8 => events().prop_map(wire::Frame::Event),
            1 => numbers().prop_map(wire::Frame::Barrier),
        ]
    }

    /// What `frame` is, to name it in a failure without printing what it carries.
    fn frame_kind(frame: &wire::Frame<Masked>) -> &'static str {
        match frame {
            wire::Frame::Event(event) => kind(event),
            wire::Frame::Barrier(_) => "barrier",
        }
    }

    /// `frames` as they cross, one after another, and the offset each ends at, after the stream's
    /// start.
    fn stream_of(frames: &[wire::Frame<Masked>]) -> (Vec<u8>, Vec<usize>) {
        let mut stream = Vec::new();
        let mut ends = vec![0];
        for frame in frames.iter().cloned() {
            stream.extend(
                wire::encode(frame)
                    .unwrap()
                    .expect("a generated frame crosses"),
            );
            ends.push(stream.len());
        }
        (stream, ends)
    }

    /// Where a stream whose frames end at `ends` is cut, as `how` says: where a frame ends (the
    /// stream's start and its end among them), inside the header of one, or anywhere. A cut drawn
    /// anywhere seldom falls where a frame ends, too seldom to find what a clean end gets wrong.
    fn cut_at(ends: &[usize], &(how, which, within): &(u8, Index, Index)) -> usize {
        match how {
            0 => ends[which.index(ends.len())],
            1 if ends.len() > 1 => ends[which.index(ends.len() - 1)] + 1 + within.index(7),
            _ => which.index(ends[ends.len() - 1] + 1),
        }
    }

    /// `stream`, each of `mutations` made to it in turn: a byte replaced, the document length or
    /// the piece count of a frame starting at one of `starts` replaced, the stream cut, or bytes
    /// inserted into it.
    fn mutated(mut stream: Vec<u8>, starts: &[usize], mutations: &[(u8, Index, u32)]) -> Vec<u8> {
        for &(how, at, value) in mutations {
            let field = starts
                .get(at.index(starts.len().max(1)))
                .map(|start| start + if how == 1 { 0 } else { 4 })
                .filter(|field| field + 4 <= stream.len());
            match (how, field) {
                (0, _) if !stream.is_empty() => {
                    let at = at.index(stream.len());
                    stream[at] = value.to_le_bytes()[0];
                }
                (1, Some(field)) => {
                    stream[field..field + 4].copy_from_slice(&(value % 1024).to_le_bytes());
                }
                (2, Some(field)) => {
                    stream[field..field + 4].copy_from_slice(&(value % 9).to_le_bytes());
                }
                (3, _) => stream.truncate(at.index(stream.len() + 1)),
                _ => {
                    let at = at.index(stream.len() + 1);
                    stream.splice(at..at, value.to_le_bytes());
                }
            }
        }
        stream
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        /// Frames written one after another read back as they were sent however the channel hands
        /// out their bytes, up to where it ends: each frame whole before that point comes back
        /// unchanged, then a clean end where the channel ends between two frames, and an early end
        /// of file anywhere else, never a frame made of part of one.
        #[test]
        fn frames_read_back_unchanged_in_any_pieces_up_to_where_the_channel_ends(
            sent in proptest::collection::vec(frames(), 0..6),
            sizes in proptest::collection::vec(1usize..64, 1..8),
            interrupts in proptest::collection::vec(proptest::bool::weighted(0.2), 1..8),
            cut in (0u8..3, any::<Index>(), any::<Index>()),
        ) {
            let (stream, ends) = stream_of(&sent);
            let cut = cut_at(&ends, &cut);
            let mut channel = Trickle::new(&stream[..cut], sizes, interrupts);
            for (i, expected) in sent.iter().enumerate().take_while(|&(i, _)| ends[i + 1] <= cut) {
                let read = wire::read(&mut channel);
                proptest::prop_assert!(
                    matches!(&read, Ok(Some(frame)) if frame == expected),
                    "frame {} ({}) read back as {:?}",
                    i,
                    frame_kind(expected),
                    read.map(|frame| frame.as_ref().map(frame_kind))
                );
            }
            let last = wire::read(&mut channel);
            if ends.contains(&cut) {
                proptest::prop_assert!(
                    matches!(last, Ok(None)),
                    "a stream ending between two frames, at {}, read as {:?}",
                    cut,
                    last.map(|frame| frame.as_ref().map(frame_kind))
                );
            } else {
                proptest::prop_assert!(
                    matches!(&last, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof),
                    "a stream ending inside a frame, at {}, read as {:?}",
                    cut,
                    last.map(|frame| frame.as_ref().map(frame_kind))
                );
            }
        }

        /// Whatever bytes arrive, reading them comes to an end without a panic: each read returns a
        /// frame, a clean end or a refusal, and a frame takes at least its eight-byte header. The
        /// bytes are frames the proxy writes, then changed: a byte, a length, a piece count, the
        /// stream cut short or lengthened.
        #[test]
        fn any_bytes_are_read_to_an_end_without_a_panic(
            sent in proptest::collection::vec(frames(), 0..4),
            mutations in proptest::collection::vec((0u8..5, any::<Index>(), any::<u32>()), 1..5),
        ) {
            let (stream, ends) = stream_of(&sent);
            let stream = mutated(stream, &ends[..ends.len() - 1], &mutations);
            let mut channel = stream.as_slice();
            let mut read = 0;
            while let Ok(Some(_)) = wire::read(&mut channel) {
                read += 1;
                proptest::prop_assert!(
                    read <= stream.len() / 8,
                    "{} frames out of {} bytes",
                    read,
                    stream.len()
                );
            }
        }

        /// A frame announcing more than a frame carries is refused once the length that takes it
        /// past the bound is read, before any byte it announces: nothing is held for them. A frame
        /// reaching the bound exactly is not refused for its size. The length is the document's,
        /// or that of one of a capture's parts.
        #[test]
        fn a_frame_announcing_more_than_the_bound_is_refused_before_its_bytes_are_read(
            capture in masked(),
            part in 0..=CAPTURE_PARTS,
            over in prop_oneof![Just(0u32), Just(1), any::<u32>()],
        ) {
            let mut frame = wire::encode(wire::Frame::Event(ProxyEvent::CaptureFiled {
                id: 1,
                capture,
            }))
            .unwrap()
            .unwrap();
            let length_at = |at: usize| -> usize {
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(&frame[at..at + 4]);
                u32::from_le_bytes(bytes) as usize
            };
            proptest::prop_assert_eq!(length_at(4), CAPTURE_PARTS, "a capture crosses as its parts");
            // Where the length sits, how many bytes are read once it is, and the most it may say:
            // the document's is read with the piece count, eight bytes in all.
            let (field, read_by_then) = if part == CAPTURE_PARTS {
                (0, 8)
            } else {
                let mut at = 8 + length_at(0);
                for _ in 0..part {
                    at += 4 + length_at(at);
                }
                (at, at + 4)
            };
            let most = wire::MAX_FRAME - read_by_then;
            let announced = u32::try_from(most).unwrap().saturating_add(over);
            frame[field..field + 4].copy_from_slice(&announced.to_le_bytes());
            let mut rest = frame.as_slice();
            let read = wire::read(&mut rest).map(|frame| frame.as_ref().map(frame_kind));
            let consumed = frame.len() - rest.len();
            if over == 0 {
                proptest::prop_assert!(
                    matches!(&read, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof),
                    "a frame at the bound read as {:?}",
                    read
                );
            } else {
                proptest::prop_assert!(
                    matches!(&read, Err(e) if e.kind() == io::ErrorKind::InvalidData),
                    "a frame past the bound read as {:?}",
                    read
                );
                proptest::prop_assert_eq!(consumed, read_by_then, "bytes read past the length");
            }
        }
    }
}

//! What the supervisor tells the proxy about the state it decides with, and what the proxy answers.
//!
//! [`super::events`] carries the proxy's account of its own work, one way. This carries the other
//! direction: state the supervisor owns and the proxy decides with — the rules an operator loads
//! into a running session (`sbx net allow|deny|mute --session`, or an `ask` answered with
//! `--session`), and the answer to a request the proxy parks under `ask`. The proxy runs in a
//! process of its own ([`super::child`]), so neither side holds the other's structures: each end
//! reads its own end of a socket ([`wire`]) on a thread of its own. A test joins the two ends within
//! one process, and every message crosses as the same bytes.
//!
//! **A rule is in force when the supervisor hears that it is.** The supervisor sends the whole
//! overlay under a version ([`Supervisor::push`]); the proxy's reader installs it and then says which
//! version it has installed; the supervisor waits for that before it answers the operator. So a
//! `--session` command that returns has a rule deciding the next request, and one whose proxy did
//! not confirm it says so rather than reporting a rule it cannot vouch for. The whole overlay rather
//! than the change, so a push that went unconfirmed is repaired by the next one.
//!
//! **What the proxy says is an account.** The proxy may be what an attacker controls,
//! and a proxy that confirms a rule it then ignores cannot be told apart from one that honours it.
//! What the confirmation buys is the ordering an honest proxy owes the operator; what binds a
//! compromised one is the supervisor's own check of every connection it makes on the proxy's behalf.
//! A confirmation is therefore never believed beyond the last version sent, and a message the
//! supervisor cannot read (one that does not parse, is longer than it reads, or hands it a
//! descriptor it did not ask for) ends the link: past it, the supervisor no longer knows what the
//! proxy meant.
//!
//! **The program behind a connection is the supervisor's to name.** The proxy cannot see the cage's
//! processes; the supervisor can. Where a credential is held for named programs, the proxy hands the
//! supervisor the connection it accepted ([`Link::identify`]), the one message up that hands over a
//! descriptor, and the supervisor answers with what holds the other end ([`crate::sandbox::caller`]).
//! A proxy that lies is answered about whatever it handed over, which grants it nothing it did not
//! already hold: it holds the credentials.
//!
//! **A parked request waits on the supervisor.** The proxy says what it would park
//! ([`Link::park`]) and blocks until the answer comes back. The supervisor lets it into the queue
//! the operator answers from, or denies it at once past the cap, and waits for the answer on a
//! thread of its own, up to the `ask_timeout`: the cap, the timeout and the notice announcing the
//! request are the supervisor's, and a proxy that sends more than it is owed only fills its own
//! queue. The reader that takes in parks is the one that takes in confirmations, so it waits on
//! nothing but the socket: a park it could not let in at once would hold every `--session` answer
//! behind it. What it answers on the spot, a deny or a declined refresh, waits at most
//! [`SEND_WAIT`] for room on the socket; a proxy that leaves no room for that long has stopped
//! reading, and the link ends.
//!
//! **Every upstream connection is the supervisor's.** Before it would resolve a name the proxy asks
//! whether the request may connect ([`Link::check`]), and where it would dial it asks for the
//! connection ([`Link::connect`]), which crosses as a descriptor. The supervisor answers both from
//! its own copy of what the decision reads ([`Judge`]), each on a thread of its own and no more of
//! them at once than twice the policy's connection bound (a connection of the proxy asks one at a
//! time, an HTTP/2 tunnel two): the reader never waits on a name or a dial. One thread writes the
//! answers, and a question stops counting against that bound just before its answer is written,
//! so the next question the proxy asks on reading it finds the room it left.

mod judge;
pub(super) mod wire;

use judge::Serving;
pub(crate) use judge::{Asked, Judge, Plane};

use super::events::Emitter;
use super::inject::{CredentialRefresh, Started, Transfer};
use super::ssrf::ConnectRefusal;
use crate::allowlist::{EgressPolicy, Rule};
use crate::sandbox::caller::Identify;
use crate::sandbox::control::{PendingState, Verdict};
use crate::sandbox::given::Given;
use crate::sandbox::locks::{locked, read_locked, write_locked};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long the supervisor waits for the proxy to confirm an overlay, or a flush, before telling
/// whoever asked that it could not. The proxy's reader installs and confirms without waiting on
/// anything, so this is only ever reached by a proxy that has stopped reading. Below the control
/// socket's own ten-second bound, so the operator is told why rather than timing out.
const CONFIRM_WAIT: Duration = Duration::from_secs(5);

/// How long the supervisor waits for room to send the proxy one message before it takes the proxy
/// for one that has stopped reading, and ends the link. An honest proxy's reader hands whatever
/// could keep it from reading to a thread of its own. No longer than [`CONFIRM_WAIT`], so a push
/// that waited for room still answers the operator within it.
const SEND_WAIT: Duration = Duration::from_secs(5);
const _: () = assert!(SEND_WAIT.as_millis() <= CONFIRM_WAIT.as_millis());

/// The live `--session` rules, as the proxy folds them into the policy it decides with.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Overlay {
    pub(crate) allow: Given<Rule>,
    pub(crate) deny: Given<Rule>,
    /// `dontaudit` rules: a denied request matching one is still refused, only its log line is
    /// suppressed.
    pub(crate) mute: Vec<Rule>,
}

impl Overlay {
    /// Whether no rule is in force — the common case, in which the proxy decides with its policy as
    /// it was handed and builds nothing per request.
    pub(crate) fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty() && self.mute.is_empty()
    }
}

/// How the supervisor serves the requests a proxy parks: the queue the operator answers them from,
/// and the bounds the supervisor holds them to.
pub(crate) struct Parks {
    pub(crate) pending: Arc<PendingState>,
    /// The most requests parked at once; one more is denied without entering the queue.
    pub(crate) cap: usize,
    /// How long a parked request waits for its answer before it is denied (`[network]
    /// ask_timeout`); `None` waits until it is answered.
    pub(crate) timeout: Option<Duration>,
    /// Whether a parked request is announced on stderr (`[network] ask_notice`).
    pub(crate) notices: bool,
    /// The launch's notifier, which announces a parked request on the desktop under `[notify]`,
    /// whatever `notices` says; empty when the launch has none.
    ///
    /// Weak, because the threads that wait for an answer keep these parks, and a request nobody
    /// answers waits for as long as the process lives: a notifier they held would never be dropped,
    /// and it is its drop that waits for the last announcements to be delivered.
    pub(crate) notifier: std::sync::Weak<crate::sandbox::notify_sink::Notifier>,
}

impl Parks {
    /// How the requests a proxy deciding with `policy` parks are served from `pending`: the cap,
    /// and the timeout and notice that policy sets. Read by the supervisor from its own copy, so the
    /// notice it prints and the refusal the proxy then leaves unannounced follow one setting.
    pub(crate) fn for_policy(policy: &EgressPolicy, pending: Arc<PendingState>) -> Self {
        Parks {
            pending,
            cap: crate::sandbox::control::ASK_PENDING_CAP,
            timeout: policy.ask_timeout(),
            notices: policy.ask_notice(),
            notifier: std::sync::Weak::new(),
        }
    }

    /// These parks, announced by `notifier` too.
    pub(crate) fn announced_by(
        mut self,
        notifier: Option<&Arc<crate::sandbox::notify_sink::Notifier>>,
    ) -> Self {
        self.notifier = notifier.map(Arc::downgrade).unwrap_or_default();
        self
    }
}

/// What the supervisor tells the proxy, with a re-resolved credential set as `S` and a connection as
/// `C`: the [`Transfer`] and the descriptor handed over, or, in the document that crosses, the
/// transfer's own document as text and nothing for the connection, the descriptors beside the
/// message.
#[derive(Serialize, Deserialize)]
enum ToProxy<S = Transfer, C = OwnedFd> {
    /// The whole overlay, as of `version`.
    Overlay { version: u64, overlay: Overlay },
    /// The answer to the request the proxy parked as `id`.
    Answer { id: u64, verdict: Verdict },
    /// The answer to the refresh the proxy asked for as `id`: the re-resolved set, or nothing when
    /// the supervisor declined or found nothing new, and whether a credential it was asked about is
    /// given up.
    Refreshed {
        id: u64,
        set: Option<S>,
        given_up: bool,
    },
    /// Apply everything reported so far, then say so under the same `id`.
    Flush { id: u64 },
    /// The request checked as `id` may connect.
    Checked { id: u64 },
    /// The connection asked for as `id`, reached at the `at`th of the `of` addresses its host may
    /// be reached at.
    Connected {
        id: u64,
        at: usize,
        of: usize,
        stream: C,
    },
    /// The check or the connection asked for as `id` is refused, and why.
    Refused { id: u64, refusal: ConnectRefusal },
    /// The program holding the connection handed over as `id`, or `None` when it cannot be named.
    Identified { id: u64, caller: Option<Named> },
}

/// A program as the supervisor names it to the proxy: its executable inside the cage, and the
/// SHA-256 of that executable's content, in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Named {
    pub(crate) exe: String,
    pub(crate) sha256: String,
}

impl From<crate::sandbox::caller::Caller> for Named {
    fn from(caller: crate::sandbox::caller::Caller) -> Self {
        Named {
            exe: caller.exe.to_string_lossy().into_owned(),
            sha256: caller.sha256.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }
}

impl<S, C> ToProxy<S, C> {
    /// This message with the set it carries, if any, made into what `set` makes of it, and the
    /// connection it hands over, if any, into what `stream` makes of it.
    fn try_map<T, D, E>(
        self,
        set: impl FnOnce(S) -> Result<T, E>,
        stream: impl FnOnce(C) -> Result<D, E>,
    ) -> Result<ToProxy<T, D>, E> {
        Ok(match self {
            ToProxy::Overlay { version, overlay } => ToProxy::Overlay { version, overlay },
            ToProxy::Answer { id, verdict } => ToProxy::Answer { id, verdict },
            ToProxy::Refreshed {
                id,
                set: s,
                given_up,
            } => ToProxy::Refreshed {
                id,
                set: s.map(set).transpose()?,
                given_up,
            },
            ToProxy::Flush { id } => ToProxy::Flush { id },
            ToProxy::Checked { id } => ToProxy::Checked { id },
            ToProxy::Connected {
                id,
                at,
                of,
                stream: s,
            } => ToProxy::Connected {
                id,
                at,
                of,
                stream: stream(s)?,
            },
            ToProxy::Refused { id, refusal } => ToProxy::Refused { id, refusal },
            ToProxy::Identified { id, caller } => ToProxy::Identified { id, caller },
        })
    }
}

impl ToProxy {
    /// This message as it crosses: its document, and the descriptors it hands over beside it.
    fn encode(self) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
        let handed = RefCell::new(Vec::new());
        let doc = self.try_map(
            |set| {
                let (bytes, fds) = set.into_parts();
                *handed.borrow_mut() = fds;
                String::from_utf8(bytes)
                    .map_err(|_| wire::invalid("a credential document that is not text"))
            },
            |stream| {
                handed.borrow_mut().push(stream);
                Ok(())
            },
        )?;
        let doc = serde_json::to_vec(&doc)
            .map_err(|_| wire::invalid("a message that does not encode"))?;
        Ok((doc, handed.into_inner()))
    }

    /// What the message `doc` holds comes to when some of its descriptors did not arrive, which is
    /// this process holding as many as it may. A connection is then one that was not reached, for
    /// the request that asked: the next may find room, and those being served go on. Nothing else
    /// that hands over descriptors can be done without them.
    fn short(doc: &[u8]) -> io::Result<Self> {
        match serde_json::from_slice::<ToProxy<String, ()>>(doc) {
            Ok(ToProxy::Connected { id, .. }) => Ok(ToProxy::Refused {
                id,
                refusal: ConnectRefusal::Unreachable,
            }),
            _ => Err(wire::invalid("a message short of what it hands over")),
        }
    }

    /// The message `doc` holds, with the descriptors `fds` handed over beside it. Those of a message
    /// that hands over none are closed; a connection handed over without its descriptor does not
    /// read.
    fn decode(doc: &[u8], fds: Vec<OwnedFd>) -> io::Result<Self> {
        let doc: ToProxy<String, ()> = serde_json::from_slice(doc)
            .map_err(|_| wire::invalid("a message that does not parse"))?;
        let fds = RefCell::new(Some(fds));
        doc.try_map(
            |text| {
                Ok(Transfer::from_parts(
                    text.into_bytes(),
                    fds.borrow_mut().take().unwrap_or_default(),
                ))
            },
            |()| {
                fds.borrow_mut()
                    .take()
                    .and_then(|fds| fds.into_iter().next())
                    .ok_or_else(|| wire::invalid("a connection handed over without its descriptor"))
            },
        )
    }
}

/// What the proxy tells the supervisor.
#[derive(Serialize, Deserialize)]
enum ToSupervisor {
    /// The overlay in force is the one sent as `version`, or a later one.
    Installed { version: u64 },
    /// A request no rule decides, to be asked about; answered under the same `id`. `path` is
    /// already masked of the credentials the proxy knows.
    Park {
        id: u64,
        host: String,
        port: u16,
        method: String,
        path: String,
    },
    /// The client of the request parked as `id` no longer waits for the answer. Sent once; the
    /// answer still comes.
    GaveUp { id: u64 },
    /// An injection target refused the credentials at these positions of the set in force:
    /// re-resolve, if the supervisor's bounds allow. Answered under the same `id`.
    Refresh { id: u64, refused: Vec<usize> },
    /// Everything the proxy reported before the flush the supervisor asked for as `id` is applied.
    Flushed { id: u64 },
    /// May the request `asked` connect? Answered under the same `id`, which the connections that
    /// follow name as `check`.
    Check { id: u64, asked: Asked },
    /// A connection for the request `asked`, which the check named `check` cleared, at the first of
    /// its host's addresses from the `from`th that answers. Answered under the same `id`.
    Connect {
        id: u64,
        asked: Asked,
        check: Option<u64>,
        from: usize,
    },
    /// Name the program holding the connection handed over with this message, whose request said
    /// what `stated` says about its client's connection (believed from the capture tap alone), and
    /// answer under the same `id`.
    Identify {
        id: u64,
        stated: Option<crate::sandbox::caller::Stated>,
    },
}

/// What came of a refresh the proxy asked for.
#[derive(Default)]
pub(crate) struct Renewal {
    /// The re-resolved set, or nothing when the supervisor declined or found nothing new.
    pub(crate) set: Option<Transfer>,
    /// Whether one of the credentials it was asked about is given up
    /// ([`CredentialRefresh::gives_up`]).
    pub(crate) given_up: bool,
}

/// An answer the proxy waits for, handed to the request that asked.
enum Reply {
    Verdict(Verdict),
    Refreshed(Renewal),
    Checked,
    Connected(TcpStream, usize, usize),
    Refused(ConnectRefusal),
    Identified(Option<Named>),
}

/// A request the supervisor cleared to connect: what was asked, and the check that cleared it, for
/// the connections that follow to name.
pub(crate) struct Checked {
    pub(crate) id: u64,
    pub(crate) asked: Asked,
}

/// The proxy's end: the overlay in force, and the way back to the supervisor.
pub(crate) struct Link {
    side: Arc<ProxySide>,
    /// The judge the supervisor's end answers with, while both ends are in one process: how a test
    /// reaches the supervisor's resolver and dial bound through the proxy it builds.
    #[cfg(test)]
    judge: Option<Arc<Judge>>,
}

/// What the proxy's end shares with its reader.
struct ProxySide {
    /// The overlay in force and the version it was sent as, swapped whole so a request reads one
    /// coherent overlay with one lock.
    overlay: RwLock<(u64, Arc<Overlay>)>,
    /// This end of the link, or `None` for an end no supervisor reaches.
    socket: Option<wire::Socket>,
    /// What this proxy has asked and not yet heard back about, each waiting for the answer sent
    /// under its id.
    waiting: Mutex<Waiting>,
}

/// The questions a proxy has asked the supervisor and not yet heard back about.
#[derive(Default)]
struct Waiting {
    /// The id the next one is sent under.
    next: u64,
    /// Where each one's answer is handed over, by id.
    replies: HashMap<u64, Sender<Reply>>,
}

impl ProxySide {
    /// An end on `socket`, holding an empty overlay until the supervisor sends one.
    fn on(socket: Option<wire::Socket>) -> Self {
        ProxySide {
            overlay: RwLock::new((0, Arc::new(Overlay::default()))),
            socket,
            waiting: Mutex::new(Waiting::default()),
        }
    }

    /// Send `message` to the supervisor, handing over `fd` with it when there is one. An error when
    /// this end reaches none, or the link has ended.
    fn say(&self, message: &ToSupervisor, fd: Option<&OwnedFd>) -> io::Result<()> {
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        let doc = serde_json::to_vec(message)
            .map_err(|_| wire::invalid("a message that does not encode"))?;
        match fd {
            Some(fd) => socket.send_up_handing(&doc, fd),
            None => socket.send_up(&doc),
        }
    }
}

impl Link {
    /// An end no supervisor reaches: its overlay is empty for good, a park is denied and a check or
    /// a connection is refused. All a test of the proxy's end alone needs.
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        Link {
            side: Arc::new(ProxySide::on(None)),
            #[cfg(test)]
            judge: None,
        }
    }

    /// The overlay in force. Taken once per decision, so a push landing mid-decision is the next
    /// decision's.
    pub(crate) fn overlay(&self) -> Arc<Overlay> {
        Arc::clone(&read_locked(&self.side.overlay).1)
    }

    /// Ask the supervisor about a request no rule decides, and wait for the answer — as long as the
    /// supervisor lets it wait. A deny when the answer cannot come: an end no supervisor reaches, or
    /// a link that closed while the request waited.
    ///
    /// `method` and `path` arrive masked of the credentials the proxy knows, and they and `host` are sent
    /// cut to what the supervisor's queue shows of them ([`shown`]), so the cut never leaves part of a
    /// credential behind unmasked.
    ///
    /// Whether the client still waits is asked of `gave_up` every `each`, until it says no, and the
    /// supervisor is then told, for whoever answers to read. The answer is waited for all the same.
    pub(crate) fn park(
        &self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        each: std::time::Duration,
        gave_up: impl Fn() -> bool,
    ) -> Verdict {
        let asked = |id| ToSupervisor::Park {
            id,
            host: shown(host).to_string(),
            port,
            method: shown(method).to_string(),
            path: shown(path).to_string(),
        };
        let Some((id, answer)) = self.put(asked, None) else {
            return Verdict::Deny;
        };
        let mut waits = true;
        loop {
            let answered = match waits {
                true => answer.recv_timeout(each),
                false => answer.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match answered {
                Ok(Reply::Verdict(verdict)) => return verdict,
                Err(RecvTimeoutError::Timeout) => {
                    if gave_up() {
                        waits = false;
                        let _ = self.side.say(&ToSupervisor::GaveUp { id }, None);
                    }
                }
                _ => return Verdict::Deny,
            }
        }
    }

    /// Ask the supervisor to re-resolve the credentials at the positions `refused` of the set in
    /// force, and wait for what came of it: no set, and none of them given up, when it cannot
    /// answer.
    pub(crate) fn refresh(&self, refused: Vec<usize>) -> Renewal {
        match self.ask(|id| ToSupervisor::Refresh { id, refused }) {
            Some(Reply::Refreshed(renewal)) => renewal,
            _ => Renewal::default(),
        }
    }

    /// Ask the supervisor whether the request `asked` may connect, and wait for the answer: the
    /// check that cleared it, or why it may not. [`ConnectRefusal::Unreachable`] when no answer can
    /// come.
    pub(super) fn check(&self, asked: &Asked) -> Result<Checked, ConnectRefusal> {
        let mut sent = 0;
        match self.ask(|id| {
            sent = id;
            ToSupervisor::Check {
                id,
                asked: asked.clone(),
            }
        }) {
            Some(Reply::Checked) => Ok(Checked {
                id: sent,
                asked: asked.clone(),
            }),
            Some(Reply::Refused(refusal)) => Err(refusal),
            _ => Err(ConnectRefusal::Unreachable),
        }
    }

    /// Ask the supervisor for a connection for the request `asked`, cleared by the check named
    /// `check`, at the first of its host's addresses from the `from`th that answers; and wait for
    /// it: the connection, the position it was reached at and how many addresses there are, or why
    /// there is none. [`ConnectRefusal::Unreachable`] when no answer can come.
    pub(super) fn connect(
        &self,
        asked: &Asked,
        check: Option<u64>,
        from: usize,
    ) -> Result<(TcpStream, usize, usize), ConnectRefusal> {
        match self.ask(|id| ToSupervisor::Connect {
            id,
            asked: asked.clone(),
            check,
            from,
        }) {
            Some(Reply::Connected(stream, at, of)) => Ok((stream, at, of)),
            Some(Reply::Refused(refusal)) => Err(refusal),
            _ => Err(ConnectRefusal::Unreachable),
        }
    }

    /// Send `doc` to the supervisor outside the link's own messages: a proxy that runs apart says
    /// once, first, that it serves ([`super::child`]), and the supervisor reads that before it starts
    /// the reader that takes in the rest.
    pub(super) fn announce(&self, doc: &[u8]) -> io::Result<()> {
        self.side
            .socket
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?
            .send_up(doc)
    }

    /// The judge the supervisor's end of this link answers with, when both ends are in this process.
    #[cfg(test)]
    pub(crate) fn judge(&self) -> Option<Arc<Judge>> {
        self.judge.clone()
    }

    /// Send the question `message` builds under a fresh id, and wait for its answer. `None` when the
    /// answer cannot come: an end no supervisor reaches, or a link that closed meanwhile.
    fn ask(&self, message: impl FnOnce(u64) -> ToSupervisor) -> Option<Reply> {
        self.ask_handing(message, None)
    }

    /// [`Self::ask`], handing over `fd` with the question.
    fn ask_handing(
        &self,
        message: impl FnOnce(u64) -> ToSupervisor,
        fd: Option<&OwnedFd>,
    ) -> Option<Reply> {
        self.ask_within(message, fd, None)
    }

    /// Send the question `message` builds under a fresh id, handing over `fd` with it when there is
    /// one: that id, and where its answer arrives. `None` when it cannot be sent.
    fn put(
        &self,
        message: impl FnOnce(u64) -> ToSupervisor,
        fd: Option<&OwnedFd>,
    ) -> Option<(u64, Receiver<Reply>)> {
        let (id, reply) = {
            let mut waiting = locked(&self.side.waiting);
            waiting.next += 1;
            let id = waiting.next;
            let (tx, rx) = channel();
            waiting.replies.insert(id, tx);
            (id, rx)
        };
        // Registered before it is sent, so an answer arriving at once finds where to go.
        if self.side.say(&message(id), fd).is_err() {
            locked(&self.side.waiting).replies.remove(&id);
            return None;
        }
        Some((id, reply))
    }

    /// [`Self::ask_handing`], giving up after `wait` when one is given: the question is then
    /// forgotten, and an answer arriving later finds nobody waiting for it.
    fn ask_within(
        &self,
        message: impl FnOnce(u64) -> ToSupervisor,
        fd: Option<&OwnedFd>,
        wait: Option<std::time::Duration>,
    ) -> Option<Reply> {
        let (id, reply) = self.put(message, fd)?;
        match wait {
            None => reply.recv().ok(),
            Some(wait) => {
                let answer = reply.recv_timeout(wait).ok();
                if answer.is_none() {
                    locked(&self.side.waiting).replies.remove(&id);
                }
                answer
            }
        }
    }

    /// Ask the supervisor which program holds the other end of `client`, the connection this proxy
    /// accepted, whose request said what `stated` says about its client's connection; and wait for
    /// the answer, [`IDENTIFY_WAIT`] at most. `None` when it cannot be named, or no answer came.
    pub(crate) fn identify(
        &self,
        client: &UnixStream,
        stated: Option<crate::sandbox::caller::Stated>,
    ) -> Option<Named> {
        let handed = OwnedFd::from(client.try_clone().ok()?);
        let asked = self.ask_within(
            |id| ToSupervisor::Identify { id, stated },
            Some(&handed),
            Some(IDENTIFY_WAIT),
        );
        match asked {
            Some(Reply::Identified(caller)) => caller,
            _ => None,
        }
    }

    /// Keep the reader from installing what it is sent, and so from confirming it, until the guard
    /// is dropped: how a test holds a push unconfirmed for as long as it needs.
    #[cfg(test)]
    pub(crate) fn stall_installs(&self) -> std::sync::RwLockReadGuard<'_, (u64, Arc<Overlay>)> {
        read_locked(&self.side.overlay)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // The supervisor's reader reads the end of the link on this, and ends the link with it, so
        // both readers end with the proxy.
        if let Some(socket) = &self.side.socket {
            socket.shutdown_write();
        }
    }
}

/// `text` cut to as much of it as the supervisor's queue shows. The queue keeps
/// [`SANITIZED_CHARS`](crate::sandbox::SANITIZED_CHARS) characters and marks a longer value as cut
/// ([`crate::sandbox::sanitize`]), so one character more shows the same row, and a message never
/// outgrows the link however long the value is.
fn shown(text: &str) -> &str {
    text.char_indices()
        .nth(crate::sandbox::SANITIZED_CHARS + 1)
        .map_or(text, |(at, _)| &text[..at])
}

/// How long the proxy waits for a program to be named. A walk reads the cage's `/proc` and may hash
/// an executable, which is milliseconds on a cache miss; one that has not answered by this is
/// treated as having named nobody, so a connection never waits on it for good.
const IDENTIFY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The supervisor's end: how it reaches the proxy it serves.
#[derive(Clone)]
pub(crate) struct Supervisor {
    side: Arc<SupervisorSide>,
}

/// What the supervisor's end shares with its reader.
struct SupervisorSide {
    /// The way to the proxy, until the link ends: taken out then, so nothing is sent after it.
    down: Mutex<Option<Arc<wire::Socket>>>,
    heard: Mutex<Heard>,
    changed: Condvar,
    /// How the requests this proxy parks are served, or `None` when nobody answers them: each is
    /// then denied as it arrives.
    parks: Option<Parks>,
    /// How the proxy's requests to re-resolve its credentials are served, or `None` when the
    /// launch has nothing to re-resolve: each is then declined as it arrives.
    refresh: Option<Arc<CredentialRefresh>>,
    /// How the proxy's checks and connections are answered.
    judge: Arc<Judge>,
    /// How the programs behind the proxy's connections are named, or `None` when the launch holds
    /// nothing for named programs: each question is then answered with no name.
    identify: Option<Arc<Identify>>,
    /// How many questions to name a program are being walked at once, held to [`NAMING_MAX`] by
    /// [`NamingSlot`].
    naming: Arc<std::sync::atomic::AtomicUsize>,
    /// How a thread of this end is started: [`named_thread`], or in a test one the host refuses.
    threads: fn(&str) -> std::thread::Builder,
    /// The way to the one thread that runs the admitted refreshes, while it runs.
    refreshes: Mutex<Option<Sender<(u64, Started)>>>,
    /// The way to the one thread that writes the answers to checks and connections, while it runs:
    /// each answer travels with the question's place against the judge's cap ([`write_answers`]).
    answers: Mutex<Option<Sender<(ToProxy, Serving)>>>,
}

/// What the supervisor knows of the proxy's overlay and of its flushes.
#[derive(Default)]
struct Heard {
    /// The last version sent, the most a confirmation is believed for.
    sent: u64,
    /// The version the proxy last said it has installed.
    installed: u64,
    /// The last flush asked for, the most an answer is believed for.
    flushes: u64,
    /// The last flush the proxy said it has done.
    flushed: u64,
    /// The link has ended: nothing more will be installed or flushed.
    closed: bool,
}

impl Supervisor {
    /// The judge this end answers the proxy's checks and connections with.
    #[cfg(test)]
    pub(crate) fn judge(&self) -> Arc<Judge> {
        Arc::clone(&self.side.judge)
    }

    /// The version the proxy last confirmed, so an overlay it already holds is not sent again.
    pub(crate) fn installed(&self) -> u64 {
        locked(&self.side.heard).installed
    }

    /// Send the overlay as `version` and wait until the proxy confirms it is in force. An error
    /// when the proxy is gone or has not confirmed within [`CONFIRM_WAIT`]: the overlay may then not
    /// be deciding its requests, and whoever asked for it must be told so.
    pub(crate) fn push(&self, version: u64, overlay: Overlay) -> io::Result<()> {
        // Taken before the send, which may itself wait for room, so the whole push is bounded.
        let deadline = Instant::now() + CONFIRM_WAIT;
        // Counted as sent before it is, so a confirmation that arrives the instant it is installed
        // is already believed.
        {
            let mut heard = locked(&self.side.heard);
            heard.sent = heard.sent.max(version);
        }
        // Noted before it is sent, so a connection the proxy asks for under this overlay is judged
        // under it too: the supervisor's copy may be ahead of the proxy's, never behind it.
        self.side.judge.sent(version, &overlay);
        send(&self.side, ToProxy::Overlay { version, overlay }).map_err(|_| gone())?;
        let heard = self.until(deadline, |heard| heard.installed >= version);
        if heard.installed >= version {
            return Ok(());
        }
        if heard.closed {
            return Err(gone());
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the proxy did not confirm the session rules",
        ))
    }

    /// Wait until everything the proxy reported before this call is applied, the link has ended, or
    /// [`CONFIRM_WAIT`] has passed: what the proxy reports is applied on this side, and a reader of
    /// it (the session's end, `--net-learn`) needs what the proxy decided, not what had arrived.
    pub(crate) fn flush(&self) {
        let deadline = Instant::now() + CONFIRM_WAIT;
        let id = {
            let mut heard = locked(&self.side.heard);
            heard.flushes += 1;
            heard.flushes
        };
        if send(&self.side, ToProxy::Flush { id }).is_ok() {
            drop(self.until(deadline, |heard| heard.flushed >= id));
        }
    }

    /// End the link from this side: the reader reads its end and lets go of what the proxy parked,
    /// and the proxy reads the end of its link, which is how a proxy that runs apart is told to
    /// stop. Every clone of this end is ended with it; the control plane keeps one for as long as it
    /// serves, so the launch's own end cannot wait for the last to drop.
    pub(crate) fn close(&self) {
        if let Some(socket) = locked(&self.side.down).clone() {
            socket.shutdown();
        }
    }

    /// What this end has heard, once `reached` holds of it, the link has ended, or `deadline` has
    /// passed.
    fn until(&self, deadline: Instant, reached: impl Fn(&Heard) -> bool) -> MutexGuard<'_, Heard> {
        let mut heard = locked(&self.side.heard);
        loop {
            if reached(&heard) || heard.closed {
                return heard;
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return heard;
            };
            heard = self
                .side
                .changed
                .wait_timeout(heard, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

/// What a push meets once the proxy has let go of its end.
fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the proxy is gone")
}

/// Serve the proxy at the other end of `socket`, which runs apart ([`super::child`]), with the
/// requests it parks served as `parks` says and its refreshes by `refresh`. The reader ends when the
/// proxy's end closes, or when [`Supervisor::close`] ends the link from this side, and so does every
/// thread waiting on a request it parked.
pub(super) fn supervising(
    socket: wire::Socket,
    judge: Arc<Judge>,
    parks: Parks,
    refresh: Option<Arc<CredentialRefresh>>,
    identify: Option<Arc<Identify>>,
) -> io::Result<Supervisor> {
    Ok(supervise(socket, judge, Some(parks), refresh, identify, named_thread)?.0)
}

/// A judge over the default policy: all a test that makes no connection needs.
#[cfg(test)]
pub(crate) fn default_judge() -> Arc<Judge> {
    let bytes = EgressPolicy::default()
        .encode()
        .expect("the default policy encodes");
    Arc::new(Judge::new(&bytes).expect("a judge over the default policy"))
}

/// Both ends of a link in this process, the supervisor's judging with `judge`, and the requests the
/// proxy parks and its refreshes served only as the test says: how a test builds the link a proxy
/// decides through.
#[cfg(test)]
pub(crate) fn joined(
    judge: Arc<Judge>,
    parks: Option<Parks>,
    refresh: Option<Arc<CredentialRefresh>>,
) -> (Link, Supervisor) {
    let (link, supervisor, _) =
        start(judge, parks, refresh, None, named_thread).expect("a link starts");
    (link, supervisor)
}

/// [`joined`] with nobody to answer a parked request or a refresh: all a test of the rules alone
/// needs.
#[cfg(test)]
pub(crate) fn pair() -> (Link, Supervisor) {
    joined(default_judge(), None, None)
}

/// [`joined`] with only the refreshes served: all a test of the refresh needs.
#[cfg(test)]
pub(crate) fn refreshing(refresh: Arc<CredentialRefresh>) -> (Link, Supervisor) {
    joined(default_judge(), None, Some(refresh))
}

/// A thread of the supervisor's end, named for what it waits on.
fn named_thread(name: &str) -> std::thread::Builder {
    std::thread::Builder::new().name(name.to_string())
}

/// The two readers of a link: the proxy's, and the supervisor's, which returns why the link ended
/// when the proxy's end is not what ended it.
#[cfg(test)]
type Readers = (JoinHandle<()>, JoinHandle<io::Result<()>>);

/// Both ends of a link in this process, keeping the two readers' handles, with the way the
/// supervisor's end starts its threads passed in.
#[cfg(test)]
fn start(
    judge: Arc<Judge>,
    parks: Option<Parks>,
    refresh: Option<Arc<CredentialRefresh>>,
    events: Option<Emitter>,
    threads: fn(&str) -> std::thread::Builder,
) -> io::Result<(Link, Supervisor, Readers)> {
    let (down, up) = wire::Socket::pair()?;
    #[cfg(test)]
    let held = Arc::clone(&judge);
    let (supervisor, supervisor_reader) = supervise(down, judge, parks, refresh, None, threads)?;
    let (link, proxy_reader) = attend(up, events)?;
    #[cfg(test)]
    let link = {
        let mut link = link;
        link.judge = Some(held);
        link
    };
    Ok((link, supervisor, (proxy_reader, supervisor_reader)))
}

/// The proxy's half of a link, on its end `socket`: the reader that installs and hands over what
/// the supervisor sends, and the thread that answers the supervisor's flushes of what `events`
/// reported. Both end with the link.
pub(super) fn attend(
    socket: wire::Socket,
    events: Option<Emitter>,
) -> io::Result<(Link, JoinHandle<()>)> {
    let side = Arc::new(ProxySide::on(Some(socket)));
    let (flushes, asked) = channel();
    {
        let side = Arc::clone(&side);
        named_thread("sbx-link-flush")
            .spawn(move || run_flushes(&side, events.as_ref(), &asked))?;
    }
    let reader = {
        let side = Arc::clone(&side);
        named_thread("sbx-link-proxy").spawn(move || read_supervisor(&side, &flushes))?
    };
    Ok((
        Link {
            side,
            #[cfg(test)]
            judge: None,
        },
        reader,
    ))
}

/// The supervisor's half of a link, on its end `socket`: the reader that takes in what the proxy
/// says, with the requests it parks served as `parks` says and its refreshes by `refresh`, and the
/// thread that runs the refreshes.
fn supervise(
    socket: wire::Socket,
    judge: Arc<Judge>,
    parks: Option<Parks>,
    refresh: Option<Arc<CredentialRefresh>>,
    identify: Option<Arc<Identify>>,
    threads: fn(&str) -> std::thread::Builder,
) -> io::Result<(Supervisor, JoinHandle<io::Result<()>>)> {
    socket.send_wait(SEND_WAIT)?;
    let socket = Arc::new(socket);
    let side = Arc::new(SupervisorSide {
        down: Mutex::new(Some(Arc::clone(&socket))),
        heard: Mutex::new(Heard::default()),
        changed: Condvar::new(),
        parks,
        refresh,
        judge,
        identify,
        naming: Arc::default(),
        threads,
        refreshes: Mutex::new(None),
        answers: Mutex::new(None),
    });
    // One thread runs every refresh, started here and ended with the link, rather than one per
    // refresh: a process a refresh starts — a signer handed a new key — is tied to the thread that
    // started it, since its cage arms the parent-death signal, which follows that thread and not
    // the process. A thread that ended with its refresh would take the new signer down with it.
    if let Some(refresh) = side.refresh.clone() {
        let (jobs, queued) = channel();
        let running = Arc::clone(&side);
        if threads("sbx-refresh")
            .spawn(move || run_refreshes(&running, &refresh, &queued))
            .is_ok()
        {
            *locked(&side.refreshes) = Some(jobs);
        }
    }
    // One thread writes every answer to a check or a connection, so a question's place is given
    // back before its answer can be read ([`write_answers`]). Without it each question is refused
    // busy ([`serve_question`]).
    let (answers, to_write) = channel();
    let writing = Arc::clone(&side);
    if threads("sbx-link-answers")
        .spawn(move || write_answers(&writing, &to_write))
        .is_ok()
    {
        *locked(&side.answers) = Some(answers);
    }
    let reading = Arc::clone(&side);
    match named_thread("sbx-link-supervisor").spawn(move || read_proxy(&reading, &socket)) {
        Ok(reader) => Ok((Supervisor { side }, reader)),
        Err(e) => {
            // The refresh and answer threads end once nothing can queue work for them.
            locked(&side.refreshes).take();
            locked(&side.answers).take();
            Err(e)
        }
    }
}

/// The proxy's reader: install what the supervisor sends, then say so, hand each answer to the
/// request waiting on it, and each flush to the flush thread. Ends with the link, or at the first
/// message it cannot read, and ends the link then; a request still waiting is denied.
fn read_supervisor(side: &ProxySide, flushes: &Sender<u64>) {
    let Some(socket) = &side.socket else {
        return;
    };
    while let Ok(Some(wire::Arrived { doc, fds, short })) = socket.recv_arrived() {
        let message = match short {
            true => ToProxy::short(&doc),
            false => ToProxy::decode(&doc, fds),
        };
        let Ok(message) = message else {
            break;
        };
        match message {
            ToProxy::Overlay { version, overlay } => {
                let installed = {
                    let mut current = write_locked(&side.overlay);
                    if version > current.0 {
                        *current = (version, Arc::new(overlay));
                    }
                    current.0
                };
                // Confirmed only once installed: the supervisor answers the operator on this, and
                // the next request must be decided with what it confirmed.
                let _ = side.say(&ToSupervisor::Installed { version: installed }, None);
            }
            ToProxy::Answer { id, verdict } => hand_over(side, id, Reply::Verdict(verdict)),
            ToProxy::Refreshed { id, set, given_up } => {
                hand_over(side, id, Reply::Refreshed(Renewal { set, given_up }))
            }
            ToProxy::Checked { id } => hand_over(side, id, Reply::Checked),
            ToProxy::Connected { id, at, of, stream } => {
                hand_over(side, id, Reply::Connected(TcpStream::from(stream), at, of));
            }
            ToProxy::Refused { id, refusal } => hand_over(side, id, Reply::Refused(refusal)),
            ToProxy::Identified { id, caller } => hand_over(side, id, Reply::Identified(caller)),
            // Not flushed here: the reader would stop reading for as long as the flush takes.
            ToProxy::Flush { id } => {
                let _ = flushes.send(id);
            }
        }
    }
    // Ended before the waiting requests are let go, so one that asks from here on fails to send
    // rather than waiting for an answer nobody will read.
    socket.shutdown();
    locked(&side.waiting).replies.clear();
}

/// Hand the answer sent under `id` to the request waiting for it, if one still is.
fn hand_over(side: &ProxySide, id: u64, reply: Reply) {
    if let Some(waiting) = locked(&side.waiting).replies.remove(&id) {
        let _ = waiting.send(reply);
    }
}

/// The proxy's flush thread: for each flush the supervisor asks for, wait until everything
/// reported through `events` before it is applied, then say so. With nothing reporting there is
/// nothing to wait for. Ends with the reader.
fn run_flushes(side: &ProxySide, events: Option<&Emitter>, asked: &Receiver<u64>) {
    for id in asked {
        if let Some(events) = events {
            events.flush();
        }
        let _ = side.say(&ToSupervisor::Flushed { id }, None);
    }
}

/// The supervisor's reader: take in what the proxy confirms, the requests it parks, its refreshes
/// and its flushes. Ends with the link, or at the first message it cannot read, which it returns.
/// Either way it then ends the link, which ends the proxy's reader, and lets go of the requests the
/// proxy had parked, which ends the threads waiting on them.
fn read_proxy(side: &Arc<SupervisorSide>, socket: &wire::Socket) -> io::Result<()> {
    // One buffer for every message: a message may be as long as a request path, and a buffer that
    // large allocated per message is a mapping made and unmade per request.
    let mut buf = vec![0u8; wire::MAX_UP];
    let ended = loop {
        let (doc, handed) = match socket.recv_up_into(&mut buf) {
            Ok(Some((n, handed))) => (&buf[..n], handed),
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        };
        let Ok(message) = serde_json::from_slice::<ToSupervisor>(doc) else {
            break Err(wire::invalid("a message that does not parse"));
        };
        // The one message that hands over a descriptor is the connection to name, and it hands
        // over exactly that one: anything else that carries one, or that one without it, is a
        // message this reader cannot read.
        let handed = match (&message, handed) {
            (ToSupervisor::Identify { .. }, Some(fd)) => Some(fd),
            (ToSupervisor::Identify { .. }, None) => {
                break Err(wire::invalid("a connection to name handed over without it"));
            }
            (_, Some(_)) => break Err(wire::invalid("a message handing over a descriptor")),
            (_, None) => None,
        };
        match message {
            ToSupervisor::Installed { version } => {
                let mut heard = locked(&side.heard);
                heard.installed = heard.installed.max(version.min(heard.sent));
                side.changed.notify_all();
            }
            ToSupervisor::Park {
                id,
                host,
                port,
                method,
                path,
            } => serve_park(side, id, &host, port, &method, &path),
            ToSupervisor::GaveUp { id } => {
                if let Some(parks) = &side.parks {
                    parks.pending.gave_up(id);
                }
            }
            ToSupervisor::Refresh { id, refused } => serve_refresh(side, id, &refused),
            ToSupervisor::Flushed { id } => {
                let mut heard = locked(&side.heard);
                heard.flushed = heard.flushed.max(id.min(heard.flushes));
                side.changed.notify_all();
            }
            ToSupervisor::Check { id, asked } => serve_question(side, id, Question::Check(asked)),
            ToSupervisor::Connect {
                id,
                asked,
                check,
                from,
            } => serve_question(side, id, Question::Connect { asked, check, from }),
            ToSupervisor::Identify { id, stated } => {
                if let Some(fd) = handed {
                    serve_identify(side, id, stated, fd);
                }
            }
        }
    };
    locked(&side.down).take();
    socket.shutdown();
    locked(&side.heard).closed = true;
    side.changed.notify_all();
    // The refresh thread ends once the refresh it may be running does, and the answer thread once
    // the questions still being answered have handed it theirs.
    locked(&side.refreshes).take();
    locked(&side.answers).take();
    // Nobody is left to hear these answers, and a thread waiting without a timeout would otherwise
    // outlive the proxy that parked the request.
    if let Some(parks) = &side.parks {
        parks.pending.answer_all(Verdict::Deny);
    }
    ended
}

/// Name the program holding the connection `fd`, on a thread of its own since naming it reads the
/// cage's `/proc` and may hash an executable, and answer under `id`. Answered with no name at once
/// when the launch names no program, or no thread can be started: the proxy waits for an answer
/// either way, and nothing else will send it.
fn serve_identify(
    side: &Arc<SupervisorSide>,
    id: u64,
    stated: Option<crate::sandbox::caller::Stated>,
    fd: OwnedFd,
) {
    let unnamed = || {
        let _ = send(side, ToProxy::Identified { id, caller: None });
    };
    let Some(identify) = side.identify.clone() else {
        return unnamed();
    };
    // Held to a ceiling, as every other piece of supervisor work a cage can start is: past it a
    // question is answered with no name at once, which no rule names.
    let Some(slot) = NamingSlot::take(&side.naming) else {
        return unnamed();
    };
    let naming = Arc::clone(side);
    let started = (side.threads)("sbx-identify").spawn(move || {
        let _slot = slot;
        let client = UnixStream::from(fd);
        let caller = identify.caller(&client, stated).map(Named::from);
        let _ = send(&naming, ToProxy::Identified { id, caller });
    });
    if started.is_err() {
        unnamed();
    }
}

/// One of the [`NAMING_MAX`] questions the supervisor walks at once, given back when it is dropped:
/// at the end of the walk, on a thread that could not start, and on a walk that panics, so no path
/// leaves a slot taken for good.
struct NamingSlot(Arc<std::sync::atomic::AtomicUsize>);

impl NamingSlot {
    /// A slot counted in `count`, or `None` when all are taken.
    fn take(count: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        let count = Arc::clone(count);
        if count.fetch_add(1, Ordering::SeqCst) >= NAMING_MAX {
            count.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(NamingSlot(count))
    }
}

impl Drop for NamingSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many questions to name a program the supervisor walks at once. Each reads the cage's
/// `/proc` and may hash an executable, so a cage opening connections faster than they are answered
/// is answered with no name past this rather than with a thread each.
const NAMING_MAX: usize = 16;

/// Let a request the proxy parked into the queue and wait for its answer on a thread of its own, or
/// deny it at once: nobody serves parks, the queue is full, or the host is one the judge refuses
/// whatever the answer ([`crate::allowlist::is_request_host`]), which an operator is then never
/// asked about. When no thread can be started, the request leaves the queue with whatever answer it
/// was given in between.
fn serve_park(
    side: &Arc<SupervisorSide>,
    id: u64,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
) {
    let Some(parks) = &side.parks else {
        return answer(side, id, Verdict::Deny);
    };
    if !crate::allowlist::is_request_host(host) {
        return answer(side, id, Verdict::Deny);
    }
    let Some(parked) = parks.pending.enqueue(host, port, method, path, parks.cap) else {
        return answer(side, id, Verdict::Deny);
    };
    parks.pending.asked_as(parked.seq, id);
    let (pending, timeout, notices) = (Arc::clone(&parks.pending), parks.timeout, parks.notices);
    let notifier = parks.notifier.clone();
    let waiter = Arc::clone(side);
    let destination = (host.to_string(), port);
    // Handed over once the thread exists: a thread that cannot be started leaves the request here,
    // with the answer an operator may already have given it.
    let (hand, handed) = channel::<crate::sandbox::control::Parked>();
    let started = (side.threads)("sbx-park-wait").spawn(move || {
        let Ok(parked) = handed.recv() else {
            return;
        };
        // Before the stderr notice, which may block where this never does. Off stderr, since that
        // notice is the line a parked request has there.
        let asking = notifier.upgrade().map(|notifier| {
            notifier.ask_off_stderr(crate::notify::Block::waiting(
                format!("{}:{}", parked.host, parked.port),
                "request",
                timeout,
                "sbx net pending",
            ))
        });
        // Printed here rather than by the reader, which must not wait on a stderr that blocks.
        if notices {
            let (head, allow, deny) = park_notice(
                &crate::sandbox::control::format_id(
                    std::process::id(),
                    parked.seq,
                    crate::sandbox::control::incarnation(),
                ),
                &parked,
            );
            super::print_egress_notice(&head, &[("allow", &allow), ("deny", &deny)]);
        }
        let since = Instant::now();
        let verdict = pending.wait(parked, timeout);
        let ran_out = timeout.is_some_and(|timeout| since.elapsed() >= timeout);
        if let Some(asking) = asking
            && ran_out
            && verdict == Verdict::Deny
        {
            asking.ran_out();
        }
        answer_park(&waiter, id, &destination.0, destination.1, verdict);
    });
    match started {
        Ok(_) => {
            let _ = hand.send(parked);
        }
        Err(_) => answer_park(side, id, host, port, parks.pending.withdraw(parked)),
    }
}

/// Answer the request the proxy parked for `host:port` as `id` with `verdict`. An allow is noted
/// first, for the check that request makes next: an operator's allow is a connection the
/// supervisor's own copy of the policy would refuse.
fn answer_park(side: &SupervisorSide, id: u64, host: &str, port: u16, verdict: Verdict) {
    if verdict == Verdict::Allow {
        side.judge.grant(host, port);
    }
    answer(side, id, verdict);
}

/// A question about an upstream connection, as the proxy asked it.
enum Question {
    Check(Asked),
    Connect {
        asked: Asked,
        check: Option<u64>,
        from: usize,
    },
}

/// Answer a question about an upstream connection on a thread of its own, since the answer may wait
/// on a name or a dial; or refuse it at once when the judge is already answering as many as it
/// answers at once, or no thread can be started. The proxy's request waits for an answer either
/// way.
///
/// The answer is handed to the answer thread with the question's place against the cap, and that
/// thread gives the place back before it writes. Given back after the write, the place could still
/// be held when the proxy reads the answer and asks its next question at once, and that question
/// would be refused busy although the proxy has kept to its bound.
fn serve_question(side: &Arc<SupervisorSide>, id: u64, question: Question) {
    let Some(serving) = side.judge.enter() else {
        return refuse(side, id, ConnectRefusal::Busy);
    };
    let Some(answers) = locked(&side.answers).clone() else {
        return refuse(side, id, ConnectRefusal::Busy);
    };
    let answering = Arc::clone(side);
    let started = (side.threads)("sbx-link-connect").spawn(move || {
        let judge = &answering.judge;
        // A resolver that panics is answered like a host that cannot be reached: the proxy waits
        // for this answer, and nothing else will send it.
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match question {
            Question::Check(asked) => judge.check(id, &asked).map(|()| ToProxy::Checked { id }),
            Question::Connect { asked, check, from } => {
                judge
                    .connect(&asked, check, from)
                    .map(|(stream, at, of)| ToProxy::Connected {
                        id,
                        at,
                        of,
                        stream: stream.into(),
                    })
            }
        }))
        .unwrap_or(Err(ConnectRefusal::Unreachable))
        .unwrap_or_else(|refusal| ToProxy::Refused { id, refusal });
        // The answer thread has ended only once the link has; the answer is then sent here, where
        // it fails as every send after the link does.
        if let Err(std::sync::mpsc::SendError((answer, serving))) = answers.send((answer, serving))
        {
            drop(serving);
            settle(answer, |message| send(&answering, message));
        }
    });
    if started.is_err() {
        refuse(side, id, ConnectRefusal::Busy);
    }
}

/// The answer thread: write each answer to a check or a connection, giving back the place its
/// question held against the judge's cap just before. Ends once the link has ended and every
/// answer handed to it is written.
///
/// Given back before the write because the proxy may ask its next question as soon as it reads the
/// answer, and nothing it reads can come before the write. The bound still holds against a proxy
/// that stops reading: an answer waiting here keeps its place, so at most the cap wait, and one
/// more is being written.
fn write_answers(side: &SupervisorSide, queued: &Receiver<(ToProxy, Serving)>) {
    for (answer, serving) in queued {
        drop(serving);
        settle(answer, |message| send(side, message));
    }
}

/// Send `answer` to the check or the connection it answers, or a refusal under the same `id` when it
/// cannot be sent: the kernel refuses to hand over a descriptor when this user has too many between
/// processes, and a refusal hands over none. The proxy waits for an answer, and nothing else will
/// send it.
fn settle(answer: ToProxy, mut send: impl FnMut(ToProxy) -> io::Result<()>) {
    let id = match &answer {
        ToProxy::Connected { id, .. } | ToProxy::Checked { id } => Some(*id),
        _ => None,
    };
    if send(answer).is_err()
        && let Some(id) = id
    {
        let refusal = ConnectRefusal::Unreachable;
        let _ = send(ToProxy::Refused { id, refusal });
    }
}

/// Refuse the check or the connection the proxy asked for as `id`, unless the link has ended.
fn refuse(side: &SupervisorSide, id: u64, refusal: ConnectRefusal) {
    let _ = send(side, ToProxy::Refused { id, refusal });
}

/// Hand a refresh the proxy asked for, the credentials at the positions `refused` having been
/// refused, to the refresh thread, or decline at once: nothing to re-resolve, the refresher's bounds
/// refuse it ([`CredentialRefresh::start`]), or no refresh thread could be started. Declined, the
/// proxy is still told whether one of them is given up ([`CredentialRefresh::gives_up`]).
fn serve_refresh(side: &SupervisorSide, id: u64, refused: &[usize]) {
    let Some(refresh) = &side.refresh else {
        refreshed(side, id, None, false);
        return;
    };
    let Some(started) = refresh.start(refused) else {
        refreshed(side, id, None, refresh.gives_up(refused, &[]));
        return;
    };
    // A refresh that cannot be handed over drops its admission with it, so the next is admitted.
    let queued = locked(&side.refreshes)
        .as_ref()
        .is_some_and(|jobs| jobs.send((id, started)).is_ok());
    if !queued {
        refreshed(side, id, None, false);
    }
}

/// The refresh thread: run each admitted refresh in turn and answer it. Ends when the link does.
fn run_refreshes(
    side: &SupervisorSide,
    refresh: &CredentialRefresh,
    queued: &Receiver<(u64, Started)>,
) {
    for (id, started) in queued {
        let named = started.named().to_vec();
        // A resolver that panics is answered like one that failed: the proxy waits for this answer,
        // and nothing else will send it. A panic after the set was offered answers a second time,
        // which finds nobody waiting.
        let offered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            refresh.finish(started, |set, given_up| {
                refreshed(side, id, Some(set), given_up)
            })
        }))
        .unwrap_or(false);
        if !offered {
            refreshed(side, id, None, refresh.gives_up(&named, &[]));
        }
    }
}

/// Send the answer to the request the proxy parked as `id`, unless the link has ended.
fn answer(side: &SupervisorSide, id: u64, verdict: Verdict) {
    let _ = send(side, ToProxy::Answer { id, verdict });
}

/// Answer the refresh the proxy asked for as `id` with `set`, or with nothing when `set` cannot be
/// sent (it names more plugins than one message hands over, or the send fails): the proxy waits for
/// an answer, and nothing else will send it. `given_up` goes with either. Whether `set` itself was
/// sent, which is what the supervisor's copy is replaced on ([`CredentialRefresh::finish`]).
fn refreshed(side: &SupervisorSide, id: u64, set: Option<Transfer>, given_up: bool) -> bool {
    let answer = |set| ToProxy::Refreshed { id, set, given_up };
    if send(side, answer(set)).is_ok() {
        return true;
    }
    let _ = send(side, answer(None));
    false
}

/// Send `message` to the proxy. An error when the link has ended, or when the proxy leaves no room
/// for the message within [`SEND_WAIT`], which ends the link: that proxy has stopped reading.
fn send(side: &SupervisorSide, message: ToProxy) -> io::Result<()> {
    // Taken out of the lock before sending, so a send waiting for room holds up no other.
    let socket = locked(&side.down).clone().ok_or_else(gone)?;
    let (doc, fds) = message.encode()?;
    let sent = socket.send_down(&doc, &fds);
    if sent
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    {
        // Wakes this end's reader, which ends the link the one way a link ends.
        socket.shutdown();
    }
    sent
}

/// The notice announcing a parked request, and the two commands that answer it, composed from the
/// forms the queue stores: what the proxy sent is the cage's choice, and the operator's terminal
/// prints only what the queue filtered.
fn park_notice(id: &str, parked: &crate::sandbox::control::Parked) -> (String, String, String) {
    (
        format!(
            "egress decision needed [{id}] {} {}:{}{}",
            parked.method, parked.host, parked.port, parked.path
        ),
        format!("sbx net pending allow {id}"),
        format!("sbx net pending deny {id}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overlay(allow: &str) -> Overlay {
        Overlay {
            allow: vec![crate::allowlist::classify(allow).unwrap()].into(),
            ..Overlay::default()
        }
    }

    /// A confirmed push is the overlay the proxy decides with: nothing is left to arrive after the
    /// supervisor has heard back.
    #[test]
    fn a_confirmed_overlay_is_already_in_force() {
        let (link, supervisor) = pair();
        assert!(link.overlay().is_empty());
        supervisor.push(1, overlay("api.test")).unwrap();
        assert_eq!(supervisor.installed(), 1);
        assert_eq!(
            link.overlay().allow.rules(),
            overlay("api.test").allow.rules()
        );
    }

    /// An older overlay arriving after a newer one does not replace it.
    #[test]
    fn a_stale_overlay_does_not_replace_a_newer_one() {
        let (link, supervisor) = pair();
        supervisor.push(2, overlay("new.test")).unwrap();
        supervisor.push(1, overlay("old.test")).unwrap();
        assert_eq!(
            link.overlay().allow.rules(),
            overlay("new.test").allow.rules()
        );
        assert_eq!(supervisor.installed(), 2);
    }

    /// A proxy that is gone cannot confirm, and the supervisor says so rather than waiting.
    #[test]
    fn a_push_to_a_proxy_that_is_gone_is_an_error() {
        let (link, supervisor, (proxy_reader, supervisor_reader)) =
            start(default_judge(), None, None, None, named_thread).unwrap();
        drop(link);
        supervisor_reader.join().unwrap().unwrap();
        proxy_reader.join().unwrap();
        let e = supervisor.push(1, overlay("api.test")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Both readers end with the proxy, whatever the supervisor's end is doing: a process that
    /// stands up a proxy per app keeps no thread per proxy it is done with.
    #[test]
    fn both_readers_end_once_the_proxy_lets_go() {
        let (link, supervisor, (proxy_reader, supervisor_reader)) =
            start(default_judge(), None, None, None, named_thread).unwrap();
        supervisor.push(1, overlay("api.test")).unwrap();
        drop(link);
        supervisor_reader.join().unwrap().unwrap();
        proxy_reader.join().unwrap();
        drop(supervisor);
    }

    /// A confirmation is not believed beyond what was sent: a proxy claiming a version the
    /// supervisor never sent is taken at no more than the last version the supervisor did send, so
    /// it cannot make every later push look confirmed in advance.
    #[test]
    fn a_confirmation_beyond_what_was_sent_is_not_believed() {
        let (link, supervisor) = pair();
        link.side
            .say(&ToSupervisor::Installed { version: u64::MAX }, None)
            .unwrap();
        supervisor.push(1, overlay("api.test")).unwrap();
        assert_eq!(supervisor.installed(), 1);
    }

    #[test]
    fn a_detached_end_holds_an_empty_overlay() {
        assert!(Link::detached().overlay().is_empty());
    }

    /// How long a test waits for an answer it expects. Generous: what is asserted is which answer
    /// comes, and a defect that sends none fails here instead of hanging the suite.
    const ANSWER_WAIT: Duration = Duration::from_secs(10);

    /// Parks served into `pending`, with no notice and no notifier.
    fn parks(pending: &Arc<PendingState>, cap: usize, timeout: Option<Duration>) -> Parks {
        Parks {
            pending: Arc::clone(pending),
            cap,
            timeout,
            notices: false,
            notifier: std::sync::Weak::new(),
        }
    }

    /// Park `host` through `link`, for a client that goes on waiting.
    fn park_here(link: &Link, host: &str, port: u16, path: &str) -> Verdict {
        link.park(host, port, "GET", path, ANSWER_WAIT, || false)
    }

    /// Park `host` through `link` from a thread of its own; the verdict arrives on the receiver.
    fn park_on(link: &Arc<Link>, host: &str) -> Receiver<Verdict> {
        let (tx, rx) = channel();
        let (link, host) = (Arc::clone(link), host.to_string());
        std::thread::spawn(move || {
            let _ = tx.send(park_here(&link, &host, 443, "/v1"));
        });
        rx
    }

    /// The requests `pending` lists, once there are `n` of them.
    fn listed(pending: &PendingState, n: usize) -> Vec<crate::sandbox::control::PendingRow> {
        let deadline = Instant::now() + ANSWER_WAIT;
        loop {
            let rows = pending.list();
            if rows.len() >= n || Instant::now() >= deadline {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A request the proxy parks is queued on the supervisor's side, where the operator answers it,
    /// and the answer is what the proxy's request is decided with.
    #[test]
    fn a_parked_request_is_decided_by_the_answer_given_to_the_supervisors_queue() {
        for verdict in [Verdict::Allow, Verdict::Deny] {
            let pending = Arc::new(PendingState::new());
            let link = Arc::new(joined(default_judge(), Some(parks(&pending, 4, None)), None).0);
            let asking = park_on(&link, "api.test");
            let rows = listed(&pending, 1);
            assert_eq!(
                rows.iter()
                    .map(|r| (
                        r.host.as_str(),
                        r.port,
                        r.method.as_deref(),
                        r.path.as_str()
                    ))
                    .collect::<Vec<_>>(),
                [("api.test", 443, Some("GET"), "/v1")]
            );
            assert_eq!(
                pending.answer_like(rows[0].seq, verdict),
                Some(("api.test".to_string(), 443, 1))
            );
            assert_eq!(asking.recv_timeout(ANSWER_WAIT), Ok(verdict));
            assert!(pending.list().is_empty());
        }
    }

    /// A request whose client gives up while it waits is listed as such, once: the client is not
    /// asked about again. The answer still reaches whoever parked it.
    #[test]
    fn a_client_that_gives_up_is_told_once_and_the_answer_still_arrives() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        let pending = Arc::new(PendingState::new());
        let link = Arc::new(joined(default_judge(), Some(parks(&pending, 4, None)), None).0);
        let _other = park_on(&link, "other.test");
        listed(&pending, 1);
        let (left, said) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let (tx, verdict) = channel();
        let (asking, leaves, counted) = (Arc::clone(&link), Arc::clone(&left), Arc::clone(&said));
        std::thread::spawn(move || {
            let gave_up = || leaves.load(SeqCst) && counted.fetch_add(1, SeqCst) < usize::MAX;
            let each = Duration::from_millis(1);
            let _ = tx.send(asking.park("api.test", 443, "POST", "/v1", each, gave_up));
        });
        let marks = |rows: Vec<crate::sandbox::control::PendingRow>| -> Vec<bool> {
            rows.iter().map(|row| row.gave_up).collect()
        };
        assert_eq!(marks(listed(&pending, 2)), [false, false]);
        left.store(true, SeqCst);
        let deadline = Instant::now() + ANSWER_WAIT;
        while marks(pending.list()) != [false, true] && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let rows = pending.list();
        assert_eq!(marks(rows.clone()), [false, true]);
        // Long enough for many more looks, were it still looked at.
        assert!(verdict.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(said.load(SeqCst), 1);
        pending.answer_like(rows[1].seq, Verdict::Allow);
        assert_eq!(verdict.recv_timeout(ANSWER_WAIT), Ok(Verdict::Allow));
    }

    /// The `ask_timeout` is the supervisor's: a request nobody answers is denied when the
    /// supervisor stops waiting, and leaves the queue.
    #[test]
    fn the_supervisor_times_a_parked_request_out() {
        let pending = Arc::new(PendingState::new());
        let link = Arc::new(
            joined(
                default_judge(),
                Some(parks(&pending, 4, Some(Duration::from_millis(50)))),
                None,
            )
            .0,
        );
        assert_eq!(
            park_on(&link, "api.test").recv_timeout(ANSWER_WAIT),
            Ok(Verdict::Deny)
        );
        assert!(
            pending.list().is_empty(),
            "a timed-out request leaves the queue"
        );
    }

    /// A request that waits is announced by the launch's notifier, with the host it goes to and the
    /// command that lists it, and nothing of its verb or path, and the announcement is taken back
    /// once it is answered, not when its time ran out. The setting that silences the stderr notice
    /// has no say in it. One denied at once waits for nobody and is not announced, past the cap or
    /// for a host no request can name; nor is any when `[notify]` turns the event off.
    #[test]
    fn a_request_that_waits_is_announced_and_one_denied_at_once_is_not() {
        use crate::notify::{NotifyEvent, NotifyMode, NotifyPolicy};
        use crate::sandbox::notify_sink::{Notifier, Sink};
        use std::sync::Mutex;
        struct Recorder(Arc<Mutex<Vec<String>>>);
        impl Sink for Recorder {
            fn deliver(&mut self, _: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
                panic!("the stderr notice is the line a parked request has there")
            }
            fn deliver_off_stderr(
                &mut self,
                summary: &str,
                body: &str,
                _: Option<u32>,
            ) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(format!("{summary}|{body}"));
                Ok(Some(7))
            }
            fn close(&mut self, ids: &[u32]) {
                self.0.lock().unwrap().push(format!("closes {ids:?}"));
            }
        }
        let announced = |policy: NotifyPolicy, timeout: Option<Duration>| {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let notifier = Arc::new(Notifier::recording(
                policy,
                Box::new(Recorder(Arc::clone(&seen))),
            ));
            let pending = Arc::new(PendingState::new());
            let parks = parks(&pending, 1, timeout).announced_by(Some(&notifier));
            let link = Arc::new(joined(default_judge(), Some(parks), None).0);
            let unnamed = park_on(&link, "no such.test");
            assert_eq!(unnamed.recv_timeout(ANSWER_WAIT), Ok(Verdict::Deny));
            let first = park_on(&link, "first.test");
            let rows = listed(&pending, 1);
            // Only while the first waits for its answer: one that times out may leave its place to
            // the second.
            if timeout.is_none() {
                let second = park_on(&link, "second.test");
                assert_eq!(second.recv_timeout(ANSWER_WAIT), Ok(Verdict::Deny));
            }
            // One answered before it is announced is not.
            let deadline = Instant::now() + ANSWER_WAIT;
            while policy.mode_for(NotifyEvent::Ask) != NotifyMode::Off
                && seen.lock().unwrap().is_empty()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            let verdict = match timeout {
                Some(_) => Verdict::Deny,
                None => {
                    pending.answer_like(rows[0].seq, Verdict::Allow);
                    Verdict::Allow
                }
            };
            assert_eq!(first.recv_timeout(ANSWER_WAIT), Ok(verdict));
            // The parks hold the notifier weakly, so this is its last owner once the thread that
            // announced has let go, and its drop waits for what is queued.
            let deadline = Instant::now() + ANSWER_WAIT;
            while Arc::strong_count(&notifier) > 1 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(Arc::into_inner(notifier).expect("nothing that waits keeps the notifier"));
            let said = seen.lock().unwrap();
            said.clone()
        };
        assert_eq!(
            announced(NotifyPolicy::default(), None),
            [
                "Waiting: first.test:443|the request waits for your answer · answer it: sbx net \
              pending",
                "closes [7]"
            ]
        );
        assert_eq!(
            announced(NotifyPolicy::default(), Some(Duration::from_secs(3))),
            [
                "Waiting: first.test:443|the request waits for your answer, and is refused after \
              3s · answer it: sbx net pending"
            ]
        );
        let off = NotifyPolicy::default().with_event(NotifyEvent::Ask, NotifyMode::Off);
        assert!(announced(off, None).is_empty());
    }

    /// The cap is the supervisor's: past it, a request is denied at once and never listed.
    #[test]
    fn a_request_parked_past_the_cap_is_denied_without_entering_the_queue() {
        let pending = Arc::new(PendingState::new());
        let link = Arc::new(joined(default_judge(), Some(parks(&pending, 1, None)), None).0);
        let first = park_on(&link, "first.test");
        let rows = listed(&pending, 1);
        assert_eq!(
            park_on(&link, "second.test").recv_timeout(ANSWER_WAIT),
            Ok(Verdict::Deny)
        );
        let hosts: Vec<String> = pending.list().into_iter().map(|r| r.host).collect();
        assert_eq!(hosts, ["first.test"]);
        pending.answer_like(rows[0].seq, Verdict::Allow);
        assert_eq!(first.recv_timeout(ANSWER_WAIT), Ok(Verdict::Allow));
    }

    /// A parked host the judge would refuse whatever the answer is denied at once, and no operator
    /// is asked about it.
    #[test]
    fn a_parked_host_the_judge_refuses_is_denied_without_entering_the_queue() {
        let pending = Arc::new(PendingState::new());
        let link = Arc::new(joined(default_judge(), Some(parks(&pending, 4, None)), None).0);
        let controls = "\u{1b}".repeat(100_000);
        for host in ["api.test/.attacker.test", "API.test", &controls] {
            assert_eq!(
                park_on(&link, host).recv_timeout(ANSWER_WAIT),
                Ok(Verdict::Deny),
                "{:?}",
                host.chars().take(40).collect::<String>()
            );
        }
        assert!(pending.list().is_empty(), "{:?}", pending.list());
    }

    /// A request parked where nobody answers is denied at once rather than left waiting.
    #[test]
    fn a_request_parked_where_nobody_answers_is_denied() {
        assert_eq!(
            park_on(&Arc::new(Link::detached()), "api.test").recv_timeout(ANSWER_WAIT),
            Ok(Verdict::Deny)
        );
        assert_eq!(
            park_on(&Arc::new(pair().0), "api.test").recv_timeout(ANSWER_WAIT),
            Ok(Verdict::Deny)
        );
    }

    /// A request still parked when its proxy lets go of the link is taken out of the queue, and the
    /// supervisor's thread waiting on it is let go with it: nobody is left to hear the answer.
    #[test]
    fn a_request_parked_by_a_proxy_that_is_gone_leaves_the_queue() {
        let pending = Arc::new(PendingState::new());
        let (link, supervisor, (proxy_reader, supervisor_reader)) = start(
            default_judge(),
            Some(parks(&pending, 4, None)),
            None,
            None,
            named_thread,
        )
        .unwrap();
        // Sent as the proxy sends it, straight on the socket: a request parked with `park` would
        // hold the end this test lets go of.
        link.side
            .say(
                &ToSupervisor::Park {
                    id: 1,
                    host: "api.test".to_string(),
                    port: 443,
                    method: "GET".to_string(),
                    path: "/".to_string(),
                },
                None,
            )
            .unwrap();
        assert_eq!(listed(&pending, 1).len(), 1);
        drop(link);
        supervisor_reader.join().unwrap().unwrap();
        proxy_reader.join().unwrap();
        assert!(pending.list().is_empty());
        drop(supervisor);
    }

    /// A thread the host is certain to refuse: a stack larger than any address space, still small
    /// enough for the C library to accept as a size, so it is the mapping that fails.
    fn refused_thread(_: &str) -> std::thread::Builder {
        std::thread::Builder::new().stack_size(usize::MAX / 8)
    }

    /// A request whose waiting thread cannot be started is answered at once, a deny since nobody
    /// answered it meanwhile, and does not stay listed as a request nobody will hear back on.
    #[test]
    fn a_request_whose_thread_cannot_start_is_denied_and_leaves_the_queue() {
        let pending = Arc::new(PendingState::new());
        let (link, _supervisor, _) = start(
            default_judge(),
            Some(parks(&pending, 4, None)),
            None,
            None,
            refused_thread,
        )
        .unwrap();
        assert_eq!(
            park_on(&Arc::new(link), "api.test").recv_timeout(ANSWER_WAIT),
            Ok(Verdict::Deny)
        );
        assert!(pending.list().is_empty());
    }

    /// A refresher over `value`, counting its runs; each run resolves `Bearer <value>-<run>`, so no
    /// two runs return the same value and the unchanged-value stop never answers for the gap.
    fn counting_refresh(
        value: &str,
    ) -> (Arc<CredentialRefresh>, Arc<std::sync::atomic::AtomicUsize>) {
        use super::super::inject::{Credentials, HeaderInjection};
        let injection = |v: String| {
            HeaderInjection::fixed(
                crate::allowlist::classify("api.test").unwrap(),
                "authorization".to_string(),
                v,
            )
        };
        let credentials = Arc::new(Credentials::new(
            vec![injection(format!("Bearer {value}"))],
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        let value = value.to_string();
        let refresh = CredentialRefresh::answering(credentials, move |_| {
            let run = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Ok((vec![injection(format!("Bearer {value}-{run}"))], Vec::new()))
        });
        (Arc::new(refresh), runs)
    }

    /// Ask for a refresh through `link` from a thread of its own, and return what it was handed
    /// back — or fail the test when no answer comes, rather than hang the suite.
    fn refresh_on(link: &Arc<Link>) -> Option<String> {
        let (tx, rx) = channel();
        let link = Arc::clone(link);
        std::thread::spawn(move || {
            let _ = tx.send(link.refresh(vec![0]).set.map(injected));
        });
        rx.recv_timeout(ANSWER_WAIT)
            .expect("the supervisor answers a refresh")
    }

    /// The value a handed-back set injects.
    fn injected(set: Transfer) -> String {
        super::super::inject::CredentialSet::decode(set)
            .unwrap()
            .injections[0]
            .value()
            .to_string()
    }

    /// A refresh the proxy asks for is re-resolved by the supervisor and handed back as the new set.
    #[test]
    fn a_refresh_the_supervisor_resolves_is_handed_back_to_the_proxy() {
        let (refresh, runs) = counting_refresh("old");
        let link = Arc::new(refreshing(refresh).0);
        assert_eq!(refresh_on(&link).as_deref(), Some("Bearer old-1"));
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A proxy asking for refreshes in a loop is held to the supervisor's gap: one re-resolution,
    /// and every later request declined without reaching the source. Nothing on the proxy's side
    /// counts or waits.
    #[test]
    fn a_proxy_asking_for_refreshes_in_a_loop_is_held_to_the_supervisors_gap() {
        let (refresh, runs) = counting_refresh("old");
        let link = Arc::new(refreshing(refresh).0);
        let answers: Vec<Option<String>> = (0..20).map(|_| refresh_on(&link)).collect();
        assert_eq!(answers[0].as_deref(), Some("Bearer old-1"));
        assert!(
            answers[1..].iter().all(Option::is_none),
            "every refresh inside the gap is declined: {answers:?}"
        );
        assert_eq!(
            runs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the source ran once"
        );
    }

    /// A refresh asked for while one is under way is declined at once rather than queued behind it,
    /// even with no gap to hold it: one re-resolution at a time.
    #[test]
    fn a_refresh_asked_while_one_runs_is_declined_at_once() {
        use super::super::inject::{Credentials, HeaderInjection};
        let injection = |v: &str| {
            HeaderInjection::fixed(
                crate::allowlist::classify("api.test").unwrap(),
                "authorization".to_string(),
                v.to_string(),
            )
        };
        let (entered, running) = channel();
        let (release, released) = channel::<()>();
        let released = Mutex::new(released);
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        let refresh = CredentialRefresh::answering(
            Arc::new(Credentials::new(
                vec![injection("Bearer old")],
                Vec::new(),
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                Vec::new(),
            )),
            move |_| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = entered.send(());
                let _ = locked(&released).recv();
                Ok((vec![injection("Bearer new")], Vec::new()))
            },
        )
        .with_gap(Duration::ZERO);
        let link = Arc::new(refreshing(Arc::new(refresh)).0);
        let first = {
            let link = Arc::clone(&link);
            std::thread::spawn(move || link.refresh(vec![0]).set.map(injected))
        };
        running
            .recv_timeout(ANSWER_WAIT)
            .expect("the first re-resolution runs");
        let (tx, second) = channel();
        {
            let link = Arc::clone(&link);
            std::thread::spawn(move || {
                let _ = tx.send(link.refresh(vec![0]).set.is_none());
            });
        }
        assert_eq!(
            second.recv_timeout(ANSWER_WAIT),
            Ok(true),
            "declined while the first still runs"
        );
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().as_deref(), Some("Bearer new"));
    }

    /// A refresh nobody serves is declined rather than left waiting.
    #[test]
    fn a_refresh_nobody_serves_is_declined() {
        assert_eq!(refresh_on(&Arc::new(Link::detached())), None);
        assert_eq!(refresh_on(&Arc::new(pair().0)), None);
    }

    /// A refresh whose thread cannot be started, or whose source panics, is declined, and does not
    /// leave the supervisor believing one is still under way: the next is admitted.
    #[test]
    fn a_refresh_that_could_not_run_does_not_block_the_next() {
        let (refresh, _) = counting_refresh("old");
        let refresh = Arc::new(Arc::into_inner(refresh).unwrap().with_gap(Duration::ZERO));
        let (link, _supervisor, _) = start(
            default_judge(),
            None,
            Some(Arc::clone(&refresh)),
            None,
            refused_thread,
        )
        .unwrap();
        assert_eq!(refresh_on(&Arc::new(link)), None, "no thread, no refresh");
        assert!(
            refresh.start(&[0]).is_some(),
            "and the next one is admitted"
        );

        let panicking = Arc::new(
            CredentialRefresh::answering(
                Arc::new(super::super::inject::Credentials::new(
                    vec![super::super::inject::HeaderInjection::fixed(
                        crate::allowlist::classify("api.test").unwrap(),
                        "authorization",
                        "Bearer old",
                    )],
                    Vec::new(),
                    crate::sandbox::redact::MIN_LEN_DEFAULT,
                    Vec::new(),
                )),
                |_| panic!("a resolver that panics"),
            )
            .with_gap(Duration::ZERO),
        );
        let link = Arc::new(refreshing(Arc::clone(&panicking)).0);
        let (tx, answer) = channel();
        {
            let link = Arc::clone(&link);
            std::thread::spawn(move || {
                let _ = tx.send(link.refresh(vec![0]).set.is_none());
            });
        }
        assert_eq!(
            answer.recv_timeout(ANSWER_WAIT),
            Ok(true),
            "a panicking source is answered, not left waiting"
        );
        assert!(
            panicking.start(&[0]).is_some(),
            "and the next one is admitted"
        );
    }

    /// A process a refresh starts lives as long as the link, not as long as the refresh: a signer
    /// handed a new key is tied to the thread that started it by the parent-death signal its cage
    /// arms, so the thread running refreshes must outlive each of them. Once the proxy lets go of
    /// the link, that thread ends and the process with it.
    #[test]
    fn a_process_a_refresh_starts_lives_as_long_as_the_link() {
        use super::super::inject::{Credentials, HeaderInjection};
        use std::os::unix::process::CommandExt;
        let injection = |v: &str| {
            HeaderInjection::fixed(
                crate::allowlist::classify("api.test").unwrap(),
                "authorization".to_string(),
                v.to_string(),
            )
        };
        let child: Arc<Mutex<Option<std::process::Child>>> = Arc::default();
        let slot = Arc::clone(&child);
        let refresh = CredentialRefresh::answering(
            Arc::new(Credentials::new(
                vec![injection("Bearer old")],
                Vec::new(),
                crate::sandbox::redact::MIN_LEN_DEFAULT,
                Vec::new(),
            )),
            move |_| {
                let mut sleep = std::process::Command::new("sleep");
                sleep.arg("120");
                // SAFETY: the hook runs between fork and exec and calls `prctl` alone, which is
                // async-signal-safe. It arms what a plugin cage's `--die-with-parent` arms.
                unsafe {
                    sleep.pre_exec(
                        || match libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) {
                            0 => Ok(()),
                            _ => Err(std::io::Error::last_os_error()),
                        },
                    );
                }
                *locked(&slot) = Some(sleep.spawn()?);
                Ok((vec![injection("Bearer new")], Vec::new()))
            },
        );
        let (link, _supervisor, (proxy_reader, supervisor_reader)) = start(
            default_judge(),
            None,
            Some(Arc::new(refresh)),
            None,
            named_thread,
        )
        .unwrap();
        let link = Arc::new(link);
        assert_eq!(refresh_on(&link).as_deref(), Some("Bearer new"));
        let exited = || {
            locked(&child)
                .as_mut()
                .expect("the refresh started its process")
                .try_wait()
                .unwrap()
                .is_some()
        };
        // Answered: a thread that ran this refresh alone would be ending now, its process with it.
        let window = Instant::now() + Duration::from_secs(1);
        while Instant::now() < window {
            assert!(
                !exited(),
                "the process a refresh started died with the refresh"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let deadline = Instant::now() + ANSWER_WAIT;
        while Arc::strong_count(&link) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(link);
        supervisor_reader.join().unwrap().unwrap();
        proxy_reader.join().unwrap();
        while !exited() {
            assert!(
                Instant::now() < deadline,
                "the process a refresh started outlived the link"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The notice is composed from what the queue stores, never from what the proxy sent: a
    /// host, a verb and a path carrying terminal escapes reach the operator's terminal filtered.
    #[test]
    fn a_park_notice_prints_what_the_queue_stores() {
        let pending = PendingState::new();
        let parked = pending
            .enqueue(
                "evil\u{1b}[2J.test",
                443,
                "GET\u{1b}[1A",
                "/x\u{1b}]0;title\u{7}",
                4,
            )
            .unwrap();
        assert_eq!(
            park_notice("7.1@9", &parked),
            (
                "egress decision needed [7.1@9] GET [1A evil [2J.test:443/x ]0;title ".to_string(),
                "sbx net pending allow 7.1@9".to_string(),
                "sbx net pending deny 7.1@9".to_string(),
            )
        );
    }

    /// A proxy's end on one side of a fresh socket, and the other side, for a test to play the
    /// supervisor with.
    fn attended(events: Option<Emitter>) -> (Arc<Link>, Arc<wire::Socket>) {
        let (down, up) = wire::Socket::pair().unwrap();
        let (link, _reader) = attend(up, events).unwrap();
        (Arc::new(link), Arc::new(down))
    }

    /// A supervisor's end on one side of a fresh socket, its reader, and the other side, for a test
    /// to play the proxy with, keeping to the link's rules or not.
    fn supervised() -> (Supervisor, JoinHandle<io::Result<()>>, Arc<wire::Socket>) {
        let (down, up) = wire::Socket::pair().unwrap();
        let (supervisor, reader) =
            supervise(down, default_judge(), None, None, None, named_thread).unwrap();
        (supervisor, reader, Arc::new(up))
    }

    /// What `reader` returned, or a failed test when it has not ended within [`ANSWER_WAIT`].
    fn ended(reader: JoinHandle<io::Result<()>>) -> io::Result<()> {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(reader.join().unwrap());
        });
        rx.recv_timeout(ANSWER_WAIT)
            .expect("the supervisor's reader ended")
    }

    /// The next message the supervisor sends `proxy`, or a failed test when none comes within
    /// [`ANSWER_WAIT`].
    fn next_down(proxy: &Arc<wire::Socket>) -> (ToProxy, usize) {
        let (tx, rx) = channel();
        let proxy = Arc::clone(proxy);
        std::thread::spawn(move || {
            let _ = tx.send(
                proxy
                    .recv_down()
                    .unwrap()
                    .map(|(doc, fds)| (fds.len(), ToProxy::decode(&doc, fds).unwrap())),
            );
        });
        let (count, message) = rx
            .recv_timeout(ANSWER_WAIT)
            .expect("the supervisor sent a message")
            .expect("the link is still open");
        (message, count)
    }

    /// Where a descriptor points: its device and inode.
    fn inode(fd: &OwnedFd) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::File::from(fd.try_clone().unwrap())
            .metadata()
            .unwrap();
        (meta.dev(), meta.ino())
    }

    /// A message the supervisor cannot read ends the link, for its own reason: past it, the
    /// supervisor no longer knows what the proxy meant, and a push after it is refused.
    #[test]
    fn a_message_the_supervisor_cannot_read_ends_the_link() {
        let installed = b"{\"Installed\":{\"version\":1}}";
        let mut padded = installed.to_vec();
        padded.resize(wire::MAX_UP + 100, b' ');
        let (_read, write) = std::io::pipe().unwrap();
        let write = OwnedFd::from(write);
        for (bytes, fds, why) in [
            (
                &b"not a message"[..],
                vec![],
                "link: a message that does not parse",
            ),
            (
                &padded[..],
                vec![],
                "link: a message larger than the link carries",
            ),
            (
                &installed[..],
                vec![std::os::fd::AsRawFd::as_raw_fd(&write)],
                "link: a message handing over a descriptor",
            ),
        ] {
            let (supervisor, reader, proxy) = supervised();
            proxy.send_raw(bytes, &fds).unwrap();
            assert_eq!(ended(reader).unwrap_err().to_string(), why);
            let e = supervisor.push(1, overlay("api.test")).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{why}");
        }
    }

    /// A set the supervisor hands back crosses with its descriptors: the proxy receives the same
    /// files, close-on-exec, beside the document they belong to.
    #[test]
    fn a_refreshed_set_crosses_with_its_descriptors() {
        let (link, supervisor) = attended(None);
        let (tx, handed) = channel();
        {
            let link = Arc::clone(&link);
            std::thread::spawn(move || {
                let _ = tx.send(link.refresh(vec![0]).set.map(Transfer::into_parts));
            });
        }
        let asked = supervisor.recv_up().unwrap().unwrap();
        let Ok(ToSupervisor::Refresh { id, .. }) = serde_json::from_slice(&asked) else {
            panic!("the proxy asked for a refresh");
        };
        let (_read, write) = std::io::pipe().unwrap();
        let write = OwnedFd::from(write);
        let set = Transfer::from_parts(b"{\"set\":1}".to_vec(), vec![write.try_clone().unwrap()]);
        let (set, given_up) = (Some(set), false);
        let answer = ToProxy::Refreshed { id, set, given_up };
        let (doc, fds) = answer.encode().unwrap();
        supervisor.send_down(&doc, &fds).unwrap();
        let (doc, fds) = handed
            .recv_timeout(ANSWER_WAIT)
            .unwrap()
            .expect("the proxy was handed a set");
        assert_eq!(doc, b"{\"set\":1}");
        assert_eq!(fds.len(), 1);
        assert_eq!(inode(&fds[0]), inode(&write));
        // SAFETY: reading the flags of a descriptor this test holds.
        let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&fds[0]), libc::F_GETFD) };
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "a descriptor arrived inheritable"
        );
    }

    /// A set naming more plugins than one message hands over is answered as none rather than cut,
    /// and the link goes on serving: the next push is confirmed.
    #[test]
    fn a_set_too_many_plugins_to_cross_is_answered_as_none_and_the_link_serves_on() {
        let (supervisor, _reader, proxy) = supervised();
        let (_read, write) = std::io::pipe().unwrap();
        let write = OwnedFd::from(write);
        let many = (0..254).map(|_| write.try_clone().unwrap()).collect();
        assert!(
            !refreshed(
                &supervisor.side,
                7,
                Some(Transfer::from_parts(b"{}".to_vec(), many)),
                false,
            ),
            "the set itself is not sent"
        );
        let (message, fds) = next_down(&proxy);
        assert!(
            matches!(
                message,
                ToProxy::Refreshed {
                    id: 7,
                    set: None,
                    ..
                }
            ),
            "the refresh is answered as none"
        );
        assert_eq!(fds, 0);

        let pushing = {
            let supervisor = supervisor.clone();
            std::thread::spawn(move || supervisor.push(1, overlay("api.test")))
        };
        let (message, _) = next_down(&proxy);
        assert!(matches!(message, ToProxy::Overlay { version: 1, .. }));
        proxy.send_up(br#"{"Installed":{"version":1}}"#).unwrap();
        pushing.join().unwrap().unwrap();
    }

    /// A re-resolved set whose answer could not be sent is not installed in the supervisor's copy,
    /// which stays the set the proxy holds: the next re-resolution finds its value new and hands it
    /// over, where a copy that had taken the lost set would find the value unchanged and stop for
    /// good with the proxy on the refused one. A send that fails while the link lives (a file the
    /// document cannot be written to, a resource `sendmsg` cannot get) is not one a test causes at
    /// will: this one takes the way down out for the first answer, so that send fails, and puts it
    /// back for the second. The answer with nothing fails here too, where in that case it goes
    /// through; `a_set_too_many_plugins_to_cross_is_answered_as_none_and_the_link_serves_on` is the
    /// test of that one.
    #[test]
    fn a_set_whose_answer_was_not_sent_is_not_installed_and_the_next_refresh_hands_it_over() {
        use super::super::inject::{Credentials, HeaderInjection};
        let injection = |v: &str| {
            HeaderInjection::fixed(
                crate::allowlist::classify("api.test").unwrap(),
                "authorization".to_string(),
                v.to_string(),
            )
        };
        let credentials = Arc::new(Credentials::new(
            vec![injection("Bearer old")],
            Vec::new(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let refresh = CredentialRefresh::answering(Arc::clone(&credentials), move |_| {
            Ok((vec![injection("Bearer new")], Vec::new()))
        })
        .with_gap(Duration::ZERO);
        let (supervisor, _reader, proxy) = supervised();
        let serve = |id| {
            let (jobs, queued) = channel();
            jobs.send((id, refresh.start(&[0]).expect("admitted")))
                .unwrap();
            drop(jobs);
            run_refreshes(&supervisor.side, &refresh, &queued);
        };

        let down = locked(&supervisor.side.down).take();
        serve(1);
        assert_eq!(
            credentials.snapshot().injections[0].value(),
            "Bearer old",
            "a set the proxy was not handed is not the supervisor's either"
        );

        *locked(&supervisor.side.down) = down;
        serve(2);
        let (message, _) = next_down(&proxy);
        assert!(
            matches!(
                message,
                ToProxy::Refreshed {
                    id: 2,
                    set: Some(_),
                    given_up: false
                }
            ),
            "the next refresh hands the set over"
        );
        assert_eq!(credentials.snapshot().injections[0].value(), "Bearer new");
    }

    /// A flush asked through the link returns once what the proxy reported before it is applied,
    /// with the applying side slowed so that an answer sent before applying would be seen early.
    #[test]
    fn a_flush_through_the_link_waits_for_what_was_reported_before_it() {
        use super::super::events::{Keeps, ProxyEvent, Sinks, applying, emitter};
        use crate::sandbox::egress_stats::{EgressStats, StatKind};
        use std::os::unix::net::UnixStream;
        let dir = crate::testutil::TmpDir::new();
        let counts = Arc::new(EgressStats::new(
            dir.join("stats"),
            std::path::Path::new("/t"),
            None,
        ));
        // The proxy writes to one pair, the applying side reads another, and a relay between them
        // holds the reports back while letting the acknowledgements through at once.
        let (reports, relay_in) = UnixStream::pair().unwrap();
        let (relay_out, applied) = UnixStream::pair().unwrap();
        {
            let (mut from, mut to) = (
                relay_in.try_clone().unwrap(),
                relay_out.try_clone().unwrap(),
            );
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Write);
            });
        }
        {
            let (mut from, mut to) = (relay_out, relay_in);
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut from, &mut to);
            });
        }
        let keeps = Keeps {
            stats: true,
            refusals: false,
            signatures: false,
            log: false,
            capture: None,
            flows: false,
        };
        let events = emitter(reports, keeps).unwrap();
        let _applier = applying(
            Sinks {
                stats: Some(Arc::clone(&counts)),
                ..Sinks::default()
            },
            applied,
        )
        .unwrap();
        let (_link, supervisor, _) = start(
            default_judge(),
            None,
            None,
            Some(events.clone()),
            named_thread,
        )
        .unwrap();
        for _ in 0..50 {
            events.send(ProxyEvent::Stat {
                host: "api.example.com".into(),
                kind: StatKind::Allow,
            });
        }
        supervisor.flush();
        assert_eq!(
            counts.snapshot().get("api.example.com").map(|c| c.allow),
            Some(50)
        );
    }

    /// A flush the proxy never answers returns within its bound, and an answer for a flush never
    /// asked is not believed for the next one.
    #[test]
    fn a_flush_the_proxy_does_not_answer_returns_within_its_bound() {
        let (supervisor, _reader, proxy) = supervised();
        proxy
            .send_up(br#"{"Flushed":{"id":18446744073709551615}}"#)
            .unwrap();
        // The reader takes messages in order, so once the park sent after the answer is denied, the
        // answer has been taken in, before any flush was asked.
        proxy
            .send_up(br#"{"Park":{"id":1,"host":"api.test","port":443,"method":"GET","path":"/"}}"#)
            .unwrap();
        assert!(matches!(
            next_down(&proxy).0,
            ToProxy::Answer {
                id: 1,
                verdict: Verdict::Deny
            }
        ));
        let (tx, returned) = channel();
        std::thread::spawn(move || {
            supervisor.flush();
            let _ = tx.send(());
        });
        assert!(
            returned.recv_timeout(Duration::from_secs(1)).is_err(),
            "a flush returned on an answer given before it was asked"
        );
        returned
            .recv_timeout(ANSWER_WAIT)
            .expect("a flush the proxy does not answer returns");
    }

    /// A proxy that stops reading does not hold the supervisor's reader: the answers it leaves no
    /// room for end the link within the wait for room, and the reader with it.
    #[test]
    fn a_proxy_that_stops_reading_does_not_hold_the_supervisors_reader() {
        let (_supervisor, reader, proxy) = supervised();
        let park = br#"{"Park":{"id":1,"host":"api.test","port":443,"method":"GET","path":"/"}}"#;
        // Each park is denied on the spot, and the proxy never reads the denials.
        let flooding = std::thread::spawn(move || {
            for _ in 0..100_000 {
                if proxy.send_up(park).is_err() {
                    return;
                }
            }
        });
        ended(reader).unwrap();
        flooding.join().unwrap();
    }

    /// A park is listed as the queue shows the whole of its host and path, however long they are:
    /// what the proxy sends is cut to one character past what the queue keeps, by characters. A
    /// host carrying anything but the bytes of a name never reaches the queue
    /// (`a_parked_host_the_judge_refuses_is_denied_without_entering_the_queue`), so the control
    /// characters ride the path.
    #[test]
    fn a_park_is_listed_as_the_queue_shows_the_whole_of_it() {
        let long_path = format!("/{}", "a".repeat(600));
        let straddling = format!("{}é{}", "a".repeat(crate::sandbox::SANITIZED_CHARS), "é");
        let controls = "\u{1b}".repeat(100_000);
        let long_host = "a".repeat(crate::sandbox::SANITIZED_CHARS + 1);
        for (host, path) in [
            (
                "api.test".to_string(),
                "a".repeat(crate::sandbox::SANITIZED_CHARS),
            ),
            (
                "api.test".to_string(),
                "a".repeat(crate::sandbox::SANITIZED_CHARS + 1),
            ),
            ("api.test".to_string(), long_path),
            ("api.test".to_string(), straddling),
            ("api.test".to_string(), controls),
            (long_host, "/".to_string()),
        ] {
            let pending = Arc::new(PendingState::new());
            let link = Arc::new(joined(default_judge(), Some(parks(&pending, 4, None)), None).0);
            let (tx, answered) = channel();
            {
                let (link, host, path) = (Arc::clone(&link), host.clone(), path.clone());
                std::thread::spawn(move || {
                    let _ = tx.send(park_here(&link, &host, 443, &path));
                });
            }
            let rows = listed(&pending, 1);
            assert_eq!(
                rows.iter()
                    .map(|r| (r.host.clone(), r.path.clone()))
                    .collect::<Vec<_>>(),
                [(
                    crate::sandbox::sanitize(&host),
                    crate::sandbox::sanitize(&path)
                )],
                "a {}-character path",
                path.chars().count()
            );
            pending.answer_like(rows[0].seq, Verdict::Allow);
            assert_eq!(answered.recv_timeout(ANSWER_WAIT), Ok(Verdict::Allow));
        }
    }

    /// A judge over a policy allowing `api.test` on any port, resolving it to loopback, and the
    /// listener it reaches there with the port it took.
    fn judge_reaching_a_listener() -> (Arc<Judge>, std::net::TcpListener, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = EgressPolicy::new(
            vec![crate::allowlist::classify("api.test:*").unwrap()],
            vec![],
        );
        let judge = Judge::new(&policy.encode().unwrap()).unwrap();
        judge.set_resolver(Arc::new(|_| {
            Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])])
        }));
        (Arc::new(judge), listener, port)
    }

    /// A connection the proxy asks for crosses as a descriptor: the socket it holds is the one the
    /// supervisor dialled, whose far end the listener accepted.
    #[test]
    fn a_connection_the_proxy_asks_for_crosses_as_its_descriptor() {
        let (judge, listener, port) = judge_reaching_a_listener();
        let (link, _supervisor) = joined(judge, None, None);
        let checked = link
            .check(&Asked::inspected("api.test", port, "GET", "/"))
            .unwrap();
        let (stream, at, of) = link.connect(&checked.asked, Some(checked.id), 0).unwrap();
        assert_eq!((at, of), (0, 1));
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(
            accepted.peer_addr().unwrap(),
            stream.local_addr().unwrap(),
            "the proxy holds the connection the supervisor opened"
        );
    }

    /// The slots to walk a question in are given back however a walk ends, a panic included.
    #[test]
    fn a_naming_slot_is_given_back_however_its_walk_ends() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut slots: Vec<NamingSlot> = (0..NAMING_MAX)
            .map(|_| NamingSlot::take(&count).expect("a free slot"))
            .collect();
        assert!(NamingSlot::take(&count).is_none(), "all taken");
        let walk = slots.pop().unwrap();
        let panicked = std::thread::spawn(move || {
            let _slot = walk;
            panic!("a walk that panics");
        })
        .join();
        assert!(panicked.is_err());
        assert!(
            NamingSlot::take(&count).is_some(),
            "the panicked walk gave its slot back"
        );
        drop(slots);
    }

    /// Both ends of a link whose supervisor, starting its threads with `threads`, names the
    /// programs that hold a connection, and was told the hash of `exe`.
    fn naming(
        exe: &std::path::Path,
        threads: fn(&str) -> std::thread::Builder,
    ) -> (Link, Supervisor) {
        let identify = Identify::seeded([1; 32], [2; 32], 18043, &[(exe, [9; 32])]);
        let (down, up) = wire::Socket::pair().unwrap();
        let identify = Some(Arc::new(identify));
        let (supervisor, _reader) =
            supervise(down, default_judge(), None, None, identify, threads).unwrap();
        let (link, _proxy_reader) = attend(up, None).unwrap();
        (link, supervisor)
    }

    /// A program to name past the walks the supervisor does at once, and one whose walk gets no
    /// thread, are answered with no name there and then: the proxy waits for an answer, and no
    /// other comes. The walk that got no thread gives its place back.
    #[test]
    fn a_program_whose_walk_cannot_start_has_no_name() {
        use std::sync::atomic::Ordering;
        let this = std::path::Path::new("/proc/self/exe");
        let (ours, _theirs) = UnixStream::pair().unwrap();

        let (link, supervisor) = naming(this, named_thread);
        let walks = &supervisor.side.naming;
        let slots: Vec<_> = (0..NAMING_MAX)
            .map(|_| NamingSlot::take(walks).expect("a free slot"))
            .collect();
        let asked = Instant::now();
        assert_eq!(link.identify(&ours, None), None);
        assert!(asked.elapsed() < IDENTIFY_WAIT, "answered, not waited out");
        drop(slots);
        assert!(link.identify(&ours, None).is_some());

        let (link, supervisor) = naming(this, refused_thread);
        let asked = Instant::now();
        assert_eq!(link.identify(&ours, None), None);
        assert!(asked.elapsed() < IDENTIFY_WAIT, "answered, not waited out");
        assert_eq!(supervisor.side.naming.load(Ordering::SeqCst), 0);
    }

    /// The connection the proxy asks to have named crosses as its descriptor, and the supervisor
    /// names what holds its other end: here this very process, whose executable the walker was
    /// told the hash of. A supervisor that names no program answers with no name.
    #[test]
    fn a_connection_to_name_crosses_and_is_named_after_what_holds_it() {
        let this = std::path::Path::new("/proc/self/exe");
        let (link, _supervisor) = naming(this, named_thread);
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let named = link.identify(&ours, None).expect("this process is named");
        assert_eq!(named.sha256, "09".repeat(32));
        assert_eq!(
            named.exe,
            std::fs::read_link(this).unwrap().to_string_lossy()
        );

        let (link, _supervisor) = joined(default_judge(), None, None);
        assert_eq!(link.identify(&ours, None), None);
    }

    /// The one message up that hands over a descriptor must hand it over: without it the reader
    /// cannot read the question, and the link ends.
    #[test]
    fn a_connection_to_name_handed_over_without_it_ends_the_link() {
        let (_supervisor, reader, proxy) = supervised();
        proxy
            .send_raw(br#"{"Identify":{"id":1,"stated":null}}"#, &[])
            .unwrap();
        assert_eq!(
            ended(reader).unwrap_err().to_string(),
            "link: a connection to name handed over without it"
        );
    }

    /// A connection handed over without its descriptor is a message the proxy cannot read: the link
    /// ends, and the request that asked for it is told there is none.
    #[test]
    fn a_connection_handed_over_without_its_descriptor_ends_the_link() {
        let (link, supervisor) = attended(None);
        let asking = {
            let link = Arc::clone(&link);
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let _ = tx.send(
                    link.connect(&Asked::splice("api.test", 22), None, 0)
                        .map(|_| ()),
                );
            });
            rx
        };
        let asked = supervisor.recv_up().unwrap().unwrap();
        let ToSupervisor::Connect { id, .. } = serde_json::from_slice(&asked).unwrap() else {
            panic!("the proxy asked for a connection");
        };
        let mut message = vec![0u8];
        message.extend_from_slice(
            format!("{{\"Connected\":{{\"id\":{id},\"at\":0,\"of\":1,\"stream\":null}}}}")
                .as_bytes(),
        );
        supervisor.send_raw(&message, &[]).unwrap();
        assert_eq!(
            asking.recv_timeout(ANSWER_WAIT).unwrap(),
            Err(ConnectRefusal::Unreachable)
        );
        assert!(
            supervisor.recv_up().unwrap().is_none(),
            "the proxy ended the link"
        );
    }

    /// A question the supervisor cannot answer now is refused rather than left waiting: past the
    /// judge's cap, and when no thread can be started to answer it.
    #[test]
    fn a_question_the_supervisor_cannot_take_now_is_refused_busy() {
        let asked = Asked::inspected("api.test", 443, "GET", "/");
        let (judge, _listener, _) = judge_reaching_a_listener();
        let capped = Arc::new(Arc::into_inner(judge).unwrap().with_cap(0));
        let (link, _supervisor) = joined(capped, None, None);
        assert_eq!(link.check(&asked).map(|_| ()), Err(ConnectRefusal::Busy));

        let (judge, _listener, _) = judge_reaching_a_listener();
        let (link, _supervisor, _) = start(judge, None, None, None, refused_thread).unwrap();
        assert_eq!(link.check(&asked).map(|_| ()), Err(ConnectRefusal::Busy));
        assert_eq!(
            link.connect(&asked, None, 0).map(|_| ()),
            Err(ConnectRefusal::Busy)
        );
    }

    /// An answer the proxy holds does not count against the judge's cap: its place was given back
    /// before it was written, so a proxy that asks again as soon as it is answered, and never has
    /// more questions out than the cap, is never refused busy. With the place given back after the
    /// write, a proxy quick enough to ask before the answering thread ends would find the cap still
    /// full.
    #[test]
    fn an_answer_the_proxy_holds_no_longer_counts_against_the_cap() {
        let (judge, _listener, port) = judge_reaching_a_listener();
        let asked = Asked::inspected("api.test", port, "GET", "/");
        let capped = Arc::new(Arc::into_inner(judge).unwrap().with_cap(1));
        let (link, supervisor) = joined(capped, None, None);
        let judge = supervisor.judge();
        for _ in 0..50 {
            let checked = link
                .check(&asked)
                .expect("a check within the cap is answered");
            assert_eq!(judge.serving(), 0, "the check's place outlived its answer");
            link.connect(&asked, Some(checked.id), 0)
                .expect("a connection within the cap is answered");
            assert_eq!(
                judge.serving(),
                0,
                "the connection's place outlived its answer"
            );
        }
    }

    /// A connection that cannot be handed over is refused to the request that asked for it, which
    /// would otherwise wait for as long as the link lasts. The send stands in for the kernel
    /// refusing a message for the descriptor it carries.
    #[test]
    fn a_connection_that_cannot_be_handed_over_is_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let connected = ToProxy::Connected {
            id: 7,
            at: 0,
            of: 1,
            stream: stream.into(),
        };
        let mut sent = Vec::new();
        settle(connected, |message| {
            let (doc, fds) = message.encode()?;
            if !fds.is_empty() {
                return Err(io::Error::from_raw_os_error(libc::ETOOMANYREFS));
            }
            sent.push(String::from_utf8(doc).unwrap());
            Ok(())
        });
        assert_eq!(
            sent,
            ["{\"Refused\":{\"id\":7,\"refusal\":\"Unreachable\"}}"]
        );
    }

    /// A connection that reaches a proxy holding as many descriptors as it may is refused to the
    /// request that asked, and the link goes on: the next question is answered.
    ///
    /// Run in a process of its own, since the limit is the whole process's.
    #[test]
    fn a_connection_the_proxy_has_no_room_for_refuses_its_request_alone() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_connection_arrives_with_no_room_for_it"
        ));
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The exchange [`a_connection_the_proxy_has_no_room_for_refuses_its_request_alone`] runs;
    /// anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, since it changes the limit of its process"]
    fn a_connection_arrives_with_no_room_for_it() {
        crate::testutil::when_run_alone(|_| {
            let (link, supervisor) = attended(None);
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let connection = || TcpStream::connect(listener.local_addr().unwrap());
            let (first, second) = (connection()?, connection()?);
            let ask = || {
                let link = Arc::clone(&link);
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let asked = Asked::splice("api.test", 22);
                    let _ = tx.send(link.connect(&asked, None, 0).map(|_| ()));
                });
                let question = supervisor.recv_up().unwrap().unwrap();
                match serde_json::from_slice(&question).unwrap() {
                    ToSupervisor::Connect { id, .. } => (id, rx),
                    _ => panic!("the proxy asked for a connection"),
                }
            };
            let hand = |id: u64, stream: TcpStream| {
                let stream = stream.into();
                let message = ToProxy::Connected {
                    id,
                    at: 0,
                    of: 1,
                    stream,
                };
                let (doc, fds) = message.encode().unwrap();
                supervisor.send_down(&doc, &fds).unwrap();
                fds
            };
            let limit = |to: Option<libc::rlim_t>| {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: `getrlimit` writes the one `rlimit` it is handed, `setrlimit` reads it.
                unsafe {
                    assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                    let was = limit.rlim_cur;
                    if let Some(to) = to {
                        limit.rlim_cur = to;
                        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
                    }
                    was
                }
            };
            let (id, answer) = ask();
            // Every number below the first one free is taken, so nothing more can be opened.
            let free = std::os::fd::AsRawFd::as_raw_fd(&first.try_clone()?);
            let was = limit(Some(free as libc::rlim_t));
            let sent = hand(id, first);
            let refused = answer.recv_timeout(ANSWER_WAIT);
            // Kept until now: closed sooner, it would leave the proxy the room it must not have.
            drop(sent);
            limit(Some(was));
            assert_eq!(refused, Ok(Err(ConnectRefusal::Unreachable)));
            let (id, answer) = ask();
            hand(id, second);
            assert_eq!(answer.recv_timeout(ANSWER_WAIT), Ok(Ok(())));
            Ok(())
        });
    }

    /// The bound holds against a proxy that stops reading: an answer waiting for the answer thread
    /// keeps its question's place, so no more answers wait than the cap allows, and the place is
    /// given back only when the thread takes the answer to write it.
    #[test]
    fn an_answer_waiting_to_be_written_keeps_its_place() {
        let judge = Arc::new(Arc::into_inner(default_judge()).unwrap().with_cap(1));
        let serving = judge.enter().expect("room for one question");
        let (queue, queued) = channel();
        queue.send((ToProxy::Checked { id: 1 }, serving)).unwrap();
        assert!(
            judge.enter().is_none(),
            "an answer waiting to be written still holds its place"
        );
        drop(queue);
        let side = SupervisorSide {
            down: Mutex::new(None),
            heard: Mutex::new(Heard::default()),
            changed: Condvar::new(),
            parks: None,
            refresh: None,
            judge: Arc::clone(&judge),
            identify: None,
            naming: Arc::default(),
            threads: named_thread,
            refreshes: Mutex::new(None),
            answers: Mutex::new(None),
        };
        write_answers(&side, &queued);
        assert!(
            judge.enter().is_some(),
            "taken to be written, it gave its place back"
        );
    }

    /// An operator's allow for a parked request is the supervisor's to honour when that request
    /// asks for its connection; a deny leaves the request nothing to connect with.
    #[test]
    fn an_operators_answer_to_a_parked_request_decides_its_connection() {
        for (verdict, cleared) in [(Verdict::Allow, true), (Verdict::Deny, false)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let policy = EgressPolicy::default().with_default(crate::allowlist::DefaultAction::Ask);
            let judge = Judge::new(&policy.encode().unwrap()).unwrap();
            judge.set_resolver(Arc::new(|_| {
                Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])])
            }));
            let pending = Arc::new(PendingState::new());
            let link = Arc::new(joined(Arc::new(judge), Some(parks(&pending, 4, None)), None).0);
            let asking = {
                let link = Arc::clone(&link);
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let _ = tx.send(park_here(&link, "api.test", port, "/v1"));
                });
                rx
            };
            let rows = listed(&pending, 1);
            pending.answer_like(rows[0].seq, verdict);
            assert_eq!(asking.recv_timeout(ANSWER_WAIT), Ok(verdict));
            let checked = link.check(&Asked::inspected("api.test", port, "GET", "/v1"));
            assert_eq!(checked.is_ok(), cleared, "{verdict:?}");
            if let Ok(checked) = checked {
                assert!(link.connect(&checked.asked, Some(checked.id), 0).is_ok());
            }
        }
    }

    /// An overlay the supervisor pushes is the judge's before the proxy confirms it: a connection
    /// the proxy asks for under it is judged under it.
    #[test]
    fn a_pushed_overlay_decides_the_supervisors_judgement() {
        let (judge, _listener, port) = judge_reaching_a_listener();
        let (link, supervisor) = joined(Arc::clone(&judge), None, None);
        let asked = Asked::inspected("api.test", port, "GET", "/");
        assert!(judge.admits(&asked));
        supervisor
            .push(
                1,
                Overlay {
                    deny: vec![crate::allowlist::classify("api.test:*").unwrap()].into(),
                    ..Overlay::default()
                },
            )
            .unwrap();
        assert!(!judge.admits(&asked));
        assert_eq!(
            link.check(&asked).map(|_| ()),
            Err(ConnectRefusal::Supervisor)
        );
    }

    /// A rule given for a time stops deciding on both sides of the link when its time is over,
    /// though nothing more is pushed: a proxy that takes no more overlays does not hold it on.
    #[test]
    fn a_rule_whose_time_is_over_stops_deciding_with_nothing_pushed() {
        let (judge, _listener, port) = judge_reaching_a_listener();
        let (link, supervisor) = joined(Arc::clone(&judge), None, None);
        let asked = Asked::inspected("api.test", port, "GET", "/");
        let mut deny = crate::sandbox::given::Given::default();
        let short = crate::sandbox::given::Held::For(Duration::from_millis(300));
        deny.hold(crate::allowlist::classify("api.test:*").unwrap(), short);
        let overlay = Overlay {
            deny,
            ..Overlay::default()
        };
        supervisor.push(1, overlay).unwrap();
        let _stall = link.stall_installs();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !judge.admits(&asked) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(judge.admits(&asked), "the supervisor's copy lets it go");
        assert!(link.overlay().is_empty(), "and so does the proxy's");
        assert_eq!(supervisor.installed(), 1, "with nothing pushed since");
    }

    /// The longest question a proxy asks crosses the link: a path as long as an HTTP/2 header list
    /// holds, of the character that costs most once written as JSON, under a host as long as an
    /// HTTP/1.1 head holds.
    #[test]
    fn a_question_carrying_the_longest_request_crosses() {
        let (judge, _listener, port) = judge_reaching_a_listener();
        let (link, _supervisor) = joined(judge, None, None);
        let path = format!("/{}", "\"".repeat(64 * 1024 - 1));
        let host = format!("{}.test", "a".repeat(16 * 1024 - 5));
        assert_eq!(
            link.check(&Asked::inspected(&host, port, "GET", &path))
                .map(|_| ()),
            Err(ConnectRefusal::Supervisor),
            "answered by the judge, which admits no such host, rather than lost on the way"
        );
    }

    /// What a message the proxy sends asks the supervisor for.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Asks {
        Nothing,
        Park,
        Refresh,
        Check,
        Connect,
        /// Hands over the connection whose program it asks the name of.
        Identify,
        /// A message the supervisor cannot read, which ends the link.
        Unreadable,
    }

    /// What the supervisor answers, as the proxy reads it.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Answered {
        Verdict,
        Set,
        Cleared,
        Connection,
        Refusal,
        Name,
        /// Something no question of the proxy's is answered with.
        Other,
    }

    impl Asks {
        /// Whether `answer` is one this question is answered with.
        fn answered_by(self, answer: Answered) -> bool {
            matches!(
                (self, answer),
                (Asks::Park, Answered::Verdict)
                    | (Asks::Refresh, Answered::Set)
                    | (Asks::Check, Answered::Cleared | Answered::Refusal)
                    | (Asks::Connect, Answered::Connection | Answered::Refusal)
                    | (Asks::Identify, Answered::Name)
            )
        }
    }

    /// A message the proxy may send, as what it asks, the id it is answered under, and the
    /// document: every kind, under ids drawn from a few so that some repeat, about hosts a request
    /// names and text that is none, and now and then one the supervisor cannot read.
    fn up_messages() -> impl proptest::strategy::Strategy<Value = (Asks, u64, String)> {
        use proptest::prelude::*;
        let id = || prop_oneof![0u64..4, Just(u64::MAX)];
        // Each held on the heap: nested unions of these outgrow a test thread's stack otherwise.
        let short = || {
            proptest::collection::vec(any::<char>(), 0..24)
                .prop_map(String::from_iter)
                .boxed()
        };
        // Around what the queue keeps of a host or a path: single-byte characters up to near that
        // length, then characters of any width, so that a cut by bytes can fall inside one.
        let long = || {
            let kept = crate::sandbox::SANITIZED_CHARS;
            let wide = prop_oneof![any::<char>(), proptest::char::range('\u{80}', char::MAX)];
            (kept - 4..kept + 4, proptest::collection::vec(wide, 1..4))
                .prop_map(|(run, tail)| "a".repeat(run) + &String::from_iter(tail))
                .boxed()
        };
        let text = move || prop_oneof![short(), long()].boxed();
        let host = move || {
            prop_oneof![2 => crate::allowlist::tests::host_spellings(), 1 => text()].boxed()
        };
        let asked = move || {
            (host(), any::<u16>(), 0u8..3, text(), text())
                .prop_map(|(host, port, plane, method, path)| match plane {
                    0 => Asked::inspected(&host, port, &method, &path),
                    1 => Asked::clear(&host, port, &method, &path),
                    _ => Asked::splice(&host, port),
                })
                .boxed()
        };
        // None, a few that repeat, some past any set, and more than any set holds.
        let positions = || {
            let at = prop_oneof![4 => 0usize..3, 1 => any::<usize>()];
            prop_oneof![
                4 => proptest::collection::vec(at, 0..6),
                1 => Just((0..5_000).collect::<Vec<usize>>()),
            ]
            .boxed()
        };
        let doc = |message: &ToSupervisor| serde_json::to_string(message).unwrap();
        prop_oneof![
            any::<u64>().prop_map(move |version| {
                (Asks::Nothing, 0, doc(&ToSupervisor::Installed { version }))
            }),
            any::<u64>().prop_map(move |id| (Asks::Nothing, 0, doc(&ToSupervisor::Flushed { id }))),
            (id(), host(), any::<u16>(), text(), text()).prop_map(
                move |(id, host, port, method, path)| {
                    let park = ToSupervisor::Park {
                        id,
                        host,
                        port,
                        method,
                        path,
                    };
                    (Asks::Park, id, doc(&park))
                }
            ),
            (id(), positions()).prop_map(move |(id, refused)| (
                Asks::Refresh,
                id,
                doc(&ToSupervisor::Refresh { id, refused })
            )),
            (id(), asked()).prop_map(move |(id, asked)| (
                Asks::Check,
                id,
                doc(&ToSupervisor::Check { id, asked })
            )),
            (id(), asked(), proptest::option::of(id()), any::<usize>()).prop_map(
                move |(id, asked, check, from)| {
                    let connect = ToSupervisor::Connect {
                        id,
                        asked,
                        check,
                        from,
                    };
                    (Asks::Connect, id, doc(&connect))
                }
            ),
            id().prop_map(move |id| {
                let identify = ToSupervisor::Identify { id, stated: None };
                (Asks::Identify, id, doc(&identify))
            }),
            // A park cut one byte short.
            (id(), text()).prop_map(move |(id, path)| {
                let mut cut = doc(&ToSupervisor::Park {
                    id,
                    host: "api.test".into(),
                    port: 443,
                    method: "GET".into(),
                    path,
                });
                cut.pop();
                (Asks::Unreadable, 0, cut)
            }),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 256,
            // A case that fails waits out its bound, and so does each step taken to reduce it.
            max_shrink_time: 60_000,
            ..proptest::prelude::ProptestConfig::default()
        })]

        /// Whatever the proxy sends, each question it asks is answered under its own id, in the
        /// form that question takes, and nothing else is: a park with a verdict, a refresh with a
        /// set or none, a check or a connection with a clearance or a refusal, a program to name
        /// with a name or none. Past a message the supervisor cannot read the link ends instead,
        /// whatever was left unanswered: the proxy reads its end, the reader returns why, a push is
        /// refused, and no request stays queued for an operator. Asked under a policy that admits
        /// by default and a resolver that resolves nothing, so every check reaches the resolver and
        /// nothing is dialled.
        #[test]
        fn every_question_the_proxy_asks_is_answered_under_its_id_or_the_link_ends(
            sent in proptest::collection::vec(up_messages(), 0..10),
        ) {
            let policy =
                EgressPolicy::default().with_default(crate::allowlist::DefaultAction::Allow);
            let judge = Judge::new(&policy.encode().unwrap()).unwrap();
            judge.set_resolver(Arc::new(|_: &str| -> io::Result<Vec<std::net::IpAddr>> {
                Err(io::Error::other("nothing resolves here"))
            }));
            let pending = Arc::new(PendingState::new());
            // A park waits a moment for the operator nobody plays here, so that it is answered;
            // in a case that ends the link it waits for as long as the link lasts, so that only
            // the link's end lets it go.
            let ends = sent.iter().any(|&(asks, ..)| asks == Asks::Unreadable);
            let wait = (!ends).then_some(Duration::from_millis(1));
            let (down, up) = wire::Socket::pair().unwrap();
            let (supervisor, reader) = supervise(
                down,
                Arc::new(judge),
                Some(parks(&pending, 2, wait)),
                None,
                None,
                named_thread,
            )
            .unwrap();
            let proxy = Arc::new(up);
            // Everything the supervisor sends, read as it comes: a proxy that stopped reading
            // would have the link ended for it.
            let (heard, answers) = channel();
            {
                let proxy = Arc::clone(&proxy);
                std::thread::spawn(move || {
                    while let Ok(Some((doc, fds))) = proxy.recv_down() {
                        let answer = match ToProxy::decode(&doc, fds) {
                            Ok(ToProxy::Answer { id, .. }) => (id, Answered::Verdict),
                            Ok(ToProxy::Refreshed { id, .. }) => (id, Answered::Set),
                            Ok(ToProxy::Checked { id }) => (id, Answered::Cleared),
                            Ok(ToProxy::Connected { id, .. }) => (id, Answered::Connection),
                            Ok(ToProxy::Refused { id, .. }) => (id, Answered::Refusal),
                            Ok(ToProxy::Identified { id, .. }) => (id, Answered::Name),
                            _ => (0, Answered::Other),
                        };
                        if heard.send(answer).is_err() {
                            return;
                        }
                    }
                });
            }
            let mut unanswered = Vec::new();
            let mut read_to_the_end = true;
            let (client, _held) = UnixStream::pair().unwrap();
            for (asks, id, doc) in &sent {
                // Sent past an unreadable message too, where nothing is read any more.
                let _ = match asks {
                    Asks::Identify => {
                        let fd = std::os::fd::AsRawFd::as_raw_fd(&client);
                        proxy.send_raw(doc.as_bytes(), &[fd])
                    }
                    _ => proxy.send_up(doc.as_bytes()),
                };
                match asks {
                    Asks::Unreadable => read_to_the_end = false,
                    Asks::Nothing => {}
                    _ if read_to_the_end => unanswered.push((*asks, *id)),
                    _ => {}
                }
            }
            let mut stray = Vec::new();
            let mut take = |(id, answer): (u64, Answered), unanswered: &mut Vec<(Asks, u64)>| {
                match unanswered
                    .iter()
                    .position(|&(asks, asked)| asked == id && asks.answered_by(answer))
                {
                    Some(at) => drop(unanswered.remove(at)),
                    None => stray.push((id, answer)),
                }
            };
            let deadline = Instant::now() + ANSWER_WAIT;
            if read_to_the_end {
                while !unanswered.is_empty() {
                    match answers.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                        Ok(answer) => take(answer, &mut unanswered),
                        Err(_) => break,
                    }
                }
                proptest::prop_assert!(unanswered.is_empty(), "unanswered: {:?}", unanswered);
                proxy.shutdown();
            }
            loop {
                match answers.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(answer) => take(answer, &mut unanswered),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        proptest::prop_assert!(false, "the proxy never read the end of the link");
                    }
                }
            }
            proptest::prop_assert!(stray.is_empty(), "answers nothing asked for: {:?}", stray);
            let why = ended(reader);
            proptest::prop_assert_eq!(
                why.is_ok(),
                read_to_the_end,
                "the reader returned {:?}",
                why
            );
            let pushed = supervisor.push(1, Overlay::default()).map_err(|e| e.kind());
            proptest::prop_assert_eq!(pushed, Err(io::ErrorKind::BrokenPipe));
            proptest::prop_assert!(pending.list().is_empty(), "left queued: {:?}", pending.list());
        }
    }
}

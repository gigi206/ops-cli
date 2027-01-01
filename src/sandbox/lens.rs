//! The substrate every observation lens stands on: a bounded, in-RAM ring of stamped events, read
//! out-of-band over a per-session Unix socket.
//!
//! Five lenses are built from it — the files the cage writes ([`super::fs_control`]), the processes
//! it execs ([`super::proc_control`]), the decisions its ssh-agent broker made
//! ([`super::sshagent_control`]), what a broker plugin ruled on ([`super::broker_control`]), and what
//! a signer plugin formed for its requests ([`super::signer_control`]). They stay deliberately
//! independent of one another at runtime: each owns its own ring and its own socket, so a failure to
//! stand one up never takes another down. What they share is *shape*, and the shape lives here.
//!
//! Of the two socket primitives at the bottom, [`bind_and_serve`] binds the lenses' own sockets and
//! nothing else, while [`ensure_control_dir`] reaches wider: it also makes the directories that hold
//! the exec supervisor's notification socket, the ssh-agent and broker sockets the cage connects to,
//! and the egress control socket. It is the mechanics of a per-session directory under the data
//! dir, not of a lens, and each caller keeps its own view of what a failure to make one costs.
//!
//! The egress control plane ([`super::control`]) is not one of them, and folding it in here would be
//! the wrong trade: its ring keeps a separate muted ring, a second monotonic cursor for retroactive
//! amendments, captured traffic and secret sightings. That is a superset, and the lenses that never
//! need any of it would carry the weight.
//!
//! Security is the same for all five, and it is the reason the socket is not in the cage. The socket
//! is bound under the `0700` data dir and is **never** bound into the cage: in Mode B the in-cage
//! agent is the adversary, so it must not reach the record of what it did. The property that carries
//! that is **unreachable from the cage**, not "never on disk": a ring is the supervisor's owner-only
//! memory for the session's lifetime, and a launch that asked for one also writes an owner-only
//! [`Recorder`] file beside the socket, under the same directory and the same rule. What crosses the
//! boundary is nothing, in either direction.
//!
//! Not binding the socket is half of it, since the data dir can lie inside what the cage mounts:
//! under a project root of `$HOME`, or a bind of it in either mode. The launcher pins the data dir
//! there from an empty decoy (`config::control_plane_pins`), so the cage finds nothing at that path.
//! The pin does not cover a bind aimed at or inside the data dir or a launch from inside it: each
//! shows the data dir read-only with its contents, sockets included, the pin too when a broader bind
//! contains it, and a read-only mount does not refuse `connect()`. What holds there is [`serve`]'s
//! check of the peer: a connection from outside the supervisor's own PID namespace, as every cage's
//! is, is closed unanswered before it is read ([`super::peer`]). That check covers the sockets and
//! not the [`Recorder`] files beside them: there those are shown read-only too, so the agent can read
//! the record of what it did, though not amend it, which is the residual the security model names
//! for such a bind.
//!
//! The wire is line-based and minimal, one command per connection: `LOG` returns the retained events
//! (a `dropped=` line when the ring evicted some the reader has not seen, a `head=` cursor, a `gap=`
//! line for each [`Gap`], then one `event …` line each) then `ok`; `LOG after=<seq>` returns only
//! events past that cursor, and every gap whatever the cursor. Every
//! lens has one field that carries arbitrary text — a path, a command line, a key comment — and it
//! is always emitted **last** and taken verbatim, so the spaces and `=` inside it can never be read
//! as a field separator. Each lens sanitises that field of control characters before it ever reaches
//! the ring, which is what stops one event from writing a second one.

/// The longest free-text detail an event carries. Long enough for a key comment or a command
/// line, short enough that one event cannot fill a reader's screen. Shorter than
/// [`super::SANITIZED_CHARS`], the cap of the filter [`sanitize_detail`] cuts it from.
pub(crate) const DETAIL_MAX: usize = 200;
const _: () = assert!(DETAIL_MAX < super::SANITIZED_CHARS);

/// Strip a detail of anything that could forge a second wire line, drive a terminal or reorder the
/// line it is shown on, and cap its length.
///
/// Every lens has one field of free text, and none of them can vouch for it: a key comment comes
/// from the user's own agent, a path from the cage, a broker plugin's label from third-party code.
/// The record of a credential channel is exactly the wrong place to trust that and be wrong, and
/// an event line whose `detail` could contain a newline would let one entry write another. The
/// same treatment serves a detail on its way to a *terminal*, which is why this lives here rather
/// than inside any one lens.
///
/// The characters it replaces are [`super::sanitize`]'s, the filter for every value the cage
/// chooses, so the record of a lens and the exec feed cannot drift apart on what a line may
/// carry; only the cap is shorter.
pub(crate) fn sanitize_detail(s: &str) -> String {
    cut(&super::sanitize(s), DETAIL_MAX)
}

/// What a text [`cut`] shortened ends on.
pub(crate) const CUT: char = '…';

/// `text` cut by its end to at most `max` characters, the last of them [`CUT`] when anything was
/// cut. The cut falls between two characters, never inside one.
pub(crate) fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push(CUT);
    out
}

/// The most characters of an entry a message quotes ([`shown_entry`]).
pub(crate) const ENTRY_SHOWN: usize = 256;

/// `entry` as a message quotes it: its start alone when it is long. A project's config is held to a
/// size and its entries are not, and one of them quoted whole would put a megabyte on the terminal.
pub(crate) fn shown_entry(entry: &str) -> String {
    cut(entry, ENTRY_SHOWN)
}

/// Make `value` safe to occupy one whitespace-split `key=value` token of an event line's **head**.
///
/// [`super::sanitize`] is not that, and cannot be: it maps every control character to a **space**,
/// which is the separator a head is split on, and it leaves `=` alone. A head is read as
/// `split_whitespace()` then `split_once('=')` per token, later tokens overwriting earlier ones, so
/// a value carrying a space splits into a token of its own. That token either rewrites a field the
/// event already stated (a later `verdict=allow` wins over the real one) or, carrying no `=`, makes
/// the parse fail and *erases the whole event*. The cage names several of these values: the host,
/// the method and the target of a request, a task, and its own binary, which is what `/proc` says
/// of a caller. It would choose what its own row says, and whether the row survives.
///
/// Whitespace is not only what `sanitize` produces: `split_whitespace` splits on Unicode
/// White_Space, and U+00A0 or U+2000‥200A come out of it untouched because they are not control
/// characters. This asks `char::is_whitespace`, which is the same set the reader splits on. Every
/// other control character is replaced too: a head token is printed as well as parsed, and an escape
/// kept here would drive the terminal it is read on, whatever is handed to this.
///
/// A legitimate value carrying a space is shown with an underscore, which the head could not have
/// carried either way.
pub(crate) fn head_field(value: &str) -> String {
    trailing_field(value).replace('=', "_")
}

/// [`head_field`] for the **last** token on a line, whose value the reader takes as everything past
/// its first `=`. An `=` is therefore free there and must stay: a request target's query string
/// legitimately carries one, and rewriting it would change what the row says the cage asked for.
/// Whitespace still has to go: it would end the token early whatever its position.
pub(crate) fn trailing_field(value: &str) -> String {
    let breaks = |c: char| c.is_whitespace() || c.is_control();
    value.replace(breaks, "_")
}

/// Whether a plugin's free text shows a reader nothing once cleaned: it is empty, or made only
/// of whitespace and of characters [`super::sanitize`] turns into blanks. Such a text is no
/// text: joined to a detail after a separator, it would end the line on that separator with
/// nothing visible after it.
///
/// Decided character by character. `str::trim` alone would keep a control character, which is not
/// whitespace and reaches the reader as a blank all the same; the cleaned text would keep a blank
/// longer than [`super::SANITIZED_CHARS`], since its cut ends it in `…`.
pub(crate) fn shows_nothing(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_whitespace() || super::observe_feed::blanked(c))
}

use crate::sandbox::locks::locked;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Whether a reader's error says the session was reached and its answer did not arrive in full,
/// for the views that read these sockets from the command line. The rule is
/// [`super::reply::unanswered`]'s, reached through here because that module is the sandbox's own.
pub(crate) use super::reply::unanswered;

/// The largest control command / reply line accepted — bounded so a confused or hostile peer cannot
/// make the reader buffer unboundedly. A command is short (`LOG after=<seq>`); a reply carries a
/// lens's verbatim last field, which can be long, so the bound is generous but still finite. The
/// peer is the owner-only, host-side control client.
const LINE_MAX: u64 = 8 * 1024;

/// How long a control read or write waits before giving up. The peer is trusted, so this is
/// belt-and-braces against one that is stuck rather than hostile.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// One event a lens records, and how it crosses the wire. The ring stamps the sequence number, so an
/// event only has to hand it back: that is what a `--follow` cursor is compared against, and what an
/// eviction gap is measured in.
///
/// A lens's wire line is its own — the fields differ, and so does which one is the verbatim last —
/// so the two halves live with the lens. What is shared is that they are a matched pair:
/// [`format_line`](Event::format_line) is read back by [`parse_line`](Event::parse_line), and each
/// lens pins that with a round-trip test over a value carrying spaces and an `=` of its own.
pub(crate) trait Event: Clone {
    fn seq(&self) -> u64;

    /// This event as one control-wire line, newline-terminated.
    fn format_line(&self) -> String;

    /// One wire line back into an event, or `None` if it is not a well-formed one for this lens.
    fn parse_line(line: &str) -> Option<Self>
    where
        Self: Sized;
}

/// Something the lens did not see, said by whatever feeds it: a part of what it watches that it could
/// not watch, a burst it could not keep up with, or its own end.
///
/// Kept beside the events rather than among them. A ring evicts, and what is evicted is counted; a
/// gap is told once by its producer, so pushed as an event it would be the first thing a busy session
/// makes the ring forget, and a reader arriving after that would take what is left for all there was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Gap {
    /// When it was found, in epoch milliseconds.
    pub(crate) at_epoch_ms: u128,
    /// What is missing, as a sentence a person reads.
    pub(crate) said: String,
}

/// What opens the line of a [`Gap`], on the wire and in a record.
const GAP: &str = "gap=";

/// The most gaps one ring keeps. A producer says each kind of loss once, so this bounds a producer
/// that does not rather than one that does.
const GAPS_MAX: usize = 16;

impl Gap {
    /// This gap as one line, newline-terminated.
    fn format_line(&self) -> String {
        format!("{GAP}{} {}\n", self.at_epoch_ms, self.said)
    }

    /// One line back into a gap, or `None` when it is not one.
    fn parse_line(line: &str) -> Option<Self> {
        let (at, said) = line.strip_prefix(GAP)?.split_once(' ')?;
        Some(Gap {
            at_epoch_ms: at.parse().ok()?,
            said: said.to_string(),
        })
    }
}

/// The result of a `LOG` query: the events past the caller's cursor, how many past it the ring no
/// longer holds (surfaced, not silently dropped: a bursty agent between `--follow` polls, or a
/// session older than its ring at the first read), and the newest sequence number (the cursor to
/// pass next time, even when `events` is empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Snapshot<E> {
    pub(crate) events: Vec<E>,
    pub(crate) dropped: u64,
    pub(crate) head: u64,
    /// What the lens did not see, all of it whatever the cursor.
    pub(crate) gaps: Vec<Gap>,
}

/// A bounded ring of recent events, newest appended, oldest evicted past `cap`. Shared (via `Arc`)
/// between whatever produces the events — a watcher thread, a supervisor, a broker's per-connection
/// threads — and the control serve thread that [`snapshot`](Ring::snapshot)s them for a reader.
/// Sequence numbers start at 1 and never repeat within a session, so a `--follow` cursor of 0 means
/// "from the beginning" and can never collide with a real event.
pub(crate) struct Ring<E> {
    inner: Mutex<Inner<E>>,
    cap: usize,
    /// Which events give way first once the ring is full. See [`Ring::sparing`].
    crowd: Option<fn(&E) -> bool>,
    /// Where every pushed event is also written, when the launch asked for a record. `None` is the
    /// default and the shape every lens had before: memory for the session's lifetime, and nothing
    /// after it. See [`Recorder`].
    record: Option<Recorder>,
}

struct Inner<E> {
    next_seq: u64,
    events: VecDeque<E>,
    gaps: Vec<Gap>,
}

/// The time, in epoch milliseconds, `0` for a clock set before the epoch.
fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

impl<E: Event> Ring<E> {
    pub(crate) fn new(cap: usize) -> Self {
        Ring {
            inner: Mutex::new(Inner {
                next_seq: 1,
                events: VecDeque::new(),
                gaps: Vec::new(),
            }),
            cap: cap.max(1),
            crowd: None,
            record: None,
        }
    }

    /// Keep a crowd out of half of the ring: once it is full, the oldest event `crowd` holds of is
    /// evicted while such events fill more than half of it, and the oldest of the others after that.
    ///
    /// For a lens whose cage can produce one kind of event at will and at no cost. Evicted by age
    /// alone, the events that matter would last only as long as the cage lets them. Either kind
    /// may still fill the whole ring while there is little of the other.
    pub(crate) fn sparing(mut self, crowd: fn(&E) -> bool) -> Self {
        self.crowd = Some(crowd);
        self
    }

    /// The position of the event a full ring evicts: the oldest, or the oldest on the side of
    /// [`Ring::sparing`] that holds more than its half.
    fn gives_way(&self, events: &VecDeque<E>) -> usize {
        let Some(crowd) = self.crowd else { return 0 };
        let crowded = events.iter().filter(|e| crowd(e)).count() > self.cap / 2;
        events.iter().position(|e| crowd(e) == crowded).unwrap_or(0)
    }

    /// Attach the session record every push is also written to, or leave the ring memory-only when
    /// the launch asked for none. A builder rather than a second constructor, the same shape the
    /// ssh-agent lens's notifier already uses, so every existing `new(cap)` stays as it is.
    pub(crate) fn with_record(mut self, record: Option<Recorder>) -> Self {
        self.record = record;
        self
    }

    /// Append one event, assigning the next sequence number and evicting one if the ring is full
    /// ([`Ring::gives_way`]). `make` builds the event from the two things the ring stamps: its sequence number and
    /// the wall-clock capture time in epoch milliseconds. Returns the assigned sequence number.
    ///
    /// `make` runs **while the ring is locked**, so it must do nothing but build the event. Anything
    /// that reaches outside — announcing a refusal on the desktop, say — belongs to the caller
    /// around this call, never inside it: a lens whose notification blocked would hold the lock the
    /// reader needs to answer `sbx … logs`. The session record obeys the same rule from the other
    /// side: the event is cloned out under the lock and written after it is released, so the file
    /// this push may be waiting on is never a file a reader is waiting behind.
    ///
    /// This is the single door every lens's event goes through, which is why the record is attached
    /// here rather than to each lens. Two of them have producers written apart — the exec lens's
    /// observer and its enforcer — and a duty stated once per producer is the kind the second one
    /// misses.
    pub(crate) fn push_with(&self, make: impl FnOnce(u64, u128) -> E) -> u64 {
        // Stamped before the lock, so a contended ring times events by when they happened rather
        // than by when they got their turn.
        let at_epoch_ms = now_epoch_ms();
        let (seq, recorded) = {
            let mut g = locked(&self.inner);
            let seq = g.next_seq;
            g.next_seq += 1;
            let event = make(seq, at_epoch_ms);
            // Cloned only when there is a record to write, and formatted below rather than here:
            // the lock this holds is the one `sbx … logs` waits on, and a `write(2)` under it would
            // put a reader behind the disk.
            let recorded = self.record.as_ref().map(|_| event.clone());
            g.events.push_back(event);
            while g.events.len() > self.cap {
                let gone = self.gives_way(&g.events);
                g.events.remove(gone);
            }
            (seq, recorded)
        };
        if let (Some(record), Some(event)) = (&self.record, recorded) {
            record.record(&event.format_line());
        }
        seq
    }

    /// Keep for good that the lens did not see something ([`Gap`]), in the session record too. `said`
    /// is one line, already clean, as a pushed event's detail is. The same thing said twice is kept
    /// once.
    pub(crate) fn gap(&self, said: String) {
        let gap = Gap {
            at_epoch_ms: now_epoch_ms(),
            said,
        };
        {
            let mut g = locked(&self.inner);
            if g.gaps.len() >= GAPS_MAX || g.gaps.iter().any(|held| held.said == gap.said) {
                return;
            }
            g.gaps.push(gap.clone());
        }
        if let Some(record) = &self.record {
            record.gap(&gap);
        }
    }

    /// The events past `after`, how many past it were evicted, and the newest sequence number. With
    /// no `after` it is a first read, whose cursor is the start of the session: what the ring no
    /// longer holds is said there too, or a record without its beginning reads as all of it.
    pub(crate) fn snapshot(&self, after: Option<u64>) -> Snapshot<E> {
        let g = locked(&self.inner);
        let head = g.next_seq - 1;
        let cursor = after.unwrap_or(0);
        let events: Vec<E> = g
            .events
            .iter()
            .filter(|e| e.seq() > cursor)
            .cloned()
            .collect();
        // Every number up to `head` was given to one event, so what is past the cursor and not held
        // was evicted, wherever in the window it stood. Saturating, because the cursor is parsed
        // straight off the wire and may lie past `head`.
        let dropped = head
            .saturating_sub(cursor)
            .saturating_sub(events.len() as u64);
        Snapshot {
            events,
            dropped,
            head,
            gaps: g.gaps.clone(),
        }
    }
}

// ── The wire ──────────────────────────────────────────────────────────────────────────────────

/// Walk one `event …` line's fixed `key=value` tokens and hand back the verbatim remainder after
/// `marker`, or `None` when the line is not an event line of this shape. `field` is called once per
/// fixed token, in order; a token that carries no `=` fails the whole line rather than being skipped,
/// so a malformed head is never half-read into a plausible event.
///
/// `marker` is found by its **first** occurrence, never its last. Every fixed field precedes it, so
/// the first match is always the field marker — and a value that happens to contain the marker again
/// stays whole inside the field it landed in, instead of being cut at its own text. Reaching for
/// `rsplit_once` here would look more correct for a last field and would quietly change what a path
/// or a caller carrying the marker parses to.
pub(crate) fn read_event_line<'a>(
    line: &'a str,
    marker: &str,
    mut field: impl FnMut(&str, &str),
) -> Option<&'a str> {
    let rest = line.strip_prefix("event ")?;
    let (head, tail) = rest.split_once(marker)?;
    for token in head.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        field(key, value);
    }
    Some(tail)
}

/// Answer the one command every lens shares: `LOG`, optionally `after=<seq>`. Anything else is a bad
/// request — a lens with verbs of its own (the `ask` decisions on the exec lens) matches those first
/// and falls through to here.
pub(crate) fn dispatch_log<E: Event>(cmd: &str, ring: &Ring<E>) -> String {
    let mut parts = cmd.split_whitespace();
    match parts.next() {
        Some("LOG") => {
            let mut after = None;
            for token in parts {
                if let Some(v) = token.strip_prefix("after=") {
                    after = v.parse().ok();
                }
            }
            let snap = ring.snapshot(after);
            let mut out = String::new();
            if snap.dropped > 0 {
                out.push_str(&format!("dropped={}\n", snap.dropped));
            }
            out.push_str(&format!("head={}\n", snap.head));
            for gap in &snap.gaps {
                out.push_str(&gap.format_line());
            }
            for ev in &snap.events {
                out.push_str(&ev.format_line());
            }
            out.push_str("ok\n");
            out
        }
        _ => "err bad-request\n".to_string(),
    }
}

// ── The server (the supervisor holding the ring) ──────────────────────────────────────────────

/// Serve a lens's control socket: one short-lived thread per connection, at most
/// [`super::conncap::CONTROL_CONNS`] at once, each handling exactly one command through `dispatch`. A
/// per-connection error is that connection's problem, never the server's — a reader that hangs up
/// mid-reply must not stop the next one being answered.
pub(crate) fn serve<F>(listener: UnixListener, dispatch: F) -> io::Result<()>
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let dispatch = Arc::new(dispatch);
    let cap = super::conncap::ConnCap::new(super::conncap::CONTROL_CONNS);
    let mut gate = super::peer::PeerGate::new("lens control");
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            // Not `?`: that ended the loop, and this runs on a detached thread, so returning closed
            // the listening fd and took every lens's control socket down with it for the rest of the
            // launch — `sbx proc logs`, `sbx fs logs` and their siblings all failing for a session
            // still running fine. The rule the doc above states ("a per-connection error is that
            // connection's problem, never the server's") is the one this broke.
            Err(e) => {
                super::conncap::accept_backoff("lens control", &e);
                continue;
            }
        };
        // A peer outside this process's PID namespace, as every cage is, is closed unanswered
        // before it can take a slot. See [`super::peer`].
        if !gate.admits(&stream) {
            continue;
        }
        // Past the ceiling the connection is closed unanswered, and nothing is recorded: the ring
        // this socket serves is the lens's record, and a refusal pushed into it would evict the
        // events a reader came for.
        let Some(slot) = cap.take() else {
            continue;
        };
        let dispatch = dispatch.clone();
        super::conncap::spawn_conn("lens control", move || {
            // Held for the connection's life and given back by its `Drop`, so neither a handler
            // that panics nor a thread the host refuses takes the slot with it.
            let _slot = slot;
            let _ = handle(stream, dispatch.as_ref());
        });
    }
    Ok(())
}

/// Handle one control connection: read a single command line, dispatch it, write the response, and
/// close. The socket is owner-only and host-side, so the peer is trusted; the bounded read and the
/// timeouts are belt-and-braces against a stuck or malformed caller.
fn handle(stream: UnixStream, dispatch: &dyn Fn(&str) -> String) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut reader = BufReader::new((&stream).take(LINE_MAX));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let response = dispatch(line.trim());
    (&stream).write_all(response.as_bytes())?;
    (&stream).flush()
}

// ── The record (what outlives the session) ────────────────────────────────────────────────────

/// The line prefixes a record file reserves for its own lines: the two identity headers a reader
/// attributes the file by, a [`Gap`] of the lens, and the note a capped record ends with. No event
/// line can collide with one, because every [`Event::format_line`] opens with `event `.
pub(crate) const RECORD_RESERVED: [&str; 4] = ["project=", "app=", GAP, "truncated="];

/// The line an egress record uses to say that an event already written was completed later: the
/// status arrives after the decision, and a file cannot go back and rewrite the line it landed on.
/// Not one of [`RECORD_RESERVED`] — this is a line a *writer* emits on purpose, where those are
/// lines it must refuse — but it opens the same way an event line does not, so a reader tells them
/// apart on the prefix alone.
pub(crate) const RECORD_AMEND: &str = "amend ";

/// The most one session's record may grow to before it stops accepting lines.
///
/// A ring is bounded by construction; a file is not, and the party that decides how many events a
/// session produces is the cage. Without a ceiling, an agent that churns short-lived processes
/// writes until the owner's disk is full — the same shape as the request-body cap on the proxy, and
/// the reason [`super::egress_stats`] bounds its destination count. Past the cap the record ends
/// with a `truncated=` line rather than silently stopping, so a reader is told the tail is missing.
pub(crate) const RECORD_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The note the writer ends a record with when the session goes on without it: past
/// [`RECORD_MAX_BYTES`], or once a line could not be written. Written once, and counted in the
/// reader's own ceiling below. It is the only thing that may follow the cap.
const RECORD_TRUNCATED_NOTE: &[u8] = b"truncated=1\n";

/// The largest record [`read_record_with`] will hold in memory.
///
/// [`RECORD_MAX_BYTES`] bounds what the writer emits, and the reader used to take that for its own
/// bound. It is not one: the writer's ceiling describes files sbx produced, while the reader opens
/// whatever is at the path — a file another process on the host left there, or one an older sbx
/// wrote to a directory since inherited. A ceiling the reader enforces itself holds for both, and a
/// file past it is reported the way an outrun session already is, with its tail declared missing
/// rather than read.
const RECORD_READ_MAX: u64 = RECORD_MAX_BYTES + RECORD_TRUNCATED_NOTE.len() as u64;

/// How many finished sessions' records one lens directory keeps.
///
/// The per-file cap bounds a session; nothing bounds the number of sessions, and a record is
/// deliberately **not** swept when its session ends — that is the whole point of it. So the ceiling
/// has to be a count, applied when a new record is opened: the oldest finished records past this
/// many are removed. A running session's record is never a candidate, whatever its age.
pub(crate) const RECORD_KEEP: usize = 32;

/// One session's record file inside a lens's own directory, keyed by the session incarnation rather
/// than the pid alone. Same reason the session registry and the egress counters use the pair: a
/// later process landing on a reused pid would otherwise append into its predecessor's record and
/// the two sessions would read as one.
pub(crate) fn record_path(dir: &Path, pid: u32, start_ticks: u64) -> PathBuf {
    dir.join(format!("record-{pid}-{start_ticks}.log"))
}

/// The launcher pid and incarnation a `record-<pid>-<ticks>.log` names, or `None` for any other
/// name.
///
/// Deliberately its own parser rather than [`super::gc::sweep_runtime_dirs`]'s: that one answers
/// "may this be deleted when its session is gone", and a record's answer to that is always no. This
/// one answers "whose record is this", which two callers ask for two reasons: to keep a *live*
/// session's file out of a prune that is otherwise ordered by age, and to name one session across
/// the several lens directories that each hold a piece of it.
fn record_entry_key(name: &str) -> Option<(u32, u64)> {
    let rest = name.strip_prefix("record-")?;
    let (pid, ticks) = rest.split_once('-')?;
    Some((pid.parse().ok()?, ticks.strip_suffix(".log")?.parse().ok()?))
}

/// Remove the oldest finished sessions' records past [`RECORD_KEEP`], newest kept.
///
/// Best-effort throughout: a directory that cannot be listed, a modification time the filesystem
/// will not report, a file that will not unlink — none of them is worth failing a launch over, and
/// each simply leaves a record in place. The one thing that is not best-effort is skipping a live
/// session: a record still being appended to must never be a candidate, whatever its age.
///
/// A session is live by the incarnation its record's name carries, pid and start time together. A
/// pid alone is any process the kernel has since handed that number to, which would keep a finished
/// session's record out of the prune for as long as that process runs.
fn prune_records(dir: &Path, keep: usize, is_live: &dyn Fn(u32, u64) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut finished: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let (pid, ticks) = record_entry_key(name.to_str()?)?;
            if is_live(pid, ticks) {
                return None;
            }
            let at = e.metadata().ok()?.modified().ok()?;
            Some((at, e.path()))
        })
        .collect();
    if finished.len() <= keep {
        return;
    }
    // Oldest first, so the tail of the sort is what is kept.
    finished.sort_by_key(|entry| entry.0);
    for (_, path) in finished.iter().take(finished.len() - keep) {
        let _ = std::fs::remove_file(path);
    }
}

/// A lens's session record: the same lines the control wire carries, appended to an owner-only file
/// under the data dir, redacted on the way out.
///
/// This is the one thing a ring is not. A ring is bounded and dies with the session, which is right
/// for a live view and wrong for an audit: the question "what did that agent run last Tuesday" has
/// no answer once the supervisor exits. A record answers it, and the properties that make the ring
/// safe have to be carried over rather than assumed:
///
/// - **Out of the cage's reach.** The file is `0600` inside the lens's `0700` control directory,
///   which is never bound into the cage. That, not "never written down", is the property the
///   recorded party must not be able to defeat.
/// - **Redacted at the write.** Only [`super::signer_control`] redacts before its ring; the process
///   lens records the cage's own argv, which is where a credential passed on a command line lands.
///   In RAM that died with the session. On disk it would not, so the substitution happens here, for
///   every lens at once. It is against the needles known **at that moment**: a credential the launch
///   learns later cannot reach back into a line already written, which is why recording is opt-in
///   rather than the default meaning of `observe`.
/// - **Bounded.** See [`RECORD_MAX_BYTES`].
///
/// Recording is best-effort by construction: a lens that cannot open its record still stands up and
/// still serves its live reader, because a missing audit file is worth less than a missing lens.
pub(crate) struct Recorder {
    /// `None` once the record is closed — capped, or failed on a write. A closed record is never
    /// reopened: the next line would sit past a `truncated=` note and read as if nothing was lost.
    inner: Mutex<Option<OpenRecord>>,
    /// The launch's credential set, read fresh on every line. It is filled as the launch resolves
    /// secrets, so a handle taken at construction is empty and correct.
    needles: crate::sandbox::notify_sink::Needles,
}

/// The open half of a [`Recorder`]: the file, where it is, and how many bytes have gone into it.
struct OpenRecord {
    file: std::fs::File,
    path: PathBuf,
    written: u64,
}

impl OpenRecord {
    /// End the record on the note that says its tail is missing.
    ///
    /// A write that failed may have put part of its line there. That part is taken back first,
    /// which leaves the room the note needs on a full disk, and the note goes where it was: the
    /// file is not opened to append, so past what was cut it would stand behind a run of zeros.
    fn end_early(mut self) -> io::Result<()> {
        self.file.set_len(self.written)?;
        io::Seek::seek(&mut self.file, io::SeekFrom::Start(self.written))?;
        self.file.write_all(RECORD_TRUNCATED_NOTE)
    }
}

impl Recorder {
    /// Create a session's record, or `None` when there is nothing safe to write: an identity the
    /// header lines cannot carry ([`super::egress_stats::identity_is_recordable`]), or a file that
    /// will not open. Both are the same outcome as recording being off.
    pub(crate) fn create(
        path: &Path,
        project: &str,
        app: Option<&str>,
        needles: crate::sandbox::notify_sink::Needles,
    ) -> Option<Recorder> {
        use std::os::unix::fs::OpenOptionsExt;
        if !super::egress_stats::identity_is_recordable(project, app) {
            return None;
        }
        // Before the new file, not after: the ceiling is on what the directory holds, and opening
        // first would let a launch that fails on the write leave the directory one over.
        if let Some(dir) = path.parent() {
            prune_records(dir, RECORD_KEEP, &crate::session::incarnation_is_live);
        }
        let mut header = format!("project={project}\n");
        if let Some(app) = app {
            header.push_str(&format!("app={app}\n"));
        }
        // Truncating rather than appending: the path names one session incarnation, so anything
        // already there is residue from a pid the kernel reused, and appending would splice two
        // sessions' events under one header.
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .ok()?;
        file.write_all(header.as_bytes()).ok()?;
        Some(Recorder {
            inner: Mutex::new(Some(OpenRecord {
                file,
                path: path.to_path_buf(),
                written: header.len() as u64,
            })),
            needles,
        })
    }

    /// Append one wire line, redacted and bounded. Errors are the record's own to absorb: a lens
    /// that failed to write its audit line has still recorded the event in the ring its reader is
    /// watching, and there is no caller for whom failing the push would be the better outcome.
    ///
    /// The redaction happens **before** the file lock is taken, so a slow credential set is never
    /// held against another lens thread pushing into the same record.
    pub(crate) fn record(&self, line: &str) {
        let line = self.redacted(line);
        // A line that could be read back as one of this file's own is not written at all. Nothing
        // produces one today — every `format_line` opens with `event ` — which is exactly why the
        // rule belongs here rather than in each lens: it stays true for the sixth lens too.
        if RECORD_RESERVED.iter().any(|p| line.starts_with(p)) {
            return;
        }
        self.append(line);
    }

    /// Append what the lens did not see, on the line reserved for it, redacted and bounded as an
    /// event is.
    fn gap(&self, gap: &Gap) {
        self.append(self.redacted(&gap.format_line()));
    }

    /// `line` with every credential the launch knows of masked.
    fn redacted(&self, line: &str) -> String {
        let needles = crate::sandbox::locks::read_locked(&self.needles);
        let plain = crate::sandbox::redact::Placeholder::Plain;
        crate::sandbox::redact::redact_cut_string(line, &needles, &plain).0
    }

    /// Write one line, or close the record when it would outgrow [`RECORD_MAX_BYTES`] or the write
    /// fails, on a note that says so. A write that fails is told on standard error too, once: it is
    /// no choice of sbx's, and the note may meet the same failure.
    fn append(&self, line: String) {
        // Newline-terminated here rather than by each producer. Every writer formats a line, and
        // one of them formats it without the terminator (the task plane's, whose wire adds it at the
        // serve site) — which spliced two entries into one and made the first entry's last field
        // swallow the next line's head. A duty stated per producer is exactly the kind the second
        // one misses, so it is settled at the single door instead.
        let line = match line.ends_with('\n') {
            true => line,
            false => line + "\n",
        };
        let mut g = locked(&self.inner);
        let Some(mut open) = g.take() else {
            return;
        };
        let failed = if open.written + line.len() as u64 > RECORD_MAX_BYTES {
            let path = open.path.clone();
            open.end_early().err().map(|e| (path, e))
        } else {
            match open.file.write_all(line.as_bytes()) {
                Ok(()) => {
                    open.written += line.len() as u64;
                    *g = Some(open);
                    None
                }
                Err(e) => {
                    let path = open.path.clone();
                    let _ = open.end_early();
                    Some((path, e))
                }
            }
        };
        drop(g);
        if let Some((path, e)) = failed {
            crate::diag::warn(&format!(
                "`{}`: this record could not be written ({e}), so it ends there, and what the \
                 session does from now on is not in it",
                crate::diag::visible_path(&path)
            ));
        }
    }
}

/// One session's record read back: who it belongs to, whether its tail is missing, and the events.
///
/// Held whole in memory, bounded by the reader rather than by the writer: [`RECORD_READ_MAX`] is
/// what [`read_record_with`] accepts, so the largest thing this can be is that ceiling plus what
/// parsing it costs — whoever wrote the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record<E> {
    /// The `project=` header: the canonical path [`super::binds::project_identity`] derives, as
    /// [`super::egress_stats::project_key`] spells it, which is what a reader standing in a project
    /// compares against.
    pub(crate) project: String,
    /// The `app=` header, for an `sbx app <name>` launch.
    pub(crate) app: Option<String>,
    /// Whether the record ends on a `truncated=` line, meaning the session went on past the cap or
    /// past a write that failed, and the tail is missing. Surfaced by the reader the way an
    /// eviction gap is, never swallowed.
    pub(crate) truncated: bool,
    /// What the lens did not see while the session ran.
    pub(crate) gaps: Vec<Gap>,
    pub(crate) events: Vec<E>,
}

/// Read `path` as text, stopping at [`RECORD_READ_MAX`]; the flag says the file had more to give.
///
/// The ceiling is the `take`, not a length check after the fact: a check has already read the file
/// it is checking, which is the cost the ceiling exists to refuse. Whether there was more is asked
/// of the descriptor afterwards — one byte — rather than inferred from the length, so the answer
/// stays right for a file that ends exactly on the ceiling.
///
/// Opened `O_NOFOLLOW`. What the writer guarantees about its own output says nothing about the
/// path, and this is handed a path: a link there would resolve wherever it points. The record
/// directory is the owner's alone, so this is a guard rather than a boundary.
fn read_bounded(path: &Path) -> io::Result<(String, bool)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut buf: Vec<u8> = Vec::new();
    let mut bounded = file.take(RECORD_READ_MAX);
    bounded.read_to_end(&mut buf)?;
    let mut probe = [0u8; 1];
    let over = bounded.into_inner().read(&mut probe)? > 0;
    let text = match std::str::from_utf8(&buf) {
        Ok(_) => buf,
        // A cut lands mid-character as easily as mid-line, and the incomplete tail it leaves is
        // dropped the way a half-written last line already is. Bytes that are invalid for any other
        // reason are still the error they have always been: a record is text, and one that is not
        // is not a record read short.
        Err(e) if over && e.error_len().is_none() => {
            buf.truncate(e.valid_up_to());
            buf
        }
        Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    };
    Ok((
        #[expect(
            clippy::expect_used,
            reason = "the match above either validated the bytes or truncated them at \
                      `valid_up_to()`, and every other error returned"
        )]
        String::from_utf8(text).expect("validated, or cut at the last valid boundary"),
        over,
    ))
}

/// Read one record file back into its events.
///
/// **The identity is the first line that states it**, the same rule
/// [`super::egress_stats`]'s reader follows and for the same reason: the writer emits both headers
/// before any event, so the first is always the real one, and honouring a later `project=` would let
/// something further down the file rename the session. What is further down is the cage's own
/// command lines. The writer already refuses to emit a line that could pass for a header
/// ([`RECORD_RESERVED`]); this closes the same hole from the read side, for a file written by any
/// version.
///
/// A line that is not a well-formed event of this lens is skipped rather than fatal: a record whose
/// last line was half-written when the machine went down still yields everything before it.
pub(crate) fn read_record<E: Event>(path: &Path) -> io::Result<Record<E>> {
    read_record_with(path, E::parse_line)
}

/// [`read_record`] for a feed whose events are not [`Event`]s.
///
/// The egress plane and the task plane keep records too, and neither is built on [`Ring`] — the
/// first carries a muted ring and a retroactive amendment cursor, the second a cursor over append
/// order. What they do share with the five lenses is the *file*: two header lines, then one line per
/// thing that happened. That rule has one definition, and this is it; only the line parser differs.
///
/// The file is read by [`read_bounded`], which owns the ceiling and the link refusal. A file that
/// had more than the ceiling is reported `truncated` — the answer a reader already knows how to
/// show, and the same one an outrun session gets.
pub(crate) fn read_record_with<T>(
    path: &Path,
    parse: impl Fn(&str) -> Option<T>,
) -> io::Result<Record<T>> {
    let (contents, over) = read_bounded(path)?;
    let mut record = Record {
        project: String::new(),
        app: None,
        truncated: over,
        gaps: Vec::new(),
        events: Vec::new(),
    };
    let mut named = false;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("project=") {
            if !named {
                record.project = rest.to_string();
                named = true;
            }
        } else if let Some(rest) = line.strip_prefix("app=") {
            if record.app.is_none() {
                record.app = Some(rest.to_string());
            }
        } else if line.starts_with("truncated=") {
            record.truncated = true;
        } else if line.starts_with(GAP) {
            record.gaps.extend(Gap::parse_line(line));
        } else if let Some(event) = parse(line) {
            record.events.push(event);
        }
    }
    Ok(record)
}

/// The `project=` header alone, without parsing the events under it.
///
/// A view that lists a project's records reads one header per file, and a file may be up to
/// [`RECORD_MAX_BYTES`]. Reading them whole to compare one line would make listing cost whatever
/// the sessions spent. The scan stops at the first line that is not a header, which the writer
/// guarantees is the first event.
pub(crate) fn record_project(path: &Path) -> Option<String> {
    read_record_header(path, "project=").ok().flatten()
}

/// The `app=` header alone, read as [`record_project`] reads the one above it.
pub(crate) fn record_app(path: &Path) -> Option<String> {
    read_record_header(path, "app=").ok().flatten()
}

/// The header of the record at `path` that opens on `name`, keeping why it could not be read: the
/// file does not open, or a line above the first event is not text, or cannot be read at all, as a
/// directory cannot.
fn read_record_header(path: &Path, name: &str) -> io::Result<Option<String>> {
    let file = std::fs::File::open(path)?;
    for line in BufReader::new(file).lines() {
        let line = line?;
        if let Some(rest) = line.strip_prefix(name) {
            return Ok(Some(rest.to_string()));
        }
        if !RECORD_RESERVED.iter().any(|p| line.starts_with(p)) {
            return Ok(None);
        }
    }
    Ok(None)
}

/// One record file in a lens's directory, as the reader finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordEntry {
    /// The launcher pid the file is named for: what a reader passes as the session id.
    pub(crate) pid: u32,
    /// The incarnation the file is keyed by: what tells two sessions that landed on the same pid
    /// apart, and what every lens's copy of one session shares.
    pub(crate) ticks: u64,
    pub(crate) path: PathBuf,
    /// The file's modification time, which is when the session last recorded anything.
    pub(crate) at: std::time::SystemTime,
}

/// Every record in `dir`, newest first. Empty for a directory that is not there, which is what a
/// lens that never recorded anything leaves behind.
pub(crate) fn records_in(dir: &Path) -> Vec<RecordEntry> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<RecordEntry> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let (pid, ticks) = record_entry_key(name.to_str()?)?;
            Some(RecordEntry {
                pid,
                ticks,
                path: e.path(),
                at: e.metadata().ok()?.modified().ok()?,
            })
        })
        .collect();
    out.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.path.cmp(&b.path)));
    out
}

/// The records in `dir` that belong to `project`, newest first.
///
/// The data directory is one per user, not one per project, so a lens's directory holds every
/// project's records. A record of another project is simply **not there** for this reader: not
/// counted, not named, not hinted at. Same uid, so nothing here is a boundary — it is that a view
/// of "this project's sessions" that leaked a neighbouring project's paths would be answering a
/// question nobody asked.
pub(crate) fn records_for_project(dir: &Path, project: &str) -> Vec<RecordEntry> {
    records_in(dir)
        .into_iter()
        .filter(|e| record_project(&e.path).as_deref() == Some(project))
        .collect()
}

/// This project's records across several lenses' directories, newest first, one entry per session.
///
/// The merged view needs this because no single lens is the one every session records: a launch with
/// a broker and no `--observe` writes a broker record and no exec record, and resolving on either
/// directory alone would make such a session unnameable. A pid is listed once, at the time of its
/// newest record among the directories, because the pid is all a reader there can name.
pub(crate) fn records_across(dirs: &[PathBuf], project: &str) -> Vec<RecordEntry> {
    let mut named = std::collections::BTreeSet::new();
    let mut out = sessions_recorded(dirs, project);
    out.retain(|entry| named.insert(entry.pid));
    out
}

/// [`records_across`] for a reader that names a session by its pid and incarnation both: two
/// sessions of one pid are two entries.
pub(crate) fn sessions_recorded(dirs: &[PathBuf], project: &str) -> Vec<RecordEntry> {
    let mut best: BTreeMap<(u32, u64), RecordEntry> = BTreeMap::new();
    for dir in dirs {
        for entry in records_for_project(dir, project) {
            best.entry((entry.pid, entry.ticks))
                .and_modify(|kept| {
                    if entry.at > kept.at {
                        *kept = entry.clone();
                    }
                })
                .or_insert(entry);
        }
    }
    let mut out: Vec<RecordEntry> = best.into_values().collect();
    out.sort_by(|a, b| {
        let newest = b.at.cmp(&a.at).then_with(|| a.pid.cmp(&b.pid));
        newest.then_with(|| b.ticks.cmp(&a.ticks))
    });
    out
}

/// The session `pid` names across `dirs` — its incarnation — and whether the pid named more than
/// one.
///
/// A record is keyed by the session incarnation, but a reader only ever has the pid: it is what
/// `sbx session ls` showed and what a detached launch printed. So the pid may name more than one
/// session, once the kernel has wrapped its counter round onto it. The newest is the answer — the
/// session a user just watched end is the one they are asking about — and the second return value
/// is what lets the view *say* that a choice was made, rather than presenting one of several as the
/// only one.
///
/// The choice is made once, over every directory, because a reader then opens each lens's file by
/// that incarnation. Letting every lens pick "the newest under this pid in my own directory" would
/// splice two sessions that happened to share a pid into one page of audit.
///
/// The alternative, one file per pid with in-file session headers, is what `sbx session logs` does
/// for the detached log. It is the right shape there, where the writer is `>>` on a path a caller
/// named; it is the wrong one here, where the writer knows its own incarnation and a reader that
/// wants a whole session should not have to scan for its boundaries.
pub(crate) fn session_of_pid(dirs: &[PathBuf], project: &str, pid: u32) -> Option<(u64, bool)> {
    let mut matching: Vec<RecordEntry> = dirs
        .iter()
        .flat_map(|dir| records_for_project(dir, project))
        .filter(|e| e.pid == pid)
        .collect();
    matching.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| b.ticks.cmp(&a.ticks)));
    let newest = matching.first()?.ticks;
    Some((newest, matching.iter().any(|e| e.ticks != newest)))
}

/// The file one lens holds for exactly that session, or `None` when it recorded nothing.
///
/// Named rather than searched: every lens's copy of a session is under the same name, so a reader
/// that has already resolved which session it wants asks each directory for the file directly. The
/// project is still checked, because the answer is shown to someone who asked about *this* one.
pub(crate) fn record_of_session(
    dir: &Path,
    project: &str,
    pid: u32,
    ticks: u64,
) -> Option<PathBuf> {
    let path = record_path(dir, pid, ticks);
    (record_project(&path).as_deref() == Some(project)).then_some(path)
}

/// The file one lens holds for that session and what failed reading its `project=` header, when it
/// is there and the header cannot be read: what [`record_of_session`] answers `None` for without
/// the lens having recorded nothing. The session was resolved from a record that names this
/// project, and every lens's copy of a session is under the same name, so the file is that
/// session's whatever its header would have said.
pub(crate) fn unreadable_record(dir: &Path, pid: u32, ticks: u64) -> Option<(PathBuf, io::Error)> {
    let path = record_path(dir, pid, ticks);
    match read_record_header(&path, "project=") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Some((path, e)),
        _ => None,
    }
}

/// What a launch resolves once so every lens opens its record the same way.
///
/// One value rather than five arguments, for the reason [`super::notify_sink::NotifyWiring`] is one
/// value: the parts are only correct together. The needle set must be the launch's own `Arc` — a
/// fresh one stays empty for the session and every line goes down unredacted — and the project key
/// must be the canonical identity a reader derives independently from a cwd, or the record is
/// written under a name nothing will ever ask for.
#[derive(Clone)]
pub(crate) struct RecordWiring {
    /// The launcher pid, and the incarnation it is: together they name one session, which is what
    /// keeps a pid the kernel reuses from writing into its predecessor's record.
    pid: u32,
    start_ticks: u64,
    /// The key of the canonical project path, from [`super::binds::project_identity`] through
    /// [`super::egress_stats::project_key`]: the one the egress counters are filed under and every
    /// reader derives, so a record and a reader cannot drift apart.
    project: String,
    /// The app name for an `sbx app <name>` launch, else `None`.
    app: Option<String>,
    needles: crate::sandbox::notify_sink::Needles,
}

/// Omits the needle set, which is the credential values themselves — the same reason
/// [`super::notify_sink::NotifyWiring`]'s does.
impl std::fmt::Debug for RecordWiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordWiring")
            .field("pid", &self.pid)
            .field("start_ticks", &self.start_ticks)
            .field("project", &self.project)
            .field("app", &self.app)
            .field("needles", &"<redacted>")
            .finish()
    }
}

impl RecordWiring {
    /// The wiring for this supervisor's session in the project at `project`, its canonical path, or
    /// `None` when that path has no key ([`super::egress_stats::project_key`]) and the session
    /// records nothing. `needles` is cloned from the launch's set by `Arc`, never built here.
    pub(crate) fn new(
        project: &Path,
        app: Option<String>,
        needles: crate::sandbox::notify_sink::Needles,
    ) -> Option<Self> {
        let project = super::egress_stats::project_key(project)?.to_string();
        let pid = std::process::id();
        Some(RecordWiring {
            pid,
            // Zero for a kernel that will not report the incarnation: the name stays unique among
            // live sessions (one pid, one session) and only loses its guard against pid reuse.
            start_ticks: crate::session::read_start_ticks(pid).unwrap_or(0),
            project,
            app,
            needles,
        })
    }

    /// Open this session's record in `dir`, a lens's own control directory. `None` when there is
    /// nothing to write into — the directory would not go owner-only, or the file would not open.
    pub(crate) fn open(&self, dir: &Path) -> Option<Recorder> {
        ensure_control_dir(dir).ok()?;
        Recorder::create(
            &record_path(dir, self.pid, self.start_ticks),
            &self.project,
            self.app.as_deref(),
            self.needles.clone(),
        )
    }
}

/// [`RecordWiring::open`] for the shape every lens holds: recording off is `None`, and so is
/// recording on that could not open a file. One call at each of the six ring constructions.
pub(crate) fn open_record(wiring: Option<&RecordWiring>, dir: &Path) -> Option<Recorder> {
    wiring.and_then(|w| w.open(dir))
}

// ── The client (the `sbx … logs` process) ─────────────────────────────────────────────────────

/// The per-session control socket inside a lens's own directory. One spelling of the name, because
/// every lens writes it and the egress client reads a pid back out of it.
pub(crate) fn control_socket(dir: &Path, pid: u32) -> PathBuf {
    dir.join(format!("control-{pid}.sock"))
}

/// Create a lens's control directory under the data dir, owner-only. The `0700` is the point rather
/// than a habit: the sockets inside are how a session's record is read, and in Mode B the cage must
/// not reach them.
///
/// Callers differ on what a failure means and each decides for itself — a lens stood up beside a
/// running broker degrades to no reader, while one that owns its whole directory has nowhere to put
/// anything and says so.
///
/// The mode is applied twice on purpose, which is what makes the `0700` a guarantee rather than an
/// intention. `DirBuilder::create` carries its mode only to a directory it actually creates: under
/// `recursive` it succeeds and changes nothing when one is already there, so a directory left
/// looser by an earlier version, a restored backup or a hand-created path would keep that mode and
/// every socket below it would be reachable by another user on the machine. The second call
/// tightens what the first found. Same bootstrap, and same reason, as
/// [`crate::plugins::ensure_owner_only`] — that one states it for the trusted-by-location trees,
/// this one for the lens sockets.
pub(crate) fn ensure_control_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Bind one lens's per-session control socket and serve it on a detached thread.
///
/// A stale socket left by a crashed predecessor that reused this pid is cleared first: whatever
/// guard normally unlinks it is skipped by a `SIGKILL`, so without this the next launch to land on
/// that pid would fail to bind on residue rather than on anything real.
///
/// The thread is detached and never joined. It sits blocked in `accept` for the session's life and
/// is reaped when the supervisor exits — the egress control thread has the same lifetime. What ends
/// a reader's follow cleanly is the caller unlinking the socket, not this thread stopping.
///
/// A thread that cannot start (the user at the limit of the processes it may run, or no memory for
/// its stack) is an error like a socket that cannot be bound, which every caller warns of, rather
/// than the panic `std::thread::spawn` raises; the socket bound for it is unlinked, so no reader
/// connects to a name nothing serves.
pub(crate) fn bind_and_serve(
    socket: &Path,
    serve: impl FnOnce(UnixListener) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)?;
    super::conncap::spawn_server("it", move || {
        let _ = serve(listener);
    })
    .inspect_err(|_| {
        let _ = std::fs::remove_file(socket);
    })?;
    Ok(())
}

/// Connect to a session's control socket, with `timeout` on the connect and on each read and write,
/// refusing one whose server runs outside this PID namespace ([`super::peer::check_server`]).
///
/// Bounded because a plain connect to a listener whose backlog is full sleeps until the backlog
/// drains ([`super::broker::connect_unix_within`]), and a supervisor that stopped accepting never
/// lets it. Checked because every reader and every answer sent through here acts on the session or
/// reports what it says: a socket a cage could put where a session's belongs, should a view of it
/// ever be writable, would otherwise receive the one and write the other. The server this reaches
/// asks the same of its clients ([`serve`]), so a client it would admit is never refused here.
pub(super) fn connect(socket: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let stream = super::broker::connect_unix_within(socket, timeout)?;
    super::peer::check_server(&stream)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Read one session's lens over its control socket (`LOG`, or `LOG after=<seq>` for a follow read
/// past a cursor). A session whose socket is absent — the lens was never stood up, or the launch is
/// dead — fails the connect, which the caller distinguishes from an empty feed. An answer cut before
/// its `ok` fails too ([`super::reply`]), so its `head=` never moves a cursor past events that did
/// not arrive, and so does a refusal, an `err …` line ([`super::reply::refused`]).
///
/// A line the reader does not recognise is skipped rather than failing the read, so a session
/// serving a field this reader has never heard of is still readable.
///
/// The connect is bounded like every read after it ([`connect`]).
pub(crate) fn read_log<E: Event>(socket: &Path, after: Option<u64>) -> io::Result<Snapshot<E>> {
    read_log_within(socket, after, IO_TIMEOUT)
}

/// [`read_log`] with the session given `timeout` to answer, for a caller that must not wait as long
/// on a slow one.
pub(crate) fn read_log_within<E: Event>(
    socket: &Path,
    after: Option<u64>,
    timeout: Duration,
) -> io::Result<Snapshot<E>> {
    let stream = connect(socket, timeout)?;
    let mut cmd = String::from("LOG");
    if let Some(seq) = after {
        cmd.push_str(&format!(" after={seq}"));
    }
    cmd.push('\n');
    (&stream).write_all(cmd.as_bytes())?;
    (&stream).flush()?;
    let mut events = Vec::new();
    let mut dropped = 0;
    let mut head = 0;
    let mut gaps = Vec::new();
    for line in super::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        // A refusal is the session's whole answer, and an error: read as lines with nothing to
        // keep, it would be a feed holding nothing at cursor 0, from which a follow reads the ring
        // again from its start.
        if line.starts_with("err ") {
            return Err(super::reply::refused(&line));
        }
        if let Some(v) = line.strip_prefix("dropped=") {
            dropped = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("head=") {
            head = v.parse().unwrap_or(0);
        } else if line.starts_with(GAP) {
            gaps.extend(Gap::parse_line(&line));
        } else if let Some(ev) = E::parse_line(&line) {
            events.push(ev);
        }
    }
    Ok(Snapshot {
        events,
        dropped,
        head,
        gaps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No lens sanitises inside the closure it hands [`Ring::push_with`], which runs under the
    /// ring's lock: every producer of that lens and its reader wait behind it, and a detail can be as
    /// long as a plugin's answer line. Three lenses did, and the one that did not said why.
    ///
    /// Read from the sources, since a lock held longer is not something a test can see: each
    /// `push_with(` call's closure, from its first `{` to the brace that closes it, must not name
    /// `sanitize`. The population is checked too, so a guard that found no call passes nothing.
    #[test]
    fn no_lens_sanitises_under_the_ring_lock() {
        let mut calls = 0;
        for path in crate::testutil::crate_sources() {
            let text = std::fs::read_to_string(&path).expect("read a source");
            let production = crate::testutil::production_half(&text);
            for (at, _) in production.match_indices("push_with(") {
                let rest = &production[at..];
                let Some(open) = rest.find('{') else { continue };
                let mut depth = 0usize;
                let mut end = None;
                for (i, c) in rest[open..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(open + i);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let body = &rest[open..end.expect("a closed closure body")];
                // The definition itself is not a call.
                if rest.starts_with("push_with(&self") {
                    continue;
                }
                calls += 1;
                assert!(
                    !body.contains("sanitize"),
                    "{}: a `push_with` closure sanitises under the ring's lock:\n{body}",
                    path.display()
                );
            }
        }
        assert!(calls >= 5, "the guard found {calls} `push_with` calls");
    }

    /// Nothing sanitises a value while holding a lock it took. The doors into the control plane's
    /// rings and queues clean what they are handed before they lock, for the reason the guard above
    /// gives the lenses: the cut scans the whole value, and every producer and reader waits behind
    /// that lock while it does. The log ring and the pending queue each did it under theirs.
    ///
    /// Read from the sources, from each `let` that binds a guard of [`crate::sandbox::locks`]
    /// (`locked`, `read_locked`, `write_locked`) to the close of the block it lives in, or to a
    /// `drop` of it: no line of code there names `sanitize`. A guard taken as a temporary ends with
    /// its statement and is not read, and so is one a `let` takes only to call it, as in
    /// `let copy = locked(&m).clone();`, which binds what the call returns. The population is
    /// checked too.
    #[test]
    fn nothing_sanitises_while_holding_a_lock_it_took() {
        let mut guards = 0;
        let mut found = Vec::new();
        for path in crate::testutil::crate_sources() {
            let text = std::fs::read_to_string(&path).expect("read a source");
            let production = crate::testutil::production_half(&text);
            for (at, _) in production.match_indices("locked(") {
                let Some(name) = bound_guard(&production[..at]) else {
                    continue;
                };
                let open = at + "locked".len();
                let call_ends = crate::testutil::closing_delimiter(production.as_bytes(), open);
                if !call_ends.is_some_and(|close| production[close + 1..].starts_with(';')) {
                    continue;
                }
                guards += 1;
                let rest = &production[at..];
                let mut depth = 0usize;
                let mut end = rest.len();
                for (i, c) in rest.char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' if depth == 0 => {
                            end = i;
                            break;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                let held = &rest[..end];
                let held = held
                    .find(&format!("drop({name})"))
                    .map_or(held, |dropped| &held[..dropped]);
                if held
                    .lines()
                    .any(|l| !l.trim_start().starts_with("//") && l.contains("sanitize"))
                {
                    let line = production[..at].lines().count();
                    found.push(format!("{}:{line}", path.display()));
                }
            }
        }
        assert!(
            guards >= 50,
            "the guard read only {guards} bound lock guards"
        );
        assert!(
            found.is_empty(),
            "these sanitise while holding a lock they took: {found:?}"
        );
    }

    /// The name a `let` binds the lock guard to, when `before` ends with one: `let [mut] name =`,
    /// then the path to the helper, which may end in `read_` or `write_`.
    fn bound_guard(before: &str) -> Option<&str> {
        let path =
            before.trim_end_matches(|c: char| c.is_ascii_lowercase() || c == '_' || c == ':');
        let rest = path.trim_end().strip_suffix('=')?;
        if !rest.ends_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim_end();
        let name_at = rest
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let (head, name) = rest.split_at(name_at);
        let head = head.trim_end();
        let head = head.strip_suffix("mut").map_or(head, str::trim_end);
        (head.ends_with("let") && !name.is_empty()).then_some(name)
    }

    /// A lens's ring wrapper is the one door its events come through: its `push` is where the
    /// free-form fields are sanitised, while [`Ring::push_with`] underneath takes an event as given.
    /// A `Deref` to that ring opens a second door to the whole crate, and nothing would say a new
    /// producer had come in through it.
    ///
    /// Read from the sources, since a door left open is not something a test can see at run time:
    /// every `Deref` impl whose block names `lens::Ring<` is collected, and there must be none. The
    /// detection is first run on the shape it looks for, so a scan that can no longer see a `Deref`
    /// does not pass for one that found none.
    #[test]
    fn no_lens_ring_hands_out_the_ring_underneath() {
        let hands_out = |production: &str| {
            production.match_indices("Deref for ").any(|(at, _)| {
                let block = &production[at..];
                block[..block.find("\n}").unwrap_or(block.len())].contains("lens::Ring<")
            })
        };
        assert!(
            hands_out("impl std::ops::Deref for X {\n    type Target = super::lens::Ring<E>;\n}\n"),
            "the detection must see the shape it looks for"
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut derefs = Vec::new();
        for path in crate::testutil::crate_sources() {
            let text = std::fs::read_to_string(&path).expect("read a source");
            if hands_out(&crate::testutil::production_half(&text)) {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                derefs.push(rel.display().to_string());
            }
        }
        assert!(
            derefs.is_empty(),
            "these lens rings hand out the ring underneath: {derefs:?}"
        );
    }

    /// The least an event can be: a sequence number and nothing else. The ring's contract is about
    /// sequencing and eviction, so a lens's own fields would only be noise here — each lens tests
    /// that its `push` maps its arguments onto its own event.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestEvent {
        seq: u64,
        at_epoch_ms: u128,
        /// Stands in for whatever arbitrary text a real lens carries last — a path, a command line,
        /// a key comment.
        tail: String,
    }

    impl Event for TestEvent {
        fn seq(&self) -> u64 {
            self.seq
        }

        fn format_line(&self) -> String {
            format!(
                "event seq={} at={} tail={}\n",
                self.seq, self.at_epoch_ms, self.tail
            )
        }

        fn parse_line(line: &str) -> Option<Self> {
            let (mut seq, mut at) = (None, None);
            let tail = read_event_line(line, "tail=", |key, value| match key {
                "seq" => seq = value.parse().ok(),
                "at" => at = value.parse().ok(),
                _ => {}
            })?;
            Some(TestEvent {
                seq: seq?,
                at_epoch_ms: at?,
                tail: tail.to_string(),
            })
        }
    }

    fn push(ring: &Ring<TestEvent>) -> u64 {
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: String::new(),
        })
    }

    /// A detail keeps no character that reorders its line, and is cut to [`DETAIL_MAX`] whether it
    /// is longer than that alone or longer than the filter it is cut from.
    #[test]
    fn a_detail_cannot_reorder_its_line_and_is_cut_to_the_detail_cap() {
        assert_eq!(
            sanitize_detail("a\u{1b}[1A\r\nb\u{85}c\u{202e}d\u{2066}e\u{200f}"),
            "a [1A  b c d e "
        );
        assert_eq!(
            sanitize_detail(&"x".repeat(DETAIL_MAX)),
            "x".repeat(DETAIL_MAX)
        );
        let over_the_filter = crate::sandbox::SANITIZED_CHARS + 1;
        for n in [DETAIL_MAX + 1, over_the_filter, 600] {
            assert_eq!(
                sanitize_detail(&"x".repeat(n)),
                "x".repeat(DETAIL_MAX - 1) + "…",
                "{n}"
            );
        }
    }

    /// A cut keeps at most its bound, the `…` it ends on included, and cuts between two characters:
    /// a text that fits is kept whole, and a bound of nothing keeps nothing.
    #[test]
    fn a_cut_keeps_at_most_its_bound_with_its_ellipsis() {
        let shapes = [
            ("abc", 3, "abc"),
            ("abcd", 3, "ab…"),
            ("ééé", 2, "é…"),
            ("abc", 1, "…"),
            ("abc", 0, ""),
        ];
        let wrong: Vec<String> = shapes
            .iter()
            .filter(|(text, max, want)| cut(text, *max) != *want)
            .map(|(text, max, want)| {
                format!("{text:?} to {max}: {:?}, not {want:?}", cut(text, *max))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn push_assigns_monotonic_seqs_and_stamps_a_capture_time() {
        let ring = Ring::new(10);
        assert_eq!(push(&ring), 1);
        assert_eq!(push(&ring), 2);
        let snap = ring.snapshot(None);
        assert_eq!(snap.head, 2);
        assert_eq!(snap.dropped, 0);
        assert_eq!(
            snap.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2]
        );
        // The stamp is the ring's, not the caller's — an event carries a real wall-clock time.
        assert!(snap.events[0].at_epoch_ms > 0);
    }

    #[test]
    fn snapshot_after_returns_only_newer_events() {
        let ring = Ring::new(10);
        for _ in 0..5 {
            push(&ring);
        }
        let snap = ring.snapshot(Some(3));
        assert_eq!(
            snap.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [4, 5]
        );
        assert_eq!(snap.head, 5);
        assert_eq!(snap.dropped, 0);
    }

    #[test]
    fn a_follow_cursor_behind_the_evicted_window_reports_the_gap() {
        // cap 3: after pushing 6, the ring holds seq 4..=6; a follow reader at cursor 1 missed 2 and 3.
        let ring = Ring::new(3);
        for _ in 0..6 {
            push(&ring);
        }
        let snap = ring.snapshot(Some(1));
        assert_eq!(
            snap.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [4, 5, 6]
        );
        assert_eq!(
            snap.dropped, 2,
            "seq 2 and 3 fell off before the cursor caught up"
        );
        assert_eq!(snap.head, 6);

        // A first read says how much of the session it does not show, which its reader cannot tell
        // from a session that began where the window does.
        let tail = ring.snapshot(None);
        assert_eq!(tail.dropped, 3);
        assert_eq!(tail.events.len(), 3);

        // A cursor past the head misses nothing.
        assert_eq!(ring.snapshot(Some(u64::MAX)).dropped, 0);
    }

    /// A ring that spares some events evicts the crowd's first, down to half of the ring, and says
    /// how many are missing wherever they stood.
    #[test]
    fn a_crowd_evicts_the_events_it_is_kept_from_only_past_half_of_the_ring() {
        let kept = |ring: &Ring<TestEvent>| {
            let snap = ring.snapshot(None);
            let tails: Vec<String> = snap.events.iter().map(|e| e.tail.clone()).collect();
            (tails.join(" "), snap.dropped)
        };
        let ring = Ring::new(4).sparing(|e: &TestEvent| e.tail.starts_with('c'));
        for tail in ["a1", "c1", "c2", "c3", "c4", "c5"] {
            push_tail(&ring, tail);
        }
        assert_eq!(kept(&ring), ("a1 c3 c4 c5".to_string(), 2));
        // The others take their half back from the crowd, and no more than their half.
        for tail in ["a2", "a3", "a4"] {
            push_tail(&ring, tail);
        }
        assert_eq!(kept(&ring), ("c4 c5 a3 a4".to_string(), 5));
        // Alone, either side fills the ring.
        for tail in ["c6", "c7"] {
            push_tail(&ring, tail);
        }
        assert_eq!(kept(&ring), ("a3 a4 c6 c7".to_string(), 7));
    }

    /// A ring with no room would evict the event it was just handed, so `snapshot` could never
    /// return anything and every reader would see an empty feed. One is the floor.
    #[test]
    fn a_zero_cap_ring_still_retains_one_event() {
        let ring = Ring::new(0);
        push(&ring);
        assert_eq!(ring.snapshot(None).events.len(), 1);
    }

    /// The verbatim last field is why the wire is framed the way it is: it carries text nobody
    /// controls the shape of. It must survive spaces, an `=` of its own, and even its own marker.
    #[test]
    fn the_last_field_is_taken_verbatim_from_its_first_marker() {
        let (mut seq, mut at) = (None, None);
        let tail = read_event_line(
            "event seq=7 at=42 tail=a dir/with tail=weird =name.txt",
            "tail=",
            |key, value| match key {
                "seq" => seq = value.parse::<u64>().ok(),
                "at" => at = value.parse::<u64>().ok(),
                _ => {}
            },
        )
        .expect("a well-formed event line");
        assert_eq!((seq, at), (Some(7), Some(42)));
        assert_eq!(
            tail, "a dir/with tail=weird =name.txt",
            "cut at the FIRST marker, so the field keeps its own copy of it"
        );
    }

    #[test]
    fn a_line_that_is_not_an_event_of_this_shape_is_refused() {
        let ignore = |_: &str, _: &str| {};
        // Not an event line at all.
        assert_eq!(read_event_line("noise seq=1 tail=x", "tail=", ignore), None);
        // No such field on it.
        assert_eq!(read_event_line("event seq=1 at=2", "tail=", ignore), None);
        // A fixed token carrying no `=` fails the whole line rather than being skipped, so a
        // malformed head is never half-read into a plausible event.
        assert_eq!(
            read_event_line("event bogus seq=1 tail=x", "tail=", ignore),
            None
        );
    }

    #[test]
    fn dispatch_answers_log_with_the_framing_a_reader_expects() {
        let ring = Ring::new(3);
        for _ in 0..5 {
            push(&ring);
        }

        // A first read: what the ring no longer holds, the cursor, one line per event, then `ok`.
        let reply = dispatch_log("LOG", &ring);
        assert!(reply.starts_with("dropped=2\nhead=5\n"), "{reply}");
        assert!(reply.ends_with("ok\n"), "{reply}");
        assert_eq!(reply.lines().filter(|l| l.starts_with("event ")).count(), 3);

        // A follow read past an evicted cursor leads with the gap it is admitting to: the window
        // starts at seq 3, so a reader last told about seq 1 missed exactly seq 2.
        let reply = dispatch_log("LOG after=1", &ring);
        assert!(reply.starts_with("dropped=1\nhead=5\n"), "{reply}");

        assert_eq!(dispatch_log("NOPE", &ring), "err bad-request\n");
    }

    /// The whole point of the socket is that another process reads it. A live pass over a real Unix
    /// socket, since the serve/read pair is where a protocol mistake would hide.
    #[test]
    fn a_client_reads_a_lens_over_a_real_socket() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.join("lens.sock");
        let ring = Arc::new(Ring::new(10));
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: "first one".to_string(),
        });
        let listener = UnixListener::bind(&socket).expect("bind");
        let served = ring.clone();
        std::thread::spawn(move || {
            let _ = serve(listener, move |cmd| dispatch_log(cmd, &served));
        });

        let snap: Snapshot<TestEvent> = read_log(&socket, None).expect("the log reads back");
        assert_eq!(snap.head, 1);
        assert_eq!(snap.events[0].tail, "first one");

        // A later event is picked up past the cursor — the `--follow` path.
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: "second".to_string(),
        });
        let snap: Snapshot<TestEvent> =
            read_log(&socket, Some(snap.head)).expect("the follow read");
        assert_eq!(snap.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [2]);
        assert_eq!(snap.events[0].tail, "second");
    }

    /// A session that answers a read with a refusal is an error the reader names, not a feed that
    /// holds nothing: its `err` line is the whole answer, and read as a feed it handed back no
    /// events and a cursor of 0, from which a follow reads the ring again.
    #[test]
    fn a_refused_read_is_an_error_not_an_empty_feed() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.join("lens.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        std::thread::spawn(move || {
            let _ = serve(listener, |_| "err not-now\n".to_string());
        });
        let e = read_log::<TestEvent>(&socket, Some(4)).expect_err("a refusal is not a feed");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(
            e.to_string().contains("not-now"),
            "the refusal is named: {e}"
        );
    }

    /// A program outside this process's PID namespace, as every one of a cage is, gets no byte from
    /// a lens's socket, which answers the same line from inside it.
    #[test]
    fn a_lens_answers_no_program_of_another_pid_namespace() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.join("lens.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        std::thread::spawn(move || {
            let _ = serve(listener, |_| "ok\n".to_string());
        });
        let told = match crate::testutil::asked_from_another_pid_namespace(&socket, "LOG\n") {
            Ok(told) => told,
            Err(why) => {
                skip_incapable!("skipping the foreign client of a lens: {why}");
                return;
            }
        };
        assert_eq!(told, "", "it was answered");
        let mut conn = UnixStream::connect(&socket).expect("connect");
        conn.write_all(b"LOG\n").expect("ask");
        let mut reply = String::new();
        conn.read_to_string(&mut reply).expect("the answer");
        assert_eq!(reply, "ok\n", "the lens serves");
    }

    /// Past [`super::conncap::CONTROL_CONNS`] a connection is closed unanswered rather than given a thread,
    /// and a slot given back serves the next reader. Without the ceiling, peers that connect and say
    /// nothing pin one thread each for [`IO_TIMEOUT`], with nothing bounding how many.
    #[test]
    fn a_lens_closes_a_connection_past_its_ceiling() {
        let dir = crate::testutil::TmpDir::new();
        let socket = dir.join("lens.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        std::thread::spawn(move || {
            let _ = serve(listener, |_| "ok\n".to_string());
        });
        let ask = || {
            let mut conn = UnixStream::connect(&socket).expect("connect");
            conn.set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            // A connection closed unanswered may refuse the write too; the read says which it was.
            let _ = conn.write_all(b"LOG\n");
            let mut reply = String::new();
            match conn.read_to_string(&mut reply) {
                // Reset rather than ended when it is closed with the command still unread.
                Err(e) if e.kind() != io::ErrorKind::ConnectionReset => {
                    panic!("neither answered nor closed: {e}")
                }
                _ => reply,
            }
        };

        // Silent, so each holds its slot in `read_line` until `IO_TIMEOUT`. The loop accepts in
        // order, so these take every slot before the next connection is accepted.
        let mut held: Vec<UnixStream> = (0..crate::sandbox::conncap::CONTROL_CONNS)
            .map(|_| UnixStream::connect(&socket).expect("connect"))
            .collect();
        assert_eq!(ask(), "", "a connection past the ceiling was answered");

        drop(held.pop());
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let reply = loop {
            let reply = ask();
            if reply == "ok\n" || std::time::Instant::now() > deadline {
                break reply;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            reply, "ok\n",
            "the slot a closed connection gave back serves no one"
        );
    }

    /// A ring a panic has poisoned still reads AND still records.
    ///
    /// Both halves, because they fail differently and only one of them is visible. A read that
    /// panics takes down `sbx … logs` where the user is looking; a *write* that panics takes down
    /// whichever thread was recording, and the events it would have kept are simply never there —
    /// so the ring goes quiet at exactly the moment something went wrong on it. `make` runs under
    /// the lock, which is how a panic gets in here at all.
    #[test]
    fn a_ring_a_panic_poisoned_still_reads_and_still_records() {
        let ring = std::sync::Arc::new(Ring::<TestEvent>::new(8));
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: "before".into(),
        });

        let poisoner = std::sync::Arc::clone(&ring);
        let panicked = std::thread::spawn(move || {
            poisoner.push_with(|_seq, _at| -> TestEvent { panic!("the recorder gives up") });
        })
        .join();
        assert!(
            panicked.is_err(),
            "the fixture must actually poison the ring"
        );

        assert_eq!(
            ring.snapshot(None)
                .events
                .iter()
                .map(|e| e.tail.as_str())
                .collect::<Vec<_>>(),
            ["before"],
            "what the ring held before the panic is what it was worth keeping"
        );
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: "after".into(),
        });
        assert_eq!(
            ring.snapshot(None)
                .events
                .iter()
                .map(|e| e.tail.as_str())
                .collect::<Vec<_>>(),
            ["before", "after"],
            "and it goes on recording, rather than losing every event from here on"
        );
    }

    /// A control directory that already exists with a looser mode is **tightened**, not left as it
    /// was found.
    ///
    /// The mode the builder carries applies only to a directory it creates, so before the second
    /// call this passed over anything already on disk — and what sits in these directories is the
    /// socket a session's record is read through, the ssh-agent channel among them. The looser mode
    /// here is one a directory could plausibly carry from an earlier version or a restored backup.
    #[test]
    fn an_existing_control_dir_with_a_looser_mode_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("lens");
        std::fs::create_dir(&dir).expect("plant the directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("loosen it the way an earlier version would have left it");

        ensure_control_dir(&dir).expect("the directory is already there, so this only tightens");

        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "a pre-existing control directory keeps its looser mode unless the call tightens it"
        );
    }

    /// The ordinary path still holds: a directory this call creates is owner-only from the start.
    #[test]
    fn a_created_control_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("nested").join("lens");

        ensure_control_dir(&dir).expect("create it");

        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    /// A head field is safe on its own, not only after the sanitiser: a control character that is
    /// not whitespace (an escape, a bell, DEL) breaks no parse, so only this rule keeps it from the
    /// terminal that prints the token.
    #[test]
    fn a_head_field_carries_no_control_character() {
        assert_eq!(
            head_field("/bin/\u{1b}[2Jba\u{7}sh\u{7f}"),
            "/bin/_[2Jba_sh_"
        );
        assert_eq!(head_field("a b=c\nd\u{a0}e"), "a_b_c_d_e");
        assert_eq!(trailing_field("/q?a=b c\u{7}"), "/q?a=b_c_");
    }

    // ── The record ────────────────────────────────────────────────────────────────────────────

    fn needles(pairs: &[(&str, &str)]) -> crate::sandbox::notify_sink::Needles {
        std::sync::Arc::new(std::sync::RwLock::new(
            pairs
                .iter()
                .map(|(name, value)| {
                    crate::sandbox::proxy::SecretNeedle::named(*name, value.as_bytes().to_vec())
                })
                .collect(),
        ))
    }

    fn push_tail(ring: &Ring<TestEvent>, tail: &str) -> u64 {
        ring.push_with(|seq, at_epoch_ms| TestEvent {
            seq,
            at_epoch_ms,
            tail: tail.to_string(),
        })
    }

    /// The file a reader will look at: the identity it is attributed by, then one line per event in
    /// the order they were pushed — the same lines the control wire carries. What an earlier
    /// session left under the same name is not in it, and no other user reads it.
    #[test]
    fn a_record_is_the_identity_then_one_wire_line_per_event() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        std::fs::write(&path, "project=/another\nevent seq=9 left\n".repeat(50)).unwrap();
        let record = Recorder::create(&path, "/home/u/proj", Some("demo"), needles(&[])).unwrap();
        let ring = Ring::<TestEvent>::new(10).with_record(Some(record));
        push_tail(&ring, "first");
        push_tail(&ring, "second");

        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], "project=/home/u/proj");
        assert_eq!(lines[1], "app=demo");
        assert!(lines[2].starts_with("event seq=1 "), "{}", lines[2]);
        assert!(lines[2].ends_with("tail=first"), "{}", lines[2]);
        assert!(lines[3].ends_with("tail=second"), "{}", lines[3]);
        assert_eq!(lines.len(), 4, "{body}");
        let new = dir.path().join("record-1-3.log");
        Recorder::create(&new, "/p", None, needles(&[])).expect("a record of its own");
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&new).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
        // What the ring still holds and what the file holds are the same events, which is the
        // property that lets one reader answer from either.
        assert_eq!(ring.snapshot(None).events.len(), 2);
    }

    /// The reason recording is opt-in rather than implied by `observe`. The process lens records the
    /// cage's own argv, so a credential passed on a command line reaches this writer in the clear;
    /// in RAM it died with the session, and on disk it must not survive as itself.
    #[test]
    fn a_recorded_line_is_redacted_against_the_launch_needles() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(
            &path,
            "/p",
            None,
            needles(&[("API_TOKEN", "sk-abcdefghijklmnop")]),
        )
        .unwrap();
        let ring = Ring::<TestEvent>::new(10).with_record(Some(record));
        push_tail(
            &ring,
            "curl -H authorization:sk-abcdefghijklmnop https://api",
        );

        // What was not seen is written by a line of its own, which may name a path of the cage's.
        ring.gap("`/p/sk-abcdefghijklmnop` could not be watched".to_string());

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            !body.contains("sk-abcdefghijklmnop"),
            "the credential reached the disk verbatim: {body}"
        );
        assert_eq!(body.matches("${API_TOKEN}").count(), 2, "{body}");
        // The ring itself is untouched: it is memory the cage cannot reach, and a reader watching a
        // live session is the launch's own owner.
        assert_eq!(
            ring.snapshot(None).events[0].tail,
            "curl -H authorization:sk-abcdefghijklmnop https://api"
        );
    }

    /// A lens cleans and cuts its text before the record sees it, so a credential reaches this
    /// writer spelled as the line spells it, or with its end gone. Neither is written.
    #[test]
    fn a_recorded_line_names_a_credential_it_respelled_or_cut() {
        let value = "sk\tab cd==";
        let set = needles(&[]);
        crate::sandbox::notify_sink::publish_needles(
            &set,
            &[crate::sandbox::proxy::SecretNeedle::named(
                "API_TOKEN",
                value.as_bytes().to_vec(),
            )],
        );
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(&path, "/p", None, set).unwrap();
        let ring = Ring::<TestEvent>::new(10).with_record(Some(record));
        // As the free text of a line, as a token of its head, and cut after its seventh character.
        let cut_at_seven = format!("{}{value}", "x".repeat(DETAIL_MAX - 8));
        push_tail(
            &ring,
            &super::super::sanitize(&format!("curl {value} https://api")),
        );
        push_tail(&ring, &head_field(&super::super::sanitize(value)));
        push_tail(&ring, &sanitize_detail(&cut_at_seven));

        let body = std::fs::read_to_string(&path).unwrap();
        let tails: Vec<&str> = body
            .lines()
            .filter_map(|l| l.split_once("tail="))
            .map(|t| t.1)
            .collect();
        let cut = format!("{}${{API_TOKEN}}…", "x".repeat(DETAIL_MAX - 8));
        assert_eq!(
            tails,
            [
                "curl ${API_TOKEN} https://api",
                "${API_TOKEN}",
                cut.as_str()
            ]
        );
    }

    /// The cage decides how many events a session produces, so the file needs a ceiling. Past it the
    /// record says the tail is missing rather than simply stopping, which would read as a session
    /// that went quiet.
    #[test]
    fn a_record_past_its_cap_says_so_and_writes_no_more() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(&path, "/p", None, needles(&[])).unwrap();
        // Push lines until the cap is crossed. Each carries a long tail so the count stays small.
        let long = "x".repeat(DETAIL_MAX);
        let ring = Ring::<TestEvent>::new(4).with_record(Some(record));
        for _ in 0..(RECORD_MAX_BYTES as usize / DETAIL_MAX) + 2 {
            push_tail(&ring, &long);
        }

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.ends_with("truncated=1\n"), "no truncation note");
        assert!((body.len() as u64) <= RECORD_MAX_BYTES + 32);
        let before = body.len();
        push_tail(&ring, "after the cap");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            before,
            "a closed record must not accept another line"
        );
    }

    /// A record on a full disk ends on the note too, so that what is read back is not taken for the
    /// whole session: the disk is a small one of its own here, and the line that does not fit is
    /// cut by it part way.
    #[test]
    fn a_record_a_full_disk_stops_says_so() {
        let tmp = crate::testutil::TmpDir::new();
        if let Err(why) = crate::testutil::alone_with_mounts(
            concat!(module_path!(), "::recorded_on_a_full_disk"),
            tmp.path(),
            "a record on a full disk",
        ) {
            skip_incapable!("skipping: {why}");
        }
    }

    /// The body [`a_record_a_full_disk_stops_says_so`] runs alone, with a mount of its own to make;
    /// anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, in a user and mount namespace of the test that runs it"]
    fn recorded_on_a_full_disk() {
        crate::testutil::when_run_alone(|dir| {
            let at = std::ffi::CString::new(dir.as_encoded_bytes()).map_err(io::Error::other)?;
            // Three pages: one for the directory entry the kernel may count, and room for a few
            // lines. SAFETY: every pointer is to a NUL-terminated string that outlives the call.
            let mounted = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    at.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    c"size=12k".as_ptr().cast(),
                )
            };
            if mounted != 0 {
                return Err(io::Error::last_os_error());
            }
            let path = Path::new(dir).join("record-1-2.log");
            let record = Recorder::create(&path, "/p", None, needles(&[])).unwrap();
            let line = |n: u32| format!("event seq={n} at={n} tail={}", "x".repeat(700));
            (1..100).for_each(|n| record.record(&line(n)));

            let read = read_record::<TestEvent>(&path)?;
            let seen: Vec<u64> = read.events.iter().map(|e| e.seq).collect();
            assert!(seen.len() > 2, "the disk held a few lines: {seen:?}");
            assert_eq!(seen, (1..=seen.len() as u64).collect::<Vec<_>>());
            let mut kept = String::from("project=/p\n");
            (1..=seen.len() as u32).for_each(|n| kept += &(line(n) + "\n"));
            let body = std::fs::read_to_string(&path)?;
            assert_eq!(body, kept + "truncated=1\n");
            assert!(read.truncated, "its tail is missing, and it is read so");
            Ok(())
        });
    }

    /// A record that could not be written is told of on standard error, once for all the lines that
    /// follow, and with the file it is about. One that reached its cap is not: that is what sbx
    /// keeps.
    #[test]
    fn a_record_that_cannot_be_written_is_told_of_once() {
        let ran = crate::testutil::run_alone(concat!(module_path!(), "::recorded_nowhere"));
        assert!(ran.ended_well(), "{ran:?}");
        let told: Vec<&str> = ran
            .stderr
            .lines()
            .filter(|l| l.contains("record"))
            .collect();
        assert_eq!(told.len(), 1, "{ran:?}");
        assert!(
            told[0].contains("record-9-9.log") && told[0].contains("could not be written"),
            "{ran:?}"
        );
    }

    /// The body [`a_record_that_cannot_be_written_is_told_of_once`] runs alone, for its own
    /// standard error; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, by the test that reads what it writes"]
    fn recorded_nowhere() {
        crate::testutil::when_run_alone(|_| {
            let dir = crate::testutil::TmpDir::new();
            let full = dir.path().join("record-8-8.log");
            let capped = Recorder::create(&full, "/p", None, needles(&[])).unwrap();
            locked(&capped.inner).as_mut().unwrap().written = RECORD_MAX_BYTES;
            capped.record("event seq=1 at=1 tail=x");
            // A file opened to be read refuses every write.
            let path = dir.path().join("record-9-9.log");
            std::fs::write(&path, "project=/p\n")?;
            let shut = Recorder {
                inner: Mutex::new(Some(OpenRecord {
                    file: std::fs::File::open(&path)?,
                    path,
                    written: 11,
                })),
                needles: needles(&[]),
            };
            (1..4).for_each(|n| shut.record(&format!("event seq={n} at={n} tail=x")));
            Ok(())
        });
    }

    /// The identity lines are matching keys, compared against what a reader derives on its own. A
    /// value the format cannot carry writes no record at all rather than one under a forged name —
    /// the same answer [`super::super::egress_stats`] gives for its counters, from the same rule.
    #[test]
    fn an_identity_the_header_cannot_carry_writes_no_record() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        assert!(
            Recorder::create(&path, "/p\nproject=/other", None, needles(&[])).is_none(),
            "a project name spelling a second header line must be refused"
        );
        assert!(
            !path.exists(),
            "nothing may be written for a refused identity"
        );
    }

    /// A project whose path is not UTF-8 text has no key
    /// ([`super::super::egress_stats::project_key`]), so its session keeps no record: the path's
    /// rendering, which another project's path can share, never becomes a `project=` header.
    #[test]
    fn a_project_whose_path_is_not_text_keeps_no_record() {
        use std::os::unix::ffi::OsStrExt as _;
        let not_text = Path::new(std::ffi::OsStr::from_bytes(b"/home/u/p\xff"));
        assert!(RecordWiring::new(not_text, None, needles(&[])).is_none());
        let wiring = RecordWiring::new(Path::new("/home/u/p"), None, needles(&[]))
            .expect("a project whose path is text keeps its record");
        assert_eq!(wiring.project, "/home/u/p");
    }

    /// A record is deliberately not swept when its session ends, so the ceiling on the directory has
    /// to be applied when a new one is opened. A running session's record is never a candidate,
    /// whatever its age.
    #[test]
    fn opening_a_record_drops_the_oldest_finished_ones() {
        let dir = crate::testutil::TmpDir::new();
        // Three finished sessions and one still running, oldest first.
        for (i, name) in ["record-10-1.log", "record-11-1.log", "record-12-1.log"]
            .iter()
            .enumerate()
        {
            std::fs::write(dir.path().join(name), "project=/p\n").unwrap();
            let at =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100 + i as u64);
            filetime_set(&dir.path().join(name), at);
        }
        let live = dir.path().join("record-99-1.log");
        std::fs::write(&live, "project=/p\n").unwrap();
        filetime_set(&live, std::time::SystemTime::UNIX_EPOCH);

        prune_records(dir.path(), 1, &|pid, _| pid == 99);

        assert!(!dir.path().join("record-10-1.log").exists(), "oldest kept");
        assert!(
            !dir.path().join("record-11-1.log").exists(),
            "second oldest kept"
        );
        assert!(
            dir.path().join("record-12-1.log").exists(),
            "newest dropped"
        );
        assert!(
            live.exists(),
            "a live session's record must survive the prune whatever its age"
        );
    }

    /// A finished session's record whose pid a running process now holds is still a finished
    /// session's record. Every record below names this test's own pid, which is live, under a start
    /// time this process does not have: read by the pid alone, none would be a candidate and opening
    /// one more would leave the directory past its ceiling.
    #[test]
    fn a_record_whose_pid_was_handed_on_is_still_pruned() {
        let dir = crate::testutil::TmpDir::new();
        let me = std::process::id();
        let mine = crate::session::read_start_ticks(me).expect("this process's start time");
        for i in 0..=RECORD_KEEP as u64 {
            let name = dir.path().join(format!("record-{me}-{}.log", mine + 1 + i));
            std::fs::write(&name, "project=/p\n").unwrap();
            filetime_set(
                &name,
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100 + i),
            );
        }
        let opened = Recorder::create(&record_path(dir.path(), me, mine), "/p", None, needles(&[]))
            .expect("the record opens");
        drop(opened);
        let finished = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != format!("record-{me}-{mine}.log").as_str())
            .count();
        assert_eq!(
            finished, RECORD_KEEP,
            "the finished records under a pid that was handed on are pruned to the ceiling"
        );

        // And the incarnation that is running keeps its record under the same predicate, however
        // old and whatever the ceiling.
        let running = crate::testutil::TmpDir::new();
        let own = record_path(running.path(), me, mine);
        std::fs::write(&own, "project=/p\n").unwrap();
        filetime_set(&own, std::time::SystemTime::UNIX_EPOCH);
        prune_records(running.path(), 0, &crate::session::incarnation_is_live);
        assert!(
            own.exists(),
            "the running incarnation's record survives the prune"
        );
    }

    /// The one line the writer must never produce: an event that could be read back as this file's
    /// own metadata. Nothing formats one today, which is why the rule lives at the single door every
    /// lens's line goes through rather than in each lens. The prefixes are spelled out rather than
    /// taken from [`RECORD_RESERVED`], which would leave one missing from it untried.
    #[test]
    fn a_line_that_could_pass_for_a_header_is_not_written() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(&path, "/p", None, needles(&[])).unwrap();
        for reserved in ["project=", "app=", "gap=", "truncated="] {
            record.record(&format!("{reserved}/forged\n"));
        }
        record.record("event seq=1 at=0 tail=real\n");

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            body, "project=/p\nevent seq=1 at=0 tail=real\n",
            "only the writer's own header may carry a reserved prefix"
        );
    }

    /// The reader's half of the round trip: what [`Recorder`] wrote is what [`read_record`] hands
    /// back, headers and all.
    #[test]
    fn a_record_reads_back_as_the_events_that_were_pushed() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(&path, "/home/u/proj", Some("demo"), needles(&[])).unwrap();
        let ring = Ring::<TestEvent>::new(10).with_record(Some(record));
        push_tail(&ring, "first one");
        push_tail(&ring, "second one");

        let back = read_record::<TestEvent>(&path).unwrap();
        assert_eq!(back.project, "/home/u/proj");
        assert_eq!(back.app.as_deref(), Some("demo"));
        assert!(!back.truncated);
        let tails: Vec<&str> = back.events.iter().map(|e| e.tail.as_str()).collect();
        assert_eq!(tails, ["first one", "second one"]);
        assert_eq!(back.events[0].seq, 1);
    }

    /// The identity is the **first** line that states it. The writer refuses to emit a line that
    /// could pass for a header, so this is the read side of the same rule: a record written before
    /// that refusal existed, or damaged, must not be renamable by its own contents.
    #[test]
    fn a_later_project_line_cannot_rename_a_record() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        std::fs::write(
            &path,
            "project=/real\nevent seq=1 at=1 tail=x\nproject=/forged\nevent seq=2 at=2 tail=y\n",
        )
        .unwrap();

        let back = read_record::<TestEvent>(&path).unwrap();
        assert_eq!(back.project, "/real", "a later header renamed the session");
        assert_eq!(back.events.len(), 2, "the events after it are still read");
    }

    /// A truncated record is a record: the events before the cap are true, and the reader is told
    /// the tail is gone rather than left to infer it from a feed that stops.
    #[test]
    fn a_truncated_record_reads_its_events_and_says_it_was_cut() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        std::fs::write(&path, "project=/p\nevent seq=1 at=1 tail=x\ntruncated=1\n").unwrap();

        let back = read_record::<TestEvent>(&path).unwrap();
        assert_eq!(back.events.len(), 1);
        assert!(back.truncated);
    }

    /// [`RECORD_MAX_BYTES`] bounds what [`Recorder`] writes; it does not bound what is at the path.
    /// A file past the reader's own ceiling is read up to [`RECORD_READ_MAX`] and reported cut,
    /// rather than held whole: the writer's guarantee describes sbx's output, and this reader is
    /// handed a path.
    #[test]
    fn a_record_past_the_readers_ceiling_is_cut_rather_than_held_whole() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let mut body = String::from("project=/p\n");
        let mut written = 1u64;
        while (body.len() as u64) < RECORD_READ_MAX + 4096 {
            body.push_str(&format!("event seq={written} at={written} tail=x\n"));
            written += 1;
        }
        std::fs::write(&path, &body).unwrap();

        let back = read_record::<TestEvent>(&path).unwrap();
        assert!(
            back.truncated,
            "a file past the ceiling must say its tail is gone"
        );
        assert_eq!(back.project, "/p", "the head is still read");
        assert!(
            !back.events.is_empty(),
            "the events before the ceiling are still events"
        );
        assert!(
            (back.events.len() as u64) < written - 1,
            "the whole file was held after all: {} events of {}",
            back.events.len(),
            written - 1
        );
    }

    /// The ceiling is what the reader *holds*, not only what it reports. A reader that took the
    /// file whole and trimmed afterwards answers every caller the same thing while paying exactly
    /// the cost the ceiling exists to refuse, so the property is asserted on the read itself.
    #[test]
    fn the_bounded_read_holds_the_ceiling_not_the_file() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let body = "x".repeat((RECORD_READ_MAX * 2) as usize);
        std::fs::write(&path, &body).unwrap();

        let (text, over) = read_bounded(&path).unwrap();
        assert!(over, "a file twice the ceiling had more to give");
        assert!(
            (text.len() as u64) <= RECORD_READ_MAX,
            "held {} bytes of a {} byte file",
            text.len(),
            body.len()
        );
    }

    /// A cut that lands mid-character is a read stopped short, not a corrupt file: the incomplete
    /// tail goes the way a half-written last line does. Bytes invalid for any other reason stay the
    /// error they were, which is what keeps a short read and a damaged file apart.
    #[test]
    fn a_ceiling_that_falls_mid_character_costs_the_character_not_the_read() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let head = "project=/p\n";
        let mut body = head.to_string();
        body.push_str(&"y".repeat(RECORD_READ_MAX as usize - head.len() - 1));
        body.push('\u{20ac}');
        std::fs::write(&path, body.as_bytes()).unwrap();

        let (text, over) = read_bounded(&path).unwrap();
        assert!(over, "the straddling character is past the ceiling");
        assert!(
            !text.contains('\u{20ac}'),
            "a character straddling the ceiling was kept whole"
        );
        assert!(text.starts_with(head), "the head was lost with the tail");
    }

    /// The record directory is the owner's alone, so a link at a record's name is a guard rather
    /// than a boundary. It is still the difference between reading the file named and reading
    /// wherever something else pointed: the reader is handed a path, and `O_NOFOLLOW` is what makes
    /// that path mean the file itself.
    #[test]
    fn a_symlink_where_a_record_belongs_is_refused_rather_than_followed() {
        let dir = crate::testutil::TmpDir::new();
        let real = dir.path().join("elsewhere.log");
        std::fs::write(&real, "project=/p\nevent seq=1 at=1 tail=x\n").unwrap();
        let link = dir.path().join("record-9-9.log");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // The target reads back, so what the link is refused for is being a link and not its
        // content.
        assert_eq!(read_record::<TestEvent>(&real).unwrap().events.len(), 1);
        let err = read_record::<TestEvent>(&link).expect_err("the link was followed");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "refused for some other reason than the link: {err}"
        );
    }

    /// A half-written last line costs that line, never the file: a machine that went down mid-append
    /// still leaves everything it had already recorded.
    #[test]
    fn a_damaged_line_costs_that_line_and_nothing_else() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        std::fs::write(
            &path,
            "project=/p\nevent seq=1 at=1 tail=x\nevent seq=2 at=no\nevent seq=3 at=3 tail=z\n",
        )
        .unwrap();

        let back = read_record::<TestEvent>(&path).unwrap();
        let seqs: Vec<u64> = back.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, [1, 3]);
    }

    /// The data directory holds every project's records. A view of "this project's sessions" that
    /// listed a neighbouring project's would be answering a question nobody asked, so a record of
    /// another project is simply not there.
    #[test]
    fn a_record_of_another_project_is_not_listed_or_resolved() {
        let dir = crate::testutil::TmpDir::new();
        std::fs::write(dir.path().join("record-10-1.log"), "project=/mine\n").unwrap();
        std::fs::write(dir.path().join("record-11-1.log"), "project=/theirs\n").unwrap();

        let mine = records_for_project(dir.path(), "/mine");
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].pid, 10);
        assert!(session_of_pid(&[dir.path().to_path_buf()], "/mine", 11).is_none());
        assert!(session_of_pid(&[dir.path().to_path_buf()], "/mine", 10).is_some());
        // A file opened by name is checked too: knowing the incarnation is not a way past the
        // question the reader actually asked, which was about this project.
        assert!(record_of_session(dir.path(), "/mine", 11, 1).is_none());
        assert!(record_of_session(dir.path(), "/mine", 10, 1).is_some());
    }

    /// A session's file that is there and whose header cannot be read is named with what failed:
    /// one that does not open, a directory, a header line that is not text. A file that is absent,
    /// or whose header reads, is not: the first is a lens that recorded nothing, and the second is
    /// one [`record_of_session`] answers for itself.
    #[test]
    fn a_record_whose_header_cannot_be_read_is_named_with_what_failed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let at = |pid: u32| record_path(dir.path(), pid, 1);
        std::fs::create_dir(at(2)).unwrap();
        std::fs::write(at(3), b"project=/p\xff\n").unwrap();
        std::fs::write(at(4), "project=/p\n").unwrap();
        std::fs::write(at(5), "event seq=1 at=1 kind=write path=x\n").unwrap();
        std::fs::write(at(6), "project=/p\n").unwrap();
        std::fs::set_permissions(at(6), std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = |pid: u32| unreadable_record(dir.path(), pid, 1).map(|(path, _)| path);
        assert_eq!(unreadable(1), None, "absent");
        assert_eq!(unreadable(2), Some(at(2)), "a directory");
        assert_eq!(unreadable(3), Some(at(3)), "a header that is not text");
        assert_eq!(unreadable(4), None, "a header that reads");
        assert_eq!(unreadable(5), None, "no header at all");
        // An account that opens it all the same reads its header.
        if std::fs::File::open(at(6)).is_err() {
            assert_eq!(unreadable(6), Some(at(6)), "a file that does not open");
        }
    }

    /// A pid the kernel wrapped round onto names two records. The newest is the answer — the session
    /// a user just watched end is the one they are asking about — and the second value is what lets
    /// the view say a choice was made instead of presenting one of two as the only one.
    #[test]
    fn a_reused_pid_resolves_to_the_newest_record_and_says_so() {
        let dir = crate::testutil::TmpDir::new();
        let old = dir.path().join("record-42-100.log");
        let new = dir.path().join("record-42-200.log");
        std::fs::write(&old, "project=/p\n").unwrap();
        std::fs::write(&new, "project=/p\n").unwrap();
        filetime_set(
            &old,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(100),
        );
        filetime_set(
            &new,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(200),
        );

        let dirs = [dir.path().to_path_buf()];
        let (ticks, reused) = session_of_pid(&dirs, "/p", 42).unwrap();
        assert_eq!(
            record_of_session(dir.path(), "/p", 42, ticks).as_ref(),
            Some(&new)
        );
        assert!(reused, "two records under one pid must be announced");

        std::fs::remove_file(&old).unwrap();
        let (ticks, reused) = session_of_pid(&dirs, "/p", 42).unwrap();
        assert_eq!(
            record_of_session(dir.path(), "/p", 42, ticks).as_ref(),
            Some(&new)
        );
        assert!(!reused, "one record is not a choice");
    }

    /// Listing reads one header per file, never the events under it: a directory of full records
    /// must cost the same to list as a directory of empty ones.
    #[test]
    fn the_project_header_is_read_without_the_events() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        std::fs::write(&path, "project=/p\napp=demo\nevent seq=1 at=1 tail=x\n").unwrap();
        assert_eq!(record_project(&path).as_deref(), Some("/p"));

        // A file whose first line is not a header of this format names no project, so it is not one
        // of ours and is never listed as one.
        let alien = dir.path().join("record-2-2.log");
        std::fs::write(&alien, "something else\nproject=/p\n").unwrap();
        assert_eq!(record_project(&alien), None);

        // The app is read the same way, and a record that names none has none.
        assert_eq!(record_app(&path).as_deref(), Some("demo"));
        std::fs::write(&alien, "project=/p\nevent seq=1 at=1 tail=x\napp=forged\n").unwrap();
        assert_eq!(record_app(&alien), None);
    }

    /// No single lens is the one every session records: a launch with a broker and no `--observe`
    /// writes a broker record and no exec record. A merged view that resolved on one directory would
    /// make that session unnameable, so the listing is the union — one entry per session, at the
    /// time of its newest record.
    #[test]
    fn records_across_lenses_list_a_session_that_only_one_of_them_saw() {
        let root = crate::testutil::TmpDir::new();
        let proc = root.path().join("proc");
        let broker = root.path().join("broker");
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::create_dir_all(&broker).unwrap();
        // Session 10 recorded on both lenses; session 11 only on the broker.
        for (dir, name, at) in [
            (&proc, "record-10-1.log", 100),
            (&broker, "record-10-1.log", 200),
            (&broker, "record-11-1.log", 150),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, "project=/p\n").unwrap();
            filetime_set(
                &path,
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(at),
            );
        }

        let all = records_across(&[proc.clone(), broker.clone()], "/p");
        let pids: Vec<u32> = all.iter().map(|e| e.pid).collect();
        assert_eq!(pids, [10, 11], "newest first, one entry per session");
        assert_eq!(
            all[0].at,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(200),
            "a session is dated by its newest record among the lenses"
        );

        // Resolving on the exec directory alone would lose the broker-only session entirely.
        assert_eq!(records_for_project(&proc, "/p").len(), 1);
        assert!(session_of_pid(std::slice::from_ref(&proc), "/p", 11).is_none());
        assert!(session_of_pid(&[proc.clone(), broker.clone()], "/p", 11).is_some());
    }

    /// A pid the kernel reused between two sessions that did not record the same lenses. Resolving
    /// per directory hands the merged view one session's exec record beside the other's broker
    /// record, under a single header that names one session — an audit page assembled from two.
    /// The incarnation is resolved once, so every lens is asked for the same session and the one the
    /// newer session never used answers with nothing, which the view already knows how to say.
    #[test]
    fn a_reused_pid_does_not_splice_two_sessions_across_lenses() {
        let root = crate::testutil::TmpDir::new();
        let proc = root.path().join("proc");
        let broker = root.path().join("broker");
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::create_dir_all(&broker).unwrap();
        // Session (7, 100) recorded both lenses; the later (7, 200) only its broker.
        for (dir, name, at) in [
            (&proc, "record-7-100.log", 100),
            (&broker, "record-7-100.log", 100),
            (&broker, "record-7-200.log", 200),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, "project=/p\n").unwrap();
            filetime_set(
                &path,
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(at),
            );
        }

        // Listed by its pid it is one entry, the newest, and by its incarnation it is two.
        let dirs = [proc.clone(), broker.clone()];
        let listed = |of: Vec<RecordEntry>| of.iter().map(|e| (e.pid, e.ticks)).collect::<Vec<_>>();
        assert_eq!(listed(records_across(&dirs, "/p")), [(7, 200)]);
        assert_eq!(listed(sessions_recorded(&dirs, "/p")), [(7, 200), (7, 100)]);

        let (ticks, reused) = session_of_pid(&dirs, "/p", 7).unwrap();
        assert_eq!(
            ticks, 200,
            "the newest session is the one being asked about"
        );
        assert!(reused);
        assert!(
            record_of_session(&proc, "/p", 7, ticks).is_none(),
            "the newer session recorded no exec: its predecessor's must not stand in for it"
        );
        assert_eq!(
            record_of_session(&broker, "/p", 7, ticks),
            Some(broker.join("record-7-200.log"))
        );
    }

    /// The writer terminates a line, so a producer that formats one without a newline cannot splice
    /// two records into one. The task plane's `to_line` is such a producer: it has no terminator
    /// (its wire adds it at the serve site), so without this its first entry's last field would
    /// swallow the next entry's head.
    #[test]
    fn a_line_with_no_terminator_does_not_splice_into_the_next() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("record-1-2.log");
        let record = Recorder::create(&path, "/p", None, needles(&[])).unwrap();
        record.record("event seq=1 at=1 tail=first");
        record.record("event seq=2 at=2 tail=second\n");

        let back = read_record::<TestEvent>(&path).unwrap();
        let tails: Vec<&str> = back.events.iter().map(|e| e.tail.as_str()).collect();
        assert_eq!(tails, ["first", "second"]);
    }

    /// Set one file's modification time, so the prune's ordering is asserted on a known order rather
    /// than on how fast the test's own writes happen to run.
    fn filetime_set(path: &Path, at: std::time::SystemTime) {
        let secs = at
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Converted by inference rather than through the `time_t` alias, which musl's bindings
        // deprecate while its width changes.
        let times = [
            libc::timeval {
                tv_sec: secs as _,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: secs as _,
                tv_usec: 0,
            },
        ];
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path and a two-element `timeval` array, as `utimes(2)` requires.
        assert_eq!(unsafe { libc::utimes(c.as_ptr(), times.as_ptr()) }, 0);
    }
}

//! The task control plane: the per-session socket a caller **inside** the cage reaches to list and
//! invoke declared operations, plus a second, host-only socket carrying the invocation log and the
//! live control of what is running.
//!
//! # Two sockets, on purpose
//!
//! Every other control plane in sbx (egress, `proc`, `fs`) is **never** bound into the cage, because
//! the in-cage agent is the adversary and must not answer its own asks. This one has to cross — an
//! agent that cannot reach it cannot invoke a task at all. So the surface that crosses is kept as
//! small as it can be (`LIST`, `SECRETS`, `RUN`), and everything else lives on a second socket that
//! stays host-only. What a session recorded is for the human, and the recorded party does not get to
//! read (or trim) it; what a session is *running* is for the human too, because an invocation id is
//! per session and a cage reaching those verbs could watch and end an invocation the human started.
//! Same-uid leaves no credential to tell the two callers apart, so the socket does it; the host-only
//! one also refuses a peer outside the supervisor's PID namespace, for a launch whose mounts show it
//! to a cage ([`super::peer`]).
//!
//! # The residual to be honest about
//!
//! Same-uid gives no per-process identity, so the crossing socket's authority is the **cage's**, not
//! the agent's: any process in the cage — including a subprocess of whatever the agent spawned — can
//! invoke a task. That is why what bounds a task is its fixed program and its bounded parameters,
//! not who is calling.
//!
//! # Wire protocol
//!
//! Line-based with **length-prefixed payloads**, one command per connection. A parameter value is
//! arbitrary text (SQL with newlines, a JSON body), so it is never squeezed onto a line:
//!
//! ```text
//! → LIST                          ← task <name>\tparams=a,b\tdeclared-in=<where>\t<desc>… `ok`
//! → SECRETS                       ← secret <name>\ttask=<name>\t<how>\t<desc>… then `ok`, `<how>`
//!                                    being `encode=<form>` for a variable of the command's own
//!                                    environment and `to=<destination>` for one put on the wire
//! → RUN <name>                    ← id <n>, exit <code>, redacted <n>, truncated <0|1>,
//!   param <key> <len>\n<bytes>       timed-out <0|1>, stopped <0|1>, elapsed-ms <n>,
//!   env <key> <len>\n<bytes>         [nonce <hex>], [refused-exec <caller> <path>…],
//!   run                              [refused-more 1], [output <bytes> <path>],
//!                                    stdout <len>\n<bytes>, stderr <len>\n<bytes>, then `ok`
//!                                  — or `id <n>` then `err <reason>`, which ends the answer. An
//!                                    `id` there means the request was admitted and the refusal is
//!                                    in the log under that number; no `id` means it never was.
//! ```
//!
//! And on the host-only socket:
//!
//! ```text
//! → LOG [after=<cursor>]          ← [dropped=<n>], head=<cursor>, event seq=<id> cur=<cursor> ……
//!                                    then `ok`. `after`/`head` are **append order**, never an
//!                                    invocation id — see `TaskLog::since` for why the two must not
//!                                    be confused. A reply with no `head=` is a plane that predates
//!                                    the cursor and must not be followed.
//! → STATUS                        ← running <id>\ttask=<name>\telapsed_ms=<n>…  then `ok`
//! → STOP <id>                     ← stopped <id> | stopping <id> | finished <id>, then `ok`
//! → DETACH <name>                 ← id <n>, then `ok` — or `err <reason>`
//!   param/env payloads, then run
//! → RESULT <id>                   ← the same shape a `RUN` answers with, or `err <reason>`
//! → INFO <id-or-name>             ← field <key>\t<value>… then `ok`, or `err <reason>` — a live
//!                                    invocation's state and declaration, a finished one's log
//!                                    entry and the declaration it ran under, or an operation's
//!                                    declaration alone
//! → TAKES <name>                  ← param <json>…, env <name>… then `ok`, or `err <reason>` — what
//!                                    a caller may give an operation: each parameter with its bound
//!                                    and its default, and each variable `env_allow` lists
//! ```
//!
//! `DETACH` and `RESULT` are on **this** socket rather than the crossing one, and that placement is
//! the access control. A detached invocation is one nobody is waiting for, so it can only be watched,
//! stopped and collected through the host-only verbs — putting the start of it within reach of a cage
//! would let a caller create invocations it cannot then see or end, and let it hold several at once,
//! which having to wait is what prevents today. It is also why `RUN` is not merely given a flag: the
//! crossing socket does not tell a host caller from an in-cage one.
//!
//! `TAKES` is there for what it says: `LIST` names the parameters to a cage and keeps their bounds to
//! itself, and a caller that probes a bound learns no more than that a value was refused.
//!
//! Any refusal is a single `err <message>` line. A message never echoes a caller's value back: a
//! value can carry the very secret a caller is probing for.

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::task::{TaskEngine, TaskOutcome};
use crate::config::TaskParam;
use crate::sandbox::lens::head_field;
use crate::sandbox::locks::locked;
use crate::sandbox::proc_control::REFUSALS_NAMED;

/// Where the crossing socket is bound **inside** the cage. Under `/tmp`, beside the egress socket,
/// colliding with no structural mount. Bound as the socket *file* (never its directory), so a caller
/// can connect through it but cannot unlink it and put its own listener in its place.
pub(crate) const CAGE_TASK_UDS: &str = "/tmp/sbx-task.sock";

/// The environment variable that tells an in-cage tool the task plane is available, and where. The
/// discovery handle, like `SBX_CONTRACT` for the in-cage contract.
pub(crate) const TASK_SOCKET_ENV: &str = "SBX_TASK_SOCKET";

/// Where the task client is bound read-only inside the cage. Under `/opt/sbx`, beside the egress
/// contract and the mise plugin.
///
/// What sits there is **not** the sbx binary: it is a generated script that can express the three
/// declared-operation verbs and nothing else (see [`super::task_shim`]). The path keeps sbx's name
/// so an invocation reads the same inside the cage as on the host, but the surface behind it is
/// three commands, and the policy stays host-side across the socket.
pub(crate) const TASK_SHIM_INCAGE: &str = "/opt/sbx/bin/sbx";

/// How many invocations a session retains in its log ring.
const LOG_CAPACITY: usize = 512;

/// How many detached results a session holds for collection.
///
/// Smaller than the log ring on purpose: a log entry is a line, while a result carries both streams,
/// each already bounded by the task's `max_output`. Comfortably above the number that can be produced
/// between two collections, since only [`super::task::MAX_DETACHED`] can run at once.
const RESULT_CAPACITY: usize = 32;

/// The default ceiling on invocations per session — a task is a brokered operation, not a loop
/// primitive, and an exit-status oracle over a credential gets cheaper the more calls it can make.
/// Reaching it refuses further invocations rather than degrading anything silently.
const DEFAULT_CALL_QUOTA: u64 = 500;

/// The most one payload may carry: bounded well above any legitimate parameter and far below
/// anything that would matter.
const MAX_PAYLOAD_BYTES: usize = 1 << 20;

/// A ceiling on live connections, applied to both of the plane's sockets.
///
/// Each connection is served on its own thread, and one serving a `RUN` holds that thread for as
/// long as the task's timeout allows: without a ceiling, a caller opening connections in a loop
/// spawns host threads until the process cannot make another.
///
/// The same number the broker applies, and for the same situation: a socket bound host-side,
/// reachable from the cage, with a host resource on the other end. What crosses it is a handful of
/// calls from an agent, so the ceiling is far above use and far below exhaustion.
///
/// A refusal here is **not** recorded in the invocation log, and that is deliberate: the log is a
/// 512-entry ring, so a flood of refused connections would evict the invocation history the ring
/// exists for, which is the very thing a caller unable to connect would want to read.
const MAX_CONCURRENT_CONNS: usize = 32;

/// How long either of the plane's sockets waits for a connection to say what it wants.
///
/// Both of them, matching [`MAX_CONCURRENT_CONNS`]'s own ceiling: a connection is accepted, given a
/// host thread and one of those slots before the peer has said a word, and a socket with no read
/// deadline lets 32 connections that connect and then stay silent hold every slot of that socket
/// for the rest of the session, refusing every later caller with nothing recorded anywhere —
/// [`MAX_CONCURRENT_CONNS`] itself says a refused connection is deliberately not logged. Both
/// brokers whose sockets cross into the cage bound their first message for exactly this
/// (`sshagent`'s `CAGE_FIRST_MESSAGE`, `broker`'s `CAGE_FIRST_FRAME`). It applies to the host-only
/// socket for the same reason and one of its own: that is where `sbx task status` and
/// `sbx task stop` are answered, so a caller unable to reach it has lost the only lever for ending
/// a running or detached invocation.
///
/// It bounds the whole request rather than only its first line. `RUN` and `DETACH` are followed by
/// their payloads, so a budget lifted at the command line would move the wait one line down and no
/// further. It ends at the request's terminator because nothing is read after it: what follows is
/// the invocation, which legitimately holds the connection for as long as the task's own timeout
/// allows.
///
/// Thirty seconds, the number both brokers chose and for their reason: a client connected because
/// it had something to send, so a pause before it sends is slack rather than need.
const CAGE_FIRST_REQUEST: std::time::Duration = std::time::Duration::from_secs(30);

/// The most one request may make sbx hold, keys and values together, before anything about it has
/// been validated. Each field is charged its bytes and the map entry it becomes
/// ([`FIELD_ENTRY_BYTES`]), and [`read_payloads`] refuses a payload that is not valid UTF-8 rather
/// than expanding it, so a field never costs more than it is charged.
///
/// The per-payload ceiling alone does not bound a request: a caller sending a thousand empty
/// payloads costs nothing per payload and a map entry each time. So what is bounded is the whole
/// request — each field's own request line, framing included, plus its payload and its entry —
/// which bounds the count as a consequence rather than by a second number. The line rather than the
/// key, because a key is only what grows while a caller supplies one, and a field naming nothing is
/// still a field.
///
/// Eight payloads at the ceiling. A choice rather than a derivation, and the trigger for revisiting
/// it is a task legitimately refused for it: a task declaring eight megabytes of parameters is not
/// one this bound is in the way of.
const MAX_REQUEST_BYTES: usize = 8 * MAX_PAYLOAD_BYTES;

/// What each field of a request is charged on top of its own bytes, for the entry it becomes in
/// the map [`read_payloads`] builds.
///
/// An entry of a `BTreeMap<String, String>` is two `String`s in a slot of a B-tree node, the share
/// of that node its splits leave empty, and the allocations of the key and of a value that is not
/// empty, each rounded up by the allocator. None of that grows with the field, so it weighs most on
/// the smallest fields. Fields with keys of one to five characters, inserted in order or not, and
/// values of none to eight bytes hold from about 105 to 160 bytes each, under glibc's allocator and
/// under musl's, which the static build uses, against a line of about 13. Charged its line alone,
/// a request within [`MAX_REQUEST_BYTES`] made sbx hold about ten times that ceiling, on each of
/// [`MAX_CONCURRENT_CONNS`] connections at once.
///
/// 256 is above the most measured with room, so the map a request of small fields becomes, the
/// shape that costs most for what it is charged, takes less than the request is charged. It
/// changes nothing for a real task: a thousand fields are charged 256 KiB for their entries.
const FIELD_ENTRY_BYTES: usize = 256;

/// Read one request line, or `None` when the peer closed cleanly.
///
/// The reading is [`super::broker::read_bounded_line`], the same one the broker and signer
/// protocols use, because the property is the same one: sbx buffers a line before it can bound
/// anything inside it, so a peer that never writes a newline is a peer taking host memory. It
/// matters more here than there. The plugin protocols talk to a process sbx started; this socket is
/// bound host-side and mounted into the cage, and the thread reading it belongs to the sbx process,
/// **outside** the cgroup bounding the cage's own memory.
///
/// A clean close is `None` rather than an error: on this protocol a peer that has said everything
/// hangs up, and that is not a fault.
///
/// Generic over the reader rather than taking the socket's `BufReader` itself, so a caller can put
/// a [`super::deadline::Deadlined`] budget in front of it. [`serve_cage`] does, over the whole of a
/// request: a socket's receive timeout bounds one `read`, and this protocol reads a request in as
/// many pieces as its sender chooses to send it in.
fn read_request_line(reader: &mut impl io::BufRead) -> io::Result<Option<String>> {
    match super::broker::read_bounded_line(reader, MAX_PAYLOAD_BYTES as u64) {
        Ok(line) => Ok(Some(line)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// One recorded invocation. The command is **not** recorded — it is fixed by the declaration, so the
/// task name identifies it — and no parameter value is recorded either: a value can carry a secret,
/// and the point of the log is who ran what, when, and what it cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogEntry {
    /// The **invocation's id** — the same number `sbx task status` shows while it runs and
    /// `sbx task stop` takes, not a counter of its own. Drawn when the invocation was admitted, so
    /// two overlapping invocations appear here in the order they *finished* and their ids can
    /// therefore read out of order. `0` marks an entry no invocation stands behind: a request
    /// refused before it was admitted at all.
    pub(crate) seq: u64,
    /// Where this entry sits in **append order**, stamped by [`TaskLog::push`]. This — not
    /// [`seq`](LogEntry::seq) — is what a `--follow` cursor compares against, and the two must not be
    /// confused: an id is drawn when an invocation is *admitted* and its entry lands when it
    /// *finishes*, so a long invocation admitted before a short one is recorded after it. A cursor
    /// over ids would step past the short one and never show the long one. A cursor over append
    /// order cannot, because it is assigned at the moment of the append.
    pub(crate) cursor: u64,
    /// Wall-clock time in epoch **milliseconds** when the invocation finished. Milliseconds, and
    /// named like the other feeds' stamp ([`crate::sandbox::fs_control::FsEvent::at_epoch_ms`] and
    /// its peers), because these records are read side by side with them: one unit and one name
    /// across the feeds is what keeps a merged, time-ordered view from quietly misplacing a row.
    pub(crate) at_epoch_ms: u128,
    /// Wall-clock epoch milliseconds when the invocation *began* — [`at_epoch_ms`](LogEntry::at_epoch_ms)
    /// less its duration, settled by [`TaskLog::push`]. Recorded rather than derived by each reader
    /// because it is what orders this record against the other feeds: an entry is written when an
    /// invocation ends, so sorting on the finish would file a slow invocation after everything that
    /// ran during it. Equal to the finish for a refusal, which never ran.
    pub(crate) started_epoch_ms: u128,
    pub(crate) task: String,
    pub(crate) exit: i32,
    /// Substitutions across **both** streams, including one the declaration withheld from the
    /// caller. This log never crosses into a cage, so it is the one place the question "did the
    /// credential reach the output" can be answered whether or not the caller was shown the output
    /// — and answering it is the point of keeping the log host-side.
    pub(crate) redacted: usize,
    pub(crate) truncated: bool,
    pub(crate) timed_out: bool,
    /// Whether `sbx task stop` ended it, its caller going away, or the end of its session —
    /// recorded separately from `timed_out` because they are different events with the same effect.
    pub(crate) stopped: bool,
    /// Whether the session ended before it did ([`TaskPlane::end`]): it was told to stop, and what
    /// became of it is not known. `stopped` is set with it, and `exit` is what a stopped invocation
    /// reports, for a reader that does not know this field.
    pub(crate) cut: bool,
    pub(crate) elapsed_ms: u64,
    /// A refusal reason, when the invocation never ran.
    pub(crate) refused: Option<String>,
    /// Whether it ran detached. Recorded because it is what makes the entry answerable later: a
    /// detached result is held for collection and can fall out of that ring, and "it was dropped to
    /// make room" is a different answer from "no such invocation" — this field is what tells them
    /// apart once the result itself is gone.
    pub(crate) detached: bool,
}

impl LogEntry {
    /// How the invocation ended, in a word.
    pub(crate) fn state(&self) -> &'static str {
        match (&self.refused, self.stopped, self.timed_out) {
            (Some(_), _, _) => "refused",
            (_, true, _) => "stopped",
            (_, _, true) => "timed out",
            _ => "finished",
        }
    }

    /// One `event …` line, for the log socket. Fixed fields first; the optional refusal reason is
    /// **last** and taken verbatim by the reader, since it is the only free-text field of the two
    /// that end up on this line. The other is the task name, which the cage chooses and which sits
    /// among the head's `key=value` tokens — [`head_field`] is what keeps it inside one of them.
    fn to_line(&self) -> String {
        let mut line = format!(
            "event seq={} cur={} at={} started={} exit={} redacted={} truncated={} timed_out={} \
             stopped={} cut={} detached={} elapsed_ms={} task={}",
            self.seq,
            self.cursor,
            self.at_epoch_ms,
            self.started_epoch_ms,
            self.exit,
            self.redacted,
            u8::from(self.truncated),
            u8::from(self.timed_out),
            u8::from(self.stopped),
            u8::from(self.cut),
            u8::from(self.detached),
            self.elapsed_ms,
            // The one head field the cage names. `sanitize` bounds it and strips its control
            // characters; `head_field` is what keeps it inside its own token, since the characters
            // that break a head parse — a space, an `=` — are not control characters and sanitising
            // a newline *produces* one of them.
            head_field(&sanitize(&self.task)),
        );
        if let Some(reason) = &self.refused {
            line.push_str(&format!(" refused={}", sanitize(reason)));
        }
        line
    }

    /// Read one `event …` line back, or `None` for anything else (the `ok`, a `head=`, a line from a
    /// plane that predates a field).
    ///
    /// Placed beside [`to_line`](LogEntry::to_line) deliberately, the way each observation lens keeps
    /// its own pair together: the two halves share one format, and a change to the writer that the
    /// reader does not follow does not fail loudly — it drops entries, or files them at the wrong
    /// time, in the record whose whole job is to miss nothing. A round-trip test pins them.
    ///
    /// The refusal reason is split off **first**, exactly as the writer appends it last: it is the
    /// one free-text field, so everything after ` refused=` is its value, spaces and `=` included.
    pub(crate) fn from_line(line: &str) -> Option<LogEntry> {
        let event = line.strip_prefix("event ")?;
        let (head, refused) = match event.split_once(" refused=") {
            Some((head, reason)) => (head, Some(reason.to_string())),
            None => (event, None),
        };
        let mut fields: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
        for (key, value) in head.split_whitespace().filter_map(|f| f.split_once('=')) {
            // The **first** occurrence of a key wins, where `collect()` keeps the last. The writer
            // emits each key once and in a fixed order, so a repeat can only be a value that
            // escaped its own field — and preferring the later one is preferring the
            // forgery. [`head_field`] keeps such a value off the wire in the first place; this is
            // the reader's own half of it, so a plane older than that encoder is still read
            // honestly.
            fields.entry(key).or_insert(value);
        }
        // Generic over the field's own type: these are four different integers (a `u128` stamp, a
        // `u64` id, an `i32` exit, a `usize` count) and each must parse as what it is.
        fn num<T: std::str::FromStr>(
            fields: &std::collections::BTreeMap<&str, &str>,
            key: &str,
        ) -> Option<T> {
            fields.get(key)?.parse().ok()
        }
        let flag = |key: &str| fields.get(key).copied() == Some("1");
        let at_epoch_ms = epoch_ms(num(&fields, "at")?);
        Some(LogEntry {
            seq: num(&fields, "seq")?,
            // Zero for a plane that predates the append cursor. The entry is still worth showing —
            // it has a stamp, so it can be placed — and it is the *reader* that must then decline to
            // follow, since a cursor of zero asks such a plane for everything, every poll.
            cursor: num(&fields, "cur").unwrap_or(0),
            at_epoch_ms,
            // A plane that predates the start stamp sends no `started=`; falling back to the finish
            // is the honest reading — it is where such an entry has always been placed — and it
            // keeps one missing field from dropping the whole entry.
            started_epoch_ms: num(&fields, "started").map(epoch_ms).unwrap_or(at_epoch_ms),
            task: fields.get("task").copied().unwrap_or_default().to_string(),
            exit: num(&fields, "exit")?,
            redacted: num(&fields, "redacted").unwrap_or(0),
            truncated: flag("truncated"),
            timed_out: flag("timed_out"),
            stopped: flag("stopped"),
            cut: flag("cut"),
            elapsed_ms: num(&fields, "elapsed_ms").unwrap_or(0),
            refused,
            detached: flag("detached"),
        })
    }
}

/// Read a wire stamp as epoch milliseconds, accepting the seconds an older plane sends.
///
/// The `at=` field carried Unix **seconds** before the feeds were brought to one unit. Both halves of
/// this wire ship in the same binary, so they normally agree — but a session outlives the binary that
/// launched it, and rebuilding sbx while one is running leaves a new reader asking an old plane.
/// Without this it would render a 2026 stamp as a day in 1970: not a crash, just a wrong answer, in
/// the field a merged view sorts on.
///
/// The boundary is unambiguous and stays so: epoch milliseconds passed 10^12 in 2001, and epoch
/// seconds do not reach it until the year 33658.
pub(crate) fn epoch_ms(value: u128) -> u128 {
    const MILLIS_SINCE_2001: u128 = 1_000_000_000_000;
    match value < MILLIS_SINCE_2001 {
        true => value * 1000,
        false => value,
    }
}

/// The most characters `INFO` sends of one field; a longer one ends in
/// [`CUT`](super::lens::CUT). Wide enough for the lists a declaration writes, and a bound all the
/// same: the command of an invocation carries the parameters its caller chose, up to
/// [`MAX_PAYLOAD_BYTES`] of them each.
const FIELD_CHARS: usize = 64 * 1024;

/// Flatten a value into one safe log field.
///
/// [`super::sanitize`] itself — the crate's one answer to a value the cage chooses. It maps control
/// characters (a newline that would forge a second event line, an escape that would drive a
/// terminal) to spaces **and bounds the result**: a copy that only did the first half would leave
/// the bound out.
///
/// The task name arrives as the tail of a `RUN <name>` request line, which `read_bounded_line`
/// limits only to [`MAX_PAYLOAD_BYTES`] — a mebibyte. A name matching nothing becomes
/// `TaskError::Unknown(name)`, whose `Display` embeds it again, and `serve_run` stores both the
/// name and that reason in a `LogEntry`. Unbounded, one refused request would pin about 2 MiB of
/// caller-chosen host memory, and [`LOG_CAPACITY`] bounds the ring at 512 *entries* rather than
/// bytes: a cage could hold roughly a gibibyte in the supervisor by asking for tasks that do not
/// exist, in a log it cannot read and nothing else evicts.
///
/// Applied where an entry is **built** as well as where one is rendered. Sanitising only on the way
/// out, in `to_line`, would leave the raw bytes sitting in the ring — which is the thing being
/// bounded.
fn sanitize(text: &str) -> String {
    super::sanitize(text)
}

/// The session's bounded, in-RAM invocation log. Never readable from the cage — it is the
/// supervisor's own record for the session's lifetime, and it dies with it. A launch that asked for
/// a record (`[observe] record`) has each event written to an owner-only file too
/// ([`TaskLog::with_record`]).
///
/// # The lock recovers from a poisoning, and its critical sections are what make that sound
///
/// Every method here takes the lock through [`crate::sandbox::locks::locked`], which hands back what
/// the lock was guarding rather than propagating a previous holder's panic. This is the recovering
/// class that module names: an entry that is not appended is gone, a record that silently loses
/// entries is the one failure this ring exists to prevent, and `sbx task status` reading through a
/// second panic would destroy the record instead of reporting it.
///
/// Recovering is sound only because no critical section here can leave the data half-written, and
/// none of them can unwind at all. Enumerated, because that is the only way to know it: stamping a
/// time (`duration_since` is matched, `saturating_sub` cannot overflow), counting, pushing and
/// popping a `VecDeque`, and cloning entries out of it. No indexing, no slicing, no arithmetic that
/// can overflow, no `unwrap` on anything fallible, and nothing that calls out. So a poisoned guard
/// holds a `VecDeque` that is valid, at worst without the entry that was being appended.
///
/// What would break it: moving fallible or panicking work **inside** a guard — a helper called with
/// the lock held, a slice index, an `unwrap`. Keep the work outside and hold the lock only for the
/// container operation, which is what every method here does. Taking the lock any other way — an
/// `unwrap`, an `expect`, a degrade to `.ok()` — would re-decide here a question
/// [`crate::sandbox::locks`] decides once for the whole program.
#[derive(Default)]
pub(crate) struct TaskLog {
    inner: Mutex<Inner>,
    /// Where every appended entry is also written, when the launch asked for a session record. The
    /// same [`super::lens::Recorder`] the five observation lenses use: this log is not one of their
    /// rings, but what reaches the disk is one line per event either way, so the writer — its
    /// redaction, its two caps, its owner-only file — is the one they share.
    record: Option<super::lens::Recorder>,
}

#[derive(Default)]
struct Inner {
    entries: std::collections::VecDeque<LogEntry>,
    /// How many entries have ever been appended — the source of every entry's
    /// [`cursor`](LogEntry::cursor), and therefore the head a reader is handed to come back with.
    /// Counted rather than read off the last entry so that an eviction cannot walk it backwards.
    appended: u64,
    /// Whether the session has ended ([`TaskLog::seal`]), after which nothing is appended.
    sealed: bool,
}

impl Inner {
    /// Append `entry`, stamped, evicting the oldest when the ring is full. As it was appended, or
    /// `None` once the log is sealed.
    fn append(&mut self, mut entry: LogEntry) -> Option<&LogEntry> {
        if self.sealed {
            return None;
        }
        entry.at_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        entry.started_epoch_ms = entry
            .at_epoch_ms
            .saturating_sub(u128::from(entry.elapsed_ms));
        self.appended += 1;
        entry.cursor = self.appended;
        if self.entries.len() == LOG_CAPACITY {
            // No lifetime eviction counter is kept: what a reader is told is the gap between its
            // own cursor and the window it is handed, which `since` computes from the oldest
            // entry still held. A running total answers a question nobody asks here.
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
        self.entries.back()
    }
}

impl TaskLog {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Attach this session's record, so the invocations also reach a file that outlives the session.
    /// `None` leaves the log memory-only, which is what it always was.
    pub(crate) fn with_record(mut self, record: Option<super::lens::Recorder>) -> Self {
        self.record = record;
        self
    }

    /// Record one invocation, evicting the oldest when the ring is full.
    ///
    /// The entry arrives carrying its own id — the invocation's, drawn when it was admitted. The log
    /// stamps the times and the append order, the fields it is the authority on: an invocation that
    /// ran under a credential does not get to say when it finished, nor where it sits in the record
    /// of what finished before it.
    ///
    /// `started_epoch_ms` is settled here too, once, rather than left for each reader to work out
    /// from the finish and the duration. It is the stamp a time-ordered view sorts on — an
    /// invocation belongs where it *began*, not where it happened to end, or a slow one reads as
    /// having been provoked by whatever ran while it was still going.
    fn push(&self, entry: LogEntry) {
        let recorded = {
            let mut inner = locked(&self.inner);
            let appended = inner.append(entry);
            // Cloned only when there is a record to write, and formatted below rather than here: the
            // lock this holds is the one a reader waits on, and a `write(2)` under it would put that
            // reader behind the disk.
            appended.filter(|_| self.record.is_some()).cloned()
        };
        if let (Some(record), Some(entry)) = (&self.record, recorded) {
            record.record(&entry.to_line());
        }
    }

    /// Record the invocations `left` running as the session ends, and nothing after them. The ones
    /// recorded: each invocation leaves one line, so one whose own is in keeps it, and one that
    /// ends after this leaves no other.
    fn seal(&self, left: &[super::task::RunningView]) -> Vec<LogEntry> {
        let cut: Vec<LogEntry> = {
            let mut inner = locked(&self.inner);
            let known: Vec<u64> = inner.entries.iter().map(|e| e.seq).collect();
            let unsaid = left.iter().filter(|run| !known.contains(&run.id));
            let cut = unsaid
                .filter_map(|run| inner.append(cut_short(run)).cloned())
                .collect();
            inner.sealed = true;
            cut
        };
        for entry in &cut {
            if let Some(record) = &self.record {
                record.record(&entry.to_line());
            }
        }
        cut
    }

    /// Record a refusal that a caller can provoke again and again — once.
    ///
    /// The exhausted call quota is the one refusal nothing ends: it consumes nothing, so a caller
    /// that keeps asking gets it forever. Appended each time, identical rows would walk the whole
    /// 512-entry ring and evict the invocation history the ring exists for, and spend the session
    /// record's byte budget writing the same line to disk — the outcome [`MAX_CONCURRENT_CONNS`]
    /// keeps a refused connection out of this log entirely to avoid. The first is kept, because it
    /// is what tells a reader why nothing ran after it; a later one carries nothing the first does
    /// not.
    ///
    /// Matched on the reason alone. The task a request names is whatever the caller wrote, so
    /// matching on that too would let one flood the ring by varying it. Two callers refused at the
    /// same instant may both record their line, which costs one duplicate row rather than a flood.
    fn push_refusal_once(&self, entry: LogEntry) {
        {
            let inner = locked(&self.inner);
            if inner
                .entries
                .iter()
                .any(|e| e.refused.is_some() && e.refused == entry.refused)
            {
                return;
            }
        }
        self.push(entry);
    }

    /// The retained entries past `after`, how many fell out of the ring, and the head to come back
    /// with.
    ///
    /// `after` is a cursor over **append order**, not over invocation ids. The distinction is the
    /// whole correctness of following this log: an id is drawn when its invocation is *admitted*
    /// while its entry lands when it *finishes*, so a long invocation admitted before a short one is
    /// recorded after it — and a cursor over ids, already moved past the short one's higher id,
    /// would never yield the long one. Append order is assigned at the append itself and so cannot
    /// run backwards.
    fn since(&self, after: u64) -> (Vec<LogEntry>, u64, u64) {
        let inner = locked(&self.inner);
        // What fell out of the ring **between this reader's cursor and the window it is being
        // handed** — the same question every other feed answers, and the one its reader asks: a
        // `--follow` tick prints "earlier event(s) evicted from a ring before this poll". A
        // lifetime counter answers a different question: after a first eviction, every later poll
        // would report the same total again, for the rest of the session, over polls that lost
        // nothing. Append order is contiguous, so the gap is arithmetic on the oldest entry still
        // held.
        // `saturating_add`, because `after` is whatever the caller put on the wire. The log is
        // served on the host's socket alone, and a wrong cursor must not end the supervisor all the
        // same: `after + 1` at `u64::MAX` panics in every build, the release profile carrying
        // `overflow-checks`. Saturating gives the true answer for that cursor too: nothing can be
        // newer than `u64::MAX`, so nothing was missed.
        let evicted = match inner.entries.front() {
            Some(oldest) if oldest.cursor > after.saturating_add(1) => oldest.cursor - after - 1,
            _ => 0,
        };
        (
            inner
                .entries
                .iter()
                .filter(|e| e.cursor > after)
                .cloned()
                .collect(),
            evicted,
            inner.appended,
        )
    }

    /// Whether an invocation with this id has already been recorded — what tells "you are too late"
    /// from "there is no such invocation" when a stop names one that is not running.
    fn recorded(&self, id: u64) -> bool {
        self.entry(id).is_some()
    }

    /// What the ring kept about one invocation.
    fn entry(&self, id: u64) -> Option<LogEntry> {
        let inner = locked(&self.inner);
        inner.entries.iter().find(|e| e.seq == id).cloned()
    }
}

/// What a detached invocation left behind: what it produced, or why it never produced anything. Both
/// are held, because an invocation can still fail *after* it was admitted — a credential that will not
/// resolve, a proxy that will not start — and the caller that would have been told is already gone.
type Held = Result<TaskOutcome, String>;

/// The finished detached invocations a session is holding for collection.
///
/// In RAM and never on disk, a recorded session included: this holds a command's own output, which
/// is exactly the class of data [`TaskLog`] is careful not to keep. It dies with the session, which
/// is also the longest a detached invocation can live — the plane runs in the session's process, so
/// nothing is ever waiting for a result whose session is gone.
///
/// Its lock recovers from a poisoning for the same reason and by the same enumeration: the two
/// critical sections below hold it for a `VecDeque` push, pop and scan, and nothing else, so
/// [`crate::sandbox::locks::locked`] can hand back a record a panic touched. See [`TaskLog`] for the
/// enumeration in full and for what would break it.
#[derive(Default)]
pub(crate) struct TaskResults {
    inner: Mutex<std::collections::VecDeque<(u64, Held)>>,
}

impl TaskResults {
    /// Hold one finished invocation's result, evicting the oldest when the ring is full.
    fn store(&self, id: u64, held: Held) {
        let mut results = locked(&self.inner);
        if results.len() == RESULT_CAPACITY {
            results.pop_front();
        }
        results.push_back((id, held));
    }

    /// What is held for `id`. A read, not a take: collecting a result must not be the thing that
    /// destroys it, or a caller whose terminal scrolled would have no second look.
    fn get(&self, id: u64) -> Option<Held> {
        let results = locked(&self.inner);
        results
            .iter()
            .find(|(held_id, _)| *held_id == id)
            .map(|(_, held)| held.clone())
    }
}

/// The cage-visible programs the generated client is written against. They are the cage's own store
/// paths, not the host's — the client runs inside, where the store is mounted at `/nix`.
pub(crate) struct ClientPrograms<'a> {
    pub(crate) bash: &'a Path,
    pub(crate) socat: &'a Path,
    pub(crate) head: &'a Path,
}

/// A live task plane: the two listeners' threads and the paths they own. Dropping it removes the
/// socket files and the generated client, so a session leaves nothing behind for the next one to
/// trip over.
pub(crate) struct TaskPlane {
    /// The crossing socket's host path — what the launcher binds into the cage.
    pub(crate) cage_socket: PathBuf,
    /// The host-only log socket's path.
    log_socket: PathBuf,
    /// The generated in-cage client's host path — bound read-only at [`TASK_SHIM_INCAGE`].
    shim: PathBuf,
    dir: PathBuf,
    /// What runs the invocations and the log they leave a line in, once the plane serves.
    served: Option<(Arc<TaskEngine>, Arc<TaskLog>)>,
}

/// How long the end of a session waits for the invocations it stops to be over and recorded. The
/// process that ends it is given [`PUT_AWAY_WITHIN`](crate::session::PUT_AWAY_WITHIN) for
/// everything it puts away, the two other waits of its own included.
const ENDED_WITHIN: Duration = Duration::from_secs(1);

const _: () = assert!(
    ENDED_WITHIN.as_millis()
        + super::fs_watch::LAST_READ.as_millis()
        + super::control::LINGER_MAX.as_millis()
        < crate::session::PUT_AWAY_WITHIN.as_millis()
);

impl TaskPlane {
    /// Stop what still runs, and record what has not ended `within` that time: this process ends,
    /// and its invocations with it.
    fn end(&self, within: Duration) {
        let Some((engine, log)) = &self.served else {
            return;
        };
        let cut = log.seal(&engine.end(within));
        if cut.is_empty() {
            return;
        }
        let named: Vec<String> = cut
            .iter()
            .map(|run| format!("`{}` ({})", run.task, run.seq))
            .collect();
        crate::diag::warn(&format!(
            "the session ended before these invocations of its tasks did: {} — what became of them \
             is not known",
            named.join(", ")
        ));
    }
}

impl Drop for TaskPlane {
    fn drop(&mut self) {
        self.end(ENDED_WITHIN);
        let _ = std::fs::remove_file(&self.cage_socket);
        let _ = std::fs::remove_file(&self.log_socket);
        let _ = std::fs::remove_file(&self.shim);
        let _ = std::fs::remove_file(self.dir.join(INCARNATION));
        // Last: the directory only goes when what it held is gone.
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Records which incarnation of the directory's pid owns it: the launcher's start time in clock
/// ticks, the same discriminator the session registry uses against pid reuse.
const INCARNATION: &str = "incarnation";

/// Read one session's task record back: the invocations it holds, in the order they were appended.
///
/// The plane's log is append-only — an invocation is recorded once, when it finishes or when its
/// session ends before it does, and nothing ever revises it — so the file needs nothing beyond the
/// shared record shape and this lens's own line parser.
pub(crate) fn read_record(path: &Path) -> io::Result<super::lens::Record<LogEntry>> {
    super::lens::read_record_with(path, LogEntry::from_line)
}

/// The directory a session's task sockets live in, under the `0700` data dir.
pub(crate) fn task_dir(data_dir: &Path, pid: u32) -> PathBuf {
    tasks_dir(data_dir).join(pid.to_string())
}

/// The plane's own `0700` directory, one level above a session's. This is where a session **record**
/// goes, and it has to be here rather than in [`task_dir`]: that one is removed by
/// [`TaskPlane`]'s `Drop`, which is exactly when a record starts being the only answer left.
pub(crate) fn tasks_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tasks")
}

/// The generated in-cage client's host path for a session pid. Derivable before the plane starts,
/// so the launcher can bind it in the same pass that binds the socket.
pub(crate) fn shim_path(data_dir: &Path, pid: u32) -> PathBuf {
    task_dir(data_dir, pid).join("task-client")
}

/// The socket that crosses into the cage of a session pid: what lists its tasks and invokes them.
pub(crate) fn cage_socket(data_dir: &Path, pid: u32) -> PathBuf {
    task_dir(data_dir, pid).join("control.sock")
}

/// The host-only socket for a session pid: its invocation log, what it is running, and the stop.
/// Never bound into a cage — that is what keeps those three host-side.
pub(crate) fn log_socket(data_dir: &Path, pid: u32) -> PathBuf {
    task_dir(data_dir, pid).join("log.sock")
}

/// Claim this session's directory under [`tasks_dir`]: sweep the directories of sessions that are
/// gone, then create this one, owner-only, and stamp it with this incarnation.
///
/// The sweep runs for its effect rather than its answer: every launch removes what crashed sessions
/// left, so the listing stays honest on a machine where nobody runs `sbx task list` between
/// crashes. The stamp goes in before anything else does. Nothing guarantees a plane gets to clean
/// up after itself — a `SIGKILL`ed session never runs its `Drop` — so what makes the listing
/// trustworthy is not tidy shutdown but this stamp, which [`session_pids`] re-checks and which no
/// reused pid can satisfy.
///
/// All of it happens under the sweep lock ([`sweep_lock`]). A sweep decides a directory is stale
/// and removes it as two steps, and a session reusing the pid of one that crashed finds that
/// directory stamped by the other incarnation: claimed between another sweep's two steps, it would
/// be removed under the session just after it was created, sockets or no.
fn claim_task_dir(data_dir: &Path, pid: u32) -> io::Result<PathBuf> {
    let root = tasks_dir(data_dir);
    // Owner-only, as [`tasks_dir`] says it is, and tightened where an earlier one was left looser:
    // the session records live here beside the session directories.
    super::lens::ensure_control_dir(&root)?;
    let _lock = sweep_lock(&root)?;
    sweep_stale(&root, true);
    let dir = task_dir(data_dir, pid);
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    if let Some(ticks) = crate::session::read_start_ticks(pid) {
        std::fs::write(dir.join(INCARNATION), ticks.to_string())?;
    }
    Ok(dir)
}

/// The file under [`tasks_dir`] that [`sweep_lock`] locks. Named so that nothing listing the
/// directory reads it as an entry: neither a session directory (a pid), nor a record, nor a runtime
/// entry the store's sweep would take for a session's. That matters beyond tidiness: a lock file
/// removed while held is created afresh by the next taker, which then holds a lock of its own.
pub(crate) const SWEEP_LOCK: &str = "sweep.lock";

/// Take the lock that orders the sweeps of [`tasks_dir`] against a session claiming its directory,
/// held until the returned file is dropped. A `flock(2)`, so it goes with the process that holds
/// it, however that process ends.
///
/// It blocks while another process holds it: for as long as a sweep or a claim takes, which is a
/// few file operations, or for as long as the holder is stopped — an `sbx task list` suspended in
/// the middle of its sweep holds every launch that declares a task until it resumes or ends.
fn sweep_lock(root: &Path) -> io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(root.join(SWEEP_LOCK))?;
    // SAFETY: `flock` on a descriptor this function owns; it blocks until the lock is granted, and
    // the lock is released when the returned file is closed.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Stand up the task plane for one session: bind both sockets and serve each on its own thread.
///
/// The engine is shared (`Arc`) with the serve threads; each invocation runs on the connection's
/// thread, so a long task blocks only its own caller.
pub(crate) fn start(
    data_dir: &Path,
    pid: u32,
    engine: TaskEngine,
    client: &ClientPrograms<'_>,
    record: Option<&super::lens::RecordWiring>,
) -> io::Result<TaskPlane> {
    let dir = claim_task_dir(data_dir, pid)?;
    // The guard comes first, so whatever fails below takes back what the plane put on disk.
    let mut plane = TaskPlane {
        cage_socket: cage_socket(data_dir, pid),
        log_socket: log_socket(data_dir, pid),
        shim: shim_path(data_dir, pid),
        dir,
        served: None,
    };
    // A leftover from a crashed session would make the bind fail; the directory is per-pid and
    // owner-only, so removing a stale socket here is safe.
    let _ = std::fs::remove_file(&plane.cage_socket);
    let _ = std::fs::remove_file(&plane.log_socket);

    // The in-cage client, written before the launch so bwrap finds it present. It is generated
    // rather than shipped, so it always matches the session it was written for and there is no
    // build in which it is missing.
    super::task_shim::write(
        &plane.shim,
        client.bash,
        client.socat,
        client.head,
        CAGE_TASK_UDS,
        engine.longest_timeout(),
    )?;

    let engine = Arc::new(engine);
    let log = Arc::new(
        TaskLog::new().with_record(super::lens::open_record(record, &tasks_dir(data_dir))),
    );
    let results = Arc::new(TaskResults::default());
    let quota = Arc::new(AtomicU64::new(DEFAULT_CALL_QUOTA));

    let cage_listener = UnixListener::bind(&plane.cage_socket)?;
    let log_listener = UnixListener::bind(&plane.log_socket)?;
    plane.served = Some((Arc::clone(&engine), Arc::clone(&log)));

    {
        let engine = Arc::clone(&engine);
        let log = Arc::clone(&log);
        let quota = Arc::clone(&quota);
        let cap = super::conncap::ConnCap::new(MAX_CONCURRENT_CONNS);
        super::conncap::spawn_server("the task plane", move || {
            for stream in cage_listener.incoming() {
                let stream = match stream {
                    Ok(s) => s,
                    // Dropping the error with `.flatten()` and going straight round again would
                    // keep the plane serving but spin this thread flat out while the condition
                    // holds.
                    Err(e) => {
                        super::conncap::accept_backoff("task control (cage)", &e);
                        continue;
                    }
                };
                // Dropping the stream closes it: a caller past the ceiling is refused rather than
                // queued, so nothing waits on a thread that will not come.
                let Some(slot) = cap.take() else { continue };
                let engine = Arc::clone(&engine);
                let log = Arc::clone(&log);
                let quota = Arc::clone(&quota);
                // One thread per connection: an invocation runs for as long as its task's timeout,
                // and a second caller must not queue behind it.
                super::conncap::spawn_conn("task control (cage)", move || {
                    let _slot = slot;
                    let _ = serve_cage(stream, &engine, &log, &quota, CAGE_FIRST_REQUEST);
                });
            }
        })?;
    }
    {
        let engine = Arc::clone(&engine);
        let log = Arc::clone(&log);
        let results = Arc::clone(&results);
        let quota = Arc::clone(&quota);
        let cap = super::conncap::ConnCap::new(MAX_CONCURRENT_CONNS);
        super::conncap::spawn_server("the task log", move || {
            let mut gate = super::peer::PeerGate::new("task control (logs)");
            for stream in log_listener.incoming() {
                let stream = match stream {
                    Ok(s) => s,
                    // The same as the crossing socket above, and worth saying twice: this is the
                    // listener `sbx task status` and `sbx task stop` are answered on.
                    Err(e) => {
                        super::conncap::accept_backoff("task control (logs)", &e);
                        continue;
                    }
                };
                // The crossing socket has two rightful kinds of caller and passes no gate; this one
                // has only the host's, so a peer outside this process's PID namespace, as every cage
                // is, is closed unanswered before it can take a slot. See [`super::peer`].
                if !gate.admits(&stream) {
                    continue;
                }
                // Its own ceiling rather than a share of the crossing socket's: a cage filling the
                // one must not be able to lock the user out of the other, which is where `sbx task
                // status` and `sbx task stop` are answered.
                let Some(slot) = cap.take() else { continue };
                let engine = Arc::clone(&engine);
                let log = Arc::clone(&log);
                let results = Arc::clone(&results);
                let quota = Arc::clone(&quota);
                // Its own thread for the same reason the crossing socket's connections get one: a
                // `STOP` waits for the invocation to end, and a `STATUS` behind it must not queue
                // behind that wait.
                super::conncap::spawn_conn("task control (logs)", move || {
                    let _slot = slot;
                    let _ = serve_host(stream, &engine, &log, &results, &quota, CAGE_FIRST_REQUEST);
                });
            }
        })?;
    }

    Ok(plane)
}

/// Serve one connection on the crossing socket, with the whole request read under
/// `first_request`.
///
/// Both halves of that bound are needed and neither replaces the other, exactly as the plugin
/// broker spells out: the socket timeout so a peer that says nothing at all does not block in
/// `read` for good, the wall-clock budget so a peer trickling a byte per timeout does not extend
/// the wait a request's length at a time. A read deadline is per-syscall; a request is read in
/// pieces.
///
/// The write timeout is set with them and left in place. A cage that connects, sends `LIST` and
/// then never reads stalls the reply once the socket buffer fills, which holds the same thread and
/// the same slot the read deadline protects.
///
/// The budget is a parameter rather than [`CAGE_FIRST_REQUEST`] read directly, the way the
/// ssh-agent broker takes its own: a test can then prove a silent connection is given up on without
/// waiting out the real thirty seconds.
fn serve_cage(
    stream: UnixStream,
    engine: &TaskEngine,
    log: &TaskLog,
    quota: &AtomicU64,
    first_request: std::time::Duration,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    // Set on `writer`, which reaches the same socket: `try_clone` dups the descriptor, and a
    // receive timeout belongs to the socket rather than to either descriptor naming it.
    writer.set_read_timeout(Some(first_request))?;
    writer.set_write_timeout(Some(first_request))?;
    let mut reader =
        super::deadline::Deadlined::new(&mut reader, std::time::Instant::now() + first_request);
    let Some(command) = read_request_line(&mut reader)? else {
        return Ok(());
    };
    let command = command.trim_end();

    if command == "LIST" {
        for task in engine.tasks() {
            let params: Vec<&str> = task.params.iter().map(|p| p.name.as_str()).collect();
            // A task whose declared tools are not in the pool is refused or fails at exec. Say so
            // here, where a caller is choosing what to invoke, rather than let it discover that
            // later: the pool is filled best-effort, so this is the field that carries that
            // consequence.
            // Folded like the description: a mise token is held to no whitespace and no control
            // character, which lets a character that reorders the line through.
            let missing = engine.missing_packages(task);
            let missing = if missing.is_empty() {
                String::new()
            } else {
                format!("\tmissing-tools={}", sanitize(&missing.join(",")))
            };
            // Where this operation's artifacts will be, when it declares `output`. Listed rather
            // than only reported afterwards: the path is one per task, so a caller can know it
            // before invoking anything — which is the whole reason it is not per invocation.
            let output = match task.output {
                false => String::new(),
                true => format!("\toutput={}/{}", super::task::TASK_OUT_AGENT, task.name),
            };
            writeln!(
                writer,
                "task {}\tparams={}\tstdout={}\tstderr={}\ttimeout={}s{}{}\tdeclared-in={}\t{}",
                task.name,
                params.join(","),
                task.stdout.as_str(),
                task.stderr.as_str(),
                task.timeout.as_secs(),
                missing,
                output,
                // Which config the `[task.<name>]` block is in. A session can be offered
                // operations by the project, by its app, and by each bundle the app names, and the
                // name alone does not say which — so a caller wondering which file to open is told.
                // It claims the block's location and nothing more: a ceiling the block does not set
                // is inherited, and `sbx task show` is where that is spelled out.
                sanitize(&task.origin.label()),
                sanitize(task.description.as_deref().unwrap_or("")),
            )?;
        }
        return writeln!(writer, "ok");
    }
    if command == "SECRETS" {
        // Names and descriptions only — never a value, and never a source locator: what a caller
        // needs is which credentials an operation carries, not where they come from.
        for task in engine.tasks() {
            for secret in &task.secrets {
                writeln!(
                    writer,
                    "secret {}\ttask={}\tencode={}\t{}",
                    secret.var,
                    task.name,
                    secret.encode.as_str(),
                    sanitize(secret.description.as_deref().unwrap_or("")),
                )?;
            }
            // The destination has a field of its own, so the last one is the description here too.
            // It is folded like it: `allowlist::classify` refuses control characters in a `to`
            // path, not the characters that reorder a line.
            for injection in &task.injections {
                writeln!(
                    writer,
                    "secret {}\ttask={}\tto={}\t{}",
                    injection.name,
                    task.name,
                    sanitize(&injection.to.to_string()),
                    sanitize(injection.description.as_deref().unwrap_or("")),
                )?;
            }
        }
        return writeln!(writer, "ok");
    }
    if let Some(name) = command.strip_prefix("RUN ") {
        return serve_run(&mut reader, &mut writer, name.trim(), engine, log, quota);
    }
    writeln!(writer, "err unknown command")
}

/// A request's caller-supplied parameters and environment.
type Payloads = (BTreeMap<String, String>, BTreeMap<String, String>);

/// Read the length-prefixed `param`/`env` payloads up to the `run` terminator.
///
/// Every refusal here is a fixed string rather than one built from what was read: a malformed request
/// is malformed in the framing, and echoing the bytes back would put a caller's value — which can be
/// the very secret it is probing for — into an error message.
fn read_payloads(reader: &mut impl io::BufRead) -> io::Result<Result<Payloads, &'static str>> {
    let mut params = BTreeMap::new();
    let mut env = BTreeMap::new();
    // What this request has cost so far, keys and values together. Counted here because it is the
    // only place that sees every entry: a per-payload ceiling bounds one field, and a caller sends
    // as many as it likes.
    let mut held = 0usize;
    loop {
        let Some(line) = read_request_line(reader)? else {
            return Ok(Err("truncated request"));
        };
        let line = line.trim_end();
        if line == "run" {
            break;
        }
        let Some((kind, rest)) = line.split_once(' ') else {
            return Ok(Err("malformed request line"));
        };
        let Some((key, len)) = rest.rsplit_once(' ') else {
            return Ok(Err("malformed request line"));
        };
        let Ok(len) = len.parse::<usize>() else {
            return Ok(Err("malformed payload length"));
        };
        // A caller must not be able to make sbx allocate arbitrarily. Both checks stand before the
        // allocation, not after it: one bounds this field, the other bounds the request it belongs
        // to, and a field admitted by the first would still be an unbounded total without the
        // second.
        if len > MAX_PAYLOAD_BYTES {
            return Ok(Err("payload too large"));
        }
        // The **line** is charged, not the key alone. A key is what grows only while a caller
        // supplies one: `param  0` names nothing and declares nothing, so it cost zero and could be
        // repeated without end — the count this ceiling is supposed to bound as a consequence was
        // not bounded at all. Charging the framing gives every field a floor, whatever it carries,
        // and the entry the field becomes is charged with it: that entry, not the line, is most of
        // what a small field costs to hold ([`FIELD_ENTRY_BYTES`]).
        held = held
            .saturating_add(line.len())
            .saturating_add(len)
            .saturating_add(FIELD_ENTRY_BYTES);
        if held > MAX_REQUEST_BYTES {
            return Ok(Err("request too large"));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        // The newline closing the payload, and nothing before it: a sender writes the value, then
        // `\n`. Anything else means the declared length and the value disagree, and reading on
        // would take the rest of the line for a field of its own. Bounded like every other line: a
        // caller that writes a payload and then never ends its line is the same unbounded read as
        // one that never ends its first.
        match read_request_line(reader)? {
            Some(end) if end == "\n" => {}
            Some(_) => return Ok(Err("payload does not match its declared length")),
            None => return Ok(Err("truncated request")),
        }
        // Refused rather than repaired. `String::from_utf8_lossy` replaces each invalid byte with a
        // three-byte U+FFFD, so a payload charged `len` above was retained as up to three times that
        // and the ceiling admitted three times what it says it admits — on a thread that belongs to
        // sbx, outside the cgroup bounding the cage's own memory. Refusing keeps the charge exact by
        // construction, and it is also the honest answer: a bound is checked against the value that
        // arrived, and a rewritten copy is not that value. Every legitimate sender writes a `String`,
        // so nothing but a probe reaches this.
        let Ok(value) = String::from_utf8(buf) else {
            return Ok(Err("payload is not valid UTF-8"));
        };
        match kind {
            "param" => params.insert(key.to_string(), value),
            "env" => env.insert(key.to_string(), value),
            _ => return Ok(Err("unknown request field")),
        };
    }
    Ok(Ok((params, env)))
}

/// Answer a request that names a task this session does not declare, **before** any slot is taken.
///
/// Returns whether the request was refused here, in which case the caller is done with it.
///
/// The declaration check has to precede [`admit_quota`] rather than fall out of the engine's own
/// refusal further down, because of what a slot is: the quota bounds the invocations a session will
/// ever admit, and the cage is the party asking. If a name nothing declares cost a slot all the
/// same, `RUN <anything>` in a loop would spend the session's five hundred without ever running a
/// command, and every later invocation — including one the operator makes from the host — would be
/// answered "this session's task quota is exhausted" for the rest of the session.
///
/// Refusing here also keeps what the quota is the bound *on*. An admitted request draws an
/// invocation id, and the ids are bounded by the quota rather than by anything of their own; paying
/// the refusal back into the counter afterwards would have left the ids unbounded instead, which is
/// a different thing to have to size against. Nothing is drawn here, so there is nothing to give
/// back.
///
/// The answer on the wire names the task, because the caller asked about that one, and it is the
/// engine's own [`super::task::TaskError::Unknown`] rather than a second spelling of the same
/// sentence — what moved to this side of the admission is the refusal, not the wording. The line in
/// the log does not repeat the name: the reason is fixed and reaches the ring through
/// [`TaskLog::push_refusal_once`], so a caller inventing a fresh name each time leaves one entry
/// rather than filling the ring and evicting the invocations a reader is looking for. That is the
/// same split the quota's own refusal makes, for the same reason.
fn refuse_undeclared(
    writer: &mut UnixStream,
    name: &str,
    engine: &TaskEngine,
    log: &TaskLog,
) -> io::Result<bool> {
    if engine.task(name).is_some() {
        return Ok(false);
    }
    log.push_refusal_once(refusal(
        0,
        name,
        "named a task this session does not declare (recorded once; the answer on the wire names \
         each request)",
    ));
    let reason = super::task::TaskError::Unknown(name.into()).to_string();
    writeln!(writer, "err {}", sanitize(&reason))?;
    Ok(true)
}

/// Take a slot from the session's call quota and draw the invocation's id.
///
/// The quota is decremented before anything runs, so a concurrent pair of callers cannot both slip
/// past the last slot. `None` means the quota is exhausted and the caller has already been
/// answered. The refusal costs no slot and so repeats for as long as a caller keeps asking, which
/// is why it reaches the log through [`TaskLog::push_refusal_once`]: the answer on the wire is
/// written every time, the line in the log is written once.
fn admit_quota(
    writer: &mut UnixStream,
    name: &str,
    log: &TaskLog,
    quota: &AtomicU64,
) -> io::Result<Option<u64>> {
    if quota
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            (left > 0).then(|| left - 1)
        })
        .is_err()
    {
        let reason = "this session's task quota is exhausted".to_string();
        // Id `0`: nothing was admitted, so there is no invocation for an id to name.
        log.push_refusal_once(refusal(0, name, &reason));
        writeln!(writer, "err {reason}")?;
        return Ok(None);
    }
    // Admitted: from here the invocation has an identity, and it is the *same* number wherever it
    // appears — in the host-side names it stands up, in the row `sbx task status` shows while it
    // runs, in the id `sbx task stop` takes, and in the line it leaves in this log. Drawn here
    // rather than inside the engine so a refusal the engine returns is recorded under it too.
    Ok(Some(super::task::next_invocation()))
}

/// The log entry one finished invocation leaves.
fn finished(id: u64, name: &str, outcome: &TaskOutcome, detached: bool) -> LogEntry {
    LogEntry {
        seq: id,
        // Both stamped by `TaskLog::push`, which is their authority; zero until it runs.
        cursor: 0,
        at_epoch_ms: 0,
        started_epoch_ms: 0,
        task: sanitize(name),
        exit: outcome.exit,
        redacted: outcome.redacted + outcome.redacted_withheld,
        truncated: outcome.truncated,
        timed_out: outcome.timed_out,
        stopped: outcome.stopped,
        cut: false,
        elapsed_ms: outcome.elapsed_ms,
        refused: None,
        detached,
    }
}

/// The log entry of an invocation the session ended before.
fn cut_short(run: &super::task::RunningView) -> LogEntry {
    LogEntry {
        seq: run.id,
        // Stamped as it is appended, as for every entry.
        cursor: 0,
        at_epoch_ms: 0,
        started_epoch_ms: 0,
        task: sanitize(&run.task),
        exit: super::task::STOPPED_EXIT,
        redacted: 0,
        truncated: false,
        timed_out: false,
        stopped: true,
        cut: true,
        elapsed_ms: run.elapsed_ms,
        refused: None,
        detached: run.detached,
    }
}

/// Read a `RUN`'s parameter/environment payloads, invoke the task, and write the result.
fn serve_run(
    reader: &mut impl io::BufRead,
    writer: &mut UnixStream,
    name: &str,
    engine: &TaskEngine,
    log: &TaskLog,
    quota: &AtomicU64,
) -> io::Result<()> {
    let (params, env) = match read_payloads(reader)? {
        Ok(payloads) => payloads,
        Err(reason) => return writeln!(writer, "err {reason}"),
    };
    if refuse_undeclared(writer, name, engine, log)? {
        return Ok(());
    }
    let Some(id) = admit_quota(writer, name, log, quota)? else {
        return Ok(());
    };

    // The registry entry is held here until the log records the run, for the reason
    // [`serve_detach`] holds it until the result is stored: released when the run returns, the
    // invocation reads as neither running nor recorded until its line lands, and `RESULT`, `INFO`
    // and `STOP` — which read the registry first and the log second — each answer that there is
    // no such invocation. It goes before the answer is written, so a caller slow to read it does
    // not keep the invocation listed as running.
    let (ran, live) = match engine.admit(name, &params, &env, id, false) {
        Ok(mut admitted) => {
            let live = admitted.hold_registration();
            // A connection that cannot be duplicated is not watched, and its invocation then ends
            // on its command or its timeout.
            if let Ok(caller) = writer.try_clone() {
                engine.watch_caller(id, caller);
            }
            (engine.run_admitted(name, admitted), live)
        }
        Err(e) => (Err(e), None),
    };
    match ran {
        Ok(outcome) => {
            log.push(finished(id, name, &outcome, false));
            drop(live);
            write_outcome(writer, id, &outcome)
        }
        Err(e) => {
            log.push(refusal(id, name, &e.to_string()));
            drop(live);
            // The id first, then the refusal: this request was admitted, so it *has* an invocation,
            // and the log records the refusal under that number. Without it a caller could not find
            // its own refusal in `sbx task logs`. It precedes `err` because that line ends the
            // answer — a reader stops there. The log has the reason whole, and the answer what a
            // cage may read of it.
            writeln!(writer, "id {id}")?;
            writeln!(writer, "err {}", sanitize(&e.answered(id)))
        }
    }
}

/// Read a `DETACH`'s payloads, admit the invocation, hand it to a thread, and answer with its id.
///
/// The split between what happens here and what happens in the thread is the whole design: everything
/// a caller could act on is decided **before** it is told the invocation was admitted, because after
/// that it is no longer listening. What runs in the thread is the command itself and the things that
/// can only fail once it is under way — a credential that will not resolve, a proxy that will not
/// start — and those are held for `RESULT` rather than reported to a caller that has gone.
fn serve_detach(
    reader: &mut impl io::BufRead,
    writer: &mut UnixStream,
    name: &str,
    engine: &Arc<TaskEngine>,
    log: &Arc<TaskLog>,
    results: &Arc<TaskResults>,
    quota: &AtomicU64,
) -> io::Result<()> {
    let (params, env) = match read_payloads(reader)? {
        Ok(payloads) => payloads,
        Err(reason) => return writeln!(writer, "err {reason}"),
    };
    if refuse_undeclared(writer, name, engine, log)? {
        return Ok(());
    }
    let Some(id) = admit_quota(writer, name, log, quota)? else {
        return Ok(());
    };
    let admitted = match engine.admit(name, &params, &env, id, true) {
        Ok(admitted) => admitted,
        Err(e) => {
            let reason = e.to_string();
            log.push(refusal(id, name, &reason));
            writeln!(writer, "id {id}")?;
            return writeln!(writer, "err {}", sanitize(&reason));
        }
    };

    // The admission moves into the thread with everything it holds — the output directory's claim,
    // and the registry entry that makes the invocation visible to `status` and stoppable by `stop` —
    // so both are released when the command ends rather than when this connection closes.
    //
    // The registry entry is taken out of the admission first, and held here until the result is
    // stored. Left inside, it would be released the moment the run returns, two statements before
    // the result exists: an invocation in that window reads as neither running nor holding a
    // result, and `RESULT <id>` answers "no invocation" or "its result is no longer held", which
    // are both false and both terminal to a caller that asks once. Held, the worst answer in the
    // window is "still running" — as long as the reader takes the two in the reverse order, which
    // [`serve_result`] does.
    let mut admitted = admitted;
    let live = admitted.hold_registration();
    {
        let engine = Arc::clone(engine);
        let log = Arc::clone(log);
        let results = Arc::clone(results);
        let name = name.to_string();
        std::thread::spawn(move || {
            // Bound first so it drops last: locals are released in reverse order of declaration,
            // which puts this after the store below.
            let _live = live;
            match engine.run_admitted(&name, admitted) {
                Ok(outcome) => {
                    log.push(finished(id, &name, &outcome, true));
                    results.store(id, Ok(outcome));
                }
                Err(e) => {
                    let reason = e.to_string();
                    let mut entry = refusal(id, &name, &reason);
                    entry.detached = true;
                    log.push(entry);
                    results.store(id, Err(reason));
                }
            }
        });
    }
    writeln!(writer, "id {id}")?;
    writeln!(writer, "ok")
}

/// Answer `RESULT <id>` — the held result, or which of the four other things is true instead.
///
/// Whether the invocation is running is read **before** its result, because that is the reverse of
/// the order a detached run publishes them in: it stores the result, then releases its
/// registration. So a detached invocation seen not running already has its result stored, and a
/// result missing after that read was evicted. Read the other way round, an invocation that
/// finished between the two reads would have no result at the first and no registration at the
/// second, and be answered as one whose result was evicted — false, and final to a caller that asks
/// once.
fn serve_result(
    writer: &mut UnixStream,
    engine: &TaskEngine,
    log: &TaskLog,
    results: &TaskResults,
    id: u64,
) -> io::Result<()> {
    let running = engine.running().into_iter().find(|row| row.id == id);
    match results.get(id) {
        Some(Ok(outcome)) => return write_outcome(writer, id, &outcome),
        Some(Err(reason)) => {
            // The same shape a refused `RUN` answers with, so one parser reads both: an invocation
            // that failed after admission is still an invocation that has an id and no result.
            writeln!(writer, "id {id}")?;
            return writeln!(writer, "err {}", sanitize(&reason));
        }
        None => {}
    }
    let reason = if let Some(row) = running {
        // Nothing to wait for where no result will be kept.
        match row.detached {
            true => format!("invocation {id} is still running"),
            false => format!(
                "invocation {id} is still running in the foreground, so its result goes to the \
                 caller that waits for it"
            ),
        }
    } else {
        match log.entry(id) {
            Some(entry) if entry.detached => format!(
                "invocation {id} has finished, but its result is no longer held — a session keeps \
                 the last {RESULT_CAPACITY}, and newer ones have replaced it"
            ),
            Some(_) => format!(
                "invocation {id} did not run detached, so its result went to the caller that waited \
                 for it"
            ),
            None => format!("{NO_INVOCATION} {id}"),
        }
    };
    writeln!(writer, "err {reason}")
}

/// The fields for a target that is not running: an invocation the log remembers, or an operation
/// named directly. Both end in the same place — the declaration — because an invocation *is* its
/// declaration plus what one run of it did.
fn finished_fields(
    engine: &TaskEngine,
    log: &TaskLog,
    target: &str,
) -> Option<Vec<(String, String)>> {
    if let Ok(id) = target.parse::<u64>() {
        let entry = log.entry(id)?;
        let mut out = vec![
            ("id".to_string(), id.to_string()),
            ("operation".to_string(), entry.task.clone()),
            ("state".to_string(), entry.state().to_string()),
            ("finished_at".to_string(), entry.at_epoch_ms.to_string()),
            ("elapsed_ms".to_string(), entry.elapsed_ms.to_string()),
        ];
        // Beside the state rather than folded into it: detaching is orthogonal to how an invocation
        // ended, and a detached one can equally have finished, been stopped, or timed out. Shown only
        // when true, like the other fields that appear when they have something to say — and shown at
        // all because it is what says where the result went, which is the next thing a reader asks.
        if entry.detached {
            out.push(("detached".to_string(), "yes".to_string()));
        }
        if entry.refused.is_none() {
            out.push(("exit".to_string(), entry.exit.to_string()));
        }
        if let Some(reason) = &entry.refused {
            out.push(("refused".to_string(), reason.clone()));
        }
        if entry.redacted > 0 {
            out.push(("redacted".to_string(), entry.redacted.to_string()));
        }
        out.extend(engine.describe_task(&entry.task).unwrap_or_default());
        return Some(out);
    }
    let mut out = vec![("operation".to_string(), target.to_string())];
    out.extend(engine.describe_task(target)?);
    Some(out)
}

/// A log entry for an invocation that never ran.
fn refusal(id: u64, task: &str, reason: &str) -> LogEntry {
    LogEntry {
        seq: id,
        // Both stamped by `TaskLog::push`, which is their authority; zero until it runs.
        cursor: 0,
        at_epoch_ms: 0,
        started_epoch_ms: 0,
        task: sanitize(task),
        exit: -1,
        redacted: 0,
        truncated: false,
        timed_out: false,
        stopped: false,
        cut: false,
        elapsed_ms: 0,
        refused: Some(sanitize(reason)),
        detached: false,
    }
}

/// What follows the refusals a report names when the run had others. In the words of both clients.
pub(crate) fn refused_more() -> String {
    format!("and others, past the first {REFUSALS_NAMED}")
}

/// Write one outcome in the response shape. A withheld stream is `-1`, distinct from an empty one
/// (`0`), so a caller can tell "the declaration hides this" from "the command printed nothing".
fn write_outcome(writer: &mut UnixStream, id: u64, outcome: &TaskOutcome) -> io::Result<()> {
    // The invocation's id, so a result can be matched against the line it leaves in the session's
    // log — one number, whichever verb you are looking at.
    writeln!(writer, "id {id}")?;
    writeln!(writer, "exit {}", outcome.exit)?;
    writeln!(writer, "redacted {}", outcome.redacted)?;
    writeln!(writer, "truncated {}", u8::from(outcome.truncated))?;
    writeln!(writer, "timed-out {}", u8::from(outcome.timed_out))?;
    writeln!(writer, "stopped {}", u8::from(outcome.stopped))?;
    writeln!(writer, "elapsed-ms {}", outcome.elapsed_ms)?;
    // The invocation's substitution nonce, when the section enabled it — out of band, which is the
    // whole point: a `${NAME@nonce}` in the *text* is only unforgeable because the nonce arrives
    // here, where the command that produced the text could not have seen it.
    if let Some(nonce) = &outcome.nonce {
        writeln!(writer, "nonce {nonce}")?;
    }
    // What `spawn` refused. One line per `execve`, because which program was refused is the whole
    // content of the report — a count would say "something you declared is missing" and leave the
    // caller to guess which. Two paths, caller first: what may run depends on who is running it, so
    // the target alone can send a reader to add an entry that is already there. The caller is
    // `-` when the policy decided by target alone, keeping the field count fixed, and the reader
    // splits on the first space: a caller whose own path carries one hands the rest of it to the
    // target. A path may hold a space, so that is this report's limit rather than a property of the
    // values, and what it costs is a misattributed line in a diagnostic — nothing reads these back
    // to decide anything.
    for refusal in &outcome.refused.named {
        let caller = match refusal.caller.is_empty() {
            true => "-",
            false => &refusal.caller,
        };
        writeln!(writer, "refused-exec {caller} {}", refusal.target)?;
    }
    if outcome.refused.more {
        writeln!(writer, "refused-more 1")?;
    }
    // Where the invocation left its artifacts, as the caller's own cage sees the path, with the size
    // so "it produced something" is visible without going to look.
    if let Some((path, bytes)) = &outcome.output {
        writeln!(writer, "output {bytes} {path}")?;
    }
    for (label, stream) in [("stdout", &outcome.stdout), ("stderr", &outcome.stderr)] {
        match stream {
            Some(bytes) => {
                writeln!(writer, "{label} {}", bytes.len())?;
                writer.write_all(bytes)?;
                writeln!(writer)?;
            }
            None => writeln!(writer, "{label} -1")?,
        }
    }
    writeln!(writer, "ok")
}

/// Serve one connection on the session's host-only socket: `STATUS`, `DETACH <name>`,
/// `RESULT <id>`, `INFO <id-or-name>`, `TAKES <name>`, `STOP <id>`, or `LOG` (optionally
/// `after=<seq>`).
///
/// All seven are here rather than on the crossing socket, and that placement *is* the access control:
/// this socket is never bound into a cage, so the in-cage client cannot express these verbs however
/// it is called. The reasons differ by verb and each matters. `LOG`: the recorded party does not get
/// to read the record. `STATUS`/`STOP`/`INFO`: ids are per session, so an in-cage caller reaching
/// them could see and end an invocation *another* caller started — the human at the terminal — and
/// nothing in the cage distinguishes the two, since a task plane has no per-caller identity.
///
/// `DETACH`/`RESULT`: a detached invocation is one nobody is waiting for, so putting its start
/// within reach of a cage would let a caller create invocations it cannot then see or end, and hold
/// several at once — which having to wait is what prevents.
///
/// The whole request is read under `first_request`, for the reason [`serve_cage`] gives and with
/// the same two halves: this socket has its own [`MAX_CONCURRENT_CONNS`] ceiling and its own thread
/// per connection, so without it a peer that connects and stays silent would hold a slot and a host
/// thread for the life of the session — and this is the socket `sbx task status` and
/// `sbx task stop` are answered on, so exhausting it takes away the only lever for ending a running
/// invocation.
///
/// The budget is a parameter rather than [`CAGE_FIRST_REQUEST`] read directly, for the same reason
/// [`serve_cage`] takes one: a test can prove a silent connection is given up on without waiting
/// out the real thirty seconds.
fn serve_host(
    stream: UnixStream,
    engine: &Arc<TaskEngine>,
    log: &Arc<TaskLog>,
    results: &Arc<TaskResults>,
    quota: &AtomicU64,
    first_request: std::time::Duration,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    // Set on `writer`, which reaches the same socket: `try_clone` dups the descriptor, and a
    // receive timeout belongs to the socket rather than to either descriptor naming it. The write
    // timeout goes with it — `LOG` and `RESULT` stream bodies, so a caller that stops reading
    // stalls this thread in `write` exactly as a silent one stalls it in `read`.
    writer.set_read_timeout(Some(first_request))?;
    writer.set_write_timeout(Some(first_request))?;
    // Over the whole request rather than its first line: `DETACH` is followed by its payloads, and
    // a budget lifted at the command line would move the wait one line down and no further.
    let mut reader =
        super::deadline::Deadlined::new(&mut reader, std::time::Instant::now() + first_request);
    let Some(command) = read_request_line(&mut reader)? else {
        return Ok(());
    };
    let command = command.trim_end();

    if command == "STATUS" {
        for row in engine.running() {
            writeln!(
                writer,
                "running {}\ttask={}\telapsed_ms={}\tpid={}\tstopping={}\tdetached={}",
                row.id,
                sanitize(&row.task),
                row.elapsed_ms,
                row.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                u8::from(row.stopping),
                u8::from(row.detached),
            )?;
        }
        return writeln!(writer, "ok");
    }

    if let Some(name) = command.strip_prefix("DETACH ") {
        return serve_detach(
            &mut reader,
            &mut writer,
            name.trim(),
            engine,
            log,
            results,
            quota,
        );
    }

    if let Some(rest) = command.strip_prefix("RESULT ") {
        let Ok(id) = rest.trim().parse::<u64>() else {
            return writeln!(writer, "err a result names an invocation id");
        };
        return serve_result(&mut writer, engine, log, results, id);
    }

    if let Some(rest) = command.strip_prefix("INFO ") {
        let target = rest.trim();
        // A live invocation answers with its state *and* its declaration; one that is over answers
        // with what the log kept plus the declaration it ran under, because "what was that" is the
        // same question a minute later.
        let fields = match target
            .parse::<u64>()
            .ok()
            .and_then(|id| engine.describe(id))
        {
            Some(fields) => Some(fields),
            None => finished_fields(engine, log, target),
        };
        let Some(fields) = fields else {
            return writeln!(writer, "err nothing here is called `{}`", sanitize(target));
        };
        for (key, value) in fields {
            // One line, like every value here, and longer than the others may be: it is the whole
            // of what was asked for, and no other verb gives the rest of a list cut short.
            let value = super::observe_feed::blank(&value);
            writeln!(
                writer,
                "field {key}\t{}",
                super::lens::cut(&value, FIELD_CHARS)
            )?;
        }
        return writeln!(writer, "ok");
    }

    if let Some(name) = command.strip_prefix("TAKES ") {
        let name = name.trim();
        let Some(task) = engine.task(name) else {
            return writeln!(writer, "err nothing here is called `{}`", sanitize(name));
        };
        for param in &task.params {
            writeln!(writer, "param {}", serde_json::to_string(param)?)?;
        }
        for name in &task.env_allow {
            writeln!(writer, "env {name}")?;
        }
        return writeln!(writer, "ok");
    }

    if let Some(rest) = command.strip_prefix("STOP ") {
        let Ok(id) = rest.trim().parse::<u64>() else {
            return writeln!(writer, "err a stop names an invocation id");
        };
        let line = match engine.stop(id) {
            super::task::StopOutcome::Stopped => format!("stopped {id}"),
            super::task::StopOutcome::Stopping => format!("stopping {id}"),
            // Not running now — but the log says whether it ever was, and "you are too late" and
            // "there is no such invocation" are different things to be told.
            super::task::StopOutcome::NotRunning if log.recorded(id) => format!("finished {id}"),
            super::task::StopOutcome::NotRunning => {
                return writeln!(writer, "err {NO_INVOCATION} {id}");
            }
        };
        writeln!(writer, "{line}")?;
        return writeln!(writer, "ok");
    }

    // `LOG` alone, or with the one cursor its client sends. A verb that merely begins `LOG` is not
    // this one, and a cursor that does not read is refused rather than taken for none at all, which
    // would answer a follow read with the whole log — the egress plane refuses the same.
    let mut words = command.split_whitespace();
    if words.next() != Some("LOG") {
        return writeln!(writer, "err unknown command");
    }
    let after = match words.collect::<Vec<_>>().as_slice() {
        [] => 0,
        [cursor] => match cursor.strip_prefix("after=").map(str::parse::<u64>) {
            Some(Ok(after)) => after,
            _ => return writeln!(writer, "err a log read takes one `after=<seq>` cursor"),
        },
        _ => return writeln!(writer, "err a log read takes one `after=<seq>` cursor"),
    };
    let (entries, dropped, head) = log.since(after);
    if dropped > 0 {
        writeln!(writer, "dropped={dropped}")?;
    }
    // The head goes out before the events, the way the observation lenses send theirs. It is the
    // cursor past the *last* event, so a reader takes it only from an answer that reached its `ok`
    // ([`super::reply`]); one that sees no `head=` at all is talking to a plane that predates this
    // and must not try to follow.
    writeln!(writer, "head={head}")?;
    for entry in &entries {
        writeln!(writer, "{}", entry.to_line())?;
    }
    writeln!(writer, "ok")
}

/// How long a reader of the plane waits on one read or one write before it gives up.
///
/// Every verb these readers send is answered at once but `STOP`, which waits up to
/// [`super::task::STOP_GRACE`] for the invocation to leave, so the bound sits well past that. The
/// plane is sbx's own supervisor: this is against one that is stuck — a session stopped by
/// `SIGSTOP`, or wedged — rather than one that is hostile, and a `sbx task` verb then says it got no
/// answer instead of waiting with it. `RUN` is not bounded by it: an invocation answers when its
/// command ends, as late as the task's own timeout.
const PLANE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const _: () = assert!(PLANE_IO_TIMEOUT.as_millis() > super::task::STOP_GRACE.as_millis());

/// Connect to one of the plane's sockets for a verb that executes nothing, with `timeout` on the
/// connect and on each read and write.
fn connect_bounded(socket: &Path, timeout: std::time::Duration) -> io::Result<UnixStream> {
    let stream = connect_to_send(socket, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    Ok(stream)
}

/// Connect to one of the plane's sockets with `timeout` on the connect and on the writes, and none
/// on the reads, which is what `RUN` waits by.
///
/// The connect is bounded because a plain one sleeps for as long as the listener's backlog is full
/// ([`super::broker::connect_unix_within`]), and a plane that stopped accepting never empties it.
fn connect_to_send(socket: &Path, timeout: std::time::Duration) -> io::Result<UnixStream> {
    let stream = super::broker::connect_unix_within(socket, timeout)?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Connect to a session's host-only socket ([`connect_bounded`]), refusing one whose server runs
/// outside this PID namespace ([`super::peer::check_server`]).
///
/// Every verb sent there is asked from the host, where its server is sbx's own supervisor, which
/// refuses a client outside its namespace in turn; the command line refuses those verbs inside a
/// cage. A socket a cage could put where a session's belongs, should a view of it ever be writable,
/// would otherwise be believed about what runs and what ran, and be handed the stop. The cage's
/// socket is checked the same way when it is reached from the host ([`client::Reach`]); reached
/// from inside the cage, through the socket the environment names, its server is outside the
/// cage's namespace by design.
fn connect_host(socket: &Path, timeout: std::time::Duration) -> io::Result<UnixStream> {
    let stream = connect_bounded(socket, timeout)?;
    super::peer::check_server(&stream)?;
    Ok(stream)
}

/// Ask a session's host-only socket one thing and read the whole answer.
fn ask_host(socket: &Path, command: &str) -> io::Result<Vec<String>> {
    let mut stream = connect_host(socket, PLANE_IO_TIMEOUT)?;
    writeln!(stream, "{command}")?;
    stream.flush()?;
    let mut text = String::new();
    BufReader::new(stream).read_to_string(&mut text)?;
    Ok(text.lines().map(str::to_string).collect())
}

/// Ask a session's host-only socket a verb that only reads, `timeout` given to it to answer, and
/// take its answer only once it is whole ([`super::reply`]): the lines before the closing `ok`, or a
/// cut answer as an error.
fn read_host_within(
    socket: &Path,
    command: &str,
    timeout: std::time::Duration,
) -> io::Result<Vec<String>> {
    let mut stream = connect_host(socket, timeout)?;
    writeln!(stream, "{command}")?;
    stream.flush()?;
    super::reply::answer(BufReader::new(stream)).collect()
}

/// The raw `LOG` reply, line by line — for the tests that assert on the **wire format itself**.
///
/// Not a reader for anything else. Every consumer of the log goes through [`read_entries`], which
/// parses with [`LogEntry::from_line`], the function [`LogEntry::to_line`] is round-tripped
/// against. A second hand-rolled reader is the drift that round-trip cannot catch: it does not fail
/// loudly, it drops entries or files them wrongly, in the record whose whole job is to miss nothing.
#[cfg(test)]
pub(crate) fn read_log(socket: &Path) -> io::Result<Vec<String>> {
    ask_host(socket, "LOG")
}

/// A number of the plane's answer. The plane writes each one itself, so one that does not read is a
/// plane that miscounted or an answer that is not the plane's, and a default in its place would
/// hand the caller a value nobody wrote.
fn number<T: std::str::FromStr>(key: &str, value: &str) -> io::Result<T> {
    value.parse().map_err(|_| malformed(key))
}

/// The error for a field of the answer that does not read as the plane writes it. The field is
/// named and its value is not: a value can be anything the answer carried.
fn malformed(key: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the task plane's answer has a malformed `{key}` line"),
    )
}

/// One read of the invocation log as parsed entries: what is past `after`, the head to come back
/// with, and how many fell out of the ring — in that order, which is not the order
/// [`TaskLog::since`] returns its three in. The two are read by different callers and the tuple a
/// reader binds is this one.
///
/// `after` is **append order**, never an invocation id (see [`TaskLog::since`]), and a caller only
/// ever gets one from a previous read — so a plane too old to send `head=` yields head `0` and is
/// simply never followed, rather than followed wrongly.
pub(crate) fn read_entries(
    socket: &Path,
    after: Option<u64>,
) -> io::Result<(Vec<LogEntry>, u64, u64)> {
    read_entries_within(socket, after, PLANE_IO_TIMEOUT)
}

/// [`read_entries`] with the session given `timeout` to answer, for a caller that must not wait as
/// long on a slow one.
pub(crate) fn read_entries_within(
    socket: &Path,
    after: Option<u64>,
    timeout: std::time::Duration,
) -> io::Result<(Vec<LogEntry>, u64, u64)> {
    let command = match after {
        Some(cursor) => format!("LOG after={cursor}"),
        None => "LOG".to_string(),
    };
    let lines = read_host_within(socket, &command, timeout)?;
    let mut entries = Vec::new();
    let mut dropped = 0;
    let mut head = 0;
    for line in &lines {
        // Absent, either one reads as `0`: the plane predates it. Present, it is what the plane
        // wrote, and one that does not read is an error rather than a `0` that would send a follow
        // read back to the start of the log or hide what the ring lost.
        if let Some(n) = line.strip_prefix("dropped=") {
            dropped = number("dropped", n)?;
        } else if let Some(n) = line.strip_prefix("head=") {
            head = number("head", n)?;
        } else if let Some(entry) = LogEntry::from_line(line) {
            entries.push(entry);
        }
    }
    Ok((entries, head, dropped))
}

/// One invocation running right now, as the host-side verb prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusRow {
    pub(crate) id: u64,
    pub(crate) fields: Vec<String>,
}

/// What a session is running right now.
pub(crate) fn read_status(socket: &Path) -> io::Result<Vec<StatusRow>> {
    read_status_within(socket, PLANE_IO_TIMEOUT)
}

/// [`read_status`] with the session given `timeout` to answer.
pub(crate) fn read_status_within(
    socket: &Path,
    timeout: std::time::Duration,
) -> io::Result<Vec<StatusRow>> {
    let lines = read_host_within(socket, "STATUS", timeout)?;
    // An `err` ends the answer before any row: read as a whole one, it would count a session that
    // refused as one running nothing.
    if let Some(err) = lines.iter().find(|l| l.starts_with("err ")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the session answered `{}`", super::sanitize(err)),
        ));
    }
    Ok(lines
        .iter()
        .filter_map(|line| {
            let rest = line.strip_prefix("running ")?;
            let mut fields = rest.split('\t').map(str::to_string);
            let id = fields.next()?.parse().ok()?;
            Some(StatusRow {
                id,
                fields: fields.collect(),
            })
        })
        .collect())
}

/// Everything one invocation (or one operation) has to say about itself, in reading order, or
/// `None` when the session answered that nothing there is called `target`.
///
/// The two failures are kept apart from that answer, because a caller tells a name that names
/// nothing from a session it could not ask: a session that could not be reached, and one whose
/// answer ended before its `ok`, which said nothing rather than an empty record.
pub(crate) fn read_info(socket: &Path, target: &str) -> io::Result<Option<Fields>> {
    read_info_within(socket, target, PLANE_IO_TIMEOUT)
}

/// What the plane says of one thing, each value under its key.
pub(crate) type Fields = Vec<(String, String)>;

/// [`read_info`] with the session given `timeout` to answer.
pub(crate) fn read_info_within(
    socket: &Path,
    target: &str,
    timeout: std::time::Duration,
) -> io::Result<Option<Fields>> {
    let lines = read_host_within(socket, &format!("INFO {target}"), timeout)?;
    if lines.iter().any(|l| l.starts_with("err ")) {
        return Ok(None);
    }
    Ok(Some(
        lines
            .iter()
            .filter_map(|l| l.strip_prefix("field "))
            .filter_map(|rest| rest.split_once('\t'))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    ))
}

/// What a caller may give one operation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Takes {
    /// Its parameters, in the order the inventory names them.
    pub(crate) params: Vec<TaskParam>,
    /// The variables its `env_allow` lists.
    pub(crate) env: Vec<String>,
}

/// What a caller may give the operation `name`, the session given `timeout` to answer. A session
/// that knows no such operation, or whose plane does not serve the question, is an error.
pub(crate) fn read_takes_within(
    socket: &Path,
    name: &str,
    timeout: std::time::Duration,
) -> io::Result<Takes> {
    let mut takes = Takes::default();
    for line in read_host_within(socket, &format!("TAKES {name}"), timeout)? {
        match line.split_once(' ') {
            Some(("param", param)) => {
                let param = serde_json::from_str(param).map_err(|_| malformed("param"))?;
                takes.params.push(param);
            }
            Some(("env", name)) => takes.env.push(name.to_string()),
            Some(("err", _)) => return Err(super::reply::refused(&line)),
            _ => {}
        }
    }
    Ok(takes)
}

/// What a stop achieved, as the plane reports it. The plane is the authority on this: it is the side
/// that waited to see whether the invocation actually ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StopReply {
    Stopped,
    Stopping,
    Finished,
    /// The session holds no invocation by that id: it never issued one, or its log has since let
    /// it go. Kept apart from [`Refused`](Self::Refused) because the caller answers it differently,
    /// as an id that names nothing rather than a stop that failed.
    Unknown,
    Refused(String),
}

/// How the plane says an id names no invocation it holds, on the stop and on the result. One
/// spelling, so the client that reads it apart from every other refusal cannot drift from the
/// server that writes it.
const NO_INVOCATION: &str = "no invocation";

/// Stop one invocation by id, host-side.
pub(crate) fn stop_invocation(socket: &Path, id: u64) -> io::Result<StopReply> {
    let lines = ask_host(socket, &format!("STOP {id}"))?;
    for line in &lines {
        if let Some(reason) = line.strip_prefix("err ") {
            if reason.starts_with(NO_INVOCATION) {
                return Ok(StopReply::Unknown);
            }
            return Ok(StopReply::Refused(reason.to_string()));
        }
        if line.starts_with("stopped ") {
            return Ok(StopReply::Stopped);
        }
        if line.starts_with("stopping ") {
            return Ok(StopReply::Stopping);
        }
        if line.starts_with("finished ") {
            return Ok(StopReply::Finished);
        }
    }
    // A connection that closed before saying anything is a plane that went away mid-answer; that is
    // not a stop, and reporting one would be inventing a result.
    Err(io::Error::other(
        "the task plane gave no answer to the stop",
    ))
}

/// The pids of the sessions currently offering declared operations, sorted — and, as a side effect,
/// the removal of the directories that no longer belong to one.
///
/// A directory is not evidence of a session. Nothing removes it when a session is killed rather than
/// closed, so an unvalidated listing accumulates: after a few crashed launches, naming a session
/// becomes a choice between pids that are all dead, and the caller has no way to tell which. This is
/// the same reason the session registry validates rather than trusts, and the fix is the same shape
/// — check, and prune what fails, so a crash heals itself at the next read.
///
/// The check is the `(pid, start_ticks)` pair, never the pid alone, because the kernel reuses pids
/// and a reused one would otherwise resurrect a dead session's directory.
///
/// The check and the removal run under the sweep lock ([`sweep_lock`]), which a session claiming
/// its directory holds too ([`claim_task_dir`]), so a directory found stale is not replaced by a
/// live one before it goes. A directory that does not exist yet is answered empty without being
/// created; one where the lock cannot be taken is listed without removing anything.
pub(crate) fn session_pids(data_dir: &Path) -> Vec<u32> {
    let root = tasks_dir(data_dir);
    if !root.is_dir() {
        return Vec::new();
    }
    let lock = sweep_lock(&root).ok();
    sweep_stale(&root, lock.is_some())
}

/// The live sessions under `root`, sorted, removing the directory of every one that is gone when
/// `prune` says so. The caller holds the sweep lock whenever `prune` is set.
fn sweep_stale(root: &Path, prune: bool) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let dir = root.join(pid.to_string());
        if plane_is_live(&dir, pid) {
            pids.push(pid);
        } else if prune {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    pids.sort_unstable();
    pids
}

/// Whether `dir` belongs to a session that is still running.
///
/// With a stamp, the answer is exact: the pid must still be the incarnation that wrote it. Without
/// one, the directory is either older than the stamp or is being created right now by a plane that
/// has not written it yet — so the weaker test applies, and a live pid is left alone. Erring toward
/// keeping is the safe direction: a directory kept one read too long is a stale row, while one
/// removed too early takes a running session's sockets with it.
fn plane_is_live(dir: &Path, pid: u32) -> bool {
    match std::fs::read_to_string(dir.join(INCARNATION))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        Some(stamped) => crate::session::incarnation_is_live(pid, stamped),
        None => crate::session::pid_is_live(pid),
    }
}

/// The in-cage (or host-side) client: one connection, one command.
pub(crate) mod client {
    use super::*;

    /// One task as the plane describes it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct TaskRow {
        pub(crate) name: String,
        pub(crate) fields: Vec<String>,
    }

    /// Where a client reaches the plane from, which decides whether it asks where the plane's
    /// server runs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Reach {
        /// A session resolved on this host. Its server is sbx's own supervisor, in this PID
        /// namespace, and one outside it is refused ([`super::super::peer::check_server`]), as on
        /// the host-only socket ([`super::connect_host`]): a socket a cage could put where a
        /// session's belongs would otherwise be handed the parameters and environment of a run.
        Host,
        /// The plane `$SBX_TASK_SOCKET` names, from inside a cage. Its server is the supervisor,
        /// outside the cage's namespace by design, so nothing is asked of it.
        Environment,
    }

    impl Reach {
        /// Refuse `stream` when this reach expects its server in this PID namespace and it is not.
        fn check(self, stream: &UnixStream) -> io::Result<()> {
            match self {
                Reach::Host => super::super::peer::check_server(stream),
                Reach::Environment => Ok(()),
            }
        }
    }

    /// Ask the plane for its task inventory.
    pub(crate) fn list(socket: &Path, reach: Reach) -> io::Result<Vec<TaskRow>> {
        list_within(socket, reach, PLANE_IO_TIMEOUT)
    }

    /// [`list`] with the session given `timeout` to answer.
    pub(crate) fn list_within(
        socket: &Path,
        reach: Reach,
        timeout: std::time::Duration,
    ) -> io::Result<Vec<TaskRow>> {
        let lines = exchange(socket, reach, "LIST", timeout)?;
        Ok(lines
            .iter()
            .filter_map(|l| l.strip_prefix("task "))
            .map(|rest| {
                let mut parts = rest.split('\t');
                TaskRow {
                    name: parts.next().unwrap_or_default().to_string(),
                    fields: parts.map(str::to_string).collect(),
                }
            })
            .collect())
    }

    /// Ask the plane for the credential inventory — names and descriptions, never values.
    pub(crate) fn secrets(socket: &Path, reach: Reach) -> io::Result<Vec<String>> {
        secrets_within(socket, reach, PLANE_IO_TIMEOUT)
    }

    /// [`secrets`] with the session given `timeout` to answer.
    pub(crate) fn secrets_within(
        socket: &Path,
        reach: Reach,
        timeout: std::time::Duration,
    ) -> io::Result<Vec<String>> {
        let lines = exchange(socket, reach, "SECRETS", timeout)?;
        Ok(lines
            .iter()
            .filter_map(|l| l.strip_prefix("secret ").map(str::to_string))
            .collect())
    }

    /// Invoke a task and parse the structured result.
    pub(crate) fn run(
        socket: &Path,
        reach: Reach,
        name: &str,
        params: &BTreeMap<String, String>,
        env: &BTreeMap<String, String>,
    ) -> io::Result<RunResult> {
        let stream = super::connect_to_send(socket, PLANE_IO_TIMEOUT)?;
        reach.check(&stream)?;
        invoke(stream, "RUN", name, params, env)
    }

    /// Start a task without waiting for it: the answer carries the invocation's id and nothing else.
    ///
    /// A different socket from [`run`] — the session's host-only one — which is what keeps a cage from
    /// starting an invocation it could then neither watch nor stop. Its server is checked, as every
    /// host-only one is ([`super::connect_host`]).
    pub(crate) fn run_detached(
        socket: &Path,
        name: &str,
        params: &BTreeMap<String, String>,
        env: &BTreeMap<String, String>,
    ) -> io::Result<RunResult> {
        let stream = super::connect_host(socket, PLANE_IO_TIMEOUT)?;
        invoke(stream, "DETACH", name, params, env)
    }

    /// Send one invocation request over `stream`, which the caller connected, and parse the answer.
    /// `RUN` and `DETACH` differ in the verb, in the socket they are sent to, and in how much of
    /// the answer is filled in — not in their framing.
    ///
    /// A plane that refuses a request before reading all of it (a verb that socket does not serve,
    /// a request over its ceiling) answers and closes with the rest unread. Its answer is waiting
    /// to be read by then, and it is the reason the caller needs. The rest of the request can meet
    /// the closed socket, as a broken pipe, or as a reset when the close came during a write that
    /// had sent nothing yet, and neither names a reason: the answer is read, and the write's error
    /// stands only when there is none. Whether or not the write failed, the read can then end on a
    /// reset rather than an end of stream (`ECONNRESET`, which the kernel reports when the peer
    /// closed with part of the request unread), after the answer, which stays read; once the write
    /// has failed, it can end on an end of stream instead. A reset is read as that end: an answer
    /// it cut short is still refused by [`parse_run`], which wants its `err` or `ok`.
    ///
    /// An error once the plane read the whole request is marked as such, and [`may_have_run`] reads
    /// the mark: the plane starts an invocation as soon as it reads the request's `run` line, so a
    /// failure after that leaves the operation's fate unknown, where a failed connect, or a request
    /// part of which never reached the plane, leaves it never started.
    fn invoke(
        mut stream: UnixStream,
        verb: &str,
        name: &str,
        params: &BTreeMap<String, String>,
        env: &BTreeMap<String, String>,
    ) -> io::Result<RunResult> {
        let unsent = match send_invocation(&mut stream, verb, name, params, env) {
            Ok(()) => None,
            Err(unsent)
                if matches!(
                    unsent.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                Some(unsent)
            }
            Err(unsent) => return Err(unsent),
        };
        let mut raw = Vec::new();
        let read = BufReader::new(stream).read_to_end(&mut raw);
        // The `run` line is the request's last, so the plane read it exactly when no part of the
        // request met a closed socket and the read did not end on a reset, which the kernel reports
        // when the peer closed with part of the request unread. Neither test stands for the other:
        // a write that failed can leave the read an end of stream, and a request written whole can
        // still be left unread.
        let read_whole = unsent.is_none()
            && !read
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset);
        let answer = match (read, unsent) {
            (_, Some(unsent)) if raw.is_empty() => Err(unsent),
            (Err(failed), _)
                if failed.kind() != io::ErrorKind::ConnectionReset || raw.is_empty() =>
            {
                Err(failed)
            }
            _ => parse_run(&raw),
        };
        answer.map_err(|e| match read_whole {
            true => io::Error::new(e.kind(), ReadWhole(e)),
            false => e,
        })
    }

    /// The cause an [`invoke`] error carries when the plane had read the whole request. It keeps
    /// the kind and the words of the failure it wraps.
    #[derive(Debug)]
    struct ReadWhole(io::Error);

    impl std::fmt::Display for ReadWhole {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fmt(f)
        }
    }

    impl std::error::Error for ReadWhole {}

    /// Whether `e`, an error of [`run`] or [`run_detached`], came once the plane had read the whole
    /// request: the operation it asked for may have run, and saying the plane could not be reached
    /// would invite running it again.
    pub(crate) fn may_have_run(e: &io::Error) -> bool {
        e.get_ref().is_some_and(|cause| cause.is::<ReadWhole>())
    }

    /// Write [`invoke`]'s request: the verb line, each length-prefixed `param` and `env` payload,
    /// and the `run` terminator.
    fn send_invocation(
        stream: &mut UnixStream,
        verb: &str,
        name: &str,
        params: &BTreeMap<String, String>,
        env: &BTreeMap<String, String>,
    ) -> io::Result<()> {
        writeln!(stream, "{verb} {name}")?;
        for (kind, map) in [("param", params), ("env", env)] {
            for (key, value) in map {
                writeln!(stream, "{kind} {key} {}", value.len())?;
                stream.write_all(value.as_bytes())?;
                writeln!(stream)?;
            }
        }
        writeln!(stream, "run")?;
        stream.flush()
    }

    /// Collect what a detached invocation produced, in the same shape [`run`] returns.
    pub(crate) fn result(socket: &Path, id: u64) -> io::Result<RunResult> {
        result_within(socket, id, PLANE_IO_TIMEOUT)
    }

    /// [`result`] with the session given `timeout` to answer.
    pub(crate) fn result_within(
        socket: &Path,
        id: u64,
        timeout: std::time::Duration,
    ) -> io::Result<RunResult> {
        let mut stream = connect_host(socket, timeout)?;
        writeln!(stream, "RESULT {id}")?;
        stream.flush()?;
        let mut raw = Vec::new();
        BufReader::new(stream).read_to_end(&mut raw)?;
        parse_run(&raw)
    }

    /// A parsed invocation result.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub(crate) struct RunResult {
        /// The invocation's id — the number its line in `sbx task logs` carries, and the one
        /// `sbx task stop` would have taken while it ran.
        pub(crate) id: u64,
        pub(crate) exit: i32,
        /// The command's stdout as it wrote it, credentials substituted; `None` when hidden. Bytes
        /// rather than text, which the command's output need not be.
        pub(crate) stdout: Option<Vec<u8>>,
        /// The command's stderr, on the same terms.
        pub(crate) stderr: Option<Vec<u8>>,
        pub(crate) redacted: usize,
        pub(crate) truncated: bool,
        pub(crate) timed_out: bool,
        /// Whether `sbx task stop` ended it, or its caller going away.
        pub(crate) stopped: bool,
        pub(crate) elapsed_ms: u64,
        /// This invocation's substitution nonce, when the section enabled it — the out-of-band half
        /// of an unforgeable `${NAME@nonce}` placeholder.
        pub(crate) nonce: Option<String>,
        /// The refusal message when the plane answered `err …`.
        pub(crate) error: Option<String>,
        /// The `execve`s `spawn` refused during the invocation, each as the program that reached and
        /// the program it reached for. Carried because the refusal is invisible in the result
        /// otherwise — the refused program decides whether to mention it.
        pub(crate) refused: crate::sandbox::proc_enforce::Refused,
        /// Where the invocation left its artifacts, and how many bytes.
        pub(crate) output: Option<(String, u64)>,
    }

    /// Parse a `RUN`, `DETACH` or `RESULT` response. The length-prefixed streams are read by byte count, so a payload
    /// containing the protocol's own keywords cannot be mistaken for a header line.
    ///
    /// An answer ends on its `err …` line or on its closing `ok`; one that ends on neither is an
    /// [`io::ErrorKind::UnexpectedEof`] error. Read as whole, an answer the plane never finished —
    /// it died before writing, or mid-way — carried the defaults of every line it did not reach,
    /// and `exit` defaults to `0`: the command read as one that ran and succeeded.
    pub(crate) fn parse_run(raw: &[u8]) -> io::Result<RunResult> {
        let mut out = RunResult::default();
        let mut rest = raw;
        while !rest.is_empty() {
            let (line, tail) = split_line(rest);
            rest = tail;
            let line = String::from_utf8_lossy(line).into_owned();
            if let Some(msg) = line.strip_prefix("err ") {
                out.error = Some(msg.to_string());
                return Ok(out);
            }
            // The streams are taken by their declared length below, never read as lines, so an `ok`
            // the command printed cannot end the answer here.
            if line == "ok" {
                return Ok(out);
            }
            let Some((key, value)) = line.split_once(' ') else {
                continue;
            };
            match key {
                "id" => out.id = number(key, value)?,
                "exit" => out.exit = number(key, value)?,
                "redacted" => out.redacted = number(key, value)?,
                "truncated" => out.truncated = flag(key, value)?,
                "timed-out" => out.timed_out = flag(key, value)?,
                "stopped" => out.stopped = flag(key, value)?,
                "elapsed-ms" => out.elapsed_ms = number(key, value)?,
                "nonce" => out.nonce = Some(value.to_string()),
                "refused-exec" => {
                    let (caller, target) = value.split_once(' ').unwrap_or(("-", value));
                    out.refused
                        .named
                        .push(crate::sandbox::proc_enforce::Refusal {
                            caller: match caller {
                                "-" => String::new(),
                                named => named.to_string(),
                            },
                            target: target.to_string(),
                        });
                }
                "refused-more" => out.refused.more = flag(key, value)?,
                "output" => {
                    let (bytes, path) = value.split_once(' ').ok_or_else(|| malformed(key))?;
                    out.output = Some((path.to_string(), number(key, bytes)?));
                }
                "stdout" | "stderr" => {
                    // `-1` is the one length that is not one: the declaration hides this stream.
                    // Any other that does not read is an error rather than a hidden stream, whose
                    // bytes would then be read as header lines of the answer.
                    if value == "-1" {
                        continue;
                    }
                    let len: usize = number(key, value)?;
                    // A declared length longer than what arrived is an error, not a shorter
                    // stream. The whole answer is already in hand (`read_to_end`), so this is a
                    // plane that died mid-write or miscounted, and the two are indistinguishable
                    // from here. Taking what there is would hand the caller a partial output that
                    // reads exactly like a complete one — the ambiguity the length prefix and the
                    // `truncated` flag exist to keep apart, and the same short payload the server
                    // side of this protocol refuses outright (`read_exact` in `read_payloads`).
                    if len > rest.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "the task plane declared {len} bytes of {key} and sent {}",
                                rest.len()
                            ),
                        ));
                    }
                    let stream = rest[..len].to_vec();
                    rest = &rest[len..];
                    if rest.first() == Some(&b'\n') {
                        rest = &rest[1..];
                    }
                    if key == "stdout" {
                        out.stdout = Some(stream);
                    } else {
                        out.stderr = Some(stream);
                    }
                }
                _ => {}
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the task plane's answer ended before its closing `ok`",
        ))
    }

    /// A flag of the plane's answer, which the plane writes as `0` or `1`.
    fn flag(key: &str, value: &str) -> io::Result<bool> {
        match value {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(malformed(key)),
        }
    }

    /// Split off one `\n`-terminated line, returning it without the newline.
    fn split_line(buf: &[u8]) -> (&[u8], &[u8]) {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (&buf[..i], &buf[i + 1..]),
            None => (buf, &[][..]),
        }
    }

    /// Send a payload-free command and return its response lines (without the trailing `ok`), an
    /// answer cut before that `ok` being an error ([`crate::sandbox::reply`]).
    fn exchange(
        socket: &Path,
        reach: Reach,
        command: &str,
        timeout: std::time::Duration,
    ) -> io::Result<Vec<String>> {
        let mut stream = connect_bounded(socket, timeout)?;
        reach.check(&stream)?;
        writeln!(stream, "{command}")?;
        stream.flush()?;
        let lines: Vec<String> =
            crate::sandbox::reply::answer(BufReader::new(stream)).collect::<io::Result<_>>()?;
        if let Some(err) = lines.iter().find_map(|l| l.strip_prefix("err ")) {
            return Err(io::Error::other(err.to_string()));
        }
        Ok(lines)
    }
}

// Reached from the CLI's tests, which drive `sbx task` against a plane this module stands up.
#[cfg(test)]
pub(crate) mod tests;

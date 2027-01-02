//! Per-host egress decision counters: how often each destination an agent reached was allowed,
//! denied by a rule, or stopped by a security guard. The proxy ([`super::proxy`]) records one
//! outcome per request into an [`EgressStats`]; a host-side `sbx net stats` aggregates the
//! per-session files back into a project view.
//!
//! Design notes:
//! - **One outcome per request.** A request is counted exactly once — `allow` when it egressed,
//!   `deny` when a rule (or an `ask` decision) refused it, `blocked` when a security guard fired
//!   (SSRF, an outbound-secret tripwire, a domain-fronting host mismatch). Protocol/transport
//!   failures (a malformed request, a DNS or upstream error) are not a policy verdict and are not
//!   counted, so the numbers mean "what the policy did", not "what the network did".
//! - **Flush per decision, not on exit.** A long-running agent session most often ends by being
//!   killed (`sbx session stop` sends SIGTERM→SIGKILL), and a Rust `Drop` does not run on a signal — so a
//!   flush-on-drop would silently persist nothing for exactly the sessions worth auditing. Each
//!   recorded decision rewrites the session file atomically, so the file is current as of the last
//!   completed request regardless of how the session dies.
//! - **Bounded in destinations.** That per-decision rewrite is only affordable because the file is
//!   small, and it is only small because the number of rows is capped ([`MAX_HOSTS`]). The key is
//!   the destination the caller in the cage chose, reached before any policy decision permits
//!   anything, so uncapped it is the caller who decides how much the host rewrites per request.
//!   Destinations past the cap are folded into one counter rather than dropped ([`Tally::overflow`]),
//!   so the totals stay true.
//! - **One file per session, aggregated at read.** Files are keyed by this process *incarnation*
//!   (`stats-<pid>-<start-ticks>-<seq>`, the sequence separating the proxies one process stands
//!   up), so two sessions of the same project never contend on a write and
//!   a later process reusing the pid cannot clobber a prior session's still-wanted file; `sbx net
//!   stats` sums every session file whose embedded `project=` header matches the project the user
//!   stands in. The project key
//!   is the canonical path [`super::binds::project_identity`] derives, spelled by
//!   [`project_key`] on the write and read sides alike, so a launch's record and a later read
//!   cannot drift apart, and a project whose path is not text records nothing.
//! - **Finished sessions are folded together.** One file per session is right while a session runs
//!   and wrong once it has ended: nothing ever reads a *single* session's counters — every consumer
//!   sums them — so keeping one file per session forever is an unbounded directory holding data
//!   that is only ever added up. [`compact`] folds the finished ones into a single file per
//!   project+app, which keeps every count and bounds the files. A running session's file is never
//!   touched, since it is still being written.

use crate::sandbox::locks::locked;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Which bucket a recorded request falls into — one per request (see the module note).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum StatKind {
    /// The request egressed (the policy permitted it and it was forwarded).
    Allow,
    /// A rule — or a live `ask` decision / timeout — refused it.
    Deny,
    /// A security guard stopped it: SSRF (a private/metadata address), an outbound-secret leak, or
    /// a domain-fronting host mismatch.
    Blocked,
}

/// The three counters for one destination host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) allow: u64,
    pub(crate) deny: u64,
    pub(crate) blocked: u64,
}

impl Counts {
    /// The total across the three buckets — the natural sort key for the listing (busiest first).
    pub(crate) fn total(&self) -> u64 {
        self.allow + self.deny + self.blocked
    }

    fn bump(&mut self, kind: StatKind) {
        match kind {
            StatKind::Allow => self.allow += 1,
            StatKind::Deny => self.deny += 1,
            StatKind::Blocked => self.blocked += 1,
        }
    }

    fn add(&mut self, other: &Counts) {
        self.allow += other.allow;
        self.deny += other.deny;
        self.blocked += other.blocked;
    }
}

/// The most destinations one set of counters keeps a row for.
///
/// The key is the destination host, which the caller in the cage chooses and which reaches this
/// counter **before** any policy decision permits anything — a refused request is counted, and a
/// refused `http://` request is one plaintext line on a socket with no TLS, no DNS and no upstream
/// behind it. Uncapped, that is an in-cage caller setting the pace at which the host allocates and
/// rewrites a file, outside the cage's own memory ceiling; every other accumulation this proxy
/// exposes to a caller is bounded the same way (the leaf cache, the capture and log rings, the
/// notification queue, the splice and connection counts, the held-body budget, the pool).
///
/// Far above any real workload, which reaches a handful of hosts: this is the pathological case's
/// bound, not a budget anyone should meet. What lands past it is folded rather than dropped, so the
/// totals stay true — see [`Tally::overflow`].
const MAX_HOSTS: usize = 256;

/// How often at most the session file is rewritten while requests keep arriving.
///
/// The file is rewritten whole on every decision, which is what keeps it current no matter how a
/// session dies. At an ordinary request rate that is a few writes a second and the interval never
/// binds. Under a flood it is the difference between the caller in the cage choosing how fast the
/// host writes to storage and the host choosing: a refused request costs the caller one line on a
/// socket, and would cost the host a rewrite of every row it has ever recorded.
///
/// Short enough that a person reading `sbx net stats` beside a running session sees live numbers,
/// which is the property being traded against — see [`start_flusher`] for the other half of keeping
/// it.
const FLUSH_INTERVAL: Duration = Duration::from_millis(200);

/// A set of egress counters: a row per destination, plus everything folded past [`MAX_HOSTS`].
///
/// The two travel together everywhere counters do — recorded, serialized, parsed, summed across
/// sessions, folded into a rollup — which is why they are one type rather than two values a caller
/// has to remember to carry in pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    /// One row per destination, up to [`MAX_HOSTS`] of them.
    pub(crate) hosts: BTreeMap<String, Counts>,
    /// Requests whose destination got no row of its own. Their counts are kept, so what
    /// `sbx net stats` adds up is still every request the proxy decided; *which* hosts they were is
    /// deliberately not remembered, since remembering is what the cap exists to stop.
    pub(crate) overflow: Counts,
    /// How many names the capture tap answered for this session.
    ///
    /// One number and not a row per name, deliberately: a name the cage asks for is a name the cage
    /// chose, so rows would let it spend the [`MAX_HOSTS`] budget on its own resolutions and leave
    /// none for the destinations the proxy actually decided about. The count answers what the
    /// register is for — whether this session resolved more names than its bounded live log can
    /// still be holding — and naming them is the live log's job, for as long as it has them.
    pub(crate) resolutions: u64,
    /// When each destination was first let out, in seconds since the epoch. One that `hosts` counts
    /// as let out and that has no date here was let out at a time nobody kept.
    pub(crate) first: BTreeMap<String, u64>,
}

/// The time, in seconds since the epoch.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// For how long after it was first let out a destination is told as new, in seconds.
pub(crate) const NEW_FOR: u64 = 24 * 60 * 60;

/// The line prefixes the session-file format reserves for its own lines: the two identity headers,
/// the folded counters, the resolutions and the dates. [`parse`] recognises a line by these, so a
/// destination whose name begins with one would write a row that reads back as that line instead of
/// as a counter row — see [`Tally::bump`], which is where a name that could spell one is refused a
/// row.
const RESERVED_PREFIXES: [&str; 5] = ["project=", "app=", "overflow=", "resolutions=", "first="];

impl Tally {
    /// Count one request for `host`, into its row when it has or gets one ([`Self::row`]) and into
    /// [`Self::overflow`] otherwise.
    ///
    /// The name is sanitised on the way in, so what the row is keyed by and what the file carries are
    /// the same string. A row is `host\tallow\tdeny\tblocked` on one line, and a host bearing a tab
    /// or a newline would write extra fields or an extra row — read back as counters for a
    /// destination nothing ever reached. Today the wire cannot deliver one: a request line is split
    /// on whitespace before its target is read, and an HTTP/2 `:authority` is re-checked against the
    /// CONNECT host it must equal. That is an invariant held three parsers away from here, by code
    /// with its own reasons to change; the format's own rule belongs to the format.
    ///
    /// The delimiters are not the format's only structure: a line is also claimed by its **prefix**
    /// ([`RESERVED_PREFIXES`]), and those survive sanitising because `=` is not a control character.
    /// A destination the cage names `project=…` is real — a CONNECT authority is not validated as a
    /// hostname, and a host-mismatch is counted against the name the client asked for — so it is
    /// refused a row of its own and folded like a destination past the cap: its requests are still
    /// counted, and nothing it can spell reaches the file as a line the reader would take for the
    /// session's identity.
    fn bump(&mut self, host: &str, kind: StatKind, now: u64) {
        let host = super::observe_feed::sanitize(host);
        // An **empty** name folds like a reserved prefix, and for the same reason: it is not a
        // destination, so it cannot have a row of its own. The refusal a connection meets before it
        // has said where it was going — the connection cap, decided on the accept loop — reports no
        // host at all, and a row keyed on nothing reaches `sbx net stats` as a destination the
        // session apparently talked to. Folded, the refusal is still counted and nothing claims it
        // had a name.
        let named = !host.is_empty() && !RESERVED_PREFIXES.iter().any(|p| host.starts_with(*p));
        match named
            .then(|| self.row(&host, kind == StatKind::Allow))
            .flatten()
        {
            Some(row) => {
                row.bump(kind);
                if kind == StatKind::Allow && row.allow == 1 {
                    self.first.insert(host, now);
                }
            }
            None => self.overflow.bump(kind),
        }
    }

    /// The row `host` counts into, or `None` when there is none left to give it.
    ///
    /// With every row taken, a host the policy let out (`allowed`) takes the place of one that was
    /// only ever refused, the least asked for of them, whose counts fold into [`Self::overflow`].
    /// The names refused are the caller's to make up, and 256 of them would otherwise leave the
    /// destinations really reached without a name, in every later session of the project once they
    /// are in its rollup. A host that was let out keeps its row for good, so the cap never turns one
    /// anonymous part-way through.
    fn row(&mut self, host: &str, allowed: bool) -> Option<&mut Counts> {
        if !self.hosts.contains_key(host) && self.hosts.len() >= MAX_HOSTS {
            if !allowed {
                return None;
            }
            let refused = self
                .hosts
                .iter()
                .filter(|(_, counts)| counts.allow == 0)
                .min_by_key(|(_, counts)| counts.total())
                .map(|(name, _)| name.clone())?;
            let counts = self.hosts.remove(&refused)?;
            self.overflow.add(&counts);
        }
        Some(self.hosts.entry(host.to_string()).or_default())
    }

    /// Add another tally into this one, host by host — summing across sessions, and folding session
    /// files into a rollup. A host beyond the cap folds here too, by the rule that gives out the rows
    /// ([`Self::row`]), so merging many sessions that each stayed under it cannot walk past it.
    pub(crate) fn merge(&mut self, other: &Tally) {
        for (host, c) in &other.hosts {
            let first = self.first_of(host, c, other.first.get(host).copied());
            match self.row(host, c.allow > 0) {
                Some(row) => {
                    row.add(c);
                    match first {
                        Some(at) => self.first.insert(host.clone(), at),
                        None => self.first.remove(host),
                    };
                }
                None => self.overflow.add(c),
            }
        }
        self.overflow.add(&other.overflow);
        self.resolutions += other.resolutions;
    }

    /// When `host` was first let out, by what this holds of it and by `counts`, which date it from
    /// `theirs`. The earliest date holds, and a time nobody kept is earlier than any.
    fn first_of(&self, host: &str, counts: &Counts, theirs: Option<u64>) -> Option<u64> {
        let mine = self.first.get(host).copied();
        let let_out = self.hosts.get(host).is_some_and(|counts| counts.allow > 0);
        match (let_out, counts.allow > 0) {
            (true, true) => mine.zip(theirs).map(|(mine, theirs)| mine.min(theirs)),
            (true, false) => mine,
            (false, true) => theirs,
            (false, false) => None,
        }
    }

    /// How many seconds before `now` the destination `host` was let out for the first time, when
    /// that is known. A date to come was written before the clock was put back, and tells nothing.
    pub(crate) fn first_way_out(&self, host: &str, now: u64) -> Option<u64> {
        now.checked_sub(*self.first.get(host)?)
    }

    /// Whether `host` was let out for the first time less than [`NEW_FOR`] before `now`.
    pub(crate) fn is_new(&self, host: &str, now: u64) -> bool {
        self.first_way_out(host, now)
            .is_some_and(|ago| ago < NEW_FOR)
    }

    /// Whether the new destinations stand out at `now`. Where every one let out is new, as in a
    /// project that has just begun, none does.
    pub(crate) fn tells_the_new(&self, now: u64) -> bool {
        let mut let_out = self.hosts.iter().filter(|(_, counts)| counts.allow > 0);
        !let_out.all(|(host, _)| self.is_new(host, now))
    }

    /// Whether nothing has been recorded at all — the "nothing recorded yet" case, which the
    /// overflow has to be part of or a tally holding only folded counts would read as empty.
    pub(crate) fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.overflow.total() == 0 && self.resolutions == 0
    }
}

/// One session's live counters plus the metadata that lets a reader attribute them to a project.
/// Shared (via `Arc`) across the proxy's per-connection threads; each [`record`](EgressStats::record)
/// updates the in-memory map and rewrites the session file atomically.
pub(crate) struct EgressStats {
    /// The session file this flushes to (`<data>/egress/stats-<pid>-<start-ticks>-<seq>`).
    path: PathBuf,
    /// The canonical project path (the `project=` header), for read-side attribution.
    project: String,
    /// The app name when this is an `sbx app <name>` launch (the `app=` header), else `None`.
    app: Option<String>,
    /// A monotonic counter giving each flush a unique temp filename, so concurrent flushes from
    /// different connection threads never collide on the temp before the atomic rename.
    tmp_seq: AtomicU64,
    /// When this set of counters was created, the origin [`Self::next_flush_ms`] is measured from.
    started: Instant,
    /// Milliseconds since [`Self::started`] at which the next write is allowed. Read and written
    /// only under `inner`, which is what serialises it.
    next_flush_ms: AtomicU64,
    /// Whether a decision has been recorded that no write has yet persisted — what
    /// [`start_flusher`] looks at, so the tail of a burst is not left in memory once the traffic
    /// that produced it stops.
    pending: AtomicBool,
    /// Whether the session file can be written at all — see [`identity_is_recordable`]. Settled once,
    /// at construction, from the two header values; `false` keeps the counters in memory and writes
    /// nothing.
    recordable: bool,
    inner: Mutex<Tally>,
    /// How many snapshots have been taken for writing, so each carries its place in the order the
    /// counters reached it. Bumped only under `inner`, alongside the clone.
    snapshots: AtomicU64,
    /// The place of the snapshot last written to the file. Writes run outside `inner`, so two can
    /// overlap and land in either order; one older than what the file already holds is dropped
    /// rather than written over it.
    written: Mutex<u64>,
}

/// The key a session file is filed under for the project at `canonical`, or `None` when its path
/// is not UTF-8 text.
///
/// The `project=` header is text, and every reader reads it as text, so a path that is not text
/// has no faithful spelling there. Its lossy rendering is not one: two projects whose paths differ
/// only in such bytes render alike, and a key built on it hands one project the other's counters
/// and records, and its `--reset` the other's files. Such a project records nothing, the outcome
/// [`identity_is_recordable`] gives a name the header cannot carry, and a reader standing in it
/// matches nothing. The one derivation for every writer and reader of the header, the egress
/// counters and the lens records alike.
pub(crate) fn project_key(canonical: &Path) -> Option<&str> {
    canonical.to_str()
}

/// Whether a session file can carry this identity.
///
/// Shared with [`super::lens::Recorder`], whose record files open with the same two header lines
/// and are attributed the same way. One definition, because the rule is a property of the header
/// format rather than of what the file below it counts.
///
/// The two header lines are `project=<path>` and `app=<name>`, each read back as everything after
/// the `=` to the end of the line. A line break in either does two things, neither of them loud: the
/// value comes back truncated, so the session's counters answer to a project nobody will ask about;
/// and what follows the break is read as a further line, so a directory named to spell one hands
/// `sbx net stats` a `project=` of its choosing and takes another project's totals. A trailing `\r`
/// is quieter still — `lines()` drops it, and the identity simply stops matching the one the reader
/// derives from the same directory.
///
/// Sanitising is not open to this field the way it is to a host row: these are **matching keys**,
/// compared for equality against an identity `sbx net stats` derives independently from a cwd, so a
/// value that changed shape here would either stop matching or, worse, start matching a second
/// project that normalised to the same string. A name the format cannot carry therefore records no
/// stats at all — the same outcome a project that cannot be canonicalised already gets, and for the
/// same reason: counters are worth having, never worth a wrong answer.
pub(crate) fn identity_is_recordable(project: &str, app: Option<&str>) -> bool {
    let carries_break = |s: &str| s.contains('\n') || s.contains('\r');
    !carries_break(project) && !app.is_some_and(carries_break)
}

impl EgressStats {
    /// The counters of a session of the project at `project`, its canonical path, filed under that
    /// path's key ([`project_key`]); a session whose identity the header cannot carry counts in
    /// memory and writes nothing.
    pub(crate) fn new(path: PathBuf, project: &Path, app: Option<String>) -> Self {
        let key = project_key(project);
        EgressStats {
            recordable: key.is_some_and(|key| identity_is_recordable(key, app.as_deref())),
            path,
            project: key.unwrap_or_default().to_string(),
            app,
            tmp_seq: AtomicU64::new(0),
            started: Instant::now(),
            // Zero, so the first decision of a session writes its file at once rather than after an
            // interval in which `sbx net stats` would have nothing to read.
            next_flush_ms: AtomicU64::new(0),
            pending: AtomicBool::new(false),
            inner: Mutex::new(Tally::default()),
            snapshots: AtomicU64::new(0),
            written: Mutex::new(0),
        }
    }

    /// Record one request's outcome for `host` and flush the session file.
    pub(crate) fn record(&self, host: &str, kind: StatKind) {
        self.mutate(|tally| tally.bump(host, kind, now()));
    }

    /// Record one name the capture tap answered. No host and no [`StatKind`]: a resolution is not a
    /// decision and gets no row, so it shares [`Self::record`]'s debounce and flush but not its
    /// taxonomy.
    pub(crate) fn record_resolution(&self) {
        self.mutate(|tally| tally.resolutions += 1);
    }

    /// Apply `change` to the tally and flush the session file — the terms both recorders share.
    ///
    /// The flush is best-effort: a write error must never break egress, so it is dropped (the next
    /// record rewrites the file anyway). The snapshot is taken under the lock and written outside
    /// it, so a burst of concurrent records does not serialise on counting. Two writes can then
    /// overlap, a record's and the flusher's, and the older snapshot's rename could land last; each
    /// snapshot carries its place ([`Self::snapshot_for_writing`]), and [`Self::flush`] drops one
    /// older than what the file holds, so the file never steps back to fewer counts than it had.
    fn mutate(&self, change: impl FnOnce(&mut Tally)) {
        let snapshot = {
            let mut tally = locked(&self.inner);
            change(&mut tally);
            if !self.due_to_write() {
                self.pending.store(true, Ordering::Relaxed);
                return;
            }
            // Cleared before the snapshot is taken and under the same lock, so a decision recorded
            // after this one cannot have its flag cleared by this write.
            self.pending.store(false, Ordering::Relaxed);
            self.snapshot_for_writing(&tally)
        };
        let _ = self.flush(&snapshot);
    }

    /// `tally` cloned, with its place among the snapshots taken for writing. Called only under
    /// `inner`, which is what makes the order of the places the order of the counts.
    fn snapshot_for_writing(&self, tally: &Tally) -> (u64, Tally) {
        let place = self.snapshots.fetch_add(1, Ordering::Relaxed) + 1;
        (place, tally.clone())
    }

    /// Whether enough time has passed since the last write to take another. Called only under
    /// `inner`, which is what makes the read-then-write of the deadline sound.
    fn due_to_write(&self) -> bool {
        let now = self.started.elapsed().as_millis() as u64;
        if now < self.next_flush_ms.load(Ordering::Relaxed) {
            return false;
        }
        self.next_flush_ms
            .store(now + FLUSH_INTERVAL.as_millis() as u64, Ordering::Relaxed);
        true
    }

    /// Write out whatever the interval left behind, if anything. The trailing half of the debounce:
    /// without it the decisions of the last interval before a session goes quiet would sit in memory
    /// for as long as the silence lasts, and a reader would be told a number that stops short of
    /// what the proxy decided.
    fn flush_pending(&self) {
        let snapshot = {
            let tally = locked(&self.inner);
            if !self.pending.swap(false, Ordering::Relaxed) {
                return;
            }
            self.snapshot_for_writing(&tally)
        };
        let _ = self.flush(&snapshot);
    }

    /// Write the current counters out, a final tidy for a graceful exit (the per-decision flush
    /// already keeps the file current; this just guarantees the last state is on disk).
    pub(crate) fn flush_final(&self) {
        let snapshot = {
            let tally = locked(&self.inner);
            self.pending.store(false, Ordering::Relaxed);
            self.snapshot_for_writing(&tally)
        };
        let _ = self.flush(&snapshot);
    }

    /// The current in-memory counters — lets a test assert which bucket a recorded request landed in
    /// without round-tripping through the file.
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> BTreeMap<String, Counts> {
        locked(&self.inner).hosts.clone()
    }

    /// Serialise a snapshot to the session file atomically (temp + rename), so a reader never sees a
    /// torn file and a crash mid-write leaves the prior good file in place.
    ///
    /// `(place, tally)` is what [`Self::snapshot_for_writing`] took. The write runs under `written`,
    /// and one whose place is not past the last written is dropped: an older snapshot reaching the
    /// rename after a newer one would leave the file holding fewer counts than it had, with nothing
    /// pending to correct it until the next decision, which a session gone quiet never makes.
    fn flush(&self, (place, tally): &(u64, Tally)) -> io::Result<()> {
        // Nothing is written for an identity the file cannot carry: the counters stay in memory for
        // the session and are simply not persisted (see [`identity_is_recordable`]).
        if !self.recordable {
            return Ok(());
        }
        let mut written = locked(&self.written);
        if *place <= *written {
            return Ok(());
        }
        let body = serialize(&self.project, self.app.as_deref(), tally);
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        write_stats_file(&self.path, &seq.to_string(), &body, false)?;
        *written = *place;
        Ok(())
    }
}

/// One session file read back: its project/app metadata and per-host counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionStats {
    pub(crate) project: String,
    pub(crate) app: Option<String>,
    pub(crate) tally: Tally,
}

/// The session-file body: `project=`/`app=` metadata lines, then one `host\tallow\tdeny\tblocked`
/// row per destination (host first; a host carries no tab, so the four fields are unambiguous), and a
/// `first=host\tseconds` line for each one whose first way out has a date. That date has a line of its
/// own rather than a fifth field, which would have the whole row skipped by a reader of four.
///
/// Both halves of that are held upstream rather than here, each where the value enters: a host is
/// sanitised — and kept clear of the format's own line prefixes — by [`Tally::bump`], and an
/// identity the header cannot carry writes no file at all ([`identity_is_recordable`]). This
/// function is therefore total over what reaches it.
fn serialize(project: &str, app: Option<&str>, tally: &Tally) -> String {
    let mut out = String::new();
    out.push_str(&format!("project={project}\n"));
    if let Some(app) = app {
        out.push_str(&format!("app={app}\n"));
    }
    for (host, c) in &tally.hosts {
        out.push_str(&format!("{host}\t{}\t{}\t{}\n", c.allow, c.deny, c.blocked));
    }
    // Written only when something was actually folded, which no real session comes to: a file with
    // this line is one worth a look.
    let o = &tally.overflow;
    if o.total() > 0 {
        out.push_str(&format!(
            "overflow={}\t{}\t{}\n",
            o.allow, o.deny, o.blocked
        ));
    }
    // Written on the same terms as the fold: a session whose tap answered nothing has nothing to say.
    if tally.resolutions > 0 {
        out.push_str(&format!("resolutions={}\n", tally.resolutions));
    }
    for (host, at) in &tally.first {
        out.push_str(&format!("first={host}\t{at}\n"));
    }
    out
}

/// Parse a session file's contents, or `None` if it carries no `project=` header (an unrelated or
/// truncated file). A malformed counter row is skipped, not fatal — a partially-written file still
/// yields the rows it can (self-healing).
///
/// **The identity is the first line that states it.** [`serialize`] writes both headers before any
/// row, so the first is always the real one; taking a later `project=`/`app=` line instead would let
/// anything further down the file rename the session — and what is further down is destination
/// names, which the caller in the cage chooses. Losing the whole session's counters to an
/// unqueryable identity is durable audit evasion, since this file is the only persistent record of
/// what the proxy decided. [`Tally::bump`] closes the same hole from the write side; this closes it
/// for every file, including one written before that rule existed.
fn parse(contents: &str) -> Option<SessionStats> {
    let mut project = None;
    let mut app = None;
    let mut tally = Tally::default();
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("project=") {
            if project.is_none() {
                project = Some(rest.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("app=") {
            if app.is_none() {
                app = Some(rest.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("overflow=") {
            // Read on the same terms as a counter row: three numbers, and a malformed one skipped
            // rather than fatal. Recognized by prefix like the two headers above; a destination that
            // could be mistaken for one never reaches this file with a row of its own, so a line
            // here is either the fold or damage, and damage is skipped.
            let mut f = rest.split('\t');
            let (Some(a), Some(d), Some(b), None) = (f.next(), f.next(), f.next(), f.next()) else {
                continue;
            };
            let (Ok(allow), Ok(deny), Ok(blocked)) = (a.parse(), d.parse(), b.parse()) else {
                continue;
            };
            tally.overflow.add(&Counts {
                allow,
                deny,
                blocked,
            });
        } else if let Some(rest) = line.strip_prefix("resolutions=") {
            // One number, and a malformed one skipped rather than fatal — the rule every other line
            // of this format follows. A destination that could spell this prefix is refused a row by
            // [`Tally::bump`], so a line here is either the tap's count or damage.
            let Ok(n) = rest.parse::<u64>() else {
                continue;
            };
            tally.resolutions += n;
        } else if let Some(rest) = line.strip_prefix("first=") {
            let Some((host, at)) = rest.split_once('\t') else {
                continue;
            };
            let Ok(at) = at.parse() else {
                continue;
            };
            tally.first.insert(host.to_string(), at);
        } else {
            let mut f = line.split('\t');
            // The trailing `None` holds this branch to the same shape as `overflow=` above: four
            // fields exactly. Without it a row carrying a fifth was accepted and the field silently
            // dropped, so a file the writer could never produce read back as counters rather than as
            // the damage it is.
            let (Some(host), Some(a), Some(d), Some(b), None) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            let (Ok(allow), Ok(deny), Ok(blocked)) = (a.parse(), d.parse(), b.parse()) else {
                continue;
            };
            tally.hosts.insert(
                host.to_string(),
                Counts {
                    allow,
                    deny,
                    blocked,
                },
            );
        }
    }
    // A date is about a row that was let out: one with none is damage.
    let let_out = |host: &str| tally.hosts.get(host).is_some_and(|row| row.allow > 0);
    tally.first.retain(|host, _| let_out(host));
    project.map(|project| SessionStats {
        project,
        app,
        tally,
    })
}

/// Start the trailing write for `stats`: a thread that persists whatever [`FLUSH_INTERVAL`] held
/// back, once the traffic that produced it stops.
///
/// It is what keeps the interval a rate limit rather than a change to what the file means. Without
/// it, a burst that ends inside an interval leaves its last decisions in memory, and a person
/// reading `sbx net stats` beside a session that has gone quiet is told a number that stops short of
/// what the proxy decided — for as long as the quiet lasts.
///
/// The thread holds a [`Weak`](std::sync::Weak), so it ends on its own once the launch lets go of
/// its counters. There is no stop flag, and so none to forget to set on a path that exits early.
///
/// A thread the host refuses is let go without a word: the counters are still written as decisions
/// are made and once more when the launch ends, so what is lost is how soon they read true.
pub(crate) fn start_flusher(stats: &Arc<EgressStats>) {
    let weak = Arc::downgrade(stats);
    let _ = std::thread::Builder::new().spawn(move || {
        loop {
            std::thread::sleep(FLUSH_INTERVAL);
            // The upgraded handle is dropped at the end of this arm, so holding it never keeps the
            // counters (and with them this thread) alive past the launch.
            match weak.upgrade() {
                Some(stats) => stats.flush_pending(),
                None => break,
            }
        }
    });
}

/// The prefix of a folded file: the summed counters of sessions that have ended, one per
/// project+app. It reads back as an ordinary session file — every consumer parses the body, never
/// the name — so folding changes what is on disk and nothing else.
const ROLLUP_PREFIX: &str = "stats-rollup.";

/// Whether the session that owns this file has ended, and so whether its counters may be folded.
///
/// A rollup is always foldable — folding again just re-sums it, which is how repeated passes stay at
/// one file rather than accumulating one per pass. A session file carries `<pid>-<ticks>`, so the
/// check is the exact incarnation pair rather than a bare pid: a reused pid must not make a dead
/// session's file look live and pin it forever.
///
/// Anything else — a name this does not recognise — is reported as still live, which keeps it. The
/// safe direction: a file kept costs nothing but space, while folding a file still being written
/// would lose the counters flushed after the read.
fn is_finished(name: &str) -> bool {
    if name.starts_with(ROLLUP_PREFIX) {
        return true;
    }
    let Some(rest) = name.strip_prefix("stats-") else {
        return false;
    };
    // The name is `<pid>-<ticks>` plus, since one process may stand up several proxies, a `-<seq>`
    // that is none of this check's business: the incarnation is the pair, and a file written by a
    // live process must be kept whichever of its proxies wrote it. Split rather than `split_once`,
    // so the sequence lands in a third field that is dropped instead of being parsed as part of the
    // ticks — which would fail, report the file as live, and keep it forever.
    let mut fields = rest.split('-');
    let (Some(pid), Some(ticks)) = (fields.next(), fields.next()) else {
        return false;
    };
    match (pid.parse::<u32>(), ticks.parse::<u64>()) {
        (Ok(pid), Ok(ticks)) => !crate::session::incarnation_is_live(pid, ticks),
        _ => false,
    }
}

/// The file a project+app's folded counters live in. Named from a hash of the pair because a
/// project key is a filesystem path — it carries separators, and it is unbounded in length.
fn rollup_name(project: &str, app: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(project.as_bytes());
    hasher.update([0u8]);
    hasher.update(app.unwrap_or("").as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{ROLLUP_PREFIX}{hex}")
}

/// The finished files of one project+app, each paired with the counters it holds.
///
/// A file at a time rather than one running sum, because the fold has to be able to name the
/// counters of an individual source: one that outlives its unlink is still on disk and still counted
/// by [`aggregate`], so it has to be left out of the rollup — and taking it back out of a sum is not
/// possible, since [`Tally::merge`] folds a host past [`MAX_HOSTS`] into [`Tally::overflow`] and no
/// subtraction undoes that.
type Group = Vec<(PathBuf, Tally)>;

/// The lock file whose `flock` serialises [`compact`] across processes.
///
/// A file **beside** the session files rather than one of them, and named outside their prefix: every
/// reader of this directory — [`session_files`], [`reset`], [`compact`] itself, and `sbx gc`'s
/// runtime sweep — selects on `stats-`, so nothing here ever reads, folds or removes it.
const COMPACT_LOCK: &str = ".compact.lock";

/// Take the fold lock without blocking, or `None` when another process holds it (or the directory
/// cannot carry the file). The handle is held only for its `Drop`: closing the fd releases the
/// `flock`.
///
/// Non-blocking on purpose. This runs on **every** launch, so waiting would put an unbounded stall
/// on the launch path for pure housekeeping; a process that cannot take the lock has nothing to do,
/// because the process holding it is doing exactly this work.
fn lock_compact(egress_dir: &Path) -> Option<std::fs::File> {
    take_compact_lock(egress_dir, libc::LOCK_EX | libc::LOCK_NB)
}

/// Take the fold lock, waiting for a fold that holds it, or `None` when the directory cannot carry
/// the lock at all. For [`reset`], which removes what a fold reads and rewrites, and which a user
/// ran on purpose: a fold is short, and waiting it out is what keeps its rollup from putting back
/// the counters the reset is removing.
fn wait_for_compact_lock(egress_dir: &Path) -> Option<std::fs::File> {
    take_compact_lock(egress_dir, libc::LOCK_EX)
}

/// The fold lock under `operation`, the `flock` flags that say whether to wait.
fn take_compact_lock(egress_dir: &Path, operation: libc::c_int) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(egress_dir.join(COMPACT_LOCK))
        .ok()?;
    // SAFETY: `flock` on a valid owned fd. With `LOCK_NB` it returns `EWOULDBLOCK` instead of
    // blocking when another open file description holds the lock. The fd lives in the returned
    // handle, so the lock is held until the caller drops it.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return None;
    }
    Some(file)
}

/// Fold the counters of every finished session into one file per project+app, and return the files
/// that were (or, in a dry run, would be) folded away.
///
/// Nothing reads a single session's counters, so a folded directory answers `sbx net stats` as the
/// unfolded one did, up to which refused destinations keep a name when the sessions hold more than
/// [`MAX_HOSTS`] between them. What it buys is a bound — a session per file, kept forever, is a
/// directory that only grows.
///
/// That equivalence holds only while one fold runs at a time. The body is a read-merge-write-unlink
/// over a directory every launch shares (`build()` folds on each one), and two concurrent folds
/// corrupt the rollup in either direction: one can read a session file, watch the other fold and
/// unlink it, then write a rollup that counts it twice; or it can miss a file the other has already
/// folded away and overwrite the rollup with a total that never held it. Both are written into the
/// rollup permanently and can only be cleared by `sbx net stats --reset`, which discards everything.
/// So the whole body runs under an exclusive [`lock_compact`], and a process that finds it held
/// simply does not fold.
///
/// Best-effort throughout. A session file that cannot be read or parsed is left where it is, and a
/// group whose rollup cannot be written keeps its sources: the counters are worth more than the
/// tidiness. So does a group whose rollup is there and cannot be read or parsed: written afresh, it
/// would hold this pass's sessions and none of those it had folded before. `sbx net stats` names
/// such a file ([`session_files`]).
///
/// The rollup is written *before* its sources are unlinked for that same reason — a pass that stops
/// in between leaves the counters in two places rather than none. What that ordering costs is a
/// source that survives its own unlink: it still answers for its counters, which the rollup has just
/// absorbed, so `sbx net stats` would count them twice and every later pass would fold the same file
/// in again. So the rollup is rewritten from what actually went away, leaving the survivor's
/// counters where the survivor still holds them.
pub(crate) fn compact(egress_dir: &Path, prune: bool) -> Vec<PathBuf> {
    compact_with(egress_dir, prune, &|path| std::fs::remove_file(path))
}

/// [`compact`] with the unlink injected, so the fold's behaviour around a source it cannot remove is
/// testable without a filesystem that refuses removals.
fn compact_with(
    egress_dir: &Path,
    prune: bool,
    remove: &dyn Fn(&Path) -> io::Result<()>,
) -> Vec<PathBuf> {
    // Held for the whole fold: the dry run takes it too, or it would report files a fold running
    // beside it is in the middle of removing.
    let Some(_lock) = lock_compact(egress_dir) else {
        return Vec::new();
    };
    fold(egress_dir, prune, remove)
}

/// The fold itself, for a caller that holds the lock ([`lock_compact`]).
fn fold(egress_dir: &Path, prune: bool, remove: &dyn Fn(&Path) -> io::Result<()>) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(egress_dir) else {
        return Vec::new();
    };
    // The files this pass may touch, by name alone — none of them read yet.
    let finished: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("stats-") && !name.contains(".tmp.") && is_finished(&name) {
                Some((name, entry.path()))
            } else {
                None
            }
        })
        .collect();
    // A fold with no session file left to fold is a no-op, and learning that costs names alone. A
    // rollup passes the filter above — it starts with `stats-`, and `is_finished` is true for it
    // unconditionally — so without this pre-pass every launch reads and parses every rollup in the
    // directory only to find each group already exactly its own file.
    if !finished
        .iter()
        .any(|(name, _)| !name.starts_with(ROLLUP_PREFIX))
    {
        return Vec::new();
    }
    // Group the finished files by the project+app they belong to, carrying their parsed counters.
    let mut groups: BTreeMap<(String, Option<String>), Group> = BTreeMap::new();
    let mut unread: Vec<PathBuf> = Vec::new();
    for (name, path) in finished {
        let session = match read_stats_file(&path) {
            Ok(session) => session,
            Err(e) => {
                // One taken away since it was listed leaves nothing to keep.
                if name.starts_with(ROLLUP_PREFIX) && e.kind() != io::ErrorKind::NotFound {
                    unread.push(path);
                }
                continue;
            }
        };
        groups
            .entry((session.project, session.app))
            .or_default()
            .push((path, session.tally));
    }

    let mut folded = Vec::new();
    for ((project, app), sources) in groups {
        let target = egress_dir.join(rollup_name(&project, app.as_deref()));
        if unread.contains(&target) {
            continue;
        }
        // A group that is already exactly its own rollup has nothing to fold; re-writing it every
        // pass would be churn for no change.
        if sources.len() == 1 && sources[0].0 == target {
            continue;
        }
        if !prune {
            folded.extend(
                sources
                    .into_iter()
                    .map(|(path, _)| path)
                    .filter(|path| *path != target),
            );
            continue;
        }
        let mut total = Tally::default();
        for (_, tally) in &sources {
            total.merge(tally);
        }
        if write_rollup(&target, &project, app.as_deref(), &total).is_err() {
            continue; // keep the sources: losing counters is worse than keeping files
        }
        // The rollup now carries every source, so any source still on disk is counted twice. Build
        // what the rollup may keep from the removals that actually happened: its own prior counters,
        // plus those of the files this pass took away.
        let mut kept = Tally::default();
        let mut survivors = false;
        for (path, tally) in sources {
            if path == target {
                kept.merge(&tally);
                continue;
            }
            // A file another process removed first counts as gone: a source that is not on disk
            // answers for nothing, so its counters belong in the rollup exactly like a source this
            // pass unlinked itself.
            let gone = match remove(&path) {
                Ok(()) => true,
                Err(err) => err.kind() == io::ErrorKind::NotFound,
            };
            if gone {
                kept.merge(&tally);
                folded.push(path);
            } else {
                survivors = true;
            }
        }
        if survivors {
            // Best-effort like every other write here. Should this one fail, the rollup keeps the
            // survivor's counters until a later pass rewrites it, and the overcount stays bounded at
            // that one copy: every pass puts the rollup back to what it actually took away.
            let _ = write_rollup(&target, &project, app.as_deref(), &kept);
        }
    }
    folded.sort();
    folded
}

/// Write a folded file atomically (temp + rename), so a reader never sees it half-written and an
/// interrupted fold leaves the sources still standing.
///
/// Durably, unlike a session's own flushes: the fold unlinks the sources once this returns, and
/// those counters then live nowhere else. Without the flush, a power loss could keep the rename
/// and the unlinks, which are metadata, and lose the rollup's bytes, so every count it had taken
/// over would be gone.
fn write_rollup(target: &Path, project: &str, app: Option<&str>, tally: &Tally) -> io::Result<()> {
    let body = serialize(project, app, tally);
    write_stats_file(target, &std::process::id().to_string(), &body, true)
}

/// Write one counters file atomically: an owner-only temp sibling named `<target>.tmp.<suffix>`,
/// then a rename over `target`, so a reader never sees a torn file and a crash mid-write leaves the
/// previous good one in place. On ANY failure — open, write (e.g. ENOSPC), or rename — the temp is
/// removed, so a failed write never leaks an orphan.
///
/// The `.tmp.` in that name is load-bearing: [`compact`], [`session_files`] and [`reset`] all skip
/// the intermediates by it, so a writer that spelled its temp differently would have its orphans
/// read back as session files. What the suffix carries is only what tells two writers apart — a
/// per-instance sequence number for the session flush, the pid for the fold.
///
/// `durable` flushes the file before the rename and the directory after it. A session's flush
/// passes `false`: it runs on the request path, and a lost write there is rewritten from memory by
/// the next one. The fold's rollup passes `true` ([`write_rollup`]).
fn write_stats_file(target: &Path, tmp_suffix: &str, body: &str, durable: bool) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = target.as_os_str().to_owned();
    tmp.push(format!(".tmp.{tmp_suffix}"));
    let tmp = PathBuf::from(tmp);
    // Owner-only: the counters live under the 0700 egress dir, but tighten the file too.
    let write = || -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        if durable {
            f.sync_all()?;
        }
        Ok(())
    };
    let result = write().and_then(|()| std::fs::rename(&tmp, target));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    } else if durable && let Some(dir) = target.parent() {
        crate::sandbox::atomicfile::sync_dir(dir);
    }
    result
}

/// Read one stats file. One that says no project is an error like one that cannot be read: whose
/// counters it holds is not known.
fn read_stats_file(path: &Path) -> io::Result<SessionStats> {
    parse(&std::fs::read_to_string(path)?).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "it does not say which project it counts for, and nothing sbx does repairs it (delete \
             it to do without it)",
        )
    })
}

/// The stat files, or the directory holding them, that a pass could not get through, each with why.
/// What such a file counts, and for which project, is not known, so a caller names it rather than
/// give a total, or a reset, as whole.
pub(crate) type Missed = Vec<(PathBuf, io::Error)>;

/// The session-stat files under an egress directory (`stats-*`, excluding the `.tmp.*` flush
/// intermediates) that are for `project` (and `app`, when given), each parsed, and what could not
/// be read ([`read_stats_file`]). An absent directory holds none, and a file gone since it was
/// listed was folded or reset beside this read.
fn session_files(
    egress_dir: &Path,
    project: &str,
    app: Option<&str>,
) -> (Vec<(PathBuf, SessionStats)>, Missed) {
    let (mut found, mut missed) = (Vec::new(), Missed::new());
    let mut miss = |path: PathBuf, e: io::Error| {
        if e.kind() != io::ErrorKind::NotFound {
            missed.push((path, e));
        }
    };
    let entries = match std::fs::read_dir(egress_dir) {
        Ok(entries) => Some(entries),
        Err(e) => {
            miss(egress_dir.to_path_buf(), e);
            None
        }
    };
    for entry in entries.into_iter().flatten() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                miss(egress_dir.to_path_buf(), e);
                continue;
            }
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // `stats-<pid>` only — never a `stats-<pid>.tmp.<n>` flush intermediate.
        if !name.starts_with("stats-") || name.contains(".tmp.") {
            continue;
        }
        let path = entry.path();
        match read_stats_file(&path) {
            Ok(session) => {
                let asked = app.is_none_or(|want| session.app.as_deref() == Some(want));
                if session.project == project && asked {
                    found.push((path, session));
                }
            }
            Err(e) => miss(path, e),
        }
    }
    (found, missed)
}

/// Aggregate every session file for `project` (and `app`, when given) into one host→counts map,
/// summing across sessions, with what could not be read. An absent directory or no matching file is
/// an empty map (a clean "nothing recorded yet").
pub(crate) fn aggregate(egress_dir: &Path, project: &str, app: Option<&str>) -> (Tally, Missed) {
    let (sessions, missed) = session_files(egress_dir, project, app);
    let mut total = Tally::default();
    for (_, session) in &sessions {
        total.merge(&session.tally);
    }
    (total, missed)
}

/// The apps `project` holds counters of, in the order of their names, as far as they can be read:
/// [`aggregate`] tells what cannot.
pub(crate) fn apps(egress_dir: &Path, project: &str) -> std::collections::BTreeSet<String> {
    by_app(egress_dir, project).into_keys().flatten().collect()
}

/// What [`aggregate`] sums for `project`, by the app its sessions ran, `None` for those that ran
/// none, as far as it can be read.
pub(crate) fn by_app(egress_dir: &Path, project: &str) -> BTreeMap<Option<String>, Tally> {
    let (sessions, _) = session_files(egress_dir, project, None);
    let mut apps = BTreeMap::<_, Tally>::new();
    for (_, session) in sessions {
        apps.entry(session.app).or_default().merge(&session.tally);
    }
    apps
}

/// Delete every session file matching `project` (and `app`, when given), returning how many were
/// removed and what could not be read or removed — `sbx net stats --reset`. One file's failure does
/// not stop the pass, so a partially-removable set still clears what it can. A file already gone
/// when it is removed holds nothing any more, and is neither.
///
/// This clears the persisted counters of *ended* sessions. A still-**live** session keeps its
/// counters in memory and rewrites its file on the next decision, so its lifetime totals reappear —
/// `--reset` does not zero a running agent's counters (that would need a control message to the live
/// proxy; not implemented). Reset after the sessions you want cleared have exited.
///
/// Run under the fold's own lock, waited for ([`wait_for_compact_lock`]). A [`compact`] reads the
/// sessions, writes their rollup, then unlinks them: a reset between its read and its write would
/// have the rollup put back every counter it had just removed. A directory that cannot carry the
/// lock cannot carry a fold either, so the reset then runs without it.
pub(crate) fn reset(egress_dir: &Path, project: &str, app: Option<&str>) -> (usize, Missed) {
    let _lock = wait_for_compact_lock(egress_dir);
    let (sessions, mut missed) = session_files(egress_dir, project, app);
    let mut removed = 0;
    for (path, _) in sessions {
        match std::fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => missed.push((path, e)),
        }
    }
    (removed, missed)
}

#[cfg(test)]
mod tests {

    /// A stats file carries a per-proxy sequence, and the liveness check must read past it.
    ///
    /// That check decides whether a file may be folded into the rollup, and it keeps anything it
    /// does not recognise. So a sequence parsed as part of the ticks does not fail loudly: every
    /// file reads as live, nothing is ever folded, and the directory grows without bound. The pair
    /// that identifies the incarnation is the first two fields; whatever follows is another
    /// proxy's business.
    #[test]
    fn the_liveness_check_reads_past_a_proxys_sequence() {
        let me = std::process::id();
        let ticks = crate::session::current_start_ticks().expect("own start ticks");
        // This process is alive, so its own files are unfinished — sequence or not.
        assert!(!is_finished(&format!("stats-{me}-{ticks}")));
        assert!(!is_finished(&format!("stats-{me}-{ticks}-0")));
        assert!(!is_finished(&format!("stats-{me}-{ticks}-7")));
        // An incarnation that cannot be this one is finished, with or without a sequence.
        assert!(is_finished("stats-1-11"));
        assert!(is_finished("stats-1-11-3"));
        // And a name carrying no incarnation is still kept rather than guessed at, the one a proxy
        // takes when its own start cannot be read among them.
        assert!(!is_finished("stats-nonsense"));
        assert!(!is_finished("stats-1-live-0"));
    }

    use super::*;
    use crate::testutil::TmpDir;

    /// Write a stats file as a session would, for a pid+incarnation of the caller's choosing.
    fn session_file(dir: &Path, pid: u32, ticks: u64, project: &str, host: &str, allow: u64) {
        let counts = [(
            host.to_string(),
            Counts {
                allow,
                deny: 0,
                blocked: 0,
            },
        )]
        .into_iter()
        .collect();
        let tally = Tally {
            hosts: counts,
            ..Tally::default()
        };
        std::fs::write(
            dir.join(format!("stats-{pid}-{ticks}")),
            serialize(project, None, &tally),
        )
        .unwrap();
    }

    /// The names of the stats files under an egress directory, sorted. Filtered to the `stats-`
    /// prefix every reader of this directory selects on, so the fold's own lock file — a sibling of
    /// the data, never read as data — is not counted as one.
    fn stats_names(egress: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(egress)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("stats-"))
            .collect();
        names.sort();
        names
    }

    /// Folding is invisible: the aggregate a caller reads is the same before and after, and what
    /// changes is only how many files hold it.
    #[test]
    fn folding_finished_sessions_preserves_every_counter() {
        let dir = TmpDir::new();
        let egress = dir.path();
        // Three sessions of one project, all ended (pid 1 exists but not with these start times).
        session_file(egress, 1, 11, "/p", "api.example.com", 3);
        session_file(egress, 1, 12, "/p", "api.example.com", 4);
        session_file(egress, 1, 13, "/p", "cdn.example.com", 5);
        // The first way out of an address is among what is kept: known of one, and of the other not.
        let dates = "new.example.com\t1\t0\t0\napi.example.com\t1\t0\t0\n\
                     first=new.example.com\t20\nfirst=api.example.com\t20\n";
        let dated_file = egress.join("stats-1-14");
        std::fs::write(dated_file, format!("project=/p\n{dates}")).unwrap();
        let before = aggregate(egress, "/p", None);
        assert_eq!(before.first, dated(&[("new.example.com", 20)]));

        let folded = compact(egress, true);

        assert_eq!(
            folded.len(),
            4,
            "every finished file is folded away: {folded:?}"
        );
        assert_eq!(
            aggregate(egress, "/p", None),
            before,
            "folding must not change a single counter"
        );
        let remaining = stats_names(egress);
        assert_eq!(
            remaining.len(),
            1,
            "one project must end up with one file, not one per session: {remaining:?}"
        );
        assert!(remaining[0].starts_with(ROLLUP_PREFIX), "{remaining:?}");
    }

    /// A session still running is still writing its file, so folding it would drop whatever it
    /// flushes next. It is left exactly where it is.
    #[test]
    fn a_running_sessions_file_is_never_folded() {
        let dir = TmpDir::new();
        let egress = dir.path();
        let me = std::process::id();
        let ticks = crate::session::read_start_ticks(me).expect("our own start time");
        session_file(egress, me, ticks, "/p", "api.example.com", 1);
        session_file(egress, 1, 11, "/p", "api.example.com", 2);

        let folded = compact(egress, true);

        assert_eq!(folded.len(), 1, "only the finished session may be folded");
        assert!(
            egress.join(format!("stats-{me}-{ticks}")).exists(),
            "the live session's file must be untouched"
        );
        assert_eq!(
            aggregate(egress, "/p", None).hosts["api.example.com"].allow,
            3,
            "the live file and the fold are both still counted"
        );
    }

    /// What a process is called does not say it ended: a name that is not UTF-8, in what `/proc`
    /// shows of it beside its start time, leaves its session's file where it is.
    #[test]
    fn a_running_sessions_file_is_kept_whatever_its_process_is_named() {
        let named = crate::testutil::Named::new(b"\xffname");
        let file = |ticks: u64| format!("stats-{}-{ticks}", named.pid);
        assert!(!is_finished(&file(named.start_ticks)));
    }

    /// A session whose process ended and was not reaped writes no more, so its file is folded.
    #[test]
    fn the_file_of_a_session_that_ended_unreaped_is_finished() {
        let mut named = crate::testutil::Named::new(b"ended");
        let file = format!("stats-{}-{}", named.pid, named.start_ticks);
        assert!(!is_finished(&file), "the precondition: it runs");
        named.end_unreaped();
        assert!(is_finished(&file));
    }

    /// [`compact`] over a directory folded before. The lock that fold took may outlive it for as long
    /// as a process another test's thread forked holds a copy of its descriptor, and a fold that
    /// finds it held reports nothing, as one with nothing to do does.
    fn compact_again(egress: &Path, prune: bool) -> Vec<PathBuf> {
        compact_again_with(egress, prune, &|path| std::fs::remove_file(path))
    }

    /// [`compact_again`] with the unlink injected, as [`compact_with`] is to [`compact`].
    fn compact_again_with(
        egress: &Path,
        prune: bool,
        remove: &dyn Fn(&Path) -> io::Result<()>,
    ) -> Vec<PathBuf> {
        let mut lock = None;
        crate::testutil::once_forks_let_go(|| {
            lock = lock_compact(egress);
            lock.is_some()
        });
        let _lock = lock.expect("the fold before this one let its lock go");
        fold(egress, prune, remove)
    }

    /// Folding repeatedly converges: a second pass over an already-folded directory has nothing to
    /// do, so the file count stays at one rather than growing a rollup per pass. The rollup is not
    /// written again either, by that pass or by one that folds another project's sessions.
    #[test]
    fn folding_twice_leaves_one_file_and_no_churn() {
        use std::os::unix::fs::MetadataExt;
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/p", "api.example.com", 3);
        session_file(egress, 1, 12, "/p", "api.example.com", 4);
        compact(egress, true);
        let rollup = egress.join(rollup_name("/p", None));
        // A write renames a new file into place.
        let written = || std::fs::metadata(&rollup).unwrap().ino();
        let first = written();

        assert!(
            compact_again(egress, true).is_empty(),
            "a folded directory has nothing left to fold"
        );
        assert_eq!(stats_names(egress).len(), 1);
        assert_eq!(written(), first);
        session_file(egress, 1, 13, "/q", "api.example.com", 5);
        assert_eq!(compact_again(egress, true), [egress.join("stats-1-13")]);
        assert_eq!(written(), first);
        assert_eq!(
            aggregate(egress, "/p", None).hosts["api.example.com"].allow,
            7
        );
    }

    /// A rollup that does not read holds every session folded before, so a fold leaves it as it is,
    /// and the sessions beside it, which still answer for themselves. Another project's folds.
    #[test]
    fn a_rollup_that_does_not_read_is_not_written_over() {
        for held in [&b"\xff not text"[..], b"no statistics"] {
            let dir = TmpDir::new();
            let egress = dir.path();
            session_file(egress, 1, 11, "/p", "api.example.com", 3);
            compact(egress, true);
            let rollup = egress.join(rollup_name("/p", None));
            std::fs::write(&rollup, held).unwrap();
            session_file(egress, 1, 12, "/p", "api.example.com", 4);
            session_file(egress, 1, 13, "/q", "api.example.com", 5);
            for prune in [false, true] {
                assert_eq!(compact_again(egress, prune), [egress.join("stats-1-13")]);
            }
            assert_eq!(std::fs::read(&rollup).unwrap(), held);
            let (tally, missed) = super::aggregate(egress, "/p", None);
            assert_eq!(tally.hosts["api.example.com"].allow, 4);
            assert!(matches!(&missed[..], [(path, _)] if *path == rollup));
        }
    }

    /// A source the fold cannot unlink is still on disk, and every consumer sums the files it finds
    /// — so a rollup that already absorbed it counts it twice, and each later pass would fold the
    /// same file in again, growing the rollup without bound. The rollup keeps only what actually
    /// went away.
    #[test]
    fn a_source_that_outlives_its_unlink_is_not_counted_twice() {
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/p", "api.example.com", 3);
        session_file(egress, 1, 12, "/p", "api.example.com", 4);
        let before = aggregate(egress, "/p", None);
        let stuck = egress.join("stats-1-12");
        // One source refuses to go, as an unlink denied by the directory's permissions does. The
        // rest of the group folds as always.
        let refuse = |path: &Path| -> io::Result<()> {
            if path == stuck {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            std::fs::remove_file(path)
        };

        let folded = compact_with(egress, true, &refuse);

        assert_eq!(
            folded,
            [egress.join("stats-1-11")],
            "only the source that went away may be reported folded"
        );
        assert!(
            stuck.exists(),
            "the refused source must be left where it is"
        );
        assert_eq!(
            aggregate(egress, "/p", None),
            before,
            "folding must not change a single counter"
        );

        // And the next pass does not add it a second time: what the rollup holds is still only the
        // sources that left.
        assert!(
            compact_again_with(egress, true, &refuse).is_empty(),
            "a source that cannot be removed is never reported folded"
        );
        assert_eq!(aggregate(egress, "/p", None), before);
    }

    /// A source can be gone by the time the fold unlinks it, whoever removed it. It is gone either
    /// way: it answers for nothing on disk, so its counters stay in the rollup rather than being
    /// dropped as a survivor's.
    #[test]
    fn a_source_removed_underneath_the_fold_keeps_its_counters() {
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/p", "api.example.com", 3);
        session_file(egress, 1, 12, "/p", "api.example.com", 4);
        let before = aggregate(egress, "/p", None);
        // Removed by somebody else first: the unlink reports the file already gone.
        let raced = |path: &Path| -> io::Result<()> {
            std::fs::remove_file(path)?;
            Err(io::Error::from(io::ErrorKind::NotFound))
        };

        let folded = compact_with(egress, true, &raced);

        assert_eq!(folded.len(), 2, "both sources are gone: {folded:?}");
        assert_eq!(
            aggregate(egress, "/p", None),
            before,
            "counters of a file that vanished mid-fold must land in the rollup"
        );
    }

    /// The fold is a read-merge-write-unlink over a directory every launch shares, and `build()`
    /// runs it on each one — two terminals starting a session at the same time is the ordinary case.
    /// Unserialised, one process reads a session file, the other folds and unlinks it, and the first
    /// then writes a rollup counting it twice (or, the other way round, one that never held it).
    /// Either lands in the rollup permanently and survives every later fold.
    ///
    /// So the fold takes an exclusive lock and, finding it held, does nothing at all: the holder is
    /// already doing exactly this work. `flock` is per open file description, so a second open in
    /// this same process contends exactly as another process would — which is what lets the test
    /// stand a concurrent fold up without one.
    #[test]
    fn a_fold_already_running_elsewhere_makes_this_one_stand_down() {
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/p", "api.example.com", 3);

        let held = lock_compact(egress).expect("the fold lock");
        assert!(
            compact(egress, true).is_empty(),
            "a fold that cannot take the lock must report folding nothing"
        );
        assert_eq!(
            stats_names(egress),
            ["stats-1-11"],
            "and must leave every source where the holder expects it"
        );
        assert_eq!(
            aggregate(egress, "/p", None).hosts["api.example.com"].allow,
            3,
            "the counters are read exactly once, whoever folds"
        );

        drop(held);
        // Free once no process another test's thread forked in this instant still holds a copy of
        // the lock's descriptor, which its `exec` closes: the fold is asked again until then.
        let deadline = Instant::now() + Duration::from_secs(10);
        let folded = loop {
            let folded = compact(egress, true);
            if !folded.is_empty() || Instant::now() > deadline {
                break folded;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            folded.len(),
            1,
            "once the lock is free the fold proceeds as always"
        );
        assert_eq!(
            aggregate(egress, "/p", None).hosts["api.example.com"].allow,
            3,
            "and folding still changes no counter"
        );
    }

    /// A destination name cannot write a row of its own: the file is tab-and-newline delimited, so a
    /// host bearing either would otherwise be read back as extra fields, or as counters for a
    /// destination nothing ever reached.
    #[test]
    fn a_hostile_destination_name_cannot_forge_a_row() {
        let dir = TmpDir::new();
        let path = dir.path().join("stats-1");
        let stats = EgressStats::new(path.clone(), std::path::Path::new("/p"), None);

        // Both delimiters at once: the tab would add fields to this row, the newline a row after it.
        stats.record("a.test\t9\t9\t9\nb.test\t7\t7\t7", StatKind::Deny);
        stats.record("ok.test", StatKind::Allow);
        stats.flush_final();

        let parsed = parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            parsed.tally.hosts.len(),
            2,
            "one row per destination recorded, no forged third: {:?}",
            parsed.tally.hosts
        );
        assert!(
            !parsed.tally.hosts.contains_key("b.test"),
            "a name carrying a newline invented a destination: {:?}",
            parsed.tally.hosts
        );
        assert_eq!(parsed.tally.hosts["ok.test"].allow, 1);
        // The counters the hostile name carried are its own row's, and they are the ones recorded —
        // one deny — rather than the nines it wrote into its name.
        let (name, counts) = parsed
            .tally
            .hosts
            .iter()
            .find(|(h, _)| h.starts_with("a.test"))
            .expect("the destination still has a row of its own");
        assert_eq!((counts.deny, counts.allow), (1, 0), "row {name}");
    }

    /// A line of this file is claimed by its **prefix** as well as by its delimiters, and `=` is not
    /// a control character, so sanitising leaves a destination free to spell one. The cage can
    /// reach the counter with such a name — a CONNECT authority is never validated as a hostname,
    /// and a host-mismatch is counted against the name the client asked for — and a row that reads
    /// back as `project=` renames the whole session to something no `sbx net stats`, no `--reset`
    /// and no fold will ever match again. That is durable audit evasion: this file is the only
    /// persistent record of what the proxy decided (`sbx net logs` is an in-memory ring).
    ///
    /// Both halves are pinned, because each holds on its own: the row never reaches the file, and a
    /// file that carries one anyway still reads back with the identity its first line stated.
    #[test]
    fn a_destination_named_like_a_header_cannot_rename_the_session() {
        let dir = TmpDir::new();
        let egress = dir.path();
        let path = egress.join("stats-1-11");
        let stats = EgressStats::new(path.clone(), std::path::Path::new("/home/u/proj"), None);
        stats.record("api.example.com", StatKind::Allow);
        stats.record("project=/tmp/x", StatKind::Blocked);
        stats.record("app=other", StatKind::Blocked);
        stats.flush_final();

        let parsed = parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            parsed.project, "/home/u/proj",
            "the session still answers to the project it ran in"
        );
        assert_eq!(parsed.app, None, "and to no app it never belonged to");
        assert_eq!(
            parsed.tally.hosts.len(),
            1,
            "a name that could spell a header line gets no row: {:?}",
            parsed.tally.hosts
        );
        // Folded rather than dropped, like a destination past the cap: what `sbx net stats` adds up
        // is still every request the proxy decided.
        assert_eq!(parsed.tally.overflow.blocked, 2);
        assert_eq!(
            aggregate(egress, "/home/u/proj", None).hosts["api.example.com"].allow,
            1,
            "the session must stay visible to the project that owns it"
        );

        // The read side holds alone, for a file written by hand or by a version without that rule.
        let forged = "project=/home/u/proj\napi.example.com\t1\t0\t0\nproject=/tmp/x\t0\t0\t1\n";
        assert_eq!(parse(forged).unwrap().project, "/home/u/proj");
    }

    /// A project path a session file cannot carry records nothing, rather than a header a reader
    /// would attribute to somebody else. Both halves matter: the forged identity must not appear,
    /// and the real one must not be silently written under a truncated name either.
    #[test]
    fn a_project_path_the_header_cannot_carry_records_no_file() {
        let dir = TmpDir::new();
        let egress = dir.path();
        // A directory named to spell a second header line. Legal on Linux, and the whole attack.
        let hostile = "/home/u/proj\nproject=/home/u/victim";
        let stats = EgressStats::new(egress.join("stats-1"), std::path::Path::new(hostile), None);
        stats.record("api.example.com", StatKind::Allow);
        stats.flush_final();

        assert!(
            !egress.join("stats-1").exists(),
            "a file was written for an identity that cannot be read back"
        );
        assert!(
            aggregate(egress, "/home/u/victim", None).is_empty(),
            "another project was handed this session's counters"
        );
        assert!(
            aggregate(egress, hostile, None).is_empty(),
            "the counters were kept under a name no reader can match"
        );
        // The counting itself is untouched — only the writing is withheld.
        assert_eq!(stats.snapshot()["api.example.com"].allow, 1);

        // The same session under an ordinary path writes its file as always: the rule refuses what
        // the format cannot carry, not paths that merely look unusual.
        let ok = EgressStats::new(
            egress.join("stats-2"),
            std::path::Path::new("/home/u/my proj (2)"),
            None,
        );
        ok.record("api.example.com", StatKind::Allow);
        ok.flush_final();
        assert_eq!(
            aggregate(egress, "/home/u/my proj (2)", None).hosts["api.example.com"].allow,
            1
        );
    }

    /// Two projects whose paths differ only in bytes that are not UTF-8 render to the same text, so
    /// a key built on that rendering files one project's counters where a reader standing in the
    /// other finds them. Such a path has no key ([`project_key`]): the session counts and writes
    /// nothing.
    #[test]
    fn a_project_whose_path_is_not_text_records_no_file() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = TmpDir::new();
        let egress = dir.path();
        let not_text = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/home/u/p\xff"));
        let stats = EgressStats::new(egress.join("stats-1"), not_text, None);
        stats.record("api.example.com", StatKind::Allow);
        stats.flush_final();
        assert!(
            !egress.join("stats-1").exists(),
            "a file was written under a key that is not the project's path"
        );
        assert!(
            aggregate(egress, &not_text.display().to_string(), None).is_empty(),
            "the counters were filed under the path's rendering, which another project shares"
        );
        assert_eq!(stats.snapshot()["api.example.com"].allow, 1);
    }

    /// A dry run reports what it would fold and touches nothing — the same contract the rest of gc
    /// keeps, and the reason a `sbx gc` without `--prune` is safe to run anywhere.
    #[test]
    fn a_dry_run_folds_nothing() {
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/p", "api.example.com", 3);
        session_file(egress, 1, 12, "/p", "api.example.com", 4);

        assert_eq!(compact(egress, false).len(), 2);
        assert_eq!(
            stats_names(egress),
            ["stats-1-11", "stats-1-12"],
            "a dry run must leave every counter file exactly as it found it"
        );
    }

    /// Two projects do not pool their counters, however the files are folded.
    #[test]
    fn projects_are_folded_apart() {
        let dir = TmpDir::new();
        let egress = dir.path();
        session_file(egress, 1, 11, "/a", "api.example.com", 3);
        session_file(egress, 1, 12, "/b", "api.example.com", 4);

        compact(egress, true);

        assert_eq!(
            aggregate(egress, "/a", None).hosts["api.example.com"].allow,
            3
        );
        assert_eq!(
            aggregate(egress, "/b", None).hosts["api.example.com"].allow,
            4
        );
        assert_eq!(stats_names(egress).len(), 2);
    }

    #[test]
    fn recorded_decisions_round_trip_through_the_session_file() {
        let dir = TmpDir::new();
        let path = dir.path().join("stats-1");
        let stats = EgressStats::new(path.clone(), std::path::Path::new("/home/u/proj"), None);

        stats.record("cache.nixos.org", StatKind::Allow);
        stats.record("cache.nixos.org", StatKind::Allow);
        stats.record("evil.test", StatKind::Deny);
        stats.record("evil.test", StatKind::Blocked);
        // The tail of a burst is written by the trailing write or, as here, by the session's own
        // final one — see `a_burst_is_rate_limited_but_never_lost` for the timing this stands on.
        stats.flush_final();

        // Read the file straight back through the parser.
        let parsed = parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.project, "/home/u/proj");
        assert_eq!(parsed.app, None);
        assert_eq!(
            parsed.tally.hosts["cache.nixos.org"],
            Counts {
                allow: 2,
                deny: 0,
                blocked: 0
            }
        );
        assert_eq!(
            parsed.tally.hosts["evil.test"],
            Counts {
                allow: 0,
                deny: 1,
                blocked: 1
            }
        );
        // No temp intermediate is left behind after the atomic rename.
        assert!(!dir.path().join("stats-1.tmp.0").exists());
    }

    #[test]
    fn serialize_parse_round_trips_with_an_app_header() {
        let mut counts = BTreeMap::new();
        counts.insert(
            "a.test".to_string(),
            Counts {
                allow: 5,
                deny: 1,
                blocked: 0,
            },
        );
        let body = serialize(
            "/p",
            Some("demo"),
            &Tally {
                hosts: counts,
                ..Tally::default()
            },
        );
        let parsed = parse(&body).unwrap();
        assert_eq!(parsed.project, "/p");
        assert_eq!(parsed.app.as_deref(), Some("demo"));
        assert_eq!(
            parsed.tally.hosts["a.test"],
            Counts {
                allow: 5,
                deny: 1,
                blocked: 0
            }
        );
    }

    #[test]
    fn parse_rejects_a_headerless_file_and_skips_malformed_rows() {
        // No `project=` line → not a stats file.
        assert!(parse("a.test\t1\t0\t0\n").is_none());
        // A header plus one good row and one malformed row → the good row survives.
        let parsed = parse("project=/p\ngood.test\t3\t0\t0\nbad row\tx\ty\n").unwrap();
        assert_eq!(parsed.tally.hosts.len(), 1);
        assert_eq!(parsed.tally.hosts["good.test"].allow, 3);
    }

    /// What was summed, for a test whose directory is read whole.
    fn aggregate(egress_dir: &Path, project: &str, app: Option<&str>) -> Tally {
        let (tally, missed) = super::aggregate(egress_dir, project, app);
        assert!(missed.is_empty(), "{missed:?}");
        tally
    }

    /// A stat file that cannot be read is named, on a sum as on a reset, and what the others hold is
    /// still summed and cleared. It is not taken for another project's or for an empty one.
    #[test]
    fn a_stat_file_that_cannot_be_read_is_named() {
        let dir = TmpDir::new();
        let write = || {
            EgressStats::new(dir.path().join("stats-1"), std::path::Path::new("/p"), None)
                .record_n("h.test", StatKind::Allow, 2);
        };
        write();
        let unreadable = dir.path().join("stats-2");
        std::fs::create_dir(&unreadable).unwrap();
        // One that says no project may be this one's.
        let damaged = dir.path().join("stats-4");
        std::fs::write(&damaged, "h.test\t5\t0\t0\n").unwrap();
        let unread = vec![unreadable, damaged];
        let named = |missed: Missed| {
            let mut named: Vec<_> = missed.into_iter().map(|(path, _)| path).collect();
            named.sort();
            named
        };

        let (tally, missed) = super::aggregate(dir.path(), "/p", None);
        assert_eq!(tally.hosts["h.test"].allow, 2);
        assert_eq!(named(missed), unread);
        let (removed, missed) = reset(dir.path(), "/p", None);
        assert_eq!((removed, named(missed)), (1, unread));

        // The directory itself is named when it cannot be listed, and an absent one is empty.
        let (tally, missed) = super::aggregate(&dir.path().join("stats-3"), "/p", None);
        assert!(tally.is_empty() && missed.is_empty(), "{missed:?}");
        write();
        let not_a_directory = dir.path().join("stats-1");
        let (tally, missed) = super::aggregate(&not_a_directory, "/p", None);
        assert!(tally.is_empty());
        assert_eq!(named(missed), [not_a_directory]);
    }

    #[test]
    fn aggregate_sums_matching_sessions_and_filters_by_project_and_app() {
        let dir = TmpDir::new();
        // Two sessions of the same project (one an app), one of a different project.
        EgressStats::new(dir.path().join("stats-1"), std::path::Path::new("/p"), None).record_n(
            "h.test",
            StatKind::Allow,
            2,
        );
        EgressStats::new(
            dir.path().join("stats-2"),
            std::path::Path::new("/p"),
            Some("demo".into()),
        )
        .record_n("h.test", StatKind::Allow, 3);
        EgressStats::new(
            dir.path().join("stats-3"),
            std::path::Path::new("/other"),
            None,
        )
        .record_n("h.test", StatKind::Allow, 9);

        // Project-wide: both /p sessions sum (2+3), the /other one is excluded.
        let all = aggregate(dir.path(), "/p", None);
        assert_eq!(all.hosts["h.test"].allow, 5);
        // App-scoped: only the `demo` session.
        let app = aggregate(dir.path(), "/p", Some("demo"));
        assert_eq!(app.hosts["h.test"].allow, 3);
        // An unrelated project: empty.
        assert!(aggregate(dir.path(), "/nope", None).is_empty());
    }

    /// The first decision of a session is written at once, a burst behind it is rate-limited rather
    /// than written per decision, and none of it is lost.
    ///
    /// The interval exists because the file is rewritten whole and the destination is the caller's
    /// to choose: uncapped, an in-cage caller would decide how fast the host writes to storage,
    /// each small refused request costing a rewrite of the file. What it must not become is a
    /// change to what the file *means*, which is what the trailing write settles.
    #[test]
    fn a_burst_is_rate_limited_but_never_lost() {
        let dir = TmpDir::new();
        let path = dir.path().join("stats-1");
        let stats = EgressStats::new(path.clone(), std::path::Path::new("/p"), None);
        let on_disk = || {
            parse(&std::fs::read_to_string(&path).unwrap())
                .unwrap()
                .tally
                .hosts["a.test"]
                .allow
        };

        stats.record("a.test", StatKind::Allow);
        assert_eq!(
            on_disk(),
            1,
            "the first decision of a session is on disk immediately, so a reader beside a launch \
             that has just started is not told there is nothing"
        );

        for _ in 0..999 {
            stats.record("a.test", StatKind::Allow);
        }
        assert!(
            on_disk() < 1000,
            "the burst behind it did not rewrite the file once per decision"
        );

        stats.flush_pending();
        assert_eq!(
            on_disk(),
            1000,
            "and the trailing write persists every one of them"
        );
        // Nothing further is pending, so a quiet session does not keep rewriting the same file.
        std::fs::remove_file(&path).unwrap();
        stats.flush_pending();
        assert!(
            !path.exists(),
            "a trailing write with nothing to say writes nothing"
        );
    }

    /// The end of a burst reaches the file once the traffic stops, with nothing more decided and
    /// the launch still running.
    #[test]
    fn the_end_of_a_burst_is_written_while_the_session_is_quiet() {
        let dir = TmpDir::new();
        let path = dir.path().join("stats-1");
        let stats = Arc::new(EgressStats::new(path.clone(), Path::new("/p"), None));
        start_flusher(&stats);
        for _ in 0..1000 {
            stats.record("a.test", StatKind::Allow);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let written = parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let allowed = written.tally.hosts["a.test"].allow;
            if allowed == 1000 {
                break;
            }
            assert!(Instant::now() < deadline, "{allowed} of 1000 are written");
            std::thread::sleep(FLUSH_INTERVAL);
        }
    }

    /// Past the cap a destination gets no row, and its requests are still counted.
    ///
    /// The cap exists because the key is chosen by the caller in the cage and reached before any
    /// policy decision permits anything — see [`MAX_HOSTS`]. Dropping the counts instead would make
    /// the one number this file exists to produce quietly wrong, so they fold.
    ///
    /// The expected values are literals rather than expressions over [`MAX_HOSTS`]: moving the cap
    /// should make a reader come here and agree to the new numbers, not slide past a test that
    /// re-derives whatever the constant now says.
    #[test]
    fn a_destination_past_the_cap_is_folded_rather_than_dropped() {
        let mut tally = Tally::default();
        for i in 0..300 {
            tally.bump(&format!("h{i}.test"), StatKind::Deny, 7);
        }
        assert_eq!(tally.hosts.len(), 256, "the cap is where rows stop");
        assert_eq!(
            tally.overflow,
            Counts {
                allow: 0,
                deny: 44,
                blocked: 0
            },
            "the 44 destinations past it are counted without being named"
        );
        assert_eq!(
            tally.hosts.values().map(Counts::total).sum::<u64>() + tally.overflow.total(),
            300,
            "every request is still counted exactly once"
        );

        // A destination that already has a row keeps counting into it, so the cap never turns a busy
        // one anonymous part-way through.
        tally.bump("h0.test", StatKind::Deny, 7);
        assert_eq!(tally.hosts["h0.test"].deny, 2);
        assert_eq!(tally.overflow.deny, 44, "and does not fold on the way");
    }

    /// Refused names the caller made up do not take the rows of the destinations it reached, whether
    /// they are asked for first in one session or come from another through the rollup. The one least
    /// asked for gives way, its counts folded, and a destination let out never does.
    #[test]
    fn a_destination_let_out_takes_the_row_of_one_only_refused() {
        let refused = || {
            let mut tally = Tally::default();
            for i in 0..256 {
                tally.bump(&format!("h{i}.test"), StatKind::Deny, 7);
                tally.bump(&format!("h{i}.test"), StatKind::Blocked, 7);
            }
            tally
        };
        let mut session = refused();
        session.bump("h7.test", StatKind::Deny, 7);
        session.bump("real.test", StatKind::Allow, 7);
        assert_eq!(session.hosts["real.test"].allow, 1);
        assert_eq!(session.hosts.len(), 256);
        assert_eq!(
            session.hosts["h7.test"].total(),
            3,
            "not the least asked for"
        );
        assert_eq!(
            session.overflow,
            Counts {
                allow: 0,
                deny: 1,
                blocked: 1
            }
        );

        let mut later = Tally::default();
        later.bump("real.test", StatKind::Allow, 7);
        later.bump("made-up.test", StatKind::Deny, 7);
        let mut rollup = refused();
        rollup.merge(&later);
        assert_eq!(rollup.hosts["real.test"].allow, 1);
        assert!(!rollup.hosts.contains_key("made-up.test"));
        assert_eq!(rollup.hosts.len(), 256);
        let named: u64 = rollup.hosts.values().map(Counts::total).sum();
        assert_eq!(
            named + rollup.overflow.total(),
            514,
            "every request counted"
        );

        let mut full = Tally::default();
        for i in 0..256 {
            full.bump(&format!("h{i}.test"), StatKind::Allow, 7);
        }
        full.bump("real.test", StatKind::Allow, 7);
        assert!(!full.hosts.contains_key("real.test"));
        assert_eq!(full.overflow.allow, 1);
    }

    /// Merging obeys the same cap, so summing many sessions that each stayed under it cannot walk
    /// past it — the read side is where a project's sessions actually add up.
    #[test]
    fn merging_sessions_folds_past_the_cap_too() {
        let session = |from: usize| {
            let mut t = Tally::default();
            for i in from..from + 200 {
                t.bump(&format!("h{i}.test"), StatKind::Allow, 7);
            }
            t
        };
        let mut total = Tally::default();
        total.merge(&session(0));
        total.merge(&session(1000));
        assert_eq!(total.hosts.len(), 256);
        assert_eq!(total.overflow.allow, 144, "400 recorded, 256 named");
        assert_eq!(
            total.hosts.values().map(Counts::total).sum::<u64>() + total.overflow.total(),
            400
        );
    }

    /// The fold survives the file: it is written, read back, and summed like any other counter.
    /// And a session that never met the cap writes exactly the file it always did — no new line, so
    /// nothing about an ordinary session's bytes changes.
    #[test]
    fn the_folded_counts_round_trip_and_only_appear_when_something_folded() {
        let plain = Tally {
            hosts: [(
                "a.test".to_string(),
                Counts {
                    allow: 5,
                    deny: 1,
                    blocked: 0,
                },
            )]
            .into_iter()
            .collect(),
            ..Tally::default()
        };
        let body = serialize("/p", None, &plain);
        assert_eq!(body, "project=/p\na.test\t5\t1\t0\n");
        assert_eq!(parse(&body).unwrap().tally, plain);

        let folded = Tally {
            overflow: Counts {
                allow: 0,
                deny: 44,
                blocked: 2,
            },
            ..plain.clone()
        };
        let body = serialize("/p", None, &folded);
        assert_eq!(body, "project=/p\na.test\t5\t1\t0\noverflow=0\t44\t2\n");
        assert_eq!(parse(&body).unwrap().tally, folded);

        // A malformed fold line is skipped like a malformed counter row, not fatal.
        let parsed = parse("project=/p\na.test\t5\t1\t0\noverflow=nope\n").unwrap();
        assert_eq!(parsed.tally, plain);
    }

    /// A tally holding only folded counts is not empty. It reads as empty on the host map alone,
    /// which is the shape that would tell a reader "nothing recorded yet" about a session that
    /// refused a hundred thousand requests.
    #[test]
    fn a_tally_holding_only_folded_counts_is_not_empty() {
        let mut only_folded = Tally::default();
        only_folded.overflow.bump(StatKind::Deny);
        assert!(!only_folded.is_empty());
        assert!(Tally::default().is_empty());
    }

    /// The tap's count travels the format on the same terms as the fold: written only when there is
    /// one, read back on its own line, and a malformed one skipped rather than fatal.
    #[test]
    fn the_resolution_count_round_trips_and_only_appears_when_the_tap_answered() {
        let plain = Tally {
            hosts: [(
                "a.test".to_string(),
                Counts {
                    allow: 5,
                    deny: 1,
                    blocked: 0,
                },
            )]
            .into_iter()
            .collect(),
            ..Tally::default()
        };
        let body = serialize("/p", None, &plain);
        assert_eq!(body, "project=/p\na.test\t5\t1\t0\n");

        let resolved = Tally {
            resolutions: 1500,
            ..plain.clone()
        };
        let body = serialize("/p", None, &resolved);
        assert_eq!(body, "project=/p\na.test\t5\t1\t0\nresolutions=1500\n");
        assert_eq!(parse(&body).unwrap().tally, resolved);

        let parsed = parse("project=/p\na.test\t5\t1\t0\nresolutions=abc\n").unwrap();
        assert_eq!(parsed.tally, plain);
    }

    /// A session that resolved names and reached nothing is not "nothing recorded yet" — that is
    /// exactly the session the count exists to describe, since a flood of names is what carries the
    /// live log's earlier entries off its end.
    #[test]
    fn a_tally_holding_only_resolutions_is_not_empty() {
        let only_resolved = Tally {
            resolutions: 1,
            ..Tally::default()
        };
        assert!(!only_resolved.is_empty());
    }

    /// Folding sessions into a rollup has to carry the count, or a flood spread over several
    /// sessions would add up to nothing.
    #[test]
    fn merging_sums_the_resolution_counts() {
        let mut a = Tally {
            resolutions: 7,
            ..Tally::default()
        };
        a.merge(&Tally {
            resolutions: 11,
            ..Tally::default()
        });
        assert_eq!(a.resolutions, 18);
    }

    /// `resolutions=` is a line prefix like the three before it, so a destination that spells one is
    /// refused a row and folded — otherwise a cage could write a count of its own choosing into the
    /// one number that says how many names it asked for.
    #[test]
    fn a_destination_named_like_the_resolution_line_is_refused_a_row() {
        let mut tally = Tally::default();
        tally.bump("resolutions=999999", StatKind::Deny, 7);
        assert!(tally.hosts.is_empty(), "{:?}", tally.hosts);
        assert_eq!(tally.overflow.deny, 1);
        assert_eq!(tally.resolutions, 0);
    }

    /// The first time a destination is let out is kept, whatever was decided for it before and since,
    /// and one that is only refused has no date.
    #[test]
    fn the_first_way_out_of_a_destination_is_dated() {
        let mut tally = Tally::default();
        tally.bump("a.test", StatKind::Deny, 10);
        assert!(tally.first.is_empty(), "{:?}", tally.first);
        tally.bump("a.test", StatKind::Allow, 20);
        tally.bump("a.test", StatKind::Allow, 30);
        tally.bump("a.test", StatKind::Blocked, 40);
        tally.bump("b.test", StatKind::Blocked, 40);
        assert_eq!(tally.first, dated(&[("a.test", 20)]));

        let body = serialize("/p", None, &tally);
        assert_eq!(
            body,
            "project=/p\na.test\t2\t1\t1\nb.test\t0\t0\t1\nfirst=a.test\t20\n"
        );
        assert_eq!(parse(&body).unwrap().tally, tally);
        // A date that does not read, or that is about nothing that was let out, is damage.
        let rows = "project=/p\na.test\t1\t0\t0\nb.test\t0\t1\t0\n";
        for line in [
            "a.test",
            "a.test\tx",
            "a.test\t1\t2",
            "b.test\t5",
            "c.test\t5",
        ] {
            let read = parse(&format!("{rows}first={line}\n")).unwrap();
            assert!(
                read.tally.first.is_empty(),
                "{line}: {:?}",
                read.tally.first
            );
            assert_eq!(read.tally.hosts.len(), 2, "{line}");
        }
    }

    /// The dates in a tally, as `first` holds them.
    fn dated(hosts: &[(&str, u64)]) -> BTreeMap<String, u64> {
        let hosts = hosts.iter();
        hosts.map(|(host, at)| (host.to_string(), *at)).collect()
    }

    /// Across sessions the earliest date holds. A session that let the destination out without a date
    /// wrote its counters before they had one, and it was let out then; one that only refused it says
    /// nothing of when it was let out.
    #[test]
    fn merging_keeps_the_earliest_way_out() {
        let seen = |kind: StatKind, at: Option<u64>| {
            let mut tally = Tally::default();
            tally.bump("a.test", kind, at.unwrap_or_default());
            if at.is_none() {
                tally.first.clear();
            }
            tally
        };
        let refused = || seen(StatKind::Deny, None);
        let undated = || seen(StatKind::Allow, None);
        let at = |at: u64| seen(StatKind::Allow, Some(at));
        let cases = [
            (at(20), at(10), Some(10)),
            (at(10), undated(), None),
            (at(10), refused(), Some(10)),
            (at(10), Tally::default(), Some(10)),
            (undated(), refused(), None),
            (refused(), refused(), None),
        ];
        for (one, other, kept) in cases {
            for (one, other) in [(&one, &other), (&other, &one)] {
                let mut both = one.clone();
                both.merge(other);
                let kept = kept.map(|at| ("a.test", at));
                assert_eq!(both.first, dated(kept.as_slice()), "{one:?} and {other:?}");
            }
        }
    }

    /// A destination that has no row has no date either: what is kept of it is a number.
    #[test]
    fn a_folded_destination_has_no_date() {
        let mut full = Tally::default();
        for i in 0..256 {
            full.bump(&format!("h{i}.test"), StatKind::Allow, 7);
        }
        full.bump("past.test", StatKind::Allow, 8);
        assert_eq!(full.overflow.allow, 1);
        let mut more = Tally::default();
        more.bump("late.test", StatKind::Allow, 9);
        full.merge(&more);
        assert_eq!(full.overflow.allow, 2);
        assert_eq!(full.first.len(), 256);
        assert!(full.first.values().all(|at| *at == 7));

        // Nor does one whose name would write a date of its own choosing.
        let mut forged = Tally::default();
        forged.bump("first=a.test", StatKind::Allow, 8);
        assert_eq!((forged.hosts.len(), forged.first.len()), (0, 0));
        assert_eq!(forged.overflow.allow, 1);
    }

    /// A counter row carries four fields exactly. One with a fifth is damage the writer cannot
    /// produce, and reading it as a row would have silently dropped whatever the extra field said.
    #[test]
    fn a_counter_row_with_a_fifth_field_is_skipped_rather_than_half_read() {
        let parsed = parse("project=/p\nok.test\t1\t0\t0\na.test\t5\t1\t0\t9\n").unwrap();
        assert_eq!(
            parsed.tally.hosts.keys().collect::<Vec<_>>(),
            vec!["ok.test"],
            "{:?}",
            parsed.tally.hosts
        );
    }

    /// The recorder the capture tap reaches: it adds to the count, gives no host a row, and reaches
    /// the session file like any decision does.
    #[test]
    fn recording_a_resolution_counts_it_and_creates_no_row() {
        let dir = TmpDir::new();
        let path = dir.path().join("stats-1-11");
        let stats = EgressStats::new(path.clone(), std::path::Path::new("/home/u/proj"), None);
        let before = now();
        stats.record("api.example.com", StatKind::Allow);
        stats.record_resolution();
        stats.record_resolution();
        stats.flush_final();

        let parsed = parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let at = parsed.tally.first["api.example.com"];
        assert!((before..=now()).contains(&at), "{at}");
        assert_eq!(parsed.tally.resolutions, 2);
        assert_eq!(
            parsed.tally.hosts.keys().collect::<Vec<_>>(),
            vec!["api.example.com"],
            "a resolution gets no row of its own: {:?}",
            parsed.tally.hosts
        );
    }

    /// Two snapshots written in the reverse of the order they were taken: the older one, landing
    /// last, is dropped, so the file keeps the counts it already had rather than stepping back.
    #[test]
    fn an_older_snapshot_landing_after_a_newer_one_is_dropped() {
        let dir = TmpDir::new();
        let stats = EgressStats::new(
            dir.path().join("stats-1-11"),
            std::path::Path::new("/p"),
            None,
        );
        let tally = |allow| Tally {
            hosts: [(
                "h.test".to_string(),
                Counts {
                    allow,
                    deny: 0,
                    blocked: 0,
                },
            )]
            .into_iter()
            .collect(),
            ..Tally::default()
        };
        let (older, newer) = {
            let one = tally(1);
            let two = tally(2);
            (
                stats.snapshot_for_writing(&one),
                stats.snapshot_for_writing(&two),
            )
        };
        stats.flush(&newer).expect("the newer snapshot is written");
        stats
            .flush(&older)
            .expect("the older one is dropped, not refused");
        assert_eq!(
            aggregate(dir.path(), "/p", None).hosts["h.test"].allow,
            2,
            "the file keeps the newer counts"
        );
    }

    /// A reset waits for a fold in progress rather than running beside it. The fold reads the
    /// sessions, writes the rollup and only then unlinks them: a reset between the read and the
    /// write would see its removals undone by a rollup carrying the counters it had just erased.
    #[test]
    fn a_reset_waits_for_a_fold_in_progress() {
        let dir = TmpDir::new();
        let egress = dir.path().to_path_buf();
        session_file(&egress, 1, 11, "/p", "api.example.com", 3);

        let held = lock_compact(&egress).expect("the fold lock");
        let mut removed = 0;
        let waited = crate::testutil::waits_for_the_lock(held, || {
            removed = reset(&egress, "/p", None).0;
        });
        assert!(waited, "the reset ran while a fold held the directory");
        assert_eq!(removed, 1);
    }

    #[test]
    fn reset_removes_only_the_matching_sessions() {
        let dir = TmpDir::new();
        EgressStats::new(dir.path().join("stats-1"), std::path::Path::new("/p"), None).record_n(
            "h.test",
            StatKind::Allow,
            1,
        );
        EgressStats::new(
            dir.path().join("stats-2"),
            std::path::Path::new("/other"),
            None,
        )
        .record_n("h.test", StatKind::Allow, 1);

        let (removed, missed) = reset(dir.path(), "/p", None);
        assert_eq!((removed, missed.len()), (1, 0));
        assert!(!dir.path().join("stats-1").exists());
        assert!(
            dir.path().join("stats-2").exists(),
            "another project's file is untouched"
        );
        assert!(aggregate(dir.path(), "/p", None).is_empty());
    }

    impl EgressStats {
        /// Record the same outcome `n` times (a test convenience).
        fn record_n(&self, host: &str, kind: StatKind, n: u64) {
            for _ in 0..n {
                self.record(host, kind);
            }
            // As a session's own teardown does: writes are rate-limited, so a burst reaches disk
            // once something asks for it rather than after every decision.
            self.flush_final();
        }
    }
}

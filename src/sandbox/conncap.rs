//! The rules every host-side accept loop follows: how many connections it serves at once, what it
//! does with a failed `accept(2)`, and what it does when the host will not give it a thread.
//!
//! A connection costs a thread for as long as it lives, whoever opened it, and some of these
//! sockets are the cage's to reach by design, a broker's or the task crossing socket among them. So
//! each accept loop carries a ceiling, and beyond it a connection is refused rather than allowed to
//! pin another thread.
//!
//! The two failure rules live here for the same reason the ceiling does: each loop is the body of a
//! detached thread that owns its listener, so a loop that returns — or unwinds — closes its plane
//! for the rest of the launch with the session otherwise running fine. Neither rule is a judgement
//! a single plane gets to make differently.
//!
//! The ceiling exists as a type because the loops that need it wrote it four times and no copy had
//! both halves. Two took the slot atomically and released it by hand, so a serving thread that
//! panicked leaked the slot for the life of the session, and enough of those close the socket for
//! good. Two released it from a `Drop` guard and *checked* the ceiling before taking it, which lets
//! a burst of accepts all pass the check and land past the cap. [`ConnCap::take`] does both: the
//! slot is taken by the same operation that tests the ceiling, and it comes back when the guard
//! goes out of scope, panic or no panic.
//!
//! A plane whose connections each start something costly host-side also needs a pace, since the
//! ceiling bounds how many live at once and not how fast they turn over: [`Pacer`].
//!
//! A loop that records its refusals at the ceiling needs one more rule, because a refusal costs the
//! caller nothing: [`Refusals`], which turns a run of them into a line per interval.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a loop pauses after a failure it means to survive. Far too short to matter to a real
/// connection, and long enough that a condition lasting seconds costs no core.
const BACKOFF: Duration = Duration::from_millis(20);

/// What an accept loop does with a failed `accept(2)`: say so, pause briefly, and carry on serving.
///
/// A per-connection error is that connection's problem, never the server's, and the answer is
/// written once here because both ways of getting it wrong are short to write.
///
/// `?` on the accept ends the `for`, and every one of these loops is the body of a detached thread,
/// so returning drops the listener and closes its descriptor for the rest of the launch. Nothing
/// announces it: a socket file stays on disk (only the owner's `Drop` unlinks it) and the pid keeps
/// being reported, so the plane is simply gone and every verb that needs it fails for a session
/// that is otherwise running fine.
///
/// Swallowing it with a bare `continue` keeps the listener alive but spins the thread flat out for
/// as long as the condition lasts — and the usual cause is host fd exhaustion (`EMFILE`), which is
/// exactly when a machine can least afford a core. The pause is far too short to matter to a real
/// connection and long enough to make a persistent error cost nothing.
///
/// It is said once for as long as it lasts: at a pause this short, a line each time would be fifty
/// a second, on a terminal and in a session's log that would then hold nothing else. Another error
/// is said, and so is the same one once a connection has been taken in between.
pub(crate) struct Faults {
    /// The plane the loop serves, which the line names.
    who: &'static str,
    /// The error said last, until a connection is taken.
    said: Option<String>,
}

impl Faults {
    /// Of the loop that serves `who`, which has met none.
    pub(crate) fn of(who: &'static str) -> Self {
        Faults { who, said: None }
    }

    /// The connection of `accepted`, or `None` once its error is said and paused for, which leaves
    /// the loop to accept the next.
    pub(crate) fn past<T>(&mut self, accepted: std::io::Result<T>) -> Option<T> {
        let why = match accepted {
            Ok(connection) => {
                self.said = None;
                return Some(connection);
            }
            Err(e) => e.to_string(),
        };
        if self.said.as_ref() != Some(&why) {
            let who = self.who;
            crate::diag::error(&format!("sbx: {who}: accept error: {why}"));
            self.said = Some(why);
        }
        std::thread::sleep(BACKOFF);
        None
    }
}

/// Hand one accepted connection to its own thread, or say that the host would not give one.
///
/// The other half of [`Faults`], and needed for the same reason: `std::thread::spawn`
/// *panics* when the kernel refuses a thread (`EAGAIN` under `RLIMIT_NPROC` or a slice's
/// `TasksMax`), and the spawn is the statement right after the accept in a loop that is itself the
/// body of a detached thread. The unwind drops the listener and closes the plane for the rest of
/// the launch — exactly the outcome [`Faults`] exists to prevent, reached under the same
/// host condition, since fd exhaustion and thread exhaustion arrive together on a loaded machine.
/// `Builder::spawn` reports the refusal instead of panicking, so the connection is let go and the
/// loop keeps serving.
///
/// Whatever the connection holds — its [`ConnSlot`] above all — must travel *inside* `work`, which
/// is all a refused spawn gives back: a slot taken on the accept loop and released only by a thread
/// that never ran would leak one slot per refusal, until the count reached the ceiling and every
/// later connection was refused by a plane serving nothing at all.
///
/// Returns whether the thread was created. A refusal has already been reported and paused for, so a
/// loop with nothing further to say about the connection may ignore the answer and accept the next.
pub(super) fn spawn_conn<F>(who: &str, work: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    spawn_with(std::thread::Builder::new(), who, work)
}

/// [`spawn_conn`]'s body, with the builder passed in. The refusal path is otherwise reachable only
/// on a host already out of threads, and it is the path worth pinning, so the seam exists for a
/// test to ask for a thread the kernel is certain to refuse.
fn spawn_with<F>(builder: std::thread::Builder, who: &str, work: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    let spawned = spawn_joinable(builder, who, work).is_some();
    if !spawned {
        std::thread::sleep(BACKOFF);
    }
    spawned
}

/// A connection's thread its caller goes on to join, or `None` once the refusal is reported, in
/// the words [`spawn_conn`] reports it with.
///
/// For a thread started from inside a connection rather than from an accept loop, which has no
/// loop to pause: the raw tunnel's second direction ([`super::proxy`]'s splice). The bare
/// `std::thread::spawn` panicked there under the same host condition, ending the connection with a
/// panic message, relayed to the launch's standard error, rather than a line saying what the host
/// refused.
pub(super) fn spawn_joinable<F, T>(
    builder: std::thread::Builder,
    who: &str,
    work: F,
) -> Option<std::thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match builder.spawn(work) {
        Ok(handle) => Some(handle),
        Err(e) => {
            crate::diag::error(&format!(
                "sbx: {who}: could not start a connection thread: {e}"
            ));
            None
        }
    }
}

/// Start the thread one of the launch's servers runs on, `who` naming what it serves.
///
/// Unlike a connection's ([`spawn_conn`]), a refusal here is the launch's to act on, so it is an
/// error rather than a line: a server with no thread leaves a socket that accepts and never
/// answers, and the caller takes back what it bound before it hands the error on. The bare
/// `std::thread::spawn` panics instead, past the servers already standing.
pub(super) fn spawn_server<F>(who: &str, work: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    server_thread()
        .spawn(work)
        .map_err(|e| std::io::Error::new(e.kind(), format!("no thread to serve {who}: {e}")))
}

/// The builder [`spawn_server`] starts from.
fn server_thread() -> std::thread::Builder {
    let builder = std::thread::Builder::new();
    #[cfg(test)]
    let builder = match server_refused() {
        true => builder.stack_size(usize::MAX / 8),
        false => builder,
    };
    builder
}

#[cfg(test)]
std::thread_local! {
    /// How many servers this thread still starts before the one [`refuse_server`] named.
    static REFUSED_SERVER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Refuse a thread to the server the calling thread starts after `before` others: a stack no host
/// can map, the way `RLIMIT_NPROC` refuses one.
#[cfg(test)]
pub(super) fn refuse_server(before: usize) {
    REFUSED_SERVER.with(|left| left.set(Some(before)));
}

/// Whether the server about to start is the one [`refuse_server`] named.
#[cfg(test)]
fn server_refused() -> bool {
    REFUSED_SERVER.with(|left| {
        let before = left.get();
        left.set(before.and_then(|n| n.checked_sub(1)));
        before == Some(0)
    })
}

/// The sockets left anywhere under `dir`.
#[cfg(test)]
pub(super) fn sockets_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    use std::os::unix::fs::FileTypeExt as _;
    let (mut dirs, mut sockets) = (vec![dir.to_path_buf()], Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("a listing").flatten() {
            let kind = entry.file_type().expect("a file type");
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_socket() {
                sockets.push(entry.path());
            }
        }
    }
    sockets
}

/// A ceiling on live connections, shared by an accept loop and the threads it spawns.
#[derive(Clone)]
pub(super) struct ConnCap {
    live: Arc<AtomicUsize>,
    max: usize,
}

/// One taken slot. Holding it is what counts as a live connection; dropping it gives the slot back.
pub(super) struct ConnSlot(Arc<AtomicUsize>);

impl ConnCap {
    pub(super) fn new(max: usize) -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Take a slot, or `None` when the ceiling is already reached.
    ///
    /// The take *is* the test: an accept loop that read the counter and then incremented it would
    /// let every thread of a burst read the same value below the ceiling and all take a slot. The
    /// counter may momentarily read above `max` here, and that is the point — the caller that made
    /// it do so is the one refused.
    pub(super) fn take(&self) -> Option<ConnSlot> {
        if self.live.fetch_add(1, Ordering::SeqCst) >= self.max {
            self.live.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ConnSlot(Arc::clone(&self.live)))
    }

    /// How many slots are held. For tests and diagnostics; a decision must go through
    /// [`Self::take`], which is the only reading that cannot be stale by the time it is acted on.
    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How often a loop records the connections it refuses at its ceiling while they keep coming.
pub(super) const REFUSALS_EVERY: Duration = Duration::from_secs(10);

/// The most connections a host-side control socket serves at once — each lens's and the egress
/// plane's. Each carries one command and is closed once answered, so a reader holds its slot for
/// the length of one reply; the ceiling is for a peer that connects and says nothing, which pins a
/// thread for the ten seconds its handler waits on the command.
pub(super) const CONTROL_CONNS: usize = 8;

/// When a loop records a connection refused at its ceiling: the first of a run, then at most one
/// line per [`REFUSALS_EVERY`] carrying how many it covers, and whatever is left unsaid when a
/// connection is next served.
///
/// A refusal at the ceiling costs the caller nothing, no plugin start, no read, so one line per
/// refusal was an event source a cage could drive as fast as it could connect. The record keeps
/// what fits, a bounded ring and a file that closes at its cap: a loop of `connect()` evicted every
/// real decision from the ring in under a second, and then filled the file, after which the
/// decisions that followed were written nowhere. Counted, the same run costs a line per interval,
/// and the count still says how hard the ceiling was pushed.
///
/// The instant is passed in, so the arithmetic is tested without sleeping.
pub(super) struct Refusals {
    /// When a line was last recorded for a refusal; `None` before the first.
    said_at: Option<Instant>,
    /// Refusals since that line, not yet recorded.
    unsaid: u64,
}

impl Refusals {
    pub(super) fn new() -> Self {
        Self {
            said_at: None,
            unsaid: 0,
        }
    }

    /// One refusal at `now`: `Some(n)` when a line is due, `n` the refusals it covers, itself
    /// included; `None` when it is counted for a later line.
    pub(super) fn refused(&mut self, now: Instant) -> Option<u64> {
        self.unsaid += 1;
        if let Some(at) = self.said_at
            && now.saturating_duration_since(at) < REFUSALS_EVERY
        {
            return None;
        }
        self.said_at = Some(now);
        Some(std::mem::take(&mut self.unsaid))
    }

    /// A connection served: the refusals still unsaid, if any, to record now that the run is over.
    pub(super) fn served(&mut self) -> Option<u64> {
        (self.unsaid > 0).then(|| std::mem::take(&mut self.unsaid))
    }

    /// What a line covering `n` refusals says, naming the loop's own ceiling (`what`).
    pub(super) fn line(n: u64, what: &str) -> String {
        match n {
            1 => format!("a connection beyond the {what}"),
            n => format!("{n} connections beyond the {what}, counted since the last such line"),
        }
    }
}

/// How fast an accept loop lets connections through, for a plane where each one starts something
/// costly host-side: `burst` back to back, then one per `every`. A token bucket.
///
/// It paces rather than refuses. A connection waits for its token on the accept loop's own thread,
/// so the ones behind it wait in the kernel's backlog, where they hold no thread, no slot and no
/// record: a cage that floods the socket slows only the launch that owns it, and a client that
/// connects again is served late rather than turned away. Where [`ConnCap`] bounds how many
/// connections live at once, this bounds how fast they turn over.
///
/// The instant is passed in, so the arithmetic is tested without sleeping.
pub(super) struct Pacer {
    burst: u32,
    every: Duration,
    tokens: u32,
    /// When the bucket last earned a token, or was last seen full: a full bucket earns nothing.
    credited: Instant,
}

impl Pacer {
    pub(super) fn new(burst: u32, every: Duration, now: Instant) -> Self {
        Self {
            burst,
            every,
            tokens: burst,
            credited: now,
        }
    }

    /// Take a token for a connection at `now`, or say how long until the next one is earned.
    pub(super) fn take(&mut self, now: Instant) -> Result<(), Duration> {
        let earned =
            now.saturating_duration_since(self.credited).as_nanos() / self.every.as_nanos().max(1);
        let earned = u32::try_from(earned).unwrap_or(u32::MAX);
        if earned >= self.burst - self.tokens {
            self.tokens = self.burst;
            self.credited = now;
        } else {
            self.tokens += earned;
            self.credited += self.every * earned;
        }
        if self.tokens == 0 {
            return Err(self
                .every
                .saturating_sub(now.saturating_duration_since(self.credited)));
        }
        self.tokens -= 1;
        Ok(())
    }

    /// Wait on the caller's thread until a token is earned, and take it.
    pub(super) fn wait(&mut self) {
        while let Err(left) = self.take(Instant::now()) {
            std::thread::sleep(left);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run of refusals at the ceiling is recorded as its first, then one line per interval with
    /// the count it covers, and what is left unsaid comes out when a connection is next served.
    #[test]
    fn refusals_at_the_ceiling_are_counted_rather_than_written_one_by_one() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut refusals = Refusals::new();
        assert_eq!(
            refusals.refused(t0),
            Some(1),
            "the first of a run is recorded"
        );
        for i in 1..1000 {
            assert_eq!(refusals.refused(t0 + ms(i)), None, "refusal {i} is counted");
        }
        assert_eq!(
            refusals.refused(t0 + REFUSALS_EVERY),
            Some(1000),
            "one line per interval, covering every refusal since the last"
        );
        assert_eq!(
            refusals.served(),
            None,
            "nothing is left unsaid after a line"
        );
        assert_eq!(refusals.refused(t0 + REFUSALS_EVERY + ms(1)), None);
        assert_eq!(refusals.refused(t0 + REFUSALS_EVERY + ms(2)), None);
        assert_eq!(
            refusals.served(),
            Some(2),
            "the rest of a run is said when it is over"
        );
        assert_eq!(refusals.served(), None);
        assert_eq!(
            Refusals::line(1, "broker's concurrency ceiling"),
            "a connection beyond the broker's concurrency ceiling"
        );
        assert!(
            Refusals::line(7, "broker's concurrency ceiling")
                .starts_with("7 connections beyond the broker's concurrency ceiling")
        );
    }

    /// Both loops that record a refusal at their ceiling count it through [`Refusals`], on the
    /// refusal and on the next connection served: a loop back to one line per refusal is the event
    /// source the type exists to close.
    #[test]
    fn every_loop_that_records_a_ceiling_refusal_counts_it() {
        for (file, source) in [
            (
                "broker.rs",
                crate::testutil::production_half(include_str!("broker.rs")),
            ),
            (
                "sshagent.rs",
                crate::testutil::production_half(include_str!("sshagent.rs")),
            ),
        ] {
            let refused = source.matches("refusals.refused(").count();
            let served = source.matches("refusals.served()").count();
            let written = source.matches("\"a connection beyond the").count();
            assert_eq!(
                (refused, served, written),
                (1, 1, 0),
                "{file}: a refusal at the ceiling goes through `Refusals`, and no line is \
                 written for one directly"
            );
        }
    }

    /// The ceiling admits exactly `max`, and a slot given back is a slot another caller can take.
    #[test]
    fn a_cap_admits_its_ceiling_and_refuses_past_it() {
        let cap = ConnCap::new(2);
        let first = cap.take().expect("the first is admitted");
        let second = cap.take().expect("the second is admitted");
        assert!(cap.take().is_none(), "the third is past the ceiling");
        assert_eq!(cap.live(), 2, "a refusal must not leave a slot taken");

        drop(second);
        assert_eq!(cap.live(), 1);
        let third = cap.take().expect("a returned slot is takeable again");
        drop((first, third));
        assert_eq!(cap.live(), 0);
    }

    /// A serving thread that panics gives its slot back, because the guard's `Drop` runs while the
    /// stack unwinds. A release written by hand after the work would not run: a panic would leak
    /// the slot for good, and enough of them would close the socket to every later caller.
    #[test]
    fn a_slot_held_by_a_thread_that_panics_comes_back() {
        let cap = ConnCap::new(1);
        let taken = cap.clone();
        let panicked = std::thread::spawn(move || {
            let _slot = taken.take().expect("admitted");
            panic!("the connection handler failed");
        })
        .join();
        assert!(
            panicked.is_err(),
            "the thread under test must have panicked"
        );
        assert_eq!(cap.live(), 0, "the slot was leaked by the panic");
        assert!(cap.take().is_some(), "and the socket is still serving");
    }

    /// The ordinary hand-over: the work runs on its own thread, and the slot it carried comes back
    /// when that work ends.
    #[test]
    fn a_connection_handed_over_runs_and_gives_its_slot_back() {
        let cap = ConnCap::new(1);
        let slot = cap.take().expect("admitted");
        let (done, ran) = std::sync::mpsc::channel();
        assert!(spawn_conn("test plane", move || {
            drop(slot);
            let _ = done.send(());
        }));
        ran.recv_timeout(Duration::from_secs(10))
            .expect("the connection's thread ran");
        assert_eq!(cap.live(), 0, "the slot came back with the work");
    }

    /// A connection whose thread the host refuses gives back everything that connection held, the
    /// loop is told, and nothing unwinds.
    ///
    /// A bare `std::thread::spawn` would panic instead, and the panic would unwind the detached
    /// accept loop that owns the listener — closing the plane for the rest of the launch under
    /// precisely the host pressure the accept-error arm above it already anticipates.
    #[test]
    fn a_refused_thread_gives_the_connection_back_and_leaves_the_loop_standing() {
        let cap = ConnCap::new(1);
        let slot = cap.take().expect("admitted");
        // A stack larger than any Linux address space, so the thread is refused the way one is
        // refused under `RLIMIT_NPROC` — a condition a test cannot otherwise reach. Large, but
        // still small enough that the C library accepts it as a stack size (both glibc and musl
        // reject an outright absurd one on the attribute, which is a different failure): the
        // mapping is what has to fail here, not the request to make it.
        let spawned = spawn_with(
            std::thread::Builder::new().stack_size(usize::MAX / 8),
            "test plane",
            move || drop(slot),
        );
        assert!(!spawned, "the host cannot have created this thread");
        assert_eq!(cap.live(), 0, "the slot travelled inside the refused work");
        assert!(cap.take().is_some(), "and the plane is still serving");
    }

    /// An error that lasts is said once and paused for each time, another one is said too, and so
    /// is the same one after a connection was taken. In a process of its own, for what it writes.
    #[test]
    fn an_accept_error_that_lasts_is_said_once() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_loop_that_meets_the_same_error_again"
        ));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        let said: Vec<&str> = (ran.stderr.lines())
            .filter_map(|line| line.strip_prefix("sbx: test plane: accept error: "))
            .map(|why| why.split(" (os error").next().unwrap())
            .collect();
        let named = |errno| std::io::Error::from_raw_os_error(errno).to_string();
        let named = |errno| named(errno).split(" (os error").next().unwrap().to_string();
        let (full, aborted) = (named(libc::EMFILE), named(libc::ECONNABORTED));
        assert_eq!(said, [&full, &aborted, &full, &full], "{}", ran.stderr);
    }

    #[test]
    #[ignore = "run alone by an_accept_error_that_lasts_is_said_once"]
    fn a_loop_that_meets_the_same_error_again() {
        crate::testutil::when_run_alone(|_| {
            let mut faults = Faults::of("test plane");
            let mut met = |errno| {
                let begun = Instant::now();
                let accepted = match errno {
                    0 => Ok(()),
                    errno => Err(std::io::Error::from_raw_os_error(errno)),
                };
                assert_eq!(faults.past(accepted).is_some(), errno == 0);
                assert!(errno == 0 || begun.elapsed() >= BACKOFF, "paused each time");
            };
            let full = libc::EMFILE;
            for errno in [full, full, full, libc::ECONNABORTED, full, 0, full] {
                met(errno);
            }
            Ok(())
        });
    }

    /// Every host-side accept loop hands its connection over through [`spawn_conn`].
    ///
    /// The panic it prevents needs a host already out of threads, so nothing else in the suite
    /// notices a loop that goes back to the bare `std::thread::spawn` — which is the form a hand
    /// reaches for. Each loop is therefore read from its own file, anchored on the accept-error arm
    /// above it, and the first spawn after that anchor must be this one.
    #[test]
    fn every_accept_loop_hands_its_connection_over_through_the_helper() {
        for (plane, source, anchor) in [
            (
                "broker",
                include_str!("broker.rs"),
                r#"Faults::of("broker""#,
            ),
            (
                "ssh-agent broker",
                include_str!("sshagent.rs"),
                r#"Faults::of("ssh-agent broker""#,
            ),
            (
                "lens control",
                include_str!("lens.rs"),
                r#"Faults::of("lens control""#,
            ),
            (
                "forward",
                include_str!("forward.rs"),
                r#"Faults::of("forward""#,
            ),
            (
                "task control (cage)",
                include_str!("task_control.rs"),
                r#"Faults::of("task control (cage)""#,
            ),
            (
                "task control (logs)",
                include_str!("task_control.rs"),
                r#"Faults::of("task control (logs)""#,
            ),
            (
                "egress control and reports",
                include_str!("control/mod.rs"),
                "Faults::of(who)",
            ),
            (
                "egress proxy",
                include_str!("proxy/mod.rs"),
                "fn spawn_connection(",
            ),
        ] {
            let at = source
                .find(anchor)
                .unwrap_or_else(|| panic!("`{plane}`'s accept loop no longer reads as `{anchor}`"));
            let rest = &source[at..];
            let helper = rest.find("spawn_conn(").unwrap_or(usize::MAX);
            let bare = rest.find("thread::spawn(").unwrap_or(usize::MAX);
            assert!(
                helper < bare,
                "`{plane}` hands its connection to a bare `std::thread::spawn`, which panics when \
                 the host refuses the thread and unwinds the detached loop that owns the listener"
            );
        }
    }

    /// Contending takers never hold more slots at once than the ceiling allows.
    ///
    /// This is the property the check-then-take shape does not have. *Counting* what a burst admits
    /// does not tell the two shapes apart; watching the peak does — a ceiling of one, taken and
    /// released in a tight loop by every thread, so two takers reading the same value below the
    /// ceiling show up as two holders at once.
    #[test]
    fn contending_takers_never_hold_more_than_the_ceiling_at_once() {
        let cap = ConnCap::new(1);
        let held = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(std::sync::Barrier::new(16));
        let mut takers = Vec::new();
        for _ in 0..16 {
            let (cap, held, peak, start) = (
                cap.clone(),
                Arc::clone(&held),
                Arc::clone(&peak),
                Arc::clone(&start),
            );
            takers.push(std::thread::spawn(move || {
                start.wait();
                for _ in 0..5_000 {
                    if let Some(slot) = cap.take() {
                        let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        held.fetch_sub(1, Ordering::SeqCst);
                        drop(slot);
                    }
                }
            }));
        }
        for taker in takers {
            taker.join().expect("a taker panicked");
        }
        assert_eq!(
            peak.load(Ordering::SeqCst),
            1,
            "two takers held the one slot"
        );
        assert_eq!(cap.live(), 0, "every slot came back");
    }

    /// A pacer lets its burst through at once, then one connection per interval, and an idle
    /// stretch earns back the burst and no more.
    #[test]
    fn a_pacer_lets_its_burst_through_then_one_per_interval() {
        let t0 = Instant::now();
        let every = Duration::from_millis(100);
        let mut pacer = Pacer::new(3, every, t0);
        for n in 1..=3 {
            assert_eq!(pacer.take(t0), Ok(()), "connection {n} of the burst");
        }
        assert_eq!(
            pacer.take(t0),
            Err(every),
            "past the burst, the next waits an interval"
        );
        assert_eq!(pacer.take(t0 + every / 2), Err(every / 2));
        assert_eq!(pacer.take(t0 + every), Ok(()), "an interval earns one");
        assert_eq!(pacer.take(t0 + every), Err(every));

        let later = t0 + every * 100;
        for n in 1..=3 {
            assert_eq!(
                pacer.take(later),
                Ok(()),
                "connection {n} after the idle stretch"
            );
        }
        assert!(
            pacer.take(later).is_err(),
            "an idle stretch earns the burst back, and no more"
        );
    }

    /// A bucket that sat full earned nothing while it did: its first interval is counted from the
    /// connection that took it off full, not from when it was last refilled.
    #[test]
    fn a_full_pacer_earns_nothing_while_it_stays_full() {
        let t0 = Instant::now();
        let every = Duration::from_millis(100);
        let mut pacer = Pacer::new(1, every, t0);
        let first = t0 + every * 5 / 2;
        assert_eq!(pacer.take(first), Ok(()));
        assert_eq!(
            pacer.take(first + every / 2),
            Err(every / 2),
            "the interval runs from the take that emptied the bucket"
        );
    }
}

//! Where a notification, of a refusal or of a question waiting for an answer, actually goes: the host
//! desktop, or stderr.
//!
//! The policy half lives in [`crate::notify`] and is pure. This is the I/O half — the piece that
//! carries an announcement out of the process — and it is built around three constraints.
//!
//! **It never runs on the thread that hands it a refusal.** An exec verdict is rendered inside the
//! seccomp supervisor's receive loop, on the critical path of a syscall the cage is blocked on. An
//! egress refusal is reported by the proxy, a process of its own, and reaches this one on the
//! thread that applies every report ([`crate::sandbox::proxy::events`]): held up, that thread lets
//! the proxy's queue fill, and the proxy then waits. So [`Notifier::block`] only hands the block to
//! a bounded channel and returns, and the announcement is composed, redacted and delivered on a
//! dedicated thread. A notification daemon that hangs therefore cannot stall enforcement — the
//! sink's worst case is a queue that fills.
//!
//! **It is host-side, and adds nothing to the cage.** The supervisor is bwrap's parent: it holds the
//! session bus address the cage never sees (`dbus = true` is a different mechanism entirely — a
//! *private* in-cage bus). It also words every announcement, a refusal the proxy reports included,
//! so an agent can neither forge an "sbx blocked …" notification nor dismiss one that names it.
//!
//! **Everything it emits is redacted.** A block carries agent-chosen text — the host it asked for, the
//! path it ran — which can carry an injected credential, and a desktop daemon may journal a
//! notification body. So both the summary and the body pass through [`crate::sandbox::redact`] before
//! they leave the process, exactly like every other text sink, and then through
//! [`crate::sandbox::sanitize`], because the same text is laid out by whatever shows it.
//!
//! Best-effort throughout, in the shape the other host-side relays use: no session bus (ssh, cron,
//! a headless host) falls back to stderr with one warning, never a repeated one, and never a failure
//! — a launch must not break because a notification could not be delivered.

use futures_util::{FutureExt, StreamExt as _};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::notify::{Block, Coalescer, NotifyPolicy, Speak};
use crate::sandbox::console_control;
use crate::sandbox::deadline::{Settled, settle};
use crate::sandbox::locks::locked;
use crate::sandbox::notify_relay::{HostNotificationsProxy, HostSignal, signals_of};
use crate::sandbox::proxy::SecretNeedle;
use crate::sandbox::redact::{Placeholder, redact_cut_string};

/// How many pending announcements the queue holds before it starts dropping.
///
/// Bounded because the producer is an untrusted agent's behaviour: a loop retrying a blocked host
/// can generate refusals far faster than a desktop daemon renders them, and an unbounded queue would
/// turn that into unbounded memory in the supervisor. What is lost when it fills is a *repeat* — the
/// first of each distinct problem is long delivered by then — and the count is reported at teardown
/// rather than silently swallowed.
///
/// The bound is in blocks, and a queued block is held as its lens made it, before the redaction
/// that must precede any cut. Its weight is the lens's to bound: a proxy's refusal names a host of
/// at most 64 KiB, twice when it carries the command that allows it, and a reason of as much; a
/// task's is cut where it is made; an exec refusal's subject can be a loader's argument vector, at
/// most 256 KiB. A full queue of the heaviest holds some 64 MiB while a desktop is slow. The
/// repeat memory, which outlives the queue, keys on the cut fields ([`Block::key`]).
const QUEUE_CAP: usize = 256;

/// The application name every sbx notification carries, alone when there is no session to name.
const APP_NAME: &str = "sbx";

/// The application name a notification is sent under: `sbx`, or `sbx · kiro@ops-cli[4242]` once
/// there is a session to name.
///
/// The session rides here rather than in the summary because a desktop gives the sending
/// application a line of its own and shows it whole, while it truncates the summary. With two or
/// three sandboxes running at once, "which one was that?" is the first question a toast has to
/// answer, and answering it in the summary meant the answer was the first thing cut.
///
/// The label goes through [`crate::sandbox::sanitize`], as the summary and the body do: its project
/// half is the launch directory's name, which the project chose, and the daemon lays it out as it
/// does them.
fn app_name(context: &str) -> String {
    if context.is_empty() {
        APP_NAME.to_string()
    } else {
        format!("{APP_NAME} · {}", crate::sandbox::sanitize(context))
    }
}

/// The icon asked for when the mark cannot be put on disk — a freedesktop name resolved from the
/// user's theme, which is what this sink sent before it carried a mark of its own. A refusal still
/// reads as a warning, which is the part that matters.
const FALLBACK_ICON: &str = "dialog-warning";

/// The mark itself, in the two fills it is drawn in: the canonical one, and the lighter twin meant
/// for a dark desktop. Raster rather than the SVG they are drawn from, because several daemons
/// decode icons through gdk-pixbuf, which will not touch an SVG unless librsvg is installed — and
/// an icon that fails to decode is worse than one that was never sent.
///
/// Carried in the binary because the daemon is a *separate process* that opens the file itself:
/// there is no way to hand it an image held in memory. `assets/render-logo.py` regenerates both by
/// parsing the SVG, so the drawing stays the single source of truth.
static LOGO_LIGHT: &[u8] = include_bytes!("../../assets/sbx.png");
static LOGO_DARK: &[u8] = include_bytes!("../../assets/sbx-dark.png");

/// How long one announcement waits on the desktop portal for the light/dark preference before
/// signing itself in the canonical fill.
///
/// The read is a sub-millisecond round trip on a live connection, so this is not a budget — it is
/// the guard for a portal that has stopped answering, which must cost a bounded pause rather than
/// an announcement that never arrives.
const THEME_READ_TIMEOUT: Duration = Duration::from_millis(250);

/// The longest one notification call may take before the delivery is given up on.
///
/// This is the bound the teardown's `join` inherits, and it is the one the flag on the loop cannot
/// give: the flag ends the *wait for work*, while a call already in flight is a round trip to
/// something outside this process — a desktop daemon that accepted the call and does not answer
/// holds the thread, and with it the [`Notifier::finish`] that joins it. Bounded here, at the send,
/// because this is where the peer is known; a daemon that misses this window is treated as a failed
/// call, so the existing reconnect-once path runs and only a second timeout falls back to stderr.
/// Wide enough that a daemon merely busy still lands (a live call is a sub-millisecond round trip).
const DELIVER_DEADLINE: Duration = Duration::from_secs(5);

/// How long the delivery thread goes on draining the queue once teardown has asked it to stop.
///
/// A refusal fired in a session's last moments is still worth delivering, so the stop flag does
/// not discard what is queued. But a daemon that answers each call just inside [`DELIVER_DEADLINE`]
/// would hold a full queue's worth of those windows, so once this has passed the rest is counted as
/// dropped, which the teardown advisory reports, and the thread ends. The window is checked before
/// each delivery, so the one under way when it runs out still completes.
const TEARDOWN_DRAIN: Duration = Duration::from_secs(15);

/// How often the delivery thread wakes to re-check the stop flag while the queue is empty.
///
/// [`Sent::Over`] is the normal way the thread ends, but a full queue has no room for it. The flag
/// makes teardown depend on neither that nor who still holds the notifier — the same arrangement
/// the exec supervisor uses — and a quarter-second tick on an idle thread costs nothing measurable.
const STOP_POLL: Duration = Duration::from_millis(250);

/// How long the end of a session waits for its last notifications before it says so.
const SAID_AFTER: Duration = Duration::from_secs(2);

/// How long the end of a session waits for its last notifications in all, from when it said so.
/// Past every wait the delivery thread can meet one after the other, each of which has a bound of
/// its own: what this holds is a wait that has none, such as a file written on a share that is
/// gone.
const ENDS_WITHIN: Duration = Duration::from_secs(60);

const _: () =
    assert!(TEARDOWN_DRAIN.as_secs() + 8 * DELIVER_DEADLINE.as_secs() <= ENDS_WITHIN.as_secs());

/// The waits of the delivery thread and of the end of a session: [`WAITS`], but for a test.
#[derive(Debug, Clone, Copy)]
struct Waits {
    tick: Duration,
    drain: Duration,
    said: Duration,
    end: Duration,
}

const WAITS: Waits = Waits {
    tick: STOP_POLL,
    drain: TEARDOWN_DRAIN,
    said: SAID_AFTER,
    end: ENDS_WITHIN,
};

/// `urgency = normal`. A refusal is worth seeing but is not an emergency, and `critical` (2) would
/// pin the toast on screen until it is dismissed by hand — which, repeated, is what makes a person
/// turn the whole thing off.
const URGENCY_NORMAL: u8 = 1;

/// The credential set every announcement is redacted against, shared with the launch.
///
/// Shared and interior-mutable because the notifier is stood up **before** the egress proxy resolves
/// the launch's credentials — the exec supervisor needs it earlier — so the set is filled in once,
/// after the fact, rather than making the notifier's construction wait on a resolution it does not
/// otherwise depend on. The session record, the portal's relay and the header of a detached session's
/// log redact against the same set.
pub(crate) type Needles = Arc<RwLock<Vec<SecretNeedle>>>;

/// Add `needles` to the set the notifier redacts its announcements against, skipping any it already
/// holds.
///
/// **Added to, never replacing.** One session's notifier also serves the per-invocation proxies its
/// declared tasks stand up, and each of those resolves its own credentials; replacing would let a
/// task's set erase the session's, and the erased value would then reach a notification body
/// unredacted. The union is bounded by the number of *distinct* credentials declared rather than by
/// the number of invocations, because an identical needle is recognised and skipped.
///
/// One definition, because three callers publish: a broker, as its own credential resolves, the
/// egress proxy, once its credentials first do, and a refresh, when an upstream refusal produces a
/// new value. A set seeded once and never added to is a notifier redacting against a superseded
/// value.
///
/// A poisoned lock publishes nothing rather than failing the caller. The alternative would be to end
/// a launch, or a refresh, over an announcement's redaction: the notifier still holds every needle
/// published before the poisoning, and what is lost is a value no announcement may yet carry.
///
/// Each is added with the spellings a line shows it under ([`super::redact::as_lines_spell`]): what
/// redacts against this set reads lines, and a line is cleaned as its event is made, ahead of the
/// redaction.
pub(crate) fn publish_needles(shared: &Needles, needles: &[SecretNeedle]) {
    let Ok(mut held) = shared.write() else {
        return;
    };
    for needle in super::redact::as_lines_spell(needles) {
        let known = held
            .iter()
            .any(|n| n.name() == needle.name() && n.as_bytes() == needle.as_bytes());
        if !known {
            held.push(needle);
        }
    }
}

/// The launch's notification wiring, passed as one value so the notifier and the credential set it
/// redacts against cannot be handed over separately — a notifier attached without its needles would
/// announce unredacted text, which is the failure this whole path is built to avoid.
///
/// Its `Debug` deliberately omits the needle set: those are the credential values themselves, and a
/// derived `Debug` would print them into whatever line a caller formatted.
pub(crate) struct NotifyWiring {
    pub(crate) notifier: Arc<Notifier>,
    pub(crate) needles: Needles,
}

impl std::fmt::Debug for NotifyWiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyWiring")
            .field("notifier", &self.notifier)
            .field("needles", &"<redacted>")
            .finish()
    }
}

/// The queue's consumer side: where a block is delivered once the policy has decided to speak.
///
/// A trait so the delivery mechanism is swappable, and so the tests exercise the whole
/// decide-render-redact-deliver path against a recording sink — no notification daemon on the
/// machine running them.
pub(crate) trait Sink: Send {
    /// Deliver one announcement. `replaces` is the id of this problem's previous notification, when
    /// there was one, so a repeat updates that toast in place.
    ///
    /// `Ok(Some(id))` is the id the transport assigned; `Ok(None)` a delivery by a transport that has
    /// no ids to revise (stderr). `Err(())` means the transport is **gone** — not that this one
    /// announcement failed — and the caller replaces the sink rather than going quiet, which is the
    /// difference between "your daemon restarted" and "you stopped being told anything".
    fn deliver(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
    ) -> Result<Option<u32>, ()>;

    /// [`deliver`](Sink::deliver) an announcement that has no line of its own on standard error,
    /// because its lens prints one there or was told not to ([`Notifier::ask_off_stderr`]). The
    /// same thing for a sink that writes nothing there, which is what this default is for.
    fn deliver_off_stderr(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        self.deliver(summary, body, replaces)
    }

    /// [`deliver`](Sink::deliver) a question, which a transport that hears clicks has lead to the
    /// page it is answered on. `off_stderr` is for the question that has a line of its own there
    /// ([`deliver_off_stderr`](Sink::deliver_off_stderr)).
    fn put(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
        off_stderr: bool,
    ) -> Result<Option<u32>, ()> {
        if off_stderr {
            self.deliver_off_stderr(summary, body, replaces)
        } else {
            self.deliver(summary, body, replaces)
        }
    }

    /// See to the click made since the last call, if any. Nothing for a transport that hears none.
    fn attend(&mut self) {}

    /// Take back the notifications `ids`, whose questions were answered. Nothing for a transport that
    /// gives no id, which is what this default is for.
    fn close(&mut self, _ids: &[u32]) {}
}

/// One stderr line for an announcement: `session: summary: body`, dropping whichever part is
/// absent. Pure, so the empty cases are pinned by tests rather than read off a terminal.
///
/// A refusal with nothing to add has an empty body, and a launch that is not a session has no
/// context, so both ends have to disappear cleanly instead of stranding a separator.
///
/// One line, and the sanitising here is what keeps it one. Every announcement carries a subject the
/// cage chose — an exec target read out of a process's memory, a destination host off the wire, a
/// task name — and this is the sink that puts it on a line, in a terminal or in the log a detached
/// session leaves behind for `sbx logs`. A newline in a subject would add a line of the cage's
/// writing there, and an escape would drive the terminal. The delivery loop has sanitized the
/// summary and the body already, for every sink; doing it again here changes nothing on them, and
/// keeps the line one line whoever composes it.
///
/// All three parts, the session label included. It reads like sbx's own text and is not: its
/// project half is the launch directory's *name*, which the project chose and which Linux lets
/// carry a newline or an escape as readily as any path the cage names. A label is the one part of
/// the line a reader takes on trust, so it is the worst part to leave writable.
fn stderr_line(context: &str, summary: &str, body: &str) -> String {
    let context = crate::sandbox::sanitize(context);
    let context = context.as_str();
    let summary = crate::sandbox::sanitize(summary);
    let body = crate::sandbox::sanitize(body);
    match (context, body.as_str()) {
        ("", "") => summary,
        ("", _) => format!("{summary}: {body}"),
        (ctx, "") => format!("{ctx}: {summary}"),
        (ctx, _) => format!("{ctx}: {summary}: {body}"),
    }
}

/// The fallback sink: one stderr line per announcement, in the diagnostic family's shape.
///
/// Used when there is no session bus to reach. It has no ids and no replacement, so an `always` event
/// prints a line per occurrence — on a terminal that is the expected behaviour, and the desktop
/// sink's in-place update has no meaning here.
struct StderrSink {
    /// The session this sink speaks for. A terminal has no application header to carry it, so what
    /// the desktop shows beside the icon is prefixed onto the line here — otherwise falling back to
    /// stderr would quietly lose which sandbox a refusal came from.
    context: String,
}

impl Sink for StderrSink {
    fn deliver(
        &mut self,
        summary: &str,
        body: &str,
        _replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        crate::diag::warn(&stderr_line(&self.context, summary, body));
        // stderr cannot go away, so this sink never asks to be replaced — it is what replacement
        // falls back *to*.
        Ok(None)
    }

    /// Nothing: a line is all this sink has to give.
    fn deliver_off_stderr(
        &mut self,
        _summary: &str,
        _body: &str,
        _replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        Ok(None)
    }
}

/// The PowerShell fragment that raises one Windows toast showing `texts`, each carried as base64 and
/// decoded by the script itself. Pure, so the encoding is pinned by a test rather than by a terminal.
///
/// Two texts are a title and a body (`ToastText02`), three a title and two lines under it
/// (`ToastText04`); the texts past the third are not shown.
///
/// Every text is the cage's writing: a refused host, an exec target, a task name, or the whole of a
/// caged app's notification. They are
/// sanitised first, which takes the control characters and newlines out, and then never appear in
/// the script as text at all: what the script holds is their UTF-8 in base64, whose alphabet has no
/// quote of any kind, inside a literal sbx wrote. Escaping them into a single-quoted literal is not
/// enough. PowerShell closes such a literal on the typographic quotes U+2018 to U+201B as well as on
/// `'`, so a doubled ASCII quote leaves four other ways out, and a way out of the literal is a shell
/// on the Windows side, which is a boundary this sandbox exists to keep.
///
/// The application id is PowerShell's own. A toast has to be raised under an id Windows already
/// knows, and registering one for `sbx` would mean writing to the Windows registry from Linux as a
/// side effect of a notification. The visible cost is the name on the toast, which reads
/// "Windows PowerShell"; the alternative costs a write to another operating system's configuration.
fn toast_script(texts: &[&str]) -> String {
    let texts = &texts[..texts.len().min(3)];
    let template = if texts.len() == 3 {
        "ToastText04"
    } else {
        "ToastText02"
    };
    let lines: String = texts
        .iter()
        .enumerate()
        .map(|(i, text)| {
            format!(
                "$t.Item({i}).AppendChild($x.CreateTextNode(\
                 [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))) > $null\n",
                crate::config::base64_encode(crate::sandbox::sanitize(text).as_bytes())
            )
        })
        .collect();
    format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, \
         ContentType=WindowsRuntime] > $null\n\
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, \
         ContentType=WindowsRuntime] > $null\n\
         $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent(\
         [Windows.UI.Notifications.ToastTemplateType]::{template})\n\
         $t = $x.GetElementsByTagName('text')\n\
         {lines}\
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier(\
         '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe'\
         ).Show([Windows.UI.Notifications.ToastNotification]::new($x))\n",
    )
}

/// Whether a toast raised from here would be drawn where somebody can see it: the Windows session
/// the interop lands in against the one the desktop shell runs in.
///
/// They disagree when the distribution was first started from outside the desktop — a service, a
/// remote shell, a scheduled task — because WSL's interop belongs to whichever session started it.
/// A toast raised into the services session is delivered with no error and drawn where nobody
/// looks, so this is read once per launch and reported once, rather than left to be discovered by
/// a refusal that seemed not to happen.
fn toast_is_visible() -> Option<bool> {
    // See `read_windows_color_scheme`: interop is a `PATH` lookup like any other, so it takes the
    // search that refuses the relative entry which would resolve it from the project tree, and
    // that weighs each match's owner and mode. WSL presents the Windows drive with the mount's own
    // `uid=` and a mode following the caller's write access, so a binary shipped under `System32`
    // is owned by this user and not world-writable, while one planted beside it is not.
    let powershell = crate::store::find_trusted_on_path("powershell.exe")?;
    toast_is_visible_through(&powershell, DELIVER_DEADLINE)
}

/// [`toast_is_visible`] asked of `powershell`, each of its two questions waited for no longer than
/// `deadline`.
///
/// Bounded because the check runs on the delivery thread, which the teardown joins: an interop that
/// does not answer would hold the session's end with it. An unanswered question is an unknown
/// session, which is reported as such.
fn toast_is_visible_through(powershell: &std::path::Path, deadline: Duration) -> Option<bool> {
    let ask = |script: &str| -> Option<u32> {
        let out = crate::sandbox::resolver::output_within(
            std::process::Command::new(powershell).args(["-NoProfile", "-Command", script]),
            deadline,
            "`powershell.exe`",
        )
        .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    };
    let interop = ask("(Get-Process -Id $PID).SessionId")?;
    let desktop = ask("(Get-Process -Name explorer | Select-Object -First 1).SessionId")?;
    Some(interop == desktop)
}

/// How many of a [`Toaster`]'s toasts may be on their way to Windows at once.
///
/// Each one is a `powershell.exe` started on the Windows side and not waited for, and one takes about
/// a second to start .NET and raise its toast. A cage that has a refusal announced, or that calls
/// `Notify`, in a loop would otherwise start them as fast as it can ask, on the host's processors.
pub(crate) const TOASTS_IN_FLIGHT: usize = 4;

/// How long a toast may be on its way before the launcher raising it is ended on this side and its
/// place given back. Far past what one takes, so that what is ended is one that hangs, and would
/// otherwise count among [`TOASTS_IN_FLIGHT`] for the rest of the session.
const TOAST_DEADLINE: Duration = Duration::from_secs(30);

/// Why a toast was not handed to Windows.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unraised {
    /// [`TOASTS_IN_FLIGHT`] of them are still on their way.
    Busy,
    /// There is no trusted `powershell.exe` on the `PATH`, or it could not be started.
    NoLauncher,
}

/// The interop launcher toasts are raised through, and the toasts it has raised that are still
/// running. Shared by sbx's own refusals ([`WslToastSink`]) and a caged app's notifications under
/// WSL ([`super::notify_relay`]).
#[derive(Default)]
pub(crate) struct Toaster {
    /// The interop launcher, searched for once and kept — including the answer "there is none",
    /// which is `Some(None)`, so a host without one does not pay for a search per toast either.
    ///
    /// Filled on the first toast rather than at construction, for the reason
    /// [`WslToastSink::diagnosed`] gives: work placed in front of the first announcement is work a
    /// short launch never gets past. Worth keeping at all because the search weighs each match's
    /// owner and mode, which costs a `stat` per candidate, and under WSL several `PATH` entries
    /// are on the Windows drive — once per launcher, not once per toast.
    powershell: Option<Option<std::path::PathBuf>>,
    /// The toasts already handed to Windows and when each was, kept so they can be counted, ended
    /// past [`TOAST_DEADLINE`] and reaped.
    ///
    /// A toast is spawned and never waited on, deliberately: an announcement must not cost a
    /// launch an interop round-trip of its own time. A child nobody waits on stays a zombie in the
    /// supervisor's table until the supervisor itself exits, and the supervisor outlives the
    /// session — one entry per toast raised, on a process whose whole job is to keep running. They
    /// are reaped on the way into the next toast, which is the next moment the owner is alive and
    /// not in a hurry.
    pending: Vec<(Instant, std::process::Child)>,
}

impl Toaster {
    /// Hand one toast showing `texts` (see [`toast_script`]) to Windows, without waiting for it.
    pub(crate) fn raise(&mut self, texts: &[&str]) -> Result<(), Unraised> {
        let now = Instant::now();
        reap_finished(&mut self.pending, now);
        if self.pending.len() >= TOASTS_IN_FLIGHT {
            return Err(Unraised::Busy);
        }
        // The lookup the visibility probe takes, so a binary that probe refused is never the one
        // a toast is spawned from.
        if self.powershell.is_none() {
            self.powershell = Some(crate::store::find_trusted_on_path("powershell.exe"));
        }
        let Some(powershell) = self.powershell.as_ref().and_then(Option::as_ref) else {
            return Err(Unraised::NoLauncher);
        };
        let child = std::process::Command::new(powershell)
            .args(["-NoProfile", "-Command", &toast_script(texts)])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| Unraised::NoLauncher)?;
        self.pending.push((now, child));
        Ok(())
    }

    /// A toaster that raises through `launcher` rather than the `powershell.exe` a `PATH` search
    /// would find.
    #[cfg(test)]
    pub(crate) fn with_launcher(launcher: std::path::PathBuf) -> Toaster {
        Toaster {
            powershell: Some(Some(launcher)),
            pending: Vec::new(),
        }
    }

    /// Count `child` as a toast still on its way to Windows.
    #[cfg(test)]
    pub(crate) fn hold(&mut self, child: std::process::Child) {
        self.pending.push((Instant::now(), child));
    }
}

/// The WSL sink: a Windows toast, **and** the stderr line the fallback would have printed.
///
/// Both, deliberately. Nothing in the toast call reports whether it was seen: a session mismatch,
/// Focus Assist, or a per-application notification setting each swallow it and return success. The
/// stderr line is what sbx already gave a WSL user, so keeping it trades a duplicate line for the
/// certainty that a refusal is never announced into silence — and the duplicate is only ever seen
/// by someone who also got the toast.
struct WslToastSink {
    context: String,
    /// Whether the session check below has been made. It costs two interop round-trips, so it is
    /// made once, and **after** the first announcement has already been delivered: made at
    /// construction it sat in front of the delivery loop, and a launch short enough to finish
    /// inside it lost its refusal entirely. Measured — a cage that refused a request and exited
    /// announced nothing at all.
    diagnosed: bool,
    toaster: Toaster,
}

/// Drop the toasts that have finished by `now`, keeping those still running, and end the ones that
/// have been on their way for [`TOAST_DEADLINE`]. One just ended may be kept until the next call,
/// when it has gone.
///
/// `try_wait` is what reaps: it collects the status of a child that has exited, and answers `None`
/// for one that has not. A child dropped without that is never collected at all, so the ones that
/// answered are the ones removed here.
fn reap_finished(pending: &mut Vec<(Instant, std::process::Child)>, now: Instant) {
    pending.retain_mut(|(raised, child)| {
        if now.saturating_duration_since(*raised) >= TOAST_DEADLINE {
            let _ = child.kill();
        }
        matches!(child.try_wait(), Ok(None))
    });
}

impl Sink for WslToastSink {
    fn deliver(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        crate::diag::warn(&stderr_line(&self.context, summary, body));
        self.deliver_off_stderr(summary, body, replaces)
    }

    fn deliver_off_stderr(
        &mut self,
        summary: &str,
        body: &str,
        _replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        // Detached and not waited for: a toast is an announcement, and a launch must not spend an
        // interop round-trip of its own time on one. A failure to spawn is not a transport that is
        // gone either — the stderr half is the delivery that always lands — so this sink never
        // asks to be replaced. That half is also all a refusal gets while Windows is still raising
        // the toasts of the ones before it.
        let _ = self.toaster.raise(&[summary, body]);
        if !self.diagnosed {
            self.diagnosed = true;
            // Last, so neither the stderr line nor the toast waits on it. What it explains is a
            // toast that was raised and not seen, which is only worth explaining once the first
            // one has been raised.
            match toast_is_visible() {
                Some(false) => crate::diag::note(
                    "this distribution was first started outside the Windows desktop session, so \
                     a toast raised from it is drawn where nobody sees it — the refusals are on \
                     stderr; `wsl --shutdown` and a launch from the desktop restores them",
                ),
                Some(true) => {}
                None => crate::diag::note(
                    "could not tell which Windows session a toast is drawn in — the refusals are \
                     on stderr as well as raised",
                ),
            }
        }
        Ok(None)
    }
}

/// The desktop a host with no notification daemon on its session bus still has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonlessDesktop {
    /// A WSL distribution: the desktop is Windows, which takes a toast through its own API.
    Windows,
    /// A Lima guest on a Mac: the desktop is the Mac's, reached through the notification directory
    /// the guest mounts from it.
    Mac,
    /// Neither: nothing on this host shows a notification.
    None,
}

/// Where a notification goes on a host whose session bus has no daemon to take it.
///
/// One decision for both writers: sbx's own refusals ([`Notifier`]) and a caged app's
/// notifications ([`super::notify_relay`]) ask it, so the two cannot disagree about which desktop
/// a host has. Asked only once a daemon has failed to answer, so a host with one keeps it.
pub(crate) fn desktop_without_daemon() -> DaemonlessDesktop {
    if crate::sandbox::wsl::host_is_wsl() {
        DaemonlessDesktop::Windows
    } else if crate::sandbox::lima_mac::mounted(crate::sandbox::lima_mac::NOTIFY_MOUNT) {
        DaemonlessDesktop::Mac
    } else {
        DaemonlessDesktop::None
    }
}

/// The Mac sink: a note in the queue the Mac's agent raises in Notification Center, **and** the
/// stderr line the fallback would have printed.
///
/// Both, for the reason [`WslToastSink`] gives: nothing tells the guest whether the note was raised.
/// The agent may not be running, the user may have silenced its notifications, or the queue may be
/// full, in which case no note is written at all. The stderr line is the delivery that always lands.
struct MacNoteSink {
    context: String,
    /// The notification channel's root, [`crate::sandbox::lima_mac::NOTIFY_MOUNT`] outside tests.
    dir: std::path::PathBuf,
}

impl Sink for MacNoteSink {
    fn deliver(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        crate::diag::warn(&stderr_line(&self.context, summary, body));
        self.deliver_off_stderr(summary, body, replaces)
    }

    fn deliver_off_stderr(
        &mut self,
        summary: &str,
        body: &str,
        _replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        // A note that cannot be written is not a transport that is gone: the stderr line landed.
        // The summary is the title, and the line a Linux desktop gives the sending application
        // rides as the subtitle, so the note says which session refused.
        let _ = crate::sandbox::lima_mac::queue_note(
            &self.dir,
            crate::sandbox::lima_mac::NoteSource::Sbx,
            summary,
            &app_name(&self.context),
            body,
        );
        Ok(None)
    }
}

/// The desktop sink: `org.freedesktop.Notifications.Notify` on the host session bus.
///
/// Holds the connection for the session's lifetime — one connection, one thread, and the async work
/// driven by `zbus::block_on` so nothing async escapes this module (the same arrangement the
/// in-cage relays use; sbx's own world is std threads).
struct DesktopSink {
    proxy: crate::sandbox::notify_relay::HostNotificationsProxy<'static>,
    /// The desktop portal's Settings interface on the same connection, for the light/dark
    /// preference. Bound once and held: binding is not free next to the read it serves, and this is
    /// read on every announcement. `None` when there is no portal — the ordinary case on a plain
    /// window manager — and the mark is then sent in its canonical fill.
    settings: Option<crate::sandbox::theme_relay::HostSettingsProxy<'static>>,
    /// The name this sink announces under, session included. Fixed for the session: which sandbox
    /// is speaking cannot change under a running launch.
    app_name: String,
    /// The bus itself, on the same connection, asked who the daemon is before each announcement.
    bus: zbus::fdo::DBusProxy<'static>,
    /// The daemon that gave the ids in `given`, by the name the bus gave its connection, which no
    /// other connection to that bus ever has. `None` before the first announcement, and when nothing
    /// owned the name at the last one: a daemon the bus starts on demand may not be running.
    daemon: Option<zbus::names::OwnedUniqueName>,
    /// The notifications of this sink that `daemon` still answers for: what a repeat may revise.
    ///
    /// A daemon that is restarted counts its ids from the start again, so one an earlier daemon gave
    /// names whatever the new one has shown under it, another application's notification included.
    /// The connection does not end with the daemon, so nothing else says it was replaced.
    given: HashSet<u32>,
    /// The clicks on the notifications of questions, once one was shown that takes them.
    clicks: Option<Clicks>,
    /// The data directory, where the console that opens the page of what waits is found. `None`
    /// leaves the questions with no click.
    data_dir: Option<std::path::PathBuf>,
    /// The bus this sink is bound to, so a reconnect goes back to the **same** bus rather than to
    /// whatever the ambient environment names. `None` is the session bus, which is the production
    /// case; a test binds a private one and must not have its retry escape onto the user's desktop.
    address: Option<String>,
}

/// Drive one notification call to completion under [`DELIVER_DEADLINE`], or report it failed.
///
/// A timeout is reported as the call's own failure rather than as its own kind, so the caller's
/// reconnect-once path applies unchanged: a daemon that was restarted and one that stopped
/// answering are the same problem from here, and the answer to both is a fresh connection before
/// giving up on the transport.
fn bounded_notify<T>(call: impl std::future::Future<Output = Result<T, ()>>) -> Result<T, ()> {
    bounded_notify_within(call, DELIVER_DEADLINE)
}

/// [`bounded_notify`] with the bound as an argument, so a test can drive the giving-up branch
/// without waiting the real window out.
fn bounded_notify_within<T>(
    call: impl std::future::Future<Output = Result<T, ()>>,
    deadline: Duration,
) -> Result<T, ()> {
    zbus::block_on(async {
        futures_util::select! {
            sent = call.fuse() => sent,
            _ = futures_util::FutureExt::fuse(async_io::Timer::after(deadline)) => Err(()),
        }
    })
}

/// Whether the daemon `now` serving the notifications name is the one that was serving it `before`.
///
/// Nobody is never the same as nobody: between two moments when nothing owned the name a daemon may
/// have been started, counted, and gone. Generic over how a daemon is named, so the rule is tested
/// without a bus.
fn same_daemon<T: PartialEq>(before: Option<T>, now: Option<T>) -> bool {
    now.is_some() && before == now
}

/// The action a click on the notification itself invokes, by the name the specification gives it.
const CLICK: &str = "default";

/// The clicks on the notifications of one sink, as the daemon signals them.
///
/// Read on a thread of its own, for as long as this is held. A connection receives nothing more, the
/// answer to a call included, while a stream of it holds as many messages as it has room for, and a
/// daemon may tell every connection what became of every application's notifications. A cage that has
/// some raised and closed in a loop would hold up the refusals of its own session.
struct Clicks {
    heard: Arc<Mutex<Heard>>,
    /// Closed with this, which ends the thread.
    _held: async_channel::Sender<()>,
}

/// What was heard of the notifications that take a click.
#[derive(Default)]
struct Heard {
    /// Their ids. The daemon signals the clicks of every application it shows.
    of: HashSet<u32>,
    /// The activation token of the click to come, and the notification it is for.
    token: Option<(u32, String)>,
    /// The last click that was not seen to: the notification, and the token that came with it.
    clicked: Option<(u32, Option<String>)>,
}

impl Heard {
    /// Take `signal` in. A daemon sends the token of a click just before the click.
    fn take_in(&mut self, signal: HostSignal) {
        match signal {
            HostSignal::Token(id, token) if self.of.contains(&id) => {
                self.token = Some((id, token));
            }
            HostSignal::Action(id, key) if key == CLICK && self.of.contains(&id) => {
                let token = self.token.take().filter(|(of, _)| *of == id);
                self.clicked = Some((id, token.map(|(_, token)| token)));
            }
            _ => {}
        }
    }
}

impl Clicks {
    /// Hear what the daemon behind `proxy` signals from now on, or `None` where that cannot be: the
    /// notifications are then shown with no click.
    async fn hear(proxy: &HostNotificationsProxy<'static>) -> Option<Clicks> {
        let mut signals = signals_of(proxy).await.ok()?;
        let heard = Arc::<Mutex<Heard>>::default();
        let (held, let_go) = async_channel::bounded::<()>(1);
        let hears = Arc::clone(&heard);
        std::thread::Builder::new()
            .name("sbx-notify-clicks".to_string())
            .spawn(move || {
                zbus::block_on(async {
                    loop {
                        let signal = futures_util::select! {
                            _ = let_go.recv().fuse() => break,
                            signal = signals.next().fuse() => signal,
                        };
                        match signal {
                            Some(Some((_, signal))) => locked(&hears).take_in(signal),
                            // One this has no use for, or that did not decode.
                            Some(None) => {}
                            // The connection is gone, and the sink will make another.
                            None => break,
                        }
                    }
                });
            })
            .ok()?;
        Some(Clicks { heard, _held: held })
    }
}

/// One notification call over already-bound proxies. Separated from [`DesktopSink::deliver`] so the
/// retry after a reconnect runs exactly the same code as the first attempt.
async fn notify_over(
    proxy: &crate::sandbox::notify_relay::HostNotificationsProxy<'static>,
    settings: Option<&crate::sandbox::theme_relay::HostSettingsProxy<'static>>,
    app_name: &str,
    summary: &str,
    body: &str,
    replaces: Option<u32>,
    clickable: bool,
) -> Result<u32, ()> {
    let icon = icon_for(settings).await;
    let mut hints = std::collections::HashMap::new();
    if let Ok(v) = zbus::Variant::from(URGENCY_NORMAL).try_into() {
        hints.insert("urgency".to_string(), v);
    }
    if let Ok(v) = zbus::Variant::from("security").try_into() {
        hints.insert("category".to_string(), v);
    }
    // The same icon under the 1.2 hint as well as the `app_icon` argument, because daemons differ
    // in which of the two they read. Only when it is a real file: a theme name is what `app_icon`
    // is for, and a daemon that failed to resolve it under `image-path` could render nothing at
    // all rather than falling back.
    if icon != FALLBACK_ICON
        && let Ok(v) = zbus::Variant::from(icon).try_into()
    {
        hints.insert("image-path".to_string(), v);
    }
    proxy
        .notify(
            app_name,
            replaces.unwrap_or(0),
            icon,
            summary,
            body,
            // The action of the notification itself, which a click anywhere on it invokes. No
            // button beside it: a one-click "allow" is a decision that belongs where what is asked
            // is read whole, not on a toast.
            if clickable {
                vec![CLICK.to_string(), "Answer it".to_string()]
            } else {
                Vec::new()
            },
            hints,
            // Let the daemon apply its own default timeout.
            -1,
        )
        .await
        .map_err(|_| ())
}

/// The icon one announcement is signed with: the mark in the fill the desktop is wearing **now**,
/// or [`FALLBACK_ICON`] when it could not be put on disk.
///
/// The preference is read per announcement rather than resolved once, so a desktop switched from
/// light to dark mid-session is followed rather than remembered. That costs one round trip on a
/// connection this sink already holds — less than the `Notify` call it accompanies — and it happens
/// only when there is something to announce, which the coalescer already makes rare.
async fn icon_for(
    settings: Option<&crate::sandbox::theme_relay::HostSettingsProxy<'static>>,
) -> &'static str {
    mark_for(marks(), prefers_dark(settings).await)
}

/// Which mark to send for a desktop that is (or is not) dark. Pure, so the fallback ladder is
/// pinned by tests without a portal, a bus, or a disk.
///
/// Either fill beats a theme name, so a missing twin falls back to the other one before giving up
/// on the mark entirely: the point of the two files is the *nuance*, and losing the nuance is not a
/// reason to lose the identity.
fn mark_for(marks: &'static Marks, dark: bool) -> &'static str {
    let (first, second) = if dark {
        (&marks.dark, &marks.light)
    } else {
        (&marks.light, &marks.dark)
    };
    first
        .as_deref()
        .or(second.as_deref())
        .unwrap_or(FALLBACK_ICON)
}

/// Whether the desktop says it is dark, bounded by [`THEME_READ_TIMEOUT`]. Anything else — no
/// portal, no answer, an answer that is not `prefer-dark` — is light, which is the canonical fill.
async fn prefers_dark(
    settings: Option<&crate::sandbox::theme_relay::HostSettingsProxy<'static>>,
) -> bool {
    let Some(settings) = settings else {
        return false;
    };
    let scheme = futures_util::select! {
        scheme = crate::sandbox::theme_relay::color_scheme_of(settings).fuse() => scheme,
        _ = futures_util::FutureExt::fuse(async_io::Timer::after(THEME_READ_TIMEOUT)) => None,
    };
    scheme.as_deref() == Some("prefer-dark")
}

/// Where each fill of the mark ended up on disk, `None` for one that could not be written.
#[derive(Debug, Default, PartialEq, Eq)]
struct Marks {
    light: Option<String>,
    dark: Option<String>,
}

/// The marks on disk, written on first use and remembered for the process.
///
/// Both fills are written, not just the one the desktop wants right now: they cost a kilobyte
/// between them, and having both means switching theme mid-session changes which path is sent
/// rather than rewriting a file a daemon may be reading.
fn marks() -> &'static Marks {
    static WRITTEN: std::sync::OnceLock<Marks> = std::sync::OnceLock::new();
    WRITTEN.get_or_init(|| {
        let Some(layout) = crate::store::Layout::from_env() else {
            return Marks::default();
        };
        Marks {
            light: write_mark(&layout.icon_path(false), LOGO_LIGHT),
            dark: write_mark(&layout.icon_path(true), LOGO_DARK),
        }
    })
}

/// Put `bytes` at `path` and answer with the path, or `None` if it could not be placed there.
///
/// Split from [`marks`] so the whole write is testable against a directory of the test's choosing,
/// without an environment variable a parallel test would race on.
///
/// Two properties matter here and neither is decoration. The write is **atomic** — a private name
/// then a rename — because a daemon may be opening the previous copy at that moment, and half a
/// PNG renders as nothing. And it is **skipped when the bytes already match**, which is the
/// ordinary case: the file is only rewritten on the first launch after the mark itself changes.
fn write_mark(path: &std::path::Path, bytes: &[u8]) -> Option<String> {
    let named = path.to_str()?.to_string();
    // Both properties are [`super::atomicfile::write_atomic_if_changed`]'s: the temp sibling it renames
    // is named by pid, so two launches writing the mark at once cannot interleave into one file
    // (whichever renames last wins, and both wrote the same bytes).
    super::atomicfile::write_atomic_if_changed(path, bytes).ok()?;
    Some(named)
}

impl DesktopSink {
    /// Connect to the session bus and bind the notifications proxy, or `None` when there is no bus to
    /// reach (a headless or `ssh` session, a cron run) or no daemon serving the interface.
    fn connect(context: &str) -> Option<DesktopSink> {
        let layout = crate::store::Layout::from_env();
        Some(DesktopSink {
            data_dir: layout.map(|layout| layout.data_dir().to_path_buf()),
            ..DesktopSink::connect_to(None, app_name(context))?
        })
    }

    /// [`connect`](DesktopSink::connect) against a named bus address rather than the ambient session
    /// one — the seam the reconnect test drives, so that path is exercised against a real bus and a
    /// real daemon going away, without touching the user's desktop.
    fn connect_to(address: Option<&str>, app_name: String) -> Option<DesktopSink> {
        Self::connect_within(address, app_name, DELIVER_DEADLINE)
    }

    /// [`connect_to`](Self::connect_to) with the bound as an argument, so a test can drive the
    /// giving-up branch without waiting the real window out.
    ///
    /// Bounded for the reason the send is, and by the same window: the reconnect runs on the
    /// delivery thread, which `Drop` joins. `Drop` reasons about the wait it can inherit as three
    /// `DELIVER_DEADLINE` windows — a timed-out call, this reconnect, then the retry that follows
    /// it — and that arithmetic only holds if the reconnect between them is bounded too. A
    /// bus that accepts the connection and never answers `GetServerInformation` is exactly the peer
    /// the send guards against, met one step earlier.
    fn connect_within(
        address: Option<&str>,
        app_name: String,
        deadline: Duration,
    ) -> Option<DesktopSink> {
        zbus::block_on(async {
            futures_util::select! {
                sink = Self::bind(address, app_name).fuse() => sink,
                _ = FutureExt::fuse(async_io::Timer::after(deadline)) => None,
            }
        })
    }

    /// The connection itself: bind the bus, prove something serves the interface, bind the portal.
    /// Unbounded on purpose — [`connect_within`](Self::connect_within) owns the window.
    async fn bind(address: Option<&str>, app_name: String) -> Option<DesktopSink> {
        let conn = match address {
            Some(addr) => zbus::connection::Builder::address(addr)
                .build()
                .await
                .ok()?,
            None => zbus::Connection::session().await.ok()?,
        };
        let proxy = crate::sandbox::notify_relay::HostNotificationsProxy::new(&conn)
            .await
            .ok()?;
        // Ask the daemon what it is: proof that something actually serves the interface, rather
        // than discovering it at the first refusal — when the fallback would be too late to warn
        // about. The answer itself is not used.
        proxy.get_server_information().await.ok()?;
        // The portal is optional: a desktop without one simply never says it is dark. Bound
        // here so a reconnect rebinds it alongside the notifications proxy, on the same
        // connection, rather than leaving a proxy pointing at a connection that has gone.
        let settings = crate::sandbox::theme_relay::bind_host_settings(&conn).await;
        Some(DesktopSink {
            bus: zbus::fdo::DBusProxy::new(&conn).await.ok()?,
            daemon: None,
            given: HashSet::new(),
            clicks: None,
            data_dir: None,
            proxy,
            settings,
            app_name,
            address: address.map(str::to_string),
        })
    }

    /// Learn which daemon serves the bus now, and forget the ids of one it replaced.
    async fn meet_daemon(&mut self) {
        let name = zbus::names::BusName::try_from("org.freedesktop.Notifications");
        let daemon = match name {
            Ok(name) => self.bus.get_name_owner(name).await.ok(),
            Err(_) => None,
        };
        if !same_daemon(self.daemon.as_ref(), daemon.as_ref()) {
            self.given.clear();
            if let Some(clicks) = &self.clicks {
                *locked(&clicks.heard) = Heard::default();
            }
        }
        self.daemon = daemon;
    }

    /// Whether the daemon tells of clicks, which the specification leaves to it: one that does not
    /// may show an action as a button that does nothing. They are heard from the first time on.
    async fn hears_clicks(&mut self) -> bool {
        let can = self.proxy.get_capabilities().await.unwrap_or_default();
        if !can.iter().any(|what| what == "actions") {
            return false;
        }
        if self.clicks.is_none() {
            self.clicks = Clicks::hear(&self.proxy).await;
        }
        self.clicks.is_some()
    }

    /// Announce once over the connection held, revising `replaces` only when it names a notification
    /// the daemon now serving the bus gave this sink. A `clickable` one takes a click where the
    /// daemon tells of it.
    async fn announce(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
        clickable: bool,
    ) -> Result<u32, ()> {
        self.meet_daemon().await;
        let clickable = clickable && self.hears_clicks().await;
        let replaces = replaces.filter(|id| self.given.contains(id));
        let id = notify_over(
            &self.proxy,
            self.settings.as_ref(),
            &self.app_name,
            summary,
            body,
            replaces,
            clickable,
        )
        .await?;
        // A daemon that had already let go of the notification answers with a new one.
        if let Some(revised) = replaces {
            self.given.remove(&revised);
        }
        self.given.insert(id);
        if let Some(clicks) = self.clicks.as_ref().filter(|_| clickable) {
            locked(&clicks.heard).of.insert(id);
        }
        Ok(id)
    }

    /// Deliver, and on failure **reconnect once** before giving up on the transport.
    ///
    /// The connection is bound once, at launch, and a session outlives a great deal: restart
    /// `gnome-shell` (or any other daemon serving the interface) and every later call on the old
    /// connection fails. Without this, a sandbox would simply stop announcing refusals — silently,
    /// which is the one failure mode this whole path exists to prevent. So a failed call is retried
    /// on a fresh connection, and only a failed *reconnect* reports the transport gone.
    fn say(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
        clickable: bool,
    ) -> Result<Option<u32>, ()> {
        let sent = bounded_notify(self.announce(summary, body, replaces, clickable));
        if let Ok(id) = sent {
            return Ok(Some(id));
        }
        // Every proxy rides the connection that just went away, so all of them are replaced, and
        // with them what was known of the daemon behind it: the retry posts a fresh notification
        // rather than trying to revise one that may no longer exist.
        let again = DesktopSink::connect_to(self.address.as_deref(), self.app_name.clone());
        let again = again.ok_or(())?;
        *self = DesktopSink {
            data_dir: self.data_dir.take(),
            ..again
        };
        bounded_notify(self.announce(summary, body, None, clickable)).map(Some)
    }
}

impl Sink for DesktopSink {
    fn deliver(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
    ) -> Result<Option<u32>, ()> {
        self.say(summary, body, replaces, false)
    }

    /// With a click only while a console runs: one that leads nowhere would be a promise.
    fn put(
        &mut self,
        summary: &str,
        body: &str,
        replaces: Option<u32>,
        _off_stderr: bool,
    ) -> Result<Option<u32>, ()> {
        let console = self.data_dir.as_deref();
        let console = console.is_some_and(console_control::one_runs);
        self.say(summary, body, replaces, console)
    }

    fn attend(&mut self) {
        let Some(clicks) = &self.clicks else { return };
        let Some((id, token)) = locked(&clicks.heard).clicked.take() else {
            return;
        };
        // A daemon that replaced the one that gave the id may have shown another application's
        // notification under it.
        let _ = bounded_notify(async {
            self.meet_daemon().await;
            Ok(())
        });
        if self.given.contains(&id)
            && let Some(data_dir) = &self.data_dir
        {
            console_control::open_requests(data_dir, token.as_deref());
        }
    }

    /// Ask for those this sink was given by the daemon now serving the bus, all within one window
    /// and with no retry: one left on screen is one the person dismisses.
    fn close(&mut self, ids: &[u32]) {
        let _ = bounded_notify(async {
            self.meet_daemon().await;
            for id in ids {
                if self.given.remove(id) {
                    // One the person dismissed already is an error here, and is as gone.
                    let _ = self.proxy.close_notification(*id).await;
                }
            }
            Ok(())
        });
    }
}

/// How a question stopped waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// It was answered, or whoever asked it is gone.
    Answered,
    /// Its time ran out with nobody having answered.
    RanOut,
}

/// How a question stands, as the lens that asked it and the delivery thread both see it: it waits
/// until this is set. Shared rather than told through the queue, which drops what it has no room
/// for: an answer lost that way would leave the question on screen.
type Standing = Arc<OnceLock<Ended>>;

/// A question that waits for an answer, from [`Notifier::ask`] until this is dropped. Its
/// notification is then taken back, unless its time [ran out](Self::ran_out).
///
/// Holds nothing of the notifier, whose drop waits for the delivery thread.
#[derive(Debug)]
pub(crate) struct Asking(Standing);

impl Asking {
    /// The question was refused for want of an answer. Its notification stays: it is what tells
    /// a person who was away that something was asked.
    pub(crate) fn ran_out(self) {
        let _ = self.0.set(Ended::RanOut);
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        // Set once: a question whose time ran out keeps that end.
        let _ = self.0.set(Ended::Answered);
    }
}

/// The questions on screen, by what the repeat memory knows them under ([`Block::key`]).
#[derive(Default)]
struct OnScreen(HashMap<String, Shown>);

/// One notification, and the questions it stands for.
struct Shown {
    id: u32,
    waiting: Vec<Standing>,
    /// Whether one of them ran out of time since the notification was last shown.
    ran_out: bool,
}

impl OnScreen {
    /// The daemon gave `id` to the notification of `key`, which stands for the question `asked` when
    /// it is one.
    fn show(&mut self, key: String, id: u32, asked: Option<Standing>) {
        // An id names one notification. A daemon that was restarted counts from the start again, and
        // may have given a refusal the id a question had with the one before.
        self.0
            .retain(|other, shown| *other == key || shown.id != id);
        let Some(asked) = asked else { return };
        let shown = self.0.entry(key).or_insert(Shown {
            id,
            waiting: Vec::new(),
            ran_out: false,
        });
        // It speaks for what waits now, whatever became of the questions it was shown for before.
        shown.waiting.retain(|asked| asked.get().is_none());
        (shown.id, shown.ran_out) = (id, false);
        shown.waiting.push(asked);
    }

    /// The question `asked` waits under `key` too, and is not announced again. The notification it
    /// would have repeated stands for it as long as it is on screen.
    fn join(&mut self, key: &str, asked: Standing) {
        if let Some(shown) = self.0.get_mut(key) {
            shown.waiting.push(asked);
        }
    }

    /// The notifications to take back: those that stand for nothing that still waits, or for
    /// anything at all once the session is `over`. One of which a question ran out of time is
    /// left where it is.
    fn settled(&mut self, over: bool) -> Vec<u32> {
        let mut back = Vec::new();
        self.0.retain(|_, shown| {
            let ran_out = |asked: &Standing| asked.get() == Some(&Ended::RanOut);
            shown.ran_out |= shown.waiting.iter().any(ran_out);
            shown.waiting.retain(|asked| asked.get().is_none());
            let stays = !over && !shown.waiting.is_empty();
            if !stays && !shown.ran_out {
                back.push(shown.id);
            }
            stays
        });
        back
    }
}

/// One announcement on its way to the delivery thread.
struct Queued {
    block: Block,
    /// Whether it is kept off standard error ([`Notifier::ask_off_stderr`]).
    off_stderr: bool,
    /// How the question it announces stands, or `None` for a refusal.
    asked: Option<Standing>,
}

/// What the delivery thread is sent.
enum Sent {
    Announce(Queued),
    /// The session is over, and nothing sent after this is shown.
    Over,
}

/// The launch-held handle a refusal site announces through.
///
/// Cheap to hold and cheap to call: an event whose mode is `off` is dropped in the caller without
/// touching the queue, and a policy with nothing enabled builds no thread and opens no connection at
/// all.
///
/// Its `Debug` shows the policy and whether delivery is live — never a queued block, which carries
/// the agent-chosen text that has not been redacted yet.
#[derive(Debug)]
pub(crate) struct Notifier {
    policy: NotifyPolicy,
    /// `None` when nothing is enabled — [`Notifier::block`] then returns immediately.
    tx: Option<SyncSender<Sent>>,
    /// Announcements dropped because the queue was full, or the time to drain it over. Reported
    /// once at teardown.
    dropped: Arc<AtomicU64>,
    /// Set at teardown; the delivery thread drains what is queued and then exits.
    stop: Arc<AtomicBool>,
    /// The delivery thread, until [`finish`](Notifier::finish) has waited for it. It ends with how
    /// many distinct problems the repeat memory had no room for, and so did not announce. Reported
    /// beside `dropped` and separately from it: one is a delivery that could not keep up, the other
    /// a session that has already said as many different things as it remembers.
    thread: Mutex<Option<JoinHandle<u64>>>,
    /// Whether anything was ever queued. A session with nothing to say waits for nothing at its
    /// end.
    announced: AtomicBool,
    waits: Waits,
}

impl Notifier {
    /// A notifier that announces nothing — for the launch paths with no notification policy to
    /// honour, and the natural value in a test that is not exercising this.
    pub(crate) fn disabled() -> Notifier {
        Notifier {
            policy: NotifyPolicy::uniform(crate::notify::NotifyMode::Off),
            tx: None,
            dropped: Arc::new(AtomicU64::new(0)),
            stop: Arc::new(AtomicBool::new(false)),
            thread: Mutex::new(None),
            announced: AtomicBool::new(false),
            waits: WAITS,
        }
    }

    /// Start the delivery thread for `policy`, redacting every announcement against `needles`.
    ///
    /// Returns a disabled notifier when the policy silences everything, so the common
    /// nothing-to-announce case costs one comparison and no resources.
    pub(crate) fn start(
        policy: NotifyPolicy,
        needles: Needles,
        origin: &crate::notify::Origin,
    ) -> Notifier {
        if !policy.any_enabled() {
            return Notifier::disabled();
        }
        Notifier::with_sink(policy, needles, origin.label(), None, WAITS)
    }

    /// A notifier delivering into `sink` — the seam a test in another module drives to assert what
    /// its refusal path actually announces, without a session bus.
    #[cfg(test)]
    pub(crate) fn recording(policy: NotifyPolicy, sink: Box<dyn Sink>) -> Notifier {
        Notifier::with_sink(
            policy,
            Arc::new(RwLock::new(Vec::new())),
            String::new(),
            Some(sink),
            WAITS,
        )
    }

    /// [`start`](Notifier::start) with the sink supplied rather than discovered — the seam the tests
    /// drive, and the one place the desktop/stderr choice is made.
    fn with_sink(
        policy: NotifyPolicy,
        needles: Needles,
        context: String,
        sink: Option<Box<dyn Sink>>,
        waits: Waits,
    ) -> Notifier {
        // The label belongs to the delivery thread alone — it is only ever read while composing a
        // summary, which happens nowhere else.
        let (tx, rx) = sync_channel::<Sent>(QUEUE_CAP);
        let dropped = Arc::new(AtomicU64::new(0));
        let thread_dropped = Arc::clone(&dropped);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            // Connecting here, on the delivery thread, keeps the bus handshake off the launch path.
            let mut sink: Box<dyn Sink> = match sink {
                Some(s) => s,
                None => match DesktopSink::connect(&context) {
                    Some(d) => Box::new(d),
                    None => match desktop_without_daemon() {
                        DaemonlessDesktop::Windows => Box::new(WslToastSink {
                            context: context.clone(),
                            diagnosed: false,
                            toaster: Toaster::default(),
                        }),
                        DaemonlessDesktop::Mac => Box::new(MacNoteSink {
                            context: context.clone(),
                            dir: std::path::PathBuf::from(crate::sandbox::lima_mac::NOTIFY_MOUNT),
                        }),
                        DaemonlessDesktop::None => {
                            crate::diag::note(
                                "no desktop notification daemon reachable — reporting on stderr \
                                 instead",
                            );
                            Box::new(StderrSink {
                                context: context.clone(),
                            })
                        }
                    },
                },
            };
            let mut coalescer = Coalescer::default();
            let mut on_screen = OnScreen::default();
            // When the stop flag was first seen with work still queued.
            let mut stopping_since: Option<std::time::Instant> = None;
            // Ends once it is told that the session is over, *or* the stop flag is set and nothing
            // is left queued — whichever comes first. A refusal that fired in a session's last
            // moments is still delivered, but teardown never waits on a sender some other path is
            // still holding, nor on a drain longer than `drain`.
            loop {
                // Before each wait, so a click and an answer are each seen within `tick`.
                sink.attend();
                let back = on_screen.settled(false);
                if !back.is_empty() {
                    sink.close(&back);
                }
                let Queued {
                    block,
                    off_stderr,
                    asked,
                } = match rx.recv_timeout(waits.tick) {
                    Ok(Sent::Announce(queued)) => queued,
                    Err(RecvTimeoutError::Timeout) if !thread_stop.load(Ordering::Relaxed) => {
                        continue;
                    }
                    Ok(Sent::Over) | Err(_) => break,
                };
                if thread_stop.load(Ordering::Relaxed)
                    && stopping_since
                        .get_or_insert_with(std::time::Instant::now)
                        .elapsed()
                        >= waits.drain
                {
                    thread_dropped.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                // Answered before its turn came: there is nothing left to say, and announcing it
                // would only show what is to be taken back at once.
                let standing = asked.as_ref().and_then(|asked| asked.get());
                if standing == Some(&Ended::Answered) {
                    continue;
                }
                let speak = coalescer.decide(policy, &block, std::time::Instant::now());
                let Speak::Say { replaces } = speak else {
                    if let Some(asked) = asked {
                        on_screen.join(&block.key(), asked);
                    }
                    continue;
                };
                let (summary, body) = block.render();
                // Read under the lock only here, on the delivery thread — never on the thread that
                // refused. The set is filled once, when the proxy resolves the launch's credentials.
                let (summary, body) = match needles.read() {
                    Ok(n) => (
                        redact_cut_string(&summary, &n, &Placeholder::Plain).0,
                        redact_cut_string(&body, &n, &Placeholder::Plain).0,
                    ),
                    // A poisoned lock means a writer panicked mid-update. The needle set is then of
                    // unknown completeness, so the only safe move is to say nothing rather than emit
                    // text that may carry a credential.
                    Err(_) => continue,
                };
                // For every sink, the desktop's included. D-Bus frames the two strings by their
                // length, but the daemon lays them out: a right-to-left override turns around the
                // words beside it, and a line break splits a title a daemon may show on two lines.
                // After redaction, never before: the length cap could cut a credential in two, and
                // the half left before the cut matches no needle.
                let (summary, body) = (
                    crate::sandbox::sanitize(&summary),
                    crate::sandbox::sanitize(&body),
                );
                let question = asked.is_some();
                let send = |sink: &mut dyn Sink, replaces| {
                    if question {
                        sink.put(&summary, &body, replaces, off_stderr)
                    } else {
                        sink.deliver(&summary, &body, replaces)
                    }
                };
                match send(sink.as_mut(), replaces) {
                    Ok(Some(id)) => {
                        coalescer.record_id(&block, id);
                        on_screen.show(block.key(), id, asked);
                    }
                    Ok(None) => {}
                    // The transport is gone and could not be re-established. Fall back to stderr for
                    // the rest of the session rather than going quiet: a person who can no longer be
                    // shown a toast can still be told, and silence here would look exactly like a
                    // sandbox that refused nothing.
                    Err(()) => {
                        crate::diag::warn(
                            "the desktop notification daemon went away — reporting on stderr for \
                             the rest of this session",
                        );
                        sink = Box::new(StderrSink {
                            context: context.clone(),
                        });
                        let _ = send(sink.as_mut(), None);
                    }
                }
            }
            let left = rx
                .try_iter()
                .filter(|sent| matches!(sent, Sent::Announce(_)));
            thread_dropped.fetch_add(left.count() as u64, Ordering::Relaxed);
            // What waited waits no more once the session is over.
            let back = on_screen.settled(true);
            if !back.is_empty() {
                sink.close(&back);
            }
            coalescer.unannounced()
        });
        Notifier {
            policy,
            tx: Some(tx),
            dropped,
            stop,
            thread: Mutex::new(Some(thread)),
            announced: AtomicBool::new(false),
            waits,
        }
    }

    /// Announce a refusal — or decide, for free, that this one is not announced.
    ///
    /// Never blocks and never fails: the mode check is a comparison on a `Copy` policy (no lock), and
    /// a full queue drops the block rather than making the calling thread wait on a notification
    /// daemon. Among its callers are the exec supervisor's receive loop and the thread that applies
    /// the proxy's reports, so both properties are load-bearing rather than merely tidy.
    pub(crate) fn block(&self, block: Block) {
        self.queue(Queued {
            block,
            off_stderr: false,
            asked: None,
        });
    }

    /// Announce the question `block` puts ([`Block::waiting`]), under the terms of
    /// [`block`](Notifier::block), for as long as what this returns is held.
    #[must_use = "a question is over once this is dropped"]
    pub(crate) fn ask(&self, block: Block) -> Asking {
        self.put(block, false)
    }

    /// [`ask`](Notifier::ask) for a question whose line on standard error is its lens's own
    /// affair: one it prints there itself, or that `[network] ask_notice = false` silenced. The
    /// desktop is told, and a host that has none is not given a second line.
    #[must_use = "a question is over once this is dropped"]
    pub(crate) fn ask_off_stderr(&self, block: Block) -> Asking {
        self.put(block, true)
    }

    fn put(&self, block: Block, off_stderr: bool) -> Asking {
        let standing = Standing::default();
        self.queue(Queued {
            block,
            off_stderr,
            asked: Some(Arc::clone(&standing)),
        });
        Asking(standing)
    }

    fn queue(&self, queued: Queued) {
        if self.policy.mode_for(queued.block.event) == crate::notify::NotifyMode::Off {
            return;
        }
        let Some(tx) = &self.tx else { return };
        match tx.try_send(Sent::Announce(queued)) {
            Ok(()) => self.announced.store(true, Ordering::Relaxed),
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            // The delivery thread is gone: the session is over and its reports are made, or it
            // ended in a panic, which they say. Nothing to do.
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

/// Where a refusal nobody was told about is still to be read. These advisories are the last thing a
/// session says, and its own logs end with it, so what they name is the copy a launch keeps on disk
/// when it is asked to.
const WHERE_TO_READ: &str = "`[observe] record = true` keeps a session's refusals on disk, where \
                             `sbx logs` reads them once it is over";

/// The teardown advisory for `n` announcements the queue could not hold, or `None` when none were.
/// Pure, so the wording is pinned without provoking a real overflow.
fn drop_report(n: u64) -> Option<String> {
    (n > 0).then(|| {
        format!(
            "{n} notification(s) were dropped: they arrived faster than the \
             desktop could show them ({})",
            WHERE_TO_READ
        )
    })
}

/// The teardown advisory for `n` distinct problems the repeat memory had no room to announce, or
/// `None` when there were none. Pure, like [`drop_report`], and separate from it: a reader told
/// only that "notifications were dropped" would look for a slow desktop rather than for an agent
/// producing more distinct problems than a session announces.
fn forget_report(n: u64) -> Option<String> {
    (n > 0).then(|| {
        format!(
            "{n} further distinct notification(s) were not announced: this \
             session had already announced {} different problems, which is as many as it \
             remembers ({})",
            crate::notify::SEEN_MAX,
            WHERE_TO_READ
        )
    })
}

impl Notifier {
    /// Show what is still queued, take back the questions on screen, and report what was not shown.
    /// Called again, it does nothing.
    ///
    /// Called by the launch rather than left to [`Drop`]: the notifier is reached through an `Arc`
    /// held by the proxy, the exec supervisor, the agent ring and the task engine, some of whose
    /// threads never end, so whether `drop` runs at all depends on which of those outlives the
    /// launch. The process ends right after, and with it a delivery nobody waited for.
    pub(crate) fn finish(&self) {
        let (dropped, unannounced) = self.wind_up();
        let reports = [drop_report(dropped), forget_report(unannounced)];
        for report in reports.into_iter().flatten() {
            crate::diag::warn(&report);
        }
    }

    /// Have the delivery thread end, and wait for it: how many announcements were dropped, and how
    /// many problems were not announced.
    ///
    /// The flag bounds the *loop*, which polls it every [`STOP_POLL`] and is woken by
    /// [`Sent::Over`]; the delivery already in flight is bounded at the send, by
    /// [`DELIVER_DEADLINE`], because that is where the peer is known. So the wait this can inherit
    /// for the call in flight is three windows: a call that times out is reported as a failed one,
    /// which spends the reconnect — bounded by the same window — and then the retry before the sink
    /// falls back to stderr. The Windows path costs its session check once, bounded the same way,
    /// and otherwise nothing: its toast is spawned and never waited for, and its stderr half has
    /// already landed. What is still queued behind that call is drained for [`TEARDOWN_DRAIN`],
    /// plus the delivery under way when it runs out. The questions still on screen are then taken
    /// back together, within one more window. A question asks first whether a console runs, and a
    /// click made in the last moments is seen to, each for the few seconds [`console_control`]
    /// spends on the consoles there are. [`ENDS_WITHIN`] is past them all.
    fn wind_up(&self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(tx) = &self.tx {
            // A full queue has no room for it, and a thread with a queue to drain is not waiting.
            let _ = tx.try_send(Sent::Over);
        }
        let thread = locked(&self.thread).take();
        // With nothing announced there is nothing to show nor to take back, and the thread may
        // still be reaching for a desktop that does not answer.
        let thread = thread.filter(|_| self.announced.load(Ordering::Relaxed));
        let unannounced = thread.map_or(0, |thread| {
            let ended = match settle(thread, self.waits.said) {
                Settled::Running(thread) => {
                    crate::diag::note(
                        "waiting for the desktop to show the last notifications of this session",
                    );
                    settle(thread, self.waits.end)
                }
                ended => ended,
            };
            let why = match ended {
                Settled::Finished(unannounced) => return unannounced,
                Settled::Panicked => "the notification thread ended in a panic",
                Settled::Running(_) => "the desktop did not take the last notifications in time",
            };
            crate::diag::warn(&format!(
                "{why} — refusals it had not yet shown were not announced ({WHERE_TO_READ})"
            ));
            0
        });
        (self.dropped.swap(0, Ordering::Relaxed), unannounced)
    }
}

impl Drop for Notifier {
    /// For a path that did not call [`finish`](Notifier::finish).
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::{NotifyEvent, NotifyMode};
    use std::sync::Mutex;

    /// A daemon that accepts the call and never answers must not hold the session's teardown.
    ///
    /// This is the case the stop flag on the delivery loop cannot reach: the flag ends the wait for
    /// *work*, while a call already in flight is a round trip into another process. Without a bound
    /// at the send, `Notifier::drop` joins a thread parked in that call for as long as the peer
    /// cares to hold it. A timeout is reported as the call's own failure, which is what lets the
    /// caller's reconnect-once path treat "restarted" and "stopped answering" alike.
    #[test]
    fn a_daemon_that_never_answers_does_not_hold_the_delivery_thread() {
        let never = std::future::pending::<Result<u32, ()>>();
        let started = std::time::Instant::now();
        let bound = Duration::from_millis(50);
        assert_eq!(bounded_notify_within(never, bound), Err(()));
        assert!(
            started.elapsed() >= bound,
            "it must actually wait the window, not answer straight away"
        );

        // A call that answers within the window is untouched, id and all.
        assert_eq!(
            bounded_notify_within(std::future::ready(Ok(7)), Duration::from_secs(30)),
            Ok(7)
        );
    }

    /// An interop that does not answer the session check leaves the session unknown within the
    /// bound, rather than holding the delivery thread the teardown joins.
    #[test]
    fn an_interop_that_does_not_answer_leaves_the_toast_session_unknown() {
        let tmp = crate::testutil::TmpDir::new();
        let hung = tmp.join("powershell.exe");
        crate::testutil::write_script(&hung, "exec sleep 30");
        let bound = Duration::from_millis(300);
        // An attempt that met the `ETXTBSY` of a file just written answers at once without having
        // waited, so only one that waited the bound out counts.
        let waited = (0..50)
            .find_map(|_| {
                let started = std::time::Instant::now();
                let answer = toast_is_visible_through(&hung, bound);
                (started.elapsed() >= bound).then_some((answer, started.elapsed()))
            })
            .expect("the stand-in ran");
        assert_eq!(waited.0, None);
        assert!(
            waited.1 < Duration::from_secs(10),
            "the check waited {:?} on an interop that never answers",
            waited.1
        );

        let answering = tmp.join("answering.exe");
        crate::testutil::write_script(&answering, "echo 1");
        let answer = (0..50)
            .find_map(|_| toast_is_visible_through(&answering, Duration::from_secs(30)))
            .expect("the stand-in answered");
        assert!(answer, "both questions answered with the same session");
    }

    /// Once teardown has asked the thread to stop, what is still queued is delivered for at most
    /// the drain window, and the rest is counted as dropped rather than held against the join.
    #[test]
    fn a_slow_desktop_does_not_hold_the_teardown_past_the_drain() {
        struct Slow(Arc<AtomicU64>);
        impl Sink for Slow {
            fn deliver(&mut self, _: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
                std::thread::sleep(Duration::from_millis(100));
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        }
        let shown = Arc::new(AtomicU64::new(0));
        let n = Notifier::with_sink(
            NotifyPolicy::uniform(NotifyMode::Always),
            Arc::new(RwLock::new(Vec::new())),
            String::new(),
            Some(Box::new(Slow(Arc::clone(&shown)))),
            Waits {
                drain: Duration::from_millis(300),
                ..WAITS
            },
        );
        for i in 0..40 {
            n.block(net_block(
                &format!("h{i}.example.com:443"),
                "denied-default",
            ));
        }
        let dropped = Arc::clone(&n.dropped);
        let started = std::time::Instant::now();
        n.stop.store(true, Ordering::Relaxed);
        let thread = locked(&n.thread).take();
        let thread = thread.expect("an enabled notifier has a thread");
        thread.join().expect("the delivery thread ends");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the drain took {:?} for 40 announcements of 100 ms",
            started.elapsed()
        );
        let shown = shown.load(Ordering::Relaxed);
        assert!(
            shown < 40,
            "every announcement was shown: the drain was not bounded"
        );
        assert_eq!(
            shown + dropped.load(Ordering::Relaxed),
            40,
            "what was not shown is counted as dropped"
        );
    }

    /// One recorded delivery: what the sink was asked to show, and which notification it revised.
    type Delivery = (String, String, Option<u32>);

    /// A sink that records what it was asked to deliver, and hands out ids like a daemon would, so a
    /// test can assert on the whole path without a session bus.
    #[derive(Clone, Default)]
    struct Recorder {
        /// Each delivery, in order.
        seen: Arc<Mutex<Vec<Delivery>>>,
        /// Whether this sink hands out ids (a desktop daemon does, stderr does not).
        ids: bool,
    }

    /// sbx's own note on a Mac opens with what was refused and names the session under it: the
    /// title a caged app's relayed note can never take, and the session a Linux desktop shows on
    /// the sender's line.
    #[test]
    fn a_mac_note_is_titled_with_the_refusal_and_names_its_session() {
        let dir = crate::testutil::TmpDir::new();
        let mut sink = MacNoteSink {
            context: "demo".to_string(),
            dir: dir.path().to_path_buf(),
        };
        assert_eq!(
            sink.deliver("Blocked: evil.com:443", "allow it", None),
            Ok(None)
        );
        // One kept off standard error is a note all the same.
        assert_eq!(
            sink.deliver_off_stderr("Waiting: api.test:443", "answer it", None),
            Ok(None)
        );
        let mut notes: Vec<String> = std::fs::read_dir(dir.join("queue"))
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect();
        notes.sort();
        assert_eq!(
            notes,
            vec![
                "Blocked: evil.com:443\nsbx · demo\nallow it\n".to_string(),
                "Waiting: api.test:443\nsbx · demo\nanswer it\n".to_string(),
            ]
        );
    }

    /// The two strings a toast carries are the cage's writing, so the encoding that carries them is
    /// the boundary. No quote PowerShell closes a literal on, ASCII or typographic, and no newline
    /// reaches the script: the cage's text is in it only as base64, and decodes back to what the
    /// sanitiser left of it.
    #[test]
    fn a_toast_script_contains_what_the_cage_wrote() {
        let title = "Blocked: evil'‘’‚‛\"; Start-Process calc.exe; #.test:443";
        let body = "line one\nline two";
        let script = super::toast_script(&[title, body]);
        assert!(
            !script.contains("Start-Process"),
            "the cage's text is not in the script as text: {script}"
        );
        assert!(
            !script
                .chars()
                .any(|c| matches!(c, '\u{2018}'..='\u{201B}' | '"')),
            "no quote but sbx's own: {script}"
        );
        // sbx's own literals are the only ones: as many ASCII quotes as a toast of plain words has.
        let quotes = |s: &str| s.matches('\'').count();
        assert_eq!(
            quotes(&script),
            quotes(&super::toast_script(&["a", "b"])),
            "{script}"
        );
        assert_eq!(
            script.lines().count(),
            super::toast_script(&["a", "b"]).lines().count(),
            "a newline in the cage's text adds no statement: {script}"
        );
        for text in [title, body] {
            let carried = crate::config::base64_encode(crate::sandbox::sanitize(text).as_bytes());
            assert!(
                script.contains(&format!("FromBase64String('{carried}')")),
                "{text:?} is carried as the base64 of what the sanitiser left: {script}"
            );
        }
    }

    /// Two texts are a title and a body, three a title and two lines; each lands in its own slot of
    /// the template that has that many, and a text past the third is not carried at all.
    #[test]
    fn a_toast_script_fills_the_template_with_as_many_slots_as_texts() {
        let two = super::toast_script(&["a", "b"]);
        assert!(
            two.contains("ToastText02") && !two.contains("$t.Item(2)"),
            "{two}"
        );
        let three = super::toast_script(&["a", "b", "c"]);
        assert!(
            three.contains("ToastText04") && three.contains("$t.Item(2)"),
            "{three}"
        );
        let four = super::toast_script(&["a", "b", "c", "dropped"]);
        assert_eq!(four, three);
    }

    impl Sink for Recorder {
        fn deliver(
            &mut self,
            summary: &str,
            body: &str,
            replaces: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            let mut seen = self.seen.lock().unwrap();
            seen.push((summary.to_string(), body.to_string(), replaces));
            Ok(self.ids.then(|| seen.len() as u32))
        }
    }

    /// Run `blocks` through a notifier under `policy` against a recording sink, and return what the
    /// sink was asked to deliver. Drops the notifier, so the assertions run after the delivery thread
    /// has drained.
    fn deliveries(
        policy: NotifyPolicy,
        needles: Vec<SecretNeedle>,
        ids: bool,
        blocks: Vec<Block>,
    ) -> Vec<Delivery> {
        let rec = Recorder {
            seen: Arc::new(Mutex::new(Vec::new())),
            ids,
        };
        let seen = Arc::clone(&rec.seen);
        {
            let n = Notifier::with_sink(
                policy,
                Arc::new(RwLock::new(needles)),
                String::new(),
                Some(Box::new(rec)),
                WAITS,
            );
            for b in blocks {
                n.block(b);
            }
        }

        seen.lock().unwrap().clone()
    }

    fn net_block(subject: &str, reason: &str) -> Block {
        Block {
            event: NotifyEvent::Network,
            subject: subject.to_string(),
            reason: reason.to_string(),
            detail: String::new(),
            fix: String::new(),
        }
    }

    /// The question of a request to `host`.
    fn request(host: &str) -> Block {
        Block::waiting(host.into(), "request", None, "sbx net pending")
    }

    /// What a daemon was asked, one line a call: `7: Waiting: a.test:443` shows a notification as 7,
    /// and `closes 7` takes it back. The first notification is 1.
    #[derive(Clone, Default)]
    struct Daemon {
        said: Arc<Mutex<Vec<String>>>,
        /// Held by a test to keep the delivery thread in a call.
        busy: Arc<Mutex<()>>,
    }

    impl Sink for Daemon {
        fn deliver(
            &mut self,
            summary: &str,
            _: &str,
            replaces: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            let mut said = self.said.lock().unwrap();
            let shown = said.iter().filter(|line| !line.starts_with("closes"));
            let id = replaces.unwrap_or(shown.count() as u32 + 1);
            said.push(format!("{id}: {summary}"));
            drop(said);
            drop(self.busy.lock().unwrap());
            Ok(Some(id))
        }
        fn close(&mut self, ids: &[u32]) {
            let ids: Vec<String> = ids.iter().map(u32::to_string).collect();
            self.said
                .lock()
                .unwrap()
                .push(format!("closes {}", ids.join(" ")));
        }
    }

    impl Daemon {
        /// Everything it was asked, once that is `n` lines.
        fn told(&self, n: usize) -> Vec<String> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let said = self.said.lock().unwrap().clone();
                if said.len() >= n || Instant::now() >= deadline {
                    return said;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// The notification of a question is taken back once nothing it stands for waits any more, and
    /// that of a refusal never is.
    #[test]
    fn a_question_leaves_the_screen_once_it_is_answered() {
        for mode in [NotifyMode::Always, NotifyMode::Once] {
            let daemon = Daemon::default();
            let notifier =
                Notifier::recording(NotifyPolicy::uniform(mode), Box::new(daemon.clone()));
            notifier.block(net_block("no.test:443", "denied-default"));
            let first = notifier.ask(request("a.test:443"));
            let second = notifier.ask(request("a.test:443"));
            let other = notifier.ask(request("b.test:443"));
            // Under `once` the second is not announced, and waits under what the first one shows.
            let shown = match mode {
                NotifyMode::Once => 3,
                _ => 4,
            };
            let said = daemon.told(shown);
            assert_eq!(said.len(), shown, "{said:?}");
            drop(first);
            drop(other);
            let said = daemon.told(shown + 1);
            assert!(
                said[shown].starts_with("closes ") && !said[shown].contains('2'),
                "{said:?}"
            );
            drop(second);
            assert_eq!(daemon.told(shown + 2)[shown + 1], "closes 2");
            // The repeat memory outlives the notification.
            let again = notifier.ask(request("a.test:443"));
            drop(notifier);
            drop(again);
            let after = daemon.told(0).split_off(shown + 2);
            match mode {
                NotifyMode::Once => assert!(after.is_empty(), "{after:?}"),
                _ => assert_eq!(after, ["2: Waiting: a.test:443", "closes 2"]),
            }
        }
    }

    /// A question nobody answered in time stays on screen, where it tells a person who was away
    /// that something was asked. The next one under the same subject takes its place.
    #[test]
    fn a_question_whose_time_ran_out_stays_on_screen() {
        let daemon = Daemon::default();
        let policy = NotifyPolicy::uniform(NotifyMode::Always);
        let notifier = Notifier::recording(policy, Box::new(daemon.clone()));
        let asking = notifier.ask(request("a.test:443"));
        daemon.told(1);
        asking.ran_out();
        // One that ran out before its turn is announced all the same.
        notifier.ask(request("late.test:443")).ran_out();
        assert_eq!(daemon.told(2).len(), 2);
        let again = notifier.ask(request("a.test:443"));
        daemon.told(3);
        drop(again);
        daemon.told(4);
        drop(notifier);
        let said = daemon.told(0);
        let wanted = [
            "1: Waiting: a.test:443",
            "2: Waiting: late.test:443",
            "1: Waiting: a.test:443",
            "closes 1",
        ];
        assert_eq!(said, wanted);
    }

    /// A question answered before its turn came is not announced, and what still waits when the
    /// session ends is taken back with it.
    #[test]
    fn a_question_is_on_screen_for_no_longer_than_it_waits() {
        let daemon = Daemon::default();
        let policy = NotifyPolicy::uniform(NotifyMode::Always);
        let notifier = Notifier::recording(policy, Box::new(daemon.clone()));
        let busy = daemon.busy.lock().unwrap();
        notifier.block(net_block("no.test:443", "denied-default"));
        daemon.told(1);
        drop(notifier.ask(request("quick.test:443")));
        let _waiting = [
            notifier.ask(request("a.test:443")),
            notifier.ask(request("b.test:443")),
        ];
        drop(busy);
        drop(notifier);
        let mut said = daemon.told(0);
        // Taken back in one call, in whichever order.
        let last = said.pop().expect("a last call");
        assert!(
            ["closes 2 3", "closes 3 2"].contains(&last.as_str()),
            "{last}"
        );
        let wanted = [
            "1: Blocked: no.test:443",
            "2: Waiting: a.test:443",
            "3: Waiting: b.test:443",
        ];
        assert_eq!(said, wanted);
    }

    /// What is on screen under an id is what the daemon last showed under it: a question loses its
    /// own when another notification is given it. And one that ran out says nothing of the next
    /// under its subject, however soon that one comes.
    #[test]
    fn an_id_given_again_takes_no_other_notification_back() {
        let ended = |how| {
            let standing = Standing::default();
            standing.set(how).unwrap();
            standing
        };
        let mut on_screen = OnScreen::default();
        on_screen.show("a".into(), 7, Some(ended(Ended::Answered)));
        on_screen.show("refused".into(), 7, None);
        assert_eq!(on_screen.settled(true), Vec::<u32>::new());

        on_screen.show("a".into(), 7, Some(ended(Ended::RanOut)));
        on_screen.show("a".into(), 8, Some(ended(Ended::Answered)));
        assert_eq!(on_screen.settled(false), [8]);

        // One of several ran out: the notification says so to whoever was away.
        on_screen.show("a".into(), 9, Some(Standing::default()));
        on_screen.join("a", ended(Ended::RanOut));
        assert_eq!(on_screen.settled(false), Vec::<u32>::new());
        assert_eq!(on_screen.settled(true), Vec::<u32>::new());

        // Shown again, it speaks for what waits now, and is taken back with it.
        on_screen.show("a".into(), 9, Some(Standing::default()));
        on_screen.join("a", ended(Ended::RanOut));
        assert_eq!(on_screen.settled(false), Vec::<u32>::new());
        on_screen.show("a".into(), 10, Some(Standing::default()));
        assert_eq!(on_screen.settled(true), [10]);
    }

    /// An announcement kept off standard error is handed to the sink as one, and every other is
    /// delivered whole.
    #[test]
    fn an_announcement_kept_off_stderr_is_delivered_as_one() {
        struct Ways(Arc<Mutex<Vec<String>>>);
        impl Sink for Ways {
            fn deliver(
                &mut self,
                summary: &str,
                _: &str,
                _: Option<u32>,
            ) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(format!("whole {summary}"));
                Ok(None)
            }
            fn deliver_off_stderr(
                &mut self,
                summary: &str,
                _: &str,
                _: Option<u32>,
            ) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(format!("off {summary}"));
                Ok(None)
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notifier = Notifier::recording(
            NotifyPolicy::uniform(NotifyMode::Always),
            Box::new(Ways(Arc::clone(&seen))),
        );
        let _waiting = [
            notifier.ask_off_stderr(request("a.test:443")),
            notifier.ask(request("b.test:443")),
        ];
        drop(notifier);
        assert_eq!(
            *seen.lock().unwrap(),
            ["off Waiting: a.test:443", "whole Waiting: b.test:443"]
        );

        // An event that is off is as silent this way as the other.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let quiet = Notifier::recording(
            NotifyPolicy::default().with_event(NotifyEvent::Ask, NotifyMode::Off),
            Box::new(Ways(Arc::clone(&seen))),
        );
        let _waiting = quiet.ask_off_stderr(request("a.test:443"));
        drop(quiet);
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn a_blocked_request_reaches_the_sink() {
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            Vec::new(),
            true,
            vec![net_block("api.example.com:443", "denied-default")],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "Blocked: api.example.com:443");
        assert_eq!(out[0].1, "");
        assert_eq!(out[0].2, None);
    }

    #[test]
    fn once_delivers_a_repeat_no_further_than_the_queue() {
        let b = net_block("api.example.com:443", "denied-default");
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            Vec::new(),
            true,
            vec![b.clone(), b.clone(), b],
        );
        assert_eq!(out.len(), 1, "the sink must be asked exactly once");
    }

    #[test]
    fn always_replaces_the_previous_notification_of_the_same_problem() {
        let b = net_block("api.example.com:443", "denied-default");
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Always),
            Vec::new(),
            true,
            vec![b.clone(), b.clone(), b],
        );
        assert_eq!(out.len(), 3);
        // The first has nothing to replace; each later one revises the toast the daemon assigned.
        assert_eq!(out[0].2, None);
        assert_eq!(out[1].2, Some(1));
        assert_eq!(out[2].2, Some(2));
    }

    #[test]
    fn a_sink_without_ids_still_delivers_every_repeat() {
        // stderr has no notification to revise, so `always` prints a line per occurrence rather than
        // falling silent because it had no id to replace.
        let b = net_block("api.example.com:443", "denied-default");
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Always),
            Vec::new(),
            false,
            vec![b.clone(), b],
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|d| d.2.is_none()));
    }

    #[test]
    fn an_off_event_never_reaches_the_sink() {
        let policy = NotifyPolicy::uniform(NotifyMode::Always)
            .with_event(NotifyEvent::Network, NotifyMode::Off);
        let out = deliveries(
            policy,
            Vec::new(),
            true,
            vec![
                net_block("api.example.com:443", "denied-default"),
                Block {
                    event: NotifyEvent::Proc,
                    subject: "/usr/bin/curl".to_string(),
                    reason: "denied-by-rule".to_string(),
                    detail: String::new(),
                    fix: String::new(),
                },
            ],
        );
        assert_eq!(out.len(), 1, "only the proc block is announced");
        assert_eq!(out[0].0, "Blocked: /usr/bin/curl");
    }

    #[test]
    fn a_credential_in_a_blocked_request_never_reaches_the_notification() {
        // The failure this guards: an agent puts a token in a query string, the request is refused,
        // and the refusal's own notification carries the token to a desktop daemon that journals it.
        let token = "super-secret-token-value";
        let needles = vec![SecretNeedle::named("gh_token", token.as_bytes().to_vec())];
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            needles,
            true,
            vec![Block {
                event: NotifyEvent::Network,
                subject: "api.example.com:443".to_string(),
                reason: "denied-default".to_string(),
                detail: format!("GET /repos?access_token={token}"),
                fix: String::new(),
            }],
        );
        assert_eq!(out.len(), 1);
        let body = &out[0].1;
        assert!(
            !body.contains(token),
            "the credential must not be in {body:?}"
        );
        assert!(
            body.contains("${gh_token}"),
            "the withheld value must be named, not merely removed: {body:?}"
        );
    }

    /// Whether `text` holds a character that breaks a line or turns around the words beside it.
    fn breaks_or_reorders(text: &str) -> bool {
        text.chars()
            .any(|c| c.is_control() || crate::diag::reorders(c) || crate::diag::separates_lines(c))
    }

    /// A toast's text is laid out by the notification daemon, under the bidirectional algorithm: a
    /// right-to-left override in a subject turns around what follows it. The subjects here are the
    /// two a cage or a project writes: a program's path, read out of the calling process's memory,
    /// and the name of a `[plugin.*]` table an untrusted project declared, quoted by the warning
    /// that drops it.
    #[test]
    fn a_toast_carries_no_character_that_breaks_or_turns_around_its_line() {
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            Vec::new(),
            true,
            vec![
                Block {
                    event: NotifyEvent::Trust,
                    subject: ".sbx.toml: ignoring `[plugin.*]` (ab\u{202e}cd\u{1b}[31mef\nsbx: \
                              trusted) — run `sbx trust`"
                        .to_string(),
                    reason: "not-trusted".to_string(),
                    detail: String::new(),
                    fix: "sbx trust".to_string(),
                },
                Block {
                    event: NotifyEvent::Proc,
                    subject: "/tmp/\u{202e}hs.lc\nsbx: allowed".to_string(),
                    reason: "denied-by-policy".to_string(),
                    detail: "the exec policy\u{1b}[2J does not allow this program".to_string(),
                    fix: String::new(),
                },
            ],
        );
        assert_eq!(out.len(), 2, "{out:?}");
        for (summary, body, _) in &out {
            assert!(!breaks_or_reorders(summary), "{summary:?}");
            assert!(!breaks_or_reorders(body), "{body:?}");
        }
        assert!(
            out[0].0.contains("(ab cd [31mef sbx: trusted)"),
            "replaced rather than dropped, so the name is still legible: {:?}",
            out[0].0
        );
    }

    /// The length cap applies after redaction, never before: a credential the cap cut in two would
    /// leave its first half in the toast, and that half matches no needle.
    #[test]
    fn a_credential_the_length_cap_would_cut_is_withheld_whole() {
        let token = "super-secret-token-value";
        let needles = vec![SecretNeedle::named("gh_token", token.as_bytes().to_vec())];
        let subject = format!(
            "{}{token}:443",
            "h".repeat(crate::sandbox::SANITIZED_CHARS - 30)
        );
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            needles,
            true,
            vec![net_block(&subject, "denied-default")],
        );
        assert_eq!(out.len(), 1);
        let summary = &out[0].0;
        assert!(
            !summary.contains("super-secret"),
            "no part of the credential reaches the toast: {summary:?}"
        );
        assert!(summary.contains("${gh_token}"), "{summary:?}");
    }

    /// A subject comes from a feed that already cut it to a length. A credential the cut fell inside
    /// has left its beginning there, which is withheld as the whole would be.
    #[test]
    fn the_beginning_of_a_credential_a_feed_cut_is_withheld() {
        let token = "super-secret-token-value";
        let needles = vec![SecretNeedle::named("gh_token", token.as_bytes().to_vec())];
        let subject = crate::sandbox::lens::cut(&format!("host/{token}"), 18);
        assert_eq!(subject, "host/super-secret…");
        let out = deliveries(
            NotifyPolicy::uniform(NotifyMode::Once),
            needles,
            true,
            vec![net_block(&subject, "denied-default")],
        );
        assert_eq!(out.len(), 1);
        let (summary, body, _) = &out[0];
        assert!(summary.contains("host/${gh_token}…"), "{summary:?}");
        assert!(!body.contains("super"), "{body:?}");
    }

    /// The session label rides the application name, which a desktop shows on a line of its own,
    /// and its project half is the launch directory's name: the project's to choose.
    #[test]
    fn the_session_label_on_a_toast_carries_no_character_that_breaks_or_turns_around_it() {
        let name = app_name("demo@pro\u{202e}j\u{1b}[2J\nsbx[4242]");
        assert!(!breaks_or_reorders(&name), "{name:?}");
        assert_eq!(name, "sbx · demo@pro j [2J sbx[4242]");
    }

    #[test]
    fn teardown_finishes_even_while_a_sender_is_still_held() {
        // The hang this guards: a refusal site keeps a live sender past the launch's drop point, so
        // the channel never closes. Teardown must be bounded by the stop flag, not by drop order —
        // a `sbx run` that will not exit is far worse than a missed toast.
        let rec = Recorder {
            seen: Arc::new(Mutex::new(Vec::new())),
            ids: true,
        };
        let seen = Arc::clone(&rec.seen);
        let n = Notifier::with_sink(
            NotifyPolicy::uniform(NotifyMode::Once),
            Arc::new(RwLock::new(Vec::new())),
            String::new(),
            Some(Box::new(rec)),
            WAITS,
        );
        n.block(net_block("api.example.com:443", "denied-default"));
        // A second sender, alive across the teardown.
        let held = n.tx.clone().expect("an enabled notifier has a sender");
        crate::testutil::returns_within(LONG_ENOUGH, "the teardown", move || drop(n));
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "the queued block was delivered"
        );
        // The sender outlived the notifier; sending on it now simply finds no reader.
        let _ = held.try_send(Sent::Announce(Queued {
            block: net_block("late.example.com:443", "denied-default"),
            off_stderr: false,
            asked: None,
        }));
    }

    /// A sink whose transport is gone: every delivery reports the transport lost.
    struct DeadSink(Arc<AtomicU64>);

    impl Sink for DeadSink {
        fn deliver(&mut self, _: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(())
        }
    }

    /// The failure this guards: the notification daemon restarts mid-session, every later call on
    /// the bound connection fails, and the sandbox stops announcing refusals without a word, which
    /// is indistinguishable from a sandbox that refused nothing. The loss is said once, and every
    /// refusal from the one it met on is a line of standard error, under the session's name.
    #[test]
    fn a_lost_transport_falls_back_instead_of_going_quiet() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::three_refusals_over_a_lost_transport"
        ));
        let said = format!("{}: {}{}", ran.status, ran.stdout, ran.stderr);
        assert!(ran.ended_well(), "{said}");
        let lines: Vec<_> = ran
            .stderr
            .lines()
            .filter(|line| line.contains("daemon went away") || line.contains(".example.com"))
            .collect();
        let [lost, refused @ ..] = &lines[..] else {
            panic!("nothing was said: {said}");
        };
        assert!(
            lost.contains("reporting on stderr for the rest of this session"),
            "{lost}"
        );
        assert_eq!(refused.len(), 3, "{said}");
        for (line, host) in refused.iter().zip(["a.", "b.", "c."]) {
            let named = format!("{host}example.com:443");
            assert!(
                line.contains("demo@proj[7]: ") && line.contains(&named),
                "{line}"
            );
        }
    }

    #[test]
    #[ignore = "run alone by a_lost_transport_falls_back_instead_of_going_quiet"]
    fn three_refusals_over_a_lost_transport() {
        crate::testutil::when_run_alone(|_| {
            let attempts = Arc::new(AtomicU64::new(0));
            {
                let n = Notifier::with_sink(
                    NotifyPolicy::uniform(NotifyMode::Always),
                    Arc::new(RwLock::new(Vec::new())),
                    "demo@proj[7]".to_string(),
                    Some(Box::new(DeadSink(Arc::clone(&attempts)))),
                    WAITS,
                );
                n.block(net_block("a.example.com:443", "denied-default"));
                n.block(net_block("b.example.com:443", "denied-default"));
                n.block(net_block("c.example.com:443", "denied-default"));
            }
            // Replaced after the first failure rather than retried for every later refusal, which
            // would mean one hung call each.
            assert_eq!(
                attempts.load(Ordering::Relaxed),
                1,
                "the dead sink is replaced"
            );
            Ok(())
        });
    }

    #[test]
    fn the_teardown_advisory_reports_only_what_was_actually_dropped() {
        assert_eq!(forget_report(0), None, "nothing forgotten, nothing said");
        let msg = forget_report(4).expect("four unannounced problems are worth a line");
        assert!(
            msg.contains("were not announced") && msg.contains("as many as it remembers"),
            "the advisory must send its reader to the cause it actually has: {msg}"
        );
        assert!(
            msg.contains("`[observe] record = true`") && !msg.contains("sbx net logs"),
            "and to a copy that outlives the session, not to a log that ends with it: {msg}"
        );
        assert_eq!(drop_report(0), None, "nothing dropped, nothing said");
        let msg = drop_report(7).expect("a drop is reported");
        assert!(msg.starts_with("7 notification(s) were dropped"));
        assert!(msg.contains(WHERE_TO_READ), "{msg}");
    }

    /// Lenses hold the notifier for as long as the process lives: the end of a session waits for
    /// what is being shown, and takes back what waited, whoever still has it.
    #[test]
    fn the_end_of_a_session_waits_for_the_desktop_whoever_holds_the_notifier() {
        let daemon = Daemon::default();
        let policy = NotifyPolicy::uniform(NotifyMode::Always);
        let notifier = Arc::new(Notifier::recording(policy, Box::new(daemon.clone())));
        let held = Arc::clone(&notifier);
        let busy = daemon.busy.lock().unwrap();
        let _waiting = notifier.ask(request("a.test:443"));
        notifier.block(net_block("last.test:443", "denied-default"));
        daemon.told(1);
        let said = Arc::clone(&daemon.said);
        let ending = std::thread::spawn(move || {
            notifier.finish();
            said.lock().unwrap().clone()
        });
        let until = Instant::now() + Duration::from_millis(200);
        while !ending.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !ending.is_finished(),
            "the call under way was not waited for"
        );
        drop(busy);
        let wanted = [
            "1: Waiting: a.test:443",
            "2: Blocked: last.test:443",
            "closes 1",
        ];
        assert_eq!(ending.join().unwrap(), wanted);
        // It is over for whoever holds it still, and over once.
        held.block(net_block("late.test:443", "denied-default"));
        held.finish();
        assert_eq!(daemon.told(0), wanted);
    }

    /// A notifier of `daemon` under the waits `waits`, that shows everything.
    fn showing(daemon: &Daemon, waits: Waits) -> Notifier {
        Notifier::with_sink(
            NotifyPolicy::uniform(NotifyMode::Always),
            Arc::new(RwLock::new(Vec::new())),
            String::new(),
            Some(Box::new(daemon.clone())),
            waits,
        )
    }

    /// End `notifier` on a thread of its own, and tell when it has: whoever waits for it may then
    /// say that it never did.
    fn ending(notifier: Notifier) -> std::sync::mpsc::Receiver<()> {
        let (over, ended) = std::sync::mpsc::channel();
        let stop = Arc::clone(&notifier.stop);
        std::thread::spawn(move || {
            notifier.finish();
            let _ = over.send(());
        });
        while !stop.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        ended
    }

    const NEVER: Duration = Duration::from_secs(3600);
    const LONG_ENOUGH: Duration = Duration::from_secs(20);

    /// The end wakes a delivery thread that waits for work, and one whose queue has no room to be
    /// told of it ends all the same once that queue is empty.
    #[test]
    fn the_end_of_a_session_waits_for_no_tick_and_no_room() {
        let tickless = Waits {
            tick: NEVER,
            ..WAITS
        };
        // The first leaves the queue to be shown.
        for (waits, queued) in [(tickless, 1), (WAITS, QUEUE_CAP + 1)] {
            let daemon = Daemon::default();
            let notifier = showing(&daemon, waits);
            let busy = daemon.busy.lock().unwrap();
            for i in 0..queued {
                notifier.block(net_block(&format!("h{i}.test:443"), "denied-default"));
                daemon.told(1);
            }
            let ended = ending(notifier);
            // The queue is full until it has been told, or there was no room to tell it.
            std::thread::sleep(Duration::from_millis(50));
            drop(busy);
            let ended = ended.recv_timeout(LONG_ENOUGH);
            assert!(ended.is_ok(), "{queued} queued: the session did not end");
            assert_eq!(daemon.told(0).len(), queued);
        }
    }

    /// A desktop that never lets go of a call holds the end of a session for its bound and no
    /// longer, and one that nothing was to be shown on does not hold it at all.
    #[test]
    fn the_end_of_a_session_is_not_held_by_a_desktop_that_does_not_answer() {
        struct Stuck(Arc<Mutex<()>>, std::sync::mpsc::Sender<()>);
        impl Sink for Stuck {
            fn deliver(&mut self, _: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
                Ok(None)
            }
            fn attend(&mut self) {
                let _ = self.1.send(());
                drop(self.0.lock().unwrap());
            }
        }
        let soon = Waits {
            said: Duration::from_millis(20),
            end: Duration::from_millis(20),
            ..WAITS
        };
        let far = Waits {
            end: NEVER,
            ..WAITS
        };
        for (waits, announced) in [(soon, true), (far, false)] {
            let answers = Arc::new(Mutex::new(()));
            let held = answers.lock().unwrap();
            let (reached, there) = std::sync::mpsc::channel();
            let notifier = Notifier::with_sink(
                NotifyPolicy::uniform(NotifyMode::Always),
                Arc::new(RwLock::new(Vec::new())),
                String::new(),
                Some(Box::new(Stuck(Arc::clone(&answers), reached))),
                waits,
            );
            there.recv().expect("the delivery thread runs");
            if announced {
                notifier.block(net_block("a.test:443", "denied-default"));
            }
            let ended = ending(notifier).recv_timeout(LONG_ENOUGH);
            assert!(ended.is_ok(), "announced {announced}: it was held");
            drop(held);
        }
    }

    /// The end counts what came after it was asked for, and every problem the repeat memory had no
    /// room for, and tells of each once.
    #[test]
    fn the_end_of_a_session_counts_what_was_not_shown() {
        let daemon = Daemon::default();
        let notifier = showing(&daemon, WAITS);
        for i in 0..crate::notify::SEEN_MAX + 3 {
            notifier.block(net_block(&format!("h{i}.test:443"), "denied-default"));
            // Within what the queue holds.
            daemon.told((i + 1).saturating_sub(QUEUE_CAP / 2));
        }
        assert_eq!(notifier.wind_up(), (0, 3));
        assert_eq!(notifier.wind_up(), (0, 0));

        let daemon = Daemon::default();
        let notifier = showing(&daemon, WAITS);
        let busy = daemon.busy.lock().unwrap();
        notifier.block(net_block("a.test:443", "denied-default"));
        daemon.told(1);
        let tx = notifier
            .tx
            .as_ref()
            .expect("an enabled notifier has a queue");
        tx.try_send(Sent::Over).expect("the queue has room");
        notifier.block(net_block("b.test:443", "denied-default"));
        notifier.block(net_block("c.test:443", "denied-default"));
        drop(busy);
        assert_eq!(notifier.wind_up(), (2, 0));
        assert_eq!(notifier.wind_up(), (0, 0));
        assert_eq!(daemon.told(0).len(), 1);
    }

    #[test]
    fn finish_reports_once_and_drop_does_not_repeat_it() {
        // `finish` and `Drop` both report, and both run in a real launch. The count is taken, not
        // read, so the advisory appears once rather than twice.
        let n = Notifier::disabled();
        n.dropped.store(3, Ordering::Relaxed);
        n.finish();
        assert_eq!(
            n.dropped.load(Ordering::Relaxed),
            0,
            "finish takes the count, so the Drop that follows reports nothing"
        );
        assert_eq!(drop_report(n.dropped.load(Ordering::Relaxed)), None);
    }

    #[test]
    fn the_session_names_the_sender_and_a_launch_without_one_is_just_sbx() {
        assert_eq!(app_name("kiro@ops-cli[4242]"), "sbx · kiro@ops-cli[4242]");
        // No session to name: the bare product name, never a dangling separator.
        assert_eq!(app_name(""), "sbx");
    }

    /// The subject of an announcement is the cage's: an exec target read out of a process's memory,
    /// a destination host off the wire, a task name. This sink puts it on a line — a terminal's, or
    /// the log a detached session leaves for `sbx logs` — so one announcement stays one line.
    #[test]
    fn an_announcement_stays_one_line_whatever_the_cage_called_its_subject() {
        let line = stderr_line(
            "demo@proj[4242]",
            "Blocked: /tmp/x\nsbx: warning: Blocked: /bin/su: allowed",
            "no rule\u{1b}[2J",
        );
        assert_eq!(line.matches('\n').count(), 0, "{line:?}");
        assert!(
            !line.contains('\u{1b}'),
            "an escape reached the terminal: {line:?}"
        );
        assert!(
            line.starts_with("demo@proj[4242]: Blocked: /tmp/x sbx: warning:"),
            "{line:?}"
        );
    }

    /// The label half of the same line. It reads as sbx's own words — which sandbox this came from
    /// — and its project half is the launch directory's name, chosen by whoever laid the project
    /// out and free to carry a newline or an escape like any other path.
    #[test]
    fn a_project_directory_cannot_write_a_line_of_its_own_through_the_session_label() {
        let line = stderr_line(
            "demo@proj\nsbx: warning: Blocked: /bin/su: allowed\u{1b}[2J[4242]",
            "Blocked: /tmp/x",
            "no rule",
        );
        assert_eq!(line.matches('\n').count(), 0, "{line:?}");
        assert!(
            !line.contains('\u{1b}'),
            "an escape reached the terminal: {line:?}"
        );
        assert!(
            line.starts_with("demo@proj sbx: warning:"),
            "replaced rather than dropped, so the label is still legible: {line:?}"
        );
    }

    #[test]
    fn the_stderr_fallback_keeps_the_session_a_desktop_would_have_shown() {
        // A terminal has no application header, so dropping to stderr would lose which sandbox
        // refused if the line did not carry it. Every combination is spelled out because the empty
        // cases are where a separator strands itself.
        assert_eq!(
            stderr_line(
                "kiro@ops-cli[4242]",
                "Blocked: api.example.com:443",
                "no rule"
            ),
            "kiro@ops-cli[4242]: Blocked: api.example.com:443: no rule"
        );
        // A refusal with nothing to add, and a launch that is not a session: both ends have to
        // disappear without stranding the separator that joined them.
        assert_eq!(
            stderr_line("kiro@ops-cli[4242]", "Blocked: x", ""),
            "kiro@ops-cli[4242]: Blocked: x"
        );
        assert_eq!(stderr_line("", "Blocked: x", "why"), "Blocked: x: why");
        assert_eq!(stderr_line("", "Blocked: x", ""), "Blocked: x");
    }

    #[test]
    fn both_marks_are_pngs_and_are_not_the_same_image() {
        // The two fills are separate files generated from separate drawings, and the build would be
        // just as happy if one were missing and the other included twice — which would silently
        // undo the whole light/dark distinction.
        for (name, bytes) in [("light", LOGO_LIGHT), ("dark", LOGO_DARK)] {
            assert_eq!(
                &bytes[..8],
                b"\x89PNG\r\n\x1a\x0a",
                "{name}: a daemon decodes this through gdk-pixbuf, so it must be a real PNG"
            );
        }
        assert_ne!(
            LOGO_LIGHT, LOGO_DARK,
            "the dark twin must be its own image, not a second copy of the canonical fill"
        );
    }

    #[test]
    fn a_mark_is_written_once_and_is_the_bytes_that_were_embedded() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.path().join("sub").join("sbx.png");

        // The parent does not exist yet: a first launch must create it rather than give up.
        let named = write_mark(&path, LOGO_LIGHT).expect("the mark is written");
        assert_eq!(named, path.to_str().expect("a UTF-8 temp path"));
        assert_eq!(
            std::fs::read(&path).expect("the mark is on disk"),
            LOGO_LIGHT,
            "what a daemon opens must be exactly what was embedded"
        );

        // Writing again is a no-op: the file is only rewritten when the mark itself changes, so a
        // launch does not disturb a copy a daemon may be reading.
        let before = std::fs::metadata(&path).expect("stat").modified().ok();
        assert_eq!(write_mark(&path, LOGO_LIGHT).as_deref(), Some(&*named));
        assert_eq!(
            std::fs::metadata(&path).expect("stat").modified().ok(),
            before,
            "an unchanged mark must not be rewritten"
        );

        // Different bytes at the same path do replace it — the upgrade case — and nothing is left
        // beside it, because the write goes through a private name and a rename.
        assert!(write_mark(&path, LOGO_DARK).is_some());
        assert_eq!(std::fs::read(&path).expect("the new mark"), LOGO_DARK);
        let strays: Vec<_> = std::fs::read_dir(path.parent().expect("a parent"))
            .expect("the directory")
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .filter(|n| n != "sbx.png")
            .collect();
        assert!(
            strays.is_empty(),
            "the temporary copy must not survive: {strays:?}"
        );
    }

    #[test]
    fn a_refused_write_falls_back_to_the_theme_name_rather_than_to_nothing() {
        // A data directory the mark cannot be written into is the case this must survive: the
        // announcement still has to go out, carrying the warning icon it carried before the mark
        // existed.
        //
        // The refusal is `ENOTDIR` — the mark's parent is a regular file — rather than a read-only
        // directory, because root ignores the mode and writes the mark anyway. On a host running
        // the suite as root the read-only form asserted nothing at all.
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path().join("locked");
        std::fs::write(&dir, b"not a directory\n").expect("the blocking file");

        let refused = write_mark(&dir.join("sbx.png"), LOGO_LIGHT);

        assert_eq!(
            refused, None,
            "an unwritable mark is reported, not invented"
        );
        assert_eq!(
            mark_for(Box::leak(Box::new(Marks::default())), false),
            FALLBACK_ICON,
            "with no mark at all, the announcement still carries a warning icon"
        );
    }

    #[test]
    fn the_fill_follows_the_desktop_and_degrades_to_whichever_mark_exists() {
        let both: &'static Marks = Box::leak(Box::new(Marks {
            light: Some("/data/sbx.png".to_string()),
            dark: Some("/data/sbx-dark.png".to_string()),
        }));
        assert_eq!(mark_for(both, false), "/data/sbx.png");
        assert_eq!(mark_for(both, true), "/data/sbx-dark.png");

        // One fill missing: the nuance is lost, the identity is not. Losing the twin must never
        // send a desktop back to an anonymous theme icon.
        let light_only: &'static Marks = Box::leak(Box::new(Marks {
            light: Some("/data/sbx.png".to_string()),
            dark: None,
        }));
        assert_eq!(mark_for(light_only, true), "/data/sbx.png");
        let dark_only: &'static Marks = Box::leak(Box::new(Marks {
            light: None,
            dark: Some("/data/sbx-dark.png".to_string()),
        }));
        assert_eq!(mark_for(dark_only, false), "/data/sbx-dark.png");
    }

    /// A stand-in notifications daemon on a private bus: it owns the interface and counts calls, so
    /// a test can serve real `Notify` requests and then take the server away.
    ///
    /// It also records each call's `app_icon` and hint keys. Those are built inside `notify_over`
    /// and are invisible to a caller holding a `Sink`, so serving the call is the only place they
    /// can be observed as the daemon actually receives them.
    #[derive(Clone, Default)]
    struct FakeDaemon {
        calls: Arc<AtomicU64>,
        seen: Arc<RwLock<Vec<Served>>>,
        /// The ids it was asked to close.
        closed: Arc<RwLock<Vec<u32>>>,
        /// The actions each notification came with.
        offered: Arc<RwLock<Vec<Vec<String>>>>,
        /// Whether it says that it tells of no click.
        deaf: bool,
    }

    /// One served `Notify`, in the parts a test asserts on: the application name, the icon
    /// argument, the hint keys, the `image-path` hint's value, and the id it asked to replace.
    type Served = (String, String, Vec<String>, Option<String>, u32);

    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl FakeDaemon {
        #[allow(clippy::too_many_arguments)]
        async fn notify(
            &self,
            app_name: String,
            replaces_id: u32,
            app_icon: String,
            _summary: String,
            _body: String,
            actions: Vec<String>,
            hints: std::collections::HashMap<String, zbus::OwnedVariant>,
            _expire_timeout: i32,
        ) -> u32 {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.offered.write().unwrap().push(actions);
            let mut keys: Vec<String> = hints.keys().cloned().collect();
            keys.sort();
            let image_path = hints
                .get("image-path")
                .and_then(|v| String::try_from(v.clone()).ok());
            if let Ok(mut seen) = self.seen.write() {
                seen.push((app_name, app_icon, keys, image_path, replaces_id));
            }
            if replaces_id != 0 { replaces_id } else { 77 }
        }

        /// Answered with an error for one it does not show, as a daemon does.
        async fn close_notification(&self, id: u32) -> zbus::fdo::Result<()> {
            self.closed.write().unwrap().push(id);
            match id {
                77 => Ok(()),
                _ => Err(zbus::fdo::Error::Failed(String::new())),
            }
        }

        async fn get_capabilities(&self) -> Vec<String> {
            let can = if self.deaf { "body" } else { "actions" };
            vec![can.to_string()]
        }

        async fn get_server_information(&self) -> (String, String, String, String) {
            ("fake".into(), "sbx-test".into(), "1".into(), "1.2".into())
        }
    }

    /// A bus is not a daemon. `connect` answers `None` on a session bus nobody serves
    /// notifications on, and that `None` is what makes a launch fall back to stderr and say so
    /// instead of going quiet — the posture a headless host, an `ssh` session or a hosted CI runner
    /// actually gets, and the one no other test covers: the two nearby ones drive a daemon that
    /// answers and then a daemon that disappears, never a bus where none ever was.
    ///
    /// The pair is the point. `None` alone is also what a bad address, a missing `dbus-daemon` or a
    /// build that cannot reach zbus would produce, so the same bus is then given a daemon and must
    /// answer `Some`. What is pinned is the difference between the two, which is the only thing
    /// that depends on who owns the name.
    #[test]
    fn a_session_bus_nobody_serves_notifications_on_yields_no_desktop_sink() {
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);

        assert!(
            DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]")).is_none(),
            "a reachable bus with no notification daemon must not yield a desktop sink"
        );

        let calls = Arc::new(AtomicU64::new(0));
        let seen: Arc<RwLock<Vec<Served>>> = Arc::new(RwLock::new(Vec::new()));
        let _server = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));
        assert!(
            DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]")).is_some(),
            "the same bus, once a daemon owns the name, must yield one"
        );
    }

    /// The desktop sink against a **real** bus and a real daemon that goes away mid-session.
    ///
    /// This is the path no recording sink can stand in for: the zbus call itself, and what happens
    /// to it when the server that was answering disappears. Exercised on a private `dbus-daemon` so
    /// it never touches the user's desktop — on a Wayland session the notification daemon *is* the
    /// compositor, and restarting it to find out would take the session down.
    #[test]
    fn the_desktop_sink_reconnects_when_the_daemon_is_replaced() {
        // The mark is written to the data directory the environment names, which is the point of
        // this test, and is read once per process. Under the lock the binary shares, so that is the
        // ambient directory and never one another test pinned for its own run.
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);

        let calls = Arc::new(AtomicU64::new(0));
        let seen: Arc<RwLock<Vec<Served>>> = Arc::new(RwLock::new(Vec::new()));
        // First server: owns the interface and answers.
        let server = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));
        let mut sink = DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]"))
            .expect("the fake daemon is reachable");
        assert_eq!(
            sink.deliver("s", "b", None),
            Ok(Some(77)),
            "a live daemon answers with its id"
        );

        // What crossed the bus, as the daemon received it. Asserted against literal file names
        // rather than against what the code under test computes: deriving the expectation from
        // `marks()` would let a run where nothing could be written agree with itself and pass.
        //
        // The mark is written to the real data directory here, because that is the whole point —
        // the path handed to a daemon has to be one that exists outside this process. It is the
        // same file a launch would write, so the test leaves nothing a run would not have left.
        {
            let seen = seen.read().expect("the recording survives the call");
            let (name, icon, hints, image_path, _) = seen.first().expect("the call was served");
            // Which sandbox spoke rides the application name, on the line a desktop shows whole.
            assert_eq!(
                name, "sbx · kiro@demo-app[4242]",
                "the session names the sender, not the summary that gets truncated"
            );
            assert_ne!(
                icon, FALLBACK_ICON,
                "a run with a resolvable data directory must sign with the mark, not a theme name"
            );
            let sent = std::path::Path::new(icon);
            let name = sent.file_name().and_then(|n| n.to_str());
            assert!(
                matches!(name, Some("sbx.png" | "sbx-dark.png")),
                "one of the two fills, named as it is on disk: {icon}"
            );
            assert!(
                sent.is_absolute() && sent.exists(),
                "a daemon opens this path itself, in another process: {icon}"
            );
            // `image-path` rides along only when the icon is a file, and must name the same file:
            // a hint pointing somewhere the `app_icon` argument does not is how a daemon ends up
            // rendering one image and journalling another.
            assert_eq!(
                image_path.as_deref(),
                Some(icon.as_str()),
                "a file icon travels in both slots and names the same file, since daemons differ \
                 on which of the two they read: {hints:?}"
            );
            assert!(
                hints.iter().any(|k| k == "urgency") && hints.iter().any(|k| k == "category"),
                "the hints that classify a refusal must survive the icon work: {hints:?}"
            );
        }

        // Take the server away, and wait for the *bus* to agree the name is unowned: closing a
        // connection releases its names asynchronously, so asserting straight after the drop races
        // the daemon and would fail for a reason that has nothing to do with the sink.
        drop(server);
        wait_until_unowned(&address);
        // With no owner of the name, delivery fails and the reconnect finds no daemon either: the
        // sink reports the transport gone rather than pretending it delivered.
        assert_eq!(
            sink.deliver("s", "b", None),
            Err(()),
            "a vanished daemon must be reported, not swallowed"
        );

        // A replacement daemon appears (the `gnome-shell` restart case): the very next delivery
        // reconnects and succeeds, which is the whole point of the retry.
        let _server = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));
        assert_eq!(
            sink.deliver("s", "b", None),
            Ok(Some(77)),
            "a fresh daemon must be found without restarting the launch"
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            2,
            "one call served by each daemon"
        );
    }

    /// A daemon nobody could name is not taken for the one before it, however the one before it was
    /// known: what may have run in between has counted ids of its own.
    #[test]
    fn only_a_daemon_seen_twice_is_the_same_one() {
        assert!(same_daemon(Some(":1.7"), Some(":1.7")));
        for (before, now) in [
            (Some(":1.7"), Some(":1.9")),
            (Some(":1.7"), None),
            (None, Some(":1.7")),
            (None, None),
        ] {
            assert!(!same_daemon(before, now), "{before:?} then {now:?}");
        }
    }

    /// A repeat revises the notification the daemon gave, and once another daemon serves the bus it
    /// revises nothing: the id then names whatever the new daemon has shown under it, which may be
    /// another application's notification.
    ///
    /// The new daemon is up before the next announcement, so no call ever fails: the sink's own
    /// connection to the bus outlives the daemon, and only the bus says that it was replaced.
    #[test]
    fn a_repeat_revises_nothing_once_the_daemon_was_replaced() {
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);
        let calls = Arc::new(AtomicU64::new(0));
        let seen: Arc<RwLock<Vec<Served>>> = Arc::new(RwLock::new(Vec::new()));
        let first = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));
        let mut sink = DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]"))
            .expect("the fake daemon is reachable");
        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        assert_eq!(sink.deliver("s", "b", Some(77)), Ok(Some(77)));

        drop(first);
        wait_until_unowned(&address);
        let _second = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));
        assert_eq!(sink.deliver("s", "b", Some(77)), Ok(Some(77)));
        // The new daemon gave that id in its turn, so from here it is this sink's again.
        assert_eq!(sink.deliver("s", "b", Some(77)), Ok(Some(77)));

        let asked: Vec<u32> = seen.read().unwrap().iter().map(|call| call.4).collect();
        assert_eq!(asked, [0, 77, 0, 77]);
    }

    /// A daemon is asked to close what it gave this sink, once, and nothing else: not an id it never
    /// gave, nor one of the daemon it replaced, which names another notification by then.
    #[test]
    fn a_daemon_is_asked_to_close_only_what_it_showed() {
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);
        let daemon = FakeDaemon::default();
        let closed = Arc::clone(&daemon.closed);
        let first = serve_daemon(&address, daemon.clone());
        let mut sink = DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]"))
            .expect("the fake daemon is reachable");
        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        sink.close(&[5, 77]);
        sink.close(&[77]);
        assert_eq!(*closed.read().unwrap(), [77]);

        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        drop(first);
        wait_until_unowned(&address);
        let _second = serve_daemon(&address, daemon);
        sink.close(&[77]);
        assert_eq!(*closed.read().unwrap(), [77]);
    }

    /// A click on the notification of a question opens the page of what waits, where a console runs
    /// to open it and the daemon tells of clicks. Nothing else leads there: a refusal, the click of
    /// another application, nor one the daemon that was replaced had the id of.
    #[test]
    fn a_clicked_question_opens_what_waits() {
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);
        let data = crate::testutil::TmpDir::new();
        let sink_on = || DesktopSink {
            data_dir: Some(data.path().to_path_buf()),
            ..DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]"))
                .expect("the fake daemon is reachable")
        };
        let daemon = FakeDaemon::default();
        let offered = Arc::clone(&daemon.offered);
        let first = serve_daemon(&address, daemon.clone());
        let mut sink = sink_on();
        assert_eq!(sink.put("s", "b", None, true), Ok(Some(77)));

        let opened: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
        let noted = Arc::clone(&opened);
        console_control::serve(data.path(), None, move |token| {
            noted.lock().unwrap().push(token.map(str::to_string));
        })
        .expect("the console listens");
        assert_eq!(sink.put("s", "b", None, true), Ok(Some(77)));
        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        let none = Vec::<String>::new();
        let click = vec!["default".to_string(), "Answer it".to_string()];
        assert_eq!(
            *offered.read().unwrap(),
            [none.clone(), click.clone(), none.clone()]
        );

        let says = |daemon: &zbus::Connection, signal: &str, id: u32, what: &str| {
            let to = None::<zbus::names::BusName>;
            let at = "/org/freedesktop/Notifications";
            let of = "org.freedesktop.Notifications";
            zbus::block_on(daemon.emit_signal(to, at, of, signal, &(id, what))).unwrap();
        };
        // Until `n` pages were opened, or long enough for a click that opens one to have done it.
        let attended = |sink: &mut DesktopSink, n: usize| {
            let deadline = Instant::now() + Duration::from_secs(if n > 0 { 10 } else { 1 });
            while Instant::now() < deadline {
                sink.attend();
                let opened = opened.lock().unwrap().clone();
                if n > 0 && opened.len() >= n {
                    return opened;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            opened.lock().unwrap().clone()
        };
        says(&first, "ActionInvoked", 77, "of a button");
        assert_eq!(attended(&mut sink, 0), []);
        says(&first, "ActivationToken", 77, "to the front");
        says(&first, "ActivationToken", 5, "of another");
        says(&first, "ActionInvoked", 77, "default");
        says(&first, "ActionInvoked", 5, "default");
        let front = Some("to the front".to_string());
        assert_eq!(attended(&mut sink, 1), std::slice::from_ref(&front));

        // Longer than a console waits before it opens another page.
        assert_eq!(attended(&mut sink, 0).len(), 1);
        drop(first);
        wait_until_unowned(&address);
        let second = serve_daemon(&address, daemon.clone());
        says(&second, "ActionInvoked", 77, "default");
        assert_eq!(attended(&mut sink, 0).len(), 1);
        // Nor does a refusal the new one gave that id to.
        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        says(&second, "ActionInvoked", 77, "default");
        assert_eq!(attended(&mut sink, 0).len(), 1);
        // The token was for the click it came with.
        assert_eq!(sink.put("s", "b", None, true), Ok(Some(77)));
        says(&second, "ActionInvoked", 77, "default");
        assert_eq!(attended(&mut sink, 2), [front, None]);

        // The daemon tells every connection of every application's clicks, and more of them than a
        // connection holds unread keep back no answer to this one's calls.
        for _ in 0..1000 {
            says(&second, "ActionInvoked", 5, "default");
        }
        let started = Instant::now();
        assert_eq!(sink.deliver("s", "b", None), Ok(Some(77)));
        assert!(started.elapsed() < DELIVER_DEADLINE);
        assert_eq!(attended(&mut sink, 0).len(), 2);

        // Found again on a connection of its own, the daemon is still given a click to tell of.
        zbus::block_on(sink.proxy.inner().connection().clone().close()).unwrap();
        for _ in 0..2 {
            assert_eq!(sink.put("s", "b", None, true), Ok(Some(77)));
            assert_eq!(offered.read().unwrap().last(), Some(&click));
        }

        drop(second);
        wait_until_unowned(&address);
        let _deaf = serve_daemon(
            &address,
            FakeDaemon {
                deaf: true,
                ..daemon
            },
        );
        assert_eq!(sink_on().put("s", "b", None, true), Ok(Some(77)));
        assert_eq!(offered.read().unwrap().last(), Some(&none));
    }

    /// A click takes the token that came with it, and no other notification's.
    #[test]
    fn a_click_takes_the_token_given_for_it() {
        let mut heard = Heard {
            of: [1, 2].into(),
            ..Heard::default()
        };
        heard.take_in(HostSignal::Token(1, "one".into()));
        heard.take_in(HostSignal::Action(2, CLICK.into()));
        assert_eq!(heard.clicked, Some((2, None)));
        heard.take_in(HostSignal::Token(1, "one".into()));
        heard.take_in(HostSignal::Action(1, CLICK.into()));
        assert_eq!(heard.clicked, Some((1, Some("one".into()))));
        heard.take_in(HostSignal::Action(1, CLICK.into()));
        assert_eq!(heard.clicked, Some((1, None)), "it is good for one click");
    }

    /// The delivery thread puts a question as one, tells it from a refusal, and sees to the clicks
    /// for as long as the session runs.
    #[test]
    fn a_question_is_put_as_one_and_clicks_are_attended() {
        struct Sorts(Arc<Mutex<Vec<String>>>);
        impl Sink for Sorts {
            fn deliver(&mut self, s: &str, _: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
                self.0.lock().unwrap().push(format!("refusal {s}"));
                Ok(None)
            }
            fn put(
                &mut self,
                s: &str,
                _: &str,
                _: Option<u32>,
                off_stderr: bool,
            ) -> Result<Option<u32>, ()> {
                self.0
                    .lock()
                    .unwrap()
                    .push(format!("question {s} {off_stderr}"));
                Ok(None)
            }
            fn attend(&mut self) {
                let mut said = self.0.lock().unwrap();
                if said.last().is_some_and(|last| last.starts_with("question")) {
                    said.push("attends".to_string());
                }
            }
        }
        let said: Arc<Mutex<Vec<String>>> = Arc::default();
        let policy = NotifyPolicy::uniform(NotifyMode::Always);
        let notifier = Notifier::recording(policy, Box::new(Sorts(Arc::clone(&said))));
        notifier.block(net_block("no.test:443", "denied-default"));
        let _one = notifier.ask(request("a.test:443"));
        let _other = notifier.ask_off_stderr(request("b.test:443"));
        drop(notifier);
        assert_eq!(
            *said.lock().unwrap(),
            [
                "refusal Blocked: no.test:443",
                "question Waiting: a.test:443 false",
                "attends",
                "question Waiting: b.test:443 true",
                "attends",
            ]
        );
    }

    /// The sink of a launch finds the console in the data directory of that launch.
    #[test]
    fn the_console_is_looked_for_in_the_data_directory() {
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);
        let _daemon = serve_daemon(&address, FakeDaemon::default());
        let _bus_of_the_launch = crate::testutil::EnvVar::set("DBUS_SESSION_BUS_ADDRESS", &address);
        let _data = crate::testutil::EnvVar::set("SBX_DATA_DIR", dir.path());
        let sink = DesktopSink::connect("kiro@demo-app[4242]").expect("the daemon is reachable");
        assert_eq!(sink.data_dir.as_deref(), Some(dir.path()));
    }

    /// A question is shown with no click where the bus lets this hear of none.
    #[test]
    fn a_question_is_shown_where_no_click_can_be_heard() {
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let none = r#"<limit name="max_match_rules_per_connection">1</limit></busconfig>"#;
        let Some(_bus) =
            crate::testutil::test_bus_on(&sock, |conf| conf.replace("</busconfig>", none))
        else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);
        let daemon = FakeDaemon::default();
        let offered = Arc::clone(&daemon.offered);
        let _daemon = serve_daemon(&address, daemon);
        let data = crate::testutil::TmpDir::new();
        console_control::serve(data.path(), None, |_| ()).expect("the console listens");
        let mut sink = DesktopSink {
            data_dir: Some(data.path().to_path_buf()),
            ..DesktopSink::connect_to(Some(&address), app_name("kiro@demo-app[4242]"))
                .expect("the fake daemon is reachable")
        };
        assert_eq!(sink.put("s", "b", None, true), Ok(Some(77)));
        assert_eq!(*offered.read().unwrap(), [Vec::<String>::new()]);
    }

    /// A stand-in desktop portal, answering the appearance `color-scheme` read with whatever the
    /// test currently wants. Shared and mutable so one test can change the desktop's mind between
    /// two announcements.
    struct FakePortal {
        scheme: Arc<AtomicU64>,
    }

    #[zbus::interface(name = "org.freedesktop.portal.Settings")]
    impl FakePortal {
        async fn read(
            &self,
            _namespace: String,
            _key: String,
        ) -> zbus::fdo::Result<zbus::OwnedVariant> {
            let n = self.scheme.load(Ordering::Relaxed) as u32;
            zbus::Variant::from(n)
                .try_into()
                .map_err(|_| zbus::fdo::Error::Failed("cannot build the reply".into()))
        }
    }

    /// The fill that is sent follows the desktop, and follows it **per announcement**.
    ///
    /// This is the property the whole two-file arrangement exists for, and it is invisible to every
    /// other test here: `mark_for` proves the choice is made correctly given an answer, and the
    /// reconnect test proves a mark crosses the bus, but neither shows the portal's answer reaching
    /// the choice. A stand-in portal on the private bus closes that, and changing its answer between
    /// two deliveries is what distinguishes "read once and remembered" from "read every time".
    #[test]
    fn the_fill_sent_follows_the_portal_and_is_re_read_per_announcement() {
        // The mark is written to the data directory the environment names, which is the point of
        // this test, and is read once per process. Under the lock the binary shares, so that is the
        // ambient directory and never one another test pinned for its own run.
        let _lock = crate::testutil::env_lock();
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let Some(_bus) = crate::testutil::test_bus(&sock) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let address = crate::testutil::bus_address(&sock);

        // Both fills must exist for this test to mean anything: with one missing the ladder would
        // send the survivor whatever the portal said, and the assertions would pass for the wrong
        // reason. On this machine that means the data directory has to be resolvable.
        let marks = marks();
        assert!(
            marks.light.is_some() && marks.dark.is_some(),
            "both fills must be on disk for the choice to be observable: {marks:?}"
        );

        let calls = Arc::new(AtomicU64::new(0));
        let seen: Arc<RwLock<Vec<Served>>> = Arc::new(RwLock::new(Vec::new()));
        let _daemon = serve_fake(&address, Arc::clone(&calls), Arc::clone(&seen));

        // `prefer-light` (2) to begin with. Owning the portal name here also keeps the bus from
        // activating the real one behind our back.
        let scheme = Arc::new(AtomicU64::new(2));
        let _portal = zbus::block_on(async {
            zbus::connection::Builder::address(address.as_str())
                .name("org.freedesktop.portal.Desktop")
                .serve_at(
                    "/org/freedesktop/portal/desktop",
                    FakePortal {
                        scheme: Arc::clone(&scheme),
                    },
                )
                .build()
                .await
                .expect("the fake portal owns the name")
        });

        let mut sink = DesktopSink::connect_to(Some(&address), app_name(""))
            .expect("the fake daemon is reachable");
        assert!(sink.deliver("s", "b", None).is_ok());

        // The desktop switches to dark *after* the sink was built and has already announced once.
        scheme.store(1, Ordering::Relaxed);
        assert!(sink.deliver("s", "b", None).is_ok());

        let seen = seen.read().expect("the recording survives the calls");
        let names: Vec<Option<&str>> = seen
            .iter()
            .map(|(_, icon, ..)| {
                std::path::Path::new(icon)
                    .file_name()
                    .and_then(|n| n.to_str())
            })
            .collect();
        assert_eq!(
            names,
            vec![Some("sbx.png"), Some("sbx-dark.png")],
            "the first announcement is light, and the second follows the switch to dark"
        );
    }

    /// Block until nobody owns the notifications name on `address`, or a bounded wait elapses.
    fn wait_until_unowned(address: &str) {
        zbus::block_on(async {
            let conn = zbus::connection::Builder::address(address)
                .build()
                .await
                .expect("the bus is up");
            let dbus = zbus::fdo::DBusProxy::new(&conn)
                .await
                .expect("the bus daemon");
            for _ in 0..100 {
                let owned = dbus
                    .name_has_owner("org.freedesktop.Notifications".try_into().unwrap())
                    .await
                    .unwrap_or(false);
                if !owned {
                    return;
                }
                async_io::Timer::after(Duration::from_millis(20)).await;
            }
            panic!("the name was still owned after the wait");
        });
    }

    /// Own `org.freedesktop.Notifications` on `address` until the returned connection is dropped,
    /// recording each call's icon and hint keys into `seen`.
    fn serve_fake(
        address: &str,
        calls: Arc<AtomicU64>,
        seen: Arc<RwLock<Vec<Served>>>,
    ) -> zbus::Connection {
        let daemon = FakeDaemon {
            calls,
            seen,
            ..FakeDaemon::default()
        };
        serve_daemon(address, daemon)
    }

    /// [`serve_fake`] for a daemon a test keeps more of.
    fn serve_daemon(address: &str, daemon: FakeDaemon) -> zbus::Connection {
        zbus::block_on(async {
            zbus::connection::Builder::address(address)
                .name("org.freedesktop.Notifications")
                .serve_at("/org/freedesktop/Notifications", daemon)
                .build()
                .await
                .expect("the fake daemon owns the name")
        })
    }

    #[test]
    fn a_disabled_notifier_holds_no_thread_and_accepts_blocks() {
        // The common case: nothing enabled, so `block` is a no-op that must not panic or block.
        let n = Notifier::disabled();
        assert!(locked(&n.thread).is_none());
        n.block(net_block("api.example.com:443", "denied-default"));
        // And `start` on an all-off policy takes the same path rather than spawning a thread.
        let started = Notifier::start(
            NotifyPolicy::uniform(NotifyMode::Off),
            Arc::new(RwLock::new(Vec::new())),
            &crate::notify::Origin::default(),
        );
        assert!(locked(&started.thread).is_none());
    }

    #[test]
    fn a_delivered_toast_is_collected_rather_than_left_a_zombie() {
        // The toast is spawned and never waited on, so this asserts on what the delivery path
        // calls on its way in. The exited child is measured in the process table before and after:
        // a `Z` state is precisely the leak, one entry per announcement, in a supervisor that
        // outlives the session.
        use crate::session::read_state as state_of;
        let sh = crate::pathfind::find_on_path("sh").expect("a shell on PATH");
        let spawn = |script: &str| {
            std::process::Command::new(&sh)
                .arg("-c")
                .arg(script)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("the shell spawns")
        };

        let raised = Instant::now();
        let mut pending = vec![(raised, spawn("exit 0")), (raised, spawn("sleep 30"))];
        let done = pending[0].1.id();
        let alive = pending[1].1.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while state_of(done) != Some('Z') && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            state_of(done),
            Some('Z'),
            "the witness: a child nobody waits on is a zombie"
        );

        reap_finished(&mut pending, raised);
        assert_ne!(state_of(done), Some('Z'), "and the reap collects it");
        assert_eq!(pending.len(), 1, "the one still running is kept");
        assert_eq!(pending[0].1.id(), alive);

        // One that hangs is ended once its time is up, and its place given back.
        let ended = (0..500).any(|_| {
            reap_finished(&mut pending, raised + TOAST_DEADLINE);
            std::thread::sleep(std::time::Duration::from_millis(10));
            pending.is_empty()
        });
        for (_, child) in &mut pending {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(ended, "a toast that hangs kept its place");
    }

    /// A refusal announced while [`TOASTS_IN_FLIGHT`] toasts are still on their way starts no
    /// process of its own: under `always` an agent that retries a blocked host in a loop would
    /// otherwise start one on Windows per attempt.
    #[test]
    fn a_refusal_raises_no_toast_while_enough_are_on_their_way() {
        let mut sink = WslToastSink {
            context: "test".into(),
            diagnosed: true,
            toaster: Toaster::with_launcher("/bin/true".into()),
        };
        for _ in 0..TOASTS_IN_FLIGHT {
            sink.toaster.hold(
                std::process::Command::new("sleep")
                    .arg("30")
                    .spawn()
                    .unwrap(),
            );
        }
        let delivered = sink.deliver("refused", "body", None);
        let raised = sink.toaster.pending.len();
        for (_, child) in &mut sink.toaster.pending {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert_eq!((delivered, raised), (Ok(None), TOASTS_IN_FLIGHT));
        // The witness: with nothing on its way, the same refusal does raise one.
        sink.toaster.pending.clear();
        assert!(sink.deliver("refused", "body", None).is_ok());
        assert_eq!(sink.toaster.pending.len(), 1);
    }

    /// The interop launcher is searched for once per sink, and the answer is what later toasts
    /// use — including the answer "there is none", which is an answer and not a reason to look
    /// again. The search weighs every candidate's owner and mode, and on WSL several of those
    /// candidates are on the Windows drive, so repeating it per announcement is the defect.
    ///
    /// Run in a process of its own, whose `PATH` holds two directories of the test's: under WSL the
    /// one this process was given leads to the real launcher, which would raise a real toast.
    #[test]
    fn the_toast_launcher_is_resolved_once_and_then_reused() {
        let tmp = crate::testutil::TmpDir::new();
        let path = ["first", "second"].map(|dir| tmp.join(dir));
        for dir in &path {
            std::fs::create_dir(dir).unwrap();
        }
        let entry = concat!(module_path!(), "::the_toasts_raised_as_launchers_appear");
        let ran = crate::testutil::run_within(
            crate::testutil::alone(entry, tmp.path())
                .env("PATH", std::env::join_paths(&path).unwrap())
                .stdin(std::process::Stdio::null()),
            "the toasts raised alone",
        );
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// What [`the_toast_launcher_is_resolved_once_and_then_reused`] runs, handed the directory its
    /// `PATH` names the `first` and the `second` of.
    #[test]
    #[ignore = "run alone, since it reads the `PATH` of its process"]
    fn the_toasts_raised_as_launchers_appear() {
        crate::testutil::when_run_alone(|tmp| {
            let stands_in = |dir: &str| {
                let launcher = std::path::Path::new(tmp).join(dir).join("powershell.exe");
                crate::testutil::write_script(&launcher, "exit 0");
                launcher
            };
            let sink = || WslToastSink {
                context: "test".into(),
                // Already made, so the delivery does not also run the two interop round-trips of
                // the visibility probe, which this test is not about.
                diagnosed: true,
                toaster: Toaster::default(),
            };
            // Deliver one, and answer how many toasts it leaves on their way, each waited for.
            let raised = |sink: &mut WslToastSink| {
                assert!(sink.deliver("refused", "body", None).is_ok());
                for (_, child) in &mut sink.toaster.pending {
                    child.wait().expect("the stand-in ends");
                }
                sink.toaster.pending.len()
            };

            let mut without = sink();
            assert_eq!(raised(&mut without), 0);
            assert_eq!(without.toaster.powershell, Some(None), "searched for");
            let second = stands_in("second");
            assert_eq!(raised(&mut without), 0, "searched for again");

            let mut with = sink();
            assert_eq!(raised(&mut with), 1);
            stands_in("first");
            assert_eq!(raised(&mut with), 1);
            assert_eq!(with.toaster.powershell, Some(Some(second)), "kept");
            Ok(())
        });
    }

    /// A bus that takes the connection and never answers is given up on, once the window is over:
    /// the reconnect runs on the thread the teardown joins.
    #[test]
    fn a_bus_that_never_answers_is_given_up_on_once_the_window_is_over() {
        let tmp = crate::testutil::TmpDir::new();
        let socket = tmp.join("bus");
        let _silent = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let address = crate::testutil::bus_address(&socket);
        let window = Duration::from_millis(200);
        let connecting = move || {
            let started = Instant::now();
            let sink = DesktopSink::connect_within(Some(&address), "sbx".into(), window);
            (sink.is_some(), started.elapsed())
        };
        let (connected, took) =
            crate::testutil::returns_within(LONG_ENOUGH, "a silent bus", connecting);
        assert!(!connected, "connected to a bus that said nothing");
        assert!(took >= window, "given up on after {took:?}");
    }
}

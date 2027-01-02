//! The in-cage desktop notifications relay (`dbus = true`).
//!
//! The in-cage portal ([`super::portal`]) gives a Chromium/Electron app its own private D-Bus bus so
//! its file chooser renders in-cage. That private bus carries the portal, but nothing serves
//! `org.freedesktop.Notifications` on it, so the app cannot raise a desktop notification. This relay
//! bridges the gap: it runs **host-side**, in the supervisor's own process, connects both to the
//! private bus (through the socket the portal exposes on a host path) and to the real host session
//! bus, **owns `org.freedesktop.Notifications` on the private bus**, and forwards every call to the
//! host daemon — re-emitting the host's `ActivationToken`, `ActionInvoked` and `NotificationClosed`
//! signals back onto the private bus so click-to-focus and notification actions work end to end. The
//! notification id the host returns is passed through verbatim, so a signal carrying that id routes
//! back to the right notification with no remapping.
//!
//! **It runs in the supervisor, not in a caged helper.** The reasons, and what would change them,
//! are written in [`crate::sandbox::selfcage`].
//!
//! What that forwarding costs is stated here rather than justified away. Under `dbus = true` the
//! cage gets a private bus and no host bus at all, so the relay is its *only* route to the host
//! daemon and everything the relay forwards is capability it would otherwise not have. What it
//! forwards is the notifications interface alone (no keyring, no portal, no other host service).
//! The residual accepted is notification **spoofing**: the cage picks the *text* of a toast the
//! user reads as the desktop's. What follows is held back from it, because each turns spoofing into
//! something else:
//!
//! - **Identity.** The application name is written by the supervisor first and by the cage only
//!   after it ([`relayed_app_name`]). sbx raises its own refusal toasts on this same host daemon,
//!   under `sbx` or `sbx · <session>` ([`super::notify_sink`]), and those carry the copy-and-paste
//!   command that widens a launch's network policy — so a cage free to spell its own `app_name`
//!   could ask the user, in sbx's own voice, to open a hole for it. The same line is reachable by a
//!   second route, and it is closed with it: a daemon takes the name and icon it renders a toast
//!   under from a hint, ahead of the arguments it was called with. The specification's own is
//!   `desktop-entry`, and daemons add theirs, KDE's `x-kde-display-appname` among them, so no hint
//!   crosses but the ones listed as harmless ([`RELAYED_HINTS`]).
//! - **Host files.** The icon a daemon renders is a path *the daemon* opens, host-side, in its own
//!   process. A relayed `app_icon` is therefore reduced to a bare theme name, the hints that name a
//!   file do not cross ([`theme_name`], [`RELAYED_HINTS`]), and neither does a body's markup past
//!   bold, italic and underline, since an image there names a file and a link names whatever the
//!   user's click opens ([`relayed_markup`]). A caged app has no host path worth naming in any case,
//!   since everything it can see is inside the cage.
//! - **Unbounded text.** The cage writes the words of a toast; it does not get to decide how many
//!   are rendered. The summary, the body and each action label are cut to a ceiling, and the action
//!   list to a length ([`bounded`], [`SUMMARY_MAX`], [`BODY_MAX`], [`ACTIONS_MAX`]). Without one,
//!   spoofing a toast becomes displacing the desktop's: a summary long enough pushes every other
//!   notification's text out of the area the user reads, and the cost of rendering it is paid in a
//!   host process rather than in the cage's cgroup. The ceilings count **characters**, because the
//!   quantity they are about is rendered length rather than bytes; they are far above any real
//!   notification, so what they refuse is only the shape that was never one.
//!
//!   `hints` is not cut hint by hint, and the reason holds: `image-data` carries a notification's
//!   icon as raw pixel data, so "large" is what a legitimate hint looks like, and a cap on one hint
//!   would refuse the real case while an attacker moved the same bytes into the next hint name.
//!   What bounds them is a ceiling on the **whole call**, weighed before any of it is decoded
//!   ([`CALL_MESSAGE_MAX`]): no hint name carries bytes past it, and a call over it is answered
//!   with `LimitsExceeded` and forwarded nowhere. The legitimate case it refuses is stated rather
//!   than implied: an `image-data` icon of 512 by 512 RGBA pixels no longer fits, where a 256 by
//!   256 one takes a quarter of the ceiling. What *is* ruled on hint by hint is which hints cross
//!   at all ([`RELAYED_HINTS`]) and, for some, which value: an urgency below critical
//!   ([`capped_urgency`]), a sound by its theme name ([`theme_name`]), a text of one short line
//!   like the identity fields ([`APP_IDENTITY_MAX`]), an image that holds the pixels it says
//!   ([`is_whole_image`]). The trigger to revisit: a hint of the specification the cage can make
//!   the host daemon persist or execute, or one that decides something the arguments above were
//!   held to, where the question stops being size.
//!
//!   Nor does it decide how many toasts there are: ten may follow one another, and then one a
//!   second is relayed and the others are refused ([`RAISED_BURST`]).
//! - **Insistence.** Two fields ask the desktop to keep a toast on screen until a person clicks it
//!   away: `urgency = critical` and `expire_timeout = 0`, and an expiry of days asks the same.
//!   Neither is something sbx sends for its own announcements — [`super::notify_sink`] writes the
//!   reason, that a toast which must be dismissed by hand, repeated, is what makes a person turn
//!   notifications off — so neither is something a cage may ask for through this relay. The urgency hint is dropped at `critical` and
//!   `0` becomes the daemon's own default ([`capped_urgency`], [`relayed_expire_timeout`]), as an
//!   expiry past [`EXPIRY_MAX`] does; a lower urgency and a shorter lifetime are the ordinary case
//!   and cross untouched.
//! - **Other applications' notifications.** `Notify`'s `replaces_id` and `CloseNotification` are
//!   checked against the ids the host daemon actually returned for this cage's own calls, for as
//!   long as that daemon serves the bus ([`OwnedIds`]), so the cage can neither overwrite nor
//!   dismiss a notification it never raised,
//!   sbx's own refusal toasts included; and the host's signals cross back onto the private bus only
//!   for those same ids, so the rest of the desktop's notification traffic is not a stream the cage
//!   can subscribe to.
//! - **The host's machine id.** The calls the relay answers itself (`Peer`, `Introspectable`,
//!   `Properties`) answer for the relay's own connection, which runs on the host:
//!   `Peer.GetMachineId` is refused rather than answered, because the id it would read is the
//!   host's, the one the cage's own `/etc/machine-id` is synthesized to withhold.
//!
//! **What a call costs the supervisor.** The relay decodes the cage's calls in the supervisor,
//! outside the cage's memory limit, so what they take is the host's. Calls are read off a queue
//! [`CALLS_QUEUED`] deep and served one at a time; while the queue is full zbus stops reading the
//! private bus, and what the cage sends next waits in the in-cage daemon, under the cage's own
//! limit. A call is weighed whole before it is decoded ([`CALL_MESSAGE_MAX`]), and one forwarded to
//! the host waits at most [`HOST_CALL_DEADLINE`] for its answer. That leaves a bound rather than
//! nothing. The call being served decodes to as much as 64 times its size when its hints carry
//! byte arrays, one value per byte. The messages queued ahead of the weighing, and the one zbus
//! holds while the queue is full, are each as large as the bus lets through:
//! [`super::portal::BUS_MESSAGE_MAX`] from the in-cage daemon. That ceiling is set on the cage's
//! side, though: a cage that puts a server of its own at the socket before the relay dials it is
//! held only by zbus's ceiling of 128 MiB per message, and the bound becomes [`CALLS_QUEUED`] plus
//! two such messages.
//!
//! **A host whose desktop is not on its session bus.** A Lima guest on a Mac runs no
//! notifications daemon: the desktop is the Mac's. When none answers there and the guest mounts the
//! Mac's notification directory ([`super::notify_sink::desktop_without_daemon`], the decision sbx's
//! own refusals take too), each call is written into that directory as a note instead
//! ([`MacQueue`]), every guard above applied first. The Mac shows a note as a title, a subtitle and
//! a body under sbx's own icon, with no separate line for the sending application, so the
//! supervisor's application name becomes the title: a relayed note always opens with
//! [`RELAYED_BY`], where sbx's own notes open with what was refused. Nothing comes back from the
//! Mac, so a relayed note offers no actions and is never reported closed, and the app's icon and
//! pixel hints are not shown.
//!
//! A WSL distribution is the same case with Windows as the desktop. There each call is raised as a
//! Windows toast ([`WindowsToasts`]) through the launcher sbx's own refusal toasts take, again after
//! every guard. A toast is shown under PowerShell's name whoever raised it, so the title is the
//! supervisor's application name here too, and the app's summary and body are the two lines under
//! it. Nothing comes back from Windows either: no actions, no close, no icon. Each toast is a
//! `powershell.exe` started on the Windows side, so at most
//! [`super::notify_sink::TOASTS_IN_FLIGHT`] of a cage's toasts are on their way at once, and a call
//! past that is refused rather than queued.
//!
//! Lifecycle:[`NotifyRelay::start`] spawns a dedicated thread that drives the async work with
//! `zbus::block_on` (zbus's own pure-Rust runtime — no tokio, and the runtime never leaves this
//! module). The thread waits for the in-cage `dbus-daemon` to serve the private-bus socket (the
//! portal's command wrap starts it before the app runs), then attaches; the wait has no bound of its
//! own, because the relay is started before the rest of the launch is provisioned. The guard's
//! `Drop` closes a shutdown channel and joins the thread, so the relay is torn down before the
//! portal's host directory (and its socket) is removed. Everything is **best-effort**: a socket
//! that never appears, or never takes the relay's connection, leaves the relay waiting until that
//! teardown, and no host bus or a failed connection warns; either way the app simply runs without
//! notifications (the picker and at-launch theme, served entirely in-cage, are unaffected).

use crate::diag;
use crate::sandbox::conncap::Pacer;
use crate::sandbox::locks::locked;
use crate::sandbox::notify_sink::{Toaster, Unraised};
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use futures_util::{FutureExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zbus::OwnedVariant;
use zbus::message::{Flags, Header, Type};
use zbus::zvariant::{DynamicDeserialize, DynamicType};
use zbus::{MatchRule, Message, MessageStream, connection, fdo, proxy};

/// The notifications service name and object path (identical on the host and the private bus).
const IFACE: &str = "org.freedesktop.Notifications";
const OBJECT: &str = "/org/freedesktop/Notifications";
/// The standard interfaces every object answers on D-Bus, which the relay answers itself.
const PEER: &str = "org.freedesktop.DBus.Peer";
const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The largest call from the private bus the relay decodes, in bytes, counted on the whole message
/// before any of it is decoded.
///
/// A call's arguments are the cage's to write, and they are decoded in the supervisor, outside the
/// cage's memory limit. A byte array inside a hint decodes to one value per byte, as much as 64
/// times its encoded size, so this ceiling is also what holds the call being served to tens of
/// mebibytes. A call over it is answered with `LimitsExceeded` and forwarded nowhere; the module
/// header states the one legitimate case that refuses.
const CALL_MESSAGE_MAX: usize = 1 << 20;

/// How many calls from the private bus may wait for the relay at once.
///
/// While the queue is full zbus stops reading the private bus, so what the cage sends next stays
/// in the in-cage daemon, under the cage's own memory limit, rather than in the supervisor. Calls
/// are served one at a time and an application raises a notification at human pace, so two is
/// ample. zbus's own object server queues 64 calls and cannot be told otherwise, which is why the
/// relay reads its calls itself.
const CALLS_QUEUED: NonZeroUsize = NonZeroUsize::new(2).unwrap();

/// The longest a call forwarded to the host daemon may wait for its answer.
///
/// The relay serves the cage's calls one at a time, so a host daemon slow to answer would otherwise
/// hold every call behind it. Wide enough that a live daemon always answers inside it. What the
/// bound gives up is stated rather than implied: a `Notify` that times out may still reach the
/// screen, since the daemon may only have been slow, and the id it then hands out never enters
/// [`OwnedIds`], so the cage can neither replace nor close that notification, and its signals do
/// not cross back.
const HOST_CALL_DEADLINE: Duration = Duration::from_secs(5);
/// How many new notifications the cage may raise back to back, and how long it then waits for each
/// one more.
///
/// Raising one puts words on the user's screen and work on a host daemon, outside the cage's
/// limits, and what a cage raises without end takes the place of what sbx itself has to say there.
/// One past the burst is refused with `LimitsExceeded` rather than held: calls are served one at a
/// time, so holding it would hold every call behind it, those of the cage's other applications
/// among them, for as long as a flood of them takes to go by.
const RAISED_BURST: u32 = 10;
const RAISED_EVERY: Duration = Duration::from_secs(1);

/// The same for a notification that replaces one the cage has on screen, which takes no more of it.
///
/// An application that shows its progress sends one after another, and the last is the one that
/// says how it ended. So one past the burst waits for its turn instead of being refused, and the
/// wait is short enough that the calls behind it hardly notice.
const REPLACED_BURST: u32 = 20;
const REPLACED_EVERY: Duration = Duration::from_millis(100);

/// How often the relay looks for the private-bus socket while the cage is not yet up.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The longest a relayed signal may take to reach the private bus before the relay gives up on it.
///
/// This is the bound the teardown's `join` inherits. Emitting a signal is a write with no reply, so
/// what can hold it is the socket buffer filling — a cage that has stopped reading its end. Wide
/// enough that a busy but live cage is never cut (the buffer drains in microseconds when anything
/// is reading), short enough that a session's teardown is not held by a cage that has stopped.
const EMIT_DEADLINE: Duration = Duration::from_secs(5);

/// Client proxy onto the **host** notifications daemon. Owned argument types (`Vec<String>`,
/// `HashMap<String, OwnedVariant>`) so a forwarded call needs no lifetime juggling — the `a{sv}` hints
/// dictionary serialises identically whether its values are borrowed or owned.
///
/// Shared with [`super::notify_sink`], which raises sbx's *own* notifications on the host
/// bus. The two have nothing else in common — this relay exists only under a private in-cage bus,
/// the sink runs on any launch — so what is shared is the interface declaration alone, not a
/// lifecycle.
#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
pub(crate) trait HostNotifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;
    fn close_notification(&self, id: u32) -> zbus::Result<()>;
    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;
    fn get_server_information(&self) -> zbus::Result<(String, String, String, String)>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;
    #[zbus(signal)]
    fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

/// One `Notify` as it leaves the relay — which is not one `Notify` as the cage made it. The fields
/// the guards in [`Served::notify`] settle (`replaces_id`, `app_name`, `app_icon` and the hints that
/// name a host file) already hold what will go on the host bus, not what the cage spelled.
struct NotifyCall {
    app_name: String,
    replaces_id: u32,
    app_icon: String,
    summary: String,
    body: String,
    actions: Vec<String>,
    hints: HashMap<String, OwnedVariant>,
    expire_timeout: i32,
}

/// Which daemon answered a call, or sent a signal: the bus's own name for its connection, which no
/// later connection is given. `None` where no daemon is behind the relay ([`MacQueue`],
/// [`WindowsToasts`]), and where the bus names none.
type Daemon = Option<String>;

/// The daemon that sent `msg`. The bus writes the sender, so it is not the daemon's to choose.
fn sent_by(msg: &Message) -> Daemon {
    msg.header().sender().map(|name| name.to_string())
}

/// Where the relay forwards to: the host notifications daemon.
///
/// A trait for the reason [`super::notify_sink::Sink`] is one. What this module is worth is its
/// forwarding *decisions* — which `replaces_id` reaches the daemon, which `CloseNotification` is
/// dropped — and behind a bare proxy those would be reachable only from a live session bus, so they
/// would go untested on every machine that runs the suite. The one production implementation is
/// [`HostNotificationsProxy`]; the tests drive [`Served`]'s own methods, which is what [`answer`]
/// routes the private bus's calls to, against a recording double.
///
/// Boxed futures rather than a trait `async fn`: [`Served`] holds its host as a `dyn HostBus`, and a
/// trait with an `async fn` cannot be made into one.
trait HostBus: Send + Sync {
    /// Forward a `Notify`, answering with the id assigned to it and the daemon that assigned it.
    fn notify(&self, call: NotifyCall) -> BoxFuture<'_, zbus::Result<(u32, Daemon)>>;
    /// The daemon a call would reach now.
    fn daemon(&self) -> BoxFuture<'_, Daemon>;
    /// Forward a `CloseNotification` for an id the host daemon handed out.
    fn close_notification(&self, id: u32) -> BoxFuture<'_, zbus::Result<()>>;
    /// Forward a `GetCapabilities`.
    fn get_capabilities(&self) -> BoxFuture<'_, zbus::Result<Vec<String>>>;
    /// Forward a `GetServerInformation`.
    fn get_server_information(
        &self,
    ) -> BoxFuture<'_, zbus::Result<(String, String, String, String)>>;
}

impl HostBus for HostNotificationsProxy<'static> {
    fn notify(&self, call: NotifyCall) -> BoxFuture<'_, zbus::Result<(u32, Daemon)>> {
        Box::pin(async move {
            let args = (
                call.app_name,
                call.replaces_id,
                call.app_icon,
                call.summary,
                call.body,
                call.actions,
                call.hints,
                call.expire_timeout,
            );
            // Not through the generated method, which gives the id and not whose answer it is.
            let answer = self.inner().call_method("Notify", &args).await?;
            Ok((answer.body().deserialize()?, sent_by(&answer)))
        })
    }

    fn daemon(&self) -> BoxFuture<'_, Daemon> {
        Box::pin(async move {
            const BUS: &str = "org.freedesktop.DBus";
            let at = "/org/freedesktop/DBus";
            let bus = self.inner().connection();
            let owner = bus.call_method(Some(BUS), at, Some(BUS), "GetNameOwner", &IFACE);
            owner.await.ok()?.body().deserialize().ok()
        })
    }

    fn close_notification(&self, id: u32) -> BoxFuture<'_, zbus::Result<()>> {
        Box::pin(HostNotificationsProxy::close_notification(self, id))
    }

    fn get_capabilities(&self) -> BoxFuture<'_, zbus::Result<Vec<String>>> {
        Box::pin(HostNotificationsProxy::get_capabilities(self))
    }

    fn get_server_information(
        &self,
    ) -> BoxFuture<'_, zbus::Result<(String, String, String, String)>> {
        Box::pin(HostNotificationsProxy::get_server_information(self))
    }
}

/// The relay's destination on a Lima guest on a Mac: the Mac's notification directory, written one
/// note per `Notify`, in place of a daemon the guest does not run.
///
/// What reaches it has been through [`Served::notify`] already, so its fields hold what the guards
/// left of the cage's call; the note's own sanitising and length ceiling apply on top. The ids it
/// answers with are its own count, never `0`, so [`OwnedIds`] still rules on `replaces_id` and
/// `CloseNotification`; a replacement is a new note, since a raised note cannot be revised. The
/// capabilities name the body alone: no action is offered, because no click comes back.
///
/// Nor does a close: the Mac never reports a note dismissed, so [`OwnedIds`] keeps every id this
/// hands out for the rest of the launch rather than only the notes still on screen, one `u32` per
/// note the app raised.
struct MacQueue {
    /// The notification channel's root, [`super::lima_mac::NOTIFY_MOUNT`] outside tests.
    dir: PathBuf,
    next: AtomicU32,
}

impl MacQueue {
    fn new(dir: PathBuf) -> MacQueue {
        MacQueue {
            dir,
            next: AtomicU32::new(1),
        }
    }
}

impl HostBus for MacQueue {
    fn daemon(&self) -> BoxFuture<'_, Daemon> {
        Box::pin(std::future::ready(None))
    }

    fn notify(&self, call: NotifyCall) -> BoxFuture<'_, zbus::Result<(u32, Daemon)>> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let written = super::lima_mac::queue_note(
            &self.dir,
            super::lima_mac::NoteSource::App,
            &call.app_name,
            &call.summary,
            &call.body,
        );
        Box::pin(std::future::ready(match written {
            Ok(true) => Ok((id, None)),
            Ok(false) => Err(zbus::Error::Failure(
                "the Mac's notification queue is full".to_string(),
            )),
            Err(e) => Err(zbus::Error::Failure(format!(
                "the Mac's notification queue: {e}"
            ))),
        }))
    }

    fn close_notification(&self, _id: u32) -> BoxFuture<'_, zbus::Result<()>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn get_capabilities(&self) -> BoxFuture<'_, zbus::Result<Vec<String>>> {
        Box::pin(std::future::ready(Ok(vec!["body".to_string()])))
    }

    fn get_server_information(
        &self,
    ) -> BoxFuture<'_, zbus::Result<(String, String, String, String)>> {
        Box::pin(std::future::ready(Ok((
            "sbx".to_string(),
            "sbx".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "1.2".to_string(),
        ))))
    }
}

/// The relay's destination in a WSL distribution: a Windows toast per `Notify`, raised through the
/// [`Toaster`] sbx's own refusals use, in place of a daemon the distribution does not run.
///
/// What reaches it has been through [`Served::notify`] already. The toast's title is the
/// supervisor's application name, which opens with [`RELAYED_BY`], and the app's summary and body
/// are the two lines under it: Windows shows every one of these toasts under PowerShell's name, so
/// the title is what tells a caged app's toast from sbx's refusal, whose title is what was refused.
/// The ids are its own count, never `0`, as [`MacQueue`]'s are, and for the same reasons nothing
/// comes back: no action is offered and no close is reported.
struct WindowsToasts {
    toaster: Mutex<Toaster>,
    next: AtomicU32,
}

impl WindowsToasts {
    fn new(toaster: Toaster) -> WindowsToasts {
        WindowsToasts {
            toaster: Mutex::new(toaster),
            next: AtomicU32::new(1),
        }
    }
}

/// The three texts a relayed call's toast shows: the title the supervisor set, then the cage's
/// summary and body. Pure, so which of the cage's fields can reach the title is pinned by a test.
fn toast_texts(call: &NotifyCall) -> [&str; 3] {
    [&call.app_name, &call.summary, &call.body]
}

impl HostBus for WindowsToasts {
    fn daemon(&self) -> BoxFuture<'_, Daemon> {
        Box::pin(std::future::ready(None))
    }

    fn notify(&self, call: NotifyCall) -> BoxFuture<'_, zbus::Result<(u32, Daemon)>> {
        // Refused past the toaster's ceiling, as a full queue refuses a note on the Mac: the app
        // hears an error it can retry.
        let raised = match locked(&self.toaster).raise(&toast_texts(&call)) {
            Ok(()) => Ok((self.next.fetch_add(1, Ordering::Relaxed), None)),
            Err(Unraised::Busy) => Err(zbus::Error::Failure(
                "Windows is still raising this cage's earlier toasts".to_string(),
            )),
            Err(Unraised::NoLauncher) => Err(zbus::Error::Failure(
                "no powershell.exe to raise a Windows toast with".to_string(),
            )),
        };
        Box::pin(std::future::ready(raised))
    }

    fn close_notification(&self, _id: u32) -> BoxFuture<'_, zbus::Result<()>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn get_capabilities(&self) -> BoxFuture<'_, zbus::Result<Vec<String>>> {
        Box::pin(std::future::ready(Ok(vec!["body".to_string()])))
    }

    fn get_server_information(
        &self,
    ) -> BoxFuture<'_, zbus::Result<(String, String, String, String)>> {
        Box::pin(std::future::ready(Ok((
            "sbx".to_string(),
            "sbx".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "1.2".to_string(),
        ))))
    }
}

/// One of the host daemon's signals the relay carries back to the cage, reduced to its arguments.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostSignal {
    /// `ActivationToken`: the id and the token, which the specification gives an app to activate its
    /// window with. A daemon that sends one sends it before the click's `ActionInvoked`.
    Token(u32, String),
    /// `ActionInvoked`: the id and the action key.
    Action(u32, String),
    /// `NotificationClosed`: the id and the reason.
    Closed(u32, u32),
}

impl HostSignal {
    /// The signal `msg` carries, or `None` for a member the relay does not carry or arguments that
    /// did not decode.
    fn of(msg: &Message) -> Option<HostSignal> {
        let header = msg.header();
        match header.member()?.as_str() {
            "ActivationToken" => {
                let (id, token): (u32, String) = msg.body().deserialize().ok()?;
                Some(HostSignal::Token(id, token))
            }
            "ActionInvoked" => {
                let (id, key): (u32, String) = msg.body().deserialize().ok()?;
                Some(HostSignal::Action(id, key))
            }
            "NotificationClosed" => {
                let (id, reason): (u32, u32) = msg.body().deserialize().ok()?;
                Some(HostSignal::Closed(id, reason))
            }
            _ => None,
        }
    }
}

/// The host daemon's signals as the relay reads them, in the order the daemon sent them.
///
/// One stream rather than one per member, because the order is part of what the daemon says. A
/// click on an action is `ActivationToken`, `ActionInvoked`, then `NotificationClosed`: an app looks
/// for the token as it handles the action, and `notify-send --wait`, like
/// any client that waits on its notification, stops listening at the close: an action relayed after
/// it reaches nobody. Two streams raced in one `select!` hand over whichever is ready first, which
/// is either.
pub(super) type HostSignals = BoxStream<'static, Option<(Daemon, HostSignal)>>;

/// The signals of the daemon that serves `host`, each reduced to its arguments, with the daemon
/// that sent it: one that takes the name over is heard on the same stream.
pub(super) async fn signals_of(
    host: &HostNotificationsProxy<'static>,
) -> zbus::Result<HostSignals> {
    let signals = host.inner().receive_all_signals().await?;
    let of = |msg: Message| Some((sent_by(&msg), HostSignal::of(&msg)?));
    Ok(signals.map(of).boxed())
}

/// Where the relay sends a cage's notifications.
#[derive(Debug, PartialEq, Eq)]
enum RelayTarget {
    /// The daemon on the host's session bus.
    Daemon,
    /// The Mac's notification directory ([`MacQueue`]).
    Mac,
    /// Windows toasts ([`WindowsToasts`]).
    Windows,
}

/// Where the relay sends: the host daemon whenever one answered, and only when none did, the
/// desktop `fallback` names — the Mac's directory or Windows toasts. A host with neither keeps the
/// daemon, whose calls then fail as they would have. Pure apart from `fallback`, which is asked
/// only when no daemon answered.
fn relay_target(
    daemon_answered: bool,
    fallback: impl FnOnce() -> super::notify_sink::DaemonlessDesktop,
) -> RelayTarget {
    use super::notify_sink::DaemonlessDesktop;
    if daemon_answered {
        return RelayTarget::Daemon;
    }
    match fallback() {
        DaemonlessDesktop::Mac => RelayTarget::Mac,
        DaemonlessDesktop::Windows => RelayTarget::Windows,
        DaemonlessDesktop::None => RelayTarget::Daemon,
    }
}

/// The notification ids the host daemon returned for *this* cage's `Notify` calls, minus those it
/// has since reported closed — the whole of what the relay knows about which notifications on the
/// host belong to the cage.
///
/// A notification id is a host-wide `u32` counter, so an id the cage guesses (or reads off a
/// forwarded `NotificationClosed`) names some other app's notification just as well as its own, and
/// `replaces_id` on a foreign id overwrites it in place. Every id the cage names is checked here
/// first.
///
/// The ids are the daemon's own count, and one that restarts, or gives way to another, begins it
/// again: a number held from the last one then names a notification the new one gave to somebody
/// else. So an id is held with the daemon that gave it, and is the cage's at that daemon alone.
/// What is left is a daemon replaced between the question [`Served::is_ours`] asks and the call
/// that follows it.
///
/// Takes [`locked`] rather than `lock().unwrap()`: this guards a decision rather than a record, so
/// it owes that argument where it lives. A mutation an unwind leaves half-applied would hold fewer
/// ids than it should, never one the cage was not given, and panicking instead would end the thread
/// serving the private bus — removing the check rather than tightening it. Poisoning cannot arise
/// from this module in any case: nothing that can panic runs while the guard is held.
#[derive(Default)]
struct OwnedIds(Mutex<Owned>);

/// What [`OwnedIds`] holds.
#[derive(Default)]
struct Owned {
    /// The daemon that gave every id of `live`.
    by: Daemon,
    live: HashSet<u32>,
}

impl OwnedIds {
    /// Record an id `by` just returned for one of this cage's `Notify` calls, and let go of those
    /// another daemon gave.
    fn record(&self, id: u32, by: Daemon) {
        let mut owned = locked(&self.0);
        if owned.by != by {
            owned.live.clear();
            owned.by = by;
        }
        // `0` is the sentinel no notification has: a daemon answering it is kept out of the set,
        // where nothing could ever rule it gone.
        if id != 0 {
            owned.live.insert(id);
        }
    }

    /// Rule on a `NotificationClosed` for `id` from `by`: whether it named one of this cage's own
    /// notifications — and therefore crosses back onto the private bus — while dropping the id from
    /// the live set. Keeps the set to the cage's *live* notifications, so a long-running app does
    /// not accumulate ids for the whole launch, and so an id the host later recycles for another
    /// application is not still claimed as the cage's.
    ///
    /// One method rather than a test and a `forget` spelled out at the call site, because the order
    /// is the whole of it: forgetting first answers `false` for the cage's own notification, and the
    /// app never learns its own toast was dismissed.
    fn closing(&self, id: u32, by: &Daemon) -> bool {
        let mut owned = locked(&self.0);
        owned.by == *by && owned.live.remove(&id)
    }

    /// Whether `id` is one of this cage's own live notifications at the daemon `by`. `0` is never
    /// owned — in the notifications spec it is the "not a replacement" sentinel, never a real id.
    fn owns(&self, id: u32, by: &Daemon) -> bool {
        let owned = locked(&self.0);
        owned.by == *by && owned.live.contains(&id)
    }

    /// Whether some daemon gave `id` to this cage.
    fn holds(&self, id: u32) -> bool {
        locked(&self.0).live.contains(&id)
    }
}

/// What the supervisor writes at the front of every relayed notification's application name.
///
/// The daemon gives the sending application a line of its own and shows it whole, so this is the
/// one field of a toast whose author the user can rely on. sbx's own refusal toasts occupy the same
/// line under `sbx` or `sbx · <session>` ([`super::notify_sink`]) and carry the command that widens
/// a launch's network policy; a cage that could spell that line could ask the user to run it.
///
/// Deliberately not a name beginning with `sbx`: the point is that the two are told apart at a
/// glance, and a marker that starts the same way as the thing it is distinguishing from is not one.
const RELAYED_BY: &str = "sandboxed";

/// The hints that cross to the host daemon: the ones the Desktop Notifications Specification
/// defines, less those that name something of the host's. Every other hint is dropped.
///
/// What the specification defines and is not here:
///
/// - `image-path` (and its deprecated `image_path` spelling) and `sound-file` name a **file the
///   daemon opens** itself, host-side, in its own process. Forwarded verbatim they point a host
///   process at a host path the cage chose, sbx's own mark under the data directory included.
///   Nothing legitimate is lost: a caged app's paths name files inside the cage, where the host
///   daemon cannot follow them.
/// - `desktop-entry` names an **installed host application**, under whose name and icon the daemon
///   then draws the notification, ahead of the `app_name` and `app_icon` arguments it was called
///   with. Forwarded it hands the cage the one line [`relayed_app_name`] exists to own.
/// - `action-icons` has the daemon read each action's id as the name of an icon, and an id crosses
///   as the app wrote it ([`Served::relayed_actions`]), a path included. The buttons show their
///   labels.
///
/// A list of what crosses rather than of what does not, because each daemon adds hints of its own
/// and some do what those two do: KDE's `x-kde-display-appname` replaces the application's name
/// outright.
///
/// The in-band pixel hints ([`PIXEL_HINTS`]) are here: they carry the image rather than a path to
/// one, so they open nothing, and they are how an ordinary application puts an avatar or a cover on
/// its own notification.
const RELAYED_HINTS: &[&str] = &[
    "category",
    "icon_data",
    "image-data",
    "image_data",
    "resident",
    "sound-name",
    "suppress-sound",
    "transient",
    "urgency",
    "x",
    "y",
];

/// The in-band pixel hints, which carry an image ([`IMAGE_DATA`]) and cross whole when it is one
/// ([`is_whole_image`]): the one structured value a relayed hint may have.
const PIXEL_HINTS: &[&str] = &["image-data", "image_data", "icon_data"];

/// The signature of an image's pixels: width, height, row stride, whether there is an alpha channel,
/// bits per sample, channels, and the bytes. Of what it holds, nothing is text.
const IMAGE_DATA: &str = "(iiibiiay)";

/// Whether `hint` is an image that holds the pixels it says: 8 bits a sample, three channels or
/// four with alpha, and as many bytes as its rows take, the last one without the padding of the
/// others.
///
/// A daemon reads the rows by the figures beside them, in the user's own session. One that trusts
/// them would read past the end of an image that says more than it holds, so none crosses.
fn is_whole_image(hint: &zbus::Variant<'_>) -> bool {
    use zbus::Variant;
    if hint.value_signature() != IMAGE_DATA {
        return false;
    }
    let Variant::Structure(image) = hint else {
        return false;
    };
    let [
        Variant::I32(width),
        Variant::I32(height),
        Variant::I32(stride),
        Variant::Bool(alpha),
        Variant::I32(8),
        Variant::I32(channels),
        Variant::Array(pixels),
    ] = image.fields()
    else {
        return false;
    };
    let size = |n: &i32| usize::try_from(*n).ok().filter(|n| *n > 0);
    let held = || {
        let row = size(width)?.checked_mul(size(channels)?)?;
        let stride = size(stride).filter(|stride| *stride >= row)?;
        (size(height)? - 1).checked_mul(stride)?.checked_add(row)
    };
    *channels == if *alpha { 4 } else { 3 } && held().is_some_and(|bytes| bytes <= pixels.len())
}

/// The capabilities of the host daemon a caged app is told of: the ones whose feature works through
/// the relay.
///
/// An app offers what the daemon says it can do, so naming a capability the relay does not carry
/// costs the user something: under `inline-reply` the app shows a field to answer in, and the answer
/// comes back in a signal that does not cross. `body-images` and `body-hyperlinks` name markup that
/// [`relayed_markup`] escapes, and a daemon's own capabilities announce hints that are not in
/// [`RELAYED_HINTS`].
const RELAYED_CAPABILITIES: &[&str] = &[
    "actions",
    "body",
    "body-markup",
    "icon-multi",
    "icon-static",
    "persistence",
    "sound",
];

/// The markup a relayed body keeps, as the specification spells it.
const RELAYED_TAGS: &[&str] = &["<b>", "</b>", "<i>", "</i>", "<u>", "</u>"];

/// `body` with every tag but [`RELAYED_TAGS`] turned into the text it is written as.
///
/// The specification lets a body carry an image, which names a file the *daemon* opens, and a link,
/// which the user's click opens on the host. Every `<` that does not begin one of the kept tags is
/// escaped, rather than the two others being looked for: how much of a malformed tag a daemon still
/// reads as one is the daemon's parser to say. An entity the app wrote itself crosses as it is.
fn relayed_markup(body: &str) -> String {
    let mut relayed = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.find('<') {
        relayed.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(tag) = RELAYED_TAGS.iter().find(|tag| rest.starts_with(**tag)) {
            relayed.push_str(tag);
            rest = &rest[tag.len()..];
        } else {
            relayed.push_str("&lt;");
            rest = &rest[1..];
        }
    }
    relayed.push_str(rest);
    relayed
}

/// `urgency = critical`, the level that pins a toast on screen until it is dismissed by hand.
///
/// The same number [`crate::sandbox::notify_sink`] refuses to send for sbx's own announcements, and
/// for the reason written there: a toast that has to be clicked away, repeated, is what makes a
/// person turn notifications off altogether. A refusal sbx raises itself is worth seeing and is
/// still not an emergency, so a toast the *cage* asked for cannot be more insistent than that.
const URGENCY_CRITICAL: u8 = 2;

/// The hints of a relayed call with `urgency` held to what sbx allows its own toasts.
///
/// Only the one hint is touched, and only downwards: `low` and `normal` cross unchanged. The
/// specification types it a byte, but a daemon may read any number there, so the hint crosses only
/// as an integer below `critical`, of whatever width; anything else — `critical` or above, a double,
/// a string — is dropped rather than rewritten, which lands the toast on the daemon's own default,
/// the same place sbx's announcements sit.
fn capped_urgency(mut hints: HashMap<String, OwnedVariant>) -> HashMap<String, OwnedVariant> {
    use zbus::Variant;
    let below_critical = |v: &OwnedVariant| {
        let level = match &**v {
            Variant::U8(n) => i128::from(*n),
            Variant::I16(n) => i128::from(*n),
            Variant::U16(n) => i128::from(*n),
            Variant::I32(n) => i128::from(*n),
            Variant::U32(n) => i128::from(*n),
            Variant::I64(n) => i128::from(*n),
            Variant::U64(n) => i128::from(*n),
            _ => return false,
        };
        level < i128::from(URGENCY_CRITICAL)
    };
    if hints.get("urgency").is_some_and(|v| !below_critical(v)) {
        hints.remove("urgency");
    }
    hints
}

/// The longest expiry a caged app may ask for, in milliseconds: a minute, several times what a
/// desktop keeps a toast on screen for on its own.
const EXPIRY_MAX: i32 = 60_000;

/// The expiry a relayed notification is forwarded with.
///
/// `0` means "never expires" in the specification, which is the other way to pin a toast on screen,
/// and it arrives from the cage. One past [`EXPIRY_MAX`] keeps the toast there for as long as the
/// app likes, up to weeks. Both become `-1`, "let the daemon decide", which is what
/// [`crate::sandbox::notify_sink`] sends for sbx's own toasts. Every other value is a lifetime the
/// app chose and goes through: a notification that expires on its own is the ordinary case this
/// exists to keep working.
fn relayed_expire_timeout(asked: i32) -> i32 {
    if asked == 0 || asked > EXPIRY_MAX {
        -1
    } else {
        asked
    }
}

/// The application name a relayed notification is announced under: [`RELAYED_BY`], then whatever the
/// caged app called itself. The cage writes the tail of the line and can never reach in front of the
/// head, so no toast the relay forwards presents itself as sbx's own or as another application's.
fn relayed_app_name(app_name: &str) -> String {
    if app_name.is_empty() {
        RELAYED_BY.to_string()
    } else {
        format!("{RELAYED_BY} · {app_name}")
    }
}

/// `name` when it is a bare freedesktop theme name, and nothing otherwise: what a relayed
/// notification's icon and its `sound-name` are held to.
///
/// `app_icon` is either a theme name the daemon resolves or a filename the daemon **opens**, and the
/// daemon is a host process — so a path here is the cage naming a host file for something else to
/// read. Anything shaped like a path or a URI is therefore dropped and the toast simply carries no
/// icon; a bare name is kept, since resolving it against the user's own theme reaches nothing the
/// cage chose. A `sound-name` is resolved in the sound theme the same way. See [`RELAYED_HINTS`] for
/// the hints that name a file by another route.
fn theme_name(name: &str) -> &str {
    // A path carries a separator and a URI a scheme's colon — `file:notes` names a file relative
    // to the daemon's own directory with neither a slash nor a root. A theme name carries none.
    if name.contains(['/', '\\', ':']) {
        return "";
    }
    name
}

/// The most characters a relayed notification's summary may carry. A summary is the one line a
/// daemon renders large, and no real one approaches this. Characters, not bytes: the ceiling is
/// about what the user is shown, and the worst case in bytes is still bounded by four times this.
const SUMMARY_MAX: usize = 200;

/// The most characters a relayed notification's body may carry. Generous — a body may legitimately
/// run to several paragraphs — and still a ceiling. Characters, as for the summary.
const BODY_MAX: usize = 4096;

/// The most characters a relayed notification's identity fields may carry.
///
/// The daemon gives the sending application a line of its own and shows it whole, so an `app_name`
/// the cage chose is the one field a length ceiling was missing from while the summary, the body
/// and every action label had one. The icon is a theme name here (a path is replaced before this),
/// and no theme name is anywhere near this. Short on purpose: this names an application, not
/// content.
const APP_IDENTITY_MAX: usize = 128;

/// The most action entries a relayed notification may carry. The list is `(id, label)` pairs, so
/// this is even on purpose: an odd cut would hand the daemon half a pair, which is a malformed
/// action rather than one fewer. A list the cage sent odd stays as the cage sent it — that is its
/// own malformed input and not something a ceiling should quietly repair.
const ACTIONS_MAX: usize = 32;

/// A body with every control character but the line break and the tab replaced by a space: it may
/// run to several lines, and no escape or carriage return of the cage's reaches the daemon.
fn without_controls(body: &str) -> String {
    body.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Cut `s` to at most `max` characters, on a character boundary.
///
/// Characters rather than bytes, because the ceiling is about what a daemon renders and a byte cut
/// through a multi-byte character is not a string at all. A value already within the ceiling is
/// returned untouched, so the common path allocates nothing.
fn bounded(s: String, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s,
        Some((cut, _)) => s[..cut].to_string(),
    }
}

/// What the relay answers on the **private** bus: each notifications call [`answer`] routes here is
/// forwarded to the host daemon. A forwarding error becomes an `fdo` error reply so the caged app
/// sees a clean failure rather than a dropped call.
struct Served {
    host: Box<dyn HostBus>,
    /// Shared with the signal pump in [`run`], which rules the host's close signals on it and drops
    /// each id as it goes.
    ours: Arc<OwnedIds>,
    /// The launch's credential set, filled in by the egress proxy once it has resolved this
    /// launch's secrets and shared by `Arc`, exactly as the refusal notifier holds it. Empty until
    /// then, and empty for a launch with no secrets.
    needles: crate::sandbox::notify_sink::Needles,
    /// How fast the cage may raise new notifications ([`RAISED_BURST`]).
    raised: Mutex<Pacer>,
    /// How fast it may replace those it has on screen ([`REPLACED_BURST`]).
    replaced: Mutex<Pacer>,
}

impl Served {
    /// The relay's side of a cage whose notifications go to `host`.
    fn new(
        host: Box<dyn HostBus>,
        ours: Arc<OwnedIds>,
        needles: crate::sandbox::notify_sink::Needles,
    ) -> Self {
        let now = Instant::now();
        Served {
            host,
            ours,
            needles,
            raised: Mutex::new(Pacer::new(RAISED_BURST, RAISED_EVERY, now)),
            replaced: Mutex::new(Pacer::new(REPLACED_BURST, REPLACED_EVERY, now)),
        }
    }

    /// Hold the cage to the pace of a notification that replaces the one named `replaces_id`, or of
    /// a new one where that is 0.
    async fn paced(&self, replaces_id: u32) -> fdo::Result<()> {
        if replaces_id == 0 {
            let taken = locked(&self.raised).take(Instant::now());
            return taken.map_err(|_| {
                fdo::Error::LimitsExceeded(format!(
                    "more than {RAISED_BURST} notifications in a row: one more is relayed every \
                     {} s",
                    RAISED_EVERY.as_secs()
                ))
            });
        }
        loop {
            let taken = locked(&self.replaced).take(Instant::now());
            match taken {
                Ok(()) => return Ok(()),
                Err(left) => async_io::Timer::after(left).await,
            };
        }
    }

    /// Replace this launch's credentials with their placeholders before a string leaves for the
    /// host daemon.
    ///
    /// The relay carries text the *cage* wrote to a daemon that journals it, and journald keeps it
    /// on the host after the cage is gone. sbx's own announcements have been held to this from the
    /// start, in the words of [`crate::sandbox::notify_sink`]'s module header: agent-chosen text is
    /// redacted before it reaches a daemon. The app's own notifications travel the same road to the
    /// same daemon and were the half nobody had held to it. Nothing legitimate is lost: a needle is
    /// a credential sbx itself injected, matched whole, so an app's real message is untouched.
    fn redacted(&self, text: String) -> String {
        let Ok(needles) = self.needles.read() else {
            // A poisoned lock is not a reason to forward a credential: an empty needle set would
            // redact nothing, so the text is dropped to its placeholder-free skeleton instead.
            return String::new();
        };
        if needles.is_empty() {
            return text;
        }
        crate::sandbox::redact::redact_string(
            &text,
            &needles,
            &crate::sandbox::redact::Placeholder::Plain,
        )
        .0
    }

    /// The hints of [`RELAYED_HINTS`] that cross, by the type of their value: a string, redacted,
    /// folded to one line and cut like an identity field; a number or a boolean, which carries no
    /// text; and under the name of an in-band pixel hint ([`PIXEL_HINTS`]), an image and nothing
    /// else ([`is_whole_image`]). Anything else — an array, a
    /// dictionary, a variant wrapping a string, an object path — is dropped: each is a place a
    /// credential could ride past a redaction that reads strings alone, and no hint of the
    /// specification is one.
    fn redacted_hints(
        &self,
        hints: HashMap<String, OwnedVariant>,
    ) -> HashMap<String, OwnedVariant> {
        use zbus::Variant;
        hints
            .into_iter()
            .filter(|(name, _)| RELAYED_HINTS.contains(&name.as_str()))
            .filter_map(|(name, value)| {
                if PIXEL_HINTS.contains(&name.as_str()) {
                    return is_whole_image(&value).then_some((name, value));
                }
                match &*value {
                    Variant::Str(text) => {
                        if name == "sound-name" && theme_name(text) != text.as_str() {
                            return None;
                        }
                        let clean = diag::one_line(&self.redacted(text.to_string()));
                        let clean = bounded(clean, APP_IDENTITY_MAX);
                        if clean == text.as_str() {
                            return Some((name, value));
                        }
                        // A value that cannot be rebuilt is dropped rather than forwarded with
                        // the credential still in it.
                        let owned = Variant::from(clean).try_to_owned().ok()?;
                        Some((name, owned))
                    }
                    Variant::U8(_)
                    | Variant::Bool(_)
                    | Variant::I16(_)
                    | Variant::U16(_)
                    | Variant::I32(_)
                    | Variant::U32(_)
                    | Variant::I64(_)
                    | Variant::U64(_)
                    | Variant::F64(_) => Some((name, value)),
                    _ => None,
                }
            })
            .collect()
    }

    /// The body as the host daemon is handed it: through [`relayed_markup`], unless the daemon says
    /// it renders no markup, where an escape would show as the characters it is made of.
    ///
    /// The daemon is asked only about a body the escaping changes, and each time, so the answer is
    /// that of the daemon about to be handed it. One that does not answer is taken to render markup.
    async fn relayed_body(&self, body: String) -> String {
        let relayed = relayed_markup(&body);
        if relayed == body {
            return body;
        }
        match self.host.get_capabilities().await {
            Ok(offered) if !offered.iter().any(|cap| cap == "body-markup") => body,
            _ => relayed,
        }
    }

    /// The `(id, label)` pairs of `actions` that cross.
    ///
    /// The label is shown, so it is folded to one line and cut like a summary. The id is not: the
    /// daemon hands it back in `ActionInvoked` for the app to know its button by, so it crosses as
    /// it was sent, and a pair whose id is over the ceiling is dropped rather than offered as a
    /// button that would come back under a name the app never gave.
    fn relayed_actions(&self, actions: Vec<String>) -> Vec<String> {
        let mut entries = actions.into_iter().take(ACTIONS_MAX);
        let mut relayed = Vec::new();
        while let Some(id) = entries.next() {
            let label = entries.next();
            let id = self.redacted(id);
            if id.chars().count() > SUMMARY_MAX {
                continue;
            }
            relayed.push(id);
            relayed.extend(
                label.map(|label| bounded(diag::one_line(&self.redacted(label)), SUMMARY_MAX)),
            );
        }
        relayed
    }

    #[allow(clippy::too_many_arguments)]
    async fn notify(
        &self,
        app_name: String,
        replaces_id: u32,
        app_icon: String,
        summary: String,
        body: String,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        expire_timeout: i32,
    ) -> fdo::Result<u32> {
        // An id the relay never handed out is not the cage's to overwrite, so it is downgraded to the
        // spec's "no replacement" sentinel rather than refused: the app still gets its notification,
        // it just gets a new one instead of taking over somebody else's.
        let replaces_id = if self.is_ours(replaces_id).await {
            replaces_id
        } else {
            0
        };
        self.paced(replaces_id).await?;
        // The identity fields are the supervisor's to write, not the cage's: see the module header
        // for what a verbatim `app_name` and a verbatim icon path each buy an agent inside the cage.
        let relayed_hints = self.redacted_hints(capped_urgency(hints));
        // Every string the cage chose is redacted, the identity fields and the hints' values
        // included. The one-line fields are folded to one line, so none can forge a second line in
        // the daemon's rendering or its journal; the body keeps its line breaks.
        let app_name = diag::one_line(&self.redacted(app_name));
        let app_icon = diag::one_line(&self.redacted(app_icon));
        // Cut before the markup is ruled on, so a tag the cut went through is not one any more.
        let body = bounded(without_controls(&self.redacted(body)), BODY_MAX);
        let body = self.relayed_body(body).await;
        let (id, by) = self
            .host
            .notify(NotifyCall {
                app_name: bounded(relayed_app_name(&app_name), APP_IDENTITY_MAX),
                replaces_id,
                app_icon: bounded(theme_name(&app_icon).to_string(), APP_IDENTITY_MAX),
                summary: bounded(diag::one_line(&self.redacted(summary)), SUMMARY_MAX),
                body,
                actions: self.relayed_actions(actions),
                hints: relayed_hints,
                expire_timeout: relayed_expire_timeout(expire_timeout),
            })
            .await
            .map_err(|e| fdo::Error::Failed(format!("forward Notify: {e}")))?;
        self.ours.record(id, by);
        Ok(id)
    }

    /// Whether `id` names one of the cage's own notifications at the daemon a call would reach now.
    /// That daemon is asked for only for an id the cage was given.
    async fn is_ours(&self, id: u32) -> bool {
        self.ours.holds(id) && self.ours.owns(id, &self.host.daemon().await)
    }

    async fn close_notification(&self, id: u32) -> fdo::Result<()> {
        // Same rule as `replaces_id`: an id outside the set is either foreign — the cage must not
        // dismiss what it never raised — or one of the cage's own that the host has already closed
        // (`OwnedIds::closing` dropped it then) or that went with its daemon. Answered `Ok` rather
        // than as an error because of the last two: an app closing a notification that has just
        // expired must not start seeing failures, and closing an already-closed notification is a
        // no-op on the host daemon too.
        if !self.is_ours(id).await {
            return Ok(());
        }
        self.host
            .close_notification(id)
            .await
            .map_err(|e| fdo::Error::Failed(format!("forward CloseNotification: {e}")))
    }

    async fn get_capabilities(&self) -> fdo::Result<Vec<String>> {
        let mut offered = self
            .host
            .get_capabilities()
            .await
            .map_err(|e| fdo::Error::Failed(format!("forward GetCapabilities: {e}")))?;
        offered.retain(|cap| RELAYED_CAPABILITIES.contains(&cap.as_str()));
        Ok(offered)
    }

    async fn get_server_information(&self) -> fdo::Result<(String, String, String, String)> {
        self.host
            .get_server_information()
            .await
            .map_err(|e| fdo::Error::Failed(format!("forward GetServerInformation: {e}")))
    }
}

/// The arguments of `Notify`, in the order the specification gives them.
type NotifyArgs = (
    String,
    u32,
    String,
    String,
    String,
    Vec<String>,
    HashMap<String, OwnedVariant>,
    i32,
);

/// The line every introspection document opens with.
const INTROSPECTION_DOCTYPE: &str = "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object \
     Introspection 1.0//EN\"\n \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n";

/// What the relay answers to `Introspect` on [`OBJECT`]: the interfaces it answers there, and only
/// what it answers. `Peer` lists `Ping` alone, since `GetMachineId` is refused.
const OBJECT_INTROSPECTION: &str = r#"<node>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping">
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg type="v" direction="out"/>
    </method>
    <method name="Set">
      <arg name="interface_name" type="s" direction="in"/>
      <arg name="property_name" type="s" direction="in"/>
      <arg name="value" type="v" direction="in"/>
    </method>
    <method name="GetAll">
      <arg name="interface_name" type="s" direction="in"/>
      <arg type="a{sv}" direction="out"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="interface_name" type="s"/>
      <arg name="changed_properties" type="a{sv}"/>
      <arg name="invalidated_properties" type="as"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg name="app_name" type="s" direction="in"/>
      <arg name="replaces_id" type="u" direction="in"/>
      <arg name="app_icon" type="s" direction="in"/>
      <arg name="summary" type="s" direction="in"/>
      <arg name="body" type="s" direction="in"/>
      <arg name="actions" type="as" direction="in"/>
      <arg name="hints" type="a{sv}" direction="in"/>
      <arg name="expire_timeout" type="i" direction="in"/>
      <arg type="u" direction="out"/>
    </method>
    <method name="CloseNotification">
      <arg name="id" type="u" direction="in"/>
    </method>
    <method name="GetCapabilities">
      <arg type="as" direction="out"/>
    </method>
    <method name="GetServerInformation">
      <arg type="s" direction="out"/>
      <arg type="s" direction="out"/>
      <arg type="s" direction="out"/>
      <arg type="s" direction="out"/>
    </method>
    <signal name="ActivationToken">
      <arg name="id" type="u"/>
      <arg name="activation_token" type="s"/>
    </signal>
    <signal name="ActionInvoked">
      <arg name="id" type="u"/>
      <arg name="action_key" type="s"/>
    </signal>
    <signal name="NotificationClosed">
      <arg name="id" type="u"/>
      <arg name="reason" type="u"/>
    </signal>
  </interface>
</node>
"#;

/// The introspection document for `path`: the notifications object in full, and each of its parents
/// as a node that leads to it, so a client walking the tree from `/` finds the object. `None` for
/// any other path.
fn introspection(path: &str) -> Option<String> {
    if path == OBJECT {
        return Some(format!("{INTROSPECTION_DOCTYPE}{OBJECT_INTROSPECTION}"));
    }
    let below = if path == "/" {
        OBJECT
    } else {
        OBJECT.strip_prefix(path)?
    };
    let child = below.strip_prefix('/')?.split('/').next()?;
    Some(format!(
        "{INTROSPECTION_DOCTYPE}<node>\n  <node name=\"{child}\"/>\n</node>\n"
    ))
}

/// Whether a call from the private bus is small enough to be decoded: `LimitsExceeded` when the
/// whole message is over [`CALL_MESSAGE_MAX`].
fn within_call_ceiling(call: &Message) -> fdo::Result<()> {
    let size = call.data().len();
    if size > CALL_MESSAGE_MAX {
        return Err(fdo::Error::LimitsExceeded(format!(
            "a call of {size} bytes is over the relay's ceiling of {CALL_MESSAGE_MAX}"
        )));
    }
    Ok(())
}

/// The arguments of `call`, or the `InvalidArgs` its caller is answered with.
fn arguments<T>(call: &Message) -> fdo::Result<T>
where
    T: for<'b> DynamicDeserialize<'b>,
{
    call.body()
        .deserialize()
        .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))
}

/// Send `outcome` back to the caller of `call`, unless the caller asked for no reply.
async fn respond<B>(
    conn: &zbus::Connection,
    call: &Header<'_>,
    outcome: fdo::Result<B>,
) -> zbus::Result<()>
where
    B: serde::Serialize + DynamicType,
{
    if call.primary().flags().contains(Flags::NO_REPLY_EXPECTED) {
        return Ok(());
    }
    match outcome {
        Ok(body) => conn.reply(call, &body).await,
        Err(e) => conn.reply_dbus_error(call, e).await,
    }
}

/// Answer one call from the private bus.
///
/// The order is the bound: the call is weighed whole before any of it is decoded, so one over
/// [`CALL_MESSAGE_MAX`] costs the supervisor nothing past what the bus already handed it. The
/// notifications methods are forwarded through [`Served`]. The standard interfaces are answered
/// here, for the relay's own connection, which is why `Peer.GetMachineId` is refused (see the
/// module header). Anything else gets the error a D-Bus object answers it with.
async fn answer(conn: &zbus::Connection, served: &Served, call: &Message) -> zbus::Result<()> {
    let hdr = call.header();
    if let Err(e) = within_call_ceiling(call) {
        return respond(conn, &hdr, Err::<(), _>(e)).await;
    }
    let path = hdr.path().map_or("", |p| p.as_str());
    let interface = hdr.interface().map(|i| i.as_str());
    let member = hdr.member().map_or("", |m| m.as_str());
    let unknown_method = || fdo::Error::UnknownMethod(format!("Unknown method '{member}'"));
    let unknown_object = || fdo::Error::UnknownObject(format!("Unknown object '{path}'"));
    match interface {
        // `Peer` speaks for the connection rather than for an object, so it answers at any path.
        Some(PEER) if member == "Ping" => respond(conn, &hdr, Ok(())).await,
        Some(INTROSPECTABLE) if member == "Introspect" => {
            respond(conn, &hdr, introspection(path).ok_or_else(unknown_object)).await
        }
        Some(PEER) => respond(conn, &hdr, Err::<(), _>(unknown_method())).await,
        _ if path != OBJECT => respond(conn, &hdr, Err::<(), _>(unknown_object())).await,
        Some(IFACE) => match member {
            "Notify" => {
                let outcome = async {
                    let (app_name, replaces_id, app_icon, summary, body, actions, hints, expire) =
                        arguments::<NotifyArgs>(call)?;
                    served
                        .notify(
                            app_name,
                            replaces_id,
                            app_icon,
                            summary,
                            body,
                            actions,
                            hints,
                            expire,
                        )
                        .await
                };
                respond(conn, &hdr, outcome.await).await
            }
            "CloseNotification" => {
                let outcome = async { served.close_notification(arguments(call)?).await };
                respond(conn, &hdr, outcome.await).await
            }
            "GetCapabilities" => respond(conn, &hdr, served.get_capabilities().await).await,
            "GetServerInformation" => {
                respond(conn, &hdr, served.get_server_information().await).await
            }
            _ => respond(conn, &hdr, Err::<(), _>(unknown_method())).await,
        },
        // The notifications object has no properties, which is what a client that loads them as it
        // connects is told.
        Some(PROPERTIES) => match member {
            "GetAll" => {
                let outcome = arguments::<String>(call).and_then(|asked| {
                    if asked == IFACE {
                        Ok(HashMap::<String, OwnedVariant>::new())
                    } else {
                        Err(fdo::Error::UnknownInterface(format!(
                            "Unknown interface '{asked}'"
                        )))
                    }
                });
                respond(conn, &hdr, outcome).await
            }
            "Get" | "Set" => {
                let none = fdo::Error::UnknownProperty("this object has no properties".to_string());
                respond(conn, &hdr, Err::<(), _>(none)).await
            }
            _ => respond(conn, &hdr, Err::<(), _>(unknown_method())).await,
        },
        Some(INTROSPECTABLE) | None => respond(conn, &hdr, Err::<(), _>(unknown_method())).await,
        Some(other) => {
            let unknown = fdo::Error::UnknownInterface(format!("Unknown interface '{other}'"));
            respond(conn, &hdr, Err::<(), _>(unknown)).await
        }
    }
}

/// Serve the calls the private bus routes to the relay, one at a time and in order, until the bus
/// goes or a reply cannot be written.
///
/// One at a time is the point: a call is taken off the queue only once the one before it has been
/// answered, so what the cage has sent and the relay has not answered yet stays in the in-cage
/// daemon rather than in the supervisor (see [`CALLS_QUEUED`]).
async fn serve_calls(conn: &zbus::Connection, served: &Served, mut calls: MessageStream) {
    while let Some(Ok(call)) = calls.next().await {
        if answer(conn, served, &call).await.is_err() {
            break;
        }
    }
}

/// A running notifications relay: the shutdown channel signalling its thread to stop, and the thread
/// handle. Dropping it closes the channel (breaking the relay's loop) and joins the thread, so the
/// relay disconnects before the portal's host directory is removed.
pub(crate) struct NotifyRelay {
    shutdown: async_channel::Sender<()>,
    handle: Option<JoinHandle<()>>,
}

impl NotifyRelay {
    /// Spawn the relay thread. `private_socket` is the host path of the private-bus socket the portal
    /// exposes (the in-cage `dbus-daemon` creates it there through the bind); the thread waits for it
    /// to appear, then attaches. Infallible — a failure inside the thread warns and leaves the app
    /// without notifications (best-effort), never blocking the launch.
    pub(crate) fn start(
        private_socket: PathBuf,
        needles: crate::sandbox::notify_sink::Needles,
    ) -> NotifyRelay {
        NotifyRelay::start_on(private_socket, None, needles)
    }

    /// [`NotifyRelay::start`] towards the host daemon on the bus at `host_bus`, the session bus the
    /// supervisor was given when `None`, so a test can stand a daemon of its own in for the user's.
    fn start_on(
        private_socket: PathBuf,
        host_bus: Option<String>,
        needles: crate::sandbox::notify_sink::Needles,
    ) -> NotifyRelay {
        let (shutdown, rx) = async_channel::bounded::<()>(1);
        let handle = std::thread::Builder::new()
            .name("sbx-notify-relay".to_string())
            .spawn(move || {
                if let Err(e) = zbus::block_on(run(private_socket, host_bus, rx, needles))
                    && !ended_with_the_cage(&e.to_string())
                {
                    // The error can quote what the environment or the cage wrote: the host bus's
                    // address, or a refusal the private bus words. A line break in it must not
                    // start a line that reads as sbx's own.
                    diag::warn(&format!(
                        "`dbus = true`: the notifications relay stopped ({}) — the app runs \
                         without desktop notifications",
                        diag::visible(&e.to_string())
                    ));
                }
            })
            .inspect_err(|e| {
                diag::warn(&format!(
                    "`dbus = true`: the notifications relay could not start ({e}) — the app runs \
                     without desktop notifications"
                ));
            })
            .ok();
        NotifyRelay { shutdown, handle }
    }
}

/// Whether the relay stopped on `error` because the private bus went away under it: the cage
/// tearing down, which ends the in-cage dbus-daemon, a benign race on a short-lived launch that is
/// not worth alarming the user over. Any other stop warns, a host bus that refuses the relay among
/// them. A refused dial of the private bus never stops the relay, which dials it again.
fn ended_with_the_cage(error: &str) -> bool {
    error.contains("Broken pipe") || error.contains("reset by peer")
}

impl Drop for NotifyRelay {
    fn drop(&mut self) {
        // Closing the channel makes the relay's `shutdown.recv()` branch fire, breaking its loop so
        // `run` returns and the thread exits; then join it, so the relay has disconnected from the
        // private bus before the portal's host directory (holding the socket) is removed.
        //
        // Two kinds of write go to the private bus, and one of them can hold this join. A reply to
        // a call is written inside the call loop, which is a future the shutdown branch races, so a
        // reply parked on a cage that has stopped reading is dropped with the loop, and so is a
        // call still waiting on the host daemon. A relayed signal is emitted with an `await` inside
        // a branch, outside the select, so a cage that has stopped reading its end and filled the
        // socket buffer would park the task there; that write is bounded instead. The bound is on
        // the emit rather than on this join (`EMIT_DEADLINE`), because
        // detaching instead would leave the connection live while the directory holding its socket
        // is removed — the ordering this join exists to guarantee. An emit that times out ends the
        // loop rather than continuing it: an abandoned write may have left a partial message, and
        // the next one would append to a fragment.
        self.shutdown.close();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Emit one signal onto the private bus under [`EMIT_DEADLINE`], answering whether it got out.
///
/// `false` means the write did not complete in time, and the caller's only correct response is to
/// stop relaying: an abandoned emit may have left a partial message on the connection, so a second
/// one would append to a fragment and hand the cage bytes it cannot frame. Ending the loop instead
/// closes the connection, which is both the honest thing to do with a peer that is no longer
/// reading and what releases the teardown waiting on this thread.
async fn emit_bounded<B>(conn: &zbus::Connection, member: &str, body: &B) -> bool
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    emit_bounded_within(conn, member, body, EMIT_DEADLINE).await
}

/// [`emit_bounded`] with the bound as an argument, so a test can drive the giving-up branch against
/// a real connection without waiting the real window out.
async fn emit_bounded_within<B>(
    conn: &zbus::Connection,
    member: &str,
    body: &B,
    deadline: Duration,
) -> bool
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let write = async {
        conn.emit_signal(None::<&str>, OBJECT, IFACE, member, body)
            .await
            .is_ok()
    };
    completes_within(write, deadline).await
}

/// Whether `write` finished inside `deadline`, `false` if it did not.
///
/// Split from [`emit_bounded_within`] so the giving-up branch is reachable from a test: driving it
/// through a real connection would mean a peer that accepts bytes and never reads them, which needs
/// zbus's `p2p` feature (and the `uuid` dependency behind it) that this crate deliberately does not
/// take. What a test can hold to is the rule itself — a write that does not finish in the window is
/// reported as one that did not happen.
async fn completes_within(
    write: impl std::future::Future<Output = bool>,
    deadline: Duration,
) -> bool {
    futures_util::select! {
        wrote = write.fuse() => wrote,
        // `Timer` is both a `Future` and a `Stream`, so the future's `fuse` is named explicitly.
        _ = FutureExt::fuse(async_io::Timer::after(deadline)) => false,
    }
}

/// The relay body: wait for the private-bus socket, connect both buses, own the notifications name on
/// the private bus, serve its calls and pump the host's signals back onto it until shutdown, or
/// until the private bus goes or the cage stops reading its end, which [`emit_bounded`] turns into
/// the same clean return. `host_bus` is the address of the bus the host daemon is on, `None` for
/// the session bus the supervisor was given.
async fn run(
    private_socket: PathBuf,
    host_bus: Option<String>,
    shutdown: async_channel::Receiver<()>,
    needles: crate::sandbox::notify_sink::Needles,
) -> Result<(), Box<dyn std::error::Error>> {
    // The whole of it races the shutdown, the connecting included. The private bus's socket is in a
    // directory the cage writes, so what answers the handshake there may be a socket the cage put
    // at the name and that never answers; awaited outside the race, the teardown's `join` would
    // wait on it for good. Dropping the relay future drops both connections with it, so the
    // ordering `Drop` guarantees still holds.
    let closed = shutdown.clone();
    futures_util::select! {
        done = relay(private_socket, host_bus, shutdown, needles).fuse() => done,
        _ = closed.recv().fuse() => Ok(()),
    }
}

/// Pass `signal`, which `by` sent, on to the cage when it is about one of the cage's own
/// notifications, answering
/// whether the relay can go on: `false` when it could not be written (see [`emit_bounded`]).
///
/// The host daemon's signals are desktop-wide: they fire for every application on the user's
/// session, not for this cage. A signal is emitted as a broadcast and the private bus lets any
/// process receive it, so a foreign one relayed in is a live host→cage channel — which buttons a
/// human is clicking elsewhere, and an id counter whose deltas count the desktop's notification
/// volume. A close tells a watching agent whether a human dismissed a toast (reason 2) or it expired
/// unread (reason 1), a presence-and-attention oracle, and one that answers for sbx's *own* refusal
/// toasts, so the cage could tell whether its blocked request was seen before deciding what to try
/// next. The set that decides `replaces_id` decides this too, at no functional cost: the cage's own
/// click-to-focus and action buttons are precisely the owned ids.
///
/// The id crosses verbatim, for the app to match the signal to its own notification. A closed one
/// names nothing from here on, so it leaves the set.
async fn pass_on(
    private: &zbus::Connection,
    ours: &OwnedIds,
    by: &Daemon,
    signal: HostSignal,
) -> bool {
    match signal {
        HostSignal::Token(id, token) => {
            !ours.owns(id, by)
                || emit_bounded(private, "ActivationToken", &(id, token.as_str())).await
        }
        HostSignal::Action(id, key) => {
            !ours.owns(id, by) || emit_bounded(private, "ActionInvoked", &(id, key.as_str())).await
        }
        HostSignal::Closed(id, reason) => {
            !ours.closing(id, by)
                || emit_bounded(private, "NotificationClosed", &(id, reason)).await
        }
    }
}

/// [`run`] without the outer race: everything from the socket wait to the end of the pump.
async fn relay(
    private_socket: PathBuf,
    host_bus: Option<String>,
    shutdown: async_channel::Receiver<()>,
    needles: crate::sandbox::notify_sink::Needles,
) -> Result<(), Box<dyn std::error::Error>> {
    // Wait for the in-cage dbus-daemon to serve its socket (the portal wrap starts it before the
    // app). The relay is started before the rest of the launch is provisioned, and on a first launch
    // that can mean minutes of downloads before the cage exists, so the wait has no bound of its
    // own: it ends when the bus takes the relay's connection or when the launch tears the relay
    // down. A portal that never came up already warned elsewhere.
    //
    // The socket's name exists from the daemon's `bind`, before its `listen`, and a dial in between
    // is refused. A refusal is waited past like a name not there yet: ended on, it would stop the
    // relay for the whole launch.
    //
    // The private bus's socket sits in a directory bound into the cage read-write, so the name is the
    // cage's to replace. It is dialed first, through the inode it resolves to at each dial: a link,
    // or anything but a socket, left at the name is refused there rather than followed to whatever
    // it names on the host (see `forward::dial_cage_socket`, which the forward's own sockets are
    // dialed through).
    let private_stream = loop {
        if private_socket.exists() {
            match super::forward::dial_cage_socket(&private_socket) {
                Ok(stream) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Err(e) => return Err(e.into()),
            }
        }
        if shutdown.is_closed() {
            return Ok(());
        }
        async_io::Timer::after(POLL_INTERVAL).await;
    };

    // The host bus (the ambient $DBUS_SESSION_BUS_ADDRESS unless told otherwise) and a proxy onto
    // its notifications daemon, every call to which gives up after `HOST_CALL_DEADLINE`.
    let host_conn = match host_bus.as_deref() {
        Some(address) => connection::Builder::address(address),
        None => connection::Builder::session(),
    }
    .method_timeout(HOST_CALL_DEADLINE)
    .build()
    .await?;
    let host = HostNotificationsProxy::new(&host_conn).await?;
    let target = relay_target(
        host.get_server_information().await.is_ok(),
        super::notify_sink::desktop_without_daemon,
    );

    // Private bus. Its calls are read off a stream of the relay's own, `CALLS_QUEUED` deep, rather
    // than served by zbus's object server, whose queue is 64 calls deep and which decodes a call
    // before any method sees it. The stream listens with the rule that server uses, and is in place
    // before the name is requested, so no call addressed to the name arrives with nothing to take it.
    let private_conn = connection::Builder::unix_stream(private_stream)
        .build()
        .await?;
    let unique = private_conn
        .unique_name()
        .ok_or("the private bus assigned the relay no unique name")?;
    let to_relay = MatchRule::builder()
        .msg_type(Type::MethodCall)
        .destination(unique.as_str())
        .build()?;
    let calls = MessageStream::for_match_rule(to_relay, &private_conn, Some(CALLS_QUEUED)).await?;
    private_conn.request_name(IFACE).await?;
    let ours = Arc::new(OwnedIds::default());
    let destination: Box<dyn HostBus> = match target {
        RelayTarget::Daemon => Box::new(host.clone()),
        RelayTarget::Mac => Box::new(MacQueue::new(PathBuf::from(super::lima_mac::NOTIFY_MOUNT))),
        RelayTarget::Windows => Box::new(WindowsToasts::new(Toaster::default())),
    };
    let served = Served::new(destination, Arc::clone(&ours), needles);
    // A future of its own, polled beside the signal pump and raced with the shutdown, never awaited
    // inside a branch: a call waiting on the host daemon holds neither the host's signals nor the
    // teardown.
    let serving = serve_calls(&private_conn, &served, calls).fuse();
    futures_util::pin_mut!(serving);

    // The daemon's signals, each reduced to its arguments. Neither the Mac nor Windows sends any
    // back, so there the stream never yields and the loop waits on the calls and the shutdown alone.
    let mut signals: HostSignals = match target {
        RelayTarget::Daemon => signals_of(&host).await?,
        RelayTarget::Mac | RelayTarget::Windows => futures_util::stream::pending().boxed(),
    };
    loop {
        futures_util::select! {
            _ = shutdown.recv().fuse() => break,
            // The call loop ends once the private bus has gone, or a reply could not be written to it.
            () = serving => break,
            sig = signals.next().fuse() => {
                // The daemon answers a `Notify` before it signals about the notification, so the
                // answer has arrived when the signal has, and may not have been read: the call loop
                // is polled first, for the id to be the cage's by the time the signal is ruled on.
                if serving.as_mut().now_or_never().is_some() {
                    break;
                }
                match sig {
                    Some(Some((by, signal))) => {
                        if !pass_on(&private_conn, &ours, &by, signal).await {
                            break;
                        }
                    }
                    Some(None) => {}
                    // The host's bus went, and nothing dials it again.
                    None => return Err("the host's session bus closed the connection".into()),
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{accept_within, bus_address, test_bus};

    /// How long a test waits for a bus, a name or a signal before it fails rather than hangs.
    const SOCKET_WAIT: Duration = Duration::from_secs(10);

    /// The private bus's socket is in a directory the cage writes, so a link left at its name must
    /// not carry the relay to the socket the link names. The refusal comes before the host's own
    /// session bus is asked for, so it holds on a host that has none.
    ///
    /// Bounded: a relay that followed the link would wait on a handshake the socket it reached
    /// never gives, and the test has to fail rather than wait with it.
    #[test]
    fn a_link_at_the_private_bus_name_is_refused_rather_than_followed() {
        let dir = crate::testutil::TmpDir::new();
        let target = dir.join("target.sock");
        let listener = std::os::unix::net::UnixListener::bind(&target).unwrap();
        listener.set_nonblocking(true).unwrap();
        let bus = dir.join("bus");
        std::os::unix::fs::symlink(&target, &bus).unwrap();
        let (_keep, shutdown) = async_channel::bounded::<()>(1);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = zbus::block_on(run(bus, None, shutdown, Default::default()));
            let _ = tx.send(outcome.map_err(|e| e.to_string()));
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the relay followed the link and waited on the socket it names")
            .expect_err("a link at the bus name must not be dialed");

        assert!(err.contains("not a socket"), "{err}");
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "nothing may reach the socket the link named"
        );
    }

    /// A write no one is reading is reported as one that did not happen.
    ///
    /// The cage owns the far end of the private bus. If it stops reading and the transport fills,
    /// the emit parks — and it parks *inside* a select branch, so the shutdown branch is never
    /// reached and `Drop`'s join waits on a thread that will not return. The bound is what turns
    /// that into a `false` the loop can act on; a write that answers in time is untouched, so a
    /// busy-but-live cage is never cut.
    #[test]
    fn a_write_that_never_finishes_is_given_up_on_rather_than_parking() {
        zbus::block_on(async {
            let bound = Duration::from_millis(50);

            let started = Instant::now();
            assert!(
                !completes_within(std::future::pending::<bool>(), bound).await,
                "a write that never finishes must be given up on"
            );
            assert!(
                started.elapsed() >= bound,
                "it must wait the window out rather than answering straight away"
            );

            // The ordinary case is untouched, and a failed write stays a failed write: only the
            // parked one is turned into `false` by the clock.
            assert!(completes_within(std::future::ready(true), Duration::from_secs(30)).await);
            assert!(!completes_within(std::future::ready(false), Duration::from_secs(30)).await);
        });
    }

    /// The first id the double hands out. Well away from `0` and from any small number a test
    /// writes by hand, so an id the cage guessed is never accidentally one of the cage's own.
    const FIRST_ID: u32 = 4200;

    /// A recording stand-in for the host daemon: it assigns ids the way a real one does and keeps
    /// what actually reached it, so a test can ask what the relay forwarded rather than what the
    /// cage asked for. No session bus, so the whole cage-facing path runs on any machine.
    #[derive(Clone, Default)]
    struct FakeHost {
        /// Every forwarded `Notify` as it actually reached the daemon, in order — what the relay
        /// put on the host bus, never what the cage asked it to.
        calls: Arc<Mutex<Vec<NotifyCall>>>,
        /// The id of every forwarded `CloseNotification`, in order.
        closed: Arc<Mutex<Vec<u32>>>,
        /// What it answers `GetCapabilities` with, or, `None`, a failure.
        capabilities: Option<Vec<&'static str>>,
        /// Which daemon it is.
        daemon: Arc<Mutex<Daemon>>,
    }

    impl FakeHost {
        fn replaced(&self) -> Vec<u32> {
            locked(&self.calls).iter().map(|c| c.replaces_id).collect()
        }

        fn closed(&self) -> Vec<u32> {
            locked(&self.closed).clone()
        }
    }

    impl HostBus for FakeHost {
        fn daemon(&self) -> BoxFuture<'_, Daemon> {
            Box::pin(std::future::ready(locked(&self.daemon).clone()))
        }

        fn notify(&self, call: NotifyCall) -> BoxFuture<'_, zbus::Result<(u32, Daemon)>> {
            let mut calls = locked(&self.calls);
            calls.push(call);
            let id = FIRST_ID + calls.len() as u32 - 1;
            drop(calls);
            Box::pin(std::future::ready(Ok((id, locked(&self.daemon).clone()))))
        }

        fn close_notification(&self, id: u32) -> BoxFuture<'_, zbus::Result<()>> {
            locked(&self.closed).push(id);
            Box::pin(std::future::ready(Ok(())))
        }

        fn get_capabilities(&self) -> BoxFuture<'_, zbus::Result<Vec<String>>> {
            Box::pin(std::future::ready(
                self.capabilities
                    .as_ref()
                    .map(|caps| caps.iter().map(|cap| cap.to_string()).collect())
                    .ok_or_else(|| zbus::Error::Failure("no answer".to_string())),
            ))
        }

        fn get_server_information(
            &self,
        ) -> BoxFuture<'_, zbus::Result<(String, String, String, String)>> {
            Box::pin(std::future::ready(Ok(Default::default())))
        }
    }

    /// The relay in front of the Mac's notification directory at `dir`.
    fn served_by_mac(dir: &std::path::Path) -> Served {
        Served::new(
            Box::new(MacQueue::new(dir.to_path_buf())),
            Arc::new(OwnedIds::default()),
            Arc::new(std::sync::RwLock::new(Vec::new())),
        )
    }

    /// Every note the relay queued under `dir`, as text.
    fn queued_notes(dir: &std::path::Path) -> Vec<String> {
        let mut notes: Vec<String> = std::fs::read_dir(dir.join("queue"))
            .map(|entries| {
                entries
                    .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        notes.sort();
        notes
    }

    /// A host whose daemon answers keeps it, whatever else it is; the Mac's directory and Windows
    /// toasts are taken only when no daemon answered, and the fallback is not even asked otherwise.
    #[test]
    fn a_daemonless_desktop_is_taken_only_where_no_daemon_answered() {
        use crate::sandbox::notify_sink::DaemonlessDesktop;
        let unasked = || -> DaemonlessDesktop { panic!("asked although a daemon answered") };
        assert_eq!(relay_target(true, unasked), RelayTarget::Daemon);
        assert_eq!(
            relay_target(false, || DaemonlessDesktop::Mac),
            RelayTarget::Mac
        );
        assert_eq!(
            relay_target(false, || DaemonlessDesktop::Windows),
            RelayTarget::Windows
        );
        assert_eq!(
            relay_target(false, || DaemonlessDesktop::None),
            RelayTarget::Daemon
        );
    }

    /// On the Mac every note shows under sbx's icon with no line of its own for the sender, so the
    /// title is the one place a caged app's note can be told from sbx's refusal. A cage that writes
    /// a refusal's words, and names itself sbx, still gets a title that opens with the relay's mark
    /// and never the refusal's own title.
    #[test]
    fn a_caged_app_cannot_title_its_mac_note_as_sbxs_refusal() {
        let dir = crate::testutil::TmpDir::new();
        let served = served_by_mac(dir.path());
        let refusal = "Blocked: evil.com:443";
        zbus::block_on(served.notify(
            "sbx".to_string(),
            0,
            String::new(),
            refusal.to_string(),
            "allow it: sbx net allow evil.com".to_string(),
            Vec::new(),
            HashMap::new(),
            -1,
        ))
        .expect("the queue takes the note");

        let notes = queued_notes(dir.path());
        assert_eq!(notes.len(), 1, "{notes:?}");
        let title = notes[0].lines().next().unwrap();
        assert!(title.starts_with(RELAYED_BY), "{title:?}");
        assert_ne!(title, refusal);
        assert_eq!(
            notes[0].lines().nth(1),
            Some(refusal),
            "the cage's summary is the subtitle"
        );
    }

    /// The Mac queue answers like a daemon the relay can hold to its rules: ids that are never `0`
    /// and never repeat, so a cage's replacement and close are still ruled on, and no action
    /// offered, since no click comes back from the Mac.
    #[test]
    fn the_mac_queue_hands_out_ids_the_relay_can_rule_on() {
        let dir = crate::testutil::TmpDir::new();
        let served = served_by_mac(dir.path());
        let first = notify(&served, 0);
        let second = notify(&served, first);
        assert!(first != 0 && second != 0 && first != second);
        assert!(served.ours.owns(first, &None) && served.ours.owns(second, &None));
        assert_eq!(
            queued_notes(dir.path()).len(),
            2,
            "a replacement is a new note"
        );

        let caps = zbus::block_on(served.get_capabilities()).unwrap();
        assert!(!caps.iter().any(|c| c == "actions"), "{caps:?}");
        zbus::block_on(served.close_notification(first)).unwrap();
    }

    /// The relay in front of Windows toasts raised through `toaster`.
    fn served_by_windows(toaster: Toaster) -> (Served, Arc<OwnedIds>) {
        let ours = Arc::new(OwnedIds::default());
        let served = Served::new(
            Box::new(WindowsToasts::new(toaster)),
            Arc::clone(&ours),
            Arc::new(std::sync::RwLock::new(Vec::new())),
        );
        (served, ours)
    }

    /// Windows shows every toast under PowerShell's name, so the title is the one place a caged
    /// app's toast can be told from sbx's refusal. A cage that writes a refusal's words, and names
    /// itself sbx, still gets a title that opens with the relay's mark, with its own summary and
    /// body on the lines under it.
    #[test]
    fn a_caged_app_cannot_title_its_windows_toast_as_sbxs_refusal() {
        let refusal = "Blocked: evil.com:443";
        let host = FakeHost::default();
        let served = served(&host);
        zbus::block_on(served.notify(
            "sbx".to_string(),
            0,
            String::new(),
            refusal.to_string(),
            "allow it: sbx net allow evil.com".to_string(),
            Vec::new(),
            HashMap::new(),
            -1,
        ))
        .expect("the fake host takes the call");
        let calls = locked(&host.calls);
        let [title, summary, body] = toast_texts(&calls[0]);
        assert!(title.starts_with(RELAYED_BY), "{title:?}");
        assert_ne!(title, refusal);
        assert_eq!(
            summary, refusal,
            "the cage's summary is the first line under the title"
        );
        assert_eq!(body, "allow it: sbx net allow evil.com");
    }

    /// Windows toasts answer like a daemon the relay can hold to its rules, as the Mac queue does:
    /// ids that are never `0` and never repeat, and no action offered.
    #[test]
    fn windows_toasts_hand_out_ids_the_relay_can_rule_on() {
        // `true` takes the launcher's arguments and exits at once, which is a toast raised.
        let (served, ours) = served_by_windows(Toaster::with_launcher("/bin/true".into()));
        let first = notify(&served, 0);
        let second = notify(&served, first);
        assert!(first != 0 && second != 0 && first != second);
        assert!(ours.owns(first, &None) && ours.owns(second, &None));
        let caps = zbus::block_on(served.get_capabilities()).unwrap();
        assert!(!caps.iter().any(|c| c == "actions"), "{caps:?}");
        zbus::block_on(served.close_notification(first)).unwrap();
    }

    /// Each toast is a process on the Windows side, so a cage that calls `Notify` in a loop is held
    /// to `TOASTS_IN_FLIGHT` of them at once: the next call is refused while they run, and taken
    /// again once they have finished.
    #[test]
    fn a_cage_has_at_most_a_few_toasts_on_their_way_at_once() {
        // Toasts still on their way: each runs long enough for the refused call below to be made
        // while all of them are alive, and ends on its own after that.
        let mut toaster = Toaster::with_launcher("/bin/true".into());
        for _ in 0..crate::sandbox::notify_sink::TOASTS_IN_FLIGHT {
            toaster.hold(
                std::process::Command::new("sleep")
                    .arg("2")
                    .spawn()
                    .unwrap(),
            );
        }
        let (served, _) = served_by_windows(toaster);
        let call = || {
            zbus::block_on(served.notify(
                "app".to_string(),
                0,
                String::new(),
                "summary".to_string(),
                String::new(),
                Vec::new(),
                HashMap::new(),
                -1,
            ))
        };
        let refused = call();
        assert!(refused.is_err(), "{refused:?}");

        let deadline = Instant::now() + SOCKET_WAIT;
        let taken = loop {
            let answer = call();
            if answer.is_ok() || Instant::now() > deadline {
                break answer;
            }
            std::thread::sleep(POLL_INTERVAL);
        };
        assert!(
            taken.is_ok(),
            "a call is taken again once the toasts ahead of it finished: {taken:?}"
        );
    }

    /// The interface the private bus serves, in front of a recording host.
    fn served(host: &FakeHost) -> Served {
        Served::new(
            Box::new(host.clone()),
            Arc::new(OwnedIds::default()),
            Arc::new(std::sync::RwLock::new(Vec::new())),
        )
    }

    /// A relay whose launch has resolved one credential, so a test can watch what leaves for the
    /// host daemon.
    fn served_with_needle(host: &FakeHost, name: &str, value: &str) -> Served {
        Served::new(
            Box::new(host.clone()),
            Arc::new(OwnedIds::default()),
            Arc::new(std::sync::RwLock::new(vec![
                crate::sandbox::proxy::SecretNeedle::named(name, value.as_bytes().to_vec()),
            ])),
        )
    }

    /// The relay carries text the *cage* wrote to a daemon that journals it, and journald keeps it
    /// on the host after the cage is gone. sbx's own announcements have been redacted before
    /// reaching a daemon from the start, in the words of `notify_sink`'s module header; the app's
    /// own notifications travel the same road to the same daemon and were the half that was not.
    #[test]
    fn a_credential_in_a_caged_apps_notification_does_not_reach_the_host_daemon() {
        let host = FakeHost::default();
        let with_secret = served_with_needle(&host, "gh_token", "ghp-abcdefghij");
        zbus::block_on(with_secret.notify(
            "caged-app".to_string(),
            0,
            String::new(),
            "token ghp-abcdefghij".to_string(),
            "and again ghp-abcdefghij here".to_string(),
            vec!["open ghp-abcdefghij".to_string()],
            HashMap::new(),
            -1,
        ))
        .expect("the recording host accepts the call");

        let calls = locked(&host.calls);
        let call = calls.first().expect("one forwarded call");
        assert_eq!(call.summary, "token ${gh_token}");
        assert_eq!(call.body, "and again ${gh_token} here");
        assert_eq!(call.actions, vec!["open ${gh_token}".to_string()]);
        drop(calls);

        // Witness: a launch that resolved no credential forwards the app's text untouched, so the
        // redaction is not a filter on ordinary messages.
        let host = FakeHost::default();
        let plain = served(&host);
        notify(&plain, 0);
        let calls = locked(&host.calls);
        let call = calls.first().expect("one forwarded call");
        assert_eq!(
            (call.summary.as_str(), call.body.as_str()),
            ("summary", "body")
        );
    }

    /// The identity fields and the hints' string values are the cage's text too, and travel to the
    /// same daemon as the summary.
    #[test]
    fn a_credential_in_the_identity_fields_or_a_hint_does_not_reach_the_host_daemon() {
        let host = FakeHost::default();
        let with_secret = served_with_needle(&host, "gh_token", "ghp-abcdefghij");
        let owned = |value: zbus::Variant| value.try_to_owned().unwrap();
        let string = |s: &str| owned(zbus::Variant::from(s));
        let wrapped = zbus::Variant::Variant(Box::new(zbus::Variant::from("ghp-abcdefghij")))
            .try_to_owned()
            .unwrap();
        let listed = zbus::Variant::from(vec!["ghp-abcdefghij"])
            .try_to_owned()
            .unwrap();
        let hints = HashMap::from([
            ("category".to_string(), string("im ghp-abcdefghij")),
            ("sound-name".to_string(), string("bell")),
            ("x".to_string(), wrapped),
            ("y".to_string(), listed),
            ("transient".to_string(), OwnedVariant::from(true)),
            ("image-data".to_string(), string("ghp-abcdefghij")),
            ("image_data".to_string(), owned(("ghp-abcdefghij",).into())),
            (
                "icon_data".to_string(),
                owned((1i32, 1i32, 4i32, true, 8i32, 4i32, vec![0u8; 4]).into()),
            ),
        ]);
        notify_as(
            &with_secret,
            "app ghp-abcdefghij",
            0,
            "icon-ghp-abcdefghij",
            hints,
        );
        let calls = locked(&host.calls);
        let call = calls.first().expect("one forwarded call");
        assert!(!call.app_name.contains("ghp-"), "{}", call.app_name);
        assert!(call.app_name.contains("${gh_token}"), "{}", call.app_name);
        assert_eq!(call.app_icon, "icon-${gh_token}");
        let hint = |name: &str| call.hints[name].downcast_ref::<&str>().unwrap().to_string();
        assert_eq!(hint("category"), "im ${gh_token}");
        assert_eq!(hint("sound-name"), "bell");
        assert!(
            !call.hints.contains_key("x") && !call.hints.contains_key("y"),
            "a string inside a variant or an array does not cross: {:?}",
            call.hints.keys().collect::<Vec<_>>()
        );
        assert!(call.hints.contains_key("transient"), "a boolean crosses");
        assert!(
            !call.hints.contains_key("image-data") && !call.hints.contains_key("image_data"),
            "what is no image does not cross under an image's name: {:?}",
            call.hints.keys().collect::<Vec<_>>()
        );
        assert!(call.hints.contains_key("icon_data"), "an image crosses");
    }

    /// The one-line fields cannot forge a second line, and the body keeps its own line breaks
    /// while losing every other control character. An action's id crosses as sent, since the app
    /// matches `ActionInvoked` on it.
    #[test]
    fn a_relayed_notification_keeps_its_one_line_fields_to_one_line() {
        let host = FakeHost::default();
        zbus::block_on(served(&host).notify(
            "app\nFAKE".to_string(),
            0,
            "icon\nFAKE".to_string(),
            "first\nsecond\u{1b}[31m\u{202e}".to_string(),
            "line one\nline two\r\u{1b}".to_string(),
            vec!["id\n1".to_string(), "la\nbel".to_string()],
            HashMap::new(),
            -1,
        ))
        .expect("the recording host accepts the call");
        let calls = locked(&host.calls);
        let call = calls.first().expect("one forwarded call");
        assert!(!call.app_name.contains('\n'), "{:?}", call.app_name);
        assert_eq!(call.app_icon, "icon FAKE");
        assert_eq!(call.summary, "first second [31m");
        assert_eq!(call.body, "line one\nline two  ");
        assert_eq!(
            call.actions,
            vec!["id\n1".to_string(), "la bel".to_string()]
        );
    }

    #[test]
    fn a_critical_urgency_is_capped_whatever_integer_carries_it() {
        let urgency = |v: OwnedVariant| {
            capped_urgency(HashMap::from([("urgency".to_string(), v)])).contains_key("urgency")
        };
        assert!(!urgency(OwnedVariant::from(2u8)));
        assert!(!urgency(OwnedVariant::from(2i32)));
        assert!(!urgency(OwnedVariant::from(7u32)));
        assert!(!urgency(OwnedVariant::from(2i64)));
        assert!(urgency(OwnedVariant::from(1u8)), "normal crosses");
        assert!(
            urgency(OwnedVariant::from(1i32)),
            "normal crosses in any width"
        );
        assert!(urgency(OwnedVariant::from(0u16)), "low crosses");
        assert!(
            !urgency(OwnedVariant::from(2.0f64)),
            "a double is no urgency to trust"
        );
        assert!(
            !urgency(zbus::Variant::from("critical").try_to_owned().unwrap()),
            "nor is a string"
        );
    }

    #[test]
    fn an_icon_shaped_like_a_relative_uri_or_a_windows_path_is_dropped() {
        assert_eq!(theme_name("file:notes"), "");
        assert_eq!(theme_name("http:host"), "");
        assert_eq!(theme_name("C:\\x"), "");
        assert_eq!(theme_name("..\\x"), "");
        assert_eq!(theme_name("/etc/x"), "");
        assert_eq!(theme_name("firefox"), "firefox");
        assert_eq!(theme_name("dialog-information"), "dialog-information");
    }

    #[test]
    fn a_daemon_answering_zero_leaves_nothing_in_the_set() {
        let ids = OwnedIds::default();
        ids.record(0, None);
        assert!(locked(&ids.0).live.is_empty());
        ids.record(7, None);
        assert!(ids.owns(7, &None));
    }

    /// Wait until a relay's thread is held in `connect`: seen in the same call twice, where one
    /// that is answered is through it at once.
    fn once_a_dial_waits() {
        let held = || -> HashSet<(std::ffi::OsString, String)> {
            let connect = format!("{} ", libc::SYS_connect);
            std::fs::read_dir("/proc/self/task")
                .expect("this process's threads")
                .flatten()
                .filter_map(|thread| {
                    let read = |name| std::fs::read_to_string(thread.path().join(name)).ok();
                    // The kernel keeps the first fifteen bytes of a thread's name.
                    let relay = read("comm")?.trim_end() == "sbx-notify-rela";
                    let call =
                        read("syscall").filter(|call| relay && call.starts_with(&connect))?;
                    Some((thread.file_name(), call))
                })
                .collect()
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut before = held();
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let now = held();
            if !now.is_disjoint(&before) {
                return;
            }
            assert!(Instant::now() < deadline, "no relay waits in its dial");
            before = now;
        }
    }

    /// A socket at the private bus's name that never serves the relay does not hold the teardown:
    /// the cage can put one there. Both ways it can fail to serve are taken — a listener that
    /// takes the connection and never answers the handshake, and one whose backlog is full, so the
    /// connect itself waits.
    #[test]
    fn a_private_bus_that_never_answers_does_not_hold_the_teardown() {
        for backlog_full in [false, true] {
            let dir = crate::testutil::TmpDir::new();
            let (host, sock) = (dir.join("host"), dir.join("bus"));
            let Some(_host_bus) = test_bus(&host) else {
                skip_incapable!("skipping: no dbus-daemon on PATH");
                return;
            };
            let host_address = bus_address(&host);
            let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let _daemon = fake_daemon(&host_address, &seen, false);
            let silent = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            let mut _queued = Vec::new();
            if backlog_full {
                loop {
                    match crate::sandbox::broker::connect_unix_within(
                        &sock,
                        Duration::from_millis(50),
                    ) {
                        Ok(queued) => _queued.push(queued),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("filling the backlog: {e}"),
                    }
                }
            }
            if backlog_full && std::fs::read("/proc/thread-self/syscall").is_err() {
                skip_incapable!("skipping the full backlog: no reading the call a thread is in");
                return;
            }
            let relay = NotifyRelay::start_on(sock, Some(host_address), Default::default());
            let _unanswered = if backlog_full {
                once_a_dial_waits();
                None
            } else {
                use std::io::Read as _;
                let mut dialed = accept_within(&silent, "the relay dials the private bus");
                dialed
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut first = [0];
                dialed.read_exact(&mut first).expect("its handshake");
                Some(dialed)
            };

            let (tx, rx) = std::sync::mpsc::channel();
            let started = Instant::now();
            std::thread::spawn(move || {
                drop(relay);
                let _ = tx.send(());
            });
            // A handshake that never comes is cut by the shutdown at once; a connect that waits
            // gives up within the dial's own five-second bound. Without either, never.
            assert!(
                rx.recv_timeout(Duration::from_secs(10)).is_ok(),
                "the teardown waited on a private bus that never answers (backlog full: \
                 {backlog_full})"
            );
            if !backlog_full {
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "a handshake that never comes held the teardown for {:?}",
                    started.elapsed()
                );
            }
        }
    }

    /// A private bus that refuses the relay's first dial is dialed again once it serves. The
    /// in-cage daemon's socket name exists from its `bind`, before its `listen`, and the relay that
    /// dials in between is refused; a socket left at the name with nothing listening refuses the
    /// same way, and stands for it here. No bus is needed: the private bus is dialed before the
    /// host's.
    #[test]
    fn a_private_bus_that_refuses_the_first_dial_is_dialed_again() {
        use std::os::unix::net::UnixListener;
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        crate::testutil::leave_stale_socket(&sock);
        let relay = NotifyRelay::start_on(
            sock.clone(),
            Some(bus_address(&dir.join("host"))),
            Default::default(),
        );
        // Long enough for the relay to have found the name and been refused.
        std::thread::sleep(POLL_INTERVAL * 6);
        // Bound beside the name and renamed over it, so the name is never absent: a dial that met
        // no name at all would end the relay on that, not on the refusal.
        let beside = dir.join("bus.next");
        let bus = UnixListener::bind(&beside).unwrap();
        std::fs::rename(&beside, &sock).unwrap();
        bus.set_nonblocking(true).unwrap();
        let started = Instant::now();
        let dialed = loop {
            match bus.accept() {
                Ok(_) => break true,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if started.elapsed() >= SOCKET_WAIT {
                        break false;
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(e) => panic!("the stand-in bus could not accept: {e}"),
            }
        };
        drop(relay);
        assert!(
            dialed,
            "the relay stopped at a refused dial and never dialed the bus again"
        );
    }

    /// A relay whose private bus takes its connection and whose host bus refuses it, its socket
    /// left at its name with nothing listening, run alone by
    /// [`a_host_bus_that_refuses_the_relay_is_warned_about`]; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone by the test that reads what it wrote"]
    fn a_relay_whose_host_bus_refuses() {
        crate::testutil::when_run_alone(|dir| {
            let dir = std::path::Path::new(dir);
            let host = dir.join("host");
            crate::testutil::leave_stale_socket(&host);
            relay_stopping_on_its_own(dir, bus_address(&host))
        });
    }

    /// Run a relay whose private bus, at `bus` in `dir`, takes its connection and whose host bus is
    /// at `host_bus`, until it stops on its own, then tear it down. It is waited for first, since a
    /// teardown that came first would end the relay without a word.
    fn relay_stopping_on_its_own(dir: &std::path::Path, host_bus: String) -> std::io::Result<()> {
        let sock = dir.join("bus");
        let _private = std::os::unix::net::UnixListener::bind(&sock)?;
        let relay = NotifyRelay::start_on(sock, Some(host_bus), Default::default());
        let started = Instant::now();
        while !relay
            .handle
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
        {
            if started.elapsed() >= SOCKET_WAIT {
                return Err(std::io::Error::other("the relay did not stop on its own"));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        drop(relay);
        Ok(())
    }

    /// A host bus that refuses the relay stops it with a warning: the app runs without
    /// notifications, and the refusal is not the private bus going away. Read from what the relay
    /// wrote, in a process of its own ([`crate::testutil::run_alone`]), which also bounds it.
    #[test]
    fn a_host_bus_that_refuses_the_relay_is_warned_about() {
        let ran =
            crate::testutil::run_alone(concat!(module_path!(), "::a_relay_whose_host_bus_refuses"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        assert!(
            ran.stderr.contains("the notifications relay stopped")
                && ran.stderr.contains("Connection refused"),
            "a host bus that refuses is left unsaid: {}",
            ran.stderr
        );
    }

    /// The line a host bus address forges in
    /// [`a_host_bus_address_a_relay_stops_on_is_written_out`].
    const FORGED_NOTE: &str = "sbx: note: forged";

    /// A relay whose host bus address names a `tcp` family with a line break in it, which the bus
    /// library quotes as written when it refuses the address, run alone by
    /// [`a_host_bus_address_a_relay_stops_on_is_written_out`]; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone by the test that reads what it wrote"]
    fn a_relay_whose_host_bus_address_breaks_a_line() {
        crate::testutil::when_run_alone(|dir| {
            relay_stopping_on_its_own(
                std::path::Path::new(dir),
                format!("tcp:host=localhost,port=1,family=ipv4\n{FORGED_NOTE}"),
            )
        });
    }

    /// The host bus's address is the environment's (`DBUS_SESSION_BUS_ADDRESS`), and the error a
    /// relay stops on can quote it: the warning writes the error out, so a line break in the
    /// address starts no line that reads as sbx's own.
    #[test]
    fn a_host_bus_address_a_relay_stops_on_is_written_out() {
        let ran = crate::testutil::run_alone(concat!(
            module_path!(),
            "::a_relay_whose_host_bus_address_breaks_a_line"
        ));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        assert!(
            ran.stderr.contains("the notifications relay stopped")
                && ran.stderr.contains(FORGED_NOTE),
            "the relay did not stop on the address it was given: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr.lines().any(|l| l.starts_with(FORGED_NOTE)),
            "a line of the warning reads as sbx's own: {}",
            ran.stderr
        );
    }

    /// One `Notify` as the caged app makes it, answered with the id the relay returns to the cage.
    fn notify(served: &Served, replaces_id: u32) -> u32 {
        notify_as(served, "caged-app", replaces_id, "", HashMap::new())
    }

    /// The same, with the identity fields the cage chooses spelled out: the application name it
    /// claims, the icon it names, and the hints it sends.
    fn notify_as(
        served: &Served,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        hints: HashMap<String, OwnedVariant>,
    ) -> u32 {
        zbus::block_on(served.notify(
            app_name.to_string(),
            replaces_id,
            app_icon.to_string(),
            "summary".to_string(),
            "body".to_string(),
            Vec::new(),
            hints,
            -1,
        ))
        .expect("the recording host accepts every call forwarded to it")
    }

    /// A hint value, as a caged app would send one.
    fn hint(value: &str) -> OwnedVariant {
        zbus::Variant::from(value)
            .try_into()
            .expect("a string is a hint value")
    }

    /// Raise one notification at `served`, a new one or the replacement of `replaces_id`.
    fn raise(served: &Served, replaces_id: u32) -> fdo::Result<u32> {
        let text = |of: &str| of.to_string();
        let (none, hints) = (Vec::new(), HashMap::new());
        let app = text("caged-app");
        let (summary, body) = (text("summary"), text("body"));
        let call = served.notify(app, replaces_id, text(""), summary, body, none, hints, -1);
        zbus::block_on(call)
    }

    /// The cage does not decide how many toasts the desktop shows: past the burst a new one is
    /// refused, one is relayed again when its time has come, and what the cage has on screen can be
    /// replaced and closed meanwhile.
    #[test]
    fn a_flood_of_new_notifications_is_refused_past_the_burst() {
        /// A pace whose burst is spent at `since`.
        fn spent(every: Duration, since: Instant) -> Pacer {
            let mut pace = Pacer::new(1, every, since);
            pace.take(since).unwrap();
            pace
        }

        let host = FakeHost::default();
        let served = served(&host);
        let began = Instant::now();
        let ids: Vec<u32> = (0..100).map_while(|_| raise(&served, 0).ok()).collect();
        let earned = began.elapsed().as_secs() as u32;
        let relayed = ids.len() as u32;
        assert!(
            (RAISED_BURST..=RAISED_BURST + earned).contains(&relayed),
            "{relayed} relayed"
        );

        *locked(&served.raised) = spent(Duration::from_secs(3600), Instant::now());
        for new in [0, 999_999] {
            assert!(
                matches!(raise(&served, new), Err(fdo::Error::LimitsExceeded(_))),
                "a new one, asking to replace {new}"
            );
        }
        assert_eq!(locked(&host.calls).len(), ids.len(), "forwarded nowhere");
        assert!(raise(&served, ids[1]).is_ok());
        zbus::block_on(served.close_notification(ids[0])).unwrap();
        assert_eq!(host.closed(), [ids[0]]);

        *locked(&served.raised) =
            spent(Duration::from_secs(3600), began - Duration::from_secs(3600));
        assert!(raise(&served, 0).is_ok(), "its time has come");
        assert!(raise(&served, 0).is_err());
    }

    /// A notification that replaces one of the cage's own is never refused, since the last of a
    /// series says how it ended: past the burst each waits for its turn.
    #[test]
    fn a_replacement_past_the_burst_waits_for_its_turn() {
        let host = FakeHost::default();
        let served = served(&host);
        let mut id = raise(&served, 0).unwrap();
        let began = Instant::now();
        let more = 3;
        for _ in 0..REPLACED_BURST + more {
            id = raise(&served, id).unwrap();
        }
        let took = began.elapsed();
        assert!(took >= REPLACED_EVERY * (more - 1), "{took:?}");
        assert_eq!(
            locked(&host.calls).len() as u32,
            1 + REPLACED_BURST + more,
            "each reached the daemon"
        );
        assert!(host.replaced()[1..].iter().all(|&id| id != 0));
    }

    /// The cage writes the words of a toast; it does not decide how many reach the host daemon.
    ///
    /// The strings are relayed into a host process that renders them, so an unbounded body costs
    /// host memory outside the cage's cgroup, and a summary long enough pushes every other
    /// notification's text out of the area the user reads. Spoofing a toast is the accepted
    /// residual; displacing the desktop's is not the same thing.
    #[test]
    fn a_relayed_notification_is_cut_to_its_ceilings() {
        let host = FakeHost::default();
        let served = served(&host);
        let long = |n: usize| "x".repeat(n);
        zbus::block_on(
            served.notify(
                "caged-app".to_string(),
                0,
                String::new(),
                long(SUMMARY_MAX * 10),
                long(BODY_MAX * 10),
                (0..ACTIONS_MAX * 2)
                    .flat_map(|n| [n.to_string(), long(SUMMARY_MAX * 2)])
                    .collect(),
                HashMap::new(),
                -1,
            ),
        )
        .expect("the recording host accepts every call forwarded to it");

        let calls = locked(&host.calls);
        let call = calls.first().expect("one call reached the host");
        assert_eq!(call.summary.chars().count(), SUMMARY_MAX);
        assert_eq!(call.body.chars().count(), BODY_MAX);
        assert_eq!(call.actions.len(), ACTIONS_MAX);
        assert!(
            call.actions
                .chunks(2)
                .all(|pair| pair[1].chars().count() == SUMMARY_MAX),
            "an action label is a line of text like a summary, and is cut like one"
        );
    }

    /// An action's id is what the app knows its button by, so it reaches the daemon whole or its
    /// button is not offered at all: one cut to a ceiling would come back in `ActionInvoked` as an
    /// id the app never gave.
    #[test]
    fn an_action_id_crosses_whole_or_not_at_all() {
        let served = served(&FakeHost::default());
        let given = |ids: &[&str]| -> Vec<String> {
            ids.iter()
                .flat_map(|id| [id.to_string(), format!("label of {}", id.len())])
                .collect()
        };
        let (fits, over) = ("i".repeat(SUMMARY_MAX), "i".repeat(SUMMARY_MAX + 1));
        assert_eq!(
            served.relayed_actions(given(&["reply", &over, &fits])),
            given(&["reply", &fits])
        );
        // A list the app sent odd stays as it sent it.
        let odd = vec!["reply".to_string(), "Reply".to_string(), "open".to_string()];
        assert_eq!(served.relayed_actions(odd.clone()), odd);
    }

    /// What of a body's markup reaches the daemon: bold, italic and underline, and the rest as the
    /// characters it is written with. An image in a body names a file the host daemon opens, the
    /// route [`RELAYED_HINTS`] and [`theme_name`] close for the two other places a file can be named.
    #[test]
    fn a_body_names_no_host_file_and_no_link_to_the_daemon() {
        for (body, relayed) in [
            (
                "<b>new</b> <img src=\"/etc/hostname\" alt=\"x\"/>",
                "<b>new</b> &lt;img src=\"/etc/hostname\" alt=\"x\"/>",
            ),
            ("<IMG SRC='/etc/x'>", "&lt;IMG SRC='/etc/x'>"),
            (
                "<a href=\"file:///etc/x\">open</a>",
                "&lt;a href=\"file:///etc/x\">open&lt;/a>",
            ),
            ("<b onclick=x>y</b>", "&lt;b onclick=x>y</b>"),
            ("cut <im", "cut &lt;im"),
            ("<<b>img>", "&lt;<b>img>"),
            ("Vec<String> & 1 < 2", "Vec&lt;String> & 1 &lt; 2"),
            ("<i>a</i> <u>b</u> &lt;c&gt;", "<i>a</i> <u>b</u> &lt;c&gt;"),
        ] {
            let forwarded = |capabilities: Option<Vec<&'static str>>| {
                let host = FakeHost {
                    capabilities,
                    ..FakeHost::default()
                };
                zbus::block_on(served(&host).notify(
                    "app".to_string(),
                    0,
                    String::new(),
                    "summary".to_string(),
                    body.to_string(),
                    Vec::new(),
                    HashMap::new(),
                    -1,
                ))
                .expect("the recording host accepts every call forwarded to it");
                let calls = locked(&host.calls);
                calls[0].body.clone()
            };
            assert_eq!(forwarded(Some(vec!["body", "body-markup"])), relayed);
            // A daemon that does not say is taken to render it.
            assert_eq!(forwarded(None), relayed);
            // One that renders none shows the characters, and an escape would show as itself.
            assert_eq!(forwarded(Some(vec!["body"])), body);
        }
    }

    /// The cage is told of the capabilities that work through the relay, and of no other. Told of
    /// `inline-reply`, an app offers a field to answer in, and what the user writes there reaches
    /// nobody.
    #[test]
    fn a_caged_app_is_told_only_of_what_the_relay_carries() {
        let host = FakeHost {
            capabilities: Some(vec![
                "action-icons",
                "body",
                "body-hyperlinks",
                "body-markup",
                "body-images",
                "icon-static",
                "actions",
                "persistence",
                "inline-reply",
                "sound",
                "x-kde-urls",
                "x-kde-display-appname",
            ]),
            ..FakeHost::default()
        };
        assert_eq!(
            zbus::block_on(served(&host).get_capabilities()).unwrap(),
            [
                "body",
                "body-markup",
                "icon-static",
                "actions",
                "persistence",
                "sound"
            ]
        );
    }

    /// A value already inside its ceiling crosses untouched, so the bound cannot be satisfied by
    /// cutting everything, and a multi-byte character is never cut through.
    #[test]
    fn a_value_within_its_ceiling_is_unchanged_and_the_cut_is_on_a_character() {
        assert_eq!(bounded("short".to_string(), 200), "short");
        assert_eq!(bounded("héllo wörld".to_string(), 200), "héllo wörld");
        assert_eq!(bounded("héllo".to_string(), 2), "hé");
        assert_eq!(bounded(String::new(), 0), "");
    }

    #[test]
    fn notify_does_not_forward_a_replaces_id_the_relay_never_handed_out() {
        let host = FakeHost::default();
        let served = served(&host);

        // A host-wide id the cage names without ever having been given it: on the real bus this
        // overwrites whatever app owns it, sbx's own refusal toasts included.
        let mine = notify(&served, 4242);
        assert_eq!(
            host.replaced(),
            vec![0],
            "a `replaces_id` the relay never handed out must reach the host daemon as the spec's \
             no-replacement sentinel, not as the cage spelled it"
        );

        // What the guard must still permit: the cage revising its own notification in place.
        notify(&served, mine);
        assert_eq!(
            host.replaced(),
            vec![0, mine],
            "an id this relay returned is the cage's own and is forwarded verbatim"
        );
    }

    #[test]
    fn close_notification_is_dropped_for_an_id_the_relay_never_handed_out() {
        let host = FakeHost::default();
        let served = served(&host);
        let mine = notify(&served, 0);

        // Answered `Ok` — an app closing a notification the host already expired must not start
        // seeing failures — but nothing reaches the daemon.
        zbus::block_on(served.close_notification(mine + 1))
            .expect("closing an id the cage does not own is a no-op, not an error");
        assert!(
            host.closed().is_empty(),
            "a `CloseNotification` for an id the relay never handed out must not reach the host \
             daemon: got {:?}",
            host.closed()
        );

        zbus::block_on(served.close_notification(mine))
            .expect("closing the cage's own notification forwards cleanly");
        assert_eq!(
            host.closed(),
            vec![mine],
            "the cage dismissing its own notification is still forwarded"
        );
    }

    /// An id is the cage's at the daemon that gave it and at no other: once another has taken the
    /// name over, the same number is somebody else's notification, which the cage can neither
    /// replace, close nor follow. What that daemon gives the cage in turn is the cage's again.
    #[test]
    fn an_id_is_the_cages_only_at_the_daemon_that_gave_it() {
        let host = FakeHost::default();
        let [last, now] = [":1.7", ":1.9"].map(|name| Some(name.to_string()));
        *locked(&host.daemon) = last.clone();
        let served = served(&host);
        let first = notify(&served, 0);
        let second = notify(&served, 0);
        assert!(served.ours.owns(first, &last));

        *locked(&host.daemon) = now.clone();
        zbus::block_on(served.close_notification(first)).expect("no failure for the app");
        assert_eq!(host.closed(), Vec::<u32>::new(), "no close reaches it");
        for id in [first, second] {
            assert!(!served.ours.owns(id, &now), "nor does its signal cross");
            assert!(!served.ours.closing(id, &now), "nor its close");
        }

        let third = notify(&served, first);
        assert_eq!(host.replaced(), vec![0, 0, 0], "a replacement is a new one");
        assert!(!served.ours.holds(second), "the last daemon's are let go");
        assert!(served.ours.owns(third, &now) && !served.ours.owns(third, &last));
        assert_eq!(notify(&served, third), third + 1);
        assert_eq!(host.replaced(), vec![0, 0, 0, third]);
        zbus::block_on(served.close_notification(third)).expect("closed");
        assert_eq!(host.closed(), vec![third]);

        // No daemon to be named is not the last one.
        *locked(&host.daemon) = None;
        zbus::block_on(served.close_notification(third)).expect("no failure for the app");
        assert_eq!(host.closed(), vec![third]);
    }

    #[test]
    fn owned_ids_admits_only_the_ids_the_relay_handed_out() {
        let ours = OwnedIds::default();
        ours.record(7, None);

        // What the guard must permit: the cage replacing and closing its own notification.
        assert!(
            ours.owns(7, &None),
            "an id this relay returned is the cage's own"
        );

        // What it must refuse: a host-wide id the cage never obtained from us — `replaces_id` on one
        // of these overwrites another app's notification in place, sbx's own refusal toasts included.
        assert!(
            !ours.owns(8, &None),
            "an id the relay never returned is not the cage's"
        );
        assert!(
            !ours.owns(0, &None),
            "0 is the no-replacement sentinel, never an id"
        );

        // Once the host reports it closed the id names nothing, and may be recycled for someone else.
        assert!(
            ours.closing(7, &None),
            "the cage's own notification closing"
        );
        assert!(!ours.owns(7, &None), "a closed id is no longer the cage's");
    }

    /// A host signal crosses into the cage only for a notification the cage itself raised.
    ///
    /// The host daemon's `ActionInvoked` and `NotificationClosed` fire for every application on the
    /// user's desktop, and re-emitting both onto the private bus unfiltered would be a broadcast
    /// any process in the cage can subscribe to. What that would carry is small but real: whether a
    /// human dismissed a toast or let it expire (a presence-and-attention oracle, answered for
    /// sbx's own refusal toasts as much as for anyone's), other applications' action keys, and an
    /// id stream whose deltas count how many notifications the rest of the desktop raises. The set
    /// that already decides `replaces_id` is the filter, and it costs the cage nothing it is
    /// entitled to: its own click-to-focus and action buttons are precisely the ids it owns.
    ///
    /// The close rule is the one with an order inside it — ownership has to be read *before* the id
    /// is dropped, or the cage never learns that its own notification was dismissed.
    #[test]
    fn a_host_signal_crosses_into_the_cage_only_for_a_notification_the_cage_raised() {
        let ours = OwnedIds::default();
        ours.record(FIRST_ID, None);

        // `ActionInvoked`: the cage's own button click crosses back; another application's does not.
        assert!(ours.owns(FIRST_ID, &None), "the cage's own notification");
        assert!(
            !ours.owns(FIRST_ID + 1, &None),
            "a button clicked on another application's notification is not the cage's business"
        );

        // `NotificationClosed`: a foreign close is dropped, and the cage's own crosses back.
        assert!(
            !ours.closing(FIRST_ID + 1, &None),
            "the desktop closing someone else's notification must not reach the cage"
        );
        assert!(
            ours.closing(FIRST_ID, &None),
            "the cage must still learn that its own notification was dismissed"
        );
        // And once only: the id now names nothing and the host may recycle it for another app.
        assert!(
            !ours.closing(FIRST_ID, &None),
            "a closed id is no longer the cage's"
        );
        assert!(
            !ours.owns(FIRST_ID, &None),
            "nor may it be replaced afterwards"
        );
    }

    /// The application name a relayed toast is announced under is written by the supervisor first.
    ///
    /// `app_name` is the one line of a notification a desktop shows whole and attributes to a
    /// sender, and sbx raises its own refusal toasts on this same daemon under `sbx · <session>`,
    /// with a body that ends "· allow it: sbx net allow <host>". Forwarded verbatim, a caged agent
    /// could reproduce that line exactly and ask the user, in the supervisor's voice, to widen the
    /// network policy for a host it picked. The cage still names itself — that is what the line is
    /// for — but only after a marker it cannot get in front of.
    #[test]
    fn notify_announces_a_relayed_toast_under_a_name_the_cage_cannot_write_the_front_of() {
        let host = FakeHost::default();
        let served = served(&host);

        notify_as(&served, "Slack", 0, "", HashMap::new());
        // sbx's own line, spelled by the cage exactly as `notify_sink` composes it.
        notify_as(&served, "sbx · kiro@ops-cli[4242]", 0, "", HashMap::new());
        notify_as(&served, "", 0, "", HashMap::new());

        let calls = locked(&host.calls);
        let announced: Vec<&str> = calls.iter().map(|c| c.app_name.as_str()).collect();
        assert_eq!(
            announced,
            vec![
                "sandboxed · Slack",
                "sandboxed · sbx · kiro@ops-cli[4242]",
                "sandboxed"
            ],
            "every relayed name is the supervisor's marker followed by the cage's own"
        );
        for name in announced {
            assert!(
                !name.starts_with("sbx"),
                "no relayed toast may occupy the line sbx's own announcements use: {name}"
            );
        }
    }

    /// A relayed toast names no host file for the daemon to open.
    ///
    /// The daemon resolves `app_icon` and the `image-path`/`sound-file` hints **itself**, host-side,
    /// in its own process — the cage needs no access to the file it names. Forwarded verbatim they
    /// let a caged agent point a host process at a host path of its choosing, sbx's own mark under
    /// the data directory included, which is what would make a forged refusal toast look right. A
    /// bare theme name is kept (it resolves against the user's own theme and reaches nothing the
    /// cage chose), and hints that carry an image rather than a path to one are left alone.
    #[test]
    fn notify_forwards_no_host_path_for_the_daemon_to_open() {
        let host = FakeHost::default();
        let served = served(&host);

        let mut hints = HashMap::new();
        hints.insert(
            "image-path".to_string(),
            hint("/home/user/.local/share/sbx/sbx.png"),
        );
        hints.insert("image_path".to_string(), hint("/etc/hostname"));
        hints.insert("sound-file".to_string(), hint("/home/user/secret.wav"));
        hints.insert("sound-name".to_string(), hint("../../home/user/secret"));
        hints.insert("action-icons".to_string(), OwnedVariant::from(true));
        hints.insert("category".to_string(), hint("device.error"));
        notify_as(
            &served,
            "Slack",
            0,
            "/home/user/.local/share/sbx/sbx.png",
            hints,
        );
        // A theme name is not a path, and is what `app_icon` and `sound-name` are for.
        let bell = HashMap::from([("sound-name".to_string(), hint("bell"))]);
        notify_as(&served, "Slack", 0, "dialog-warning", bell);

        let calls = locked(&host.calls);
        assert_eq!(
            calls[0].app_icon, "",
            "an `app_icon` naming a host file must not reach the daemon, which opens the path in \
             its own process"
        );
        let mut forwarded: Vec<&str> = calls[0].hints.keys().map(String::as_str).collect();
        forwarded.sort_unstable();
        assert_eq!(
            forwarded,
            vec!["category"],
            "every hint naming a file the daemon opens must be dropped, and nothing else"
        );
        assert_eq!(
            calls[1].app_icon, "dialog-warning",
            "a bare theme name resolves against the user's own theme and is still forwarded"
        );
        assert!(calls[1].hints.contains_key("sound-name"));
    }

    /// A relayed toast names no host application for the daemon to render it as, and no other name
    /// for its sender than the one the supervisor wrote.
    ///
    /// A daemon handed a `desktop-entry` hint looks the entry up among the host's installed
    /// applications and draws the notification under that application's name and icon, ahead of the
    /// `app_name` and `app_icon` it was called with; KDE's takes the name to show straight from
    /// `x-kde-display-appname`. Forwarded verbatim either would give the cage back the line
    /// `relayed_app_name` exists to own — the head a forged refusal toast needs. A daemon's own hints
    /// are for it to add, so the last one here is one no daemon reads.
    #[test]
    fn notify_forwards_no_desktop_entry_for_the_daemon_to_resolve() {
        let host = FakeHost::default();
        let served = served(&host);

        let mut hints = HashMap::new();
        hints.insert("desktop-entry".to_string(), hint("org.gnome.Settings"));
        hints.insert("desktop_entry".to_string(), hint("org.gnome.Settings"));
        hints.insert(
            "x-gnome-desktop-entry".to_string(),
            hint("org.gnome.Settings"),
        );
        hints.insert("x-kde-display-appname".to_string(), hint("sbx"));
        hints.insert("x-kde-origin-name".to_string(), hint("sbx"));
        hints.insert("x-some-daemon-name".to_string(), hint("sbx"));
        hints.insert("category".to_string(), hint("device.error"));
        notify_as(&served, "", 0, "", hints);

        let calls = locked(&host.calls);
        let mut forwarded: Vec<&str> = calls[0].hints.keys().map(String::as_str).collect();
        forwarded.sort_unstable();
        assert_eq!(
            forwarded,
            vec!["category"],
            "every hint naming the application the daemon renders the toast as must be dropped, and \
             nothing else"
        );
        assert!(
            calls[0].app_name.starts_with(RELAYED_BY),
            "the application name the daemon shows stays the supervisor's to write"
        );
    }

    /// A caged app cannot ask the desktop for more insistence than sbx asks for itself.
    ///
    /// Two fields say "keep this on screen until a person clicks it": `urgency = critical` and
    /// `expire_timeout = 0`. `notify_sink` sends neither for sbx's own announcements, and writes
    /// the reason — a toast that has to be dismissed by hand, repeated, is what makes a person turn
    /// notifications off. Crossing verbatim, either would let a cage pin a toast on the host's
    /// screen and repeat it.
    #[test]
    fn a_relayed_notification_cannot_outrank_sbxs_own() {
        let host = FakeHost::default();
        let served = served(&host);

        let urgency = |level: u8| -> HashMap<String, OwnedVariant> {
            let mut h = HashMap::new();
            h.insert(
                "urgency".to_string(),
                zbus::Variant::from(level)
                    .try_into()
                    .expect("a byte is a hint value"),
            );
            h
        };
        // Critical is dropped; normal crosses untouched, so the cap is a ceiling and not a purge.
        notify_as(&served, "Slack", 0, "", urgency(2));
        notify_as(&served, "Slack", 0, "", urgency(1));
        // A value of another type is no urgency to trust a daemon's reading of, and is dropped.
        let mut typed = HashMap::new();
        typed.insert("urgency".to_string(), hint("critical"));
        notify_as(&served, "Slack", 0, "", typed);

        let calls = locked(&host.calls);
        assert!(
            !calls[0].hints.contains_key("urgency"),
            "a critical urgency must not reach the host daemon: {:?}",
            calls[0].hints
        );
        assert!(
            calls[1].hints.contains_key("urgency"),
            "a normal urgency is an ordinary notification and still crosses"
        );
        assert!(
            !calls[2].hints.contains_key("urgency"),
            "an urgency of another type crosses only if a daemon could not read it as critical"
        );
        drop(calls);

        // `0` is the specification's "never expires", and becomes the daemon's own default, as a
        // lifetime past the ceiling does. A finite one the app chose is the ordinary case, and goes
        // through.
        for (asked, relayed) in [
            (0, -1),
            (-1, -1),
            (5000, 5000),
            (EXPIRY_MAX, EXPIRY_MAX),
            (EXPIRY_MAX + 1, -1),
            (i32::MAX, -1),
        ] {
            let text = |of: &str| of.to_string();
            zbus::block_on(served.notify(
                text("Slack"),
                0,
                text(""),
                text("summary"),
                text("body"),
                Vec::new(),
                HashMap::new(),
                asked,
            ))
            .expect("the recording host accepts the call");
            let calls = locked(&host.calls);
            let call = calls.last().expect("a forwarded call");
            assert_eq!(call.expire_timeout, relayed, "{asked}");
        }
    }

    /// The identity fields are bounded like every other field the cage chooses.
    ///
    /// The daemon gives the sending application a line of its own and shows it whole, and a name a
    /// cage sends is as much its own text as a summary, a body or an action label is. The witnesses
    /// are the shapes a real notification carries, which must pass through unchanged.
    #[test]
    fn a_cage_chosen_app_name_and_icon_are_bounded_like_the_rest() {
        let host = FakeHost::default();
        let served = served(&host);
        let relays = |name: &str, icon: &str| {
            notify_as(&served, name, 0, icon, HashMap::new());
            let calls = locked(&host.calls);
            let call = calls.last().expect("a forwarded call");
            (call.app_name.clone(), call.app_icon.clone())
        };
        let long = |letter: &str| letter.repeat(APP_IDENTITY_MAX * 4);
        let (name, icon) = relays(&long("n"), &long("i"));
        assert_eq!(name.chars().count(), APP_IDENTITY_MAX);
        assert!(
            name.starts_with(RELAYED_BY) && name.ends_with('n'),
            "and the supervisor's own prefix survives the cut: {name}"
        );
        assert_eq!(icon, "i".repeat(APP_IDENTITY_MAX));

        for (name, icon) in [("Claude", "dialog-information"), ("", "")] {
            let whole = (relayed_app_name(name), icon.to_string());
            assert_eq!(relays(name, icon), whole, "an ordinary call is untouched");
        }
    }

    /// An image crosses when it holds the pixels it says, and its hint alone is dropped otherwise:
    /// the notification still does. The last row may lack the padding of the others, which is how
    /// an image library hands one over.
    #[test]
    fn an_image_that_does_not_hold_its_own_pixels_does_not_cross() {
        let crosses = |image: (i32, i32, i32, bool, i32, i32, Vec<u8>)| {
            let host = FakeHost::default();
            let hint = zbus::Variant::from(image).try_to_owned().unwrap();
            let hints = HashMap::from([("image-data".to_string(), hint)]);
            notify_as(&served(&host), "app", 0, "", hints);
            let calls = locked(&host.calls);
            calls.last().expect("a forwarded call").hints.len() == 1
        };
        let of = |bytes: usize| vec![0u8; bytes];
        for (image, what) in [
            ((2, 3, 8, true, 8, 4, of(24)), "with alpha"),
            ((2, 3, 6, false, 8, 3, of(18)), "without alpha"),
            (
                (2, 3, 8, false, 8, 3, of(22)),
                "a last row without its padding",
            ),
            ((2, 3, 8, false, 8, 3, of(24)), "every row with its padding"),
        ] {
            assert!(crosses(image), "{what}");
        }
        for (image, what) in [
            ((2, 3, 8, false, 8, 3, of(21)), "a byte short"),
            ((2, 3, 7, true, 8, 4, of(24)), "rows that overlap"),
            ((0, 3, 8, true, 8, 4, of(24)), "no width"),
            ((2, 0, 8, true, 8, 4, of(24)), "no height"),
            ((-2, 3, 8, true, 8, 4, of(24)), "a negative width"),
            ((2, -3, 8, true, 8, 4, of(24)), "a negative height"),
            ((2, 3, -8, true, 8, 4, of(24)), "a negative stride"),
            ((2, 3, 16, true, 16, 4, of(48)), "another depth"),
            ((2, 3, 8, true, 8, 3, of(24)), "alpha without its channel"),
            (
                (2, 3, 8, false, 8, 4, of(24)),
                "a fourth channel without alpha",
            ),
            ((i32::MAX, i32::MAX, i32::MAX, false, 8, 3, of(24)), "huge"),
            (
                (1, i32::MAX, i32::MAX, false, 8, 3, of(24)),
                "rows that only together are huge",
            ),
        ] {
            assert!(!crosses(image), "{what}");
        }
    }

    /// A hint's text is the cage's like an identity field is, and is held to the same: one line, of
    /// a bounded length, cut after what is redacted from it.
    #[test]
    fn a_hints_text_is_one_bounded_line() {
        let host = FakeHost::default();
        let relay = served_with_needle(&host, "gh_token", "ghp-abcdefghij");
        for (sent, relayed) in [
            ("im.received".to_string(), "im.received".to_string()),
            ("im\nFAKE".to_string(), "im FAKE".to_string()),
            (
                "c".repeat(APP_IDENTITY_MAX * 4),
                "c".repeat(APP_IDENTITY_MAX),
            ),
            (
                "c".repeat(APP_IDENTITY_MAX - 3) + "ghp-abcdefghij",
                "c".repeat(APP_IDENTITY_MAX - 3) + "${g",
            ),
        ] {
            let hint = zbus::Variant::from(sent).try_to_owned().unwrap();
            let hints = HashMap::from([("category".to_string(), hint)]);
            notify_as(&relay, "app", 0, "", hints);
            let calls = locked(&host.calls);
            let call = calls.last().expect("a forwarded call");
            let crossed = call.hints["category"].downcast_ref::<&str>().unwrap();
            assert_eq!(crossed, relayed);
        }
    }

    /// The arguments of a `Notify` as a caged app sends one, with one byte-array hint of
    /// `hint_bytes` bytes, the shape an `image-data` icon has.
    type NotifyCallArgs = (
        &'static str,
        u32,
        &'static str,
        &'static str,
        &'static str,
        Vec<&'static str>,
        HashMap<&'static str, zbus::Variant<'static>>,
        i32,
    );

    fn notify_args(hint_bytes: usize) -> NotifyCallArgs {
        let mut hints = HashMap::new();
        hints.insert("x-blob", zbus::Variant::from(vec![0u8; hint_bytes]));
        ("caged-app", 0, "", "summary", "body", Vec::new(), hints, -1)
    }

    /// A `Notify` from `app`, answered.
    async fn call_notify(app: &zbus::Connection, hint_bytes: usize) -> zbus::Result<Message> {
        let args = notify_args(hint_bytes);
        app.call_method(Some(IFACE), OBJECT, Some(IFACE), "Notify", &args)
            .await
    }

    fn notify_message(hint_bytes: usize) -> Message {
        Message::method_call(OBJECT, "Notify")
            .destination(IFACE)
            .interface(IFACE)
            .build(&notify_args(hint_bytes))
            .expect("a well-formed call")
    }

    /// A call is weighed whole: one whose single hint already carries the ceiling is refused, and
    /// one well inside it is not. The weighing happens on the bytes the bus delivered, so no hint
    /// name and no number of hints moves a call under it.
    #[test]
    fn a_call_is_weighed_whole_before_any_of_it_is_decoded() {
        assert!(matches!(
            within_call_ceiling(&notify_message(CALL_MESSAGE_MAX)),
            Err(fdo::Error::LimitsExceeded(_))
        ));
        assert!(within_call_ceiling(&notify_message(CALL_MESSAGE_MAX - 4096)).is_ok());
    }

    /// The tree a client walks from `/` leads to the notifications object, the object advertises
    /// what it answers and not the method it refuses, and no other path is answered.
    #[test]
    fn introspection_leads_from_the_root_to_the_object_and_nowhere_else() {
        for (path, child) in [
            ("/", "org"),
            ("/org", "freedesktop"),
            ("/org/freedesktop", "Notifications"),
        ] {
            let doc = introspection(path).expect("a parent of the object");
            assert!(
                doc.contains(&format!("<node name=\"{child}\"/>")),
                "{path}: {doc}"
            );
        }
        let object = introspection(OBJECT).expect("the object itself");
        assert!(object.contains("<method name=\"Notify\">"), "{object}");
        for signal in ["ActivationToken", "ActionInvoked", "NotificationClosed"] {
            assert!(
                object.contains(&format!("<signal name=\"{signal}\">")),
                "{object}"
            );
        }
        assert!(
            !object.contains("GetMachineId"),
            "a refused method is not advertised: {object}"
        );
        for path in ["/or", "/nowhere", "/org/freedesktop/Notifications/x"] {
            assert_eq!(introspection(path), None, "{path}");
        }
    }

    /// A host notifications daemon on the bus at `address` that counts every `Notify` as it
    /// arrives, and answers it with an id or, `stalled`, never at all.
    struct FakeDaemon {
        seen: Arc<std::sync::atomic::AtomicUsize>,
        stalled: bool,
        /// The id each `Notify` replaces, and each `CloseNotification`, in order.
        told: Mutex<Vec<(&'static str, u32)>>,
    }

    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl FakeDaemon {
        #[allow(clippy::too_many_arguments)]
        async fn notify(
            &self,
            _app_name: String,
            replaces_id: u32,
            _app_icon: String,
            _summary: String,
            _body: String,
            _actions: Vec<String>,
            _hints: HashMap<String, OwnedVariant>,
            _expire_timeout: i32,
        ) -> u32 {
            locked(&self.told).push(("replaces", replaces_id));
            let earlier = self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.stalled {
                std::future::pending::<()>().await;
            }
            // A daemon's ids count up, so each notification can be told from the one before it.
            FIRST_ID + earlier as u32
        }

        async fn close_notification(&self, id: u32) {
            locked(&self.told).push(("closes", id));
        }

        /// What a real daemon answers first, and what the relay asks at startup to tell a host with
        /// a daemon from one without.
        async fn get_server_information(&self) -> (String, String, String, String) {
            (
                "fake".to_string(),
                "sbx-tests".to_string(),
                "0".to_string(),
                "1.2".to_string(),
            )
        }
    }

    async fn serve_daemon(
        address: &str,
        seen: &Arc<std::sync::atomic::AtomicUsize>,
        stalled: bool,
    ) -> zbus::Connection {
        let daemon = FakeDaemon {
            seen: Arc::clone(seen),
            stalled,
            told: Mutex::default(),
        };
        connection::Builder::address(address)
            .name(IFACE)
            .serve_at(OBJECT, daemon)
            .build()
            .await
            .expect("the fake daemon owns the name")
    }

    /// [`serve_daemon`], from outside any task.
    fn fake_daemon(
        address: &str,
        seen: &Arc<std::sync::atomic::AtomicUsize>,
        stalled: bool,
    ) -> zbus::Connection {
        zbus::block_on(serve_daemon(address, seen, stalled))
    }

    /// A caged app's connection to the private bus at `sock`, once the relay owns the
    /// notifications name there.
    async fn cage_app(sock: &std::path::Path) -> zbus::Connection {
        let started = Instant::now();
        let app = connection::Builder::address(bus_address(sock).as_str())
            .build()
            .await
            .expect("the private bus accepts the app");
        let bus = fdo::DBusProxy::new(&app).await.expect("the bus answers");
        let name = zbus::names::BusName::try_from(IFACE).expect("a bus name");
        while !bus.name_has_owner(name.clone()).await.unwrap_or(false) {
            assert!(
                started.elapsed() < SOCKET_WAIT,
                "the relay never took the notifications name"
            );
            async_io::Timer::after(POLL_INTERVAL).await;
        }
        app
    }

    /// The relay serves a cage's calls one at a time, and its teardown does not wait on the one in
    /// flight.
    ///
    /// zbus's own object server took every call the cage sent, up to 64 queued and as many in
    /// flight as the cage cared to send, each decoded and held in the supervisor while the host
    /// daemon took its time; a cage could hold gigabytes of the host's memory that way. Here the
    /// host daemon never answers, so what the relay does with the calls behind the first is the
    /// whole of what is measured: it must not forward a second one while the first waits. Driven
    /// end to end, through the relay's own startup and the private bus's real configuration.
    ///
    /// The same run checks that the relay does not hand the cage the host's machine id, which the
    /// object server's `Peer` interface read from the host's `/etc/machine-id` and answered with.
    #[test]
    fn the_relay_serves_one_call_at_a_time_and_its_teardown_does_not_wait_on_it() {
        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let (Some(_host_bus), Some(_private_bus)) = (test_bus(&host), test_bus(&sock)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _daemon = fake_daemon(&host_address, &seen, true);
        let relay = NotifyRelay::start_on(sock.clone(), Some(host_address), Default::default());

        zbus::block_on(async {
            let app = cage_app(&sock).await;
            let asked = app
                .call_method(Some(IFACE), OBJECT, Some(PEER), "GetMachineId", &())
                .await
                .expect_err("the relay must not answer with the machine id of the host it runs on");
            assert!(
                asked
                    .to_string()
                    .starts_with("org.freedesktop.DBus.Error.UnknownMethod"),
                "{asked}"
            );

            for _ in 0..8 {
                app.send(&notify_message(64))
                    .await
                    .expect("the call is sent");
            }
            let started = Instant::now();
            while seen.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                assert!(
                    started.elapsed() < SOCKET_WAIT,
                    "no call ever reached the host daemon"
                );
                async_io::Timer::after(POLL_INTERVAL).await;
            }
            async_io::Timer::after(Duration::from_millis(500)).await;
        });
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a call waiting on the host daemon must hold the ones behind it in the queue, not in \
             flight beside it"
        );

        // Dropped on a thread of its own and waited for under a bound, so a teardown that waits on
        // the call fails the test rather than hanging it.
        let (torn_down, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(relay);
            let _ = torn_down.send(());
        });
        done.recv_timeout(HOST_CALL_DEADLINE / 2)
            .expect("the teardown waited on a call the host daemon never answered");
    }

    /// The host's bus going while the cage runs leaves the app without notifications, which is an
    /// error of the relay's and not its end: the caller warns of one.
    #[test]
    fn a_host_bus_that_goes_stops_the_relay_on_an_error() {
        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let (Some(host_bus), Some(_private_bus)) = (test_bus(&host), test_bus(&sock)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let (_shutdown, asked) = async_channel::bounded::<()>(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let (private, address) = (sock.clone(), bus_address(&host));
        std::thread::spawn(move || {
            let ended = zbus::block_on(run(private, Some(address), asked, Default::default()));
            let _ = tx.send(ended.map_err(|e| e.to_string()));
        });
        let _app = zbus::block_on(cage_app(&sock));
        assert!(
            rx.try_recv().is_err(),
            "the relay serves while both buses do"
        );
        drop(host_bus);
        let ended = rx.recv_timeout(SOCKET_WAIT).expect("the relay stops");
        let why = ended.expect_err("a bus that went is said");
        assert!(!ended_with_the_cage(&why), "{why}");
    }

    /// A call over the relay's ceiling is answered `LimitsExceeded` and forwarded nowhere, while an
    /// ordinary one beside it is answered with the host's id. One past the private bus's own
    /// ceiling never reaches the relay at all: the in-cage daemon drops the app that sent it.
    #[test]
    fn a_call_over_the_ceiling_is_refused_whole_and_forwarded_nowhere() {
        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let (Some(_host_bus), Some(_private_bus)) = (test_bus(&host), test_bus(&sock)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _daemon = fake_daemon(&host_address, &seen, false);
        let _relay = NotifyRelay::start_on(sock.clone(), Some(host_address), Default::default());

        zbus::block_on(async {
            let app = cage_app(&sock).await;

            let id: u32 = call_notify(&app, 64)
                .await
                .expect("an ordinary call is forwarded")
                .body()
                .deserialize()
                .expect("an id");
            assert_eq!(id, FIRST_ID);

            let refused = call_notify(&app, CALL_MESSAGE_MAX)
                .await
                .expect_err("a call over the ceiling must be refused");
            assert!(
                refused
                    .to_string()
                    .starts_with("org.freedesktop.DBus.Error.LimitsExceeded"),
                "{refused}"
            );
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);

            let dropped = call_notify(&app, super::super::portal::BUS_MESSAGE_MAX)
                .await
                .expect_err("a message over the bus's own ceiling must not be delivered");
            // Dropped by the daemon, which closes the app's connection, rather than refused by the
            // relay with a reply: the relay never saw it.
            assert!(
                matches!(dropped, zbus::Error::InputOutput(_)),
                "{dropped:?}"
            );
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    /// A daemon that takes the notifications name over while the cage runs counts from the start,
    /// so the ids the cage holds are those of other applications there. Driven through the relay's
    /// own startup and two daemons in turn: the new one is told of no close, and of a replacement
    /// as a new notification, and its signal for the number the cage held does not cross, while the
    /// one for what it gave the cage does.
    #[test]
    fn a_daemon_that_takes_over_owes_the_cage_nothing_of_the_last_ones_ids() {
        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let (Some(_host_bus), Some(_private_bus)) = (test_bus(&host), test_bus(&sock)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        let count = || Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last = fake_daemon(&host_address, &count(), false);
        let _relay =
            NotifyRelay::start_on(sock.clone(), Some(host_address.clone()), Default::default());

        zbus::block_on(async {
            let app = cage_app(&sock).await;
            let rule = MatchRule::builder().msg_type(Type::Signal).interface(IFACE);
            let rule = rule.build().expect("a well-formed rule");
            let signals = MessageStream::for_match_rule(rule, &app, None).await;
            let mut signals = signals.expect("the cage subscribes");
            let raised = async |from: &zbus::Connection, replaces: u32| -> u32 {
                let (name, _, icon, summary, body, actions, hints, expiry) = notify_args(64);
                let args = (name, replaces, icon, summary, body, actions, hints, expiry);
                let raised = from.call_method(Some(IFACE), OBJECT, Some(IFACE), "Notify", &args);
                let raised = raised.await.expect("an answer");
                raised.body().deserialize().expect("an id")
            };
            let held = raised(&app, 0).await;

            let other = connection::Builder::address(host_address.as_str());
            let other = other.build().await.expect("another application");
            let bus = fdo::DBusProxy::new(&other).await.expect("the bus answers");
            let name = zbus::names::BusName::try_from(IFACE).expect("a bus name");
            last.close().await.expect("the last daemon goes");
            let started = Instant::now();
            while bus.name_has_owner(name.clone()).await.unwrap_or(true) {
                assert!(started.elapsed() < SOCKET_WAIT, "the name is never freed");
                async_io::Timer::after(POLL_INTERVAL).await;
            }
            let now = serve_daemon(&host_address, &count(), false).await;
            assert_eq!(raised(&other, 0).await, held, "the count begins again");

            // A click as a daemon tells it: the token, the action, then the close.
            let clicked = async |id: u32| {
                let (token, action, closed) = ((id, "t"), (id, "x"), (id, 2_u32));
                let on = None::<&str>;
                let told = now.emit_signal(on, OBJECT, IFACE, "ActivationToken", &token);
                told.await.expect("the daemon emits");
                let told = now.emit_signal(on, OBJECT, IFACE, "ActionInvoked", &action);
                told.await.expect("the daemon emits");
                let told = now.emit_signal(on, OBJECT, IFACE, "NotificationClosed", &closed);
                told.await.expect("the daemon emits");
            };
            let closes = async |id: u32| {
                app.call_method(Some(IFACE), OBJECT, Some(IFACE), "CloseNotification", &id)
                    .await
                    .expect("no failure for the app");
            };
            closes(held).await;
            // The set still holds the last daemon's id here, and lets it go at the next answer.
            clicked(held).await;
            let given = raised(&app, held).await;
            assert_ne!(given, held);
            let given = raised(&app, given).await;
            closes(given).await;
            clicked(given).await;

            for member in ["ActivationToken", "ActionInvoked", "NotificationClosed"] {
                let crossed = next_signal(&mut signals).await;
                assert_eq!(crossed.header().member().unwrap().as_str(), member);
                let body = crossed.body();
                let id: u32 = match member {
                    "NotificationClosed" => body.deserialize::<(u32, u32)>().unwrap().0,
                    _ => body.deserialize::<(u32, String)>().unwrap().0,
                };
                assert_eq!(id, given, "another application's {member} does not cross");
            }
            let daemon = now.object_server().interface::<_, FakeDaemon>(OBJECT).await;
            let daemon = daemon.expect("the daemon's own object");
            let told = locked(&daemon.get().await.told).clone();
            let own = [("replaces", given - 1), ("closes", given)];
            assert_eq!(told[..2], [("replaces", 0), ("replaces", 0)]);
            assert_eq!(
                told[2..],
                own,
                "the cage's own are still replaced and closed"
            );
        });
    }

    /// The next signal the cage receives, failing the test when none arrives in time.
    async fn next_signal(signals: &mut MessageStream) -> Message {
        futures_util::select! {
            m = signals.next().fuse() => m.expect("a signal").expect("a message"),
            _ = FutureExt::fuse(async_io::Timer::after(SOCKET_WAIT)) => {
                panic!("no signal reached the cage")
            }
        }
    }

    /// The daemon's signals for a notification the cage raised reach the cage with the id, the
    /// token, the action key and the reason the daemon sent, and in the order it sent them, driven
    /// end to end through the relay's own startup. Its probe finds the daemon, so this is the path
    /// every host with one takes.
    ///
    /// A click on an action is `ActivationToken`, `ActionInvoked` then `NotificationClosed`. The
    /// app brings its window forward with the token as it handles the action, and a client waiting on
    /// its notification stops listening at the close, so an action delivered after it is lost. The
    /// signals are emitted back to back, faster than the relay passes them on, so those of a click
    /// are waiting at once: a relay that reads them from two streams hands over either first.
    #[test]
    fn a_daemons_signals_for_the_cages_own_notification_reach_the_cage() {
        const PAIRS: u32 = RAISED_BURST;
        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let (Some(_host_bus), Some(_private_bus)) = (test_bus(&host), test_bus(&sock)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let daemon = fake_daemon(&host_address, &seen, false);
        let _relay = NotifyRelay::start_on(sock.clone(), Some(host_address), Default::default());

        zbus::block_on(async {
            let app = cage_app(&sock).await;
            let rule = MatchRule::builder()
                .msg_type(Type::Signal)
                .interface(IFACE)
                .build()
                .expect("a well-formed rule");
            let mut signals = MessageStream::for_match_rule(rule, &app, None)
                .await
                .expect("the cage subscribes");
            let mut ids = Vec::new();
            for n in 0..PAIRS {
                let reply = call_notify(&app, 64).await.expect("the relay answers");
                let id: u32 = reply.body().deserialize().expect("an id");
                assert_eq!(id, FIRST_ID + n);
                ids.push(id);
            }

            // Signals about a notification the cage never raised are another application's: each of
            // them, passed on, would be the first the cage reads.
            let foreign = FIRST_ID + PAIRS;
            for (member, text) in [("ActivationToken", "foreign"), ("ActionInvoked", "default")] {
                daemon
                    .emit_signal(None::<&str>, OBJECT, IFACE, member, &(foreign, text))
                    .await
                    .expect("the daemon emits");
            }
            let closed = &(foreign, 2u32);
            daemon
                .emit_signal(None::<&str>, OBJECT, IFACE, "NotificationClosed", closed)
                .await
                .expect("the daemon emits");
            for &id in &ids {
                daemon
                    .emit_signal(
                        None::<&str>,
                        OBJECT,
                        IFACE,
                        "ActivationToken",
                        &(id, format!("token-{id}")),
                    )
                    .await
                    .expect("the daemon emits");
                daemon
                    .emit_signal(
                        None::<&str>,
                        OBJECT,
                        IFACE,
                        "ActionInvoked",
                        &(id, "default"),
                    )
                    .await
                    .expect("the daemon emits");
                daemon
                    .emit_signal(
                        None::<&str>,
                        OBJECT,
                        IFACE,
                        "NotificationClosed",
                        &(id, 2u32),
                    )
                    .await
                    .expect("the daemon emits");
            }

            for &id in &ids {
                let token = next_signal(&mut signals).await;
                assert_eq!(
                    token.header().member().map(|m| m.to_string()).as_deref(),
                    Some("ActivationToken"),
                    "notification {id}: the token comes before the action"
                );
                let (tid, token): (u32, String) = token.body().deserialize().unwrap();
                assert_eq!((tid, token), (id, format!("token-{id}")));
                let action = next_signal(&mut signals).await;
                assert_eq!(
                    action.header().member().map(|m| m.to_string()).as_deref(),
                    Some("ActionInvoked"),
                    "notification {id}: the action comes before the close"
                );
                let (aid, key): (u32, String) = action.body().deserialize().unwrap();
                assert_eq!((aid, key.as_str()), (id, "default"));
                let close = next_signal(&mut signals).await;
                assert_eq!(
                    close.header().member().map(|m| m.to_string()).as_deref(),
                    Some("NotificationClosed")
                );
                let (cid, reason): (u32, u32) = close.body().deserialize().unwrap();
                assert_eq!((cid, reason), (id, 2));
            }
        });
    }

    /// A host daemon on `conn` that reports each notification closed right behind the answer to its
    /// `Notify`.
    ///
    /// Written out rather than served as an interface, whose method has returned before its answer
    /// is sent: here the signal follows the answer on the wire with nothing between them.
    async fn closes_at_once(conn: &zbus::Connection) {
        let mut messages = MessageStream::from(conn);
        let mut id = FIRST_ID;
        while let Some(Ok(call)) = messages.next().await {
            let header = call.header();
            match header.member().map(|m| m.as_str()) {
                Some("GetServerInformation") => conn
                    .reply(&header, &("fake", "sbx-tests", "0", "1.2"))
                    .await
                    .expect("the daemon answers"),
                Some("Notify") => {
                    conn.reply(&header, &id).await.expect("the daemon answers");
                    conn.emit_signal(
                        None::<&str>,
                        OBJECT,
                        IFACE,
                        "NotificationClosed",
                        &(id, 3u32),
                    )
                    .await
                    .expect("the daemon emits");
                    id += 1;
                }
                _ => {}
            }
        }
    }

    /// A close that comes right behind the answer to its `Notify` still reaches the cage, after the
    /// id it names: the relay learns that the notification is the cage's from that answer, and a
    /// signal ruled on first would be dropped as somebody else's. Repeated, since which of the two
    /// the relay looks at first is a matter of timing, and by one relay after another, since each
    /// passes on no more than a burst.
    #[test]
    fn a_close_right_behind_the_answer_is_still_the_cages() {
        const RELAYS: u32 = 20;
        let dir = crate::testutil::TmpDir::new();
        let host = dir.join("host");
        let Some(_host_bus) = test_bus(&host) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        zbus::block_on(async {
            let daemon = connection::Builder::address(host_address.as_str())
                .name(IFACE)
                .build()
                .await
                .expect("the daemon owns the name");
            let daemon = closes_at_once(&daemon).fuse();
            let cage = async {
                for n in 0..RELAYS {
                    let sock = dir.join(&format!("bus-{n}"));
                    let _private_bus = test_bus(&sock).expect("the daemon found above");
                    let host = Some(host_address.clone());
                    let _relay = NotifyRelay::start_on(sock.clone(), host, Default::default());
                    let app = cage_app(&sock).await;
                    let rule = MatchRule::builder()
                        .msg_type(Type::Signal)
                        .interface(IFACE)
                        .build()
                        .expect("a well-formed rule");
                    let mut signals = MessageStream::for_match_rule(rule, &app, None)
                        .await
                        .expect("the cage subscribes");
                    for _ in 0..RAISED_BURST {
                        let reply = call_notify(&app, 64).await.expect("the relay answers");
                        let id: u32 = reply.body().deserialize().expect("an id");
                        let closed = next_signal(&mut signals).await;
                        let (closed, _): (u32, u32) = closed.body().deserialize().unwrap();
                        assert_eq!(closed, id);
                    }
                }
            }
            .fuse();
            futures_util::pin_mut!(daemon, cage);
            futures_util::select! {
                () = daemon => panic!("the daemon stopped"),
                () = cage => {}
            }
        });
    }

    /// A private bus that comes up long after the relay started is still attached to. The relay is
    /// started before the rest of a launch is provisioned, and a first launch may still be fetching
    /// packages when a fixed wait would have run out, which would leave the whole session without
    /// notifications.
    #[test]
    fn a_private_bus_that_comes_up_late_is_still_attached_to() {
        /// Longer than the test's own bound, so a relay that gave up on any wait of that order
        /// fails here.
        const LATE: Duration = Duration::from_secs(11);

        let dir = crate::testutil::TmpDir::new();
        let (host, sock) = (dir.join("host"), dir.join("bus"));
        let Some(_host_bus) = test_bus(&host) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        let host_address = bus_address(&host);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _daemon = fake_daemon(&host_address, &seen, false);
        let _relay = NotifyRelay::start_on(sock.clone(), Some(host_address), Default::default());

        std::thread::sleep(LATE);
        let _private_bus = test_bus(&sock).expect("the dbus-daemon that served the host side");

        zbus::block_on(async {
            let app = cage_app(&sock).await;
            let reply = call_notify(&app, 64).await.expect("the relay answers");
            let id: u32 = reply.body().deserialize().expect("an id");
            assert_eq!(id, FIRST_ID);
        });
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

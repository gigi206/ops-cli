//! The in-cage live-theme relay (`dbus = true`).
//!
//! The in-cage portal ([`super::portal`]) serves the app its light/dark theme out of a GSettings
//! keyfile in the cage's home. This relay is what keeps the host's preference there. It writes the
//! one the launch read before the cage starts, the seed, so the app opens in the right scheme, and
//! then follows the host. It runs **host-side**, connects to the real host session
//! bus, subscribes to the desktop portal's `org.freedesktop.portal.Settings.SettingChanged` signal for
//! the `org.freedesktop.appearance` `color-scheme` key, and on each change **rewrites the in-cage
//! GSettings keyfile** through the home bind. The preference is read once more when it subscribes, so
//! a switch made while the launch was still being prepared is not lost between the two. The keyfile
//! carries both surface keys
//! ([`super::portal::keyfile_body`]):
//! `color-scheme`, which the in-cage portal re-emits so the Chromium/Electron **app** follows the new
//! scheme live; and `gtk-theme`, which GTK3 watches through the same keyfile backend so the **file
//! dialog** rendered by `xdg-desktop-portal-gtk` re-themes itself live.
//!
//! It adds no capability: the values written are only a light/dark preference and its matching GTK
//! theme name, into the app's own isolated home; the relay reads one host setting and touches no
//! other bus service. Best-effort
//! throughout — no host session bus, no host portal, or a home that cannot be written simply leaves
//! the app on its at-launch theme (the seed), never blocking the launch.
//!
//! **Under WSL the source is not a bus.** The desktop whose preference this mirrors runs on the
//! Windows side, which owns no portal and emits no signal a Linux subscriber can hear. It does
//! notify, though: `RegNotifyChangeKeyValue` blocks until the theme value is written and returns
//! within milliseconds of it, so the relay follows Windows through one long-lived interop process
//! whose output it reads ([`WATCH_SCRIPT`]) rather than by asking again on a timer. Which source a
//! launch follows is the one the seed read ([`read_host_theme`]), handed to the relay: the portal
//! when it answers, Windows when it does not and the kernel is a WSL one.
//!
//! Lifecycle mirrors [`super::notify_relay`]: [`ThemeRelay::start`] spawns a dedicated thread driving
//! the async work with `zbus::block_on` (no tokio); the guard's `Drop` closes a shutdown channel
//! and joins the thread. The WSL body waits on a pipe instead of that channel, so `Drop` also ends
//! the watcher process, which is what closes the pipe. That watcher is started only after
//! [`WATCH_START_DELAY`], because starting it competes with the launch it runs alongside, and a
//! cage can end before the delay elapses: [`WatchSlot`] is what carries the stop across that
//! window, so the process is killed whichever of the two arrives first.

use crate::diag;
use futures_util::{FutureExt, StreamExt};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use zbus::Variant;
use zbus::proxy;

/// Client proxy onto the **host** desktop portal's Settings interface, for the appearance
/// `color-scheme` `SettingChanged` signal.
#[proxy(
    interface = "org.freedesktop.portal.Settings",
    default_service = "org.freedesktop.portal.Desktop",
    default_path = "/org/freedesktop/portal/desktop"
)]
pub(crate) trait HostSettings {
    /// The current value of one setting. Used for the at-launch read; the signal below carries
    /// every later change.
    fn read(&self, namespace: &str, key: &str) -> zbus::Result<zbus::OwnedVariant>;

    #[zbus(signal)]
    fn setting_changed(
        &self,
        namespace: String,
        key: String,
        value: zbus::OwnedVariant,
    ) -> zbus::Result<()>;
}

/// How long the at-launch read waits on the host portal before giving up. It runs on the launch
/// path, so an unresponsive portal must cost a bounded pause and not the D-Bus default (tens of
/// seconds) — the price of giving up is the app opening in its default theme, not a failed launch.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// What the launch read of the host's light/dark preference: the value to seed the cage with, and
/// whether the desktop portal gave it.
#[derive(Debug, Clone)]
pub(crate) struct HostTheme {
    /// The GSettings keyfile value (`prefer-dark`/`prefer-light`/`default`), or `None` when no
    /// source answered, in which case the app opens in its default theme.
    pub(crate) scheme: Option<String>,
    /// Whether the portal answered, which decides the source the relay follows
    /// ([`theme_source`]). Carried to [`ThemeRelay::start`] rather than asked again there: the
    /// relay would ask the same bus the same question, and wait up to [`READ_TIMEOUT`] for it on a
    /// thread its launch's end cannot interrupt.
    pub(crate) portal_answered: bool,
}

/// Read the host's current light/dark preference, for seeding the cage's theme at launch, and say
/// which source gave it ([`HostTheme`]). The scheme is `None` when there is no session bus, no
/// desktop portal, or the reply carries no `uint32`.
///
/// Deliberately the same D-Bus client, proxy and value unwrapping the relay uses for the change
/// signal: the value read once at launch and the values mirrored afterwards must be the same
/// setting read the same way, or the app would open on one interpretation and switch to another.
pub(crate) fn read_host_theme() -> HostTheme {
    if let Some(from_portal) = portal_color_scheme() {
        return HostTheme {
            scheme: Some(from_portal),
            portal_answered: true,
        };
    }
    // No portal answered. Under WSL that is the normal case rather than a failure — the desktop
    // whose preference this is runs on the Windows side, which answers through a registry value
    // instead of a bus name — so the same question is asked there. A Lima guest on a Mac is the
    // same case with another answer: the Mac's agent writes the preference into a directory the
    // guest mounts. Everywhere else this is where the read gives up, as before: each branch is
    // gated on the host being that host, so a Linux host with no portal spawns nothing and reads no
    // theme file. What it does read is its own `/proc/self/mountinfo`, to tell it is not a Mac's
    // guest.
    let scheme = match theme_source(
        false,
        host_is_wsl(),
        super::lima_mac::mounted(super::lima_mac::THEME_MOUNT),
    ) {
        ThemeSource::Windows => windows_fallback(true, read_windows_color_scheme),
        ThemeSource::Mac => mac_fallback(true, super::lima_mac::read_color_scheme),
        ThemeSource::Portal | ThemeSource::Nothing => None,
    };
    HostTheme {
        scheme,
        portal_answered: false,
    }
}

/// Where a launch reads the host's light/dark preference from, and follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThemeSource {
    /// The desktop portal on the host session bus.
    Portal,
    /// The Windows registry, under WSL.
    Windows,
    /// The theme directory a Lima guest mounts from the Mac.
    Mac,
    /// No source: the cage keeps its default theme.
    Nothing,
}

/// The source, from the three facts that decide it. Pure, and the one place the order is set: the
/// seed and the relay both ask it, so a launch never seeds from one source and follows another,
/// which would correct the cage to a value read a second way.
///
/// The portal comes first because a host that answers on the bus is a desktop of its own, whatever
/// else is true of it. WSL comes before the Mac only because the two cannot both hold.
fn theme_source(portal_answered: bool, is_wsl: bool, mac_bridge: bool) -> ThemeSource {
    if portal_answered {
        ThemeSource::Portal
    } else if is_wsl {
        ThemeSource::Windows
    } else if mac_bridge {
        ThemeSource::Mac
    } else {
        ThemeSource::Nothing
    }
}

/// The Mac fallback with its gate and its reader passed in, for the reason [`windows_fallback`]
/// takes them: what is worth proving is a read that does **not** happen off the Mac's mount.
fn mac_fallback(mounted: bool, read: impl FnOnce() -> Option<String>) -> Option<String> {
    if !mounted {
        return None;
    }
    read()
}

/// The bounded portal read on its own, because the relay must ask the **same** question the seed
/// asked before choosing what to follow.
///
/// A launch that seeded from the portal has a portal to subscribe to; one that seeded from Windows
/// does not, and following the other source would correct the cage to a value read a second way.
/// Sharing the read is what keeps the seed and the relay on one interpretation.
fn portal_color_scheme() -> Option<String> {
    zbus::block_on(async {
        futures_util::select! {
            scheme = current_color_scheme().fuse() => scheme,
            // `Timer` is both a `Future` and a `Stream`, so name the trait rather than let
            // `.fuse()` resolve to the stream one.
            _ = FutureExt::fuse(async_io::Timer::after(READ_TIMEOUT)) => None,
        }
    })
}

/// The fallback itself, with its gate and its reader passed in so both halves are testable: the
/// point of the gate is a spawn that does **not** happen off WSL, and an absence is only provable
/// against a reader that would have recorded being called.
fn windows_fallback(is_wsl: bool, read: impl FnOnce() -> Option<String>) -> Option<String> {
    if !is_wsl {
        return None;
    }
    read()
}

/// Ask Windows for its apps light/dark preference, through the interop `reg.exe`. Best-effort and
/// bounded: a launch must not hang on it, and the price of giving up is the cage opening in its
/// default theme.
///
/// Bounded the way the install step is, by polling for exit against a deadline and killing what
/// outlives it, because an interop call crosses into another operating system and there is nothing
/// on this side that promises it returns. The budget is the portal read's, so a host that answers
/// through neither channel costs one launch the same wait twice rather than an unbounded one.
///
/// This serves the launch seed alone: one question, one answer. A **later** switch is followed by
/// the relay, which under WSL watches the same value through [`WATCH_SCRIPT`] instead of asking
/// again — Windows notifies on a write to the key, so following it costs one long-lived process
/// and no repeated round-trip.
fn read_windows_color_scheme() -> Option<String> {
    // Interop is still a program looked up on `PATH`, so it goes through the search that reads
    // absolute entries only — an empty element resolves from the current directory, which here is
    // the project tree the cage writes — and that weighs each match's owner and mode. `None` leaves
    // the cage on the default theme, this function's existing answer for a host with no registry.
    let reg = crate::store::find_trusted_on_path("reg.exe")?;
    let mut child = std::process::Command::new(reg)
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "/v",
            "AppsUseLightTheme",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + READ_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => return None,
        }
    }
    let out = child.wait_with_output().ok()?;
    windows_scheme_name(&String::from_utf8_lossy(out.stdout.as_slice())).map(str::to_string)
}

use super::wsl::host_is_wsl;

/// The keyfile value a Windows `AppsUseLightTheme` word means, from the line `reg.exe` prints for
/// it. Pure, and the one place the two scales are reconciled.
///
/// They are inverted, which is the whole reason this is a named function with a test of its own:
/// the registry answers *are apps using the light theme*, so `1` is light, while the freedesktop
/// portal answers *which scheme is preferred*, where `1` is [`super::portal::color_scheme_name`]'s
/// `prefer-dark`. Mapping one number onto the other would open every cage in the opposite theme. A
/// missing or unparseable value is `None`: the launch then seeds nothing.
pub(crate) fn windows_scheme_name(reg_output: &str) -> Option<&'static str> {
    let value = reg_output
        .lines()
        .find(|l| l.contains("AppsUseLightTheme"))?
        .split_whitespace()
        .next_back()?;
    let light = u32::from_str_radix(value.strip_prefix("0x")?, 16).ok()?;
    Some(if light == 0 {
        "prefer-dark"
    } else {
        "prefer-light"
    })
}

/// The read itself: connect to the host session bus, ask its portal for the appearance
/// `color-scheme`, and map the `uint32` to its keyfile value. Every failure is `None` (best-effort).
async fn current_color_scheme() -> Option<String> {
    let conn = zbus::Connection::session().await.ok()?;
    color_scheme_over(&conn).await
}

/// The same read over a connection the caller **already holds**, binding a proxy for the one read.
///
/// For the callers that ask once. A caller that asks repeatedly should bind with
/// [`bind_host_settings`] and keep the proxy: binding is not free next to the read it serves, so
/// re-binding per read is the one shape to avoid.
pub(crate) async fn color_scheme_over(conn: &zbus::Connection) -> Option<String> {
    color_scheme_of(&bind_host_settings(conn).await?).await
}

/// Bind the portal's Settings interface on an existing connection, to be held by a caller that
/// reads the preference more than once — the notification sink asks on every announcement, so that
/// it always signs itself in the theme the desktop is wearing *now* rather than the one it wore
/// when the launch started.
pub(crate) async fn bind_host_settings(
    conn: &zbus::Connection,
) -> Option<HostSettingsProxy<'static>> {
    HostSettingsProxy::new(conn).await.ok()
}

/// The read itself, over an already-bound proxy. Every failure is `None` (best-effort): no portal,
/// no such setting, or a reply carrying something other than the `uint32` the spec defines.
///
/// This is the single place the appearance setting is turned into a value, so the read at launch
/// and the reads during a session cannot end up interpreting it two different ways.
pub(crate) async fn color_scheme_of(settings: &HostSettingsProxy<'_>) -> Option<String> {
    let value = settings
        .read("org.freedesktop.appearance", "color-scheme")
        .await
        .ok()?;
    extract_u32(&value).map(|n| super::portal::color_scheme_name(n).to_string())
}

/// How long the relay waits before starting the Windows-side watcher, on WSL only.
///
/// Starting it costs the launch it runs alongside, and the cost is not the spawn: a `spawn` of a
/// Windows program returns at once, but the program it starts then runs on the Windows side of the
/// same machine. Even a `powershell.exe` that prints nothing takes wall time for no CPU on the
/// Linux side, because the work is a .NET startup happening beyond that boundary, and under WSL
/// that boundary is inside the same host: on a machine with few CPUs, a cage launch with
/// `dbus = true` slows down by as much when the watcher starts with it.
///
/// The wait is the remedy because the watcher's work is **independent of the launch**. It only has
/// to be running soon, not at once: what it exists to catch is a theme switch made while an app is
/// open, and a switch inside the first seconds of a cage's life is not worth charging every launch
/// for. The value is sized to clear the setup of a `gui` + `dbus` launch on a small machine with
/// room to spare; measure that launch again before changing it.
///
/// It is not a configuration field: a value nobody can size without measuring a launch is surface
/// without a user.
const WATCH_START_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/// The Windows-side watcher the relay runs under WSL: block until the theme value is written, print
/// what it became, repeat. Handed to `powershell.exe` as a single `-Command` argument, the way the
/// toast sink hands it one, so no shell parses it on the way.
///
/// `RegNotifyChangeKeyValue` with `fAsynchronous = false` **blocks** its caller until the key is
/// written. That is what makes this a notification and not a poll: between two switches the process
/// waits in the kernel and costs nothing, and it returns within milliseconds of the write. It is
/// the only Win32 call here, reached through `Add-Type` because PowerShell binds no wrapper for it.
///
/// The value is printed before each wait, the first included: the watcher starts well after the seed
/// was read, and a switch made in between would otherwise be shown at the next one.
///
/// Each value is printed in the shape `reg.exe query` prints, so a watcher line and a seed read go
/// through [`windows_scheme_name`] — the one place the inverted scales are reconciled. Printing any
/// other shape would put that mapping in two places, which is how a cage ends up opening in one
/// theme and being corrected into the opposite one.
const WATCH_SCRIPT: &str = r#"$sig = @'
[DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern int RegOpenKeyExW(IntPtr hKey, string subKey, int opts, int sam, out IntPtr res);
[DllImport("advapi32.dll", SetLastError=true)]
public static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool subtree, int filter, IntPtr hEvent, bool async);
'@
$api = Add-Type -MemberDefinition $sig -Name SbxRegWatch -Namespace Sbx -PassThru
$key = 'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$h = [IntPtr]::Zero
if ($api::RegOpenKeyExW([IntPtr]::new(-2147483647), $key, 0, 0x10, [ref]$h) -ne 0) { exit 1 }
while ($true) {
  $v = (Get-ItemProperty -Path ('HKCU:\' + $key) -Name AppsUseLightTheme -EA SilentlyContinue).AppsUseLightTheme
  if ($null -ne $v) {
    [Console]::Out.WriteLine('    AppsUseLightTheme    REG_DWORD    0x' + ('{0:x}' -f [int]$v))
    [Console]::Out.Flush()
  }
  if ($api::RegNotifyChangeKeyValue($h, $false, 0x4, [IntPtr]::Zero, $false) -ne 0) { exit 1 }
}"#;

/// Whether this relay follows Windows rather than a host bus, from the two facts that decide it.
///
/// Pure, and named for the reason [`windows_fallback`] is: what matters is the process that does
/// **not** start off WSL, and an absence is only provable against a decision that can be asked
/// without a bus or a registry to stand up first.
fn relay_follows_windows(portal_answered: bool, is_wsl: bool) -> bool {
    theme_source(portal_answered, is_wsl, false) == ThemeSource::Windows
}

/// How often the relay reads the Mac's theme file. A write on the Mac is visible in the guest at
/// once, and the Mac's agent itself runs within launchd's ten-second throttle of a switch, so a
/// shorter period would only add reads.
const MAC_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Mirror the Mac's preference, as `read` gives it, into the in-cage keyfile, until the relay is told
/// to stop.
///
/// A poll, because a guest is told nothing when a file on a virtiofs mount changes on the Mac side:
/// inotify sees only writes made in the guest. One read of a one-word file every `period`
/// ([`MAC_POLL`]) is the whole cost, and the keyfile is written only when the value changes.
fn run_mac_watch(
    mirror: &mut Mirror,
    shutdown: &async_channel::Receiver<()>,
    period: std::time::Duration,
    mut read: impl FnMut() -> Option<String>,
) {
    loop {
        let ended = zbus::block_on(async {
            futures_util::select! {
                _ = shutdown.recv().fuse() => true,
                _ = FutureExt::fuse(async_io::Timer::after(period)) => false,
            }
        });
        if ended {
            return;
        }
        if let Some(scheme) = read() {
            mirror.follow(&scheme);
        }
    }
}

/// Whether a watcher that has just started may be published into the shared slot, or must be
/// killed on the spot.
///
/// Pure and named for the reason [`relay_follows_windows`] is: the case worth asserting is the one
/// that is hard to reach on purpose — the relay ended while the thread was waiting out its delay,
/// so the process it then starts belongs to a cage that is gone. A thread that published it anyway
/// would go on to read a pipe nothing will close, and the `join` in [`ThemeRelay::drop`] would wait
/// on that read for as long as the process lived.
fn may_publish(stopping: bool) -> bool {
    !stopping
}

/// Start the Windows-side watcher, or `None` on a host with no interop to start it with.
///
/// Same `PATH` posture as [`read_windows_color_scheme`]: interop is a program lookup like any
/// other, so it takes the search that refuses a relative entry and weighs each match's owner and
/// mode, rather than running whatever `powershell.exe` the `PATH` happens to reach first.
fn spawn_windows_watcher() -> Option<std::process::Child> {
    let powershell = crate::store::find_trusted_on_path("powershell.exe")?;
    std::process::Command::new(powershell)
        .args(["-NoProfile", "-Command", WATCH_SCRIPT])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()
}

/// Mirror each watcher line into the in-cage keyfile, until the watcher's output ends.
///
/// Blocking rather than async, and deliberately: this loop's only wait is the pipe, and what ends
/// it is [`ThemeRelay::drop`] killing the watcher — which closes the pipe and ends the read. A
/// shutdown channel to select against would duplicate a stop the kill already performs.
///
/// A line that does not parse is skipped rather than ending the loop: the watcher prints one shape,
/// but a PowerShell that wrote anything else to its output would otherwise cost the rest of the
/// session's changes over a line that costs nothing to ignore.
fn run_windows_watch(mirror: &mut Mirror, stdout: std::process::ChildStdout) {
    use std::io::BufRead;
    for line in std::io::BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
    {
        if let Some(scheme) = windows_scheme_name(&line) {
            mirror.follow(scheme);
        }
    }
}

/// Whether a bus error is the session ending rather than a failure worth naming.
///
/// A connection error on the host bus is almost always the session going away underneath a cage
/// that outlived it, which is a teardown race and not something the user can act on. A warning
/// there trains its reader to ignore the one that matters, so the three shapes that race names
/// are swallowed and everything else is reported.
///
/// A free function so each shape can be named to a test without a bus going away under a relay:
/// the predicate is where the judgement lives, so it is the part a test holds to its word. The
/// warning itself is read from a relay run in a process of its own.
fn bus_error_is_a_teardown_race(msg: &str) -> bool {
    const TEARDOWN: [&str; 3] = ["Connection refused", "Broken pipe", "reset by peer"];
    TEARDOWN.iter().any(|shape| msg.contains(shape))
}

/// The relay thread's body: follow the source the seed followed.
///
/// Split from [`ThemeRelay::start`] so the thread closure stays one call, and because the two
/// sources fail differently — a bus that goes away is a teardown race worth swallowing, while a
/// watcher that will not start is a capability this launch loses and says so once.
fn run_relay(
    mut mirror: Mirror,
    portal_answered: bool,
    shutdown: async_channel::Receiver<()>,
    watcher: &std::sync::Mutex<WatchSlot>,
) {
    let is_wsl = host_is_wsl();
    let mac_bridge = super::lima_mac::mounted(super::lima_mac::THEME_MOUNT);
    if theme_source(portal_answered, is_wsl, mac_bridge) == ThemeSource::Mac {
        run_mac_watch(
            &mut mirror,
            &shutdown,
            MAC_POLL,
            super::lima_mac::read_color_scheme,
        );
        return;
    }
    if !relay_follows_windows(portal_answered, is_wsl) {
        if let Err(e) = zbus::block_on(run_portal(mirror, shutdown))
            && !bus_error_is_a_teardown_race(&e.to_string())
        {
            // The error can quote what the environment wrote: the bus library quotes the part of
            // the host bus's address ($DBUS_SESSION_BUS_ADDRESS) it refuses as written. A line
            // break in it must not start a line that reads as sbx's own.
            diag::warn(&format!(
                "`dbus = true`: the live-theme relay stopped ({}) — the app keeps its \
                 at-launch theme",
                diag::visible(&e.to_string())
            ));
        }
        return;
    }
    // The wait is on the shutdown channel rather than the clock, because a cage can end before it
    // elapses: a short command finishes in milliseconds, `Drop` runs while this thread is still
    // waiting, and a sleep would wake to start a watcher for a cage that no longer exists. Waiting
    // on the channel makes an early end of the launch the other way out of the delay. A closed
    // channel returns immediately, which is that same case seen one moment later.
    let ended = zbus::block_on(async {
        futures_util::select! {
            _ = shutdown.recv().fuse() => true,
            _ = FutureExt::fuse(async_io::Timer::after(WATCH_START_DELAY)) => false,
        }
    });
    if ended {
        return;
    }
    let Some(mut child) = spawn_windows_watcher() else {
        diag::warn(
            "`dbus = true`: no interop to watch the Windows theme with — the app keeps its \
             at-launch theme",
        );
        return;
    };
    // Take the pipe before the process is handed over: the reader holds one end while `Drop` holds
    // the process, and those are the two halves of the same stop.
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    // Publishing the child and reading `stopping` under one lock is what closes the window between
    // them. `Drop` can still arrive between the wait above and this line; it then leaves `stopping`
    // set and finds no child to kill, so the child born a moment later is killed here instead. The
    // reverse order has `Drop` kill it. Without the flag this thread would go on to read a pipe
    // nothing will ever close, and the `join` in `Drop` would wait on it forever.
    match watcher.lock() {
        Ok(mut slot) if may_publish(slot.stopping) => slot.child = Some(child),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
    }
    run_windows_watch(&mut mirror, stdout);
    // The watch ends when its pipe does: `Drop` killed the watcher, or the watcher died on its own.
    // Only the second costs the session its live updates, and it would otherwise go unsaid.
    if watcher
        .lock()
        .is_ok_and(|slot| watch_ended_unasked(slot.stopping))
    {
        diag::warn(
            "`dbus = true`: the Windows theme watcher ended — the app keeps the theme it has now",
        );
    }
}

/// Whether the Windows watch ended without the relay having been told to stop, which is the watcher
/// dying on its own, worth a word; a stop asked for by [`ThemeRelay::drop`] ends it too, and says
/// nothing. Pure, for the reason [`may_publish`] is.
fn watch_ended_unasked(stopping: bool) -> bool {
    !stopping
}

/// What [`ThemeRelay`] and its thread share about the Windows-side watcher: the process once it
/// exists, and whether the relay has been told to stop.
///
/// Both under one lock, because the two facts are only useful together. The watcher is started
/// after a delay, so there is a window in which the relay has ended and the process it would own
/// does not exist yet; a slot holding only the process cannot express that, and the thread would
/// start a watcher for a cage that is gone and then block reading it forever.
#[derive(Default)]
struct WatchSlot {
    /// Set by [`ThemeRelay::drop`]. A thread that finds it set kills whatever it just started
    /// instead of publishing it.
    stopping: bool,
    /// The watcher, once started and published. `None` before that, and on a host that follows the
    /// bus instead.
    child: Option<std::process::Child>,
}

/// A running theme relay: the shutdown channel signalling its thread to stop, and the thread handle.
/// Dropping it closes the channel (breaking the relay's loop) and joins the thread.
pub(crate) struct ThemeRelay {
    shutdown: async_channel::Sender<()>,
    handle: Option<JoinHandle<()>>,
    /// The Windows-side watcher, on a launch that follows Windows rather than a bus. Held because
    /// its reader waits on a pipe that no channel reaches: ending the process is what closes the
    /// pipe, so `Drop` needs the process itself. Untouched on every other host.
    watcher: std::sync::Arc<std::sync::Mutex<WatchSlot>>,
}

impl ThemeRelay {
    /// Write the seed, then spawn the relay thread. `home` is the **host** path of the project home
    /// bound into the cage; the keyfile written is `<home>/<KEYFILE_REL>`, which the cage reads
    /// through that bind. `theme` is what the launch read of the host: the seed, and the source the
    /// relay follows, which it is told rather than asking again.
    ///
    /// To be called before the cage starts. The seed is on disk when this returns, so the cage opens on
    /// it, and every later write is the relay's own: nothing that holds an older value writes the
    /// keyfile after it. A first launch has not made the home yet, and it is made here then, with the
    /// owner-only mode the launch makes it with.
    ///
    /// The home rather than the joined keyfile path, because the split is what [`write_keyfile`]
    /// rests on: everything below `home` is cage-writable and is walked with symlinks refused, and a
    /// caller that handed over an already-joined path would leave nothing to say where the trusted
    /// prefix ends. Infallible — any failure, of the seed or inside the thread, warns and leaves the
    /// app on the theme it has (best-effort).
    pub(crate) fn start(home: PathBuf, theme: HostTheme) -> ThemeRelay {
        let HostTheme {
            scheme,
            portal_answered,
        } = theme;
        let mut mirror = Mirror { home, shown: None };
        if let Some(scheme) = scheme
            && let Err(e) = mirror.show(&scheme)
        {
            diag::warn(&format!(
                "`dbus = true`: the host theme could not be written into the cage's home ({}) — the \
                 app opens in the theme it last had there, or its default",
                diag::visible(&e.to_string())
            ));
        }
        let (shutdown, rx) = async_channel::bounded::<()>(1);
        let watcher = std::sync::Arc::new(std::sync::Mutex::new(WatchSlot::default()));
        let theirs = std::sync::Arc::clone(&watcher);
        let handle = std::thread::Builder::new()
            .name("sbx-theme-relay".to_string())
            .spawn(move || run_relay(mirror, portal_answered, rx, &theirs))
            .map_err(|e| {
                diag::warn(&format!(
                    "`dbus = true`: the live-theme relay could not start ({e}) — the app keeps its \
                     at-launch theme"
                ));
            })
            .ok();
        ThemeRelay {
            shutdown,
            handle,
            watcher,
        }
    }
}

impl Drop for ThemeRelay {
    fn drop(&mut self) {
        self.shutdown.close();
        // The two bodies wait on different things, so both are ended here: the bus loop selects on
        // the channel above, while the WSL loop is blocked reading the watcher's pipe and only
        // the watcher's death closes it. Killing first, then joining, is what keeps the join from
        // waiting on a read that nothing would ever end.
        if let Ok(mut slot) = self.watcher.lock() {
            // The flag first, and it matters even when there is a child to kill: the thread may be
            // between its wait and publishing one, and this is what tells it not to.
            slot.stopping = true;
            if let Some(child) = slot.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// The bus body: connect to the host session bus, subscribe to the appearance color-scheme signal,
/// and mirror each change into the in-cage keyfile until shutdown. The source every host but WSL
/// follows, and WSL too when a portal answers there.
async fn run_portal(
    mut mirror: Mirror,
    shutdown: async_channel::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Host session bus (ambient $DBUS_SESSION_BUS_ADDRESS) and a proxy onto its desktop portal,
    // raced against the launch's end: a bus that accepts the connection and never answers would
    // otherwise hold this thread, and with it the `join` in `ThemeRelay::drop`, for good.
    let subscribe = async {
        let host_conn = zbus::Connection::session().await?;
        let settings = HostSettingsProxy::new(&host_conn).await?;
        let changes = settings.receive_setting_changed().await?;
        Ok::<_, zbus::Error>((host_conn, settings, changes))
    };
    let (_host_conn, settings, mut changes) = futures_util::select! {
        _ = shutdown.recv().fuse() => return Ok(()),
        subscribed = subscribe.fuse() => subscribed?,
    };
    // The launch read the preference before it was prepared, which on a first launch is minutes of
    // downloads ago, and a switch made since was signalled to nobody here. Read after subscribing:
    // one made from now on is waiting in the stream, behind the value read here.
    let current = futures_util::select! {
        _ = shutdown.recv().fuse() => return Ok(()),
        scheme = color_scheme_of(&settings).fuse() => scheme,
        _ = FutureExt::fuse(async_io::Timer::after(READ_TIMEOUT)) => None,
    };
    if let Some(scheme) = current {
        mirror.follow(&scheme);
    }
    loop {
        futures_util::select! {
            _ = shutdown.recv().fuse() => break,
            sig = changes.next().fuse() => match sig {
                Some(sig) => {
                    if let Ok(args) = sig.args()
                        && let Some(scheme) = scheme_told(&args.namespace, &args.key, &args.value)
                    {
                        mirror.follow(scheme);
                    }
                }
                None => break,
            },
        }
    }
    Ok(())
}

/// The scheme a changed setting says, or `None` for one that says another thing: the contrast is a
/// number of the same namespace.
fn scheme_told(namespace: &str, key: &str, value: &Variant) -> Option<&'static str> {
    (namespace == "org.freedesktop.appearance" && key == "color-scheme")
        .then(|| extract_u32(value).map(super::portal::color_scheme_name))
        .flatten()
}

/// Unwrap the `color-scheme` value to its `uint32`, tolerating a nested variant (`v(v(u))`). Pure.
fn extract_u32(value: &Variant) -> Option<u32> {
    match value {
        Variant::U32(n) => Some(*n),
        Variant::Variant(inner) => extract_u32(inner),
        _ => None,
    }
}

/// The cage's copy of the host's preference: the home whose keyfile holds it, and the scheme this
/// launch last wrote there.
///
/// One value for the seed and for every source that follows the host, so a source is free to say
/// again what the cage already shows: the keyfile is rewritten, and the app told, on a change alone.
struct Mirror {
    /// The **host** path of the project home bound into the cage.
    home: PathBuf,
    /// `None` until a write succeeded.
    shown: Option<String>,
}

impl Mirror {
    /// Write `scheme` into the cage's keyfile, unless it is what this launch last wrote there.
    fn show(&mut self, scheme: &str) -> std::io::Result<()> {
        if self.shown.as_deref() == Some(scheme) {
            return Ok(());
        }
        write_keyfile(&self.home, scheme)?;
        self.shown = Some(scheme.to_string());
        Ok(())
    }

    /// [`Mirror::show`] for a switch made while the app runs. Best-effort: one that cannot be
    /// written leaves the app on the theme it has.
    fn follow(&mut self, scheme: &str) {
        let _ = self.show(scheme);
    }
}

/// The temp sibling one rewrite lands on before it is renamed into place, unique to this process
/// and this write.
///
/// Two launches of one app in one project share a home, so their relays share this directory, and
/// both answer the same host signal at the same moment. Under one fixed name each would remove the
/// other's temp on its way in: one rename would then publish a file still being written, and the
/// other find nothing to rename. The pid separates two processes and the sequence two writes of
/// one, as for a config file ([`crate::sandbox::atomicfile::unique`]). A name the cage can predict
/// buys it nothing: [`write_keyfile_through`] refuses to follow an entry already there.
fn tmp_name() -> String {
    format!(
        "keyfile.sbx-tmp.{}.{}",
        std::process::id(),
        super::atomicfile::unique()
    )
}

/// Rewrite the in-cage keyfile atomically (temp + rename) with `scheme`'s GSettings body. Atomic so
/// the cage never reads a half-written file; the in-cage GSettings keyfile backend watches the parent
/// directory, so the rename fires its reload. A failure leaves the previous keyfile in place.
///
/// **Every component below `home` is resolved with symlinks refused, and this is the security
/// property of the function rather than a hardening detail.** This write runs host-side, on sbx's own
/// thread and with the user's full privileges, into `<home>/.config/glib-2.0/settings/` — a directory
/// the cage holds **read-write** (`binds::assemble` binds `home_src` at `SANDBOX_HOME`, and the
/// in-cage portal itself does `mkdir -p`/`cat >` there). A path-based write would therefore resolve
/// through whatever the cage last put at each of those four components: `create_dir_all` is satisfied
/// by a symlink to a directory, and `fs::write` follows a symlink at the leaf and truncates its
/// target. That is an arbitrary-file-truncation primitive handed out of the sandbox, against the
/// module header's claim that the relay "adds no capability".
///
/// So the walk is [`super::cagedir::hold_under`], anchored at `home` (the bind's mount point, which
/// the cage cannot replace), and it ends at a descriptor for the real `settings/` directory. The
/// temp file is created exclusively inside that descriptor ([`super::cagedir::entry`]), so an entry
/// the cage pre-planted is refused rather than followed, and the rename stays within the same
/// directory. A cage that plants a symlink now costs itself its own live theme updates and nothing
/// else.
fn write_keyfile(home: &Path, scheme: &str) -> std::io::Result<()> {
    write_keyfile_through(home, scheme, &tmp_name())
}

/// [`write_keyfile`] through the temp `tmp`, named by the caller so a test can plant
/// something at it.
///
/// A scheme outside the names [`super::portal::keyfile_body`] writes is refused before anything is
/// created: written as found, it would add keys of its own to the keyfile.
fn write_keyfile_through(home: &Path, scheme: &str, tmp: &str) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let body = super::portal::keyfile_body(scheme).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a color scheme the keyfile holds",
        )
    })?;

    #[expect(
        clippy::expect_used,
        reason = "`KEYFILE_REL` is a constant this crate writes, and it is a path with at least \
                  one separator; a spelling without one is caught by the tests that read it"
    )]
    let (dirs, leaf) = super::portal::KEYFILE_REL
        .rsplit_once('/')
        .expect("KEYFILE_REL names a file inside a directory");

    // The anchor: the project home itself. It is sbx's own directory (created `0700` under the data
    // dir) and it is the cage's mount point, so it is the one component in this path the cage cannot
    // have swapped. A missing directory below it is created; an existing entry that is not a real
    // directory is refused.
    let dir = super::cagedir::hold_under(home, dirs, 0o700)?;

    let tmp = super::cagedir::entry(&dir, OsStr::new(tmp))?;
    // Whatever already sits at this name would fail the exclusive create below, so it is cleared
    // first. Removing it unlinks the entry itself and never follows it, so this cannot reach out of
    // the directory even when what sits there is a symlink the cage planted.
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let write = f.write_all(body.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write {
        // The half-written temp is removed.
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp, super::cagedir::entry(&dir, OsStr::new(leaf))?) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether this host runs a desktop portal, decided *without* the code under test: ask the bus
    /// daemon who owns the portal's name. So a host with no portal skips, while a host that has one
    /// must produce a scheme — the two cases cannot be confused, which is the whole point (a read
    /// that silently answers `None` everywhere would otherwise look like "no portal here").
    fn host_portal_present() -> bool {
        zbus::block_on(async {
            let Ok(conn) = zbus::Connection::session().await else {
                return false;
            };
            let Ok(dbus) = zbus::fdo::DBusProxy::new(&conn).await else {
                return false;
            };
            matches!(
                dbus.name_has_owner("org.freedesktop.portal.Desktop".try_into().unwrap())
                    .await,
                Ok(true)
            )
        })
    }

    #[test]
    fn the_at_launch_read_returns_the_hosts_scheme_when_a_portal_is_present() {
        // The value seeded into the cage at launch, so the app opens in the host's light/dark
        // scheme instead of its default. Reading it must not depend on executing anything from
        // sbx's store: those binaries name an interpreter under a `/nix` the host need not have, so
        // a read that shells out to one fails on an ordinary host and every launch silently loses
        // the theme.
        if !host_portal_present() {
            skip_incapable!("skipping host theme read: no desktop portal on the session bus");
            return;
        }
        let scheme = read_host_theme().scheme;
        assert!(
            matches!(
                scheme.as_deref(),
                Some("prefer-dark" | "prefer-light" | "default")
            ),
            "a host with a desktop portal must yield a scheme, got {scheme:?}"
        );
    }

    /// A relay whose session bus accepts the connection and never answers ends when its launch
    /// does. The subscription is raced against the launch's end, and the relay no longer reads the
    /// portal again before choosing what to follow: either wait, unraced, held the `join` in
    /// `ThemeRelay::drop`, the second one for good. Run alone, so the process's session bus can be
    /// one that never answers.
    #[test]
    fn a_relay_whose_bus_never_answers_ends_with_its_launch() {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = crate::testutil::TmpDir::new();
        let bus = dir.join("bus");
        let listener = UnixListener::bind(&bus).expect("a socket for the silent bus");
        listener
            .set_nonblocking(true)
            .expect("a listener that can be told to stop");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopping = std::sync::Arc::clone(&stop);
        // Every connection is accepted and kept open, and nothing is ever written back. The first
        // one is told to the relay's process, which ends the relay only once it waits on this bus.
        let reached = dir.join(REACHED);
        let silent = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        held.push(conn);
                        std::fs::write(&reached, "").expect("tell of the connection");
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        });

        let ran = crate::testutil::run_within(
            crate::testutil::alone(
                concat!(module_path!(), "::a_relay_on_a_silent_bus"),
                dir.path(),
            )
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", bus.display()),
            )
            .stdin(std::process::Stdio::null()),
            "the relay on a silent bus",
        );
        stop.store(true, Ordering::Relaxed);
        silent.join().expect("the silent bus stops");
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The file the silent bus of [`a_relay_whose_bus_never_answers_ends_with_its_launch`] leaves
    /// once the relay has connected to it.
    const REACHED: &str = "reached";

    /// The relay run by [`a_relay_whose_bus_never_answers_ends_with_its_launch`]; anywhere else it
    /// does nothing.
    #[test]
    #[ignore = "run alone, on a session bus of the test that runs it"]
    fn a_relay_on_a_silent_bus() {
        crate::testutil::when_run_alone(|dir| {
            let home = Path::new(dir).join("home");
            std::fs::create_dir_all(&home)?;
            let relay = ThemeRelay::start(
                home,
                HostTheme {
                    scheme: None,
                    portal_answered: false,
                },
            );
            // Connected, the relay waits for an answer that never comes.
            let by = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !Path::new(dir).join(REACHED).exists() {
                if std::time::Instant::now() >= by {
                    return Err(std::io::Error::other("the relay never reached the bus"));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let ending = std::time::Instant::now();
            drop(relay);
            match ending.elapsed() {
                took if took < std::time::Duration::from_secs(10) => Ok(()),
                took => Err(std::io::Error::other(format!(
                    "the relay took {took:?} to end with its launch"
                ))),
            }
        });
    }

    /// The line a host bus address forges in
    /// [`a_host_bus_address_a_relay_stops_on_is_written_out`].
    const FORGED_NOTE: &str = "sbx: note: forged";

    /// The host bus's address is the environment's (`DBUS_SESSION_BUS_ADDRESS`), and the bus
    /// library quotes the `tcp` family it refuses in it as written: the warning the relay stops
    /// with writes the error out, so a line break in the address starts no line that reads as
    /// sbx's own. Run alone, so the process's session bus address can be that one.
    #[test]
    fn a_host_bus_address_a_relay_stops_on_is_written_out() {
        let dir = crate::testutil::TmpDir::new();
        let ran = crate::testutil::run_within(
            crate::testutil::alone(
                concat!(module_path!(), "::a_relay_on_an_address_that_breaks_a_line"),
                dir.path(),
            )
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("tcp:host=localhost,port=1,family=ipv4\n{FORGED_NOTE}"),
            )
            .stdin(std::process::Stdio::null()),
            "the relay on a host bus address that breaks a line",
        );
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
        assert!(
            ran.stderr.contains("the live-theme relay stopped") && ran.stderr.contains(FORGED_NOTE),
            "the relay did not stop on the address it was given: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr.lines().any(|l| l.starts_with(FORGED_NOTE)),
            "a line of the warning reads as sbx's own: {}",
            ran.stderr
        );
    }

    /// The relay run by [`a_host_bus_address_a_relay_stops_on_is_written_out`], told the portal
    /// answered so it follows the bus on any host; anywhere else it does nothing. It is waited for
    /// until it stops on its own, since a teardown that came first would end it without a word.
    #[test]
    #[ignore = "run alone, on a session bus address of the test that runs it"]
    fn a_relay_on_an_address_that_breaks_a_line() {
        crate::testutil::when_run_alone(|dir| {
            let home = Path::new(dir).join("home");
            std::fs::create_dir_all(&home)?;
            let relay = ThemeRelay::start(
                home,
                HostTheme {
                    scheme: None,
                    portal_answered: true,
                },
            );
            let started = std::time::Instant::now();
            while !relay.handle.as_ref().is_some_and(JoinHandle::is_finished) {
                if started.elapsed() >= std::time::Duration::from_secs(5) {
                    return Err(std::io::Error::other("the relay did not stop on its own"));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            drop(relay);
            Ok(())
        });
    }

    /// The desktop portal a host answers from, saying `scheme` whenever it is asked, and telling
    /// `asked` that it was.
    struct FakePortal {
        scheme: u32,
        asked: std::sync::mpsc::Sender<()>,
    }

    #[zbus::interface(name = "org.freedesktop.portal.Settings")]
    impl FakePortal {
        async fn read(&self, _namespace: String, _key: String) -> zbus::OwnedVariant {
            let _ = self.asked.send(());
            zbus::OwnedVariant::from(self.scheme)
        }

        #[zbus(signal)]
        async fn setting_changed(
            emitter: &zbus::object_server::SignalEmitter<'_>,
            namespace: &str,
            key: &str,
            value: Variant<'_>,
        ) -> zbus::Result<()>;
    }

    /// Run [`a_relay_of_a_launch_that_read_a_light_host`] beside a portal that says `scheme`, and
    /// that signals `then` once the relay has asked it, which it does after it subscribes. `None`
    /// on a host with no bus to run.
    fn beside_a_portal(scheme: u32, then: Option<u32>) -> Option<crate::testutil::Ran> {
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("bus");
        let _bus = crate::testutil::test_bus(&sock)?;
        let address = crate::testutil::bus_address(&sock);
        let path = "/org/freedesktop/portal/desktop";
        let (asked, asked_rx) = std::sync::mpsc::channel();
        let portal = zbus::block_on(
            zbus::connection::Builder::address(address.as_str())
                .name("org.freedesktop.portal.Desktop")
                .serve_at(path, FakePortal { scheme, asked })
                .build(),
        )
        .expect("the portal owns its name");
        let signalling = std::thread::spawn(move || {
            let asked = asked_rx.recv_timeout(std::time::Duration::from_secs(20));
            if let Some(changed) = then.filter(|_| asked.is_ok()) {
                zbus::block_on(async {
                    let emitter = zbus::object_server::SignalEmitter::new(&portal, path)?;
                    let (namespace, key) = ("org.freedesktop.appearance", "color-scheme");
                    FakePortal::setting_changed(&emitter, namespace, key, changed.into()).await
                })
                .expect("the change is signalled");
            }
            // The portal stays on the bus until the relay is done with it.
            portal
        });
        let ran = crate::testutil::run_within(
            crate::testutil::alone(
                concat!(
                    module_path!(),
                    "::a_relay_of_a_launch_that_read_a_light_host"
                ),
                dir.path(),
            )
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .stdin(std::process::Stdio::null()),
            "the relay of a launch whose host went dark",
        );
        drop(signalling.join().expect("the portal signals"));
        Some(ran)
    }

    /// The scheme the keyfile under `home` holds, once it holds `expected` or five seconds have
    /// passed.
    fn shown_within(home: &Path, expected: &str) -> String {
        let keyfile = home.join(super::super::portal::KEYFILE_REL);
        let started = std::time::Instant::now();
        loop {
            let body = std::fs::read_to_string(&keyfile).unwrap_or_default();
            if Some(&body) == super::super::portal::keyfile_body(expected).as_ref()
                || started.elapsed() >= std::time::Duration::from_secs(5)
            {
                return body;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// A switch made between the launch's read of the host and the relay's subscription reaches the
    /// cage: no signal says it, so the relay reads the preference again once it hears the later
    /// ones. The desktop here is dark by the time the relay subscribes, and never says so.
    #[test]
    fn a_switch_made_while_the_launch_was_prepared_is_not_lost() {
        let Some(ran) = beside_a_portal(1, None) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// A switch the desktop signals while the cage runs reaches it. The desktop here is light when
    /// the relay reads it, as at the launch, and dark after: the signal alone says so.
    #[test]
    fn a_switch_signalled_while_the_cage_runs_reaches_it() {
        let Some(ran) = beside_a_portal(2, Some(1)) else {
            skip_incapable!("skipping: no dbus-daemon on PATH");
            return;
        };
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    /// The relay run by [`beside_a_portal`], which has to show a dark host; anywhere else it does
    /// nothing. The seed is on disk when `start` returns, which is before the cage starts.
    #[test]
    #[ignore = "run alone, on a session bus of the test that runs it"]
    fn a_relay_of_a_launch_that_read_a_light_host() {
        crate::testutil::when_run_alone(|dir| {
            let home = Path::new(dir).join("home");
            std::fs::create_dir_all(&home)?;
            let light = super::super::portal::keyfile_body("prefer-light");
            let relay = ThemeRelay::start(
                home.clone(),
                HostTheme {
                    scheme: Some("prefer-light".to_string()),
                    portal_answered: true,
                },
            );
            let body = shown_within(&home, "prefer-dark");
            drop(relay);
            if Some(&body) == super::super::portal::keyfile_body("prefer-dark").as_ref() {
                return Ok(());
            }
            Err(std::io::Error::other(format!(
                "the cage was left with {body:?}, where the seed was {light:?}"
            )))
        });
    }

    /// On a Mac the preference is polled, and a switch made before the first poll is a change from
    /// the seed, not from what the poll finds first.
    #[test]
    fn a_mac_switch_made_before_the_first_poll_is_shown() {
        let dir = crate::testutil::TmpDir::new();
        let home = dir.path().to_path_buf();
        let mut mirror = Mirror {
            home: home.clone(),
            shown: None,
        };
        mirror.show("prefer-light").unwrap();
        let (stop, stopped) = async_channel::bounded::<()>(1);
        let mut polls = 0;
        run_mac_watch(
            &mut mirror,
            &stopped,
            std::time::Duration::from_millis(1),
            || {
                polls += 1;
                if polls == 3 {
                    stop.close();
                }
                Some("prefer-dark".to_string())
            },
        );
        assert_eq!(
            std::fs::read_to_string(home.join(super::super::portal::KEYFILE_REL)).ok(),
            super::super::portal::keyfile_body("prefer-dark")
        );
    }

    /// A source may say again what the cage shows, and the keyfile is written on a change alone: a
    /// rewrite is what tells every app in the cage that the theme changed.
    #[test]
    fn a_scheme_already_shown_is_not_written_again() {
        let dir = crate::testutil::TmpDir::new();
        let keyfile = dir.join(super::super::portal::KEYFILE_REL);
        let mut mirror = Mirror {
            home: dir.path().to_path_buf(),
            shown: None,
        };
        mirror.follow("prefer-dark");
        std::fs::remove_file(&keyfile).expect("the first write made it");
        mirror.follow("prefer-dark");
        assert!(!keyfile.exists(), "the same scheme was written again");
        mirror.follow("prefer-light");
        assert!(keyfile.exists(), "a change was not written");
    }

    /// A first launch has no home when the host's theme is read: the seed is written all the same,
    /// into a home its owner alone reaches, as the launch makes it.
    #[test]
    fn a_first_launchs_seed_makes_a_home_of_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let home = dir.join("apps/demo/home");
        let mut mirror = Mirror {
            home: home.clone(),
            shown: None,
        };
        mirror.show("prefer-dark").unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join(super::super::portal::KEYFILE_REL)).ok(),
            super::super::portal::keyfile_body("prefer-dark")
        );
        let mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the home is {mode:o}");
    }

    /// A seed that cannot be written costs the app its opening theme, and that is said: nothing else
    /// tells why the app opened in the wrong one. The place of the keyfile's directory is taken by a
    /// link here, which the write refuses to follow.
    #[test]
    fn a_seed_that_cannot_be_written_is_said() {
        let dir = crate::testutil::TmpDir::new();
        let ran = crate::testutil::run_within(
            crate::testutil::alone(
                concat!(module_path!(), "::a_relay_refused_the_keyfiles_directory"),
                dir.path(),
            )
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .stdin(std::process::Stdio::null()),
            "the relay of a launch whose keyfile cannot be written",
        );
        assert!(
            ran.ended_well(),
            "the process ended with {}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
        assert!(
            ran.stderr.contains("the host theme could not be written"),
            "{}",
            ran.stderr
        );
    }

    /// The relay run by [`a_seed_that_cannot_be_written_is_said`]; anywhere else it does nothing.
    #[test]
    #[ignore = "run alone, for the test that reads what it says"]
    fn a_relay_refused_the_keyfiles_directory() {
        crate::testutil::when_run_alone(|dir| {
            let home = Path::new(dir).join("home");
            std::fs::create_dir_all(&home)?;
            std::os::unix::fs::symlink(dir, home.join(".config"))?;
            drop(ThemeRelay::start(
                home,
                HostTheme {
                    scheme: Some("prefer-dark".to_string()),
                    portal_answered: true,
                },
            ));
            Ok(())
        });
    }

    /// Of all a desktop signals, the one setting that is the theme is read as one.
    #[test]
    fn a_setting_beside_the_scheme_is_not_read_as_one() {
        let dark = Variant::U32(1);
        let appearance = "org.freedesktop.appearance";
        assert_eq!(
            scheme_told(appearance, "color-scheme", &dark),
            Some("prefer-dark")
        );
        assert_eq!(scheme_told(appearance, "contrast", &dark), None);
        assert_eq!(
            scheme_told("org.gnome.desktop.interface", "color-scheme", &dark),
            None
        );
        let word = Variant::from("prefer-dark");
        assert_eq!(scheme_told(appearance, "color-scheme", &word), None);
    }

    #[test]
    fn extract_u32_reads_a_bare_or_nested_variant() {
        assert_eq!(extract_u32(&Variant::U32(1)), Some(1));
        // The appearance value can arrive wrapped in an extra variant (`v(v(u))`).
        let nested = Variant::Variant(Box::new(Variant::U32(2)));
        assert_eq!(extract_u32(&nested), Some(2));
        // A non-uint value yields nothing rather than a bogus scheme.
        assert_eq!(extract_u32(&Variant::Bool(true)), None);
    }

    #[test]
    fn write_keyfile_writes_the_scheme_body_atomically_and_creates_the_dir() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().to_path_buf();
        let keyfile = home.join(super::super::portal::KEYFILE_REL);

        // First write creates the nested parent dirs and the file.
        write_keyfile(&home, super::super::portal::color_scheme_name(1)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&keyfile).unwrap(),
            super::super::portal::keyfile_body("prefer-dark").expect("a scheme name")
        );

        // A second write replaces the content and leaves no temp file behind. The file is another
        // one: whoever holds the one it took the name of reads that one whole.
        let replaced = std::fs::File::open(&keyfile).unwrap();
        write_keyfile(&home, super::super::portal::color_scheme_name(2)).unwrap();
        assert_eq!(
            std::io::read_to_string(replaced).unwrap(),
            super::super::portal::keyfile_body("prefer-dark").expect("a scheme name"),
            "the file in place was written over"
        );
        assert_eq!(
            std::fs::read_to_string(&keyfile).unwrap(),
            super::super::portal::keyfile_body("prefer-light").expect("a scheme name")
        );
        let temps: Vec<_> = std::fs::read_dir(keyfile.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("keyfile.sbx-tmp")
            })
            .collect();
        assert!(temps.is_empty(), "a temp was left behind: {temps:?}");
    }

    /// A write touches its own temp and no other: two launches of one app in one project share a
    /// home, and their relays answer the same host signal at once. A temp another writer holds is
    /// left where it is; under one shared name each relay would remove the other's on its way in,
    /// and a rename would then publish a file still being written.
    #[test]
    fn a_write_leaves_another_writers_temp_alone() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().to_path_buf();
        let settings = home.join(".config/glib-2.0/settings");
        std::fs::create_dir_all(&settings).unwrap();
        // One this process is writing through, and those another process gives its writes: the
        // numbers this one comes to next, under a pid that is not its own.
        let ours = tmp_name();
        let pid = std::process::id();
        let sequence: u64 = ours
            .strip_prefix(&format!("keyfile.sbx-tmp.{pid}."))
            .and_then(|sequence| sequence.parse().ok())
            .unwrap_or_else(|| panic!("{ours} names no process and write"));
        let theirs: Vec<String> = (sequence..sequence + 64)
            .map(|n| format!("keyfile.sbx-tmp.{}.{n}", pid + 1))
            .chain([ours])
            .collect();
        for name in &theirs {
            std::fs::write(settings.join(name), "another writer's half-written keyfile").unwrap();
        }

        write_keyfile(&home, super::super::portal::color_scheme_name(1)).unwrap();

        for name in &theirs {
            assert_eq!(
                std::fs::read_to_string(settings.join(name)).ok().as_deref(),
                Some("another writer's half-written keyfile"),
                "the write removed or replaced {name}, a temp it does not own"
            );
        }
        assert_eq!(
            std::fs::read_to_string(home.join(super::super::portal::KEYFILE_REL)).unwrap(),
            super::super::portal::keyfile_body("prefer-dark").expect("a scheme name")
        );
    }

    /// The keyfile is written only for one of the three scheme names. Any other value would land
    /// between the quotes of `color-scheme=`, where a quote and a newline add a key of their own.
    #[test]
    fn write_keyfile_writes_nothing_for_a_scheme_outside_the_three_names() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().to_path_buf();
        let keyfile = home.join(super::super::portal::KEYFILE_REL);
        assert!(write_keyfile(&home, "prefer-dark'\ngtk-theme='Evil").is_err());
        assert!(
            !keyfile.exists(),
            "{}",
            std::fs::read_to_string(&keyfile).unwrap_or_default()
        );
    }

    /// The relay writes host-side, with the user's privileges, into a directory the cage holds
    /// read-write. So the only thing standing between a cage-planted symlink and an arbitrary host
    /// file being truncated is that this walk refuses to follow one — at the leaf and at every
    /// directory above it. Both are pinned here, against a real file outside the home that must come
    /// back untouched.
    #[test]
    fn a_symlink_planted_under_the_home_is_refused_and_never_written_through() {
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().join("home");
        let outside = tmp.path().join("outside.txt");
        let untouched = "the cage must not be able to truncate this\n";

        let settings = home.join(".config/glib-2.0/settings");

        // 1. A link at the temp name, pointing at a host file. A path-based `fs::write` would open
        //    it `O_CREAT|O_TRUNC` and follow it, which truncates the target. The temp name is one
        //    this write owns, so the link is *unlinked* rather than followed, and the write then
        //    goes on normally. Planted at the name the write is handed, since the cage could guess
        //    it.
        std::fs::write(&outside, untouched).unwrap();
        std::fs::create_dir_all(&settings).unwrap();
        let planted = "keyfile.sbx-tmp.1.0";
        std::os::unix::fs::symlink(&outside, settings.join(planted)).unwrap();

        let _ = write_keyfile_through(&home, super::super::portal::color_scheme_name(1), planted);

        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            untouched,
            "a link at the temp name was followed out of the home and its target truncated"
        );
        assert_eq!(
            std::fs::read_to_string(home.join(super::super::portal::KEYFILE_REL)).unwrap(),
            super::super::portal::keyfile_body("prefer-dark").expect("a scheme name"),
            "clearing a stale temp must leave the ordinary write working"
        );

        // 2. A link standing in for one of the directories on the way down, pointing at a host
        //    *directory*. This is the shape `create_dir_all` accepts — it stats through the link,
        //    finds a directory, and reports the parents as made — after which every write below
        //    would land in the host directory. Each component is checked separately, because one
        //    `O_NOFOLLOW` missing from the walk is the whole hole.
        let elsewhere = tmp.path().join("elsewhere");
        for (case, plant) in [
            ("the leaf directory", settings.clone()),
            ("a middle directory", home.join(".config/glib-2.0")),
            ("the first directory", home.join(".config")),
        ] {
            let _ = std::fs::remove_dir_all(&home);
            let _ = std::fs::remove_dir_all(&elsewhere);
            std::fs::create_dir_all(&elsewhere).unwrap();
            std::fs::create_dir_all(plant.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &plant).unwrap();

            assert!(write_keyfile(&home, super::super::portal::color_scheme_name(1)).is_err());

            assert_eq!(
                std::fs::read_dir(&elsewhere).unwrap().count(),
                0,
                "{case}: the walk went through the link and wrote outside the home"
            );
            assert_eq!(
                std::fs::read_link(&plant).unwrap(),
                elsewhere,
                "{case}: a refused directory link must be left alone, not replaced"
            );
        }
    }

    /// The gate is the whole safety property of the WSL fallback: a host that is not WSL must not
    /// reach the reader at all. Asserted as an absence — the reader records being called, and the
    /// non-WSL arm proves it was not — because "returns None" is satisfied just as well by a reader
    /// that ran, spawned a process that does not exist there, and failed.
    #[test]
    fn only_a_wsl_host_reaches_the_windows_read() {
        let called = std::cell::Cell::new(false);
        let reader = || {
            called.set(true);
            Some("prefer-dark".to_string())
        };
        assert_eq!(super::windows_fallback(false, reader), None);
        assert!(!called.get(), "a host that is not WSL must spawn nothing");

        let called = std::cell::Cell::new(false);
        let reader = || {
            called.set(true);
            Some("prefer-dark".to_string())
        };
        assert_eq!(
            super::windows_fallback(true, reader),
            Some("prefer-dark".to_string())
        );
        assert!(called.get(), "a WSL host asks Windows");
    }

    /// The two scales are inverted, so this asserts the NAME rather than the number: reading the
    /// registry's `1` as the portal's `1` would open every cage in the opposite theme, and no
    /// numeric assertion would catch it.
    #[test]
    fn the_registry_word_maps_to_the_opposite_numbered_scheme() {
        let line = |v| format!("\n    AppsUseLightTheme    REG_DWORD    {v}\n");
        assert_eq!(
            super::windows_scheme_name(&line("0x1")),
            Some("prefer-light"),
            "apps use the light theme, which the portal numbers 2"
        );
        assert_eq!(
            super::windows_scheme_name(&line("0x0")),
            Some("prefer-dark"),
            "apps do not use the light theme, which the portal numbers 1"
        );
        // And the same value as the portal's own mapping would name it, so the two cannot drift.
        assert_eq!(
            super::windows_scheme_name(&line("0x0")),
            Some(crate::sandbox::portal::color_scheme_name(1))
        );
        assert_eq!(
            super::windows_scheme_name(&line("0x1")),
            Some(crate::sandbox::portal::color_scheme_name(2))
        );
        assert_eq!(super::windows_scheme_name("nothing here"), None);
        assert_eq!(
            super::windows_scheme_name("    AppsUseLightTheme    REG_DWORD    zzz"),
            None
        );
    }

    /// A bus error is named unless it is the session going away: the shapes a teardown race takes
    /// are swallowed, and every other failure is a capability this launch lost.
    #[test]
    fn a_bus_error_warns_unless_it_is_the_session_going_away() {
        // The three shapes a teardown race takes, as the bus reports them. Each must stay silent:
        // a cage outliving its session cannot act on any of them, and a warning there is noise
        // that teaches its reader to skip the next one.
        for quiet in [
            "Connection refused (os error 111)",
            "Broken pipe (os error 32)",
            "Connection reset by peer (os error 104)",
        ] {
            assert!(
                bus_error_is_a_teardown_race(quiet),
                "the relay must swallow a teardown race: {quiet}"
            );
        }

        // Anything else is a capability this launch lost and the user can do something about,
        // so it is named. The permission case is the one that matters: a bus that refuses this
        // cage is a policy the operator wrote, not a race.
        for loud in [
            "Permission denied (os error 13)",
            "No such file or directory (os error 2)",
            "The name org.freedesktop.portal.Desktop was not provided by any .service files",
            "Timed out waiting for a reply",
        ] {
            assert!(
                !bus_error_is_a_teardown_race(loud),
                "the relay must name a failure that is not a teardown race: {loud}"
            );
        }
    }

    /// The gate decides whether an interop process starts, so it is asserted on all four
    /// combinations rather than the one that happens to hold here: the case that matters is the
    /// process that must NOT start off WSL, and that is only provable by naming it.
    #[test]
    fn only_a_wsl_host_whose_portal_stayed_silent_follows_windows() {
        assert!(
            super::relay_follows_windows(false, true),
            "a WSL host with no portal has Windows as its only source"
        );
        assert!(
            !super::relay_follows_windows(true, true),
            "a WSL host whose portal answered is followed on the bus, so the seed and the relay \
             read the same source"
        );
        assert!(
            !super::relay_follows_windows(false, false),
            "a Linux host with no portal starts no interop process — there is none to start"
        );
        assert!(!super::relay_follows_windows(true, false));
    }

    /// The watcher and the launch seed feed the SAME parser, which is the one place the inverted
    /// scales are reconciled. This pins that contract from both ends: the shape the script prints,
    /// and the parser reading it. Changing the script's output format fails here rather than in a
    /// cage that silently stops following the theme.
    #[test]
    fn the_watcher_prints_the_shape_the_seed_parser_reads() {
        assert!(
            super::WATCH_SCRIPT.contains("'    AppsUseLightTheme    REG_DWORD    0x'"),
            "the watcher must print a `reg.exe query` line, not a shape of its own"
        );
        assert_eq!(
            super::windows_scheme_name("    AppsUseLightTheme    REG_DWORD    0x0"),
            Some("prefer-dark"),
            "a single watcher line parses like the multi-line read it imitates"
        );
        assert_eq!(
            super::windows_scheme_name("    AppsUseLightTheme    REG_DWORD    0x1"),
            Some("prefer-light")
        );
    }

    /// `RegNotifyChangeKeyValue`'s last argument is what separates a notification from a poll: with
    /// `fAsynchronous` true the call returns at once and the loop would spin. It is asserted here
    /// because the difference is invisible in a review of the script's shape.
    #[test]
    fn the_watcher_blocks_rather_than_spinning() {
        assert!(
            super::WATCH_SCRIPT.contains("$false, 0x4, [IntPtr]::Zero, $false"),
            "the notify call must be synchronous (fAsynchronous = $false) and filtered on \
             REG_NOTIFY_CHANGE_LAST_SET"
        );
        // And the value is said before the first wait, or a switch made before the watcher started
        // is not shown until the next one.
        let wait = super::WATCH_SCRIPT
            .find("$api::RegNotifyChangeKeyValue($h")
            .expect("the watcher waits");
        let said = super::WATCH_SCRIPT
            .find("[Console]::Out.WriteLine(")
            .expect("the watcher says the value");
        assert!(said < wait, "the watcher waits before it says anything");
    }

    /// The window the delay opens: a cage can end before the watcher is started, and then the
    /// process must not be adopted. Both orders are asserted because only one of them can hang, and
    /// a test that covered the easy order alone would pass on the defect.
    #[test]
    fn a_relay_that_ended_first_refuses_the_watcher_started_after_it() {
        let slot = std::sync::Mutex::new(super::WatchSlot::default());

        // The ordinary order: the thread publishes, and `Drop` later finds the process to kill.
        {
            let guard = slot.lock().unwrap();
            assert!(
                super::may_publish(guard.stopping),
                "a live relay adopts the watcher it started"
            );
        }

        // The order that hung: `Drop` ran during the delay, found no child, and set the flag. The
        // thread wakes afterwards and must kill what it started rather than read it forever.
        slot.lock().unwrap().stopping = true;
        let guard = slot.lock().unwrap();
        assert!(
            !super::may_publish(guard.stopping),
            "a relay that already ended must not adopt a watcher started after it"
        );
        assert!(
            guard.child.is_none(),
            "and `Drop` had nothing to kill, which is exactly why the flag has to carry the stop"
        );
    }

    /// A relay reading its watcher ends with its launch, which ends the watcher: nothing else
    /// closes what the relay reads. The stop is there for the relay to find, so the watch that ends
    /// with it says nothing. The watcher is a program that says nothing and would end long after.
    #[test]
    fn a_relay_reading_its_watcher_ends_with_its_launch() {
        let dir = crate::testutil::TmpDir::new();
        let mut child = std::process::Command::new("sleep")
            .arg("20.371")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("a watcher");
        let said = child.stdout.take().expect("its output");
        let mut mirror = Mirror {
            home: dir.path().to_path_buf(),
            shown: None,
        };
        let (child, stopping) = (Some(child), false);
        let watcher = std::sync::Arc::new(std::sync::Mutex::new(WatchSlot { stopping, child }));
        let relay = ThemeRelay {
            shutdown: async_channel::bounded::<()>(1).0,
            handle: Some(std::thread::spawn(move || {
                run_windows_watch(&mut mirror, said);
            })),
            watcher: std::sync::Arc::clone(&watcher),
        };
        crate::testutil::returns_within(
            std::time::Duration::from_secs(5),
            "the end of a relay that reads its watcher",
            move || drop(relay),
        );
        let mut slot = watcher.lock().unwrap();
        assert!(slot.stopping, "the relay's thread is told of the stop");
        let ended = slot.child.as_mut().unwrap().try_wait().unwrap();
        assert!(ended.is_some_and(|status| !status.success()), "{ended:?}");
    }

    /// A Windows watch that ends while the relay was not told to stop is the watcher dying on its
    /// own, which costs the session its live updates and is said; one that `Drop` ended, by setting
    /// the flag before it kills the watcher, says nothing.
    #[test]
    fn only_a_windows_watch_that_ends_unasked_is_said() {
        assert!(
            super::watch_ended_unasked(false),
            "a watcher that died with the relay still running is worth a word"
        );
        assert!(
            !super::watch_ended_unasked(true),
            "a watch the relay's end stopped is the ordinary end, and silent"
        );
    }

    /// The one order every launch uses: the portal, then Windows, then the Mac, then nothing.
    #[test]
    fn the_source_order_is_portal_then_windows_then_the_mac() {
        use super::{ThemeSource, theme_source};
        assert_eq!(theme_source(true, true, true), ThemeSource::Portal);
        assert_eq!(theme_source(true, false, true), ThemeSource::Portal);
        assert_eq!(theme_source(false, true, false), ThemeSource::Windows);
        assert_eq!(theme_source(false, true, true), ThemeSource::Windows);
        assert_eq!(theme_source(false, false, true), ThemeSource::Mac);
        assert_eq!(theme_source(false, false, false), ThemeSource::Nothing);
    }

    /// The Mac's theme file is read only on a host where it is the Mac's mount.
    #[test]
    fn only_a_mac_guest_reaches_the_macs_theme_file() {
        let called = std::cell::Cell::new(false);
        let reader = || {
            called.set(true);
            Some("prefer-dark".to_string())
        };
        assert_eq!(super::mac_fallback(false, reader), None);
        assert!(!called.get(), "a host without the mount must read nothing");

        let called = std::cell::Cell::new(false);
        let reader = || {
            called.set(true);
            Some("prefer-dark".to_string())
        };
        assert_eq!(
            super::mac_fallback(true, reader),
            Some("prefer-dark".to_string())
        );
        assert!(called.get(), "a Mac guest reads the file");
    }
}

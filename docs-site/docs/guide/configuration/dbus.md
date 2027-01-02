---
sidebar_label: "dbus"
description: "A private desktop portal for the cage: file chooser, theme and notifications, without the host session bus."
---

# `dbus`: a private desktop portal for the cage

A hermetic cage carries no D-Bus session bus, so a graphical app cannot open a **file chooser**
through the desktop portal, **follow the host's light/dark theme** (the `appearance` portal), or
**raise desktop notifications**. Exposing the *host* session bus would be unsafe: it carries the
login keyring (`org.freedesktop.secrets`, every saved password) and every desktop portal. Instead,
`dbus = true` gives the cage its **own private desktop portal**, entirely in-cage:

```toml
gui = "wayland"
dbus = true    # a private in-cage desktop portal (default: false = no bus)
```

| `dbus`  | what the cage gets                                                                    |
|---------|---------------------------------------------------------------------------------------|
| `false` | no session bus (the default)                                                          |
| `true`  | a **private in-cage** portal, an in-cage **file chooser**, host light/dark **theme** (at launch and live), and desktop **notifications** relayed to the host |

`dbus` is a **security field**, honored from the global config or a trusted project, ignored from
an untrusted one, because a session bus sits next to the keyring and the portals.

See also: [`gui`](gui) · [`gpu`](gpu) · [Enforcement stack](../concepts/enforcement) · [The trust gate](../concepts/trust) · [`[app.<name>]`](apps).

## What `dbus = true` provides

A recent Chromium/Electron app opens its file chooser through the desktop portal
(`org.freedesktop.portal.FileChooser`). If that portal were the **host's**, its dialog would be a
host-privileged file manager the cage must not be able to summon: so sbx does not expose the host
bus at all. Instead it stands up a **private** D-Bus session bus **inside** the cage carrying
sbx-provisioned `xdg-desktop-portal` with the reference **GTK backend** (`xdg-desktop-portal-gtk`).
The app probes *that* portal and gets three things:

- **File chooser**: the dialog is **rendered in-cage** by the GTK backend, so by construction it can
  list only the cage's own filesystem (the app's isolated `$HOME`, the project, the
  [`binds`](binds) mounts), because the backend runs in the cage's mount namespace. It is the
  Flatpak model with the cage as the world, and it is **not tied to GNOME**: `xdg-desktop-portal-gtk`
  is the freedesktop *reference* backend (the universal fallback used by sway/XFCE/MATE), depending
  only on the GTK library the Electron app already carries.
- **Theme**, the host light/dark preference is read host-side and seeded into the cage so both the
  app window **and the file chooser** open in the right theme, and a host-side relay mirrors later
  host theme switches into the cage, one made while the launch is still being prepared included, so
  both surfaces **follow the theme live** (the file dialog re-themes even while it is open). Where the host runs no portal the preference is read from
  the desktop the host belongs to: the Windows registry under WSL, and the Mac's appearance in
  a Lima guest on macOS (see [Installation](../getting-started/installation)).

  An app's **own** notifications are relayed to the host's `org.freedesktop.Notifications`
  daemon. A Lima guest on macOS runs none, so there they cross to Notification Center through the
  channel sbx's own refusals take, as a note titled `sandboxed · <app>` with the app's summary
  under it, after the same guards. A Mac note has no line of its own for the sender and shows
  sbx's icon whoever wrote it, so that title is what tells it from a refusal sbx raised, which
  opens with what was refused. Nothing comes back from the Mac: a relayed note offers no buttons,
  is never reported closed to the app, and shows neither the app's icon nor an image it attached.
  A WSL distribution runs none either, and there they become Windows toasts, raised the way sbx's
  own refusals are: titled `sandboxed · <app>`, with the app's summary and body on the two lines
  under it, and with the same one-way limits. A toast is a `powershell.exe` started on the Windows
  side, so a cage has at most four on their way at once, and a call past that fails.

  One file carries it: the GSettings **keyfile** the in-cage portal serves from. A Chromium/Electron
  app is its own portal client and reads the scheme straight off it. A **GTK app** reaches the same
  values, but only because sbx sets `GTK_USE_PORTAL=1` in the cage: GDK consults the settings portal
  only when it believes it is sandboxed, which it decides from that variable or from a Flatpak
  marker the cage does not carry. Without it a GTK window ignores a preference the portal is already
  serving it: the seed lands, the relay rewrites, the portal re-emits, and the window stays on its
  default theme. This is also why sbx sets no `GTK_THEME`: GTK reads that once at start and could
  never follow a switch, whereas the portal channel re-themes a running app.
- **Notifications**, a host-side relay bridges `org.freedesktop.Notifications` on the private bus to
  the host notifications daemon, so the app's desktop notifications work end to end (including
  click-to-focus and dismiss). The relay writes the application name itself, drops an icon that
  names a host file for the daemon to open, passes on only the hints the notifications
  specification defines, less the ones that name a file or an application of the host and less an
  image that holds fewer pixels than it says, and keeps of a body's markup its bold, italic and
  underline alone, a link or an image showing as the text it is written with. It tells the app of no
  capability it does not carry, such as KDE's reply field. It replaces the launch's credentials in
  every string the app sent with their placeholders, folds the name, the title, the button labels
  and the text of a hint to one line, cuts each text to a ceiling, and refuses the two ways of
  asking that a toast stay on screen until it is clicked away: `urgency = critical`, and an expiry
  of `0` or past one minute, which becomes the desktop's own. It runs in `sbx` itself, outside the
  cage's memory limit, so it serves one call at a time and refuses outright a call larger than
  1 MiB, which an icon of 512 by 512 RGBA pixels sent as raw image data already is. Ten
  new notifications may follow one another; past that one a second goes through and the app is told
  the others are refused (`LimitsExceeded`). An app that updates the one it has on screen, to show
  its progress, may do so ten times a second. A caged app's ordinary notification is unaffected.

The **host's** keyring is never exposed: the private bus carries only sbx's own portal, relays
and services, and touches no host socket. What answers `org.freedesktop.secrets` there is a
Secret Service of the cage's own, whose keyring file lives in the isolated `$HOME` and holds
nothing the host keyring holds; [Scope](#scope) says what that buys and what it costs.

This posture:

- **requires `gui = "wayland"`**, the GTK backend renders through the compositor, so without a
  display it cannot start and the file chooser never appears;
- is **unaffected by the network posture**: the private bus is internal, so it works even under
  `network = "shared"`;
- is **best-effort**, if the portal stack cannot be provisioned, the app runs without an in-cage
  portal (its file chooser falls back to its own dialog); if the host theme cannot be read, or
  cannot be written into the cage's home, the app opens in the theme it last had there, or its
  default; if there is no host notifications daemon, notifications are simply
  absent. None of these fail the launch. Neither does a step that fails inside the cage: if the
  private bus does not start, or if the cage's Secret Service does not start or does not answer in
  time, a line starting `sbx:` on the app's standard error says which, and the app runs without it.

The in-cage front-end activates every portal backend interface in-cage (Screenshot, ScreenCast, …),
not only the file chooser. This adds **no** reach beyond what the display hole already grants: those
backends are confined to the cage's namespaces (PipeWire unconnected), and the only host resource in
the cage is the Wayland socket `gui = "wayland"` bound. So the compositor-dependent isolation caveat
for that socket (Mutter safe; wlroots exposes screen-capture/input-injection: see [`gui`](gui))
governs these interfaces too.

The bus is started ahead of the filter [`[proc]`](proc) and [`[fs] scan`](fs) put on the cage's
command, and the app decides what it launches: a service, the environment that service gets, the
handler an address opens. A program one of them refuses the app still runs when the bus starts it,
so a launch that has both says the filter does not cover it. Leave `dbus` off where the rules must
hold.

## Most useful with a display

`dbus = true` needs `gui = "wayland"` (its GTK backend renders on the compositor), and its point is a
graphical app's file chooser, theme, and notifications, so it is normally paired with
[`gpu = true`](gpu) as well.

## Why it is trusted-only

A session bus is where the login keyring and the desktop portals live. Standing one up for in-cage
code is a choice only a trusted operator makes, so an untrusted project's `dbus` posture is dropped,
and a globally-declared app keeps its `dbus` posture even under an untrusted project (an agent runs
*on* untrusted code without that code opening, or closing, the app's portal).

## Per-app posture

An `[app.<name>]` `dbus = true`/`false` (or `dbus` in an imported profile) sets the posture **for
that app's launches**, overriding the baseline and gated the same way. An untrusted project's app
`dbus` is dropped.

```toml
[app.desktop]
dbus = true
```

## One-shot override

To set the D-Bus posture for a single launch without editing the file, use `--dbus` or `SBX_DBUS`:

```sh
sbx app run opencode-desktop --dbus=false   # no portal for this launch
sbx run --dbus -- some-gtk-app          # bare --dbus means true (the in-cage portal)
```

Bare `--dbus` means `true`; the inline forms are `--dbus=true` and `--dbus=false` (it never takes a
space-separated value). Like the config field it is trusted by invocation, and a non-boolean value
(`--dbus=incage`) is a fail-closed usage error. The command line beats the environment, and both beat
the config file. See [One-shot overrides](overrides).

## Viewing the effective posture

```sh
sbx config show                # a `dbus:` line only when it is enabled
sbx config show --app desktop            # tagged default, inherited or set by the app
sbx config show --app desktop --details  # plus the postures no layer set (folded by default)
```

## Scope

The portal ships the file chooser, theme, and notifications; a **tray icon** (StatusNotifier) is
deliberately not provided.

The **host's** keyring is never exposed. The cage gets one of its **own** instead: a Secret Service
(`org.freedesktop.secrets`) on the same private bus, whose keyring file lives in the app's isolated
`$HOME` and holds nothing the host keyring holds. That is what lets a login survive a relaunch, and
several Electron apps now refuse to finish starting when no Secret Service answers at all.

Two things follow. The keyring is unlocked with a fixed passphrase, because it must reopen on every
later launch and nobody is there to type one; it is therefore only as strong as the isolated home it
sits in, which under sbx's same-uid model the user can read anyway. And Chromium does **not** choose
its credential backend from what is on the bus: it reads `XDG_CURRENT_DESKTOP`, which a cage does not
set, so it falls back to the plaintext store unless the app's `cmd` names the backend with
`--password-store=gnome-libsecret`. The shipped Electron profiles that carry `dbus = true` name it. A
profile without a bus has no keyring to name, so it stays there: naming the backend would leave the
app with no credential storage at all rather than a weak one.

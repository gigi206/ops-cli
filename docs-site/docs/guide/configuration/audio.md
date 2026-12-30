---
sidebar_label: "audio"
description: "Microphone and playback in a cage that otherwise carries no audio."
---

# `audio`: microphone and playback

A hermetic cage carries no audio: no PulseAudio/PipeWire socket and no PulseAudio client
library, so a graphical app (Chromium/Electron) cannot open a capture or playback stream: its
**microphone and sound are silently unavailable**. `audio = true` lets a **trusted** config
open audio.

```toml
gui = "wayland"
audio = true
```

`audio` is a **security field**, honored from the global config or a trusted project, ignored
from an untrusted one, because the PulseAudio bus is not per-client isolated: a connected
client can capture the microphone **and every system-audio `.monitor` source** (record whatever
is playing on the host). It defaults to `false` (no audio access).

See also: [`gui`](gui) · [`gpu`](gpu) · [`dbus`](dbus) · [Enforcement stack](../concepts/enforcement) · [The trust gate](../concepts/trust) · [`[app.<name>]`](apps).

## What `audio = true` provides

Everything is supplied automatically: no paths to write. It covers **both** kinds of Linux audio
client:

**The host PulseAudio socket.** `$XDG_RUNTIME_DIR/pulse/native` (which a PipeWire host exposes
through `pipewire-pulse`, and a native PulseAudio host creates directly) is bound **read-only**
into the cage at a fixed path and named through `PULSE_SERVER`. Same-uid, so a read-only bind
still permits `connect()` (exactly like the Wayland socket).

Under WSL the audio host is Windows, and the socket it serves is
`/mnt/wslg/runtime-dir/pulse/native`. WSLg usually drops a symlink at the runtime-dir path above, so
the ordinary lookup reaches it; that link is created by a third party, though, so it is absent
before the first WSLg client runs and on a distro that never publishes it. sbx therefore tries the
runtime-dir path first, and falls back to WSLg's own path when the kernel is a WSL one. A distro
publishing its own socket still answers for itself, because the runtime-dir candidate comes first.
A candidate path that holds anything but a socket, reached directly or through a link, is passed
over.

Under a Lima guest on macOS the guest created from the template this repository ships runs
PipeWire with `pipewire-pulse` behind a virtio-sound device played through the Mac's default
output, so everything below applies unchanged: what reaches the cage is an ordinary Linux
sound server on an ordinary Linux host. Playback only: Lima 2.2.1 attaches no capture stream,
so the guest has no microphone to offer. See
[Running under Lima](../getting-started/installation#running-under-lima-macos).

**For a native PulseAudio client** (Chromium/Electron): the **PulseAudio client library**
(`libpulse.so.0`) is provisioned into sbx's own store and put on the app's loader search path
(`LD_LIBRARY_PATH`). Chromium loads it by soname, and it is absent from a packaged app's own
closure (which carries only ALSA), so without it the PulseAudio backend never loads.

**For an ALSA client** (a terminal tool whose voice mode uses `cpal`/PortAudio/`arecord`): these
speak the ALSA API and do **not** honor `PULSE_SERVER`, so sbx adds the standard **ALSA→PulseAudio
compatibility shim**, the `alsa-plugins` `pcm_pulse`/`ctl_pulse` plugins plus a generated
`asound.conf` routing the default PCM/control to `pulse` (`ALSA_CONFIG_DIR`/`ALSA_PLUGIN_DIR`
point ALSA at them). An ALSA `default` capture/playback is then transparently routed to the same
PulseAudio socket, the same mechanism a desktop uses to let ALSA apps reach PipeWire. `libasound`
itself is provisioned too, for a CLI binary that does not carry its own.

**For a Python voice stack** (`sounddevice` over PortAudio): Python's
`ctypes.util.find_library` does not consult `LD_LIBRARY_PATH` (on Linux it asks `ldconfig`,
`gcc` or `ld`, none of which a hermetic cage carries), so when PortAudio is provisioned sbx
puts a directory holding a `sitecustomize.py` on `PYTHONPATH`. It lets `find_library` fall back
to scanning `LD_LIBRARY_PATH`, and, when `SSL_CERT_FILE` is set, makes `certifi` return that
bundle, so a `certifi`-pinned client trusts the CA the proxy presents. A `PYTHONPATH` the
project sets in its `.sbx.toml` `[env]` keeps its entries, and sbx's directory stays in front
of them instead of being replaced. Python imports one `sitecustomize` only, sbx's here, which
runs the next one on the path itself: a project's own still applies, and so does the one every
Python of nixpkgs ships, which makes the packages of a `withPackages` environment visible to
its commands. A `PYTHONPATH` set in the project's mise `[env]` is kept the same way in the
cage's environment, but a Python that mise itself starts, through a shim or `mise exec`, is
handed mise's value again, alone, and the shim is not loaded. The launch says so in a note
naming the shim's directory: under `audio = true`, set `PYTHONPATH` in `.sbx.toml` rather than
in mise's `[env]`.

The base C++ runtime (`libstdc++`) follows these libraries on `LD_LIBRARY_PATH`, so a voice
engine's `dlopen`ed native library (ctranslate2, onnxruntime) finds it. The base glibc does not:
that path is searched ahead of a nix binary's own `RUNPATH`, and a binary built against a newer
glibc, such as the mise an `sbx upgrade` rolled forward, would load the older one and refuse to
start. An `LD_LIBRARY_PATH` the project sets keeps its own directories first and these after
them, so sound still loads (see [`env`](env#precedence)).

Everything is hermetic (the same pinned nixpkgs as the app, no host library path). The socket bind
and `PULSE_SERVER` are firm; the client libraries and the ALSA shim are **best-effort**: if they
cannot be provisioned (no network on a first launch), the app still runs, it simply finds no audio
client and has no sound, rather than failing the launch. On a host with no sound server socket at
either path, the launch warns, binds nothing and runs without audio.

> **ALSA is not deprecated.** It is the Linux kernel sound layer that every audio server (PulseAudio,
> PipeWire) runs on top of; `libasound` and the `alsa-plugins` pulse bridge are standard and
> maintained. The shim is the normal way an ALSA application reaches a PulseAudio/PipeWire server,
> not a workaround.

## PipeWire and PulseAudio

Most modern desktops run **PipeWire**, which ships a PulseAudio-compatible server
(`pipewire-pulse`) exposing the very socket `audio = true` binds. A classic PulseAudio host
works identically. The app talks the PulseAudio protocol either way: no PipeWire-native client
is required for the microphone.

## Most useful with a display

`audio = true` is independent of `gui`, but its point is a graphical app's microphone and sound,
so it is normally paired with `gui = "wayland"`.

## Why it is trusted-only

The PulseAudio bus grants a connected client the microphone **and** every `.monitor` source, that is, the ability to record all system audio output (other apps, a meeting), not only the
microphone. That is a choice only a trusted operator makes, so an untrusted project's `audio`
posture is dropped, and a globally-declared app keeps its audio posture even under an untrusted
project (an agent runs *on* untrusted code without that code opening, or closing, the app's
microphone access).

### Sound server modules

The same socket carries more than sound. A PulseAudio client may ask the server to **load a
module**, and PipeWire and PulseAudio both allow it by default. A module runs in the host's sound
server, outside the cage: some listen on a network port or connect to another machine
(`module-native-protocol-tcp`, `module-simple-protocol-tcp`, `module-tunnel-sink`,
`module-rtp-send`), others create a named pipe on the host (`module-pipe-sink`).

**The cage's [`network`](network) posture does not cover them.** It governs the traffic of the
cage, and a filtered or absent network beside `audio = true` says nothing of what the sound server
is asked to do. `sbx` binds the socket and does not filter what is said over it, so grant `audio`
to an app you would also let reach the network.

A host where nothing loads modules on demand can refuse them, which closes this for every client of
the socket. Under PipeWire:

```
# ~/.config/pipewire/pipewire-pulse.conf.d/no-module-loading.conf
pulse.properties = {
    pulse.allow-module-loading = false
}
```

followed by `systemctl --user restart pipewire-pulse`. Under PulseAudio the setting is
`allow-module-loading = no` in `~/.config/pulse/daemon.conf`; its manual warns that features such as
hot-plugging a device stop working with it.

## Per-app posture

An `[app.<name>]` `audio = true`/`false` (or `audio` in an imported profile) sets the posture
**for that app's launches**, overriding the baseline and gated the same way. An untrusted
project's app `audio` is dropped.

```toml
[app.desktop]
audio = true
```

## One-shot override

To set the audio posture for a single launch without editing the file, use `--audio` or
`SBX_AUDIO`:

```sh
sbx app run claude-desktop --audio        # bare --audio means true
sbx app run claude-desktop --audio=false  # disable the profile's audio for this launch
```

`--audio` is a boolean: bare `--audio` means `true`, or write `--audio=true` / `--audio=false`
(it never takes a space-separated value, so it cannot swallow a following app name). Like the
config field it is trusted by invocation. The command line beats the environment, and both beat
the config file. See [One-shot overrides](overrides).

## Viewing the effective posture

```sh
sbx config show                # an `audio:` line only when it is enabled
sbx config show --app desktop            # tagged default, inherited or set by the app
sbx config show --app desktop --details  # plus the postures no layer set (folded by default)
```

## Access, not new privilege

`audio = true` binds the host audio socket; whether a process may capture, or load a module, is
still governed by the host's audio server and the uid the cage runs as (same-uid): exactly as on the
host. `sbx` grants access to the server, not a privilege your own programs lack. It remains a
**capability** the cage did not have: the microphone, all system audio, and what the server does on a
client's behalf outside the cage, which is why it is off by default and trusted-only.

//! Audio (microphone + playback) for an app in the cage, via PulseAudio.
//!
//! A hermetic cage carries no audio: no audio-server socket and no client libraries, so an app
//! cannot open a capture or playback stream — its microphone and sound are silently unavailable.
//! When `audio = true` a trusted config opens audio, covering the kinds of Linux audio client:
//!
//! 1. **A native PulseAudio client** (Chromium/Electron): sbx provisions the PulseAudio client
//!    library (`libpulse.so.0`, absent from an autoPatchelf'd app's closure, which carries only
//!    ALSA) and puts it on the app's loader path (`LD_LIBRARY_PATH`); the client connects to the
//!    bound socket named by `PULSE_SERVER`.
//! 2. **An ALSA client** (a CLI tool using `cpal`/`arecord`, e.g. a terminal agent's voice mode):
//!    these speak the ALSA API (`libasound`) and do **not** honor `PULSE_SERVER`, so sbx adds the
//!    standard ALSA→PulseAudio compatibility shim — `alsa-plugins` (the `pcm_pulse`/`ctl_pulse`
//!    plugins) plus an `asound.conf` routing the default PCM/CTL to `pulse` — so an ALSA `default`
//!    capture/playback is transparently routed to the same PulseAudio socket. `libasound` itself is
//!    provisioned too (on `LD_LIBRARY_PATH`) for a CLI binary that does not carry its own.
//! 3. **A PortAudio client** (e.g. a Python tool such as `sounddevice`): PortAudio speaks ALSA under
//!    the hood, so it rides the shim from (2) — but the tool must first `dlopen`
//!    `libportaudio.so.2`, which the cage lacks, so sbx provisions `portaudio` onto
//!    `LD_LIBRARY_PATH`.
//!
//! Delivery is **runtime-agnostic**: putting the client libraries (libpulse, libasound, portaudio) on
//! `LD_LIBRARY_PATH` is all a C/C++/Rust/Node tool needs — they load a native library the normal way
//! (`dlopen` a soname, or RUNPATH), which honors `LD_LIBRARY_PATH`. That path is proven for C
//! (`arecord`), C++ (Electron/libpulse), and Rust (`cpal`/libasound). **Python is the one exception**:
//! `ctypes.util.find_library(name)` does NOT consult `LD_LIBRARY_PATH` — on Linux it shells out to
//! `ldconfig`/`gcc`/`ld`, none of which a hermetic cage carries, so it always returns `None` and
//! `sounddevice` cannot locate PortAudio. So sbx additionally stages a `sitecustomize.py` (on
//! `PYTHONPATH`) that makes `find_library` fall back to scanning `LD_LIBRARY_PATH`. This is **not**
//! Python favoritism — it is a targeted patch for a Python-specific discovery defect; it is inert for
//! any non-Python runtime (`PYTHONPATH` is a no-op for them), generic across ctypes consumers, and
//! staged only under `audio = true`.
//!
//! The host PulseAudio socket (`$XDG_RUNTIME_DIR/pulse/native`, which a PipeWire host exposes via
//! `pipewire-pulse`) is bound **read-only** into the cage at a fixed path and named through
//! `PULSE_SERVER`. Same-uid, so a read-only bind still permits `connect()` (like the Wayland socket).
//!
//! Capability: the PulseAudio bus is **not** per-client isolated — a connected client can capture the
//! microphone AND every `.monitor` source (record whatever is playing on the host), not only the
//! microphone. It may also ask the server to load a module, which both servers allow unless their
//! configuration refuses it, and a module runs in the host's sound server: some listen on a port,
//! connect to another machine or create a named pipe, outside the cage and its egress proxy. Nothing
//! here filters the protocol, so the network posture does not bound what the socket reaches. That is
//! why `audio = true` is trusted-only, like `gpu`/`dbus`.
//!
//! The wiring itself is the same in every network posture: the socket is bound directly by path
//! (filesystem-scoped), so `network = "shared"` exposes no more of the server than `audio = true`
//! already grants (unlike an abstract-namespace D-Bus socket reachable around a proxy in the shared
//! netns).
//!
//! Best-effort throughout: a failed provision, or the absence of a host socket, degrades to a cage
//! without audio (a warning), never a failed launch. The socket bind + `PULSE_SERVER` are firm
//! (independent of provisioning); the client libraries and the ALSA shim are best-effort.

use crate::store::{self, Layout};
use std::io;
use std::path::{Path, PathBuf};

/// The PulseAudio client library: `(nixpkgs attribute, a file the output must contain, gcroot name)`.
/// `lib/libpulse.so.0` is the client library a native PulseAudio client (Chromium) `dlopen`s.
const LIBPULSE: (&str, &str, &str) = ("libpulseaudio", "lib/libpulse.so.0", "libpulseaudio");
/// The ALSA client library, so a CLI binary that does not carry its own `libasound.so.2` finds one
/// (and its `share/alsa/alsa.conf`, the base config that loads the plugins).
const ALSA_LIB: (&str, &str, &str) = ("alsa-lib", "lib/libasound.so.2", "alsa-lib");
/// The ALSA→PulseAudio compatibility plugins: `libasound_module_pcm_pulse.so` (and the ctl twin) let
/// an ALSA `default` device route to a PulseAudio server. This is the standard, maintained bridge —
/// the same mechanism a desktop uses to let ALSA apps reach PipeWire's `pipewire-pulse`.
const ALSA_PLUGINS: (&str, &str, &str) = (
    "alsa-plugins",
    "lib/alsa-lib/libasound_module_pcm_pulse.so",
    "alsa-plugins",
);
/// PortAudio, which a Python audio tool such as `sounddevice` `dlopen`s (`lib/libportaudio.so.2`).
/// PortAudio speaks ALSA, so it rides the ALSA→PulseAudio shim; provisioned only alongside it.
const PORTAUDIO: (&str, &str, &str) = ("portaudio", "lib/libportaudio.so.2", "portaudio");

/// The fixed cage path the `find_library` shim directory is bound at, placed on `PYTHONPATH` so its
/// `sitecustomize.py` runs at interpreter startup (parity with the other fixed cage paths).
pub(crate) const PYSHIM_INCAGE: &str = "/opt/sbx/audio-pyshim";

/// A `sitecustomize.py` for the Python voice stack, patching two ecosystem quirks a hermetic MITM
/// cage exposes. **(1)** `ctypes.util.find_library` falls back to scanning `LD_LIBRARY_PATH` for a
/// matching `lib<name>.so*`: a hermetic cage has no `ldconfig`/`gcc`/`ld`, so the stock `find_library`
/// (which shells out to one of those) always returns `None` — breaking any package that loads a native
/// library by name, notably `sounddevice`, which resolves PortAudio via `find_library('portaudio')`.
/// Its full path is then `dlopen`ed directly. **(2)** `certifi.where()` returns `SSL_CERT_FILE` when
/// set: a certifi-pinned TLS client (edge-tts's read-aloud) verifies against certifi's Mozilla bundle
/// and ignores `SSL_CERT_FILE`, so under the egress allowlist it rejects sbx's per-session MITM CA;
/// this makes it trust the same CA sbx already exports to every other client. Both patches are
/// additive/conditional (find_library only extends the stock lookup; certifi only when SSL_CERT_FILE
/// is set) and generic (any ctypes / any certifi consumer benefits). Fixed and sbx-controlled (no
/// interpolation), so it is safe to stage verbatim.
///
/// Python imports only the first `sitecustomize` on `sys.path`, so this one runs the next one there
/// itself: every Python of nixpkgs ships one, which makes the packages of a `withPackages`
/// environment visible to its commands, and a project may have its own.
const SITECUSTOMIZE: &str = include_str!("audio_sitecustomize.py");

/// The fixed cage path the host PulseAudio socket is bound at (parity with the portal and dbus
/// sockets under `/run/sbx-*`), named through `PULSE_SERVER` — so audio does not depend on the
/// Wayland hole's `XDG_RUNTIME_DIR`, and a project `[env]` re-pointing `PULSE_SERVER` only self-DoSes.
pub(crate) const CAGE_SOCK: &str = "/run/sbx-pulse";
/// The in-cage path the generated `asound.conf` is bound at. The base `alsa.conf` (from `alsa-lib`,
/// located via `ALSA_CONFIG_DIR`) includes this file, so its `default`→`pulse` routing takes effect.
pub(crate) const ASOUND_CONF_INCAGE: &str = "/etc/asound.conf";

/// The ALSA configuration routing the default PCM and control to PulseAudio. Fixed and sbx-controlled
/// (no interpolation), so it is safe to bind verbatim.
const ASOUND_CONF: &str = "pcm.!default {\n    type pulse\n}\nctl.!default {\n    type pulse\n}\n";

/// The ALSA→PulseAudio compatibility shim (`alsa-plugins` + `asound.conf`), for ALSA clients. This is
/// a **best-effort add-on** over the core native-PulseAudio layer: it can fail to provision (e.g.
/// `alsa-plugins` not in the cache) without sinking audio for a native-PulseAudio app (Electron).
pub(crate) struct AlsaShim {
    /// `alsa-lib`'s `share/alsa` directory (holds `alsa.conf`), for `ALSA_CONFIG_DIR`.
    pub(crate) config_dir: PathBuf,
    /// `alsa-plugins`' plugin directory, for `ALSA_PLUGIN_DIR` (where `libasound` loads the pulse
    /// plugin from).
    pub(crate) plugin_dir: PathBuf,
    /// The staged `asound.conf`, to bind read-only at [`ASOUND_CONF_INCAGE`].
    pub(crate) asound_conf: PathBuf,
}

/// The provisioned audio userspace: the store roots to seed into the project store (so the cage reads
/// the libraries through `/nix`), the library directories for `LD_LIBRARY_PATH`, and — when it
/// provisioned — the ALSA→PulseAudio shim.
pub(crate) struct AudioLayer {
    /// The store roots to seed like mesa and the fonts: libpulseaudio always, plus the ALSA userspace
    /// (alsa-lib + alsa-plugins) when the shim provisioned.
    pub(crate) roots: Vec<PathBuf>,
    /// The library directories to add to `LD_LIBRARY_PATH`: libpulse always, plus libasound when the
    /// shim provisioned.
    pub(crate) lib_dirs: Vec<PathBuf>,
    /// The ALSA→PulseAudio shim, present only when it provisioned. `None` still leaves a working
    /// native-PulseAudio layer (Electron) — the ALSA add-on is decoupled from the core.
    pub(crate) alsa: Option<AlsaShim>,
    /// The staged `find_library` shim directory (holding `sitecustomize.py`), present only when
    /// PortAudio provisioned. Bound read-only at [`PYSHIM_INCAGE`] and placed on `PYTHONPATH`, it
    /// lets a Python PortAudio tool (`sounddevice`) locate `libportaudio.so.2` on `LD_LIBRARY_PATH`.
    /// `None` leaves ALSA-direct capture (arecord/cpal) working — PortAudio support rides the shim
    /// but is decoupled from it.
    pub(crate) pyshim: Option<PathBuf>,
}

/// Provision the audio userspace into sbx's store against the pinned `nixpkgs`. The gcroots are keyed
/// by revision (`<data>/gcroots/audio/<rev>/…`), shared across every project on the same channel —
/// like mesa and the fonts.
///
/// The native-PulseAudio client library (`libpulseaudio`) is the **core**: if it fails, there is no
/// audio (`Err`) and the caller degrades to a cage without audio. The **ALSA→pulse shim**
/// (`alsa-lib`, `alsa-plugins`, and the `asound.conf`) is a **best-effort add-on**: a failure to
/// provision it warns and returns a layer with `alsa: None`, so a native-PulseAudio app (Electron,
/// the proven flagship path) still gets audio even though the ALSA CLI path would not. This
/// decoupling keeps the new ALSA dependency from being able to break the pre-existing Electron path.
pub(crate) fn provision(nix: &Path, layout: &Layout, nixpkgs: &str) -> io::Result<AudioLayer> {
    let base = layout
        .data_dir()
        .join("gcroots")
        .join("audio")
        .join(store::revision_of(nixpkgs));
    let provision_one = |attr_marker_name: (&str, &str, &str)| {
        let (attr, marker, name) = attr_marker_name;
        store::provision(nix, layout, &base.join(name), nixpkgs, attr, marker)
    };
    // Core — a failure here means no audio at all.
    let pulse_root = provision_one(LIBPULSE)?;
    let mut roots = vec![pulse_root.clone()];
    let mut lib_dirs = vec![pulse_root.join("lib")];

    // Best-effort ALSA→pulse shim — a failure leaves the native-PulseAudio layer intact.
    let mut pyshim = None;
    // A store path is logical: what it holds is read through the store's place on this host.
    let present = |logical: &Path| store::physical_path(layout, logical).is_dir();
    let alsa = match provision_alsa_shim(&provision_one, &present, layout.data_dir()) {
        Ok((alsa_lib_root, plugins_root, asound_conf)) => {
            let shim = AlsaShim {
                config_dir: alsa_lib_root.join(ALSA_CONFIG_DIR),
                plugin_dir: plugins_root.join("lib/alsa-lib"),
                asound_conf,
            };
            lib_dirs.push(alsa_lib_root.join("lib"));
            roots.push(alsa_lib_root);
            roots.push(plugins_root);
            // PortAudio (sounddevice) support builds on the ALSA backend just wired: provision
            // `libportaudio` and stage the `find_library` shim. Best-effort within the shim — a
            // failure leaves ALSA-direct capture (arecord/cpal) working; only a Python PortAudio tool
            // loses audio, so it must not sink the ALSA layer.
            match provision_portaudio(&provision_one, layout.data_dir()) {
                Ok((pa_root, shim_dir)) => {
                    lib_dirs.push(pa_root.join("lib"));
                    roots.push(pa_root);
                    pyshim = Some(shim_dir);
                }
                Err(e) => crate::diag::warn(&format!(
                    "`audio = true`: PortAudio support could not be provisioned ({e}) — ALSA-direct \
                     capture still works, but a Python PortAudio tool (e.g. `sounddevice`) will not"
                )),
            }
            Some(shim)
        }
        Err(e) => {
            crate::diag::warn(&format!(
                "`audio = true`: the ALSA→PulseAudio shim could not be provisioned ({e}) — a \
                 native-PulseAudio app (Electron) still has audio, but an ALSA-based CLI voice tool \
                 will not capture"
            ));
            None
        }
    };
    Ok(AudioLayer {
        roots,
        lib_dirs,
        alsa,
        pyshim,
    })
}

/// Where in `alsa-lib`'s output its base configuration lives (`alsa.conf`, which loads the
/// plugins): the directory `ALSA_CONFIG_DIR` names.
const ALSA_CONFIG_DIR: &str = "share/alsa";

/// Provision the ALSA shim's two store paths and stage the `asound.conf`. Returned as raw paths so
/// [`provision`] can add them to the seed roots; any failure propagates and the caller degrades to a
/// layer without the shim.
///
/// A provision proves the one file its marker names, the library here. The configuration the shim
/// points ALSA at is another directory of the same output, which no marker reaches, so it is asked
/// of `present` (whether a store path is a directory on this host): an output that stopped carrying
/// it is a shim that cannot work, said by the caller's warning rather than left to fail inside ALSA.
fn provision_alsa_shim(
    provision_one: &impl Fn((&str, &str, &str)) -> io::Result<PathBuf>,
    present: &impl Fn(&Path) -> bool,
    data_dir: &Path,
) -> io::Result<(PathBuf, PathBuf, PathBuf)> {
    let alsa_lib_root = provision_one(ALSA_LIB)?;
    if !present(&alsa_lib_root.join(ALSA_CONFIG_DIR)) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("`alsa-lib` carries no `{ALSA_CONFIG_DIR}` to point ALSA at"),
        ));
    }
    let plugins_root = provision_one(ALSA_PLUGINS)?;
    let asound_conf = stage_asound_conf(data_dir)?;
    Ok((alsa_lib_root, plugins_root, asound_conf))
}

/// Provision PortAudio and stage the `find_library` shim, so a Python PortAudio tool (`sounddevice`)
/// can locate and `dlopen` `libportaudio.so.2`. Returned as `(portaudio root, shim dir)` so
/// [`provision`] can seed the root and carry the shim dir (bound at [`PYSHIM_INCAGE`]). Best-effort:
/// any failure propagates and the caller keeps the ALSA-direct layer.
fn provision_portaudio(
    provision_one: &impl Fn((&str, &str, &str)) -> io::Result<PathBuf>,
    data_dir: &Path,
) -> io::Result<(PathBuf, PathBuf)> {
    let pa_root = provision_one(PORTAUDIO)?;
    let pyshim_dir = stage_pyshim(data_dir)?;
    Ok((pa_root, pyshim_dir))
}

/// Stage the fixed `asound.conf` under the data dir. The content is constant, so a present file is
/// already correct (idempotent).
fn stage_asound_conf(data_dir: &Path) -> io::Result<PathBuf> {
    stage_atomically(&data_dir.join("audio"), "asound.conf", ASOUND_CONF)
}

/// Stage the `find_library` shim (`sitecustomize.py`) in its own directory under the data dir, and
/// return that **directory** (to bind at [`PYSHIM_INCAGE`] and put on `PYTHONPATH`). A dedicated dir
/// so `PYTHONPATH` exposes only this one file, not the whole `audio/` staging area.
fn stage_pyshim(data_dir: &Path) -> io::Result<PathBuf> {
    let dir = data_dir.join("audio").join("pyshim");
    stage_atomically(&dir, "sitecustomize.py", SITECUSTOMIZE)?;
    Ok(dir)
}

/// Atomically stage `content` at `dir/name` (temp + `rename`), creating `dir`. Re-stages whenever the
/// on-disk bytes differ from `content` — the content is fixed within one sbx build but CHANGES across
/// releases (a new binary ships an updated shim/config), so a skip-if-present would pin a stale file
/// forever. An atomic `rename` replaces in place; a concurrent launch writing the identical bytes is
/// harmless (last writer wins with the same content). Returns the staged file path.
fn stage_atomically(dir: &Path, name: &str, content: &str) -> io::Result<PathBuf> {
    let file = dir.join(name);
    super::atomicfile::write_atomic_if_changed(&file, content.as_bytes())?;
    Ok(file)
}

/// Where WSLg publishes the host PulseAudio socket.
///
/// Under WSL the audio host is Windows, and this is the path it serves. `$XDG_RUNTIME_DIR/pulse/native`
/// usually *reaches* it — WSLg drops a symlink there — but that link is created by a third party, so
/// it is absent before the first WSLg client runs and on a distro that never publishes it. Naming the
/// real path is what makes audio work in those cases rather than silently not.
pub(crate) const WSLG_SOCK: &str = "/mnt/wslg/runtime-dir/pulse/native";

/// The host PulseAudio sockets to try, in order. A PipeWire host exposes the runtime-dir path through
/// `pipewire-pulse`; a native PulseAudio host creates the same path; under WSL, [`WSLG_SOCK`] is the
/// one Windows actually serves. Pure over the runtime dir and the WSL flag so it is unit-tested.
///
/// Empty when there is nothing to try (`$XDG_RUNTIME_DIR` unset or empty, off WSL) — the caller then
/// degrades to a cage without audio. The runtime-dir candidate comes first even on WSL, because a
/// distro that publishes its own socket there is answering for itself.
pub(crate) fn host_sockets(runtime_dir: Option<&str>, is_wsl: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = runtime_dir.filter(|d| !d.is_empty()) {
        out.push(PathBuf::from(dir).join("pulse/native"));
    }
    if is_wsl {
        out.push(PathBuf::from(WSLG_SOCK));
    }
    out
}

/// What to say when [`host_sockets`] named candidates and none of them held a socket.
///
/// Built from the very list that was searched rather than from a literal, so it can neither name a
/// path this launch did not try nor omit one it did. The two spellings each carried a hand-written
/// sentence before, and a third candidate added to the search would have left both saying something
/// false with nothing to catch it.
///
/// The runtime-dir candidate is built from `$XDG_RUNTIME_DIR` as the environment gives it, and
/// `diag::warn` keeps line breaks, so each path is written the way [`crate::diag::visible_path`]
/// writes it.
///
/// An empty list is its own answer, and a different fact from having looked and found nothing: a
/// host with no `$XDG_RUNTIME_DIR`, off WSL, is told there was nothing to look for rather than being
/// sent to a path that was never a candidate.
pub(crate) fn no_socket_warning(candidates: &[PathBuf]) -> String {
    if candidates.is_empty() {
        return "`audio = true` but there was no PulseAudio socket to look for: \
                `XDG_RUNTIME_DIR` is unset and this host is not WSL — the app runs without audio"
            .to_string();
    }
    let named = candidates
        .iter()
        .map(|p| format!("`{}`", crate::diag::visible_path(p)))
        .collect::<Vec<_>>()
        .join(" or ");
    format!(
        "`audio = true` but no PulseAudio socket was found at {named} — the app runs without audio"
    )
}

/// The variable that points a client at the cage's audio socket. Named because a broker plugin's
/// manifest may not claim it ([`super::CHANNEL_ENV_KEYS`]).
pub(crate) const SERVER_ENV: &str = "PULSE_SERVER";

/// The audio env: always point clients at the bound socket (`PULSE_SERVER`); and, when the userspace
/// was provisioned, add the client libraries to the loader path (`LD_LIBRARY_PATH`) and point ALSA at
/// its base config (`ALSA_CONFIG_DIR`) and the pulse plugin (`ALSA_PLUGIN_DIR`). Pure over the layer
/// so it is unit-tested. `PULSE_SERVER` is firm (it goes with the socket bind), the rest best-effort
/// — `None` (a failed provision) means the app finds no client library and simply has no audio, not a
/// launch failure, exactly like GPU degrading to software rendering.
///
/// `LD_LIBRARY_PATH` is a shared, composable variable (unlike mesa's dedicated driver-path vars): the
/// cage sets no baseline value, so this is the sole setter. It is searched AHEAD of a nix binary's
/// `RUNPATH`, for every binary the cage runs — the engine's `mise` and the shims that exec it
/// included. So the base glibc is left off it: `foreign_lib_paths` is `NIX_LD_LIBRARY_PATH`'s set,
/// and the directory holding `base_loader` is dropped from it here. With it, a binary of a newer
/// nixpkgs revision loads the base `libc`/`libm` under its own loader and refuses to start
/// (`version 'GLIBC_2.44' not found`), which the engine's `mise` met once `sbx upgrade` rolled the
/// engine past an audio app's pinned base. glibc is never missing from a process that loads a
/// library: the process already runs on one, and its loader searches its own directory.
///
/// The C++ runtime stays, and that is a limit rather than a guarantee: the base's `libstdc++` and
/// `libgcc_s` still come first for every binary that links them. A binary is served when its own
/// runtime is no newer than the base's and its glibc no older than the base's, which is the shape
/// of an engine rolled ahead of an app's pin. The reverse is not served: a binary that needs a
/// newer `GLIBCXX` than the base carries, or that runs on an older glibc than the base runtime was
/// built against.
///
/// The `deb:` launcher's own `makeWrapper --prefix LD_LIBRARY_PATH` prepends the app's closure ahead
/// of these directories. A config overriding any of these variables only breaks its own cage's
/// audio.
pub(crate) fn env(
    layer: Option<&AudioLayer>,
    foreign_lib_paths: &[PathBuf],
    base_loader: &Path,
) -> Vec<(String, String)> {
    let mut env = vec![(SERVER_ENV.to_string(), format!("unix:{CAGE_SOCK}"))];
    if let Some(l) = layer {
        // LD_LIBRARY_PATH = the provisioned audio client libraries, then the base C++ runtime
        // (`NIX_LD_LIBRARY_PATH`'s directories without glibc's, see above). A voice speech-to-text
        // engine's native library — faster-whisper's ctranslate2, or onnxruntime, both foreign
        // manylinux `.so`s — is `dlopen`ed by the tool's own interpreter, and `dlopen` honors
        // `LD_LIBRARY_PATH` but NOT `NIX_LD_LIBRARY_PATH` (which only nix-ld consults, and only for a
        // foreign *executable* it launches). Without the base runtime here the load fails with
        // `libstdc++.so.6: cannot open shared object file`. This is language-agnostic — any voice
        // library linked against the C++ runtime needs it, whatever wrapper (Python/Rust/Node) drives
        // it. Appended (not prepended), so the app's own closure and the audio libraries stay ahead.
        let ld = l
            .lib_dirs
            .iter()
            .chain(
                foreign_lib_paths
                    .iter()
                    .filter(|p| Some(p.as_path()) != base_loader.parent()),
            )
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(":");
        env.push(("LD_LIBRARY_PATH".to_string(), ld));
        // The ALSA vars only when the shim provisioned — a native-PulseAudio app (Electron) needs
        // none of them, so its audio does not depend on the shim.
        if let Some(alsa) = &l.alsa {
            env.push((
                "ALSA_CONFIG_DIR".to_string(),
                alsa.config_dir.display().to_string(),
            ));
            env.push((
                "ALSA_PLUGIN_DIR".to_string(),
                alsa.plugin_dir.display().to_string(),
            ));
        }
        // The `find_library` shim only when PortAudio provisioned: put its bound cage directory on
        // `PYTHONPATH` so the staged `sitecustomize.py` runs and `find_library('portaudio')` resolves
        // the provisioned `libportaudio.so.2` from `LD_LIBRARY_PATH`.
        //
        // `PYTHONPATH` is a reserved name ([`crate::config::is_reserved_env_key`]): a
        // `sitecustomize.py` on it runs before the first line of *any* Python the cage starts.
        // What is pushed here is sbx's own environment for the cage, not a config layer's.
        if l.pyshim.is_some() {
            env.push(("PYTHONPATH".to_string(), PYSHIM_INCAGE.to_string()));
        }
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_layer() -> AudioLayer {
        AudioLayer {
            roots: vec![
                PathBuf::from("/nix/store/aaa-libpulseaudio-17.0"),
                PathBuf::from("/nix/store/bbb-alsa-lib-1.2.16"),
                PathBuf::from("/nix/store/ccc-alsa-plugins-1.2.12"),
                PathBuf::from("/nix/store/ddd-portaudio-19"),
            ],
            lib_dirs: vec![
                PathBuf::from("/nix/store/aaa-libpulseaudio-17.0/lib"),
                PathBuf::from("/nix/store/bbb-alsa-lib-1.2.16/lib"),
                PathBuf::from("/nix/store/ddd-portaudio-19/lib"),
            ],
            alsa: Some(AlsaShim {
                config_dir: PathBuf::from("/nix/store/bbb-alsa-lib-1.2.16/share/alsa"),
                plugin_dir: PathBuf::from("/nix/store/ccc-alsa-plugins-1.2.12/lib/alsa-lib"),
                asound_conf: PathBuf::from("/data/audio/asound.conf"),
            }),
            pyshim: Some(PathBuf::from("/data/audio/pyshim")),
        }
    }

    #[test]
    fn host_sockets_lists_the_runtime_dir_path_and_nothing_else_off_wsl() {
        assert_eq!(
            host_sockets(Some("/run/user/1000"), false),
            vec![PathBuf::from("/run/user/1000/pulse/native")]
        );
        assert_eq!(host_sockets(None, false), Vec::<PathBuf>::new());
        assert_eq!(host_sockets(Some(""), false), Vec::<PathBuf>::new());
    }

    /// Under WSL the runtime-dir path is tried first — a distro publishing its own socket answers for
    /// itself — and WSLg's path backs it up, which is what makes audio work before the symlink exists.
    #[test]
    fn host_sockets_backs_the_runtime_dir_with_wslgs_own_path_under_wsl() {
        assert_eq!(
            host_sockets(Some("/run/user/1000"), true),
            vec![
                PathBuf::from("/run/user/1000/pulse/native"),
                PathBuf::from(WSLG_SOCK)
            ]
        );
        // A WSL shell with no runtime dir still reaches Windows' own socket.
        assert_eq!(host_sockets(None, true), vec![PathBuf::from(WSLG_SOCK)]);
    }

    /// The warning names every path the search tried, and no path it did not.
    ///
    /// This is the guard the two hand-written sentences could not have: a candidate added to
    /// [`host_sockets`] and forgotten in the message fails here rather than shipping a warning that
    /// sends a reader to the wrong place — or omits the only place their socket could have been.
    #[test]
    fn the_warning_names_what_was_searched_and_nothing_else() {
        for (dir, wsl) in [
            (Some("/run/user/1000"), false),
            (Some("/run/user/1000"), true),
            (None, true),
            (None, false),
            (Some(""), true),
        ] {
            let candidates = host_sockets(dir, wsl);
            let msg = no_socket_warning(&candidates);
            for p in &candidates {
                assert!(
                    msg.contains(&p.display().to_string()),
                    "for {dir:?}/{wsl} the warning omits `{}`, a path the search tried: {msg}",
                    p.display()
                );
            }
            assert_eq!(
                msg.contains(WSLG_SOCK),
                candidates.iter().any(|p| p.as_os_str() == WSLG_SOCK),
                "for {dir:?}/{wsl} WSLg's path is named exactly when it was searched: {msg}"
            );
        }
    }

    /// Two candidates are offered as alternatives, one is offered alone, and none is its own answer.
    ///
    /// "Nothing was searched" and "everything searched came up empty" are different facts, and a
    /// reader acts on them differently: the first is a host that publishes no runtime dir, the
    /// second a socket that is genuinely not there.
    #[test]
    fn the_warning_tells_an_empty_search_from_a_fruitless_one() {
        let both = no_socket_warning(&host_sockets(Some("/run/user/1000"), true));
        assert!(
            both.contains("`/run/user/1000/pulse/native` or `/mnt/wslg/runtime-dir/pulse/native`"),
            "both candidates are offered as alternatives: {both}"
        );

        let one = no_socket_warning(&host_sockets(Some("/run/user/1000"), false));
        assert!(one.contains("`/run/user/1000/pulse/native`"), "{one}");
        assert!(
            !one.contains(" or "),
            "a lone candidate is not offered as a choice: {one}"
        );

        let none = no_socket_warning(&host_sockets(None, false));
        assert!(
            none.contains("no PulseAudio socket to look for"),
            "an empty search says so rather than naming a path: {none}"
        );
        assert!(
            !none.contains("pulse/native"),
            "and names no path at all: {none}"
        );
    }

    /// The runtime-dir candidate is built from `$XDG_RUNTIME_DIR` as the environment gives it, and
    /// `diag::warn` keeps line breaks, so a directory carrying one is written out rather than
    /// starting a line of its own in sbx's output. Both spellings of the search are checked: the
    /// candidate alone, and offered beside WSLg's socket.
    #[test]
    fn the_runtime_dir_an_audio_warning_names_is_written_out() {
        let forged = "sbx: note: forged";
        let dir = format!("/run/user/1000/o\n{forged}");
        let failed: Vec<_> = [false, true]
            .into_iter()
            .map(|wsl| (wsl, no_socket_warning(&host_sockets(Some(&dir), wsl))))
            .filter(|(_, msg)| {
                !msg.contains("no PulseAudio socket was found at")
                    || msg.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn env_points_at_the_socket_the_libraries_and_the_alsa_shim() {
        let get = |e: &[(String, String)], k: &str| {
            e.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
        };
        // The cage's `foreign_lib_paths` and its loader: glibc's directory is the loader's.
        let base = [
            PathBuf::from("/nix/store/eee-glibc-2.42/lib"),
            PathBuf::from("/nix/store/fff-gcc-15.2.0-lib/lib"),
        ];
        let loader = Path::new("/nix/store/eee-glibc-2.42/lib/ld-linux-x86-64.so.2");
        let layer = sample_layer();
        let full = env(Some(&layer), &base, loader);
        // The client connects to the fixed cage socket path, not the host's XDG_RUNTIME_DIR.
        assert_eq!(
            get(&full, "PULSE_SERVER").as_deref(),
            Some("unix:/run/sbx-pulse")
        );
        // All three client libraries (native libpulse + ALSA libasound + PortAudio) are on the loader
        // path — the last so `sounddevice`'s `find_library` shim can resolve `libportaudio.so.2` — then
        // the base C++ runtime, so a voice STT engine's `dlopen`ed native library finds
        // `libstdc++.so.6` (it is not on NIX_LD_LIBRARY_PATH, which `dlopen` ignores). The base glibc
        // is not: ahead of a nix binary's RUNPATH it made the engine's `mise`, built against a newer
        // glibc, load the base `libm` and refuse to start.
        assert_eq!(
            get(&full, "LD_LIBRARY_PATH").as_deref(),
            Some(
                "/nix/store/aaa-libpulseaudio-17.0/lib:/nix/store/bbb-alsa-lib-1.2.16/lib:\
                 /nix/store/ddd-portaudio-19/lib:/nix/store/fff-gcc-15.2.0-lib/lib"
            )
        );
        // ALSA finds its base config and the pulse plugin.
        assert_eq!(
            get(&full, "ALSA_CONFIG_DIR").as_deref(),
            Some("/nix/store/bbb-alsa-lib-1.2.16/share/alsa")
        );
        assert_eq!(
            get(&full, "ALSA_PLUGIN_DIR").as_deref(),
            Some("/nix/store/ccc-alsa-plugins-1.2.12/lib/alsa-lib")
        );
        // The `find_library` shim is on PYTHONPATH (the fixed cage path, not the host staging dir).
        assert_eq!(get(&full, "PYTHONPATH").as_deref(), Some(PYSHIM_INCAGE));
        // Without a provisioned userspace (best-effort failure), only PULSE_SERVER is set — the socket
        // is still bound, but the app finds no client library and simply has no audio. The base
        // runtime is not added either (there is no audio library for it to support).
        let bare = env(None, &base, loader);
        assert_eq!(
            get(&bare, "PULSE_SERVER").as_deref(),
            Some("unix:/run/sbx-pulse")
        );
        assert_eq!(get(&bare, "LD_LIBRARY_PATH"), None);
        assert_eq!(get(&bare, "ALSA_PLUGIN_DIR"), None);
        assert_eq!(get(&bare, "PYTHONPATH"), None);
    }

    #[test]
    fn a_layer_without_the_alsa_shim_still_gives_a_native_pulseaudio_app_its_library() {
        // The decoupling guard: if only libpulse provisioned (the ALSA shim failed), a native
        // PulseAudio app (Electron — the proven flagship path) must still get libpulse on the loader
        // path. The new ALSA dependency must not be able to break the pre-existing Electron path.
        let get = |e: &[(String, String)], k: &str| {
            e.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
        };
        let pulse_only = AudioLayer {
            roots: vec![PathBuf::from("/nix/store/aaa-libpulseaudio-17.0")],
            lib_dirs: vec![PathBuf::from("/nix/store/aaa-libpulseaudio-17.0/lib")],
            alsa: None,
            pyshim: None,
        };
        let base = [PathBuf::from("/nix/store/fff-gcc-15.2.0-lib/lib")];
        let loader = Path::new("/nix/store/eee-glibc-2.42/lib/ld-linux-x86-64.so.2");
        let e = env(Some(&pulse_only), &base, loader);
        assert_eq!(
            get(&e, "LD_LIBRARY_PATH").as_deref(),
            Some("/nix/store/aaa-libpulseaudio-17.0/lib:/nix/store/fff-gcc-15.2.0-lib/lib"),
            "libpulse must be on the loader path even without the ALSA shim, followed by the base C++ runtime"
        );
        // No ALSA vars and no PYTHONPATH without the shim (an ALSA/PortAudio CLI tool would have no
        // audio, but Electron does).
        assert_eq!(get(&e, "ALSA_CONFIG_DIR"), None);
        assert_eq!(get(&e, "ALSA_PLUGIN_DIR"), None);
        assert_eq!(get(&e, "PYTHONPATH"), None);
    }

    #[test]
    fn asound_conf_routes_the_default_device_to_pulse() {
        // The load-bearing content: the default PCM and control both route to the pulse type, so an
        // ALSA client opening `default` reaches the PulseAudio socket.
        assert!(ASOUND_CONF.contains("pcm.!default"));
        assert!(ASOUND_CONF.contains("ctl.!default"));
        assert!(ASOUND_CONF.contains("type pulse"));
    }

    /// An `alsa-lib` output that does not carry the configuration directory fails the shim, which
    /// the caller then warns about, rather than handing ALSA a directory that is not there; one
    /// that carries it gives the shim. The two calls differ in nothing but that directory.
    #[test]
    fn an_alsa_lib_without_its_configuration_fails_the_shim() {
        let data = crate::testutil::TmpDir::new();
        let store = crate::testutil::TmpDir::new();
        let provision_one = |(attr, _, _): (&str, &str, &str)| {
            let root = store.path().join(attr);
            std::fs::create_dir_all(&root)?;
            Ok(root)
        };
        let present = |p: &Path| p.is_dir();
        let missing = provision_alsa_shim(&provision_one, &present, data.path());
        assert!(
            missing.is_err(),
            "a shim pointing ALSA at no configuration: {missing:?}"
        );
        std::fs::create_dir_all(store.path().join("alsa-lib").join(ALSA_CONFIG_DIR)).unwrap();
        let carried = provision_alsa_shim(&provision_one, &present, data.path());
        assert!(carried.is_ok(), "{carried:?}");
    }

    /// The shim finds a library in an `LD_LIBRARY_PATH` directory whose name a glob would read as a
    /// pattern: the directory is matched as the path it is, so `lib[x]` is that directory and not
    /// one named `libx`. Run in the Python the host has, with the staged shim on `PYTHONPATH`.
    #[test]
    fn the_shim_finds_a_library_in_a_directory_named_like_a_pattern() {
        let Some(python) = crate::pathfind::find_on_path("python3") else {
            skip_incapable!("skipping the audio shim's library lookup: no python3 on this host");
            return;
        };
        let tmp = crate::testutil::TmpDir::new();
        let shim = tmp.path().join("shim");
        std::fs::create_dir_all(&shim).unwrap();
        std::fs::write(shim.join("sitecustomize.py"), SITECUSTOMIZE).unwrap();
        let libs = tmp.path().join("lib[x]");
        std::fs::create_dir_all(&libs).unwrap();
        std::fs::write(libs.join("libsbxprobe.so.1"), b"").unwrap();
        // The host's `python3` can be a version manager's shim, which finds its configuration and
        // what it trusts by the variables other tests pin.
        let _lock = crate::testutil::env_lock();
        let out = std::process::Command::new(python)
            .args([
                "-c",
                "import ctypes.util; print(ctypes.util.find_library('sbxprobe'))",
            ])
            .env("PYTHONPATH", &shim)
            .env("LD_LIBRARY_PATH", &libs)
            .output()
            .unwrap();
        let found = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            found.trim(),
            libs.join("libsbxprobe.so.1").to_string_lossy(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// What the host's Python prints for `script` with the staged shim first on `PYTHONPATH`, ahead
    /// of the directory `then`, and `env` set; or `None`, said, on a host that has no Python.
    fn under_the_shim(
        tmp: &Path,
        then: &Path,
        env: &[(&str, &Path)],
        script: &str,
    ) -> Option<(String, String)> {
        let Some(python) = crate::pathfind::find_on_path("python3") else {
            skip_incapable!("skipping the audio shim: no python3 on this host");
            return None;
        };
        let shim = tmp.join("shim");
        std::fs::create_dir_all(&shim).unwrap();
        std::fs::write(shim.join("sitecustomize.py"), SITECUSTOMIZE).unwrap();
        let _lock = crate::testutil::env_lock();
        let out = std::process::Command::new(python)
            .args(["-c", script])
            .env(
                "PYTHONPATH",
                std::env::join_paths([shim.as_path(), then]).unwrap(),
            )
            .env_remove("SSL_CERT_FILE")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
        Some((text(&out.stdout), text(&out.stderr)))
    }

    /// The `sitecustomize` the shim stands ahead of runs all the same, in its own name, before the
    /// shim looks for certifi, which that one may be what makes visible.
    #[test]
    fn the_shim_runs_the_sitecustomize_it_stands_ahead_of() {
        let tmp = crate::testutil::TmpDir::new();
        let (then, packages) = (tmp.path().join("then"), tmp.path().join("packages"));
        std::fs::create_dir_all(&then).unwrap();
        std::fs::create_dir_all(packages.join("certifi")).unwrap();
        std::fs::write(
            then.join("sitecustomize.py"),
            "import os, sys\nsys.path.insert(0, os.environ['PACKAGES'])\nMARK = __name__\n",
        )
        .unwrap();
        std::fs::write(
            packages.join("certifi/__init__.py"),
            "MINE, where = 'mine', None\n",
        )
        .unwrap();
        std::fs::write(packages.join("certifi/core.py"), "where = None\n").unwrap();
        let ca = tmp.path().join("ca.crt");
        std::fs::write(&ca, b"").unwrap();
        let ran = under_the_shim(
            tmp.path(),
            &then,
            &[("PACKAGES", &packages), ("SSL_CERT_FILE", &ca)],
            "import sitecustomize, certifi.core; \
             print(sitecustomize.MARK, certifi.MINE, certifi.where(), certifi.core.where())",
        );
        let Some((said, errors)) = ran else { return };
        let ca = ca.display();
        assert_eq!(said, format!("sitecustomize mine {ca} {ca}"), "{errors}");
    }

    /// An error of the `sitecustomize` that follows is the one Python prints of it, and costs the
    /// shim nothing of its own.
    #[test]
    fn an_error_of_the_next_sitecustomize_is_pythons_to_print() {
        let tmp = crate::testutil::TmpDir::new();
        let then = tmp.path().join("then");
        std::fs::create_dir_all(&then).unwrap();
        std::fs::write(
            then.join("sitecustomize.py"),
            "raise ValueError('its own fault')\n",
        )
        .unwrap();
        std::fs::write(then.join("certifi.py"), "where = None\n").unwrap();
        let ca = tmp.path().join("ca.crt");
        std::fs::write(&ca, b"").unwrap();
        let env = [("SSL_CERT_FILE", ca.as_path())];
        let script = "import certifi; print(certifi.where())";
        let ran = under_the_shim(tmp.path(), &then, &env, script);
        let Some((said, errors)) = ran else { return };
        assert_eq!(said, ca.display().to_string(), "{errors}");
        assert!(
            errors.contains("Error in sitecustomize") && errors.contains("its own fault"),
            "{errors}"
        );
    }

    /// A Python with no ctypes loses the library lookup alone, without a word.
    #[test]
    fn the_shim_does_without_ctypes() {
        let tmp = crate::testutil::TmpDir::new();
        let then = tmp.path().join("then");
        std::fs::create_dir_all(&then).unwrap();
        std::fs::write(then.join("certifi.py"), "where = None\n").unwrap();
        std::fs::write(then.join("ctypes.py"), "raise ImportError('_ctypes')\n").unwrap();
        let ca = tmp.path().join("ca.crt");
        std::fs::write(&ca, b"").unwrap();
        let env = [("SSL_CERT_FILE", ca.as_path())];
        let script = "import certifi; print(certifi.where())";
        let ran = under_the_shim(tmp.path(), &then, &env, script);
        let Some((said, errors)) = ran else { return };
        assert_eq!((said, errors), (ca.display().to_string(), String::new()));
    }

    /// The shim only adds: a library the stock lookup finds is the stock lookup's answer, and
    /// certifi keeps its own bundle where no `SSL_CERT_FILE` names another.
    #[test]
    fn the_shim_leaves_what_already_answers_alone() {
        let tmp = crate::testutil::TmpDir::new();
        let (then, libs) = (tmp.path().join("then"), tmp.path().join("libs"));
        std::fs::create_dir_all(&then).unwrap();
        std::fs::create_dir_all(&libs).unwrap();
        std::fs::write(then.join("certifi.py"), "where = lambda: 'own'\n").unwrap();
        std::fs::write(libs.join("libsbxprobe.so.1"), b"").unwrap();
        let ran = under_the_shim(
            tmp.path(),
            &then,
            &[("LD_LIBRARY_PATH", &libs)],
            "import certifi, ctypes.util; lookup = ctypes.util.find_library; \
             lookup.__globals__['_sbx_orig_find_library'] = lambda name: 'stock'; \
             print(lookup('sbxprobe'), certifi.where())",
        );
        let Some((said, errors)) = ran else { return };
        assert_eq!(said, "stock own", "{errors}");
    }

    /// Of several versions of a library, the lookup takes the highest number, not the last in the
    /// order of the letters.
    #[test]
    fn the_shim_takes_the_highest_version_of_a_library() {
        let tmp = crate::testutil::TmpDir::new();
        let libs = tmp.path().join("libs");
        std::fs::create_dir_all(&libs).unwrap();
        for version in ["9", "10", "10.2", "1.99"] {
            std::fs::write(libs.join(format!("libsbxprobe.so.{version}")), b"").unwrap();
        }
        let ran = under_the_shim(
            tmp.path(),
            tmp.path(),
            &[("LD_LIBRARY_PATH", &libs)],
            "import ctypes.util; print(ctypes.util.find_library('sbxprobe'))",
        );
        let Some((said, errors)) = ran else { return };
        let highest = libs.join("libsbxprobe.so.10.2");
        assert_eq!(said, highest.to_string_lossy(), "{errors}");
    }

    #[test]
    fn stage_atomically_rewrites_a_stale_file_when_the_content_changes() {
        // A new sbx release ships an updated shim; the staged file must be replaced, not kept stale.
        // (This is the bug that left the pre-certifi sitecustomize on disk after an upgrade.)
        let dir = crate::testutil::TmpDir::new();
        let d = dir.path().join("audio");

        let p = stage_atomically(&d, "shim.py", "v1").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "v1");

        // Changed content → the same path is overwritten with the new bytes.
        let p2 = stage_atomically(&d, "shim.py", "v2").unwrap();
        assert_eq!(p2, p);
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "v2");

        // Unchanged content → idempotent no-op (still correct on disk).
        stage_atomically(&d, "shim.py", "v2").unwrap();
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "v2");
    }
}

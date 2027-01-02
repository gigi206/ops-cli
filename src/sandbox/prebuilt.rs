//! Shared building blocks for the "prebuilt host-side package" backends — `deb:`, `appimage:` and
//! `tarball:`. Each fetches a prebuilt bundle from an `https://` source, unpacks it (no build script
//! runs — safe to evaluate host-side, unlike an arbitrary `flake:`), autoPatchelfs the ELF binaries
//! against a curated library set, and wraps the launcher located by its `resources/app.asar`
//! signature. Only two decisions are a backend's own: *where the artefact comes from* (its locator
//! forms) and *how it is unpacked* (a `dpkg-deb` data tarball, an AppImage squashfs, a plain
//! `.tar.gz`). Everything else — the library set, the app-locating/launcher-wrapping install phase,
//! the fetch-to-hash helper, the release-asset arch tokens, and the per-project pin lock — lives
//! here so the backends cannot silently diverge.
//!
//! **Why unpack at BUILD time, never at runtime.** `wrapType2`, `appimage-run`, and running the raw
//! `.AppImage` all create a mount/user namespace at runtime (a `bwrap` or a FUSE self-mount). The
//! cage's seccomp denylist EPERMs `unshare`/`mount`/`pivot_root` and arg-filters
//! `clone(CLONE_NEWUSER|CLONE_NEWNS)`, and the FUSE mount is blocked too — so every runtime-namespace
//! approach is a hard block in-cage, not merely inelegant. Build-time extraction (`unsquashfs` /
//! `dpkg-deb`, no runtime namespace op) plus a plain autoPatchelf'd ELF is the only mechanism that
//! runs inside the cage, which is exactly why the `.deb` approach ports to the AppImage.

use crate::store::{self, Layout};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The Electron/Chromium runtime library set the generated derivations autoPatchelf a desktop bundle
/// against — nixpkgs attribute paths, grounded on a working Electron app's dependency set. `musl`
/// satisfies the musl-variant native node addons that ship beside the glibc ones; each derivation
/// additionally ignores the musl *loader* reference (and, for an AppImage, the bundled legacy
/// tray/indicator shims — see [`super::appimage`]).
pub(crate) const ELECTRON_LIBS: &[&str] = &[
    "alsa-lib",
    "at-spi2-atk",
    "at-spi2-core",
    "atk",
    "cairo",
    "cups",
    "dbus",
    "expat",
    "gdk-pixbuf",
    "glib",
    "gtk3",
    "libcap_ng",
    "libdrm",
    "libGL",
    "libnotify",
    "libseccomp",
    "libsecret",
    "libxkbcommon",
    "libxkbfile",
    "mesa",
    "musl",
    "ncurses",
    "nspr",
    "nss",
    "pango",
    "libx11",
    "libxcb",
    "libxcomposite",
    "libxdamage",
    "libxext",
    "libxfixes",
    "libxrandr",
    "libxshmfence",
];

/// The generic install phase (a shell snippet), embedded by each backend's generated derivation into
/// its `installPhase` after the archive has been copied into `$out`. It finds the program to wrap in
/// three passes, and the order matters: the **bundle** shape first, then the **named binary**, and
/// the **lone bare binary** only when neither matched.
///
/// Ahead of all three sits the **declared** program, `main` in the package's own table, and it is
/// the only pass that is not a search. The three shapes cover what vendors ship, but they answer by
/// recognising a layout, so an archive they do not recognise is *refused* — the last pass counts the
/// root's executables and stops at anything but one, because picking among them is how a build
/// silently wraps the wrong program. That refusal is correct and leaves the user with nothing to
/// do, which is what `main` is for: an archive that carries a runtime, an updater and a handful of
/// native addons beside its CLI is unambiguous to whoever wrote the profile and unrecognisable
/// here. Naming the program answers the question instead of widening a heuristic that would then
/// guess for everyone. The path is relative to the archive root — after the `tarball:` hoist, so it
/// is what a user reads out of `tar -tzf`, not a store path — and it must exist and be executable,
/// or the build fails naming which of the two it was: a wrong `main` must not fall through to a
/// search whose answer would then depend on the archive rather than on the declaration.
///
/// A bundle is located by its `resources/` signature — either a packed `resources/app.asar` file or,
/// for an asar-less build (some modern VS Code forks ship the app as a loose `resources/app/`
/// directory), the `resources/app` directory itself; both resolve to the same bundle root. The
/// launcher is then the executable beside it that is not a `.so`, a Chromium helper, or the AppImage
/// `AppRun` script. Excluding `AppRun` is load-bearing for an AppImage (its squashfs carries an
/// `AppRun` launcher that sorts *before* the real binary) and harmless for a `.deb` (which has no
/// `AppRun`), so one snippet serves both.
///
/// The second pass covers the shape a non-Electron desktop package ships: an FHS tree whose program
/// sits at `usr/bin/<name>` beside its siblings (a vendor `.deb` routinely carries a CLI and an
/// updater there too). It matches on the *declared* name — the `[packages]` key, which the profile
/// also writes as its `cmd` — so a tree holding several binaries is unambiguous by construction
/// rather than by counting. More than one match anywhere in the tree is not a guess to make, so it
/// falls through to the last pass instead.
///
/// That search excludes the wrapper's own destination, `$out/bin/<name>`, because `makeWrapper`
/// writes there — but an archive whose *own* root is an FHS tree (`bin/<name>` + `share/`, the
/// shape a self-contained CLI with man pages ships in) lands its program on exactly that path, and
/// dropping it would refuse a perfectly unambiguous layout. So it gets its own arm.
///
/// The last pass covers the plainest shape a vendor ships: an archive whose root holds one executable
/// and nothing else to choose from — a self-contained CLI rather than a desktop bundle. It applies
/// the *same* exclusions, and requires **exactly one** candidate: two would be an ambiguity, and
/// picking the first of them is how a build silently wraps the wrong program. The search is
/// deliberately `-maxdepth 1`, so an archive that unpacks into a versioned sub-directory fails here
/// with a message naming what it found rather than reaching in and guessing.
///
/// Whichever pass answered, the program may be the very file the wrapper is written to, and
/// `makeWrapper` writes through a redirection: it follows a link and empties what it finds there,
/// leaving a wrapper that starts itself. So the destination is freed first. A program that sits on
/// it is moved to the `libexec` beside its own directory, `$out/libexec/<name>` for a plain `bin` and
/// `$out/usr/libexec/<name>` for a `bin` that is a link to `usr/bin`: at the same depth, so what it
/// reads through `../` is still found. When the archive has a file of its own there, the program
/// stays in its directory as `.<name>-wrapped`. A destination that is a *symlink* is removed, once
/// the program it may lead to has been resolved.
///
/// Beyond `LD_LIBRARY_PATH`, the wrapper prefixes three runtime lookup paths from the same
/// `buildInputs`: `GST_PLUGIN_SYSTEM_PATH_1_0` (`lib/gstreamer-1.0`), `GIO_EXTRA_MODULES`
/// (`lib/gio/modules`) and `XDG_DATA_DIRS` (`share`). What they have in common is that the things
/// they point at are **dlopen'd or looked up by path**, never linked, so `LD_LIBRARY_PATH` finds
/// none of them: a WebKit app reports `GStreamer element appsink not found` on its first media
/// page, `glib-networking`'s TLS backend is a GIO module without which HTTPS fails outright, and
/// GSettings schemas live under `share`. All three are unconditional because they cost nothing when
/// no such package is among the inputs — the directories simply do not exist, and each consumer
/// skips a missing one.
///
/// Three placeholders: `@NAME@` (the wrapped launcher name — the `[packages]` key, which is also the
/// derivation's `meta.mainProgram`, so the command a profile writes is that key), `@LDPREFIX@`
/// (the `LD_LIBRARY_PATH` prefix value — a backend chooses whether to prepend the bundle root for
/// sibling `.so`s), and `@MAIN@` (the declared program, empty when the package named none, which is
/// the case that runs the three passes).
pub(crate) const LAUNCHER_WRAP: &str = r#"    declared="@MAIN@"
    if [ -n "$declared" ]; then
      main=$out/$declared
      [ -f "$main" ] || { echo "@NAME@: \`main = \"$declared\"\` names nothing in the archive" >&2; exit 1; }
      [ -x "$main" ] || { echo "@NAME@: \`main = \"$declared\"\` is not executable" >&2; exit 1; }
    else
    app=$(find $out -type f -path '*/resources/app.asar' | sort | head -1)
    [ -n "$app" ] || app=$(find $out -type d -path '*/resources/app' | sort | head -1)
    if [ -n "$app" ]; then
      appdir=$(dirname "$(dirname "$app")")
      main=$(find "$appdir" -maxdepth 1 -type f -executable \
        ! -name 'AppRun' ! -name 'chrome-sandbox' ! -name 'chrome_crashpad_handler' \
        ! -name '*.so' ! -name '*.so.*' | sort | head -1)
      [ -n "$main" ] || { echo "@NAME@: no launcher binary found in $appdir" >&2; exit 1; }
    else
      named=$(find $out -type f -executable -path '*/bin/@NAME@' ! -path "$out/bin/@NAME@" | sort)
      if [ -n "$named" ] && [ "$(printf '%s\n' "$named" | wc -l)" -eq 1 ]; then
        main=$named
      elif [ -x "$out/bin/@NAME@" ]; then
        main=$out/bin/@NAME@
      else
        cands=$(find $out -maxdepth 1 -type f -executable \
          ! -name 'AppRun' ! -name 'chrome-sandbox' ! -name 'chrome_crashpad_handler' \
          ! -name '*.so' ! -name '*.so.*' | sort)
        [ -n "$cands" ] || { echo "@NAME@: no Electron resources/app(.asar), no */bin/@NAME@, and no executable at the archive root" >&2; exit 1; }
        count=$(printf '%s\n' "$cands" | wc -l)
        [ "$count" -eq 1 ] || { echo "@NAME@: no Electron resources/app(.asar), no single */bin/@NAME@, and $count executables at the archive root (need exactly 1) — name the program with \`main\` in the package's table:" >&2; printf '%s\n' "$cands" >&2; exit 1; }
        main=$cands
      fi
    fi
    fi
    mkdir -p $out/bin
    dest=$out/bin/@NAME@
    if [ -L "$dest" ]; then
      main=$(readlink -f "$main")
      rm "$dest"
    elif [ "$main" -ef "$dest" ]; then
      beside=$(dirname "$(readlink -f "$dest")")
      main=$(dirname "$beside")/libexec/@NAME@
      if [ -e "$main" ] || [ -L "$main" ]; then main=$beside/.@NAME@-wrapped; fi
      mkdir -p "$(dirname "$main")"
      mv "$dest" "$main"
    fi
    makeWrapper "$main" "$dest" \
      --prefix LD_LIBRARY_PATH : "@LDPREFIX@" \
      --prefix GST_PLUGIN_SYSTEM_PATH_1_0 : "@GSTPREFIX@" \
      --prefix GIO_EXTRA_MODULES : "@GIOPREFIX@" \
      --prefix XDG_DATA_DIRS : "@DATAPREFIX@""#;

/// `@GSTPREFIX@`: the `lib/gstreamer-1.0` of every `buildInputs` entry. Named here rather than
/// inlined so the snippet stays runnable shell once the placeholder is filled with a plain path,
/// which is what lets a test execute it against a real directory tree. Every backend embedding the
/// snippet builds with `mkDerivation (finalAttrs: …)` and has `pkgs` in scope.
const GST_SEARCH_PATH: &str =
    r#"${pkgs.lib.makeSearchPathOutput "lib" "lib/gstreamer-1.0" finalAttrs.buildInputs}"#;

/// `@GIOPREFIX@`: the GIO module directory of every `buildInputs` entry. `glib-networking` ships
/// GIO's TLS backend as a module, so without this a GTK/libsoup app resolves no HTTPS at all — the
/// same dlopen'd-not-linked shape as the GStreamer elements above.
const GIO_SEARCH_PATH: &str =
    r#"${pkgs.lib.makeSearchPathOutput "lib" "lib/gio/modules" finalAttrs.buildInputs}"#;

/// `@DATAPREFIX@`: the `share` directory of every `buildInputs` entry — where GSettings schemas,
/// icon themes and the rest of the XDG data a GTK application looks up at runtime live.
const XDG_DATA_SEARCH_PATH: &str =
    r#"${pkgs.lib.makeSearchPathOutput "out" "share" finalAttrs.buildInputs}"#;

/// The most a prebuilt archive may unpack to, in the generated builder's `unpackPhase`.
///
/// `fetchurl` caps no size, and the archives these backends take are compressed, so a modest
/// download can expand by orders of magnitude — the same hole the distribution path closes with
/// [`super::distro::layers`]'s budget.
///
/// Eight gibibytes is a guardrail, not an estimate. The heaviest thing this population holds is a
/// prebuilt Electron desktop app, and the two largest in the shipped catalogue unpack to 559 MiB
/// (`claude-desktop`) and 235 MiB (`warp`) — so the ceiling sits more than an order of magnitude
/// above anything real, and an order of magnitude below the 64 GiB the distribution budget allows a
/// whole userland. A build that reaches it has stopped being an application bundle.
///
/// What it does **not** bound is the number of members: `tar` offers no such limit, and reproducing
/// the distribution path's member counter would mean reading the stream in sbx rather than in the
/// builder. Said out loud in `packages.md` rather than left to be discovered.
pub(crate) const MAX_UNPACKED_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The `unpackPhase` body that unpacks `producer`'s output under [`MAX_UNPACKED_BYTES`].
///
/// The ceiling is applied to the **decompressed** stream, which is the number that matters: a
/// bounded download says nothing about what it expands to. The stream is counted first, through
/// `head` so the count itself stops one byte past the ceiling, and it is unpacked only when it
/// fits. Truncating the stream into `tar` instead is not a refusal: on a stream cut at a member
/// boundary, GNU tar unpacks the members before the cut and exits 0, so the build would go on with
/// part of the archive. The price is decompressing twice.
///
/// The producer's own status is ignored in the count — it is cut off by `head` past the ceiling,
/// which the builder's `pipefail` would otherwise turn into an unexplained failure — and a stream
/// that is not a valid archive is caught by the unpack that follows.
///
/// Written once and shared, because the two backends that own their unpack differ only in how they
/// produce the tar stream: `tarball:` decompresses the download, `deb:` reads the data member out of
/// the archive. `appimage:` is not here — its extraction is nixpkgs' `appimageTools.extract`, not a
/// phase sbx writes.
pub(crate) fn bounded_unpack(producer: &str) -> String {
    bounded_unpack_to(producer, MAX_UNPACKED_BYTES)
}

/// [`bounded_unpack`] with the ceiling as an argument, so a test can drive the truncating branch
/// without building an eight-gibibyte archive to reach it.
fn bounded_unpack_to(producer: &str, ceiling: u64) -> String {
    let past = ceiling + 1;
    format!(
        "mkdir extracted\n\
         unpacked=$({{ {producer} || true; }} | head -c {past} | wc -c)\n\
         if [ \"$unpacked\" -gt {ceiling} ]; then\n\
         \x20 echo \"sbx: the archive unpacks past the {ceiling}-byte ceiling sbx puts on a \
         prebuilt unpack\" >&2\n\
         \x20 exit 1\n\
         fi\n\
         if ! {producer} | tar -x --no-same-permissions --no-same-owner -C extracted; then\n\
         \x20 echo \"sbx: the archive did not unpack: it is not a valid tar stream\" >&2\n\
         \x20 exit 1\n\
         fi"
    )
}

/// Fill [`LAUNCHER_WRAP`]'s placeholders. `ld_prefix` is the `LD_LIBRARY_PATH` prefix value: a
/// `.deb` passes just the `makeLibraryPath` of its `buildInputs`; an AppImage prepends `$out` (its
/// bundle root holds the Chromium sibling `.so`s — `libEGL.so`, `libffmpeg.so`, …). `main` is the
/// package's declared program, empty when it declared none.
pub(crate) fn launcher_wrap(name: &str, ld_prefix: &str, main: &str) -> String {
    LAUNCHER_WRAP
        .replace("@NAME@", name)
        .replace("@MAIN@", main)
        .replace("@LDPREFIX@", ld_prefix)
        .replace("@GSTPREFIX@", GST_SEARCH_PATH)
        .replace("@GIOPREFIX@", GIO_SEARCH_PATH)
        .replace("@DATAPREFIX@", XDG_DATA_SEARCH_PATH)
}

/// What a package's `[deb.<name>]` / `[appimage.<name>]` / `[tarball.<name>]` table adds to it.
///
/// Both fields **decorate** a package rather than declare one — the declaration is its `[packages]`
/// entry — and both are read out of that same table, so they travel as one value through the
/// provisioning chain instead of as two parallel parameters threaded through the same six
/// functions. A third decoration joins here rather than by widening those signatures again.
pub(crate) struct Decor<'a> {
    /// Extra nixpkgs attributes this package's ELFs are autoPatchelf'd against, unioned with the
    /// built-in Electron/Chromium set by [`lib_set`]: that set is shared by all three backends, so a
    /// GTK/WebKit app names what it needs here rather than growing every other app's closure.
    pub(crate) libs: &'a [String],
    /// The program inside the archive, relative to its root, when none of [`LAUNCHER_WRAP`]'s three
    /// shapes can name it. Empty for a package that declared none, which is the ordinary case.
    pub(crate) main: &'a str,
}

/// What the package called `name` declared in its table, or nothing when it declared neither field.
/// The collectors on [`Kind`] answer `(name, locator)` — deliberately, since the prune and count
/// paths want exactly that — so the provisioning sites read the decoration back through here
/// rather than widening every tuple in the crate.
pub(crate) fn decor_of<'a>(packages: &'a [crate::config::Package], name: &str) -> Decor<'a> {
    packages
        .iter()
        .find(|p| p.name == name)
        .map(|p| Decor {
            libs: &p.libs,
            main: &p.main,
        })
        .unwrap_or(Decor {
            libs: &[],
            main: "",
        })
}

/// The nixpkgs attributes one prebuilt package is autoPatchelf'd against: the built-in
/// Electron/Chromium set plus whatever its own table declared, space-joined for the generated
/// derivation's `buildInputs`. Deduplicated and order-stable so an attribute named in both lands
/// once and the expression (and therefore the store path) does not churn on a re-declaration.
///
/// A quoted name alone in a list is a string, so an attribute with one is selected from `pkgs`,
/// which every derivation that takes the list binds.
pub(crate) fn lib_set(extra: &[String]) -> String {
    let mut names: Vec<&str> = ELECTRON_LIBS.to_vec();
    for attr in extra {
        if !names.contains(&attr.as_str()) {
            names.push(attr);
        }
    }
    let written = |attr: &&str| {
        let path = crate::config::nix_attr_path(attr);
        match path == *attr {
            true => path,
            false => format!("pkgs.{path}"),
        }
    };
    names.iter().map(written).collect::<Vec<_>>().join(" ")
}

/// An SRI SHA-256 hash string as `nix store prefetch-file` emits (`sha256-<base64>`).
pub(crate) fn is_sri(s: &str) -> bool {
    s.strip_prefix("sha256-").is_some_and(|b| {
        !b.is_empty()
            && b.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    })
}

/// A locked prebuilt package, keyed in its backend's lock by the declared *locator*. `url` is the
/// concrete artefact the pin resolved to — equal to the key when the locator already IS the download
/// URL, and the separately resolved asset otherwise (a `github:` release asset, an `apt:` index
/// selection, a `resolve:` command's output) — and `hash` its SRI content hash. Together they let a
/// warm launch fetch and build the pinned artefact offline, without re-querying the source.
///
/// Compared as a whole where a writer has to tell "the entry I read" from "an entry somebody wrote
/// since" — see the reconcile at the end of [`upgrade`].
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    pub(crate) hash: String,
    pub(crate) url: String,
}

/// One backend's per-project lock file, named by `lock_file` (`deb-packages.lock`,
/// `tarball-packages.lock`, …). A file per backend keeps their key spaces disjoint, so the same
/// URL declared under two backends pins independently.
pub(crate) fn lock_path(layout: &Layout, project_id: &str, lock_file: &str) -> PathBuf {
    layout
        .data_dir()
        .join("projects")
        .join(project_id)
        .join(lock_file)
}

/// Read one backend's per-project lock. Each line is `key\thash` or `key\thash\turl`: a two-column
/// line (the locator IS its resolved URL, and the legacy format) takes the key as that URL; a
/// three-column line carries the separately resolved URL. A corrupt line self-heals by being
/// dropped; an absent lock is an empty map — the unpinned state.
///
/// For a reader that only shows the pins: a lock that cannot be read shows as none. A writer reads
/// through [`read_pins`] instead.
pub(crate) fn pins(layout: &Layout, project_id: &str, lock_file: &str) -> BTreeMap<String, Pin> {
    read_pins(layout, project_id, lock_file).unwrap_or_default()
}

/// [`pins`] for a caller about to write the lock, or to mint a pin the lock would otherwise hold:
/// only an absent lock is empty. One that is there and cannot be read is an error, because reading
/// it as empty would re-pin every package from the network — a second trust-on-first-use, recorded
/// over the hashes the first one took.
pub(crate) fn read_pins(
    layout: &Layout,
    project_id: &str,
    lock_file: &str,
) -> io::Result<BTreeMap<String, Pin>> {
    let mut map = BTreeMap::new();
    let path = lock_path(layout, project_id, lock_file);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(map),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "cannot read the lock {}: {e}",
                    crate::diag::visible_path(&path)
                ),
            ));
        }
    };
    for line in text.lines() {
        let mut it = line.splitn(3, '\t');
        if let (Some(key), Some(hash)) = (it.next(), it.next())
            && !key.is_empty()
            && is_sri(hash)
        {
            let url = it.next().filter(|u| !u.is_empty()).unwrap_or(key);
            map.insert(
                key.to_string(),
                Pin {
                    hash: hash.to_string(),
                    url: url.to_string(),
                },
            );
        }
    }
    Ok(map)
}

/// Write one backend's per-project lock atomically (temp + rename), so a concurrent same-project
/// launch never observes a half-written file.
pub(crate) fn write_pins(
    layout: &Layout,
    project_id: &str,
    lock_file: &str,
    lock: &BTreeMap<String, Pin>,
) -> io::Result<()> {
    let path = lock_path(layout, project_id, lock_file);
    let mut body = String::new();
    for (key, pin) in lock {
        // A pin whose locator is its own download URL keeps the compact two-column form,
        // byte-identical to the legacy lock; one whose resolved URL differs from its key needs the
        // third column.
        if pin.url == *key {
            body.push_str(&format!("{key}\t{}\n", pin.hash));
        } else {
            body.push_str(&format!("{key}\t{}\t{}\n", pin.hash, pin.url));
        }
    }
    super::atomicfile::write_atomic(&path, body.as_bytes())
}

/// The pinned content hashes for a project's packages under one backend, keyed by the declared
/// locator (so `sbx config` can look each up directly) and shortened for display. Reads only the
/// per-project lock — surfaces a pin without resolving or building — so the config view stays
/// side-effect-free, exactly like [`super::flake::pinned_revs`].
pub(crate) fn pinned_hashes(cwd: &Path, lock_file: &str) -> BTreeMap<String, String> {
    let Some(layout) = Layout::from_env() else {
        return BTreeMap::new();
    };
    let Ok(id) = super::binds::project_runtime_id(cwd) else {
        return BTreeMap::new();
    };
    pins(&layout, &id, lock_file)
        .into_iter()
        .map(|(url, pin)| {
            let short: String = pin
                .hash
                .strip_prefix("sha256-")
                .unwrap_or(&pin.hash)
                .chars()
                .take(8)
                .collect();
            (url, short)
        })
        .collect()
}

/// A nix store-path name derived from a URL's last path segment, sanitized to the store's legal
/// name set (`[A-Za-z0-9+._?=-]`, every other byte → `-`). `nix store prefetch-file` otherwise
/// derives the store name from the URL and **percent-decodes** it — so a vendor filename carrying an
/// encoded space (`My%20App.tar.gz` → `My App.tar.gz`) yields an illegal store name (a space) and the
/// prefetch fails. The name says nothing about the contents, which the hash decides, so a lossy
/// sanitization is safe; an empty segment falls back to `source`. Leading dots are dropped too,
/// since a store name may not begin with one, and the name is cut to [`PREFETCH_NAME_MAX`]
/// characters, well inside the store's own limit.
///
/// It is part of the store path all the same: a fixed-output path is made from the hash **and** the
/// name. Each generated derivation therefore asks for its download under this same name, which is
/// what lets the build take the file the pin was made from instead of downloading it again.
pub(crate) fn prefetch_name(url: &str) -> String {
    let base = url.rsplit('/').next().unwrap_or("").trim();
    let name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '_' | '?' | '=' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed: String = name
        .trim_matches('-')
        .trim_start_matches('.')
        .chars()
        .take(PREFETCH_NAME_MAX)
        .collect();
    if trimmed.is_empty() {
        "source".to_string()
    } else {
        trimmed
    }
}

/// The longest name [`prefetch_name`] hands nix, in characters.
const PREFETCH_NAME_MAX: usize = 128;

/// Resolve a concrete `https://` URL to its SRI content hash via `nix store prefetch-file`, which
/// follows redirects (so a `…/releases/latest/download/…` URL resolves to the current asset) and
/// adds the file to sbx's store. An explicit `--name` is passed so a URL whose last segment
/// percent-decodes to an illegal store name (e.g. an encoded space) still resolves — see
/// [`prefetch_name`]. Pure fetch — no code runs.
///
/// **The declared scheme governs the first hop only.** nix's downloader follows a redirect out of
/// `https://` into `http://` and reports nothing, so a URL this function was handed as TLS can be
/// answered in plaintext by a later hop, and the hash pinned is then the hash of bytes an on-path
/// observer could have chosen. Nothing here can see it: nix exposes no setting constraining the
/// protocols a redirect may reach, and `prefetch-file --json` returns the hash and store path
/// without the URL that finally answered. What the `https://` requirement on a declared locator
/// buys is therefore real but bounded — it keeps a config author from naming plaintext outright,
/// which is a different actor at a different moment from a vendor whose own redirect leaves TLS.
/// Closing the rest means carrying the fetch over a transport sbx controls rather than nix's, which
/// is why it is written here rather than worked around: the lock records the URL sbx **asked for**,
/// never the one that answered.
///
/// `quiet` governs nix's own download output. A first launch (`quiet = false`) downloads the
/// asset — often a large `.deb` — so nix's progress is streamed live (`stderr` inherited) as
/// feedback. An `sbx upgrade` re-resolve (`quiet = true`) instead **captures** stderr and folds
/// the real failure cause into the returned error, so the summary reads `re-resolve failed —
/// <cause>` in place, rather than nix's multi-line retry warnings spilling out of order above the
/// section header.
pub(crate) fn prefetch_hash(
    nix: &Path,
    layout: &Layout,
    url: &str,
    quiet: bool,
    expected_sha256: Option<&str>,
) -> io::Result<String> {
    prefetch_file(nix, layout, url, quiet, expected_sha256).map(|fetched| fetched.hash)
}

/// A file [`prefetch_file`] added to sbx's store: its SRI content hash, and where it landed.
pub(crate) struct Prefetched {
    pub(crate) hash: String,
    /// The *logical* store path holding the file, as nix reports it; read on the host through
    /// [`store::physical_path`]. Read-only, as every store path is.
    pub(crate) store_path: PathBuf,
}

/// [`prefetch_hash`], keeping the store path the file landed at beside its hash, for a caller that
/// uses the file itself rather than pinning it for a later build.
pub(crate) fn prefetch_file(
    nix: &Path,
    layout: &Layout,
    url: &str,
    quiet: bool,
    expected_sha256: Option<&str>,
) -> io::Result<Prefetched> {
    let mut cmd = store::nix_command(nix, layout);
    cmd.args(["--extra-experimental-features", "nix-command flakes"])
        .args(["store", "prefetch-file", "--json"])
        .args(["--name", &prefetch_name(url)]);
    // A digest an *independent, attested* source published for this artifact, when the caller has
    // one. It is handed to nix rather than compared afterwards, so a mismatched artifact never
    // enters the store: nix fails the fetch with `hash mismatch` and there is nothing to clean up.
    // `sha256:<hex>` is the spelling an apt `Packages` stanza carries, and nix takes it as-is, so
    // no conversion stands between what the index published and what is enforced.
    //
    // `None` means "nothing attests this artifact independently", which is the honest answer for a
    // plain URL and every backend that pins on first sight: their hash records what arrived rather
    // than what was promised.
    if let Some(hex) = expected_sha256 {
        cmd.args(["--expected-hash", &format!("sha256:{hex}")]);
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(if quiet {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    let out = cmd.spawn()?.wait_with_output()?;
    if !out.status.success() {
        // `quiet` decides this on its own, through what it captured. On the quiet path (an
        // `sbx upgrade` re-resolve) stderr is in hand and the summary already frames the line with
        // `re-resolve failed — `, so the returned error is the folded cause alone. On the live path
        // nothing was captured — it streamed to the terminal as it happened — so the fold finds
        // nothing and the bare step name is what bubbles up, which is the right context for a
        // failure the user has just watched scroll past.
        let cause = fold_prefetch_cause(&String::from_utf8_lossy(&out.stderr));
        return Err(io::Error::other(if cause.is_empty() {
            "nix store prefetch-file failed".to_string()
        } else {
            cause
        }));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| io::Error::other(format!("prefetch-file returned invalid JSON: {e}")))?;
    let hash = v
        .get("hash")
        .and_then(|h| h.as_str())
        .ok_or_else(|| io::Error::other("prefetch-file JSON has no `hash`"))?;
    if !is_sri(hash) {
        return Err(io::Error::other(format!(
            "prefetch-file returned a non-SRI hash: {}",
            crate::diag::visible(hash)
        )));
    }
    let store_path = v
        .get("storePath")
        .and_then(|p| p.as_str())
        .ok_or_else(|| io::Error::other("prefetch-file JSON has no `storePath`"))?;
    Ok(Prefetched {
        hash: hash.to_string(),
        store_path: PathBuf::from(store_path),
    })
}

/// Reduce nix's captured prefetch stderr to a single actionable cause for the summary line. nix
/// emits one `error:` line at the end of a failed download (after any retry `warning:` lines), so
/// the last `error:` line — with its prefix stripped — is the real reason (`unable to download
/// '…': Could not resolve host: github.com`). Falls back to the whole stderr when there is no
/// `error:` line, folded onto one line by [`crate::diag::one_line`] so that none of nix's lines can
/// pass for one of sbx's, and to the empty string when there is nothing at all. Pure, so it is
/// unit-tested against real nix output without invoking nix.
fn fold_prefetch_cause(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .find_map(|l| l.strip_prefix("error:").map(|r| r.trim().to_string()))
        .unwrap_or_else(|| crate::diag::one_line(stderr))
}

/// The architecture name tokens for `system`: `(accepted, rejected)`. A release asset whose lowercased
/// name contains an accepted token is a native build; one containing a rejected token is foreign. Used
/// to pick the linux `.deb`/`.AppImage` asset for this host from a GitHub release's asset set.
pub(crate) fn arch_tokens(system: &str) -> (Vec<&'static str>, Vec<&'static str>) {
    let x86 = vec!["amd64", "x86_64", "x86-64", "x64"];
    let arm = vec!["arm64", "aarch64"];
    let other = vec![
        "armhf", "armv7", "armv7l", "i386", "i686", "riscv64", "ppc64", "s390x",
    ];
    if system.starts_with("aarch64") {
        (arm, [x86, other].concat())
    } else {
        (x86, [arm, other].concat())
    }
}

/// A human-readable architecture label for `system`, for a "no matching asset" error message.
pub(crate) fn arch_label(system: &str) -> &'static str {
    if system.starts_with("aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

/// Select the linux asset URL matching `system` and `ext` from a GitHub release's JSON, where `ext`
/// is the lowercased artefact suffix (`".deb"`, `".appimage"`). A release names its assets for every
/// platform it ships, so the discriminant is CPU architecture, not the OS: an asset whose name names
/// a *foreign* arch is dropped, then the survivors are ranked in three tiers.
///
/// The tiers are the whole point, and the first one above all. An architecture token is preferred
/// where it is **terminal** — `…_amd64.deb`, not `…_amd64-vulkan.deb` / `…_amd64-cuda.deb` — so a
/// repo shipping GPU or feature variants beside the plain build resolves to the plain build, which
/// is the sensible default. Without that tier the naive first-match takes the variant, because
/// `sort()` orders `amd64-vulkan` before `amd64` (`-` sorts before `.`). The second tier accepts
/// any asset positively naming this architecture (the token appears mid-name), and the third
/// accepts a single unambiguous artefact with no arch token at all, for a single-arch
/// repo. `sort()` makes the choice deterministic when several candidates tie within a tier.
///
/// One function and not one per backend: with a copy each, a change to the ranking for `deb:` would
/// miss `appimage:`, and an AppImage repo publishing a same-arch feature variant would have the
/// variant selected. Every backend asks the same question, and the catalogue freshness check asks
/// it too, so a catalogue check cannot pass a release whose asset the launch would refuse.
///
/// Pure, so selection is testable against captured release JSON.
pub(crate) fn select_release_asset(
    json: &serde_json::Value,
    system: &str,
    ext: &str,
) -> Option<ReleaseAsset> {
    let (accept, reject) = arch_tokens(system);
    let mut native: Vec<(String, ReleaseAsset)> = json
        .get("assets")?
        .as_array()?
        .iter()
        .filter_map(|a| {
            let name = a.get("name")?.as_str()?.to_ascii_lowercase();
            let text = |field| a.get(field).and_then(|v| v.as_str()).map(str::to_string);
            let asset = ReleaseAsset {
                url: text("browser_download_url")?,
                digest: text("digest"),
            };
            (name.ends_with(ext) && !reject.iter().any(|t| name.contains(t)))
                .then_some((name, asset))
        })
        .collect();
    native.sort();
    native
        .iter()
        .find(|(name, _)| accept.iter().any(|t| name.ends_with(&format!("{t}{ext}"))))
        .or_else(|| {
            native
                .iter()
                .find(|(name, _)| accept.iter().any(|t| name.contains(t)))
        })
        .or_else(|| native.first().filter(|_| native.len() == 1))
        .map(|(_, asset)| asset.clone())
}

/// One asset of a release, as the document that lists it names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReleaseAsset {
    pub(crate) url: String,
    /// The digest GitHub publishes beside the asset, `<algorithm>:<value>`. A release may have
    /// none.
    digest: Option<String>,
}

/// The digest to hold the download of `asset` to, as [`prefetch_hash`] takes it, or `None` where
/// nothing attests it: a release that publishes no digest, and one whose digest is of another
/// algorithm, which is said. A `sha256:` that is not one is refused, since it promises what cannot
/// be checked.
///
/// GitHub computes the digest from what the publisher uploaded, and the document comes from another
/// server than the asset does, so what it catches is an asset altered between the two. It says
/// nothing of who uploaded it.
fn published_sha256(asset: &ReleaseAsset) -> io::Result<Option<String>> {
    let Some(digest) = &asset.digest else {
        return Ok(None);
    };
    let shown = || crate::diag::visible(digest);
    match digest.strip_prefix("sha256:") {
        Some(hex) if crate::release::is_hex(hex, 64) => Ok(Some(hex.to_string())),
        Some(_) => Err(io::Error::other(format!(
            "the release gives `{}` as the digest of {}, which is not a SHA-256",
            shown(),
            crate::diag::visible(&asset.url)
        ))),
        None => {
            super::resolver::warn_once(&format!(
                "the release gives `{}` as the digest of {}, which sbx does not check: the pin \
                 records what arrives",
                shown(),
                crate::diag::visible(&asset.url)
            ));
            Ok(None)
        }
    }
}

/// Split a `github:<owner>/<repo>` locator into its two halves, or `None` for any other locator
/// shape (a direct URL, an `apt:` root).
///
/// One definition because every prebuilt backend that offers the `github:` form parses it
/// identically, and a backend that grew its own copy would be free to disagree about what counts as
/// the form.
pub(crate) fn github_locator(locator: &str) -> Option<(&str, &str)> {
    locator.strip_prefix("github:")?.split_once('/')
}

/// The artefact URL a `github:<owner>/<repo>` release names, given the API document, checked against
/// this backend's own charset barrier, with the digest the release publishes for it
/// ([`published_sha256`]).
///
/// Pure, so the barrier can be tested without a network. [`github_release_asset`] is this plus the
/// fetch.
pub(crate) fn validate_release_asset(
    kind: &dyn Kind,
    json: &serde_json::Value,
    owner: &str,
    repo: &str,
    system: &str,
) -> io::Result<(String, Option<String>)> {
    let ext = format!(".{}", kind.name());
    let artefact = kind.artefact();
    let asset = select_release_asset(json, system, &ext).ok_or_else(|| {
        io::Error::other(format!(
            "no linux {} {artefact} asset in the latest release of {owner}/{repo}",
            arch_label(system)
        ))
    })?;
    if !kind.url_validator()(&asset.url, false) {
        return Err(io::Error::other(format!(
            "the latest release of {owner}/{repo} selected an asset URL that is not a \
             valid `https://` {artefact} URL: {}",
            crate::diag::visible(&asset.url)
        )));
    }
    let expected = published_sha256(&asset)?;
    Ok((asset.url, expected))
}

/// The artefact URL a `github:<owner>/<repo>` locator's newest release names, validated, with the
/// digest the release publishes for it.
///
/// **`allow_insecure_http` deliberately does not reach here, and `deb:`'s `apt:` sibling is the
/// contrast that argues it.** An `apt:` locator names its own repository root, so a user who wrote
/// `apt:http://…` chose plaintext and the `.deb` URL derived from that root inherits the choice;
/// the flag must follow it there or the opt-in would not work at all. A `github:` locator names no
/// scheme. This URL is a field in a JSON document fetched from `api.github.com` over TLS, chosen by
/// GitHub and not by the config, so a plaintext value in it is an anomaly in a third party's answer
/// rather than a posture anyone here asked for. Opting into plaintext for your own server is not
/// opting into following whatever scheme a remote API hands back, and one switch cannot honestly
/// mean both.
///
/// Passing the launch's flag through for `appimage:` alone would make the same release asset
/// https-only for one backend and plaintext-acceptable for the other. That is why the query, the
/// selection and the barrier are one function rather than one per backend.
///
/// The asset extension comes from [`Kind::name`] rather than from a parameter: `deb` and `appimage`
/// are exactly the `.deb` / `.appimage` suffixes in use, and passing both would invite the mismatch
/// this consolidation exists to prevent.
pub(crate) fn github_release_asset(
    kind: &dyn Kind,
    nix: &Path,
    layout: &Layout,
    owner: &str,
    repo: &str,
    system: &str,
    fresh: bool,
) -> io::Result<(String, Option<String>)> {
    let api = format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");
    let json = super::nixhub::fetch_url_json(nix, layout, &api, fresh)?;
    validate_release_asset(kind, &json, owner, repo, system)
}

/// Fetch the artefact `locate` names, held to the digest it gives when it gives one, and return
/// `(url, SRI content hash)`. `locate` is told whether to ask its source past nix's metadata cache.
///
/// A re-resolve (`fresh`) is an `sbx upgrade` step: nix's output is captured and the cause folded
/// into the error. A first launch streams the download progress live, and may have read the digest
/// in an answer nix kept, which an artefact published again under its name no longer has. So a
/// download that fails there is asked of the source once more, and tried again when it now names
/// another.
pub(super) fn fetch_located(
    nix: &Path,
    layout: &Layout,
    fresh: bool,
    locate: impl Fn(bool) -> io::Result<(String, Option<String>)>,
) -> io::Result<(String, String)> {
    let fetch = |(url, expected): &(String, Option<String>)| {
        prefetch_hash(nix, layout, url, fresh, expected.as_deref())
    };
    let located = locate(fresh)?;
    match fetch(&located) {
        Ok(hash) => Ok((located.0, hash)),
        Err(failed) if fresh || located.1.is_none() => Err(failed),
        Err(failed) => match locate(true)? {
            again if again == located => Err(failed),
            again => fetch(&again).map(|hash| (again.0, hash)),
        },
    }
}

/// Resolve a locator that is already the artefact's URL to `(url, SRI content hash)`.
///
/// The whole of what `binary:` and `tarball:` do to resolve a source, and they were doing it in two
/// places: a direct URL resolves to itself, so the only work is the prefetch. The backends whose
/// locator names a *source* to query — `github:`, `apt:`, a resolve command — have real work of
/// their own and do not come through here.
///
/// A re-resolve (`fresh`) is an `sbx upgrade` step, so nix's output is captured and the cause folded
/// into the error; a first launch streams the download progress live. Neither backend queries
/// anything, so there is no metadata cache for `fresh` to bypass — it only decides that.
pub(super) fn resolve_direct_url(
    nix: &Path,
    layout: &Layout,
    locator: &str,
    fresh: bool,
) -> io::Result<(String, String)> {
    let url = locator.to_string();
    let hash = prefetch_hash(nix, layout, &url, fresh, None)?;
    Ok((url, hash))
}

/// One prebuilt host-side package backend: `deb:`, `appimage:` or `tarball:`. The three share their
/// whole lifecycle — pin the source on first use, build offline from that pin ever after, one gcroot
/// per package — and differ only in where the artefact comes from and how the generated derivation
/// unpacks it. Implementing this on a unit struct per backend is what lets that lifecycle be written
/// once below rather than three times, so the three cannot silently drift apart.
pub(crate) trait Kind {
    /// `deb` / `appimage` / `tarball`. **On-disk state, not a label**: it spells this backend's
    /// per-project lock (`<name>-packages.lock`) and every package's gcroot (`<name>-<package>`), so
    /// renaming it strands every existing pin and every existing gcroot. [`super::packages`] and
    /// [`super::inspect`] spell the same two strings out independently, which is why a test pins them.
    fn name(&self) -> &'static str;

    /// How this backend's artefact is named when a resolve command's output is refused — `` `.deb` ``,
    /// `` `.AppImage` ``, `` `.tar.gz` ``. See [`super::resolve::resolve_url`].
    fn artefact(&self) -> &'static str;

    /// The charset barrier a resolve command's URL must pass before sbx fetches it or interpolates it
    /// into a generated derivation, so an arbitrary command cannot point sbx at a non-`https` or
    /// injecting source.
    ///
    /// The `bool` the returned validator takes is the launch's resolved `allow_insecure_http`. It is
    /// carried rather than baked in because the URL checked here is the one a *resolve command*
    /// printed — a value that did not exist when the config was read, so it gets the same answer the
    /// declared locator got, from the same definition
    /// ([`crate::config`]'s `strip_fetch_scheme`), instead of a second rule that could drift.
    fn url_validator(&self) -> fn(&str, bool) -> bool;

    /// Resolve a declared locator to `(concrete artefact url, SRI content hash)`. A direct URL
    /// resolves to itself; a `github:`/`apt:` locator queries its source and re-validates what comes
    /// back. `fresh` marks an `sbx upgrade` re-resolve: a backend that queries a source bypasses
    /// nix's metadata cache so a new release or index entry is seen, and every backend keeps the
    /// artefact fetch quiet so the upgrade summary frames its own failures. `system` selects the
    /// release asset for this host — a backend with a single asset form ignores it.
    fn resolve_source(
        &self,
        nix: &Path,
        layout: &Layout,
        locator: &str,
        system: &str,
        fresh: bool,
        allow_insecure_http: bool,
    ) -> io::Result<(String, String)>;

    /// The download URL `locator` resolves to now, without the content hash: the half of
    /// [`Kind::resolve_source`] that needs no download. What `sbx upgrade --dry-run` compares with
    /// the pinned URL, since the hash is only known once the artefact has been fetched. It records
    /// nothing: whatever a resolve would pin beside the lock is left to [`Kind::resolve_source`].
    fn resolve_url(
        &self,
        nix: &Path,
        layout: &Layout,
        locator: &str,
        system: &str,
        fresh: bool,
        allow_insecure_http: bool,
    ) -> io::Result<String>;

    /// The generated nix expression that fetches the pinned artefact, unpacks it this backend's own
    /// way (a `dpkg-deb` data tarball, an AppImage squashfs, a plain `.tar.gz`) and autoPatchelfs the
    /// result — the one step that is genuinely a backend's own.
    ///
    /// `decor` is what the package's own table added to it — the extra library attributes every
    /// backend unions into its `buildInputs`, and the program name the three that wrap a launcher
    /// pass to [`launcher_wrap`]. See [`Decor`] for why the two travel together.
    fn derivation_expr(
        &self,
        nixpkgs: &str,
        system: &str,
        name: &str,
        url: &str,
        hash: &str,
        decor: &Decor<'_>,
    ) -> String;

    /// Which of this backend's two declaration forms `package` uses, or `None` when it belongs to
    /// another backend. The one place a backend reads a [`crate::config::Backend`], and the only one
    /// that has to be kept exhaustive: everything below is derived from it.
    ///
    /// It answers about the *declaration*, never about trust — the trust filter belongs to the two
    /// collectors below, because [`Kind::lock_key`] must stay trust-agnostic.
    fn form(&self, package: &crate::config::Package) -> Option<Form>;

    /// This backend's **trusted** direct packages as `(package name, declared locator)` — the form
    /// whose locator is resolved by [`Kind::resolve_source`].
    fn packages(&self, packages: &[crate::config::Package]) -> Vec<(String, String)> {
        packages
            .iter()
            .filter(|p| p.state == crate::trust::TrustState::Trusted)
            .filter_map(|p| match self.form(p) {
                Some(Form::Direct(locator)) => Some((p.name.clone(), locator)),
                Some(Form::Resolve(_)) | None => None,
            })
            .collect()
    }

    /// This backend's **trusted** `<backend>:resolve` packages as `(package name, resolve command)` —
    /// the form whose download URL is re-derived by running a command in a sandbox. Withholding an
    /// untrusted one here is what keeps its command from ever being executed.
    fn resolve_packages(&self, packages: &[crate::config::Package]) -> Vec<(String, Vec<String>)> {
        packages
            .iter()
            .filter(|p| p.state == crate::trust::TrustState::Trusted)
            .filter_map(|p| match self.form(p) {
                Some(Form::Resolve(command)) => Some((p.name.clone(), command)),
                Some(Form::Direct(_)) | None => None,
            })
            .collect()
    }

    /// The per-project lock key this package occupies, or `None` when the package belongs to another
    /// backend. **Deliberately trust-agnostic**, unlike [`Kind::packages`]: it answers "does this
    /// config still declare that lock entry", which is what the prune universe asks, and pruning must
    /// not depend on trust (see [`declared`]).
    fn lock_key(&self, package: &crate::config::Package) -> Option<String> {
        match self.form(package)? {
            Form::Direct(locator) => Some(locator),
            Form::Resolve(command) => Some(resolve_key(&package.name, &command)),
        }
    }
}

/// How a package declared one of the prebuilt backends: a locator resolved by
/// [`Kind::resolve_source`], or a command run in a sandbox to print the newest download URL. The
/// distinction a backend's own `match` on [`crate::config::Backend`] draws, lifted out so the three
/// things that follow from it — the two admitted-package lists and the lock key — are written once.
pub(crate) enum Form {
    Direct(String),
    Resolve(Vec<String>),
}

/// The four backends in the order a launch provisions their **direct** packages. Both arrays must
/// name every backend — one missing entry means its packages are silently never provisioned — and
/// their order is load-bearing twice over: each provisioned `bin` directory is pushed onto the list
/// that becomes the sandbox `PATH`, so this order arbitrates between two packages shipping the same
/// binary name, and everything here is provisioned **before** anything in [`RESOLVE_ORDER`] because
/// the resolve cage is built from the bins collected so far — a resolve command runs with every
/// direct package's bin on `PATH`. The two groups therefore cannot be interleaved into one walk.
/// [`super::launch`]'s gc seed walks the same two arrays for consistency, but there the order is
/// cosmetic: it collects store roots (a set), and its resolve path never builds a cage.
pub(crate) const DIRECT_ORDER: [&dyn Kind; 4] = [
    &super::deb::Deb,
    &super::appimage::AppImage,
    &super::tarball::Tarball,
    &super::binary::Binary,
];

/// The four backends in the order a launch provisions their `<backend>:resolve` packages. Differs
/// from [`DIRECT_ORDER`] — see there for what the order decides.
pub(crate) const RESOLVE_ORDER: [&dyn Kind; 4] = [
    &super::tarball::Tarball,
    &super::deb::Deb,
    &super::appimage::AppImage,
    &super::binary::Binary,
];

/// The host-side context every prebuilt package build shares: sbx's nix engine and store layout, the
/// project whose lock and gcroots are keyed by it, and the pinned `nixpkgs` the generated derivation
/// evaluates against. They are always all four or none, so they travel as one value.
pub(crate) struct Ctx<'a> {
    pub(crate) nix: &'a Path,
    pub(crate) layout: &'a Layout,
    pub(crate) project: &'a Path,
    /// The app the launch is for, which roots its builds in a directory of its own
    /// ([`super::packages::launch_roots_dir`]); `None` for a launch with no app.
    pub(crate) app: Option<&'a str>,
    pub(crate) nixpkgs: &'a str,
    /// The launch's resolved `allow_insecure_http`, carried so the URL a resolve command prints is
    /// judged by the same rule the declared locator was.
    pub(crate) allow_insecure_http: bool,
}

/// One declared reference of a prebuilt backend, in the form it was declared. Both forms end up at
/// the same place (a pinned `(url, hash)` in the per-project lock); they differ only in how the
/// concrete download URL is reached.
pub(crate) enum Ref {
    /// A locator resolved by [`Kind::resolve_source`] — a direct URL, or a source that is queried
    /// (`github:<owner>/<repo>`, `apt:<index>`). A direct URL resolves to itself. Its concrete
    /// artefact URL and content hash are re-derived on every upgrade, because the source can move.
    Locator(String),
    /// A `<backend>:resolve` — its download URL is re-derived by re-running the resolve command in a
    /// sandbox, and the heavy artefact prefetch runs only when that URL differs from the stored pin.
    Resolve { name: String, command: Vec<String> },
}

impl Ref {
    /// The per-project lock key: the declared locator, or a resolver's [`resolve_key`].
    pub(crate) fn key(&self) -> String {
        match self {
            Ref::Locator(locator) => locator.clone(),
            Ref::Resolve { name, command } => resolve_key(name, command),
        }
    }
}

/// The two views `sbx upgrade <backend>` needs of a project's declared references, collected in one
/// pass over the baseline and each app overlay (see [`declared`]).
pub(crate) struct Declared {
    /// Deterministic, deduplicated, **trusted-only** — the set to roll forward, each in its declared
    /// form.
    pub(crate) trusted: Vec<Ref>,
    /// Every declared lock key **regardless of trust** — the universe the lock is pruned against, so
    /// an untrusted/Changed project's still-declared package keeps its pin instead of being unpinned.
    pub(crate) all: std::collections::BTreeSet<String>,
}

/// Collect both views in a single walk of the layers. Each app overlay is materialized once (a
/// `merge_app` clone), then contributes to both the trusted roll set and the trust-agnostic prune
/// universe — so `sbx upgrade` walks the apps once, not twice.
///
/// The order of `trusted` is load-bearing for reproducibility: the baseline first, then the apps in
/// name order, first occurrence kept. The two forms share **one** `seen` set, as they share one
/// lock: what is deduplicated is the lock key, so two apps that give one package name to two
/// resolve commands are two entries, each rolled by its own command ([`resolve_key`]).
///
/// Which layers are visited, and which of them `sbx upgrade --app <name>` still offers for
/// rolling, is [`super::packages::walk_roll_layers`]'s rule — shared with the `flake:` roll. What
/// decides it for this backend is the lock rather than the home: **one lock per project**, shared
/// by every app, so rolling a baseline reference under the selector would advance a pin every
/// other app reads.
///
/// The prune universe stays the whole project either way, and that is the load-bearing half: it is
/// what says which lock entries are still declared. [`upgrade`] also declines to prune at all
/// under a selector; the two guards are deliberate, since only one of them fails safe.
pub(crate) fn declared(
    kind: &dyn Kind,
    cfg: &crate::config::Resolved,
    only: Option<&str>,
) -> Declared {
    let mut seen = std::collections::BTreeSet::new();
    let mut trusted = Vec::new();
    let mut all = std::collections::BTreeSet::new();
    // `roll` says whether this layer joins the roll set; every layer joins the prune universe
    // whatever the selector, which is what keeps the two views from narrowing together.
    super::packages::walk_roll_layers(cfg, only, |pkgs, roll| {
        if roll {
            for (_, locator) in kind.packages(pkgs) {
                if seen.insert(locator.clone()) {
                    trusted.push(Ref::Locator(locator));
                }
            }
            for (name, command) in kind.resolve_packages(pkgs) {
                if seen.insert(resolve_key(&name, &command)) {
                    trusted.push(Ref::Resolve { name, command });
                }
            }
        }
        all.extend(pkgs.iter().filter_map(|p| kind.lock_key(p)));
    });
    Declared { trusted, all }
}

/// How many of this backend's declared packages are withheld for being untrusted — across the
/// project baseline and each app's own overlay. A count only (the per-package reason is already
/// warned on the launch path), so `sbx upgrade` does not read as "none declared" when an untrusted
/// project declares one. Which layers are counted, and what `--app` narrows that to, is
/// [`super::packages::count_in_roll_layers`]'s rule.
pub(crate) fn withheld(
    kind: &dyn Kind,
    cfg: &crate::config::Resolved,
    only: Option<&str>,
) -> usize {
    let untrusted = |pkgs: &[crate::config::Package]| {
        pkgs.iter()
            .filter(|p| kind.lock_key(p).is_some() && p.state != crate::trust::TrustState::Trusted)
            .count()
    };
    super::packages::count_in_roll_layers(cfg, only, untrusted)
}

/// Whether the project (baseline or any app) declares a trusted `<backend>:resolve` package — so the
/// upgrade path builds the (heavy) resolver sandbox only when it is actually needed.
///
/// The layers asked are the ones [`super::packages::walk_roll_layers`] visits, and a change to that
/// rule belongs here too — but they are asked as a short-circuiting `any` rather than through the
/// walk. The point of the question is to avoid work, and running the walk would materialise every
/// app overlay after the answer is already settled.
pub(crate) fn has_resolve_ref(
    kind: &dyn Kind,
    cfg: &crate::config::Resolved,
    only: Option<&str>,
) -> bool {
    let any = |pkgs: &[crate::config::Package]| !kind.resolve_packages(pkgs).is_empty();
    // Asked of the set this roll will actually resolve, so a selector that names an app with no
    // resolver reference does not pay for a cage it never enters.
    match only {
        Some(name) => cfg.apps.get(name).is_some_and(|app| any(&app.packages)),
        None => {
            any(&cfg.packages)
                || cfg.apps.values().any(|app| {
                    let mut merged = cfg.clone();
                    merged.merge_app(app.clone());
                    any(&merged.packages)
                })
        }
    }
}

/// One backend's per-project lock file name, derived from [`Kind::name`] — see [`lock_path`].
pub(crate) fn lock_file(kind: &dyn Kind) -> String {
    format!("{}-packages.lock", kind.name())
}

/// The per-project lock key of a `<backend>:resolve` package, `resolve:<name>#<digest>`: prefixed
/// by `resolve:` so its key space is disjoint from a direct package's download URL (which never
/// carries a bare `resolve:` prefix), and made of what the config declares rather than of a URL, so
/// a warm launch and `sbx gc`/`sbx upgrade` find the pin without re-running the resolve command.
///
/// The digest is that of the resolve command. A package name is unique in one resolved config, but
/// the lock is the project's, read by every app launched there: two apps may give one name to two
/// commands, and under the name alone the app launched second would run the program the first one
/// resolved. A command that is edited is another command, so its package is resolved again at the
/// next launch, as a direct package is when its URL is edited. Each argument is framed by its
/// length, so no two commands share a digest by where one argument ends.
///
/// `#` is outside the package-name grammar, which is what lets [`shown_key`] find the name again.
pub(crate) fn resolve_key(name: &str, command: &[String]) -> String {
    let mut framed = Vec::new();
    for arg in command {
        framed.extend((arg.len() as u64).to_le_bytes());
        framed.extend(arg.as_bytes());
    }
    let digest = crate::trust::hash_bytes(&framed);
    format!("{RESOLVE_KEY_PREFIX}{name}#{}", &digest[..16])
}

/// What sets a resolver's lock key apart from a declared locator ([`resolve_key`]).
const RESOLVE_KEY_PREFIX: &str = "resolve:";

/// A lock key as a reader is shown it: a resolver's without its command's digest, a locator whole.
pub(crate) fn shown_key(key: &str) -> &str {
    if !key.starts_with(RESOLVE_KEY_PREFIX) {
        return key;
    }
    key.rsplit_once('#').map_or(key, |(shown, _)| shown)
}

/// Build one already-resolved package (either form) into sbx's store and return `(bin dir, store
/// root)`. Every provisioning entry point below funnels through here, so the generated derivation and
/// the per-package gcroot (`<backend>-<name>`) are identical whichever form pinned it.
fn build_pinned(
    kind: &dyn Kind,
    ctx: &Ctx,
    project_id: &str,
    name: &str,
    url: &str,
    hash: &str,
    decor: &Decor<'_>,
) -> io::Result<(PathBuf, PathBuf)> {
    let system = super::current_system();
    let expr = kind.derivation_expr(ctx.nixpkgs, &system, name, url, hash, decor);
    let gcroot = super::packages::writable_launch_roots_dir(
        &ctx.layout.data_dir().join("gcroots"),
        project_id,
        ctx.app,
    )?
    .join(format!("{}-{name}", kind.name()));
    let logical = store::provision_expr(ctx.nix, ctx.layout, &gcroot, &expr, name, "bin")?;
    Ok((logical.join("bin"), logical))
}

/// The pinned `(url, hash)` for `key`, minting and recording one only when the lock has none.
///
/// **`mint` runs only on a miss.** That is the offline invariant a warm launch rests on: once a
/// package is pinned, provisioning it must not reach the network — no resolve command, no release
/// query — so the mint is taken lazily and never merely as a fallback value. Returns whether a new
/// pin was recorded, which is what tells the caller the lock is worth writing back.
///
/// Split out from [`provision_pinned`] so the invariant is testable: the caller's real mint builds
/// a derivation, but this takes any closure.
fn pinned_or_mint<F>(
    lock: &mut BTreeMap<String, Pin>,
    key: &str,
    mint: F,
) -> io::Result<((String, String), bool)>
where
    F: FnOnce() -> io::Result<(String, String)>,
{
    if let Some(pin) = lock.get(key) {
        return Ok(((pin.url.clone(), pin.hash.clone()), false));
    }
    let (url, hash) = mint()?;
    lock.insert(
        key.to_string(),
        Pin {
            hash: hash.clone(),
            url: url.clone(),
        },
    );
    Ok(((url, hash), true))
}

/// Provision one package from its per-project pin, minting the pin on first use — the sequence the
/// direct and `:resolve` forms share. They differ only in how a missing pin is minted, which is
/// `mint`, and in the lock key: the locator itself for the direct form, [`resolve_key`] for the
/// other. The lock is written back only when a pin was actually minted.
fn provision_pinned<F>(
    kind: &dyn Kind,
    ctx: &Ctx,
    name: &str,
    key: &str,
    decor: &Decor<'_>,
    mint: F,
) -> io::Result<(PathBuf, PathBuf)>
where
    F: FnOnce() -> io::Result<(String, String)>,
{
    let project_id = super::binds::project_runtime_id(ctx.project)?;
    let (url, hash) = pin_or_mint(ctx.layout, project_id.as_str(), &lock_file(kind), key, mint)?;
    build_pinned(kind, ctx, project_id.as_str(), name, &url, &hash, decor)
}

/// The note a launch gives before it waits for another to mint the pin `key`. The guard it waits
/// on lies under sbx's data directory, which the environment places, so it is named the way
/// [`crate::diag::visible_path`] writes it; `key` is a declared locator or a resolver's key, shown
/// by its name ([`shown_key`]), which the config's grammar holds to characters that start no line.
fn mint_wait_note(key: &str, held: &Path) -> String {
    format!(
        "waiting for another sbx pinning `{}` (it holds `{}`)",
        shown_key(key),
        crate::diag::visible_path(held)
    )
}

/// The pin `key` holds in the project's lock `lock_file`, minting it with `mint` and writing it when
/// it holds none.
///
/// A missing key is minted under a lock of its own, beside the package lock and named by the key's
/// hash, and the lock is read again once that is held: of two cold launches of one project that
/// both need the package, the second waits for the first and takes its pin. Without that lock they
/// would mint it twice — two downloads and hashes, or two runs of a resolve command, the later
/// write winning. Only launches minting the same key wait on each other; one with a pinned key
/// takes no lock at all.
///
/// Written ADDITIVELY, the way `nixhub::provision` persists a freshly-resolved pin and for the same
/// reason: minting is the slow part, so a concurrent cold provision of the same project has a wide
/// window to pin a *different* package while this one is still working. Writing the snapshot taken
/// before the mint would drop that pin, and the package would silently re-resolve and re-pin on the
/// next launch — a second trust-on-first-use, and a network round-trip on a path documented as
/// offline. Re-reading and merging just this key keeps the other one, under the lock's writer guard,
/// so another writer cannot land between that re-read and the write.
///
/// A pin the lock holds for this very key by then is kept, and is the one answered: an `sbx
/// upgrade` has rolled it meanwhile, and writing the one minted here would undo the roll it
/// announced (`pin_first` in `store/channel.rs` keeps a channel's for the same reason).
fn pin_or_mint<F>(
    layout: &Layout,
    project_id: &str,
    lock_file: &str,
    key: &str,
    mint: F,
) -> io::Result<(String, String)>
where
    F: FnOnce() -> io::Result<(String, String)>,
{
    if let Some(pin) = read_pins(layout, project_id, lock_file)?.get(key) {
        return Ok((pin.url.clone(), pin.hash.clone()));
    }
    let path = lock_path(layout, project_id, lock_file);
    let mut minting = path.file_name().unwrap_or_default().to_os_string();
    minting.push(format!(
        ".mint-{}",
        &crate::trust::hash_bytes(key.as_bytes())[..16]
    ));
    let waiting = |held: &Path| crate::diag::note(&mint_wait_note(key, held));
    let _minting = crate::sandbox::flock_at(&path.with_file_name(minting), true, Some(&waiting))?;
    let mut lock = read_pins(layout, project_id, lock_file)?;
    let (mut pin, minted) = pinned_or_mint(&mut lock, key, mint)?;
    if minted {
        let _writing = crate::store::hold_lock_for_write(
            layout,
            &path,
            &crate::store::waiting_for_writer("the package lock"),
        )?;
        let mut disk = read_pins(layout, project_id, lock_file)?;
        if let Some(rolled) = disk.get(key) {
            pin = (rolled.url.clone(), rolled.hash.clone());
        } else if let Some(entry) = lock.get(key) {
            disk.insert(key.to_string(), entry.clone());
            write_pins(layout, project_id, lock_file, &disk)?;
        }
    }
    Ok(pin)
}

/// Provision one declared package host-side: resolve its locator to a hash (pinning it on first use),
/// build the generated derivation into sbx's store, and return `(bin directory, store root)` — the
/// bin dir to prepend to the sandbox `PATH`, the root whose closure the project store seeds. Mirrors
/// [`super::packages::provision`]'s per-package gcroot, name-keyed under the project.
pub(crate) fn provision(
    kind: &dyn Kind,
    ctx: &Ctx,
    name: &str,
    locator: &str,
    decor: &Decor<'_>,
) -> io::Result<(PathBuf, PathBuf)> {
    provision_pinned(kind, ctx, name, locator, decor, || {
        let system = super::current_system();
        kind.resolve_source(
            ctx.nix,
            ctx.layout,
            locator,
            &system,
            false,
            ctx.allow_insecure_http,
        )
    })
}

/// Provision one `<backend>:resolve` package host-side — the auto-upgrade twin of [`provision`]. The
/// per-project lock is keyed by [`resolve_key`]; on a **warm** launch the pinned `(url, hash)` is
/// reused offline and the resolve command is **not run** (the offline invariant), so only a first
/// launch or `sbx upgrade` runs it. Builds the same derivation and per-package gcroot as the direct
/// form, so the two forms provision identically once resolved.
pub(crate) fn provision_resolve(
    kind: &dyn Kind,
    ctx: &Ctx,
    name: &str,
    command: &[String],
    cage: &super::resolve::ResolveCage,
    decor: &Decor<'_>,
) -> io::Result<(PathBuf, PathBuf)> {
    provision_pinned(kind, ctx, name, &resolve_key(name, command), decor, || {
        let url = super::resolve::resolve_url(
            cage,
            name,
            command,
            kind.url_validator(),
            ctx.allow_insecure_http,
            kind.artefact(),
        )?;
        let hash = prefetch_hash(ctx.nix, ctx.layout, &url, false, None)?;
        Ok((url, hash))
    })
}

/// Build a `<backend>:resolve` package from its EXISTING pin only — for the gc keep path, which
/// must never run the resolve command or touch the network: `command` is part of the pin's key
/// ([`resolve_key`]), and is not run. Returns `None` when the package is not yet pinned (nothing
/// has been built to keep), so gc skips it rather than resolving.
pub(crate) fn provision_resolve_pinned(
    kind: &dyn Kind,
    ctx: &Ctx,
    name: &str,
    command: &[String],
    decor: &Decor<'_>,
) -> io::Result<Option<(PathBuf, PathBuf)>> {
    let project_id = super::binds::project_runtime_id(ctx.project)?;
    let Some(pin) = read_pins(ctx.layout, project_id.as_str(), &lock_file(kind))?
        .remove(&resolve_key(name, command))
    else {
        return Ok(None);
    };
    build_pinned(
        kind,
        ctx,
        project_id.as_str(),
        name,
        &pin.url,
        &pin.hash,
        decor,
    )
    .map(Some)
}

/// The outcome of re-resolving one declared reference during `sbx upgrade`. `url` is the lock *key*
/// (the declared locator, or a resolver's [`resolve_key`]) rather than the resolved download URL,
/// so each outcome names one entry of the lock; [`shown_key`] is how a summary writes it.
pub(crate) enum Upgrade {
    Pinned {
        url: String,
        hash: String,
    },
    Rolled {
        url: String,
        from: String,
        to: String,
    },
    Unchanged {
        url: String,
        hash: String,
    },
    Pruned {
        url: String,
    },
    Failed {
        url: String,
        error: String,
    },
    /// A dry run only: the source now resolves to another download URL than the one pinned. The new
    /// content hash is not known, because computing it means downloading the artefact.
    Moved {
        url: String,
        from: String,
        to: String,
    },
    /// A dry run only: a locator resolves to the URL already pinned, and only a download could tell
    /// whether the bytes behind it changed.
    Unverified {
        url: String,
    },
    /// A dry run only: nothing is pinned yet, and `source` is the URL a roll or a first launch would
    /// pin.
    Unpinned {
        url: String,
        source: String,
    },
    /// A dry run only: a resolver whose cage is not built, because building it would first pin a
    /// lock. Not a failure: the roll would pin it and run, and `why` says what it would pin.
    NotChecked {
        url: String,
        why: String,
    },
}

impl Upgrade {
    /// The lock key this outcome is about.
    pub(crate) fn key(&self) -> &str {
        match self {
            Upgrade::Pinned { url, .. }
            | Upgrade::Rolled { url, .. }
            | Upgrade::Unchanged { url, .. }
            | Upgrade::Pruned { url }
            | Upgrade::Failed { url, .. }
            | Upgrade::Moved { url, .. }
            | Upgrade::Unverified { url }
            | Upgrade::Unpinned { url, .. }
            | Upgrade::NotChecked { url, .. } => url,
        }
    }
}

/// What one reference resolved to: a URL with its content hash, or, on a dry run that would have
/// had to download the artefact to hash it, the URL alone.
enum Resolution {
    Hashed(String, String),
    Url(String),
}

/// Why a roll has no sandbox to run a resolve command in.
pub(crate) enum NoCage {
    /// A dry run did not build it, since that would write something first. The reference is reported
    /// as [`Upgrade::NotChecked`].
    NotChecked(String),
    /// It could not be built. The reference is reported as [`Upgrade::Failed`] with this reason,
    /// rather than silently frozen at its current pin.
    Failed(String),
}

/// Re-resolve a project's declared references for one backend and rewrite its per-project lock —
/// pinning new ones, rolling changed ones forward, and pruning entries no longer declared (so a
/// removed-then-readded package never reuses a stale pin). Resolution is best-effort per reference:
/// a failure keeps the prior pin and is reported, and the lock is reconciled once at the end.
///
/// That reconcile applies **only what this roll decided** — the entries it resolved, and the entries
/// it pruned — to the lock as it stands when the roll finishes, the way `nixhub::provision` persists
/// a freshly-resolved pin. It is not a write-back of the snapshot read at the top: every resolution
/// below is a network round-trip (a release query, a resolve command in a cage, an artefact
/// prefetch), so a cold launch of the same project has a wide window in which to mint a pin of its
/// own, and a whole-map write of the pre-network snapshot would drop it — the package would then
/// re-resolve and re-pin on the next launch, a second trust-on-first-use and a network round-trip on
/// a path documented as offline.
///
/// Every resolution here runs with `fresh` set, which is what makes this an *upgrade* rather than a
/// re-read: it bypasses nix's metadata cache, so a locator's source query sees a new GitHub release
/// or a new apt index entry instead of the copy the last hour's query left behind. The provisioning
/// path deliberately does the opposite. A `<backend>:resolve` whose command prints the URL already
/// pinned keeps that pin's hash rather than fetching the artefact again, so a change of URL is what
/// makes it look at the bytes at all: content that moves behind an unchanged URL is never seen.
///
/// `cage` is the sandbox resolve commands run in, or why there is none, which decides what a
/// resolver reference is reported as: see [`NoCage`].
///
/// Under [`super::RollMode::DryRun`] nothing is downloaded and the lock is not written. A locator
/// resolves to its URL only, so a URL that moved is reported as [`Upgrade::Moved`] and one that did
/// not as [`Upgrade::Unverified`]. A resolver whose URL equals the pinned one is
/// [`Upgrade::Unchanged`], which is exactly the roll's own decision, since the roll does not fetch
/// that artefact either.
#[allow(clippy::too_many_arguments)]
pub(crate) fn upgrade(
    kind: &dyn Kind,
    nix: &Path,
    layout: &Layout,
    project: &Path,
    cfg: &crate::config::Resolved,
    cage: Result<&super::resolve::ResolveCage, &NoCage>,
    only: Option<&str>,
    mode: super::RollMode,
) -> io::Result<Vec<Upgrade>> {
    let project_id = super::binds::project_runtime_id(project)?;
    let project_id = project_id.as_str();
    let lock_file = lock_file(kind);
    // One walk of the layers yields both the trusted roll set and the trust-agnostic prune universe.
    let Declared {
        trusted: declared,
        all: universe,
    } = declared(kind, cfg, only);
    let system = super::current_system();
    // The lock as it stood before any network work: what each reference is compared against, and
    // what the reconcile at the end treats as this roll's (by then possibly stale) knowledge.
    let snapshot = read_pins(layout, project_id, &lock_file)?;
    let mut outcomes = Vec::new();
    // This roll's decisions, applied to the on-disk lock once the resolutions are done.
    let mut resolved_pins: BTreeMap<String, Pin> = BTreeMap::new();
    let mut pruned: Vec<(String, Pin)> = Vec::new();

    // Prune entries whose locator is no longer declared (across ALL layers regardless of trust, so a
    // withheld project's still-declared package keeps its pin rather than being silently unpinned).
    //
    // Not under a selector. Pruning is a statement about the **project** — "no layer declares this
    // any more" — and a roll narrowed to one app makes no such statement. The universe above is
    // project-wide whatever the selector, so this gate is not what stops a narrowed roll from
    // deleting another app's pin; it is what stops it from reconciling a lock it was not asked
    // about.
    if only.is_none() {
        for (key, pin) in &snapshot {
            if !universe.contains(key.as_str()) {
                pruned.push((key.clone(), pin.clone()));
                outcomes.push(Upgrade::Pruned { url: key.clone() });
            }
        }
    }

    for reference in &declared {
        let key = reference.key();
        let previous = snapshot.get(&key).cloned();
        let resolved = match reference {
            // A locator: always re-resolve, since its source can move (a `latest` alias, a new
            // release, a new apt index entry) and even a fixed URL's content can change.
            Ref::Locator(locator) if mode.applies() => kind
                .resolve_source(nix, layout, locator, &system, true, cfg.allow_insecure_http)
                .map(|(url, hash)| Resolution::Hashed(url, hash)),
            Ref::Locator(locator) => kind
                .resolve_url(nix, layout, locator, &system, true, cfg.allow_insecure_http)
                .map(Resolution::Url),
            // A resolver: re-run its command for the concrete URL. If it equals the stored pin's URL,
            // reuse the pinned hash rather than prefetching the (large) artefact again.
            Ref::Resolve { name, command } => match cage {
                Err(NoCage::NotChecked(why)) => {
                    outcomes.push(Upgrade::NotChecked {
                        url: key,
                        why: why.clone(),
                    });
                    continue;
                }
                Err(NoCage::Failed(why)) => Err(io::Error::other(format!(
                    "cannot prepare the sandbox its resolve command runs in: {}",
                    crate::diag::one_line(why)
                ))),
                Ok(cage) => match super::resolve::resolve_url(
                    cage,
                    name,
                    command,
                    kind.url_validator(),
                    cfg.allow_insecure_http,
                    kind.artefact(),
                ) {
                    Ok(url) => match &previous {
                        Some(pin) if pin.url == url => {
                            Ok(Resolution::Hashed(url, pin.hash.clone()))
                        }
                        _ if !mode.applies() => Ok(Resolution::Url(url)),
                        _ => prefetch_hash(nix, layout, &url, true, None)
                            .map(|h| Resolution::Hashed(url, h)),
                    },
                    Err(e) => Err(e),
                },
            },
        };
        match resolved {
            Ok(Resolution::Url(source)) => outcomes.push(match &previous {
                Some(pin) if pin.url == source => Upgrade::Unverified { url: key },
                Some(pin) => Upgrade::Moved {
                    url: key,
                    from: pin.url.clone(),
                    to: source,
                },
                None => Upgrade::Unpinned { url: key, source },
            }),
            Ok(Resolution::Hashed(url, hash)) => {
                let outcome = match &previous {
                    Some(pin) if pin.hash == hash => Upgrade::Unchanged {
                        url: key.clone(),
                        hash: hash.clone(),
                    },
                    Some(pin) => Upgrade::Rolled {
                        url: key.clone(),
                        from: pin.hash.clone(),
                        to: hash.clone(),
                    },
                    None => Upgrade::Pinned {
                        url: key.clone(),
                        hash: hash.clone(),
                    },
                };
                resolved_pins.insert(key, Pin { hash, url });
                outcomes.push(outcome);
            }
            Err(e) => outcomes.push(Upgrade::Failed {
                url: key,
                error: e.to_string(),
            }),
        }
    }

    if !mode.applies() {
        return Ok(outcomes);
    }
    // Under the lock's writer guard: the compare and swap below holds against a writer that has
    // finished, and the guard against one that would write between this re-read and the write.
    let _writing = crate::store::hold_lock_for_write(
        layout,
        &lock_path(layout, project_id, &lock_file),
        &crate::store::waiting_for_writer("the package lock"),
    )?;
    let mut disk = read_pins(layout, project_id, &lock_file)?;
    let before = disk.clone();
    let kept = crate::store::prune_unchanged(&mut disk, pruned);
    outcomes.retain(|o| !matches!(o, Upgrade::Pruned { url } if kept.contains(url)));
    // A resolution that just happened is the freshest statement about its key there is, so it lands
    // over whatever the entry currently holds. Every key this roll decided nothing about — one whose
    // resolution failed, one another process pinned meanwhile — is left exactly as found.
    disk.extend(resolved_pins);
    // A roll that changed nothing leaves the file, and its modification time, as they were.
    if disk != before {
        write_pins(layout, project_id, &lock_file, &disk)?;
    }
    Ok(outcomes)
}

/// `sbx upgrade <backend>`: roll a project's declared packages forward. Builds the resolver sandbox
/// only when a `<backend>:resolve` package is actually declared, so a locator-only project keeps the
/// cheap path (no base-userland build), then delegates to [`upgrade`].
///
/// When the sandbox is needed but cannot be built, the reason is handed to [`upgrade`] rather than
/// short-circuiting: the resolver references are then reported as failed, which is the fail-closed
/// reading. Skipping them would leave a project looking rolled while its resolvers stood still.
pub(crate) fn upgrade_project(
    kind: &dyn Kind,
    nix: &Path,
    layout: &Layout,
    project: &Path,
    cfg: &crate::config::Resolved,
    only: Option<&str>,
    mode: super::RollMode,
) -> io::Result<Vec<Upgrade>> {
    // A dry run writes no lock and seeds no store, and building the cage would do either where
    // none is yet: resolving the project's channels pins one, and a project never launched gets its
    // store filled. The resolver references are then reported with that reason.
    let unchecked = (!mode.applies())
        .then(|| {
            if super::launch::would_seed_project_store(layout, project) {
                return Some(
                    "its resolve command's cage would first seed this project's store".to_string(),
                );
            }
            super::launch::first_channel_pin(layout, project, cfg, None)
                .map(|channel| format!("its resolve command's cage would first pin {channel} here"))
        })
        .flatten();
    let held = match unchecked {
        Some(why) => Err(NoCage::NotChecked(why)),
        None if has_resolve_ref(kind, cfg, only) => {
            super::resolve::UpgradeCage::build(nix, layout, project, cfg, mode)
                .map_err(|e| NoCage::Failed(e.to_string()))
        }
        None => Err(NoCage::Failed(
            "none was built, as no resolve command is declared".to_string(),
        )),
    };
    let cage = held.as_ref().map(super::resolve::UpgradeCage::as_cage);
    upgrade(
        kind,
        nix,
        layout,
        project,
        cfg,
        cage.as_ref().map_err(|why| *why),
        only,
        mode,
    )
}

#[cfg(test)]
mod tests {

    /// Every backend's `fetchurl` names its download as the prefetch that pinned it did, and this
    /// reads the four rather than trusting them to agree.
    ///
    /// `fetchurl` derives a store-path name from the URL's last segment when it is not given one,
    /// and a store-path name may not carry a `%`. The URL validators accept percent-encoding
    /// explicitly (`is_injection_free_url` lists `%` among its permitted characters), so such a URL
    /// pins correctly and then fails to build on **every** launch, which is the worst shape a
    /// failure can take: the pin is written, the lock looks healthy, and nothing works.
    ///
    /// Any other legal name builds, and downloads the file a second time: the store path is made
    /// from the name as well as the hash, so nix does not see that it already holds it.
    #[test]
    fn every_prebuilt_backend_names_the_download_as_its_prefetch_did() {
        for (backend, source) in [
            ("binary", include_str!("binary.rs")),
            ("tarball", include_str!("tarball.rs")),
            ("deb", include_str!("deb.rs")),
            ("appimage", include_str!("appimage.rs")),
        ] {
            let production = crate::testutil::production_half(source);
            let fetches: Vec<&str> = production
                .match_indices("pkgs.fetchurl {")
                .map(|(at, _)| {
                    let rest = &production[at..];
                    &rest[..rest.find('}').map_or(rest.len(), |e| e + 1)]
                })
                .collect();
            assert!(
                !fetches.is_empty(),
                "{backend} builds no `fetchurl` expression, so this guard is reading the wrong \
                 thing rather than passing"
            );
            for fetch in fetches {
                assert!(
                    fetch.contains("name = \"@DOWNLOAD@\";"),
                    "{backend} does not name its download `@DOWNLOAD@`: {fetch}"
                );
            }
            assert!(
                production.contains(".replace(\"@DOWNLOAD@\", &prebuilt::prefetch_name(url))"),
                "{backend} does not fill `@DOWNLOAD@` with the name of its prefetch"
            );
        }
    }

    /// A collection holds the project's store lock exclusive while it provisions what it keeps, and
    /// a package it finds unpinned is minted and pinned there: the pin's write does not wait on
    /// that hold, which is the collection's own and would never be let go.
    #[test]
    fn a_mint_under_the_projects_own_exclusive_hold_does_not_wait_on_it() {
        let tmp = TmpDir::new();
        let data = tmp.path().to_path_buf();
        let id = "0123456789abcdef";
        std::fs::create_dir_all(data.join("projects").join(id)).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let layout = Layout::under(&data);
            let _collecting =
                crate::sandbox::projectstore::lock_project_store(&layout, id, &|_| {}).unwrap();
            let pin = pin_or_mint(&layout, id, "deb-packages.lock", "deb:demo", || {
                Ok(("https://mirror.test/demo.deb".into(), "sha256-1".into()))
            });
            done.send(pin.is_ok()).unwrap();
        });
        assert_eq!(
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .ok(),
            Some(true),
            "the pin waited on the collection's own hold of the store lock"
        );
    }

    /// Two cold launches of one project that need the same unpinned package mint it once: the
    /// second waits on the key's own lock, reads the pin the first wrote, and never runs its mint.
    #[test]
    fn two_cold_launches_mint_one_package_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = TmpDir::new();
        let minted = std::sync::Arc::new(AtomicUsize::new(0));
        let launch = |n: usize| {
            let data = tmp.path().to_path_buf();
            let minted = std::sync::Arc::clone(&minted);
            std::thread::spawn(move || {
                pin_or_mint(
                    &Layout::under(&data),
                    "p1",
                    "deb-packages.lock",
                    "deb:demo",
                    || {
                        minted.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(300));
                        Ok((
                            format!("https://mirror{n}.test/demo.deb"),
                            format!("sha256-{n}"),
                        ))
                    },
                )
                .expect("the pin")
            })
        };
        let (a, b) = (launch(1), launch(2));
        let (a, b) = (a.join().unwrap(), b.join().unwrap());
        assert_eq!(minted.load(Ordering::SeqCst), 1, "one download, not two");
        assert_eq!(a, b, "both launches build the one pin");
        assert_eq!(
            pins(&Layout::under(tmp.path()), "p1", "deb-packages.lock")["deb:demo"].hash,
            a.1
        );
    }

    /// A pin that an upgrade wrote for the same package while a first launch minted its own stays,
    /// and is the one the launch builds.
    #[test]
    fn a_first_launch_keeps_the_pin_an_upgrade_wrote_meanwhile() {
        let tmp = TmpDir::new();
        let layout = Layout::under(tmp.path());
        let file = "deb-packages.lock";
        let newer = Pin {
            hash: "sha256-newer".to_string(),
            url: "https://e/demo_2.0_amd64.deb".to_string(),
        };
        let built = pin_or_mint(&layout, "p1", file, "deb:demo", || {
            let rolled = BTreeMap::from([("deb:demo".to_string(), newer.clone())]);
            write_pins(&layout, "p1", file, &rolled)?;
            Ok((
                "https://e/demo_1.0_amd64.deb".to_string(),
                "sha256-older".to_string(),
            ))
        })
        .expect("the pin");
        assert_eq!(built, (newer.url.clone(), newer.hash.clone()));
        assert_eq!(pins(&layout, "p1", file)["deb:demo"].hash, newer.hash);
    }

    /// The offline invariant, stated by `provision_resolve`'s docstring: on a warm launch the
    /// pinned `(url, hash)` is reused and the mint — the resolve command, the release query, the
    /// prefetch — is **not run**. A regression here would put a network call on every launch of an
    /// already-pinned package.
    #[test]
    fn a_warm_pin_is_reused_without_running_the_mint() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let mut lock = BTreeMap::new();
        lock.insert(
            "deb:demo".to_string(),
            Pin {
                hash: "sha256-AAAA".to_string(),
                url: "https://e/demo_1.0_amd64.deb".to_string(),
            },
        );
        let ran = AtomicBool::new(false);
        let ((url, hash), minted) = super::pinned_or_mint(&mut lock, "deb:demo", || {
            ran.store(true, Ordering::SeqCst);
            Ok(("https://e/other.deb".to_string(), "sha256-BBBB".to_string()))
        })
        .expect("a warm pin resolves");
        assert!(!ran.load(Ordering::SeqCst), "the mint ran on a warm pin");
        assert_eq!(url, "https://e/demo_1.0_amd64.deb");
        assert_eq!(hash, "sha256-AAAA");
        // Nothing was minted, so the caller must not rewrite the lock.
        assert!(!minted);
        assert_eq!(lock.len(), 1);
    }

    /// A project's lock is read by every app launched in it, and two apps may give one package name
    /// to two resolve commands: each holds its own pin, so neither builds what the other's command
    /// resolved. Apps that share a command share its pin, which is one download for both.
    #[test]
    fn a_package_name_two_apps_resolve_differently_holds_a_pin_for_each() {
        let command = |url: &str| vec!["echo".to_string(), url.to_string()];
        let (one, two) = (command("https://e/1.tar.gz"), command("https://e/2.tar.gz"));
        let app = |command: &[String]| {
            let backend = crate::config::Backend::TarballResolve {
                command: command.to_vec(),
            };
            crate::testutil::app_with(vec![pkg("tool", backend, true)])
        };
        let cfg = resolved(
            vec![],
            vec![
                ("alpha", app(&one)),
                ("beta", app(&two)),
                ("gamma", app(&one)),
            ],
        );
        let keys = |only: Option<&str>| -> Vec<String> {
            let declared = declared(&Tarball, &cfg, only);
            declared.trusted.iter().map(Ref::key).collect()
        };
        let (first, second) = (resolve_key("tool", &one), resolve_key("tool", &two));
        assert_ne!(first, second);
        assert_eq!(keys(None), [first.clone(), second.clone()]);
        assert_eq!(keys(Some("beta")), std::slice::from_ref(&second));
        assert_eq!(
            declared(&Tarball, &cfg, None).all,
            [first.clone(), second].into(),
            "neither app's pin is pruned by the other's"
        );

        // Only the first command's pin is in the lock. The engine does not exist, so a build that
        // is asked for fails: a pin that is found is one sbx tries to build.
        let (data, project) = (TmpDir::new(), TmpDir::new());
        let layout = Layout::under(data.path());
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let pin = Pin {
            hash: RECORDED_HASH.to_string(),
            url: "https://e/1.tar.gz".to_string(),
        };
        write_pins(&layout, &id, &lock_file(&Tarball), &[(first, pin)].into()).unwrap();
        let missing = Path::new("/nonexistent/engine");
        let ctx = Ctx {
            nix: missing,
            layout: &layout,
            project: project.path(),
            app: None,
            nixpkgs: "github:NixOS/nixpkgs/0000000000000000000000000000000000000000",
            allow_insecure_http: false,
        };
        let decor = decor_of(&[], "tool");
        let kept = |command: &[String]| {
            provision_resolve_pinned(&Tarball, &ctx, "tool", command, &decor).map(|built| {
                assert!(built.is_none(), "nothing can be built without an engine");
            })
        };
        assert!(kept(&one).is_err(), "its own pin is found and built");
        assert!(kept(&two).is_ok(), "the other command's pin is not taken");

        let cage = crate::sandbox::resolve::ResolveCage {
            bwrap: Path::new("/nonexistent/bwrap"),
            store_src: data.path().to_path_buf(),
            shell_bin: missing,
            ca_bundle: missing,
            bins: Vec::new(),
            limits: &cfg.limits,
            slug: "probe",
        };
        let launched = |command: &[String]| {
            provision_resolve(&Tarball, &ctx, "tool", command, &cage, &decor)
                .expect_err("neither engine exists")
                .to_string()
        };
        let resolving = "resolve command";
        assert!(
            !launched(&one).contains(resolving),
            "a pinned package runs no command: {}",
            launched(&one)
        );
        assert!(
            launched(&two).contains(resolving),
            "a package with no pin of its own runs its command: {}",
            launched(&two)
        );
    }

    /// A resolver's key changes with the name, with the command, and with where one argument of it
    /// ends; it is shown by the name alone. Any other key is shown whole, a `#` in a URL included.
    #[test]
    fn a_resolver_key_names_the_package_and_its_command() {
        let key = |name: &str, argv: &[&str]| {
            resolve_key(
                name,
                &argv.iter().map(|arg| arg.to_string()).collect::<Vec<_>>(),
            )
        };
        let here = key("tool", &["ab", "c"]);
        assert_eq!(here, key("tool", &["ab", "c"]));
        for other in [
            key("tools", &["ab", "c"]),
            key("tool", &["ab", "d"]),
            key("tool", &["a", "bc"]),
            key("tool", &["abc"]),
            key("tool", &[]),
        ] {
            assert_ne!(here, other);
        }
        assert_eq!(shown_key(&here), "resolve:tool");
        for whole in ["resolve:tool", "github:o/r", "https://e/a.tar.gz#frag"] {
            assert_eq!(shown_key(whole), whole);
        }
    }

    /// The other half: a cold key runs the mint exactly once, records it, and reports that the lock
    /// is now worth writing back.
    #[test]
    fn a_cold_pin_mints_once_and_records_it() {
        let mut lock: BTreeMap<String, Pin> = BTreeMap::new();
        let mut calls = 0usize;
        let ((url, hash), minted) = super::pinned_or_mint(&mut lock, "deb:demo", || {
            calls += 1;
            Ok(("https://e/demo.deb".to_string(), "sha256-CCCC".to_string()))
        })
        .expect("a cold pin mints");
        assert_eq!(calls, 1);
        assert!(minted);
        assert_eq!(url, "https://e/demo.deb");
        assert_eq!(hash, "sha256-CCCC");
        assert_eq!(lock["deb:demo"].url, "https://e/demo.deb");
        assert_eq!(lock["deb:demo"].hash, "sha256-CCCC");
    }

    /// Minting is the slow part — a download and a hash, or a resolve command in a cage — so a
    /// concurrent cold provision of the same project has a wide window to pin a *different*
    /// package while this one works. That pin is kept: writing back what the lock held before the
    /// mint would drop it, and the package would be resolved and pinned again on the next launch,
    /// a second trust-on-first-use and a network round-trip on a path documented as offline.
    #[test]
    fn a_pin_written_after_a_slow_mint_keeps_one_a_concurrent_launch_recorded() {
        let tmp = TmpDir::new();
        let layout = crate::store::Layout::under(tmp.path());
        let (id, lock_file) = ("proj", "prebuilt.lock");
        let of = |name: &str| (format!("https://e/{name}.deb"), format!("sha256-{name}"));
        let answered = pin_or_mint(&layout, id, lock_file, "deb:demo", || {
            // What the other launch does while this one's mint is running.
            let (url, hash) = of("other");
            let theirs = BTreeMap::from([("deb:other".to_string(), Pin { url, hash })]);
            write_pins(&layout, id, lock_file, &theirs)?;
            Ok(of("demo"))
        })
        .expect("this launch's package is pinned");
        assert_eq!(answered, of("demo"));
        let back = pins(&layout, id, lock_file);
        assert_eq!(back.len(), 2);
        for name in ["demo", "other"] {
            let pin = &back[&format!("deb:{name}")];
            assert_eq!((pin.url.clone(), pin.hash.clone()), of(name));
        }
    }
    use super::super::appimage::AppImage;
    use super::super::binary::Binary;
    use super::super::deb::Deb;
    use super::super::tarball::Tarball;
    use super::*;
    use crate::testutil::{TmpDir, resolved};

    /// What a roll is given when no resolve command is declared.
    static NO_CAGE: NoCage = NoCage::Failed(String::new());

    /// A backend that records what [`upgrade`] asked of it and answers with a canned pin, so the
    /// generic roll can be exercised without a nix engine or a network. It borrows `tarball:`'s
    /// config shape (the plainest of the three) and nothing else.
    #[derive(Default)]
    struct Recording {
        fresh: std::cell::Cell<Option<bool>>,
        /// Run once, inside the first source resolution, standing in for whatever another process
        /// writes to the lock during the network work a roll does.
        meanwhile: std::cell::Cell<Option<Box<dyn FnOnce()>>>,
        /// How many resolutions hashed an artefact, which in a real backend is a download.
        hashed: std::cell::Cell<usize>,
    }

    const RECORDED_HASH: &str = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=";

    impl Kind for Recording {
        fn name(&self) -> &'static str {
            "recording"
        }
        fn artefact(&self) -> &'static str {
            "`.tar.gz`"
        }
        fn url_validator(&self) -> fn(&str, bool) -> bool {
            crate::config::is_valid_tarball_url
        }
        fn resolve_source(
            &self,
            _nix: &Path,
            _layout: &Layout,
            locator: &str,
            _system: &str,
            fresh: bool,
            _allow_insecure_http: bool,
        ) -> io::Result<(String, String)> {
            self.fresh.set(Some(fresh));
            self.hashed.set(self.hashed.get() + 1);
            if let Some(meanwhile) = self.meanwhile.take() {
                meanwhile();
            }
            Ok((locator.to_string(), RECORDED_HASH.to_string()))
        }
        fn resolve_url(
            &self,
            _nix: &Path,
            _layout: &Layout,
            locator: &str,
            _system: &str,
            fresh: bool,
            _allow_insecure_http: bool,
        ) -> io::Result<String> {
            self.fresh.set(Some(fresh));
            Ok(locator.to_string())
        }
        fn derivation_expr(
            &self,
            _nixpkgs: &str,
            _system: &str,
            _name: &str,
            _url: &str,
            _hash: &str,
            _decor: &Decor<'_>,
        ) -> String {
            unreachable!("upgrade never builds a derivation")
        }
        /// Reads a config exactly as `tarball:` does, so the three lists derived from it are the real
        /// ones — the fake diverges from a production backend only where a test needs it to.
        fn form(&self, package: &crate::config::Package) -> Option<Form> {
            Tarball.form(package)
        }
    }

    #[test]
    fn a_roll_resolves_past_the_fetch_cache_and_records_the_pin() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let kind = Recording::default();
        let url = "https://example.com/demo-app.tar.gz";
        let cfg = resolved(
            vec![crate::config::Package {
                name: "demo-app".to_string(),
                backend: crate::config::Backend::Tarball(url.to_string()),
                state: crate::trust::TrustState::Trusted,
                libs: Vec::new(),
                main: String::new(),
            }],
            vec![],
        );

        let outcomes = upgrade(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&NO_CAGE),
            None,
            crate::sandbox::RollMode::Apply,
        )
        .expect("the roll writes its lock");

        // `fresh` is what separates an upgrade from a re-read: without it a backend's source query
        // answers from nix's metadata cache and a no-op `sbx upgrade` stops seeing new releases.
        // Nothing else fails when it flips, which is why it is asserted here rather than trusted.
        assert_eq!(
            kind.fresh.get(),
            Some(true),
            "an upgrade must resolve past the fetch cache"
        );
        assert!(
            matches!(outcomes.as_slice(), [Upgrade::Pinned { url: u, hash }]
                     if u == url && hash == RECORDED_HASH),
            "a first roll pins the declared locator"
        );

        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let lock = pins(&layout, &id, &lock_file(&kind));
        assert_eq!(
            lock.get(url).map(|p| p.hash.as_str()),
            Some(RECORDED_HASH),
            "the pin reached the lock the backend's name spells"
        );
    }

    /// Every resolution in a roll is a network round-trip — a release query, a resolve command in a
    /// cage, a whole artefact prefetch — so a cold launch of the same project has a wide window in
    /// which to mint a pin of its own. Writing the snapshot read before that work back over the
    /// lock would drop the launch's pin, and the package would then re-resolve and re-pin on the
    /// next launch: a second trust-on-first-use, and a network round-trip on a path documented as
    /// offline. What the roll writes is what it decided, applied to the lock as it stands when it
    /// finishes.
    #[test]
    fn a_roll_keeps_a_pin_recorded_while_it_was_resolving() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let lock_name = lock_file(&Recording::default());
        let url = "https://example.com/demo-app.tar.gz";
        let gone = "https://example.com/gone.tar.gz";
        let newest = vec!["print-the-newest-url".to_string()];
        let other = resolve_key("other-app", &newest);
        let cfg = resolved(
            vec![
                pkg(
                    "demo-app",
                    crate::config::Backend::Tarball(url.to_string()),
                    true,
                ),
                pkg(
                    "other-app",
                    crate::config::Backend::TarballResolve { command: newest },
                    true,
                ),
            ],
            vec![],
        );

        // An entry nothing declares any more, and nothing touches while the roll runs; and one the
        // roll reads as stale too, which a launch with a newer reading of the config pins again
        // while the roll runs.
        let repinned = "https://example.com/repinned.tar.gz";
        let stale = BTreeMap::from([
            (
                gone.to_string(),
                Pin {
                    hash: RECORDED_HASH.to_string(),
                    url: gone.to_string(),
                },
            ),
            (
                repinned.to_string(),
                Pin {
                    hash: RECORDED_HASH.to_string(),
                    url: repinned.to_string(),
                },
            ),
        ]);
        write_pins(&layout, &id, &lock_name, &stale).unwrap();

        // A cold launch of the same project mints `other-app`'s pin while this roll is off resolving
        // `demo-app`, and records it the way `provision_pinned` does: additively, against the lock as
        // it stands at that moment.
        let kind = Recording::default();
        let concurrent = {
            let layout = layout.clone();
            let id = id.clone();
            let lock_name = lock_name.clone();
            let other = other.clone();
            move || {
                let mut disk = pins(&layout, &id, &lock_name);
                disk.insert(
                    other,
                    Pin {
                        hash: "sha256-OOOO".to_string(),
                        url: "https://example.com/other-app.tar.gz".to_string(),
                    },
                );
                disk.insert(
                    repinned.to_string(),
                    Pin {
                        hash: "sha256-RRRR".to_string(),
                        url: repinned.to_string(),
                    },
                );
                write_pins(&layout, &id, &lock_name, &disk).unwrap();
            }
        };
        kind.meanwhile.set(Some(Box::new(concurrent)));

        let outcomes = upgrade(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&NO_CAGE),
            None,
            crate::sandbox::RollMode::Apply,
        )
        .expect("the roll reconciles its lock");

        // No sandbox on this host, so the resolver could not be re-run: the roll decided nothing
        // about that key, which is what leaves the launch's pin the only statement about it.
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, Upgrade::Failed { url, .. } if *url == other)),
            "the resolver reference must be reported failed"
        );
        let after = pins(&layout, &id, &lock_name);
        assert_eq!(
            after.get(url).map(|p| p.hash.as_str()),
            Some(RECORDED_HASH),
            "the roll records the pin it resolved"
        );
        assert_eq!(
            after.get(&other).map(|p| p.hash.as_str()),
            Some("sha256-OOOO"),
            "the concurrent launch's pin survives — writing the pre-network snapshot would drop it"
        );
        assert!(
            !after.contains_key(gone),
            "an entry no longer declared, and unchanged since the snapshot, is still pruned"
        );
        assert_eq!(
            after.get(repinned).map(|p| p.hash.as_str()),
            Some("sha256-RRRR"),
            "an entry a launch pinned again while the roll resolved is kept"
        );
        let pruned: Vec<&str> = outcomes
            .iter()
            .filter_map(|o| match o {
                Upgrade::Pruned { url } => Some(url.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            pruned,
            vec![gone],
            "only the entry the roll removed is reported pruned"
        );
    }

    #[test]
    fn a_roll_that_changes_nothing_leaves_the_lock_untouched() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let lock_name = lock_file(&Recording::default());
        let url = "https://example.com/demo-app.tar.gz";
        let cfg = resolved(
            vec![pkg(
                "demo-app",
                crate::config::Backend::Tarball(url.to_string()),
                true,
            )],
            vec![],
        );
        let pinned = BTreeMap::from([(
            url.to_string(),
            Pin {
                hash: RECORDED_HASH.to_string(),
                url: url.to_string(),
            },
        )]);
        write_pins(&layout, &id, &lock_name, &pinned).unwrap();
        let path = lock_path(&layout, &id, &lock_name);
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(old))
            .expect("age the lock");

        let outcomes = upgrade(
            &Recording::default(),
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&NO_CAGE),
            None,
            crate::sandbox::RollMode::Apply,
        )
        .expect("the roll runs");
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, Upgrade::Unchanged { .. })),
            "nothing moved"
        );
        assert_eq!(
            std::fs::metadata(&path).and_then(|m| m.modified()).ok(),
            Some(old),
            "a roll that changed nothing does not rewrite the lock"
        );
    }

    #[test]
    fn a_lock_that_cannot_be_read_stops_a_writer_rather_than_reading_as_empty() {
        // Read as empty, every package would be pinned again from the network, over the hashes the
        // first fetch recorded.
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let lock_name = lock_file(&Recording::default());
        // A file this process may not read, which a rename can still replace: a directory would
        // fail the final write on its own and prove nothing about the read.
        let path = lock_path(&layout, &id, &lock_name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("lock dir");
        std::fs::write(&path, b"").expect("the lock");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
                .expect("make it unreadable");
        }
        if std::fs::read(&path).is_ok() {
            skip_incapable!("running as root, which reads a mode-000 file");
            return;
        }
        assert!(read_pins(&layout, &id, &lock_name).is_err());
        assert!(
            pins(&layout, &id, &lock_name).is_empty(),
            "a display reader still shows none"
        );
        let cfg = resolved(
            vec![pkg(
                "demo-app",
                crate::config::Backend::Tarball("https://example.com/demo-app.tar.gz".to_string()),
                true,
            )],
            vec![],
        );
        assert!(
            upgrade(
                &Recording::default(),
                Path::new("/nonexistent/nix"),
                &layout,
                project.path(),
                &cfg,
                Err(&NO_CAGE),
                None,
                crate::sandbox::RollMode::Apply,
            )
            .is_err(),
            "the roll stops instead of re-pinning"
        );
    }

    #[test]
    fn a_resolver_with_no_sandbox_is_reported_failed_rather_than_left_standing() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let kind = Recording::default();
        let cfg = resolved(
            vec![crate::config::Package {
                name: "demo-app".to_string(),
                backend: crate::config::Backend::TarballResolve {
                    command: vec!["sh".into(), "-c".into(), "echo https://e/a.tar.gz".into()],
                },
                state: crate::trust::TrustState::Trusted,
                libs: Vec::new(),
                main: String::new(),
            }],
            vec![],
        );

        let outcomes = upgrade(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&NO_CAGE),
            None,
            crate::sandbox::RollMode::Apply,
        )
        .expect("the roll still rewrites its lock");

        // A host that cannot sandbox cannot re-run a resolve command. Reporting that as a failure is
        // the fail-closed reading; skipping the reference instead would leave the summary looking
        // rolled while the package stood still at whatever it was last pinned to.
        assert!(
            matches!(outcomes.as_slice(), [Upgrade::Failed { url, .. }]
                     if shown_key(url) == "resolve:demo-app"),
            "a resolver must be reported, not silently skipped: got {} outcome(s)",
            outcomes.len()
        );
        assert_eq!(
            kind.fresh.get(),
            None,
            "a resolver never reaches the locator resolver"
        );
    }

    /// One package of every prebuilt form, declared in an order that matches neither walk, so a test
    /// reading the walks back cannot pass by echoing the declaration order.
    fn one_of_each_form() -> Vec<crate::config::Package> {
        use crate::config::Backend;
        let command = || vec!["print-the-newest-url".to_string()];
        [
            (
                "one",
                Backend::Tarball("https://example.com/x.tar.gz".into()),
            ),
            ("two", Backend::Deb("https://example.com/x.deb".into())),
            (
                "three",
                Backend::AppImage("https://example.com/x.AppImage".into()),
            ),
            ("four", Backend::AppImageResolve { command: command() }),
            ("five", Backend::TarballResolve { command: command() }),
            ("six", Backend::DebResolve { command: command() }),
            ("seven", Backend::Binary("https://example.com/x".into())),
            ("eight", Backend::BinaryResolve { command: command() }),
        ]
        .into_iter()
        .map(|(name, backend)| pkg(name, backend, true))
        .collect()
    }

    fn pkg(name: &str, backend: crate::config::Backend, trusted: bool) -> crate::config::Package {
        crate::config::Package {
            name: name.into(),
            backend,
            state: if trusted {
                crate::trust::TrustState::Trusted
            } else {
                crate::trust::TrustState::Untrusted
            },
            libs: Vec::new(),
            main: String::new(),
        }
    }

    /// A dry run asks each source for its URL and stops there: nothing is hashed, so nothing is
    /// downloaded, and the lock keeps every entry, the one a real roll would prune included. What it
    /// can say is said per entry: a URL that moved, one that did not, one never pinned.
    #[test]
    fn a_dry_run_downloads_nothing_and_writes_no_lock() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let kind = Recording::default();
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let lock_name = lock_file(&kind);
        let same = "https://example.com/same.tar.gz";
        let moved = "https://example.com/moved.tar.gz";
        let unpinned = "https://example.com/unpinned.tar.gz";
        let gone = "https://example.com/gone.tar.gz";
        let tarball = |url: &str| crate::config::Backend::Tarball(url.to_string());
        let cfg = resolved(
            vec![
                pkg("same-app", tarball(same), true),
                pkg("moved-app", tarball(moved), true),
                pkg("new-app", tarball(unpinned), true),
            ],
            vec![],
        );
        let pin = |url: &str| Pin {
            hash: RECORDED_HASH.to_string(),
            url: url.to_string(),
        };
        let seeded = BTreeMap::from([
            (same.to_string(), pin(same)),
            (
                moved.to_string(),
                pin("https://example.com/v1/moved.tar.gz"),
            ),
            (gone.to_string(), pin(gone)),
        ]);
        write_pins(&layout, &id, &lock_name, &seeded).unwrap();

        let outcomes = upgrade(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&NO_CAGE),
            None,
            crate::sandbox::RollMode::DryRun,
        )
        .expect("a dry run reports");

        assert_eq!(
            kind.hashed.get(),
            0,
            "a dry run hashes, so downloads, nothing"
        );
        assert_eq!(
            kind.fresh.get(),
            Some(true),
            "it asks past the fetch cache, as the roll does"
        );
        assert!(
            pins(&layout, &id, &lock_name) == seeded,
            "the lock is left as it was"
        );
        let said = |want: &dyn Fn(&Upgrade) -> bool| outcomes.iter().any(want);
        assert!(said(
            &|o| matches!(o, Upgrade::Unverified { url } if url == same)
        ));
        assert!(said(&|o| matches!(o, Upgrade::Moved { url, from, to }
            if url == moved && from == "https://example.com/v1/moved.tar.gz" && to == moved)));
        assert!(said(&|o| matches!(o, Upgrade::Unpinned { url, source }
            if url == unpinned && source == unpinned)));
        assert!(said(
            &|o| matches!(o, Upgrade::Pruned { url } if url == gone)
        ));
    }

    /// A dry run that could not build the resolvers' cage without first pinning a lock reports each
    /// resolver as not checked — not as failed, since the roll would pin and run — and still writes
    /// nothing.
    #[test]
    fn a_dry_run_names_a_resolver_it_could_not_ask_without_failing() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let kind = Recording::default();
        let cfg = resolved(
            vec![pkg(
                "demo-app",
                crate::config::Backend::TarballResolve {
                    command: vec!["print-the-newest-url".to_string()],
                },
                true,
            )],
            vec![],
        );
        let why = "its resolve command's cage would first pin its base channel here";
        let unbuilt = NoCage::NotChecked(why.to_string());
        let outcomes = upgrade(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            Err(&unbuilt),
            None,
            crate::sandbox::RollMode::DryRun,
        )
        .expect("a dry run reports");
        assert!(
            matches!(outcomes.as_slice(), [Upgrade::NotChecked { url, why: w }]
                if shown_key(url) == "resolve:demo-app" && w == why),
            "the resolver is named as not checked, and nothing is failed"
        );
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        assert!(pins(&layout, &id, &lock_file(&kind)).is_empty());
    }

    /// A dry run from a project no cage has used builds no resolver cage there: building one would
    /// create the project's runtime tree and fill its store, which is a launch's work. The resolver
    /// is named as not checked and the project's tree is never created. The nix path does not exist,
    /// so a cage the run tried to build would fail rather than report.
    #[test]
    fn a_dry_run_seeds_no_store_for_a_project_never_launched() {
        let data = TmpDir::new();
        let project = TmpDir::new();
        let layout = Layout::under(data.path());
        let kind = Recording::default();
        let cfg = resolved(
            vec![pkg(
                "demo-app",
                crate::config::Backend::TarballResolve {
                    command: vec!["print-the-newest-url".to_string()],
                },
                true,
            )],
            vec![],
        );
        let outcomes = upgrade_project(
            &kind,
            Path::new("/nonexistent/nix"),
            &layout,
            project.path(),
            &cfg,
            None,
            crate::sandbox::RollMode::DryRun,
        )
        .expect("a dry run reports");
        assert!(
            matches!(outcomes.as_slice(), [Upgrade::NotChecked { url, why }]
                if shown_key(url) == "resolve:demo-app"
                    && why.contains("seed this project's store")),
            "the resolver is named as not checked for the store it would seed"
        );
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        assert!(
            !super::super::projectstore::project_dir(&layout, &id).exists(),
            "a dry run creates no project tree"
        );
    }

    /// `--app <name>` narrows the roll set and leaves the prune universe whole.
    ///
    /// The two halves are asserted separately because only one of them fails safe. A narrowed roll
    /// set is a smaller upgrade; a narrowed prune universe is a lock that forgets every pin the
    /// selected app did not declare, which [`upgrade`] would then delete — every other app's
    /// package, silently unpinned, on a command that reads as "only this one".
    ///
    /// The baseline's absence from the narrowed roll set is the second claim: this backend keeps
    /// one lock per project, so advancing a baseline reference under the selector would move a pin
    /// every app reads.
    #[test]
    fn a_selector_narrows_the_roll_set_but_never_the_prune_universe() {
        let mut cfg = crate::testutil::resolved(vec![], vec![]);
        cfg.packages = vec![pkg(
            "base",
            crate::config::Backend::Tarball("https://example.invalid/base.tar.gz".into()),
            true,
        )];
        for (app, url) in [
            ("alpha", "https://example.invalid/alpha.tar.gz"),
            ("beta", "https://example.invalid/beta.tar.gz"),
        ] {
            let mut a = crate::testutil::app_with(vec![]);
            a.packages = vec![pkg(app, crate::config::Backend::Tarball(url.into()), true)];
            cfg.apps.insert(app.into(), a);
        }

        let whole = declared(&Tarball, &cfg, None);
        let keys: Vec<String> = whole.trusted.iter().map(Ref::key).collect();
        assert_eq!(keys.len(), 3, "unnarrowed, every layer rolls: {keys:?}");

        let narrowed = declared(&Tarball, &cfg, Some("alpha"));
        let rolled: Vec<String> = narrowed.trusted.iter().map(Ref::key).collect();
        assert_eq!(
            rolled,
            vec!["https://example.invalid/alpha.tar.gz".to_string()],
            "the roll set is the named app's own layer, baseline included nowhere: {rolled:?}"
        );
        assert_eq!(
            narrowed.all, whole.all,
            "the prune universe is the whole project whatever the selector"
        );

        // A name no app carries selects nothing to roll — and still does not shrink the universe,
        // which is what keeps a typo from unpinning the project.
        let typo = declared(&Tarball, &cfg, Some("nope"));
        assert!(typo.trusted.is_empty(), "a typo rolls nothing");
        assert_eq!(typo.all, whole.all, "a typo prunes nothing either");
    }

    /// The trust filter lives in the two admitted-package lists and nowhere else — [`Kind::lock_key`]
    /// deliberately answers for untrusted packages too. These two tests hold that line from the
    /// admitted side: a package the config withheld must not reach the launcher. They run through
    /// `Tarball`, whose [`Kind::form`] is the same three-line dispatch its two siblings implement.
    #[test]
    fn the_direct_list_keeps_only_trusted_packages_of_that_form() {
        let pkgs = [
            pkg(
                "app",
                crate::config::Backend::Tarball("https://example.com/app.tar.gz".into()),
                true,
            ),
            // a nix package belongs to no prebuilt backend
            pkg(
                "node",
                crate::config::Backend::Nix("nodejs_20".into()),
                true,
            ),
            pkg(
                "evil",
                crate::config::Backend::Tarball("https://example.com/evil.tar.gz".into()),
                false,
            ),
            // the resolve form is not a direct locator
            pkg(
                "rz",
                crate::config::Backend::TarballResolve {
                    command: vec!["print-the-newest-url".into()],
                },
                true,
            ),
        ];
        assert_eq!(
            Tarball.packages(&pkgs),
            vec![(
                "app".to_string(),
                "https://example.com/app.tar.gz".to_string()
            )],
            "only the trusted DIRECT locator, keyed by name; nix, resolve and untrusted excluded"
        );
    }

    #[test]
    fn the_resolver_list_keeps_only_trusted_packages_of_that_form() {
        let command = || vec!["print-the-newest-url".to_string()];
        let pkgs = [
            pkg(
                "keep",
                crate::config::Backend::TarballResolve { command: command() },
                true,
            ),
            pkg(
                "direct",
                crate::config::Backend::Tarball("https://example.com/app.tar.gz".into()),
                true,
            ),
            // withheld here is what keeps an untrusted project's command from ever being executed
            pkg(
                "drop",
                crate::config::Backend::TarballResolve { command: command() },
                false,
            ),
        ];
        assert_eq!(
            Tarball.resolve_packages(&pkgs),
            vec![("keep".to_string(), command())],
            "only the trusted resolver (name, command); the direct form and untrusted excluded"
        );
    }

    /// The two walk orders are what the launcher provisions through, and neither property they carry
    /// is checked by the compiler: a backend missing from an array would simply never be provisioned,
    /// and a reordered array would silently change which of two packages shipping the same binary name
    /// wins on `PATH`. One assertion per array pins both — the set and the sequence.
    #[test]
    fn the_two_walk_orders_cover_every_backend_and_hold_their_path_precedence() {
        let packages = one_of_each_form();
        let walk = |order: [&dyn Kind; 4], resolve: bool| -> Vec<String> {
            order
                .into_iter()
                .flat_map(|kind| {
                    let names = if resolve {
                        kind.resolve_packages(&packages)
                            .into_iter()
                            .map(|(name, _)| name)
                            .collect::<Vec<_>>()
                    } else {
                        kind.packages(&packages)
                            .into_iter()
                            .map(|(name, _)| name)
                            .collect::<Vec<_>>()
                    };
                    names
                        .into_iter()
                        .map(|name| format!("{}:{name}", kind.name()))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        assert_eq!(
            walk(DIRECT_ORDER, false),
            ["deb:two", "appimage:three", "tarball:one", "binary:seven"]
        );
        assert_eq!(
            walk(RESOLVE_ORDER, true),
            ["tarball:five", "deb:six", "appimage:four", "binary:eight"]
        );
    }

    #[test]
    fn is_sri_accepts_prefetch_output_and_rejects_junk() {
        assert!(is_sri(
            "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w="
        ));
        assert!(!is_sri("jBGtMS5l"));
        assert!(!is_sri("sha256-"));
        assert!(!is_sri("md5-abc"));
    }

    #[test]
    fn prefetch_name_sanitizes_an_illegal_store_name_and_keeps_clean_ones() {
        // A percent-encoded space (as a vendor filename like `My%20App.tar.gz` carries) would
        // percent-decode to a space — an illegal store name — so `%` is sanitized to `-`, keeping the
        // prefetch working.
        assert_eq!(
            prefetch_name("https://example.com/x/My%20App.tar.gz"),
            "My-20App.tar.gz"
        );
        // A clean `.deb`/`.AppImage` name is unchanged, so the shared prefetch keeps deb/appimage
        // behavior byte-identical.
        assert_eq!(
            prefetch_name("https://example.com/pool/demo-app_1.2_amd64.deb"),
            "demo-app_1.2_amd64.deb"
        );
        assert_eq!(
            prefetch_name("https://example.com/Demo-App-1.0-x86_64.AppImage"),
            "Demo-App-1.0-x86_64.AppImage"
        );
        // A degenerate URL with no last segment falls back to a fixed safe name.
        assert_eq!(prefetch_name("https://example.com/"), "source");
        // A store name may not begin with a dot, and an over-long segment is cut.
        assert_eq!(prefetch_name("https://example.com/.."), "source");
        assert_eq!(
            prefetch_name("https://example.com/.hidden.deb"),
            "hidden.deb"
        );
        let long = format!("https://example.com/{}.deb", "a".repeat(300));
        assert_eq!(prefetch_name(&long).len(), PREFETCH_NAME_MAX);
    }

    #[test]
    fn fold_prefetch_cause_keeps_the_final_error_line_over_the_retry_warnings() {
        // The shape nix emits for a failed download: several retry `warning:` lines, then one
        // `error:` line carrying the real cause. Only the last is folded into the summary.
        let stderr = "\
warning: unable to download 'https://example.com/app.deb': Could not resolve hostname (6) Could not resolve host: example.com; retrying in 349 ms (attempt 1/5)
warning: unable to download 'https://example.com/app.deb': Could not resolve hostname (6) Could not resolve host: example.com; retrying in 561 ms (attempt 2/5)
error: unable to download 'https://example.com/app.deb': Could not resolve hostname (6) Could not resolve host: example.com
";
        assert_eq!(
            fold_prefetch_cause(stderr),
            "unable to download 'https://example.com/app.deb': Could not resolve hostname (6) Could not resolve host: example.com"
        );
    }

    #[test]
    fn fold_prefetch_cause_falls_back_when_there_is_no_error_line() {
        // No `error:` line: keep the whole stderr, on one line, rather than dropping the cause.
        assert_eq!(
            fold_prefetch_cause("  something went wrong  "),
            "something went wrong"
        );
        // Nothing captured at all → empty, so the caller omits the `: <cause>` suffix.
        assert_eq!(fold_prefetch_cause("   \n  \n"), "");
    }

    #[test]
    fn prefetch_hash_folds_the_cause_when_quiet_and_names_the_step_when_loud() {
        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        // A stand-in for the engine, failing the way nix does: a retry `warning:` ahead of the one
        // `error:` line carrying the cause. Both arms run it, so the framing is the only variable.
        // The loud arm inherits its `stderr`, so these two lines reach the terminal during a run.
        let nix = data.path().join("fake-nix");
        crate::testutil::write_script(
            &nix,
            "echo \"warning: unable to download 'https://example.com/demo-app.tar.gz': \
             retrying (attempt 1/5)\" >&2\n\
             echo \"error: unable to download 'https://example.com/demo-app.tar.gz': \
             HTTP error 404\" >&2\n\
             exit 1",
        );
        let refused = |quiet: bool| {
            crate::testutil::result_past_etxtbsy("the stand-in engine", || {
                let url = "https://example.com/demo-app.tar.gz";
                prefetch_hash(&nix, &layout, url, quiet, None)
            })
            .expect_err("the stand-in engine fails")
            .to_string()
        };

        // An `sbx upgrade` re-resolve captures stderr, so its summary prints the cause in place of
        // the fetch's own multi-line output.
        assert_eq!(
            refused(true),
            "unable to download 'https://example.com/demo-app.tar.gz': HTTP error 404"
        );

        // A first launch has already streamed that output to the terminal, so its error names the
        // step alone rather than repeating what the user just read.
        assert_eq!(refused(false), "nix store prefetch-file failed");
    }

    /// The digest a release publishes for an asset is what its download is held to: read where it
    /// is a SHA-256, refused where it only says to be one, and left out where it is of another kind
    /// or absent.
    #[test]
    fn a_releases_digest_is_read_refused_or_left_out() {
        let hex = "a1".repeat(32);
        let of = |digest: Option<&str>| {
            published_sha256(&ReleaseAsset {
                url: "https://e/demo-app_1.0_amd64.deb".to_string(),
                digest: digest.map(str::to_string),
            })
            .map_err(|e| e.to_string())
        };
        assert_eq!(of(Some(&format!("sha256:{hex}"))), Ok(Some(hex.clone())));
        assert_eq!(of(None), Ok(None));
        assert_eq!(of(Some(&format!("sha512:{hex}{hex}"))), Ok(None));
        for wrong in ["", "a1", &"g1".repeat(32), &format!("{hex}\nsbx: forged")] {
            let why = of(Some(&format!("sha256:{wrong}"))).expect_err(wrong);
            assert!(
                why.contains("not a SHA-256") && !why.contains('\n'),
                "{why}"
            );
        }
    }

    /// A stand-in engine over a release of `owner/repo`: it answers the query for the release with
    /// `kept`, or with `current` when asked past its cache, each the digest of every asset, and
    /// serves an asset whose digest is `served`. What it is asked to fetch is a line of `fetched`.
    fn release_engine(tmp: &TmpDir, kept: &str, current: &str, served: &str) -> PathBuf {
        let dir = tmp.path();
        for (name, digest) in [("kept", kept), ("current", current)] {
            let assets: Vec<_> = ["demo_amd64.deb", "demo-x86_64.AppImage"]
                .map(|asset| {
                    serde_json::json!({
                        "name": asset,
                        "browser_download_url": format!("https://e/{name}/{asset}"),
                        "digest": Some(digest).filter(|digest| !digest.is_empty()),
                    })
                })
                .into();
            let release = serde_json::json!({ "assets": assets }).to_string();
            std::fs::write(dir.join(name), release).unwrap();
        }
        let nix = dir.join("fake-nix");
        let sri = format!("sha256-{}=", "A".repeat(43));
        crate::testutil::write_script(
            &nix,
            &format!(
                "cd {} || exit 1\n\
                 case \"$*\" in\n\
                 *prefetch-file*) ;;\n\
                 *'tarball-ttl 0'*) echo >> asked; exec cat current;;\n\
                 *) echo >> asked; exec cat kept;;\n\
                 esac\n\
                 echo \"$*\" >> fetched\n\
                 if [ -e gone ]; then echo 'error: gone' >&2; exit 1; fi\n\
                 case \"$*\" in\n\
                 *'--expected-hash sha256:{served} '*) ;;\n\
                 *--expected-hash*) echo 'error: hash mismatch' >&2; exit 1;;\n\
                 esac\n\
                 printf '%s' '{{\"hash\":\"{sri}\",\"storePath\":\"/x\"}}'",
                crate::testutil::sh_word(dir)
            ),
        );
        nix
    }

    /// What `kind` resolves a `github:` locator to over `nix`, and how many times it asked for the
    /// release and downloaded an asset.
    fn resolved_release(
        kind: &dyn Kind,
        nix: &Path,
        tmp: &TmpDir,
        fresh: bool,
    ) -> (Result<String, String>, [usize; 2]) {
        let layout = Layout::under(&tmp.join("data"));
        let calls = ["asked", "fetched"].map(|calls| tmp.join(calls));
        let (resolved, calls) = crate::testutil::result_past_etxtbsy("the stand-in engine", || {
            for file in &calls {
                let _ = std::fs::remove_file(file);
            }
            let found =
                kind.resolve_source(nix, &layout, "github:o/r", "x86_64-linux", fresh, false);
            match found {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => Err(e),
                found => {
                    let counted =
                        |file| std::fs::read_to_string(file).map_or(0, |l| l.lines().count());
                    Ok((found, calls.each_ref().map(counted)))
                }
            }
        })
        .expect("the stand-in engine runs");
        let resolved = resolved.map(|(url, _)| url).map_err(|e| e.to_string());
        (resolved, calls)
    }

    /// The download of a release asset is held to the digest the release publishes, whichever
    /// backend names the release. A launch that read the digest in an answer nix kept asks again
    /// before it refuses, and once; an upgrade has asked past the cache already.
    #[test]
    fn a_release_asset_is_held_to_the_digest_its_release_publishes() {
        use crate::sandbox::{appimage::AppImage, deb::Deb};
        let [good, old] = ["a1", "b2"].map(|byte| byte.repeat(32));
        let [says_good, says_old] = [&good, &old].map(|hex| format!("sha256:{hex}"));
        let kinds: [(&dyn Kind, &str); 2] = [
            (&Deb, "demo_amd64.deb"),
            (&AppImage, "demo-x86_64.AppImage"),
        ];
        for (kind, asset) in kinds {
            let of = |kept: &str, current: &str, fresh: bool| {
                let tmp = TmpDir::new();
                let nix = release_engine(&tmp, kept, current, &good);
                resolved_release(kind, &nix, &tmp, fresh)
            };
            let at = |which: &str| Ok(format!("https://e/{which}/{asset}"));
            let (from_kept, from_current) = (at("kept"), at("current"));
            assert_eq!(of(&says_good, &says_good, false), (from_kept, [1, 1]));
            assert_eq!(
                of(&says_good, &says_good, true),
                (from_current.clone(), [1, 1])
            );
            assert_eq!(of(&says_old, &says_good, false), (from_current, [2, 2]));
            let refused = Err("hash mismatch".to_string());
            assert_eq!(of(&says_old, &says_old, true), (refused, [1, 1]));

            // The release still says what it said: there is nothing new to download. Away from an
            // upgrade nix says the cause itself, on the terminal, and the error names the step.
            let step = Err("nix store prefetch-file failed".to_string());
            let tmp = TmpDir::new();
            let nix = release_engine(&tmp, &says_old, &says_old, &good);
            std::fs::copy(tmp.join("kept"), tmp.join("current")).unwrap();
            let again = resolved_release(kind, &nix, &tmp, false);
            assert_eq!(again, (step.clone(), [2, 1]));

            // No digest was read, so no stale one can be what failed.
            let tmp = TmpDir::new();
            let nix = release_engine(&tmp, "", "", &good);
            std::fs::write(tmp.join("gone"), "").unwrap();
            let again = resolved_release(kind, &nix, &tmp, false);
            assert_eq!(again, (step, [1, 1]));
        }
    }

    /// A failed prefetch whose stderr has no `error:` line is reported by that whole stderr, which
    /// nix wrote, so it comes back on one line: none of its lines can pass for one of sbx's.
    #[test]
    fn what_nix_says_of_a_failed_prefetch_is_written_on_one_line() {
        const FORGED: &str = "sbx: note: forged";
        let tmp = TmpDir::new();
        let nix = tmp.join("fake-nix");
        crate::testutil::write_script(
            &nix,
            &format!("echo 'the stand-in names no error line' >&2\necho '{FORGED}' >&2\nexit 1"),
        );
        let message = crate::testutil::result_past_etxtbsy("the stand-in engine", || {
            prefetch_hash(
                &nix,
                &Layout::under(tmp.path()),
                "https://e/d.tar.gz",
                true,
                None,
            )
        })
        .expect_err("the stand-in engine fails")
        .to_string();
        assert!(
            message.contains("the stand-in names no error line")
                && !message.lines().any(|line| line.starts_with(FORGED)),
            "{message:?}"
        );
    }

    /// Each refusal here names a value sbx did not choose, and writes it out: the lock and the
    /// mint guard lie under the data directory the environment places, the hash is what nix
    /// answered, and the asset URL is what a release document names.
    #[test]
    fn the_values_a_prebuilt_refusal_names_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let tmp = TmpDir::new();
        // A data directory named with a line break, and a directory where the lock file goes, so
        // reading the lock fails with something other than its absence.
        let forged = tmp.join(&format!("o\n{FORGED}"));
        let layout = Layout::under(&forged);
        std::fs::create_dir_all(lock_path(&layout, "p1", "deb-packages.lock"))
            .expect("a directory stands where the lock goes");
        // A stand-in engine whose answer carries a hash with a line break in it.
        let nix = tmp.join("fake-nix");
        crate::testutil::write_script(
            &nix,
            r#"printf '%s\n' '{"hash":"sha256-x\nsbx: note: forged","storePath":"/x"}'"#,
        );
        let release = serde_json::json!({
            "assets": [
                { "name": "demo-app_1.0_amd64.deb",
                  "browser_download_url": format!("https://e/demo-app_1.0_amd64.deb\n{FORGED}") }
            ]
        });

        let rows: [(&str, Result<(), String>, &str); 5] = [
            (
                "a lock under a data directory named with a line break",
                read_pins(&layout, "p1", "deb-packages.lock")
                    .map(drop)
                    .map_err(|e| e.to_string()),
                "cannot read the lock",
            ),
            (
                "a hash nix answered with a line break in it",
                crate::testutil::result_past_etxtbsy("the stand-in engine", || {
                    prefetch_hash(
                        &nix,
                        &Layout::under(tmp.path()),
                        "https://e/d.tar.gz",
                        true,
                        None,
                    )
                })
                .map(drop)
                .map_err(|e| e.to_string()),
                "non-SRI hash",
            ),
            (
                "an asset URL a release names with a line break",
                validate_release_asset(&Deb, &release, "o", "r", "x86_64-linux")
                    .map(drop)
                    .map_err(|e| e.to_string()),
                "selected an asset URL",
            ),
            (
                "a mint guard under a data directory named with a line break",
                Err(mint_wait_note(
                    "https://e/d.deb",
                    &forged.join("deb-packages.lock.mint-0"),
                )),
                "waiting for another sbx pinning",
            ),
            (
                "the same guard for a resolver, which is named without its command's digest",
                Err(mint_wait_note(
                    &resolve_key("demo", &["print-url".to_string()]),
                    &forged.join("deb-packages.lock.mint-0"),
                )),
                "waiting for another sbx pinning `resolve:demo`",
            ),
        ];
        let failures: Vec<String> = rows
            .into_iter()
            .filter_map(|(what, result, phrase)| match result {
                Ok(()) => Some(format!("{what}: no refusal")),
                Err(message)
                    if message.contains(phrase)
                        && !message.lines().any(|line| line.starts_with(FORGED)) =>
                {
                    None
                }
                Err(message) => Some(format!("{what}: {message:?}")),
            })
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn launcher_wrap_fills_both_placeholders_and_excludes_apprun() {
        let wrap = launcher_wrap("demo-app", "$out:/lib", "");
        assert!(wrap.contains("$out/bin/demo-app"));
        assert!(wrap.contains("--prefix LD_LIBRARY_PATH : \"$out:/lib\""));
        // AppRun exclusion is what makes one snippet serve both backends.
        assert!(wrap.contains("! -name 'AppRun'"));
        // The app is located by a packed `resources/app.asar` OR, for an asar-less VS Code fork
        // (some ship `resources/app/` as a loose directory), the `resources/app` directory.
        assert!(wrap.contains("resources/app.asar"));
        assert!(wrap.contains("-type d -path '*/resources/app'"));
        assert!(!wrap.contains('@'), "unfilled placeholder in:\n{wrap}");
    }

    #[test]
    fn launcher_wrap_falls_back_to_a_lone_top_level_binary_only_when_there_is_no_bundle() {
        let wrap = launcher_wrap("demo-cli", "/lib", "");
        // The bundle probe still runs FIRST and unchanged: a backend that works today must take the
        // identical path. The fallback lives in the `else` arm, so it is unreachable for a bundle.
        let bundle_probe = wrap.find("resources/app.asar").expect("bundle probe");
        let fallback = wrap.find("cands=").expect("bare-binary fallback");
        assert!(
            bundle_probe < fallback,
            "the bare-binary fallback must come after the bundle probe:\n{wrap}"
        );
        assert!(wrap.contains("if [ -n \"$app\" ]; then"));

        // Same exclusions as the bundle arm — an AppImage root carries `AppRun` beside the real
        // binary, so taking the first of them would wrap the launcher script instead.
        let arm = &wrap[fallback..];
        for excluded in [
            "! -name 'AppRun'",
            "! -name 'chrome-sandbox'",
            "! -name '*.so'",
        ] {
            assert!(arm.contains(excluded), "fallback drops {excluded}:\n{arm}");
        }

        // Exactly one candidate, or the build fails: two executables at the root is an ambiguity,
        // and `sort | head -1` on it is how the wrong program gets wrapped silently.
        assert!(arm.contains("[ \"$count\" -eq 1 ]"));
        assert!(
            !arm.contains("head -1"),
            "the fallback must not pick a first candidate:\n{arm}"
        );
        // Both refusals name the package, so a build log says which one failed and why.
        assert_eq!(wrap.matches("demo-cli: no Electron").count(), 2);
        // The wrapper is named after the `[packages]` key, which is the derivation's mainProgram —
        // so a profile's `cmd` is that key, whatever the vendor called the file inside the archive.
        assert!(wrap.contains("$out/bin/demo-cli"));
    }

    #[test]
    fn launcher_wrap_takes_a_named_bin_before_scanning_the_archive_root() {
        // The shape this pass exists for: a vendor `.deb` unpacking to an FHS tree, whose program is
        // `usr/bin/<name>` beside a CLI and an updater. Nothing sits at the archive root, and three
        // executables sit below it, so the root scan would refuse on both counts — the declared name
        // is what makes the choice unambiguous.
        let wrap = launcher_wrap("demo-app", "/lib", "");
        let bundle = wrap.find("resources/app.asar").expect("bundle probe");
        let named = wrap.find("named=").expect("named-bin probe");
        let root_scan = wrap.find("cands=").expect("root scan");
        assert!(
            bundle < named && named < root_scan,
            "order must be bundle, then named bin, then root scan:\n{wrap}"
        );
        assert!(wrap.contains("-path '*/bin/demo-app'"));
        // The wrapper's own destination is excluded: an archive already unpacking to `bin/<name>`
        // would otherwise have makeWrapper overwrite the binary it is wrapping.
        assert!(
            wrap.contains("! -path \"$out/bin/demo-app\""),
            "the named-bin search must exclude the wrapper's own path:\n{wrap}"
        );
        assert!(wrap.contains("| wc -l)\" -eq 1 ]"));
    }

    #[test]
    fn launcher_wrap_points_every_dlopen_lookup_at_the_build_inputs() {
        // The three paths nothing else resolves: GStreamer elements, GIO modules (glib-networking's
        // TLS backend — no HTTPS without it) and the XDG data dirs holding GSettings schemas. All
        // are looked up by path at runtime, so a package present in `buildInputs` is still invisible
        // unless the wrapper says where it is.
        let wrap = launcher_wrap("demo-app", "/lib", "");
        for (var, expr) in [
            ("GST_PLUGIN_SYSTEM_PATH_1_0", GST_SEARCH_PATH),
            ("GIO_EXTRA_MODULES", GIO_SEARCH_PATH),
            ("XDG_DATA_DIRS", XDG_DATA_SEARCH_PATH),
        ] {
            assert!(
                wrap.contains(&format!("--prefix {var} : ")),
                "{var} missing"
            );
            assert!(wrap.contains(expr), "{var} points nowhere");
        }
        assert!(!wrap.contains('@'), "unfilled placeholder in:\n{wrap}");
    }

    #[test]
    fn the_lib_set_unions_the_builtin_one_with_the_packages_own_and_dedups() {
        // A package's own attributes come after the built-in set, and an attribute named in both
        // lands once: the joined string goes straight into the derivation, so a duplicate would
        // change the expression (hence the store path) for no reason.
        let set = lib_set(&["webkitgtk_4_1".into(), "gtk3".into(), "libsoup_3".into()]);
        let names: Vec<&str> = set.split(' ').collect();
        assert_eq!(names.iter().filter(|n| **n == "gtk3").count(), 1);
        for builtin in ELECTRON_LIBS {
            assert!(names.contains(builtin), "{builtin} missing from {set}");
        }
        assert!(names.ends_with(&["webkitgtk_4_1", "libsoup_3"]));
        // No declaration is the common case, and it must leave the built-in set exactly as it was.
        assert_eq!(lib_set(&[]), ELECTRON_LIBS.join(" "));
    }

    /// Each library is one element of the list, the one it names. A name nix would read as
    /// something else, two numbers or a keyword, is quoted; any other is written as it stands, for
    /// the text is what a build is known by.
    #[test]
    fn a_library_nix_would_not_read_bare_is_quoted() {
        let own = |attr: &str| {
            let set = lib_set(&[attr.to_string()]);
            let built_in = lib_set(&[]);
            set.strip_prefix(&built_in)
                .expect("the built-in set first")
                .to_string()
        };
        for attr in ["webkitgtk_4_1", "gst_all_1.gst-plugins-base", "_a.or-x"] {
            assert_eq!(own(attr), format!(" {attr}"));
        }
        for name in crate::testutil::NAMES_NIX_DOES_NOT_READ_BARE {
            assert_eq!(own(name), format!(" pkgs.\"{name}\""));
            assert_eq!(own(&format!("a.{name}")), format!(" pkgs.a.\"{name}\""));
        }
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping library list parse: no nix-instantiate on this host");
            return;
        };
        for name in crate::testutil::NAMES_NIX_DOES_NOT_READ_BARE {
            let list = format!("pkgs: with pkgs; [ gtk3{} atk ]", own(&format!("a.{name}")));
            let read = crate::testutil::assert_nix_parses(&instantiate, name, &list);
            let read = read.trim_end().replace('"', "");
            let meant = format!("[ (gtk3) ((pkgs).a.{name}) (atk) ]))");
            assert!(read.ends_with(&meant), "{read}");
        }
    }

    /// Run the launcher snippet against a real directory tree and report what it wrapped.
    ///
    /// The assertions above pin the snippet's *text*; this runs it. `makeWrapper` is a shell
    /// function printing its source and destination, and the nix interpolations are filled with
    /// plain paths — everything else (the `find` passes, the counting, the refusals) is the shipped
    /// snippet verbatim, so a layout that breaks here breaks a real build. The function writes its
    /// destination as nixpkgs' does, through a redirection that follows a link, so a program left
    /// where the wrapper goes is lost here as it would be there.
    fn wrap_on(tree: &std::path::Path, files: &[(&str, bool)]) -> Result<String, String> {
        wrap_tree(tree, files, None, "")
    }

    /// [`wrap_on`] for a package that declared `main` — the pass ahead of the three searches.
    fn wrap_on_with_main(
        tree: &std::path::Path,
        files: &[(&str, bool)],
        main: &str,
    ) -> Result<String, String> {
        wrap_tree(tree, files, None, main)
    }

    /// [`wrap_on`] plus one symlink, for the layout whose `bin/<name>` points into the tree.
    fn wrap_on_with_link(
        tree: &std::path::Path,
        files: &[(&str, bool)],
        link: &str,
        target: &str,
    ) -> Result<String, String> {
        wrap_tree(tree, files, Some((link, target)), "")
    }

    fn wrap_tree(
        tree: &std::path::Path,
        files: &[(&str, bool)],
        link: Option<(&str, &str)>,
        main: &str,
    ) -> Result<String, String> {
        use std::os::unix::fs::PermissionsExt;
        for (rel, executable) in files {
            let path = tree.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"#!/bin/sh\n").unwrap();
            let mode = if *executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        if let Some((rel, target)) = link {
            let path = tree.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(target, &path).unwrap();
        }
        let shipped = "#!/bin/sh\n";
        let snippet = launcher_wrap("demo-app", "/lib", main)
            .replace(GST_SEARCH_PATH, "/gst")
            .replace(GIO_SEARCH_PATH, "/gio")
            .replace(XDG_DATA_SEARCH_PATH, "/share");
        // `$out` is `.`, and the snippet runs from the tree. The snippet expands `$out` unquoted,
        // which the store path a build is given makes safe, since it holds no blank and no quote; a
        // fixture root may hold either, and `.` holds neither wherever the tree sits. `find` then
        // names what it finds below `.`, while `readlink -f` names its answer absolutely, so a
        // wrapped `./` is read back as the tree's own path and the expectations name the tree.
        std::fs::create_dir_all(tree).unwrap();
        let script = format!(
            "set -e\nout=.\nmakeWrapper() {{ echo \"WRAPPED $1\"; echo wrapper > \"$2\"; }}\n{snippet}\n"
        );
        // Run under `set -e`, so a step that fails ends the script and shows in its status.
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&script)
            .current_dir(tree)
            .output()
            .expect("bash runs");
        if out.status.success() {
            let wrapped = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let program = tree.join(wrapped.trim_start_matches("WRAPPED "));
            assert_eq!(
                std::fs::read_to_string(&program).unwrap(),
                shipped,
                "the wrapper was written over the program it starts"
            );
            assert_eq!(
                std::fs::read_to_string(tree.join("bin/demo-app")).unwrap(),
                "wrapper\n"
            );
            Ok(wrapped.replace("WRAPPED ./", &format!("WRAPPED {}/", tree.display())))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    #[test]
    fn the_launcher_snippet_resolves_each_real_layout_and_refuses_the_ambiguous_ones() {
        let tmp = crate::testutil::TmpDir::new();

        // (a) Electron bundle: the launcher sits beside `resources/`, and the Chromium helper next
        // to it must not be picked.
        let electron = tmp.join("electron");
        assert_eq!(
            wrap_on(
                &electron,
                &[
                    ("opt/demo/resources/app.asar", false),
                    ("opt/demo/demo-app", true),
                    ("opt/demo/chrome-sandbox", true),
                ]
            ),
            Ok(format!("WRAPPED {}/opt/demo/demo-app", electron.display()))
        );

        // (b) The shape this pass exists for: a vendor `.deb` FHS tree. Nothing at the root and
        // three executables below it, so the root scan alone would refuse — the declared name picks
        // the shell, not the CLI beside it.
        let fhs = tmp.join("fhs");
        assert_eq!(
            wrap_on(
                &fhs,
                &[
                    ("usr/bin/demo-app", true),
                    ("usr/bin/demo-app-cli", true),
                    ("usr/lib/demo/updater", true),
                ]
            ),
            Ok(format!("WRAPPED {}/usr/bin/demo-app", fhs.display()))
        );

        // (c) The plain archive: one executable at the root, which is still what gets wrapped.
        let bare = tmp.join("bare");
        assert_eq!(
            wrap_on(&bare, &[("demo-app", true), ("README", false)]),
            Ok(format!("WRAPPED {}/demo-app", bare.display()))
        );

        // (d) No bundle, no `bin/demo-app`, nothing at the root: refused, and the message names all
        // three shapes it looked for rather than guessing at one of the binaries below.
        let ambiguous = tmp.join("ambiguous");
        let err = wrap_on(
            &ambiguous,
            &[("usr/bin/other", true), ("usr/bin/another", true)],
        )
        .expect_err("an unresolvable tree must fail the build");
        assert!(err.contains("no executable at the archive root"), "{err}");

        // (e) An archive whose own root is an FHS tree, so its program lands on the wrapper's own
        // destination. Wrapping it in place would have makeWrapper overwrite the binary it wraps,
        // so the program is moved aside first and wrapped from there — the destination is freed,
        // not clobbered.
        let collide = tmp.join("collide");
        assert_eq!(
            wrap_on(
                &collide,
                &[("bin/demo-app", true), ("share/man/man1/demo-app.1", false)]
            ),
            Ok(format!("WRAPPED {}/libexec/demo-app", collide.display()))
        );

        // (f) The same shape, but `bin/<name>` is a symlink into the tree: the program it leads to
        // is wrapped where it is, and the link gives its place to the wrapper.
        let linked = tmp.join("linked");
        assert_eq!(
            wrap_on_with_link(
                &linked,
                &[("libexec/demo-app", true)],
                "bin/demo-app",
                "../libexec/demo-app",
            ),
            Ok(format!("WRAPPED {}/libexec/demo-app", linked.display()))
        );

        // (g) `bin` itself is a link to `usr/bin`, so the program found there is the destination
        // under another name. It is set aside at the depth it was at.
        let merged = tmp.join("merged");
        assert_eq!(
            wrap_on_with_link(&merged, &[("usr/bin/demo-app", true)], "bin", "usr/bin"),
            Ok(format!("WRAPPED {}/usr/libexec/demo-app", merged.display()))
        );

        // (h) An Electron bundle with a `bin/<name>` link to its launcher.
        let bundle = tmp.join("bundle");
        assert_eq!(
            wrap_on_with_link(
                &bundle,
                &[
                    ("lib/demo/resources/app.asar", false),
                    ("lib/demo/demo", true)
                ],
                "bin/demo-app",
                "../lib/demo/demo",
            ),
            Ok(format!("WRAPPED {}/lib/demo/demo", bundle.display()))
        );

        // (i) `libexec/<name>` is taken by the archive's own file, which `bin/<name>` may well
        // start: it is left alone, and the program is set aside in `bin`.
        let both = tmp.join("both");
        assert_eq!(
            wrap_on(
                &both,
                &[("bin/demo-app", true), ("libexec/demo-app", false)]
            ),
            Ok(format!("WRAPPED {}/bin/.demo-app-wrapped", both.display()))
        );
        assert_eq!(
            std::fs::read_to_string(both.join("libexec/demo-app")).unwrap(),
            "#!/bin/sh\n"
        );
    }

    /// The pass a package opts into when the three searches cannot answer.
    ///
    /// The layout is the one that motivated the field, reduced to its shape: a vendor CLI shipped
    /// beside its own Node runtime, an updater and a native addon, all executable and all at the
    /// archive root. The counting pass refuses it — correctly, since nothing in the tree says which
    /// is the program — and the same tree resolves once the package names one. The two failure
    /// arms matter as much: a `main` that names nothing, or names a file that is not executable,
    /// must fail the build rather than fall through to a search, or the wrapped program would
    /// depend on the archive at the moment the declaration was already wrong.
    #[test]
    fn a_declared_main_answers_the_layout_no_search_can() {
        let tmp = crate::testutil::TmpDir::new();
        let files = &[
            ("demo-app", true),
            ("node", true),
            ("updater", true),
            ("addon.node", true),
            ("README", false),
        ];

        // Without it: refused, and the message says what to do about it.
        let bare = tmp.join("bare");
        let refused = wrap_on(&bare, files).expect_err("several root executables are ambiguous");
        assert!(
            refused.contains("4 executables at the archive root")
                && refused.contains("name the program with `main`"),
            "the refusal must point at the remedy: {refused}"
        );

        // With it: the declared file is wrapped, and the four siblings are left alone.
        let named = tmp.join("named");
        assert_eq!(
            wrap_on_with_main(&named, files, "demo-app"),
            Ok(format!("WRAPPED {}/demo-app", named.display()))
        );

        // Declared, and sitting where the wrapper goes.
        let placed = tmp.join("placed");
        assert_eq!(
            wrap_on_with_main(
                &placed,
                &[("bin/demo-app", true), ("bin/node", true)],
                "bin/demo-app"
            ),
            Ok(format!("WRAPPED {}/libexec/demo-app", placed.display()))
        );

        // A nested path is what a vendor's `<slug>/bin/<tool>` layout needs once the hoist has run.
        let nested = tmp.join("nested");
        assert_eq!(
            wrap_on_with_main(
                &nested,
                &[("inner/demo-app", true), ("inner/node", true)],
                "inner/demo-app",
            ),
            Ok(format!("WRAPPED {}/inner/demo-app", nested.display()))
        );

        // Names nothing: a typo, or a vendor that moved the file. Refused by name.
        let absent = tmp.join("absent");
        let missing = wrap_on_with_main(&absent, files, "demo-agent")
            .expect_err("a `main` naming nothing fails the build");
        assert!(
            missing.contains("names nothing in the archive"),
            "the refusal must name the cause: {missing}"
        );

        // Present but not executable: the same declaration, a different mistake, said differently —
        // the two call for different fixes.
        let plain = tmp.join("plain");
        let unexec = wrap_on_with_main(&plain, files, "README")
            .expect_err("a `main` naming a non-executable fails the build");
        assert!(
            unexec.contains("is not executable"),
            "the refusal must name the cause: {unexec}"
        );
    }

    /// An app's launch roots a prebuilt build in the app's own directory, and a launch with no app
    /// in the project's: the directory is made before the engine is asked for the build, so a
    /// build that cannot run still shows where it would have been rooted.
    #[test]
    fn an_apps_prebuilt_build_is_rooted_in_the_apps_directory() {
        let (data, project) = (TmpDir::new(), TmpDir::new());
        let layout = Layout::under(data.path());
        let id = super::super::binds::project_runtime_id(project.path()).unwrap();
        let url = "https://e/1.tar.gz";
        let pin = Pin {
            hash: RECORDED_HASH.to_string(),
            url: url.to_string(),
        };
        write_pins(
            &layout,
            &id,
            &lock_file(&Tarball),
            &[(url.to_string(), pin)].into(),
        )
        .unwrap();
        let roots = layout.data_dir().join("gcroots/projects").join(&id);
        let built = |app: Option<&str>| {
            let ctx = Ctx {
                nix: Path::new("/nonexistent/engine"),
                layout: &layout,
                project: project.path(),
                app,
                nixpkgs: "github:NixOS/nixpkgs/0000000000000000000000000000000000000000",
                allow_insecure_http: false,
            };
            provision(&Tarball, &ctx, "tool", url, &decor_of(&[], "tool"))
                .expect_err("nothing can be built without an engine");
        };
        built(None);
        assert!(roots.is_dir());
        assert!(
            !roots.join("apps").exists(),
            "a launch with no app roots in the project's"
        );
        built(Some("alpha"));
        assert!(
            roots.join("apps/alpha").is_dir(),
            "an app's launch roots in its own"
        );
    }

    #[test]
    fn the_derived_lock_and_gcroot_names_are_the_ones_already_on_disk() {
        // `Kind::name` is on-disk state: it spells the per-project lock a project's existing pins
        // live in, and the prefix of every per-package gcroot. Nothing else pins those strings --
        // every lock test round-trips through `pins`/`write_pins`, which both read the derived
        // name, so renaming `name()` would strand a user's pins and gcroots with the whole suite
        // still green.
        assert_eq!(lock_file(&Deb), "deb-packages.lock");
        assert_eq!(lock_file(&AppImage), "appimage-packages.lock");
        assert_eq!(lock_file(&Tarball), "tarball-packages.lock");
        assert_eq!(lock_file(&Binary), "binary-packages.lock");
        assert_eq!(
            [Deb.name(), AppImage.name(), Tarball.name(), Binary.name()],
            ["deb", "appimage", "tarball", "binary"]
        );
    }

    #[test]
    fn the_readers_of_a_pin_derive_the_same_names_the_writers_do() {
        // The gc keep set and the config view both name a prebuilt package's lock and gcroot from
        // their own side. Both derive from `Kind::name` rather than spelling the strings out as
        // literals that merely happen to agree with the write side, and this asserts against what
        // each actually returns rather than against a literal, so a rename cannot leave one side
        // behind.
        let pkg = |name: &str, backend| crate::config::Package {
            name: name.to_string(),
            backend,
            state: crate::trust::TrustState::Trusted,
            libs: Vec::new(),
            main: String::new(),
        };
        let url = "https://example.com/app".to_string();
        for (kind, backend) in [
            (&Deb as &dyn Kind, crate::config::Backend::Deb(url.clone())),
            (&AppImage, crate::config::Backend::AppImage(url.clone())),
            (&Tarball, crate::config::Backend::Tarball(url.clone())),
            (&Binary, crate::config::Backend::Binary(url.clone())),
        ] {
            assert_eq!(
                super::super::inspect::prebuilt_lockfile(&backend).as_deref(),
                Some(lock_file(kind).as_str())
            );
            assert_eq!(
                super::super::packages::project_gcroot_names(&[pkg("demo-app", backend)]),
                vec![format!("{}-demo-app", kind.name())]
            );
        }
    }

    #[test]
    fn arch_tokens_flip_by_host_and_label_matches() {
        let (accept, reject) = arch_tokens("x86_64-linux");
        assert!(accept.contains(&"amd64") && reject.contains(&"arm64"));
        assert_eq!(arch_label("x86_64-linux"), "amd64");
        let (accept, reject) = arch_tokens("aarch64-linux");
        assert!(accept.contains(&"arm64") && reject.contains(&"amd64"));
        assert_eq!(arch_label("aarch64-linux"), "arm64");
    }

    /// Every backend's derivation is text until nix reads it, and nothing here asked nix whether it
    /// would: see [`crate::testutil::assert_nix_parses`] for what a `contains` assertion leaves
    /// standing and why `--parse` is the depth that answers it.
    ///
    /// Driven by [`DIRECT_ORDER`] rather than a list written here, so a fifth backend is covered by
    /// existing on the same terms as the other four.
    #[test]
    fn every_backend_emits_an_expression_nix_accepts() {
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping derivation parse: no nix-instantiate on this host");
            return;
        };
        // A URL carrying the characters the validators admit beyond alphanumerics, so the quoting is
        // exercised on the shapes a real release index produces rather than on a tidy one.
        const URL: &str = "https://example.com/d/v1.2.3/demo~app_x86_64-linux%2Ebin";
        const HASH: &str = "sha256-jBGtMS5lpJWVXe+KzQgRSho8BcaEzGvONzIbAWled0w=";

        for kind in DIRECT_ORDER {
            // The shapes of the library list: an empty `buildInputs` is its own syntax case, and so
            // is a name written between quotes.
            let own = |libs: &[&str]| libs.iter().map(ToString::to_string).collect::<Vec<_>>();
            for libs in [own(&[]), own(&["gtk3", "nss"]), own(&["a.4Blocks", "nss"])] {
                let expr = kind.derivation_expr(
                    "github:NixOS/nixpkgs/abc",
                    "x86_64-linux",
                    "demo-app",
                    URL,
                    HASH,
                    &Decor {
                        libs: &libs,
                        main: "",
                    },
                );
                crate::testutil::assert_nix_parses(
                    &instantiate,
                    &format!("{} ({} libs)", kind.name(), libs.len()),
                    &expr,
                );
            }
        }
    }

    #[test]
    fn the_bounded_unpack_extracts_under_its_ceiling_and_fails_closed_over_it() {
        // The unpack phase is shell this crate writes and a nix builder runs, so asserting that the
        // expression *contains* `head -c` proves nothing about what the shell does. This runs it.
        let tmp = crate::testutil::TmpDir::new();
        let payload = tmp.path().join("payload");
        std::fs::create_dir_all(&payload).expect("payload dir");
        std::fs::write(payload.join("hello.txt"), vec![b'x'; 4096]).expect("payload file");
        let archive = tmp.path().join("src.tar.gz");
        let made = std::process::Command::new("tar")
            .args(["-czf", &archive.to_string_lossy(), "-C"])
            .arg(&payload)
            .arg(".")
            .status();
        // The phase is a builder's, which brings its own `tar`, and not this machine's.
        if !made.as_ref().is_ok_and(|status| status.success()) {
            skip_incapable!(
                "skipping the bounded unpack: the host's `tar` made no archive: {made:?}"
            );
            return;
        }

        let run = |ceiling: u64| {
            let work = tmp.path().join(format!("work{ceiling}"));
            std::fs::create_dir_all(&work).expect("work dir");
            std::process::Command::new("bash")
                .arg("-c")
                .arg(bounded_unpack_to("gzip -dc \"$src\"", ceiling))
                .current_dir(&work)
                .env("src", &archive)
                .output()
                .expect("run the generated unpack phase")
        };

        // Under the ceiling: the archive unpacks, which is the case every real build takes.
        let ok = run(MAX_UNPACKED_BYTES);
        assert!(
            ok.status.success(),
            "the generated phase must unpack a normal archive: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert!(
            std::fs::metadata(
                tmp.path()
                    .join(format!("work{MAX_UNPACKED_BYTES}/extracted/hello.txt"))
            )
            .is_ok(),
            "the payload must land in `extracted`"
        );

        // Over it: the count stops the build before anything is unpacked, rather than filling the
        // store with whatever the stream kept producing.
        let cut = run(64);
        assert!(
            !cut.status.success(),
            "an archive past the ceiling must fail the build, not unpack partially"
        );
        let said = String::from_utf8_lossy(&cut.stderr);
        assert!(
            said.contains("ceiling"),
            "the failure must say why rather than leave tar's EOF to be read as a bad download: \
             {said}"
        );
    }

    #[test]
    fn an_archive_cut_at_a_member_boundary_is_refused_not_half_unpacked() {
        // GNU tar exits 0 on a stream cut where one member ends and the next would begin, keeping
        // the members before the cut. A ceiling enforced by truncating into `tar` would pass that.
        let tmp = crate::testutil::TmpDir::new();
        let payload = tmp.path().join("payload");
        std::fs::create_dir_all(&payload).expect("payload dir");
        std::fs::write(payload.join("a"), vec![b'a'; 1000]).expect("first member");
        std::fs::write(payload.join("b"), vec![b'b'; 3000]).expect("second member");
        let archive = tmp.path().join("src.tar.gz");
        let made = std::process::Command::new("tar")
            .args(["-czf", &archive.to_string_lossy(), "-C"])
            .arg(&payload)
            .args(["a", "b"])
            .status();
        // The phase is a builder's, which brings its own `tar`, and not this machine's.
        if !made.as_ref().is_ok_and(|status| status.success()) {
            skip_incapable!("skipping the cut archive: the host's `tar` made no archive: {made:?}");
            return;
        }
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        // One header and the first member's padded data: exactly where the second header starts.
        // Under the builder's own `set -eo pipefail`, so the count's cut-off producer is covered.
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -eo pipefail\n{}",
                bounded_unpack_to("gzip -dc \"$src\"", 512 + 1024)
            ))
            .current_dir(&work)
            .env("src", &archive)
            .output();
        let out = out.expect("run the generated unpack phase");
        assert!(
            !out.status.success(),
            "an archive past the ceiling must fail the build even where the cut falls between \
             members"
        );
        assert!(
            !work.join("extracted/a").exists(),
            "and nothing of it is unpacked"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("ceiling"));
    }
}

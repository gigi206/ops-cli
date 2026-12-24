//! Resolving the hermetic-FHS userland from sbx's own store.
//!
//! The base userland (an interactive shell, coreutils, the glibc loader and the
//! C/C++ runtime that *foreign* binaries need, the nix-ld shim that routes them to
//! it, nix itself so an agent can self-equip its toolchain into the project's
//! writable store, and a CA bundle so its HTTPS is hermetic) is provisioned into
//! sbx's user-owned store — never the host `/nix`
//! — against the pinned nixpkgs, each output rooted by a gcroot so a later store
//! GC cannot collect it. The store is bound read-only at `/nix` inside the
//! sandbox, so the *logical* `/nix/store/…` paths these provisions report resolve
//! there; their host-side backing (a bind *source*) is the physical path under the
//! store root that [`crate::store::physical_path`] derives.

use super::binds::{LOADER_DEST, Userland};
use crate::store::Layout;
use std::io;
use std::path::{Path, PathBuf};

/// The base loader, relative to the `glibc` output. nixpkgs keeps it in `lib` on every
/// architecture, under the file name of the interpreter path a foreign binary hard-codes
/// ([`LOADER_DEST`]).
const LOADER: &str = if cfg!(target_arch = "aarch64") {
    "lib/ld-linux-aarch64.so.1"
} else {
    "lib/ld-linux-x86-64.so.2"
};

/// The nix-ld shim, relative to the `nix-ld` output. Bound at the standard
/// interpreter path so a foreign binary that hard-codes it is intercepted; it
/// re-execs the real base loader named in `NIX_LD`.
const NIX_LD_SHIM: &str = "libexec/nix-ld";

/// The curated base CLI tools every cage carries: `(nixpkgs attribute, a binary the output
/// must contain, gcroot name)`. The attribute and the binary name diverge for the GNU
/// userland (`gnugrep` → `grep`, `gnused` → `sed`, `gawk` → `awk`) and for the two tools
/// nixpkgs names after their project rather than their command (`ripgrep` → `rg`,
/// `yq-go` → `yq`). Kept small and transverse —
/// heavier, language-specific, or GUI-oriented tooling is a project concern, never the base
/// (a desktop helper like `xdg-utils` drags a dbus/glib/X11 stack into a headless cage for no
/// benefit; declare it per project if ever needed).
///
/// `ripgrep`, `fd` and `yq-go` sit beside their elders rather than replacing them. `grep`,
/// `sed` and `find` stay because third-party code the cage runs assumes them — a vendor
/// install script, a `configure`, an npm postinstall — and the plugin's own flake hash walks
/// the tree with `find`. `rg` and `fd` are what an agent harness looks up on `PATH` before
/// falling back to downloading its own copy, and `yq` is the YAML and TOML counterpart of
/// `jq`. The Go `yq` is chosen over the Python `yq` wrapper deliberately: it is a single
/// static binary, so the base gains no language runtime of its own.
const BASE_TOOLS: &[(&str, &str, &str)] = &[
    ("curl", "bin/curl", "curl"),
    ("git", "bin/git", "git"),
    ("less", "bin/less", "less"),
    ("gnugrep", "bin/grep", "gnugrep"),
    ("ripgrep", "bin/rg", "ripgrep"),
    ("gnused", "bin/sed", "gnused"),
    ("gawk", "bin/awk", "gawk"),
    ("findutils", "bin/find", "findutils"),
    ("fd", "bin/fd", "fd"),
    ("jq", "bin/jq", "jq"),
    ("yq-go", "bin/yq", "yq-go"),
    ("which", "bin/which", "which"),
];

/// The locale always compiled into the cage's archive: a known-good anchor (English) so there is
/// always at least one real named locale and English tooling messages render, on top of glibc's
/// always-available compiled `C.UTF-8`.
const ANCHOR_LOCALE: &str = "en_US";

/// Where glibc's own output keeps the definition each locale is compiled from, one file per
/// language, territory and modifier (`fr_FR`, `sr_RS@latin`).
const LOCALE_DEFINITIONS: &str = "share/i18n/locales";

/// Whether a locale's codeset is UTF-8, in any of the spellings glibc reads as it.
fn is_utf8(codeset: &str) -> bool {
    codeset.eq_ignore_ascii_case("UTF-8") || codeset.eq_ignore_ascii_case("utf8")
}

/// The locale a host `LANG` or `LC_ALL` names, as the cage's archive names it: without its codeset
/// (`fr_FR.utf8` → `fr_FR`, `sr_RS.UTF-8@latin` → `sr_RS@latin`). `None` for a codeset other than
/// UTF-8, which a cage does not speak, and for the built-in `C` and `POSIX`, which no archive holds.
///
/// An archive entry built under the bare name answers to every spelling of its codeset, so a host
/// that says `vi_VN`, the only name glibc's own list gives that locale, and one that says
/// `vi_VN.UTF-8` are served by the same one. A bare name whose codeset the host reads as another
/// (`fr_FR`) keeps its language and becomes UTF-8 with the rest of the cage.
///
/// A final charset gate (letters, digits, and `_ . - @`) rejects anything that could not be a locale
/// name, so a hostile `LANG` cannot inject into the Nix build expression the name is interpolated
/// into, nor name a path outside [`LOCALE_DEFINITIONS`].
fn archive_name(raw: &str) -> Option<String> {
    let (head, modifier) = match raw.split_once('@') {
        Some((head, modifier)) => (head, Some(modifier)),
        None => (raw, None),
    };
    let name = match head.split_once('.') {
        Some((name, codeset)) => is_utf8(codeset).then_some(name)?,
        None => head,
    };
    if name.is_empty() || name.eq_ignore_ascii_case("C") || name.eq_ignore_ascii_case("POSIX") {
        return None;
    }
    let named = match modifier {
        Some(modifier) => format!("{name}@{modifier}"),
        None => name.to_string(),
    };
    named
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@'))
        .then_some(named)
}

/// Whether the cage's glibc can load the locale a `LANG` or `LC_ALL` names: one its `archive`
/// carries, or the `C.UTF-8` compiled into it.
///
/// A name it cannot load is worse than none. glibc falls back to the C locale for it, not to
/// `C.UTF-8`, so accented text and filenames come out byte-escaped.
pub(crate) fn loads_locale(raw: &str, archive: &[String]) -> bool {
    raw.strip_prefix("C.").is_some_and(is_utf8)
        || archive_name(raw).is_some_and(|name| archive.contains(&name))
}

/// The locales to compile into the cage's archive, derived from the host's own locale (`LC_ALL` then
/// `LANG` — the general selectors the cage inherits through the passthrough) so each machine's cage
/// renders that machine's language, plus the [`ANCHOR_LOCALE`] English fallback. A host locale the
/// base's `glibc` holds no definition for, or sbx cannot recognize, is omitted, and [`loads_locale`]
/// keeps it out of the cage, whose structural `LANG=C.UTF-8` then stands.
fn host_locales(glibc: &Path) -> Vec<String> {
    locale_set(
        ["LC_ALL", "LANG"]
            .iter()
            .filter_map(|k| std::env::var(k).ok()),
        &glibc.join(LOCALE_DEFINITIONS),
    )
}

/// Pure core of [`host_locales`]: name the raw locale values as the archive does, keep those
/// `definitions` holds, add the anchor, and dedup + sort for a stable build expression (so an
/// unchanged host locale re-uses the built archive).
///
/// A locale without a definition is left out here rather than offered to the build: glibc refuses
/// the whole set for one name, and a build that fails is attempted again on every launch.
fn locale_set(raw: impl IntoIterator<Item = String>, definitions: &Path) -> Vec<String> {
    let mut set: Vec<String> = raw
        .into_iter()
        .filter_map(|v| archive_name(&v))
        .filter(|name| definitions.join(name).is_file())
        .collect();
    set.push(ANCHOR_LOCALE.to_string());
    set.sort();
    set.dedup();
    set
}

/// Provision the UTF-8 locale archive `expr` describes ([`locale_archive_expr`],
/// [`anchor_archive_expr`]) into sbx's store, gcrooted under `roots`. Built with `glibcLocales.override` (a curated set, ~3 MB) rather than the stock
/// `glibcLocales` (every locale, ~230 MB) — and *not* the stock `glibcLocalesUtf8`, whose archive
/// lists locales but does not actually load them. Built against the base's own `nixpkgs`
/// reference, so the archive and the base glibc stay version-locked (glibc ignores an archive
/// built for another version). Every interpolated value is sbx-controlled or charset-validated
/// (the resolved reference, the detected system, and the names [`archive_name`] lets through), so
/// the expression carries nothing to escape.
///
/// The gcroot is the fixed name `locales` (not keyed by the locale set): `provision_expr` always
/// runs `nix build`, which rebuilds and repoints the out-link when the set changes, so no stale
/// archive is ever used. Two concurrent launches with *different* host locales race to repoint
/// that shared out-link; the loser's archive simply loses its root and becomes GC-able in the
/// shared store — each project's own seeded copy is unaffected, so no launch fails.
fn provision_locale_archive(
    nix: &Path,
    layout: &Layout,
    roots: &Path,
    expr: &str,
) -> io::Result<PathBuf> {
    crate::store::provision_expr(
        nix,
        layout,
        &roots.join("locales"),
        expr,
        "glibcLocales",
        "lib/locale/locale-archive",
    )
}

/// The archive of `locales`, as an expression. A function of its own so a test can hand it to nix
/// rather than assert on its text: what the emitter owes nix is an *expression*, and a substring
/// survives one nix refuses.
///
/// The recipe refuses a name glibc's `SUPPORTED` does not list, and that file spells a locale one way
/// alone: `fr_FR.UTF-8` with its codeset, `vi_VN` without. The names asked for are added to it first,
/// so the bare one is accepted for every locale. They are added while the source is patched, which
/// runs at the root of glibc's own tree: the path is then glibc's, and not the build directory's,
/// which the recipe has moved from one nixpkgs release to the next.
fn locale_archive_expr(nixpkgs: &str, system: &str, locales: &[String]) -> String {
    let names = locales
        .iter()
        .map(|l| format!("{l}/UTF-8"))
        .collect::<Vec<_>>();
    let listed = names
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let names = names.join(" ");
    format!(
        "((builtins.getFlake \"{nixpkgs}\").legacyPackages.{system}.glibcLocales.override \
         {{ allLocales = false; locales = [ {listed} ]; }}).overrideAttrs (old: {{ postPatch = \
         \"printf '%s \\\\\\\\\\n' {names} >> localedata/SUPPORTED\\n\" + (old.postPatch or \"\"); }})"
    )
}

/// The archive of the [`ANCHOR_LOCALE`] alone, which a launch falls back to: nixpkgs' recipe as it
/// stands, asked for the name glibc lists that locale under. Nothing here adds to the recipe, so what
/// [`locale_archive_expr`] does to it cannot fail this one too, and a launch with it.
fn anchor_archive_expr(nixpkgs: &str, system: &str) -> String {
    format!(
        "(builtins.getFlake \"{nixpkgs}\").legacyPackages.{system}.glibcLocales.override \
         {{ allLocales = false; locales = [ \"{ANCHOR_LOCALE}.UTF-8/UTF-8\" ]; }}"
    )
}

/// Provision the base hermetic userland into sbx's store and report its paths.
///
/// The launcher resolves the userland before assembling a spec; on a project's
/// first launch this fetches the base closure from the binary cache. `nixpkgs` is
/// the pinned reference for the OS substrate (glibc, stdcpp, bash, coreutils, nix-ld,
/// nix, socat, cacert, and a curated CLI toolset), resolved once by the caller so it is
/// shared with the project's own
/// package provisioning (and so a future channel override is plumbed in a single
/// place). `engine_ref` is the **separately-locked** reference for mise alone (see
/// below) — usually the same revision, but advanced on its own by `sbx upgrade mise`.
pub(crate) fn resolve_userland(
    nix: &Path,
    layout: &Layout,
    nixpkgs: &str,
    engine_ref: &str,
) -> io::Result<Userland> {
    // The base userland is shared by every launch on the same revision, so its
    // gcroots are keyed by revision (not per-project): one physical copy per channel
    // serves all projects on it, while a project pinned to a different channel roots
    // its own base beside it (the whole sandbox is one channel — see the launcher).
    let roots = layout
        .data_dir()
        .join("gcroots")
        .join("base")
        .join(crate::store::revision_of(nixpkgs));
    let realise = |attr: &str, marker: &str, name: &str| {
        crate::store::provision(nix, layout, &roots.join(name), nixpkgs, attr, marker)
    };

    // glibc supplies the loader (for foreign binaries) and libc; the C++ runtime
    // (libstdc++/libgcc_s, from stdenv's compiler `.lib` output — NOT the compiler
    // itself: no gcc/g++/headers ship in the cage) is what heavier foreign binaries
    // (Electron/Chromium, Node with C++ native addons) dlopen.
    let glibc = realise("glibc.out", LOADER, "glibc")?;
    // glibc's `bin` output, for one file: `ldd`. The cage synthesises `/usr/bin/ldd` from it
    // because a program asking which libc it runs on reads that literal path — see
    // [`super::binds::SANDBOX_LDD`] for the failure the absence caused. Its own closure is
    // already the one `glibc.out` above pulls in, so this adds a single store path.
    let glibc_bin = realise("glibc.bin", "bin/ldd", "glibc-bin")?;
    let stdcpp = realise("stdenv.cc.cc.lib", "lib/libstdc++.so.6", "stdcpp")?;
    // zlib supplies `libz.so.1`, a near-universal dependency a foreign dynamic binary
    // dlopens (Node native addons, some bundled CLIs, many bundled tools) that is absent
    // from glibc/stdcpp. It joins the nix-ld foreign library path so a binary the cage
    // loads through the shim resolves it without a per-profile override.
    let zlib = realise("zlib", "lib/libz.so.1", "zlib")?;
    // the interactive shell and coreutils make the sandbox a usable shell; a
    // fuller toolset is project provisioning, not a bootstrap concern.
    let bash = realise("bashInteractive", "bin/bash", "bash")?;
    let coreutils = realise("coreutils", "bin/ls", "coreutils")?;
    // nix-ld is the shim a foreign binary's standard interpreter resolves to; it
    // re-execs the real base loader (named in NIX_LD), so the base glibc reaches
    // foreign binaries without being forced onto the global LD_LIBRARY_PATH.
    let nix_ld = realise("nix-ld", NIX_LD_SHIM, "nix-ld")?;
    // nix itself, so an agent in the open cage self-equips: it builds and installs a
    // project's toolchain into the project's own writable store (the cage's `/nix`).
    // nix's compiled defaults already do the heavy lifting unconfigured — they resolve
    // the store to the local `/nix`, build from the seeded base offline, and substitute
    // new tools from the default cache over HTTPS (the cage binds sbx's own CA bundle at
    // nix's default certificate path, so trust does not depend on the host — see `cacert`
    // below). sbx adds three settings via `NIX_CONFIG` (set by the assembler):
    // `extra-experimental-features = nix-command flakes`, which the mise `nix:`
    // plugin's `nix build` needs (`extra-`, so purely additive — it does not touch
    // `substituters` or `require-sigs`, leaving the offline base build unaffected),
    // and `sandbox = false` + `filter-syscalls = false`. The latter two reconcile
    // with the cage's seccomp denylist, which refuses the nested-namespace syscalls
    // (`unshare`/`clone(NEWNS)`, `mount`, `pivot_root`) nix's *inner* build sandbox
    // would use: the cage is the boundary, so an in-cage build runs without that
    // redundant inner sandbox. Forcing it off makes that deterministic instead of
    // relying on nix's silent `sandbox-fallback`. (A btrfs-backed store adds a
    // fourth setting so nix leaves the inherited compression attribute in place —
    // see the assembler's `mise_env`.)
    let nix_pkg = realise("nix", "bin/nix", "nix")?;
    // mise, the dev-tool front-end an agent drives to self-equip a project's
    // `nix:` toolchain (`mise install nix:<pkg>`) into the project's own writable
    // store. Carried in every cage — an agent may self-equip from any launch, not
    // only the dedicated passthrough. Unlike the rest of the base, mise is provisioned
    // against its OWN engine reference and gcrooted under the mise tree (not the base),
    // so `sbx upgrade mise` rolls the engine while `sbx upgrade nix` leaves it put. This
    // is safe to run on a different revision than the base because the cage exposes no
    // global `LD_LIBRARY_PATH`: mise finds its own glibc by RPATH, like any cross-channel
    // nix tool. One consequence, recorded consciously: where the in-cage mise once
    // followed a project's channel pin, it now follows the (global) engine channel — an
    // improvement (a current engine even on a project pinned to an old base), at the cost
    // of a project pin's seed carrying both the base glibc and the engine's.
    let mise = super::mise::provision_engine(nix, layout, engine_ref)?;
    // socat is the in-cage egress forwarder: under a network allowlist a wrapper runs
    // `socat TCP-LISTEN:…,fork UNIX-CONNECT:<bound socket>` so the cage's loopback bridges
    // to the host filtering proxy over the bound Unix socket (Model B). It is nix-built, so
    // it shares the base glibc (the one-channel rule) and runs in the relocated store; carried
    // in every cage (like nix and mise) so the posture stays a launch decision, not a different
    // base. Only the allowlist posture references it; other postures simply never invoke it.
    let socat = realise("socat", "bin/socat", "socat")?;
    // cacert: a bundle of trusted CA roots from sbx's own store, so the cage's TLS does not
    // depend on the host carrying one. Its `ca-bundle.crt` is bound read-only at the standard
    // certificate paths (replacing any host bind) and named by the CA-bundle environment
    // variables, so an HTTPS fetch — an agent self-equipping over the default cache, or a
    // later `git`/`curl` — is hermetic. It ships no binary (so it is off PATH); only its
    // certificate bundle matters. Under a network allowlist the egress proxy injects its own
    // per-session CA over the same variables, so that leaf still wins; for every other posture
    // this is the trust anchor.
    let cacert = realise("cacert", "etc/ssl/certs/ca-bundle.crt", "cacert")?;
    // A compiled UTF-8 locale archive, so the cage's glibc can fully load a UTF-8 `LANG`
    // (e.g. `fr_FR.UTF-8`) — rendering accented text and filenames correctly and giving
    // locale-aware collation and messages. A hermetic cage has no host `/usr/lib/locale`, so
    // without an archive glibc silently falls back to the C locale and byte-escapes non-ASCII
    // (an accented filename then shows as `$'\303\251'` under `ls` on a terminal). Like `cacert`
    // it ships only a data file (the archive), no binary, so it is off PATH; the assembler names
    // it in `LOCALE_ARCHIVE`. The locale set is derived from the host's own locale
    // ([`host_locales`]), so each machine's cage renders that machine's language. Best-effort: a
    // host locale glibc cannot build would fail the whole set, so on failure it retries with just
    // the known-good anchor. No name is then reported beside the archive, so the cage keeps its
    // `C.UTF-8` (still UTF-8-clean) rather than bricking the launch.
    let system = super::current_system();
    let archive_of = |expr: &str| provision_locale_archive(nix, layout, &roots, expr);
    let wanted = host_locales(&crate::store::physical_path(layout, &glibc));
    let (locales, locale_names) = match archive_of(&locale_archive_expr(nixpkgs, &system, &wanted))
    {
        Ok(archive) => (archive, wanted),
        Err(e) => {
            crate::diag::warn(&format!(
                "could not build the host locale archive ({e}); the cage speaks C.UTF-8 instead of \
                 the host's language"
            ));
            (
                archive_of(&anchor_archive_expr(nixpkgs, &system))?,
                Vec::new(),
            )
        }
    };

    // The IANA zone database, so the cage can answer what time it is at all. A hermetic cage
    // carries no `/usr/share/zoneinfo` and no `/etc/localtime`, and a tool that resolves the local
    // zone the FHS way (Rust's `iana-time-zone`, and every scheduler built on it) then fails
    // outright rather than falling back to UTC — while a bare `TZ` leaves it worse off still, since
    // glibc reads a zone name it cannot resolve as a POSIX abbreviation at UTC. Like `cacert` and
    // the locale archive, tzdata's default output ships only data (no binary), so it is off PATH;
    // the assembler binds it at the standard path, names it in `TZDIR`, and points
    // `/etc/localtime` into it. Provisioned unconditionally rather than left to `[packages]`: the
    // database reaches a store only as a transitive dependency of whatever else was built there, so
    // without this its presence is a lottery on the project's other tools. The marker is the zone
    // file the default cage links to, which also pins the data output.
    // `.out` explicitly: tzdata's derivation also builds a `-bin` output (the `zic` compiler and
    // `zdump`) and a `-man`, and naming the attribute bare would fetch both for a cage that binds
    // neither. The marker is the zone file the default cage links to, which pins the data output.
    let tzdata = realise("tzdata.out", "share/zoneinfo/UTC", "tzdata")?;

    // Curated base CLI tools: a small, broadly-useful set every project gets without
    // per-project provisioning — an HTTP client, version control, a pager, the text-processing
    // trio, file search (POSIX and fast), structured-data queries for JSON and YAML, and
    // `which`. Each is nix-built, so it shares the
    // base glibc (the one-channel rule) and runs from the relocated store; its closure joins the
    // seed and its `bin` joins the base PATH. Heavier or language-specific tooling stays a
    // project concern (`[packages]` or a `nix:` mise tool), not the base.
    let tools = BASE_TOOLS
        .iter()
        .map(|(attr, marker, name)| realise(attr, marker, name))
        .collect::<io::Result<Vec<_>>>()?;

    // Root the channel's own flake source, which every provision above materialized but none
    // rooted — otherwise the shared-store collector reclaims it and the next command that resolves
    // the channel writes it straight back. Placed here, after the provisions, so the source it
    // roots is the one they evaluated. Best-effort and a no-op once warm; see the function.
    crate::store::root_channel_source(nix, layout, &roots, nixpkgs);

    // The logical roots whose closures a project's own store must carry to run the base —
    // surfaced from the very provisions above, so none is forgotten. The nix-ld root is
    // included even though its shim is bound separately: its own closure (its glibc) must be
    // in the store the cage reads.
    let mut base_roots = vec![
        glibc.clone(),
        // `glibc.bin` is a root of its own: the `/usr/bin/ldd` symlink points into it, and a
        // symlink is not a closure reference — without this root the store the cage reads would
        // not carry it and the link would dangle.
        glibc_bin.clone(),
        stdcpp.clone(),
        zlib.clone(),
        bash.clone(),
        coreutils.clone(),
        nix_ld.clone(),
        nix_pkg.clone(),
        mise.clone(),
        socat.clone(),
        cacert.clone(),
        locales.clone(),
        tzdata.clone(),
    ];
    base_roots.extend(tools.iter().cloned());

    // nix's and mise's bins join the base PATH so the agent can drive them directly, then the
    // curated CLI tools; the project's own tools still precede the base (prepended by the
    // launcher).
    let mut bin_paths = vec![
        bash.join("bin"),
        coreutils.join("bin"),
        nix_pkg.join("bin"),
        mise.join("bin"),
    ];
    bin_paths.extend(tools.iter().map(|t| t.join("bin")));

    Ok(Userland {
        base_roots,
        // The nix-ld shim is a host-side bind source, so physical; in-sandbox paths
        // stay logical (they resolve through the store bound at `/nix`).
        interp_src: crate::store::physical_path(layout, &nix_ld.join(NIX_LD_SHIM)),
        // The CA bundle file is a host-side bind source (it backs the `/etc/ssl/certs/…`
        // mounts), so physical, like the shim above.
        ca_bundle_src: crate::store::physical_path(
            layout,
            &cacert.join("etc/ssl/certs/ca-bundle.crt"),
        ),
        interp_dest: PathBuf::from(LOADER_DEST),
        // The real base loader the shim re-execs is an in-sandbox path, so logical.
        base_loader: glibc.join(LOADER),
        foreign_lib_paths: vec![glibc.join("lib"), stdcpp.join("lib"), zlib.join("lib")],
        bin_paths,
        // The hermetic userland this function resolves. A declared distribution replaces it,
        // and is provisioned elsewhere: nothing here reads a config.
        distro: None,
        shell_bin: bash.join("bin/bash"),
        // The coreutils `env` `/usr/bin/env` links to, so an interpreted tool's
        // `#!/usr/bin/env <interp>` shebang resolves. Logical, like the shell above.
        env_bin: coreutils.join("bin/env"),
        // glibc's own `ldd`, which `/usr/bin/ldd` links to. Logical, like the shell above.
        ldd_bin: glibc_bin.join("bin/ldd"),
        // The forwarder is invoked by absolute store path from the egress wrapper, never via
        // PATH (so it does not need to be a user-visible tool), so socat's bin stays off the
        // base PATH above.
        socat_bin: socat.join("bin/socat"),
        // mise is on the base PATH (the agent drives it), but the auto-equip wrapper invokes
        // it by absolute path so a persisted `mise` shim cannot shadow it.
        mise_bin: mise.join("bin/mise"),
        // nix is on the base PATH too, but the `flake:` build wrapper invokes it by absolute
        // path for the same reason — a persisted shim must not shadow the build.
        nix_bin: nix_pkg.join("bin/nix"),
        // The UTF-8 locale archive, named in `LOCALE_ARCHIVE` so the cage's glibc loads a
        // UTF-8 `LANG`. An in-sandbox logical path (it resolves through the store at `/nix`).
        locale_archive: locales.join("lib/locale/locale-archive"),
        locale_names,
        // The zone database directory, a host-side bind source (it backs the `/usr/share/zoneinfo`
        // mount), so physical — like the CA bundle above and unlike the locale archive, which is
        // named by store path rather than bound.
        zoneinfo_src: crate::store::physical_path(layout, &tzdata.join("share/zoneinfo")),
    })
}

/// The host-locale derivation is pure (no nix, no store), so it is unit-tested directly.
#[cfg(test)]
mod locale_tests {
    use super::*;

    #[test]
    fn a_locale_is_named_without_its_codeset() {
        for (raw, named) in [
            ("fr_FR.UTF-8", "fr_FR"),
            ("fr_FR.utf8", "fr_FR"),
            ("vi_VN", "vi_VN"),
            ("vi_VN.UTF-8", "vi_VN"),
            ("sr_RS.UTF-8@latin", "sr_RS@latin"),
            ("sr_RS@latin", "sr_RS@latin"),
        ] {
            assert_eq!(archive_name(raw).as_deref(), Some(named), "{raw}");
        }
        // The built-ins need no archive entry, and a codeset other than UTF-8 is not the cage's.
        for raw in [
            "C.UTF-8",
            "C",
            "POSIX",
            "",
            "fr_FR.ISO-8859-1",
            "fr_FR.UTF-8 ",
        ] {
            assert_eq!(archive_name(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn a_hostile_locale_value_reaches_neither_the_expression_nor_a_path() {
        for raw in [
            "fr_FR.UTF-8\" ]; evil = 1; x = [ \"y",
            "fr_FR@\" ]; evil = 1; x = [ \"y",
            "a b.UTF-8",
            "$(touch pwned).UTF-8",
            "../../../etc/passwd",
            "fr_FR@../fr_FR",
        ] {
            assert_eq!(archive_name(raw), None, "{raw}");
        }
    }

    /// A name glibc cannot load leaves the cage in the C locale, so only one the archive carries, or
    /// the `C.UTF-8` compiled into glibc, is loadable.
    #[test]
    fn a_locale_is_loadable_when_the_archive_carries_it() {
        let archive = ["en_US", "vi_VN"].map(String::from);
        for raw in ["vi_VN", "vi_VN.UTF-8", "en_US.utf8", "C.UTF-8", "C.utf8"] {
            assert!(loads_locale(raw, &archive), "{raw}");
        }
        for raw in [
            "fr_FR.UTF-8",
            "vi_VN.ISO-8859-1",
            "vi_VN@x",
            "C",
            "POSIX",
            "",
        ] {
            assert!(!loads_locale(raw, &archive), "{raw:?}");
        }
    }

    /// The gate above keeps a hostile value out of the expression; this asks nix whether what the
    /// gate lets through composes into one at all. See [`crate::testutil::assert_nix_parses`].
    #[test]
    fn the_locale_archive_expr_is_one_nix_accepts() {
        let Some(instantiate) = crate::testutil::nix_instantiate() else {
            skip_incapable!("skipping locale archive parse: no nix-instantiate on this host");
            return;
        };
        // The set a launch passes, a modifier in it, and the empty list, which is its own syntax
        // case: `locales = [ ]`.
        let set = ["en_US", "sr_RS@latin", "vi_VN"].map(String::from);
        for locales in [set.to_vec(), Vec::new()] {
            let expr = locale_archive_expr("github:NixOS/nixpkgs/abc", "x86_64-linux", &locales);
            crate::testutil::assert_nix_parses(&instantiate, "fhs::locale_archive_expr", &expr);
        }
        let expr = anchor_archive_expr("github:NixOS/nixpkgs/abc", "x86_64-linux");
        crate::testutil::assert_nix_parses(&instantiate, "fhs::anchor_archive_expr", &expr);
    }

    /// The archive a launch falls back to is nixpkgs' own recipe, so that a change of ours to it
    /// that some release refuses costs the host's language and not the launch.
    #[test]
    fn the_archive_fallen_back_to_changes_nothing_of_the_recipe() {
        let fallback = anchor_archive_expr("github:NixOS/nixpkgs/abc", "x86_64-linux");
        assert!(!fallback.contains("overrideAttrs"), "{fallback}");
        assert!(
            fallback.contains("locales = [ \"en_US.UTF-8/UTF-8\" ]"),
            "{fallback}"
        );
    }

    #[test]
    fn the_locale_set_adds_the_anchor_dedups_and_sorts() {
        let definitions = crate::testutil::TmpDir::new();
        for name in ["de_DE", "en_US", "fr_FR", "sr_RS@latin"] {
            std::fs::write(definitions.join(name), "").unwrap();
        }
        let set = |raw: &[&str]| locale_set(raw.iter().map(|v| v.to_string()), definitions.path());
        // the host's own locale is kept, C is dropped, the anchor is always present, sorted+deduped
        assert_eq!(
            set(&["fr_FR.UTF-8", "C", "de_DE.utf8"]),
            ["de_DE", "en_US", "fr_FR"]
        );
        assert_eq!(set(&["sr_RS.UTF-8@latin"]), ["en_US", "sr_RS@latin"]);
        // no host locale → just the anchor, and a host locale equal to it does not duplicate it
        assert_eq!(set(&[]), ["en_US"]);
        assert_eq!(set(&["en_US.UTF-8"]), ["en_US"]);
        // one glibc holds no definition for would fail the build of the others
        assert_eq!(set(&["xx_YY.UTF-8", "fr_FR.UTF-8"]), ["en_US", "fr_FR"]);
    }
}

/// Provisioning the userland needs a real nix and store, so this is an
/// integration check: it skips (does not fail) where nix is absent, and otherwise
/// asserts the reported paths are well-formed — bind sources physically present in
/// sbx's store, in-sandbox paths logical and backed by the store.
#[cfg(test)]
mod resolve_tests {
    use super::*;
    use crate::store::{Layout, physical_path};
    use crate::testutil::TmpDir;

    /// `NIX_LD` names the base glibc's loader and the shim stands at the standard path: one loader,
    /// spelled for each architecture in two constants.
    #[test]
    fn the_base_loader_is_the_one_a_foreign_binary_asks_for_by_name() {
        assert_eq!(
            Path::new(LOADER).file_name(),
            Path::new(LOADER_DEST).file_name()
        );
    }

    #[test]
    fn resolves_a_usable_hermetic_userland_from_sbx_store() {
        let Some(nix) = crate::store::resolve_nix(None) else {
            skip_incapable!("skipping userland resolution: no nix on PATH");
            return;
        };

        let data = TmpDir::new();
        let layout = Layout::under(data.path());
        let nixpkgs = crate::store::LockTarget::global(&layout, None)
            .resolve(&nix, &layout)
            .expect("resolve nixpkgs");
        // engine == base here (the decoupling is exercised by the launcher and its own
        // tests); this check is about the userland being usable from sbx's store.
        let Some(u) = crate::testutil::provisioned("the base userland", || {
            resolve_userland(&nix, &layout, &nixpkgs, &nixpkgs)
        }) else {
            return;
        };

        // the base roots are logical store paths, each backed by sbx's store and each a
        // top-level store path (no `bin`/`lib` sub-path), since they are the closure
        // roots the per-project store is seeded from. The expected base set is present:
        // the thirteen core provisions plus one root per curated CLI tool. Four of the thirteen
        // carry data rather than a program on the base PATH (cacert, the locale archive, the zone
        // database, and glibc's `bin` output, whose `ldd` is reached through the synthetic
        // `/usr/bin/ldd` rather than through PATH) and are deliberately absent from the loop
        // below: a marker on the base PATH is exactly what they must NOT have.
        assert_eq!(
            u.base_roots.len(),
            13 + BASE_TOOLS.len(),
            "glibc, glibc.bin, stdcpp, zlib, bash, coreutils, nix-ld, nix, mise, socat, cacert, \
             locales, tzdata + the curated tools"
        );
        // every curated tool is reachable by name: its marker binary physically exists in
        // one of the base PATH directories (so it is both realised and on PATH).
        for (_, marker, name) in BASE_TOOLS {
            let bin = marker.strip_prefix("bin/").unwrap();
            assert!(
                u.bin_paths
                    .iter()
                    .any(|p| physical_path(&layout, &p.join(bin)).exists()),
                "curated tool {name} ({bin}) is not reachable on the base PATH"
            );
        }
        for root in &u.base_roots {
            assert_eq!(
                root.parent().and_then(|p| p.to_str()),
                Some("/nix/store"),
                "a base root is not a top-level store path: {}",
                root.display()
            );
            assert!(
                physical_path(&layout, root).is_dir(),
                "a base root is not backed by sbx's store: {}",
                root.display()
            );
        }
        // the interpreter bound at the standard path is the nix-ld shim, present in
        // sbx's store as a physical bind source
        assert!(
            u.interp_src.exists(),
            "nix-ld shim missing: {}",
            u.interp_src.display()
        );
        assert!(
            u.interp_src.starts_with(layout.store_dir()),
            "nix-ld shim is not under sbx's store: {}",
            u.interp_src.display()
        );

        // the CA bundle bound under /etc/ssl/certs is sbx's own cacert: a physical bind
        // source under sbx's store, the very file nix and OpenSSL verify against
        assert!(
            u.ca_bundle_src.starts_with(layout.store_dir()),
            "CA bundle is not under sbx's store: {}",
            u.ca_bundle_src.display()
        );
        assert!(
            u.ca_bundle_src.is_file(),
            "CA bundle missing from sbx's cacert: {}",
            u.ca_bundle_src.display()
        );

        // in-sandbox paths are logical (`/nix/store/…`) and backed by the store —
        // including the base loader the shim re-execs (carried in NIX_LD)
        for p in u
            .bin_paths
            .iter()
            .chain(&u.foreign_lib_paths)
            .chain(std::iter::once(&u.base_loader))
            .chain(std::iter::once(&u.shell_bin))
            .chain(std::iter::once(&u.env_bin))
        {
            assert!(
                p.starts_with("/nix/store"),
                "not a logical path: {}",
                p.display()
            );
            assert!(
                physical_path(&layout, p).exists(),
                "logical path not backed by the store: {}",
                p.display()
            );
        }

        // nix-ld exposes `libz.so.1` to foreign binaries: zlib's lib dir is on the
        // foreign library path and the library file is backed by sbx's store. A binary
        // the cage loads through the shim (some bundled CLIs, Node native addons) dlopens it.
        let zlib_lib = u
            .foreign_lib_paths
            .iter()
            .find(|p| physical_path(&layout, &p.join("libz.so.1")).exists())
            .unwrap_or_else(|| panic!("no foreign lib path carries libz.so.1"));
        assert!(
            zlib_lib.starts_with("/nix/store"),
            "zlib lib path is not a logical store path: {}",
            zlib_lib.display()
        );

        // the base gcroots were created under the channel revision (so GC cannot
        // collect the userland, and a different channel roots its own base beside it)
        let rev_roots = data
            .path()
            .join("gcroots/base")
            .join(crate::store::revision_of(&nixpkgs));
        assert!(
            rev_roots.is_dir(),
            "per-revision base gcroots directory missing: {}",
            rev_roots.display()
        );
    }
}

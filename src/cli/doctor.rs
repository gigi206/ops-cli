//! `sbx doctor`: report the runtime prerequisites (user namespaces, bubblewrap, nix, engines,
//! resource limits) and fail hard when a load-bearing one is missing. The userns/engine probes it
//! reads are crate-root domain primitives (shared with the launch path); this module is their
//! human-facing report.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use crate::{
    Userns, config, nix_version, probe_userns, read_sysctl, sandbox, short_rev, storage, store,
    style,
};

/// Remediation for a missing capability-bearing user namespace — the boundary
/// the whole sandbox rests on — with the way to have one where the cause is the one named.
macro_rules! userns_remediation {
    ($how:literal) => {
        concat!(
            "enable capability-bearing unprivileged user namespaces ",
            "(no security boundary without them; no fallback): ",
            $how
        )
    };
}

/// Where the settings of the kernel are read.
const SYSCTLS: &str = "/proc/sys";

/// The settings of this host that can refuse a program an unprivileged user namespace, or strip the
/// one it gets, each as the kernel gives it. `None` for one this kernel does not have.
struct UsernsSettings {
    apparmor: Option<String>,
    /// Debian's own, which other distributions carry too.
    unprivileged: Option<String>,
    /// How many each user may have.
    max: Option<String>,
}

impl UsernsSettings {
    /// Read them under `sysctls` ([`SYSCTLS`]).
    fn read(sysctls: &str) -> Self {
        let read = |name: &str| read_sysctl(&format!("{sysctls}/{name}"));
        Self {
            apparmor: read("kernel/apparmor_restrict_unprivileged_userns"),
            unprivileged: read("kernel/unprivileged_userns_clone"),
            max: read("user/max_user_namespaces"),
        }
    }

    /// Whether AppArmor keeps the capabilities of a namespace from a program without a profile.
    fn restricted_by_apparmor(&self) -> bool {
        self.apparmor
            .as_deref()
            .is_some_and(store::apparmor_restricts)
    }

    /// Whether a user may have none at all.
    fn none_allowed(&self) -> bool {
        self.max.as_deref() == Some("0")
    }

    /// What to change on this host: one line for each setting that refuses the namespace, since
    /// lifting one leaves the others. Where none does, no setting is named: the cause is then
    /// something sbx has not read, and a command that changes nothing would be a guess.
    fn remediation(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.none_allowed() {
            out.push(userns_remediation!(
                "`sudo sysctl -w user.max_user_namespaces=15000`, which is 0 here and allows none. \
                 To keep it past the next boot, write it in a file of /etc/sysctl.d/"
            ));
        }
        if self.unprivileged.as_deref() == Some("0") {
            out.push(userns_remediation!(
                "`sudo sysctl -w kernel.unprivileged_userns_clone=1`. To keep it past the next \
                 boot, write it in a file of /etc/sysctl.d/"
            ));
        }
        if self.restricted_by_apparmor() {
            out.push(userns_remediation!(
                "an AppArmor profile allowing unprivileged userns for sbx, or `sudo sysctl -w \
                 kernel.apparmor_restrict_unprivileged_userns=0`, which lifts the restriction for \
                 every program. To keep that past the next boot, write it in a file of \
                 /etc/sysctl.d/"
            ));
        }
        if out.is_empty() {
            out.push(userns_remediation!(
                "no setting sbx reads refuses them here, so what surrounds sbx does: a container \
                 or a service that filters system calls, a security module, a kernel built without \
                 them. Allow them there, or run sbx outside it"
            ));
        }
        out
    }

    /// The context lines of the boundary. The count of namespaces is told where it allows none: any
    /// other is not a cause.
    fn notes(&self) -> Vec<String> {
        let max = self.max.as_ref().filter(|_| self.none_allowed());
        [
            (
                "kernel.apparmor_restrict_unprivileged_userns",
                self.apparmor.as_ref(),
            ),
            (
                "kernel.unprivileged_userns_clone",
                self.unprivileged.as_ref(),
            ),
            ("user.max_user_namespaces", max),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name} = {}", value?)))
        .collect()
    }
}

/// Remediation when the namespace itself is fine but a real launch still failed —
/// the fault is the engine, not the boundary.
const BWRAP_LAUNCH_REMEDIATION: &str = "bubblewrap is installed and user namespaces work, \
but launching a sandbox failed — check that bubblewrap is built to use unprivileged user \
namespaces (not a setuid helper) and review the messages above";

/// Remediation for an engine override sbx refused: the binary is present at the path the variable
/// names, and sbx will not silently substitute another one against the same store. An install hint
/// would be wrong here — nothing is missing — so the remedy names the two things that actually
/// clear it.
const NIX_OVERRIDE_REMEDIATION: &str = "fix the ownership or permissions of the nix binary \
SBX_NIX_BIN names (it must be owned by you or root, and not world-writable), or unset SBX_NIX_BIN \
to let sbx resolve nix itself";

/// The way out of a data directory sbx refused. The refusal, printed on stderr when the directory
/// was resolved, names the variable or the volume at fault and its own way out; this points there.
const DATA_DIR_REMEDIATION: &str = "clear the data-directory refusal printed above: it names the \
variable or the volume at fault, and how to fix it";

/// [`NIX_OVERRIDE_REMEDIATION`] for the sandbox engine.
const BWRAP_OVERRIDE_REMEDIATION: &str = "fix the ownership or permissions of the bubblewrap \
binary SBX_BWRAP_BIN names (it must be owned by you or root, and not world-writable), or unset \
SBX_BWRAP_BIN to let sbx resolve bubblewrap itself";

/// One preflight check: what was probed, how it came out, and the context lines under it.
///
/// The struct exists so `--json` and the human report answer from the *same* pass. A second pass
/// that re-probed for the document could disagree with the one the reader saw, and on a preflight
/// that is the worst possible place for two answers.
struct Check {
    name: String,
    /// `ok`, `warn` or `fail` — the machine-readable form of the `[ ok ]`/`[warn]`/`[FAIL]` tag.
    status: &'static str,
    detail: String,
    /// The `· …` lines under the check: context, never a verdict of their own.
    notes: Vec<String>,
}

/// The preflight report as it is built: it prints each check as it is decided (so a slow probe's
/// result appears before the next one starts) unless a document was asked for, in which case
/// nothing is printed and everything is collected.
struct Report<'a> {
    json: bool,
    pal: &'a style::Palette,
    checks: Vec<Check>,
}

impl<'a> Report<'a> {
    fn new(json: bool, pal: &'a style::Palette) -> Self {
        Report {
            json,
            pal,
            checks: Vec::new(),
        }
    }

    /// Record one check, printing it unless a document was asked for. The label is padded to the
    /// column every check shares, so the details line up whatever the probe was called.
    fn check(&mut self, status: &'static str, name: &str, detail: &str) {
        if !self.json {
            outln!("{}", check_line(self.pal, status, name, detail));
        }
        self.checks.push(Check {
            name: name.to_string(),
            status,
            detail: detail.to_string(),
            notes: Vec::new(),
        });
    }

    /// Add a context line under the check just recorded. A note with no check open is dropped in
    /// silence, which cannot happen from this module: every note here follows a check.
    fn note(&mut self, text: &str) {
        if !self.json {
            outln!("{}", note_line(self.pal, text));
        }
        if let Some(last) = self.checks.last_mut() {
            last.notes.push(text.to_string());
        }
    }

    /// Add a context line followed by lines meant to be copied as they stand: printed indented
    /// under it with no bullet and no styling, so a selection picks up nothing but their text. The
    /// document carries them in the same note, one per line.
    fn note_with_lines(&mut self, text: &str, lines: &[String]) {
        if !self.json {
            outln!("{}", note_line(self.pal, text));
            for line in lines {
                outln!("             {line}");
            }
        }
        if let Some(last) = self.checks.last_mut() {
            let mut note = text.to_string();
            for line in lines {
                note.push('\n');
                note.push_str(line);
            }
            last.notes.push(note);
        }
    }

    /// The document `--json` prints, once every check has been recorded. `remediation` is carried
    /// because it is the part a caller acts on: a red check says what is wrong, the hint says what
    /// to do, and splitting them across two outputs would make the document the less useful half.
    fn to_json(&self, remediation: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "checks": self
                .checks
                .iter()
                .map(|c| serde_json::json!({
                    "name": c.name,
                    "status": c.status,
                    "detail": c.detail,
                    "notes": c.notes,
                }))
                .collect::<Vec<_>>(),
            "ok": remediation.is_empty(),
            "remediation": remediation,
        })
    }
}

/// One check as the human report prints it: the tag, the name padded to the column every check
/// shares, and the detail.
///
/// The detail is written out by [`crate::diag::visible`]. It carries paths the environment places
/// and errors that quote them, and a line break there would start a line that reads as a check or a
/// note of its own. The report is one line per check by construction: a producer whose text spans
/// lines is split at its call, as the launch probe's stderr is, so no detail is meant to break.
/// Written out before it is painted, so the code hue the report adds is kept and only what the
/// value carried is escaped. The document `--json` prints keeps the detail as it is, since JSON
/// escapes it there.
fn check_line(pal: &style::Palette, status: &str, name: &str, detail: &str) -> String {
    let tag = match status {
        "ok" => tag_ok(pal),
        "warn" => tag_warn(pal),
        _ => tag_fail(pal),
    };
    if detail.is_empty() {
        format!("  {tag} {name}")
    } else {
        let detail = crate::diag::visible(detail);
        format!("  {tag} {name:<18}{}", style::prose(&detail, pal))
    }
}

/// A context line under a check, written out the way [`check_line`] writes a detail.
fn note_line(pal: &style::Palette, text: &str) -> String {
    let text = crate::diag::visible(text);
    format!("         {}", style::dim_prose(&format!("· {text}"), pal))
}

/// A colored `[ ok ]` status tag (green when the stream is a terminal, plain otherwise).
pub(super) fn tag_ok(p: &style::Palette) -> String {
    format!("{}[ ok ]{}", p.ok, p.reset)
}

/// A colored `[warn]` status tag (yellow when colored).
pub(super) fn tag_warn(p: &style::Palette) -> String {
    format!("{}[warn]{}", p.warn, p.reset)
}

/// A colored `[FAIL]` status tag (bold red when colored).
pub(super) fn tag_fail(p: &style::Palette) -> String {
    format!("{}[FAIL]{}", p.err, p.reset)
}

/// Report the runtime prerequisites and fail hard if a load-bearing one is
/// missing. Each failing check contributes its own remediation hint, so the
/// summary never points at the wrong cause.
pub(crate) fn doctor(json: bool) -> ExitCode {
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal() && !json);
    let (h, r) = (pal.head, pal.reset);
    if !json {
        outln!("{h}sbx doctor{r} — runtime preflight\n");
    }
    let mut rep = Report::new(json, &pal);

    let mut remediation: Vec<&str> = Vec::new();

    // The data directory, resolved once and reused for the engines and the store/channel
    // report below. Read-only in that it derives paths from the environment; resolving the
    // engines may materialize one sbx ships (the bundled-* builds), which is intended.
    let layout = store::Layout::from_env();

    // The sandbox engine itself. Hold the choice: a present engine is what lets the
    // boundary be proven by a real launch rather than a stand-in, and its source explains
    // which `bwrap` ran and why — the bundled engine, the host's, or an override.
    let bwrap = store::try_resolve_bwrap(layout.as_ref());
    match &bwrap {
        Ok(c) => {
            rep.check("ok", "bubblewrap", &c.path.display().to_string());
            let note = if c.apparmor_restricted {
                " — AppArmor userns restriction active (host engine required)"
            } else {
                ""
            };
            rep.note(&format!("{}{note}", c.source.label()));
        }
        Err(store::EngineMiss::NotFound) => {
            rep.check("fail", "bubblewrap", "not found");
            remediation.push("install bubblewrap (the sandbox engine)");
        }
        Err(store::EngineMiss::Refused { env, path, .. }) => {
            rep.check(
                "fail",
                "bubblewrap",
                &format!("refused: {env}={}", path.display()),
            );
            remediation.push(BWRAP_OVERRIDE_REMEDIATION);
        }
    }

    // The security boundary, proven the way sbx actually uses it: a real bwrap
    // launch through the argv builder. A hardened process (CapEff=0,
    // NoNewPrivs=1) proves the user namespace is capability-bearing more
    // conclusively than a raw `unshare` can — bubblewrap cannot nest its
    // namespaces on a cap-stripped one. The `unshare` stand-in survives only to
    // classify a failure (and as a launch's first answer, which falls back to this
    // same real launch when it says no). The sysctls are advisory context, and choose
    // the remediation hint.
    let settings = UsernsSettings::read(SYSCTLS);
    report_security_boundary(
        &mut rep,
        bwrap.as_ref().ok().map(|c| c.path.as_path()),
        &settings,
        &mut remediation,
    );
    for note in settings.notes() {
        rep.note(&note);
    }
    report_resource_limits(&mut rep, &config::global_limits(), layout.as_ref());
    // Read before anything later adds to it: what is recorded so far is the engine and the
    // boundary, and either one missing means no launch runs at all.
    let launches_run = remediation.is_empty();
    report_transparent_capture(
        &mut rep,
        launches_run,
        bwrap.as_ref().ok().map(|c| c.path.as_path()),
    );

    // The nix that drives the store. Its absence is load-bearing too — without
    // nix, sbx cannot provision a project's tools. Resolution follows override,
    // then an sbx-owned engine, then `PATH`; it makes no store or config change,
    // though a `bundled-nix` build materializes its embedded engine under
    // `<data>/engine/` on first use (idempotent), which a launch would do anyway.
    match store::try_resolve_nix(layout.as_ref()) {
        Ok(nix) => {
            rep.check("ok", "nix", &nix.display().to_string());
            if let Some(v) = nix_version(&nix) {
                rep.note(&v);
            }
        }
        Err(store::EngineMiss::NotFound) => {
            rep.check("fail", "nix", "not found");
            remediation.push("install nix (the store engine sbx drives daemonlessly)");
        }
        // Not "not found", and not an install hint: the engine is installed — sbx declined to run
        // the one the override names. Telling this user to install nix would send them after a
        // package they already have.
        Err(store::EngineMiss::Refused { env, path, .. }) => {
            rep.check("fail", "nix", &format!("refused: {env}={}", path.display()));
            remediation.push(NIX_OVERRIDE_REMEDIATION);
        }
    }

    // git fetches a remote plugin store (`sbx plugins store add`). It is not on the launch
    // path — a sandbox runs without it — so its absence is a feature gap reported for
    // context, never a boundary failure that blocks `sbx run`.
    match store::resolve_git() {
        Some(git) => {
            rep.check("ok", "git", &git.display().to_string());
            // Say it plainly even when present: unlike bubblewrap and nix above, git is not a
            // prerequisite — a sandbox launches without it. It only enables `sbx plugins store`.
            rep.note("optional — needed only for `sbx plugins store`, not to run a sandbox");
            if let Some(note) = bare_repository_note(safe_bare_repository(&git).as_deref()) {
                rep.note_with_lines(note, &[SAFE_BARE_REPOSITORY.to_string()]);
            }
        }
        None => rep.check(
            "warn",
            "git",
            "not installed, not on PATH, or refused for its ownership or mode (named above) — \
             optional, needed only for `sbx plugins store`",
        ),
    }

    // Where the user-owned store lives, and which channel revision it is pinned to.
    // Both are reported read-only: sbx creates the store lazily on first use and
    // seeds the channel lock on first launch, so their absence here is informational,
    // not a failure. The channel state is the host-level global lock (doctor has no
    // project context), shown straight from disk.
    match layout.as_ref() {
        Some(layout) => {
            let dir = layout.store_dir();
            let state = if dir.is_dir() {
                "present"
            } else {
                "absent — created on first use"
            };
            let origin = if store::data_dir_overridden() {
                ", via $SBX_DATA_DIR"
            } else {
                ""
            };
            rep.check(
                "ok",
                "store",
                &format!("{} ({state}{origin})", dir.display()),
            );
            match store::read_global_lock(layout) {
                Some((source, rev)) => rep.check(
                    "ok",
                    "channel",
                    &format!("{source} @ {} (locked)", short_rev(&rev)),
                ),
                None => rep.check("ok", "channel", "not yet resolved — seeded on first launch"),
            }
            report_distro(&mut rep, layout);
        }
        // A refused directory is not a missing one: the variable is set, sbx declined it, and every
        // command that needs the store stops, so it is a failed check with its remedy. Only a
        // machine that names no base at all is the warning.
        None if store::data_dir_refused() => {
            rep.check("fail", "store", "refused (the reason is printed above)");
            remediation.push(DATA_DIR_REMEDIATION);
            rep.check("warn", "channel", "unresolved (no data directory)");
        }
        None => {
            rep.check(
                "warn",
                "store",
                "unresolved (no $SBX_DATA_DIR, $XDG_DATA_HOME or $HOME)",
            );
            rep.check("warn", "channel", "unresolved (no data directory)");
        }
    }

    // A volume is never a prerequisite, so this line is always [ ok ]/[warn], never a failure: it
    // reports whether the data directory lives in a volume, and — when it does not — whether one
    // is worth adopting on this host. It is the standing discoverability anchor, so a data
    // directory the first launch left plain, or one that predates it, still sees the path here.
    report_storage(&mut rep);

    // The document is printed instead of the summary, not beside it: a caller asked for one
    // output, and the remediation it would otherwise miss rides inside it.
    if json {
        if let Err(code) = crate::print_json("doctor", &rep.to_json(&remediation)) {
            return code;
        }
        return if remediation.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    outln!();
    if remediation.is_empty() {
        outln!("sbx: prerequisites OK.");
        ExitCode::SUCCESS
    } else {
        crate::diag::error_in(
            crate::diag::Hue::Err,
            "sbx: missing prerequisite(s) — sbx CANNOT run until these are resolved:",
        );
        for hint in remediation {
            crate::diag::hint(&format!("       • {hint}"));
        }
        ExitCode::FAILURE
    }
}

/// Report whether a filtering launch can capture the traffic of a client that ignores the proxy
/// environment variables.
///
/// Context, never a prerequisite — the same standing as resource limits, and for the same reason:
/// where it is unavailable the cage still runs and still filters, the difference being that such a
/// client fails at `connect(2)` instead of being routed and named. Reported here because that is
/// otherwise invisible: a launch says nothing about it, precisely so a host without the machinery
/// is not nagged on every run.
///
/// The answer comes from actually installing the rules in the namespace of a throwaway `bwrap`,
/// joined the way a launch joins its cage's. Reading kernel
/// configuration instead would be inference: whether an unprivileged namespace may autoload the nat
/// modules is not stated in any single file, and it is the question that decides this.
///
/// `launches_run` is false when the engine or the boundary above failed. What a refused namespace
/// costs a launch is then left unsaid, in the verdict as in the notes: no launch runs, so a line
/// saying one runs without capture, or still filters through the proxy, would contradict the
/// failure printed above it.
///
/// `bwrap` is the engine the report resolved above; without one there is no namespace to probe,
/// and the answer is unknown.
fn report_transparent_capture(rep: &mut Report<'_>, launches_run: bool, bwrap: Option<&Path>) {
    // Recorded as the `capture` check rather than as a note: a note lands under whichever check
    // was recorded last, which would file this verdict under a neighbouring probe and leave a
    // consumer keyed on check names with no capture answer at all.
    let Some(bwrap) = bwrap else {
        rep.check(
            "warn",
            "capture",
            "unknown — no bubblewrap to probe the namespace with",
        );
        return;
    };
    // Through the running build rather than its path, which names nothing once the file has been
    // replaced (see [`sandbox::SELF_EXE`]).
    let exe = Path::new(sandbox::SELF_EXE);
    report_capture(rep, &sandbox::probe_capture(exe, bwrap), launches_run);
}

/// Record the `capture` check for what the probe answered, with the context that answer calls for.
fn report_capture(rep: &mut Report<'_>, support: &sandbox::CaptureSupport, launches_run: bool) {
    match support {
        sandbox::CaptureSupport::Ready => {
            rep.check(
                "ok",
                "capture",
                "a client that ignores the proxy variables is still routed",
            );
            rep.note("proven by installing the redirect rules in a throwaway namespace");
            return;
        }
        sandbox::CaptureSupport::NoNamespace(_) => rep.check(
            "warn",
            "capture",
            if launches_run {
                "sbx cannot configure the cage's network namespace, so a launch runs without capture"
            } else {
                "sbx cannot configure the cage's network namespace"
            },
        ),
        sandbox::CaptureSupport::NoNft | sandbox::CaptureSupport::Refused(_) => rep.check(
            "warn",
            "capture",
            "proxy-blind clients will fail to connect, not be routed",
        ),
    }
    match support {
        sandbox::CaptureSupport::NoNamespace(why) => rep.note(why),
        sandbox::CaptureSupport::Refused(why) => rep.note(&format!("the kernel refused: {why}")),
        sandbox::CaptureSupport::Ready | sandbox::CaptureSupport::NoNft => {}
    }
    let refused_namespace = matches!(support, sandbox::CaptureSupport::NoNamespace(_));
    if let Some(hint) = support.remediation()
        && (launches_run || !refused_namespace)
    {
        rep.note(hint);
    }
}

/// Report best-effort cgroup v2 resource limiting (anti-DoS). Unlike the security
/// boundary, resource limits are hardening: where they cannot be applied the cage
/// still runs, so an unavailable limiter is reported for context and never
/// recorded as a missing prerequisite. The probe launches a real transient scope,
/// so a green line means limiting actually works on this host.
fn report_resource_limits(
    rep: &mut Report<'_>,
    limits: &sandbox::cgroup::Limits,
    layout: Option<&store::Layout>,
) {
    // Reflect the *global* config's limits — they apply to every launch regardless of project,
    // and the live probe validates them, so a bad global value surfaces here. A trusted project
    // may further tune them per project; `sbx config` is the project-aware view.
    limit_lines(rep, sandbox::resource_limits(limits, layout));
}

/// The `resource limits` line of `report`, and what follows it.
fn limit_lines(rep: &mut Report<'_>, report: sandbox::LimitReport) {
    if report.verified {
        rep.check(
            "ok",
            "resource limits",
            &format!(
                "cage capped via a systemd scope ({})",
                report.properties.join(", ")
            ),
        );
        // The scope ran, but its cage would sit in the scope's own cgroup: said under the line,
        // since the limits hold for a cage that cannot mount and only a relaxed one can lift them.
        if let Some(note) = report.note {
            rep.note(&note);
        }
    } else if let Some(note) = report.note {
        rep.check("warn", "resource limits", &note);
        if let Some(remedy) = report.remedy {
            rep.note(remedy);
        }
    }
}

/// The host-level distribution image, when one is pinned: which image, which digest, and whether
/// its tree is unpacked.
///
/// Read straight from the shared lock, like the channel line above, because doctor has no project
/// context. A project that declares its own image pins it in its own lock, which this cannot see;
/// what it answers is the host-level question.
///
/// Silent when no image is pinned. Every other line here is a prerequisite, and a cage on the
/// hermetic nix userland has no distribution to check: a line reporting its absence would read as
/// something missing rather than as the ordinary case.
fn report_distro(rep: &mut Report<'_>, layout: &store::Layout) {
    use crate::sandbox::distro::store::{DERIVED_PREFIX, DISTRO_LOCK};
    let (locator, key) = match store::read_lock_lines(&layout.data_dir().join(DISTRO_LOCK)) {
        Ok(Some((locator, Some(key)))) => (locator, key),
        Ok(_) => return,
        Err(e) => {
            rep.check("warn", "distro", &e.to_string());
            return;
        }
    };
    // The store names a tree's directory after its key with *every* colon replaced, so a derived
    // userland's `derived:sha256:<hex>` becomes `derived-sha256-<hex>`. Replacing only the first
    // would name a directory that never exists and report an unpacked tree as missing.
    let dir = layout
        .distro_dir()
        .join(key.replace(':', "-"))
        .join("rootfs");
    let state = if dir.is_dir() {
        "unpacked"
    } else {
        "not unpacked — fetched on the next launch"
    };
    // Both prefixes come off, in that order: a derived key carries `sha256:` behind its own marker,
    // and stripping only the registry form would leave the word `derived` where the hash belongs.
    rep.check(
        "ok",
        "distro",
        &format!(
            "{locator} @ {} ({state})",
            short_rev(
                key.trim_start_matches(DERIVED_PREFIX)
                    .trim_start_matches("sha256:")
            )
        ),
    );
}

/// Report the storage posture: whether the data directory lives in an encapsulated volume, and
/// when it does not, whether one is available on this host. Read-only and best-effort — it reads
/// the pointer and probes capabilities, mounting nothing and creating nothing. Anchored to the
/// *default* data directory (where the image and pointer live), not the possibly-followed one.
fn report_storage(rep: &mut Report<'_>) {
    let Some(default_dir) = store::Layout::default_data_dir() else {
        return;
    };
    report_storage_in(rep, &default_dir);
}

/// The lines about the volume of `image`, mounted at `mount_point` with `options`, on a disk that
/// has `free` bytes left where that is known.
fn mounted_volume_lines(
    rep: &mut Report<'_>,
    image: &Path,
    mount_point: &Path,
    options: &str,
    free: Option<u64>,
) {
    let fs = storage::fs_kind(mount_point)
        .map(|k| k.name())
        .unwrap_or_else(|| "btrfs".to_string());
    let comp = storage::compression(mount_point).unwrap_or_else(|| "off".to_string());
    let detail = format!("type: volume ({fs}) at {}", mount_point.display());
    let wrong = if storage::is_read_only(options) {
        Some(storage::read_only_line(image))
    } else {
        free.and_then(|free| storage::little_room_line(image, free))
    };
    match wrong {
        Some(line) => {
            rep.check("warn", "storage", &detail);
            rep.note(&line);
        }
        None => rep.check("ok", "storage", &detail),
    }
    let room = free.map_or_else(String::new, |free| {
        format!(", on a disk with {} left", sandbox::human_bytes(free))
    });
    rep.note(&format!(
        "compression {comp}; the data directory costs the host a single inode{room}"
    ));
}

/// [`report_storage`] for the default data directory `default_dir`.
fn report_storage_in(rep: &mut Report<'_>, default_dir: &Path) {
    report_backing(rep, default_dir);
    for old in crate::cli::storage::kept_beside(default_dir) {
        rep.note(&format!(
            "the data an earlier `sbx storage migrate` set aside is at {} (`sbx storage status`)",
            old.display()
        ));
    }
}

/// What holds the data directory `default_dir`.
fn report_backing(rep: &mut Report<'_>, default_dir: &Path) {
    // Set to follow a volume? Read the pointer directly, so the answer stands even when the
    // volume happens to be unmounted right now. The type leads — `volume (<fs>)` here, `local
    // (<fs>)` below — the one distinction that says whether sbx manages the backing or borrows
    // the host's.
    //
    // A pointer that cannot be read is reported as one, never as no pointer: every launch refuses
    // on it, and that refusal sends its reader here, where a `local` line would contradict it.
    let pointer = match storage::read_pointer(default_dir) {
        Ok(pointer) => pointer,
        Err(e) => {
            rep.check(
                "warn",
                "storage",
                &format!(
                    "type: volume — the pointer `{}` cannot be read: {e}",
                    storage::POINTER
                ),
            );
            rep.note("every launch refuses until it can be read, rather than use an empty store");
            return;
        }
    };
    if let Some(image) = pointer {
        match storage::state(&image) {
            Ok(storage::State::Mounted {
                mount_point,
                options,
                ..
            }) => {
                let free = storage::free_bytes(&image);
                mounted_volume_lines(rep, &image, &mount_point, &options, free);
            }
            Ok(storage::State::Absent) => rep.check(
                "warn",
                "storage",
                &format!(
                    "type: volume — set to use {} but it does not exist",
                    image.display()
                ),
            ),
            Err(e) => rep.check(
                "warn",
                "storage",
                &format!(
                    "type: volume — set to use {}, but its state cannot be read: {e}",
                    image.display()
                ),
            ),
            Ok(_) => rep.check(
                "warn",
                "storage",
                &format!(
                    "type: volume — set to use {} but it is not mounted",
                    image.display()
                ),
            ),
        }
        return;
    }

    plain_directory_lines(rep, &storage::Preflight::probe(default_dir));
}

/// Report a data directory that no volume holds: it sits directly on a host filesystem — type
/// `local (<fs>)` — and the note says whether an encapsulated volume is worth adopting.
fn plain_directory_lines(rep: &mut Report<'_>, pre: &storage::Preflight) {
    let fs = pre
        .host_fs
        .map(|k| k.name())
        .unwrap_or_else(|| "unknown".to_string());
    let ty = format!("type: local ({fs})");

    if pre.host_fs.is_some_and(|k| k.is_ephemeral()) {
        // Checked before anything about volumes: that the data directory is in RAM outranks
        // whether one could be mounted, and a volume would not make it survive a reboot either.
        rep.check(
            "warn",
            "storage",
            &format!("{ty} — nothing here survives a reboot"),
        );
        rep.note("$SBX_DATA_DIR can point sbx at a directory that persists");
    } else if pre.host_fs.is_some_and(|k| k.is_cow()) {
        rep.check("ok", "storage", &format!("{ty} — already copy-on-write"));
        rep.note("an encapsulated volume would add little");
    } else if pre.recommends_volume() {
        rep.check(
            "ok",
            "storage",
            &format!("{ty} — a compressed btrfs volume is available"),
        );
        rep.note("adopt one with `sbx storage init`");
    } else if pre.wsl {
        // Before what a volume lacks here, which is nothing to put right.
        rep.check(
            "ok",
            "storage",
            &format!("{ty} — a plain directory, as sbx keeps it under WSL"),
        );
    } else if let Some(blocker) = pre.mount_blocker() {
        rep.check(
            "warn",
            "storage",
            &format!("{ty} — no encapsulated volume here: {blocker}"),
        );
        rep.note("$SBX_DATA_DIR can still point sbx at an existing btrfs mount");
    } else if pre.remote_session {
        // Mountable in principle, but udisks needs a local active session to do it unattended.
        rep.check(
            "ok",
            "storage",
            &format!("{ty} — a volume needs a local active session"),
        );
        rep.note("udisks asks for authentication over SSH; `sbx storage init` to try");
    } else if !pre.kernel_btrfs {
        rep.check(
            "ok",
            "storage",
            &format!("{ty} — btrfs kernel support not detected"),
        );
        rep.note("a mount would try to autoload it; `sbx storage init` to try");
    } else {
        rep.check("ok", "storage", &ty);
    }
}

/// Report the security boundary. When bubblewrap is present, a real launch
/// decides the green path and the `unshare` stand-in does not run at all. On
/// failure — or when there is no engine to launch — the stand-in classifies the
/// cause so the report blames the right layer and never the wrong one.
fn report_security_boundary(
    rep: &mut Report<'_>,
    bwrap: Option<&Path>,
    settings: &UsernsSettings,
    remediation: &mut Vec<&'static str>,
) {
    let Some(bwrap) = bwrap else {
        // No engine to launch: the stand-in is the only available signal for the
        // boundary. Report it for context (the missing-engine remediation is
        // already recorded), and still flag a broken namespace as its own fault.
        match probe_userns() {
            Userns::Ok => {
                // A check of its own rather than a note: a note lands under whichever check was
                // recorded last, the missing engine's here, and a reader keyed on check names
                // found no word about the boundary at all. The sysctls noted next go under it too.
                rep.check(
                    "warn",
                    "sandbox",
                    "not launched — there is no bubblewrap to launch one with",
                );
                rep.note("user namespaces: capability-bearing (cannot prove without bubblewrap)");
            }
            other => classify_namespace_failure(rep, &other, settings, remediation),
        }
        return;
    };

    match sandbox::smoke(bwrap) {
        Ok(report) if report.is_hardened() => {
            rep.check("ok", "sandbox", "bubblewrap launched a hardened process");
            rep.note("user namespaces: capability-bearing — proven by the launch");
            rep.note("no_new_privs set, every capability dropped");
            if report.host_home_absent {
                rep.note("host $HOME absent — the bind layout did not leak it");
            } else {
                rep.note("note: the host $HOME was visible inside the probe sandbox");
            }
        }
        Ok(report) => classify_launch_failure(rep, Some(&report.stderr), settings, remediation),
        Err(e) => {
            // The probe could not even spawn bwrap. Classified first and said why after, since a
            // note lands under whichever check was recorded last: said first, the reason went
            // under the engine's line, which had just reported the engine found.
            classify_launch_failure(rep, None, settings, remediation);
            rep.note(&format!("could not run the launch probe: {e}"));
        }
    }
}

/// A real launch did not yield a hardened process. A capability-bearing namespace
/// means the engine itself failed, so blame bubblewrap and surface its own
/// diagnosis; otherwise the namespace is the cause and is classified as such.
fn classify_launch_failure(
    rep: &mut Report<'_>,
    bwrap_stderr: Option<&str>,
    settings: &UsernsSettings,
    remediation: &mut Vec<&'static str>,
) {
    match probe_userns() {
        Userns::Ok => {
            rep.check(
                "fail",
                "sandbox",
                "bubblewrap could not launch a hardened process",
            );
            rep.note(
                "user namespaces: capability-bearing (the failure is in bubblewrap, not the namespace)",
            );
            for line in bwrap_stderr
                .unwrap_or_default()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(3)
            {
                rep.note(line);
            }
            remediation.push(BWRAP_LAUNCH_REMEDIATION);
        }
        other => classify_namespace_failure(rep, &other, settings, remediation),
    }
}

/// Report a user namespace that cannot bear the capabilities bubblewrap needs,
/// distinguishing outright absence from the capability-stripped case so the
/// remediation points at the real cause. The caller has already established the
/// namespace is not `Ok`.
fn classify_namespace_failure(
    rep: &mut Report<'_>,
    userns: &Userns,
    settings: &UsernsSettings,
    remediation: &mut Vec<&'static str>,
) {
    let detail = match userns {
        Userns::Unsupported => "cannot create one without privilege",
        Userns::CapStripped => "created but stripped of capabilities (restricted)",
        // The caller only reaches here with a non-`Ok` namespace; a transient
        // flip to `Ok` is still a failure to launch, so it is flagged, not hidden.
        Userns::Ok => "transient namespace probe failure",
    };
    rep.check("fail", "user namespaces", detail);
    if settings.restricted_by_apparmor() {
        report_apparmor_profile(rep);
    }
    remediation.extend(settings.remediation());
}

/// Print the AppArmor profile that grants `userns` to this binary, for a host whose AppArmor
/// restriction is in force.
///
/// It is the narrow form of the remedy [`UsernsSettings::remediation`] names beside the sysctl: the
/// sysctl lifts the restriction for every program on the host, the profile for this binary alone.
fn report_apparmor_profile(rep: &mut Report<'_>) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    match apparmor_profile(&exe) {
        Some(lines) => rep.note_with_lines(
            "to lift it for sbx alone, save this profile as /etc/apparmor.d/sbx, then run \
             `sudo apparmor_parser -r /etc/apparmor.d/sbx`:",
            &lines,
        ),
        None => rep.note(&format!(
            "to lift it for sbx alone, give {} an AppArmor profile that grants `userns`",
            exe.display()
        )),
    }
}

/// The AppArmor profile that lets the binary at `exe` create user namespaces with capabilities,
/// and confines it no further: `unconfined` keeps every other permission it has today.
///
/// `None` when the path cannot be written between the profile's double quotes as it stands: a
/// quote or a backslash would change what the profile says, one of `*?[]{}` is a pattern there,
/// quotes or not (`apparmor.d(5)`, "Globbing"), so the profile would attach to other files, or not
/// to this one, and a character
/// [`crate::diag::visible`] writes out (a line break, an escape sequence, a mark that reorders the
/// line) would reach the terminal or name another file once escaped, since these lines are printed
/// to be copied as they stand. The caller then names the remedy without writing it out, in a note
/// that writes the path out.
fn apparmor_profile(exe: &Path) -> Option<Vec<String>> {
    let path = exe.to_str()?;
    const NOT_LITERAL: [char; 8] = ['"', '\\', '*', '?', '[', ']', '{', '}'];
    if path.contains(NOT_LITERAL) || crate::diag::visible(path) != path {
        return None;
    }
    Some(vec![
        "abi <abi/4.0>,".to_string(),
        "include <tunables/global>".to_string(),
        format!("profile sbx \"{path}\" flags=(unconfined) {{"),
        "  userns,".to_string(),
        "}".to_string(),
    ])
}

/// The command that has the host's git read a bare repository only when it is named with
/// `--git-dir`, never one it finds in a directory.
const SAFE_BARE_REPOSITORY: &str = "git config --global safe.bareRepository explicit";

/// The value the host's `git` at `git` gives `safe.bareRepository`, asked outside any repository,
/// or `None` when it gives none. git honors that setting from the system and global files alone,
/// so a repository cannot turn it off.
fn safe_bare_repository(git: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new(git)
        .args(["config", "--get", "safe.bareRepository"])
        .current_dir("/")
        .env_remove("GIT_DIR")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The note `doctor` adds under git when the host's git reads a bare repository it finds in a
/// directory, given the value of its `safe.bareRepository`, or `None` when that is `explicit`.
///
/// A bare repository the cage plants in a project, below its root or beside a `.git` it breaks, which
/// no mount holds, is read by a git command run in its directory, its configuration and hooks with
/// it; sbx names it only once the cage has exited. With the setting, git refuses it, while submodules and worktrees keep working.
fn bare_repository_note(value: Option<&str>) -> Option<&'static str> {
    (value != Some("explicit")).then_some(
        "your git reads a bare repository it finds in a directory, one the cage could plant in a \
         project, where sbx names it only after the session; this has git refuse it:",
    )
}

#[cfg(test)]
mod tests {
    /// The note under git appears unless `safe.bareRepository` is `explicit`, which git reads
    /// case by case: it refuses `Explicit` as a bad value.
    #[test]
    fn the_bare_repository_note_appears_unless_git_refuses_them() {
        assert!(bare_repository_note(None).is_some());
        assert!(bare_repository_note(Some("all")).is_some());
        assert!(bare_repository_note(Some("Explicit")).is_some());
        assert!(bare_repository_note(Some("explicit")).is_none());
    }

    use super::*;

    /// A volume pointer that cannot be read is reported as one. Shown as no pointer, the line would
    /// read `local` while every launch refuses on that pointer, and the refusal names `sbx doctor`
    /// as the place to look: an `image` line that is not one quoted path, and a pointer that cannot
    /// be read at all.
    #[test]
    fn a_volume_pointer_that_cannot_be_read_is_reported_rather_than_shown_as_none() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        let pointer = dir.join(storage::POINTER);
        let mut wrong = Vec::new();
        for shape in ["malformed", "unreadable"] {
            match shape {
                "malformed" => std::fs::write(&pointer, "image = \"/vol/a.btrfs\" junk\n"),
                // A directory in the pointer's place reaches the read as an error for any uid,
                // where a file stripped of its permissions is read anyway by root.
                _ => std::fs::create_dir(&pointer),
            }
            .unwrap();
            let pal = style::Palette::plain();
            let mut rep = Report::new(true, &pal);
            report_storage_in(&mut rep, &dir);
            let check = rep.checks.last().expect("the storage line");
            if (check.name.as_str(), check.status) != ("storage", "warn")
                || !check.detail.contains("cannot be read")
            {
                wrong.push(format!("{shape}: [{}] {}", check.status, check.detail));
            }
            if pointer.is_dir() {
                std::fs::remove_dir(&pointer).unwrap();
            } else {
                std::fs::remove_file(&pointer).unwrap();
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A volume sbx is set to use is reported as it stands: an image that is gone, or one whose
    /// state cannot be read, is not "not mounted", which is what a mount would fix.
    #[test]
    fn an_adopted_image_that_is_gone_or_unusable_is_not_reported_as_unmounted() {
        let base = crate::testutil::TmpDir::new();
        let dir = base.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        let mut wrong = Vec::new();
        // Paths that are the same under any fixture root: one that cannot exist, and the root
        // directory, which exists for every uid and is no image.
        for (image, said) in [
            ("/nonexistent-by-construction/vol.btrfs", "does not exist"),
            ("/", "its state cannot be read"),
        ] {
            storage::write_pointer(&dir, Path::new(image)).unwrap();
            let pal = style::Palette::plain();
            let mut rep = Report::new(true, &pal);
            report_storage_in(&mut rep, &dir);
            let check = rep.checks.last().expect("the storage line");
            if check.status != "warn" || !check.detail.contains(said) {
                wrong.push(format!("{image}: [{}] {}", check.status, check.detail));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A host where no limit can be applied is warned, and told what would change it. It stays a
    /// warning: limits are not what the cage rests on.
    #[test]
    fn a_host_without_limits_is_told_what_would_give_them() {
        for remedy in [Some("do this"), None] {
            let pal = style::Palette::plain();
            let mut rep = Report::new(true, &pal);
            let report = sandbox::LimitReport {
                properties: Vec::new(),
                verified: false,
                note: Some("no session".to_string()),
                remedy,
            };
            limit_lines(&mut rep, report);
            let check = rep.checks.last().expect("the limits line");
            assert_eq!(
                (check.status, check.detail.as_str()),
                ("warn", "no session")
            );
            assert_eq!(check.notes, Vec::from_iter(remedy), "{remedy:?}");
        }
    }

    /// Under WSL the plain directory is what sbx keeps, whether the host could mount a volume or
    /// not: it is neither advised to adopt one nor warned about what one lacks.
    #[test]
    fn a_plain_directory_is_what_wsl_is_expected_to_have() {
        for udisks in [true, false] {
            for (wsl, status, said) in [
                (true, "ok", "a plain directory, as sbx keeps it under WSL"),
                (false, if udisks { "ok" } else { "warn" }, "volume"),
            ] {
                let pal = style::Palette::plain();
                let mut rep = Report::new(true, &pal);
                let pre = storage::Preflight {
                    kernel_btrfs: true,
                    loop_control: true,
                    udisks,
                    host_fs: Some(storage::FsKind::Ext),
                    shares_blocks: None,
                    remote_session: false,
                    wsl,
                };
                plain_directory_lines(&mut rep, &pre);
                let check = rep.checks.last().expect("the storage line");
                assert_eq!(check.status, status, "{}", check.detail);
                assert!(check.detail.ends_with(said) || !wsl, "{}", check.detail);
                assert!(check.detail.contains(said), "{}", check.detail);
            }
        }
    }

    /// A volume that takes no write is a warning, with the way back, one whose disk has little room
    /// left is another, and any other is a good line that gives that room.
    #[test]
    fn a_mounted_volume_that_takes_no_write_or_soon_will_not_is_a_warning() {
        let base = crate::testutil::TmpDir::new();
        let little = Some((1 << 30) - 1);
        let back = "`sbx storage up --image /images/vol.btrfs`";
        let soon = "the disk that holds /images/vol.btrfs has";
        let room = "a single inode, on a disk with 2.0 GiB left";
        for (options, free, status, told) in [
            ("rw,rw", Some(2 << 30), "ok", &[room][..]),
            ("rw,rw", None, "ok", &["a single inode"]),
            ("rw,rw", little, "warn", &[soon]),
            ("rw,ro", little, "warn", &[back]),
            ("rw,ro", None, "warn", &[back]),
        ] {
            let pal = style::Palette::plain();
            let mut rep = Report::new(true, &pal);
            let image = Path::new("/images/vol.btrfs");
            mounted_volume_lines(&mut rep, image, base.path(), options, free);
            let check = rep.checks.last().expect("the storage line");
            assert_eq!(
                (check.name.as_str(), check.status),
                ("storage", status),
                "{options}, {free:?}"
            );
            let notes = check.notes.join("\n");
            for phrase in [back, soon, room] {
                assert_eq!(
                    notes.contains(phrase),
                    told.contains(&phrase),
                    "{options}, {free:?}: {phrase}\n{notes}"
                );
            }
            assert!(told.iter().all(|phrase| notes.contains(phrase)), "{notes}");
        }
    }

    /// What a migration set aside is named under the storage line, whether a volume is followed or
    /// not.
    #[test]
    fn what_a_migration_set_aside_is_named_under_the_storage_line() {
        for pointer in [None, Some("image = \"/images/gone.btrfs\"\n")] {
            let base = crate::testutil::TmpDir::new();
            let root = std::fs::canonicalize(base.path()).unwrap();
            let dir = root.join("sbx");
            std::fs::create_dir(&dir).unwrap();
            if let Some(pointer) = pointer {
                std::fs::write(dir.join(storage::POINTER), pointer).unwrap();
            }
            let named = |dir: &Path| {
                let pal = style::Palette::plain();
                let mut rep = Report::new(true, &pal);
                report_storage_in(&mut rep, dir);
                let check = rep.checks.pop().expect("the storage line");
                assert_eq!(check.name, "storage");
                let told = |note: &String| note.contains("set aside");
                check.notes.into_iter().filter(told).collect::<Vec<_>>()
            };
            assert!(named(&dir).is_empty(), "{pointer:?}");
            let old = root.join("sbx.old-1767225600");
            std::fs::create_dir(&old).unwrap();
            let notes = named(&dir);
            assert!(
                notes.len() == 1 && notes[0].contains(&old.display().to_string()),
                "{pointer:?}: {notes:?}"
            );
        }
    }

    /// The profile names the binary's own path, and a path that would change what the profile
    /// says between its quotes gets none.
    #[test]
    fn the_apparmor_profile_names_the_binary_or_is_not_written() {
        let lines = apparmor_profile(Path::new("/home/you/.local/bin/sbx")).expect("a profile");
        assert!(
            lines.contains(
                &"profile sbx \"/home/you/.local/bin/sbx\" flags=(unconfined) {".to_string()
            ),
            "{lines:?}"
        );
        assert!(lines.contains(&"  userns,".to_string()), "{lines:?}");
        for path in [
            "/a\"b/sbx",
            "/a\\b/sbx",
            "/a\nb/sbx",
            "/a\x1b[31mb/sbx",
            "/a\u{2028}b/sbx",
            "/a\u{202e}b/sbx",
            "/a*/sbx",
            "/a?/sbx",
            "/[a]/sbx",
            "/{a,b}/sbx",
            "/@{HOME}/sbx",
        ] {
            assert_eq!(apparmor_profile(Path::new(path)), None, "{path:?}");
        }
    }

    /// What the human report prints is written out: a line break in a path the environment places
    /// would start a line that reads as a check or a note of its own, and an escape sequence would
    /// reach the terminal. One row per printer, each told apart by a phrase only it prints, under
    /// both palettes: painted, the line keeps the hue the report adds and carries no escape of the
    /// value's.
    #[test]
    fn what_the_human_report_prints_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let value = format!("/d/o\n{FORGED}\x1b[31m `code`");
        let mut wrong = Vec::new();
        for (palette, pal) in [
            ("plain", style::Palette::plain()),
            ("colored", style::Palette::colored()),
        ] {
            let own = [
                pal.name, pal.flag, pal.arg, pal.code, pal.head, pal.ok, pal.warn, pal.err,
                pal.dim, pal.reset,
            ];
            let rows = [
                (
                    "a check's detail",
                    check_line(&pal, "ok", "store", &format!("{value} (detail)")),
                    "(detail)",
                ),
                (
                    "a note",
                    note_line(&pal, &format!("{value} (note)")),
                    "(note)",
                ),
            ];
            for (what, line, phrase) in rows {
                let bare = own
                    .iter()
                    .filter(|s| !s.is_empty())
                    .fold(line.clone(), |l, s| l.replace(s, ""));
                if !line.contains(phrase)
                    || line.contains('\n')
                    || bare.contains('\x1b')
                    || !line.contains(pal.code)
                {
                    wrong.push(format!("{palette}, {what}: {line:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The document keeps a detail and a note as they are: JSON escapes a line break in a string, so
    /// a caller reading it gets the path the environment named, not the report's written-out form.
    #[test]
    fn the_document_keeps_what_the_report_writes_out() {
        let pal = style::Palette::plain();
        let mut rep = Report::new(true, &pal);
        rep.check("ok", "store", "/d/o\nx");
        rep.note("/d/o\ny");
        let doc = rep.to_json(&[]);
        assert_eq!(doc["checks"][0]["detail"], "/d/o\nx", "{doc:#}");
        assert_eq!(doc["checks"][0]["notes"][0], "/d/o\ny", "{doc:#}");
    }

    /// The `capture` check `doctor` records for a namespace the kernel refused, beside a boundary
    /// that held (`launches_run`) or one that failed.
    fn refused_namespace_capture(launches_run: bool) -> Check {
        let pal = style::Palette::plain();
        let mut rep = Report::new(true, &pal);
        let refused = sandbox::CaptureSupport::NoNamespace(
            "the cage's network namespace could not be joined (Operation not permitted)"
                .to_string(),
        );
        report_capture(&mut rep, &refused, launches_run);
        assert_eq!(rep.checks.len(), 1, "one check, the capture one");
        rep.checks.remove(0)
    }

    #[test]
    fn a_refused_namespace_beside_a_failed_boundary_says_nothing_of_a_launch() {
        let check = refused_namespace_capture(false);
        assert_eq!((check.name.as_str(), check.status), ("capture", "warn"));
        assert!(
            !check.detail.contains("launch"),
            "no launch runs on this host: {}",
            check.detail
        );
        for note in &check.notes {
            assert!(
                !note.contains("launch"),
                "no launch runs on this host: {note}"
            );
        }
    }

    /// When the launch probe cannot even start bubblewrap, the reason is said under the check the
    /// classification records, the boundary's, and not under the engine's line before it, which
    /// reported the engine found. A note lands under whichever check was recorded last, so the
    /// order is the whole fix, and it holds whatever the host's namespaces answer: both
    /// classifications record their check before anything is said under it.
    #[test]
    fn a_launch_probe_that_cannot_start_is_explained_under_the_boundary_it_failed() {
        let engine = Path::new("/nonexistent/sbx-doctor-test/bwrap");
        let pal = style::Palette::plain();
        let mut rep = Report::new(true, &pal);
        rep.check("ok", "bubblewrap", &engine.display().to_string());
        let mut remediation = Vec::new();
        let settings = UsernsSettings::read(SYSCTLS);
        report_security_boundary(&mut rep, Some(engine), &settings, &mut remediation);
        assert!(
            rep.checks[0].notes.is_empty(),
            "the engine's line took a note: {:?}",
            rep.checks[0].notes
        );
        let last = rep.checks.last().expect("the boundary's line");
        assert!(
            last.notes
                .iter()
                .any(|n| n.starts_with("could not run the launch probe")),
            "[{}] {} took no reason: {:?}",
            last.status,
            last.name,
            last.notes
        );
    }

    /// What is proposed for a refused namespace is the setting that refuses it on this host, every
    /// one of them, and none on a host whose settings allow it: the AppArmor key does not exist on
    /// a kernel hardened by another one. The profile follows the AppArmor restriction alone.
    #[test]
    fn a_refused_namespace_is_remedied_by_the_setting_that_refuses_it() {
        const APPARMOR: &str = "kernel/apparmor_restrict_unprivileged_userns";
        const CLONE: &str = "kernel/unprivileged_userns_clone";
        const MAX: &str = "user/max_user_namespaces";
        let all = [
            "user.max_user_namespaces=15000",
            "kernel.unprivileged_userns_clone=1",
            "kernel.apparmor_restrict_unprivileged_userns=0",
            "no setting sbx reads refuses them",
        ];
        for (set, proposed, noted) in [
            (
                &[(APPARMOR, "1"), (CLONE, "1"), (MAX, "9")][..],
                &all[2..3],
                2,
            ),
            (&[(APPARMOR, "0"), (CLONE, "0"), (MAX, "9")], &all[1..2], 2),
            (&[(CLONE, "1"), (MAX, "0")], &all[..1], 2),
            (&[(APPARMOR, "2"), (CLONE, "0"), (MAX, "0")], &all[..3], 3),
            (&[(APPARMOR, "0"), (CLONE, "1"), (MAX, "9")], &all[3..], 2),
            (&[(APPARMOR, "yes")], &all[3..], 1),
            (&[], &all[3..], 0),
        ] {
            let sysctls = crate::testutil::TmpDir::new();
            for dir in ["kernel", "user"] {
                std::fs::create_dir(sysctls.join(dir)).unwrap();
            }
            for (name, value) in set {
                std::fs::write(sysctls.join(name), format!("{value}\n")).unwrap();
            }
            let settings = UsernsSettings::read(sysctls.path().to_str().unwrap());
            let pal = style::Palette::plain();
            let mut rep = Report::new(true, &pal);
            let mut remediation = Vec::new();
            classify_namespace_failure(&mut rep, &Userns::Unsupported, &settings, &mut remediation);
            let named: Vec<&str> = all
                .into_iter()
                .filter(|key| remediation.iter().any(|line| line.contains(key)))
                .collect();
            assert_eq!(named, proposed, "{set:?}: {remediation:#?}");
            assert_eq!(remediation.len(), proposed.len(), "{remediation:#?}");
            let profile = rep.checks[0]
                .notes
                .iter()
                .any(|n| n.contains("for sbx alone"));
            assert_eq!(profile, proposed.contains(&all[2]), "{set:?}");
            assert_eq!(
                settings.notes().len(),
                noted,
                "{set:?}: {:?}",
                settings.notes()
            );
        }
    }

    /// With no bubblewrap to launch, what is said about the boundary goes under a check of its own
    /// and not under the missing engine's line. Where the stand-in finds a capability-bearing
    /// namespace, no other check is recorded, so its word and the sysctls after it would be filed
    /// under `bubblewrap`. A host whose stand-in answers otherwise records the failed namespace
    /// check either way, so only the first kind of host can show the difference.
    #[test]
    fn with_no_engine_the_boundary_is_reported_under_a_check_of_its_own() {
        let pal = style::Palette::plain();
        let mut rep = Report::new(true, &pal);
        rep.check("fail", "bubblewrap", "not found");
        let mut remediation = Vec::new();
        let settings = UsernsSettings::read(SYSCTLS);
        report_security_boundary(&mut rep, None, &settings, &mut remediation);
        assert!(
            rep.checks[0].notes.is_empty(),
            "the missing engine's line took a note: {:?}",
            rep.checks[0].notes
        );
        assert!(
            rep.checks.len() > 1,
            "nothing was recorded about the boundary"
        );
    }

    #[test]
    fn a_refused_namespace_beside_a_working_boundary_says_what_a_launch_loses() {
        let check = refused_namespace_capture(true);
        assert_eq!((check.name.as_str(), check.status), ("capture", "warn"));
        assert!(
            check.detail.contains("a launch runs without capture"),
            "{}",
            check.detail
        );
        assert!(
            check
                .notes
                .iter()
                .any(|n| n.contains("a launch still filters")),
            "{:?}",
            check.notes
        );
    }
}

//! What every integration suite shares: how a test says it did not run, where it puts its files,
//! and what the command tree is.
//!
//! Three things live here, each because a second copy of it drifts:
//!
//! * The **skip macros**, and the two gates built on them — `probe_or_skip!` for a host that
//!   cannot build a cage, `need_reachable!` for a remote that is not answering. A gate has to
//!   return from the test, so both are macros: a helper returning `bool` leaves the `return` at the
//!   call site, and a site that leaves it out does not fail, it runs the body anyway and reports a
//!   defect that is really an absent prerequisite. A probe that failed on a download is the
//!   network's skip, not the host's: [`probe`] tells the two apart, with the reading of nix's
//!   download faults the heavier e2es share, [`transient_fetch_failure`], and [`probe_with`] does
//!   the same for a verb that reports nix's failure in a sentence of its own.
//! * The **fixture directory**, in [`fixture`].
//! * The **command tree**. `tests/help.rs` and `tests/completion.rs` each assert a property over
//!   every command and subcommand, so both need the same answer to "what is the command tree?".
//!   Two copies drift, and a sweep walking a stale tree reports a coverage it does not have —
//!   which is exactly what a hand-written list did here before, missing a third of the surface
//!   while its header claimed to enumerate all of it.
//!
//! A shared test module is compiled *into* each test binary rather than linked once, so an item
//! only one suite needs is dead code in the others — hence the module-wide allow, which says
//! nothing about the crate itself.
#![allow(dead_code)]

// The skip macros, included rather than linked: an integration test is its own crate and cannot see
// into the binary's `testskip` module, so both halves of the suite compile the same text. One
// definition -- a second copy would drift, and a skip counted by one half and not the other is
// worse than no count at all. Reach them with `#[macro_use] mod common;`.
include!("../../src/testskip.rs");

// Where a fixture tree lives, included for the same reason: this module needs the root to isolate a
// launch's global config, and a second spelling of it would put that isolation somewhere the rest
// of the suite does not clean.
include!("../../src/testroot.rs");

/// Create a FIFO at `path`, and the directories above it, with no writer: a reader that opens it
/// without `O_NONBLOCK` waits for one for good.
pub fn make_fifo(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt as _;
    std::fs::create_dir_all(path.parent().expect("a path with a parent")).expect("its directory");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("a path without NUL");
    // SAFETY: `mkfifo` only creates a FIFO at the given NUL-terminated path.
    assert_eq!(
        unsafe { libc::mkfifo(name.as_ptr(), 0o600) },
        0,
        "mkfifo {}",
        path.display()
    );
}

/// Gate a test on this host being able to build a cage, skipping it — with the probe's own
/// diagnosis — when it cannot.
///
/// `$probe` is an expression yielding a [`std::process::Output`] from a launch the test does not
/// otherwise need, conventionally `sbx run -- true`; on a capable host it also seeds the base
/// userland, so the gate doubles as the warm-up the real launch would otherwise pay for. The macro
/// expands to that `Output`, for the callers that go on to read what the probe printed.
///
/// A macro rather than a helper returning `bool`, because the gate has to leave the **test**. A
/// helper leaves the `return` at the call site, where it can be forgotten -- and a forgotten
/// `return` does not fail: it runs the body against a host that cannot support it and reports a
/// real defect. `$what` names the test in the skip line, which is the only record a skipped run
/// leaves behind.
///
/// A probe that failed on a download is not a host that cannot sandbox. The first launch fetches
/// the userland, and a cache that drops a connection halfway fails it as surely as a refused user
/// namespace does. Read as incapable, that turned an e2e into a skip on a capable runner, and made
/// `SBX_REQUIRE_CAPABLE` fail a run over the network. [`probe`] decides, and may evaluate `$probe`
/// a second time, so the expression must be a launch that can be repeated.
#[allow(unused_macros)]
macro_rules! probe_or_skip {
    ($what:literal, $probe:expr $(,)?) => {
        match $crate::common::probe(|| $probe) {
            $crate::common::Probe::Ran(probe) => probe,
            $crate::common::Probe::Unreachable(why) => {
                skip_unreachable!(
                    concat!(
                        "skipping ",
                        $what,
                        ": the launch failed on a download, twice ({})"
                    ),
                    why
                );
                return;
            }
            $crate::common::Probe::Incapable(why) => {
                skip_incapable!(
                    concat!("skipping ", $what, ": host cannot sandbox ({})"),
                    why
                );
                return;
            }
        }
    };
}

/// Gate a test on a remote it needs being available, skipping it when the remote is not.
///
/// `$available` is the caller's own predicate — the binary cache answers, GitHub still has quota,
/// a public echo server is up — and reads in the positive, so the macro name and the condition
/// agree. The reason is written out at each site rather than derived, because "unreachable" alone
/// does not say which remote went missing.
///
/// A macro for the reason `probe_or_skip!` is one: the gate returns from the test, and that
/// `return` must not be something a site can leave out.
#[allow(unused_macros)]
macro_rules! need_reachable {
    ($available:expr, $($reason:tt)+) => {
        if !$available {
            skip_unreachable!($($reason)+);
            return;
        }
    };
}

/// What a capability probe found, as [`probe`] reads it.
#[derive(Debug)]
pub enum Probe {
    /// The launch succeeded. Its output is kept for the callers that read what it printed.
    Ran(Output),
    /// The launch failed on a download, again on the second try. Carries the lines that say so.
    Unreachable(String),
    /// The launch failed for a reason of the host's. Carries its whole stderr.
    Incapable(String),
}

/// Run a capability probe and say whether a failure is the host's or the network's.
///
/// A launch that failed on a download is run once more. nix has retried each download by then, so
/// one more launch is a fresh start rather than a sixth attempt: it begins the fetch again and
/// keeps every path the first one finished. A second failure on a download is the network's
/// answer, and goes to [`skip_unreachable!`], which counts it and never enforces it. Anything else
/// is the host's, exactly as before.
///
/// The limit this draws: a regression that breaks substitution itself, a wrong substituter for one,
/// fails on a download every time and so reads as unreachable, which `SBX_REQUIRE_CAPABLE` does not
/// turn into a failure. It still lands in the skip report, once per probing test. So does a host
/// with a dead extra substituter beside a working cache, when the working one had nothing to serve
/// and a build nix then ran failed for a reason of the host's. Where the working cache served
/// anything, [`cache_given_up`] leaves the failure to the host, which is wrong when the dead cache
/// was the only one holding what nix then built.
pub fn probe(launch: impl FnMut() -> Output) -> Probe {
    probe_with(launch, download_fault)
}

/// [`probe`], with what reads a download fault out of a failure's stderr given: [`download_fault`]
/// for a launch, whose stderr is nix's own, and [`metadata_fetch_fault`] for `sbx upgrade`, which
/// folds nix's stderr into a sentence of its own.
pub fn probe_with(mut launch: impl FnMut() -> Output, fault: fn(&[u8]) -> Option<String>) -> Probe {
    let mut out = launch();
    if !out.status.success() && fault(&out.stderr).is_some() {
        out = launch();
    }
    if out.status.success() {
        return Probe::Ran(out);
    }
    match fault(&out.stderr) {
        Some(lines) => Probe::Unreachable(lines),
        None => Probe::Incapable(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
    }
}

/// A launch that does nothing, run only to find out whether this host can build a cage at all: what
/// [`probe_or_skip!`] is handed. On a capable host it also warms the userland cache under `data`
/// and creates the project's own tree there, so the launch a test is about starts promptly.
///
/// Hands back the launch's own [`Output`] rather than a verdict, so the gate can quote what the
/// refusal said: "host cannot sandbox" on its own names no cause, and the cause is the only part a
/// reader of a skipped run does not already know.
pub fn sandbox_probe(project: &std::path::Path, data: &std::path::Path) -> Output {
    sbx_command(&["run", "--", "true"])
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx run")
}

/// nix's word for a closure it could not fetch: one of the paths it needed came from no cache.
const NO_SUBSTITUTER: &str = "there is no substituter that can build it";

/// The lines of a failed launch's stderr that show it failed on a download, or `None` when it
/// failed for another reason.
///
/// nix's stderr reaches the launch's unchanged, because provisioning inherits it, and three shapes
/// mean a download. `sbx upgrade` is the exception: it folds nix's stderr onto one line, so its
/// failures are read by [`metadata_fetch_fault`] instead.
///
/// * an `error:` line [`transient_fetch_failure`] reads as a fault of the moment, such as a resumed
///   download the cache answers with a 416;
/// * nix's [`NO_SUBSTITUTER`] error, when the stderr also shows a download that failed and no
///   definite HTTP answer. It follows a dropped download, and it is also the one `error:` line nix
///   prints when it realises a path that no reachable cache offers: the download is then named only
///   in `warning:` lines;
/// * a binary cache nix gave up on before it set out to build the closure itself, with no other
///   cache serving it anything ([`cache_given_up`]). The build that follows fails on a line that
///   names no download, so what is quoted is the warning in which nix gave the cache up.
///
/// The third is what a cache that answers nothing at all produces. Measured with nix 2.34.5 against
/// one that refused every connection, GitHub reachable: five warnings on the cache's
/// `nix-cache-info`, then `these 396 derivations will be built`, then, 3 s later and 24 s after the
/// launch began, a `hash mismatch in fixed-output derivation` on a bootstrap source, followed by
/// `Cannot build` for each derivation above it. The launch's `nix build` passes no `--max-jobs`, so
/// nothing keeps that bootstrap from starting. How long it runs when no step breaks early is not
/// measured, and [`probe`] runs it twice.
///
/// A download named in a `warning:` line is not enough on its own. nix warns for every retry,
/// including the ones that then succeed, so a launch that fetched its userland with one retry and
/// was then refused a user namespace carries that warning too. Reading it as the network's would
/// take that failure away from `SBX_REQUIRE_CAPABLE`. The one warning read is the one in which nix
/// says it gave a cache up, and only when nix then failed a build of its own.
fn download_fault(stderr: &[u8]) -> Option<String> {
    let stderr = String::from_utf8_lossy(stderr);
    let errors: Vec<&str> = stderr
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("error:"))
        .collect();
    let unreachable =
        errors.iter().any(|line| line.contains(NO_SUBSTITUTER)) && transient_fetch_failure(&stderr);
    if !unreachable && !transient_fetch_failure(&errors.join("\n")) {
        return cache_given_up(&stderr, &errors);
    }
    let named: Vec<&str> = errors
        .into_iter()
        .filter(|line| line.contains(NO_SUBSTITUTER) || transient_fetch_failure(line))
        .collect();
    Some(named.join("\n"))
}

/// What nix fetches first from each binary cache, named in the warning of every failed attempt.
const CACHE_INFO: &str = "/nix-cache-info'";

/// How a warning on a download nix will try again ends. The last attempt's does not.
const RETRYING: &str = "; retrying";

/// nix's word for a closure it set out to build itself.
const WILL_BE_BUILT: &str = "will be built";

/// nix's word for the paths a cache that answered will serve, after `these N paths` or `this path`.
const WILL_BE_FETCHED: &str = "will be fetched";

/// The warnings in which nix gave a binary cache up, when it then set out to build the closure
/// itself with no other cache serving it anything, and failed, or `None`.
///
/// nix asks each cache for its [`CACHE_INFO`] before anything else, and warns at every attempt that
/// fails. Each attempt it will follow with another says so ([`RETRYING`]); the last does not, and
/// nix drops the cache for the rest of the run. With no cache left it builds the whole closure from
/// source, says so ([`WILL_BE_BUILT`]), and fails on whichever bootstrap step breaks first.
///
/// A cache that still answers changes what that build means: nix builds what no cache it reached
/// offered, and the one it gave up may have held none of it. Such a cache shows in the paths nix
/// says it will fetch ([`WILL_BE_FETCHED`]), printed after the paths it will build, and one such
/// line anywhere in the stderr is enough. nix records the [`CACHE_INFO`] of a cache that answered
/// on disk and, while that record is current, does not ask for it again, so the warning that gives
/// a cache up names one that has not answered, and whatever nix fetched came from another. sbx
/// realises the userland one attribute at a time, each in a `nix build` of its own, so the fetch
/// can sit in an earlier invocation than the build.
///
/// Each warning that gives a cache up passes through [`transient_fetch_failure`], so a cache that
/// answered with a definite HTTP status, a substituter URL that does not exist, stays the host's.
/// nix's own failure is required too: a launch whose build nix finished, and that the host then
/// refused, carries the same warnings.
fn cache_given_up(stderr: &str, errors: &[&str]) -> Option<String> {
    if errors.is_empty() {
        return None;
    }
    let mut given_up = Vec::new();
    let mut built = false;
    for line in stderr.lines().map(str::trim_start) {
        if line.starts_with("warning:") && line.contains(CACHE_INFO) && !line.contains(RETRYING) {
            if !transient_fetch_failure(line) {
                return None;
            }
            given_up.push(line);
        } else if line.contains(WILL_BE_FETCHED) {
            return None;
        } else if !given_up.is_empty() && line.contains(WILL_BE_BUILT) {
            built = true;
        }
    }
    built.then(|| given_up.join("\n"))
}

/// What `sbx upgrade` writes before nix's own words when a `nix flake metadata` it ran failed:
/// `` `nix flake metadata <ref>` failed: ``.
const METADATA_RUN: &str = "`nix flake metadata ";
const METADATA_FAILED: &str = "` failed: ";

/// What `sbx upgrade` writes instead when it killed a `nix flake metadata` at its deadline:
/// `` `nix flake metadata <ref>` did not answer within <n> seconds and was killed ``.
const METADATA_STALLED: &str = "` did not answer within ";

/// What `sbx upgrade` writes when nix could not reach the source and answered from its cache:
/// `` `nix flake metadata <ref>` could not be checked: nix could not reach the source and answered
/// from its cache (<nix's warnings>) ``.
const METADATA_UNCHECKED: &str = "` could not be checked: ";

/// nix's error in a failed `sbx upgrade`, when every `nix flake metadata` it ran that failed did so
/// on a download, or `None` when one failed for another reason, or none ran.
///
/// `sbx upgrade` resolves the nixpkgs channel and each `flake:` package with `nix flake metadata`,
/// and reports a failure as a sentence of its own: `` `nix flake metadata <ref>` failed: ``, then
/// nix's stderr folded onto the same line, its retry warnings and its error together
/// (`metadata_failed`, in `src/sandbox/flake.rs`). [`download_fault`] reads whole `error:` lines and
/// finds none there. This reads only what follows that sentence, so it cannot misread a launch,
/// whose stderr keeps nix's lines apart.
///
/// What counts is nix's error: the text from the first `error:` that opens one of its messages to
/// the end of the line, read by [`transient_fetch_failure`], veto included. The retry warnings
/// before it do not count, for the reason they do not in [`download_fault`]. In nix 2.34 a warning
/// opens on `warning:` alone, in older releases on `warning: error:`, and one may carry a `(curl
/// error: …)` inside, so an `error:` after `warning:` or `curl` opens nothing.
///
/// A resolution sbx killed at its deadline is the network's as well, and it is quoted whole, since
/// nix gave no error. nix gives up on its own, well within the deadline, a fetch it cannot start or
/// one that stops, so one still running then is a download too slow to finish, or a source too slow
/// to unpack on a busy runner. A resolution nix answered from its cache, which `sbx upgrade`
/// refuses, is quoted whole too: nix could not reach the source, and only its warnings say so.
///
/// Every failed resolution has to read as a download. `sbx upgrade` rolls several at once, and a
/// `flake:` reference answered with a 404 is a regression even when the channel's fetch failed
/// beside it.
///
/// Measured with nix 2.34.5, each shape ending on `error: … while fetching the input '…' error:
/// unable to download '…':` and its reason: behind a proxy that refuses every connection, four
/// `warning: unable to download '…': Could not connect to server (7) …; retrying` then `Could not
/// connect to server`; behind a proxy whose name does not resolve, `Could not resolve hostname (6)
/// Could not resolve proxy: …`; behind one that accepts and never answers, `Timeout was reached
/// (28) Connection timed out after 15001 milliseconds`, 79 seconds in. The deadline's sentence was
/// measured with the deadline brought down to two seconds. A GitHub API quota that ran out has not
/// been measured: if it answers 403, the veto reads it as the host's, as every failure here was
/// read before.
pub fn metadata_fetch_fault(log: &[u8]) -> Option<String> {
    let log = String::from_utf8_lossy(log);
    let mut faults = Vec::new();
    for line in log.lines() {
        let Some(run) = line.find(METADATA_RUN) else {
            continue;
        };
        let Some(failed) = line[run..].find(METADATA_FAILED) else {
            if line[run..].contains(METADATA_STALLED) || line[run..].contains(METADATA_UNCHECKED) {
                faults.push(line[run..].trim_end());
            }
            continue;
        };
        match nix_error(&line[run + failed + METADATA_FAILED.len()..]) {
            Some(error) if transient_fetch_failure(error) => faults.push(error),
            _ => return None,
        }
    }
    (!faults.is_empty()).then(|| faults.join("\n"))
}

/// The error in nix's stderr once folded onto one line: from the first `error:` that opens one of
/// its messages, to the end. A message opens the text or follows a space, and an `error:` after
/// `warning:` or `curl` is inside a warning ([`metadata_fetch_fault`] says which).
fn nix_error(folded: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(i) = folded[from..].find("error:") {
        let at = from + i;
        let before = &folded[..at];
        let word = before.trim_end();
        if word.is_empty()
            || (before.ends_with(' ') && !word.ends_with("warning:") && !word.ends_with("curl"))
        {
            return Some(&folded[at..]);
        }
        from = at + "error:".len();
    }
    None
}

/// Whether a failed build log shows a *transient* upstream-download fault — a truncated tarball,
/// a reset connection, an upstream stall — rather than a real failure of the code under test. The
/// heavy `flake:` e2es fetch tens of megabytes of nixpkgs per fresh run, so an occasional
/// truncated download from a busy mirror is a property of the network, not a regression. A build
/// that fails *only* with one of these signatures should skip (never turn the suite red); a build
/// that fails for any other reason — or succeeds with the wrong output — must still assert.
pub fn transient_fetch_failure(log: &str) -> bool {
    const SIGNATURES: [&str; 8] = [
        "Truncated tar archive",
        "unexpected end-of-file",
        "unexpected EOF",
        "Connection reset by peer",
        "Couldn't resolve host",
        "Connection timed out",
        "transferred only",
        "unable to download",
    ];
    // `unable to download` is nix's wrapper around every fetch failure, and it carries the reason
    // after it: `Couldn't resolve host` on one run and `HTTP error 404` on another. A definite
    // client answer is not a property of the network. A 404 or a 403 is a URL this code fabricated
    // or a release that moved, which is precisely the regression these e2es exist to catch, and
    // reading it as transient turned that regression into a green skip. A 408 and a 429 are the
    // two 4xx that *are* about the moment, so they are left to the signatures above.
    const DEFINITE: [&str; 5] = [
        "HTTP error 400",
        "HTTP error 401",
        "HTTP error 403",
        "HTTP error 404",
        "HTTP error 410",
    ];
    if DEFINITE.iter().any(|s| log.contains(s)) {
        return false;
    }
    SIGNATURES.iter().any(|s| log.contains(s))
}

/// The fixture directory every suite creates its trees under, in one definition.
pub mod fixture;

/// The project-under-test harness the host-side verb suites drive, in one definition.
pub mod project;

/// The pseudo-terminal the interactive suites drive a launch through, in one definition.
pub mod pty;

/// The stand-in session the suites of the verbs that reach one answer with, in one definition.
pub mod standin;

/// The host processes an end-to-end launch leaves running, found and ended by fingerprint, in one
/// definition.
pub mod procs;

use std::process::{Command, Output};

/// `path` as one word of a shell script: single-quoted, each quote inside closed, escaped and
/// reopened. The fixture root comes from the environment, so it may hold a blank or a quote, and an
/// unquoted path in a driven script would then split or run as code.
///
/// It may also hold a byte that is not UTF-8, which the `String` a script is written in cannot
/// carry. Each such byte is spliced into the word by a `printf` command substitution, so the word
/// still names the path's own bytes rather than the replacement character `display()` would put.
pub fn sh(path: &std::path::Path) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    let mut word = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        if !chunk.valid().is_empty() {
            let _ = write!(word, "'{}'", chunk.valid().replace('\'', r"'\''"));
        }
        for byte in chunk.invalid() {
            let _ = write!(word, "\"$(printf '\\{byte:03o}')\"");
        }
    }
    if word.is_empty() {
        word.push_str("''");
    }
    word
}

/// A word of a driven command line, quoted the same way.
pub fn sh_word(word: &str) -> String {
    sh(std::path::Path::new(word))
}

// The environment a test hands to the host's git, one definition shared with the unit tests: the
// launchers below hold it, and so does the `git` a fixture builds its repository with.
include!("../../src/testgit.rs");

/// Whether a working `git` is on `PATH`: one that runs and answers `--version`. A git that is
/// there but fails would otherwise fail a test at its first `git_run`, as though the test had.
pub fn git_works() -> bool {
    git()
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Run `git <args>` in `dir`, asserted to have succeeded. A failure shows both streams: git says
/// why on either, `nothing to commit` on stdout and most errors on stderr.
#[track_caller]
pub fn git_run(dir: &std::path::Path, args: &[&str]) {
    let out = git()
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed ({}):\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Hold an `sbx` a test runs to what the test names, rather than to what the environment of whoever
/// runs the suite carries. Every shared launcher goes through it: [`sbx`], [`isolated_sbx`] and
/// [`project::Project::cmd_in`].
///
/// The locale is pinned rather than inherited. The cage honors the host's locale, so a provisioned
/// tool's output is translated on a developer machine that is not set to English, and an assertion
/// on that output then fails for a reason that has nothing to do with sbx. `C.UTF-8` keeps messages
/// English while staying UTF-8-clean.
///
/// Each inherited `SBX_*` variable is removed, but for [`SBX_VARIABLES_KEPT`]. `SBX_DATA_DIR` wins
/// over `XDG_DATA_HOME`, so on a machine that exports it the data home a fixture names is never read,
/// and the test reads and writes that machine's data directory instead. An override such as
/// `SBX_NET=none` or `SBX_ENV_<NAME>`, exported to try something, wins over the configuration every
/// test writes. An override added to sbx is held out without being listed here.
///
/// A test that needs one of them sets it afterwards, since [`Command::env`] keeps the last value.
///
/// The host's git is held as [`pin_host_git`] says.
pub fn pin_inherited_environment(cmd: &mut Command) -> &mut Command {
    pin_environment(cmd, std::env::vars_os().map(|(name, _)| name))
}

/// The `SBX_*` variables a test leaves as it finds them: the engines this machine runs a cage with,
/// and what the suite itself is run under.
const SBX_VARIABLES_KEPT: [&str; 5] = [
    "SBX_NIX_BIN",
    "SBX_BWRAP_BIN",
    "SBX_REQUIRE_CAPABLE",
    "SBX_SKIP_LOG",
    "SBX_TEST_TMPDIR",
];

/// A session bus nobody serves. What a launch refuses is announced on the desktop by default, and a
/// test provokes refusals: each would be raised on the desktop of whoever runs the suite, and what
/// sbx writes on its stderr in place of a notification would depend on there being a desktop.
pub const NO_SESSION_BUS: &str = "unix:path=/nonexistent/bus";

/// [`pin_inherited_environment`] for a command that would inherit the variables of these names. It
/// reaches no desktop either ([`NO_SESSION_BUS`]); a test that wants the real one names it.
pub fn pin_environment(
    cmd: &mut Command,
    inherited: impl Iterator<Item = std::ffi::OsString>,
) -> &mut Command {
    for name in inherited {
        let kept = SBX_VARIABLES_KEPT.iter().any(|kept| name == *kept);
        if name.as_encoded_bytes().starts_with(b"SBX_") && !kept {
            cmd.env_remove(name);
        }
    }
    // Removed whether it is inherited or not, which is what shows a launcher going through here.
    pin_host_git(cmd)
        .env("LC_ALL", "C.UTF-8")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_SESSION_BUS)
        .env_remove("LANG")
        .env_remove("SBX_DATA_DIR")
}

/// Run the binary under test with `args`.
///
/// It is held as [`isolated_sbx`] says. Without that, a verb that reads the global config — the apps
/// a completion offers, the profiles a listing names — answers out of the developer's own
/// `~/.config/sbx`, and the assertion then measures that machine.
pub fn sbx(args: &[&str]) -> Output {
    sbx_command(args).output().expect("spawn sbx")
}

/// The command [`sbx`] runs, for a caller that hands it to [`output_ok`].
pub fn sbx_command(args: &[&str]) -> Command {
    let mut cmd = isolated_sbx("");
    cmd.args(args);
    cmd
}

/// The binary under test, held as [`isolate`] says.
///
/// A variable the caller sets again afterwards wins, since [`Command::env`] keeps the last value.
pub fn isolated_sbx(prefix: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbx"));
    isolate(&mut cmd, prefix);
    cmd
}

/// Hold `cmd`, an `sbx` or a program that starts one, to a global config, a trust store and a data
/// directory of the test tree, `<prefix>isolated-config`, `-state` and `-data`, rather than to the
/// developer's own.
///
/// A launch in a project that carries a config otherwise looks its trust marker up in their
/// `~/.local/state/sbx`. Reading a configuration resolves the data directory, for the plugins
/// installed there, and mounts the volume it points at: in their own, that is their volume, and
/// their password asked for. What else would be inherited is held as [`pin_inherited_environment`]
/// says.
pub fn isolate(cmd: &mut Command, prefix: &str) {
    for (var, dir) in [
        ("XDG_CONFIG_HOME", "isolated-config"),
        ("XDG_STATE_HOME", "isolated-state"),
        ("XDG_DATA_HOME", "isolated-data"),
    ] {
        let path = fixture_root().join(format!("{prefix}{dir}"));
        std::fs::create_dir_all(&path)
            .unwrap_or_else(|e| panic!("`{}` cannot be created: {e}", path.display()));
        cmd.env(var, path);
    }
    pin_inherited_environment(cmd);
}

/// Whether GitHub's API will still answer, which for a `mise:aqua:` tool or a `github:` flake
/// reference is not the same question as whether it is reachable.
///
/// The unauthenticated quota is sixty requests an hour **per address**, and it is shared with
/// everything else on the host: another suite, a `nix flake metadata`, a person probing by hand. A
/// tool declared `mise:aqua:` resolves its release through that API, and nix resolves a `github:`
/// reference through it too, the default nixpkgs channel among them, so a spent quota fails the
/// install or the roll while `cache.nixos.org` stays perfectly reachable. That is a red no code
/// change can clear, and it belongs to the same family as an unreachable cache.
///
/// Read from `rate_limit`, whose own request costs nothing and whose `remaining` is a documented
/// field, rather than from an upstream error message that is part of no contract. Best effort in
/// one direction only: no `curl`, no answer, or an answer that will not parse all say the quota is
/// fine, so this can only ever turn a failure into a counted skip, never the reverse.
///
/// The margin is the point, and a bare "any budget left" was not one. Resolving a `mise:aqua:`
/// release is several requests, not one, so a test admitted on the strength of a single remaining
/// call spends the budget partway through and fails on the half it could not finish — after the
/// gate has already answered that the quota was fine. That is the shape this whole function exists
/// to prevent, arriving through the gate itself, and it reads as an unstable test rather than as
/// the exhausted shared resource it is: a different suite each time, always one of the `aqua:`
/// family, never reproducible alone. Requiring room for a whole resolution makes the skip land
/// before the work instead of during it.
pub fn github_api_has_quota() -> bool {
    let Ok(out) = std::process::Command::new("curl")
        .args([
            "-s",
            "--max-time",
            "10",
            "https://api.github.com/rate_limit",
        ])
        .output()
    else {
        return true;
    };
    quota_remaining(&String::from_utf8_lossy(&out.stdout))
        .is_none_or(|remaining| remaining >= AQUA_RESOLVE_BUDGET)
}

/// The room one `mise:aqua:` test needs left in the hourly budget before it is worth starting.
///
/// Not one: a release resolution is several requests. Not the whole suite's need either, which
/// would skip a run that could have finished — each test asks this for itself, immediately before
/// its own work, so what has to fit is one resolution and not five.
const AQUA_RESOLVE_BUDGET: u32 = 5;

/// The `core` budget left, read out of a `rate_limit` body. `None` when the body says nothing this
/// can be read from, which the caller treats as "fine" rather than as an accusation.
///
/// Its own function so the rule is held by a test rather than by the endpoint: a probe that has to
/// spend the very budget it reports, to prove it reads it correctly, is not a test.
pub fn quota_remaining(body: &str) -> Option<u32> {
    // Parsed and read by key, `resources.core.remaining`: every resource carries a `remaining` of
    // its own, and the one that governs a release download is `core`'s.
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    u32::try_from(body["resources"]["core"]["remaining"].as_u64()?).ok()
}

/// The first `nft` on `PATH`, where a launch looks for the one that installs its capture redirect,
/// or `None` on a host without nftables. Without it a launch wires no capture tap, and says nothing.
pub fn nft_on_path() -> Option<std::path::PathBuf> {
    on_path("nft")
}

/// The first `bwrap` on `PATH`, or `None` on a host without bubblewrap.
pub fn bwrap_on_path() -> Option<std::path::PathBuf> {
    on_path("bwrap")
}

/// The first `python3` on `PATH`, or `None` on a host without one.
pub fn python3_on_path() -> Option<std::path::PathBuf> {
    on_path("python3")
}

/// The first program called `name` in a directory of `PATH`, as [`program_in`] finds it.
fn on_path(name: &str) -> Option<std::path::PathBuf> {
    program_in(name, &std::env::var_os("PATH")?)
}

/// The first program called `name` in a directory of the `PATH` value `path`, as a launch's own
/// search finds it: in an absolute entry, a regular file this process may execute. An entry that
/// is not absolute, the empty one included, names a directory relative to wherever the test runs,
/// and the launch reads none. A file this process may not execute is passed over, as the launch
/// passes over it: taken, it would name a program the launch never runs, and a test that runs it
/// itself waits on a program that never started.
///
/// The launch also refuses a program owned by another user than this one or root, or writable by
/// all, and an entry under the project it runs in, which this does not.
pub fn program_in(name: &str, path: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| executable(p))
}

/// Copy the program at `from` to `to` for a launch to run, ready to execute when this returns.
pub fn copy_program(from: &std::path::Path, to: &std::path::Path) {
    std::fs::copy(from, to)
        .unwrap_or_else(|e| panic!("copy {} to {}: {e}", from.display(), to.display()));
    settle_program(to);
}

/// Run the program just written at `path`, with `--version` alone, until the kernel starts it.
///
/// A suite's cases are threads of one process. While the descriptor a program is written through is
/// open, a neighbour's fork copies it, and the kernel refuses to execute (`ETXTBSY`) a file some
/// process still holds open for writing, until that child executes a program of its own. A launch
/// makes that exec in the middle of its own work and fails on it, which [`probe`] reads as a host
/// that cannot sandbox: the test then skips on a host able to run it. An exec that succeeds says no
/// such descriptor is left, and none can appear after it.
pub fn settle_program(path: &std::path::Path) {
    for _ in 0..100 {
        match Command::new(path).arg("--version").output() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!("run {}: {e}", path.display()),
            Ok(_) => return,
        }
    }
    panic!("{} stayed held open for writing", path.display());
}

/// Whether `p` is a regular file this process may execute. `access(2)` answers, weighing this uid
/// and its groups against the owner, group and other bits together, as a mode test does not.
fn executable(p: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path; `access` only reads and returns a status.
    std::fs::metadata(p).is_ok_and(|m| m.is_file())
        && unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
}

pub fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `path` as a TOML string, quoted and escaped by the `toml` crate, for a config a test writes by
/// hand. The fixture root is wherever the environment puts it (`SBX_TEST_TMPDIR`, else the cache
/// home), and a `"` or a `\` in it, written between two quotes, would end the string early or
/// start an escape. Rust's `{:?}` is no substitute: it writes a control character as `\u{1b}`,
/// which TOML refuses.
///
/// A TOML document is UTF-8, so a path that is not cannot be written at all: the failure is
/// located at the line that called this.
#[track_caller]
pub fn toml_str(path: &std::path::Path) -> String {
    toml::Value::String(path.to_str().expect("a fixture path is UTF-8").to_owned()).to_string()
}

/// `text` as a TOML string, quoted and escaped by the `toml` crate, for a value a fixture writes
/// into a manifest or a config: a `"` or a `\` in it would otherwise end the string early or start
/// an escape.
pub fn toml_text(text: &str) -> String {
    toml::Value::String(text.to_owned()).to_string()
}

// A fixture path as a `file://` URL, one definition shared with the unit tests.
include!("../../src/testurl.rs");

// An executable a test writes for another program to start, one definition shared with the unit
// tests.
include!("../../src/testexec.rs");

/// What a `--json` verb printed on stdout, parsed.
///
/// A document that does not parse fails the test with the exit status and both streams. The parse
/// error alone says where the document broke, which for a run that failed is the first byte of an
/// empty stdout, while the reason sits on stderr.
///
/// The failure is located at the line that called this. A `match` rather than `unwrap_or_else`
/// because `#[track_caller]` does not reach into a closure: a panic there is located here.
#[track_caller]
pub fn json_of(out: &Output) -> serde_json::Value {
    match serde_json::from_slice(&out.stdout) {
        Ok(document) => document,
        Err(e) => panic!(
            "stdout is not a JSON document ({e}); sbx {}:\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

/// Leave `from` open in the program `cmd` starts, as its descriptor `at` and without close-on-exec,
/// the way a shell's `exec 9<file` leaves a file it opened.
///
/// `dup2` onto the descriptor it copies does nothing, its close-on-exec flag included, so when
/// `from` already is `at` the flag is cleared instead. Left to `dup2`, the `exec` would close that
/// copy, and a test asserting that the program never sees it would pass with nothing to close.
pub fn hold_open_at(cmd: &mut Command, from: std::os::fd::RawFd, at: std::os::fd::RawFd) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: `fcntl` and `dup2` are async-signal-safe and allocate nothing, which is all a
    // `pre_exec` closure may do between `fork` and `exec`.
    unsafe {
        cmd.pre_exec(move || {
            let done = if from == at {
                libc::fcntl(at, libc::F_SETFD, 0)
            } else {
                libc::dup2(from, at)
            };
            match done {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            }
        });
    }
}

/// Run `cmd` to completion, asserted to have succeeded.
///
/// An assertion on what a verb printed reads its output, not its exit status: a verb that prints the
/// expected lines and then fails passes it, and an assertion that something is absent passes on any
/// run that failed before printing it. A run the test expects to succeed goes through here, and a
/// failure is located at the line that called this, with the arguments, the status and both
/// streams.
#[track_caller]
pub fn output_ok(cmd: &mut Command) -> Output {
    let out = cmd.output().expect("spawn sbx");
    if !out.status.success() {
        let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
        panic!(
            "sbx {} failed ({}):\n{}{}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    out
}

/// Whether an attached shell has printed a prompt into `out` and is ready to be driven.
///
/// The last character of a shell prompt is bash's `\$`, which it renders `#` when the euid is 0 and
/// `$` otherwise — the cage's own rc sets `PS1='(\h) \w\$ '`, and the fallback `bash-5.x\$ ` ends
/// the same way. A wait that looked for `$` alone therefore never fired where the in-cage user is
/// root: the script was never written, and the failure read as a shell that never came up, with its
/// prompt sitting in the transcript the assertion printed.
///
/// Asked of the transcript's end, the prompt's last character and the space after it, because a
/// launch prints before its shell does and what it prints carries both characters: a nixpkgs flake
/// reference names its package after a `#`. A wait that took either character anywhere in the
/// transcript fired on that line, before the shell was up, and the supervisor, which discards
/// type-ahead as it takes the terminal, dropped the script.
pub fn shell_prompt_seen(out: &[u8]) -> bool {
    out.ends_with(b"$ ") || out.ends_with(b"# ")
}

/// A process's start-time ticks — field 22 of `/proc/<pid>/stat`.
///
/// This is what pairs with a pid to name one *incarnation* of a process across pid reuse, so it is
/// what a fabricated session record has to carry for sbx to accept the record as live, and what
/// [`write_session_record`] reads.
///
/// Field 2 (`comm`) is the process name in parentheses and may itself contain spaces and `)`, so
/// splitting the whole line on whitespace is wrong. Everything after the *final* `)` is clean, and
/// field 3 (state) is the first token there — which puts field 22 twentieth.
///
/// A failure is located at the line that called this. A `match` rather than `unwrap_or_else`
/// because `#[track_caller]` does not reach into a closure.
#[track_caller]
pub fn start_ticks(pid: u32) -> u64 {
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) => panic!("cannot read /proc/{pid}/stat: {e}"),
    };
    let after = &stat[stat.rfind(')').expect("a stat line carries a comm field") + 1..];
    after
        .split_whitespace()
        .nth(19)
        .expect("a stat line carries field 22")
        .parse()
        .expect("start ticks are a number")
}

/// The table at `keys` in the TOML file at `path`. A failure is located at the line that asked.
#[track_caller]
pub fn table_at(path: &std::path::Path, keys: &[&str]) -> toml::Table {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => panic!("cannot read {}: {e}", path.display()),
    };
    let mut table: toml::Table = match toml::from_str(&text) {
        Ok(table) => table,
        Err(e) => panic!("{} does not parse: {e}\n{text}", path.display()),
    };
    for key in keys {
        table = match table.remove(*key) {
            Some(toml::Value::Table(inner)) => inner,
            other => panic!("{key} is {other:?} in {}:\n{text}", path.display()),
        };
    }
    table
}

/// Register a session of `pid` in the registry under `data`, an `XDG_DATA_HOME`: the record a
/// launch writes, its `runtime` as written there (`project`, `global-app:<name>`) and `project`'s
/// raw bytes hex-encoded, so a path that is not UTF-8 or carries a newline reads back as itself.
/// A fabricated record keeps what a test is about apart from the registration machinery, which is
/// exercised elsewhere.
///
/// sbx accepts the record as live while `pid` is still the process whose start ticks it carries,
/// so `pid` is one the test keeps running: its own, or a child it holds. `detached` is left out,
/// which the registry reads as a session in the foreground.
///
/// A failure is located at the line that called this.
#[track_caller]
pub fn write_session_record(
    data: &std::path::Path,
    pid: u32,
    runtime: &str,
    project: &std::path::Path,
) {
    use std::os::unix::ffi::OsStrExt as _;
    let start = start_ticks(pid);
    let dir = data.join("sbx").join("sessions");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("cannot create the session registry {}: {e}", dir.display());
    }
    let hex: String = project
        .as_os_str()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let record = dir.join(format!("{pid}-{start}"));
    let text = format!("kind=run\npid={pid}\nstart={start}\nruntime={runtime}\nproject={hex}\n");
    if let Err(e) = std::fs::write(&record, text) {
        panic!("cannot write the session record {}: {e}", record.display());
    }
}

/// `cmd` run while a launch holds `lock` shared: what it wrote to stderr, the lock let go once it
/// says it waits for it, or after a minute with nothing said.
pub fn behind_a_held_lock(mut cmd: Command, lock: &std::path::Path) -> String {
    use std::io::BufRead as _;
    let held = std::fs::File::create(lock).unwrap();
    held.lock_shared().unwrap();
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sbx");
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    while let Ok(line) = rx.recv_timeout(std::time::Duration::from_secs(60)) {
        let waiting = line.contains("store lock");
        lines.push(line);
        if waiting {
            break;
        }
    }
    drop(held);
    lines.extend(rx.iter());
    child.wait().expect("wait for sbx");
    lines.join("\n")
}

/// The candidate names the completion oracle offers after `path`, for the given cursor word.
///
/// The oracle exits 0 whatever it is asked, its one refusal being a missing `--`, which this always
/// sends, so a run that failed is a fault, and fails the test. Read as an empty menu, it would end
/// [`walk`] at `path`, and the sweeps over the tree would pass without reaching anything below it.
pub fn oracle(path: &[String], cursor: &str) -> Vec<String> {
    let mut argv: Vec<String> = vec!["__complete".into(), "--".into()];
    argv.extend(path.iter().cloned());
    argv.push(cursor.to_string());
    let borrowed: Vec<&str> = argv.iter().map(String::as_str).collect();
    stdout_of(&output_ok(&mut sbx_command(&borrowed)))
        .lines()
        .map(|l| l.split_once('\t').map_or(l, |(name, _)| name).to_owned())
        .collect()
}

/// Every command path the binary's completion can reach, found by walking it from the root.
///
/// The sweeps run over this rather than over a list kept by hand, so they cover whatever the binary
/// actually offers: a subcommand added tomorrow is swept the day it lands. The `help` verb mirrors
/// the whole tree beneath itself, so the walk covers each path twice, once directly and once
/// through `sbx help ...`; a caller wanting only the pages filters the mirrored half out.
///
/// Only names that resolve to a page are descended into: the menus also hold value vocabulary —
/// live ids, literal targets — that is machine state, not command tree, and walking into it would
/// loop on a real registry the moment one exists.
///
/// What this is **not**: an independent enumeration. The oracle and the help table are both fed by
/// the same page table, so a walk cannot notice a verb the dispatcher accepts and the table never
/// heard of. It answers "what does the binary declare?", and the sweeps assert that everything
/// declared behaves; the other direction is a property of the dispatch, not of a list.
///
/// The tree is walked once per test binary, and each caller gets its own copy: it is the binary's
/// own, which a run does not change, and the sweeps that ask for it run side by side.
pub fn walk() -> Vec<Vec<String>> {
    static WALKED: std::sync::OnceLock<Vec<Vec<String>>> = std::sync::OnceLock::new();
    WALKED.get_or_init(walk_from_root).clone()
}

/// The walk [`walk`] runs once: from the root, into each path the oracle offers that names a page.
fn walk_from_root() -> Vec<Vec<String>> {
    use std::collections::HashMap;

    /// Whether a path names a page, and so is command tree rather than a value.
    ///
    /// A leading `help` is stripped before asking, because it is exactly what the page tree does
    /// not contain: `sbx help` has no page of its own (`sbx help help` is refused), so probing the
    /// path verbatim would answer "not a page" for `help` and prune the mirrored half of the tree —
    /// the half this walk exists to cover.
    ///
    /// A flag is never a page, and is not asked about. A name is either a page, which `sbx help`
    /// shows under its header, or a name `sbx help` refuses as having none: any other answer is a
    /// fault, and fails the test. Read as "not a page", it would take the name's whole subtree out
    /// of the sweeps without a word.
    ///
    /// Each question is asked once, and `answered` keeps the answers: a path under `help` asks what
    /// the same path without it asks, so one half of the tree reads what the other half was told.
    fn is_page(path: &[String], answered: &mut HashMap<Vec<String>, bool>) -> bool {
        if path.last().is_some_and(|w| w.starts_with('-')) {
            return false;
        }
        let under_help = path.first().is_some_and(|w| w == "help");
        let probed = &path[usize::from(under_help)..];
        // `sbx help` itself: a real verb, and the root of the mirror.
        if probed.is_empty() {
            return under_help;
        }
        if let Some(&page) = answered.get(probed) {
            return page;
        }
        let mut argv = vec!["help"];
        argv.extend(probed.iter().map(String::as_str));
        let out = sbx(&argv);
        let (stdout, stderr) = (stdout_of(&out), String::from_utf8_lossy(&out.stderr));
        let page =
            if out.status.success() && stdout.contains(&format!("sbx {} —", probed.join(" "))) {
                true
            } else if out.status.code() == Some(2) && stderr.starts_with("sbx: no help for ") {
                false
            } else {
                panic!(
                    "`sbx {}` neither showed a page nor said there is none ({}):\n{stdout}{stderr}",
                    argv.join(" "),
                    out.status
                );
            };
        answered.insert(probed.to_vec(), page);
        page
    }
    let mut answered = HashMap::new();
    let mut found: Vec<Vec<String>> = Vec::new();
    let mut pending: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(path) = pending.pop() {
        // A tree this deep would mean the walk is looping, not that the CLI grew: stop loudly
        // rather than spin (an earlier `help` that offered itself did exactly that).
        assert!(path.len() < 6, "the completion tree loops at {path:?}");
        for child in oracle(&path, "") {
            let mut deeper = path.clone();
            deeper.push(child);
            if !is_page(&deeper, &mut answered) {
                continue;
            }
            pending.push(deeper.clone());
            found.push(deeper);
        }
    }
    found
}

/// Every page path the binary declares, the `help`-mirrored half dropped — the command tree as a
/// reader meets it. `sbx help` has no page of its own, so it is absent by the same filter.
pub fn page_paths() -> Vec<Vec<String>> {
    walk()
        .into_iter()
        .filter(|p| p.first().is_none_or(|w| w != "help"))
        .collect()
}

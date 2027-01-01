//! `sbx upgrade self`: replace the running sbx with what the release it was published as serves
//! now.
//!
//! The release is the one stamped into the build ([`crate::release`]). A rolling tag (`latest`,
//! `nightly`) is fetched again; a version tag is followed to the newest stable release. A build from
//! source carries no release and is refused, and so is a binary its user cannot replace: the Lima
//! guest's, which provisioning installs as root, or one a package manager placed.
//!
//! The steps are `install.sh`'s, through the fetcher sbx already drives, and a check before the
//! rename that the script does not make. The `.sha256` published beside the asset is read first, always afresh, since a rolling tag keeps its address while its
//! content changes. When it names the bytes running now, nothing is downloaded. Otherwise the asset
//! is fetched into sbx's store with that digest handed to nix, so a mismatched download never lands.
//! Its copy is written beside the binary, run once with `--version`, and renamed over it only if
//! that run succeeds within a deadline and names the release it was fetched from: a binary that
//! cannot run here never replaces one that can, and the next upgrade, which follows the release
//! the binary names, neither moves to another release nor finds none to follow.
//!
//! What the checksum proves is integrity, not authenticity. It comes from the same release as the
//! binary, so it catches a download corrupted or cut short, not a release that was tampered with,
//! which is the limit `install.sh` states for the same check. Like every fetch nix makes for sbx, a
//! redirect may also leave `https://` without a word (see [`crate::sandbox::nixhub::fetch_url_text`]).
//!
//! The rename gives the path a new file and leaves the old one to whatever still runs it, so a
//! session started before the upgrade goes on with the sbx it started with until it ends.

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::release::{self, Channel, Release};
use crate::sandbox::{atomicfile, nixhub};
use crate::store::{self, Layout};
use crate::{diag, layout_or_fail};

/// Where a release's files are fetched from.
struct Source {
    /// The base of the download addresses: `<download>/<tag>/<asset>`.
    download: String,
    /// The base of the releases API, whose `<api>/latest` names the newest stable release.
    api: String,
}

impl Source {
    /// The addresses GitHub serves `repo`'s releases at, the ones `install.sh` uses.
    fn github(repo: &str) -> Self {
        Self {
            download: format!("https://github.com/{repo}/releases/download"),
            api: format!("https://api.github.com/repos/{repo}/releases"),
        }
    }
}

/// The asset a release publishes for this binary's architecture, named as `install.sh` names it.
fn asset() -> String {
    format!("sbx-linux-{}", std::env::consts::ARCH)
}

/// What one run found, and what it did about it.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// The release serves the bytes running now.
    Current,
    /// A version tag that no stable release ranks above: `newest` is the newest one.
    NoNewer { newest: String },
    /// The binary was replaced, and the new one reports `to` as its version.
    Replaced { to: String },
    /// A dry run only: `tag` serves another build than the one running, and nothing was fetched.
    Available { tag: String },
}

/// One upgrade: which release to follow, through which tools, and which file it replaces.
struct Upgrade<'a> {
    release: Release,
    source: Source,
    nix: &'a Path,
    layout: &'a Layout,
    /// The file the new binary is renamed over.
    target: &'a Path,
    /// The bytes running now, hashed to tell whether the release still serves them:
    /// `/proc/self/exe`, which names them even when the path has moved on.
    running: &'a Path,
    /// Whether to replace the binary, or stop at saying a newer one is served.
    mode: crate::sandbox::RollMode,
    /// How long the new binary's `--version` run may take: [`VERSION_DEADLINE`].
    version_deadline: std::time::Duration,
}

/// How long the downloaded binary may take to answer `--version` before it is killed and the
/// upgrade refused. The run prints one line from a file written a moment before, so an answer
/// comes far inside it; a binary that does not answer leaves the command waiting on nothing.
const VERSION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// The line `sbx upgrade self` ends a replacement on, naming the binary it replaced. Written out:
/// the binary is wherever its user installed it.
fn replaced_line(target: &Path, from: &str, to: &str) -> String {
    format!(
        "sbx: replaced {}: {from} → {to}",
        diag::visible_path(target)
    )
}

/// `sbx upgrade self`: find the binary to replace, then fetch and install what its release serves.
///
/// Under [`crate::sandbox::RollMode::DryRun`] it stops once it knows whether the release serves
/// another build: the checksum and, for a version tag, the releases API are read, and nothing is
/// downloaded or replaced. A binary its user could not replace is still checked, and the reason a
/// real run would refuse is said beside the answer.
pub(crate) fn upgrade_self_cmd(mode: crate::sandbox::RollMode) -> ExitCode {
    let Some(release) = release::PUBLISHED else {
        diag::error(
            "sbx: upgrade self: this sbx was built from source rather than published as a \
             release, so there is no release for it to follow. Rebuild it from its source, or \
             install a published build with the installation script.",
        );
        return ExitCode::FAILURE;
    };
    let (target, unreplaceable) = match replaceable_target() {
        Ok(target) => (target, None),
        Err(why) if !mode.applies() => (PathBuf::from("/proc/self/exe"), Some(why)),
        Err(why) => {
            diag::error(&format!("sbx: upgrade self: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let layout = match layout_or_fail() {
        Ok(layout) => layout,
        Err(code) => return code,
    };
    let nix = match store::try_resolve_nix(Some(&layout)) {
        Ok(nix) => nix,
        Err(miss) => {
            diag::error(&format!(
                "sbx: upgrade self: {}, and the download goes through it. See `sbx doctor`.",
                miss.clause("nix")
            ));
            return ExitCode::FAILURE;
        }
    };
    let from = release::version_line();
    let run = Upgrade {
        release,
        source: Source::github(release.repo),
        nix: &nix,
        layout: &layout,
        target: &target,
        running: Path::new("/proc/self/exe"),
        mode,
        version_deadline: VERSION_DEADLINE,
    };
    match upgrade(&run) {
        Ok(Outcome::Current) => {
            outln!(
                "sbx is up to date: `{}` serves this build, {from}.",
                release.tag
            );
        }
        Ok(Outcome::NoNewer { newest }) => {
            outln!(
                "sbx is up to date: no stable release ranks above {}, and the newest is {newest}.",
                release.tag
            );
        }
        Ok(Outcome::Replaced { to }) => {
            outln!("{}", replaced_line(&target, &from, &to));
            match running_sessions_note(layout.data_dir()) {
                Ok(Some(note)) => diag::note(&note),
                Ok(None) => {}
                Err(why) => diag::warn(&format!(
                    "{why} — any session already running keeps the sbx it started with until it \
                     ends"
                )),
            }
        }
        Ok(Outcome::Available { tag }) => {
            outln!(
                "sbx upgrade --dry-run — self: `{tag}` serves another build than this one, {from}; \
                 `sbx upgrade self` installs it."
            );
            if let Some(why) = unreplaceable {
                diag::note(&format!("a real run would refuse: {why}"));
            }
        }
        Err(why) => {
            diag::error(&format!("sbx: upgrade self: {why}"));
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// The note a replacement ends on: how many sessions still run the sbx they started with, or
/// `None` when none does. `Err` is the reason the registry cannot be read, which the caller says
/// as a warning: the replacement stands, and only the count is unknown, which an absent note
/// would have reported as none.
fn running_sessions_note(data_dir: &Path) -> Result<Option<String>, String> {
    let running = crate::asked_sessions(data_dir)?.len();
    Ok((running > 0).then(|| {
        format!(
            "the sessions already running ({running}) keep the sbx they started with until they \
             end; `sbx session ls` lists them."
        )
    }))
}

/// The file this process was started from, when its user can replace it.
fn replaceable_target() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot locate the running sbx binary: {e}"))?;
    replaceable(exe)
}

/// `exe`, the file this process was started from, when its user can replace it. A refusal writes
/// out the paths it names: the binary sits where its user installed it, under names they chose.
fn replaceable(exe: PathBuf) -> Result<PathBuf, String> {
    // The kernel names a file replaced or removed since the process started with this suffix.
    if exe.as_os_str().to_string_lossy().ends_with(" (deleted)") {
        return Err(format!(
            "the file this sbx was started from has been replaced or removed since ({}); run the \
             sbx installed now",
            diag::visible_path(&exe)
        ));
    }
    let dir = exe.parent().unwrap_or_else(|| Path::new("/"));
    if !writable(dir) {
        let remedy = if crate::sandbox::lima_mac::mounted(crate::sandbox::lima_mac::NOTIFY_MOUNT) {
            "in the Lima guest, provisioning installs the release the instance was created with \
             each time it starts, so restart it from the Mac (limactl stop sbx && limactl start \
             sbx), which brings a rolling one such as latest to its newest build"
        } else {
            "replace it the way it was installed"
        };
        return Err(format!(
            "{} is in a directory you cannot write ({}); {remedy}",
            diag::visible_path(&exe),
            diag::visible_path(dir)
        ));
    }
    Ok(exe)
}

/// Whether this process may create and rename entries in `dir`.
fn writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `access` only reads the NUL-terminated path it is given.
    unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// Fetch what `run.release` serves now and install it over `run.target`, unless it is what runs.
fn upgrade(run: &Upgrade) -> Result<Outcome, String> {
    let channel = run.release.channel();
    let tag = match channel {
        Channel::Rolling(tag) => tag.to_string(),
        Channel::Stable => {
            let newest = newest_stable(run)?;
            if crate::version::version_order(&newest, run.release.tag)
                != Some(std::cmp::Ordering::Greater)
            {
                return Ok(Outcome::NoNewer { newest });
            }
            // A newer stable release is a newer build: a dry run has its answer without the
            // checksum.
            if !run.mode.applies() {
                return Ok(Outcome::Available { tag: newest });
            }
            newest
        }
    };
    // A rolling tag is republished by deleting its release and creating it again, and between the
    // two it serves nothing, or an asset beside the previous build's checksum. Said with every
    // failure to fetch one, since that window is the likeliest cause and waiting is its remedy.
    let in_flux = |e: io::Error| match channel {
        Channel::Rolling(_) => format!(
            "{e}. `{tag}` is published again on every build, and serves nothing whole while that \
             runs; try again in a few minutes"
        ),
        Channel::Stable => e.to_string(),
    };

    let asset = asset();
    let url = format!("{}/{tag}/{asset}", run.source.download);
    let sums = nixhub::fetch_url_text(run.nix, run.layout, &format!("{url}.sha256"), true)
        .map_err(in_flux)?;
    let expected = parse_checksum(&sums, &asset).ok_or_else(|| {
        format!("the checksum `{tag}` publishes for {asset} is not a SHA-256 of {asset}")
    })?;
    if matches!(channel, Channel::Rolling(_)) {
        let running = std::fs::read(run.running)
            .map_err(|e| format!("cannot read the running binary to compare it: {e}"))?;
        if crate::trust::hash_bytes(&running) == expected {
            return Ok(Outcome::Current);
        }
    }
    // Only a rolling tag reaches this with nothing installed yet to decide: its checksum named
    // another build.
    if !run.mode.applies() {
        return Ok(Outcome::Available { tag });
    }

    let fetched = crate::sandbox::prefetch_file(run.nix, run.layout, &url, true, Some(expected))
        .map_err(in_flux)?;
    let bytes = std::fs::read(store::physical_path(run.layout, &fetched.store_path))
        .map_err(|e| format!("cannot read the downloaded {asset}: {e}"))?;
    // The mode the binary was installed with, its special bits aside; executable by its owner
    // whatever it was, since the run below proves the new one through that bit. Read after the
    // download and before the write, so a binary removed while the download ran is not put back
    // where its user took it away. One removed during the write itself, its sync and the
    // `--version` run that follow is still put back by the rename.
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        let installed = std::fs::metadata(run.target).map_err(|e| {
            format!(
                "cannot read {}, the binary to replace: {e}; nothing was written in its place",
                diag::visible_path(run.target)
            )
        })?;
        installed.permissions().mode() & 0o777 | 0o100
    };
    let mut to = String::new();
    atomicfile::write_atomic_checked(run.target, &bytes, Some(mode), |staged| {
        let line = version_of(staged, run.version_deadline)?;
        // The next `upgrade self` follows the release the new binary names. One that names none is
        // refused as a build from source, one that names another rolling tag moves to that tag, and
        // one that names an older version fetches this same release again on every run.
        if release::tag_of(&line) != Some(tag.as_str()) {
            return Err(io::Error::other(format!(
                "the downloaded binary reports `{line}`, which is not a build published as `{tag}`"
            )));
        }
        to = line;
        Ok(())
    })
    .map_err(|e| format!("{} was left as it was: {e}", diag::visible_path(run.target)))?;
    Ok(Outcome::Replaced { to })
}

/// The tag of the newest stable release, as the releases API names it.
fn newest_stable(run: &Upgrade) -> Result<String, String> {
    let url = format!("{}/latest", run.source.api);
    let answer = nixhub::fetch_url_json(run.nix, run.layout, &url, true).map_err(|e| {
        format!("could not look up the newest stable release (none may be published yet): {e}")
    })?;
    match answer.get("tag_name").and_then(|t| t.as_str()) {
        Some(tag) if release::is_tag(tag) => Ok(tag.to_string()),
        _ => Err(format!("{url} names no release tag")),
    }
}

/// The digest a `.sha256` asset holds for `asset`: its first field, as `sha256sum` writes it, when
/// the name beside it, if the file gives one (`*` marking binary mode), is `asset`'s. The releases
/// publish the digest alone; a name that is another file's says the checksum is not this one's.
fn parse_checksum<'a>(text: &'a str, asset: &str) -> Option<&'a str> {
    let mut fields = text.split_whitespace();
    let digest = fields.next()?;
    if let Some(name) = fields.next()
        && name.strip_prefix('*').unwrap_or(name) != asset
    {
        return None;
    }
    release::is_hex(digest, 64).then_some(digest)
}

/// What the binary at `path` reports as its version, which is also the proof that it runs here.
///
/// The run goes through the bounded wait host-side steps share
/// ([`crate::sandbox::resolver::output_within`]): past `deadline` the binary is killed, and an
/// answer longer than that wait's ceiling is refused rather than read to its end, since what runs
/// here is a download sbx has not yet seen run.
fn version_of(path: &Path, deadline: std::time::Duration) -> io::Result<String> {
    let mut command = std::process::Command::new(path);
    command.arg("--version");
    // The file was written a moment ago, and a child forked by another thread in that window holds
    // it open for writing until its own `exec`, which makes this one fail with ETXTBSY until then.
    // sbx forks nothing else here, so the loop runs once; a multi-threaded test binary is where it
    // waits. The bounded wait hands a spawn failure back untouched, so its errno still reads.
    let mut tries = 0;
    let out = loop {
        match crate::sandbox::resolver::output_within(
            &mut command,
            deadline,
            "the downloaded binary, run with `--version`,",
        ) {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => break other?,
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().next().unwrap_or_default().trim();
    if out.status.success() && line.starts_with("sbx ") {
        // Folded as the failure below is: the line is the download's to choose, and it reaches the
        // terminal in the refusal or the report of the replacement.
        Ok(diag::one_line(line))
    } else {
        Err(io::Error::other(format!(
            "the downloaded binary does not run here (`--version` ended with {}: {})",
            out.status,
            diag::one_line(&format!("{line} {}", String::from_utf8_lossy(&out.stderr)))
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TmpDir, output_past_etxtbsy, write_script};
    use std::os::unix::fs::PermissionsExt as _;

    const COMMIT: &str = "0a9ad1c73748cfa9b09d1994ece8a2aaa4ed8fe5";

    /// The note after a replacement counts the sessions still running the old sbx. A registry not
    /// created yet is none, and no note; one that cannot be read is the reason for a warning, not a
    /// count of zero. A `sessions` entry that is a plain file is the unreadable registry.
    #[test]
    fn the_running_sessions_note_tells_none_from_unknown() {
        use crate::session::{Kind, Registry, Session, SessionRuntime};
        let absent = TmpDir::new();
        assert_eq!(running_sessions_note(absent.path()), Ok(None));

        let unreadable = TmpDir::new();
        std::fs::write(unreadable.join("sessions"), b"not a directory").unwrap();
        let why = running_sessions_note(unreadable.path()).expect_err("the registry is unreadable");
        assert!(why.contains("cannot read the session registry"), "{why}");

        let running = TmpDir::new();
        let me = Session::current(
            PathBuf::from("/home/u/proj"),
            Kind::Run,
            SessionRuntime::GlobalApp("demo".to_string()),
        )
        .expect("read this process's session identity");
        Registry::at(running.path())
            .register(&me)
            .expect("register the session");
        let note = running_sessions_note(running.path())
            .expect("the registry is readable")
            .expect("one session runs");
        assert!(note.contains("(1)"), "{note}");
    }

    /// A release, a stand-in nix that answers from files, and a binary to replace.
    struct Bench {
        dir: TmpDir,
        layout: Layout,
        nix: PathBuf,
        target: PathBuf,
        running: PathBuf,
        mode: crate::sandbox::RollMode,
        version_deadline: std::time::Duration,
    }

    impl Bench {
        /// `served` is the binary the release serves, `sums` its `.sha256`, `api` the releases
        /// API's answer. The stand-in records each call's arguments, one line per call.
        fn new(served: &str, sums: &str, api: &str) -> Self {
            let dir = TmpDir::new();
            let layout = Layout::under(&dir.join("data"));
            let logical = "/nix/store/0000000000000000000000000000000a-sbx-linux";
            let physical = store::physical_path(&layout, Path::new(logical));
            std::fs::create_dir_all(physical.parent().unwrap()).unwrap();
            std::fs::write(&physical, served).unwrap();
            std::fs::write(dir.join("sums"), sums).unwrap();
            std::fs::write(dir.join("api.json"), api).unwrap();
            let nix = dir.join("nix");
            write_script(
                &nix,
                // The files it reads and appends to sit beside it, and are reached from its own
                // path, so the script names no fixture path whatever the fixture root holds.
                &format!(
                    "d=$(dirname \"$0\")\n\
                     echo \"$*\" >> \"$d/calls\"\n\
                     case \"$*\" in\n\
                       *' eval '*releases/latest*) cat \"$d/api.json\" ;;\n\
                       *' eval '*.sha256*) cat \"$d/sums\" ;;\n\
                       *'store prefetch-file'*) \
                         printf '{{\"hash\":\"sha256-AAAA\",\"storePath\":\"{logical}\"}}' ;;\n\
                       *) exit 1 ;;\n\
                     esac",
                ),
            );
            // Run once past the ETXTBSY a just-written executable meets in a multi-threaded test.
            output_past_etxtbsy(std::process::Command::new(&nix).arg("warm"));
            let target = dir.join("bin/sbx");
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, "the old binary").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            let running = dir.join("running");
            std::fs::write(&running, "the old binary").unwrap();
            Bench {
                dir,
                layout,
                nix,
                target,
                running,
                mode: crate::sandbox::RollMode::Apply,
                version_deadline: VERSION_DEADLINE,
            }
        }

        fn run(&self, tag: &'static str) -> Result<Outcome, String> {
            upgrade(&Upgrade {
                release: Release {
                    tag,
                    commit: COMMIT,
                    repo: "owner/name",
                },
                source: Source::github("owner/name"),
                nix: &self.nix,
                layout: &self.layout,
                target: &self.target,
                running: &self.running,
                mode: self.mode,
                version_deadline: self.version_deadline,
            })
        }

        fn calls(&self) -> String {
            // Read lossily: a call carries fixture paths, which need not be UTF-8, and what a test
            // looks for in the calls is plain text either way.
            let bytes = std::fs::read(self.dir.join("calls")).unwrap_or_default();
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }

    /// A stand-in release binary that reports `version` and exits `status`.
    fn binary(version: &str, status: u8) -> String {
        format!("#!/bin/sh\necho '{version}'\nexit {status}\n")
    }

    fn sha256(text: &str) -> String {
        crate::trust::hash_bytes(text.as_bytes())
    }

    /// The target's directory holds the binary and nothing else: no temp left behind.
    fn left_alone(bench: &Bench) -> Vec<String> {
        left_alone_in(&bench.target)
    }

    /// What the directory of `target` holds.
    fn left_alone_in(target: &Path) -> Vec<String> {
        std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_release_serving_the_running_bytes_downloads_nothing() {
        let bench = Bench::new(
            "unused",
            &format!("{}  {}\n", sha256("the old binary"), asset()),
            "{}",
        );
        assert_eq!(bench.run("latest"), Ok(Outcome::Current));
        let calls = bench.calls();
        assert!(
            calls.contains(&format!("/latest/{}.sha256", asset())),
            "the checksum is read from the rolling tag: {calls}"
        );
        assert!(
            calls.contains("tarball-ttl 0"),
            "the checksum is read afresh, not from nix's cache: {calls}"
        );
        assert!(
            !calls.contains("prefetch-file"),
            "nothing is downloaded: {calls}"
        );
        assert_eq!(
            std::fs::read_to_string(&bench.target).unwrap(),
            "the old binary"
        );
    }

    #[test]
    fn a_dry_run_says_a_newer_build_is_served_and_fetches_nothing() {
        let served = binary("sbx 0.1.0 (latest, 1111111)", 0);
        let mut bench = Bench::new(
            &served,
            &format!("{}  {}\n", sha256(&served), asset()),
            r#"{"tag_name": "v0.2.0"}"#,
        );
        bench.mode = crate::sandbox::RollMode::DryRun;
        assert_eq!(
            bench.run("latest"),
            Ok(Outcome::Available {
                tag: "latest".into()
            })
        );
        // A version tag is followed to the newest stable release, and named.
        assert_eq!(
            bench.run("v0.1.0"),
            Ok(Outcome::Available {
                tag: "v0.2.0".into()
            })
        );
        let calls = bench.calls();
        assert!(
            !calls.contains("prefetch-file"),
            "nothing is downloaded: {calls}"
        );
        assert_eq!(
            std::fs::read_to_string(&bench.target).unwrap(),
            "the old binary",
            "nothing is replaced"
        );
        assert_eq!(left_alone(&bench), vec!["sbx".to_string()]);
    }

    #[test]
    fn a_new_build_replaces_the_binary_once_it_runs_and_the_digest_rides_the_fetch() {
        let served = binary("sbx 0.1.0 (latest, 1111111)", 0);
        let bench = Bench::new(
            &served,
            &format!("{}  {}\n", sha256(&served), asset()),
            "{}",
        );
        // The binary keeps the mode it was installed with, not one sbx picks: a `0750` install,
        // executable by its group alone, is not made world-executable by an upgrade.
        std::fs::set_permissions(&bench.target, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            bench.run("latest"),
            Ok(Outcome::Replaced {
                to: "sbx 0.1.0 (latest, 1111111)".into()
            })
        );
        assert_eq!(std::fs::read_to_string(&bench.target).unwrap(), served);
        let mode = std::fs::metadata(&bench.target)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o750);
        let calls = bench.calls();
        assert!(
            calls.contains(&format!("--expected-hash sha256:{}", sha256(&served))),
            "the published digest is handed to nix, so a mismatch never lands: {calls}"
        );
        assert_eq!(left_alone(&bench), ["sbx"]);
    }

    #[test]
    fn a_build_that_does_not_run_here_never_replaces_the_one_that_does() {
        let served = binary("Exec format error", 126);
        let bench = Bench::new(
            &served,
            &format!("{}  {}\n", sha256(&served), asset()),
            "{}",
        );
        let why = bench
            .run("latest")
            .expect_err("a binary that fails is refused");
        assert!(why.contains("does not run here"), "{why}");
        assert!(why.contains("was left as it was"), "{why}");
        assert_eq!(
            std::fs::read_to_string(&bench.target).unwrap(),
            "the old binary"
        );
        assert_eq!(left_alone(&bench), ["sbx"]);
    }

    /// The new binary's `--version` run is bounded like every host-side step sbx waits on: a run
    /// that has not answered by the deadline is killed, an answer past the ceiling is refused, and
    /// neither replaces the binary. Each stand-in ends on its own and prints a version line that
    /// passes, so an unbounded run takes both; every shape is checked before the verdict, so each
    /// one fails on its own.
    #[test]
    fn a_version_run_that_does_not_answer_in_time_or_floods_never_replaces_the_binary() {
        let line = "sbx 0.1.0 (latest, 1111111)";
        let mut failures = Vec::new();
        for (shape, served, deadline, expected) in [
            (
                "silent past the deadline",
                format!("#!/bin/sh\nsleep 5\necho '{line}'\n"),
                std::time::Duration::from_millis(500),
                "did not answer within",
            ),
            (
                "a flood after the version line",
                format!("#!/bin/sh\necho '{line}'\nhead -c 1000000 /dev/zero\nexit 0\n"),
                VERSION_DEADLINE,
                "answered with more than",
            ),
        ] {
            let mut bench = Bench::new(
                &served,
                &format!("{}  {}\n", sha256(&served), asset()),
                "{}",
            );
            bench.version_deadline = deadline;
            let outcome = bench.run("latest");
            let kept = std::fs::read_to_string(&bench.target).unwrap();
            let refused = matches!(&outcome, Err(why)
                if why.contains(expected) && why.contains("was left as it was"));
            if !refused || kept != "the old binary" || left_alone(&bench) != ["sbx"] {
                failures.push(format!("{shape}: {outcome:?}, the target holds {kept:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A binary removed while the upgrade runs is not put back: the mode it was installed with is
    /// read before the write, and its absence ends the run with nothing written, whether the file
    /// went alone or with its directory. Every shape is checked before the verdict.
    #[test]
    fn a_binary_removed_while_the_upgrade_runs_is_not_put_back() {
        let served = binary("sbx 0.1.0 (latest, 1111111)", 0);
        let sums = format!("{}  {}\n", sha256(&served), asset());
        let mut failures = Vec::new();
        for (shape, remove_dir) in [("the file", false), ("its directory", true)] {
            let bench = Bench::new(&served, &sums, "{}");
            let dir = bench.target.parent().unwrap();
            if remove_dir {
                std::fs::remove_dir_all(dir).unwrap();
            } else {
                std::fs::remove_file(&bench.target).unwrap();
            }
            let outcome = bench.run("latest");
            let refused = matches!(&outcome, Err(why)
                if why.contains("the binary to replace") && why.contains("nothing was written"));
            let put_back = std::fs::symlink_metadata(&bench.target).is_ok();
            let dir_back = remove_dir && std::fs::symlink_metadata(dir).is_ok();
            if !refused || put_back || dir_back {
                failures.push(format!(
                    "{shape} removed: {outcome:?}, file back: {put_back}, directory back: {dir_back}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// The new binary must name the release it was fetched from, exactly, since the next upgrade
    /// follows the release it names. A build from source, another rolling tag, an older version and
    /// a tag that only begins with the one fetched are each refused, and none replaces the binary.
    /// The refusal quotes the line folded, without the escapes it carried. Every shape is checked
    /// before the verdict.
    #[test]
    fn a_build_that_names_another_release_never_replaces_the_binary() {
        let api = r#"{"tag_name":"v2.0.0"}"#;
        let mut failures = Vec::new();
        for (shape, fetched_for, reports) in [
            ("a build from source", "latest", "sbx 0.1.0"),
            (
                "another rolling tag",
                "latest",
                "sbx 0.1.0 (nightly, 1111111)",
            ),
            ("an older version", "v1.9.0", "sbx 0.1.0 (v1.9.0, 2222222)"),
            ("a longer tag", "v1.9.0", "sbx 0.1.0 (v2.0.0-rc1, 2222222)"),
            (
                "a line that drives the terminal",
                "latest",
                "sbx 0.1.0\u{1b}[2J (nightly, 1111111)",
            ),
        ] {
            let served = binary(reports, 0);
            let bench = Bench::new(&served, &format!("{}  {}\n", sha256(&served), asset()), api);
            let outcome = bench.run(fetched_for);
            let kept = std::fs::read_to_string(&bench.target).unwrap();
            let refused = matches!(&outcome, Err(why)
                if why.contains("which is not a build published as")
                    && why.contains("was left as it was")
                    && !why.contains('\u{1b}'));
            if !refused || kept != "the old binary" || left_alone(&bench) != ["sbx"] {
                failures.push(format!("{shape}: {outcome:?}, the target holds {kept:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A refusal names the binary it would replace and the directory it sits in, both of which its
    /// user chose, so a line break in either is written out rather than starting a line that reads
    /// as sbx's. Every refusal is checked before the verdict.
    #[test]
    fn the_paths_an_upgrade_refusal_names_are_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let tmp = TmpDir::new();
        // Never created, so a binary named below it is in a directory that cannot be written.
        let forged = tmp.join(&format!("o\n{FORGED}"));
        let served = binary("Exec format error", 126);
        let sums = format!("{}  {}\n", sha256(&served), asset());
        // A binary removed before the write, below a directory named with a line break.
        let mut removed = Bench::new(&served, &sums, "{}");
        removed.target = removed.dir.join(&format!("o\n{FORGED}/sbx"));
        // A binary below such a directory, which a download that does not run leaves in place.
        let mut kept = Bench::new(&served, &sums, "{}");
        kept.target = kept.dir.join(&format!("o\n{FORGED}/sbx"));
        std::fs::create_dir_all(kept.target.parent().unwrap()).unwrap();
        std::fs::write(&kept.target, "the old binary").unwrap();
        std::fs::set_permissions(&kept.target, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rows: [(&str, Result<(), String>, &str); 5] = [
            (
                "a binary replaced since it was started",
                replaceable(forged.join("sbx (deleted)")).map(drop),
                "the file this sbx was started from",
            ),
            (
                "a binary named with a line break",
                replaceable(tmp.join(&format!("absent/sbx\n{FORGED}"))).map(drop),
                "is in a directory you cannot write",
            ),
            (
                "a directory named with a line break",
                replaceable(forged.join("sbx")).map(drop),
                "is in a directory you cannot write",
            ),
            (
                "a binary removed before the write",
                removed.run("latest").map(drop),
                "the binary to replace",
            ),
            (
                "a binary a download that does not run leaves in place",
                kept.run("latest").map(drop),
                "was left as it was",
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

    /// The line a replacement ends on names the binary it replaced, which is wherever its user
    /// installed it, so a line break in that path is written out rather than starting a line that
    /// reads as sbx's, and an escape sequence does not reach the terminal. Reached only past a
    /// download, so the line is checked where it is made.
    #[test]
    fn the_binary_a_replacement_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let target = PathBuf::from(format!("/opt/o\n{FORGED}\u{1b}[31m/sbx"));
        assert_eq!(
            replaced_line(&target, "sbx 1.0.0 (v1.0.0, a)", "sbx 1.1.0 (v1.1.0, b)"),
            format!(
                "sbx: replaced /opt/o\\x0a{FORGED}\\x1b[31m/sbx: sbx 1.0.0 (v1.0.0, a) → \
                 sbx 1.1.0 (v1.1.0, b)"
            )
        );
    }

    #[test]
    fn a_checksum_that_is_not_one_stops_before_the_download() {
        let bench = Bench::new("unused", "<html>Not Found</html>", "{}");
        let why = bench.run("latest").expect_err("no digest, no download");
        assert!(why.contains("is not a SHA-256"), "{why}");
        assert!(!bench.calls().contains("prefetch-file"));
    }

    #[test]
    fn a_rolling_tag_that_cannot_be_fetched_says_it_may_be_mid_publication() {
        let bench = Bench::new("unused", "", "{}");
        std::fs::remove_file(bench.dir.join("sums")).unwrap();
        let why = bench
            .run("latest")
            .expect_err("the stand-in fails the fetch");
        assert!(why.contains("try again in a few minutes"), "{why}");
    }

    #[test]
    fn a_version_tag_follows_the_newest_stable_release_and_never_steps_back() {
        let served = binary("sbx 0.1.0 (v2.0.0, 2222222)", 0);
        let sums = format!("{}  {}\n", sha256(&served), asset());

        let bench = Bench::new(&served, &sums, r#"{"tag_name":"v2.0.0"}"#);
        assert_eq!(
            bench.run("v1.9.0"),
            Ok(Outcome::Replaced {
                to: "sbx 0.1.0 (v2.0.0, 2222222)".into()
            })
        );
        assert!(bench.calls().contains(&format!("/v2.0.0/{}", asset())));

        for (current, newest) in [("v2.0.0", "v2.0.0"), ("v2.1.0-rc1", "v2.0.0")] {
            let bench = Bench::new(&served, &sums, &format!(r#"{{"tag_name":"{newest}"}}"#));
            assert_eq!(
                bench.run(current),
                Ok(Outcome::NoNewer {
                    newest: newest.into()
                }),
                "{current} against {newest}"
            );
            assert!(!bench.calls().contains(".sha256"));
        }

        let bench = Bench::new(&served, &sums, r#"{"tag_name":"../x"}"#);
        let why = bench
            .run("v1.9.0")
            .expect_err("a tag that is not one is refused");
        assert!(why.contains("names no release tag"), "{why}");
    }

    /// The stand-in above answers as the real nix is taken to. This drives the real one, on files
    /// alone: a release that changes at the same address is fetched as it is now, not as an earlier
    /// fetch of that address left it, and a download its checksum does not name never lands.
    #[test]
    fn the_real_nix_follows_a_release_that_changes_at_one_address_and_refuses_a_mismatch() {
        let Some(nix) = store::resolve_nix(None) else {
            skip_incapable!("skipping the upgrade through nix: no nix on this host");
            return;
        };
        let dir = TmpDir::new();
        let layout = Layout::under(&dir.join("data"));
        let published = dir.join("releases/latest");
        std::fs::create_dir_all(&published).unwrap();
        let asset_path = published.join(asset());
        let publish = |binary: &str, sums: &str| {
            std::fs::write(&asset_path, binary).unwrap();
            std::fs::write(published.join(format!("{}.sha256", asset())), sums).unwrap();
        };
        let target = dir.join("bin/sbx");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "the old binary").unwrap();
        let running = dir.join("running");
        let run = |running_bytes: &str| {
            std::fs::write(&running, running_bytes).unwrap();
            upgrade(&Upgrade {
                release: Release {
                    tag: "latest",
                    commit: COMMIT,
                    repo: "owner/name",
                },
                source: Source {
                    download: crate::testutil::file_url(&dir.join("releases")),
                    api: String::new(),
                },
                nix: &nix,
                layout: &layout,
                target: &target,
                running: &running,
                mode: crate::sandbox::RollMode::Apply,
                version_deadline: VERSION_DEADLINE,
            })
        };

        let first = binary("sbx 0.1.0 (latest, 1111111)", 0);
        publish(&first, &format!("{}  {}\n", sha256(&first), asset()));
        assert_eq!(
            run("the old binary"),
            Ok(Outcome::Replaced {
                to: "sbx 0.1.0 (latest, 1111111)".into()
            })
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), first);

        // The same address now serves another build, as `latest` does after a push.
        let second = binary("sbx 0.1.0 (latest, 2222222)", 0);
        publish(&second, &format!("{}  {}\n", sha256(&second), asset()));
        assert_eq!(
            run(&first),
            Ok(Outcome::Replaced {
                to: "sbx 0.1.0 (latest, 2222222)".into()
            }),
            "the second build is fetched, not the first one again"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), second);
        assert_eq!(run(&second), Ok(Outcome::Current));

        // A checksum that names other bytes than the ones served.
        let third = binary("sbx 0.1.0 (latest, 3333333)", 0);
        publish(
            "not the build the checksum names",
            &format!("{}\n", sha256(&third)),
        );
        let why = run(&second).expect_err("a download its checksum does not name is refused");
        assert!(why.contains("try again"), "{why}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), second);
        assert_eq!(left_alone_in(&target), ["sbx"]);
    }

    #[test]
    fn the_checksum_is_the_first_field_and_nothing_but_a_sha256_of_the_asset() {
        let digest = sha256("x");
        let asset = "sbx-linux-x86_64";
        for named in [
            format!("{digest}  {asset}\n"),
            format!("{digest} *{asset}\n"),
        ] {
            assert_eq!(
                parse_checksum(&named, asset),
                Some(digest.as_str()),
                "{named}"
            );
        }
        assert_eq!(
            parse_checksum(&format!("{digest}\n"), asset),
            Some(digest.as_str())
        );
        // A name, when the file gives one, is the asset's: a checksum of another file is not one
        // of this download, whatever bytes it names.
        assert_eq!(
            parse_checksum(&format!("{digest}  sbx-linux-aarch64\n"), asset),
            None
        );
        assert_eq!(parse_checksum("", asset), None);
        assert_eq!(parse_checksum(&digest.to_uppercase(), asset), None);
        assert_eq!(parse_checksum(&digest[1..], asset), None);
    }

    #[test]
    fn the_asset_and_its_address_are_the_ones_install_sh_fetches() {
        let script = include_str!("../../install.sh");
        let addresses = Source::github("$REPO");
        for (name, address) in [
            ("DEFAULT_BASE", addresses.download),
            ("DEFAULT_API", addresses.api),
        ] {
            let line = format!("{name}=\"{address}\"");
            assert!(script.lines().any(|said| said == line), "no `{line}`");
        }
        assert!(script.contains("asset=\"sbx-linux-$(release_arch)\""));
        assert!(matches!(
            asset().as_str(),
            "sbx-linux-x86_64" | "sbx-linux-aarch64"
        ));
    }
}

//! Integration tests for `install.sh`, the script the installation page pipes into `sh`.
//!
//! Each case feeds the script to `sh` on its standard input, the way the documented command does,
//! against a release laid out in a fixture directory and served over `file://`, so nothing here
//! reaches the network. A fake `uname` put first on `PATH` answers for another machine where a
//! case needs one.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The binary a fake release publishes. It answers `--version`, and `doctor` exits with the code
/// `FAKE_DOCTOR_RC` asks for.
const FAKE_SBX: &str = "#!/bin/sh\ncase \"$1\" in\n  --version) echo \"sbx 9.9.9\" ;;\n  \
                        doctor) echo \"doctor ran\"; exit \"${FAKE_DOCTOR_RC:-0}\" ;;\nesac\n";

/// What [`FAKE_SBX`] is in an earlier release.
fn earlier_sbx() -> String {
    FAKE_SBX.replace("9.9.9", "1.0.0")
}

/// The Lima template a fake release publishes for macOS. The script hands it to `limactl` and
/// never reads it.
const FAKE_TEMPLATE: &str = "vmType: \"vz\"\n";

/// The Mac-side bridge a fake release publishes. The script installs it and never runs it.
const FAKE_BRIDGE: &str = "#!/bin/sh\necho bridge \"$1\"\n";

/// The notifier's AppleScript a fake release publishes. The script hands it to `osacompile`.
const FAKE_NOTIFY_SCRIPT: &str = "on open theFiles\nend open\n";

/// The notifier's icon a fake release publishes. The script hands it to `sips`.
const FAKE_ICON: &str = "png";

/// How long one run of the script may take. Every address it is given is a `file://` one or a local
/// one that answers nothing and hangs up, and every tool it runs either the system's or a stand-in
/// that returns at once, so a run takes well under a second; one still going at this bound waits on
/// something no case set up, and is killed.
const RUN_WITHIN: Duration = Duration::from_secs(60);

/// The file a stand-in tool appends its calls to, beside it. The stand-in reaches it from its own
/// path, so its script names no fixture path, whatever the fixture root holds.
const CALLS: &str = "calls.log";

/// The script as it ships, read from the checkout.
fn script() -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh"))
        .expect("install.sh is readable")
}

/// Write `body` at `path`, its directory made first. A failure names the path, at the line that
/// called this.
#[track_caller]
fn put(path: &Path, body: impl AsRef<[u8]>) {
    let dir = path.parent().expect("a fixture file sits in a directory");
    // Panicked from this body: a closure would report its own line rather than the caller's.
    if let Err(e) = std::fs::create_dir_all(dir) {
        panic!("create {}: {e}", dir.display());
    }
    if let Err(e) = std::fs::write(path, body) {
        panic!("write {}: {e}", path.display());
    }
}

/// [`put`] a stand-in tool, executable.
#[track_caller]
fn put_executable(path: &Path, body: &str) {
    put(path, body);
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)) {
        panic!("make {} executable: {e}", path.display());
    }
}

/// The names in `dir`; none when there is no such directory. A directory that is there and cannot
/// be listed, or an entry of it that cannot be read, fails the test at the line that asked.
#[track_caller]
fn entries(dir: &Path) -> Vec<std::ffi::OsString> {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("list {}: {e}", dir.display()),
    };
    let mut names = Vec::new();
    for entry in listing {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(e) => panic!("an entry of {}: {e}", dir.display()),
        }
    }
    names
}

/// Everything `pipe` carries until it closes, read on a thread of its own, as text.
fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes)
            .expect("read what the script wrote");
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A release tree, an API answer and a home, all under one fixture directory.
struct Release {
    root: TmpDir,
}

/// What one run of the script left: its exit code and everything it printed.
struct Run {
    code: Option<i32>,
    text: String,
}

impl Release {
    fn new() -> Self {
        Self {
            root: TmpDir::prefixed("install", "rel"),
        }
    }

    /// A release to install over an `sbx` of an earlier one, which a run that stops leaves there.
    fn over_an_earlier_one() -> Self {
        let fx = Self::new();
        put_executable(&fx.installed(), &earlier_sbx());
        fx
    }

    /// Whether the `sbx` of [`Release::over_an_earlier_one`] is as it was, with nothing beside it.
    fn keeps_the_earlier_one(&self) -> bool {
        std::fs::read_to_string(self.installed()).is_ok_and(|held| held == earlier_sbx())
            && entries(&self.home().join(".local/bin")) == ["sbx"]
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Where the script installs by default.
    fn installed(&self) -> PathBuf {
        self.home().join(".local/bin/sbx")
    }

    /// Publish `body` as `asset` under `tag`, with `checksum` as its `.sha256`, or the real one.
    fn publish(&self, tag: &str, asset: &str, body: &str, checksum: Option<&str>) {
        let dir = self.root.join("download").join(tag);
        put(&dir.join(asset), body);
        let sum = checksum.map_or_else(|| sha256_hex(body.as_bytes()), str::to_string);
        put(&dir.join(format!("{asset}.sha256")), format!("{sum}\n"));
    }

    /// Publish the macOS template and wrapper as the repository holds them at `tag`.
    fn publish_macos(&self, tag: &str) {
        let dir = self.root.join("source").join(tag).join("dist/macos");
        put(&dir.join("sbx.yaml"), FAKE_TEMPLATE);
        put(&dir.join("sbx"), FAKE_SBX);
        put(&dir.join("sbx-bridge"), FAKE_BRIDGE);
        put(&dir.join("sbx-notify.applescript"), FAKE_NOTIFY_SCRIPT);
        put(
            &self.root.join("source").join(tag).join("assets/sbx.png"),
            FAKE_ICON,
        );
    }

    /// Publish `body` in place of the file at `path` in the repository at `tag`.
    fn republish_macos(&self, tag: &str, path: &str, body: &str) {
        put(&self.root.join("source").join(tag).join(path), body);
    }

    /// A directory holding the five macOS tools the notifier is built with, each appending its
    /// name and arguments to [`Release::tool_calls`]. `osacompile` lays out the application,
    /// `sips` and `iconutil` write the files they are asked for, and `plutil` and `codesign`
    /// only record. A tool named in `missing` is left out.
    fn fake_mac_tools(&self, missing: &[&str]) -> PathBuf {
        let bin = self.root.join("macbin");
        let tools = [
            (
                "osacompile",
                "mkdir -p \"$2/Contents/Resources\"; cp \"$3\" \"$2/Contents/Resources/main\"; \
                 echo plist > \"$2/Contents/Info.plist\"",
            ),
            ("sips", "cp \"$4\" \"$6\""),
            ("iconutil", "echo icns > \"$4\""),
            ("plutil", ":"),
            ("codesign", ":"),
        ];
        for (name, action) in tools {
            if missing.contains(&name) {
                continue;
            }
            let body = format!(
                "#!/bin/sh\necho \"{name} $*\" >> \"$(dirname \"$0\")/{CALLS}\"\n{action}\n"
            );
            put_executable(&bin.join(name), &body);
        }
        bin
    }

    /// Every call the fake macOS tools received, one per line.
    #[track_caller]
    fn tool_calls(&self) -> Vec<String> {
        self.calls_in("macbin")
    }

    /// Every call the stand-ins in `dir` logged, one per line; none when none of them ran.
    ///
    /// Read as bytes, then as text line by line: a call carries fixture paths, which need not be
    /// UTF-8, while what a test looks for in it is plain text. A log that is there and cannot be
    /// read fails the test, rather than reading as no call.
    #[track_caller]
    fn calls_in(&self, dir: &str) -> Vec<String> {
        let log = self.root.join(dir).join(CALLS);
        match std::fs::read(&log) {
            Ok(bytes) => String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::to_string)
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("read {}: {e}", log.display()),
        }
    }

    /// A directory holding a `launchctl` that appends each call to [`Release::launchctl_calls`].
    fn fake_launchctl(&self) -> PathBuf {
        let bin = self.root.join("launchbin");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/{CALLS}\"\n\
             case \"$*\" in \"bootstrap \"*\"${{FAKE_LAUNCHD_REFUSES:-nothing}}\"*) exit 5 ;; esac\n"
        );
        put_executable(&bin.join("launchctl"), &body);
        bin
    }

    /// Every `launchctl` call the script made, one per line.
    #[track_caller]
    fn launchctl_calls(&self) -> Vec<String> {
        self.calls_in("launchbin")
    }

    /// A directory holding a `limactl` that appends each call to [`Release::lima_calls`], lists an
    /// instance named `sbx` when `FAKE_LIMA_EXISTS` is set, and fails at the verb `FAKE_LIMA_FAILS`
    /// names.
    fn fake_limactl(&self) -> PathBuf {
        let bin = self.root.join("limabin");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/{CALLS}\"\n\
             case \"$1\" in list) [ -z \"${{FAKE_LIMA_EXISTS:-}}\" ] || echo sbx ;; esac\n\
             [ \"$1\" != \"${{FAKE_LIMA_FAILS:-}}\" ]\n"
        );
        put_executable(&bin.join("limactl"), &body);
        bin
    }

    /// Every `limactl` call the script made, one per line.
    #[track_caller]
    fn lima_calls(&self) -> Vec<String> {
        self.calls_in("limabin")
    }

    /// Make the releases API name `tag` as the newest stable release, in the shape GitHub prints.
    fn announce(&self, tag: &str) {
        let body =
            format!("{{\n  \"url\": \"x\",\n  \"tag_name\": \"{tag}\",\n  \"name\": \"x\"\n}}\n");
        put(&self.root.join("api/latest"), body);
    }

    /// A directory holding a `curl` that appends its arguments to [`Release::curl_calls`] and then
    /// runs the system's.
    fn recording_curl(&self) -> PathBuf {
        let bin = self.root.join("curlbin");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/{CALLS}\"\nPATH=/usr/bin:/bin\n\
             exec curl \"$@\"\n"
        );
        put_executable(&bin.join("curl"), &body);
        bin
    }

    /// A directory holding a `curl` that appends the address it is asked for to
    /// [`Release::curl_calls`] and answers it from the fixture: what GitHub serves under a
    /// repository's releases, its API and its raw files is what the fixture holds under `download`,
    /// `api` and `source`.
    fn curl_of_github(&self) -> PathBuf {
        let bin = self.root.join("curlbin");
        let body = format!(
            "#!/bin/sh\nhere=$(dirname \"$0\")\n\
             while [ $# -gt 1 ]; do [ \"$1\" != -o ] || to=$2; shift; done\n\
             echo \"$1\" >> \"$here/{CALLS}\"\n\
             case \"$1\" in\n\
             https://github.com/*) at=download/${{1#*/releases/download/}} ;;\n\
             https://api.github.com/*) at=api/${{1#*/releases/}} ;;\n\
             https://raw.githubusercontent.com/*) at=source/${{1#https://*/*/*/}} ;;\n\
             *) exit 1 ;;\nesac\ncp \"$here/../$at\" \"$to\"\n"
        );
        put_executable(&bin.join("curl"), &body);
        bin
    }

    /// Every `curl` call the script made, one per line.
    #[track_caller]
    fn curl_calls(&self) -> Vec<String> {
        self.calls_in("curlbin")
    }

    /// A directory holding a `uname` that answers `kernel` and `machine`, to put first on `PATH`,
    /// and appends each call to the log [`Release::calls_in`] reads there.
    fn fake_uname(&self, kernel: &str, machine: &str) -> PathBuf {
        let bin = self.root.join("fakebin");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/{CALLS}\"\ncase \"$1\" in\n  -s) echo {kernel} ;;\n  -m) echo {machine} ;;\nesac\n",
            kernel = common::sh_word(kernel),
            machine = common::sh_word(machine)
        );
        put_executable(&bin.join("uname"), &body);
        bin
    }

    /// Feed `script` to `sh` on its standard input, with only the environment named here and
    /// `path_first` ahead of the system directories on `PATH`.
    ///
    /// `TMPDIR` names a directory of the fixture: with none set, the script's `mktemp -d` would
    /// make its working directory in the machine's `/tmp`, outside what the fixture removes.
    #[track_caller]
    fn run(&self, script: &[u8], env: &[(&str, &str)], path_first: &[&Path]) -> Run {
        // Joined as the OS strings the directories are: `display()` would replace a byte that is not
        // UTF-8, and the stand-ins put first would then sit in a directory `PATH` does not name.
        let path = std::env::join_paths(
            path_first
                .iter()
                .copied()
                .chain([Path::new("/usr/bin"), Path::new("/bin")]),
        )
        .expect("a fixture directory holds no `:`");
        let tmp = self.root.join("tmp");
        if let Err(e) = std::fs::create_dir_all(&tmp) {
            panic!("create {}: {e}", tmp.display());
        }
        let mut cmd = Command::new("sh");
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", self.home())
            .env("TMPDIR", &tmp)
            .env(
                "SBX_DOWNLOAD_BASE",
                common::file_url(&self.root.join("download")),
            )
            .env("SBX_RELEASES_API", common::file_url(&self.root.join("api")))
            .env(
                "SBX_SOURCE_BASE",
                common::file_url(&self.root.join("source")),
            )
            .current_dir(self.root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            cmd.env(key, value);
        }
        // A process group of its own, so that a run past its bound is killed whole: a `curl` or a
        // stand-in the script started would outlive a `sh` killed alone, and hold the pipes.
        cmd.process_group(0);
        let mut child = cmd.spawn().expect("spawn sh");
        child
            .stdin
            .take()
            .expect("a piped stdin")
            .write_all(script)
            .expect("feed the script to sh");
        // Read from the start: a script that filled a pipe nothing read would wait on it, and be
        // taken for one that hangs.
        let stdout = drain(child.stdout.take().expect("a piped stdout"));
        let stderr = drain(child.stderr.take().expect("a piped stderr"));
        let deadline = Instant::now() + RUN_WITHIN;
        let status = loop {
            match child.try_wait().expect("poll sh") {
                Some(status) => break Some(status),
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                None => {
                    let group = libc::pid_t::try_from(child.id()).expect("a pid is a pid_t");
                    // SAFETY: a signal sent to the group this run made, which `sh` leads and which
                    // still exists, since `sh` has not been reaped.
                    unsafe { libc::kill(-group, libc::SIGKILL) };
                    child.wait().expect("reap sh");
                    break None;
                }
            }
        };
        let text = format!(
            "{}{}",
            stdout.join().expect("the stdout reader"),
            stderr.join().expect("the stderr reader")
        );
        let Some(status) = status else {
            panic!("the script did not end within {RUN_WITHIN:?}, and was killed:\n{text}");
        };
        Run {
            code: status.code(),
            text,
        }
    }
}

#[test]
fn the_newest_stable_release_is_installed_by_default_and_checked() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);

    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("downloading sbx-linux-x86_64 (v2.0.0)")
            && run.text.contains("installed sbx 9.9.9")
            && run.text.contains("doctor ran"),
        "the newest stable tag is installed and doctor runs:\n{}",
        run.text
    );
    let installed = fx.installed();
    assert_eq!(std::fs::read_to_string(&installed).unwrap(), FAKE_SBX);
    let mode = std::fs::metadata(&installed).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755, "{mode:o}");
    assert!(
        run.text.contains("is not on PATH") && run.text.contains("export PATH="),
        "a directory off PATH is named with the line to add:\n{}",
        run.text
    );
    let leftovers = entries(installed.parent().unwrap());
    assert_eq!(
        leftovers,
        ["sbx"],
        "nothing but the binary is left beside it"
    );
}

/// The addresses asked for when none is given are GitHub's for the repository sbx is released from,
/// or for the one `SBX_REPO` names, whole.
#[test]
fn the_addresses_are_githubs_for_the_repository() {
    let no_address = [
        ("SBX_DOWNLOAD_BASE", ""),
        ("SBX_RELEASES_API", ""),
        ("SBX_SOURCE_BASE", ""),
    ];
    for (named, repo) in [
        (None, "gigi206/ops-cli"),
        (Some(("SBX_REPO", "some-one/a.fork")), "some-one/a.fork"),
    ] {
        let api = format!("https://api.github.com/repos/{repo}/releases/latest");
        let asset = format!("https://github.com/{repo}/releases/download/v2.0.0/sbx-linux-x86_64");
        let raw = format!("https://raw.githubusercontent.com/{repo}/v2.0.0");
        let linux = [api.clone(), asset.clone(), format!("{asset}.sha256")];
        let macos = [
            api,
            format!("{raw}/dist/macos/sbx.yaml"),
            format!("{raw}/dist/macos/sbx"),
            format!("{raw}/dist/macos/sbx-bridge"),
            format!("{raw}/dist/macos/sbx-notify.applescript"),
            format!("{raw}/assets/sbx.png"),
        ];
        for (kernel, wanted) in [("Linux", &linux[..]), ("Darwin", &macos)] {
            let fx = Release::new();
            fx.announce("v2.0.0");
            fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
            fx.publish_macos("v2.0.0");
            let env: Vec<(&str, &str)> = no_address.into_iter().chain(named).collect();
            let run = fx.run(
                &script(),
                &env,
                &[
                    &fx.curl_of_github(),
                    &fx.fake_mac_tools(&[]),
                    &fx.fake_launchctl(),
                    &fx.fake_limactl(),
                    &fx.fake_uname(kernel, "x86_64"),
                ],
            );
            assert_eq!(run.code, Some(0), "{kernel}, {repo}: {}", run.text);
            assert_eq!(fx.curl_calls(), wanted, "{kernel}, {repo}");
            assert!(fx.installed().exists());
        }
    }
}

/// An `sbx` that runs is replaced under it: it goes on from the file it was started from.
#[test]
fn a_running_sbx_is_replaced_and_runs_on() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let installed = fx.installed();
    // A program of the machine's own, which the kernel refuses to have written over while it runs,
    // as it would sbx, and not a script, which it lets be.
    put(
        &installed,
        std::fs::read("/bin/sh").expect("read the shell"),
    );
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
    common::settle_program(&installed);
    let mut running = Command::new(&installed)
        .args(["-c", "read -r line; echo \"heard $line\""])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start what is installed");

    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
    let mut stdin = running.stdin.take().expect("a piped stdin");
    let heard = stdin.write_all(b"the end\n");
    drop(stdin);
    let out = running.wait_with_output().expect("wait for it");
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(std::fs::read_to_string(&installed).unwrap(), FAKE_SBX);
    heard.expect("what was running still reads");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "heard the end\n");
}

/// A download that is the one published and does not run on this machine is not installed, and the
/// `sbx` that is there stays: one that fails, one the kernel cannot start, one that is not sbx.
#[test]
fn a_download_that_does_not_run_leaves_what_is_installed() {
    for body in [
        "#!/bin/sh\nexit 1\n",
        "#!/no/such/interpreter\n",
        "#!/bin/sh\necho something else\n",
    ] {
        let fx = Release::new();
        fx.announce("v2.0.0");
        fx.publish("v2.0.0", "sbx-linux-x86_64", body, None);
        put_executable(&fx.installed(), FAKE_SBX);
        let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
        assert_eq!(run.code, Some(1), "{body:?}: {}", run.text);
        assert!(
            run.text.contains("does not run here") && !run.text.contains("sbx-install: installed"),
            "{body:?}: {}",
            run.text
        );
        assert_eq!(std::fs::read_to_string(fx.installed()).unwrap(), FAKE_SBX);
        assert_eq!(
            entries(fx.installed().parent().unwrap()),
            ["sbx"],
            "{body:?}"
        );
    }
}

/// What is told of the version is its first line: a binary that says more is installed as well.
#[test]
fn the_version_told_is_one_line() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    let body = "#!/bin/sh\necho sbx 9.9.9\necho built elsewhere\n";
    fx.publish("v2.0.0", "sbx-linux-x86_64", body, None);
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
    assert_eq!(run.code, Some(0), "{}", run.text);
    let told = format!("installed sbx 9.9.9 at {}\n", fx.installed().display());
    assert!(run.text.contains(&told), "{}", run.text);
}

/// The line this crate's own binary answers `--version` with is one the script takes for sbx's: a
/// release whose answer it did not know would be refused on every machine.
#[test]
fn the_sbx_this_crate_builds_is_taken_for_one() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    let sbx = common::sh_word(env!("CARGO_BIN_EXE_sbx"));
    let body = format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 0\nexec {sbx} \"$@\"\n");
    fx.publish("v2.0.0", "sbx-linux-x86_64", &body, None);
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
    assert_eq!(run.code, Some(0), "{}", run.text);
    let told = concat!("installed sbx ", env!("CARGO_PKG_VERSION"), " at ");
    assert!(run.text.contains(told), "{}", run.text);
}

/// What is installed is run while the script is still being read, and hears nothing of it: neither
/// the run that tries it nor the one that checks the host.
#[test]
fn what_is_installed_hears_nothing_of_the_script() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    let body = FAKE_SBX.replacen(
        "#!/bin/sh\n",
        "#!/bin/sh\nread -r heard && echo \"$1 heard $heard\" >&2\n",
        1,
    );
    fx.publish("v2.0.0", "sbx-linux-x86_64", &body, None);
    // More than a shell takes from a pipe at once, so some is left there while the script runs.
    let script = [script(), b"# the script goes on\n".repeat(1024)].concat();
    let run = fx.run(&script, &[], &[&fx.fake_uname("Linux", "x86_64")]);
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("doctor ran") && !run.text.contains("heard"),
        "{}",
        run.text
    );
}

/// A directory where the binary goes would take it in under another name, so it is refused, on
/// either system, before anything is fetched.
#[test]
fn a_directory_in_the_place_of_sbx_is_refused() {
    for kernel in ["Linux", "Darwin"] {
        let fx = Release::new();
        fx.announce("v2.0.0");
        fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
        fx.publish_macos("v2.0.0");
        put(&fx.installed().join("kept"), "");
        let run = fx.run(
            &script(),
            &[],
            &[
                &fx.recording_curl(),
                &fx.fake_limactl(),
                &fx.fake_uname(kernel, "x86_64"),
            ],
        );
        assert_eq!(run.code, Some(1), "{kernel}: {}", run.text);
        assert!(
            run.text.contains("is a directory"),
            "{kernel}: {}",
            run.text
        );
        assert_eq!(entries(&fx.installed()), ["kept"], "{kernel}");
        assert!(
            fx.curl_calls().is_empty(),
            "{kernel}: {:?}",
            fx.curl_calls()
        );
    }
}

/// An `sbx` that a shell would find before the one installed is named.
#[test]
fn another_sbx_first_on_path_is_named() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let other = fx.root.join("other");
    put_executable(&other.join("sbx"), FAKE_SBX);
    let bin = fx.home().join(".local/bin");
    let run = fx.run(
        &script(),
        &[],
        &[&other, &bin, &fx.fake_uname("Linux", "x86_64")],
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    let named = format!(
        "another sbx comes first on PATH: {}",
        other.join("sbx").to_string_lossy()
    );
    assert!(run.text.contains(&named), "{}", run.text);
}

#[test]
fn a_directory_already_on_path_gets_no_hint() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let bin = fx.home().join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    // Written with a slash at its end as well, which PATH does without.
    for written in ["", "$HOME/.local/bin/", "$HOME/.local/bin//"] {
        let asked = format!("SBX_INSTALL_DIR=\"{written}\"; export SBX_INSTALL_DIR\n");
        let script = asked + &String::from_utf8(script()).expect("the script is text");
        let run = fx.run(
            script.as_bytes(),
            &[],
            &[&bin, &fx.fake_uname("Linux", "x86_64")],
        );
        assert_eq!(run.code, Some(0), "{written}: {}", run.text);
        assert!(
            !run.text.contains("is not on PATH") && !run.text.contains("another sbx"),
            "{written}: {}",
            run.text
        );
    }
}

#[test]
fn with_no_stable_release_nothing_is_installed_and_the_way_out_is_named() {
    let fx = Release::new();
    fx.publish("latest", "sbx-linux-x86_64", FAKE_SBX, None);
    let run = fx.run(&script(), &[], &[]);

    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("could not look up the newest release")
            && run.text.contains("SBX_VERSION"),
        "{}",
        run.text
    );
    assert!(!fx.installed().exists());

    let fx = Release::over_an_earlier_one();
    put(&fx.root.join("api/latest"), "{\"message\": \"odd\"}\n");
    let run = fx.run(&script(), &[], &[]);
    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(run.text.contains("named no tag"), "{}", run.text);
    assert!(fx.keeps_the_earlier_one());

    // A tag that is no tag would be spliced into the addresses.
    fx.announce("../v2");
    let run = fx.run(&script(), &[], &[]);
    assert_eq!(run.code, Some(1), "{}", run.text);
    let said = "the newest release's tag is not a release tag: '../v2'";
    assert!(run.text.contains(said), "{}", run.text);
    assert!(fx.keeps_the_earlier_one());
}

#[test]
fn a_version_is_installed_when_asked_for_and_refused_when_it_is_not_a_tag() {
    let fx = Release::new();
    fx.publish("latest", "sbx-linux-x86_64", FAKE_SBX, None);
    let uname = fx.fake_uname("Linux", "x86_64");
    let run = fx.run(&script(), &[("SBX_VERSION", "latest")], &[&uname]);
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(run.text.contains("(latest)"), "{}", run.text);

    let fx = Release::over_an_earlier_one();
    for bad in ["../v2", "v2 0", "v2/x"] {
        let run = fx.run(&script(), &[("SBX_VERSION", bad)], &[]);
        assert_ne!(run.code, Some(0), "{bad}: {}", run.text);
        assert!(
            run.text.contains("is not a release tag"),
            "{bad}: {}",
            run.text
        );
    }
    assert!(fx.keeps_the_earlier_one());
}

/// A `.sha256` that names a file names the asset, `*` marking binary mode or not; one naming
/// another file is not this download's checksum, whatever digest it holds, and installs nothing.
#[test]
fn a_checksum_naming_another_file_installs_nothing() {
    let digest = sha256_hex(FAKE_SBX.as_bytes());
    for (named, installs) in [
        (format!("{digest}  sbx-linux-x86_64"), true),
        (format!("{digest} *sbx-linux-x86_64"), true),
        (format!("{digest}  sbx-linux-aarch64"), false),
    ] {
        let fx = Release::over_an_earlier_one();
        fx.announce("v2.0.0");
        fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, Some(&named));
        let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
        if installs {
            let held = std::fs::read_to_string(fx.installed()).unwrap();
            assert_eq!(held, FAKE_SBX, "{named}: {}", run.text);
        } else {
            assert!(fx.keeps_the_earlier_one(), "{named}: {}", run.text);
            assert!(
                run.text.contains("names another file"),
                "{named}: {}",
                run.text
            );
        }
    }
}

#[test]
fn a_download_that_does_not_match_its_checksum_installs_nothing() {
    let fx = Release::over_an_earlier_one();
    fx.announce("v2.0.0");
    fx.publish(
        "v2.0.0",
        "sbx-linux-x86_64",
        FAKE_SBX,
        Some(&"0".repeat(64)),
    );
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("checksum mismatch") && run.text.contains("nothing was installed"),
        "{}",
        run.text
    );
    assert!(fx.keeps_the_earlier_one());

    let fx = Release::over_an_earlier_one();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let sum = fx.root.join("download/v2.0.0/sbx-linux-x86_64.sha256");
    std::fs::remove_file(sum).unwrap();
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
    assert_eq!(run.code, Some(1), "{}", run.text);
    assert!(
        run.text.contains("could not download ") && run.text.contains("x86_64.sha256"),
        "{}",
        run.text
    );
    assert!(fx.keeps_the_earlier_one());

    for malformed in ["abc", &"G".repeat(64), ""] {
        let fx = Release::over_an_earlier_one();
        fx.announce("v2.0.0");
        fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, Some(malformed));
        let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "x86_64")]);
        assert_ne!(run.code, Some(0), "{malformed:?}: {}", run.text);
        assert!(
            run.text.contains("is not a SHA-256"),
            "{malformed:?}: {}",
            run.text
        );
        assert!(fx.keeps_the_earlier_one(), "{malformed:?}");
    }
}

/// The download is checked whatever the user's `TMPDIR` is called: `sha256sum`, given a file name
/// holding a backslash, starts its line with `\`, which a digest read off that line would carry.
#[test]
fn a_temporary_directory_named_with_a_backslash_still_checks_the_download() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    // Relative to the fixture root, where the script runs, so the word is the same whatever the
    // root is called.
    let tmp = "t\\mp";
    put(&fx.root.join(tmp).join(".keep"), "");
    let run = fx.run(
        &script(),
        &[("TMPDIR", tmp)],
        &[&fx.fake_uname("Linux", "x86_64")],
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(
        std::fs::read_to_string(fx.installed()).unwrap(),
        FAKE_SBX,
        "{}",
        run.text
    );
}

/// A local address that drops every connection it is given, and the count of them. A fetch over
/// plain http fails here as it does at a port nothing listens on; what the count adds is whether it
/// was tried.
fn dropping_address() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a local port");
    let address = listener.local_addr().expect("the port that was bound");
    let reached = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reached);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            // Counted before it is dropped, so that a client told of the end finds itself counted.
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (address, reached)
}

/// Neither address the script reads from is fetched over plain http: the refusal comes before any
/// connection. A redirect to it is refused by the same command, whose arguments say so on every
/// fetch: a redirect takes an https server to give, which nothing here is.
#[test]
fn nothing_is_fetched_over_plain_http() {
    let (address, reached) = dropping_address();
    let base = format!("http://{address}/x");
    for (env, said) in [
        (
            &[("SBX_VERSION", "v2.0.0"), ("SBX_DOWNLOAD_BASE", &base)][..],
            "could not download http://",
        ),
        (
            &[("SBX_RELEASES_API", base.as_str())][..],
            "could not look up the newest release at http://",
        ),
    ] {
        let fx = Release::new();
        let run = fx.run(&script(), env, &[&fx.fake_uname("Linux", "x86_64")]);
        assert_ne!(run.code, Some(0), "{env:?}: {}", run.text);
        assert!(run.text.contains(said), "{env:?}: {}", run.text);
        assert!(!fx.installed().exists(), "{env:?}");
        assert_eq!(
            reached.load(Ordering::SeqCst),
            0,
            "{env:?}: the address was reached over plain http"
        );
    }

    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let run = fx.run(
        &script(),
        &[],
        &[&fx.recording_curl(), &fx.fake_uname("Linux", "x86_64")],
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    let calls = fx.curl_calls();
    assert_eq!(calls.len(), 3, "the tag, the binary, its sum: {calls:?}");
    for call in &calls {
        assert!(
            call.contains("--proto =https,file ") && call.contains("--proto-redir =https "),
            "{call}"
        );
    }
}

/// No download waits for ever: each call bounds the wait for an answer and the wait for the next
/// byte, and asks again where the bound was met. The system's `curl` runs them, so one that did not
/// know an option would fail the installation.
#[test]
fn a_server_that_does_not_answer_is_given_up_and_asked_again() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let run = fx.run(
        &script(),
        &[],
        &[&fx.recording_curl(), &fx.fake_uname("Linux", "x86_64")],
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    let calls = fx.curl_calls();
    assert_eq!(calls.len(), 3, "the tag, the binary, its sum: {calls:?}");
    for call in &calls {
        for bound in [
            "--connect-timeout 20 ",
            "--speed-limit 1 --speed-time 60 ",
            "--retry 3 ",
        ] {
            assert!(call.contains(bound), "{bound}: {call}");
        }
    }
}

#[test]
fn a_relative_directory_and_a_malformed_repository_are_refused() {
    let fx = Release::new();
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "v2.0.0"), ("SBX_INSTALL_DIR", "bin")],
        &[],
    );
    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("must be an absolute path"),
        "{}",
        run.text
    );

    for repo in ["gigi206", "a/b/c", "/ops-cli", "gigi206/", "a b/c", "a/b;x"] {
        let run = fx.run(&script(), &[("SBX_REPO", repo)], &[]);
        assert_ne!(run.code, Some(0), "{repo}: {}", run.text);
        assert!(
            run.text.contains("SBX_REPO must be owner/name"),
            "{repo}: {}",
            run.text
        );
    }
    assert!(!fx.installed().exists());
}

#[test]
fn the_asset_follows_the_machine_and_an_unknown_one_is_refused() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    let arm = FAKE_SBX.replace("9.9.9", "9.9.9-arm");
    fx.publish("v2.0.0", "sbx-linux-aarch64", &arm, None);
    let run = fx.run(&script(), &[], &[&fx.fake_uname("Linux", "aarch64")]);
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(std::fs::read_to_string(fx.installed()).unwrap(), arm);

    for (kernel, machine, said) in [
        ("Linux", "riscv64", "no release is published for riscv64"),
        ("FreeBSD", "amd64", "not on FreeBSD"),
    ] {
        let fx = Release::new();
        fx.announce("v2.0.0");
        let run = fx.run(&script(), &[], &[&fx.fake_uname(kernel, machine)]);
        assert_ne!(run.code, Some(0), "{kernel}/{machine}: {}", run.text);
        assert!(run.text.contains(said), "{kernel}/{machine}: {}", run.text);
        assert!(!fx.installed().exists());
    }
}

#[test]
fn a_doctor_that_reports_a_problem_leaves_the_install_in_place() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let run = fx.run(
        &script(),
        &[("FAKE_DOCTOR_RC", "1")],
        &[&fx.fake_uname("Linux", "x86_64")],
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text
            .contains("sbx is installed, but doctor reported a problem"),
        "{}",
        run.text
    );
    assert!(fx.installed().exists());
}

/// The script does nothing until its last line has arrived: cut at the end of any of the lines before
/// it, it asks the machine nothing, fetches nothing and leaves nothing. A script run line by line as
/// it arrives would have done all of that by then.
///
/// Cut at each of its last sixty lines, which hold the function that calls the others and what comes
/// after it: the lines before them only define functions.
#[test]
fn a_script_cut_short_in_the_pipe_runs_nothing() {
    let fx = Release::new();
    fx.announce("v2.0.0");
    fx.publish("v2.0.0", "sbx-linux-x86_64", FAKE_SBX, None);
    let path = [&fx.recording_curl(), &fx.fake_uname("Linux", "x86_64")];
    let paths: Vec<&Path> = path.iter().map(|p| p.as_path()).collect();
    let whole = script();
    assert!(whole.ends_with(b"\n"), "the last line is a whole one");
    let ends: Vec<usize> = whole
        .iter()
        .enumerate()
        .filter_map(|(at, byte)| (*byte == b'\n').then_some(at + 1))
        .collect();
    let (_, before_the_last) = ends.split_last().expect("a script has lines");
    let mut ran = Vec::new();
    for cut in before_the_last.iter().rev().take(60) {
        let run = fx.run(&whole[..*cut], &[], &paths);
        let did = [fx.calls_in("fakebin"), fx.curl_calls()].concat();
        if !did.is_empty() || fx.installed().exists() || !entries(&fx.root.join("tmp")).is_empty() {
            let last = whole[..*cut - 1].rsplit(|b| *b == b'\n').next();
            ran.push(format!(
                "cut after {:?}: {did:?}\n{}",
                String::from_utf8_lossy(last.unwrap_or_default()),
                run.text
            ));
            // The logs only grow, so what comes after would be blamed for this one.
            break;
        }
    }
    assert!(ran.is_empty(), "{}", ran.join("\n"));

    // Whole, it calls both stand-ins and installs, so their silence above is the script's.
    let run = fx.run(&whole, &[], &paths);
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(!fx.calls_in("fakebin").is_empty() && !fx.curl_calls().is_empty());
    assert!(fx.installed().exists());
}

#[test]
fn on_macos_the_guest_is_created_and_the_wrapper_installed() {
    let fx = Release::new();
    fx.publish_macos("latest");
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "latest")],
        &[&fx.fake_limactl(), &fx.fake_uname("Darwin", "arm64")],
    );

    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(
        std::fs::read_to_string(fx.installed()).unwrap(),
        FAKE_SBX,
        "the wrapper is what lands on PATH"
    );
    assert!(fx.home().join("Projects").is_dir(), "{}", run.text);
    let calls = fx.lima_calls();
    assert!(
        calls.iter().any(|c| c.starts_with(
            "create --tty=false --name sbx --param projects=Projects --param release=latest "
        )),
        "the guest is created for the release asked for, seeing ~/Projects: {calls:?}"
    );
    assert!(
        calls.iter().any(|c| c == "start --tty=false sbx"),
        "{calls:?}"
    );
    assert!(run.text.contains("doctor ran"), "{}", run.text);
}

/// A guest that is not there, or does not run, leaves nothing for a wrapper to reach.
#[test]
fn on_macos_a_guest_that_cannot_be_made_or_started_ends_the_install() {
    for verb in ["create", "start"] {
        let fx = Release::new();
        fx.publish_macos("latest");
        let run = fx.run(
            &script(),
            &[("SBX_VERSION", "latest"), ("FAKE_LIMA_FAILS", verb)],
            &[&fx.fake_limactl(), &fx.fake_uname("Darwin", "arm64")],
        );
        assert_eq!(run.code, Some(1), "{verb}: {}", run.text);
        let said = format!("limactl could not {verb} the instance 'sbx'");
        assert!(run.text.contains(&said), "{}", run.text);
        assert!(!fx.installed().exists(), "{verb}");
    }
}

#[test]
fn on_macos_an_existing_guest_is_kept() {
    let fx = Release::new();
    fx.publish_macos("latest");
    // The directory a new guest would share, which this one may not.
    std::fs::create_dir_all(fx.home().join("Projects")).unwrap();
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "latest"), ("FAKE_LIMA_EXISTS", "1")],
        &[&fx.fake_limactl(), &fx.fake_uname("Darwin", "x86_64")],
    );

    assert_eq!(run.code, Some(0), "{}", run.text);
    let calls = fx.lima_calls();
    assert!(
        calls
            .iter()
            .all(|c| !c.starts_with("create") && !c.starts_with("delete")),
        "an existing guest is neither recreated nor deleted: {calls:?}"
    );
    assert!(run.text.contains("is kept as it is"), "{}", run.text);
    assert!(
        run.text
            .contains("run sbx from a directory the guest shares\n")
            && run
                .text
                .contains("run sbx doctor from a directory the guest shares")
            && !run.text.contains("~/Projects")
            && !run.text.contains("doctor ran"),
        "{}",
        run.text
    );
    assert_eq!(std::fs::read_to_string(fx.installed()).unwrap(), FAKE_SBX);
}

#[test]
fn on_macos_without_lima_or_with_a_bad_projects_directory_nothing_is_installed() {
    let fx = Release::new();
    fx.publish_macos("latest");
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "latest")],
        &[&fx.fake_uname("Darwin", "arm64")],
    );
    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("limactl is not on PATH") && run.text.contains("brew install lima"),
        "{}",
        run.text
    );
    assert!(!fx.installed().exists());

    for bad in ["/Users/x", "..", "a/../b", "a//b", "a b", "a\"b"] {
        let run = fx.run(
            &script(),
            &[("SBX_VERSION", "latest"), ("SBX_LIMA_PROJECTS", bad)],
            &[&fx.fake_limactl(), &fx.fake_uname("Darwin", "arm64")],
        );
        assert_ne!(run.code, Some(0), "{bad:?}: {}", run.text);
        assert!(
            run.text.contains("SBX_LIMA_PROJECTS must be")
                && run
                    .text
                    .contains("letters, digits, '.', '_', '-' and '/' alone"),
            "{bad:?}: {}",
            run.text
        );
        assert!(!fx.installed().exists(), "{bad:?}");
        // Asked at each value: the log only grows, so the first value that reached `limactl` is
        // the one named.
        assert!(fx.lima_calls().is_empty(), "{bad:?}: {:?}", fx.lima_calls());
    }
}

/// An agent launchd does not load is told as one that is off, and never as one that runs.
#[test]
fn on_macos_only_the_agents_launchd_loads_are_told_to_run() {
    let (theme, notify) = ("org.sbx.lima.theme", "org.sbx.lima.notify");
    for (refused, runs) in [
        ("nothing", Some(format!("{theme} and {notify}"))),
        (theme, Some(notify.to_string())),
        (notify, Some(theme.to_string())),
        ("org.sbx.lima", None),
    ] {
        let fx = Release::new();
        fx.publish_macos("latest");
        let run = fx.run(
            &script(),
            &[("SBX_VERSION", "latest"), ("FAKE_LAUNCHD_REFUSES", refused)],
            &[
                &fx.fake_mac_tools(&[]),
                &fx.fake_launchctl(),
                &fx.fake_limactl(),
                &fx.fake_uname("Darwin", "arm64"),
            ],
        );
        assert_eq!(run.code, Some(0), "{refused}: {}", run.text);
        let told = run.text.lines().find_map(|l| l.split_once("launchd runs "));
        assert_eq!(
            told.map(|(_, a)| a),
            runs.as_deref(),
            "{refused}: {}",
            run.text
        );
        for (agent, channel) in [(theme, "theme"), (notify, "notify")] {
            let off = format!("{agent}.plist; the {channel} channel stays off");
            let refused = agent.contains(refused);
            assert_eq!(run.text.contains(&off), refused, "{agent}: {}", run.text);
        }
    }
}

#[test]
fn on_macos_a_release_without_the_template_is_named() {
    let fx = Release::new();
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "v1.9.0")],
        &[&fx.fake_limactl(), &fx.fake_uname("Darwin", "arm64")],
    );
    assert_ne!(run.code, Some(0), "{}", run.text);
    assert!(
        run.text.contains("may predate the macOS support"),
        "{}",
        run.text
    );
    assert!(!fx.installed().exists());
    assert!(fx.lima_calls().is_empty(), "{:?}", fx.lima_calls());
}

#[test]
fn on_macos_the_bridge_and_its_two_agents_are_installed_and_replaced() {
    let fx = Release::new();
    fx.publish_macos("latest");
    let path = [
        &fx.fake_launchctl(),
        &fx.fake_limactl(),
        &fx.fake_uname("Darwin", "arm64"),
    ];
    let paths: Vec<&Path> = path.iter().map(|p| p.as_path()).collect();
    let run = fx.run(&script(), &[("SBX_VERSION", "latest")], &paths);
    assert_eq!(run.code, Some(0), "{}", run.text);

    let state = fx.home().join(".local/state/sbx/lima");
    for dir in ["theme", "notify/staging", "notify/queue"] {
        assert!(
            state.join(dir).is_dir(),
            "{dir} is made before Lima mounts it"
        );
    }
    let bridge = fx.home().join(".local/share/sbx/lima/sbx-bridge");
    assert_eq!(std::fs::read_to_string(&bridge).unwrap(), FAKE_BRIDGE);
    let mode = std::fs::metadata(&bridge).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755, "{mode:o}");

    let agents = fx.home().join("Library/LaunchAgents");
    // Read as bytes: an agent names the bridge and the queue by their paths under the fixture home,
    // which need not be UTF-8. What it says around them is read as text.
    let read = |name: &str| {
        let path = agents.join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    };
    let names = |plist: &[u8], path: &[u8]| plist.windows(path.len()).any(|w| w == path);
    let (theme_bytes, notify_bytes) = (
        read("org.sbx.lima.theme.plist"),
        read("org.sbx.lima.notify.plist"),
    );
    let theme = String::from_utf8_lossy(&theme_bytes);
    let notify = String::from_utf8_lossy(&notify_bytes);
    // macOS names a background item after its program, so the program is the bridge itself.
    let program = [
        &b"<array><string>"[..],
        bridge.as_os_str().as_bytes(),
        b"</string>",
    ]
    .concat();
    for (bytes, plist) in [(&theme_bytes, &theme), (&notify_bytes, &notify)] {
        assert!(
            names(bytes, &program) && !plist.contains("/bin/sh"),
            "{plist}"
        );
    }
    assert!(
        theme.contains("<string>theme</string>")
            && theme.contains("WatchPaths")
            && theme.contains(".GlobalPreferences.plist")
            && theme.contains("StartInterval"),
        "{theme}"
    );
    let queue = state.join("notify/queue");
    assert!(
        notify.contains("<string>notify</string>")
            && notify.contains("QueueDirectories")
            && names(&notify_bytes, queue.as_os_str().as_bytes()),
        "{notify}"
    );

    let calls = fx.launchctl_calls();
    for agent in ["org.sbx.lima.theme", "org.sbx.lima.notify"] {
        let out = calls
            .iter()
            .position(|c| c.starts_with("bootout") && c.ends_with(agent));
        let load = calls
            .iter()
            .position(|c| c.starts_with("bootstrap") && c.ends_with(&format!("{agent}.plist")));
        assert!(
            matches!((out, load), (Some(o), Some(l)) if o < l),
            "{agent} is booted out before it is bootstrapped: {calls:?}"
        );
    }

    // Again, over another bridge: the files are replaced in place, and the agents reloaded rather
    // than duplicated, since one that is left running keeps the bridge it was started from.
    let next = FAKE_BRIDGE.replace("bridge", "next-bridge");
    fx.republish_macos("latest", "dist/macos/sbx-bridge", &next);
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "latest"), ("FAKE_LIMA_EXISTS", "1")],
        &paths,
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(std::fs::read_to_string(&bridge).unwrap(), next);
    let calls = fx.launchctl_calls();
    for agent in ["org.sbx.lima.theme", "org.sbx.lima.notify"] {
        let plist = format!("{agent}.plist");
        let verbs: Vec<&str> = calls
            .iter()
            .filter(|c| c.ends_with(agent) || c.ends_with(&plist))
            .filter_map(|c| c.split(' ').next())
            .collect();
        assert_eq!(
            verbs,
            ["bootout", "bootstrap", "bootout", "bootstrap"],
            "{agent} is reloaded by each run: {calls:?}"
        );
    }
    let installed_agents = entries(&agents);
    assert_eq!(
        installed_agents.len(),
        2,
        "two agents, whatever the number of runs: {installed_agents:?}"
    );
}

/// Where the notifier lands, beside the bridge.
fn notifier(fx: &Release) -> PathBuf {
    fx.home().join(".local/share/sbx/lima/sbx.app")
}

/// With the system's tools, the notifier is compiled from the published script, given sbx's
/// identifier, name and icon, kept out of the Dock, offered for its own notes only, and signed;
/// a second run replaces it rather than nesting a copy inside it.
#[test]
fn on_macos_the_notifier_is_built_with_sbxs_identity_and_replaced() {
    let fx = Release::new();
    fx.publish_macos("latest");
    let path = [
        &fx.fake_mac_tools(&[]),
        &fx.fake_launchctl(),
        &fx.fake_limactl(),
        &fx.fake_uname("Darwin", "arm64"),
    ];
    let paths: Vec<&Path> = path.iter().map(|p| p.as_path()).collect();
    let run = fx.run(&script(), &[("SBX_VERSION", "latest")], &paths);
    assert_eq!(run.code, Some(0), "{}", run.text);

    let app = notifier(&fx);
    assert_eq!(
        std::fs::read_to_string(app.join("Contents/Resources/main")).unwrap(),
        FAKE_NOTIFY_SCRIPT,
        "compiled from the published script"
    );
    assert!(app.join("Contents/Resources/droplet.icns").is_file());
    let calls = fx.tool_calls();
    for wanted in [
        "plutil -replace CFBundleIdentifier -string org.sbx.lima.notifier ",
        "plutil -replace CFBundleName -string sbx ",
        "plutil -replace LSUIElement -bool true ",
    ] {
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with(wanted) && c.ends_with("/Contents/Info.plist")),
            "{wanted:?} not in {calls:?}"
        );
    }
    assert!(
        calls.iter().any(
            |c| c.starts_with("plutil -replace CFBundleDocumentTypes") && c.contains("sbxnote")
        ),
        "{calls:?}"
    );
    let sign = calls
        .iter()
        .position(|c| c.starts_with("codesign --force --sign -"));
    let last_edit = calls
        .iter()
        .rposition(|c| c.starts_with("plutil") || c.starts_with("iconutil"));
    assert!(
        matches!((last_edit, sign), (Some(e), Some(s)) if e < s),
        "signed after its last edit: {calls:?}"
    );
    assert!(
        run.text.contains("installed the sbx notifier"),
        "{}",
        run.text
    );

    let next = "on open theNextFiles\nend open\n";
    fx.republish_macos("latest", "dist/macos/sbx-notify.applescript", next);
    let run = fx.run(
        &script(),
        &[("SBX_VERSION", "latest"), ("FAKE_LIMA_EXISTS", "1")],
        &paths,
    );
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert_eq!(
        std::fs::read_to_string(app.join("Contents/Resources/main")).unwrap(),
        next,
        "a reinstall replaces the application"
    );
    // By its whole listing: a copy moved into the one in place keeps the name it was made under.
    assert_eq!(entries(&app), ["Contents"], "and never nests one in it");
    let share = entries(app.parent().unwrap());
    assert!(
        !share.iter().any(|n| n.as_bytes().starts_with(b".sbx.app")),
        "no partial copy left: {share:?}"
    );
}

/// A Mac without one of the tools still gets sbx: the notifier is skipped, said so, and the bridge
/// keeps raising notes under Script Editor's icon.
#[test]
fn on_macos_a_missing_tool_skips_the_notifier_and_says_so() {
    let fx = Release::new();
    fx.publish_macos("latest");
    let path = [
        &fx.fake_mac_tools(&["iconutil"]),
        &fx.fake_launchctl(),
        &fx.fake_limactl(),
        &fx.fake_uname("Darwin", "arm64"),
    ];
    let paths: Vec<&Path> = path.iter().map(|p| p.as_path()).collect();
    let run = fx.run(&script(), &[("SBX_VERSION", "latest")], &paths);
    assert_eq!(run.code, Some(0), "{}", run.text);
    assert!(
        fx.installed().is_file(),
        "the wrapper is installed regardless"
    );
    assert!(!notifier(&fx).exists());
    assert!(
        run.text.contains("iconutil is not on PATH") && run.text.contains("Script Editor"),
        "{}",
        run.text
    );
}

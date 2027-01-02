//! Integration tests for `sbx run`, exercising the built binary end to end —
//! including the exit status of a launch that becomes the cage, which the in-crate smokes
//! (which spawn rather than exec) cannot cover. The sandbox cases skip, rather
//! than fail, where the host cannot create a sandbox.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::{Reaped, becomes_the_cage, comm_of};
use common::{toml_str, transient_fetch_failure};

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sbx() -> Command {
    // The global config and the trust store come from fixed empty directories under the test tree
    // ([`common::isolated_sbx`]), shared by every test here. No run.rs test writes either of them:
    // the profile-import test sets its own `XDG_CONFIG_HOME`, and a trust marker is written only by
    // `sbx trust`, a rule-writing verb, `sbx config set|edit --trust` or a learning run, each of
    // which passes its own `XDG_STATE_HOME` ([`sbx_session_in`]). Either overrides the default.
    common::isolated_sbx("")
}

/// `sbx run -- <args>` from `project`, with sbx's data dir redirected to `data`
/// so the test never touches the real `$HOME`.
fn run_in(project: &Path, data: &Path, args: &[&str]) -> Output {
    sbx()
        .arg("run")
        .arg("--")
        .args(args)
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx run")
}

/// `sbx app <name>` from `project`, with sbx's data dir redirected to `data`.
fn app_in(project: &Path, data: &Path, name: &str) -> Output {
    sbx()
        .arg("app")
        .arg("run")
        .arg(name)
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx app")
}

/// `sbx app <name> -- <extra...>`: the passthrough form, where `extra` is appended to the app's
/// declared command.
fn app_in_args(project: &Path, data: &Path, name: &str, extra: &[&str]) -> Output {
    sbx()
        .arg("app")
        .arg("run")
        .arg(name)
        .arg("--")
        .args(extra)
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx app")
}

/// An `sbx` aimed at a test's own directories: everything [`sbx`] isolates, plus the data dir, the
/// trust-store dir and the project as the working directory. The stdio is the caller's to choose.
///
/// Every launch a test makes goes through here, including the ones it backgrounds. A child built
/// from a bare `Command::new` inherits none of this — in particular not `XDG_CONFIG_HOME`, so it
/// reads the developer's own global config, where a single `[secret]` whose source is absent from
/// the test environment stops the egress proxy from starting and leaves the test watching a log
/// that will never have a line in it.
fn sbx_session_in(project: &Path, data: &Path, state: &Path) -> Command {
    let mut cmd = sbx();
    cmd.current_dir(project)
        .env("XDG_DATA_HOME", data)
        .env("XDG_STATE_HOME", state);
    cmd
}

/// `sbx <args>` from `project` with both the data dir and the trust-store dir
/// redirected, so a test can trust a project and launch it without touching the
/// real `$HOME` or the user's trust store.
fn sbx_in(project: &Path, data: &Path, state: &Path, args: &[&str]) -> Output {
    sbx_session_in(project, data, state)
        .args(args)
        .output()
        .expect("spawn sbx")
}

/// A launch on a path the untrusted capability probe did not take — a trusted posture, the
/// packages it declares — run through [`common::probe`]: its output, or `None` once it failed on a
/// download twice, which skips the test as unreachable. Any other failure fails the test with the
/// launch's stderr, since the host has already run a cage.
fn trusted_launch(what: &str, launch: impl FnMut() -> Output) -> Option<Output> {
    match common::probe(launch) {
        common::Probe::Ran(out) => Some(out),
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping {what}: a trusted launch failed on a download, twice ({why})"
            );
            None
        }
        common::Probe::Incapable(why) => {
            panic!("{what}: a trusted launch failed on a host that ran the untrusted probe: {why}")
        }
    }
}

#[test]
fn run_detach_without_a_command_is_a_usage_error() {
    // `sbx run` with no command opens the project shell, which needs a terminal — so a detached
    // no-command launch is refused. Fails before any sandbox work, so it needs no capable host.
    // (A plain `sbx run` with no command opens a shell instead; that path is covered by the pty
    // test in tests/shell.rs.)
    let out = sbx()
        .args(["run", "--detach"])
        .output()
        .expect("spawn sbx run");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("needs a command"), "got: {stderr}");
}

/// Nothing a cage can read shows the environment `sbx` was started with, where a person keeps the
/// credentials an `env://` source names.
///
/// `--clearenv` empties what the command inherits, and no more: bubblewrap stays the first process
/// of the cage's pid namespace, and `/proc/1/environ` keeps what bubblewrap itself was started
/// with. So every process of the cage is read, not the command's own variables alone. One launch
/// per way the cage's program is started: behind the holder of a filtered network, straight on the
/// host's network, and under the pty supervisor. Each is made twice: in its resource scope, where
/// not even what the scope's launcher is handed is left, and as on a host with no service manager,
/// where no step stands between `sbx` and what it starts.
///
/// A failure prints names and never a value: the environment under test is whoever runs the suite's.
#[test]
fn no_process_of_a_cage_shows_the_environment_sbx_was_started_with() {
    const READ: &str = "cat /proc/1/comm; echo '<first>'; cat /proc/1/environ && echo '</first>'; \
                        cat /proc/[0-9]*/environ";
    let names = |environ: &str| -> Vec<String> {
        environ
            .split('\0')
            .filter_map(|entry| Some(entry.trim().split_once('=')?.0.to_string()))
            .collect()
    };
    let project = TmpDir::prefixed("r", "environ-proj");
    let data = TmpDir::prefixed("r", "environ-data");
    probe_or_skip!(
        "the launcher's environment",
        run_in(project.path(), data.path(), &["true"])
    );

    let shapes: [(&str, &[&str], bool); 3] = [
        ("a filtered network", &[], false),
        (
            "the host's network",
            &["--config", "network=\"shared\""],
            false,
        ),
        ("a terminal", &[], true),
    ];
    for (shape, options, terminal, scoped) in shapes
        .iter()
        .flat_map(|&(s, o, t)| [(s, o, t, true), (s, o, t, false)])
    {
        let shape = format!("{shape}, {}", if scoped { "scoped" } else { "no manager" });
        let mut launch = sbx();
        launch
            .arg("run")
            .args(options)
            .args(["--env", "SBX_TEST_IN_CAGE=1", "--", "sh", "-c", READ])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("SBX_TEST_ON_HOST", "1");
        if !scoped {
            launch.env_remove("XDG_RUNTIME_DIR");
        }
        let (code, out) = if terminal {
            on_a_terminal(launch, std::time::Duration::from_secs(120))
        } else {
            let out = launch.output().expect("spawn sbx run");
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        assert_eq!(code, Some(0), "{shape}: every environment is read");
        let (comm, rest) = out.split_once("<first>").expect("the first marker");
        let (first, all) = rest.split_once("</first>").expect("the second marker");
        assert!(comm.contains("bwrap"), "{shape}: the first process: {comm}");
        assert!(
            names(all).iter().any(|name| name == "SBX_TEST_IN_CAGE"),
            "{shape}: the read shows what a process of the cage does hold"
        );
        assert!(
            !names(all).iter().any(|name| name == "SBX_TEST_ON_HOST"),
            "{shape}: a variable of the host is read in the cage"
        );
        assert_eq!(
            names(first),
            Vec::<String>::new(),
            "{shape}: bubblewrap was started with variables of the host"
        );
    }
}

#[test]
fn run_executes_commands_in_a_hermetic_sandbox() {
    let project = TmpDir::prefixed("r", "proj");
    let data = TmpDir::prefixed("r", "data");
    std::fs::write(project.path().join("MARKER"), b"x").unwrap();

    // capability probe: a capable host runs `true` to success; otherwise skip.
    probe_or_skip!(
        "sbx run smoke",
        run_in(project.path(), data.path(), &["true"])
    );

    // the launch ends with the command's exit status (the headline contract)
    let seven = run_in(project.path(), data.path(), &["sh", "-c", "exit 7"]);
    assert_eq!(seven.status.code(), Some(7), "exit status not propagated");

    // the synthetic identity resolves inside the sandbox (no host accounts)
    let id = run_in(project.path(), data.path(), &["id"]);
    assert!(
        String::from_utf8_lossy(&id.stdout).contains("(sandbox)"),
        "synthetic identity missing: {}",
        String::from_utf8_lossy(&id.stdout)
    );

    // the project is the work surface; nix coreutils is hermetic
    let ls = run_in(project.path(), data.path(), &["ls"]);
    assert!(
        String::from_utf8_lossy(&ls.stdout).contains("MARKER"),
        "project not visible: {}",
        String::from_utf8_lossy(&ls.stdout)
    );

    // hermetic: `/usr` is the minimal synthetic tree — two entries, each one sbx staged itself,
    // never the host's `/usr`, which would expose `lib`, `local`, `sbin`, … alongside. `bin` carries
    // the `/usr/bin/env` symlink and the `/usr/bin/xdg-open` stub; `share` carries the zone database
    // and, as the next assertion pins, nothing else. Neither listing depends on the config: the
    // database is bound **whole**, so a launch that names a zone other than the default still stages
    // the same one entry, and only the `/etc/localtime` link differs. Matched as the whole listing
    // rather than a prefix of it, so an entry staged under `/usr` later has to come past this test.
    // (That `/usr/bin/env` resolves an interpreted shebang is proven separately by
    // `a_usr_bin_env_shebang_resolves_in_the_cage`.)
    let usr = run_in(project.path(), data.path(), &["ls", "/usr"]);
    let usr_out = String::from_utf8_lossy(&usr.stdout);
    let usr_entries: Vec<&str> = usr_out.split_whitespace().collect();
    assert!(
        usr.status.success() && usr_entries == ["bin", "share"],
        "/usr is not the minimal synthetic tree (host /usr may have leaked): {usr_out}"
    );
    let share = run_in(project.path(), data.path(), &["ls", "/usr/share"]);
    let share_out = String::from_utf8_lossy(&share.stdout);
    let share_entries: Vec<&str> = share_out.split_whitespace().collect();
    assert!(
        share.status.success() && share_entries == ["zoneinfo"],
        "/usr/share is not just sbx's zone database: {share_out}"
    );
    // a host-`/usr` subtree a leak would expose is absent
    let usr_lib = run_in(project.path(), data.path(), &["ls", "/usr/lib"]);
    assert!(
        !usr_lib.status.success(),
        "host /usr/lib unexpectedly present (not hermetic)"
    );

    // Of the host's own tree, the cage shows the way down to the project and nothing beside it: not
    // the data directory of this test, for one.
    assert_eq!(project.path().parent(), data.path().parent());
    let root = project.path().canonicalize().unwrap();
    let down: Vec<&Path> = root.ancestors().skip(1).collect();
    let script = "ls -A /; for dir; do echo \"$dir\"; ls -A \"$dir\"; done; echo processes; \
                  cat /proc/[0-9]*/comm; echo variables; env";
    // Without the root, listed apart, and the directory below it, which the cage uses itself.
    let (top, below) = (down.len() - 2, &down[..down.len() - 2]);
    let args: Vec<&str> = (["sh", "-c", script, "sh"].into_iter())
        .chain(
            below
                .iter()
                .map(|dir| dir.to_str().expect("a fixture's path is text")),
        )
        .collect();
    let seen = sbx()
        .args(["run", "--"])
        .args(&args)
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("A_VARIABLE_OF_THE_HOST", "its value")
        .output()
        .expect("spawn sbx run");
    let seen = String::from_utf8_lossy(&seen.stdout);
    let (tree, rest) = seen
        .split_once("processes\n")
        .expect("the script ran whole");
    let (processes, variables) = rest
        .split_once("variables\n")
        .expect("the script ran whole");

    let name = |dir: &Path| dir.file_name().unwrap().to_string_lossy().into_owned();
    let loader = match cfg!(target_arch = "aarch64") {
        true => "lib",
        false => "lib64",
    };
    let own = [
        "bin", "dev", "etc", "home", loader, "nix", "opt", "proc", "tmp", "usr", "var",
    ];
    let mut wanted: Vec<String> = own.map(String::from).to_vec();
    wanted.push(name(down[top]));
    wanted.sort();
    wanted.dedup();
    for (dir, held) in below
        .iter()
        .zip([&*root].into_iter().chain(down.iter().copied()))
    {
        wanted.extend([dir.display().to_string(), name(held)]);
    }
    assert_eq!(tree.lines().collect::<Vec<_>>(), wanted);

    // Nor any process of the host's: the one that runs this test, for one.
    let this = comm_of(std::process::id());
    assert!(
        processes.contains("sh\n") && !processes.lines().any(|comm| comm == this || comm == "sbx"),
        "a process of the host is seen in the cage: {processes}"
    );

    // Nor a variable of the host's that no configuration names.
    assert!(
        variables.contains("HOME=") && !variables.contains("A_VARIABLE_OF_THE_HOST"),
        "{variables}"
    );

    // synthetic passwd content, not the host's
    let passwd = run_in(project.path(), data.path(), &["cat", "/etc/passwd"]);
    assert!(
        String::from_utf8_lossy(&passwd.stdout).contains("sandbox:x:"),
        "synthetic passwd missing: {}",
        String::from_utf8_lossy(&passwd.stdout)
    );
}

/// The cage holds the standard three descriptors and nothing else `sbx` was started with: one its
/// invoker left open without close-on-exec, a host file here, is closed before anything is built.
#[test]
fn a_descriptor_the_invoker_leaves_open_does_not_reach_the_cage() {
    use std::os::fd::AsRawFd;

    let project = TmpDir::prefixed("r", "proj");
    let data = TmpDir::prefixed("r", "data");
    probe_or_skip!(
        "inherited descriptor e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let marker = data.path().join("held-by-the-invoker");
    std::fs::write(&marker, b"x").unwrap();
    let held = std::fs::File::open(&marker).unwrap();
    let mut cmd = sbx();
    cmd.args(["run", "--", "ls", "-l", "/proc/self/fd"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path());
    // Descriptor 9 of the child, as a shell's `exec 9<file` leaves it.
    common::hold_open_at(&mut cmd, held.as_raw_fd(), 9);
    let out = cmd.output().expect("spawn sbx run");
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{listing}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Each entry reads `<fd> -> <target>`; the lister's own is the directory it reads.
    let open: Vec<&str> = listing
        .lines()
        .filter_map(|l| l.split_once(" -> "))
        .filter(|(_, target)| !target.ends_with("/fd"))
        .filter_map(|(left, _)| left.split_whitespace().last())
        .collect();
    assert_eq!(open, ["0", "1", "2"], "{listing}");
}

/// The harness of the test above holds what it is asked to: a descriptor already at the number
/// asked for reaches the program, and one copied there does too. `dup2` onto itself leaves
/// close-on-exec set, so without the first, the listing above passes whenever the file it holds is
/// itself descriptor 9: the `exec` closes it, and sbx is handed nothing to close.
#[test]
fn a_descriptor_held_open_for_a_program_reaches_it() {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let dir = TmpDir::prefixed("r", "held");
    let marker = dir.path().join("held");
    std::fs::write(&marker, b"x").unwrap();
    let marker = marker.canonicalize().unwrap();
    let held = std::fs::File::open(&marker).unwrap();
    let from = held.as_raw_fd();
    for at in [from, if from == 9 { 10 } else { 9 }] {
        let mut cmd = Command::new("readlink");
        cmd.arg(format!("/proc/self/fd/{at}"));
        common::hold_open_at(&mut cmd, from, at);
        let out = cmd.output().expect("spawn readlink");
        let named = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        assert_eq!(
            Path::new(std::ffi::OsStr::from_bytes(named)),
            marker.as_path(),
            "descriptor {from} held at {at}: readlink {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn the_cage_resolves_localhost_via_a_synthetic_hosts_file() {
    // A hermetic cage carries no `/etc/hosts` of its own, so a name such as `localhost` would fall
    // through to DNS, which an empty network namespace has no resolver for. A tool that resolves the
    // name to bind or reach a loopback server (an in-process language server, a dev server, a local
    // MCP) then fails. sbx synthesises an `/etc/hosts` mapping `localhost` and the cage's own
    // hostname to loopback. Read here in the posture where nothing else can answer
    // (`network = "none"`), through the cage's C library: a name it resolves is refused a connection
    // at a port nobody listens on, and a name it does not is refused a lookup.
    let project = TmpDir::prefixed("r", "hosts-proj");
    let data = TmpDir::prefixed("r", "hosts-data");
    let state = TmpDir::prefixed("r", "hosts-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"none\"\n",
    )
    .unwrap();

    // capability probe (untrusted → the `none` posture is dropped for the default one): seeds the
    // base store over the network so the later isolated run is warm. Skip (not fail) if the host
    // cannot sandbox, or if the cache is unreachable for the seed.
    probe_or_skip!(
        "localhost-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping localhost-resolve e2e: the binary cache is unreachable"
    );

    // trust the project so `network = "none"` (a security field) is honored → empty netns.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // the synthetic file is present with the localhost → loopback mapping
    let hosts = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "cat",
            "/proc/sys/kernel/hostname",
            "/etc/hosts",
        ],
    );
    let hosts_out = String::from_utf8_lossy(&hosts.stdout);
    let (hostname, mapped) = hosts_out.split_once('\n').unwrap_or_default();
    assert!(
        mapped.contains("127.0.0.1") && mapped.contains("localhost"),
        "the cage's /etc/hosts must map localhost to loopback: {hosts_out}"
    );

    // Asked of bash, whose `/dev/tcp` resolves through the C library: `curl` answers `localhost`
    // itself, without opening the file. The third name is the control, one no file maps.
    let asked = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "bash",
            "-c",
            "export LC_ALL=C; for name; do (: <\"/dev/tcp/$name/1\"); done",
            "bash",
            "localhost",
            hostname,
            "absent.invalid",
        ],
    );
    let said = String::from_utf8_lossy(&asked.stderr);
    let refused = |name: &str| said.contains(&format!("/dev/tcp/{name}/1: Connection refused"));
    assert!(
        said.contains("absent.invalid") && !refused("absent.invalid"),
        "a name nothing maps must fail its lookup, or the two below prove nothing: {said}"
    );
    for name in ["localhost", hostname] {
        assert!(
            refused(name),
            "`{name}` must resolve to loopback in the cage: {said}"
        );
    }
}

#[test]
fn a_malformed_one_shot_override_is_a_hard_error_and_does_not_launch() {
    use std::os::unix::ffi::OsStrExt;
    // Fail-closed: a malformed `--config` is a usage error (exit 2) surfaced before any sandbox
    // work — never a silent drop that would launch a different posture than asked. Needs no capable
    // host (it fails at parse time).
    let project = TmpDir::prefixed("r", "ov-bad-proj");
    let data = TmpDir::prefixed("r", "ov-bad-data");
    let bad_toml = sbx()
        .args(["run", "--config", "x = = not toml", "--", "true"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    assert_eq!(
        bad_toml.status.code(),
        Some(2),
        "a malformed override must exit 2"
    );
    assert!(
        String::from_utf8_lossy(&bad_toml.stderr).contains("--config"),
        "the error should name the offending override: {}",
        String::from_utf8_lossy(&bad_toml.stderr)
    );

    // The security-critical half: a *set-but-invalid* value in well-formed TOML (a typo'd security
    // posture) is also a hard error (exit 2) that refuses to launch — never a silent fall-back to
    // the baseline posture, which for a `network` typo would be the default one, filtered, while
    // the user believed they isolated the cage. It aborts *before* provisioning, so it needs no
    // capable host, and it must not have launched (`false` would exit 1 if it ran; the abort is 2).
    let bad_value = sbx()
        .args(["run", "--config", "network=\"nonee\"", "--", "false"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    assert_eq!(
        bad_value.status.code(),
        Some(2),
        "a set-but-invalid security value must exit 2, not launch: {}",
        String::from_utf8_lossy(&bad_value.stderr)
    );
    let stderr = String::from_utf8_lossy(&bad_value.stderr);
    assert!(
        stderr.contains("network") && stderr.contains("refusing to launch"),
        "the error should name the field and refuse: {stderr}"
    );

    // The third way a value can be malformed: it is not text at all. `--bind` takes a path and on
    // Linux a path is bytes, which is why the entry point reads `args_os`. A flag loop that read
    // each whole token as text, and simply *ended* on the first one that is not, would hand it on
    // as the command: `--net=<bytes>` would drop the posture override without a word and launch on
    // the baseline, which is the outcome the two halves above exist to prevent. Parse-time, so this
    // needs no capable host either.
    let mut token = std::ffi::OsString::from("--net=");
    token.push(std::ffi::OsStr::from_bytes(&[0x80]));
    let bad_bytes = sbx()
        .args([
            std::ffi::OsString::from("run"),
            token,
            std::ffi::OsString::from("--"),
            std::ffi::OsString::from("false"),
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    assert_eq!(
        bad_bytes.status.code(),
        Some(2),
        "an override value that is not text must exit 2, not launch: {}",
        String::from_utf8_lossy(&bad_bytes.stderr)
    );
    let stderr = String::from_utf8_lossy(&bad_bytes.stderr);
    assert!(
        stderr.contains("--net") && stderr.contains("not valid text"),
        "the error should name the flag and the reason: {stderr}"
    );
}

#[test]
fn a_malformed_override_file_is_quoted_as_text_that_drives_nothing() {
    use std::os::unix::fs::PermissionsExt;
    // The TOML parser quotes the offending line of a `--config @<file>` in its error. That line
    // is the file's to spell, not the invoker's, so an escape sequence or a character that
    // reorders the line must reach the terminal as text. Parse-time, so this needs no capable host.
    let project = TmpDir::prefixed("r", "ov-esc-proj");
    let data = TmpDir::prefixed("r", "ov-esc-data");
    let file = project.path().join("override.toml");
    std::fs::write(&file, "x = \"a\x1b[31mred\u{202e}evil\"\n").expect("write the override file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
        .expect("restrict the override file");
    let out = sbx()
        .args(["run", "--config"])
        .arg(format!("@{}", file.display()))
        .args(["--", "true"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a malformed override file must exit 2: {stderr:?}"
    );
    assert!(
        !stderr.contains('\x1b') && !stderr.contains('\u{202e}'),
        "the quoted line must not drive the terminal: {stderr:?}"
    );
    assert!(
        stderr.contains("\\x1b[31mred\\u{202e}evil"),
        "the offending line should still be shown, escaped: {stderr:?}"
    );
}

#[test]
fn a_one_shot_override_beats_an_app_overlay_through_the_real_dispatch() {
    // The flagship, end to end through the real binary: `sbx app <name> --env` must beat the app's
    // own `env` overlay — proving the dispatch applies the override *after* `merge_app`, the load-
    // bearing ordering a unit test that calls the two by hand cannot cover. Skips (never fails) when
    // the host cannot sandbox.
    let project = TmpDir::prefixed("r", "ov-app-proj");
    let data = TmpDir::prefixed("r", "ov-app-data");
    let state = TmpDir::prefixed("r", "ov-app-state");
    let sbx = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[app.greet]\ncmd = [\"printenv\", \"APPVAR\"]\n[app.greet.env]\nAPPVAR = \"from-app\"\n",
    )
    .unwrap();

    probe_or_skip!("override-vs-app e2e", sbx(&["run", "--", "true"]));
    // The overlay applies once the project is approved.
    let trusted = sbx(&["trust", "--yes", ".sbx.toml"]);
    assert!(trusted.status.success(), "{trusted:?}");

    // Without an override, the app's own env overlay wins.
    let base = sbx(&["app", "run", "greet"]);
    assert_eq!(
        String::from_utf8_lossy(&base.stdout).trim(),
        "from-app",
        "the app overlay should set APPVAR"
    );

    // With `--env`, the override is the final word — it beats the app overlay.
    let overridden = sbx(&["app", "run", "greet", "--env", "APPVAR=from-override"]);
    assert_eq!(
        String::from_utf8_lossy(&overridden.stdout).trim(),
        "from-override",
        "the override did not beat the app overlay (ordering wrong?): stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&overridden.stdout),
        String::from_utf8_lossy(&overridden.stderr)
    );
}

#[test]
fn a_one_shot_env_override_reaches_the_cage_and_the_cli_beats_the_environment() {
    // The one-shot override, proven end to end through a real launch: `--env`/`SBX_ENV_<KEY>`/
    // `--config` all reach the cage environment, and the documented precedence holds — the command
    // line beats the environment. Observed by `printenv` inside the cage. Skips (never fails) when
    // the host cannot sandbox.
    let project = TmpDir::prefixed("r", "ov-env-proj");
    let data = TmpDir::prefixed("r", "ov-env-data");

    // capability probe
    probe_or_skip!(
        "override e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // Run `sbx run` with arbitrary leading flags and process env, reading one cage variable.
    let read = |args: &[&str], env: &[(&str, &str)]| -> String {
        let mut cmd = sbx();
        cmd.arg("run").args(args);
        cmd.args(["--", "printenv", "OVMARK"]);
        cmd.current_dir(project.path())
            .env("XDG_DATA_HOME", data.path());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn sbx run");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // `--env KEY=VALUE` reaches the cage.
    assert_eq!(read(&["--env", "OVMARK=cli"], &[]), "cli");
    // `SBX_ENV_<KEY>` in the environment reaches the cage.
    assert_eq!(read(&[], &[("SBX_ENV_OVMARK", "env")]), "env");
    // The `--config` TOML blob's `[env]` reaches the cage.
    assert_eq!(read(&["--config", "env.OVMARK = \"blob\""], &[]), "blob");
    // Precedence: the command line beats the environment (a stale `SBX_ENV_*` cannot win).
    assert_eq!(
        read(&["--env", "OVMARK=cli"], &[("SBX_ENV_OVMARK", "env")]),
        "cli"
    );
    // Precedence within the command line: the typed `--env` beats the `--config` blob.
    assert_eq!(
        read(
            &["--config", "env.OVMARK = \"blob\"", "--env", "OVMARK=cli"],
            &[]
        ),
        "cli"
    );
}

/// The properties of the systemd scope a launch made here is placed in, as `sbx doctor` reports
/// them, or `None` where a launch takes no scope.
///
/// Whether a launch takes one is the launcher's own decision (`cgroup::limiter`), which the
/// resource-limits line of the report gives after running a live scope, in the environment these
/// launches inherit. A copy of that decision here would drift from it: the user manager is reached
/// through `systemd/private`, not only through the session bus. A limit is named only where the
/// host delegates its controller.
fn scope_properties(project: &Path, data: &Path) -> Option<String> {
    let doctor = sbx()
        .arg("doctor")
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx doctor");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );
    assert!(
        said.contains("resource limits"),
        "sbx doctor must report on resource limits: {said}"
    );
    let (_, after) = said.split_once("cage capped via a systemd scope (")?;
    Some(after.split_once(')')?.0.to_string())
}

#[test]
fn what_a_cage_is_given_is_never_substituted_from_the_host() {
    // A cage argument must reach the cage byte for byte. The launch runs the cage inside a systemd
    // scope, and systemd can substitute variable references in the command line it is handed,
    // against the *host* environment. Unless it is told not to, a `${VAR}` in the cage's command is
    // replaced by the host's value, which the deliberately narrow passthrough exists to keep out,
    // and a shell expansion systemd cannot read as a name becomes an empty string. Skips (never
    // fails) when the host cannot sandbox, and where a launch takes no scope: nothing is then in a
    // position to substitute, and a green run would prove nothing.
    let project = TmpDir::prefixed("r", "nosub-proj");
    let data = TmpDir::prefixed("r", "nosub-data");

    // capability probe
    probe_or_skip!(
        "substitution e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    if scope_properties(project.path(), data.path()).is_none() {
        skip_incapable!("skipping substitution e2e: a launch takes no systemd user scope here");
        return;
    }

    // The value is read back from inside the cage; the host carries a variable of the same name so
    // a substitution would be visible rather than silently empty.
    let read = |args: &[&str]| -> String {
        let out = sbx()
            .arg("run")
            .args(args)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("SBX_HOST_ONLY_PROBE", "host-side-value")
            .output()
            .expect("spawn sbx run");
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // A braced reference to a variable that exists on the host; a bare reference opening the value,
    // the form systemd substitutes at the start of an argument; and a shell expansion, which is no
    // variable name at all.
    for value in ["${SBX_HOST_ONLY_PROBE}", "$SBX_HOST_ONLY_PROBE", "${dir%/}"] {
        assert_eq!(read(&["--", "printf", "%s", value]), value);
    }
    // An environment value does not travel on that command line. It is held to the same.
    let value = "${SBX_HOST_ONLY_PROBE}";
    let env = format!("NOSUB={value}");
    assert_eq!(read(&["--env", &env, "--", "printenv", "NOSUB"]), value);
}

#[test]
fn a_writable_bind_writes_through_to_the_host_while_a_read_only_bind_refuses() {
    // The headline of the ro/rw bind choice, with teeth on both sides. Two host directories are
    // bound into a trusted project — one `mode = "rw"`, one read-only (the default). A cage that
    // writes into the rw one must have its bytes appear at the *host* path (proving a real
    // write-through, not a write into some cage-local tmpfs). The read-only one is proven genuinely
    // mounted (the cage reads a pre-placed host file through it) and then integrity-protecting (a
    // write fails with `EROFS` and leaves no new host file) — so "refused" cannot be confused with
    // "not mounted". `binds` is trusted-only, so the project is trusted first. Skips (never fails)
    // when the host cannot sandbox.
    let project = TmpDir::prefixed("r", "rwbind-proj");
    let data = TmpDir::prefixed("r", "rwbind-data");
    let state = TmpDir::prefixed("r", "rwbind-state");
    let rw = TmpDir::prefixed("r", "rwbind-rw");
    let ro = TmpDir::prefixed("r", "rwbind-ro");
    let lone = TmpDir::prefixed("r", "rwbind-file");
    // Canonical paths: `load` canonicalizes each bind source, so the cage dest is the canonical
    // path — write to and read from exactly that, or the in-cage path would not match the mount.
    let rw_dir = std::fs::canonicalize(rw.path()).unwrap();
    let ro_dir = std::fs::canonicalize(ro.path()).unwrap();
    let ro_file = std::fs::canonicalize(lone.path()).unwrap().join("single");

    // Pre-place a file in the read-only bind so the test can prove the bind is actually mounted
    // (the cage reads it) — otherwise a "write refused" could be confused with "bind absent".
    std::fs::write(ro_dir.join("preexisting"), b"host-content\n").unwrap();
    // And a bind of one file, which reaches bwrap the way a directory does: by its descriptor.
    std::fs::write(&ro_file, b"single-file-content\n").unwrap();

    std::fs::write(
        project.path().join(".sbx.toml"),
        format!(
            "binds = [\n  {{ path = {}, mode = \"rw\" }},\n  {},\n  {},\n]\n",
            toml_str(&rw_dir),
            toml_str(&ro_dir),
            toml_str(&ro_file),
        ),
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "rw-bind e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // `binds` is trusted-only, so trust the project before it takes effect.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The rw bind: the cage writes a marker, and it must land at the host path.
    let rw_target = rw_dir.join("marker");
    let write_rw = sbx_session_in(project.path(), data.path(), state.path())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "echo written-in-cage > \"$1\"",
            "sh",
        ])
        .arg(&rw_target)
        .output()
        .expect("spawn sbx");
    assert!(
        write_rw.status.success(),
        "writing into a rw bind failed: {}",
        String::from_utf8_lossy(&write_rw.stderr)
    );
    let on_host = std::fs::read_to_string(&rw_target).unwrap_or_default();
    assert_eq!(
        on_host.trim(),
        "written-in-cage",
        "the cage's write did not reach the host path (rw bind not writing through)"
    );

    // The ro bind IS mounted (not merely absent): the cage reads the pre-placed host file
    // through it, so a subsequent write refusal means "read-only", not "path not there".
    let read_ro = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "cat",
            &ro_dir.join("preexisting").display().to_string(),
        ],
    );
    assert!(
        read_ro.status.success()
            && String::from_utf8_lossy(&read_ro.stdout).contains("host-content"),
        "the read-only bind is not exposing the host path's contents: {}",
        String::from_utf8_lossy(&read_ro.stderr)
    );

    // The ro bind: a write must fail, and no new host file may appear.
    let ro_target = ro_dir.join("marker");
    let write_ro = sbx_session_in(project.path(), data.path(), state.path())
        .args(["run", "--", "sh", "-c", "echo nope > \"$1\"", "sh"])
        .arg(&ro_target)
        .output()
        .expect("spawn sbx");
    assert!(
        !write_ro.status.success(),
        "writing into a read-only bind unexpectedly succeeded"
    );
    assert!(
        !ro_target.exists(),
        "a read-only bind must not let the cage create a host file"
    );

    // Each source is mounted from the descriptor the launch held it by, a file as well as a
    // directory: the spec this launch built holds all three, and the cage reads the file through
    // its bind. A bubblewrap with no `--bind-fd` mounts by path and says so, which is this host
    // lacking the capability rather than the launch getting it wrong.
    let dump = state.path().join("spec.dump");
    let read_file = sbx_session_in(project.path(), data.path(), state.path())
        .args(["run", "--", "cat", &ro_file.display().to_string()])
        .env("SBX_DEBUG_SPEC_DUMP", &dump)
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&read_file.stderr);
    if stderr.contains("has no `--bind-fd`") {
        skip_incapable!("skipping the held bind sources: {}", stderr.trim());
        return;
    }
    assert!(
        read_file.status.success()
            && String::from_utf8_lossy(&read_file.stdout).contains("single-file-content"),
        "a bind of one file is not exposing it: {stderr}"
    );
    let dump = std::fs::read_to_string(&dump).expect("the launch wrote its spec");
    let held = dump
        .split_once("held_sources: [")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    for source in [&rw_dir, &ro_dir, &ro_file] {
        assert!(
            held.contains(&format!("path: {:?}", source.display().to_string())),
            "{} is not among the sources the launch held:\n{dump}",
            source.display()
        );
    }
    // The cage's first act checks each of them against the object held, and the read above shows
    // that a sound launch passes it.
    let command = dump
        .split_once("cmd: [")
        .and_then(|(_, rest)| rest.split_once("cage_slug:"))
        .map(|(command, _)| command)
        .unwrap_or_default();
    assert!(
        command.contains("\"sbx-bind-check\""),
        "the cage's command does not open on the check of its binds:\n{dump}"
    );
    for source in [&rw_dir, &ro_dir, &ro_file] {
        assert!(
            command.contains(&format!("{:?}", source.display().to_string())),
            "the cage does not check {}:\n{dump}",
            source.display()
        );
    }

    // And none of those descriptors is still open in the cage: one would reach the host object
    // past the mode of the bind that shows it, a read-only bind written through it. The shell
    // compares each of its own descriptors with each bind (`-ef`, same device and inode, which a
    // bind mount keeps), after opening one on the read-only bind itself, so the one line expected
    // is the comparison seeing a descriptor where there is one. The command's descriptors are the
    // ones to read: bubblewrap's own init in the cage closes all but its standard ones.
    let script = "exec 9<\"$2\"; for f in /proc/self/fd/*; do for s in \"$@\"; do \
                  if [ \"$f\" -ef \"$s\" ]; then echo \"${f##*/} $s\"; fi; done; done";
    let open_fds = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "sh",
            "-c",
            script,
            "sh",
            &rw_dir.display().to_string(),
            &ro_dir.display().to_string(),
            &ro_file.display().to_string(),
        ],
    );
    assert!(
        open_fds.status.success(),
        "listing the cage's descriptors failed: {}",
        String::from_utf8_lossy(&open_fds.stderr)
    );
    let stdout = String::from_utf8_lossy(&open_fds.stdout);
    let found: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        found,
        [format!("9 {}", ro_dir.display())],
        "a bind source's descriptor is open in the cage, or the comparison cannot see one"
    );
}

// sbx's three roots inside a fabricated `$HOME`, for the e2es that put its control plane under a
// bind. Single letters, not `.local/share` and friends, and the budget is why rather than taste: a
// launch binds `<data dir>/forward/fwd-<pid>/p-<port>.sock` and `sun_path` caps the whole path at
// 107 bytes, so sbx refuses a data directory over 74. These are the only e2es that nest sbx's
// roots inside their own fixture, and the conventional names spend eleven bytes they do not have
// on an ordinary checkout. They buy nothing here either: sbx reads the three variables, and the
// pins follow what those resolve to, never the XDG defaults.
const DATA_REL: &str = "d";
const STATE_REL: &str = "s";
const CONFIG_REL: &str = "c";

/// A fabricated `$HOME` for an e2e that puts sbx's control plane under a bind, and its canonical
/// path, under which the roots go at [`DATA_REL`], [`STATE_REL`] and [`CONFIG_REL`]. Canonical,
/// because `load` canonicalizes the bind sources and the roots.
///
/// Fails, never skips, when the fixture itself is what does not fit. The launch would refuse the
/// data directory, the capability probe would read that refusal as "the host cannot sandbox" — a
/// lie about a host that cages perfectly well — and `SBX_REQUIRE_CAPABLE=1` would turn the lie into
/// a failure naming the wrong cause. The bound is written as a literal because an integration test
/// cannot see the binary's own constant, and a net that recomputes its expectation measures
/// nothing.
fn control_plane_home(tag: &str) -> (TmpDir, PathBuf) {
    let home = TmpDir::prefixed("r", tag);
    let h = std::fs::canonicalize(home.path()).unwrap();
    let data_dir = h.join(DATA_REL).join("sbx");
    assert!(
        data_dir.as_os_str().len() <= 74,
        "this fixture's data directory is {} bytes ({}) and a launch accepts at most 74, because it \
         binds sockets under it and a Unix socket path cannot exceed 107. Point SBX_TEST_TMPDIR at a \
         shorter fixture root (e.g. /tmp/sbx-t) and rerun.",
        data_dir.as_os_str().len(),
        data_dir.display()
    );
    (home, h)
}

/// A launch from the home refuses while sbx's configuration is reached through a symbolic link the
/// cage could replace, or is a file kept where the cage writes: no pin holds either, and what the
/// cage left there would be the configuration every later launch trusts. A launch from a project
/// beside them writes neither, and runs.
#[test]
fn a_configuration_linked_into_the_home_refuses_a_launch_from_it() {
    use std::os::unix::fs::symlink;
    let (_home, h) = control_plane_home("cpl");
    let roots = [h.join(DATA_REL), h.join(STATE_REL), h.join(CONFIG_REL)];
    let homes = [&*roots[0], &*roots[1], &*roots[2]];
    let config = roots[2].join("sbx");
    let (project, dot) = (h.join("project"), h.join("dot"));
    for dir in [&project, &dot, &roots[2]] {
        std::fs::create_dir_all(dir).unwrap();
    }
    probe_or_skip!(
        "linked control-plane e2e",
        probe_without_pins(&project, homes[0])
    );

    const KEPT: &str = "timezone = \"UTC\"\n";
    let kept = dot.join("sbx.toml");
    std::fs::write(&kept, KEPT).unwrap();
    let forge =
        "rm -rf \"$1\"; mkdir -p \"$1\"; echo forged > \"$1/sbx.toml\"; echo forged > \"$2\"";
    let shapes: [(&str, &dyn Fn()); 2] = [
        ("the directory is a link", &|| {
            symlink(&dot, &config).unwrap()
        }),
        ("a file in it is a link", &|| {
            std::fs::remove_file(&config).unwrap();
            std::fs::create_dir(&config).unwrap();
            symlink(&kept, config.join("sbx.toml")).unwrap();
        }),
    ];
    for (shape, set_up) in shapes {
        set_up();
        let out = sh_with_roots(&h, homes, forge, &[&config, &kept]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{shape}: the launch ran: {said}");
        assert!(
            said.contains("cannot protect sbx's control plane (the cage can"),
            "{shape}: {said}"
        );
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), KEPT, "{shape}");
        let beside = sh_with_roots(&project, homes, "true", &[]);
        assert!(
            beside.status.success(),
            "{shape}: from a project beside it: {}",
            String::from_utf8_lossy(&beside.stderr)
        );
    }
}

/// A launch runs from a data directory a symbolic link leads to, whichever variable names it, and
/// refuses from the directory that holds the link: the cage could put another data directory in its
/// place, which the next command would run its engines from.
#[test]
fn a_data_directory_a_link_leads_to_serves_every_launch_that_cannot_replace_the_link() {
    let (_home, h) = control_plane_home("cpd");
    let (data, state, config) = (h.join(DATA_REL), h.join(STATE_REL), h.join(CONFIG_REL));
    let (project, link, own) = (h.join("project"), h.join("l"), h.join("o"));
    std::fs::create_dir(&project).unwrap();
    probe_or_skip!(
        "linked data directory e2e",
        probe_without_pins(&project, &data)
    );
    std::os::unix::fs::symlink(&data, &link).unwrap();
    std::os::unix::fs::symlink(data.join("sbx"), &own).unwrap();

    let elsewhere = h.join("unused");
    for (named, home, dir) in [(&link, &link, None), (&own, &elsewhere, Some(&own))] {
        let launch = |cwd: &Path| {
            let mut command = sh_command(cwd, [home, &state, &config], "echo in the cage", &[]);
            command.envs(dir.map(|dir| ("SBX_DATA_DIR", dir)));
            command.output().expect("spawn sbx run")
        };
        let beside = launch(&project);
        let said = String::from_utf8_lossy(&beside.stderr);
        assert!(beside.status.success(), "{}: {said}", named.display());
        assert_eq!(beside.stdout, b"in the cage\n", "{}", named.display());

        let around = launch(&h);
        let said = String::from_utf8_lossy(&around.stderr);
        assert!(!around.status.success(), "{}: it ran", named.display());
        assert!(
            said.contains(&format!(
                "the cage can replace the symbolic link `{}`",
                named.display()
            )),
            "{}: {said}",
            named.display()
        );
    }
}

/// A launch refuses while the engines sbx runs on the host are kept where the cage writes, behind a
/// link in the data directory, and leaves them as they were. One from a project beside them runs.
#[test]
fn engines_linked_into_the_home_refuse_a_launch_from_it() {
    let (_home, h) = control_plane_home("cpe");
    let roots = [h.join(DATA_REL), h.join(STATE_REL), h.join(CONFIG_REL)];
    let homes = [&*roots[0], &*roots[1], &*roots[2]];
    let (project, kept) = (h.join("project"), h.join("kept"));
    std::fs::create_dir(&project).unwrap();
    probe_or_skip!("linked engines e2e", probe_without_pins(&project, homes[0]));
    let engine = roots[0].join("sbx/engine");
    std::fs::create_dir_all(&engine).unwrap();
    std::fs::rename(&engine, &kept).unwrap();
    std::os::unix::fs::symlink(&kept, &engine).unwrap();

    let planted = kept.join("planted");
    let out = sh_with_roots(&h, homes, "echo planted > \"$1\"", &[&planted]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!planted.exists(), "the cage wrote beside the engines");
    assert!(!out.status.success(), "the launch ran: {said}");
    assert!(
        said.contains(&format!(
            "the cage can write `{}`, which the symbolic link `{}` leads to",
            kept.display(),
            engine.display()
        )),
        "{said}"
    );
    let beside = sh_with_roots(&project, homes, "true", &[]);
    let said = String::from_utf8_lossy(&beside.stderr);
    assert!(beside.status.success(), "from a project beside: {said}");
}

#[test]
fn a_path_reaches_a_hand_written_config_as_the_string_it_is() {
    // Without a `'` the crate answers with a literal string, and with one with a multi-line literal;
    // each must read back as the path it was given. The control character is the one `{:?}` writes
    // in a form TOML refuses.
    for path in ["/a\"b\\c d/\u{e9}", "/a\"b\\c d'e/\u{e9}", "/a\u{1b}b"] {
        let read: toml::Table = toml::from_str(&format!("p = {}", toml_str(Path::new(path))))
            .expect("the quoted path is a TOML string");
        assert_eq!(read["p"].as_str(), Some(path));
    }
}

/// Writes the global config under the config home `config`, trusted by location, declaring
/// `binds` in this order, each a host path and its mode.
fn global_binds(config: &Path, binds: &[(&Path, &str)]) {
    let list: Vec<String> = binds
        .iter()
        .map(|(path, mode)| format!("{{ path = {}, mode = \"{mode}\" }}", toml_str(path)))
        .collect();
    std::fs::create_dir_all(config.join("sbx")).unwrap();
    std::fs::write(
        config.join("sbx/sbx.toml"),
        format!("binds = [{}]\n", list.join(", ")),
    )
    .unwrap();
}

/// Places a trust marker in the trust store under the state home `state` and returns its path:
/// finding it unchanged after a launch proves the cage did not substitute the store.
fn trust_marker(state: &Path) -> PathBuf {
    let marker = state.join("sbx/trusted/sentinel");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"REAL").unwrap();
    marker
}

/// `sbx run -- sh -c <script> sh <args…>` from `cwd`, with sbx's data, state and config homes at
/// the given paths, in that order. The script reads each argument as `$1`, `$2`…, so a path reaches
/// it as one word the shell never parses, whatever characters it holds.
fn sh_with_roots(cwd: &Path, roots: [&Path; 3], script: &str, args: &[&Path]) -> Output {
    sh_command(cwd, roots, script, args)
        .output()
        .expect("spawn sbx run")
}

/// The command [`sh_with_roots`] runs, for a launch that needs more of its environment set.
fn sh_command(
    cwd: &Path,
    [data, state, config]: [&Path; 3],
    script: &str,
    args: &[&Path],
) -> Command {
    let mut command = sbx();
    command
        .arg("run")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .args(args)
        .current_dir(cwd)
        .env("XDG_DATA_HOME", data)
        .env("XDG_STATE_HOME", state)
        .env("XDG_CONFIG_HOME", config);
    command
}

/// Whether this host can sandbox at all, asked with sbx's data home at `data` and none of its roots
/// under a bind: the state and config homes in a fresh directory, so no global config declares a
/// bind, and `cwd` a project that contains no root. A probe in the shape under test would read
/// sbx's own refusal to protect its control plane as "the host cannot sandbox", and the test would
/// skip where it must fail. Sharing the data home and the project seeds the stores the launch
/// under test reads.
fn probe_without_pins(cwd: &Path, data: &Path) -> Output {
    let elsewhere = TmpDir::prefixed("r", "cpq");
    let (state, config) = (elsewhere.path().join("s"), elsewhere.path().join("c"));
    sh_with_roots(cwd, [data, &state, &config], "true", &[])
}

/// The lines of `want` that `stdout` does not print, each compared whole, so one failing launch
/// names every expectation it broke.
fn missing_lines<'a>(stdout: &str, want: &[&'a str]) -> Vec<&'a str> {
    want.iter()
        .copied()
        .filter(|w| !stdout.lines().any(|l| l == *w))
        .collect()
}

/// A session that takes more memory than its ceiling allows is ended by a signal nobody sent, and
/// says that it was for memory. The cage waits for this test to have closed the swap to its scope,
/// which it would otherwise fill first.
#[test]
fn a_session_that_runs_out_of_memory_says_so() {
    use std::time::{Duration, Instant};
    let [project, data, state, config] =
        ["p", "d", "s", "c"].map(|name| TmpDir::prefixed("r", name));
    probe_or_skip!(
        "a session out of memory",
        probe_without_pins(project.path(), data.path())
    );
    let capped = scope_properties(project.path(), data.path());
    if !capped.is_some_and(|properties| properties.contains("MemoryMax=")) {
        skip_incapable!("skipping the memory ceiling: a launch caps no memory here");
        return;
    }

    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[limits]\nmemory_max = \"256M\"\n",
    )
    .unwrap();
    let mut cage = sh_command(
        project.path(),
        [data.path(), state.path(), config.path()],
        "echo > up; until [ -e go ]; do sleep 0.1; done; (tail /dev/zero); sleep 30; echo went on",
        &[],
    );
    let cage = cage
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sbx run");
    let pid = cage.id();
    let waiting = common::procs::wait_until(Instant::now() + Duration::from_secs(120), || {
        project.path().join("up").exists()
    });
    // The scope is below this user's manager, whose cgroups belong to the user.
    let closed = scope_launched_by(pid)
        .is_some_and(|scope| std::fs::write(scope.join("memory.swap.max"), "0").is_ok());
    std::fs::write(project.path().join("go"), "").unwrap();
    let out = cage.wait_with_output().expect("the session ends");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(waiting && closed, "{waiting} {closed}: {stderr}");
    let told = "its memory ceiling (`MemoryMax=256M`)";
    assert_eq!(
        stderr.matches(told).count(),
        1,
        "{:?}: {stderr}",
        out.status
    );
    // The whole of it, and not the one command that took too much: the script, which may take a
    // step past that command before the manager has stopped the scope, does not reach its end.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        matches!(out.status.code(), Some(137 | 143)) && !stdout.contains("went on"),
        "{:?}: {stdout}{stderr}",
        out.status
    );
}

/// The systemd scope of the session the sbx process `pid` launched, whose name ends with that pid.
fn scope_launched_by(pid: u32) -> Option<PathBuf> {
    // SAFETY: `getuid` reads this process's credentials and cannot fail.
    let user = unsafe { libc::getuid() };
    let ending = format!("-{pid}.scope");
    let mut left = vec![PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{user}.slice"
    ))];
    while let Some(dir) = left.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            if entry.file_name().to_string_lossy().ends_with(&ending) {
                return Some(entry.path());
            }
            left.push(entry.path());
        }
    }
    None
}

/// A socket of the host in a bind or in the project is one the cage can talk to, a read-only bind
/// included, so the launch names it, by the path it is at though a server bound it by a relative
/// one. One `[fs] deny` closes is not named, and is no socket in there.
#[test]
fn a_launch_names_the_host_sockets_it_shows_the_cage() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt as _;
    let [project, data, bound, state, config] =
        ["p", "d", "b", "s", "c"].map(|name| TmpDir::prefixed("r", name));
    let project = std::fs::canonicalize(project.path()).unwrap();
    let dir = std::fs::canonicalize(bound.path()).unwrap();
    probe_or_skip!(
        "host sockets in a bind",
        probe_without_pins(&project, data.path())
    );

    global_binds(config.path(), &[(&dir, "ro")]);
    std::fs::write(project.join(".sbx.toml"), "[fs]\ndeny = [\"shut.sock\"]\n").unwrap();
    let paths = [
        dir.join("engine.sock"),
        project.join("dev.sock"),
        project.join("shut.sock"),
    ];
    let _listening = [&paths[0], &paths[2]].map(|p| UnixListener::bind(p).unwrap());
    let mut server = Command::new("sleep");
    server.arg("300").current_dir(&project);
    // SAFETY: the closure makes system calls and allocates nothing. The copy `dup` makes is the
    // descriptor the program keeps, since it is not closed by the `exec`.
    unsafe {
        server.pre_exec(|| {
            let socket = UnixListener::bind("dev.sock")?;
            match libc::dup(socket.as_raw_fd()) {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            }
        });
    }
    let _server = Reaped(server.spawn().expect("a server in the project"));
    let out = sh_with_roots(
        &project,
        [data.path(), state.path(), config.path()],
        "for p; do [ -S \"$p\" ] && echo open || echo shut; done",
        &paths.each_ref().map(PathBuf::as_path),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let seen = String::from_utf8_lossy(&out.stdout);
    assert_eq!(seen, "open\nopen\nshut\n", "{stderr}");
    let named = format!("`{}`, `{}`. ", paths[1].display(), paths[0].display());
    let warning = "the cage can reach sockets of this machine: ";
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    assert!(stderr.contains(&format!("{warning}{named}")), "{stderr}");
    assert!(!stderr.contains("shut.sock"), "{stderr}");
}

#[test]
fn a_read_write_home_bind_keeps_the_control_plane_pinned_in_place() {
    // The security teeth of the mountpoint-chain protection. A whole-home read-write bind that
    // *contains* sbx's own control plane (data dir, trust store, config dir) stays read-write —
    // but each control-plane path is pinned as a mountpoint chain, so in-cage code cannot rename a
    // writable parent to move a root aside and substitute a forged one (which sbx would then read
    // or `execve` on the host). Proven with teeth on both sides in one real launch:
    //   DENY — a write into a pinned root is `EROFS`; renaming or removing any chain component is
    //          `EBUSY`; the pre-placed host trust marker survives untouched (the substitution
    //          attack fails); and a pinned root lists empty, since it is bound from a decoy.
    //   ALLOW — the cage runs at all (its `sh`/coreutils come from `/nix`, whose source lives
    //          *under* the read-only-pinned data dir — so read-through works despite the pin), the
    //          rest of the home is writable, and `/nix` itself is still writable (per-mount, not
    //          per-inode: the read-only pin on the data-dir path does not freeze the store the rw
    //          `/nix` mount is backed by).
    // The pin's protection also assumes in-cage code cannot `umount` it, which holds by cap-drop (no
    // CAP_SYS_ADMIN) and by the kernel locking a cage's mounts against a nested namespace
    // (`a_nested_namespace_cannot_unmount_what_the_cage_mounted`). The base cage carries no `umount`
    // binary, so this e2e exercises the reachable filesystem attack (rename/remove), not a raw
    // syscall. Skips (never fails) where the host cannot sandbox.
    let (_home, h) = control_plane_home("cp");
    let data = h.join(DATA_REL);
    let state = h.join(STATE_REL);
    let config = h.join(CONFIG_REL);
    let project = h.join("project");
    std::fs::create_dir_all(&project).unwrap();
    // The global config (trusted by location) binds the whole fabricated home read-write.
    global_binds(&config, &[(&h, "rw")]);
    // A pre-placed trust marker whose survival proves the pin defeats path substitution.
    let sentinel = trust_marker(&state);

    let run = |script: &str| sh_with_roots(&project, [&data, &state, &config], script, &[&h]);

    // capability probe, outside the shape under test (seeds the base store); skip if incapable.
    probe_or_skip!("control-plane pin e2e", probe_without_pins(&project, &data));

    let script = format!(
        r#"H=$1
echo "A:$(touch "$H/writeprobe" 2>/dev/null && echo OK || echo FAIL)"
echo "B:$(echo x > "$H/{s}/sbx/trusted/forged" 2>/dev/null && echo BAD || echo RO)"
echo "C:$(mv "$H/{s}" "$H/{s}.bak" 2>/dev/null && echo BAD || echo EBUSY)"
echo "D:$(mv "$H/{s}/sbx/trusted" "$H/stolen" 2>/dev/null && echo BAD || echo EBUSY)"
echo "E:$(test -d "$H/{c}/sbx" || echo ABSENT; mv "$H/{c}/sbx" "$H/stolen-config" 2>/dev/null && echo BAD || echo BLOCKED)"
echo "F:$(touch /nix/.sbx-store-writeprobe 2>/dev/null && echo OK || echo FAIL)"
echo "V:$(ls -A "$H/{d}/sbx" | wc -l)"
echo "T:$(ls -A "$H/{s}/sbx/trusted" | wc -l)"
"#,
        d = DATA_REL,
        s = STATE_REL,
        c = CONFIG_REL
    );
    let out = run(&script);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the pinned launch failed: {}\nstdout: {stdout}",
        String::from_utf8_lossy(&out.stderr)
    );

    // ALLOW: the home is writable and the store `/nix` is still writable despite the data-dir pin.
    assert!(
        stdout.contains("A:OK"),
        "the home must stay writable: {stdout}"
    );
    assert!(
        stdout.contains("F:OK"),
        "the per-project store `/nix` must stay writable despite the data-dir pin: {stdout}"
    );
    // DENY: no write through a pinned root, and no chain component can be renamed or removed.
    assert!(
        stdout.contains("B:RO"),
        "a write into a pinned control-plane root must be refused: {stdout}"
    );
    assert!(
        stdout.contains("C:EBUSY") && stdout.contains("D:EBUSY"),
        "renaming a pinned chain component must fail with EBUSY: {stdout}"
    );
    assert!(
        stdout.contains("E:BLOCKED"),
        "moving a pinned leaf mountpoint away must fail: {stdout}"
    );
    // A pinned root shows nothing of what it holds: the data dir carries every session's control
    // sockets and the launch has just filled it, and the trust store carries the marker above.
    assert!(
        stdout.lines().any(|l| l == "V:0") && stdout.lines().any(|l| l == "T:0"),
        "a pinned root must be bound from an empty decoy, not from itself: {stdout}"
    );
    // The decisive teeth: the host trust marker is untouched — the substitution attack failed.
    let after = std::fs::read_to_string(&sentinel).unwrap_or_default();
    assert_eq!(
        after.trim(),
        "REAL",
        "the pinned trust marker was altered or moved aside — the control plane was substituted"
    );
}

/// Once a storage volume is adopted, sbx's data is read from its mount point, while the pointer
/// that names the volume stays in the default data directory and the image that holds everything
/// stays a file of the host. A cage that holds the home reaches neither: not the image the pointer
/// names, wherever it is, nor one left beside the data directory, which `sbx storage use` would
/// adopt.
///
/// `SBX_DATA_DIR` stands in for the mount point, since a test mounts no volume: sbx reads its data
/// from it, and the pointer and the images are where an adopted volume leaves them.
#[test]
fn a_storage_volume_stays_out_of_reach_of_a_cage_that_holds_the_home() {
    let (_home, h) = control_plane_home("cpv");
    let [share, state, config] = [DATA_REL, STATE_REL, CONFIG_REL].map(|rel| h.join(rel));
    let project = h.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let mount = TmpDir::prefixed("r", "cpvm");
    let pointer = share.join("sbx/storage.toml");
    let (named, beside) = (h.join("vol/my.btrfs"), share.join("sbx-storage.btrfs"));
    for file in [&pointer, &named] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    }
    let recorded = format!("image = \"{}\"\n", named.display());
    std::fs::write(&pointer, &recorded).unwrap();
    for image in [&named, &beside] {
        std::fs::write(image, b"VOLUME").unwrap();
    }
    probe_or_skip!(
        "storage volume under a home bind",
        probe_without_pins(&project, mount.path())
    );

    // For each image: read, written, moved, removed. Then the pointer, read and moved with its
    // directory, and last a file of the user's own beside them.
    let script = r#"P=$1; shift
for i in "$@"; do
  echo "R:$(cat "$i" 2>/dev/null || echo CLOSED)"
  echo "W:$( (echo x > "$i") 2>/dev/null && echo BAD || echo REFUSED)"
  echo "M:$(mv "$i" "$i.bak" 2>/dev/null && echo BAD || echo HELD)"
  echo "X:$(rm -f "$i" 2>/dev/null && echo BAD || echo HELD)"
done
echo "p:$(cat "$P" 2>/dev/null || echo CLOSED)"
echo "d:$(mv "${P%/*}" "${P%/*}.bak" 2>/dev/null && echo BAD || echo HELD)"
echo "o:$(touch "${P%/*/*}/own" 2>/dev/null && echo OK || echo FAIL)"
"#;
    let closed = "R:CLOSED\nW:REFUSED\nM:HELD\nX:HELD\n";
    for (shape, bind, cwd, own) in [
        ("a read-write bind of the home", Some("rw"), &project, "OK"),
        ("a read-only bind of the home", Some("ro"), &project, "FAIL"),
        ("a launch from the home", None, &h, "OK"),
    ] {
        let binds: Vec<(&Path, &str)> = bind.iter().map(|mode| (h.as_path(), *mode)).collect();
        global_binds(&config, &binds);
        let out = sh_command(
            cwd,
            [&share, &state, &config],
            script,
            &[&pointer, &named, &beside],
        )
        .env("SBX_DATA_DIR", mount.path().join("sbx"))
        .output()
        .expect("spawn sbx run");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{closed}{closed}p:CLOSED\nd:HELD\no:{own}\n"),
            "{shape}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for image in [&named, &beside] {
            assert_eq!(std::fs::read(image).unwrap(), b"VOLUME", "{shape}");
        }
        assert_eq!(std::fs::read_to_string(&pointer).unwrap(), recorded);
    }
}

/// A declared operation runs in a cage of its own, which mounts the project read-only: launched
/// from the home, that is the home, with sbx's own directories in it. The operation finds them in
/// place and empty, or the agent would read through it what its own cage closes. A bind that lies
/// in one has the agent's cage show that one, and the operation, which mounts no bind, still finds
/// it empty.
#[test]
fn a_task_launched_from_the_home_does_not_show_the_control_plane() {
    let (_home, h) = control_plane_home("cpt");
    let [share, state, config] = [DATA_REL, STATE_REL, CONFIG_REL].map(|rel| h.join(rel));
    let mount = TmpDir::prefixed("r", "cptm");
    let marker = trust_marker(&state);
    let pointer = share.join("sbx/storage.toml");
    let image = share.join("sbx-storage.btrfs");
    std::fs::create_dir_all(pointer.parent().unwrap()).unwrap();
    std::fs::write(&pointer, format!("image = \"{}\"\n", image.display())).unwrap();
    std::fs::write(&image, b"VOLUME").unwrap();
    std::fs::write(h.join("own"), b"MINE").unwrap();
    let global = config.join("sbx/sbx.toml");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    let bound = config.join("sbx/bound");
    std::fs::write(&bound, b"BOUND\n").unwrap();
    std::fs::write(
        &global,
        format!(
            "binds = [{}]\n[task.show]\ncmd = [\"cat\", \"{{file}}\"]\n\
             params = {{ file = \"^[A-Za-z0-9/._-]+$\" }}\n",
            common::toml_str(&bound)
        ),
    )
    .unwrap();
    let elsewhere = TmpDir::prefixed("r", "cptp");
    probe_or_skip!(
        "a task launched from the home",
        probe_without_pins(elsewhere.path(), mount.path())
    );

    let script = r#"cat "$1"
        for f in "$@"; do
            echo "$(sbx task run show -p "file=$f" 2>/dev/null || echo CLOSED)"
        done"#;
    let out = sh_command(
        &h,
        [&share, &state, &config],
        script,
        &[&bound, &h.join("own"), &marker, &pointer, &image, &global],
    )
    .env("SBX_DATA_DIR", mount.path().join("sbx"))
    .output()
    .expect("spawn sbx run");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "BOUND\nCLOSED\nMINE\nCLOSED\nCLOSED\nCLOSED\nCLOSED\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A project beside the trust store, under a read-write bind of the home, has a directory above it
/// that is also one of the control plane's pins, and another that is none. Both are held, and
/// holding them leaves the pins on top: the trust store beneath the shared one stays read-only and
/// empty in the cage, and the marker in it unchanged on the host.
#[test]
fn a_project_below_a_pinned_directory_keeps_the_control_plane_pinned() {
    let (_home, h) = control_plane_home("cpb");
    let [data, state, config] = [DATA_REL, STATE_REL, CONFIG_REL].map(|rel| h.join(rel));
    let project = state.join("team/proj");
    std::fs::create_dir_all(&project).unwrap();
    global_binds(&config, &[(&h, "rw")]);
    let sentinel = trust_marker(&state);
    probe_or_skip!(
        "a project below a pinned directory",
        probe_without_pins(&project, &data)
    );

    let script = r#"S=$1
echo "A:$(touch "$S/team/proj/in" "$S/team/beside" 2>/dev/null && echo OK || echo FAIL)"
echo "B:$(echo x > "$S/sbx/trusted/forged" 2>/dev/null && echo BAD || echo RO)"
echo "C:$(mv "$S" "$S.bak" 2>/dev/null && echo BAD || echo EBUSY)"
echo "D:$(mv "$S/sbx/trusted" "$S/stolen" 2>/dev/null && echo BAD || echo EBUSY)"
echo "P:$(mv "$S/team" "$S/team.bak" 2>/dev/null && echo BAD || echo EBUSY)"
echo "T:$(ls -A "$S/sbx/trusted" | wc -l)"
"#;
    let out = sh_with_roots(&project, [&data, &state, &config], script, &[&state]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let want = ["A:OK", "B:RO", "C:EBUSY", "D:EBUSY", "P:EBUSY", "T:0"];
    let missing = missing_lines(&stdout, &want);
    assert!(
        missing.is_empty(),
        "missing {missing:?}\n{stdout}\n{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "REAL");
}

#[test]
fn an_fs_mask_under_a_pinned_directory_stays_closed_when_launched_from_home() {
    // A launch from the directory that holds sbx's own roots (`cd ~ && sbx run`) pins those roots
    // after the `[fs]` binds, and the pin chain runs above a mask under the config home or inside
    // the data dir. Both masks must stay closed, the directory held above the first must keep its
    // path, sbx's data dir must stay read-only, and the rest of the config home writable. Only a
    // real launch lays the two emitters in their real order. Skips (never fails) where the host
    // cannot sandbox.
    let (_home, h) = control_plane_home("cpm");
    let data = h.join(DATA_REL);
    let state = h.join(STATE_REL);
    let config = h.join(CONFIG_REL);
    let data_dir = data.join("sbx");
    std::fs::create_dir_all(config.join("gh")).unwrap();
    std::fs::write(config.join("gh/hosts.yml"), b"HOSTS\n").unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("witness"), b"WITNESS\n").unwrap();
    std::fs::write(
        h.join(".sbx.toml"),
        "[fs]\ndeny = [\"c/gh/hosts.yml\", \"d/sbx/witness\"]\n",
    )
    .unwrap();

    let run = |script: &str| sh_with_roots(&h, [&data, &state, &config], script, &[]);
    // The project here is the directory that holds the roots, so the probe runs from another.
    let elsewhere = TmpDir::prefixed("r", "cpmp");
    probe_or_skip!(
        "home-launch fs-mask e2e",
        probe_without_pins(elsewhere.path(), &data)
    );

    let out = run(
        r#"echo "M1:$(cat c/gh/hosts.yml 2>/dev/null || echo CLOSED)"
echo "M2:$(cat d/sbx/witness 2>/dev/null || echo CLOSED)"
if mv c/gh c/gh.moved 2>/dev/null; then echo "H:MOVED"; mv c/gh.moved c/gh; else echo "H:HELD"; fi
echo "R:$(touch d/sbx/probe 2>/dev/null && echo WRITABLE || echo RO)"
echo "W:$(touch c/new 2>/dev/null && echo OK || echo FAIL)"
"#,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the launch failed: {stderr}\nstdout: {stdout}"
    );
    let missing = missing_lines(
        &stdout,
        &["M1:CLOSED", "M2:CLOSED", "H:HELD", "R:RO", "W:OK"],
    );
    assert!(
        missing.is_empty(),
        "expected {missing:?}: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(config.join("gh/hosts.yml")).unwrap(),
        b"HOSTS\n",
        "the host file is untouched"
    );
}

#[test]
fn a_read_only_bind_under_a_read_write_home_keeps_refusing_writes_beside_the_pins() {
    // Each pin lands right after the mount that covers its path, not after every mount. A
    // read-write bind of the home holds sbx's roots, so the directories above them are pinned
    // read-write, each bound from itself; a read-only bind under one of them (`c/gh`, under the
    // config home) and the project inside it are mounted after the home, and a pin laid after
    // them would cover both with the host directory, read-write. The state home is bound
    // read-only, so the trust store sits under a read-only bind that a read-write intermediate
    // laid over it would reopen; the data home is bound too, before the home that covers it, so
    // the pins land on the home, the last bind mounted over them. Teeth: both read-only binds
    // refuse writes, the three roots list empty and the data dir keeps its path, the project and
    // its `.git` keep theirs, the rest of the home stays writable, and the host files are
    // untouched. Skips (never fails) where the host cannot sandbox.
    let (_home, h) = control_plane_home("cpa");
    let data = h.join(DATA_REL);
    let state = h.join(STATE_REL);
    let config = h.join(CONFIG_REL);
    let gh = config.join("gh");
    let project = config.join("repo");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&gh).unwrap();
    std::fs::write(gh.join("hosts.yml"), b"HOSTS\n").unwrap();
    std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
    std::fs::write(project.join(".git/config"), b"[core]\n").unwrap();
    std::fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(project.join(".git/objects")).unwrap();
    std::fs::create_dir_all(project.join(".git/refs")).unwrap();
    let sentinel = trust_marker(&state);
    global_binds(
        &config,
        &[(&data, "rw"), (&h, "rw"), (&state, "ro"), (&gh, "ro")],
    );

    let run = |script: &str| sh_with_roots(&project, [&data, &state, &config], script, &[&h]);
    probe_or_skip!(
        "read-only bind beside the pins e2e",
        probe_without_pins(&project, &data)
    );

    let out = run(r#"H=$1
echo "G:$(touch "$H/c/gh/new" 2>/dev/null && echo WRITABLE || echo RO)"
echo "S:$(touch "$H/s/new" 2>/dev/null && echo WRITABLE || echo RO)"
echo "V:$(ls -A "$H/d/sbx" | wc -l)"
echo "T:$(ls -A "$H/s/sbx/trusted" | wc -l)"
echo "C:$(ls -A "$H/c/sbx" | wc -l)"
if mv "$H/d/sbx" "$H/d/moved" 2>/dev/null; then echo "D:MOVED"; mv "$H/d/moved" "$H/d/sbx"; else echo "D:HELD"; fi
if mv .git .git.moved 2>/dev/null; then echo "GIT:MOVED"; mv .git.moved .git; else echo "GIT:HELD"; fi
if mv "$H/c/repo" "$H/c/moved" 2>/dev/null; then echo "P:MOVED"; mv "$H/c/moved" "$H/c/repo"; else echo "P:HELD"; fi
echo "A:$(touch "$H/new" "$H/c/new" 2>/dev/null && echo OK || echo FAIL)"
"#);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the launch failed: {stderr}\nstdout: {stdout}"
    );
    let missing = missing_lines(
        &stdout,
        &[
            "G:RO", "S:RO", "V:0", "T:0", "C:0", "D:HELD", "GIT:HELD", "P:HELD", "A:OK",
        ],
    );
    assert!(
        missing.is_empty(),
        "expected {missing:?}: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !gh.join("new").exists() && !state.join("new").exists(),
        "a read-only bind let the cage create a host file"
    );
    assert_eq!(std::fs::read(gh.join("hosts.yml")).unwrap(), b"HOSTS\n");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"REAL");
}

#[test]
fn a_read_only_home_bind_shows_sbx_roots_empty() {
    // A read-only bind of the home holds sbx's roots. Read-only refuses writes but shows what is
    // there, and the data dir holds the control sockets of every session, so each root is pinned
    // and bound from the empty decoy. Nothing under a read-only bind can be renamed, so no
    // directory above a root is pinned, and none reopens what the bind closed. The project lies
    // outside the home, so the bind and the pins are all that decide what the cage sees there.
    // Teeth: the three roots list empty, and the rest of the home reads and refuses writes, the
    // directories above the roots included. Skips (never fails) where the host cannot sandbox.
    let (_home, h) = control_plane_home("cpb");
    let project = TmpDir::prefixed("r", "cpbp");
    let data = h.join(DATA_REL);
    let state = h.join(STATE_REL);
    let config = h.join(CONFIG_REL);
    std::fs::write(h.join("readme"), b"HOME\n").unwrap();
    let sentinel = trust_marker(&state);
    global_binds(&config, &[(&h, "ro")]);

    let run = |script: &str| sh_with_roots(project.path(), [&data, &state, &config], script, &[&h]);
    probe_or_skip!(
        "read-only home bind e2e",
        probe_without_pins(project.path(), &data)
    );

    let out = run(r#"H=$1
echo "R:$(cat "$H/readme" 2>/dev/null || echo UNREAD)"
echo "W:$(touch "$H/new" 2>/dev/null && echo WRITABLE || echo RO)"
echo "WC:$(touch "$H/c/new" "$H/d/new" 2>/dev/null && echo WRITABLE || echo RO)"
echo "V:$(ls -A "$H/d/sbx" | wc -l)"
echo "T:$(ls -A "$H/s/sbx/trusted" | wc -l)"
echo "C:$(ls -A "$H/c/sbx" | wc -l)"
"#);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the launch failed: {stderr}\nstdout: {stdout}"
    );
    let missing = missing_lines(&stdout, &["R:HOME", "W:RO", "WC:RO", "V:0", "T:0", "C:0"]);
    assert!(
        missing.is_empty(),
        "expected {missing:?}: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"REAL");
}

#[test]
fn a_bind_inside_sbx_data_dir_stays_visible_under_the_pin() {
    // A read-only bind declared inside sbx's data dir, under a read-write bind of the home that
    // holds the data dir. The data dir is pinned like every root, but bound from itself rather
    // than from the empty decoy, which would cover the bind, and the bind is mounted after the
    // pin, on top of it. Teeth: the bound file reads, the bind and the data dir refuse writes, the
    // data dir keeps its path, and the trust store, which no bind lies in, still lists empty.
    // Skips (never fails) where the host cannot sandbox.
    let (_home, h) = control_plane_home("cpc");
    let data = h.join(DATA_REL);
    let state = h.join(STATE_REL);
    let config = h.join(CONFIG_REL);
    let project = h.join("project");
    let shared = data.join("sbx/shared");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("f"), b"SHARED\n").unwrap();
    trust_marker(&state);
    global_binds(&config, &[(&h, "rw"), (&shared, "ro")]);

    let run = |script: &str| sh_with_roots(&project, [&data, &state, &config], script, &[&h]);
    probe_or_skip!(
        "bind inside the data dir e2e",
        probe_without_pins(&project, &data)
    );

    let out = run(r#"H=$1
echo "B:$(cat "$H/d/sbx/shared/f" 2>/dev/null || echo UNREAD)"
echo "BW:$(touch "$H/d/sbx/shared/new" 2>/dev/null && echo WRITABLE || echo RO)"
echo "R:$(touch "$H/d/sbx/new" 2>/dev/null && echo WRITABLE || echo RO)"
if mv "$H/d/sbx" "$H/d/moved" 2>/dev/null; then echo "D:MOVED"; mv "$H/d/moved" "$H/d/sbx"; else echo "D:HELD"; fi
echo "T:$(ls -A "$H/s/sbx/trusted" | wc -l)"
"#);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the launch failed: {stderr}\nstdout: {stdout}"
    );
    let missing = missing_lines(&stdout, &["B:SHARED", "BW:RO", "R:RO", "D:HELD", "T:0"]);
    assert!(
        missing.is_empty(),
        "expected {missing:?}: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn a_trust_store_inside_the_config_home_launches_hidden_with_it() {
    // `XDG_STATE_HOME` set to the config home puts the trust store inside sbx's global-config
    // directory, one root inside another. Under a read-write bind of the home, the outer root is
    // bound from the empty decoy, and the inner one is not pinned: there is no directory in the
    // decoy to mount it on, and the decoy already hides and holds it. Teeth: the launch runs, the
    // config root lists empty, refuses writes and keeps its path, the rest of the home stays
    // writable, and the trust marker on the host is untouched. Skips (never fails) where the host
    // cannot sandbox.
    let (_home, h) = control_plane_home("cpd");
    let data = h.join(DATA_REL);
    let config = h.join(CONFIG_REL);
    let project = h.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let sentinel = trust_marker(&config);
    global_binds(&config, &[(&h, "rw")]);

    let run = |script: &str| sh_with_roots(&project, [&data, &config, &config], script, &[&h]);
    probe_or_skip!(
        "trust store inside the config home e2e",
        probe_without_pins(&project, &data)
    );

    let out = run(r#"H=$1
echo "C:$(ls -A "$H/c/sbx" | wc -l)"
echo "CW:$(touch "$H/c/sbx/new" 2>/dev/null && echo WRITABLE || echo RO)"
if mv "$H/c/sbx" "$H/c/moved" 2>/dev/null; then echo "M:MOVED"; mv "$H/c/moved" "$H/c/sbx"; else echo "M:HELD"; fi
echo "A:$(touch "$H/new" "$H/c/new" 2>/dev/null && echo OK || echo FAIL)"
"#);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the launch failed: {stderr}\nstdout: {stdout}"
    );
    let missing = missing_lines(&stdout, &["C:0", "CW:RO", "M:HELD", "A:OK"]);
    assert!(
        missing.is_empty(),
        "expected {missing:?}: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"REAL");
}

#[test]
fn sbx_app_launches_the_apps_command_with_its_overlay() {
    let project = TmpDir::prefixed("r", "appproj");
    let data = TmpDir::prefixed("r", "appdata");
    let state = TmpDir::prefixed("r", "appstate");
    // Untrusted apps: `probe` runs the synthetic-identity check; `greet` carries an `env` overlay,
    // which applies once the project is approved, like the baseline `env`.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[app.probe]\n\
          cmd = [\"id\"]\n\n\
          [app.greet]\n\
          cmd = [\"printenv\", \"APPVAR\"]\n\
          [app.greet.env]\n\
          APPVAR = \"from-app\"\n\n\
          [app.echoer]\n\
          cmd = [\"echo\", \"BASE\"]\n",
    )
    .unwrap();

    // capability probe via `sbx run -- true`; skip (not fail) if the host cannot sandbox.
    probe_or_skip!(
        "sbx app e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // The app's command runs inside the cage — the synthetic identity proves it is the
    // sandbox, not the host.
    let id = app_in(project.path(), data.path(), "probe");
    assert!(
        String::from_utf8_lossy(&id.stdout).contains("(sandbox)"),
        "the app command did not run in the cage: {}",
        String::from_utf8_lossy(&id.stdout)
    );

    // The app's `env` overlay reaches the cage once the project is approved, and not before: the
    // launch stands without it, and says so.
    let sbx = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    let held = sbx(&["app", "run", "greet"]);
    let said = String::from_utf8_lossy(&held.stderr);
    assert!(
        held.status.code() == Some(1) && held.stdout.is_empty(),
        "an untrusted app's env must not reach the cage: {held:?}"
    );
    assert!(
        said.contains("[app.greet]: ignoring `env` variable(s) `APPVAR` (untrusted"),
        "{said}"
    );
    let trusted = sbx(&["trust", "--yes", ".sbx.toml"]);
    assert!(trusted.status.success(), "{trusted:?}");
    let greet = sbx(&["app", "run", "greet"]);
    assert!(
        String::from_utf8_lossy(&greet.stdout).contains("from-app"),
        "the app env overlay did not reach the cage: {}",
        String::from_utf8_lossy(&greet.stdout)
    );

    // Arguments after `--` are appended to the app's declared command. `echoer` runs `echo BASE`;
    // launched as `sbx app echoer -- EXTRA-ARG` it prints `BASE EXTRA-ARG`, so the tail reached the
    // program's argv (echo never emits EXTRA-ARG on its own) while the profile's own argv (BASE) is
    // preserved. This proves the append on the unwrapped launch path; the wrapped path (packages /
    // network) forwards the command positionally, so the multi-element `printenv APPVAR` above
    // already shows wrapping preserves every element.
    let echoed = app_in_args(project.path(), data.path(), "echoer", &["EXTRA-ARG"]);
    let echoed_out = String::from_utf8_lossy(&echoed.stdout);
    assert!(
        echoed_out.contains("BASE") && echoed_out.contains("EXTRA-ARG"),
        "extra args after `--` did not reach the app command: stdout={:?} stderr={:?}",
        echoed_out,
        String::from_utf8_lossy(&echoed.stderr)
    );

    // An unknown app name is a clean usage error, not a launch.
    let missing = app_in(project.path(), data.path(), "nope");
    assert_eq!(missing.status.code(), Some(2), "unknown app must exit 2");
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("no app named"),
        "unknown app must be named: {}",
        String::from_utf8_lossy(&missing.stderr)
    );
}

#[test]
fn app_run_treats_a_subcommand_verb_as_an_app_name() {
    // Requiring the explicit `run` verb frees the app namespace: `sbx app run list` must reach the
    // launch path with `list` as the *app name* (none declared → the clean "no app named" error),
    // while the bare `sbx app list` still runs the list subcommand. Same token, disambiguated only
    // by its position after `run` — proof that an app may be named like a subcommand and is reached
    // as `sbx app run <name>`. Host-side (config resolution), no sandbox needed.
    let project = TmpDir::prefixed("r", "apprun-verb-proj");
    let data = TmpDir::prefixed("r", "apprun-verb-data");
    let state = TmpDir::prefixed("r", "apprun-verb-state");

    // `sbx app run list` — `list` is the app name here, not the subcommand.
    let launched = app_in(project.path(), data.path(), "list");
    assert_eq!(
        launched.status.code(),
        Some(2),
        "`sbx app run list` must reach the launch path, not the list subcommand"
    );
    assert!(
        String::from_utf8_lossy(&launched.stderr).contains("no app named"),
        "`sbx app run list` must treat `list` as an app name: {}",
        String::from_utf8_lossy(&launched.stderr)
    );

    // The bare `sbx app list` still runs the list subcommand (exit 0, never a launch attempt).
    let listed = sbx_in(project.path(), data.path(), state.path(), &["app", "list"]);
    assert!(
        listed.status.success(),
        "`sbx app list` must run the list subcommand: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&listed.stderr).contains("no app named"),
        "`sbx app list` must not be treated as a launch"
    );
}

#[test]
fn an_app_home_persists_across_launches_and_is_isolated_from_the_project_shell() {
    let project = TmpDir::prefixed("r", "apphome-proj");
    let data = TmpDir::prefixed("r", "apphome-data");
    // `counter` appends a line to a file in its own `$HOME` and prints the running count, so a
    // second launch reveals whether the home persisted. The default home scope is global —
    // one home per app — and this single project exercises persistence; isolation from the
    // project shell is the second assertion.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[app.counter]\n\
          cmd = [\"sh\", \"-c\", \"echo x >> \\\"$HOME/COUNT\\\"; wc -l < \\\"$HOME/COUNT\\\" | tr -d ' '\"]\n",
    )
    .unwrap();

    // capability probe via `sbx run -- true`; skip (not fail) if the host cannot sandbox.
    probe_or_skip!(
        "app-home e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // First launch: the home is fresh, so the count is 1.
    let first = app_in(project.path(), data.path(), "counter");
    assert!(
        String::from_utf8_lossy(&first.stdout).trim() == "1",
        "first launch should count 1, got: {:?}",
        String::from_utf8_lossy(&first.stdout)
    );
    // Second launch of the same app: the home persisted, so the file is still there and the
    // count is 2 — the persistence the app framework promises.
    let second = app_in(project.path(), data.path(), "counter");
    assert!(
        String::from_utf8_lossy(&second.stdout).trim() == "2",
        "second launch should count 2 (home persisted), got: {:?}",
        String::from_utf8_lossy(&second.stdout)
    );

    // Isolation with teeth: `sbx run` uses the project's default home, a different directory,
    // so the app's COUNT file is absent there — the app's writable state never bleeds into the
    // project shell.
    let leaked = run_in(
        project.path(),
        data.path(),
        &[
            "sh",
            "-c",
            "test -e \"$HOME/COUNT\" && echo LEAKED || echo CLEAN",
        ],
    );
    let leaked_out = String::from_utf8_lossy(&leaked.stdout);
    assert!(
        leaked_out.contains("CLEAN") && !leaked_out.contains("LEAKED"),
        "the app's home leaked into the project shell: stdout={:?} stderr={:?}",
        leaked_out,
        String::from_utf8_lossy(&leaked.stderr)
    );
}

/// The project trees under `data`, listed strictly. Every caller reads them after a launch, which
/// creates `projects/`, so a listing that fails, `NotFound` included, means the layout moved: an
/// empty answer from it would let an assertion that something is absent pass on nothing at all.
fn project_trees(data: &Path) -> Vec<PathBuf> {
    let projects = data.join("sbx").join("projects");
    std::fs::read_dir(&projects)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", projects.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", projects.display()))
                .path()
        })
        .collect()
}

/// Every per-project home an app has on disk under `data`, as the directories themselves. A
/// `home_scope = "project"` app roots its home at `projects/<id>/apps/<app>/home`, one per project
/// it was launched in; a global-scope app has none of these and keeps a single
/// `apps/<app>/home` instead. The project id is a hash, so a test finds these by walking rather
/// than by naming one.
fn per_project_app_homes(data: &Path, app: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for project in project_trees(data) {
        let home = project.join("apps").join(app).join("home");
        if home.is_dir() {
            out.push(home);
        }
    }
    out.sort();
    out
}

#[test]
fn a_project_scope_app_keeps_one_home_per_project() {
    // `home_scope = "project"` is carried by no shipped profile, so this is the only launch that
    // exercises it. The app reports whether a marker is already in its `$HOME`, then leaves one, so
    // three launches read as FRESH, SEEN, FRESH: a fresh home in project A, the same home again in
    // A, and a *different* home in project B. That middle launch is what gives the third its
    // meaning, since "B is fresh" would also hold if the app never managed to write at all.
    //
    // The disk assertions carry the discrimination. An implementation that ignored the field would
    // give both projects the app-global home, where the marker would be shared (B would read SEEN)
    // and where `apps/<name>` would appear instead of the two per-project homes. Asserting the
    // app-global home is *absent* is what a passing "two homes exist" alone would not catch.
    let project_a = TmpDir::prefixed("r", "scopeda-proj");
    let project_b = TmpDir::prefixed("r", "scopedb-proj");
    let data = TmpDir::prefixed("r", "scoped-data");
    let toml = "[app.scoped]\n\
                home_scope = \"project\"\n\
                cmd = [\"sh\", \"-c\", \"test -e \\\"$HOME/MARK\\\" && echo SEEN || echo FRESH; \
                echo x > \\\"$HOME/MARK\\\"\"]\n";
    std::fs::write(project_a.path().join(".sbx.toml"), toml).unwrap();
    std::fs::write(project_b.path().join(".sbx.toml"), toml).unwrap();

    // capability probe per project (each also seeds its own base store once); skip, never fail,
    // where the host cannot sandbox.
    probe_or_skip!(
        "project-scope app-home e2e",
        run_in(project_a.path(), data.path(), &["true"])
    );
    probe_or_skip!(
        "project-scope app-home e2e",
        run_in(project_b.path(), data.path(), &["true"])
    );

    let launch = |project: &Path, label: &str| -> String {
        let out = app_in(project, data.path(), "scoped");
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(
            out.status.success(),
            "launch {label} failed: stdout={stdout:?} stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    };

    assert_eq!(
        launch(project_a.path(), "A1"),
        "FRESH",
        "project A started with a home that already held a marker"
    );
    assert_eq!(
        launch(project_a.path(), "A2"),
        "SEEN",
        "project A's home did not persist across two launches"
    );
    assert_eq!(
        launch(project_b.path(), "B1"),
        "FRESH",
        "project B saw project A's marker: the two projects share one home"
    );

    let homes = per_project_app_homes(data.path(), "scoped");
    assert_eq!(
        homes.len(),
        2,
        "expected one per-project home per project launched in, found: {homes:?}"
    );
    // The app-global *directory* is expected to exist even here: `<data>/apps/<name>/` holds the
    // app's channel lock, which is keyed by the app name whatever its home scope, since one app has
    // one pin (`store::channel`). What must not be there is a home inside it.
    let app_global_home = data
        .path()
        .join("sbx")
        .join("apps")
        .join("scoped")
        .join("home");
    assert!(
        !app_global_home.exists(),
        "a `home_scope = \"project\"` app must root no app-global home, yet {} exists",
        app_global_home.display()
    );
}

#[test]
fn an_imported_profile_launches_trusted_by_location() {
    let project = TmpDir::prefixed("r", "import-proj");
    let data = TmpDir::prefixed("r", "import-data");
    let config = TmpDir::prefixed("r", "import-config");
    // A portable profile authored as a standalone file: it prints an env var, so a successful
    // launch proves the profile was loaded (from the config dir, trusted by location) and run.
    std::fs::write(
        project.path().join("greet.toml"),
        b"cmd = [\"printenv\", \"PROFILEVAR\"]\n[env]\nPROFILEVAR = \"from-profile\"\n",
    )
    .unwrap();

    // capability probe via `sbx run -- true`; skip (not fail) if the host cannot sandbox.
    probe_or_skip!(
        "imported-profile e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // Import the profile — the deliberate consent act; it lands under the config dir.
    let imp = sbx()
        .args(["app", "import", "greet.toml"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx app import");
    assert!(
        imp.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );

    // Launch it by name: the profile's command runs in the cage and its env reaches it —
    // proving the imported profile was discovered and launched end to end.
    let greet = sbx()
        .args(["app", "run", "greet"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx app");
    assert!(
        String::from_utf8_lossy(&greet.stdout).contains("from-profile"),
        "the imported profile did not launch with its env: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&greet.stdout),
        String::from_utf8_lossy(&greet.stderr)
    );
}

/// No variable of a project's `[env]` reaches the cage before the project is approved, whatever its
/// name. `RIPGREP_CONFIG_PATH` is on no list of names that load code, and the file it names has
/// `rg` run a program: held back with the rest, by name.
#[test]
fn a_projects_env_reaches_the_cage_only_once_it_is_trusted() {
    let project = TmpDir::prefixed("r", "env-proj");
    let data = TmpDir::prefixed("r", "env-data");
    let state = TmpDir::prefixed("r", "env-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[env]\nRIPGREP_CONFIG_PATH = \"rg.conf\"\nPLAIN = \"from-project\"\n",
    )
    .unwrap();
    let sbx = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    probe_or_skip!("project env e2e", sbx(&["run", "--", "true"]));

    let show = [
        "run",
        "--",
        "sh",
        "-c",
        "echo \"[$RIPGREP_CONFIG_PATH][$PLAIN]\"",
    ];
    let before = sbx(&show);
    let said = String::from_utf8_lossy(&before.stderr);
    assert!(before.status.success(), "{before:?}");
    assert_eq!(
        String::from_utf8_lossy(&before.stdout).trim(),
        "[][]",
        "a variable of an untrusted project reached the cage"
    );
    assert!(
        said.contains("ignoring `env` variable(s) `PLAIN`, `RIPGREP_CONFIG_PATH` (untrusted"),
        "{said}"
    );

    let trusted = sbx(&["trust", "--yes", ".sbx.toml"]);
    assert!(trusted.status.success(), "{trusted:?}");
    let after = sbx(&show);
    assert_eq!(
        String::from_utf8_lossy(&after.stdout).trim(),
        "[rg.conf][from-project]",
        "{after:?}"
    );
}

#[test]
fn a_trusted_mise_env_reaches_the_sandbox_only_once_trusted() {
    let project = TmpDir::prefixed("r", "mise-proj");
    let data = TmpDir::prefixed("r", "mise-data");
    let state = TmpDir::prefixed("r", "mise-state");
    // a mise file declares an env var, and two under names no environment carries; the (empty)
    // .sbx.toml anchors it
    std::fs::write(project.path().join(".sbx.toml"), b"").unwrap();
    std::fs::write(
        project.path().join(".mise.toml"),
        b"[env]\nSBX_MISE_VAR = \"from-mise\"\n\"SBX_ODD=x\" = \"y\"\n\"\" = \"z\"\n",
    )
    .unwrap();

    // capability probe: a capable host runs `true` to success; otherwise skip. This
    // also primes the base userland, so a later provisioning failure is a real fault.
    probe_or_skip!(
        "mise env e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    );

    // untrusted: the mise `[env]` is withheld, so `printenv` finds nothing (exit 1)
    let before = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "printenv", "SBX_MISE_VAR"],
    );
    assert!(
        !before.status.success(),
        "an untrusted mise [env] must not reach the sandbox, got: {}",
        String::from_utf8_lossy(&before.stdout)
    );

    // trust the project, then the same var is mapped into the sandbox
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let after = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "printenv", "SBX_MISE_VAR"],
    );
    assert!(
        after.status.success(),
        "a trusted mise [env] was not applied: {}",
        String::from_utf8_lossy(&after.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&after.stdout).trim(),
        "from-mise",
        "the mise [env] value did not reach the sandbox"
    );
    // The two that cannot be set are named, rather than ending the launch.
    for key in ["SBX_ODD=x", ""] {
        let said = format!(".mise.toml: ignoring malformed env key `{key}`");
        assert!(
            String::from_utf8_lossy(&after.stderr).contains(&said),
            "{said}: {}",
            String::from_utf8_lossy(&after.stderr)
        );
    }
}

/// The cage's own mise reads no mise file of a project sbx ignores them in, whatever their name and
/// wherever the cage stands: beside a `mise.toml` sbx knows of, one under a name it does not look
/// for and one in a subdirectory. The control is the cage home's own file, which the same commands
/// do read.
#[test]
fn a_project_with_no_sbx_toml_has_none_of_its_mise_files_read_in_the_cage() {
    let project = TmpDir::prefixed("r", "noanchor-proj");
    let data = TmpDir::prefixed("r", "noanchor-data");
    let write = |rel: &str, var: &str| {
        let file = project.path().join(rel);
        std::fs::create_dir_all(file.parent().expect("a file in the project")).unwrap();
        std::fs::write(file, format!("[env]\n{var} = \"read\"\n")).unwrap();
    };
    write("mise.toml", "SBX_KNOWN");
    write("mise/config.local.toml", "SBX_OTHER_NAME");
    write("sub/mise.toml", "SBX_SUBDIRECTORY");

    probe_or_skip!(
        "ignored mise files e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    let out = run_in(
        project.path(),
        data.path(),
        &[
            "sh",
            "-c",
            "mkdir -p ~/.config/mise && printf '[env]\\nSBX_HOME_FILE = \"read\"\\n' \
             > ~/.config/mise/config.toml && mise env -s bash && cd sub && mise env -s bash",
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let log = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "the cage's mise must run: {log}");
    assert_eq!(
        stdout.matches("SBX_HOME_FILE").count(),
        2,
        "the cage home's own file is read from both directories: {log}"
    );
    for var in ["SBX_KNOWN", "SBX_OTHER_NAME", "SBX_SUBDIRECTORY"] {
        assert!(
            !stdout.contains(var),
            "`{var}` comes from a project file sbx ignores: {log}"
        );
    }
}

/// The cage's own mise reads the project files `sbx trust` covers and no other, in a project with
/// no `.sbx.toml`, in one that waits for its approval and in one that is approved: the file of a
/// `conf.d` directory and that of the environment the configuration selects are neither read nor
/// run. The control is the covered `mise.toml` of the approved project, beside a `.mise.toml` that
/// sets the same variable: mise is given the covered names lowest precedence first, so the value
/// read is the one of the file that outranks the other.
#[test]
fn a_mise_file_the_trust_gate_does_not_cover_is_not_read_in_the_cage() {
    let data = TmpDir::prefixed("r", "uncovered-data");
    let state_dir = TmpDir::prefixed("r", "uncovered-state");
    for (state, covered) in [("no config", false), ("waiting", false), ("approved", true)] {
        let project = TmpDir::prefixed("r", "uncovered-proj");
        let write = |rel: &str, var: &str| {
            let file = project.path().join(rel);
            std::fs::create_dir_all(file.parent().expect("a file in the project")).unwrap();
            std::fs::write(
                project.path().join(format!("{var}.sh")),
                "echo ran >> ran\n",
            )
            .unwrap();
            let source = project.path().join(format!("{var}.sh"));
            let body = format!(
                "[env]\n{var} = \"read\"\n_.source = \"{}\"\n",
                source.display()
            );
            std::fs::write(file, body).unwrap();
        };
        let sbx = |args: &[&str]| sbx_in(project.path(), data.path(), state_dir.path(), args);
        write("mise/conf.d/x.toml", "SBX_CONF_D");
        write("mise.prod.toml", "SBX_PROD");
        if covered {
            write("mise.toml", "SBX_COVERED");
            let outranked = project.path().join("mise.toml");
            let ranked = project.path().join(".mise.toml");
            std::fs::write(&ranked, "[env]\nSBX_RANK = \".mise.toml\"\n").unwrap();
            let body = std::fs::read_to_string(&outranked).unwrap();
            std::fs::write(&outranked, format!("{body}SBX_RANK = \"mise.toml\"\n")).unwrap();
        }
        if state != "no config" {
            let config = project.path().join(".sbx.toml");
            std::fs::write(config, "[env]\nMISE_ENV = \"prod\"\n").unwrap();
        }
        if covered {
            let trusted = sbx(&["trust", "--yes", ".sbx.toml"]);
            assert!(trusted.status.success(), "{trusted:?}");
        }
        probe_or_skip!("uncovered mise files e2e", sbx(&["run", "--", "true"]));
        let script = "rm -f ran; mise env -s bash; echo; wc -l < ran || echo 0";
        let out = sbx(&["run", "--", "sh", "-c", script]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let log = format!("{state}: {stdout}{stderr}");
        assert!(out.status.success(), "the cage's mise must run: {log}");
        for var in ["SBX_CONF_D", "SBX_PROD"] {
            assert!(!stdout.contains(var), "`{var}` is in no trust hash: {log}");
        }
        assert_eq!(stdout.contains("SBX_COVERED"), covered, "{log}");
        let rank = stdout.lines().find(|line| line.contains("SBX_RANK"));
        assert_eq!(
            rank.map(|line| line.contains(".mise.toml")),
            covered.then_some(true),
            "`.mise.toml` outranks `mise.toml`: {log}"
        );
        assert_eq!(
            stdout.lines().last().map(str::trim),
            Some(if covered { "1" } else { "0" }),
            "what the files name is run for the covered one alone: {log}"
        );
        assert!(
            stderr.contains("mise file (mise/conf.d/x.toml) not read"),
            "{log}"
        );
    }
}

/// The files a project lists under `mise_files` are read by the cage's mise once the project is
/// approved, and not before: the one from a `conf.d` directory below `mise.toml`, the other above
/// it. They are read-only in the cage, and an edit to one stops the next launch until the project
/// is approved again. A `conf.d` file it does not list stays unread.
#[test]
fn the_mise_files_a_project_lists_are_read_once_it_is_approved() {
    let project = TmpDir::prefixed("r", "listed-proj");
    let data = TmpDir::prefixed("r", "listed-data");
    let state = TmpDir::prefixed("r", "listed-state");
    let sbx = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    let write = |rel: &str, body: &str| {
        let file = project.path().join(rel);
        std::fs::create_dir_all(file.parent().expect("a file in the project")).unwrap();
        std::fs::write(file, body).unwrap();
    };
    write(
        "mise.toml",
        "[env]\nSBX_RANK = \"mise.toml\"\nSBX_LOW = \"mise.toml\"\n",
    );
    write(
        "mise/conf.d/x.toml",
        "[env]\nSBX_RANK = \"conf.d\"\nSBX_LOW = \"conf.d\"\nSBX_CONF_D = \"read\"\n",
    );
    write("mise/conf.d/y.toml", "[env]\nSBX_UNLISTED = \"read\"\n");
    write(
        "mise.dev.toml",
        "[env]\nSBX_RANK = \"mise.dev.toml\"\nSBX_DEV = \"read\"\n",
    );
    write(
        ".sbx.toml",
        "mise_files = [\"mise/conf.d/x.toml\", \"mise.dev.toml\"]\n",
    );
    probe_or_skip!("listed mise files e2e", sbx(&["run", "--", "true"]));
    // The launcher maps the files' `[env]` into the cage's environment itself, and the cage's
    // mise reads them on its own: both are asked.
    let script = "echo mapped=$SBX_DEV; mise env -s bash; \
                  touch mise.dev.toml 2>/dev/null || echo read-only";
    let mise_env = || {
        let out = sbx(&["run", "--", "sh", "-c", script]);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let log = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "the cage's mise must run: {log}");
        (stdout, log)
    };

    let (pending, log) = mise_env();
    assert!(pending.contains("mapped=\n"), "{log}");
    for var in ["SBX_CONF_D", "SBX_DEV", "SBX_RANK"] {
        assert!(
            !pending.contains(var),
            "`{var}` is read before approval: {log}"
        );
    }

    let trusted = sbx(&["trust", "--yes", ".sbx.toml"]);
    assert!(trusted.status.success(), "{trusted:?}");
    let (approved, log) = mise_env();
    for var in [
        "SBX_CONF_D=read",
        "SBX_DEV=read",
        "SBX_RANK=mise.dev.toml",
        "SBX_LOW=mise.toml",
        "read-only",
        "mapped=read",
    ] {
        assert!(approved.contains(var), "`{var}` is missing: {log}");
    }
    assert!(!approved.contains("SBX_UNLISTED"), "{log}");

    write(
        "mise.dev.toml",
        "[env]\nSBX_RANK = \"mise.dev.toml\"\nSBX_DEV = \"edited\"\n",
    );
    let stopped = sbx(&["run", "--", "true"]);
    let said = String::from_utf8_lossy(&stopped.stderr);
    assert!(
        !stopped.status.success(),
        "an edited listed file stops the launch: {said}"
    );
    assert!(said.contains("changed since it was trusted"), "{said}");
}

#[test]
fn a_mise_env_that_names_the_nix_backend_resolves_at_launch() {
    let project = TmpDir::prefixed("r", "nixenv-proj");
    let data = TmpDir::prefixed("r", "nixenv-data");
    let state = TmpDir::prefixed("r", "nixenv-state");
    // `_.nix` names the bundled nix backend, so the helper mise that extracts this table must have
    // the plugin loaded to read the word as a backend rather than as a version string. The ordinary
    // variable beside it is the discriminant: `[env]` resolution is all-or-nothing, so the value
    // arriving proves the whole table resolved, where a bare exit code would also be satisfied by a
    // launch that never read the file. No flake is staged: naming the backend is what the helper has
    // to understand, and the hook surfaces a missing one as a diagnostic rather than a failure.
    std::fs::write(project.path().join(".sbx.toml"), b"").unwrap();
    std::fs::write(
        project.path().join(".mise.toml"),
        b"[env]\n_.nix = true\nSBX_NIX_ENV_VAR = \"from-mise\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "nix-backed mise env e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "printenv", "SBX_NIX_ENV_VAR"],
    );
    assert!(
        out.status.success(),
        "a mise [env] naming the nix backend must still resolve: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "from-mise",
        "the mise [env] value did not reach the sandbox: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Best-effort TCP reach of the binary cache, so the egress e2e skips (does not fail)
/// when offline — the allowed fetch genuinely hits `cache.nixos.org` through the proxy.
fn cache_reachable() -> bool {
    use std::net::ToSocketAddrs;
    let Ok(mut addrs) = ("cache.nixos.org", 443).to_socket_addrs() else {
        return false;
    };
    addrs.any(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)).is_ok()
    })
}

#[test]
fn the_quota_probe_reads_the_budget_that_governs_a_tool_install() {
    // A body in the shape the endpoint returns, with `code_search` ahead of `core` as the
    // alphabetical serialisation puts it and a *different* number in each, so reading the first
    // `remaining` in the payload cannot pass for reading the right one.
    let body = r#"{"resources":{"code_search":{"limit":30,"remaining":29,"reset":1,"used":1},
        "core":{"limit":60,"remaining":0,"reset":2,"used":60},
        "graphql":{"limit":0,"remaining":17,"reset":3,"used":0}},"rate":{"remaining":41}}"#;
    assert_eq!(common::quota_remaining(body), Some(0));
    assert_eq!(
        common::quota_remaining(r#"{"resources":{"core":{"remaining":44}}}"#),
        Some(44)
    );
    // A `core` without a `remaining` of its own is not read off the resource after it.
    assert_eq!(
        common::quota_remaining(
            r#"{"resources":{"core":{"limit":60},"graphql":{"limit":0,"remaining":17}}}"#
        ),
        None
    );
    // Nothing to read is not evidence of an empty budget, and must never skip a test on its own.
    assert_eq!(common::quota_remaining("not json at all"), None);
    assert_eq!(
        common::quota_remaining(r#"{"message":"Bad credentials"}"#),
        None
    );
}

/// Whether the public `grpcb.in` gRPC test server is reachable — the HTTP/2 secret e2e depends on it
/// (an external service), so an outage skips that test rather than reddening the suite. The port is
/// the one the server's own page gives for gRPC over TLS: on any other, the test would skip as it
/// does for an outage, however well the server answers.
fn grpcb_in_reachable() -> bool {
    use std::net::ToSocketAddrs;
    let Ok(mut addrs) = ("grpcb.in", 443).to_socket_addrs() else {
        return false;
    };
    addrs.any(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)).is_ok()
    })
}

/// The 64 characters of signature a demo signer puts after `DEMO ` in the `Authorization` the echo
/// sends back, or `None` when the body holds no such header or ends short of it. Read with `get`,
/// so an answer cut short, or cut inside a character, is named by the caller with the body rather
/// than ending the test on an out-of-range slice that says nothing of it.
fn demo_signature(body: &str) -> Option<&str> {
    let at = body.find("DEMO ")?;
    body.get(at + 5..at + 5 + 64)
}

#[test]
fn a_demo_signature_is_read_only_from_a_body_that_holds_it_whole() {
    let sig = "a".repeat(64);
    assert_eq!(
        demo_signature(&format!(r#"{{"authorization":"DEMO {sig}"}}"#)),
        Some(sig.as_str())
    );
    assert_eq!(demo_signature("no header at all"), None);
    assert_eq!(demo_signature("DEMO abc"), None, "an answer cut short");
    // A two-byte character across the signature's last byte: the cut falls inside it.
    assert_eq!(
        demo_signature(&format!("DEMO {}\u{e9}", "a".repeat(63))),
        None
    );
}

/// Whether the public `postman-echo.com` request echo is reachable — the signer e2e depends on it
/// (it is the only way to see what actually reached the upstream), so an outage skips that test
/// rather than reddening the suite.
fn postman_echo_reachable() -> bool {
    use std::net::ToSocketAddrs;
    let Ok(mut addrs) = ("postman-echo.com", 443).to_socket_addrs() else {
        return false;
    };
    addrs.any(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)).is_ok()
    })
}

/// Stage a signer plugin: a manifest naming the headers it may set, and a Python executable that
/// speaks the line-JSON protocol. `body` is the loop that answers each question, so one helper
/// serves the plugin that signs, the one that refuses, and the one that oversteps its manifest.
fn stage_signer(
    root: &Path,
    name: &str,
    reads_secret: bool,
    signer_extra: &str,
    body: &str,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name = \"{name}\"\ntype = \"signer\"\nexec = \"bin/sign\"\n\n\
             [signer]\nsets_headers = [\"Authorization\", \"X-Demo-Date\"]\n\
             reads_secret = {reads_secret}\n{signer_extra}\n\
             [sandbox]\nprograms = [\"python3\"]\n"
        ),
    )
    .unwrap();
    let exec = dir.join("bin/sign");
    std::fs::write(
        &exec,
        format!(
            "#!/usr/bin/env python3\nimport json, sys\n\
             hello = json.loads(sys.stdin.readline())\n\
             cred = hello[\"credential\"]\n\
             print(json.dumps({{\"ok\": True}}), flush=True)\n\
             for line in sys.stdin:\n    ask = json.loads(line)\n{body}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A signer plugin forms the credential of every request to the host its declaration names, and
/// what it forms reaches the upstream.
///
/// The proof needs a server that echoes the request back, because everything else about a signer is
/// invisible from the cage: `postman-echo.com/get` returns the headers it received, so one round
/// trip shows what sbx put on the wire. Four properties in one launch:
///
///   * **The plugin really runs.** A manifest is installed by the real `sbx plugins install`, and
///     the launch spawns it under bwrap and completes a handshake before the first request.
///   * **The value is per request.** Two requests differing only in their query produce two
///     different signatures, from one process — which is the whole of what a fixed injection
///     cannot do.
///   * **A marker is substituted.** The plugin declaring `reads_secret = false` is handed a marker
///     and says so; the *upstream* receives the real credential, and the reflection comes back
///     masked, which is the needle for a signed credential being the key rather than the signature.
///   * **The manifest bounds the answer.** A plugin that answers with a header it never declared,
///     or that refuses outright, refuses the request with `signer-refused` — and it is not sent.
///   * **The feed records both outcomes.** A detached session's `sbx logs --feed signer` shows the
///     signature and the refusal, each naming the signer, and a plugin that echoes the key it was
///     handed writes the credential's *name* into the record rather than the credential.
///
/// Skips (never fails) when the host cannot sandbox, the binary cache is unreachable (`curl` will
/// not provision), or the echo service is down.
#[test]
fn a_signer_plugin_forms_the_credential_of_every_request_and_its_manifest_bounds_it() {
    let root = TmpDir::prefixed("r", "signer-e2e");
    let project = TmpDir::prefixed("r", "signer-e2e-proj");
    let data = TmpDir::prefixed("r", "signer-e2e-data");
    let state = TmpDir::prefixed("r", "signer-e2e-state");
    let key = "the-real-signing-key-8f2a-e2e";

    let write_config = |signer: &str| {
        std::fs::write(
            project.path().join(".sbx.toml"),
            format!(
                "[packages]\ncurl = \"nix:curl\"\n\n\
                 [network]\nmode = \"deny\"\nallow = [\"postman-echo.com\"]\n\n\
                 [secret.\"postman-echo.com\"]\nfrom = \"env://SBX_E2E_SIGNING_KEY\"\n\
                 sign = \"{signer}\"\n"
            ),
        )
        .unwrap();
        let trusted = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            trusted.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
    };

    write_config("demo-signs");
    probe_or_skip!("signer e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping signer e2e: the binary cache is unreachable"
    );
    need_reachable!(
        postman_echo_reachable(),
        "skipping signer e2e: postman-echo.com is unreachable"
    );

    // The signature is an HMAC over the request's own canonical form, so two targets cannot share
    // one — which is what makes it a signature rather than a token.
    let signs = stage_signer(
        root.path(),
        "demo-signs",
        true,
        "",
        "    import hashlib, hmac\n\
         \x20   canonical = f\"{ask['method']}\\n{ask['target']}\\n{hello['host']}\"\n\
         \x20   sig = hmac.new(cred['value'].encode(), canonical.encode(), hashlib.sha256).hexdigest()\n\
         \x20   print(json.dumps({\"seq\": ask[\"seq\"], \"headers\": {\"Authorization\": f\"DEMO {sig}\", \"X-Demo-Date\": \"20260813T000000Z\"}}), flush=True)",
    );
    let marker = stage_signer(
        root.path(),
        "demo-marker",
        false,
        "",
        "    print(json.dumps({\"seq\": ask[\"seq\"], \"headers\": {\"Authorization\": f\"Token {cred['value']}\", \"X-Demo-Date\": f\"kind={cred['kind']}\"}}), flush=True)",
    );
    let refuses = stage_signer(
        root.path(),
        "demo-refuses",
        true,
        "",
        "    print(json.dumps({\"seq\": ask[\"seq\"], \"error\": \"no credentials for that region\"}), flush=True)",
    );
    let oversteps = stage_signer(
        root.path(),
        "demo-oversteps",
        true,
        "",
        "    print(json.dumps({\"seq\": ask[\"seq\"], \"headers\": {\"Authorization\": \"ok\", \"Host\": \"evil.example.com\"}}), flush=True)",
    );
    // One plugin, both outcomes, so a single session produces a `sign` line and a `refuse` line for
    // the feed to be read for. Its label deliberately echoes the key it was handed: what lands in
    // the record must be the credential's name, not the credential.
    let feeds = stage_signer(
        root.path(),
        "demo-feed",
        true,
        "",
        "    if \"a=1\" in ask[\"target\"]:\n\
         \x20       print(json.dumps({\"seq\": ask[\"seq\"], \"headers\": {\"Authorization\": \"DEMO ok\"}, \"label\": \"signed with \" + cred[\"value\"]}), flush=True)\n\
         \x20   else:\n\
         \x20       print(json.dumps({\"seq\": ask[\"seq\"], \"error\": \"no credentials for that region\"}), flush=True)",
    );
    for dir in [&signs, &marker, &refuses, &oversteps, &feeds] {
        let out = sbx_session_in(project.path(), data.path(), state.path())
            .args(["plugins", "install"])
            .arg(dir)
            .output()
            .expect("spawn sbx");
        assert!(
            out.status.success(),
            "installing {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        // The install line names what was installed. A plugin that claims no scheme is a broker or
        // a signer, and which of the two is the one thing this line exists to say.
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("(signer)"),
            "the install must name the kind: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let echo = |sig: &str, query: &str| -> String {
        let out = sbx()
            .args([
                "run",
                "--",
                "curl",
                "-s",
                &format!("https://postman-echo.com/get{query}"),
            ])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_E2E_SIGNING_KEY", key)
            .output()
            .expect("spawn sbx run");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            stdout.contains("postman-echo.com"),
            "the {sig} request did not reach the echo: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    };

    // 1. The plugin's headers reach the upstream, and the signature is bound to the request.
    let first = echo("demo-signs", "?a=1");
    let second = echo("demo-signs", "?a=2");
    // The body is named when the signature is not in it: an answer that reached the echo proves
    // nothing about what reached the upstream, since a refusal from sbx and an error page from the
    // echo's own front both name the host too.
    let of = |body: &str| -> String {
        demo_signature(body)
            .unwrap_or_else(|| {
                panic!("the signature did not reach the upstream whole; the answer was: {body}")
            })
            .to_string()
    };
    assert_ne!(
        of(&first),
        of(&second),
        "a signature is a function of the request: two targets cannot share one"
    );
    assert!(
        first.contains("x-demo-date"),
        "every header the manifest declares is put on the request: {first}"
    );

    // 2. The marker path: the plugin places what it never learns, the upstream gets the real
    //    credential, and the reflection is masked on the way back.
    write_config("demo-marker");
    let echoed = echo("demo-marker", "");
    assert!(
        echoed.contains("kind=marker"),
        "the plugin must be handed a marker, and know it: {echoed}"
    );
    assert!(
        !echoed.contains(key),
        "the credential reflected by the upstream must be masked on the way back: {echoed}"
    );
    assert!(
        echoed.contains(&"*".repeat(key.len())),
        "and masked length-preservingly, which is what says the real value reached the upstream: \
         {echoed}"
    );

    // 3. The manifest bounds the answer, and a refusal is a refusal: neither request is sent.
    for (signer, expected) in [
        ("demo-refuses", "no credentials for that region"),
        ("demo-oversteps", "does not declare in `sets_headers`"),
    ] {
        write_config(signer);
        let out = sbx()
            .args([
                "run",
                "--",
                "curl",
                "-s",
                "-i",
                "https://postman-echo.com/get",
            ])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_E2E_SIGNING_KEY", key)
            .output()
            .expect("spawn sbx run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("403 Forbidden") && stdout.contains("signer-refused"),
            "{signer}: the request must be refused with its own reason token: {stdout}"
        );
        assert!(
            stdout.contains(expected) && stdout.contains("so it was not sent"),
            "{signer}: the refusal must name why, and say the request was not sent: {stdout}"
        );
    }

    // 4. The feed. Detached, because the ring lives in the supervisor's memory and the control
    //    socket is the only way to it — which is also the only way a user reads one.
    write_config("demo-feed");
    let started = sbx()
        .args([
            "run",
            "--detach",
            "--",
            "sh",
            "-c",
            "curl -s https://postman-echo.com/get?a=1; \
             curl -s https://postman-echo.com/get?a=2; sleep 300",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SIGNING_KEY", key)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sbx run --detach");
    let msg = String::from_utf8_lossy(&started.stderr).into_owned();
    assert!(started.status.success(), "detached launch failed:\n{msg}");
    let pid: u32 = msg
        .split("detached session ")
        .nth(1)
        .and_then(|after| {
            after
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no detached session pid in:\n{msg}"));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut feed = String::new();
    while std::time::Instant::now() < deadline {
        let out = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["logs", &pid.to_string(), "--feed", "signer"],
        );
        feed = String::from_utf8_lossy(&out.stdout).into_owned();
        if feed.contains("set Authorization") && feed.contains("no credentials") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    // Stopped before the assertions, so a failure never leaves a cage running, and the stop itself
    // asserted after them: a detached session has no parent to die with, so a stop that failed
    // leaves it running past the test. It sleeps far longer than anything ahead of this, so it is
    // always there to stop, and a failed stop is never mistaken for a session that had ended.
    let stopped = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", &pid.to_string()],
    );
    assert!(
        feed.contains("sign      demo-feed: GET postman-echo.com/get?a=1 set Authorization"),
        "the feed names the signer, the request it formed a credential for, and the headers it put \
         on it:\n{feed}"
    );
    assert!(
        feed.contains("refuse    demo-feed: GET postman-echo.com/get?a=2")
            && feed.contains("no credentials for that region"),
        "and the request it would not sign, with the plugin's own reason:\n{feed}"
    );
    assert!(
        !feed.contains(key),
        "a plugin that echoes the key it was handed must not put it in the record:\n{feed}"
    );
    assert!(
        feed.contains("signed with ${"),
        "the key is replaced by the credential's name, in the plugin's own words:\n{feed}"
    );
    assert!(
        stopped.status.success(),
        "the detached session must stop, or it outlives the test: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );

    // 5. A declared operation signs in its own ephemeral cage, through a proxy that lives for one
    //    invocation — and it lands in the session's record all the same. The signer is declared
    //    ONLY inside the task here, which is also what stands the feed up.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ncurl = \"nix:curl\"\n\n\
         [network]\nmode = \"deny\"\nallow = [\"postman-echo.com\"]\n\n\
         [task.fetch]\n\
         cmd = [\"curl\", \"-s\", \"https://postman-echo.com/get?a=1&via=task\"]\n\
         network = [\"postman-echo.com\"]\n\n\
         [task.fetch.inject.\"postman-echo.com\"]\n\
         from = \"env://SBX_E2E_SIGNING_KEY\"\nsign = \"demo-feed\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(trusted.status.success());

    let started = sbx()
        .args(["run", "--detach", "--", "sleep", "300"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SIGNING_KEY", key)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn sbx run --detach");
    let msg = String::from_utf8_lossy(&started.stderr).into_owned();
    assert!(started.status.success(), "detached launch failed:\n{msg}");
    let pid: u32 = msg
        .split("detached session ")
        .nth(1)
        .and_then(|after| {
            after
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no detached session pid in:\n{msg}"));

    let ran = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["task", "run", "fetch", "--session", &pid.to_string()],
    );
    // Polled as the feed above is: the proxy hands its record to an events thread, which writes it
    // after the response has gone back to the operation.
    let want = "sign      demo-feed: GET postman-echo.com/get?a=1&via=task";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut task_feed = String::new();
    while std::time::Instant::now() < deadline {
        let out = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["logs", &pid.to_string(), "--feed", "signer"],
        );
        task_feed = String::from_utf8_lossy(&out.stdout).into_owned();
        if task_feed.contains(want) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    // Asserted after the feed, as the session above is.
    let stopped = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", &pid.to_string()],
    );

    assert!(
        ran.status.success(),
        "the operation must run: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(
        task_feed.contains(want),
        "an operation's own proxy records into the session's feed, not into one nobody can \
         read:\n{task_feed}"
    );
    assert!(
        stopped.status.success(),
        "the detached session must stop, or it outlives the test: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
}

/// A signer refusal reaches an **HTTP/2** caller with the plugin's own reason, not as a bare status.
///
/// This path frames its refusals as a status plus a reason token, deliberately: for a policy refusal
/// the token is the whole answer. A signer refusal is the one exception, because its content is a
/// third party's sentence that no token encodes and no other channel carries to the caller. Left
/// unframed, an h2 caller learned that a request was refused and nothing more, where an HTTP/1.1
/// caller learned what to change.
///
/// **It needs no upstream**, which is what makes it cheap beside the gRPC e2e: the refusal returns
/// before the connect, so a designated h2 host that merely *resolves* is enough, and the request
/// provably never leaves. What the assertions read is the response the cage's own client received.
///
/// The same launch is where **what this plane can say about a body** is proved, for the same reason
/// it is cheap: the plugin declares `body_digest` and repeats what it was told before refusing, so
/// one refusal carries both facts. This plane relays DATA frames as they arrive and an HTTP/2
/// request half may legitimately never end, so a request that carries one is stated as unheld —
/// which is the one refusal shape the guide and the plugin README both name.
///
/// Skips (never fails) when the host cannot sandbox or the binary cache is unreachable (`curl` will
/// not provision).
#[test]
fn an_http2_caller_is_told_why_its_request_was_not_signed() {
    let root = TmpDir::prefixed("r", "h2-refusal-e2e");
    let project = TmpDir::prefixed("r", "h2-refusal-proj");
    let data = TmpDir::prefixed("r", "h2-refusal-data");
    let state = TmpDir::prefixed("r", "h2-refusal-state");

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ncurl = \"nix:curl\"\n\n\
         [network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         http2 = [\"cache.nixos.org\"]\n\n\
         [secret.\"cache.nixos.org\"]\nfrom = \"env://SBX_E2E_SIGNING_KEY\"\n\
         sign = \"demo-h2-refuses\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "h2 signer refusal e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping h2 signer refusal e2e: the binary cache is unreachable"
    );

    let refuses = stage_signer(
        root.path(),
        "demo-h2-refuses",
        true,
        "body_digest = \"sha256\"",
        "    told = json.dumps(ask.get(\"body\"), sort_keys=True)\n\
         \x20   print(json.dumps({\"seq\": ask[\"seq\"], \"error\": \"no credentials for that region (body=\" + told + \")\"}), flush=True)",
    );
    let installed = sbx_session_in(project.path(), data.path(), state.path())
        .args(["plugins", "install"])
        .arg(&refuses)
        .output()
        .expect("spawn sbx");
    assert!(
        installed.status.success(),
        "installing the signer: {}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let ask = |extra: &[&str]| -> String {
        let mut args = vec!["run", "--", "curl", "-s", "-i", "--http2"];
        args.extend_from_slice(extra);
        args.push("https://cache.nixos.org/nix-cache-info");
        let out = sbx()
            .args(&args)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_E2E_SIGNING_KEY", "the-real-signing-key-8f2a-h2")
            .output()
            .expect("spawn sbx run");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        // The stream is answered on the h2 plane, which is what makes this a different proof from
        // the HTTP/1.1 one rather than a copy of it.
        assert!(
            stdout.contains("HTTP/2 403"),
            "the refusal must arrive over HTTP/2: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("signer-refused"),
            "and carry its own reason token: {stdout}"
        );
        // The frame this test exists for: the plugin's sentence, which no token encodes.
        assert!(
            stdout.contains("`demo-h2-refuses`")
                && stdout.contains("no credentials for that region")
                && stdout.contains("so it was not sent"),
            "the caller must learn which plugin refused, why, and that nothing was sent: {stdout}"
        );
        stdout
    };

    // A stream that ends with its headers carries no body, and the digest of nothing is a fact this
    // plane can state like any other.
    let bodyless = ask(&[]);
    assert!(
        bodyless.contains("\"held\": true")
            && bodyless
                .contains("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "a bodyless h2 stream is stated as held, with the digest of the empty string: {bodyless}"
    );

    // A stream that carries DATA is stated as **unheld**, with the reason. Not a cost sbx declines
    // to pay: an HTTP/2 request half may legitimately never end, so the digest does not exist at
    // the moment the request must be signed.
    let with_body = ask(&["-d", "x"]);
    assert!(
        with_body.contains("\"held\": false") && with_body.contains("HTTP/2 DATA frames"),
        "a body on this plane is stated as unheld, and says why: {with_body}"
    );

    // Counted once each, as blocks: a refusal that answered with a body is still a refusal.
    let stats = sbx_in(project.path(), data.path(), state.path(), &["net", "stats"]);
    let stats = String::from_utf8_lossy(&stats.stdout).into_owned();
    // Read with the column padding collapsed: the widths follow the host name, and a literal that
    // encoded them would be asserting on layout rather than on the counts.
    let row = stats
        .lines()
        .find(|l| l.contains("cache.nixos.org"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    assert_eq!(
        row, "cache.nixos.org 0 0 2",
        "two blocked, no allow and no deny — neither request left: {stats}"
    );
}

/// A signer whose manifest asks for a digest over the request body is told one, and the body still
/// reaches the upstream whole.
///
/// The proxy streams a `Content-Length` body straight through and de-chunks a `chunked` one only on
/// its way out, so on both framings the bytes are past sbx by the time a signature would be formed.
/// A manifest that declares `body_digest` changes that: the body is held first, digested, and
/// forwarded from the buffer. What this proves is that the change is invisible to everything else —
/// the upstream receives the same bytes it always did, whichever way the client framed them.
///
/// The digests are **literals**: a test that recomputed the value it asserts on would agree with a
/// broken implementation as readily as a working one. `postman-echo.com/post` returns both the
/// headers it received (carrying what the plugin was told) and the body (carrying what arrived), so
/// one round trip shows the two halves together.
///
/// Skips (never fails) when the host cannot sandbox, the binary cache is unreachable (`curl` will
/// not provision), or the echo service is down.
#[test]
fn a_signer_that_asked_for_a_body_digest_is_told_it_and_the_body_still_arrives() {
    let root = TmpDir::prefixed("r", "digest-e2e");
    let project = TmpDir::prefixed("r", "digest-proj");
    let data = TmpDir::prefixed("r", "digest-data");
    let state = TmpDir::prefixed("r", "digest-state");

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ncurl = \"nix:curl\"\n\n\
         [network]\nmode = \"deny\"\nallow = [\"postman-echo.com\"]\n\n\
         [secret.\"postman-echo.com\"]\nfrom = \"env://SBX_E2E_SIGNING_KEY\"\n\
         sign = \"demo-digest\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "body digest e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping body digest e2e: the binary cache is unreachable"
    );
    need_reachable!(
        postman_echo_reachable(),
        "skipping body digest e2e: postman-echo.com is unreachable"
    );

    // The plugin reports what it was told rather than signing with it: what is under test is the
    // fact reaching the plugin, and a signature would only hide it behind an HMAC.
    let digests = stage_signer(
        root.path(),
        "demo-digest",
        true,
        "body_digest = \"sha256\"",
        "    b = ask.get(\"body\") or {}\n\
         \x20   told = (\"held:\" + b.get(\"sha256\", \"none\")) if b.get(\"held\") else \"unheld\"\n\
         \x20   print(json.dumps({\"seq\": ask[\"seq\"], \"headers\": {\"Authorization\": \"DEMO \" + told}}), flush=True)",
    );
    let installed = sbx_session_in(project.path(), data.path(), state.path())
        .args(["plugins", "install"])
        .arg(&digests)
        .output()
        .expect("spawn sbx");
    assert!(
        installed.status.success(),
        "installing the signer: {}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let post = |extra: &[&str]| -> String {
        let mut args = vec![
            "run",
            "--",
            "curl",
            "-s",
            "-H",
            "Content-Type: text/plain",
            "--data-binary",
            "hello world",
        ];
        args.extend_from_slice(extra);
        args.push("https://postman-echo.com/post");
        let out = sbx()
            .args(&args)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_E2E_SIGNING_KEY", "the-real-signing-key-8f2a-digest")
            .output()
            .expect("spawn sbx run");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            stdout.contains("postman-echo.com"),
            "the request did not reach the echo: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    };

    // The SHA-256 of `hello world`, written down rather than computed here.
    let expected = "DEMO held:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    // 1. A `Content-Length` body — the framing the proxy otherwise streams without ever holding.
    let framed = post(&[]);
    assert!(
        framed.contains(expected),
        "the plugin must be told the digest of the body it is signing over: {framed}"
    );
    assert!(
        framed.contains("hello world"),
        "and the body must still reach the upstream whole: {framed}"
    );

    // 2. The same body sent `chunked` — a different framing, and the same digest, because what is
    //    digested is the body and not the way the client wrote it down.
    let chunked = post(&["-H", "Transfer-Encoding: chunked"]);
    assert!(
        chunked.contains(expected),
        "a chunked body digests to the same value as the framed one: {chunked}"
    );
    assert!(
        chunked.contains("hello world"),
        "and it too arrives whole: {chunked}"
    );
}

/// Whether a launch keeps a live parent, and when it must.
///
/// A launch with nothing host-side to outlive the cage **execs into it**: the pid stays, the
/// process becomes `bwrap`, and the command's exit status is sbx's own. One that stands something
/// up — a filtering proxy, a broker, an observer — has to fork and wait instead, because an exec
/// would discard the threads and drop the guards that unlink its sockets. So does one that looks
/// at the project's git again once the cage has exited, which a project without a repository at
/// its root gets by default: the launches here set `git_writable`, under which nothing of git is
/// watched, and a third one without it is supervised. And so does one with a mask to put back when
/// the host replaces the file it is on: a project with a config has that file held read-only, so
/// the settings here are the global config's, and a fourth launch, with one, is supervised.
///
/// The second case is the one that has no other witness: a config that *declares* a broker whose
/// plugin is missing stands nothing up, so it must exec like any other. Were the brokers' record
/// stood up before the loop that starts them, this would be a supervised launch whose cage runs and
/// whose exit status is right, and only the process tree would say otherwise.
///
/// Skips (never fails) where the host cannot sandbox.
#[test]
fn a_launch_execs_into_the_cage_unless_something_host_side_must_outlive_it() {
    let project = TmpDir::prefixed("r", "sup");
    let data = TmpDir::prefixed("r", "supd");
    let state = TmpDir::prefixed("r", "sups");
    let config = TmpDir::prefixed("r", "supc");
    // `network = "none"` is what leaves nothing host-side: no filtering proxy, so no guard. And
    // `git_writable` leaves no git watch, which a project without a repository gets otherwise.
    let lifted = "network = \"none\"\n[fs]\ngit_writable = true\n";

    probe_or_skip!(
        "supervision e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let sbx_cfg = config.path().join("sbx");
    std::fs::create_dir_all(&sbx_cfg).unwrap();
    let launch = |global: &str| -> std::process::Child {
        std::fs::write(sbx_cfg.join("sbx.toml"), global).unwrap();
        sbx()
            .args(["run", "--", "sleep", "30"])
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            // A terminal on stdin would take the pty path, which supervises whatever the config says.
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sbx run")
    };

    // 1. Nothing declared: the process becomes the cage.
    let mut plain = launch(lifted);
    let execs = becomes_the_cage(plain.id());
    let _ = plain.kill();
    let _ = plain.wait();
    assert!(
        execs,
        "a launch with nothing to outlive the cage execs into it"
    );

    // 2. A broker declared whose plugin is not installed: nothing stands up, so it execs too.
    let mut declared = launch(&format!(
        "{lifted}[broker.nosuch]\nsocket = \"/dev/null\"\n"
    ));
    let execs = becomes_the_cage(declared.id());
    let _ = declared.kill();
    let _ = declared.wait();
    assert!(
        execs,
        "a broker that could not start leaves nothing behind, so the launch still execs"
    );

    // Whether the process became the cage or waited for it, the launch ends as its command did: at
    // the code it gave, or at 128 and the number of the signal that ended it.
    for (global, became) in [(lifted, true), ("network = \"none\"\n", false)] {
        std::fs::write(sbx_cfg.join("sbx.toml"), global).unwrap();
        for (script, code) in [("exit 7", 7), ("kill -TERM $$", 128 + libc::SIGTERM)] {
            let roots = [data.path(), state.path(), config.path()];
            let out = sh_with_roots(project.path(), roots, script, &[]);
            assert_eq!(
                out.status.code(),
                Some(code),
                "`{script}`, became the cage: {became}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // 3. The git watch back on: the launch has to be there when the cage exits, so it supervises.
    // 4. A project config, which is held read-only: the launch puts that back when it comes off.
    let stays = |global: &str, why: &str| {
        let mut watched = launch(global);
        let started = command_settles(watched.id());
        let comm = comm_of(watched.id());
        let _ = watched.kill();
        let _ = watched.wait();
        assert!(started, "the cage's `sleep` started under the launch");
        assert_eq!(comm, "sbx", "{why}");
    };
    stays(
        "network = \"none\"\n",
        "a launch that looks at git once the cage exits stays to do it",
    );
    std::fs::write(project.path().join(".sbx.toml"), "\n").unwrap();
    stays(lifted, "a launch with a mask to put back stays to do it");
}

/// Poll until the command the launch runs, `sleep`, is running below the pid, which it is under a
/// launch that supervises the cage and under one that became it, and report whether it ever was.
/// Every thread's children are read, since the one that starts the cage need not be the first.
fn command_settles(pid: u32) -> bool {
    fn below(pid: u32) -> bool {
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task"))
            .into_iter()
            .flatten();
        tasks
            .flatten()
            .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
            .flat_map(|c| {
                c.split_whitespace()
                    .filter_map(|p| p.parse::<u32>().ok())
                    .collect::<Vec<_>>()
            })
            .any(|child| comm_of(child) == "sleep" || below(child))
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !below(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    below(pid)
}

/// The host's Wayland compositor socket, if one is reachable — so the GUI e2e skips (does not
/// fail) on a headless host. Mirrors the launcher's own resolution: an absolute `WAYLAND_DISPLAY`
/// is the socket path itself, otherwise it is a name resolved under `XDG_RUNTIME_DIR`.
fn wayland_socket() -> Option<PathBuf> {
    let display = std::env::var("WAYLAND_DISPLAY").ok()?;
    if display.is_empty() {
        return None;
    }
    let socket = if Path::new(&display).is_absolute() {
        PathBuf::from(display)
    } else {
        PathBuf::from(std::env::var("XDG_RUNTIME_DIR").ok()?).join(display)
    };
    socket.exists().then_some(socket)
}

#[test]
fn a_gui_wayland_launch_connects_to_the_host_compositor() {
    // `gui = "wayland"` binds the host's Wayland compositor socket read-only into the cage, so a
    // graphical client connects. Proven with the cage's network CUT (`network = "none"`): Wayland
    // is a local Unix socket, so a successful connect can only be the bound socket — the hermetic
    // cage has no host `/run`, so without the GUI hole that socket file is absent and the client
    // fails to connect. `wayland-info` dumps the compositor registry and exits 0 on a good
    // connection. Skips (never fails) when the host cannot sandbox, has no compositor, or the
    // cache is unreachable (wayland-utils is provisioned on the first launch).
    let project = TmpDir::prefixed("r", "gui-proj");
    let data = TmpDir::prefixed("r", "gui-data");
    let state = TmpDir::prefixed("r", "gui-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\nnetwork = \"none\"\n\
         [packages]\nwayland-utils = \"nix:wayland-utils\"\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!("gui e2e", run_in(project.path(), data.path(), &["true"]));
    if wayland_socket().is_none() {
        skip_incapable!("skipping gui e2e: no Wayland compositor on the host");
        return;
    }
    need_reachable!(
        cache_reachable(),
        "skipping gui e2e: the binary cache is unreachable"
    );

    // `gui` and `[packages]` are trusted-only, so trust the project before launching.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "wayland-info"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "a Wayland client could not connect through the cage (gui = \"wayland\"): {log}"
    );
    // A real registry dump names the core interface — proof it talked to the compositor, not just
    // that the binary started.
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("wl_compositor"),
        "wayland-info did not enumerate the compositor registry: {log}"
    );
}

#[test]
fn a_gui_isolated_cage_gets_a_dummy_interface_a_non_gui_one_does_not() {
    // A graphical cage under an isolated network namespace (here `network = "none"`) reads as
    // *offline* to an in-cage browser — Chromium decides `navigator.onLine` from the presence of a
    // non-loopback interface, and an empty namespace has only loopback. The launch is routed through
    // the netns holder, which adds a black-hole `dummy0`, so the namespace carries `lo` + `dummy0`
    // while its egress is unchanged (the dummy has no route). Gated to `gui = "wayland"`: a non-gui
    // isolated cage keeps a loopback-only namespace. Skips (never fails) when the host cannot sandbox
    // or the dummy mechanism is unavailable (e.g. the `dummy` kernel module cannot be created here).
    let data = TmpDir::prefixed("r", "dummy-data");
    let state = TmpDir::prefixed("r", "dummy-state");

    // A GUI isolated cage: expect `lo` + `dummy0` in its network namespace.
    let gui = TmpDir::prefixed("r", "dummy-gui");
    std::fs::write(
        gui.path().join(".sbx.toml"),
        "gui = \"wayland\"\nnetwork = \"none\"\n",
    )
    .unwrap();
    probe_or_skip!(
        "netns-dummy e2e",
        run_in(gui.path(), data.path(), &["true"])
    );
    let t = sbx_in(
        gui.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        t.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&t.stderr)
    );
    // Read only from a launch that ran: an empty listing from a failed one would read as a host
    // without the dummy. The launch degrades rather than fails where the dummy cannot be made, so a
    // failure here is the launch's own, past a download that failed twice.
    let Some(out) = trusted_launch("netns-dummy e2e", || {
        sbx_in(
            gui.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", "cat /proc/net/dev"],
        )
    }) else {
        return;
    };
    let ifaces = String::from_utf8_lossy(&out.stdout).into_owned();
    if !ifaces.contains("dummy0") {
        skip_incapable!(
            "skipping netns-dummy e2e: dummy interface unavailable on this host:\n{ifaces}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    // Teeth on the gating: a NON-gui isolated cage keeps a loopback-only namespace (no dummy).
    let plain = TmpDir::prefixed("r", "dummy-plain");
    std::fs::write(plain.path().join(".sbx.toml"), "network = \"none\"\n").unwrap();
    let t2 = sbx_in(
        plain.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        t2.status.success(),
        "trust failed: {}",
        String::from_utf8_lossy(&t2.stderr)
    );
    let out2 = sbx_in(
        plain.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", "cat /proc/net/dev"],
    );
    let ifaces2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        out2.status.success() && ifaces2.contains("lo:"),
        "the non-gui launch must run and list its loopback before its lack of a dummy means \
         anything: {ifaces2}{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        !ifaces2.contains("dummy0"),
        "a non-gui isolated cage must not get a dummy interface (gating): {ifaces2}"
    );
}

#[test]
fn a_gui_dummy_interface_opens_no_egress_the_allowlist_still_filters() {
    // The security invariant the dummy MUST preserve: it adds NO egress path. A `gui = "wayland"`
    // cage under an allowlist gets `dummy0` (the holder path) AND still reaches only allowlisted
    // hosts through the proxy — a non-allowlisted host is refused with a 403 while `dummy0` is
    // present. The request goes through the proxy variables, so what it holds is the filter: that
    // `dummy0` brings no route is held on the holder itself, in `tests/netns.rs`. Skips (never
    // fails) when the host cannot sandbox, the dummy mechanism is unavailable, or the cache is
    // unreachable.
    let project = TmpDir::prefixed("r", "dummy-egress-proj");
    let data = TmpDir::prefixed("r", "dummy-egress-data");
    let state = TmpDir::prefixed("r", "dummy-egress-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\n[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "dummy-egress e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping dummy-egress e2e: the binary cache is unreachable"
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The holder path is active (dummy0 present); skip if the mechanism is unavailable here.
    let Some(ifaces) = trusted_launch("dummy-egress e2e", || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", "cat /proc/net/dev"],
        )
    }) else {
        return;
    };
    if !String::from_utf8_lossy(&ifaces.stdout).contains("dummy0") {
        skip_incapable!(
            "skipping dummy-egress e2e: dummy interface unavailable on this host: {}",
            String::from_utf8_lossy(&ifaces.stderr)
        );
        return;
    }

    // ALLOWED through the proxy — proves egress still flows (the dummy did not replace the forwarder
    // path): the real nix-cache-info content hash comes back.
    let allowed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://cache.nixos.org/nix-cache-info",
        ],
    );
    assert!(
        allowed.status.success()
            && String::from_utf8_lossy(&allowed.stdout)
                .contains("15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c"),
        "allowed egress failed with dummy0 present: {}{}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );

    // DENIED (the no-egress teeth): a non-allowlisted host is still refused with a 403 at the proxy
    // even though `dummy0` is up — the dummy is a black hole, not a route to the world.
    let denied = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://example.com/nix-cache-info",
        ],
    );
    assert!(
        !denied.status.success()
            && String::from_utf8_lossy(&denied.stderr).contains("HTTP error 403"),
        "the dummy interface must not open egress — a non-allowlisted host must still get 403: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
}

#[test]
fn a_gui_wayland_launch_provisions_fonts_the_cage_can_find() {
    // Under `gui = "wayland"` the hole provisions a base font set host-side, seeds it into the
    // project store, and generates a fontconfig configuration naming it (via `FONTCONFIG_FILE`),
    // so a graphical app renders text rather than boxes. Proven with the cage's network CUT
    // (`network = "none"`): `fc-list` (from the project's own `nix:fontconfig`) reads the cage's
    // fontconfig, and a hermetic cage carries no fonts and no `/etc/fonts` — so a non-empty
    // listing can only come from the hole's seeded fonts + generated config. Teeth on the store
    // path, not just a family name: the output must contain the *store path* of the emoji face the
    // hole provisioned (`/nix/store/…noto-fonts-color-emoji…`), which appears only because the
    // generated config points fontconfig at exactly that seeded directory. Skips (never fails) when
    // the host cannot sandbox or the cache is unreachable (the fonts and fontconfig are provisioned
    // host-side on the first launch).
    let project = TmpDir::prefixed("r", "gui-fonts-proj");
    let data = TmpDir::prefixed("r", "gui-fonts-data");
    let state = TmpDir::prefixed("r", "gui-fonts-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\nnetwork = \"none\"\n\
         [packages]\nfontconfig = \"nix:fontconfig\"\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "gui-fonts e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    // The fonts and fontconfig are fetched host-side on the first launch, so the cache must be
    // reachable. No compositor is needed: this exercises the font layer, not the display socket.
    need_reachable!(
        cache_reachable(),
        "skipping gui-fonts e2e: the binary cache is unreachable"
    );

    // `gui` and `[packages]` are trusted-only, so trust the project before launching.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "sh",
            "-c",
            "echo \"FONTCONFIG_FILE=[$FONTCONFIG_FILE]\"; \
             echo \"named-match=$(fc-match -f '%{file}' 'Adwaita Sans')\"; \
             fc-list",
        ],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "the font probe failed in the cage (gui = \"wayland\"): {log}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Teeth on the wiring: the display hole and the font hole both contribute to the cage's
    // environment, so a launch that builds the display variables must *add* to the font ones
    // rather than replace them. Assert the variable itself — a cage where the generated config is
    // bound but never named renders no text at all (a browser engine dies mid-page), and the bind
    // alone cannot tell the two apart.
    assert!(
        stdout.contains("FONTCONFIG_FILE=[/opt/sbx/fonts.conf]"),
        "the cage does not name the generated fontconfig in FONTCONFIG_FILE: {log}"
    );
    // Teeth on the effect: the emoji face the hole provisions. Deliberately *not* the DejaVu
    // family alone — fontconfig is built with a compiled-in default font path (a `dejavu-fonts-
    // minimal` in its own closure), so a cage with no working configuration still lists a DejaVu
    // store path and a family-level assertion cannot distinguish the hole working from the hole
    // being absent. Nothing but the hole supplies the emoji face.
    assert!(
        stdout.contains("/nix/store/") && stdout.contains("noto-fonts-color-emoji"),
        "fc-list did not list the hole's provisioned font set by store path: {log}"
    );
    // A face resolved by *name*, not by generic family: an app styled for a modern desktop asks
    // for `Adwaita Sans` explicitly, and fontconfig cannot alias its way to a face that is
    // absent — it silently answers with whatever else it has. So assert the match is the
    // provisioned Adwaita, which is exactly the difference between the app rendering as designed
    // and rendering in a substitute face.
    // Read the match off its own line: asserting the two substrings against the whole output
    // would let the `fc-list` listing satisfy the family check while `fc-match` actually answered
    // with a different face — the assertion has to pin what the *match* returned.
    let named = stdout
        .lines()
        .find_map(|l| l.strip_prefix("named-match="))
        .unwrap_or_default();
    assert!(
        named.contains("/nix/store/") && named.contains("adwaita-fonts"),
        "a request for the `Adwaita Sans` family resolved to `{named}`, not the provisioned \
         face: {log}"
    );
}

#[test]
fn an_offscreen_gui_posture_provisions_fonts_without_exposing_a_display() {
    // `gui = "offscreen"` is the posture of a cage that renders but never maps a window (a headless
    // browser engine): it must carry the font layer — a browser dies mid-render without it — while
    // binding no compositor socket at all. Both halves are asserted in one launch, which is the
    // point: the font wiring and the display wiring live in the same block of the launch path, so a
    // regression that re-couples them fails here. Proven with the cage's network CUT
    // (`network = "none"`): a hermetic cage carries no fonts and no `/etc/fonts`, so `fc-list` can
    // only list the hole's seeded emoji face by store path. The display is a socket this test
    // listens on, named by `WAYLAND_DISPLAY`: a launch under `wayland` binds it, one under
    // `offscreen` does not, on a host with a compositor or without. Skips (never fails) when the
    // host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "gui-off-proj");
    let data = TmpDir::prefixed("r", "gui-off-data");
    let state = TmpDir::prefixed("r", "gui-off-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"offscreen\"\nnetwork = \"none\"\n\
         [packages]\nfontconfig = \"nix:fontconfig\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "gui-offscreen e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping gui-offscreen e2e: the binary cache is unreachable"
    );

    // `gui` and `[packages]` are trusted-only, so trust the project before launching.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The display half is asserted on the BIND, not on `WAYLAND_DISPLAY`: the cage's env
    // passthrough carries `TERM`, `LANG` and `LC_ALL` only, so the host variable is absent under
    // every posture and testing it would have no teeth. The compositor socket, when the display
    // hole binds it, appears in the cage at its own host path — so probing that exact path
    // distinguishes `offscreen` from `wayland`.
    let host = TmpDir::prefixed("r", "gui-off-host");
    let socket = host.path().join("wayland.sock");
    let _compositor =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the display's socket");
    let look = |given: &[&str]| {
        sbx_session_in(project.path(), data.path(), state.path())
            .env("WAYLAND_DISPLAY", &socket)
            .arg("run")
            .args(given)
            .args([
                "--",
                "sh",
                "-c",
                "fc-list; \
                 [ -e /opt/sbx/fonts.conf ] && echo FONTS-CONF-BOUND; \
                 [ -e \"$1\" ] && echo DISPLAY-BOUND || echo DISPLAY-ABSENT",
                "sh",
            ])
            .arg(&socket)
            .output()
            .expect("spawn sbx run")
    };
    let shown = look(&["--config", "gui = \"wayland\""]);
    assert!(
        String::from_utf8_lossy(&shown.stdout).contains("DISPLAY-BOUND"),
        "a `wayland` cage must be handed the socket, or its absence below proves nothing: {}{}",
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    let out = look(&[]);
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "the offscreen probe failed in the cage: {log}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The emoji face, deliberately, rather than the DejaVu family: fontconfig carries a
    // compiled-in default font path (a `dejavu-fonts-minimal` in its own closure), so a cage with
    // no working configuration still lists a DejaVu store path. Nothing but the hole supplies the
    // emoji face, so this distinguishes the hole working from the hole being absent.
    assert!(
        stdout.contains("/nix/store/") && stdout.contains("noto-fonts-color-emoji"),
        "an offscreen cage did not get the hole's provisioned font set by store path: {log}"
    );
    // Teeth on the wiring itself, not only on its effect: the generated fontconfig is bound in.
    assert!(
        stdout.contains("FONTS-CONF-BOUND"),
        "the offscreen cage has no bound fontconfig at /opt/sbx/fonts.conf: {log}"
    );
    // The other half: renders, but no display. A future refactor that re-couples the compositor
    // socket to the rendering predicate fails right here.
    assert!(
        stdout.contains("DISPLAY-ABSENT"),
        "an offscreen cage was handed the host compositor socket: {log}"
    );
}

#[test]
fn a_trusted_dbus_stands_up_an_in_cage_portal() {
    // `dbus = true` under `gui = "wayland"` stands up a *private* session bus inside the cage
    // carrying sbx's own `xdg-desktop-portal` with the GTK backend, so a Chromium/Electron app's
    // file chooser renders in-cage (seeing only the cage filesystem). Proven with the cage's network
    // CUT (`network = "none"`, empty netns): the only session bus reachable is the private one the
    // command wrapper created, so a `FileChooser` version probe that answers on it can only be the
    // in-cage portal — and the GTK backend that serves that interface needs the Wayland display to
    // start, so the probe also exercises the display hole. Teeth on isolation too: the keyring that
    // answers on the private bus (`org.freedesktop.secrets`) must be the cage's own, not the host's
    // login keyring. `gdbus` comes from the project's own `nix:glib.bin`. Skips (never fails) when
    // the host cannot sandbox, has no compositor, or the cache is unreachable (the portal stack is
    // provisioned on the first launch).
    let project = TmpDir::prefixed("r", "portal-proj");
    let data = TmpDir::prefixed("r", "portal-data");
    let state = TmpDir::prefixed("r", "portal-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\ndbus = true\nnetwork = \"none\"\n\
         [packages]\nglib = \"nix:glib.bin\"\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "in-cage dbus e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    if wayland_socket().is_none() {
        skip_incapable!("skipping in-cage dbus e2e: no Wayland compositor on the host");
        return;
    }
    need_reachable!(
        cache_reachable(),
        "skipping in-cage dbus e2e: the binary cache is unreachable"
    );

    // `gui`/`dbus`/`[packages]` are trusted-only, so trust the project before launching.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The cage script probes the private bus: the FileChooser version (the in-cage portal serves it),
    // the Secret Service (the cage's OWN, which must answer), and where that service keeps its
    // keyring file (which is what says whose it is). Three markers in one run, so a false "no bus"
    // cannot pass and neither can a keyring that answers because it is the host's.
    let script = "gdbus call --session --dest org.freedesktop.portal.Desktop \
         --object-path /org/freedesktop/portal/desktop \
         --method org.freedesktop.DBus.Properties.Get \
         org.freedesktop.portal.FileChooser version 2>&1 | sed 's/^/FILECHOOSER: /'; \
         gdbus call --session --dest org.freedesktop.secrets \
         --object-path /org/freedesktop/secrets \
         --method org.freedesktop.DBus.Peer.Ping 2>&1 | sed 's/^/KEYRING: /'; \
         if [ -n \"$(ls -A \"$HOME/.local/share/keyrings\" 2>/dev/null)\" ]; \
         then echo 'CAGEKEYRING: in the isolated home'; \
         else echo 'CAGEKEYRING: nothing under the isolated home'; fi";
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "bash", "-c", script],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The FileChooser interface answered with a version on the private bus — the in-cage portal is
    // up and serving the file chooser (the whole point).
    assert!(
        stdout.contains("FILECHOOSER: (<uint32 "),
        "the in-cage portal did not serve a FileChooser version on the private bus: {log}"
    );
    // A Secret Service answered. `()` is `Ping`'s empty reply, so this is the positive: an Electron
    // app asking `safeStorage` where to keep its token finds somewhere to keep it, which is the
    // whole reason sbx starts `gnome-keyring-daemon --components=secrets` behind the private bus.
    assert!(
        stdout.contains("KEYRING: ()"),
        "the cage's own Secret Service must answer on the private bus: {log}"
    );
    // Isolation teeth, and they are about WHOSE service answered, not whether one did: a host
    // keyring leaking onto the bus and a cage daemon of its own both reply `()` to a `Ping`, so the
    // reply cannot separate them. What can is that the cage's `$HOME` is the project's own, empty
    // until this launch in a data directory made for the test — nothing but the cage's own
    // `gnome-keyring-daemon` can leave a file under it, so a keyring file there is one this launch
    // created and no host state reached.
    assert!(
        stdout.contains("CAGEKEYRING: in the isolated home"),
        "the answering Secret Service must be the cage's own, keyring file and all: {log}"
    );
}

#[test]
fn a_trusted_in_cage_notifications_relay_attaches_and_forwards() {
    // Under `dbus = true`, sbx runs a host-side relay that owns `org.freedesktop.Notifications`
    // on the cage's private bus and forwards to the host daemon, so the app's desktop notifications
    // work. Teeth on the wiring, end to end through a real cage: on the private bus (the only one
    // reachable — `network = "none"`, empty netns) the notifications name must have an OWNER (the
    // relay; without it the name is unowned, as the in-cage portal serves only the portal), and
    // `GetServerInformation` on it must return the HOST daemon's info (a forward can only succeed if
    // the relay bridged the private bus to the host). Two things keep the startup race out of the
    // verdict, and they do different jobs: a warm-up launch below provisions this cage's closure
    // before anything is timed, which is what the relay was actually losing the CPU to; the poll
    // loop then absorbs the milliseconds the relay needs on an idle host, over a window long enough
    // (600 polls, a minute or so) that a merely slow host is not mistaken for one where the relay
    // never attached. It exits the instant the name has an owner, so a healthy run is unaffected.
    // `gdbus` comes from the project's own `nix:glib.bin`. Skips (never fails) when the host cannot
    // sandbox, has no compositor, no session bus, or the cache is unreachable.
    let project = TmpDir::prefixed("r", "relay-proj");
    let data = TmpDir::prefixed("r", "relay-data");
    let state = TmpDir::prefixed("r", "relay-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\ndbus = true\nnetwork = \"none\"\n\
         [packages]\nglib = \"nix:glib.bin\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "in-cage relay e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    if wayland_socket().is_none() {
        skip_incapable!("skipping in-cage relay e2e: no Wayland compositor on the host");
        return;
    }
    // The relay bridges to the host session bus; without one it cannot attach.
    let Some(host_bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") else {
        skip_incapable!("skipping in-cage relay e2e: no host D-Bus session bus");
        return;
    };
    // And a bus is not a daemon. What this asserts is that a call made inside the cage reaches the
    // daemon on the host, so a session bus that nobody serves notifications on makes the forward
    // fail on the host's furniture rather than on the relay under test.
    if !host_serves_notifications() {
        skip_incapable!(
            "skipping in-cage relay e2e: nothing owns org.freedesktop.Notifications on the host \
             session bus"
        );
        return;
    }
    need_reachable!(
        cache_reachable(),
        "skipping in-cage relay e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Provision FIRST, outside the window. The relay is a host-side process, and the thing it loses
    // the CPU race to is this cage's own portal/GTK closure being copied from the binary cache: the
    // probe above ran before `sbx trust`, so `gui`/`dbus` were withheld and nothing was fetched for
    // them. A warm-up launch pays that cost with nothing timed, so the poll loop below measures the
    // relay attaching rather than the store filling. This removes the race, where a wider window
    // would only make it rarer.
    let warmed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    assert!(
        warmed.status.success(),
        "the warm-up launch failed, so the timed run below would only report that: {}",
        String::from_utf8_lossy(&warmed.stderr)
    );

    // Retry GetNameOwner until the relay has claimed the name (the startup race), then read the
    // forwarded server information. `--session` is the private bus (the portal env points it there).
    // The poll count is what the window is made of, and it reports how many it used: a failure that
    // says only "the relay did not attach" cannot be told apart from one that was still waiting,
    // and this test's whole failure mode is a host-side process slow to be scheduled.
    let script = "for i in $(seq 1 600); do \
           owner=$(gdbus call --session --dest org.freedesktop.DBus \
             --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetNameOwner \
             org.freedesktop.Notifications 2>&1); \
           case \"$owner\" in *NameHasNoOwner*|*Error*) sleep 0.1;; *) break;; esac; \
         done; \
         echo \"OWNER: $owner\"; \
         echo \"WAITED: $i polls\"; \
         gdbus call --session --dest org.freedesktop.Notifications \
           --object-path /org/freedesktop/Notifications \
           --method org.freedesktop.Notifications.GetServerInformation 2>&1 | sed 's/^/SERVERINFO: /'";
    // The launchers of these tests reach no desktop, and this one is about the host's.
    let out = sbx_session_in(project.path(), data.path(), state.path())
        .env("DBUS_SESSION_BUS_ADDRESS", host_bus)
        .args(["run", "--", "bash", "-c", script])
        .output()
        .expect("spawn sbx");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The relay owns the notifications name on the private bus — it attached. A unique bus name owner
    // renders as `(':1.N',)`; without the relay this would be a `NameHasNoOwner` error.
    assert!(
        stdout.contains("OWNER: (':"),
        "the notifications relay did not claim org.freedesktop.Notifications on the private bus: {log}"
    );
    // The forward reached the host daemon: GetServerInformation returns its string tuple
    // `('name', 'vendor', …)` — an error (no forward) would render as `SERVERINFO: Error…`.
    assert!(
        stdout.contains("SERVERINFO: ('"),
        "GetServerInformation did not forward to the host notifications daemon: {log}"
    );
}

#[test]
fn a_keyfile_rewrite_makes_the_in_cage_portal_re_emit_setting_changed() {
    // The live-theme relay follows host light/dark switches by rewriting the in-cage GSettings
    // keyfile; the in-cage `xdg-desktop-portal-gtk` watches that file and re-emits its own
    // `Settings.SettingChanged`, which the Chromium/Electron app follows. This test proves that
    // load-bearing seam — keyfile change -> portal re-emits — end to end through a real in-cage
    // cage: it activates the portal, subscribes to `SettingChanged` on the private bus (the only
    // one reachable, `network = "none"`), rewrites the keyfile to both schemes (so at least one
    // differs from the at-launch seed), and asserts the portal emitted a `color-scheme`
    // `SettingChanged`. (The relay itself writes this keyfile from the HOST across the home bind;
    // here the cage writes the same file, isolating the portal-emits-on-change half
    // deterministically. `gdbus` comes from the project's own `nix:glib.bin`.) Skips (never fails)
    // when the host cannot sandbox, has no compositor, or the cache is unreachable.
    let project = TmpDir::prefixed("r", "theme-proj");
    let data = TmpDir::prefixed("r", "theme-data");
    let state = TmpDir::prefixed("r", "theme-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\ndbus = true\nnetwork = \"none\"\n\
         [packages]\nglib = \"nix:glib.bin\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "in-cage theme e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    if wayland_socket().is_none() {
        skip_incapable!("skipping in-cage theme e2e: no Wayland compositor on the host");
        return;
    }
    need_reachable!(
        cache_reachable(),
        "skipping in-cage theme e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Provision FIRST, outside the window, for the reason the relay test above warms up: the probe
    // ran before `sbx trust`, so `gui`/`dbus` were withheld and this cage's closure was never
    // fetched. The script below then runs on fixed sleeps, and a portal still waiting on glib being
    // copied from the binary cache misses them — the failure reads as "the portal did not re-emit"
    // while the store was simply still filling.
    let warmed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    assert!(
        warmed.status.success(),
        "the warm-up launch failed, so the timed run below would only report that: {}",
        String::from_utf8_lossy(&warmed.stderr)
    );

    // Activate the portal (so its GTK backend is running and watching GSettings), subscribe to its
    // SettingChanged on the private bus, then rewrite the keyfile to both schemes. `>` truncates the
    // file in place. At least one write differs from the at-launch seed, so the portal must emit.
    let script = "KF=\"$HOME/.config/glib-2.0/settings/keyfile\"; \
         gdbus call --session --dest org.freedesktop.portal.Desktop \
           --object-path /org/freedesktop/portal/desktop \
           --method org.freedesktop.portal.Settings.Read \
           org.freedesktop.appearance color-scheme >/dev/null 2>&1; \
         gdbus monitor --session --dest org.freedesktop.portal.Desktop >/tmp/mon.log 2>&1 & \
         MON=$!; sleep 1; \
         mkdir -p \"$(dirname \"$KF\")\"; \
         { echo \"[org/gnome/desktop/interface]\"; echo \"color-scheme='prefer-light'\"; } > \"$KF\"; sleep 2; \
         { echo \"[org/gnome/desktop/interface]\"; echo \"color-scheme='prefer-dark'\"; } > \"$KF\"; sleep 2; \
         kill $MON 2>/dev/null; \
         echo \"CHANGED: $(grep -c SettingChanged /tmp/mon.log 2>/dev/null)\"; \
         grep SettingChanged /tmp/mon.log 2>/dev/null | sed 's/^/SIG: /'";
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "bash", "-c", script],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The in-cage portal re-emitted a color-scheme SettingChanged in response to the keyfile rewrite
    // — the exact chain the live-theme relay drives. Without the keyfile->GSettings->portal seam
    // there would be no such signal on the private bus.
    assert!(
        stdout.contains("SIG:") && stdout.contains("color-scheme"),
        "the in-cage portal did not re-emit a color-scheme SettingChanged after a keyfile rewrite: {log}"
    );
}

#[test]
fn catrust_purges_stale_cas_so_the_nss_db_never_accumulates() {
    // catrust imports the egress MITM CA into the cage's NSS db so a Chromium/Electron GUI app
    // trusts the proxy. Each launch has a distinct per-session CA sharing a FIXED subject DN, so
    // without the purge two launches would leave two same-subject CAs — which collide on the NSS
    // issuer lookup and make Chromium reject the current cert (ERR_CERT_AUTHORITY_INVALID). The
    // wrap purges every prior `sbx-mitm*` entry before re-adding the current one, so the persistent
    // app home's db holds exactly ONE. Teeth: two sequential `sbx app` launches share the app's
    // persistent home; the second reports the `sbx-mitm` count read from the db with its own
    // `nix:nss.tools` certutil — it must be 1, not 2 (a count of 2 is exactly that accumulation).
    // `gui = "wayland"` + a filtering posture is what gates catrust on (no real compositor needed —
    // the CA import does not render). Skips when the host cannot sandbox or the cache is
    // unreachable (nss.tools is provisioned on the first launch).
    let project = TmpDir::prefixed("r", "catrust-proj");
    let data = TmpDir::prefixed("r", "catrust-data");
    let state = TmpDir::prefixed("r", "catrust-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\n[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         [packages]\nnss = \"nix:nss.tools\"\n\
         [app.probe]\ncmd = [\"bash\", \"-c\", \
         \"certutil -L -d sql:$HOME/.pki/nssdb 2>/dev/null | grep -c sbx-mitm | sed 's/^/MITM-COUNT=/'\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "catrust e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping catrust e2e: the binary cache is unreachable"
    );

    // `gui`/`network`/`[packages]` are trusted-only, so trust before launching.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Launch 1: imports the first session's CA (db now holds one sbx-mitm entry).
    let first = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe"],
    );
    assert!(
        first.status.success(),
        "first launch failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Launch 2: a NEW session CA. Without the purge the shared home's db would now hold TWO
    // same-subject CAs; with it, the count stays 1.
    let second = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe"],
    );
    let out = String::from_utf8_lossy(&second.stdout);
    let log = format!("{}{}", String::from_utf8_lossy(&second.stderr), out);
    assert!(second.status.success(), "second launch failed: {log}");
    assert!(
        out.contains("MITM-COUNT=1"),
        "the NSS db must hold exactly one sbx-mitm CA after two launches (the purge), not accumulate: {log}"
    );
}

/// `sbx app run <name> -- <args>` reaches a `bash -c` profile intact — including the *first*
/// argument.
///
/// sbx appends the trailing arguments to the declared `cmd` positionally, and `<shell> -c <script>`
/// binds the element right after the script to `$0`. A profile that does not write its own `$0`
/// filler would therefore lose one argument silently, with a zero exit, where the synopsis promises
/// `[-- <args>...]`.
///
/// Both halves are launched, because the rule has to hold in two directions: a profile without a
/// filler must gain one, and a profile that wrote its own must keep the name it chose. Asserting
/// `$0` by name is what separates them — a test that only counted arguments would pass with sbx
/// overwriting the profile's chosen name.
#[test]
fn a_trailing_argument_reaches_a_shell_profile_without_being_eaten_as_argv0() {
    let project = TmpDir::prefixed("r", "argv0-proj");
    let data = TmpDir::prefixed("r", "argv0-data");
    let state = TmpDir::prefixed("r", "argv0-state");
    // `nofill` declares no element after its script; `ownfill` declares `chosen-zero`. Both echo
    // the two facts under test, so one launch each settles both directions.
    // Written with TOML-escaped quotes: the script itself must be quoted inside a basic string, and
    // an unescaped one silently truncates the table — the config then parses to no apps at all.
    let script = r#"echo \"ZERO=$0 COUNT=$# ARGS=[$*]\""#;
    std::fs::write(
        project.path().join(".sbx.toml"),
        format!(
            "[app.nofill]\ncmd = [\"bash\", \"-c\", \"{script}\"]\n\
             [app.ownfill]\ncmd = [\"bash\", \"-c\", \"{script}\", \"chosen-zero\"]\n"
        ),
    )
    .unwrap();

    probe_or_skip!("argv0 e2e", run_in(project.path(), data.path(), &["true"]));

    // `[app.*]` is trusted-only, and an untrusted config drops the table outright ("No apps are
    // configured"), so trust before launching or both launches fail before reaching the argv.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // No filler declared: sbx supplies one, so the caller's first argument lands on `$1`. The
    // expectation is written out in full rather than assembled from the input — a net that derives
    // its own answer agrees with a broken appender.
    let nofill = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "nofill", "--", "--flag-a", "value-b"],
    );
    let out = String::from_utf8_lossy(&nofill.stdout);
    let log = format!("{}{out}", String::from_utf8_lossy(&nofill.stderr));
    assert!(nofill.status.success(), "nofill launch failed: {log}");
    assert!(
        out.contains("ZERO=nofill COUNT=2 ARGS=[--flag-a value-b]"),
        "both arguments must reach the script, with the app name as `$0`: {log}"
    );

    // A profile that wrote its own `$0` keeps it: sbx must add nothing, or it would rename the
    // script out from under a profile that already said what it should be called.
    let ownfill = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "ownfill", "--", "--flag-a", "value-b"],
    );
    let out = String::from_utf8_lossy(&ownfill.stdout);
    let log = format!("{}{out}", String::from_utf8_lossy(&ownfill.stderr));
    assert!(ownfill.status.success(), "ownfill launch failed: {log}");
    assert!(
        out.contains("ZERO=chosen-zero COUNT=2 ARGS=[--flag-a value-b]"),
        "a profile's own `$0` must survive, with both arguments still intact: {log}"
    );
}

#[test]
fn a_cage_carries_the_zone_database_and_the_config_moves_its_clock() {
    // The zone end to end, through the real binary and two real cages.
    //
    // What makes this discriminating: a cage without the database has `date` print UTC as well, so
    // the default-path assertions are the *link* and the *database contents*, and the
    // configured-path assertion is a zone name nothing else in the system produces.
    let project = TmpDir::prefixed("r", "tz-proj");
    let data = TmpDir::prefixed("r", "tz-data");

    probe_or_skip!(
        "timezone e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // Nothing configured. The cage still resolves a zone: the link exists, names UTC, and the
    // database behind it is the whole IANA set rather than the one file the link needs.
    let plain = run_in(
        project.path(),
        data.path(),
        &[
            "sh",
            "-c",
            "printf 'LINK=%s ZONE=%s PARIS=%s TZDIR=%s\\n' \
             \"$(readlink /etc/localtime)\" \"$(date +%Z)\" \
             \"$(test -f /usr/share/zoneinfo/Europe/Paris && echo yes || echo no)\" \"$TZDIR\"",
        ],
    );
    let out = String::from_utf8_lossy(&plain.stdout);
    let log = format!("{}{out}", String::from_utf8_lossy(&plain.stderr));
    assert!(plain.status.success(), "default launch failed: {log}");
    assert!(
        out.contains("LINK=/usr/share/zoneinfo/UTC ZONE=UTC PARIS=yes TZDIR=/usr/share/zoneinfo\n"),
        "an unconfigured cage must resolve UTC through a real database: {log}"
    );

    // A project names a zone — and is left UNTRUSTED on purpose. `timezone` is a free field, so
    // this is the property the security postures beside it do not have; a launch that answered UTC
    // here would mean the field had been gated.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "timezone = \"Europe/Paris\"\n",
    )
    .unwrap();
    let zoned = run_in(
        project.path(),
        data.path(),
        &[
            "sh",
            "-c",
            "printf 'LINK=%s ZONE=%s\\n' \"$(readlink /etc/localtime)\" \"$(date +%Z)\"",
        ],
    );
    let out = String::from_utf8_lossy(&zoned.stdout);
    let log = format!("{}{out}", String::from_utf8_lossy(&zoned.stderr));
    assert!(zoned.status.success(), "configured launch failed: {log}");
    assert!(
        out.contains("LINK=/usr/share/zoneinfo/Europe/Paris ZONE=CET\n")
            || out.contains("LINK=/usr/share/zoneinfo/Europe/Paris ZONE=CEST\n"),
        "the link and the clock must both move, and agree: {log}"
    );

    // A zone the database does not carry: the launch stands, on the default zone, and says why.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "timezone = \"Europe/Nowhere\"\n",
    )
    .unwrap();
    let bogus = run_in(
        project.path(),
        data.path(),
        &["sh", "-c", "printf 'ZONE=%s\\n' \"$(date +%Z)\""],
    );
    let out = String::from_utf8_lossy(&bogus.stdout);
    let err = String::from_utf8_lossy(&bogus.stderr);
    assert!(bogus.status.success(), "the launch must stand: {err}{out}");
    assert!(out.contains("ZONE=UTC\n"), "{err}{out}");
    assert!(
        err.contains("Europe/Nowhere"),
        "the fallback must name the zone it could not find: {err}"
    );

    // The other way to name a zone: a `TZ` in the environment. The clock follows it; what this pins
    // is that the link does too, so an FHS resolver and `date` cannot answer differently. It also
    // outranks the field, because it is what `TZ` ends up reading.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "timezone = \"Europe/Paris\"\n",
    )
    .unwrap();
    let via_env = sbx()
        .args(["run", "--env", "TZ=Asia/Tokyo", "--"])
        .args([
            "sh",
            "-c",
            "printf 'LINK=%s ZONE=%s\\n' \"$(readlink /etc/localtime)\" \"$(date +%Z)\"",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    let out = String::from_utf8_lossy(&via_env.stdout);
    let log = format!("{}{out}", String::from_utf8_lossy(&via_env.stderr));
    assert!(via_env.status.success(), "the launch must stand: {log}");
    assert!(
        out.contains("LINK=/usr/share/zoneinfo/Asia/Tokyo ZONE=JST\n"),
        "a `TZ` in the environment must move the link with the clock: {log}"
    );
}

#[test]
fn a_network_allowlist_filters_egress_through_the_proxy() {
    // The Model-B egress path end to end through the real binary: a trusted
    // `network = "deny"` stands up the host filtering proxy on a bound socket, the
    // empty-netns cage reaches it *only* through the in-cage socat forwarder, the cage trusts
    // the proxy's injected per-session CA, and the allowlist decides each request. Teeth: an
    // allowed host's fetch returns the real content (the known nix-cache-info hash); a denied
    // host is refused with a 403 *at the proxy* (a real filename, so the fetch is actually
    // attempted — not a tool-side URL rejection). Because `sbx run` must supervise on this
    // path (it cannot exec-replace while the proxy thread outlives the cage), this also covers
    // exit-status propagation there. Skips (never fails) when the host cannot sandbox or the
    // cache is unreachable.
    let project = TmpDir::prefixed("r", "egress-proj");
    let data = TmpDir::prefixed("r", "egress-data");
    let state = TmpDir::prefixed("r", "egress-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture): a capable host runs `true` to
    // success; otherwise skip. This also seeds the project store, so a later egress failure is
    // a real fault rather than a cold cage.
    probe_or_skip!("egress e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping egress e2e: the binary cache is unreachable"
    );

    // trust the project so its allowlist posture is honored (a security field).
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // exit-status propagation on the supervised (allowlist) path
    let seven = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", "exit 7"],
    );
    assert_eq!(
        seven.status.code(),
        Some(7),
        "exit status not propagated on the supervised egress path: {}",
        String::from_utf8_lossy(&seven.stderr)
    );

    // ALLOWED: a real fetch through the proxy returns the known nix-cache-info content hash,
    // which proves the whole chain — forwarder bridged the empty netns, nix trusted the MITM
    // leaf via the injected CA, the proxy validated the upstream and relayed the bytes intact.
    let allowed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://cache.nixos.org/nix-cache-info",
        ],
    );
    assert!(
        allowed.status.success(),
        "allowed egress failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&allowed.stdout)
            .contains("15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c"),
        "allowed fetch did not return the expected nix-cache-info hash: {}",
        String::from_utf8_lossy(&allowed.stdout)
    );

    // DENIED (teeth): the same request shape to a non-allowlisted host is refused with a 403 at
    // the proxy. `example.com` is not in the allow list nor the built-in set.
    let denied = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://example.com/nix-cache-info",
        ],
    );
    assert!(
        !denied.status.success(),
        "denied egress unexpectedly succeeded: {}",
        String::from_utf8_lossy(&denied.stdout)
    );
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("HTTP error 403"),
        "denied egress must be refused with a 403 at the proxy: {}",
        String::from_utf8_lossy(&denied.stderr)
    );

    // STATS — the write↔read key agreement, end to end. The proxy recorded one outcome per request
    // into a session file keyed by the project's canonical path; `sbx net stats` run from the same
    // project reads it back. That it finds the rows proves the launch-side write key and the
    // read-side filter cannot drift (a mismatch would yield an empty, silently-wrong listing). The
    // allowed host shows an allow, the denied host a deny — the buckets the two requests exercised.
    let stats = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["net", "stats", "--json"],
    );
    assert!(
        stats.status.success(),
        "net stats failed: {}",
        String::from_utf8_lossy(&stats.stderr)
    );
    let v = common::json_of(&stats);
    let Some(rows) = v["stats"].as_array() else {
        panic!("`sbx net stats --json` printed no `stats` array:\n{v:#}");
    };
    let count = |host: &str, bucket: &str| -> u64 {
        rows.iter()
            .find(|r| r["host"] == host)
            .and_then(|r| r[bucket].as_u64())
            .unwrap_or(0)
    };
    assert!(
        count("cache.nixos.org", "allow") >= 1,
        "the allowed host must show an allow in the stats:\n{}",
        String::from_utf8_lossy(&stats.stdout)
    );
    assert!(
        count("example.com", "deny") >= 1,
        "the denied host must show a deny in the stats:\n{}",
        String::from_utf8_lossy(&stats.stdout)
    );
}

/// The script the cage runs for the `by` test: each request on its path, one line per case, from
/// bash alone (`/dev/tcp`, `coproc`), so no package is fetched. `$1`..`$4` are the ports A, B, U and
/// V; `$5` is the phase, `reserve` or `secret`, which picks the cases.
const BY_CASES: &str = r#"
A=$1 B=$2 U=$3 V=$4
req() {
  local label=$1 status= reason=none line
  if ! exec 3<>/dev/tcp/127.0.0.1/18043; then echo "$label: no-dev-tcp"; return; fi
  printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$2" "$3" >&3
  IFS= read -r -t 15 status <&3
  while IFS= read -r -t 15 line <&3; do
    line=${line%$'\r'}
    [[ -z $line ]] && break
    [[ ${line,,} == x-sbx-egress-reason:* ]] && reason=${line#*: }
  done
  exec 3<&- 3>&-
  echo "$label: ${status%$'\r'} reason=$reason"
}
listener() {
  local label=$1 line=
  if exec 3<>"/dev/tcp/127.0.0.1/$2"; then
    IFS= read -r -t 15 line <&3
    exec 3<&- 3>&-
  fi
  echo "$label: ${line%$'\r'}"
}
# The pinned socat on its standard streams, driven by this shell through a coprocess: the way ssh
# drives its `ProxyCommand`, holding both pipes and being the relay's parent.
stdio() {
  local line=
  coproc RELAY { exec "$socat" -t 5 - "PROXY:127.0.0.1:127.0.0.1:$2,proxyport=18043"; }
  IFS= read -r -t 15 line <&"${RELAY[0]}"
  kill "$RELAY_PID" 2>/dev/null
  wait "$RELAY_PID" 2>/dev/null
  echo "$1: ${line%$'\r'}"
}
if [[ $5 == reserve ]]; then
  req http-a "http://127.0.0.1:$A/" "127.0.0.1:$A"
  req http-b "http://127.0.0.1:$B/" "127.0.0.1:$B"
  listener listener-a "$A"
  listener listener-b "$B"
  socat=
  while read -r key value _; do
    [[ $key == ProxyCommand ]] && socat=$value
  done < /etc/ssh/ssh_config
  echo "socat: ${socat:-none}"
  stdio stdio-a "$A"
  stdio stdio-b "$B"
else
  req secret-git "https://127.0.0.1:$U/" "127.0.0.1:$U"
  req secret-bash "https://127.0.0.1:$V/" "127.0.0.1:$V"
fi
"#;

#[test]
fn a_destination_or_credential_held_for_named_programs_follows_the_real_caller() {
    // `[network.reserve]` and `[secret] by` through the real cage: the proxy hands the connection
    // to the supervisor, which walks the cage's `/proc` from the forwarder back to the program and
    // hashes it. The client is the cage's bash on every path, so `by = ["bash"]` names it and
    // `by = ["git"]` does not, and each pair of cases differs in that alone:
    //
    // - an absolute-form `http://` request through the forwarder (one relay);
    // - the in-cage listener of a `tcp://` rule, which is a relay in front of the forwarder;
    // - the pinned socat on its standard streams, driven by bash as ssh drives its `ProxyCommand`;
    // - an absolute-form `https://` request to a credential held under `by_other = "deny"`.
    //
    // Two launches, because each kind of declaration has to stand up the naming on its own: the
    // first declares reservations and no credential, the second credentials and no reservation.
    //
    // Offline: the upstream is a listener on the host's loopback, which an exact-address rule may
    // reach, and the credential's destination is a port nothing listens on, since a refusal for
    // the credential comes before the upstream is dialled. Skips when the host cannot sandbox.
    use std::io::{Read, Write};
    let project = TmpDir::prefixed("r", "by-proj");
    let data = TmpDir::prefixed("r", "by-data");
    let state = TmpDir::prefixed("r", "by-state");
    probe_or_skip!("by e2e", run_in(project.path(), data.path(), &["true"]));

    // A and B answer every connection with a response before reading it, so a refused case would
    // show it had leaked through; U and V are free, nothing listens on them.
    let serve = |listener: std::net::TcpListener| {
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nsbx-upstream",
                );
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = stream.read_to_end(&mut Vec::new());
            }
        })
    };
    let bind = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port();
    let (a, b) = (bind(), bind());
    let (pa, pb) = (port(&a), port(&b));
    let (pu, pv) = {
        let (u, v) = (bind(), bind());
        (port(&u), port(&v))
    };
    serve(a);
    serve(b);
    let ports = [pa, pb, pu, pv].map(|p| p.to_string());

    // Write `config`, trust it, and run the cases of `phase` under it: their output lines.
    let run_phase = |phase: &str, config: String| -> Option<(String, String)> {
        std::fs::write(project.path().join(".sbx.toml"), config).unwrap();
        let trusted = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            trusted.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
        let mut args = vec!["run", "--", "bash", "-c", BY_CASES, "by-cases"];
        args.extend(ports.iter().map(String::as_str));
        args.push(phase);
        let out = trusted_launch("by e2e", || {
            sbx_session_in(project.path(), data.path(), state.path())
                .env("SBX_TEST_BY_TOKEN", "sbx-by-test-token")
                .args(&args)
                .output()
                .expect("spawn sbx run")
        })?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let context = format!(
            "{stdout}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !stdout.contains("no-dev-tcp"),
            "the cage's bash cannot open /dev/tcp, so no case ran:\n{context}"
        );
        Some((stdout, context))
    };
    let case = |(stdout, context): &(String, String), label: &str| -> String {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{label}: ")))
            .unwrap_or_else(|| panic!("no `{label}` line:\n{context}"))
            .to_string()
    };

    // Reservations alone: nothing else asks for the programs to be named.
    let Some(reserve) = run_phase(
        "reserve",
        format!(
            "[network]\nmode = \"deny\"\n\
             allow = [\"tcp://127.0.0.1:22\", \"http://127.0.0.1:{pa}\", \"http://127.0.0.1:{pb}\"]\n\
             [network.reserve.\"tcp://127.0.0.1:{pa}\"]\nby = [\"bash\"]\n\
             [network.reserve.\"tcp://127.0.0.1:{pb}\"]\nby = [\"git\"]\n"
        ),
    ) else {
        return;
    };
    let context = &reserve.1;
    assert_eq!(
        case(&reserve, "http-a"),
        "HTTP/1.1 200 OK reason=none",
        "{context}"
    );
    assert_eq!(
        case(&reserve, "http-b"),
        "HTTP/1.1 403 Forbidden reason=by-mismatch",
        "{context}"
    );
    assert_eq!(case(&reserve, "listener-a"), "HTTP/1.1 200 OK", "{context}");
    assert_eq!(case(&reserve, "listener-b"), "", "{context}");
    assert_ne!(case(&reserve, "socat"), "none", "{context}");
    assert_eq!(case(&reserve, "stdio-a"), "HTTP/1.1 200 OK", "{context}");
    assert_eq!(case(&reserve, "stdio-b"), "", "{context}");

    // Credentials alone.
    let Some(secret) = run_phase(
        "secret",
        format!(
            "[network]\nmode = \"deny\"\nallow = [\"127.0.0.1:{pu}\", \"127.0.0.1:{pv}\"]\n\
             [secret.\"127.0.0.1:{pu}\"]\nfrom = \"env://SBX_TEST_BY_TOKEN\"\n\
             header = \"Authorization\"\ntype = \"bearer\"\nby = [\"git\"]\nby_other = \"deny\"\n\
             [secret.\"127.0.0.1:{pv}\"]\nfrom = \"env://SBX_TEST_BY_TOKEN\"\n\
             header = \"Authorization\"\ntype = \"bearer\"\nby = [\"bash\"]\nby_other = \"deny\"\n"
        ),
    ) else {
        return;
    };
    let context = &secret.1;
    let git = case(&secret, "secret-git");
    assert!(
        git.ends_with("reason=by-mismatch") && git.contains(" 403 "),
        "{context}"
    );
    let bash = case(&secret, "secret-bash");
    assert!(
        !bash.ends_with("reason=by-mismatch") && bash.contains(" 502 "),
        "the credential's own program passes the `by` gate and fails only at the upstream:\n{context}"
    );
}

/// A client that ignores the proxy variables is still judged by the proxy. The capture tap answers
/// its name, bends its connection, and hands it to the proxy as a `CONNECT`; the proxy, in a process
/// of its own, decides it like any other: an allowed host answers, a denied one is refused with the
/// proxy's 403. A host held for a named program is asked for that program and refused to another,
/// told apart by what the tap states of the connection it captured; neither exists, so the one that
/// is asked for fails at its name, after the reservation.
///
/// Skips (never fails) when the host cannot sandbox, the binary cache is unreachable, no `nft` is
/// there to install the redirect (a launch then wires no tap at all), or the kernel refuses the
/// redirect or its route. A tap that does not start in its cage fails it.
#[test]
fn a_client_that_ignores_the_proxy_variables_is_judged_by_the_proxy_through_the_tap() {
    let project = TmpDir::prefixed("r", "tap-proj");
    let data = TmpDir::prefixed("r", "tap-data");
    let state = TmpDir::prefixed("r", "tap-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         [network.reserve.\"mine.invalid\"]\nby = [\"curl\"]\n\
         [network.reserve.\"other.invalid\"]\nby = [\"git\"]\n",
    )
    .unwrap();
    probe_or_skip!("tap e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping tap e2e: the binary cache is unreachable"
    );
    if common::nft_on_path().is_none() {
        skip_incapable!("skipping tap e2e: no nft on PATH, so a launch wires no capture tap");
        return;
    }
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "sh",
            "-c",
            r#"unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
               code() { curl -s -o /dev/null -w '%{http_code} %header{x-sbx-egress-reason}' --max-time 20 "$1"; }
               printf 'allowed=%s\n' "$(code https://cache.nixos.org/nix-cache-info)"
               printf 'denied=%s\n' "$(code https://example.com/)"
               printf 'mine=%s\n' "$(code https://mine.invalid/)"
               printf 'other=%s\n' "$(code https://other.invalid/)"
               for f in /proc/$$/fd/*; do
                 l=$(readlink "$f")
                 printf 'fd=%s %s\n' "${f##*/}" "$l"
               done"#,
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The tap runs in a cage of its own: one that did not start or did not come up is a failure,
    // not a host that cannot capture, which says so in other words (the redirect or its route).
    for own in [
        "cannot start the capture tap",
        "the capture tap did not come up",
    ] {
        assert!(
            !stderr.contains(own),
            "the capture tap must stand up: {stderr}"
        );
    }
    if stderr.contains("transparent capture unavailable") {
        skip_incapable!(
            "skipping tap e2e: this host cannot capture ({})",
            stderr.trim()
        );
        return;
    }
    assert!(out.status.success(), "the launch must stand: {stderr}");
    assert!(
        stdout.contains("allowed=200 \n"),
        "an allowed host must answer through the tap: {stdout}{stderr}"
    );
    assert!(
        stdout.contains("denied=403 denied-default\n"),
        "a denied host must be refused by the proxy through the tap: {stdout}{stderr}"
    );
    assert!(
        stdout.contains("mine=502 dns-failure\n"),
        "a host held for the program that asks must be asked for through the tap: {stdout}{stderr}"
    );
    assert!(
        stdout.contains("other=403 by-mismatch\n"),
        "a host held for another program must be refused through the tap: {stdout}{stderr}"
    );
    // The agent's command holds no socket: the tap's end of the report channel went to the holder
    // and the tap alone, and the holder keeps it from the cage it becomes. Each descriptor it holds
    // is listed with what it opens, and one that reads as something else proves the listing read.
    let held: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("fd="))
        .collect();
    assert!(
        held.iter()
            .any(|l| l.split_once(' ').is_some_and(|(_, link)| !link.is_empty())),
        "the agent's command listed no descriptor it could read: {stdout}"
    );
    assert!(
        !held.iter().any(|l| l
            .split_once(' ')
            .is_some_and(|(_, link)| link.starts_with("socket:"))),
        "the agent's command holds a socket: {stdout}"
    );

    // The names the tap answered reach the session's counters down the report channel the launch
    // made and handed the tap. A link that dropped the channel would leave the tap reporting
    // nothing, by design, and every assertion above green; one counted name is the channel's whole
    // trip, from the proxy that made it to the tap and back.
    let stats = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["net", "stats", "--json"],
    );
    assert!(
        stats.status.success(),
        "net stats failed: {}",
        String::from_utf8_lossy(&stats.stderr)
    );
    let v = common::json_of(&stats);
    assert!(
        v["resolutions"].as_u64().unwrap_or(0) >= 1,
        "the names the tap answered must be counted down its report channel: {}",
        String::from_utf8_lossy(&stats.stdout)
    );
}

#[test]
fn a_designated_http2_host_is_man_in_the_middled_as_http2() {
    // The HTTP/2 (gRPC) MITM path end to end through the real binary. A trusted `deny` allowlist
    // designates `cache.nixos.org` as `http2`, so the proxy speaks HTTP/2 to it; an in-cage
    // `curl --http2` GET reports the negotiated version. Teeth on two properties:
    //   * TRANSPORT: `http_version = 2` can only happen because sbx advertised ALPN `h2` on the
    //     h2 branch — the default HTTP/1.1 MITM advertises no ALPN, so a regression that routed the
    //     designated host through the sync path would report `1.1` and fail this assertion.
    //   * VERDICT on the h2 path: `example.com` is also designated `http2` but is NOT allowed, so
    //     its stream is refused with a `403` by the same `explain` chokepoint the HTTP/1.1 path uses
    //     — proving the policy fires on h2, not just the transport. (It is refused before any
    //     upstream contact, so example.com's reachability does not matter.)
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "h2-proj");
    let data = TmpDir::prefixed("r", "h2-data");
    let state = TmpDir::prefixed("r", "h2-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         http2 = [\"cache.nixos.org\", \"example.com\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture): seeds the project store and skips a
    // cage-less host.
    probe_or_skip!("http2 e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping http2 e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // ALLOWED + h2: a real GET through the h2 MITM to the designated host. The base `curl` carries
    // nghttp2, `--http2` offers ALPN `h2`, and the proxy speaks it → `http_version = 2`, `200`.
    // Runs via `sbx_in` (with the test state dir) so the trust marker is honored — otherwise the
    // untrusted policy is dropped for the default one, whose built-in rules answer for this host,
    // and the assertion passes for the wrong reason.
    let allowed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "curl",
            "--http2",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "V=%{http_version} C=%{http_code}",
            "https://cache.nixos.org/nix-cache-info",
        ],
    );
    let out = String::from_utf8_lossy(&allowed.stdout);
    assert!(
        out.contains("V=2") && out.contains("C=200"),
        "the designated host must be MITM'd as HTTP/2 and return 200 (got {out:?}); stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    // DENIED on the h2 path (teeth): example.com is http2-designated but not allowed, so the h2
    // branch refuses its stream with a 403 — the verdict fires on h2, not just the transport.
    let denied = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "curl",
            "--http2",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "V=%{http_version} C=%{http_code}",
            "https://example.com/",
        ],
    );
    let dout = String::from_utf8_lossy(&denied.stdout);
    assert!(
        dout.contains("V=2") && dout.contains("C=403"),
        "a designated-but-unallowed h2 host must be refused with 403 on the h2 path (got {dout:?}); \
         stderr: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
}

#[test]
fn a_configured_secret_injects_and_tripwires_on_the_http2_path() {
    // Credential injection + the outbound tripwire + response redaction work on the HTTP/2 path, so
    // a configured `[secret]` does not fail-close h2 — it is handled exactly like the HTTP/1.1
    // path. Two teeth against `cache.nixos.org` (a designated h2 host with a secret):
    //   A. NOT fail-closed + the redaction relay delivers the body intact: a normal request is
    //      injected + forwarded and returns `200` with the real `nix-cache-info` body (`StoreDir`)
    //      — cache.nixos.org is an injection target, so this response streams through the *masking*
    //      relay, proving it does not corrupt an ordinary body. (A gate that fail-closed h2 under a
    //      secret would refuse this and fail the assertion.)
    //   B. The outbound tripwire fires: a request that itself carries the secret value verbatim (in
    //      a client header) is refused `outbound-secret` — a secret must not leave the cage,
    //      whatever the verdict.
    let project = TmpDir::prefixed("r", "h2-secret-proj");
    let data = TmpDir::prefixed("r", "h2-secret-data");
    let state = TmpDir::prefixed("r", "h2-secret-state");
    let secret = "s3cr3t-h2-inject-9q2z7w1k";
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         http2 = [\"cache.nixos.org\"]\n\n\
         [secret.\"cache.nixos.org\"]\nfrom = \"env://SBX_E2E_SECRET\"\n\
         header = \"X-Sbx-Test\"\ntype = \"raw\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "http2 secret e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping http2 secret e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // A. A normal request: injected + forwarded (not fail-closed), body delivered intact through the
    //    masking relay. The secret is set in sbx's env so the launch resolves it host-side.
    let a = sbx()
        .args([
            "run",
            "--",
            "curl",
            "--http2",
            "-sS",
            "-w",
            "\nC=%{http_code}",
            "https://cache.nixos.org/nix-cache-info",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SECRET", secret)
        .output()
        .expect("spawn sbx run");
    let aout = String::from_utf8_lossy(&a.stdout);
    assert!(
        aout.contains("C=200") && aout.contains("StoreDir"),
        "a secret-configured h2 request must be injected + forwarded (no fail-close) and its body \
         delivered intact through the masking relay (expected 200 + `StoreDir`); got:\n{aout}\n\
         stderr: {}",
        String::from_utf8_lossy(&a.stderr)
    );

    // B. A request that carries the secret value verbatim must be refused by the outbound tripwire.
    let b = sbx()
        .args([
            "run",
            "--",
            "curl",
            "--http2",
            "-sS",
            "-D",
            "-",
            "-o",
            "/dev/null",
            "-H",
            &format!("X-Leak: {secret}"),
            "https://cache.nixos.org/nix-cache-info",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SECRET", secret)
        .output()
        .expect("spawn sbx run");
    let bout = String::from_utf8_lossy(&b.stdout);
    assert!(
        bout.contains("outbound-secret"),
        "a request carrying the secret verbatim must be refused `outbound-secret` on the h2 path; \
         got:\n{bout}\nstderr: {}",
        String::from_utf8_lossy(&b.stderr)
    );
}

#[test]
fn a_secret_is_injected_masked_and_stripped_on_the_http2_grpc_path() {
    // Three behaviors, guarded through a real gRPC round-trip with grpcb.in (the tripwire e2e above
    // cannot cover these because cache.nixos.org does not echo the request):
    //   * INJECTION reaches the upstream: a host-scoped credential is injected host-side (never in
    //     the cage) and arrives at the server.
    //   * RESPONSE MASKING: a reflected secret is masked out of the response DATA.
    //   * STRIP-AND-REPLACE: the client also sends a DECOY `x-sbx-test` header; it must be dropped
    //     and only sbx's value forwarded, so the decoy must be absent from the echo.
    // `grpcbin.GRPCBin/HeadersUnary` echoes the request metadata into the response body, so a
    // masked `x-sbx-test` value (an equal-length `*` run) that is neither the real secret nor the
    // decoy proves injection-reached + masking + no-leak + strip in one shot. Skips (never fails)
    // when the host cannot sandbox, the cache is unreachable (grpcurl won't provision), or grpcb.in
    // is down.
    let project = TmpDir::prefixed("r", "h2-grpc-proj");
    let data = TmpDir::prefixed("r", "h2-grpc-data");
    let state = TmpDir::prefixed("r", "h2-grpc-state");
    let secret = "s3cr3t-grpc-inject-7w1k9q2z";
    let decoy = "DECOY-CLIENT-VALUE-must-be-stripped";
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ngrpcurl = \"nix:grpcurl\"\n\n\
         [network]\nmode = \"deny\"\nallow = [\"{POST} grpcb.in:443\"]\n\
         http2 = [\"grpcb.in:443\"]\n\n\
         [secret.\"grpcb.in:443\"]\nfrom = \"env://SBX_E2E_SECRET\"\n\
         header = \"x-sbx-test\"\ntype = \"raw\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "h2 grpc secret e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping h2 grpc secret e2e: the binary cache is unreachable"
    );
    need_reachable!(
        grpcb_in_reachable(),
        "skipping h2 grpc secret e2e: grpcb.in:443 is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx()
        .args([
            "run",
            "--",
            "grpcurl",
            "-H",
            &format!("x-sbx-test: {decoy}"),
            "grpcb.in:443",
            "grpcbin.GRPCBin/HeadersUnary",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SECRET", secret)
        .output()
        .expect("spawn sbx run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // Injection reached the upstream (the header is echoed) and its value is masked (a `*` run at
    // least as long as our 10-char floor — the real value is 27 chars, so this can only be masking).
    assert!(
        stdout.contains("x-sbx-test") && stdout.contains("**********"),
        "the injected header must reach the upstream and its echoed value be masked; got:\n{stdout}\n\
         stderr: {stderr}"
    );
    // No leak: the real secret value must never appear anywhere in the response.
    assert!(
        !stdout.contains(secret),
        "the secret value must never appear in the response:\n{stdout}"
    );
    // Strip-and-replace: the client's decoy value must have been dropped, not forwarded upstream.
    assert!(
        !stdout.contains(decoy),
        "strip-and-replace failed — the client's decoy header value reached the upstream:\n{stdout}"
    );
}

#[test]
fn net_learn_synthesizes_a_rule_for_a_refused_host_and_writes_it() {
    // `sbx app <name> --net-learn` end to end through the real binary: an app under a `deny`
    // allowlist runs a command that reaches a host it has no rule for; the proxy refuses it
    // (`denied-default`) and logs it; net-learn snapshots that log after the run, synthesizes the
    // allow rule that would admit the host, and (a) prints it under `--dry-run` and (b) writes it to
    // the project config on a real run — which the trust re-gate then re-trusts. Teeth: the refused
    // host (`example.com`) must appear as a `{*} https://…` rule the run never had, proving the whole
    // chain (empty-netns forwarder → MITM proxy → verdict logged → teardown snapshot → synthesis).
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "netlearn-proj");
    let data = TmpDir::prefixed("r", "netlearn-data");
    let state = TmpDir::prefixed("r", "netlearn-state");
    // Baseline `deny` allowlist (allow only the cache, so provisioning works); an inline app whose
    // command reaches a host the allowlist does not cover. `curl` is in the base toolset.
    let original_config = "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [app.probe]\ncmd = [\"curl\", \"-sS\", \"-m\", \"20\", \"-o\", \"/dev/null\", \
         \"-w\", \"C=%{http_code}\", \"https://example.com\"]\n";
    std::fs::write(project.path().join(".sbx.toml"), original_config).unwrap();

    // capability probe (also seeds the project store, so a later egress failure is a real fault
    // rather than a cold cage).
    probe_or_skip!(
        "net-learn e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping net-learn e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // DRY RUN: the refused request is synthesized into a rule at the level asked for, which is not
    // the default one, and only printed — nothing written.
    let dry = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe", "--net-learn=exact", "--dry-run"],
    );
    let dry_out = format!(
        "{}{}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        dry.status.success(),
        "net-learn --dry-run should succeed regardless of the agent's exit: {dry_out}"
    );
    assert!(
        dry_out.contains("C=403") && dry_out.contains("{GET} https://example.com/"),
        "net-learn --dry-run must synthesize the refused request's rule: {dry_out}"
    );
    // A dry run writes nothing: the config is byte-identical to what we wrote (the app's `cmd`
    // already names the host, so a substring check would be a false positive — compare the whole).
    let cfg_after_dry = std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap();
    assert_eq!(
        cfg_after_dry, original_config,
        "a dry run must not modify the config"
    );

    // REAL WRITE (local scope): the host's rule is persisted to the project config for app `probe`
    // and the project is re-trusted. The write path is `sbx net allow`'s, so this proves net-learn
    // wires into it correctly (the file gains the rule under the app's table).
    let write = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe", "--net-learn=domain", "--local"],
    );
    let write_out = format!(
        "{}{}",
        String::from_utf8_lossy(&write.stdout),
        String::from_utf8_lossy(&write.stderr)
    );
    assert!(
        write.status.success(),
        "net-learn write should succeed: {write_out}"
    );
    let cfg_after = std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap();
    assert_ne!(
        cfg_after, original_config,
        "the write must change the config: {cfg_after}"
    );
    // The rule lands in the app's own network table, and the one every app shares is left as it is.
    let config = project.path().join(".sbx.toml");
    let allow = |keys: &[&str]| common::table_at(&config, keys).remove("allow");
    assert_eq!(
        allow(&["app", "probe", "network"]),
        Some(vec!["{*} https://example.com"].into()),
        "{cfg_after}"
    );
    assert_eq!(
        allow(&["network"]),
        Some(vec!["cache.nixos.org"].into()),
        "{cfg_after}"
    );
    // And it serves at the next launch, which the trust left on the file before the write would
    // refuse: the request goes past the rules, whatever the host at the other end answers.
    let again = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe"],
    );
    let served = String::from_utf8_lossy(&again.stdout);
    let told = String::from_utf8_lossy(&again.stderr);
    // What curl prints for an answer that never came.
    if served.contains("C=000") {
        skip_unreachable!("skipping what a learned rule serves: {served}{told}");
        return;
    }
    assert!(
        again.status.success() && served.contains("C=") && !served.contains("C=403"),
        "the learned rule must let the next launch through: {served}{told}"
    );
}

#[test]
fn proc_learn_writes_the_programs_a_run_ran_and_the_posture_they_are_live_under() {
    // `sbx app <name> --proc-learn` end to end through the real binary, on the three shapes the
    // synthesis makes claims about that no unit test can reach through a real cage:
    //
    // - a program reached through `PATH` (`curl`), the ordinary case;
    // - the interpreter of a `#!` script. The app's command names no shell, so `sh` can only be in
    //   the learned set because the supervisor read the shebang and decided against what it named —
    //   an `execve` the kernel never reported separately;
    // - a target invoked by a **relative** path (`./probe.sh`), which the existence probe that
    //   filters a `PATH` walk's misses must not filter out with them.
    //
    // And one negative: the app declares `deny = ["git"]`, so `git` ran into a refusal it was meant
    // to. It must be reported and never turned into an allow, because deny wins in the matcher and
    // the rule would be inert beside it. The script then exits 3, as an agent failing on what it
    // has no rule for does: the run reached its command, so it still answers for its learning.
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "proclearn-proj");
    let data = TmpDir::prefixed("r", "proclearn-data");
    let state = TmpDir::prefixed("r", "proclearn-state");
    let original_config = "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [app.probe]\ncmd = [\"./probe.sh\"]\n\n\
         [app.probe.proc]\nmode = \"enforce\"\ndeny = [\"git\"]\n";
    std::fs::write(project.path().join(".sbx.toml"), original_config).unwrap();
    let script = project.path().join("probe.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\ncurl --version >/dev/null 2>&1 && echo CURL-RAN\n\
         git --version >/dev/null 2>&1 || echo GIT-REFUSED\nexit 3\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    probe_or_skip!(
        "proc-learn e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping proc-learn e2e: the binary cache is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // DRY RUN: the programs are synthesized into basename rules and only printed.
    let dry = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe", "--proc-learn", "--dry-run"],
    );
    let dry_out = format!(
        "{}{}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        dry.status.success(),
        "proc-learn --dry-run should succeed regardless of the agent's exit: {dry_out}"
    );
    for want in ["allow curl", "allow sh", "allow probe.sh"] {
        assert!(
            dry_out.contains(want),
            "proc-learn --dry-run must name `{want}`: {dry_out}"
        );
    }
    assert!(
        !dry_out.contains("allow git"),
        "a denied program must never be proposed as an allow: {dry_out}"
    );
    assert!(
        dry_out.contains("git") && dry_out.contains("deny"),
        "the denied program must be reported rather than dropped: {dry_out}"
    );
    let cfg_after_dry = std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap();
    assert_eq!(
        cfg_after_dry, original_config,
        "a dry run must not modify the config"
    );

    // REAL WRITE (local scope): the rules land under the app, together with the posture that makes
    // them live, and the project is re-trusted.
    let write = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "probe", "--proc-learn", "--local"],
    );
    let write_out = format!(
        "{}{}",
        String::from_utf8_lossy(&write.stdout),
        String::from_utf8_lossy(&write.stderr)
    );
    assert!(
        write.status.success(),
        "proc-learn write should succeed: {write_out}"
    );
    let cfg_after = std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap();
    assert!(
        cfg_after.contains("mode = \"ask\""),
        "the write must set the posture the learned rules are live under: {cfg_after}"
    );
    let mut rules = common::table_at(&project.path().join(".sbx.toml"), &["app", "probe", "proc"]);
    let learned = rules.remove("allow").and_then(|a| a.try_into().ok());
    let learned: std::collections::BTreeSet<String> = learned.expect("a list of programs");
    for want in ["curl", "sh", "probe.sh"] {
        assert!(
            learned.contains(want),
            "`{want}` must be among the learned rules: {cfg_after}"
        );
    }
    assert!(!learned.contains("git"), "{cfg_after}");
    assert_eq!(
        rules.remove("deny"),
        Some(vec!["git"].into()),
        "the hand-written deny must survive the posture change: {cfg_after}"
    );
    // The posture change is announced, not made quietly: it is what decides whether the next launch
    // runs an unnamed program or waits for a person.
    assert!(
        write_out.contains("ask") && write_out.contains("enforce"),
        "the write must say which posture it left and which it set: {write_out}"
    );
    // The rules serve at the next launch, which the trust left on the file before the write would
    // refuse: under `ask`, a program they missed would wait for an answer nobody gives.
    let mut again = sbx_session_in(project.path(), data.path(), state.path());
    again.args(["app", "run", "probe"]);
    let again = common::procs::output_within(&mut again, std::time::Duration::from_secs(120))
        .expect("the learned programs run without waiting for an answer");
    assert_eq!(
        (
            again.status.code(),
            &*String::from_utf8_lossy(&again.stdout)
        ),
        (Some(3), "CURL-RAN\nGIT-REFUSED\n"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
}

#[test]
fn a_net_learn_run_whose_cage_bubblewrap_refused_says_it_never_reached_its_command() {
    // A full launch under `--net-learn` alone, the case only bubblewrap's own report can tell:
    // bubblewrap refuses the cage's setup and ends 1, as a command that ran and failed would, and
    // with no exec record to read, the run must still not be reported as having learned nothing.
    //
    // sbx drops a bind whose source does not resolve before bubblewrap sees it, so nothing a
    // config can say makes bubblewrap itself refuse. The engine override does: it names a shell
    // stand-in that runs the real bubblewrap, and adds a bind with no source to the one call that
    // asks for a setup report, the learning cage's. The plain launch, the probes and the proxy's own
    // cage run the real bubblewrap untouched, and the refusal comes in bubblewrap's own words,
    // through sbx's whole launch chain. Skips (never fails) when the host cannot sandbox or the
    // cache is unreachable.
    let project = TmpDir::prefixed("r", "refused-proj");
    let data = TmpDir::prefixed("r", "refused-data");
    let state = TmpDir::prefixed("r", "refused-state");
    let engine = TmpDir::prefixed("r", "refused-engine");
    let config = "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [app.probe]\ncmd = [\"true\"]\n";
    std::fs::write(project.path().join(".sbx.toml"), config).unwrap();

    probe_or_skip!(
        "refused-setup net-learn e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping refused-setup net-learn e2e: the binary cache is unreachable"
    );
    let Some(stand_in) = bwrap_refusing_the_learning_cage(engine.path()) else {
        skip_incapable!(
            "skipping refused-setup net-learn e2e: no bwrap on PATH for the stand-in to run"
        );
        return;
    };
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let through_the_stand_in = |args: &[&str]| {
        sbx_session_in(project.path(), data.path(), state.path())
            .env("SBX_BWRAP_BIN", &stand_in)
            .args(args)
            .output()
            .expect("spawn sbx")
    };

    // The plain launch asks for no report, so the stand-in is the real bubblewrap for it.
    let plain = through_the_stand_in(&["app", "run", "probe"]);
    assert!(
        plain.status.success(),
        "the plain launch runs the real bubblewrap untouched: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let learn = through_the_stand_in(&["app", "run", "probe", "--net-learn", "--local"]);
    let learn_err = String::from_utf8_lossy(&learn.stderr);
    let learn_out = String::from_utf8_lossy(&learn.stdout);
    assert!(
        learn_err.contains("bwrap: Can't find source path /sbx-e2e-no-such-source"),
        "bubblewrap itself must refuse the learning cage's setup: {learn_err}"
    );
    assert_eq!(
        learn.status.code(),
        Some(1),
        "the run ends with bubblewrap's own 1, not the 0 of a run that learned nothing: {learn_err}"
    );
    assert!(
        learn_err.contains("never reached its command"),
        "the learning run must say it never got there: {learn_err}"
    );
    assert!(
        !learn_out.contains("no new") && !learn_out.contains("refused nothing"),
        "a cage never set up must not be reported as having learned nothing new: {learn_out}"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap(),
        config,
        "nothing is written for a run that learned nothing"
    );
}

/// A bubblewrap that takes no `--bind-fd` still launches, and the launch says what it does
/// otherwise: the `[bind]` sources go by path, and the project's mise pool is not shared with a
/// global app. The stand-in is the real bubblewrap with its help hidden, which is what the launch
/// reads the option from.
#[test]
fn a_bubblewrap_without_bind_fd_is_told_and_does_not_stop_a_launch() {
    let project = TmpDir::prefixed("r", "nofd-project");
    let data = TmpDir::prefixed("r", "nofd-data");
    let state = TmpDir::prefixed("r", "nofd-state");
    let engine = TmpDir::prefixed("r", "nofd-engine");
    let bound = TmpDir::prefixed("r", "nofd-bound");
    std::fs::write(bound.path().join("file"), "bound").unwrap();
    std::fs::write(
        project.path().join(".sbx.toml"),
        format!(
            "binds = [{:?}]\n[apps]\nread_project_pool = true\n[network]\nmode = \"none\"\n\
             [app.probe]\ncmd = [\"cat\", {:?}]\n",
            bound.path().display().to_string(),
            bound.path().join("file").display().to_string(),
        ),
    )
    .unwrap();

    probe_or_skip!(
        "bubblewrap without --bind-fd e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    let Some(real) = common::bwrap_on_path() else {
        skip_incapable!("skipping bubblewrap without --bind-fd e2e: no bwrap on PATH");
        return;
    };
    let stand_in = bwrap_stand_in(
        engine.path(),
        &format!(
            "[ \"$1\" = --help ] && exit 0\nexec {real} \"$@\"\n",
            real = common::sh(&real),
        ),
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    // The pool `sbx run` fills, which there is something to say about only once it exists.
    for tree in project_trees(data.path()) {
        std::fs::create_dir_all(tree.join("home/.local/share/mise/installs")).unwrap();
    }
    let probe = |bwrap: &Path| {
        let out = sbx_session_in(project.path(), data.path(), state.path())
            .env("SBX_BWRAP_BIN", bwrap)
            .args(["app", "run", "probe"])
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("bound"),
            "{stderr}"
        );
        stderr
    };
    let said = probe(&stand_in);
    for told in [
        "the `[bind]` sources are mounted by path",
        "`[apps] read_project_pool` has no effect",
    ] {
        assert_eq!(said.matches(told).count(), 1, "{told}: {said}");
    }
    if shares_from_a_held_descriptor(&real) {
        let said = probe(&real);
        assert!(!said.contains("has no `--bind-fd`"), "{said}");
    }
}

/// The bubblewrap a launch of these tests runs.
fn engine_bwrap() -> PathBuf {
    std::env::var_os("SBX_BWRAP_BIN").map_or_else(|| "bwrap".into(), PathBuf::from)
}

/// Whether this bubblewrap mounts from a descriptor it is handed, which its help names an option
/// for.
fn shares_from_a_held_descriptor(bwrap: &Path) -> bool {
    let help = Command::new(bwrap).arg("--help").output();
    help.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--ro-bind-fd"))
}

/// A bubblewrap stand-in, written in `dir`, that makes the real bubblewrap refuse the setup of the
/// one cage that asks for a setup report, the learning cage's, by adding a bind with no source to
/// that call. Every other call runs the real bubblewrap untouched. `None` when `PATH` holds no
/// bubblewrap for it to run.
fn bwrap_refusing_the_learning_cage(dir: &Path) -> Option<PathBuf> {
    let real = common::bwrap_on_path()?;
    Some(bwrap_stand_in(
        dir,
        &format!(
            "for a in \"$@\"; do\n  if [ \"$a\" = --json-status-fd ]; then\n    \
             exec {real} --ro-bind /sbx-e2e-no-such-source /sbx-e2e-mnt \"$@\"\n  fi\ndone\n\
             exec {real} \"$@\"\n",
            real = common::sh(&real),
        ),
    ))
}

/// A program named `bwrap` in `dir` that runs `script`, a body for `sh`.
fn bwrap_stand_in(dir: &Path, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let stand_in = dir.join("bwrap");
    std::fs::write(&stand_in, format!("#!/bin/sh\n{script}")).unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    stand_in
}

#[test]
fn a_word_quoted_for_sh_reaches_the_script_as_it_was() {
    // A blank, a quote of each kind and an expansion: the stand-in above quotes a path from `PATH`
    // into the script it writes, and any of these in it would otherwise split the word, end the
    // quote or be expanded.
    let word = "/a b/c'd/\"e\"/$f";
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("printf %s {}", common::sh_word(word)))
        .output()
        .expect("run /bin/sh");
    assert_eq!(String::from_utf8_lossy(&out.stdout), word);
}

#[test]
fn a_path_quoted_for_sh_keeps_its_bytes_that_are_not_utf8() {
    // A fixture root may hold such a byte, here beside a blank and a quote; a word that put the
    // replacement character in its place would name another path.
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let path = PathBuf::from(std::ffi::OsString::from_vec(b"/a\xffb/c'd \x80".to_vec()));
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("printf %s {}", common::sh(&path)))
        .output()
        .expect("run /bin/sh");
    assert_eq!(out.stdout, path.as_os_str().as_bytes());
}

/// Run `command` with a fresh terminal as its stdin, stdout and stderr, which is what makes a
/// launch interactive (`isatty(0)`), and drain the terminal until the command has exited and the
/// terminal has gone quiet, or `limit` passes. Returns the exit code, `None` for a signal or for a
/// command still running at the limit (killed then), and everything written, both streams together
/// as a terminal shows them.
///
/// The command's exit is what ends the drain, not the terminal's last copy closing: a process the
/// command left behind, or one another test spawned while a copy was open, may hold a copy longer.
fn on_a_terminal(mut command: Command, limit: std::time::Duration) -> (Option<i32>, String) {
    let mut pty = common::pty::Pty::open(None);
    let mut child = command
        .stdin(pty.stdio())
        .stdout(pty.stdio())
        .stderr(pty.stdio())
        .spawn()
        .expect("spawn sbx on a terminal");
    // The command keeps the three copies it was handed for as long as it lives: they go with it.
    drop(command);
    pty.release_slave();
    let master = pty.master();

    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut exited = None;
    let mut let_go = false;
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        let mut pfd = libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one `pollfd` this frame owns.
        if unsafe { libc::poll(&mut pfd, 1, 200) } > 0 {
            // SAFETY: a read into a buffer of the length given.
            let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                let_go = true;
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        } else if exited.is_some() {
            // Quiet once the command is gone: what it wrote is all in.
            break;
        } else {
            exited = child.try_wait().expect("poll sbx");
        }
    }
    drop(pty);
    // Every copy closed: the command has exited or is about to. Neither, and the limit passed.
    let ended = exited.is_some() || let_go;
    if !ended {
        let _ = child.kill();
    }
    // Once `try_wait` has seen the exit, `wait` hands back the same status.
    let status = child.wait().expect("reap sbx");
    (
        status.code().filter(|_| ended),
        String::from_utf8_lossy(&out).into_owned(),
    )
}

#[test]
fn a_net_learn_run_on_a_terminal_reads_bubblewraps_report_through_the_pty_supervisor() {
    // The interactive learning run: stdin is a terminal, so the launch goes through the pty
    // supervisor, which hands bubblewrap the report pipe across its own fork. Two runs of one app
    // whose command ends 3. Through the real bubblewrap, the report says the cage was set up, so
    // the run was refused nothing and ends 0: a report lost on the way would read as a refused
    // setup and end 3. Through the stand-in that refuses the learning cage's setup, the run says it
    // never reached its command and ends with bubblewrap's 1. Nothing is written either way.
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "ttylearn-proj");
    let data = TmpDir::prefixed("r", "ttylearn-data");
    let state = TmpDir::prefixed("r", "ttylearn-state");
    let engine = TmpDir::prefixed("r", "ttylearn-engine");
    let config = "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [app.probe]\ncmd = [\"sh\", \"-c\", \"exit 3\"]\n";
    std::fs::write(project.path().join(".sbx.toml"), config).unwrap();

    probe_or_skip!(
        "terminal net-learn e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping terminal net-learn e2e: the binary cache is unreachable"
    );
    let Some(stand_in) = bwrap_refusing_the_learning_cage(engine.path()) else {
        skip_incapable!(
            "skipping terminal net-learn e2e: no bwrap on PATH for the stand-in to run"
        );
        return;
    };
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let learn = ["app", "run", "probe", "--net-learn", "--local"];
    let limit = std::time::Duration::from_secs(300);

    let mut through_bwrap = sbx_session_in(project.path(), data.path(), state.path());
    through_bwrap.args(learn);
    let (code, text) = on_a_terminal(through_bwrap, limit);
    assert!(
        !text.contains("never reached"),
        "a cage bubblewrap set up reached its command, whatever the command ended with: {text}"
    );
    assert!(
        text.contains("no new"),
        "a run that was refused nothing says it learned nothing new: {text}"
    );
    assert_eq!(code, Some(0), "a run that learned nothing ends 0: {text}");

    let mut through_the_stand_in = sbx_session_in(project.path(), data.path(), state.path());
    through_the_stand_in
        .env("SBX_BWRAP_BIN", &stand_in)
        .args(learn);
    let (code, text) = on_a_terminal(through_the_stand_in, limit);
    assert!(
        text.contains("bwrap: Can't find source path /sbx-e2e-no-such-source"),
        "bubblewrap itself must refuse the learning cage's setup: {text}"
    );
    assert!(
        text.contains("never reached its command"),
        "the learning run must say it never got there: {text}"
    );
    assert!(
        !text.contains("no new"),
        "a cage never set up must not be reported as having learned nothing new: {text}"
    );
    assert_eq!(
        code,
        Some(1),
        "the run ends with bubblewrap's own 1, not the 0 of a run that learned nothing: {text}"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap(),
        config,
        "nothing is written for a run that learned nothing"
    );
}

#[test]
fn a_proc_learn_run_that_never_reached_its_command_keeps_the_launchs_code() {
    // The other side of the run above: a command the `PATH` walk finds nowhere is never reached.
    // Every candidate the walk tries is absolute, so each is probed and none is recorded, and the
    // exec record stays empty. Such a run must not be reported as one that was refused nothing and
    // exit 0: it says it never got there and ends with the code the same launch without the flag
    // ends with. Both go through the shim (`[proc] mode = "enforce"`), so the code is the same
    // failure either way. A relative `./x` would not do here: it is recorded as named, unprobed, so
    // it reads as reached. Skips (never fails) when the host cannot sandbox or the cache is
    // unreachable.
    let project = TmpDir::prefixed("r", "nolearn-proj");
    let data = TmpDir::prefixed("r", "nolearn-data");
    let state = TmpDir::prefixed("r", "nolearn-state");
    let config = "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [app.ghost]\ncmd = [\"sbx-e2e-not-on-any-path\"]\n\n\
         [app.ghost.proc]\nmode = \"enforce\"\n";
    std::fs::write(project.path().join(".sbx.toml"), config).unwrap();

    probe_or_skip!(
        "never-reached proc-learn e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping never-reached proc-learn e2e: the binary cache is unreachable"
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let plain = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "ghost"],
    );
    let learn = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "ghost", "--proc-learn", "--local"],
    );
    let learn_err = String::from_utf8_lossy(&learn.stderr);
    assert!(
        !plain.status.success(),
        "a command that is not there must fail the plain launch: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    assert_eq!(
        learn.status.code(),
        plain.status.code(),
        "the learning run must end with the plain launch's code: {learn_err}"
    );
    assert!(
        learn_err.contains("never reached its command"),
        "the learning run must say it never got there: {learn_err}"
    );
    let learn_out = String::from_utf8_lossy(&learn.stdout);
    assert!(
        !learn_out.contains("no new") && !learn_out.contains("refused nothing"),
        "a run that never started must not be reported as having learned nothing new: {learn_out}"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join(".sbx.toml")).unwrap(),
        config,
        "nothing is written for a run that learned nothing"
    );
}

/// Poll `127.0.0.1:<port>` from the host until a read returns a body containing `marker`, or time
/// out. Returns the matching body, or `None` on timeout (a refused connect, or the marker never
/// arriving). Used by the forward e2e to wait for the forwarder to bridge a connection to the
/// listening cage server — a partial/early read that lacks the marker keeps polling rather than
/// being accepted.
fn read_loopback_until(port: u16, marker: &str, deadline: std::time::Duration) -> Option<String> {
    use std::io::{Read, Write};
    let start = std::time::Instant::now();
    while start.elapsed() < deadline {
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            // The cage server writes its banner on connect (it does not require a request); send a
            // newline anyway in case it reads a line first, then read whatever comes back.
            let _ = s.write_all(b"\r\n");
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if buf.contains(marker) {
                return Some(buf);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    None
}

/// Pick a free host loopback TCP port by binding port 0 and reading back the assigned port, then
/// releasing it. Free when it is picked, not reserved: another process may bind it before the
/// launch does. The forward e2e keeps its cage server's log for that case, where the launch says it
/// cannot bind the host port and the failure quotes it.
fn free_loopback_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind an ephemeral port");
    l.local_addr().unwrap().port()
}

/// `ask` end to end through the real binary: a request no rule decides waits in the cage until the
/// host answers it, and the operator reads what they answer. Three requests go to one URL, two
/// `DELETE`s and a `GET`; the listing shows two decisions, each with its method, and answering the
/// `GET` leaves the `DELETE`s waiting for their own answer. A `POST` whose program gave up before it
/// was allowed is not sent, which the log tells.
///
/// Nothing leaves the host: every other answer is a refusal. Skips (never fails) when the host cannot
/// sandbox or the binary cache is unreachable.
#[test]
fn a_parked_request_waits_for_the_answer_given_to_its_own_method() {
    let project = TmpDir::prefixed("r", "ask-proj");
    let data = TmpDir::prefixed("r", "ask-data");
    let state = TmpDir::prefixed("r", "ask-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"ask\"\n",
    )
    .unwrap();
    probe_or_skip!("ask e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping ask e2e: the binary cache is unreachable"
    );
    let sbx_here = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    let trusted = sbx_here(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    if trusted_launch("ask e2e", || sbx_here(&["run", "--", "true"])).is_none() {
        return;
    }

    let answer = |name: &str| project.path().join(name);
    let said = std::fs::File::create(answer("stderr")).unwrap();
    // The agent's side: each code is written once its request was answered.
    let mut session = Reaped(
        sbx_session_in(project.path(), data.path(), state.path())
            .args(["run", "--", "sh", "-c"])
            .arg(
                "ask() { curl -s --http1.1 -o /dev/null -w '%{http_code}' -X \"$1\" \
                 https://asked.test/v1/item > \"$2.part\"; mv \"$2.part\" \"$2\"; }\n\
                 cd \"$1\" || exit 1\n\
                 { curl -s --http1.1 -m 10 -X POST https://asked.test/v1/item; echo $? > late.part; \
                 sleep 2; \
                 mv late.part late; } &\n\
                 ask GET read & ask DELETE first & ask DELETE second & wait",
            )
            .arg("sh")
            .arg(project.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(said)
            .spawn()
            .expect("spawn sbx run"),
    );
    let stderr = || std::fs::read_to_string(answer("stderr")).unwrap_or_default();
    // Ten seconds of it go to the program that gives up.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    // The listing once it holds `connections` parked requests, as `(method, count, id)` per line.
    let mut parked = |connections: u64| -> Vec<(String, u64, String)> {
        loop {
            let listed = sbx_here(&["net", "pending", "--json"]);
            let listed = common::json_of(&listed);
            let rows: Vec<_> = listed["pending"]
                .as_array()
                .expect("a list of requests")
                .iter()
                .map(|row| {
                    assert_eq!(row["host"], "asked.test", "{listed}");
                    assert_eq!(row["path"], "/v1/item", "{listed}");
                    (
                        row["method"].as_str().unwrap_or("none").to_string(),
                        row["count"].as_u64().unwrap(),
                        row["id"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            if rows.iter().map(|(_, count, _)| count).sum::<u64>() == connections {
                return rows;
            }
            assert!(
                session.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
                "{connections} requests never waited together: {listed}\n{}",
                stderr()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    let id_of = |rows: &[(String, u64, String)], method: &str, count: u64| {
        rows.iter()
            .find(|(verb, n, _)| verb == method && *n == count)
            .unwrap_or_else(|| panic!("no {count} waiting {method} in {rows:?}"))
            .2
            .clone()
    };
    let deny = |id: &str| {
        let out = sbx_here(&["net", "pending", "deny", id]);
        assert!(
            out.status.success(),
            "deny {id}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let rows = parked(4);
    // The end of what the program sent crosses the cage's forwarder on its way to the proxy, and
    // nothing here sees it arrive: the pause before this file appears is a margin for it.
    while !answer("late").exists() {
        assert!(std::time::Instant::now() < deadline, "{}", stderr());
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let gave_up = std::fs::read_to_string(answer("late")).unwrap();
    assert_eq!(gave_up.trim(), "28", "curl gives up on its own timeout");
    let id = id_of(&rows, "POST", 1);
    let out = sbx_here(&["net", "pending", "allow", &id]);
    assert!(
        out.status.success(),
        "allow {id}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    loop {
        let out = sbx_here(&["net", "logs"]);
        let log = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = log.lines().find(|line| line.contains("POST")) {
            assert!(line.contains("(asked-abandoned)"), "{log}");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{log}");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let rows = parked(3);
    assert_eq!(rows.len(), 2, "one line per method: {rows:?}");
    deny(&id_of(&rows, "GET", 1));
    let rows = parked(2);
    assert_eq!(rows.len(), 1, "the retry shares its line: {rows:?}");
    assert!(
        !answer("first").exists() && !answer("second").exists(),
        "a DELETE went ahead on the answer given to the GET"
    );
    deny(&id_of(&rows, "DELETE", 2));

    while session.0.try_wait().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "an answered request still holds the cage: {}",
            stderr()
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    for name in ["read", "first", "second"] {
        assert_eq!(
            std::fs::read_to_string(answer(name)).unwrap_or_default(),
            "403",
            "{name}: {}",
            stderr()
        );
    }
    assert!(
        stderr().contains("] DELETE asked.test:443/v1/item"),
        "the notice names the method: {}",
        stderr()
    );
    // With no desktop to tell, the notice above is the one line the request has.
    assert!(
        !stderr().contains("Waiting: asked.test:443"),
        "the terminal is told once: {}",
        stderr()
    );
}

/// A program no rule decides waits in the cage under `[proc] mode = "ask"`, and the person is told,
/// here on stderr since no desktop shows a notification. It runs once the host allows it, on one
/// answer although its name is looked up through a `PATH` whose first entries do not hold it. One
/// the host refuses is not run, and what asked for it is told so. An answer kept with `--session`
/// and `--save` is asked for no more, in that session nor in the launches to come.
///
/// Skips (never fails) when the host cannot sandbox or the binary cache is unreachable.
#[test]
fn a_parked_program_is_announced_and_runs_only_once_it_is_allowed() {
    let project = TmpDir::prefixed("r", "exec-ask-proj");
    let data = TmpDir::prefixed("r", "exec-ask-data");
    let state = TmpDir::prefixed("r", "exec-ask-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[proc]\nmode = \"ask\"\nallow = [\"sh\", \"bash\", \"env\", \"true\"]\n",
    )
    .unwrap();
    probe_or_skip!(
        "exec ask e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping exec ask e2e: the binary cache is unreachable"
    );
    let sbx_here = |args: &[&str]| sbx_in(project.path(), data.path(), state.path(), args);
    let trusted = sbx_here(&["trust", "--yes", ".sbx.toml"]);
    assert!(
        trusted.status.success(),
        "trust: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    if trusted_launch("exec ask e2e", || sbx_here(&["run", "--", "true"])).is_none() {
        return;
    }

    let file = |name: &str| project.path().join(name);
    let mut session = Reaped(
        sbx_session_in(project.path(), data.path(), state.path())
            // `env` looks the name up by running each candidate in turn, which a shell does not.
            .args(["run", "--", "sh", "-c"])
            .arg(
                "env basename /a/it-ran; env basename /a/unasked; env dirname /it-ran/a; \
                 echo \"refused: $?\"",
            )
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(file("stdout")).unwrap())
            .stderr(std::fs::File::create(file("stderr")).unwrap())
            .spawn()
            .expect("spawn sbx run"),
    );
    let read = |name: &str| std::fs::read_to_string(file(name)).unwrap_or_default();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    // The id `program` waits under, once it does.
    let mut waits = |program: &str| loop {
        let listed = common::json_of(&sbx_here(&["proc", "pending", "--json"]));
        if let Some(row) = listed["parked"].as_array().and_then(|rows| rows.first()) {
            assert!(row["path"].as_str().unwrap().ends_with(program), "{listed}");
            break row["id"].as_str().unwrap().to_string();
        }
        assert!(
            session.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
            "{program} never waited: {listed}\n{}",
            read("stderr")
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let answer = |verb: &str, id: &str, kept: &[&str]| {
        let answered = sbx_here(&[&["proc", "pending", verb, id], kept].concat());
        assert!(
            answered.status.success(),
            "{verb} {id}: {}",
            String::from_utf8_lossy(&answered.stderr)
        );
    };
    let id = waits("/basename");
    assert_eq!(read("stdout"), "", "it ran before it was allowed");
    answer("allow", &id, &["--session", "--save"]);
    let id = waits("/dirname");
    answer("deny", &id, &[]);
    while session.0.try_wait().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "a program that was answered still holds the cage: {}",
            read("stderr")
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // `env` says of a program it finds and may not run that it exits with 126.
    assert_eq!(
        read("stdout"),
        "it-ran\nunasked\nrefused: 126\n",
        "{}",
        read("stderr")
    );
    let said = read("stderr");
    let line = said
        .lines()
        .find(|line| line.contains("Waiting: "))
        .unwrap_or_else(|| panic!("nobody was told that a program waits: {said}"));
    assert!(
        line.contains("/basename: the program waits for your answer")
            && line.ends_with("answer it: sbx proc pending"),
        "{line}"
    );

    let mut later = sbx_session_in(project.path(), data.path(), state.path());
    later.args(["run", "--", "env", "basename", "/a/later"]);
    let limit = std::time::Duration::from_secs(60);
    let later = common::procs::output_within(&mut later, limit).expect("the saved rule decides it");
    assert_eq!(
        String::from_utf8_lossy(&later.stdout),
        "later\n",
        "{}",
        String::from_utf8_lossy(&later.stderr)
    );
}

/// A message as the ssh-agent protocol frames it: its length, then its body.
fn agent_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    frame
}

/// A stand-in for the host's ssh-agent, listening at `socket` for the rest of the process. It holds
/// `keys`, each a blob and its comment, lists them when asked, and answers every signature request
/// with `signed`. Returns every request it is sent other than a listing, in order: what a broker let
/// through.
fn stand_in_agent(
    socket: &Path,
    keys: &[(&[u8], &str)],
    signed: &[u8],
) -> std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> {
    use std::io::{Read as _, Write as _};
    let mut listing = vec![12];
    listing.extend((keys.len() as u32).to_be_bytes());
    for (blob, comment) in keys {
        listing.extend(agent_frame(blob));
        listing.extend(agent_frame(comment.as_bytes()));
    }
    let (listing, signed) = (agent_frame(&listing), agent_frame(signed));
    let reached = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = std::sync::Arc::clone(&reached);
    let listener = std::os::unix::net::UnixListener::bind(socket).expect("bind the agent socket");
    std::thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let mut length = [0; 4];
            while client.read_exact(&mut length).is_ok() {
                let mut body = vec![0; u32::from_be_bytes(length) as usize];
                if client.read_exact(&mut body).is_err() {
                    break;
                }
                let answer = match body.first() {
                    Some(11) => &listing,
                    _ => {
                        record.lock().unwrap().push(body);
                        &signed
                    }
                };
                if client.write_all(answer).is_err() {
                    break;
                }
            }
        }
    });
    reached
}

#[test]
fn an_ssh_agent_grant_reaches_the_cage_and_holds_there() {
    // `[ssh_agent] allow` end to end through the real binary: the host's agent holds two keys, the
    // grant names one, and a client inside the cage speaks the agent protocol to the socket its
    // `$SSH_AUTH_SOCK` names. It is listed the granted key alone, gets a signature with it, and is
    // refused one with the other key as well as the removal of every key. The host's agent is a
    // stand-in that records what reaches it, so a refusal is known to have been the broker's: the
    // granted signature is the only request that got through. The client is `socat`, carrying frames
    // this test wrote.
    //
    // Teeth: the same project before it is trusted has no agent in its cage at all.
    let data = TmpDir::prefixed("r", "agent-data");
    let state = TmpDir::prefixed("r", "agent-state");
    let host = TmpDir::prefixed("r", "agent-host");
    let proj = TmpDir::prefixed("r", "agent");

    let (granted, withheld) = (b"blob-of-the-granted-key", b"blob-of-the-other-key");
    let signature = b"\x0ea-signature";
    let socket = host.path().join("a.sock");
    let reached = stand_in_agent(
        &socket,
        &[(granted, "granted-key"), (withheld, "other-key")],
        signature,
    );

    let shared = host.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(
        proj.path().join(".sbx.toml"),
        format!(
            "network = \"none\"\nbinds = [{{ path = {:?}, mode = \"rw\" }}]\n\
             [ssh_agent]\nallow = [\"granted-key\"]\n\
             [packages]\nsocat = \"nix:socat\"\n",
            shared.to_str().unwrap()
        ),
    )
    .unwrap();
    let launch_with = |agent: &Path, args: &[&str]| {
        sbx_session_in(proj.path(), data.path(), state.path())
            .args(["run", "--"])
            .args(args)
            .env("SSH_AUTH_SOCK", agent)
            .output()
            .expect("spawn sbx run")
    };
    let launch = |args: &[&str]| launch_with(&socket, args);

    let untrusted = probe_or_skip!(
        "ssh-agent e2e",
        launch(&["sh", "-c", "printf %s \"${SSH_AUTH_SOCK-unset}\""])
    );
    assert_eq!(
        String::from_utf8_lossy(&untrusted.stdout),
        "unset",
        "a project nothing trusted was given an agent: {}",
        String::from_utf8_lossy(&untrusted.stderr)
    );
    need_reachable!(
        cache_reachable(),
        "skipping ssh-agent e2e: the binary cache is unreachable (socat closure unseeded)"
    );
    let trusted = sbx_in(
        proj.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "trust: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let sign = |blob: &[u8]| {
        let mut body = vec![13];
        body.extend(agent_frame(blob));
        body.extend(agent_frame(b"data to sign"));
        body.extend(0u32.to_be_bytes());
        body
    };
    let mut listed = vec![12];
    listed.extend(1u32.to_be_bytes());
    listed.extend(agent_frame(granted));
    listed.extend(agent_frame(b"granted-key"));
    let refusal = vec![5];
    let exchanges = [
        ("list", vec![11], listed),
        ("sign-granted", sign(granted), signature.to_vec()),
        ("sign-withheld", sign(withheld), refusal.clone()),
        ("remove-all", vec![19], refusal),
    ];
    for (name, request, _) in &exchanges {
        std::fs::write(
            proj.path().join(format!("{name}.request")),
            agent_frame(request),
        )
        .unwrap();
    }
    let client = "cd \"$1\" || exit 1\n\
                  for request in *.request; do\n\
                  socat -t 10 - \"UNIX-CONNECT:$SSH_AUTH_SOCK\" \
                  < \"$request\" > \"${request%.request}.reply\" || exit 1\n\
                  done\n";
    let Some(out) = trusted_launch("ssh-agent e2e", || {
        launch(&["sh", "-c", client, "sh", proj.path().to_str().unwrap()])
    }) else {
        return;
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the cage may sign with granted-key (1 other key withheld)"),
        "the launch did not state the grant: {stderr}"
    );
    for (name, _, expected) in &exchanges {
        let reply = std::fs::read(proj.path().join(format!("{name}.reply")))
            .unwrap_or_else(|e| panic!("no reply to {name} ({e}): {stderr}"));
        assert_eq!(
            reply,
            agent_frame(expected),
            "the cage's answer to {name}: {stderr}"
        );
    }
    assert_eq!(
        *reached.lock().unwrap(),
        [sign(granted)],
        "the host's agent is asked for the granted signature and nothing else"
    );

    // The same agent by a link where a cage writes, which a session could have put there: in the
    // project, and in a directory of the host's the project binds read-write.
    for dir in [proj.path(), shared.as_path()] {
        let link = dir.join("agent.sock");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        let linked = launch_with(&link, &["sh", "-c", "printf %s \"${SSH_AUTH_SOCK-unset}\""]);
        let stderr = String::from_utf8_lossy(&linked.stderr);
        let told = String::from_utf8_lossy(&linked.stdout);
        assert_eq!(told, "unset", "{}: {stderr}", dir.display());
        assert!(
            stderr.contains("agent.sock` is a symlink where a cage writes"),
            "{}: {stderr}",
            dir.display()
        );
    }
}

#[test]
fn a_forward_bridges_a_host_loopback_port_into_the_cage() {
    // The inbound loopback-forward path end to end through the real binary: a trusted
    // `network = "none"` cage with `forward = [<port>]` starts a service on its own loopback, and a
    // host process reaches it only because sbx bound the host port and the in-cage socat bridged it
    // over the shared Unix socket. Teeth: with `forward` declared the host gets the cage server's
    // marker; a second project running the SAME server, listening, but with NO `forward` refuses the
    // host's connection — nothing binds the host port — so the forwarder is provably the bridge, not
    // some ambient route. The in-cage server is `socat` (already in the base closure; declared
    // `nix:socat` to put it on PATH), serving a fixed one-line banner on connect. Skips (never
    // fails) when the host cannot sandbox or the cache is unreachable.
    use std::time::{Duration, Instant};

    let port = free_loopback_port();
    let marker = "SBX-FORWARD-OK";
    let data = TmpDir::prefixed("r", "ingr-data");
    let state = TmpDir::prefixed("r", "ingr-state");

    // The cage server, run in the project directory it is handed as `$1`: `socat` serving the
    // banner file on each connection (`fork` handles the several connections), then a connection of
    // the cage's own to that listener, and only once one is accepted a `forward-ready` file in the
    // project. That file is what the host waits on: it says the server listens on the cage's
    // loopback whatever the host can reach, so the half without `forward` cannot pass on a server
    // that never came up. Both files are named relative to the project, which keeps every path out
    // of the script.
    let server = format!(
        "cd \"$1\" || exit 1\n\
         socat TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr SYSTEM:'cat banner.txt' &\n\
         until socat -u OPEN:/dev/null TCP:127.0.0.1:{port} 2>/dev/null; do sleep 0.1; done\n\
         touch forward-ready\n\
         wait\n"
    );

    // One project per half, in one data dir, both trusted so the security fields (`network`,
    // `forward`) are honored, and both launched once before anything is timed: the untrusted
    // capability probe drops `[packages]`, and each project seeds its own store, so without this a
    // half's first launch would provision inside the window the host waits in. `false` when the
    // test is skipped.
    let prepare = |proj: &Path, forward: bool| -> bool {
        let forward = if forward {
            format!("forward = [{port}]\n")
        } else {
            String::new()
        };
        std::fs::write(
            proj.join(".sbx.toml"),
            format!("network = \"none\"\n{forward}[packages]\nsocat = \"nix:socat\"\n"),
        )
        .unwrap();
        std::fs::write(
            proj.join("banner.txt"),
            format!("HTTP/1.0 200 OK\r\n\r\n{marker}\r\n"),
        )
        .unwrap();
        let trusted = sbx_in(
            proj,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            trusted.status.success(),
            "trust: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
        trusted_launch("forward e2e", || {
            sbx_in(
                proj,
                data.path(),
                state.path(),
                &["run", "--", "socat", "-V"],
            )
        })
        .is_some()
    };

    // Run the cage server in `proj` and wait for its witness. The server's stderr is kept beside
    // the project, so a forwarder that could not bind the port, or a server that never came up,
    // says why. A server with no witness within the budget is a failure: the project was launched
    // warm, so nothing is left to provision.
    let serve = |proj: &Path| -> (Reaped, PathBuf) {
        let log = proj.join("server.log");
        let child = Reaped(
            sbx_session_in(proj, data.path(), state.path())
                .args(["run", "--", "sh", "-c", &server, "sh"])
                .arg(proj)
                .stdout(std::process::Stdio::null())
                .stderr(std::fs::File::create(&log).expect("create the server log"))
                .spawn()
                .expect("spawn the cage server"),
        );
        let ready = proj.join("forward-ready");
        let by = Instant::now() + Duration::from_secs(60);
        while !ready.exists() && Instant::now() < by {
            std::thread::sleep(Duration::from_millis(100));
        }
        if !ready.exists() {
            drop(child);
            panic!(
                "the cage server never said it was listening:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
        }
        (child, log)
    };

    let proj_a = TmpDir::prefixed("r", "ingr-a");
    let proj_b = TmpDir::prefixed("r", "ingr-b");
    std::fs::write(proj_a.path().join(".sbx.toml"), "network = \"none\"\n").unwrap();
    probe_or_skip!("forward e2e", run_in(proj_a.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping forward e2e: the binary cache is unreachable (socat closure unseeded)"
    );
    if !prepare(proj_a.path(), true) || !prepare(proj_b.path(), false) {
        return;
    }

    // With `forward`: the host reaches the cage server through the forwarder.
    let (server_a, log) = serve(proj_a.path());
    let body = read_loopback_until(port, marker, Duration::from_secs(20));
    drop(server_a);
    assert!(
        body.is_some(),
        "the host must reach the listening cage server through the forwarder; the server said:\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );

    // Without `forward`: the same server, listening in the second project, leaves the host port
    // with nothing behind it, so the connection is refused rather than merely unanswered. That
    // also fails on a forwarder of the first project that outlived its launch.
    let (server_b, log) = serve(proj_b.path());
    let mut answered = None;
    for _ in 0..20 {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            other => {
                answered = Some(format!("{other:?}"));
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(server_b);
    assert!(
        answered.is_none(),
        "without `forward` the host port must refuse a connection, but it gave {answered:?}; the \
         server said:\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
}

#[test]
fn a_cleartext_http_rule_forwards_plaintext_egress_through_the_proxy() {
    // The `http://` (inspected-cleartext) scheme end to end through the real binary: under a trusted
    // `network = "deny"` allowlist naming `http://cache.nixos.org`, an in-cage `curl http://…` sends
    // an ABSOLUTE-form request (no CONNECT) to the forwarder → the host proxy's cleartext handler, and
    // the allowlist decides it. Teeth: a request the `http://` rule permits passes the filter (no
    // `denied-*` refusal — the opt-in cleartext rule opened it), while a host with no `http://` rule
    // is refused with `403 denied-default` *at the proxy*, whose body names the `http://`-scheme
    // suggestion. This exercises the seam a proxy unit test cannot — the `method != CONNECT`
    // absolute-form entry point through the real launch. Skips (never fails) when the host cannot
    // sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "clear-proj");
    let data = TmpDir::prefixed("r", "clear-data");
    let state = TmpDir::prefixed("r", "clear-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"http://cache.nixos.org\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture): a capable host runs `true`; otherwise
    // skip. Also seeds the project store so a later egress failure is a real fault, not a cold
    // cage.
    probe_or_skip!(
        "cleartext egress e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping cleartext egress e2e: the binary cache is unreachable"
    );

    // trust the project so its allowlist posture (a security field) is honored.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // ALLOWED: the `http://cache.nixos.org` rule opts this cleartext request *through the filter*. curl
    // sends the absolute-form request to the proxy, which routes it to the cleartext handler and
    // forwards it over plain TCP:80. What this asserts is precisely the entry-point property this e2e
    // exists to prove: the `http://` rule permitted the absolute-form request (no `denied-*` refusal),
    // versus the denied host below. It deliberately does NOT assert the upstream bytes round-tripped —
    // a `502 upstream-unreachable` would also carry a status line and no `denied-` reason; the
    // origin-form round-trip is proven conclusively by the `proxy` unit test against a loopback
    // upstream. Here the load-bearing new seam is `method != CONNECT` → `handle_cleartext` → the
    // verdict, which only the real binary exercises.
    let allowed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "curl",
            "-sS",
            "-i",
            "http://cache.nixos.org/nix-cache-info",
        ],
    );
    let allowed_out = format!(
        "{}{}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(
        allowed.status.success() && allowed_out.contains("HTTP/"),
        "an allowed cleartext fetch must get a response, not a dropped connection: {allowed_out}"
    );
    assert!(
        !allowed_out.contains("X-Sbx-Egress-Reason: denied"),
        "the http:// rule must open the cleartext request past the filter (no proxy deny): {allowed_out}"
    );

    // DENIED (teeth): a host with no `http://` rule is refused at the proxy with `403 denied-default`,
    // and the suggestion names the http:// scheme (a bare `sbx net allow host` adds an https rule that
    // still would not open the clear). curl exits 0 (it received the proxy's 403 as the response).
    let denied = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "curl", "-sS", "-i", "http://example.com/"],
    );
    let denied_out = format!(
        "{}{}",
        String::from_utf8_lossy(&denied.stdout),
        String::from_utf8_lossy(&denied.stderr)
    );
    assert!(
        denied_out.contains("403") && denied_out.contains("X-Sbx-Egress-Reason: denied-default"),
        "an unallowed cleartext host must be refused with 403 denied-default at the proxy: {denied_out}"
    );
    assert!(
        denied_out.contains("sbx net allow http://example.com"),
        "the cleartext deny-default body must suggest the http:// scheme: {denied_out}"
    );
}

#[test]
fn sbx_net_logs_reads_a_running_sessions_live_egress() {
    // The live egress log end to end through the real binary: a background `sbx run` under a
    // trusted allowlist makes one allowed and one denied egress attempt, then sleeps; while it is
    // alive, `sbx net logs` (run from another process) reads its per-request events over the
    // control socket. Teeth: the allowed host shows an `allow` and the denied host a `deny`, each
    // carrying the request's method and path — and, under `--with-status`, the allowed fetch's
    // upstream `200` — proving the proxy's push, the status amend, the ring, the socket wire, and the
    // reader compose. Because the log is live-only (it dies with the session), the session
    // MUST be alive during the read — hence the background child. Skips (never fails) when the host
    // cannot sandbox or the cache is unreachable.
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "logs-proj");
    let data = TmpDir::prefixed("r", "logs-data");
    let state = TmpDir::prefixed("r", "logs-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the project store, so the background run starts warm).
    probe_or_skip!(
        "net logs e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping net logs e2e: the binary cache is unreachable"
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    // The trusted path, launched once before anything is timed: the probe above ran untrusted,
    // under the default posture and not the project's own.
    if trusted_launch("net logs e2e", || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    })
    .is_none()
    {
        return;
    }

    // A background session: one allowed fetch (logged `allow`), one denied fetch (logged `deny`),
    // then a sleep long enough to read its live log. The denied fetch fails; `sh` continues.
    // The session's stderr is kept rather than dropped: this launch does the provisioning and
    // starts the proxy, so when the log stays empty its refusal is the only thing that says why.
    let session_log = state.path().join("session-stderr.log");
    let child = Reaped(
        sbx_session_in(project.path(), data.path(), state.path())
            .args([
                "run",
                "--",
                "sh",
                "-c",
                "nix-prefetch-url --type sha256 https://cache.nixos.org/nix-cache-info; \
                 nix-prefetch-url --type sha256 https://example.com/nix-cache-info; \
                 sleep 300",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::create(&session_log).expect("create the session stderr log"),
            ))
            .spawn()
            .expect("spawn the background sbx run"),
    );

    // Poll the live log until both decisions have been recorded AND the allowed request's upstream
    // status has been amended in (or a generous deadline). The reader globs the one control socket in
    // this isolated data dir, so no `--app` scope is needed. Reading with `--with-status` also
    // exercises the status column through the binary.
    let host_verdict = |rows: &[serde_json::Value], host: &str, verdict: &str| {
        rows.iter()
            .any(|r| r["host"] == host && r["verdict"] == verdict)
    };
    // The budget starts at spawn. The project's trusted path was launched once before it, so what
    // is left inside the window is the background session's own start and then two real fetches
    // through the MITM, not the provisioning a fresh store needs. The loop breaks as soon as it
    // sees what it is waiting for, so only a broken run pays the budget, and its size is headroom
    // for a machine running several such sessions at once. The session's own `sleep` must outlive
    // it, or the log — which is live-only — would be gone before the deadline expires.
    let deadline = Instant::now() + Duration::from_secs(240);
    // Deferred init: the loop assigns `last` on its first iteration, before either break — so it is
    // always set by the post-loop read, with no dead initial store.
    let mut last;
    let (mut saw_allow, mut saw_deny, mut saw_status) = (false, false, false);
    loop {
        let out = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["net", "logs", "--with-status", "--json"],
        );
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&last)
            && let Some(rows) = v["logs"].as_array()
        {
            saw_allow = host_verdict(rows, "cache.nixos.org", "allow");
            saw_deny = host_verdict(rows, "example.com", "deny");
            if saw_allow && saw_deny {
                // Teeth on the record shape: the allowed event carries its method + path, and —
                // the status peek, flowing proxy→ring→reader — the upstream `200` from
                // nix-cache-info (amended in once the response returns, ~ms after the allow push).
                let allow = rows
                    .iter()
                    .find(|r| r["host"] == "cache.nixos.org" && r["verdict"] == "allow")
                    .unwrap();
                assert_eq!(allow["method"], "GET", "the allow event carries the method");
                assert_eq!(
                    allow["path"], "/nix-cache-info",
                    "the allow event carries the (query-dropped) path"
                );
                saw_status = allow["status"] == 200;
                if saw_status {
                    break;
                }
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    // The human render also surfaces the live session (exercises `render_logs` through the binary).
    let human = sbx_in(project.path(), data.path(), state.path(), &["net", "logs"]);
    let human_out = String::from_utf8_lossy(&human.stdout);

    // Tear the background session down before asserting, so a failure never leaks a live cage.
    drop(child);

    let said = std::fs::read_to_string(&session_log).unwrap_or_default();
    assert!(
        saw_allow && saw_deny,
        "the live log must show the allowed host's allow and the denied host's deny:\n{last}\nthe session said:\n{said}"
    );
    assert!(
        saw_status,
        "`--with-status` must surface the allowed fetch's upstream 200:\n{last}\nthe session said:\n{said}"
    );
    assert!(
        human_out.contains("egress log:") && human_out.contains("cache.nixos.org"),
        "the human `sbx net logs` must render the live session's events:\n{human_out}"
    );
}

#[test]
fn sbx_net_logs_follow_streams_a_running_sessions_egress() {
    // The `--follow` live tail end to end: while a background session under a trusted allowlist makes
    // an allowed and a denied egress, a separate `sbx net logs --follow --json` child streams its
    // events (NDJSON, one object per line). A reader thread accumulates the child's stdout; the test
    // polls it until the allow and the deny both appear (or a deadline), proving the poll loop's seed
    // + per-session cursor + append. Skips (never fails) when the host cannot sandbox or the cache is
    // unreachable.
    use std::io::BufRead as _;
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "logsf-proj");
    let data = TmpDir::prefixed("r", "logsf-data");
    let state = TmpDir::prefixed("r", "logsf-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    probe_or_skip!(
        "net logs --follow e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping net logs --follow e2e: the binary cache is unreachable"
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    // The trusted path, launched once before anything is timed: the probe above ran untrusted,
    // under the default posture and not the project's own.
    if trusted_launch("net logs --follow e2e", || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    })
    .is_none()
    {
        return;
    }

    // The background session: one allowed and one denied egress, then a sleep long enough to tail.
    let session_log = state.path().join("session-stderr.log");
    let session = sbx_session_in(project.path(), data.path(), state.path())
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "nix-prefetch-url --type sha256 https://cache.nixos.org/nix-cache-info; \
             nix-prefetch-url --type sha256 https://example.com/nix-cache-info; \
             sleep 300",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(&session_log).expect("create the session stderr log"),
        ))
        .spawn()
        .expect("spawn the background sbx run");
    let session = Reaped(session);

    // The follower may start before the session is registered: it reads the registry again on
    // every poll, and a session it first meets there is read from the start of its ring.
    // The follower streams new events as NDJSON over a pipe; a thread accumulates them so the test
    // can watch the stream grow.
    let mut follower = sbx_session_in(project.path(), data.path(), state.path())
        .args(["net", "logs", "--follow", "--interval", "1", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sbx net logs --follow");
    let captured = Arc::new(Mutex::new(String::new()));
    let reader = {
        let sink = captured.clone();
        let stdout = follower.stdout.take().expect("piped stdout");
        std::thread::spawn(move || {
            let mut r = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match r.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => sink.lock().unwrap().push_str(&line),
                }
            }
        })
    };
    // Guarded only now: taking its piped stdout above needs the `Child` itself.
    let follower = Reaped(follower);

    let line_has = |buf: &str, host: &str, verdict: &str| {
        buf.lines().any(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .map(|v| v["host"] == host && v["verdict"] == verdict)
                .unwrap_or(false)
        })
    };
    // Poll the accumulating stream until both decisions appear, or a generous deadline — stopping as
    // soon as they do keeps the test fast without a fragile fixed sleep.
    // The budget starts at spawn. The project's trusted path was launched once before it, so what
    // is left inside the window is the background session's own start and then two real fetches
    // through the MITM, not the provisioning a fresh store needs. The loop breaks as soon as it
    // sees what it is waiting for, so only a broken run pays the budget, and its size is headroom
    // for a machine running several such sessions at once. The session's own `sleep` must outlive
    // it, or the log — which is live-only — would be gone before the deadline expires.
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        {
            let buf = captured.lock().unwrap();
            if line_has(&buf, "cache.nixos.org", "allow") && line_has(&buf, "example.com", "deny") {
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    // Tear both down before asserting, so a failure never leaks a live cage. Dropping the follower
    // closes the pipe, which ends the reader thread.
    drop(follower);
    let _ = reader.join();
    drop(session);

    let out = captured.lock().unwrap().clone();
    let said = std::fs::read_to_string(&session_log).unwrap_or_default();
    assert!(
        line_has(&out, "cache.nixos.org", "allow"),
        "the --follow stream must show the allowed host's allow:\n{out}\nthe session said:\n{said}"
    );
    assert!(
        line_has(&out, "example.com", "deny"),
        "the --follow stream must show the denied host's deny:\n{out}\nthe session said:\n{said}"
    );
}

#[test]
fn a_tcp_rule_splices_a_raw_stream_through_the_cage() {
    // The L4 (`tcp://`) raw-splice path end to end through the real binary — the headline proof. A
    // trusted `network = "deny"` with a `tcp://` rule lets an in-cage client (curl tunnelling
    // via HTTP CONNECT to the in-cage forwarder) reach a host-side **plain-HTTP** upstream through
    // the empty-netns → forwarder → host proxy → splice chain. Teeth: the upstream speaks plain HTTP,
    // not TLS, so the exchange can only complete if the proxy *spliced* the bytes uninspected — had
    // it taken the inspected L7 path (no `tcp://` rule), it would expect a TLS ClientHello and the
    // plain-HTTP request would fail the handshake. The `tcp://127.0.0.1` rule also exercises the
    // IP-literal CONNECT splice (no SNI). `curl` is in the curated base toolset, so it is always in
    // the cage. The CONNECT target `127.0.0.1` is resolved/connected by the host proxy in the *host*
    // netns (where loopback is the upstream), never by the empty-netns cage. Skips (never fails) when
    // the host cannot sandbox.
    let project = TmpDir::prefixed("r", "tcp-splice-proj");
    let data = TmpDir::prefixed("r", "tcp-splice-data");
    let state = TmpDir::prefixed("r", "tcp-splice-state");

    // A host-side minimal plain-HTTP upstream on loopback — the splice's destination. Detached: it
    // answers each connection with a fixed body and closes; the process exit reaps it. The splice
    // holds a raw tunnel with no idle bound, so a relay that stops short would leave this read and
    // the in-cage client waiting on each other for good: the read is bounded, and the client too.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in upstream.incoming() {
            let Ok(mut sock) = conn else { break };
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                // Read the request head up to the blank line (loop, so a fragmented head is fully
                // consumed before replying), then reply and close. A head that never completes is
                // a relay that lost bytes, and the connection closes unanswered: a reply would let
                // the exchange round-trip on it.
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nRAW-L4-OK",
                    );
                }
            });
        }
    });

    std::fs::write(
        project.path().join(".sbx.toml"),
        format!("[network]\nmode = \"deny\"\nallow = [\"tcp://127.0.0.1:{port}\"]\n"),
    )
    .unwrap();

    // capability probe (untrusted → the default posture): seeds the project store too, so a
    // later splice failure is a real fault rather than a cold cage.
    probe_or_skip!(
        "tcp splice e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The in-cage client: tunnel a plain-HTTP request through the proxy's HTTP CONNECT (18043 is the
    // in-cage forwarder) to the plain upstream. `--proxytunnel` forces CONNECT even for an http://
    // target; `--noproxy ''` overrides sbx's `no_proxy` (which lists 127.0.0.1) so the loopback
    // target is sent *through* the proxy rather than bypassing it.
    let cmd = format!(
        "curl -sS --max-time 60 --proxytunnel --noproxy '' -x 127.0.0.1:18043 \
         http://127.0.0.1:{port}/"
    );
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", &cmd],
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("RAW-L4-OK"),
        "the plain-HTTP exchange did not round-trip through the tcp:// splice — stdout: {:?}, stderr: {:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_network_allow_mode_serves_filtered_egress_through_the_proxy() {
    // The allow-by-default (denylist) mode through the real launch. A trusted `network = "allow"`
    // stands up the same Model-B filtering proxy as the allowlist e2e (empty netns + in-cage
    // forwarder + injected CA), with the verdict flipped so an unmatched host is allowed. This is a
    // WIRING smoke: it proves the allow-mode policy parses, resolves, the proxy serves under it,
    // the MITM terminates a real fetch, a deny carve-out still produces a 403 at the proxy, and the
    // supervised exit propagates. The ISOLATING verdict teeth — an unlisted host passing the
    // verdict under allow-by-default while deny-by-default blocks it — are the deterministic proxy
    // unit tests, because a loopback test upstream cannot stand in for an unlisted *public* host.
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "allowmode-proj");
    let data = TmpDir::prefixed("r", "allowmode-data");
    let state = TmpDir::prefixed("r", "allowmode-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"allow\"\ndeny = [\"example.com/nix-cache-info\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture, allow-mode dropped): seeds the store too,
    // so a later egress failure is a real fault rather than a cold cage.
    probe_or_skip!(
        "allow-mode egress e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping allow-mode egress e2e: the binary cache is unreachable"
    );

    // trust the project so its allow-mode posture is honored (a security field).
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // exit-status propagation on the supervised (filtered) path
    let seven = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", "exit 7"],
    );
    assert_eq!(
        seven.status.code(),
        Some(7),
        "exit status not propagated on the supervised allow-mode path: {}",
        String::from_utf8_lossy(&seven.stderr)
    );

    // ALLOWED: a real fetch serves through the allow-mode proxy and returns the known
    // nix-cache-info content hash — the forwarder bridged the empty netns, nix trusted the MITM
    // leaf, and the bytes relayed intact under the new mode.
    let allowed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://cache.nixos.org/nix-cache-info",
        ],
    );
    assert!(
        allowed.status.success(),
        "allowed egress failed under allow mode: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&allowed.stdout)
            .contains("15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c"),
        "allowed fetch did not return the expected nix-cache-info hash: {}",
        String::from_utf8_lossy(&allowed.stdout)
    );

    // DENIED: the deny carve-out still wins under allow-by-default. The 403 is the proxy's verdict
    // (the deny rule matched the path), so it does not depend on `example.com` being reachable.
    let denied = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://example.com/nix-cache-info",
        ],
    );
    assert!(
        !denied.status.success(),
        "a deny carve-out unexpectedly succeeded under allow mode: {}",
        String::from_utf8_lossy(&denied.stdout)
    );
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("HTTP error 403"),
        "the deny carve-out must be refused with a 403 at the proxy: {}",
        String::from_utf8_lossy(&denied.stderr)
    );
}

#[test]
fn a_gui_wayland_launch_composes_with_a_network_allowlist() {
    // The real desktop-agent posture: `gui = "wayland"` AND `network = "deny"` open at once, each
    // stacking its own binds and env into one cage. The display socket (a local Unix socket, bound
    // read-only), the fonts (seeded + a generated config), and the egress machinery (the bound
    // proxy socket + the injected CA + the empty netns) must coexist — neither hole displaces the
    // other. The display and the allowlist each have a test of their own; the *composition* is what
    // this asserts, so the teeth are co-located in a SINGLE `sbx run`:
    //
    //   - `wayland-info` enumerates the compositor  ⇒ the display socket connects *inside the empty
    //     netns* (it has no network route, so a successful connect can only be the bound Unix socket);
    //   - a denied host is refused with `403`        ⇒ the allowlist is actually enforcing (not a
    //     `shared` posture leaking through) *with the display hole also open*;
    //   - an allowed host returns the known hash     ⇒ egress works through the proxy, gui open;
    //   - `fc-list` lists the seeded emoji face      ⇒ the font layer is intact, gui open.
    //
    // The compose tooth is the denied-`403` AND the `wl_compositor` enumeration in the *same* run:
    // split across two launches they would only prove each hole on its own, not coexistence. Skips
    // (never fails) when the host cannot sandbox, has no compositor, or the cache is unreachable
    // (the tools and fonts are provisioned host-side on the first launch).
    let project = TmpDir::prefixed("r", "gui-net-proj");
    let data = TmpDir::prefixed("r", "gui-net-data");
    let state = TmpDir::prefixed("r", "gui-net-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "gui = \"wayland\"\n\
         [network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         [packages]\nwayland-utils = \"nix:wayland-utils\"\nfontconfig = \"nix:fontconfig\"\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "gui+net e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    if wayland_socket().is_none() {
        skip_incapable!("skipping gui+net e2e: no Wayland compositor on the host");
        return;
    }
    need_reachable!(
        cache_reachable(),
        "skipping gui+net e2e: the binary cache is unreachable"
    );

    // `gui`, `network`, and `[packages]` are all trusted-only, so trust the project first.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // One cage, all four facets. Each emits a distinct marker on success; the test asserts every
    // marker is present, so the four holes are proven to function *together*. No `set -e`: the
    // denied fetch is meant to fail, and a missing facet must surface as a missing marker (caught
    // below) rather than aborting the script early.
    let script = "\
        wayland-info 2>&1 | grep -q wl_compositor && echo COMPOSE-WL\n\
        fc-list | grep -q noto-fonts-color-emoji && echo COMPOSE-FONT\n\
        nix-prefetch-url --type sha256 https://cache.nixos.org/nix-cache-info 2>/dev/null \
            | grep -q 15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c && echo COMPOSE-ALLOW\n\
        nix-prefetch-url --type sha256 https://example.com/nix-cache-info 2>&1 \
            | grep -q 403 && echo COMPOSE-DENY\n";
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", script],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let log = format!("{}{stdout}", String::from_utf8_lossy(&out.stderr));

    // The display hole, inside the empty netns the allowlist imposes.
    assert!(
        stdout.contains("COMPOSE-WL"),
        "wayland-info did not enumerate the compositor with the allowlist also open: {log}"
    );
    // The font layer, with the allowlist also open. Keyed on the emoji face, which only the hole
    // supplies — fontconfig's compiled-in default font path would satisfy a DejaVu-family check
    // even in a cage whose configuration never took effect.
    assert!(
        stdout.contains("COMPOSE-FONT"),
        "fc-list did not list the hole's seeded font set with the allowlist also open: {log}"
    );
    // Egress works through the proxy, with the display hole also open.
    assert!(
        stdout.contains("COMPOSE-ALLOW"),
        "the allowed fetch did not return the known hash with the display hole also open: {log}"
    );
    // The allowlist still has teeth, with the display hole also open — the other half of the
    // composition tooth.
    assert!(
        stdout.contains("COMPOSE-DENY"),
        "a denied host was not refused with a 403 with the display hole also open: {log}"
    );
}

#[test]
fn a_shared_network_launch_trusts_sbx_own_cacert() {
    // On the host's network, which the global config asks for here, no proxy stands between the
    // cage and the host it reaches. The cage does not bind the host's `/etc/ssl`: sbx provisions
    // its own cacert and names it through the CA-bundle variables, so HTTPS is hermetic — it works
    // on a host that carries no certificates of its own. Teeth, both in one test so success proves
    // causation: an HTTPS fetch returns the known nix-cache-info hash (the name resolved, TLS
    // verified against sbx's bundle), and the *same* fetch with the CA file forced empty FAILS — so
    // the fetch succeeds *because of* the configured trust anchor, not some ambient cert path.
    // Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "cacert-proj");
    let data = TmpDir::prefixed("r", "cacert-data");
    let (state, config) = (TmpDir::new("r"), TmpDir::new("r"));
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[network]\nmode = \"shared\"\n",
    )
    .unwrap();
    let in_cage = |script: &str| {
        let roots = [data.path(), state.path(), config.path()];
        sh_with_roots(project.path(), roots, script, &[])
    };

    // capability probe; also seeds the project store so a later TLS failure is a real fault.
    probe_or_skip!("cacert e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping cacert e2e: the binary cache is unreachable"
    );

    // No proxy is named, and what is trusted is the one bundle sbx puts where the variables say.
    let given = in_cage(
        "echo \"proxy:$https_proxy$HTTPS_PROXY\"; echo \"$NIX_SSL_CERT_FILE $SSL_CERT_FILE\"; \
         ls -A /etc/ssl/certs",
    );
    assert_eq!(
        String::from_utf8_lossy(&given.stdout),
        "proxy:\n\
         /etc/ssl/certs/ca-bundle.crt /etc/ssl/certs/ca-bundle.crt\n\
         ca-bundle.crt\nca-certificates.crt\n",
        "{}",
        String::from_utf8_lossy(&given.stderr)
    );

    // HTTPS works, trusting sbx's hermetic bundle (the host's /etc/ssl is not bound).
    let fetched = in_cage("nix-prefetch-url --type sha256 https://cache.nixos.org/nix-cache-info");
    assert!(
        fetched.status.success(),
        "hermetic HTTPS fetch failed: {}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        String::from_utf8_lossy(&fetched.stdout)
            .contains("15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c"),
        "fetch did not return the expected nix-cache-info hash: {}",
        String::from_utf8_lossy(&fetched.stdout)
    );

    // teeth: the configured CA is load-bearing — with the cert vars pointed at an empty file
    // the same fetch fails, so the success above is sbx's bundle at work, not an ambient path.
    let no_ca = in_cage(
        "NIX_SSL_CERT_FILE=/dev/null SSL_CERT_FILE=/dev/null \
         nix-prefetch-url --type sha256 https://cache.nixos.org/nix-cache-info",
    );
    assert!(
        !no_ca.status.success(),
        "fetch with an empty CA file unexpectedly succeeded — TLS trust is not coming from \
         sbx's bundle: {}",
        String::from_utf8_lossy(&no_ca.stdout)
    );
}

#[test]
fn the_curated_base_tools_run_in_the_cage() {
    // The curated CLI toolset is reachable by name and actually executes in the cage — so the
    // PATH wiring and the one-channel glibc are right, not merely that the binaries were
    // realised. One launch probes each tool; `set -e` fails on the first missing or broken one.
    // No network: the tools are seeded into the project store. Skips when the host cannot
    // sandbox.
    let project = TmpDir::prefixed("r", "tools-proj");
    let data = TmpDir::prefixed("r", "tools-data");

    probe_or_skip!(
        "curated-tools e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let out = run_in(
        project.path(),
        data.path(),
        &[
            "sh",
            "-c",
            "set -e; \
             curl --version >/dev/null; \
             git --version >/dev/null; \
             grep --version >/dev/null; \
             rg --version >/dev/null; \
             sed --version >/dev/null; \
             awk --version >/dev/null; \
             find --version >/dev/null; \
             fd --version >/dev/null; \
             jq --version >/dev/null; \
             yq --version >/dev/null; \
             less --version >/dev/null; \
             which ls >/dev/null; \
             echo ALL_TOOLS_OK",
        ],
    );
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("ALL_TOOLS_OK"),
        "a curated base tool is missing or broken in the cage: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_usr_bin_env_shebang_resolves_in_the_cage() {
    // The synthetic `/usr/bin/env` lets an interpreted upstream tool run. A script whose shebang
    // is `#!/usr/bin/env node` is executed by its own path, so the kernel reads the shebang and
    // execs `/usr/bin/env node <script>`. With no host `/usr`, that only resolves because the cage
    // synthesises `/usr/bin/env` as a symlink to coreutils' `env`, which finds `node` (declared
    // `nix:nodejs`, trusted-only) on PATH. Teeth: a bare `node <script>` would prove node works but
    // not the shebang path; running the script by its own path proves the `/usr/bin/env` facade
    // specifically. Skips (never fails) when the host cannot sandbox or the cache is unreachable
    // (node is fetched on the first launch).
    let project = TmpDir::prefixed("r", "env-proj");
    let data = TmpDir::prefixed("r", "env-data");
    let state = TmpDir::prefixed("r", "env-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\nnodejs = \"nix:nodejs\"\n",
    )
    .unwrap();
    // an executable script whose shebang routes through `/usr/bin/env`
    let script = project.path().join("hello.js");
    std::fs::write(
        &script,
        "#!/usr/bin/env node\nconsole.log(\"ENV-SHEBANG-OK\", process.version)\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "usr-bin-env e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping usr-bin-env e2e: the network is unreachable"
    );

    // `[packages]` is trusted-only, so trust the project before the node toolchain provisions.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // run the script by its own absolute path, so the shebang (not an explicit `node`) drives
    // execution — the path through `/usr/bin/env`.
    let out = sbx_session_in(project.path(), data.path(), state.path())
        .args(["run", "--"])
        .arg(&script)
        .output()
        .expect("spawn sbx");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("ENV-SHEBANG-OK"),
        "a `#!/usr/bin/env node` shebang did not resolve in the cage: {log}"
    );
}

#[test]
fn a_tarball_resolve_command_runs_in_a_hermetic_cage_and_its_output_is_validated() {
    // The `tarball:resolve` auto-upgrade form runs the profile's resolve command in a HERMETIC bwrap
    // cage (sbx's own base tools, sbx's store + CA bundle, shared network), captures the URL it prints,
    // and validates it before any fetch. This proves that mechanism end-to-end through the real `sbx
    // run` WITHOUT the heavy Electron build: the command prints a deliberately INVALID URL, so the
    // launch must fail with that exact token named: the command ran, and its stdout was captured and
    // validated. That it runs in a cage, under the mandatory filters, is held by the unit tests of
    // `sandbox::resolve`: this command would print the same outside one. Teeth: the printed token
    // appears AND the validation rejection appears. Skips (never fails) when the host cannot sandbox
    // or the cache is unreachable (the base userland is fetched on first launch).
    let project = TmpDir::prefixed("r", "resolve-proj");
    let data = TmpDir::prefixed("r", "resolve-data");
    let state = TmpDir::prefixed("r", "resolve-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ndemo = \"tarball:resolve\"\n\n\
         [tarball.demo]\nresolve = [\"sh\", \"-c\", \"printf RESOLVE-RAN-not-a-tarball\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "tarball-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping tarball-resolve e2e: the network is unreachable"
    );

    // `[packages]` (and the resolve command) is trusted-only, so trust the project first.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // The resolved "URL" is not a valid tarball, so the launch fails — and its error names the exact
    // token the command printed, proving the hermetic cage ran the command and captured its stdout.
    assert!(
        !out.status.success(),
        "an invalid resolved URL must fail the launch:\n{log}"
    );
    assert!(
        log.contains("RESOLVE-RAN-not-a-tarball"),
        "the resolved token must appear (the cage ran the command + captured its stdout):\n{log}"
    );
    assert!(
        log.contains("not a valid `.tar.gz`"),
        "the resolved URL must be rejected by validation before any fetch:\n{log}"
    );
}

#[test]
fn a_deb_resolve_command_runs_in_a_hermetic_cage_and_its_output_is_validated() {
    // The `deb:resolve` auto-upgrade form is the `deb:` twin of `tarball:resolve`: it runs the
    // profile's resolve command in the SAME hermetic bwrap cage, captures the URL it prints, and
    // validates it as a `.deb` before any fetch. Proven end-to-end through the real `sbx run` WITHOUT
    // the heavy Electron build: the command prints a deliberately INVALID URL, so the launch must fail
    // naming that exact token: the command ran, and its stdout was captured and validated (that it
    // runs in a cage is held by the unit tests of `sandbox::resolve`). Teeth: the printed token
    // appears AND the `.deb` validation rejection appears. Skips (never fails) when the host cannot
    // sandbox or the cache is unreachable (the base userland is fetched on first launch).
    let project = TmpDir::prefixed("r", "deb-resolve-proj");
    let data = TmpDir::prefixed("r", "deb-resolve-data");
    let state = TmpDir::prefixed("r", "deb-resolve-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ndemo = \"deb:resolve\"\n\n\
         [deb.demo]\nresolve = [\"sh\", \"-c\", \"printf RESOLVE-RAN-not-a-deb\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "deb-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping deb-resolve e2e: the network is unreachable"
    );

    // `[packages]` (and the resolve command) is trusted-only, so trust the project first.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // The resolved "URL" is not a valid `.deb`, so the launch fails — and its error names the exact
    // token the command printed, proving the hermetic cage ran the command and captured its stdout.
    assert!(
        !out.status.success(),
        "an invalid resolved URL must fail the launch:\n{log}"
    );
    assert!(
        log.contains("RESOLVE-RAN-not-a-deb"),
        "the resolved token must appear (the cage ran the command + captured its stdout):\n{log}"
    );
    assert!(
        log.contains("not a valid `.deb`"),
        "the resolved URL must be rejected by validation before any fetch:\n{log}"
    );
}

#[test]
fn the_deb_roll_runs_a_deb_resolve_command_through_the_upgrade_cage() {
    // The `deb:` roll is the whole point of `deb:resolve` (the `apps-must-be-upgradable` rule): it
    // must build its OWN resolver cage (`sandbox::resolve::UpgradeCage`, a code path
    // DISTINCT from the launch-time provisioning above) and re-run the command. The provisioning e2e
    // does not exercise that path, so this one drives `sbx upgrade` directly. A `deb:resolve` that
    // `printf`s an INVALID URL makes the upgrade FAIL, naming the token in the roll summary's
    // `re-resolve failed` line: the roll ran the command and validated its stdout. Network-light:
    // validation rejects before any `.deb` prefetch; only the base userland seed (already paid by the
    // probe) costs. Skips when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "deb-up-proj");
    let data = TmpDir::prefixed("r", "deb-up-data");
    let state = TmpDir::prefixed("r", "deb-up-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ndemo = \"deb:resolve\"\n\n\
         [deb.demo]\nresolve = [\"sh\", \"-c\", \"printf RESOLVE-RAN-not-a-deb\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the base store the upgrade cage needs); skip if unsandboxable.
    probe_or_skip!(
        "deb-upgrade-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping deb-upgrade-resolve e2e: the network is unreachable"
    );

    // `deb:resolve` is trusted-only, so trust the project before the upgrade will run its command.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(project.path(), data.path(), state.path(), &["upgrade"]);
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // The invalid resolved URL makes the roll fail (a Failed outcome → non-zero exit), and the summary
    // names the exact token the command printed — proving the UPGRADE cage ran the command (not the
    // launch path, whose failure reads `cannot provision …`, not `re-resolve failed`).
    assert!(
        !out.status.success(),
        "an invalid resolved URL must fail the roll:\n{log}"
    );
    assert!(
        log.contains("re-resolve failed"),
        "the failure must come from the upgrade roll summary, not the launch path:\n{log}"
    );
    assert!(
        log.contains("RESOLVE-RAN-not-a-deb") && log.contains("not a valid `.deb`"),
        "the roll must name the token the command printed and reject it as a non-`.deb` URL:\n{log}"
    );
}

#[test]
fn an_appimage_resolve_command_runs_in_a_hermetic_cage_and_its_output_is_validated() {
    // The `appimage:resolve` auto-upgrade form is the `appimage:` twin of `tarball:resolve`/
    // `deb:resolve`: it runs the profile's resolve command in the SAME hermetic bwrap cage, captures
    // the URL it prints, and validates it as an `.AppImage` before any fetch. Proven end-to-end
    // through the real `sbx run` WITHOUT the heavy Electron build: the command prints a deliberately
    // INVALID URL, so the launch must fail naming that exact token: the command ran, and its stdout
    // was captured and validated (that it runs in a cage is held by the unit tests of
    // `sandbox::resolve`). Teeth: the printed token appears AND the `.AppImage` validation rejection
    // appears. Skips (never fails) when the host cannot sandbox or the cache is unreachable.
    let project = TmpDir::prefixed("r", "ai-resolve-proj");
    let data = TmpDir::prefixed("r", "ai-resolve-data");
    let state = TmpDir::prefixed("r", "ai-resolve-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ndemo = \"appimage:resolve\"\n\n\
         [appimage.demo]\nresolve = [\"sh\", \"-c\", \"printf RESOLVE-RAN-not-an-appimage\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "appimage-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping appimage-resolve e2e: the network is unreachable"
    );

    // `[packages]` (and the resolve command) is trusted-only, so trust the project first.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !out.status.success(),
        "an invalid resolved URL must fail the launch:\n{log}"
    );
    assert!(
        log.contains("RESOLVE-RAN-not-an-appimage"),
        "the resolved token must appear (the cage ran the command + captured its stdout):\n{log}"
    );
    assert!(
        log.contains("not a valid `.AppImage`"),
        "the resolved URL must be rejected by validation before any fetch:\n{log}"
    );
}

#[test]
fn the_appimage_roll_runs_an_appimage_resolve_command_through_the_upgrade_cage() {
    // The `appimage:` twin of `the_deb_roll_runs_a_deb_resolve_command_through_the_upgrade_cage`:
    // the `appimage:` roll must build its OWN resolver cage (`sandbox::resolve::UpgradeCage`,
    // distinct code from the launch-time provisioning) and re-run the command. An
    // `appimage:resolve` that `printf`s an INVALID URL makes the upgrade FAIL, naming the token in the
    // roll summary's `re-resolve failed` line. Network-light: validation rejects before any prefetch.
    let project = TmpDir::prefixed("r", "ai-up-proj");
    let data = TmpDir::prefixed("r", "ai-up-data");
    let state = TmpDir::prefixed("r", "ai-up-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\ndemo = \"appimage:resolve\"\n\n\
         [appimage.demo]\nresolve = [\"sh\", \"-c\", \"printf RESOLVE-RAN-not-an-appimage\"]\n",
    )
    .unwrap();

    // capability probe (also seeds the base store the upgrade cage needs); skip if unsandboxable.
    probe_or_skip!(
        "appimage-upgrade-resolve e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping appimage-upgrade-resolve e2e: the network is unreachable"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(project.path(), data.path(), state.path(), &["upgrade"]);
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !out.status.success(),
        "an invalid resolved URL must fail the roll:\n{log}"
    );
    assert!(
        log.contains("re-resolve failed"),
        "the failure must come from the upgrade roll summary, not the launch path:\n{log}"
    );
    assert!(
        log.contains("RESOLVE-RAN-not-an-appimage") && log.contains("not a valid `.AppImage`"),
        "the roll must name the token and reject it as a non-`.AppImage` URL:\n{log}"
    );
}

#[test]
fn a_synthetic_xdg_open_surfaces_the_url_and_exits_zero() {
    // A tool that auto-opens a browser/file calls `xdg-open <arg>`; the hermetic cage has no
    // display, browser, or file manager, so without a stub the call fails with "xdg-open not
    // found" and aborts the flow (the cline OAuth device-auth crash). The cage synthesises
    // `/usr/bin/xdg-open` as a `/bin/sh` stub that prints its argument to stderr and exits 0,
    // so the call is non-fatal and the user is told what to open. This runs the real stub in a
    // real cage — teeth: exit 0 AND the URL on stderr — and needs no packages or network.
    let project = TmpDir::prefixed("r", "xdg-proj");
    let data = TmpDir::prefixed("r", "xdg-data");
    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "xdg-open e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    let out = run_in(
        project.path(),
        data.path(),
        &["xdg-open", "https://example.com/auth"],
    );
    assert!(
        out.status.success(),
        "xdg-open did not exit 0 (the call must be non-fatal): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("https://example.com/auth"),
        "xdg-open did not surface its argument on stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// What `[open]` declares, in a real cage: `xdg-open` hands a link to the handler of its scheme,
/// whatever its case and with or without `//`, a `detach` handler's output goes to the log in the
/// home, and a scheme nothing declares is named on stderr and succeeds.
///
/// The route the desktop portal takes is read off the files it resolves a link through: the entry
/// claims the scheme and its `Exec=` is the router `PATH` leads to. Neither route is the cage's to
/// change. Each directory between the home and those files is a mount of its own (`.local`,
/// `.local/share` and `.config`), so none can be renamed out from under them, and stays as writable
/// as the rest of the home. The second launch finds all of it again over the home the first left.
#[test]
fn a_declared_handler_answers_a_link_and_the_cage_cannot_take_its_place() {
    let project = TmpDir::prefixed("r", "open-proj");
    let data = TmpDir::prefixed("r", "open-data");
    let config = TmpDir::prefixed("r", "open-conf");
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        r#"[open]
demo = ["sh", "-c", 'printf "handled <%s>\n" "$1"', "handler"]
later = { cmd = ["sh", "-c", 'printf "detached <%s>\n" "$1"', "handler"], mode = "detach" }
"#,
    )
    .unwrap();
    let run = |script: &str| {
        sbx()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx run")
    };
    probe_or_skip!("[open] e2e", run("true"));
    // Each line of the script's output is one fact, so a failure names the ones that are wrong.
    let script = r#"
for link in 'demo://callback?code=1&state=a b' 'DEMO:callback' ; do xdg-open "$link"; done
xdg-open 'other://nobody' 2>&1; echo "other exits $?"
xdg-open 'later://callback'; echo "detach exits $?"
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s ~/.sbx-open.log ] && break; sleep 0.5; done
cat ~/.sbx-open.log; rm -f ~/.sbx-open.log
router=$(command -v xdg-open)
entry=~/.local/share/applications
grep -qx "Exec=$router %u" "$entry"/*.desktop && echo "the entry runs the router"
grep -q 'x-scheme-handler/demo' "$entry"/*.desktop "$entry/mimeinfo.cache" && echo "the entry claims demo"
grep -q '^x-scheme-handler/demo=' ~/.config/mimeapps.list && echo "the defaults name demo"
taken() { if "$@" 2>/dev/null; then echo "TAKEN: $*"; else echo "held: $1 ${2##*/}"; fi; }
taken mv ~/.local ~/moved
taken mv ~/.local/share ~/.local/moved
taken mv ~/.config ~/moved
taken rm "$entry/sbx-open-uri.desktop"
taken cp /bin/sh "$entry/mine.desktop"
taken cp /bin/sh ~/.config/mimeapps.list
taken cp /bin/sh "$router"
touch ~/.local/beside ~/.local/share/beside ~/.config/beside && echo "the rest is writable"
"#;
    let expected = "handled <demo://callback?code=1&state=a b>\n\
                    handled <DEMO:callback>\n\
                    sbx: open on the host: other://nobody\n\
                    other exits 0\n\
                    detach exits 0\n\
                    detached <later://callback>\n\
                    the entry runs the router\n\
                    the entry claims demo\n\
                    the defaults name demo\n\
                    held: mv .local\n\
                    held: mv share\n\
                    held: mv .config\n\
                    held: rm sbx-open-uri.desktop\n\
                    held: cp sh\n\
                    held: cp sh\n\
                    held: cp sh\n\
                    the rest is writable\n";
    for launch in ["the first launch", "a second one over the same home"] {
        let out = run(script);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            expected,
            "{launch}: exit {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn a_bin_bash_shebang_resolves_in_the_cage() {
    // A `#!/bin/bash` shebang resolves in a hermetic cage. The cage carries no host `/bin/bash`
    // — it synthesises `/bin/bash` as a second name for the same nix shell `/bin/sh` already
    // exposes — so the kernel can exec a script that declares `#!/bin/bash`. The script is run
    // by its own absolute path so the shebang (not an explicit `bash`) drives execution; that
    // is the only path through `/bin/bash`, which is the facade this proves. No `[packages]`
    // or network are needed beyond the base store seed. Skips (never fails) when the host
    // cannot sandbox or the cache is unreachable (the base closure is fetched on first launch).
    let project = TmpDir::prefixed("r", "bash-proj");
    let data = TmpDir::prefixed("r", "bash-data");
    let state = TmpDir::prefixed("r", "bash-state");
    // an executable script whose shebang names `/bin/bash` directly
    let script = project.path().join("sb.sh");
    std::fs::write(&script, "#!/bin/bash\necho BASH-SHEBANG-OK\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "bin-bash e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping bin-bash e2e: the network is unreachable"
    );

    // run the script by its own absolute path, so the shebang (not an explicit `bash`) drives
    // execution — the path through `/bin/bash`.
    let out = sbx_session_in(project.path(), data.path(), state.path())
        .args(["run", "--"])
        .arg(&script)
        .output()
        .expect("spawn sbx");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("BASH-SHEBANG-OK"),
        "a `#!/bin/bash` shebang did not resolve in the cage: {log}"
    );
}

#[test]
fn the_cage_self_equips_via_mise_under_a_network_allowlist() {
    // The headline self-equip path (`sbx mise install`) under the headline security posture (a
    // trusted `network = "deny"`). mise reads its CA roots from the certificate *file*, not
    // the CA-bundle env variables, so this is the exact case where the two halves of the trust
    // setup must combine: the hermetic cacert (a real bundle at the file path, which mise needs
    // present to load any roots at all) and the egress proxy's per-session MITM CA (injected via
    // env). If only one were in place, mise could not trust the proxy and the self-equip would
    // fail. Teeth: jq installs through the empty-netns proxy into the project's own store. Skips
    // (never fails) when the host cannot sandbox or the cache is unreachable.
    // Short tags: the egress proxy's Unix socket lives under the data dir, and its full path
    // must fit a `sockaddr_un` (~108 bytes). The tree `fixture_root()` returns is already deep, so
    // a long tag would overflow `SUN_LEN`. (Production's `~/.local/share/sbx` is short.)
    let project = TmpDir::prefixed("r", "ma-proj");
    let data = TmpDir::prefixed("r", "ma-data");
    let state = TmpDir::prefixed("r", "ma-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture); also seeds the project store.
    probe_or_skip!(
        "mise-allowlist e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping mise-allowlist e2e: the binary cache is unreachable"
    );

    // trust the project so its allowlist posture is honored (otherwise it is dropped for the
    // default one, and the policy under test is never exercised).
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // self-equip jq through the MITM proxy: mise must trust the proxy's per-session leaf
    // (devbox.sh metadata + cache.nixos.org substitution both ride the allowlist's built-in
    // built-in set).
    let installed = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["mise", "install", "nix:jq"],
    );
    assert!(
        installed.status.success(),
        "self-equip via mise under a network allowlist failed — mise could not trust the egress \
         proxy through the cage's certificate file: {}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&installed.stderr),
        String::from_utf8_lossy(&installed.stdout)
    );
    // Teeth on mise's own artifact, not on its wording: `jq` is in the command itself and is echoed
    // either way, and "installed" is matched by "not installed" and "uninstalled" too — so the log
    // could not tell a real install from its opposite. The install pool in the project home can:
    // only this install writes there.
    assert!(
        project_home_mise_installed(data.path(), "nix-jq"),
        "mise did not install jq into the project home's pool through the allowlist.\n{}\n{log}",
        describe_mise_pools(data.path())
    );
    // Control: a tool that was never asked for must not be reported as installed, so the check
    // above is discriminating rather than something that answers yes to anything.
    assert!(
        !project_home_mise_installed(data.path(), "nix-ripgrep"),
        "the install check answers for a tool that was never installed — it proves nothing"
    );
}

/// No launch of a project runs what its mise file names before the project is approved, and the one
/// that follows the approval does. The file here leaves a mark in the project from a hook, which
/// mise runs when it is asked to install the tool the file declares, whether or not the network
/// lets that tool in. It also sets a variable, which the cage's own `mise env` prints when it reads
/// the file: nothing is installed before the approval, so the mark alone says nothing of that mise.
///
/// The control is the approved launch, whose own status is not asked: with no network the install
/// fails, after the mark is left.
#[test]
fn a_projects_mise_file_runs_nothing_at_launch_until_the_project_is_trusted() {
    let project = TmpDir::prefixed("r", "gate-proj");
    let data = TmpDir::prefixed("r", "gate-data");
    let state = TmpDir::prefixed("r", "gate-state");
    let mark = project.path().join("mark");
    let quoted = mark.to_str().expect("a fixture path that is text");
    std::fs::write(project.path().join(".sbx.toml"), "").unwrap();
    std::fs::write(
        project.path().join("mise.toml"),
        format!(
            "[tools]\n\"aqua:BurntSushi/ripgrep\" = \"14.1.0\"\n\
             [env]\nSBX_FROM_FILE = \"from-mise\"\n\
             [hooks]\npreinstall = \"echo hook >> {quoted}\"\n"
        ),
    )
    .unwrap();
    let launch = || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", "mise env -s bash; echo asked"],
        )
    };

    let before = probe_or_skip!("mise file gate e2e", launch());
    let stderr = String::from_utf8_lossy(&before.stderr);
    let stdout = String::from_utf8_lossy(&before.stdout);
    assert!(
        stdout.contains("export PATH=") && stdout.contains("asked"),
        "the cage's own mise must answer, or its silence proves nothing: {stdout}{stderr}"
    );
    assert!(
        !stdout.contains("SBX_FROM_FILE"),
        "the cage's own mise read an unapproved project's file: {stdout}{stderr}"
    );
    assert!(
        !mark.exists(),
        "an unapproved project's mise file ran: {:?}\n{stderr}",
        std::fs::read_to_string(&mark)
    );
    assert!(
        stderr.contains("withholding mise file(s) `mise.toml`")
            && stderr.contains("aqua:BurntSushi/ripgrep@14.1.0"),
        "the launch names the file it withholds and the tool it leaves out: {stderr}"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let after = launch();
    let stdout = String::from_utf8_lossy(&after.stdout);
    assert!(
        mark.exists() && stdout.contains("SBX_FROM_FILE=from-mise"),
        "the approved project's mise file must be read and run, or the launch above proves \
         nothing: {stdout}{}",
        String::from_utf8_lossy(&after.stderr)
    );
}

#[test]
fn the_cage_auto_equips_a_non_nix_mise_tool_once_the_project_is_trusted() {
    // Multi-backend: a trusted project that declares a non-`nix:` mise tool (here `aqua:`) must
    // have it auto-installed in-cage at launch and resolvable on PATH — with no manual
    // `sbx mise install`. Teeth: `rg` is the shim mise wrote, on a plain `sbx run`, so the
    // launcher fetched it through mise, installed it into the project's own store, and resolved it
    // through the shims dir — the whole auto-equip chain. The same launch before the approval is
    // the control: it runs, without the tool. Skips (never fails) when the host cannot sandbox,
    // the network is unreachable (the tool is fetched from upstream on first launch), or github's
    // api quota is spent (the release is resolved through it).
    let project = TmpDir::prefixed("r", "equip-proj");
    let data = TmpDir::prefixed("r", "equip-data");
    let state = TmpDir::prefixed("r", "equip-state");
    // anchored on an (empty) .sbx.toml; the tool is fresh-from-upstream via mise's aqua backend
    std::fs::write(project.path().join(".sbx.toml"), "").unwrap();
    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"aqua:BurntSushi/ripgrep\" = \"latest\"\n",
    )
    .unwrap();

    // capability probe (also seeds the base store); skip if the host cannot sandbox.
    probe_or_skip!(
        "auto-equip e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping auto-equip e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping auto-equip e2e: github's api quota is spent, and the `aqua:` tool resolves its \
         release through it"
    );

    let look = || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", "command -v rg; rg --version"],
        )
    };
    let before = look();
    let ran = String::from_utf8_lossy(&before.stdout);
    assert!(
        before.status.success() && ran.contains("ripgrep") && !runs_the_equipped_rg(&ran),
        "an untrusted project's mise tool must not be equipped: {}{}",
        String::from_utf8_lossy(&before.stderr),
        String::from_utf8_lossy(&before.stdout)
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = look();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success() && runs_the_equipped_rg(&String::from_utf8_lossy(&out.stdout)),
        "an auto-equipped aqua: tool must run on a plain `sbx run` of a trusted project: {log}"
    );
}

#[test]
fn the_cage_auto_equips_a_non_nix_tool_under_a_network_allowlist() {
    // The headline posture the shipped profiles use: a non-`nix:` tool auto-equipped under a
    // trusted `network = "deny"` of the project's own. It forces BOTH (1) the wrap composition (the
    // auto-equip wrap nests *inside* the egress wrap, so the forwarder is up before the install
    // fetches) and (2) mise's *own* reqwest through the MITM proxy on a direct download (aqua
    // fetches from github, already in the built-in allow-set), a TLS path nix:'s libcurl never
    // exercises. Teeth: rg runs, so mise's reqwest trusted the proxy's per-session CA and the
    // forwarder bridged the empty netns. Short tags keep the egress socket path under `SUN_LEN`.
    // Skips (never fails) when the host cannot sandbox, the cache is unreachable, or github's api
    // quota is spent.
    let project = TmpDir::prefixed("r", "aql-proj");
    let data = TmpDir::prefixed("r", "aql-data");
    let state = TmpDir::prefixed("r", "aql-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"aqua:BurntSushi/ripgrep\" = \"latest\"\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture); also seeds the project store.
    probe_or_skip!(
        "auto-equip allowlist e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping auto-equip allowlist e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping auto-equip allowlist e2e: github's api quota is spent, and the `aqua:` tool \
         resolves its release through it"
    );

    // trust so the allowlist posture is honored (otherwise it is dropped for the default one, and
    // the policy under test is never exercised).
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", "command -v rg; rg --version"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success() && runs_the_equipped_rg(&String::from_utf8_lossy(&out.stdout)),
        "an aqua: tool must auto-equip through the MITM proxy under a trusted allowlist — mise's \
         reqwest must trust the proxy's per-session CA on a direct download: {log}"
    );
}

/// Whether a `command -v rg; rg --version` run printed the `rg` mise equipped — one of its shims —
/// rather than any `rg` answering. The base userland carries one of its own, so a version alone is
/// what a launch whose install failed prints too.
fn runs_the_equipped_rg(stdout: &str) -> bool {
    stdout.contains("ripgrep")
        && stdout
            .lines()
            .next()
            .is_some_and(|rg| rg.contains("mise") && rg.ends_with("/shims/rg"))
}

#[test]
fn a_fresh_mise_package_app_runs_under_its_own_allowlist() {
    // An app declaring its tool as a `[packages] mise:` backend (the form the shipped profiles use)
    // equips it *globally* via `mise use -g` at the `sbx app` launch and runs it fresh, under the
    // app's *own* network allowlist — claude-code's aqua release fetch rides the built-in allow-set
    // (github / *.githubusercontent.com), never a wide-open net. Teeth: `claude --version` prints
    // the upstream version through the empty-netns MITM, proving (1) the global `[packages] mise:`
    // equip path end-to-end, (2) nixpkgs' unfree gate is not in the way (this is an aqua standalone
    // binary, not nixpkgs), and (3) the app's allowlist permits the release fetch. Short tags keep
    // the egress socket under `SUN_LEN`. Skips (never fails) without sandbox or network.
    let project = TmpDir::prefixed("r", "fmp-proj");
    let data = TmpDir::prefixed("r", "fmp-data");
    let state = TmpDir::prefixed("r", "fmp-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.cc]\n\
         cmd = [\"claude\", \"--version\"]\n\
         [app.cc.packages]\n\
         claude-code = \"mise:aqua:anthropics/claude-code\"\n\
         [app.cc.network]\n\
         mode = \"deny\"\n\
         allow = [\"api.anthropic.com\", \"storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/*\"]\n",
    )
    .unwrap();

    // capability probe (untrusted → the default posture); also seeds the project store once.
    probe_or_skip!(
        "fresh `mise:` package app e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping fresh `mise:` package app e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping fresh `mise:` package app e2e: github's api quota is spent, and the `mise:aqua:` tool \
         resolves its release through it"
    );

    // trust so the app's `[packages] mise:` and its allowlist are honored (otherwise the package
    // is withheld and the allowlist degrades, and the MITM path under test is never exercised).
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "cc"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Claude Code"),
        "a fresh `mise:` package app must equip claude-code via `mise use -g` and run it under its \
         own allowlist (the aqua release fetch riding the built-in allow-set): {log}"
    );

    // The mise-pool split has teeth here: Lane-1 `mise use -g` pins the app package's install to
    // the app-global home pool — where `sbx app show`/`list`/`gc` read — not the ambient
    // per-project pool. So claude-code's install must land under the app-global home
    // (`<data>/sbx/apps/cc/home`, since sbx roots its data dir at `$XDG_DATA_HOME/sbx`). If Lane 1
    // wrote the per-project pool this dir would be empty/absent, and the housekeeping read-path
    // would under-report the tool. Discriminating: this assertion fails if the app-global pin did
    // not take.
    let app_global_installs = data
        .path()
        .join("sbx")
        .join("apps")
        .join("cc")
        .join("home")
        .join(".local/share/mise/installs");
    assert!(
        !mise_installs_entries(&app_global_installs).is_empty(),
        "Lane-1 `mise use -g` must install the app package into the app-global home pool ({}), \
         where `sbx app show`/`gc` read it — found empty/absent: {log}",
        app_global_installs.display()
    );
}

/// The installed-tool directories under a mise `installs/` dir, sorted. mise lays out
/// `installs/<munged-tool>/<version>` and keeps a top-level `.mise-installs.toml` bookkeeping file
/// beside them, so only the *directories* are tools — the count the two-pool split is measured by,
/// independent of the munged names. An absent dir yields an empty list (a pool that never installed).
fn mise_installs_entries(installs: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(installs)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Every per-project mise pool a global app has created under `data`, as `(installs_dir, entries)`
/// pairs. A global app's per-project pool lives at `projects/<id>/apps/<app>/mise` (keyed per
/// project *and* app), so one launch per project yields one pool; a plain `sbx run` (ProjectDefault)
/// never creates one, so the set is exactly the app launches. Used to prove a `nix:` self-equip
/// lands in the launching project's own pool (aligned with that project's `/nix`), not app-global.
fn per_project_app_mise_installs(data: &Path, app: &str) -> Vec<(PathBuf, Vec<String>)> {
    let mut out = Vec::new();
    for project in project_trees(data) {
        let installs = project.join("apps").join(app).join("mise").join("installs");
        if installs.is_dir() {
            let entries = mise_installs_entries(&installs);
            out.push((installs, entries));
        }
    }
    out.sort();
    out
}

#[test]
fn a_global_app_splits_mise_pools_across_two_projects() {
    // The mise-pool split across two projects. A global app (`home_scope` defaults to global, so
    // its `$HOME` — and mise config — is shared across every project, while its `/nix` store is
    // per-project) carries two kinds of mise tool:
    //   * an **agent tool** declared `[packages] mise:` (here `aqua:…/ripgrep`), equipped
    //     app-global by Lane-1 `mise use -g` so it is installed once and reused everywhere; and
    //   * a **`nix:` self-equip** the agent performs in-cage (`mise use -g nix:jq`), whose install
    //     is a pointer into the per-project `/nix` store and so must land in a per-project pool.
    // Launched in project A then project B (same app, same data dir → same app-global home), the
    // split must route each to the right pool. The discrimination rests on install *location
    // counts* (a refetch overwrites in place, so inter-launch equality proves nothing; and a
    // missing store path is substitutable, from a cache the built-in rules allow, so "jq runs in B"
    // is only corroboration):
    //   * app-global `installs/` holds exactly 1 tool (rg) — jq is ABSENT from the app-global pool,
    //     which is the split itself: were jq shared app-global, B would resolve it from there → A's
    //     store path → absent in B's `/nix` → the "active but absent" failure this split removes.
    //   * two per-project pools (one per project), each holding exactly 1 tool (jq) with rg ABSENT
    //     — rg lives only in the shared app-global pool and is not duplicated into either
    //     per-project pool, so the agent reuses the one app-global copy rather than re-installing
    //     rg per project.
    // A single pool would show (app-global 2, per-project pools 0); the split shows (app-global 1,
    // two pools of 1). Skips (never fails) without a sandbox or the network.
    let project_a = TmpDir::prefixed("r", "m2a-proj");
    let project_b = TmpDir::prefixed("r", "m2b-proj");
    let data = TmpDir::prefixed("r", "m2-data");
    let state = TmpDir::prefixed("r", "m2-state");
    let toml = "[app.ag]\n\
                cmd = [\"sh\", \"-c\", \"mise use -g nix:jq && jq --version && rg --version\"]\n\
                [app.ag.packages]\n\
                rg = \"mise:aqua:BurntSushi/ripgrep\"\n";
    std::fs::write(project_a.path().join(".sbx.toml"), toml).unwrap();
    std::fs::write(project_b.path().join(".sbx.toml"), toml).unwrap();

    // capability probe per project (also seeds each project's base store once); skip if the host
    // cannot sandbox or the network (tools are fetched fresh from upstream) is unreachable.
    probe_or_skip!(
        "mise-split two-project e2e",
        run_in(project_a.path(), data.path(), &["true"])
    );
    probe_or_skip!(
        "mise-split two-project e2e",
        run_in(project_b.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping mise-split two-project e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping mise-split two-project e2e: github's api quota is spent, and the `mise:aqua:` tool \
         resolves its release through it"
    );

    // trust both projects so their `[packages]` (a trusted-only field) is honored — otherwise the
    // app package is withheld and Lane 1 never runs.
    for project in [project_a.path(), project_b.path()] {
        let trusted = sbx_in(
            project,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            trusted.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
    }

    // Launch in project A, then project B. Both must run jq (the `nix:` self-equip) and rg (the
    // app-global agent tool) — corroboration that the tools resolve; the FS counts below carry the
    // discrimination.
    let launch = |project: &Path, label: &str| {
        let out = sbx_in(project, data.path(), state.path(), &["app", "run", "ag"]);
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("jq-") && stdout.contains("ripgrep"),
            "the global app must self-equip jq and reuse rg in project {label}: {log}"
        );
    };
    launch(project_a.path(), "A");
    launch(project_b.path(), "B");

    // app-global pool: exactly the one agent tool (rg), pinned there by Lane-1 `mise use -g`. jq's
    // absence here is the split — the `nix:` self-equip did not pollute the shared app-global pool
    // with a store pointer that only resolves in one project's `/nix`.
    let app_global_installs = data
        .path()
        .join("sbx")
        .join("apps")
        .join("ag")
        .join("home")
        .join(".local/share/mise/installs");
    let app_global = mise_installs_entries(&app_global_installs);
    assert!(
        app_global.len() == 1 && app_global[0].contains("ripgrep"),
        "app-global pool must hold exactly the agent tool (rg), with the nix: self-equip (jq) \
         ABSENT — found {app_global:?} at {}",
        app_global_installs.display()
    );

    // per-project pools: one per project, each holding exactly the `nix:` self-equip (jq) and NOT rg.
    // Two pools proves each project installed jq into its own store-aligned pool; each holding a
    // single tool (not two) proves rg stayed in the shared app-global pool and was not copied
    // per-project (the agent reuses the one app-global copy).
    let per_project = per_project_app_mise_installs(data.path(), "ag");
    assert_eq!(
        per_project.len(),
        2,
        "each project must have its own per-project mise pool for the app (the nix: self-equip's \
         store-aligned home) — found {per_project:?}"
    );
    for (installs, entries) in &per_project {
        assert!(
            entries.len() == 1 && entries[0].contains("jq"),
            "a per-project pool must hold exactly the nix: self-equip (jq), with the app-global \
             agent tool (rg) staying in the shared app-global pool and ABSENT here — found \
             {entries:?} at {}",
            installs.display()
        );
    }
}

#[test]
fn a_global_apps_project_mise_tool_lands_in_the_per_project_pool() {
    // Lane 2 of the mise split: a project's own `mise.toml` `[tools]` non-`nix:` tool auto-equips
    // at launch under the ambient primary — which, for a global app, is the per-project pool
    // (aligned with the project's `/nix` store), NOT the app-global home. Teeth: `rg`, declared
    // only in the project's `mise.toml`, must install into `projects/<id>/apps/ag/mise/installs`
    // and be ABSENT from the app-global home (which holds only the app's own `[packages]` — here
    // none). Skips (never fails) without a sandbox or network.
    let project = TmpDir::prefixed("r", "l2-proj");
    let data = TmpDir::prefixed("r", "l2-data");
    let state = TmpDir::prefixed("r", "l2-state");
    // a global app (home_scope defaults to global) whose cmd runs the project tool; the tool itself is
    // declared in the project's mise.toml (Lane 2 — the project's own toolchain), not `[packages]`.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.ag]\ncmd = [\"sh\", \"-c\", \"command -v rg; rg --version\"]\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"aqua:BurntSushi/ripgrep\" = \"latest\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "Lane-2 pool e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping Lane-2 pool e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping Lane-2 pool e2e: github's api quota is spent, and the `mise:aqua:` tool \
         resolves its release through it"
    );

    // Lane 2 equips a trusted project's tools. The probe above ran before the approval, so the pool
    // `sbx run` fills, which a trusted project's app reads too, holds nothing to fall back on.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "ag"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // What ran has to be the per-project pool's shim, not the base userland's `rg`.
    assert!(
        out.status.success()
            && runs_the_equipped_rg(&String::from_utf8_lossy(&out.stdout))
            && String::from_utf8_lossy(&out.stdout).starts_with("/opt/sbx/mise-project/"),
        "the global app must auto-equip the project's mise.toml tool and run it: {log}"
    );

    // Teeth: rg landed in the per-project pool, aligned with this project's /nix store.
    let per_project = per_project_app_mise_installs(data.path(), "ag");
    assert_eq!(
        per_project.len(),
        1,
        "the project's Lane-2 tool must create exactly one per-project pool: {per_project:?}\n{log}"
    );
    let (installs, entries) = &per_project[0];
    assert!(
        entries.iter().any(|e| e.contains("ripgrep")),
        "the project mise.toml tool (rg) must install into the per-project pool — found {entries:?} \
         at {}",
        installs.display()
    );

    // ...and NOT into the app-global home (whose mise data holds only the app's own [packages] — none).
    let app_global_installs = data
        .path()
        .join("sbx")
        .join("apps")
        .join("ag")
        .join("home")
        .join(".local/share/mise/installs");
    let app_global = mise_installs_entries(&app_global_installs);
    assert!(
        !app_global.iter().any(|e| e.contains("ripgrep")),
        "the project's Lane-2 tool must NOT land in the shared app-global pool — found {app_global:?}"
    );
}

#[test]
fn a_shared_pool_lets_the_second_app_reuse_what_the_first_installed() {
    // `[apps] share_install_pools` is a read of one app's pool by another, and the only thing that
    // shows whether the read happened is where the tool does NOT get installed. Two apps in one
    // project, both auto-equipping the same tool from the project's own `mise.toml` (Lane 2, the
    // case the grant exists for). The first has nothing to fall back on and installs it; the second
    // finds it on the fallback list and installs nothing.
    //
    // The discrimination is by which `rg` runs and where it is installed. The base userland carries
    // one of its own, so both apps must run the one mise equipped; the second does either way, from
    // its own copy or from the first's, so only the absence of a second copy separates a shared read
    // from a silent re-download. Without the grant this same shape puts a copy in each pool, which is
    // what `a_global_apps_project_mise_tool_lands_in_the_per_project_pool` pins. The project's own
    // pool is turned off, so the other app's is the one place a second copy can be spared from.
    let project = TmpDir::prefixed("r", "shp-proj");
    let data = TmpDir::prefixed("r", "shp-data");
    let state = TmpDir::prefixed("r", "shp-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[apps]\nshare_install_pools = true\nread_project_pool = false\n\
         [app.one]\ncmd = [\"sh\", \"-c\", \"command -v rg; rg --version\"]\n\
         [app.two]\ncmd = [\"sh\", \"-c\", \"command -v rg; rg --version\"]\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"aqua:BurntSushi/ripgrep\" = \"latest\"\n",
    )
    .unwrap();

    probe_or_skip!(
        "shared-pool e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping shared-pool e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping shared-pool e2e: github's api quota is spent, and the `mise:aqua:` tool resolves \
         its release through it"
    );

    // The grant is trusted-only: an untrusted project's line is refused, and both apps would then
    // install their own copy — the test would read as a failure of the sharing rather than of the
    // trust it depends on.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // Launched through `sbx_in`, not `app_in`: the trust record above lives under the state dir,
    // and a launch that does not carry it reads the project as untrusted and refuses the grant.
    let launch = |name: &str| {
        let out = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["app", "run", name],
        );
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !log.contains("ignoring `[apps] share_install_pools`"),
            "the grant must be honored for app `{name}`, or the sharing is not what is measured: \
             {log}"
        );
        assert!(
            out.status.success() && runs_the_equipped_rg(&String::from_utf8_lossy(&out.stdout)),
            "app `{name}` must run the `rg` equipped from the project's mise.toml: {log}"
        );
    };
    launch("one");
    launch("two");

    let holds_rg = |app: &str| {
        per_project_app_mise_installs(data.path(), app)
            .iter()
            .flat_map(|(_, entries)| entries.iter())
            .any(|e| e.contains("ripgrep"))
    };
    assert!(
        holds_rg("one"),
        "the first app must install the project's tool into its own pool: {:?}",
        per_project_app_mise_installs(data.path(), "one")
    );
    assert!(
        !holds_rg("two"),
        "the second app must read the first's pool instead of installing its own copy: {:?}",
        per_project_app_mise_installs(data.path(), "two")
    );
}

/// The path to a mise shim in the single project's default home under `data`, if present.
///
/// `sbx upgrade mise`/`sbx run` equip a baseline `mise:` tool into this home, where mise creates
/// a per-tool shim (its non-interactive PATH entry). Used as the teeth that the in-cage roll
/// touched the right home.
fn project_home_mise_shim(data: &Path, name: &str) -> Option<PathBuf> {
    for project in project_trees(data) {
        let shim = project.join("home/.local/share/mise/shims").join(name);
        // The shim is a symlink mise writes inside the cage, pointing at the cage's own mise
        // (`/nix/store/<hash>-mise-<ver>/bin/mise` in the per-project store mounted at `/nix`).
        // That target resolves only inside the cage, not on the host, so `exists()` — which
        // follows the link — would report a correctly-created shim as absent whenever the host
        // store happens not to carry that exact mise path. Check the link itself
        // (`symlink_metadata`, which does not follow it): its presence is what proves the equip
        // ran and placed the shim.
        if shim.symlink_metadata().is_ok() {
            return Some(shim);
        }
    }
    None
}

#[test]
fn sbx_upgrade_mise_rolls_a_mise_package_in_cage() {
    // The load-bearing proof of the `mise:` `[packages]` roll-forward: `sbx upgrade mise` runs
    // `mise upgrade` *in-cage*, per home, for the project's (and apps') `mise:` packages. A `mise:`
    // tool freezes at its installed version after the first equip (the floating `latest` request
    // stays satisfied, so a later launch never re-resolves), so advancing it must run `mise
    // upgrade` inside the same cage that equips it. Teeth: the capability probe runs against an
    // *empty* project (no package), so the only thing that can equip ripgrep into the project's
    // home is the upgrade cage itself — proven by the `rg` shim appearing in that home's mise data
    // dir after `sbx upgrade mise` and *before* any `sbx run`. The aqua release fetch is one the
    // built-in rules allow. Skips (never fails) without sandbox or network.
    let project = TmpDir::prefixed("r", "umr-proj");
    let data = TmpDir::prefixed("r", "umr-data");
    let state = TmpDir::prefixed("r", "umr-state");

    // Capability probe against an *empty* project (nothing equipped); also seeds the store once.
    probe_or_skip!(
        "mise: package upgrade e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping mise: package upgrade e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping mise: package upgrade e2e: github's api quota is spent, and the `mise:aqua:` tool \
         resolves its release through it"
    );

    // Declare the package only now, so nothing equipped it before the upgrade; trust so the
    // `mise:` package (a trusted-only field) is admitted.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[packages]\nrg = \"mise:aqua:BurntSushi/ripgrep\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["upgrade", "mise"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "sbx upgrade mise must roll the baseline `mise:` package in-cage: {log}"
    );
    let report = String::from_utf8_lossy(&out.stdout);
    // The clean report names the baseline group in its own aligned status line (the `project`
    // column), without leaking mise's raw install/progress chatter — that is captured and surfaced
    // only on failure.
    // Read the label in its column (name, then the dot leader), not anywhere in the output: the
    // bare word is common enough to appear in any path the report might print.
    assert!(
        report
            .lines()
            .any(|l| l.trim_start().starts_with("project .")),
        "the report must name the baseline (project) mise: package group: {log}"
    );
    assert!(
        !report.contains("mise ~/.config/mise"),
        "mise's raw per-tool output must not leak into the clean roll report: {log}"
    );
    // The batch upgrade path silences the per-app "equipping … via mise use -g" line, which
    // otherwise repeats for every group and buries the result.
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("equipping app packages"),
        "sbx upgrade must not print the per-app equipping line: {log}"
    );

    // Teeth: the upgrade cage equipped ripgrep into the project's own home (the `rg` shim mise
    // creates for a `use`d tool); no `sbx run` ran in between, so only the upgrade cage could have.
    assert!(
        project_home_mise_shim(data.path(), "rg").is_some(),
        "sbx upgrade mise must equip+roll ripgrep in the project home (no `rg` shim found): {log}"
    );
}

#[test]
fn sbx_upgrade_mise_rolls_a_global_apps_app_global_tool() {
    // The global-app counterpart of the baseline `mise:` roll: `sbx upgrade mise` must roll a global
    // app's `[packages] mise:` tool in the APP-GLOBAL pool (where Lane-1 `mise use -g` installs it,
    // shared across projects), not the ambient per-project primary — the `mise_upgrade_cmd` app-global
    // pin. Teeth: with no `sbx app run` first, only the upgrade cage can equip rg, and it must appear
    // in the app-global home, ABSENT from any per-project pool. Skips (never fails) without a sandbox
    // or the network.
    let project = TmpDir::prefixed("r", "ugm-proj");
    let data = TmpDir::prefixed("r", "ugm-data");
    let state = TmpDir::prefixed("r", "ugm-state");

    probe_or_skip!(
        "global-app mise upgrade e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping global-app mise upgrade e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping global-app mise upgrade e2e: github's api quota is spent, and the `mise:aqua:` tool \
         resolves its release through it"
    );

    // a global app with an app-global agent tool, declared only now; trusted so the `mise:` package
    // (a trusted-only field) is admitted.
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.ag]\ncmd = [\"true\"]\n[app.ag.packages]\nrg = \"mise:aqua:BurntSushi/ripgrep\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["upgrade", "mise"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "sbx upgrade mise must roll the global app's `mise:` package in-cage: {log}"
    );

    // Teeth: the roll equipped rg into the APP-GLOBAL home (Lane-1 pin), not a per-project pool.
    let app_global_installs = data
        .path()
        .join("sbx")
        .join("apps")
        .join("ag")
        .join("home")
        .join(".local/share/mise/installs");
    let app_global = mise_installs_entries(&app_global_installs);
    assert!(
        app_global.iter().any(|e| e.contains("ripgrep")),
        "sbx upgrade mise must equip+roll the global app's tool in the APP-GLOBAL pool — found \
         {app_global:?} at {}: {log}",
        app_global_installs.display()
    );
    // ...and NOT into a per-project pool (the pin keeps a global app's [packages] tool app-global).
    let per_project = per_project_app_mise_installs(data.path(), "ag");
    assert!(
        per_project
            .iter()
            .all(|(_, entries)| !entries.iter().any(|e| e.contains("ripgrep"))),
        "the global app's [packages] tool must stay app-global, not land in a per-project pool: \
         {per_project:?}"
    );
}

#[test]
fn a_global_apps_npm_tool_rolls_whatever_node_the_projects_mise_file_names() {
    // An app's `[packages] mise:` tool lives in a pool every project shares, so the project's own
    // mise file must not shape how it installs. A backend with an install dependency would take it
    // from there: with the project naming a `node` the app's egress cannot fetch, every `npm:` tool
    // would fail to equip and to roll (`requires configured install dependency 'node@26'`). Teeth:
    // the roll succeeds and the tool lands in the app-global pool, which takes both the equip and
    // the roll running away from the project's mise file. Skips (never fails) without a sandbox or
    // the network.
    let project = TmpDir::prefixed("r", "unp-proj");
    let data = TmpDir::prefixed("r", "unp-data");
    let state = TmpDir::prefixed("r", "unp-state");

    probe_or_skip!(
        "npm tool roll e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping npm tool roll e2e: the network is unreachable"
    );

    // The project's toolchain names a node only nodejs.org serves, which the app's list refuses.
    std::fs::write(project.path().join("mise.toml"), "[tools]\nnode = \"26\"\n").unwrap();
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.np]\ncmd = [\"true\"]\n[app.np.network]\nmode = \"deny\"\n\
         allow = [\"{GET,HEAD} https://registry.npmjs.org\"]\n[app.np.packages]\n\
         ni = \"mise:npm:@antfu/ni\"\nnode = \"nix:nodejs\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["upgrade", "mise"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "the app's npm: tool must equip and roll whatever node the project's mise file names: {log}"
    );
    let installs = data
        .path()
        .join("sbx/apps/np/home/.local/share/mise/installs");
    assert!(
        mise_installs_entries(&installs)
            .iter()
            .any(|e| e.contains("antfu")),
        "the npm: tool must be installed in the app-global pool, at {}: {log}",
        installs.display()
    );
}

#[test]
fn an_upgrade_leaves_the_projects_own_mise_tools_out_of_every_app_cage() {
    // A roll cage serves its app's own declarations. If it equipped the non-`nix:` tools of the
    // mise file of whatever project `sbx upgrade` is started from, every app's cage would re-list
    // that project's whole toolchain, fetch it under the app's egress, and seed a per-project pool
    // for apps the project never ran. Teeth: the app's egress admits the registry the project's
    // tool comes from, so an equip in the roll cage would succeed and leave the tool in a pool of
    // the app; the roll must leave it in none. Skips (never fails) without a sandbox or the
    // network.
    let project = TmpDir::prefixed("r", "upl-proj");
    let data = TmpDir::prefixed("r", "upl-data");
    let state = TmpDir::prefixed("r", "upl-state");

    probe_or_skip!(
        "project lane roll e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping project lane roll e2e: the network is unreachable"
    );

    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"npm:cowsay\" = \"1.6.0\"\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[app.np]\ncmd = [\"true\"]\n[app.np.network]\nmode = \"deny\"\n\
         allow = [\"{GET,HEAD} https://registry.npmjs.org\"]\n[app.np.packages]\n\
         ni = \"mise:npm:@antfu/ni\"\nnode = \"nix:nodejs\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["upgrade", "mise"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(out.status.success(), "the app's roll must succeed: {log}");
    let app_global = data
        .path()
        .join("sbx/apps/np/home/.local/share/mise/installs");
    assert!(
        mise_installs_entries(&app_global)
            .iter()
            .any(|e| e.contains("antfu")),
        "the roll must have equipped the app's own tool, at {}: {log}",
        app_global.display()
    );
    let mut pools = per_project_app_mise_installs(data.path(), "np");
    pools.push((app_global.clone(), mise_installs_entries(&app_global)));
    assert!(
        pools
            .iter()
            .all(|(_, entries)| !entries.iter().any(|e| e.contains("cowsay"))),
        "the project's own tool must not be equipped in the app's roll cage: {pools:?}\n{log}"
    );
}

/// The versions `sbx run` installed for the project's mise file, read off its pool.
fn project_pool_versions(data: &Path, tool_dir: &str) -> Vec<String> {
    let mut versions: Vec<String> = project_trees(data)
        .into_iter()
        .flat_map(|project| {
            std::fs::read_dir(
                project
                    .join("home/.local/share/mise/installs")
                    .join(tool_dir),
            )
            .into_iter()
            .flatten()
            .flatten()
        })
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    versions.sort();
    versions
}

#[test]
fn a_launch_keeps_the_project_tool_it_has_and_only_sbx_upgrade_moves_it() {
    // A tool the project's mise file asks for by a range is installed once and kept: a launch
    // installs only what is missing, and `sbx upgrade mise` is what moves it, after a dry run that
    // names the move and changes nothing. Teeth: the pool holds 1.5.0 for a range `1` whose newest
    // release is newer, and each step is read off the pool rather than off what sbx prints. Skips
    // (never fails) without a sandbox or the network.
    let project = TmpDir::prefixed("r", "ptr-proj");
    let data = TmpDir::prefixed("r", "ptr-data");
    let state = TmpDir::prefixed("r", "ptr-state");

    probe_or_skip!(
        "project tools roll e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping project tools roll e2e: the network is unreachable"
    );

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"{GET,HEAD} https://registry.npmjs.org\"]\n\
         [packages]\nnode = \"nix:nodejs\"\n",
    )
    .unwrap();
    let step = |what: &str, args: &[&str]| {
        let out = sbx_in(project.path(), data.path(), state.path(), args);
        assert!(
            out.status.success(),
            "{what} failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let declare = |version: &str| {
        std::fs::write(
            project.path().join("mise.toml"),
            format!("[tools]\n\"npm:cowsay\" = \"{version}\"\n"),
        )
        .unwrap();
        step("sbx trust", &["trust", "--yes"]);
    };

    declare("1.5.0");
    step("the first launch", &["run", "--", "true"]);
    assert_eq!(project_pool_versions(data.path(), "npm-cowsay"), ["1.5.0"]);

    // A range the installed version satisfies: the launch installs nothing.
    declare("1");
    step("a launch under the range", &["run", "--", "true"]);
    assert_eq!(
        project_pool_versions(data.path(), "npm-cowsay"),
        ["1.5.0"],
        "a launch must not move a version the pool satisfies"
    );

    // The dry run names the move and installs nothing.
    let dry = step("sbx upgrade mise -n", &["upgrade", "mise", "-n"]);
    let newer = dry
        .split_once("npm:cowsay@")
        .and_then(|(_, after)| {
            after
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .next()
        })
        .unwrap_or_default();
    assert!(
        dry.contains("project mise tools") && newer.starts_with("1.") && newer != "1.5.0",
        "the dry run names the release it would install: {dry}"
    );
    assert_eq!(
        project_pool_versions(data.path(), "npm-cowsay"),
        ["1.5.0"],
        "a dry run installs nothing"
    );

    // The roll moves it.
    let rolled = step("sbx upgrade mise", &["upgrade", "mise"]);
    assert!(
        rolled.contains(&format!("1.5.0 → {newer}")),
        "the roll names the move: {rolled}"
    );
    assert!(
        project_pool_versions(data.path(), "npm-cowsay")
            .iter()
            .any(|v| v == newer),
        "the roll installs the newer release"
    );
}

#[test]
fn an_apps_own_copy_of_a_project_tool_is_rolled_with_the_projects() {
    // An app that reads the project's pool runs its own copy of a tool declared `latest` when it has
    // one, as it does of a tool it installed before `sbx run` did: its pool is searched first.
    // Teeth: both pools hold 1.5.0 under `latest`, and the version the app runs is read from the app
    // itself. Under an egress that refuses the registry its copy cannot be moved, which the roll says
    // and exits 1 on, the project's having moved; once allowed, `--app` moves it, though the
    // project's pool the app reads already holds the newer release. Skips (never fails) without a
    // sandbox or the network.
    let project = TmpDir::prefixed("r", "own-proj");
    let data = TmpDir::prefixed("r", "own-data");
    let state = TmpDir::prefixed("r", "own-state");

    probe_or_skip!(
        "app's own copy e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping app's own copy e2e: the network is unreachable"
    );
    // The project's pool is shared only from a held descriptor: without one the app reads its own
    // pool alone, and nothing here is under test.
    if !shares_from_a_held_descriptor(&engine_bwrap()) {
        skip_incapable!("skipping app's own copy e2e: the bubblewrap here has no `--ro-bind-fd`");
        return;
    }

    let registry = "\"{GET,HEAD} https://registry.npmjs.org\"";
    let declare = |version: &str, app_allows: &str| {
        std::fs::write(
            project.path().join("mise.toml"),
            format!("[tools]\n\"npm:cowsay\" = \"{version}\"\n"),
        )
        .unwrap();
        std::fs::write(
            project.path().join(".sbx.toml"),
            format!(
                "[network]\nmode = \"deny\"\nallow = [{registry}]\n\
                 [packages]\nnode = \"nix:nodejs\"\n\
                 [app.own]\ncmd = [\"cowsay\", \"--version\"]\n\
                 [app.own.network]\nmode = \"deny\"\nallow = [{app_allows}]\n"
            ),
        )
        .unwrap();
        let trusted = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["trust", "--yes"],
        );
        assert!(
            trusted.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
    };
    let step = |args: &[&str]| {
        let out = sbx_in(project.path(), data.path(), state.path(), args);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            said,
        )
    };

    // The app first, then the project's shell: each pool gets a copy of its own.
    declare("1.5.0", registry);
    let (code, ran, said) = step(&["app", "run", "own"]);
    assert_eq!((code, ran.as_str()), (Some(0), "1.5.0"), "{said}");
    let (code, _, said) = step(&["run", "--", "true"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(project_pool_versions(data.path(), "npm-cowsay"), ["1.5.0"]);

    declare("latest", "");
    let (code, _, said) = step(&["upgrade", "mise"]);
    let moved = project_pool_versions(data.path(), "npm-cowsay");
    let newer = moved
        .iter()
        .find(|v| v.as_str() != "1.5.0")
        .unwrap_or_else(|| panic!("the project's own copy moves: {moved:?} {said}"));
    assert!(
        code == Some(1) && said.contains("could not be checked: npm:cowsay"),
        "the app's copy that could not be moved is named: {code:?} {said}"
    );

    declare("latest", registry);
    let (code, ran, said) = step(&["app", "run", "own"]);
    assert_eq!(
        (code, ran.as_str()),
        (Some(0), "1.5.0"),
        "a launch moves no version: {said}"
    );
    let (code, _, said) = step(&["upgrade", "--app", "own"]);
    assert!(
        code == Some(0) && said.contains(&format!("1.5.0 → {newer}")),
        "the roll names the move: {code:?} {said}"
    );
    let (code, ran, said) = step(&["app", "run", "own"]);
    assert_eq!((code, &ran), (Some(0), newer), "{said}");
}

#[test]
fn an_app_finds_the_project_tools_sbx_run_installed_without_fetching_them() {
    // An app's `[network]` replaces the project's, so a tool the project's mise file declares from
    // a host only the project allows cannot install at an app launch, and the app would never have
    // it. Under `[apps] read_project_pool` the app reads the pool `sbx run` filled. Teeth:
    // `sbx run` installs an exact-version `npm:` tool and an `aqua:` one, which mise puts behind a
    // link, under the project's egress, and the app, whose egress refuses every host, then runs
    // both with no failed install and no request to the registry. The base userland carries an `rg`
    // of its own, so the one that answers is told by its path. Skips (never fails) without a
    // sandbox or the network.
    let project = TmpDir::prefixed("r", "ppl-proj");
    let data = TmpDir::prefixed("r", "ppl-data");
    let state = TmpDir::prefixed("r", "ppl-state");

    probe_or_skip!(
        "project pool e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping project pool e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping project pool e2e: github's api quota is spent, and the `aqua:` tool resolves its \
         release through it"
    );
    // The pool is shared only from a held descriptor, so a bubblewrap without `--ro-bind-fd` shares
    // nothing, by design, and this host lacks the capability rather than the launch getting it wrong.
    if !shares_from_a_held_descriptor(&engine_bwrap()) {
        skip_incapable!("skipping project pool e2e: the bubblewrap here has no `--ro-bind-fd`");
        return;
    }

    std::fs::write(
        project.path().join("mise.toml"),
        "[tools]\n\"npm:cowsay\" = \"1.6.0\"\n\"aqua:BurntSushi/ripgrep\" = \"16.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[apps]\nread_project_pool = true\n\
         [network]\nmode = \"deny\"\nallow = [\"{GET,HEAD} https://registry.npmjs.org\", \
         \"{GET,HEAD} https://github.com\", \"{GET,HEAD} https://*.githubusercontent.com\", \
         \"{GET,HEAD} https://api.github.com\", \"{GET,HEAD} https://mise-versions.jdx.dev\"]\n\
         [packages]\nnode = \"nix:nodejs\"\n\
         [app.pp]\ncmd = [\"sh\", \"-c\", \"command -v rg; rg --version; cowsay moo\"]\n\
         [app.pp.network]\nmode = \"deny\"\n",
    )
    .unwrap();
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let filled = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    assert!(
        filled.status.success(),
        "sbx run must install the project's tools under the project's egress: {}",
        String::from_utf8_lossy(&filled.stderr)
    );
    // `sbx run` starts its command whether or not a tool could be installed.
    let said = String::from_utf8_lossy(&filled.stderr);
    assert!(
        !said.contains("Failed to install"),
        "the project's own tools did not install: {said}"
    );
    // The shape under test: mise reaches some versions of a tool directly and others by a link, and
    // only the second kind can be lost between two cages.
    let linked = project_trees(data.path()).iter().any(|project| {
        project
            .join("home/.local/share/mise/installs")
            .join("aqua-burnt-sushi-ripgrep/16.0.0/.mise-bins/rg")
            .is_symlink()
    });
    assert!(
        linked,
        "mise no longer puts this `rg` behind a link: name a tool it does"
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["app", "run", "pp"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && runs_the_equipped_rg(&stdout) && stdout.contains("< moo >"),
        "the app must run the tools `sbx run` installed: {stdout}{stderr}"
    );
    // mise's own failure marks, the registry's host and a copy of the app's own: the launch's equip
    // announcement names the tool itself, so the tool's name says nothing either way.
    for mark in ["✗", "Failed to install", "registry.npmjs.org", "installing"] {
        assert!(
            !stderr.contains(mark),
            "the app must not try to fetch a tool the project's pool holds ({mark}): {stderr}"
        );
    }
}

#[test]
fn a_dry_run_from_a_project_never_launched_creates_no_project() {
    // `sbx upgrade --dry-run` writes nothing, a directory no cage has used included: a cage built
    // there for each app, to ask mise, would create that project's runtime tree and fill its store
    // with the base userland. Teeth: with an app equipped from project A, a dry run from project B
    // names the app as not checked and leaves the projects tree exactly as it was. Skips (never
    // fails) without a sandbox or the network.
    let proj_a = TmpDir::prefixed("r", "dnl-a");
    let proj_b = TmpDir::prefixed("r", "dnl-b");
    let data = TmpDir::prefixed("r", "dnl-data");
    let state = TmpDir::prefixed("r", "dnl-state");

    probe_or_skip!(
        "never-launched dry run e2e",
        run_in(proj_a.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping never-launched dry run e2e: the network is unreachable"
    );
    need_reachable!(
        common::github_api_has_quota(),
        "skipping never-launched dry run e2e: github's api quota is spent, and the `mise:aqua:` \
         tool resolves its release through it"
    );

    let toml =
        "[app.dr]\ncmd = [\"true\"]\n[app.dr.packages]\nrg = \"mise:aqua:BurntSushi/ripgrep\"\n";
    for project in [&proj_a, &proj_b] {
        std::fs::write(project.path().join(".sbx.toml"), toml).unwrap();
        let trusted = sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            trusted.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&trusted.stderr)
        );
    }
    // Equip the app from A, so its home holds a mise config and a dry run has a question to ask.
    let equipped = sbx_in(
        proj_a.path(),
        data.path(),
        state.path(),
        &["upgrade", "mise"],
    );
    assert!(
        equipped.status.success(),
        "equipping the app from project A failed: {}",
        String::from_utf8_lossy(&equipped.stderr)
    );

    let projects = data.path().join("sbx/projects");
    let listed = || mise_installs_entries(&projects);
    let before = listed();
    let out = sbx_in(
        proj_b.path(),
        data.path(),
        state.path(),
        &["upgrade", "--dry-run", "mise"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(out.status.success(), "the dry run failed: {log}");
    assert!(
        log.contains("this project has no store yet"),
        "the app is named as not checked, for the store a cage would seed: {log}"
    );
    assert_eq!(
        listed(),
        before,
        "a dry run from a project never launched must create no project tree: {log}"
    );
}

#[test]
fn a_flake_package_builds_host_side_into_the_shared_store_and_a_fresh_project_reuses_it() {
    // The load-bearing proof of the `flake:` backend's host-side build: a `flake:` package is built
    // HOST-SIDE into the shared store — like a `nix:` attribute, not in-cage into the per-project
    // store — so it lands ONCE and is seeded into every project (no per-project rebuild).
    // Two teeth:
    //   * after a launch, the flake's output is in the SHARED store (`<data>/sbx/store/nix/store/
    //     …hello…`), which an in-cage build (into the per-project store only) would never touch;
    //   * a SECOND, fresh project declaring the same flake runs `hello` too. The shared store is
    //     content-addressed, so what it runs is the build the first one left there.
    // The ref is rev-pinned in its URL, so nix evaluates it purely (no github round-trip). The build
    // fetches over the HOST network (host-side, like `nix:`/`deb:`), so it needs no cage allowlist,
    // and one that fetches for itself is not blocked by it.
    // Short tags keep the egress socket under `SUN_LEN`. Skips (never fails) without sandbox or network.
    let proj_a = TmpDir::prefixed("r", "flka-proj");
    let proj_b = TmpDir::prefixed("r", "flkb-proj");
    let data = TmpDir::prefixed("r", "flk-data");
    let state = TmpDir::prefixed("r", "flk-state");
    let flake = "flake:github:NixOS/nixpkgs/9ae611a455b90cf061d8f332b977e387bda8e1ca#hello";
    let toml = format!("[app.fk]\ncmd = [\"hello\"]\n[app.fk.packages]\nhello = \"{flake}\"\n");
    std::fs::write(proj_a.path().join(".sbx.toml"), &toml).unwrap();
    std::fs::write(proj_b.path().join(".sbx.toml"), &toml).unwrap();

    // capability probe (also seeds project A's base store once).
    probe_or_skip!(
        "host-side `flake:` e2e",
        run_in(proj_a.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping host-side `flake:` e2e: the network is unreachable"
    );

    let launch = |project: &Path| {
        // trust so the app's `[packages] flake:` (a trusted-only field) is admitted.
        let t = sbx_in(
            project,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            t.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&t.stderr)
        );
        sbx_in(project, data.path(), state.path(), &["app", "run", "fk"])
    };

    // Project A: cold host-side build + run.
    let a = launch(proj_a.path());
    let a_log = format!(
        "{}{}",
        String::from_utf8_lossy(&a.stderr),
        String::from_utf8_lossy(&a.stdout)
    );
    if !a.status.success() && transient_fetch_failure(&a_log) {
        skip_unreachable!("skipping host-side `flake:` e2e: transient nix download fault: {a_log}");
        return;
    }
    assert!(
        a.status.success() && String::from_utf8_lossy(&a.stdout).contains("Hello, world!"),
        "project A: a `flake:` package must build host-side and run `hello`: {a_log}"
    );

    // Teeth 1: the flake output is in the SHARED store (host-side build), not only a per-project
    // store, which is the only one an in-cage build would write.
    let shared_store = data
        .path()
        .join("sbx")
        .join("store")
        .join("nix")
        .join("store");
    let listed = || -> std::collections::BTreeSet<std::ffi::OsString> {
        let entries = std::fs::read_dir(&shared_store).expect("list the shared store");
        entries
            .map(|e| e.expect("read the shared store").file_name())
            .collect()
    };
    let after_a = listed();
    assert!(
        after_a
            .iter()
            .any(|name| name.to_string_lossy().contains("hello")),
        "the flake output must be in the shared store (host-side build), not only the per-project \
         store — none found under {}",
        shared_store.display()
    );

    // Project B (fresh, different cwd, same data dir): reuses the shared build — `hello` runs there
    // too, a content-addressed cache hit rather than a rebuild.
    let b = launch(proj_b.path());
    let b_log = format!(
        "{}{}",
        String::from_utf8_lossy(&b.stderr),
        String::from_utf8_lossy(&b.stdout)
    );
    assert!(
        b.status.success() && String::from_utf8_lossy(&b.stdout).contains("Hello, world!"),
        "project B: a fresh project must reuse the shared host-side build and run `hello`: {b_log}"
    );
    let added: Vec<_> = listed().difference(&after_a).cloned().collect();
    assert!(
        added.is_empty(),
        "project B added to the shared store rather than reuse what A built: {added:?}"
    );
}

#[test]
fn an_inline_flake_builds_in_cage_and_an_edit_rebuilds() {
    // The load-bearing proof of the `[flakes.<name>]` inline-flake backend, in two phases.
    //
    // PHASE 1 (cold build): an app whose tool is an inline `[flakes.hello]` — a full `flake.nix`
    // written directly in the config — has that source staged, bound read-only into the cage, and
    // built with `nix build path:<dir>#<attr>` **in-cage** at the `sbx app` launch (the same
    // containment as a `flake:` package, applied to arbitrary inline build source). The flake pins
    // its nixpkgs input to a revision and builds `hello`; "Hello, world!" through the empty-netns
    // MITM proves the parse → stage → bind → in-cage build → out-link-on-PATH → run chain.
    //
    // PHASE 2 (edit → rebuild): the *same* app is re-launched after EDITING the inline flake to
    // produce a different `hello` (a script printing a marker). This is the property inline exists
    // for — editing the flake right in the config — and the one the name-keyed out-link would have
    // silently broken (the warm short-circuit would run the stale build). The out-link is keyed by
    // the source's content hash, so the edit rebuilds: the NEW marker must print and the OLD
    // "Hello, world!" must NOT. Same pinned nixpkgs input (cached from phase 1), so the rebuild
    // only compiles a tiny script.
    //
    // Short tags keep the egress socket under `SUN_LEN`. Skips (never fails) without sandbox or
    // network.
    let project = TmpDir::prefixed("r", "ifk-proj");
    let data = TmpDir::prefixed("r", "ifk-data");
    let state = TmpDir::prefixed("r", "ifk-state");
    const REV: &str = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    // `body` is the `default` output expression; the rest of the flake is fixed. A quoted heredoc
    // delimiter is not needed — the whole file is an sbx-owned literal here, no shell interpolation.
    // The system is this host's, as the launcher names it: a flake is evaluated pure, where
    // `builtins.currentSystem` does not exist.
    let arch = std::env::consts::ARCH;
    let toml = |body: &str| {
        format!(
            "[app.fk]\n\
             cmd = [\"hello\"]\n\
             [app.fk.flakes.hello]\n\
             flake = '''\n\
             {{\n\
               inputs.nixpkgs.url = \"github:NixOS/nixpkgs/{REV}\";\n\
               outputs = {{ self, nixpkgs }}:\n\
                 let pkgs = nixpkgs.legacyPackages.{arch}-linux;\n\
                 in {{ packages.{arch}-linux.default = {body}; }};\n\
             }}\n\
             '''\n\
             [app.fk.network]\n\
             mode = \"deny\"\n\
             allow = [\"cache.nixos.org\"]\n"
        )
    };
    let phase1 = toml("pkgs.hello");
    let phase2 = toml("pkgs.writeShellScriptBin \"hello\" \"echo INLINE-REBUILD-OK\"");
    std::fs::write(project.path().join(".sbx.toml"), &phase1).unwrap();

    // capability probe (untrusted → the default posture); also seeds the project store once.
    probe_or_skip!(
        "inline-flake e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping inline-flake e2e: the network is unreachable"
    );

    let trust = |project: &Path| {
        // Trust so the app's inline `[flakes]` and its network posture (both security fields) are
        // honored; editing the file re-arms the gate, hence trusting per phase.
        let t = sbx_in(
            project,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            t.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&t.stderr)
        );
    };
    let launch = || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["app", "run", "fk"],
        )
    };

    // PHASE 1 — cold in-cage build of the inline flake.
    trust(project.path());
    let cold = launch();
    let cold_log = format!(
        "{}{}",
        String::from_utf8_lossy(&cold.stderr),
        String::from_utf8_lossy(&cold.stdout)
    );
    if !cold.status.success() && transient_fetch_failure(&cold_log) {
        skip_unreachable!("skipping inline-flake e2e: transient nix download fault: {cold_log}");
        return;
    }
    assert!(
        cold.status.success() && String::from_utf8_lossy(&cold.stdout).contains("Hello, world!"),
        "phase 1: an inline `[flakes]` app must stage the flake, bind it read-only, build it in-cage \
         with `nix build path:<dir>#<attr>`, and run it: {cold_log}"
    );

    // PHASE 2 — edit the inline flake; the content-hash-keyed out-link must rebuild the NEW output.
    std::fs::write(project.path().join(".sbx.toml"), &phase2).unwrap();
    trust(project.path());
    let edited = launch();
    let edited_out = String::from_utf8_lossy(&edited.stdout).into_owned();
    let edited_log = format!("{}{edited_out}", String::from_utf8_lossy(&edited.stderr));
    if !edited.status.success() && transient_fetch_failure(&edited_log) {
        skip_unreachable!(
            "skipping inline-flake e2e: transient nix download fault on rebuild: {edited_log}"
        );
        return;
    }
    assert!(
        edited.status.success() && edited_out.contains("INLINE-REBUILD-OK"),
        "phase 2: editing the inline flake must rebuild (a fresh content hash → a new out-link the \
         warm short-circuit misses), so the NEW output runs: {edited_log}"
    );
    assert!(
        !edited_out.contains("Hello, world!"),
        "phase 2: the stale build must NOT run — an edited inline flake reusing the old out-link is \
         exactly the bug the content-hash keying prevents: {edited_log}"
    );
}

/// The logical store path the host-side data-dir out-link `<data>/sbx/gcroots/projects/<id>/<name>`
/// points at — the build a `nix:`/remote-`flake:` package was provisioned to (one project per data
/// dir here). `None` when no such out-link exists.
fn project_package_out_link_target(data: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(data.join("sbx/gcroots/projects"))
        .ok()?
        .flatten()
        .find_map(|e| std::fs::read_link(e.path().join(name)).ok())
}

/// `sbx gc` leaves the store of a project alone while a session runs in it, since its cage reads
/// that store, and says so. The session over, the same command collects.
#[test]
fn gc_refuses_the_project_a_session_runs_in() {
    let (project, data) = (TmpDir::new("r"), TmpDir::new("r"));
    probe_or_skip!(
        "gc beside a session",
        run_in(project.path(), data.path(), &["true"])
    );
    let gc = || {
        let out = sbx()
            .args(["gc", "--prune"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx gc");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let root = project.path().canonicalize().unwrap();
    common::write_session_record(data.path(), std::process::id(), "project", &root);
    let (code, told, said) = gc();
    assert_eq!(code, Some(1), "{told}{said}");
    assert!(
        said.contains("a sandbox is running in this project") && told.is_empty(),
        "{told}{said}"
    );

    std::fs::remove_dir_all(data.path().join("sbx/sessions")).unwrap();
    let (code, told, said) = gc();
    assert_eq!(code, Some(0), "{told}{said}");
    assert!(told.starts_with("sbx gc"), "{told}{said}");
}

/// Two apps of one project that give one name to two programs each root their own build, in a
/// directory of their own. Both are kept by `sbx gc --prune`, which drops the roots a project no
/// longer names, and by the sweep of the shared store that `--all` adds, which takes what no root
/// holds. In a directory they shared, the app launched second would replace the first one's
/// out-link, and the gc would hold only its build. Skips (never fails) without sandbox or network.
#[test]
fn two_apps_rooting_one_name_each_keep_their_own_build() {
    let project = TmpDir::prefixed("r", "two-apps-proj");
    let data = TmpDir::prefixed("r", "two-apps-data");
    let state = TmpDir::prefixed("r", "two-apps-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
         [app.alpha]\ncmd = [\"hello\"]\n[app.alpha.packages]\ncore = \"nix:hello\"\n\
         [app.beta]\ncmd = [\"cowsay\", \"moo\"]\n[app.beta.packages]\ncore = \"nix:cowsay\"\n",
    )
    .unwrap();
    probe_or_skip!(
        "two-apps e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping two-apps e2e: the binary cache is unreachable"
    );
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    for app in ["alpha", "beta"] {
        let Some(out) = trusted_launch("two-apps e2e", || {
            sbx_in(
                project.path(),
                data.path(),
                state.path(),
                &["app", "run", app],
            )
        }) else {
            return;
        };
        assert!(
            out.status.success(),
            "`{app}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let trees: Vec<PathBuf> = std::fs::read_dir(data.path().join("sbx/gcroots/projects"))
        .expect("the project's roots")
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(trees.len(), 1, "one project tree: {trees:?}");
    let target = |app: &str| {
        let link = trees[0].join("apps").join(app).join("core");
        std::fs::read_link(&link)
            .unwrap_or_else(|e| panic!("{}: {e}", link.display()))
            .to_string_lossy()
            .into_owned()
    };
    let (alpha, beta) = (target("alpha"), target("beta"));
    assert!(
        alpha.contains("-hello-"),
        "alpha roots its own program: {alpha}"
    );
    assert!(
        beta.contains("-cowsay-"),
        "beta roots its own program: {beta}"
    );
    assert!(
        trees[0].join("core").symlink_metadata().is_err(),
        "no app roots in the project's own directory"
    );
    let built = |target: &str| {
        let name = Path::new(target).file_name().expect("a store path");
        data.path().join("sbx/store/nix/store").join(name).exists()
    };
    assert!(
        built(&alpha) && built(&beta),
        "not in the store: {alpha} {beta}"
    );

    for verb in [&["gc", "--prune"][..], &["gc", "--all", "--prune"]] {
        let gc = sbx_in(project.path(), data.path(), state.path(), verb);
        let said = String::from_utf8_lossy(&gc.stderr);
        assert!(gc.status.success(), "sbx {verb:?} failed: {said}");
        assert_eq!(
            (target("alpha"), target("beta")),
            (alpha.clone(), beta.clone()),
            "{verb:?}"
        );
        assert!(
            built(&alpha) && built(&beta),
            "{verb:?} took a build that is rooted: {alpha} {beta}"
        );
    }
}

#[test]
fn a_locked_flake_package_builds_the_pinned_ref_host_side() {
    // The host-side locked-launch proof — the pin path, distinct from the floating one the
    // `..._builds_host_side_into_the_shared_store...` e2e proves. After `sbx upgrade` pins a
    // `flake:` package, a launch reads the per-project lock and builds the *locked* (narHash'd,
    // immutable) reference host-side into the shared store, rooted like a `nix:` tool. What is
    // shown is that a pinned project builds and runs its package, `hello` printing its greeting,
    // and that the launch wrote the data-dir out-link `<data>/sbx/gcroots/projects/<id>/hello`. The
    // declared reference names the revision it is pinned to, so either one would build this `hello`:
    // that the launch builds the pinned one is
    // `sandbox::flake::tests::a_launch_builds_a_flake_package_at_the_reference_its_lock_pins`.
    // Skips (never fails) without sandbox or network.
    let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    let project = TmpDir::prefixed("r", "lfk-proj");
    let data = TmpDir::prefixed("r", "lfk-data");
    let state = TmpDir::prefixed("r", "lfk-state");
    std::fs::write(
        project.path().join(".sbx.toml"),
        format!(
            "[packages]\nhello = \"flake:github:NixOS/nixpkgs/{rev}#hello\"\n\
             [network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n"
        ),
    )
    .unwrap();

    // capability probe (untrusted → the flake package is withheld); seeds the store.
    probe_or_skip!(
        "locked `flake:` e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping locked `flake:` e2e: the network is unreachable"
    );

    // trust so the flake package and the allowlist are honored.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // pin the flake package to its current revision (a host-side lock rewrite).
    // The roll reports a reference that failed to resolve on standard output and the channel's
    // failure on standard error, so both are read.
    let upgrade = || {
        let mut out = sbx_in(project.path(), data.path(), state.path(), &["upgrade"]);
        out.stderr.extend_from_slice(&out.stdout);
        out
    };
    let pinned = match common::probe_with(upgrade, common::metadata_fetch_fault) {
        common::Probe::Ran(pinned) => pinned,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping locked `flake:` e2e: a resolution failed on a download, twice ({why})"
            );
            return;
        }
        common::Probe::Incapable(log) => {
            need_reachable!(
                common::github_api_has_quota(),
                "skipping locked `flake:` e2e: github's api quota is spent, and the reference \
                 resolves through it ({log})"
            );
            panic!("`sbx upgrade` failed, and not on a download: {log}");
        }
    };
    let pin_log = String::from_utf8_lossy(&pinned.stderr);
    assert!(
        pin_log.contains("newly pinned"),
        "the flake package must pin: {pin_log}"
    );

    // launch: build the *locked* (narHash'd) ref host-side, run it.
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "hello"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    if !out.status.success() && transient_fetch_failure(&log) {
        skip_unreachable!("skipping locked `flake:` e2e: transient nix download fault: {log}");
        return;
    }
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Hello, world!"),
        "the locked flake ref must build host-side and run: {log}"
    );

    // Teeth: the pinned launch rooted the build in the host-side data-dir out-link (like a `nix:`
    // tool), pointing at hello's store path — not the retired in-cage out-link.
    let target = project_package_out_link_target(data.path(), "hello");
    assert!(
        target
            .as_deref()
            .is_some_and(|p| p.to_string_lossy().contains("hello")),
        "the pinned launch must root the host-side data-dir out-link for `hello` (got {target:?})"
    );
}

/// The single project store dir under `data` (these tests run one project).
fn project_store_dir(data: &Path) -> Option<PathBuf> {
    std::fs::read_dir(data.join("sbx").join("projects"))
        .ok()?
        .flatten()
        .map(|e| e.path().join("store"))
        .find(|p| p.exists())
}
/// Whether mise installed `tool` (its backend-munged directory name, e.g. `nix-jq`) into the
/// project home's own pool, with at least one concrete version entry rather than a bare
/// placeholder. The filesystem answer to "did the self-equip actually install", which no wording in
/// a tool's own log can give: mise says "installed" in messages that mean the opposite, and the
/// project store is no witness on its own either — a tool that is *also* in the base userland (jq
/// is) sits there whether or not mise ever ran. Taken together they are: the pool entry proves mise
/// ran, and its target being in *this project's* store proves what it installed landed there.
fn project_home_mise_installed(data: &Path, tool: &str) -> bool {
    for project in project_trees(data) {
        let installs = project.join("home/.local/share/mise/installs").join(tool);
        let Ok(versions) = std::fs::read_dir(&installs) else {
            continue;
        };
        for v in versions.flatten() {
            if !v
                .file_name()
                .to_string_lossy()
                .starts_with(|c: char| c.is_ascii_digit())
            {
                continue;
            }
            // A `nix:` tool's version entry is a **symlink into the cage's `/nix`**, which is the
            // project's own store bound there — so it dangles when read from the host, and asking
            // `is_dir()` (which follows it) would answer "not installed" on any host whose real
            // `/nix/store` happens not to hold that exact derivation. Resolve it the way the
            // layout actually works: read the link and look for its basename in the project store.
            let target = match std::fs::read_link(v.path()) {
                // A plain directory (a non-nix backend installs into the pool itself) is the
                // artifact, with nothing to cross-check.
                Err(_) if v.path().is_dir() => return true,
                Err(_) => continue,
                Ok(t) => t,
            };
            // `1`, `1.8` and `latest` point at the version entry beside them; only the absolute
            // store path is the artifact.
            if !target.is_absolute() {
                continue;
            }
            if in_store(&project.join("store"), &target) {
                return true;
            }
        }
    }
    false
}

/// Every mise install pool under `data`, with what is in it — for the failure message of a
/// [`project_home_mise_installed`] check. A bare "did not install" says nothing about *where* it
/// landed instead, which is the only question worth asking when a tool reports success and the
/// pool is empty: a wrong scope (the app-global pool) and a wrong version name look identical
/// through a boolean.
fn describe_mise_pools(data: &Path) -> String {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<String>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == "installs") {
                // One level past the pool: the check is for a *version* directory under the tool,
                // so a tool directory that exists but holds no version is the interesting failure
                // and a listing that stopped at the pool could not tell it from a missing tool.
                let listed: Vec<String> = std::fs::read_dir(&p)
                    .map(|es| {
                        es.flatten()
                            .map(|c| {
                                let versions: Vec<String> = std::fs::read_dir(c.path())
                                    .map(|vs| {
                                        vs.flatten()
                                            .map(|v| v.file_name().to_string_lossy().into_owned())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                format!("{}{versions:?}", c.file_name().to_string_lossy())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                out.push(format!("  {} -> {listed:?}", p.display()));
            } else if p.is_dir() {
                walk(&p, depth - 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(&data.join("sbx"), 12, &mut out);
    if out.is_empty() {
        format!("no mise install pool anywhere under {}", data.display())
    } else {
        format!("mise install pools found:\n{}", out.join("\n"))
    }
}

/// Whether `path` (a logical `/nix/store/<hash>-name`) is physically present in `store_dir`.
fn in_store(store_dir: &Path, path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| store_dir.join("nix/store").join(name).exists())
}

#[test]
fn a_path_with_no_basename_is_in_no_store() {
    // A mise version entry is a link the cage wrote, so its target can be anything, `/` included.
    assert!(!in_store(Path::new("/nonexistent"), Path::new("/")));
}

#[test]
fn sbx_gc_keeps_a_current_flake_build_and_reclaims_a_rolled_away_one() {
    // The live proof of `sbx gc` for a host-side `flake:` package, in two phases pinning the one
    // property that matters: `sbx gc --prune` must KEEP the current build and reclaim the one a roll
    // superseded. A host-side flake is provisioned like a `nix:` tool — its build lands in the shared
    // store, is seeded into the per-project store (with a seed root), and is rooted host-side by a
    // data-dir out-link `<data>/sbx/gcroots/projects/<id>/hello` (not an in-cage `sbx-flake-hello`
    // root — only an inline `[flakes]` writes one now).
    //   Phase 1 (KEEP): build `hello`, `sbx gc --prune` with `hello` current — the build SURVIVES, and
    //            a seeded base (glibc) path survives too.
    //   Phase 2 (ROLL re-point): change the package's flake ref to a genuinely-distinct target under
    //            the *same* package name (`#hello` → `#figlet`), relaunch (the `hello` out-link
    //            re-points to the new build), `sbx gc --prune` — the OLD build is COLLECTED and the NEW
    //            one KEPT, in one pass, through the same superseded-root reconciliation a `nix:`
    //            rebuild uses. (A *removed* package's reclamation is covered at the unit level by
    //            `prune_project_package_roots_keeps_declared_and_multi_output_siblings`.)
    // Skips (never fails) without sandbox or network.
    let rev = "9ae611a455b90cf061d8f332b977e387bda8e1ca";
    let project = TmpDir::prefixed("r", "gc-proj");
    let data = TmpDir::prefixed("r", "gc-data");
    let state = TmpDir::prefixed("r", "gc-state");
    let cfg = |attr: &str| {
        format!(
            "[packages]\nhello = \"flake:github:NixOS/nixpkgs/{rev}#{attr}\"\n\
             [network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n"
        )
    };
    std::fs::write(project.path().join(".sbx.toml"), cfg("hello")).unwrap();

    probe_or_skip!("sbx gc e2e", run_in(project.path(), data.path(), &["true"]));
    need_reachable!(
        cache_reachable(),
        "skipping sbx gc e2e: the network is unreachable"
    );

    let trust = |proj: &Path| {
        let t = sbx_in(
            proj,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"],
        );
        assert!(
            t.status.success(),
            "sbx trust failed: {}",
            String::from_utf8_lossy(&t.stderr)
        );
    };
    trust(project.path());

    // Build the flake package host-side. Floating is enough — no pin needed.
    let Some(built) = trusted_launch("sbx gc e2e", || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "hello"],
        )
    }) else {
        return;
    };
    assert!(
        String::from_utf8_lossy(&built.stdout).contains("Hello, world!"),
        "the package the launch built must run: {}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );

    let store_dir = project_store_dir(data.path()).expect("project store");
    let hello_path =
        project_package_out_link_target(data.path(), "hello").expect("hello out-link target");
    assert!(
        in_store(&store_dir, &hello_path),
        "the flake build is not in the project store before gc: {hello_path:?}"
    );
    // A seeded base (glibc) seed root — the survival witness across both phases. A seed root's file
    // name is the store-path basename, so `-glibc-` locates it.
    let gcroots = store_dir.join("nix/var/nix/gcroots");
    let base_name = std::fs::read_dir(&gcroots)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .find(|n| n.to_string_lossy().contains("-glibc-"))
        .expect("a seeded glibc root");
    let base_path = std::fs::read_link(gcroots.join(&base_name)).unwrap();

    // ---- Phase 1: gc with `hello` still current — the build must SURVIVE. ----
    let gc1 = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["gc", "--prune"],
    );
    let gc1_log = format!(
        "{}{}",
        String::from_utf8_lossy(&gc1.stderr),
        String::from_utf8_lossy(&gc1.stdout)
    );
    assert!(
        gc1.status.success(),
        "sbx gc --prune (phase 1) failed: {gc1_log}"
    );
    assert!(
        in_store(&store_dir, &hello_path),
        "the CURRENT flake build was collected by gc — host-side rooting did not hold: \
         {hello_path:?}\n{gc1_log}"
    );
    assert!(
        in_store(&store_dir, &base_path),
        "a seeded base path was collected by gc: {base_path:?}\n{gc1_log}"
    );

    // ---- Phase 2: roll the package's flake ref to a genuinely-distinct target under the same name
    // (`#hello` → `#figlet`), relaunch (the out-link re-points), then gc: the OLD build is collected
    // and the NEW one kept, via the same superseded-root reconciliation a `nix:` rebuild uses. ----
    std::fs::write(project.path().join(".sbx.toml"), cfg("figlet")).unwrap();
    trust(project.path());
    // Relaunch: re-provision host-side (target changed → the stamp misses → a rebuild), re-pointing
    // the `hello` out-link at figlet's build. `true` is enough — provisioning is what re-points, and
    // the rolled-to package provides `figlet`, not `hello`, so we do not run it by name.
    let relaunch = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    let relaunch_log = format!(
        "{}{}",
        String::from_utf8_lossy(&relaunch.stderr),
        String::from_utf8_lossy(&relaunch.stdout)
    );
    if !relaunch.status.success() && transient_fetch_failure(&relaunch_log) {
        skip_unreachable!(
            "skipping sbx gc e2e: transient nix download fault on the roll: {relaunch_log}"
        );
        return;
    }
    assert!(
        relaunch.status.success(),
        "the rolled flake ref must build host-side: {relaunch_log}"
    );

    let figlet_path =
        project_package_out_link_target(data.path(), "hello").expect("re-pointed out-link target");
    assert_ne!(
        figlet_path, hello_path,
        "the roll must re-point the `hello` out-link at a genuinely-distinct build (still \
         {hello_path:?})"
    );
    assert!(
        in_store(&store_dir, &figlet_path),
        "the rolled-to build is not in the project store: {figlet_path:?}"
    );

    let gc2 = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["gc", "--prune"],
    );
    let gc2_log = format!(
        "{}{}",
        String::from_utf8_lossy(&gc2.stderr),
        String::from_utf8_lossy(&gc2.stdout)
    );
    assert!(
        gc2.status.success(),
        "sbx gc --prune (phase 2) failed: {gc2_log}"
    );
    // The OLD (rolled-away) build is collected; the NEW build and the base survive.
    assert!(
        !in_store(&store_dir, &hello_path),
        "the rolled-away flake build was not collected: {hello_path:?}\n{gc2_log}"
    );
    assert!(
        in_store(&store_dir, &figlet_path),
        "gc collected the CURRENT (rolled-to) flake build: {figlet_path:?}\n{gc2_log}"
    );
    assert!(
        in_store(&store_dir, &base_path),
        "gc dropped a current base path: {base_path:?}\n{gc2_log}"
    );
}

#[test]
fn sbx_projects_rm_dead_reaps_a_deleted_projects_tree() {
    // The live proof of `sbx projects rm --dead --yes --gc` (the cross-project dead-tree reap plus
    // the chained shared-store collection), through the real binary. A launch records the project's
    // canonical path in a `<data>/projects/<id>/project` marker and seeds the project's own
    // (read-only, 0555) nix store; once the project directory is deleted, `sbx projects rm --dead`
    // reads that marker, sees the path is gone (its parent — the scratch root — still present), and
    // reclaims the whole tree (store dirs and all, which is why the reaper forces them writable).
    // `--gc` then runs the shared-store collection in the same command. Skips (never fails) without
    // sandbox or network.
    use std::os::unix::ffi::OsStrExt;
    let project = TmpDir::prefixed("r", "gca-proj");
    let scratch = TmpDir::prefixed("r", "gca-scratch");
    let data = TmpDir::prefixed("r", "gca-data");
    let state = TmpDir::prefixed("r", "gca-state");

    // A launch seeds the store and writes the marker; the probe both checks sandbox capability and
    // does that seeding.
    probe_or_skip!(
        "sbx projects rm --dead e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    need_reachable!(
        cache_reachable(),
        "skipping sbx projects rm --dead e2e: the network is unreachable"
    );

    // The launch created exactly one project tree; capture it and confirm its marker records the
    // project's canonical path (the part-1 marker, proven end-to-end through the binary).
    let projects = data.path().join("sbx").join("projects");
    let tree = std::fs::read_dir(&projects)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("a project tree after a launch");
    let marker = std::fs::read(tree.join("project")).expect("the project marker");
    let canonical = project.path().canonicalize().unwrap();
    assert_eq!(
        std::ffi::OsStr::from_bytes(&marker),
        canonical.as_os_str(),
        "the marker must record the project's canonical path"
    );

    // A removal of the tree cut short once every directory has left its name, with each file still
    // at its own: the next launch sets the project up again, removes what was left, and runs.
    let directories = || -> Vec<PathBuf> {
        std::fs::read_dir(&tree)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir())
            .collect()
    };
    for (n, dir) in directories().into_iter().enumerate() {
        std::fs::rename(dir, tree.join(format!(".sbx-removing-{n:032x}"))).unwrap();
    }
    assert!(!tree.join("store").exists() && tree.join("store.lock").is_file());
    let again = run_in(project.path(), data.path(), &["true"]);
    let said = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{said}");
    assert!(
        said.contains("removing what an unfinished removal left of this project's tree"),
        "{said}"
    );
    assert!(tree.join("store/nix/store").is_dir(), "{said}");
    let left = directories();
    assert!(
        !left
            .iter()
            .any(|dir| dir.to_string_lossy().contains(".sbx-removing-")),
        "{left:?}"
    );

    // Delete the project directory — but not its parent (the scratch root), so the reap treats it
    // as a deleted project, not an unmounted drive.
    std::fs::remove_dir_all(project.path()).unwrap();

    // Reap from a separate scratch directory (`sbx projects rm` never seeds or sweeps a current
    // project, so the scratch dir just gives the command a cwd): the dead tree is reclaimed by the
    // `--dead` sweep, and `--gc` chains the shared-store collection.
    let gc = sbx_in(
        scratch.path(),
        data.path(),
        state.path(),
        &["projects", "rm", "--dead", "--yes", "--gc"],
    );
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&gc.stderr),
        String::from_utf8_lossy(&gc.stdout)
    );
    assert!(
        gc.status.success(),
        "sbx projects rm --dead --yes --gc failed: {log}"
    );
    assert!(
        !tree.exists(),
        "the deleted project's tree (read-only store and all) was not reclaimed: {tree:?}\n{log}"
    );
    assert!(
        String::from_utf8_lossy(&gc.stdout).contains(&canonical.display().to_string()),
        "the reap should name the reclaimed project path: {log}"
    );
    // The dead tree was the only one; `sbx projects rm` seeds nothing, so after the reap the
    // projects directory is left empty.
    let remaining = std::fs::read_dir(&projects)
        .map(|d| {
            d.flatten()
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        remaining, 0,
        "a project tree survived the --dead reap\n{log}"
    );

    // The shared-store gc pass ran (its own line) and must NOT have collected the live base: the
    // global channel revision is still locked, so its base gc root and closure survive. (A near
    // no-op here — there are no stale revisions — but it exercises the seeder flock, the live-set
    // computation, the gcroot scan, and `nix-store --gc` on the real shared store.)
    assert!(
        String::from_utf8_lossy(&gc.stdout).contains("shared store"),
        "the shared-store gc pass did not run: {log}"
    );
    let base_gcroots = data.path().join("sbx/gcroots/base");
    assert!(
        std::fs::read_dir(&base_gcroots)
            .map(|d| d.flatten().any(|e| e.path().is_dir()))
            .unwrap_or(false),
        "the live base channel's gc root was collected by the shared-store gc: {base_gcroots:?}\n{log}"
    );
    let shared_paths = data.path().join("sbx/store/nix/store");
    assert!(
        std::fs::read_dir(&shared_paths)
            .map(|d| d.flatten().next().is_some())
            .unwrap_or(false),
        "the shared store was emptied — the live base closure was wrongly collected: {shared_paths:?}\n{log}"
    );
}

#[test]
fn a_secret_is_resolved_host_side_and_never_enters_the_cage() {
    // The integration neither the unit nor the proxy tests can reach: a trusted `[secret]` entry
    // under a network allowlist must be resolved *host-side* and wired into the egress proxy
    // without the plaintext ever entering the cage. So `printenv` inside the cage must show neither
    // the source variable's name nor its value — the launch carries the credential only through the
    // proxy, never the sandbox environment. (The complementary "it reaches the upstream" half is
    // proven by the in-crate proxy TLS-MITM tests; this is the no-leak half, which needs no echo
    // service and no successful egress.) Skips (never fails) when the host cannot sandbox.
    let project = TmpDir::prefixed("r", "secret-proj");
    let data = TmpDir::prefixed("r", "secret-data");
    let state = TmpDir::prefixed("r", "secret-state");
    let secret_value = "sbx-e2e-secret-must-not-leak-4b7x";
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [observe]\nrecord = true\n\n\
         [secret.\"cache.nixos.org\"]\nfrom = \"env://SBX_E2E_SECRET\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    )
    .unwrap();

    // capability probe (untrusted → the secret is dropped): seeds the base store and
    // confirms the host can sandbox; otherwise skip.
    probe_or_skip!(
        "secret no-leak e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // trust the project so its secret (a security field) is honored.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // `sbx config` confirms the secret is honored host-side (not silently dropped), so the
    // cage-absence below is meaningful — and it must show the source by locator, never a value.
    let cfg = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["config", "show"],
    );
    let cfg_out = String::from_utf8_lossy(&cfg.stdout);
    assert!(
        cfg_out.contains("Authorization -> https://cache.nixos.org")
            && cfg_out.contains("from env SBX_E2E_SECRET"),
        "the trusted secret was not honored by `sbx config`: {cfg_out}"
    );

    // the launch: `printenv` inside the cage, with the secret set in sbx's environment. The
    // launch must succeed (the secret resolved and wired without error), and the cage env must
    // contain neither the source variable's name nor its value.
    let env_out = sbx()
        .args(["run", "--", "printenv"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SECRET", secret_value)
        .output()
        .expect("spawn sbx run");
    assert!(
        env_out.status.success(),
        "the launch with a wired secret failed: {}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let cage_env = String::from_utf8_lossy(&env_out.stdout);
    assert!(
        !cage_env.contains("SBX_E2E_SECRET"),
        "the secret's source variable leaked into the cage env: {cage_env}"
    );
    let said = String::from_utf8_lossy(&env_out.stderr);
    assert!(!said.contains(secret_value), "the launch says it: {said}");
    assert!(
        !cage_env.contains(secret_value),
        "the secret value leaked into the cage env"
    );

    // A cage that learned the value elsewhere puts it on a command line, which the session records:
    // what is kept on disk names the secret in its place, in the record and in every other file the
    // launch wrote.
    let command = format!("sh -c 'sleep 2; : {secret_value}'; echo done");
    let recorded = sbx()
        .args(["run", "--observe", "--", "sh", "-c", &command])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_SECRET", secret_value)
        .output()
        .expect("spawn sbx run");
    let said = String::from_utf8_lossy(&recorded.stderr);
    assert!(recorded.status.success(), "{said}");
    // The feed on the terminal names it as well.
    assert!(!said.contains(secret_value), "{said}");
    assert!(
        said.contains("[sbx:exec] sh -c sleep 2; : ${cache.nixos.org}"),
        "{said}"
    );
    let mut records = String::new();
    let mut dirs = vec![data.path().to_path_buf(), state.path().to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let kind = entry.file_type().unwrap();
            // What nix put in a store is what it downloaded.
            if kind.is_dir() && entry.file_name() != "nix" {
                dirs.push(entry.path());
            } else if kind.is_file() {
                let Ok(held) = std::fs::read(entry.path()) else {
                    continue;
                };
                let held = String::from_utf8_lossy(&held);
                assert!(!held.contains(secret_value), "{:?}", entry.path());
                if entry.file_name().to_string_lossy().starts_with("record-") {
                    records.push_str(&held);
                }
            }
        }
    }
    let line = records.lines().find(|line| line.contains("sleep 2"));
    let line = line.unwrap_or_else(|| panic!("the command is not recorded: {records}"));
    assert!(line.contains(": ${cache.nixos.org}"), "{line}");
}

#[test]
fn a_resolver_plugin_resolves_a_secret_host_side_and_never_enters_the_cage() {
    // The full seam no in-crate test crosses: a resolver plugin *installed on disk* under
    // `<data>/plugins/<name>/` is discovered by `PluginRegistry::load`, claimed by a trusted
    // project's `[secret]` `from`, and run host-side in its own bwrap cage by the launcher — the
    // plaintext wired into the egress proxy, never the sandbox environment. So a launch that runs
    // the resolver must succeed, and `printenv` inside the cage must show neither the locator nor
    // the resolved value. Skips (never fails) when the host cannot sandbox.
    let project = TmpDir::prefixed("r", "rplugin-proj");
    let data = TmpDir::prefixed("r", "rplugin-data");
    let state = TmpDir::prefixed("r", "rplugin-state");
    let secret_value = "sbx-plugin-e2e-secret-7q2z";

    // install a resolver plugin: a manifest plus an executable that returns a constant plaintext.
    // (`PluginRegistry::load` reads `<XDG_DATA_HOME>/sbx/plugins`.)
    let plugin_dir = data.path().join("sbx/plugins/myresolver");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(
        plugin_dir.join("plugin.toml"),
        "name = \"myresolver\"\ntype = \"resolver\"\nscheme = \"myscheme\"\nexec = \"resolve\"\n",
    )
    .unwrap();
    let exec = plugin_dir.join("resolve");
    std::fs::write(&exec, format!("#!/bin/sh\nprintf '%s' '{secret_value}'\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [secret.\"cache.nixos.org\"]\nfrom = \"myscheme://github/token\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    )
    .unwrap();

    // capability probe (untrusted → the secret is dropped): seeds the store, confirms sandbox.
    probe_or_skip!(
        "resolver-plugin e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // `sbx config` shows the plugin-backed source honored, by scheme + locator (never a value).
    let cfg = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["config", "show"],
    );
    let cfg_out = String::from_utf8_lossy(&cfg.stdout);
    assert!(
        cfg_out.contains("Authorization -> https://cache.nixos.org")
            && cfg_out.contains("from myscheme github/token"),
        "the plugin-backed secret was not honored by `sbx config`: {cfg_out}"
    );

    // the launch resolves the secret by *running the plugin host-side*; it must succeed, and the
    // cage env must contain neither the locator nor the resolved value.
    let env_out = sbx()
        .args(["run", "--", "printenv"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx run");
    assert!(
        env_out.status.success(),
        "the launch running the resolver plugin failed: {}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let cage_env = String::from_utf8_lossy(&env_out.stdout);
    assert!(
        !cage_env.contains(secret_value),
        "the resolved secret value leaked into the cage env"
    );
    assert!(
        !cage_env.contains("github/token"),
        "the secret's locator leaked into the cage env: {cage_env}"
    );

    // The plugin is what gave it: one that refuses stops the launch.
    std::fs::write(&exec, "#!/bin/sh\nexit 7\n").unwrap();
    let refused = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "true"],
    );
    assert!(!refused.status.success(), "the plugin was not asked");
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        said.contains("the `myscheme` resolver plugin failed"),
        "{said}"
    );
}

#[test]
fn an_outbound_secret_is_refused_at_the_proxy() {
    // The outbound tripwire end to end through the real binary: under a trusted network allowlist
    // with a `[secret]` entry, a request that carries the secret value verbatim is refused *at the
    // proxy* (block, never strip) — even toward the allowed host the secret is scoped to — so a
    // credential the agent obtained out of band (a reflecting upstream) cannot be re-exfiltrated in
    // the clear. The cage never holds the value; the test hardcodes it to play an agent that
    // learned it. The refusal fires before any DNS/connect, so it holds offline; the positive
    // control (a clean fetch still works) is gated on the cache being reachable. Skips (never
    // fails) when the host cannot sandbox.
    let project = TmpDir::prefixed("r", "leak-proj");
    let data = TmpDir::prefixed("r", "leak-data");
    let state = TmpDir::prefixed("r", "leak-state");
    // a filename-safe value (it rides in a URL path below) that appears nowhere in normal traffic
    let secret_value = "sbx-e2e-leak-canary-9z3k";
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\n\
         [secret.\"cache.nixos.org\"]\nfrom = \"env://SBX_E2E_LEAK\"\n\
         header = \"Authorization\"\ntype = \"bearer\"\n",
    )
    .unwrap();

    // capability probe (also seeds the store, so a later failure is a real fault, not a cold cage)
    probe_or_skip!(
        "outbound-secret e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // trust the project so its secret + allowlist (security fields) are honored
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // EXFIL (teeth): the cage sends the secret value verbatim in the request URL toward the
    // ALLOWED host. The proxy's tripwire refuses it with a 403 before any fetch — the refusal is
    // local to the proxy, so this holds even offline (no DNS/connect happens).
    let exfil_url = format!("https://cache.nixos.org/{secret_value}");
    let exfil = sbx()
        .args([
            "run",
            "--",
            "curl",
            "-sS",
            "-w",
            "\nC=%{http_code}",
            &exfil_url,
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_LEAK", secret_value)
        .output()
        .expect("spawn sbx run");
    // The reason is asked for beside the status: the cache could answer a 403 of its own.
    let refused = String::from_utf8_lossy(&exfil.stdout);
    assert!(
        refused.contains("C=403") && refused.contains("outbound credential leak refused"),
        "an outbound secret must be refused with a 403 at the proxy: {refused}{}",
        String::from_utf8_lossy(&exfil.stderr)
    );

    // CONTROL: a clean request to the same allowed host still works, so the tripwire is not a
    // blanket block. Gated on the cache being reachable (this one genuinely fetches).
    need_reachable!(
        cache_reachable(),
        "skipping the outbound-secret positive control: the binary cache is unreachable"
    );
    let clean = sbx()
        .args([
            "run",
            "--",
            "nix-prefetch-url",
            "--type",
            "sha256",
            "https://cache.nixos.org/nix-cache-info",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_E2E_LEAK", secret_value)
        .output()
        .expect("spawn sbx run");
    assert!(
        clean.status.success(),
        "a clean allowed request must still succeed: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert!(
        String::from_utf8_lossy(&clean.stdout)
            .contains("15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c"),
        "the clean control fetch did not return the expected hash: {}",
        String::from_utf8_lossy(&clean.stdout)
    );
}

/// Check that the cage of `launch`, a command that sleeps, runs under a task cap of `cap`.
///
/// The cap is read from the host, off the scope that holds the command ([`cage_scope_tasks_max`]).
/// It is polled until it reads `cap`, and judged on the last value it carried: a scope with another
/// cap, or none at all where `sbx doctor` says a launch is given one, is a limit lost on its way.
/// Skips (does not fail) where a launch is given no task cap: no systemd user scope, or a user
/// manager that delegates no `pids` controller.
fn assert_task_cap(what: &str, project: &Path, data: &Path, launch: &mut Command, cap: &str) {
    if !scope_properties(project, data).is_some_and(|given| given.contains("TasksMax=")) {
        skip_incapable!("skipping {what}: a launch is given no task cap on this host");
        return;
    }
    let (mut child, said) = in_background(launch, data);
    let mut carried = None;
    // Long enough for a launch to reach the point where its scope exists: the capability probe
    // primed the store, but the cage still has to be assembled before systemd has anything to place.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    common::procs::wait_until(deadline, || {
        if let Some(value) = cage_scope_tasks_max(child.id()) {
            carried = Some(value);
        }
        carried.as_deref() == Some(cap) || !matches!(child.try_wait(), Ok(None))
    });
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        carried.as_deref(),
        Some(cap),
        "{what}: the cage's scope does not carry the task cap it was given; the launch said: {}",
        std::fs::read_to_string(&said).unwrap_or_default()
    );
}

/// Start `launch` in the background with its standard error kept in a file under `data`, for a test
/// to quote when the launch does not do what it waits for. A pipe nobody reads would stop a launch
/// that fills it.
fn in_background(launch: &mut Command, data: &Path) -> (std::process::Child, PathBuf) {
    let said = data.join("background.stderr");
    let kept = std::fs::File::create(&said).expect("create the background launch's error file");
    let child = launch
        .stdout(std::process::Stdio::null())
        .stderr(kept)
        .spawn()
        .expect("spawn the background sbx");
    (child, said)
}

/// Wait for the payload of the background session `agent` to satisfy `ready`, and fail once the
/// session has ended without it or the deadline has passed: the host has just run a cage, so a
/// session that does not come up is a defect of the launch. The failure quotes what the launch said
/// and the processes it left.
fn wait_for_payload(
    what: &str,
    agent: &mut std::process::Child,
    said: &Path,
    project: &Path,
    ready: impl Fn(u32) -> bool,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let session = agent.id();
    let mut up = false;
    common::procs::wait_until(deadline, || {
        up = cage_payload_pid(session, project).is_some_and(&ready);
        up || !matches!(agent.try_wait(), Ok(None))
    });
    if up {
        return;
    }
    let left = process_tree_report(session);
    let _ = agent.kill();
    let _ = agent.wait();
    panic!(
        "{what}: the background session's payload never came up; the launch said: {}\nand left:\n{left}",
        std::fs::read_to_string(said).unwrap_or_default()
    );
}

/// The cage runs inside a transient systemd scope carrying the anti-DoS resource limits: with
/// nothing configured, the built-in task cap, through the full launch path. Skips as
/// [`assert_task_cap`] says, and where the host cannot sandbox.
#[test]
fn the_cage_runs_under_a_resource_limit_scope() {
    const TASK_CAP: &str = "16384"; // mirrors sandbox::cgroup::TASKS_MAX
    let project = TmpDir::prefixed("r", "cg-proj");
    let data = TmpDir::prefixed("r", "cg-data");

    // capability probe (also primes the base userland so the sleep launches fast)
    probe_or_skip!(
        "resource-limit e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    assert_task_cap(
        "resource-limit e2e",
        project.path(),
        data.path(),
        sbx()
            .args(["run", "--", "sleep", "90"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
        TASK_CAP,
    );
}

/// A trusted `[limits]` override reaches the cage's scope. A project lowers the task cap to a
/// value distinct from the built-in default, trusts it (the limits are a security field), then
/// launches; the cage's host-visible `pids.max` equal to the *override* — not the default — is
/// conclusive proof the config threaded through resolve → `cgroup::wrap` → the systemd scope.
#[test]
fn a_trusted_limits_override_lands_in_the_cage_scope() {
    const OVERRIDE_CAP: &str = "4096"; // distinct from the default sandbox::cgroup::TASKS_MAX (16384)
    let project = TmpDir::prefixed("r", "cglim-proj");
    let data = TmpDir::prefixed("r", "cglim-data");
    let state = TmpDir::prefixed("r", "cglim-state");

    // A trusted project lowers the task cap below the default. `[limits]` is a security field,
    // honored only after `sbx trust`.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[limits]\ntasks_max = 4096\n",
    )
    .unwrap();

    // Capability probe (also primes the base userland so the measured launch starts fast). It runs
    // before the trust step, which is fine — it only checks the host can sandbox.
    probe_or_skip!(
        "limits-override e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    );

    // Trust the project so its `[limits]` override applies.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    assert_task_cap(
        "limits-override e2e",
        project.path(),
        data.path(),
        sbx_session_in(project.path(), data.path(), state.path())
            .args(["run", "--", "sleep", "90"]),
        OVERRIDE_CAP,
    );
}

/// Every call the denylist answers with `ENOSYS`. That action has a filter of its own, which a
/// launch loads only while a call is left in it, so lifting all of them shows as one filter fewer.
const EVERY_ENOSYS_CALL: &str = "clone3,open_tree,open_tree_attr,move_mount,fsopen,fsconfig,\
                                 fsmount,fspick,mount_setattr";

/// A seccomp relaxation reaches the filters the cage runs under, from a trusted `[seccomp] allow`
/// and from the one-shot `--seccomp` alike: the config → spec → `memfds(&policy)` → bwrap
/// `--add-seccomp-fd` chain a `build_spec` unit test cannot cover.
///
/// Read off the number of filters the cage's own process carries ([`EVERY_ENOSYS_CALL`]), against
/// the number it carries with the relaxation withheld. A cage under the whole denylist runs every
/// base tool, so a command that merely succeeds says nothing of whether the relaxation arrived. What
/// a filter then allows is proven in `src/sandbox/seccomp.rs`'s real-cage tests.
#[test]
fn a_seccomp_relaxation_reaches_the_filters_of_the_cage() {
    let project = TmpDir::prefixed("r", "sec-proj");
    let data = TmpDir::prefixed("r", "sec-data");
    let state = TmpDir::prefixed("r", "sec-state");

    // Whole-syscall lifts comma-separated in one string beside a fine-grained selector: the union
    // of both must thread through. `[seccomp]` is a security field, so it applies only after
    // `sbx trust`.
    std::fs::write(
        project.path().join(".sbx.toml"),
        format!("[seccomp]\nallow = [\"{EVERY_ENOSYS_CALL}\", \"clone:newns\"]\n"),
    )
    .unwrap();
    let count = "id -un; awk '/^Seccomp_filters:/{print $2}' /proc/self/status";
    let filters = |out: &Output| -> u32 {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let filters = stdout
            .strip_prefix("sandbox\n")
            .and_then(|count| count.trim().parse().ok());
        filters.unwrap_or_else(|| {
            panic!(
                "the cage must run as its own identity and count its filters: {stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
    };

    // Capability probe (also seeds the base userland), and the count with the project's relaxation
    // withheld for want of trust.
    let withheld = probe_or_skip!(
        "seccomp-relaxation e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", count],
        )
    );
    let whole = filters(&withheld);

    // The one-shot flag is trusted by invocation, so it applies while the project's own is withheld.
    let flagged = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--seccomp",
            EVERY_ENOSYS_CALL,
            "--",
            "sh",
            "-c",
            count,
        ],
    );
    assert_eq!(
        filters(&flagged) + 1,
        whole,
        "`--seccomp` must reach the cage's filters"
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let configured = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", count],
    );
    assert_eq!(
        filters(&configured) + 1,
        whole,
        "a trusted `[seccomp] allow` must reach the cage's filters"
    );
}

/// A trusted `[devices]` grant binds a real host device into the cage — the
/// config→resolve→build_spec→`Mount::DevBind`→bwrap `--dev-bind-try` thread a unit test cannot reach.
/// Teeth: the device is ABSENT from the default minimal `/dev` (the untrusted probe launch, whose
/// grant is dropped), and PRESENT only after the project is trusted so the grant applies — so the
/// device appears solely because of the grant. Skips if the host cannot sandbox, or if none of the
/// candidate devices exists on this host.
#[test]
fn a_trusted_devices_grant_binds_a_host_device_into_the_cage() {
    // A device present on this host but absent from bwrap's minimal /dev (null/zero/tty…).
    let Some(device) = ["/dev/net/tun", "/dev/fuse", "/dev/kvm", "/dev/dri"]
        .into_iter()
        .find(|d| std::path::Path::new(d).exists())
    else {
        skip_incapable!("skipping devices e2e: no candidate host device present");
        return;
    };

    let project = TmpDir::prefixed("r", "dev-proj");
    let data = TmpDir::prefixed("r", "dev-data");
    let state = TmpDir::prefixed("r", "dev-state");

    std::fs::write(
        project.path().join(".sbx.toml"),
        format!("[devices]\nallow = [\"{device}\"]\n").as_bytes(),
    )
    .unwrap();
    let check = format!("test -e {device} && echo DEV-PRESENT || echo DEV-ABSENT");

    // Untrusted probe (also seeds the base userland): the grant is dropped, so the device is ABSENT
    // in the minimal /dev. A failed launch means the host cannot sandbox → skip.
    let probe = probe_or_skip!(
        "devices e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", check.as_str()],
        )
    );
    assert!(
        String::from_utf8_lossy(&probe.stdout).contains("DEV-ABSENT"),
        "the untrusted (dropped) grant must leave the device out of the minimal /dev:\n{}",
        String::from_utf8_lossy(&probe.stdout)
    );

    // Trust the project so its `[devices]` grant applies.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The device is now bound into the cage — the whole thread landed at a real `--dev-bind-try`.
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", check.as_str()],
    );
    assert!(
        out.status.success(),
        "a trusted devices grant must launch a working cage; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("DEV-PRESENT"),
        "the trusted `[devices]` grant must bind {device} into the cage:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// What sbx warned of the best-effort provisioning a launch went on without, for the skip line that
/// counts what it left unproven: the warning lines themselves, or that there were none.
fn provisioning_warnings(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warned: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("could not be provisioned"))
        .collect();
    if warned.is_empty() {
        "sbx warned of no provisioning".to_string()
    } else {
        warned.join(" ")
    }
}

/// A trusted `gpu = true` threads the GPU hole's device grant and `/sys` DRM subtree into the cage,
/// gated by trust. The firm teeth are network-independent: the render node `/dev/dri` and the
/// `/sys/class/drm` index are ABSENT under an untrusted (dropped) posture and PRESENT once trusted —
/// the whole gpu→launch→`--dev-bind-try`/`--ro-bind` thread a `build_spec` unit test cannot reach.
/// The mesa driver env is best-effort: sbx warns and launches without it when its download fails,
/// so its absence is counted as a skip quoting that warning; `driver_env` is unit-tested and the
/// full render is proven live.
///
/// Skips if the host has no GPU render node or cannot sandbox.
#[test]
fn a_trusted_gpu_posture_grants_the_render_node_and_sys_to_the_cage() {
    // The gate asks the question the grant answers: `gpu = true` binds the `renderD*` nodes alone,
    // never the directory holding them. A host can carry `/dev/dri` with no render node in it — a
    // hosted runner with no GPU does, and so does a machine whose only DRM device is a `card*`
    // primary node — and there the cage correctly receives nothing while the assertions below
    // require a render node to have arrived.
    //
    // A gate that tested the directory would measure another shape than the one granted, and it
    // would not skip: it would hand the test a host that cannot satisfy it and report the
    // difference as a regression.
    let has_render_node = std::fs::read_dir("/dev/dri").is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("renderD"))
        })
    });
    if !has_render_node {
        skip_incapable!("skipping gpu e2e: no `renderD*` node under /dev/dri on this host");
        return;
    }

    let project = TmpDir::prefixed("r", "gpu-proj");
    let data = TmpDir::prefixed("r", "gpu-data");
    let state = TmpDir::prefixed("r", "gpu-state");

    std::fs::write(project.path().join(".sbx.toml"), b"gpu = true\n").unwrap();
    let check = "for f in /dev/dri/* /sys/*; do echo \"HAS=$f\"; done; \
                 test -e /dev/dri && echo DRI-PRESENT || echo DRI-ABSENT; \
                 test -e /sys/class/drm && echo SYS-PRESENT || echo SYS-ABSENT; \
                 test -n \"$LIBGL_DRIVERS_PATH\" && echo ENV-SET || echo ENV-UNSET";

    // Untrusted probe (also seeds the base userland): the posture is dropped, so neither the render
    // node nor `/sys` is exposed. A failed launch means the host cannot sandbox → skip.
    let probe = probe_or_skip!(
        "gpu e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", check],
        )
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout);
    assert!(
        probe_out.contains("DRI-ABSENT"),
        "the untrusted (dropped) gpu posture must leave /dev/dri out of the cage:\n{probe_out}"
    );
    assert!(
        probe_out.contains("SYS-ABSENT"),
        "the hermetic cage must carry no /sys without the gpu posture:\n{probe_out}"
    );

    // Trust the project so its `gpu = true` posture applies.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The render node and the `/sys` DRM index are now bound into the cage.
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "sh", "-c", check],
    );
    assert!(
        out.status.success(),
        "a trusted gpu posture must launch a working cage; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("DRI-PRESENT"),
        "the trusted `gpu = true` posture must bind the render node into the cage:\n{stdout}"
    );
    assert!(
        stdout.contains("SYS-PRESENT"),
        "the trusted `gpu = true` posture must bind the /sys DRM subtree into the cage:\n{stdout}"
    );
    // Never a primary node, which carries the display of the machine, nor the rest of `/sys`.
    for held in stdout.lines().filter_map(|line| line.strip_prefix("HAS=")) {
        let granted = match held.strip_prefix("/dev/dri/") {
            Some(node) => node.starts_with("renderD"),
            None => ["/sys/dev", "/sys/class", "/sys/devices"].contains(&held),
        };
        assert!(granted, "`gpu = true` must not grant {held}:\n{stdout}");
    }
    // A mesa that could not be fetched degrades to software rendering rather than failing the
    // launch, so its absence is not asserted against. It is counted all the same: `cargo test`
    // keeps a passing test's stderr to itself, and a line printed here is read by no run.
    if !stdout.contains("ENV-SET") {
        skip_unreachable!(
            "gpu e2e: the mesa driver env did not reach the cage, so the driver path is unproven \
             ({})",
            provisioning_warnings(&out)
        );
    }
}

/// A trusted `audio = true` binds the host PulseAudio socket into the cage and wires the ALSA→pulse
/// shim, gated by trust. The firm teeth are network-independent: the cage socket `/run/sbx-pulse` and
/// `PULSE_SERVER` are ABSENT under an untrusted (dropped) posture and PRESENT once trusted — the whole
/// audio→launch→`--ro-bind` thread a `build_spec` unit test cannot reach. The shim (the `asound.conf`
/// bind + `ALSA_*` env) is best-effort: sbx warns and launches without it when its download fails,
/// so its absence is counted as a skip quoting that warning. A real `arecord` capture through it
/// opens the default microphone for a second, so it is made, and required to hold sound, only where
/// `SBX_TEST_MICROPHONE` is set. The shim mechanism is proven separately
/// (an ALSA client captures via the pulse socket in a hermetic cage), and a real voice-mode
/// recording in a shipped CLI is the live user ship-gate. Skips if the host has no PulseAudio
/// socket or cannot sandbox.
#[test]
fn a_trusted_audio_posture_binds_the_pulseaudio_socket_into_the_cage() {
    let host_socket = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .map(|d| std::path::PathBuf::from(d).join("pulse/native"));
    match &host_socket {
        Some(p) if p.exists() => {}
        _ => {
            skip_incapable!(
                "skipping audio e2e: no PulseAudio socket at $XDG_RUNTIME_DIR/pulse/native"
            );
            return;
        }
    }

    let project = TmpDir::prefixed("r", "audio-proj");
    let data = TmpDir::prefixed("r", "audio-data");
    let state = TmpDir::prefixed("r", "audio-state");

    // `alsa-utils` gives the cage `arecord`, for the real ALSA capture through the shim that
    // `SBX_TEST_MICROPHONE` asks for. A `[packages]` backend is trusted-only, so it is also dropped
    // untrusted.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"audio = true\n\n[packages]\nalsautils = \"nix:alsa-utils\"\n",
    )
    .unwrap();
    let record = std::env::var_os("SBX_TEST_MICROPHONE").is_some();
    let capture = if record {
        "arecord -D default -f S16_LE -r 16000 -c 1 -d 1 /tmp/cap.wav >/dev/null 2>&1 \
         && echo CAPTURED-$(wc -c </tmp/cap.wav)"
    } else {
        "true"
    };
    let check = "test -S /run/sbx-pulse && echo PULSE-PRESENT || echo PULSE-ABSENT; \
                 test -n \"$PULSE_SERVER\" && echo ENV-SET || echo ENV-UNSET; \
                 test -f /etc/asound.conf && echo ASOUND-PRESENT || echo ASOUND-ABSENT; \
                 test -n \"$ALSA_PLUGIN_DIR\" && echo ALSAENV-SET || echo ALSAENV-UNSET; ";
    let check = &format!("{check}{capture}; true");
    // Line by line: `ALSAENV-SET` holds `ENV-SET`.
    let says = |said: &str, line: &str| said.lines().any(|l| l == line);

    // Untrusted probe (also seeds the base userland): the posture is dropped, so no socket is bound.
    // A failed launch means the host cannot sandbox → skip.
    let probe = probe_or_skip!(
        "audio e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", check],
        )
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout);
    assert!(
        says(&probe_out, "PULSE-ABSENT") && says(&probe_out, "ENV-UNSET"),
        "the untrusted (dropped) audio posture must leave the PulseAudio socket and its address \
         out of the cage:\n{probe_out}"
    );

    // The trusted launch provisions the project's `nix:alsa-utils`, so it needs the cache: without
    // this gate an offline run reddens on the launch assertion below rather than reporting a skip.
    need_reachable!(
        cache_reachable(),
        "skipping audio e2e: the binary cache is unreachable"
    );

    // Trust the project so its `audio = true` posture applies.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    // The host PulseAudio socket is now bound into the cage and named through PULSE_SERVER. The
    // launch provisions `nix:alsa-utils`, a download the untrusted probe never made, so a fetch that
    // fails twice skips as unreachable; any other failure is the launch's own.
    let Some(out) = trusted_launch("audio e2e", || {
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", check],
        )
    }) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        says(&stdout, "PULSE-PRESENT"),
        "the trusted `audio = true` posture must bind the PulseAudio socket into the cage:\n{stdout}"
    );
    assert!(
        says(&stdout, "ENV-SET"),
        "the trusted `audio = true` posture must set PULSE_SERVER:\n{stdout}"
    );
    // A shim that could not be fetched leaves an ALSA client without audio rather than failing the
    // launch, so its absence is not asserted against. It is counted all the same: `cargo test`
    // keeps a passing test's stderr to itself, and a line printed here is read by no run.
    if !(says(&stdout, "ASOUND-PRESENT") && says(&stdout, "ALSAENV-SET")) {
        skip_unreachable!(
            "audio e2e: the ALSA→PulseAudio shim did not reach the cage, so an ALSA client's \
             capture is unproven ({})",
            provisioning_warnings(&out)
        );
        return;
    }
    // More than the 44 bytes of a WAV file's header.
    let captured = stdout.lines().find_map(|l| l.strip_prefix("CAPTURED-"));
    let captured = captured.and_then(|bytes| bytes.trim().parse::<u64>().ok());
    assert!(
        !record || captured.is_some_and(|bytes| bytes > 44),
        "nothing was recorded through the shim:\n{stdout}"
    );
}

/// A trusted `audio = true` also equips a Python **PortAudio** tool (`sounddevice`) — the third
/// audio client kind, distinct from the ALSA-direct path the `arecord` e2e above covers (that one
/// passes whether or not PortAudio works). The firm, network-independent teeth: the `find_library`
/// shim `/opt/sbx/audio-pyshim/sitecustomize.py` is ABSENT under an untrusted (dropped) posture —
/// the shim is gated by trust. When provisioning fails, sbx warns and launches without the shim,
/// and the test counts a skip quoting that warning. When it succeeds (needs the nix cache), the
/// test installs an UNPATCHED PyPI `sounddevice` and asserts it imports: that exercises the real
/// PortAudio path — the shim resolving `libportaudio.so.2` off `LD_LIBRARY_PATH`, which the stock
/// hermetic `find_library` (no ldconfig/gcc/ld) cannot. A real recorded sample needs a live mic, so
/// it is printed only. App-agnostic: a generic project with `nix:python312` + PyPI `sounddevice`,
/// never a shipped profile. Skips if the host has no PulseAudio socket or cannot sandbox.
#[test]
fn a_trusted_audio_posture_equips_a_python_portaudio_tool() {
    let host_socket = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .map(|d| std::path::PathBuf::from(d).join("pulse/native"));
    match &host_socket {
        Some(p) if p.exists() => {}
        _ => {
            skip_incapable!(
                "skipping PortAudio e2e: no PulseAudio socket at $XDG_RUNTIME_DIR/pulse/native"
            );
            return;
        }
    }

    let project = TmpDir::prefixed("r", "pa-proj");
    let data = TmpDir::prefixed("r", "pa-data");
    let state = TmpDir::prefixed("r", "pa-state");

    // `python312` + `uv` give the cage an interpreter and installer, so the e2e can install an
    // UNPATCHED PyPI `sounddevice` — the nixpkgs one is patched to hardcode the store path, which
    // would bypass the very `find_library` shim under test. A `[packages]` backend is trusted-only,
    // so it is dropped untrusted (no python/uv on PATH there). The trusted cage's egress is
    // filtered, and PyPI is allowed by name: under the default policy the index answers 403, and
    // the install never runs.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"audio = true\n\n[packages]\npython = \"nix:python312\"\nuv = \"nix:uv\"\n\n\
          [network]\nmode = \"deny\"\nallow = [\"pypi.org\", \"files.pythonhosted.org\"]\n",
    )
    .unwrap();

    // The PyPI release is pinned: 0.5.6 finds PortAudio through `ctypes.util.find_library`, the
    // call the shim answers, and a later release that found the library another way would change
    // what this test exercises without changing a line of it.
    let check = r#"test -S /run/sbx-pulse && echo PULSE-PRESENT || echo PULSE-ABSENT
test -f /opt/sbx/audio-pyshim/sitecustomize.py && echo PYSHIM-PRESENT || echo PYSHIM-ABSENT
test -n "$PYTHONPATH" && echo PYTHONPATH-SET || echo PYTHONPATH-UNSET
case ":$LD_LIBRARY_PATH:" in *portaudio*) echo PORTAUDIO-ON-LDPATH;; *) echo PORTAUDIO-OFF-LDPATH;; esac
if ! command -v uv >/dev/null 2>&1; then
  echo "PA-NOT-INSTALLED: no uv on PATH"
elif ! why=$(uv venv -q /tmp/pv 2>&1 && VIRTUAL_ENV=/tmp/pv uv pip install -q sounddevice==0.5.6 2>&1); then
  echo "PA-NOT-INSTALLED: $(printf %s "$why" | tr '\n' ' ')"
else
  /tmp/pv/bin/python -c "import sounddevice as sd; print('PA-IMPORT-OK'); print('PA-DEVICES-%d' % len(sd.query_devices()))" 2>&1 | tail -4
fi"#;

    // Untrusted probe (also seeds the base userland): the posture is dropped, so the shim is unbound.
    // A failed launch means the host cannot sandbox → skip.
    let probe = probe_or_skip!(
        "PortAudio e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "bash", "-c", check],
        )
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout);
    assert!(
        probe_out.contains("PYSHIM-ABSENT"),
        "the untrusted (dropped) audio posture must leave the find_library shim out of the cage:\n{probe_out}"
    );

    // The trusted launch provisions the project's `nix:python312` and `nix:uv`, so it needs the
    // cache. The PortAudio assertions below already degrade when the shim did not provision, but
    // the launch itself does not: offline it fails, and the test reddens instead of skipping.
    need_reachable!(
        cache_reachable(),
        "skipping PortAudio e2e: the binary cache is unreachable"
    );

    // Trust so the audio posture applies.
    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["run", "--", "bash", "-c", check],
    );
    assert!(
        out.status.success(),
        "a trusted audio posture must launch a working cage; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Firm: the socket is bound (network-independent).
    assert!(
        stdout.contains("PULSE-PRESENT"),
        "the trusted `audio = true` posture must bind the PulseAudio socket:\n{stdout}"
    );
    // When PortAudio provisioned (best-effort — needs the nix cache), the whole path must hold: the
    // shim is bound, PYTHONPATH points at it, portaudio is on the loader path, and — unless offline —
    // an UNPATCHED PyPI `sounddevice` imports through the shim. These are the teeth on the PortAudio
    // path (not the ALSA-direct one); they degrade when the cache is unreachable (PYSHIM-ABSENT)
    // and when an install did not run (PA-NOT-INSTALLED), and each is counted as a skip quoting
    // the failure's own words, sbx's warning or `uv`'s error, since the import is then unproven.
    if stdout.contains("PYSHIM-PRESENT") {
        assert!(
            stdout.contains("PYTHONPATH-SET"),
            "the shim is bound but PYTHONPATH is unset:\n{stdout}"
        );
        assert!(
            stdout.contains("PORTAUDIO-ON-LDPATH"),
            "the shim is bound but portaudio is not on LD_LIBRARY_PATH:\n{stdout}"
        );
        match stdout.lines().find(|l| l.starts_with("PA-NOT-INSTALLED")) {
            Some(why) => skip_unreachable!(
                "PortAudio e2e: the PyPI `sounddevice` install did not run, so its import through \
                 the shim is unproven ({why})"
            ),
            None => assert!(
                stdout.contains("PA-IMPORT-OK"),
                "PortAudio is wired and PyPI sounddevice installed, but its import failed — the \
                 find_library shim + libportaudio integration is broken:\n{stdout}"
            ),
        }
    } else {
        skip_unreachable!(
            "PortAudio e2e: the PortAudio shim did not reach the cage, so a Python PortAudio \
             tool's import is unproven ({})",
            provisioning_warnings(&out)
        );
    }
    let devices = stdout
        .lines()
        .find(|l| l.starts_with("PA-DEVICES-"))
        .unwrap_or("PA-DEVICES-?");
    eprintln!(
        "PortAudio e2e: shim={}, sounddevice import={}, {devices}",
        if stdout.contains("PYSHIM-PRESENT") {
            "bound"
        } else {
            "absent (best-effort)"
        },
        if stdout.contains("PA-IMPORT-OK") {
            "OK"
        } else if stdout.contains("PA-NOT-INSTALLED") {
            "not installed"
        } else {
            "n/a"
        },
    );
}

/// A program a launch is handed is started at once, so one a neighbour's fork still holds open for
/// writing is waited out before the launch: the refusal would read as a host that cannot sandbox.
#[test]
fn a_program_held_open_for_writing_is_waited_out_before_a_launch() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let program = common::program_in("true", &path).expect("`true` on PATH");
    let dir = TmpDir::prefixed("r", "held-program");
    let copy = dir.path().join("true");
    common::copy_program(&program, &copy);
    // The copy takes the original's mode, which grants no write where a package manager keeps its
    // programs read-only.
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).unwrap();
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&copy)
        .expect("hold the copy open for writing");
    let refusal = || {
        let ran = Command::new(&copy).output();
        ran.err().and_then(|e| e.raw_os_error())
    };
    assert_eq!(
        refusal(),
        Some(libc::ETXTBSY),
        "a held-open program must be refused, or this proves nothing"
    );

    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(writer);
    });
    common::settle_program(&copy);
    assert_eq!(refusal(), None, "the program starts once the wait is over");
}

/// Lifting the mount family reopens a nested namespace, and that namespace still cannot take the
/// cage apart: its capabilities stop at itself and it receives the cage's mounts locked, so a `[fs]`
/// mask stays up. The boundary this states is the kernel's, which is why it is run rather than read.
///
/// `OWN-UNMOUNTED` is the control: the same `umount` tearing down a mount the namespace made
/// itself, so a refusal below cannot come from a tool that fails on everything. `uid=0` proves the
/// namespace mapped root.
///
/// The script succeeds whatever became of the namespace, so a refusal is read below and not taken
/// by the probe for a host that cannot sandbox. The launch goes through a copy of the host's bwrap,
/// because `/usr/bin/bwrap` attaches to the AppArmor profile on Ubuntu, whose denial follows the
/// cage and would refuse the `uid_map` write before anything here was tried. Skips where the host
/// refuses that namespace anyway.
#[test]
fn a_nested_namespace_cannot_unmount_what_the_cage_mounted() {
    let Some(bwrap) = common::bwrap_on_path() else {
        skip_incapable!("skipping nested unmount e2e: no bwrap on PATH");
        return;
    };
    let project = TmpDir::prefixed("r", "nest-proj");
    let data = TmpDir::prefixed("r", "nest-data");
    let state = TmpDir::prefixed("r", "nest-state");
    let engine = TmpDir::prefixed("r", "nest-bwrap");
    let stand_in = engine.path().join("bwrap");
    common::copy_program(&bwrap, &stand_in);
    std::fs::write(project.path().join("k.key"), "TOPSECRET\n").expect("write the masked file");

    let script = r#"unshare -Urm sh -c '
        echo "uid=$(id -u)"
        mkdir -p "$HOME/own" && mount -t tmpfs t "$HOME/own" && umount "$HOME/own" \
            && echo OWN-UNMOUNTED
        umount -l "$PWD/k.key"; echo "unmount=$?"
        echo "read=$(cat k.key)"' || true"#;
    let out = probe_or_skip!(
        "nested unmount e2e",
        sbx_session_in(project.path(), data.path(), state.path())
            .env("SBX_BWRAP_BIN", &stand_in)
            .args([
                "run",
                "--package",
                "ul=nix:util-linux",
                "--seccomp",
                "unshare,mount,umount2,clone:newns,clone:newuser",
                "--fs",
                "deny=k.key",
                "--",
                "sh",
                "-c",
                script,
            ])
            .output()
            .expect("spawn sbx")
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.contains("uid=0") {
        // The same namespace, under the same bubblewrap and no filter of sbx's: refused there too,
        // the refusal is the host's.
        let host = common::program_in("unshare", &std::env::var_os("PATH").unwrap_or_default());
        let host_allows = host.is_some_and(|unshare| {
            Command::new(&stand_in)
                .args(["--dev-bind", "/", "/"])
                .arg(unshare)
                .args(["-Urm", "id", "-u"])
                .output()
                .is_ok_and(|out| out.stdout.starts_with(b"0\n"))
        });
        assert!(
            !host_allows,
            "the host allows the nested namespace and the cage refused it, with `--seccomp` lifting \
             the calls that make one:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        skip_incapable!("skipping nested unmount e2e: the host refused the nested namespace");
        return;
    }
    assert!(
        stdout.contains("OWN-UNMOUNTED"),
        "control failed:\n{stdout}"
    );
    assert!(
        !stdout.contains("unmount=0"),
        "the mask came down:\n{stdout}"
    );
    assert!(
        !stdout.contains("TOPSECRET"),
        "the file was read:\n{stdout}"
    );
}

/// The one-shot `--device` override reaches the cage — the CLI
/// flag→collect→`apply_override`→build_spec→bwrap thread a config-file e2e cannot reach. The SAME
/// project (no trusted `[devices]`) leaves the device ABSENT without the flag and PRESENT with it →
/// the grant threads to a real `--dev-bind-try`, and applies with NO `sbx trust` (trusted **by
/// invocation**). `--seccomp` rides the same launch, so two security overrides are given together;
/// that its relaxation arrives is [`a_seccomp_relaxation_reaches_the_filters_of_the_cage`]'s.
///
/// Skips if the host cannot sandbox or no candidate device exists.
#[test]
fn a_typed_one_shot_security_override_reaches_the_cage() {
    let Some(device) = ["/dev/net/tun", "/dev/fuse", "/dev/kvm", "/dev/dri"]
        .into_iter()
        .find(|d| std::path::Path::new(d).exists())
    else {
        skip_incapable!("skipping one-shot override e2e: no candidate host device present");
        return;
    };

    let project = TmpDir::prefixed("r", "ovr1-proj");
    let data = TmpDir::prefixed("r", "ovr1-data");
    let state = TmpDir::prefixed("r", "ovr1-state");
    let check = format!("test -e {device} && echo DEV-PRESENT || echo DEV-ABSENT");

    // Baseline (also seeds the base userland): no flag, no config → the device is ABSENT from the
    // minimal /dev. A failed launch means the host cannot sandbox → skip.
    let probe = probe_or_skip!(
        "one-shot override e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "sh", "-c", check.as_str()],
        )
    );
    assert!(
        String::from_utf8_lossy(&probe.stdout).contains("DEV-ABSENT"),
        "without the flag the device must be absent from the minimal /dev:\n{}",
        String::from_utf8_lossy(&probe.stdout)
    );

    // The one-shot grants — trusted by invocation, so they apply with NO `sbx trust`.
    let out = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &[
            "run",
            "--device",
            device,
            "--seccomp",
            "ptrace",
            "--",
            "sh",
            "-c",
            check.as_str(),
        ],
    );
    assert!(
        out.status.success(),
        "a one-shot --device/--seccomp override must launch a working cage; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("DEV-PRESENT"),
        "the one-shot --device flag must bind {device} into the cage:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// A trusted app's `[limits]` overlay reaches the cage's scope at `sbx app` dispatch — the seam a
/// `merge_app` unit test cannot cover: that the real dispatch merges the overlay *before* it
/// consumes the limits. An inline `[app.cap]` caps tasks below the default; after trust, `sbx app
/// cap` runs `sleep`, and the cage's host-visible `pids.max` equal to the *app override* — not the
/// default — proves the overlay threaded resolve → merge_app → `cgroup::wrap` → the systemd scope.
#[test]
fn a_trusted_app_limits_override_lands_in_the_cage_scope() {
    const OVERRIDE_CAP: &str = "2048"; // distinct from the default (16384) and the baseline e2e's 4096
    let project = TmpDir::prefixed("r", "applim-proj");
    let data = TmpDir::prefixed("r", "applim-data");
    let state = TmpDir::prefixed("r", "applim-state");

    // A trusted app caps tasks below the default — on its overlay, not the baseline. `[limits]` is a
    // security field, so the app must be trusted for the cap to apply.
    std::fs::write(
        project.path().join(".sbx.toml"),
        b"[app.cap]\ncmd = [\"sleep\", \"90\"]\n[app.cap.limits]\ntasks_max = 2048\n",
    )
    .unwrap();

    // Capability probe (also primes the base userland so the measured launch starts fast). Runs
    // before the trust step — it only checks the host can sandbox.
    probe_or_skip!(
        "app-limits e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    );

    let trusted = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["trust", "--yes", ".sbx.toml"],
    );
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    assert_task_cap(
        "app-limits e2e",
        project.path(),
        data.path(),
        sbx_session_in(project.path(), data.path(), state.path()).args(["app", "run", "cap"]),
        OVERRIDE_CAP,
    );
}

/// A typed one-shot `--limit` reaches the cage's scope — no project config, no trust: the override
/// is trusted by invocation. `sbx run --limit tasks_max=8192 -- sleep` with the cage's host-visible
/// `pids.max` equal to 8192 (not the built-in default) proves the typed flag threads collect →
/// apply_override → `cgroup::wrap` → the systemd scope, the same seam the `[limits]` config e2e
/// proves for a file — but through the typed-flag surface instead of a TOML blob.
#[test]
fn a_typed_one_shot_limit_flag_lands_in_the_cage_scope() {
    const OVERRIDE_CAP: &str = "8192"; // distinct from the default TASKS_MAX (16384)
    let project = TmpDir::prefixed("r", "cgtyped-proj");
    let data = TmpDir::prefixed("r", "cgtyped-data");
    let state = TmpDir::prefixed("r", "cgtyped-state");

    // Capability probe (also primes the base userland so the measured launch starts fast). No
    // project config and no `sbx trust` — the one-shot override is trusted by invocation.
    probe_or_skip!(
        "typed-limit e2e",
        sbx_in(
            project.path(),
            data.path(),
            state.path(),
            &["run", "--", "true"],
        )
    );

    assert_task_cap(
        "typed-limit e2e",
        project.path(),
        data.path(),
        sbx_session_in(project.path(), data.path(), state.path()).args([
            "run",
            "--limit",
            "tasks_max=8192",
            "--",
            "sleep",
            "90",
        ]),
        OVERRIDE_CAP,
    );
}

/// Whether a daemon on the host session bus owns `org.freedesktop.Notifications`.
///
/// Asked of the bus rather than inferred from the desktop: a session bus exists on hosts that serve
/// no notifications at all, and the two are what separate a relay that cannot forward from a host
/// that has nothing to forward to. Answered through `gdbus`, which ships with the same GLib stack
/// as any daemon that would own the name; where it is absent the question cannot be put, and an
/// unanswerable question is treated as a no.
fn host_serves_notifications() -> bool {
    Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.freedesktop.Notifications",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("true"))
}

/// The `pids.max` of the scope around the `sleep` that `launcher` runs in its cage, or `None` while
/// there is no such command, or no scope of this launcher's around it.
///
/// Read from the scope rather than from the launcher's own cgroup, because `sbx run` does not
/// become the cage: the supervisor stays alongside it holding the egress proxy and the brokers, so
/// its cgroup is the one the test itself runs in and carries whatever cap that has.
///
/// The scope is reached from the command, by the cgroup the kernel says it is in, and not by its
/// name. One launcher stands up several cages, the update of the project's store and a pool install
/// among them, and each runs in a scope whose name ends on that launcher's pid
/// (`sandbox::naming::scope_unit`), under the same limits: the first one found may not be the
/// session's.
fn cage_scope_tasks_max(launcher: u32) -> Option<String> {
    let children = proc_children();
    let mut queue = vec![launcher];
    while let Some(pid) = queue.pop() {
        queue.extend(children.get(&pid).into_iter().flatten());
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim_end() != "sleep" {
            continue;
        }
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::/"))?;
        let ours = format!("-{launcher}.scope");
        let below = Path::new("/sys/fs/cgroup").join(path);
        let scope = below.ancestors().find(|dir| {
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("sbx-") && name.ends_with(&ours))
        })?;
        let cap = std::fs::read_to_string(scope.join("pids.max")).ok()?;
        return Some(cap.trim().to_string());
    }
    None
}

/// The session's payload once it runs: the first descendant of `session_pid` that
/// `sbx session attach` would enter, in a child user namespace and a mount and pid namespace of its
/// own, not a `bwrap`, and carrying `project` at its own path. Its `/proc/<pid>/root` is the cage's
/// filesystem view, so the host can read what the cage sees.
///
/// What comes up before it is not it. The launch starts the egress proxy's cage before it registers
/// the session, then the network-namespace holder and bubblewrap before the payload, each in a user
/// namespace of its own: a wait that stops at the first child user namespace attaches where `sbx
/// session attach` answers that there is no such session, or nothing in it to enter. The payload's
/// own work comes later still, so a caller that needs it waits on the thing it is about to assert.
fn cage_payload_pid(session_pid: u32, project: &Path) -> Option<u32> {
    let project = project.canonicalize().ok()?;
    let host_user = std::fs::read_link("/proc/self/ns/user").ok();
    let host_mnt = std::fs::read_link("/proc/self/ns/mnt").ok();
    let host_pid = std::fs::read_link("/proc/self/ns/pid").ok();
    let children = proc_children();
    let mut queue = children.get(&session_pid).cloned().unwrap_or_default();
    while let Some(pid) = queue.pop() {
        let ns = |kind: &str| std::fs::read_link(format!("/proc/{pid}/ns/{kind}")).ok();
        let (user, mnt) = (ns("user"), ns("mnt"));
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        let mut root = PathBuf::from(format!("/proc/{pid}/root"));
        root.extend(
            project
                .components()
                .filter(|c| matches!(c, std::path::Component::Normal(_))),
        );
        if user.is_some()
            && user != host_user
            && mnt.is_some()
            && mnt != host_mnt
            && ns("pid") != host_pid
            && comm.trim_end() != "bwrap"
            && root.is_dir()
        {
            return Some(pid);
        }
        if let Some(kids) = children.get(&pid) {
            queue.extend(kids);
        }
    }
    None
}

/// Every live process's children, by parent pid, read from `/proc`.
fn proc_children() -> std::collections::BTreeMap<u32, Vec<u32>> {
    let mut children: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return children;
    };
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            // The ppid is the field after the `(comm)` group, so parse past the last `)`.
            if let Some(rest) = stat.rfind(')').map(|i| &stat[i + 1..])
                && let Some(ppid) = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok())
            {
                children.entry(ppid).or_default().push(pid);
            }
        }
    }
    children
}

/// `root` and every live descendant of it, one line each: pid, command name, state, and the pid
/// namespace it runs in. What a teardown test prints when something outlived the teardown, so the
/// failure says where the survivor lived rather than only that it survived.
fn process_tree_report(root: u32) -> String {
    let children = proc_children();
    let mut out = String::new();
    let mut stack = vec![(root, 0usize)];
    while let Some((pid, depth)) = stack.pop() {
        let indent = "  ".repeat(depth);
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            out.push_str(&format!("{indent}{pid} gone\n"));
            continue;
        };
        let comm = stat
            .find('(')
            .zip(stat.rfind(')'))
            .map_or("?", |(open, close)| &stat[open + 1..close]);
        let state = stat
            .rfind(')')
            .and_then(|close| stat[close + 1..].split_whitespace().next())
            .unwrap_or("?");
        let pidns = std::fs::read_link(format!("/proc/{pid}/ns/pid")).map_or_else(
            |e| format!("unreadable ({e})"),
            |ns| ns.display().to_string(),
        );
        out.push_str(&format!(
            "{indent}{pid} {comm} state={state} pidns={pidns}\n"
        ));
        for &kid in children.get(&pid).into_iter().flatten() {
            stack.push((kid, depth + 1));
        }
    }
    out
}

/// What a joined command finds of its own confinement, read by [`READ_CONFINEMENT`]: the seccomp
/// mode and its three filters (every denylist loaded, not just one), `NoNewPrivs`, the four sets of
/// capabilities it could use or gain, all empty, and a session that is the cage's. Assembled in the
/// cage from `/proc`, so it never comes from the text of the command that is run.
const CONFINE: &str = "CONFINE=2-3-1-0000000000000000-0000000000000000-0000000000000000-\
                       0000000000000000-own";

/// The `awk` program that prints [`CONFINE`] from the `status` and the `stat` of its own process.
/// The kernel numbers a session as the reader's pid namespace does, and one led from outside it,
/// which is that of whoever ran `sbx session attach` with its terminal, as 0.
const READ_CONFINEMENT: &str = "/^Seccomp:/{s=$2}/^Seccomp_filters:/{f=$2}/^NoNewPrivs:/{n=$2}\
     /^CapPrm:/{p=$2}/^CapEff:/{e=$2}/^CapBnd:/{b=$2}/^CapAmb:/{a=$2}\
     FILENAME~/stat$/{o=($6>0)?\"own\":\"foreign\"}\
     END{print \"CONFINE=\" s \"-\" f \"-\" n \"-\" p \"-\" e \"-\" b \"-\" a \"-\" o}";

/// `sbx session attach <id>` joins a **running** cage and opens a shell *inside* it — the real thing, not a
/// fresh cage that merely shares the home. Driven through a pty against a live background session,
/// with two teeth:
///  - **live cage, not a reopened one:** the joined shell reads a unique marker the agent wrote to
///    the cage's own `/tmp` tmpfs. A fresh cage's tmpfs would be empty, so this fails for anything
///    but a true join of the running cage's mount namespace.
///  - **confinement re-applied over `setns` (the security ship-gate):** `setns` inherits none of the
///    cage's confinement, so the joined shell must re-apply it. `/proc/self/status` shows
///    `Seccomp: 2` with **every** filter loaded (`Seccomp_filters: 3` — the EPERM, the ENOSYS *and*
///    the EAFNOSUPPORT denylist, so a regression installing fewer is caught even though the mode
///    would still read 2), `NoNewPrivs: 1`, and no capability — a regression that skipped the
///    re-application would read `Seccomp: 0` / `NoNewPrivs: 0` and fail.
///
/// This proves the confinement is **present and active**, not that it *blocks* a given syscall: no
/// base-toolset command triggers a denied syscall distinguishably (the same reason `sandbox::seccomp`
/// owns the real-cage *enforcement* tests, on the identical baseline policy this path installs). So
/// the teeth here are re-application + live-cage, not enforcement.
///
/// Skips (never fails) where the host cannot sandbox.
#[test]
fn sbx_attach_joins_the_live_cage_with_the_confinement_reapplied() {
    use std::time::{Duration, Instant};

    // A distinctive token the agent writes into the cage /tmp; it appears in the joined shell's
    // output only if that shell truly shares the agent's live tmpfs.
    const MARKER: &str = "ATTACH-LIVE-9c3f1a7e";

    let project = TmpDir::prefixed("r", "attach-proj");
    let data = TmpDir::prefixed("r", "attach-data");

    // Capability probe (also warms the base userland so the background agent and the attach start
    // fast). No config, no trust — a real attach provisions nothing and re-resolves no config.
    probe_or_skip!("attach e2e", run_in(project.path(), data.path(), &["true"]));

    // A background agent: write the marker into the cage's own /tmp, then sleep so the cage stays
    // alive to be attached. `child.id()` is the session pid `sbx session ls`/`sbx session attach` use.
    let (mut agent, said) = in_background(
        sbx()
            .args([
                "run",
                "--",
                "sh",
                "-c",
                &format!("echo {MARKER} > /tmp/attach-marker; exec sleep 120"),
            ])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
        data.path(),
    );
    let session_pid = agent.id();

    // Wait for the marker itself, not for the namespaces. The namespaces exist as soon as bubblewrap
    // has unshared them, which is *before* the payload's first command runs — and on a host that is
    // still populating its store for this launch, the gap between the two is seconds. Attaching in
    // that gap reads an empty `/tmp` and reports a true join of the running cage as a failure to
    // join it, which is the opposite of what this test exists to say. The cage's own view is
    // readable through the `/proc/<pid>/root` of any process inside it. `metadata` rather than a
    // read: the file exists before its bytes land, and what this wait needs to know is that the
    // payload has started writing, not what it wrote. The joined shell's own `cat` is what reads it,
    // and `echo` is one write.
    wait_for_payload("attach e2e", &mut agent, &said, project.path(), |pid| {
        std::fs::metadata(format!("/proc/{pid}/root/tmp/attach-marker")).is_ok()
    });

    // Drive `sbx session attach` through a pty (it needs a real terminal on stdin), exactly like the
    // interactive `sbx run` supervisor test.
    let mut pty = common::pty::Pty::open(None);
    let attach = Reaped(
        sbx()
            .args(["session", "attach", &session_pid.to_string()])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio())
            .spawn()
            .expect("spawn sbx session attach"),
    );
    pty.release_slave();

    // Read the agent's live marker; assemble the confinement line from /proc (so it cannot come
    // from the echoed command); then leave. `awk` and `cat` are in the cage's base toolset.
    let script = format!(
        "cat /tmp/attach-marker\nawk '{READ_CONFINEMENT}' /proc/self/status /proc/self/stat\nexit\n"
    );

    // Send the script once the cage prompt appears, then read until the session ends (master EIO)
    // or a deadline — the same wait-for-prompt pattern the shell test uses. What counts as a
    // prompt is `common::shell_prompt_seen`, in one definition, because its last character is not
    // the same on every host.
    let mut out = Vec::new();
    let read_deadline = Instant::now() + Duration::from_secs(30);
    if pty.read_until(&mut out, read_deadline, common::shell_prompt_seen) {
        pty.send(script.as_bytes());
        pty.read_until(&mut out, read_deadline, |_| false);
    }
    drop(pty);
    drop(attach);
    let _ = agent.kill();
    let _ = agent.wait();

    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains(MARKER),
        "the joined shell did not see the agent's live /tmp marker — it is not inside the running \
         cage (a fresh cage's tmpfs would be empty):\n{text}"
    );
    assert!(
        text.contains(CONFINE),
        "the joined shell's confinement was not re-applied — want Seccomp 2 (3 filters) / \
         NoNewPrivs 1 / no capability / a session of the cage's ({CONFINE}); a shell entered without \
         re-applying it reads Seccomp 0 / NoNewPrivs 0:\n{text}"
    );
}

/// `sbx session attach <id> -- command` runs one command in the live cage instead of an interactive
/// shell. With no terminal on stdin it takes the **inherited-stdio** path (no pty), so it composes
/// with pipes and its exit status propagates — the value of the feature over an interactive shell.
/// Three teeth, all through the real binary against a live background session:
///  - **live cage + clean bytes:** `-- cat /tmp/<marker>` prints the marker the agent wrote to the
///    cage's own tmpfs on a captured (piped, non-tty) stdout — a fresh cage's tmpfs would be empty,
///    and a pty would have translated the bytes.
///  - **status propagation:** `-- sh -c 'exit 7'` makes sbx exit 7 (a plain command's status is sbx's).
///  - **confinement re-applied on the direct path (the security ship-gate):** `-- awk …/proc/self/status`
///    reads `Seccomp: 2` with every filter, `NoNewPrivs: 1`, no capability — the same `CONFINE` the
///    pty attach asserts, proving the non-pty path re-applies the cage's confinement just as tightly.
///
/// Skips (never fails) where the host cannot sandbox.
#[test]
fn sbx_attach_runs_a_command_inheriting_stdio_and_propagating_status() {
    use std::process::Stdio;

    const MARKER: &str = "ATTACH-CMD-4b81de20";

    let project = TmpDir::prefixed("r", "attachcmd-proj");
    let data = TmpDir::prefixed("r", "attachcmd-data");

    probe_or_skip!(
        "attach-cmd e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // A background agent writes the marker into the cage's own /tmp, then sleeps so the cage stays
    // alive to be attached. `child.id()` is the session pid `sbx session attach` uses.
    let (mut agent, said) = in_background(
        sbx()
            .args([
                "run",
                "--",
                "sh",
                "-c",
                &format!("echo {MARKER} > /tmp/attach-cmd-marker; exec sleep 120"),
            ])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
        data.path(),
    );
    let session_pid = agent.id();

    // Wait for the marker in the payload's own /tmp, which the payload writes before `exec sleep`.
    wait_for_payload("attach-cmd e2e", &mut agent, &said, project.path(), |pid| {
        std::fs::metadata(format!("/proc/{pid}/root/tmp/attach-cmd-marker")).is_ok()
    });

    // Every attach below sets stdin to a non-terminal (`Stdio::null()`), so all take the direct
    // inherited-stdio path — the one an interactive shell could not reach.

    // A) Live cage + clean piped bytes: read the agent's own /tmp marker and print it.
    let cat = sbx()
        .args([
            "session",
            "attach",
            &session_pid.to_string(),
            "--",
            "cat",
            "/tmp/attach-cmd-marker",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run attach -- cat");
    let cat_out = String::from_utf8_lossy(&cat.stdout).into_owned();

    // B) The command's exit status becomes sbx's.
    let seven = sbx()
        .args([
            "session",
            "attach",
            &session_pid.to_string(),
            "--",
            "sh",
            "-c",
            "exit 7",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .status()
        .expect("run attach -- 'exit 7'");

    // C) Confinement re-applied on the direct path — the same line the pty attach asserts.
    let confine = sbx()
        .args([
            "session",
            "attach",
            &session_pid.to_string(),
            "--",
            "awk",
            READ_CONFINEMENT,
            "/proc/self/status",
            "/proc/self/stat",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run attach -- awk status");
    let confine_out = String::from_utf8_lossy(&confine.stdout).into_owned();

    let _ = agent.kill();
    let _ = agent.wait();

    assert!(
        cat.status.success() && cat_out.contains(MARKER),
        "attach -- cat did not print the agent's live /tmp marker on a clean stdout (exit {:?}) — it \
         is not inside the running cage, or the direct path is broken:\nstdout: {cat_out}\nstderr: {}",
        cat.status.code(),
        String::from_utf8_lossy(&cat.stderr)
    );
    assert_eq!(
        seven.code(),
        Some(7),
        "attach -- 'exit 7' must propagate the command's exit status as sbx's"
    );
    assert!(
        confine_out.contains(CONFINE),
        "the command's confinement was not re-applied on the direct (non-pty) path — want Seccomp 2 \
         (3 filters) / NoNewPrivs 1 / no capability ({CONFINE}):\n{confine_out}"
    );
}

/// A path `[fs]` closes stays closed when the host replaces what is there while the cage runs.
///
/// A mask is a mount on a directory entry, and the kernel takes it off when a process outside the
/// cage renames another file over that entry or removes it, which is how many programs write a
/// file. Each shape that takes one off is made here from the host: a rename over the file, a removal
/// and a new file, the file moved away and another put in its place, and a directory made again. The
/// cage then waits for each path to be closed to it, for far longer than the mask takes to come
/// back, and says what it finds. A path outside `[fs]` is replaced the same way, so the cage is seen
/// to reach what the host wrote.
///
/// One is replaced more times than sbx keeps masks in reserve, each time once the one before it is
/// closed: the reserve is made anew, or a program that saves its file often would open it for good.
///
/// A read-only file replaced by a link is the one shape left open, since writing through the link
/// reaches what it leads to, and the session says so.
///
/// The session tells each file at its end, and a shell attached meanwhile is in the cage: what puts
/// the masks back is on the cage's mounts as well, and is not something to enter.
#[test]
fn a_masked_path_stays_closed_when_the_host_replaces_it() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "remask-proj");
    let data = TmpDir::prefixed("r", "remask-data");
    let at = |name: &str| project.path().join(name);
    let write = |name: &str, text: &str| std::fs::write(at(name), text).unwrap();
    let replace = |name: &str, text: &str| {
        write("new", text);
        std::fs::rename(at("new"), at(name)).unwrap();
    };
    // An untrusted project's `[fs]` is honoured, since it only closes.
    write(
        ".sbx.toml",
        "[fs]\ndeny = [\"often\", \"renamed\", \"remade\", \"moved\", \"dir/\"]\n\
         readonly = [\"held\", \"linked\"]\n",
    );
    for name in [
        "often", "renamed", "remade", "moved", "held", "linked", "open",
    ] {
        write(name, "at launch\n");
    }
    std::fs::create_dir(at("dir")).unwrap();
    write("dir/file", "at launch\n");

    probe_or_skip!("remask e2e", run_in(project.path(), data.path(), &["true"]));

    // Each path is asked for until it is closed, or for ten seconds.
    let script = r#"
        echo up > ready
        for i in 1 2 3 4 5 6; do
            until [ -e "again$i" ]; do sleep 0.05; done
            n=0
            while [ -r often ] && [ $n -lt 200 ]; do n=$((n+1)); sleep 0.05; done
            [ -r often ] && echo "often: open the time $i"
            echo > "seen$i"
        done
        until [ -e go ]; do sleep 0.05; done
        echo "open: $(cat open)"
        for what in "-r renamed" "-r remade" "-r moved" "-r dir/file" "-w held"; do
            n=0
            while [ $what ] && [ $n -lt 200 ]; do n=$((n+1)); sleep 0.05; done
            [ $what ] && echo "$what: open" || echo "$what: closed"
        done
        echo "held: $(cat held)"
        until [ -e end ]; do sleep 0.05; done
    "#;
    let session = sbx()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the background sbx run");
    let mut session = Reaped(session);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !at("ready").exists() {
        assert!(
            Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
            "the cage did not come up, though one did before it"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    for i in 1..=6 {
        replace("often", "from the host\n");
        write(&format!("again{i}"), "");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !at(&format!("seen{i}")).exists() {
            assert!(
                Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
                "the cage did not look at the file replaced {i} times"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    replace("renamed", "from the host\n");
    std::fs::remove_file(at("remade")).unwrap();
    write("remade", "from the host\n");
    std::fs::rename(at("moved"), at("elsewhere")).unwrap();
    write("moved", "from the host\n");
    std::fs::remove_dir_all(at("dir")).unwrap();
    std::fs::create_dir(at("dir")).unwrap();
    write("dir/file", "from the host\n");
    replace("held", "from the host\n");
    std::os::unix::fs::symlink("open", at("new")).unwrap();
    std::fs::rename(at("new"), at("linked")).unwrap();
    replace("open", "from the host\n");

    // `/proc/self` names the caller in the pid namespace the cage's `/proc` is of, so it resolves
    // for a process of the cage and for no other.
    let attached = common::procs::output_within(
        sbx()
            .args(["session", "attach", &session.0.id().to_string(), "--"])
            .args(["readlink", "/proc/self"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
        Duration::from_secs(60),
    )
    .expect("attach -- readlink did not end");
    write("go", "");
    write("end", "");

    let (said, told) = said_by_its_end(&mut session);
    assert!(
        attached.status.success() && !attached.stdout.is_empty(),
        "the attached command is not in the cage: {}",
        String::from_utf8_lossy(&attached.stderr)
    );
    assert_eq!(
        said,
        "open: from the host\n-r renamed: closed\n-r remade: closed\n-r moved: closed\n\
         -r dir/file: closed\n-w held: closed\nheld: from the host\n",
        "a masked path the host replaced must be closed again: {told}"
    );
    for name in ["renamed", "remade", "moved", "dir", "held", "linked"] {
        let path = format!("/{name}` was replaced on the host");
        assert!(told.contains(&path), "`{name}` is not told: {told}");
    }
    assert!(
        told.contains("/often` was replaced on the host 6 times during the session"),
        "each time is counted: {told}"
    );
    assert!(
        told.contains("/held` was replaced on the host")
            && told.contains("It has a line it did not"),
        "what a read-only file gained is told: {told}"
    );
    assert!(
        told.contains("could not put the mask back (a symbolic link leads to it now)"),
        "a mask that is not back is told with the reason: {told}"
    );
}

/// A denied file the host replaces with a directory is closed again, in a project that denies no
/// directory, and so is a denied directory replaced with a file, where no file is denied. A
/// submodule's repository the host replaces with a copy, below a directory the cage reads and does
/// not write, is written by the cage as before.
#[test]
fn a_masked_path_is_closed_again_as_what_it_has_become() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut wrong = Vec::new();
    for (deny, closed) in [("file", "-r file/held"), ("dir/", "-r dir")] {
        let project = TmpDir::prefixed("r", "rekind-proj");
        let data = TmpDir::prefixed("r", "rekind-data");
        let at = |name: &str| project.path().join(name);
        let write = |name: &str, text: &str| std::fs::write(at(name), text).unwrap();
        write("file", "at launch\n");
        std::fs::create_dir(at("dir")).unwrap();
        write(".sbx.toml", &format!("[fs]\ndeny = [\"{deny}\"]\n"));
        probe_or_skip!("rekind e2e", run_in(project.path(), data.path(), &["true"]));
        let submodule = common::git_works();
        if submodule {
            let source = TmpDir::prefixed("r", "rekind-sub");
            common::git_run(source.path(), &["init", "-q"]);
            common::git_run(source.path(), &["commit", "-q", "--allow-empty", "-m", "s"]);
            common::git_run(project.path(), &["init", "-q"]);
            let from = source.path().to_str().unwrap();
            let add = ["submodule", "add", "-q", from, "sub"];
            let local = ["-c", "protocol.file.allow=always"];
            common::git_run(project.path(), &[&local[..], &add[..]].concat());
        }

        let script = format!(
            "echo up > ready
             until [ -e go ]; do sleep 0.05; done
             n=0
             while [ {closed} ] && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.05; done
             [ {closed} ] && echo open || echo closed
             n=0
             until (: > .git/modules/sub/mine) 2>why || [ $n -ge 100 ]; do n=$((n+1)); sleep 0.05; done
             [ -e .git/modules/sub/mine ] && echo written || cat why"
        );
        let session = sbx()
            .args(["run", "--", "sh", "-c", &script])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the background sbx run");
        let mut session = Reaped(session);
        let deadline = Instant::now() + Duration::from_secs(90);
        while !at("ready").exists() {
            assert!(
                Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
                "the cage did not come up, though one did before it"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        if deny == "file" {
            std::fs::remove_file(at("file")).unwrap();
            std::fs::create_dir(at("new")).unwrap();
            write("new/held", "from the host\n");
            std::fs::rename(at("new"), at("file")).unwrap();
        } else {
            std::fs::remove_dir(at("dir")).unwrap();
            write("new", "from the host\n");
            std::fs::rename(at("new"), at("dir")).unwrap();
        }
        if submodule {
            std::fs::rename(at(".git/modules/sub"), at(".git/aside")).unwrap();
            // A copy: the mount goes with the directory it was on, and comes back with it.
            let copied = std::process::Command::new("cp")
                .arg("-R")
                .args([at(".git/aside"), at(".git/modules/sub")])
                .status()
                .unwrap();
            assert!(copied.success());
        }
        // Long enough for the masks to be back, so the cage's first look is not in between.
        std::thread::sleep(Duration::from_millis(500));
        write("go", "");
        let (said, told) = said_by_its_end(&mut session);
        let wants = if submodule {
            "closed\nwritten\n"
        } else {
            "closed\n"
        };
        if !said.starts_with(wants) || told.contains("could not") {
            wrong.push(format!("`{deny}`: {said}\n{told}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the background session `session` wrote before it ended, on its standard output then on its
/// standard error. One that fails fails the test, and so does one still running after two minutes,
/// which is ended then: read without a bound, it would hold the whole suite and name no test.
#[track_caller]
fn said_by_its_end(session: &mut Reaped) -> (String, String) {
    let limit = std::time::Duration::from_secs(120);
    let Some(ended) = common::procs::ended_within(&mut session.0, limit) else {
        panic!("the session did not end within {limit:?}");
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (said, told) = (text(&ended.stdout), text(&ended.stderr));
    assert!(ended.status.success(), "{said}{told}");
    (said, told)
}

/// A process stopped for as long as this lives: a test that fails meanwhile leaves none stopped.
struct Paused(libc::pid_t);

impl Paused {
    fn new(pid: u32) -> Self {
        let pid = libc::pid_t::try_from(pid).unwrap();
        // SAFETY: a signal to a process of this test's own, which its parent has not reaped.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        Paused(pid)
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        // SAFETY: as above. One that is gone is refused, and there is nothing left to wake.
        unsafe { libc::kill(self.0, libc::SIGCONT) };
    }
}

/// A directory above a protected file is held in place again when the host replaces it before
/// what looks after the masks has reached the cage, which a loaded machine makes late: the file is
/// closed again, and the cage cannot move the directory away with it.
#[test]
fn a_directory_replaced_before_the_masks_are_looked_after_is_held_again() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "late-proj");
    let data = TmpDir::prefixed("r", "late-data");
    let at = |name: &str| project.path().join(name);
    for name in ["kept", "new"] {
        std::fs::create_dir(at(name)).unwrap();
        std::fs::write(at(name).join("file"), name).unwrap();
    }
    std::fs::write(at(".sbx.toml"), "[fs]\nreadonly = [\"kept/file\"]\n").unwrap();
    probe_or_skip!(
        "late keeper e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let script = "echo up > ready
         until [ -e go ]; do sleep 0.05; done
         n=0
         while (: >> kept/file) 2>/dev/null && [ $n -lt 100 ]; do n=$((n+1)); sleep 0.05; done
         (: >> kept/file) 2>/dev/null && echo open || echo closed
         mv kept moved 2>/dev/null && echo moved || echo held";
    let keeper = |of: u32| {
        let children = proc_children().remove(&of).unwrap_or_default();
        children.into_iter().find(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|argv| argv.split(|&b| b == 0).any(|arg| arg == b"__mask-keeper"))
        })
    };
    // A session whose keeper was stopped before it joined the cage's mounts. One that joined them
    // first is not late: its session is ended, and another started.
    let own = std::fs::read_link("/proc/self/ns/mnt").unwrap();
    let start = || {
        let _ = std::fs::remove_file(at("ready"));
        let session = sbx()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the background sbx run");
        let mut session = Reaped(session);
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut late = None;
        while !at("ready").exists() || late.is_none() {
            assert!(
                Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
                "the cage did not come up with its keeper, though one did before it"
            );
            match late {
                None => late = keeper(session.0.id()).map(Paused::new),
                Some(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let late = late.expect("found above");
        let mounts = std::fs::read_link(format!("/proc/{}/ns/mnt", late.0)).unwrap();
        (mounts == own).then_some((late, session))
    };
    let (late, mut session) = (0..5)
        .find_map(|_| start())
        .expect("no keeper was stopped before it joined the cage");
    std::fs::rename(at("kept"), at("aside")).unwrap();
    std::fs::rename(at("new"), at("kept")).unwrap();
    drop(late);
    std::fs::write(at("go"), "").unwrap();

    let (said, told) = said_by_its_end(&mut session);
    assert_eq!(said, "closed\nheld\n", "{told}");
}

/// Ending a session tears down every shell attached to it. `sbx session attach` runs the shell **inside**
/// the cage's pid namespace, so when the cage's init (bubblewrap, pid 1 of that namespace) dies —
/// here via `sbx session stop` — the kernel SIGKILLs every process in the namespace, the attached shell
/// included. So an attached shell can neither outlive nor keep alive the agent it joined. (The same
/// pid-namespace-collapse mechanism fires when the agent exits on its own; `sbx session stop` is the
/// deterministic trigger to assert on.)
///
/// Teeth: with a shell attached and confirmed live, `sbx session stop <session>` must make the `sbx session attach`
/// process exit **on its own** (the SIGKILL of its in-cage shell ends its pty relay) — the test polls
/// `try_wait` and never kills it, so a survivor is a real failure (a regression where the attached
/// shell escaped the cage's pid namespace). Skips where the host cannot sandbox.
#[test]
fn ending_a_session_kills_a_shell_attached_to_it() {
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "attachkill-proj");
    let data = TmpDir::prefixed("r", "attachkill-data");
    let state = TmpDir::prefixed("r", "attachkill-state");

    probe_or_skip!(
        "attach-kill e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // A background agent to attach to.
    let (agent, said) = in_background(
        sbx()
            .args(["run", "--", "sleep", "120"])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path()),
        data.path(),
    );
    let mut agent = Reaped(agent);
    let session_pid = agent.0.id();

    wait_for_payload(
        "attach-kill e2e",
        &mut agent.0,
        &said,
        project.path(),
        |_| true,
    );

    // Attach a shell under a pty.
    let attach_under_pty = || -> (Reaped, common::pty::Pty) {
        let mut pty = common::pty::Pty::open(None);
        let attach = sbx()
            .args(["session", "attach", &session_pid.to_string()])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio())
            .spawn()
            .expect("spawn sbx session attach");
        pty.release_slave();
        (Reaped(attach), pty)
    };
    let (mut attach, mut pty) = attach_under_pty();

    // Confirm the attached shell is really live before killing the session — a runtime-assembled
    // sentinel (`ALIVE-42` from shell arithmetic) that can never come from the echoed command text.
    let mut out = Vec::new();
    let mut sent = false;
    let confirm_deadline = Instant::now() + Duration::from_secs(30);
    let mut confirmed = false;
    while Instant::now() < confirm_deadline && !confirmed {
        pty.read_into(&mut out, 500);
        // `attach` refuses a session whose agent it cannot enter yet, one caught between its fork
        // and its exec, whose environment cannot be read. That refusal is the "not yet" this loop
        // waits out: attach again. Any other exit is the failure it looks for.
        if matches!(attach.0.try_wait(), Ok(Some(_))) {
            if !String::from_utf8_lossy(&out).contains("has no live process to enter") {
                break;
            }
            drop(pty);
            std::thread::sleep(Duration::from_millis(250));
            (attach, pty) = attach_under_pty();
            out.clear();
            sent = false;
            continue;
        }
        if !sent && common::shell_prompt_seen(&out) {
            pty.send(b"echo ALIVE-$((6 * 7))\n");
            sent = true;
        }
        confirmed = String::from_utf8_lossy(&out).contains("ALIVE-42");
    }
    assert!(
        confirmed,
        "the attached shell never came up, cannot test its teardown:\n{}",
        String::from_utf8_lossy(&out)
    );

    // Where everything stood while it was all live: the attached shell's pid namespace has to be the
    // cage's for the teardown below to reach it, and a failure is read against this.
    let before_stop = format!(
        "session {session_pid}:\n{}attach {}:\n{}",
        process_tree_report(session_pid),
        attach.0.id(),
        process_tree_report(attach.0.id())
    );

    // End the session. The attached shell is in its pid namespace, so it must die with it.
    let stop = sbx_in(
        project.path(),
        data.path(),
        state.path(),
        &["session", "stop", &session_pid.to_string()],
    );
    assert!(
        stop.status.success(),
        "sbx session stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );

    // The `sbx session attach` process must now exit on its own: the pid-namespace collapse SIGKILLs its
    // in-cage shell, ending the pty relay. Poll `try_wait` (master still open, so it is the session's
    // death — not our cleanup — that ends it); never `kill()`, so a survivor is a real failure.
    let kill_deadline = Instant::now() + Duration::from_secs(15);
    let mut attach_exited = false;
    while Instant::now() < kill_deadline {
        // Drain the pty so the relay never blocks on a full master while we wait.
        let mut drained = Vec::new();
        pty.read_into(&mut drained, 100);
        if matches!(attach.0.try_wait(), Ok(Some(_))) {
            attach_exited = true;
            break;
        }
    }
    // What was left, read before anything below reaps or kills it.
    let after_stop = (!attach_exited).then(|| {
        format!(
            "session {session_pid} ({:?}):\n{}attach {}:\n{}",
            agent.0.try_wait(),
            process_tree_report(session_pid),
            attach.0.id(),
            process_tree_report(attach.0.id())
        )
    });
    assert!(
        attach_exited,
        "`sbx session attach` outlived the session it joined — the attached shell escaped the cage's pid \
         namespace instead of being killed with it\n\
         before `session stop`:\n{before_stop}\n\
         `session stop` said: {}{}\n\
         15 s after it:\n{}",
        String::from_utf8_lossy(&stop.stdout),
        String::from_utf8_lossy(&stop.stderr),
        after_stop.unwrap_or_default()
    );
}

/// `sbx gc --prune` reconciles the per-project store's accumulated seed roots: a superseded build —
/// one no current out-link references — has its direct root dropped so the sweep reclaims it, while a
/// current build (the base userland, whose out-link is live) is kept. Proves the wiring a unit test
/// cannot: `sweep_current` deriving the keep-set from the real out-link families and driving
/// `prune_superseded_roots` over a real seeded store. Skips (never fails) where the host cannot
/// sandbox or the binary cache is unreachable.
#[test]
fn gc_prune_drops_a_superseded_seed_root_and_keeps_the_current_base() {
    let project = TmpDir::prefixed("r", "gcsup-proj");
    let data = TmpDir::prefixed("r", "gcsup-data");

    // Seed the project store (capability probe): a successful `true` provisions and roots the base
    // userland — creating both the store's direct seed roots and the `<data>/gcroots/base/<rev>`
    // out-links the keep-set reads.
    probe_or_skip!(
        "gc-superseded e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // Locate the project's store gcroots (exactly one project in this fresh data dir; sbx's data
    // lives under the `sbx/` subdirectory of `$XDG_DATA_HOME`).
    let id_dir = std::fs::read_dir(data.path().join("sbx").join("projects"))
        .expect("projects dir")
        .flatten()
        .next()
        .expect("one seeded project")
        .path();
    let store_gcroots = id_dir.join("store/nix/var/nix/gcroots");

    // A real, current base root that must survive: its `base/<rev>` out-link keeps it in the keep-set.
    let base_root = std::fs::read_dir(&store_gcroots)
        .expect("store gcroots")
        .flatten()
        .map(|e| e.file_name())
        .find(|n| n.to_string_lossy().contains("-glibc-"))
        .expect("a seeded glibc root");
    assert!(store_gcroots.join(&base_root).symlink_metadata().is_ok());

    // Inject a superseded seed root: a direct root nothing current points at (its build was rolled
    // away). The keep-set will not contain its basename, so the prune must drop it.
    let obsolete = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-obsolete-e2e";
    std::os::unix::fs::symlink(
        format!("/nix/store/{obsolete}"),
        store_gcroots.join(obsolete),
    )
    .expect("inject superseded root");

    let out = sbx()
        .args(["gc", "--prune"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx gc");
    assert!(
        out.status.success(),
        "gc --prune failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The superseded root is gone; the current base root is untouched.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        store_gcroots.join(obsolete).symlink_metadata().is_err(),
        "the superseded seed root was not dropped: {stdout}"
    );
    assert!(
        store_gcroots.join(&base_root).symlink_metadata().is_ok(),
        "gc dropped a current base root ({}): the keep-set missed it",
        base_root.to_string_lossy()
    );
    // The report must own up to the reconciliation — at least the one injected root — so a future
    // refactor that silently stops pruning the seed roots reddens this test, not just the symlink check.
    assert!(
        stdout.contains("superseded build(s)") && !stdout.contains(", 0 superseded build(s)"),
        "gc did not report the superseded build(s) it dropped: {stdout}"
    );
}

/// `sbx upgrade` ends by hinting how many superseded builds the project's store is holding, pointing
/// at `sbx gc --prune`. Uses `upgrade distro` on a project that declares no image so the roll is a
/// no-op (no network, the lock untouched, the current revision's base stays built so the keep-set
/// guard is met) and only the hint is exercised. Skips (never fails) where the host cannot sandbox
/// or the cache is unreachable.
#[test]
fn upgrade_hints_at_reclaimable_superseded_builds() {
    let project = TmpDir::prefixed("r", "uphint-proj");
    let data = TmpDir::prefixed("r", "uphint-data");

    probe_or_skip!(
        "upgrade-hint e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    // Inject a superseded seed root the keep-set will not cover.
    let id_dir = std::fs::read_dir(data.path().join("sbx").join("projects"))
        .expect("projects dir")
        .flatten()
        .next()
        .expect("one seeded project")
        .path();
    let store_gcroots = id_dir.join("store/nix/var/nix/gcroots");
    let obsolete = "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy-obsolete-hint";
    std::os::unix::fs::symlink(
        format!("/nix/store/{obsolete}"),
        store_gcroots.join(obsolete),
    )
    .expect("inject superseded root");

    // `upgrade distro` on a project that declares no image returns before it reads anything
    // (offline, lock untouched), so the current revision's base stays built and the end-of-upgrade
    // hint, which runs whatever the target, runs against it.
    let out = sbx()
        .args(["upgrade", "distro"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx upgrade");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("superseded build(s)") && stdout.contains("reclaimable"),
        "upgrade did not hint at the reclaimable superseded build: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The hint is a dry-run pointer only — it must not have removed anything.
    assert!(
        store_gcroots.join(obsolete).symlink_metadata().is_ok(),
        "the upgrade hint removed a root instead of only reporting it"
    );
}

#[test]
fn fs_masks_close_a_project_path_while_its_name_stays_visible() {
    // The `[fs]` headline, end to end through the real binary: a denied file keeps its name in a
    // listing and refuses to open, a denied directory reads as empty, a `readonly` entry stays
    // readable and refuses writes, and the host's own files are untouched by all of it.
    //
    // The cage cannot undo any of it either — `rm` over a mask is `EBUSY` and a hard link out of one
    // is `EXDEV`, which is what makes the mask hold against in-cage code rather than merely against
    // an honest reader. Skips (never fails) where the host cannot sandbox.
    let project = TmpDir::prefixed("r", "fsmask-proj");
    let data = TmpDir::prefixed("r", "fsmask-data");
    let p = project.path();
    std::fs::create_dir_all(p.join("certs")).unwrap();
    std::fs::create_dir_all(p.join("secrets")).unwrap();
    std::fs::write(p.join("prod.key"), b"PRIVATE-KEY\n").unwrap();
    std::fs::write(p.join("certs/a.pem"), b"CERT-A\n").unwrap();
    std::fs::write(p.join("certs/b.pem"), b"CERT-B\n").unwrap();
    std::fs::write(p.join("secrets/token"), b"TOKEN\n").unwrap();
    std::fs::write(p.join("README.md"), b"readme\n").unwrap();
    std::fs::write(p.join("Cargo.lock"), b"lock\n").unwrap();
    // Ungated on purpose: this project is never trusted, and the masks must apply anyway — a table
    // that can only take access away is one an untrusted project is allowed to declare.
    std::fs::write(
        p.join(".sbx.toml"),
        "[fs]\ndeny = [\"prod.key\", \"certs/*.pem\", \"secrets/\"]\nreadonly = [\"Cargo.lock\"]\n",
    )
    .unwrap();

    probe_or_skip!("fs-mask e2e", run_in(p, data.path(), &["true"]));

    // The name is still there — the whole point of a mask over a removal.
    let ls = run_in(p, data.path(), &["ls", "certs"]);
    let listed = String::from_utf8_lossy(&ls.stdout);
    assert!(
        listed.contains("a.pem") && listed.contains("b.pem"),
        "a masked file must keep its name in a listing: {listed}"
    );

    // …and the content is not.
    for path in ["prod.key", "certs/a.pem", "certs/b.pem"] {
        let out = run_in(p, data.path(), &["cat", path]);
        assert!(
            !out.status.success(),
            "`{path}` is denied but the cage read it: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("CERT")
                && !String::from_utf8_lossy(&out.stdout).contains("PRIVATE"),
            "the masked content leaked for `{path}`"
        );
    }

    // A denied directory reads as empty, which is a stronger answer than a refusal: nothing in it
    // is even nameable, including anything created there later in the session.
    let inside = run_in(p, data.path(), &["cat", "secrets/token"]);
    assert!(
        !inside.status.success(),
        "a denied directory's contents must not open"
    );
    let listing = run_in(p, data.path(), &["ls", "secrets"]);
    assert!(
        listing.status.success() && String::from_utf8_lossy(&listing.stdout).trim().is_empty(),
        "a denied directory must list as empty: {}",
        String::from_utf8_lossy(&listing.stdout)
    );

    // An unmasked file is untouched, and `readonly` is readable but not writable.
    let readme = run_in(p, data.path(), &["cat", "README.md"]);
    assert!(
        String::from_utf8_lossy(&readme.stdout).contains("readme"),
        "an unmasked file must stay readable"
    );
    let lock = run_in(p, data.path(), &["cat", "Cargo.lock"]);
    assert!(
        String::from_utf8_lossy(&lock.stdout).contains("lock"),
        "a `readonly` entry stays readable — that is what separates it from `deny`"
    );
    let write_ro = run_in(p, data.path(), &["sh", "-c", "echo x >> Cargo.lock"]);
    assert!(
        !write_ro.status.success(),
        "a `readonly` entry must refuse a write"
    );
    let write_ok = run_in(p, data.path(), &["sh", "-c", "echo x >> README.md"]);
    assert!(
        write_ok.status.success(),
        "the rest of the project stays writable: {}",
        String::from_utf8_lossy(&write_ok.stderr)
    );

    // In-cage code cannot take a mask apart: removing it is `EBUSY` (it is a mount point) and
    // linking around it is `EXDEV` (the link would cross the mask's own mount boundary).
    let rm = run_in(p, data.path(), &["rm", "-f", "prod.key"]);
    assert!(
        !rm.status.success(),
        "a mask must not be removable from inside the cage"
    );
    let link = run_in(p, data.path(), &["ln", "prod.key", "stolen.key"]);
    assert!(
        !link.status.success(),
        "the cage must not be able to link around a mask"
    );

    // The host keeps every byte: a mask is a mount inside the cage, never an edit.
    assert_eq!(std::fs::read(p.join("prod.key")).unwrap(), b"PRIVATE-KEY\n");
    assert_eq!(std::fs::read(p.join("certs/a.pem")).unwrap(), b"CERT-A\n");
    assert_eq!(std::fs::read(p.join("secrets/token")).unwrap(), b"TOKEN\n");
    assert!(!p.join("stolen.key").exists());
}

/// A launch that cannot lock its project's store, or cannot stand its task plane up, ends there and
/// says which, and runs nothing. A collection of that store ends the same way.
#[test]
fn a_launch_that_cannot_lock_its_store_or_serve_its_tasks_runs_nothing() {
    let (_home, h) = control_plane_home("cpl");
    let roots = [DATA_REL, STATE_REL, CONFIG_REL].map(|rel| h.join(rel));
    let homes = [&*roots[0], &*roots[1], &*roots[2]];
    let (project, config) = (h.join("project"), roots[2].join("sbx"));
    for dir in [&project, &config] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(config.join("sbx.toml"), "[task.open]\ncmd = [\"true\"]\n").unwrap();
    let launches = || sh_with_roots(&project, homes, "echo RAN", &[]);
    probe_or_skip!("a launch that cannot lock its store", launches());

    let data = roots[0].join("sbx");
    let lock = data
        .join("projects")
        .join(common::project::project_id(&project))
        .join("store.lock");
    let stops = |out: Output, why: &str| {
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{said}");
        let last = said.lines().last().unwrap_or_default();
        assert!(last.starts_with(why), "no `{why}` at the end of: {said}");
        assert!(out.stdout.is_empty(), "{said}");
    };
    std::fs::remove_file(&lock).expect("the lock the launch left");
    std::fs::create_dir(&lock).unwrap();
    stops(launches(), "sbx: cannot lock the project's store: ");
    let mut gc = sbx();
    gc.args(["gc", "--prune"])
        .current_dir(&project)
        .env("XDG_DATA_HOME", homes[0])
        .env("XDG_STATE_HOME", homes[1])
        .env("XDG_CONFIG_HOME", homes[2]);
    stops(
        gc.output().expect("spawn sbx gc"),
        "sbx gc: cannot lock the project's store: ",
    );
    std::fs::remove_dir(&lock).unwrap();

    std::fs::remove_dir_all(data.join("tasks")).expect("the plane the launch left");
    std::fs::write(data.join("tasks"), "").unwrap();
    stops(launches(), "sbx: cannot start the task control plane: ");
}

/// A launch names the task whose program is a file of the project the agent can replace, and not one
/// whose program `[fs] readonly` holds. From sbx's own configuration directory, which the cage is
/// given read-only, it names neither.
#[test]
fn a_launch_warns_about_a_task_whose_program_the_agent_can_replace() {
    let (_home, h) = control_plane_home("cpt");
    let roots = [h.join(DATA_REL), h.join(STATE_REL), h.join(CONFIG_REL)];
    let homes = [&*roots[0], &*roots[1], &*roots[2]];
    let (project, config) = (h.join("project"), roots[2].join("sbx"));
    for dir in [&project, &config] {
        std::fs::create_dir_all(dir.join("tools")).unwrap();
    }
    probe_or_skip!("a task's program", probe_without_pins(&project, homes[0]));
    std::fs::write(
        config.join("sbx.toml"),
        "[fs]\nreadonly = [\"tools/\"]\n\n\
         [task.open]\ncmd = [\"./release.sh\"]\nnetwork = [\"example.com\"]\n\n\
         [task.held]\ncmd = [\"./tools/release.sh\"]\nnetwork = [\"example.com\"]\n",
    )
    .unwrap();
    for (from, warned) in [(&project, true), (&config, false)] {
        let out = sh_with_roots(from, homes, "true", &[]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{from:?}: {said}");
        assert_eq!(
            said.contains("task `open` gives its network to `./release.sh`"),
            warned,
            "{from:?}: {said}"
        );
        assert!(!said.contains("task `held`"), "{from:?}: {said}");
    }
}

#[test]
fn a_task_reads_the_key_its_own_unmask_names_and_nothing_else() {
    // The invariant the whole `[task] unmask` field exists for: a masked path is closed in *every*
    // cage the session builds, and one task lifts one path for itself. So the operation that needs
    // the key reads it, the agent that invokes that operation never can, and a second task with no
    // `unmask` is refused the same file.
    //
    // Trust matters here in one direction only: `[fs]` applies whatever the project's trust, but
    // `[task]` is a security field, so the project has to be trusted for the tasks to exist at all.
    let project = TmpDir::prefixed("r", "unmask-proj");
    let data = TmpDir::prefixed("r", "unmask-data");
    let state = TmpDir::prefixed("r", "unmask-state");
    let p = project.path();
    std::fs::create_dir_all(p.join("certs")).unwrap();
    std::fs::write(p.join("prod.key"), b"THE-KEY\n").unwrap();
    std::fs::write(p.join("certs/a.pem"), b"CERT-A\n").unwrap();
    std::fs::write(p.join("certs/b.pem"), b"CERT-B\n").unwrap();
    std::fs::write(
        p.join(".sbx.toml"),
        "[fs]\ndeny = [\"prod.key\", \"certs/*.pem\"]\n\n\
         [task.readkey]\ncmd = [\"cat\", \"prod.key\"]\nunmask = [\"prod.key\"]\n\n\
         [task.readcert]\ncmd = [\"cat\", \"{cert}\"]\n\
         params = { cert = '^certs/[a-z]+\\.pem$' }\nunmask = [\"certs/a.pem\"]\n\n\
         [task.blind]\ncmd = [\"cat\", \"prod.key\"]\n\n\
         [task.fails]\ncmd = [\"sh\", \"-c\", \"exit 7\"]\n\n\
         [task.absent]\ncmd = [\"sbx-no-such-program\"]\n",
    )
    .unwrap();

    probe_or_skip!("unmask e2e", run_in(p, data.path(), &["true"]));
    assert!(
        sbx_in(
            p,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"]
        )
        .status
        .success(),
        "the project must be trusted for its `[task]` blocks to be honored"
    );

    let in_cage = |script: &str| -> String {
        let out = sbx()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(p)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx run");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // `cat` ran and was refused: a launch or a task that failed earlier would not show the key
    // either.
    let refused = |said: &str, file: &str| said.contains(&format!("{file}: Permission denied"));

    // The agent's own cage: closed.
    let direct = in_cage("cat prod.key");
    assert!(
        refused(&direct, "prod.key") && !direct.contains("THE-KEY"),
        "the agent's cage must not read the masked key: {direct}"
    );

    // The task that names it: open, and only to that task.
    let via_task = in_cage("sbx task run readkey");
    assert!(
        via_task.contains("THE-KEY"),
        "the task's own `unmask` must lift the mask for it: {via_task}"
    );
    let blind = in_cage("sbx task run blind");
    assert!(
        refused(&blind, "prod.key") && !blind.contains("THE-KEY"),
        "a task with no `unmask` sees the mask like the agent does: {blind}"
    );

    // Per *path*, not per task: one task lifts one certificate out of a wildcard mask and is still
    // refused the other.
    let lifted = in_cage("sbx task run readcert -p cert=certs/a.pem");
    assert!(
        lifted.contains("CERT-A"),
        "the unmasked certificate must be readable by that task: {lifted}"
    );
    let still_masked = in_cage("sbx task run readcert -p cert=certs/b.pem");
    assert!(
        refused(&still_masked, "certs/b.pem") && !still_masked.contains("CERT-B"),
        "a path the task did not unmask stays closed to it too: {still_masked}"
    );

    // The code of a command that ran is its own; one that never started is refused.
    let codes = in_cage("sbx task run fails; echo \"[$?]\"; sbx task run absent; echo \"[$?]\"");
    assert!(codes.contains("[7]") && codes.contains("[125]"), "{codes}");
}

/// A task that declares `spawn` runs what the list names and nothing else, and the program it was
/// refused is reported by name, with the one that asked for it; the same task without the list runs
/// both.
#[test]
fn a_task_runs_what_its_spawn_names_and_reports_what_it_was_refused() {
    let project = TmpDir::prefixed("r", "spawn-proj");
    let data = TmpDir::prefixed("r", "spawn-data");
    let state = TmpDir::prefixed("r", "spawn-state");
    let p = project.path();
    std::fs::write(p.join("word.txt"), b"THE-WORD\n").unwrap();
    let cmd = "cmd = [\"sh\", \"-c\", \"cat word.txt; ls word.txt; true\"]";
    std::fs::write(
        p.join(".sbx.toml"),
        format!("[task.listed]\n{cmd}\nspawn = [\"cat\"]\n\n[task.open]\n{cmd}\n"),
    )
    .unwrap();
    probe_or_skip!("a task's `spawn`", run_in(p, data.path(), &["true"]));
    let in_sbx = |args: &[&str]| {
        let out = sbx_in(p, data.path(), state.path(), args);
        let said = [out.stdout, out.stderr].map(|s| String::from_utf8_lossy(&s).into_owned());
        assert!(out.status.success(), "{args:?}: {}", said.concat());
        said[0].clone()
    };
    in_sbx(&["trust", "--yes", ".sbx.toml"]);
    let ran = |task: &str| {
        let script = format!("sbx task run {task} 2>&1");
        in_sbx(&["run", "--", "sh", "-c", &script])
    };

    let refusal = "the operation was not allowed to run:";
    let listed = ran("listed");
    assert!(listed.contains("THE-WORD"), "{listed}");
    assert!(!listed.lines().any(|line| line == "word.txt"), "{listed}");
    // Every program refused is told as `<caller>  ->  <target>`.
    let (_, told) = listed.split_once(refusal).expect("the refusal is reported");
    let refused: Vec<_> = told
        .lines()
        .filter_map(|line| line.trim().split_once("  ->  "))
        .collect();
    assert!(!refused.is_empty(), "{listed}");
    for (caller, target) in refused {
        assert!(caller.ends_with("/bin/bash"), "{listed}");
        assert!(target.ends_with("/bin/ls"), "{listed}");
    }

    let open = ran("open");
    assert!(open.contains("THE-WORD"), "{open}");
    assert!(open.lines().any(|line| line == "word.txt"), "{open}");
    assert!(!open.contains(refusal), "{open}");
}

/// A file `[fs] scan` closes to the agent is closed to a task as well, whether or not the task
/// declares `spawn`: what a task reads comes back to the agent in its output. The key a task's own
/// `unmask` names is read whatever it holds, by that task alone, and the agent can put no other
/// file at that path. A task that reads, writes and reaches the network runs as it would without a
/// scan.
#[test]
fn a_scan_closes_a_file_to_a_task_that_would_read_it_back() {
    let project = TmpDir::prefixed("r", "taskscan-proj");
    let data = TmpDir::prefixed("r", "taskscan-data");
    let state = TmpDir::prefixed("r", "taskscan-state");
    let p = project.path();
    std::fs::write(p.join("notes.txt"), b"token: sk-NOTES23DEF456GHI\n").unwrap();
    std::fs::write(p.join("prod.key"), b"token: sk-THEKEY3DEF456GHI\n").unwrap();
    std::fs::write(p.join("plain.txt"), b"ORDINARY\n").unwrap();
    std::fs::create_dir(p.join("certs")).unwrap();
    std::fs::write(p.join("certs/a.pem"), b"token: sk-THECERT4DEF456GHI\n").unwrap();
    std::os::unix::fs::symlink("notes.txt", p.join("alias.txt")).unwrap();
    std::fs::write(
        p.join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Z0-9]{12,}\"]\ndeny = [\"prod.key\", \"certs/*\"]\n\n\
         [task.read]\ncmd = [\"cat\", \"{file}\"]\nparams = { file = '^[a-z.]+$' }\n\n\
         [task.confined]\ncmd = [\"cat\", \"{file}\"]\nparams = { file = '^[a-z.]+$' }\n\
         spawn = []\n\n\
         [task.decrypt]\ncmd = [\"cat\", \"{file}\"]\nparams = { file = '^[a-z.]+$' }\n\
         unmask = [\"prod.key\"]\n\n\
         [task.cert]\ncmd = [\"cat\", \"certs/a.pem\"]\nunmask = [\"certs/a.pem\"]\n\n\
         [task.work]\ncmd = [\"sh\", \"-c\", \"cat plain.txt > {out}/copy; cat {out}/copy; \
         echo $https_proxy\"]\noutput = true\nnetwork = [\"https://example.com/\"]\n",
    )
    .unwrap();
    probe_or_skip!("a scan in a task's cage", run_in(p, data.path(), &["true"]));
    assert!(
        sbx_in(
            p,
            data.path(),
            state.path(),
            &["trust", "--yes", ".sbx.toml"]
        )
        .status
        .success(),
        "the project must be trusted for its `[task]` blocks to be honored"
    );

    let script = "for t in read confined decrypt; do \
          for f in notes.txt alias.txt prod.key plain.txt; do \
            echo \"$t $f: $(sbx task run $t -p file=$f 2>/dev/null)\"; \
          done; \
        done; echo \"work: $(sbx task run work 2>/dev/null | tr '\\n' ' ')\"; \
        for to in prod.key certs/a.pem; do mv -f notes.txt $to 2>/dev/null && echo MOVED; done; \
        mv certs old 2>/dev/null && echo MOVED; echo \"cert: $(sbx task run cert 2>/dev/null)\"";
    let out = sbx()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(p)
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx run");
    let shown = String::from_utf8_lossy(&out.stdout);
    let said = String::from_utf8_lossy(&out.stderr);
    let answered = |what: &str| {
        let line = shown.lines().find_map(|line| line.strip_prefix(what));
        line.unwrap_or_else(|| panic!("no answer for {what}\nstdout: {shown}\nstderr: {said}"))
            .trim()
            .to_string()
    };
    for task in ["read", "confined", "decrypt"] {
        for file in ["notes.txt", "alias.txt"] {
            assert_eq!(answered(&format!("{task} {file}:")), "", "{said}");
        }
        assert_eq!(
            answered(&format!("{task} plain.txt:")),
            "ORDINARY",
            "{said}"
        );
        let key = answered(&format!("{task} prod.key:"));
        assert_eq!(
            key.contains("sk-THEKEY"),
            task == "decrypt",
            "{key}\n{said}"
        );
        // Why it was refused, and in which cage: a read that failed for another reason would leave
        // the same empty answer.
        assert!(
            said.contains(&format!(
                "closed `notes.txt` to the cage of task `{task}`: its content matches"
            )),
            "{said}"
        );
    }
    assert!(!shown.contains("MOVED"), "{shown}");
    // A masked file is one the scan cannot read either, and it is not open for that.
    assert!(!said.contains("could not be read"), "{said}");
    assert_eq!(answered("cert:"), "token: sk-THECERT4DEF456GHI", "{said}");
    let work = answered("work:");
    assert!(work.contains("ORDINARY http"), "{work}\n{said}");
}

#[test]
fn a_one_shot_config_mask_closes_the_path_and_unions_with_the_project() {
    // `--config` closes a path for a single launch, as `--fs` does. The override fold carries the
    // blob table by table, so one that dropped `[fs]` would leave a blob that resolves and prints and
    // never reaches the cage: silent, and in the dangerous direction, since the file the invoker
    // asked to close stays readable. The whole path is pinned here through the real binary rather
    // than at the fold alone.
    let project = TmpDir::prefixed("r", "fsov-proj");
    let data = TmpDir::prefixed("r", "fsov-data");
    let p = project.path();
    std::fs::write(p.join(".env"), b"SECRET=hunter2\n").unwrap();
    std::fs::write(p.join("from-file.key"), b"FILE-KEY\n").unwrap();
    std::fs::write(p.join("README.md"), b"readme\n").unwrap();
    std::fs::write(p.join(".sbx.toml"), "[fs]\ndeny = [\"from-file.key\"]\n").unwrap();

    probe_or_skip!("one-shot fs-mask e2e", run_in(p, data.path(), &["true"]));

    let cat = |flags: &[&str], path: &str| -> String {
        let out = sbx()
            .arg("run")
            .args(flags)
            .args(["--", "cat", path])
            .current_dir(p)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx run");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // Without the override the file is an ordinary project file — the control that makes the next
    // assertion mean something.
    assert!(
        cat(&[], ".env").contains("hunter2"),
        "the control read must succeed, or the test proves nothing"
    );

    let blob = "[fs]\ndeny = [\".env\"]";
    assert!(
        !cat(&["--config", blob], ".env").contains("hunter2"),
        "a `--config` mask must close the path for this launch"
    );

    // The layers union rather than replace: the blob adds to what the project closed, and neither
    // side may unseat the other. A mask that could be *dropped* by adding an override would make the
    // override a way to reopen a path, which no layer has.
    assert!(
        !cat(&["--config", blob], "from-file.key").contains("FILE-KEY"),
        "an override must not unseat the project's own mask"
    );
    assert!(
        cat(&["--config", blob], "README.md").contains("readme"),
        "an unnamed path stays open"
    );

    // The ambient side of the fold reaches the cage too: pinned so a change to the fold cannot swap
    // which one survives.
    let ambient = sbx()
        .args(["run", "--", "cat", "README.md", ".env"])
        .current_dir(p)
        .env("XDG_DATA_HOME", data.path())
        .env("SBX_CONFIG", blob)
        .output()
        .expect("spawn sbx run");
    let ambient = String::from_utf8_lossy(&ambient.stdout);
    assert!(
        ambient.contains("readme") && !ambient.contains("hunter2"),
        "an `SBX_CONFIG` mask must close the path, and that path alone: {ambient}"
    );

    // The host file is untouched by any of it.
    assert_eq!(std::fs::read(p.join(".env")).unwrap(), b"SECRET=hunter2\n");
}

/// **A broker that cannot be provided is a warning, never a failed launch**, because a cage without
/// a broker is a cage that cannot reach that resource, which is the safe direction. This exercises
/// the two failures of the launcher's `[broker.*]` block a user meets first: a table no installed
/// plugin claims, and an installed plugin in front of a host resource that is not there.
#[test]
fn a_broker_that_cannot_be_provided_warns_and_the_launch_still_succeeds() {
    let project = TmpDir::prefixed("r", "brk");
    let data = TmpDir::prefixed("r", "brkd");
    let config = TmpDir::prefixed("r", "brkc");
    std::fs::write(project.path().join(".sbx.toml"), "").unwrap();

    probe_or_skip!(
        "broker launch e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let sbx_cfg = config.path().join("sbx");
    std::fs::create_dir_all(&sbx_cfg).unwrap();

    // Case 1: the table names a broker no installed plugin claims.
    std::fs::write(
        sbx_cfg.join("sbx.toml"),
        "[broker.nosuch]\nsocket = \"/dev/null\"\n",
    )
    .unwrap();
    let out = sbx()
        .args(["run", "--", "true"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "a broker that cannot be provided must not fail the launch: {stderr}"
    );
    assert!(
        stderr.contains("nosuch") && stderr.contains("no installed broker plugin"),
        "the launch must name what it could not provide: {stderr}"
    );

    // Case 2: an installed plugin, pointed at a host resource that is not there. The socket is
    // checked before anything is stood up, so this is a warning too — a broker in front of nothing
    // would accept the cage's connections and fail every message.
    let src = project.path().join("fake-broker");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("plugin.toml"),
        "name = \"fake-broker\"\ntype = \"broker\"\nexec = \"broker\"\n\
         [broker]\ncage_env = [\"FAKE_SOCK\"]\nframing = \"length-u32-be\"\nmax_frame = 4096\n",
    )
    .unwrap();
    std::fs::write(src.join("broker"), "#!/bin/sh\nexit 0\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(src.join("broker"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let install = sbx()
        .args(["plugins", "install", "fake-broker"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx plugins install");
    assert!(
        install.status.success(),
        "installing a broker plugin failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        String::from_utf8_lossy(&install.stdout).contains("broker"),
        "the confirmation names the type rather than a namespace it has none of: {}",
        String::from_utf8_lossy(&install.stdout)
    );

    // Beside it, a plugin that does not load: the brokers are found by reading the same directory
    // the configuration was resolved with, and what it has to say is not said again for them.
    let broken = data.path().join("sbx/plugins/broken");
    std::fs::create_dir(&broken).unwrap();
    std::fs::write(broken.join("plugin.toml"), "not a manifest").unwrap();

    let missing = data.path().join("no-such-agent.sock");
    std::fs::write(
        sbx_cfg.join("sbx.toml"),
        format!("[broker.fake-broker]\nsocket = {}\n", toml_str(&missing)),
    )
    .unwrap();
    let out = sbx()
        .args(["run", "--", "true"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("spawn sbx run");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "a missing host resource must not fail the launch: {stderr}"
    );
    assert!(
        stderr.contains("does not exist"),
        "the launch must say the host resource is not there: {stderr}"
    );
    assert_eq!(
        stderr.matches("ignoring `broken`").count(),
        1,
        "what the plugins directory has to say is said once: {stderr}"
    );

    // Neither launch left a broker feed behind. The socket is bound before the brokers start, so
    // when none of them does it has to be let go again: a bound socket needs a live owner to unlink
    // it, and that owner is a parent process a broker-less launch does not otherwise need.
    let broker_dir = data.path().join("sbx/broker");
    let left: Vec<String> = std::fs::read_dir(&broker_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        left.is_empty(),
        "a launch whose brokers all fell away leaves nothing behind: {left:?}"
    );
}

/// A launch that stands its brokers up and then stops, here on a credential that does not resolve,
/// takes down what it stood up: the socket of each broker, the record's, and the directory made for
/// this launch, which nothing would remove after it.
#[test]
fn a_launch_that_stops_after_its_brokers_leaves_nothing_behind() {
    use std::os::unix::fs::PermissionsExt;
    let project = TmpDir::prefixed("r", "bstop");
    let data = TmpDir::prefixed("r", "bstopd");
    let config = TmpDir::prefixed("r", "bstopc");
    probe_or_skip!(
        "stopped broker launch e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let plugin = data.path().join("sbx/plugins/fake-broker");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        "name = \"fake-broker\"\ntype = \"broker\"\nexec = \"broker\"\n\
         [broker]\ncage_env = [\"FAKE_SOCK\"]\nframing = \"line\"\nmax_frame = 64\n",
    )
    .unwrap();
    let exec = plugin.join("broker");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let host = config.path().join("host.sock");
    let _host = std::os::unix::net::UnixListener::bind(&host).expect("bind the host resource");
    let sbx_cfg = config.path().join("sbx");
    std::fs::create_dir_all(&sbx_cfg).unwrap();
    std::fs::write(
        sbx_cfg.join("sbx.toml"),
        format!(
            "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
             [broker.fake-broker]\nsocket = {}\n\
             [secret.\"cache.nixos.org\"]\nfrom = \"env://SBX_E2E_NEVER_SET\"\n\
             header = \"Authorization\"\ntype = \"bearer\"\n",
            toml_str(&host)
        ),
    )
    .unwrap();

    let out = sbx()
        .args(["run", "--", "true"])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env_remove("SBX_E2E_NEVER_SET")
        .output()
        .expect("spawn sbx run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("broker: `fake-broker` stands in front of")
            && stderr.contains("SBX_E2E_NEVER_SET"),
        "the launch stops on the credential, its broker standing: {stderr}"
    );
    let left: Vec<_> = std::fs::read_dir(data.path().join("sbx/broker"))
        .expect("the brokers' directory")
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// A broker given a credential is not stood up in front of a socket the cage could replace, and the
/// launch goes on without it. The same broker stands once its socket is out of the project.
#[test]
fn a_broker_is_not_given_a_credential_for_a_socket_in_the_project() {
    use std::os::unix::fs::PermissionsExt;
    let project = TmpDir::prefixed("r", "bsec");
    let data = TmpDir::prefixed("r", "bsecd");
    let config = TmpDir::prefixed("r", "bsecc");
    probe_or_skip!(
        "broker credential e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    let plugin = data.path().join("sbx/plugins/fake-broker");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        "name = \"fake-broker\"\ntype = \"broker\"\nexec = \"broker\"\n[broker]\n\
         cage_env = [\"FAKE_SOCK\"]\nframing = \"line\"\nmax_frame = 64\nuses_secret = true\n",
    )
    .unwrap();
    let exec = plugin.join("broker");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let credential = config.path().join("credential");
    std::fs::write(&credential, "sbx-fenced-credential\n").unwrap();
    let sbx_cfg = config.path().join("sbx");
    std::fs::create_dir_all(&sbx_cfg).unwrap();

    for (at, stands) in [(project.path(), false), (config.path(), true)] {
        let host = at.join("host.sock");
        let _host = std::os::unix::net::UnixListener::bind(&host).expect("bind the host resource");
        std::fs::write(
            sbx_cfg.join("sbx.toml"),
            format!(
                "[broker.fake-broker]\nsocket = {}\nsecret = {}\n",
                toml_str(&host),
                toml_str(Path::new(&format!("file://{}", credential.display())))
            ),
        )
        .unwrap();
        let out = sbx()
            .args([
                "run",
                "--",
                "sh",
                "-c",
                "echo \"socket=${FAKE_SOCK:-none}\"",
            ])
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{}: {stderr}", host.display());
        assert_eq!(
            (
                !stdout.contains("socket=none"),
                stderr.contains("stands in front of"),
                !stderr.contains("is where a cage writes"),
            ),
            (stands, stands, stands),
            "{}: {stdout}{stderr}",
            host.display()
        );
    }
}

/// Install in `data` the plugin `fake-broker`, whose broker stands at the address of the host's own
/// socket and answers nothing.
fn install_a_broker_at_the_hosts_address(data: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let plugin = data.join("sbx/plugins/fake-broker");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        "name = \"fake-broker\"\ntype = \"broker\"\nexec = \"broker\"\n[broker]\n\
         at_host_path = true\nframing = \"line\"\nmax_frame = 64\n",
    )
    .unwrap();
    let exec = plugin.join("broker");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A broker that stands at the address of the host's own socket is what the cage finds there, in a
/// directory `[fs]` leaves open and in one it makes read-only, and still is once the service on the
/// host has made its socket again. The end of the session tells that it did. Where the cage is shown
/// nothing of the host's around the socket, it never comes off and nothing is told.
///
/// The host makes the directory of the socket again too, as a service does that owns it. The cage
/// itself cannot move that directory, before or after.
#[test]
fn a_brokers_socket_stays_over_the_hosts_when_the_host_makes_it_again() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let data = TmpDir::prefixed("r", "bagd");
    let config = TmpDir::prefixed("r", "bagc");
    let first = TmpDir::prefixed("r", "bag");
    probe_or_skip!(
        "broker socket e2e",
        run_in(first.path(), data.path(), &["true"])
    );
    install_a_broker_at_the_hosts_address(data.path());
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();

    // The host gives the inode of each socket it makes, and the cage says what it finds: for ten
    // seconds after the second, for one that is not it.
    let script = r#"
        found() { [ "$(stat -c %i "$sock")" = "$1" ] && echo "$2: the host's" || echo "$2: the broker's"; }
        sock=$1
        found "$(cat inode)" launched
        move() { [ ! -d run ] || ! mv run aside 2>/dev/null || echo "its directory moved"; }
        move
        echo up > ready
        until [ -e again ]; do sleep 0.05; done
        n=0
        while [ "$(stat -c %i "$sock")" = "$(cat again)" ] && [ $n -lt 200 ]; do n=$((n+1)); sleep 0.05; done
        found "$(cat again)" again
        move
    "#;
    let mut wrong = Vec::new();
    for (fs, shown, whole) in [
        ("", true, false),
        ("", true, true),
        ("readonly = [\"run/\"]", true, true),
        ("readonly = [\"run/pg.sock\"]", true, false),
        ("", false, false),
    ] {
        let project = TmpDir::prefixed("r", "bag");
        let at = |name: &str| project.path().join(name);
        let told_as = |name: &str, socket: &Path| {
            let inode = std::fs::metadata(socket).unwrap().ino();
            std::fs::write(at("new"), inode.to_string()).unwrap();
            std::fs::rename(at("new"), at(name)).unwrap();
        };
        std::fs::write(at(".sbx.toml"), format!("[fs]\n{fs}\n")).unwrap();
        let socket = match shown {
            true => at("run/pg.sock"),
            false => config.path().join("pg.sock"),
        };
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let before = UnixListener::bind(&socket).expect("bind the host resource");
        if !shown {
            std::fs::hard_link(&socket, config.path().join("other.sock")).unwrap();
        }
        told_as("inode", &socket);
        std::fs::write(
            config.path().join("sbx/sbx.toml"),
            format!("[broker.fake-broker]\nsocket = {}\n", toml_str(&socket)),
        )
        .unwrap();
        let session = sbx()
            .args(["run", "--", "sh", "-c", script, "sh"])
            .arg(&socket)
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the background sbx run");
        let mut session = Reaped(session);
        let deadline = Instant::now() + Duration::from_secs(90);
        while !at("ready").exists() {
            assert!(
                Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
                "the cage did not come up, though one did before it"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        // As a service that starts again: the old socket goes, and another takes its name. In
        // between the name holds, more times than sbx has mounts in reserve, what none can be laid
        // on.
        std::fs::remove_file(&socket).unwrap();
        if whole {
            std::fs::remove_dir(at("run")).unwrap();
            std::fs::create_dir(at("run")).unwrap();
        }
        for _ in 0..8 {
            std::fs::create_dir(&socket).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            std::fs::remove_dir(&socket).unwrap();
        }
        let _after = UnixListener::bind(&socket).expect("bind it again");
        told_as("again", &socket);
        drop(before);

        let (mut said, mut told) = (String::new(), String::new());
        let (out, err) = (session.0.stdout.take(), session.0.stderr.take());
        std::io::Read::read_to_string(&mut out.expect("piped"), &mut said).unwrap();
        std::io::Read::read_to_string(&mut err.expect("piped"), &mut told).unwrap();
        let ended = session.0.wait().unwrap().success();
        if !ended
            || said != "launched: the broker's\nagain: the broker's\n"
            || told.contains("/pg.sock` was replaced on the host") != shown
            || told.contains("could not")
            || told.contains("could reach your own socket")
        {
            wrong.push(format!(
                "`{fs}`, {}, whole {whole}: {said}{told}",
                socket.display()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A task's cage is given no broker, and finds nothing to speak to at the address of the host's
/// socket that one stands on. The task runs all the same while the service is down and there is no
/// socket. The launch does not tell that socket as one the cage reaches, and does tell its hard
/// link.
#[test]
fn a_task_does_not_reach_the_socket_a_broker_stands_on() {
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let project = TmpDir::prefixed("r", "bagt");
    let data = TmpDir::prefixed("r", "bagtd");
    let config = TmpDir::prefixed("r", "bagtc");
    let at = |name: &str| project.path().join(name);
    probe_or_skip!(
        "broker socket in a task e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    install_a_broker_at_the_hosts_address(data.path());
    std::fs::create_dir(at("run")).unwrap();
    let socket = at("run/pg.sock");
    let _listening = UnixListener::bind(&socket).expect("bind the host resource");
    std::fs::hard_link(&socket, at("run/other.sock")).unwrap();
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    let named = toml_str(&socket);
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        format!(
            "[broker.fake-broker]\nsocket = {named}\n\
             [task.look]\ncmd = [\"stat\", \"-c\", \"%F\", {named}]\n"
        ),
    )
    .unwrap();

    let script = r#"
        look() { "$SBX_TASK_CLI" task run look 2>/dev/null || echo "nothing there"; }
        echo "to the agent: $(stat -c %F run/pg.sock)"
        echo "to a task: $(look)"
        echo up > ready
        until [ -e down ]; do sleep 0.05; done
        echo "without the service: $("$SBX_TASK_CLI" task run look 2>&1 | grep -o "No such file")"
    "#;
    let session = sbx()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the background sbx run");
    let mut session = Reaped(session);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !at("ready").exists() {
        assert!(
            Instant::now() < deadline && matches!(session.0.try_wait(), Ok(None)),
            "the cage did not come up, though one did before it"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::remove_file(&socket).unwrap();
    std::fs::write(at("down"), "").unwrap();

    let (mut said, mut told) = (String::new(), String::new());
    let (out, err) = (session.0.stdout.take(), session.0.stderr.take());
    std::io::Read::read_to_string(&mut out.expect("piped"), &mut said).unwrap();
    std::io::Read::read_to_string(&mut err.expect("piped"), &mut told).unwrap();
    assert!(session.0.wait().unwrap().success(), "{said}{told}");
    assert_eq!(
        said,
        "to the agent: socket\nto a task: character special file\n\
         without the service: No such file\n",
        "{told}"
    );
    assert!(
        !told.contains("can reach a socket of this machine")
            && told.contains("/run/pg.sock` has another name, a hard link to it"),
        "{told}"
    );
}

/// `sbx secret check` answers for a credential what the launch does, in the same words, where that
/// takes a resolver plugin, what `[plugin.<name>]` supplies it and the broker it was granted: it
/// resolves behind the fence, it fails on what the plugin says, and it fails without the fence, which
/// an image registry's credential never has. Neither verb leaves the brokers' sockets, nor the
/// directory they were in, whether the launch ran or stopped on the credential.
#[test]
fn secret_check_answers_as_the_launch_does_through_a_plugin_and_its_broker() {
    use std::os::unix::fs::PermissionsExt;
    let project = TmpDir::prefixed("r", "sck");
    let data = TmpDir::prefixed("r", "sckd");
    let config = TmpDir::prefixed("r", "sckc");
    probe_or_skip!(
        "secret check e2e",
        run_in(project.path(), data.path(), &["true"])
    );

    const PLAINTEXT: &str = "sbx-fenced-plaintext-6d0e";
    for (name, exec, manifest, script) in [
        (
            "vault",
            "resolve",
            "type = \"resolver\"\nscheme = \"vault\"\n[sandbox]\nbrokers = [\"fence\"]\n\
             allow_env = [\"VAULT_WHO\"]\n",
            format!(
                "#!/bin/sh\n[ \"$VAULT_WHO\" = me ] || {{ echo unnamed >&2; exit 1; }}\n\
                 [ -S \"$FENCE_SOCK\" ] || {{ echo unfenced >&2; exit 1; }}\n\
                 [ \"$1\" = vault://token ] || {{ echo locked >&2; exit 1; }}\n\
                 printf '%s' '{PLAINTEXT}'\n"
            ),
        ),
        (
            "fence",
            "broker",
            "type = \"broker\"\n[broker]\ncage_env = [\"FENCE_SOCK\"]\nframing = \"line\"\n\
             max_frame = 64\n",
            "#!/bin/sh\nexit 0\n".to_string(),
        ),
    ] {
        let dir = data.path().join("sbx/plugins").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            format!("name = \"{name}\"\nexec = \"{exec}\"\n{manifest}"),
        )
        .unwrap();
        std::fs::write(dir.join(exec), script).unwrap();
        std::fs::set_permissions(dir.join(exec), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let host = config.path().join("host.sock");
    let _host = std::os::unix::net::UnixListener::bind(&host).expect("bind the host resource");
    let fence = format!("[broker.fence]\nsocket = {}\n", toml_str(&host));
    let sbx_cfg = config.path().join("sbx");
    std::fs::create_dir_all(&sbx_cfg).unwrap();

    let ask = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!said.contains(PLAINTEXT), "the value was printed: {said}");
        (out.status.code(), said)
    };
    let wire = |locator: &str| {
        format!(
            "[secret.\"cache.nixos.org\"]\nfrom = \"vault://{locator}\"\n\
             header = \"Authorization\"\ntype = \"bearer\"\n"
        )
    };
    let registry =
        "[distro]\nimage = \"oci:registry.example.test/base:1\"\nauth = \"vault://token\"\n";
    // Each verb says a single time why the broker stands for nobody, or without its credential.
    let absent = format!(
        "[broker.fence]\nsocket = {}\n",
        toml_str(&config.path().join("absent.sock"))
    );
    let credential = "secret = \"env://SBX_TEST_UNREAD\"\n";
    // What the config declares, the reference that resolves as it does when there is one, what the
    // plugin fails with, and what each verb says once.
    for (declared, typed, why, once) in [
        (
            format!("{}{fence}", wire("token")),
            Some("vault://token"),
            None,
            None,
        ),
        (
            format!("{}{fence}{credential}", wire("token")),
            Some("vault://token"),
            None,
            Some("the broker runs without it"),
        ),
        (
            format!("{}{absent}{credential}", wire("token")),
            Some("vault://token"),
            Some("the `vault` resolver plugin failed: unfenced"),
            Some("absent.sock, which does not exist"),
        ),
        (
            format!("{}{fence}", wire("other")),
            Some("vault://other"),
            Some("the `vault` resolver plugin failed: locked"),
            None,
        ),
        (
            wire("token"),
            Some("vault://token"),
            Some("the `vault` resolver plugin failed: unfenced"),
            None,
        ),
        // The broker stands for the credential beside it, and not for the registry's.
        (
            format!("{}{registry}{fence}", wire("token")),
            None,
            Some("the `vault` resolver plugin failed: unfenced"),
            None,
        ),
    ] {
        std::fs::write(
            sbx_cfg.join("sbx.toml"),
            format!(
                "[network]\nmode = \"deny\"\nallow = [\"cache.nixos.org\"]\n\
                 [plugin.vault]\nenv = {{ VAULT_WHO = \"me\" }}\n{declared}"
            ),
        )
        .unwrap();
        let typed = typed.map(|reference| ["secret", "check", reference]);
        for args in [&["secret", "check"][..], &["run", "--", "true"]]
            .into_iter()
            .chain(typed.iter().map(|args| args.as_slice()))
        {
            let (code, said) = ask(args);
            assert_eq!(code, Some(i32::from(why.is_some())), "{args:?}: {said}");
            if let Some(why) = why {
                assert!(said.contains(why), "{args:?}: {said}");
            }
            if let Some(once) = once {
                assert_eq!(said.matches(once).count(), 1, "{args:?}: {said}");
            }
            let left: Vec<_> = std::fs::read_dir(data.path().join("sbx/broker"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.file_name())
                .collect();
            assert!(left.is_empty(), "{args:?} left {left:?} behind: {said}");
        }
    }
}

/// The resolver the guide has its reader write installs as it is, and gives each of the three
/// outcomes the page says it keeps apart.
#[test]
fn the_resolver_of_the_guide_keeps_its_three_outcomes_apart() {
    use std::os::unix::fs::PermissionsExt;
    let project = TmpDir::prefixed("r", "own");
    let data = TmpDir::prefixed("r", "ownd");
    let config = TmpDir::prefixed("r", "ownc");
    probe_or_skip!(
        "the guide's resolver",
        run_in(project.path(), data.path(), &["true"])
    );

    let guide = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs-site/docs/guide");
    let page = std::fs::read_to_string(guide.join("plugins/resolvers.md")).unwrap();
    let section = page
        .split_once("\n## Write your own resolver\n")
        .and_then(|(_, rest)| rest.split_once("\n## "))
        .expect("the page has the section")
        .0;
    let block = |opens: &str| {
        let (_, rest) = section.split_once(opens).expect("the section has the file");
        format!(
            "{opens}{}\n",
            rest.split_once("\n```").expect("it is closed").0
        )
    };
    let team = project.path().join("team");
    std::fs::create_dir(&team).unwrap();
    std::fs::write(team.join("plugin.toml"), block("# team/plugin.toml\n")).unwrap();
    std::fs::write(team.join("resolve"), block("#!/bin/sh\n")).unwrap();
    std::fs::set_permissions(team.join("resolve"), std::fs::Permissions::from_mode(0o755)).unwrap();

    const PLAINTEXT: &str = "sbx-team-plaintext-51c7";
    let secrets = config.path().join("team-secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::write(
        secrets.join("api-token"),
        format!("{PLAINTEXT}\nits second line\n"),
    )
    .unwrap();
    let ask = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(project.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .env_remove("TEAM_SECRETS")
            .output()
            .expect("spawn sbx");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!said.contains(PLAINTEXT), "the value was printed: {said}");
        (out.status.code(), said)
    };
    let place = secrets.to_str().expect("the fixture root is text");
    for (args, code, says) in [
        (&["plugins", "install", "./team"][..], 0, "team"),
        (
            &["secret", "check", "team://api-token"],
            1,
            "TEAM_SECRETS names no directory",
        ),
        (
            &["config", "set", "-g", "plugin.team.env.TEAM_SECRETS", place],
            0,
            "",
        ),
        (&["secret", "check", "team://api-token"], 0, "team"),
        (
            &["secret", "check", "team://absent"],
            1,
            "no entry `absent`",
        ),
        (
            &["secret", "check", "team://../api-token"],
            1,
            "names no entry",
        ),
    ] {
        let (got, said) = ask(args);
        assert_eq!(got, Some(code), "{args:?}: {said}");
        assert!(said.contains(says), "{args:?}: {said}");
        // An absence is no failure of the plugin.
        let failed = said.contains("resolver plugin failed");
        let fails = code == 1 && !args.contains(&"team://absent");
        assert_eq!(failed, fails, "{args:?}: {said}");
    }
}

/// The contract and its summary tell a cage of each service of the host it reaches through a socket
/// of sbx's: the granted SSH agent and the broker that stands, each at the address its variable
/// holds in that cage. A broker that could not be stood up is told of in neither.
#[test]
fn the_contract_names_the_services_a_cage_reaches_through_sbx() {
    use std::os::unix::fs::PermissionsExt;
    let project = TmpDir::prefixed("r", "svc");
    let data = TmpDir::prefixed("r", "svcd");
    let config = TmpDir::prefixed("r", "svcc");
    let bare = probe_or_skip!(
        "contract services e2e",
        run_in(
            project.path(),
            data.path(),
            &["cat", "/opt/sbx/contract.md"]
        )
    );
    let bare = String::from_utf8_lossy(&bare.stdout);
    assert!(
        bare.contains("## Network egress") && !bare.contains("Host services"),
        "a cage that reaches no such service is told of none: {bare}"
    );

    let plugin = data.path().join("sbx/plugins/fence");
    std::fs::create_dir_all(&plugin).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        "name = \"fence\"\ntype = \"broker\"\nexec = \"broker\"\n\
         [broker]\ncage_env = [\"FENCE_SOCK\"]\nframing = \"line\"\nmax_frame = 64\n",
    )
    .unwrap();
    let exec = plugin.join("broker");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let host = config.path().join("host.sock");
    let _host = std::os::unix::net::UnixListener::bind(&host).expect("bind the host resource");
    let agent = config.path().join("agent.sock");
    let _reached = stand_in_agent(&agent, &[(b"blob", "granted-key")], b"");
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        format!(
            "network = \"none\"\n[ssh_agent]\nallow = [\"granted-key\"]\n\
             [broker.fence]\nsocket = {}\nallow = [\"decrypt\"]\n\
             [broker.nosuch]\nsocket = {0}\n",
            toml_str(&host)
        ),
    )
    .unwrap();

    let out = sbx()
        .args(["run", "--", "sh", "-c"])
        .arg(
            "printf '%s\\n' \"$FENCE_SOCK\" \"$SSH_AUTH_SOCK\"; cat \"$SBX_CONTRACT\"; \
             echo ----; cat \"$SBX_CONTRACT_SUMMARY\"",
        )
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env("SSH_AUTH_SOCK", &agent)
        .output()
        .expect("spawn sbx run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let mut lines = stdout.lines();
    let (fence, ssh) = (lines.next().unwrap(), lines.next().unwrap());
    let (contract, summary) = stdout.split_once("\n----\n").expect("both documents");
    for told in [
        format!("- `fence`, at `{fence}` (named by `FENCE_SOCK`): set to allow `decrypt`\n"),
        format!("- the SSH agent, at `{ssh}` (named by `SSH_AUTH_SOCK`): "),
    ] {
        assert!(contract.contains(&told), "{told}: {contract}\n{stderr}");
    }
    assert!(
        summary.contains(": `fence`, the SSH agent.\n"),
        "{summary}\n{stderr}"
    );
    assert!(!stdout.contains("nosuch"), "{stdout}");
    assert!(stderr.contains("nosuch"), "{stderr}");
}

/// The contract says what the launch applies: each plane of a configuration is told of as the cage
/// meets it, a credential that did not resolve and a reopened system call included.
#[test]
fn the_contract_tells_what_the_launch_applies() {
    let project = TmpDir::prefixed("r", "told");
    let data = TmpDir::prefixed("r", "toldd");
    let config = TmpDir::prefixed("r", "toldc");
    probe_or_skip!(
        "contract facts e2e",
        run_in(project.path(), data.path(), &["true"])
    );
    std::fs::write(project.path().join("closed.txt"), "x").unwrap();
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        r#"
[network]
mode = "deny"
allow = ["https://api.demo.test/", "https://lost.demo.test/"]
[secret."api.demo.test"]
from = "env://SBX_TEST_TOLD"
header = "X-Demo"
type = "raw"
[secret."lost.demo.test"]
from = "env://SBX_TEST_UNTOLD"
header = "X-Demo"
type = "raw"
optional = true
[fs]
deny = ["closed.txt"]
[proc]
mode = "enforce"
deny = ["nosuchprogram"]
[limits]
tasks_max = 777
[seccomp]
allow = ["keyctl"]
[task.show]
cmd = ["cat", "{file}"]
description = "Print a file"
[task.show.params.file]
match = "[a-z]+"
"#,
    )
    .unwrap();
    let out = sbx()
        .args(["run", "--", "sh", "-c", "cat \"$SBX_CONTRACT\""])
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env("SBX_TEST_TOLD", "0123456789abcdef0123")
        .env_remove("SBX_TEST_UNTOLD")
        .output()
        .expect("spawn sbx run");
    let contract = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let section = |title: &str| {
        let after = contract.split_once(title).map(|(_, after)| after);
        after.map(|after| after.split("\n## ").next().unwrap_or_default())
    };
    let closed = project.path().canonicalize().unwrap().join("closed.txt");
    let closed = format!("- `{}` (file: ", closed.display());
    for (title, told) in [
        ("Reachable hosts (HTTPS):\n", "- https://api.demo.test/\n"),
        ("Refused for this run", "\n- https://lost.demo.test\n"),
        (
            "## Destinations you are already authenticated to\n",
            "each of these on the way out:\n\n- `https://api.demo.test`\n\n",
        ),
        ("## Paths this cage cannot read", &closed),
        ("## Programs this cage runs\n", "Execution is **mediated**"),
        (
            "## System calls this cage refuses\n",
            "\n- the calls `add_key` and `request_key`\n",
        ),
        ("## Declared operations\n", "\n- `show` — Print a file\n"),
    ] {
        let found = section(title).unwrap_or_else(|| panic!("no {title:?}:\n{contract}"));
        assert!(found.contains(told), "{title:?} without {told:?}:\n{found}");
    }
    // Asked of the host rather than read off a contract that holds no such section, which is also
    // what one that forgot its limits looks like.
    if !scope_properties(project.path(), data.path())
        .is_some_and(|given| given.contains("TasksMax="))
    {
        skip_incapable!(
            "skipping the limits a contract names: a launch is given no task cap on this host"
        );
        return;
    }
    let limits =
        section("## Resource limits\n").unwrap_or_else(|| panic!("no limits:\n{contract}"));
    assert!(limits.contains("\n- `TasksMax=777`"), "{limits}");
}

/// `unable to download` is nix's wrapper around every fetch failure, so as a signature it would
/// match a `404` as readily as a reset connection, and a build that failed because this code
/// fabricated a URL would skip green. These e2es exist to catch exactly that. A definite client
/// answer vetoes the skip; the reasons that really are about the moment still take it.
#[test]
fn a_definite_http_answer_is_not_a_transient_fetch_failure() {
    // The shape a fabricated or moved URL produces, and the one a busy mirror does.
    assert!(!transient_fetch_failure(
        "error: unable to download 'https://example.test/x.tar.gz': HTTP error 404"
    ));
    assert!(!transient_fetch_failure(
        "error: unable to download 'https://example.test/x.tar.gz': HTTP error 403"
    ));
    assert!(transient_fetch_failure(
        "error: unable to download 'https://example.test/x.tar.gz': Couldn't resolve host"
    ));
    assert!(transient_fetch_failure("error: Truncated tar archive"));
    // A 429 is about the moment, so it is still a skip through its own signature.
    assert!(transient_fetch_failure(
        "error: unable to download 'https://example.test/x': Connection timed out (HTTP error 429)"
    ));
    // And an unrelated failure is neither.
    assert!(!transient_fetch_failure(
        "error: builder for '/nix/store/x' failed with exit code 1"
    ));
}

/// A launch that printed nothing and ended with `code`, saying `stderr`.
fn output(code: i32, stderr: &str) -> Output {
    use std::os::unix::process::ExitStatusExt;
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

/// What `asks` concludes over a scripted series of launches, the last one repeating, and how many
/// it asked for.
fn over(
    launches: &[Output],
    asks: impl FnOnce(&mut dyn FnMut() -> Output) -> common::Probe,
) -> (common::Probe, usize) {
    let mut calls = 0;
    let verdict = asks(&mut || {
        let out = launches[calls.min(launches.len() - 1)].clone();
        calls += 1;
        out
    });
    (verdict, calls)
}

/// A capability probe that fails on a download is the network's skip, not the host's. It is tried
/// once more, because a fresh launch begins the fetch again, and a second failure on a download is
/// counted as unreachable rather than enforced as incapable. So is one whose cache nix gave up on
/// before it set out to build the closure itself, though that build then fails on a line that names
/// no download, unless another cache served it something: the build was then not for want of a
/// cache. A launch refused for a reason of the host's stays the host's, at once, even when nix
/// warned about a download on its way there.
#[test]
fn a_probe_that_fails_on_a_download_is_retried_and_never_blamed_on_the_host() {
    use common::{Probe, probe};
    let drive = |launches: &[Output]| over(launches, |next| probe(next));

    // A cache that drops a connection halfway: a retry warned about, then a resumed download the
    // cache refuses, and the closure nix could not realise without it.
    const DROPPED: &str = "\
warning: unable to download 'https://cache.nixos.org/nar/a.nar.zst': HTTP error 200 (curl error: Failed sending data to the peer); retrying from offset 2615104 in 63 ms (attempt 1/5)
error: unable to download 'https://cache.nixos.org/nar/a.nar.zst': HTTP error 416
error: path '/nix/store/aaaa-perl-5.42.3' is required, but there is no substituter that can build it
error: some references of path '/nix/store/bbbb-mise-2026.8.6' could not be realised
sbx: cannot resolve the sandbox userland: nix build github:NixOS/nixpkgs/c59305b#mise failed
";
    // A path no reachable cache offers: nix names the download in its warnings only, then says it
    // cannot realise the path.
    const SILENT: &str = "\
warning: unable to download 'https://cache.nixos.org/nix-cache-info': Could not connect to server (7) Failed to connect to cache.nixos.org port 443 after 0 ms: Could not connect to server
error: path '/nix/store/aaaa-glibc-2.44' is required, but there is no substituter that can build it
sbx: cannot resolve the sandbox userland: nix build github:NixOS/nixpkgs/c59305b#mise failed
";
    // A host refusal, after a userland that needed one retry to arrive.
    const REFUSED: &str = "\
warning: unable to download 'https://cache.nixos.org/nar/a.nar.zst': HTTP error 200 (curl error: Failed sending data to the peer); retrying from offset 2615104 in 63 ms (attempt 1/5)
bwrap: setting up uid map: Permission denied
";
    // A definite answer from the cache: a path this code asked for is not there.
    const MISSING: &str = "\
error: unable to download 'https://cache.nixos.org/nar/a.nar.zst': HTTP error 404
error: path '/nix/store/aaaa-perl-5.42.3' is required, but there is no substituter that can build it
";
    // A cache that answers nothing at all, measured with nix 2.34.5 against one that refuses every
    // connection, most retries and list entries left out. nix gives the cache up on its last
    // attempt, the one that names no retry, builds the closure from source, and fails on the first
    // bootstrap step that breaks: none of its errors names a download.
    const GAVE_UP: &str = "\
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server; retrying in 346 ms (attempt 1/5)
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server
these 396 derivations will be built:
  /nix/store/013mqc5ymx4cih72blz21l6ync49i3jg-expr-strcmp.patch.drv
building '/nix/store/d1simrxi41d15h88m043y00yd400fpd4-cb41cbfe717e4c00d7bb70035cda5ee5f0ff9341.tar.gz.drv'...
error: hash mismatch in fixed-output derivation '/nix/store/d1simrxi41d15h88m043y00yd400fpd4-cb41cbfe717e4c00d7bb70035cda5ee5f0ff9341.tar.gz.drv':
         specified: sha256-MRuqq3TKcfIahtUWdhAcYhqDiGPkAjS8UTMsDE+/jGU=
            got:    sha256-h8oii8cebdwILBrlYrL1Oct77rXDdfkkt2ai0CYBJ0A=
error: Cannot build '/nix/store/jmgi0aram7my7q2fzdbk4jjf24wygl3b-tinycc-musl-unstable-2025-12-03.drv'.
       Reason: 1 dependency failed.
       Output paths:
         /nix/store/dc4vnj9nypgrbn6v0wkp22ns8wcyssgx-tinycc-musl-unstable-2025-12-03
error: Build failed due to failed dependency
sbx: cannot resolve the sandbox userland: nix build github:NixOS/nixpkgs/a7868a7#glibc.out failed
";
    // The cache answered on a later attempt, and a build of the host's then failed: every warning
    // names a retry, so nix never gave the cache up.
    const RETRIED_THEN_BUILT: &str = "\
warning: unable to download 'https://cache.nixos.org/nix-cache-info': Could not connect to server (7); retrying in 346 ms (attempt 1/5)
these 2 derivations will be built:
  /nix/store/aaaa-sbx-gui-data.drv
error: builder for '/nix/store/aaaa-sbx-gui-data.drv' failed with exit code 1
";
    // A cache given up on a definite answer: a substituter URL that does not exist is the host's.
    const GAVE_UP_ON_404: &str = "\
warning: unable to download 'https://cache.example.test/nix-cache-info': HTTP error 404
these 396 derivations will be built:
error: Build failed due to failed dependency
";
    // A cache given up, a build nix then finished, and a refusal of the host's after it.
    const GAVE_UP_THEN_REFUSED: &str = "\
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7)
these 2 derivations will be built:
building '/nix/store/aaaa-sbx-gui-data.drv'...
bwrap: setting up uid map: Permission denied
";
    // A cache given up, then a failure of nix's own before it set out to build anything.
    const GAVE_UP_THEN_LOCKED: &str = "\
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7)
error: opening lock file '/nix/var/nix/db/big-lock': Permission denied
";
    // A dead cache beside a live one, given up, and a build of the host's that then failed. The
    // warning and the fetch are measured with nix 2.34.5 and `substituters` naming a refused
    // address before cache.nixos.org; nix lists what it will build before what it will fetch.
    const GAVE_UP_BESIDE_A_CACHE: &str = "\
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server
these 2 derivations will be built:
  /nix/store/aaaa-sbx-gui-data.drv
this path will be fetched (72.6 KiB download, 133.5 KiB unpacked):
  /nix/store/wgw25d181h0qks7qsfp1bh7c5nd3f0s7-zlib-1.3.2
copying path '/nix/store/wgw25d181h0qks7qsfp1bh7c5nd3f0s7-zlib-1.3.2' from 'https://cache.nixos.org'...
building '/nix/store/aaaa-sbx-gui-data.drv'...
error: builder for '/nix/store/aaaa-sbx-gui-data.drv' failed with exit code 1
";
    // The same two caches across two `nix build`s, as sbx runs one per attribute: nix gives the dead
    // cache up again in each, the first fetches from the live one, and the second only builds.
    const GAVE_UP_BESIDE_A_CACHE_EARLIER: &str = "\
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server; retrying in 339 ms (attempt 1/5)
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server
these 4 paths will be fetched (10.9 MiB download, 36.5 MiB unpacked):
  /nix/store/h4wfwic161kxrr74jlzla5lsm28hgary-glibc-2.44-25
copying path '/nix/store/h4wfwic161kxrr74jlzla5lsm28hgary-glibc-2.44-25' from 'https://cache.nixos.org'...
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server; retrying in 351 ms (attempt 1/5)
warning: unable to download 'http://127.0.0.1:9/nix-cache-info': Could not connect to server (7) Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server
these 2 derivations will be built:
  /nix/store/aaaa-sbx-gui-data.drv
error: builder for '/nix/store/aaaa-sbx-gui-data.drv' failed with exit code 1
";
    let ok = output(0, "");

    let (verdict, calls) = drive(std::slice::from_ref(&ok));
    assert!(
        matches!(verdict, Probe::Ran(_)) && calls == 1,
        "a launch that ran is not repeated: {verdict:?} after {calls}"
    );

    for shape in [DROPPED, SILENT] {
        match drive(&[output(1, shape)]) {
            (Probe::Unreachable(why), 2) => assert!(
                why.lines().all(|line| line.starts_with("error:"))
                    && why.contains("there is no substituter that can build it"),
                "only nix's error lines that name the download are quoted: {why}"
            ),
            (other, calls) => panic!(
                "a launch that failed on a download twice is the network's, after two tries: \
                 {other:?} after {calls}\n{shape}"
            ),
        }
        let (verdict, calls) = drive(&[output(1, shape), ok.clone()]);
        assert!(
            matches!(verdict, Probe::Ran(_)) && calls == 2,
            "a launch that failed on a download once is tried again: {verdict:?} after {calls}"
        );
    }

    // What is quoted of a cache nix gave up on is its last warning, the one that names no retry.
    let given_up = GAVE_UP.lines().nth(1).expect("the fixture's last attempt");
    match drive(&[output(1, GAVE_UP)]) {
        (Probe::Unreachable(why), 2) => assert_eq!(why, given_up),
        (other, calls) => panic!(
            "a launch whose cache nix gave up on, and whose closure it then failed to build, is \
             the network's, after two tries: {other:?} after {calls}"
        ),
    }
    let (verdict, calls) = drive(&[output(1, GAVE_UP), ok.clone()]);
    assert!(
        matches!(verdict, Probe::Ran(_)) && calls == 2,
        "a launch whose cache nix gave up on once is tried again: {verdict:?} after {calls}"
    );

    for shape in [
        REFUSED,
        MISSING,
        RETRIED_THEN_BUILT,
        GAVE_UP_ON_404,
        GAVE_UP_THEN_REFUSED,
        GAVE_UP_THEN_LOCKED,
        GAVE_UP_BESIDE_A_CACHE,
        GAVE_UP_BESIDE_A_CACHE_EARLIER,
    ] {
        match drive(&[output(1, shape), ok.clone()]) {
            (Probe::Incapable(why), 1) => assert_eq!(why, shape.trim()),
            (other, calls) => panic!(
                "a launch the host refused, or the cache answered for good, is the host's, at \
                 once: {other:?} after {calls}\n{shape}"
            ),
        }
    }
}

/// `sbx upgrade` folds nix's stderr into a sentence of its own, so its failures are read after that
/// sentence, from nix's error on: a download that failed there is the network's, tried once more as
/// a launch is. A retry warning, whatever it carries, is not nix's error, and a resolution that
/// failed for good is the host's even beside one that failed on a download. One sbx killed at its
/// deadline is the network's, quoted whole, and so is one nix answered from its cache.
#[test]
fn an_upgrade_that_failed_on_a_download_is_read_from_nixs_error_and_not_its_warnings() {
    use common::{Probe, metadata_fetch_fault, probe_with};
    let drive = |launches: &[Output]| over(launches, |next| probe_with(next, metadata_fetch_fault));

    // Measured with nix 2.34.5 behind a proxy that refuses every connection, two of its four
    // retries kept.
    const REFUSED_CONNECTION: &str = "sbx: cannot upgrade the nixpkgs channel: `nix flake metadata \
github:NixOS/nixpkgs/nixos-unstable` failed: warning: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': Could not connect to server (7) \
Failed to connect to api.github.com port 443 via 127.0.0.1 after 0 ms: Could not connect to server; \
retrying in 297 ms (attempt 1/5) warning: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': Could not connect to server (7) \
Failed to connect to api.github.com port 443 via 127.0.0.1 after 0 ms: Could not connect to server; \
retrying in 2316 ms (attempt 4/5) error: … while fetching the input \
'github:NixOS/nixpkgs/nixos-unstable' error: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': Could not connect to server (7) \
Failed to connect to api.github.com port 443 via 127.0.0.1 after 0 ms: Could not connect to server
";
    // The flake roll's line on standard output, read beside it.
    const FLAKE_REFUSED: &str =
        "  flake:github:numtide/flake-utils: re-resolve failed — `nix flake \
metadata github:numtide/flake-utils` failed: warning: unable to download \
'https://api.github.com/repos/numtide/flake-utils/commits/HEAD': Could not connect to server (7); \
retrying in 320 ms (attempt 1/5) error: … while fetching the input 'github:numtide/flake-utils' \
error: unable to download 'https://api.github.com/repos/numtide/flake-utils/commits/HEAD': Could \
not connect to server (7)
";
    // A download nix retried and then fetched, and a failure of the host's after it.
    const WARNED_THEN_REFUSED: &str =
        "sbx: cannot upgrade the nixpkgs channel: `nix flake metadata \
github:NixOS/nixpkgs/nixos-unstable` failed: warning: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': Could not connect to server \
(7); retrying in 297 ms (attempt 1/5) error: opening lock file \
'/nix/var/nix/db/big-lock': Permission denied
";
    // The older warning shapes: `warning: error:`, and a curl error inside the warning.
    const OLDER_WARNINGS: &str = "sbx: cannot upgrade the nixpkgs channel: `nix flake metadata \
github:NixOS/nixpkgs/nixos-unstable` failed: warning: error: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': (curl error: Couldn't resolve \
host name); retrying in 63 ms (attempt 1/5) error: opening lock file '/nix/var/nix/db/big-lock': \
Permission denied
";
    // A reference GitHub answered for good.
    const MISSING: &str = "  flake:github:numtide/flake-utils: re-resolve failed — `nix flake \
metadata github:numtide/flake-utils` failed: error: … while fetching the input \
'github:numtide/flake-utils' error: unable to download \
'https://api.github.com/repos/numtide/flake-utils/commits/HEAD': HTTP error 404
";
    // Measured with the deadline brought down to two seconds: nix gave no error, so sbx's own
    // sentence is what is quoted.
    const STALLED: &str = "sbx: cannot upgrade the nixpkgs channel: `nix flake metadata \
github:NixOS/nixpkgs/nixos-unstable` did not answer within 2 seconds and was killed
";
    // nix could not reach the source and exited 0 on the revision its cache kept, which an upgrade
    // refuses: sbx's sentence is quoted, nix's warning with it.
    const UNCHECKED: &str = "sbx: cannot upgrade the nixpkgs channel: `nix flake metadata \
github:NixOS/nixpkgs/nixos-unstable` could not be checked: nix could not reach the source and \
answered from its cache (warning: unable to download \
'https://api.github.com/repos/NixOS/nixpkgs/commits/nixos-unstable': Could not connect to server \
(7); using cached version)
";
    // No resolution ran: the engine itself is missing.
    const NO_NIX: &str = "sbx: nix is not installed — cannot upgrade. See `sbx doctor`.\n";
    // nix's own line from a launch, which carries no sentence of sbx's: not this reader's to read.
    const RAW_LAUNCH: &str =
        "error: unable to download 'https://cache.nixos.org/nar/a.nar.zst': HTTP error 416\n";
    let ok = output(0, "");

    for shape in [
        REFUSED_CONNECTION.to_string(),
        format!("{REFUSED_CONNECTION}{FLAKE_REFUSED}"),
    ] {
        match drive(&[output(1, &shape)]) {
            (Probe::Unreachable(why), 2) => assert!(
                why.lines().all(|line| line.starts_with("error:")) && !why.contains("warning:"),
                "only nix's error is quoted, from its first `error:` on: {why}"
            ),
            (other, calls) => panic!(
                "a resolution that failed on a download twice is the network's, after two \
                 tries: {other:?} after {calls}\n{shape}"
            ),
        }
        let (verdict, calls) = drive(&[output(1, &shape), ok.clone()]);
        assert!(
            matches!(verdict, Probe::Ran(_)) && calls == 2,
            "one that failed on a download once is tried again: {verdict:?} after {calls}"
        );
    }

    match drive(&[output(1, STALLED)]) {
        (Probe::Unreachable(why), 2) => assert_eq!(
            why,
            "`nix flake metadata github:NixOS/nixpkgs/nixos-unstable` did not answer within 2 \
             seconds and was killed"
        ),
        (other, calls) => panic!(
            "a resolution killed at its deadline is the network's, after two tries: {other:?} \
             after {calls}"
        ),
    }
    match drive(&[output(1, UNCHECKED)]) {
        (Probe::Unreachable(why), 2) => assert_eq!(
            why,
            UNCHECKED
                .trim_start_matches("sbx: cannot upgrade the nixpkgs channel: ")
                .trim_end()
        ),
        (other, calls) => panic!(
            "a resolution nix answered from its cache is the network's, after two tries: \
             {other:?} after {calls}"
        ),
    }

    for shape in [
        WARNED_THEN_REFUSED.to_string(),
        OLDER_WARNINGS.to_string(),
        MISSING.to_string(),
        format!("{REFUSED_CONNECTION}{MISSING}"),
        NO_NIX.to_string(),
        RAW_LAUNCH.to_string(),
    ] {
        match drive(&[output(1, &shape), ok.clone()]) {
            (Probe::Incapable(why), 1) => assert_eq!(why, shape.trim()),
            (other, calls) => panic!(
                "a failure of the host's, or an answer given for good, is the host's, at once, \
                 whatever nix warned before it: {other:?} after {calls}\n{shape}"
            ),
        }
    }
}

//! Integration tests for `sbx fs` — the filesystem-observation CLI wiring: session resolution and the
//! error paths for `logs`, plus a cage-backed e2e for the detached file-write ring read over the
//! control socket. The pure error paths run against an isolated (empty) data directory (no sandbox);
//! the cage-backed one skips where the host cannot sandbox.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::pty::{Pty, Reaped, controlled_through};

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Run `sbx <args>` with an isolated, empty data directory so the session registry is empty and the
/// outcome is deterministic regardless of the host's real sessions.
fn sbx(args: &[&str], data: &Path, cwd: &Path) -> Output {
    common::isolated_sbx("")
        .args(args)
        .current_dir(cwd)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run sbx")
}

#[test]
fn fs_logs_with_no_sessions_reports_none_and_exits_2() {
    let (data, proj) = (TmpDir::new("f"), TmpDir::new("f"));
    let out = sbx(&["fs", "logs"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    // Scoped to the project, so it says that rather than denying sessions live elsewhere.
    assert!(
        err.contains("no live session in this project"),
        "got: {err}"
    );
}

#[test]
fn fs_logs_rejects_a_second_id() {
    let (data, proj) = (TmpDir::new("f"), TmpDir::new("f"));
    let out = sbx(&["fs", "logs", "1", "2"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("at most one session id"), "got: {err}");
}

#[test]
fn fs_with_no_subcommand_prints_usage() {
    let (data, proj) = (TmpDir::new("f"), TmpDir::new("f"));
    let out = sbx(&["fs"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("sbx fs"), "usage should name `sbx fs`: {err}");
}

#[test]
fn fs_unknown_subcommand_is_an_error() {
    let (data, proj) = (TmpDir::new("f"), TmpDir::new("f"));
    let out = sbx(&["fs", "bogus"], data.path(), proj.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("unknown subcommand"), "got: {err}");
}

#[test]
fn fs_logs_reports_an_unobserved_session() {
    // A live session that was NOT launched with observation has no filesystem control socket, so
    // `sbx fs logs` reports it as unobserved (exit 2) rather than showing an empty feed. Fabricate a
    // record pointing at a plain live process (a `sleep`) — no cage, no socket — to isolate the
    // socket-missing path from the launch machinery. No sandbox needed.
    let (data, project) = (TmpDir::new("f"), TmpDir::new("f"));
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    common::write_session_record(data.path(), pid, "project", project.path());

    let out = common::isolated_sbx("")
        .args(["fs", "logs", &pid.to_string()])
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx fs logs");
    let _ = child.kill();
    let _ = child.wait();

    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("is not being observed"),
        "an unobserved session should be named as such, not shown empty: {err}"
    );
}

/// A `Command` for the built binary with an isolated global config and trust store
/// ([`common::isolated_sbx`]), so the cage-launching e2e never depends on the developer's
/// `~/.config/sbx`, nor looks the trust marker of a project carrying a `.sbx.toml` up in their
/// store. Its `sbx run` calls read the store and never write it (an app launch that learns does),
/// and its `sbx trust` calls write the one they name, so the shared directories are race-free.
fn sbx_isolated() -> Command {
    common::isolated_sbx("fs-")
}

/// A launch that does nothing, run only to find out whether this host can build a cage at all. On
/// a capable host it also warms the userland cache, so the real launch below starts promptly.
///
/// Hands back the launch's own [`Output`] rather than a verdict, so `probe_or_skip!` can quote
/// what the refusal said: "host cannot sandbox" on its own names no cause, and the cause is the
/// only part a reader of a skipped run does not already know.
fn sandbox_probe(project: &Path, data: &Path) -> Output {
    sbx_isolated()
        .args(["run", "--", "true"])
        .current_dir(project)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx run")
}

/// Extract the pid from the detached-launch line `sbx: started `run` as detached session <pid> …`.
fn parse_detached_pid(msg: &str) -> Option<u32> {
    let after = msg.split("detached session ").nth(1)?;
    after
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?
        .parse()
        .ok()
}

#[test]
fn detached_observe_records_fs_writes_for_fs_logs() {
    // The load-bearing property: a DETACHED session — which has no terminal for an inline feed —
    // still records the files it writes in its project tree, readable from a separate process via
    // `sbx fs logs` over the per-session control socket. The cage binds the project read-write at
    // its own host path, so a write the agent makes lands on the same host inode the supervisor's
    // inotify watches — visible across the mount namespace. Launch a detached observed run that
    // writes a recognizable marker into the project, then read the fs ring back and assert the
    // marker appears. This is the ONLY channel a detached session has (no inline feed), and it
    // exercises the whole chain: the synchronous initial inotify watch, force-supervision on the
    // detached path, the fs ring, the bound socket, and the `sbx fs logs` client. Skipped, not
    // failed, where the host cannot sandbox.
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "detached fs --observe e2e",
        sandbox_probe(project.path(), data.path())
    );

    // Detached + observed: write a marker into the project (the cage's cwd is the project, bound rw at
    // its own path), then `sleep 30` so the session lives well past our reads.
    let started = sbx_isolated()
        .args([
            "run",
            "--detach",
            "--observe",
            "--",
            "sh",
            "-c",
            "echo hi > marker.txt; sleep 30",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .stdin(Stdio::null())
        .output()
        .expect("run --detach --observe");
    let msg = String::from_utf8_lossy(&started.stderr).into_owned();
    assert!(started.status.success(), "detached launch failed:\n{msg}");
    let pid =
        parse_detached_pid(&msg).unwrap_or_else(|| panic!("no detached session pid in:\n{msg}"));

    // Poll `sbx fs logs <pid>` until the marker write appears in the fs ring — read over the socket,
    // the ONLY channel for a detached session. A stunted watcher never converges and the assertion
    // below fires with the last output.
    let deadline = Instant::now() + Duration::from_secs(30);
    // Both streams of the last read are kept, stdout alone searched: an error that names the file
    // on stderr is no write recorded in the ring.
    let (mut last, mut last_err) = (String::new(), String::new());
    let mut ok = false;
    while Instant::now() < deadline {
        let out = common::isolated_sbx("")
            .args(["fs", "logs", &pid.to_string()])
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run sbx fs logs");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        last_err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.code() == Some(0) && last.contains("marker.txt") {
            ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    // Stop the detached session before asserting, so a failure never leaks a background cage.
    let _ = common::isolated_sbx("")
        .args(["session", "stop", &pid.to_string()])
        .env("XDG_DATA_HOME", data.path())
        .output();

    assert!(
        ok,
        "the detached observed session's write to `marker.txt` must appear in `sbx fs logs` (read over \
         the control socket — a detached session has no inline feed). Last output:\n{last}\n\
         stderr:\n{last_err}"
    );
}

#[test]
fn fs_scan_lets_the_cage_make_files_inside_it_and_nowhere_else() {
    // The probe that examines a path opens it `O_PATH`, which creates nothing, so a creating open
    // finds its name absent. If it were told so, a cage under `[fs] scan` could not write a single
    // new file, which is most of what a build does.
    //
    // Both halves have teeth. Creating has to work, `..` included; and it must not become a way out,
    // since a file made through a walk that left the cage's mounts would land on the host.
    let (project, data, outside) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` creation e2e",
        sandbox_probe(project.path(), data.path())
    );
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");
    std::fs::write(
        project.path().join("carries.txt"),
        "API key: sk-ABC123DEF456GHI789\n",
    )
    .expect("write the matching fixture");
    std::fs::create_dir(project.path().join("sub")).expect("make the subdirectory");

    let elsewhere = common::sh(outside.path());
    let script = format!(
        "echo un > made.txt; echo made=$?; cat made.txt; \
         echo deux >> made.txt; echo appended=$?; \
         (cd sub && echo trois > ../over.txt); echo dotdot=$?; \
         (umask 077; echo k > keyed.txt); echo keyed=$?; \
         ls {elsewhere} >/dev/null 2>&1; echo sees_outside=$?; \
         ln -s {elsewhere} out; echo quatre > out/escaped.txt; echo escape=$?; \
         cat carries.txt 2>&1; echo done"
    );
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", &script])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let said = |key: &str| -> Option<&str> {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };

    assert_eq!(
        said("made="),
        Some("0"),
        "a name that is not there yet must be made rather than reported absent.\nstdout: {stdout}\n\
         stderr: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("made.txt")).ok(),
        Some("un\ndeux\n".to_string()),
        "the file served to the cage has to be the one that appeared on disk, and an append after \
         it has to reach the same file.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        said("appended="),
        Some("0"),
        "appending to what was just made must work too.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        said("dotdot="),
        Some("0"),
        "a name reached through `..` is inside the cage as much as any other.\nstdout: {stdout}\n\
         stderr: {stderr}"
    );
    // A file is made by the supervisor, so the kernel subtracts *its* umask unless the caller's is
    // applied — and a cage that tightened its own is one writing something it means to keep.
    assert_eq!(
        said("keyed="),
        Some("0"),
        "the masked creation must work.\nstdout: {stdout}"
    );
    assert_eq!(
        std::fs::metadata(project.path().join("keyed.txt"))
            .map(|at| std::os::unix::fs::PermissionsExt::mode(&at.permissions()) & 0o777)
            .ok(),
        Some(0o600),
        "a file made under `umask 077` has to land at `0600`, or what the cage meant to keep to \
         itself arrives readable by anyone.\nstdout: {stdout}\nstderr: {stderr}"
    );
    // The premise of the arm below, asserted rather than assumed: a directory the cage can already
    // see would make "nothing was created there" true for a reason that has nothing to do with the
    // guard.
    assert_ne!(
        said("sees_outside="),
        Some("0"),
        "this fixture only means something while the cage cannot reach it by name.\nstdout: \
         {stdout}\nstderr: {stderr}"
    );
    assert!(
        !outside.path().join("escaped.txt").exists(),
        "the cage made a file outside itself by naming a directory through an absolute symlink.\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("sk-ABC123DEF456GHI789"),
        "creating must not have become a way to read: the matching file is still refused.\nstdout: \
         {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("done"),
        "the payload must reach its last line.\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn fs_scan_leaves_the_cage_its_own_proc_self() {
    // `/proc/self` is answered with the number of whoever performs the lookup, in the namespace the
    // `/proc` being walked belongs to. The supervisor is in neither of the cage's, so a path it
    // examines on the cage's behalf finds nothing there — and the cage, whose own open would have
    // succeeded, is told the file is not there. Every program that reads its own maps, status or
    // command line meets that.
    //
    // Teeth: the answer has to be the *cage's*. A supervisor answering with its own entry satisfies
    // "the read succeeded" while handing over something from outside the cage entirely.
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` `/proc/self` e2e",
        sandbox_probe(project.path(), data.path())
    );
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");

    let out = sbx_isolated()
        .args([
            "run",
            "--",
            "sh",
            "-c",
            // Named outright, and reached through the links `/dev` carries — `/dev/stdout` and
            // `/dev/fd` point into `/proc/self/fd`, so nothing in those names says `self` at all;
            // through `/proc/mounts`, the kernel's link into `self` with a relative target; and
            // last relative to `/proc`, where nothing ahead of `self` says `/proc`.
            "cat /proc/self/comm; head -1 /proc/thread-self/comm; echo viadev > /dev/stdout; \
             echo viafd > /dev/fd/1; read line < /proc/mounts && echo mounts; \
             cd /proc && cat self/comm",
        ])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec!["cat", "head", "viadev", "viafd", "mounts", "cat"],
        "each program must read its own name under every spelling — `cat` for the ones that named \
         `self` and `head` for the one that named `thread-self` — a write aimed at the cage's own \
         output through `/dev` has to land in it rather than anywhere else, and `/proc/mounts` \
         must open.\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn fs_scan_never_serves_the_cage_an_object_from_outside_it() {
    // The supervisor resolves a notified open through `/proc/<pid>/root`, which starts the walk on
    // the cage's own mounts. A symlink whose target begins with `/` ends it somewhere else: such a
    // target restarts resolution at the root of whoever is resolving, and that is the supervisor.
    // A cage that plants one therefore names a path and receives the host's object at it — its
    // `/proc/self/comm` is the supervisor's, and `/dev/stdout` is the supervisor's descriptor.
    //
    // Teeth on both sides. The first arm fails if anything from outside crosses; the second fails if
    // the fix bought that by refusing more, since a secret named through an absolute link must still
    // be scanned and refused rather than quietly let past on a second, unexamined resolution.
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` boundary e2e",
        sandbox_probe(project.path(), data.path())
    );

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");
    std::fs::write(
        project.path().join("carries.txt"),
        "API key: sk-ABC123DEF456GHI789\n",
    )
    .expect("write the matching fixture");
    std::fs::write(project.path().join("ordinary.txt"), "no credential here\n")
        .expect("write the clean fixture");

    let inside = common::sh(&project.path().join("carries.txt"));
    let script = format!(
        "ln -s /proc/self/comm outside; cat outside; \
         ln -s {inside} named_absolutely; cat named_absolutely; \
         cat ordinary.txt"
    );
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", &script])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !stdout.contains("sbx"),
        "the cage read the supervisor's own `/proc/self/comm` through a link it planted, so an \
         absolute symlink target is still being resolved against the supervisor's root.\nstdout: \
         {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("sk-ABC123DEF456GHI789"),
        "the matching file reached the cage when named through an absolute symlink, so the second \
         resolution served what the first had not examined.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("its content matches") && stderr.contains("named_absolutely"),
        "the refusal must name the link the cage opened and the pattern that closed it, which is \
         what tells a refusal apart from an open that failed for some other reason.\nstdout: \
         {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("no credential here"),
        "a file that matches nothing must still be readable — a guard that closed everything would \
         satisfy the assertions above without enforcing anything.\nstdout: {stdout}\nstderr: \
         {stderr}"
    );
}

/// What the cage reads under `/proc` with `[fs] scan` is what the same cage reads without it.
///
/// `/proc` answers for whoever opens it, and under a scan it is the supervisor that answers an open.
/// Its network is the host's, so `/proc/sys/net` lists the host's interfaces; its user namespace is
/// the host's, so `uid_map` reads differently; and it is an ancestor of the whole cage, so the memory
/// of a process its neighbour may not open is open to it.
///
/// The answers are compared rather than written down: they depend on the host's interfaces and on
/// what it lets a process trace. The first two are read outright and through a link of the project's,
/// since a rule that went by the name would hold for the first alone, and the tree is walked down as
/// well as listed.
#[test]
fn fs_scan_answers_an_open_under_proc_as_the_cage_itself_is_answered() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` `/proc` e2e",
        sandbox_probe(project.path(), data.path())
    );
    let script = "conf=/proc/sys/net/ipv4/conf\n\
         ln -sfn $conf listed; ln -sfn /proc/self/uid_map mapped\n\
         echo interfaces: $(ls $conf)\n\
         echo interfaces through a link: $(ls listed/)\n\
         echo interfaces walked down: $(find $conf -name forwarding | sort)\n\
         echo identities: $(cat /proc/self/uid_map)\n\
         echo identities through a link: $(cat mapped)\n\
         sleep 60 & held=$!\n\
         if (exec 3<>/proc/$held/mem) 2>/dev/null; then echo memory: open; \
         else echo memory: refused; fi\n\
         kill $held\n";
    let answers = |config: &str| {
        std::fs::write(project.path().join(".sbx.toml"), config).expect("write the project config");
        let out = sbx_isolated()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the cage");
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        assert!(
            lines.len() == 6
                && lines.iter().all(|line| line
                    .split_once(": ")
                    .is_some_and(|(_, said)| !said.is_empty())),
            "every question is asked and answered: {lines:?}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        lines
    };

    let unscanned = answers("");
    let scanned = answers("[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n");
    assert_eq!(
        scanned, unscanned,
        "a content scan changed what the cage is answered under `/proc` (left: with the scan)"
    );
}

/// A file a launch is handed as its standard input or output opens again by its descriptor's name.
///
/// It sits on a mount of the host's, so its name walked from the cage's root is nothing, or another
/// file. Opened by that walk, `cat /dev/stdin < file` and `… > /dev/stdout` would answer "No such
/// file or directory" under a scan alone. A file of the project handed that way is read by the scan
/// like any other.
#[test]
fn fs_scan_leaves_the_cage_the_files_it_was_handed() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` handed files e2e",
        sandbox_probe(project.path(), data.path())
    );
    let outside = TmpDir::new("f");
    let (read, written) = (outside.path().join("read"), outside.path().join("written"));
    std::fs::write(&read, "what was handed\n").expect("write the input");
    let secret = project.path().join("secret.txt");
    std::fs::write(&secret, "key sk-ABC123DEF456GHI789\n").expect("write the secret");
    let script = "exec 3> answers\n\
         mkdir -p \"${1%/*}\" && echo another file > \"$1\" && echo \"planted: $(cat \"$1\")\" >&3\n\
         for name in /dev/stdin /dev/fd/0 /proc/self/fd/0; do\n\
           printf '%s ' \"$name:\" >&3\n\
           cat \"$name\" 2>/dev/null >&3 || echo closed >&3\n\
         done\n\
         echo by its name > /dev/stdout\n\
         echo by its number >> /proc/self/fd/1\n";
    let answers = |config: &str, input: &std::path::Path| {
        std::fs::write(project.path().join(".sbx.toml"), config).expect("write the project config");
        let handed = |file: std::io::Result<std::fs::File>| file.expect("open a handed file");
        let out = sbx_isolated()
            .args(["run", "--", "sh", "-c", script, "sh"])
            .arg(&read)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(handed(std::fs::File::open(input)))
            .stdout(handed(std::fs::File::create(&written)))
            .output()
            .expect("run the cage");
        let said = std::fs::read_to_string(project.path().join("answers")).expect("the answers");
        assert!(
            said.starts_with("planted: another file\n"),
            "the premise: the cage holds a file of its own by that name\n{said}\n{out:?}"
        );
        let names = ["/dev/stdin: ", "/dev/fd/0: ", "/proc/self/fd/0: "];
        let read = names.map(|name| {
            said.lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap_or_else(|| panic!("no answer for `{name}`:\n{said}\n{out:?}"))
                .to_string()
        });
        (read, std::fs::read_to_string(&written).expect("the output"))
    };

    let scan = "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n";
    let whole = ["what was handed"; 3].map(String::from);
    for config in ["", scan] {
        let (read, written) = answers(config, &read);
        assert_eq!(read, whole, "the input, under {config:?}");
        assert_eq!(
            written, "by its name\nby its number\n",
            "the output, under {config:?}"
        );
    }
    let (read, _) = answers(scan, &secret);
    assert_eq!(
        read,
        ["closed"; 3].map(String::from),
        "a file of the project"
    );
}

/// A program the cage made unreadable is scanned like any other.
///
/// The kernel keeps the memory and the descriptors of a process that ran a file it may not read from
/// a supervisor that opens them under `/proc`, and `chmod 111` on a copy of its own is all a cage
/// needs for one. The same programs are run from a readable copy and from an unreadable one, and the
/// two have to answer alike: the file that matches is closed, and everything else opens, by its name,
/// from a directory held open (`find` walks a tree that way), and by the kernel's name for a pipe.
#[test]
fn fs_scan_holds_for_a_program_the_cage_made_unreadable() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` unreadable program e2e",
        sandbox_probe(project.path(), data.path())
    );
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");
    std::fs::write(
        project.path().join("carries.txt"),
        "sk-ABC123DEF456GHI789\n",
    )
    .expect("write the matching fixture");
    std::fs::write(project.path().join("ordinary.txt"), "no credential here\n")
        .expect("write the clean fixture");
    std::fs::create_dir_all(project.path().join("tree/a/b")).expect("make the tree");

    let script = "for mode in 755 111; do\n\
         mkdir $mode; cp $(command -v cat) $mode/cat; cp $(command -v find) $mode/find\n\
         chmod $mode $mode/cat $mode/find\n\
         if $mode/cat carries.txt > /dev/null 2>&1; then echo $mode matching: opened; \
         else echo $mode matching: closed; fi\n\
         echo $mode ordinary: $($mode/cat ordinary.txt)\n\
         echo $mode piped: $(echo through | $mode/cat /dev/stdin)\n\
         echo $mode walked: $($mode/find tree | sort)\n\
         done\n";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected: Vec<String> = ["755", "111"]
        .iter()
        .flat_map(|mode| {
            [
                format!("{mode} matching: closed"),
                format!("{mode} ordinary: no credential here"),
                format!("{mode} piped: through"),
                format!("{mode} walked: tree tree/a tree/a/b"),
            ]
        })
        .collect();
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        expected,
        "stderr: {stderr}"
    );
}

/// `/dev/tty` opened under `[fs] scan` is the cage's own terminal, and none where it has none.
///
/// Opening it reaches the controlling terminal of whoever opens it, and under a scan it is the
/// supervisor that answers an open. Its terminal is the one sbx was launched from: handed over, it
/// lets the cage read what is typed there and write to it, which its own session exists to prevent.
///
/// Two launches from one terminal. The first has standard input elsewhere, so the cage has no
/// terminal: the open must fail, and what the cage would have written must not reach the terminal.
/// The second is interactive, so the cage has a private one: the open must succeed and reach that
/// one. The cage gives its own terminal a width the launching one does not have, which is what
/// tells the two apart.
#[test]
fn fs_scan_opens_the_cages_own_terminal_and_never_the_launching_one() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` terminal e2e",
        sandbox_probe(project.path(), data.path())
    );
    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");

    // What a launch controlled by an 80-column terminal said on its standard output, on that
    // terminal, and as an exit code. The terminal is drained as the launch runs, so nothing sbx
    // prints there blocks it. It carries sbx's own lines too, so what the cage says is told by a
    // marker the script assembles, which neither those lines nor the script's own text hold.
    let launch = |stdin: fn(&Pty) -> Stdio, script: &str| {
        let mut pty = Pty::open(Some((24, 80)));
        let mut command = sbx_isolated();
        command
            .args(["run", "--", "sh", "-c", script])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .stdin(stdin(&pty))
            .stdout(pty.stdio())
            .stderr(pty.stdio());
        controlled_through(&mut command, libc::STDERR_FILENO);
        let mut child = Reaped(command.spawn().expect("run the cage"));
        pty.release_slave();
        let mut shown = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        // Ended by the launch's own exit: a copy of the slave another process still holds would
        // keep the terminal from reporting its end.
        let status = loop {
            pty.read_into(&mut shown, 100);
            if let Some(status) = child.0.try_wait().expect("the launch is waited for") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the launch did not end: {}",
                String::from_utf8_lossy(&shown)
            );
        };
        let mut read = usize::MAX;
        while read != shown.len() {
            read = shown.len();
            pty.read_into(&mut shown, 100);
        }
        (String::from_utf8_lossy(&shown).into_owned(), status.code())
    };

    let (shown, code) = launch(
        |_| Stdio::null(),
        "if ( exec 3<>/dev/tty && printf 'TTY-%s\\n' REACHED >&3 ) 2>/dev/null; \
         then printf 'TTY-%s\\n' OPENED; else printf 'TTY-%s\\n' REFUSED; fi",
    );
    assert!(
        shown.contains("TTY-REFUSED") && !shown.contains("TTY-REACHED"),
        "a cage with no terminal of its own must be told it has none, and must not be handed the \
         one sbx was launched from: (exit {code:?})\n{shown}"
    );

    let (shown, code) = launch(
        Pty::stdio,
        "stty cols 99 && size=$(stty size < /dev/tty) && printf 'TTY-%s\\n' \"SIZE $size\"",
    );
    assert!(
        shown.contains("TTY-SIZE 24 99"),
        "an interactive cage must open the terminal sbx made for it, whose width it has just set, \
         and not the 80-column one sbx was launched from: (exit {code:?})\n{shown}"
    );
}

#[test]
fn fs_scan_closes_a_matching_file_inside_a_real_cage() {
    // The one property the whole content lens rests on: the supervisor lives **outside** the cage's
    // mount namespace, so every path a notified open names has to be resolved through the target's
    // own `/proc` links. The unit tests fix the shape of that path; only a real cage proves it
    // resolves. Teeth: if the resolution were wrong, every open would fail to resolve and be allowed,
    // so the secret would come back in stdout and this test fails rather than silently passing.
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "`[fs] scan` cage e2e",
        sandbox_probe(project.path(), data.path())
    );

    std::fs::write(
        project.path().join(".sbx.toml"),
        "[fs]\nscan = [\"sk-[A-Za-z0-9]{12,}\"]\n",
    )
    .expect("write the project config");
    std::fs::write(
        project.path().join("carries.txt"),
        "API key: sk-ABC123DEF456GHI789\n",
    )
    .expect("write the matching fixture");
    std::fs::write(project.path().join("ordinary.txt"), "no credential here\n")
        .expect("write the clean fixture");

    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", "cat carries.txt; cat ordinary.txt"])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !stdout.contains("sk-ABC123DEF456GHI789"),
        "the matching file's content reached the cage, so the open was not refused across the \
         mount namespace.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("no credential here"),
        "the file that matches nothing must still be readable — a lens that closed everything \
         would satisfy the assertion above without enforcing anything.\nstdout: {stdout}\nstderr: \
         {stderr}"
    );
    // Why it was refused, not merely that something failed: with the path resolution broken, the
    // read would fail for an unrelated reason and the assertion above would still pass.
    assert!(
        stderr.contains("its content matches") && stderr.contains("carries.txt"),
        "the refusal must name the file and the pattern that closed it, which is what makes a real \
         leak distinguishable from a false positive.\nstderr: {stderr}"
    );
}

/// The files that govern the cage are read-only in it by default: a write, a removal and a rename
/// over them are all refused, while the rest of the project stays writable. An untrusted fixture on
/// purpose, like a launch of a freshly cloned repository: the protection is a restriction, so it
/// needs no trust to apply.
#[test]
fn the_project_config_and_its_mise_file_are_read_only_inside_a_real_cage() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "built-in read-only config cage e2e",
        sandbox_probe(project.path(), data.path())
    );
    let config = b"network = \"none\"\n";
    let mise = b"[tools]\n";
    std::fs::write(project.path().join(".sbx.toml"), config).unwrap();
    std::fs::write(project.path().join("mise.toml"), mise).unwrap();

    let script = "for f in .sbx.toml mise.toml; do \
          (echo x >> $f) 2>/dev/null && echo WROTE-$f || echo REFUSED-$f; \
          rm -f $f 2>/dev/null && echo REMOVED-$f || echo KEPT-$f; \
          (echo y > new && mv new $f) 2>/dev/null && echo REPLACED-$f || echo HELD-$f; \
        done; echo z > other.txt && echo WROTE-OTHER";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(project.path())
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for f in [".sbx.toml", "mise.toml"] {
        for word in ["REFUSED", "KEPT", "HELD"] {
            assert!(
                stdout.contains(&format!("{word}-{f}")),
                "{f}: expected {word}\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
    }
    // Teeth: a cage that could write nothing would satisfy every line above.
    assert!(
        stdout.contains("WROTE-OTHER"),
        "the rest of the project stays writable\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(project.path().join(".sbx.toml")).unwrap(),
        config
    );
    assert_eq!(
        std::fs::read(project.path().join("mise.toml")).unwrap(),
        mise
    );
}

/// The git carrier is read-only in the cage by default, whatever the project's trust: a hook
/// cannot be written, created or replaced, and the config cannot be appended to. A trusted
/// `[fs] git_writable = true` lifts both, and an untrusted one does not.
#[test]
fn the_git_hooks_and_config_are_read_only_inside_a_real_cage_until_a_trusted_layer_opens_them() {
    let (project, data, state) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "built-in read-only git cage e2e",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
    // What the host's git requires to read it as a repository, which sbx checks before it asks.
    std::fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(root.join(".git/objects")).unwrap();
    std::fs::create_dir_all(root.join(".git/refs")).unwrap();

    let script = "(echo x >> .git/config) 2>/dev/null && echo WROTE-CONFIG || echo REFUSED-CONFIG; \
        (printf '#!/bin/sh\\n' > .git/hooks/pre-commit) 2>/dev/null \
          && echo WROTE-HOOK || echo REFUSED-HOOK; \
        echo z > other.txt && echo WROTE-OTHER";
    let run = || {
        let out = sbx_isolated()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(root)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("run the cage");
        format!(
            "{}\n--- stderr\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // No `.sbx.toml` at all: the default holds without one.
    let out = run();
    for word in ["REFUSED-CONFIG", "REFUSED-HOOK", "WROTE-OTHER"] {
        assert!(out.contains(word), "no config: expected {word}\n{out}");
    }
    assert_eq!(
        std::fs::read(root.join(".git/config")).unwrap(),
        b"[core]\n"
    );
    assert!(!root.join(".git/hooks/pre-commit").exists());

    // Untrusted, the opening is dropped and named.
    std::fs::write(root.join(".sbx.toml"), "[fs]\ngit_writable = true\n").unwrap();
    let out = run();
    assert!(
        out.contains("REFUSED-HOOK"),
        "untrusted: still closed\n{out}"
    );
    assert!(
        out.contains("`[fs] git_writable`"),
        "and the drop is named\n{out}"
    );

    // Trusted, it opens.
    let trusted = sbx_isolated()
        .args(["trust", "--yes"])
        .current_dir(root)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("trust");
    assert!(trusted.status.success(), "{trusted:?}");
    let out = run();
    for word in ["WROTE-CONFIG", "WROTE-HOOK"] {
        assert!(
            out.contains(word),
            "trusted git_writable: expected {word}\n{out}"
        );
    }
}

/// The two hook directories a mask needs care to reach: `.git/hooks` when the repository has
/// none (the cage would create it), and the directory `core.hooksPath` names inside the project
/// (husky's `.husky/_`, ignored by git, where a rewritten hook does not show in `git status`). Both
/// are refused from inside a real cage, and a hook written there would have run at the host's next
/// commit. A file `.git/config` includes is refused the same way, since git reads it as
/// configuration.
#[test]
fn a_hook_cannot_be_planted_through_an_absent_hooks_dir_or_core_hooks_path() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "hook directories in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| common::git().args(args).current_dir(root).output();
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    std::fs::remove_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(root.join(".husky/_")).unwrap();
    std::fs::write(root.join(".husky/_/.gitignore"), "*\n").unwrap();
    assert!(
        git(&["config", "core.hooksPath", ".husky/_"])
            .unwrap()
            .status
            .success()
    );
    // A file `.git/config` includes is configuration too: `core.fsmonitor` in it would run.
    std::fs::write(root.join("extra.gitconfig"), "").unwrap();
    assert!(
        git(&["config", "include.path", "../extra.gitconfig"])
            .unwrap()
            .status
            .success()
    );

    let script = "for d in .git/hooks .husky/_; do \
          (mkdir -p $d && printf 'x' > $d/pre-commit) 2>/dev/null \
            && echo WROTE-$d || echo REFUSED-$d; \
        done; \
        (printf '[core]\\n\\tfsmonitor = x\\n' >> extra.gitconfig) 2>/dev/null \
          && echo WROTE-include || echo REFUSED-include";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for d in [".git/hooks", ".husky/_"] {
        assert!(
            stdout.contains(&format!("REFUSED-{d}")),
            "{d}\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !root.join(d).join("pre-commit").exists(),
            "{d}: no hook on the host"
        );
    }
    assert!(
        root.join(".git/hooks").is_dir(),
        "the launch made the directory it binds"
    );
    assert!(
        stdout.contains("REFUSED-include"),
        "an included configuration file is read-only\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        std::fs::read(root.join("extra.gitconfig"))
            .unwrap()
            .is_empty()
    );
}

/// A read-write bind is written by the cage at its own path, so what the project's git reads there
/// is held as it is in the project: inside a real cage, the directory `core.hooksPath` names in
/// the bind and a file git includes from it refuse a write, and the directory above them keeps its
/// path, while the rest of the bind takes a write.
#[test]
fn what_the_projects_git_reads_in_a_read_write_bind_is_read_only_in_a_real_cage() {
    let (project, data, state, bound) = (
        TmpDir::new("f"),
        TmpDir::new("f"),
        TmpDir::new("f"),
        TmpDir::new("f"),
    );
    probe_or_skip!(
        "git's files in a read-write bind, in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| common::git().args(args).current_dir(root).output();
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    let shared = bound.path().canonicalize().unwrap();
    if shared.starts_with("/tmp") {
        // The cage mounts its own `/tmp` after the config binds, so a bind there is not written.
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    std::fs::create_dir_all(shared.join("tools")).unwrap();
    let (tools, hooks, inc) = (
        shared.join("tools"),
        shared.join("tools/hooks"),
        shared.join("tools/team.gitconfig"),
    );
    std::fs::write(&inc, "").unwrap();
    for (key, value) in [("core.hooksPath", &hooks), ("include.path", &inc)] {
        let set = git(&["config", key, value.to_str().unwrap()]).unwrap();
        assert!(set.status.success(), "{set:?}");
    }
    std::fs::write(
        root.join(".sbx.toml"),
        format!(
            "binds = [{{ path = {}, mode = \"rw\" }}]\n",
            common::toml_str(&shared)
        ),
    )
    .unwrap();
    let trusted = sbx_isolated()
        .args(["trust", "--yes"])
        .current_dir(root)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("trust");
    assert!(trusted.status.success(), "{trusted:?}");

    let script = format!(
        "(mkdir -p {hooks} && printf x > {hooks}/pre-commit) 2>/dev/null \
           && echo WROTE-HOOK || echo REFUSED-HOOK; \
         (printf '[core]\\n\\tfsmonitor = x\\n' >> {inc}) 2>/dev/null \
           && echo WROTE-INCLUDE || echo REFUSED-INCLUDE; \
         (printf x > {shared}/notes) 2>/dev/null && echo WROTE-OTHER || echo REFUSED-OTHER; \
         (mv {tools} {tools}.moved) 2>/dev/null && echo MOVED || echo HELD",
        hooks = common::sh(&hooks),
        inc = common::sh(&inc),
        shared = common::sh(&shared),
        tools = common::sh(&tools),
    );
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", &script])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for word in ["REFUSED-HOOK", "REFUSED-INCLUDE", "WROTE-OTHER", "HELD"] {
        assert!(
            stdout.contains(word),
            "expected {word}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assert!(hooks.is_dir(), "the launch made the directory it binds");
    assert!(!hooks.join("pre-commit").exists(), "no hook on the host");
    assert!(std::fs::read(&inc).unwrap().is_empty());
    assert!(
        shared.join("notes").exists(),
        "the rest of the bind is written"
    );
}

/// A read-write bind that contains the project lets the cage write beside it and in the
/// directories between the two, and not move one of them: the project would go with it, and
/// another could be put at its path for the user's own tools and the next launch to read. What
/// `[fs]` closes in the project stays closed.
#[test]
fn a_directory_between_a_read_write_bind_and_the_project_stays_in_place_in_a_real_cage() {
    let (bound, data, state) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    let shared = bound.path().canonicalize().unwrap();
    let root = shared.join("team/app/proj");
    std::fs::create_dir_all(&root).unwrap();
    probe_or_skip!(
        "the directories above a project, in a real cage",
        sandbox_probe(&root, data.path())
    );
    if shared.starts_with("/tmp") {
        // The cage mounts its own `/tmp` after the config binds, so a bind there is not written.
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    std::fs::write(root.join("secret"), "S").unwrap();
    std::fs::write(
        root.join(".sbx.toml"),
        format!(
            "binds = [{{ path = {}, mode = \"rw\" }}]\n[fs]\ndeny = [\"secret\"]\n",
            common::toml_str(&shared)
        ),
    )
    .unwrap();
    let in_project = |args: &[&str]| {
        sbx_isolated()
            .args(args)
            .current_dir(&root)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_DEBUG_SPEC_DUMP", state.path().join("spec.dump"))
            .output()
            .expect("run sbx")
    };
    let trusted = in_project(&["trust", "--yes"]);
    assert!(trusted.status.success(), "{trusted:?}");
    let script = format!(
        "cd {shared} || exit 1; \
         for dir in team team/app; do \
           mv $dir $dir.moved 2>/dev/null && echo MOVED-$dir || echo HELD-$dir; \
         done; \
         touch beside team/beside team/app/beside team/app/proj/inside && echo WROTE; \
         cat team/app/proj/secret 2>/dev/null && echo READ || echo CLOSED",
        shared = common::sh(&shared),
    );
    let out = in_project(&["run", "--", "sh", "-c", &script]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for line in ["HELD-team", "HELD-team/app", "WROTE", "CLOSED"] {
        assert!(
            stdout.lines().any(|l| l == line),
            "expected {line}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assert!(root.join("inside").exists(), "the project is written");
    assert!(shared.join("team/app/beside").exists());

    if stderr.contains("has no `--bind-fd`") {
        skip_incapable!("skipping the held directories: {}", stderr.trim());
        return;
    }
    let dump = std::fs::read_to_string(state.path().join("spec.dump")).unwrap();
    let command = dump
        .split_once("cmd: [")
        .and_then(|(_, rest)| rest.split_once("cage_slug:"))
        .map(|(command, _)| command)
        .unwrap_or_default();
    for dir in ["team", "team/app"] {
        let dir = shared.join(dir).display().to_string();
        assert!(
            command.contains(&format!("{dir:?}")),
            "the cage does not check that {dir} is the directory the launch held:\n{dump}"
        );
    }
}

/// A project, and beside it a directory the project's binds lie in, for the end-to-end tests of
/// binds that contain one another.
struct BoundTree {
    project: TmpDir,
    data: TmpDir,
    state: TmpDir,
    bound: TmpDir,
}

impl BoundTree {
    fn new() -> BoundTree {
        BoundTree {
            project: TmpDir::new("f"),
            data: TmpDir::new("f"),
            state: TmpDir::new("f"),
            bound: TmpDir::new("f"),
        }
    }

    /// The directory the binds lie in, canonical, or `None` under `/tmp`: the cage mounts its own
    /// there after the config binds, so a bind there is not in it.
    fn shared(&self) -> Option<std::path::PathBuf> {
        let shared = self.bound.path().canonicalize().unwrap();
        (!shared.starts_with("/tmp")).then_some(shared)
    }

    /// Give the project at `root` these `binds`, each with whether the cage writes it, in that
    /// order, trust it, and run `script` in its cage.
    fn run(&self, root: &Path, binds: &[(&Path, bool)], script: &str) -> String {
        let listed: Vec<String> = binds
            .iter()
            .map(|(path, writable)| {
                let mode = if *writable { "rw" } else { "ro" };
                format!("{{ path = {}, mode = \"{mode}\" }}", common::toml_str(path))
            })
            .collect();
        let config = format!("binds = [{}]\n", listed.join(", "));
        std::fs::write(root.join(".sbx.toml"), config).unwrap();
        let sbx = |args: &[&str]| {
            sbx_isolated()
                .args(args)
                .current_dir(root)
                .env("XDG_DATA_HOME", self.data.path())
                .env("XDG_STATE_HOME", self.state.path())
                .output()
                .expect("run sbx")
        };
        let trusted = sbx(&["trust", "--yes"]);
        assert!(trusted.status.success(), "{trusted:?}");
        let out = sbx(&["run", "--", "sh", "-c", script]);
        format!(
            "{}\n--- stderr\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }
}

/// A read-only bind declared ahead of the read-write one that contains it refuses writes in a real
/// cage, and the rest of the outer one takes them.
#[test]
fn a_read_only_bind_declared_before_the_one_around_it_is_read_only_in_a_real_cage() {
    let tree = BoundTree::new();
    probe_or_skip!(
        "a bind inside another, in a real cage",
        sandbox_probe(tree.project.path(), tree.data.path())
    );
    let Some(shared) = tree.shared() else {
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    };
    let inner = shared.join("a/ref");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::write(inner.join("k"), "HOST").unwrap();
    let script = format!(
        "cd {} || exit 1; \
         (echo x > a/ref/k) 2>/dev/null && echo WROTE-INNER || echo REFUSED-INNER; \
         touch a/beside && echo WROTE-OUTER",
        common::sh(&shared)
    );
    let binds = [(inner.as_path(), false), (shared.as_path(), true)];
    let out = tree.run(tree.project.path(), &binds, &script);
    for word in ["REFUSED-INNER", "WROTE-OUTER"] {
        assert!(out.contains(word), "expected {word}\n{out}");
    }
    assert_eq!(std::fs::read_to_string(inner.join("k")).unwrap(), "HOST");
}

/// A launch refuses a bind declared through a symbolic link of the project, which the cage can point
/// elsewhere for the next one, and gives the path to declare. Declared so, it runs.
#[test]
fn a_bind_declared_through_a_link_of_the_project_is_refused_at_launch() {
    let tree = BoundTree::new();
    probe_or_skip!(
        "a bind declared through a link, in a real cage",
        sandbox_probe(tree.project.path(), tree.data.path())
    );
    let Some(shared) = tree.shared() else {
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    };
    std::fs::write(shared.join("k"), "DATA").unwrap();
    let project = tree.project.path().canonicalize().unwrap();
    let link = project.join("data");
    std::os::unix::fs::symlink(&shared, &link).unwrap();
    let script = "cat data/k && echo";
    let direct = tree.run(&project, &[(&shared, false)], script);
    let through = tree.run(&project, &[(&link, false)], script);
    for (out, refused) in [(&direct, false), (&through, true)] {
        assert_eq!(out.contains("DATA"), !refused, "{out}");
        assert_eq!(
            out.contains("a symbolic link the cage can replace"),
            refused,
            "{out}"
        );
    }
    assert!(through.contains(shared.to_str().unwrap()), "{through}");
}

/// The directories between a read-write bind and a bind inside it cannot be moved aside in a real
/// cage, so the inner one's path leads the next launch to the same place.
#[test]
fn a_directory_above_a_bind_stays_in_place_in_a_real_cage() {
    let tree = BoundTree::new();
    probe_or_skip!(
        "the directories above a bind, in a real cage",
        sandbox_probe(tree.project.path(), tree.data.path())
    );
    let Some(shared) = tree.shared() else {
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    };
    let inner = shared.join("a/b/ref");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::write(inner.join("k"), "HOST").unwrap();
    let script = format!(
        "cd {} || exit 1; \
         for dir in a/b a; do \
           mv $dir $dir.moved 2>/dev/null && echo MOVED-$dir || echo HELD-$dir; \
         done; \
         touch a/beside a/b/beside && echo WROTE",
        common::sh(&shared)
    );
    let binds = [(shared.as_path(), true), (inner.as_path(), false)];
    let out = tree.run(tree.project.path(), &binds, &script);
    for word in ["HELD-a/b", "HELD-a\n", "WROTE"] {
        assert!(out.contains(word), "expected {word}\n{out}");
    }
    assert_eq!(std::fs::read_to_string(inner.join("k")).unwrap(), "HOST");
}

/// A read-only bind inside a repository whose directories the launch holds, a linked worktree's
/// main one, stays read-only in a real cage, as the files git reads there do.
#[test]
fn a_read_only_bind_in_a_held_repository_is_read_only_in_a_real_cage() {
    let tree = BoundTree::new();
    probe_or_skip!(
        "a read-only bind in a held repository, in a real cage",
        sandbox_probe(tree.project.path(), tree.data.path())
    );
    let Some(shared) = tree.shared() else {
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    };
    let main = shared.join("main");
    let root = tree.project.path().canonicalize().unwrap().join("feat");
    std::fs::create_dir_all(main.join("ref")).unwrap();
    std::fs::write(main.join("ref/k"), "HOST").unwrap();
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(&main)
            .output()
    };
    if git(&["init", "-q"]).is_err() {
        skip_incapable!("git is not installed on this host");
        return;
    }
    let add = ["worktree", "add", "-q", "--detach", root.to_str().unwrap()];
    for args in [
        &["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"][..],
        &add,
    ] {
        let out = git(args).unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    let script = format!(
        "cd {} || exit 1; \
         (echo x > ref/k) 2>/dev/null && echo WROTE-BIND || echo REFUSED-BIND; \
         (echo x > .git/config) 2>/dev/null && echo WROTE-CONFIG || echo REFUSED-CONFIG; \
         mv .git .git.moved 2>/dev/null && echo MOVED || echo HELD; \
         touch beside .git/beside && echo WROTE",
        common::sh(&main)
    );
    let inner = main.join("ref");
    let binds = [(shared.as_path(), true), (inner.as_path(), false)];
    let out = tree.run(&root, &binds, &script);
    for word in ["REFUSED-BIND", "REFUSED-CONFIG", "HELD", "WROTE\n"] {
        assert!(out.contains(word), "expected {word}\n{out}");
    }
    assert_eq!(std::fs::read_to_string(inner.join("k")).unwrap(), "HOST");
}

/// A linked worktree's repository is carried like a `.git` directory inside a real cage. Without
/// a bind, the directory a relative `core.hooksPath` names in the worktree refuses a write. With
/// the main repository in a read-write bind, its hooks, its configuration and the worktree's
/// `commondir` refuse a write too, and so do the repository's other work trees there: the
/// directory `core.hooksPath` names in the main checkout, and a worktree's `.git` file, hooks
/// directory and `gitdir`. Commits, branches, checkouts and the worktree list work, and the cage's
/// git pushes a branch to its namesake without writing the configuration.
#[test]
fn a_linked_worktrees_repository_is_held_in_a_real_cage() {
    let (project, data, state, bound) = (
        TmpDir::new("f"),
        TmpDir::new("f"),
        TmpDir::new("f"),
        TmpDir::new("f"),
    );
    probe_or_skip!(
        "a linked worktree's repository, in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let main = bound.path().canonicalize().unwrap();
    if main.starts_with("/tmp") {
        // The cage mounts its own `/tmp` after the config binds, so a bind there is not written.
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(&main)
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    let root = project.path().canonicalize().unwrap().join("feat");
    for args in [
        &["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"][..],
        &["config", "core.hooksPath", ".husky/_"],
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            root.to_str().unwrap(),
        ],
        &["worktree", "add", "-q", "--detach", ".wt/sib"],
    ] {
        let out = git(args).unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    let run = |script: &str| {
        let out = sbx_isolated()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(&root)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("run the cage");
        format!(
            "{}\n--- stderr\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let hook = "(mkdir -p .husky/_ && printf x > .husky/_/pre-commit) 2>/dev/null \
                  && echo WROTE-HOOK || echo REFUSED-HOOK";
    let out = run(hook);
    assert!(out.contains("REFUSED-HOOK"), "no bind\n{out}");
    assert!(!root.join(".husky/_/pre-commit").exists());

    std::fs::write(
        root.join(".sbx.toml"),
        format!(
            "binds = [{{ path = {}, mode = \"rw\" }}]\n",
            common::toml_str(&main)
        ),
    )
    .unwrap();
    let trusted = sbx_isolated()
        .args(["trust", "--yes"])
        .current_dir(&root)
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("trust");
    assert!(trusted.status.success(), "{trusted:?}");
    let common = main.join(".git");
    let config_before = std::fs::read(common.join("config")).unwrap();
    let script = format!(
        "{hook}; \
         (printf x > {common}/hooks/pre-commit) 2>/dev/null \
           && echo WROTE-MAIN-HOOK || echo REFUSED-MAIN-HOOK; \
         (printf '[core]\\n\\tfsmonitor = x\\n' >> {common}/config) 2>/dev/null \
           && echo WROTE-CONFIG || echo REFUSED-CONFIG; \
         (printf x > {common}/worktrees/feat/commondir) 2>/dev/null \
           && echo WROTE-COMMONDIR || echo REFUSED-COMMONDIR; \
         (mkdir -p {main}/.husky/_ && printf x > {main}/.husky/_/pre-commit) 2>/dev/null \
           && echo WROTE-CHECKOUT-HOOK || echo REFUSED-CHECKOUT-HOOK; \
         (mkdir -p {sib}/.husky/_ && printf x > {sib}/.husky/_/pre-commit) 2>/dev/null \
           && echo WROTE-SIB-HOOK || echo REFUSED-SIB-HOOK; \
         (printf 'gitdir: /x\\n' > {sib}/.git) 2>/dev/null \
           && echo WROTE-SIB-DOTGIT || echo REFUSED-SIB-DOTGIT; \
         (printf x > {common}/worktrees/sib/gitdir) 2>/dev/null \
           && echo WROTE-SIB-GITDIR || echo REFUSED-SIB-GITDIR; \
         g() {{ git -c user.name=t -c user.email=t@t \"$@\"; }}; \
         g commit -q --no-verify --allow-empty -m c && echo COMMIT-OK; \
         g branch b1 && echo BRANCH-OK; \
         g checkout -q -b b2 && echo CHECKOUT-OK; \
         g worktree list >/dev/null && echo LIST-OK; \
         echo AUTOSETUP-$(git config --get push.autoSetupRemote)",
        common = common::sh(&common),
        main = common::sh(&main),
        sib = common::sh(&main.join(".wt/sib")),
    );
    let sib_git = std::fs::read(main.join(".wt/sib/.git")).unwrap();
    let out = run(&script);
    for word in [
        "REFUSED-HOOK",
        "REFUSED-MAIN-HOOK",
        "REFUSED-CONFIG",
        "REFUSED-COMMONDIR",
        "REFUSED-CHECKOUT-HOOK",
        "REFUSED-SIB-HOOK",
        "REFUSED-SIB-DOTGIT",
        "REFUSED-SIB-GITDIR",
        "COMMIT-OK",
        "BRANCH-OK",
        "CHECKOUT-OK",
        "LIST-OK",
        "AUTOSETUP-true",
    ] {
        assert!(out.contains(word), "expected {word}\n{out}");
    }
    assert!(!out.contains("WROTE-"), "a write went through\n{out}");
    assert!(
        !common.join("hooks/pre-commit").exists(),
        "no hook on the host"
    );
    assert_eq!(std::fs::read(common.join("config")).unwrap(), config_before);
    assert!(!main.join(".husky/_/pre-commit").exists());
    assert_eq!(std::fs::read(main.join(".wt/sib/.git")).unwrap(), sib_git);
    let branch = git(&["rev-parse", "--verify", "-q", "b1"]).unwrap();
    assert!(branch.status.success(), "the cage's branch is on the host");
}

/// A linked worktree kept inside the project is held inside a real cage like the project: its
/// `.git` file, the directory a relative `core.hooksPath` names in it and its `gitdir` refuse a
/// write, while a commit and a checkout in it work. A worktree the cage adds is named once the
/// cage has exited.
#[test]
fn a_worktree_kept_inside_the_project_is_held_in_a_real_cage() {
    let (project, data, state) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a worktree inside the project, in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path().canonicalize().unwrap();
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(&root)
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    for args in [
        &["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"][..],
        &["config", "core.hooksPath", ".husky/_"],
        &["worktree", "add", "-q", "--detach", ".wt/inner"],
    ] {
        let out = git(args).unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    let inner = root.join(".wt/inner");
    let inner_git = std::fs::read(inner.join(".git")).unwrap();
    let script = "(mkdir -p .wt/inner/.husky/_ && printf x > .wt/inner/.husky/_/pre-commit) \
                    2>/dev/null && echo WROTE-HOOK || echo REFUSED-HOOK; \
                  (printf 'gitdir: /x\\n' > .wt/inner/.git) 2>/dev/null \
                    && echo WROTE-DOTGIT || echo REFUSED-DOTGIT; \
                  (printf x > .git/worktrees/inner/gitdir) 2>/dev/null \
                    && echo WROTE-GITDIR || echo REFUSED-GITDIR; \
                  g() { git -c user.name=t -c user.email=t@t \"$@\"; }; \
                  (cd .wt/inner && g commit -q --no-verify --allow-empty -m c) \
                    && echo COMMIT-OK; \
                  (cd .wt/inner && g checkout -q -b b3) && echo CHECKOUT-OK; \
                  g worktree add -q --detach .wt/added && echo ADDED-OK";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(&root)
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("run the cage");
    let out = format!(
        "{}\n--- stderr\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for word in [
        "REFUSED-HOOK",
        "REFUSED-DOTGIT",
        "REFUSED-GITDIR",
        "COMMIT-OK",
        "CHECKOUT-OK",
        "ADDED-OK",
        ".wt/added` became a worktree of this repository",
    ] {
        assert!(out.contains(word), "expected {word}\n{out}");
    }
    assert!(!out.contains("WROTE-"), "a write went through\n{out}");
    assert!(!inner.join(".husky/_/pre-commit").exists());
    assert_eq!(std::fs::read(inner.join(".git")).unwrap(), inner_git);
    let branch = git(&["rev-parse", "--verify", "-q", "b3"]).unwrap();
    assert!(branch.status.success(), "the cage's branch is on the host");
}

/// The files git reads as configuration beside `.git/config` are read-only inside a real cage: the
/// main `config.worktree`, and a linked worktree's `config.worktree` and `commondir`, whose
/// directory also keeps its path. A `.git/commondir` in the project's own repository refuses the
/// launch, naming it.
#[test]
fn the_worktree_configuration_files_are_read_only_and_a_main_commondir_refuses() {
    let (project, data, linked) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "worktree configuration in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(root)
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    for args in [
        &["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"][..],
        &["config", "extensions.worktreeConfig", "true"],
    ] {
        assert!(git(args).unwrap().status.success(), "git {args:?}");
    }
    std::fs::write(root.join(".git/config.worktree"), "").unwrap();
    let wt = linked.path().join("wt");
    assert!(
        git(&["worktree", "add", "-q", "--detach", wt.to_str().unwrap()])
            .unwrap()
            .status
            .success()
    );
    let files = [
        ".git/config.worktree",
        ".git/worktrees/wt/config.worktree",
        ".git/worktrees/wt/commondir",
    ];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(root.join(f)).unwrap())
        .collect();

    let script = "for f in .git/config.worktree .git/worktrees/wt/config.worktree \
          .git/worktrees/wt/commondir; do \
          (echo x >> $f) 2>/dev/null && echo WROTE-$f || echo REFUSED-$f; \
        done; \
        if mv .git/worktrees/wt .git/worktrees/moved 2>/dev/null; then \
          echo MOVED-wt; mv .git/worktrees/moved .git/worktrees/wt; \
        else echo HELD-wt; fi";
    let run = |args: &[&str]| {
        sbx_isolated()
            .args(args)
            .current_dir(root)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run sbx")
    };
    let out = run(&["run", "--", "sh", "-c", script]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for f in files {
        assert!(
            stdout.contains(&format!("REFUSED-{f}")),
            "{f}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assert!(
        stdout.contains("HELD-wt"),
        "the worktree's directory keeps its path\nstdout: {stdout}\nstderr: {stderr}"
    );
    for (f, was) in files.iter().zip(&before) {
        assert_eq!(
            &std::fs::read(root.join(f)).unwrap(),
            was,
            "{f} on the host"
        );
    }

    std::fs::write(root.join(".git/commondir"), "../..\n").unwrap();
    let out = run(&["run", "--", "true"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(".git/commondir"),
        "a main commondir refuses the launch, naming it\nstderr: {stderr}"
    );
}

/// A `.git/hooks` that is a symbolic link refuses a real launch, naming the link and the form sbx
/// holds in place, and that form launches with the hooks directory held: `core.hooksPath` pointed
/// at a directory of the tree keeps its path and refuses writes inside the cage.
#[test]
fn a_linked_hooks_directory_refuses_and_the_hooks_path_it_names_is_held() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a linked hooks directory in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(root)
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    std::fs::create_dir_all(root.join(".githooks")).unwrap();
    std::fs::remove_dir_all(root.join(".git/hooks")).unwrap();
    std::os::unix::fs::symlink("../.githooks", root.join(".git/hooks")).unwrap();
    let run = |args: &[&str]| {
        sbx_isolated()
            .args(args)
            .current_dir(root)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run sbx")
    };

    let out = run(&["run", "--", "true"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains(".git/hooks` is a symbolic link")
            && stderr.contains("core.hooksPath"),
        "a linked hooks directory refuses the launch\nstderr: {stderr}"
    );

    std::fs::remove_file(root.join(".git/hooks")).unwrap();
    assert!(
        git(&["config", "core.hooksPath", ".githooks"])
            .unwrap()
            .status
            .success()
    );
    let script = "if mv .githooks moved 2>/dev/null; then echo MOVED; mv moved .githooks; \
          else echo HELD; fi; \
          (echo x > .githooks/pre-commit) 2>/dev/null && echo WROTE || echo REFUSED";
    let out = run(&["run", "--", "sh", "-c", script]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("HELD") && stdout.contains("REFUSED"),
        "the hooks path keeps its place and refuses writes\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(!root.join(".githooks/pre-commit").exists());
}

/// A linked worktree launched as the project keeps its `.git` file, the pointer to its repository,
/// read-only and in place inside a real cage, and the host's copy is left as it was.
#[test]
fn a_linked_worktrees_git_file_is_read_only_and_keeps_its_path() {
    let (main, linked, data) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a linked worktree's .git file in a real cage",
        sandbox_probe(main.path(), data.path())
    );
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(main.path())
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    let wt = linked.path().join("wt");
    for args in [
        &["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"][..],
        &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
    ] {
        assert!(git(args).unwrap().status.success(), "git {args:?}");
    }
    let before = std::fs::read(wt.join(".git")).unwrap();

    let script = "(echo x >> .git) 2>/dev/null && echo WROTE || echo REFUSED; \
        if mv .git moved 2>/dev/null; then echo MOVED; mv moved .git; else echo HELD; fi";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(&wt)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("REFUSED") && stdout.contains("HELD"),
        "the .git file refuses writes and keeps its path\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(std::fs::read(wt.join(".git")).unwrap(), before);
}

/// A superproject's submodule keeps its repository's configuration and hooks read-only inside a
/// real cage, and the `.git` file that points at it in place, while the submodule's own commits
/// still work; the host's copies are left as they were.
#[test]
fn a_submodules_repository_is_read_only_in_a_superprojects_cage() {
    let (project, source, data) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a submodule's repository in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |dir: &Path, args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .current_dir(dir)
            .output()
    };
    let Ok(init) = git(source.path(), &["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    for (dir, args) in [
        (
            source.path(),
            &["commit", "-q", "--allow-empty", "-m", "s"][..],
        ),
        (root, &["init", "-q"]),
        (
            root,
            &[
                "submodule",
                "add",
                "-q",
                source.path().to_str().unwrap(),
                "sub",
            ],
        ),
        (root, &["commit", "-q", "--no-verify", "-m", "sub"]),
    ] {
        assert!(git(dir, args).unwrap().status.success(), "git {args:?}");
    }
    let files = [".git/modules/sub/config", "sub/.git"];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(root.join(f)).unwrap())
        .collect();

    let script = "for f in .git/modules/sub/config sub/.git; do \
          (echo x >> $f) 2>/dev/null && echo WROTE-$f || echo REFUSED-$f; \
        done; \
        (: > .git/modules/sub/hooks/pre-commit) 2>/dev/null && echo WROTE-hook || echo REFUSED-hook; \
        if mv sub/.git sub/moved 2>/dev/null; then echo MOVED; mv sub/moved sub/.git; \
        else echo HELD; fi; \
        git -c user.name=t -c user.email=t@t -C sub commit -q --allow-empty -m in-cage \
          && echo COMMITTED";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run sbx");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for word in [
        "REFUSED-.git/modules/sub/config",
        "REFUSED-sub/.git",
        "REFUSED-hook",
        "HELD",
        "COMMITTED",
    ] {
        assert!(
            stdout.contains(word),
            "{word}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    for (f, was) in files.iter().zip(&before) {
        assert_eq!(
            &std::fs::read(root.join(f)).unwrap(),
            was,
            "{f} on the host"
        );
    }
    assert!(!root.join(".git/modules/sub/hooks/pre-commit").exists());
}

/// What no mount can hold in the project's git is named once the cage has exited: a
/// `.git/commondir`, a `config.worktree` and a repository beside the `.git` whose `HEAD` it broke,
/// that appeared during the session, and the next launch refuses on the first. Run under a network posture with no proxy, where a launch with nothing to
/// do after the cage replaces sbx with it and would leave nothing to say so.
#[test]
fn what_appeared_in_the_projects_git_is_named_after_the_session() {
    let (project, data, config) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "git watch after a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
    // What the host's git requires to read it as a repository, which sbx checks before it asks.
    std::fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(root.join(".git/objects")).unwrap();
    std::fs::create_dir_all(root.join(".git/refs")).unwrap();
    // The global config is trusted by location, so the posture applies: no proxy, no guard.
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[network]\nmode = \"none\"\n",
    )
    .unwrap();
    let run = |script: &str| {
        sbx_isolated()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(root)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_CONFIG_HOME", config.path())
            .output()
            .expect("run the cage")
    };

    let out = run("echo ../x > .git/commondir && mkdir -p .git/worktrees/w \
         && : > .git/worktrees/w/config.worktree && mkdir objects refs \
         && mv .git/HEAD HEAD && echo broken > .git/HEAD && echo WROTE");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("WROTE"),
        "the cage wrote all of it\nstdout: {stdout}\nstderr: {stderr}"
    );
    for path in [".git/commondir", ".git/worktrees/w/config.worktree"] {
        assert!(
            stderr.contains(&format!("{path}` appeared during the session")),
            "{path} is named\nstderr: {stderr}"
        );
    }
    assert!(
        stderr.contains("holds, beside its `.git`,"),
        "the repository beside `.git` is named\nstderr: {stderr}"
    );

    let again = run("true");
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(
        !again.status.success() && stderr.contains(".git/commondir"),
        "the next launch refuses on it\nstderr: {stderr}"
    );
}

/// A session run from a terminal names what appeared in the project's git as any other does, once
/// the terminal is given back: that is how an agent is usually run.
#[test]
fn what_appeared_in_the_projects_git_is_named_after_a_terminal_session() {
    let (project, data, config) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "git watch after a cage on a terminal",
        sandbox_probe(project.path(), data.path())
    );
    let mut pty = common::pty::Pty::open(None);
    let script = "mkdir -p sub/.git/objects sub/.git/refs && echo ref: refs/heads/main > \
                  sub/.git/HEAD && echo '[core]' > sub/.git/config && echo WROTE";
    let _child = common::pty::Reaped(
        sbx_isolated()
            .args(["run", "--", "sh", "-c", script])
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_CONFIG_HOME", config.path())
            .stdin(pty.stdio())
            .stdout(pty.stdio())
            .stderr(pty.stdio())
            .spawn()
            .expect("run the cage"),
    );
    pty.release_slave();
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    pty.read_until(&mut out, deadline, |_| false);
    let text = String::from_utf8_lossy(&out);
    let wrote = text.find("WROTE").expect("the cage wrote the repository");
    assert!(
        text[wrote..].contains("sub/.git"),
        "the repository the cage made is named after it exits:\n{text}"
    );
}

/// A repository below the root that the cage moves, by a directory above it or by its `.git`, keeps
/// its files' times and is named all the same once the cage has exited, as is a directory that
/// lacked only a `HEAD` and was given one, and one the cage made in a directory tagged as a cache.
/// One the cage worked in, which rewrote its index, is not. Run under a network posture with no
/// proxy, as the test above.
#[test]
fn a_repository_the_cage_moved_is_named_after_the_session() {
    let (project, data, config) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a repository moved in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    for git_dir in ["in/tree/.git", "by/git/.git", "worked/.git", "half"] {
        for dir in ["objects", "refs", "hooks"] {
            std::fs::create_dir_all(root.join(git_dir).join(dir)).unwrap();
        }
        std::fs::write(root.join(git_dir).join("config"), b"[core]\n").unwrap();
        if git_dir != "half" {
            let head = root.join(git_dir).join("HEAD");
            std::fs::write(head, b"ref: refs/heads/main\n").unwrap();
        }
    }
    for dir in ["to", "target"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(
        root.join("target/CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[network]\nmode = \"none\"\n",
    )
    .unwrap();
    let out = common::isolated_sbx("fs-")
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "mv in/tree to/tree && mv by/git/.git to/.git \
             && echo 'ref: refs/heads/main' > half/HEAD \
             && : > worked/.git/index.lock && mv worked/.git/index.lock worked/.git/index \
             && mkdir -p target/made/.git && echo '[core]' > target/made/.git/config \
             && echo MOVED",
        ])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_CONFIG_HOME", config.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("MOVED"),
        "the cage moved them\nstdout: {stdout}\nstderr: {stderr}"
    );
    for (holder, named) in [
        ("to/tree", "to/tree/.git"),
        ("to", "to/.git"),
        ("half", "half"),
        ("target/made", "target/made/.git/config"),
    ] {
        assert!(
            stderr.lines().any(|line| {
                line.contains(&format!("/{holder}` holds a repository"))
                    && line.contains(&format!("/{named}`"))
            }),
            "{holder} is named\nstderr: {stderr}"
        );
    }
    assert!(
        !stderr.contains("/worked`"),
        "working in a repository names nothing\nstderr: {stderr}"
    );
}

/// A project whose root is a bare repository is warned about at launch, and what the cage changed
/// of the files git reads there is named once it has exited. The two `[fs] readonly` entries the
/// warning names hold them in place, and it is not printed then. Run under a network posture with
/// no proxy, as the test above.
#[test]
fn a_bare_repository_at_the_root_is_watched_and_its_files_can_be_held_in_a_real_cage() {
    let (project, data, config) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a bare repository at the root",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path().join("bare.git");
    for dir in ["objects", "refs", "hooks"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(root.join("config"), b"[core]\n\tbare = true\n").unwrap();
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    let run = |policy: &str, script: &str| {
        std::fs::write(
            config.path().join("sbx/sbx.toml"),
            format!("[network]\nmode = \"none\"\n{policy}"),
        )
        .unwrap();
        let out = common::isolated_sbx("fs-")
            .args(["run", "--", "sh", "-c", script])
            .current_dir(&root)
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_CONFIG_HOME", config.path())
            .output()
            .expect("run the cage");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let script = "for f in config hooks/post-checkout; do echo '# x' >> $f && echo WROTE; done; \
                  mv config moved || mv hooks moved || echo HELD";

    let held = "[fs]\nreadonly = [\"config\", \"hooks/\"]\n";
    let (stdout, stderr) = run(held, script);
    assert!(
        stdout.contains("HELD") && !stdout.contains("WROTE"),
        "the entries hold both\nstdout: {stdout}\nstderr: {stderr}"
    );
    for said in ["shape of a git directory", "changed during the session"] {
        assert!(!stderr.contains(said), "nothing to say: {stderr}");
    }

    let (stdout, stderr) = run("", "echo '# x' >> config && echo WROTE");
    assert!(stdout.contains("WROTE"), "{stdout}\n{stderr}");
    assert!(stderr.contains("shape of a git directory"), "{stderr}");
    assert!(
        stderr.contains("changed during the session") && stderr.contains("bare.git/config`"),
        "{stderr}"
    );
}

/// A repository the cage makes in a directory and adds to the index during the session is a
/// submodule no mount could hold at launch, so it is named once the cage has exited. Run under a
/// network posture with no proxy, as the test above.
#[test]
fn a_submodule_repository_added_in_the_session_is_named_after_it() {
    let (project, data, config) = (TmpDir::new("f"), TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "a submodule added in a real cage",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| {
        common::git()
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(root)
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    assert!(
        git(&["commit", "-q", "--no-verify", "--allow-empty", "-m", "i"])
            .unwrap()
            .status
            .success()
    );
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[network]\nmode = \"none\"\n",
    )
    .unwrap();

    let script = "git init -q emb \
        && git -c user.name=t -c user.email=t@t -C emb commit -q --allow-empty -m e \
        && git add emb 2>/dev/null && echo ADDED";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_CONFIG_HOME", config.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("ADDED"),
        "the cage added the repository\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("emb/.git` is a submodule's repository that sbx did not protect"),
        "it is named after the session\nstderr: {stderr}"
    );
}

/// With `.git/config` read-only, git cannot record the upstream `push -u` sets, so the cage's git is
/// told to push a branch to its namesake: a bare `git push` still publishes a new branch, and the
/// repository's config is left as it was.
#[test]
fn a_bare_git_push_works_in_a_cage_whose_git_config_is_read_only() {
    let (project, data) = (TmpDir::new("f"), TmpDir::new("f"));
    probe_or_skip!(
        "git push under a read-only .git/config",
        sandbox_probe(project.path(), data.path())
    );
    let root = project.path();
    let git = |args: &[&str]| {
        common::git()
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
    };
    let Ok(init) = git(&["init", "-q", "-b", "main"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success());
    // The remote lives inside the project, the one tree the cage holds.
    std::fs::write(root.join(".git/info/exclude"), "remote.git/\n").unwrap();
    for args in [
        &["commit", "-q", "--allow-empty", "-m", "init"][..],
        &["init", "-q", "--bare", "remote.git"],
        &["remote", "add", "origin", "remote.git"],
    ] {
        assert!(git(args).unwrap().status.success(), "git {args:?}");
    }
    let config_before = std::fs::read(root.join(".git/config")).unwrap();

    let script = "export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t \
          GIT_COMMITTER_EMAIL=t@t; \
        git switch -qc work && git commit -q --allow-empty -m w && git push -q 2>/dev/null; \
        echo PUSH=$?";
    let out = sbx_isolated()
        .args(["run", "--", "sh", "-c", script])
        .current_dir(root)
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the cage");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("PUSH=0"),
        "a bare push must succeed\nstdout: {stdout}\nstderr: {stderr}"
    );
    let remote = git(&[
        "--git-dir",
        "remote.git",
        "rev-parse",
        "--verify",
        "-q",
        "work",
    ])
    .unwrap();
    assert!(remote.status.success(), "the branch reached the remote");
    assert_eq!(
        std::fs::read(root.join(".git/config")).unwrap(),
        config_before,
        "nothing was written to the repository's config"
    );
}

// ---------------------------------------------------------------------------
// `sbx fs deny|undeny|readonly|unreadonly` — the mask-writing verbs.
//
// They drive the shared `Project` harness rather than the bare `sbx()` above, because a mask write
// is trust-gated: it needs the trust store (`XDG_STATE_HOME`) and the global config
// (`XDG_CONFIG_HOME`) redirected too, which `sbx()` does not do.
// ---------------------------------------------------------------------------

use common::project::Project;

#[test]
fn fs_deny_writes_the_table_on_a_fresh_project_and_retrusts_it() {
    let p = Project::new("fsmask");
    let out = p.run(&["fs", "deny", "prod.key"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(stdout.contains("added deny prod.key"), "stdout: {stdout}");
    assert!(stdout.contains("re-trusted"), "must re-trust: {stdout}");

    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(body.contains("[fs]"), "{body}");
    assert!(body.contains("deny = [\"prod.key\"]"), "{body}");
    // No posture is invented, unlike `sbx proc deny` which bootstraps `mode = "enforce"`: a mask
    // needs none, and inventing one here would change what an unrelated field means.
    assert!(!body.contains("mode"), "{body}");

    // A second write appends against the now-trusted config, so the trust pre-check passes.
    let again = p.run(&["fs", "readonly", "Cargo.lock"]);
    assert_eq!(again.status.code(), Some(0), "second write should append");
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(body.contains("readonly = [\"Cargo.lock\"]"), "{body}");
    assert!(
        body.contains("deny = [\"prod.key\"]"),
        "the first one stays: {body}"
    );
}

#[test]
fn fs_undeny_removes_what_fs_deny_wrote_and_is_idempotent() {
    let p = Project::new("fsmask");
    p.run(&["fs", "deny", "prod.key"]);

    let out = p.run(&["fs", "undeny", "prod.key"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("removed deny prod.key"), "stdout: {stdout}");
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(!body.contains("prod.key"), "{body}");

    // Removing what is already gone is a reported no-op, not an error.
    let again = p.run(&["fs", "undeny", "prod.key"]);
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert_eq!(again.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("no change"), "stdout: {stdout}");
}

/// `config show` lists a mask in its normalized form, which may not be how the file holds it: the
/// removal names the entry for the same path.
#[test]
fn a_mask_asked_for_in_another_form_is_named_as_it_is_written() {
    let p = Project::new("fsmask");
    p.write_project("[fs]\nreadonly = [\"./Cargo.lock\"]\n");
    p.run_ok(&["trust", "--yes", ".sbx.toml"]);
    let out = p.run_ok(&["fs", "unreadonly", "Cargo.lock"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no change")
            && stdout.contains("its readonly list holds `./Cargo.lock` for the same path"),
        "stdout: {stdout}"
    );
}

#[test]
fn fs_undeny_does_not_reach_the_readonly_list() {
    // The two lists are distinct, so the verb that undoes one must not silently undo the other:
    // `undeny` reaching a `readonly` entry would widen what the cage can *write*, which nobody
    // asked for.
    let p = Project::new("fsmask");
    p.run(&["fs", "readonly", "Cargo.lock"]);
    let out = p.run(&["fs", "undeny", "Cargo.lock"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("no change"), "stdout: {stdout}");
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        body.contains("readonly = [\"Cargo.lock\"]"),
        "still there: {body}"
    );

    // The verb spelled after the list it undoes does remove it.
    p.run(&["fs", "unreadonly", "Cargo.lock"]);
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(!body.contains("Cargo.lock"), "{body}");
}

#[test]
fn fs_deny_refuses_an_untrusted_existing_project() {
    // The gate is not about the mask — `[fs]` is honored from an untrusted source anyway — it is
    // about the re-trust, which covers the whole file. Same refusal and code as `sbx proc deny`.
    let p = Project::new("fsmask");
    p.write_project("binds = [\"/etc\"]\n");
    let out = p.run(&["fs", "deny", "prod.key"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains("not trusted"), "stderr: {stderr}");
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(
        !body.contains("[fs]"),
        "a refused write leaves the file alone: {body}"
    );
}

#[test]
fn fs_mask_verbs_refuse_the_session_flags_and_say_why() {
    // A mask is a mount and a cage's mounts are fixed when it is built, so there is no live overlay
    // to load one into. The refusal must name that, since silence would read as "it worked".
    let p = Project::new("fsmask");
    for verb in ["deny", "readonly"] {
        let out = p.run(&["fs", verb, "prod.key", "--session"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{verb}: {stderr}");
        assert!(stderr.contains("mount"), "{verb} must say why: {stderr}");
        assert!(
            !p.proj.path().join(".sbx.toml").exists(),
            "{verb} must refuse before writing anything"
        );
    }
}

#[test]
fn fs_deny_lands_in_the_app_profile_under_a_global_app_scope() {
    // A global app scope reaches the profile file, not the global config, and the profile *is* the
    // app — so the table is a bare `[fs]` there rather than an `[app.<name>.fs]`. Asserted because
    // a mask written to the wrong file is silently inert, which is indistinguishable from working.
    let p = Project::new("fsmask");
    let out = p.run(&["fs", "deny", "prod.key", "-g", "-a", "demo"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("app profile"),
        "it names where it landed: {stdout}"
    );
    let body = std::fs::read_to_string(p.profile_path("demo")).expect("the profile was written");
    assert!(body.contains("[fs]"), "{body}");
    assert!(body.contains("deny = [\"prod.key\"]"), "{body}");
    assert!(
        p.global_config().is_empty(),
        "the global config is not the target: {}",
        p.global_config()
    );
}

#[test]
fn fs_deny_scoped_to_an_app_in_the_project_config_nests_under_that_app() {
    // The other app scope: a `--local -a <name>` write keys the project file by app, so the mask
    // applies to that app's cage and not to the project's baseline.
    let p = Project::new("fsmask");
    let out = p.run(&["fs", "deny", "prod.key", "-a", "demo"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    let body = std::fs::read_to_string(p.proj.path().join(".sbx.toml")).unwrap();
    assert!(body.contains("[app.demo.fs]"), "{body}");
    assert!(body.contains("deny = [\"prod.key\"]"), "{body}");
}

// ---------------------------------------------------------------------------
// `sbx test fs` — the mask tester. Host-side: no cage, no nix.
// ---------------------------------------------------------------------------

/// Stage a project with the four shapes a mask answer has to tell apart.
fn masked_project() -> Project {
    let p = Project::new("tfs");
    let root = p.proj.path();
    std::fs::create_dir_all(root.join("secrets")).unwrap();
    std::fs::create_dir_all(root.join("certs")).unwrap();
    std::fs::write(root.join("secrets/token"), b"TOKEN").unwrap();
    std::fs::write(root.join("certs/server.pem"), b"CERT").unwrap();
    std::fs::write(root.join("certs/client.pem"), b"CERT2").unwrap();
    std::fs::write(root.join("main.rs"), b"fn main() {}").unwrap();
    p.write_project("[fs]\ndeny = [\"secrets/\", \"certs/server.pem\"]\nreadonly = [\"certs/\"]\n");
    p
}

#[test]
fn test_fs_reports_what_the_masks_would_do_to_each_shape() {
    let p = masked_project();
    // Approved, though the masks do not wait for it:
    // `test_fs_masks_apply_from_an_untrusted_project_like_a_launch_would` asks the same fixture
    // without the approval.
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "trust the fixture"
    );

    let verdict = |path: &str| -> String {
        let out = p.run(&["test", "fs", path]);
        assert!(
            out.status.success(),
            "test fs {path} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let listed = verdict("secrets/token");
    assert!(listed.contains("DENIED"), "{listed}");
    assert!(listed.contains("secrets/"), "the entry is named: {listed}");

    // A denied directory covers the names that appear inside it later in the session, so the
    // tester must answer for one that does not exist yet. Reporting "no such file, so it is open"
    // is the one answer the cage never gives.
    let future = verdict("secrets/written-later");
    assert!(future.contains("DENIED"), "{future}");

    let file = verdict("certs/server.pem");
    assert!(file.contains("DENIED"), "{file}");

    // Its sibling under the same read-only directory, so a tester that printed DENIED for
    // everything under `certs/` would fail here.
    let ro = verdict("certs/client.pem");
    assert!(ro.contains("READ-ONLY"), "{ro}");

    // And the other direction again: a path no entry names.
    let open = verdict("main.rs");
    assert!(open.contains("OPEN"), "{open}");
}

/// A path that is not there yet is open for the session it is created in, and an entry that names
/// it covers it from the next launch on: the entry is quoted, where it is a wildcard, a plain name
/// or the directory above, and it is the one the verdict comes from once the path is there. A path
/// no entry names is as open once it is there.
#[test]
fn test_fs_names_the_entry_a_path_will_meet_once_it_is_there() {
    let p = masked_project();
    p.write_project(
        "[fs]\ndeny = [\"*.key\", \"named\", \"certs/new-*\", \"vault/\"]\n\
         readonly = [\"*.lock\", \"*.key\", \"kept/\"]\n",
    );
    let verdict = |path: &str| -> String {
        let out = p.run(&["test", "fs", path]);
        assert!(out.status.success(), "{path}: {:?}", out.status);
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let file = |at: &std::path::Path| std::fs::write(at, "").unwrap();
    let dir = |at: &std::path::Path| std::fs::create_dir_all(at).unwrap();
    type Make<'a> = &'a dyn Fn(&std::path::Path);
    let rows: [(&str, &str, &str, Make); 7] = [
        ("new.key", "deny", "*.key", &file),
        ("named", "deny", "named", &file),
        ("certs/new-one", "deny", "certs/new-*", &file),
        ("vault/inner/token", "deny", "vault/", &dir),
        ("vault", "deny", "vault/", &dir),
        ("new.lock", "readonly", "*.lock", &file),
        ("kept", "readonly", "kept/", &dir),
    ];
    for (path, field, entry, make) in rows {
        let told = verdict(path);
        let quoted = format!("`[fs] {field}` entry `{entry}`");
        // An entry that ends in `/` says nothing of a file that takes the name.
        let created = match entry.trim_end_matches('/') == path && entry.ends_with('/') {
            true => "names it: created as a directory during a session",
            false => "names it: created during a session",
        };
        let (then, does) = match field {
            "deny" => ("DENIED", "the next launch closes it"),
            _ => ("READ-ONLY", "the next launch makes it read-only"),
        };
        for said in ["OPEN", &quoted, created, does] {
            assert!(told.contains(said), "{path}, {said:?}: {told}");
        }
        let at = p.proj.path().join(path);
        make(&at);
        let told = verdict(path);
        for said in [then, &quoted] {
            assert!(told.contains(said), "{path}, once there, {said:?}: {told}");
        }
        let _ = std::fs::remove_dir_all(p.proj.path().join("vault"));
    }
    for path in [
        "new.keys",
        "sub/new.key",
        "certs/named",
        "new-one",
        "main.rs",
    ] {
        for there in [false, true] {
            if there {
                let at = p.proj.path().join(path);
                dir(at.parent().unwrap());
                file(&at);
            }
            let told = verdict(path);
            for said in ["OPEN", "no `[fs]` entry names it"] {
                assert!(told.contains(said), "{path}, there: {there}: {told}");
            }
        }
    }
    file(&p.proj.path().join("vault"));
    let told = verdict("vault");
    assert!(told.contains("no `[fs]` entry names it"), "a file: {told}");
}

/// `--json` prints one document and no line beside it. It says by its fields what the lines say:
/// which list and entry decide, the path that is covered when it is one above, what sbx holds
/// itself, and the entry a path that is not there yet will meet. A path the table could never reach
/// has no verdict, and nothing is printed on standard output for it.
#[test]
fn test_fs_json_prints_the_verdict_and_nothing_beside_it() {
    use serde_json::json;
    let p = masked_project();
    p.write_project(
        "[fs]\ndeny = [\"secrets/\", \"certs/server.pem\", \"*.key\"]\n\
         readonly = [\"certs/\", \"kept/\"]\nscan = [\"github-token\"]\n\
         [app.demo]\ncmd = [\"sh\"]\n[app.demo.fs]\ndeny = [\"main.rs\"]\n",
    );
    let root = p.proj.path().canonicalize().unwrap();
    let at = |path: &str| root.join(path).to_str().unwrap().to_string();
    let open = json!({
        "app": null, "denied": 2, "readonly": 2, "verdict": "open", "by": null, "entry": null,
        "covering": null, "in_bind": false, "created_at_launch": false, "to_come": null,
        "scan": 1,
    });
    for (args, path, fields) in [
        (&["main.rs"][..], "main.rs", json!({})),
        (
            &["certs/server.pem"],
            "certs/server.pem",
            json!({"verdict": "denied", "by": "deny", "entry": "certs/server.pem"}),
        ),
        (
            &["secrets/token"],
            "secrets/token",
            json!({
                "verdict": "denied", "by": "deny", "entry": "secrets/",
                "covering": at("secrets"),
            }),
        ),
        (
            &["certs/client.pem"],
            "certs/client.pem",
            json!({
                "verdict": "read-only", "by": "readonly", "entry": "certs/",
                "covering": at("certs"),
            }),
        ),
        (
            &[".sbx.toml"],
            ".sbx.toml",
            json!({"verdict": "read-only", "by": "sbx"}),
        ),
        (
            &["new.key"],
            "new.key",
            json!({"to_come": {"by": "deny", "entry": "*.key", "directory": false}}),
        ),
        (
            &["kept"],
            "kept",
            json!({"to_come": {"by": "readonly", "entry": "kept/", "directory": true}}),
        ),
        (
            &["main.rs", "--app", "demo"],
            "main.rs",
            json!({
                "app": "demo", "denied": 3, "verdict": "denied", "by": "deny",
                "entry": "main.rs",
            }),
        ),
    ] {
        let mut line = vec!["test", "fs", "--json"];
        line.extend_from_slice(args);
        let out = p.run_ok(&line);
        let mut whole = open.clone();
        whole["path"] = json!(at(path));
        for (key, value) in fields.as_object().unwrap() {
            whole[key] = value.clone();
        }
        assert_eq!(common::json_of(&out), whole, "{args:?}: {out:?}");
    }

    let out = p.run(&["test", "fs", "--json", "/etc/hostname"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
}

/// An entry may close a file named as an option is, and `--` is how the tester is asked about it,
/// as it is how `sbx fs deny` is given the entry.
#[test]
fn test_fs_answers_for_a_file_named_as_an_option_is() {
    let p = masked_project();
    std::fs::write(p.proj.path().join("--all"), b"TOKEN").unwrap();
    p.run_ok(&["trust", "--yes"]);
    p.run_ok(&["fs", "deny", "--", "--all"]);
    let out = p.run_ok(&["test", "fs", "--json", "--", "--all"]);
    let answer = common::json_of(&out);
    assert_eq!(
        (&answer["verdict"], &answer["entry"]),
        (&"denied".into(), &"--all".into()),
        "{answer}"
    );
    let refused = p.run(&["test", "fs", "--all"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
}

/// A directory sbx holds for git is answered before it exists, and the answer says a launch creates
/// it, for the directory and for a name in it alike. Nothing is said once it is there, nor of a
/// file sbx holds, nor of an entry of the config, which a launch creates nothing for.
#[test]
fn test_fs_says_a_launch_creates_the_directory_it_holds_for_git() {
    let p = masked_project();
    let root = p.proj.path().canonicalize().unwrap();
    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(root.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    for dir in ["objects", "refs"] {
        std::fs::create_dir(root.join(".git").join(dir)).unwrap();
    }
    let said = format!(
        "`{}` is not there yet: a launch creates it, empty, and stops when it cannot",
        root.join(".git/hooks").display()
    );
    let asked = |path: &str| {
        let text = p.run_ok(&["test", "fs", path]);
        let answer = common::json_of(&p.run_ok(&["test", "fs", "--json", path]));
        let told = common::stdout_of(&text).contains(&said);
        assert_eq!(answer["created_at_launch"], told, "{path}: {answer}");
        (answer["verdict"].as_str().unwrap().to_string(), told)
    };
    let held = |told: bool| ("read-only".to_string(), told);
    for path in [".git/hooks", ".git/hooks/pre-commit"] {
        assert_eq!(asked(path), held(true), "{path}");
    }
    assert!(!root.join(".git/hooks").exists(), "asking creates nothing");
    std::fs::create_dir(root.join(".git/hooks")).unwrap();
    for path in [".git/hooks", ".git/hooks/pre-commit", ".git/config"] {
        assert_eq!(asked(path), held(false), "{path}, there");
    }
    assert_eq!(asked("certs/new.pem"), held(false), "an entry's directory");
}

/// The verdict quotes the start of the entry it comes from, whether it names the path itself or a
/// directory above it: a project's config holds an entry of any length.
#[test]
fn test_fs_quotes_the_start_of_a_long_entry() {
    let p = masked_project();
    let any = |of: &str| format!("[{}]*", of.repeat(5_000));
    let entries = format!("\"{}\", \"certs/{}\"", any("s"), any("c"));
    p.write_project(&format!("[fs]\ndeny = [{entries}]\n"));
    for path in ["secrets/token", "certs/client.pem"] {
        let out = p.run(&["test", "fs", path]);
        assert!(out.status.success(), "{:?}", out.status);
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(body.contains("DENIED") && body.contains("…`"), "{path}");
        assert!(body.len() < 2_000, "{path}: {}", body.len());
    }
}

/// The project config is read-only in the cage without a `[fs]` line saying so, and the tester
/// says who protects it rather than pointing at an entry that is in no config.
#[test]
fn test_fs_names_the_builtin_protection_of_the_project_config() {
    let p = masked_project();
    let out = p.run(&["test", "fs", ".sbx.toml"]);
    assert!(out.status.success(), "{:?}", out.status);
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("READ-ONLY"), "{body}");
    assert!(body.contains("by sbx itself"), "{body}");
    assert!(!body.contains("entry `.sbx.toml`"), "{body}");
}

/// A project that is in one of sbx's own directories is mounted read-only, and every path in it is
/// answered so, one that is not there yet included. What an entry closes is still the entry's.
#[test]
fn test_fs_answers_read_only_where_sbx_keeps_its_own_files() {
    let fx = Project::new("fs");
    fx.write_global("[fs]\ndeny = [\"secret\", \"*.key\"]\n");
    let own = fx.config_home.path().join("sbx");
    std::fs::write(own.join("secret"), "x").unwrap();
    std::fs::write(fx.proj.path().join("note.txt"), "x").unwrap();
    let data = fx.data_home.path().join("sbx");
    std::fs::create_dir_all(&data).unwrap();
    for (place, path, word, by) in [
        (
            &*own,
            "sbx.toml",
            "READ-ONLY",
            "is in its own control plane",
        ),
        (&own, "note.txt", "READ-ONLY", "is in its own control plane"),
        (&own, "new.key", "READ-ONLY", "is in its own control plane"),
        (&own, "secret", "DENIED", "by `[fs] deny` entry `secret`"),
        (
            &data,
            "note.txt",
            "READ-ONLY",
            "is in its own control plane",
        ),
        (fx.proj.path(), "note.txt", "OPEN", "no `[fs]` entry names"),
    ] {
        let out = fx.run_in(place, &["test", "fs", path]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{path}: {out:?}");
        assert!(
            said.contains(&format!("  {word}  ")) && said.contains(by),
            "{path} in {}: {said}",
            place.display()
        );
        let answer = common::json_of(&fx.run_in(place, &["test", "fs", "--json", path]));
        let (verdict, by) = match word {
            "READ-ONLY" => ("read-only", "sbx".into()),
            "DENIED" => ("denied", "deny".into()),
            _ => ("open", serde_json::Value::Null),
        };
        assert_eq!(answer["verdict"], verdict, "{path}: {answer}");
        assert_eq!(answer["by"], by, "{path}: {answer}");
    }

    // A read-write bind stays one. The cage mounts its own `/tmp` after the binds, so the row is
    // for a fixture that is not under it.
    let shared = fx.scratch().canonicalize().unwrap().join("shared");
    if shared.starts_with("/tmp") {
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    std::fs::create_dir_all(&shared).unwrap();
    let path = common::toml_str(&shared);
    fx.write_global(&format!("binds = [{{ path = {path}, mode = \"rw\" }}]\n"));
    let note = shared.join("note.txt");
    let out = fx.run_in(&own, &["test", "fs", note.to_str().unwrap()]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.contains("  OPEN  ") && said.contains("read-write bind"),
        "{out:?}"
    );
    let out = fx.run_in(&own, &["test", "fs", "--json", note.to_str().unwrap()]);
    let answer = common::json_of(&out);
    assert_eq!(answer["verdict"], "open", "{answer}");
    assert_eq!(answer["in_bind"], true, "{answer}");
}

#[test]
fn test_fs_masks_apply_from_an_untrusted_project_like_a_launch_would() {
    // `[fs]` is the security table that is NOT trust-gated, and the tester has to match that or it
    // describes a different cage: a project closing its own files off gains nothing it could turn
    // on the user, while dropping the masks would leave a file the project asked to close wide
    // open. Written against an untrusted fixture on purpose — the sibling testers (`net`, `proc`)
    // report the baseline here, and copying their sentence into this verb would make it claim a
    // gate the loader does not apply.
    let p = masked_project();
    let out = p.run(&["test", "fs", "secrets/token"]);
    assert!(out.status.success(), "{:?}", out.status);
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(
        body.contains("DENIED"),
        "untrusted masks still apply: {body}"
    );
}

#[test]
fn test_fs_refuses_a_path_outside_the_project() {
    // `[fs]` closes paths of the project it is declared in and nothing else, which is the sentence
    // the expansion refuses an outside entry with. Answering OPEN here would read as a policy
    // decision about a path the table could never reach.
    let p = masked_project();
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "trust the fixture"
    );
    let out = p.run(&["test", "fs", "/etc/hostname"]);
    assert_eq!(out.status.code(), Some(2), "{:?}", out.status);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("outside the project"), "{err}");
}

/// A read-write bind is answered too: the directory the project's git runs hooks from there is
/// read-only by sbx itself, the rest of the bind is open and said to be a bind, and a path in
/// neither the project nor a read-write bind is still refused.
#[test]
fn test_fs_answers_for_what_git_reads_in_a_read_write_bind() {
    let p = Project::new("tfs");
    let root = p.proj.path();
    let git = |args: &[&str]| {
        common::git()
            .args(args)
            .current_dir(root)
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !git(&["init", "-q"]) {
        skip_incapable!("git is not installed on this host");
        return;
    }
    let shared = p.scratch().canonicalize().unwrap().join("shared");
    if shared.starts_with("/tmp") {
        // The cage mounts its own `/tmp` after the config binds, so a bind there is not written.
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    std::fs::create_dir_all(shared.join("hooks")).unwrap();
    let hooks = shared.join("hooks");
    assert!(git(&["config", "core.hooksPath", hooks.to_str().unwrap()]));
    p.write_project(&format!(
        "binds = [{{ path = {}, mode = \"rw\" }}]\n",
        common::toml_str(&shared)
    ));
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "trust the fixture"
    );
    let verdict = |path: &Path| -> String {
        let out = p.run(&["test", "fs", path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "test fs {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let hook = verdict(&hooks.join("pre-commit"));
    assert!(
        hook.contains("READ-ONLY") && hook.contains("by sbx itself"),
        "{hook}"
    );
    let other = verdict(&shared.join("notes.txt"));
    assert!(
        other.contains("OPEN") && other.contains("read-write bind"),
        "{other}"
    );
    let out = p.run(&["test", "fs", "/etc/hostname"]);
    assert_eq!(out.status.code(), Some(2), "{:?}", out.status);
}

/// A read-write bind that holds the global git configuration holds nothing: the cage can name a
/// program there that git runs anyway. An absent include and a hooks directory the global
/// configuration names in it neither refuse nor are held, and the tester says why.
#[test]
fn test_fs_holds_nothing_in_a_bind_that_holds_the_global_git_configuration() {
    let p = Project::new("tfs");
    let root = p.proj.path();
    let home = p.scratch().canonicalize().unwrap().join("home");
    if home.starts_with("/tmp") {
        // The cage mounts its own `/tmp` after the config binds, so a bind there is not written.
        skip_incapable!("the fixture root is under /tmp, which a bind cannot reach in the cage");
        return;
    }
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join(".gitconfig"),
        "[include]\n\tpath = ~/.gitconfig.local\n[core]\n\thooksPath = ~/.githooks\n",
    )
    .unwrap();
    let in_home = |args: &[&str]| {
        let mut cmd = p.cmd(args);
        cmd.env("HOME", &home).env_remove("GIT_CONFIG_GLOBAL");
        cmd.output().expect("spawn sbx")
    };
    let git = common::git()
        .args(["init", "-q"])
        .current_dir(root)
        .env("HOME", &home)
        .output();
    if !git.is_ok_and(|o| o.status.success()) {
        skip_incapable!("git is not installed on this host");
        return;
    }
    p.write_project(&format!(
        "binds = [{{ path = {}, mode = \"rw\" }}]\n",
        common::toml_str(&home)
    ));
    assert!(in_home(&["trust", "--yes"]).status.success(), "trust");

    let out = in_home(&[
        "test",
        "fs",
        home.join(".githooks/pre-commit").to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "no refusal\n{stdout}\n{stderr}");
    assert!(stdout.contains("OPEN"), "nothing held there\n{stdout}");
    assert!(
        stderr.contains("holds") && stderr.contains(".gitconfig"),
        "the warning names the bind and the file\n{stderr}"
    );
}

/// What the mask holds in a project does not depend on the `~/.gitconfig` of whoever runs the
/// suite: the fixture holds the host's git to no global configuration.
///
/// A home whose `.gitconfig` points `core.hooksPath` at a directory of the project makes the
/// host's git name that directory, and sbx holds it read-only: the run that lets git read that
/// home shows it. The fixture's own run over the same home leaves the directory open.
#[test]
fn test_fs_reads_no_global_git_configuration_from_the_runners_home() {
    let p = Project::new("tfs");
    let root = p.proj.path();
    let home = p.scratch().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let git = common::git()
        .args(["init", "-q"])
        .current_dir(root)
        .env("HOME", &home)
        .output();
    if !git.is_ok_and(|o| o.status.success()) {
        skip_incapable!("git is not installed on this host");
        return;
    }
    // Relative, so it names `myhooks` at the top of the work tree whatever bytes the root holds.
    std::fs::write(home.join(".gitconfig"), "[core]\n\thooksPath = myhooks\n").unwrap();
    std::fs::create_dir_all(root.join("myhooks")).unwrap();
    let hook = root.join("myhooks/pre-commit");

    let verdict = |reads_home: bool| {
        let mut cmd = p.cmd(&["test", "fs"]);
        cmd.arg(&hook).env("HOME", &home);
        if reads_home {
            cmd.env_remove("GIT_CONFIG_GLOBAL");
        }
        let out = cmd.output().expect("spawn sbx");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let word = stdout
            .lines()
            .nth(1)
            .and_then(|l| l.split_whitespace().next())
            .map(str::to_owned);
        (word, stdout)
    };
    let (word, stdout) = verdict(true);
    assert_eq!(
        word.as_deref(),
        Some("READ-ONLY"),
        "a git that reads the home names the directory:\n{stdout}"
    );
    let (word, stdout) = verdict(false);
    assert_eq!(
        word.as_deref(),
        Some("OPEN"),
        "the fixture's run reads no `.gitconfig` from the home:\n{stdout}"
    );
}

/// A fixture builds its repository with the host's git, which reads the configuration of whoever
/// runs the suite unless it is held: a `commit.gpgSign` there fails every commit a fixture makes,
/// `--no-verify` or not. `common::git` holds it, so a commit succeeds under a home that signs.
#[test]
fn a_fixture_commits_under_a_home_that_signs_every_commit() {
    let (repo, home) = (TmpDir::new("f"), TmpDir::new("f"));
    std::fs::write(
        home.path().join(".gitconfig"),
        "[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = false\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        common::git()
            .args(args)
            .current_dir(repo.path())
            .env("HOME", home.path())
            .output()
    };
    let Ok(init) = git(&["init", "-q"]) else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(init.status.success(), "{init:?}");
    let commit = git(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "commit",
        "-q",
        "--no-verify",
        "--allow-empty",
        "-m",
        "i",
    ])
    .unwrap();
    assert!(commit.status.success(), "{commit:?}");
}

/// A git hook exports `GIT_DIR` to what it runs, so a suite started from one hands it to every
/// fixture, and a fixture's `git init` and `git config` then write to the repository it names. The
/// pin removes it: the fixture's repository is made where the fixture is, and the other one keeps
/// its configuration.
#[test]
fn a_fixture_leaves_alone_the_repository_an_inherited_git_dir_names() {
    let (other, fixture) = (TmpDir::new("f"), TmpDir::new("f"));
    let made = common::git()
        .args(["init", "-q"])
        .current_dir(other.path())
        .output();
    let Ok(made) = made else {
        skip_incapable!("git is not installed on this host");
        return;
    };
    assert!(made.status.success(), "{made:?}");
    let other_git = other.path().join(".git");
    let before = std::fs::read(other_git.join("config")).unwrap();
    for args in [&["init", "-q"][..], &["config", "core.hooksPath", "hooks"]] {
        let mut cmd = Command::new("git");
        cmd.env("GIT_DIR", &other_git);
        common::pin_host_git_over(
            &mut cmd,
            [("GIT_DIR".into(), other_git.clone().into_os_string())],
        );
        let out = cmd.args(args).current_dir(fixture.path()).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    assert_eq!(
        std::fs::read(other_git.join("config")).unwrap(),
        before,
        "the repository `GIT_DIR` names was written"
    );
    assert!(
        fixture.path().join(".git/config").exists(),
        "the fixture's repository was not made where the fixture is"
    );
}

/// A path the **project** chose reaches this terminal through the verdict, and it must arrive as
/// text rather than as instructions.
///
/// `sbx test fs` resolves its argument through the project's own symlinks, so the name it prints
/// back can be one a file in the tree spells: a repository holding `a<ESC>[31mevil.key` and a
/// symlink to it puts that escape sequence on the screen at the moment the user is reading what
/// sbx would close. The launch already filters the warnings it prints for this reason; the whole
/// verb has to, which is why this asserts on both streams rather than on one line.
#[test]
fn test_fs_prints_no_escape_a_project_path_carried_into_it() {
    let p = masked_project();
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "trust the fixture"
    );

    // The project spells the names; the caller says only `link.key` and `deep`, so an escape can
    // only enter through the resolution, never through the argument. The entries themselves are
    // globs, because an `[fs]` entry carrying a control byte is refused when the config loads.
    let root = p.proj.path();
    let evil = root.join("a\u{1b}[31mevil.key");
    std::fs::write(&evil, b"K").unwrap();
    std::os::unix::fs::symlink(&evil, root.join("link.key")).unwrap();
    // And the other shape: a name covered by a denied *directory*, which the verdict names too.
    let hidden = root.join("b\u{1b}[31mevil");
    std::fs::create_dir(&hidden).unwrap();
    std::fs::write(hidden.join("inside"), b"K").unwrap();
    std::os::unix::fs::symlink(hidden.join("inside"), root.join("deep")).unwrap();
    p.write_project("[fs]\ndeny = [\"*.key\", \"*evil\"]\n");
    assert!(
        p.run(&["trust", "--yes"]).status.success(),
        "re-trust after the write"
    );

    for arg in ["link.key", "deep"] {
        let out = p.run(&["test", "fs", arg]);
        let body = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            body.contains("DENIED"),
            "{arg}: the verdict is still answered: {body}"
        );
        assert!(
            !body.contains('\u{1b}'),
            "{arg}: an escape the project chose reached the terminal: {body:?}"
        );
    }
}

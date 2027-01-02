//! Integration tests for the network-namespace holder (`__netns-holder`) and for its probe
//! (`__net-probe`).
//!
//! Under a filtering network posture the cage runs in an empty network namespace, and the holder
//! adds a black-hole `dummy0` interface so a graphical agent reads as online — configured over
//! direct `NETLINK_ROUTE` (no host `ip` binary). This exercises the socket→kernel path the unit
//! tests cannot: they check only the byte layout of the messages, never that the kernel accepts
//! them and produces the expected namespace state.

#[macro_use]
mod common;

use common::fixture::TmpDir;
use std::ffi::OsString;
use std::process::Command;

/// The holder's argument list for `cmd`, run in a bwrap that creates the namespaces a launch's cage
/// gets — a user and a network namespace, and a fresh `/dev`, which is what has bwrap map root in
/// the user namespace the holder joins — over the host's read-only root, so `cmd` and the test's
/// files are found where they are.
fn holder_argv(bwrap: &std::path::Path, cmd: &[OsString]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![bwrap.into()];
    argv.extend(
        [
            "--unshare-user",
            "--unshare-net",
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--",
        ]
        .map(OsString::from),
    );
    argv.extend_from_slice(cmd);
    argv
}

/// Whether bwrap, run alone in the namespaces [`holder_argv`] asks for, runs `cmd` to success.
///
/// A holder run that never reached its command leaves that question. When bwrap cannot here, the
/// gap is this host's: a kernel or a policy that refuses an unprivileged user namespace, or a
/// command the host lacks. When it can, the holder is what failed — a usage error, an argument
/// list bwrap refuses, a crash — and the test fails rather than skips.
///
/// The question is asked with the test's own namespaces and command rather than by a generic probe
/// of user namespaces: the binary's own probe is out of an integration test's reach, and what is in
/// question is whether this cage, with this command, can run here.
fn bwrap_runs(bwrap: &std::path::Path, cmd: &[OsString]) -> bool {
    let argv = holder_argv(bwrap, cmd);
    Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Whether the holder said it could not join the cage's network namespace, `what` then being
/// skipped: a failed join still releases the cage, into bwrap's empty namespace, and the command
/// then runs and succeeds, so the message is what says so, whatever the status.
///
/// The one gap of a host's there is a `bwrap` that runs setuid, whose namespaces are not this
/// user's to join. Any other join refused is the holder's failure, and fails the test: read as a
/// gap, a holder that had stopped joining anything would skip every test here.
fn join_refused(what: &str, bwrap: &std::path::Path, stderr: &str) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    if !stderr.contains("could not be joined") {
        return false;
    }
    let mode = std::fs::metadata(bwrap)
        .expect("the bwrap that ran")
        .permissions()
        .mode();
    assert!(
        mode & 0o4000 != 0 && stderr.contains("setuid"),
        "the holder could not join a namespace {} made for this user (mode {mode:o}): {stderr}",
        bwrap.display()
    );
    skip_incapable!(
        "skipping {what}: this host's bwrap is setuid, and its namespaces are not this user's to \
         join ({})",
        stderr.trim()
    );
    true
}

/// Whether `nft`, run in a user and a network namespace of its own, installs a ruleset that asks
/// the kernel for what the holder's redirect asks: a `nat` chain that redirects, and a `filter`
/// chain that reads conntrack's `dnat` status and rejects.
///
/// A kernel built without them, or one that will not load them for an unprivileged namespace,
/// refuses both rulesets, and that refusal is this host's gap. A kernel that installs this one and
/// refuses the holder's has been handed a ruleset that is wrong. Asked through `unshare -rn`, which
/// maps this user to root in the new user namespace, as the configurer holds `CAP_NET_ADMIN` in the
/// one that owns the cage's network namespace: a command bwrap starts with `--cap-add` is refused
/// by nft there.
fn nft_redirects(nft: &std::path::Path) -> bool {
    use std::io::Write as _;
    const PROBE: &str = "table ip probe {\n  \
        chain o { type nat hook output priority dstnat; policy accept; \
        udp dport 53 redirect to :5353; }\n  \
        chain f { type filter hook output priority filter; policy accept; \
        ct status dnat accept; reject with icmp type net-unreachable; }\n}\n";
    let Ok(mut child) = Command::new("unshare")
        .arg("-rn")
        .arg(nft)
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(PROBE.as_bytes()).is_ok());
    child.wait().is_ok_and(|status| written && status.success())
}

/// The holder's output for `cmd`, a run of `__netns-holder`, read within a bound.
///
/// A holder that lets bwrap die before bwrap has signalled its child — of `SIGPIPE`, on a report
/// nobody reads — leaves that child waiting on bwrap for good, holding the two streams it
/// inherited, and `output` would wait for it until the job timed out. Here the wait for the streams
/// ends a few seconds after the holder does ([`common::procs::output_within`]), so the run reads as
/// one that never reached its command, and a holder still running past the bound fails the test.
fn holder_output(cmd: &mut Command) -> std::process::Output {
    common::procs::output_within(cmd, std::time::Duration::from_secs(60))
        .unwrap_or_else(|| panic!("the holder did not end within 60 s: {cmd:?}"))
}

/// What a command printed is kept when something it started still holds its two streams: it is the
/// diagnosis of a run that went wrong, and the wait for the streams ends without them.
#[test]
fn what_a_command_printed_is_kept_while_a_program_it_started_holds_its_streams() {
    let _sweep = common::procs::FingerprintCleanup(vec!["300.627"]);
    let script = "echo said; echo heard >&2; sleep 300.627 & exit 3";
    let out = holder_output(Command::new("sh").args(["-c", script]));
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert_eq!(
        (&*out.stdout, &*out.stderr),
        (&b"said\n"[..], &b"heard\n"[..]),
        "{out:?}"
    );
}

/// Run the holder with a shell checker that dumps the two per-netns proc files, returning `[dev,
/// route, route6]` — the contents of `/proc/net/dev`, `/proc/net/route` and `/proc/net/ipv6_route`
/// as seen *inside* the configured namespace. `None` means skip, and every one is recorded as one:
/// no bwrap on PATH, a cage bwrap itself cannot create on this host ([`bwrap_runs`]), or a
/// namespace a setuid bwrap keeps from the configurer ([`join_refused`]). Those are environment
/// gaps. A holder that did not run a command bwrap runs here fails the test, and so does a command
/// that ran and then failed, or whose output lacks the route table: the marker it prints first says
/// it ran.
fn holder_dump() -> Option<[String; 3]> {
    let Some(bwrap) = common::bwrap_on_path() else {
        skip_incapable!("skipping netns holder e2e: no bwrap on PATH to create the namespace");
        return None;
    };
    let cmd = [
        "/bin/sh",
        "-c",
        "echo ---DEV---; cat /proc/net/dev; echo ---ROUTE---; cat /proc/net/route; \
         echo ---ROUTE6---; cat /proc/net/ipv6_route 2>/dev/null || :",
    ]
    .map(OsString::from);
    let out = holder_output(
        Command::new(env!("CARGO_BIN_EXE_sbx"))
            // The separator the production wrapper always emits (`holder_wrap`), tap or no tap: it
            // is what makes the command unambiguous to parse. Without it the holder exits on a
            // usage error, which fails this helper.
            .args(["__netns-holder", "--"])
            .args(holder_argv(&bwrap, &cmd)),
    );

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if join_refused("netns holder e2e", &bwrap, &stderr) {
        return None;
    }
    let Some((_, ran)) = stdout.split_once("---DEV---\n") else {
        assert!(
            !bwrap_runs(&bwrap, &cmd),
            "bwrap runs the command on this host, yet the holder did not ({}): {stdout}{stderr}",
            out.status
        );
        skip_incapable!(
            "skipping netns holder e2e: bwrap cannot cage the command on this host ({})",
            stderr.trim()
        );
        return None;
    };
    assert!(
        out.status.success(),
        "the command ran and failed ({}): {stdout}{stderr}",
        out.status
    );
    let (dev, routes) = ran
        .split_once("---ROUTE---")
        .unwrap_or_else(|| panic!("the command's output has no route table: {stdout}{stderr}"));
    let (route, route6) = routes
        .split_once("---ROUTE6---")
        .unwrap_or_else(|| panic!("the command's output has no IPv6 table: {stdout}{stderr}"));
    Some([dev, route, route6].map(str::to_string))
}

/// Whether this kernel has the `dummy` driver once the holder has asked it for a `dummy` link:
/// loaded (`/sys/module/dummy`), or built in (`modules.builtin` lists it). The holder reports no
/// failure of its own there, so a cage without `dummy0` is a host gap only when this is false: a
/// kernel without the driver, or one that did not load it. With the driver, it is the holder's.
fn kernel_has_dummy() -> bool {
    if std::path::Path::new("/sys/module/dummy").exists() {
        return true;
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    std::fs::read_to_string(format!("/lib/modules/{}/modules.builtin", release.trim()))
        .is_ok_and(|list| list.lines().any(|l| l == "kernel/drivers/net/dummy.ko"))
}

/// `common::bwrap_on_path` and `common::nft_on_path` name the program a launch's search of `PATH`
/// would take: the first file this process may execute, in an absolute entry. One it may not
/// execute is no program that search takes, and a test that runs it itself waits on a program that
/// never started, as the stand-in below would, which `exec`s the bwrap it is given. An entry that
/// is not absolute names a directory relative to wherever the test runs, and that search reads
/// none.
#[test]
fn a_program_on_path_is_one_this_process_may_execute() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TmpDir::new("onpath");
    let (unrunnable, runnable, reached) = (
        dir.join("unrunnable"),
        dir.join("runnable"),
        dir.join("reached"),
    );
    for (entry, mode) in [(&unrunnable, 0o644), (&runnable, 0o755), (&reached, 0o755)] {
        std::fs::create_dir(entry).unwrap();
        let program = entry.join("tool");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let path = std::env::join_paths([&unrunnable, &runnable]).unwrap();
    assert_eq!(
        common::program_in("tool", &path),
        Some(runnable.join("tool")),
        "a file this process may not execute is passed over"
    );

    // `reached` named from the working directory: one `..` per level climbs to `/`, and the path
    // then descends from there. Its `tool` is executable, and the entry is still not read.
    let cwd = std::env::current_dir().expect("the working directory");
    let relative = std::iter::repeat_n(std::path::Path::new(".."), cwd.components().count())
        .collect::<std::path::PathBuf>()
        .join(
            reached
                .strip_prefix("/")
                .expect("a fixture path is absolute"),
        );
    assert!(relative.join("tool").is_file(), "{}", relative.display());
    let path = std::env::join_paths([&relative, &runnable]).unwrap();
    assert_eq!(
        common::program_in("tool", &path),
        Some(runnable.join("tool")),
        "an entry that is not absolute is not read"
    );
}

/// A stand-in for bwrap, written at `dir/slow-bwrap`, that makes the race of the test below
/// certain: it becomes `bwrap`, while a copy of it left behind writes bwrap's report to the holder
/// in the pieces bwrap writes it, with a pause after the first namespace id. It `exec`s `bwrap`
/// rather than starting it, so the process the report names is a child of the process the holder
/// started, as the holder checks it is. The copy ignores `SIGPIPE`, records in `dir/unread` each
/// piece it could not write, the pipe having no reader, and marks `dir/done` once it has written
/// the last one.
///
/// The copy holds the holder's output streams until it ends, so a test reading that output waits
/// for it. A `bwrap` that never writes a whole report — one that does not start, or that fails
/// before reporting — would keep it waiting for good, and the copy running long after the test, so
/// it gives up once the stand-in has run `give_up` seconds, and says so on the holder's error
/// stream. The pause after the first namespace id lasts `pause` seconds.
fn report_stand_in(
    dir: &TmpDir,
    bwrap: &std::path::Path,
    give_up: u32,
    pause: u32,
) -> std::path::PathBuf {
    let slow = dir.join("slow-bwrap");
    // Every path is a shell word (`common::sh`): the fixture root comes from the environment, and a
    // quote or a `$` in it would otherwise end a string early or run as code.
    let script = format!(
        r#"#!/bin/bash
[ "$1" = --info-fd ] && [ "$3" = --block-fd ] || exit 99
info=$2; block=$4; shift 4
(
trap '' PIPE
until grep -q '}}' {report} 2>/dev/null; do
    if (( SECONDS >= {give_up} )); then
        echo "slow-bwrap: no whole report from bwrap within {give_up} s" >&2
        exit 98
    fi
    sleep 0.01
done
whole=$(cat {report})
pid_part=${{whole%%,*}}
rest=${{whole#"$pid_part"}}
tail_ns=${{rest#,}}; first_ns=",${{tail_ns%%,*}}"
printf '%s' "$pid_part" >&"$info" || echo first >>{unread}
printf '%s' "$first_ns" >&"$info" || echo second >>{unread}
sleep {pause}
printf '%s\n' "${{rest#"$first_ns"}}" >&"$info" || echo rest >>{unread}
: >{done}
) &
exec {bwrap} --info-fd 9 --block-fd "$block" "$@" 9>{report} {{info}}>&-
"#,
        bwrap = common::sh(bwrap),
        report = common::sh(&dir.join("report")),
        unread = common::sh(&dir.join("unread")),
        done = common::sh(&dir.join("done")),
    );
    common::write_executable(&slow, &script);
    slow
}

/// The holder reads bwrap's `--info-fd` report to its end before it closes the pipe.
///
/// bwrap writes the report in several writes: the child's pid, each namespace id, the closing
/// brace. The pid is complete once the first namespace id follows it, and a holder that closed the
/// pipe there would leave bwrap's next write facing no reader. bwrap runs with `SIGPIPE` at its
/// default, so it would die of the signal and the cage with it, before running anything — on a
/// loaded host only, where the holder wins that race. The stand-in [`report_stand_in`] makes the
/// race certain, and a piece its copy records as unread is the write that would kill bwrap: the
/// failure.
#[test]
fn the_holder_waits_for_the_whole_bwrap_report() {
    let Some(bwrap) = common::bwrap_on_path() else {
        skip_incapable!("skipping the bwrap report race: no bwrap on PATH");
        return;
    };
    let dir = TmpDir::new("netns-report");
    let unread = dir.join("unread");
    // bwrap reports within moments of starting; the bound only keeps a bwrap that never does from
    // holding the test.
    let slow = report_stand_in(&dir, &bwrap, 30, 1);
    let cmd = ["/bin/sh", "-c", "echo ran"].map(OsString::from);
    let mut argv = holder_argv(&bwrap, &cmd);
    argv[0] = slow.into();
    let out = holder_output(
        Command::new(env!("CARGO_BIN_EXE_sbx"))
            .args(["__netns-holder", "--"])
            .args(argv),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    if join_refused("the bwrap report race", &bwrap, &stderr) {
        return;
    }
    assert!(
        out.status.success(),
        "bwrap must outlive the end of its own report, not die of SIGPIPE ({}): {stderr}",
        out.status
    );
    assert_eq!(
        std::fs::read_to_string(&unread).unwrap_or_default(),
        "",
        "the holder closed the report before its end, so these pieces met no reader"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ran",
        "{stderr}"
    );
}

/// The stand-in gives up on a `bwrap` that never reports, and the holder's output then ends: such
/// a `bwrap` fails the race test rather than holding it, and leaves no copy of the stand-in
/// running. The `bwrap` here is a file this process may not execute, so the stand-in's `exec`
/// fails at once and the holder ends with it; only the copy is left to wait.
#[test]
fn the_report_stand_in_gives_up_on_a_bwrap_that_never_starts() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TmpDir::new("netns-giveup");
    let unrunnable = dir.join("bwrap");
    std::fs::write(&unrunnable, "#!/bin/sh\n").expect("write the bwrap");
    std::fs::set_permissions(&unrunnable, std::fs::Permissions::from_mode(0o644))
        .expect("make the bwrap unrunnable");
    let mut argv = holder_argv(&unrunnable, &[OsString::from("/bin/true")]);
    argv[0] = report_stand_in(&dir, &unrunnable, 1, 1).into();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbx"));
    cmd.args(["__netns-holder", "--"]).args(argv);
    // The race test reads the holder's output with `output`, which waits for every holder of the
    // two streams, the copy among them: that wait is the one bounded here.
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(cmd.output());
    });
    let out = received
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the stand-in's copy still holds the holder's output: it waits for a report")
        .expect("spawn sbx __netns-holder");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a bwrap that never started is a failure: {stderr}"
    );
    assert!(
        stderr.contains("slow-bwrap: no whole report from bwrap within 1 s"),
        "the stand-in says why it gave up: {stderr}"
    );
}

#[test]
fn the_holder_configures_a_black_hole_dummy_via_rtnetlink() {
    let Some([dev, route, route6]) = holder_dump() else {
        return;
    };

    // `/proc/net/dev` is per-netns, so seeing `dummy0` proves the `RTM_NEWLINK` create landed in the
    // fresh namespace. Production treats a kernel without the `dummy` driver as acceptable
    // loopback-only degradation, so that one skips. A kernel that has it fails here instead: the
    // holder says nothing when a create fails, and a regression in the netlink path would otherwise
    // read as the missing driver.
    let dummy0_present = dev
        .lines()
        .any(|l| l.split(':').next().is_some_and(|n| n.trim() == "dummy0"));
    if !dummy0_present {
        assert!(
            !kernel_has_dummy(),
            "this kernel has the dummy driver, yet the holder left no dummy0 in the namespace:\n{dev}"
        );
        skip_incapable!(
            "skipping netns holder e2e: dummy0 absent, with no dummy driver loaded, even after the \
             holder asked, and none built in"
        );
        return;
    }

    // The security invariant the black hole must preserve: `dummy0` has its connected route and there
    // is NO default route, so a cage connect to any real host still finds no route and fails closed.
    // `/proc/net/route` columns are `Iface Destination Gateway …`; a default route's Destination
    // field is `00000000`.
    let rows: Vec<&str> = route
        .lines()
        .skip(1) // the column header
        .filter(|l| !l.trim().is_empty())
        .collect();
    let dummy0_route = rows
        .iter()
        .any(|l| l.split_whitespace().next() == Some("dummy0"));
    let default_route = rows
        .iter()
        .any(|l| l.split_whitespace().nth(1) == Some("00000000"));

    assert!(
        dummy0_route,
        "dummy0's connected route is missing — the address was not assigned:\n{route}"
    );
    assert!(
        !default_route,
        "a default route exists — the dummy must never open an egress path:\n{route}"
    );
    // The same of IPv6, whose table has no header and names the interface last. A namespace has a
    // default entry of its own there, on `lo`, which refuses what reaches it.
    let default_route6 = route6.lines().any(|l| {
        let fields: Vec<&str> = l.split_whitespace().collect();
        fields.starts_with(&["00000000000000000000000000000000", "00"])
            && fields.last() != Some(&"lo")
    });
    assert!(!default_route6, "an IPv6 default route exists:\n{route6}");

    // Nothing else is there, but for the tunnel devices a kernel puts in every namespace once their
    // driver is loaded: they are down and carry no address.
    const OF_THE_KERNEL: [&str; 9] = [
        "tunl0", "sit0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6tnl0", "ip6gre0", "ip6_vti0",
    ];
    let others: Vec<&str> = dev
        .lines()
        .filter_map(|l| Some(l.split_once(':')?.0.trim()))
        .filter(|name| !["lo", "dummy0"].contains(name) && !OF_THE_KERNEL.contains(name))
        .collect();
    assert!(others.is_empty(), "{others:?} are in the namespace:\n{dev}");
}

/// How many seccomp filters the calling thread runs under, its status's `Seccomp_filters`. A process
/// it starts inherits them, under whatever it adds: a test run under a service manager's filter, or
/// inside a cage, starts from more than none.
fn own_seccomp_filters() -> u32 {
    std::fs::read_to_string("/proc/thread-self/status")
        .expect("this thread's status")
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp_filters:"))
        .and_then(|count| count.trim().parse().ok())
        .expect("a `Seccomp_filters` count in this thread's status")
}

/// A query to the cage's resolver is answered through the capture tap, over UDP, and the name
/// reaches the report channel the holder handed the tap.
///
/// The cage's resolver is off loopback (`nettap::CAGE_RESOLVER`), so a query leaves with `dummy0`'s
/// address as its source, the `nat` chain bends it to the tap, and the tap answers at that address.
/// A refusal chain that let through only what leaves for loopback, DNS or TCP would reject that
/// answer, and every client resolving over UDP would wait out its timeout. The query is written by
/// hand rather than asked of `getent`, which would ask the host's resolver: that one is on
/// loopback, and its answer never meets the refusal.
///
/// The report is sent from a thread of the tap's own after the answer, and the tap ends with the
/// command, so the command waits for the report to land before it exits. It travels down the end
/// of the report channel the holder was handed on a descriptor, as a launch hands it, and the
/// holder adopts that end close-on-exec: the command, which stands where the cage's bwrap stands
/// in a launch, holds no descriptor onto it.
///
/// The tap parses what the cage writes, so it runs caged: the command reads, from outside, what
/// each of the tap's threads holds and which mounts the tap sees. Every thread is under its filter
/// with no new privileges and no capability, and the tap's mounts hold the egress socket its cage
/// binds, which the holder's do not. The mounts are read from `mountinfo`, which any process may
/// read, rather than compared through the namespace link, which takes a ptrace read access the
/// command does not have on every host.
///
/// A tap that did not start or did not come up fails this test rather than skipping it, and so does
/// a configurer that bwrap left without a report. The environment gaps the capture has say so in
/// their own words, and still skip: a namespace a setuid bwrap keeps from the configurer
/// ([`join_refused`]), a kernel that refuses what the redirect rules ask of it ([`nft_redirects`]),
/// and one without the `dummy` driver, which leaves no route. So does a cage bwrap itself cannot
/// create on this host ([`bwrap_runs`]); a holder that did not run a command bwrap runs here is
/// this test's failure. So is a command that ran and then failed — the line it prints first says it
/// ran — and no route on a kernel that has the driver.
#[test]
fn the_tap_answers_a_query_to_the_cages_resolver_over_udp() {
    // Any python on `PATH` will do: the cage binds the whole root read-only.
    let Some(python) = common::python3_on_path() else {
        skip_incapable!("skipping tap DNS e2e: no python3 on PATH to ask the query");
        return;
    };
    let Some(nft) = common::nft_on_path() else {
        skip_incapable!("skipping tap DNS e2e: no nft on PATH to install the redirect");
        return;
    };
    let Some(bwrap) = common::bwrap_on_path() else {
        skip_incapable!("skipping tap DNS e2e: no bwrap on PATH to cage the tap");
        return;
    };
    // The egress socket a captured connection would be handed to. A query is answered by the tap
    // alone, but the socket is real so the tap starts as a launch starts it.
    let dir = TmpDir::new("tapdns");
    let egress = dir.join("egress.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&egress).expect("bind egress socket");
    // The report channel, as a launch makes it: the holder inherits the tap's end, and the first
    // report the far end reads is written to `reported`, which the command waits for.
    let (tap_end, far) = std::os::unix::net::UnixDatagram::pair().expect("a report channel");
    let tap_fd = std::os::fd::AsRawFd::as_raw_fd(&tap_end);
    // SAFETY: `fstat` fills the zeroed `stat` on the stack for the open end.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(tap_fd, &mut st) }, 0);
    let tap_socket = format!("socket:[{}]", st.st_ino);
    let reported = dir.join("reported");
    // The reader is woken through a second handle once the run is over: the tap's end closing does
    // not end a receive on a datagram pair, so a report that never came would hold it for good.
    // Shutting the far end's reading side does, with nothing read.
    let waker = far.try_clone().expect("a second handle on the far end");
    let reader = {
        let reported = reported.clone();
        std::thread::spawn(move || {
            let mut datagram = [0u8; 512];
            if let Ok(n @ 1..) = far.recv(&mut datagram) {
                let line = String::from_utf8_lossy(&datagram[..n]);
                // Written whole under another name, then renamed: the command reads the file as
                // soon as its name appears, and one created but not yet written reads as empty.
                let staged = reported.with_extension("part");
                if std::fs::write(&staged, line.trim()).is_ok() {
                    let _ = std::fs::rename(&staged, &reported);
                }
            }
        })
    };
    let query = r#"
import errno, os, socket, struct, sys, time
print("ran", flush=True)
q = struct.pack(">HHHHHH", 0x5b5b, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    s.sendto(q, ("198.19.255.254", 53))
    r = s.recv(512)
except OSError as e:
    print("error", e.errno, e)
else:
    count = struct.unpack(">H", r[6:8])[0]
    print("answer", count, socket.inet_ntoa(r[-4:]) if count else "-")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not os.path.exists(sys.argv[1]):
        time.sleep(0.05)
    if os.path.exists(sys.argv[1]):
        print("reported", open(sys.argv[1]).read())
# The tap, found among the descendants of this process's parent: the holder, become bwrap, whose
# configurer started it.
def children(pid):
    out = []
    for task in os.listdir(f"/proc/{pid}/task"):
        out += open(f"/proc/{pid}/task/{task}/children").read().split()
    return out
todo, tap = children(os.getppid()), None
while todo and tap is None:
    pid = todo.pop()
    # The tap itself, not the bwrap that cages it, whose own arguments name it too.
    if open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")[1:2] == [b"__net-tap"]:
        tap = pid
    else:
        todo += children(pid)
if tap is None:
    print("tap none")
else:
    for task in sorted(os.listdir(f"/proc/{tap}/task")):
        fields = dict(l.split(":\t", 1) for l in open(f"/proc/{tap}/task/{task}/status").read().splitlines() if ":\t" in l)
        print("thread", fields["NoNewPrivs"], fields["Seccomp_filters"], fields["CapEff"])
    # The mount points each process sees, relative to its own root: the tap's cage binds the egress
    # socket at `/egress.sock`, and the holder, become bwrap, sees the host's mounts.
    def mounts(pid):
        return [line.split()[4] for line in open(f"/proc/{pid}/mountinfo")]
    own = "/egress.sock" in mounts(tap) and "/egress.sock" not in mounts(os.getppid())
    print("tap mount", "own" if own else "shared")
held = False
for fd in os.listdir("/proc/self/fd"):
    try:
        held = held or os.readlink(f"/proc/self/fd/{fd}") == sys.argv[2]
    except OSError:
        pass
print("report fd", "held" if held else "closed")
# A service of this command's own, on every address, reached at the one `dummy0` carries.
with socket.create_server(("0.0.0.0", 0)) as served:
    try:
        # Accepted by this server, since a captured connection is accepted too, by the tap.
        served.settimeout(3)
        with socket.create_connection(("10.11.12.13", served.getsockname()[1]), 3):
            served.accept()[0].close()
        print("own tcp reached")
    except OSError as e:
        print("own tcp", e)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as served:
    served.bind(("0.0.0.0", 0))
    served.settimeout(3)
    try:
        s.sendto(b"x", ("10.11.12.13", served.getsockname()[1]))
        served.recv(8)
        print("own udp reached")
    except OSError as e:
        print("own udp", e)
# What the tap does not carry, and what no route leads to.
def sends(family, kind, to):
    try:
        with socket.socket(family, kind) as out:
            out.settimeout(3)
            out.connect(to)
            out.send(b"x")
            out.recv(8)
            return "answered"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))
print("other udp", sends(socket.AF_INET, socket.SOCK_DGRAM, ("192.0.2.1", 443)))
print("resolver udp", sends(socket.AF_INET, socket.SOCK_DGRAM, ("198.19.255.254", 5353)))
print("ipv6 tcp", sends(socket.AF_INET6, socket.SOCK_STREAM, ("2001:db8::1", 443)))
print("ipv6 udp", sends(socket.AF_INET6, socket.SOCK_DGRAM, ("2001:db8::1", 53)))
if tap is not None:
    os.kill(int(tap), 9)
    time.sleep(4)
"#;
    let mut holder = Command::new(env!("CARGO_BIN_EXE_sbx"));
    holder
        .args(["__netns-holder", "--tap"])
        .arg(&egress)
        .arg("--bwrap")
        .arg(&bwrap)
        .arg("--nft")
        .arg(&nft)
        .arg("--report-fd")
        .arg(tap_fd.to_string())
        .arg("--")
        .args(holder_argv(
            &bwrap,
            &[
                python.as_os_str().into(),
                "-c".into(),
                query.into(),
                reported.clone().into(),
                tap_socket.clone().into(),
            ],
        ));
    // SAFETY: `fcntl` is async-signal-safe and allocates nothing. It clears the close-on-exec flag
    // of the tap's end in the child alone, so the holder inherits it while this process keeps the
    // flag: the other tests of this binary start commands of their own at the same time, and none
    // of them may inherit the end.
    unsafe {
        use std::os::unix::process::CommandExt as _;
        holder.pre_exec(move || match libc::fcntl(tap_fd, libc::F_SETFD, 0) {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let out = holder_output(&mut holder);
    // SAFETY: `F_GETFD` reads the descriptor flags of this process's own open end.
    let flags = unsafe { libc::fcntl(tap_fd, libc::F_GETFD) };
    assert!(
        flags >= 0 && flags & libc::FD_CLOEXEC != 0,
        "the tap's end stays close-on-exec here, where another test's command could inherit it"
    );
    drop(tap_end);
    let _ = waker.shutdown(std::net::Shutdown::Read);
    reader.join().expect("the report reader");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for own in [
        "cannot start the capture tap",
        "the capture tap did not come up",
        "bwrap did not report its sandbox",
    ] {
        assert!(
            !stderr.contains(own),
            "the capture tap must stand up: {stderr}"
        );
    }
    // The two gaps of this host's that the capture names in its warning. A route that could not be
    // installed is read below, from the query it leaves without one.
    if stderr.contains("nft refused the redirect rules") {
        assert!(
            !nft_redirects(&nft),
            "nft installs a redirect in a namespace of its own on this host, yet refused the \
             holder's rules: {stderr}"
        );
        skip_incapable!(
            "skipping tap DNS e2e: this kernel refuses the redirect ({})",
            stderr.trim()
        );
        return;
    }
    if join_refused("tap DNS e2e", &bwrap, &stderr) {
        return;
    }
    let lines: Vec<&str> = stdout.lines().collect();
    let Some(ran) = lines.iter().position(|l| *l == "ran") else {
        assert!(
            !bwrap_runs(&bwrap, &[python.into(), "-c".into(), "pass".into()]),
            "bwrap runs python on this host, yet the holder did not run the command ({}): \
             {stdout}{stderr}",
            out.status
        );
        skip_incapable!(
            "skipping tap DNS e2e: bwrap cannot cage the command on this host ({})",
            stderr.trim()
        );
        return;
    };
    assert!(
        out.status.success(),
        "the command ran and failed ({}): {stdout}{stderr}",
        out.status
    );
    let reply = lines.get(ran + 1).copied().unwrap_or_default();
    if reply.starts_with(&format!("error {} ", libc::ENETUNREACH)) {
        assert!(
            !kernel_has_dummy(),
            "this kernel has the dummy driver, yet the cage has no route to the resolver: \
             {stdout}{stderr}"
        );
        skip_incapable!(
            "skipping tap DNS e2e: no route to the resolver, with no dummy driver loaded, even \
             after the holder asked, and none built in"
        );
        return;
    }
    // One address, out of the tap's own range (`198.18.0.0/15`).
    let answered = match reply.split_whitespace().collect::<Vec<_>>().as_slice() {
        ["answer", "1", addr] => addr.starts_with("198.18.") || addr.starts_with("198.19."),
        _ => false,
    };
    assert!(
        answered,
        "the tap's answer did not come back: {stdout}{stderr}"
    );
    assert!(
        stdout.lines().any(|l| l == "reported RESOLVED example.com"),
        "the name must reach the report channel: {stdout}{stderr}"
    );
    assert!(
        stdout.lines().any(|l| l == "report fd closed"),
        "the holder must keep the report channel's end from the command it becomes: {stdout}"
    );
    let threads: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("thread "))
        .collect();
    assert!(
        !threads.is_empty(),
        "the tap was not found: {stdout}{stderr}"
    );
    // Five filters on top of those this thread runs under, which every process it starts inherits:
    // the three every cage gets from its bwrap, and the tap's own two (the program that answers
    // `clone3`, then its list). Without its own, a tap would show the cage's three alone.
    let expected = format!("1 {} 0000000000000000", own_seccomp_filters() + 5);
    for thread in &threads {
        assert_eq!(
            *thread, expected,
            "every thread of the tap: no new privileges, its own filters, no capability: {stdout}"
        );
    }
    assert!(
        stdout.lines().any(|l| l == "tap mount own"),
        "the tap must see its cage's mounts, not the holder's: {stdout}"
    );
    for own in ["own tcp reached", "own udp reached"] {
        assert!(
            stdout.lines().any(|l| l == own),
            "a service of the cage's answers at the cage's own address: {stdout}"
        );
    }
    // Refused by the rules, at once: the route alone would hand the datagram to `dummy0`, which
    // drops it without a word and leaves its sender to wait out a timeout. The guide names the
    // error.
    for refused in ["other udp EPERM", "resolver udp EPERM"] {
        assert!(stdout.lines().any(|l| l == refused), "{refused}: {stdout}");
    }
    // The rules are of IPv4 alone: of the other, nothing leaves for want of a route, or of IPv6.
    for plane in ["ipv6 tcp ", "ipv6 udp "] {
        let told = stdout.lines().find_map(|l| l.strip_prefix(plane));
        assert!(
            told.is_some_and(|error| error.starts_with('E')),
            "{plane}is refused at once: {stdout}"
        );
    }
    assert!(
        stderr.contains("the capture tap ended while the session runs"),
        "a session that lost its tap is told so: {stderr}"
    );
}

/// A refused argument list is refused for its own cause, on the holder's stderr: a list that
/// carries its `--` and names a descriptor the holder will not take is told about that descriptor,
/// never that its `--` is missing. Refused before anything runs, so no bwrap is needed.
#[test]
fn the_holder_names_the_argument_it_refused() {
    let out = holder_output(Command::new(env!("CARGO_BIN_EXE_sbx")).args([
        "__netns-holder",
        "--report-fd",
        "1",
        "--",
        "/nonexistent-by-construction/bwrap",
    ]));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(125),
        "a refusal that ran nothing: {stderr}"
    );
    assert!(
        stderr.contains("`--report-fd` 1 is one of the standard three")
            && !stderr.contains("no `--`"),
        "{stderr}"
    );
}

/// A configurer that gives up on bwrap's report still reads it to its end before it exits.
///
/// It gives up on a report that runs past its bound without naming a child, or that names none in
/// time, and releases the cage unconfigured. If its exit closed the report's only reading end
/// there, bwrap's next write would meet a pipe with no reader and bwrap would die of `SIGPIPE`
/// before tying its child's life to its own: the child would stay for good. The stand-in plays
/// bwrap without one: it writes past the bound, waits for the release, then writes two last pieces
/// a pause apart, and records each that met no reader. Only those two are asserted on, the long
/// write before them being cut short or not depending on when the configurer stopped reading it.
#[test]
fn a_configurer_that_gives_up_on_the_report_reads_it_to_its_end() {
    let dir = TmpDir::new("netns-report-end");
    let unread = dir.join("unread");
    let stand_in = dir.join("bwrap");
    let script = format!(
        r#"#!/bin/bash
[ "$1" = --info-fd ] && [ "$3" = --block-fd ] || exit 99
info=$2; block=$4
trap '' PIPE
head -c 70000 /dev/zero | tr '\0' x >&"$info" 2>/dev/null
read -r -n 1 -t 10 _ <&"$block" || echo release >>{unread}
exec {{block}}<&-
sleep 0.3
printf 'a' >&"$info" || echo first >>{unread}
sleep 0.3
printf '}}\n' >&"$info" || echo last >>{unread}
exec {{info}}>&-
echo ran
"#,
        unread = common::sh(&unread),
    );
    common::write_executable(&stand_in, &script);
    let out = holder_output(
        Command::new(env!("CARGO_BIN_EXE_sbx"))
            .args(["__netns-holder", "--"])
            .arg(&stand_in),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("did not report its sandbox"),
        "the configurer gave up on the report: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(&unread).unwrap_or_default(),
        "",
        "the cage was not released, or a piece of the report met no reader: {stderr}"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ran",
        "{stderr}"
    );
}

/// A report whose end comes after the configurer stopped waiting for it is still read to its end.
///
/// The configurer waits ten seconds (`CHILD_PID_TIMEOUT`) for the end of bwrap's report before it
/// configures the namespace without it. It then releases the cage and has no tap to serve: if it
/// exited there, it would close the report's only reading end under a bwrap still writing. The
/// stand-in [`report_stand_in`] pauses fifteen seconds after the first namespace id, past that
/// wait, and the command, once released, waits for the copy to have written the last piece, so the
/// bwrap the configurer dies with is still running then, as the bwrap writing it would be. Fifteen
/// seconds is the floor this test costs; a piece the copy records as unread is the failure. So is a
/// command that finds the report already ended when it starts, and says `early`: the configurer
/// waited for that end, and nothing here came late.
#[test]
fn a_report_that_ends_after_the_configurer_stopped_waiting_is_still_read_to_its_end() {
    let Some(bwrap) = common::bwrap_on_path() else {
        skip_incapable!("skipping the late end of a bwrap report: no bwrap on PATH");
        return;
    };
    let dir = TmpDir::new("netns-report-late");
    let unread = dir.join("unread");
    let slow = report_stand_in(&dir, &bwrap, 30, 15);
    // Bounded at thirty seconds, so a copy that never writes fails the run rather than holding it.
    let wait = format!(
        "[ ! -e {done} ] || echo early; \
         i=0; while [ ! -e {done} ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; echo ran",
        done = common::sh(&dir.join("done"))
    );
    let cmd = [
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(wait),
    ];
    let mut argv = holder_argv(&bwrap, &cmd);
    argv[0] = slow.into();
    let out = holder_output(
        Command::new(env!("CARGO_BIN_EXE_sbx"))
            .args(["__netns-holder", "--"])
            .args(argv),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    if join_refused("the late end of a bwrap report", &bwrap, &stderr) {
        return;
    }
    assert_eq!(
        std::fs::read_to_string(&unread).unwrap_or_default(),
        "",
        "the configurer closed the report before its end, so these pieces met no reader: {stderr}"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ran",
        "{stderr}"
    );
}

/// Run `__net-probe` against a bwrap stand-in whose `body` follows the check of its first
/// arguments, with `info` naming its report's descriptor. `None` when the probe did not end within
/// twenty-five seconds: ten for bwrap's report (`CHILD_PID_TIMEOUT`), and a margin.
///
/// Run again when the stand-in could not be executed for being written a moment before
/// (`ETXTBSY`, a descriptor a parallel fork still held): the stand-in then started nothing.
fn probe_stand_in(tag: &str, body: &str) -> Option<std::process::Output> {
    let dir = TmpDir::new(tag);
    let stand_in = dir.join("bwrap");
    let script = format!(
        "#!/bin/bash\n\
         [ \"$1\" = --info-fd ] && [ \"$3\" = --block-fd ] || exit 99\n\
         info=$2\n\
         {body}\n"
    );
    std::fs::write(&stand_in, script).expect("write the stand-in");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755))
            .expect("make the stand-in executable");
    }
    for _ in 0..5 {
        let out = common::procs::output_within(
            Command::new(env!("CARGO_BIN_EXE_sbx"))
                .arg("__net-probe")
                .arg(&stand_in),
            std::time::Duration::from_secs(25),
        );
        let busy = out.as_ref().is_some_and(|out| {
            String::from_utf8_lossy(&out.stderr).contains(&format!("os error {}", libc::ETXTBSY))
        });
        if !busy {
            return out;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the stand-in stayed busy to execute (ETXTBSY)");
}

/// A probe whose bwrap never reports answers within its bound, with bwrap's words, and leaves
/// nothing behind.
///
/// bwrap's child waits for bwrap to finish its report before it ties its life to bwrap's: a bwrap
/// killed before that leaves the child waiting for good, with bwrap's standard error open, and a
/// probe that read that error to its end would never answer, and would leave the child running. The
/// stand-in starts a child that keeps its standard error and never reads the block pipe, says why
/// on its own, and never reports; every process it starts runs `sleep 300.361`, the fingerprint
/// found after the probe and killed when the test ends.
#[test]
fn a_probe_whose_bwrap_never_reports_ends_what_bwrap_started() {
    let _cleanup = common::procs::FingerprintCleanup(vec!["300.361"]);
    let out = probe_stand_in(
        "netns-probe-stalled",
        r#"( eval "exec $info>&-"; exec sleep 300.361 ) &
echo "stand-in bwrap: stalled before its report" >&2
exec sleep 300.361"#,
    )
    .expect("the probe answered within its bound");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("stalled before its report"),
        "bwrap's words are the probe's answer: {stderr}"
    );
    assert!(
        !common::procs::any_sleeping_for("300.361"),
        "what bwrap started outlived the probe: {stderr}"
    );
}

/// A probe whose bwrap ends before it reports, leaving the child it started, answers at once, with
/// bwrap's words, and leaves nothing behind: the child comes back to the probe, which ends it, and
/// every process the stand-in starts runs `sleep 300.362`.
#[test]
fn a_probe_whose_bwrap_ends_before_its_report_ends_the_child_it_left() {
    let _cleanup = common::procs::FingerprintCleanup(vec!["300.362"]);
    let out = probe_stand_in(
        "netns-probe-ended",
        r#"( eval "exec $info>&-"; exec sleep 300.362 ) &
echo "stand-in bwrap: ended before its report" >&2
exit 1"#,
    )
    .expect("the probe answered within its bound");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("ended before its report"),
        "bwrap's words are the probe's answer: {stderr}"
    );
    assert!(
        !common::procs::any_sleeping_for("300.362"),
        "the child bwrap left outlived the probe: {stderr}"
    );
}

/// A probe whose join is refused before bwrap released its child leaves nothing behind.
///
/// The stand-in names a child of its own, in no namespace of its own, so the join is refused, and
/// that child, like bwrap's before its release, has not tied its life to bwrap's: a probe that
/// killed bwrap and exited would leave it running. Every process the stand-in starts runs
/// `sleep 300.363`.
#[test]
fn a_probe_whose_join_is_refused_ends_the_child_bwrap_named() {
    let _cleanup = common::procs::FingerprintCleanup(vec!["300.363"]);
    let out = probe_stand_in(
        "netns-probe-refused",
        r#"( eval "exec $info>&-"; exec sleep 300.363 ) &
printf '{\n    "child-pid": %d,\n' "$!" >&"$info"
exec sleep 300.363"#,
    )
    .expect("the probe answered within its bound");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("could not be joined"),
        "the join was refused: {stderr}"
    );
    assert!(
        !common::procs::any_sleeping_for("300.363"),
        "the child bwrap named outlived the probe: {stderr}"
    );
}

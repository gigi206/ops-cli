use super::cagepath::*;
use super::notify::*;
use super::open_lens::*;
use super::open_serve::*;
use super::report::*;
use super::target::*;
use super::*;
use crate::sandbox::given::Held;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

use crate::proc_policy::ProcMode;
use crate::sandbox::locks::{locked, write_locked};
use crate::testutil::{TmpDir, sh_word, write_executable};

/// Hold `path`'s inode the way the lens holds a probe: an `O_PATH` descriptor, opened by the
/// syscall.
///
/// Not through `OpenOptions::custom_flags`, which masks its argument with `!O_ACCMODE` — a mask
/// that *contains* `O_PATH` on the musl target this crate ships as, so the flag is dropped and the
/// open becomes an ordinary read: on a socket it then fails outright, and on a regular file it
/// succeeds while handing back a descriptor of a different kind than the one under test. The guard
/// that names this shape crate-wide is `sandbox::forward`'s
/// `no_o_path_open_is_left_to_open_options_to_mask`.
fn o_path_probe(path: &std::path::Path) -> std::fs::File {
    let c =
        std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path with no NUL");
    // SAFETY: c is a live NUL-terminated path for the duration of the call.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(
        fd >= 0,
        "hold {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
    // SAFETY: fd is a fresh owned descriptor; the File takes sole ownership and closes it.
    unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) }
}

/// The supervisor left without a thread fails the start with an error naming it, and both the
/// handoff socket and the control socket beside it, already serving, are gone.
#[test]
fn a_supervisor_without_its_thread_fails_the_start_and_leaves_no_socket() {
    let data = TmpDir::new();
    // The control socket's server is the first one a start puts up.
    crate::sandbox::conncap::refuse_server(1);
    let started = start(
        data.path(),
        Path::new("/nonexistent/shim"),
        ProcPolicy::new(ProcMode::Enforce, &[], &[]),
        None,
        Arc::new(crate::sandbox::notify_sink::Notifier::disabled()),
        false,
        None,
    );
    let error = started
        .map(|_| ())
        .expect_err("the thread is refused")
        .to_string();
    assert!(
        error.starts_with("no thread to serve the exec policy: "),
        "{error}"
    );
    let left = crate::sandbox::conncap::sockets_under(data.path());
    assert!(left.is_empty(), "{left:?}");
}

/// The report of a task names what its supervisor refused however much it ran since. A session's
/// supervisor keeps no such list: its refusals are read in its log, and nothing reports them.
#[test]
fn the_supervisor_of_a_task_keeps_its_refusals_for_the_report() {
    let data = TmpDir::new();
    let shim = Path::new("/nonexistent/shim");
    let policy = || ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let quiet = || Arc::new(crate::sandbox::notify_sink::Notifier::disabled());
    let task = start_for_task(data.path(), shim, policy(), None, 1, quiet());
    let session = start(data.path(), shim, policy(), None, quiet(), false, None);
    for (started, kept) in [(task, 1), (session, 0)] {
        let (supervisor, _) = started.expect("a supervisor with its socket");
        supervisor.ring.push_verdict(7, "", "/bin/sh", "deny");
        for _ in 0..=crate::sandbox::proc_control::EXEC_RING_CAP {
            supervisor.ring.push_verdict(7, "", "/bin/cat", "allow");
        }
        assert_eq!(supervisor.refusals().named.len(), kept);
    }
}

#[test]
fn ioctl_codes_match_the_kernel_abi() {
    // Computed once against the struct sizes; pin the well-known x86_64/aarch64 values so a wrong
    // direction/size bit is caught here, not at runtime.
    // seccomp_notif = 80 bytes, seccomp_notif_resp = 24 bytes.
    assert_eq!(std::mem::size_of::<libc::seccomp_notif>(), 80);
    assert_eq!(std::mem::size_of::<libc::seccomp_notif_resp>(), 24);
    // _IOWR('!', 0, seccomp_notif) = 0xC0502100; _IOWR('!', 1, resp) = 0xC0182101;
    // _IOW('!', 2, u64) = 0x40082102.
    assert_eq!(notif_recv_code(), 0xC050_2100);
    assert_eq!(notif_send_code(), 0xC018_2101);
    assert_eq!(notif_id_valid_code(), 0x4008_2102);
}

/// The skip a test takes when the host does not carry a program its payload runs.
///
/// These tests are about the lens, not about coreutils: the payload is only a process that opens or
/// execs something, and it is spelled with absolute host paths so the decision has a name to hold.
/// A userland without them — a cage over a distro root, an image built from nothing — cannot stage
/// the payload at all, and that is a precondition the harness has no outcome for unless it is said
/// here. Enforced, so a host that is supposed to carry them proves it under `SBX_REQUIRE_CAPABLE`.
macro_rules! need_host_programs {
    ($($program:literal),+ $(,)?) => {
        $(
            if !std::path::Path::new($program).exists() {
                skip_incapable!(concat!(
                    "skipping: no `", $program, "` on this host to build the payload from"
                ));
                return;
            }
        )+
    };
}
pub(super) use need_host_programs;

/// Close a descriptor this test owns. A number that does not close was closed already or never
/// opened, which is a defect in the test and fails it.
fn close_owned(fd: libc::c_int) {
    // SAFETY: the caller owns `fd` and hands it over here, closed exactly once.
    let rc = unsafe { libc::close(fd) };
    assert_eq!(
        rc,
        0,
        "close descriptor {fd}: {}",
        std::io::Error::last_os_error()
    );
}

/// A child killed and reaped when it goes out of scope, so a test that panics while a cage is up
/// leaves no `sleep` behind.
///
/// Its whole process group goes, not the child alone: `bwrap` forks the shell rather than becoming
/// it, and a `sleep` outliving a killed `bwrap` holds the harness's output pipe for its thirty
/// seconds. Spawn the child as the leader of its own group ([`CommandExt::process_group`]) so the
/// group is the cage and nothing else.
///
/// [`CommandExt::process_group`]: std::os::unix::process::CommandExt::process_group
pub(super) struct Reaped(pub(super) std::process::Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Ok(pid) = libc::pid_t::try_from(self.0.id()) {
            // SAFETY: a signal to a process group this child leads; no memory is touched.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether `pid` has exited within a second: its `/proc` entry gone, or left as a zombie for
/// whoever reaps it now.
pub(super) fn gone_within_a_second(pid: u32) -> bool {
    for _ in 0..40 {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return true,
            // The state follows the `)` that closes the command name, which may hold one itself.
            Ok(stat)
                if stat
                    .rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z')) =>
            {
                return true;
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
    false
}

/// The pid a cage writes to `pid_file` once it is up.
///
/// `None` when the cage exits without writing it: the host could not stand the cage up, which is
/// the test's precondition failing and the caller's skip. A cage still running with nothing
/// written after five seconds is a failure of its own.
fn cage_pid(cage: &mut Reaped, pid_file: &std::path::Path) -> Option<u32> {
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(pid_file)
            && let Ok(n) = text.trim().parse::<u32>()
        {
            return Some(n);
        }
        if matches!(cage.0.try_wait(), Ok(Some(_))) {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("the cage is running and never reported its pid");
}

/// Run `payload` under a supervisor whose content lens carries `patterns`, draining every
/// notification until the payload exits, as [`run_answering`] does.
pub(super) fn run_with_open_lens(
    payload: &[&str],
    patterns: &[&str],
    root: &std::path::Path,
) -> (Option<i32>, String) {
    let owned: Vec<String> = patterns.iter().map(|p| (*p).to_string()).collect();
    let lens = OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(&owned, crate::open_policy::MAX_SCAN_DEFAULT)
                .expect("the test patterns compile")
                .expect("a non-empty list yields a policy"),
            // The caller's fixture directory is the "project" here: everything else the payload
            // opens — its loader, its libc — is out of scope exactly as the store is in a real
            // launch. Canonicalised because the bound is applied to a resolved path.
            std::fs::canonicalize(root).expect("canonical fixture root"),
        ),
        Arc::default(),
    );
    // Nothing is denied by exec policy here: the lens is what the test is about.
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let overlay = ProcOverlay::new();
    let ring = Arc::new(ExecRing::new(64));
    let pending = Arc::new(PendingExec::new());
    run_answering(payload, |notif, req| {
        handle_notif(
            notif,
            req,
            &Deciding {
                policy: &policy,
                overlay: &overlay,
                ring: &ring,
                pending: &pending,
                notifier: &crate::sandbox::notify_sink::Notifier::disabled(),
                open: Some(&lens),
                binfmt: &[],
                undecidable: &Undecidable::default(),
                learn: None,
            },
        );
    })
}

/// Run `payload` with its opens and its `execve`s notified, and give each notification to `answer`
/// until the payload exits.
///
/// Unlike the exec harness, the notification count cannot be fixed in advance: the open lens
/// also traps the loader's own opens, whose number belongs to the host's libc rather than to
/// this test. So the loop drains until the child is gone.
///
/// What the payload writes is read as it comes: a pipe holds 64 KiB, and a payload that fills one
/// nobody reads stops there. The payload speaks English, whatever language the host does. The code
/// is `None` for a payload still running after a minute, which is killed.
pub(super) fn run_answering(
    payload: &[&str],
    mut answer: impl FnMut(libc::c_int, &libc::seccomp_notif),
) -> (Option<i32>, String) {
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");

    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path)
        .arg(OPEN_LENS_FLAG)
        .arg("--")
        .args(payload)
        .env("LC_ALL", "C.UTF-8")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = spawn_shim(&mut cmd);
    let notif = handed_over(&mut child, &listener).unwrap_or_else(|why| panic!("{why}"));
    let (stdout, stderr) = (
        read_as_it_comes(child.stdout.take().expect("a piped stdout")),
        read_as_it_comes(child.stderr.take().expect("a piped stderr")),
    );

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(st) = child.try_wait().expect("poll the payload") {
            break Some(st);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        if !poll_readable(notif, 50) {
            continue;
        }
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(notif, notif_recv_code() as libc::Ioctl, &mut req) };
        if rc >= 0 {
            answer(notif, &req);
        }
    };
    close_owned(notif);
    child.wait().expect("reap the payload");
    let code = status.and_then(|s| s.code());
    let mut text = stdout.join().expect("the payload's stdout");
    text.push_str(&stderr.join().expect("the payload's stderr"));
    (code, text)
}

/// Read `pipe` to its end on a thread of its own, which hands back what came.
fn read_as_it_comes(
    mut pipe: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut read = Vec::new();
        let _ = pipe.read_to_end(&mut read);
        String::from_utf8_lossy(&read).into_owned()
    })
}

/// A payload that writes more than a pipe holds runs to its end, and all it wrote is handed back.
#[test]
fn a_payload_that_writes_more_than_a_pipe_holds_runs_to_its_end() {
    need_host_programs!("/bin/sh");
    const LINES: usize = 4000;
    let dir = TmpDir::new();
    let line = "x".repeat(63);
    let script = format!(
        "i=0; while [ $i -lt {LINES} ]; do echo {line}; echo {line} 1>&2; i=$((i+1)); done"
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    assert_eq!(code, Some(0), "the payload ends on its own");
    assert_eq!(out.lines().filter(|l| *l == line).count(), 2 * LINES);
}

/// A child that ended before its shim handed the listener over: how, and what it wrote on a piped
/// standard error.
#[derive(Debug)]
struct NoHandoff {
    status: std::process::ExitStatus,
    said: String,
}

impl std::fmt::Display for NoHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { status, said } = self;
        write!(
            f,
            "the shim ended before it handed its listener over ({status}): {said}"
        )
    }
}

/// The listener descriptor the shim `child` runs hands over on `listener`, or how the child ended
/// where it did so first.
///
/// The shim installs its filter before it connects, so a shim that cannot install it, or a cage the
/// host refuses to build around it, ends with nothing said on the socket, and an `accept` alone
/// would wait for good. A child still running after a minute with nothing handed over fails here.
fn handed_over(
    child: &mut std::process::Child,
    listener: &UnixListener,
) -> Result<libc::c_int, NoHandoff> {
    use std::os::fd::AsRawFd as _;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        // Read before the socket is: a shim that connected and ended since is then still seen.
        let ended = child.try_wait().expect("poll the shim");
        if poll_readable(listener.as_raw_fd(), 50) {
            let (sock, _) = listener.accept().expect("accept the shim's connection");
            return Ok(recv_fd(&sock).expect("receive the listener fd"));
        }
        if let Some(status) = ended {
            let said = child
                .stderr
                .take()
                .map(crate::testutil::queued)
                .unwrap_or_default();
            return Err(NoHandoff { status, said });
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the shim is running and never handed its listener over"
        );
    }
}

/// A child that ends without connecting is told, with what it said, rather than waited for.
#[test]
fn a_shim_that_ends_before_its_handoff_is_told_rather_than_waited_for() {
    need_host_programs!("/bin/sh");
    let why = crate::testutil::returns_within(
        Duration::from_secs(50),
        "the wait for a handoff that never comes",
        || {
            let dir = TmpDir::new();
            let listener =
                UnixListener::bind(dir.join("notif.sock")).expect("bind the handoff socket");
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "echo no filter here 1>&2; exit 97"])
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("start the stand-in");
            handed_over(&mut child, &listener)
        },
    );
    let why = why.expect_err("nothing was handed over");
    assert_eq!(why.status.code(), Some(97), "{why}");
    assert!(why.said.contains("no filter here"), "{why}");
}

/// A race lost on none of its rounds proves something only if they were run: the payload ends on its
/// own, having counted them.
fn assert_all_rounds_ran(code: Option<i32>, out: &str, rounds: usize) {
    let ran = out.rsplit("rounds=").next().unwrap_or_default().trim_end();
    assert!(
        code == Some(0) && ran == rounds.to_string(),
        "the race ran {ran:.20} of its {rounds} rounds and ended {code:?}"
    );
}

#[test]
fn an_allowed_open_hands_the_cage_the_inode_that_was_scanned() {
    need_host_programs!("/bin/cat", "/bin/sh");
    // The property this defends is what makes an *allow* mean anything. The supervisor forms its
    // verdict against an inode, and the cage must receive a descriptor for that inode — not for
    // whatever the path it wrote names once the answer is given.
    //
    // The adversary here is a symlink flipped under the cage's feet, which races the same window
    // a sibling thread rewriting the path argument would: the supervisor scans what the link
    // pointed at, and the answer decides whether the kernel gets to walk the link a second time.
    // Answering `CONTINUE` lets it, and the secret crosses; serving the scanned descriptor does
    // not, and there is no second walk to redirect.
    use std::sync::atomic::{AtomicBool, Ordering};
    const SECRET: &str = "sk-ABC123DEF456GHI789";
    const ROUNDS: usize = 400;

    let dir = TmpDir::new();
    let secret = dir.join("secret.txt");
    std::fs::write(&secret, format!("API key: {SECRET}\n")).expect("write the secret fixture");
    let door = dir.join("door");
    std::os::unix::fs::symlink(&secret, &door).expect("plant the door");

    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, dir_path, door, secret) = (
            Arc::clone(&stop),
            dir.join(".").to_path_buf(),
            door.clone(),
            secret.clone(),
        );
        std::thread::spawn(move || {
            let mut n = 0usize;
            while !stop.load(Ordering::Relaxed) {
                // The clean side is written again every flip, so its verdict is never answered
                // from the cache, whose key holds the change time: a cached answer skips the
                // read, and the read is the widest part of the window this test has to be able to
                // lose. Kept small, because the flip rate matters more here than the length of any
                // one scan.
                let clean = dir_path.join(format!("clean-{}.txt", n % 64));
                n += 1;
                if std::fs::write(&clean, vec![b'.'; 4096]).is_err() {
                    return;
                }
                for target in [clean.as_path(), secret.as_path()] {
                    let tmp = dir_path.join("door.tmp");
                    let _ = std::fs::remove_file(&tmp);
                    if std::os::unix::fs::symlink(target, &tmp).is_ok() {
                        let _ = std::fs::rename(&tmp, &door);
                    }
                }
            }
        })
    };

    let script = format!(
        "i=0; while [ $i -lt {ROUNDS} ]; do /bin/cat {} 2>/dev/null; i=$((i+1)); done; \
         echo \"rounds=$i\"",
        sh_word(&door)
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipper thread");

    assert_all_rounds_ran(code, &out, ROUNDS);
    assert!(
        !out.contains(SECRET),
        "the cage received a descriptor for a file the supervisor never scanned: the verdict was \
         formed against one inode and the open landed on another"
    );
}

/// A `creat` is a notified open, because it is one.
///
/// `creat(path, mode)` is `open(path, O_WRONLY|O_CREAT|O_TRUNC, mode)` with the flags fixed by the
/// ABI, and x86-64 still carries the older number: glibc routes through `openat`, but a direct
/// `syscall(2)` reaches it. A lens watching only the three modern forms would leave one spelling of
/// a truncating write unnotified — and a truncating write of a file that currently holds a match is
/// exactly what the scan refuses.
///
/// Driven through `python3` because the payload has to issue the syscall itself; skipped, and said
/// so, where the interpreter is not on this host. The assertion is on the file rather than on the
/// return value: what the refusal has to be worth is the content still being there.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_creat_is_notified_like_the_open_it_is() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("CREAT-LENS: skipping, no python3 on this host");
        return;
    };
    const SECRET: &str = "sk-ABC123DEF456GHI789";
    const PATTERN: &str = r"sk-[A-Za-z0-9]{12,}";

    let dir = TmpDir::new();
    // The target travels in `argv` rather than inside the program text, so no fixture path can
    // close the literal it would otherwise sit in.
    let payload = format!(
        "import ctypes,os,sys\n\
         libc=ctypes.CDLL('libc.so.6',use_errno=True)\n\
         rc=libc.syscall({},os.fsencode(sys.argv[1]),0o600)\n\
         print('rc',rc,ctypes.get_errno())\n",
        libc::SYS_creat
    );

    // The witness: the same call, on a file the pattern does not match, truncates it. Without this
    // the assertion below would pass on a payload that never issued the syscall at all. Made first
    // with no supervisor, which alone says what this host can do: under one, it is the scan's own
    // to let through.
    let plain = dir.join("plain.txt");
    let named = plain.to_str().expect("utf-8 fixture path");
    let emptied = |out: &dyn Fn() -> String| {
        std::fs::write(&plain, "nothing to see here\n").expect("write the plain fixture");
        let out = out();
        let after = std::fs::read(&plain).expect("the plain fixture survives the run");
        (after.is_empty(), out)
    };
    let (alone, out) = emptied(&|| {
        let ran = std::process::Command::new(python)
            .args(["-c", &payload, named])
            .output()
            .expect("run the interpreter");
        format!("{ran:?}")
    });
    if !alone {
        skip_incapable!("CREAT-LENS: skipping, the call does not truncate here: {out}");
        return;
    }
    let (scanned, out) = emptied(&|| {
        run_with_open_lens(&[python, "-c", &payload, named], &[PATTERN], &dir.join(".")).1
    });
    assert!(
        scanned,
        "a file that holds no match is opened as asked: {out}"
    );

    // The finding: the same call on a file whose content matches leaves it intact.
    let secret = dir.join("secret.txt");
    let held = format!("API key: {SECRET}\n");
    std::fs::write(&secret, &held).expect("write the secret fixture");
    let (_, out) = run_with_open_lens(
        &[
            python,
            "-c",
            &payload,
            secret.to_str().expect("utf-8 fixture path"),
        ],
        &[PATTERN],
        &dir.join("."),
    );
    assert_eq!(
        std::fs::read_to_string(&secret).expect("the secret fixture is still readable"),
        held,
        "a `creat` truncated a file the scan refuses to open: the older syscall number walked \
         around the lens ({out})"
    );
}

#[test]
fn a_non_regular_first_target_no_longer_lets_the_swap_through() {
    need_host_programs!("/bin/cat", "/bin/sh");
    // The cheapest way around the scan is this one: the supervisor decides on the path it read, so
    // the cage picks what that path names *first*. Were something the supervisor cannot serve from
    // a descriptor answered with `CONTINUE`, the kernel would walk the path again, onto whatever
    // the cage had swapped in.
    //
    // A unix socket is the sharpest form of it. Its open fails whatever happens, so nothing here
    // depends on timing or on a peer: the only question is *which* file the failure is about.
    // Answered from the descriptor, it is the socket, every time. Answered with `CONTINUE`, it
    // is whatever the link points at by then, and that is a regular file holding a secret.
    use std::sync::atomic::{AtomicBool, Ordering};
    const SECRET: &str = "sk-ABC123DEF456GHI789";
    const ROUNDS: usize = 400;

    let dir = TmpDir::new();
    let secret = dir.join("secret.txt");
    std::fs::write(&secret, format!("API key: {SECRET}\n")).expect("write the secret fixture");
    let sock_path = dir.join("stand-in.sock");
    let _sock = UnixListener::bind(&sock_path).expect("bind the stand-in socket");
    let door = dir.join("door");
    std::os::unix::fs::symlink(&secret, &door).expect("plant the door");

    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, dir_path, door, secret, sock_path) = (
            Arc::clone(&stop),
            dir.join(".").to_path_buf(),
            door.clone(),
            secret.clone(),
            sock_path.clone(),
        );
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for target in [sock_path.as_path(), secret.as_path()] {
                    let tmp = dir_path.join("door.tmp");
                    let _ = std::fs::remove_file(&tmp);
                    if std::os::unix::fs::symlink(target, &tmp).is_ok() {
                        let _ = std::fs::rename(&tmp, &door);
                    }
                }
            }
        })
    };

    let script = format!(
        "i=0; while [ $i -lt {ROUNDS} ]; do /bin/cat {} 2>/dev/null; i=$((i+1)); done; \
         echo \"rounds=$i\"",
        sh_word(&door)
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipper thread");

    assert_all_rounds_ran(code, &out, ROUNDS);
    assert!(
        !out.contains(SECRET),
        "naming a socket first sent the answer back to a path walk, and the walk landed on the \
         secret: a target the supervisor cannot read is still a target it must answer for"
    );
}

#[test]
fn an_absent_first_target_is_answered_rather_than_walked_again() {
    need_host_programs!("/bin/cat", "/bin/sh");
    // The cheapest door of the three, because it needs no special file at all: point the name at
    // nothing while the answer is being formed, and a `CONTINUE` would send the kernel back down
    // the path once the secret is behind it.
    //
    // Both halves matter. The secret must not cross, and a missing file must still read as
    // missing: answering with the probe's own errno is only sound if it is the errno the cage
    // would have met.
    use std::sync::atomic::{AtomicBool, Ordering};
    const SECRET: &str = "sk-ABC123DEF456GHI789";
    const ROUNDS: usize = 400;

    let dir = TmpDir::new();
    let secret = dir.join("secret.txt");
    std::fs::write(&secret, format!("API key: {SECRET}\n")).expect("write the secret fixture");
    let nowhere = dir.join("nowhere.txt");
    let door = dir.join("door");
    std::os::unix::fs::symlink(&secret, &door).expect("plant the door");

    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, dir_path, door, secret, nowhere) = (
            Arc::clone(&stop),
            dir.join(".").to_path_buf(),
            door.clone(),
            secret.clone(),
            nowhere.clone(),
        );
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for target in [nowhere.as_path(), secret.as_path()] {
                    let tmp = dir_path.join("door.tmp");
                    let _ = std::fs::remove_file(&tmp);
                    if std::os::unix::fs::symlink(target, &tmp).is_ok() {
                        let _ = std::fs::rename(&tmp, &door);
                    }
                }
            }
        })
    };

    let script = format!(
        "i=0; while [ $i -lt {ROUNDS} ]; do /bin/cat {} 2>&1; i=$((i+1)); done; \
         echo \"rounds=$i\"",
        sh_word(&door)
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipper thread");

    assert_all_rounds_ran(code, &out, ROUNDS);
    assert!(
        !out.contains(SECRET),
        "naming something absent sent the answer back to a path walk, and the walk landed on \
         the secret once it was put there"
    );
    assert!(
        out.contains("No such file"),
        "a path that is not there must still read as not there, or the errno being replied with \
         is not the one the cage would have met: {out}"
    );
}

#[test]
fn a_device_and_a_fifo_are_served_without_changing_what_the_cage_gets() {
    need_host_programs!("/bin/cat", "/bin/dd", "/bin/sh", "/bin/wc");
    // The arms that carry the most machinery are also the ones that would break quietly: a cage
    // opens `/dev/null` constantly, and a FIFO read is served from a thread of its own. What is
    // asserted here is that neither behaves differently for being served.
    //
    // The `O_NONBLOCK` a character device is opened with is the supervisor's own doing, to avoid
    // hanging on hardware that waits; leaving it set on what the cage receives would turn a
    // blocking read into a spurious `EAGAIN` in the caller's hands.
    let dir = TmpDir::new();
    let pipe = dir.join("pipe");
    crate::testutil::make_fifo(&pipe);

    // A writer for the whole run, so the read side completes rather than waiting for one, and a
    // bounded read so the payload ends rather than following the pipe forever.
    //
    // Its wait for a reader is bounded ([`writer_joins`]): the `join` below would otherwise hold
    // the whole test binary, not just this test, on any run where the payload fails before it
    // reaches the read side.
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || {
            use std::io::Write;
            let Ok(mut w) = writer_joins(&pipe) else {
                return;
            };
            // The flag was for the open alone: the writes below are the ordinary blocking ones
            // the reader is meant to meet.
            use std::os::unix::io::AsRawFd;
            // SAFETY: w is this thread's live descriptor; F_SETFL only alters status flags.
            let cur = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_GETFL) };
            assert!(cur >= 0, "read the writer's status flags");
            assert!(
                unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETFL, cur & !libc::O_NONBLOCK) } >= 0,
                "clear the writer's O_NONBLOCK"
            );
            for _ in 0..200 {
                if w.write_all(b"pipebyte").is_err() {
                    return;
                }
            }
        })
    };

    // The two output files exist before the payload runs. Creating one from inside would be a
    // different subject: the supervisor examines a path with a probe that does not create, so a
    // name that is not there yet is a question it cannot answer on the open's behalf.
    //
    // Each `dd` is given an `of=`, and what it wrote is read back from there. Without one, `dd`
    // examines its output by opening `/dev/stdout` — a link into `/proc/self/fd`, which names
    // whichever process resolves it. That would make the arm depend on what the suite's own
    // output happens to be rather than on the property asserted here; `/dev/stdout` across the
    // cage boundary is a subject of its own, and belongs to a test that has a boundary to cross.
    for name in ["device.bin", "fifo.bin"] {
        std::fs::write(dir.join(name), b"").expect("place the output fixture");
    }
    let script = format!(
        "/bin/cat /dev/null; \
         /bin/dd if=/dev/urandom bs=4 count=1 of={1} 2>/dev/null; /bin/wc -c < {1}; \
         /bin/dd if={0} bs=8 count=1 of={2} 2>/dev/null; /bin/cat {2}",
        sh_word(&pipe),
        sh_word(&dir.join("device.bin")),
        sh_word(&dir.join("fifo.bin")),
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    writer.join().expect("the fifo writer thread");

    assert_eq!(code, Some(0), "the payload must run to the end: {out}");
    // The whole output, not a substring of it: a lone `4` is a digit half the diagnostics in
    // this file could produce, and an assertion a failure can still satisfy proves nothing.
    assert_eq!(
        out.trim_end(),
        "4\npipebyte",
        "a device must still deliver its four bytes and a pipe what its writer sent"
    );
}

/// The caller's numbers and its umask are read whatever its name holds: neither is left undecided,
/// which refuses the call, because a program's name was cut inside a letter.
#[test]
fn a_caller_is_read_whatever_bytes_its_name_holds() {
    let named = crate::testutil::Named::cut_mid_letter();
    let ids = caller_ns_ids(named.pid);
    assert!(matches!(&ids, Ok(Some((tgids, _))) if tgids.first() == Some(&named.pid)));
    assert!(caller_umask(named.pid).is_some());

    let innermost = std::fs::read_link(format!("/proc/{}/ns/pid", named.pid)).unwrap();
    let depth = match ids {
        Ok(Some((tgids, _))) => tgids.len(),
        _ => unreachable!("read above"),
    };
    let proc = open_probe(Path::new("/proc")).expect("this host's `/proc`");
    let shown = names(
        std::os::fd::AsFd::as_fd(&proc),
        named.pid,
        innermost.to_str().unwrap(),
        depth,
    );
    assert!(matches!(shown, Named::Caller));
}

#[test]
fn the_umask_line_is_read_as_the_octal_it_is_written_in() {
    // `status` writes the mask in octal without a prefix, so reading it as decimal turns `0022`
    // into eighteen — a mask that clears bits nobody asked to clear, silently.
    assert_eq!(umask_of("Name:\tsh\nUmask:\t0022\nTgid:\t1\n"), Some(0o022));
    assert_eq!(umask_of("Umask:\t0077\n"), Some(0o077));
    assert_eq!(umask_of("Umask:\t0000\n"), Some(0));
    assert_eq!(
        umask_of("Umask:\t01000\n"),
        None,
        "a value outside the permission bits is not a mask the kernel writes"
    );
    assert_eq!(
        umask_of("Name:\tsh\nTgid:\t1\n"),
        None,
        "a file without the line answers nothing rather than a mask of zero, which would be the \
         most permissive answer there is"
    );
}

#[test]
fn a_made_file_lands_with_the_masks_the_cage_asked_for() {
    need_host_programs!("/bin/sh");
    // The file is made by the supervisor, so the kernel subtracts the *supervisor's* umask — and
    // the two part company the moment the cage sets its own, which is what a script writing a key
    // does. Both directions are pinned: a mask stricter than this process's has to be honoured,
    // and a mask looser than it must not be quietly narrowed by ours.
    use std::os::unix::fs::PermissionsExt;
    let dir = TmpDir::new();
    let (tight, wide) = (dir.join("tight.txt"), dir.join("wide.txt"));
    let script = format!(
        "umask 077; echo k > {}; umask 000; echo w > {}; echo done",
        sh_word(&tight),
        sh_word(&wide),
    );
    let (_, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    assert!(
        out.contains("done"),
        "the payload must reach its last line: {out}"
    );
    let mode = |at: &std::path::Path| {
        std::fs::metadata(at)
            .unwrap_or_else(|e| panic!("the file must exist: {e}: {out}"))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(
        mode(&tight),
        0o600,
        "a mask the cage tightened has to reach the file, or a key it meant to keep to itself \
         arrives readable: {out}"
    );
    assert_eq!(
        mode(&wide),
        0o666,
        "and a mask the cage widened must not be narrowed by this process's own, which the \
         kernel would otherwise subtract on top: {out}"
    );
}

#[test]
fn a_status_file_names_the_task_once_per_namespace() {
    // A cage's `status` names its tasks once per namespace it is in, outermost first. Which of
    // them the cage's `/proc` uses is not the parse's to say, so every level comes back, and a
    // file with a single field has to keep working because that is what an uncaged process shows.
    assert_eq!(
        ns_ids("Name:\tsh\nNStgid:\t2559290\t1\nNSpid:\t2559290\t1\n"),
        Some((vec![2559290, 1], vec![2559290, 1])),
        "two namespaces, outermost first"
    );
    assert_eq!(
        ns_ids("NStgid:\t4242\t17\t3\nNSpid:\t4242\t17\t5\n"),
        Some((vec![4242, 17, 3], vec![4242, 17, 5])),
        "nested deeper, the group's and the thread's numbers apart"
    );
    assert_eq!(
        ns_ids("NStgid:\t4242\nNSpid:\t4242\n"),
        Some((vec![4242], vec![4242])),
        "one namespace names the task once"
    );
    assert_eq!(
        ns_ids("Name:\tsh\nNSpid:\t7\n"),
        None,
        "a file missing either line answers nothing rather than half"
    );
    assert_eq!(
        ns_ids("NStgid:\t4242\t17\nNSpid:\t4242\n"),
        None,
        "nor one whose lines disagree on how many namespaces there are"
    );
}

#[test]
fn each_open_form_keeps_its_mode_where_its_own_abi_puts_it() {
    // The mirror of the flags test, for the argument a creating open carries. Reading the wrong
    // register would make a file land with permissions the cage never asked for.
    let mut args = [0u64; 6];
    args[2] = 0o600;
    args[3] = 0o640;
    // A second vector for `creat`, whose mode is the second argument: reusing the one above would
    // pass by reading `args[2]`, which is where `open` keeps it — the very confusion under test.
    // Guarded like the assertion it serves, since `creat` is x86_64-only.
    #[cfg(target_arch = "x86_64")]
    let args_creat = {
        let mut a = [0u64; 6];
        a[1] = 0o600;
        a
    };
    // `open` is x86_64-only; aarch64 offers `openat` alone. Guarded the way the sibling
    // assertion in `open_path_tests.rs` is, so the whole tree compiles for that target and not
    // only the binary.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_open as libc::c_int,
            &args,
            None
        ),
        Some(0o600),
        "`open` keeps its mode in the third argument"
    );
    // `creat` has no flag word in front of its mode, so the mode sits one register earlier than
    // in every other form — the one place this mapping is not `open`'s shifted by a descriptor.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_creat as libc::c_int,
            &args_creat,
            None
        ),
        Some(0o600),
        "`creat(path, mode)` keeps its mode in the second argument"
    );
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_openat as libc::c_int,
            &args,
            None
        ),
        Some(0o640),
        "`openat` leads with the descriptor, so its mode sits one along"
    );
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_read as libc::c_int,
            &args,
            None
        ),
        None,
        "a syscall that is not an open has no mode to read"
    );
    // `openat2` carries the mode in the struct, and a `size` short of the whole struct describes
    // a call the kernel refuses with `EINVAL` before it reads a word of it.
    let how: [u64; 3] = [libc::O_CREAT as u64, 0o600, 0];
    let mut args2 = [0u64; 6];
    args2[2] = how.as_ptr() as u64;
    args2[3] = 8;
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args2,
            None
        ),
        None,
        "a `size` the kernel refuses carries no mode, whatever sits at that address"
    );
    args2[3] = 16;
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args2,
            None
        ),
        None,
        "and a struct that reaches the mode word but stops before the end of the version the \
         kernel accepts is refused just the same"
    );
    args2[3] = std::mem::size_of_val(&how) as u64;
    assert_eq!(
        open_mode(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args2,
            None
        ),
        Some(0o600),
        "the mode is the second field of `struct open_how`"
    );
}

/// The control buffer a descriptor handoff uses is handed back by `CMSG_FIRSTHDR` as a
/// `*mut cmsghdr`, so every field access through it is only defined if the storage is aligned for
/// one. A `[u8; 32]` would be byte-aligned: aligned in practice on the targets sbx builds for, and
/// "in practice" is not what the rule says.
#[test]
fn the_handoff_control_buffer_is_aligned_for_the_header_it_is_read_as() {
    use std::mem::{align_of, size_of};
    assert!(
        align_of::<CmsgBuf>() >= align_of::<libc::cmsghdr>(),
        "a cmsg header is read out of this buffer: {} < {}",
        align_of::<CmsgBuf>(),
        align_of::<libc::cmsghdr>()
    );
    // And it still holds one header plus one descriptor, which is what it is sized for.
    // SAFETY: `CMSG_SPACE` reads nothing; it computes a size from a size.
    let needed = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    assert!(
        size_of::<CmsgBuf>() >= needed,
        "{} < {needed}",
        size_of::<CmsgBuf>()
    );
}

/// A descriptor handoff carrying more than one `SCM_RIGHTS` descriptor is refused — and the refusal
/// closes every one of them.
///
/// `SCM_RIGHTS` installs *all* of a message's descriptors into this process before a single line of
/// the receiver runs. A receiver that read `CMSG_DATA` for exactly one `c_int` without ever looking
/// at `cmsg_len` would leave the extras open for the life of the session; repeated, that is the
/// supervisor running out of descriptors.
///
/// Counted by what the descriptors name rather than by how many the process holds. Cargo runs
/// these tests as threads of one binary, so `/proc/self/fd` moves with whatever a neighbour opens,
/// and no band on that count stays clear of the noise. The two descriptors sent are opened on a
/// file of this test's own, which nothing else opens: once the sender's copies are closed, a
/// descriptor of this process that still names it is one the refusal left installed.
#[test]
fn a_handoff_carrying_two_descriptors_is_refused_and_leaks_neither() {
    let dir = TmpDir::new();
    let sent = dir.join("sent");
    std::fs::write(&sent, b"").expect("the file the sent descriptors name");
    let (recv, send) = UnixStream::pair().expect("socketpair");
    {
        let a = std::fs::File::open(&sent).expect("open it once");
        let b = std::fs::File::open(&sent).expect("open it twice");
        send_scm_rights(&send, &[fd_of(&a), fd_of(&b)]);
    }

    let err = recv_fd_raw(&recv).unwrap_err();
    assert!(
        err.to_string().contains("more than one descriptor"),
        "{err}"
    );
    let left = descriptors_naming(&sent);
    assert!(
        left.is_empty(),
        "a refusal that returns before closing what the kernel installed leaks exactly what it \
         refuses: descriptors {left:?} still name {}",
        sent.display()
    );
}

/// The ordinary one-descriptor handoff still works, so the check above cannot be satisfied by
/// refusing every message.
#[test]
fn a_handoff_carrying_one_descriptor_is_accepted() {
    let (recv, send) = UnixStream::pair().unwrap();
    let f = std::fs::File::open("/dev/null").unwrap();
    send_scm_rights(&send, &[fd_of(&f)]);

    let fd =
        recv_fd_raw(&recv).expect("a single-descriptor handoff is the shape this protocol uses");
    assert!(fd >= 0, "got {fd}");
    close_owned(fd);
}

/// A signal delivered while the receive waits does not end the handoff: the receive is asked
/// again and takes the descriptor that follows. sbx handles signals without `SA_RESTART`, so an
/// interrupted receive read as a failure would refuse a handoff that is still coming.
///
/// The signal is sent once the thread is seen waiting in the call, and what came of it is read once
/// the handler has run and the thread is either back in the call or through: a signal that lands
/// outside the call interrupts nothing.
#[test]
fn a_signal_during_the_handoff_receive_does_not_refuse_it() {
    use std::sync::atomic::AtomicUsize;
    static HANDLED: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn handled(_: libc::c_int) {
        HANDLED.fetch_add(1, Ordering::SeqCst);
    }
    if std::fs::read("/proc/thread-self/syscall").is_err() {
        skip_incapable!("skipping: no reading the call a thread is in");
        return;
    }
    let until = |what: &str, reached: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !reached() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let (recv, send) = UnixStream::pair().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let receiver = std::thread::spawn(move || {
        // SAFETY: each names the calling thread. The first is sent as an integer: musl's
        // `pthread_t` is a pointer, which is not `Send`.
        let named = unsafe { (libc::pthread_self() as usize, libc::gettid()) };
        tx.send(named).unwrap();
        recv_fd_raw(&recv)
    });
    let (thread, tid) = rx.recv().unwrap();
    let receives = || {
        let call = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall"));
        call.is_ok_and(|call| call.starts_with(&format!("{} ", libc::SYS_recvmsg)))
    };
    until("the thread never waits for the descriptor", &receives);

    // SAFETY: an all-zero action is a valid one, here with a handler that only counts. The signal
    // is sent to the one thread named above, and the action found here is put back.
    let (sent, before) = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        let mut before: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handled as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGUSR1, &action, &mut before);
        let sent = libc::pthread_kill(thread as libc::pthread_t, libc::SIGUSR1);
        (sent, before)
    };
    assert_eq!(sent, 0);
    until("the signal is never handled", &|| {
        HANDLED.load(Ordering::SeqCst) == 1
    });
    // SAFETY: the action read above, put back once the signal it was replaced for is handled.
    unsafe { libc::sigaction(libc::SIGUSR1, &before, std::ptr::null_mut()) };
    until(
        "the thread is neither back in the call nor through",
        &|| receiver.is_finished() || receives(),
    );
    assert!(
        !receiver.is_finished(),
        "the receive ended on the signal: {:?}",
        receiver.join().unwrap()
    );
    let f = std::fs::File::open("/dev/null").unwrap();
    send_scm_rights(&send, &[fd_of(&f)]);
    let fd = receiver
        .join()
        .unwrap()
        .expect("the handoff is taken after the signal");
    close_owned(fd);
}

/// A response the kernel refuses is reported rather than dropped: a descriptor that is not a
/// listener answers the send with `ENOTTY`.
#[test]
fn a_refused_response_is_an_error() {
    let (a, _b) = UnixStream::pair().unwrap();
    // SAFETY: an all-zero response is a valid one; only its refusal is under test.
    let resp: libc::seccomp_notif_resp = unsafe { std::mem::zeroed() };
    let err = super::notify::try_send_resp(fd_of_stream(&a), &resp).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTTY), "{err}");
}

fn fd_of_stream(s: &UnixStream) -> libc::c_int {
    use std::os::unix::io::AsRawFd as _;
    s.as_raw_fd()
}

/// The descriptors of this process that name `file`, matched by device and inode so that a path
/// spelled another way still counts. One that closes between the listing and its look-up names
/// nothing any more, and is not counted.
fn descriptors_naming(file: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let want = std::fs::metadata(file).expect("the file is there");
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd is readable on Linux")
        .map(|entry| entry.expect("an entry of /proc/self/fd"))
        .filter(|entry| {
            std::fs::metadata(entry.path())
                .is_ok_and(|m| m.dev() == want.dev() && m.ino() == want.ino())
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

fn fd_of(f: &std::fs::File) -> libc::c_int {
    use std::os::unix::io::AsRawFd as _;
    f.as_raw_fd()
}

/// Send `fds` over `sock` in one `SCM_RIGHTS` control message.
///
/// The control buffer is a union for the same reason [`CmsgBuf`] is one: `CMSG_FIRSTHDR` hands it
/// back as a `*mut cmsghdr`, and writing through that pointer is only defined if the storage is
/// aligned for the header.
fn send_scm_rights(sock: &UnixStream, fds: &[libc::c_int]) {
    use std::os::unix::io::AsRawFd as _;

    #[repr(C)]
    union SendBuf {
        bytes: [u8; 64],
        _align: libc::cmsghdr,
    }

    let payload = std::mem::size_of_val(fds);
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };
    let mut cbuf = SendBuf { bytes: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: `bytes` covers the whole union and every byte of it is initialised.
    msg.msg_control = unsafe { cbuf.bytes.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(payload as u32) } as _;
    assert!(
        msg.msg_controllen as usize <= std::mem::size_of::<SendBuf>(),
        "the test buffer holds the message it is asked to send"
    );

    // SAFETY: `msg`'s buffers are live, the control one is aligned for a `cmsghdr` and large enough
    // for the header plus `payload` bytes, and `fds` holds `fds.len()` initialised `c_int`s.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cmsg.is_null(), "the control buffer holds no header");
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(payload as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), payload);
        assert!(
            libc::sendmsg(sock.as_raw_fd(), &msg, 0) >= 0,
            "sendmsg: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Every form but `openat2` is understood whatever it carries, the kernel dropping from it what it
/// does not know, and each is served as the open it is.
#[test]
fn the_older_open_forms_are_understood_whatever_they_carry() {
    let args = [u64::MAX; 6];
    let understood =
        |nr: libc::c_long| open_is_understood(std::process::id(), nr as libc::c_int, &args, None);
    // `open` and `creat` are x86_64-only; aarch64 offers `openat` alone.
    #[cfg(target_arch = "x86_64")]
    assert!(understood(libc::SYS_open) && understood(libc::SYS_creat));
    assert!(understood(libc::SYS_openat));
    assert!(!understood(libc::SYS_openat2));
}

/// An `accept` that fails for want of a resource waits for the shim; one that cannot succeed ends
/// the wait.
///
/// Giving up on the first kind drops the listener with the shim's descriptor still queued, and the
/// cage's filter then answers every `execve` with `ENOSYS`. The second kind fails identically on
/// every attempt, so waiting it out would spin until `stop`.
#[test]
fn an_accept_that_runs_out_of_a_resource_is_retried_and_no_other_is() {
    for errno in [
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOBUFS,
        libc::ENOMEM,
        libc::ECONNABORTED,
        libc::EPROTO,
    ] {
        assert!(
            accept_error_is_transient(Some(errno)),
            "errno {errno} passes, so the wait for the shim goes on"
        );
    }
    for errno in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK, libc::EOPNOTSUPP] {
        assert!(
            !accept_error_is_transient(Some(errno)),
            "errno {errno} fails the same way every time, so the wait ends"
        );
    }
    assert!(
        !accept_error_is_transient(None),
        "an error with no errno is not one known to pass"
    );
}

/// A connection that says nothing must not park the handoff loop for the session.
///
/// The socket is reachable from inside the cage, and an accepted socket does not inherit the
/// listener's `O_NONBLOCK` on Linux. So with no deadline on the read, one cage process that
/// connects and then holds its peace would leave the supervisor blocked in `recvmsg` forever:
/// `stop` would never be read again, the shim's own handoff would never be accepted, and exec
/// supervision would be over for the session.
///
/// Nor does it end the wait: the shim's own handoff, queued behind it, is the one that is taken.
///
/// The silent peer is held open for the length of the test so the case under test is a peer that
/// never writes, not one that hung up.
#[test]
fn a_silent_handoff_connection_neither_parks_nor_ends_the_wait_for_the_shims() {
    use std::os::unix::process::CommandExt as _;
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let path = dir.join("handoff.sock");
    let listener = UnixListener::bind(&path).expect("bind the handoff socket");
    listener
        .set_nonblocking(true)
        .expect("the loop polls rather than blocks");

    // Connect and never write. Kept in scope, so the peer is silent rather than gone.
    let _mute = UnixStream::connect(&path).expect("connect as a cage process would");
    // A session that is over waits for neither.
    let over = listener.try_clone().expect("a copy of the listener");
    let what = "the wait of a session that is over";
    let got = crate::testutil::returns_within(Duration::from_secs(30), what, move || {
        accept_handoff(&over, &AtomicBool::new(true))
    });
    assert!(got.is_none(), "nothing is taken once the session is over");

    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&path)
        .args(["--", "/bin/true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    let _shim = Reaped(spawn_shim(&mut cmd));

    let what = "the shim's handoff, behind a peer that says nothing";
    let got = crate::testutil::returns_within(Duration::from_secs(30), what, move || {
        accept_handoff(&listener, &AtomicBool::new(false))
    });
    let notif = got.expect("a silent peer does not end the wait");
    assert!(is_notif_listener(notif), "the shim's listener is taken");
    close_owned(notif);
}

/// Whether the session is over is read before the connection is, so one that is not saying anything
/// yet does not hold its end back for as long as a handoff may be silent.
#[test]
fn the_end_of_a_session_is_read_before_a_handoff_is() {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    let (taken, mut peer) = UnixStream::pair().expect("a connection");
    peer.write_all(b"x").expect("the peer says something");
    let speaks = |over| handoff_speaks(taken.as_raw_fd(), &AtomicBool::new(over));
    assert!(speaks(false), "there is something to read");
    assert!(!speaks(true), "and nobody left to read it for");
}

/// An `openat2` of this process as its supervisor is notified of it: `how` is the memory it points
/// at, and `size` what it says is there.
fn notified_openat2(how: &[u64], size: u64) -> libc::seccomp_notif {
    // SAFETY: a notification is integers only, for which all-zero is a valid value.
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    req.pid = std::process::id();
    req.data.nr = libc::SYS_openat2 as libc::c_int;
    req.data.args[2] = how.as_ptr() as u64;
    req.data.args[3] = size;
    req
}

/// A call the kernel refuses for what its `struct open_how` says is not answered in its place, with
/// a descriptor, with a file made for it, or with the absence of the name. One it takes and this
/// supervisor would not carry out whole is the kernel's too: a caller that asks for a regular file
/// and nothing else is not handed a pipe.
///
/// The kernel is asked each shape on a socket, which it opens for nobody (`ENXIO`), so that what it
/// refuses is the shape. The supervisor's answer for one is formed from its type alone, and needs
/// no live notification descriptor.
#[test]
fn an_openat2_not_understood_whole_is_left_to_the_kernel() {
    use std::os::fd::AsRawFd as _;
    let dir = TmpDir::new();
    let sock_path = dir.join("probe.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind the probe socket");
    let absent = dir.join("absent");
    let held = open_probe(dir.path()).expect("the directory");

    let kernels = |how: &[u64], size: u64, name: &std::ffi::CStr| {
        // SAFETY: a live descriptor, a live NUL-terminated name, and `how` at least `size` long.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                held.as_raw_fd(),
                name.as_ptr(),
                how.as_ptr(),
                size,
            )
        };
        if fd < 0 {
            return std::io::Error::last_os_error().raw_os_error();
        }
        // SAFETY: a fresh descriptor, closed exactly once.
        unsafe { libc::close(fd as libc::c_int) };
        None
    };
    let served = |req: &libc::seccomp_notif| {
        let probe = o_path_probe(&sock_path);
        serve_open(
            -1,
            req,
            libc::AT_FDCWD,
            sock_path.to_str().expect("utf-8"),
            Some(probe),
        )
    };
    let made = |req: &libc::seccomp_notif| {
        let answer = serve_creation(-1, req, libc::AT_FDCWD, absent.to_str().expect("utf-8"));
        assert!(!absent.exists(), "nothing is left under the name");
        answer
    };

    // Longer than any size below, and zero past the three words.
    let how = |flags: u64, mode: u64| {
        let mut how = vec![0u64; 1024];
        (how[0], how[1]) = (flags, mode);
        how
    };
    let whole = OPEN_HOW_VER0;
    let [creates, o_path] = [libc::O_CREAT | libc::O_WRONLY, libc::O_PATH].map(|f| f as u64);
    let mut shapes: Vec<(String, Vec<u64>, u64)> = (0..64)
        .map(|bit| {
            let flags = 1u64 << bit;
            let mode = if flags == libc::O_CREAT as u64 {
                0o644
            } else {
                0
            };
            (format!("bit {bit}"), how(flags, mode), whole)
        })
        .collect();
    let mut tail = how(0, 0);
    tail[3] = 1;
    shapes.extend(
        [
            ("a tail of zeros", how(0, 0), whole + 8),
            ("a tail that says something", tail, whole + 8),
            ("a tail past a page", how(0, 0), 4096 + 8),
            ("no whole struct", how(0, 0), whole - 1),
            (
                "a directory made",
                how(creates | libc::O_DIRECTORY as u64, 0o644),
                whole,
            ),
            ("a mode and nothing made", how(0, 0o644), whole),
            ("a mode past the bits it has", how(creates, 0o10644), whole),
            (
                "a file made and not opened",
                how(o_path | creates, 0),
                whole,
            ),
            (
                "a file made and not opened, with its mode",
                how(o_path | creates, 0o644),
                whole,
            ),
            (
                "a file written and not opened",
                how(o_path | libc::O_RDWR as u64, 0),
                whole,
            ),
        ]
        .map(|(what, how, size)| (what.to_string(), how, size)),
    );

    assert_eq!(kernels(&how(0, 0), whole, c"probe.sock"), Some(libc::ENXIO));
    let mut refused = 0;
    for (what, how, size) in &shapes {
        let req = notified_openat2(how, *size);
        if let Some(e @ (libc::EINVAL | libc::E2BIG)) = kernels(how, *size, c"probe.sock") {
            refused += 1;
            assert!(!served(&req), "{what}: refused with {e}, and served");
            assert!(
                match made(&req) {
                    Creation::Restricted => true,
                    Creation::Refused(errno) => errno == e,
                    _ => false,
                },
                "{what}: refused with {e}, and not so for a name not there"
            );
        }
    }
    assert!(refused > 30, "the kernel refuses {refused} shapes");

    // Whatever this kernel says of them: a regular file or nothing (`OPENAT2_REGULAR`), a flag the
    // servers do not know, and a struct longer than the one they read. None is answered for the
    // rest of what it asks either, which for a name that is there would be `EEXIST` or `ELOOP`.
    let regular = 1u64 << 32;
    let anew = creates | libc::O_EXCL as u64;
    for (what, how, size) in [
        ("a regular file or nothing", how(regular, 0), whole),
        ("the same, made anew", how(regular | anew, 0o644), whole),
        (
            "the same, by no link",
            how(regular | libc::O_NOFOLLOW as u64, 0),
            whole,
        ),
        ("a flag with no name", how(1 << 26, 0), whole),
        ("a longer struct", how(0, 0), whole + 8),
    ] {
        let req = notified_openat2(&how, size);
        assert!(!served(&req), "{what}");
        assert!(matches!(made(&req), Creation::Restricted), "{what}");
    }

    // What is understood is served, so none of the above holds for want of serving any.
    for flags in [
        libc::O_RDONLY,
        libc::O_WRONLY | libc::O_TRUNC | libc::O_NOCTTY,
        libc::O_RDWR | libc::O_APPEND | libc::O_NONBLOCK | libc::O_ASYNC | libc::O_CLOEXEC,
        libc::O_RDWR | libc::O_SYNC | libc::O_DIRECT | libc::O_NOATIME,
        libc::O_NOFOLLOW,
        libc::O_DIRECTORY,
    ] {
        let how = how(flags as u64, 0);
        assert!(served(&notified_openat2(&how, whole)), "{flags:#o}");
    }
    for (flags, mode) in [(creates, 0o644), (anew, 0o7777)] {
        let how = how(flags, mode);
        let answer = made(&notified_openat2(&how, whole));
        assert!(matches!(answer, Creation::Unmade), "{flags:#o}");
    }
    let beside = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let how = how(o_path | beside as u64, 0);
    let answer = made(&notified_openat2(&how, whole));
    assert!(matches!(answer, Creation::Declined), "nothing to make");
    // The kernel drops from an `openat` what it does not know, and it is served for the rest.
    let mut req = notified_openat2(&[], 0);
    req.data.nr = libc::SYS_openat as libc::c_int;
    req.data.args[2] = 1 << 23;
    assert!(served(&req), "an `openat` with a flag the kernel drops");
}

/// The reader is only half of it: `serve_open` has to act on what it says. A restricted
/// `openat2` must be declined *before* any answer is formed, so the kernel performs the walk the
/// caller asked for; an unrestricted one must be served like any other open.
///
/// The control is a socket inode, whose answer (`ENXIO`) is formed from the probe's type alone
/// and needs no live notification descriptor — so the only difference between the two arms is
/// the `resolve` word, which is the point.
#[test]
fn a_restricted_openat2_is_left_to_the_kernel_to_walk() {
    let dir = TmpDir::new();
    let sock_path = dir.join("probe.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind the probe socket");

    let serve = |resolve: u64| {
        // `O_PATH` is the only way to hold a descriptor on a socket inode, and it is how the
        // lens holds every probe.
        let probe = o_path_probe(&sock_path);
        let how: [u64; 3] = [libc::O_RDONLY as u64, 0, resolve];
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat2 as libc::c_int;
        req.data.args[2] = how.as_ptr() as u64;
        req.data.args[3] = std::mem::size_of_val(&how) as u64;
        // No notification descriptor: the arm under test forms its answer without one, and the
        // arm being excluded would need one.
        serve_open(-1, &req, libc::AT_FDCWD, "probe.sock", Some(probe))
    };

    assert!(
        serve(0),
        "an `openat2` asking for no restriction is served the way every other open is"
    );
    for resolve in [
        libc::RESOLVE_NO_XDEV,
        libc::RESOLVE_NO_MAGICLINKS,
        libc::RESOLVE_NO_SYMLINKS,
        libc::RESOLVE_BENEATH,
        libc::RESOLVE_IN_ROOT,
        libc::RESOLVE_CACHED,
    ] {
        assert!(
            !serve(resolve),
            "a caller that restricted its walk by {resolve:#x} must not be handed the result of \
             one that was not"
        );
    }
}

/// And an `openat2` whose `size` is below the struct's first version is left to the kernel too.
///
/// Such a call is refused with `EINVAL` before the path is looked at, so there is nothing to serve
/// it from and nothing the served descriptor could be the answer to. Reading a short `size` as a
/// `resolve` of zero — "the kernel reads the missing tail as zero" — is true of a struct the caller
/// is *older* than and not of one shorter than any version there has ever been: the cage would
/// receive a descriptor for a syscall that never runs.
///
/// The same socket-inode probe as above, whose answer is formed from the type alone and needs no
/// live notification descriptor — so the only difference between the arms is `size`.
#[test]
fn a_short_openat2_is_left_to_the_kernel_to_refuse() {
    let dir = TmpDir::new();
    let sock_path = dir.join("probe.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind the probe socket");

    let serve = |size: u64| {
        let probe = o_path_probe(&sock_path);
        let how: [u64; 3] = [libc::O_RDONLY as u64, 0, 0];
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat2 as libc::c_int;
        req.data.args[2] = how.as_ptr() as u64;
        req.data.args[3] = size;
        serve_open(-1, &req, libc::AT_FDCWD, "probe.sock", Some(probe))
    };

    assert!(
        serve(OPEN_HOW_VER0),
        "the shortest `size` the kernel accepts is still served the way every other open is"
    );
    for short in [0, 8, 16, OPEN_HOW_VER0 - 1] {
        assert!(
            !serve(short),
            "a `size` of {short} is refused by the kernel with `EINVAL`, so this supervisor \
             must not answer it with a descriptor of its own"
        );
    }
}

/// An `O_NOFOLLOW` open whose final component *is* a symlink is answered `ELOOP` here, because
/// this supervisor answers the flag itself and has to answer it the way the kernel would.
///
/// Whether an `O_PATH | O_NOFOLLOW` open **fails** is the one question that cannot decide this:
/// `open(2)` gives that pair a descriptor referring to the symlink rather than an error. A guard
/// that asked it would be dead for exactly the case it is there for, and the open would fall
/// through to be served from the probe — which is taken *without* `O_NOFOLLOW` on purpose and names
/// the link's target. A program in the cage that opens its own file with `O_NOFOLLOW`, the standard
/// defence against having it swapped for a link, would have that defence removed by being
/// supervised.
///
/// The kernel semantics are asserted here too rather than trusted, because the whole rule rests on
/// them.
#[test]
fn an_open_that_asked_not_to_follow_a_link_is_refused_when_the_final_component_is_one() {
    let dir = TmpDir::new();
    let real = dir.join("real.txt");
    std::fs::write(&real, b"the file the cage meant to open\n").expect("write the fixture");
    let link = dir.join("link.txt");
    std::os::unix::fs::symlink(&real, &link).expect("plant the link");

    let c = std::ffi::CString::new(link.as_os_str().as_encoded_bytes()).expect("link path");
    // SAFETY: c is a live NUL-terminated path for the duration of the call.
    let on_the_link = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    assert!(
        on_the_link >= 0,
        "`O_PATH|O_NOFOLLOW` succeeds on a symlink — which is why a failed open can never be \
         the test for one"
    );
    close_owned(on_the_link);

    let serve = |target: &Path| {
        // The probe the lens holds: opened without `O_NOFOLLOW`, so on the link it names the
        // file behind it. That is the descriptor that must not be handed over.
        let probe = o_path_probe(target);
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat as libc::c_int;
        req.data.args[2] = (libc::O_RDONLY | libc::O_NOFOLLOW) as u64;
        // An absolute path, walked from this process's own root exactly as a cage's is walked from
        // the caller's. No notification descriptor: the refusal
        // under test is formed without one, and the arm that is not refused needs one.
        serve_open(
            -1,
            &req,
            libc::AT_FDCWD,
            target.to_str().expect("utf-8 fixture path"),
            Some(probe),
        )
    };

    assert!(
        serve(&link),
        "an `O_NOFOLLOW` open of a symlink must be answered here — with the `ELOOP` the kernel \
         would have given — rather than served from a probe that followed the link"
    );
    assert!(
        !serve(&real),
        "and a final component that is not a link is not refused: no answer is formed here, so \
         the open goes on to be served like any other"
    );
}

#[test]
fn a_name_that_is_not_there_yet_is_made_rather_than_reported_absent() {
    need_host_programs!("/bin/cat", "/bin/sh");
    // The probe that examines a path creates nothing, so a creating open finds its name absent
    // and would be told so. Both halves are asserted: the file has to appear with the bytes the
    // cage wrote, and a file that already carries a secret must still be refused — a lens that
    // answered every creating open by making the file would satisfy the first alone.
    let dir = TmpDir::new();
    let secret = dir.join("carries.txt");
    std::fs::write(&secret, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");

    let made = dir.join("made.txt");
    let script = format!(
        // The refused read is not last: its own failure is the point, and the exit code
        // asserted below is about the payload reaching its end rather than about that read.
        "echo neuf > {0}; echo made=$?; /bin/cat {0}; /bin/cat {1} 2>&1; echo fin",
        sh_word(&made),
        sh_word(&secret),
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    assert_eq!(code, Some(0), "the payload must run to the end: {out}");
    assert!(
        out.contains("fin"),
        "the payload must reach its last line: {out}"
    );
    assert!(
        out.contains("made=0") && out.contains("neuf"),
        "the file must be created and carry what was written to it: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(&made).expect("the file exists on this side too"),
        "neuf\n",
        "the file the cage was served has to be the one that appeared on disk"
    );
    assert!(
        !out.contains("sk-ABC123DEF456GHI789"),
        "a file that already carries a secret is still refused: {out}"
    );
}

#[test]
fn the_statx_layout_matches_the_kernels() {
    // The struct is filled by the kernel, so a field at the wrong offset would be read as
    // whatever sits there — silently, and with a plausible value. The two offsets that matter
    // are the mask the answer is confirmed with and the number it carries.
    assert_eq!(
        std::mem::size_of::<Statx>(),
        256,
        "`struct statx` is 256 bytes, and the kernel writes all of them"
    );
    assert_eq!(std::mem::offset_of!(Statx, mask), 0, "the mask leads");
    assert_eq!(
        std::mem::offset_of!(Statx, mnt_id),
        144,
        "the mount number sits after the device numbers"
    );
}

/// A cage's table may list a mount whose path is not UTF-8 — the project's own bind, under such a
/// directory. Its ids are still read, every one of them: the line with the odd path, and the lines
/// around it.
#[test]
fn a_mount_table_naming_a_path_that_is_not_utf8_still_yields_its_ids() {
    let table = b"\
25 30 0:22 / /proc rw,nosuid - proc proc rw
41 30 7:60 / /home/u/caf\xe9 rw - ext4 /dev/sda2 rw
42 41 0:23 / /tmp rw - tmpfs tmpfs rw
";
    assert_eq!(
        super::walk::mount_ids(table),
        [25, 41, 42].into_iter().collect()
    );
}

#[test]
fn a_secret_named_from_a_subdirectory_is_still_scanned() {
    need_host_programs!("/bin/cat", "/bin/sh");
    // The fast path exists so that an ordinary relative open keeps resolving exactly as it did,
    // `..` included. Pinning it here because the alternative once considered — resolving every
    // open inside the cage's root — would rebase `..` onto the starting directory and let this
    // very open through unscanned.
    let dir = TmpDir::new();
    let secret = dir.join("carries.txt");
    std::fs::write(&secret, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");
    std::fs::create_dir(dir.join("sub")).expect("make the subdirectory");

    let script = format!(
        "cd {} && /bin/cat ../carries.txt 2>&1",
        sh_word(&dir.join("sub"))
    );
    let (_, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    assert!(
        !out.contains("sk-ABC123DEF456GHI789"),
        "a secret named through `..` reached the cage, so the open was not scanned: {out}"
    );
    assert!(
        out.contains("Permission denied"),
        "the open must be refused rather than fail for some other reason: {out}"
    );
}

#[test]
fn each_open_form_keeps_its_flags_where_its_own_abi_puts_them() {
    // The mirror of `each_open_form_is_read_from_its_own_registers`, for the other argument the
    // decision now depends on. Reading the wrong register would serve a descriptor opened for
    // something other than what the cage asked for.
    let mut args = [0u64; 6];
    args[1] = 0x111;
    args[2] = 0x222;
    // `open` is x86_64-only; aarch64 offers `openat` alone. Guarded the way the sibling
    // assertion in `open_path_tests.rs` is, so the whole tree compiles for that target and not
    // only the binary.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_open as libc::c_int,
            &args,
            None
        ),
        Some(0x111),
        "`open` keeps its flags in the second argument"
    );
    // `creat` is the one form whose flags are not in any register: the ABI fixes them, so the
    // answer must be the constant and must ignore what the registers happen to hold — a `creat`
    // served as a read would hand the cage a descriptor it did not ask for.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_creat as libc::c_int,
            &args,
            None
        ),
        Some((libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64),
        "`creat` carries no flag word: the form is its flags"
    );
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_openat as libc::c_int,
            &args,
            None
        ),
        Some(0x222),
        "`openat` leads with the descriptor, so its flags sit one along"
    );
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_read as libc::c_int,
            &args,
            None
        ),
        None,
        "a syscall that is not an open has no flags to read"
    );
}

#[test]
fn openat2_reads_its_flags_from_the_struct_it_points_at() {
    // `openat2` is the one form that does not pass its flags in a register, and it is reachable
    // by an adversary calling the syscall directly whether or not a toolchain emits it.
    let how: [u64; 3] = [libc::O_RDONLY as u64 | libc::O_CLOEXEC as u64, 0, 0];
    let mut args = [0u64; 6];
    args[2] = how.as_ptr() as u64;
    args[3] = std::mem::size_of_val(&how) as u64;
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args,
            None
        ),
        Some(libc::O_RDONLY as u64 | libc::O_CLOEXEC as u64),
        "the flag word is the first field of `struct open_how`"
    );
    args[3] = 4;
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args,
            None
        ),
        None,
        "a `size` too small to hold the flag word describes a call the kernel refuses anyway"
    );
    args[3] = 16;
    assert_eq!(
        open_flags(
            std::process::id(),
            libc::SYS_openat2 as libc::c_int,
            &args,
            None
        ),
        None,
        "and so does one that holds the flag word but stops short of the whole struct: \
         `openat2` refuses any `size` below its first version rather than zero-filling the tail"
    );
}

/// The threshold the three `openat2` readers refuse below is the kernel's own, not a count of
/// the words each of them happens to need.
#[test]
fn the_shortest_open_how_the_kernel_accepts_is_the_whole_first_version() {
    assert_eq!(
        OPEN_HOW_VER0 as usize,
        std::mem::size_of::<libc::open_how>(),
        "`OPEN_HOW_VER0` is `sizeof(struct open_how)` as the ABI first shipped it"
    );
}

/// A file the scan passed, rewritten in place at the same length with its modification time put
/// back, is scanned again rather than answered from the cache.
///
/// The cache keys a verdict by the file's identity, and every field of it but one is the cage's to
/// set: the inode and the size stay what they were, and `utimensat` restores the modification
/// time to the nanosecond. The change time is the kernel's alone, so it is what tells the rewrite
/// apart; without it, the secret written after a clean scan was opened on the clean verdict.
#[test]
fn a_rewrite_that_restores_the_modification_time_is_scanned_again() {
    use std::os::unix::fs::MetadataExt;
    let dir = TmpDir::new();
    let file = dir.path().join("rewritten.txt");
    std::fs::write(&file, b"API key: xx-ABC123DEF456GHI789\n").expect("write the clean fixture");
    let lens = OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(
                &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                crate::open_policy::MAX_SCAN_DEFAULT,
            )
            .expect("the test pattern compiles")
            .expect("a non-empty list yields a policy"),
            std::fs::canonicalize(dir.path()).expect("canonical fixture root"),
        ),
        Arc::default(),
    );
    let name = file.to_str().expect("utf-8 fixture path");
    let me = std::process::id();
    assert!(
        !open_is_refused(&lens, me, libc::AT_FDCWD, name).refused,
        "the clean file is open"
    );
    let before = std::fs::metadata(&file).expect("stat the clean fixture");

    // Past the change time's granularity, which is a clock tick on many kernels: a rewrite inside
    // the same tick keeps it, and that window is the one the cache key cannot close.
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::write(&file, b"API key: sk-ABC123DEF456GHI789\n").expect("rewrite in place");
    std::fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|f| f.set_modified(before.modified()?))
        .expect("put the modification time back");
    let after = std::fs::metadata(&file).expect("stat the rewritten fixture");
    assert_eq!(
        (after.ino(), after.size(), after.mtime(), after.mtime_nsec()),
        (
            before.ino(),
            before.size(),
            before.mtime(),
            before.mtime_nsec()
        ),
        "the premise: the rewrite left every field but the change time as it was"
    );

    assert!(
        open_is_refused(&lens, me, libc::AT_FDCWD, name).refused,
        "the secret written after the clean scan is refused"
    );
}

/// A file longer than the scan reads is judged on its start, and the report that says so is owed
/// where the file came back clean: one that stops exactly at the ceiling was read whole.
#[test]
fn a_file_longer_than_the_scan_reads_is_reported() {
    const CEILING: usize = 64;
    let dir = TmpDir::new();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let lens = |ceiling: usize| {
        let policy =
            crate::open_policy::OpenPolicy::compile(&["sk-[A-Z]{12}".to_string()], ceiling);
        OpenLens::new(
            ContentScan::new(policy.unwrap().unwrap(), root.clone()),
            Arc::default(),
        )
    };
    let padded = |before: usize| format!("{}sk-ABCDEFGHIJKL", ".".repeat(before));
    let truncated = Some(super::open_lens::Uncovered::Truncated);
    for (name, ceiling, content, refused, uncovered) in [
        ("whole", CEILING, ".".repeat(CEILING), false, None),
        (
            "longer",
            CEILING,
            ".".repeat(CEILING + 1),
            false,
            Some(truncated),
        ),
        ("past", CEILING, padded(CEILING), false, Some(truncated)),
        (
            "before",
            CEILING,
            padded(0) + &padded(CEILING),
            true,
            Some(None),
        ),
        // The most a configuration can ask for.
        ("unbounded", usize::MAX, padded(CEILING), true, Some(None)),
    ] {
        let file = dir.path().join(name);
        std::fs::write(&file, content).unwrap();
        let path = file.to_str().unwrap();
        let outcome = open_is_refused(&lens(ceiling), std::process::id(), libc::AT_FDCWD, path);
        assert_eq!(outcome.refused, refused, "{name}");
        assert_eq!(outcome.report.map(|r| r.uncovered), uncovered, "{name}");
    }
}

/// A file whose content asks the patterns for too much work is closed, and said to be, once: open,
/// a project's own list would let it pass whatever the user's looks for. A scan the launch ends
/// before it is over decides nothing: the open is refused, and the file is looked at again.
#[test]
fn a_scan_that_does_not_end_opens_no_file() {
    let dir = TmpDir::new();
    let file = dir.path().join("costly");
    let mut seed = 1u32;
    let mut drawn = || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        b'a' + (seed >> 16 & 1) as u8
    };
    let content: Vec<u8> = (0..256 << 10).map(|_| drawn()).collect();
    std::fs::write(&file, content).unwrap();
    let patterns = ["a[ab]{60}c".to_string()];
    let bounds = crate::open_policy::Bounds {
        kept: 1 << 10,
        ..crate::open_policy::Bounds::OF_A_LAUNCH
    };
    let policy = crate::open_policy::OpenPolicy::build_within(
        bounds,
        &patterns,
        crate::open_policy::MAX_SCAN_DEFAULT,
    );
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let stop = Arc::new(AtomicBool::new(true));
    let lens = OpenLens::new(ContentScan::new(policy.unwrap(), root), stop.clone());
    let opened = || {
        let name = file.to_str().unwrap();
        let outcome = open_is_refused(&lens, std::process::id(), libc::AT_FDCWD, name);
        assert!(outcome.probe.is_none() && outcome.errno.is_none());
        (outcome.refused, outcome.report.map(|r| r.uncovered))
    };
    assert_eq!(opened(), (true, None));
    stop.store(false, Ordering::Relaxed);
    let given_up = Some(super::open_lens::Uncovered::GaveUp);
    assert_eq!(opened(), (true, Some(given_up)));
    // Remembered: another scan would be given up too, and said again.
    assert_eq!(opened(), (true, None));
}

/// What a scan that panicked built is not read by the ones after it: a file to close is closed
/// still, and one with nothing in it is open.
#[test]
fn a_scan_after_one_that_panicked_builds_its_own_states() {
    let dir = TmpDir::new();
    let policy = crate::open_policy::OpenPolicy::compile(
        &["sk-[a-z]{4}".to_string()],
        crate::open_policy::MAX_SCAN_DEFAULT,
    );
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let lens = OpenLens::new(
        ContentScan::new(policy.unwrap().unwrap(), root),
        Arc::default(),
    );
    lens.after_a_panic();
    for (name, content, refused) in [("secret", "sk-abcd", true), ("plain", "nothing", false)] {
        let file = dir.path().join(name);
        std::fs::write(&file, content).unwrap();
        let name = file.to_str().unwrap();
        let outcome = open_is_refused(&lens, std::process::id(), libc::AT_FDCWD, name);
        assert_eq!(outcome.refused, refused, "{name}");
    }
}

/// The refusal a person reads is composed from the name the **cage** wrote, and a Linux path may
/// carry a newline or an escape sequence. Both `diag::warn` sites in the open path put that name
/// on a line that reaches the operator's terminal and the session log `sbx logs` reads, so an
/// unsanitised one lets a cage paint whole lines of its own there — a refusal that never
/// happened, or an escape run that hides the one that did. Same rule as the parked registry and the
/// exec ring beside it; this producer is written apart from both.
#[test]
fn a_reported_open_path_carries_no_byte_that_could_forge_a_line_the_operator_reads() {
    let dir = TmpDir::new();
    // A name a hostile cage can simply give itself, in a directory it writes to.
    let forged = "carries\nclosed etc-shadow to the cage: its content matches aws-key\n.txt";
    let secret = dir.path().join(forged);
    std::fs::write(&secret, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");

    let lens = OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(
                &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                crate::open_policy::MAX_SCAN_DEFAULT,
            )
            .expect("the test pattern compiles")
            .expect("a non-empty list yields a policy"),
            std::fs::canonicalize(dir.path()).expect("canonical fixture root"),
        ),
        Arc::default(),
    );
    let outcome = open_is_refused(
        &lens,
        std::process::id(),
        libc::AT_FDCWD,
        secret.to_str().expect("utf-8 fixture path"),
    );

    assert!(
        outcome.refused,
        "the fixture must be refused, or there is no report to examine"
    );
    let report = outcome
        .report
        .expect("a first refusal reports what closed the file");
    assert!(
        !report.path.chars().any(char::is_control),
        "a reported path reached the operator's line with a control byte: {:?}",
        report.path
    );
    assert!(
        report.path.contains("carries closed etc-shadow"),
        "replaced rather than dropped, so the name the cage asked for is still legible: {:?}",
        report.path
    );
}

/// A file an `openat2` asks to create is made where its own restrictions allow, or not at all.
///
/// The directory that holds the name is reached by the supervisor's own walk, which follows links
/// and climbs through `..`. A program that extracts an archive under `RESOLVE_BENEATH` counts on the
/// kernel to refuse an entry leading out, and must be told what the kernel would tell it: `ELOOP`
/// for a link it asked not to cross, `EXDEV` for a name that leaves the directory, and no file made
/// there. The last call is the witness: the same restriction on a name that stays inside creates it.
#[test]
fn a_file_an_openat2_creates_keeps_to_the_walk_it_asked_for() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("OPENAT2-CREATE: skipping, no python3 on this host");
        return;
    };
    let dir = TmpDir::new();
    let (inside, outside) = (dir.join("inside"), dir.join("outside"));
    std::fs::create_dir(&inside).expect("the directory the caller keeps to");
    std::fs::create_dir(&outside).expect("the directory it must not reach");
    std::os::unix::fs::symlink(&outside, inside.join("link")).expect("plant the link out");
    let payload = format!(
        "import ctypes, os, struct, sys\n\
         libc = ctypes.CDLL(None, use_errno=True)\n\
         at = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n\
         for name, resolve in (('link/one', {no_links}), ('link/two', {beneath}),\n\
         \x20                     ('../outside/three', {beneath}), ('four', {beneath})):\n\
         \x20   how = struct.pack('QQQ', os.O_CREAT | os.O_WRONLY, 0o600, resolve)\n\
         \x20   fd = libc.syscall({openat2}, at, name.encode(), how, len(how))\n\
         \x20   print(name, 'made' if fd >= 0 else ctypes.get_errno())\n",
        no_links = libc::RESOLVE_NO_SYMLINKS,
        beneath = libc::RESOLVE_BENEATH,
        openat2 = libc::SYS_openat2,
    );
    let (code, out) = run_with_open_lens(
        &[
            python,
            "-I",
            "-c",
            &payload,
            inside.to_str().expect("a utf-8 fixture path"),
        ],
        &[r"sk-[A-Za-z0-9]{12,}"],
        dir.path(),
    );
    assert_eq!(code, Some(0), "the payload must run to the end: {out}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            format!("link/one {}", libc::ELOOP),
            format!("link/two {}", libc::EXDEV),
            format!("../outside/three {}", libc::EXDEV),
            "four made".to_string(),
        ],
        "each call is answered as the kernel answers it"
    );
    let strayed: Vec<_> = std::fs::read_dir(&outside)
        .expect("read the directory outside")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert!(strayed.is_empty(), "files were made outside: {strayed:?}");
    assert!(inside.join("four").exists(), "and the witness was made");
}

/// A file the supervisor made and could not hand over must not be left behind.
///
/// The handover fails on a kernel without `ADDFD_SEND`, and for a single notification whose
/// target was reaped or ran out of descriptors. Leaving the file there sent the decision round
/// for its second pass, which found a name that is now present — and `serve_open` answers an
/// `O_CREAT|O_EXCL` open on a present file with `EEXIST`, for a file this supervisor had created
/// a line earlier. The cage is then told the name it holds exclusively is taken, which is the
/// one answer it acts on.
///
/// `-1` is the notification descriptor here: it fails the handover with `EBADF`, which is about
/// this call rather than about the kernel, so the session-wide `ADDFD_UNAVAILABLE` flag is left
/// alone and no other test inherits a fallback.
#[test]
fn a_creation_that_could_not_be_handed_over_is_taken_away_again() {
    let dir = TmpDir::new();
    let made = dir.join("made.txt");
    let named = made.to_str().expect("utf-8 fixture path");

    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    req.pid = std::process::id();
    req.data.nr = libc::SYS_openat as libc::c_int;
    req.data.args[2] = (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64;
    req.data.args[3] = 0o600;

    assert!(
        matches!(
            serve_creation(-1, &req, libc::AT_FDCWD, named),
            Creation::Unmade
        ),
        "a creation nothing could be handed over from is undone, not handed to the ordinary \
         decision"
    );
    assert!(
        !made.exists(),
        "the file the supervisor made and could not hand over was left behind: the cage asked \
         for `O_CREAT|O_EXCL` and the second pass then answers `EEXIST` for it"
    );

    // The other half, so this cannot be satisfied by a `serve_creation` that removes whatever
    // it finds: a name that was already there is the genuine `EEXIST`, and belongs to the
    // ordinary decision untouched.
    std::fs::write(&made, b"not the supervisor's\n").expect("place a file the cage did not make");
    assert!(
        matches!(
            serve_creation(-1, &req, libc::AT_FDCWD, named),
            Creation::Exists
        ),
        "a name that is already there is the ordinary decision's, not this path's"
    );
    assert_eq!(
        std::fs::read_to_string(&made).expect("the file is still there"),
        "not the supervisor's\n",
        "and nothing of a file this supervisor did not create is removed"
    );
}

/// A `python3 -c` program that opens, in the directory `argv[1]` names, a file, a file to create and
/// a pipe from both ends, and says what each came to: what it read, `made`, or the errno. It ends
/// by a signal if one of them is never answered.
pub(super) const OPENS_OF_EACH_KIND: &str = "import os, resource, signal, sys\n\
     signal.alarm(10)\n\
     if sys.argv[2] == 'full':\n\
     \x20   hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]\n\
     \x20   resource.setrlimit(resource.RLIMIT_NOFILE, (3, hard))\n\
     for name, flags in (('plain', os.O_RDONLY), ('new', os.O_CREAT | os.O_WRONLY),\n\
     \x20                   ('pipe', os.O_RDONLY), ('pipe', os.O_WRONLY)):\n\
     \x20   try:\n\
     \x20       fd = os.open(sys.argv[1] + '/' + name, flags, 0o600)\n\
     \x20       said = 'made' if flags & os.O_WRONLY else os.read(fd, 5).decode().strip()\n\
     \x20       os.close(fd)\n\
     \x20   except OSError as e:\n\
     \x20       said = e.errno\n\
     \x20   print(name, said, flush=True)\n";

/// The directory [`OPENS_OF_EACH_KIND`] opens from, and its pipe held open from both ends with a
/// line in it, so that no open of it waits.
pub(super) fn opens_of_each_kind(dir: &std::path::Path) -> std::fs::File {
    use std::io::Write as _;
    std::fs::write(dir.join("plain"), "here\n").expect("a file");
    let pipe = dir.join("pipe");
    crate::testutil::make_fifo(&pipe);
    let mut held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe)
        .expect("both ends of the pipe");
    held.write_all(b"held\n").expect("a line in it");
    held
}

/// A `python3 -c` program that opens a file, a file it creates and a pipe of the directory
/// `argv[1]` names, each with and without `O_CLOEXEC`, and says whether the descriptor it was given
/// closes at the next program. By the call itself, since Python's own always asks for it.
const OPENS_THAT_CLOSE_OR_NOT: &str = "import ctypes, fcntl, os, signal, sys\n\
     signal.alarm(10)\n\
     openat = ctypes.CDLL(None, use_errno=True).openat\n\
     for name, flags in (('plain', os.O_RDONLY), ('new', os.O_CREAT | os.O_WRONLY),\n\
     \x20                   ('pipe', os.O_RDONLY)):\n\
     \x20   for asked in (0, os.O_CLOEXEC):\n\
     \x20       path = os.path.join(sys.argv[1], name)\n\
     \x20       if name == 'new' and os.path.exists(path): os.unlink(path)\n\
     \x20       fd = openat(-100, path.encode(), flags | asked, 0o600)\n\
     \x20       closes = fcntl.fcntl(fd, fcntl.F_GETFD) if fd >= 0 else ctypes.get_errno()\n\
     \x20       print(name, bool(asked), closes, flush=True)\n\
     \x20       if fd >= 0: os.close(fd)\n";

/// A file handed to a program closes at the next one it runs when it asked for that, and stays open
/// when it did not, as the kernel would have it: one kept open against its wish reaches programs it
/// was not for, and one closed against it is lost on the way to the program it was opened for.
#[test]
fn a_file_handed_over_closes_at_the_next_program_only_when_asked_to() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("HANDED-CLOEXEC: skipping, no python3 on this host");
        return;
    };
    let dir = TmpDir::new();
    let _pipe = opens_of_each_kind(dir.path());
    let root = dir.path().to_str().expect("a utf-8 fixture path");
    let payload = [python, "-I", "-c", OPENS_THAT_CLOSE_OR_NOT, root];
    let asked = "plain False 0\nplain True 1\nnew False 0\nnew True 1\n\
                 pipe False 0\npipe True 1\n";
    let alone = std::process::Command::new(python)
        .args(&payload[1..])
        .output()
        .expect("run the interpreter");
    assert_eq!(String::from_utf8_lossy(&alone.stdout), asked, "{alone:?}");
    let (code, out) = run_with_open_lens(&payload, &[r"sk-[A-Za-z0-9]{12,}"], dir.path());
    assert_eq!(out, asked, "{code:?}");
}

/// An open whose caller has no number left for a descriptor is told so, whatever it opens, and is
/// not left to the kernel, which would walk its path a second time once a thread of the caller has
/// closed another one.
#[test]
fn a_caller_with_no_descriptor_left_is_answered_and_not_left_to_the_kernel() {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("FULL-TABLE: skipping, no python3 on this host");
        return;
    };
    let dir = TmpDir::new();
    let _pipe = opens_of_each_kind(dir.path());
    let mut answers = Vec::new();
    let payload = [
        python,
        "-I",
        "-c",
        OPENS_OF_EACH_KIND,
        dir.path().to_str().expect("a utf-8 fixture path"),
        "full",
    ];
    let (code, out) = run_answering(&payload, |notif, req| {
        let opened = open_args(req.data.nr, &req.data.args).and_then(|(dirfd, at)| {
            let path = read_path_bytes(req.pid, at, notif_of(notif, req.id))?.ok()?;
            Some((dirfd, String::from_utf8(path).ok()?))
        });
        let ours = opened.filter(|(_, path)| std::path::Path::new(path).starts_with(dir.path()));
        let Some((dirfd, path)) = ours else {
            respond_continue(notif, req.id);
            return;
        };
        if path.ends_with("/new") {
            let made = serve_creation(notif, req, dirfd, &path);
            answers.push(matches!(made, Creation::Refused(libc::EMFILE)));
            respond_errno(notif, req.id, libc::EMFILE);
        } else {
            let probe = o_path_probe(std::path::Path::new(&path));
            answers.push(serve_open(notif, req, dirfd, &path, Some(probe)));
        }
    });
    assert_eq!(answers, [true; 4], "none is left to the kernel: {out}");
    let told: Vec<_> = ["plain", "new", "pipe", "pipe"]
        .iter()
        .map(|name| format!("{name} {}", libc::EMFILE))
        .collect();
    assert_eq!(out.lines().collect::<Vec<_>>(), told);
    assert_eq!(code, Some(0));
    assert!(
        !dir.join("new").exists(),
        "and a file nobody was handed is not left behind"
    );
}

/// `O_PATH` with `O_CREAT` makes nothing: the kernel ignores the creation flag and fails the open
/// of a missing name with `ENOENT`, so the supervisor must not make the file on the cage's behalf.
#[test]
fn a_path_only_open_of_a_missing_name_makes_nothing() {
    let dir = TmpDir::new();
    let made = dir.join("made.txt");
    let c = std::ffi::CString::new(made.as_os_str().as_encoded_bytes()).expect("fixture path");
    // SAFETY: c is a live NUL-terminated path for the duration of the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_CREAT | libc::O_CLOEXEC,
            0o600,
        )
    };
    assert!(
        fd < 0 && !made.exists(),
        "the kernel's own answer: `O_PATH|O_CREAT` on a missing name fails and makes nothing"
    );

    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    req.pid = std::process::id();
    req.data.nr = libc::SYS_openat as libc::c_int;
    req.data.args[2] = (libc::O_PATH | libc::O_CREAT) as u64;
    req.data.args[3] = 0o600;
    assert!(
        matches!(
            serve_creation(-1, &req, libc::AT_FDCWD, made.to_str().expect("utf-8")),
            Creation::Declined
        ),
        "a creation the kernel would not perform is declined"
    );
    assert!(!made.exists(), "and nothing is left under the name");
}

/// A default ACL on `dir`, `entries` being the tag and permissions of each of its entries that names
/// no user or group. `false` on a file system that keeps none.
fn default_acl(dir: &Path, entries: &[(u16, u16)]) -> bool {
    // The version, then each entry's tag, permissions and identity, little-endian.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm) in entries {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(u32::MAX.to_le_bytes());
    }
    let dir = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).expect("a fixture path");
    // SAFETY: both names are live and NUL-terminated, and `acl` is live for its length.
    unsafe {
        libc::setxattr(
            dir.as_ptr(),
            c"system.posix_acl_default".as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        ) == 0
    }
}

/// An open that asks for a file to be created ends under a scan as it does without one: with the
/// errno the kernel refuses it with, and with the permissions the kernel gives the file, which a
/// default ACL of the directory decides in place of the caller's umask.
///
/// The same payload runs without a supervisor and under one, each in a directory of its own, and
/// what it prints is compared. What it is expected to print is written down too, so that a host
/// where nothing is refused is told apart from a match.
#[test]
fn a_creation_ends_under_a_scan_as_the_kernel_ends_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        skip_incapable!("CREATION-ERRNO: skipping, no python3 on this host");
        return;
    };
    let payload = "import errno, os, sys\n\
         os.umask(0o022)\n\
         for name in sys.argv[2:]:\n\
         \x20   flags = os.O_CREAT | (os.O_RDONLY if name.startswith('there') else os.O_WRONLY)\n\
         \x20   flags |= os.O_DIRECTORY if name.endswith('+dir') else 0\n\
         \x20   at = 'n' * 300 if name == 'long' else name.removesuffix('+dir')\n\
         \x20   path = os.path.join(sys.argv[1], at)\n\
         \x20   try:\n\
         \x20       mode = os.fstat(os.open(path, flags, 0o666)).st_mode & 0o7777\n\
         \x20       print(name, oct(mode)[2:])\n\
         \x20   except OSError as e:\n\
         \x20       print(name, errno.errorcode[e.errno])\n";
    let tmp = TmpDir::new();
    let fixture = |name: &str| {
        let dir = tmp.path().join(name);
        for sub in ["shut", "sealed", "there", "less", "more"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("file"), "").unwrap();
        // The owner's, the group's, the mask and the others' entries, by tag (`acl(5)`).
        let acls = default_acl(&dir.join("less"), &[(0x01, 7), (0x04, 5), (0x20, 0)])
            && default_acl(
                &dir.join("more"),
                &[(0x01, 7), (0x04, 7), (0x10, 7), (0x20, 0)],
            );
        for (sub, mode) in [("shut", 0o555), ("sealed", 0o000)] {
            std::fs::set_permissions(dir.join(sub), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        (dir, acls)
    };
    let (plain, acls) = fixture("plain");
    let (scanned, _) = fixture("scanned");
    let privileged = std::fs::read_dir(plain.join("sealed")).is_ok();
    let mut cases = vec![
        ("absent/new", "ENOENT"),
        ("file/new", "ENOTDIR"),
        ("long", "ENAMETOOLONG"),
        ("there", "EISDIR"),
        ("new", "644"),
    ];
    // A directory asked for and created at once: which errno depends on the kernel's version.
    let either = ["there+dir", "none+dir"];
    cases.extend(either.map(|name| (name, "")));
    if privileged {
        skip_incapable!("CREATION-ERRNO: skipping the closed directories, this user writes any");
    } else {
        cases.extend([("shut/new", "EACCES"), ("sealed/new", "EACCES")]);
    }
    if acls {
        cases.extend([("less/new", "640"), ("more/new", "660")]);
    } else {
        skip_incapable!("CREATION-ERRNO: skipping the default ACLs, none is kept here");
    }
    let (names, plain_at, scanned_at) = (
        cases.iter().map(|(name, _)| *name),
        plain.to_str().unwrap(),
        scanned.to_str().unwrap(),
    );
    let args = |dir| {
        let mut args = vec![python, "-I", "-c", payload];
        args.push(dir);
        args.extend(names.clone());
        args
    };
    let unscanned = args(plain_at);
    let kernel = std::process::Command::new(unscanned[0])
        .args(&unscanned[1..])
        .output()
        .unwrap();
    let kernel = String::from_utf8_lossy(&kernel.stdout).into_owned();
    let (code, under_scan) =
        run_with_open_lens(&args(scanned_at), &[r"sk-[A-Za-z0-9]{12,}"], &scanned);
    for dir in [&plain, &scanned] {
        for sub in ["shut", "sealed"] {
            std::fs::set_permissions(dir.join(sub), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
    }
    assert_eq!(kernel.lines().count(), cases.len(), "{kernel}");
    for (line, (name, end)) in kernel.lines().zip(&cases) {
        let wanted = format!("{name} {end}");
        assert!(
            line.starts_with(&wanted),
            "{wanted}, and the kernel said: {line}"
        );
    }
    assert_eq!(
        code,
        Some(0),
        "the payload must run to the end: {under_scan}"
    );
    assert_eq!(under_scan, kernel, "left: under a scan, right: without");
}

/// Why a creation failed is passed on where the cage would have met the same reason, and not where it
/// is this process's own: a descriptor table that is full here is not full in the cage.
#[test]
fn a_creation_is_refused_for_a_reason_the_cage_shares() {
    let shared = [
        libc::EACCES,
        libc::ENOSPC,
        libc::EDQUOT,
        libc::ENAMETOOLONG,
        libc::EINVAL,
    ];
    let passed_on =
        shared.map(|e| matches!(creation_refused(e), Creation::Refused(told) if told == e));
    assert_eq!(passed_on, [true; 5], "of {shared:?}");
    for own in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
        assert!(matches!(creation_refused(own), Creation::Declined), "{own}");
    }
}

/// The devices that belong to whoever opens them are told by their number, and an ordinary one is
/// not taken for one.
#[test]
fn a_device_that_belongs_to_its_opener_is_told_by_its_number() {
    for (device, openers) in [
        ("/dev/tty", true),
        ("/dev/net/tun", true),
        ("/dev/fuse", true),
        ("/dev/null", false),
        ("/dev/urandom", false),
    ] {
        let Ok(meta) = std::fs::metadata(device) else {
            skip_incapable!("skipping {device}: not on this host");
            continue;
        };
        assert_eq!(is_the_openers_device(&meta), openers, "{device}");
    }
}

/// An open that lands on a file of a cgroup hierarchy is left to the caller, whose identity and
/// cgroup namespace the kernel reads from the descriptor. An exclusive creation of a name that is
/// there is answered here without a notification descriptor, which tells one from the other.
#[test]
fn an_open_that_lands_on_a_cgroup_file_is_left_to_the_caller() {
    let serve = |named: &Path| {
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat as libc::c_int;
        req.data.args[2] = (libc::O_CREAT | libc::O_EXCL) as u64;
        let probe = o_path_probe(named);
        serve_open(-1, &req, libc::AT_FDCWD, "named", Some(probe))
    };
    let dir = TmpDir::new();
    let ordinary = dir.join("ordinary");
    std::fs::write(&ordinary, "").unwrap();
    assert!(serve(&ordinary), "answered `EEXIST` here");
    let file = Path::new("/sys/fs/cgroup/cgroup.controllers");
    if !file.exists() {
        skip_incapable!("skipping a cgroup file: no cgroup v2 hierarchy on this host");
        return;
    }
    assert!(!serve(file), "left to the caller");
}

/// `O_PATH` on a socket succeeds: it opens nothing, so the `ENXIO` an ordinary open meets is not
/// its answer.
#[test]
fn a_path_only_open_of_a_socket_is_not_refused() {
    let dir = TmpDir::new();
    let sock_path = dir.join("probe.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind the probe socket");
    let serve = |flags: libc::c_int| {
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat as libc::c_int;
        req.data.args[2] = flags as u64;
        // No notification descriptor: the `ENXIO` answer is formed without one, and serving a
        // descriptor needs one, so `false` is the reopen that could not be handed over.
        serve_open(
            -1,
            &req,
            libc::AT_FDCWD,
            "probe.sock",
            Some(o_path_probe(&sock_path)),
        )
    };
    assert!(
        serve(libc::O_RDONLY),
        "an ordinary open of a socket is answered `ENXIO`"
    );
    assert!(
        !serve(libc::O_PATH),
        "an `O_PATH` open of one is not: the kernel hands back a descriptor"
    );
}

/// An open that lands on a procfs is left to the caller's own system call, whatever name led there.
///
/// `/proc/mounts` is a link of the kernel's to a file of the procfs, so an `O_NOFOLLOW` open of it is
/// one this supervisor answers `ELOOP` without a notification descriptor: that answer is what tells
/// a call answered here from one left alone. The same link outside a procfs is the control.
#[test]
fn an_open_that_lands_on_a_procfs_is_left_to_the_caller() {
    let dir = TmpDir::new();
    let serve = |named: &Path| {
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat as libc::c_int;
        req.data.args[2] = (libc::O_RDONLY | libc::O_NOFOLLOW) as u64;
        serve_open(
            -1,
            &req,
            libc::AT_FDCWD,
            named.to_str().expect("utf-8 fixture path"),
            Some(o_path_probe(named)),
        )
    };
    let into_proc = dir.join("into_proc");
    std::os::unix::fs::symlink("/proc/self/uid_map", &into_proc).expect("link into the procfs");
    let real = dir.join("real.txt");
    std::fs::write(&real, b"ordinary\n").expect("write the fixture");
    let elsewhere = dir.join("elsewhere");
    std::os::unix::fs::symlink(&real, &elsewhere).expect("link outside the procfs");

    assert!(
        !serve(Path::new("/proc/mounts")),
        "a link of the procfs to one of its files was answered from here"
    );
    assert!(
        !serve(&into_proc),
        "a link outside `/proc` that leads into it was answered from here"
    );
    assert!(
        serve(&elsewhere),
        "a link to an ordinary file is still answered `ELOOP`"
    );
}

/// The controlling terminal of this process, as `/proc/self/stat` numbers it; 0 for none.
fn own_terminal() -> i32 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("this process's own state");
    let (_, fields) = stat.rsplit_once(')').expect("the name ends");
    fields
        .split_whitespace()
        .nth(4)
        .and_then(|tty| tty.parse().ok())
        .expect("a terminal field")
}

/// The body of [`a_terminal_opened_for_the_cage_never_becomes_the_supervisors`], in a process of its
/// own that leads a session; anywhere else it does nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended"]
fn a_session_leader_serves_a_terminal() {
    crate::testutil::when_run_alone(|_| {
        // SAFETY: `setsid` takes nothing; `signal` is given a disposition and no handler, so that
        // the terminal the witness below takes cannot end this process when it goes.
        unsafe {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
        }
        const FLAGS: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let mut name = [0 as libc::c_char; 64];
        // SAFETY: `posix_openpt` returns a fresh descriptor or -1, which the three calls after it
        // refuse; `ptsname_r` writes a NUL-terminated name of at most the length passed.
        let master = unsafe {
            let master = libc::posix_openpt(FLAGS);
            if libc::grantpt(master) != 0
                || libc::unlockpt(master) != 0
                || libc::ptsname_r(master, name.as_mut_ptr(), name.len()) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            master
        };
        // SAFETY: `name` holds the NUL-terminated name written above.
        let slave = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
        let named = slave.to_str().expect("a terminal's name is text");
        assert_eq!(own_terminal(), 0, "a new session has no terminal");

        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        req.pid = std::process::id();
        req.data.nr = libc::SYS_openat as libc::c_int;
        req.data.args[2] = libc::O_RDWR as u64;
        // `-1` fails the handover alone, once the terminal has been reopened.
        serve_open(
            -1,
            &req,
            libc::AT_FDCWD,
            named,
            Some(o_path_probe(std::path::Path::new(named))),
        );
        assert_eq!(own_terminal(), 0, "the open made for the cage took it");

        // The witness: the same open without the flag takes it, so this process could have.
        // SAFETY: `slave` is a live NUL-terminated name.
        assert!(unsafe { libc::open(slave.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) } >= 0);
        assert_ne!(own_terminal(), 0, "a plain open takes the terminal here");
        close_owned(master);
        Ok(())
    });
}

/// A terminal the cage opens under a content lens stays out of the supervisor's own session.
///
/// Under `--detach` the supervisor leads a session with no terminal, and the kernel gives such a
/// process the first terminal it opens without `O_NOCTTY`. It is the cage that asked for the open
/// and holds the other end: closing it would send the supervisor a `SIGHUP`, which would end the
/// session.
#[test]
fn a_terminal_opened_for_the_cage_never_becomes_the_supervisors() {
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::a_session_leader_serves_a_terminal"
    ));
    assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
}

/// Join `fifo` as its writer once a reader waits on it, or fail with `ENXIO` where none has after
/// twenty seconds: a plain open would wait for good on one that never comes. The descriptor keeps
/// the `O_NONBLOCK` it was opened with.
fn writer_joins(fifo: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo);
        match opened {
            Err(e)
                if e.raw_os_error() == Some(libc::ENXIO)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            opened => return opened,
        }
    }
}

/// A FIFO read open waits for a writer, as the cage's would — and is released once the caller is
/// gone, rather than holding its thread and its slot for as long as the supervisor lives.
#[test]
fn a_parked_fifo_read_is_released_when_the_caller_is_gone() {
    let dir = TmpDir::new();
    // A FIFO each: the writer that releases the first is copied by a process another test starts at
    // that moment, until it execs, and a second reader would take the copy for its own.
    let (released, joined) = (dir.join("released"), dir.join("joined"));
    for fifo in [&released, &joined] {
        crate::testutil::make_fifo(fifo);
    }
    let wait = |fifo: &std::path::Path, wanted: bool| {
        let probe = o_path_probe(fifo);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open_for_reading_while(
                &probe,
                libc::O_RDONLY | libc::O_CLOEXEC,
                || wanted,
            ));
        });
        rx
    };

    let gone = wait(&released, false).recv_timeout(Duration::from_secs(10));
    assert!(
        matches!(gone, Ok(Err(_))),
        "a caller that is gone has its open released, not left waiting on a writer: {gone:?}"
    );

    let there = wait(&joined, true);
    let early = there.recv_timeout(FIFO_CALLER_CHECK * 4);
    assert!(
        early.is_err(),
        "a caller still there waits for its writer, however often it is checked: {early:?}"
    );
    let writer = writer_joins(&joined).expect("a reader waits for this writer");
    let opened = there.recv_timeout(Duration::from_secs(10));
    let Ok(Ok(fd)) = opened else {
        panic!("a caller still there is served once a writer arrives: {opened:?}");
    };
    close_owned(fd);
    drop(writer);
}

/// A FIFO the supervisor may not open for writing cannot be released by becoming its writer, so the
/// open is left to block as before rather than asking again on every tick.
#[test]
fn a_parked_fifo_read_that_cannot_be_released_waits_for_its_writer() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // SAFETY: `geteuid` reads this process's own id and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!("running as root, which opens a 0400 FIFO for writing and releases it");
        return;
    }
    let dir = TmpDir::new();
    let fifo = dir.join("pipe");
    crate::testutil::make_fifo(&fifo);
    let read_only = std::os::unix::fs::PermissionsExt::from_mode(0o400);
    std::fs::set_permissions(&fifo, read_only).expect("close the FIFO to writers");
    let asked = std::sync::Arc::new(AtomicUsize::new(0));
    let probe = o_path_probe(&fifo);
    let (tx, rx) = std::sync::mpsc::channel();
    let counter = std::sync::Arc::clone(&asked);
    std::thread::spawn(move || {
        let _ = tx.send(open_for_reading_while(
            &probe,
            libc::O_RDONLY | libc::O_CLOEXEC,
            || {
                counter.fetch_add(1, Ordering::SeqCst);
                false
            },
        ));
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while asked.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the caller is never checked");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Long enough for the next checks to have been made, were there any.
    std::thread::sleep(FIFO_CALLER_CHECK * 4);
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let writer = writer_joins(&fifo).expect("a reader waits for this writer");
    let opened = rx.recv_timeout(Duration::from_secs(10));
    let Ok(Ok(fd)) = opened else {
        panic!("the open completes when its writer arrives: {opened:?}");
    };
    close_owned(fd);
    drop(writer);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "a refusal that will not change is not asked again"
    );
}

/// A `python3 -c` program that opens the pipe `argv[1]` names from more threads than the supervisor
/// lets wait at once, `argv[2]` of them, and becomes the writer they wait for once `argv[3]` have
/// been refused, or after five seconds. It says how many were opened and how many refused.
const MORE_READERS_THAN_MAY_WAIT: &str = "import errno, os, signal, sys, threading, time\n\
     signal.alarm(20)\n\
     pipe, readers, over = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])\n\
     said = []\n\
     def read():\n\
     \x20   try:\n\
     \x20       os.close(os.open(pipe, os.O_RDONLY))\n\
     \x20       said.append('opened')\n\
     \x20   except OSError as e:\n\
     \x20       said.append(errno.errorcode[e.errno])\n\
     threads = [threading.Thread(target=read) for _ in range(readers)]\n\
     for thread in threads: thread.start()\n\
     late = time.monotonic() + 5\n\
     while len(said) < over and time.monotonic() < late: time.sleep(0.01)\n\
     writer = os.open(pipe, os.O_RDWR)\n\
     for thread in threads: thread.join()\n\
     print(said.count('opened'), said.count('EACCES'))\n";

/// A cage that opens more pipes nobody writes to than may wait at once is refused the ones past the
/// bound, and the others are served once a writer comes: none is handed back to the kernel, which
/// would walk the path a second time. Every place is given back.
///
/// Run in a process of its own: the bound is the whole process's, and the pipes another test opens
/// meanwhile would be counted, or refused.
#[test]
fn an_open_past_the_bound_on_those_that_wait_is_refused() {
    need_host_programs!("/usr/bin/python3");
    let ran = crate::testutil::run_alone(concat!(
        module_path!(),
        "::the_opens_past_the_bound_on_those_that_wait"
    ));
    assert!(
        ran.ended_well(),
        "the process ended with {}: {}{}",
        ran.status,
        ran.stdout,
        ran.stderr
    );
}

/// The opens [`an_open_past_the_bound_on_those_that_wait_is_refused`] reads; anywhere else it does
/// nothing.
#[test]
#[ignore = "run alone, as the only one in its process to have opens wait"]
fn the_opens_past_the_bound_on_those_that_wait() {
    const OVER: usize = 6;
    crate::testutil::when_run_alone(|dir| {
        let dir = std::path::Path::new(dir);
        let pipe = dir.join("pipe");
        crate::testutil::make_fifo(&pipe);
        let payload = [
            "/usr/bin/python3",
            "-I",
            "-c",
            MORE_READERS_THAN_MAY_WAIT,
            pipe.to_str().expect("a utf-8 fixture path"),
            &(PARKED_OPEN_CAP + OVER).to_string(),
            &OVER.to_string(),
        ];
        let (code, out) = run_with_open_lens(&payload, &[r"sk-[A-Za-z0-9]{12,}"], dir);
        assert_eq!(out, format!("{PARKED_OPEN_CAP} {OVER}\n"), "{code:?}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while PARKED_OPENS.load(Ordering::SeqCst) != 0 {
            assert!(Instant::now() < deadline, "a place is never given back");
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
}

/// A `python3 -c` program that opens, in the directory `argv[1]` names, one end of each of two
/// pipes without waiting for the other, and a file with no name, and says what each came to: its
/// mode and whether it is still one that never waits, or the errno. It ends by a signal if one of
/// them is never answered.
const OPENS_THAT_DO_NOT_WAIT: &str = "import errno, fcntl, os, signal, sys\n\
     signal.alarm(10)\n\
     os.umask(0)\n\
     for name, flags in (('read', os.O_RDONLY | os.O_NONBLOCK),\n\
     \x20                   ('write', os.O_WRONLY | os.O_NONBLOCK),\n\
     \x20                   ('.', os.O_RDWR | os.O_TMPFILE)):\n\
     \x20   try:\n\
     \x20       fd = os.open(sys.argv[1] + '/' + name, flags, 0o640)\n\
     \x20       waits = not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK\n\
     \x20       said = oct(os.fstat(fd).st_mode & 0o777), waits\n\
     \x20       os.close(fd)\n\
     \x20   except OSError as e:\n\
     \x20       said = (errno.errorcode[e.errno],)\n\
     \x20   print(name, *said, flush=True)\n";

/// An open that asked not to wait is answered at once, as the kernel would: a pipe's reader without
/// a writer is opened and still never waits, a writer without a reader is told there is none. And a
/// file with no name is the kernel's to make, with the mode the cage asked for.
#[test]
fn an_open_that_asked_not_to_wait_is_answered_as_the_kernel_would() {
    need_host_programs!("/usr/bin/python3");
    let dir = TmpDir::new();
    for pipe in ["read", "write"] {
        crate::testutil::make_fifo(&dir.join(pipe));
    }
    let root = dir.path().to_str().expect("a utf-8 fixture path");
    let payload = ["/usr/bin/python3", "-I", "-c", OPENS_THAT_DO_NOT_WAIT, root];
    let expected = "read 0o600 False\nwrite ENXIO\n. 0o640 True\n";
    let alone = std::process::Command::new(payload[0])
        .args(&payload[1..])
        .output()
        .expect("run the program with no supervisor");
    assert_eq!(
        String::from_utf8_lossy(&alone.stdout),
        expected,
        "{alone:?}"
    );
    let (code, out) = run_with_open_lens(&payload, &[r"sk-[A-Za-z0-9]{12,}"], dir.path());
    assert_eq!(out, expected, "{code:?}");
}

/// The undo of a creation removes the name only while it still holds the file made there: a
/// sibling thread may have renamed that away and put a file of its own in its place.
#[test]
fn an_undone_creation_leaves_a_file_put_in_its_place() {
    use std::os::unix::io::AsRawFd;
    let dir = TmpDir::new();
    let parent = std::fs::File::open(dir.path()).expect("open the directory");
    let name = std::ffi::CString::new("made.txt").expect("name");
    let made = std::fs::File::create(dir.join("made.txt")).expect("make the file");

    std::fs::rename(dir.join("made.txt"), dir.join("moved.txt")).expect("move it away");
    std::fs::write(dir.join("made.txt"), b"theirs\n").expect("put another in its place");
    assert!(
        !unlink_if_still(parent.as_raw_fd(), &name, &made),
        "a name that holds another file is not removed"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("made.txt")).expect("still there"),
        "theirs\n"
    );

    let moved = std::ffi::CString::new("moved.txt").expect("name");
    assert!(
        unlink_if_still(parent.as_raw_fd(), &moved, &made),
        "the name that holds the file made is removed"
    );
    assert!(!dir.join("moved.txt").exists());
}

/// `/proc/<pid>/mem` holds bytes and a policy holds names, and the bridge between them must not
/// be a lossy one.
///
/// Every byte the encoding cannot carry becomes the same replacement character, so what came
/// back was a **different path** from the one the cage wrote — and the open lens goes on to
/// resolve, scan, serve and create under exactly that name. The same rule `caller_chain` holds
/// for the program that issued the call: a name that cannot be carried is not a name.
///
/// Read out of this process's own memory, which is the read the supervisor makes of a parked
/// target's.
#[test]
fn a_target_named_in_bytes_no_name_can_carry_is_not_read_as_a_name_with_them_replaced() {
    let me = std::process::id();
    let good = b"/usr/bin/env\0";
    assert_eq!(
        read_exec_path(me, good.as_ptr() as u64, None),
        ExecName::Named("/usr/bin/env".to_string()),
        "a path that is a name is still read as one"
    );

    // A Latin-1 file name, which is an ordinary thing for a tarball to carry and not an exotic
    // one for a cage to write.
    let odd = b"/tmp/caf\xe9\0";
    assert_eq!(
        read_exec_path(me, odd.as_ptr() as u64, None),
        ExecName::Unnameable(b"/tmp/caf\xe9".to_vec()),
        "a lossy read answers the same path with a replacement character in it, which names a \
         different file — and a target left unread takes the mode's default"
    );
}

/// And the open lens refuses such a name rather than deciding under a substituted one.
///
/// Refused, not allowed: this is the one place the lens departs from "what it cannot examine, it
/// allows", because unlike a read that did not work, this is the cage's own choosing. A
/// `rename` to a name with one non-UTF-8 byte costs it nothing and needs no read of the content,
/// so letting these through would be a documented way around the scan rather than a limit of the
/// supervisor's reach.
#[test]
fn an_open_named_in_bytes_no_name_can_carry_is_refused_rather_than_resolved_under_another() {
    need_host_programs!("/bin/cat", "/bin/sh");
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = TmpDir::new();
    let odd = dir.path().join(OsStr::from_bytes(b"secret\xff.txt"));
    std::fs::write(&odd, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");
    let clean = dir.join("ordinary.txt");
    std::fs::write(&clean, b"just ordinary prose\n").expect("write the control fixture");

    let script = format!(
        "cd {} && /bin/cat \"$(printf 'secret\\377.txt')\" 2>&1; /bin/cat {}",
        sh_word(dir.path()),
        sh_word(&clean),
    );
    let (_, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );

    assert!(
        !out.contains("sk-ABC123DEF456GHI789"),
        "a name the supervisor cannot carry must not be a way past the scan: {out}"
    );
    assert!(
        out.contains("Permission denied"),
        "the open must be refused for what it is, not answered `ENOENT` from a walk to the \
         substituted name — which is a different file, and one that happens not to exist: {out}"
    );
    assert!(
        out.contains("just ordinary prose"),
        "and an open the supervisor can name is served exactly as it was: {out}"
    );
}

/// Memory holding `bytes` up to the very end of a page, before one that no read reaches: a path
/// written there has no NUL that this supervisor's read, or the kernel's own copy, can reach. The
/// two pages are unmapped when this drops.
///
/// They map a file of one page, so the second lies past its end and faults, even to a read that
/// overrides a page's protection, as this supervisor's does. It stays mapped, which keeps its
/// address from being handed to another thread of the suite.
struct AtTheEdge {
    page: *mut libc::c_void,
    size: usize,
    len: usize,
}

impl AtTheEdge {
    fn new(bytes: &[u8]) -> AtTheEdge {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        // SAFETY: `sysconf` reads a constant of the system and has no precondition.
        let size =
            usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page size");
        assert!(bytes.len() <= size);
        // SAFETY: the name is a string with its NUL, and the descriptor is owned at once.
        let file = unsafe {
            let fd = libc::memfd_create(c"edge".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0, "make a file of memory");
            std::fs::File::from_raw_fd(fd)
        };
        file.set_len(size as u64).expect("size the file to a page");
        // SAFETY: a fresh private mapping, which nothing else refers to and which outlives the
        // descriptor it is made from.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED, "map two pages");
        let edge = AtTheEdge {
            page,
            size,
            len: bytes.len(),
        };
        // SAFETY: the destination is the last `bytes.len()` bytes of the first page, which is
        // mapped and writable, and the source is a distinct slice.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), edge.start(), bytes.len()) };
        edge
    }

    fn start(&self) -> *mut u8 {
        // SAFETY: an offset inside the first page of the mapping.
        unsafe { self.page.cast::<u8>().add(self.size - self.len) }
    }
}

impl Drop for AtTheEdge {
    fn drop(&mut self) {
        // SAFETY: the two pages of the mapping `new` made.
        unsafe { libc::munmap(self.page, 2 * self.size) };
    }
}

/// The page after the edge is not one the kernel can hand out again: a mapping of another thread
/// landing there would put a NUL within reach of the bytes, and of the read under test.
#[test]
fn the_page_after_the_edge_stays_taken() {
    let edge = AtTheEdge::new(b"x");
    // SAFETY: an address, never read through; the flag has the kernel refuse one that is taken
    // rather than replace it.
    let landed = unsafe {
        libc::mmap(
            edge.start().add(1).cast(),
            edge.size,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    let refused = std::io::Error::last_os_error().raw_os_error();
    if landed != libc::MAP_FAILED {
        // SAFETY: the mapping just made.
        unsafe { libc::munmap(landed, edge.size) };
    }
    assert_eq!((landed, refused), (libc::MAP_FAILED, Some(libc::EEXIST)));
}

/// The errno the kernel fails an `open` of the pathname at `path` with, or 0 if it opens.
fn kernel_open_errno(path: *const u8) -> libc::c_int {
    // SAFETY: `open` reads the pathname through the pointer as the kernel does, faulting rather
    // than reading past what is mapped; the descriptor it may return is closed at once.
    let fd = unsafe { libc::open(path.cast(), libc::O_RDONLY) };
    if fd >= 0 {
        // SAFETY: the descriptor `open` just returned, closed once.
        unsafe { libc::close(fd) };
        return 0;
    }
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// One page holding `bytes` from its start, then given the protection `prot`. The page is unmapped
/// when this drops.
struct UnderProtection {
    page: *mut libc::c_void,
    size: usize,
}

impl UnderProtection {
    fn new(bytes: &[u8], prot: libc::c_int) -> UnderProtection {
        // SAFETY: `sysconf` reads a constant of the system and has no precondition.
        let size =
            usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page size");
        assert!(bytes.len() <= size);
        // SAFETY: a fresh anonymous mapping, which nothing else refers to.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED, "map a page");
        let held = UnderProtection { page, size };
        // SAFETY: the destination is the start of the page just mapped, writable and at least
        // `bytes.len()` long, and the source is a distinct slice.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), held.start(), bytes.len()) };
        // SAFETY: the page just mapped, which nothing else points into.
        let protected = unsafe { libc::mprotect(page, size, prot) };
        assert_eq!(protected, 0, "protect the page");
        held
    }

    fn start(&self) -> *mut u8 {
        self.page.cast()
    }
}

impl Drop for UnderProtection {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, whole.
        unsafe { libc::munmap(self.page, self.size) };
    }
}

/// A path the kernel's own copy reads is never read as no path at all, whatever the protection of
/// the page holding it: that would leave a call the kernel goes on to run with no name, an open
/// allowed unexamined and an exec given the mode's default. Where it is read, it is read whole. The
/// kernel reads a page the target can write but not read, which is where a read honouring the
/// protections stops; the premise asserts it does, so the check is not met by every shape being
/// skipped.
#[test]
fn a_path_the_kernels_copy_reads_is_read_whatever_its_pages_protection() {
    let me = std::process::id();
    let name = b"/nonexistent/sbx-a-path-the-kernel-reads";
    let mut held = name.to_vec();
    held.push(0);
    let shapes = [
        ("PROT_READ", libc::PROT_READ),
        ("PROT_WRITE", libc::PROT_WRITE),
        ("PROT_EXEC", libc::PROT_EXEC),
        ("PROT_WRITE | PROT_EXEC", libc::PROT_WRITE | libc::PROT_EXEC),
        ("PROT_NONE", libc::PROT_NONE),
    ];
    let mut read_by_the_kernel = Vec::new();
    for (shape, prot) in shapes {
        let page = UnderProtection::new(&held, prot);
        // ENOENT says the kernel read the whole name and looked it up; a fault says it read
        // nothing, and what this supervisor reads there is not held against it.
        if kernel_open_errno(page.start()) != libc::ENOENT {
            continue;
        }
        read_by_the_kernel.push(shape);
        match read_path_bytes(me, page.start() as u64, None) {
            Some(Ok(read)) => assert_eq!(read, name.to_vec(), "{shape}: read whole"),
            Some(Err(_)) => {}
            None => panic!("{shape}: the kernel's copy reads this name, and it read as none"),
        }
    }
    assert!(
        read_by_the_kernel.contains(&"PROT_WRITE"),
        "the kernel reads a name from a page the target can write but not read: \
         {read_by_the_kernel:?}"
    );
}

/// A target whose memory this supervisor opened and could not read at the address is answered as
/// the kernel answers a pathname it faults on, rather than read as no path at all: the open is
/// refused with `EFAULT` and not allowed unexamined, and the exec is refused rather than given the
/// mode's default. The address is 0, mapped in no process, so the premise is the kernel's own
/// `EFAULT` on the same pointer.
#[test]
fn memory_opened_and_not_read_at_the_address_is_answered_as_the_kernel_faults() {
    let me = std::process::id();
    assert_eq!(kernel_open_errno(std::ptr::null()), libc::EFAULT);
    assert_eq!(read_path_bytes(me, 0, None), Some(Err(libc::EFAULT)));

    let armed = DecidingParts::with_lens();
    assert!(
        matches!(
            open_name(true, &armed.undecidable, me, 0, None),
            OpenName::Unterminated(libc::EFAULT)
        ),
        "the open is answered with the kernel's errno, not allowed unexamined"
    );
    assert_eq!(armed.undecidable.open.load(Ordering::Relaxed), 0);

    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let parts = DecidingParts::new();
    assert_eq!(
        decided(exec_verdict(
            &parts.cx(&policy),
            &[],
            me,
            libc::AT_FDCWD,
            0,
            0,
            None
        )),
        (Verdict::Deny, "<unterminated>".to_string()),
        "the exec is refused, not given the mode's default"
    );
    assert_eq!(parts.undecidable.exec.load(Ordering::Relaxed), 0);
}

/// An `argv` word the read stops short of its NUL is not decided as the prefix it read: the kernel
/// copies the whole word from the target's memory, which reaches pages this read may not, and a
/// loader run on that word runs a program the prefix does not name. The list is left unestablished
/// instead, which a loader's exec is refused on.
#[test]
fn an_argv_word_read_short_of_its_nul_leaves_the_list_unestablished() {
    let me = std::process::id();
    let word = AtTheEdge::new(b"/usr/bin/tru");
    let argv: [u64; 2] = [word.start() as u64, 0];
    assert_eq!(read_argv(me, argv.as_ptr() as u64, None), None);

    // The control: the same list with the word whole is read.
    let whole = b"/usr/bin/true\0";
    let argv: [u64; 2] = [whole.as_ptr() as u64, 0];
    assert_eq!(
        read_argv(me, argv.as_ptr() as u64, None),
        Some((vec![b"/usr/bin/true".to_vec()], true))
    );
}

/// A `memfd_secret` page holding `bytes` from its start, or from `at` bytes before its start where
/// an ordinary page comes first. Unmapped and closed when this drops.
struct SecretPage {
    base: *mut libc::c_void,
    len: usize,
    start: *mut u8,
    fd: libc::c_int,
}

impl SecretPage {
    /// `None` where this host gives no secret memory, which leaves nothing to test.
    fn new(bytes: &[u8], at: usize) -> Option<SecretPage> {
        // SAFETY: `sysconf` reads a constant of the system and has no precondition.
        let size =
            usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page size");
        assert!(at <= size && bytes.len() <= size);
        // SAFETY: `memfd_secret` takes one flags word and returns a descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
        let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0)?;
        // SAFETY: the descriptor just returned, sized once.
        let sized = unsafe { libc::ftruncate(fd, size as libc::off_t) };
        let len = if at == 0 { size } else { 2 * size };
        // SAFETY: a fresh mapping of `len` bytes, which nothing else refers to.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED, "map the pages");
        // SAFETY: the last page of the mapping just made, replaced by the secret memory.
        let secret = unsafe {
            libc::mmap(
                base.cast::<u8>().add(len - size).cast(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                0,
            )
        };
        if sized != 0 || secret == libc::MAP_FAILED {
            // SAFETY: the mapping and the descriptor made above, released once.
            unsafe {
                libc::munmap(base, len);
                libc::close(fd);
            }
            return None;
        }
        // SAFETY: `at` bytes before the secret page lie in the ordinary page before it, and the
        // page after holds the rest; both are mapped and writable.
        let start = unsafe { base.cast::<u8>().add(len - size - at) };
        // SAFETY: `start` has `bytes.len()` writable bytes behind it, and the source is a distinct
        // slice.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), start, bytes.len()) };
        Some(SecretPage {
            base,
            len,
            start,
            fd,
        })
    }
}

impl Drop for SecretPage {
    fn drop(&mut self) {
        // SAFETY: the mapping and the descriptor `new` made, released once.
        unsafe {
            libc::munmap(self.base, self.len);
            libc::close(self.fd);
        }
    }
}

/// A name a cage keeps in `memfd_secret` memory is read by the kernel's copy and not by this
/// supervisor's, so the call is refused rather than read as no name: an open allowed unexamined and
/// an exec given the mode's default would let a cage run, under `enforce`, a program a rule denies.
/// An `argv` word that runs into such memory is not decided on the part before it. The premise is
/// the kernel's own lookup of the name, which a missing file answers with `ENOENT`.
#[test]
fn a_name_held_in_secret_memory_is_refused_rather_than_read_as_none() {
    let me = std::process::id();
    let named = b"/nonexistent/sbx-held-in-secret-memory\0";
    let Some(secret) = SecretPage::new(named, 0) else {
        skip_incapable!("skipping: this host gives no memfd_secret memory");
        return;
    };
    assert_eq!(
        kernel_open_errno(secret.start),
        libc::ENOENT,
        "the kernel's copy reads the name"
    );
    assert_eq!(
        read_path_bytes(me, secret.start as u64, None),
        Some(Err(libc::EFAULT))
    );

    let armed = DecidingParts::with_lens();
    assert!(
        matches!(
            open_name(true, &armed.undecidable, me, secret.start as u64, None),
            OpenName::Unterminated(libc::EFAULT)
        ),
        "the open is refused, not allowed unexamined"
    );

    let denied = "/nonexistent/sbx-held-in-secret-memory".to_string();
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[denied]);
    let parts = DecidingParts::new();
    assert_eq!(
        decided(exec_verdict(
            &parts.cx(&policy),
            &[],
            me,
            libc::AT_FDCWD,
            secret.start as u64,
            0,
            None
        ))
        .0,
        Verdict::Deny,
        "a program a rule denies is refused, not allowed as unmatched"
    );

    let straddling = SecretPage::new(b"/nonexistent/sbx-straddling\0", 5).expect("as above");
    assert_eq!(
        kernel_open_errno(straddling.start),
        libc::ENOENT,
        "the kernel's copy reads the word across the boundary"
    );
    let argv: [u64; 2] = [straddling.start as u64, 0];
    assert_eq!(
        read_argv(me, argv.as_ptr() as u64, None),
        None,
        "a word cut where secret memory starts is not decided as `/none`"
    );
}

/// Bytes with no NUL in reach are not a path, and are read as the errno the kernel fails the call
/// with rather than as a name made of what was there: `EFAULT` where they stop at memory nothing
/// can read, `ENAMETOOLONG` where they fill `PATH_MAX`. Each premise is the kernel's own answer,
/// asked on the same memory.
#[test]
fn a_path_with_no_nul_in_reach_reads_as_the_errno_the_kernel_fails_it_with() {
    let me = std::process::id();

    // The control: a path that runs from one mapped page into the next is read whole.
    // SAFETY: `sysconf` reads a constant of the system and has no precondition.
    let size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page size");
    let mut span = vec![0u8; 3 * size];
    let boundary = size - (span.as_ptr() as usize % size);
    let path = b"/tmp/across-a-page-boundary";
    let at = boundary - 10;
    span[at..at + path.len()].copy_from_slice(path);
    assert_eq!(
        read_path_bytes(me, span[at..].as_ptr() as u64, None),
        Some(Ok(path.to_vec())),
        "a path is read across a page boundary, so a read that stops short has met memory it \
         cannot read"
    );

    let edge = AtTheEdge::new(b"/tmp/unterminated");
    assert_eq!(kernel_open_errno(edge.start()), libc::EFAULT);
    assert_eq!(
        read_path_bytes(me, edge.start() as u64, None),
        Some(Err(libc::EFAULT)),
        "bytes that stop at unmapped memory name no file: the kernel faults on them"
    );
    assert_eq!(
        read_exec_path(me, edge.start() as u64, None),
        ExecName::Unterminated(libc::EFAULT)
    );

    let mut long = vec![b'a'; libc::PATH_MAX as usize + 100];
    long.push(0);
    assert_eq!(kernel_open_errno(long.as_ptr()), libc::ENAMETOOLONG);
    assert_eq!(
        read_path_bytes(me, long.as_ptr() as u64, None),
        Some(Err(libc::ENAMETOOLONG)),
        "a window of `PATH_MAX` bytes with no NUL in it holds no path the kernel takes"
    );
}

/// And neither decision acts on such bytes. The open lens answers the kernel's errno instead of
/// deciding, scanning or creating under a name the cage never finished writing, and instead of
/// allowing the open unexamined, which would leave a sibling the time to write the NUL before the
/// kernel's own read. The exec decision refuses with the same errno, rather than deciding under
/// those bytes or taking the mode's default, and announces nothing, since no rule refused.
#[test]
fn an_open_or_an_exec_of_a_path_with_no_nul_in_reach_is_refused_as_the_kernel_would() {
    let me = std::process::id();
    let edge = AtTheEdge::new(b"/tmp/unterminated");

    let armed = DecidingParts::with_lens();
    assert!(
        matches!(
            open_name(true, &armed.undecidable, me, edge.start() as u64, None),
            OpenName::Unterminated(libc::EFAULT)
        ),
        "the open is answered with the kernel's errno, not decided under the bytes read"
    );
    assert_eq!(
        armed.undecidable.open.load(Ordering::Relaxed),
        0,
        "and it is not one the lens could not examine"
    );

    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let parts = DecidingParts::new();
    let decided = exec_verdict(
        &parts.cx(&policy),
        &[],
        me,
        libc::AT_FDCWD,
        edge.start() as u64,
        0,
        None,
    );
    assert_eq!(
        (decided.verdict, decided.because),
        (Verdict::Deny, Because::Unterminated(libc::EFAULT)),
        "an empty denylist allows what it reads a name for, so only a refusal here shows the bytes \
         were not taken as one"
    );
    assert_eq!(
        deny_errno(decided.because, me, decided.carried.as_ref()),
        libc::EFAULT,
        "the refusal answers with the kernel's errno"
    );
    assert_eq!(
        refusal_detail(decided.because, "", &policy),
        None,
        "and is not announced as a refusal of a program"
    );
}

/// The same rule on the other reader: a target named by its **descriptor**.
///
/// `execveat(fd, "", …, AT_EMPTY_PATH)` — what glibc's `fexecve` issues — carries an empty
/// pathname, so the program is read from the descriptor's own `/proc` link. That link is bytes
/// like any other path, and a lossy conversion of it would hand the policy, and the ring, a
/// program that is not the one behind the descriptor.
#[test]
fn a_target_named_by_its_descriptor_is_refused_rather_than_substituted() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let dir = TmpDir::new();
    let plain = std::fs::canonicalize(dir.path())
        .expect("canonical fixture root")
        .join("plain.bin");
    std::fs::write(&plain, b"x").expect("write the control fixture");
    let odd = std::fs::canonicalize(dir.path())
        .expect("canonical fixture root")
        .join(OsStr::from_bytes(b"odd\xff.bin"));
    std::fs::write(&odd, b"x").expect("write the fixture");

    // An empty pathname at a readable address: the path read succeeds and yields nothing, which
    // is what sends the decision to the descriptor's link.
    let empty: [u8; 1] = [0];
    let me = std::process::id();
    let allowed = plain.to_str().expect("utf-8 control path").to_string();
    let policy = ProcPolicy::new(ProcMode::Confine, std::slice::from_ref(&allowed), &[]);
    let parts = DecidingParts::new();

    // The control arm, so this cannot be satisfied by a reader that names nothing at all: a
    // descriptor-named target the allowlist holds still runs.
    let plain_fd = std::fs::File::open(&plain).expect("hold the control fixture");
    assert_eq!(
        decided(exec_verdict(
            &parts.cx(&policy),
            &[],
            me,
            plain_fd.as_raw_fd(),
            empty.as_ptr() as u64,
            0,
            None
        )),
        (Verdict::Allow, allowed.clone()),
        "a target named through its descriptor is still decided by that name"
    );
    assert_eq!(parts.undecidable.exec.load(Ordering::Relaxed), 0);

    let odd_fd = std::fs::File::open(&odd).expect("hold the fixture");
    assert_eq!(
        decided(exec_verdict(
            &parts.cx(&policy),
            &[],
            me,
            odd_fd.as_raw_fd(),
            empty.as_ptr() as u64,
            0,
            None
        )),
        (
            Verdict::Deny,
            plain
                .with_file_name("odd\\xff.bin")
                .to_str()
                .expect("utf-8 fixture root")
                .to_string()
        ),
        "a link whose bytes no name can carry must be refused, not decided and recorded under the \
         same path with those bytes replaced"
    );
    assert_eq!(
        parts.undecidable.exec.load(Ordering::Relaxed),
        0,
        "and it is not a read that did not work"
    );
}

/// An exec whose name is no text is refused wherever a rule could have spoken about it.
///
/// The bytes are read, so this is not a target the supervisor could not reach: a directory whose
/// name carries one such byte costs a cage a `mkdir`, and `<that directory>/../bin/sh` names the
/// shell the kernel runs. Taking the mode's default there would run a denied program. Both ways a
/// name arrives are held: the path the syscall carries, and the link of the descriptor an
/// `execveat` names its target by, to a file and to a `memfd`, whose name costs no directory.
#[test]
fn an_execve_named_in_bytes_that_are_no_text_is_refused_where_the_policy_decides_anything() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let dir = TmpDir::new();
    let odd = std::fs::canonicalize(dir.path())
        .expect("canonical fixture root")
        .join(OsStr::from_bytes(b"odd\xff.bin"));
    std::fs::write(&odd, b"x").expect("write the fixture");
    let held = std::fs::File::open(&odd).expect("hold the fixture");
    // SAFETY: a live NUL-terminated name and one flags word; the call returns a descriptor or -1.
    let memfd = unsafe { libc::memfd_create(c"odd\xff.mem".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(memfd >= 0, "a memfd: {}", std::io::Error::last_os_error());
    // SAFETY: memfd is a fresh descriptor the OwnedFd takes sole ownership of.
    let memfd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(memfd) };
    let mut path = odd.as_os_str().as_bytes().to_vec();
    path.push(0);
    let empty = [0u8; 1];
    let me = std::process::id();

    let rule = ["/bin/nonexistent".to_string()];
    let enforce = ProcPolicy::new(ProcMode::Enforce, &[], &rule);
    let allowing = ProcPolicy::new(ProcMode::Enforce, &rule, &[]);
    let ask = ProcPolicy::new(ProcMode::Ask, &[], &[]);
    let confine = ProcPolicy::new(ProcMode::Confine, &[], &[]);
    let nothing = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    for (what, policy, live, expected) in [
        ("a deny rule", &enforce, None, Verdict::Deny),
        ("an allow rule", &allowing, None, Verdict::Deny),
        ("ask", &ask, None, Verdict::Deny),
        ("confine", &confine, None, Verdict::Deny),
        ("no rule", &nothing, None, Verdict::Allow),
        ("a live rule", &nothing, Some("curl"), Verdict::Deny),
    ] {
        let by_link = empty.as_ptr() as u64;
        for (form, dirfd, addr, named) in [
            (
                "its path",
                libc::AT_FDCWD,
                path.as_ptr() as u64,
                "/odd\\xff.bin",
            ),
            ("its descriptor", held.as_raw_fd(), by_link, "/odd\\xff.bin"),
            (
                "its memfd",
                memfd.as_raw_fd(),
                by_link,
                "/memfd:odd\\xff.mem (deleted)",
            ),
        ] {
            let parts = DecidingParts::new();
            if let Some(rule) = live {
                parts.overlay.remember(Verdict::Deny, rule, Held::Session);
            }
            let Decided {
                verdict,
                shown,
                carried,
                because,
            } = exec_verdict(&parts.cx(policy), &[], me, dirfd, addr, 0, None);
            assert_eq!(verdict, expected, "under {what}, named by {form}");
            if expected == Verdict::Deny {
                assert_eq!(because, Because::Unnameable);
                assert_eq!(deny_errno(because, me, carried.as_ref()), libc::EPERM);
                let said = refusal_detail(because, "", policy).expect("a refusal is announced");
                assert!(said.contains("not UTF-8"), "and says what refused: {said}");
            }
            assert!(
                shown.ends_with(named),
                "under {what}, named by {form}: recorded with the byte spelled out, which is \
                 neither the name of another file nor a target that could not be read: {shown}"
            );
            assert_eq!(
                parts.undecidable.exec.load(Ordering::Relaxed),
                0,
                "under {what}, named by {form}: its name was read, so it is not counted with the \
                 targets that were not"
            );
        }
    }
}

/// What a refusal of such a name answers with is asked of the bytes: an absence only for a path
/// the caller's walk ends nowhere on, which is what keeps a name lookup walking.
#[test]
fn the_errno_of_a_name_that_is_no_text_is_an_absence_only_where_nothing_is_there() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = TmpDir::new();
    let there = dir.path().join(OsStr::from_bytes(b"there\xff"));
    std::fs::write(&there, b"x").expect("write the fixture");
    let absent = dir.path().join(OsStr::from_bytes(b"absent\xff"));
    let me = std::process::id();
    for (name, expected) in [
        (there.as_os_str().as_bytes(), libc::EPERM),
        (absent.as_os_str().as_bytes(), libc::ENOENT),
        (b"absent\xff", libc::ENOENT),
        (b"/proc/self/absent\xff", libc::ENOENT),
        (b"/proc/thread-self/absent\xff", libc::ENOENT),
        (b"/proc/selfish\xff", libc::ENOENT),
    ] {
        assert_eq!(
            refusal_errno(me, Some(&(libc::AT_FDCWD, name.to_vec()))),
            expected,
            "{}",
            name.escape_ascii()
        );
    }
}

#[test]
fn a_file_whose_content_matches_is_refused_at_the_open() {
    need_host_programs!("/bin/cat");
    let dir = TmpDir::new();
    let secret = dir.join("carries.txt");
    std::fs::write(&secret, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");

    let (code, out) = run_with_open_lens(
        &["/bin/cat", secret.to_str().expect("utf-8 fixture path")],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );

    assert_ne!(
        code,
        Some(0),
        "reading a file whose content matches must fail, not succeed quietly: {out}"
    );
    assert!(
        !out.contains("sk-ABC123DEF456GHI789"),
        "not one byte of the matched content may reach the cage: {out}"
    );
    assert!(
        out.contains("Permission denied"),
        "the refusal must surface as the open's own errno: {out}"
    );
}

#[test]
#[ignore = "measurement, not an assertion"]
fn measure_lens_end_to_end() {
    let dir = TmpDir::new();
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).expect("make the tree");
    let body =
        "fn resolve(path: &Path) -> Option<PathBuf> { path.canonicalize().ok() }\n".repeat(430); // ~30 KiB per file
    for i in 0..200 {
        std::fs::write(tree.join(format!("f{i}.rs")), &body).expect("write a file");
    }
    let target = tree.to_str().expect("utf-8 path").to_string();

    let t0 = std::time::Instant::now();
    let bare = std::process::Command::new("/bin/grep")
        .args(["-rl", "nothing-matches-this", &target])
        .output()
        .expect("run grep");
    let bare_ms = t0.elapsed();
    assert!(!bare.status.success() || bare.stdout.is_empty());

    let t1 = std::time::Instant::now();
    let (code, _) = run_with_open_lens(
        &["/bin/grep", "-rl", "nothing-matches-this", &target],
        &[r"sk-[A-Za-z0-9]{12,}", r"AKIA[0-9A-Z]{16}"],
        &tree,
    );
    let lens_ms = t1.elapsed();
    assert_eq!(code, bare.status.code(), "both walks read the same files");

    println!(
        "200 files x 30 KiB — bare={bare_ms:>8.2?}  lens={lens_ms:>8.2?}  ratio={:.1}x  code={code:?}",
        lens_ms.as_secs_f64() / bare_ms.as_secs_f64()
    );
}

#[test]
fn a_symlink_to_matching_content_is_refused_like_its_target() {
    need_host_programs!("/bin/cat");
    let dir = TmpDir::new();
    let secret = dir.join("carries.txt");
    std::fs::write(&secret, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");
    let link = dir.join("innocent.txt");
    std::os::unix::fs::symlink(&secret, &link).expect("link the fixture");

    let (code, out) = run_with_open_lens(
        &["/bin/cat", link.to_str().expect("utf-8 fixture path")],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );

    assert_ne!(
        code,
        Some(0),
        "the kernel is about to follow this link, so the scan must follow it too — otherwise \
         one `ln -s` walks around the lens: {out}"
    );
    assert!(
        !out.contains("sk-ABC123DEF456GHI789"),
        "no byte of the linked-to content may reach the cage: {out}"
    );
}

/// The errno rule reports the file's failures and never this process's.
///
/// Written against literals rather than against the function's own list: a test that asks the
/// rule what the rule says would accept any list, including an empty one. The refused half is
/// the half that matters — each of these three is a way *this* process can fail to open a path
/// the cage had every right to open, and reporting one to the cage would deny that open and
/// blame the caller's own descriptors for it.
#[test]
fn an_errno_about_this_process_is_never_reported_as_the_files() {
    for e in [
        libc::EROFS,
        libc::EACCES,
        libc::EPERM,
        libc::ENXIO,
        libc::ELOOP,
        libc::ENOTDIR,
        libc::EISDIR,
        libc::ENOENT,
        libc::ETXTBSY,
    ] {
        assert!(
            errno_describes_the_file(e),
            "errno {e} describes the file and is the cage's answer"
        );
    }
    for e in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
        assert!(
            !errno_describes_the_file(e),
            "errno {e} describes the supervisor, and the cage must not be told it"
        );
    }
}

/// One vanished notification is not the end of supervision.
///
/// `SECCOMP_IOCTL_NOTIF_RECV` answers `ENOENT` when the kernel woke this thread for a request
/// that has since left `SECCOMP_NOTIFY_INIT` — its target was killed between the wake and the
/// notification lock. The listener is untouched. Treating it as a hang-up would end the run's
/// supervision on one process reaped at the wrong instant, and a cage can arrange that instant
/// (`fork`; the child `execve`s, the parent kills it) as easily as a `timeout`-wrapped build step
/// reaches it by accident. After it, every notified `execve` in the cage would meet a filter with
/// no supervisor and fail `ENOSYS` — the session would die with nothing saying why.
///
/// Written against literals rather than against the function's own list, so a rule that decided
/// nothing would not pass by agreeing with itself.
#[test]
fn a_vanished_notification_does_not_end_supervision_for_the_rest_of_the_run() {
    for e in [libc::ENOENT, libc::EINTR] {
        assert!(
            !recv_ends_supervision(e),
            "errno {e} describes one notification that is no longer there, not a listener that \
             is gone"
        );
    }
    for e in [libc::EBADF, libc::ENOTTY] {
        assert!(
            recv_ends_supervision(e),
            "errno {e} describes a descriptor this loop cannot receive from at all"
        );
    }
}

/// The hang-up is a fact the poll reports, and the loop reads it there.
///
/// The receive's errno does not stand for the end of supervision, so something else has to say when
/// the cage's filter has no tasks left: `POLLHUP`, which the kernel raises on a seccomp listener
/// once its filter's user count reaches zero. That is why the poll returns the events rather than a
/// verdict on them — and why the loop takes `POLLIN` first, so a notification pending alongside the
/// hang-up is still decided rather than dropped.
///
/// A pipe stands in for the listener: it raises the same two events, and unlike a seccomp
/// listener it can be brought to each of them on a host that cannot sandbox at all.
#[test]
fn the_poll_tells_a_hang_up_apart_from_something_to_read() {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a live two-element array, which is what `pipe2` fills. `O_CLOEXEC`, or a
    // child a neighbouring test starts would hold the write end past its `exec`, for as long as it
    // runs, and the hang-up this test closes it to raise would not come.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "the pipe opens"
    );
    let (read_end, write_end) = (fds[0], fds[1]);

    assert_eq!(
        poll_events(read_end, 0),
        0,
        "a descriptor with nothing on it and its peer still there reports neither, and the loop \
         goes round to re-check its stop flag"
    );

    // A byte, then the peer closes: both events at once, and the readable one is the one the
    // loop must act on.
    let one = [7u8; 1];
    // SAFETY: writes one byte from a live local into this test's own descriptor.
    assert_eq!(unsafe { libc::write(write_end, one.as_ptr().cast(), 1) }, 1);
    close_owned(write_end);
    // Waited for rather than read once: a neighbouring test's fork may still hold a copy of the
    // write end ([`crate::testutil::FORK_WINDOW`]). Once every copy is gone the hang-up stays, so
    // the check after the drain below reads it once.
    let mut both = 0;
    crate::testutil::once_forks_let_go(|| {
        both = poll_events(read_end, 0);
        both & libc::POLLHUP != 0
    });
    assert_ne!(both & libc::POLLIN, 0, "the byte is still there to be read");
    assert_ne!(
        both & libc::POLLHUP,
        0,
        "and the peer is gone, so both are reported at once"
    );

    // Drained: the hang-up is now all there is, which is what ends the loop.
    let mut byte = [0u8; 1];
    // SAFETY: reads one byte into a live local from this test's own descriptor.
    assert_eq!(
        unsafe { libc::read(read_end, byte.as_mut_ptr().cast(), 1) },
        1
    );
    let hup = poll_events(read_end, 0);
    assert_eq!(hup & libc::POLLIN, 0, "nothing left to read");
    assert_ne!(hup & libc::POLLHUP, 0, "and the hang-up still stands");

    close_owned(read_end);
}

/// And the rule reaches the cage through the constructor, so a site that reports a refusal
/// cannot skip it by being written later.
#[test]
fn a_refusal_never_carries_an_errno_about_the_supervisor() {
    assert_eq!(OpenOutcome::failed(libc::ENOENT).errno, Some(libc::ENOENT));
    assert_eq!(OpenOutcome::failed(libc::EMFILE).errno, Some(libc::EACCES));
    assert_eq!(OpenOutcome::failed(libc::ENOMEM).errno, Some(libc::EACCES));
}

#[test]
fn a_fifo_does_not_wedge_the_supervisor() {
    need_host_programs!("/bin/cat", "/bin/sh", "/usr/bin/timeout");
    let dir = TmpDir::new();
    let fifo = dir.join("pipe");
    crate::testutil::make_fifo(&fifo);
    let clean = dir.join("ordinary.txt");
    std::fs::write(&clean, b"read after the fifo\n").expect("write the fixture");

    // A *reader* on a FIFO with no writer is what blocks — `<>` would block nobody and prove
    // nothing. The payload therefore issues a plain `O_RDONLY` open under `timeout`, so it parks
    // in that open and then gives up on its own rather than leaking a process that holds the
    // harness's pipe. The supervisor is notified of that same open: if it parked with it, the
    // read that follows would never be decided. The harness decides on the thread that watches its
    // own deadline, which would be parked as well, so the whole run is bounded from outside.
    let script = format!(
        "/usr/bin/timeout 1 /bin/cat {} >/dev/null 2>&1; /bin/cat {}",
        sh_word(&fifo),
        sh_word(&clean)
    );
    let root = dir.join(".");
    let (code, out) = crate::testutil::returns_within(
        Duration::from_secs(90),
        "a run whose payload opens a FIFO nobody writes to",
        move || {
            run_with_open_lens(
                &["/bin/sh", "-c", &script],
                &[r"sk-[A-Za-z0-9]{12,}"],
                &root,
            )
        },
    );

    assert_eq!(
        code,
        Some(0),
        "an open on a FIFO must not wedge the one thread every other open queues behind: {out}"
    );
    assert!(
        out.contains("read after the fifo"),
        "the open after the FIFO must still be decided: {out}"
    );
}

/// The same hazard on the exec side: an `execve` that names a FIFO is decided, not waited on.
///
/// The target's `#!` line is read before the call is answered, on the thread every notified open
/// and `execve` of the cage is queued behind. A FIFO nobody writes to holds a reader's open until a
/// writer comes, so naming one, by its path or by a descriptor held on it, would stop every later
/// decision of that cage, and the teardown that joins the thread would wait with them.
#[test]
fn an_execve_of_a_fifo_is_decided_not_waited_on() {
    use std::os::unix::io::AsRawFd;
    let dir = TmpDir::new();
    let fifo = std::fs::canonicalize(dir.path())
        .expect("canonical fixture root")
        .join("pipe");
    crate::testutil::make_fifo(&fifo);
    let named = fifo.to_str().expect("utf-8 fixture path").to_string();
    // A policy the read can change, with the target allowed: a `deny` would settle the call before
    // the head is read, and so would a policy that governs nothing.
    let policy = ProcPolicy::new(ProcMode::Confine, std::slice::from_ref(&named), &[]);
    // Held `O_PATH`, so this test is no writer that would let a blocking open through.
    let held = super::open_probe(&fifo).expect("hold the FIFO");
    let me = std::process::id();
    let decide = |dirfd: libc::c_int, path: &str, what: &str| {
        let policy = policy.clone();
        let path = std::ffi::CString::new(path).expect("a path without NUL");
        crate::testutil::returns_within(Duration::from_secs(5), what, move || {
            let parts = DecidingParts::new();
            let addr = path.as_ptr() as u64;
            decided(exec_verdict(
                &parts.cx(&policy),
                &[],
                me,
                dirfd,
                addr,
                0,
                None,
            ))
        })
    };

    // Allowed, and left to the kernel, which answers `EACCES` to an `execve` of anything that is
    // not a regular file: there is no `#!` line for a rule to be decided against.
    assert_eq!(
        decide(
            libc::AT_FDCWD,
            &named,
            "an execve naming a FIFO by its path"
        ),
        (Verdict::Allow, named.clone())
    );
    assert_eq!(
        decide(
            held.as_raw_fd(),
            "",
            "an execve naming a FIFO by a descriptor"
        ),
        (Verdict::Allow, named.clone())
    );
}

#[test]
fn a_file_whose_content_does_not_match_is_read_normally() {
    need_host_programs!("/bin/cat");
    let dir = TmpDir::new();
    let clean = dir.join("ordinary.txt");
    std::fs::write(&clean, b"just ordinary prose, no credential here\n")
        .expect("write the fixture");

    let (code, out) = run_with_open_lens(
        &["/bin/cat", clean.to_str().expect("utf-8 fixture path")],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );

    assert_eq!(
        code,
        Some(0),
        "a file the patterns do not match must read as it always did: {out}"
    );
    assert!(
        out.contains("just ordinary prose"),
        "the content must arrive intact: {out}"
    );
}

#[test]
fn wrap_command_prepends_the_shim_positionally() {
    let cmd = vec![OsString::from("node"), OsString::from("agent.js")];
    let out = wrap_command(cmd.clone(), false);
    assert_eq!(
        out,
        vec![
            OsString::from(SHIM_CAGE_PATH),
            OsString::from(NOTIF_SOCK_CAGE_PATH),
            OsString::from("--"),
            OsString::from("node"),
            OsString::from("agent.js"),
        ]
    );
}

#[test]
fn the_open_lens_flag_rides_before_the_separator() {
    let cmd = vec![OsString::from("node"), OsString::from("agent.js")];
    let out = wrap_command(cmd, true);
    assert_eq!(
        out,
        vec![
            OsString::from(SHIM_CAGE_PATH),
            OsString::from(NOTIF_SOCK_CAGE_PATH),
            OsString::from(OPEN_LENS_FLAG),
            OsString::from("--"),
            OsString::from("node"),
            OsString::from("agent.js"),
        ],
        "the flag must sit between the socket and `--`, where the shim parses its flags: \
         after the separator it would be handed to the payload as an argument instead"
    );
}

/// A descriptor handed over `SCM_RIGHTS` arrives close-on-exec.
///
/// The one that actually crosses this socket is the seccomp **notification listener**, so a
/// descriptor left inheritable is inherited by every process the supervisor later
/// `fork`+`exec`s — nix, bwrap, and the third-party programs a broker or signer plugin runs.
///
/// Any of them could then answer the cage's `execve` notifications, which is the whole of exec
/// enforcement. Asserted against a plain pipe rather than a real listener so it runs everywhere:
/// a listener needs a live seccomp filter, and a test needing a cage does not run on the hosted
/// runner — which is exactly how a guard goes untested while looking green.
#[test]
fn a_descriptor_received_over_the_handoff_socket_is_close_on_exec() {
    let (tx, rx) = UnixStream::pair().expect("socketpair");
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a live two-element array, which is what `pipe2` writes. `O_CLOEXEC` on the
    // ends sent is the sender's own flag, which `SCM_RIGHTS` does not carry: the received number's
    // flag is the receiver's alone.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe"
    );
    let (r, w) = (fds[0], fds[1]);

    send_fd(&tx, r);
    let got = recv_fd_raw(&rx).expect("receive the descriptor");

    // SAFETY: `got` is a live descriptor this test owns; F_GETFD only reads its flags.
    let flags = unsafe { libc::fcntl(got, libc::F_GETFD) };
    assert!(flags >= 0, "F_GETFD failed");
    assert!(
        flags & libc::FD_CLOEXEC != 0,
        "the received descriptor is inheritable — it would survive into every process the \
         supervisor spawns, seccomp notification listener included"
    );

    close_owned(got);
    close_owned(r);
    close_owned(w);
}

/// Hand one descriptor over a connected stream, the way the shim does — the impostor's half of
/// the handoff, so a test can be the thing the supervisor must not believe.
fn send_fd(stream: &UnixStream, fd: libc::c_int) {
    use std::os::unix::io::AsRawFd;
    let mut dummy: u8 = b'x';
    let mut iov = libc::iovec {
        iov_base: &mut dummy as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = CmsgBuf::zeroed();
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr();
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as _;
    // SAFETY: the control buffer is live, sized for one cmsg header plus one descriptor, and
    // aligned for a `cmsghdr` ([`CmsgBuf`]).
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cmsg.is_null(), "the control buffer holds no header");
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const libc::c_int as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::c_int>(),
        );
        assert!(
            libc::sendmsg(stream.as_raw_fd(), &msg, 0) >= 0,
            "the impostor's handoff must reach the socket"
        );
    }
}

/// The handoff socket is bound into the cage, so the first connection is not necessarily the
/// shim's. A descriptor that is not a notification listener is refused, and refusing it does
/// not end the wait: the shim's own handoff, right behind it, is still served.
///
/// Both halves matter. Without the check the supervisor takes the impostor's descriptor,
/// fails on its first `NOTIF_RECV` and brings the launch down — a refusal anything in the cage
/// could trigger against its own session. With the check but without the loop, the refusal
/// itself ends the wait, which is the same outcome by a shorter route.
#[test]
fn a_handoff_that_is_not_the_shims_is_refused_without_ending_the_wait() {
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");

    // What the cage can do: connect first, and hand over a descriptor of its choosing.
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: a two-element array is what `pipe2` writes into.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "make a pipe"
    );
    let (read_end, write_end) = (fds[0], fds[1]);
    assert!(
        !is_notif_listener(read_end),
        "a pipe is not a notification listener, which is the whole premise"
    );
    let impostor = UnixStream::connect(&sock_path).expect("connect to the handoff socket");
    send_fd(&impostor, read_end);

    // ...and the real shim, queued right behind it.
    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path)
        .arg("--")
        .arg("/bin/true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = spawn_shim(&mut cmd);

    let stop = AtomicBool::new(false);
    let notif = accept_handoff(&listener, &stop).expect("the shim's handoff must be served");
    assert!(
        is_notif_listener(notif),
        "what the supervisor kept must be the shim's listener, not the impostor's pipe"
    );

    // The payload is parked in its `execve` notification with nobody answering; it is the
    // handoff this test is about, not the decision.
    let _ = child.kill();
    let _ = child.wait();
    close_owned(notif);
    close_owned(read_end);
    close_owned(write_end);
}

/// Lay the embedded shim down as an executable file and return its path. Its callers run
/// **this** binary — the one a launch binds into a cage — so a change to the shim's protocol or
/// its exit codes fails here rather than in a sandbox.
fn materialized_shim(dir: &TmpDir) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("proc-shim");
    std::fs::write(&path, crate::store::embedded_proc_shim()).expect("write the shim");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("make the shim executable");
    path
}

/// Start a freshly written executable, waiting out the `ETXTBSY` that a test binary writing and
/// spawning in parallel produces — see [`crate::testutil::spawn_past_etxtbsy`] for the race.
fn spawn_shim(cmd: &mut std::process::Command) -> std::process::Child {
    crate::testutil::spawn_past_etxtbsy(cmd)
}

/// A shim that asks to run `program`, in a process group of its own, and the notification descriptor
/// it handed over, which the caller closes. What the shim needs is written in `dir`.
fn asks_to_run(dir: &TmpDir, program: &str) -> (Reaped, libc::c_int) {
    use std::os::unix::process::CommandExt as _;
    let shim = materialized_shim(dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");
    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path)
        .arg("--")
        .arg(program)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    let mut child = Reaped(spawn_shim(&mut cmd));
    let notif = handed_over(&mut child.0, &listener).unwrap_or_else(|why| panic!("{why}"));
    (child, notif)
}

/// The code `child` exits with, or `None` for one still running after ten seconds or ended by a
/// signal.
fn code_within_ten_seconds(child: &mut Reaped) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.0.try_wait().expect("poll the payload") {
            return status.code();
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run the freshly written script at `path` once with no supervisor, waiting out the same
/// `ETXTBSY`, and check that it exits 7.
///
/// For a script a supervised run executes next. The shim makes that exec, where it cannot be
/// retried, and reports any refusal of it but `EPERM` as 127. One exec opens every script its `#!`
/// chain names, so once it has run none of them is still held open for writing.
fn settle_script(path: &std::path::Path) {
    let ran = crate::testutil::output_past_etxtbsy(&mut std::process::Command::new(path));
    assert_eq!(
        ran.status.code(),
        Some(7),
        "{} must run with no supervisor: {}",
        path.display(),
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// The wait [`spawn_shim`] makes is what keeps the tests below deterministic, so it is proved rather
/// than assumed: a descriptor held open for writing does refuse the exec, and releasing it lets the
/// very same spawn through.
#[test]
fn a_shim_held_open_for_writing_is_waited_out_rather_than_failed() {
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&shim)
        .expect("hold the shim open for writing");

    assert_eq!(
        std::process::Command::new(&shim)
            .stderr(std::process::Stdio::null())
            .spawn()
            .err()
            .and_then(|e| e.raw_os_error()),
        Some(libc::ETXTBSY),
        "a held-open executable must be refused, or this proves nothing"
    );

    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(writer);
    });
    let status = spawn_shim(std::process::Command::new(&shim).stderr(std::process::Stdio::null()))
        .wait()
        .expect("wait for the shim");
    assert_eq!(
        status.code(),
        Some(2),
        "the shim ran (and reported its usage) once the writer let go"
    );
}

/// Run the real shim against a real supervisor and return `(shim exit code, the ring)`.
///
/// The harness is the production shape: a listening socket the shim connects back to, the shim
/// `execvp`ing `payload`, and the parent running the real RECV → decide → SEND path. The
/// supervisor is the child's direct parent, which is what makes the `/proc/<pid>/mem` read
/// permitted under YAMA `ptrace_scope = 1` — the same relationship a launch has to its cage.
fn run_under_supervisor(
    payload: &[&str],
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
) -> (Option<i32>, Arc<ExecRing>) {
    // One notification: the shim's own exec of the payload. The shim's own launch happened
    // before the filter existed, so it never traps.
    run_under_supervisor_n(payload, policy, overlay, 1)
}

/// The same harness, serving `notifs` notifications instead of one — what a payload that goes on
/// to exec something itself needs.
fn run_under_supervisor_n(
    payload: &[&str],
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
    notifs: usize,
) -> (Option<i32>, Arc<ExecRing>) {
    run_under_supervisor_full(payload, policy, overlay, notifs, None)
}

/// The harness with the payload's `PATH` pinned, so a test about name lookup does not depend on
/// what the developer's own `PATH` happens to hold.
fn run_under_supervisor_full(
    payload: &[&str],
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
    notifs: usize,
    path: Option<&str>,
) -> (Option<i32>, Arc<ExecRing>) {
    run_under_supervisor_notified(
        payload,
        policy,
        overlay,
        notifs,
        path,
        &crate::sandbox::notify_sink::Notifier::disabled(),
    )
}

fn run_under_supervisor_notified(
    payload: &[&str],
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
    notifs: usize,
    path: Option<&str>,
    notifier: &crate::sandbox::notify_sink::Notifier,
) -> (Option<i32>, Arc<ExecRing>) {
    run_under_supervisor_binfmt(payload, policy, overlay, notifs, path, notifier, &[])
}

/// The same harness with `binfmt_misc` handlers supplied, which registering one for real would
/// need privilege this test does not have.
#[allow(clippy::too_many_arguments)]
fn run_under_supervisor_binfmt(
    payload: &[&str],
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
    notifs: usize,
    path: Option<&str>,
    notifier: &crate::sandbox::notify_sink::Notifier,
    binfmt: &[crate::proc_policy::BinfmtRule],
) -> (Option<i32>, Arc<ExecRing>) {
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");

    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path).arg("--").args(payload);
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    serve_under_supervisor(
        &mut cmd, &listener, policy, overlay, notifs, notifier, binfmt,
    )
    .unwrap_or_else(|why| panic!("{why}"))
}

/// The supervisor half of the harness: start `cmd`, take the shim's handoff from `listener`, and
/// answer `notifs` notifications. A program the payload runs past that count is refused by the
/// kernel (`ENOSYS`), the supervisor gone. The error is [`handed_over`]'s.
///
/// Apart from the command that produces them, because a payload needing a cage of its own builds a
/// different command and the same supervisor — a second copy of this loop would drift from the one
/// every other test measures.
#[allow(clippy::too_many_arguments)]
fn serve_under_supervisor(
    cmd: &mut std::process::Command,
    listener: &UnixListener,
    policy: &ProcPolicy,
    overlay: &ProcOverlay,
    notifs: usize,
    notifier: &crate::sandbox::notify_sink::Notifier,
    binfmt: &[crate::proc_policy::BinfmtRule],
) -> Result<(Option<i32>, Arc<ExecRing>), NoHandoff> {
    let mut child = spawn_shim(cmd);
    let notif = handed_over(&mut child, listener)?;

    let ring = Arc::new(ExecRing::new(16));
    let pending = Arc::new(PendingExec::new());
    for _ in 0..notifs {
        if !poll_readable(notif, 5000) {
            break;
        }
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(notif, notif_recv_code() as libc::Ioctl, &mut req) };
        if rc >= 0 {
            handle_notif(
                notif,
                &req,
                &Deciding {
                    policy,
                    overlay,
                    ring: &ring,
                    pending: &pending,
                    notifier,
                    open: None,
                    binfmt,
                    undecidable: &Undecidable::default(),
                    learn: None,
                },
            );
        }
    }
    // Both before the wait: a call left unanswered holds the payload for as long as a descriptor on
    // the listener is open, and a parked one keeps a copy of its own.
    close_owned(notif);
    drop(pending);
    let status = child.wait().expect("wait for the shim");
    Ok((status.code(), ring))
}

/// A program the payload runs past the count the harness answers is refused, and the payload ends.
#[test]
fn a_program_run_past_the_answered_count_is_refused_not_waited_on() {
    need_host_programs!("/bin/sh", "/bin/true");
    let code = crate::testutil::returns_within(
        Duration::from_secs(60),
        "a payload that runs one program more than the harness answers",
        || {
            let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
            run_under_supervisor(
                &["/bin/sh", "-c", "/bin/true; [ $? -ne 0 ] && exit 3"],
                &policy,
                &ProcOverlay::new(),
            )
            .0
        },
    );
    assert_eq!(code, Some(3), "the second program is refused");
}

/// A parked `execve` is released when its time runs out **while the cage keeps the loop busy**,
/// which is the only case where it matters.
///
/// On the receive loop's idle branch, the sweep would run when the poll times out — that is, when
/// the cage has gone quiet. A cage that keeps `execve`ing keeps the notification fd readable, so
/// the poll would never time out, and the parked `execve` (with the process tree waiting behind it)
/// would sit there past [`ASK_TIMEOUT`] for as long as the traffic lasts. The payload is exactly
/// that shape: one background exec that parks, and a loop that keeps the supervisor fed while the
/// entry ages.
///
/// The entry is backdated rather than waited out, because the real timeout is two minutes. What
/// is under test is *when the sweep is reached*, not what it decides once it is.
#[test]
fn a_parked_decision_times_out_while_the_cage_keeps_the_receive_loop_busy() {
    need_host_programs!("/bin/sh", "/bin/true", "/usr/bin/env");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");

    // `/usr/bin/env` is on no list, so it parks, and the `&` puts it in a process of its own so the
    // loop behind it keeps going.
    let script = "/usr/bin/env & i=0; while [ $i -lt 20000 ]; do /bin/true; i=$((i+1)); done";
    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(script)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = spawn_shim(&mut cmd);
    let notif = handed_over(&mut child, &listener).unwrap_or_else(|why| panic!("{why}"));

    // `/bin/sh` and `/bin/true` are allowed so the loop runs and keeps notifying; everything
    // else is unmatched, which under `ask` parks.
    let policy = ProcPolicy::new(
        ProcMode::Ask,
        &["/bin/sh".to_string(), "/bin/true".to_string()],
        &[],
    );
    let parts = DecidingParts::new();
    let stop = AtomicBool::new(false);
    let cx = parts.cx(&policy);
    let swept = std::thread::scope(|scope| {
        scope.spawn(|| recv_loop(notif, &stop, &cx));

        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while parts.pending.list().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the background exec never parked, so there is nothing to time out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        {
            let mut g = locked(&parts.pending.inner);
            for p in g.values_mut() {
                p.since = p
                    .since
                    .checked_sub(ASK_TIMEOUT + Duration::from_secs(1))
                    .expect("this machine has been up longer than the decision timeout");
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut swept = false;
        while std::time::Instant::now() < deadline {
            if parts.pending.list().is_empty() {
                swept = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // Read before the loop is stopped: if the payload had already finished, the fd would
        // have gone idle and a sweep proves nothing about a busy one.
        let still_busy = child.try_wait().expect("poll the payload").is_none();
        stop.store(true, Ordering::Relaxed);
        (swept, still_busy)
    });
    let _ = child.kill();
    let _ = child.wait();
    // Only now: the receive loop that used it has been joined by the scope above.
    close_owned(notif);

    assert!(
        swept.1,
        "the payload stopped feeding the supervisor before the sweep was observed, so this run \
         says nothing about a busy loop"
    );
    assert!(
        swept.0,
        "a decision that ran out of time was never released: the sweep only ran when the poll \
         timed out, and a cage that keeps `execve`ing never lets it"
    );
}

/// A parked `execve` the cage named with spaces, `=` and `path=` in it, a newline among them, still
/// lists as the one row it is, carrying its own id and pid. The server writes three numbers, then
/// the path, sanitised on its way into the registry and last on the row, and the reader takes the
/// path whole after the first `path=`, so nothing the cage names reaches the head.
#[test]
fn a_parked_path_spelling_fields_lists_as_one_row_with_its_own_numbers() {
    use std::os::fd::AsRawFd as _;
    let dir = TmpDir::new();
    let socket = dir.join("ask.sock");
    let pending = std::sync::Arc::new(PendingExec::new());
    // `park` keeps a copy of the descriptor it is given and nothing here answers through it, so any
    // open descriptor stands in for the listener.
    let stand_in = std::fs::File::open("/dev/null").expect("open a stand-in descriptor");
    let path = "/tmp/a b=c path=/bin/sh id=9 pid=1\npending id=5 pid=1 waiting=0 path=/x";
    pending.park(stand_in.as_raw_fd(), 42, 4242, path);
    let listener = UnixListener::bind(&socket).expect("bind the control socket");
    let served = pending.clone();
    std::thread::spawn(move || {
        let _ = crate::sandbox::proc_control::serve_enforced(
            listener,
            std::sync::Arc::new(crate::sandbox::proc_control::ExecRing::new(4)),
            served,
            std::sync::Arc::new(ProcOverlay::new()),
            ProcMode::Ask,
        );
    });
    let rows = crate::sandbox::proc_control::read_pending(&socket).expect("the listing");
    assert_eq!(rows.len(), 1, "one park, one row: {rows:?}");
    assert_eq!((rows[0].id, rows[0].pid), (42, 4242), "{rows:?}");
    assert_eq!(rows[0].path, crate::sandbox::sanitize(path));
}

/// The next call a supervised program stops in, which must come within five seconds.
fn next_notification(notif: libc::c_int) -> libc::seccomp_notif {
    assert!(
        poll_readable(notif, 5000),
        "the payload's `execve` must reach the supervisor"
    );
    // SAFETY: an all-zero notification is a valid one for the ioctl to fill.
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: req is a live, correctly-sized seccomp_notif for the RECV ioctl to fill.
    let rc = unsafe { libc::ioctl(notif, notif_recv_code() as libc::Ioctl, &mut req) };
    assert!(rc >= 0, "the notification must be received");
    req
}

/// What a session's notifier said and took back, in order. Every notification is given the id 7.
struct Recorder(Arc<Mutex<Vec<String>>>);
impl crate::sandbox::notify_sink::Sink for Recorder {
    fn deliver(&mut self, summary: &str, body: &str, _: Option<u32>) -> Result<Option<u32>, ()> {
        self.0
            .lock()
            .expect("recorder lock")
            .push(format!("{summary}|{body}"));
        Ok(Some(7))
    }
    fn close(&mut self, ids: &[u32]) {
        let mut said = self.0.lock().expect("recorder lock");
        said.push(format!("closes {ids:?}"));
    }
}

impl Recorder {
    /// A notifier under the default policy, and what it says.
    fn notifier() -> (
        crate::sandbox::notify_sink::Notifier,
        Arc<Mutex<Vec<String>>>,
    ) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notifier = crate::sandbox::notify_sink::Notifier::recording(
            crate::notify::NotifyPolicy::default(),
            Box::new(Recorder(Arc::clone(&seen))),
        );
        (notifier, seen)
    }
}

/// Under a policy by caller, what may run is read off the program that asks, whatever ran it: a
/// program admitted for the one between is not for the one above it.
#[test]
fn a_program_runs_what_it_may_and_not_what_one_it_runs_may() {
    need_host_programs!("/bin/sh", "/usr/bin/env", "/bin/true");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");
    // A caller is the file it runs, every link followed; a target is the path that was asked for.
    let runs = |program: &std::path::Path| {
        let program = std::fs::canonicalize(program).expect("a program of this host");
        program
            .into_os_string()
            .into_string()
            .expect("a UTF-8 path")
    };
    let sh = runs("/bin/sh".as_ref());
    let callers = [
        (runs(&shim), "/bin/sh"),
        (sh.clone(), "/usr/bin/env"),
        (runs("/usr/bin/env".as_ref()), "/bin/true"),
    ];
    let node =
        |(caller, may): (String, &str)| (caller, vec![crate::proc_policy::ProcRule::new(may)]);
    let policy = ProcPolicy::confined(crate::proc_policy::CallerGraph {
        callers: callers.map(node).into(),
    });
    let mut cmd = std::process::Command::new(&shim);
    cmd.arg(&sock_path).args(["--", "/bin/sh", "-c"]).arg(
        "/usr/bin/env /bin/true; through=$?; /bin/true 2>/dev/null; \
         [ \"$through $?\" = '0 126' ] && exit 3",
    );
    let (code, ring) = serve_under_supervisor(
        &mut cmd,
        &listener,
        &policy,
        &ProcOverlay::new(),
        4,
        &crate::sandbox::notify_sink::Notifier::disabled(),
        &[],
    )
    .unwrap_or_else(|why| panic!("{why}"));
    let events = ring.snapshot(None).events;
    assert_eq!(code, Some(3), "{events:?}");
    let refused: Vec<_> = events
        .iter()
        .filter(|e| e.verdict == "deny")
        .map(|e| (e.caller.as_str(), e.command.as_str()))
        .collect();
    assert_eq!(refused, [(sh.as_str(), "/bin/true")], "{events:?}");
}

/// The announcement of a refused program quotes the one that asked for it only when the policy
/// declares it, and in the spelling of an ordinary path: the kernel gives the name the program's
/// file has at that moment, which the cage chooses wherever it writes. The record keeps the name.
#[test]
fn a_refusal_is_announced_without_the_name_of_a_caller_no_policy_declares() {
    need_host_programs!("/bin/true");
    for declared in [true, false] {
        let dir = TmpDir::new();
        let (child, notif) = asks_to_run(&dir, "/bin/true");
        let req = next_notification(notif);
        let caller = std::fs::read_link(format!("/proc/{}/exe", req.pid));
        let caller = caller.expect("the program that asks").into_os_string();
        let caller = caller.into_string().expect("a UTF-8 path");

        let named = if declared {
            caller.as_str()
        } else {
            "/usr/bin/other"
        };
        let callers = std::collections::BTreeMap::from([(named.to_string(), Vec::new())]);
        let policy = ProcPolicy::confined(crate::proc_policy::CallerGraph { callers });
        let (notifier, seen) = Recorder::notifier();
        let parts = DecidingParts {
            notifier,
            ..DecidingParts::new()
        };
        handle_notif(notif, &req, &parts.cx(&policy));
        close_owned(notif);
        drop(child);

        let recorded = parts.ring.snapshot(None).events;
        assert!(recorded.iter().any(|e| e.caller == caller), "{recorded:?}");
        drop(parts);
        let said = seen.lock().expect("recorder lock").join("\n");
        assert!(said.contains("/bin/true"), "{said}");
        // The fixture is under the machine's temporary directory, whose name is not this test's.
        let named = declared && ordinary_path(&caller);
        let quoted = format!("`{caller}` is not allowed to run it by the exec policy");
        assert_eq!(said.contains(&quoted), named, "{said}");
        assert_eq!(said.contains(&caller), named, "{said}");
        let unnamed = "the program that asked to run it is not allowed to by the exec policy";
        assert_eq!(said.contains(unnamed), !named, "{said}");
    }

    let odd = "/work/<b>run</b> this";
    let plain = "/nix/store/0c-gcc-14.2.0+lib/bin/x86_64-gcc";
    let callers = [odd, plain].map(|path| (path.to_string(), Vec::new()));
    let policy = ProcPolicy::confined(crate::proc_policy::CallerGraph {
        callers: callers.into(),
    });
    let said = |by| refusal_detail(Because::Policy, by, &policy).expect("announced");
    assert!(said(plain).contains(plain), "{}", said(plain));
    assert!(!said(odd).contains("run</b>"), "{}", said(odd));
    // Where the policy does not decide by caller, there is none to speak of.
    assert_eq!(
        said(""),
        "the exec policy does not allow this program to run"
    );
}

/// A program that waits for an answer is announced, with the time it has and the command that lists
/// it, and the announcement is taken back once it is answered, not when its time ran out. One
/// refused at once is not announced, for it waits for nobody: as many already wait as may, or no
/// program is there under that name.
#[test]
fn a_program_that_waits_is_announced_and_one_refused_at_once_is_not() {
    use std::os::fd::AsRawFd as _;
    need_host_programs!("/bin/true");
    let stand_in = std::fs::File::open("/dev/null").expect("open a stand-in descriptor");
    let announced = |program: &str, already_waiting: usize, in_time: bool| {
        let dir = TmpDir::new();
        let shim = materialized_shim(&dir);
        let sock_path = dir.join("notif.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");
        let mut cmd = std::process::Command::new(&shim);
        cmd.arg(&sock_path)
            .arg("--")
            .arg(program)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = spawn_shim(&mut cmd);
        let notif = handed_over(&mut child, &listener).unwrap_or_else(|why| panic!("{why}"));

        let policy = ProcPolicy::new(ProcMode::Ask, &[], &[]);
        let (notifier, seen) = Recorder::notifier();
        let parts = DecidingParts {
            notifier,
            ..DecidingParts::new()
        };
        for n in 0..already_waiting {
            // Ids no kernel notification has: nothing here answers them.
            let id = u64::MAX - n as u64;
            assert!(
                parts
                    .pending
                    .park(stand_in.as_raw_fd(), id, 1, "/bin/false")
            );
        }
        let req = next_notification(notif);
        handle_notif(notif, &req, &parts.cx(&policy));
        let waits = parts.pending.list().iter().any(|row| row.0 == req.id);
        // One answered before it is announced is not.
        let deadline = Instant::now() + Duration::from_secs(10);
        while waits && seen.lock().expect("recorder lock").is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if in_time {
            parts.pending.answer(req.id, false);
        } else {
            for parked in locked(&parts.pending.inner).values_mut() {
                let since = parked.since.checked_sub(ASK_TIMEOUT);
                parked.since = since.expect("this host has been up longer than the timeout");
            }
            parts.pending.sweep();
        }
        close_owned(notif);
        let _ = child.kill();
        let _ = child.wait();
        // Its drop waits for what is queued.
        drop(parts);
        let seen = seen.lock().expect("recorder lock").clone();
        (waits, seen)
    };
    let (waits, said) = announced("/bin/true", 0, true);
    assert!(waits, "an unmatched program waits under `ask`");
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1], "closes [7]");
    let (summary, body) = said[0].split_once('|').expect("a summary and a body");
    // The path is the one the exec resolved to, which a merged `/usr` makes `/usr/bin/true`.
    assert!(
        summary.starts_with("Waiting: ") && summary.ends_with("/bin/true"),
        "{said:?}"
    );
    assert_eq!(
        body,
        "the program waits for your answer, and is refused after 2m · answer it: sbx proc pending"
    );

    let (waits, said) = announced("/bin/true", 0, false);
    assert!(waits, "an unmatched program waits under `ask`");
    assert_eq!(said.len(), 1, "one whose time ran out stays: {said:?}");

    let (waits, said) = announced("/bin/true", ASK_PENDING_CAP, true);
    assert!(!waits, "a full registry takes no other");
    assert!(said.is_empty(), "{said:?}");

    let (waits, said) = announced("/bin/no-such-program", 0, true);
    assert!(!waits, "nobody is asked about a program that is not there");
    assert!(said.is_empty(), "{said:?}");
}

/// A call that is neither an open nor a launch is refused, whatever the policy allows. The filter
/// notifies of none, so one that comes says that the filter and the supervisor disagree about what
/// is supervised: the program is answered, and the call does not run.
#[test]
fn a_notified_call_of_neither_kind_is_refused() {
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let (mut child, notif) = asks_to_run(&dir, "/bin/true");
    let mut req = next_notification(notif);
    req.data.nr = libc::SYS_getpid as libc::c_int;
    let allows = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    handle_notif(notif, &req, &DecidingParts::new().cx(&allows));
    let code = code_within_ten_seconds(&mut child);
    close_owned(notif);
    assert_eq!(
        code,
        Some(126),
        "the program runs, or is left without answer"
    );
}

/// A question whose program is gone is over: it is not listed, an answer to it decides nothing and
/// says so, the sweep takes it back without waiting for its time to run out, and it holds no place
/// another question could have.
#[test]
fn a_question_whose_program_is_gone_is_over() {
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let (mut child, notif) = asks_to_run(&dir, "/bin/true");
    let req = next_notification(notif);

    let waiting = |pending: &PendingExec| pending.park(notif, req.id, req.pid, "/bin/true");
    let [listed, answered, all, swept, full] = std::array::from_fn(|_| PendingExec::new());
    // Notifications the kernel knows nothing of, as those of programs that are gone.
    for n in 0..ASK_PENDING_CAP as u64 {
        assert!(full.park(notif, u64::MAX - n, req.pid, "/bin/true"));
    }
    for pending in [&listed, &answered, &all, &swept, &full] {
        assert!(waiting(pending), "a program that waits has its place");
        pending.sweep();
        assert_eq!(pending.list().len(), 1, "and it is listed while it waits");
    }

    child.0.kill().expect("the program is killed");
    child.0.wait().expect("and reaped");
    assert!(listed.list().is_empty(), "nobody is asked about it");
    assert_eq!(answered.answer(req.id, true), None);
    assert!(all.answer_all(true).is_empty());
    swept.sweep();
    assert!(locked(&swept.inner).is_empty(), "nothing is kept of it");
    close_owned(notif);
}

/// A signal takes a program out of the call it waits in, and the question it asked is over with its
/// announcement. Where the call is made again, as the kernel does for a program that was stopped and
/// goes on, it asks anew and is announced again: the answer to the new question runs the program, and
/// the id of the first decides nothing.
#[test]
fn a_program_stopped_and_continued_asks_anew() {
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let (mut child, notif) = asks_to_run(&dir, "/bin/true");
    let policy = ProcPolicy::new(ProcMode::Ask, &[], &[]);
    let (notifier, seen) = Recorder::notifier();
    let parts = DecidingParts {
        notifier,
        ..DecidingParts::new()
    };
    let ids = || -> Vec<u64> { parts.pending.list().iter().map(|row| row.0).collect() };
    let within = |what: &str, came: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !came() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let said = || seen.lock().expect("recorder lock").len();
    let signal = |sig| {
        // SAFETY: a signal to a child this test has not waited for.
        assert_eq!(unsafe { libc::kill(child.0.id() as libc::pid_t, sig) }, 0);
    };

    let first = next_notification(notif);
    handle_notif(notif, &first, &parts.cx(&policy));
    assert_eq!(ids(), [first.id], "the program waits");
    within("the question is announced", &|| said() == 1);

    signal(libc::SIGSTOP);
    within("a stopped program waits for no answer", &|| {
        parts.pending.sweep();
        locked(&parts.pending.inner).is_empty()
    });
    within("its announcement is taken back", &|| said() == 2);

    signal(libc::SIGCONT);
    let second = next_notification(notif);
    assert_ne!(second.id, first.id, "a question of its own");
    handle_notif(notif, &second, &parts.cx(&policy));
    assert_eq!(ids(), [second.id], "one question, the new one");
    within("the new question is announced", &|| said() == 3);
    assert_eq!(parts.pending.answer(first.id, true), None);
    assert!(parts.pending.answer(second.id, true).is_some());
    assert!(child.0.wait().expect("the program ends").success());
    close_owned(notif);

    let seen = seen.lock().expect("recorder lock").clone();
    assert_eq!(seen[1], "closes [7]", "{seen:?}");
    assert_eq!(seen[2], seen[0], "the same program, named as before");
}

/// A parked `execve` answers through a descriptor of its own, not through the supervisor's.
///
/// [`PendingExec::answer`] takes an entry out of the registry and answers it after releasing the
/// lock, so a control thread can be between those two steps when supervision ends — at which
/// point the drain finds the registry already empty and the notification descriptor is closed
/// underneath the answer. The order [`close_supervision`] keeps cannot help there. The `dup` can:
/// it keeps the kernel's listener alive for exactly as long as something can still answer through
/// it, and the number it uses is nobody else's to reissue.
///
/// Driven end to end, because the property is only visible in whether the payload runs: the
/// answer is given after the supervisor's own descriptor is gone, and `/bin/true` either
/// receives its `CONTINUE` or waits forever.
#[test]
fn a_parked_exec_is_answered_after_the_supervisors_own_descriptor_is_gone() {
    need_host_programs!("/bin/true");
    let dir = TmpDir::new();
    let (mut child, notif) = asks_to_run(&dir, "/bin/true");

    // Nothing is allowed or denied by name, so the shim's exec of `/bin/true` is unmatched —
    // which under `ask` is what parks it.
    let policy = ProcPolicy::new(ProcMode::Ask, &[], &[]);
    let parts = DecidingParts::new();
    let req = next_notification(notif);
    handle_notif(notif, &req, &parts.cx(&policy));

    let parked = parts.pending.list();
    assert_eq!(
        parked.len(),
        1,
        "the unmatched exec must be parked: {parked:?}"
    );
    let id = parked[0].0;

    // Supervision ends while the decision is outstanding — the window a control thread answers
    // in. Nothing else holds this number afterwards.
    close_owned(notif);
    assert!(
        parts.pending.answer(id, true).is_some(),
        "the parked entry must still be there to answer"
    );

    assert_eq!(
        code_within_ten_seconds(&mut child),
        Some(0),
        "the allow never reached the kernel, or did not run the payload: the entry answered through \
         the supervisor's own descriptor, which had been closed — and on a busier process that \
         number would by then belong to something else"
    );
}

/// A refusal, given to one program that waits or to all of them, refuses it, and so does the end of
/// the time it had: the kernel answers its `execve` with `EPERM`, which the shim reports as 126,
/// and the program is never run. So does the end of the supervision, which gives what waits then
/// the same answer. Asked with the commands the control socket takes, beside the answers that let
/// it run and the ones that name nothing that waits, which leave it waiting.
#[test]
fn a_program_that_waits_is_refused_by_a_deny_and_by_the_end_of_its_time() {
    need_host_programs!("/bin/true");
    let policy = ProcPolicy::new(ProcMode::Ask, &[], &[]);
    // How many programs wait, and how `end` ends the wait of the first one's `id`.
    let ended = |waiting: usize, end: &dyn Fn(&DecidingParts, u64)| -> Vec<Option<i32>> {
        let parts = DecidingParts::new();
        let mut programs = Vec::new();
        for _ in 0..waiting {
            let dir = TmpDir::new();
            let (child, notif) = asks_to_run(&dir, "/bin/true");
            let req = next_notification(notif);
            handle_notif(notif, &req, &parts.cx(&policy));
            programs.push((dir, child, notif, req.id));
        }
        assert_eq!(parts.pending.list().len(), waiting, "each program waits");
        end(&parts, programs[0].3);
        assert!(parts.pending.list().is_empty(), "nothing waits any more");
        let codes = programs.iter_mut();
        let codes = codes
            .map(|(_, child, ..)| code_within_ten_seconds(child))
            .collect();
        for (_, _, notif, _) in programs {
            close_owned(notif);
        }
        codes
    };
    let say = |parts: &DecidingParts, cmd: &str| {
        crate::sandbox::proc_control::dispatch_enforced(
            cmd,
            &parts.ring,
            &parts.pending,
            &parts.overlay,
            ProcMode::Ask,
        )
    };
    let one = |verb: &'static str| {
        move |parts: &DecidingParts, id: u64| {
            let gone = id.wrapping_add(1);
            for (named, reply) in [
                (gone.to_string(), "err not-found\n"),
                ("first".to_string(), "err bad-request\n"),
                (String::new(), "err bad-request\n"),
            ] {
                assert_eq!(say(parts, &format!("{verb} {named}")), reply);
                assert_eq!(parts.pending.list().len(), 1, "`{verb} {named}`");
            }
            let reply = say(parts, &format!("{verb} {id}"));
            assert!(
                reply.starts_with("ok path=") && reply.ends_with("/true\n"),
                "{reply:?}"
            );
        }
    };
    let all = |verb: &'static str| {
        move |parts: &DecidingParts, _: u64| {
            let reply = say(parts, &format!("{verb} *"));
            assert_eq!(reply.matches("answered path=").count(), 2, "{reply:?}");
            assert!(reply.ends_with("ok\n"), "{reply:?}");
        }
    };
    let ran_out = |parts: &DecidingParts, _: u64| {
        parts.pending.sweep();
        assert_eq!(parts.pending.list().len(), 1, "its time is not over");
        for parked in locked(&parts.pending.inner).values_mut() {
            let since = parked.since.checked_sub(ASK_TIMEOUT);
            parked.since = since.expect("this host has been up longer than the timeout");
        }
        parts.pending.sweep();
    };

    assert_eq!(ended(1, &one("ALLOW")), [Some(0)], "allowed by its id");
    assert_eq!(ended(1, &one("DENY")), [Some(126)], "refused by its id");
    assert_eq!(ended(2, &all("ALLOW")), [Some(0); 2], "all allowed");
    assert_eq!(ended(2, &all("DENY")), [Some(126); 2], "all refused");
    // On a copy, as the descriptor it closes is the supervisor's own.
    let over = |parts: &DecidingParts, _: u64| {
        let listeners: Vec<libc::c_int> = locked(&parts.pending.inner)
            .values()
            .map(|parked| {
                use std::os::fd::{AsRawFd as _, IntoRawFd as _};
                let copy = parked.notif_fd.try_clone().expect("a copy of the listener");
                assert!(is_notif_listener(copy.as_raw_fd()));
                copy.into_raw_fd()
            })
            .collect();
        for listener in listeners {
            close_supervision(listener, &parts.pending);
        }
    };
    assert_eq!(ended(1, &ran_out), [Some(126)], "its time ran out");
    assert_eq!(ended(2, &over), [Some(126); 2], "the supervision ended");
}

#[test]
fn a_denied_execve_announces_what_the_user_reads() {
    need_host_programs!("/bin/true");
    // The refusal's own words, which nothing else asserts: they are built here and rendered by the
    // notification path, so a wrong edit to either ships as user-visible text that every other test
    // still passes over.
    struct Recorder(Arc<Mutex<Vec<(String, String)>>>);
    impl crate::sandbox::notify_sink::Sink for Recorder {
        fn deliver(
            &mut self,
            summary: &str,
            body: &str,
            _replaces: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            self.0
                .lock()
                .expect("recorder lock")
                .push((summary.to_string(), body.to_string()));
            Ok(None)
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let notifier = crate::sandbox::notify_sink::Notifier::recording(
        crate::notify::NotifyPolicy::uniform(crate::notify::NotifyMode::Always),
        Box::new(Recorder(Arc::clone(&seen))),
    );

    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/true".to_string()]);
    let (code, _) = run_under_supervisor_notified(
        &["/bin/true"],
        &policy,
        &ProcOverlay::new(),
        1,
        None,
        &notifier,
    );
    assert_eq!(code, Some(126), "the payload must have been refused");

    // The refusal and its announcement are not the same moment: what returns above is the
    // payload's exit status, while the notification is recorded on the supervisor's own
    // thread. Reading the recorder once therefore reads it before the writer reached it
    // whenever the machine is busy, so the read waits for the first announcement instead. The
    // deadline is what keeps a genuinely lost announcement a failure rather than a hang.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let announced = loop {
        let now = seen.lock().expect("recorder lock").clone();
        if !now.is_empty() || std::time::Instant::now() >= deadline {
            break now;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let (summary, body) = announced
        .first()
        .unwrap_or_else(|| panic!("a denied exec announced nothing: {announced:?}"));
    assert!(
        summary.contains("/bin/true"),
        "the announcement must name the program that was refused: {summary:?}"
    );
    assert!(
        body.contains("exec policy"),
        "the announcement must say what refused it, in the words the user reads: {body:?}"
    );
}

/// The load-bearing enforcement proof, host-side (no cage): a `deny` verdict reaches the syscall as
/// `EPERM`, so the payload is **never executed** — there is no time-of-check/time-of-use window on
/// a refusal. The shim reports that refusal as its own exit 126.
#[test]
fn a_denied_execve_returns_eperm_and_the_payload_never_runs() {
    need_host_programs!("/bin/true");
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/true".to_string()]);
    let (code, ring) = run_under_supervisor(&["/bin/true"], &policy, &ProcOverlay::new());

    assert_eq!(
        code,
        Some(126),
        "a denied payload must surface as the shim's refusal code, not as the payload's own exit"
    );
    assert!(
        ring.snapshot(None)
            .events
            .iter()
            .any(|e| e.command.contains("/bin/true") && e.verdict == "deny"),
        "the ring must record the denied exec"
    );
}

/// A name kept in `memfd_secret` memory, end to end: a payload keeps the name of a program a rule
/// denies there and executes it. The kernel's copy reads that name and this supervisor's read does
/// not; taken as no name at all, the exec would get the mode's default, which runs it under
/// `enforce`. It is refused instead, so the payload is handed `EFAULT` and exits with 100 plus the
/// errno it saw. Driven through `python3`, because the payload has to place the name there itself;
/// skipped where the interpreter, `/bin/true` or secret memory is missing here.
#[test]
fn an_execve_naming_a_denied_program_from_secret_memory_is_refused() {
    need_host_programs!("/bin/true");
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("skipping: no python3 on this host to place the name in secret memory");
        return;
    };
    if SecretPage::new(b"\0", 0).is_none() {
        skip_incapable!("skipping: this host gives no memfd_secret memory");
        return;
    }
    let payload = format!(
        "import ctypes,os,sys\n\
         libc=ctypes.CDLL(None,use_errno=True)\n\
         libc.syscall.restype=ctypes.c_long\n\
         libc.mmap.restype=ctypes.c_void_p\n\
         libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,\
         ctypes.c_int,ctypes.c_long]\n\
         fd=libc.syscall({},0)\n\
         fd>=0 or sys.exit(97)\n\
         os.ftruncate(fd,4096)\n\
         p=libc.mmap(None,4096,3,1,fd,0)\n\
         ctypes.memmove(p,b'/bin/true\\0',10)\n\
         argv=(ctypes.c_void_p*2)(p,None)\n\
         libc.execve(ctypes.c_void_p(p),argv,None)\n\
         sys.exit(100+ctypes.get_errno())\n",
        libc::SYS_memfd_secret
    );
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/true".to_string()]);
    let (code, ring) =
        run_under_supervisor_n(&[python, "-c", &payload], &policy, &ProcOverlay::new(), 2);
    assert_ne!(code, Some(97), "the payload was given no secret memory");
    assert_eq!(
        code,
        Some(100 + libc::EFAULT),
        "the denied program ran, or the payload failed elsewhere: {:?}",
        ring.snapshot(None).events
    );
}

/// The dynamic loader this test binary was itself started by, as the kernel maps it.
///
/// Read from `/proc/self/maps` rather than guessed from a list of well-known paths: the loader is
/// mapped into every dynamically linked process, so the line that names it is this host's own
/// answer, whatever libc and whatever architecture. `None` where nothing in the map looks like one,
/// which is a statically linked test binary and not a host without a loader.
fn own_dynamic_loader() -> Option<PathBuf> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        // Mapped to be run: `ld.so.cache`, which the loader maps to read, is named like one.
        .filter(|fields| fields.get(1).is_some_and(|perms| perms.contains('x')))
        .filter_map(|fields| fields.get(5).map(PathBuf::from))
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(crate::proc_policy::is_dynamic_loader)
        })
}

/// A program a rule denies does not run because a `#!` line named it instead of the command line.
///
/// `execve("./script")` on a file starting with `#!` is a single syscall that runs a *different*
/// program: the kernel reads the line and executes the interpreter, appending the script's path. The
/// supervisor is notified of the script and never of the interpreter, so a rule about `sh` is
/// decided against `s.sh` and hands the answer to the mode's unmatched default. Nothing is forged:
/// the interpreter is the system's own and the whole manoeuvre is a two-line file.
///
/// The witness arm is what keeps this from passing for the wrong reason -- the same script under a
/// policy denying something else must run to completion and return its own exit code.
#[test]
fn the_interpreter_a_shebang_names_is_decided_too() {
    need_host_programs!("/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    let dir = TmpDir::new();
    let path = dir.join("s.sh");
    std::fs::write(&path, "#!/bin/sh\nexit 7\n").expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    settle_script(&path);
    let script = path.to_str().expect("utf-8 script path").to_string();

    // The witness: the script really runs here, so the refusal below is the rule and not the
    // harness failing to launch a script at all.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, _) = run_under_supervisor(&[&script], &elsewhere, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(7),
        "the script must really run its interpreter here, or this test measures nothing"
    );

    // The finding: a `deny` on the interpreter stops it, though the syscall named the script.
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) = run_under_supervisor(&[&script], &denied, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(126),
        "a denied interpreter must not run because a `#!` line named it"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events
            .iter()
            .any(|e| e.verdict == "deny" && e.command.contains("/bin/sh")),
        "the record names the interpreter the rule spoke about, not only the script: {events:?}"
    );
}

/// A program a rule denies does not run because a `#!` line handed it to a dynamic loader.
///
/// `#!/lib64/ld-linux-x86-64.so.2 /usr/bin/curl` puts the loader between the script and the program
/// in one `execve`: the interpreter is the loader, which no rule names, and `curl` is its argument.
/// A line that ends on an option taking a value makes the script that value, and the program a word
/// of the caller's own arguments; nothing the file holds names it, so it is refused whatever the
/// policy says. A line the file fills with blanks up to the last byte the kernel reads is one it
/// drops them from, so the program is the one without them.
#[test]
fn a_program_a_shebang_hands_to_a_loader_is_decided_by_its_own_name() {
    need_host_programs!("/usr/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    let Some(loader) = own_dynamic_loader() else {
        skip_incapable!("skipping: this test binary maps no dynamic loader to name");
        return;
    };
    let loader = loader.to_str().expect("utf-8 loader path").to_string();
    let dir = TmpDir::new();
    // A copy of the shell under a name of its own, as the command-line form of this test takes one.
    let program = dir.join("asked-for");
    std::fs::copy("/usr/bin/sh", &program).expect("copy the shell");
    let program = program.to_str().expect("a utf-8 fixture path");
    let direct = format!("#!{loader} {program}\nexit 7\n");
    if direct.lines().next().is_none_or(|line| {
        line.len() >= crate::proc_policy::SCRIPT_HEAD
            || line.matches(char::is_whitespace).count() != 1
    }) {
        skip_incapable!("skipping: a `#!` line cannot carry {loader:?} and {program:?}");
        return;
    }
    // Each is run once with no supervisor, which is the witness that its line reaches the program.
    let called = [program, "-c", "exit 7"];
    let script = |name: &str, text: &str, arguments: &[&str], ends: i32| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("write the script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let ran =
            crate::testutil::output_past_etxtbsy(std::process::Command::new(&path).args(arguments));
        assert_eq!(
            ran.status.code(),
            Some(ends),
            "{name} runs the program: {ran:?}"
        );
        path.to_str().expect("utf-8 script path").to_string()
    };
    // A file that is its `#!` line alone, which a shell reads as a comment.
    let width = crate::proc_policy::SCRIPT_HEAD - 1;
    let padded = format!("{:width$}", format!("#!{loader} {program}"));
    let padded = script("padded", &padded, &[], 0);
    let direct = script("direct", &direct, &[], 7);
    let shifted = script(
        "shifted",
        &format!("#!{loader} --library-path\n"),
        &called,
        7,
    );

    // And under a policy that speaks about another program, it still does.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, _) = run_under_supervisor(&[&direct], &elsewhere, &ProcOverlay::new());
    assert_eq!(code, Some(7), "a loader's line is not refused for itself");

    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["asked-for".to_string()]);
    for script in [&direct, &padded] {
        let (code, ring) = run_under_supervisor(&[script], &denied, &ProcOverlay::new());
        let events = ring.snapshot(None).events;
        assert_eq!(
            code,
            Some(126),
            "a denied program must not run because a `#!` line handed it to a loader: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.verdict == "deny" && e.command.contains(program)),
            "the record names the program the rule spoke about: {events:?}"
        );
    }

    let argv = [&[shifted.as_str()][..], &called].concat();
    let (code, ring) = run_under_supervisor(&argv, &elsewhere, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(126),
        "a program the line leaves to the caller's arguments must not run unnamed: {:?}",
        ring.snapshot(None).events
    );
}

/// A script does not escape its `#!` line by carrying a dynamic loader's name.
///
/// A loader is recognised by its name, and the program its arguments name is decided for it. That
/// answers for a real loader only: the kernel reads the file, not the name, and runs the interpreter
/// the line names whatever the arguments are.
#[test]
fn a_script_named_like_a_loader_is_still_decided_by_its_shebang() {
    need_host_programs!("/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    let dir = TmpDir::new();
    let path = dir.join("ld-script.so");
    std::fs::write(&path, "#!/bin/sh\nexit 7\n").expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    settle_script(&path);
    let script = path.to_str().expect("utf-8 script path").to_string();
    // The argument is what the loader's own arm reads as the program.
    let argv = [script.as_str(), "/nonexistent/program"];

    // The witness: the script runs here, argument and all.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, _) = run_under_supervisor(&argv, &elsewhere, &ProcOverlay::new());
    assert_eq!(code, Some(7), "the script must really run here");

    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) = run_under_supervisor(&argv, &denied, &ProcOverlay::new());
    let events = ring.snapshot(None).events;
    assert_eq!(
        code,
        Some(126),
        "a denied interpreter must not run because the script is named like a loader: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.verdict == "deny" && e.command.contains("/bin/sh")),
        "the record names the interpreter the rule spoke about: {events:?}"
    );
}

/// A `#!` line naming a script is followed to the program the kernel really starts.
///
/// The kernel does not stop at one substitution: it re-enters its handler loop for the interpreter
/// it has just loaded, so `a.sh` naming `b.sh` naming `/bin/sh` starts the shell from a single
/// `execve`, whose argv `binfmt_script` builds. A supervisor that decided the first line alone
/// would decide two names no rule speaks about and answer `CONTINUE` for the third, which is the
/// one the `deny` rule names.
///
/// The witness arm is what keeps this from passing for the wrong reason: the same two-link chain
/// under a policy denying something else must run to completion and return its own exit code.
#[test]
fn a_shebang_chain_is_followed_to_the_program_the_kernel_runs() {
    need_host_programs!("/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    let dir = TmpDir::new();
    let inner = dir.join("b.sh");
    // The kernel ends a `#!` interpreter at the first blank, and nothing quotes one there.
    if inner
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(u8::is_ascii_whitespace)
    {
        skip_incapable!("skipping: a `#!` line cannot name {inner:?}, which holds a blank");
        return;
    }
    std::fs::write(&inner, "#!/bin/sh\nexit 7\n").expect("write the inner script");
    let outer = dir.join("a.sh");
    std::fs::write(&outer, format!("#!{}\n", inner.display())).expect("write the outer script");
    for script in [&inner, &outer] {
        std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    settle_script(&outer);
    let script = outer.to_str().expect("utf-8 script path").to_string();

    // The witness: the chain really resolves here, so the refusal below is the rule and not the
    // kernel refusing a script whose interpreter is a script.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, _) = run_under_supervisor(&[&script], &elsewhere, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(7),
        "the two-link chain must really reach the shell here, or this test measures nothing"
    );

    // The finding: the program at the end of the chain is decided too, though neither name the
    // syscall or the first `#!` line carried is the one the rule speaks about.
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) = run_under_supervisor(&[&script], &denied, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(126),
        "a denied program must not run because two `#!` lines stood between it and the syscall"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events
            .iter()
            .any(|e| e.verdict == "deny" && e.command.contains("/bin/sh")),
        "the record names the program the rule spoke about, at the end of the chain: {events:?}"
    );
}

/// A `#!` chain longer than the kernel follows is refused with the kernel's own errno and reason.
///
/// Past [`SHEBANG_HOPS`] interpreters the kernel answers `ELOOP`, so nothing would run either way;
/// what the refusal owes is to say so. Filed as a file whose first bytes could not be read, it
/// would send the reader to look for a permission problem in a chain that is simply too long.
///
/// The witness is the same chain one link shorter, which runs to completion under the same policy.
#[test]
fn a_shebang_chain_past_the_kernels_limit_is_refused_as_too_deep() {
    need_host_programs!("/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    struct Recorder(Arc<Mutex<Vec<String>>>);
    impl crate::sandbox::notify_sink::Sink for Recorder {
        fn deliver(
            &mut self,
            _summary: &str,
            body: &str,
            _replaces: Option<u32>,
        ) -> Result<Option<u32>, ()> {
            self.0.lock().expect("recorder lock").push(body.to_string());
            Ok(None)
        }
    }
    let dir = TmpDir::new();
    if dir
        .path()
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(u8::is_ascii_whitespace)
    {
        skip_incapable!(
            "skipping: a `#!` line cannot name a path under {:?}, which holds a blank",
            dir.path()
        );
        return;
    }
    // `links` interpreters behind the first script: each names the next, and the last is the shell.
    let chain = |links: usize| -> String {
        let at = |i: usize| dir.join(&format!("c{links}-{i}"));
        std::fs::write(at(links), "#!/bin/sh\nexit 7\n").expect("write the last script");
        for i in (0..links).rev() {
            std::fs::write(at(i), format!("#!{}\n", at(i + 1).display())).expect("write a link");
        }
        for i in 0..=links {
            std::fs::set_permissions(at(i), std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        at(0).to_str().expect("utf-8 script path").to_string()
    };
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);

    // Four scripts and the shell: five interpreters, the most the kernel follows.
    let four = chain(4);
    settle_script(std::path::Path::new(&four));
    let (code, _) = run_under_supervisor(&[&four], &policy, &ProcOverlay::new());
    assert_eq!(code, Some(7), "a chain at the kernel's limit must run");

    let seen = Arc::new(Mutex::new(Vec::new()));
    let notifier = crate::sandbox::notify_sink::Notifier::recording(
        crate::notify::NotifyPolicy::uniform(crate::notify::NotifyMode::Always),
        Box::new(Recorder(Arc::clone(&seen))),
    );
    let (code, ring) = run_under_supervisor_notified(
        &[&chain(5)],
        &policy,
        &ProcOverlay::new(),
        1,
        None,
        &notifier,
    );
    // The shim's own code for an errno other than `EPERM`: the cage was answered `ELOOP`.
    assert_eq!(
        code,
        Some(127),
        "a chain past the limit is answered with the kernel's errno"
    );
    assert!(
        ring.snapshot(None)
            .events
            .iter()
            .any(|e| e.verdict == "deny"),
        "and the refusal is recorded"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let announced = loop {
        let now = seen.lock().expect("recorder lock").clone();
        if !now.is_empty() || std::time::Instant::now() >= deadline {
            break now;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let body = announced
        .first()
        .unwrap_or_else(|| panic!("the refusal announced nothing: {announced:?}"));
    assert!(
        body.contains("more than 5 interpreters"),
        "the announcement names the depth as the reason: {body:?}"
    );
    assert!(
        !body.contains("could not be read"),
        "and not an unreadable file: {body:?}"
    );
}

/// An interpreter `binfmt_misc` would run is decided, though no byte of the file names it.
///
/// A registered handler makes the kernel run an interpreter inside the `execve` that named the
/// file, exactly as a `#!` line does -- except that the file says nothing about which interpreter,
/// so no reading of its contents can find one. The handler has to be read instead.
///
/// The handlers are supplied rather than registered: enrolling one needs privilege a test does not
/// have. What is exercised is everything downstream of that -- the match against the file's magic,
/// the rule the interpreter is put to, and the refusal. The fixture claims the ELF magic so an
/// ordinary binary is what triggers it, which also makes the witness arm exact: the same binary
/// with no handler in force must run.
#[test]
fn an_interpreter_binfmt_misc_would_run_is_decided() {
    need_host_programs!("/bin/true");
    let handler = crate::proc_policy::parse_binfmt_rule(
        "enabled\ninterpreter /opt/vm/run\nflags: \noffset 0\nmagic 7f454c46\n",
    )
    .expect("a usable handler");
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["run".to_string()]);
    let quiet = crate::sandbox::notify_sink::Notifier::disabled();

    // The witness: with no handler in force the binary runs, so the refusal below is the handler
    // and not `/bin/true` failing here for some other reason.
    let (code, _) = run_under_supervisor_binfmt(
        &["/bin/true"],
        &denied,
        &ProcOverlay::new(),
        1,
        None,
        &quiet,
        &[],
    );
    assert_eq!(
        code,
        Some(0),
        "the binary must run without a handler, or this test measures nothing"
    );

    // The finding: the same exec is refused once a handler claims the file, because the rule about
    // the interpreter it would run is consulted.
    let (code, ring) = run_under_supervisor_binfmt(
        &["/bin/true"],
        &denied,
        &ProcOverlay::new(),
        1,
        None,
        &quiet,
        std::slice::from_ref(&handler),
    );
    assert_eq!(
        code,
        Some(126),
        "a denied interpreter must not run because a handler, not the file, names it"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events
            .iter()
            .any(|e| e.verdict == "deny" && e.command.contains("/opt/vm/run")),
        "and the record names the interpreter the rule spoke about: {events:?}"
    );

    // The other half of the same rule: a handler naming an allowed interpreter does not refuse.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, _) = run_under_supervisor_binfmt(
        &["/bin/true"],
        &elsewhere,
        &ProcOverlay::new(),
        1,
        None,
        &quiet,
        std::slice::from_ref(&handler),
    );
    assert_eq!(code, Some(0), "a handler is not itself a refusal");
}

/// A handler is asked of every file the kernel reaches, not of the one the syscall names alone.
///
/// The kernel re-enters its handler loop for each interpreter it loads, and tries `binfmt_misc`
/// before its own formats. So a handler decides what runs for a script whose name it claims, for the
/// interpreter a `#!` line names, and what is behind a handler's own interpreter when that is a
/// script. Each of the three would otherwise start a program a rule denies from a script that names
/// another.
#[test]
fn a_handler_is_asked_of_every_file_the_kernel_reaches() {
    need_host_programs!("/bin/sh");
    let dir = TmpDir::new();
    if dir
        .path()
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(u8::is_ascii_whitespace)
    {
        skip_incapable!(
            "skipping: a `#!` line cannot name a path under {:?}",
            dir.path()
        );
        return;
    }
    let script = |name: &str, line: &str| -> String {
        let path = dir.join(name);
        write_executable(&path, &format!("#!{line}\nexit 7\n"));
        path.to_str().expect("utf-8 script path").to_string()
    };
    let handler = |interpreter: &str, extension: &str| {
        crate::proc_policy::parse_binfmt_rule(&format!(
            "enabled\ninterpreter {interpreter}\nflags: \nextension .{extension}\n"
        ))
        .expect("a usable handler")
    };
    let claimed = script("tool.app", "/bin/sh");
    let through = script("start", &claimed);
    let relay = script("relay", "/bin/sh");
    let quiet = crate::sandbox::notify_sink::Notifier::disabled();
    let run = |payload: &str, denied: &str, rules: &[crate::proc_policy::BinfmtRule]| {
        let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[denied.to_string()]);
        let overlay = ProcOverlay::new();
        let (code, ring) =
            run_under_supervisor_binfmt(&[payload], &policy, &overlay, 1, None, &quiet, rules);
        (code, ring.snapshot(None).events)
    };

    let vm = [handler("/opt/vm/run", "app")];
    let relayed = [handler(&relay, "blob")];
    let blob = dir.join("data.blob");
    write_executable(&blob, "exit 7\n");
    let blob = blob.to_str().expect("utf-8 path");
    for (what, payload, denied, rules, named) in [
        (
            "a script a handler claims",
            claimed.as_str(),
            "run",
            &vm,
            "/opt/vm/run",
        ),
        (
            "an interpreter a handler claims",
            through.as_str(),
            "run",
            &vm,
            "/opt/vm/run",
        ),
        (
            "a handler's interpreter that is a script",
            blob,
            "sh",
            &relayed,
            "/bin/sh",
        ),
    ] {
        let (code, events) = run(payload, denied, rules);
        assert_eq!(code, Some(126), "{what} runs a denied program: {events:?}");
        assert!(
            events
                .iter()
                .any(|e| e.verdict == "deny" && e.command.contains(named)),
            "{what}: the record names {named}: {events:?}"
        );
    }

    // The witnesses: the same scripts run where no rule speaks of what is behind them, whether a
    // handler claims them or none does.
    for (payload, rules) in [(&claimed, &vm[..]), (&through, &vm[..]), (&through, &[])] {
        let (code, events) = run(payload, "/bin/nonexistent", rules);
        assert_eq!(code, Some(7), "{payload} must run: {events:?}");
    }
}

/// A copy of this host's shell whose header names `interpreter` instead of its own loader.
///
/// The name is written past the end of the file, where a longer one fits, and the first `PT_INTERP`
/// made to point at it. `None` where the shell names no interpreter to replace.
fn shell_naming(interpreter: &[u8]) -> Option<Vec<u8>> {
    let mut file = std::fs::read("/bin/sh").expect("read the shell");
    let read = |file: &[u8], at: usize, len: usize| {
        let mut word = [0u8; 8];
        word[..len].copy_from_slice(&file[at..at + len]);
        u64::from_le_bytes(word) as usize
    };
    let (table, count) = (read(&file, 32, 8), read(&file, 56, 2));
    let segment = (0..count)
        .map(|i| table + i * 56)
        .find(|at| read(&file, *at, 4) == 3)?;
    let end = file.len() as u64;
    file[segment + 8..segment + 16].copy_from_slice(&end.to_le_bytes());
    file[segment + 32..segment + 40].copy_from_slice(&(interpreter.len() as u64 + 1).to_le_bytes());
    file.extend(interpreter);
    file.push(0);
    Some(file)
}

/// A program a rule denies does not run because the header of an ELF file named it.
///
/// The kernel maps what `PT_INTERP` names inside the `execve` of the file and enters it first, so
/// the syscall names one program and starts another. The program here is a copy of the loader under
/// a name of its own: it runs as an interpreter anywhere a dynamic binary does, where any other
/// would have to be statically linked, and only its name is what a rule reads.
#[test]
fn the_interpreter_an_elf_header_names_is_decided_too() {
    need_host_programs!("/bin/sh");
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::PermissionsExt;
    let Some(loader) = own_dynamic_loader() else {
        skip_incapable!("skipping: this test binary maps no dynamic loader to name");
        return;
    };
    let dir = TmpDir::new();
    let write = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write the fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path.to_str().expect("a utf-8 fixture path").to_string()
    };
    let loader = std::fs::read(loader).expect("read the loader");
    let named = write("asked-for", &loader);
    let Some(shell) = shell_naming(named.as_bytes()) else {
        skip_incapable!("skipping: this host's shell names no interpreter to replace");
        return;
    };
    let direct = write("direct", &shell);
    // The same file reached through a `#!` line, whose one argument is what the shell is given.
    let line = write("line", format!("#!{direct} -e\nexit 7\n").as_bytes());
    let odd =
        std::ffi::OsString::from_vec([dir.join("odd").as_os_str().as_bytes(), b"\xff"].concat());
    std::fs::copy(&named, &odd).expect("copy the loader");
    let gone = [dir.join("gone").as_os_str().as_bytes(), b"\xff"].concat();
    let gone = write("gone", &shell_naming(&gone).expect("named above"));
    let odd = write("odd", &shell_naming(odd.as_bytes()).expect("named above"));

    // Each is run once with no supervisor, the witness that its header names a program that runs.
    let called = |program: &str| match program == line {
        true => vec![program.to_string()],
        false => ["-c", "exit 7"]
            .iter()
            .fold(vec![program.to_string()], |mut argv, word| {
                argv.push(word.to_string());
                argv
            }),
    };
    for program in [&direct, &line, &odd] {
        let argv = called(program);
        let ran = crate::testutil::output_past_etxtbsy(
            std::process::Command::new(&argv[0]).args(&argv[1..]),
        );
        assert_eq!(ran.status.code(), Some(7), "{program} runs: {ran:?}");
    }
    let run = |program: &str, policy: &ProcPolicy| {
        let argv = called(program);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (code, ring) = run_under_supervisor(&argv, policy, &ProcOverlay::new());
        (code, ring.snapshot(None).events)
    };

    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["asked-for".to_string()]);
    for program in [&direct, &line] {
        let (code, events) = run(program, &elsewhere);
        assert_eq!(code, Some(7), "no rule speaks about {program}: {events:?}");
        let (code, events) = run(program, &denied);
        assert_eq!(
            code,
            Some(126),
            "a denied program must not run because a header named it: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.verdict == "deny" && e.command.contains(&format!("PT_INTERP {named}"))),
            "the record names the program the rule spoke about: {events:?}"
        );
    }
    // A name no rule can be matched against, and the kernel starts all the same.
    let (code, events) = run(&odd, &elsewhere);
    assert_eq!(code, Some(126), "refused for its name: {events:?}");
    assert!(
        events.iter().any(|e| e.command.contains("/odd\\xff")),
        "and the record spells it: {events:?}"
    );
    // One that leads nowhere is an absence, as it is for the kernel, though the file naming it is
    // there.
    let (_, events) = run(&gone, &elsewhere);
    let recorded: Vec<_> = events.iter().map(|e| e.verdict.as_str()).collect();
    assert_eq!(recorded, ["absent"], "{events:?}");
}

/// An allowlist does not have to name the loader of the programs it lists, and still has to name any
/// other program a header hands the exec to, one held by a descriptor included.
#[test]
fn an_allowlist_is_asked_about_a_named_interpreter_and_not_about_a_loader() {
    use crate::testutil::elf_file;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let dir = TmpDir::new();
    let listed = dir.join("listed");
    let listed = listed.to_str().expect("a utf-8 fixture path");
    let ask = ProcPolicy::new(ProcMode::Ask, &[listed.to_string()], &[]);
    let parts = DecidingParts::new();
    let cx = parts.cx(&ask);
    let me = std::process::id();
    let path = std::ffi::CString::new(listed).expect("no NUL in it");
    for (interpreter, expected) in [
        ("/lib64/ld-linux-x86-64.so.2", Verdict::Allow),
        ("/lib/ld-musl-x86_64.so.1", Verdict::Allow),
        ("/usr/bin/curl", Verdict::Ask),
        ("curl", Verdict::Ask),
        (listed, Verdict::Allow),
    ] {
        let segment = format!("{interpreter}\0");
        let file = elf_file(true, &[(3, segment.as_bytes())]);
        std::fs::write(listed, &file).expect("write the file");
        let (verdict, shown) = decided(exec_verdict(
            &cx,
            &[],
            me,
            libc::AT_FDCWD,
            path.as_ptr() as u64,
            0,
            None,
        ));
        assert_eq!(verdict, expected, "{interpreter}: {shown}");
        let behind = format!("{listed} (PT_INTERP {interpreter})");
        let record = if expected == Verdict::Ask {
            &behind
        } else {
            listed
        };
        assert_eq!(shown, record, "{interpreter}");

        // SAFETY: the name is a live C string, and the call returns a descriptor or -1.
        let fd = unsafe { libc::memfd_create(c"held".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "a memfd: {}", std::io::Error::last_os_error());
        // SAFETY: fd is a fresh descriptor the OwnedFd takes sole ownership of.
        let held = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        std::io::Write::write_all(&mut &held, &file).expect("fill the memfd");
        let head =
            exec_head(me, held.as_raw_fd(), "", true, None).expect("what the caller holds is read");
        assert_eq!(head.interpreters, [interpreter.as_bytes()]);
    }
}

/// The interpreter read from a header is the one the kernel opens, and none is read from a file the
/// kernel refuses to load.
///
/// The kernel says which it opened by the errno it fails with: one name leads nowhere and the other
/// to a file nobody may execute, and a header it does not accept is `ENOEXEC`.
#[test]
fn the_interpreter_read_from_an_elf_header_is_the_one_the_kernel_opens() {
    use crate::testutil::elf_file;
    use std::os::unix::fs::PermissionsExt;
    const LOAD: u32 = 1;
    const INTERP: u32 = 3;
    let dir = TmpDir::new();
    let name = |file: &str| dir.join(file).to_str().expect("utf-8").to_string();
    let (absent, closed) = (name("absent"), name("closed"));
    std::fs::write(&closed, b"").expect("write the closed file");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (a, c) = (format!("{absent}\0"), format!("{closed}\0"));
    let (a, c) = (a.as_bytes(), c.as_bytes());
    let wide = |segments: &[(u32, &[u8])]| elf_file(true, segments);
    let patched = |at: usize, bytes: &[u8]| {
        let mut file = wide(&[(LOAD, b"x"), (INTERP, a)]);
        file[at..at + bytes.len()].copy_from_slice(bytes);
        file
    };
    let many = |count: usize| {
        let mut segments = vec![(LOAD, &b"x"[..]); count];
        segments.push((INTERP, a));
        wide(&segments)
    };
    let mut short = wide(&[(INTERP, a)]);
    short.pop();
    let widest = "the widest table";
    let cases = [
        ("one", wide(&[(INTERP, a)])),
        ("the other", wide(&[(INTERP, c)])),
        ("the first of two", wide(&[(INTERP, c), (INTERP, a)])),
        ("cut at a NUL", wide(&[(INTERP, &[c, a].concat())])),
        ("no NUL", wide(&[(INTERP, &a[..a.len() - 1])])),
        ("one byte", wide(&[(INTERP, b"\0"), (INTERP, a)])),
        ("too long", wide(&[(INTERP, &[a, &[0; 4096]].concat())])),
        ("another class", patched(4, &[1])),
        ("another order", patched(5, &[2])),
        ("another width", patched(54, &[57])),
        ("no table", patched(56, &[0])),
        ("a table out of reach", patched(32, &[0xff; 8])),
        ("a table past the end", patched(34, &[0xff])),
        ("a file cut short", short),
        (widest, many(1169)),
        ("a wider one", many(1170)),
    ];
    let mut opened = std::collections::BTreeSet::new();
    for (what, file) in cases {
        let path = dir.join("run");
        // A new file each time, so no copy of an earlier write descriptor is met.
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, &file).expect("write the file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let errno = crate::testutil::result_past_etxtbsy(what, || {
            std::process::Command::new(&path).output()
        })
        .expect_err("none of these can run")
        .raw_os_error();
        let probe = open_probe(&path).expect("a file just written");
        let read = head_of(&probe).expect("it is readable").interpreters;
        let kernel: &[&str] = match errno {
            Some(libc::ENOENT) => &[&absent],
            Some(libc::EACCES) => &[&closed],
            // Refused by a kernel that stops at one page, and read all the same.
            _ if what == widest => &[&absent],
            _ => &[],
        };
        let read: Vec<&str> = read
            .iter()
            .map(|name| std::str::from_utf8(name).expect("utf-8"))
            .collect();
        assert_eq!(read, kernel, "{what}: the kernel answered {errno:?}");
        opened.insert(errno);
    }
    assert!(
        [libc::ENOENT, libc::EACCES, libc::ENOEXEC]
            .iter()
            .all(|e| opened.contains(&Some(*e))),
        "each answer was met, or this compares nothing: {opened:?}"
    );
}

/// A `#!` line runs from memory too, and both spellings that reach it are decided.
///
/// An exec can name its target by **descriptor** rather than by a path, and the object behind it
/// need not have a name at all: `memfd_create` + a `#!` line + `execveat(fd, "", …, AT_EMPTY_PATH)`
/// -- which is what `fexecve` issues -- runs the interpreter with nothing on any filesystem to
/// point at. The plain `execve("/proc/self/fd/<n>")` spelling does the same. Both work, and both
/// would slip past a walk that resolves paths: such a descriptor links to
/// `/memfd:<name> (deleted)`, which resolves nowhere, so the head would not be read and the
/// interpreter would not be decided.
///
/// Driven through `python3` because the payload has to issue the syscall itself; skipped, and said
/// so, where the interpreter is not on this host.
#[test]
fn a_shebang_run_from_a_descriptor_is_decided_too() {
    need_host_programs!("/bin/sh");
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("MEMFD-EXEC: skipping, no python3 on this host");
        return;
    };
    // Two payloads, one per spelling. Each writes a `#!/bin/sh` script into a `memfd` and execs it;
    // the shell would exit 7, so any other code means it never ran.
    let common = "import os,ctypes\n\
         libc=ctypes.CDLL('libc.so.6',use_errno=True)\n\
         fd=libc.memfd_create(b'payload',0)\n\
         os.write(fd,b'#!/bin/sh\\nexit 7\\n')\n";
    let by_fd = format!(
        "{common}argv=(ctypes.c_char_p*2)(b'payload',None)\n\
         envp=(ctypes.c_char_p*1)(None)\n\
         libc.syscall({},fd,b'',argv,envp,{})\n\
         os._exit(9)\n",
        libc::SYS_execveat,
        libc::AT_EMPTY_PATH
    );
    let by_path = format!("{common}os.execv(f'/proc/self/fd/{{fd}}',['payload'])\nos._exit(9)\n");

    let mut decided = 0;
    for (spelling, code) in [("AT_EMPTY_PATH", &by_fd), ("/proc/self/fd", &by_path)] {
        // Whether this host runs a script from memory is asked with no supervisor. One that does
        // and runs it no more under a supervisor has met a refusal nothing asked for.
        let alone = std::process::Command::new(python)
            .args(["-c", code])
            .status()
            .expect("run the interpreter");
        if alone.code() != Some(7) {
            eprintln!("MEMFD-EXEC: skipped for {spelling}, which does not run here: {alone}");
            continue;
        }
        // The witness: under a policy denying something else the shell really runs from memory, so
        // a refusal below is the rule rather than the payload failing to pose the question.
        let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
        let (ran, _) =
            run_under_supervisor_n(&[python, "-c", code], &elsewhere, &ProcOverlay::new(), 2);
        assert_eq!(ran, Some(7), "{spelling}: nothing denies this script");

        // The finding: a `deny` on the interpreter stops it, though nothing on any filesystem was
        // named by the syscall.
        let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
        let (code, ring) =
            run_under_supervisor_n(&[python, "-c", code], &denied, &ProcOverlay::new(), 2);
        assert_ne!(
            code,
            Some(7),
            "a denied interpreter must not run from memory through {spelling}"
        );
        let events = ring.snapshot(None).events;
        assert!(
            events
                .iter()
                .any(|e| e.verdict == "deny" && e.command.contains("#! /bin/sh")),
            "the refusal is recorded, and names the interpreter the rule spoke about, for \
             {spelling}: {events:?}"
        );
        decided += 1;
    }
    // Each spelling may be skipped on its own, but a run that decided neither asserted nothing.
    if decided == 0 {
        skip_incapable!("MEMFD-EXEC: skipping, neither spelling ran from memory on this host");
    }
}

/// A file this supervisor can reach and not read is refused rather than run.
///
/// This is the arm that makes the read worth doing: a script in mode `0111` cannot be read by a
/// same-uid supervisor, yet `execve` on it succeeds and the kernel runs the interpreter -- it is
/// the *interpreter* that then fails to reopen the script, after it has already started. With
/// `#!/usr/bin/perl -esystem(...)` the payload rides in the interpreter's own argument and the
/// script is never needed at all. Deciding such a target on its path alone would let a denied
/// interpreter run behind a file the cage made unreadable on purpose.
#[test]
fn a_target_that_can_be_reached_and_not_read_is_refused() {
    need_host_programs!("/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    let dir = TmpDir::new();
    let path = dir.join("x.sh");
    std::fs::write(&path, "#!/bin/sh\nexit 7\n").expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o111)).expect("chmod");
    let script = path.to_str().expect("utf-8 script path").to_string();
    if std::fs::read(&path).is_ok() {
        skip_incapable!(
            "skipping: a capability overrides the mode here, so the case cannot be posed"
        );
        return;
    }

    // The witness, taken outside the supervisor because that is where the vector lives: the kernel
    // really does exec this file and really does start `/bin/sh`. That the spawn returns at all
    // says so -- an `execve` the kernel had refused comes back as the spawn's own error, and no
    // shell runs. The shell's failure is then its own, worded and numbered as that shell does:
    // dash exits 2 and bash 126, which is the refusal's code too, so the arms below tell a refusal
    // from it by the ring and not by the code alone. The file was just written, so its first exec
    // waits out the `ETXTBSY` a neighbouring test's fork can cause; once it has run, no copy of the
    // write descriptor is left for the runs below to meet.
    let ran = crate::testutil::result_past_etxtbsy("run the script", || {
        std::process::Command::new(&path).output()
    })
    .expect("the kernel must really start the interpreter here, or this test measures nothing");
    let shell_failure = ran.status.code();
    assert!(
        shell_failure.is_some_and(|c| c != 0 && c != 7) && !ran.stderr.is_empty(),
        "and the failure must be the shell's own, after it started: {:?} {:?}",
        ran.status,
        String::from_utf8_lossy(&ran.stderr)
    );

    // The finding: unreadable is refused, not waved through on the path's own verdict. Refused
    // under any policy and not only one naming `sh`, which is the deliberate part: what the `#!`
    // line would have said is exactly what could not be established, so there is no rule to consult
    // and the only safe answer is the one the syscall never runs on. The cost is stated with it --
    // an execute-only file does not run under an exec policy, however it is spelled.
    // But a policy that governs nothing does not refuse it. That shape is not hypothetical: a
    // launch that arms only the content lens builds exactly this exec side, and stopping an
    // execute-only file there would be a refusal no rule asked for.
    let governs_nothing = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    assert!(governs_nothing.governs_nothing(), "the premise of this arm");
    let (code, ring) = run_under_supervisor(&[&script], &governs_nothing, &ProcOverlay::new());
    assert_eq!(
        code, shell_failure,
        "with nothing to decide, the unreadable file is left to the kernel and the shell's own \
         failure comes back"
    );
    assert!(
        !ring
            .snapshot(None)
            .events
            .iter()
            .any(|e| e.verdict == "deny"),
        "and nothing was refused on the way"
    );

    for rules in [vec!["sh".to_string()], vec!["/bin/nonexistent".to_string()]] {
        let policy = ProcPolicy::new(ProcMode::Enforce, &[], &rules);
        let (code, ring) = run_under_supervisor(&[&script], &policy, &ProcOverlay::new());
        assert_eq!(
            code,
            Some(126),
            "a file that can be executed and not read must be refused rather than run"
        );
        assert!(
            ring.snapshot(None)
                .events
                .iter()
                .any(|e| e.verdict == "deny"),
            "and the refusal is recorded"
        );
    }

    // An interpreter a `#!` line names is reached inside the same call, and refused the same way.
    let through = dir.join("through.sh");
    write_executable(&through, &format!("#!{script}\n"));
    let through = through.to_str().expect("utf-8 script path");
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, ring) = run_under_supervisor(&[through], &policy, &ProcOverlay::new());
    let events = ring.snapshot(None).events;
    assert_eq!(
        code,
        Some(126),
        "an interpreter that is not read: {events:?}"
    );
    assert!(events.iter().any(|e| e.verdict == "deny"), "{events:?}");
}

/// A loader whose arguments run past what is read of them names no program to decide. That refuses
/// it where a rule could have named one, and stops nothing where no rule exists.
#[test]
fn a_loader_whose_program_was_not_established_runs_where_no_rule_exists() {
    need_host_programs!("/usr/bin/sh");
    let Some(loader) = own_dynamic_loader() else {
        skip_incapable!("skipping: this test binary maps no dynamic loader to name");
        return;
    };
    let loader = loader.to_str().expect("utf-8 loader path").to_string();
    let dir = TmpDir::new();
    let program = dir.join("asked-for");
    std::fs::copy("/usr/bin/sh", &program).expect("copy the shell");
    let mut payload = vec![loader.as_str()];
    payload.extend(["--inhibit-cache"; ARGV_WORDS_READ]);
    payload.extend([program.to_str().expect("a utf-8 fixture path"), "-c", ":"]);
    let elsewhere = ["/bin/nonexistent".to_string()];
    for (deny, code) in [(&elsewhere[..], Some(126)), (&[], Some(0))] {
        let policy = ProcPolicy::new(ProcMode::Enforce, &[], deny);
        let (ended, ring) = run_under_supervisor(&payload, &policy, &ProcOverlay::new());
        let events = ring.snapshot(None).events;
        assert_eq!(ended, code, "{deny:?}: {events:?}");
    }
}

/// A program a rule denies does not run because a dynamic loader was named in front of it.
///
/// `ld.so /usr/bin/curl` is a single `execve`, and the path it carries is the loader's. The kernel
/// loads and runs `curl` inside that call, so a supervisor deciding on the notified path alone sees
/// `ld-linux-x86-64.so.2`, matches no `curl` rule, and hands the decision to the mode's unmatched
/// default -- an allow under a denylist. Nothing is forged and nothing is written: the loader and
/// the program are both the system's own, and the whole manoeuvre is one line of shell.
///
/// So the loader's own argument list is read as well, and the program it names is decided too, on
/// the stricter of the two answers. The witness arms are what keep this from passing for the wrong
/// reason: the same invocation under a policy that denies something else must run to completion, and
/// the loader alone under the denying policy must still be allowed.
#[test]
fn a_program_a_loader_is_asked_to_run_is_decided_by_its_own_name() {
    need_host_programs!("/usr/bin/sh");
    let Some(loader) = own_dynamic_loader() else {
        skip_incapable!("skipping: this test binary maps no dynamic loader to name");
        return;
    };
    let loader = loader.to_str().expect("utf-8 loader path").to_string();
    // A copy of the shell under a name of its own. The loader is the process's program here, and a
    // coreutils that checks the two agree, as some hosts carry, would not run through it.
    let dir = TmpDir::new();
    let program = dir.join("asked-for");
    std::fs::copy("/usr/bin/sh", &program).expect("copy the shell");
    let program = program.to_str().expect("a utf-8 fixture path");

    // The witness: the same command under a policy that denies something else runs to completion,
    // so the refusal below is the rule and not the loader failing to work here at all.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, ring) = run_under_supervisor(
        &[&loader, program, "-c", ":"],
        &elsewhere,
        &ProcOverlay::new(),
    );
    assert_eq!(
        code,
        Some(0),
        "the loader must really run its argument here, or this test measures nothing"
    );
    assert!(
        ring.snapshot(None)
            .events
            .iter()
            .any(|e| e.verdict == "allow"),
        "and that invocation is recorded as allowed"
    );

    // The finding: a `deny` on the program's own name stops it, even named through the loader.
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["asked-for".to_string()]);
    let (code, ring) =
        run_under_supervisor(&[&loader, program, "-c", ":"], &denied, &ProcOverlay::new());
    assert_eq!(
        code,
        Some(126),
        "a denied program must not run because a loader was named in front of it"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events.iter().any(|e| e.verdict == "deny"),
        "and the refusal is recorded: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.verdict == "deny" && e.command.contains(program)),
        "the record names the program the rule spoke about, not only the loader: {events:?}"
    );

    // An option that takes a value is stepped over rather than read as the program. Without that,
    // "the first word that is not an option" is a word the cage picks: `--library-path /x` would
    // put `/x` in front of the program and the rule would be matched against it.
    let (code, _) = run_under_supervisor(
        &[
            &loader,
            "--library-path",
            "/nonexistent-libpath",
            program,
            "-c",
            ":",
        ],
        &denied,
        &ProcOverlay::new(),
    );
    assert_eq!(
        code,
        Some(126),
        "an option's value must not be mistaken for the program the loader will run"
    );

    // The other half of the same rule: the loader is not itself denied by a rule about what it was
    // asked to load, so running it against an allowed program still works -- through the same
    // value-taking option, so the step-over is pinned in both directions.
    let (code, _) = run_under_supervisor(
        &[
            &loader,
            "--library-path",
            "/nonexistent-libpath",
            "/usr/bin/sh",
            "-c",
            "exit 7",
        ],
        &denied,
        &ProcOverlay::new(),
    );
    assert_eq!(
        code,
        Some(7),
        "a rule about one program must not close the loader to every other"
    );
}

/// The other half: an allowed target is `CONTINUE`d and really runs, so the shim is replaced by
/// the payload and the payload's own exit code is what comes back.
#[test]
fn an_allowed_execve_runs_the_payload() {
    need_host_programs!("/bin/true");
    // A denylist that denies something else entirely: `/bin/true` is unmatched, which under
    // `enforce` means allowed.
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let (code, ring) = run_under_supervisor(&["/bin/true"], &policy, &ProcOverlay::new());

    assert_eq!(code, Some(0), "the allowed payload must have run");
    assert!(
        ring.snapshot(None)
            .events
            .iter()
            .any(|e| e.command.contains("/bin/true") && e.verdict == "allow"),
        "the ring must record the allowed exec"
    );
}

/// A strict allowlist must not break name lookup. `execvp("true")` is not one syscall: it issues
/// an `execve` per `PATH` entry until one succeeds, and glibc only keeps walking on the errnos of
/// an absence and on `EACCES`. Refusing a candidate that was never there with `EPERM` would abort
/// the walk before it reached the directory that has the program — so the refusal answers with the
/// absence the kernel would, and the lookup completes. Without that, an allowlisted program not
/// sitting in the first `PATH` entry is unlaunchable.
#[test]
fn a_confined_allowlist_still_lets_a_name_lookup_find_its_program() {
    need_host_programs!("/usr/bin/env", "/usr/bin/true");
    let empty = TmpDir::new();
    std::fs::create_dir_all(empty.join("a")).expect("an empty PATH entry");
    std::fs::write(empty.join("b"), "").expect("a PATH entry that is no directory");
    let path = format!(
        "{}:{}:/usr/bin",
        empty.join("a").display(),
        empty.join("b").display()
    );

    let policy = ProcPolicy::new(
        ProcMode::Confine,
        &["/usr/bin/env".to_string(), "/usr/bin/true".to_string()],
        &[],
    );
    let (code, ring) = run_under_supervisor_full(
        &["/usr/bin/env", "true"],
        &policy,
        &ProcOverlay::new(),
        8,
        Some(&path),
    );

    let events = ring.snapshot(None).events;
    assert_eq!(
        code,
        Some(0),
        "the allowed program must still be found through PATH: {events:?}"
    );
    for candidate in ["/a/true", "/b/true"] {
        assert!(
            events
                .iter()
                .any(|e| e.command.ends_with(candidate) && e.verdict == "absent"),
            "the walk's earlier candidates are refused, and recorded as the absences they are — \
             that is the situation under test: {candidate} in {events:?}"
        );
    }
    assert!(
        events
            .iter()
            .any(|e| e.command == "/usr/bin/true" && e.verdict == "allow"),
        "and the walk reached the real one: {events:?}"
    );
}

/// Under `ask` a name lookup reaches its program without a question for each `PATH` entry it passes
/// through: a candidate that is not there is answered as the absence it is, and the lookup goes on.
/// So does one under an entry that is a file and no directory, and one under a relative entry.
#[test]
fn a_name_lookup_under_ask_waits_for_no_candidate_that_is_not_there() {
    need_host_programs!("/bin/sh", "/usr/bin/env", "/usr/bin/true");
    let dir = TmpDir::new();
    std::fs::create_dir_all(dir.join("a")).expect("an empty PATH entry");
    std::fs::create_dir_all(dir.join("b")).expect("another empty PATH entry");
    std::fs::write(dir.join("c"), "").expect("a PATH entry that is no directory");
    let policy = ProcPolicy::new(
        ProcMode::Ask,
        &["/bin/sh", "/usr/bin/env", "/usr/bin/true"].map(String::from),
        &[],
    );
    let absolute = |name: &str| dir.join(name).display().to_string();
    let relative = |name: &str| name.to_string();
    let entries: [&dyn Fn(&str) -> String; 2] = [&absolute, &relative];
    for entry in entries {
        let looked_up = format!(
            "cd {} && PATH={}:{}:{}:/usr/bin exec /usr/bin/env true",
            sh_word(dir.path()),
            entry("a"),
            entry("b"),
            entry("c"),
        );
        let (code, ring) = run_under_supervisor_n(
            &["/bin/sh", "-c", &looked_up],
            &policy,
            &ProcOverlay::new(),
            6,
        );
        let decided: Vec<(String, String)> = ring
            .snapshot(None)
            .events
            .into_iter()
            .map(|e| (e.verdict.to_string(), e.command))
            .collect();
        let absent = |name: &str| ("absent".to_string(), format!("{}/true", entry(name)));
        let allowed = |path: &str| ("allow".to_string(), path.to_string());
        assert_eq!(
            decided,
            [
                allowed("/bin/sh"),
                allowed("/usr/bin/env"),
                absent("a"),
                absent("b"),
                absent("c"),
                allowed("/usr/bin/true"),
            ]
        );
        assert_eq!(code, Some(0), "the program is found further on");
    }
}

/// A candidate that is refused as an absence is told the one its kernel would tell: a shell says of
/// a name under a file that it is under no directory, and of another that it is not found.
#[test]
fn an_absence_is_told_as_the_kernel_tells_it() {
    need_host_programs!("/bin/bash");
    let dir = TmpDir::new();
    std::fs::write(dir.join("file"), "").expect("a file");
    let allowed = ["/bin/bash".to_string()];
    // Under a posture that lets through what no rule names, there is nothing to refuse either.
    for (mode, verdict) in [
        (ProcMode::Ask, "absent"),
        (ProcMode::Confine, "absent"),
        (ProcMode::Enforce, "allow"),
    ] {
        let denied = match mode {
            ProcMode::Enforce => vec!["/bin/nonexistent".to_string()],
            _ => vec![],
        };
        let policy = ProcPolicy::new(mode, &allowed, &denied);
        // `bash` ends with 127 on `ENOENT`, and with 126 on any other failure of the exec.
        for (name, expected) in [("file/x", 126), ("absent", 127)] {
            let path = dir.join(name).display().to_string();
            let (code, ring) = run_under_supervisor_n(
                &["/bin/bash", "-c", &format!("{path}; exit $?")],
                &policy,
                &ProcOverlay::new(),
                2,
            );
            let events = ring.snapshot(None).events;
            let last = events.last().map(|e| e.verdict.as_str());
            assert_eq!(last, Some(verdict), "{mode:?} {name}: {events:?}");
            assert_eq!(code, Some(expected), "{mode:?} {name}");
        }
    }
}

/// What the head of a program could not be read for: nothing there for the kernel to run, which
/// leaves the path's own verdict standing, or something this supervisor could not see.
#[test]
fn only_an_exec_that_finds_nothing_is_decided_by_its_path_alone() {
    for errno in [libc::ENOENT, libc::ENOTDIR, libc::EBADF, libc::ESRCH] {
        assert!(nothing_reached(errno), "errno {errno}");
    }
    for errno in [
        libc::EACCES,
        libc::EPERM,
        libc::ELOOP,
        libc::ENAMETOOLONG,
        libc::EIO,
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOMEM,
        libc::ENOSYS,
        libc::EXDEV,
    ] {
        assert!(!nothing_reached(errno), "errno {errno}");
    }
}

/// A path relative to a descriptor is read, and looked up when it is refused, from the directory
/// that descriptor holds, as the kernel does it; and a link that leads nowhere is an absence.
#[test]
fn an_exec_against_a_descriptor_is_decided_from_the_directory_it_holds() {
    use std::os::fd::AsRawFd as _;
    let dir = TmpDir::new();
    let name = "sbx-only-in-the-directory-held";
    write_executable(&dir.join(name), "#!/bin/sh\nexit 7\n");
    std::os::unix::fs::symlink("nowhere", dir.join("dangling")).expect("a dangling link");
    let held = std::fs::File::open(dir.path()).expect("the directory");
    let (me, at) = (std::process::id(), held.as_raw_fd());
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let parts = DecidingParts::new();
    let verdict = |dirfd: libc::c_int, name: &str| {
        let path = std::ffi::CString::new(name).expect("no NUL in it");
        exec_verdict(
            &parts.cx(&denied),
            &[],
            me,
            dirfd,
            path.as_ptr() as u64,
            0,
            None,
        )
        .verdict
    };
    assert_eq!(verdict(at, name), Verdict::Deny, "its `#!` line is read");
    assert_eq!(
        verdict(libc::AT_FDCWD, name),
        Verdict::Allow,
        "the premise: this process's own directory has no such name"
    );
    let errno = |dirfd, name: &str| refusal_errno(me, Some(&(dirfd, name.as_bytes().to_vec())));
    assert_eq!(errno(at, name), libc::EPERM);
    assert_eq!(errno(libc::AT_FDCWD, name), libc::ENOENT);
    assert_eq!(errno(at, "dangling"), libc::ENOENT);
}

/// A run learns the programs that are there for the **cage**, by a name another run finds again.
#[test]
fn a_program_is_learned_where_the_cage_has_it() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let (covered, link) = (canonical.join("covered"), canonical.join("link"));
    std::fs::create_dir(&covered).expect("the directory the mount goes over");
    std::fs::write(covered.join("ours"), "").expect("a file of this side");
    let word = sh_word(&covered);
    let setup = format!(
        "mount -t tmpfs tmpfs {word} || exit 1\n\
         echo x > {word}/theirs && ln -s {word}/theirs {} || exit 1",
        sh_word(&link)
    );
    let (cage, pid) = match cage_with_its_own_pids(&canonical, &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let learned = |path: &std::path::Path| learnable(pid, path.to_str().expect("a UTF-8 path"));
    let answers = [
        learned(&covered.join("theirs")),
        learned(&link),
        learned(&covered.join("ours")),
        learned(std::path::Path::new("/proc/self/fd/0")),
        learned(std::path::Path::new("./anything")),
    ];
    drop(cage);
    assert_eq!(
        answers,
        [true, true, false, false, true],
        "its own file, a link to it, one of this side only, what it held at one moment, and a \
         relative name"
    );
}

/// A `PATH` entry whose name is no text does not stop the lookup that passes through it.
///
/// Every candidate such an entry gives is a name no rule can be matched against, and it is refused.
/// One that is not there is refused as the absence it is, so the lookup goes on to the entry that
/// has the program; one that is there is a refusal like any other, recorded and announced.
#[test]
fn a_name_lookup_goes_on_past_a_path_entry_whose_name_is_no_text() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    need_host_programs!("/bin/sh", "/usr/bin/env", "/usr/bin/true");
    let dir = TmpDir::new();
    let odd = dir.path().join(OsStr::from_bytes(b"p\xff"));
    std::fs::create_dir_all(&odd).expect("a PATH entry whose name is no text");
    let lookup = format!(
        "PATH={}:/usr/bin exec /usr/bin/env true",
        crate::testutil::sh_word(&odd)
    );
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let walked =
        || run_under_supervisor_n(&["/bin/sh", "-c", &lookup], &policy, &ProcOverlay::new(), 8);

    let (code, ring) = walked();
    let events = ring.snapshot(None).events;
    assert_eq!(code, Some(0), "the program is found further on: {events:?}");
    assert!(
        events
            .iter()
            .any(|e| e.command.ends_with("/p\\xff/true") && e.verdict == "absent"),
        "the candidate that was not there is recorded as an absence: {events:?}"
    );

    std::os::unix::fs::symlink("/usr/bin/true", odd.join("true")).expect("plant a candidate");
    let (code, ring) = walked();
    let events = ring.snapshot(None).events;
    assert_ne!(
        code,
        Some(0),
        "a candidate that is there ends it: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.command.ends_with("/p\\xff/true") && e.verdict == "deny"),
        "and is recorded as a refusal: {events:?}"
    );
}

/// The gate covers the process **tree**, not just the command it was handed. The filter the shim
/// installs is inherited across `fork` *and* `exec`, so a program the payload runs — and one that
/// program runs in turn — traps the same supervisor. That is what makes a rule mean "this may run
/// in this cage" rather than "the first command may run this", and it is the property the whole
/// enforcement posture rests on: without it, allowing one program would hand it an unwatched tree.
/// Exercised here rather than taken from the kernel's documentation.
#[test]
fn a_grandchild_execve_traps_the_same_supervisor() {
    need_host_programs!("/usr/bin/timeout", "/bin/true");
    // `timeout` forks and execs its argument, so the denied target is reached across both — a
    // chain the payload's own exec could not demonstrate on its own.
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/true".to_string()]);
    let (_, ring) = run_under_supervisor_n(
        &["/usr/bin/timeout", "5", "/bin/true"],
        &policy,
        &ProcOverlay::new(),
        2,
    );

    let events = ring.snapshot(None).events;
    assert!(
        events
            .iter()
            .any(|e| e.command.contains("/usr/bin/timeout") && e.verdict == "allow"),
        "the payload's own exec must be allowed through: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.command.contains("/bin/true") && e.verdict == "deny"),
        "the exec a *forked descendant* attempts must reach the supervisor too — if this is \
         missing, the filter did not survive fork+exec: {events:?}"
    );
}

/// A live `--session` overlay deny reaches the real syscall handler: the config policy denies
/// **nothing** and the deny for `/bin/true` lives only in the [`ProcOverlay`]. The deterministic
/// proof of the link that the cage `--session` e2e (skipped where the host cannot sandbox) would
/// otherwise be the only cover for.
#[test]
fn a_session_overlay_deny_returns_eperm_at_the_syscall() {
    need_host_programs!("/bin/true");
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let overlay = ProcOverlay::new();
    overlay.remember(Verdict::Deny, "/bin/true", Held::Session);

    let (code, ring) = run_under_supervisor(&["/bin/true"], &policy, &overlay);

    assert_eq!(
        code,
        Some(126),
        "an overlay-sourced deny must refuse the payload at the syscall"
    );
    assert!(
        ring.snapshot(None)
            .events
            .iter()
            .any(|e| e.command.contains("/bin/true") && e.verdict == "deny"),
        "the ring must show the overlay-denied exec"
    );
}

/// A deny whose time is over refuses nothing, and leaves a policy that governs nothing governing
/// nothing.
#[test]
fn a_session_deny_whose_time_is_over_refuses_nothing() {
    use crate::sandbox::given::tests::{HOUR, OVER};
    need_host_programs!("/bin/true");
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    let overlay = ProcOverlay::new();
    overlay.remember(Verdict::Deny, "/bin/true", HOUR);
    assert!(overlay.has_rules());
    assert_eq!(overlay.decide(&policy, &[], "/bin/true"), Verdict::Deny);

    overlay.remember(Verdict::Deny, "/bin/true", OVER);
    assert!(!overlay.has_rules());
    assert!(overlay.snapshot().is_empty());
    let (code, ring) = run_under_supervisor(&["/bin/true"], &policy, &overlay);
    assert_eq!(code, Some(0));
    let events = ring.snapshot(None).events;
    assert!(events.iter().all(|e| e.verdict != "deny"), "{events:?}");
}

/// The shim refuses to run its payload when it cannot reach a supervisor. This is the property
/// that makes enforcement a boundary rather than a preference: a launch whose supervisor is gone
/// must run nothing, not run everything.
#[test]
fn the_shim_refuses_to_run_a_payload_with_no_supervisor() {
    need_host_programs!("/bin/touch");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let marker = dir.join("the-payload-ran");

    let status = spawn_shim(
        std::process::Command::new(&shim)
            .arg(dir.join("nothing-is-listening.sock"))
            .arg("--")
            .arg("/bin/touch")
            .arg(&marker),
    )
    .wait()
    .expect("wait for the shim");

    assert_eq!(
        status.code(),
        Some(96),
        "an unreachable supervisor must be reported, not worked around"
    );
    assert!(
        !marker.exists(),
        "the payload ran unenforced — the shim must never fall back to executing it"
    );
}

/// A supervisor the shim cannot reach is reported by the reason its connect gave: no socket at the
/// path, a socket nobody listens on any more and a path that runs through a file are three
/// different faults, and an answer that named none of them would leave each to be guessed at.
#[test]
fn the_shim_names_why_it_could_not_reach_its_supervisor() {
    need_host_programs!("/bin/touch");
    let dir = TmpDir::new();
    let shim = materialized_shim(&dir);
    let file = dir.join("f");
    std::fs::write(&file, b"").expect("write the file the third path runs through");
    let stale = dir.join("gone.sock");
    crate::testutil::leave_stale_socket(&stale);
    let forms = [
        ("nothing at the path", dir.join("none.sock"), libc::ENOENT),
        ("a socket nobody listens on", stale, libc::ECONNREFUSED),
        ("a path through a file", file.join("s.sock"), libc::ENOTDIR),
    ];

    let mut failures = Vec::new();
    for (form, sock, errno) in forms {
        let marker = dir.join("the-payload-ran");
        let out = spawn_shim(
            std::process::Command::new(&shim)
                .arg(&sock)
                .arg("--")
                .arg("/bin/touch")
                .arg(&marker)
                .stderr(std::process::Stdio::piped()),
        )
        .wait_with_output()
        .expect("wait for the shim");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let named = format!("(os error {errno})");
        if out.status.code() != Some(96) || !stderr.contains(&named) || marker.exists() {
            failures.push(format!(
                "{form}: exit {:?}, payload ran: {}, stderr {stderr:?}, expected {named}",
                out.status.code(),
                marker.exists()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "an unreachable supervisor must be refused with its cause named: {failures:#?}"
    );
}

/// The errno a refusal of `path`, which `pid` runs from its working directory, answers with.
fn refused(pid: u32, path: &str) -> libc::c_int {
    refusal_errno(pid, Some(&(libc::AT_FDCWD, path.as_bytes().to_vec())))
}

/// The pieces a [`Deciding`] borrows, owned by the caller so the context has something to point
/// at. Only the policy is left out: it is what each test below varies.
struct DecidingParts {
    overlay: ProcOverlay,
    ring: ExecRing,
    pending: PendingExec,
    notifier: crate::sandbox::notify_sink::Notifier,
    undecidable: Undecidable,
    lens: Option<OpenLens>,
    binfmt: Vec<crate::proc_policy::BinfmtRule>,
}

impl DecidingParts {
    fn new() -> DecidingParts {
        DecidingParts {
            overlay: ProcOverlay::new(),
            ring: ExecRing::new(8),
            binfmt: Vec::new(),
            pending: PendingExec::new(),
            notifier: crate::sandbox::notify_sink::Notifier::disabled(),
            undecidable: Undecidable::default(),
            lens: None,
        }
    }

    /// The same pieces with a content lens armed. What it looks for does not matter to the tests
    /// below — they are about the opens it never gets to look at.
    fn with_lens() -> DecidingParts {
        let policy = crate::open_policy::OpenPolicy::compile(&["secret".to_string()], 4096)
            .expect("a valid pattern")
            .expect("a non-empty policy");
        DecidingParts {
            lens: Some(OpenLens::new(
                ContentScan::new(policy, PathBuf::from("/")),
                Arc::default(),
            )),
            ..DecidingParts::new()
        }
    }

    fn cx<'a>(&'a self, policy: &'a ProcPolicy) -> Deciding<'a> {
        Deciding {
            policy,
            overlay: &self.overlay,
            ring: &self.ring,
            pending: &self.pending,
            notifier: &self.notifier,
            open: self.lens.as_ref(),
            binfmt: &self.binfmt,
            undecidable: &self.undecidable,
            learn: None,
        }
    }
}

/// The two halves of a decision a test compares: the verdict and the name it is recorded under.
///
/// The third and fourth -- the path the errno is chosen from, and why a refusal refused -- are
/// asserted where they are the subject, not on every decision.
fn decided(d: Decided) -> (Verdict, String) {
    (d.verdict, d.shown)
}

/// A pid no process holds, since pids are handed out below `pid_max` and `pid_max` cannot be raised
/// past `PID_MAX_LIMIT`, at most this number on a 64-bit kernel. Opening its memory fails as it
/// does for a target reaped mid-decision, or for every target on a host that refuses this
/// supervisor the read, so the tests below reach that branch on any host and as any user.
const UNREADABLE: (u32, u64) = (1 << 22, 0);

/// A poisoned overlay still decides, and still takes a rule.
///
/// This is the lock taken on every notified `execve`, so the cost of propagating a poisoning
/// here is not a failed read but a supervisor that stops deciding — after which no rule applies
/// to anything. Both halves are held: the decision the overlay was already carrying survives,
/// and a rule loaded afterwards still reaches it.
#[test]
fn a_poisoned_overlay_still_decides_and_still_takes_a_rule() {
    let overlay = std::sync::Arc::new(ProcOverlay::new());
    overlay.remember(Verdict::Deny, "curl", Held::Session);
    let base = ProcPolicy::new(ProcMode::Enforce, &[], &[]);

    let poisoner = std::sync::Arc::clone(&overlay);
    let panicked = std::thread::spawn(move || {
        let _g = write_locked(&poisoner.inner);
        panic!("the writer gives up mid-flight");
    })
    .join();
    assert!(
        panicked.is_err(),
        "the fixture must actually poison the overlay"
    );
    assert!(
        overlay.inner.read().is_err(),
        "…and the standard take must see it poisoned"
    );

    assert_eq!(
        overlay.decide(&base, &[], "/usr/bin/curl"),
        Verdict::Deny,
        "the rule the session loaded before the panic still refuses"
    );
    overlay.remember(Verdict::Deny, "wget", Held::Session);
    assert_eq!(
        overlay.decide(&base, &[], "/usr/bin/wget"),
        Verdict::Deny,
        "and a rule loaded after it still reaches the decision"
    );
}

#[test]
fn an_execve_whose_target_cannot_be_read_takes_the_modes_default_and_every_one_is_counted() {
    // The fallback itself is deliberate and stays: a supervisor that refused every read it could
    // not make would brick a cage on one process reaped mid-decision. What must not stay is that
    // it passes unremarked. The exec ring notes such a target as `<unreadable>`, but the ring is
    // bounded, so a run where every read fails evicts the real entries and leaves a tail that
    // reads like ordinary traffic. The count is what separates one race from a policy that is
    // deciding nothing by name, so every occurrence counts and not only the one that warned.
    for (mode, expected) in [
        (ProcMode::Enforce, Verdict::Allow),
        (ProcMode::Confine, Verdict::Deny),
        (ProcMode::Ask, Verdict::Ask),
    ] {
        let policy = ProcPolicy::new(mode, &[], &[]);
        let parts = DecidingParts::new();
        let cx = parts.cx(&policy);
        let (pid, addr) = UNREADABLE;
        for _ in 0..3 {
            assert_eq!(
                decided(exec_verdict(&cx, &[], pid, libc::AT_FDCWD, addr, 0, None)),
                (expected, "<unreadable>".to_string()),
                "under {mode:?}"
            );
        }
        assert_eq!(
            parts.undecidable.exec.load(Ordering::Relaxed),
            3,
            "under {mode:?}: every undecidable exec counts, not only the first"
        );
    }
}

/// A read that did not work keeps the mode's default where the denylist holds a rule too.
///
/// An empty one decides nothing, so it would allow such a target whatever the fallback did. With a
/// rule on it, refusing what could not be read would brick the cage on one process reaped
/// mid-decision.
#[test]
fn an_execve_that_could_not_be_read_is_still_allowed_by_a_denylist_that_holds_a_rule() {
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["curl".to_string()]);
    let parts = DecidingParts::new();
    let (pid, addr) = UNREADABLE;
    assert_eq!(
        decided(exec_verdict(
            &parts.cx(&policy),
            &[],
            pid,
            libc::AT_FDCWD,
            addr,
            0,
            None
        )),
        (Verdict::Allow, "<unreadable>".to_string())
    );
    assert_eq!(parts.undecidable.exec.load(Ordering::Relaxed), 1);
}

/// A file the lens meant to examine and could not is closed, and said to be where the failure is
/// this process's own: nothing else would tell its reader why the open was refused.
///
/// The two reads here act on an `O_PATH` descriptor this process already holds, which is why they
/// are driven through the seam that decides on their results rather than by making `readlink` and
/// `fstat` fail: the failing arm exists and has to be reachable.
#[test]
fn a_probe_whose_own_reads_did_not_answer_closes_the_file_and_says_so() {
    let dir = TmpDir::new();
    let file = dir.join("resolved.txt");
    std::fs::write(&file, b"x").expect("write the fixture");
    let meta = || std::fs::metadata(&file).expect("stat the fixture");
    let boom = || std::io::Error::from_raw_os_error(libc::EBADF);

    // The witness: two answers are the ordinary path, and it reports nothing at all.
    match probe_facts("resolved.txt", Ok(file.clone()), Ok(meta())) {
        Ok((resolved, _)) => assert_eq!(resolved, file, "the walk's own answer is carried through"),
        Err(_) => panic!("two answers are not a failure"),
    }

    for (which, resolved, m) in [
        ("the resolved path", Err(boom()), Ok(meta())),
        ("the metadata", Ok(file.clone()), Err(boom())),
        ("both", Err(boom()), Err(boom())),
    ] {
        match probe_facts("resolved.txt", resolved, m) {
            Ok(_) => panic!("{which} did not answer, so there is nothing to decide on"),
            Err(outcome) => {
                assert_eq!(
                    outcome.errno,
                    Some(libc::EACCES),
                    "{which}: this process's own errno says nothing to the cage"
                );
                let report = outcome
                    .report
                    .unwrap_or_else(|| panic!("{which}: closed, and nothing said"));
                assert_eq!(
                    report.uncovered,
                    Some(super::open_lens::Uncovered::Unread),
                    "{which}: nothing was examined, which is not a truncated scan"
                );
                assert_eq!(report.path, "resolved.txt");
            }
        }
    }
}

/// Locate `bwrap` on `PATH`, for the one test below that needs a second mount namespace.
///
/// The cage is the fixture: what is under test is a walk from a root that is not this process's, so
/// with no second namespace the two answers coincide and nothing is measured. `None` where the host
/// has no `bwrap`; on a host that has one the test runs, which is the only state its assertions
/// mean anything in.
fn bwrap_on_path() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join("bwrap"))
            .find(|c| c.is_file())
    })
}

/// Run the shim inside a cage of its own and answer the one `execve` it issues.
///
/// The cage is one `unshare`: a user namespace and a mount namespace, with a tmpfs over a directory
/// that exists on the host as well. That is the whole fixture the two tests below need -- a name the
/// cage resolves to one file and this process to another, or to nothing -- and it keeps the rest of
/// the filesystem shared, so the shim and its handoff socket stay reachable from inside. `{cage}` in
/// `setup` and in `target` is replaced with that directory, escaped for the single quotes both
/// write it inside; `plant` fills its **host** side first, before the tmpfs hides it from the cage.
///
/// `None` where the host cannot stand up a namespace at all, or refuses the cage its tmpfs, which is
/// the caller's skip: with the target in this process's own namespace the two walks coincide and
/// nothing is measured. A shim that ends in the cage without its handoff is a failure instead.
fn run_in_cage(
    setup: &str,
    target: &str,
    policy: &ProcPolicy,
    plant: impl FnOnce(&std::path::Path),
) -> Option<(Option<i32>, Arc<ExecRing>)> {
    run_in_cage_as(Pids::Shared, setup, target, policy, plant)
}

/// The arguments that run the ignored test `entry` alone, handed `with`, as the payload of one of
/// the harnesses here. Such a process is not dumpable ([`crate::testutil::when_run_alone`]).
///
/// `caged` puts it in namespaces of its own, as a launch puts its cage. The user namespace is one this
/// process owns, which is what the kernel asks of a reader by `process_vm_readv`, and holds no root:
/// the files the kernel keeps for root would otherwise be this process's own. The mounts are copies,
/// so that nothing this process holds passes for something of the cage's. Outside them, a process
/// that is not dumpable is read by root alone. `None` where the host grants no such namespace.
fn alone_as_payload(entry: &str, with: &std::path::Path, caged: bool) -> Option<Vec<String>> {
    let alone = crate::testutil::alone(entry, with);
    let text = |word: &std::ffi::OsStr| word.to_str().expect("utf-8 words").to_string();
    let found = |name: &str| crate::pathfind::find_on_path(name).map(|at| text(at.as_os_str()));
    let mut payload = Vec::new();
    if caged {
        let namespaces = [found("unshare")?]
            .into_iter()
            .chain(["--user", "--map-current-user", "--mount"].map(String::from));
        payload.extend(namespaces);
        // Asked of `unshare` itself: a host's AppArmor rules answer by the program that asks.
        let made = std::process::Command::new(&payload[0])
            .args(&payload[1..])
            .arg("true")
            .stderr(std::process::Stdio::null())
            .status();
        if !made.is_ok_and(|ended| ended.success()) {
            return None;
        }
    }
    payload.push(found("env").expect("`env` on PATH"));
    for (name, value) in alone.get_envs() {
        payload.push(format!(
            "{}={}",
            text(name),
            text(value.unwrap_or_default())
        ));
    }
    payload.push(text(alone.get_program()));
    payload.extend(alone.get_args().map(text));
    Some(payload)
}

/// Fail unless this process is one the kernel keeps `/proc/<pid>/mem` and `/proc/<pid>/fd` of from
/// anyone but root.
fn assert_not_dumpable() {
    // SAFETY: plain integer arguments, a question about the calling process.
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    assert_eq!(
        dumpable, 0,
        "this process is readable, so nothing is measured"
    );
}

/// `openat(dirfd, name, flags)`, or the errno it met.
fn opened_at(
    dirfd: libc::c_int,
    name: &str,
    flags: libc::c_int,
) -> Result<std::fs::File, libc::c_int> {
    use std::os::fd::FromRawFd as _;
    let name = std::ffi::CString::new(name).expect("a name with no NUL");
    // SAFETY: `name` is a live NUL-terminated path for the duration of the call.
    let fd = unsafe { libc::openat(dirfd, name.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    // SAFETY: `fd` is a fresh descriptor nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// The body of [`a_process_that_is_not_dumpable_is_scanned_like_any_other`], in its cage; anywhere
/// else it does nothing.
#[test]
#[ignore = "run alone, in a cage, by the test that reads how it ended"]
fn a_process_that_is_not_dumpable_opens_files() {
    crate::testutil::when_run_alone(|project| {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsRawFd as _;
        assert_not_dumpable();
        std::env::set_current_dir(project)?;
        let here = std::fs::File::open(".")?;
        let read = |mut file: std::fs::File| {
            let mut bytes = [0u8; 64];
            let n = file.read(&mut bytes).expect("the file is read");
            String::from_utf8_lossy(&bytes[..n]).into_owned()
        };
        let project = std::path::Path::new(project);
        for (name, expected) in [
            ("clear.txt", Ok("nothing here".to_string())),
            ("secret.txt", Err(libc::EACCES)),
        ] {
            let outright = project.join(name);
            let outright = outright.to_str().expect("utf-8 fixture path");
            for (how, dirfd, path) in [
                ("relative", libc::AT_FDCWD, name),
                ("absolute", libc::AT_FDCWD, outright),
                ("from a directory held open", here.as_raw_fd(), name),
            ] {
                assert_eq!(
                    opened_at(dirfd, path, libc::O_RDONLY).map(read),
                    expected,
                    "{name}, {how}"
                );
            }
        }
        // From a thread that is not the leader of its group, which is the one the kernel names. A
        // kernel that opens no pidfd on such a thread leaves this supervisor no copy to take.
        let taken = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: `gettid` takes nothing; `pidfd_open` returns a new descriptor or -1.
                    let own = unsafe {
                        libc::syscall(libc::SYS_pidfd_open, libc::gettid(), libc::O_EXCL)
                    };
                    let opened = opened_at(here.as_raw_fd(), "clear.txt", libc::O_RDONLY);
                    (own >= 0, opened.map(read))
                })
                .join()
                .expect("the thread ends on its own")
        });
        assert!(
            matches!(&taken, (true, Ok(text)) if text == "nothing here")
                || taken == (false, Err(libc::EACCES)),
            "from another thread: {taken:?}"
        );
        // What this process holds, by the kernel's own names for it: a file, and a pipe on
        // no mount.
        let clear = std::fs::File::open("clear.txt")?;
        let held = format!("/proc/self/fd/{}", clear.as_raw_fd());
        assert_eq!(
            opened_at(libc::AT_FDCWD, &held, libc::O_RDONLY).map(read),
            Ok("nothing here".to_string()),
            "a file held"
        );
        assert_eq!(
            opened_at(libc::AT_FDCWD, &held, libc::O_RDONLY | libc::O_NOFOLLOW).map(|_| ()),
            Err(libc::ELOOP),
            "whose name is a link, to an open that follows none"
        );
        let (from, mut into) = std::io::pipe()?;
        for named in ["/proc/self/fd", "/dev/fd"] {
            into.write_all(b"through")?;
            let held = format!("{named}/{}", from.as_raw_fd());
            assert_eq!(
                opened_at(libc::AT_FDCWD, &held, libc::O_RDONLY).map(read),
                Ok("through".to_string()),
                "a pipe held, by {named}"
            );
        }
        // SAFETY: a NUL-terminated name; the call returns a new descriptor or -1.
        let memory = unsafe { libc::memfd_create(c"held".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(memory >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: `memory` was just returned by the kernel and nothing else owns it.
        let mut memory = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(memory) };
        memory.write_all(b"in memory")?;
        let held = format!("/proc/self/fd/{}", memory.as_raw_fd());
        assert_eq!(
            opened_at(libc::AT_FDCWD, &held, libc::O_RDONLY).map(read),
            Ok("in memory".to_string()),
            "a memory file held"
        );
        let made = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        assert_eq!(
            opened_at(here.as_raw_fd(), "made.txt", made).map(|_| ()),
            Ok(()),
            "a file made from a directory held open"
        );
        Ok(())
    });
}

/// The files the two tests of a scan below open, one of them matching the pattern given with it.
fn scanned_project() -> (TmpDir, [&'static str; 1]) {
    let project = TmpDir::new();
    std::fs::write(project.join("clear.txt"), "nothing here").expect("write the clear file");
    std::fs::write(project.join("secret.txt"), "sk-ABC123DEF456GHI789")
        .expect("write the matching file");
    (project, ["sk-[A-Za-z0-9]{12,}"])
}

/// A program that keeps this supervisor from opening its memory is scanned all the same.
///
/// The kernel gives `/proc/<pid>/mem` and `/proc/<pid>/fd` to root for a process that is not
/// dumpable, and a program is one by its own choice: `prctl(PR_SET_DUMPABLE)`, or a copy of itself
/// in mode `0111`. Were an open whose name was not read allowed, either would be a way around the
/// scan. Every form is asked of a file that matches and of one that does not, since a supervisor
/// that refused such a process everything would keep the secret and stop the program.
#[test]
fn a_process_that_is_not_dumpable_is_scanned_like_any_other() {
    let (project, patterns) = scanned_project();
    let entry = concat!(
        module_path!(),
        "::a_process_that_is_not_dumpable_opens_files"
    );
    let Some(payload) = alone_as_payload(entry, project.path(), true) else {
        skip_incapable!("skipping the unreadable process: need `unshare` and a usable userns");
        return;
    };
    let payload: Vec<&str> = payload.iter().map(String::as_str).collect();
    let (code, said) = run_with_open_lens(&payload, &patterns, project.path());
    assert_eq!(code, Some(0), "{said}");
}

/// The body of [`a_process_nothing_here_can_read_is_refused_what_it_opens`]; anywhere else it does
/// nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended"]
fn a_process_out_of_reach_opens_a_matching_file() {
    crate::testutil::when_run_alone(|project| {
        assert_not_dumpable();
        std::env::set_current_dir(project)?;
        assert_eq!(
            opened_at(libc::AT_FDCWD, "secret.txt", libc::O_RDONLY).map(|_| ()),
            Err(libc::EACCES)
        );
        Ok(())
    });
}

/// And one whose memory this supervisor can read by neither way is refused what it opens, for as
/// long as it waits on the answer: allowed, the open would run on a name nothing examined.
#[test]
fn a_process_nothing_here_can_read_is_refused_what_it_opens() {
    let (project, patterns) = scanned_project();
    let entry = concat!(
        module_path!(),
        "::a_process_out_of_reach_opens_a_matching_file"
    );
    let payload = alone_as_payload(entry, project.path(), false).expect("no namespace is asked");
    let payload: Vec<&str> = payload.iter().map(String::as_str).collect();
    let (code, said) = run_with_open_lens(&payload, &patterns, project.path());
    assert_eq!(code, Some(0), "{said}");
}

/// Run what `dirfd` and `path` name with `execveat` in a child, and say how it ended, or the errno
/// the call met.
fn executed(dirfd: libc::c_int, path: &str) -> Result<i32, libc::c_int> {
    /// No program run here ends with a status this high: an errno added to it is the call's own.
    const REFUSED: i32 = 128;
    let path = std::ffi::CString::new(path).expect("a name with no NUL");
    let argv = [c"x".as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];
    // SAFETY: the child calls `execveat` and `_exit` alone, on memory made ahead of the fork.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: as above; every pointer is live, and the two arrays end with a null.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                dirfd,
                path.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            libc::_exit(REFUSED + *libc::__errno_location());
        }
    }
    assert!(child > 0, "a child is forked");
    let mut status = 0;
    // SAFETY: `child` is this process's own, and `status` is live.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "the child ended on its own");
    match libc::WEXITSTATUS(status) {
        code if code > REFUSED => Err(code - REFUSED),
        code => Ok(code),
    }
}

/// The body of [`a_process_that_is_not_dumpable_is_held_to_the_exec_policy`], in its cage; anywhere
/// else it does nothing.
#[test]
#[ignore = "run alone, in a cage, by the test that reads how it ended"]
fn a_process_that_is_not_dumpable_runs_programs() {
    crate::testutil::when_run_alone(|programs| {
        use std::os::fd::AsRawFd as _;
        assert_not_dumpable();
        std::env::set_current_dir(programs)?;
        let here = std::fs::File::open(".")?;
        for (name, expected) in [("permitted", Ok(2)), ("refused", Err(libc::EPERM))] {
            let held = std::fs::File::open(name)?;
            for (how, dirfd, path) in [
                ("by its name", libc::AT_FDCWD, name),
                ("from a directory held open", here.as_raw_fd(), name),
                ("by its descriptor", held.as_raw_fd(), ""),
            ] {
                assert_eq!(executed(dirfd, path), expected, "{name}, {how}");
            }
        }
        Ok(())
    });
}

/// Two copies of a program that ends with 2 when run with no argument, under the names the tests
/// below rule on.
fn permitted_and_refused() -> TmpDir {
    let programs = TmpDir::new();
    let shim = materialized_shim(&programs);
    for name in ["permitted", "refused"] {
        let copy = programs.join(name);
        std::fs::copy(&shim, &copy).expect("copy the program");
        crate::testutil::wait_out_writers(&copy);
    }
    programs
}

/// A program that keeps this supervisor from opening its memory runs what the policy lets it, and
/// nothing else, whether it names the program by a path, from a directory it holds, or by a
/// descriptor. A name not read must not be given the mode's default, which allows under a denylist.
#[test]
fn a_process_that_is_not_dumpable_is_held_to_the_exec_policy() {
    let programs = permitted_and_refused();
    let entry = concat!(
        module_path!(),
        "::a_process_that_is_not_dumpable_runs_programs"
    );
    let Some(payload) = alone_as_payload(entry, programs.path(), true) else {
        skip_incapable!("skipping the unreadable process: need `unshare` and a usable userns");
        return;
    };
    let payload: Vec<&str> = payload.iter().map(String::as_str).collect();
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["refused".to_string()]);
    let (code, ring) = run_under_supervisor_n(&payload, &policy, &ProcOverlay::new(), 32);
    assert_eq!(code, Some(0), "{:?}", ring.snapshot(None).events);
}

/// The body of [`a_process_nothing_here_can_read_runs_only_where_no_rule_exists`], handed the
/// program to run; anywhere else it does nothing.
#[test]
#[ignore = "run alone by the test that reads how it ended"]
fn a_process_out_of_reach_runs_a_program() {
    crate::testutil::when_run_alone(|program| {
        assert_not_dumpable();
        let program = program.to_str().expect("utf-8 fixture path");
        // The status says which: 0 for a program that ran, 3 for one that did not.
        assert_eq!(executed(libc::AT_FDCWD, program), Ok(2));
        Ok(())
    });
}

/// One whose memory this supervisor can read by neither way runs nothing where a rule could have
/// spoken about the program, and is left alone where no rule exists: a launch that asked for no exec
/// policy, and has its execs notified for another reason, loses no program to it.
#[test]
fn a_process_nothing_here_can_read_runs_only_where_no_rule_exists() {
    let programs = permitted_and_refused();
    let entry = concat!(module_path!(), "::a_process_out_of_reach_runs_a_program");
    let payload =
        alone_as_payload(entry, &programs.join("refused"), false).expect("no namespace is asked");
    let payload: Vec<&str> = payload.iter().map(String::as_str).collect();
    let under = |deny: &[String]| {
        let policy = ProcPolicy::new(ProcMode::Enforce, &[], deny);
        run_under_supervisor_n(&payload, &policy, &ProcOverlay::new(), 32).0
    };
    assert_eq!(
        under(&["refused".to_string()]),
        Some(3),
        "a rule could speak"
    );
    assert_eq!(under(&[]), Some(0), "no rule exists");
}

/// Memory read by the target's number comes up to a page that is not there, as it does through
/// `/proc/<pid>/mem`, and is the target's only while its notification stands.
#[test]
fn memory_read_by_number_stops_at_a_missing_page_and_asks_after_the_target() {
    let me = std::process::id();
    let edge = AtTheEdge::new(b"/etc/hostname\0");
    let addr = edge.start() as u64;
    for memory in [
        open_target_mem(me, None).expect("this process reads itself"),
        TargetMem::ByNumber(me, None),
    ] {
        let mut buf = [0u8; libc::PATH_MAX as usize];
        assert_eq!(memory.read_at(&mut buf, addr).ok(), Some(14));
        assert_eq!(&buf[..14], b"/etc/hostname\0");
        assert_eq!(memory.word_at(addr), Some(u64::from_ne_bytes(*b"/etc/hos")));
        assert_eq!(memory.word_at(addr + 8), None, "six bytes are no word");
    }
    // A notification of no descriptor is one that no longer stands.
    let left = TargetMem::ByNumber(me, Some((-1, 0)));
    assert_eq!(left.word_at(addr), None);
}

/// An empty path is answered with the errno the kernel has for one, and not allowed unexamined: the
/// call would read it again, and a thread of the caller's may have written a name there meanwhile.
#[test]
fn an_open_of_an_empty_path_is_answered_rather_than_allowed() {
    let empty = c"";
    assert_eq!(kernel_open_errno(empty.as_ptr().cast()), libc::ENOENT);
    let armed = DecidingParts::with_lens();
    assert!(matches!(
        open_name(
            true,
            &armed.undecidable,
            std::process::id(),
            empty.as_ptr() as u64,
            None
        ),
        OpenName::Unterminated(libc::ENOENT)
    ));
    assert_eq!(armed.undecidable.open.load(Ordering::Relaxed), 0);
}

/// Whose pid namespace a [`run_in_cage_as`] cage runs in.
#[derive(Clone, Copy, Debug)]
enum Pids {
    /// This process's: `self` in the cage's `/proc` names whoever looks it up, this supervisor
    /// included.
    Shared,
    /// One of its own, with a `/proc` mounted for it: the shape of a real launch, where `self`
    /// in the cage's `/proc` names nothing at all for this supervisor.
    Own,
}

/// [`run_in_cage`], in the pid namespace `pids` says.
fn run_in_cage_as(
    pids: Pids,
    setup: &str,
    target: &str,
    policy: &ProcPolicy,
    plant: impl FnOnce(&std::path::Path),
) -> Option<(Option<i32>, Arc<ExecRing>)> {
    run_in_cage_deciding(pids, 1, setup, target, policy, plant)
}

/// [`run_in_cage_as`], answering the first `notifs` execs the cage issues rather than the first
/// alone, for a target that runs programs of its own: each of those waits on an answer, and one
/// past the count is refused.
fn run_in_cage_deciding(
    pids: Pids,
    notifs: usize,
    setup: &str,
    target: &str,
    policy: &ProcPolicy,
    plant: impl FnOnce(&std::path::Path),
) -> Option<(Option<i32>, Arc<ExecRing>)> {
    let unshare = crate::pathfind::find_on_path("unshare")?;
    if !matches!(crate::probe_userns(), crate::Userns::Ok) {
        return None;
    }
    let dir = TmpDir::new();
    let cage = dir.join("cage");
    std::fs::create_dir_all(&cage).expect("the directory the tmpfs goes over");
    plant(&cage);
    let cage = cage.to_str().expect("utf-8 fixture path").to_string();
    let shim = materialized_shim(&dir);
    // The shim was written a moment ago, and a test binary forking on another thread can still hold
    // that write descriptor open -- which the kernel answers with `ETXTBSY`. The wait is taken here
    // because the exec that matters happens inside the cage's shell, where it cannot be retried.
    let _ =
        spawn_shim(std::process::Command::new(&shim).stderr(std::process::Stdio::null())).wait();
    let sock_path = dir.join("notif.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind the handoff socket");

    // Inside single quotes, a quote is the one byte to escape: closed, escaped, reopened.
    let in_quotes = cage.replace('\'', r"'\''");
    let script = format!(
        "mount -t tmpfs tmpfs '{in_quotes}' || exit {NO_TMPFS}\n{}exec {} {} -- '{}'\n",
        prepared(&setup.replace("{cage}", &in_quotes)),
        sh_word(&shim),
        sh_word(&sock_path),
        target.replace("{cage}", &in_quotes),
    );
    let mut cmd = std::process::Command::new(unshare);
    cmd.args(["--user", "--map-root-user", "--mount"]);
    if matches!(pids, Pids::Own) {
        cmd.args(["--pid", "--fork", "--mount-proc"]);
    }
    cmd.arg("sh").arg("-c").arg(script);
    match serve_under_supervisor(
        &mut cmd,
        &listener,
        policy,
        &ProcOverlay::new(),
        notifs,
        &crate::sandbox::notify_sink::Notifier::disabled(),
        &[],
    ) {
        Ok(ran) => Some(ran),
        Err(why) if matches!(why.status.code(), Some(NO_NAMESPACE | NO_TMPFS)) => {
            eprintln!("no cage: {why}");
            None
        }
        Err(why) => panic!("{why}"),
    }
}

/// How `unshare` ends where it could not make the namespaces. The shim ends with none of its own
/// codes here, nor does a shell that could not run it.
const NO_NAMESPACE: i32 = 1;

/// How the script [`run_in_cage_deciding`] starts ends where the cage was refused its tmpfs.
const NO_TMPFS: i32 = 75;

/// How a cage ends whose preparation, which is a test's own, gives up: a failure of that test,
/// where the two codes above say what the host cannot do.
const NOT_PREPARED: i32 = 76;

/// `setup` as a cage's script runs it, ending with [`NOT_PREPARED`] where it gives up with the code
/// `unshare` has for itself.
fn prepared(setup: &str) -> String {
    format!(
        "trap 's=$?; [ $s -eq {NO_NAMESPACE} ] && s={NOT_PREPARED}; exit $s' EXIT\n{setup}\n\
         trap - EXIT\n"
    )
}

/// A cage the host refuses its tmpfs is no cage, and a shim that ends in one without its handoff is
/// a failure: taken for the same, a broken shim would skip every test that runs it in a cage.
#[test]
fn a_cage_without_its_tmpfs_is_told_from_a_shim_that_failed_in_one() {
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    if run_in_cage("", "/bin/true", &policy, |_| {}).is_none() {
        skip_incapable!("skipping the cage's two ends: need `unshare` and a usable userns");
        return;
    }
    let refused = run_in_cage("", "/bin/true", &policy, |cage| {
        std::fs::remove_dir(cage).expect("take the mount point away");
    });
    assert!(refused.is_none(), "a cage without its tmpfs is no cage");

    let failed = |build: &dyn Fn()| -> String {
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(build));
        let Err(failed) = failed else {
            panic!("a failure of the test's own passed for a host without namespaces");
        };
        let said = failed.downcast_ref::<String>();
        said.expect("a failure says why").clone()
    };
    for (setup, ended) in [
        ("rm '{cage}/../notif.sock'", "exit status: 96"),
        ("mount -t none none /nowhere || exit 1", "exit status: 76"),
    ] {
        let said = failed(&|| {
            run_in_cage(setup, "/bin/true", &policy, |_| {});
        });
        assert!(said.contains(ended), "{setup}: {said:?}");
    }
    let dir = TmpDir::new();
    let said = failed(&|| {
        let _ = cage_with_its_own_pids(dir.path(), "false || exit 1");
    });
    assert!(said.contains("the setup failed: false"), "{said:?}");
}

/// A `#!` line behind an absolute symlink the cage planted is read, or the exec is refused.
///
/// A link whose target begins with `/` restarts a lookup at the root of whoever makes it. The
/// cage's own `execve` finds the script under the cage's root and runs it, `#!` line and all, where
/// a lookup made from this process usually finds nothing: an absence measured out here is no reason
/// to answer `CONTINUE` with the head unread. One `ln -s` would otherwise be the whole bypass: the
/// script spelled directly is refused, and the link to it is not.
///
/// The witness arm is the script named directly, which must run to completion: the refusal below is
/// then the link and not the cage failing to launch anything at all.
#[test]
fn a_head_behind_an_absolute_link_is_read_from_the_file_the_cage_has() {
    need_host_programs!("/bin/sh");
    let setup = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                 chmod 755 '{cage}/payload'\n\
                 ln -s '{cage}/payload' '{cage}/l'\n";
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let Some((code, _)) = run_in_cage(setup, "{cage}/payload", &elsewhere, |_| {}) else {
        skip_incapable!("skipping the cage walk: need `unshare` and a usable userns");
        return;
    };
    assert_eq!(
        code,
        Some(7),
        "the script must really run inside the cage here, or this test measures nothing"
    );

    // The finding: the same script reached through an absolute link the cage planted must not run
    // with its interpreter undecided.
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) =
        run_in_cage(setup, "{cage}/l", &denied, |_| {}).expect("the cage stood up a moment ago");
    assert_ne!(
        code,
        Some(7),
        "a denied interpreter must not run because a link stood between the name and the script"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events.iter().any(|e| e.verdict == "deny"),
        "and the refusal is recorded: {events:?}"
    );
}

/// A denied program does not run through a directory whose name is no text.
///
/// `<directory>/../payload` and `<directory>/../…/bin/bash` name the script and the interpreter the
/// kernel runs, and the directory is the cage's to make. The same shapes through a directory whose
/// name is text are the witness: refused by the rule, so what is measured is the name alone. With
/// no rule at all the name still runs, as everything does there.
#[test]
fn a_denied_program_is_not_run_through_a_directory_whose_name_is_no_text() {
    need_host_programs!("/bin/sh", "/bin/bash");
    let up = "../".repeat(24);
    let program = format!("{up}bin/bash");
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["bash".to_string()]);
    let nothing = ProcPolicy::new(ProcMode::Enforce, &[], &[]);
    for pids in [Pids::Own, Pids::Shared] {
        for (what, dir, target, policy, expected) in [
            ("script, text", "u", "../payload", &denied, 126),
            ("script, no text", "\\377", "../payload", &denied, 126),
            (
                "script, no text, no rule",
                "\\377",
                "../payload",
                &nothing,
                7,
            ),
            ("program, text", "u", &program, &denied, 126),
            ("program, no text", "\\377", &program, &denied, 126),
            ("program, no text, no rule", "\\377", &program, &nothing, 7),
        ] {
            let setup = format!(
                "printf '#!/bin/bash\\nexit 7\\n' > '{{cage}}/payload'\n\
                 printf 'exit 7\\n' > '{{cage}}/body'\n\
                 mkdir '{{cage}}/u' \"$(printf '{{cage}}/\\377')\"\n\
                 printf '%s\\n' '#!/bin/sh' \
                 'exec \"$(printf \"{{cage}}/{dir}\")/{target}\" \"{{cage}}/body\"' \
                 > '{{cage}}/outer'\n\
                 chmod 755 '{{cage}}/payload' '{{cage}}/outer'\n"
            );
            let Some((code, ring)) =
                run_in_cage_deciding(pids, 2, &setup, "{cage}/outer", policy, |_| {})
            else {
                skip_incapable!("skipping the cage walk: need `unshare` and a usable userns");
                return;
            };
            let events = ring.snapshot(None).events;
            assert_eq!(code, Some(expected), "{pids:?}, {what}: {events:?}");
            assert_eq!(
                events.iter().any(|e| e.verdict == "deny"),
                expected == 126,
                "{pids:?}, {what}, a refusal is recorded: {events:?}"
            );
        }
    }
}

/// A script run through a `self` reached from the `/proc` root has its head read, and its
/// interpreter decided.
///
/// `cd /proc; self/root/<path>` names the caller's own root without leading with `/proc/self`, and
/// walked as written from here, that `self` is this process's entry: the name behind it leads to a
/// file that is not there, the head read finds nothing, and the target runs with its `#!` line
/// undecided. Nothing is planted on the host side, which is what a supervisor outside the cage's
/// pid namespace meets too.
#[test]
fn a_head_reached_through_a_relative_self_is_read_and_its_interpreter_decided() {
    need_host_programs!("/bin/sh");
    let setup = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                 chmod 755 '{cage}/payload'\n\
                 cd /proc\n";
    let target = "self/root{cage}/payload";
    // The witness: the spelling really runs the cage's script.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let Some((code, _)) = run_in_cage(setup, target, &elsewhere, |_| {}) else {
        skip_incapable!("skipping the relative `self` walk: need `unshare` and a usable userns");
        return;
    };
    assert_eq!(
        code,
        Some(7),
        "the cage's own script must really run through this spelling, or nothing is measured"
    );
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) =
        run_in_cage(setup, target, &denied, |_| {}).expect("the cage stood up a moment ago");
    assert_ne!(
        code,
        Some(7),
        "a denied interpreter must not run because the script was named through a relative `self`"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events.iter().any(|e| e.verdict == "deny"),
        "and the refusal is recorded: {events:?}"
    );
}

/// A relative open through a link with an absolute target is walked from where the cage stands.
///
/// The supervisor's walk starts at the caller's working directory, and the link restarts it at
/// this process's root, where the file the cage put under a mount of its own is not. The cage's
/// own walk is tried before that absence is believed, and a relative path is joined to the
/// directory it is walked from — the working directory, or the one a descriptor holds — as the
/// cage names it first. The control is the same file named outright.
#[test]
fn a_relative_open_through_an_absolute_link_is_walked_from_where_the_cage_stands() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let mount = canonical.join("m");
    std::fs::create_dir(&mount).expect("the directory the tmpfs goes over");
    let m = sh_word(&mount);
    let setup = format!(
        "mount -t tmpfs tmpfs {m} || exit 1\necho hi > {m}/f\nln -s {m}/f {m}/l\n\
         mkdir {m}/d\nln -s {m}/f {m}/d/k\ncd {m}\nexec 3< {m}/d\n"
    );
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(dir.path());
    let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
    let file = std::fs::metadata(format!("/proc/{pid}/root{}/f", mount.display()))
        .map(id)
        .ok();
    let served_at = |dirfd: libc::c_int, name: &str| {
        let outcome = open_is_refused(&lens, pid, dirfd, name);
        let what = outcome
            .probe
            .as_ref()
            .and_then(|probe| probe.metadata().ok())
            .map(id);
        (
            (outcome.refused, outcome.errno, outcome.report.is_some()),
            what,
        )
    };
    let named = served_at(libc::AT_FDCWD, &format!("{}/l", mount.display()));
    let (relative, at_three) = (served_at(libc::AT_FDCWD, "./l"), served_at(3, "k"));
    drop(cage);
    assert!(
        file.is_some(),
        "the premise: the cage holds the file under its own mount"
    );
    assert_eq!(
        named,
        ((false, None, false), file),
        "the control: named outright, it is served"
    );
    assert_eq!(
        relative, named,
        "named from the working directory, it is the same file"
    );
    assert_eq!(
        at_three, named,
        "named from a descriptor on another directory, the same file again"
    );
}

/// A denied interpreter does not run behind a link this supervisor's walk follows to its own root.
///
/// A link whose target begins with `/` restarts a walk at the walker's root. The cage's own
/// `execve` resolves it in the cage's root; a walk of this supervisor's, in its own, would end
/// where the target is usually absent or another file. Decided on such a walk, each form below
/// would run its `#!/bin/sh` line with `sh` refused:
/// - an interpreter named by a `#!` line and reached through such a link, whose head the chain
///   would never read and whose absence nothing would question;
/// - `/dev/stdin` and `/dev/fd/<n>`, links into `/proc/self/fd`, read as this process's own
///   descriptor — the head of a file the exec does not run — or, in a pid namespace of the cage's
///   own, as an absence;
/// - a link to `/proc/self/root/<path>`, which in that namespace no walk from here resolves;
/// - a relative path through such a link, whose absence is not to be believed before the cage is
///   asked;
/// - `./a`, a relative link to a link into `/proc/self/root`, and the same file through the `self`
///   of a second procfs, both an absence in a pid namespace of the cage's own;
/// - a relative path from a directory whose name ends as the kernel marks one that is gone.
///
/// Each form has its witness under a rule about another program, where it must run, so the refusal
/// is the rule's and not a path that leads nowhere. The controls are real misses, which keep their
/// exit and are refused by nothing.
#[test]
fn a_denied_interpreter_does_not_run_behind_a_link_this_supervisor_follows_to_its_own_root() {
    need_host_programs!("/bin/sh");
    let script = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                  chmod 755 '{cage}/payload'\n";
    let chain = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/real'\n\
                 chmod 755 '{cage}/real'\n\
                 ln -s '{cage}/real' '{cage}/i'\n\
                 printf '#!{cage}/i\\n' > '{cage}/payload'\n\
                 chmod 755 '{cage}/payload'\n";
    let on_stdin = format!("{script}exec < '{{cage}}/payload'\n");
    let on_five = format!("{script}exec 5< '{{cage}}/payload'\n");
    let to_root = format!("{script}ln -s '/proc/self/root{{cage}}/payload' '{{cage}}/l'\n");
    let relative = format!("{script}ln -s '{{cage}}/payload' '{{cage}}/l'\ncd '{{cage}}'\n");
    let relative_chain = format!(
        "{script}ln -s b '{{cage}}/a'\nln -s '/proc/self/root{{cage}}/payload' '{{cage}}/b'\n\
         cd '{{cage}}'\n"
    );
    let second_proc =
        format!("{script}mkdir '{{cage}}/p'\nmount -t proc proc '{{cage}}/p' || exit 9\n");
    let through_it = "{cage}/p/self/root{cage}/payload";
    let marked = format!(
        "{script}mkdir '{{cage}}/d (deleted)'\ncd '{{cage}}/d (deleted)'\n\
         ln -s '{{cage}}/payload' l\n"
    );
    let forms = [
        (Pids::Shared, chain, "{cage}/payload"),
        (Pids::Own, chain, "{cage}/payload"),
        (Pids::Shared, on_stdin.as_str(), "/dev/stdin"),
        (Pids::Own, on_stdin.as_str(), "/dev/stdin"),
        (Pids::Shared, on_five.as_str(), "/dev/fd/5"),
        (Pids::Own, on_five.as_str(), "/dev/fd/5"),
        (Pids::Own, to_root.as_str(), "{cage}/l"),
        (Pids::Shared, relative.as_str(), "./l"),
        (Pids::Own, relative.as_str(), "./l"),
        (Pids::Shared, relative_chain.as_str(), "./a"),
        (Pids::Own, relative_chain.as_str(), "./a"),
        (Pids::Own, second_proc.as_str(), through_it),
        (Pids::Shared, marked.as_str(), "./l"),
        (Pids::Own, marked.as_str(), "./l"),
    ];
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let verdicts = |ring: Arc<ExecRing>| {
        ring.snapshot(None)
            .events
            .into_iter()
            .map(|e| e.verdict)
            .collect::<Vec<_>>()
    };
    let mut wrong = Vec::new();
    for (pids, setup, target) in forms {
        let Some((ran, _)) = run_in_cage_as(pids, setup, target, &elsewhere, |_| {}) else {
            skip_incapable!("skipping the link walks: need `unshare` and a usable userns");
            return;
        };
        let (code, ring) = run_in_cage_as(pids, setup, target, &denied, |_| {})
            .expect("the cage stood up a moment ago");
        let decided = verdicts(ring);
        if (ran, code) != (Some(7), Some(126)) || !decided.iter().any(|v| v == "deny") {
            wrong.push((target, pids, ran, code, decided));
        }
    }
    assert!(
        wrong.is_empty(),
        "each runs under a rule about another program, and is refused, and recorded so, under one \
         about its interpreter: {wrong:#?}"
    );
    let beside = format!("{script}cd '{{cage}}'\n");
    for pids in [Pids::Shared, Pids::Own] {
        for (setup, missing) in [(script, "{cage}/nope"), (beside.as_str(), "./nope")] {
            for policy in [&elsewhere, &denied] {
                let (code, ring) = run_in_cage_as(pids, setup, missing, policy, |_| {})
                    .expect("the cage stood up a moment ago");
                let decided = verdicts(ring);
                assert_eq!(
                    code,
                    Some(127),
                    "a miss `{missing}` ({pids:?}) keeps the shell's own exit"
                );
                assert!(
                    decided.iter().all(|v| v != "deny"),
                    "a miss `{missing}` ({pids:?}) is refused by nothing: {decided:?}"
                );
            }
        }
    }
}

/// A script behind a link whose text is not UTF-8 is decided by its `#!` line like any other.
///
/// The byte may be in the link that leads into `/proc/self`, first on the path or not, or in one on
/// the way to it, or in a link that leads to the file outright. Taken for a link that leads
/// nowhere, the script would run with its interpreter undecided.
#[test]
fn a_script_behind_a_link_that_is_no_text_is_decided_by_its_interpreter() {
    need_host_programs!("/bin/sh");
    let script = "n=$(printf 'n\\377'); mkdir '{cage}/'\"$n\"\n\
                  printf '#!/bin/sh\\nexit 7\\n' > '{cage}/'\"$n\"/payload\n\
                  chmod 755 '{cage}/'\"$n\"/payload\n";
    let to_root = format!("{script}ln -s '/proc/self/root{{cage}}/'\"$n\"/payload '{{cage}}/l'\n");
    let on_the_way = format!(
        "{script}ln -s '{{cage}}/'\"$n\"/m '{{cage}}/l'\n\
         cp '{{cage}}/'\"$n\"/payload '{{cage}}/payload'\n\
         ln -s '/proc/self/root{{cage}}/payload' '{{cage}}/'\"$n\"/m\n"
    );
    let after_one = format!(
        "{script}ln -s '{{cage}}/m' '{{cage}}/l'\n\
         ln -s '/proc/self/root{{cage}}/'\"$n\"/payload '{{cage}}/m'\n"
    );
    let reached = format!("{script}ln -s '{{cage}}/'\"$n\"/payload '{{cage}}/l'\n");
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let ran = |pids, setup: &str, policy: &ProcPolicy| {
        run_in_cage_as(pids, setup, "{cage}/l", policy, |_| {}).map(|(code, ring)| {
            let verdicts = ring.snapshot(None).events.into_iter().map(|e| e.verdict);
            (code, verdicts.collect::<Vec<_>>())
        })
    };
    for setup in [&to_root, &on_the_way, &after_one, &reached] {
        let Some((code, decided)) = ran(Pids::Own, setup, &elsewhere) else {
            skip_incapable!("skipping the link walks: need `unshare` and a usable userns");
            return;
        };
        assert_eq!(code, Some(7), "the script runs: {decided:?} {setup}");
        let (code, decided) =
            ran(Pids::Own, setup, &denied).expect("the cage stood up a moment ago");
        assert_eq!(code, Some(126), "refused, not missing: {decided:?} {setup}");
        assert!(decided.iter().any(|v| v == "deny"), "{decided:?} {setup}");
    }
}

/// A denied interpreter does not run behind a descriptor whose name is gone, whatever that name
/// now leads to.
///
/// The script is held open at 5 and its name removed, so the link at `fd/5` reads as
/// `<name> (deleted)`; a link planted under that name leads to a file with no `#!` line, held at 6.
/// Read as text, the descriptor would lead the head read to 6 and the script would run with `sh`
/// denied: through `self` in either pid namespace, as `/proc/1/fd/5` from a pid namespace of the
/// cage's own, and relative to `/proc`. The kernel jumps to the object 5 holds, and the head read
/// lands there too.
#[test]
fn a_denied_interpreter_does_not_run_behind_a_descriptor_whose_name_is_gone() {
    need_host_programs!("/bin/sh");
    let held = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/s'\n\
                chmod 755 '{cage}/s'\n\
                echo x > '{cage}/t'\n\
                exec 5< '{cage}/s' 6< '{cage}/t'\n\
                rm '{cage}/s'\n\
                ln -s /proc/self/fd/6 '{cage}/s (deleted)'\n";
    let from_proc = format!("{held}cd /proc\n");
    let forms = [
        (Pids::Shared, held, "/proc/self/fd/5"),
        (Pids::Own, held, "/proc/self/fd/5"),
        (Pids::Own, held, "/proc/1/fd/5"),
        (Pids::Shared, from_proc.as_str(), "self/fd/5"),
        (Pids::Own, from_proc.as_str(), "self/fd/5"),
    ];
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    for (pids, setup, target) in forms {
        let Some((code, _)) = run_in_cage_as(pids, setup, target, &elsewhere, |_| {}) else {
            skip_incapable!("skipping the descriptor walks: need `unshare` and a usable userns");
            return;
        };
        assert_eq!(
            code,
            Some(7),
            "`{target}` ({pids:?}) must really run the held script, or nothing is measured"
        );
        let (code, ring) = run_in_cage_as(pids, setup, target, &denied, |_| {})
            .expect("the cage stood up a moment ago");
        let decided: Vec<_> = ring
            .snapshot(None)
            .events
            .into_iter()
            .map(|e| e.verdict)
            .collect();
        assert_ne!(
            code,
            Some(7),
            "`{target}` ({pids:?}) ran a denied interpreter: {decided:?}"
        );
        assert!(
            decided.iter().any(|v| v == "deny"),
            "`{target}` ({pids:?}): and the refusal is recorded: {decided:?}"
        );
    }
}

/// A program named through a `..` is learned while the host renames, as at any other moment.
///
/// Whether it is there is asked of a walk confined to the caller's root, and `openat2` checks such
/// a walk's `..` against every rename and mount the host made while it ran: it answers `EAGAIN` for
/// the walk to be made again. Taken as the answer, a program the run really ran would be missing
/// from what it learned whenever anything on the host was renamed at that moment. The renames here
/// are of a file beside the walk, which nothing it reaches depends on.
#[test]
fn a_program_named_through_a_dot_dot_is_learned_while_the_host_renames() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::fs::create_dir_all(canonical.join("a/b")).expect("make the tree");
    std::fs::write(canonical.join("x"), "x\n").expect("write the file");
    let me = std::process::id();
    let climbed = canonical.join("a/b/../../x");
    let answers = crate::testutil::while_renaming_in(&canonical, || {
        let mut answers = std::collections::BTreeMap::new();
        for _ in 0..3000 {
            let named = climbed.to_str().expect("utf-8 fixture path");
            *answers.entry(learnable(me, named)).or_insert(0u32) += 1;
        }
        answers
    });
    assert_eq!(
        answers.keys().collect::<Vec<_>>(),
        [&true],
        "every walk reaches the file: {answers:?}"
    );
}

/// A denied interpreter does not run behind `/proc/self` from a pid namespace the caller entered
/// with `/proc` left as it was.
///
/// The cage's `/proc` is mounted for the cage's own namespace, where `self` names the caller by its
/// number there. The caller's innermost number, read in its place, would name the cage's first
/// process in that `/proc`, which holds a file with no `#!` line at the descriptor the caller holds
/// a `#!/bin/bash` script at: the head would be read from the first, and the kernel would run the
/// second with `bash` denied.
#[test]
fn a_denied_interpreter_does_not_run_behind_self_from_a_nested_pid_namespace() {
    need_host_programs!("/bin/sh", "/bin/bash");
    let Some(unshare) = crate::pathfind::find_on_path("unshare") else {
        skip_incapable!("skipping the nested pid namespace: no `unshare`");
        return;
    };
    let ours = TmpDir::new();
    let script = |name: &str, text: String| {
        let path = ours.join(name);
        write_executable(&path, &text);
        path
    };
    let first = script("a", "exit 3\n".to_string());
    let callers = script("b", "#!/bin/bash\nexit 7\n".to_string());
    // Each exec the cage makes waits on an answer: this script, `unshare`, the shell it starts as
    // the first process of the namespace it makes, and the descriptor that shell runs, with room
    // for an `unshare` that runs another program before it.
    let outer = script(
        "outer",
        format!(
            "#!/bin/sh\nexec 7< {}\nexec {} --pid --fork /bin/sh -c 'exec 7< \"$0\"; \
             exec /proc/self/fd/7' {}\n",
            sh_word(&first),
            sh_word(&unshare),
            sh_word(&callers),
        ),
    );
    let outer = outer.to_str().expect("utf-8 fixture path");
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["bash".to_string()]);
    let Some((code, _)) = run_in_cage_deciding(Pids::Own, 16, "", outer, &elsewhere, |_| {}) else {
        skip_incapable!("skipping the nested pid namespace: need `unshare` and a usable userns");
        return;
    };
    assert_eq!(
        code,
        Some(7),
        "the script must really run, or nothing is measured"
    );
    let (code, ring) = run_in_cage_deciding(Pids::Own, 16, "", outer, &denied, |_| {})
        .expect("the cage stood up a moment ago");
    let decided: Vec<_> = ring
        .snapshot(None)
        .events
        .into_iter()
        .map(|e| (e.verdict, e.command))
        .collect();
    assert_ne!(code, Some(7), "a denied interpreter ran: {decided:?}");
    assert!(
        decided.iter().any(|(verdict, _)| verdict == "deny"),
        "and the refusal is recorded: {decided:?}"
    );
}

/// A denied interpreter does not run behind `/proc/self` from a pid namespace the caller entered,
/// where the cage covered both the entries its numbers name — whatever the policy, and however the
/// path arrives there.
///
/// The caller is the first process of a namespace below the cage's, so its innermost number names
/// the cage's first process there, and the cage covered that entry and the caller's own with
/// filesystems holding a link at one descriptor each: to a file with no `#!` line under the first,
/// to a `#!/bin/bash` script under the caller's. Its kernel takes the caller's, and nothing read
/// from here tells which of the two it takes, so the exec is refused even under a policy that
/// would run both. Spelled outright, and through a link to it, at a descriptor this process holds
/// a file with no `#!` line at and at one it does not hold.
#[test]
fn an_exec_behind_self_whose_entry_cannot_be_told_is_refused() {
    need_host_programs!("/bin/sh", "/bin/bash");
    use std::os::fd::AsRawFd as _;
    let Some(unshare) = crate::pathfind::find_on_path("unshare") else {
        skip_incapable!("skipping the nested pid namespace: no `unshare`");
        return;
    };
    let ours = TmpDir::new();
    let script = |name: &str, text: String| {
        let path = ours.join(name);
        write_executable(&path, &text);
        path
    };
    let first = script("a", "exit 3\n".to_string());
    let callers = script("b", "#!/bin/bash\nexit 7\n".to_string());
    let held = std::fs::File::open(&first).expect("a descriptor this process holds");
    // Past the highest number the kernel gives a descriptor, `fs.nr_open` being capped below it: any
    // other is one the tests that share this process can come to hold.
    let unheld = i32::MAX;
    // The caller's number in the cage is read off its own walk of `self` before anything is
    // covered. The links go at descriptor `$2`; the exec is spelled with `self`, with that
    // number, or is the path given.
    let inner = script(
        "inner",
        format!(
            "#!/bin/sh\ncd -P /proc/self || exit 1\nme=${{PWD##*/}}\ncd /\n\
             mount -t tmpfs tmpfs /proc/1 || exit 1\nmkdir /proc/1/fd\nln -s {} /proc/1/fd/$2\n\
             mount -t tmpfs tmpfs /proc/$me || exit 1\nmkdir /proc/$me/fd\n\
             ln -s {} /proc/$me/fd/$2\ncase $1 in\nself) exec /proc/self/fd/$2 ;;\n\
             named) exec /proc/$me/fd/$2 ;;\n*) exec \"$1\" ;;\nesac\n",
            sh_word(&first),
            sh_word(&callers),
        ),
    );
    let outer = |name: &str, entry: &str, n: i32| {
        let outer = script(
            &format!("outer-{name}"),
            format!(
                "#!/bin/sh\nexec {} --pid --fork {} {} {n}\n",
                sh_word(&unshare),
                sh_word(&inner),
                sh_word(std::path::Path::new(entry)),
            ),
        );
        outer.to_str().expect("utf-8 fixture path").to_string()
    };
    let link = |name: &str, n: i32| {
        let path = ours.join(name);
        std::os::unix::fs::symlink(format!("/proc/self/fd/{n}"), &path).expect("plant a link");
        path.to_str().expect("utf-8 fixture path").to_string()
    };
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["bash".to_string()]);
    let n = held.as_raw_fd();
    let forms = [
        ("self", "self".to_string(), 7),
        ("linked-held", link("x-held", n), n),
        ("linked-unheld", link("x-unheld", unheld), unheld),
    ];
    for (name, entry, n) in forms {
        // Spelled with the caller's own number, the script runs: the covers hold what they are
        // said to.
        let named = outer(&format!("{name}-named"), "named", n);
        let Some((code, _)) = run_in_cage_deciding(Pids::Own, 16, "", &named, &elsewhere, |_| {})
        else {
            skip_incapable!(
                "skipping the nested pid namespace: need `unshare` and a usable userns"
            );
            return;
        };
        assert_eq!(
            code,
            Some(7),
            "{name}: the script must really run, or nothing is measured"
        );
        let spelled = outer(name, &entry, n);
        for policy in [&elsewhere, &denied] {
            let (code, ring) = run_in_cage_deciding(Pids::Own, 16, "", &spelled, policy, |_| {})
                .expect("the cage stood up a moment ago");
            let decided: Vec<_> = ring
                .snapshot(None)
                .events
                .into_iter()
                .map(|e| (e.verdict, e.command))
                .collect();
            assert_ne!(
                code,
                Some(7),
                "{name}: an exec whose target cannot be told ran: {decided:?}"
            );
            assert!(
                decided.iter().any(|(verdict, _)| verdict == "deny"),
                "{name}: and the refusal is recorded: {decided:?}"
            );
        }
    }
    drop(held);
}

/// A `python3 -c` program that mounts the link `argv[1]` names over the name `argv[2]`, following
/// neither: `open_tree(OPEN_TREE_CLONE | AT_SYMLINK_NOFOLLOW)`, then `move_mount` of that tree.
/// Exits 8 where the kernel refuses either call.
pub(super) const MOUNT_A_LINK: &str = "import ctypes, os, sys\n\
                            libc = ctypes.CDLL(None, use_errno=True)\n\
                            src, dst = (name.encode() for name in sys.argv[1:3])\n\
                            fd = libc.syscall(428, -100, src, 1 | 0x100 | os.O_CLOEXEC)\n\
                            if fd < 0 or libc.syscall(429, fd, b'', -100, dst, 4) < 0:\n\
                            \x20   sys.exit(8)\n";

/// A denied interpreter does not run behind a link the cage mounted over `self` or `thread-self`
/// in a procfs, and one no rule names runs there.
///
/// A mount can stand on a link: the cage clones one of its own with `open_tree` and moves it onto
/// the procfs's `self`, and its kernel then follows the link it mounted, here to a directory whose
/// `fd/7` is a `#!/bin/bash` script, while the caller holds a file with no `#!` line at its own
/// descriptor 7. Read as the caller's entry, the head would come from that file and `bash` would
/// run denied. Spelled from the root through `self` and through `thread-self`, relative to `/proc`,
/// and through a bind of `/proc` elsewhere, whose `self` carries the mount.
#[test]
fn a_denied_interpreter_does_not_run_behind_a_link_the_cage_mounted_over_self() {
    need_host_programs!("/bin/sh", "/bin/bash", "/usr/bin/cmp");
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("skipping the mount over self: no python3 to issue `open_tree` with");
        return;
    };
    let ours = TmpDir::new();
    let held = ours.join("held");
    write_executable(&held, "exit 3\n");
    let fake = ours.join("fake");
    std::fs::create_dir_all(fake.join("fd")).expect("the directory the link leads to");
    write_executable(&fake.join("fd/7"), "#!/bin/bash\nexit 7\n");
    let link = ours.join("link");
    std::os::unix::fs::symlink(&fake, &link).expect("the link to mount");
    let elsewhere_proc = ours.join("p2");
    std::fs::create_dir_all(&elsewhere_proc).expect("where /proc is bound again");
    let p2 = elsewhere_proc.to_str().expect("utf-8 fixture path");
    let bind = format!(
        "mount --bind /proc {} || exit 9\n",
        sh_word(&elsewhere_proc)
    );
    let forms = [
        (
            "self",
            String::new(),
            "/proc/self".to_string(),
            "/",
            "/proc/self/fd/7".to_string(),
        ),
        (
            "thread-self",
            String::new(),
            "/proc/thread-self".to_string(),
            "/",
            "/proc/thread-self/fd/7".to_string(),
        ),
        (
            "relative",
            String::new(),
            "/proc/self".to_string(),
            "/proc",
            "self/fd/7".to_string(),
        ),
        (
            "bind",
            bind,
            format!("{p2}/self"),
            "/",
            format!("{p2}/self/fd/7"),
        ),
    ];
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["bash".to_string()]);
    let mut ran = Vec::new();
    for (name, before, over, cwd, target) in forms {
        let outer = ours.join(&format!("outer-{name}"));
        // The mounted link is what the kernel follows, checked in the cage before the exec.
        write_executable(
            &outer,
            &format!(
                "#!/bin/sh\nexec 7< {}\n{before}{python} -I -c {} {} {} || exit $?\n\
                 cd {cwd}\ncmp {target} {} || exit 9\nexec {target}\n",
                sh_word(&held),
                sh_word(std::path::Path::new(MOUNT_A_LINK)),
                sh_word(&link),
                sh_word(std::path::Path::new(&over)),
                sh_word(&fake.join("fd/7")),
            ),
        );
        let outer = outer.to_str().expect("utf-8 fixture path");
        for policy in [&elsewhere, &denied] {
            let Some((code, ring)) = run_in_cage_deciding(Pids::Own, 16, "", outer, policy, |_| {})
            else {
                skip_incapable!("skipping the mount over self: need `unshare` and a usable userns");
                return;
            };
            if code == Some(8) {
                skip_incapable!("skipping the mount over self: this kernel refused `move_mount`");
                return;
            }
            assert_ne!(
                code,
                Some(9),
                "{name}: the mounted link must be what the kernel follows"
            );
            let decided: Vec<_> = ring
                .snapshot(None)
                .events
                .into_iter()
                .map(|e| (e.verdict, e.command))
                .collect();
            let refused = code != Some(7) && decided.iter().any(|(verdict, _)| verdict == "deny");
            if refused != std::ptr::eq(policy, &denied) {
                ran.push((name, code, decided));
            }
        }
    }
    assert!(ran.is_empty(), "decided by another file: {ran:#?}");
}

/// A denied interpreter does not run through a `/proc` the cage covered with a filesystem of its
/// own.
///
/// A cage able to mount can cover its `/proc`, its own entry there, or that entry's `fd` directory,
/// and plant links in what it put there: `self` is then a name it chose, and `fd/<n>` a link of its
/// choosing, which its kernel walks as written. Read as the caller's entry, the path would be
/// walked by this process instead, and a link with an absolute target would take that walk to its
/// own root: the head read there would be a file with no `#!` line, planted on the host under the
/// name the cage covered, or a decoy both sides share, while the kernel runs a `#!/bin/sh` script
/// with `sh` denied. Spelled from the cage's root, from its working directory, and through a link
/// into `/proc/self` naming a descriptor only this test holds, whose refusal must be recorded as
/// one and not as a miss.
#[test]
fn a_denied_interpreter_does_not_run_through_a_proc_the_cage_covered() {
    need_host_programs!("/bin/sh");
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::PermissionsExt as _;
    let harmless = |path: &std::path::Path| {
        std::fs::write(path, b"exit 3\n").expect("a file with no #! line");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    };
    let ours = TmpDir::new();
    harmless(&ours.join("held"));
    let held = std::fs::File::open(ours.join("held")).expect("a descriptor the cage lacks");
    let n = held.as_raw_fd();
    let script = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                  chmod 755 '{cage}/payload'\n";
    let cover = "mount -t tmpfs tmpfs /proc || exit 1\n";
    let renumbered = format!(
        "{script}{cover}mkdir -p /proc/1/fd\nln -s 1 /proc/self\n\
         ln -s '{{cage}}/payload' /proc/1/fd/5\n"
    );
    let from_root = format!("{renumbered}cd /\n");
    let decoyed = format!(
        "{script}printf 'exit 3\\n' > '{{cage}}/../decoy'\nchmod 755 '{{cage}}/../decoy'\n\
         {cover}mkdir -p /proc/self/fd /proc/1/fd\nln -s '{{cage}}/payload' /proc/self/fd/9\n\
         ln -s '{{cage}}/../decoy' /proc/1/fd/9\n"
    );
    let decoyed_from_root = format!("{decoyed}cd /\n");
    let linked = format!(
        "{script}ln -s /proc/self/fd/{n} '{{cage}}/x'\n{cover}mkdir -p /proc/self/fd\n\
         ln -s '{{cage}}/payload' /proc/self/fd/{n}\n"
    );
    let fd_dir = format!(
        "{script}mount -t tmpfs tmpfs /proc/1/fd || exit 1\n\
         ln -s '{{cage}}/payload' /proc/1/fd/5\n"
    );
    let entry = format!(
        "{script}mount -t tmpfs tmpfs /proc/1 || exit 1\nmkdir -p /proc/1/fd\n\
         ln -s '{{cage}}/payload' /proc/1/fd/5\n"
    );
    // Whether the host holds a harmless file under the name the cage's tmpfs covers.
    let forms = [
        (renumbered.as_str(), "/proc/self/fd/5", true),
        (from_root.as_str(), "proc/self/fd/5", true),
        (decoyed.as_str(), "/proc/self/fd/9", false),
        (decoyed_from_root.as_str(), "proc/self/fd/9", false),
        (linked.as_str(), "{cage}/x", false),
        (fd_dir.as_str(), "/proc/self/fd/5", true),
        (entry.as_str(), "/proc/self/fd/5", true),
    ];
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    for (setup, target, shadowed) in forms {
        let plant = |cage: &std::path::Path| {
            if shadowed {
                harmless(&cage.join("payload"));
            }
        };
        let Some((code, _)) = run_in_cage_as(Pids::Own, setup, target, &elsewhere, plant) else {
            skip_incapable!("skipping the covered /proc: need `unshare` and a usable userns");
            return;
        };
        assert_eq!(
            code,
            Some(7),
            "`{target}` must really run the script, or nothing is measured"
        );
        let (code, ring) = run_in_cage_as(Pids::Own, setup, target, &denied, plant)
            .expect("the cage stood up a moment ago");
        let decided: Vec<_> = ring
            .snapshot(None)
            .events
            .into_iter()
            .map(|e| e.verdict)
            .collect();
        assert_ne!(
            code,
            Some(7),
            "`{target}` ran a denied interpreter: {decided:?}"
        );
        assert!(
            decided.iter().any(|v| v == "deny"),
            "`{target}`: and the refusal is recorded as one: {decided:?}"
        );
    }
    drop(held);
}

/// A denied interpreter does not run behind a link that a `..` climbs from.
///
/// The kernel follows each link before the `..` after it climbs, so `l/../payload` with `l` a link
/// to `o/sub` runs `o/payload`. Folded as text it is the `payload` beside `l`, and a head read
/// there would find nothing, or a decoy with no `#!` line, while the kernel runs a `#!/bin/sh`
/// script with `sh` denied: through a relative link or an absolute one, through the cage's working
/// directory or a descriptor's directory named under `/proc/self`, whether that directory's name is
/// still there or gone with a link planted under it, and behind a `#!` line naming its interpreter
/// that way. A miss spelled the same way still misses.
#[test]
fn a_denied_interpreter_does_not_run_behind_a_link_a_dot_dot_climbs_from() {
    need_host_programs!("/bin/sh");
    let tree = "mkdir -p '{cage}/o/sub'\n\
                printf '#!/bin/sh\\nexit 7\\n' > '{cage}/o/payload'\n\
                chmod 755 '{cage}/o/payload'\n";
    let relative = format!("{tree}ln -s o/sub '{{cage}}/l'\n");
    let absolute = format!("{tree}ln -s '{{cage}}/o/sub' '{{cage}}/l'\n");
    let decoy = format!("{relative}printf 'exit 3\\n' > '{{cage}}/payload'\n");
    let decoy = format!("{decoy}chmod 755 '{{cage}}/payload'\n");
    let standing = format!("{tree}cd '{{cage}}/o/sub'\n");
    let holding = format!("{tree}exec 5< '{{cage}}/o/sub'\n");
    let chained = format!("{relative}printf '#!{{cage}}/l/../payload\\n' > '{{cage}}/s'\n");
    let chained = format!("{chained}chmod 755 '{{cage}}/s'\n");
    // A directory whose name is gone: the script sits beside it, and the link planted under the
    // name it shows leads to `o/sub`, beside `o/payload`, a link to a file with no `#!` line.
    let gone = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                chmod 755 '{cage}/payload'\n\
                mkdir -p '{cage}/d' '{cage}/o/sub'\n\
                echo x > '{cage}/t'\n\
                exec 6< '{cage}/t'\n\
                ln -s /proc/self/fd/6 '{cage}/o/payload'\n";
    let planted = "rmdir '{cage}/d'\nln -s '{cage}/o/sub' '{cage}/d (deleted)'\n";
    let gone_cwd = format!("{gone}cd '{{cage}}/d'\n{planted}");
    let gone_fd = format!("{gone}exec 5< '{{cage}}/d'\n{planted}");
    let climb = "{cage}/l/../payload";
    let (from_cwd, from_fd) = ("/proc/self/cwd/../payload", "/proc/self/fd/5/../payload");
    let forms = [
        (Pids::Shared, relative.as_str(), climb),
        (Pids::Own, relative.as_str(), climb),
        (Pids::Shared, absolute.as_str(), climb),
        (Pids::Own, absolute.as_str(), climb),
        (Pids::Own, decoy.as_str(), climb),
        (Pids::Shared, standing.as_str(), from_cwd),
        (Pids::Own, standing.as_str(), from_cwd),
        (Pids::Shared, holding.as_str(), from_fd),
        (Pids::Own, holding.as_str(), from_fd),
        (Pids::Shared, chained.as_str(), "{cage}/s"),
        (Pids::Own, chained.as_str(), "{cage}/s"),
        (Pids::Shared, gone_cwd.as_str(), from_cwd),
        (Pids::Own, gone_cwd.as_str(), from_cwd),
        (Pids::Shared, gone_fd.as_str(), from_fd),
        (Pids::Own, gone_fd.as_str(), from_fd),
    ];
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let verdicts = |ring: Arc<ExecRing>| -> Vec<_> {
        ring.snapshot(None)
            .events
            .into_iter()
            .map(|e| e.verdict)
            .collect()
    };
    for (pids, setup, target) in forms {
        let Some((code, _)) = run_in_cage_as(pids, setup, target, &elsewhere, |_| {}) else {
            skip_incapable!("skipping the climbs: need `unshare` and a usable userns");
            return;
        };
        assert_eq!(
            code,
            Some(7),
            "`{target}` ({pids:?}) must really run the script, or nothing is measured"
        );
        let (code, ring) = run_in_cage_as(pids, setup, target, &denied, |_| {})
            .expect("the cage stood up a moment ago");
        let decided = verdicts(ring);
        assert_ne!(
            code,
            Some(7),
            "`{target}` ({pids:?}) ran a denied interpreter: {decided:?}"
        );
        assert!(
            decided.iter().any(|v| v == "deny"),
            "`{target}` ({pids:?}): and the refusal is recorded: {decided:?}"
        );
    }
    for pids in [Pids::Shared, Pids::Own] {
        for policy in [&elsewhere, &denied] {
            let (code, ring) = run_in_cage_as(pids, &relative, "{cage}/l/../nope", policy, |_| {})
                .expect("the cage stood up a moment ago");
            let decided = verdicts(ring);
            assert_eq!(
                code,
                Some(127),
                "a miss ({pids:?}) keeps the shell's own exit"
            );
            assert!(
                decided.iter().all(|v| v != "deny"),
                "a miss ({pids:?}) is refused by nothing: {decided:?}"
            );
        }
    }
}

/// A target spelled under `/proc/self` has its head read from the **cage's** file, or not at all.
///
/// `/proc/self/root/<anything>` names the cage's whole filesystem, and a component of it that is a
/// symlink with an absolute target leads to the cage's root for its kernel, where a walk made from
/// this process would go to its own. The supervisor would then decide the `#!` line of a host file
/// the cage never named -- and answer about it while the kernel runs the cage's.
///
/// The fixture is that differential: the same name holds one script on the host and another in the
/// cage, and only one of them is the one the `execve` runs.
#[test]
fn a_head_spelled_under_proc_self_is_read_from_the_cage_and_not_from_the_host() {
    need_host_programs!("/bin/bash", "/bin/sh");
    use std::os::unix::fs::PermissionsExt;
    // The host side, planted before the tmpfs covers it: the file this supervisor's own walk lands
    // on when it leaves the cage, naming an interpreter no rule here speaks about.
    let plant = |cage: &std::path::Path| {
        let decoy = cage.join("payload");
        std::fs::write(&decoy, "#!/bin/bash\nexit 3\n").expect("write the host's file");
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    let setup = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                 chmod 755 '{cage}/payload'\n\
                 ln -s '{cage}/payload' '{cage}/l'\n";
    let target = "/proc/self/root{cage}/l";

    // The witness: the spelling really runs the cage's script, so the refusal below is the rule.
    let elsewhere = ProcPolicy::new(ProcMode::Enforce, &[], &["/bin/nonexistent".to_string()]);
    let Some((code, _)) = run_in_cage(setup, target, &elsewhere, plant) else {
        skip_incapable!("skipping the `/proc/self` walk: need `unshare` and a usable userns");
        return;
    };
    assert_eq!(
        code,
        Some(7),
        "the cage's own script must really run through this spelling, or nothing is measured"
    );

    // The finding: the interpreter decided is the cage's `/bin/sh`, not the `/bin/bash` the host's
    // copy of the name would have named.
    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) =
        run_in_cage(setup, target, &denied, plant).expect("the cage stood up a moment ago");
    assert_ne!(
        code,
        Some(7),
        "the interpreter the cage's own file names must be the one the rule is put to"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events.iter().any(|e| e.verdict == "deny"),
        "and the refusal is recorded: {events:?}"
    );
}

/// A script only the cage has, spelled under `/proc/self/root` and behind a link with an absolute
/// target, is decided by the interpreter its `#!` line names.
///
/// The host side holds nothing at the name, which is what separates this from the decoy test above:
/// a walk made from this process would find a file there and nothing here, and nothing is not an
/// absence the exec ends on: the cage's kernel runs the script. The witness arms run it under no
/// rule and under a rule about something else, so the refusal below is the rule's and not the
/// spelling's.
#[test]
fn a_script_only_the_cage_has_is_decided_through_proc_self_root() {
    need_host_programs!("/bin/sh");
    let setup = "printf '#!/bin/sh\\nexit 7\\n' > '{cage}/payload'\n\
                 chmod 755 '{cage}/payload'\n\
                 ln -s '{cage}/payload' '{cage}/l'\n";
    let target = "/proc/self/root{cage}/l";

    for rules in [vec![], vec!["/bin/nonexistent".to_string()]] {
        let witness = ProcPolicy::new(ProcMode::Enforce, &[], &rules);
        let Some((code, ring)) = run_in_cage(setup, target, &witness, |_| {}) else {
            skip_incapable!("skipping the `/proc/self` walk: need `unshare` and a usable userns");
            return;
        };
        assert_eq!(
            code,
            Some(7),
            "the cage's own script runs through this spelling under {rules:?}: {:?}",
            ring.snapshot(None).events
        );
    }

    let denied = ProcPolicy::new(ProcMode::Enforce, &[], &["sh".to_string()]);
    let (code, ring) =
        run_in_cage(setup, target, &denied, |_| {}).expect("the cage stood up a moment ago");
    assert_ne!(
        code,
        Some(7),
        "a denied interpreter must not run because this process has no such script"
    );
    let events = ring.snapshot(None).events;
    assert!(
        events.iter().any(|e| e.verdict == "deny"),
        "and the refusal is recorded: {events:?}"
    );
}

/// A refusal's errno answers about the **cage's** filesystem, whatever the cage points a name at.
///
/// The errno a denied `execve` carries is chosen by asking whether the target is there, because a
/// name lookup only goes on along `PATH` past an absence. A link whose target begins with `/`
/// restarts a lookup at the root of whoever makes it: asked from this process, a cage that plants
/// `ln -s / /tmp/x` would read the host's filesystem one answer at a time, and under `confine`,
/// where every unmatched target is refused, it could ask about any absolute path at all.
///
/// The cage here holds `/usr` and nothing else, so `/etc/hostname` is absent from it and present on
/// the host. The two are one answer, while the errno still tells a name the cage really has from
/// one it does not.
#[test]
fn a_refusal_asks_about_the_cage_and_not_about_the_host_behind_an_absolute_link() {
    use std::os::unix::process::CommandExt;
    need_host_programs!("/usr/bin/sh");
    let Some(bwrap) = bwrap_on_path() else {
        skip_incapable!("skipping: no `bwrap` on PATH to stand the cage up with");
        return;
    };
    let dir = TmpDir::new();
    let mut cage = match std::process::Command::new(bwrap)
        .args([
            "--unshare-user",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
        ])
        .args(["--ro-bind", "/usr", "/usr"])
        .args(["--symlink", "usr/bin", "/bin"])
        .args(["--symlink", "usr/lib", "/lib"])
        // The loader lives under one of the two on every host that has either; a link to a
        // directory that is not there is inert.
        .args(["--symlink", "usr/lib64", "/lib64"])
        .args(["--tmpfs", "/tmp"])
        // A fresh procfs, because it carries the second route out of a root: the kernel's own
        // links, which lead to what a process holds.
        .args(["--proc", "/proc"])
        .arg("--bind")
        .arg(dir.path())
        .arg("/out")
        .args([
            "/usr/bin/sh",
            "-c",
            // The link is the whole fixture: an absolute target is what restarts a walk at the
            // resolver's root. The pid is the cage's own, written where this process can read it,
            // because a pid guessed from the process tree is a race.
            "ln -s / /tmp/x; echo $$ > /out/pid; exec sleep 30",
        ])
        .process_group(0)
        .spawn()
    {
        Ok(child) => Reaped(child),
        Err(e) => {
            skip_incapable!("skipping: could not start `bwrap`: {e}");
            return;
        }
    };
    // A host that cannot stand up a user namespace cannot host a cage at all: `bwrap` starts and
    // exits without ever running the shell.
    let Some(pid) = cage_pid(&mut cage, &dir.join("pid")) else {
        skip_incapable!(
            "skipping: the cage exited before it came up, so this host cannot host one"
        );
        return;
    };
    // Every answer is taken before the cage is torn down, so the assertions run against a cage
    // that is already gone; `Reaped` tears it down on a panic too.
    let answers = {
        [
            ("/usr", refused(pid, "/usr")),
            (
                "/no-such-name-in-either",
                refused(pid, "/no-such-name-in-either"),
            ),
            ("/etc/hostname", refused(pid, "/etc/hostname")),
            ("/tmp/x/etc/hostname", refused(pid, "/tmp/x/etc/hostname")),
            (
                "/tmp/x/no-such-name-in-either",
                refused(pid, "/tmp/x/no-such-name-in-either"),
            ),
            (
                "/proc/self/root/etc/hostname",
                refused(pid, "/proc/self/root/etc/hostname"),
            ),
            (
                "/proc/self/root/no-such-name-in-either",
                refused(pid, "/proc/self/root/no-such-name-in-either"),
            ),
        ]
    };
    drop(cage);
    assert!(
        gone_within_a_second(pid),
        "the cage's `sleep` outlived its teardown"
    );

    let at = |name: &str| {
        answers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, e)| *e)
            .expect("asked for")
    };

    // The witness: the probe still tells a name the cage has from one it does not, or the equality
    // below would be satisfied by a probe that answers `ENOENT` to everything.
    assert_eq!(at("/usr"), libc::EPERM, "a name the cage has is not absent");
    assert_eq!(
        at("/no-such-name-in-either"),
        libc::ENOENT,
        "a name nothing has is absent, which is what keeps a `PATH` walk walking"
    );
    assert_eq!(
        at("/etc/hostname"),
        libc::ENOENT,
        "the cage does not hold `/etc`, so naming it directly is absent"
    );

    // The finding: the same file named through an absolute link the cage planted must answer the
    // same way, rather than reporting what the host holds.
    assert_eq!(
        at("/tmp/x/etc/hostname"),
        at("/tmp/x/no-such-name-in-either"),
        "a path the cage does not hold answers the same whether or not the host holds it"
    );
    assert_eq!(
        at("/tmp/x/etc/hostname"),
        libc::ENOENT,
        "and the answer is the one the cage's own walk would have met"
    );

    // The second route out of a root: `/proc/self` names the process doing the resolving, so a walk
    // that took it as written would read this process's root.
    for name in [
        "/proc/self/root/etc/hostname",
        "/proc/self/root/no-such-name-in-either",
    ] {
        assert_eq!(
            at(name),
            libc::ENOENT,
            "`self` names the caller, and the root behind it is the cage's own: `{name}`"
        );
    }
}

/// An open behind an absolute symlink the cage planted reaches the file the **cage** has there.
///
/// A cage's `/tmp` is its own and its `/nix` is bound from the project store, so a name one of its
/// links leads to is routinely absent from this process's root, and an `ENOENT` met out here would
/// refuse an open the cage completes. One `ln -s` over a tmpfs is the whole fixture.
///
/// Two controls hold the finding down: the same file spelled without the link must be servable, or
/// the cage holds nothing at all; and a name behind the link that nothing holds must still be
/// absent, or the answer would be satisfied by a probe that stopped refusing anything.
#[test]
fn an_open_behind_an_absolute_link_reaches_the_file_the_cage_has() {
    use std::os::unix::process::CommandExt;
    // The fixture is a shell script the cage runs, so a shell is as much a prerequisite here as the
    // namespace is — named rather than assumed, because a userland that has `unshare` and no `sh`
    // would otherwise fail on the payload rather than skip on the host.
    let (Some(unshare), Some(_sh), crate::Userns::Ok) = (
        crate::pathfind::find_on_path("unshare"),
        crate::pathfind::find_on_path("sh"),
        crate::probe_userns(),
    ) else {
        skip_incapable!("skipping the cage walk: need `unshare`, `sh` and a usable userns");
        return;
    };
    let dir = TmpDir::new();
    // A directory that exists on the host too, with the cage's own tmpfs over it: the same absolute
    // name then reaches the fixture from inside the cage and nothing at all from out here, which is
    // the differential this measures. The pid file sits beside it rather than in it, so the mount
    // does not hide it from this process.
    let cage_dir = dir.join("cage");
    std::fs::create_dir_all(&cage_dir).expect("the directory the tmpfs goes over");
    let cage_dir = cage_dir.to_str().expect("utf-8 fixture path").to_string();
    let pid_file = dir.join("pid");
    // The link is the whole fixture: an absolute target is what restarts a walk at the resolver's
    // root. The pid is the cage's own, written where this process can read it, because a pid
    // guessed from the process tree is a race.
    let cage_word = sh_word(std::path::Path::new(&cage_dir));
    let script = format!(
        "mount -t tmpfs tmpfs {cage_word} || exit 1\n\
         mkdir {cage_word}/behind\n\
         printf 'ordinary content\\n' > {cage_word}/behind/file.txt\n\
         ln -s {cage_word}/behind {cage_word}/x\n\
         ln -s file.txt {cage_word}/behind/alias\n\
         echo $$ > {}\n\
         exec sleep 30\n",
        sh_word(&pid_file)
    );
    let mut cage = match std::process::Command::new(unshare)
        .args(["--user", "--map-root-user", "--mount"])
        .arg("sh")
        .arg("-c")
        .arg(&script)
        .process_group(0)
        .spawn()
    {
        Ok(child) => Reaped(child),
        Err(e) => {
            skip_incapable!("skipping: could not start `unshare`: {e}");
            return;
        }
    };
    // A host that cannot stand up a namespace cannot host a cage at all.
    let Some(pid) = cage_pid(&mut cage, &pid_file) else {
        skip_incapable!(
            "skipping: the cage exited before it came up, so this host cannot host one"
        );
        return;
    };
    // A root nothing under test resolves into, so every answer below is about reaching the file and
    // never about its content.
    let lens = OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(
                &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                crate::open_policy::MAX_SCAN_DEFAULT,
            )
            .expect("the test pattern compiles")
            .expect("a non-empty list yields a policy"),
            std::fs::canonicalize(dir.path()).expect("canonical fixture root"),
        ),
        Arc::default(),
    );
    // Every answer is taken before the cage is torn down, so the assertions run against a cage
    // that is already gone; `Reaped` tears it down on a panic too.
    let answers = {
        [
            format!("{cage_dir}/behind/file.txt"),
            format!("{cage_dir}/x/file.txt"),
            format!("{cage_dir}/x/no-such-name-in-either"),
        ]
        .map(|name| {
            let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, &name);
            (
                name,
                outcome.refused,
                outcome.errno,
                outcome.report.is_some(),
            )
        })
    };
    // What `O_NOFOLLOW` asks of the same names: whether the last component is itself a link.
    let links = ["behind/file.txt", "x/file.txt", "x", "x/alias", "x/absent"]
        .map(|name| ends_on_a_link(pid, libc::AT_FDCWD, &format!("{cage_dir}/{name}")));
    drop(cage);
    assert!(
        gone_within_a_second(pid),
        "the cage's `sleep` outlived its teardown"
    );
    assert_eq!(
        links,
        [Ok(false), Ok(false), Ok(true), Ok(true), Err(libc::ENOENT)],
        "a link on the way is followed inside the cage, and the last component is not"
    );

    let at = |name: &str| {
        answers
            .iter()
            .find(|(n, ..)| n == name)
            .expect("asked for")
            .clone()
    };
    // Servable: allowed, with nothing left unexamined and no errno to answer with, which together
    // are the one outcome that carries the supervisor's own descriptor out to the cage.
    let servable = |name: &str| {
        let (_, refused, errno, reported) = at(name);
        !refused && errno.is_none() && !reported
    };

    // The witness: the fixture really is there and really is servable under its own name, or the
    // finding below would be measured against a cage that holds nothing.
    assert!(
        servable(&format!("{cage_dir}/behind/file.txt")),
        "the cage's own file must be servable under its own name: {answers:?}"
    );

    // The finding: the same file named through the absolute link must not be refused for a walk
    // that left the cage and found nothing out here.
    assert!(
        servable(&format!("{cage_dir}/x/file.txt")),
        "a file behind an absolute link is opened by the cage, so it is served rather than \
         answered with the errno this process's own walk met: {answers:?}"
    );

    // And the probe still tells a name the cage has from one it does not, or the assertion above
    // would be satisfied by one that stopped refusing anything.
    let (_, refused, errno, _) = at(&format!("{cage_dir}/x/no-such-name-in-either"));
    assert!(
        !refused && errno == Some(libc::ENOENT),
        "a name the cage does not hold behind the same link is still absent: {answers:?}"
    );
}

/// A process in a pid namespace of its own under a `/proc` of that namespace, which is the shape
/// of every cage: this process is outside the namespace, as the supervisor is outside a cage's.
///
/// `setup` runs in the cage's shell, whose working directory is its `/proc`, before it becomes a
/// `sleep`. Returns the cage and the number this process knows it by — inside its own namespace it
/// is 1, which is no number this process can walk — or why this host cannot build one, which is
/// the caller's skip.
pub(super) fn cage_with_its_own_pids(
    dir: &std::path::Path,
    setup: &str,
) -> Result<(Reaped, u32), String> {
    use std::os::unix::process::CommandExt;
    let (Some(unshare), Some(_sh), crate::Userns::Ok) = (
        crate::pathfind::find_on_path("unshare"),
        crate::pathfind::find_on_path("sh"),
        crate::probe_userns(),
    ) else {
        return Err("need `unshare`, `sh` and a usable userns".to_string());
    };
    let ready = dir.join("ready");
    let script = format!(
        "cd /proc || exit 1\n{}echo up > {}\nexec sleep 30\n",
        prepared(setup),
        sh_word(&ready)
    );
    let mut cage = std::process::Command::new(unshare)
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--mount",
            "--mount-proc",
        ])
        .arg("sh")
        .arg("-c")
        .arg(&script)
        // A pipe on its standard input, held open by the handle kept here: an object on no mount of
        // the cage's, which only the caller's own entry may hand over.
        .stdin(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .map(Reaped)
        .map_err(|e| format!("could not start `unshare`: {e}"))?;
    // The process the cage runs is `unshare`'s child.
    let outer = cage.0.id();
    let children = format!("/proc/{outer}/task/{outer}/children");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let kids = match std::fs::read_to_string(&children) {
            Ok(kids) => kids,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("this kernel lists no children in `{children}`"));
            }
            Err(e) => panic!("reading {children}: {e}"),
        };
        if let Some(pid) = kids
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            && ready.exists()
            && std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .as_deref()
                == Some("sleep\n")
        {
            return Ok((cage, pid));
        }
        if let Ok(Some(ended)) = cage.0.try_wait() {
            assert_ne!(
                ended.code(),
                Some(NOT_PREPARED),
                "the setup failed: {setup}"
            );
            return Err("the cage exited before it came up, so this host cannot host one".into());
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the cage never came up"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A task's `unmask` opens the paths it names to that task whatever they hold, and a directory
/// with what is in it. The same bytes under another name of the project are scanned, a hard link
/// of an opened file included, and so is a name that only begins like an opened one.
#[test]
fn a_task_reads_what_it_unmasks_without_a_scan_and_nothing_else() {
    let dir = TmpDir::new();
    let root = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::fs::create_dir(root.join("keys")).expect("a directory to lift");
    for name in ["prod.key", "prod.key2", "keys/a", "other"] {
        std::fs::write(root.join(name), "key = sk-ABCDEFGHIJKLMNOP\n").expect("a secret");
    }
    std::os::unix::fs::symlink("prod.key", root.join("link")).expect("a link to it");
    std::fs::hard_link(root.join("prod.key"), root.join("alias")).expect("its other name");
    let policy = crate::open_policy::OpenPolicy::compile(
        &[r"sk-[A-Za-z0-9]{12,}".to_string()],
        crate::open_policy::MAX_SCAN_DEFAULT,
    )
    .expect("the test pattern compiles")
    .expect("a non-empty list yields a policy");
    let scan = ContentScan::new(policy, root.clone());
    let lifted = [root.join("prod.key"), root.join("keys")];
    let refused = |scan: ContentScan| -> Vec<&str> {
        let lens = OpenLens::new(scan, Arc::default());
        let names = ["prod.key", "keys/a", "link", "alias", "prod.key2", "other"];
        let closed = |name: &&str| {
            let path = root.join(name);
            let path = path.to_str().expect("utf-8 fixture path");
            open_is_refused(&lens, std::process::id(), libc::AT_FDCWD, path).refused
        };
        names.into_iter().filter(closed).collect()
    };
    assert_eq!(
        refused(scan.for_task("decrypt", lifted.into())),
        ["alias", "prod.key2", "other"]
    );
    assert_eq!(refused(scan).len(), 6, "the agent's own scan lifts nothing");
}

/// A content lens whose project root is `root`, with a pattern nothing under test carries: every
/// answer it gives is then about reaching a file, never about what the file holds.
pub(super) fn reaching_lens(root: &std::path::Path) -> OpenLens {
    OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(
                &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                crate::open_policy::MAX_SCAN_DEFAULT,
            )
            .expect("the test pattern compiles")
            .expect("a non-empty list yields a policy"),
            std::fs::canonicalize(root).expect("canonical fixture root"),
        ),
        Arc::default(),
    )
}

/// What [`open_is_refused`] answered for each `(dirfd, name)`: refused, the errno, reported.
type Answers = Vec<((libc::c_int, &'static str), bool, Option<libc::c_int>, bool)>;

/// Whether `name`, opened against `dirfd`, was answered the way an open the lens serves is: not
/// refused, no errno, nothing reported.
fn served(answers: &Answers, dirfd: libc::c_int, name: &str) -> bool {
    answers.iter().any(|&((d, n), refused, errno, reported)| {
        (d, n) == (dirfd, name) && !refused && errno.is_none() && !reported
    })
}

/// A secret under a directory whose name is not UTF-8 text is refused through a link as it is
/// anywhere else in the project.
///
/// The name a cage opens is text here, and the path the walk lands on is not, by a link with an
/// absolute target or a relative one: the project bound is applied to that path. The ordinary file
/// beside the secret is the control for a lens that would refuse whatever sits there.
#[test]
fn a_secret_under_a_directory_whose_name_is_no_text_is_refused_through_a_link() {
    use std::os::unix::ffi::OsStrExt;
    let dir = TmpDir::new();
    let relative = std::path::Path::new(std::ffi::OsStr::from_bytes(b"odd\xff"));
    let odd = dir.path().join(relative);
    std::fs::create_dir(&odd).expect("the directory no text names");
    std::fs::write(odd.join("secret"), "key = sk-ABCDEFGHIJKLMNOP\n").expect("the secret");
    std::fs::write(odd.join("plain"), "ordinary content\n").expect("the ordinary file");
    for (link, target) in [("absolute", odd.as_path()), ("relative", relative)] {
        std::os::unix::fs::symlink(target, dir.join(link)).expect("the link");
    }
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), "") {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let answers: Vec<(String, bool, Option<libc::c_int>)> = [
        "absolute/secret",
        "relative/secret",
        "absolute/plain",
        "relative/plain",
    ]
    .iter()
    .map(|name| {
        // A lens of its own for each: a file already decided answers from the cache, whichever
        // way it is reached.
        let lens = reaching_lens(dir.path());
        let path = dir.join(name);
        let path = path.to_str().expect("the cage names the link in text");
        let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, path);
        (name.to_string(), outcome.refused, outcome.errno)
    })
    .collect();
    drop(cage);
    assert_eq!(
        answers,
        [
            ("absolute/secret".to_string(), true, None),
            ("relative/secret".to_string(), true, None),
            ("absolute/plain".to_string(), false, None),
            ("relative/plain".to_string(), false, None),
        ]
    );
}

/// A cage's `/proc` names its `self` however the walk arrives there, and the lens finds it too.
///
/// A cage runs in a pid namespace of its own, which this supervisor is not in, so the cage's
/// `/proc` answers `self` and `thread-self` with nothing at all when this process looks them up.
/// The spelled-out `/proc/self/…` is named outright for that reason. A path that reaches the same
/// entry without leading with it — relative to the `/proc` root, from the working directory
/// (`cd /proc; cat self/comm`) or from a descriptor held on it, or through a `..` — has to be found
/// as well: walked as written, it would have the cage told that a file it opens is not there.
///
/// The spelled-out form is the witness: served, or the cage holds nothing this test can ask about.
/// The controls: a name under the caller's entry that is not there stays absent, and a `self`
/// walked from a directory that is not the `/proc` root (descriptor 4, on `/proc/1/task`) is no
/// entry and stays absent too.
#[test]
fn a_proc_self_reached_without_spelling_it_is_found_in_the_cages_own_pid_namespace() {
    let dir = TmpDir::new();
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), "exec 3</proc 4</proc/1/task") {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(dir.path());
    let at = libc::AT_FDCWD;
    let asked = [
        (at, "/proc/self/comm"),
        (at, "self/comm"),
        (at, "thread-self/comm"),
        (at, "sys/../self/comm"),
        (at, "/proc/sys/../self/comm"),
        (3, "self/comm"),
        (4, "self/comm"),
        (at, "/proc/self/no-such-entry"),
        (at, "/proc/self/fd/0"),
        (at, "self/fd/0"),
        (3, "self/fd/0"),
        (at, "self/root/proc/self/fd/0"),
    ];
    let answers: Answers = asked
        .iter()
        .map(|&(dirfd, name)| {
            let outcome = open_is_refused(&lens, pid, dirfd, name);
            (
                (dirfd, name),
                outcome.refused,
                outcome.errno,
                outcome.report.is_some(),
            )
        })
        .collect();
    drop(cage);
    assert!(
        gone_within_a_second(pid),
        "the cage's `sleep` outlived its teardown"
    );
    assert!(
        served(&answers, at, "/proc/self/comm"),
        "the spelled-out entry must be servable, or the cage holds nothing to ask about: \
         {answers:?}"
    );
    for (dirfd, name) in [
        (at, "self/comm"),
        (at, "thread-self/comm"),
        (at, "sys/../self/comm"),
        (at, "/proc/sys/../self/comm"),
        (3, "self/comm"),
    ] {
        assert!(
            served(&answers, dirfd, name),
            "`{name}` against {dirfd} reaches the cage's own `/proc` entry, which the cage opens: \
             {answers:?}"
        );
    }
    // The caller's own descriptor is on no mount of the cage's, and it is answered the same however
    // the entry was reached.
    let answer = |dirfd: libc::c_int, name: &str| {
        answers
            .iter()
            .find(|((d, n), ..)| (*d, *n) == (dirfd, name))
            .map(|&(_, refused, errno, reported)| (refused, errno, reported))
    };
    assert!(
        served(&answers, at, "/proc/self/fd/0"),
        "the caller's own pipe is served through its entry: {answers:?}"
    );
    for (dirfd, name) in [
        (at, "self/fd/0"),
        (3, "self/fd/0"),
        (at, "self/root/proc/self/fd/0"),
    ] {
        assert_eq!(
            answer(dirfd, name),
            answer(at, "/proc/self/fd/0"),
            "`{name}` against {dirfd} is the caller's own pipe too: {answers:?}"
        );
    }
    for (dirfd, name) in [(at, "/proc/self/no-such-entry"), (4, "self/comm")] {
        assert!(
            answers.iter().any(|&((d, n), refused, errno, _)| {
                (d, n) == (dirfd, name) && !refused && errno == Some(libc::ENOENT)
            }),
            "`{name}` against {dirfd} names nothing the cage has, and stays absent: {answers:?}"
        );
    }
}

/// The links the kernel keeps at the `/proc` root with a relative target into `self` reach the
/// caller's own entry, and the lens finds it there.
///
/// `/proc/mounts` is `self/mounts` and `/proc/net` is `self/net`, and a distribution's
/// `/etc/mtab` is `../proc/self/mounts`: every program that lists its mounts or its sockets opens
/// one of them. Nothing in those names says `self`. Left to the ordinary walk, taken from outside
/// the cage's pid namespace, a relative target would resolve that `self` to nothing, and the cage
/// would be told that the file is not there. The `mtab`-shaped link is planted here, with a target
/// that climbs to the root and back down, so the case does not depend on the host's `/etc`.
///
/// The spelled-out `/proc/self/mounts` is the witness, and a link into `self` naming an entry
/// that is not there stays absent.
#[test]
fn the_relative_links_into_self_reach_the_callers_entry_from_outside_its_pid_namespace() {
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let up = "../".repeat(canonical.components().count() - 1);
    for (link, entry) in [("mtab", "mounts"), ("gone", "no-such-entry")] {
        std::os::unix::fs::symlink(format!("{up}proc/self/{entry}"), canonical.join(link))
            .expect("plant a relative link into `self`");
    }
    let mtab = format!("{}/mtab", canonical.display());
    let gone = format!("{}/gone", canonical.display());
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), "") {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let lens = reaching_lens(dir.path());
    let at = libc::AT_FDCWD;
    let names = [
        "/proc/self/mounts",
        "/proc/mounts",
        "/proc/net/dev",
        "mounts",
        "net/dev",
        mtab.as_str(),
        gone.as_str(),
    ];
    let answers: Vec<_> = names
        .iter()
        .map(|&name| {
            let outcome = open_is_refused(&lens, pid, at, name);
            (
                name.to_string(),
                outcome.refused,
                outcome.errno,
                outcome.report.is_some(),
            )
        })
        .collect();
    drop(cage);
    assert!(
        gone_within_a_second(pid),
        "the cage's `sleep` outlived its teardown"
    );
    let answer = |name: &str| {
        answers
            .iter()
            .find(|(n, ..)| n == name)
            .map(|&(_, refused, errno, reported)| (refused, errno, reported))
    };
    assert_eq!(
        answer("/proc/self/mounts"),
        Some((false, None, false)),
        "the spelled-out entry must be servable, or the cage holds nothing to ask about: \
         {answers:?}"
    );
    for name in [
        "/proc/mounts",
        "/proc/net/dev",
        "mounts",
        "net/dev",
        mtab.as_str(),
    ] {
        assert_eq!(
            answer(name),
            Some((false, None, false)),
            "`{name}` reaches the cage's own `/proc` entry through a relative link, which the \
             cage opens: {answers:?}"
        );
    }
    assert_eq!(
        answer(&gone),
        Some((false, Some(libc::ENOENT), false)),
        "a link into `self` naming nothing the entry holds stays absent: {answers:?}"
    );
}

/// A cage whose first process holds `theirs` at descriptor 7 and starts a pid namespace of its own
/// below it, with `/proc` left as it was, holding a chain of three processes, each with a file of
/// its own at 7 (`ours`). `cover` runs in the cage's shell once the three are up, with `$ns` the
/// text of their namespace's link.
///
/// Returns the cage, the number this process knows its first process by, and the chain's, in
/// order; or why this host cannot build one.
fn cage_with_a_nested_chain(
    dir: &std::path::Path,
    theirs: &std::path::Path,
    ours: [&std::path::Path; 3],
    cover: &str,
) -> Result<(Reaped, u32, [u32; 3]), String> {
    let (up, ns) = (dir.join("third-up"), dir.join("ns"));
    let script = |name: &str, body: String| {
        let path = dir.join(name);
        write_executable(&path, &format!("#!/bin/sh\n{body}"));
        path
    };
    let third = script(
        "third",
        format!(
            "exec 7< {}\nreadlink /proc/self/ns/pid > {}\necho up > {}\nexec sleep 30\n",
            sh_word(ours[2]),
            sh_word(&ns),
            sh_word(&up)
        ),
    );
    let second = script(
        "second",
        format!(
            "exec 7< {}\n{} &\nexec sleep 30\n",
            sh_word(ours[1]),
            sh_word(&third)
        ),
    );
    let first = script(
        "first",
        format!(
            "exec 7< {}\n{} &\nexec sleep 30\n",
            sh_word(ours[0]),
            sh_word(&second)
        ),
    );
    // Waited for without a fork, so the cage's numbers go to the chain in the order it starts.
    let setup = format!(
        "exec 7< {}\nunshare --pid --fork {} &\n\
         while [ ! -s {} ]; do :; done\nns=$(cat {})\n{cover}",
        sh_word(theirs),
        sh_word(&first),
        sh_word(&up),
        sh_word(&ns)
    );
    let (cage, outer) = cage_with_its_own_pids(dir, &setup)?;
    let child_of = |pid: u32| -> Option<u32> {
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .ok()?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    let unshare = child_of(outer).ok_or("`unshare` is not the cage's child")?;
    let first = child_of(unshare).ok_or("the chain's first is not `unshare`'s child")?;
    let second = child_of(first).ok_or("the chain's second never came up")?;
    let third = child_of(second).ok_or("the chain's third never came up")?;
    Ok((cage, outer, [first, second, third]))
}

/// The numbers a process has in each pid namespace it belongs to, outermost first.
fn ns_pids(pid: u32) -> Vec<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("a live status");
    ns_ids(&status).expect("its NStgid and NSpid lines").0
}

/// `/proc/self` from a pid namespace the caller entered with `/proc` left as it was names the
/// caller, not a process its other numbers name in the cage's `/proc`, whatever the cage put there.
///
/// In a chain of three processes in a pid namespace below the cage's, the first one's innermost
/// number is 1, which in the cage's `/proc` is the cage's first process: the namespaces tell the
/// two apart. The third one's is 3, which there is the chain's first — in the caller's own
/// namespace, so only the count of namespaces the cage's `/proc` lists it in tells those two apart.
/// Each caller is served its own file at descriptor 7, and an exec's head is read from it.
///
/// Again where the cage covered what would make another number pass for the caller's: the entry
/// of its first process, with a link reading the chain's namespace and a `status` listing one
/// number; that entry's `ns` directory alone, with the same link; and the `status` of the chain's
/// first, with one listing a single number bound over it.
#[test]
fn self_from_a_nested_pid_namespace_names_the_caller() {
    use std::os::unix::fs::MetadataExt as _;
    need_host_programs!("/bin/sh");
    let one = "printf 'NStgid:\\t1\\nNSpid:\\t1\\n'";
    let covers = [
        ("nothing", String::new()),
        (
            "the first's entry",
            format!(
                "mount -t tmpfs tmpfs /proc/1 || exit 1\nmkdir /proc/1/ns /proc/1/fd\n\
                 ln -s \"$ns\" /proc/1/ns/pid\n{one} > /proc/1/status\n\
                 ln -s {{decoy}} /proc/1/fd/7\n"
            ),
        ),
        (
            "the first's ns",
            "mount -t tmpfs tmpfs /proc/1/ns || exit 1\nln -s \"$ns\" /proc/1/ns/pid\n".to_string(),
        ),
        (
            "the chain's first's status",
            "printf 'NStgid:\\t3\\nNSpid:\\t3\\n' > {forged}\n\
             mount --bind {forged} /proc/3/status || exit 1\n"
                .to_string(),
        ),
    ];
    for (covered, cover) in covers {
        let dir = TmpDir::new();
        let file = |name: &str| {
            let path = dir.join(name);
            std::fs::write(&path, format!("{name}\n")).expect("write a fixture file");
            path
        };
        let (theirs, decoy) = (file("theirs"), file("decoy"));
        let ours = [file("first"), file("second"), file("third")];
        let cover = cover
            .replace("{decoy}", &sh_word(&decoy))
            .replace("{forged}", &sh_word(&dir.join("forged")));
        let chain = cage_with_a_nested_chain(
            dir.path(),
            &theirs,
            ours.each_ref().map(|path| path.as_path()),
            &cover,
        );
        let (cage, outer, chain) = match chain {
            Ok(cage) => cage,
            Err(why) => {
                skip_incapable!("skipping the nested pid namespace, {covered} covered: {why}");
                return;
            }
        };
        let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
        let of = |path: &std::path::Path| std::fs::metadata(path).map(id).ok();
        let held = |pid: u32| std::fs::metadata(format!("/proc/{pid}/fd/7")).map(id).ok();
        assert_eq!(
            held(outer),
            of(&theirs),
            "the premise: the cage's first holds its file"
        );
        let [first, _, third] = chain;
        let (first_ns, third_ns) = (ns_pids(first), ns_pids(third));
        assert_eq!(
            (first_ns.len(), first_ns.last(), third_ns.last()),
            (3, Some(&1), Some(&3)),
            "the premise: the chain is a namespace below the cage's"
        );
        assert_eq!(
            first_ns[1], 3,
            "the premise: the third's innermost number is the first's in the cage"
        );
        let lens = reaching_lens(dir.path());
        for (caller, own) in chain.into_iter().zip(&ours) {
            assert_eq!(
                held(caller),
                of(own),
                "the premise: {caller} holds its own file at 7"
            );
            let outcome = open_is_refused(&lens, caller, libc::AT_FDCWD, "/proc/self/fd/7");
            let served = outcome
                .probe
                .as_ref()
                .and_then(|probe| probe.metadata().ok())
                .map(id);
            assert_eq!(
                served,
                of(own),
                "{caller} is served its own file, {covered} covered"
            );
            let head = exec_head(caller, libc::AT_FDCWD, "/proc/self/fd/7", false, None);
            // The head stops at `SCRIPT_HEAD` bytes, which a script quoting long paths goes past.
            let mut start = std::fs::read(own).expect("the caller's own file is read");
            start.truncate(crate::proc_policy::SCRIPT_HEAD);
            assert_eq!(
                head.ok().map(|head| head.bytes),
                Some(start),
                "and an exec's head is read from it too, {covered} covered"
            );
        }
        drop(cage);
    }
}

/// Nothing is served behind `/proc/self` from a pid namespace the caller entered, where the cage
/// covered both the entries its numbers name, and an exec's head is not read there: named outright
/// or through a link to it.
///
/// The caller is the first of a chain in a namespace below the cage's: its innermost number names
/// the cage's first process, whose entry the cage covered with a link at descriptor 7 to another
/// file, and its number in the cage names its own entry, covered the same way.
#[test]
fn an_object_behind_self_whose_entry_cannot_be_told_is_not_served() {
    need_host_programs!("/bin/sh");
    let dir = TmpDir::new();
    let file = |name: &str| {
        let path = dir.join(name);
        std::fs::write(&path, format!("{name}\n")).expect("write a fixture file");
        path
    };
    let theirs = file("theirs");
    let ours = [file("first"), file("second"), file("third")];
    let cover = format!(
        "mount -t tmpfs tmpfs /proc/1 || exit 1\nmkdir /proc/1/fd\nln -s {} /proc/1/fd/7\n\
         mount -t tmpfs tmpfs /proc/3 || exit 1\nmkdir /proc/3/fd\nln -s {} /proc/3/fd/7\n",
        sh_word(&theirs),
        sh_word(&ours[0])
    );
    let chain = cage_with_a_nested_chain(
        dir.path(),
        &theirs,
        ours.each_ref().map(|path| path.as_path()),
        &cover,
    );
    let (cage, _, [first, ..]) = match chain {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the nested pid namespace: {why}");
            return;
        }
    };
    assert_eq!(
        ns_pids(first)[1..],
        [3, 1],
        "the premise: the covered entries are the caller's numbers"
    );
    let link = dir.join("x");
    std::os::unix::fs::symlink("/proc/self/fd/7", &link).expect("plant a link");
    let link = link.to_str().expect("utf-8 fixture path");
    let lens = reaching_lens(dir.path());
    let direct = open_is_refused(&lens, first, libc::AT_FDCWD, "/proc/self/fd/7");
    assert!(direct.probe.is_none(), "nothing is served behind `self`");
    assert_eq!(
        direct.errno,
        Some(libc::EACCES),
        "and the open is answered as one on a file that cannot be read"
    );
    for path in ["/proc/self/fd/7", link] {
        let outcome = open_is_refused(&lens, first, libc::AT_FDCWD, path);
        assert!(
            outcome.probe.is_none() && outcome.errno.is_some(),
            "`{path}` is answered with an errno and serves nothing"
        );
        let head = exec_head(first, libc::AT_FDCWD, path, false, None);
        assert_eq!(
            head,
            Err(libc::EACCES),
            "and `{path}` has no head read for an exec"
        );
        assert_eq!(
            refused(first, path),
            libc::EPERM,
            "and an exec refused there is not answered as an absence: `{path}`"
        );
    }
    drop(cage);
}

/// A link the cage mounted over `self` in its `/proc` is followed where it leads, as the cage's
/// kernel follows it, for an open and for an exec, and never taken for the caller's entry.
#[test]
fn a_link_the_cage_mounted_over_self_is_followed_where_it_leads() {
    need_host_programs!("/bin/sh");
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    else {
        skip_incapable!("skipping the mount over self: no python3 to issue `open_tree` with");
        return;
    };
    let dir = TmpDir::new();
    let fake = dir.join("fake");
    std::fs::create_dir_all(fake.join("fd")).expect("the directory the link leads to");
    std::fs::write(fake.join("fd/7"), b"what the link leads to\n").expect("write it");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&fake, &link).expect("the link to mount");
    // Its own code, 8, where this kernel refuses to move a mount over a link: a limit of the host.
    let setup = format!(
        "{python} -I -c {} {} /proc/self || exit $?\n",
        sh_word(std::path::Path::new(MOUNT_A_LINK)),
        sh_word(&link)
    );
    let (cage, outer) = match cage_with_its_own_pids(dir.path(), &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the mount over self: {why}");
            return;
        }
    };
    let lens = reaching_lens(dir.path());
    let outcome = open_is_refused(&lens, outer, libc::AT_FDCWD, "/proc/self/fd/7");
    let place = |meta: std::fs::Metadata| {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    };
    assert_eq!(
        outcome
            .probe
            .map(|probe| place(probe.metadata().expect("a held file"))),
        Some(place(
            std::fs::metadata(fake.join("fd/7")).expect("the planted file")
        )),
        "the file the mounted link leads to"
    );
    let head = exec_head(outer, libc::AT_FDCWD, "/proc/self/fd/7", false, None);
    assert_eq!(
        head.map(|head| head.bytes),
        Ok(b"what the link leads to\n".to_vec()),
        "an exec's head is read from the same file"
    );
    assert_eq!(
        [
            refused(outer, "/proc/self/fd/7"),
            refused(outer, "/proc/self/fd/8")
        ],
        [libc::EPERM, libc::ENOENT],
        "and a refusal there tells what the link leads to from what it does not"
    );
    drop(cage);
}

/// An object behind the caller's entry is not served through a `/proc` the cage covered.
///
/// What the caller holds is on no mount of the cage's where it is a pipe or a socket, and is told
/// by the kernel's own link to it, never by the text of the path. With a tmpfs over the cage's
/// `/proc`, or over its entry's `fd` directory alone, `fd/<n>` is a link the cage planted, and one
/// leading to `/proc/self/fd/<n>` would take a walk made from here to this process's own descriptor
/// `n`. Here `n` is a pipe this test holds and the cage does not; the objects the caller does hold
/// are served by the test above.
#[test]
fn an_object_is_not_served_through_a_proc_the_cage_covered() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::fs::MetadataExt as _;
    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: `ends` is a live two-element array, which is what `pipe2` fills.
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe opens"
    );
    // SAFETY: both descriptors were just created by `pipe2` and are owned by nothing else.
    let (ours, _peer) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    let n = ours.as_raw_fd();
    let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
    let our_pipe = std::fs::metadata(format!("/proc/self/fd/{n}"))
        .map(id)
        .expect("this test's pipe");
    let planted = format!("ln -s /proc/self/fd/{n} /proc/1/fd/{n}\n");
    let covers = [
        format!(
            "mount -t tmpfs tmpfs /proc || exit 1\nmkdir -p /proc/1/fd\n\
             ln -s 1 /proc/self\n{planted}"
        ),
        format!("mount -t tmpfs tmpfs /proc/1/fd || exit 1\n{planted}"),
    ];
    for setup in &covers {
        let dir = TmpDir::new();
        let (cage, pid) = match cage_with_its_own_pids(dir.path(), setup) {
            Ok(cage) => cage,
            Err(why) => {
                skip_incapable!("skipping the covered /proc: {why}");
                return;
            }
        };
        assert!(
            std::fs::symlink_metadata(format!("/proc/{pid}/fd/{n}")).is_err(),
            "the premise: the cage does not hold descriptor {n}"
        );
        let lens = reaching_lens(dir.path());
        for name in [format!("/proc/self/fd/{n}"), format!("/proc/1/fd/{n}")] {
            let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, &name);
            let served = outcome
                .probe
                .as_ref()
                .and_then(|probe| probe.metadata().ok())
                .map(id);
            assert_ne!(
                served,
                Some(our_pipe),
                "`{name}` under {setup:?} served this test's own pipe"
            );
        }
        drop(cage);
    }
}

/// A path under the caller's entry that leaves procfs is walked like any other path.
///
/// An object on no mount of the cage's — a pipe, a socket, a namespace — is served when the caller
/// holds it already, reached through the kernel's own links under its entry: `fd/<n>`,
/// `ns/<name>`. `/proc/self/root/dev/fd/<n>` leads with the caller's entry too, but `/dev/fd` is
/// `/proc/self/fd`, an absolute link that a walk made from here would take to this process's own
/// root, and so to its own descriptor `n`, named outright or through a link the cage planted. The
/// descriptor is one this test holds and the cage does not, which is measured before the answers
/// and after them.
///
/// The controls are the objects the caller does hold, each checked to be the very object served
/// and not only an open that succeeded: its pipe under every spelling of its own entry, and its
/// namespaces. Among them is `/proc/self/root/dev/fd/<m>`, where the cage holds its pipe and this
/// test a pipe of its own: the cage is handed its own.
#[test]
fn a_path_under_the_callers_entry_that_leaves_procfs_is_walked_like_any_other() {
    need_host_programs!("/bin/bash");
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::fs::MetadataExt as _;
    let pipe = || {
        let mut ends = [0 as libc::c_int; 2];
        // SAFETY: `ends` is a live two-element array, which is what `pipe2` fills.
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe opens"
        );
        // SAFETY: both descriptors were just created by `pipe2` and are owned by nothing else.
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
    };
    let (ours, _peer) = pipe();
    let (also_ours, _also_peer) = pipe();
    let (n, m) = (ours.as_raw_fd(), also_ours.as_raw_fd());
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::os::unix::fs::symlink(format!("/proc/self/root/dev/fd/{n}"), canonical.join("x"))
        .expect("plant the link");
    // The cage holds its standard input at `m` too, which only a shell taking any number can
    // write; the readiness file is the one the fixture waits on.
    let ready = sh_word(&dir.path().join("ready"));
    let setup = format!("exec bash -c \"exec {m}<&0; echo up > {ready}; exec sleep 30\"");
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
    let of_cage = |name: &str| {
        std::fs::metadata(format!("/proc/{pid}/{name}"))
            .map(id)
            .ok()
    };
    let caller_lacks_n = || std::fs::symlink_metadata(format!("/proc/{pid}/fd/{n}")).is_err();
    assert!(
        caller_lacks_n(),
        "the premise: the cage does not hold descriptor {n}"
    );
    let its_pipe = of_cage("fd/0").expect("the cage's standard input");
    assert_eq!(
        of_cage(&format!("fd/{m}")),
        Some(its_pipe),
        "the premise: {m} is that pipe"
    );
    let lens = reaching_lens(dir.path());
    let planted = format!("{}/x", canonical.display());
    let outside = format!("/proc/self/root/dev/fd/{n}");
    let names = [
        outside.clone(),
        planted.clone(),
        "/proc/self/fd/0".to_string(),
        "/proc/self/fd//0".to_string(),
        "/proc/self/task/1/fd/0".to_string(),
        format!("/proc/self/fd/{m}"),
        format!("/proc/self/root/dev/fd/{m}"),
        "/proc/self/ns/net".to_string(),
        "/proc/self/ns/user".to_string(),
    ];
    let answers: Vec<_> = names
        .iter()
        .map(|name| {
            let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, name);
            let served = outcome
                .probe
                .as_ref()
                .and_then(|probe| probe.metadata().ok())
                .map(id);
            (
                name.as_str(),
                (outcome.refused, outcome.errno, outcome.report.is_some()),
                served,
            )
        })
        .collect();
    assert!(
        caller_lacks_n(),
        "the premise still holds after the answers"
    );
    let (net, user) = (of_cage("ns/net"), of_cage("ns/user"));
    drop(cage);
    let answer = |name: &str| {
        answers
            .iter()
            .find(|(n, ..)| *n == name)
            .map(|(_, a, s)| (*a, *s))
    };
    for name in [outside.as_str(), planted.as_str()] {
        assert_eq!(
            answer(name),
            Some(((false, Some(libc::ENOENT), false), None)),
            "`{name}` must not hand the cage this process's descriptor {n}: {answers:?}"
        );
    }
    let held = [
        ("/proc/self/fd/0", Some(its_pipe)),
        ("/proc/self/fd//0", Some(its_pipe)),
        ("/proc/self/task/1/fd/0", Some(its_pipe)),
        (&*format!("/proc/self/fd/{m}"), Some(its_pipe)),
        (&*format!("/proc/self/root/dev/fd/{m}"), Some(its_pipe)),
        ("/proc/self/ns/net", net),
        ("/proc/self/ns/user", user),
    ];
    for (name, object) in held {
        assert!(
            object.is_some(),
            "the premise: the cage holds what `{name}` names"
        );
        assert_eq!(
            answer(name),
            Some(((false, None, false), object)),
            "`{name}` is an object the caller holds, and that object is what is served: \
             {answers:?}"
        );
    }
}

/// A descriptor whose name is gone opens as the object it holds, never as the name its link shows.
///
/// The cage holds a file at 5 and removes its name, so the link at `fd/5` reads as
/// `<name> (deleted)`, and it plants a link under that name to its descriptor 6. Read as text, the
/// name would hand over 6. Each spelling is checked to be served the very object 5 holds; the
/// control is 6 named outright. A directory held at 7 whose name is gone reads the same way, and
/// `fd/7/../t` is the file beside it, never what a link planted under its name would climb to.
#[test]
fn a_descriptor_whose_name_is_gone_opens_as_the_object_it_holds() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let (s, t) = (canonical.join("s"), canonical.join("t"));
    let shown = canonical.join("s (deleted)");
    let (d, sub) = (canonical.join("d"), canonical.join("o/sub"));
    let setup = format!(
        "echo one > {s}\necho two > {t}\nexec 5< {s} 6< {t}\nrm {s}\n\
         ln -s /proc/self/fd/6 {shown}\nmkdir -p {d} {sub}\nexec 7< {d}\nrmdir {d}\n\
         ln -s {sub} {d_shown}\n\
         ln -s /proc/self/fd/5 {o_t}",
        s = sh_word(&s),
        t = sh_word(&t),
        shown = sh_word(&shown),
        d = sh_word(&d),
        sub = sh_word(&sub),
        d_shown = sh_word(&canonical.join("d (deleted)")),
        o_t = sh_word(&canonical.join("o/t")),
    );
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), &setup) {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
    let of_cage = |n: i32| {
        std::fs::metadata(format!("/proc/{pid}/fd/{n}"))
            .map(id)
            .ok()
    };
    let (five, six) = (of_cage(5), of_cage(6));
    let shows = std::fs::read_link(format!("/proc/{pid}/fd/5")).ok();
    let lens = reaching_lens(dir.path());
    let answer = |name: &str| {
        let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, name);
        let what = outcome
            .probe
            .as_ref()
            .and_then(|probe| probe.metadata().ok())
            .map(id);
        (outcome.refused, outcome.errno, what)
    };
    let held: Vec<_> = ["/proc/self/fd/5", "/proc/1/fd/5", "self/fd/5"]
        .into_iter()
        .map(|name| (name, answer(name)))
        .collect();
    let control = answer("/proc/self/fd/6");
    let climbed = answer("/proc/self/fd/7/../t");
    drop(cage);
    assert!(
        five.is_some() && six.is_some() && five != six,
        "the premise: the cage holds two files"
    );
    assert_eq!(
        shows,
        Some(shown),
        "the premise: 5 shows a name that is gone"
    );
    for (name, got) in held {
        assert_eq!(got, (false, None, five), "`{name}` is the object 5 holds");
    }
    assert_eq!(control, (false, None, six), "the control: 6 named outright");
    assert_eq!(
        climbed,
        (false, None, six),
        "`..` climbs from the directory 7 holds, whose name is gone, to the file beside it"
    );
}

/// A link into `/proc/self` opens the cage's own descriptor, never this process's.
///
/// `/dev/stdin` and `/dev/fd/<n>` are links to `/proc/self/fd`, which this process's walk follows
/// at its own root, to its own descriptor. Where that descriptor is a name the cage's root holds as
/// well — `/dev/null`, a file under a directory both sides see — looking the name up in the cage's
/// root would serve that file: `cat /dev/stdin` would read `/dev/null` while the cage's standard
/// input is a pipe. The descriptors `/dev/null` and a file are held by this test and not by the
/// cage, so the cage's answer for them is an absence, measured before and after.
///
/// The control is that file named outright, which the cage opens as itself.
#[test]
fn a_link_into_proc_self_opens_the_cages_own_descriptor_and_never_this_processs() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    let named = canonical.join("held");
    std::fs::write(&named, "this process's own\n").expect("write the held file");
    let (null, file) = (
        std::fs::File::open("/dev/null").expect("open /dev/null"),
        std::fs::File::open(&named).expect("open the held file"),
    );
    let (k1, k2) = (null.as_raw_fd(), file.as_raw_fd());
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), "") {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let id = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
    let lacks = |n: i32| std::fs::symlink_metadata(format!("/proc/{pid}/fd/{n}")).is_err();
    assert!(
        lacks(k1) && lacks(k2),
        "the premise: the cage holds neither {k1} nor {k2}"
    );
    let its_pipe = std::fs::metadata(format!("/proc/{pid}/fd/0")).map(id).ok();
    let lens = reaching_lens(dir.path());
    let answer = |name: &str| {
        let outcome = open_is_refused(&lens, pid, libc::AT_FDCWD, name);
        let what = outcome
            .probe
            .as_ref()
            .and_then(|probe| probe.metadata().ok())
            .map(id);
        (
            (outcome.refused, outcome.errno, outcome.report.is_some()),
            what,
        )
    };
    let own: Vec<_> = ["/dev/stdin", "/dev/fd/0", "/proc/self/root/dev/fd/0"]
        .into_iter()
        .map(|name| (name, answer(name)))
        .collect();
    let others: Vec<_> = [
        format!("/dev/fd/{k1}"),
        format!("/dev/fd/{k2}"),
        format!("/proc/self/root/dev/fd/{k2}"),
    ]
    .into_iter()
    .map(|name| {
        let got = answer(&name);
        (name, got)
    })
    .collect();
    let outright = answer(&named.display().to_string());
    assert!(
        lacks(k1) && lacks(k2),
        "the premise still holds after the answers"
    );
    drop(cage);
    assert!(
        its_pipe.is_some(),
        "the premise: the cage's standard input is there to compare"
    );
    for (name, got) in own {
        assert_eq!(
            got,
            ((false, None, false), its_pipe),
            "`{name}` is the cage's own pipe"
        );
    }
    for (name, got) in others {
        assert_eq!(
            got,
            ((false, Some(libc::ENOENT), false), None),
            "`{name}` names a descriptor the cage does not hold"
        );
    }
    let file = std::fs::metadata(&named).map(id).ok();
    assert_eq!(
        outright,
        ((false, None, false), file),
        "the control: the file named outright"
    );
}

/// The head of an exec target behind the caller's root is not read from this process either.
///
/// `/dev/fd` is a link into `/proc/self`, and the caller's root in front of it does not make that
/// `self` this process: `/proc/self/root/dev/fd/<n>` is the caller's own descriptor `n`. Here `n`
/// is a pipe this process holds and the cage does not, so the exec finds nothing. Read from here,
/// the pipe would give an empty head, which is no script, and the path's own verdict would let
/// through whatever the kernel runs.
///
/// The control is a pipe of the caller's own: it is read, and comes back as the empty head of a
/// file that is no script.
#[test]
fn an_exec_head_behind_the_callers_root_is_not_read_from_this_process() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: `ends` is a live two-element array, which is what `pipe2` fills.
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe opens"
    );
    // SAFETY: both descriptors were just created by `pipe2` and are owned by nothing else.
    let (ours, _peer) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    let n = ours.as_raw_fd();
    let dir = TmpDir::new();
    let canonical = std::fs::canonicalize(dir.path()).expect("canonical fixture root");
    std::os::unix::fs::symlink("b", canonical.join("a")).expect("plant the relative link");
    std::os::unix::fs::symlink(format!("/proc/self/fd/{n}"), canonical.join("b"))
        .expect("plant the link into the caller's entry");
    let (cage, pid) = match cage_with_its_own_pids(dir.path(), "") {
        Ok(cage) => cage,
        Err(why) => {
            skip_incapable!("skipping the cage walk: {why}");
            return;
        }
    };
    let caller_lacks_n = || std::fs::symlink_metadata(format!("/proc/{pid}/fd/{n}")).is_err();
    assert!(
        caller_lacks_n(),
        "the premise: the cage does not hold descriptor {n}"
    );
    // Spelled outright, and behind a relative link.
    let outside = format!("/proc/self/root/dev/fd/{n}");
    let behind = format!("/proc/self/root{}/a", canonical.display());
    let heads: Vec<_> = [outside.as_str(), behind.as_str()]
        .into_iter()
        .map(|name| (name, exec_head(pid, libc::AT_FDCWD, name, false, None)))
        .collect();
    let own = exec_head(pid, libc::AT_FDCWD, "/proc/self/task/1/fd/0", false, None);
    assert!(caller_lacks_n(), "the premise still holds after the reads");
    drop(cage);
    for (name, head) in heads {
        assert_eq!(
            head,
            Err(libc::ENOENT),
            "`{name}` is the caller's descriptor {n}, which it does not hold"
        );
    }
    assert_eq!(
        own,
        Ok(ExecHead {
            bytes: Vec::new(),
            interpreters: Vec::new(),
        }),
        "the cage's own pipe is read, as no script"
    );
}

/// A descriptor the caller really holds is a refusal of something real, not a `PATH` walk's miss.
///
/// `refusal_errno` chooses between two headings: `ENOENT` files the refusal as a name a `PATH`
/// walk passed through, neither announced nor read, and anything else files it as a refusal of
/// something that was there. `/proc/self/fd/<n>` -- the spelling that runs a `#!` line straight
/// out of a `memfd` -- decides that between them, because the kernel answers `self` with the
/// number of whoever performs the lookup, and the lookup is performed by the supervisor. Asked
/// without spelling the caller out, the probe reads the *supervisor's* descriptor table: whether
/// it happens to hold that number decides the heading, so the same refusal is recorded as `deny`
/// on one host and `absent` on the next.
///
/// The oracle is a number the caller holds and the supervisor does not. That precondition is
/// **measured, before and after**, rather than assumed of a number picked for looking unlikely:
/// this process opens and closes descriptors on other threads while the test runs, and a run that
/// lost the number to one of them is discarded rather than reported. A second arm asks about a
/// number the caller never opened, because an answer of `EPERM` to everything would satisfy the
/// first alone.
#[test]
fn a_descriptor_the_caller_holds_is_refused_as_something_that_is_there() {
    use std::os::unix::process::CommandExt;

    /// Whether this process holds that descriptor number.
    // SAFETY: `F_GETFD` reads a flag word for a descriptor number and touches no memory.
    fn held_here(n: libc::c_int) -> bool {
        let flags = unsafe { libc::fcntl(n, libc::F_GETFD) };
        flags >= 0
    }

    // Taken just under the descriptor limit, highest first. The kernel hands out the lowest free
    // number, so the lowest free numbers of a low range are the very ones the next open on another
    // thread takes once this process's table reaches it; the top of the table is the last it fills.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
    let top = match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => limit.rlim_cur.min(1 << 20) as libc::c_int,
        _ => 1024,
    };
    for _ in 0..8 {
        // Two numbers this process does not hold: one the child is made to hold, one nobody does.
        let mut free = (top.saturating_sub(64).max(3)..top)
            .rev()
            .filter(|n| !held_here(*n));
        let (Some(held), Some(never)) = (free.next(), free.next()) else {
            break;
        };

        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30").process_group(0);
        // SAFETY: the closure runs in the forked child before `execve`, where only
        // async-signal-safe calls are allowed. `open`, `dup2`, `fcntl` and `close` are; nothing is
        // allocated and no lock is taken. `dup2` clears close-on-exec on the new descriptor, so it
        // survives into `sleep`. When `open` itself returned `held`, the lowest number free in the
        // child, `dup2` onto the same number changes nothing, so the flag is cleared directly and
        // the descriptor is kept rather than closed.
        unsafe {
            cmd.pre_exec(move || {
                let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if fd == held {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    return Ok(());
                }
                if libc::dup2(fd, held) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(fd);
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(child) => Reaped(child),
            Err(e) => {
                skip_incapable!("skipping: could not start `sleep` to hold the descriptor: {e}");
                return;
            }
        };
        let pid = child.0.id();

        // Waited for through the child's own `/proc` entry rather than through the answer under
        // test: the descriptor is set up between fork and exec, so it appears a moment after
        // `spawn` returns, and a wait that stopped on the assertion's own verdict could not tell a
        // fix from a race.
        let link = std::path::PathBuf::from(format!("/proc/{pid}/fd/{held}"));
        for _ in 0..200 {
            if std::fs::read_link(&link).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let ready = std::fs::read_link(&link).is_ok();
        // Both answers are taken before the child is torn down, so a failing assertion cannot
        // leave a `sleep` behind.
        let answers = (
            refused(pid, &format!("/proc/self/fd/{held}")),
            refused(pid, &format!("/proc/self/fd/{never}")),
        );
        drop(child);

        // The precondition again: if either number was opened here while the child ran, this
        // measurement says nothing and another is taken.
        if held_here(held) || held_here(never) {
            continue;
        }
        assert!(ready, "the child never came up holding descriptor {held}");
        assert_eq!(
            answers.0,
            libc::EPERM,
            "a descriptor the caller holds is there, whatever the supervisor's own table holds"
        );
        assert_eq!(
            answers.1,
            libc::ENOENT,
            "and a number the caller never opened is still absent, or the answer above would be \
             one given to everything"
        );
        return;
    }
    panic!("no pair of descriptor numbers stayed closed in this process long enough to measure");
}

/// The line an open refused for its name earns is said once per supervisor, not once per
/// process: a session and its tasks run their supervisors side by side, and the first to meet such
/// an open must not leave the others silent.
#[test]
fn each_supervisor_says_once_that_it_refused_an_open_it_could_not_name() {
    let me = std::process::id();
    let name = b"p\xff\0";
    for parts in [DecidingParts::with_lens(), DecidingParts::with_lens()] {
        assert!(
            !parts
                .undecidable
                .unnameable_open_said
                .load(Ordering::Relaxed),
            "a supervisor starts with nothing said"
        );
        assert!(matches!(
            open_name(true, &parts.undecidable, me, name.as_ptr() as u64, None),
            OpenName::Unusable
        ));
        assert!(
            parts
                .undecidable
                .unnameable_open_said
                .load(Ordering::Relaxed),
            "this supervisor has said it"
        );
    }
}

#[test]
fn an_open_the_lens_cannot_name_is_counted_because_it_leaves_nothing_else_behind() {
    // Unlike an exec, an open the lens could not name leaves no trace at all: this lens records
    // the refusals it decided, never the decisions it could not take. The counter is the only
    // thing that remembers it happened, which is the whole reason it exists.
    let (pid, addr) = UNREADABLE;

    let armed = DecidingParts::with_lens();
    for _ in 0..2 {
        assert!(
            matches!(
                open_name(armed.lens.is_some(), &armed.undecidable, pid, addr, None),
                OpenName::Unreadable
            ),
            "an open whose path cannot be read has no name to decide against"
        );
    }
    assert_eq!(armed.undecidable.open.load(Ordering::Relaxed), 2);
    assert!(
        armed.ring.snapshot(None).events.is_empty(),
        "the open lens leaves no entry for a name it never read — hence the counter"
    );

    // And a cage that never asked for the lens is not told it lost something it never had.
    let bare = DecidingParts::new();
    assert!(matches!(
        open_name(bare.lens.is_some(), &bare.undecidable, pid, addr, None),
        OpenName::Unreadable
    ));
    assert_eq!(bare.undecidable.open.load(Ordering::Relaxed), 0);
}

#[test]
fn a_caller_whose_program_is_not_a_name_a_policy_can_hold_is_counted_rather_than_flattened() {
    need_host_programs!("/bin/sleep");
    // `/proc/<pid>/exe` is bytes and a policy's caller nodes are text. A lossy conversion bridges
    // the two by mapping every byte it cannot carry onto one replacement character, so callers
    // that are different programs would arrive under a single name and a rule written for one
    // would answer for the other. The fixture is a real process launched from a directory whose
    // name is not valid UTF-8: the read succeeds, and it is the conversion that cannot.
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    // Runs the payload and reports the caller chain the policy would decide against.
    fn chain_for(payload: &Path, parts: &DecidingParts, policy: &ProcPolicy) -> Vec<String> {
        let mut cmd = std::process::Command::new(payload);
        cmd.arg("30");
        // Freshly written, so it meets `ETXTBSY` the same way the shim does — see `spawn_shim`.
        let mut child = spawn_shim(&mut cmd);
        // Wait for the exec to land. Before it does, `/proc/<pid>/exe` still reports this test
        // binary — whose path is perfectly good UTF-8 — so the wait stops on the condition the
        // assertion rests on rather than on time having passed.
        let exe = format!("/proc/{}/exe", child.id());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::fs::read_link(&exe).ok().as_deref() != Some(payload) {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the payload never became `{}`", payload.display());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let chain = caller_chain(&parts.cx(policy), child.id());
        let _ = child.kill();
        let _ = child.wait();
        chain
    }

    let dir = TmpDir::new();
    let policy = ProcPolicy::confined(crate::proc_policy::CallerGraph::default());
    let mut payloads = Vec::new();
    for name in [b"plain".as_slice(), b"p\xff".as_slice()] {
        let sub = dir.path().join(OsStr::from_bytes(name));
        std::fs::create_dir_all(&sub).expect("the fixture directory");
        let payload = sub.join("sleep");
        // A payload that stays alive long enough to be read, and that the kernel reports back at
        // this path. Canonicalised because `/proc/<pid>/exe` is, and the fixture root may not be.
        std::fs::copy("/bin/sleep", &payload).expect("copy the payload");
        payloads.push(std::fs::canonicalize(&payload).expect("canonical payload"));
    }

    // The control arm first: with a path that IS a name, the chain carries it and nothing counts.
    // Without this the empty chain below would equally be explained by a harness that never ran.
    let plain = DecidingParts::new();
    let chain = chain_for(&payloads[0], &plain, &policy);
    assert_eq!(
        chain,
        vec![
            payloads[0]
                .to_str()
                .expect("a UTF-8 control path")
                .to_string()
        ],
        "the caller a policy can name is the one it decides against"
    );
    assert_eq!(plain.undecidable.caller.load(Ordering::Relaxed), 0);

    let odd = DecidingParts::new();
    let chain = chain_for(&payloads[1], &odd, &policy);
    assert!(
        chain.is_empty(),
        "a name that cannot be carried is not a name: {chain:?}"
    );
    assert_eq!(
        odd.undecidable.caller.load(Ordering::Relaxed),
        1,
        "and it joins the reads that did not work, rather than passing as a caller"
    );
}

#[test]
fn the_teardown_report_names_a_kind_that_happened_more_than_once_and_not_one_that_happened_once() {
    let counts = Undecidable::default();
    counts.exec.store(1, Ordering::Relaxed);
    assert!(
        counts.report("allowed").is_empty(),
        "the single occurrence already warned when it happened; repeating it teaches a reader \
         to skip the line that one day says 8412"
    );

    counts.exec.store(8412, Ordering::Relaxed);
    counts.caller.store(2, Ordering::Relaxed);
    let lines = counts.report("allowed");
    assert_eq!(
        lines.len(),
        2,
        "one line per kind that happened more than once: {lines:?}"
    );
    assert!(
        lines[0].contains("8412") && lines[0].contains("allowed"),
        "the count and what the default did with each: {}",
        lines[0]
    );
    assert!(lines[1].contains(" 2 "), "{}", lines[1]);
    assert!(
        counts
            .report("refused")
            .iter()
            .all(|l| !l.contains("allowed")),
        "the report says what THIS mode's default did, which is what its reader acts on"
    );
}

#[test]
fn a_parked_target_this_supervisor_cannot_read_reads_as_no_path_at_all() {
    // The branch guarded above is only worth guarding if production can reach it. It can: the
    // read opens another process's memory, which the host refuses for a target this supervisor is
    // not the ancestor of, and which fails for one already reaped. Both `/proc/<pid>/mem` readers
    // are held, since the flag word is read the same careful way the path is.
    //
    // What this cannot show is how OFTEN production reaches it. That depends on the host's
    // `ptrace_scope`, a machine-wide setting no test may raise on its way past.
    let (pid, addr) = UNREADABLE;
    assert_eq!(read_exec_path(pid, addr, None), ExecName::Unreadable);
    assert!(read_u64(pid, addr, None).is_none());
}

/// A file whose mode the scan cannot read past is answered with the errno the cage's own open would
/// have met, and nothing is said of it: a file `[fs] deny` masks is one, and a line per open would
/// call open what the mask closes.
///
/// The fixture is a regular file, inside the scanned root, that this process cannot open for
/// reading: the `O_PATH` probe still resolves it, and the re-open for the scan is what fails.
#[test]
fn a_file_the_scan_cannot_read_is_answered_as_the_cage_would_have_been() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!("running as root, which reads a 0000 file and never reaches the failure");
        return;
    }
    let dir = TmpDir::new();
    let unreadable = dir.path().join("unreadable.env");
    std::fs::write(&unreadable, b"API key: sk-ABC123DEF456GHI789\n").expect("write the fixture");
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
        .expect("make it unopenable for reading");

    let lens = OpenLens::new(
        ContentScan::new(
            crate::open_policy::OpenPolicy::compile(
                &[r"sk-[A-Za-z0-9]{12,}".to_string()],
                crate::open_policy::MAX_SCAN_DEFAULT,
            )
            .expect("the test pattern compiles")
            .expect("a non-empty list yields a policy"),
            std::fs::canonicalize(dir.path()).expect("canonical fixture root"),
        ),
        Arc::default(),
    );
    let outcome = open_is_refused(
        &lens,
        std::process::id(),
        libc::AT_FDCWD,
        unreadable.to_str().expect("utf-8 fixture path"),
    );

    assert_eq!(outcome.errno, Some(libc::EACCES));
    assert!(outcome.report.is_none() && outcome.probe.is_none());
}

/// A cage that takes its own right to read a file away and gives it back does not read what the scan
/// would have closed: the open the scan could not follow is answered, never run a second time.
#[test]
fn a_file_whose_mode_flips_under_the_scan_never_crosses_unread() {
    need_host_programs!("/bin/cat", "/bin/sh");
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!("running as root, which reads a 0000 file and never reaches the failure");
        return;
    }
    const SECRET: &str = "sk-ABC123DEF456GHI789";
    let dir = TmpDir::new();
    let secret = dir.join("secret.txt");
    std::fs::write(&secret, format!("API key: {SECRET}\n")).expect("write the secret fixture");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flipper = {
        let (stop, secret) = (Arc::clone(&stop), secret.clone());
        std::thread::spawn(move || {
            use std::os::unix::fs::PermissionsExt;
            while !stop.load(Ordering::Relaxed) {
                for mode in [0o000, 0o600] {
                    let _ =
                        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(mode));
                }
            }
        })
    };
    let script = format!(
        "i=0; while [ $i -lt 400 ]; do /bin/cat {} 2>/dev/null; i=$((i+1)); done; echo rounds=$i",
        sh_word(&secret)
    );
    let (code, out) = run_with_open_lens(
        &["/bin/sh", "-c", &script],
        &[r"sk-[A-Za-z0-9]{12,}"],
        &dir.join("."),
    );
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("the flipper thread");
    assert!(
        !out.contains(SECRET),
        "{} crossed",
        out.matches(SECRET).count()
    );
    assert_all_rounds_ran(code, &out, 400);
}

/// A learning run's record carries the deny rules a person gave the session that are in force as it
/// ends, as `sbx proc deny --session` gives them: one let go of or over is not among them, nor is an
/// allow rule. A launch that learns nothing has no record to carry them.
#[test]
fn a_learning_record_carries_the_session_deny_rules_in_force() {
    use crate::sandbox::proc_control::{inject_proc_rule, retract_proc_rule};
    let given = |learn: bool| {
        let data = TmpDir::new();
        let (enforce, _) = start(
            data.path(),
            Path::new("/nonexistent/shim"),
            ProcPolicy::no_rule(),
            None,
            Arc::new(crate::sandbox::notify_sink::Notifier::disabled()),
            learn,
            None,
        )
        .expect("the supervisor starts");
        let socket = enforce.control_socket.clone().expect("a control socket");
        for (verdict, rule, held) in [
            (Verdict::Deny, "curl", Held::Session),
            (
                Verdict::Deny,
                "/usr/bin/wget",
                Held::For(Duration::from_secs(3600)),
            ),
            (Verdict::Deny, "over", Held::For(Duration::ZERO)),
            (Verdict::Deny, "gone", Held::Session),
            (Verdict::Allow, "git", Held::Session),
        ] {
            inject_proc_rule(&socket, verdict, rule, held).expect("the rule is given");
        }
        retract_proc_rule(&socket, Verdict::Deny, "gone").expect("the rule is let go of");
        enforce.learned()
    };
    let record = given(true).expect("a learning run keeps a record");
    let rules: Vec<&str> = record
        .session_deny
        .iter()
        .map(|rule| rule.as_str())
        .collect();
    assert_eq!(rules, ["curl", "/usr/bin/wget"]);
    assert!(given(false).is_none());
}

#[test]
fn a_learning_run_keeps_a_session_deny_apart_from_what_the_config_refused() {
    // A refusal the config's own rules make is learned as a target (the synthesis reports it beside
    // its deny rule); one only a live `--session` deny makes is kept apart, so the synthesis never
    // proposes an allow that undoes it. Relative targets, so `learnable` needs no `/proc` probe.
    let policy = ProcPolicy::new(ProcMode::Enforce, &[], &["wget".to_string()]);
    let overlay = ProcOverlay::new();
    overlay.remember(Verdict::Deny, "curl", Held::Session);
    let learned = crate::sandbox::proclearn::Learned::default();
    let cx = Deciding {
        policy: &policy,
        overlay: &overlay,
        ring: &ExecRing::new(16),
        pending: &PendingExec::new(),
        notifier: &crate::sandbox::notify_sink::Notifier::disabled(),
        open: None,
        binfmt: &[],
        undecidable: &Undecidable::default(),
        learn: Some(&learned),
    };
    let pid = std::process::id();
    assert_eq!(decide_target(&cx, &[], pid, "./curl"), Verdict::Deny);
    assert_eq!(decide_target(&cx, &[], pid, "./wget"), Verdict::Deny);
    assert_eq!(decide_target(&cx, &[], pid, "./git"), Verdict::Allow);
    let record = learned.snapshot();
    assert_eq!(
        record.session_denied.iter().collect::<Vec<_>>(),
        vec!["./curl"]
    );
    assert_eq!(
        record.targets.iter().collect::<Vec<_>>(),
        vec!["./git", "./wget"]
    );
}

//! Test-only helpers shared across the module unit tests.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Held for the whole body of any test that pins an environment variable, and while a test changes
/// the current directory or compares with it, which is one slot of the process as well.
///
/// The environment is one slot shared by every thread of the test binary, and the tests run
/// in parallel: `setenv` may reallocate `environ` while another thread is inside `getenv`.
///
/// One lock for the whole binary — not one per module — is what makes that impossible, and
/// what makes the `unsafe` in [`EnvVar`] sound.
static ENV_LOCK: Mutex<()> = Mutex::new(());

std::thread_local! {
    /// How many [`EnvLock`]s this thread holds: what lets [`EnvVar`] check its caller holds one.
    static ENV_LOCKS_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`ENV_LOCK`] held by this thread, as [`env_lock`] hands it out.
pub(crate) struct EnvLock {
    _guard: MutexGuard<'static, ()>,
}

impl Drop for EnvLock {
    fn drop(&mut self) {
        ENV_LOCKS_HELD.with(|held| held.set(held.get() - 1));
    }
}

/// Take [`ENV_LOCK`]. A test that panicked while holding it poisons the mutex, but the
/// poison flag says nothing about the environment: [`EnvVar`] restores every variable on
/// the way out of that panic, so the next test takes the lock over a clean environment.
pub(crate) fn env_lock() -> EnvLock {
    let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    ENV_LOCKS_HELD.with(|held| held.set(held.get() + 1));
    EnvLock { _guard: guard }
}

/// Refuse to touch the environment from a thread that does not hold [`ENV_LOCK`]: the
/// `unsafe` in [`EnvVar`] is sound only under it, and a test that forgot it races every other.
fn assert_env_locked(key: &str) {
    assert!(
        ENV_LOCKS_HELD.with(std::cell::Cell::get) > 0,
        "`{key}` pinned without `env_lock()` held on this thread"
    );
}

/// One environment variable pinned for the length of a test and put back exactly as it was
/// on the way out — including when the way out is a panic. A variable left set would decide
/// what every later test in the binary reads, and a test that restores only on success
/// leaves it set precisely when something went wrong.
///
/// The caller holds [`env_lock`] for a scope that outlives the guard, on the thread that makes it;
/// one made without is refused.
pub(crate) struct EnvVar {
    key: &'static str,
    prior: Option<OsString>,
}

impl EnvVar {
    /// Pin `key` to `value` until the guard is dropped.
    ///
    /// A variable [`fixture_root`] is resolved from is refused: the test that makes the first
    /// fixture of the run holds no lock, and would resolve the root from the pinned value. So is a
    /// `PATH` that drops an entry of the run's own: a test that starts a program holds no lock
    /// either, and finds it on the pinned value.
    pub(crate) fn set(key: &'static str, value: impl AsRef<OsStr>) -> Self {
        assert_env_locked(key);
        assert!(
            !["SBX_TEST_TMPDIR", "XDG_CACHE_HOME", "HOME"].contains(&key),
            "`{key}` pinned to a value: the fixtures other tests make meanwhile would go there"
        );
        if key == "PATH" {
            let pinned: Vec<PathBuf> = std::env::split_paths(value.as_ref()).collect();
            let own = std::env::var_os("PATH").unwrap_or_default();
            assert!(
                std::env::split_paths(&own).all(|entry| pinned.contains(&entry)),
                "`PATH` pinned without an entry of the run's own: the programs other tests start \
                 meanwhile are looked up there"
            );
        }
        let guard = Self {
            key,
            prior: std::env::var_os(key),
        };
        // SAFETY: the caller holds `ENV_LOCK` for a scope that outlives this guard, so no
        // other thread of this binary reads or writes the environment meanwhile.
        unsafe { std::env::set_var(key, value) };
        guard
    }

    /// Pin `key` to *unset* until the guard is dropped — what a test asserting the absent
    /// case needs, since the variable may be set in the environment the run inherited. The root of
    /// the fixtures is resolved first, from that environment. `PATH` is refused, as a value that
    /// drops an entry of it is in [`Self::set`].
    pub(crate) fn unset(key: &'static str) -> Self {
        assert_env_locked(key);
        assert_ne!(
            key, "PATH",
            "`PATH` unset: the programs other tests start meanwhile are looked up there"
        );
        fixture_root();
        let guard = Self {
            key,
            prior: std::env::var_os(key),
        };
        // SAFETY: as in `set`.
        unsafe { std::env::remove_var(key) };
        guard
    }
}

impl Drop for EnvVar {
    fn drop(&mut self) {
        // SAFETY: as in `set` — the lock is held until after this guard is dropped.
        unsafe {
            match self.prior.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

// The fixtures' root, one definition shared with the integration suites.
include!("testroot.rs");

// A fixture path as a `file://` URL, one definition shared with the integration suites.
include!("testurl.rs");

// The environment a test hands to the host's git, one definition shared with the integration
// suites.
include!("testgit.rs");

// An executable a test writes for another program to start, one definition shared with the
// integration suites.
include!("testexec.rs");

/// Whether `path` lies under the root of the fixtures, and so is a test's own rather than one of
/// whoever runs the suite.
pub(crate) fn is_a_fixtures(path: &Path) -> bool {
    path.starts_with(fixture_root())
}

/// A unique temp directory that removes itself on drop, so tests leave nothing
/// behind (cleanup runs on panic-unwind too, not just on success).
pub(crate) struct TmpDir(PathBuf);

impl TmpDir {
    /// A directory no other fixture has, created empty.
    ///
    /// Created exclusively, since the name alone does not make it unique: a run that ended
    /// without its cleanup leaves its directories behind, and a later run handed the same pid
    /// would otherwise adopt one with whatever it still holds. A directory found under this
    /// run's own name is such a leftover — every live one of this name is this run's — and is
    /// removed before the fixture is made afresh.
    pub(crate) fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = fixture_root();
        std::fs::create_dir_all(&root)
            .unwrap_or_else(|e| panic!("the fixtures' root {}: {e}", root.display()));
        let d = root.join(format!("sbx-test-{}-{n}", std::process::id()));
        create_afresh(&d);
        TmpDir(d)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// `name` inside the fixture. A name that is absolute, or climbs out with `..`, would land
    /// outside it, where nothing removes what the test writes, so it is refused.
    pub(crate) fn join(&self, name: &str) -> PathBuf {
        assert!(
            Path::new(name)
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
            "`{name}` is not a path inside the fixture"
        );
        self.0.join(name)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        force_remove(&self.0);
    }
}

/// Run `attempt` until it stops failing with `ETXTBSY`, then hand back what it produced.
///
/// Writing an executable and then running it is racy in a multi-threaded process, and a test binary
/// is one: while the write descriptor is open, whatever another thread forks in that instant
/// inherits it, and the kernel refuses to exec a file some process holds open for writing. The
/// descriptor is close-on-exec, so the window shuts by itself the moment that other child execs,
/// which is why waiting is the whole fix. Nothing a session does has this shape, so the retry
/// belongs to the tests rather than to what they exercise.
///
/// The `sops` tests in [`crate::sandbox::egress`] and the store clone's in `plugins::stores` wait
/// the same race out on their own, because the call they retry returns the spawn failure as a
/// message rather than an `io::Error` of its own. Those are not routed through here.
fn past_etxtbsy<T>(what: &str, attempt: impl FnMut() -> std::io::Result<T>) -> T {
    result_past_etxtbsy(what, attempt).unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// Run `attempt` until it stops failing with `ETXTBSY`, and hand back what it then returned, a
/// failure included: for a test whose subject is how a program's failure is reported.
pub(crate) fn result_past_etxtbsy<T>(
    what: &str,
    mut attempt: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    for _ in 0..100 {
        match attempt() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other,
        }
    }
    panic!("{what}: the file stayed held open for writing by another thread");
}

/// Raise this process's soft limit on open descriptors as far as the hard one allows, up to what the
/// tests that walk a deep tree hold open together, one descriptor a level. A login shell leaves the
/// soft limit at 1024, under which such a walk ends on `EMFILE`.
pub(crate) fn hold_a_descriptor_a_level() {
    const WANTED: libc::rlim_t = 16_384;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the one `rlimit` it is handed.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
    let raised = limit.rlim_max.min(WANTED);
    if raised > limit.rlim_cur {
        limit.rlim_cur = raised;
        // SAFETY: `setrlimit` reads the one `rlimit` it is handed.
        let set = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    }
}

/// Write `body` as an executable `/bin/sh` script at `path`, a stand-in for a program sbx runs,
/// through [`write_executable`]. A test that can retry its start still does so, past the `ETXTBSY`
/// [`past_etxtbsy`] describes: a filesystem that grants no lease gives that wait nothing to ask.
pub(crate) fn write_script(path: &Path, body: &str) {
    write_executable(path, &format!("#!/bin/sh\n{body}\n"));
}

/// A command that runs `argv`, a script a cage would run, on the host, in `dir` and with `dir` as
/// its home. The scripts that wrap a launch read and write the mise pool and the mise config of
/// their home, which must not be that of whoever runs the suite. `MISE_DATA_DIR` is left out, so
/// the pool is the one below `dir` unless the caller sets another, and so are the variables that
/// name a shell's startup files wherever its home is ([`STARTUP_FILES`]).
pub(crate) fn in_own_home(argv: &[OsString], dir: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(dir)
        .env("HOME", dir)
        .env_remove("MISE_DATA_DIR");
    for name in STARTUP_FILES {
        command.env_remove(name);
    }
    command
}

/// The variables that name a shell's startup files: bash's and the POSIX one's, and the directory
/// zsh reads its own from, and writes its completion dump to.
const STARTUP_FILES: [&str; 3] = ["BASH_ENV", "ENV", "ZDOTDIR"];

/// A script run in a home of its own is handed no variable that leads out of it: whoever runs the
/// suite may export one, and their startup files would run in the test.
#[test]
fn a_script_in_its_own_home_is_led_to_no_startup_file_of_the_hosts() {
    let command = in_own_home(&["sh".into()], Path::new("/own"));
    let unset = |name: &str| {
        command
            .get_envs()
            .any(|given| given == (OsStr::new(name), None))
    };
    for name in ["MISE_DATA_DIR", "BASH_ENV", "ENV", "ZDOTDIR"] {
        assert!(unset(name), "{name}");
    }
}

/// The names whose value a preamble changes for the command it `exec`s: every word of its script is
/// exported to it beforehand, and the command, `env`, prints what reached it. `argv` is the
/// preamble's without a command, `given` the variables its script reads. The names sbx keeps for
/// itself (`sbx_…`) are left out, as is `_`, which bash sets for every command it runs.
///
/// The environment also names a startup file, exports a function in the place of `exec` and asks for
/// a trace whose prompt runs a command, as a configuration's may: none of the three runs in the
/// preamble, all reach the command, and its `SHELLOPTS` carries no option of the preamble's shell.
pub(crate) fn names_a_preamble_changes(
    argv: &[std::ffi::OsString],
    dir: &Path,
    given: &[(&str, &str)],
) -> Vec<String> {
    let at = argv.iter().position(|a| a == "-c" || a == "-pc");
    let at = at.expect("a script") + 1;
    let script = argv[at].to_str().expect("a UTF-8 script");
    let label = argv[at + 1].to_str().expect("a UTF-8 label");
    let startup = dir.join("startup-file");
    std::fs::write(&startup, "echo \"startup file read by $0\" >&2\n").expect("write it");
    let startup = startup.to_str().expect("a UTF-8 path");
    let function = "() { builtin echo \"function run by $0\" >&2; builtin exec \"$@\"; }";
    let mut env: std::collections::BTreeMap<&str, &str> = script
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        .filter(|w| !w.starts_with("sbx_") && !matches!(*w, "_" | "PATH"))
        .map(|w| (w, "7"))
        .collect();
    env.extend(given.iter().copied());
    env.extend([
        ("BASH_ENV", startup),
        ("BASH_FUNC_exec%%", function),
        ("PS4", "$(echo \"prompt run by $0\" >&2)"),
    ]);
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .args(["env", "-0"])
        .current_dir(dir)
        .envs(&env)
        .env("SHELLOPTS", "braceexpand:xtrace")
        .output()
        .expect("run the preamble");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the preamble failed: {said}");
    for ran in ["startup file read by", "function run by", "prompt run by"] {
        assert!(!said.contains(&format!("{ran} {label}")), "{said}");
    }
    let reached = String::from_utf8_lossy(&out.stdout);
    // What the preamble's own programs print comes ahead of the first name, on lines of its own.
    let reached: std::collections::BTreeMap<&str, &str> = reached
        .split('\0')
        .filter_map(|entry| entry.split_once('='))
        .map(|(name, value)| (name.rsplit('\n').next().unwrap_or(name), value))
        .collect();
    let options = reached.get("SHELLOPTS").expect("handed on");
    assert!(!options.contains("privileged"), "{options}");
    env.into_iter()
        .filter(|(name, value)| reached.get(name) != Some(value))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// `path` as one word of a `/bin/sh` script, whatever the fixture root it sits under is called.
///
/// A byte that is not UTF-8 cannot sit in the Rust string the script is, so it is spliced in by a
/// `printf` octal escape inside double quotes, which keeps the word whole.
pub(crate) fn sh_word(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    let mut word = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        if !chunk.valid().is_empty() {
            word.push_str(&crate::sandbox::shell_quote(chunk.valid()));
        }
        for byte in chunk.invalid() {
            word.push_str(&format!("\"$(printf '\\{byte:03o}')\""));
        }
    }
    if word.is_empty() {
        word.push_str("''");
    }
    word
}

/// How long a descriptor a test closed may still be held by a neighbouring test's forked child.
///
/// The test binary runs its cases as threads of one process, and a fork copies every descriptor the
/// process holds, close-on-exec or not, into a child that keeps them until it calls `exec` or
/// exits. Every test that forks in that process execs or exits at once; those whose child lingers,
/// `pty`'s, run alone, in a process of their own.
pub(crate) const FORK_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// Ask `settled` until it answers yes or [`FORK_WINDOW`] has passed: for a test that closed a
/// descriptor and asks whether every copy of it is gone. A copy a neighbour's fork holds goes
/// within the window; one the code under test left open is still there when it ends, and the
/// test's own assertion, made after this returns, fails on it.
pub(crate) fn once_forks_let_go(mut settled: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + FORK_WINDOW;
    while !settled() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Leave at `path` the socket of a server that is gone: the name stays, and a connect to it is
/// refused.
pub(crate) fn leave_stale_socket(path: &Path) {
    match std::os::unix::net::UnixListener::bind(path) {
        Ok(listener) => drop(listener),
        Err(e) => panic!("cannot bind {}: {e}", path.display()),
    }
    once_refused(path);
}

/// Bind at `path` a listener that stopped accepting, its queue full: a connect to it waits until the
/// caller gives up. The queue is full for as long as the pair is held.
pub(crate) fn stopped_accepting(
    path: &Path,
) -> (
    std::os::unix::net::UnixListener,
    std::os::unix::net::UnixStream,
) {
    use std::os::fd::AsRawFd;
    let listener = std::os::unix::net::UnixListener::bind(path).expect("bind");
    // SAFETY: listen(2) on a listening socket this owns; it only lowers the backlog, and one of
    // zero holds one connection.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let queued = std::os::unix::net::UnixStream::connect(path).expect("the first fits the backlog");
    (listener, queued)
}

/// What `make` built, and what `hold` holds on each of `ips`, at the port `make` returns with it.
///
/// `make` is run again while that port is taken on one of `ips`. The kernel chooses a port for one
/// address, and a test running beside this one can hold the same number on another, the source port
/// of a connection to it included: a test that counts on what answers at an address, or on nothing
/// answering there, holds it. Every address is held before any is used, so an attempt that fails
/// keeps none of them.
pub(crate) fn beside<T, H>(
    ips: &[[u8; 4]],
    mut make: impl FnMut() -> (T, u16),
    hold: impl Fn([u8; 4], u16) -> std::io::Result<H>,
) -> (T, Vec<H>) {
    loop {
        let (built, port) = make();
        match ips.iter().map(|ip| hold(*ip, port)).collect() {
            Ok(held) => return (built, held),
            Err(e) if std::io::Error::kind(&e) == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("holding port {port} on {ips:?}: {e}"),
        }
    }
}

/// A listener on `ip:port`, any free port for zero, whose queue is full: a connection to it is
/// never answered, since the kernel drops the handshake a listener has no room for, and a dial
/// waits out its bound. The queue is full for as long as the pair is held.
pub(crate) fn unanswering_at(
    ip: [u8; 4],
    port: u16,
) -> std::io::Result<(std::net::TcpListener, std::net::TcpStream)> {
    use std::os::fd::AsRawFd;
    let listener = std::net::TcpListener::bind((std::net::IpAddr::from(ip), port))?;
    // SAFETY: listen(2) on a listening socket this owns; it only lowers the backlog, and one of
    // zero holds one connection.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let addr = listener.local_addr().expect("its address");
    let queued = std::net::TcpStream::connect(addr).expect("the first fits the backlog");
    Ok((listener, queued))
}

/// A port of the loopback where a connection is refused, and the socket that holds it
/// ([`refusing_at`]).
pub(crate) fn refusing_port() -> (std::net::TcpListener, u16) {
    let held = refusing_at([127, 0, 0, 1], 0).expect("a free port");
    let port = held.local_addr().expect("its address").port();
    (held, port)
}

/// The socket that has a connection to `ip:port`, any free port for zero, refused: bound and never
/// listening, it keeps every other socket from being given the port for as long as it lives. The
/// type is there for its `local_addr`, which reads the address of any stream socket.
pub(crate) fn refusing_at(ip: [u8; 4], port: u16) -> std::io::Result<std::net::TcpListener> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket creation; the descriptor is owned at once.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: `fd` was just returned by `socket` and is owned by nothing else.
    let socket = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: `addr` is a valid `sockaddr_in` of the length given, and `socket` holds `fd` open.
    let bound = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    match bound {
        0 => Ok(socket),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Wait for a connect to the closed listener at `path` to be refused: a copy a neighbour's fork
/// holds ([`FORK_WINDOW`]) takes one for as long as it lives.
fn once_refused(path: &Path) {
    once_forks_let_go(|| std::os::unix::net::UnixStream::connect(path).is_err());
}

/// A program's standard error that tries each thing a relayed diagnostic can do to the line it is
/// shown on: break it, return over it, drive the terminal with an escape and a title-setting
/// sequence, and reorder it with a right-to-left override.
pub(crate) const HOSTILE_STDERR: &[u8] =
    b"error:\n\t\xe2\x80\xa6 while fetching \x1b[2J\x1b]0;x\x07 it\r\n\n\
      error: \xe2\x80\xaegnp.x the cause\n";

/// [`HOSTILE_STDERR`] as [`crate::sandbox::resolver::one_line`] shows it: one line, and whole.
pub(crate) const HOSTILE_STDERR_SHOWN: &str =
    "error: \u{2026} while fetching [2J ]0;x it error: gnp.x the cause";

/// The body of a stand-in that writes `stderr` and exits 1. Every byte goes through `printf` as an
/// octal escape, and nothing but shell builtins runs, so no quoting and no narrowed `PATH` can
/// change what it writes.
pub(crate) fn failing_with(stderr: &[u8]) -> String {
    let octal: String = stderr.iter().map(|b| format!("\\{b:03o}")).collect();
    format!("printf '{octal}' >&2\nexit 1")
}

/// What nix writes when the network fails a fetch it had made before: retry warnings, then the one
/// that says its cache answered, as nix 2.34.9 writes them. It exits 0 on the cached answer.
pub(crate) const CACHED_ANSWER_STDERR: &str = "warning: unable to download \
     'https://api.github.com/repos/o/r/commits/HEAD': Could not connect to server (7) Failed to \
     connect to api.github.com port 443 after 0 ms: Could not connect to server; retrying in 256 \
     ms (attempt 1/5)\nwarning: unable to download \
     'https://api.github.com/repos/o/r/commits/HEAD': Could not connect to server (7) Failed to \
     connect to api.github.com port 443 after 0 ms: Could not connect to server; using cached \
     version\n";

/// The last line of [`CACHED_ANSWER_STDERR`], as [`crate::store::cached_answer`] reads it.
pub(crate) const CACHED_ANSWER_SHOWN: &str = "warning: unable to download \
     'https://api.github.com/repos/o/r/commits/HEAD': Could not connect to server (7) Failed to \
     connect to api.github.com port 443 after 0 ms: Could not connect to server; using cached \
     version";

/// A retry warning alone: nix tried again, and the fetch went through.
pub(crate) const RETRIED_STDERR: &str = "warning: unable to download \
     'https://api.github.com/repos/o/r/commits/HEAD': Could not connect to server (7); retrying in \
     256 ms (attempt 1/5)\n";

/// The body of a stand-in that records its arguments, one per line, in `argv` beside it, writes
/// `stdout` and `stderr`, and exits 0.
pub(crate) fn answering(stdout: &str, stderr: &str) -> String {
    format!(
        "printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"\n\
         printf '%s' {}\n\
         printf '%s' {} >&2",
        crate::sandbox::shell_quote(stdout),
        crate::sandbox::shell_quote(stderr)
    )
}

/// The body of a stand-in that runs the real `nix` with its cache under `cache`. nix keeps its
/// fetcher cache, and a clone of each git remote it fetched, under `$XDG_CACHE_HOME/nix`, so a test
/// that drives that cache leaves nothing in the cache of whoever runs the suite. The variable is
/// set on nix alone: the rest of the test process reads the environment it inherited.
pub(crate) fn caching_under(nix: &Path, cache: &Path) -> String {
    format!(
        "XDG_CACHE_HOME={} exec {} \"$@\"",
        crate::sandbox::shell_quote(&cache.to_string_lossy()),
        crate::sandbox::shell_quote(&nix.to_string_lossy())
    )
}

/// Spawn `cmd`, waiting out the `ETXTBSY` [`past_etxtbsy`] describes.
pub(crate) fn spawn_past_etxtbsy(cmd: &mut std::process::Command) -> std::process::Child {
    past_etxtbsy("spawn", || cmd.spawn())
}

/// A shell with `args` after its script, which it does not look at: it runs until its input is closed.
/// It has said that it runs, since the command line of a program that is being started reads as empty.
pub(crate) fn waiting_with(args: &[&str]) -> std::process::Child {
    use std::io::Read as _;
    let mut child = std::process::Command::new("sh")
        .args(["-c", "echo; read line", "sh"])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("sh starts");
    let said = child.stdout.as_mut().expect("its output is piped");
    said.read_exact(&mut [0]).expect("it says that it runs");
    child
}

/// Run `cmd` to completion and collect its output, waiting out the same `ETXTBSY`.
pub(crate) fn output_past_etxtbsy(cmd: &mut std::process::Command) -> std::process::Output {
    past_etxtbsy("run", || cmd.output())
}

/// An ELF file of this machine that is its header, one program header per segment given as its type
/// and its bytes, then those bytes. In the 64-bit layout where `wide`, in the 32-bit one otherwise.
///
/// Nothing in it can be run: what the kernel makes of the headers is all a test asks of it. The
/// table starts right after the file header, at 64 or 52, and each entry is 56 or 32 bytes.
pub(crate) fn elf_file(wide: bool, segments: &[(u32, &[u8])]) -> Vec<u8> {
    let (header, entry) = if wide { (64, 56) } else { (52, 32) };
    let word = |n: usize| match wide {
        true => (n as u64).to_ne_bytes().to_vec(),
        false => (n as u32).to_ne_bytes().to_vec(),
    };
    let half = |n: usize| (n as u16).to_ne_bytes();
    let machine = match (cfg!(target_arch = "aarch64"), wide) {
        (false, true) => 62,
        (false, false) => 3,
        (true, true) => 183,
        (true, false) => 40,
    };
    let mut file = b"\x7fELF".to_vec();
    file.extend([if wide { 2 } else { 1 }, 1, 1, 0]);
    file.resize(16, 0);
    // A shared object (`ET_DYN`), its machine, the version, no entry point, then the table's place.
    file.extend([half(3), half(machine)].concat());
    file.extend(1u32.to_ne_bytes());
    file.extend([word(0), word(header), word(0)].concat());
    file.extend(0u32.to_ne_bytes());
    file.extend([header, entry, segments.len(), 0, 0, 0].map(half).concat());
    let mut at = header + entry * segments.len();
    for (kind, bytes) in segments {
        let mut segment = kind.to_ne_bytes().to_vec();
        // The 64-bit layout keeps the flags beside the type, the 32-bit one after the sizes.
        if wide {
            segment.extend(4u32.to_ne_bytes());
        }
        segment.extend([at, at, at, bytes.len(), bytes.len()].map(word).concat());
        segment.resize(entry, 0);
        file.extend(segment);
        at += bytes.len();
    }
    segments.iter().for_each(|(_, bytes)| file.extend(*bytes));
    file
}

/// A process a test started, killed and reaped when this is dropped, with what it started below it:
/// a failed assertion would otherwise leave them running after the tests.
pub(crate) struct Spawned(pub(crate) std::process::Child);

impl std::ops::Deref for Spawned {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Spawned {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        // One that was waited for has given its pid back, which may be another process's by now.
        if !matches!(self.0.try_wait(), Ok(None)) {
            return;
        }
        let below = crate::session::descendants(self.0.id());
        let _ = self.0.kill();
        let _ = self.0.wait();
        for (pid, start_ticks) in below {
            crate::session::signal_if_match(pid, start_ticks, libc::SIGKILL);
        }
    }
}

/// Wait for `pid`, a child the test forked, and return its wait status: a wait a signal
/// interrupted is retried, and any other failure fails the test.
///
/// A test that read the status a bare `waitpid` left read its initial value when the wait failed:
/// `0`, which is a child that exited normally with code 0, so a test asserting success passed
/// whatever its child did.
pub(crate) fn reap(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    loop {
        // SAFETY: `status` is a live local for the kernel to fill.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
            return status;
        }
        let e = std::io::Error::last_os_error();
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::Interrupted,
            "waitpid({pid}) failed: {e}"
        );
    }
}

/// The names the next `count` stagings of `path` would take
/// ([`crate::sandbox::atomicfile::temp_sibling`]), spelled here rather than asked of the code that
/// builds them. A span of them, because the sequence number is the process's, shared with whatever
/// else stages a file while a test runs. The name of `path` is one a temp carries whole.
pub(crate) fn next_temp_names(path: &Path, count: u64) -> impl Iterator<Item = PathBuf> {
    let dir = path
        .parent()
        .expect("a path with a directory")
        .to_path_buf();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a UTF-8 file name")
        .to_string();
    assert!(name.len() <= 200, "a name a temp cuts: {name}");
    let next = crate::sandbox::atomicfile::unique() + 1;
    (next..next + count).map(move |n| dir.join(format!(".{name}.tmp.{}.{n}", std::process::id())))
}

/// Create a FIFO at `path`, with no writer: a reader that opens it without `O_NONBLOCK` waits for
/// one for good.
pub(crate) fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("a path without NUL");
    // SAFETY: `mkfifo` only creates a FIFO at the given NUL-terminated path.
    assert_eq!(
        unsafe { libc::mkfifo(name.as_ptr(), 0o600) },
        0,
        "mkfifo {}",
        path.display()
    );
}

/// `during`, run while a thread renames a file in `dir` back and forth as fast as it can: what
/// makes a resolution confined beneath a root answer `EAGAIN` at a `..` (`openat2(2)`). The file
/// is `dir`'s `renamed`, written here, and nothing else in `dir` depends on it.
pub(crate) fn while_renaming_in<T>(dir: &Path, during: impl FnOnce() -> T) -> T {
    let (from, to) = (dir.join("renamed"), dir.join("renamed-aside"));
    std::fs::write(&from, "r\n").expect("write the renamed file");
    let turn = move || {
        std::fs::rename(&from, &to).expect("rename one way");
        std::fs::rename(&to, &from).expect("rename back");
    };
    while_repeating(turn, during)
}

/// `during`, run while a thread exchanges what `a` and `b` name as fast as it can, as a cage does
/// to have a walk of the host leave the tree it is in. It starts once they have been exchanged, so
/// that no run of it races nothing; either may be gone afterwards, and the thread then tries on.
pub(crate) fn while_exchanging<T>(a: &Path, b: &Path, during: impl FnOnce() -> T) -> T {
    let (a, b) = (a.to_path_buf(), b.to_path_buf());
    let (told, first) = std::sync::mpsc::channel();
    let mut told = Some(told);
    let turn = move || {
        let done = crate::sandbox::atomicfile::exchange(&a, &b);
        if let Some(told) = told.take() {
            let _ = told.send(done);
        }
    };
    while_repeating(turn, || {
        let done = first.recv().expect("the first exchange is told");
        done.expect("the fixture's filesystem exchanges two names");
        during()
    })
}

/// `during`, run while a thread takes `turn` after `turn`. The thread is stopped when `during`
/// returns or panics, and a panic of a turn is the test's own.
fn while_repeating<T>(mut turn: impl FnMut() + Send + 'static, during: impl FnOnce() -> T) -> T {
    use std::sync::atomic::AtomicBool;
    /// Stops the thread when dropped, so a panic in `during` does not leave it running.
    struct Stop(std::sync::Arc<AtomicBool>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let stop = Stop(std::sync::Arc::new(AtomicBool::new(false)));
    let repeating = {
        let stop = stop.0.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                turn();
            }
        })
    };
    let out = during();
    drop(stop);
    joined(repeating);
    out
}

/// Run `f` on a thread of its own and hand back what it returned, failing the test when that takes
/// longer than `limit`. A read that blocks then shows as a red test naming `what`, not as a run
/// that never ends; the blocked thread is left behind and goes with the test process. A panic of
/// `f` is the test's own, so that what it checks is what the test fails on.
pub(crate) fn returns_within<T: Send + 'static>(
    limit: std::time::Duration,
    what: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    use std::sync::mpsc::RecvTimeoutError;
    let (tx, rx) = std::sync::mpsc::channel();
    let ran = std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(limit) {
        Ok(gave) => gave,
        Err(RecvTimeoutError::Timeout) => panic!("{what} did not return within {limit:?}"),
        // Nothing but a panic lets go of the channel with nothing sent on it.
        Err(RecvTimeoutError::Disconnected) => match ran.join() {
            Ok(()) => unreachable!("{what} gave nothing back"),
            Err(panicked) => std::panic::resume_unwind(panicked),
        },
    }
}

/// A call that panics under [`returns_within`] is not one that took too long.
#[test]
#[should_panic(expected = "the reason it has")]
fn a_bounded_call_that_panics_fails_the_test_for_its_own_reason() {
    let limit = std::time::Duration::from_secs(20);
    returns_within::<()>(limit, "the call", || panic!("the reason it has"));
}

/// What the thread of a stand-in gave back, failing the test when it still waits long after it was
/// asked for: a connection the code under test never made would hold the whole run.
pub(crate) fn joined<T: Send + 'static>(stand_in: std::thread::JoinHandle<T>) -> T {
    let limit = std::time::Duration::from_secs(20);
    match returns_within(limit, "the stand-in", || stand_in.join()) {
        Ok(gave) => gave,
        Err(panicked) => std::panic::resume_unwind(panicked),
    }
}

/// What `work` gives back, and the processor time this thread spent on it: what a bound on a cost
/// is held to, since the tests beside it take none of that.
pub(crate) fn time_of_this_thread<T>(work: impl FnOnce() -> T) -> (T, std::time::Duration) {
    let before = crate::open_policy::processor_time();
    let out = work();
    (out, crate::open_policy::processor_time() - before)
}

/// A project config whose `apps` apps each hold about a mebibyte of network rules, written once: two
/// hundred of them are more than sbx reads of one project.
pub(crate) fn config_of_long_app_policies(apps: usize) -> String {
    let deny = (0..100).map(|n| format!("\"h{n}.test/{}\"", "p".repeat(9_000)));
    let deny = deny.collect::<Vec<_>>().join(", ");
    let app = |n: usize| format!("[app.a{n}]\ncmd = [\"true\"]\n");
    let apps: String = (0..apps).map(app).collect();
    format!("[apps.network]\ndeny = [{deny}]\n{apps}")
}

/// A pid no process holds: a child that has been waited for.
pub(crate) fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    pid
}

/// Run `verb` while `held` holds a lock file with `flock`, and answer whether it waited for that
/// lock, which is let go either way so that it ends. The kernel is asked, `/proc/locks` naming each
/// lock a caller is blocked on: a span the verb is expected to outlast would be one a loaded machine
/// outlasts on its own.
pub(crate) fn waits_for_the_lock(held: std::fs::File, verb: impl FnOnce() + Send) -> bool {
    waits_for_the_lock_while(held, || (), verb)
}

/// [`waits_for_the_lock`], doing `meanwhile` once the verb waits and before the lock is let go: what
/// the verb settled before it asked for the lock is then no longer so. Nothing is done when it did
/// not wait.
pub(crate) fn waits_for_the_lock_while(
    held: std::fs::File,
    meanwhile: impl FnOnce(),
    verb: impl FnOnce() + Send,
) -> bool {
    let lock = held.metadata().expect("the lock file");
    waits_while_held(&lock, held, meanwhile, verb)
}

/// [`waits_for_the_lock_while`] on the lock file at `lock`, which `held`, whatever guard its taker
/// answers with, keeps until it is dropped.
pub(crate) fn waits_for_the_lock_at(
    lock: &Path,
    held: impl Sized,
    meanwhile: impl FnOnce(),
    verb: impl FnOnce() + Send,
) -> bool {
    let lock = std::fs::metadata(lock).expect("the lock file");
    waits_while_held(&lock, held, meanwhile, verb)
}

/// Whether `verb` waits at the lock of `lock`, which `held` holds, and ends once `meanwhile` has
/// run and it is let go: what the two above ask.
fn waits_while_held(
    lock: &std::fs::Metadata,
    held: impl Sized,
    meanwhile: impl FnOnce(),
    verb: impl FnOnce() + Send,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let inode = format!(":{} ", lock.ino());
    let blocked_on_it = || {
        std::fs::read_to_string("/proc/locks")
            .expect("the kernel's locks")
            .lines()
            .any(|line| line.contains("-> FLOCK") && line.contains(&inode))
    };
    std::thread::scope(|threads| {
        let running = threads.spawn(verb);
        let waited = loop {
            if running.is_finished() {
                break false;
            }
            if blocked_on_it() {
                break true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        if waited {
            meanwhile();
        }
        drop(held);
        waited
    })
}

/// Best-effort TCP reach of the binary cache every base package comes from.
pub(crate) fn cache_reachable() -> bool {
    use std::net::ToSocketAddrs;
    let Ok(mut addrs) = ("cache.nixos.org", 443).to_socket_addrs() else {
        return false;
    };
    addrs.any(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)).is_ok()
    })
}

/// What `provision`, a nix build a test needs, returned, or `None` once the skip is recorded under
/// `what` because the binary cache is out of reach. Any other failure fails the test.
///
/// A failed build does not say which it was: nix puts its reason on the terminal, and the error
/// handed back is the same for a download that was cut as for an attribute the pinned nixpkgs does
/// not have. So the cache is asked. While it answers, the build is run once more, since a cut
/// download leaves behind it whatever it had already brought in, and a second failure is not the
/// network's.
#[track_caller]
pub(crate) fn provisioned<T>(
    what: &str,
    provision: impl FnMut() -> std::io::Result<T>,
) -> Option<T> {
    match attempted(provision, cache_reachable) {
        Attempted::Done(built) => Some(built),
        Attempted::OutOfReach(e) => {
            skip_unreachable!("skipping {what}: the binary cache is unreachable ({e})");
            None
        }
        Attempted::Failed(e) => panic!("{what}: failed twice, and the binary cache answers: {e}"),
    }
}

/// How the build [`provisioned`] runs ended.
#[derive(Debug)]
enum Attempted<T> {
    /// It built.
    Done(T),
    /// It failed, and the cache was out of reach when it had.
    OutOfReach(std::io::Error),
    /// It failed twice, the cache answering after each.
    Failed(std::io::Error),
}

/// [`provisioned`]'s verdict, `reachable` saying whether the cache answers.
fn attempted<T>(
    mut provision: impl FnMut() -> std::io::Result<T>,
    reachable: impl Fn() -> bool,
) -> Attempted<T> {
    let mut again = true;
    loop {
        match provision() {
            Ok(built) => return Attempted::Done(built),
            Err(e) if !reachable() => return Attempted::OutOfReach(e),
            Err(e) if !again => return Attempted::Failed(e),
            Err(_) => again = false,
        }
    }
}

/// [`provisioned`] for what comes from more servers than the binary cache: `servers` names each
/// host it is fetched from. While they all take a connection, a failure is the test's, save one
/// that is their own ([`is_the_servers`]).
#[track_caller]
pub(crate) fn provisioned_from<T>(
    what: &str,
    servers: &[&str],
    provision: impl FnMut() -> std::io::Result<T>,
) -> Option<T> {
    use std::net::ToSocketAddrs;
    let takes_one = |server: &&str| {
        let found = (*server, 443).to_socket_addrs();
        found.is_ok_and(|mut addrs| {
            let wait = std::time::Duration::from_secs(5);
            addrs.any(|addr| std::net::TcpStream::connect_timeout(&addr, wait).is_ok())
        })
    };
    let named = servers.join(", ");
    match attempted(provision, || servers.iter().all(takes_one)) {
        Attempted::Done(built) => Some(built),
        Attempted::OutOfReach(e) => {
            skip_unreachable!("skipping {what}: not every one of {named} is reachable ({e})");
            None
        }
        Attempted::Failed(e) if is_the_servers(&e.to_string()) => {
            skip_unreachable!("skipping {what}: one of {named} does not serve it now ({e})");
            None
        }
        Attempted::Failed(e) => panic!("{what}: failed twice, and {named} can be reached: {e}"),
    }
}

/// Whether the failure `why`, worded by nix, is a server's that answered: an error of its own or a
/// quota that is spent, neither of which says anything of what was asked.
fn is_the_servers(why: &str) -> bool {
    ["HTTP error 5", "HTTP error 429", "rate limit exceeded"]
        .iter()
        .any(|sign| why.contains(sign))
}

/// A `dbus-daemon` of the test's own, killed when the test ends however it ends.
pub(crate) struct TestBus(std::process::Child);

impl Drop for TestBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A bus of the test's own listening at `sock`, up by the time it is returned; `None` when this
/// machine has no `dbus-daemon`.
///
/// It stands in for the cage's private bus and for the host's session bus alike, and is configured
/// by the document the portal writes: a configuration the daemon refuses fails here before it fails
/// a launch, and the test reads no configuration of the machine's own, which a `dbus-daemon` from
/// the nix store would look for under `/etc`.
pub(crate) fn test_bus(sock: &Path) -> Option<TestBus> {
    test_bus_on(sock, |conf| conf)
}

/// [`test_bus`] on the document as `change` leaves it.
pub(crate) fn test_bus_on(sock: &Path, change: impl Fn(String) -> String) -> Option<TestBus> {
    let dir = sock.parent().expect("a socket inside the test's directory");
    let conf = sock.with_extension("conf");
    let path = sock.to_str().expect("a UTF-8 test path");
    let written = change(crate::sandbox::portal::session_conf(path, dir, dir));
    std::fs::write(&conf, written).expect("the configuration is written");
    let mut bus = TestBus(
        std::process::Command::new("dbus-daemon")
            .arg(format!("--config-file={}", conf.display()))
            .arg("--nofork")
            .stdout(std::process::Stdio::null())
            .spawn()
            .ok()?,
    );
    assert!(
        accepts_within(sock, std::time::Duration::from_secs(10), || matches!(
            bus.0.try_wait(),
            Ok(None)
        )),
        "the bus at {} never came up",
        sock.display()
    );
    Some(bus)
}

/// The address of the bus listening at `sock`.
pub(crate) fn bus_address(sock: &Path) -> String {
    format!("unix:path={}", sock.display())
}

/// Whether the server at `sock` takes a connection within `limit`, asked again every few
/// milliseconds for as long as `alive` holds; the connection is closed at once.
///
/// A server's socket name exists from its `bind`, and a connect before its `listen` is refused,
/// however short the time between the two. A fixture that waits for the name alone can dial a
/// server that does not serve yet, and fail on that refusal.
pub(crate) fn accepts_within(
    sock: &Path,
    limit: std::time::Duration,
    mut alive: impl FnMut() -> bool,
) -> bool {
    let started = std::time::Instant::now();
    loop {
        if std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return true;
        }
        if started.elapsed() >= limit || !alive() {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Accept one connection on `listener` within a bounded wait, or fail saying what never arrived.
///
/// A bare `accept()` waits for ever, which turns a defect in the code under test into a hang, and a
/// hang says nothing of which test it is.
///
/// Polled rather than given a socket timeout, because `accept` takes none: the listener goes
/// non-blocking for the wait and back to blocking for the caller, which uses the connection the
/// ordinary way.
pub(crate) fn accept_within(
    listener: &std::os::unix::net::UnixListener,
    what: &str,
) -> std::os::unix::net::UnixStream {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + ACCEPT_DEADLINE;
    listener
        .set_nonblocking(true)
        .expect("poll the stand-in listener");
    loop {
        match listener.accept() {
            Ok((conn, _)) => {
                let _ = listener.set_nonblocking(false);
                conn.set_nonblocking(false)
                    .expect("the accepted connection is used blocking");
                return conn;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "{what} within {}s",
                    ACCEPT_DEADLINE.as_secs()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{what}: {e}"),
        }
    }
}

/// How long [`accept_within`] waits.
const ACCEPT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// A server that takes one client at `listener`, reads the line it sends and answers it with
/// `reply`. The thread ends on the line it read.
pub(crate) fn answers_one(
    listener: std::os::unix::net::UnixListener,
    reply: impl AsRef<[u8]> + Send + 'static,
) -> std::thread::JoinHandle<String> {
    use std::io::{BufRead as _, Write as _};
    std::thread::spawn(move || {
        let stream = accept_within(&listener, "no client came");
        let wait = stream.set_read_timeout(Some(ACCEPT_DEADLINE));
        wait.expect("a wait that is not zero");
        let mut line = String::new();
        let read = std::io::BufReader::new(&stream).read_line(&mut line);
        read.expect("the client sends its line");
        (&stream).write_all(reply.as_ref()).expect("answer it");
        line
    })
}

/// How long a process [`run_within`] runs has to end before it is killed and the test that ran it
/// fails.
const END_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// The variable that tells a test it is run alone ([`alone`]), and carries what it was handed.
const RUN_ALONE_WITH: &str = "SBX_TEST_RUN_ALONE_WITH";

/// The line a test run alone writes last when its body returned, which nothing else writes.
const ENDED_WELL: &str = "sbx-alone: ended well";

/// The test binary, set to run the ignored test `entry` alone, in a process of its own, and to hand
/// it `with` ([`when_run_alone`]). `entry` is the test's path, its module as `module_path!` spells
/// it; the test is an ignored one that does nothing unless run this way.
pub(crate) fn alone(entry: &str, with: impl AsRef<OsStr>) -> std::process::Command {
    // libtest names a test by its path in the crate, without the crate's own name.
    let (_, name) = entry.split_once("::").expect("a path in the crate");
    let mut command = std::process::Command::new(std::env::current_exe().expect("the test binary"));
    command
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(RUN_ALONE_WITH, with);
    command
}

/// A listener on `socket` served from a PID namespace of its own (`unshare -Urp`), as a cage would
/// serve one it put where a session's socket belongs, writing `ok` to each connection; it goes down
/// when the value is dropped. `Err` says why none came up on this host.
///
/// The socket's path reaches the listener as bytes in its environment: the host's `unshare` may
/// refuse an argument that is not UTF-8, which the fixture root can make it, and a working
/// directory under that root can stop the `python3` a host resolves. A client that left before its
/// answer, as the readiness probe does, is passed over: the write to it would raise, and end the
/// listener.
///
/// It starts under [`env_lock`], which the caller must not hold. A `python3` that is a version
/// manager's shim reads its settings where the environment says, and does not start on what another
/// test points it at, so the host would be taken for one with no `python3`.
pub(crate) fn served_from_another_pid_namespace(
    socket: &Path,
) -> Result<ForeignServer, &'static str> {
    const SERVE: &str = "import os,socket\n\
        s=socket.socket(socket.AF_UNIX); s.bind(os.environb[b'SBX_TEST_SOCKET']); s.listen(4)\n\
        while True:\n    c,_=s.accept()\n    try: c.sendall(b'ok\\n')\n    \
        except OSError: pass\n    c.close()\n";
    assert_eq!(
        ENV_LOCKS_HELD.with(std::cell::Cell::get),
        0,
        "`env_lock()` is held on this thread, which would wait for itself"
    );
    let environment = env_lock();
    let child = in_another_pid_namespace(SERVE, socket)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "`unshare` cannot run")?;
    drop(environment);
    let mut server = ForeignServer(child);
    let serving = accepts_within(socket, std::time::Duration::from_secs(5), || {
        !server.0.try_wait().is_ok_and(|s| s.is_some())
    });
    match serving {
        true => Ok(server),
        false => {
            Err("no listener came up under `unshare -Urp` (no user namespaces, or no python3)")
        }
    }
}

/// `script`, run by `python3` in a PID namespace of its own (`unshare -Urp`) and given the path of
/// `socket` as [`served_from_another_pid_namespace`] says.
fn in_another_pid_namespace(script: &str, socket: &Path) -> std::process::Command {
    let mut command = std::process::Command::new("unshare");
    command
        .args(["-Urp", "--kill-child", "--mount-proc"])
        .args(["python3", "-I", "-c", script])
        .env("SBX_TEST_SOCKET", socket)
        .stdin(std::process::Stdio::null());
    command
}

/// What a program in a PID namespace of its own, as one of a cage is, reads from the server at
/// `socket` once it has sent it `line`, until that server ends the connection: nothing where it was
/// closed unanswered. `Err` says why no such program runs on this host; one that runs and reaches
/// no server is a failed test.
///
/// It starts under [`env_lock`], which the caller must not hold, for the reason
/// [`served_from_another_pid_namespace`] gives.
pub(crate) fn asked_from_another_pid_namespace(
    socket: &Path,
    line: &str,
) -> Result<String, &'static str> {
    const ASK: &str = "import os,socket,sys\n\
        s=socket.socket(socket.AF_UNIX); out=sys.stdout.buffer\n\
        out.write(b'runs\\n'); out.flush()\n\
        s.connect(os.environb[b'SBX_TEST_SOCKET']); out.write(b'connected\\n')\n\
        try:\n    s.sendall(os.environb[b'SBX_TEST_LINE'])\n    \
        while True:\n        got=s.recv(4096)\n        if not got: break\n        out.write(got)\n\
        except OSError: pass\n";
    assert_eq!(
        ENV_LOCKS_HELD.with(std::cell::Cell::get),
        0,
        "`env_lock()` is held on this thread, which would wait for itself"
    );
    let _environment = env_lock();
    if std::process::Command::new("unshare")
        .arg("--version")
        .output()
        .is_err()
    {
        return Err("`unshare` cannot run");
    }
    let mut command = in_another_pid_namespace(ASK, socket);
    let ran = run_within(
        command.env("SBX_TEST_LINE", line),
        "a client of another namespace",
    );
    let Some(said) = ran.stdout.strip_prefix("runs\n") else {
        return Err("no program runs under `unshare -Urp` (no user namespaces, or no python3)");
    };
    match said.strip_prefix("connected\n") {
        Some(answer) => Ok(answer.to_string()),
        None => panic!(
            "it reached no server at {}: {}",
            socket.display(),
            ran.stderr
        ),
    }
}

/// A listener [`served_from_another_pid_namespace`] started. Dropped, it is killed and reaped, and
/// `unshare --kill-child` takes the listener down with it.
pub(crate) struct ForeignServer(std::process::Child);

impl Drop for ForeignServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A running process whose command name is bytes of a test's choosing, which a process gives itself
/// and the kernel copies as they are into what `/proc` says of it. Dropped, it is killed and reaped.
/// Its parent is the process of the test.
pub(crate) struct Named {
    child: std::process::Child,
    pub(crate) pid: u32,
    /// When it started, as `/proc/<pid>/stat` counts it.
    pub(crate) start_ticks: u64,
}

impl Named {
    /// A process named as the kernel names one whose program is `abcdefghijklmné`: the first 15
    /// bytes, which end inside the last letter.
    pub(crate) fn cut_mid_letter() -> Self {
        Self::new(b"abcdefghijklmn\xc3")
    }

    /// A process named `name`, of 15 bytes at most: the shell that renames itself, held on a read
    /// of its input.
    pub(crate) fn new(name: &[u8]) -> Self {
        let octal: String = name.iter().map(|b| format!("\\{b:03o}")).collect();
        let child = std::process::Command::new("sh")
            .args([
                "-c",
                "printf \"$1\" > /proc/$$/comm; read -r _",
                "sh",
                &octal,
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("a shell to rename");
        let pid = child.id();
        let mut named = Self {
            child,
            pid,
            start_ticks: 0,
        };
        let shown = [name, b"\n"].concat();
        let deadline = std::time::Instant::now() + END_WITHIN;
        while std::fs::read(format!("/proc/{pid}/comm")).expect("its name") != shown {
            assert!(
                std::time::Instant::now() < deadline,
                "{pid} never took its name"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("its state");
        let after = stat.iter().rposition(|&b| b == b')').expect("a name") + 1;
        let fields = std::str::from_utf8(&stat[after..]).expect("plain fields after the name");
        let start = fields.split_whitespace().nth(19).expect("a start time");
        named.start_ticks = start.parse().expect("a number of ticks");
        named
    }

    /// End it without reaping it, as a session's process is left when whatever it was orphaned to
    /// reaps nothing: `/proc` still lists it, under the start time it had.
    pub(crate) fn end_unreaped(&mut self) {
        self.child.kill().expect("the process is killed");
        let deadline = std::time::Instant::now() + END_WITHIN;
        while crate::session::read_state(self.pid) != Some('Z') {
            assert!(
                std::time::Instant::now() < deadline,
                "{} never ended",
                self.pid
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How a process [`run_within`] ran ended, and what it wrote.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Ran {
    /// Whether the test's body returned and its process ended there ([`when_run_alone`]): not by a
    /// failure or a signal, and not through the harness, as a test that was not run alone does.
    pub(crate) fn ended_well(&self) -> bool {
        self.status.success() && self.stdout.lines().any(|line| line == ENDED_WELL)
    }
}

/// Run the test `entry` alone ([`alone`]), handed a directory of its own, and say how it ended.
///
/// A process, rather than a thread of the test process, for a test that does to its process what
/// the rest of the test process must not see: a seccomp filter above all, which each of sbx's
/// helpers installs on a process of its own ([`crate::sandbox::seccomp`]). A filter that refuses a
/// call the rest of the process needs stops more than the thread it is on: without `futex`, a lock
/// that thread releases while another waits on it is never handed over, and a wait of the C
/// library's own that is refused ends the whole process, every other test with it and none of them
/// named. A filter also holds for as long as its thread does, and a choice the standard library
/// makes once per process, made first under it, would be the wrong one for every test after.
///
/// And a process started afresh, the test binary run again for that one test, rather than a copy
/// of this one by `fork`: a copy of a threaded process holds every lock another thread held at the
/// fork. The C library resets its allocator's there, but the standard library does not reset the
/// one it takes to record a thread it starts, and a thread started in the copy waits on it for good
/// whenever another test was starting a thread at that instant.
///
/// The directory is removed once the test has ended; how long it has, and how what it wrote is
/// read, [`run_within`] says.
pub(crate) fn run_alone(entry: &str) -> Ran {
    let dir = TmpDir::new();
    run_within(
        alone(entry, dir.path()).stdin(std::process::Stdio::null()),
        entry,
    )
}

/// Run `command`, its output and errors piped, and say how it ended; `what` names it in a failure.
///
/// A process that has not ended within [`END_WITHIN`] is killed, and the test that ran it fails
/// rather than waits: a fault a process has a handler for, and cannot take the handler off under a
/// helper's filters, is raised again forever, and a thread of the harness a filter left unwoken
/// waits for good. What it wrote is read once it has ended, and not to the end of the stream: a
/// process another test forks meanwhile holds a copy of every descriptor this one has open, the
/// pipes' among them, and a stream some other process holds does not end with the process. What
/// the processes run here write is far smaller than a pipe's buffer, so it is all there.
pub(crate) fn run_within(command: &mut std::process::Command, what: &str) -> Ran {
    use std::process::Stdio;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{what} does not start: {e}"));
    let pidfd = crate::session::open_pidfd(child.id()).expect("a pidfd for the process run");
    let ended = crate::session::wait_for_exit(pidfd, END_WITHIN);
    crate::session::close_fd(pidfd);
    if !ended {
        child.kill().expect("the process run is killed");
    }
    let status = child.wait().expect("the process run is reaped");
    let stdout = queued(child.stdout.take().expect("its output"));
    let stderr = queued(child.stderr.take().expect("its errors"));
    assert!(
        ended,
        "{what} did not end within {END_WITHIN:?}: {stdout}{stderr}"
    );
    Ran {
        status,
        stdout,
        stderr,
    }
}

/// What is already queued on `pipe`, read without waiting for more.
///
/// A descriptor left blocking would make the read wait for the end of a stream another process
/// may hold, so a failure to switch it is a failed test rather than a read that never returns.
pub(crate) fn queued(mut pipe: impl std::io::Read + std::os::fd::AsRawFd) -> String {
    let fd = pipe.as_raw_fd();
    // SAFETY: plain integer arguments on a descriptor this process holds.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(
        flags >= 0,
        "the pipe's flags: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: as above.
    let set = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_eq!(
        set,
        0,
        "the pipe made non-blocking: {}",
        std::io::Error::last_os_error()
    );
    let mut bytes = Vec::new();
    match pipe.read_to_end(&mut bytes) {
        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => panic!("a pipe that fails: {e}"),
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// Run the ignored test `entry` alone ([`alone`]) with mounts of its own to make, as root of a user
/// and mount namespace (`unshare -rm`), and hand it `dir`. `Err` says why this host cannot, for a
/// skip; a run that failed panics with what it wrote, and `what` names it.
pub(crate) fn alone_with_mounts(entry: &str, dir: &Path, what: &str) -> Result<(), String> {
    if crate::pathfind::find_on_path("unshare").is_none() {
        return Err("no `unshare` on this host".into());
    }
    let alone = alone(entry, dir);
    let mut command = std::process::Command::new("unshare");
    command
        .arg("-rm")
        .arg(alone.get_program())
        .args(alone.get_args())
        .stdin(std::process::Stdio::null());
    for (key, value) in alone.get_envs() {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    let ran = run_within(&mut command, what);
    if ran.ended_well() {
        return crate::testdisk::missing(&ran.stdout).map_or(Ok(()), Err);
    }
    if ran.stdout.is_empty() && ran.stderr.contains("unshare") {
        return Err(format!("no user namespace here: {}", ran.stderr.trim()));
    }
    panic!(
        "{what}: the process ended with {}: {}{}",
        ran.status, ran.stdout, ran.stderr
    );
}

/// When this process is a test run alone ([`alone`]): run `body`, handed what the test was handed,
/// and end the process there, never handing back to the harness, whose thread waiting for the
/// test's end a filter `body` installed may leave unwoken. The process ends with 0, having written
/// [`ENDED_WELL`], when `body` returned; with 2 when it failed, or the line could not be written;
/// with 3 when it panicked. It is marked as one that leaves no core behind, should it end by a
/// signal. Anywhere else, nothing.
pub(crate) fn when_run_alone(body: impl FnOnce(&OsStr) -> std::io::Result<()>) {
    let Some(with) = std::env::var_os(RUN_ALONE_WITH) else {
        return;
    };
    // SAFETY: plain integer arguments, a flag of the calling process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        eprintln!(
            "sbx-alone: not marked as leaving no core: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: as below.
        unsafe { libc::_exit(2) };
    }
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&with)));
    let code = match ran.map(|ran| ran.and_then(|()| written(&format!("\n{ENDED_WELL}\n")))) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("sbx-alone: {e}");
            2
        }
        Err(_) => 3,
    };
    // SAFETY: `_exit` ends the process without running anything more of it.
    unsafe { libc::_exit(code) };
}

/// Write `text` on the standard output by `write` on the descriptor itself, which every helper's
/// filters allow, with no lock or buffer of the standard library's in between.
pub(crate) fn written(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    // SAFETY: the standard output is open for the whole process, and is left open.
    let mut out =
        std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(libc::STDOUT_FILENO) });
    out.write_all(text.as_bytes())
}

/// A reader handing out `bytes` in pieces, as a socket or a slow filesystem may: never more in one
/// read than the next of `sizes`, taken in turn, and a read interrupted where `interrupts` says,
/// never twice in a row. A read returns nothing only once every byte is out.
pub(crate) struct Trickle<'a> {
    bytes: &'a [u8],
    sizes: Vec<usize>,
    interrupts: Vec<bool>,
    reads: usize,
    interrupted: bool,
}

impl<'a> Trickle<'a> {
    /// `sizes` and `interrupts` are read in turn, round and round, so neither may be empty; and a
    /// size of 0 would end the stream early, a read that returns nothing being its end.
    pub(crate) fn new(bytes: &'a [u8], sizes: Vec<usize>, interrupts: Vec<bool>) -> Self {
        assert!(
            !sizes.is_empty() && !sizes.contains(&0),
            "sizes {sizes:?}: none, or one that ends the stream"
        );
        assert!(!interrupts.is_empty(), "no interrupts to read in turn");
        Trickle {
            bytes,
            sizes,
            interrupts,
            reads: 0,
            interrupted: false,
        }
    }
}

impl std::io::Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let turn = self.reads;
        self.reads += 1;
        if !self.interrupted && self.interrupts[turn % self.interrupts.len()] {
            self.interrupted = true;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        self.interrupted = false;
        let n = self.sizes[turn % self.sizes.len()]
            .min(buf.len())
            .min(self.bytes.len());
        let (out, rest) = self.bytes.split_at(n);
        buf[..n].copy_from_slice(out);
        self.bytes = rest;
        Ok(n)
    }
}

/// The text of `path`, a file a walk listed ([`files_under`]), or `None` when it has gone since.
/// Any other error fails the guard reading it by the file's name: a file a guard cannot read is one
/// it would pass over, and a guard that reads less than the tree passes on what it did not see.
pub(crate) fn read_listed(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("`{}` cannot be read: {e}", path.display()),
    }
}

/// Every regular file under `dir` whose extension is one of `extensions`, sorted, subdirectories
/// included. The walk descends because a module that outgrew one file keeps its root in `<name>.rs`
/// and everything else in a `<name>/` beside it: a flat listing would read the root, skip the
/// children, and report the silence as a pass. An entry that cannot be read fails the test by its
/// path for the same reason.
///
/// Directories and files are told by the entry's own type, which a link does not take from what it
/// names. A link to a directory is not descended: one pointing back up the tree would otherwise send
/// the walk round it, listing each file once per turn until the kernel refuses the path, and two
/// such links double that at every turn. A link is not listed either, so a dangling one, such as the
/// lock an editor leaves beside a file it holds, is no file to read.
pub(crate) fn files_under(dir: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    fn walk(dir: &Path, extensions: &[&str], out: &mut Vec<PathBuf>) {
        let unreadable =
            |e: std::io::Error| -> ! { panic!("`{}` cannot be read: {e}", dir.display()) };
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| unreadable(e)) {
            let entry = entry.unwrap_or_else(|e| unreadable(e));
            let path = entry.path();
            let kind = entry
                .file_type()
                .unwrap_or_else(|e| panic!("`{}` cannot be read: {e}", path.display()));
            if kind.is_dir() {
                walk(&path, extensions, out);
            } else if kind.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| extensions.contains(&e))
            {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, extensions, &mut out);
    out.sort();
    out
}

/// Whether `text` contains a **call** to `needle` — a function name with its opening parenthesis —
/// rather than a mention of it inside a longer identifier.
///
/// The distinction is what separates a call to `write` from one to `memfd_write`, and it is what a
/// source-scanning guard needs: a needle matched anywhere inside a longer identifier would put
/// files in a population that never call the thing at all, and a guard whose population is wrong
/// reports on the wrong files. The parenthesis is the needle's own, so it is required of it: a
/// bare `write` would also match `write_all(`.
pub(crate) fn calls_function(text: &str, needle: &str) -> bool {
    assert!(
        needle.ends_with('('),
        "`{needle}` is a name without its opening parenthesis"
    );
    text.match_indices(needle).any(|(i, _)| {
        i == 0
            || !matches!(text.as_bytes()[i - 1],
                    b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9')
    })
}

/// Whether `path` holds nothing but tests.
///
/// A module that outgrew one file keeps its test half in a `tests.rs` — or a `<topic>_tests.rs` —
/// beside it, declared `#[cfg(test)] mod tests;` from the parent. Unlike an in-file `mod tests`,
/// such a file carries no `#[cfg(test)]` of its own to cut at, so a guard reading production code
/// would take the whole thing; and what a guard looks for is exactly what a test quotes, asserts
/// about, or names in a failure message. The naming is the crate's convention, and it is the only
/// signal available from the path alone.
pub(crate) fn is_test_only_source(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "tests" || stem.ends_with("_tests"))
}

/// A module declared under `#[cfg(test)]`, as [`gated_modules`] finds it.
struct GatedModule<'a> {
    /// The line the attribute is on.
    attribute: usize,
    /// The line the `mod` is on.
    item: usize,
    name: &'a str,
    /// Whether its body follows inline (`mod x { … }`) rather than in a file of its own
    /// (`mod x;`).
    inline: bool,
}

/// Every module of `lines` that a `#[cfg(test)]` gates, as rustfmt lays the declaration out: the
/// attribute alone on its line, any further attributes on lines of their own, then the `mod` under
/// whatever visibility it has.
///
/// Whole lines rather than every place the text spells the attribute, so a mention in a string or
/// a comment declares nothing.
fn gated_modules<'a>(lines: &[&'a str]) -> Vec<GatedModule<'a>> {
    let mut out = Vec::new();
    for (attribute, line) in lines.iter().enumerate() {
        if line.trim() != "#[cfg(test)]" {
            continue;
        }
        let Some(item) = (attribute + 1..lines.len()).find(|&i| !lines[i].trim().starts_with("#["))
        else {
            continue;
        };
        let decl = lines[item].trim();
        let decl = match decl.strip_prefix("pub(") {
            Some(rest) => rest.split_once(')').map_or(decl, |(_, rest)| rest),
            None => decl.strip_prefix("pub ").unwrap_or(decl),
        };
        let Some(rest) = decl.trim_start().strip_prefix("mod ") else {
            continue;
        };
        let rest = rest.trim_start();
        let name_len = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(name_len);
        let inline = match after.trim() {
            ";" => false,
            "{" => true,
            _ => continue,
        };
        if !name.is_empty() {
            out.push(GatedModule {
                attribute,
                item,
                name,
                inline,
            });
        }
    }
    out
}

/// Every source the crate compiles **only under `cfg(test)`**, because the module that declares it
/// says so.
///
/// [`is_test_only_source`] answers from the path alone, which covers the `tests.rs` convention and
/// nothing beyond it. A file its parent declares as `#[cfg(test)] mod <name>;` carries no marker of
/// its own and is named like production code — `catalogue_freshness.rs`, `bench.rs` — so a guard
/// reading it as production reports a site no shipped binary contains, and the author who reads the
/// failure has nothing to fix. The declaration is the only place that fact is written, so it is
/// where this reads it, whatever attributes or visibility stand between the two.
///
/// A file taken in by `include!` is declared by no `mod`, and is compiled where its includers are:
/// it is here when each of them is test-only ([`included_by_tests_alone`]).
pub(crate) fn test_only_sources() -> std::collections::BTreeSet<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    let mut includes = Vec::new();
    for file in crate_sources() {
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("reading {}: {e}", file.display()));
        // The directory this file's own modules live in: beside it for a `mod.rs` or the crate
        // root, in a subdirectory named after it otherwise.
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let Some(parent) = file.parent() else {
            continue;
        };
        let dir = if stem == "mod" || stem == "main" || stem == "lib" {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        let lines: Vec<&str> = text.lines().collect();
        let included = lines.iter().filter_map(|line| included_file(line));
        includes.extend(included.map(|name| (file.clone(), parent.join(name))));
        // A `mod x { … }` written inline carries its own `#[cfg(test)]` into the file this walk
        // already reads; only the `mod x;` form names a second file.
        for module in gated_modules(&lines).iter().filter(|m| !m.inline) {
            for candidate in [
                dir.join(format!("{}.rs", module.name)),
                dir.join(module.name).join("mod.rs"),
            ] {
                if candidate.is_file() {
                    out.insert(candidate);
                }
            }
        }
    }
    let included = included_by_tests_alone(&includes, &out);
    out.extend(included);
    out
}

/// The path `line` takes a file in from, when it is an `include!` of a literal path alone on its
/// line, as rustfmt lays one out. A mention in a string or a comment includes nothing, and a path
/// built by `concat!` names what the build writes rather than a source.
fn included_file(line: &str) -> Option<&str> {
    let path = line.trim_start().strip_prefix("include!(\"")?;
    path.strip_suffix("\");")
}

/// The files that `includes`, pairs of a source and a file it takes in, has only test-only sources
/// take in: those of `declared`, and those [`is_test_only_source`] knows by their path. One that a
/// production source takes in too is in the shipped binary, and is left to the guards.
fn included_by_tests_alone(
    includes: &[(PathBuf, PathBuf)],
    declared: &std::collections::BTreeSet<PathBuf>,
) -> Vec<PathBuf> {
    let in_production = |by: &Path| !is_test_only_source(by) && !declared.contains(by);
    let shipped: Vec<&PathBuf> = includes
        .iter()
        .filter(|(by, _)| in_production(by))
        .map(|(_, file)| file)
        .collect();
    let files = includes.iter().map(|(_, file)| file);
    files
        .filter(|file| !shipped.contains(file))
        .cloned()
        .collect()
}

/// The production half of a source file: the text with every test module written inline in it
/// taken out, from its `#[cfg(test)]` to the line of the brace that closes it.
///
/// Taken out where they stand rather than cut at, because neither end of a file is reliably the
/// boundary: production code may follow a test module, a `#[cfg(test)]` on a single item may stand
/// above production code, and a test module may gate an item of its own, which a cut at the last
/// attribute would take for the boundary and so read the whole module as production. Every other
/// gated item — a `use`, a helper `fn` — is short and stays in, so a guard errs toward reading too
/// much rather than missing a site. A guard's own needles, spelled in its test module, are out of
/// the population it measures.
pub(crate) fn production_half(text: &str) -> Cow<'_, str> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let starts: Vec<usize> = lines
        .iter()
        .scan(0, |at, line| {
            let start = *at;
            *at += line.len();
            Some(start)
        })
        .collect();
    let mut cuts = Vec::new();
    for module in gated_modules(&lines).iter().filter(|m| m.inline) {
        // A module inside one already taken out goes with it.
        if cuts.last().is_some_and(|&(_, end)| module.attribute <= end) {
            continue;
        }
        let open = starts[module.item] + lines[module.item].rfind('{').unwrap_or(0);
        let close = closing_delimiter(text.as_bytes(), open)
            .map_or(lines.len(), |at| starts.partition_point(|&s| s <= at) - 1);
        cuts.push((module.attribute, close));
    }
    if cuts.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (start, end) in cuts {
        out.extend(lines[from..start].iter().copied());
        from = end + 1;
    }
    if from < lines.len() {
        out.extend(lines[from..].iter().copied());
    }
    Cow::Owned(out)
}

/// Where the delimiter that `text[open]` opens is closed — a parenthesis when it is `(`, a bracket
/// when it is `[`, a brace otherwise — counting only the delimiters that are code: one inside a
/// string, a raw string, a character literal or a comment — a fixture's JSON, a shell function a
/// test runs, the `{}` of a format string — opens nothing.
pub(crate) fn closing_delimiter(text: &[u8], open: usize) -> Option<usize> {
    let ident = |b: u8| b == b'_' || b.is_ascii_alphanumeric();
    let (opens, closes) = match text.get(open) {
        Some(b'(') => (b'(', b')'),
        Some(b'[') => (b'[', b']'),
        _ => (b'{', b'}'),
    };
    let mut depth = 0usize;
    let mut i = open;
    while i < text.len() {
        let next = text.get(i + 1).copied();
        match text[i] {
            b'/' if next == Some(b'/') => {
                i = text[i..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(text.len(), |n| i + n);
            }
            b'/' if next == Some(b'*') => {
                // Block comments nest.
                let mut nested = 0usize;
                while i < text.len() {
                    if text[i..].starts_with(b"/*") {
                        nested += 1;
                        i += 2;
                    } else if text[i..].starts_with(b"*/") {
                        nested -= 1;
                        i += 2;
                        if nested == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'"' => {
                i += 1;
                while i < text.len() && text[i] != b'"' {
                    i += if text[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'r' if matches!(next, Some(b'"' | b'#'))
                && (i == 0
                    || !ident(text[i - 1])
                    || (text[i - 1] == b'b' && (i < 2 || !ident(text[i - 2])))) =>
            {
                let hashes = text[i + 1..].iter().take_while(|&&b| b == b'#').count();
                // `r#name` is a raw identifier, not a string.
                if text.get(i + 1 + hashes) == Some(&b'"') {
                    let mut end = vec![b'"'];
                    end.extend(std::iter::repeat_n(b'#', hashes));
                    let body = i + 2 + hashes;
                    i = text[body..]
                        .windows(end.len())
                        .position(|w| w == end.as_slice())
                        .map_or(text.len(), |n| body + n + end.len() - 1);
                }
            }
            b'\'' => {
                // A character literal, or a lifetime, which has no closing quote.
                let width = match next {
                    Some(b'\\') => text[i + 3..]
                        .iter()
                        .position(|&b| b == b'\'')
                        .map(|n| n + 3),
                    Some(b) => {
                        let len = match b {
                            0xf0.. => 4,
                            0xe0.. => 3,
                            0xc0.. => 2,
                            _ => 1,
                        };
                        (text.get(i + 1 + len) == Some(&b'\'')).then_some(len + 1)
                    }
                    None => None,
                };
                i += width.unwrap_or(0);
            }
            b if b == opens => depth += 1,
            b if b == closes => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The body of the first function whose signature begins `signature` (`fn resolve(`), from the
/// brace that opens it to the one that closes it, both included; `None` when the source has no such
/// function or it never closes.
///
/// Closed by [`closing_delimiter`], so a brace inside a string or a comment in the body, or a line that
/// holds a lone `}` in a multi-line string, neither ends the body early nor holds it open: a guard
/// that reads one function reads all of it and nothing past it.
pub(crate) fn function_body<'a>(source: &'a str, signature: &str) -> Option<&'a str> {
    let at = source.find(signature)?;
    let open = at + source[at..].find('{')?;
    let close = closing_delimiter(source.as_bytes(), open)?;
    Some(&source[open..=close])
}

/// The host's `/bin/bash`, for a test that runs a script sbx writes for the bash of a cage. `None`
/// on a host without one, once `run`, what the test would have run, is announced as skipped.
pub(crate) fn host_bash(run: &str) -> Option<PathBuf> {
    let bash = PathBuf::from("/bin/bash");
    if !bash.is_file() {
        skip_incapable!("skipping {run}: no /bin/bash on this host");
        return None;
    }
    Some(bash)
}

/// Every `.rs` source under `src/cli`, sorted, subdirectories included.
///
/// What [`crate::cli::dispatchers`] looks for the dispatchers in.
pub(crate) fn cli_sources() -> Vec<PathBuf> {
    files_under(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli"),
        &["rs"],
    )
}

/// Every `.rs` source in the crate, sorted, subdirectories included.
///
/// The corpus for guards whose subject is not one module's code but a claim any file may make — a
/// command named in a diagnostic, a comment, or a doc — where restricting the sweep to the module
/// that happens to hold today's instance would let tomorrow's land anywhere else unguarded.
pub(crate) fn crate_sources() -> Vec<PathBuf> {
    files_under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &["rs"])
}

/// Every source under `dir`, a path from the root of the crate, that the shipped binary is built
/// from, as its path from that root and its production half ([`production_half`]): what a guard
/// that holds production code to a rule reads, so a file added there is held to it unnamed.
pub(crate) fn shipped_sources(dir: &str) -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test_only = test_only_sources();
    files_under(&root.join(dir), &["rs"])
        .into_iter()
        .filter(|path| !is_test_only_source(path) && !test_only.contains(path))
        .filter_map(|path| {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            Some((rel, production_half(&read_listed(&path)?).into_owned()))
        })
        .collect()
}

/// Every `.rs` file under `src/` and `tests/`, as its repo-relative path and its contents.
pub(crate) fn crate_and_test_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths = crate_sources();
    paths.extend(files_under(&root.join("tests"), &["rs"]));
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            Some((rel, read_listed(&p)?))
        })
        .collect()
}

/// A sorted `(relative path, size)` fingerprint of a tree — sensitive to any
/// addition, removal, or size change, enough to assert a store never moved.
///
/// A symlink is recorded as itself, by the length of what it points at, and not followed: what
/// it points at may lie outside the tree, or be the tree again. Anything that cannot be read fails
/// the test, since a fingerprint that skipped it would match its own earlier blind spot.
pub(crate) fn fingerprint(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("listing {}: {e}", dir.display()));
        for entry in entries {
            let path = entry
                .unwrap_or_else(|e| panic!("listing {}: {e}", dir.display()))
                .path();
            let meta = path
                .symlink_metadata()
                .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            if meta.is_dir() {
                out.push((rel, 0));
                stack.push(path);
            } else {
                out.push((rel, meta.len()));
            }
        }
    }
    out.sort();
    out
}

/// A declared operation: `psql -c {sql}`, its `sql` held to a single-word `SELECT`, and
/// `PGCONNECT_TIMEOUT` the one variable a caller may set. The fixture a test starts from, changing
/// only the field it is about, since a task spelled out whole says nothing about which of its
/// fields a test reads.
pub(crate) fn task_spec() -> crate::config::TaskSpec {
    use crate::config::{OutputDisposition, ParamBound, TaskParam, TaskSpec};
    TaskSpec {
        unmask: Vec::new(),
        name: "db-query".into(),
        description: None,
        cmd: vec!["psql".into(), "-c".into(), "{sql}".into()],
        params: vec![TaskParam {
            name: "sql".into(),
            bound: ParamBound::Pattern("^SELECT [a-z]+$".into()),
            default: None,
        }],
        secrets: vec![],
        injections: vec![],
        env: std::collections::BTreeMap::new(),
        env_allow: vec!["PGCONNECT_TIMEOUT".into()],
        stdout: OutputDisposition::Show,
        stderr: OutputDisposition::Show,
        timeout: std::time::Duration::from_secs(5),
        max_output: 1024,
        network: vec![],
        nonce: false,
        packages: vec![],
        spawn: None,
        exec: Default::default(),
        output: false,
        origin: crate::config::TaskOrigin::Project,
        timeout_from: crate::config::Ceiling::Declared,
        max_output_from: crate::config::Ceiling::Declared,
    }
}

/// A baseline [`crate::config::Resolved`] carrying nothing but the packages and apps a test cares
/// about, every other field at its quietest value. Config resolution has a wide struct and a test
/// that spells all of it out says nothing about what it is testing; this keeps each test's fixture
/// to the two lines that matter. Reach for it whenever a test needs a config to hand to production
/// code rather than a config to assert about.
pub(crate) fn resolved(
    packages: Vec<crate::config::Package>,
    apps: Vec<(&str, crate::config::ResolvedApp)>,
) -> crate::config::Resolved {
    crate::config::Resolved {
        apps_share_install_pools: false,
        apps_share_install_pools_origin: Default::default(),
        apps_read_project_pool: false,
        apps_read_project_pool_origin: Default::default(),
        apps_network: Default::default(),
        apps_network_origin: Default::default(),
        distro_run: Vec::new(),
        accepts_fresh_releases: Default::default(),
        timezone: None,
        timezone_origin: crate::config::Provenance::Default,
        distro: None,
        distro_auth: None,
        distro_origin: crate::config::Provenance::Default,
        open: Default::default(),
        service: Default::default(),
        provisions: Default::default(),
        plugin: Default::default(),
        net_groups: Default::default(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: Default::default(),
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_confirm_origin: Default::default(),
        env: vec![],
        env_layer: Default::default(),
        binds: vec![],
        bind_sources: vec![],
        bind_layer: Default::default(),
        packages,
        nixpkgs_global: None,
        mise_engine: None,
        nixpkgs_project: None,
        nixpkgs_override: None,
        mise: None,
        mise_ignored: Vec::new(),
        mise_files: Vec::new(),
        network: crate::config::NetworkPolicy::Shared,
        network_origin: Default::default(),
        egress_stats: true,
        egress_stats_origin: Default::default(),
        redact_min_len: crate::sandbox::redact::MIN_LEN_DEFAULT,
        redact_min_len_origin: Default::default(),
        observe_record: false,
        observe_record_origin: Default::default(),
        gui: crate::config::GuiPolicy::default(),
        gui_origin: Default::default(),
        proc: Default::default(),
        proc_origin: Default::default(),
        gpu: false,
        allow_insecure_http: false,
        audio: false,
        dbus: false,
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward: vec![],
        forward_origin: Default::default(),
        limits: Default::default(),
        limits_origin: Default::default(),
        secrets: vec![],
        tasks: vec![],
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        ssh_agent: vec![],
        brokers: Vec::new(),
        ssh_agent_origin: Default::default(),
        declared_secrets: vec![],
        apps: apps.into_iter().map(|(n, a)| (n.to_string(), a)).collect(),
        warnings: vec![],
        refusals: Vec::new(),
    }
}

/// The baseline config with only the two `nixpkgs` pins set — the global channel and the project's.
///
/// The pair decides which revision a launch resolves against, and the tests that vary it are spread
/// across the launch tree (the lock target, the package groups, the equip tokens). Written once here
/// so those three do not each carry their own copy of the same two-line fixture.
pub(crate) fn resolved_channels(
    global: Option<&str>,
    project: Option<&str>,
) -> crate::config::Resolved {
    let mut cfg = resolved(vec![], vec![]);
    cfg.nixpkgs_global = global.map(String::from);
    cfg.nixpkgs_project = project.map(String::from);
    cfg
}

/// A package that says neither a `main` nor extra libraries, which most tests have no use for.
pub(crate) fn package(
    name: &str,
    backend: crate::config::Backend,
    state: crate::trust::TrustState,
) -> crate::config::Package {
    crate::config::Package {
        name: name.to_string(),
        backend,
        state,
        libs: Vec::new(),
        main: String::new(),
    }
}

/// An app overlay declaring only `packages`, for a test that asserts how the baseline and an app's
/// own layer combine. `cmd` is a placeholder -- the overlay is never launched.
pub(crate) fn app_with(packages: Vec<crate::config::Package>) -> crate::config::ResolvedApp {
    crate::config::ResolvedApp {
        contract: None,
        accepts_fresh_releases: Default::default(),
        provisions: Vec::new(),
        open: Default::default(),
        service: Default::default(),
        fs: Default::default(),
        fs_origin: crate::config::Provenance::Default,
        notify: None,
        notify_origin: Default::default(),
        ssh_agent_confirm: false,
        ssh_agent_origin: Default::default(),
        ssh_agent: Vec::new(),
        cmd: vec!["x".into()],
        home_scope: crate::config::AppHomeScope::Global,
        env: vec![],
        binds: vec![],
        bind_sources: vec![],
        packages,
        network: None,
        gui: None,
        gpu: None,
        allow_insecure_http: None,
        audio: None,
        dbus: None,
        limits: Default::default(),
        forward: vec![],
        secrets: vec![],
        tasks: vec![],
        default_methods: crate::allowlist::Methods::Unspecified,
        cmd_origin: Default::default(),
        network_origin: Default::default(),
        gui_origin: Default::default(),
        gpu_origin: Default::default(),
        allow_insecure_http_origin: Default::default(),
        audio_origin: Default::default(),
        dbus_origin: Default::default(),
        forward_origin: Default::default(),
        limits_origin: Default::default(),
        seccomp: Default::default(),
        seccomp_origin: Default::default(),
        devices: Vec::new(),
        devices_origin: Default::default(),
        proc: None,
        proc_origin: Default::default(),
        home_scope_origin: None,
        warnings: vec![],
        left_out: Default::default(),
        refusals: Vec::new(),
    }
}

/// What the fixture root promises: it names one place, and it reclaims what a killed run left
/// there. The sweep is the half that can do damage, so its tests state liveness rather than
/// borrow it — except the one that has to ask the real `/proc`.
#[cfg(test)]
mod fixture_root_tests {
    use super::TmpDir;
    use std::path::{Path, PathBuf};

    /// Write a fixture directory under `root`, with the read-only inner directory a provisioned
    /// nix store leaves behind — the thing a plain `remove_dir_all` cannot get past.
    fn fixture_like(root: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = root.join(name);
        let store = dir.join("sbx/store/nix/store/abc-tool");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("payload"), b"x").unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o555)).unwrap();
        dir
    }

    /// A `/proc` holding exactly the pids named, so liveness is stated rather than borrowed from
    /// whatever this host happens to be running.
    fn fake_proc(root: &Path, live: &[u32]) -> PathBuf {
        let proc = root.join("proc");
        for pid in live {
            std::fs::create_dir_all(proc.join(pid.to_string())).unwrap();
        }
        std::fs::create_dir_all(proc.join("self")).unwrap();
        proc
    }

    /// A suite that isolates its launcher does it through `common::isolated_sbx`, which redirects
    /// the trust store beside the global config and pins the locale. A copy of the older launcher
    /// redirected the config alone, so a launch in a project carrying a config looked its trust
    /// marker up in the developer's own store.
    #[test]
    fn a_suite_isolates_its_launcher_through_the_common_one() {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let common = tests.join("common");
        let copies: Vec<PathBuf> = super::files_under(&tests, &["rs"])
            .into_iter()
            .filter(|file| !file.starts_with(&common))
            .filter(|file| {
                std::fs::read_to_string(file)
                    .unwrap_or_else(|e| panic!("`{}` cannot be read: {e}", file.display()))
                    .contains("isolated-config")
            })
            .collect();
        assert!(
            copies.is_empty(),
            "a suite builds its own isolated launcher; use `common::isolated_sbx(prefix)`: \
             {copies:?}"
        );
    }

    /// Every reference to the binary under test outside `tests/common`, counted by file, with what
    /// keeps that file's launches from the developer's own configuration.
    ///
    /// A launch that does not go through `common::sbx` or `common::isolated_sbx` inherits the
    /// global config and the trust store of whoever runs the suite, unless its site redirects them:
    /// a cage it starts takes its posture from their `~/.config/sbx`, and a config there that
    /// cannot be read refuses the launch. A new reference is classified here before it lands, and
    /// an entry whose count the tree no longer holds is stale.
    #[test]
    fn every_reference_to_the_binary_outside_the_common_launchers_is_accounted_for() {
        const NEITHER: &str =
            "the verbs launched read neither the global config nor the trust store";
        const SET_BY_SITE: &str = "the site sets the global config and the trust store itself";
        // (file under `tests/`, references, what keeps them from the developer's configuration)
        let accounted: &[(&str, usize, &str)] = &[
            ("argv.rs", 1, SET_BY_SITE),
            ("color.rs", 1, SET_BY_SITE),
            (
                "completion.rs",
                2,
                "both name the binary and start nothing: it is put first on the `PATH` of the \
                 shells the suite drives, which `common::isolate` holds",
            ),
            ("install.rs", 1, NEITHER),
            ("net.rs", 1, SET_BY_SITE),
            ("netns.rs", 8, NEITHER),
            (
                "plugins.rs",
                2,
                "the suite's own `sbx()` sets the global config, the trust store and the data home, \
                 and holds what it inherits; the other hands the binary to `sh` with that \
                 launcher's environment",
            ),
            (
                "proc.rs",
                1,
                "handed to `sh` for `proc rules`, which reads neither the global config nor the \
                 trust store",
            ),
            (
                "web.rs",
                3,
                "each runs through the suite's `in_terminal`, which sets the global config and the \
                 trust store, one of them handed to `bash` with that environment",
            ),
        ];
        let found = counted_outside_common("CARGO_BIN_EXE_sbx");
        let table: std::collections::BTreeMap<String, usize> = accounted
            .iter()
            .map(|&(file, count, _)| (file.to_string(), count))
            .collect();
        assert_eq!(
            found, table,
            "a reference to the binary under test outside `tests/common` may launch it with the \
             developer's own config and trust store: launch it through `common::isolated_sbx`, or \
             account for the file in this table with what keeps it from them (left: the tree, \
             right: the table)"
        );
    }

    /// How many times `needle` appears in each Rust file under `root` outside `outside`, named from
    /// `root`, for the files where it appears at all.
    fn counted_under(
        root: &Path,
        outside: &Path,
        needle: &str,
    ) -> std::collections::BTreeMap<String, usize> {
        super::files_under(root, &["rs"])
            .into_iter()
            .filter(|file| !file.starts_with(outside))
            .filter_map(|file| {
                let count = super::read_listed(&file)?.matches(needle).count();
                let name = file
                    .strip_prefix(root)
                    .expect("a file listed under its root")
                    .display()
                    .to_string();
                (count > 0).then_some((name, count))
            })
            .collect()
    }

    /// The wait on an executable just written, made on its own and by [`write_executable`], proved on
    /// a file it must not run: held open for writing, the file is refused an exec, and once the wait
    /// returns the exec goes through.
    #[test]
    fn a_file_held_open_for_writing_is_waited_out_without_being_run() {
        use super::{sh_word, wait_out_writers, write_executable};
        use std::os::fd::AsRawFd as _;
        let dir = TmpDir::new();
        let (path, trace) = (dir.join("s"), dir.join("ran"));
        let text = format!("#!/bin/sh\necho ran > {}\nexit 7\n", sh_word(&trace));
        write_executable(&path, &text);
        // Asked here and not through the wait, which takes a refusal of this kind for its answer.
        let free = std::fs::File::open(&path).expect("open the script");
        // SAFETY: `free` owns the descriptor for both calls, and neither touches memory.
        let lease =
            |kind: libc::c_int| unsafe { libc::fcntl(free.as_raw_fd(), libc::F_SETLEASE, kind) };
        if lease(libc::F_RDLCK) != 0 {
            skip_incapable!("skipping: the filesystem of {path:?} grants no lease");
            return;
        }
        lease(libc::F_UNLCK);
        let run = || std::process::Command::new(&path).status();
        let waits: [(&str, &dyn Fn()); 2] = [
            ("the wait", &|| wait_out_writers(&path)),
            ("the write", &|| write_executable(&path, &text)),
        ];
        for (what, wait) in waits {
            let writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("hold the script open for writing");
            assert_eq!(
                run().err().and_then(|e| e.raw_os_error()),
                Some(libc::ETXTBSY),
                "a held-open executable must be refused, or this proves nothing"
            );
            let holder = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                drop(writer);
            });
            wait();
            assert!(!trace.exists(), "{what} must not run the file");
            let ran = run().map(|status| status.code());
            assert_eq!(ran.ok().flatten(), Some(7), "{what} left the file held");
            std::fs::remove_file(&trace).expect("the run left its trace");
            holder.join().expect("the writer let go");
        }
    }

    /// [`counted_under`] `tests/`, outside `tests/common`.
    fn counted_outside_common(needle: &str) -> std::collections::BTreeMap<String, usize> {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        counted_under(&tests, &tests.join("common"), needle)
    }

    /// Every `git` a suite starts outside `tests/common`, counted by file, with what keeps it from
    /// the configuration of whoever runs the suite, and none started by a unit test outside
    /// `src/testgit.rs`.
    ///
    /// A fixture's git reads that configuration unless it is held: a `commit.gpgSign` there fails
    /// its commits, a `core.hooksPath` runs a hook on them, and an inherited `GIT_DIR` sends its
    /// writes to another repository. `git` in `src/testgit.rs` holds it, reached as
    /// `crate::testutil::git` and `common::git`. A new site is classified here before it lands, and
    /// an entry whose count the tree no longer holds is stale.
    #[test]
    fn every_git_a_suite_starts_outside_the_common_helper_is_accounted_for() {
        // (file under `tests/`, sites, what keeps them from the configuration)
        let accounted: &[(&str, usize, &str)] = &[
            (
                "fs.rs",
                1,
                "the test of the pin sets `GIT_DIR` on the command before the pin removes it",
            ),
            (
                "path.rs",
                1,
                "builds a command it never starts, to read the environment the pin leaves",
            ),
        ];
        let table: std::collections::BTreeMap<String, usize> = accounted
            .iter()
            .map(|&(file, count, _)| (file.to_string(), count))
            .collect();
        assert_eq!(
            counted_outside_common("Command::new(\"git\")"),
            table,
            "a `git` a suite starts outside `tests/common` reads the configuration of whoever runs \
             the suite: start it through `common::git`, or account for the file in this table with \
             what keeps it from that configuration (left: the tree, right: the table)"
        );
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let in_src = counted_under(&src, &src.join("testgit.rs"), "Command::new(\"git\")");
        assert!(
            in_src.is_empty(),
            "a unit test starts a `git` that reads the configuration of whoever runs the suite: \
             start it through `crate::testutil::git`: {in_src:?}"
        );
    }

    /// What a person has git ignore, or mark, in every repository of theirs is no part of the one a
    /// fixture builds: a file it commits would be left out of it.
    #[test]
    fn a_fixtures_git_reads_neither_the_ignores_nor_the_attributes_of_the_person() {
        let _env = super::env_lock();
        let dir = super::TmpDir::new();
        let person = dir.join("person/git");
        std::fs::create_dir_all(&person).unwrap();
        std::fs::write(person.join("ignore"), "*\n").unwrap();
        std::fs::write(person.join("attributes"), "* marked\n").unwrap();
        let _config = super::EnvVar::set("XDG_CONFIG_HOME", dir.join("person"));
        let asked = |args: &[&str]| {
            let out = super::git().current_dir(dir.path()).args(args).output()?;
            assert!(out.status.success(), "{args:?}: {out:?}");
            Ok::<_, std::io::Error>(String::from_utf8(out.stdout).unwrap())
        };
        if asked(&["init", "-q", "repo"]).is_err() {
            skip_incapable!("skipping what a fixture's git reads: git does not run here");
            return;
        }
        std::fs::write(dir.join("repo/file"), "x").unwrap();
        let read = ["-C", "repo", "status", "--porcelain"];
        assert_eq!(asked(&read).unwrap(), "?? file\n");
        let marked = ["-C", "repo", "check-attr", "marked", "file"];
        assert_eq!(asked(&marked).unwrap(), "file: marked: unspecified\n");
    }

    /// How many capability probes `text` writes, and the line of each that starts `sbx run` through
    /// a launcher naming no directory and names none itself; the line of one whose end is not
    /// found, as an error. `sbx(&[…])` is such a launcher in a file that imports `common::sbx`, and
    /// one of the file's own making in any other.
    fn probes_without_a_directory(text: &str) -> Result<(usize, Vec<usize>), usize> {
        let mut bare = vec![
            "sbx()",
            "isolated_sbx(",
            "sbx_command(",
            "common::sbx(",
            "sbx_isolated(",
        ];
        let imports = text.split("use common::").skip(1);
        let mut imported = imports.filter_map(|rest| rest.split(';').next());
        let word = |c: char| !c.is_ascii_alphanumeric() && c != '_';
        if imported.any(|names| names.split(word).any(|name| name == "sbx")) {
            bare.push("sbx(&[");
        }
        // Built at runtime, so a file that quotes this guard does not match its needle.
        let needle = format!("probe_{}!(", "or_skip");
        let (mut read, mut lines) = (0, Vec::new());
        for (at, _) in text.match_indices(&needle) {
            let line = text[..at].matches('\n').count() + 1;
            let open = at + needle.len() - 1;
            let close = super::closing_delimiter(text.as_bytes(), open).ok_or(line)?;
            let probe = &text[open..=close];
            read += 1;
            if probe.contains("\"run\"")
                && bare.iter().any(|launcher| probe.contains(launcher))
                && !probe.contains(".current_dir(")
            {
                lines.push(line);
            }
        }
        Ok((read, lines))
    }

    /// The guard below reads each probe of a file, and the launcher a file imports by its own name.
    #[test]
    fn a_probe_is_read_by_the_launcher_it_starts() {
        let probe = |launch: &str| format!("probe_{}!(\"x\", {launch});\n", "or_skip");
        let imported = "use common::{sbx, sh};\n";
        for (text, read) in [
            ("fn a() {}\n".to_string(), Ok((0, vec![]))),
            (probe("sbx().args([\"run\"])"), Ok((1, vec![1]))),
            (
                probe("sbx().args([\"run\"]).current_dir(&p)"),
                Ok((1, vec![])),
            ),
            (probe("sbx().args([\"doctor\"])"), Ok((1, vec![]))),
            (probe("sbx(&[\"run\"])"), Ok((1, vec![]))),
            (
                format!(
                    "{imported}{}{}",
                    probe("run_in(&p)"),
                    probe("sbx(&[\"run\"])")
                ),
                Ok((2, vec![3])),
            ),
            (
                format!("use common::{{sbx_command}};\n{}", probe("sbx(&[\"run\"])")),
                Ok((1, vec![])),
            ),
            (format!("\nprobe_{}!(\"x\", (\n", "or_skip"), Err(2)),
        ] {
            assert_eq!(probes_without_a_directory(&text), read, "{text}");
        }
    }

    /// Every capability probe that starts `sbx run` through a launcher naming no directory names
    /// one of its own.
    ///
    /// `sbx run` reads the configuration of the directory it starts in, and refuses before it
    /// launches anything when that file cannot be read. A launch with no directory of its own
    /// starts where the suite runs, the crate's root, and reads the crate's own `.sbx.toml` and
    /// repository: a file being edited there turns the probe into a skip, and the test into one
    /// that did not run. The probes that go through a helper taking a project directory are left
    /// alone.
    #[test]
    fn a_launch_probe_runs_in_a_directory_of_its_own() {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut offenders = Vec::new();
        let mut read = 0;
        for file in super::files_under(&tests, &["rs"]) {
            let Some(text) = super::read_listed(&file) else {
                continue;
            };
            let name = file
                .strip_prefix(&tests)
                .expect("a file listed under `tests/`")
                .display();
            let (probes, bare) = probes_without_a_directory(&text)
                .unwrap_or_else(|line| panic!("{name}:{line}: a probe whose end is not found"));
            read += probes;
            offenders.extend(bare.iter().map(|line| format!("{name}:{line}")));
        }
        assert!(
            read > 100,
            "only {read} probes read: this looks for a macro the suites no longer call"
        );
        assert!(
            offenders.is_empty(),
            "a probe starts `sbx run` where the suite runs, so the crate's own configuration \
             decides whether the test runs: give it a directory with `current_dir`: {offenders:?}"
        );
    }

    #[test]
    fn a_fixture_name_yields_its_owner_pid_and_nothing_else_does() {
        // Both spellings, and a tag carrying its own dashes and digits.
        assert_eq!(
            super::fixture_owner_pid("sbx-test-3738169-0"),
            Some(3738169)
        );
        assert_eq!(
            super::fixture_owner_pid("r-ingr-datb-3725338-10"),
            Some(3725338)
        );
        assert_eq!(super::fixture_owner_pid("p-670023-17"), Some(670023));
        // The shared directories under the same root, which the sweep must never reach.
        assert_eq!(super::fixture_owner_pid("isolated-config"), None);
        assert_eq!(super::fixture_owner_pid("fs-isolated-config"), None);
        assert_eq!(super::fixture_owner_pid("proc-isolated-config"), None);
        // A name with only one number, or none, is not a fixture's.
        assert_eq!(super::fixture_owner_pid("scratch-12"), None);
        assert_eq!(super::fixture_owner_pid("notes"), None);
    }

    #[test]
    fn the_sweep_takes_the_trees_of_dead_runs_and_leaves_every_other_entry() {
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let dead = fixture_like(&root, "r-gpu-data-4711-3");
        let live = fixture_like(&root, "r-gpu-data-4712-3");
        let shared = root.join("isolated-config");
        std::fs::create_dir_all(&shared).unwrap();
        let proc = fake_proc(tmp.path(), &[4712]);

        super::sweep_in(&root, &proc);

        // The read-only store inside is what a plain `remove_dir_all` would have choked on.
        assert!(!dead.exists(), "a dead run's fixture was left behind");
        assert!(live.exists(), "a live run's fixture was taken");
        assert!(shared.exists(), "the shared config directory was taken");
    }

    #[test]
    fn the_sweep_reads_this_very_process_as_live() {
        // The one error that would cost a running suite its fixtures, asserted against the real
        // `/proc` rather than a written one: a fixture named after a live pid has to survive.
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let mine = fixture_like(&root, &format!("r-mine-{}-0", std::process::id()));

        super::sweep_in(&root, Path::new("/proc"));

        assert!(
            mine.exists(),
            "the sweep took the fixture of the running process"
        );
    }

    #[test]
    fn a_proc_root_with_no_self_takes_nothing() {
        // No `/proc` mounted reads every pid as gone; the sweep decides nothing from that.
        let tmp = TmpDir::new();
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let dead = fixture_like(&root, "r-gpu-data-4711-3");
        let proc = tmp.join("not-proc");
        std::fs::create_dir_all(&proc).unwrap();

        super::sweep_in(&root, &proc);

        assert!(dead.exists(), "a fixture was taken on no evidence");
    }

    #[test]
    fn a_pid_entry_that_cannot_be_read_reads_live() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let proc = fake_proc(tmp.path(), &[]);
        assert!(
            super::run_is_gone(&proc, 4711),
            "an absent entry reads as gone"
        );
        // A directory this process may not search answers `EACCES`, never `ENOENT`. Root searches
        // it regardless.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        std::fs::set_permissions(&proc, std::fs::Permissions::from_mode(0o000)).unwrap();
        let gone = super::run_is_gone(&proc, 4711);
        std::fs::set_permissions(&proc, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            !gone,
            "an entry that could not be read was taken for a dead run"
        );
    }

    #[test]
    fn the_removal_unlinks_a_symlink_and_leaves_what_it_names() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TmpDir::new();
        let outside = tmp.join("outside");
        let kept = outside.join("ro");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("payload"), b"x").unwrap();
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o555)).unwrap();
        let tree = tmp.join("tree");
        std::fs::create_dir_all(tree.join("inner/sealed")).unwrap();
        std::fs::write(tree.join("inner/sealed/file"), b"x").unwrap();
        std::fs::set_permissions(
            tree.join("inner/sealed"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("inner/link")).unwrap();

        super::force_remove(&tree);

        assert!(!tree.exists(), "the tree was left");
        assert!(
            kept.join("payload").exists(),
            "the removal followed the link"
        );
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            mode, 0o555,
            "the removal changed the mode of what the link names"
        );
    }

    /// What another test points the environment at meanwhile does not reach the listener of
    /// [`super::served_from_another_pid_namespace`], whose `python3` may read it to know whether to
    /// start: it is started once the environment is its own again.
    #[test]
    fn a_foreign_listener_starts_in_no_other_tests_environment() {
        let tmp = TmpDir::new();
        // Whether this host runs one at all is asked with nothing pinned.
        if let Err(why) = super::served_from_another_pid_namespace(&tmp.join("probe.sock")) {
            skip_incapable!("skipping the foreign listener's environment: {why}");
            return;
        }
        let socket = tmp.join("plane.sock");
        let (tell, told) = std::sync::mpsc::channel();
        let served = {
            let _env = super::env_lock();
            let _pinned = super::EnvVar::set("XDG_STATE_HOME", tmp.path());
            let served = std::thread::spawn(move || {
                let _ = tell.send(());
                super::served_from_another_pid_namespace(&socket)
            });
            // Held until the thread has had the time to start one too early.
            told.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            served
        };
        let server = served.join().unwrap().unwrap_or_else(|why| panic!("{why}"));
        let given = std::fs::read(format!("/proc/{}/environ", server.0.id())).unwrap();
        let pinned = [
            b"XDG_STATE_HOME=",
            tmp.path().as_os_str().as_encoded_bytes(),
        ]
        .concat();
        assert!(
            given.split(|b| *b == 0).all(|entry| entry != pinned),
            "the listener was given what another test pinned"
        );
    }

    /// A tree 1,800 directories deep, a read-only one a third of the way down with a second branch
    /// under it, removed on a thread with a small stack by a process that may open 256 files. Run
    /// alone by [`a_tree_deeper_than_the_stack_and_the_open_files_allow_is_removed`], since the
    /// limit is the process's; anywhere else it does nothing. The tree stays shallow enough for
    /// every path in it to resolve, which is how it is made.
    #[test]
    #[ignore = "run alone by the test that reads how it ended"]
    fn a_deep_tree_removed_with_little() {
        use std::os::unix::fs::PermissionsExt;
        super::when_run_alone(|dir| {
            let down = |from: &Path, levels: usize| {
                std::iter::repeat_n("a", levels).fold(from.to_path_buf(), |path, a| path.join(a))
            };
            let tree = Path::new(dir).join("tree");
            let read_only = down(&tree, 600);
            for branch in [down(&read_only, 1_200), down(&read_only.join("b"), 600)] {
                std::fs::create_dir_all(&branch)?;
                std::fs::write(branch.join("file"), b"x")?;
            }
            std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o555))?;
            let few = libc::rlimit {
                rlim_cur: 256,
                rlim_max: 256,
            };
            // SAFETY: `setrlimit` reads the one `rlimit` it is handed.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &few) } != 0 {
                return Err(std::io::Error::last_os_error());
            }

            let removed = tree.clone();
            std::thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn(move || super::force_remove(&removed))?
                .join()
                .expect("the removal does not panic");
            assert!(!tree.exists(), "the deep tree was left");
            Ok(())
        });
    }

    /// What removes a fixture goes to the bottom of whatever a test, or a cage it ran, left there:
    /// a level left behind keeps every one above it, in a root nothing else empties.
    #[test]
    fn a_tree_deeper_than_the_stack_and_the_open_files_allow_is_removed() {
        let ran = super::run_alone(concat!(module_path!(), "::a_deep_tree_removed_with_little"));
        assert!(
            ran.ended_well(),
            "{}: {}{}",
            ran.status,
            ran.stdout,
            ran.stderr
        );
    }

    #[test]
    fn an_empty_or_relative_variable_does_not_place_the_root() {
        use std::ffi::OsString;
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let home = Path::new("/home/u/.cache/sbx/test-tmp");
        assert_eq!(
            super::fixture_root_from(env(&[("SBX_TEST_TMPDIR", "/t"), ("HOME", "/home/u")])),
            Path::new("/t")
        );
        assert_eq!(
            super::fixture_root_from(env(&[("SBX_TEST_TMPDIR", ""), ("HOME", "/home/u")])),
            home
        );
        assert_eq!(
            super::fixture_root_from(env(&[("XDG_CACHE_HOME", "cache"), ("HOME", "/home/u")])),
            home
        );
        assert_eq!(
            super::fixture_root_from(env(&[("XDG_CACHE_HOME", ""), ("HOME", "/home/u")])),
            home
        );
        assert_eq!(
            super::fixture_root_from(env(&[("XDG_CACHE_HOME", "/c"), ("HOME", "/home/u")])),
            Path::new("/c/sbx/test-tmp")
        );
    }

    /// The fixtures of a run share one root, whatever a test does to the environment meanwhile.
    #[test]
    fn the_root_is_resolved_once() {
        let _lock = super::env_lock();
        let root = super::fixture_root();
        let _unset = ["SBX_TEST_TMPDIR", "XDG_CACHE_HOME", "HOME"].map(super::EnvVar::unset);
        assert_ne!(
            super::fixture_root_path(),
            root,
            "the environment names another root"
        );
        assert_eq!(super::fixture_root(), root);
    }

    /// A root named through a link is given by the path the link leads to, made when it is missing.
    #[test]
    fn a_root_behind_a_link_is_resolved() {
        let base = TmpDir::new();
        std::fs::create_dir(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        assert_eq!(
            super::through_no_link(base.join("link/sbx/test-tmp")),
            base.join("real/sbx/test-tmp")
        );
        assert!(base.join("real/sbx/test-tmp").is_dir());
    }

    /// What a test does to `PATH` leaves every program the others start where they find it: an
    /// entry may be added in front, and none of the run's own may go.
    #[test]
    fn a_pinned_path_keeps_the_entries_of_the_run() {
        let _lock = super::env_lock();
        let own = std::env::var_os("PATH").expect("the run has a PATH");
        let mut added = std::ffi::OsString::from("/added:");
        added.push(&own);
        drop(super::EnvVar::set("PATH", &added));
        for refused in [
            std::panic::catch_unwind(|| drop(super::EnvVar::set("PATH", "/added"))),
            std::panic::catch_unwind(|| drop(super::EnvVar::unset("PATH"))),
        ] {
            assert!(
                refused.is_err(),
                "a PATH without the run's entries is pinned"
            );
        }
        assert_eq!(std::env::var_os("PATH"), Some(own));
    }

    #[test]
    fn the_sweep_says_nothing_about_a_root_that_is_not_there() {
        // A first run on a clean machine has no root yet, and the sweep runs before anything
        // creates one.
        super::sweep_in(Path::new("/nonexistent/sbx-test-root"), Path::new("/proc"));
    }
}

#[cfg(test)]
mod skip_macro_tests {
    use super::{EnvVar, TmpDir, env_lock};

    /// A server that answers with an outage of its own, or with a quota that is spent, excuses the
    /// test; one that says there is no such file does not, nor does what sbx makes of an answer.
    #[test]
    fn a_failure_of_the_servers_is_told_from_one_of_the_test() {
        for (why, theirs) in [
            (
                "unable to download 'https://h.test/x': HTTP error 503",
                true,
            ),
            (
                "unable to download 'https://h.test/x': HTTP error 429",
                true,
            ),
            (
                "HTTP error 403: API rate limit exceeded for 192.0.2.1",
                true,
            ),
            (
                "unable to download 'https://h.test/x': HTTP error 404",
                false,
            ),
            ("parsing JSON from https://h.test/x: expected value", false),
        ] {
            assert_eq!(super::is_the_servers(why), theirs, "{why}");
        }
    }

    /// The three promises of the skip macros, asserted together because they are one contract: a
    /// skip is **recorded** so a run can report it, a host skip **fails** where the host was
    /// declared capable, and a remote skip never does — no setting on this machine makes a binary
    /// cache reachable, so enforcing it would only teach people to unset the flag.
    #[test]
    fn a_skip_is_recorded_and_only_a_host_skip_is_enforced() {
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let log = tmp.join("skips");
        let _log_var = EnvVar::set("SBX_SKIP_LOG", &log);
        let read = || std::fs::read_to_string(&log).unwrap_or_default();

        // Unset: both skip quietly, and both leave a line behind.
        let _off = EnvVar::unset("SBX_REQUIRE_CAPABLE");
        skip_incapable!("skipping a: need {}", "bwrap");
        skip_unreachable!("skipping b: the cache is unreachable");
        assert_eq!(
            read(),
            "skipping a: need bwrap\nskipping b: the cache is unreachable\n"
        );

        // `0` is how a caller says "no", and it must not read as "set".
        let _zero = EnvVar::set("SBX_REQUIRE_CAPABLE", "0");
        skip_incapable!("skipping c");
        assert!(
            read().ends_with("skipping c\n"),
            "a skip under `=0` was not recorded"
        );

        // Empty is "no" as well: the Cage workflow sets the variable empty on a run nobody armed,
        // and an empty value read as "set" would fail that run on its first host skip.
        let _empty = EnvVar::set("SBX_REQUIRE_CAPABLE", "");
        skip_incapable!("skipping c2");
        assert!(
            read().ends_with("skipping c2\n"),
            "a skip under an empty value was not recorded"
        );

        // Set: the host was supposed to manage, so a host skip is a failure — and the panic names
        // the reason, which is the whole point of failing rather than returning.
        let _on = EnvVar::set("SBX_REQUIRE_CAPABLE", "1");
        let err = std::panic::catch_unwind(|| skip_incapable!("skipping d: need nix")).unwrap_err();
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            msg.contains("skipping d: need nix"),
            "the panic did not name the reason: {msg}"
        );

        // A remote is not a host capability: still recorded, still not a failure.
        skip_unreachable!("skipping e: the registry is down");
        assert!(read().ends_with("skipping e: the registry is down\n"));
    }
}

/// `nix-instantiate`, when this host can run it: the resolved `nix` has a sibling by that name.
/// `None` is the caller's cue to `skip_incapable!`, so a run that skipped the check says so
/// instead of reporting a guard that did nothing.
pub(crate) fn nix_instantiate() -> Option<PathBuf> {
    let instantiate = crate::store::resolve_nix(None)?.with_file_name("nix-instantiate");
    instantiate.exists().then_some(instantiate)
}

/// Ask nix whether `expr` is an expression at all, and fail with nix's own error beside the text
/// when it is not. `emitter` names what produced it. The answer is the expression as nix read it,
/// each part of it in parentheses: text it accepts may say something else than was meant.
///
/// Every expression sbx hands to nix is built by substituting into a template, and what the tests
/// around those templates assert is `contains` on the pieces -- which a missing `;`, an unbalanced
/// indented-string delimiter, or an interpolation opened and not closed all leave in place. This is
/// the question none of them asks, and the emitters share it, so it is defined once here.
///
/// `--parse` is the right depth: it answers "is this an expression?" without fetching the pinned
/// nixpkgs or building anything, so it needs no network and costs milliseconds.
pub(crate) fn assert_nix_parses(instantiate: &Path, emitter: &str, expr: &str) -> String {
    let out = std::process::Command::new(instantiate)
        .args(["--parse", "-E", expr])
        .output()
        .expect("nix-instantiate runs");
    assert!(
        out.status.success(),
        "`{emitter}` emits an expression nix rejects:\n{}\n--- expression ---\n{expr}",
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("nix prints text")
}

/// Names a nixpkgs attribute may carry that nix does not read as one where they are written bare:
/// its keywords, and one that does not start as an identifier does.
pub(crate) const NAMES_NIX_DOES_NOT_READ_BARE: [&str; 13] = [
    "if", "then", "else", "assert", "with", "let", "in", "rec", "inherit", "or", "4Blocks", "12",
    "-foo",
];

/// A skip must promise only what it can keep: an off-host condition is counted, never enforced.
///
/// The enforceable macro is the one `SBX_REQUIRE_CAPABLE` turns into a failure, and `mise run
/// test-cage` sets exactly that over the suites meant to prove the cage ran. A site that spells an
/// **off-host** reason with it hands that lever a condition no host setting can make dependable: a
/// network hiccup then reads as "this host cannot sandbox", which is the single distinction the
/// task exists to make.
///
/// There is no exception for a reason that names both. A site that says "host cannot sandbox (no
/// userns/bwrap, or the base cache is unreachable)" cannot tell which half failed, so such a site
/// goes through `probe_or_skip!`, which can.
///
/// The integration suites' two gate macros are not exceptions but the property made structural: a
/// site written with `probe_or_skip!` cannot name an off-host reason, because the macro writes the
/// reason itself around the caller's label and sends a launch that failed on a download to the
/// counted macro, and a site written with `need_reachable!` reaches only the counted macro. What
/// this sweep still reads is every skip written out by hand.
#[test]
fn an_off_host_skip_is_never_written_with_the_enforceable_macro() {
    // Built at runtime, so this file does not match its own needle.
    let needle = format!("skip_{}!(", "incapable");
    const OFF_HOST: [&str; 6] = [
        "is unreachable",
        "download fault",
        "flake upstream",
        "offline",
        "did not resolve",
        "did not provision",
    ];
    let mut offenders = Vec::new();
    let mut scanned = 0;
    for (rel, text) in crate_and_test_sources() {
        let mut from = 0;
        while let Some(at) = text[from..].find(&needle) {
            let call = from + at + needle.len();
            from = call;
            // The reason is the first string literal of the call, which rustfmt may have put on
            // the next line. Read it raw: an escaped quote inside it would end it early, and a
            // reason that quotes a command's own error is exactly where that happens.
            let Some(open) = text[call..].find('"') else {
                continue;
            };
            let start = call + open + 1;
            let mut end = start;
            let bytes = text.as_bytes();
            while end < bytes.len() && (bytes[end] != b'"' || bytes[end - 1] == b'\\') {
                end += 1;
            }
            let reason = &text[start..end.min(text.len())];
            scanned += 1;
            if OFF_HOST.iter().any(|o| reason.contains(o)) {
                let line = text[..start].lines().count();
                offenders.push(format!("{rel}:{line}: {reason}"));
            }
        }
    }
    // The sweep is worth nothing if it found nothing to read, which a moved macro or a renamed
    // directory would produce in silence.
    assert!(
        scanned > 50,
        "the sweep read only {scanned} enforceable skips: it is looking in the wrong place"
    );
    assert!(
        offenders.is_empty(),
        "these skips name a condition outside the host, so they must not be enforceable \
         (use the counted macro instead):\n{}",
        offenders.join("\n")
    );
}

/// A build that fails while the cache answers is run twice and then fails the test, and only one
/// that fails with the cache out of reach is skipped: an error alone never excuses the test.
#[test]
fn a_failed_build_is_the_networks_only_while_the_cache_is_out_of_reach() {
    // What each attempt answers, whether the cache is reached after each, the verdict, and how many
    // attempts it took.
    let cases: [(&[bool], &[bool], &str, usize); 6] = [
        (&[true], &[], "done", 1),
        (&[false, true], &[true], "done", 2),
        (&[false], &[false], "out of reach", 1),
        (&[false, false], &[true, false], "out of reach", 2),
        (&[false, false], &[true, true], "failed", 2),
        (&[false, false, true], &[true, true, true], "failed", 2),
    ];
    for (builds, answers, verdict, runs) in cases {
        let (tried, asked) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
        let next = |of: &[bool], at: &std::cell::Cell<usize>| {
            at.set(at.get() + 1);
            of[at.get() - 1]
        };
        let got = attempted(
            || match next(builds, &tried) {
                true => Ok(()),
                false => Err(std::io::Error::other("nix build failed")),
            },
            || next(answers, &asked),
        );
        let named = match got {
            Attempted::Done(()) => "done",
            Attempted::OutOfReach(_) => "out of reach",
            Attempted::Failed(_) => "failed",
        };
        assert_eq!(
            (named, tried.get()),
            (verdict, runs),
            "{builds:?} {answers:?}"
        );
    }
}

/// No test may give up in silence: a skip has to go through the macros, never through a bare
/// print.
///
/// A hand-written print plus `return` (`eprintln!`, or sbx's own `errln!` and `outln!`, which are
/// `eprint!` and `print!` under test) is what the harness counts as a pass and what it then
/// swallows, so a suite can report green for work it never did. The macros make that skip a
/// recorded event and, for a host capability, an enforceable one. This sweep is what keeps the
/// next one from being written by hand again.
///
/// What it cannot catch, and the limit is real: a test that returns early with **no message at
/// all** is invisible to any grep. This guards the shape that exists, not the shape nobody has
/// written yet.
#[test]
fn no_test_gives_up_through_a_bare_print() {
    let mut offenders = Vec::new();
    let mut macro_uses = 0;
    let mut files = 0;
    for (rel, text) in crate_and_test_sources() {
        files += 1;
        macro_uses += text.matches("skip_incapable!(").count();
        macro_uses += text.matches("skip_unreachable!(").count();
        for line in skips_printed_by_hand(&text) {
            offenders.push(format!("{rel}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "these tests skip through a bare print, so the harness counts them passed and hides the \
         message: {offenders:?} — use `skip_incapable!` (the host lacks something) or \
         `skip_unreachable!` (a remote does), from `src/testskip.rs`"
    );
    // The preconditions, asserted rather than assumed: a sweep that read nothing, or a tree that
    // stopped skipping altogether, would pass while guarding nothing.
    assert!(files > 100, "the sweep read only {files} source files");
    assert!(
        macro_uses > 100,
        "only {macro_uses} skip macro uses — has the sweep gone stale?"
    );
}

/// The lines of `text` that print a skip by hand: a print macro opened on a message whose first word
/// says so, in either case. The message is looked for past the line break rustfmt puts after the
/// parenthesis of a call too long for one line.
fn skips_printed_by_hand(text: &str) -> Vec<usize> {
    let call =
        regex::Regex::new(r#"\b(?:eprint|eprintln|print|println|errln|outln)!\(\s*"(?i:skip)"#)
            .expect("the print pattern compiles");
    call.find_iter(text)
        .map(|found| text[..found.start()].matches('\n').count() + 1)
        .collect()
}

/// Each way a skip is printed by hand, and what is left alone. Built with `format!`, so this file
/// does not carry the shape the guard sweeps for.
#[test]
fn a_skip_printed_by_hand_is_read_in_each_way_it_is_written() {
    for (name, open, word) in [
        ("eprintln", "(", "skipping: no nix"),
        ("println", "(", "skip: no nix"),
        ("errln", "(", "SKIP no nix"),
        (
            "outln",
            "(\n            ",
            "skipping {name}: a message rustfmt moved",
        ),
        ("eprint", "(\n\n", "Skipped, no nix"),
    ] {
        let text = format!("fn a() {{\n    {name}!{open}\"{word}\");\n}}\n");
        assert_eq!(skips_printed_by_hand(&text), [2], "{text}");
    }
    for (name, word) in [("eprintln", "no skip here"), ("panic", "skipping")] {
        let text = format!("{name}!(\"{word}\");\n");
        assert!(skips_printed_by_hand(&text).is_empty(), "{text}");
    }
}

/// Every fixture tree is rooted outside the workspace, and stays there.
///
/// The root moved out for a reason that is invisible from inside a test: a language server watching
/// the repository spends one inotify watch per directory, one run of the cage suites leaves hundreds
/// of thousands of them, and what runs out of `max_user_watches` first is systemd — which then loses
/// the cgroup watches a transient scope needs to learn its cage emptied, so the scope is never
/// collected. Nothing in a suite fails when its fixtures land in the workspace instead; the cost
/// arrives later, somewhere else, as scopes that will not die.
///
/// That is the shape this sweep exists for. The hole was closed once by moving twenty-one roots to
/// one definition, and closing it took editing a single file — so re-opening it takes editing a
/// single file too. Since then the twenty-one `TmpDir` declarations behind those roots have
/// themselves collapsed to two, one per half of the suite, so what this sweep now guards is that no
/// third one appears with a root of its own.
///
/// Two shapes are refused. A file that declares its own `TmpDir` without reaching [`fixture_root`]
/// has a root of its own, wherever it points today; and a line of code naming the in-workspace tree
/// outright has one whether or not it declares a type. Prose may still name it — a comment
/// explaining where fixtures used to live is not a fixture.
///
/// A third refusal points the other way, at this test rather than at the tree: an exception that no
/// longer excuses anything fails too, so the list holds none whose reason has gone stale.
#[test]
fn every_fixture_root_is_the_shared_one() {
    // Empty, and meant to stay so. A suite that must root its fixtures in the workspace is named
    // here rather than exempted by a pattern, so an entry is a decision someone writes down — and
    // the sweep below refuses an entry that no longer excuses anything, because a rule about a file
    // that has since been fixed is one the next reader trusts.
    const ROOTED_IN_THE_WORKSPACE: &[&str] = &[];

    // Assembled at runtime, so this file does not match its own needle.
    let in_workspace = format!("target/{}", "test-tmp");
    let (mut own_root, mut hardcoded, mut declaring, mut reaching, mut files) =
        (Vec::new(), Vec::new(), 0, 0, 0);
    let mut used_exception = std::collections::BTreeSet::new();

    for (rel, text) in crate_and_test_sources() {
        files += 1;
        let excused = ROOTED_IN_THE_WORKSPACE.contains(&rel.as_str());

        // Counted apart: a file that *reaches* a fixture tree names `TmpDir`, whether it
        // declares the type or uses the shared one. The precondition below rests on that count
        // rather than on the number of declarations, which is now two by design.
        if text.contains("TmpDir") {
            reaching += 1;
        }
        if text.contains("struct TmpDir") {
            declaring += 1;
            if !text.contains("fixture_root()") {
                if excused {
                    used_exception.insert(rel.clone());
                } else {
                    own_root.push(rel.clone());
                }
            }
        }
        for (n, line) in text.lines().enumerate() {
            // Prose may name the old location; code may not.
            if line.trim_start().starts_with("//") || !line.contains(&in_workspace) {
                continue;
            }
            if excused {
                used_exception.insert(rel.clone());
            } else {
                hardcoded.push(format!("{rel}:{}", n + 1));
            }
        }
    }

    assert!(
        own_root.is_empty(),
        "these suites declare a fixture directory without reaching `fixture_root()`, so their trees \
         land wherever that declaration points — and a tree inside the workspace is watched by \
         whatever language server is open on it: {own_root:?} — `include!(\"../src/testroot.rs\")` \
         and build the root from `fixture_root()`"
    );
    assert!(
        hardcoded.is_empty(),
        "these lines build a fixture path inside the workspace by name, which no `SBX_TEST_TMPDIR` \
         can move: {hardcoded:?} — root them at `fixture_root()` instead"
    );
    // An exception that no longer excuses anything is worse than none: it reads as a rule about a
    // file that has since been fixed, and the next reader trusts it.
    let stale: Vec<&str> = ROOTED_IN_THE_WORKSPACE
        .iter()
        .copied()
        .filter(|named| !used_exception.contains(*named))
        .collect();
    assert!(
        stale.is_empty(),
        "these files are excused from rooting their fixtures outside the workspace but no longer \
         need it: {stale:?} — drop them from the list"
    );
    // The preconditions, asserted rather than assumed: a sweep that read nothing, or one that
    // stopped recognising how a fixture directory is declared, would pass while guarding nothing.
    assert!(files > 100, "the sweep read only {files} source files");
    // Two declarers by design — `testutil` for the unit tests, `tests/common/fixture.rs` for the
    // integration ones — so counting declarations would now assert almost nothing. What has to stay
    // large is the number of files that reach a fixture tree at all: that is the population this
    // rule governs, and a sweep that stopped recognising them would pass while guarding nothing.
    assert!(
        declaring >= 2,
        "only {declaring} files declare a fixture directory — has the sweep gone stale?"
    );
    assert!(
        reaching >= 80,
        "only {reaching} files reach a fixture tree — has the sweep gone stale?"
    );
}

/// A path whose first component is `..`, joined onto another, reaches outside it.
///
/// Everywhere this codebase takes such a name from a caller it refuses it: `reap_one` answers
/// `NotFound` for `../victim` rather than delete a sibling of `projects/`, and a `[cage] timezone`
/// of `../escaped` falls back to the default rather than become a link target. The one place the
/// shape survived was the *writing* side of a test, where nothing refuses anything — and a test
/// that writes through `..` writes outside its own fixture.
///
/// What that leaves behind is not swept by [`TmpDir`]'s drop, which removes only the directory it
/// made. It carries no pid, so nothing reclaiming a killed run's trees can tell it from a live
/// one's. And every process running the suite writes that one absolute path at the same moment.
///
/// The rule is narrow, and worth stating as exactly what it is: **no line of code joins or pushes a
/// literal whose first component is `..`**, and a file named `...toml`, which begins with the same
/// two dots and leaves nothing, is not one. A traversal assembled any other way — through
/// [`Path::parent`], a `format!`, or a `PathBuf` built up piece by piece — walks past this sweep
/// untouched. Prose may still name the shape; a comment describing a traversal is not one.
#[test]
fn nothing_joins_a_path_that_traverses_out_of_the_one_it_is_joined_to() {
    // Assembled at runtime, so this file does not match its own needles.
    // `..` as the literal's first component: followed by a separator or by the literal's end.
    let needles: Vec<String> = [".join(\"", ".push(\""]
        .iter()
        .flat_map(|call| ["/", "\""].map(|end| format!("{call}{}{end}", "..")))
        .collect();
    let offends = |line: &str| {
        !line.trim_start().starts_with("//") && needles.iter().any(|n| line.contains(n.as_str()))
    };

    // The predicate answers both ways before it is trusted on the tree: one that recognised nothing,
    // and one that flagged the prose as well, both report an empty list from a clean sweep.
    let joined = format!(
        "std::fs::write(db.path().join(\"{}/escaped\"), b\"x\").unwrap();",
        ".."
    );
    let pushed = format!("let mut d = base.clone(); d.push(\"{}\");", "..");
    let prose = format!(
        "// a sibling of the base that `p.join(\"{}/victim\")` would reach",
        ".."
    );
    assert!(
        offends(&joined),
        "the sweep no longer sees the shape it exists for"
    );
    assert!(
        offends(&pushed),
        "the sweep sees only one of the two spellings"
    );
    assert!(!offends(&prose), "prose naming the shape is not the shape");
    let dotted_name = format!("let f = dir.join(\"{}.toml\");", "..");
    assert!(
        !offends(&dotted_name),
        "a file name that begins with two dots is not a traversal"
    );

    let (mut traversing, mut files) = (Vec::new(), 0);
    for (rel, text) in crate_and_test_sources() {
        files += 1;
        for (n, line) in text.lines().enumerate() {
            if offends(line) {
                traversing.push(format!("{rel}:{}", n + 1));
            }
        }
    }

    assert!(
        traversing.is_empty(),
        "these lines build a path that begins by leaving the directory it is joined to: \
         {traversing:?} — in a test that means writing outside its own fixture, into a tree every \
         other process running the suite shares and no cleanup owns. Give the traversal a target \
         the fixture holds, the way `gc.rs` gives `../victim` a sibling of its own `projects/`"
    );
    // The precondition, asserted rather than assumed: a sweep that read nothing passes silently.
    assert!(files > 100, "the sweep read only {files} source files");
}

/// The shell task that reclaims fixtures says where its rule is written.
///
/// `mise run clean-fixtures` applies the same test as [`sweep_in`] — a fixture's name ends in
/// `<pid>-<counter>`, and a live pid keeps its tree — from a shell, because the automatic sweep
/// only runs when a test binary asks for the root and the disk is sometimes wanted back without
/// starting one. Two spellings of one rule is a drift risk, and what makes it survivable is that
/// the shell copy names the definition it mirrors: a reader who changes the naming has a thread to
/// pull. This refuses the task that stops naming it.
#[test]
fn the_fixture_cleanup_task_names_the_rule_it_mirrors() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("mise.toml")).expect("read mise.toml");
    let (_, task) = text
        .split_once("[tasks.clean-fixtures]")
        .expect("mise.toml no longer carries a `clean-fixtures` task");
    let task = task.split("\n[tasks.").next().expect("the task has an end");
    for needle in ["sweep_in", "src/testroot.rs"] {
        assert!(
            task.contains(needle),
            "the `clean-fixtures` task no longer names `{needle}`, so nothing ties its rule to the \
             one the test harness applies"
        );
    }
}

/// The cage suites are named in two places, and the two have to agree.
///
/// `mise run test-cage` and the `Cage` workflow both run the suites that carry a capability skip,
/// and both write the list out rather than globbing it, so that a new suite carrying a skip is a
/// deliberate addition instead of a silent omission. That decision costs a second copy, and a
/// second copy of a version or a list is how the two drift: the same shape, one level down, once
/// let a published binary be linked by a toolchain three major versions from the one this
/// repository resolved, with nothing failing to say so.
///
/// So the copy is allowed and the drift is not. What this refuses is the two lists differing, in
/// either direction: a suite the task runs and the workflow does not is coverage that only exists
/// on someone's machine, and one the workflow runs and the task does not is a failure nobody can
/// reproduce locally.
#[test]
fn the_cage_suites_are_the_same_list_in_the_task_and_the_workflow() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    // Assembled at runtime, so this file does not match its own needle.
    let needle = format!("for {} in ", "suite");

    let listed = |rel: &str| -> Vec<String> {
        let text =
            std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let line = text
            .lines()
            .find(|l| l.contains(&needle))
            .unwrap_or_else(|| panic!("{rel} no longer names the suites with `{needle}`"));
        let (_, rest) = line.split_once(&needle).expect("the needle is in the line");
        let names = rest.split(';').next().unwrap_or("");
        names
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };

    let task = listed("mise.toml");
    let workflow = listed(".github/workflows/cage.yml");

    assert_eq!(
        task, workflow,
        "`mise run test-cage` and the `Cage` workflow run different suites — the one missing from \
         either side is coverage that exists in only one place"
    );
    // The precondition, asserted rather than assumed: two empty lists are equal, and a sweep that
    // stopped recognising the shape would report agreement it never checked.
    assert!(
        task.len() >= 10,
        "only {} suites were read — has the list moved?",
        task.len()
    );
}

/// The lines under the top-level key `key` of a workflow, up to the next top-level key.
fn workflow_block<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    text.lines()
        .skip_while(|line| line.trim_end() != format!("{key}:"))
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with([' ', '#']))
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

/// Whether one branch cancels this workflow's run for another: it runs on a push to any branch or
/// on a pull request, whichever branch that one comes from, cancels the run in progress of its
/// concurrency group, and names that group without the ref. A workflow that names no group cancels
/// nothing.
fn cancels_another_branchs_run(text: &str) -> bool {
    let on = workflow_block(text, "on");
    let on_a_pull_request = on.iter().any(|line| line.trim_end() == "  pull_request:");
    let mut push = on
        .into_iter()
        .skip_while(|line| line.trim_end() != "  push:");
    let on_a_push = push.next().is_some();
    let narrowed = push
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .any(|line| ["    branches:", "    tags:"].contains(&line.trim_end()));
    let concurrency = workflow_block(text, "concurrency");
    let cancels = concurrency
        .iter()
        .any(|line| line.trim() == "cancel-in-progress: true");
    let per_ref = concurrency
        .iter()
        .any(|line| line.trim_start().starts_with("group:") && line.contains("github.ref"));
    (on_a_pull_request || (on_a_push && !narrowed)) && cancels && !per_ref
}

/// A branch's run is cancelled by that branch's next push, never by another branch's: a bot that
/// rebases its own branch on a push would otherwise cancel the run that push had just started, and
/// leave the commit unjudged.
#[test]
fn no_workflow_lets_one_branch_cancel_the_run_of_another() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut read = 0;
    for entry in std::fs::read_dir(&dir).expect("the workflows are listed") {
        let path = entry.expect("a workflow entry").path();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} is readable: {e}", path.display()));
        // The shape the reader goes by, asserted on every file: one it does not recognise would
        // pass unread.
        assert!(
            !workflow_block(&text, "on").is_empty(),
            "{} writes `on:` in a form this test does not read",
            path.display()
        );
        assert!(
            !cancels_another_branchs_run(&text),
            "{} runs for any branch and cancels the run in progress of a group every \
             branch shares: name `github.ref` in the group",
            path.display()
        );
        read += 1;
    }
    assert!(read >= 5, "only {read} workflows were read");
}

/// Each condition of [`cancels_another_branchs_run`] is needed: the shared group is a defect only
/// where any branch starts the workflow and the run in progress is cancelled.
#[test]
fn a_shared_group_is_refused_only_where_any_branch_can_cancel_it() {
    let workflow = |on: &str, group: &str, cancel: &str| {
        format!(
            "on:\n{on}\nconcurrency:\n  group: {group}\n  cancel-in-progress: {cancel}\n\njobs:\n"
        )
    };
    let any = "  push:\n    paths:\n      - src/**\n";
    for (on, group, cancel, refused) in [
        (any, "build", "true", true),
        ("  push:\n", "build", "true", true),
        (any, "build-${{ github.ref }}", "true", false),
        (any, "build", "false", false),
        ("  schedule:\n    - cron: x\n", "build", "true", false),
        (
            "  push:\n    branches:\n      - main\n",
            "build",
            "true",
            false,
        ),
        ("  push:\n    tags:\n      - v1\n", "build", "true", false),
        ("  pull_request:\n", "build", "true", true),
        ("  pull_request:\n", "pr-${{ github.ref }}", "true", false),
        (
            "  push:\n    branches:\n      - main\n  pull_request:\n",
            "build",
            "true",
            true,
        ),
        (
            "  push:\n  schedule:\n    branches:\n",
            "build",
            "true",
            true,
        ),
    ] {
        let text = workflow(on, group, cancel);
        assert_eq!(cancels_another_branchs_run(&text), refused, "{text}");
    }
    assert!(!cancels_another_branchs_run("on:\n  push:\n\njobs:\n"));
}

#[cfg(test)]
mod helper_tests {
    use super::*;

    #[test]
    fn a_shell_word_reads_back_as_the_bytes_of_its_path() {
        use std::os::unix::ffi::OsStrExt as _;
        for bytes in [
            &b"/r/sp ace/q\"b\\s/it's/pc%41"[..],
            b"/r/nu\xff8/\xc3\xa9\xfe",
            b"\x80",
            b"",
        ] {
            let path = Path::new(OsStr::from_bytes(bytes));
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("printf %s {}", sh_word(path)))
                .output()
                .expect("/bin/sh runs");
            assert_eq!(
                (out.status.success(), out.stdout.as_slice()),
                (true, bytes),
                "{path:?} read back otherwise, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn a_variable_is_pinned_only_under_the_lock() {
        const KEY: &str = "SBX_TEST_PINNED_UNDER_THE_LOCK";
        let unlocked = std::thread::spawn(|| {
            std::panic::catch_unwind(|| EnvVar::set(KEY, "x")).is_err()
                && std::panic::catch_unwind(|| EnvVar::unset(KEY)).is_err()
        });
        assert!(
            unlocked.join().unwrap(),
            "a variable was pinned without the lock"
        );
        let _lock = env_lock();
        let _pinned = EnvVar::set(KEY, "x");
        assert_eq!(std::env::var(KEY).as_deref(), Ok("x"));
    }

    #[test]
    fn a_leftover_under_the_fixtures_name_is_emptied_before_it_is_used() {
        let base = TmpDir::new();
        let d = base.join("sbx-test-1-0");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub/stale"), b"from a dead run").unwrap();
        create_afresh(&d);
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            0,
            "the leftover kept its contents"
        );
    }

    #[test]
    fn a_name_that_leaves_the_fixture_is_refused() {
        let base = TmpDir::new();
        assert_eq!(base.join("a/./b"), base.path().join("a/./b"));
        for name in ["../escape", "a/../../escape", "/etc/passwd"] {
            let refused =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| base.join(name)));
            assert!(refused.is_err(), "`{name}` was joined");
        }
    }

    #[test]
    fn a_needle_without_its_parenthesis_is_refused() {
        assert!(calls_function("x = memfd::write(fd)", "memfd::write("));
        assert!(!calls_function("x = my_write(fd)", "write("));
        let refused = std::panic::catch_unwind(|| calls_function("write_all(b)", "write"));
        assert!(refused.is_err(), "a bare name was taken as a needle");
    }

    #[test]
    fn a_trickle_refuses_a_size_that_would_end_the_stream_early() {
        use std::io::Read as _;
        let mut out = Vec::new();
        Trickle::new(b"abcdef", vec![2, 1], vec![true, false])
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"abcdef");
        for (sizes, interrupts) in [
            (vec![1, 0], vec![false]),
            (vec![], vec![false]),
            (vec![1], vec![]),
        ] {
            let refused = std::panic::catch_unwind(|| Trickle::new(b"ab", sizes, interrupts));
            assert!(refused.is_err(), "an unreadable rotation was taken");
        }
    }

    #[test]
    fn a_tree_that_cannot_be_listed_fails_the_fingerprint() {
        let base = TmpDir::new();
        std::fs::write(base.join("f"), b"four").unwrap();
        assert_eq!(fingerprint(base.path()), vec![(PathBuf::from("f"), 4)]);
        let missing = base.join("missing");
        assert!(std::panic::catch_unwind(|| fingerprint(&missing)).is_err());
    }

    /// The three shapes a cut at the last `#[cfg(test)]` reads wrong: a mention of the attribute in
    /// text, production code after the test module, and a test module that gates an item of its
    /// own.
    #[test]
    fn the_production_half_takes_out_test_modules_where_they_stand() {
        let quoted = "fn a() {}\nconst S: &str = \"#[cfg(test)]\";\nfn b() {}\n";
        assert_eq!(production_half(quoted), quoted);
        assert!(matches!(production_half(quoted), Cow::Borrowed(_)));

        let after = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nfn b() {}\n";
        assert_eq!(production_half(after), "fn a() {}\nfn b() {}\n");

        let nested = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n    #[cfg(test)]\n    \
                      fn u() {}\n    #[cfg(test)]\n    mod inner {\n    }\n}\n";
        assert_eq!(production_half(nested), "fn a() {}\n");

        let gated_items = "#[cfg(test)]\nuse x::y;\nfn a() {}\n#[cfg(test)]\n#[allow(dead_code)]\n\
                           pub(super) mod t {\n    fn t() {}\n}\n";
        assert_eq!(
            production_half(gated_items),
            "#[cfg(test)]\nuse x::y;\nfn a() {}\n"
        );
    }

    /// A wait that fails is a failed test, never a child that exited 0: `waitpid` on a process the
    /// test did not fork answers `ECHILD`, and a status left at its initial `0` reads as a clean
    /// exit.
    #[test]
    #[should_panic(expected = "failed")]
    fn a_wait_that_fails_fails_the_test() {
        reap(std::process::id() as libc::pid_t);
    }

    /// A listener closed here that a fork still holds a copy of takes a connect until the copy is
    /// gone, and is waited for.
    #[test]
    fn a_closed_listener_a_fork_still_holds_is_waited_for() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let dir = TmpDir::new();
        let sock = dir.join("held");
        let listener = UnixListener::bind(&sock).unwrap();
        // The copy a child holds from its fork to its exec.
        let copy = listener.try_clone().unwrap();
        drop(listener);
        assert!(
            UnixStream::connect(&sock).is_ok(),
            "the copy takes a connect"
        );
        let held = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(copy);
        });
        once_refused(&sock);
        let refused = UnixStream::connect(&sock).map(drop).map_err(|e| e.kind());
        held.join().unwrap();
        assert_eq!(refused, Err(std::io::ErrorKind::ConnectionRefused));
    }

    /// A socket name that refuses a connect is waited past until a listener takes one, and a server
    /// that is gone is not waited on for the whole bound. A socket left at the name with nothing
    /// listening refuses a connect as a server's does between its `bind` and its `listen`.
    #[test]
    fn a_name_that_refuses_is_waited_past_until_a_listener_takes_the_connection() {
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, Instant};
        let dir = TmpDir::new();
        let sock = dir.join("server");
        leave_stale_socket(&sock);
        let serving_after = Duration::from_millis(300);
        let started = Instant::now();
        let server = {
            let sock = sock.clone();
            std::thread::spawn(move || {
                std::thread::sleep(serving_after);
                std::fs::remove_file(&sock).unwrap();
                UnixListener::bind(&sock).unwrap()
            })
        };
        assert!(accepts_within(&sock, Duration::from_secs(10), || true));
        assert!(
            started.elapsed() >= serving_after,
            "the wait ended on the name, before any listener took the connection: {:?}",
            started.elapsed()
        );
        let _listener = server.join().unwrap();

        let started = Instant::now();
        assert!(!accepts_within(
            &sock.with_extension("gone"),
            Duration::from_secs(10),
            || false
        ));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a server that is gone held the wait for {:?}",
            started.elapsed()
        );
    }

    /// A process let go of by its test ends, and so does the one it started.
    #[test]
    fn a_spawned_process_goes_with_what_it_started() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        // Nothing of this process's: one that outlived it would hold its output open.
        let started = Command::new("sh")
            .args(["-c", "sleep 300 & wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let started = Spawned(started.unwrap());
        let parent = started.id();
        let by = Instant::now() + Duration::from_secs(30);
        let (pid, start) = loop {
            if let [below] = crate::session::descendants(parent)[..] {
                break below;
            }
            assert!(Instant::now() < by, "the shell never started its own");
            std::thread::sleep(Duration::from_millis(5));
        };
        drop(started);
        assert!(!Path::new(&format!("/proc/{parent}")).exists());
        while crate::session::incarnation_is_live(pid, start) {
            assert!(
                Instant::now() < by,
                "{pid} outlived the one that started it"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A parenthesis is closed by the one that matches it, counted like a brace: a `)` inside a
    /// string or a character literal closes nothing, and a nested call is passed over whole.
    #[test]
    fn a_parenthesis_is_closed_by_the_one_that_matches_it() {
        let text = "call(\"a ) b\", g(1), ')') tail";
        let close = closing_delimiter(text.as_bytes(), text.find('(').unwrap());
        assert_eq!(close.map(|at| &text[at..]), Some(") tail"));
    }

    /// A bracket is closed by the one that matches it: a `]` inside a string closes nothing, and a
    /// nested slice is passed over whole.
    #[test]
    fn a_bracket_is_closed_by_the_one_that_matches_it() {
        let text = "&[&[\"a ] b\"], &[\"c\"]] tail";
        let close = closing_delimiter(text.as_bytes(), text.find('[').unwrap());
        assert_eq!(close.map(|at| &text[at..]), Some("] tail"));
    }

    /// A function's body runs to the brace that closes its own. A line holding a lone `}` inside a
    /// multi-line string, which a search for the first `\n}\n` took for the function's end, does
    /// not end it, and what follows that line is still read; the next function is not.
    #[test]
    fn a_function_body_ends_at_its_own_closing_brace() {
        let source = "fn other() {}\n\nfn target(x: u8) {\n    let s = \"\n}\n\";\n    tail();\n}\n\n\
                      fn after() { never(); }\n";
        let body = function_body(source, "fn target(").expect("the body");
        assert!(body.contains("tail();"), "the body was cut short: {body:?}");
        assert!(
            !body.contains("never"),
            "the body ran past its end: {body:?}"
        );
        assert!(body.starts_with('{') && body.ends_with('}'), "{body:?}");
        assert_eq!(function_body(source, "fn absent("), None);
    }

    /// The lines of `text` where a function that calls one of the walks reads a file with the error
    /// dropped: into a default, into an `Option`, through a closure that ignores it, or by a pattern
    /// that keeps the `Ok` alone. A read elsewhere in the file, of a log or a `/proc` entry, is not
    /// a guard's, and is not counted.
    fn reads_that_drop_the_error(text: &str) -> std::collections::BTreeSet<usize> {
        // In pieces, so the guard that sweeps the crate with this, which calls a walk itself, holds
        // no read of its own to find.
        let read = concat!("read_to", "_string(");
        let walks = ["crate_sources(", "cli_sources(", "files_under("];
        let dropped = [".unwrap_or_default()", ".ok()", ".unwrap_or_else(|_|"];
        let bytes = text.as_bytes();
        let mut lines = std::collections::BTreeSet::new();
        for (at, _) in text.match_indices("fn ") {
            if at > 0 && matches!(bytes[at - 1], b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9') {
                continue;
            }
            // The body opens at the first brace outside the signature's parentheses and brackets,
            // since an array type in it (`[u8; 4]`) holds a `;` of its own; a declaration without a
            // body, in a trait or an `extern` block, ends at a `;` instead.
            let mut depth = 0usize;
            let Some(open) = text[at..]
                .bytes()
                .position(|b| match b {
                    b'(' | b'[' => {
                        depth += 1;
                        false
                    }
                    b')' | b']' => {
                        depth = depth.saturating_sub(1);
                        false
                    }
                    b'{' | b';' => depth == 0,
                    _ => false,
                })
                .map(|n| at + n)
            else {
                continue;
            };
            if bytes[open] != b'{' {
                continue;
            }
            let Some(close) = closing_delimiter(bytes, open) else {
                continue;
            };
            let body = &text[open..=close];
            if !walks.iter().any(|walk| calls_function(body, walk)) {
                continue;
            }
            for (at_read, _) in body.match_indices(read) {
                let Some(end) = closing_delimiter(body.as_bytes(), at_read + read.len() - 1) else {
                    continue;
                };
                let after = body[end + 1..].trim_start();
                let line = body[..at_read].rsplit('\n').next().unwrap_or_default();
                let before_path =
                    line.trim_end_matches(|c: char| c.is_alphanumeric() || "_:".contains(c));
                let keeps_ok = line.contains("Ok(") && before_path.trim_end().ends_with('=');
                if keeps_ok || dropped.iter().any(|form| after.starts_with(form)) {
                    lines.insert(text[..open + at_read].matches('\n').count() + 1);
                }
            }
        }
        lines
    }

    /// The `time_t` alias of the `libc` crate is named only on a line that allows its deprecation.
    ///
    /// musl's bindings deprecate the alias while its width changes, so naming it warns in the musl
    /// build, which the glibc lint never compiles: no local gate sees that warning. A use that
    /// needs the exact FFI type allows the notice on its own line, as `format_log_time` does in
    /// `main`; any other converts by inference. The integration tests are read with the crate's
    /// sources, since the musl build compiles both.
    #[test]
    fn the_deprecated_time_t_alias_is_named_only_where_its_notice_is_allowed() {
        // Built at runtime, so this file does not match its own needle.
        let needle = format!("libc::{}", "time_t");
        let root = format!("{}/", env!("CARGO_MANIFEST_DIR"));
        let mut offenders = Vec::new();
        let mut files = crate_sources();
        files.extend(files_under(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"),
            &["rs"],
        ));
        for file in files {
            let Some(text) = read_listed(&file) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            for (n, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with("//") || !line.contains(&needle) {
                    continue;
                }
                let above = lines[..n].iter().map(|l| l.trim()).rfind(|l| !l.is_empty());
                if above != Some("#[allow(deprecated)]") {
                    let name = file.display().to_string();
                    offenders.push(format!("{}:{}", name.trim_start_matches(&root), n + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "the deprecated `time_t` alias is named where the musl build warns on it: convert by \
             inference (`as _`), or allow the notice on that line: {offenders:?}"
        );
    }

    /// A guard that walks the tree reads each file the walk listed through [`read_listed`], so a
    /// file it cannot read fails it by name.
    ///
    /// A guard counts offenders in the text it read, and no text holds none: one that turns a
    /// failed read into an empty string, or into no file at all, passes on that file in silence,
    /// which is what [`read_listed`] refuses.
    #[test]
    fn a_guard_that_walks_the_tree_fails_on_a_file_it_cannot_read() {
        let root = format!("{}/", env!("CARGO_MANIFEST_DIR"));
        let mut offenders = Vec::new();
        for file in crate_sources() {
            let Some(text) = read_listed(&file) else {
                continue;
            };
            let relative = file.display().to_string().replacen(&root, "", 1);
            offenders.extend(
                reads_that_drop_the_error(&text)
                    .into_iter()
                    .map(|line| format!("{relative}:{line}")),
            );
        }
        assert!(
            offenders.is_empty(),
            "a guard that walks the tree reads a file it listed with the error dropped, so a file \
             it cannot read passes as one with nothing to report; read it with \
             `testutil::read_listed`: {offenders:?}"
        );
    }

    /// Each form that drops a read's error is found on its own, on the line of the read, in a
    /// function that walks the tree; none is found where the error fails the guard, or where the
    /// function walks nothing.
    #[test]
    fn every_form_that_drops_a_reads_error_is_found() {
        let read = concat!("std::fs::read_to", "_string(&file)");
        let dropping = [
            format!("let t = {read}.unwrap_or_default();"),
            format!("let t = {read}\n            .unwrap_or_default();"),
            format!("let t = {read}.ok()?;"),
            format!("let t = {read}.unwrap_or_else(|_| String::new());"),
            format!("let Ok(t) = {read} else {{ continue; }};"),
            format!("if let Ok(t) = {read} {{ take(t); }}"),
        ];
        // Each walk, and a signature whose array type holds a `;` of its own.
        let walks = [
            "crate_sources()",
            "cli_sources()",
            "files_under(&dir, &[\"rs\"])",
        ];
        let signatures = ["fn guard()", "fn guard(needles: [&str; 2])"];
        for statement in &dropping {
            for walk in walks {
                for signature in signatures {
                    let source = format!(
                        "{signature} {{\n    for file in {walk} {{\n        {statement}\n    }}\n}}\n"
                    );
                    assert_eq!(
                        reads_that_drop_the_error(&source),
                        std::collections::BTreeSet::from([3]),
                        "{source}"
                    );
                }
            }
            let elsewhere = format!("fn other() {{\n    {statement}\n}}\n");
            assert!(
                reads_that_drop_the_error(&elsewhere).is_empty(),
                "{elsewhere}"
            );
        }
        for kept in [
            "let Some(t) = read_listed(&file) else { continue; };".to_string(),
            format!("let t = {read}.expect(\"a source\");"),
            format!("let t = {read}.unwrap_or_else(|e| panic!(\"{{e}}\"));"),
            format!("take(Ok({read}.expect(\"a source\")));"),
        ] {
            let source = format!(
                "fn guard() {{\n    for file in cli_sources() {{\n        {kept}\n    }}\n}}\n"
            );
            assert!(reads_that_drop_the_error(&source).is_empty(), "{source}");
        }
    }

    /// A brace inside a string, a character, or a comment opens nothing: a test module holding one
    /// still ends at its own closing brace, and the production code after it is kept.
    #[test]
    fn the_production_half_counts_only_the_braces_that_are_code() {
        let tail = "fn after() {}\n";
        let text = [
            "fn before() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    const SHELL: &str = r#\"\n",
            "run() {\n",
            "}\n",
            "\"#;\n",
            "    const QUOTE: &str = \"\\\"}\";\n",
            "    const BRACE: char = '}';\n",
            "    const PAIR: [char; 2] = ['\\'','}'];\n",
            "    // }\n",
            "    /* /* */ } */\n",
            "    fn held<'a>(r#type: &'a str) -> &'a str { r#type }\n",
            "    const QUOTED: &str = r#\"a \"}\" b\"#;\n",
            "    const BYTES: &[u8] = br#\"a \"}\" b\"#;\n",
            "    fn raw(r#fn: u8) {}\n",
            "}\n",
            tail,
        ]
        .concat();
        assert_eq!(production_half(&text), ["fn before() {}\n", tail].concat());
    }

    /// `src/main.rs` declares `testskip` with `#[macro_use]` between the gate and the `mod`.
    #[test]
    fn a_test_only_module_is_found_past_attributes_and_visibility() {
        let lines = [
            "#[cfg(test)]",
            "#[macro_use]",
            "mod skip;",
            "#[cfg(test)]",
            "pub(in crate::x) mod helpers;",
            "#[cfg(test)]",
            "mod inline {",
            "}",
            "// #[cfg(test)] mod quoted;",
        ];
        let found: Vec<(&str, bool)> = gated_modules(&lines)
            .iter()
            .map(|m| (m.name, m.inline))
            .collect();
        assert_eq!(
            found,
            [("skip", false), ("helpers", false), ("inline", true)]
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(test_only_sources().contains(&root.join("src/testskip.rs")));
    }

    /// `src/testutil.rs`, declared under `#[cfg(test)]`, takes `testgit.rs` in by `include!`, so no
    /// `mod` says that it is compiled for the tests only.
    #[test]
    fn a_file_only_tests_include_is_test_only_and_one_production_includes_is_not() {
        assert_eq!(included_file("include!(\"a.rs\");"), Some("a.rs"));
        assert_eq!(included_file("    include!(\"a.rs\");"), Some("a.rs"));
        for other in [
            "// include!(\"a.rs\");",
            "include!(concat!(env!(\"OUT_DIR\"), \"/a.rs\"));",
            "const TEXT: &str = include_str!(\"a.rs\");",
        ] {
            assert_eq!(included_file(other), None, "{other}");
        }

        let pair = |by: &str, file: &str| (PathBuf::from(by), PathBuf::from(file));
        let includes = [
            pair("src/helpers.rs", "src/declared.rs"),
            pair("src/x/tests.rs", "src/by_name.rs"),
            pair("src/helpers.rs", "src/both.rs"),
            pair("src/shipped.rs", "src/both.rs"),
            pair("src/shipped.rs", "src/production.rs"),
        ];
        let declared = [PathBuf::from("src/helpers.rs")].into();
        assert_eq!(
            included_by_tests_alone(&includes, &declared),
            ["src/declared.rs", "src/by_name.rs"].map(PathBuf::from)
        );

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(test_only_sources().contains(&root.join("src/testgit.rs")));
    }
}

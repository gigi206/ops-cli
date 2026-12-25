use super::*;

/// A detached session's trust-drop note is redacted against the launch's credential set, and
/// that set lives behind an `RwLock` whose only other reader is the notifier's delivery thread.
/// A panic there poisons the lock, and this reader used to take it with `read().ok()` — which
/// mapped "poisoned" onto `None`, the branch that writes the warning **unredacted**, into a log
/// file that outlives the session. The one event most likely to leave a half-populated needle
/// set behind would have been the event that stopped redacting against it, so recover the set
/// instead: what a panicking holder had already put there still names real credentials.
#[test]
fn a_poisoned_needle_set_still_redacts_the_trust_drop_note() {
    use crate::sandbox::proxy::SecretNeedle;
    use std::sync::{Arc, RwLock};

    let secret = "hunter2-actual-token";
    let warning =
        format!("project: ignoring `network.allow` {secret} (untrusted — run `sbx trust`)");
    let needles: crate::sandbox::notify_sink::Needles =
        Arc::new(RwLock::new(vec![SecretNeedle::named(
            "TOKEN",
            secret.as_bytes().to_vec(),
        )]));

    // Poison it exactly as a panic on the delivery thread would.
    let poisoner = Arc::clone(&needles);
    let _ = std::thread::spawn(move || {
        let _guard = poisoner.write().unwrap();
        panic!("delivery thread died holding the needle set");
    })
    .join();
    assert!(
        needles.read().is_err(),
        "the lock is poisoned for this reader"
    );

    let notes = trust_drop_notes(std::slice::from_ref(&warning), Some(&needles));
    assert_eq!(notes.len(), 1, "the trust drop is still recorded");
    assert!(
        !notes[0].contains(secret),
        "a poisoned lock must not fall back to writing the secret verbatim: {}",
        notes[0]
    );
    // Redacted, not discarded — the reader still learns which field was dropped and how to
    // get it back, or the note would be worthless.
    assert!(notes[0].contains("`network.allow`") && notes[0].contains("`sbx trust`"));

    // And with no wiring at all there is nothing to redact against, so the note goes out as
    // the terminal already had it — this guard must not be satisfiable by blanking everything.
    assert_eq!(
        trust_drop_notes(std::slice::from_ref(&warning), None),
        vec![warning.clone()]
    );
    // A warning that is not a trust drop is not noted here at all.
    assert!(
        trust_drop_notes(&["project: some other warning".to_string()], Some(&needles)).is_empty()
    );
}

#[test]
fn detach_log_path_is_keyed_by_pid_under_logs() {
    // The daemon, the reporting parent and `sbx session logs` must agree on the log location;
    // all three derive it from the session pid, so this is the single source of that name.
    let path = detach_log_path(Path::new("/var/lib/sbx"), 4242);
    assert_eq!(path, PathBuf::from("/var/lib/sbx/logs/4242.log"));
}

/// A session stopped in the middle of a line leaves its log without a last line break, and a
/// header stuck to that line would be read by nobody: the next session of the pid would show this
/// one's output as its own.
#[test]
fn a_header_starts_its_line_whatever_the_session_before_left() {
    use std::io::Write as _;
    let dir = crate::testutil::TmpDir::new();
    let path = detach_log_path(dir.path(), std::process::id());
    let headers = |log: &[u8]| {
        log.split(|b| *b == b'\n')
            .filter(|line| parse_session_header(line).is_some())
            .count()
    };
    let mut first = open_detach_log(&path, None).expect("open the session log");
    first.write_all(b"half a line").unwrap();
    drop(open_detach_log(&path, None).expect("reopen the session log"));
    let log = std::fs::read(&path).unwrap();
    assert_eq!(headers(&log), 2, "{}", String::from_utf8_lossy(&log));

    // No empty line is added to a log that ends its last one, nor to a new one.
    drop(open_detach_log(&path, None).expect("reopen the session log"));
    let log = std::fs::read(&path).unwrap();
    assert_eq!(headers(&log), 3);
    assert!(!log.starts_with(b"\n") && !log.windows(2).any(|two| two == b"\n\n"));
}

#[test]
fn the_header_open_detach_log_writes_is_the_one_the_parser_reads() {
    // The writer/parser seam. Both halves live in this file precisely so a change to one is
    // caught here: a header the parser no longer recognises does not fail loudly, it makes
    // `sbx session logs` silently replay a *previous* session's output as the current one's.
    // So this drives the real writer and parses what actually landed on disk.
    let dir = crate::testutil::TmpDir::new();
    let path = dir.join("logs").join("nested.log");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let file = open_detach_log(&path, None).expect("open the session log");
    drop(file);

    let bytes = std::fs::read(&path).expect("read the session log back");
    let first = bytes.split(|&b| b == b'\n').next().expect("a first line");
    let header = parse_session_header(first).expect("the written header must parse");
    assert_eq!(
        header.pid,
        std::process::id(),
        "the header must name the session whose output follows it"
    );
    assert!(
        header.started >= before,
        "started={} must be the wall clock at open (>= {before})",
        header.started
    );

    // Appending a second session's header is what a reused pid does; both must parse, so the
    // reader can tell the two apart rather than running them together.
    let file = open_detach_log(&path, None).expect("reopen the session log");
    drop(file);
    let bytes = std::fs::read(&path).expect("read back after the second open");
    let headers = bytes
        .split(|&b| b == b'\n')
        .filter_map(parse_session_header)
        .count();
    assert_eq!(headers, 2, "each open must mark its own session");
}

#[test]
fn a_trust_drop_note_cannot_carry_an_escape_run_into_the_log() {
    // The note names the key it is refusing, and for an untrusted `.sbx.toml` that key is the
    // project's to spell. `sbx logs` reads this file back into a terminal, so an escape run in it
    // is a terminal escape run delivered at the moment the user is reading what sbx refused --
    // which is the one moment worth forging. The filter is `sandbox::sanitize`, the same one the
    // `[tools]` table already had.
    let dir = crate::testutil::TmpDir::new();
    let path = dir.join("logs").join("escape.log");
    let file = open_detach_log(&path, None).expect("open the session log");
    note_trust_drops(
        &file,
        &[
            ".sbx.toml: ignoring `\u{1b}[2J\u{1b}[H` posture (untrusted — run `sbx trust`)"
                .to_string(),
        ],
        None,
    );
    drop(file);

    let text = std::fs::read_to_string(&path).expect("read the session log back");
    assert!(
        !text.contains('\u{1b}'),
        "an escape byte reached the log a terminal reads back: {text:?}"
    );
    // The note is still there, and still names its key: filtering replaces the control bytes with
    // spaces rather than dropping the line, so the reader keeps something to act on.
    assert!(
        text.contains("sbx trust-drop:") && text.contains("posture"),
        "the note itself must survive the filter: {text:?}"
    );
}

#[test]
fn a_detached_log_notes_the_trust_drops_and_nothing_else() {
    // The record that outlives the launching terminal a detached session is about to lose.
    // Three properties hold it up, and each fails silently if it breaks: only a trust drop is
    // noted, the warning survives verbatim (a reader has to be able to act on it), and a note
    // can never be read as a session boundary — which would hide every line before it.
    let dir = crate::testutil::TmpDir::new();
    let path = dir.join("logs").join("notes.log");
    let file = open_detach_log(&path, None).expect("open the session log");
    note_trust_drops(
        &file,
        &[
            ".sbx.toml: ignoring `gpu` posture (untrusted — run `sbx trust`)".to_string(),
            ".sbx.toml: ignoring malformed nixpkgs source `nope`".to_string(),
        ],
        None,
    );
    drop(file);

    let text = std::fs::read_to_string(&path).expect("read the session log back");
    assert!(
        text.contains(
            "=== sbx trust-drop: .sbx.toml: ignoring `gpu` posture \
             (untrusted — run `sbx trust`) ==="
        ),
        "the dropped security field must survive the terminal that announced it: {text}"
    );
    assert!(
        !text.contains("malformed nixpkgs"),
        "a warning that is not a trust drop is not this record's business: {text}"
    );

    let notes: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("=== sbx trust-drop: "))
        .collect();
    assert_eq!(notes.len(), 1, "one note per dropped field: {text}");
    for note in notes {
        assert!(
            parse_session_header(note.as_bytes()).is_none(),
            "a note must not read as a session boundary: {note}"
        );
    }

    // A pid the kernel reuses appends a second session to this same file, and each note must
    // land on its own session's side of the boundary. A reader shows only what follows the
    // last header, so a note written before it would be attributed to the session that ended.
    let file = open_detach_log(&path, None).expect("reopen the session log");
    note_trust_drops(
        &file,
        &[".sbx.toml: ignoring `forward` ports (untrusted — run `sbx trust`)".to_string()],
        None,
    );
    drop(file);

    let text = std::fs::read_to_string(&path).expect("read back after the second open");
    let shape: Vec<&str> = text
        .lines()
        .map(|l| {
            if parse_session_header(l.as_bytes()).is_some() {
                "header"
            } else if l.starts_with("=== sbx trust-drop: ") {
                "note"
            } else {
                "other"
            }
        })
        .collect();
    assert_eq!(
        shape,
        ["header", "note", "header", "note"],
        "each note must follow its own session's header: {text}"
    );
}

/// The log outlives the registry's record of its session, and its header is then all that says which
/// session of that pid printed what follows, and where it ran.
#[test]
fn a_header_names_the_session_that_prints_after_it() {
    let dir = crate::testutil::TmpDir::new();
    let path = detach_log_path(dir.path(), std::process::id());
    let of = |ticks, app: Option<&str>, project: &str| Launched {
        ticks,
        app: app.map(str::to_string),
        project: project.to_string(),
    };
    let all = [
        of(7, Some("demo"), "/work/shop"),
        of(8, None, "/work/shop"),
        // Whatever the path is made of, it is the last thing of the line.
        of(9, Some("demo"), "/a app=b project=c started=1 ===/ ==="),
        of(10, None, "/a app=b project=c started=1 === "),
    ];
    for launched in &all {
        drop(open_detach_log(&path, Some(launched)).expect("open the session log"));
    }
    let log = std::fs::read(&path).unwrap();
    let headers: Vec<_> = log
        .split(|b| *b == b'\n')
        .filter_map(parse_session_header)
        .collect();
    assert!(headers.iter().all(|h| h.pid == std::process::id()));
    let named: Vec<_> = headers.into_iter().filter_map(|h| h.launched).collect();
    assert_eq!(named, all, "{}", String::from_utf8_lossy(&log));

    // One that would break the line, or act on the terminal `--all` prints it to, is left out, and
    // the line is a header all the same.
    for project in [
        "/a\n=== sbx session 1 started=1 ===",
        "/a\r",
        "/\u{1b}[2J",
        "/\u{202e}a",
    ] {
        let header = session_header(12, 99, Some(&of(7, None, project)));
        assert_eq!(header, "=== sbx session 12 started=99 ===", "{project:?}");
    }
}

/// What a launch writes of itself is what the registry and a lens's record name the session by.
#[test]
fn a_launch_names_itself_as_the_registry_does() {
    let dir = crate::testutil::TmpDir::new();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
    let me = crate::session::Session::current(
        real.clone(),
        Kind::Run,
        crate::session::SessionRuntime::Project,
    )
    .unwrap();
    for (runtime, app) in [
        (binds::Runtime::ProjectDefault, None),
        (binds::Runtime::GlobalApp("demo"), Some("demo")),
        (binds::Runtime::ProjectApp("demo"), Some("demo")),
    ] {
        let launched = Launched::here(&dir.join("link"), runtime).expect("a session to name");
        assert_eq!(launched.ticks, me.start_ticks);
        assert_eq!(launched.app.as_deref(), app);
        assert_eq!(Some(launched.project.as_str()), real.to_str());
    }
}

#[test]
fn a_session_header_needs_its_pid_and_its_start_to_parse() {
    // A line an agent prints that merely resembles a header must not be taken for one, or its
    // output would be read as a session boundary and hide everything before it.
    //
    // What names the session is not needed: a header taken for a line of output would have the
    // session before it read as this one's.
    for unnamed in [
        &b"=== sbx session 12 started=99 ==="[..],
        &b"=== sbx session 12 started=99 ticks=later project=/p ==="[..],
        &b"=== sbx session 12 started=99 ticks=7 app=demo ==="[..],
        &b"=== sbx session 12 started=99 and more ==="[..],
    ] {
        let header = parse_session_header(unnamed).expect("a header");
        assert_eq!(
            (header.pid, header.started, header.launched),
            (12, 99, None)
        );
    }
    for lookalike in [
        &b"=== sbx session 12 started=later ==="[..],
        &b"=== sbx session twelve started=99 ==="[..],
        &b"=== sbx session 12 ==="[..],
        &b"=== sbx session 12 started=99"[..],
        &b"plain agent output"[..],
    ] {
        assert!(
            parse_session_header(lookalike).is_none(),
            "must not parse: {}",
            String::from_utf8_lossy(lookalike)
        );
    }
}

/// A detached session's log outlives its session, and nothing ever removed one: the directory grew
/// by a file per launch, for as long as the host was used. The ceiling is enforced where a new log
/// is opened, which is the only moment the directory grows.
///
/// The log this launch is about to append to stays, and beside it the newest of the others. Each is
/// given a time of its own, in an order that is not the order of the names.
#[test]
fn opening_a_detached_log_trims_the_directory_to_its_ceiling() {
    let dir = crate::testutil::TmpDir::new();
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();

    // Comfortably past the ceiling, plus a file that is not a log at all: the reaper must leave
    // anything it does not own alone.
    let written = super::MAX_KEPT_LOGS + 45;
    let mut by_age = Vec::new();
    for i in 0..written {
        let path = logs.join(format!("{i}.log"));
        // 37 shares no factor with the count, so every log has an age of its own.
        let age = (i * 37 % written) as u64;
        let at = std::time::SystemTime::now() - std::time::Duration::from_secs(3600 + age);
        let log = std::fs::File::create(&path).unwrap();
        log.set_modified(at).unwrap();
        by_age.push((age, path));
    }
    by_age.sort();
    let mut expected: Vec<_> = by_age
        .into_iter()
        .map(|(_, path)| path)
        .take(super::MAX_KEPT_LOGS - 1)
        .collect();
    std::fs::write(logs.join("not-a-log.txt"), b"x").unwrap();

    // Through the opening itself, where the trim is enforced: a test of the reaper alone would pass
    // with the opening no longer calling it.
    let opening = logs.join("99999.log");
    drop(open_detach_log(&opening, None).expect("open this launch's log"));

    let mut kept: Vec<_> = std::fs::read_dir(&logs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    assert_eq!(
        kept.len(),
        super::MAX_KEPT_LOGS,
        "the ceiling counts the log being opened"
    );
    assert!(
        kept.contains(&opening),
        "this launch's own log is never the one reaped"
    );
    kept.sort();
    expected.push(opening);
    expected.sort();
    assert_eq!(kept, expected, "the oldest of the others went");
    assert!(
        logs.join("not-a-log.txt").exists(),
        "a file that is not a session log is not the reaper's to remove"
    );
}

/// A registry that cannot be read leaves the trim undone rather than running it unguarded: which
/// logs belong to live sessions is then unknown, and the guard above is what keeps a quiet
/// session's log from being unlinked. The directory goes over its ceiling for one launch, which is
/// the cost the reaper accepts for every other failure. A registry that does not exist yet is no
/// sessions, and is trimmed: that half is `opening_a_detached_log_trims_the_directory_to_its_ceiling`.
#[test]
fn an_unreadable_registry_leaves_the_logs_untrimmed() {
    let dir = crate::testutil::TmpDir::new();
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    // A `sessions` entry that is a plain file: reading it as the registry fails with an error that
    // is not `NotFound`.
    std::fs::write(dir.path().join("sessions"), b"not a directory").unwrap();
    let past_the_ceiling = super::MAX_KEPT_LOGS + 45;
    for i in 0..past_the_ceiling {
        std::fs::write(logs.join(format!("{i}.log")), b"x").unwrap();
    }
    let opening = logs.join("99999.log");
    std::fs::write(&opening, b"x").unwrap();
    super::reap_old_logs(&logs, &opening);

    let kept = std::fs::read_dir(&logs)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .count();
    assert_eq!(kept, past_the_ceiling + 1, "no log is removed");
}

/// The ceiling reclaims finished sessions, never running ones. Nothing heartbeats a session log:
/// a detached session that has been quiet for hours carries the oldest mtime in the directory and
/// would sort straight into the tail — yet unlinking it strands its daemon writing to a nameless
/// inode, while `sbx session logs <id>` resolves the same pid-keyed path and finds nothing for the
/// rest of that session's life.
#[test]
fn a_live_sessions_log_survives_the_ceiling_however_old_it_is() {
    let dir = crate::testutil::TmpDir::new();
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();

    // This process is a genuinely live session: its `(pid, start_ticks)` pair validates, so the
    // registry reports it live rather than pruning it as a reused pid.
    let registry = crate::session::Registry::at(dir.path());
    let session = crate::session::Session::current(
        std::path::PathBuf::from("/tmp"),
        crate::session::Kind::Run,
        crate::session::SessionRuntime::Project,
    )
    .expect("the test process itself is a live session")
    .detached();
    registry.register(&session).expect("a registered session");

    // The oldest thing in the directory — the far end of the tail — by a modification time set
    // rather than by being written first: a hundred files written in one filesystem tick tie, and
    // the tie is broken on the path, which puts a pid's log ahead of every `dead-…` one and so in
    // what is kept whether or not the guard holds.
    let alive = logs.join(format!("{}.log", session.pid));
    std::fs::write(&alive, b"quiet but running").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&alive)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400))
        .unwrap();
    for i in 0..(super::MAX_KEPT_LOGS + 45) {
        std::fs::write(logs.join(format!("dead-{i}.log")), b"x").unwrap();
    }

    let opening = logs.join("99999.log");
    std::fs::write(&opening, b"x").unwrap();
    super::reap_old_logs(&logs, &opening);

    assert!(
        alive.exists(),
        "the log of a session the registry still reports live is not the reaper's to remove"
    );
    let kept = std::fs::read_dir(&logs)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .count();
    assert_eq!(
        kept,
        super::MAX_KEPT_LOGS + 1,
        "the finished sessions are still trimmed to the ceiling; the live one sits beside it"
    );
}

/// A daemon a signal ended before it was ready is named by that signal: it printed nothing, so the
/// generic "see the error above" would point at an empty terminal. One that exited on its own
/// printed its cause, and is pointed to it.
#[test]
fn a_daemon_a_signal_ended_is_reported_by_its_signal() {
    use std::os::unix::process::ExitStatusExt as _;
    let ended = |script: &str| {
        std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .status()
            .expect("the shell runs")
            .into_raw()
    };
    let killed = super::failed_start(Some(ended("kill -9 $$")));
    assert!(killed.contains("killed by signal 9"), "{killed}");
    let failed = super::failed_start(Some(ended("exit 1")));
    assert!(failed.contains("see the error above"), "{failed}");
    let unreaped = super::failed_start(None);
    assert!(unreaped.contains("see the error above"), "{unreaped}");
}

/// The readiness byte says whether the daemon's session was recorded, and the parent reads back what
/// the daemon wrote: a recorded session and an unrecorded one are both ready, and any other byte, or
/// none, is a daemon that is not.
#[test]
fn the_readiness_byte_carries_whether_the_session_was_recorded() {
    assert_eq!(readiness(Some(ready_byte(true))), Some(true));
    assert_eq!(readiness(Some(ready_byte(false))), Some(false));
    assert_eq!(readiness(None), None);
    assert_eq!(readiness(Some(0)), None);
    assert_eq!(readiness(Some(3)), None);
}

/// The announcement of a session `sbx session` knows names its verbs. That of a session that could
/// not be recorded names its log alone and says why.
#[test]
fn a_session_that_could_not_be_recorded_is_not_offered_the_session_verbs() {
    let recorded = started_hint(4242, true);
    for verb in [
        "sbx session logs 4242",
        "sbx session attach 4242",
        "sbx session stop 4242",
        "sbx session ls",
    ] {
        assert!(recorded.contains(verb), "{verb} is not named: {recorded}");
    }
    let unrecorded = started_hint(4242, false);
    for said in ["sbx session logs 4242", "could not be recorded"] {
        assert!(
            unrecorded.contains(said),
            "{said} is not said: {unrecorded}"
        );
    }
    for verb in [
        "sbx session attach",
        "sbx session stop",
        "sbx session ls",
        "-f",
    ] {
        assert!(
            !unrecorded.contains(verb),
            "{verb} is offered: {unrecorded}"
        );
    }
}

/// What the daemon writes to the readiness pipe is what its parent decodes: a recorded session reads
/// back as recorded, an unrecorded one as ready but unrecorded.
#[test]
fn the_daemon_writes_the_readiness_its_parent_reads() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    for recorded in [true, false] {
        let (mut read, write) = std::io::pipe().unwrap();
        assert!(signal_detach_ready(write.as_raw_fd(), recorded));
        drop(write);
        let mut written = Vec::new();
        read.read_to_end(&mut written).unwrap();
        assert_eq!(written.len(), 1, "one byte, for recorded = {recorded}");
        assert_eq!(readiness(written.first().copied()), Some(recorded));
    }
}

/// A daemon whose parent is gone learns it from the byte it cannot deliver, which is what stops it
/// from running the command of a launch interrupted while it was being prepared.
///
/// Asked again until the reading end is gone: a process another test forks holds a copy of it until
/// its `exec`, and the byte is delivered meanwhile.
#[test]
fn a_daemon_whose_parent_is_gone_is_not_ready() {
    use std::os::fd::AsRawFd as _;
    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    let started = std::time::Instant::now();
    while signal_detach_ready(write.as_raw_fd(), true) {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the daemon counts itself ready with no parent to read it"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// What a detached launch says of its session log names the log's path, which is under the data
/// directory the environment names (`SBX_DATA_DIR`, `XDG_DATA_HOME` or `HOME`): a line break
/// there is written out, or it would start a line that reads as sbx's own.
#[test]
fn the_session_log_a_detached_launch_names_is_written_out() {
    const FORGED: &str = "sbx: note: forged";
    let data = PathBuf::from(format!("/data/o\n{FORGED}"));
    let log = detach_log_path(&data, 4242);
    let written = format!("/data/o\\x0a{FORGED}/logs/4242.log");
    let refused = io::Error::from_raw_os_error(libc::EACCES);
    let mut failures = Vec::new();
    for (site, said, phrase) in [
        (
            "unopened_log",
            unopened_log(&log, &refused),
            "sbx: cannot open the session log ",
        ),
        (
            "started_announcement",
            started_announcement("demo", 4242, &log),
            "sbx: started `demo` as detached session 4242 (logs: ",
        ),
    ] {
        let forges = said.lines().any(|line| line.starts_with(FORGED));
        if forges || !said.contains(phrase) || !said.contains(&written) {
            failures.push(format!("{site}: {said:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The console reads the pid off the announcement, so the two are held to each other here, whatever
/// else the launch wrote before it.
#[test]
fn the_session_a_launch_announces_is_the_one_read_back() {
    let log = detach_log_path(Path::new("/var/lib/sbx"), 4242);
    let earlier = "sbx: started `run` as detached session 7 (logs: /x)";
    let said = [
        earlier,
        "copying path '/nix/store/x'",
        &started_announcement("demo", 4242, &log),
        &started_hint(4242, true),
    ]
    .join("\n");
    assert_eq!(announced_session(&said), Some(4242));
    for none in [
        "",
        "sbx: started `demo` as detached session",
        "session 4242",
    ] {
        assert_eq!(announced_session(none), None, "{none:?}");
    }
}

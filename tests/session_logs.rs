//! `sbx session logs` end to end, one case per output shape the command can take.
//!
//! The reading answers from a bounded window at the end of the file instead of holding all of it,
//! which gives it six shapes: a window, a window with a line limit, a line limit counted back on
//! disk past the window, a whole-file copy, a copy of one session from its own header, and the
//! branch that explains a log that is not there. The unit tests cover the readers those shapes are
//! built from, and this covers the shapes, against a log written by hand, with the expected bytes
//! written out rather than recomputed by the same logic under test.
//!
//! The split the assertions rely on is the command's own: the body goes to stdout so a redirect
//! gives exactly what the agent wrote, and the context line goes to stderr.

#[macro_use]
mod common;

use common::fixture::TmpDir;
use common::procs::Reaped;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// A data directory with the log directory made: a fixture under the suites' own root, created
/// afresh and removed when it drops ([`TmpDir`]), never a name in the shared temporary directory
/// that another user could have made first.
struct Data(TmpDir);

impl Data {
    fn new(tag: &str) -> Data {
        let dir = TmpDir::prefixed("slogs", tag);
        std::fs::create_dir(dir.join("logs")).expect("make the log directory");
        Data(dir)
    }

    fn log(&self, pid: u32) -> PathBuf {
        self.0.join("logs").join(format!("{pid}.log"))
    }
}

/// `sbx <args>` over `data`, read within a bound: a reading that never ends — a follow that did not
/// see its session had exited — fails the test naming its arguments rather than holding the suite
/// until the job times out.
fn sbx_in(data: &Path, args: &[&str]) -> Output {
    common::procs::output_within(
        common::isolated_sbx("slogs-")
            .args(args)
            .env("SBX_DATA_DIR", data),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|| panic!("`sbx {}` did not end within 60 s", args.join(" ")))
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Where `got` first parts from `want`, byte for byte, or `None` when the two are the same. A long
/// body is compared whole this way rather than by its ends and its line count, which let a change
/// inside it through, and the failure names an offset instead of printing megabytes.
fn first_difference(got: &[u8], want: &[u8]) -> Option<usize> {
    (got != want).then(|| {
        got.iter()
            .zip(want)
            .position(|(a, b)| a != b)
            .unwrap_or(got.len().min(want.len()))
    })
}

/// Two sessions in one log, the way a reused pid leaves them, started on two different days: a note
/// that took the older header for the last one names another date.
const HEAD_OLD: &str = "=== sbx session 4242 started=1699900000 ===\n";
const HEAD_NEW: &str = "=== sbx session 4242 started=1700000100 ===\n";
const OLD_BODY: &str = "old-1\nold-2\n";
const NEW_BODY: &str = "new-1\nnew-2\nnew-3\n";
/// The note a reading of that log prints: the state, and the day `HEAD_NEW` names. The date is
/// rendered in UTC, so it does not move with the zone the test runs in.
const NOTE: &str = "sbx: note: session 4242 — exited, started 2023-11-14";

fn two_sessions(data: &Data) -> String {
    let whole = format!("{HEAD_OLD}{OLD_BODY}{HEAD_NEW}{NEW_BODY}");
    std::fs::write(data.log(4242), &whole).expect("write the log");
    whole
}

#[test]
fn each_reading_prints_exactly_what_it_names() {
    let data = Data::new("shapes");
    let whole = two_sessions(&data);

    // The default: the last session's body, and nothing of the one whose pid it reused.
    let o = sbx_in(data.0.path(), &["session", "logs", "4242"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o), NEW_BODY, "the default reading is the last session");
    assert!(
        err(&o).lines().any(|l| l == NOTE),
        "the note must name the state and the last session's date: {}",
        err(&o)
    );

    // A line limit counts inside that session, under the same note.
    let o = sbx_in(data.0.path(), &["session", "logs", "4242", "-n", "2"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o), "new-2\nnew-3\n");
    assert!(err(&o).lines().any(|l| l == NOTE), "{}", err(&o));

    // `--all` is every byte in the file, headers included.
    let o = sbx_in(data.0.path(), &["session", "logs", "4242", "--all"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o), whole, "--all copies the file");
    assert!(err(&o).contains("all sessions"));

    // `--all` with a limit counts back across the header into the session above.
    let o = sbx_in(
        data.0.path(),
        &["session", "logs", "4242", "--all", "-n", "4"],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        out(&o),
        format!("{HEAD_NEW}{NEW_BODY}"),
        "four lines back from the end reaches the header above them"
    );

    // Following a session that has exited says so instead of waiting on a file nothing will append
    // to — and still prints the body first.
    let o = sbx_in(data.0.path(), &["session", "logs", "4242", "-f"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o), NEW_BODY);
    assert!(
        err(&o).contains("nothing further will be written"),
        "{}",
        err(&o)
    );

    // A log that is not there is explained rather than reported as empty, and an id the registry
    // does not hold is a name that names nothing.
    let o = sbx_in(data.0.path(), &["session", "logs", "9999"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert_eq!(
        err(&o),
        format!(
            "sbx: no log for session 9999 ({}).\n       `sbx session ls` lists the live sessions and \
             whether each one is detached.\n",
            data.log(9999).display()
        ),
        "the refusal names the log it looked for and where the live sessions are listed"
    );
    assert!(out(&o).is_empty());
}

/// The log of a session that runs, followed to its end: what the session adds is printed while it
/// runs, and the follow ends at 0 with its last words once it has exited. The session is a `sleep`
/// of this test's, registered as a launch registers its own.
#[test]
fn a_follow_prints_what_a_live_session_adds_and_ends_with_it() {
    use std::io::{BufRead as _, Write as _};
    let limit = Duration::from_secs(60);
    let home = TmpDir::prefixed("slogs", "follow");
    let data = home.join("sbx");
    std::fs::create_dir_all(data.join("logs")).expect("make the log directory");
    let sleep = Command::new("sleep").arg("300.626").spawn();
    let mut session = Reaped(sleep.expect("spawn the session's process"));
    let id = session.0.id();
    common::write_session_record(home.path(), id, "project", home.path());
    let log = data.join("logs").join(format!("{id}.log"));
    let add = |text: &str| {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log);
        let mut file = file.expect("open the log");
        file.write_all(text.as_bytes()).expect("add to the log");
    };
    add(&format!(
        "=== sbx session {id} started=1700000100 ===\nalready there\n"
    ));

    let follow = common::isolated_sbx("slogs-")
        .args(["session", "logs", &id.to_string(), "-f"])
        .env("SBX_DATA_DIR", &data)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut follow = Reaped(follow.expect("spawn the follow"));
    let printed = std::io::BufReader::new(follow.0.stdout.take().expect("piped"));
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in printed.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert_eq!(lines.recv_timeout(limit).as_deref(), Ok("already there"));
    add("while it runs\n");
    assert_eq!(lines.recv_timeout(limit).as_deref(), Ok("while it runs"));
    add("last words\n");
    session.0.kill().expect("end the session");
    session.0.wait().expect("reap the session");
    assert_eq!(lines.recv_timeout(limit).as_deref(), Ok("last words"));
    assert_eq!(
        lines.recv_timeout(limit),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
        "the follow must end with the session, and print nothing more"
    );
    let status = follow.0.wait().expect("reap the follow");
    assert_eq!(status.code(), Some(0));
}

/// `sbx gc --logs` takes the logs of this project's ended sessions, and under `--all` those of
/// every project: counted until `--prune`, which alone removes. A session that runs keeps its log
/// though no record names it, and a collection of the stores removes none.
#[test]
fn the_logs_of_ended_sessions_are_removed_on_request() {
    let data = Data::new("gc");
    let here = TmpDir::prefixed("slogs", "here");
    let project = here.path().canonicalize().expect("resolve the project");
    let gc = |args: &[&str]| {
        let out = common::procs::output_within(
            common::isolated_sbx("slogs-")
                .arg("gc")
                .args(args)
                .current_dir(here.path())
                .env("SBX_DATA_DIR", data.0.path()),
            Duration::from_secs(60),
        );
        let out = out.expect("the collection ends");
        (out.status.code(), self::out(&out), err(&out))
    };
    let (code, said, _) = gc(&["--logs", "--all", "--prune"]);
    assert_eq!(code, Some(0));
    let none = "sbx gc: session logs — no ended session has one here.\n";
    assert_eq!(said, none);

    let sleep = Command::new("sleep").arg("300.628").spawn();
    let session = Reaped(sleep.expect("spawn the session's process"));
    let (ours, theirs) = (project.to_str().expect("text"), "/work/other");
    // No process has either pid: both are above the highest the kernel gives.
    let logs = [
        (4_194_305, ours),
        (4_194_306, theirs),
        (session.0.id(), ours),
    ];
    for (pid, project) in logs {
        let head = format!("=== sbx session {pid} started=1 ticks=2 project={project} ===\n");
        std::fs::write(data.log(pid), head).expect("write a log");
    }
    let left = || logs.map(|(pid, _)| data.log(pid).exists());

    let (code, said, _) = gc(&["--logs"]);
    assert_eq!(code, Some(0));
    for line in [
        "1 of ended session(s) would be removed, ",
        "Run `sbx gc --logs --prune` to remove them.\n",
        "  1 kept: the session still runs.\n",
        "  1 left alone: of another project, or of none that can be told.",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    let (code, _, said) = gc(&["--logs", "--optimise"]);
    assert_eq!(code, Some(2), "{said}");
    gc(&["--all", "--prune"]);
    assert_eq!(left(), [true; 3], "none of these removes one");

    let (code, said, _) = gc(&["--logs", "--prune"]);
    assert_eq!(code, Some(0));
    assert!(said.contains("removed 1 of ended session(s), "), "{said}");
    assert_eq!(left(), [false, true, true]);
    let (code, _, _) = gc(&["--all", "--logs", "--prune"]);
    assert_eq!(code, Some(0));
    assert_eq!(left(), [false, false, true]);
}

/// A log that cannot be removed fails the run, which still removes the others.
#[test]
fn a_log_that_cannot_be_removed_fails_the_collection_and_stops_nothing() {
    let data = Data::new("gcfail");
    let (kept, gone) = (4_194_305, 4_194_306);
    // A directory is no file to remove, whoever asks.
    std::fs::create_dir(data.log(kept)).expect("make the directory");
    std::fs::write(data.log(gone), "said").expect("write a log");
    let done = sbx_in(data.0.path(), &["gc", "--logs", "--all", "--prune"]);
    assert_eq!(done.status.code(), Some(1));
    let said = err(&done);
    assert!(said.contains("sbx: gc: cannot remove `"), "{said}");
    assert!(said.contains("4194305.log"), "{said}");
    assert!(out(&done).contains("removed 1 of ended"), "{}", out(&done));
    assert!(data.log(kept).exists() && !data.log(gone).exists());
}

/// A log that is not there, for an id the registry cannot be asked about: whether the id names a
/// session is not known, so the answer is the 1 of a failure about it rather than the 2 of a name
/// that names nothing. No hint points at `sbx session ls`, which reads the same registry.
#[test]
fn a_missing_log_under_an_unreadable_registry_is_a_failure_not_a_usage_error() {
    let data = Data::new("missing");
    std::fs::write(data.0.join("sessions"), b"not a directory").expect("write the registry");
    let o = sbx_in(data.0.path(), &["session", "logs", "9999"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(
        err(&o).contains("no log for session 9999")
            && err(&o).contains("cannot read the session registry")
            && !err(&o).contains("session ls"),
        "{}",
        err(&o)
    );
    assert!(out(&o).is_empty());
}

/// A registry that cannot be read leaves unknown whether the session still runs. The reading still
/// prints the body, and its note says the state is unknown instead of "exited"; a follow is refused
/// at exit 1 once the body is printed, rather than ended at 0 as if the session had exited. Each
/// form names the registry once.
///
/// A `sessions` entry that is a plain file is the unreadable registry: reading it as a directory
/// fails with an error that is not `NotFound`, the one failure the registry reads as no sessions.
#[test]
fn an_unreadable_registry_leaves_the_state_unknown_and_refuses_a_follow() {
    let data = Data::new("unreadable");
    two_sessions(&data);
    std::fs::write(data.0.join("sessions"), b"not a directory").expect("write the registry");

    let o = sbx_in(data.0.path(), &["session", "logs", "4242"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert_eq!(out(&o), NEW_BODY);
    assert!(
        err(&o).contains("state unknown") && !err(&o).contains("exited"),
        "{}",
        err(&o)
    );

    let o = sbx_in(data.0.path(), &["session", "logs", "4242", "-f"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert_eq!(out(&o), NEW_BODY, "the body comes before the refusal");
    assert!(
        err(&o).contains("its log is not followed") && !err(&o).contains("nothing further"),
        "{}",
        err(&o)
    );

    for args in [
        &["session", "logs", "4242"][..],
        &["session", "logs", "4242", "-f"],
    ] {
        let o = sbx_in(data.0.path(), args);
        assert_eq!(
            err(&o).matches("cannot read the session registry").count(),
            1,
            "{args:?}: {}",
            err(&o)
        );
    }
}

/// What a reading says about a log it cannot show names the log's path, which is under the data
/// directory, and that is whatever `SBX_DATA_DIR`, `XDG_DATA_HOME` or `HOME` named: a line
/// break in it must not start a line that reads as sbx's own. One case per sentence that cites the
/// path: a log that cannot be opened, one whose header cannot be scanned, and one that is not
/// there, with the registry read and with it unreadable. Every case runs before the test fails, so
/// a failure names each one that broke.
#[test]
fn the_log_path_a_reading_cites_is_written_out() {
    // The data directory's name holds a line break and a mark, and the fixture appends
    // `-<pid>-<counter>` to it: a line the break let through starts with `forged`.
    let data = Data::new("\nsbx: note");
    let forged = "sbx: note-";
    assert!(
        data.0.path().to_string_lossy().contains("\nsbx: note-"),
        "the fixture's name lost the mark: {:?}",
        data.0.path()
    );
    // A link to itself fails to open, and a directory opens but fails to be read.
    std::os::unix::fs::symlink("4242.log", data.log(4242)).expect("link a log to itself");
    std::fs::create_dir(data.log(4343)).expect("make a directory where a log goes");

    let mut failures = Vec::new();
    let mut check = |args: &[&str], code: i32, says: &str| {
        let o = sbx_in(data.0.path(), args);
        let e = err(&o);
        if o.status.code() != Some(code)
            || !e.contains(says)
            || !e.contains(forged)
            || e.lines().any(|l| l.starts_with(forged))
        {
            failures.push(format!("{args:?}: exit {:?}\n{e}", o.status.code()));
        }
    };
    check(
        &["session", "logs", "4242"],
        1,
        "cannot read the session log",
    );
    check(
        &["session", "logs", "4343", "--all"],
        1,
        "cannot scan the session log",
    );
    check(&["session", "logs", "9999"], 2, "no log for session 9999");
    std::fs::write(data.0.join("sessions"), b"not a directory").expect("write the registry");
    check(
        &["session", "logs", "9999"],
        1,
        "cannot read the session registry",
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The same shapes with a session past the read window: the answers must not change, and the note
/// must still name when the session started.
///
/// This is the case the window is built for. A session larger than a read chunk puts its header out
/// of reach of a window sized by a line limit, and a date read from that window alone would fall to
/// `?` — for exactly the long-running agent the verb exists to read.
#[test]
fn a_session_past_the_window_reads_the_same_and_still_names_its_date() {
    let data = Data::new("big");
    let mut whole = String::from(HEAD_OLD);
    whole.push_str(OLD_BODY);
    whole.push_str(HEAD_NEW);
    // Comfortably past the 64 KiB read chunk.
    let mut session = String::new();
    for i in 0..20_000 {
        session.push_str(&format!("chatty line {i}\n"));
    }
    whole.push_str(&session);
    // Past one read chunk and inside the window: the first window, sized by the line limit, then
    // holds the two lines and not the header, which is the shape under test. A smaller fixture
    // reaches the header in that window and passes without testing anything. The two sizes are
    // `LOG_CHUNK` and `TAIL_WINDOW_MAX` in `src/cli/session.rs`, out of an integration test's reach.
    assert!(
        whole.len() > 64 * 1024 && whole.len() < 8 * 1024 * 1024,
        "the fixture must sit past one 64 KiB read chunk and inside the 8 MiB window: {} bytes",
        whole.len()
    );
    std::fs::write(data.log(4242), &whole).expect("write the log");

    let o = sbx_in(data.0.path(), &["session", "logs", "4242", "-n", "2"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o), "chatty line 19998\nchatty line 19999\n");
    assert!(
        err(&o).lines().any(|l| l == NOTE),
        "the note must still name the date for a session bigger than the window: {}",
        err(&o)
    );

    // And the unlimited reading of that same session is that session, byte for byte: every line in
    // order, no header, and nothing of the session whose pid it reused.
    let o = sbx_in(data.0.path(), &["session", "logs", "4242"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        first_difference(&o.stdout, session.as_bytes()),
        None,
        "the reading must be the whole session and nothing else ({} bytes read, {} written)",
        o.stdout.len(),
        session.len()
    );
}

/// An unlimited reading of a session longer than the window itself, which no window answers.
///
/// Here the command stops trying to hold the answer and streams it from the session's own header,
/// found by a forward pass. Nothing else reaches that arm — a session merely larger than a *read
/// chunk* still fits the window, which is why this fixture is deliberately past the window's own
/// ceiling rather than past the chunk's.
#[test]
fn a_session_longer_than_the_window_is_streamed_from_its_own_header() {
    let data = Data::new("huge");
    let mut whole = String::from(HEAD_OLD);
    whole.push_str(OLD_BODY);
    whole.push_str(HEAD_NEW);
    // Past `TAIL_WINDOW_MAX` (8 MiB), so the window gives up on finding the header.
    let mut session = String::new();
    for i in 0..600_000 {
        session.push_str(&format!("a chatty line number {i}\n"));
    }
    whole.push_str(&session);
    assert!(
        whole.len() > 9 * 1024 * 1024,
        "the fixture must clear the ceiling"
    );
    std::fs::write(data.log(4242), &whole).expect("write the log");

    let o = sbx_in(data.0.path(), &["session", "logs", "4242"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(
        first_difference(&o.stdout, session.as_bytes()),
        None,
        "the stream must be the whole session, starting where it does and nothing above its \
         header ({} bytes read, {} written)",
        o.stdout.len(),
        session.len()
    );
    assert!(
        err(&o).lines().any(|l| l == NOTE),
        "the same forward pass names the date: {}",
        err(&o)
    );
}

/// The log holds the caged agent's own stdout, so every field of a header line is a value the agent
/// can choose. `started` is a bare `u64` and the note renders it as a date; `SystemTime`'s seconds
/// are an `i64` on Linux, so a stamp at or above 2^63, added unchecked, would abort the command
/// before a byte of the body is printed. That would make `sbx session logs` — the one way to find
/// out what a background agent did — permanently unusable for that session, the log being
/// append-only.
///
/// The body must still be printed and the unreadable stamp must degrade to the `?` a missing header
/// already renders.
#[test]
fn a_header_stamp_the_agent_chose_cannot_stop_the_log_being_read() {
    let data = Data::new("stamp");
    // 9.3e18 > i64::MAX (9.223e18), and still inside u64.
    let head = "=== sbx session 4242 started=9300000000000000000 ===\n";
    std::fs::write(data.log(4242), format!("{head}{NEW_BODY}")).expect("write the log");

    let o = sbx_in(data.0.path(), &["session", "logs", "4242"]);
    assert!(
        o.status.success(),
        "an out-of-range stamp must not fail the command: {}",
        err(&o)
    );
    assert_eq!(out(&o), NEW_BODY, "the body is still what was asked for");
    assert!(
        err(&o).contains("started ?"),
        "an unreadable stamp reads as `?`, like a missing header: {}",
        err(&o)
    );
    assert!(
        !err(&o).contains("panicked"),
        "and nothing panicked: {}",
        err(&o)
    );
}

/// A line `len` bytes long, newline included, that names `tag` at its start and is filled with
/// `fill`: a reading that starts or stops anywhere but at a line's edge differs from it at a byte a
/// comparison names.
fn long_line(tag: &str, fill: u8, len: usize) -> Vec<u8> {
    let mut line = format!("{tag} ").into_bytes();
    line.resize(len - 1, fill);
    line.push(b'\n');
    line
}

/// A line limit counts back over whole lines however far past the read window they reach.
///
/// The window stops growing at its 8 MiB ceiling, and lines long enough leave it holding fewer
/// breaks than the limit counts back over and not the header that bounds the session. The reading
/// is then answered on disk: the lines are found back from the end, down to the session's own
/// header (to the start of the file under `--all`), and streamed. Each shape is one a window cannot
/// answer, so each prints its lines whole:
///
/// - more lines than the limit, all longer than the window can count;
/// - as many breaks in the window as the limit, the last of them the final newline, which ends a
///   line and does not start one;
/// - a session with fewer lines than the limit, under an older session the limit must not reach
///   into;
/// - `--all` with a limit that crosses the header above the last session.
///
/// `-n 0` on a single line past the window prints nothing, as it does inside it. Every shape is run
/// and the ones that fail are listed together. The two sizes are `LOG_CHUNK` and `TAIL_WINDOW_MAX`
/// in `src/cli/session.rs`, out of an integration test's reach.
#[test]
fn a_line_limit_past_the_window_prints_whole_lines() {
    const MIB: usize = 1024 * 1024;
    let data = Data::new("longlines");
    let lines = |tags: &[(&str, u8, usize)]| -> Vec<u8> {
        tags.iter()
            .flat_map(|&(tag, fill, len)| long_line(tag, fill, len))
            .collect()
    };
    let two_sessions = |new: &[u8]| -> Vec<u8> {
        [
            HEAD_OLD.as_bytes(),
            OLD_BODY.as_bytes(),
            HEAD_NEW.as_bytes(),
            new,
        ]
        .concat()
    };

    let five = lines(&[
        ("one", b'a', 3 * MIB),
        ("two", b'b', 3 * MIB),
        ("three", b'c', 3 * MIB),
        ("four", b'd', 3 * MIB),
        ("five", b'e', 3 * MIB),
    ]);
    let three = lines(&[
        ("one", b'a', 4 * MIB),
        ("two", b'b', 4 * MIB),
        ("three", b'c', 4 * MIB),
    ]);
    let two = lines(&[("one", b'a', 5 * MIB), ("two", b'b', 5 * MIB)]);
    let mut unbroken = long_line("unbroken", b'u', 9 * MIB);
    unbroken.pop();

    let shapes = [
        (
            "more lines than the limit",
            two_sessions(&five),
            &["-n", "4"][..],
            five[3 * MIB..].to_vec(),
        ),
        (
            "as many breaks as the limit, the last the final newline",
            two_sessions(&two),
            &["-n", "2"],
            two.clone(),
        ),
        (
            "fewer lines than the limit, under an older session",
            two_sessions(&three),
            &["-n", "5"],
            three.clone(),
        ),
        (
            "--all crossing the header",
            two_sessions(&two),
            &["--all", "-n", "4"],
            [b"old-2\n", HEAD_NEW.as_bytes(), &two[..]].concat(),
        ),
        (
            "-n 0 on one line past the window",
            [HEAD_NEW.as_bytes(), &unbroken[..]].concat(),
            &["-n", "0"],
            Vec::new(),
        ),
    ];
    let mut failed = Vec::new();
    for (shape, log, limit, want) in shapes {
        std::fs::write(data.log(4242), &log).expect("write the log");
        let mut args = vec!["session", "logs", "4242"];
        args.extend_from_slice(limit);
        let o = sbx_in(data.0.path(), &args);
        if !o.status.success() {
            failed.push(format!("{shape}: exit {}: {}", o.status, err(&o)));
        } else if let Some(at) = first_difference(&o.stdout, &want) {
            failed.push(format!(
                "{shape}: {} bytes printed, {} wanted, first difference at byte {at}",
                o.stdout.len(),
                want.len()
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

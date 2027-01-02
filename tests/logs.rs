//! Integration tests for the `sbx <lens> logs` views — the filesystem, process and ssh-agent
//! observation lenses, driven through the real binary against a stand-in control socket — and for
//! the listings across sessions that read the same sockets.
//!
//! The three views share one implementation and differ only in a description: which socket to open,
//! which reader to call, what to head the feed with, and how to render a row. Every one of those is
//! a value that would compile just as happily wired to the wrong lens, and nothing inside the
//! process can tell — so this suite goes the whole way round instead. It fabricates a session
//! record, binds each lens's socket where that lens says its socket lives, serves the line protocol
//! by hand, and reads the command's actual stdout back.
//!
//! Serving the wire by hand is the point rather than a shortcut: it is a second, independent
//! spelling of the protocol. A change to the framing that updated both halves inside the crate
//! would still fail here.
//!
//! No sandbox, no privilege, no network — a `sleep` stands in for the session's process, since all
//! the resolver wants is a pid that is alive.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use serde_json::json;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// The commands a stand-in socket was asked, in order — how a test sees the cursor the view walked.
type Asked = Arc<Mutex<Vec<String>>>;

/// Frame `events` the way a session frames a `LOG` reply: the `head=` cursor, one `event …` line
/// each, then `ok`.
fn frame(events: &[&str]) -> String {
    let mut reply = format!("head={}\n", events.len());
    for e in events {
        reply.push_str(e);
        reply.push('\n');
    }
    reply.push_str("ok\n");
    reply
}

/// Bind `<data>/sbx/<lens>/control-<pid>.sock` — where that lens says its socket lives, which is
/// half of what these tests are checking.
fn bind_lens_socket(data: &Path, lens: &str, pid: u32) -> (PathBuf, UnixListener) {
    let dir = data.join("sbx").join(lens);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join(format!("control-{pid}.sock"));
    let listener = UnixListener::bind(&socket).expect("bind the stand-in control socket");
    (socket, listener)
}

/// Answer every read with the same window, for as long as anything asks. A view that is not
/// following still reads more than once across a test (the human pass and the `--json` pass are two
/// runs of the command), and the protocol is one command per connection.
fn serve_lens(data: &Path, lens: &str, pid: u32, events: &[&str]) {
    serve_reply(data, lens, pid, frame(events));
}

/// [`serve_lens`] with the reply written out by hand, for a test whose point is a reply no session
/// would frame on purpose.
fn serve_reply(data: &Path, lens: &str, pid: u32, reply: String) {
    let (_, listener) = bind_lens_socket(data, lens, pid);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let _ = (&stream).write_all(reply.as_bytes());
            let _ = (&stream).flush();
        }
    });
}

/// Close every connection without reading a byte of it, as the peer check and the connection
/// ceiling close a peer they refuse.
fn serve_refusal(data: &Path, lens: &str, pid: u32) {
    let (_, listener) = bind_lens_socket(data, lens, pid);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
        }
    });
}

/// Answer `replies` one per connection — which is one per read — and then stop.
///
/// When the script runs out the socket is unlinked and the listener dropped, which is exactly how a
/// session ends: its guard unlinks on drop and the next connect simply fails. That is what a
/// `--follow` view reads as end-of-session.
///
/// Returns the commands the view sent, so a test can assert the cursor it carried forward.
fn serve_script(data: &Path, lens: &str, pid: u32, replies: Vec<String>) -> Asked {
    serve_turns(
        data,
        lens,
        pid,
        replies.into_iter().map(Turn::Answer).collect(),
    )
}

/// What a scripted session does with one connection.
enum Turn {
    /// Read the command and write this reply, whole or not.
    Answer(String),
    /// Close the connection without reading a byte of it, as the peer check and the connection
    /// ceiling close a peer they refuse. The reader meets a reset, not an end of stream, and the
    /// command is not recorded, since it was never read.
    Refuse,
}

/// [`serve_script`] with refusals among the answers.
fn serve_turns(data: &Path, lens: &str, pid: u32, turns: Vec<Turn>) -> Asked {
    let (socket, listener) = bind_lens_socket(data, lens, pid);
    let asked: Asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        for turn in turns {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let Turn::Answer(reply) = turn else {
                drop(stream);
                continue;
            };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            seen.lock().unwrap().push(line.trim_end().to_string());
            let _ = (&stream).write_all(reply.as_bytes());
            let _ = (&stream).flush();
        }
        let _ = std::fs::remove_file(&socket);
        drop(listener);
    });
    asked
}

/// A follow's script in which the session stops answering twice: refused, then cut short in the same
/// run, then whole again, then refused once more before it ends. A follow names a session each time
/// it stops answering, so this is named twice: once per run, neither on every unanswered poll (three)
/// nor once for the whole follow (one). The cursor stays at 1 across the first run.
fn stalls_twice(first: &str, second: &str) -> Vec<Turn> {
    vec![
        Turn::Answer(frame(&[first])),
        Turn::Refuse,
        Turn::Answer("head=1\n".to_string()),
        Turn::Answer(format!("head=2\n{second}\nok\n")),
        Turn::Refuse,
    ]
}

/// How many times a follow's standard error named a session as not answering in full.
fn times_named(stderr: &str) -> usize {
    stderr.matches("did not answer in full").count()
}

/// A live pid to hang a session record on, and the guard that reaps it.
struct Standin(std::process::Child);

impl Standin {
    fn new() -> Self {
        Standin(
            Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn the stand-in process"),
        )
    }
    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Standin {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run a view to its end within a bound. A `--follow` ends when its session does, and one that
/// missed the end would otherwise hold the suite until the job timed out: past the bound the view
/// is killed and the test fails naming it.
fn run_view(cmd: &mut Command) -> std::process::Output {
    let shown = format!("{:?}", cmd.get_args().collect::<Vec<_>>());
    common::procs::output_within(cmd, std::time::Duration::from_secs(60))
        .unwrap_or_else(|| panic!("the view {shown} did not end within 60 s"))
}

/// The merged view of two feeds, one of which did not answer in full: exit 1, the feed that is
/// missing named on standard error, and standard output returned.
fn read_beside_an_unanswered_feed(data: &Path, args: &[&str], missing: &str) -> String {
    let out = run_view(
        common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
    for said in [
        "did not answer in full",
        &format!("its {missing} rows are not shown"),
    ] {
        assert_eq!(
            stderr.matches(said).count(),
            1,
            "{args:?}: {said}: {stderr}"
        );
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Run one lens's `logs` view against a session whose socket is being served, and return stdout.
fn read_feed(data: &Path, args: &[&str]) -> String {
    let out = run_view(
        common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The filesystem lens: its own socket directory, its own header, and a row of `kind` then path.
#[test]
fn the_filesystem_lens_reads_its_own_socket_and_renders_its_own_rows() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_lens(
        data.path(),
        "fs",
        child.pid(),
        &[
            "event seq=1 at=1700000000123 kind=write path=src/main.rs",
            "event seq=2 at=1700000000456 kind=remove path=a dir/with a space.txt",
        ],
    );
    let pid = child.pid().to_string();

    let human = read_feed(data.path(), &["fs", "logs", &pid]);
    assert!(
        human.contains(&format!("file-write feed — session {pid}")),
        "the header names this lens's feed: {human}"
    );
    assert!(human.contains("write   src/main.rs"), "{human}");
    assert!(
        human.contains("remove  a dir/with a space.txt"),
        "a path's spaces survive the wire's verbatim-last field: {human}"
    );

    let json = read_feed(data.path(), &["fs", "logs", &pid, "--json"]);
    assert_eq!(json.lines().count(), 2, "one object per event: {json}");
    assert!(json.contains(r#""kind":"write""#), "{json}");
    assert!(json.contains(r#""path":"src/main.rs""#), "{json}");
    assert!(
        json.contains(&format!(r#""session_pid":{pid}"#)),
        "each row carries the session it came from: {json}"
    );
    assert!(
        !json.contains("file-write feed"),
        "the header is suppressed under --json so the stream is valid NDJSON: {json}"
    );
}

/// The process lens: a different socket directory, a different header, and a row that leads with
/// the enforcement verdict.
#[test]
fn the_process_lens_reads_its_own_socket_and_renders_its_own_rows() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_lens(
        data.path(),
        "proc",
        child.pid(),
        &[
            "event seq=1 at=1700000000123 pid=4242 verdict=observe cmd=rg --json needle",
            "event seq=2 at=1700000000456 pid=4243 verdict=deny by=/bin/bash cmd=/usr/bin/curl",
        ],
    );
    let pid = child.pid().to_string();

    let human = read_feed(data.path(), &["proc", "logs", &pid]);
    assert!(
        human.contains(&format!("process feed — session {pid}")),
        "{human}"
    );
    assert!(human.contains("observe 4242  rg --json needle"), "{human}");
    assert!(human.contains("deny    4243  /usr/bin/curl"), "{human}");

    let json = read_feed(data.path(), &["proc", "logs", &pid, "--json"]);
    assert!(json.contains(r#""command":"rg --json needle""#), "{json}");
    assert!(json.contains(r#""verdict":"deny""#), "{json}");
    assert!(json.contains(r#""pid":4243"#), "{json}");
}

/// The ssh-agent lens: a third socket directory, a third header, and a row of `kind` then detail.
#[test]
fn the_ssh_agent_lens_reads_its_own_socket_and_renders_its_own_rows() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_lens(
        data.path(),
        "ssh-agent",
        child.pid(),
        &[
            "event seq=1 at=1700000000123 kind=sign detail=deploy@example",
            "event seq=2 at=1700000000456 kind=refuse detail=a key the grant does not name",
        ],
    );
    let pid = child.pid().to_string();

    let human = read_feed(data.path(), &["ssh-agent", "logs", &pid]);
    assert!(
        human.contains(&format!("ssh-agent feed — session {pid}")),
        "{human}"
    );
    assert!(human.contains("sign     deploy@example"), "{human}");
    assert!(
        human.contains("refuse   a key the grant does not name"),
        "{human}"
    );

    let json = read_feed(data.path(), &["ssh-agent", "logs", &pid, "--json"]);
    assert!(json.contains(r#""kind":"refuse""#), "{json}");
    assert!(
        json.contains(r#""detail":"a key the grant does not name""#),
        "{json}"
    );
}

/// A session older than its ring says so at the first read, in the lens's own view and in the merged
/// one: without it, a record that no longer holds its beginning reads as all of it. Under `--json`
/// the stream has no line for it, so standard error says it.
#[test]
fn a_first_read_says_how_many_events_the_ring_no_longer_holds() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_reply(
        data.path(),
        "ssh-agent",
        child.pid(),
        "dropped=7\nhead=8\nevent seq=8 at=1700000000123 kind=sign detail=deploy@example\nok\n"
            .to_string(),
    );
    let pid = child.pid().to_string();
    let rows: [(&[&str], &str); 2] = [
        (
            &["ssh-agent", "logs", &pid],
            "(7 earlier event(s) evicted from the ring before this read)",
        ),
        (
            &["logs", &pid],
            "ssh: 7 earlier event(s) evicted from its ring before this read",
        ),
    ];
    for (args, said) in rows {
        let run = |json: &[&str]| {
            let out = run_view(
                common::isolated_sbx("")
                    .args(args)
                    .args(json)
                    .env("XDG_DATA_HOME", data.path()),
            );
            assert!(out.status.success(), "{args:?} {json:?}: {out:?}");
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let (human, _) = run(&[]);
        assert!(human.contains(said), "{args:?}: {human}");
        let (stream, err) = run(&["--json"]);
        assert_eq!(stream.lines().count(), 1, "{args:?}: {stream}");
        assert!(
            err.contains(&format!("7 earlier event(s) of session {pid} were evicted")),
            "{args:?}: {err}"
        );
    }
}

/// `--follow` is the half of the view a single read never exercises, and the half where a mistake
/// is silent: the cursor it carries forward, the gap it admits to when the ring moved on without it,
/// and how it decides the session is over. All three are asserted from the outside — the cursor by
/// what the socket was actually asked.
#[test]
fn a_follow_walks_its_cursor_reports_the_gap_and_stops_when_the_session_ends() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    let asked = serve_script(
        data.path(),
        "fs",
        child.pid(),
        vec![
            // The opening tail: one event, cursor now at 1.
            frame(&["event seq=1 at=1700000000123 kind=write path=first.rs"]),
            // The ring moved on while the view was between polls: three events fell off unseen,
            // and the one it does get is seq 5, so the cursor must jump to 5 and not to 2.
            "dropped=3\nhead=5\nevent seq=5 at=1700000000456 kind=create path=later.rs\nok\n"
                .to_string(),
            // Nothing new. The cursor must be unchanged, not rewound.
            "head=5\nok\n".to_string(),
        ],
    );
    let pid = child.pid().to_string();

    let feed = read_feed(data.path(), &["fs", "logs", &pid, "--follow"]);
    assert!(feed.contains("write   first.rs"), "{feed}");
    assert!(
        feed.contains("(3 earlier event(s) evicted from the ring before this poll)"),
        "a gap is surfaced, never silently swallowed: {feed}"
    );
    assert!(feed.contains("create  later.rs"), "{feed}");
    assert!(
        feed.contains(&format!("(session {pid} ended)")),
        "an absent socket after a good first read is the end of the session, not an error: {feed}"
    );

    assert_eq!(
        *asked.lock().unwrap(),
        ["LOG", "LOG after=1", "LOG after=5"],
        "each poll resumes from the head the last one reported"
    );
}

/// `-n` and `--lines` keep the last events of a first read, and what the ring let go of before it
/// is told as it is without them. What a follow reads after it is shown whole.
#[test]
fn a_view_of_one_feed_shows_the_last_events_it_is_asked_for() {
    let write = |n: u32| format!("event seq={n} at=170000000000{n} kind=write path=f{n}");
    let first = format!(
        "dropped=7\nhead=3\n{}\n{}\n{}\nok\n",
        write(1),
        write(2),
        write(3)
    );
    let then = format!("head=5\n{}\n{}\nok\n", write(4), write(5));
    for (asked, kept) in [
        (&[][..], &[1, 2, 3, 4, 5][..]),
        (&["-n", "1"], &[3, 4, 5]),
        (&["--lines", "2"], &[2, 3, 4, 5]),
        (&["-n", "0"], &[4, 5]),
        (&["-n", "9"], &[1, 2, 3, 4, 5]),
    ] {
        let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
        let child = Standin::new();
        common::write_session_record(data.path(), child.pid(), "project", project.path());
        let replies = vec![first.clone(), then.clone()];
        serve_script(data.path(), "fs", child.pid(), replies);
        let pid = child.pid().to_string();
        let feed = read_feed(
            data.path(),
            &[&["fs", "logs", &pid, "--follow"][..], asked].concat(),
        );
        let shown: Vec<u32> = (1..=5)
            .filter(|n| feed.contains(&format!("write   f{n}\n")))
            .collect();
        assert_eq!(shown, kept, "{asked:?}: {feed}");
        let gone = "(7 earlier event(s) evicted from the ring before this read)";
        assert!(feed.contains(gone), "{asked:?}: {feed}");
    }

    // The same of a session that has ended, read from the record it left.
    let (data, project) = (TmpDir::new("l"), TmpDir::new("p"));
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let records = data.path().join("sbx").join("fs");
    std::fs::create_dir_all(&records).unwrap();
    std::fs::write(
        records.join("record-7-100.log"),
        format!(
            "project={}\n{}\n{}\n{}\n",
            canon.display(),
            write(1),
            write(2),
            write(3)
        ),
    )
    .unwrap();
    let out = run_view(
        common::isolated_sbx("")
            .args(["fs", "logs", "7", "--lines", "2", "--json"])
            .current_dir(&canon)
            .env("XDG_DATA_HOME", data.path()),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let kept: Vec<_> = (1..=3)
        .filter(|n| text.contains(&format!("\"f{n}\"")))
        .collect();
    assert_eq!(kept, [2, 3], "{out:?}");
}

/// The merged view follows several rings, and what one of them let go of between two polls is told
/// under the name of its feed: the files an agent wrote are not the programs it ran. Under `--json`
/// standard error says it, as it does at the first read.
#[test]
fn a_merged_follow_names_the_feed_whose_ring_let_events_go() {
    for json in [false, true] {
        let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
        let child = Standin::new();
        common::write_session_record(data.path(), child.pid(), "project", project.path());
        let write = |n: u32| format!("event seq={n} at=170000000000{n} kind=write path=f{n}");
        let exec =
            |n: u32| format!("event seq={n} at=170000000000{n} pid=42 verdict=observe cmd=p{n}");
        serve_script(
            data.path(),
            "fs",
            child.pid(),
            vec![
                frame(&[&write(1)]),
                format!("dropped=3\nhead=5\n{}\nok\n", write(5)),
                "head=5\nok\n".to_string(),
            ],
        );
        serve_script(
            data.path(),
            "proc",
            child.pid(),
            vec![
                frame(&[&exec(1)]),
                "head=1\nok\n".to_string(),
                format!("dropped=2\nhead=4\n{}\nok\n", exec(4)),
            ],
        );
        let pid = child.pid().to_string();
        let mut view = common::isolated_sbx("");
        view.args(["logs", &pid, "--follow"]);
        view.args(json.then_some("--json"));
        let out = run_view(view.env("XDG_DATA_HOME", data.path()));
        assert!(out.status.success(), "{out:?}");
        let (text, errors) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        for (feed, n) in [("fs", 3), ("proc", 2)] {
            let said = match json {
                false => {
                    format!("{feed}: {n} earlier event(s) evicted from its ring before this poll")
                }
                true => format!("logs: {feed}: {n} earlier event(s) of session {pid} were evicted"),
            };
            let told = if json { &errors } else { &text };
            assert_eq!(told.matches(&said).count(), 1, "{said}: {text}{errors}");
        }
        let all = text.matches("evicted").count() + errors.matches("evicted").count();
        assert_eq!(all, 2, "{text}{errors}");
    }
}

/// A follow whose session stops answering in full names it on standard error, once each time it
/// stops, and asks again from the cursor it held: for the single-lens view and for the merged view.
/// A follow that went quiet there would read exactly like a session with nothing new.
#[test]
fn a_follow_names_a_session_each_time_it_stops_answering() {
    for args in [&["fs", "logs"][..], &["logs", "--feed", "fs"][..]] {
        let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
        let child = Standin::new();
        common::write_session_record(data.path(), child.pid(), "project", project.path());
        let asked = serve_turns(
            data.path(),
            "fs",
            child.pid(),
            stalls_twice(
                "event seq=1 at=1700000000123 kind=write path=first.rs",
                "event seq=2 at=1700000000456 kind=create path=later.rs",
            ),
        );
        let pid = child.pid().to_string();
        let mut argv: Vec<&str> = args.to_vec();
        argv.push(&pid);
        argv.push("--follow");

        let out = run_view(
            common::isolated_sbx("")
                .args(&argv)
                .env("XDG_DATA_HOME", data.path()),
        );
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(0), "{argv:?}: {stdout}{stderr}");
        assert_eq!(
            times_named(&stderr),
            2,
            "{argv:?}: named once each time the session stopped answering: {stderr}"
        );
        assert!(
            stderr.contains(&format!("session {pid} did not answer in full")),
            "{argv:?}: {stderr}"
        );
        assert!(
            stdout.contains("first.rs") && stdout.contains("later.rs"),
            "{argv:?}: what came whole is shown: {stdout}"
        );
        assert!(
            stdout.contains(&format!("session {pid} ended")),
            "{argv:?}: {stdout}"
        );
        assert_eq!(
            *asked.lock().unwrap(),
            ["LOG", "LOG after=1", "LOG after=1"],
            "{argv:?}: the polls across the run ask from the cursor the last whole answer left"
        );
    }
}

/// A session's project is written as text wherever a view names it: the header of a live view and
/// of a recorded one, and the list a view without an id prints when several sessions answer. A
/// directory name can carry an escape sequence or a right-to-left override, and `sbx session ls`
/// already writes the same path through `diag::visible`.
#[test]
fn a_view_writes_its_sessions_project_as_text() {
    let mut painted = Vec::new();
    for (shape, name, escaped) in [
        ("a screen clear", "proj\u{1b}[2J", "proj\\x1b[2J"),
        (
            "a right-to-left override",
            "proj\u{202e}txt",
            "proj\\u{202e}txt",
        ),
    ] {
        let raw = name.chars().nth(4).expect("the shape's character");
        let (data, root) = (TmpDir::new("l"), TmpDir::new("l"));
        let project = root.path().join(name);
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(&project).unwrap();
        let (one, two) = (Standin::new(), Standin::new());
        common::write_session_record(data.path(), one.pid(), "project", &project);
        serve_lens(
            data.path(),
            "fs",
            one.pid(),
            &["event seq=1 at=1700000000123 kind=write path=first.rs"],
        );

        // The header of a live view.
        let header = read_feed(data.path(), &["fs", "logs", &one.pid().to_string()]);
        if header.contains(raw) || !header.contains(escaped) {
            painted.push(format!("{shape}, live header: {header:?}"));
        }

        // The header of a view without an id, the one session of the project answering.
        let out = run_view(
            common::isolated_sbx("")
                .args(["fs", "logs"])
                .current_dir(&project)
                .env("XDG_DATA_HOME", data.path()),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!("{shape}, the project's session header: {stdout:?}"));
        }

        // The list of a view without an id, once two sessions answer for the project.
        common::write_session_record(data.path(), two.pid(), "project", &project);
        let out = run_view(
            common::isolated_sbx("")
                .args(["fs", "logs"])
                .current_dir(&project)
                .env("XDG_DATA_HOME", data.path()),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains(raw) || !stderr.contains(escaped) {
            painted.push(format!("{shape}, the list of sessions: {stderr:?}"));
        }

        // The header of a finished session's recorded view.
        let lens_dir = data.path().join("sbx").join("fs");
        std::fs::create_dir_all(&lens_dir).unwrap();
        std::fs::write(
            lens_dir.join("record-7-100.log"),
            format!(
                "project={}\nevent seq=1 at=1700000000100 kind=write path=recorded.rs\n",
                project.display()
            ),
        )
        .unwrap();
        let out = run_view(
            common::isolated_sbx("")
                .args(["fs", "logs", "7"])
                .current_dir(&project)
                .env("XDG_DATA_HOME", data.path()),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!("{shape}, recorded header: {stdout:?}"));
        }
        // And the merged view of that recorded session.
        let out = run_view(
            common::isolated_sbx("")
                .args(["logs", "7", "--feed", "fs"])
                .current_dir(&project)
                .env("XDG_DATA_HOME", data.path()),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout.contains(raw) || !stdout.contains(escaped) {
            painted.push(format!("{shape}, merged recorded header: {stdout:?}"));
        }
    }
    assert!(
        painted.is_empty(),
        "the project must be written as text:\n{}",
        painted.join("\n")
    );
}

/// The list printed when several live sessions answer names each one's project written out. A
/// directory is the user's to name, so a line break in it would start a line that reads as sbx's
/// own, and an escape sequence would reach the terminal. One row per list: `proc ls` and a view
/// with no id, which two sessions of the project answer, then both with the cage name they share.
#[test]
fn the_list_printed_when_several_sessions_answer_writes_the_project_out() {
    let forged = "sbx: note: forged";
    let (data, root) = (TmpDir::new("l"), TmpDir::new("l"));
    let project = root.path().join(format!("o\n{forged}\u{1b}[31m"));
    std::fs::create_dir(&project).unwrap();
    let project = std::fs::canonicalize(&project).unwrap();
    let (one, two) = (Standin::new(), Standin::new());
    for pid in [one.pid(), two.pid()] {
        common::write_session_record(data.path(), pid, "project", &project);
    }
    // The cage name both sessions answer to: `sbx-` and the sanitized basename.
    let shared = "sbx-o-sbx-note-forged-31m";
    let failed: Vec<String> = [
        (&["proc", "ls"][..], "live sessions — name one by its PID"),
        (&["fs", "logs"], "live sessions — name one by its PID"),
        (&["proc", "ls", shared], "live sessions answer to"),
        (&["fs", "logs", shared], "live sessions answer to"),
    ]
    .into_iter()
    .filter_map(|(args, phrase)| {
        let out = run_view(
            common::isolated_sbx("")
                .args(args)
                .current_dir(&project)
                .env("XDG_DATA_HOME", data.path()),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        (!err.contains(phrase)
            || !err.contains("o\\x0asbx: note: forged\\x1b[31m")
            || err.lines().any(|l| l.starts_with(forged))
            || err.contains('\x1b'))
        .then(|| format!("{args:?}: {err:?}"))
    })
    .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A view whose output cannot be written for any other reason than the reader leaving fails, and
/// says so once, as every verb's output does. With standard output on `/dev/full`, every write is
/// `ENOSPC`, what a `> file` on a full disk meets: read as a reader gone, the view ended at exit 0
/// with the file cut short. This suite holds no capability skip, so `/dev/full` is opened outright:
/// every Linux has it.
#[test]
fn a_view_that_cannot_write_its_output_fails_once() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_lens(
        data.path(),
        "fs",
        child.pid(),
        &["event seq=1 at=1700000000123 kind=write path=first.rs"],
    );
    let pid = child.pid().to_string();
    for args in [&["fs", "logs"][..], &["logs", "--feed", "fs"][..]] {
        let mut argv: Vec<&str> = args.to_vec();
        argv.push(&pid);
        let out = common::isolated_sbx("")
            .args(&argv)
            .env("XDG_DATA_HOME", data.path())
            .stdin(std::process::Stdio::null())
            .stdout(full.try_clone().expect("dup /dev/full"))
            .output()
            .expect("spawn sbx");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{argv:?}: {stderr}");
        assert_eq!(
            stderr.matches("cannot write to standard output").count(),
            1,
            "{argv:?}: said once: {stderr}"
        );
    }

    // And a finished session's view, read from the record its lens left, writes through its own
    // loop: the same accounting holds there.
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let lens_dir = data.path().join("sbx").join("fs");
    std::fs::create_dir_all(&lens_dir).unwrap();
    std::fs::write(
        lens_dir.join("record-7-100.log"),
        format!(
            "project={}\nevent seq=1 at=1700000000100 kind=write path=recorded.rs\n",
            canon.display()
        ),
    )
    .unwrap();
    let out = common::isolated_sbx("")
        .args(["fs", "logs", "7"])
        .current_dir(&canon)
        .env("XDG_DATA_HOME", data.path())
        .stdin(std::process::Stdio::null())
        .stdout(full.try_clone().expect("dup /dev/full"))
        .output()
        .expect("spawn sbx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "a recorded view: {stderr}");
    assert_eq!(
        stderr.matches("cannot write to standard output").count(),
        1,
        "a recorded view: said once: {stderr}"
    );
}

/// A view whose session refuses its read names the refusal and fails: the session was reached, so
/// its lens is not absent, and it holds no empty feed either. Read as lines with nothing to keep,
/// the refusal was a view that listed nothing at exit 0; read as an error, it was the sentence for
/// a lens never stood up.
#[test]
fn a_view_names_a_session_that_refuses_its_read() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", project.path());
    serve_reply(data.path(), "fs", child.pid(), "err not-now\n".to_string());
    let pid = child.pid().to_string();

    for args in [&["fs", "logs"][..], &["logs", "--feed", "fs"][..]] {
        let mut argv: Vec<&str> = args.to_vec();
        argv.push(&pid);
        let out = run_view(
            common::isolated_sbx("")
                .args(&argv)
                .env("XDG_DATA_HOME", data.path()),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{argv:?}: {stderr}");
        assert!(
            stderr.contains("did not answer in full") && stderr.contains("not-now"),
            "{argv:?}: the refusal is named as one: {stderr}"
        );
    }
}

/// A follow whose session answers a poll with an error goes on following it: the session was
/// reached, so it has not ended, and only a session that is gone ends the follow, as for
/// `sbx net logs`. The refusal is named on standard error, the next poll asks again from the same
/// cursor, and what that poll gets is shown. Read as the end, it would close the view on a live
/// session.
#[test]
fn a_follow_goes_on_past_a_poll_its_session_answers_with_an_error() {
    for args in [&["fs", "logs"][..], &["logs", "--feed", "fs"][..]] {
        let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
        let child = Standin::new();
        common::write_session_record(data.path(), child.pid(), "project", project.path());
        let asked = serve_script(
            data.path(),
            "fs",
            child.pid(),
            vec![
                frame(&["event seq=1 at=1700000000123 kind=write path=first.rs"]),
                "err not-now\n".to_string(),
                "head=2\nevent seq=2 at=1700000000456 kind=create path=later.rs\nok\n".to_string(),
            ],
        );
        let pid = child.pid().to_string();
        let mut argv: Vec<&str> = args.to_vec();
        argv.push(&pid);
        argv.push("--follow");

        let out = run_view(
            common::isolated_sbx("")
                .args(&argv)
                .env("XDG_DATA_HOME", data.path()),
        );
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(0), "{argv:?}: {stdout}{stderr}");
        assert!(
            stderr.contains("not-now"),
            "{argv:?}: the refusal is named: {stderr}"
        );
        assert!(
            stdout.contains("later.rs"),
            "{argv:?}: the poll after the refusal is shown: {stdout}"
        );
        assert_eq!(
            *asked.lock().unwrap(),
            ["LOG", "LOG after=1", "LOG after=1"],
            "{argv:?}: the refused poll is asked again from the same cursor"
        );
    }
}

/// A feed of the merged view that did not answer in full at the first read is asked again by the
/// follow, from the start of its ring, rather than dropped for the rest of it. It is named on
/// standard error once, whatever the format, and the polls that go on not answering do not name it
/// again; the header says it is asked again. Its rows are shown once it answers, and the follow
/// exits 0.
#[test]
fn a_merged_follow_asks_again_a_feed_that_did_not_answer_at_first() {
    for json in [false, true] {
        let dir = TmpDir::new("l");
        let data = dir.path();
        let standin = Standin::new();
        let pid = standin.pid();
        common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
        serve_script(
            data,
            "fs",
            pid,
            vec![
                frame(&["event seq=1 at=1700000000100 kind=write path=whole.rs"]),
                "head=1\nok\n".to_string(),
                "head=1\nok\n".to_string(),
            ],
        );
        let asked = serve_turns(
            data,
            "proc",
            pid,
            vec![
                Turn::Answer("head=1\n".to_string()),
                Turn::Refuse,
                Turn::Answer(frame(&[
                    "event seq=1 at=1700000000200 pid=4242 verdict=observe cmd=late-arrival",
                ])),
            ],
        );
        let pid = pid.to_string();
        let mut args = vec!["logs", &pid, "--feed", "fs,proc", "--follow"];
        if json {
            args.push("--json");
        }

        let out = run_view(
            common::isolated_sbx("")
                .args(&args)
                .env("XDG_DATA_HOME", data),
        );
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stdout}{stderr}");
        assert!(stdout.contains("late-arrival"), "{args:?}: {stdout}");
        assert_eq!(
            *asked.lock().unwrap(),
            ["LOG", "LOG after=0"],
            "{args:?}: asked again from the start of its ring"
        );
        assert_eq!(times_named(&stderr), 1, "{args:?}: {stderr}");
        assert!(
            stderr.contains("its proc rows are not shown until a poll gets them whole"),
            "{args:?}: {stderr}"
        );
        if !json {
            assert!(
                stdout.contains(
                    "proc: its answer did not arrive in full, so none of it is shown until a \
                     poll gets it whole"
                ),
                "the header says the feed is asked again: {stdout}"
            );
            assert!(stdout.contains(&format!("session {pid} ended")), "{stdout}");
        }
    }
}

/// A token that is not UTF-8 is named in the refusal, by every view and by `sbx logs`.
///
/// Read through its UTF-8 form, such a token is `""`, and the refusal would name an empty argument
/// that was never typed.
#[test]
fn a_view_names_an_argument_that_is_not_utf8() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    let data = TmpDir::new("l");
    for verb in [
        &["fs", "logs"][..],
        &["proc", "logs"],
        &["ssh-agent", "logs"],
        &["logs"],
    ] {
        let out = common::isolated_sbx("")
            .args(verb)
            .arg(OsString::from_vec(b"caf\xe9".to_vec()))
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the logs view");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{verb:?}: {err}");
        assert!(
            err.contains(r#"unexpected argument "caf\xE9""#),
            "{verb:?} names the token it refuses: {err}"
        );
    }
}

/// The three views take the same flags and refuse the same things in their own name. A view that
/// borrowed a sibling's name here would be reporting the wrong command to the user.
#[test]
fn each_view_refuses_a_bad_argument_in_its_own_name() {
    let data = TmpDir::new("l");
    for (args, verb) in [
        (["fs", "logs", "--nope"], "fs logs"),
        (["proc", "logs", "--nope"], "proc logs"),
        (["ssh-agent", "logs", "--nope"], "ssh-agent logs"),
    ] {
        let out = common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the logs view");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(
            err.contains(&format!("sbx: {verb}: unexpected argument")),
            "{args:?} should name itself `{verb}`: {err}"
        );
    }

    // Two ids is the other shared refusal, and it too must be named by the right command.
    let out = common::isolated_sbx("")
        .args(["ssh-agent", "logs", "1", "2"])
        .env("XDG_DATA_HOME", data.path())
        .output()
        .expect("run the logs view");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("sbx: ssh-agent logs: at most one session id"),
        "{err}"
    );
}

/// Bind `<data>/sbx/tasks/<pid>/log.sock` — the task plane's host-only socket, which does not follow
/// the `control-<pid>.sock` shape the lenses share.
fn serve_task(data: &Path, pid: u32, events: &[&str]) {
    let dir = data.join("sbx").join("tasks").join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join("log.sock")).expect("bind the task log socket");
    let reply = frame(events);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let _ = (&stream).write_all(reply.as_bytes());
            let _ = (&stream).flush();
        }
    });
}

/// Serve the task plane with a reply that carries **no** `head=` line — an older session's plane,
/// which returns its whole window and has no cursor to follow from.
fn serve_task_without_a_cursor(data: &Path, pid: u32, events: &[&str]) {
    let dir = data.join("sbx").join("tasks").join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join("log.sock")).expect("bind the task log socket");
    let mut reply = String::new();
    for e in events {
        reply.push_str(e);
        reply.push('\n');
    }
    reply.push_str("ok\n");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let _ = (&stream).write_all(reply.as_bytes());
            let _ = (&stream).flush();
        }
    });
}

/// "Recording nothing" is about feeds that did not **answer**. A feed that answered with its whole
/// window but no cursor still answered, and its rows are collected — a merged view that threw them
/// away would tell the reader the session is recording nothing while holding its record in hand.
/// The only feed that can do this is `task`, whose older plane returns rows with no `head=`.
#[test]
fn a_feed_that_answers_without_a_cursor_is_still_a_recording_session() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    // Nothing else bound: every other feed fails its connect, exactly as on a session that
    // recorded only its declared operations.
    serve_task_without_a_cursor(
        data,
        pid,
        &[
            "event seq=1 cur=1 at=1700000000500 started=1700000000200 exit=0 redacted=0 \
           truncated=0 timed_out=0 stopped=0 detached=0 elapsed_ms=300 task=db-query",
        ],
    );

    let out = read_feed(data, &["logs", &pid.to_string()]);
    assert!(
        !out.contains("recording nothing"),
        "a feed that answered is a recording session: {out}"
    );
    assert!(
        out.contains("db-query"),
        "and the rows it already returned must be shown: {out}"
    );
    assert!(
        out.contains("shown once, not followed"),
        "with the reason it cannot be followed: {out}"
    );

    // `--json` has no header to say it in: a follow that ends after the first read says why on
    // standard error, and a view read once has nothing to say.
    for (follow, told) in [(&["--follow"][..], 1), (&[], 0)] {
        let out = run_view(
            common::isolated_sbx("")
                .args(["logs", &pid.to_string(), "--json"])
                .args(follow)
                .env("XDG_DATA_HOME", data),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{follow:?}: {err}");
        assert_eq!(
            err.matches("logs: task: ").count(),
            told,
            "{follow:?}: {err}"
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).lines().count(),
            1,
            "{follow:?}: the row it holds, and nothing else"
        );
    }
}

/// `-n` keeps the latest of what every feed holds, whichever each came from, in the order they
/// happened; `--json` gives each the fields the guide shows, and nothing else.
#[test]
fn the_merged_view_keeps_its_latest_rows_and_names_each_field() {
    let data = TmpDir::new("l");
    let child = Standin::new();
    common::write_session_record(data.path(), child.pid(), "project", data.path());
    let (pid, number) = (child.pid(), child.pid().to_string());
    serve_lens(
        data.path(),
        "fs",
        pid,
        &[
            "event seq=1 at=1700000000100 kind=write path=first.rs",
            "event seq=2 at=1700000000300 kind=create path=third.rs",
        ],
    );
    serve_lens(
        data.path(),
        "proc",
        pid,
        &[
            "event seq=1 at=1700000000200 pid=4242 verdict=observe cmd=second",
            "event seq=2 at=1700000000400 pid=4243 verdict=deny by=/bin/bash cmd=fourth",
        ],
    );
    let view = |more: &[&str]| {
        let args = [&["logs", &number, "--feed", "fs,proc"][..], more].concat();
        read_feed(data.path(), &args)
    };
    let all = view(&["--json"]);
    let rows: Vec<serde_json::Value> = (all.lines())
        .map(|line| serde_json::from_str(line).expect("one object per line"))
        .collect();
    let row = |at: u64, feed: &str, token: &str, subject: &str| {
        serde_json::json!({
            "session_pid": pid, "at_epoch_ms": at, "feed": feed, "token": token,
            "subject": subject,
        })
    };
    let wanted = [
        row(1700000000100, "fs", "write", "first.rs"),
        row(1700000000200, "proc", "observe", "second"),
        row(1700000000300, "fs", "create", "third.rs"),
        row(1700000000400, "proc", "deny", "fourth"),
    ];
    assert_eq!(rows, wanted);

    let latest = all.lines().skip(2).collect::<Vec<_>>();
    for flag in ["-n", "--lines"] {
        let kept = view(&["--json", flag, "2"]);
        assert_eq!(kept.lines().collect::<Vec<_>>(), latest, "{flag}");
    }
    let text = view(&["-n", "2"]);
    let at = |word: &str| text.find(word);
    assert!(
        at("third.rs") < at("fourth") && at("third.rs").is_some(),
        "{text}"
    );
    assert!(at("first.rs").is_none() && at("second").is_none(), "{text}");
}

/// What makes a finished session's rows read as more than they are is said on standard error under
/// `--json`, which writes no header: a record that stopped before its session, a pid that names two
/// recorded sessions, and a feed `--feed` asked for that recorded nothing. The other feeds that
/// recorded nothing are not named there. Both views say it, and the stream stays objects alone. For
/// a reader without `--json` they say in their own lines that the record stopped.
#[test]
fn what_a_record_lacks_is_said_beside_its_json() {
    let (dir, project) = (TmpDir::new("l"), TmpDir::new("p"));
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let lens_dir = dir.path().join("sbx").join("fs");
    std::fs::create_dir_all(&lens_dir).unwrap();
    for ticks in [100, 200] {
        std::fs::write(
            lens_dir.join(format!("record-7-{ticks}.log")),
            format!(
                "project={}\nevent seq=1 at=1700000000100 kind=write path=kept-{ticks}\n\
                 truncated=1\n",
                canon.display()
            ),
        )
        .unwrap();
    }
    const CUT: &str = "the record of session 7 stops before the session does, at its size cap or \
                       where it could not be written, so its last events are missing";
    const REUSED: &str = "more than one session recorded under pid 7";
    const ASKED_FOR: &str = "logs: proc: ";
    for (args, said) in [
        (&["fs", "logs", "7", "--json"][..], &[CUT, REUSED][..]),
        (&["logs", "7", "--json"], &[CUT, REUSED]),
        (
            &["logs", "7", "--json", "--feed", "fs,proc"],
            &[CUT, REUSED, ASKED_FOR],
        ),
    ] {
        let out = common::isolated_sbx("")
            .args(args)
            .current_dir(&canon)
            .env("XDG_DATA_HOME", dir.path())
            .stdin(Stdio::null())
            .output()
            .expect("read the record");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {err}");
        for told in [CUT, REUSED, ASKED_FOR] {
            let times = usize::from(said.contains(&told));
            assert_eq!(err.matches(told).count(), times, "{args:?}: {told}: {err}");
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{args:?}: {l}: {e}")))
            .collect();
        assert_eq!(rows.len(), 1, "{args:?}: {text}");
        assert!(text.contains("kept-200"), "the latest session: {text}");
    }
    let cut = CUT.replace("the record of session 7", "this record");
    for (args, said) in [
        (&["fs", "logs", "7"][..], format!("({cut})")),
        (&["logs", "7"], format!("fs: {cut}")),
    ] {
        let mut view = common::isolated_sbx("");
        view.args(args).current_dir(&canon);
        let out = run_view(view.env("XDG_DATA_HOME", dir.path()));
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.matches(&said).count(), 1, "{args:?}: {text}");
    }
}

/// What a feed did not see by its own account is said by every view of it: the feed's own and the
/// merged one, of a running session and of a record, and under `--json`, whose objects are events, on
/// standard error. A session gives all of it at every read, so a follow says each once.
#[test]
fn what_a_feed_did_not_see_is_said_by_every_view() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("p"));
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let lens_dir = data.path().join("sbx").join("fs");
    std::fs::create_dir_all(&lens_dir).unwrap();
    const EVENT: &str = "event seq=1 at=1700000000100 kind=write path=kept.rs";
    const FULL: &str = "gap=1700000000200 the queue overflowed \u{1b}[31m";
    const SAID: &str = "the queue overflowed \\x1b[31m";
    let record = format!("project={}\n{EVENT}\n{FULL}\n", canon.display());
    std::fs::write(lens_dir.join("record-7-100.log"), record).unwrap();
    let live = Standin::new();
    common::write_session_record(data.path(), live.pid(), "project", &canon);
    let reply = format!("head=1\n{FULL}\n{EVENT}\nok\n");
    serve_reply(data.path(), "fs", live.pid(), reply);

    let running = live.pid().to_string();
    for id in ["7", &running] {
        for view in [&["fs", "logs", id][..], &["logs", id, "--feed", "fs"]] {
            for json in [false, true] {
                let mut cmd = common::isolated_sbx("");
                cmd.args(view).current_dir(&canon);
                cmd.args(json.then_some("--json"));
                let out = run_view(cmd.env("XDG_DATA_HOME", data.path()));
                let of = |bytes: &[u8]| String::from_utf8_lossy(bytes).matches(SAID).count();
                let at = format!("{view:?}, json: {json}: {out:?}");
                assert!(out.status.success(), "{at}");
                let said = (of(&out.stdout), of(&out.stderr));
                assert_eq!(said, (usize::from(!json), usize::from(json)), "{at}");
                let rows = String::from_utf8_lossy(&out.stdout)
                    .matches("kept.rs")
                    .count();
                assert_eq!(rows, 1, "{at}");
            }
        }
    }

    let later = "gap=1700000000300 the observation stopped";
    for view in ["fs", "merged"] {
        let session = Standin::new();
        common::write_session_record(data.path(), session.pid(), "project", &canon);
        serve_script(
            data.path(),
            "fs",
            session.pid(),
            vec![
                format!("head=1\n{FULL}\n{EVENT}\nok\n"),
                format!("head=1\n{FULL}\nok\n"),
                format!("head=1\n{FULL}\n{later}\nok\n"),
                format!("head=1\n{FULL}\n{later}\nok\n"),
            ],
        );
        let pid = session.pid().to_string();
        let args = match view {
            "fs" => &["fs", "logs", &pid, "--follow"][..],
            _ => &["logs", &pid, "--feed", "fs", "--follow"],
        };
        let feed = read_feed(data.path(), args);
        for said in [SAID, "the observation stopped"] {
            assert_eq!(feed.matches(said).count(), 1, "{view}: {said}: {feed}");
        }
    }
}

/// An answer that stops before its `ok` is a session that is there and said only part of what it
/// holds. The merged view names that feed and shows none of its rows beside the ones that came
/// whole; with no feed answering in full it refuses, and so does the feed's own view, rather than
/// print part of a record as all of it or say the lens was never stood up.
#[test]
fn a_feed_whose_answer_is_cut_short_is_named_and_shows_nothing() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "fs",
        pid,
        &["event seq=1 at=1700000000123 kind=write path=src/whole.rs"],
    );
    serve_reply(
        data,
        "proc",
        pid,
        "head=1\nevent seq=1 at=1700000000456 pid=4242 verdict=observe cmd=rg cut-short\n".into(),
    );
    let pid = pid.to_string();

    let both = ["logs", &pid, "--feed", "fs,proc"];
    let out = read_beside_an_unanswered_feed(data, &both, "proc");
    assert!(
        out.contains("src/whole.rs"),
        "the whole answer is shown: {out}"
    );
    assert!(
        !out.contains("cut-short"),
        "nothing of the cut answer is shown: {out}"
    );
    assert!(
        out.contains("proc: its answer did not arrive in full, so none of it is shown"),
        "the cut feed is named: {out}"
    );
    let json = [&both[..], &["--json"]].concat();
    let out = read_beside_an_unanswered_feed(data, &json, "proc");
    assert!(
        out.contains("src/whole.rs") && !out.contains("cut-short"),
        "{out}"
    );

    for args in [
        &["logs", &pid, "--feed", "proc"][..],
        &["proc", "logs", &pid][..],
    ] {
        let refused = common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data)
            .output()
            .expect("run the view");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("did not answer in full"),
            "{args:?} says why, not that the lens is missing: {stderr}"
        );
        assert!(
            !String::from_utf8_lossy(&refused.stdout).contains("cut-short"),
            "{args:?}"
        );
    }
}

/// A feed whose session refuses the reader, closing the connection before reading its command, is a
/// feed that did not answer in full, not one that was never stood up. The reader meets a reset or a
/// broken pipe there rather than an end of stream, and the views must not take that for a missing
/// lens.
#[test]
fn a_feed_whose_session_refuses_the_reader_is_named_as_unanswered() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "fs",
        pid,
        &["event seq=1 at=1700000000123 kind=write path=src/whole.rs"],
    );
    serve_refusal(data, "proc", pid);
    let pid = pid.to_string();

    let both = ["logs", &pid, "--feed", "fs,proc"];
    let out = read_beside_an_unanswered_feed(data, &both, "proc");
    assert!(
        out.contains("src/whole.rs"),
        "the whole answer is shown: {out}"
    );
    assert!(
        out.contains("proc: its answer did not arrive in full, so none of it is shown"),
        "the refused feed is named as unanswered: {out}"
    );

    for args in [
        &["logs", &pid, "--feed", "proc"][..],
        &["proc", "logs", &pid][..],
    ] {
        let refused = common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data)
            .output()
            .expect("run the view");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("did not answer in full"),
            "{args:?} says the session did not answer, not that the lens is missing: {stderr}"
        );
    }
}

/// A listing across sessions that reached one and did not get its whole answer says which, prints
/// none of the lines that say there is nothing, and exits 1: for a session that refused the reader,
/// closing before it read the command as the peer check does, and for one that cut its answer
/// short. None of them reads such a session as one holding nothing, at exit 0.
#[test]
fn a_listing_across_sessions_names_a_session_that_did_not_answer() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let standin = Standin::new();
    let pid = standin.pid();
    let project = std::fs::canonicalize(project.path()).expect("canonical project");
    common::write_session_record(data.path(), pid, "project", &project);
    // The exec supervisor refuses the reader; the egress plane cuts its answer after one line.
    serve_refusal(data.path(), "proc", pid);
    serve_reply(data.path(), "egress", pid, "head=1\n".into());

    let named = format!("session {pid} did not answer in full");
    for (args, nothing) in [
        (&["proc", "pending"][..], "no exec is parked"),
        (&["proc", "rules"][..], "no live session rules"),
        (&["net", "pending"][..], "pending egress requests"),
        (
            &["net", "rules", "--source", "session"][..],
            "no rules declared",
        ),
        (&["net", "logs"][..], "nothing to show"),
    ] {
        let out = common::isolated_sbx("")
            .args(args)
            .current_dir(&project)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the listing");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stdout}{stderr}");
        assert!(
            stderr.contains(&named),
            "{args:?} names the session: {stderr}"
        );
        assert!(
            !stdout.contains(nothing),
            "{args:?} says nothing is there while a session did not answer: {stdout}"
        );
    }

    // A document holds no such line: it is the empty list, and the code and the name beside it are
    // what tell it from the list of a session that holds nothing.
    for (args, list) in [
        (["proc", "pending", "--json"], "parked"),
        (["net", "pending", "--json"], "pending"),
    ] {
        let out = common::isolated_sbx("")
            .args(args)
            .current_dir(&project)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the listing");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&named),
            "{args:?} names the session: {stderr}"
        );
        assert_eq!(
            common::json_of(&out),
            serde_json::json!({ list: [] }),
            "{args:?}"
        );
    }

    // Outside an `--app` scope, a session that did not answer is not this listing's to name.
    for args in [
        &["net", "pending", "-a", "elsewhere"][..],
        &["net", "logs", "-a", "elsewhere"][..],
        &["proc", "pending", "-a", "elsewhere"][..],
    ] {
        let out = common::isolated_sbx("")
            .args(args)
            .current_dir(&project)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the listing");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
        assert!(!stderr.contains(&named), "{args:?}: {stderr}");
    }
}

/// `sbx net pending` says of a request how many of its copies no program waits for any more, in its
/// document as on its line.
#[test]
fn a_parked_request_says_how_many_of_its_copies_gave_up() {
    let data = TmpDir::new("l");
    let session = Standin::new();
    let row = |seq: u32, gave_up: &str, path: &str| {
        format!(
            "pending seq={seq} inc=- port=443 waiting=9{gave_up} host=api.test method=POST path={path}\n"
        )
    };
    let rows = [
        row(1, " gave_up=1", "/v1"),
        row(2, "", "/v1"),
        row(3, " gave_up=1", "/v1"),
        row(4, "", "/v2"),
    ];
    let listing = |args: &[&str]| {
        let out = common::isolated_sbx("")
            .args(["net", "pending"])
            .args(args)
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the listing");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
        out
    };
    let reply = format!("{}ok\n", rows.concat());
    serve_script(
        data.path(),
        "egress",
        session.pid(),
        vec![reply.clone(), reply],
    );

    let told = common::stdout_of(&listing(&[]));
    assert!(
        told.contains("POST api.test:443/v1  (×3, waiting 9s, 2 gave up)")
            && told.contains("POST api.test:443/v2  (waiting 9s)"),
        "{told}"
    );
    let listed = common::json_of(&listing(&["--json"]));
    let counts: Vec<_> = listed["pending"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|row| (row["count"].as_u64(), row["gave_up"].as_u64()))
        .collect();
    assert_eq!(counts, [(Some(3), Some(2)), (Some(1), Some(0))], "{listed}");
}

/// `sbx proc pending` tells which agent waits, as `sbx net pending` does: each session's programs
/// are under its app and its project, `-a` keeps those of one app, and a session with nothing
/// parked has no line.
#[test]
fn a_parked_program_is_listed_under_the_app_and_the_project_that_wait_for_it() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let (agent, plain, idle) = (Standin::new(), Standin::new(), Standin::new());
    let sessions = [
        (
            &agent,
            "global-app:demo",
            "pending id=7 pid=40 waiting=3 path=/bin/ssh\n",
        ),
        (
            &plain,
            "project",
            "pending id=9 pid=41 waiting=5 path=/bin/nc\n",
        ),
        (&idle, "global-app:demo", ""),
    ];
    for (session, runtime, rows) in sessions {
        common::write_session_record(data.path(), session.pid(), runtime, project.path());
        serve_reply(data.path(), "proc", session.pid(), format!("{rows}ok\n"));
    }
    let listing = |args: &[&str]| {
        let out = common::isolated_sbx("")
            .args(["proc", "pending"])
            .args(args)
            .current_dir(project.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("run the listing");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
        out
    };
    let (agent, plain) = (agent.pid(), plain.pid());
    let place = project.path().display();
    let of_the_agent =
        format!("  session {agent} [app:demo] {place}\n    {agent}.7  pid 40 · 3s  /bin/ssh\n");
    let of_the_shell =
        format!("  session {plain} [run] {place}\n    {plain}.9  pid 41 · 5s  /bin/nc\n");

    let all = common::stdout_of(&listing(&[]));
    assert!(
        all.contains(&of_the_agent) && all.contains(&of_the_shell),
        "{all}"
    );
    assert_eq!(
        all.lines().count(),
        5,
        "a head, two lines for each session that waits, and none for the other: {all}"
    );
    for flag in ["-a", "--app"] {
        let one = common::stdout_of(&listing(&[flag, "demo"]));
        assert_eq!(
            one,
            format!("parked exec — awaiting a decision\n{of_the_agent}"),
            "{flag}"
        );
    }
    assert_eq!(
        common::stdout_of(&listing(&["-a", "other"])),
        "no exec is parked awaiting a decision in a session of app `other`.\n"
    );

    let listed = common::json_of(&listing(&["--json", "-a", "demo"]));
    assert_eq!(
        listed,
        serde_json::json!({ "parked": [{
            "id": format!("{agent}.7"),
            "session_pid": agent,
            "project": place.to_string(),
            "label": "app:demo",
            "notif_id": 7,
            "pid": 40,
            "waiting_seconds": 3,
            "path": "/bin/ssh",
        }] })
    );
}

/// The redrawn view's `--json` snapshot names a session that did not answer in full, within its
/// `--app` scope, beside its empty `flows`. Without the name, the session would read as one with no
/// tunnel open.
#[test]
fn a_live_snapshot_names_a_session_that_did_not_answer() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data.path(), pid, "project", project.path());
    serve_refusal(data.path(), "egress", pid);

    let first_snapshot = |args: &[&str]| {
        let mut child = common::isolated_sbx("")
            .args(args)
            .env("XDG_DATA_HOME", data.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("run the live view");
        // Read over a channel, so a view that never writes its first snapshot fails the test
        // rather than holding it.
        let (tx, rx) = std::sync::mpsc::channel();
        let stdout = child.stdout.take().expect("the piped stdout");
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        let line = rx.recv_timeout(std::time::Duration::from_secs(60));
        let _ = child.kill();
        let _ = child.wait();
        // A view that wrote nothing is named as such, not read as an empty line that then fails
        // to parse.
        let line = line.unwrap_or_else(|_| panic!("{args:?}: no first snapshot within 60 s"));
        serde_json::from_str::<serde_json::Value>(&line)
            .unwrap_or_else(|e| panic!("{args:?}: one JSON object per tick ({e}): {line:?}"))
    };

    let named = first_snapshot(&["net", "live", "--json"]);
    assert_eq!(named["unanswered"][0]["pid"], pid, "{named}");
    assert_eq!(named["flows"], serde_json::json!([]), "{named}");

    let elsewhere = first_snapshot(&["net", "live", "--json", "-a", "elsewhere"]);
    assert_eq!(
        elsewhere["unanswered"],
        serde_json::json!([]),
        "outside the `--app` scope it is not this view's to name: {elsewhere}"
    );
}

/// `sbx net logs --follow` names a session that stops answering in full the same way: once each
/// time it stops, keeping its cursor, rather than skipping it without a word.
#[test]
fn an_egress_follow_names_a_session_each_time_it_stops_answering() {
    let (data, project) = (TmpDir::new("l"), TmpDir::new("l"));
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data.path(), pid, "project", project.path());
    let asked = serve_turns(
        data.path(),
        "egress",
        pid,
        stalls_twice(
            "event seq=1 at=1700000000100 port=443 verdict=deny proto=https reason=no-rule \
             host=first.example",
            "event seq=2 at=1700000000200 port=443 verdict=deny proto=https reason=no-rule \
             host=later.example",
        ),
    );

    // The follow outlives its sessions, so it is read until it says this one ended, then stopped.
    let mut child = common::isolated_sbx("")
        .args(["net", "logs", "--follow", "-i", "1"])
        .env("XDG_DATA_HOME", data.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the follow");
    let stderr = child.stderr.take().expect("the piped stderr");
    let stderr = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut BufReader::new(stderr), &mut text);
        text
    });
    // Lines arrive over a channel, so the deadline bounds a follow that never says it ended rather
    // than a read blocking past it.
    let (tx, rx) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().expect("the piped stdout");
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let ended = format!("session {pid} ended");
    let mut stdout = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !stdout.contains(&ended) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                stdout.push_str(&line);
                stdout.push('\n');
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let stderr = stderr.join().expect("the stderr reader");

    assert!(stdout.contains(&ended), "{stdout}{stderr}");
    assert_eq!(
        times_named(&stderr),
        2,
        "named once each time the session stopped answering: {stderr}"
    );
    assert!(
        stdout.contains("first.example") && stdout.contains("later.example"),
        "what came whole is shown: {stdout}"
    );
    let asked = asked.lock().unwrap().clone();
    let cursors: Vec<&str> = asked
        .iter()
        .map(|cmd| {
            cmd.split_whitespace()
                .find(|t| t.starts_with("after="))
                .unwrap_or("-")
        })
        .collect();
    assert_eq!(
        cursors,
        ["-", "after=1", "after=1"],
        "the polls across the run ask from the cursor the last whole answer left: {asked:?}"
    );
}

/// The merged view is the only one that can be wrong about *order*, and the only one that can lie by
/// omission. Both are checked here, over several feeds served at once and one left unbound.
///
/// The stamps are chosen so that every feed contributes exactly one row and the correct order is not
/// the order the feeds are read in — a view that concatenated its feeds, or sorted by anything but
/// the event's own time, produces a different sequence.
///
/// The task row is the load-bearing one. Its invocation *began* at .200 and its record was written
/// when it *ended* at .500: filed at the finish it would sort last, after the write it preceded.
#[test]
fn the_merged_view_orders_every_feed_by_when_it_happened() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));

    serve_lens(
        data,
        "proc",
        pid,
        &[
            "event seq=1 at=1700000000100 pid=4242 verdict=observe cmd=curl -s https://api.example.com",
        ],
    );
    serve_task(
        data,
        pid,
        &[
            "event seq=1 cur=1 at=1700000000500 started=1700000000200 exit=0 redacted=0 \
           truncated=0 timed_out=0 stopped=0 detached=0 elapsed_ms=300 task=db-query",
        ],
    );
    serve_lens(
        data,
        "egress",
        pid,
        &[
            "event seq=1 at=1700000000300 port=443 verdict=deny proto=https reason=no-rule \
           host=api.example.com",
        ],
    );
    serve_lens(
        data,
        "signer",
        pid,
        &[
            "event seq=1 at=1700000000350 kind=sign detail=demo-sigv4: PUT s3.example.com/bucket/key set Authorization",
        ],
    );
    serve_lens(
        data,
        "fs",
        pid,
        &["event seq=1 at=1700000000400 kind=write path=./retry.sh"],
    );
    // ssh-agent is deliberately not bound: an absent feed must be named, not passed over.

    let out = read_feed(data, &["logs", &pid.to_string()]);

    let lenses: Vec<&str> = out
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter(|w| ["proc", "task", "net", "fs", "ssh", "signer"].contains(w))
        .collect();
    assert_eq!(
        lenses,
        ["proc", "task", "net", "signer", "fs"],
        "every feed sorted by when its event happened, not by feed: {out}"
    );

    assert!(
        out.contains("curl -s https://api.example.com"),
        "each feed's verbatim field survives: {out}"
    );
    assert!(
        out.contains("api.example.com:443") && out.contains("(no-rule)"),
        "a refusal carries the category that says what to change: {out}"
    );
    assert!(out.contains("./retry.sh"), "{out}");
    assert!(out.contains("db-query"), "{out}");
    assert!(
        out.contains("demo-sigv4: PUT s3.example.com/bucket/key set Authorization"),
        "a signature names its signer, its request and the headers it put on: {out}"
    );

    assert!(
        out.contains("recording: proc, signer, net, fs, task"),
        "the live feeds are named: {out}"
    );
    assert!(
        out.contains(
            "ssh: no ssh-agent broker — this config has no `[ssh_agent] allow`, or its launch said \
             why none stands"
        ),
        "and so is the one that is not, with the reason: {out}"
    );
}

/// A session with no ssh-agent broker is told so, without its configuration being named as the
/// cause: the launch has others, and it names the one it met when it starts.
#[test]
fn a_session_without_an_ssh_agent_broker_is_not_blamed_on_its_config() {
    let data = TmpDir::new("l");
    let session = Standin::new();
    common::write_session_record(data.path(), session.pid(), "project", Path::new("/tmp"));
    let out = run_view(
        common::isolated_sbx("")
            .args(["ssh-agent", "logs", &session.pid().to_string()])
            .env("XDG_DATA_HOME", data.path()),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("has no ssh-agent broker — its config grants no key")
            && err.contains("or its launch stood none up and said why when it started"),
        "{err}"
    );
}

/// The two views of one egress event must render it the same way.
///
/// `sbx net logs` drops a reason that only spells its verdict again; this unified feed does too, or
/// a resolution would come out as `resolved  example.com:53  (resolved)` here while reading clean
/// there. The rule lives on the verdict, and this holds the rendering to it from outside the crate
/// — including the other half, where a refusal must still carry the category that says what to do.
#[test]
fn the_unified_feed_drops_a_reason_that_only_repeats_its_verdict() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "egress",
        pid,
        &[
            "event seq=1 at=1700000000100 port=53 verdict=resolved proto=dns reason=resolved \
           host=example.com",
            "event seq=2 at=1700000000200 port=443 verdict=blocked proto=tcp reason=dns-bypassed \
           host=93.184.216.34",
        ],
    );

    let out = read_feed(data, &["logs", &pid.to_string()]);

    assert!(
        out.contains("example.com:53"),
        "the name the cage asked for is shown: {out}"
    );
    assert!(
        !out.contains("(resolved)"),
        "a reason that only spells its verdict again must not be rendered: {out}"
    );
    assert!(
        out.contains("93.184.216.34:443") && out.contains("(dns-bypassed)"),
        "a refusal still carries the category that says what to change: {out}"
    );
}

/// A session's brokers share one record, and the view has to show all of them. Read over one
/// socket carrying two brokers' decisions, which is what a launch with two `[broker.<name>]`
/// bindings produces: a reader that saw one of them and said nothing of the other would be a
/// reader that lies by omission about a credential channel.
#[test]
fn the_broker_feed_shows_every_broker_of_one_session() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "broker",
        pid,
        &[
            "event seq=1 at=1700000000100 kind=forward detail=gpg-agent: a signature request",
            "event seq=2 at=1700000000200 kind=refuse detail=vault-agent: a request the policy does not admit",
        ],
    );

    let out = read_feed(data, &["logs", &pid.to_string(), "--feed", "broker"]);
    assert!(
        out.contains("forward   gpg-agent: a signature request"),
        "{out}"
    );
    assert!(
        out.contains("refuse    vault-agent: a request the policy does not admit"),
        "the second broker's decisions are in the same record, under its own name: {out}"
    );
}

/// `--feed` narrows, and a name no feed answers to is refused rather than silently dropped: a view
/// that showed fewer feeds than asked for would read as a quiet session.
#[test]
fn the_merged_view_narrows_by_feed_and_refuses_a_name_no_feed_answers_to() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "fs",
        pid,
        &["event seq=1 at=1700000000400 kind=write path=./kept.rs"],
    );
    serve_lens(
        data,
        "proc",
        pid,
        &["event seq=1 at=1700000000100 pid=4242 verdict=observe cmd=dropped-command"],
    );

    let out = read_feed(data, &["logs", &pid.to_string(), "--feed", "fs"]);
    assert!(out.contains("./kept.rs"), "{out}");
    assert!(
        !out.contains("dropped-command"),
        "a feed left out of --feed is not read: {out}"
    );

    let bad = common::isolated_sbx("")
        .args(["logs", &pid.to_string(), "--feed", "netwrok"])
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run the merged view");
    assert_eq!(bad.status.code(), Some(2), "a typo is an error");
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains("no feed named `netwrok`"), "{err}");
    assert!(
        err.contains("proc, signer, net, fs, ssh, broker, task"),
        "and the error lists what there is: {err}"
    );
}

/// The name `--feed` refuses is typed, so the refusal writes it out: a line break in it would
/// otherwise start a line of its own on the terminal, one that could pass for sbx's.
#[test]
fn a_feed_name_no_feed_answers_to_is_written_out() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));
    serve_lens(
        data,
        "fs",
        pid,
        &["event seq=1 at=1700000000400 kind=write path=./kept.rs"],
    );
    let forged = "sbx: note: forged";
    let out = common::isolated_sbx("")
        .args([
            "logs",
            &pid.to_string(),
            "--feed",
            &format!("odd\n{forged}"),
        ])
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run the merged view");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("no feed named"), "{err}");
    assert!(
        !err.lines().any(|l| l.starts_with(forged)),
        "the typed name started a line of its own: {err}"
    );
}

/// A session recording nothing at all is said so, not shown as an empty view — which would read as
/// an agent that did nothing rather than one nobody was watching.
#[test]
fn the_merged_view_refuses_a_session_that_records_nothing() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid();
    common::write_session_record(data, pid, "project", Path::new("/tmp/demo-app"));

    let out = common::isolated_sbx("")
        .args(["logs", &pid.to_string()])
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run the merged view");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("is recording nothing"), "{err}");
    assert!(
        err.contains("--observe") && err.contains("[ssh_agent] allow"),
        "each feed says why it in particular is not there: {err}"
    );
}

/// A pid the kernel wrapped its counter round onto names two sessions, and the merged view has to
/// read exactly one of them. Resolving the incarnation once per directory — each feed taking the
/// newest file under the pid in its own — builds a single page of audit out of two sessions: the
/// older one's exec record beside the newer one's broker record, under a header naming one session.
/// Only a run of the real command checks that, because the resolution can be right in the helper
/// and wrong at the call site that reads each feed.
#[test]
fn a_reused_pid_reads_one_session_across_every_feed() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let project = TmpDir::new("p");
    // The header a launch writes is the canonical project path, which is what the reader derives
    // from its own cwd: one derivation, so the fixture cannot drift from the product.
    let canon = std::fs::canonicalize(project.path()).unwrap();

    // Session (7, 100) recorded an exec lens and a broker; the later (7, 200) only its broker.
    for (lens, ticks, event) in [
        (
            "proc",
            100,
            "event seq=1 at=1700000000100 pid=9 verdict=observe cmd=/bin/of-the-older-session",
        ),
        (
            "broker",
            100,
            "event seq=1 at=1700000000100 kind=forward detail=gpg-agent: the older session",
        ),
        (
            "broker",
            200,
            "event seq=1 at=1700000000200 kind=forward detail=gpg-agent: the newer session",
        ),
    ] {
        let lens_dir = data.join("sbx").join(lens);
        std::fs::create_dir_all(&lens_dir).unwrap();
        std::fs::write(
            lens_dir.join(format!("record-7-{ticks}.log")),
            format!("project={}\n{event}\n", canon.display()),
        )
        .unwrap();
    }

    let out = common::isolated_sbx("")
        .args(["logs", "7"])
        .current_dir(&canon)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run the merged view");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("more than one session recorded under pid 7"),
        "the choice is announced: {text}"
    );
    assert!(text.contains("the newer session"), "{text}");
    assert!(
        !text.contains("the older session"),
        "each feed answers for the session that was resolved, not for the newest file it holds \
         under that pid: {text}"
    );
    assert!(
        !text.contains("of-the-older-session"),
        "and a lens the resolved session never used shows nothing: {text}"
    );
    assert!(
        text.contains("recorded: broker"),
        "the header names the feeds of the one session being read: {text}"
    );
}

/// A finished session's view that cannot read its record names the record's path, which lies under
/// sbx's data directory, and that is whatever `XDG_DATA_HOME` named: a line break in it must not
/// start a line that reads as sbx's own. The record is there and belongs to this project; an event
/// line that is not UTF-8 is what fails the read.
#[test]
fn the_record_path_a_view_cannot_read_is_written_out() {
    const FORGED: &str = "sbx: note: forged";
    let dir = TmpDir::new("l");
    let data = dir.path().join(format!("o\n{FORGED}"));
    let project = TmpDir::new("p");
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let lens_dir = data.join("sbx").join("fs");
    std::fs::create_dir_all(&lens_dir).unwrap();
    let mut record = format!("project={}\n", canon.display()).into_bytes();
    record.extend_from_slice(b"event seq=1 at=1700000000100 kind=write path=\xff\n");
    std::fs::write(lens_dir.join("record-7-100.log"), record).unwrap();

    let out = common::isolated_sbx("")
        .args(["fs", "logs", "7"])
        .current_dir(&canon)
        .env("XDG_DATA_HOME", &data)
        .stdin(Stdio::null())
        .output()
        .expect("run the recorded view");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("cannot read the session record"), "{err}");
    assert!(err.contains(FORGED), "the path is named: {err}");
    assert!(
        !err.lines().any(|l| l.starts_with(FORGED)),
        "a line of the refusal reads as sbx's own: {err}"
    );
}

/// The merged view of a finished session whose record is there and cannot be read names that
/// record, written out, rather than reporting a lens that did not run: a reader sent to `--observe`
/// would look for a cause that is not there. With nothing else to show, alone or narrowed to it by
/// `--feed`, it shows nothing and says so; beside a feed whose rows are shown, in text, in `--json`
/// and under `--follow`, it shows them and names the record. Either way it exits 1, as the
/// single-feed view does. A record whose event is not UTF-8 is read and fails; one this account
/// cannot open, one that is a directory and one whose `project=` header is not text are named all
/// the same, though no header says which project they are for: another lens's record placed the
/// session in this project, and a session's records share one name.
#[test]
fn the_merged_view_names_a_record_it_cannot_read_rather_than_calling_it_absent() {
    use std::os::unix::fs::PermissionsExt as _;
    const FORGED: &str = "sbx: note: forged";
    let dir = TmpDir::new("l");
    let data = dir.path().join(format!("o\n{FORGED}"));
    let project = TmpDir::new("p");
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let record = |lens: &str, event: &[u8]| {
        let lens_dir = data.join("sbx").join(lens);
        std::fs::create_dir_all(&lens_dir).unwrap();
        let path = lens_dir.join("record-7-100.log");
        let mut bytes = format!("project={}\n", canon.display()).into_bytes();
        bytes.extend_from_slice(event);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let run = |args: &[&str]| {
        common::isolated_sbx("")
            .args(args)
            .current_dir(&canon)
            .env("XDG_DATA_HOME", &data)
            .stdin(Stdio::null())
            .output()
            .expect("run the merged view")
    };
    let mut wrong = Vec::new();
    let fs = record("fs", b"event seq=1 at=1700000000100 kind=write path=\xff\n");
    for args in [&["logs", "7"][..], &["logs", "7", "--feed", "fs"]] {
        wrong.extend(the_unreadable_record_is_named(
            &run(args),
            args,
            None,
            FORGED,
        ));
    }
    record(
        "broker",
        b"event seq=1 at=1700000000100 kind=forward detail=gpg-agent: still shown\n",
    );
    let beside: [&[&str]; 3] = [
        &["logs", "7"],
        &["logs", "7", "--json"],
        &["logs", "7", "--follow"],
    ];
    for args in beside {
        wrong.extend(the_unreadable_record_is_named(
            &run(args),
            args,
            Some("still shown"),
            FORGED,
        ));
    }
    // A record this account cannot open, beside the same readable feed. Root opens it whatever its
    // mode, so this case is played under an ordinary account alone.
    record(
        "fs",
        b"event seq=1 at=1700000000100 kind=write path=readable.rs\n",
    );
    std::fs::set_permissions(&fs, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&fs).is_err() {
        let args = &["logs", "7"][..];
        wrong.extend(the_unreadable_record_is_named(
            &run(args),
            args,
            Some("still shown"),
            FORGED,
        ));
    }
    // A record whose header cannot be read beside it: a directory where the file goes, and a header
    // line that is not text. Neither can say which project it is for, and the session it is named
    // for is this project's.
    std::fs::set_permissions(&fs, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&fs).unwrap();
    std::fs::create_dir(&fs).unwrap();
    let args = &["logs", "7"][..];
    wrong.extend(the_unreadable_record_is_named(
        &run(args),
        args,
        Some("still shown"),
        FORGED,
    ));
    std::fs::remove_dir(&fs).unwrap();
    let mut header = format!("project={}", canon.display()).into_bytes();
    header.extend_from_slice(b"\xff\nevent seq=1 at=1700000000100 kind=write path=x\n");
    std::fs::write(&fs, header).unwrap();
    wrong.extend(the_unreadable_record_is_named(
        &run(args),
        args,
        Some("still shown"),
        FORGED,
    ));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// One lens's view of a finished session whose record there cannot be read names that record and
/// exits 1, when another lens's record says the session is this project's: a session's records
/// share one name. Told that there is no such session, a reader would look for a pid they mistyped.
/// A record nothing places in this project, alone or beside another project's, is not found, and
/// neither is one the lens never wrote.
#[test]
fn a_single_feed_view_names_a_record_it_cannot_read_when_another_places_the_session() {
    use std::os::unix::fs::PermissionsExt as _;
    let project = TmpDir::new("p");
    let canon = std::fs::canonicalize(project.path()).unwrap();
    let whole = format!(
        "project={}\nevent seq=1 at=1700000000100 kind=write path=x\n",
        canon.display()
    );
    let of_broker = |project: &str| {
        format!(
            "project={project}\nevent seq=1 at=1700000000100 kind=forward detail=gpg-agent: x\n"
        )
    };
    let mine = of_broker(&canon.display().to_string());
    let theirs = of_broker("/elsewhere");
    let mut headless = b"project=\xff".to_vec();
    headless.extend_from_slice(whole.as_bytes());
    // How the record of the file lens fails, `None` for one it never wrote.
    let shapes = ["not opened", "a directory", "a header that is no text"];
    let rows = shapes
        .iter()
        .flat_map(|shape| {
            [
                (Some(*shape), Some(&mine), 1),
                (Some(*shape), Some(&theirs), 2),
                (Some(*shape), None, 2),
            ]
        })
        .chain([(None, Some(&mine), 2)]);
    let mut wrong = Vec::new();
    for (shape, broker, code) in rows {
        let data = TmpDir::new("l");
        let path_in = |lens: &str| {
            let dir = data.path().join("sbx").join(lens);
            std::fs::create_dir_all(&dir).unwrap();
            dir.join("record-7-100.log")
        };
        if let Some(broker) = broker {
            std::fs::write(path_in("broker"), broker).unwrap();
        }
        let fs = path_in("fs");
        match shape {
            Some("not opened") => {
                std::fs::write(&fs, &whole).unwrap();
                std::fs::set_permissions(&fs, std::fs::Permissions::from_mode(0o000)).unwrap();
                // Root opens it whatever its mode, so this shape is played under an ordinary
                // account alone.
                if std::fs::File::open(&fs).is_ok() {
                    continue;
                }
            }
            Some("a directory") => std::fs::create_dir(&fs).unwrap(),
            Some(_) => std::fs::write(&fs, &headless).unwrap(),
            None => {}
        }
        let out = common::isolated_sbx("")
            .args(["fs", "logs", "7"])
            .current_dir(&canon)
            .env("XDG_DATA_HOME", data.path())
            .stdin(Stdio::null())
            .output()
            .expect("run the recorded view");
        let err = String::from_utf8_lossy(&out.stderr);
        let said = match code {
            1 => "cannot read the session record",
            _ => "no live session '7' and no record of one",
        };
        if out.status.code() != Some(code)
            || !err.contains(said)
            || (code == 1) != err.contains("fs/record-7-100.log")
            || !out.stdout.is_empty()
        {
            wrong.push(format!(
                "{shape:?} beside {broker:?}: exit {:?}\n{err}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What is wrong with one run of the merged view over a record it cannot read, if anything. Always:
/// exit 1, the record named on standard error with no line of it reading as sbx's own, and its lens
/// not said to have stayed off. With no rows to show: nothing on standard output, the error saying
/// so, and the narrowing named under `--feed`. With `shown`'s rows: those rows, and in the text
/// header the record named as missing and left out of the feeds recorded.
fn the_unreadable_record_is_named(
    out: &std::process::Output,
    args: &[&str],
    shown: Option<&str>,
    forged: &str,
) -> Option<String> {
    let err = String::from_utf8_lossy(&out.stderr);
    let text = String::from_utf8_lossy(&out.stdout);
    let header = !args.contains(&"--json");
    let named = out.status.code() == Some(1)
        && err.contains("cannot read the session record")
        && err.contains(forged)
        && !err.lines().any(|l| l.starts_with(forged))
        && !err.contains("the file lens did not run");
    let rest = match shown {
        None => {
            text.is_empty()
                && err.contains("so nothing is shown")
                && (!args.contains(&"--feed") || err.contains("`--feed` narrowed"))
        }
        Some(row) => {
            text.contains(row)
                && (!header
                    || (text.contains("fs: its record cannot be read")
                        && text
                            .lines()
                            .any(|l| l.contains("recorded:") && !l.contains("fs"))))
        }
    };
    (!(named && rest)).then(|| {
        format!(
            "{args:?} exit {:?}\nstdout: {text}\nstderr: {err}",
            out.status.code()
        )
    })
}

/// With no id the scope is this project. Another project's session is live on the same machine in
/// nearly every real case, and answering with it hides the listing that makes a finished session
/// nameable: a foreground `sbx run` never printed its pid, and a record is in no other view.
#[test]
fn with_no_id_a_neighbouring_projects_live_session_does_not_hide_this_projects_records() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let project = TmpDir::new("p");
    let canon = std::fs::canonicalize(project.path()).unwrap();

    // A live session, belonging to another project entirely.
    let standin = Standin::new();
    common::write_session_record(data, standin.pid(), "project", Path::new("/tmp/demo-app"));

    // A finished session of the project the reader is standing in.
    let lens_dir = data.join("sbx").join("broker");
    std::fs::create_dir_all(&lens_dir).unwrap();
    std::fs::write(
        lens_dir.join("record-7-100.log"),
        format!(
            "project={}\nevent seq=1 at=1700000000100 kind=forward detail=gpg-agent: a request\n",
            canon.display()
        ),
    )
    .unwrap();

    let out = common::isolated_sbx("")
        .args(["logs"])
        .current_dir(&canon)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("run the merged view");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        err.contains("1 finished session(s) recorded here"),
        "the empty case is reached, and it lists what can still be read: {err}"
    );
    assert!(err.contains("read one with `sbx logs <id>`"), "{err}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("demo-app"),
        "the neighbouring project's live session is not this reader's answer: {err}"
    );
}

/// Bind `<data>/sbx/tasks/<pid>/<socket>` and answer each command it is sent with what `answer`
/// gives for it: one of a task plane's two sockets, served by hand.
fn serve_task_socket(data: &Path, pid: u32, socket: &str, answer: fn(&str) -> String) {
    let dir = data.join("sbx").join("tasks").join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join(socket)).expect("bind a task plane socket");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let _ = (&stream).write_all(answer(line.trim_end()).as_bytes());
            let _ = (&stream).flush();
            // What was sent after the first line is read to its end before the socket closes: a
            // command written in more than one piece would otherwise meet a closed socket partway.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        }
    });
}

/// From inside a cage, a verb that watches or collects invocations is refused for the side it
/// belongs to, without a word to the plane the cage reaches: that one offers it nothing of the
/// kind.
#[test]
fn a_task_verb_of_the_host_is_refused_in_a_cage_by_its_side() {
    let dir = TmpDir::new("l");
    let plane = dir.path().join("control.sock");
    let listener = UnixListener::bind(&plane).expect("bind a socket");
    listener
        .set_nonblocking(true)
        .expect("a listener that answers at once");
    for args in [
        &["logs"][..],
        &["status"],
        &["show", "x"],
        &["stop", "1"],
        &["result", "1"],
    ] {
        let out = run_view(
            common::isolated_sbx("")
                .arg("task")
                .args(args)
                .env("XDG_DATA_HOME", dir.path())
                .env("SBX_TASK_SOCKET", &plane),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        let said = format!("sbx: task {}: this is host-side only", args[0]);
        assert!(err.contains(&said), "{args:?}: {err}");
        assert!(listener.accept().is_err(), "{args:?} asked the plane");
    }
}

/// Across several sessions, `task show` of a name none of them knows passes over one that has ended
/// since, names each that could not be read, and exits 1 only for those; where none was heard at
/// all, the ones that ended are what it names. An unknown name is answered with the operations
/// declared, each named once however many sessions declare it, and a `KEY=VALUE` that is not text
/// is refused as that.
#[test]
fn a_name_no_task_session_knows_is_told_from_a_session_that_was_not_heard() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let knows_nothing: fn(&str) -> String = |command| match command.starts_with("INFO ") {
        true => "err nothing here is called that\n".into(),
        false => "ok\n".into(),
    };
    let knows_any: fn(&str) -> String = |_| "field command\tmake\nok\n".into();
    let cut_off: fn(&str) -> String = |_| "field command\tmake\n".into();
    let declares: fn(&str) -> String = |_| "task deploy\tship it\ntask build\tcompile\nok\n".into();
    // What each session answers on its host socket, `None` for one that has ended since and left
    // its socket behind; the exit; and the sessions named as not read.
    type Host = Option<fn(&str) -> String>;
    let cases: [(&[Host], i32, &[usize]); 5] = [
        (&[Some(knows_nothing), None], 2, &[]),
        (&[Some(knows_any), None], 0, &[]),
        (&[Some(knows_nothing), Some(cut_off), None], 1, &[1]),
        (
            &[Some(cut_off), Some(knows_nothing), Some(cut_off)],
            1,
            &[0, 2],
        ),
        (&[None, None], 1, &[0, 1]),
    ];
    for (at, (hosts, code, named)) in cases.iter().enumerate() {
        let dir = TmpDir::new("l");
        let data = dir.path();
        let standins: Vec<Standin> = hosts.iter().map(|_| Standin::new()).collect();
        for (standin, host) in standins.iter().zip(*hosts) {
            serve_task_socket(data, standin.pid(), "control.sock", declares);
            match host {
                Some(host) => serve_task_socket(data, standin.pid(), "log.sock", *host),
                None => {
                    let plane = data.join("sbx/tasks").join(standin.pid().to_string());
                    drop(UnixListener::bind(plane.join("log.sock")).expect("bind a socket"));
                }
            }
        }
        let run = |args: &[&OsStr]| {
            let out = run_view(
                common::isolated_sbx("")
                    .arg("task")
                    .args(args)
                    .env("XDG_DATA_HOME", data)
                    .env_remove("SBX_TASK_SOCKET"),
            );
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            (out.status.code(), err)
        };
        let (exit, err) = run(&["show".as_ref(), "x".as_ref()]);
        assert_eq!(exit, Some(*code), "case {at}: {err}");
        for (session, standin) in standins.iter().enumerate() {
            let said = err.lines().any(|line| {
                line.contains("could not be read") && line.contains(&standin.pid().to_string())
            });
            assert_eq!(
                said,
                named.contains(&session),
                "case {at}, {session}: {err}"
            );
        }

        let (exit, err) = run(&["list".as_ref(), "x".as_ref()]);
        assert_eq!(exit, Some(2), "case {at}: {err}");
        assert!(
            err.contains("declared here: build, deploy\n"),
            "case {at}: {err}"
        );
    }

    let not_text = OsStr::from_bytes(b"k=\xff");
    for flag in ["--param", "--env"] {
        let out = common::isolated_sbx("")
            .args(["task", "run", "build", flag])
            .arg(not_text)
            .output()
            .expect("spawn sbx");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(
            err.contains(&format!(
                "`{flag}` takes text, and \"k=\\xFF\" is not UTF-8"
            )),
            "{err}"
        );
    }
}

/// What a task verb names on stderr is written out. An operation, an invocation id, a session id
/// and a `KEY=VALUE` are what the caller typed, and a line break in one would start a line of its
/// own that reads as sbx's.
///
/// Each row's exit is asserted with its words: 2 for a name that names nothing and for a value of the
/// wrong shape, 1 for an operation that is not running and for one a session could not say it
/// declares, 0 for a name the sessions answered to.
#[test]
fn what_a_task_verb_names_is_written_out() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let forged = "sbx: note: forged";
    let typed = format!("x\n{forged}");
    // Five sessions running nothing. The first three know no invocation or operation by any name
    // and declare `build`, nothing, and an inventory they cannot list; the last two know any name.
    let knows_nothing: fn(&str) -> String = |command| match command.starts_with("INFO ") {
        true => "err no such invocation or operation\n".into(),
        false => "ok\n".into(),
    };
    let knows_any: fn(&str) -> String = |command| match command.starts_with("INFO ") {
        true => "field command\tmake\nok\n".into(),
        false => "ok\n".into(),
    };
    let declares_build: fn(&str) -> String = |_| "task build\tcompile it\nok\n".into();
    let declares_none: fn(&str) -> String = |_| "ok\n".into();
    let cannot_list: fn(&str) -> String = |_| "err the inventory is not available\n".into();
    let standins: Vec<Standin> = (0..5).map(|_| Standin::new()).collect();
    let pids: Vec<String> = standins.iter().map(|s| s.pid().to_string()).collect();
    for (standin, host, inventory) in [
        (&standins[0], knows_nothing, declares_build),
        (&standins[1], knows_nothing, declares_none),
        (&standins[2], knows_nothing, cannot_list),
        (&standins[3], knows_any, declares_build),
        (&standins[4], knows_any, declares_build),
    ] {
        serve_task_socket(data, standin.pid(), "log.sock", host);
        serve_task_socket(data, standin.pid(), "control.sock", inventory);
    }

    let rows: [(i32, &str, Vec<&str>); 8] = [
        (
            2,
            "is not a session id",
            vec!["task", "ls", "--session", &typed],
        ),
        (2, "is not an invocation id", vec!["task", "result", &typed]),
        (
            2,
            "is not KEY=VALUE",
            vec!["task", "run", "--param", &typed],
        ),
        (
            2,
            "no operation `",
            vec!["task", "status", &typed, "--session", &pids[0]],
        ),
        (
            2,
            "nothing here is called",
            vec!["task", "show", &typed, "--session", &pids[0]],
        ),
        (
            1,
            // A name to be told as undeclared needs a list it is missing from. No session of sbx's
            // holds this empty one: a plane is only started for a session that declares something.
            "is not running",
            vec!["task", "stop", &typed, "--session", &pids[1]],
        ),
        (
            1,
            "could not list what it declares",
            vec!["task", "status", &typed, "--session", &pids[2]],
        ),
        (
            0,
            "is also declared in session(s)",
            vec!["task", "show", &typed],
        ),
    ];
    let mut failures = Vec::new();
    for (code, phrase, args) in &rows {
        let out = run_view(
            common::isolated_sbx("")
                .args(args)
                .env("XDG_DATA_HOME", data)
                .env_remove("SBX_TASK_SOCKET"),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        let written_out = err.contains(forged) && !err.lines().any(|line| line.starts_with(forged));
        if out.status.code() != Some(*code) || !err.contains(phrase) || !written_out {
            failures.push(format!("{phrase}: exit {:?}: {err}", out.status.code()));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// `task show` prints a field to its end: the session bounds what it sends, and nothing on this
/// side cuts it again.
#[test]
fn a_task_show_prints_the_end_of_a_long_field() {
    fn described(_: &str) -> String {
        let hosts: Vec<String> = (0..60)
            .map(|n| format!("db-{n}.staging.internal"))
            .collect();
        format!(
            "field operation\tdump\nfield network\t{}\nok\n",
            hosts.join(", ")
        )
    }
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    serve_task_socket(data, standin.pid(), "log.sock", described);
    let out = run_view(
        common::isolated_sbx("")
            .args([
                "task",
                "show",
                "dump",
                "--session",
                &standin.pid().to_string(),
            ])
            .env("XDG_DATA_HOME", data)
            .env_remove("SBX_TASK_SOCKET"),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let network = stdout.lines().find(|line| line.starts_with("network"));
    assert!(
        network.is_some_and(|line| line.ends_with(", db-59.staging.internal")),
        "{stdout}"
    );
}

/// A `task run` whose answer stopped early once the plane had read the whole request says the
/// operation may have run, in the words the cage's own client uses, and not that the plane could
/// not be reached, which reads as an invitation to run it again; a detached one says it may have
/// started and where to look. The plane here reads the whole request and closes without a word.
#[test]
fn a_task_run_cut_short_after_its_request_was_read_says_it_may_have_run() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let pid = standin.pid().to_string();
    let says_nothing: fn(&str) -> String = |_| String::new();
    serve_task_socket(data, standin.pid(), "log.sock", says_nothing);
    serve_task_socket(data, standin.pid(), "control.sock", says_nothing);

    let rows: [(&str, Vec<&str>); 2] = [
        (
            "the operation may have run; its result is unknown.",
            vec!["task", "run", "probe", "--session", &pid],
        ),
        (
            "the operation may have started; `sbx task status` lists what is running.",
            vec!["task", "run", "probe", "--detach", "--session", &pid],
        ),
    ];
    let mut failures = Vec::new();
    for (phrase, args) in &rows {
        let out = run_view(
            common::isolated_sbx("")
                .args(args)
                .env("XDG_DATA_HOME", data)
                .env_remove("SBX_TASK_SOCKET"),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(1)
            || !err.contains("sbx: task run: the answer from the task plane stopped early")
            || !err.contains(phrase)
            || err.contains("cannot reach")
        {
            failures.push(format!("{args:?} exited {:?}: {err}", out.status.code()));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// A listing of the task planes says nothing is there only when every session has said so. While
/// one that is there did not answer, it is named on stderr, the sentence is left out, and what was
/// asked for by name is not known, exit 1: never refused as an operation nothing declares, nor said
/// not to be running. The same questions with every session answering are the control.
#[test]
fn a_task_listing_says_nothing_is_there_only_when_every_session_answered() {
    let declares_build: fn(&str) -> String = |command| match command {
        "LIST" => "task build\tcompile it\nok\n".into(),
        _ => "ok\n".into(),
    };
    let holds_nothing: fn(&str) -> String = |_| "ok\n".into();
    let says_nothing: fn(&str) -> String = |_| String::new();
    // What is asked, the answer with every session heard and its code, then the code with one not.
    let rows: [(&[&str], &str, i32, i32); 11] = [
        (&["list", "deploy"], "no operation `deploy` here", 2, 1),
        (&["secrets"], "no credentials are carried", 0, 0),
        (
            &["secrets", "build"],
            "`build` carries no credentials",
            0,
            1,
        ),
        (&["status"], "no operation is running", 0, 0),
        (&["status", "7"], "invocation 7 is not running", 0, 1),
        (&["status", "build"], "`build` is not running", 0, 1),
        (&["logs"], "no invocations recorded", 0, 0),
        (&["logs", "7"], "no invocation 7 recorded", 0, 1),
        (
            &["logs", "build"],
            "no invocation of `build` recorded",
            0,
            1,
        ),
        // Asked of a session that declares nothing, not of the one that declares `build`.
        (&["list"], "no declared operations", 0, 0),
        (&["list", "build"], "no declared operations", 0, 1),
    ];
    let mut failures = Vec::new();
    for silent in [false, true] {
        for (args, phrase, heard, unheard) in &rows {
            let dir = TmpDir::new("l");
            let data = dir.path();
            let (one, other) = (Standin::new(), Standin::new());
            let inventory = match *phrase == "no declared operations" {
                true => holds_nothing,
                false => declares_build,
            };
            serve_task_socket(data, one.pid(), "log.sock", holds_nothing);
            serve_task_socket(data, one.pid(), "control.sock", inventory);
            let answer = if silent { says_nothing } else { holds_nothing };
            serve_task_socket(data, other.pid(), "log.sock", answer);
            serve_task_socket(data, other.pid(), "control.sock", answer);

            let out = run_view(
                common::isolated_sbx("")
                    .arg("task")
                    .args(*args)
                    .env("XDG_DATA_HOME", data)
                    .env_remove("SBX_TASK_SOCKET"),
            );
            let said = String::from_utf8_lossy(&out.stdout);
            let err = String::from_utf8_lossy(&out.stderr);
            let code = if silent { unheard } else { heard };
            let announced =
                |standin: &Standin| said.contains(&format!("session {} ", standin.pid()));
            let named = err.contains(&format!("session {} did not answer", other.pid()));
            if out.status.code() != Some(*code)
                || (said.contains(phrase) || err.contains(phrase)) == silent
                || named != silent
                || !announced(&one)
                || announced(&other) == silent
            {
                failures.push(format!(
                    "{args:?}, {} heard, exited {:?}\nstdout: {said}\nstderr: {err}",
                    if silent { "one" } else { "every one" },
                    out.status.code()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// A task verb that acts, given no `--session`, takes the one session offering operations only when
/// it is this project's. Another project's, or one whose project no record gives, is refused and
/// listed with the id to name, since the operation would run in that project, with its credentials;
/// named, it is asked. Of two sessions none is taken, this project's own or not.
#[test]
fn a_task_verb_that_acts_does_not_take_another_projects_session_for_this_ones() {
    let says_nothing: fn(&str) -> String = |_| String::new();
    let verbs = [
        &["run", "build"][..],
        &["run", "build", "--detach"],
        &["result", "7"],
        &["stop", "build"],
    ];
    let mut failures = Vec::new();
    for (recorded, refusal) in [
        (Some("mine"), None),
        (Some("theirs"), Some("was launched from another directory")),
        (
            None,
            Some("was launched from a directory sbx has no record of"),
        ),
    ] {
        let dir = TmpDir::new("l");
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let (data, mine) = (root.join("data"), root.join("mine"));
        std::fs::create_dir_all(&mine).unwrap();
        let standin = Standin::new();
        if let Some(project) = recorded {
            common::write_session_record(&data, standin.pid(), "project", &root.join(project));
        }
        serve_task_socket(&data, standin.pid(), "log.sock", says_nothing);
        serve_task_socket(&data, standin.pid(), "control.sock", says_nothing);
        let pid = standin.pid().to_string();
        for verb in verbs {
            let ask = |more: &[&str]| {
                let out = run_view(
                    common::isolated_sbx("")
                        .arg("task")
                        .args(verb)
                        .args(more)
                        .current_dir(&mine)
                        .env("XDG_DATA_HOME", &data)
                        .env_remove("SBX_TASK_SOCKET"),
                );
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                (out.status.code(), err)
            };
            // What a plane that closes without a word leaves these verbs to say.
            let asked = |(code, err): &(Option<i32>, String)| {
                *code == Some(1)
                    && [
                        "answer from the task plane stopped early",
                        "answer ended before its",
                    ]
                    .iter()
                    .any(|said| err.contains(said))
            };
            let unnamed = ask(&[]);
            let held = match refusal {
                None => asked(&unnamed),
                Some(why) => {
                    let (code, err) = &unnamed;
                    let listed = recorded.map_or(pid.clone(), |project| {
                        format!("{pid}  {}", root.join(project).display())
                    });
                    *code == Some(2)
                        && err.contains(why)
                        && err.contains(&format!("sbx: task {}: ", verb[0]))
                        && err.contains("`--session`")
                        && err.contains(&listed)
                }
            };
            let named = ask(&["--session", &pid]);
            if !held || !asked(&named) {
                failures.push(format!(
                    "{recorded:?} {verb:?}: {unnamed:?}, then {named:?}"
                ));
            }
        }
    }

    // One of the two is this project's, and the choice between them is still the caller's.
    let dir = TmpDir::new("l");
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let standins = [Standin::new(), Standin::new()];
    for (standin, project) in standins.iter().zip([root.clone(), root.join("theirs")]) {
        common::write_session_record(&root, standin.pid(), "project", &project);
        serve_task_socket(&root, standin.pid(), "log.sock", says_nothing);
        serve_task_socket(&root, standin.pid(), "control.sock", says_nothing);
    }
    for verb in verbs {
        let out = run_view(
            common::isolated_sbx("")
                .arg("task")
                .args(verb)
                .current_dir(&root)
                .env("XDG_DATA_HOME", &root)
                .env_remove("SBX_TASK_SOCKET"),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(2) || !err.contains("2 sessions are offering operations") {
            failures.push(format!("two sessions, {verb:?}: {err}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

/// What the session with everything to say answers on its crossing socket, and on its host-only
/// one.
fn tells_all_inventory(command: &str) -> String {
    match command {
        "LIST" => "task db-query\tparams=sql,limit\tstdout=show\tstderr=hide\ttimeout=20s\t\
                   missing-tools=psql,jq\toutput=/opt/sbx/task-out/db-query\t\
                   declared-in=bundle:db\tQuery staging\n\
                   task build\tparams=\tstdout=show\tstderr=show\ttimeout=3600s\t\
                   declared-in=project\t\nok\n"
            .into(),
        "SECRETS" => "secret PGPASSWORD\ttask=db-query\tencode=raw\tstaging password\n\
                      secret gh_token\ttask=build\tto=https://api.test\t\nok\n"
            .into(),
        other => panic!("the crossing socket was sent {other:?}"),
    }
}

fn tells_all_host(command: &str) -> String {
    match command {
        "STATUS" => "running 7\ttask=db-query\telapsed_ms=42310\tpid=318204\tstopping=0\t\
                     detached=1\n\
                     running 8\ttask=db-query\telapsed_ms=5\tpid=-\tstopping=1\tdetached=1\n\
                     running 9\ttask=db-query\telapsed_ms=6\tpid=12\tstopping=0\tdetached=0\n\
                     ok\n"
            .into(),
        "LOG" => "dropped=3\nhead=4\n\
                  event seq=5 cur=1 at=1798000000500 started=1798000000000 exit=0 redacted=2 \
                  truncated=1 timed_out=0 stopped=0 cut=0 detached=1 elapsed_ms=500 task=db-query\n\
                  event seq=0 cur=2 at=1798000001000 started=1798000001000 exit=-1 redacted=0 \
                  truncated=0 timed_out=0 stopped=0 cut=0 detached=0 elapsed_ms=0 task=nope \
                  refused=no operation is called that\n\
                  event seq=6 cur=3 at=1798000009000 started=1798000002000 exit=137 redacted=0 \
                  truncated=0 timed_out=1 stopped=0 cut=1 detached=0 elapsed_ms=7000 task=build\n\
                  event seq=4 cur=4 at=1798000009500 started=1798000003000 exit=143 redacted=0 \
                  truncated=0 timed_out=0 stopped=1 cut=0 detached=0 elapsed_ms=6500 task=build\n\
                  ok\n"
            .into(),
        "INFO 5" => "field id\t5\nfield operation\tdb-query\nfield state\tfinished\n\
                     field finished_at\t1798000000500\nfield elapsed_ms\t500\n\
                     field detached\tyes\nfield exit\t0\nfield redacted\t2\n\
                     field declared\tpsql {sql}\nfield declared in\tbundle:db\n\
                     field parameters\tsql, limit\nfield {sql}\tmatching ^S; required\n\
                     field {limit}\tone of 1, 2; default 1\nfield timeout_s\t20\n\
                     field timeout_s_from\tglobal [task.defaults]\nfield max_output\t65536\n\
                     field max_output_from\tsbx default\nfield spawn\tgit\n\
                     field git spawns\tssh, gpg\nfield env names\tPGHOST\nfield nonce\tyes\nok\n"
            .into(),
        "INFO build" => "field operation\tbuild\nfield pid\t\nfield exit\t-1\nok\n".into(),
        _ => "err nothing here is called that\n".into(),
    }
}

/// A session with a plane of its own: both sockets served, and its project on record when it has
/// one.
fn planned_session(
    data: &Path,
    project: Option<&Path>,
    inventory: fn(&str) -> String,
    host: fn(&str) -> String,
) -> Standin {
    let standin = Standin::new();
    if let Some(project) = project {
        common::write_session_record(data, standin.pid(), "project", project);
    }
    serve_task_socket(data, standin.pid(), "control.sock", inventory);
    serve_task_socket(data, standin.pid(), "log.sock", host);
    standin
}

/// Under `--json`, each listing of the task plane is one document that holds what its table says
/// and what the table leaves to a warning: the sessions that answered, the ones that did not, and
/// the entries a log has lost. A count nobody gave is `null` there, never a zero.
///
/// Three sessions: one with everything to say, one that declares `build` and refuses to say what it
/// is running, and one whose answers all stop short.
#[test]
fn a_listing_of_the_task_plane_is_one_document() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let full = planned_session(
        data,
        Some(Path::new("/work/api")),
        tells_all_inventory,
        tells_all_host,
    );
    let refusing = planned_session(
        data,
        None,
        |command| match command {
            "LIST" => "task build\tparams=\tstdout=show\tstderr=show\ttimeout=30s\t\
                       declared-in=project\t\nok\n"
                .into(),
            _ => "ok\n".into(),
        },
        |command| match command {
            "STATUS" => "err not now\n".into(),
            "INFO build" => "field operation\tbuild\nok\n".into(),
            "LOG" => "ok\n".into(),
            _ => "err nothing here is called that\n".into(),
        },
    );
    let short = planned_session(data, None, |_| String::new(), |_| String::new());
    let [a, b, c] = [full.pid(), refusing.pid(), short.pid()];

    let run = |args: &[&str]| {
        run_view(
            common::isolated_sbx("")
                .arg("task")
                .args(args)
                .arg("--json")
                .env("XDG_DATA_HOME", data)
                .env_remove("SBX_TASK_SOCKET"),
        )
    };
    // The document, its rows and sessions in the order of their pids and each `error` taken out of
    // it, after a check that it is the one the warning on standard error gives.
    let document = |args: &[&str], code: i32| {
        let out = run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        let mut doc = common::json_of(&out);
        for session in doc["unanswered"].as_array_mut().expect("a list") {
            let error = session["error"].take();
            let error = error.as_str().expect("why it did not answer");
            assert!(!error.is_empty() && err.contains(error), "{error:?}: {err}");
        }
        doc
    };
    let listed = |doc: &mut serde_json::Value| {
        for (list, pid) in [("sessions", "pid"), ("unanswered", "pid")] {
            if let Some(list) = doc.get_mut(list).and_then(|list| list.as_array_mut()) {
                list.sort_by_key(|session| session[pid].as_u64());
            }
        }
    };
    let api = json!({ "pid": a, "project": "/work/api" });
    let unplaced = |pid: u32| json!({ "pid": pid, "project": null });
    let missing = |pid: u32| json!({ "pid": pid, "error": null });
    let by_pid = |mut sessions: Vec<serde_json::Value>| {
        sessions.sort_by_key(|session| session["pid"].as_u64());
        sessions
    };

    let db_query = |running: Option<u64>, session: Option<u32>| {
        json!({
            "session_pid": session, "name": "db-query", "description": "Query staging",
            "params": ["sql", "limit"], "timeout_s": 20, "stdout": "show", "stderr": "hide",
            "output": "/opt/sbx/task-out/db-query", "missing_tools": ["psql", "jq"],
            "declared_in": "bundle:db", "running": running,
        })
    };
    let build = |session: Option<u32>, timeout: u64, running: Option<u64>| {
        json!({
            "session_pid": session, "name": "build", "description": null, "params": [],
            "timeout_s": timeout, "stdout": "show", "stderr": "show", "output": null,
            "missing_tools": [], "declared_in": "project", "running": running,
        })
    };
    let invocation = |id: Option<u64>, operation: &str, state: &str| {
        json!({
            "session_pid": a, "id": id, "operation": operation, "state": state, "refused": null,
            "redacted": 0, "truncated": false, "timed_out": false, "stopped": false, "cut": false,
            "detached": false,
        })
    };
    let with = |mut row: serde_json::Value, more: serde_json::Value| {
        for (key, value) in more.as_object().expect("an object") {
            row[key] = value.clone();
        }
        row
    };
    let log = [
        with(
            invocation(Some(5), "db-query", "finished"),
            json!({
                "started_epoch_ms": 1_798_000_000_000u64, "at_epoch_ms": 1_798_000_000_500u64,
                "elapsed_ms": 500, "exit": 0, "redacted": 2, "truncated": true, "detached": true,
            }),
        ),
        with(
            invocation(None, "nope", "refused"),
            json!({
                "started_epoch_ms": 1_798_000_001_000u64, "at_epoch_ms": 1_798_000_001_000u64,
                "elapsed_ms": 0, "exit": null, "refused": "no operation is called that",
            }),
        ),
        with(
            invocation(Some(6), "build", "timed out"),
            json!({
                "started_epoch_ms": 1_798_000_002_000u64, "at_epoch_ms": 1_798_000_009_000u64,
                "elapsed_ms": 7000, "exit": 137, "timed_out": true, "cut": true,
            }),
        ),
        with(
            invocation(Some(4), "build", "stopped"),
            json!({
                "started_epoch_ms": 1_798_000_003_000u64, "at_epoch_ms": 1_798_000_009_500u64,
                "elapsed_ms": 6500, "exit": 143, "stopped": true,
            }),
        ),
    ];
    let live = |id: u64, elapsed: u64, pid: Option<u64>, state: &str| {
        json!({
            "session_pid": a, "id": id, "operation": "db-query", "elapsed_ms": elapsed,
            "pid": pid, "state": state,
        })
    };
    let secrets = [
        json!({
            "session_pid": a, "name": "PGPASSWORD", "operation": "db-query", "encode": "raw",
            "to": null, "description": "staging password",
        }),
        json!({
            "session_pid": a, "name": "gh_token", "operation": "build", "encode": null,
            "to": "https://api.test", "description": null,
        }),
    ];
    let all = by_pid(vec![api.clone(), unplaced(b)]);
    let evicted = json!([{ "pid": a, "count": 3 }]);
    let a_text = a.to_string();
    let alone = ["--session", a_text.as_str()];

    let mut wrong = Vec::new();
    for (args, code, mut want) in [
        (
            vec!["list"],
            0,
            json!({
                "operations": [db_query(Some(3), Some(a)), build(Some(a), 3600, Some(0)),
                               build(Some(b), 30, None)],
                "sessions": all, "unanswered": [missing(c)],
            }),
        ),
        (
            vec!["list", "build", alone[0], alone[1]],
            0,
            json!({
                "operations": [build(Some(a), 3600, Some(0))], "sessions": [api],
                "unanswered": [],
            }),
        ),
        (
            vec!["secrets"],
            0,
            json!({ "credentials": secrets, "sessions": all, "unanswered": [missing(c)] }),
        ),
        (
            vec!["status"],
            0,
            json!({
                "running": [live(7, 42310, Some(318_204), "detached"), live(8, 5, None, "stopping"),
                            live(9, 6, Some(12), "running")],
                "sessions": [api], "unanswered": by_pid(vec![missing(b), missing(c)]),
            }),
        ),
        // Declared there and not running: what the table says in a sentence is an empty list.
        (
            vec!["status", "build", alone[0], alone[1]],
            0,
            json!({ "running": [], "sessions": [api], "unanswered": [] }),
        ),
        (
            vec!["status", "99", alone[0], alone[1]],
            0,
            json!({ "running": [], "sessions": [api], "unanswered": [] }),
        ),
        // A session that did not answer may hold it.
        (
            vec!["status", "99"],
            1,
            json!({
                "running": [], "sessions": [api],
                "unanswered": by_pid(vec![missing(b), missing(c)]),
            }),
        ),
        (
            vec!["logs"],
            0,
            json!({
                "invocations": log, "evicted": evicted, "sessions": all,
                "unanswered": [missing(c)],
            }),
        ),
        (
            vec!["logs", "6", alone[0], alone[1]],
            0,
            json!({
                "invocations": [log[2]], "evicted": evicted, "sessions": [api],
                "unanswered": [],
            }),
        ),
        (
            vec!["logs", "99", alone[0], alone[1]],
            0,
            json!({ "invocations": [], "evicted": evicted, "sessions": [api], "unanswered": [] }),
        ),
        (
            vec!["show", "5", alone[0], alone[1]],
            0,
            json!({
                "session_pid": a, "project": "/work/api",
                "fields": {
                    "id": 5, "operation": "db-query", "state": "finished",
                    "at_epoch_ms": 1_798_000_000_500u64, "elapsed_ms": 500, "detached": true,
                    "exit": 0, "redacted": 2, "declared": "psql {sql}", "declared_in": "bundle:db",
                    "parameters": "sql, limit", "timeout_s": 20, "max_output": 65536,
                    "spawn": "git", "env_names": "PGHOST", "nonce": true,
                },
                "parameter_bounds": {
                    "sql": "matching ^S; required", "limit": "one of 1, 2; default 1",
                },
                "spawned_programs": { "git": "ssh, gpg" },
                "inherited_from": {
                    "timeout_s": "global [task.defaults]", "max_output": "sbx default",
                },
                "also_declared_in": [], "unanswered": [],
            }),
        ),
    ] {
        let mut doc = document(&args, code);
        listed(&mut doc);
        listed(&mut want);
        // Which session's rows come first is the order the planes are found in.
        for rows in ["operations", "credentials", "running", "invocations"] {
            for doc in [&mut doc, &mut want] {
                if let Some(rows) = doc.get_mut(rows).and_then(|rows| rows.as_array_mut()) {
                    rows.sort_by_key(|row| row["session_pid"].as_u64());
                }
            }
        }
        if doc != want {
            wrong.push(format!("{args:?}\n  got  {doc}\n  want {want}"));
        }
    }

    // A name two sessions declare: one answers, the other is named, and so is the one that could
    // not be read.
    let mut doc = document(&["show", "build"], 0);
    listed(&mut doc);
    let (first, other) = match doc["session_pid"] == json!(a) {
        true => (a, b),
        false => (b, a),
    };
    let fields = match first == a {
        true => json!({ "operation": "build", "pid": null, "exit": -1 }),
        false => json!({ "operation": "build" }),
    };
    let named = (
        &doc["session_pid"],
        &doc["fields"],
        &doc["also_declared_in"],
        &doc["unanswered"],
    );
    if named
        != (
            &json!(first),
            &fields,
            &json!([other]),
            &json!([missing(c)]),
        )
    {
        wrong.push(format!("show build: {doc}"));
    }

    // Inside a cage the one plane has no session to name, and none to count what is running.
    let plane = data.join("sbx/tasks").join(&a_text).join("control.sock");
    let out = run_view(
        common::isolated_sbx("")
            .args(["task", "list", "--json"])
            .env("XDG_DATA_HOME", data)
            .env("SBX_TASK_SOCKET", &plane),
    );
    let doc = common::json_of(&out);
    let want = json!({
        "operations": [db_query(None, None), build(None, 3600, None)],
        "sessions": [{ "pid": null, "project": null }], "unanswered": [],
    });
    if doc != want {
        wrong.push(format!("in a cage\n  got  {doc}\n  want {want}"));
    }

    // A name nothing declares is refused as it is without the flag, and `stop` lists nothing.
    for args in [
        &["list", "nope", alone[0], alone[1]][..],
        &["secrets", "nope", alone[0], alone[1]],
        &["status", "nope", alone[0], alone[1]],
        &["logs", "nobody", alone[0], alone[1]],
        &["show", "nope", alone[0], alone[1]],
        &["stop", "7", alone[0], alone[1]],
    ] {
        let out = run(args);
        if out.status.code() != Some(2) || !out.stdout.is_empty() || out.stderr.is_empty() {
            wrong.push(format!("{args:?}: {out:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Under `--json`, a session that offers no operation and runs none is an empty list on each
/// listing, where the table says so in a sentence.
#[test]
fn an_empty_listing_of_the_task_plane_is_an_empty_list() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let nothing: fn(&str) -> String = |_| "ok\n".into();
    let standin = planned_session(data, None, nothing, nothing);
    let sessions = json!([{ "pid": standin.pid(), "project": null }]);
    let empty = json!({ "sessions": sessions, "unanswered": [] });
    for (verb, rows) in [
        ("list", "operations"),
        ("secrets", "credentials"),
        ("status", "running"),
        ("logs", "invocations"),
    ] {
        let out = run_view(
            common::isolated_sbx("")
                .args(["task", verb, "--json"])
                .env("XDG_DATA_HOME", data)
                .env_remove("SBX_TASK_SOCKET"),
        );
        let mut want = empty.clone();
        want[rows] = json!([]);
        if verb == "logs" {
            want["evicted"] = json!([]);
        }
        assert_eq!(common::json_of(&out), want, "{verb}");
        assert_eq!(out.status.code(), Some(0), "{verb}");
    }
}

/// A refused `run` says under which number the session's log keeps it, attached or detached, and
/// says nothing of a number when the request was declined before it had one.
#[test]
fn a_refused_run_names_the_invocation_the_log_keeps_it_under() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let refuses: fn(&str) -> String = |command| match command.rsplit_once(' ') {
        Some((_, "late")) => "id 41\nerr no such value\n".into(),
        _ => "err this session's task quota is exhausted\n".into(),
    };
    serve_task_socket(data, standin.pid(), "log.sock", refuses);
    serve_task_socket(data, standin.pid(), "control.sock", refuses);
    let pid = standin.pid().to_string();
    for how in [&[][..], &["--detach"]] {
        let said = |name: &str| {
            let out = run_view(
                common::isolated_sbx("")
                    .args(["task", "run", name, "--session", &pid])
                    .args(how)
                    .env("XDG_DATA_HOME", data)
                    .env_remove("SBX_TASK_SOCKET"),
            );
            assert_eq!(out.status.code(), Some(125), "{how:?}: {out:?}");
            assert!(out.stdout.is_empty(), "{how:?}: {out:?}");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let late = said("late");
        assert!(late.contains("sbx: task run: no such value\n"), "{late}");
        assert!(
            late.contains("recorded as invocation 41, which `sbx task logs 41` shows"),
            "{how:?}: {late}"
        );
        let early = said("early");
        assert!(early.contains("quota is exhausted"), "{how:?}: {early}");
        assert!(!early.contains("recorded as"), "{how:?}: {early}");
    }
}

/// Under `--json`, a refusal of `task result` names the invocation asked for, which the caller has
/// to match it with: the plane's refusal carries no id, and a null one is what `task run` gives
/// when no invocation exists.
#[test]
fn a_refused_result_names_the_invocation_asked_for() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let standin = Standin::new();
    let still_running: fn(&str) -> String = |command| match command {
        "RESULT 7" => "err invocation 7 is still running\nok\n".into(),
        _ => "err no such invocation or operation\n".into(),
    };
    serve_task_socket(data, standin.pid(), "log.sock", still_running);
    serve_task_socket(data, standin.pid(), "control.sock", still_running);
    let pid = standin.pid().to_string();
    let out = run_view(
        common::isolated_sbx("")
            .args(["task", "result", "7", "--json", "--session", &pid])
            .env("XDG_DATA_HOME", data)
            .env_remove("SBX_TASK_SOCKET"),
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(125), "{said}");
    let doc: serde_json::Value = serde_json::from_str(&said).expect("one document");
    assert_eq!(doc["id"], 7, "{doc}");
    assert_eq!(doc["error"], "invocation 7 is still running", "{doc}");
    assert!(doc["exit"].is_null(), "{doc}");
}

/// What a task verb writes on stdout about its session and the operation it was asked for is
/// written out: the project is the directory the session was launched from, and the operation is
/// the name the caller typed, so a line break in either would start a line of its own that reads
/// as sbx's and an escape sequence would reach the terminal. One row per sentence: the session
/// line above a listing, and the empty answer of `secrets`, `status` and `logs` for a name the
/// plane does not declare against.
#[test]
fn what_a_task_verb_writes_on_stdout_is_written_out() {
    let dir = TmpDir::new("l");
    let data = dir.path();
    let forged = "sbx: note: forged";
    let odd = format!("x\n{forged}\u{1b}[31m");
    let standin = Standin::new();
    let pid = standin.pid().to_string();
    common::write_session_record(data, standin.pid(), "project", &data.join(&odd));
    // A session that declares nothing and runs nothing: every narrowed listing is empty.
    let knows_nothing: fn(&str) -> String = |_| "ok\n".into();
    serve_task_socket(data, standin.pid(), "log.sock", knows_nothing);
    serve_task_socket(data, standin.pid(), "control.sock", knows_nothing);

    let rows: [(&str, Vec<&str>); 4] = [
        ("session ", vec!["task", "ls", "--session", &pid]),
        (
            "carries no credentials",
            vec!["task", "secrets", &odd, "--session", &pid],
        ),
        (
            "is not running",
            vec!["task", "status", &odd, "--session", &pid],
        ),
        (
            "no invocation of",
            vec!["task", "logs", &odd, "--session", &pid],
        ),
    ];
    let mut failures = Vec::new();
    for (phrase, args) in &rows {
        let out = run_view(
            common::isolated_sbx("")
                .args(args)
                .env("XDG_DATA_HOME", data)
                .env_remove("SBX_TASK_SOCKET"),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.contains(phrase)
            || !stdout.contains("x\\x0asbx: note: forged\\x1b[31m")
            || stdout.lines().any(|line| line.starts_with(forged))
            || stdout.contains('\x1b')
        {
            failures.push(format!(
                "{phrase}: stdout {stdout:?}\nstderr {:?}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

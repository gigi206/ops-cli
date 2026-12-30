//! What a detached session prints, from the log it is redirected to (`sbx session logs`).
//!
//! The log holds the bytes as they were written, for a terminal to act on. A page has no terminal,
//! so what would move a cursor or set a colour is taken out, and the text is what remains. The page
//! holds how far it has read, as it does for the feeds ([`super::journal`]).

use std::io;
use std::ops::Range;
use std::path::Path;

use serde::Deserialize;
use serde_json::json;

use super::api::{Answer, project_key};
use super::finished;
use super::http::Response;
use super::live::OnSession;
use crate::cli::session::{each_header, last_session, tail_bytes};
use crate::{diag, sandbox};

/// The most of a log one answer reads, its end: a session prints as much as it likes.
const READ_MAX: u64 = 256 * 1024;

/// The most of a log searched for the headers of its sessions, at each end of what is asked for: a
/// session can also make its log longer than anything it wrote there.
const SOUGHT_MAX: u64 = 64 * 1024 * 1024;

/// The longest escape sequence taken out as one. Past it, what follows the escape is text: a
/// sequence that never ends must not hold back all the session prints after it.
const ESCAPE_MAX: usize = 4096;

const ESC: u8 = 0x1b;

/// A session, and how far the page has read its log.
#[derive(Deserialize)]
pub(super) struct Past {
    #[serde(flatten)]
    session: OnSession,
    /// The project of the session, which what it left is filed under.
    project: Option<String>,
    from: Option<u64>,
}

/// What a detached session printed past what the page has, or the end of it for a page that has
/// none.
///
/// The log is named by the pid alone, and one the kernel gives again is appended to. The last
/// session of the log is the one that runs; one that has ended is found by its own header.
pub(super) fn past(data_dir: &Path, args: &Past) -> Answer {
    // Looked at before the log is read, so that nothing written before the end is left out.
    let session = args.session.find(data_dir)?;
    let path = sandbox::detach_log_path(data_dir, args.session.pid);
    match session {
        Some(session) if !session.detached => {
            let why = "what this session prints is on the terminal that started it";
            Err(Response::refusal(409, why))
        }
        Some(_) => {
            let since = args
                .from
                .map_or(Since::Start(args.session.pid), Since::Offset);
            let (text, next, cut) = read(&path, since).map_err(unread)?;
            Ok(json!({ "ended": false, "text": text, "next": next, "cut": cut }))
        }
        None => ended(data_dir, args, &path),
    }
}

/// The answer to a page whose session's log is there and cannot be read.
fn unread(e: io::Error) -> Response {
    let why = format!("what this session prints could not be read: {e}");
    Response::refusal(500, &diag::visible(&why))
}

/// What a session that has ended printed, and what is left of it.
fn ended(data_dir: &Path, args: &Past, path: &Path) -> Answer {
    let (pid, ticks) = (args.session.pid, args.session.ticks()?);
    let mut project = args.project.as_deref().and_then(|p| project_key(p).ok());
    let mut from = args.from;
    if from.is_none() {
        let found = headers(path, pid, 0, |header, lines| match header.launched {
            Some(launched) if launched.ticks == ticks => {
                from = Some(lines.end);
                project = Some(launched.project);
                false
            }
            _ => true,
        });
        // The session of a terminal has no log.
        if let Err(e) = found
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(unread(e));
        }
    }
    let read = from.map(|from| read_ended(path, pid, from));
    let read = read.transpose().map_err(unread)?;
    let (text, cut) = read.map_or((None, false), |(text, cut)| (Some(text), cut));
    let session = project.and_then(|project| finished::known(data_dir, &project, pid, ticks));
    Ok(json!({ "ended": true, "session": session, "text": text, "next": null, "cut": cut }))
}

/// [`each_header`] from the offset `from` to the end of the log, for an answer a person waits for.
///
/// Past twice [`SOUGHT_MAX`], the start and the end of it alone are searched. The session of a header
/// between them is missed: its output is not found, and is taken for more of the one before. That
/// takes a pid given again after a session that printed that much.
pub(super) fn headers(
    path: &Path,
    pid: u32,
    from: u64,
    mut each: impl FnMut(sandbox::SessionHeader, Range<u64>) -> bool,
) -> io::Result<()> {
    let len = std::fs::metadata(path)?.len();
    let parts = match len.saturating_sub(from) > 2 * SOUGHT_MAX {
        true => [from..from + SOUGHT_MAX, len - SOUGHT_MAX..len],
        false => [from..len, len..len],
    };
    let mut on = true;
    for part in parts {
        if on {
            each_header(path, pid, part, |header, lines| {
                on = each(header, lines);
                on
            })?;
        }
    }
    Ok(())
}

/// Where a log is read from.
pub(super) enum Since {
    /// An offset in the file.
    Offset(u64),
    /// The header of the last session of this pid, which the log is named by.
    Start(u32),
}

/// The text of the log at `path` since `since`; where the next read starts; and whether some of it
/// is left out before that text.
pub(super) fn read(path: &Path, since: Since) -> io::Result<(String, u64, bool)> {
    let (window, whole, len) = tail_bytes(path, READ_MAX)?;
    let start = len - window.len() as u64;
    let (body, cut) = match since {
        // Counted from the end, which both offsets are at most.
        Since::Offset(from) => {
            let new = usize::try_from(len.saturating_sub(from)).unwrap_or(usize::MAX);
            (&window[window.len().saturating_sub(new)..], from < start)
        }
        Since::Start(pid) => match last_session(&window, pid) {
            (Some(_), body) => (body, false),
            (None, body) => (body, !whole),
        },
    };
    let body = if cut { from_a_line(body) } else { body };
    let (text, read) = plain(body);
    Ok((text, len - (body.len() - read) as u64, cut))
}

/// The text a session of `pid` that has ended printed to the log at `path` from the offset `from`
/// on, and whether some of it is left out before that text.
///
/// Another session of that pid may print to the same log by then: the text stops at its header. Nothing is left
/// for a next read, so what ends inside a character or a sequence is read as it is.
pub(super) fn read_ended(path: &Path, pid: u32, from: u64) -> io::Result<(String, bool)> {
    use std::os::unix::fs::FileExt as _;
    let log = std::fs::File::open(path)?;
    let mut until = log.metadata()?.len();
    headers(path, pid, from, |_, lines| {
        until = until.min(lines.start);
        false
    })?;
    let start = from.max(until.saturating_sub(READ_MAX));
    let mut body = vec![0; usize::try_from(until.saturating_sub(start)).unwrap_or(0)];
    log.read_exact_at(&mut body, start)?;
    let cut = start > from;
    let body = if cut { from_a_line(&body) } else { &body };
    Ok((whole(body), cut))
}

/// The text of what a program printed, all of which is in `bytes`, and whether some of it is left
/// out before that text.
pub(super) fn printed(bytes: &[u8]) -> (String, bool) {
    let cut = bytes.len() as u64 > READ_MAX;
    let body = match cut {
        true => from_a_line(&bytes[bytes.len() - READ_MAX as usize..]),
        false => bytes,
    };
    (whole(body), cut)
}

/// `bytes` as text ([`plain`]), what ends inside a character or a sequence read as it is.
fn whole(bytes: &[u8]) -> String {
    let (mut text, read) = plain(bytes);
    text.push_str(&readable(&bytes[read..]));
    text
}

/// What is left of `log` from its first whole line on, for one that is cut before it: it then opens
/// on neither half a line nor half a sequence.
fn from_a_line(log: &[u8]) -> &[u8] {
    match log.iter().position(|b| *b == b'\n') {
        Some(line) => &log[line + 1..],
        None => log,
    }
}

/// `bytes` as text, without what only a terminal acts on, and how many of them that text answers
/// for: a character or a sequence whose end has not been written yet is left for the next read.
fn plain(bytes: &[u8]) -> (String, usize) {
    let bytes = &bytes[..whole_characters(bytes)];
    let mut kept = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(text) = bytes[at..].iter().position(|b| *b == ESC) {
        kept.extend_from_slice(&bytes[at..at + text]);
        at += text;
        match escape_len(&bytes[at..]) {
            Some(len) => at += len,
            None => return (readable(&kept), at),
        }
    }
    kept.extend_from_slice(&bytes[at..]);
    (readable(&kept), bytes.len())
}

/// The text of `bytes`. A carriage return is kept, for the page to start the line again; a
/// character that would reorder the line is written out; another control character says nothing to
/// a reader, and is dropped.
fn readable(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for c in String::from_utf8_lossy(bytes).chars() {
        match c {
            '\n' | '\r' | '\t' => text.push(c),
            c if c.is_control() => {}
            c if diag::alters_its_line(c) => {
                text.push_str(&diag::visible(c.encode_utf8(&mut [0; 4])))
            }
            c => text.push(c),
        }
    }
    text
}

/// How much of `bytes` holds no character cut at its end.
fn whole_characters(bytes: &[u8]) -> usize {
    let last = bytes.iter().rev().take(4).position(|b| b & 0xc0 != 0x80);
    let Some(after) = last else {
        return bytes.len();
    };
    let first = bytes.len() - after - 1;
    let width = match bytes[first] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 1,
    };
    match width > after + 1 {
        true => first,
        false => bytes.len(),
    }
}

/// The length of the escape sequence `bytes` opens with, or `None` while its end has not come.
fn escape_len(bytes: &[u8]) -> Option<usize> {
    let within = &bytes[..bytes.len().min(ESCAPE_MAX)];
    // The parameters from `at` on, then the one byte that ends them. Any other byte breaks the
    // sequence off, and is not part of it.
    let ended_by = |at: usize, parameters: std::ops::RangeInclusive<u8>, last: u8| {
        let end = within
            .get(at..)?
            .iter()
            .position(|b| !parameters.contains(b))?;
        Some(at + end + usize::from((last..=0x7e).contains(&within[at + end])))
    };
    let len = within.get(1).and_then(|kind| match kind {
        b'[' => ended_by(2, 0x20..=0x3f, 0x40),
        // A string, such as the title of the window, which a bell or another escape ends.
        b']' | b'P' | b'X' | b'^' | b'_' => {
            let end = 2 + within[2..].iter().position(|b| matches!(*b, 0x07 | ESC))?;
            match within[end] {
                ESC => within.get(end + 1).map(|b| match b {
                    b'\\' => end + 2,
                    _ => end,
                }),
                _ => Some(end + 1),
            }
        }
        0x20..=0x2f => ended_by(1, 0x20..=0x2f, 0x30),
        0x30..=0x7e => Some(2),
        _ => Some(1),
    });
    len.or((bytes.len() >= ESCAPE_MAX).then_some(1))
}

#[cfg(test)]
mod tests {
    use super::super::api;
    use super::*;
    use crate::session::{Kind, Registry, Session, SessionRuntime};
    use crate::testutil::TmpDir;
    use serde_json::Value as Json;
    use std::io::Write as _;
    use std::path::PathBuf;

    #[test]
    fn what_a_terminal_acts_on_is_taken_out_and_the_text_stays() {
        for (printed, text) in [
            ("\u{1b}[1;32mok\u{1b}[0m done\n", "ok done\n"),
            ("\u{1b}]0;a title\u{7}one\n", "one\n"),
            (
                "\u{1b}]8;;https://a.test\u{1b}\\link\u{1b}]8;;\u{1b}\\\n",
                "link\n",
            ),
            ("\u{1b}(Btwo\u{1b}7\u{1b}=\n", "two\n"),
            ("\u{1b}[?25l\u{1b}[2K10%\r20%\r\n", "10%\r20%\r\n"),
            ("a\u{8}\u{7}b\tc\n", "ab\tc\n"),
            ("a \u{202e}b\n", "a \\u{202e}b\n"),
            ("caf\u{e9} \u{1f980}\n", "caf\u{e9} \u{1f980}\n"),
            // Broken off by a line, which is not part of it.
            ("\u{1b}[31\nthree\n", "\nthree\n"),
        ] {
            assert_eq!(
                plain(printed.as_bytes()),
                (text.into(), printed.len()),
                "{printed:?}"
            );
        }
        assert_eq!(plain(b"a\xffb\n").0, "a\u{fffd}b\n");
    }

    /// The page reads what is there when it asks, which may end anywhere.
    #[test]
    fn a_text_read_in_two_parts_is_the_text_read_at_once() {
        let long = format!("\u{1b}]0;{}\n", "x".repeat(ESCAPE_MAX));
        let printed = format!(
            "\u{1b}[1;32mok\u{1b}[0m \u{1f980}\u{e9}\r\n\u{1b}]0;t\u{1b}\\\u{1b}(Bz\u{1b}]8;;u\u{7}\n{long}end\n"
        );
        let bytes = printed.as_bytes();
        let (whole, read) = plain(bytes);
        assert_eq!(read, bytes.len());
        assert!(whole.ends_with("end\n"), "{whole}");
        for at in 0..=bytes.len() {
            let (first, read) = plain(&bytes[..at]);
            assert!(at - read < ESCAPE_MAX, "cut at {at}, {read} read");
            let (rest, _) = plain(&bytes[read..]);
            assert_eq!(first + &rest, whole, "cut at {at}");
        }
    }

    /// This process as a session of `data` that was detached, and the log it prints to.
    fn detached(data: &Path, detached: bool) -> (Session, PathBuf) {
        let project = PathBuf::from("/work/shop");
        let mut me = Session::current(project, Kind::Run, SessionRuntime::Project).unwrap();
        me.detached = detached;
        Registry::at(data).register(&me).unwrap();
        let log = sandbox::detach_log_path(data, me.pid);
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        (me, log)
    }

    fn print(log: &Path, text: &str) {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .unwrap();
        log.write_all(text.as_bytes()).unwrap();
    }

    fn ask(data: &Path, pid: u32, start: &str, from: &Json) -> (u16, Json) {
        let args = json!({ "pid": pid, "start": start, "from": from }).to_string();
        let answer = api::call(
            "output",
            args.as_bytes(),
            &api::State::new(Some(data.into())),
        )
        .unwrap();
        (
            answer.status(),
            serde_json::from_slice(answer.body()).unwrap(),
        )
    }

    #[test]
    fn the_output_of_this_session_is_read_then_only_what_it_added() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        let start = me.start_ticks.to_string();
        let header = |started: u64| format!("=== sbx session {} started={started} ===\n", me.pid);
        print(
            &log,
            &format!("{}of another\n{}one\n", header(1), header(2)),
        );

        let (_, first) = ask(data.path(), me.pid, &start, &Json::Null);
        assert_eq!(
            (&first["text"], &first["cut"]),
            (&json!("one\n"), &json!(false))
        );
        let (_, none) = ask(data.path(), me.pid, &start, &first["next"]);
        assert_eq!((&none["text"], &none["next"]), (&json!(""), &first["next"]));
        print(&log, "two\u{1b}[3");
        let (_, next) = ask(data.path(), me.pid, &start, &first["next"]);
        assert_eq!(next["text"], "two");
        assert_eq!(next["ended"], false);

        // What it wrote last is read once it has ended, by the page that was reading it alone.
        // Another session may have been given the pid by then, and prints after it.
        print(&log, &format!("1mthree\n{}of the next\n", header(3)));
        let (_, last) = ask(data.path(), me.pid, "1", &next["next"]);
        assert_eq!(
            (&last["text"], &last["ended"]),
            (&json!("three\n"), &json!(true))
        );
        // The other one printed more than one answer reads, and its header is in what is left out.
        print(&log, &"of the next\n".repeat(READ_MAX as usize / 12 + 9));
        let (_, last) = ask(data.path(), me.pid, "1", &next["next"]);
        assert_eq!(
            (&last["text"], &last["cut"]),
            (&json!("three\n"), &json!(false))
        );
        // A header that names no session says of none that this is what it printed.
        let (_, other) = ask(data.path(), me.pid, "1", &Json::Null);
        assert_eq!(
            (&other["text"], &other["ended"], &other["session"]),
            (&Json::Null, &json!(true), &Json::Null)
        );
    }

    /// A program may print the log of another session, whose header is then a line like the others.
    #[test]
    fn the_header_of_another_pid_is_a_line_that_was_printed() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        let start = me.start_ticks.to_string();
        let launched = |ticks: u64| sandbox::Launched {
            ticks,
            app: None,
            project: "/work/shop".to_string(),
        };
        let header =
            |pid: u32, ticks: u64| sandbox::session_header(pid, 2, Some(&launched(ticks))) + "\n";
        let other = header(me.pid + 1, 1);
        let text = format!("one\n{other}two\n");
        // It ran before the one that runs now, and each printed that header.
        print(&log, &(header(me.pid, 1) + &text));
        print(&log, &(header(me.pid, me.start_ticks) + &text));
        for start in ["1", &start] {
            let (status, told) = ask(data.path(), me.pid, start, &Json::Null);
            assert_eq!(status, 200, "{told}");
            assert_eq!((&told["text"], &told["cut"]), (&json!(text), &json!(false)));
        }
    }

    /// The log outlives the session, and so does the page's way to it: the header says which of the
    /// sessions of that pid printed what.
    #[test]
    fn the_output_of_a_session_that_ended_is_read_between_its_header_and_the_next_one() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        let header = |ticks: u64, app: Option<&str>| {
            let launched = sandbox::Launched {
                ticks,
                app: app.map(str::to_string),
                project: "/work/shop".to_string(),
            };
            sandbox::session_header(me.pid, 2, Some(&launched)) + "\n"
        };
        let long = format!("{}\n", "y".repeat(99)).repeat(READ_MAX as usize / 100 + 50);
        print(
            &log,
            &(header(1, Some("agent")) + "\u{1b}[32mfirst\u{1b}[0m\n"),
        );
        print(&log, &(header(2, None) + &long));
        print(
            &log,
            &(header(me.start_ticks, None) + "of the one that runs\n"),
        );

        let (status, first) = ask(data.path(), me.pid, "1", &Json::Null);
        assert_eq!(status, 200, "{first}");
        assert_eq!(first["text"], "first\n");
        assert_eq!(first["cut"], false);
        assert_eq!(first["session"]["name"], "sbx-agent");
        assert_eq!(first["session"]["printed"], true);
        assert_eq!(first["session"]["did"], false);
        // Its end alone, when it is longer than one answer.
        let (_, second) = ask(data.path(), me.pid, "2", &Json::Null);
        let text = second["text"].as_str().unwrap();
        assert!(second["cut"] == true && text.len() > READ_MAX as usize / 2);
        assert!(text.starts_with("yyy") && long.ends_with(text), "{second}");
        // The one that runs is the last of them.
        let (_, live) = ask(
            data.path(),
            me.pid,
            &me.start_ticks.to_string(),
            &Json::Null,
        );
        assert_eq!(live["text"], "of the one that runs\n");

        // One that no header names, and one that has no log.
        for (pid, start) in [(me.pid, "3"), (1, "1")] {
            let (_, none) = ask(data.path(), pid, start, &Json::Null);
            assert_eq!((&none["text"], &none["ended"]), (&Json::Null, &json!(true)));
        }
    }

    /// A session can make its log as long as it likes without a byte of it on the disk. What is told
    /// of it is its end, found in the time it takes to search the two ends.
    #[test]
    fn a_log_of_any_length_is_answered_for_by_its_two_ends() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        let header = |ticks: u64| {
            let launched = sandbox::Launched {
                ticks,
                app: None,
                project: "/work/shop".to_string(),
            };
            sandbox::session_header(me.pid, 2, Some(&launched)) + "\n"
        };
        let told = |ticks: &str| {
            let ask = || ask(data.path(), me.pid, ticks, &Json::Null);
            let ((status, told), took) = crate::testutil::time_of_this_thread(ask);
            assert_eq!(status, 200, "{told}");
            assert!(took < std::time::Duration::from_secs(10), "{took:?}");
            (told["text"].clone(), told["cut"].clone())
        };
        let one_then_nothing_up_to = |len: u64| {
            let _ = std::fs::remove_file(&log);
            print(&log, &(header(1) + "one\n"));
            let long = std::fs::OpenOptions::new().write(true).open(&log);
            long.unwrap().set_len(len).unwrap();
        };
        one_then_nothing_up_to(32 << 30);
        print(&log, "\nlast\n");
        assert_eq!(told("1"), (json!("last\n"), json!(true)));

        print(&log, &(header(2) + "two\n"));
        assert_eq!(told("1"), (json!("last\n"), json!(true)));
        assert_eq!(told("2"), (json!("two\n"), json!(false)));
        let mut met = 0;
        let one = |_, _| {
            met += 1;
            false
        };
        headers(&log, me.pid, 0, one).unwrap();
        assert_eq!(met, 1, "the end is searched for one who had enough");

        // One no longer than its two ends is read through, with what lies across the middle of it.
        one_then_nothing_up_to(SOUGHT_MAX - 9);
        print(&log, &format!("\n{}two\n", header(2)));
        assert_eq!(told("2"), (json!("two\n"), json!(false)));
        assert_eq!(told("1").1, json!(true));
    }

    /// Nothing comes after what a session wrote last, so nothing of it is held back.
    #[test]
    fn an_output_that_ends_inside_a_sequence_is_read_to_its_end() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        print(&log, "one \u{1b}]0;two");
        let (_, held) = ask(
            data.path(),
            me.pid,
            &me.start_ticks.to_string(),
            &Json::Null,
        );
        assert_eq!(held["text"], "one ");
        let (_, last) = ask(data.path(), me.pid, "1", &held["next"]);
        assert_eq!(last["text"], "]0;two");
    }

    #[test]
    fn an_output_longer_than_one_answer_is_read_from_a_line_of_its_end() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), true);
        let start = me.start_ticks.to_string();
        print(&log, "first\n");
        let (_, first) = ask(data.path(), me.pid, &start, &Json::Null);
        assert_eq!(first["cut"], false);
        let line = format!("{}\n", "y".repeat(99));
        print(&log, &line.repeat(READ_MAX as usize / 100 + 50));
        for from in [&first["next"], &Json::Null] {
            let (_, answer) = ask(data.path(), me.pid, &start, from);
            let text = answer["text"].as_str().unwrap();
            assert_eq!(answer["cut"], true, "from {from}");
            assert!(
                text.starts_with(&line) && text.ends_with(&line),
                "from {from}"
            );
            assert_eq!(answer["next"], std::fs::metadata(&log).unwrap().len());
        }
        // An offset past the end is one nobody was given, and there is nothing there.
        assert_eq!(
            ask(data.path(), me.pid, &start, &json!(1u64 << 40)).1["text"],
            ""
        );
    }

    /// A log left under this pid by a detached session is not what this one prints.
    #[test]
    fn a_session_in_a_terminal_has_no_output_to_read_here() {
        let data = TmpDir::new();
        let (me, log) = detached(data.path(), false);
        print(&log, "of another\n");
        let (status, answer) = ask(
            data.path(),
            me.pid,
            &me.start_ticks.to_string(),
            &Json::Null,
        );
        assert_eq!(status, 409, "{answer}");
        assert!(!answer.to_string().contains("another"));
    }
}

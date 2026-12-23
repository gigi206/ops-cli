//! What a running session does, as `sbx logs` tells it: its feeds in one column of time.
//!
//! The page asks again every second for what is new, and holds the cursors itself: nothing is kept
//! here between two calls, so a page that is closed leaves nothing behind.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::Answer;
use super::http::Response;
use super::live::{OnSession, SAYS_WITHIN, silence};
use crate::cli::json_epoch_ms;
use crate::cli::logs::{Answered, FEED_NAMES, Feed, Row, Tone, feeds_for};
use crate::diag;

/// The most rows one answer carries, the latest ones. The page keeps no more than that on screen.
const ROWS_MAX: usize = 2000;

/// A session, and what the page already has of it.
#[derive(Deserialize)]
pub(super) struct Since {
    #[serde(flatten)]
    session: OnSession,
    /// The cursor each feed was last read up to, by its name. A feed it does not name is read
    /// whole, and one named with none cannot say what is new, so it is not read again.
    #[serde(default)]
    after: BTreeMap<String, Option<u64>>,
}

/// What a session recorded past what the page has, and where each of its feeds stands.
pub(super) fn since(data_dir: &Path, args: &Since) -> Answer {
    let unknown = |name: &&String| !FEED_NAMES.contains(&name.as_str());
    if let Some(name) = args.after.keys().find(unknown) {
        let why = format!("no feed is named `{}`", diag::visible(name));
        return Err(Response::refusal(400, &why));
    }
    let Some(session) = args.session.find(data_dir)? else {
        return Ok(json!({ "ended": true, "feeds": [], "rows": [], "missed": 0, "left": 0 }));
    };
    let mut feeds = feeds_for(data_dir, session.pid);
    feeds.retain(|feed| args.after.get(feed.name) != Some(&None));
    let cursor = |feed: &Feed| args.after.get(feed.name).copied().flatten();

    let mut rows = Vec::new();
    let mut missed = 0;
    let mut stand = Vec::new();
    for (feed, answered) in feeds.iter().zip(ask_at_once(&feeds, cursor)) {
        stand.push(match answered {
            Answered::Whole((new, head, evicted)) => {
                rows.extend(new);
                missed += evicted;
                json!({ "name": feed.name, "state": "read", "cursor": head })
            }
            Answered::Gone if cursor(feed).is_some() => {
                json!({ "name": feed.name, "state": "gone" })
            }
            Answered::Gone => json!({ "name": feed.name, "state": "absent", "why": feed.absent }),
            Answered::Cut(e) => {
                json!({ "name": feed.name, "state": "silent", "why": silence(&e) })
            }
        });
    }
    let (rows, left) = latest(rows);
    Ok(json!({
        "ended": false,
        "feeds": stand,
        "rows": rows.iter().map(row_json).collect::<Vec<_>>(),
        "missed": missed,
        "left": left,
    }))
}

/// Ask every feed for what is past its cursor, all at once: a session that is stopped or stuck
/// answers none of them, and is waited for once rather than once per feed.
fn ask_at_once(feeds: &[Feed], cursor: impl Fn(&Feed) -> Option<u64>) -> Vec<Answered> {
    std::thread::scope(|scope| {
        let asked: Vec<_> = feeds
            .iter()
            .map(|feed| {
                let after = cursor(feed);
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || feed.ask(after, SAYS_WITHIN))
            })
            .collect();
        asked
            .into_iter()
            .map(|asking| match asking.map(|thread| thread.join()) {
                Ok(Ok(answered)) => answered,
                Ok(Err(_)) => Answered::Cut(io::Error::other("its answer could not be read")),
                Err(e) => Answered::Cut(e),
            })
            .collect()
    })
}

/// The latest [`ROWS_MAX`] of `rows` in the order they happened, and how many earlier ones are left
/// out. Rows of one instant stay in the order of their feeds, which puts a cause before its effect
/// ([`feeds_for`]).
fn latest(mut rows: Vec<Row>) -> (Vec<Row>, usize) {
    rows.sort_by_key(|row| row.at_epoch_ms);
    let left = rows.len().saturating_sub(ROWS_MAX);
    rows.drain(..left);
    (rows, left)
}

/// A row as the page shows it. Its subject was chosen from inside the cage.
fn row_json(row: &Row) -> Json {
    json!({
        "at": json_epoch_ms(row.at_epoch_ms),
        "feed": row.feed,
        "token": diag::visible(&row.token),
        "subject": diag::visible(&row.subject),
        "tone": match row.tone() {
            Tone::Let => "let",
            Tone::Refused => "refused",
            Tone::Asked => "asked",
            Tone::Seen => "seen",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::super::live::tests::{Machine, bound, registered};
    use super::*;
    use crate::sandbox::control::{HttpVer, LogVerdict, Plane, Proto, RpcKind, control_socket};
    use crate::sandbox::{fs_control, task_control};
    use crate::testutil::TmpDir;
    use std::time::{Duration, Instant};

    /// Record that the session was refused a connection to `host`.
    fn refused(machine: &Machine, host: &str) {
        machine.log.push(
            false,
            host,
            443,
            Some("GET"),
            Some("/v1"),
            LogVerdict::Deny,
            "no-rule",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
        // The next event happens later, by the clock the rows are ordered on.
        std::thread::sleep(Duration::from_millis(3));
    }

    /// Record that the session started `command`.
    fn started(machine: &Machine, command: &str) {
        machine.execs.push(1, command);
        std::thread::sleep(Duration::from_millis(3));
    }

    /// What the page sends back: the session, and the cursors of the feeds that gave one.
    fn after(session: &Json, answer: &Json) -> Json {
        let read = answer["feeds"].as_array().unwrap().iter();
        let after: BTreeMap<&str, &Json> = read
            .filter(|feed| feed["state"] == "read")
            .map(|feed| (feed["name"].as_str().unwrap(), &feed["cursor"]))
            .collect();
        json!({ "pid": session["pid"], "start": session["start"], "after": after })
    }

    fn subjects(answer: &Json) -> Vec<&str> {
        let rows = answer["rows"].as_array().unwrap().iter();
        rows.map(|row| row["subject"].as_str().unwrap()).collect()
    }

    fn feed<'a>(answer: &'a Json, name: &str) -> &'a Json {
        let feeds = answer["feeds"].as_array().unwrap();
        feeds.iter().find(|feed| feed["name"] == name).unwrap()
    }

    #[test]
    fn the_feeds_are_told_in_the_order_things_happened_then_only_what_is_new() {
        let machine = Machine::new();
        refused(&machine, "one.test");
        started(&machine, "curl one.test");
        refused(&machine, "two.test");
        let session = &machine.get("live", json!({}))["sessions"][0];

        let first = machine.get("journal", after(session, &json!({ "feeds": [] })));
        let told = subjects(&first);
        assert_eq!(told.len(), 3, "{first}");
        assert!(told[0].starts_with("one.test:443"), "{first}");
        assert!(told[1].starts_with("curl"), "{first}");
        assert!(told[2].starts_with("two.test:443"), "{first}");
        assert_eq!(first["rows"][0]["tone"], "refused");
        assert_eq!(first["rows"][1]["tone"], "seen");
        assert_eq!(first["ended"], false);
        assert_eq!((&first["missed"], &first["left"]), (&json!(0), &json!(0)));
        // A feed nobody serves says why, in the words `sbx logs` has for it.
        let fs = feed(&first, "fs");
        assert_eq!(fs["state"], "absent");
        assert!(fs["why"].as_str().unwrap().contains("--observe"), "{fs}");

        assert_eq!(
            subjects(&machine.get("journal", after(session, &first))),
            Vec::<&str>::new()
        );
        started(&machine, "git push");
        let next = machine.get("journal", after(session, &first));
        assert_eq!(subjects(&next), ["git push"]);
    }

    #[test]
    fn what_a_feed_dropped_before_it_was_read_is_counted() {
        let machine = Machine::new();
        started(&machine, "first");
        let session = &machine.get("live", json!({}))["sessions"][0];
        let first = machine.get("journal", after(session, &json!({ "feeds": [] })));
        // The ring of the session holds four.
        for n in 0..6 {
            started(&machine, &format!("command {n}"));
        }
        let next = machine.get("journal", after(session, &first));
        assert_eq!(next["missed"], 2, "{next}");
        assert_eq!(subjects(&next).len(), 4);
        // A feed read whole has missed nothing the page knew of.
        let whole = machine.get("journal", after(session, &json!({ "feeds": [] })));
        assert_eq!(whole["missed"], 0, "{whole}");
    }

    /// Each plane has a client of its own, so one of each is left without an answer.
    #[test]
    fn a_session_that_does_not_answer_is_waited_for_once() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let silent = [
            ("net", control_socket(data.path(), me.pid)),
            ("fs", fs_control::fs_control_socket(data.path(), me.pid)),
            ("task", task_control::log_socket(data.path(), me.pid)),
        ];
        let _held = silent.each_ref().map(|(_, socket)| bound(socket));
        let args = json!({
            "pid": me.pid, "start": me.start_ticks.to_string(), "after": { "net": 7 },
        });
        let asked = Instant::now();
        let Ok(answer) = since(data.path(), &serde_json::from_value(args).unwrap()) else {
            panic!("a live session has a journal");
        };
        assert!(asked.elapsed() < SAYS_WITHIN * 3, "{:?}", asked.elapsed());
        for (name, _) in silent {
            assert_eq!(feed(&answer, name)["state"], "silent", "{answer}");
            assert_eq!(feed(&answer, name)["why"], "no answer in time", "{answer}");
        }
        assert_eq!(answer["ended"], false);
    }

    #[test]
    fn a_feed_shown_once_is_left_alone_and_one_that_stopped_is_not_called_absent() {
        let machine = Machine::new();
        started(&machine, "first");
        let session = &machine.get("live", json!({}))["sessions"][0];
        let args = json!({
            "pid": session["pid"], "start": session["start"],
            "after": { "proc": null, "fs": 3 },
        });
        let answer = machine.get("journal", args);
        assert_eq!(subjects(&answer), Vec::<&str>::new());
        let names = answer["feeds"].as_array().unwrap().iter();
        assert!(!names.clone().any(|feed| feed["name"] == "proc"));
        assert_eq!(feed(&answer, "fs")["state"], "gone");
        assert_eq!(names.count(), FEED_NAMES.len() - 1);
    }

    #[test]
    fn a_session_that_ended_says_so_and_what_no_feed_gave_is_refused() {
        let machine = Machine::new();
        let session = &machine.get("live", json!({}))["sessions"][0];
        let other = json!({ "pid": session["pid"], "start": "1" });
        assert_eq!(machine.get("journal", other)["ended"], true);
        for after in [
            json!({ "proc": -1 }),
            json!({ "proc": "1" }),
            json!({ "shell": 1 }),
        ] {
            let args = json!({ "pid": session["pid"], "start": session["start"], "after": after });
            assert_eq!(machine.call("journal", args).0, 400, "{after}");
        }
    }

    /// What an event names was chosen from inside the cage, and is read by a person.
    #[test]
    fn a_character_that_would_change_its_line_is_written_out() {
        let row = Row {
            at_epoch_ms: 1,
            feed: "fs",
            token: "write\u{1b}[2J".into(),
            subject: "/tmp/\u{202e}tig".into(),
        };
        let told = row_json(&row);
        assert_eq!(told["token"], "write\\x1b[2J");
        assert_eq!(told["subject"], "/tmp/\\u{202e}tig");
    }

    #[test]
    fn an_answer_holds_the_latest_rows_and_counts_the_others() {
        let row = |at: u128, feed| Row {
            at_epoch_ms: at,
            feed,
            token: "observe".into(),
            subject: String::new(),
        };
        let most = ROWS_MAX as u128;
        let rows = (0..most).rev().map(|at| row(at, "proc"));
        let (kept, left) = latest(
            rows.chain([row(most - 1, "net"), row(most, "net")])
                .collect(),
        );
        assert_eq!((kept.len(), left), (ROWS_MAX, 2));
        assert_eq!(kept[0].at_epoch_ms, 2);
        let last: Vec<_> = kept[ROWS_MAX - 3..].iter().map(|row| row.feed).collect();
        assert_eq!(last, ["proc", "net", "net"]);
    }
}

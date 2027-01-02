//! What a session does, as `sbx logs` tells it: its feeds in one column of time.
//!
//! The page asks again every second for what is new, and holds the cursors itself: nothing is kept
//! here between two calls, so a page that is closed leaves nothing behind. A session that has ended
//! is told once, from the record it left when it kept one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::{Answer, project_key};
use super::finished;
use super::http::Response;
use super::live::{OnSession, SAYS_WITHIN, at_once, silence};
use super::{refused, traffic};
use crate::cli::json_epoch_ms;
use crate::cli::logs::{Answered, FEED_NAMES, Feed, Recorded, Row, Tone, feeds_for};
use crate::diag;
use crate::sandbox::lens::Gap;

/// The most rows one answer carries, the latest ones. The page keeps no more than that on screen.
const ROWS_MAX: usize = 2000;

/// A session, and what the page already has of it.
#[derive(Deserialize)]
pub(super) struct Since {
    #[serde(flatten)]
    session: OnSession,
    /// The project of the session, which its record is filed under.
    project: Option<String>,
    /// The cursor each feed was last read up to, by its name. A feed it does not name is read
    /// whole, and one named with none cannot say what is new, so it is not read again.
    #[serde(default)]
    after: BTreeMap<String, Option<u64>>,
    /// Whether the page was told how much of its traffic the session keeps.
    #[serde(default)]
    traffic: bool,
}

/// What was read of a session.
pub(super) struct Told {
    pub(super) ended: bool,
    /// What is known of one that has ended.
    pub(super) session: Option<Json>,
    /// The folder of its project, where it is known.
    pub(super) project: Option<PathBuf>,
    /// Where each feed that was asked stands.
    pub(super) feeds: Vec<Json>,
    /// Their events, in the order of the feeds.
    pub(super) rows: Vec<Row>,
    /// How many events were gone before they could be read.
    pub(super) missed: u64,
}

/// What a session recorded past what the page has, and where each of its feeds stands.
pub(super) fn since(data_dir: &Path, args: &Since) -> Answer {
    let told = read(data_dir, args, |_| true)?;
    let (rows, left) = latest(told.rows);
    // Settled when the session was launched, so it is asked for until the page has it.
    let answers = |feed: &Json| feed["name"] == "net" && feed["state"] == "read";
    let ask = !told.ended && !args.traffic && told.feeds.iter().any(answers);
    let keeps = ask.then(|| traffic::level(data_dir, args.session.pid));
    Ok(json!({
        "ended": told.ended,
        "session": told.session,
        "feeds": told.feeds,
        "rows": rows.iter().map(|row| row_json(row, !told.ended)).collect::<Vec<_>>(),
        "traffic": keeps.flatten(),
        "missed": told.missed,
        "left": left,
    }))
}

/// Read the feeds `wanted` of a session past what the page has of them.
pub(super) fn read(
    data_dir: &Path,
    args: &Since,
    wanted: fn(&Feed) -> bool,
) -> Result<Told, Response> {
    let unknown = |name: &&String| !FEED_NAMES.contains(&name.as_str());
    if let Some(name) = args.after.keys().find(unknown) {
        let why = format!("no feed is named `{}`", diag::visible(name));
        return Err(Response::refusal(400, &why));
    }
    let Some(session) = args.session.find(data_dir)? else {
        return ended(data_dir, args, wanted);
    };
    let mut feeds = feeds_for(data_dir, session.pid);
    feeds.retain(|feed| wanted(feed) && args.after.get(feed.name) != Some(&None));
    let cursor = |feed: &Feed| args.after.get(feed.name).copied().flatten();

    let mut rows = Vec::new();
    let mut missed = 0;
    let mut stand = Vec::new();
    let asked = at_once(&feeds, |feed| feed.ask(cursor(feed), SAYS_WITHIN));
    for (feed, answered) in feeds.iter().zip(asked) {
        stand.push(match answered.unwrap_or_else(Answered::Cut) {
            Answered::Whole(new) => {
                rows.extend(new.rows);
                missed += new.evicted;
                let gaps = gaps_json(&new.gaps);
                json!({ "name": feed.name, "state": "read", "cursor": new.head, "gaps": gaps })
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
    Ok(Told {
        ended: false,
        session: None,
        project: Some(session.project),
        feeds: stand,
        rows,
        missed,
    })
}

/// What is left of a session that has ended: its record, whole, for a page that has read nothing of
/// it. One that was reading it already shows lines the record holds too, and is only told that there
/// is one.
fn ended(data_dir: &Path, args: &Since, wanted: fn(&Feed) -> bool) -> Result<Told, Response> {
    let (pid, ticks) = (args.session.pid, args.session.ticks()?);
    // A project whose folder is gone has no key left to look under.
    let key = args.project.as_deref().map(project_key);
    let kept = key.and_then(Result::ok).and_then(|key| {
        let session = finished::known(data_dir, &key, pid, ticks)?;
        Some((key, session))
    });
    let mut rows = Vec::new();
    let mut stand = Vec::new();
    // One that left only what it printed recorded nothing of what it did.
    let recorded = |(_, session): &&(String, Json)| session["did"] == true;
    let recorded = kept.as_ref().filter(recorded);
    if let Some((key, _)) = recorded.filter(|_| args.after.is_empty()) {
        for feed in feeds_for(data_dir, pid).into_iter().filter(wanted) {
            stand.push(match feed.recorded(data_dir, key, pid, ticks) {
                Recorded::Rows(held) => {
                    rows.extend(held.rows);
                    json!({
                        "name": feed.name,
                        "state": "read",
                        "cursor": null,
                        "cut": held.cut,
                        "gaps": gaps_json(&held.gaps),
                    })
                }
                Recorded::Nothing => {
                    json!({ "name": feed.name, "state": "absent", "why": feed.no_record })
                }
                Recorded::Unreadable(why) => {
                    json!({ "name": feed.name, "state": "unreadable", "why": diag::visible(&why) })
                }
            });
        }
    }
    Ok(Told {
        ended: true,
        session: kept.map(|(_, session)| session),
        project: args.project.as_ref().map(PathBuf::from),
        feeds: stand,
        rows,
        missed: 0,
    })
}

/// What a feed did not see by its own account, all of it at every read, as the page shows it.
fn gaps_json(gaps: &[Gap]) -> Json {
    gaps.iter()
        .map(
            |gap| json!({ "at": json_epoch_ms(gap.at_epoch_ms), "said": diag::visible(&gap.said) }),
        )
        .collect()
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

/// A row as the page shows it, of a session that is `live` or of its record. Its subject was chosen
/// from inside the cage.
fn row_json(row: &Row, live: bool) -> Json {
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
        "about": refused::told(row),
        // A record holds what was decided of a request, and nothing of what it carried.
        "opens": if live { traffic::opens(row) } else { Json::Null },
    })
}

#[cfg(test)]
mod tests {
    use super::super::finished::tests::Was;
    use super::super::live::tests::{Machine, TRAP, bound, registered, written_out};
    use super::*;
    use crate::sandbox::control::{HttpVer, LogVerdict, Plane, Proto, RpcKind, control_socket};
    use crate::sandbox::{control, fs_control, lens, task_control};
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
        // A page that opens on the session is told what its ring no longer holds.
        let whole = machine.get("journal", after(session, &json!({ "feeds": [] })));
        assert_eq!(whole["missed"], 3, "{whole}");
        // The connections are kept in a log of another kind, which counts the same way. One that was
        // muted is shown nowhere, so nothing is missing of it.
        let muted = |host: &str| {
            let (deny, h1, agent) = (LogVerdict::Deny, HttpVer::H1, Plane::Agent);
            let (get, path, reason) = (Some("GET"), Some("/"), "denied-default");
            let (tls, rpc) = (Proto::Https, RpcKind::None);
            let log = &machine.log;
            log.push(
                true, host, 443, get, path, deny, reason, tls, h1, rpc, agent,
            );
        };
        for n in 0..6 {
            muted(&format!("muted{n}.test"));
        }
        let quiet = machine.get("journal", after(session, &json!({ "feeds": [] })));
        assert_eq!(quiet["missed"], 3, "{quiet}");
        for n in 0..6 {
            refused(&machine, &format!("host{n}.test"));
        }
        let whole = machine.get("journal", after(session, &json!({ "feeds": [] })));
        assert_eq!(whole["missed"], 3 + 2, "{whole}");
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

    /// A session that has ended is asked for by the page that shows it alone, or by one that was
    /// reading it, which has some of the lines already.
    #[test]
    fn a_session_that_ended_is_told_whole_from_what_it_left() {
        let (data, project) = (TmpDir::new(), TmpDir::new());
        let here = project.path().canonicalize().unwrap();
        let was = Was {
            project: &here,
            app: Some("agent"),
            pid: std::process::id(),
            ticks: 1,
        };
        let execs = was.execs(data.path());
        execs.push(1, "curl one.test");
        // One that is full, and one that cannot be read.
        let full = was.record(fs_control::fs_control_dir(data.path()));
        for seq in 1..=5 {
            let path = "x".repeat(1 << 20);
            full.record(&format!("event seq={seq} at={seq} kind=write path={path}"));
        }
        let spoilt = lens::record_path(&control::control_dir(data.path()), was.pid, 1);
        std::fs::create_dir_all(&spoilt).unwrap();

        let ask = |start: &str, project: Option<&Path>, after: Json| {
            let args =
                json!({ "pid": was.pid, "start": start, "project": project, "after": after });
            let state = super::super::api::State::new(Some(data.path().into()));
            let body = args.to_string();
            let answer = super::super::api::call("journal", body.as_bytes(), &state).unwrap();
            let told: Json = serde_json::from_slice(answer.body()).unwrap();
            (answer.status(), told)
        };
        let (_, told) = ask("1", Some(&here), json!({}));
        assert_eq!(told["ended"], true);
        assert_eq!(told["session"]["name"], "sbx-agent");
        assert_eq!(subjects(&told).last(), Some(&"curl one.test"));
        let stand = |name| {
            let feed = feed(&told, name);
            (feed["state"].as_str().unwrap(), feed["cut"].as_bool())
        };
        assert_eq!(stand("proc"), ("read", Some(false)));
        assert_eq!(stand("fs"), ("read", Some(true)));
        assert_eq!(stand("net"), ("unreadable", None));
        assert_eq!(stand("ssh"), ("absent", None));
        let why = feed(&told, "ssh")["why"].as_str().unwrap();
        assert!(why.contains("[observe] record"), "{why}");

        let (_, more) = ask("1", Some(&here), json!({ "proc": 1 }));
        assert_eq!(more["session"], told["session"]);
        assert_eq!((&more["rows"], &more["feeds"]), (&json!([]), &json!([])));
        // Another session of that pid, and one read from another project, left nothing here.
        for (start, project) in [("2", Some(&*here)), ("1", Some(data.path())), ("1", None)] {
            let (_, none) = ask(start, project, json!({}));
            assert_eq!(none["session"], Json::Null, "{start} {project:?}");
            assert_eq!(none["feeds"], json!([]));
        }
        assert_eq!(ask("soon", Some(&here), json!({})).0, 400);
    }

    /// What an event names was chosen from inside the cage, and is read by a person.
    #[test]
    fn a_character_that_would_change_its_line_is_written_out() {
        let row = Row {
            at_epoch_ms: 1,
            feed: "fs",
            token: "write\u{1b}[2J".into(),
            subject: "/tmp/\u{202e}tig".into(),
            about: None,
        };
        let told = row_json(&row, true);
        assert_eq!(told["token"], "write\\x1b[2J");
        assert_eq!(told["subject"], "/tmp/\\u{202e}tig");
        let gap = Gap {
            at_epoch_ms: 1,
            said: format!("`{TRAP}` is not watched"),
        };
        written_out(&gaps_json(&[gap]), &["/0/said"], &[]);
    }

    #[test]
    fn an_answer_holds_the_latest_rows_and_counts_the_others() {
        let row = |at: u128, feed| Row {
            at_epoch_ms: at,
            feed,
            token: "observe".into(),
            subject: String::new(),
            about: None,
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

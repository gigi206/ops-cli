//! What one request of a session carried, where its launch keeps a copy of the traffic
//! (`[network] capture`).
//!
//! The copy lives in the session, masked before it got there, and leaves with it. It is asked for
//! when the person opens the line of a request, that request alone, and nothing of it is kept here.

use std::io::ErrorKind;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::Answer;
use super::http::Response;
use super::live::{OnSession, SAYS_WITHIN, silence};
use crate::cli::logs::{About, Row, Tone};
use crate::cli::net::render_bytes;
use crate::sandbox::control::{
    self, CaptureBytes, CapturePart, Kept, Proto, control_socket, read_traffic_within,
};

/// The most text of one part an answer carries. A part may be a megabyte, which nobody reads in a
/// page.
const TEXT_MAX: usize = 256 * 1024;

/// How much of its traffic the session `pid` keeps: `unknown` when it was started by an sbx whose
/// sessions do not say, and `None` when it did not answer, and is to be asked again.
pub(super) fn level(data_dir: &Path, pid: u32) -> Option<&'static str> {
    let socket = control_socket(data_dir, pid);
    match read_traffic_within(&socket, None, SAYS_WITHIN) {
        Ok(said) => Some(said.level.as_str()),
        Err(e) if e.kind() == ErrorKind::InvalidData => Some("unknown"),
        Err(_) => None,
    }
}

/// What the page gives back to open the traffic of `row`, for a request that was let through and
/// that sbx sees inside.
pub(super) fn opens(row: &Row) -> Json {
    match &row.about {
        Some(About::Request(of))
            if row.tone() == Tone::Let && matches!(of.proto, Proto::Https | Proto::Http) =>
        {
            of.seq.into()
        }
        _ => Json::Null,
    }
}

/// A request of a session, by its number in the log of that session.
#[derive(Deserialize)]
pub(super) struct Exchange {
    #[serde(flatten)]
    session: OnSession,
    seq: u64,
}

/// What a session has of one exchange, part by part, or why it has nothing.
pub(super) fn traffic(data_dir: &Path, args: &Exchange) -> Answer {
    let session = args.session.found(data_dir)?;
    let ended = || Response::refusal(409, "this session has ended, and its traffic went with it");
    let socket = control_socket(data_dir, session.pid);
    let said = read_traffic_within(&socket, Some(args.seq), SAYS_WITHIN).map_err(|e| {
        if control::session_gone(&e) {
            ended()
        } else if e.kind() == ErrorKind::InvalidData {
            let why = "its session was started by an sbx that does not give the traffic of one \
                       request: `sbx net logs --with-body` shows what it keeps";
            Response::refusal(409, why)
        } else {
            let why = format!("its session did not answer ({})", silence(&e));
            Response::refusal(500, &why)
        }
    })?;
    // Another one may have been given its pid, and with it the name of its socket.
    if said
        .incarnation
        .is_some_and(|ticks| ticks != session.start_ticks)
    {
        return Err(ended());
    }
    let kept = said.kept.unwrap_or(Kept::Nothing);
    let parts: Vec<Json> = match &kept {
        Kept::Whole(capture) => capture.parts().into_iter().map(part).collect(),
        _ => Vec::new(),
    };
    Ok(json!({
        "level": said.level.as_str(),
        "kept": kept.as_str(),
        "parts": parts,
    }))
}

/// One part of an exchange, as `sbx net logs` writes it.
fn part((which, held): (CapturePart, &CaptureBytes)) -> Json {
    let mut text = render_bytes(&held.bytes).join("\n");
    let whole = text.len();
    if let Some((end, _)) = text.char_indices().find(|(at, _)| *at >= TEXT_MAX) {
        text.truncate(end);
    }
    json!({
        "part": which.as_str(),
        "text": text,
        // What the session kept of it, whether there was more, and whether this answer has less.
        "bytes": held.bytes.len(),
        "cut": held.truncated,
        "short": text.len() < whole,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::live::tests::{Machine, bound, registered};
    use super::*;
    use crate::sandbox::control::{
        Capture, CaptureCaps, CaptureLevel, CaptureRing, HttpVer, LogVerdict, Plane, RpcKind,
    };
    use crate::testutil::TmpDir;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Arc;

    /// A session of `project` that keeps `level` of its traffic.
    pub(in crate::web) fn kept_in(
        project: &Path,
        level: CaptureLevel,
    ) -> (Machine, Arc<CaptureRing>) {
        let ring = Arc::new(CaptureRing::new(CaptureCaps::new(level, 1024)));
        let machine = Machine::keeping(project, Some(ring.clone()));
        (machine, ring)
    }

    fn keeping(level: CaptureLevel) -> (Machine, Arc<CaptureRing>) {
        kept_in(Path::new("/work/shop"), level)
    }

    /// Record a request of the session, and give its number.
    pub(in crate::web) fn request(machine: &Machine, verdict: LogVerdict, proto: Proto) -> u64 {
        machine.log.push(
            false,
            "api.test",
            443,
            Some("POST"),
            Some("/v1"),
            verdict,
            "allowed",
            proto,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        )
    }

    /// File `parts` for the exchange `seq`.
    pub(in crate::web) fn filed(
        ring: &CaptureRing,
        seq: u64,
        parts: &[(CapturePart, &[u8], bool)],
    ) {
        let mut capture = Capture::new(seq);
        for (part, bytes, truncated) in parts {
            *capture.part_mut(*part) = CaptureBytes {
                bytes: bytes.to_vec(),
                truncated: *truncated,
            };
        }
        ring.insert(capture.mask(&[], "api.test"));
    }

    fn named(session: &Json, seq: u64) -> Json {
        json!({ "pid": session["pid"], "start": session["start"], "seq": seq })
    }

    fn session(machine: &Machine) -> Json {
        machine.get("live", json!({}))["sessions"][0].clone()
    }

    #[test]
    fn a_request_is_opened_part_by_part_as_the_terminal_writes_it() {
        let (machine, ring) = keeping(CaptureLevel::Bodies);
        let seq = request(&machine, LogVerdict::Allow, Proto::Https);
        filed(
            &ring,
            seq,
            &[
                (
                    CapturePart::ReqHead,
                    b"POST /v1 HTTP/1.1\r\nhost: api.test\r\n\r\n",
                    false,
                ),
                (CapturePart::Injected, b"authorization\n", false),
                (CapturePart::ReqBody, b"{\"q\":\"\x1b[2J\"}", true),
                (CapturePart::ResBody, &[0x1f, 0x8b, 0, 0], false),
            ],
        );
        let said = machine.get("traffic", named(&session(&machine), seq));
        assert_eq!(
            (&said["level"], &said["kept"]),
            (&json!("bodies"), &json!("whole"))
        );
        let parts = said["parts"].as_array().unwrap();
        let told: Vec<_> = parts
            .iter()
            .map(|p| (&p["part"], &p["text"], &p["cut"]))
            .collect();
        assert_eq!(
            told,
            [
                (
                    &json!("req-head"),
                    &json!("POST /v1 HTTP/1.1\nhost: api.test"),
                    &json!(false)
                ),
                (&json!("injected"), &json!("authorization"), &json!(false)),
                (
                    &json!("req-body"),
                    &json!("{\"q\":\"\\x1b[2J\"}"),
                    &json!(true)
                ),
                (
                    &json!("res-body"),
                    &json!("<4 byte(s) of binary data>"),
                    &json!(false)
                ),
            ]
        );
    }

    /// A part is read whole up to a size, and one past it says so. The cut falls between two
    /// characters.
    #[test]
    fn a_long_part_is_told_as_shortened() {
        let (machine, ring) = keeping(CaptureLevel::Bodies);
        let seq = request(&machine, LogVerdict::Allow, Proto::Https);
        let long = format!("a{}", "é".repeat(TEXT_MAX));
        filed(
            &ring,
            seq,
            &[
                (CapturePart::ReqBody, &long.as_bytes()[..TEXT_MAX], false),
                (CapturePart::ResBody, long.as_bytes(), false),
            ],
        );
        let said = machine.get("traffic", named(&session(&machine), seq));
        let [sent, came] = [0, 1].map(|at| &said["parts"][at]);
        assert_eq!(came["bytes"], long.len());
        assert_eq!(came["short"], true);
        // One byte past the size, the first place where no character is cut in two.
        let text = came["text"].as_str().unwrap();
        assert_eq!(text.len(), TEXT_MAX + 1);
        assert!(long.starts_with(text));
        assert_eq!(sent["short"], false, "a part of the size itself is whole");
    }

    /// Each reason a session has nothing of an exchange is told apart, for none of them has the same
    /// remedy.
    #[test]
    fn why_there_is_nothing_of_an_exchange_is_told() {
        let (machine, ring) = keeping(CaptureLevel::Headers);
        let kept = |seq| {
            let said = machine.get("traffic", named(&session(&machine), seq));
            assert_eq!(said["parts"], json!([]), "{said}");
            assert_eq!(said["level"], "headers");
            said["kept"].as_str().unwrap().to_string()
        };
        let going = request(&machine, LogVerdict::Allow, Proto::Https);
        machine.log.expect_capture(going);
        assert_eq!(kept(going), "awaited");
        machine.log.capture_settled(going, false);
        assert_eq!(kept(going), "nothing");
        assert_eq!(kept(going + 1), "forgotten");

        // The ring lets the oldest go once it holds as many as it can.
        let head: &[(CapturePart, &[u8], bool)] =
            &[(CapturePart::ReqHead, b"GET / HTTP/1.1", false)];
        filed(&ring, going, head);
        for later in 0..control::CAPTURE_RING_CAP as u64 {
            filed(&ring, going + 1 + later, head);
        }
        assert_eq!(kept(going), "dropped");
    }

    #[test]
    fn a_session_that_keeps_nothing_says_so() {
        let machine = Machine::new();
        let seq = request(&machine, LogVerdict::Allow, Proto::Https);
        let session = session(&machine);
        let said = machine.get("traffic", named(&session, seq));
        assert_eq!(
            (&said["level"], &said["kept"]),
            (&json!("off"), &json!("nothing"))
        );

        let other = json!({ "pid": session["pid"], "start": "1", "seq": seq });
        assert_eq!(
            machine.call("traffic", other).0,
            409,
            "another session of this pid"
        );
    }

    /// The first lines of a session come with how much of its traffic it keeps, and each request it
    /// may have some of with its number. A refusal carried nothing, and a connection sbx does not
    /// see inside is never kept.
    #[test]
    fn the_activity_says_which_lines_open() {
        let (machine, _ring) = keeping(CaptureLevel::Bodies);
        let seqs = [
            request(&machine, LogVerdict::Allow, Proto::Https),
            request(&machine, LogVerdict::Allow, Proto::Http),
        ];
        request(&machine, LogVerdict::Deny, Proto::Https);
        request(&machine, LogVerdict::Allow, Proto::Tcp);
        let mut about = session(&machine);
        let first = machine.get("journal", about.clone());
        assert_eq!(first["traffic"], "bodies");
        let opens = first["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| &row["opens"]);
        assert_eq!(
            opens.collect::<Vec<_>>(),
            [&json!(seqs[0]), &json!(seqs[1]), &Json::Null, &Json::Null]
        );
        // It is told until the page says it has it, whatever it has read.
        about["after"] = json!({ "net": 4 });
        assert_eq!(machine.get("journal", about.clone())["traffic"], "bodies");
        about["traffic"] = json!(true);
        assert_eq!(machine.get("journal", about)["traffic"], Json::Null);
    }

    /// A session started by an sbx without the verb refuses it. Whether it keeps its traffic is then
    /// not known, which is not the same as keeping none.
    #[test]
    fn an_older_session_is_not_said_to_keep_nothing() {
        let data = TmpDir::new();
        let me = registered(data.path(), Path::new("/work/shop"));
        let listener = bound(&control_socket(data.path(), me.pid));
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut asked = String::new();
                let _ = BufReader::new(&conn).read_line(&mut asked);
                assert!(asked.starts_with("TRAFFIC"), "{asked}");
                let _ = conn.write_all(b"err bad-request\n");
            }
        });
        assert_eq!(level(data.path(), me.pid), Some("unknown"));
        let named = json!({ "pid": me.pid, "start": me.start_ticks.to_string(), "seq": 1 });
        let refused = traffic(data.path(), &serde_json::from_value(named).unwrap()).unwrap_err();
        assert_eq!(refused.status(), 409);
        let why = String::from_utf8_lossy(refused.body()).into_owned();
        assert!(why.contains("sbx net logs --with-body"), "{why}");
    }
}

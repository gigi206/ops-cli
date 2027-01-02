//! Host-side control-plane client: the `sbx net …` process reads the per-session control
//! sockets under the data dir — listing parked requests, streaming the log/flow rings, and
//! injecting live allow/deny/mute decisions. The counterpart of the server in [`super`], which the
//! launch runs host-side beside the proxy; it only *reads* the sockets and shares the wire types,
//! never the server state.

use super::*;
// Every verb below goes through the one connect the lenses use: it is bounded, and refuses a server
// outside this PID namespace.
use crate::sandbox::given::{LEFT, LetGo};
use crate::sandbox::lens::connect;

/// The egress control directory under the data dir, where the per-session control sockets live.
pub(crate) fn control_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("egress")
}

/// The control socket path for a session pid.
pub(crate) fn control_socket(data_dir: &Path, pid: u32) -> PathBuf {
    control_dir(data_dir).join(format!("control-{pid}.sock"))
}

/// Whether a connect error means the session is not there: no socket, or one nobody serves any
/// more. A sweep, and a `--follow` poll, pass over such a session in silence; any other error is a
/// session they reached.
pub(crate) fn session_gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

/// What a sweep across every session's control socket got: the answers that arrived whole, and the
/// sessions that were reached and did not answer in full, each with why
/// ([`crate::sandbox::reply::unanswered`]: cut short, refused before the command was read, or not
/// given in time; or refused by this side, a server outside this PID namespace, an `err` answer).
/// A session whose socket could not be connected to is gone, or never stood this plane up, and is
/// in neither list.
///
/// The second list is what keeps a listing honest. Left out silently, a session that did not answer
/// read exactly like one holding nothing, and a listing across sessions said "nothing" at exit 0.
/// Each caller decides what to say about it: the commands a person types name each such session,
/// and the completion oracle, which runs on a keystroke and promises nothing on standard error,
/// says nothing.
pub(crate) struct Swept<T> {
    pub(crate) read: Vec<T>,
    pub(crate) unread: Vec<(u32, io::Error)>,
}

/// Ask every session with a control socket, in pid order, with `read`.
fn sweep<T>(data_dir: &Path, read: impl Fn(u32, &Path) -> io::Result<T>) -> Swept<T> {
    let mut swept = Swept {
        read: Vec::new(),
        unread: Vec::new(),
    };
    for pid in session_pids(data_dir) {
        match read(pid, &control_socket(data_dir, pid)) {
            Ok(answer) => swept.read.push(answer),
            Err(e) if session_gone(&e) => {}
            Err(e) => swept.unread.push((pid, e)),
        }
    }
    swept
}

/// One reachable session's pending requests, for `sbx net pending`.
pub(crate) struct SessionPending {
    pub(crate) pid: u32,
    /// Which incarnation of `pid` these ids belong to — its start-time ticks, as the session itself
    /// reported them. `None` when the session's server predates the field, which is the only case
    /// an id without a tag is minted for.
    pub(crate) incarnation: Option<u64>,
    pub(crate) rows: Vec<PendingRow>,
}

/// Format a pending id the user types and the notice prints: `<pid>.<seq>`, with the session's
/// incarnation appended as `@<ticks>` when it is known.
///
/// The tag is what keeps an answer from reaching a session it was not meant for. What routes an
/// answer is the pid — the socket is `control-<pid>.sock` — and the sequence restarts from zero in
/// every session, so a session that dies and a later one given the same pid mint the same early
/// ids. Without the tag, an operator answering an id read before the first session ended would
/// have that verdict applied by the second, to whichever request happened to carry that number.
///
/// Decimal rather than a shorter encoding: the tag is copied from the listing, never typed, so the
/// three characters a base-36 or base-64 form would save buy nothing, while base 64's alphabet puts
/// `/` in about one id in nine — in a tool whose every other argument is a path.
pub(crate) fn format_id(pid: u32, seq: u64, incarnation: Option<u64>) -> String {
    match incarnation {
        Some(ticks) => format!("{pid}.{seq}@{ticks}"),
        None => format!("{pid}.{seq}"),
    }
}

/// Parse a `<pid>.<seq>` or `<pid>.<seq>@<ticks>` id back into its parts, or `None` if it is
/// neither shape. The untagged form stays accepted: it is what an older session mints, and what an
/// operator may still have in their scrollback.
pub(crate) fn parse_id(id: &str) -> Option<(u32, u64, Option<u64>)> {
    let (pid, rest) = id.split_once('.')?;
    let (seq, incarnation) = match rest.split_once('@') {
        Some((seq, ticks)) => (seq, Some(ticks.parse().ok()?)),
        None => (rest, None),
    };
    Some((pid.parse().ok()?, seq.parse().ok()?, incarnation))
}

/// Discover every reachable ask-mode session's pending requests: glob the control sockets, parse
/// each filename's pid, and query it. A socket whose session is gone (connect refused, or a stale
/// file from a crashed launch) is skipped — so a dead session never blocks the listing — and one
/// that was reached and did not answer in full is named in [`Swept::unread`]. Sessions are
/// returned ordered by pid for stable output.
pub(crate) fn list_all(data_dir: &Path) -> Swept<SessionPending> {
    list_all_within(data_dir, Duration::from_secs(10))
}

/// [`list_all`] with each session given `timeout` to answer, for a caller that must not wait as
/// long on a slow one. A session that does not answer in time is in [`Swept::unread`].
pub(crate) fn list_all_within(data_dir: &Path, timeout: Duration) -> Swept<SessionPending> {
    sweep(data_dir, |pid, socket| {
        session_pending(pid, socket, timeout)
    })
}

/// One session's pending requests, asked of its control `socket` with `timeout` to answer: the
/// step [`list_all_within`] takes for each session in turn, for a caller that asks them all at
/// once (the completion oracle, which runs on a keystroke).
pub(crate) fn session_pending(
    pid: u32,
    socket: &Path,
    timeout: Duration,
) -> io::Result<SessionPending> {
    let (rows, incarnation) = query(socket, timeout)?;
    Ok(SessionPending {
        pid,
        incarnation,
        rows,
    })
}

/// The pids of every session that has a control socket present, sorted for stable output. A superset
/// of the still-live sessions: a stale socket from a crashed launch is included, but a connect to it
/// (a `query` or a [`drain_session`]) simply fails and the caller skips it. This is the authoritative
/// pid source (the socket glob), distinct from the session registry — a launch may have a control
/// socket before, or without, a registry record.
pub(crate) fn session_pids(data_dir: &Path) -> Vec<u32> {
    use std::os::unix::fs::FileTypeExt as _;
    pids_named_in(&control_dir(data_dir), |kind| kind.is_socket())
}

/// The pids the control sockets of `dir` are named after, sorted, those of processes that ended
/// included. Only an entry whose own type `is_one` is counted, no link being followed.
pub(crate) fn pids_named_in(dir: &Path, is_one: fn(&std::fs::FileType) -> bool) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|kind| is_one(&kind)))
        .filter_map(|e| pid_from_socket(&e.file_name().to_string_lossy()))
        .collect();
    pids.sort_unstable();
    pids
}

/// Extract the pid from a `control-<pid>.sock` filename, written the one way [`control_socket`]
/// writes it: decimal digits with no sign and no leading zero. Any other spelling of the same number
/// names a file that is not that session's socket, and would list the session twice.
fn pid_from_socket(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("control-")?.strip_suffix(".sock")?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

/// Query one session's control socket for its pending rows (`LIST`), and the incarnation it
/// reports with them.
///
/// The incarnation rides the `pending` lines rather than the closing `ok`, so a client older than
/// the field meets a key it does not know on a line it already parses key-by-key — and ignores it —
/// instead of a terminator it no longer recognises. Every line of one answer carries the same
/// value; the first one seen is the session's.
fn query(socket: &Path, timeout: Duration) -> io::Result<(Vec<PendingRow>, Option<u64>)> {
    let stream = connect(socket, timeout)?;
    (&stream).write_all(b"LIST\n")?;
    (&stream).flush()?;
    let mut rows = Vec::new();
    let mut incarnation = None;
    for line in crate::sandbox::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        if let Some((row, ticks)) = parse_pending_line(&line) {
            incarnation = incarnation.or(ticks);
            rows.push(row);
        }
    }
    Ok((rows, incarnation))
}

/// Parse one `pending seq=… inc=… port=… waiting=… host=… method=… path=…` line into a row and the
/// incarnation it names, or `None` if it is not a well-formed pending line. Each token is split on
/// its first `=`, so a `path` carrying a query string's `=` round-trips (it is the last field).
///
/// `inc` and `method` are optional: a session whose server predates one sends none. Its ids are then
/// minted untagged, and its requests listed without a verb, rather than left out of a listing that
/// is the only way to answer them.
pub(super) fn parse_pending_line(line: &str) -> Option<(PendingRow, Option<u64>)> {
    let mut incarnation = None;
    let mut seq = None;
    let mut port = None;
    let mut waiting = None;
    let mut host = None;
    let mut method = None;
    let mut path = None;
    let mut gave_up = false;
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "pending" {
        return None;
    }
    for token in tokens {
        let (key, value) = token.split_once('=')?;
        match key {
            "seq" => seq = value.parse().ok(),
            "inc" => incarnation = value.parse().ok(),
            "port" => port = value.parse().ok(),
            "waiting" => waiting = value.parse().ok(),
            "gave_up" => gave_up = value == "1",
            "host" => host = Some(value.to_string()),
            "method" => method = Some(value.to_string()),
            "path" => path = Some(value.to_string()),
            _ => {}
        }
    }
    Some((
        PendingRow {
            seq: seq?,
            host: host?,
            port: port?,
            method,
            path: path?,
            waiting_secs: waiting?,
            gave_up,
        },
        incarnation,
    ))
}

// The client half of the event log — the reader the `sbx net logs` command connects through.

/// One reachable session's recent egress events, for `sbx net logs`.
pub(crate) struct SessionLog {
    pub(crate) pid: u32,
    pub(crate) snapshot: LogSnapshot,
}

/// How a `--follow` reader names itself on each read of a session's log, so that the session can
/// wait for its next read as it ends ([`LogRing::linger`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Follow {
    /// The reader's process id, which tells one follow's reads from another's.
    pub(crate) reader: u32,
    /// How often it reads each session.
    pub(crate) interval: Duration,
    /// The amendments it shows, as it asks for them on its first read of a session: past a cursor
    /// of 0.
    pub(crate) amended: Amended,
}

/// Query one session's control socket for its recent egress events (`LOG`, or `LOG after=<seq>` for a
/// follow read past a cursor). A session whose socket is gone (a dead/stale launch) fails the connect
/// and the caller skips it; an answer cut before its `ok` fails too ([`crate::sandbox::reply`]), so
/// its cursors never move past events that did not arrive. `follow` names a `--follow` reader to the
/// session.
pub(crate) fn read_log(
    socket: &Path,
    after: Option<u64>,
    after_amend: Option<Amended>,
    include_muted: bool,
    with_capture: bool,
    follow: Option<Follow>,
) -> io::Result<LogSnapshot> {
    read_log_within(
        socket,
        after,
        after_amend,
        include_muted,
        with_capture,
        follow,
        Duration::from_secs(10),
    )
}

/// [`read_log`] with the session given `timeout` to answer, for a caller that must not wait as long
/// on a slow one.
pub(crate) fn read_log_within(
    socket: &Path,
    after: Option<u64>,
    after_amend: Option<Amended>,
    include_muted: bool,
    with_capture: bool,
    follow: Option<Follow>,
    timeout: Duration,
) -> io::Result<LogSnapshot> {
    let stream = connect(socket, timeout)?;
    let mut cmd = String::from("LOG");
    if let Some(seq) = after {
        cmd.push_str(&format!(" after={seq}"));
    }
    // Only sent for a follow. A session older than a token ignores it, and re-emits nothing.
    match after_amend {
        Some(Amended::Any(a)) => cmd.push_str(&format!(" amended={a}")),
        Some(Amended::Noted(a)) => cmd.push_str(&format!(" noted={a}")),
        None => {}
    }
    // `--all` — ask the session to fold its muted (`dontaudit`) ring in; an older session ignores
    // the token (it has no muted ring) and returns its normal view.
    if include_muted {
        cmd.push_str(" all");
    }
    // `--with-headers`/`--with-body` — ask for the captured traffic. A session that captures nothing
    // simply sends no `cap` lines, so the request is always safe to make.
    if with_capture {
        cmd.push_str(" capture");
    }
    // An older session ignores the token and ends without waiting for the reader.
    if let Some(f) = follow {
        cmd.push_str(&format!(" follow={}:{}", f.reader, f.interval.as_millis()));
    }
    cmd.push('\n');
    (&stream).write_all(cmd.as_bytes())?;
    (&stream).flush()?;
    let mut events = Vec::new();
    let mut captures: Vec<Capture> = Vec::new();
    let mut dropped = 0;
    let mut head = 0;
    let mut amend_head = 0;
    let mut capture_evicted = 0;
    let mut incarnation = None;
    for line in crate::sandbox::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        // Every current server answers `LOG` with its cursors, and an `err` in their place ends the
        // answer before any: read as a whole one, it would hand a follow a `head` of 0 and move its
        // cursor back to the start of the ring.
        if line.starts_with("err ") {
            return Err(crate::sandbox::reply::refused(&line));
        }
        if let Some(v) = line.strip_prefix("dropped=") {
            dropped = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("head=") {
            head = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("amended=") {
            amend_head = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("capture-evicted=") {
            capture_evicted = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("inc=") {
            incarnation = v.parse().ok();
        } else if let Some(ev) = parse_event_line(&line) {
            events.push(ev);
        } else if let Some((seq, exe)) = parse_caller_line(&line) {
            // Like a sighting: it follows its own event, and one whose event is gone is dropped.
            if let Some(ev) = events.iter_mut().find(|e| e.seq == seq) {
                ev.caller = Some(exe);
            }
        } else if let Some(seq) = parse_not_renewed_line(&line) {
            if let Some(ev) = events.iter_mut().find(|e| e.seq == seq) {
                ev.credential_not_renewed = true;
            }
        } else if let Some((seq, sighting)) = parse_sighting_line(&line) {
            // A sighting follows its own event on the wire, so the event it belongs to is already in
            // hand. One that arrives without it (an evicted event) is dropped rather than invented
            // into a bare record with no host or time to show it against.
            if let Some(ev) = events.iter_mut().find(|e| e.seq == seq) {
                ev.secrets_seen.push(sighting);
            }
        } else if let Some((seq, part, bytes)) = parse_capture_line(&line) {
            // Parts of one exchange arrive as consecutive lines; fold them into a single capture.
            let entry = match captures.iter_mut().find(|c| c.seq == seq) {
                Some(c) => c,
                None => {
                    captures.push(Capture::new(seq));
                    #[expect(
                        clippy::expect_used,
                        reason = "the push on the line above is what makes the vector non-empty"
                    )]
                    captures.last_mut().expect("just pushed")
                }
            };
            *entry.part_mut(part) = bytes;
        }
    }
    Ok(LogSnapshot {
        events,
        dropped,
        head,
        amend_head,
        captures,
        capture_evicted,
        incarnation,
    })
}

/// What a session says of the traffic it captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionTraffic {
    /// How much of each exchange it keeps.
    pub(crate) level: CaptureLevel,
    /// What it has of the exchange asked for, when one was.
    pub(crate) kept: Option<Kept>,
    /// Which incarnation of its pid answered, as in [`LogSnapshot::incarnation`].
    pub(crate) incarnation: Option<u64>,
}

/// Ask a session how much of its traffic it captures, and what it has of the exchange logged as
/// `seq` when one is named (`TRAFFIC`). The session is given `timeout` to answer. One started by an
/// sbx without this verb refuses it, which is an error here: it may capture all the same.
pub(crate) fn read_traffic_within(
    socket: &Path,
    seq: Option<u64>,
    timeout: Duration,
) -> io::Result<SessionTraffic> {
    let stream = connect(socket, timeout)?;
    let command = match seq {
        Some(seq) => format!("TRAFFIC {seq}\n"),
        None => "TRAFFIC\n".to_string(),
    };
    (&stream).write_all(command.as_bytes())?;
    (&stream).flush()?;
    let (mut level, mut state, mut incarnation) = (CaptureLevel::Off, None, None);
    let mut capture = Capture::new(seq.unwrap_or_default());
    for line in crate::sandbox::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        if line.starts_with("err ") {
            return Err(crate::sandbox::reply::refused(&line));
        }
        if let Some(v) = line.strip_prefix("captures=") {
            level = CaptureLevel::parse(v).unwrap_or(level);
        } else if let Some(v) = line.strip_prefix("traffic=") {
            state = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("inc=") {
            incarnation = v.parse().ok();
        } else if let Some((of, part, bytes)) = parse_capture_line(&line)
            && Some(of) == seq
        {
            *capture.part_mut(part) = bytes;
        }
    }
    Ok(SessionTraffic {
        level,
        kept: state.and_then(|state| Kept::parse(&state, capture)),
        incarnation,
    })
}

/// Parse one `cap seq=<n> part=<p> trunc=<0|1> b64=<…>` line into the part it carries. Anything
/// malformed — a missing field, an unknown part, bytes that do not decode — yields `None`, so a
/// capture is dropped rather than rendered as garbage.
fn parse_capture_line(line: &str) -> Option<(u64, CapturePart, CaptureBytes)> {
    let rest = line.strip_prefix("cap ")?;
    let (mut seq, mut part, mut truncated, mut bytes) = (None, None, false, None);
    for token in rest.split(' ') {
        let (key, value) = token.split_once('=')?;
        match key {
            "seq" => seq = value.parse::<u64>().ok(),
            "part" => part = CapturePart::parse(value),
            "trunc" => truncated = value == "1",
            "b64" => bytes = base64_decode(value),
            _ => {}
        }
    }
    Some((
        seq?,
        part?,
        CaptureBytes {
            bytes: bytes?,
            truncated,
        },
    ))
}

/// Discover every reachable session's recent egress events: glob the control sockets, parse each
/// filename's pid, and query it (with an optional per-nothing tail read — a shared cursor makes no
/// sense across sessions, whose sequence spaces are independent). A dead/stale socket is skipped,
/// and one that was reached and did not answer in full is named in [`Swept::unread`]. Sessions are
/// returned ordered by pid for stable output.
///
/// `follow` names the `--follow` reader this listing seeds. It asks for the amendments it shows
/// from this first read on (past a cursor of 0, which re-sends nothing, since no event is at or
/// behind it), so a session that ends before the follow reads it again still waits for it.
pub(crate) fn log_all(
    data_dir: &Path,
    include_muted: bool,
    with_capture: bool,
    follow: Option<Follow>,
) -> Swept<SessionLog> {
    let after_amend = follow.map(|f| f.amended);
    sweep(data_dir, |pid, socket| {
        let snapshot = read_log(
            socket,
            None,
            after_amend,
            include_muted,
            with_capture,
            follow,
        )?;
        Ok(SessionLog { pid, snapshot })
    })
}

/// One reachable session's currently-open flows, for `sbx net live`.
pub(crate) struct SessionFlows {
    pub(crate) pid: u32,
    pub(crate) flows: Vec<FlowSnapshot>,
}

/// Query one session's control socket for the tunnels open right now (`FLOWS`). A session whose
/// socket is gone (a dead/stale launch) fails the connect and the caller skips it.
pub(crate) fn read_flows(socket: &Path) -> io::Result<Vec<FlowSnapshot>> {
    // A short timeout: `sbx net live` polls every session sequentially on a ~1s redraw, so a single
    // stuck session must not freeze the whole frame for long (a dead one is skipped on the connect).
    read_flows_within(socket, Duration::from_secs(2))
}

/// [`read_flows`] with the session given `timeout` to answer.
pub(crate) fn read_flows_within(socket: &Path, timeout: Duration) -> io::Result<Vec<FlowSnapshot>> {
    let stream = connect(socket, timeout)?;
    (&stream).write_all(b"FLOWS\n")?;
    (&stream).flush()?;
    let mut flows = Vec::new();
    for line in crate::sandbox::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        if let Some(f) = parse_flow_line(&line) {
            flows.push(f);
        }
    }
    Ok(flows)
}

/// Discover every reachable session's open flows: glob the control sockets, parse each filename's
/// pid, and query it. A dead/stale socket is skipped, and one that was reached and did not answer in
/// full is named in [`Swept::unread`]. Sessions are returned ordered by pid for stable output. An old
/// session that predates the `FLOWS` verb replies `err bad-request`, which parses to no flow lines —
/// so it simply contributes an empty list rather than failing the whole listing.
pub(crate) fn flows_all(data_dir: &Path) -> Swept<SessionFlows> {
    sweep(data_dir, |pid, socket| {
        Ok(SessionFlows {
            pid,
            flows: read_flows(socket)?,
        })
    })
}

/// Parse one `flow proto=… port=… start=… up=… down=… host=…` line into a snapshot, or `None` if it
/// is malformed. Each token is split on its first `=`; `host` is last (it carries no space or `=`).
pub(super) fn parse_flow_line(line: &str) -> Option<FlowSnapshot> {
    let mut proto = Proto::Other;
    let mut port = None;
    let mut start = None;
    let mut up = 0u64;
    let mut down = 0u64;
    let mut host = None;
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "flow" {
        return None;
    }
    for token in tokens {
        let (key, value) = token.split_once('=')?;
        match key {
            "proto" => proto = Proto::parse(value),
            "port" => port = value.parse().ok(),
            "start" => start = value.parse().ok(),
            "up" => up = value.parse().unwrap_or(0),
            "down" => down = value.parse().unwrap_or(0),
            "host" => host = Some(value.to_string()),
            _ => {}
        }
    }
    Some(FlowSnapshot {
        host: host?,
        port: port?,
        proto,
        start_epoch_ms: start?,
        up,
        down,
    })
}

/// Read one session's egress record back: the decisions it holds, each completed by whatever landed
/// after it.
///
/// Three line kinds, because this plane is the one that revises what it already said. An `event`
/// line is a decision at the moment it was made; an `amend` line carries the upstream status that
/// arrived afterwards, which a file cannot go back and write into the line it landed on; a `seen`
/// line is a credential noticed crossing a tunnel that was already open. The reader replays them in
/// order, which is the same order the live plane's amendment cursor hands them to a `--follow`
/// reader.
///
/// A line naming a `seq` no event carries is dropped rather than invented into a bare record — the
/// same choice [`read_log`] makes on the wire, for the same reason: a status with no host or time to
/// show it against is not a row. It happens when a record was truncated before its event.
pub(crate) fn read_record(path: &Path) -> io::Result<crate::sandbox::lens::Record<LogEvent>> {
    /// What one line of an egress record turns into.
    enum Line {
        /// Boxed: a `LogEvent` is far larger than the two amendments, and an unboxed variant would
        /// make every parsed line that size.
        Event(Box<LogEvent>),
        Amend {
            seq: u64,
            status: u16,
        },
        Seen {
            seq: u64,
            seen: SecretSighting,
        },
        Caller {
            seq: u64,
            exe: String,
        },
        NotRenewed {
            seq: u64,
        },
    }

    let parsed = crate::sandbox::lens::read_record_with(path, |line| {
        if let Some(rest) = line.strip_prefix(crate::sandbox::lens::RECORD_AMEND) {
            let (mut seq, mut status) = (None, None);
            for token in rest.split_whitespace() {
                match token.split_once('=') {
                    Some(("seq", v)) => seq = v.parse().ok(),
                    Some(("status", v)) => status = v.parse().ok(),
                    _ => {}
                }
            }
            return Some(Line::Amend {
                seq: seq?,
                status: status?,
            });
        }
        if let Some((seq, seen)) = parse_sighting_line(line) {
            return Some(Line::Seen { seq, seen });
        }
        if let Some((seq, exe)) = parse_caller_line(line) {
            return Some(Line::Caller { seq, exe });
        }
        if let Some(seq) = parse_not_renewed_line(line) {
            return Some(Line::NotRenewed { seq });
        }
        parse_event_line(line).map(|ev| Line::Event(Box::new(ev)))
    })?;

    let mut out = crate::sandbox::lens::Record {
        project: parsed.project,
        app: parsed.app,
        truncated: parsed.truncated,
        gaps: parsed.gaps,
        events: Vec::new(),
    };
    for line in parsed.events {
        match line {
            Line::Event(ev) => out.events.push(*ev),
            Line::Amend { seq, status } => {
                if let Some(ev) = out.events.iter_mut().rev().find(|e| e.seq == seq) {
                    ev.status = Some(status);
                }
            }
            Line::Seen { seq, seen } => {
                if let Some(ev) = out.events.iter_mut().rev().find(|e| e.seq == seq) {
                    ev.secrets_seen.push(seen);
                }
            }
            Line::Caller { seq, exe } => {
                if let Some(ev) = out.events.iter_mut().rev().find(|e| e.seq == seq) {
                    ev.caller = Some(exe);
                }
            }
            Line::NotRenewed { seq } => {
                if let Some(ev) = out.events.iter_mut().rev().find(|e| e.seq == seq) {
                    ev.credential_not_renewed = true;
                }
            }
        }
    }
    Ok(out)
}

/// Parse one `by seq=… exe=…` line into the event sequence it belongs to and the program named for
/// it, or `None` if it is malformed. `exe` is read as the rest of the line, as it is written.
fn parse_caller_line(line: &str) -> Option<(u64, String)> {
    let rest = line.strip_prefix("by seq=")?;
    let (seq, exe) = rest.split_once(" exe=")?;
    Some((seq.parse().ok()?, exe.to_string()))
}

/// The event sequence a `not-renewed seq=…` line is about, or `None` if it is another line.
fn parse_not_renewed_line(line: &str) -> Option<u64> {
    line.strip_prefix("not-renewed seq=")?.parse().ok()
}

/// Parse one `seen seq=… way=… name=…` line into the event sequence it belongs to and the sighting,
/// or `None` if it is malformed.
///
/// `name` is read as the **rest of the line**, not as a whitespace token: it is a configuration key,
/// which may carry a space where a host or a request target cannot.
fn parse_sighting_line(line: &str) -> Option<(u64, SecretSighting)> {
    let rest = line.strip_prefix("seen ")?;
    let (fields, name) = rest.split_once(" name=")?;
    let mut seq = None;
    let mut way = None;
    for token in fields.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        match key {
            "seq" => seq = value.parse().ok(),
            "way" => way = SecretWay::parse(value),
            _ => {}
        }
    }
    Some((
        seq?,
        SecretSighting {
            name: name.to_string(),
            way: way?,
        },
    ))
}

/// Parse one `event seq=… at=… port=… verdict=… reason=… [method=…] host=… [path=…]` line into an
/// event, or `None` if it is malformed. Each token is split on its first `=`, so a `path` carrying a
/// query string's `=` round-trips (it is the last field).
fn parse_event_line(line: &str) -> Option<LogEvent> {
    let mut seq = None;
    let mut at = None;
    let mut port = None;
    let mut verdict = None;
    let mut reason = None;
    let mut method = None;
    let mut host = None;
    let mut path = None;
    let mut status = None;
    let mut muted = false;
    let mut proto = Proto::Other;
    let mut http_ver = HttpVer::Unknown;
    let mut rpc = RpcKind::None;
    let mut plane = Plane::Unknown;
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "event" {
        return None;
    }
    for token in tokens {
        let (key, value) = token.split_once('=')?;
        match key {
            "seq" => seq = value.parse().ok(),
            "at" => at = value.parse().ok(),
            "port" => port = value.parse().ok(),
            "verdict" => verdict = LogVerdict::parse(value),
            "proto" => proto = Proto::parse(value),
            "ver" => http_ver = HttpVer::parse(value),
            "l7" => rpc = RpcKind::parse(value),
            "plane" => plane = Plane::parse(value),
            "reason" => reason = Some(value.to_string()),
            "method" => method = Some(value.to_string()),
            "host" => host = Some(value.to_string()),
            "path" => path = Some(value.to_string()),
            "status" => status = value.parse().ok(),
            "muted" => muted = value == "1",
            _ => {}
        }
    }
    Some(LogEvent {
        seq: seq?,
        at_epoch_ms: at?,
        host: host?,
        port: port?,
        method,
        path,
        verdict: verdict?,
        reason: reason?,
        proto,
        http_ver,
        rpc,
        plane,
        muted,
        status,
        // Amend bookkeeping is server-side; a parsed (client-side) event never carries it.
        amend_seq: None,
        noted_seq: None,
        awaiting_capture: false,
        secrets_seen: Vec::new(),
        credential_not_renewed: false,
        caller: None,
    })
}

/// The outcome of answering a request over the control socket.
pub(crate) enum AnswerOutcome {
    /// The request was answered: the host it was for (for a `--save`) and how many parked requests to
    /// that destination the answer woke (identical retries collapse to one decision). A count of 0
    /// is a request gone (timed out, or answered by another command) while its `--session` rule was
    /// being confirmed: the rule is in force, and nothing was woken.
    Answered {
        host: String,
        count: usize,
        /// How the session holds the destination now, or `None` when it was not to remember it. A
        /// session that cannot hold a rule for a time answers the request alone, and is told here
        /// as one that remembers nothing.
        held: Option<Held>,
    },
    /// No such request is parked (already answered, timed out, or a wrong id).
    NotFound,
    /// The answer was to remember its destination for the session, and the session's proxy did not
    /// confirm the rule: nothing was answered ([`super::UNCONFIRMED`]).
    Unconfirmed,
}

/// Parse a control `ALLOW`/`DENY` reply line into an outcome. `ok host=<h> count=<n>` is an answer,
/// followed by `for=<secs>` or `session` when a time was asked for, for how the destination is held;
/// `count` is **optional** (defaults to 1) so a freshly-built client degrades cleanly against an
/// older server that omits it — a long-lived session serves the wire protocol of the binary that
/// launched it, so new-client ↔ older-server skew is real before a release. Anything else (`err …`)
/// is [`AnswerOutcome::NotFound`], but for [`super::UNCONFIRMED`].
fn parse_answer_reply(line: &str) -> AnswerOutcome {
    if line == super::UNCONFIRMED {
        return AnswerOutcome::Unconfirmed;
    }
    if let Some(rest) = line.strip_prefix("ok ") {
        let mut host = None;
        let mut count = 1usize;
        let mut held = None;
        for token in rest.split_whitespace() {
            if let Some(h) = token.strip_prefix("host=") {
                host = Some(h.to_string());
            } else if let Some(c) = token.strip_prefix("count=") {
                count = c.parse().unwrap_or(1);
            } else if let Some(secs) = token.strip_prefix("for=") {
                held = Held::read(secs);
            } else if token == "session" {
                held = Some(Held::Session);
            }
        }
        if let Some(host) = host {
            return AnswerOutcome::Answered { host, count, held };
        }
    }
    AnswerOutcome::NotFound
}

/// Answer the parked request `<pid>.<seq>`: connect to that session's control socket and send the
/// verdict. With `remember`, a trailing `session` or `for=<secs>` token also records the decision as a
/// live manual rule, held as it says (so the same request is not re-asked meanwhile). A missing
/// socket / dead session surfaces
/// as a connect error; a live session that has no such request returns [`AnswerOutcome::NotFound`].
/// One whose answer ends before it is given is an [`io::ErrorKind::UnexpectedEof`] error, since
/// the verdict may have landed by then.
///
/// `incarnation` is the tag the id carried, sent on as `inc=<ticks>`. The server answers nothing
/// but [`AnswerOutcome::NotFound`] when it is not its own, which is what stops a verdict aimed at a
/// dead session from being applied by a later one holding its pid — see [`format_id`]. An id
/// without a tag sends none, and the session answers it as it always did.
pub(crate) fn answer_request(
    data_dir: &Path,
    pid: u32,
    seq: u64,
    incarnation: Option<u64>,
    verdict: Verdict,
    remember: Option<Held>,
) -> io::Result<AnswerOutcome> {
    let stream = connect(&control_socket(data_dir, pid), Duration::from_secs(10))?;
    let verb = match verdict {
        Verdict::Allow => "ALLOW",
        Verdict::Deny => "DENY",
    };
    // `inc` before what to remember, because the server reads the verdict's target and then scans what
    // follows for tokens it knows: a value that is not a token it knows is ignored, and both orders
    // would work — this one keeps the line readable in a log.
    let tag = incarnation.map_or_else(String::new, |ticks| format!(" inc={ticks}"));
    let remembered = match remember {
        None => String::new(),
        Some(Held::Session) => " session".to_string(),
        Some(Held::For(time)) => format!(" for={}", time.as_secs()),
    };
    let cmd = format!("{verb} {seq}{tag}{remembered}\n");
    (&stream).write_all(cmd.as_bytes())?;
    (&stream).flush()?;
    // An answer cut short is an error: the verdict may have landed, so a request the session does
    // not have is not what the caller can be told, and the part of a host that arrived is not one
    // `--save` may write down as a rule.
    let response = crate::sandbox::reply::one_line(&stream, REPLY_MAX)?;
    let mut outcome = parse_answer_reply(response.trim());
    // `session` is not echoed: every session has known that word.
    if let (AnswerOutcome::Answered { held, .. }, Some(Held::Session)) = (&mut outcome, remember) {
        *held = remember;
    }
    Ok(outcome)
}

/// A request a drain answered, as its session says it. A session launched by an older sbx says the
/// host alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DrainedRequest {
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
    pub(crate) method: Option<String>,
}

/// Parse one `answered host=… [port=… method=…]` line, or `None` if it is not one.
fn parse_answered_line(line: &str) -> Option<DrainedRequest> {
    let mut fields = line.strip_prefix("answered host=")?.split_whitespace();
    let host = fields.next()?.to_string();
    let (mut port, mut method) = (None, None);
    for (key, value) in fields.filter_map(|field| field.split_once('=')) {
        match key {
            "port" => port = value.parse().ok(),
            "method" => method = Some(value.to_string()),
            _ => {}
        }
    }
    Some(DrainedRequest { host, port, method })
}

/// The outcome of a bulk drain (`ALLOW *`/`DENY *`) of one session.
pub(crate) enum DrainOutcome {
    /// The session drained: the requests it answered, oldest first. An empty vec means the session
    /// was healthy but had nothing parked.
    Drained(Vec<DrainedRequest>),
    /// The session's control server did not understand the bulk-drain command (it replied `err …`) —
    /// it was launched by an `sbx` predating `--all`. Its requests are still parked; only relaunching
    /// the agent with the current binary lets `--all` reach them. (Answering by id is *not* a fallback:
    /// destination-grouping is server-side, so an old server's `ALLOW <seq>` wakes one connection of
    /// the group, leaving the retries parked.)
    Unsupported,
    /// The drain was to remember each destination for the session, and the session's proxy did not
    /// confirm the rules: nothing was answered ([`super::UNCONFIRMED`]).
    Unconfirmed,
}

/// Drain *every* parked request in one session (`ALLOW *`/`DENY *`): connect, send the bulk verdict,
/// and collect the requests it answered (oldest first). With `remember`, the trailing `session` token
/// also records each as a live manual rule. An empty queue is `Drained(vec![])`; a control server too
/// old to know `ALLOW *` (it replies `err …`) is `Unsupported` — distinct from a clean empty drain,
/// so the caller can tell "nothing parked" from "this session predates --all". A connect error (the
/// session is gone, or a stale socket) propagates, and so does an answer cut before its `ok` or
/// running past [`DRAIN_MAX`], after which what the session answered is not known.
pub(crate) fn drain_session(
    data_dir: &Path,
    pid: u32,
    verdict: Verdict,
    remember: bool,
) -> io::Result<DrainOutcome> {
    let stream = connect(&control_socket(data_dir, pid), Duration::from_secs(10))?;
    let verb = match verdict {
        Verdict::Allow => "ALLOW",
        Verdict::Deny => "DENY",
    };
    let cmd = if remember {
        format!("{verb} * session\n")
    } else {
        format!("{verb} *\n")
    };
    (&stream).write_all(cmd.as_bytes())?;
    (&stream).flush()?;
    let mut requests = Vec::new();
    // Read whole or not at all ([`crate::sandbox::reply::answer`]): an answer that ends before its
    // `ok` was cut, and some of the parked requests may have been answered by then, so the cut is
    // the error that says what was answered is not known rather than a short list read as all there
    // was. One that runs past the longest a session writes is cut at that bound, and says the same.
    for line in crate::sandbox::reply::answer(BufReader::new((&stream).take(DRAIN_MAX))) {
        let line = line?;
        if let Some(request) = parse_answered_line(&line) {
            requests.push(request);
        } else if line == super::UNCONFIRMED {
            return Ok(DrainOutcome::Unconfirmed);
        } else if line.starts_with("err ") {
            // A current server answers a bulk drain with no other `err` — so any other `err` line is
            // an older server that does not understand `ALLOW *`/`DENY *`.
            return Ok(DrainOutcome::Unsupported);
        }
    }
    Ok(DrainOutcome::Drained(requests))
}

/// The kind of a manual (`--session`) rule reported by a live session: a verdict rule (allow/deny)
/// or a mute (`dontaudit`) log-suppression rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManualKind {
    Allow,
    Deny,
    Mute,
}

impl ManualKind {
    /// The word a session is sent for it.
    pub(super) const fn verb(self) -> &'static str {
        match self {
            ManualKind::Allow => "ALLOW",
            ManualKind::Deny => "DENY",
            ManualKind::Mute => "MUTE",
        }
    }
}

/// The list a config file's rule would be in, which is the one a session's is in.
impl From<crate::config::manage::EgressList> for ManualKind {
    fn from(list: crate::config::manage::EgressList) -> Self {
        use crate::config::manage::EgressList;
        match list {
            EgressList::Allow => ManualKind::Allow,
            EgressList::Deny => ManualKind::Deny,
            EgressList::Mute => ManualKind::Mute,
        }
    }
}

/// One manual rule reported by a live session: its kind and its display text.
pub(crate) struct ManualRuleRow {
    pub(crate) kind: ManualKind,
    pub(crate) rule: String,
    /// The seconds it is still held for, or `None` for one held until the session ends.
    pub(crate) left: Option<u64>,
}

/// The outcome of loading a proactive `--session` rule into one session's overlay.
#[derive(Debug)]
pub(crate) enum InjectOutcome {
    /// The rule was loaded into the live overlay — the proxy folds it into its effective policy, so
    /// it decides the matching request from now on.
    Loaded,
    /// The session already holds the rule until it ends, so the time asked for changed nothing.
    Kept,
    /// The server refused it (a rule it could not classify, or a control server too old to know
    /// `REMEMBER`, or a time to hold a rule for) — reported so the caller does not present it as
    /// loaded.
    Refused,
    /// The session kept the rule, and its proxy did not confirm it holds it
    /// ([`super::UNCONFIRMED`]): reported so the caller does not present it as deciding requests.
    Unconfirmed,
}

/// Load a proactive egress `rule` into one session's live manual overlay, held as `held` says
/// (`REMEMBER [FOR <secs>] ALLOW|DENY <rule>`) — the `sbx net allow|deny <rule> --session` path. A
/// connect error (the session is gone,
/// or a stale socket) propagates so the caller skips that session.
pub(crate) fn inject_rule(
    data_dir: &Path,
    pid: u32,
    verdict: Verdict,
    rule: &str,
    held: Held,
) -> io::Result<InjectOutcome> {
    let kind = match verdict {
        Verdict::Allow => ManualKind::Allow,
        Verdict::Deny => ManualKind::Deny,
    };
    send_remember(data_dir, pid, kind, rule, held)
}

/// Load a proactive **mute** (`dontaudit`) `rule` into one session's live overlay — the
/// `sbx net mute <rule> --session` path. A denied request matching it has its log line suppressed
/// for this session; the verdict and the `sbx net stats` count are untouched. Same wire shape as
/// [`inject_rule`], with the `MUTE` verb.
pub(crate) fn inject_mute(data_dir: &Path, pid: u32, rule: &str) -> io::Result<InjectOutcome> {
    send_remember(data_dir, pid, ManualKind::Mute, rule, Held::Session)
}

/// Have one session let go of the `kind` rule `rule` (`FORGET ALLOW|DENY|MUTE <rule>`), the
/// `sbx net unallow|undeny|unmute <rule> --session` path. Errors as [`inject_rule`] does.
pub(crate) fn retract_rule(
    data_dir: &Path,
    pid: u32,
    kind: ManualKind,
    rule: &str,
) -> io::Result<LetGo> {
    let reply = send_rule(data_dir, pid, FORGET, kind, rule)?;
    Ok(LetGo::read(&reply, Some(super::UNCONFIRMED)))
}

/// Send one `REMEMBER <verb> <rule>` to a session's control socket and read its one-line reply.
/// Shared by [`inject_rule`] (ALLOW/DENY) and [`inject_mute`] (MUTE) so the reply parsing cannot
/// drift.
fn send_remember(
    data_dir: &Path,
    pid: u32,
    kind: ManualKind,
    rule: &str,
    held: Held,
) -> io::Result<InjectOutcome> {
    let reply = send_rule(data_dir, pid, &given::remember(held), kind, rule)?;
    Ok(match reply.as_str() {
        "ok" => InjectOutcome::Loaded,
        KEPT => InjectOutcome::Kept,
        reply if reply == super::UNCONFIRMED => InjectOutcome::Unconfirmed,
        _ => InjectOutcome::Refused,
    })
}

/// Send a session `verb`, a command about one of its rules up to the list the rule is in, for the
/// `kind` rule `rule`, and read its one-line reply ([`crate::sandbox::reply::one_line`]).
///
/// A rule carrying a control character is refused before anything is sent: the server reads one
/// line, so a newline would end the command early and take the part of the rule before it for a rule
/// of its own. The rule grammar every caller admits rules through refuses them already; this keeps
/// the wire from depending on that.
fn send_rule(
    data_dir: &Path,
    pid: u32,
    verb: &str,
    kind: ManualKind,
    rule: &str,
) -> io::Result<String> {
    if rule.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a rule must not contain control characters",
        ));
    }
    let stream = connect(&control_socket(data_dir, pid), Duration::from_secs(10))?;
    (&stream).write_all(format!("{verb}{} {rule}\n", kind.verb()).as_bytes())?;
    (&stream).flush()?;
    crate::sandbox::reply::one_line(&stream, REPLY_MAX)
}

/// Query a session's live manual rules (`RULES`) — the runtime rules added by `--session` answers.
/// A connect error (the session is gone) propagates so the caller can skip it.
pub(crate) fn query_manual(data_dir: &Path, pid: u32) -> io::Result<Vec<ManualRuleRow>> {
    query_manual_within(data_dir, pid, Duration::from_secs(10))
}

/// [`query_manual`] with the session given `timeout` to answer, for a caller that must not wait as
/// long on a slow one.
pub(crate) fn query_manual_within(
    data_dir: &Path,
    pid: u32,
    timeout: Duration,
) -> io::Result<Vec<ManualRuleRow>> {
    let stream = connect(&control_socket(data_dir, pid), timeout)?;
    (&stream).write_all(b"RULES\n")?;
    (&stream).flush()?;
    let mut rules = Vec::new();
    let mut left = None;
    for line in crate::sandbox::reply::answer(BufReader::new(&stream)) {
        let line = line?;
        // An `err` ends the answer before any rule: read as a whole one, it would list a session
        // that refused as one holding no rule.
        if line.starts_with("err ") {
            return Err(crate::sandbox::reply::refused(&line));
        }
        if let Some(secs) = line.strip_prefix(LEFT) {
            left = secs.parse().ok();
            continue;
        }
        // The rule text is everything after the kind prefix — taken as the whole remainder, so a
        // rule carrying whitespace (a `re:` regex loaded with `--session`) round-trips intact.
        let kinds = [
            (ManualKind::Allow, "manual allow "),
            (ManualKind::Deny, "manual deny "),
            (ManualKind::Mute, "manual mute "),
        ];
        let row = kinds
            .into_iter()
            .find_map(|(kind, head)| Some((kind, line.strip_prefix(head)?)));
        if let Some((kind, rule)) = row {
            rules.push(ManualRuleRow {
                kind,
                rule: rule.to_string(),
                left: left.take(),
            });
        }
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session that stopped accepting, its queue full, is reported as one that did not answer,
    /// and the sweep goes on to the sessions after it.
    #[test]
    fn a_session_that_stopped_accepting_does_not_hold_a_sweep() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir_all(control_dir(data.path())).unwrap();
        let _full =
            [1, 2].map(|pid| crate::testutil::stopped_accepting(&control_socket(data.path(), pid)));
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = data.path().to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(list_all_within(&dir, Duration::from_millis(200)).unread);
        });
        let unread = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the sweep is still held by a listener that never accepts");
        let pids: Vec<u32> = unread.iter().map(|(pid, _)| *pid).collect();
        assert_eq!(pids, [1, 2], "{unread:?}");
    }

    #[test]
    fn parse_answer_reply_reads_count_and_tolerates_its_absence() {
        match parse_answer_reply("ok host=api.test count=9") {
            AnswerOutcome::Answered { host, count, held } => {
                assert_eq!(host, "api.test");
                assert_eq!(held, None);
                assert_eq!(count, 9);
            }
            AnswerOutcome::NotFound | AnswerOutcome::Unconfirmed => {
                panic!("a well-formed ok must answer")
            }
        }
        // An older server omits `count` → defaults to 1 (new-client ↔ older-server version skew).
        match parse_answer_reply("ok host=api.test") {
            AnswerOutcome::Answered { host, count, held } => {
                assert_eq!(host, "api.test");
                assert_eq!(held, None);
                assert_eq!(count, 1);
            }
            AnswerOutcome::NotFound | AnswerOutcome::Unconfirmed => {
                panic!("a countless ok must still answer")
            }
        }
        assert!(matches!(
            parse_answer_reply("err not-found"),
            AnswerOutcome::NotFound
        ));
    }

    #[test]
    fn capture_lines_round_trip_through_the_wire_including_binary_and_padding() {
        let mut cap = Capture::new(9);
        cap.req_head = CaptureBytes {
            bytes: b"POST /v1?a=b HTTP/1.1\r\nhost: api.test\r\n".to_vec(),
            truncated: false,
        };
        cap.injected = CaptureBytes {
            bytes: b"authorization".to_vec(),
            truncated: false,
        };
        // A body of every byte value: the encoding must survive NULs, newlines, and `=` alike.
        cap.res_body = CaptureBytes {
            bytes: (0..=255u8).collect(),
            truncated: true,
        };
        let wire = super::super::format_capture_lines(&cap);

        let mut back = Capture::new(9);
        let mut lines = 0;
        for line in wire.lines() {
            let (seq, part, bytes) =
                parse_capture_line(line).expect("every emitted line must parse back");
            assert_eq!(seq, 9);
            *back.part_mut(part) = bytes;
            lines += 1;
        }
        assert_eq!(lines, 3, "one line per non-empty part");
        assert_eq!(back, cap, "the whole capture round-trips byte for byte");
    }

    #[test]
    fn a_malformed_capture_line_is_dropped_rather_than_rendered_as_garbage() {
        assert!(parse_capture_line("cap seq=1 part=req-head trunc=0 b64=!!!!").is_none());
        assert!(parse_capture_line("cap part=req-head trunc=0 b64=aGk=").is_none());
        assert!(parse_capture_line("cap seq=1 part=nope trunc=0 b64=aGk=").is_none());
        assert!(parse_capture_line("event seq=1 host=a.test").is_none());
    }

    #[test]
    fn format_and_parse_flow_line_round_trip() {
        let f = FlowSnapshot {
            host: "example.test".into(),
            port: 443,
            proto: Proto::Tcp,
            start_epoch_ms: 1_700_000_000_000,
            up: 4096,
            down: 8192,
        };
        let line = format_flow_line(&f);
        let back = parse_flow_line(line.trim()).expect("a well-formed flow line parses");
        assert_eq!(back, f);
    }

    /// A drained request is read with its host first, each other field where its session gives it. A
    /// session launched by an older sbx gives none, and a newer one may give fields unknown here.
    #[test]
    fn parse_answered_line_takes_a_line_that_says_the_host_alone() {
        let request = |port, method: Option<&str>| {
            Some(DrainedRequest {
                host: "a.test".into(),
                port,
                method: method.map(str::to_string),
            })
        };
        for (line, read) in [
            ("answered host=a.test", request(None, None)),
            (
                "answered host=a.test port=8443 method=POST",
                request(Some(8443), Some("POST")),
            ),
            (
                "answered host=a.test port=8443 method=GET path=/x later",
                request(Some(8443), Some("GET")),
            ),
            ("answered host=a.test port=no", request(None, None)),
            ("answered host=", None),
            ("answered", None),
            ("ok host=a.test count=1", None),
        ] {
            assert_eq!(parse_answered_line(line), read, "{line}");
        }
    }

    #[test]
    fn parse_pending_line_round_trips_a_query_path() {
        let (row, incarnation) = parse_pending_line(
            "pending seq=3 inc=9657137 port=443 waiting=12 host=api.example.com method=POST \
             path=/v1?a=b&c=d",
        )
        .unwrap();
        assert_eq!(incarnation, Some(9_657_137));
        assert_eq!(row.seq, 3);
        assert_eq!(row.port, 443);
        assert_eq!(row.waiting_secs, 12);
        assert_eq!(row.host, "api.example.com");
        assert_eq!(row.method.as_deref(), Some("POST"));
        // the query string's `=` is preserved (path is the last field, split on the first `=`)
        assert_eq!(row.path, "/v1?a=b&c=d");
    }

    /// A row that states no verb is still a request someone has to answer.
    #[test]
    fn parse_pending_line_keeps_a_row_that_names_no_method() {
        let (row, _) =
            parse_pending_line("pending seq=3 port=443 waiting=12 host=api.example.com path=/v1")
                .expect("the row is listed");
        assert_eq!(row.method, None);
        assert_eq!(row.path, "/v1");
    }

    #[test]
    fn pid_from_socket_parses_the_filename() {
        assert_eq!(pid_from_socket("control-4321.sock"), Some(4321));
        assert_eq!(pid_from_socket("proxy-4321.sock"), None);
        assert_eq!(pid_from_socket("control-.sock"), None);
        // Only the spelling `control_socket` writes: another one of the same number is not that
        // session's socket, and would list it twice.
        for other in ["control-+4321.sock", "control-04321.sock", "control-0.sock"] {
            assert_eq!(pid_from_socket(other), None, "{other}");
        }
    }

    /// Only sockets are sessions: a file that merely carries the name is passed over, and so is a
    /// link to the socket of one.
    #[test]
    fn only_a_socket_is_listed_as_a_session() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir(control_dir(data.path())).unwrap();
        std::fs::write(control_socket(data.path(), 7), b"").unwrap();
        let session = control_socket(data.path(), 9);
        let _listener = UnixListener::bind(&session).unwrap();
        std::os::unix::fs::symlink(&session, control_socket(data.path(), 8)).unwrap();
        assert_eq!(session_pids(data.path()), vec![9]);
    }

    /// A verdict whose answer ends before it is complete is an error that says the session did not
    /// answer in full, never an answer: a drain cut before its `ok` may have answered more than
    /// arrived, and an answer by id that ends before its line would read as a request the session
    /// does not have. A drain cut inside a character is that cut too. So is the answer to a rule that
    /// was given, which would read as refused when the session may hold it.
    #[test]
    fn a_verdict_answer_cut_short_is_an_error_and_not_an_answer() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir(control_dir(data.path())).unwrap();
        // One connection to `pid`, answered with `reply` once its command is read, then closed.
        let serve = |pid: u32, reply: &'static [u8]| {
            let listener = UnixListener::bind(control_socket(data.path(), pid)).unwrap();
            crate::testutil::answers_one(listener, reply)
        };
        let mut taken_as_answers = Vec::new();
        for (pid, reply) in [
            (11, &b"answered host=a.test\n"[..]),
            (12, &b"answered host=a.test\nanswered host=b.t\xc3"[..]),
        ] {
            let server = serve(pid, reply);
            let reply = String::from_utf8_lossy(reply);
            let drained = drain_session(data.path(), pid, Verdict::Allow, false);
            server.join().unwrap();
            match drained {
                Err(e) if crate::sandbox::reply::unanswered(&e) => {}
                Err(e) => taken_as_answers.push(format!("drain {reply:?}: {e} ({:?})", e.kind())),
                Ok(DrainOutcome::Drained(hosts)) => {
                    taken_as_answers.push(format!("drain {reply:?}: drained {hosts:?}"))
                }
                Ok(_) => taken_as_answers.push(format!("drain {reply:?}: another outcome")),
            }
        }
        for (pid, reply) in [
            (13, &b""[..]),
            (16, b"ok host=a.te"),
            (17, b"ok host=a.test count=1"),
        ] {
            let server = serve(pid, reply);
            let answered = answer_request(data.path(), pid, 1, None, Verdict::Allow, None);
            server.join().unwrap();
            let reply = String::from_utf8_lossy(reply);
            match answered {
                Err(e) if crate::sandbox::reply::unanswered(&e) => {}
                Err(e) => taken_as_answers.push(format!("by id {reply:?}: {e} ({:?})", e.kind())),
                Ok(AnswerOutcome::NotFound) => {
                    taken_as_answers.push(format!("by id {reply:?}: not found"))
                }
                Ok(_) => taken_as_answers.push(format!("by id {reply:?}: another outcome")),
            }
        }
        // What became of a rule: neither in force nor refused.
        for (pid, reply) in [(14, &b""[..]), (15, b"err unconf")] {
            let server = serve(pid, reply);
            let loaded = inject_rule(data.path(), pid, Verdict::Deny, "a.test", Held::Session);
            server.join().unwrap();
            let reply = String::from_utf8_lossy(reply);
            match loaded {
                Err(e) if crate::sandbox::reply::unanswered(&e) => {}
                Err(e) => taken_as_answers.push(format!("rule {reply:?}: {e} ({:?})", e.kind())),
                Ok(outcome) => taken_as_answers.push(format!("rule {reply:?}: {outcome:?}")),
            }
        }
        assert!(
            taken_as_answers.is_empty(),
            "an answer cut short must be the error that says so:\n{}",
            taken_as_answers.join("\n")
        );
    }

    /// A drain's answer is read up to the longest a session writes and no further: one line past a
    /// full queue's is an answer cut short, though an `ok` closes it.
    #[test]
    fn a_drain_answered_past_the_longest_a_session_writes_is_cut_short() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir(control_dir(data.path())).unwrap();
        let listener = UnixListener::bind(control_socket(data.path(), 14)).unwrap();
        let server = std::thread::spawn(move || {
            let stream = crate::testutil::accept_within(&listener, "the drain never came");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let longest = "\u{1d11e}".repeat(crate::sandbox::SANITIZED_CHARS);
            let line = format!("answered host={longest} port=65535 method={longest}\n");
            let reply = line.repeat(ASK_PENDING_CAP + 1) + "ok\n";
            // The reader hangs up before the end, so the write is cut under it.
            let _ = (&stream).write_all(reply.as_bytes());
        });
        let drained = drain_session(data.path(), 14, Verdict::Allow, false);
        server.join().unwrap();
        match drained {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}"),
            Ok(DrainOutcome::Drained(requests)) => {
                panic!("{} requests taken as whole", requests.len())
            }
            Ok(_) => panic!("another outcome"),
        }
    }

    /// A `LOG` answered with an `err` line is an error, never an empty log whose `head` of 0 would
    /// move a follow's cursor back; and a sweep reports it rather than passing over the session.
    #[test]
    fn a_log_answered_with_an_error_is_reported_and_not_read_as_empty() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir(control_dir(data.path())).unwrap();
        let listener = UnixListener::bind(control_socket(data.path(), 5)).unwrap();
        let server = crate::testutil::answers_one(listener, b"err bad-request\n");
        let swept = log_all(data.path(), false, false, None);
        server.join().unwrap();
        assert!(swept.read.is_empty());
        let [(pid, e)] = swept.unread.as_slice() else {
            panic!("the session is reported: {:?}", swept.unread);
        };
        assert_eq!(*pid, 5);
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }

    /// A session that answers `RULES` with an error is reported, not listed as holding no rule.
    #[test]
    fn live_rules_answered_with_an_error_are_reported_and_not_read_as_none() {
        let data = crate::testutil::TmpDir::new();
        std::fs::create_dir(control_dir(data.path())).unwrap();
        let listener = UnixListener::bind(control_socket(data.path(), 6)).unwrap();
        let server = crate::testutil::answers_one(listener, b"err unknown command\n");
        let Err(e) = query_manual(data.path(), 6) else {
            panic!("an error answer must not read as a list");
        };
        server.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }

    /// How a session holds what it was asked to remember is read from its answer: a session that
    /// does not know a time answers the request alone and says nothing of one.
    #[test]
    fn an_answer_says_how_its_session_holds_the_destination() {
        let hour = crate::sandbox::given::tests::HOUR;
        for (asked, reply, want) in [
            (None, "ok host=a.test count=1", None),
            (
                Some(Held::Session),
                "ok host=a.test count=1",
                Some(Held::Session),
            ),
            (Some(hour), "ok host=a.test count=1 for=3600", Some(hour)),
            (
                Some(hour),
                "ok host=a.test count=1 session",
                Some(Held::Session),
            ),
            (Some(hour), "ok host=a.test count=1", None),
        ] {
            let data = crate::testutil::TmpDir::new();
            std::fs::create_dir_all(control_dir(data.path())).unwrap();
            let socket = control_socket(data.path(), 7);
            let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
            let session = crate::testutil::answers_one(listener, format!("{reply}\n"));
            let outcome = answer_request(data.path(), 7, 3, None, Verdict::Allow, asked).unwrap();
            let AnswerOutcome::Answered { held, .. } = outcome else {
                panic!("answered: {reply}");
            };
            assert_eq!(held, want, "{asked:?} answered {reply:?}");
            let sent = session.join().unwrap();
            let tail = match asked {
                None => "",
                Some(Held::Session) => " session",
                Some(Held::For(_)) => " for=3600",
            };
            assert_eq!(sent, format!("ALLOW 3{tail}\n"));
        }
    }

    /// A rule is refused before it reaches the wire when it carries a control character, so a
    /// newline cannot end the command and load what precedes it as a rule.
    #[test]
    fn a_rule_with_a_control_character_never_reaches_the_socket() {
        let data = crate::testutil::TmpDir::new();
        // No socket at all: a rule that got as far as connecting would fail with `NotFound`.
        let rule = "a.test\nREMEMBER ALLOW *";
        let Err(err) = inject_rule(data.path(), 1, Verdict::Allow, rule, Held::Session) else {
            panic!("a rule carrying a newline is refused");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    /// A control socket served from another PID namespace — a cage that put one, or a symlink to
    /// one, where a session's belongs — is refused before anything is written to it.
    #[test]
    fn a_control_socket_served_from_another_pid_namespace_is_refused() {
        let data = crate::testutil::TmpDir::new();
        let socket = data.path().join("control-1.sock");
        let _server = match crate::testutil::served_from_another_pid_namespace(&socket) {
            Ok(server) => server,
            Err(why) => {
                skip_incapable!("skipping the foreign-namespace server test: {why}");
                return;
            }
        };
        let Err(err) = connect(&socket, Duration::from_secs(2)) else {
            panic!("a server outside this PID namespace is refused");
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(
            err.to_string().contains("outside this PID namespace"),
            "{err}"
        );

        // The same check admits a server in this namespace.
        let own = data.path().join("control-2.sock");
        let _listener = UnixListener::bind(&own).unwrap();
        assert!(connect(&own, Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn event_line_round_trips_through_the_wire() {
        // A full L7 event whose path carries a query string's `=` (the field that must stay last).
        let ev = LogEvent {
            caller: None,
            seq: 7,
            at_epoch_ms: 1_700_000_000_123,
            host: "api.test".into(),
            port: 8443,
            method: Some("POST".into()),
            path: Some("/v1/x?a=1&b=2".into()),
            verdict: LogVerdict::Allow,
            proto: Proto::Https,
            // Non-default version + RPC framing so the `ver=`/`l7=` tokens are exercised end to end.
            http_ver: HttpVer::H2,
            rpc: RpcKind::Grpc,
            reason: "allowed".into(),
            plane: Plane::Unknown,
            muted: false,
            // A captured upstream status round-trips on the wire alongside the query path.
            status: Some(200),
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        };
        let line = format_event_line(&ev);
        let parsed = parse_event_line(line.trim()).expect("a well-formed line parses");
        assert_eq!(
            parsed, ev,
            "the event round-trips including the status and query path"
        );

        // An early-CONNECT / L4 event has no method/path — those tokens are omitted and parse None.
        let bare = LogEvent {
            caller: None,
            seq: 8,
            at_epoch_ms: 1_700_000_000_456,
            host: "raw.test".into(),
            port: 22,
            method: None,
            path: None,
            verdict: LogVerdict::Allow,
            proto: Proto::Https,
            // A raw/early event carries no HTTP version or RPC framing — both stay default and their
            // tokens are omitted from the line.
            http_ver: HttpVer::Unknown,
            rpc: RpcKind::None,
            reason: "allowed".into(),
            plane: Plane::Unknown,
            muted: false,
            status: None,
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        };
        let parsed = parse_event_line(format_event_line(&bare).trim()).unwrap();
        assert_eq!(
            parsed, bare,
            "a status-less L4 event omits the token and parses None"
        );

        // Every verdict token round-trips — in particular `error` (allowed-but-failed), the one the
        // proxy tests only ever assert in memory, so a typo in its wire token would otherwise surface
        // only when the CLI reads a live event over the socket.
        for verdict in [
            LogVerdict::Allow,
            LogVerdict::Deny,
            LogVerdict::Blocked,
            LogVerdict::Error,
        ] {
            let ev = LogEvent {
                caller: None,
                seq: 9,
                at_epoch_ms: 1_700_000_000_789,
                host: "h.test".into(),
                port: 443,
                method: Some("GET".into()),
                path: Some("/p".into()),
                verdict,
                reason: "dns-failure".into(),
                proto: Proto::Https,
                // HTTP/1.1 here exercises the `ver=h1` token alongside every verdict.
                http_ver: HttpVer::H1,
                rpc: RpcKind::None,
                plane: Plane::Agent,
                // A muted deny exercises the `muted=1` token on the wire (mute only ever applies to
                // a deny), so its round-trip is covered here alongside every verdict token.
                muted: verdict == LogVerdict::Deny,
                status: None,
                amend_seq: None,
                noted_seq: None,
                awaiting_capture: false,
                secrets_seen: Vec::new(),
                credential_not_renewed: false,
            };
            let parsed = parse_event_line(format_event_line(&ev).trim()).unwrap();
            assert_eq!(
                parsed.verdict, verdict,
                "verdict {verdict:?} must round-trip"
            );
            assert_eq!(parsed, ev);
            // Whose refusal it was decides whether a rule may be proposed from it.
            for plane in Plane::NAMED {
                let ev = LogEvent {
                    plane,
                    ..ev.clone()
                };
                let parsed = parse_event_line(format_event_line(&ev).trim()).unwrap();
                assert_eq!(parsed.plane, plane);
            }
        }
    }

    #[test]
    fn a_line_without_ver_l7_or_plane_parses_to_none_of_them() {
        // Backward compatibility: a persisted line without these tokens must still parse,
        // defaulting them rather than failing the whole line.
        let old = "event seq=1 at=1700000000000 port=443 verdict=allow proto=https \
               reason=allowed host=h.test path=/p";
        let parsed = parse_event_line(old).expect("an older line still parses");
        assert_eq!(parsed.http_ver, HttpVer::Unknown);
        assert_eq!(parsed.rpc, RpcKind::None);
        assert_eq!(parsed.proto, Proto::Https);
        assert_eq!(parsed.plane, Plane::Unknown);
    }

    /// The program named for an event round-trips over the control wire, a path with a space in it
    /// included, since it is written last and read as the rest of the line.
    #[test]
    fn a_caller_line_round_trips_with_a_spaced_path() {
        let line = format_caller_line(12, "/opt/my tools/bin/gh");
        assert_eq!(
            parse_caller_line(line.trim_end()),
            Some((12, "/opt/my tools/bin/gh".to_string()))
        );
        assert_eq!(parse_caller_line("by seq=x exe=/bin/gh"), None);
        assert_eq!(parse_caller_line("seen seq=1 way=out name=t"), None);
    }

    /// A sighting round-trips over the control wire, INCLUDING a credential name carrying a space.
    /// The name comes from a configuration key, so unlike a host or a request target it is not
    /// whitespace-free — which is why it is written last and read as the rest of the line. A
    /// whitespace-token parser would truncate it and name the wrong credential.
    #[test]
    fn a_sighting_round_trips_with_a_spaced_credential_name() {
        let mut ev = LogEvent {
            caller: None,
            seq: 9,
            at_epoch_ms: 1_000_000,
            host: "chat.example.com".into(),
            port: 443,
            method: Some("GET".into()),
            path: Some("/socket".into()),
            verdict: LogVerdict::Allow,
            reason: "allowed".into(),
            proto: Proto::Https,
            http_ver: HttpVer::Unknown,
            rpc: RpcKind::None,
            plane: Plane::Unknown,
            muted: false,
            status: Some(101),
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        };
        ev.secrets_seen.push(SecretSighting {
            name: "my api token".into(),
            way: SecretWay::Back,
        });
        ev.secrets_seen.push(SecretSighting {
            name: "other".into(),
            way: SecretWay::Out,
        });
        let wire = format_sighting_lines(&ev);
        let parsed: Vec<(u64, SecretSighting)> =
            wire.lines().filter_map(parse_sighting_line).collect();
        assert_eq!(parsed.len(), 2, "both sightings cross the wire: {wire:?}");
        assert_eq!(parsed[0].0, 9, "each line names the event it belongs to");
        assert_eq!(parsed[0].1.name, "my api token", "the space survives");
        assert_eq!(parsed[0].1.way, SecretWay::Back);
        assert_eq!(parsed[1].1.name, "other");
        assert_eq!(parsed[1].1.way, SecretWay::Out);
    }

    /// An event with no sighting writes no line at all, so the ordinary case costs the wire nothing
    /// and an older reader sees exactly what it saw before.
    #[test]
    fn an_event_with_no_sighting_writes_no_line() {
        let ev = LogEvent {
            caller: None,
            seq: 1,
            at_epoch_ms: 0,
            host: "api.example.com".into(),
            port: 443,
            method: None,
            path: None,
            verdict: LogVerdict::Allow,
            reason: "allowed".into(),
            proto: Proto::Https,
            http_ver: HttpVer::Unknown,
            rpc: RpcKind::None,
            plane: Plane::Unknown,
            muted: false,
            status: None,
            amend_seq: None,
            noted_seq: None,
            awaiting_capture: false,
            secrets_seen: Vec::new(),
            credential_not_renewed: false,
        };
        assert!(format_sighting_lines(&ev).is_empty());
    }
}

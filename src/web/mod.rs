//! The web console (`sbx web`): the configuration, what it allows, the sessions, started and followed,
//! what they wait for a person to decide, the plugins, and what sbx keeps on disk, from a browser on
//! this machine.
//!
//! It is served by the command a person runs, for as long as it runs, on a loopback port, to that
//! person alone ([`auth`]). Its page is built in, and loads nothing from anywhere else.

mod address;
mod always;
mod api;
mod auth;
mod carry;
mod checks;
mod clean;
mod counts;
mod finished;
mod http;
mod journal;
mod live;
mod output;
#[cfg(test)]
mod page_tests;
mod plugins;
mod reconcile;
mod refused;
mod reports;
mod roll;
mod rules;
mod runs;
mod shields;
mod start;
mod storage;
mod tasks;
mod terminal;
mod told;
mod traffic;
mod trial;
mod volume;
mod waiting;
mod written;

/// A session in a data directory of its own, for the tests of what reads one.
#[cfg(test)]
pub(crate) use live::tests::Machine;

use std::io::{BufRead as _, IsTerminal as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use auth::{Client, Gate};
use http::Response;
use waiting::Waiting;

use crate::diag;
use crate::sandbox::ServedRequest;

/// How many calls of a session are answered at once. A browser makes a handful; what is past them
/// is told to come back.
const CALLS_MAX: usize = 32;

/// The stack of a thread that answers: it resolves a whole configuration, as the main thread does.
const ANSWER_STACK: usize = 8 * 1024 * 1024;

/// The call that exchanges a link's ticket for a session, made by a page that has none yet.
const SIGN_IN: &str = "session";

/// The call that has the console prove which one it is, made without the token: a page asks it where
/// another program may have taken the console's place.
const PROOF: &str = "proof";

/// The most bytes the body of either holds, which anybody may send: a ticket or a nonce, and its
/// name.
const SIGN_IN_MAX: u64 = 1024;

/// The files the page is made of, by the path each is asked for at.
const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "/",
        "text/html; charset=utf-8",
        include_bytes!("assets/index.html"),
    ),
    (
        "/app.css",
        "text/css; charset=utf-8",
        include_bytes!("assets/app.css"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("assets/app.js"),
    ),
    (
        "/catalogue.json",
        "application/json; charset=utf-8",
        include_bytes!("assets/catalogue.json"),
    ),
    (
        "/mark.svg",
        "image/svg+xml",
        include_bytes!("assets/mark.svg"),
    ),
    (
        "/fonts/instrument-sans.woff2",
        "font/woff2",
        include_bytes!("assets/fonts/instrument-sans.woff2"),
    ),
    (
        "/fonts/jetbrains-mono.woff2",
        "font/woff2",
        include_bytes!("assets/fonts/jetbrains-mono.woff2"),
    ),
];

/// What one run of the console answers from.
struct Console {
    gate: Gate,
    /// The directory the command was run from: the project the page opens on.
    project: PathBuf,
    state: api::State,
    /// Whether Enter gives another link, which takes a terminal to press it in.
    asked_again: bool,
    /// The connections that no session has been shown on.
    waiting: Waiting,
    /// How many calls of a session are being answered.
    answering: AtomicUsize,
    /// Whether a connection of another user was already reported.
    stranger_told: AtomicBool,
}

impl Console {
    fn new(gate: Gate, project: PathBuf, state: api::State, asked_again: bool) -> Self {
        Console {
            gate,
            project,
            state,
            asked_again,
            waiting: Waiting::default(),
            answering: AtomicUsize::new(0),
            stranger_told: AtomicBool::new(false),
        }
    }

    /// What a person does for another link.
    fn another_link(&self) -> &'static str {
        if self.asked_again {
            "press Enter in the terminal running `sbx web` for a new link"
        } else {
            "run `sbx web` again for a new link"
        }
    }
}

/// Serve the console on `port`, or on a free one for `0`, until the command is interrupted. The
/// page opens on `project`, in a browser when `open` asks for one.
pub(crate) fn serve(port: u16, open: bool, project: PathBuf) -> ExitCode {
    let (listener, at) = match address::listen(port) {
        Ok(listening) => listening,
        Err((at, e)) => {
            diag::error(&format!("sbx: web: cannot listen on {at}: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let data = crate::store::Layout::from_env().map(|layout| layout.data_dir().to_path_buf());
    let state = api::State::new(data.clone()).keeping(volume::Kept::here());
    let asked_again = std::io::stdin().is_terminal();
    let console = Arc::new(Console::new(Gate::new(at), project, state, asked_again));
    let Some(link) = link(&console.gate) else {
        diag::error("sbx: web: the system has no randomness to make a link from");
        return ExitCode::FAILURE;
    };
    outln!("{link}");
    diag::hint(
        "The link opens one session, and is good for two minutes. Ctrl-C stops the console.",
    );
    if asked_again {
        diag::hint("Press Enter for another link.");
        let console = Arc::clone(&console);
        std::thread::spawn(move || links_on_demand(&console.gate));
    }
    if open {
        open_in_browser(&link, None);
    }
    if let Some(data) = data.filter(|_| has_desktop())
        && let Err(e) = answer_clicks(&console, &data, open_in_browser)
    {
        diag::warn(&format!(
            "web: a click on a notification will not open this console: {e}"
        ));
    }
    take_each(&console, listener.incoming());
    ExitCode::SUCCESS
}

/// A link that opens one session. The ticket stands in the fragment, which a browser sends to
/// nobody.
fn link(gate: &Gate) -> Option<String> {
    let ticket = gate.ticket()?;
    Some(format!("{}/#ticket={ticket}", gate.origin()))
}

/// Open the page of what waits with `open` each time the notification of a question is clicked on the
/// desktop, which the sessions of `data` tell this console of. `open` is given the link, and the
/// token that lets the browser come to the front.
fn answer_clicks(
    console: &Arc<Console>,
    data: &Path,
    open: impl Fn(&str, Option<&str>) + Send + Sync + 'static,
) -> std::io::Result<()> {
    let beside = console.state.kept().beside();
    let console = Arc::clone(console);
    crate::sandbox::console_control::serve(data, beside, move |token| {
        if let Some(link) = link(&console.gate) {
            open(&format!("{link}&page=requests"), token);
        }
    })
}

/// Whether this was started on a desktop of this machine, where a notification is clicked. One
/// started over ssh has its page read on another machine.
fn has_desktop() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    (set("WAYLAND_DISPLAY") || set("DISPLAY")) && !crate::storage::in_remote_session()
}

/// Print a link each time the person at the terminal presses Enter, for as long as there is one.
///
/// A job in the background of a terminal that reads it is stopped whole by `SIGTTIN`. Blocked in
/// this thread, which alone reads, the signal has the read fail instead: the console goes on
/// answering, and the terminal is read again once the job is in the foreground. So is it once
/// Ctrl-D was typed, which ends a read and not the terminal.
fn links_on_demand(gate: &Gate) {
    // SAFETY: plain operations on a local signal set, and the mask changed is this thread's alone.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTTIN);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    let mut typed = std::io::stdin().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let ended = match typed.read_until(b'\n', &mut line) {
            Ok(read) => read == 0,
            Err(e) if e.raw_os_error() == Some(libc::EIO) => true,
            Err(_) => return,
        };
        if ended {
            if !has_terminal() {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let Some(link) = link(gate) else { return };
        outln!("{link}");
    }
}

/// Whether the terminal this was started in is still there. One that was closed fails a read as one
/// that another job holds does.
fn has_terminal() -> bool {
    // SAFETY: `tcgetpgrp` reads the state of a descriptor and writes nothing.
    unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) != -1 }
}

/// Hand `link` to the browser of the desktop. A machine with none has the link on the terminal.
/// `token` is the one the desktop gave for the click that asked for it, without which the browser
/// may open the page behind the other windows.
fn open_in_browser(link: &str, token: Option<&str>) {
    let Some(opener) = crate::store::find_trusted_on_path("xdg-open") else {
        return;
    };
    let mut command = Command::new(opener);
    command
        .arg(link)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(token) = token {
        // The names Wayland and X11 programs each look for it under.
        command.env("XDG_ACTIVATION_TOKEN", token);
        command.env("DESKTOP_STARTUP_ID", token);
    }
    // The browser it starts may be its child, and outlives the console.
    crate::sandbox::away_from_the_terminal(&mut command);
    if let Ok(mut child) = command.spawn() {
        std::thread::spawn(move || child.wait());
    }
}

/// The `sbx` at `exe`, to be run in `project`.
///
/// It is given the `PATH` this console was started with. The console took out of its own what lies in
/// the project it was started in ([`crate::pathfind::narrow_path`]), which says nothing of `project`:
/// for a console started in the home directory that is `~/.nix-profile/bin`, and a command run for
/// another project would find no `nix`. That command takes out what lies in its own.
fn sbx_in(exe: &Path, project: &Path) -> Command {
    let mut command = Command::new(exe);
    command.current_dir(project);
    if let Some(path) = crate::pathfind::given_path() {
        command.env("PATH", path);
    }
    command
}

/// [`take`] each of `streams`, the connections made to `console`. One that could not be taken is
/// told, and the next one waited for.
fn take_each(console: &Arc<Console>, streams: impl Iterator<Item = std::io::Result<TcpStream>>) {
    for stream in streams {
        match stream {
            Ok(stream) => take(console, stream),
            Err(e) => crate::sandbox::conncap::accept_backoff("web", &e),
        }
    }
}

/// Answer `stream` on a thread of its own. It waits among the others until it shows a session.
fn take(console: &Arc<Console>, stream: TcpStream) {
    let stream = Arc::new(stream);
    let turn = console.waiting.enter(&stream);
    let own = Arc::clone(console);
    let answering = std::thread::Builder::new()
        .stack_size(ANSWER_STACK)
        .spawn(move || {
            let mut turn = Some(own.waiting.held(turn));
            answer(&own, &stream, &mut turn);
        });
    if answering.is_err() {
        console.waiting.leave(turn);
    }
}

/// One of the [`CALLS_MAX`] places, given back when its call is answered, however that ends.
struct Place<'a>(&'a AtomicUsize);

impl<'a> Place<'a> {
    /// One of the places `answering` counts the taken ones of, or `None` when all are.
    fn take(answering: &'a AtomicUsize) -> Option<Self> {
        let place = Place(answering);
        (answering.fetch_add(1, Ordering::SeqCst) < CALLS_MAX).then_some(place)
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What a request asks for, told from its head alone.
enum Asked {
    /// One of the files of the page.
    Page(Response),
    /// A session, for the ticket in its body.
    Session,
    /// A proof, for the nonce in its body.
    Proof,
    /// The call of this name, which a session makes.
    Call(String),
}

/// Answer the one request `stream` carries. It gives its `turn` among those that wait back once it
/// is known to be made by a session, and holds it to the end otherwise.
fn answer(console: &Console, stream: &TcpStream, turn: &mut Option<waiting::Turn<'_>>) {
    let client = Gate::client_of(stream);
    if !client.is_served() {
        if client == Client::Stranger && !console.stranger_told.swap(true, Ordering::SeqCst) {
            diag::warn("web: refused a connection that this user did not open");
        }
        let refusal = Response::refusal(403, "this console answers the user who started it");
        return http::refuse(stream, &refusal);
    }
    let arriving = match http::read_head(stream) {
        Ok(Some(arriving)) => arriving,
        Ok(None) => return,
        Err(refusal) => return http::refuse(stream, &refusal),
    };
    let asked = match asked(console, &arriving.head) {
        Ok(asked) => asked,
        Err(refusal) => return http::refuse(stream, &refusal),
    };
    let (most, _place) = match asked {
        Asked::Page(_) => (0, None),
        Asked::Session | Asked::Proof => (SIGN_IN_MAX, None),
        Asked::Call(_) => {
            let Some(place) = Place::take(&console.answering) else {
                let refusal = Response::refusal(503, "the console is busy; try again");
                return http::refuse(stream, &refusal);
            };
            *turn = None;
            (http::BODY_MAX, Some(place))
        }
    };
    match http::read_body(stream, arriving, most) {
        Ok(body) => http::send(stream, &answered(console, asked, &body)),
        Err(refusal) => http::refuse(stream, &refusal),
    }
}

/// What the request of `head` asks for, once it is known to come from this user, or why it is not
/// answered. None of its body is read for it.
fn asked(console: &Console, head: &ServedRequest) -> Result<Asked, Response> {
    if !console.gate.is_addressed(head) {
        return Err(Response::refusal(
            403,
            &format!("this console answers at {} only", console.gate.origin()),
        ));
    }
    let Some(call) = head.target.strip_prefix("/api/") else {
        let Some((_, kind, body)) = ASSETS.iter().find(|(path, ..)| *path == head.target) else {
            return Err(Response::refusal(404, "there is nothing at this address"));
        };
        return match head.method.as_str() {
            "GET" => Ok(Asked::Page(Response::of(200, kind, *body))),
            _ => Err(Response::refusal(405, "a page is read with GET")),
        };
    };
    if head.method != "POST" {
        return Err(Response::refusal(405, "a call is made with POST"));
    }
    let from_here = head
        .header("sec-fetch-site")
        .is_none_or(|site| site == "same-origin");
    if !console.gate.is_own_page(head) || !from_here {
        return Err(Response::refusal(
            403,
            "a call is made from the console's own page",
        ));
    }
    match call {
        SIGN_IN => return Ok(Asked::Session),
        PROOF => return Ok(Asked::Proof),
        _ => {}
    }
    if !console.gate.is_signed_in(head) {
        return Err(Response::refusal(
            401,
            &format!("this session has ended: {}", console.another_link()),
        ));
    }
    Ok(Asked::Call(call.to_string()))
}

/// The answer to what a request asks for, given its body.
fn answered(console: &Console, asked: Asked, body: &[u8]) -> Response {
    match asked {
        Asked::Page(page) => page,
        Asked::Session => open_session(console, body),
        Asked::Proof => prove(console, body),
        Asked::Call(call) => api::call(&call, body, &console.state)
            .unwrap_or_else(|| Response::refusal(404, "there is no such call")),
    }
}

/// Exchange the ticket of a link for a session, and name the project the page opens on.
fn open_session(console: &Console, body: &[u8]) -> Response {
    let token = sent_as("ticket", body).and_then(|ticket| console.gate.exchange(&ticket));
    match token {
        Some(token) => Response::json(
            200,
            &serde_json::json!({
                "token": token,
                "proof": console.gate.proof_key(),
                "project": console.project,
            }),
        ),
        None => Response::refusal(
            401,
            &format!(
                "this link was used already, or is too old: {}",
                console.another_link()
            ),
        ),
    }
}

/// Prove to a page that this is the console it was opened by.
fn prove(console: &Console, body: &[u8]) -> Response {
    match sent_as("nonce", body).and_then(|nonce| console.gate.proves(&nonce)) {
        Some(proof) => Response::json(200, &serde_json::json!({ "proof": proof })),
        None => Response::refusal(422, "a proof is asked for with a nonce of 64 digits"),
    }
}

/// The text `body` gives as `name`.
fn sent_as(name: &str, body: &[u8]) -> Option<String> {
    let sent: serde_json::Value = serde_json::from_slice(body).ok()?;
    Some(sent.get(name)?.as_str()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::ServedRequest;

    fn console(project: PathBuf) -> Console {
        let gate = Gate::new("127.1.2.3:4711".parse().unwrap());
        Console::new(gate, project, api::State::new(None), true)
    }

    /// A request, and its body.
    struct Request {
        head: ServedRequest,
        body: Vec<u8>,
    }

    fn route(console: &Console, request: &Request) -> Response {
        match asked(console, &request.head) {
            Ok(asked) => answered(console, asked, &request.body),
            Err(refusal) => refusal,
        }
    }

    /// A request as the console's own page makes it, `changed` laid over its headers: a header
    /// given no value is left out.
    fn sent(method: &str, target: &str, body: &str, changed: &[(&str, &str)]) -> Request {
        let mut headers = vec![
            ("Host".to_string(), "127.1.2.3:4711".to_string()),
            ("Origin".to_string(), "http://127.1.2.3:4711".to_string()),
            ("Sec-Fetch-Site".to_string(), "same-origin".to_string()),
        ];
        for (name, value) in changed {
            headers.retain(|(held, _)| held != name);
            if !value.is_empty() {
                headers.push((name.to_string(), value.to_string()));
            }
        }
        Request {
            head: ServedRequest {
                method: method.into(),
                target: target.into(),
                headers,
                body_len: body.len() as u64,
            },
            body: body.into(),
        }
    }

    /// Every sbx the console runs is made by [`sbx_in`], which gives it its `PATH`: one started
    /// beside it would inherit the console's, short of what lies in the console's own project.
    #[test]
    fn the_console_starts_sbx_through_one_function() {
        let declared_test_only = crate::testutil::test_only_sources();
        let mut started = Vec::new();
        for file in crate::testutil::crate_sources() {
            let name = file.display().to_string();
            let Some((_, name)) = name.split_once("/src/web/") else {
                continue;
            };
            // The browser the tests of the page drive is a module of theirs.
            if name.starts_with("page_tests/")
                || crate::testutil::is_test_only_source(&file)
                || declared_test_only.contains(&file)
            {
                continue;
            }
            let text = crate::testutil::read_listed(&file).unwrap_or_default();
            let production = crate::testutil::production_half(&text);
            for (at, needle) in production.match_indices("Command::new(") {
                let program = production[at + needle.len()..].split(')').next();
                started.push(format!("{name}: {}", program.unwrap_or_default()));
            }
        }
        started.sort();
        assert_eq!(started, ["mod.rs: exe", "mod.rs: opener"]);
    }

    fn answer_of(response: &Response) -> serde_json::Value {
        serde_json::from_slice(response.body()).expect("an answer is JSON")
    }

    #[test]
    fn a_page_is_served_at_the_consoles_own_address_only() {
        let console = console("/".into());
        for (path, ..) in ASSETS {
            let page = route(&console, &sent("GET", path, "", &[("Origin", "")]));
            assert_eq!(page.status(), 200, "{path}");
            assert!(!page.body().is_empty(), "{path}");
        }
        for host in [
            "localhost:4711",
            "127.0.0.1:4711",
            "127.1.2.3:80",
            "sbx.example",
            "",
        ] {
            let refused = route(&console, &sent("GET", "/", "", &[("Host", host)]));
            assert_eq!(refused.status(), 403, "{host:?}");
        }
        assert_eq!(
            route(&console, &sent("GET", "/nope", "", &[])).status(),
            404
        );
        assert_eq!(route(&console, &sent("POST", "/", "", &[])).status(), 405);
    }

    #[test]
    fn a_call_is_answered_to_a_signed_in_page_of_the_console_only() {
        let tmp = crate::testutil::TmpDir::new();
        let console = console(tmp.path().to_path_buf());
        let ticket = console.gate.ticket().expect("a ticket");
        let sign_in = serde_json::json!({ "ticket": ticket }).to_string();
        let elsewhere = [("Origin", "http://127.1.2.3:3000")];
        let refused = route(
            &console,
            &sent("POST", "/api/session", &sign_in, &elsewhere),
        );
        assert_eq!(
            refused.status(),
            403,
            "another page does not spend the ticket"
        );
        let opened = route(&console, &sent("POST", "/api/session", &sign_in, &[]));
        assert_eq!(opened.status(), 200);
        let token = answer_of(&opened)["token"].as_str().unwrap().to_string();
        let again = route(&console, &sent("POST", "/api/session", &sign_in, &[]));
        assert_eq!(again.status(), 401, "a ticket opens one session");

        let bearer = format!("Bearer {token}");
        let status = |method: &str, call: &str, changed: &[(&str, &str)]| {
            let mut headers = vec![("Authorization", bearer.as_str())];
            headers.extend_from_slice(changed);
            route(&console, &sent(method, call, "{}", &headers)).status()
        };
        // The arguments do not read, which a call that was let through answers with a 400.
        assert_eq!(status("POST", "/api/document", &[]), 400);
        assert_eq!(
            status("POST", "/api/document", &[("Sec-Fetch-Site", "")]),
            400
        );
        assert_eq!(status("POST", "/api/nope", &[]), 404);
        assert_eq!(status("GET", "/api/document", &[]), 405);
        assert_eq!(status("POST", "/api/document", &[("Origin", "")]), 403);
        assert_eq!(status("POST", "/api/document", &[("Origin", "null")]), 403);
        assert_eq!(
            status("POST", "/api/document", &[("Sec-Fetch-Site", "same-site")]),
            403
        );
        assert_eq!(
            status("POST", "/api/document", &[("Authorization", "")]),
            401
        );
        assert_eq!(
            status("POST", "/api/document", &[("Authorization", "Bearer x")]),
            401
        );
    }

    /// A console served at an address of this machine, as [`serve`] does it, and the address.
    fn served() -> (Arc<Console>, std::net::SocketAddrV4) {
        let (listener, at) = address::listen(0).unwrap();
        let console = Console::new(Gate::new(at), "/".into(), api::State::new(None), false);
        let console = Arc::new(console);
        let answers = Arc::clone(&console);
        // It ends with the process: a listener has no end of its own.
        std::thread::spawn(move || take_each(&answers, listener.incoming()));
        (console, at)
    }

    /// The whole answer to `request`, sent with the headers of the console's own page and `more`.
    fn told(at: std::net::SocketAddrV4, request: &str, more: &str) -> String {
        use std::io::{Read as _, Write as _};
        let mut stream = TcpStream::connect(at).unwrap();
        let headers = format!("Host: {at}\r\nOrigin: http://{at}\r\n{more}");
        write!(stream, "{request} HTTP/1.1\r\n{headers}\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    /// What the browser is told to hold the page to is a matter of no answer in particular: one
    /// that went without would be framed by another page, read as another type, or kept in a cache.
    #[test]
    fn every_answer_says_what_the_browser_holds_the_page_to() {
        let (console, at) = served();
        let ticket = console.gate.ticket().unwrap();
        let token = console.gate.exchange(&ticket).unwrap();
        // `told` ends the headers, which here ends the body.
        let signed = format!("Authorization: Bearer {token}\r\nContent-Length: 4\r\n\r\n{{}}");
        for (request, more, status) in [
            ("GET /", "", 200),
            ("GET /app.js", "", 200),
            ("POST /api/moving", &*signed, 200),
            ("POST /api/moving", "", 401),
            ("GET /nope", "", 404),
        ] {
            let answer = told(at, request, more);
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            let lines: Vec<&str> = head.split("\r\n").collect();
            let first = format!("HTTP/1.1 {status} ");
            assert!(lines[0].starts_with(&first), "{request}: {head}");
            for held in [
                "Content-Security-Policy: default-src 'none'; script-src 'self'; \
                 style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; \
                 form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
                "X-Content-Type-Options: nosniff",
                "X-Frame-Options: DENY",
                "Referrer-Policy: no-referrer",
                "Cross-Origin-Opener-Policy: same-origin",
                "Cross-Origin-Resource-Policy: same-origin",
                "Cache-Control: no-store",
            ] {
                assert!(lines.contains(&held), "{request} goes without {held}");
            }
        }
    }

    /// A machine out of descriptors refuses each connection for as long as it is, at once: what is
    /// asked again and again without a pause takes a whole core. The console goes on after it.
    #[test]
    fn a_connection_that_cannot_be_taken_is_waited_after() {
        use std::io::{Read as _, Write as _};
        let (listener, at) = address::listen(0).unwrap();
        let console = Console::new(Gate::new(at), "/".into(), api::State::new(None), false);
        let mut client = TcpStream::connect(at).unwrap();
        write!(client, "GET / HTTP/1.1\r\nHost: {at}\r\n\r\n").unwrap();
        let mut asked = Vec::new();
        let mut left = 3;
        take_each(
            &Arc::new(console),
            std::iter::from_fn(|| {
                asked.push(std::time::Instant::now());
                left -= 1;
                match left {
                    0.. => Some(Err(std::io::Error::from_raw_os_error(libc::EMFILE))),
                    -1 => Some(Ok(listener.accept().unwrap().0)),
                    _ => None,
                }
            }),
        );
        let paused = |two: &[std::time::Instant]| two[1] - two[0] >= Duration::from_millis(10);
        assert!(asked[..4].windows(2).all(paused), "{asked:?}");
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }

    /// Any program of the user reaches the port, one of a cage on the machine's network among them.
    /// One that opens connections and says nothing takes no place from the page.
    #[test]
    fn connections_that_say_nothing_keep_nobody_out() {
        use std::io::Read as _;
        let (console, at) = served();
        let mut silent: Vec<TcpStream> = (0..waiting::WAITING_MAX + 10)
            .map(|_| TcpStream::connect(at).unwrap())
            .collect();
        let begun = std::time::Instant::now();
        assert!(told(at, "GET /", "").starts_with("HTTP/1.1 200 "));
        // Before the time each of them has to say something is up.
        assert!(begun.elapsed() < Duration::from_secs(5));
        // The ones that came first were closed for it, and the last ones still wait.
        let ended = |stream: &mut TcpStream| {
            stream
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            stream.read(&mut [0u8; 1]).is_ok()
        };
        assert!(ended(&mut silent[0]) && ended(&mut silent[10]));
        assert!(!ended(silent.last_mut().unwrap()));
        assert_eq!(console.answering.load(Ordering::SeqCst), 0);
    }

    /// Calls of a session take the places, and what anybody may ask for takes none.
    #[test]
    fn a_console_whose_places_are_taken_says_so_to_a_session_and_still_opens() {
        let (console, at) = served();
        let token = console
            .gate
            .exchange(&console.gate.ticket().unwrap())
            .unwrap();
        let bearer = format!("Authorization: Bearer {token}\r\nContent-Length: 2\r\n");
        // The body does not come, so the call is one that is still being read.
        let call = |more: &str| {
            use std::io::Write as _;
            let mut stream = TcpStream::connect(at).unwrap();
            let host = format!("Host: {at}\r\nOrigin: http://{at}\r\n");
            write!(stream, "POST /api/nope HTTP/1.1\r\n{host}{more}\r\n").unwrap();
            stream
        };
        let calls: Vec<TcpStream> = (0..CALLS_MAX).map(|_| call(&bearer)).collect();
        let by = std::time::Instant::now() + Duration::from_secs(5);
        // Each takes a place, and none of those that anybody can fill.
        while console.answering.load(Ordering::SeqCst) < CALLS_MAX || console.waiting.count() > 0 {
            assert!(
                std::time::Instant::now() < by,
                "a call of a session still waits"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let signed = format!("Authorization: Bearer {token}\r\n");
        let busy = told(at, "POST /api/nope", &signed);
        assert!(busy.starts_with("HTTP/1.1 503 "), "{busy}");
        // It proves itself all the same: the page would take one that does not for another program.
        let proof = told(at, "POST /api/proof", "");
        assert!(proof.starts_with("HTTP/1.1 422 "), "{proof}");
        assert!(told(at, "GET /", "").starts_with("HTTP/1.1 200 "));
        // Who shows no session is told so before a byte of its body has come.
        let refused = told(at, "POST /api/nope", "Content-Length: 9999999\r\n");
        assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
        assert!(refused.contains("run `sbx web` again"), "{refused}");
        // Until it leaves, it is one of those that make room for another.
        let left = || console.waiting.count() == 0;
        while !left() {
            assert!(std::time::Instant::now() < by, "a refused call still waits");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut stays = call("Content-Length: 9999999\r\n");
        let mut answer = String::new();
        std::io::Read::read_to_string(&mut stays, &mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 401 ") && !left(), "{answer}");
        drop(stays);
        let long = format!("Content-Length: {}\r\n", SIGN_IN_MAX + 1);
        let long = told(at, "POST /api/session", &long);
        assert!(long.starts_with("HTTP/1.1 413 "), "{long}");
        // A place is given back when its call ends.
        drop(calls);
        while console.answering.load(Ordering::SeqCst) > 0 {
            assert!(std::time::Instant::now() < by, "a place is kept");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(told(at, "POST /api/nope", &signed).starts_with("HTTP/1.1 404 "));
    }

    /// A page that has lost sight of the console asks for a proof without its token, which it would
    /// give to whoever took its place. Another page has no use of it.
    #[test]
    fn a_console_proves_which_one_it_is_to_its_own_page() {
        let console = console("/".into());
        let ticket = console.gate.ticket().unwrap();
        let sign_in = serde_json::json!({ "ticket": ticket }).to_string();
        let opened = answer_of(&route(
            &console,
            &sent("POST", "/api/session", &sign_in, &[]),
        ));
        assert_eq!(opened["proof"].as_str(), console.gate.proof_key());
        assert_ne!(opened["proof"], opened["token"]);

        let nonce = "5".repeat(64);
        let asks = |nonce: &str, changed: &[(&str, &str)]| {
            let body = serde_json::json!({ "nonce": nonce }).to_string();
            route(&console, &sent("POST", "/api/proof", &body, changed))
        };
        let given = asks(&nonce, &[]);
        assert_eq!(given.status(), 200);
        assert_eq!(
            answer_of(&given)["proof"].as_str(),
            console.gate.proves(&nonce).as_deref()
        );
        assert_eq!(asks("short", &[]).status(), 422);
        for other in [
            ("Origin", "http://127.1.2.3:3000"),
            ("Origin", ""),
            ("Sec-Fetch-Site", "same-site"),
            ("Host", "127.0.0.1:4711"),
        ] {
            assert_eq!(asks(&nonce, &[other]).status(), 403, "{other:?}");
        }
    }

    /// The sign-in and the proof are answered first, so another call by their name would never be
    /// reached: the page making it would be told that its session has ended.
    #[test]
    fn no_other_call_takes_the_name_of_the_sign_in() {
        let state = api::State::new(None);
        assert!(api::call(SIGN_IN, b"{}", &state).is_none());
        assert!(api::call(PROOF, b"{}", &state).is_none());
        assert!(api::call("overview", b"{}", &state).is_some());
    }

    /// The page's own policy refuses inline scripts and styles, so markup that has some shows a
    /// page that does not work; and the script never writes markup, which a file's text could use.
    #[test]
    fn the_page_holds_nothing_inline_and_writes_no_markup() {
        let text = |path: &str| {
            let (.., body) = ASSETS
                .iter()
                .find(|(at, ..)| *at == path)
                .expect("an asset");
            std::str::from_utf8(body).expect("text")
        };
        let page = text("/");
        assert!(
            !page.contains("<style") && !page.contains(" style="),
            "{page}"
        );
        assert!(
            !page.contains("<script>") && !page.contains("http"),
            "{page}"
        );
        for writes in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!text("/app.js").contains(writes), "app.js uses {writes}");
        }
    }
}

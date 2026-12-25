//! The web console (`sbx web`): the configuration, what it allows, the sessions, started and followed,
//! what they wait for a person to decide, the plugins, and what sbx keeps on disk, from a browser on
//! this machine.
//!
//! It is served by the command a person runs, for as long as it runs, on a loopback port, to that
//! person alone ([`auth`]). Its page is built in, and loads nothing from anywhere else.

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
mod start;
mod storage;
mod tasks;
mod terminal;
mod told;
mod traffic;
mod trial;
mod volume;
mod written;

use std::io::{BufRead as _, IsTerminal as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use auth::{Client, Gate};
use http::{Request, Response};

use crate::diag;

/// How many connections are answered at once. A browser opens a handful; what is past them is told
/// to come back rather than given a thread.
const CONNECTIONS_MAX: usize = 32;

/// The stack of a thread that answers: it resolves a whole configuration, as the main thread does.
const ANSWER_STACK: usize = 8 * 1024 * 1024;

/// The call that exchanges a link's ticket for a session, made by a page that has none yet.
const SIGN_IN: &str = "session";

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
    answering: AtomicUsize,
    /// Whether a connection of another user was already reported.
    stranger_told: AtomicBool,
}

/// Serve the console on `port`, or on a free one for `0`, until the command is interrupted. The
/// page opens on `project`, in a browser when `open` asks for one.
pub(crate) fn serve(port: u16, open: bool, project: PathBuf) -> ExitCode {
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => listener,
        Err(e) => {
            diag::error(&format!("sbx: web: cannot listen on 127.0.0.1:{port}: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let port = match listener.local_addr() {
        Ok(at) => at.port(),
        Err(e) => {
            diag::error(&format!("sbx: web: cannot tell the port: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let console = Arc::new(Console {
        gate: Gate::new(port),
        project,
        state: api::State::new(
            crate::store::Layout::from_env().map(|layout| layout.data_dir().to_path_buf()),
        )
        .keeping(volume::Kept::here()),
        answering: AtomicUsize::new(0),
        stranger_told: AtomicBool::new(false),
    });
    let Some(link) = link(&console.gate) else {
        diag::error("sbx: web: the system has no randomness to make a link from");
        return ExitCode::FAILURE;
    };
    outln!("{link}");
    diag::hint(
        "The link opens one session, and is good for two minutes. Ctrl-C stops the console.",
    );
    if std::io::stdin().is_terminal() {
        diag::hint("Press Enter for another link.");
        let console = Arc::clone(&console);
        std::thread::spawn(move || links_on_demand(&console.gate));
    }
    if open {
        open_in_browser(&link);
    }
    for stream in listener.incoming().flatten() {
        take(&console, stream);
    }
    ExitCode::SUCCESS
}

/// A link that opens one session. The ticket stands in the fragment, which a browser sends to
/// nobody.
fn link(gate: &Gate) -> Option<String> {
    let ticket = gate.ticket()?;
    Some(format!("{}/#ticket={ticket}", gate.origin()))
}

/// Print a link each time the person at the terminal presses Enter.
///
/// A job in the background of a terminal that reads it is stopped whole by `SIGTTIN`. Blocked in
/// this thread, which alone reads, the signal has the read fail instead: the console goes on
/// answering, and the terminal is read again once the job is in the foreground.
fn links_on_demand(gate: &Gate) {
    // SAFETY: plain operations on a local signal set, and the mask changed is this thread's alone.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTTIN);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    for line in std::io::stdin().lock().lines() {
        match line {
            Ok(_) => match link(gate) {
                Some(link) => outln!("{link}"),
                None => return,
            },
            Err(e) if e.raw_os_error() == Some(libc::EIO) && has_terminal() => {
                std::thread::sleep(Duration::from_secs(1));
            }
            Err(_) => return,
        }
    }
}

/// Whether the terminal this was started in is still there. One that was closed fails a read as one
/// that another job holds does.
fn has_terminal() -> bool {
    // SAFETY: `tcgetpgrp` reads the state of a descriptor and writes nothing.
    unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) != -1 }
}

/// Hand `link` to the browser of the desktop. A machine with none has the link on the terminal.
fn open_in_browser(link: &str) {
    let Some(opener) = crate::store::find_trusted_on_path("xdg-open") else {
        return;
    };
    let mut command = Command::new(opener);
    command
        .arg(link)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // The browser it starts may be its child, and outlives the console.
    crate::sandbox::away_from_the_terminal(&mut command);
    if let Ok(mut child) = command.spawn() {
        std::thread::spawn(move || child.wait());
    }
}

/// Answer `stream` on a thread of its own, or tell it to come back.
fn take(console: &Arc<Console>, mut stream: TcpStream) {
    if console.answering.fetch_add(1, Ordering::SeqCst) >= CONNECTIONS_MAX {
        console.answering.fetch_sub(1, Ordering::SeqCst);
        http::send(
            &mut stream,
            &Response::refusal(503, "the console is busy; try again"),
        );
        return;
    }
    let own = Arc::clone(console);
    let answering = std::thread::Builder::new()
        .stack_size(ANSWER_STACK)
        .spawn(move || {
            let _place = Place(&own.answering);
            answer(&own, &mut stream);
        });
    if answering.is_err() {
        console.answering.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One of the [`CONNECTIONS_MAX`] places, given back when its thread ends, however it ends.
struct Place<'a>(&'a AtomicUsize);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Answer the one request `stream` carries.
fn answer(console: &Console, stream: &mut TcpStream) {
    let client = Gate::client_of(stream);
    if !client.is_served() {
        if client == Client::Stranger && !console.stranger_told.swap(true, Ordering::SeqCst) {
            diag::warn("web: refused a connection that this user did not open");
        }
        http::send(
            stream,
            &Response::refusal(403, "this console answers the user who started it"),
        );
        return;
    }
    let response = match http::read_request(stream) {
        Ok(Some(request)) => route(console, &request),
        Ok(None) => return,
        Err(refused) => refused,
    };
    http::send(stream, &response);
}

/// The answer to `request`, once it is known to come from this user.
fn route(console: &Console, request: &Request) -> Response {
    let head = &request.head;
    if !console.gate.is_addressed(head) {
        return Response::refusal(
            403,
            &format!("this console answers at {} only", console.gate.origin()),
        );
    }
    let Some(call) = head.target.strip_prefix("/api/") else {
        let Some((_, kind, body)) = ASSETS.iter().find(|(path, ..)| *path == head.target) else {
            return Response::refusal(404, "there is nothing at this address");
        };
        return match head.method.as_str() {
            "GET" => Response::of(200, kind, *body),
            _ => Response::refusal(405, "a page is read with GET"),
        };
    };
    if head.method != "POST" {
        return Response::refusal(405, "a call is made with POST");
    }
    let from_here = head
        .header("sec-fetch-site")
        .is_none_or(|site| site == "same-origin");
    if !console.gate.is_own_page(head) || !from_here {
        return Response::refusal(403, "a call is made from the console's own page");
    }
    if call == SIGN_IN {
        return open_session(console, &request.body);
    }
    if !console.gate.is_signed_in(head) {
        return Response::refusal(
            401,
            "this session has ended: press Enter in the terminal running `sbx web` for a new link",
        );
    }
    api::call(call, &request.body, &console.state)
        .unwrap_or_else(|| Response::refusal(404, "there is no such call"))
}

/// Exchange the ticket of a link for a session, and name the project the page opens on.
fn open_session(console: &Console, body: &[u8]) -> Response {
    let ticket = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|sent| Some(sent.get("ticket")?.as_str()?.to_string()));
    let token = ticket.and_then(|ticket| console.gate.exchange(&ticket));
    match token {
        Some(token) => Response::json(
            200,
            &serde_json::json!({ "token": token, "project": console.project }),
        ),
        None => Response::refusal(
            401,
            "this link was used already, or is too old: press Enter in the terminal running \
             `sbx web` for a new one",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::ServedRequest;

    fn console(project: PathBuf) -> Console {
        Console {
            gate: Gate::new(4711),
            project,
            state: api::State::new(None),
            answering: AtomicUsize::new(0),
            stranger_told: AtomicBool::new(false),
        }
    }

    /// A request as the console's own page makes it, `changed` laid over its headers: a header
    /// given no value is left out.
    fn sent(method: &str, target: &str, body: &str, changed: &[(&str, &str)]) -> Request {
        let mut headers = vec![
            ("Host".to_string(), "127.0.0.1:4711".to_string()),
            ("Origin".to_string(), "http://127.0.0.1:4711".to_string()),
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
        for host in ["localhost:4711", "127.0.0.1:80", "sbx.example", ""] {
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
        let elsewhere = [("Origin", "http://127.0.0.1:3000")];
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

    /// The sign-in is answered first, so another call by its name would never be reached: the page
    /// making it would be told that its session has ended.
    #[test]
    fn no_other_call_takes_the_name_of_the_sign_in() {
        let state = api::State::new(None);
        assert!(api::call(SIGN_IN, b"{}", &state).is_none());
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

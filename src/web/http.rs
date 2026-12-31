//! The HTTP the console speaks: one request per connection, read by the proxy's own parser, and an
//! answer that carries the headers every page of the console is held to.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::sandbox::{ServedRequest, served_request};

/// The most bytes a request's head may hold. A browser sends with each the cookies of every server
/// it saw at the address, whatever their port, and keeps up to a few hundred of 4 KiB for one.
const HEAD_MAX: usize = 1024 * 1024;

/// The most lines a request's head may hold. A browser sends some twenty, all its cookies on one,
/// and a line read costs far more memory than the few bytes one can be made of.
const LINES_MAX: usize = 128;

/// The most bytes the body of a call may hold: a whole config file, sent as text.
pub(super) const BODY_MAX: u64 = 4 * 1024 * 1024;

/// How long a client may take to send its whole request, and then to take its answer: one that
/// sends a byte at a time, or takes one at a time, is not waited for any longer.
const REQUEST_WITHIN: Duration = Duration::from_secs(10);

/// The most bytes read of a request that is refused before its end, so that the refusal is read.
const LEFT_MAX: usize = 4 * BODY_MAX as usize;

/// What the pages of the console may load and do: its own files and its own server, nothing inline,
/// nothing framed, no form sent anywhere.
const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; \
     frame-ancestors 'none'; base-uri 'none'";

/// A request whose head is read, and whose body may still be on its way.
pub(super) struct Arriving {
    pub(super) head: ServedRequest,
    /// What came of its body with the head.
    begun: Vec<u8>,
    /// When the rest has to be there.
    by: Instant,
}

/// An answer: its status, the type of its body, and the body.
pub(super) struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    /// An answer whose body is `body`, of the type `content_type`.
    pub(super) fn of(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Response {
            status,
            content_type,
            body: body.into(),
        }
    }

    /// `value` as a JSON document.
    pub(super) fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::of(status, "application/json; charset=utf-8", value.to_string())
    }

    /// A refusal: `why`, for a person to read, so written as a terminal would show it.
    pub(super) fn refusal(status: u16, why: &str) -> Self {
        Self::json(
            status,
            &serde_json::json!({ "error": crate::diag::visible_lines(why) }),
        )
    }

    /// What a refusal says, or `None` for an answer that is none.
    pub(super) fn why(&self) -> Option<String> {
        let said: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        said["error"].as_str().map(str::to_string)
    }

    #[cfg(test)]
    pub(super) fn status(&self) -> u16 {
        self.status
    }

    #[cfg(test)]
    pub(super) fn body(&self) -> &[u8] {
        &self.body
    }
}

/// The reason phrase of a status the console answers with.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// What `act` comes to, which is given what is left of the time until `by`. A console that is
/// suspended has what it waits for interrupted when it goes on: it is taken up again.
fn in_time(by: Instant, mut act: impl FnMut(Duration) -> io::Result<usize>) -> io::Result<usize> {
    loop {
        let left = by.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match act(left) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            done => return done,
        }
    }
}

/// Read into `buf` what is left of the time until `by` allows, or say the client was too slow.
fn read_by(mut stream: &TcpStream, buf: &mut [u8], by: Instant) -> Result<usize, Response> {
    in_time(by, |left| {
        stream.set_read_timeout(Some(left))?;
        stream.read(buf)
    })
    .map_err(|_| Response::refusal(400, "the request took too long to arrive"))
}

/// Read the head of the one request `stream` carries. `Ok(None)` when the client left without
/// sending one, which a browser does with the connections it opens ahead of need.
pub(super) fn read_head(stream: &TcpStream) -> Result<Option<Arriving>, Response> {
    let by = Instant::now() + REQUEST_WITHIN;
    let mut held = Vec::new();
    let mut chunk = [0u8; 4096];
    // The end of the head is looked for in what has just come, and in the bytes before it that may
    // begin it.
    let mut looked = 0;
    let head_end = loop {
        if let Some(at) = memchr::memmem::find(&held[looked..], b"\r\n\r\n") {
            break looked + at + 4;
        }
        looked = held.len().saturating_sub(3);
        if held.len() > HEAD_MAX {
            return Err(Response::refusal(
                413,
                "the request head is too large: a browser sends the cookies of every server it \
                 saw at this address, so clear the ones it keeps for it",
            ));
        }
        match read_by(stream, &mut chunk, by) {
            Ok(0) if held.is_empty() => return Ok(None),
            Ok(0) => return Err(Response::refusal(400, "the request ends inside its head")),
            Ok(n) => held.extend_from_slice(&chunk[..n]),
            Err(_) if held.is_empty() => return Ok(None),
            Err(slow) => return Err(slow),
        }
    };
    // Ended by a line feed alone, a line is one to the parser as well.
    if memchr::memchr_iter(b'\n', &held[..head_end]).count() > LINES_MAX {
        return Err(Response::refusal(
            413,
            "the request head has too many lines",
        ));
    }
    let head = served_request(&held[..head_end]).map_err(|why| Response::refusal(400, why))?;
    let begun = held.split_off(head_end);
    Ok(Some(Arriving { head, begun, by }))
}

/// Read the body of the request `arriving`, of at most `most` bytes.
pub(super) fn read_body(
    stream: &TcpStream,
    arriving: Arriving,
    most: u64,
) -> Result<Vec<u8>, Response> {
    let Arriving { head, begun, by } = arriving;
    let len = head.body_len;
    // Not held while the body is waited for.
    drop(head);
    if len > most {
        return Err(Response::refusal(413, "the request body is too large"));
    }
    let len = len as usize;
    let mut body = begun;
    let mut chunk = [0u8; 4096];
    while body.len() < len {
        match read_by(stream, &mut chunk, by)? {
            0 => return Err(Response::refusal(400, "the request ends inside its body")),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(len);
    Ok(body)
}

/// Write `bytes` in what is left of the time until `by`, however little of them is taken at a time.
fn write_by(mut stream: &TcpStream, mut bytes: &[u8], by: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let taken = in_time(by, |left| {
            stream.set_write_timeout(Some(left))?;
            stream.write(bytes)
        })?;
        if taken == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[taken..];
    }
    Ok(())
}

/// Send `response`, and end the connection. A client that has gone is nobody to tell.
pub(super) fn send(stream: &TcpStream, response: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {CONTENT_POLICY}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len(),
    );
    let by = Instant::now() + REQUEST_WITHIN;
    let _ =
        write_by(stream, head.as_bytes(), by).and_then(|()| write_by(stream, &response.body, by));
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// [`send`] the refusal of a request that may not have come whole. The rest is read and let go of:
/// a connection closed over bytes it was sent is reset, and the client can lose the refusal by it.
pub(super) fn refuse(stream: &TcpStream, refusal: &Response) {
    send(stream, refusal);
    let by = Instant::now() + REQUEST_WITHIN;
    let mut chunk = [0u8; 4096];
    let mut left = LEFT_MAX;
    while left > 0 {
        match read_by(stream, &mut chunk, by) {
            Ok(0) | Err(_) => return,
            Ok(n) => left = left.saturating_sub(n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// The two ends of a connection: the client's, and the server's.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    /// What the server reads of `sent`, written by a client that then waits.
    fn read(sent: Vec<u8>) -> Result<Option<Arriving>, Response> {
        let (mut client, served) = connected();
        let writes = std::thread::spawn(move || {
            let _ = client.write_all(&sent);
            client
        });
        let read = read_head(&served);
        drop(served);
        drop(writes.join().unwrap());
        read
    }

    /// A browser that saw many servers at one address sends the cookies of all of them.
    #[test]
    fn a_request_is_read_with_the_cookies_of_the_other_servers_of_its_address() {
        for cookies in [0, 100 * 1024, 740 * 1024] {
            let cookie = "c".repeat(cookies);
            let sent = format!(
                "POST /api/overview HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\
                 Content-Length: 2\r\n\r\n{{}}"
            );
            let read = read(sent.into_bytes()).ok().flatten().expect("a request");
            assert_eq!(read.head.header("cookie").map(str::len), Some(cookies));
            assert_eq!(read.begun, b"{}", "{cookies}");
        }
        let endless = format!("GET / HTTP/1.1\r\nCookie: {}", "c".repeat(2 * HEAD_MAX));
        let refused = read(endless.into_bytes()).err().expect("a refusal");
        assert_eq!(refused.status(), 413);
        assert!(
            refused.why().unwrap().contains("cookies"),
            "{:?}",
            refused.why()
        );
    }

    /// Each header a parser keeps costs many times the bytes of a short one, and a head is read
    /// before the console knows who sent it.
    #[test]
    fn a_head_of_many_short_lines_is_refused() {
        for ends in ["\r\n", "\n"] {
            // The request line and the empty one are lines too.
            let read = |headers| {
                let short = format!("a:{ends}").repeat(headers);
                read(format!("GET / HTTP/1.1{ends}{short}b:\r\n\r\n").into_bytes())
            };
            let head = read(LINES_MAX - 3).ok().flatten().expect("a request").head;
            assert_eq!(head.headers.len(), LINES_MAX - 2, "{ends:?}");
            for headers in [LINES_MAX - 2, HEAD_MAX / 8] {
                let refused = read(headers).err().expect("a refusal");
                assert_eq!(refused.status(), 413, "{ends:?}");
                assert!(refused.why().unwrap().contains("lines"), "{ends:?}");
            }
        }
    }

    /// The end of the head may come in two pieces, cut anywhere.
    #[test]
    fn the_end_of_a_head_is_found_wherever_it_is_cut() {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        for cut in head.len() - 5..head.len() {
            let (mut client, served) = connected();
            client.set_nodelay(true).unwrap();
            client.write_all(&head[..cut]).unwrap();
            let rest = &head[cut..];
            std::thread::scope(|scope| {
                let read = scope.spawn(|| read_head(&served));
                // Until the first piece was read by itself.
                std::thread::sleep(Duration::from_millis(50));
                client.write_all(rest).unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                let read = read.join().unwrap().ok().flatten();
                assert_eq!(read.map(|read| read.head.target), Some("/".into()), "{cut}");
            });
        }
    }

    /// The time is that of all the turns together, which an act that is always interrupted does not
    /// put off.
    #[test]
    fn what_is_interrupted_is_taken_up_again_until_its_time_is_up() {
        let mut turns = 0;
        let interrupted = || io::Error::from(io::ErrorKind::Interrupted);
        let done = in_time(Instant::now() + REQUEST_WITHIN, |_| {
            turns += 1;
            if turns < 3 { Err(interrupted()) } else { Ok(7) }
        });
        assert_eq!((done.unwrap(), turns), (7, 3));

        let mut turns = 0;
        let ends = in_time(Instant::now() + Duration::from_millis(20), |_| {
            turns += 1;
            assert!(turns < 5_000, "it goes on past its time");
            std::thread::sleep(Duration::from_millis(1));
            Err(interrupted())
        });
        assert_eq!(ends.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let late = in_time(Instant::now(), |_| panic!("begun past its time"));
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// A console suspended by its terminal and brought back serves the connection it was waiting
    /// on, whether a part of the request had come or none.
    #[test]
    fn a_request_is_read_across_a_suspension_of_the_console() {
        let ran =
            crate::testutil::run_alone(concat!(module_path!(), "::reads_as_it_is_interrupted"));
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
    }

    #[test]
    #[ignore = "run alone, in a process that a signal of its own interrupts"]
    fn reads_as_it_is_interrupted() {
        use std::os::unix::thread::JoinHandleExt as _;
        extern "C" fn nothing(_: libc::c_int) {}
        crate::testutil::when_run_alone(|_| {
            // It ends a wait that has a limit, as the end of a suspension does.
            //
            // SAFETY: the handler does nothing, and the process is this test's own.
            unsafe {
                libc::signal(libc::SIGUSR1, nothing as *const () as libc::sighandler_t);
            }
            let request = b"GET /page HTTP/1.1\r\nHost: x\r\n\r\n";
            for come in [0, 10] {
                let (mut client, served) = connected();
                client.write_all(&request[..come])?;
                let reads = std::thread::spawn(move || read_head(&served));
                for _ in 0..20 {
                    std::thread::sleep(Duration::from_millis(10));
                    // SAFETY: the thread is joined below, so it is there.
                    let sent = unsafe { libc::pthread_kill(reads.as_pthread_t(), libc::SIGUSR1) };
                    assert_eq!(sent, 0);
                }
                // What a read that gave up had closed takes no more.
                let _ = client.write_all(&request[come..]);
                let read = reads.join().unwrap().ok().flatten();
                assert_eq!(
                    read.map(|read| read.head.target),
                    Some("/page".into()),
                    "{come}"
                );
            }
            Ok(())
        });
    }

    #[test]
    fn a_body_is_read_up_to_what_the_call_may_hold() {
        let sent = |most: u64| {
            let (mut client, served) = connected();
            client
                .write_all(b"POST /api/x HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\nabc")
                .unwrap();
            let arriving = read_head(&served).ok().flatten().expect("a head");
            client.write_all(b"def, and what is not of it").unwrap();
            read_body(&served, arriving, most)
        };
        assert_eq!(sent(6).ok().unwrap(), b"abcdef");
        assert_eq!(sent(5).err().unwrap().status(), 413);
    }

    /// The time is that of the whole answer: a client that takes some of it now and then does not
    /// put off its end.
    #[test]
    fn an_answer_taken_little_by_little_ends_when_its_time_is_up() {
        let (mut client, served) = connected();
        let takes = std::thread::spawn(move || {
            let mut chunk = [0u8; 64 * 1024];
            while client.read(&mut chunk).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let answer = vec![0u8; 256 * 1024 * 1024];
        let begun = Instant::now();
        let sent = write_by(&served, &answer, begun + Duration::from_millis(500));
        let took = begun.elapsed();
        drop(served);
        takes.join().unwrap();
        assert!(sent.is_err(), "it was taken whole in {took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    /// Closed over what it had not read, the connection would be reset, and the refusal lost.
    #[test]
    fn a_refusal_reaches_a_client_that_is_still_sending() {
        let (mut client, served) = connected();
        let answers = std::thread::spawn(move || {
            refuse(
                &served,
                &Response::refusal(413, "the request body is too large"),
            );
        });
        // More than the two ends hold between them, so that it is still being sent.
        client.write_all(&vec![b'x'; 12 * 1024 * 1024]).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
        assert!(answer.contains("the request body is too large"), "{answer}");
        answers.join().unwrap();
    }
}

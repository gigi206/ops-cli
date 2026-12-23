//! The HTTP the console speaks: one request per connection, read by the proxy's own parser, and an
//! answer that carries the headers every page of the console is held to.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::sandbox::{ServedRequest, served_request};

/// The most bytes a request's head may hold.
const HEAD_MAX: usize = 16 * 1024;

/// The most bytes a request's body may hold: a whole config file, sent as text.
const BODY_MAX: u64 = 4 * 1024 * 1024;

/// How long a client may take to send its whole request, and then to take its answer. A connection
/// that sends a byte at a time holds one of the few places the server has.
const REQUEST_WITHIN: Duration = Duration::from_secs(10);

/// What the pages of the console may load and do: its own files and its own server, nothing inline,
/// nothing framed, no form sent anywhere.
const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; \
     frame-ancestors 'none'; base-uri 'none'";

/// A request, its body read whole.
pub(super) struct Request {
    pub(super) head: ServedRequest,
    pub(super) body: Vec<u8>,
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

/// Read into `buf` what is left of the time until `by` allows, or say the client was too slow.
fn read_by(stream: &mut TcpStream, buf: &mut [u8], by: Instant) -> Result<usize, Response> {
    let slow = || Response::refusal(400, "the request took too long to arrive");
    let left = by.saturating_duration_since(Instant::now());
    if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
        return Err(slow());
    }
    stream.read(buf).map_err(|_| slow())
}

/// Read one request from `stream`. `Ok(None)` when the client left without sending one, which a
/// browser does with the connections it opens ahead of need.
pub(super) fn read_request(stream: &mut TcpStream) -> Result<Option<Request>, Response> {
    let by = Instant::now() + REQUEST_WITHIN;
    let mut held = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = memchr::memmem::find(&held, b"\r\n\r\n") {
            break at + 4;
        }
        if held.len() > HEAD_MAX {
            return Err(Response::refusal(413, "the request head is too large"));
        }
        match read_by(stream, &mut chunk, by) {
            Ok(0) if held.is_empty() => return Ok(None),
            Ok(0) => return Err(Response::refusal(400, "the request ends inside its head")),
            Ok(n) => held.extend_from_slice(&chunk[..n]),
            Err(_) if held.is_empty() => return Ok(None),
            Err(slow) => return Err(slow),
        }
    };
    let head = served_request(&held[..head_end]).map_err(|why| Response::refusal(400, why))?;
    if head.body_len > BODY_MAX {
        return Err(Response::refusal(413, "the request body is too large"));
    }
    let len = head.body_len as usize;
    let mut body = held.split_off(head_end);
    while body.len() < len {
        match read_by(stream, &mut chunk, by)? {
            0 => return Err(Response::refusal(400, "the request ends inside its body")),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(len);
    Ok(Some(Request { head, body }))
}

/// Send `response`, and end the connection. A client that has gone is nobody to tell.
pub(super) fn send(stream: &mut TcpStream, response: &Response) {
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
    let _ = stream.set_write_timeout(Some(REQUEST_WITHIN));
    let _ = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&response.body))
        .and_then(|()| stream.flush());
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

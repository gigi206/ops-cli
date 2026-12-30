//! The one thing a registry needs that sbx's other host-side fetches do not: a request with
//! headers on it.
//!
//! Everything else sbx fetches host-side rides nix's `fetchurl` (see
//! [`crate::sandbox::nixhub`]), which deliberately keeps an HTTP client out of the dependency
//! graph. A registry cannot be reached that way: the manifest request carries an
//! `Authorization: Bearer` and an `Accept` that selects which of five media types comes back, and
//! `fetchurl` sets neither.
//!
//! So this is a small HTTPS client built from what the proxy already owns: its validated upstream
//! configuration ([`crate::sandbox::proxy::ca::upstream_config`], anchored on the bundled root
//! certificates), its synchronous `rustls` stream, and its HTTP/1.1 response reader
//! ([`crate::sandbox::proxy::wire`]). No parser is written twice, and no async runtime is involved:
//! provisioning is a blocking host-side step like every other one.
//!
//! **Every hop is checked, not just the first.** A scheme gate that admits `https://` and then
//! follows a redirect wherever it points is not a gate: it is a check on the string the user wrote.
//! [`get`] re-checks the scheme of each redirect target, and refuses a downgrade rather than
//! following it, because a blob URL is chosen by the registry and not by the config.
//!
//! **A redirect drops the credential.** Registries answer a blob request with a redirect to object
//! storage, which is a different origin; sending the bearer token there would hand a third party a
//! credential scoped to the repository. Past the first request only `Accept` is sent
//! ([`past_a_redirect`]).
//!
//! **It runs in the supervisor, not in a caged helper.** The reasons, and what would change them,
//! are written in [`crate::sandbox::selfcage`].

use super::super::proxy::ca;
use super::super::proxy::wire;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// How many redirects a request follows before giving up. Registries use one for the blob
/// hand-off to object storage; a chain longer than this is a loop or a misconfiguration, and
/// following it forever is how a fetch becomes a hang.
const MAX_REDIRECTS: usize = 5;

/// The cap on a response read into memory. Manifests and token documents are kilobytes; anything
/// claiming to be larger is not the document we asked for, and buffering it would let a registry
/// answer decide how much memory sbx spends.
pub(super) const MAX_DOCUMENT: u64 = 4 * 1024 * 1024;

/// The cap on a **streamed** body when the caller has no size of its own to hold it to.
///
/// The same argument as [`MAX_DOCUMENT`] one layer down: that one keeps a registry answer from
/// deciding how much *memory* sbx spends, this one keeps it from deciding how much *disk*. A blob
/// is written before its digest can be checked, because the digest is computed from the bytes as
/// they land, so a mismatch is found only once the whole body has arrived. The digest therefore
/// bounds what is *kept*, never what is *written*, and something else has to bound the writing.
///
/// Generous on purpose, like the block-group ceiling in [`crate::storage`]: no real layer
/// approaches it, and what it is for is refusing an implausible length rather than serving one.
pub(super) const MAX_STREAMED_BODY: u64 = 8 * 1024 * 1024 * 1024;

/// How long to wait for the connection and for each read. A provisioning step that hangs is worse
/// than one that fails: the failure names the host, and the caller can try again.
///
/// A bound on each wait, not on the fetch: a server that sends a byte just inside it is never
/// waited on this long. That is what the deadline every request is given is for ([`Bounded`]),
/// which shortens this wait once less than it is left.
const TIMEOUT: Duration = Duration::from_secs(60);

/// A response worth acting on: its status, the headers a caller reads, and the body when one was
/// buffered.
pub(super) struct Response {
    pub(super) status: u16,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    /// Whether a redirect was followed to reach the host that answered. The status and headers of
    /// such an answer were written by a host the registry named, not by the one the configuration
    /// did, so a caller that would act on them with a credential in hand has to know the
    /// difference.
    pub(super) redirected: bool,
}

impl Response {
    /// Every value of `name`, in the order the fields came, the name compared case-insensitively as
    /// HTTP requires. A field may be repeated, and each repetition carries values of its own.
    pub(super) fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| wire::header_name_eq(k, name))
            .map(|(_, v)| v.as_str())
    }
}

/// A parsed `https://` URL: what a connection and a request line need.
struct Url {
    host: String,
    port: u16,
    /// The authority as it belongs in a `Host` header and in an absolute URL: the host alone when
    /// the port is the scheme default, `host:port` otherwise. RFC 7230 §5.4 requires the port to
    /// appear when it is not the default, and a registry reached on one (`localhost:5000`) routes
    /// on this value and derives its absolute `Location` values from it.
    authority: String,
    /// Path and query together, as they appear on the request line.
    target: String,
}

/// Parse an absolute `https://` URL. Anything else, `http://` included, is refused here: this
/// client exists to fetch what a registry names, and a registry that names a plaintext hop is
/// answering a question nobody asked.
///
/// A `Location` is the registry's text, so what this refuses is said with [`crate::diag::visible`],
/// and the shapes a registry has no reason to send are refused rather than read some other way: a
/// user-information part (`user@host`), an empty host, a bare IPv6 address (it must be bracketed,
/// `[::1]:5000`, or its colons read as a port), and brackets around anything but one. A fragment never reaches the server, as RFC 3986
/// §3.5 has it.
fn parse_url(url: &str) -> io::Result<Url> {
    let shown = || crate::diag::visible(url);
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        io::Error::other(format!(
            "refusing a non-https URL: {} (a registry hop that is not TLS is not followed)",
            shown()
        ))
    })?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, mut target) = rest.split_at(end);
    if let Some(fragment) = target.find('#') {
        target = &target[..fragment];
    }
    if authority.contains('@') {
        return Err(io::Error::other(format!(
            "refusing a URL with user information in it: {}",
            shown()
        )));
    }
    let bad_port = || io::Error::other(format!("bad port in URL: {}", shown()));
    let (host, port, bracketed) = match authority.strip_prefix('[') {
        Some(inner) => {
            let (host, after) = inner
                .split_once(']')
                .ok_or_else(|| io::Error::other(format!("unclosed `[` in URL: {}", shown())))?;
            let port = match after {
                "" => 443,
                _ => after
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or_else(bad_port)?,
            };
            (host, port, true)
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| bad_port())?, false),
            None => (authority, 443, false),
        },
    };
    if host.is_empty() {
        return Err(io::Error::other(format!("no host in URL: {}", shown())));
    }
    if bracketed && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(io::Error::other(format!(
            "only an IPv6 address goes between brackets in a URL: {}",
            shown()
        )));
    }
    if !bracketed && host.contains(':') {
        return Err(io::Error::other(format!(
            "an IPv6 address in a URL must be bracketed: {}",
            shown()
        )));
    }
    let named = match bracketed {
        true => format!("[{host}]"),
        false => host.to_string(),
    };
    Ok(Url {
        host: host.to_string(),
        port,
        authority: if port == 443 {
            named
        } else {
            format!("{named}:{port}")
        },
        target: match target {
            "" => "/".to_string(),
            query if query.starts_with('?') => format!("/{query}"),
            path => path.to_string(),
        },
    })
}

/// Open a validated TLS connection to `url`'s host, using the proxy's own upstream trust anchors so
/// this fetch is held to exactly the transport the cage's own traffic is, and to the deadline `by`
/// ([`Bounded`]), the handshake included.
fn connect(
    url: &Url,
    by: Instant,
) -> io::Result<rustls::StreamOwned<rustls::ClientConnection, Bounded>> {
    // The connection carries the same deadline the reads do, which is what [`TIMEOUT`] says it is
    // for. A plain `connect` has none of its own: an address that swallows the SYN is retried by
    // the kernel until *its* ceiling, and the read and write timeouts below are only armed once a
    // connection exists, so they never applied to the wait for one.
    //
    // The name resolution ahead of it is not covered, and cannot be by this call:
    // `connect_timeout` takes an address that is already resolved, so the lookup happens first and
    // keeps the system resolver's own bounds. Those are bounded; a black-holed SYN is not.
    //
    // Every resolved address is tried, as `connect` does, so a host that answers on one family
    // after another is unreachable still connects. The deadline is per address rather than shared:
    // a name resolving to many addresses is the case where each one deserves its own chance, and
    // the alternative is a first candidate that eats the whole budget. Each still ends at the
    // request's own deadline, `by`, when that comes first.
    let mut sock = None;
    let mut last: Option<io::Error> = None;
    for candidate in (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| io::Error::other(format!("resolving {}:{}: {e}", url.host, url.port)))?
    {
        match TcpStream::connect_timeout(&candidate, time_left(by)?) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let sock = sock.ok_or_else(|| {
        let reason = last.map_or_else(
            || "the name resolved to no address".to_string(),
            |e| e.to_string(),
        );
        io::Error::other(format!("connecting to {}:{}: {reason}", url.host, url.port))
    })?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.set_write_timeout(Some(TIMEOUT))?;
    let name = ca::upstream_server_name(&url.host)?;
    let conn = rustls::ClientConnection::new(ca::upstream_config(), name)
        .map_err(|e| io::Error::other(format!("TLS to {}: {e}", url.host)))?;
    Ok(rustls::StreamOwned::new(conn, Bounded { sock, by }))
}

/// A connection held to its request's deadline as well as to [`TIMEOUT`]: each read and write waits
/// at most what is left before `by`, and none starts once nothing is. A server that answers a byte
/// at a time, each just inside the per-read wait, still ends the fetch when its time is spent, and
/// a wait the deadline cut short is reported as the deadline rather than as the socket's timeout.
struct Bounded {
    sock: TcpStream,
    by: Instant,
}

impl Bounded {
    /// Arm the socket for the next wait with `set`: the wait shortens only once less than
    /// [`TIMEOUT`] is left, so a fetch far from its deadline makes no call for it.
    fn arm(&self, set: impl Fn(&TcpStream, Option<Duration>) -> io::Result<()>) -> io::Result<()> {
        let left = time_left(self.by)?;
        if left < TIMEOUT {
            set(&self.sock, Some(left))?;
        }
        Ok(())
    }

    /// `e`, or the deadline's refusal when `e` is a wait that ran out and the deadline has passed.
    fn past(&self, e: io::Error) -> io::Error {
        match time_left(self.by) {
            Err(spent)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                spent
            }
            _ => e,
        }
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm(TcpStream::set_read_timeout)?;
        self.sock.read(buf).map_err(|e| self.past(e))
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm(TcpStream::set_write_timeout)?;
        self.sock.write(buf).map_err(|e| self.past(e))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// The refusal of a wait once nothing is left of the time its request was given.
pub(super) const OUT_OF_TIME: &str = "the time given to this fetch has run out";

/// What is left before `by`, at most [`TIMEOUT`], or the refusal once nothing is.
fn time_left(by: Instant) -> io::Result<Duration> {
    by.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .map(|left| left.min(TIMEOUT))
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, OUT_OF_TIME))
}

/// Refuse a request that cannot be written as it was meant, before any connection is made for it.
///
/// Every variable part is checked for a control byte. The host and target come from a `Location` a
/// registry chose, and a header value from the token its auth challenge handed back; the
/// response-head reader splits on `\r\n`, so a bare `\n` in a header value survives into these
/// strings intact. Written into a request line or a header, it ends the line and whatever follows
/// it is a request of the registry's composing. Refused rather than escaped: nothing sbx fetches
/// names a control byte, so there is no legitimate value to preserve.
///
/// The target and the host are held to more: a space splits the request line into other fields,
/// and neither has a non-ASCII form on the wire, where it is percent-encoded. A header value may
/// carry a space, so it is held to the control rule alone.
fn check_request(url: &Url, headers: &[(&str, &str)]) -> io::Result<()> {
    for (what, value) in [
        ("the request target", url.target.as_str()),
        ("the host", url.authority.as_str()),
    ]
    .into_iter()
    .chain(
        headers
            .iter()
            .flat_map(|(n, v)| [("a header name", *n), ("a header value", *v)]),
    ) {
        if value.chars().any(char::is_control) {
            return Err(io::Error::other(format!(
                "{what} carries a control character ({value:?}): refusing to compose a request \
                 from it"
            )));
        }
    }
    for (what, value) in [
        ("the request target", url.target.as_str()),
        ("the host", url.authority.as_str()),
    ] {
        if value.contains(' ') || !value.is_ascii() {
            return Err(io::Error::other(format!(
                "{what} carries a space or a non-ASCII character ({value:?}): refusing to compose \
                 a request from it"
            )));
        }
    }
    Ok(())
}

/// A response head and the reader positioned at the body: the status, the headers, whatever of the
/// body the head-reader already consumed, and the stream the rest comes from.
type Head<S> = (u16, Vec<(String, String)>, Vec<u8>, BufReader<S>);

/// Write a `GET` request, then read the response head and hand back the reader positioned at the
/// body. Split from [`get`] so the streaming caller ([`get_to_writer`]) reads the body itself
/// rather than through a buffer sized for a document.
fn send<S: Read + Write>(
    stream: S,
    url: &Url,
    headers: &[(&str, &str)],
    method: &str,
) -> io::Result<Head<S>> {
    check_request(url, headers)?;
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sbx\r\nAccept-Encoding: identity\r\n\
         Connection: close\r\n",
        url.target, url.authority
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(request.as_bytes())?;
    reader.get_mut().flush()?;

    let (head, complete) = wire::read_response_head(&mut reader, 64 * 1024);
    if !complete {
        return Err(io::Error::other(format!(
            "no complete response head from {}",
            url.host
        )));
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other(format!("unreadable status line from {}", url.host)))?;
    // A line with no colon is no header. Passed over, it left the list this reads its `Location` and
    // its challenge from saying less than the head the framing is read from.
    let headers = lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("a malformed header line from {}", url.host),
                    )
                })
        })
        .collect::<io::Result<_>>()?;
    Ok((status, headers, head, reader))
}

/// Fetch `url`, following redirects, and buffer the body up to [`MAX_DOCUMENT`].
///
/// `headers` are sent on the first request, and [`past_a_redirect`] says which follow a redirect.
/// `by` is when the request has to have ended, every redirect included ([`Bounded`]).
pub(super) fn get(url: &str, headers: &[(&str, &str)], by: Instant) -> io::Result<Response> {
    request(url, headers, "GET", |at| connect(at, by))
}

/// The same request without its body: the status and headers only.
///
/// For asking a question about a resource whose body is not wanted — whether the registry
/// challenges for a blob, which is a question about the 401 and its `www-authenticate`. Asking it
/// with `get` meant buffering whatever the server answered under the document cap, so a registry
/// that does *not* challenge answered `200` with the blob itself and every layer past four
/// megabytes was refused for being too large to hold: the probe read the thing it was only meant
/// to ask about. A body a `HEAD` carries no framing for is not read at all.
pub(super) fn head(url: &str, headers: &[(&str, &str)], by: Instant) -> io::Result<Response> {
    request(url, headers, "HEAD", |at| connect(at, by))
}

/// The headers a request still carries once a redirect has sent it to a host the registry chose.
///
/// `Accept` names the document formats sbx reads. Asked without it, a host that serves manifests may
/// answer in another format, or with one platform's manifest where the index was asked for. Named as
/// the header that crosses rather than by the credential that does not, so a header added to a
/// request later stays with the registry until it is listed here.
fn past_a_redirect<'a>(headers: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    headers
        .iter()
        .copied()
        .filter(|(name, _)| wire::header_name_eq(name, "accept"))
        .collect()
}

/// The answer a request's redirects end on.
struct Answer<S> {
    /// The URL that gave it: the one asked for, or where the last redirect led.
    from: String,
    status: u16,
    headers: Vec<(String, String)>,
    head: Vec<u8>,
    /// Positioned at the body.
    reader: BufReader<S>,
    /// Whether a redirect was followed to it ([`Response::redirected`]).
    redirected: bool,
}

/// Send `method` to `url` and follow its redirects to the answer that is none, each request over
/// the connection `connect` opens for it. Past the first the request goes to somewhere the registry
/// chose, so the caller's credential stays behind for good, wherever a later one leads.
fn follow<S: Read + Write>(
    url: &str,
    headers: &[(&str, &str)],
    method: &str,
    mut connect: impl FnMut(&Url) -> io::Result<S>,
) -> io::Result<Answer<S>> {
    let mut from = url.to_string();
    let onward = past_a_redirect(headers);
    let mut carry = headers;
    let mut redirected = false;
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_url(&from)?;
        check_request(&parsed, carry)?;
        let stream = connect(&parsed)?;
        let (status, headers, head, reader) = send(stream, &parsed, carry, method)?;
        let Some(location) = redirect_target(status, &headers, &from)? else {
            return Ok(Answer {
                from,
                status,
                headers,
                head,
                reader,
                redirected,
            });
        };
        from = location;
        carry = &onward;
        redirected = true;
    }
    Err(io::Error::other(format!(
        "more than {MAX_REDIRECTS} redirects starting at {url}"
    )))
}

/// The shared body of [`get`] and [`head`], parameterised by the method, so the header handling is
/// written once and the two cannot answer differently about a URL. `connect` is [`follow`]'s.
fn request<S: Read + Write>(
    url: &str,
    headers: &[(&str, &str)],
    method: &str,
    connect: impl FnMut(&Url) -> io::Result<S>,
) -> io::Result<Response> {
    let mut answer = follow(url, headers, method, connect)?;
    // A `HEAD` response describes a body it does not carry, so its `Content-Length` is the
    // entity's and reading anything would block on bytes the server never sends.
    let body = if method == "HEAD" {
        Vec::new()
    } else {
        read_body(&mut answer.reader, &answer.head, MAX_DOCUMENT)?
    };
    Ok(Response {
        status: answer.status,
        headers: answer.headers,
        body,
        redirected: answer.redirected,
    })
}

/// Fetch `url` and stream the body into `sink`, returning how many bytes were written.
///
/// For blobs, which are megabytes and must not be buffered. The caller verifies the digest as the
/// bytes pass, so nothing here decides whether the content was the right *content* — but the digest
/// is only known once the whole body has been written, so `cap` is what decides how much may be
/// written before that answer exists. Pass the length the caller expects when it knows one, and
/// [`MAX_STREAMED_BODY`] when it does not. `by` is as for [`get`].
pub(super) fn get_to_writer<W: Write>(
    url: &str,
    headers: &[(&str, &str)],
    sink: &mut W,
    cap: u64,
    by: Instant,
) -> io::Result<u64> {
    get_into(url, headers, sink, cap, |at| connect(at, by))
}

/// [`get_to_writer`], over the connections `connect` opens, as [`follow`] takes them.
fn get_into<S: Read + Write, W: Write>(
    url: &str,
    headers: &[(&str, &str)],
    sink: &mut W,
    cap: u64,
    connect: impl FnMut(&Url) -> io::Result<S>,
) -> io::Result<u64> {
    let mut answer = follow(url, headers, "GET", connect)?;
    if answer.status != 200 {
        let Answer { from, status, .. } = answer;
        return Err(io::Error::other(format!("{from} answered {status}")));
    }
    stream_body(&mut answer.reader, &answer.head, sink, cap)
}

/// Where a redirect points, absolute and checked, or `None` when the status is not one.
///
/// A `Location` that is a path is resolved against the current URL's origin, which is what a
/// registry sends for an in-registry hand-off, whatever its query holds. One that names a host and
/// no scheme (`//host/path`) keeps the scheme, which is https on every hop. The result goes back
/// through [`parse_url`] at the next iteration, so a redirect into `http://` is refused there rather
/// than followed.
fn redirect_target(
    status: u16,
    headers: &[(String, String)],
    current: &str,
) -> io::Result<Option<String>> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let location = headers
        .iter()
        .find(|(k, _)| wire::header_name_eq(k, "location"))
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| {
            io::Error::other(format!(
                "{} answered {status} with no Location",
                crate::diag::visible(current)
            ))
        })?;
    if let Some(named) = location.strip_prefix("//") {
        return Ok(Some(format!("https://{named}")));
    }
    if location.starts_with('/') {
        let origin = parse_url(current)?;
        return Ok(Some(format!("https://{}{location}", origin.authority)));
    }
    let is_scheme = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    match location.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => {
            Ok(Some(format!("https://{rest}")))
        }
        Some((scheme, _)) if is_scheme(scheme) => Err(io::Error::other(format!(
            "refusing a redirect from {} to {}: only https is followed",
            crate::diag::visible(current),
            crate::diag::visible(location)
        ))),
        _ => Err(io::Error::other(format!(
            "refusing a relative redirect from {} to {}",
            crate::diag::visible(current),
            crate::diag::visible(location)
        ))),
    }
}

/// Read a framed body into memory, refusing one that claims more than `cap`.
fn read_body<R: Read + std::io::BufRead>(
    reader: &mut R,
    head: &[u8],
    cap: u64,
) -> io::Result<Vec<u8>> {
    match wire::response_framing(head, "GET") {
        wire::BodyFraming::Empty => Ok(Vec::new()),
        wire::BodyFraming::Length(n) if n > cap => Err(io::Error::other(format!(
            "response body of {n} bytes exceeds the {cap}-byte cap"
        ))),
        wire::BodyFraming::Length(n) => {
            let mut buf = vec![0u8; usize::try_from(n).map_err(io::Error::other)?];
            reader.read_exact(&mut buf)?;
            Ok(buf)
        }
        wire::BodyFraming::Chunked => wire::read_chunked_body(reader, cap),
        wire::BodyFraming::ToEof => {
            let mut buf = Vec::new();
            reader.take(cap + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > cap {
                return Err(io::Error::other(format!(
                    "response body exceeds the {cap}-byte cap"
                )));
            }
            Ok(buf)
        }
    }
}

/// Copy a framed body to `sink` without buffering it, returning the byte count.
///
/// `cap` bounds every framing, including the one that announces its own length: a `Content-Length`
/// is the registry's claim, not a fact, so a body that overruns what the caller will accept is
/// refused here rather than after it has been written. The server chooses the framing, so leaving
/// either of the other two unbounded would leave the bound to the server as well.
fn stream_body<R: Read + std::io::BufRead, W: Write>(
    reader: &mut R,
    head: &[u8],
    sink: &mut W,
    cap: u64,
) -> io::Result<u64> {
    match wire::response_framing(head, "GET") {
        wire::BodyFraming::Empty => Ok(0),
        wire::BodyFraming::Length(n) => {
            if n > cap {
                return Err(body_over_cap(cap));
            }
            wire::copy_exact(reader, sink, n)?;
            Ok(n)
        }
        // Chunked is a framing, not content: the sink is handed the entity, so the size lines and
        // their CRLFs are stripped here rather than written through — a blob that arrived whole
        // would otherwise be reported as a digest mismatch.
        wire::BodyFraming::Chunked => stream_chunked_body(reader, sink, cap),
        wire::BodyFraming::ToEof => {
            // Nothing announces a length, so the bound is the caller's. Read one byte past the cap
            // to tell "exactly at the cap" from "over it": a body that reaches `cap + 1` is refused
            // whole rather than silently truncated into something whose digest would then be
            // reported as a mismatch.
            let n = io::copy(&mut reader.take(cap.saturating_add(1)), sink)?;
            if n > cap {
                return Err(body_over_cap(cap));
            }
            Ok(n)
        }
    }
}

/// The refusal every framing shares once a body passes what the caller will accept.
fn body_over_cap(cap: u64) -> io::Error {
    io::Error::other(format!(
        "the response body is larger than the {cap} bytes this fetch accepts"
    ))
}

/// Copy a `Transfer-Encoding: chunked` body to `sink`, stripping its framing as it goes.
///
/// [`wire::read_chunked_body`] answers the same question for a body held in memory, which is what
/// the buffered path wants and what a blob must not be: a layer is megabytes, so the chunks are
/// decoded one at a time here and written straight through. `cap` bounds the **decoded** length —
/// the bytes the caller receives — and a body that passes it is refused rather than truncated into
/// something whose digest would then be reported as a mismatch.
///
/// The framing is read by the pieces that decoder reads it with: the size line, the CRLF that
/// closes a chunk, and the trailer section through its blank line. This had its own, which took a
/// size with a sign or with Unicode blanks around it and a body that stopped after its zero chunk,
/// so a response one path refused could pass the other. Fails closed on malformed framing, named
/// as such; an error reading the connection is passed on as it came.
fn stream_chunked_body<R: Read + std::io::BufRead, W: Write>(
    reader: &mut R,
    sink: &mut W,
    cap: u64,
) -> io::Result<u64> {
    let malformed = |e: io::Error| match e.kind() {
        io::ErrorKind::InvalidData => {
            io::Error::other(format!("malformed chunked response body: {e}"))
        }
        _ => e,
    };
    let mut written: u64 = 0;
    loop {
        let size = wire::read_chunk_size_line(reader).map_err(malformed)?;
        if size == 0 {
            wire::read_chunked_trailers(reader).map_err(malformed)?;
            return Ok(written);
        }
        written = written
            .checked_add(size)
            .filter(|total| *total <= cap)
            .ok_or_else(|| body_over_cap(cap))?;
        wire::copy_exact(reader, sink, size)?;
        wire::read_chunk_crlf(reader).map_err(malformed)?;
    }
}

#[cfg(test)]
mod tests;

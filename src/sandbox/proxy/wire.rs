//! Low-level HTTP/1.1 wire parsing and byte plumbing for the proxy.
//!
//! Pure, self-contained helpers the CONNECT/MITM and cleartext paths share: request-head
//! parsing, request-line/authority splitting, byte-counting stream wrappers, and
//! chunked-transfer decoding. None of these touch the proxy's policy or connection state.
//!
//! One of them, [`is_connection_bound_challenge`], is read by the HTTP/2 plane as well. It answers
//! what an authentication challenge *means* rather than how a head is spelled, and both pools have
//! to answer it the same way, so it lives here once instead of on each side of the version split.

use super::*;

/// Whether the request head carries `Expect: 100-continue` (case-insensitive) — the client will
/// withhold its body until it sees a `100 Continue`, so the proxy answers one on the upstream's behalf.
pub(super) fn head_expects_continue(head: &Head) -> bool {
    head.headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue"))
}

/// Whether two header names denote the same header for stripping: case-insensitive, and
/// treating `_` and `-` as equivalent (some servers fold `X_API_KEY` onto `X-Api-Key`). So a
/// client cannot dodge the strip-and-replace with an alternate spelling of a header sbx injects.
///
/// The folding maps one byte to one byte, so two names of different lengths can never normalize
/// alike and the comparison is exact byte by byte. Normalizing into two buffers first — which is
/// what this did — answered the same question at the price of two heap allocations per call, on a
/// loop that runs once per client header per injected name of every forwarded request.
pub(crate) fn header_name_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && folded_header_name(a).eq(folded_header_name(b))
}

/// The bytes of `name` as [`header_name_eq`] compares them, for a caller that looks a header up
/// among many instead of comparing it with each.
pub(crate) fn folded_header_name(name: &str) -> impl Iterator<Item = u8> {
    name.bytes().map(|c| match c {
        b'_' => b'-',
        c => c.to_ascii_lowercase(),
    })
}

/// Parse a head's bytes into its request (or status) line and headers. A non-UTF-8 or empty head is
/// an error, and so is a head that opens with an obsolete line fold, one carrying a line with no
/// colon or a field with no name, or one whose field name is separated from its colon by
/// whitespace.
///
/// A line beginning with SP or HTAB is a **continuation** of the header above it (the obsolete line
/// folding of RFC 9112 §5.2), not a header of its own. Splitting it on `:` like any other line —
/// which is what this did — gave sbx a second view of the same head, and the response side has two
/// readers that must not disagree: `Content-Length: 5` written as a continuation of the header above
/// it framed the body for [`response_framing`] while [`rewrite_client_connection`], which already
/// reads a fold as a fold, relayed it to the cage as text inside that other header. A body two
/// parsers delimit differently is the response-side desync every other check on this path exists to
/// prevent — and after it, sbx would park the connection with the rest of the real body still on it.
/// Unfolded here instead, so every reader of a parsed head sees the one value the fold denotes; the
/// inspected planes reserialize what they parsed, so the upstream sees that same single line.
pub(super) fn parse_head(bytes: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("non-UTF-8 request head"))?;
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let request_line = lines.next().unwrap_or("").to_string();
    if request_line.is_empty() {
        return Err(invalid("empty request line"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if matches!(line.as_bytes().first(), Some(b' ' | b'\t')) {
            // A fold with nothing above it continues nothing. It is malformed rather than merely
            // obsolete, so it is refused rather than dropped: dropping it would leave sbx reading a
            // head some other parser still reads a header out of, which is the disagreement above.
            let Some((_, value)) = headers.last_mut() else {
                return Err(invalid("obsolete line fold before any header"));
            };
            if !value.is_empty() {
                value.push(' ');
            }
            value.push_str(trim_ows(line));
            continue;
        }
        // A field line is a name, a colon and a value (RFC 9112 §5). A line with no colon is where
        // a client's parser may stop reading fields — Python's `http.client` sees no field after
        // it — while a reader that skips it reads on, so the two would frame one response by
        // different fields. Refused, as the spellings below are.
        let Some((k, v)) = line.split_once(':') else {
            return Err(invalid("header line without a colon"));
        };
        // Whitespace between the field name and the colon is malformed (RFC 9112 §5.1), and
        // trimming it away — which is what this did — is what gives sbx a reading nobody else
        // owes it. On the request side that was harmless, since the head is written out again
        // from what was parsed; on the response side the head crosses to the cage as it
        // arrived, so sbx would frame the body by a `Content-Length` the cage's client reads as
        // something else, and then offer the connection for another request. Refused rather
        // than normalized, so both planes answer one head the same way.
        if k.ends_with([' ', '\t']) {
            return Err(invalid("whitespace before the field colon"));
        }
        // A name is a `token`, one character at least (RFC 9110 §5.1). An empty one is no header
        // a parser reads alike, and a request would carry it upstream written out again as such.
        if k.is_empty() {
            return Err(invalid("empty field name before the colon"));
        }
        headers.push((trim_ows(k).to_string(), trim_ows(v).to_string()));
    }
    Ok(Head {
        request_line,
        headers,
    })
}

/// A request made to a server of sbx's own, not to the proxy: its line, its headers, and how many
/// body bytes follow.
#[derive(Debug)]
pub(crate) struct ServedRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body_len: u64,
}

impl ServedRequest {
    /// The value of a header by case-insensitive name, or `None` when it is absent or given more
    /// than once: a server deciding on a header it was sent twice would be choosing which to
    /// believe.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let mut held = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name));
        match (held.next(), held.next()) {
            (Some((_, value)), None) => Some(value),
            _ => None,
        }
    }
}

/// Read `head` as a request to a server of sbx's own ([`ServedRequest`]), by the rules the proxy
/// reads one by: [`parse_head`] for its spelling, [`inspect_framing`] for a framing two parsers
/// could read apart. A body is framed by its length alone, so a chunked one is refused.
pub(crate) fn served_request(head: &[u8]) -> Result<ServedRequest, &'static str> {
    let head = parse_head(head).map_err(|_| "the request head does not read")?;
    let framing =
        inspect_framing(&head, false).map_err(|_| "the request's framing is not accepted")?;
    let (method, target) =
        request_line_parts(&head.request_line).ok_or("the request line does not read")?;
    Ok(ServedRequest {
        method,
        target,
        headers: head.headers,
        body_len: framing.body_len,
    })
}

/// Strip the optional whitespace a field value may be surrounded by: SP and HTAB, as RFC 9112 §5
/// defines `OWS`, and nothing else.
///
/// `str::trim` strips Unicode whitespace, so it also takes off U+00A0, U+3000 and their kin. No
/// recipient on the other side of the relay reads those bytes as whitespace — they are ordinary
/// `obs-text` in a field value — so trimming them here would give sbx a reading of a header that
/// nobody else owes it, which is the desync [`parse_chunk_size`] refuses the same laxity for.
fn trim_ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

/// Whether a comma-separated field value names `token`, each element read with its `OWS` taken
/// off ([`trim_ows`]) and nothing more: the one reading of every token list the proxy decides a
/// message's framing or its connection by (`Transfer-Encoding`, `Connection`, `Upgrade`).
///
/// These lists were read with `str::trim`, which [`parse_head`] had kept off the values. So a
/// response's `Transfer-Encoding: \u{a0}chunked` was framed as chunked and its connection kept for
/// the next request, while the cage's client, which reads a coding it does not know, waited for
/// the close; and `\u{a0}close`, `\u{a0}websocket` read as tokens no peer sees there.
pub(super) fn list_names(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|element| trim_ows(element).eq_ignore_ascii_case(token))
}

/// Whether a parsed head, a request's or a response's, carries a byte another parser could frame
/// the message by.
///
/// [`parse_head`] splits on CRLF *and* on a bare LF, so no LF survives into a name or a value. A lone
/// CR does — the trim only reaches the ends — and so does a NUL. Every inspected request is then
/// written out again by [`reserialize_request`], which emits each name
/// and value verbatim.
///
/// That re-serialization is what makes sbx's own reading of a request authoritative, and it is what
/// closes the ordinary smuggling desync: the upstream sees what sbx parsed, never what the client
/// framed. A byte the upstream's parser reads as a line break reopens it from inside a header sbx
/// wrote itself. The reach is not theoretical — it is how a process in the cage puts a second
/// `Authorization` in front of the one sbx strips and replaces, having never held the credential.
///
/// The rule is the one the HTTP/2 plane already gets for free, HPACK decoding into
/// `http::HeaderValue`: a byte must be HTAB, visible ASCII, or `obs-text`. Adopting it here is what
/// makes the same request refused on every plane rather than on one of the three.
///
/// A response head is not written out again: it crosses to the cage as it arrived, so the same
/// byte is where the cage's client and sbx would read two different heads. A response is relayed
/// rather than refused, so its two readers ([`response_framing`], [`response_keeps_alive`]) do not
/// refuse it: neither frames it, and neither offers its connection for another request.
pub(super) fn head_carries_control_byte(head: &Head) -> bool {
    carries_control_byte(&head.request_line)
        || head
            .headers
            .iter()
            .any(|(k, v)| carries_control_byte(k) || carries_control_byte(v))
}

/// Whether `s` carries a byte a request head may not: one below `0x20` other than HTAB, or DEL.
///
/// The one rule for a byte on a head, whoever wrote it. [`head_carries_control_byte`] applies it to
/// what a client sent; the values sbx adds itself — a resolved credential, a signer plugin's answer —
/// meet it where they are admitted, because the HTTP/1.1 planes write those out verbatim and only
/// the HTTP/2 plane's own header type would refuse one later.
pub(crate) fn carries_control_byte(s: &str) -> bool {
    s.bytes().any(|b| b != b'\t' && (b < 0x20 || b == 0x7f))
}

/// What a request's framing says, once every ambiguity a downstream parser could desync on has been
/// refused. See [`inspect_framing`].
pub(super) struct Framing {
    /// Whether the body arrives `Transfer-Encoding: chunked`, so its length is discovered by
    /// de-chunking rather than declared.
    pub(super) chunked: bool,
    /// The declared body length. Zero for a chunked request, which declares none, and zero for one
    /// that carries no body.
    pub(super) body_len: u64,
}

/// Why a request's framing was refused: the reason token that goes in the log and the
/// `X-Sbx-Egress-Reason` header, and the sentence that goes in the body. Both static, because both
/// are about the *shape* of the request rather than about anything in it.
pub(super) struct FramingRefusal {
    pub(super) reason: &'static str,
    pub(super) detail: &'static str,
}

/// Read a request's framing, refusing every ambiguity that could desync a downstream parser.
///
/// **One function for every inspected plane**, and that is the point rather than a tidiness. This
/// check was written out three times, once per plane, and the copies drifted: a bare CR reached two
/// planes after being refused on the third, and the reason tokens diverged for years — each divergence
/// found later, by someone looking, rather than by the code refusing to hold two answers.
///
/// What legitimately differs is `forwards_chunked`. The two inspected planes de-chunk a `chunked`
/// body and re-frame it with a synthesized `Content-Length`, so no CL/TE ambiguity reaches the
/// upstream; the cleartext plane forwards no chunked framing at all and refuses the coding outright.
/// The refusal is the same token either way, since the caller's question is the same one, and only
/// the sentence changes.
pub(super) fn inspect_framing(
    head: &Head,
    forwards_chunked: bool,
) -> Result<Framing, FramingRefusal> {
    if head_carries_control_byte(head) {
        return Err(FramingRefusal {
            reason: "bad-request:control-char",
            detail: super::CONTROL_BYTE_DETAIL,
        });
    }
    // The one control byte a field value may carry, and a request line may not: a recipient is free
    // to split the line on any blank (RFC 9112 3), and one that does ends the method or the target at
    // the tab this proxy read as a byte of it.
    if head.request_line.contains('\t') {
        return Err(FramingRefusal {
            reason: "bad-request:control-char",
            detail: "the request line carries a tab, which another parser could read as the end of \
                     the method or of the target, so it is refused rather than forwarded",
        });
    }
    // Counted before the first value is read, on the same terms as `Content-Length` and `Host`
    // below. RFC 9112 6.1 has a sender apply the chunked coding at most once, so two of these
    // headers is a framing the request states twice and this proxy would answer from one of them.
    // Nothing desyncs today, because an inspected request is de-chunked and re-framed with a
    // synthesized `Content-Length` and neither header is forwarded: the reason to refuse it is that
    // this function is the one place a framing ambiguity is named, and reading the first of two is
    // not naming it. `count` is already what the two neighbours use.
    if head.count("transfer-encoding") > 1 {
        return Err(FramingRefusal {
            reason: "bad-request:dup-transfer-encoding",
            detail: "the request carries a duplicated Transfer-Encoding header",
        });
    }
    let chunked = match head.header("transfer-encoding") {
        Some(v) if forwards_chunked && v.eq_ignore_ascii_case("chunked") => true,
        Some(_) => {
            return Err(FramingRefusal {
                reason: "bad-request:transfer-encoding",
                detail: if forwards_chunked {
                    "the request carries a Transfer-Encoding coding other than `chunked`, which \
                     this egress proxy does not forward"
                } else {
                    "the request carries a Transfer-Encoding, which this cleartext path does not \
                     forward"
                },
            });
        }
        None => false,
    };
    if head.count("content-length") > 1 {
        return Err(FramingRefusal {
            reason: "bad-request:dup-content-length",
            detail: "the request carries a duplicated Content-Length header",
        });
    }
    if head.count("host") > 1 {
        return Err(FramingRefusal {
            reason: "bad-request:dup-host",
            detail: "the request carries a duplicated Host header",
        });
    }
    // Known up front only for a Content-Length-framed request; a chunked one's length is discovered
    // by the de-chunker, so nothing is parsed for it here.
    let body_len = match head.header("content-length").filter(|_| !chunked) {
        Some(v) => content_length(v).ok_or(FramingRefusal {
            reason: "bad-request:invalid-content-length",
            detail: "the Content-Length header is not a valid number",
        })?,
        None => 0,
    };
    Ok(Framing { chunked, body_len })
}

/// A `Content-Length` field value as the grammar defines it: `1*DIGIT`, surrounded by optional
/// whitespace and nothing else. `None` for everything else, including the forms Rust's integer
/// parser accepts and HTTP does not.
///
/// The surrounding whitespace is `OWS` and nothing more — see [`trim_ows`], which is why this does
/// not reach for `str::trim`.
///
/// The sign is the one that matters. `"+5"` parses as `5` in Rust, so the proxy would read a
/// five-byte body and forward the header **as written**; a server that rejects the sign and reads
/// the message as bodiless then takes those five bytes as the head of the next request on a
/// connection the pool may hand to another request. That is request smuggling, from a header the
/// proxy itself normalized away the ambiguity of everywhere else.
fn content_length(value: &str) -> Option<u64> {
    let digits = trim_ows(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The method and target of a request line, requiring exactly the three tokens RFC 9112 §3 defines
/// (`method SP request-target SP HTTP-version`).
///
/// Split on **SP**, never on Unicode whitespace, and that distinction is the whole guard:
/// `split_whitespace` ends a token at U+00A0, U+0085, U+1680, U+2000‥U+200A, U+2028/9, U+202F,
/// U+205F and U+3000, which an origin server treats as ordinary request-target bytes: it splits the
/// line on SP, or on the ASCII blanks, and never on those. HTAB is the byte servers read
/// differently, so a line carrying one is refused by [`inspect_framing`] rather than split either
/// way.
///
/// That matters here and not in most proxies because the tunneled and WebSocket-upgrade planes
/// forward the client's request line **verbatim**: [`reserialize_request`] copies
/// `head.request_line`, and only the cleartext and absolute-form planes rebuild it from what was
/// parsed. So a target read here as `/v1/public` and by the upstream as
/// `/v1/public\u{a0}/../../admin` is exactly the smuggling desync this module's re-serialization
/// exists to close, arriving through the one field it does not rewrite — and the verdict, the path
/// rules and the credential scoping are all decided on a path the request never goes to. Splitting
/// the way the peer splits is what keeps sbx's reading of the line and the upstream's the same
/// reading.
///
/// An empty token, and a fourth one, are refused rather than ignored: a request-target cannot carry
/// a raw space, so either means a line no two parsers will agree on. Both callers answer a `None`
/// with `400`, so the strictness fails closed.
pub(super) fn request_line_parts(line: &str) -> Option<(String, String)> {
    let mut it = line.split(' ');
    let method = it.next().filter(|t| !t.is_empty())?;
    let target = it.next().filter(|t| !t.is_empty())?;
    it.next().filter(|t| !t.is_empty())?; // the HTTP-version token must be present
    if it.next().is_some() {
        return None;
    }
    Some((method.to_string(), target.to_string()))
}

/// Whether a request line declares `HTTP/1.1` — the version whose connections persist by default,
/// and so the question every connection-reuse decision asks of the client's leg.
///
/// Split on **SP**, for the reason [`request_line_parts`] gives at length: `split_whitespace` also
/// ends a token at HTAB and at U+00A0, U+2000‥U+200A, U+3000 and the rest, while an origin server
/// splits the line on SP alone. That is not academic for this field. `request_line_parts` admits
/// `GET /a\u{a0}HTTP/1.1 X` as three SP tokens whose version is `X`, and `split_whitespace` reads
/// `HTTP/1.1` out of the *target* — so the proxy would park a connection for reuse that the
/// upstream declared it would not keep, and hand a later request a leg the origin considers closed.
///
/// One definition because three callers ask it (the tunneled request, the absolute-form plane, and
/// [`Head::keeps_alive`](super::Head)); a fourth added later inherits the split rather than copying
/// the wrong one.
pub(super) fn request_line_is_http11(line: &str) -> bool {
    request_line_version(line) == Some("HTTP/1.1")
}

/// The version token of a request line, read on SP as an origin server reads it.
///
/// The same split, for the two planes that rebuild the line rather than ask about it: a forward
/// and a cleartext request are reserialized with their own version, and reading it with
/// `split_whitespace` finds `HTTP/1.1` inside a *target* carrying a Unicode space. The line they
/// rebuild would then declare a version the caller never sent. `None` where the line has no third
/// token, which the parse upstream of both callers has already refused.
pub(super) fn request_line_version(line: &str) -> Option<&str> {
    line.split(' ').nth(2)
}

/// The method token of a request line, on the same split and for the same reason.
pub(super) fn request_line_method(line: &str) -> Option<&str> {
    line.split(' ').next()
}

/// The host and port a CONNECT line names, the port required: the `Host` header's reading
/// ([`request_authority`]) of the same grammar, so the line that opens a tunnel and the header
/// that is bound to it cannot read one string two ways.
///
/// It had its own, and took what the header refused: `[good.com]:443` as `good.com`, `+443` as
/// 443, and `::1:443` cut at its last `:`, and port 0, which no rule can write and a `:*` rule
/// then admitted.
pub(super) fn connect_authority(target: &str) -> Option<(String, u16)> {
    match request_authority(target)? {
        (host, Some(port)) => Some((host, port)),
        (_, None) => None,
    }
}

/// The host and port a request's `Host` header, or an HTTP/2 `:authority`, names: the host in the
/// one spelling a verdict is taken against ([`allowlist::canonical_host`]), and the port, `None`
/// when none is written. `None` for a value that names no request host.
///
/// Read to the grammar every reader of a request's authority shares
/// ([`allowlist::split_request_authority`]), rather than by taking off whatever looks like a port,
/// which is what this did. The difference is the value that crosses: the header is forwarded as
/// the client wrote it, so a reading that throws part of it away authorizes one string and relays
/// another. `[good.com]evil.test` was read as `good.com`, and a port too large for sixteen bits
/// was taken off as though it were one. The host must be one the supervisor accepts
/// ([`allowlist::is_request_host`]), which leaves no room for userinfo.
pub(super) fn request_authority(value: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = allowlist::split_request_authority(value).ok()?;
    let host = allowlist::canonical_host(host);
    allowlist::is_request_host(&host).then_some((host, port))
}

/// Whether a request's `Host` header, or an HTTP/2 stream's `:authority`, is bound to the
/// connection it arrived on: it names `host`, and `port` when it names a port at all.
///
/// One definition for every plane that asks, because the string sbx authorizes is the string it
/// forwards: the HTTP/1.1 planes relay the header as written, and h2 re-emits the authority whole.
/// The planes used to answer apart. The HTTP/1.1 check compared the host alone, so `good.com:8443`
/// on a tunnel opened to port 443 passed there and was refused on HTTP/2, while the HTTP/2 check
/// let a port too large to parse through as though none were written. A port that differs is
/// refused because a front end that routes on `host:port` would take the request somewhere the
/// verdict never looked; a port that is absent is not, since a client on the scheme's default
/// port omits it. Userinfo (`victim.example@grpc.test`) names no host here: RFC 9113 §8.3.1 makes
/// an `:authority` carrying it malformed for an intermediary to relay, and an edge that reads the
/// segment before the `@` would route on it.
pub(super) fn authority_bound_to(value: &str, host: &str, port: u16) -> bool {
    request_authority(value)
        .is_some_and(|(named, named_port)| named == host && named_port.is_none_or(|p| p == port))
}

/// Whether the server name a client sent in its TLS handshake names `host`, the host its CONNECT
/// opened the tunnel to, as [`connect_authority`] read it.
///
/// One definition for the two planes that terminate the client's TLS, HTTP/1.1 and HTTP/2. The
/// leaf sbx presents is minted for that name, so a name that is not the tunnel's host is a
/// certificate for one host on a tunnel authorized for another, which is domain fronting. The name
/// is compared in the one spelling a verdict is taken against ([`allowlist::canonical_host`]), and
/// a handshake that sent none names nothing.
pub(super) fn sni_bound_to(sni: Option<&str>, host: &str) -> bool {
    sni.is_some_and(|name| allowlist::canonical_host(name) == host)
}

/// A `Read` adapter that adds every byte it yields to a shared counter — the live byte total the flow
/// registry exposes for `sbx net live`. Wrapping the *reader* (not the fd) is what lets one counter
/// cover the inspected L7/cleartext plaintext streams and the raw L4 splice uniformly. On the splice
/// path this means `io::copy` no longer sees two bare fds, so it cannot take the kernel `splice(2)`
/// fast-path std uses for socket→socket copies (falling back to a userspace loop). This is a deliberate
/// trade: continuous byte accounting is the whole point of the live view for exactly the durable
/// `tcp://` tunnels — a count only at close would read zero for a whole active SSH/download. The
/// inspected L7/cleartext/WebSocket pumps are already userspace, so they pay nothing extra.
pub(super) struct CountingReader<R> {
    inner: R,
    counter: Arc<AtomicU64>,
}

impl<R> CountingReader<R> {
    pub(super) fn new(inner: R, counter: Arc<AtomicU64>) -> Self {
        CountingReader { inner, counter }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// A `Write` adapter that adds every byte it accepts to a shared counter (the write-side twin of
/// [`CountingReader`]).
pub(super) struct CountingWriter<W> {
    inner: W,
    counter: Arc<AtomicU64>,
}

impl<W> CountingWriter<W> {
    pub(super) fn new(inner: W, counter: Arc<AtomicU64>) -> Self {
        CountingWriter { inner, counter }
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The read-budget adapter, from the module that owns it.
///
/// Re-exported rather than imported at each use because both planes here read a head through it;
/// the broker's frame reader takes the same adapter from the same place, so the rule about what a
/// socket timeout does not bound is written once and every reader is held to it the same way.
pub(super) use crate::sandbox::deadline::Deadlined;

/// How much the relay moves per read/write on the inspected path.
///
/// Sized by measurement rather than by habit. On a loopback upstream the inspected relay moved
/// ~1300 MiB/s at 8 KiB and ~1490 MiB/s at 64 KiB, while the raw L4 splice — which does not use this
/// buffer — stayed flat across both, so the gain is the syscall count falling and not the machine
/// drifting. Going larger buys little: what remains is the TLS record work either side of the copy,
/// which no chunk size removes. Heap-held rather than a stack array, so a connection thread's frame
/// does not grow with it.
pub(super) const RELAY_CHUNK: usize = 64 * 1024;

/// Copy exactly `n` bytes from `r` to `w`; a short read is an error (a truncated body).
///
/// Bounded by size, and in time only read by read: the readers handed in carry the socket's
/// per-read timeout and no deadline for the whole body, so a peer that sends a byte just inside
/// each timeout holds this thread, and its connection slot, for as long as it keeps sending. The
/// slots are the launch's own (`[network] max_connections`), so what a slow body exhausts is its
/// own session's proxy. The chunked path has the same property, said at [`TRAILER_LINES_MAX`].
///
/// An interrupted read is taken again, as [`read_full`] and `read_exact` take one: it moved no
/// byte. The cleartext and absolute-form planes hand in their client socket itself, which carries a
/// read timeout, and a read on such a socket fails with `EINTR` when the process is stopped and
/// continued, with no signal handler installed (signal(7)); handed back, it would end the copy with
/// the body cut short. A reader behind rustls never hands one back, rustls taking the read again.
pub(crate) fn copy_exact<R: Read, W: Write>(r: &mut R, w: &mut W, mut n: u64) -> io::Result<()> {
    let mut buf = vec![0u8; RELAY_CHUNK];
    while n > 0 {
        let want = n.min(buf.len() as u64) as usize;
        let got = match r.read(&mut buf[..want]) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if got == 0 {
            return Err(invalid("request body shorter than Content-Length"));
        }
        w.write_all(&buf[..got])?;
        n -= got as u64;
    }
    Ok(())
}

/// The most one chunk-size line (or one trailer line) may be before it is refused. A chunk-size
/// line is a hex count plus optional `;extensions`; a trailer is one header — both are short, so 8
/// KiB is generous. Without this bound a bare `read_until` would buffer an arbitrarily long
/// no-newline flood *before* any size check, letting an in-cage client force unbounded host-side
/// allocation (this proxy runs outside the cage's cgroup) — the same footgun `read_head_buffered`
/// caps.
pub(super) const CHUNK_LINE_MAX: u64 = 8 * 1024;

/// The most trailer lines a chunked body may carry after its zero chunk.
///
/// [`CHUNK_LINE_MAX`] bounds each line and nothing bounded their *number*, so a cage that sent
/// `0\r\n` and then an endless stream of `x: y\r\n` held a proxy thread in that loop for as long as
/// it kept writing, holding a `ctx.conns` token with it. No read timeout fires against a peer that
/// writes continuously, and these bytes are discarded rather than forwarded — so the loop could
/// run forever over content nothing would ever read.
///
/// A count, not a deadline, and the difference is worth naming: neither production caller of
/// [`read_chunked_body`] hands in a [`Deadlined`] reader (`forward.rs` wraps the client socket in a
/// plain `BufReader`, and the held-body path takes the caller's), so the whole chunked body — data
/// and trailers alike — is bounded by size and not by time. Bounding the count ends the unbounded
/// loop, which is this defect; a slow drip is a property of the body path as a whole and is not
/// closed here.
const TRAILER_LINES_MAX: usize = 64;

/// De-chunk a `Transfer-Encoding: chunked` body into one buffer, fail-closed on malformed framing
/// (a non-hex chunk size, a short data read, a missing trailing CRLF, a body that ends before its
/// last line) or a body over the caller's ceiling. A request's caller re-frames the result with a
/// synthesized `Content-Length`
/// (stripping `Transfer-Encoding`), so the upstream receives one unambiguous Content-Length and no
/// TE — no CL/TE request-smuggling ambiguity can reach it. Trailers after the zero chunk are read
/// and discarded (the proxy does not forward them; they are not part of any secret-tripwire path).
pub(crate) fn read_chunked_body<R: BufRead>(r: &mut R, cap: u64) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let size = read_chunk_size_line(r)?;
        if size == 0 {
            read_chunked_trailers(r)?;
            return Ok(buf);
        }
        // `checked_add` so a crafted `ffffffffffffffff` (u64::MAX) size cannot overflow the running
        // total and slip past the cap (which would then panic in `resize`/the slice below).
        let start = buf.len();
        if (start as u64)
            .checked_add(size)
            .is_none_or(|total| total > cap)
        {
            return Err(invalid("chunked request body exceeds the proxy cap"));
        }
        buf.resize(start + size as usize, 0);
        r.read_exact(&mut buf[start..])?;
        read_chunk_crlf(r)?;
    }
}

/// Read the CRLF that closes a chunk's data, refusing anything else in its place.
pub(crate) fn read_chunk_crlf<R: Read>(r: &mut R) -> io::Result<()> {
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf)?;
    if crlf != *b"\r\n" {
        return Err(invalid("chunk data not followed by CRLF"));
    }
    Ok(())
}

/// Read the trailer section that follows the zero chunk, through the blank line that ends the
/// body: each line bounded ([`CHUNK_LINE_MAX`]) and their number bounded ([`TRAILER_LINES_MAX`]).
///
/// The blank line is required. A body that stops after the zero chunk, or inside a trailer line,
/// ended before its last line, and the two readers that decode a body refuse it alike, as
/// [`FramedBody`] reports the same wire as not having ended where its framing said. Both decoders
/// accepted it, each with its own grammar, while the relay reported it unframed.
pub(crate) fn read_chunked_trailers<R: BufRead>(r: &mut R) -> io::Result<()> {
    for _ in 0..=TRAILER_LINES_MAX {
        let line = read_line_bounded(r, CHUNK_LINE_MAX)?;
        if !line.ends_with(b"\n") {
            return Err(invalid("chunked body ended before its last line"));
        }
        if strip_eol(&line).is_empty() {
            return Ok(());
        }
    }
    Err(invalid("chunked trailer section too long"))
}

/// Read one `\n`-terminated line, bounded to `max` bytes, its terminator counted (a no-newline
/// flood over the bound is a hard error, not unbounded buffering — mirrors `read_head_buffered`).
/// Returns the line including its terminator; an empty return means EOF before any byte.
///
/// The terminator counts toward `max` here as it does in [`FramedBody`]'s own line reader, so the
/// two readers of a chunked body's lines refuse one at the same length.
pub(super) fn read_line_bounded<R: BufRead>(r: &mut R, max: u64) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    // +1 so a line of exactly `max` bytes, its terminator included, is told from a longer one.
    let n = r.take(max + 1).read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(line);
    }
    if line.len() as u64 > max {
        return Err(invalid("chunked framing line too long"));
    }
    Ok(line)
}

/// Read one chunk-size line (hex, optionally followed by `;extensions`), parse the size, and
/// require a CRLF/LF terminator so an EOF mid-line is a malformed-body error, not a silent short
/// read. The line is length-bounded (see [`read_line_bounded`]).
pub(crate) fn read_chunk_size_line<R: BufRead>(r: &mut R) -> io::Result<u64> {
    let line = read_line_bounded(r, CHUNK_LINE_MAX)?;
    if line.is_empty() {
        return Err(invalid("chunked body ended before a chunk size"));
    }
    parse_chunk_size(&line)
}

/// Parse the size out of one already-read chunk-size line (hex, optionally followed by
/// `;extensions`), requiring a CRLF/LF terminator so a line cut short by an EOF is a malformed-body
/// error rather than a silent short read. Split out from [`read_chunk_size_line`] so a relay that
/// must forward the line verbatim can parse the copy it already holds.
///
/// The size field is `1*HEXDIG` and nothing else (RFC 9112 §7.1), checked byte by byte rather than
/// handed to Rust's integer parser, which accepts more than the grammar does. This is the same
/// refusal [`content_length`] makes and for the same reason, so the two framing readers cannot be
/// laxer than one another: `+a` parses as ten there too, and `str::trim` strips not only SP and
/// HTAB but U+00A0 and U+3000, so `\u{a0}a` read as ten while an origin server reads those bytes
/// as part of the size and refuses the line.
///
/// The consequence is sharper here than for a header. [`FramedBody`] relays the size line to the
/// cage **verbatim** while framing the body from its own reading of it, so a laxity is sbx and
/// the cage's HTTP client deciding where the message ends from two grammars over the same
/// bytes. Refusing the field is what fails closed: the caller degrades to a close-delimited
/// relay instead of leaving the connection at a position the two disagree about.
pub(super) fn parse_chunk_size(line: &[u8]) -> io::Result<u64> {
    if !line.ends_with(b"\n") {
        return Err(invalid("chunk size line has no line terminator"));
    }
    let s = strip_eol(line);
    let size_field = match s.iter().position(|&b| b == b';') {
        Some(i) => &s[..i],
        None => s,
    };
    if size_field.is_empty() || !size_field.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid("chunk size is not hexadecimal"));
    }
    // ASCII hex digits by the check above, so this conversion cannot fail and the parse sees
    // exactly the digits: no sign, no padding, nothing `trim` would have taken off.
    let size_str =
        std::str::from_utf8(size_field).map_err(|_| invalid("chunk size is not ASCII"))?;
    u64::from_str_radix(size_str, 16).map_err(|_| invalid("chunk size does not fit in 64 bits"))
}

/// Read a response head from a buffered reader, **tolerantly**: like [`read_head_buffered`], but an
/// upstream that closes, errors, or floods past `max` before the blank-line terminator yields what
/// was read with `complete = false` instead of failing. The response path relays whatever the
/// upstream managed to send and lets the relay end on the EOF that follows, so a truncated head must
/// stay a truncated relay here and not become a hard error the client never sees the reason for.
/// Bytes past the head stay in the reader.
pub(crate) fn read_response_head<R: BufRead>(r: &mut R, max: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    loop {
        let start = buf.len();
        // Cap each line at the remaining budget (+1 to detect overflow), for the reason
        // `read_head_buffered` does: a bare `read_until` would buffer an arbitrarily long
        // no-newline flood before any size check could run.
        let budget = (max - start + 1) as u64;
        match (&mut *r).take(budget).read_until(b'\n', &mut buf) {
            // EOF, or a read error/timeout: hand back what arrived and let the caller relay it.
            Ok(0) | Err(_) => return (buf, false),
            Ok(_) => {}
        }
        if buf.len() > max {
            return (buf, false);
        }
        if is_blank_line(&buf[start..]) {
            return (buf, true);
        }
    }
}

/// Whether `line`, its ending included, is the empty one that ends a response's head.
fn is_blank_line(line: &[u8]) -> bool {
    matches!(line, b"\r\n" | b"\n")
}

/// Where the head of the response `bytes` opens with ends, for a reader that holds what follows it
/// as well: where [`read_response_head`] ends it, or `None` where that one finds no end.
pub(super) fn response_head_end(bytes: &[u8]) -> Option<usize> {
    let mut end = 0;
    bytes.split_inclusive(|&b| b == b'\n').find_map(|line| {
        end += line.len();
        is_blank_line(line).then_some(end)
    })
}

/// Where an HTTP/1.1 response body ends, decided from the response head (RFC 9112 §6.3).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum BodyFraming {
    /// The message has no body at all, whatever its head declares: a `1xx`, a `204` or a `304`, or
    /// any response to a `HEAD`. Such a head routinely carries a `Content-Length` describing the
    /// entity that *would* have been sent — reading that many bytes would block forever on a body
    /// the server never sends, so the status wins over the length.
    Empty,
    /// Exactly this many bytes follow the head.
    Length(u64),
    /// The body is a chain of sized chunks ending at the terminal zero-size chunk and its trailers.
    Chunked,
    /// The end of the message cannot be determined from the head, so relay until the upstream
    /// closes. Either the head genuinely delimits by close (no length, no coding), or it is
    /// ambiguous: a duplicated or unparsable `Content-Length`, a final coding other than `chunked`,
    /// both framings at once, or a control byte the cage's client may split the head by
    /// ([`head_carries_control_byte`]). Ambiguity **degrades to this rather than failing** — the
    /// forced `Connection: close` makes a close-delimited relay correct, and it is exactly what this
    /// path did before it framed anything, so framing can shorten the wait but never truncate a
    /// response it merely failed to understand.
    ToEof,
}

/// Decide where a response body ends, from its head bytes and the method that asked for it.
///
/// The order is the specification's and the first match wins: a bodiless status, then
/// `Transfer-Encoding`, then `Content-Length`, then close-delimited. Anything unparsable or
/// ambiguous, a head carrying a control byte included, yields [`BodyFraming::ToEof`] — this
/// decides how long to *read*, never what to forward, so an undecidable head costs a
/// close-delimited relay and not a refusal.
pub(crate) fn response_framing(head: &[u8], request_method: &str) -> BodyFraming {
    let status = parse_status_code(head);
    if request_method.eq_ignore_ascii_case("head")
        || matches!(status, Some(204) | Some(304))
        || matches!(status, Some(c) if (100..200).contains(&c))
    {
        return BodyFraming::Empty;
    }
    let Ok(parsed) = parse_head(head) else {
        return BodyFraming::ToEof;
    };
    // A bare CR or a NUL is where two readers may part ways on which fields a head holds: the bytes
    // an inspected request is refused for ([`inspect_framing`]). What the upstream meant by them is
    // undecidable, so the body is delimited by the close.
    if head_carries_control_byte(&parsed) {
        return BodyFraming::ToEof;
    }
    let te = parsed.count("transfer-encoding");
    let cl = parsed.count("content-length");
    if te > 0 {
        // Both framings at once is the classic desync ambiguity, and more than one coding field
        // leaves which one is final undetermined. Neither is decidable here.
        if te > 1 || cl > 0 {
            return BodyFraming::ToEof;
        }
        let final_coding = parsed
            .header("transfer-encoding")
            .and_then(|codings| codings.rsplit(',').next())
            .unwrap_or("");
        return if list_names(final_coding, "chunked") {
            BodyFraming::Chunked
        } else {
            BodyFraming::ToEof
        };
    }
    if cl > 1 {
        return BodyFraming::ToEof;
    }
    match parsed.header("content-length").and_then(content_length) {
        Some(n) => BodyFraming::Length(n),
        None => BodyFraming::ToEof,
    }
}

/// Whether a relayed response leaves its connection able to carry a further request. Read entirely
/// off the head the upstream sent, and false unless every one of four conditions holds:
///
///   - the protocol version persists: HTTP/1.1 does by default, HTTP/1.0 only when it asks to;
///   - no `close` token in `Connection` — that token is the upstream announcing this is the last
///     response it will serve on the connection;
///   - no `WWW-Authenticate` naming a **connection-bound** scheme
///     ([`is_connection_bound_challenge`]). Those bind an authenticated identity to the TCP
///     connection rather than to the request, so handing the connection to a later request would
///     hand it an authentication state it never asked for and cannot see. A proxy that injects
///     credentials of its own has no business blurring that line;
///   - no control byte anywhere in the head ([`head_carries_control_byte`]). The head crosses to
///     the cage as it arrived, and such a byte is where the cage's client and sbx may read two
///     different heads, so where the message ends is not known on the client's side.
///
/// A head that will not parse is not reusable either: an unreadable head is exactly the case where
/// nothing about the connection's state is known. Nor is one whose status line carries no status
/// code the grammar reads ([`parse_status_code`]): the code is what says whether the response has a
/// body at all, so without one where the message ends is a guess, and a client reading the grammar
/// refuses the line sbx would otherwise have framed by its headers.
pub(super) fn response_keeps_alive(head: &[u8]) -> bool {
    if parse_status_code(head).is_none() {
        return false;
    }
    let Ok(parsed) = parse_head(head) else {
        return false;
    };
    if head_carries_control_byte(&parsed) {
        return false;
    }
    // A repeated `Connection` is legal (each carries its own token list), so every one is read.
    let connection_token = |tok: &str| {
        parsed
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .any(|(_, v)| list_names(v, tok))
    };
    if connection_token("close") {
        return false;
    }
    let connection_bound_auth = parsed
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
        .any(|(_, v)| is_connection_bound_challenge(v));
    if connection_bound_auth {
        return false;
    }
    match parsed.request_line.split(' ').next().unwrap_or("") {
        "HTTP/1.1" => true,
        "HTTP/1.0" => connection_token("keep-alive"),
        _ => false,
    }
}

/// Whether one `WWW-Authenticate` value names a scheme that binds an authenticated identity to the
/// **connection** rather than to the request: `NTLM` or `Negotiate`.
///
/// Both of the proxy's connection pools ask this, and neither may answer it differently. The
/// HTTP/1.1 pool refuses to park such a connection ([`response_keeps_alive`]); the HTTP/2 tunnel
/// stops sharing one, since a stream that inherited the connection would inherit an identity it
/// never asked for and cannot see. Adding a third scheme changes what an authenticated connection
/// is, so it is one edit here rather than one per protocol version.
///
/// A single header value may carry several challenges separated by commas, and a challenge's scheme
/// is its first token, so the value is split before each leading token is read.
pub(super) fn is_connection_bound_challenge(value: &str) -> bool {
    value.split(',').any(|challenge| {
        let scheme = challenge.split_whitespace().next().unwrap_or("");
        scheme.eq_ignore_ascii_case("ntlm") || scheme.eq_ignore_ascii_case("negotiate")
    })
}

/// A response head rewritten as the **client** should see it: every `Connection` and `Keep-Alive`
/// header dropped, and a single `Connection: close` put back before the terminator.
///
/// The two legs of a forwarded request have independent connection lifetimes, and this is what keeps
/// them from being mistaken for one. Whether the upstream leg is held open for a later request and
/// whether the client's is are separate decisions, and passing the upstream's answer through as if
/// it were the client's would invite the client to send a second request into a socket already
/// closing: an idempotent one is silently retried, doubling the very traffic the reuse was meant to
/// save, and a `POST` simply fails. `Connection` is hop-by-hop, so setting it is the proxy's to do —
/// exactly as it already is on the request side. This is the writing half of that: the reading half
/// is [`response_keeps_alive`], and a plane that keeps its client leg calls neither.
///
/// A head with no blank-line terminator comes back untouched: there is nothing well-formed to
/// rewrite, and synthesizing a terminator would fabricate a head the upstream never sent.
pub(super) fn force_close_in_head(head: &[u8]) -> Vec<u8> {
    rewrite_client_connection(head, b"Connection: close\r\n")
}

/// The twin of [`force_close_in_head`] for a client leg that will carry another request: the same
/// drop of every `Connection` and `Keep-Alive` the upstream sent, with sbx's own answer put back.
///
/// Replacing rather than passing through is what keeps the two legs' hop parameters from being
/// mistaken for one. An upstream's `Keep-Alive: timeout=60` describes the upstream's socket; relayed
/// unchanged it would tell the client it has a minute on a tunnel sbx holds for `idle`, and a client
/// that believed it would send its next request into a connection already gone. `idle` is the
/// launch's own bound (`[network] idle_timeout`), so what is announced is what will be honored.
pub(super) fn offer_reuse_in_head(head: &[u8], idle: Duration) -> Vec<u8> {
    let replacement = format!(
        "Connection: keep-alive\r\nKeep-Alive: timeout={}\r\n",
        idle.as_secs()
    );
    rewrite_client_connection(head, replacement.as_bytes())
}

/// Drop every `Connection`, `Keep-Alive` and `Proxy-Connection` header from a response head and put
/// `replacement` back in their place, just before the terminator — the shared body of the two
/// rewrites above.
///
/// `Proxy-Connection` is the non-standard hop header a proxy-aware client sends and some servers
/// echo. It describes a hop that ended at sbx, so relaying it tells the cage about a connection it
/// does not have — the same reason the other two are replaced rather than passed through. The h2
/// rebuild already dropped it (`forbidden_response_header`), and this was the one header where the
/// two versions of "strip what is hop-by-hop" disagreed.
fn rewrite_client_connection(head: &[u8], replacement: &[u8]) -> Vec<u8> {
    let (rewritten, terminated) = drop_headers(head, replacement, |name| {
        [&b"connection"[..], b"keep-alive", b"proxy-connection"]
            .iter()
            .any(|hop| name.eq_ignore_ascii_case(hop))
    });
    if terminated { rewritten } else { head.to_vec() }
}

/// The header sbx names its own refusals by, in the spelling a comparison without case needs.
pub(super) const REFUSAL_REASON: &str = "x-sbx-egress-reason";

/// Drop [`REFUSAL_REASON`] from a response head an upstream sent. The header tells the agent that
/// the answer is sbx's own, so an upstream that sets it would have its answer read as a refusal of
/// the policy, and an agent told of one asks for the policy to be widened.
///
/// It is dropped wherever a client may read it: from a head the upstream never finished, which some
/// take for whole when the connection closes, and from behind a carriage return that ends no line,
/// where some start another. Such a return is written as a space, as RFC 9112 §2.2 has a recipient
/// do before it forwards one, so no client reads a header there that this proxy read as the rest of
/// a value.
pub(super) fn without_refusal_reason(head: &[u8]) -> Vec<u8> {
    let mut head = head.to_vec();
    for at in 0..head.len() {
        if head[at] == b'\r' && head.get(at + 1) != Some(&b'\n') {
            head[at] = b' ';
        }
    }
    let (kept, _) = drop_headers(&head, b"", |name| {
        name.eq_ignore_ascii_case(REFUSAL_REASON.as_bytes())
    });
    kept
}

/// `head` without the headers whose name `dropped` picks, their continuation lines included, and
/// with `replacement` written before the blank line that ends it, and whether there is one: without
/// it, nothing says where the head ends, and `replacement` is not written.
///
/// A line that opens with a blank continues the header before it. Right after the status line there
/// is none, and some clients read such a line as a header of its own: it is one here too.
fn drop_headers(
    head: &[u8],
    replacement: &[u8],
    dropped: impl Fn(&[u8]) -> bool,
) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(head.len() + replacement.len());
    let mut lines = head.split_inclusive(|&b| b == b'\n');
    match lines.next() {
        // The status line is not a header; it is copied through verbatim.
        Some(status) => out.extend_from_slice(status),
        None => return (Vec::new(), false),
    }
    // Dropping a header written over several lines (the obsolete line folding) means dropping its
    // continuations too, or the fold would silently re-attach to whichever header now precedes it.
    let mut dropping = false;
    let mut follows_a_header = false;
    let mut terminated = false;
    for line in lines {
        let bare = strip_eol(line);
        if bare.is_empty() {
            out.extend_from_slice(replacement);
            out.extend_from_slice(line);
            terminated = true;
            break;
        }
        if follows_a_header && matches!(bare.first(), Some(b' ' | b'\t')) {
            if dropping {
                continue;
            }
        } else {
            follows_a_header = true;
            let name = bare
                .split(|&b| b == b':')
                .next()
                .unwrap_or(&[])
                .trim_ascii();
            dropping = dropped(name);
            if dropping {
                continue;
            }
        }
        out.extend_from_slice(line);
    }
    (out, terminated)
}

/// The framing state machine's position inside a response body.
enum BodyState {
    /// Nothing left to read. `as_framed` separates the two ways a body arrives here: `true` when it
    /// ended exactly where the head said it would (a bodiless status, the declared length consumed,
    /// the blank line closing a chunked body's trailers), `false` when the upstream stopped
    /// mid-message. Both end the relay identically — the cage gets the bytes that did arrive — but
    /// only the first leaves the connection positioned at the start of whatever comes next.
    Done { as_framed: bool },
    /// This many declared bytes are still outstanding.
    Length(u64),
    /// At the start of a chunk-size line.
    ChunkSize,
    /// Inside a chunk's data, this many bytes from its end.
    ChunkData(u64),
    /// At the CRLF that closes a chunk's data.
    ChunkCrlf,
    /// Past the terminal zero chunk, reading trailer lines until the blank one.
    ChunkTrailers,
    /// Relay whatever comes until the upstream closes.
    ToEof,
}

/// A reader over one response body that **ends where the message ends**.
///
/// It yields the upstream's bytes verbatim — chunk-size lines and trailers included — and simply
/// reports EOF at the end of the framed message instead of waiting for the socket to close. So every
/// consumer stacked on top of it (the byte counter, the capture tee, the reflection masking) is
/// unchanged, and so is what the cage receives; only the moment the proxy stops reading moves.
///
/// Malformed framing discovered mid-body **degrades to [`BodyState::ToEof`]** rather than erroring:
/// by then some bytes are already relayed, and cutting the response would turn an upstream's framing
/// bug into a truncation the cage blames on sbx. The bytes that revealed the problem are relayed too,
/// so the degraded path is byte-for-byte the close-delimited relay this code did before it framed.
pub(super) struct FramedBody<R> {
    inner: R,
    state: BodyState,
    /// Framing bytes read ahead of the caller's request that still have to be relayed verbatim: one
    /// chunk-size line, one data-closing CRLF, or one trailer. Bounded by [`CHUNK_LINE_MAX`]; chunk
    /// *data* never passes through here, so a large body costs nothing extra.
    pending: Vec<u8>,
    at: usize,
}

impl<R: BufRead> FramedBody<R> {
    pub(super) fn new(inner: R, framing: &BodyFraming) -> Self {
        let state = match framing {
            BodyFraming::Empty => BodyState::Done { as_framed: true },
            BodyFraming::Length(n) => BodyState::Length(*n),
            BodyFraming::Chunked => BodyState::ChunkSize,
            BodyFraming::ToEof => BodyState::ToEof,
        };
        Self {
            inner,
            state,
            pending: Vec::new(),
            at: 0,
        }
    }

    /// Whether the body ended **exactly where its framing said it would**, leaving the reader
    /// positioned at the start of whatever the connection carries next.
    ///
    /// This is a check of the terminal state, not a flag raised along the way, and that is what
    /// makes it safe to build on: a relay abandoned part-way — a client that went away mid-body, a
    /// read that errored — leaves the machine inside `Length`/`ChunkData`, so it answers `false`
    /// without any caller having to remember to say so. Reaching [`BodyState::Done`] is not the
    /// answer either: the machine also lands there when the upstream stops mid-message, which ends
    /// the relay the same way but leaves the connection at an unknown position. A body delimited by
    /// the close is never framed, so it never qualifies.
    pub(super) fn ended_as_framed(&self) -> bool {
        matches!(self.state, BodyState::Done { as_framed: true })
    }

    /// Read one framing line, returning its bytes whether or not it was terminated. An untermined
    /// or over-long line is a malformed body, and the caller degrades — but it must still relay what
    /// was consumed, so the bytes come back either way.
    fn framing_line(&mut self) -> (Vec<u8>, bool) {
        let mut line = Vec::new();
        let complete = match (&mut self.inner)
            .take(CHUNK_LINE_MAX + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => false,
            Ok(_) => line.len() as u64 <= CHUNK_LINE_MAX && line.ends_with(b"\n"),
        };
        (line, complete)
    }
}

impl<R: BufRead> Read for FramedBody<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            // Framing bytes always leave first, so the relay stays in wire order.
            if self.at < self.pending.len() {
                let n = (self.pending.len() - self.at).min(out.len());
                out[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
                self.at += n;
                if self.at == self.pending.len() {
                    self.pending.clear();
                    self.at = 0;
                }
                return Ok(n);
            }
            if out.is_empty() {
                return Ok(0);
            }
            match self.state {
                BodyState::Done { .. } => return Ok(0),
                BodyState::ToEof => return self.inner.read(out),
                BodyState::Length(0) => {
                    self.state = BodyState::Done { as_framed: true };
                    return Ok(0);
                }
                BodyState::Length(n) => {
                    let want = n.min(out.len() as u64) as usize;
                    let got = self.inner.read(&mut out[..want])?;
                    if got == 0 {
                        // The upstream closed before its declared length. Ending here hands the cage
                        // the bytes that did arrive followed by a clean close, which is what a
                        // close-delimited relay did with the same truncation.
                        self.state = BodyState::Done { as_framed: false };
                        return Ok(0);
                    }
                    self.state = BodyState::Length(n - got as u64);
                    return Ok(got);
                }
                BodyState::ChunkSize => {
                    let (line, complete) = self.framing_line();
                    let size = complete.then(|| parse_chunk_size(&line).ok()).flatten();
                    self.state = match size {
                        Some(0) => BodyState::ChunkTrailers,
                        Some(n) => BodyState::ChunkData(n),
                        None if line.is_empty() => BodyState::Done { as_framed: false },
                        None => BodyState::ToEof,
                    };
                    self.pending = line;
                }
                BodyState::ChunkData(0) => self.state = BodyState::ChunkCrlf,
                BodyState::ChunkData(n) => {
                    let want = n.min(out.len() as u64) as usize;
                    let got = self.inner.read(&mut out[..want])?;
                    if got == 0 {
                        self.state = BodyState::Done { as_framed: false };
                        return Ok(0);
                    }
                    self.state = BodyState::ChunkData(n - got as u64);
                    return Ok(got);
                }
                BodyState::ChunkCrlf => {
                    let mut crlf = [0u8; 2];
                    let n = read_full(&mut self.inner, &mut crlf)?;
                    self.state = if n == 2 && crlf == *b"\r\n" {
                        BodyState::ChunkSize
                    } else if n == 0 {
                        BodyState::Done { as_framed: false }
                    } else {
                        BodyState::ToEof
                    };
                    self.pending = crlf[..n].to_vec();
                }
                BodyState::ChunkTrailers => {
                    let (line, complete) = self.framing_line();
                    if !complete {
                        self.state = if line.is_empty() {
                            BodyState::Done { as_framed: false }
                        } else {
                            BodyState::ToEof
                        };
                    } else if strip_eol(&line).is_empty() {
                        self.state = BodyState::Done { as_framed: true };
                    }
                    self.pending = line;
                }
            }
        }
    }
}

/// Fill `buf` as far as the reader allows, returning how many bytes arrived — a short count means
/// the stream ended there. Unlike `read_exact`, a truncation is a fact to relay, not an error.
///
/// An interrupted read is retried here, as `read_exact` retries one, rather than handed back. The
/// bytes already read are in `buf` and nowhere else, so a caller that retried would start after
/// them: the `\r` of a chunk's closing CRLF went missing from the relay, and the CRLF check then
/// read the bytes after it instead.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// Drop a trailing `\r\n` (or a lone `\n`) from a line read with `read_until(b'\n')`.
pub(super) fn strip_eol(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    if end > 0 && line[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && line[end - 1] == b'\r' {
        end -= 1;
    }
    &line[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hop headers dropped from a relayed response head are the same set on both versions.
    ///
    /// `Proxy-Connection` is the non-standard hop header a proxy-aware client sends and some servers
    /// echo back. It described a hop that ended at sbx, and relaying it told the cage about a
    /// connection it does not hold — which is exactly why `Connection` and `Keep-Alive` are replaced
    /// rather than passed on. The h2 rebuild dropped all three; this one dropped two, and that was
    /// the only header where the two spellings of "strip what is hop-by-hop" disagreed.
    #[test]
    fn a_relayed_response_head_drops_the_same_hop_headers_the_h2_rebuild_does() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Connection: keep-alive\r\n\
                     Keep-Alive: timeout=60\r\nConnection: keep-alive\r\nX-Kept: yes\r\n\r\n";
        let out = String::from_utf8(force_close_in_head(head)).expect("ascii");

        for gone in [
            "Proxy-Connection",
            "Keep-Alive: timeout",
            "Connection: keep-alive",
        ] {
            assert!(
                !out.contains(gone),
                "`{gone}` must not reach the cage: {out}"
            );
        }
        assert!(
            out.contains("Connection: close"),
            "sbx's own answer is put back: {out}"
        );
        assert!(
            out.contains("X-Kept: yes"),
            "an ordinary header is untouched: {out}"
        );
        assert!(
            out.contains("Content-Length: 0"),
            "and so is the framing: {out}"
        );
    }

    /// Read a whole framed body, returning the bytes the relay would forward.
    fn framed(head: &[u8], method: &str, wire: &[u8]) -> Vec<u8> {
        let framing = response_framing(head, method);
        let mut body =
            FramedBody::new(io::BufReader::new(io::Cursor::new(wire.to_vec())), &framing);
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        out
    }

    /// Read a whole framed body and report whether it ended where its framing said it would.
    fn framed_verdict(head: &[u8], method: &str, wire: &[u8]) -> bool {
        let framing = response_framing(head, method);
        let mut body =
            FramedBody::new(io::BufReader::new(io::Cursor::new(wire.to_vec())), &framing);
        body.read_to_end(&mut Vec::new()).unwrap();
        body.ended_as_framed()
    }

    #[test]
    fn a_body_that_ends_where_its_framing_said_reports_so() {
        // The three ways a message can legitimately end. Each is followed on the wire by bytes that
        // do not belong to it, which is the situation the verdict exists for: they are exactly what a
        // reused connection would go on to read.
        for (head, method, wire) in [
            (
                &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
                "GET",
                &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"[..],
                "GET",
                &b"helloHTTP/1.1 200 OK\r\n\r\n"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                "GET",
                &b"5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"[..],
            ),
        ] {
            assert!(
                framed_verdict(head, method, wire),
                "a complete message must report itself framed: {:?}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn a_message_the_upstream_cut_short_is_not_reported_as_framed() {
        // Every one of these ends the relay at the same place a complete message would — the cage
        // gets the bytes that arrived and a clean close. What separates them is where the connection
        // is left, and that is the whole point of asking: a truncated message leaves it nowhere
        // knowable, so it must never be handed to another request.
        for (head, wire, what) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"[..],
                &b"hello"[..],
                "a body shorter than its declared length",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                &b"5\r\nhel"[..],
                "a chunk cut inside its data",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                &b"5\r\nhello\r\n"[..],
                "a chunked body with no terminal chunk",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                &b"5\r\nhello\r\n0\r\n"[..],
                "a terminal chunk whose trailers never end",
            ),
        ] {
            assert!(
                !framed_verdict(head, "GET", wire),
                "{what} must not report itself framed"
            );
        }
    }

    #[test]
    fn a_close_delimited_body_is_never_reported_as_framed() {
        // Nothing in the head says where this ends, so the relay reads to the close. There is no
        // "after" on such a connection to be positioned at.
        assert!(!framed_verdict(b"HTTP/1.1 200 OK\r\n\r\n", "GET", b"hello"));
    }

    #[test]
    fn a_body_abandoned_part_way_is_not_reported_as_framed() {
        // The verdict is read off the terminal state rather than raised along the way, so a relay
        // that stops early — a client that went away mid-body — answers `false` on its own, with no
        // caller having to notice and say so.
        let mut body = FramedBody::new(
            io::BufReader::new(io::Cursor::new(b"hello world".to_vec())),
            &BodyFraming::Length(11),
        );
        let mut some = [0u8; 5];
        body.read_exact(&mut some).unwrap();
        assert!(
            !body.ended_as_framed(),
            "a body still mid-message is not framed-complete"
        );
    }

    /// The header sbx names its own refusals by is dropped from a head an upstream sent, in any
    /// case, folded over several lines, or in a head cut short, and nothing else of the head
    /// changes. Behind a carriage return that ends no line, or on a line that continues another
    /// header, it is part of the value it is written in, and that is how it crosses.
    #[test]
    fn an_upstreams_own_refusal_reason_is_dropped_from_its_head() {
        for (sent, kept) in [
            (
                "HTTP/1.1 403 Forbidden\r\nX-Sbx-Egress-Reason: denied-default\r\n\
                 Connection: close\r\n\r\n",
                "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
            ),
            (
                "HTTP/1.1 200 OK\r\nEtag: x\r\nx-sbx-egress-reason: denied-\r\n default\r\n\r\n",
                "HTTP/1.1 200 OK\r\nEtag: x\r\n\r\n",
            ),
            (
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n",
            ),
            (
                "HTTP/1.1 403 Forbidden\r\nX-Sbx-Egress-Reason: denied-default\r\nA: b\r\n",
                "HTTP/1.1 403 Forbidden\r\nA: b\r\n",
            ),
            (
                "HTTP/1.1 403 Forbidden\r\nX-Sbx-Egress-Reason: denied",
                "HTTP/1.1 403 Forbidden\r\n",
            ),
            ("HTTP/1.1 403 Forb", "HTTP/1.1 403 Forb"),
            (
                "HTTP/1.1 403 Forbidden\r\n X-Sbx-Egress-Reason: denied\r\n more\r\nA: b\r\n\r\n",
                "HTTP/1.1 403 Forbidden\r\nA: b\r\n\r\n",
            ),
            (
                "HTTP/1.1 403 Forbidden\r\n\rX-Sbx-Egress-Reason: denied\r\nA: b\r\n\r\n",
                "HTTP/1.1 403 Forbidden\r\nA: b\r\n\r\n",
            ),
            (
                "HTTP/1.1 403 Forbidden\r\nA: b\r\n X-Sbx-Egress-Reason: denied\r\n\r\n",
                "HTTP/1.1 403 Forbidden\r\nA: b\r\n X-Sbx-Egress-Reason: denied\r\n\r\n",
            ),
            ("", ""),
            (
                "HTTP/1.1 403 No\rway\r\nA: b\rX-Sbx-Egress-Reason: denied-default\r\n\r\n",
                "HTTP/1.1 403 No way\r\nA: b X-Sbx-Egress-Reason: denied-default\r\n\r\n",
            ),
            (
                "HTTP/1.1 403 Forbidden\r\nA: b\r",
                "HTTP/1.1 403 Forbidden\r\nA: b ",
            ),
        ] {
            assert_eq!(
                String::from_utf8(without_refusal_reason(sent.as_bytes())).unwrap(),
                kept
            );
        }
    }

    #[test]
    fn a_head_rewritten_for_the_client_carries_exactly_one_connection_close() {
        let out = force_close_in_head(
            b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\
              Content-Length: 5\r\n\r\n",
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
            "the upstream's persistence headers give way to a single close"
        );
    }

    #[test]
    fn rewriting_a_head_drops_a_folded_headers_continuation_lines_too() {
        // Obsolete line folding: dropping only a folded header's first line would leave its
        // continuation attached to whatever header now precedes it, silently corrupting that one.
        let out = force_close_in_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive,\r\n te\r\nEtag: x\r\n\r\n",
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nEtag: x\r\nConnection: close\r\n\r\n"
        );
    }

    /// The same defect as the fold above, in a second spelling, and on the side where the head is
    /// not written out again.
    ///
    /// `Content-Length : 5` is malformed: RFC 9112 §5.1 admits no whitespace between a field name
    /// and its colon, and says a recipient must reject such a message. Splitting on the colon and
    /// trimming the name -- which is what this did -- gave sbx a clean `content-length` nobody else
    /// need agree with. It framed the body at five bytes, announced the connection reusable, and
    /// relayed the malformed line to the cage verbatim, since a response head crosses as it
    /// arrived. Whatever the cage's client makes of that line, it is not what sbx made of it, and
    /// the bytes after the fifth are then read as the head of the next response.
    ///
    /// The request side never had this: a request is reserialized from what sbx parsed, so the
    /// upstream sees sbx's reading and not the client's spelling. Refusing here is stricter than
    /// that normalization, and it is the posture the framing readers already take -- an unreadable
    /// head delimits by close, which is correct rather than merely safe.
    #[test]
    fn whitespace_before_a_field_colon_is_refused_rather_than_trimmed_away() {
        let spaced = &b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\n"[..];
        assert!(
            parse_head(spaced).is_err(),
            "a name separated from its colon is not a name"
        );
        assert!(
            matches!(response_framing(spaced, "GET"), BodyFraming::ToEof),
            "the body must delimit by close, not by a length only sbx reads"
        );
        assert!(
            !response_keeps_alive(spaced),
            "and a connection nothing is known about is not offered for another request"
        );

        // A horizontal tab is the other spelling of the same thing.
        assert!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length\t: 5\r\n\r\n").is_err(),
            "HTAB before the colon is whitespace too"
        );

        // What stays legal: whitespace *after* the colon is the ordinary optional whitespace of
        // RFC 9112 §5, and a value's own internal spaces are its own.
        let ok = parse_head(b"HTTP/1.1 200 OK\r\nX-Note:   a b  \r\nContent-Length: 5\r\n\r\n")
            .expect("optional whitespace after the colon is not this");
        assert_eq!(ok.header("x-note"), Some("a b"));
        assert!(matches!(
            response_framing(
                b"HTTP/1.1 200 OK\r\nX-Note:   a b  \r\nContent-Length: 5\r\n\r\n",
                "GET"
            ),
            BodyFraming::Length(5)
        ));

        // And the request side refuses it too, rather than normalizing it away: one answer per
        // head, whichever plane asked.
        assert!(
            parse_head(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length : 5\r\n\r\n").is_err(),
            "a request head carries the same rule"
        );
    }

    /// A line with no colon, and a field with no name, are refused like the spelling above.
    ///
    /// A field line is a name, a colon and a value. A client may stop reading fields at a line with
    /// no colon: Python's `http.client` sees no field after it, so a `Content-Length` below it
    /// frames nothing there and the client reads to the close, while a reader that skipped the line
    /// framed the body by that length and offered the connection for another request. An empty name
    /// is no token either, and a request would carry it upstream written out again.
    #[test]
    fn a_field_line_without_a_colon_or_a_name_is_refused() {
        let response =
            |line: &str| format!("HTTP/1.1 200 OK\r\n{line}\r\nContent-Length: 5\r\n\r\n");
        let request = |line: &str| {
            format!("POST / HTTP/1.1\r\nHost: h\r\n{line}\r\nContent-Length: 5\r\n\r\n")
        };
        let well_formed = response("X-Note: v");
        assert!(matches!(
            response_framing(well_formed.as_bytes(), "GET"),
            BodyFraming::Length(5)
        ));
        assert!(response_keeps_alive(well_formed.as_bytes()));
        assert!(parse_head(request("X-Note: v").as_bytes()).is_ok());
        for line in ["nonsense", ": v", ":v"] {
            let head = response(line);
            assert!(
                parse_head(head.as_bytes()).is_err(),
                "{line:?}: a response head carrying it is read"
            );
            assert!(
                matches!(response_framing(head.as_bytes(), "GET"), BodyFraming::ToEof),
                "{line:?}: the body is framed by a length the cage's client may not read"
            );
            assert!(
                !response_keeps_alive(head.as_bytes()),
                "{line:?}: the connection is offered for another request"
            );
            assert!(
                parse_head(request(line).as_bytes()).is_err(),
                "{line:?}: a request head carrying it is read"
            );
        }
    }

    #[test]
    fn a_folded_header_is_unfolded_rather_than_read_as_a_header_of_its_own() {
        // The two readers of one head have to agree. `rewrite_client_connection` reads a leading
        // SP/HTAB line as the continuation it is, so what the cage is handed here is an `X-Note`
        // whose value happens to contain the text `Content-Length: 5`. Framing the body by that
        // length would leave sbx reading five bytes of a body the cage delimits some other way —
        // and then parking the connection with the rest of the real body still on it.
        let folded = &b"HTTP/1.1 200 OK\r\nX-Note: hi\r\n Content-Length: 5\r\n\r\n"[..];
        assert!(
            matches!(response_framing(folded, "GET"), BodyFraming::ToEof),
            "a head whose only length is folded delimits by close, as the head relayed to the \
             cage does"
        );
        let parsed = parse_head(folded).unwrap();
        assert_eq!(
            parsed.header("x-note"),
            Some("hi Content-Length: 5"),
            "the fold belongs to the value above it"
        );
        assert_eq!(
            parsed.count("content-length"),
            0,
            "a folded line is not a header of its own"
        );

        // Not "refuse every head": an ordinary length still frames the body it declares.
        assert!(
            matches!(
                response_framing(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "GET"),
                BodyFraming::Length(5)
            ),
            "an unfolded Content-Length frames as it always did"
        );

        // A fold with nothing above it continues nothing, and both response readers fail closed.
        let orphan = &b"HTTP/1.1 200 OK\r\n Content-Length: 5\r\n\r\n"[..];
        assert!(parse_head(orphan).is_err(), "a fold opens no head");
        assert!(
            matches!(response_framing(orphan, "GET"), BodyFraming::ToEof),
            "an unreadable head delimits by close"
        );
        assert!(
            !response_keeps_alive(orphan),
            "and leaves a connection nothing is known about"
        );
    }

    #[test]
    fn an_unterminated_head_is_returned_untouched_rather_than_completed() {
        // Synthesizing the terminator would fabricate a head the upstream never sent.
        let cut = &b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"[..];
        assert_eq!(force_close_in_head(cut), cut);
    }

    #[test]
    fn a_response_states_whether_its_connection_survives_it() {
        for (head, reusable, what) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
                true,
                "HTTP/1.1 persists by default",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"[..],
                false,
                "an explicit close ends the connection",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\n\r\n"[..],
                false,
                "a close among several tokens still ends it",
            ),
            (
                &b"HTTP/1.0 200 OK\r\n\r\n"[..],
                false,
                "HTTP/1.0 does not persist unless it asks to",
            ),
            (
                &b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n"[..],
                true,
                "HTTP/1.0 asking to persist",
            ),
            (
                &b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\n\r\n"[..],
                false,
                "NTLM binds the identity to the connection",
            ),
            (
                &b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate, Basic realm=\"x\"\r\n\r\n"[..],
                false,
                "so does Negotiate, wherever it sits in the challenge list",
            ),
            (
                &b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n"[..],
                true,
                "a request-scoped scheme leaves the connection alone",
            ),
            (&b"not a response at all\r\n\r\n"[..], false, "an unparsable head knows nothing"),
        ] {
            assert_eq!(
                response_keeps_alive(head),
                reusable,
                "{what}: {:?}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn a_bodiless_status_ends_at_the_head_whatever_length_it_declares() {
        // The trap this exists for: `204`, `304` and a response to `HEAD` routinely carry a
        // `Content-Length` describing the entity that *would* have been sent. Reading that many
        // bytes waits forever on a body no server will send, so the status has to win. The wire
        // below holds the NEXT message's bytes — if any of them are consumed, the rule did not hold.
        for (head, method) in [
            (
                &b"HTTP/1.1 204 No Content\r\nContent-Length: 100\r\n\r\n"[..],
                "GET",
            ),
            (
                &b"HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n"[..],
                "GET",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"[..],
                "HEAD",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"[..],
                "head",
            ),
            (
                &b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                "GET",
            ),
        ] {
            assert!(
                matches!(response_framing(head, method), BodyFraming::Empty),
                "{method} {}",
                String::from_utf8_lossy(head)
            );
            assert_eq!(
                framed(head, method, b"NOT-THE-BODY"),
                b"",
                "{method}: a bodiless response must consume nothing"
            );
        }
    }

    #[test]
    fn a_content_length_body_ends_at_the_declared_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        assert!(matches!(
            response_framing(head, "GET"),
            BodyFraming::Length(5)
        ));
        // Exactly the declared count is relayed and the trailing bytes — a smuggled second response
        // on a socket the proxy would otherwise keep draining — are left untouched.
        assert_eq!(framed(head, "GET", b"hello"), b"hello");
        assert_eq!(
            framed(head, "GET", b"helloHTTP/1.1 200 OK\r\n\r\nsmuggled"),
            b"hello"
        );
        // An upstream that closes before its declared length hands over what did arrive, as a
        // close-delimited relay did with the same truncation — not an error the cage cannot read.
        assert_eq!(framed(head, "GET", b"hel"), b"hel");
    }

    #[test]
    fn a_chunked_body_is_relayed_verbatim_and_ends_at_the_terminal_chunk() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            response_framing(head, "GET"),
            BodyFraming::Chunked
        ));
        // Verbatim: the size lines, the CRLFs and the trailers all reach the client unchanged — the
        // proxy learns where the body ends without re-writing a byte of it.
        let wire = b"5\r\nhello\r\n3\r\n mo\r\n0\r\nX-T: v\r\n\r\nAFTER";
        assert_eq!(
            framed(head, "GET", wire),
            b"5\r\nhello\r\n3\r\n mo\r\n0\r\nX-T: v\r\n\r\n"
        );
        // No trailers is the common shape, and the terminal chunk still ends it.
        assert_eq!(
            framed(head, "GET", b"2\r\nhi\r\n0\r\n\r\nAFTER"),
            b"2\r\nhi\r\n0\r\n\r\n"
        );
        // A chunk extension is part of the size line and rides along untouched.
        assert_eq!(
            framed(head, "GET", b"2;a=b\r\nhi\r\n0\r\n\r\n"),
            b"2;a=b\r\nhi\r\n0\r\n\r\n"
        );
    }

    #[test]
    fn malformed_chunked_framing_degrades_to_the_close_rather_than_truncating() {
        // The rule the increment turns on: framing decides how long to READ, never what to forward.
        // A body that stops being decodable mid-stream falls back to relaying until the upstream
        // closes — which is what this path did before it framed anything — so an upstream's framing
        // bug can never become a truncation the cage blames on sbx.
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let wire = b"5\r\nhello\r\nNOTHEX\r\nrest of it";
        assert_eq!(framed(head, "GET", wire), wire);
        // Same for a chunk whose data is not followed by the CRLF the framing requires.
        let wire = b"5\r\nhelloXXtail";
        assert_eq!(framed(head, "GET", wire), wire);
    }

    #[test]
    fn an_undecidable_head_relays_until_the_upstream_closes() {
        // Every shape here leaves the end of the message undetermined, so each must relay to EOF —
        // the pre-framing behaviour — instead of guessing a length.
        for head in [
            // Nothing declared at all: genuinely close-delimited.
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            // Both framings at once is the classic desync ambiguity.
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            // Two codings: which one is final is undetermined.
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            // A final coding other than `chunked` delimits nothing.
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            // A duplicated or unparsable length is not a length.
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: not-a-number\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"[..],
        ] {
            assert!(
                matches!(response_framing(head, "GET"), BodyFraming::ToEof),
                "{}",
                String::from_utf8_lossy(head)
            );
            assert_eq!(
                framed(head, "GET", b"everything until the close"),
                b"everything until the close",
                "{}",
                String::from_utf8_lossy(head)
            );
        }
        // `chunked` as the final coding of a list still frames.
        assert!(matches!(
            response_framing(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                "GET"
            ),
            BodyFraming::Chunked
        ));
    }

    /// A token in a list is read with its `OWS` taken off and nothing else, on every list a
    /// message's framing or its connection is decided by: a blank a peer reads as part of the
    /// token is part of it here too.
    #[test]
    fn a_framing_token_is_read_with_only_its_ows_taken_off() {
        let response = |field: &str| format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n");
        let request = |field: &str| {
            parse_head(format!("POST / HTTP/1.1\r\nHost: h\r\n{field}\r\n\r\n").as_bytes()).unwrap()
        };
        for coding in ["chunked", " chunked\t", "gzip, chunked", "gzip,\tCHUNKED"] {
            let head = response(&format!("Transfer-Encoding: {coding}"));
            assert!(
                matches!(
                    response_framing(head.as_bytes(), "GET"),
                    BodyFraming::Chunked
                ),
                "`{coding}` ends in chunked"
            );
        }
        for coding in ["\u{a0}chunked", "chunked\u{a0}", "gzip,\u{3000}chunked"] {
            let head = response(&format!("Transfer-Encoding: {coding}"));
            assert!(
                matches!(response_framing(head.as_bytes(), "GET"), BodyFraming::ToEof),
                "`{coding}` does not end in chunked"
            );
            let refused = inspect_framing(&request(&format!("Transfer-Encoding: {coding}")), true);
            assert!(
                refused.is_err_and(|r| r.reason == "bad-request:transfer-encoding"),
                "`{coding}` is not a coding this proxy forwards"
            );
        }
        let keeps = |value: &str| {
            let field = format!("Connection: {value}\r\nContent-Length: 0");
            response_keeps_alive(response(&field).as_bytes())
        };
        assert!(!keeps("close") && !keeps("keep-alive,\tclose"));
        assert!(keeps("\u{a0}close"), "`\u{a0}close` is not the close token");
        let asks_to_keep = |value: &str| request(&format!("Connection: {value}")).keeps_alive();
        assert!(!asks_to_keep("close") && !asks_to_keep("te,\tclose"));
        assert!(asks_to_keep("\u{a0}close"), "nor in a request");
    }

    #[test]
    fn a_head_this_proxy_cannot_parse_frames_nothing() {
        // Non-UTF-8 header bytes relay fine today; deciding they are unframeable keeps them relaying.
        let head = b"HTTP/1.1 200 OK\r\nX: \xff\xfe\r\n\r\n";
        assert!(matches!(response_framing(head, "GET"), BodyFraming::ToEof));
        assert_eq!(framed(head, "GET", b"body bytes"), b"body bytes");
    }

    #[test]
    fn read_response_head_leaves_a_body_that_shared_the_head_s_read() {
        // The wiring hazard of the whole change: the buffered reader pulls body bytes off the socket
        // while reading the head, so the body must be read from IT. One `Cursor` hands the head and
        // the body over in a single read, exactly as one TCP segment carrying both would.
        let mut src = io::BufReader::new(io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world".to_vec(),
        ));
        let (head, complete) = read_response_head(&mut src, 16 * 1024);
        assert!(complete);
        let framing = response_framing(&head, "GET");
        let mut out = Vec::new();
        FramedBody::new(src, &framing)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(
            out, b"hello world",
            "the body buffered alongside the head must not be lost"
        );
    }

    #[test]
    fn framing_survives_a_reader_that_dribbles_one_byte_at_a_time() {
        // A socket splits where it likes: every state of the machine must survive being fed one byte
        // per read, including mid-size-line and mid-trailer.
        struct Dribble(io::Cursor<Vec<u8>>);
        impl Read for Dribble {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if out.is_empty() {
                    return Ok(0);
                }
                self.0.read(&mut out[..1])
            }
        }
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let mut src = io::BufReader::with_capacity(1, Dribble(io::Cursor::new(wire.to_vec())));
        let (head, complete) = read_response_head(&mut src, 16 * 1024);
        assert!(complete);
        assert_eq!(
            head,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        let mut out = Vec::new();
        FramedBody::new(src, &response_framing(&head, "GET"))
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"5\r\nhello\r\n0\r\n\r\n");
    }

    #[test]
    fn parse_head_rejects_a_non_utf8_or_empty_head() {
        assert!(
            parse_head(&[0xff, 0xfe]).is_err(),
            "a non-UTF-8 head is refused"
        );
        assert!(parse_head(b"").is_err());
        assert!(
            parse_head(b"\r\n").is_err(),
            "an empty request line is refused"
        );
    }

    /// The exact rule, and where it comes from.
    ///
    /// First the vector, because the check only makes sense next to it: a bare CR is *not* a line
    /// break to [`parse_head`], so it lands whole inside a header value and is written back out
    /// verbatim. Then the rule, pinned side by side against `http::HeaderValue` — the validation the
    /// HTTP/2 plane performs for free when HPACK decodes a header. Every byte this refuses is a byte
    /// that plane already refuses, and every byte it allows is one that plane allows, so the same
    /// request is turned down whichever way into the cage it came.
    #[test]
    fn a_head_carrying_a_byte_another_parser_could_break_a_line_on_is_recognized() {
        let parsed =
            parse_head(b"GET / HTTP/1.1\r\nX-Note: a\rAuthorization: Bearer smuggled\r\n\r\n")
                .unwrap();
        assert_eq!(
            parsed.headers,
            vec![(
                "X-Note".to_string(),
                "a\rAuthorization: Bearer smuggled".to_string()
            )],
            "a bare CR is one header value here and two headers to a lenient upstream: the whole \
             reason this check exists"
        );
        assert!(head_carries_control_byte(&parsed));

        let with = |name: &str, value: &str| Head {
            request_line: "GET / HTTP/1.1".to_string(),
            headers: vec![(name.to_string(), value.to_string())],
        };
        for (case, byte) in [
            ("a carriage return", "\r"),
            ("a NUL", "\0"),
            ("a DEL", "\x7f"),
            ("a form feed", "\x0c"),
            ("a vertical tab", "\x0b"),
        ] {
            let value = format!("a{byte}b");
            assert!(head_carries_control_byte(&with("X-Note", &value)), "{case}");
            assert!(
                head_carries_control_byte(&with(&value, "v")),
                "{case}, in a header name"
            );
            assert!(
                http::HeaderValue::from_bytes(value.as_bytes()).is_err(),
                "{case} is no more acceptable on the HTTP/2 plane, which is where this rule is from"
            );
        }
        for (case, value) in [
            ("a tab", "a\tb"),
            ("ordinary text", "Bearer abc.def"),
            ("obs-text above ASCII", "café"),
        ] {
            assert!(!head_carries_control_byte(&with("X-Note", value)), "{case}");
            assert!(
                http::HeaderValue::from_bytes(value.as_bytes()).is_ok(),
                "{case} is carried on the HTTP/2 plane, so it must be carried here"
            );
        }
        assert!(
            head_carries_control_byte(&Head {
                request_line: "GET /a\rHost: elsewhere HTTP/1.1".to_string(),
                headers: Vec::new(),
            }),
            "the request line is written out verbatim too"
        );
    }

    #[test]
    fn parse_head_reads_the_request_line_and_headers_over_crlf_or_lf() {
        let head = parse_head(b"GET / HTTP/1.1\r\nHost: h\r\nX: y\r\n\r\n").unwrap();
        assert_eq!(head.request_line, "GET / HTTP/1.1");
        assert!(head.headers.iter().any(|(k, v)| k == "Host" && v == "h"));
        // LF-only endings parse too.
        let head = parse_head(b"POST /x HTTP/1.1\nHost: h\nX: y\n\n").unwrap();
        assert_eq!(head.request_line, "POST /x HTTP/1.1");
        assert!(head.headers.iter().any(|(k, _)| k == "Host"));
        assert!(head.headers.iter().any(|(k, v)| k == "X" && v == "y"));
    }

    /// The version token decides whether a connection may be reused, and it has to be read the way
    /// the origin reads it. The middle case is the one with teeth: `request_line_parts` **accepts**
    /// it (three SP tokens, target `/a\u{a0}HTTP/1.1`, version `X`), and `split_whitespace` finds a
    /// `HTTP/1.1` inside the target — so the proxy parked a connection for reuse whose declared
    /// version says it will not be kept. The upstream validation does not save this: the line is
    /// well-formed by the SP grammar, the two readers just disagree about which token is which.
    #[test]
    fn the_version_token_is_read_on_sp_like_the_origin_reads_it() {
        assert!(request_line_is_http11("GET /a HTTP/1.1"));
        assert!(
            !request_line_is_http11("GET /a\u{a0}HTTP/1.1 X"),
            "the version is `X`; the `HTTP/1.1` sits inside the target and must not be read as one"
        );
        assert!(
            request_line_is_http11("GET /a\u{a0}b HTTP/1.1"),
            "a Unicode space inside the target does not move the version token"
        );
        assert!(!request_line_is_http11("GET /a HTTP/1.0"));
        assert!(!request_line_is_http11("GET /a"));
        assert!(!request_line_is_http11(""));
        // The premise the middle case rests on, asserted rather than assumed: that line is one the
        // parser admits, so the disagreement is reachable rather than theoretical.
        assert_eq!(
            request_line_parts("GET /a\u{a0}HTTP/1.1 X"),
            Some(("GET".to_string(), "/a\u{a0}HTTP/1.1".to_string()))
        );
    }

    /// Every reader of the request line goes through a helper that splits it the way an origin
    /// server does.
    ///
    /// The readers that existed were written independently and had the same defect, so the rule is
    /// pinned by a count rather than by a comment on each: a new one either calls a helper or fails
    /// here. Two things the first version of this guard got wrong, both of which let a real reader
    /// through. It named three files and there are five — the cleartext plane and the WebSocket
    /// plane read the line too — and it matched the literal `request_line.split_whitespace`, which
    /// rustfmt had already broken across three lines in the very file the list did name, so that
    /// file counted zero while carrying one. Whitespace is squeezed out of the source before the
    /// match now, and the population is every plane.
    #[test]
    fn no_plane_reads_the_request_line_with_a_unicode_aware_split() {
        for (name, src) in [
            ("proxy/mod.rs", include_str!("mod.rs")),
            ("proxy/tunnel.rs", include_str!("tunnel.rs")),
            ("proxy/forward.rs", include_str!("forward.rs")),
            ("proxy/cleartext.rs", include_str!("cleartext.rs")),
            ("proxy/websocket.rs", include_str!("websocket.rs")),
        ] {
            // The source with its own whitespace squeezed out, so a chain the formatter wrapped
            // reads as one token here: that wrapping is what hid a reader inside a named file.
            let squeezed: String = src.split_whitespace().collect::<Vec<_>>().join("");
            assert_eq!(
                squeezed.matches("request_line.split_whitespace").count(),
                0,
                "{name} reads the request line with a split the origin does not use — call \
                 `request_line_is_http11` or `request_line_version` instead"
            );
        }
    }

    #[test]
    fn request_line_parts_requires_all_three_tokens() {
        assert_eq!(
            request_line_parts("GET / HTTP/1.1"),
            Some(("GET".to_string(), "/".to_string()))
        );
        assert_eq!(
            request_line_parts("GET /"),
            None,
            "a missing HTTP-version token is refused"
        );
        assert_eq!(request_line_parts(""), None);
    }

    /// The request line is split the way the peer splits it — on SP — so sbx's reading of a target
    /// and the upstream's cannot come apart.
    ///
    /// Teeth: the tunneled and WebSocket planes forward this line **verbatim**, so a target cut
    /// short here at a byte the origin reads as ordinary is a smuggling desync straight past the
    /// allowlist. Each character below ends a token for `split_whitespace` and for nothing else;
    /// under it the target read out was `/v1/public`, while the origin — splitting on SP, then
    /// normalising `..` — fetched `/admin`. HTAB is not one of them: servers read it differently, so
    /// [`inspect_framing`] refuses the line.
    #[test]
    fn a_request_target_is_not_cut_short_at_unicode_whitespace() {
        for sep in ['\u{a0}', '\u{2000}', '\u{3000}', '\u{205f}', '\u{85}'] {
            let line = format!("GET /v1/public{sep}/../../admin HTTP/1.1");
            let head = Head {
                request_line: line.clone(),
                headers: vec![],
            };
            assert!(
                !head_carries_control_byte(&head),
                "{sep:?} passes the control-byte guard, which is why the split has to hold"
            );
            assert_eq!(
                request_line_parts(&line),
                Some(("GET".to_string(), format!("/v1/public{sep}/../../admin"))),
                "the target was cut short at {sep:?}, so the verdict would be taken on a path the \
                 request does not go to"
            );
        }
    }

    /// A tab in the request line is refused, since a server that splits the line on any blank ends
    /// the method or the target there. In a field value it is an ordinary byte.
    #[test]
    fn a_tab_is_refused_in_the_request_line_alone() {
        let framing = |line: &str, value: &str| {
            let head = Head {
                request_line: line.to_string(),
                headers: vec![("X-Note".to_string(), value.to_string())],
            };
            inspect_framing(&head, true)
                .map(|_| ())
                .map_err(|r| r.reason)
        };
        for line in [
            "GET /admin\t HTTP/1.1",
            "DELETE\t /v1/x HTTP/1.1",
            "GET /v1/public/..\t HTTP/1.1",
        ] {
            assert_eq!(
                framing(line, "v"),
                Err("bad-request:control-char"),
                "{line:?}"
            );
        }
        assert_eq!(framing("GET /admin HTTP/1.1", "a\tb"), Ok(()));
    }

    /// A line no two parsers would agree on is refused outright, rather than read as its first three
    /// tokens and forwarded whole. A request-target cannot carry a raw space, so a fourth token
    /// means the rest of the line is something this proxy is not reading the way the upstream will.
    #[test]
    fn a_request_line_with_a_stray_space_is_refused() {
        assert_eq!(request_line_parts("GET /a b HTTP/1.1"), None);
        assert_eq!(
            request_line_parts("GET  / HTTP/1.1"),
            None,
            "a doubled SP leaves an empty token, which is not a target"
        );
    }

    /// A CONNECT line is read to the `Host` header's grammar with its port required: what the
    /// header refuses, the line refuses too.
    #[test]
    fn a_connect_authority_is_read_to_the_host_headers_grammar_with_its_port() {
        let named = |host: &str, port: u16| Some((host.to_string(), port));
        assert_eq!(connect_authority("h.test:443"), named("h.test", 443));
        assert_eq!(connect_authority("H.Test.:0443"), named("h.test", 443));
        assert_eq!(connect_authority("[::1]:8080"), named("::1", 8080));
        assert_eq!(connect_authority("h.test:65535"), named("h.test", 65535));
        for refused in [
            "h.test",
            "[::1]",
            "h.test:notaport",
            "h.test:0",
            "[::1]:0",
            "h.test:+443",
            "[h.test]:443",
            "[1.2.3.4]:443",
            "::1:443",
            "2001:db8::1:443",
            "h.test:443:443",
        ] {
            assert_eq!(connect_authority(refused), None, "`{refused}`");
        }
    }

    #[test]
    fn a_host_header_is_read_to_the_authority_grammar() {
        let read = |value: &str| request_authority(value);
        let named = |host: &str, port: Option<u16>| Some((host.to_string(), port));
        assert_eq!(read("h.test"), named("h.test", None));
        assert_eq!(read("h.test:443"), named("h.test", Some(443)));
        assert_eq!(read("H.Test.:0443"), named("h.test", Some(443)));
        assert_eq!(read("1.2.3.4:80"), named("1.2.3.4", Some(80)));
        assert_eq!(read("[::1]"), named("::1", None));
        assert_eq!(read("[0:0::1]:8080"), named("::1", Some(8080)));
        for refused in [
            "",
            ":443",
            "h.test:",
            "h.test:+443",
            "h.test: 443",
            "h.test:65536",
            "h.test:4430000000000",
            "h.test:443:1",
            "h.test:0",
            "::1:443",
            "h.test:notaport",
            "x@h.test",
            "x@h.test:443",
            "[h.test]",
            "[h.test]:443",
            "[h.test]evil.test",
            "[::1]evil.test",
            "[::1]:",
            "[1.2.3.4]",
            "[v1.x]:443",
            "[::ffff:1.2.3.4]",
            "::1",
            "h%2etest",
        ] {
            assert_eq!(read(refused), None, "`{refused}` names no request host");
        }
    }

    /// The `Host` of an HTTP/1.1 request and the `:authority` of an HTTP/2 stream are held to the
    /// one check. It compared the host alone on HTTP/1.1, so a port the connection was not opened
    /// to passed there and was refused on HTTP/2; and HTTP/2 let a port too large to parse through
    /// as though none were written.
    #[test]
    fn a_host_is_bound_to_its_connection_by_host_and_by_any_port_it_writes() {
        for bound in ["good.test", "GOOD.test.", "good.test:443", "good.test:0443"] {
            assert!(
                authority_bound_to(bound, "good.test", 443),
                "`{bound}` names the connection"
            );
        }
        for unbound in [
            "good.test:8443",
            "good.test:65979",
            "good.test:4430000000000",
            "[good.test]",
            "[good.test]:443",
            "[good.test]evil.test",
            "x@good.test",
            "evil.test",
            "good.test.evil.test",
        ] {
            assert!(
                !authority_bound_to(unbound, "good.test", 443),
                "`{unbound}` must not pass for good.test:443"
            );
        }
        assert!(authority_bound_to("[::1]:8080", "::1", 8080));
        assert!(authority_bound_to("[::1]", "::1", 8080));
        assert!(!authority_bound_to("[::1]:8081", "::1", 8080));
    }

    #[test]
    fn header_name_eq_is_case_and_underscore_insensitive() {
        // so a client cannot dodge the strip-and-replace with an alternate spelling of a header sbx
        // injects (`X_API_KEY` folded onto `X-Api-Key`).
        assert!(header_name_eq("X_API_KEY", "x-api-key"));
        assert!(header_name_eq("Authorization", "authorization"));
        assert!(!header_name_eq("x-api-key", "x-api-token"));
    }

    /// The proxy compares header names by two different rules, and the boundary between them is a
    /// decision rather than an oversight. This pins both sides of it.
    ///
    /// [`header_name_eq`] folds `_` onto `-` because the collision it defends against is **at the
    /// application**: a CGI-style server maps `X-Api-Key` and `X_Api_Key` onto the same
    /// `HTTP_X_API_KEY`, so the caller's spelling would contend with sbx's for one key. That is the
    /// rule the injection strip needs.
    ///
    /// [`Head::count`] and [`Head::header`] fold case only, because the collision they defend
    /// against is **at the framing**, and framing is read by the HTTP parser, which matches field
    /// names as exact tokens. `_` is a valid token character, so `Content_Length` is a different
    /// header, not a spelling of that one; nginx's `underscores_in_headers` drops or forwards such a
    /// header, it does not rename it. Widening these to fold as well would add a refusal for a
    /// collision no reachable parser performs, which is the one thing the guards in this proxy do
    /// not do.
    ///
    /// What would overturn it: a demonstrated hop between sbx and an origin that resolves
    /// `Content_Length` or `Transfer_Encoding` as its framing. This test is where to start.
    #[test]
    fn the_framing_lookups_fold_case_only_while_the_injection_strip_also_folds_underscores() {
        let head = parse_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent_Length: 999\r\n\
              X_API_KEY: caller\r\n\r\n",
        )
        .unwrap();

        assert_eq!(
            head.count("content-length"),
            1,
            "the underscored spelling is a different header to the framing lookups, so the \
             duplicate check sees one Content-Length and reads its length from that one"
        );
        assert_eq!(head.header("content-length"), Some("5"));
        assert_eq!(
            head.count("host"),
            1,
            "the same holds for the header the anti-fronting check reads"
        );

        // ...and the injection strip, over the very same head, does fold: a credential sbx injects
        // as `x-api-key` takes the caller's `X_API_KEY` copy with it.
        assert!(
            head.headers
                .iter()
                .any(|(k, _)| header_name_eq(k, "x-api-key")),
            "the caller's alternate spelling is what the strip has to recognize"
        );
    }

    /// A `Content-Length` is `1*DIGIT` and nothing else. The sign is the case with teeth: Rust's
    /// integer parser reads `+5` as five, and a non-chunked request's `Content-Length` is forwarded
    /// to the upstream exactly as the client wrote it, so the proxy would consume a five-byte body
    /// while the upstream read a bodiless request and took those bytes as the next request on a
    /// pooled connection.
    ///
    /// The whitespace around the value is the same case in a second spelling. `OWS` is SP and HTAB;
    /// `str::trim` also takes off U+00A0 and U+3000, which every other parser on the relay reads as
    /// ordinary value bytes, so trimming them here framed a body by a length nobody else agreed on.
    #[test]
    fn a_content_length_outside_the_digit_grammar_is_refused() {
        let framing = |cl: &str| {
            let head = parse_head(
                format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: {cl}\r\n\r\n").as_bytes(),
            )
            .unwrap();
            inspect_framing(&head, true).map(|f| f.body_len)
        };
        for bad in [
            "+5",
            "-5",
            "5 5",
            "0x5",
            "５",
            "5.0",
            "",
            // Whitespace `str::trim` strips and `OWS` does not.
            "\u{a0}5",
            "5\u{a0}",
            "\u{3000}5",
        ] {
            let got = framing(bad);
            assert!(
                matches!(
                    got,
                    Err(FramingRefusal {
                        reason: "bad-request:invalid-content-length",
                        ..
                    })
                ),
                "`Content-Length: {bad}` must be refused, got {:?}",
                got.as_ref().ok()
            );
        }
        // The grammar itself, and the whitespace the field value is allowed to carry around it.
        assert_eq!(framing("5").ok(), Some(5));
        assert_eq!(framing(" 5 ").ok(), Some(5));
        assert_eq!(
            framing("\t5\t").ok(),
            Some(5),
            "HTAB is the other half of `OWS`"
        );
        assert_eq!(framing("0").ok(), Some(0));

        // The response side reads the same grammar, and answers an unreadable framing the way it
        // answers every other one it cannot decide: read to EOF, which ends the connection rather
        // than carrying a guess into the pool.
        assert!(matches!(
            response_framing(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n", "GET"),
            BodyFraming::ToEof
        ));
        assert!(matches!(
            response_framing(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "GET"),
            BodyFraming::Length(5)
        ));
        // A response head crosses to the cage as it arrived, so a length only sbx can read is the
        // sharper half of the same desync.
        assert!(matches!(
            response_framing(
                "HTTP/1.1 200 OK\r\nContent-Length:\u{a0}5\r\n\r\n".as_bytes(),
                "GET"
            ),
            BodyFraming::ToEof
        ));
    }

    #[test]
    fn head_expects_continue_detects_the_case_insensitive_expectation() {
        let with = parse_head(b"POST / HTTP/1.1\r\nExpect: 100-Continue\r\n\r\n").unwrap();
        assert!(head_expects_continue(&with));
        let without = parse_head(b"POST / HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
        assert!(!head_expects_continue(&without));
    }

    #[test]
    fn strip_eol_drops_a_crlf_a_lone_lf_or_nothing() {
        assert_eq!(strip_eol(b"line\r\n"), b"line");
        assert_eq!(strip_eol(b"line\n"), b"line");
        assert_eq!(strip_eol(b"line"), b"line");
    }

    #[test]
    fn read_chunk_size_line_parses_hex_and_extensions_but_fails_closed_on_junk() {
        let mut r: &[u8] = b"1a\r\n";
        assert_eq!(read_chunk_size_line(&mut r).unwrap(), 0x1a);
        // a `;extension` after the size is ignored (only the hex count is read).
        let mut r: &[u8] = b"5;ext=1\r\n";
        assert_eq!(read_chunk_size_line(&mut r).unwrap(), 5);
        // a non-hex size is refused rather than mis-parsed.
        let mut r: &[u8] = b"zz\r\n";
        assert!(read_chunk_size_line(&mut r).is_err());
        // and so are the forms an integer parser would take but the grammar does not — asserted
        // here too, at the reader, because `zz` alone fails under any reading and so cannot tell
        // this grammar from a laxer one. The full set is pinned on `parse_chunk_size` itself.
        for lax in [&b"+a\r\n"[..], b" a\r\n", b"\xc2\xa0a\r\n"] {
            let mut r: &[u8] = lax;
            assert!(
                read_chunk_size_line(&mut r).is_err(),
                "`{}` must be refused at the reader as well",
                String::from_utf8_lossy(lax)
            );
        }
        // an EOF mid-line (no terminator) is a malformed-body error, not a silent short read.
        let mut r: &[u8] = b"5";
        assert!(read_chunk_size_line(&mut r).is_err());
    }

    /// The size field is `1*HEXDIG` and nothing else. Every spelling below parses as a number
    /// through Rust's integer parser and is not a chunk size, so accepting one meant sbx framing
    /// the body from a grammar the origin does not share, while relaying the very same line to the
    /// cage verbatim. The Unicode entries are the ones that make `str::trim` the wrong tool: it
    /// strips far more than SP and HTAB, and this file already refuses that reading for the request
    /// line.
    #[test]
    fn a_chunk_size_is_hex_digits_and_nothing_the_integer_parser_would_also_take() {
        for bad in [
            &b"+a\r\n"[..],
            b" a\r\n",
            b"a \r\n",
            b"\ta\r\n",
            b"\xc2\xa0a\r\n",     // U+00A0, which `str::trim` also strips
            b"\xe3\x80\x80a\r\n", // U+3000, likewise
            b"0xa\r\n",
            b"\r\n",         // empty size field
            b";ext\r\n",     // extensions with no size before them
            b"a\r\n\r\n; x", // the field ends at the first line, not at the last `;`
        ] {
            assert!(
                parse_chunk_size(bad).is_err(),
                "`{}` is not a chunk size and must be refused",
                String::from_utf8_lossy(bad)
            );
        }
        // The grammar it does accept is untouched: hex in either case, the `;extensions` the line
        // may carry after the size, and a lone LF terminator.
        assert_eq!(parse_chunk_size(b"1a\r\n").unwrap(), 0x1a);
        assert_eq!(parse_chunk_size(b"1A\r\n").unwrap(), 0x1a);
        assert_eq!(parse_chunk_size(b"5;ext=1\r\n").unwrap(), 5);
        assert_eq!(parse_chunk_size(b"0\n").unwrap(), 0);
        // A size too large for the framing to hold is refused as such, not read as hex junk: the
        // two failures are different facts and the message says which one happened.
        let over = format!("{}\r\n", "f".repeat(17));
        assert!(parse_chunk_size(over.as_bytes()).is_err());
    }

    #[test]
    fn read_line_bounded_refuses_a_no_newline_flood_over_the_bound() {
        let flood = vec![b'a'; 16]; // no newline, longer than the tiny bound below
        let mut r: &[u8] = &flood;
        assert!(
            read_line_bounded(&mut r, 8).is_err(),
            "a no-newline flood over the bound is a hard error, not unbounded buffering"
        );
        let mut empty: &[u8] = b"";
        assert!(
            read_line_bounded(&mut empty, 8).unwrap().is_empty(),
            "EOF before any byte returns an empty line"
        );
    }

    #[test]
    fn read_chunked_body_reassembles_and_fails_closed_on_bad_framing() {
        // two chunks then the zero terminator (with a trailer) reassemble to the payload.
        let mut r: &[u8] = b"3\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n";
        assert_eq!(
            read_chunked_body(&mut r, crate::allowlist::DEFAULT_BODY_MAX).unwrap(),
            b"abcde"
        );
        // chunk data not followed by CRLF is a malformed body.
        let mut r: &[u8] = b"3\r\nabcXX";
        assert!(read_chunked_body(&mut r, crate::allowlist::DEFAULT_BODY_MAX).is_err());
        // a body over the cap fails closed rather than buffering unboundedly.
        let mut r: &[u8] = b"4\r\ndata\r\n0\r\n\r\n";
        assert!(
            read_chunked_body(&mut r, 2).is_err(),
            "a chunk past the cap is refused"
        );
    }

    #[test]
    fn copy_exact_errors_on_a_read_shorter_than_the_content_length() {
        let mut src: &[u8] = b"abc";
        let mut dst = Vec::new();
        copy_exact(&mut src, &mut dst, 3).unwrap();
        assert_eq!(dst, b"abc");
        let mut src: &[u8] = b"ab";
        let mut dst = Vec::new();
        assert!(
            copy_exact(&mut src, &mut dst, 5).is_err(),
            "fewer bytes than the declared length is a truncated-body error"
        );
    }

    /// What follows a body in the same read is the client's next request, which nothing has judged:
    /// it stays with the reader. The lengths are the ones where the last read holds both, and the
    /// ones either side of a whole [`RELAY_CHUNK`].
    #[test]
    fn copy_exact_leaves_what_follows_the_body() {
        for len in [0, 3, RELAY_CHUNK - 1, RELAY_CHUNK, RELAY_CHUNK + 1] {
            let body = vec![b'b'; len];
            let sent = [&body[..], b"NEXT"].concat();
            let mut src = &sent[..];
            let mut dst = Vec::new();
            copy_exact(&mut src, &mut dst, len as u64).unwrap();
            assert!(dst == body, "{len}: {} bytes were copied", dst.len());
            assert_eq!(src, b"NEXT", "{len}");
        }
    }

    /// An interrupted read moved no byte, so the copy takes it again rather than ending the body
    /// there: a socket with a read timeout fails a read with `EINTR` when the process is stopped
    /// and continued, whatever its signal handlers.
    #[test]
    fn copy_exact_takes_an_interrupted_read_again() {
        let body = b"abcdef";
        let mut src = crate::testutil::Trickle::new(body, vec![2], vec![true, false]);
        let mut dst = Vec::new();
        copy_exact(&mut src, &mut dst, body.len() as u64)
            .expect("an interrupted read is taken again");
        assert_eq!(dst, body);
    }

    /// RFC 3986's `authority` without userinfo (§3.2.2, §3.2.3), recognized from its character
    /// classes rather than split on `:`: an `IP-literal` in brackets, or the run of `reg-name` and
    /// `IPv4address` characters, then `":" port` or nothing. On top of the grammar, the two choices
    /// sbx makes: a port holds at least one digit, and it is not 0. The host comes back as written.
    fn authority_by_the_grammar(authority: &str) -> Option<(&str, Option<u16>)> {
        let bytes = authority.as_bytes();
        let reg_name = |b: &u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%".contains(b);
        let (host, rest) = if bytes.first() == Some(&b'[') {
            let close = 1 + bytes[1..].iter().position(|&b| b == b']')?;
            authority[1..close].parse::<std::net::Ipv6Addr>().ok()?;
            (&authority[1..close], &bytes[close + 1..])
        } else {
            let end = bytes
                .iter()
                .position(|b| !reg_name(b))
                .unwrap_or(bytes.len());
            (&authority[..end], &bytes[end..])
        };
        let port = match rest {
            [] => None,
            [b':', digits @ ..] if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) => {
                let value = digits.iter().try_fold(0u32, |n, &d| {
                    let n = n * 10 + u32::from(d - b'0');
                    (n <= u32::from(u16::MAX)).then_some(n)
                })?;
                Some(u16::try_from(value).ok().filter(|&port| port != 0)?)
            }
            _ => return None,
        };
        Some((host, port))
    }

    /// A name a target may carry, as DNS limits one: labels of 1 to 63 letters, digits, `-` and
    /// `_`, none starting or ending with `-`, 253 bytes in all.
    fn a_dns_name(host: &str) -> bool {
        host.len() <= 253
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    }

    /// Authorities as a cage may write them: the hosts of [`host_spellings`] and IPv6 addresses,
    /// bare, in brackets, in brackets with text after, with an opening bracket only, or behind
    /// userinfo; then no port, a port in and out of range, with leading zeros, or spelled another
    /// way; and now and then a character put in or taken out.
    ///
    /// [`host_spellings`]: crate::allowlist::tests::host_spellings
    fn request_authorities() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let host = prop_oneof![
            4 => crate::allowlist::tests::host_spellings(),
            1 => any::<std::net::Ipv6Addr>().prop_map(|a| a.to_string()),
            1 => "[a-zA-Z0-9_.@%:-]{0,12}",
        ];
        let port = prop_oneof![
            3 => Just(String::new()),
            4 => prop_oneof![0u32..70_000, proptest::sample::select(vec![0, 1, 65_535, 65_536])]
                .prop_map(|p| format!(":{p}")),
            1 => (0u32..70_000, 1usize..3).prop_map(|(p, z)| format!(":{}{p}", "0".repeat(z))),
            1 => proptest::sample::select(vec![
                ":", ":+443", ": 443", ":443 ", ":\u{a0}443", ":443:1", ":-1", ":0x1bb",
                ":4430000000000", "::443", ":44\u{0}3",
            ])
            .prop_map(str::to_string),
        ];
        let mutation = proptest::option::weighted(
            0.15,
            (
                any::<proptest::sample::Index>(),
                proptest::sample::select(vec!['[', ']', ':', '@', '.', '0', ' ', '\u{a0}', 'x']),
                any::<bool>(),
            ),
        );
        (host, port, 0u8..5, mutation).prop_map(|(host, port, shape, mutation)| {
            let authority = match shape {
                0 => format!("{host}{port}"),
                1 => format!("[{host}]{port}"),
                2 => format!("[{host}]x{port}"),
                3 => format!("[{host}{port}"),
                _ => format!("user@{host}{port}"),
            };
            let Some((at, byte, insert)) = mutation else {
                return authority;
            };
            let mut chars: Vec<char> = authority.chars().collect();
            match (insert, chars.is_empty()) {
                (true, _) => chars.insert(at.index(chars.len() + 1), byte),
                (false, false) => {
                    chars.remove(at.index(chars.len()));
                }
                (false, true) => {}
            }
            chars.into_iter().collect()
        })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

        /// Every reader of a request's authority reads it to the grammar: the `Host` header, the
        /// CONNECT line with its port required, the binding of a `Host` to its connection, an
        /// absolute-form URL with the scheme's port for none, and a `tcp://` target with its port
        /// required. The two targets also hold the host to what a DNS name can be.
        #[test]
        fn every_reader_of_a_request_authority_reads_it_to_the_grammar(
            authority in request_authorities(),
            connection_port in 1u16..,
        ) {
            use proptest::prop_assert_eq;
            let named = authority_by_the_grammar(&authority).and_then(|(host, port)| {
                let host = allowlist::canonical_host(host);
                allowlist::is_request_host(&host).then_some((host, port))
            });
            prop_assert_eq!(request_authority(&authority), named.clone());
            prop_assert_eq!(
                connect_authority(&authority),
                named.clone().and_then(|(host, port)| Some((host, port?)))
            );
            for host in named.iter().map(|(host, _)| host.as_str()).chain(["h.test"]) {
                prop_assert_eq!(
                    authority_bound_to(&authority, host, connection_port),
                    named.as_ref().is_some_and(|(named, port)| {
                        named == host && port.is_none_or(|port| port == connection_port)
                    }),
                    "{:?} on {}:{}", authority, host, connection_port
                );
            }
            let target = named.filter(|(host, _)| {
                host.parse::<std::net::IpAddr>().is_ok() || a_dns_name(host)
            });
            if !authority.contains(['/', '?', '#']) {
                prop_assert_eq!(
                    allowlist::parse_url_target(&format!("https://{authority}/x"))
                        .ok()
                        .map(|(host, port, _)| (host, port)),
                    target.clone().map(|(host, port)| (host, port.unwrap_or(443)))
                );
            }
            if !authority.contains('/') {
                prop_assert_eq!(
                    allowlist::parse_tcp_target(&format!("tcp://{authority}")).ok(),
                    target.and_then(|(host, port)| Some((host, port?)))
                );
            }
        }
    }

    /// The size a chunk-size line names, the line without its terminator, as the grammar reads it:
    /// `1*HEXDIG` fitting 64 bits, then an extension that is whatever follows `;`. No blank is
    /// taken before the `;`, which RFC 9112 allows and this module refuses.
    fn size_by_the_grammar(line: &[u8]) -> Option<u64> {
        let field = line.split(|&b| b == b';').next()?;
        if field.is_empty() || !field.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        field.iter().try_fold(0u64, |size, &digit| {
            let digit = u64::from(char::from(digit).to_digit(16)?);
            size.checked_mul(16)?.checked_add(digit)
        })
    }

    /// A chunked body as the grammar reads it, recognized over the whole input at once: the
    /// decoded body and how far the message runs, or `None` when the input holds no whole message.
    /// A line ends at LF with at most one CR before it and holds at most [`CHUNK_LINE_MAX`] bytes,
    /// chunk data is followed by CRLF, and after the zero chunk come at most
    /// [`TRAILER_LINES_MAX`] trailer lines and the empty line that ends the body.
    fn chunked_by_the_grammar(input: &[u8]) -> Option<(Vec<u8>, usize)> {
        let line_at = |at: usize| -> Option<(&[u8], usize)> {
            let end = at + input.get(at..)?.iter().position(|&b| b == b'\n')? + 1;
            if end - at > CHUNK_LINE_MAX as usize {
                return None;
            }
            let text = &input[at..end - 1];
            Some((text.strip_suffix(b"\r").unwrap_or(text), end))
        };
        let mut body = Vec::new();
        let mut at = 0;
        loop {
            let (line, next) = line_at(at)?;
            let size = usize::try_from(size_by_the_grammar(line)?).ok()?;
            at = next;
            if size == 0 {
                break;
            }
            body.extend_from_slice(input.get(at..at.checked_add(size)?)?);
            at += size;
            if input.get(at..at + 2)? != b"\r\n" {
                return None;
            }
            at += 2;
        }
        for _ in 0..=TRAILER_LINES_MAX {
            let (line, next) = line_at(at)?;
            at = next;
            if line.is_empty() {
                return Some((body, at));
            }
        }
        None
    }

    /// A line ending as a sender may write one: CRLF, or LF alone.
    fn line_ends() -> impl proptest::strategy::Strategy<Value = &'static [u8]> {
        use proptest::prelude::*;
        prop_oneof![3 => Just(&b"\r\n"[..]), 1 => Just(&b"\n"[..])]
    }

    /// A chunk-size line: the size in hex of either case, now and then with leading zeros, a sign,
    /// a blank, or digits enough to overflow, then an extension or none; or bytes of any kind.
    fn chunk_size_lines() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::prelude::*;
        let lead = proptest::sample::select(vec!["", "", "", "0", "00", "+", " ", "\u{a0}", "-"]);
        let extension = proptest::sample::select(vec!["", "", ";a=b", ";", " ;x", ";\r", "\t"]);
        let spelled = (
            lead,
            prop_oneof![any::<u64>(), 0u64..300],
            any::<bool>(),
            proptest::option::weighted(0.1, "[0-9a-fA-F]{17,20}"),
            extension,
            proptest::option::weighted(0.9, line_ends()),
        )
            .prop_map(|(lead, size, upper, overflow, extension, end)| {
                let digits = match (overflow, upper) {
                    (Some(digits), _) => digits,
                    (None, true) => format!("{size:X}"),
                    (None, false) => format!("{size:x}"),
                };
                let mut line = format!("{lead}{digits}{extension}").into_bytes();
                line.extend_from_slice(end.unwrap_or_default());
                line
            });
        prop_oneof![4 => spelled, 1 => proptest::collection::vec(any::<u8>(), 0..12)]
    }

    /// A chunked body, then what the connection carries next: chunks of a few bytes under size
    /// lines spelled in both cases, with and without leading zeros and extensions, a zero chunk,
    /// trailers, the ending line, and now and then a byte replaced or put in, or the input cut.
    fn chunked_inputs() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::prelude::*;
        let extension = || proptest::sample::select(vec!["", "", "", ";a=b", ";", " ;x"]);
        let chunk = (
            proptest::collection::vec(any::<u8>(), 1..12),
            0usize..3,
            any::<bool>(),
            extension(),
            line_ends(),
        )
            .prop_map(|(data, zeros, upper, extension, end)| {
                let size = match upper {
                    true => format!("{:X}", data.len()),
                    false => format!("{:x}", data.len()),
                };
                let mut wire = format!("{}{size}{extension}", "0".repeat(zeros)).into_bytes();
                wire.extend_from_slice(end);
                wire.extend_from_slice(&data);
                wire.extend_from_slice(b"\r\n");
                wire
            });
        // A size line at the bound on a line's length, and one past it.
        let at_bound = |past: usize| {
            let extension = "e".repeat(CHUNK_LINE_MAX as usize - 4 + past);
            format!("1;{extension}\r\nx\r\n").into_bytes()
        };
        let odd_chunk = proptest::sample::select(vec![
            b"10000000000000000\r\nx\r\n".to_vec(),
            b"ffffffff\r\nx\r\n".to_vec(),
            b"3\r\nabcXX".to_vec(),
            at_bound(0),
            at_bound(1),
        ]);
        let chunks = proptest::collection::vec(prop_oneof![8 => chunk, 1 => odd_chunk], 0..4);
        let last = (0usize..3, extension(), line_ends()).prop_map(|(zeros, extension, end)| {
            let mut wire = format!("0{}{extension}", "0".repeat(zeros)).into_bytes();
            wire.extend_from_slice(end);
            wire
        });
        let trailers = proptest::collection::vec(("[a-z]{1,4}: [a-z]{0,4}", line_ends()), 0..3);
        let mutation = proptest::option::weighted(
            0.3,
            (
                any::<proptest::sample::Index>(),
                proptest::sample::select(vec![b'+', b' ', 0xa0, b'g', b'\r', b'\n', b'0', b';']),
                0u8..3,
            ),
        );
        (
            chunks,
            last,
            trailers,
            line_ends(),
            proptest::collection::vec(any::<u8>(), 0..8),
            mutation,
        )
            .prop_map(|(chunks, last, trailers, end, next, mutation)| {
                let mut input = chunks.concat();
                input.extend_from_slice(&last);
                for (trailer, trailer_end) in trailers {
                    input.extend_from_slice(trailer.as_bytes());
                    input.extend_from_slice(trailer_end);
                }
                input.extend_from_slice(end);
                input.extend_from_slice(&next);
                match mutation {
                    Some((at, byte, 0)) if !input.is_empty() => {
                        let at = at.index(input.len());
                        input[at] = byte;
                    }
                    Some((at, byte, 1)) => input.insert(at.index(input.len() + 1), byte),
                    Some((at, _, _)) => input.truncate(at.index(input.len() + 1)),
                    None => {}
                }
                input
            })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

        /// A chunk-size line is read to the grammar: a terminated line whose size is `1*HEXDIG`
        /// within 64 bits, and nothing a looser reader would also take.
        #[test]
        fn a_chunk_size_line_is_read_to_the_grammar(line in chunk_size_lines()) {
            let named = line
                .strip_suffix(b"\n")
                .map(|text| text.strip_suffix(b"\r").unwrap_or(text))
                .and_then(size_by_the_grammar);
            proptest::prop_assert_eq!(parse_chunk_size(&line).ok(), named, "{:?}", line);
        }

        /// A chunked body is decoded to the grammar however its bytes arrive: whole and within
        /// the cap, it comes back and the reader is left where the next message starts; anything
        /// else is refused.
        #[test]
        fn a_chunked_body_is_decoded_to_the_grammar_in_any_pieces(
            input in chunked_inputs(),
            sizes in proptest::collection::vec(1usize..9, 1..4),
            interrupts in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..4),
            buffer in 1usize..16,
            cap in proptest::prop_oneof![
                proptest::strategy::Just(crate::allowlist::DEFAULT_BODY_MAX),
                0u64..40,
            ],
        ) {
            let whole = chunked_by_the_grammar(&input);
            let trickle = crate::testutil::Trickle::new(&input, sizes, interrupts);
            let mut reader = io::BufReader::with_capacity(buffer, trickle);
            match (read_chunked_body(&mut reader, cap), whole) {
                (Ok(body), Some((decoded, end))) => {
                    proptest::prop_assert_eq!(&body, &decoded);
                    proptest::prop_assert!(body.len() as u64 <= cap, "{:?} past the cap", input);
                    let mut next = Vec::new();
                    reader.read_to_end(&mut next).unwrap();
                    proptest::prop_assert_eq!(&next[..], &input[end..]);
                }
                (Err(e), Some((decoded, _))) => proptest::prop_assert!(
                    decoded.len() as u64 > cap,
                    "{:?} refused within the cap: {}", input, e
                ),
                (Ok(body), None) => {
                    proptest::prop_assert!(false, "{:?} decoded as {:?}", input, body)
                }
                (Err(_), None) => {}
            }
        }

        /// A chunked response is relayed to where its framing ends however its bytes arrive, and
        /// says so: whole, exactly the message is relayed and what follows stays unread; anything
        /// else is relayed to the end, as the close-delimited relay did, and is not reported as
        /// framed.
        #[test]
        fn a_chunked_response_is_relayed_to_where_its_framing_ends_in_any_pieces(
            input in chunked_inputs(),
            sizes in proptest::collection::vec(1usize..9, 1..4),
            interrupts in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..4),
            buffer in 1usize..16,
            reads in proptest::collection::vec(1usize..9, 1..4),
        ) {
            let trickle = crate::testutil::Trickle::new(&input, sizes, interrupts);
            let reader = io::BufReader::with_capacity(buffer, trickle);
            let mut body = FramedBody::new(reader, &BodyFraming::Chunked);
            let mut relayed = Vec::new();
            for turn in 0.. {
                let mut out = vec![0u8; reads[turn % reads.len()]];
                match body.read(&mut out) {
                    Ok(0) => break,
                    Ok(n) => relayed.extend_from_slice(&out[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => proptest::prop_assert!(false, "{:?}: {}", input, e),
                }
            }
            match chunked_by_the_grammar(&input) {
                Some((_, end)) => {
                    proptest::prop_assert_eq!(&relayed[..], &input[..end]);
                    proptest::prop_assert!(body.ended_as_framed(), "{:?}", input);
                    let mut next = Vec::new();
                    body.inner.read_to_end(&mut next).unwrap();
                    proptest::prop_assert_eq!(&next[..], &input[end..]);
                }
                None => {
                    proptest::prop_assert_eq!(&relayed, &input);
                    proptest::prop_assert!(!body.ended_as_framed(), "{:?}", input);
                }
            }
        }
    }

    /// Header fields as a head may carry them, in the order written: the framing fields and their
    /// neighbours under names of every case and one with `_` for `-`, values that frame, that do
    /// not, and that almost do, with blanks around them, and now and then a control byte inside.
    fn framing_fields() -> impl proptest::strategy::Strategy<Value = Vec<(String, String)>> {
        use proptest::prelude::*;
        let name = proptest::sample::select(vec![
            "Transfer-Encoding",
            "transfer-encoding",
            "TRANSFER-ENCODING",
            "Transfer_Encoding",
            "Content-Length",
            "content-length",
            "Content_Length",
            "Host",
            "HOST",
            "Connection",
            "X-A",
        ]);
        let value = prop_oneof![
            proptest::sample::select(vec![
                "chunked",
                "CHUNKED",
                "gzip, chunked",
                "chunked, gzip",
                "gzip",
                "chunked,",
                ",chunked",
                "gzip,\tchunked",
                "\u{a0}chunked",
                "chunked\u{a0}",
                "identity",
            ]),
            proptest::sample::select(vec![
                "0",
                "5",
                "005",
                "+5",
                "-1",
                "\u{a0}5",
                "5,5",
                "0x5",
                "",
                "18446744073709551615",
                "18446744073709551616",
            ]),
            proptest::sample::select(vec!["h.test", "close", "x"]),
        ];
        let blank = proptest::sample::select(vec!["", "", "", " ", "\t", " \t"]);
        let control = proptest::option::weighted(
            0.05,
            (
                any::<proptest::sample::Index>(),
                proptest::sample::select(vec!['\0', '\r', '\u{1}', '\u{7f}']),
            ),
        );
        proptest::collection::vec((name, value, blank.clone(), blank, control), 0..5).prop_map(
            |fields| {
                fields
                    .into_iter()
                    .map(|(name, value, before, after, control)| {
                        let mut value: Vec<char> =
                            format!("{before}{value}{after}").chars().collect();
                        if let Some((at, byte)) = control {
                            value.insert(at.index(value.len() + 1), byte);
                        }
                        (name.to_string(), value.into_iter().collect())
                    })
                    .collect()
            },
        )
    }

    /// The values of the fields named `name`, compared without regard to ASCII case and nothing
    /// else, each with its surrounding spaces and tabs taken off.
    fn values_named<'a>(fields: &'a [(String, String)], name: &str) -> Vec<&'a str> {
        fields
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim_matches([' ', '\t']))
            .collect()
    }

    /// A `Content-Length` as the grammar has it: `1*DIGIT`, fitting 64 bits.
    fn length_by_the_grammar(value: &str) -> Option<u64> {
        let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| value.parse().ok()).flatten()
    }

    /// Whether the final coding of a `Transfer-Encoding` list is `chunked`.
    fn ends_in_chunked(codings: &str) -> bool {
        let last = codings.rsplit(',').next().unwrap_or_default();
        last.trim_matches([' ', '\t'])
            .eq_ignore_ascii_case("chunked")
    }

    /// Whether any field, by its name or its value, holds a byte below 0x20 other than HTAB, or DEL:
    /// the rule both framing readers apply, written out here rather than borrowed from them.
    fn a_field_carries_a_control_byte(fields: &[(String, String)]) -> bool {
        let control = |text: &str| text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f);
        fields
            .iter()
            .any(|(name, value)| control(name) || control(value))
    }

    /// What a request's framing is, by the rules [`inspect_framing`] states, applied to the fields
    /// as they were written rather than to a parse of them: `(chunked, length)`, or the reason the
    /// framing is refused.
    fn request_framing_by_the_rules(
        fields: &[(String, String)],
        forwards_chunked: bool,
    ) -> Result<(bool, u64), &'static str> {
        if a_field_carries_a_control_byte(fields) {
            return Err("bad-request:control-char");
        }
        let codings = values_named(fields, "transfer-encoding");
        let lengths = values_named(fields, "content-length");
        if codings.len() > 1 {
            return Err("bad-request:dup-transfer-encoding");
        }
        let chunked = match codings.first() {
            Some(coding) if forwards_chunked && coding.eq_ignore_ascii_case("chunked") => true,
            Some(_) => return Err("bad-request:transfer-encoding"),
            None => false,
        };
        if lengths.len() > 1 {
            return Err("bad-request:dup-content-length");
        }
        if values_named(fields, "host").len() > 1 {
            return Err("bad-request:dup-host");
        }
        match lengths.first().filter(|_| !chunked) {
            Some(length) => length_by_the_grammar(length)
                .map(|length| (chunked, length))
                .ok_or("bad-request:invalid-content-length"),
            None => Ok((chunked, 0)),
        }
    }

    /// Where a response's body ends, by the rules [`response_framing`] states, applied to the
    /// status, the method and the fields as they were written.
    fn response_framing_by_the_rules(
        status: Option<u16>,
        method: &str,
        fields: &[(String, String)],
    ) -> BodyFraming {
        let bodiless = |code: u16| (100..200).contains(&code) || code == 204 || code == 304;
        if method.eq_ignore_ascii_case("head") || status.is_some_and(bodiless) {
            return BodyFraming::Empty;
        }
        if a_field_carries_a_control_byte(fields) {
            return BodyFraming::ToEof;
        }
        let codings = values_named(fields, "transfer-encoding");
        let lengths = values_named(fields, "content-length");
        match (codings.as_slice(), lengths.as_slice()) {
            ([coding], []) if ends_in_chunked(coding) => BodyFraming::Chunked,
            ([], [length]) => {
                length_by_the_grammar(length).map_or(BodyFraming::ToEof, BodyFraming::Length)
            }
            _ => BodyFraming::ToEof,
        }
    }

    /// A status line and the code it carries: codes with a body and without, interim ones, and
    /// lines that carry none although a looser reader finds a code in them.
    fn status_lines() -> impl proptest::strategy::Strategy<Value = (String, Option<u16>)> {
        use proptest::prelude::*;
        let codes = vec![100u16, 101, 103, 199, 200, 204, 206, 304, 404, 599];
        let none = vec![
            "HTTP/1.1 +204 X",
            "HTTP/1.1 0204 X",
            "HTTP/1.1\u{a0}204 X",
            "ICY 204 X",
        ];
        prop_oneof![
            3 => proptest::sample::select(codes)
                .prop_map(|code| (format!("HTTP/1.1 {code} X"), Some(code))),
            1 => proptest::sample::select(none).prop_map(|line| (line.to_string(), None)),
        ]
    }

    /// A head's fields, written one to a line.
    fn written(start: &str, fields: &[(String, String)]) -> Vec<u8> {
        let mut head = format!("{start}\r\n");
        for (name, value) in fields {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]

        /// A request's framing is read by the rules, whatever order, case, blanks and repeats its
        /// fields come in: one chunked coding where one is forwarded, one length in digits, one
        /// host, no control byte, and a refusal naming the first rule broken otherwise.
        #[test]
        fn a_requests_framing_is_read_by_the_rules(
            fields in framing_fields(),
            forwards_chunked in proptest::prelude::any::<bool>(),
        ) {
            let head = parse_head(&written("POST /x HTTP/1.1", &fields)).unwrap();
            let read = inspect_framing(&head, forwards_chunked)
                .map(|framing| (framing.chunked, framing.body_len))
                .map_err(|refusal| refusal.reason);
            proptest::prop_assert_eq!(read, request_framing_by_the_rules(&fields, forwards_chunked));
        }

        /// A response's body ends where the rules say, whatever its status line, the method that
        /// asked for it, and the order, case, blanks and repeats of its fields.
        #[test]
        fn a_responses_framing_is_read_by_the_rules(
            fields in framing_fields(),
            status in status_lines(),
            method in proptest::sample::select(vec!["GET", "HEAD", "head", "POST"]),
        ) {
            let (line, code) = status;
            let head = written(&line, &fields);
            let read = response_framing(&head, method);
            let want = response_framing_by_the_rules(code, method, &fields);
            proptest::prop_assert_eq!(read, want, "{:?}", head);
        }
    }

    #[test]
    fn a_request_served_here_is_read_with_the_proxys_strictness() {
        let read = served_request(
            b"POST /api/apply HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 12\r\n\r\n",
        )
        .expect("a plain request reads");
        assert_eq!(
            (read.method.as_str(), read.target.as_str()),
            ("POST", "/api/apply")
        );
        assert_eq!(read.body_len, 12);
        assert_eq!(
            read.header("hOsT"),
            Some("127.0.0.1:1"),
            "a name has no case"
        );
        assert_eq!(read.header("origin"), None);

        for refused in [
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET /\r\n\r\n",
        ] {
            assert!(served_request(refused.as_bytes()).is_err(), "{refused:?}");
        }
    }
}

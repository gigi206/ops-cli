use super::*;

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// A pair of in-memory ends, so a test can read the bytes `send` actually wrote.
#[derive(Debug)]
struct Wire {
    written: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    response: std::io::Cursor<Vec<u8>>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.response.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The response head is split on `\r\n`, so a bare `\n` inside a header value survives into the
/// string this fetch carries forward: a registry's `Location`, or the token its auth challenge
/// hands back and the next request re-sends. Written into a request line or a header, that byte
/// ends the line, and what follows it is a request the registry composed. Nothing sbx fetches
/// names a control byte, so it is refused rather than escaped.
#[test]
fn a_control_byte_in_a_request_part_is_refused_before_a_byte_is_written() {
    let wire = || Wire {
        written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
        response: std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
    };
    let url = |host: &str, target: &str| Url {
        host: host.to_string(),
        port: 443,
        authority: host.to_string(),
        target: target.to_string(),
    };

    // Every control character, C0, DEL and C1 alike, in each of the four parts a request is
    // composed from.
    for c in ["\n", "\r", "\0", "\x1f", "\x7f", "\t", "\u{85}"] {
        let target = format!("/v2/{c}GET /other HTTP/1.1");
        let host = format!("r.test{c}X-Injected: 1");
        let value = format!("Bearer a{c}X-Injected: 1");
        let name = format!("X-A{c}X-B");
        for (u, hs) in [
            (url("r.test", &target), vec![]),
            (url(&host, "/v2/"), vec![]),
            (
                url("r.test", "/v2/"),
                vec![("Authorization", value.as_str())],
            ),
            (url("r.test", "/v2/"), vec![(name.as_str(), "v")]),
        ] {
            let w = wire();
            let seen = std::rc::Rc::clone(&w.written);
            let err = send(w, &u, &hs, "GET").expect_err("a control byte must be refused");
            assert!(
                err.to_string().contains("control character"),
                "{c:?}: {err}"
            );
            assert!(
                seen.borrow().is_empty(),
                "the refusal lands before a byte reaches the wire"
            );
        }
    }

    // Witness: the ordinary shape still composes, and the header rides where it belongs.
    let w = wire();
    let seen = std::rc::Rc::clone(&w.written);
    send(
        w,
        &url("r.test", "/v2/library/debian/manifests/10"),
        &[("Authorization", "Bearer abc")],
        "GET",
    )
    .expect("an ordinary request composes");
    let text = String::from_utf8(seen.borrow().clone()).expect("the request is ASCII");
    assert!(
        text.starts_with("GET /v2/library/debian/manifests/10 HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(text.contains("\r\nAuthorization: Bearer abc\r\n"), "{text}");
}

/// A registry reached on a port other than 443 is addressed by its whole authority: RFC 7230 §5.4
/// requires the port in `Host` when it is not the scheme default, and a registry that routes on the
/// authority, or derives its absolute `Location` values from it, answers the wrong origin without
/// it. The port the TCP connection used is not visible on the wire.
#[test]
fn the_host_header_carries_the_port_when_it_is_not_the_default() {
    let wire = || Wire {
        written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
        response: std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
    };
    let sent = |u: &Url| {
        let w = wire();
        let seen = std::rc::Rc::clone(&w.written);
        send(w, u, &[], "GET").expect("an ordinary request composes");
        let text = String::from_utf8(seen.borrow().clone()).expect("the request is ASCII");
        // The blank line that ends it: a server waits for it before it answers.
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        text
    };

    let text = sent(&parse_url("https://localhost:5000/v2/x/manifests/1").unwrap());
    assert!(
        text.starts_with("GET /v2/x/manifests/1 HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(text.contains("\r\nHost: localhost:5000\r\n"), "{text}");

    // …and the default port stays out of the authority, as the same rule requires.
    let text = sent(&parse_url("https://r.test/v2/").unwrap());
    assert!(text.contains("\r\nHost: r.test\r\n"), "{text}");
}

#[test]
fn a_url_splits_into_host_port_and_request_target() {
    let u = parse_url("https://registry-1.docker.io/v2/library/debian/manifests/10").unwrap();
    assert_eq!(u.host, "registry-1.docker.io");
    assert_eq!(u.port, 443);
    assert_eq!(u.target, "/v2/library/debian/manifests/10");

    // A query string is part of the request target, not of the host.
    let u = parse_url("https://auth.docker.io/token?service=registry.docker.io&scope=x").unwrap();
    assert_eq!(u.host, "auth.docker.io");
    assert_eq!(u.target, "/token?service=registry.docker.io&scope=x");

    // An explicit port, and a URL with no path at all.
    let u = parse_url("https://localhost:5000").unwrap();
    assert_eq!(
        (u.host.as_str(), u.port, u.target.as_str()),
        ("localhost", 5000, "/")
    );
}

#[test]
fn only_https_is_parsed_at_all() {
    for bad in [
        "http://registry.example.com/v2/",
        "ftp://registry.example.com/v2/",
        "//registry.example.com/v2/",
        "registry.example.com/v2/",
        "https://",
        "https://host:notaport/v2/",
    ] {
        assert!(parse_url(bad).is_err(), "`{bad}` must not parse");
    }
}

#[test]
fn a_redirect_out_of_tls_is_refused_rather_than_followed() {
    // The gate that matters: the scheme of a hop the *registry* chose, not the one the config
    // wrote. A blob hand-off names a URL nobody here reviewed.
    let err = redirect_target(
        302,
        &headers(&[("Location", "http://cdn.example.com/blob")]),
        "https://registry-1.docker.io/v2/x/blobs/sha256:0",
    )
    .expect_err("a downgrade is refused");
    assert!(err.to_string().contains("only https"), "{err}");

    // …and the same for anything that is not a scheme we follow.
    assert!(
        redirect_target(
            307,
            &headers(&[("Location", "gopher://elsewhere/blob")]),
            "https://registry-1.docker.io/v2/x/blobs/sha256:0",
        )
        .is_err()
    );
}

#[test]
fn an_absolute_https_redirect_is_followed_and_a_rooted_one_is_resolved() {
    for status in [301u16, 302, 303, 307, 308] {
        let target = redirect_target(
            status,
            &headers(&[("location", "https://cdn.example.com/blob?sig=1")]),
            "https://registry-1.docker.io/v2/x/blobs/sha256:0",
        )
        .unwrap();
        assert_eq!(
            target.as_deref(),
            Some("https://cdn.example.com/blob?sig=1"),
            "{status} is a redirect"
        );
    }

    // A rooted relative target resolves against the current origin, port included.
    let target = redirect_target(
        307,
        &headers(&[("Location", "/v2/other/blobs/sha256:1")]),
        "https://localhost:5000/v2/x/blobs/sha256:0",
    )
    .unwrap();
    assert_eq!(
        target.as_deref(),
        Some("https://localhost:5000/v2/other/blobs/sha256:1")
    );
}

/// A `Location` is read as RFC 3986 reads a reference: a path is one whatever its query holds, a
/// host named without a scheme is another host, and a scheme has no case.
#[test]
fn a_location_is_read_as_the_reference_it_is() {
    for (location, target) in [
        (
            "/v2/x/blobs/sha256:1?next=https://cdn.example.com/b",
            "https://registry.example.com:5000/v2/x/blobs/sha256:1?next=https://cdn.example.com/b",
        ),
        ("//cdn.example.com/blob", "https://cdn.example.com/blob"),
        (
            "HTTPS://cdn.example.com/blob",
            "https://cdn.example.com/blob",
        ),
    ] {
        let read = redirect_target(
            307,
            &headers(&[("Location", location)]),
            "https://registry.example.com:5000/v2/x/blobs/sha256:0",
        )
        .unwrap_or_else(|e| panic!("{location}: {e}"));
        assert_eq!(read.as_deref(), Some(target), "{location}");
    }
}

/// The credential stays with the registry; what sbx reads goes with the request wherever it is sent.
#[test]
fn a_redirect_keeps_what_sbx_accepts_and_drops_the_credential() {
    let sent = [
        ("Accept", "application/vnd.oci.image.index.v1+json"),
        ("Authorization", "Bearer secret"),
        ("X-Registry-Auth", "secret"),
    ];
    assert_eq!(past_a_redirect(&sent), sent[..1]);
}

/// What each host was asked, in the order they were dialed.
type Asked = std::cell::RefCell<Vec<(String, std::rc::Rc<std::cell::RefCell<Vec<u8>>>)>>;

/// A connection for each host [`follow`] dials, which answers from `answers` in order; what it was
/// asked is left in `asked`.
fn answering<'a>(
    answers: &'a [&'a str],
    asked: &'a Asked,
) -> impl FnMut(&Url) -> io::Result<Wire> + 'a {
    let mut answers = answers.iter();
    move |at| {
        let answer = answers.next().expect("no more than the answers there are");
        let written = std::rc::Rc::default();
        asked
            .borrow_mut()
            .push((at.authority.clone(), std::rc::Rc::clone(&written)));
        let response = std::io::Cursor::new(answer.as_bytes().to_vec());
        Ok(Wire { written, response })
    }
}

/// The credential goes to the registry and to nobody it redirects to, itself included once it has
/// sent the request elsewhere, while what sbx reads is asked of each. The answer says where it came
/// from and that a redirect led there, which is what keeps a caller from taking its challenge for
/// the registry's.
#[test]
fn a_followed_redirect_carries_no_credential() {
    let sent = [("Accept", "text/x"), ("Authorization", "Bearer the-secret")];
    let to = |at: &str| {
        format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {at}\r\nContent-Length: 0\r\n\r\n")
    };
    let away = to("https://storage.test/blob");
    let back = to("https://registry.test/other");
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let refused = "HTTP/1.1 401 Unauthorized\r\n\
                   WWW-Authenticate: Bearer realm=\"https://a.test\"\r\n\
                   Content-Length: 0\r\n\r\n";
    for (answers, hosts, from, status) in [
        (
            vec![ok],
            vec!["registry.test"],
            "https://registry.test/v2/x",
            200,
        ),
        (
            vec![&away, ok],
            vec!["registry.test", "storage.test"],
            "https://storage.test/blob",
            200,
        ),
        (
            vec![&away, refused],
            vec!["registry.test", "storage.test"],
            "https://storage.test/blob",
            401,
        ),
        (
            vec![&away, &back, ok],
            vec!["registry.test", "storage.test", "registry.test"],
            "https://registry.test/other",
            200,
        ),
    ] {
        // A document, what describes it, and a blob streamed to a file.
        for (method, streamed) in [("GET", false), ("HEAD", false), ("GET", true)] {
            let url = "https://registry.test/v2/x";
            let asked = std::cell::RefCell::default();
            let connect = answering(&answers, &asked);
            if streamed {
                let mut sink = Vec::new();
                let read = get_into(url, &sent, &mut sink, 64, connect);
                let read = read.map_err(|e| e.to_string());
                let want = match status {
                    200 => Ok(2),
                    _ => Err(format!("{from} answered {status}")),
                };
                assert_eq!(read, want, "{hosts:?}");
                let held: &[u8] = if status == 200 { b"ok" } else { b"" };
                assert_eq!(sink, held, "{hosts:?}");
            } else {
                let answer = request(url, &sent, method, connect)
                    .unwrap_or_else(|e| panic!("{hosts:?}: {e}"));
                assert_eq!(answer.status, status, "{hosts:?}");
                assert_eq!(answer.redirected, hosts.len() > 1, "{hosts:?}");
                let whole = method == "GET" && status == 200;
                let held: &[u8] = if whole { b"ok" } else { b"" };
                assert_eq!(answer.body, held, "{method}, {hosts:?}");
            }
            let asked = asked.into_inner();
            let dialed: Vec<_> = asked.iter().map(|(host, _)| host.as_str()).collect();
            assert_eq!(dialed, hosts);
            for (hop, (host, written)) in asked.iter().enumerate() {
                let request = String::from_utf8(written.borrow().clone()).unwrap();
                assert!(request.starts_with(&format!("{method} /")), "{request}");
                assert!(request.contains("\r\nAccept: text/x\r\n"), "{request}");
                let given = request.contains("the-secret");
                assert_eq!(given, hop == 0, "request {hop}, to {host}: {request}");
            }
        }
    }
}

/// A redirect into plaintext is refused before anything is dialed there, and a chain that does not
/// end is given up at [`MAX_REDIRECTS`], the last of which may still be the one that answers.
#[test]
fn redirects_stay_on_https_and_come_to_an_end() {
    let plain = "HTTP/1.1 302 Found\r\nLocation: http://registry.test/blob\r\n\r\n";
    let again = "HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n";
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let walk = |answers: &[&str]| {
        let asked = std::cell::RefCell::default();
        let connect = answering(answers, &asked);
        let ended = follow("https://registry.test/v2/x", &[], "GET", connect);
        let ended = ended.map(|a| a.status).map_err(|e| e.to_string());
        (ended, asked.into_inner().len())
    };
    let (ended, dialed) = walk(&[plain, ok]);
    assert!(ended.unwrap_err().contains("only https is followed"));
    assert_eq!(dialed, 1, "nothing is asked in the clear");

    let mut chain = vec![again; MAX_REDIRECTS];
    chain.push(ok);
    assert_eq!(walk(&chain), (Ok(200), MAX_REDIRECTS + 1));
    let (ended, dialed) = walk(&[again; MAX_REDIRECTS + 2]);
    assert!(ended.unwrap_err().contains("more than 5 redirects"));
    assert_eq!(dialed, MAX_REDIRECTS + 1);
}

#[test]
fn a_redirect_that_names_nowhere_is_an_error_not_a_body() {
    let err = redirect_target(302, &headers(&[]), "https://registry.example.com/v2/")
        .expect_err("a redirect with no Location is unusable");
    assert!(err.to_string().contains("no Location"), "{err}");

    // A relative target that is not rooted is refused rather than guessed at.
    assert!(
        redirect_target(
            302,
            &headers(&[("Location", "../elsewhere")]),
            "https://registry.example.com/v2/x/",
        )
        .is_err()
    );
    // Said to be relative, although its query names a scheme.
    let err = redirect_target(
        302,
        &headers(&[("Location", "../elsewhere?next=http://a.example")]),
        "https://registry.example.com/v2/x/",
    )
    .expect_err("a relative target is refused");
    assert!(err.to_string().contains("relative redirect"), "{err}");
}

#[test]
fn a_status_that_is_not_a_redirect_yields_no_target() {
    for status in [200u16, 201, 300, 304, 305, 306, 401, 404, 500] {
        assert!(
            redirect_target(
                status,
                &headers(&[("Location", "https://elsewhere.example.com/")]),
                "https://registry.example.com/v2/",
            )
            .unwrap()
            .is_none(),
            "{status} is not a redirect, whatever header it carries"
        );
    }
}

/// A header is read case-insensitively, and a repeated one gives every value it carries, in the
/// order the fields came.
#[test]
fn a_header_is_read_case_insensitively() {
    let r = Response {
        status: 401,
        headers: headers(&[
            ("WWW-Authenticate", "Basic realm=\"x\""),
            ("Content-Length", "0"),
            ("www-authenticate", "Bearer realm=\"https://auth\""),
        ]),
        body: Vec::new(),
        redirected: false,
    };
    let values = |name| r.header_values(name).collect::<Vec<_>>();
    assert_eq!(
        values("www-authenticate"),
        ["Basic realm=\"x\"", "Bearer realm=\"https://auth\""]
    );
    assert_eq!(values("Www-Authenticate"), values("WWW-AUTHENTICATE"));
    assert!(values("content-type").is_empty());
}

/// A streamed body is bounded whatever framing the server chose.
///
/// The digest a blob is checked against is computed from the bytes as they land, so it is known
/// only once the whole body has been written: it says whether what arrived was the right content,
/// never how much of it may arrive. A registry that answers `Transfer-Encoding: chunked` and does
/// not stop therefore filled the disk and was declared wrong afterwards. The cap is what makes the
/// refusal happen first.
#[test]
fn a_streamed_body_is_refused_once_it_passes_the_cap() {
    // Read to end of stream: nothing announces a length, so only the cap bounds it. This is the
    // framing a server falls back to, and the one a server that simply never stops would use.
    let head = b"HTTP/1.1 200 OK\r\n\r\n";
    let body = [b'a'; 64];
    let mut sink = Vec::new();
    let err = stream_body(&mut &body[..], head, &mut sink, 8)
        .expect_err("a body past the cap is refused, not written");
    assert!(
        err.to_string().contains("larger than the 8 bytes"),
        "the refusal names the ceiling it applied: {err}"
    );

    // The same body under a cap that admits it still arrives whole.
    let mut sink = Vec::new();
    let n = stream_body(&mut &body[..], head, &mut sink, 1024).expect("within the cap");
    assert_eq!(n, 64);
    assert_eq!(sink.len(), 64);

    // Chunked is de-framed rather than copied, and the cap applies to what the framing decodes
    // to — not to the bytes on the wire, which carry the size lines as well. The body is the same
    // 64 bytes, wrapped in one well-formed chunk and its terminator, so the refusal can only come
    // from the cap and not from the framing.
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut wire = b"40\r\n".to_vec();
    wire.extend_from_slice(&body);
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut sink = Vec::new();
    let err = stream_body(&mut &wire[..], chunked, &mut sink, 8)
        .expect_err("a chunked body past the cap is refused, not written");
    assert!(
        err.to_string().contains("larger than the 8 bytes"),
        "a chunked body is bounded by the same cap: {err}"
    );

    // The very same framing under a cap that admits the decoded length arrives whole, which is
    // what makes the refusal above attributable to the cap.
    let mut sink = Vec::new();
    let n = stream_body(&mut &wire[..], chunked, &mut sink, 1024).expect("within the cap");
    assert_eq!(n, 64);
    assert_eq!(sink, body, "the size lines are framing, not content");
}

/// A chunked body reaches the sink as the bytes it encodes, not as the framing that carried them.
///
/// The framing is the server's choice and a reverse proxy may impose it on a response that was
/// served with a `Content-Length` upstream. A blob copied with its size lines intact hashes to
/// something no digest matches, so a correctly served layer was refused with a message blaming its
/// content — which is why this is checked on the decoded bytes rather than on the byte count alone.
#[test]
fn a_chunked_body_is_decoded_rather_than_copied_with_its_framing() {
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    // Two chunks and the terminator: the sink holds the payload, with no size line between them.
    let wire = b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    let mut sink = Vec::new();
    let n = stream_body(&mut &wire[..], chunked, &mut sink, 1024).expect("within the cap");
    assert_eq!(sink, b"abcde", "the size lines are framing, not content");
    assert_eq!(n, 5, "the count is of the bytes written, not of the wire");

    // A chunk extension is part of the size line and carries nothing for the sink either.
    let extended = b"3;name=value\r\nabc\r\n0\r\n\r\n";
    let mut sink = Vec::new();
    stream_body(&mut &extended[..], chunked, &mut sink, 1024).expect("within the cap");
    assert_eq!(sink, b"abc");

    // A body that stops before its terminator is a truncated one, not a short one: answering with
    // what arrived would hand the caller a prefix to hash.
    let unterminated = b"3\r\nabc\r\n";
    let mut sink = Vec::new();
    assert!(
        stream_body(&mut &unterminated[..], chunked, &mut sink, 1024).is_err(),
        "a chunked body cut short of its terminator is refused"
    );
}

/// A `Content-Length` is the registry's claim, not a fact this side has checked, so it is held to
/// the same cap: a length larger than the caller will accept is refused before the body is read
/// rather than after it has been written.
#[test]
fn an_announced_length_larger_than_the_cap_is_refused_before_the_body_is_read() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
    let mut sink = Vec::new();
    let err = stream_body(&mut &b""[..], head, &mut sink, 8)
        .expect_err("an over-long announced length is refused");
    assert!(err.to_string().contains("larger than the 8 bytes"), "{err}");
    assert!(
        sink.is_empty(),
        "nothing is written for a body that was refused on its announced length"
    );
}

/// A document is held in memory up to the caller's cap and no further, whichever framing the server
/// chose for it: one exactly at the cap is read whole, and one a byte over is refused rather than
/// cut.
#[test]
fn a_document_is_held_to_its_cap_in_every_framing() {
    let body = [b'a'; 64];
    let mut chunked = b"40\r\n".to_vec();
    chunked.extend_from_slice(&body);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    for (header, wire) in [
        ("Content-Length: 64\r\n", &body[..]),
        ("Transfer-Encoding: chunked\r\n", &chunked),
        ("", &body),
    ] {
        let head = format!("HTTP/1.1 200 OK\r\n{header}\r\n");
        let read = |cap| read_body(&mut &wire[..], head.as_bytes(), cap);
        assert_eq!(read(64).expect("at the cap"), body, "{header:?}");
        let err = read(63).expect_err("a byte over the cap is refused");
        assert!(err.to_string().contains("cap"), "{header:?}: {err}");
    }
}

/// A trailer section is admitted up to the count the buffered path admits, and no further.
///
/// The same wire format is read by [`wire::read_chunked_body`] on the buffered path, so a response
/// one path accepts must not be a response the other refuses: a registry whose trailers are within
/// the buffered bound would otherwise fetch its manifest and fail on its blobs. Past that bound the
/// section is refused rather than read without end.
#[test]
fn a_trailer_section_is_bounded_at_the_count_the_buffered_path_applies() {
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let framed = |trailers: usize| {
        let mut wire = b"3\r\nabc\r\n0\r\n".to_vec();
        for i in 0..trailers {
            wire.extend_from_slice(format!("x-trailer-{i}: y\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        wire
    };

    // The count the buffered path admits, spelled out rather than read from `TRAILER_LINES_MAX`:
    // the two paths agreeing on it is what this test is for.
    let buffered_path_bound = 64;

    // The largest section the buffered path accepts is accepted here too, body and all.
    let wire = framed(buffered_path_bound);
    let mut sink = Vec::new();
    let n = stream_body(&mut &wire[..], chunked, &mut sink, 1024).expect("within the bound");
    assert_eq!(n, 3);
    assert_eq!(sink, b"abc", "the trailers are framing, not content");

    // One line past it is refused, and the message names the section rather than the body.
    let wire = framed(buffered_path_bound + 1);
    let mut sink = Vec::new();
    let err = stream_body(&mut &wire[..], chunked, &mut sink, 1024)
        .expect_err("a trailer section past the bound is refused");
    assert!(
        err.to_string().contains("trailer section too long"),
        "the refusal names the section it bounded: {err}"
    );
}

/// A blob's chunked framing is read to the grammar the buffered path reads a document's with, so a
/// body one refuses the other refuses too. The blob path had its own reading, which took a size
/// with a sign or with blanks around it and a body that stopped after its zero chunk.
#[test]
fn a_blob_and_a_document_are_read_to_one_chunked_grammar() {
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let both = |wire: &[u8]| {
        let mut sink = Vec::new();
        let streamed = stream_body(&mut &wire[..], chunked, &mut sink, 1024).map(|_| sink);
        let held = wire::read_chunked_body(&mut &wire[..], 1024);
        (streamed, held)
    };
    let (streamed, held) = both(b"3\r\nabc\r\n0\r\n\r\n");
    assert_eq!(
        (streamed.ok(), held.ok()),
        (Some(b"abc".to_vec()), Some(b"abc".to_vec()))
    );
    for wire in [
        &b"+3\r\nabc\r\n0\r\n\r\n"[..],
        " 3\r\nabc\r\n0\r\n\r\n".as_bytes(),
        "\u{a0}3\r\nabc\r\n0\r\n\r\n".as_bytes(),
        b"3 ;x\r\nabc\r\n0\r\n\r\n",
        b"3\r\nabcXX0\r\n\r\n",
        b"3\r\nabc\r\n0\r\n",
        b"3\r\nabc\r\n0\r\nx: y",
    ] {
        // Both refuse it for its framing, not one of them for some other cause.
        let shown = String::from_utf8_lossy(wire);
        let (streamed, held) = both(wire);
        let streamed = streamed.expect_err(&shown);
        let held = held.expect_err(&shown);
        assert!(
            streamed.to_string().contains("malformed chunked"),
            "{shown:?}: {streamed}"
        );
        assert_eq!(held.kind(), io::ErrorKind::InvalidData, "{shown:?}: {held}");
    }
}

/// The URL shapes a registry has no reason to send are refused rather than read as something else,
/// a fragment never reaches the server, and a bracketed IPv6 address keeps its colons out of the
/// port.
#[test]
fn a_url_is_read_the_one_way_rfc_3986_writes_it() {
    let u = parse_url("https://r.test/v2/x/blobs/sha256:ab#fragment").unwrap();
    assert_eq!(u.target, "/v2/x/blobs/sha256:ab", "the fragment stays here");
    let u = parse_url("https://r.test?x=1").unwrap();
    assert_eq!((u.host.as_str(), u.target.as_str()), ("r.test", "/?x=1"));

    let u = parse_url("https://[::1]:5000/v2/").unwrap();
    assert_eq!(
        (u.host.as_str(), u.port, u.authority.as_str()),
        ("::1", 5000, "[::1]:5000")
    );
    let u = parse_url("https://[::1]/v2/").unwrap();
    assert_eq!((u.port, u.authority.as_str()), (443, "[::1]"));

    for bad in [
        "https://user@r.test/v2/",
        "https://user:pass@r.test/v2/",
        "https://:443/v2/",
        "https://::1/v2/",
        "https://[::1/v2/",
        "https://[::1]x/v2/",
        "https://[evil.test]/v2/",
    ] {
        assert!(parse_url(bad).is_err(), "`{bad}` must not parse");
    }
}

/// A request target or host with a space or a non-ASCII character is refused before a byte is
/// written, and before any connection is made for it.
#[test]
fn a_space_or_a_non_ascii_character_in_the_request_line_is_refused() {
    let url = |host: &str, target: &str| Url {
        host: host.to_string(),
        port: 443,
        authority: host.to_string(),
        target: target.to_string(),
    };
    for u in [
        url("r.test", "/a b"),
        url("r.test", "/é"),
        url("r test", "/"),
    ] {
        let w = Wire {
            written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
            response: std::io::Cursor::new(Vec::new()),
        };
        let seen = std::rc::Rc::clone(&w.written);
        let err = send(w, &u, &[], "GET").expect_err("refused");
        assert!(err.to_string().contains("space or a non-ASCII"), "{err}");
        assert!(seen.borrow().is_empty());
    }
    // Before connecting: the name below resolves nowhere, so an error about it would mean the
    // request was refused only once a connection had been tried.
    let Err(err) = get(
        "https://unreachable.invalid/a b",
        &[],
        Instant::now() + TIMEOUT,
    ) else {
        panic!("refused");
    };
    assert!(err.to_string().contains("space or a non-ASCII"), "{err}");
}

/// A response header line with no colon makes the head malformed, rather than being passed over.
#[test]
fn a_header_line_without_a_colon_is_a_malformed_head() {
    let w = Wire {
        written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
        response: std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nX-No-Colon-Here\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
    };
    let u = parse_url("https://r.test/v2/").unwrap();
    let Err(err) = send(w, &u, &[], "GET") else {
        panic!("a malformed head is refused");
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
}

/// A refusal quotes the registry's text with its control bytes made visible: a `Location` reaches
/// the terminal through the error, and must not paint it.
#[test]
fn a_refused_location_is_quoted_without_its_control_bytes() {
    let err = redirect_target(
        302,
        &headers(&[("Location", "ftp://a.test/\u{1b}[2J")]),
        "https://r.test/v2/",
    )
    .expect_err("only https is followed");
    let text = err.to_string();
    assert!(!text.contains('\u{1b}') && text.contains("\\x1b"), "{text}");

    let Err(err) = parse_url("https://a.test\u{1b}[2J:x/") else {
        panic!("a bad port is refused");
    };
    let text = err.to_string();
    assert!(!text.contains('\u{1b}') && text.contains("\\x1b"), "{text}");
}

/// A connection stops at its request's deadline however the server paces its bytes: dripped one at a
/// time, each well inside the per-read wait, or not sent at all. The read that would cross the
/// deadline is refused with it, as a timeout. The server ends once the client has gone, and after
/// ten seconds at most, so a connection that ignored the deadline reads to that end rather than
/// hanging the test. Each shape is checked on its own, and every one decided another way is named.
#[test]
fn a_connection_stops_at_its_deadline_however_the_server_paces_its_bytes() {
    type Pace = fn(&mut TcpStream);
    let shapes: [(&str, Pace); 2] = [
        ("a byte every 100 ms", |peer| {
            for _ in 0..100 {
                if peer.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }),
        ("silence", |peer| {
            let _ = peer.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = peer.read(&mut [0u8; 1]);
        }),
    ];
    let mut wrong = Vec::new();
    for (what, pace) in shapes {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            pace(&mut peer);
        });
        let started = Instant::now();
        let mut conn = Bounded {
            sock: TcpStream::connect(addr).unwrap(),
            by: started + Duration::from_millis(300),
        };
        let mut buf = [0u8; 16];
        let ended = loop {
            match conn.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(_) => {}
                Err(e) => break Err(e),
            }
        };
        let took = started.elapsed();
        drop(conn);
        server.join().unwrap();
        match ended {
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            other => wrong.push(format!("{what}: {other:?} after {took:?}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

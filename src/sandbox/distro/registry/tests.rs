use super::*;

/// A deadline no test here reaches: the whole of [`FETCH_TIME_PER_IMAGE`] from now.
fn far() -> Instant {
    Instant::now() + FETCH_TIME_PER_IMAGE
}

/// A whole [`FETCH_TIME_PER_IMAGE`], for a test that resolves or fetches once.
fn whole() -> Duration {
    FETCH_TIME_PER_IMAGE
}

#[test]
fn a_v2_url_is_built_from_the_serving_host_not_the_published_one() {
    let image = reference::parse("oci:docker.io/library/debian:10").unwrap();
    assert_eq!(
        v2_url(&image, "manifests", "10"),
        "https://registry-1.docker.io/v2/library/debian/manifests/10"
    );
    let image = reference::parse("oci:ghcr.io/owner/img:1").unwrap();
    assert_eq!(
        v2_url(&image, "blobs", "sha256:0"),
        "https://ghcr.io/v2/owner/img/blobs/sha256:0"
    );
}

#[test]
fn a_scope_is_percent_encoded_so_the_query_cannot_be_read_two_ways() {
    assert_eq!(
        percent_encode("repository:library/debian:pull"),
        "repository%3Alibrary%2Fdebian%3Apull"
    );
    assert_eq!(percent_encode("registry.docker.io"), "registry.docker.io");
    assert_eq!(percent_encode("a-b_c.d~e"), "a-b_c.d~e");
}

#[test]
fn only_a_bearer_challenge_is_followed() {
    // `Basic` names nowhere to ask for a token: a declared credential answers it, or nothing does
    // ([`basic_answer`]).
    assert!(
        token("Basic realm=\"private\"", None, far())
            .unwrap()
            .is_none()
    );
    assert!(token("", None, far()).unwrap().is_none());
    // A Bearer challenge with no realm names nowhere to go, which is an error rather than a
    // silent unauthenticated retry.
    let err = token("Bearer service=\"registry.docker.io\"", None, far()).expect_err("no realm");
    assert!(err.to_string().contains("names no realm"), "{err}");
}

#[test]
fn a_digest_is_computed_over_the_bytes_that_came_back() {
    // The empty document's SHA-256, which is what the manifest check compares a pin against.
    assert_eq!(
        digest_of(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_ne!(digest_of(b"{}"), digest_of(b"{ }"));
}

/// Whether `e` says the registry was never heard from, or answered only that this is a bad moment.
///
/// The tests below run against a real registry, and only the network's failures are theirs to skip.
/// Everything else is asserted: a `401`, a `404` or a manifest that does not hash to its pin is the
/// registry's verdict on what this client sent, and reading it as a bad network turns the
/// regressions these tests exist for into green runs. A cause this does not recognise is asserted
/// too, so a message reworded in [`http`] fails the first run that meets it rather than skipping
/// every run after.
///
/// What a registry that was not heard from looks like, as this module's client reports it:
/// - the socket's own error, with its kind: a reset, an early close, or the read timeout, which
///   Linux reports as `WouldBlock`;
/// - `resolving …` and `connecting to …`, which [`http`] wraps the name lookup and the connection
///   in;
/// - `no complete response head …`, which any failure while a response head was arriving becomes;
/// - `… body shorter than Content-Length`, a body the connection stopped delivering before the
///   length it declared, which is how a layer download cut half-way ends. A body cut where no
///   length was declared reaches the caller as a size or a digest that does not match, which a
///   registry serving the wrong bytes also produces, so it is asserted;
/// - `answered` with `408`, `429` or a `5xx`, the statuses about the moment rather than the
///   request, as `tests/common`'s `transient_fetch_failure` splits them for nix's downloads.
///
/// The tests that provision an image ask it of the store's `provision`, which passes this client's
/// errors on as they are.
pub(in crate::sandbox) fn transient(e: &io::Error) -> bool {
    let text = e.to_string();
    // The time this client gives a fetch, or an image, is its own rule and not the network's: both
    // refusals carry the kind of a read that timed out, and the text is what tells them from one.
    if text == http::OUT_OF_TIME || text == out_of_fetch_time().to_string() {
        return false;
    }
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    ["resolving ", "connecting to ", "no complete response head "]
        .iter()
        .any(|shape| text.starts_with(shape))
        || text.ends_with("body shorter than Content-Length")
        || answered(e).is_some_and(momentary)
}

/// Whether `status` is about the moment rather than the request: a timeout, a rate limit, or a
/// registry that is failing.
fn momentary(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

/// The status in an `… answered <status> …` error, the shape in which [`resolve`], [`token`] and
/// [`http::get_to_writer`] refuse an answer they received.
pub(in crate::sandbox::distro) fn answered(e: &io::Error) -> Option<u16> {
    let text = e.to_string();
    let (_, after) = text.split_once(" answered ")?;
    after.get(..3)?.parse().ok()
}

#[test]
fn a_registry_never_heard_from_is_told_apart_from_one_that_answered() {
    // The client's own errors, through its real paths: a port nothing listens on, and a peer that
    // accepts and closes before the TLS handshake is done.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let port = listener.local_addr().expect("a bound port").port();
    let closer = std::thread::spawn(move || drop(listener.accept()));
    let Err(closed) = http::get(&format!("https://127.0.0.1:{port}/v2/"), &[], far()) else {
        panic!("the peer closed without answering, and a response came back");
    };
    // A client that failed before it connected leaves the peer waiting in `accept`: one connection
    // here ends that wait, and is refused when the peer has already gone.
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    closer.join().expect("the closing peer");
    assert!(transient(&closed), "{closed}");
    let Err(refused) = http::get(&format!("https://127.0.0.1:{port}/v2/"), &[], far()) else {
        panic!("nothing listens on the port any more, and a response came back");
    };
    assert!(transient(&refused), "{refused}");

    // A body the connection stopped delivering before its declared length, as the copy every
    // `Content-Length` body goes through reports it: the cut a layer download meets half-way.
    let mut cut: &[u8] = b"ab";
    let short = crate::sandbox::proxy::wire::copy_exact(&mut cut, &mut Vec::new(), 5)
        .expect_err("a body shorter than its length is refused");
    assert!(transient(&short), "{short}");

    // The shapes the network's failures and the moment's statuses take in this module's errors.
    assert!(transient(&io::Error::from(io::ErrorKind::WouldBlock)));
    for unheard in [
        "resolving registry-1.docker.io:443: failed to lookup address information: Temporary \
         failure in name resolution",
        "connecting to registry-1.docker.io:443: Network is unreachable (os error 101)",
        "no complete response head from registry-1.docker.io",
        "registry-1.docker.io answered 429 for docker.io/library/alpine:3.22",
        "token endpoint answered 503 (no `distro` credential is configured)",
        "https://registry-1.docker.io/v2/library/alpine/blobs/sha256:0 answered 502",
    ] {
        assert!(transient(&io::Error::other(unheard)), "{unheard}");
    }

    // A verdict on what the client sent, or on what came back, is never the network's.
    for verdict in [
        "registry-1.docker.io answered 401 for docker.io/library/alpine:3.22",
        "https://registry-1.docker.io/v2/library/alpine/blobs/sha256:0 answered 404",
        "registry-1.docker.io served a manifest hashing to sha256:0 for the pin sha256:1",
        "layer sha256:0 came back as sha256:1",
        "docker.io/library/alpine:3.22 carries no linux/amd64 image",
        "oci:registry.example/team/app:1 nests more than 4 indexes before naming a manifest",
    ] {
        assert!(!transient(&io::Error::other(verdict)), "{verdict}");
    }
    let malformed = io::Error::new(
        io::ErrorKind::InvalidData,
        "a malformed header line from registry-1.docker.io",
    );
    assert!(!transient(&malformed), "{malformed}");
    // Nor is the time the client gives a fetch and an image, though both refusals are of the kind a
    // read that timed out has. Each is made where a fetch makes it.
    let Err(spent) = http::get("https://127.0.0.1:1/v2/", &[], Instant::now()) else {
        panic!("a fetch with no time left was answered");
    };
    let mut nothing = Duration::ZERO;
    let of_the_image = spend(&mut nothing, |_| Ok(())).expect_err("an image with no time left");
    for ours in [spent, of_the_image] {
        assert_eq!(ours.kind(), io::ErrorKind::TimedOut, "{ours}");
        assert!(!transient(&ours), "{ours}");
    }
}

/// One `alpine:3.22` index, named by digest. It is deliberately not what that tag resolves to
/// today: a tag moves whenever Alpine republishes a patch release, while a digest names one
/// document for as long as the registry keeps it, which is what a by-digest pin has to be tested
/// against. The layers test unpacks the same index, so both tests move together when the registry
/// stops holding it.
pub(in crate::sandbox::distro) const ALPINE_3_22: &str =
    "sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce";

/// A tag's oracle is the registry's own `Docker-Content-Digest`, never a digest written down here.
///
/// A constant cannot hold that role: a tag moves, and the check would then go red on nothing the
/// client has done. The registry states the digest of the bytes it has just served, so comparing
/// that against the digest computed from those same bytes proves everything a constant would — the
/// challenge was followed, the right media types were asked for, and the document was hashed the
/// way a registry hashes it — against a second implementation that cannot drift.
///
/// That the host's entry ([`ARCH`]) was picked out of the index is what the layers say: an index
/// carries none of its own, so a resolve that returns any fetched the platform manifest behind one.
#[test]
fn a_tag_resolves_to_the_digest_the_registry_itself_reports() {
    let image = reference::parse("oci:docker.io/library/alpine:3.22").unwrap();
    let url = v2_url(&image, "manifests", "3.22");
    let mut access = Access::to(&image, None);
    let asked = access.ask(far(), |authorization| {
        let mut headers = vec![("Accept", MANIFEST_ACCEPT)];
        headers.extend(authorization);
        http::get(&url, &headers, far())
    });
    let served = match asked {
        Ok(served) => served,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the registry resolve: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("fetching the manifest failed, and not on the network: {e}"),
    };
    if momentary(served.status) {
        skip_unreachable!(
            "skipping the registry resolve: the registry answered {}",
            served.status
        );
        return;
    }
    assert_eq!(
        served.status, 200,
        "the registry serves the manifest a tag names"
    );
    let advertised = served
        .header_values("docker-content-digest")
        .next()
        .expect("a registry states the digest of the manifest it serves")
        .to_string();
    assert_eq!(
        digest_of(&served.body),
        advertised,
        "the manifest is hashed the way the registry that served it hashes it"
    );

    // The tag names an index, so resolving it fetches the platform manifest behind it by digest:
    // this is the test that exercises a by-digest URL against a document the registry still holds.
    let document: serde_json::Value =
        serde_json::from_slice(&served.body).expect("the manifest is a JSON document");
    assert!(
        document.get("manifests").is_some(),
        "`alpine:3.22` names an index"
    );

    let resolved = match resolve(&mut access, &mut whole()) {
        Ok(resolved) => resolved,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the registry resolve: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("resolving `alpine:3.22` failed, and not on the network: {e}"),
    };
    assert_eq!(
        resolved.digest, advertised,
        "a tag resolves to the digest of the index it names, not of the manifest behind it"
    );
    assert!(!resolved.layers.is_empty(), "an image carries layers");
    for layer in &resolved.layers {
        assert!(reference::valid_digest(&layer.digest).is_some());
        assert!(layer.size > 0, "a layer descriptor carries its size");
    }
}

#[test]
fn a_digest_locator_is_checked_against_the_bytes_the_registry_serves() {
    // Resolving by digest proves the pin rather than trusting it: the manifest that comes back is
    // hashed and compared, so a registry serving something else fails here.
    let image = reference::parse(&format!("oci:docker.io/library/alpine@{ALPINE_3_22}")).unwrap();
    let resolved = match resolve(&mut Access::to(&image, None), &mut whole()) {
        Ok(resolved) => resolved,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the resolve by digest: no verdict came back: {e}");
            return;
        }
        // A registry keeps a document only as long as it chooses to, and this one is no longer what
        // its tag resolves to. A `404` for it says the pin is gone and nothing about the client: the
        // URL is the one `a_tag_resolves_to_the_digest_the_registry_itself_reports` fetches a
        // platform manifest with, so a client that built it wrong fails there.
        Err(e) if answered(&e) == Some(404) => {
            skip_unreachable!(
                "skipping the resolve by digest: the registry no longer serves `ALPINE_3_22`, \
                 which needs a digest it still holds: {e}"
            );
            return;
        }
        Err(e) => panic!("resolving a pinned digest failed, and not on the network: {e}"),
    };
    assert_eq!(resolved.digest, ALPINE_3_22);
}

#[test]
fn a_layer_is_verified_against_its_digest_as_it_lands() {
    let image = reference::parse("oci:docker.io/library/alpine:3.22").unwrap();
    let mut access = Access::to(&image, None);
    let resolved = match resolve(&mut access, &mut whole()) {
        Ok(resolved) => resolved,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the layer fetch: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("resolving `alpine:3.22` failed, and not on the network: {e}"),
    };
    let dir = crate::testutil::TmpDir::new();
    let layer = &resolved.layers[0];
    let path = match fetch_layer(&mut access, layer, dir.path(), &mut whole()) {
        Ok(path) => path,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the layer fetch: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("fetching a layer the manifest names failed, and not on the network: {e}"),
    };
    let bytes = std::fs::metadata(&path).expect("the layer landed").len();
    assert_eq!(bytes, layer.size, "the blob is the size the manifest names");

    // A descriptor whose digest does not match what the registry serves is refused, and leaves no
    // partial file behind for an applier to read.
    let wrong = Layer {
        digest: format!("sha256:{}", "b".repeat(64)),
        ..layer.clone()
    };
    let err = fetch_layer(&mut access, &wrong, dir.path(), &mut whole())
        .expect_err("a mismatched digest is refused");
    // Only a registry that answered can refuse, and a registry never heard from carries no verdict
    // to read: the error is the network's, and asserting the refusal's wording against it reports
    // a broken client where there was a broken connection. The refusal itself stays asserted for
    // every answer that did arrive.
    if transient(&err) {
        skip_unreachable!("skipping the refusal check: no verdict came back: {err}");
        return;
    }
    assert!(
        err.to_string().contains("came back as") || err.to_string().contains("answered"),
        "{err}"
    );
    // Nothing is left of the refused blob: not its partial download, and not a file under its
    // digest that a reader of the directory could take for the layer.
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .expect("the layer directory")
        .map(|entry| entry.expect("a directory entry").file_name())
        .collect();
    assert_eq!(
        left,
        [std::ffi::OsString::from(layer.digest.replace(':', "-"))],
        "the directory holds the layer that was fetched, and nothing of the one refused"
    );
}

#[test]
fn a_credential_carries_its_header_and_never_prints_itself() {
    let c = Credential::basic("robot$ci:hunter2");
    assert_eq!(c.header(), "Basic cm9ib3QkY2k6aHVudGVyMg==");
    // A `{:?}` of anything holding one must not put the secret in a log or a panic message.
    let printed = format!("{c:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(!printed.contains("cm9ib3Qk"), "{printed}");
}

#[test]
fn only_a_basic_challenge_is_answered_with_the_credential_itself() {
    let c = Credential::basic("u:p");
    // A registry with no token service: the credential answers the original request.
    assert_eq!(
        basic_answer("Basic realm=\"private\"", Some(&c)),
        Some(c.header())
    );
    assert_eq!(
        basic_answer("basic realm=\"x\"", Some(&c)),
        Some(c.header())
    );
    // A bearer challenge goes to the token endpoint instead, whatever credential exists.
    assert_eq!(
        basic_answer("Bearer realm=\"https://auth\"", Some(&c)),
        None
    );
    // And a Basic challenge with nothing configured falls through rather than inventing an error.
    assert_eq!(basic_answer("Basic realm=\"private\"", None), None);
}

/// The challenge of an answer [`said`] gives.
const CHALLENGE: &str = "Bearer realm=\"https://elsewhere.example/token\",service=\"x\"";

/// An answer with `status` and a challenge, from the registry or from where it `redirected` to.
fn said(status: u16, redirected: bool) -> http::Response {
    http::Response {
        status,
        headers: vec![("WWW-Authenticate".to_string(), CHALLENGE.to_string())],
        body: Vec::new(),
        from: String::new(),
        redirected,
    }
}

/// What answered a registry's challenge goes with the requests that follow, until the registry
/// refuses it: whichever status says so, a new one is then asked for, and kept in its place. The
/// challenge is followed once a request, so a registry that refuses what it has just granted ends
/// it. One that never challenges is sent nothing, and a refusal by a host it redirects to says
/// nothing of the header, which that host was not sent.
#[test]
fn what_a_registry_grants_serves_the_requests_that_follow() {
    let image = reference::parse("oci:registry.example.test/base:1").unwrap();
    let mut access = Access::to(&image, None);
    // One request, to a registry that answers as `answer` has it and grants `granted`.
    let mut asked = |answer: &dyn Fn(Option<&str>) -> http::Response, granted: &str| {
        let mut sent = Vec::new();
        let answered = access.ask_granted_by(
            |header| {
                let header = header.map(|(name, value)| {
                    assert_eq!(name, "Authorization");
                    value
                });
                sent.push(header.map(str::to_string));
                Ok(answer(header))
            },
            |challenge| {
                assert_eq!(challenge, CHALLENGE);
                Ok(Some(granted.to_string()))
            },
        );
        (answered.expect("the registry answers").status, sent)
    };
    // A registry that takes `good` alone, and answers any other header with `refusal`.
    let taking = |good: &'static str, refusal: u16| {
        move |header: Option<&str>| match header {
            Some(header) if header == good => said(200, false),
            Some(_) => said(refusal, false),
            None => said(401, false),
        }
    };
    let some = |header: &str| Some(header.to_string());

    let open = |_: Option<&str>| said(200, false);
    for _ in 0..2 {
        assert_eq!(asked(&open, "unasked"), (200, vec![None]));
    }
    let one = taking("one", 401);
    assert_eq!(asked(&one, "one"), (200, vec![None, some("one")]));
    assert_eq!(asked(&one, "other"), (200, vec![some("one")]));
    for (before, good, refusal) in [("one", "two", 401), ("two", "three", 403)] {
        let registry = taking(good, refusal);
        let renewed = vec![some(before), None, some(good)];
        assert_eq!(asked(&registry, good), (200, renewed), "{refusal}");
        assert_eq!(asked(&registry, "other"), (200, vec![some(good)]));
    }
    for (status, redirected) in [(404, false), (401, true), (403, true)] {
        let elsewhere = |_: Option<&str>| said(status, redirected);
        assert_eq!(asked(&elsewhere, "other"), (status, vec![some("three")]));
    }
    let never = taking("none", 401);
    let refused = vec![some("three"), None, some("four")];
    assert_eq!(asked(&never, "four"), (401, refused));
}

#[test]
fn a_challenge_from_a_redirect_hop_is_not_answered() {
    let answered = |redirected| said(401, redirected);
    // The registry itself challenged: this is the exchange the credential exists for.
    assert_eq!(
        answerable_challenge(&answered(false)).unwrap().as_deref(),
        Some(CHALLENGE)
    );
    // A host the registry redirected to challenged: it names a realm of its own choosing, and
    // presenting the credential there would hand it to whoever the redirect pointed at.
    let err = answerable_challenge(&answered(true)).expect_err("a redirect hop is refused");
    assert!(err.to_string().contains("redirect"), "{err}");
    // A redirect that simply serves the blob is not a challenge and is not refused.
    let mut served = answered(true);
    served.status = 200;
    assert_eq!(answerable_challenge(&served).unwrap(), None);
}

/// A stated layer size bounds the fetch, but never past the absolute ceiling.
///
/// The size comes out of the manifest, so it is the registry's number: taken verbatim it would let
/// a registry name a terabyte and then stream until the disk fills, because the digest that would
/// declare the blob wrong is known only once every byte has landed.
#[test]
fn a_stated_layer_size_cannot_raise_the_write_ceiling() {
    assert_eq!(blob_cap(0), http::MAX_STREAMED_BODY);
    assert_eq!(blob_cap(4096), 4096);
    assert_eq!(blob_cap(u64::MAX), http::MAX_STREAMED_BODY);
    assert_eq!(
        blob_cap(http::MAX_STREAMED_BODY + 1),
        http::MAX_STREAMED_BODY
    );
}

/// A layer is fetched only where it leaves the host the room an unpack leaves it: one that says it
/// needs more is refused before it is asked for, with both figures, and one that says nothing is
/// held to what there is. A filesystem that cannot say what it has left changes nothing.
#[test]
fn a_layer_the_filesystem_has_no_room_for_is_not_asked_for() {
    const BODY: &[u8] = b"the layer's own bytes";
    let size = BODY.len() as u64;
    let fetched = |size: u64, free: Option<u64>| {
        let dir = crate::testutil::TmpDir::new();
        let layer = Layer {
            digest: digest_of(BODY),
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
            size,
        };
        let mut asked = None;
        let result = fetch_layer_with(&layer, dir.path(), free, |sink, cap| {
            asked = Some(cap);
            sink.write_all(BODY)?;
            Ok(BODY.len() as u64)
        });
        (result.map(drop).map_err(|e| e.to_string()), asked)
    };
    let kept = layers::ROOM_KEPT;
    assert_eq!(fetched(size, Some(kept + size)), (Ok(()), Some(size)));
    assert_eq!(fetched(size, None), (Ok(()), Some(size)));
    assert_eq!(fetched(0, Some(kept + 4096)), (Ok(()), Some(4096)));
    assert_eq!(fetched(0, None), (Ok(()), Some(http::MAX_STREAMED_BODY)));
    for (stated, free) in [(size, kept + size - 1), (size, 0), (0, kept), (0, 0)] {
        let (result, asked) = fetched(stated, Some(free));
        let why = result.expect_err("there is no room for it");
        assert_eq!(asked, None, "asked for with {free} free: {why}");
        let has = format!("it has {} free", crate::sandbox::human_bytes(free));
        assert!(
            why.contains(&has) && why.contains("1.0 GiB of that"),
            "{why}"
        );
    }
}

/// A sink that takes nothing: its first write records that a body got this far, and is refused.
struct Refusing {
    reached: bool,
}

impl io::Write for Refusing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.reached = true;
        Err(io::Error::other("the sink takes nothing"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A registry that does not challenge serves a layer on the first request, and one larger than the
/// document cap too: the answer that would hold a challenge is the blob itself, which [`http::get`]
/// refuses past [`http::MAX_DOCUMENT`]. Docker Hub challenges and its alpine layers are under that
/// cap, so only a registry that does not and a layer past the cap tell the two apart.
///
/// The largest layer of an image on quay.io is fetched into a sink that refuses its first write: a
/// body that reached the sink was streamed, and the download stops there rather than moving the
/// blob.
#[test]
fn a_layer_past_the_document_cap_is_streamed_by_the_first_request() {
    let image = reference::parse("oci:quay.io/prometheus/prometheus:latest").unwrap();
    let mut access = Access::to(&image, None);
    let resolved = match resolve(&mut access, &mut whole()) {
        Ok(resolved) => resolved,
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the unchallenged registry: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("resolving a quay.io image failed, and not on the network: {e}"),
    };
    let biggest = resolved
        .layers
        .iter()
        .max_by_key(|l| l.size)
        .expect("an image has layers");
    assert!(
        biggest.size > http::MAX_DOCUMENT,
        "the test needs a layer past the document cap, got {} bytes",
        biggest.size
    );
    let mut sink = Refusing { reached: false };
    match access.blob(&biggest.digest, &mut sink, blob_cap(biggest.size), far()) {
        Err(_) if sink.reached => {}
        Err(e) if transient(&e) => {
            skip_unreachable!("skipping the unchallenged registry: no verdict came back: {e}");
            return;
        }
        Err(e) => panic!("the fetch stopped before the blob's body, and not on the network: {e}"),
        Ok(written) => panic!("a sink that takes nothing was reported {written} bytes"),
    }
    // One that challenges answers the first request with a small document, whatever the blob's
    // size.
    assert!(
        access.granted.is_none(),
        "quay.io challenged for this image, so this test no longer tells a first request that \
         streams the blob from one that buffers it"
    );
}

/// A layer digest the canned manifests below name. No test fetches its bytes.
const LAYER: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A manifest naming one layer, as a registry serves it.
fn manifest_naming(layer: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer,
            "size": 1,
        }],
    }))
    .expect("a manifest serializes")
}

/// The platform an index entry states, as its `os` and `architecture`, or `None` for an entry
/// that states none.
type Stated<'a> = Option<(&'a str, &'a str)>;

/// An index whose one entry names the document `below`, for `platform` when one is given.
fn index_naming(below: &[u8], platform: Stated<'_>) -> Vec<u8> {
    index_of(&[(below, platform)])
}

/// An index of `entries`, each the document it names and the platform it states, if any.
fn index_of(entries: &[(&[u8], Stated<'_>)]) -> Vec<u8> {
    let manifests: Vec<serde_json::Value> = entries
        .iter()
        .map(|(below, platform)| {
            let mut entry = serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest_of(below),
                "size": below.len(),
            });
            if let Some((os, architecture)) = platform {
                entry["platform"] = serde_json::json!({ "os": os, "architecture": architecture });
            }
            entry
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({ "schemaVersion": 2, "manifests": manifests }))
        .expect("an index serializes")
}

/// A registry serving `documents`: the first for a tag, and each under the digest of its bytes.
fn serving(documents: &[Vec<u8>]) -> impl FnMut(&ImageRef) -> io::Result<Vec<u8>> + '_ {
    move |image| match &image.reference {
        Reference::Tag(_) => Ok(documents[0].clone()),
        Reference::Digest(digest) => documents
            .iter()
            .find(|document| digest_of(document) == *digest)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("nothing is served under {digest}"))),
    }
}

/// An index may name another, and the nest is followed as deep as [`MAX_INDEX_DEPTH`] and no
/// deeper.
///
/// Each level is fetched by the digest the level above names, so a registry cannot make a loop of
/// them, but it can build a chain from the leaf up for as long as it likes, and every link is one
/// more request.
#[test]
fn a_nest_of_indexes_is_followed_only_so_deep() {
    let image = reference::parse("oci:registry.example/team/app:1").expect("a valid reference");
    // Built from the leaf up, as a registry would have to: each index names the digest of the
    // document below it, and the top comes first.
    let chain = |indexes: usize| {
        let mut documents = vec![manifest_naming(LAYER)];
        for _ in 0..indexes {
            let below = documents.last().expect("the leaf").clone();
            documents.push(index_naming(&below, Some((OS, ARCH))));
        }
        documents.reverse();
        documents
    };

    let deepest = chain(MAX_INDEX_DEPTH);
    let resolved =
        resolve_with(&image, serving(&deepest)).expect("a nest as deep as the bound resolves");
    assert_eq!(
        resolved.digest,
        digest_of(&deepest[0]),
        "pinned to the top index"
    );
    let layers: Vec<&str> = resolved.layers.iter().map(|l| l.digest.as_str()).collect();
    assert_eq!(layers, [LAYER], "the layers of the manifest at the bottom");

    let deeper = chain(MAX_INDEX_DEPTH + 1);
    let mut requests = 0;
    let err = resolve_with(&image, |image| {
        requests += 1;
        serving(&deeper)(image)
    })
    .expect_err("one level more is refused");
    assert!(err.to_string().contains("nests more than"), "{err}");
    assert_eq!(
        requests,
        MAX_INDEX_DEPTH + 1,
        "the level past the bound is refused before it is asked for"
    );
}

/// A document that names what it should by no digest, or that names no layer at all, is refused with
/// what it lacks, before anything is asked for under what it wrote there.
#[test]
fn a_document_naming_no_usable_digest_is_refused() {
    let image = reference::parse("oci:registry.example/team/app:1").expect("a valid reference");
    let document = |doc: serde_json::Value| serde_json::to_vec(&doc).expect("a document");
    let index = |digest: &str| {
        document(serde_json::json!({
            "manifests": [{
                "digest": digest,
                "platform": { "os": OS, "architecture": ARCH },
            }],
        }))
    };
    // A digest cut short, and one whose text would climb out of the directory a layer lands in.
    for digest in [&LAYER[..70], "sha256:../../../../etc/passwd"] {
        for (served, said) in [
            (index(digest), "the index names a malformed digest"),
            (manifest_naming(digest), "a layer names a malformed digest"),
        ] {
            let mut asked = 0;
            let err = resolve_with(&image, |_| {
                asked += 1;
                Ok(served.clone())
            })
            .expect_err("a malformed digest is refused");
            assert_eq!(err.to_string(), said, "{digest}");
            assert_eq!(asked, 1, "nothing is asked for under `{digest}`");
        }
    }
    for layers in [
        serde_json::json!({ "schemaVersion": 2 }),
        serde_json::json!({ "layers": {} }),
    ] {
        let err = resolve_with(&image, |_| Ok(document(layers.clone())))
            .expect_err("a manifest without a list of layers is refused");
        assert!(err.to_string().ends_with(" names no layers"), "{err}");
    }
}

/// The platform manifest an index picks is held to the digest the index names, as a pin the
/// configuration wrote is.
#[test]
fn a_platform_manifest_is_checked_against_the_digest_its_index_names() {
    let image = reference::parse("oci:registry.example/team/app:1").expect("a valid reference");
    let named = manifest_naming(LAYER);
    let index = index_naming(&named, Some((OS, ARCH)));
    let other = manifest_naming(&format!("sha256:{}", "2".repeat(64)));
    // The registry answers the digest the index names with other bytes.
    let err = resolve_with(&image, |image: &ImageRef| match image.reference {
        Reference::Tag(_) => Ok(index.clone()),
        Reference::Digest(_) => Ok(other.clone()),
    })
    .expect_err("bytes that do not hash to the digest the index names are refused");
    assert!(
        err.to_string().contains("served a manifest hashing to"),
        "{err}"
    );
}

/// An index of one entry that states no platform is taken as the manifest it names, which is how
/// that manifest is taken when a registry serves it on its own. Nothing looser: an entry that
/// states another platform is not a fallback, and neither is one that states none beside an entry
/// that does.
#[test]
fn an_index_of_one_entry_without_a_platform_is_taken_as_its_manifest() {
    let image = reference::parse("oci:registry.example/team/app:1").expect("a valid reference");
    let named = manifest_naming(LAYER);
    let elsewhere = manifest_naming(&format!("sha256:{}", "3".repeat(64)));

    let lone = index_of(&[(&named, None)]);
    let resolved = resolve_with(&image, serving(&[lone.clone(), named.clone()]))
        .expect("an index of one entry stating no platform resolves");
    assert_eq!(resolved.digest, digest_of(&lone), "pinned to the index");
    let layers: Vec<&str> = resolved.layers.iter().map(|l| l.digest.as_str()).collect();
    assert_eq!(
        layers,
        [LAYER],
        "the layers of the manifest the entry names"
    );
    // A `null` platform is the field left out, written by hand since the builder cannot say it.
    let null = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest_of(&named),
            "size": named.len(),
            "platform": null,
        }],
    }))
    .expect("an index serializes");
    resolve_with(&image, serving(&[null, named.clone()]))
        .expect("an entry whose platform is null states none, and is taken alone");

    // A platform no host sbx runs on has.
    let foreign = Some((OS, "s390x"));
    let refused = |documents: &[Vec<u8>], shape: &str| {
        let err = resolve_with(&image, serving(documents)).expect_err(shape);
        assert!(
            err.to_string()
                .contains(&format!("carries no {OS}/{ARCH} image")),
            "{shape}: {err}"
        );
    };
    refused(
        &[index_of(&[(&named, foreign)]), named.clone()],
        "a lone entry stating another platform is refused",
    );
    refused(
        &[
            index_of(&[(&elsewhere, foreign), (&named, None)]),
            elsewhere.clone(),
            named.clone(),
        ],
        "an entry stating no platform beside one that states another is refused",
    );
}

/// Among the images an index holds for the host's platform, the one every processor of it runs is
/// taken, wherever it stands: one that names no variant, or the lowest. An index that holds none
/// such gives the first it names for the platform.
#[test]
fn the_image_every_processor_runs_is_taken_before_one_for_some() {
    let image = reference::parse("oci:registry.example/team/app:1").expect("a valid reference");
    let first = manifest_naming(&format!("sha256:{}", "3".repeat(64)));
    let second = manifest_naming(LAYER);
    for (variants, takes_second) in [
        ([Some("v9"), None], true),
        ([Some("v9"), Some(BASELINE)], true),
        ([None, Some("v9")], false),
        ([Some(BASELINE), None], false),
        ([Some("v9"), Some("v7")], false),
    ] {
        let here = Some((OS, ARCH));
        let index = index_of(&[(&first, here), (&second, here)]);
        let mut index: serde_json::Value = serde_json::from_slice(&index).unwrap();
        for (entry, variant) in variants.iter().enumerate() {
            if let Some(variant) = variant {
                index["manifests"][entry]["platform"]["variant"] = (*variant).into();
            }
        }
        let index = serde_json::to_vec(&index).expect("an index serializes");
        let resolved = resolve_with(&image, serving(&[index, first.clone(), second.clone()]))
            .unwrap_or_else(|e| panic!("{variants:?}: {e}"));
        let took_second = resolved.layers[0].digest == LAYER;
        assert_eq!(took_second, takes_second, "{variants:?}");
    }
}

/// A file already under a layer's name is not handed back as the layer. Nothing checked it, and
/// the fetch replaces it with the bytes that hash to the digest.
#[test]
fn a_file_already_under_the_layers_name_is_not_taken_for_the_layer() {
    let dir = crate::testutil::TmpDir::new();
    let body = b"the layer's own bytes";
    let layer = Layer {
        digest: digest_of(body),
        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
        size: body.len() as u64,
    };
    let planted = dir.path().join(layer.digest.replace(':', "-"));
    std::fs::write(&planted, b"bytes nothing checked").expect("plant a file under the name");

    let path = fetch_layer_with(&layer, dir.path(), None, |sink, _| {
        sink.write_all(body)?;
        Ok(body.len() as u64)
    })
    .expect("the layer is fetched over the planted file");
    assert_eq!(path, planted, "the layer lands under its digest");
    assert_eq!(
        std::fs::read(&path).expect("the layer"),
        body,
        "and holds the bytes that hash to the digest, not the ones planted"
    );
}

/// A layer's download is never written through a symlink left where it goes: not at
/// `<digest>.partial`, a name that is the same for every fetch of the layer, and not at the names a
/// fetch takes for a temp of its own.
///
/// The names are planted over a span ([`crate::testutil::next_temp_names`]) longer than a staging
/// tries ([`crate::sandbox::atomicfile::TEMP_ATTEMPTS`]). The refusal has to be the collision
/// itself, which is what says a planted name was reached rather than one nobody tried, and every
/// planted name is still there after it: a name this fetch did not create is not one it removes.
#[test]
fn a_link_where_a_layer_downloads_is_refused_rather_than_written_through() {
    let dir = crate::testutil::TmpDir::new();
    let outside = crate::testutil::TmpDir::new();
    let target = outside.path().join("elsewhere");
    std::fs::write(&target, b"untouched").expect("the link's target");

    let body: &[u8] = b"the layer's own bytes";
    let layer = Layer {
        digest: digest_of(body),
        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
        size: body.len() as u64,
    };
    let name = layer.digest.replace(':', "-");
    let link = |at: std::path::PathBuf| {
        std::os::unix::fs::symlink(&target, &at).expect("plant a link");
    };
    let planted: Vec<std::path::PathBuf> =
        std::iter::once(dir.path().join(format!("{name}.partial")))
            .chain(crate::testutil::next_temp_names(
                &dir.path().join(&name),
                crate::sandbox::atomicfile::TEMP_ATTEMPTS + 64,
            ))
            .collect();
    planted.iter().cloned().for_each(link);

    let err = fetch_layer_with(&layer, dir.path(), None, |sink, _| {
        sink.write_all(body)?;
        Ok(body.len() as u64)
    })
    .expect_err("a name this fetch did not create is not one it may write through");
    assert_eq!(
        err.kind(),
        io::ErrorKind::AlreadyExists,
        "the refusal must be the collision itself: {err}"
    );
    assert_eq!(
        std::fs::read(&target).expect("the link's target"),
        b"untouched",
        "the link's target must not have been written through"
    );
    assert!(
        !dir.path().join(&name).exists(),
        "and nothing was published under the layer's name"
    );
    assert!(
        planted.iter().all(|p| p
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())),
        "a planted name was removed by a fetch that did not create it"
    );
}

/// A name another fetch holds is stepped over rather than refused, and is still there, as it was,
/// once the layer has landed: it is not this fetch's to remove. Fewer names are planted than a
/// staging tries ([`crate::sandbox::atomicfile::TEMP_ATTEMPTS`]).
#[test]
fn a_name_another_fetch_holds_is_stepped_over_and_left_as_it_was() {
    let dir = crate::testutil::TmpDir::new();
    let body: &[u8] = b"the layer's own bytes";
    let layer = Layer {
        digest: digest_of(body),
        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
        size: body.len() as u64,
    };
    let name = layer.digest.replace(':', "-");
    let planted: Vec<std::path::PathBuf> = crate::testutil::next_temp_names(
        &dir.path().join(&name),
        crate::sandbox::atomicfile::TEMP_ATTEMPTS - 1,
    )
    .collect();
    for at in &planted {
        std::fs::write(at, b"another's").expect("plant a name");
    }

    let path = fetch_layer_with(&layer, dir.path(), None, |sink, _| {
        sink.write_all(body)?;
        Ok(body.len() as u64)
    })
    .expect("a taken name is stepped over");
    assert_eq!(std::fs::read(&path).expect("the layer"), body);
    for at in &planted {
        assert_eq!(
            std::fs::read(at).ok().as_deref(),
            Some(&b"another's"[..]),
            "{} was not this fetch's to touch",
            at.display()
        );
    }
}

/// No way a layer fetch fails leaves its download behind: not the transport stopping, not a body
/// that hashes to another digest, not one shorter than the manifest says, and not a rename the
/// layer's name refuses.
///
/// Every shape runs before any is asserted, so a cleanup that misses names each exit it misses
/// rather than only the first.
#[test]
fn no_failure_of_a_layer_fetch_leaves_its_download_behind() {
    type Body = Box<dyn FnOnce(&mut dyn io::Write, u64) -> io::Result<u64>>;
    const BODY: &[u8] = b"the layer's own bytes";
    let whole = || -> Body {
        Box::new(|sink, _| {
            sink.write_all(BODY)?;
            Ok(BODY.len() as u64)
        })
    };
    let stated = BODY.len() as u64;
    let shapes: Vec<(&str, u64, bool, Body)> = vec![
        (
            "the transport stopping",
            stated,
            false,
            Box::new(move |sink, cap| {
                assert_eq!(
                    cap,
                    blob_cap(stated),
                    "the fetch is held to the layer's cap"
                );
                sink.write_all(&BODY[..4])?;
                Err(io::Error::other("the connection closed"))
            }),
        ),
        (
            "a body hashing to another digest",
            0,
            false,
            Box::new(|sink, cap| {
                // A manifest that states no size holds the fetch to the absolute ceiling.
                assert_eq!(cap, blob_cap(0), "the fetch is held to the layer's cap");
                sink.write_all(b"other bytes")?;
                Ok(11)
            }),
        ),
        (
            "a body shorter than the manifest says",
            stated + 1,
            false,
            whole(),
        ),
        ("a rename the layer's name refuses", stated, true, whole()),
    ];

    let mut failures = Vec::new();
    for (shape, size, planted, body) in shapes {
        let dir = crate::testutil::TmpDir::new();
        let layer = Layer {
            digest: digest_of(BODY),
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
            size,
        };
        let name = layer.digest.replace(':', "-");
        if planted {
            std::fs::create_dir(dir.path().join(&name)).expect("plant a directory at the name");
        }
        let result = fetch_layer_with(&layer, dir.path(), None, body);
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .expect("the layer directory")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        let expected: Vec<String> = if planted { vec![name] } else { Vec::new() };
        if result.is_ok() || left != expected {
            failures.push(format!("{shape}: {result:?}, leaving {left:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The token parameters extend a realm's own query rather than start a second one.
#[test]
fn a_realm_with_a_query_of_its_own_keeps_the_token_parameters_apart() {
    let params = [
        ("service".to_string(), "registry.example".to_string()),
        ("scope".to_string(), "repository:team/app:pull".to_string()),
    ];
    // Calibration: a realm without a query takes one, and a challenge that names no parameter
    // leaves the realm as it is.
    assert_eq!(
        token_url("https://auth.example/token".to_string(), &params),
        "https://auth.example/token?service=registry.example&scope=repository%3Ateam%2Fapp%3Apull"
    );
    assert_eq!(
        token_url("https://auth.example/token".to_string(), &[]),
        "https://auth.example/token"
    );
    assert_eq!(
        token_url("https://auth.example/token?account=ci".to_string(), &params),
        "https://auth.example/token?account=ci&service=registry.example\
         &scope=repository%3Ateam%2Fapp%3Apull",
        "a second `?` would make the first parameter part of the realm's last value"
    );
}

/// A `Bearer` challenge is read with the authentication grammar, not by splitting on commas: a
/// quoted value keeps its commas and its escaped quotes, the scheme and the parameter names are
/// read without case, and a `Bearer` challenge is found behind another in the same field. An
/// unquoted realm, a URL the grammar's token would cut at its `:`, still reads whole.
///
/// Every shape runs before any is asserted, so a reading that fails names each shape it fails.
#[test]
fn a_bearer_challenge_is_read_with_the_authentication_grammar() {
    let shapes = [
        (
            "the form registries send",
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:team/app:pull""#,
            "https://auth.example/token?service=registry.example&scope=repository%3Ateam%2Fapp%3Apull",
        ),
        (
            "an unquoted realm",
            "Bearer realm=https://auth.example/token,service=registry.example",
            "https://auth.example/token?service=registry.example",
        ),
        (
            "a scope with a comma inside its quotes",
            r#"Bearer realm="https://auth.example/token",scope="repository:team/app:pull,push""#,
            "https://auth.example/token?scope=repository%3Ateam%2Fapp%3Apull%2Cpush",
        ),
        (
            "a realm with a comma inside its quotes",
            r#"Bearer realm="https://auth.example/token,v2",service="registry.example""#,
            "https://auth.example/token,v2?service=registry.example",
        ),
        (
            "an escaped quote",
            r#"Bearer realm="https://auth.example/token",service="a\"b""#,
            "https://auth.example/token?service=a%22b",
        ),
        (
            "the scheme in another case",
            r#"bearer realm="https://auth.example/token""#,
            "https://auth.example/token",
        ),
        (
            "a parameter name in another case",
            r#"Bearer REALM="https://auth.example/token""#,
            "https://auth.example/token",
        ),
        (
            "a realm named twice, the last one read",
            r#"Bearer realm="https://first.example/token",realm="https://auth.example/token""#,
            "https://auth.example/token",
        ),
        (
            "a Bearer challenge behind a Basic one",
            r#"Basic realm="private", Bearer realm="https://auth.example/token""#,
            "https://auth.example/token",
        ),
    ];
    let mut failures = Vec::new();
    for (shape, field, url) in shapes {
        match bearer_request(field) {
            Ok(Some(read)) if read == url => {}
            other => failures.push(format!("{shape}: {other:?}, wanted {url}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A field the grammar cannot read is read no further, and never panics or loops on the way: the
/// field is the registry's to write. The reading runs on a thread of its own, so a loop fails the
/// test at its deadline rather than holding the run.
#[test]
fn a_challenge_field_the_grammar_cannot_read_ends_the_reading() {
    let challenge = |scheme: &str, params: &[(&str, &str)]| Challenge {
        scheme: scheme.to_string(),
        params: params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    let fields = [
        "",
        "=",
        ",",
        ",,,",
        "\"",
        "é",
        "realm=\"x\"",
        "Bearer realm=\"https://auth.example/token",
        "Bearer realm=\"a\\",
        "Bearer realm",
        "Bearer =x",
        "Bearer realm=é",
        "Bearer realm=\"é\",scope=\"ü\"",
        "Negotiate YIIF==, Bearer realm=\"https://auth.example/token\"",
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let read: Vec<Vec<Challenge>> = fields.iter().map(|field| challenges(field)).collect();
        let _ = tx.send(read);
    });
    let read = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("every field is read to an end, without a panic, inside the deadline");
    let bearer = || challenge("Bearer", &[]);
    let expected: Vec<Vec<Challenge>> = vec![
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![bearer()],
        vec![bearer()],
        vec![bearer()],
        // The grammar lets space stand before a parameter's `=`, so this is a parameter named
        // `Bearer`, which a field cannot start with.
        vec![],
        vec![challenge("Bearer", &[("realm", "é")])],
        vec![challenge("Bearer", &[("realm", "é"), ("scope", "ü")])],
        vec![
            challenge("Negotiate", &[]),
            challenge("Bearer", &[("realm", "https://auth.example/token")]),
        ],
    ];
    for ((field, read), expected) in fields.iter().zip(read).zip(expected) {
        assert_eq!(read, expected, "`{field}`");
    }
}

/// The credential itself answers only a registry that offers `Basic` and no `Bearer`: a `Bearer`
/// challenge offered beside it is followed to its token service, whichever comes first, so the
/// credential stays on the token request. The scheme is the challenge's whole first token, wherever
/// in the field the challenge stands.
///
/// Every shape runs before any is asserted, so a choice that fails names each shape it fails.
#[test]
fn a_basic_challenge_is_answered_only_when_no_bearer_one_is_offered() {
    let c = Credential::basic("u:p");
    let shapes = [
        (
            "a scheme that only begins with `basic`",
            r#"Basicx realm="y""#,
            None,
        ),
        (
            "a Basic challenge behind another scheme",
            r#"Negotiate, Basic realm="x""#,
            Some(c.header()),
        ),
        (
            "a Bearer challenge behind a Basic one",
            r#"Basic realm="x", Bearer realm="https://auth.example/token""#,
            None,
        ),
        (
            "a Basic challenge behind a Bearer one",
            r#"Bearer realm="https://auth.example/token", Basic realm="x""#,
            None,
        ),
        (
            "a Bearer challenge with no realm beside a Basic one",
            r#"Bearer service="registry.example", Basic realm="x""#,
            None,
        ),
    ];
    let mut failures = Vec::new();
    for (shape, field, wanted) in shapes {
        let answered = basic_answer(field, Some(&c));
        if answered != wanted {
            failures.push(format!("{shape}: {answered:?}, wanted {wanted:?}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");

    // The `Bearer` challenge with no realm is what gets answered, and its refusal names the realm
    // it lacks before any request is made, rather than the credential going out on its own.
    let err = authorization(
        r#"Bearer service="registry.example", Basic realm="x""#,
        Some(&c),
        far(),
    )
    .expect_err("a Bearer challenge with no realm names nowhere to ask");
    assert!(err.to_string().contains("names no realm"), "{err}");
}

/// A registry may offer each scheme in a `WWW-Authenticate` field of its own, and every field is
/// read: a `Bearer` challenge in the second field is found though the first names only `Basic`.
#[test]
fn every_challenge_field_of_a_response_is_read() {
    let response = http::Response {
        status: 401,
        headers: vec![
            (
                "WWW-Authenticate".to_string(),
                r#"Basic realm="x""#.to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "www-authenticate".to_string(),
                r#"Bearer realm="https://auth.example/token",service="registry.example""#
                    .to_string(),
            ),
        ],
        body: Vec::new(),
        from: String::new(),
        redirected: false,
    };
    let challenge = answerable_challenge(&response)
        .expect("the registry itself challenged")
        .expect("a 401 with challenges is answerable");
    assert_eq!(
        bearer_request(&challenge).expect("a well-formed Bearer challenge"),
        Some("https://auth.example/token?service=registry.example".to_string()),
        "the Bearer challenge of the second field is the one followed"
    );
    assert_eq!(
        basic_answer(&challenge, Some(&Credential::basic("u:p"))),
        None,
        "and the Basic one of the first is not answered with the credential"
    );
}

/// A registry that offers only `Basic` is answered with the credential through `authorization`, the
/// one decision both the manifest and the blob request go through; with no credential, or a scheme
/// that only begins with `basic`, nothing is answered. No field here names a `Bearer` realm: that
/// path makes a request.
#[test]
fn a_basic_only_registry_is_answered_through_the_one_decision() {
    let c = Credential::basic("u:p");
    assert_eq!(
        authorization(r#"Basic realm="x""#, Some(&c), far()).expect("no request is made"),
        Some(c.header().to_string())
    );
    assert_eq!(
        authorization(r#"Basic realm="x""#, None, far()).expect("no request is made"),
        None
    );
    assert_eq!(
        authorization(r#"Basicx realm="y""#, Some(&c), far()).expect("no request is made"),
        None
    );
}

/// An image's fetch time is spent fetch by fetch. A fetch that finds nothing left is refused without
/// running; one that runs is handed the deadline what is left gives, and what it ran for is taken
/// out; a failure that spent the rest is reported as the bound, and one with time left as itself.
/// Each case is checked on its own, and every one decided another way is named.
#[test]
fn an_images_fetch_time_is_spent_fetch_by_fetch() {
    let mut wrong = Vec::new();

    let mut left = Duration::ZERO;
    let mut ran = false;
    let got = spend(&mut left, |_| {
        ran = true;
        Ok(())
    });
    if ran || !matches!(&got, Err(e) if e.to_string().contains("to fetch")) {
        wrong.push(format!("nothing left: ran {ran}, {got:?}"));
    }

    let mut left = Duration::from_secs(60);
    let before = Instant::now();
    let got = spend(&mut left, |by| {
        std::thread::sleep(Duration::from_millis(50));
        Ok(by)
    });
    match got {
        Ok(by)
            if by >= before + Duration::from_secs(59)
                && by <= Instant::now() + Duration::from_secs(60)
                && left <= Duration::from_millis(59_950) => {}
        other => wrong.push(format!("a fetch that runs: {other:?}, {left:?} left")),
    }

    let mut left = Duration::from_millis(20);
    let got: io::Result<()> = spend(&mut left, |_| {
        std::thread::sleep(Duration::from_millis(40));
        Err(io::Error::other("a read cut short"))
    });
    if !left.is_zero()
        || !matches!(&got, Err(e) if e.kind() == io::ErrorKind::TimedOut
            && e.to_string().contains("to fetch"))
    {
        wrong.push(format!(
            "a failure that spent the rest: {got:?}, {left:?} left"
        ));
    }

    let mut left = Duration::from_secs(60);
    let got: io::Result<()> = spend(&mut left, |_| Err(io::Error::other("answered 404")));
    if !matches!(&got, Err(e) if e.to_string() == "answered 404") {
        wrong.push(format!("a failure with time left: {got:?}"));
    }

    assert!(wrong.is_empty(), "{wrong:?}");
}

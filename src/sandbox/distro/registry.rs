//! Talking to an OCI registry: resolve a reference to a digest, then fetch the layers it names.
//!
//! Three requests and one rule. The rule is that **nothing is trusted because of where it came
//! from**: a manifest is accepted only when its own bytes hash to the digest that asked for it, and
//! a layer blob likewise. Content addressing is what a registry is for, so the transport is a
//! convenience and the digest is the guarantee. That is also why a redirect to object storage is
//! harmless here, and why the pin recorded in a lock is worth what it says.
//!
//! ## The authentication dance, and why it is not hard-coded
//!
//! A registry answers an unauthenticated request with `401` and a `WWW-Authenticate` header naming
//! where to get a token and for what scope. Following that header, rather than special-casing Docker
//! Hub's endpoint, is what makes ghcr, quay and a private registry work without a line each: every
//! conformant registry publishes its own realm the same way. A registry that needs no token simply
//! never sends the challenge, and the first request is the only one. What answered the challenge is
//! kept for the rest of the image ([`Access`]), so a token is asked for once and not once a layer.

use super::http;
use super::layers;
use super::reference::{self, ImageRef, Reference};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The media types a manifest request accepts, most specific first. Both the OCI names and Docker's
/// older ones, because a registry serves whichever the image was pushed as and an image is not
/// re-pushed to suit a client.
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json,\
application/vnd.docker.distribution.manifest.list.v2+json,\
application/vnd.oci.image.manifest.v1+json,\
application/vnd.docker.distribution.manifest.v2+json";

/// The platform an image has to carry: the host's own, in the names a registry gives it. An image
/// for another architecture would resolve, fetch and unpack into a tree nothing in it can execute.
/// Selecting here means the refusal names the platform instead of surfacing later as an
/// `Exec format error`.
const OS: &str = "linux";
const ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "amd64"
};

/// The variant of [`ARCH`] that every processor of it is, in the names a registry gives them.
const BASELINE: &str = if cfg!(target_arch = "aarch64") {
    "v8"
} else {
    "v1"
};

/// A blob the manifest points at: what to fetch and how big it claims to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Layer {
    pub(super) digest: String,
    pub(super) media_type: String,
    pub(super) size: u64,
}

/// What a resolved image is: the digest that pins it, and the layers to apply in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Image {
    /// The digest the reference resolved to: the **index**'s when the image is multi-platform,
    /// which is what a tag names and what every other tool reports for it. Re-resolving by it picks
    /// the same platform manifest, so it is a pin as exact as the per-platform digest and it is the
    /// one a reader can paste into another tool.
    pub(super) digest: String,
    /// The layers of the manifest for the host's platform ([`ARCH`]), in the order they are
    /// applied.
    pub(super) layers: Vec<Layer>,
}

/// What one image is asked for with: the credential the configuration names, and what the registry
/// took last.
///
/// A token is good for one repository of one registry, and the credential behind it for that
/// registry, so the header kept here is sent nowhere else: every URL it goes to is built from the
/// image it is kept for. A redirect drops it ([`http`]).
pub(super) struct Access<'a> {
    pub(super) image: ImageRef,
    credential: Option<&'a Credential>,
    /// The `Authorization` header that answered the registry's challenge, for the requests that
    /// follow: an image is a manifest or two and a list of layers, all in one repository.
    granted: Option<String>,
}

impl<'a> Access<'a> {
    pub(super) fn to(image: &ImageRef, credential: Option<&'a Credential>) -> Self {
        Self {
            image: image.clone(),
            credential,
            granted: None,
        }
    }

    /// The manifest `image` names in this repository, as the registry served it, before anything
    /// has checked it.
    fn manifest(&mut self, image: &ImageRef, by: Instant) -> io::Result<Vec<u8>> {
        let selector = match &image.reference {
            Reference::Tag(tag) => tag,
            Reference::Digest(digest) => digest,
        };
        let url = v2_url(&self.image, "manifests", selector);
        let response = self.ask(by, |authorization| {
            let mut headers = vec![("Accept", MANIFEST_ACCEPT)];
            headers.extend(authorization);
            http::get(&url, &headers, by)
        })?;
        if response.status != 200 {
            return Err(io::Error::other(format!(
                "{} answered {} for {}",
                image.api_host(),
                response.status,
                image.locator()
            )));
        }
        Ok(response.body)
    }

    /// Stream the blob `digest` of this repository into `sink`, `cap` bytes of it at most, and
    /// return how many were written. A request the registry answers with a challenge writes none of
    /// them, so the one that follows starts on a sink nothing went to.
    fn blob<W: io::Write>(
        &mut self,
        digest: &str,
        sink: &mut W,
        cap: u64,
        by: Instant,
    ) -> io::Result<u64> {
        let url = v2_url(&self.image, "blobs", digest);
        let mut written = 0;
        let answer = self.ask(by, |authorization| {
            let headers: Vec<_> = authorization.into_iter().collect();
            let (answer, streamed) = http::get_to_writer(&url, &headers, sink, cap, by)?;
            written = streamed;
            Ok(answer)
        })?;
        if answer.status != 200 {
            return Err(io::Error::other(format!(
                "{} answered {}",
                answer.from, answer.status
            )));
        }
        Ok(written)
    }

    /// The answer to `request`, which is handed the `Authorization` header to send, if any.
    fn ask(
        &mut self,
        by: Instant,
        request: impl FnMut(Option<(&str, &str)>) -> io::Result<http::Response>,
    ) -> io::Result<http::Response> {
        let credential = self.credential;
        self.ask_granted_by(request, |challenge| {
            authorization(challenge, credential, by)
        })
    }

    /// [`Self::ask`], with each challenge answered by `grant`.
    ///
    /// The header the registry took last is sent first. A registry may say that it ran out with
    /// either status, and the request is then made once more, as the first of an image is: without
    /// a header, and with the one that answers the challenge. That challenge is followed once: a
    /// second refusal means that what was granted does not authorise this repository, and retrying
    /// would loop.
    fn ask_granted_by(
        &mut self,
        mut request: impl FnMut(Option<(&str, &str)>) -> io::Result<http::Response>,
        grant: impl FnOnce(&str) -> io::Result<Option<String>>,
    ) -> io::Result<http::Response> {
        if let Some(header) = self.granted.take() {
            let answer = request(Some(("Authorization", &header)))?;
            if answer.redirected || !matches!(answer.status, 401 | 403) {
                self.granted = Some(header);
                return Ok(answer);
            }
        }
        let first = request(None)?;
        let Some(challenge) = answerable_challenge(&first)? else {
            return Ok(first);
        };
        let Some(header) = grant(&challenge)? else {
            return Ok(first);
        };
        let header = self.granted.insert(header);
        request(Some(("Authorization", header)))
    }
}

/// The `/v2/` URL for a manifest or a blob under `image`'s registry.
fn v2_url(image: &ImageRef, kind: &str, reference: &str) -> String {
    format!(
        "https://{}/v2/{}/{}/{}",
        image.api_host(),
        image.repository,
        kind,
        reference
    )
}

/// A registry credential, already in the form a header carries it.
///
/// Built once from the `<username>:<password>` a `[distro] auth` reference resolved to, so the
/// encoding happens at the boundary rather than at each of the three requests that may need it, and
/// the plaintext pair is not carried around beside the encoded one.
#[derive(Clone)]
pub(super) struct Credential(String);

impl Credential {
    /// Encode `<username>:<password>` as the value of a `Basic` `Authorization` header.
    pub(super) fn basic(user_password: &str) -> Credential {
        Credential(format!(
            "Basic {}",
            crate::config::base64_encode(user_password.as_bytes())
        ))
    }

    fn header(&self) -> &str {
        &self.0
    }
}

// A credential must not reach a log, a panic message or a `{:?}` of the struct that holds it.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

/// One challenge of a `WWW-Authenticate` field: its scheme, and the parameters it names, their
/// names lowercased since RFC 7235 compares those without case.
#[derive(Debug, PartialEq, Eq)]
struct Challenge {
    scheme: String,
    params: Vec<(String, String)>,
}

impl Challenge {
    /// Whether this challenge is of `scheme`, compared without case as RFC 7235 asks.
    fn is(&self, scheme: &str) -> bool {
        self.scheme.eq_ignore_ascii_case(scheme)
    }

    /// The value of the parameter `name`, written lowercase: the last one when it is named twice.
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The challenges a `WWW-Authenticate` field carries, read with RFC 7235's grammar.
///
/// One field may carry several challenges, separated by the same commas that separate a
/// challenge's parameters, so a comma alone does not end a challenge: a new one starts at a token
/// no `=` follows. A quoted value may hold a comma, and a quote or a backslash behind a backslash.
/// An unquoted value runs to the next comma or space, wider than the grammar's token: a realm
/// written unquoted is a URL, and the token would stop at its `:`. A scheme may carry one
/// `token68` instead of parameters, which is read past.
///
/// The field is the registry's to write, so nothing in it may keep the reading from ending: every
/// step consumes what it read or ends the reading, keeping the challenges read before it.
fn challenges(field: &str) -> Vec<Challenge> {
    const SPACE: [char; 2] = [' ', '\t'];
    let mut read: Vec<Challenge> = Vec::new();
    let mut rest = field;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        let (name, after) = split_token(rest);
        if name.is_empty() {
            break;
        }
        let parameter = after.trim_start_matches(SPACE).strip_prefix('=');
        match (parameter, read.last_mut()) {
            // `name=` and a value: a parameter of the challenge being read.
            (Some(value), Some(challenge)) if !value.starts_with('=') => {
                let value = value.trim_start_matches(SPACE);
                let read_value = match value.strip_prefix('"') {
                    Some(quoted) => unquote(quoted),
                    None => {
                        let end = value.find([',', ' ', '\t']).unwrap_or(value.len());
                        Some((value[..end].to_string(), &value[end..]))
                    }
                };
                let Some((value, tail)) = read_value else {
                    break;
                };
                challenge.params.push((name.to_ascii_lowercase(), value));
                rest = tail;
            }
            // A parameter before any scheme: the field does not start where the grammar does.
            (Some(_), None) => break,
            // Anything else after a token makes the token a scheme.
            _ => {
                read.push(Challenge {
                    scheme: name.to_string(),
                    params: Vec::new(),
                });
                rest = past_token68(after);
            }
        }
    }
    read
}

/// The RFC 7230 token at the start of `s`, and what follows it.
fn split_token(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)))
        .unwrap_or(s.len());
    s.split_at(end)
}

/// A quoted-string whose opening quote has been read, unescaped, and what follows its closing
/// quote: `None` when it is never closed.
fn unquote(s: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((value, &s[i + 1..])),
            '\\' => value.push(chars.next()?.1),
            c => value.push(c),
        }
    }
    None
}

/// What follows the `token68` a scheme may carry at the start of `s`, or `s` itself when what is
/// there is not one: a run of its characters and its `=` padding, then the end or a comma.
fn past_token68(s: &str) -> &str {
    let token = s.trim_start_matches([' ', '\t']);
    let body =
        token.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "-._~+/".contains(c));
    if body.len() == token.len() {
        return s;
    }
    let tail = body.trim_start_matches('=');
    let next = tail.trim_start_matches([' ', '\t']);
    if next.is_empty() || next.starts_with(',') {
        tail
    } else {
        s
    }
}

/// Where to ask for a token, for the challenges in `field`: the token service its `Bearer`
/// challenge names, with the `service` and `scope` it names, or `None` when it offers no `Bearer`
/// challenge. One with no realm names nowhere to go, which is an error rather than a silent
/// unauthenticated retry.
fn bearer_request(field: &str) -> io::Result<Option<String>> {
    let offered = challenges(field);
    let Some(bearer) = offered.iter().find(|c| c.is("bearer")) else {
        return Ok(None);
    };
    let realm = bearer
        .param("realm")
        .ok_or_else(|| io::Error::other(format!("registry challenge names no realm: {field}")))?;
    let params: Vec<(String, String)> = bearer
        .params
        .iter()
        .filter(|(k, _)| k == "service" || k == "scope")
        .cloned()
        .collect();
    Ok(Some(token_url(realm.to_string(), &params)))
}

/// A bearer token for `image`, or `None` when the registry answered without asking for one.
///
/// `challenge` is the `WWW-Authenticate` value the registry sent with its `401`, read by
/// [`challenges`]. Only its `Bearer` challenge is followed here; a `Basic` one is answered by
/// [`authorization`] when no `Bearer` one is offered.
///
/// `credential` goes on **this** request and nowhere else. It is what the registry's token service
/// exchanges for a token scoped to one repository, and once that token exists it is what every
/// later request carries — so the credential itself never reaches the registry's blob storage, its
/// CDN, or whatever host a redirect names.
fn token(
    challenge: &str,
    credential: Option<&Credential>,
    by: Instant,
) -> io::Result<Option<String>> {
    // The realm is a URL the registry chose, so it goes through the same https-only gate every
    // other hop does; `http::get` refuses anything else.
    let Some(url) = bearer_request(challenge)? else {
        return Ok(None);
    };
    let headers: Vec<(&str, &str)> = credential
        .map(|c| vec![("Authorization", c.header())])
        .unwrap_or_default();
    let response = http::get(&url, &headers, by)?;
    if response.status != 200 {
        return Err(io::Error::other(format!(
            "token endpoint answered {}{}",
            response.status,
            if credential.is_some() {
                " (the `distro` credential was presented)"
            } else {
                " (no `distro` credential is configured)"
            }
        )));
    }
    let doc: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|e| io::Error::other(format!("parsing the token document: {e}")))?;
    // Registries disagree on the field name and both spellings are in the wild.
    let token = doc
        .get("token")
        .or_else(|| doc.get("access_token"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::other("the token document carries no token"))?;
    Ok(Some(token.to_string()))
}

/// The URL a token is asked for at: the challenge's realm, with the `service` and `scope` it named
/// added to the realm's query. A realm may carry a query of its own, which the parameters extend
/// rather than follow with a second `?` that would make the first of them part of its last value.
fn token_url(realm: String, params: &[(String, String)]) -> String {
    if params.is_empty() {
        return realm;
    }
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect();
    let separator = if realm.contains('?') { '&' } else { '?' };
    format!("{realm}{separator}{}", query.join("&"))
}

/// Percent-encode a query parameter value. The scope carries a repository path with `/` and `:` in
/// it, which are legal in a query but only by accident of the grammar; encoding them keeps the URL
/// unambiguous whatever the registry's parser does with them.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The challenges on `response` worth answering, or `None` when it carries none.
///
/// Every `WWW-Authenticate` field is read, joined as one list: a registry may offer each scheme in a
/// field of its own, and the first field alone may name one sbx does not answer while a later one
/// names one it does.
///
/// A `401` is only a registry's challenge when the registry is what answered. [`http::get`] and
/// [`http::get_to_writer`] follow redirects, so the response may have been written by whatever host
/// the registry pointed at — and answering *that* challenge means presenting the `distro`
/// credential to a third party, either as the `Basic` header itself or at a token realm that host
/// chose. The credential is scoped to the registry the configuration names, so a challenge from a
/// redirect hop is refused rather than followed; a blob served from object storage that needs no
/// challenge is unaffected, since it answers `200`.
fn answerable_challenge(response: &http::Response) -> io::Result<Option<String>> {
    if response.status != 401 {
        return Ok(None);
    }
    let fields: Vec<&str> = response.header_values("www-authenticate").collect();
    if fields.is_empty() {
        return Ok(None);
    }
    let challenge = fields.join(", ");
    if response.redirected {
        return Err(io::Error::other(format!(
            "a host reached by redirect asked for authentication ({challenge}): \
             the `distro` credential is presented to the registry itself and to nowhere else"
        )));
    }
    Ok(Some(challenge))
}

/// The `Authorization` header that answers the challenges in `challenge`, or `None` when none of
/// them is one sbx answers. Both requests that meet a challenge, a manifest's and a blob's, answer
/// it here, so neither can answer it differently.
///
/// A `Bearer` challenge is followed to its token service whenever one is offered: the credential
/// then goes on the token request alone, and what the registry receives is a token scoped to one
/// repository. A registry that offers only `Basic` has no token service to go through, which is
/// common on a self-hosted one, and the credential answers the request itself.
fn authorization(
    challenge: &str,
    credential: Option<&Credential>,
    by: Instant,
) -> io::Result<Option<String>> {
    if let Some(header) = basic_answer(challenge, credential) {
        return Ok(Some(header.to_string()));
    }
    Ok(token(challenge, credential, by)?.map(|t| format!("Bearer {t}")))
}

/// The credential to answer a `Basic` challenge with: `Some` when the challenges in `challenge`
/// offer `Basic` and no `Bearer`, and a credential is configured. A `Bearer` challenge beside it
/// wins even without a realm, and its refusal names the realm it lacks rather than sending the
/// credential on every request. A `Basic` challenge with nothing to answer it falls through to the
/// token path, which returns the registry's own `401` rather than inventing an error.
fn basic_answer<'a>(challenge: &str, credential: Option<&'a Credential>) -> Option<&'a str> {
    let offered = challenges(challenge);
    let basic_only =
        offered.iter().any(|c| c.is("basic")) && !offered.iter().any(|c| c.is("bearer"));
    basic_only
        .then(|| credential.map(Credential::header))
        .flatten()
}

/// How many indexes a resolve reads through before the manifest that names the layers.
///
/// The image-index spec asks a client to follow an index that names another, so a nest is read
/// rather than refused. Each level is one more request, though, and the registry decides how many
/// there are: content addressing rules out a cycle, since every level is fetched by the digest the
/// level above names and checked against it, but not a chain built from the leaf up, as long as
/// the registry cares to make it. The bound keeps the number of requests a resolve makes out of
/// the registry's hands, and the loop that reads the levels keeps their number off the stack.
const MAX_INDEX_DEPTH: usize = 4;

/// Resolve the image `access` is for to the digest and layer list of its image for the host's
/// platform ([`ARCH`]).
///
/// A tag becomes the digest the registry serves for it *now*, which is what a lock records. A
/// locator that already carries a digest is not re-resolved into something else: the manifest is
/// fetched by that digest and checked against it, so this path proves the pin rather than trusting
/// it.
///
/// Every request it makes, a token's and each index's included, is taken out of `time_left`, the
/// image's share of [`FETCH_TIME_PER_IMAGE`] still unspent ([`spend`]).
pub(super) fn resolve(access: &mut Access<'_>, time_left: &mut Duration) -> io::Result<Image> {
    let image = access.image.clone();
    spend(time_left, |by| {
        resolve_with(&image, |image| access.manifest(image, by))
    })
}

/// [`resolve`], with every manifest read through `fetch`: the transport is the caller's, and what
/// the bytes are allowed to say is decided here.
fn resolve_with(
    image: &ImageRef,
    mut fetch: impl FnMut(&ImageRef) -> io::Result<Vec<u8>>,
) -> io::Result<Image> {
    let (digest, mut doc) = checked_manifest(image, &mut fetch)?;
    // An index names one manifest per platform; a manifest names layers. Which came back depends on
    // how the image was pushed, so the shape decides rather than the request. The layers come from
    // the platform manifest, but the pin stays the digest the reference resolved to: a lock that
    // named the per-platform manifest would not match what a tag resolves to anywhere else.
    let mut depth = 0;
    while let Some(manifests) = doc.get("manifests").and_then(|m| m.as_array()) {
        if depth == MAX_INDEX_DEPTH {
            return Err(io::Error::other(format!(
                "{} nests more than {MAX_INDEX_DEPTH} indexes before naming a manifest",
                image.locator()
            )));
        }
        depth += 1;
        let platform = image.pinned(platform_entry(manifests, image)?);
        doc = checked_manifest(&platform, &mut fetch)?.1;
    }
    Ok(Image {
        digest,
        layers: layers_of(&doc, image)?,
    })
}

/// The manifest `image` names, parsed, with the digest of the bytes it came as.
///
/// A reference that names a digest gets it checked against those bytes, at every level: the pin a
/// configuration wrote and the platform manifest an index picked alike. The point of pinning by
/// content is lost if the content is taken on the registry's word.
fn checked_manifest(
    image: &ImageRef,
    fetch: &mut impl FnMut(&ImageRef) -> io::Result<Vec<u8>>,
) -> io::Result<(String, serde_json::Value)> {
    let body = fetch(image)?;
    let digest = digest_of(&body);
    if let Reference::Digest(pinned) = &image.reference
        && &digest != pinned
    {
        return Err(io::Error::other(format!(
            "{} served a manifest hashing to {digest} for the pin {pinned}",
            image.api_host()
        )));
    }
    let doc = serde_json::from_slice(&body)
        .map_err(|e| io::Error::other(format!("parsing the manifest: {e}")))?;
    Ok((digest, doc))
}

/// The digest of the entry for the host's platform ([`ARCH`]) among an index's `manifests`.
///
/// `platform` is optional on an index entry, and an index of one entry that states none says no
/// more about the platform than the manifest it names, which is taken as it is when a registry
/// serves it on its own. That one entry is taken too. An entry that states another platform is
/// never a fallback, and neither is one that states none beside entries that do: nothing says it
/// is the host's.
///
/// Several may be for the host's platform and differ by their `variant`, which names the processors
/// of the architecture it takes, `v3` of `amd64` among them. One that takes them all is picked
/// first, naming none or the [`BASELINE`], and another where there is none such.
fn platform_entry<'a>(manifests: &'a [serde_json::Value], image: &ImageRef) -> io::Result<&'a str> {
    // A `null` is read as the field left out, as a decoder into an optional field reads it.
    fn stated(entry: &serde_json::Value) -> Option<&serde_json::Value> {
        entry.get("platform").filter(|platform| !platform.is_null())
    }
    fn field<'e>(entry: &'e serde_json::Value, name: &str) -> Option<&'e str> {
        stated(entry)?.get(name)?.as_str()
    }
    let ours = || {
        manifests.iter().filter(|entry| {
            field(entry, "os") == Some(OS) && field(entry, "architecture") == Some(ARCH)
        })
    };
    let picked = ours()
        .find(|entry| field(entry, "variant").is_none_or(|variant| variant == BASELINE))
        .or_else(|| ours().next())
        .or(match manifests {
            [only] if stated(only).is_none() => Some(only),
            _ => None,
        })
        .and_then(|entry| entry.get("digest"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            io::Error::other(format!("{} carries no {OS}/{ARCH} image", image.locator()))
        })?;
    reference::valid_digest(picked)
        .ok_or_else(|| io::Error::other("the index names a malformed digest"))
}

/// The layers a manifest names, in the order they are applied.
fn layers_of(doc: &serde_json::Value, image: &ImageRef) -> io::Result<Vec<Layer>> {
    doc.get("layers")
        .and_then(|l| l.as_array())
        .ok_or_else(|| io::Error::other(format!("{} names no layers", image.locator())))?
        .iter()
        .map(|entry| {
            let digest = entry
                .get("digest")
                .and_then(|v| v.as_str())
                .and_then(reference::valid_digest)
                .ok_or_else(|| io::Error::other("a layer names a malformed digest"))?;
            Ok(Layer {
                digest: digest.to_string(),
                media_type: entry
                    .get("mediaType")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                size: entry.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
            })
        })
        .collect()
}

/// What may be written while fetching a layer, before its digest can answer.
///
/// The digest is computed from the bytes as they land, so it is known only once the body is fully
/// written: it bounds what is *kept*, not what is *written*, and a body that never ends fills the
/// disk before it is ever declared wrong. A manifest that states a size holds the fetch to it, but
/// that size is the registry's own number too, so it holds the fetch only as far as
/// [`http::MAX_STREAMED_BODY`] and never past it; a manifest that states none falls back to that
/// ceiling rather than to no ceiling at all.
fn blob_cap(size: u64) -> u64 {
    if size > 0 {
        size.min(http::MAX_STREAMED_BODY)
    } else {
        http::MAX_STREAMED_BODY
    }
}

/// What may be written of `layer` on a filesystem with `free` bytes left: [`blob_cap`], and no more
/// than leaves the host the room an unpack leaves it ([`layers::ROOM_KEPT`]). A layer that says it
/// needs more is refused before it is asked for. A filesystem that cannot say what it has left
/// changes nothing.
fn cap_within(layer: &Layer, free: Option<u64>) -> io::Result<u64> {
    let cap = blob_cap(layer.size);
    let Some(free) = free else {
        return Ok(cap);
    };
    let room = free.saturating_sub(layers::ROOM_KEPT);
    if room == 0 || (layer.size > 0 && cap > room) {
        let size = match layer.size {
            0 => String::new(),
            size => format!(" ({})", crate::sandbox::human_bytes(size)),
        };
        return Err(io::Error::other(format!(
            "layer {}{size} needs more room than the store's filesystem has: it has {} free, and \
             {} of that is kept for the host: refusing rather than filling it",
            layer.digest,
            crate::sandbox::human_bytes(free),
            crate::sandbox::human_bytes(layers::ROOM_KEPT)
        )));
    }
    Ok(cap.min(room))
}

/// Fetch one layer of the image `access` is for into `dir`, named by its digest, and return the
/// path.
///
/// The digest is verified over the bytes as they are written, so a blob that is not what was asked
/// for never becomes a file the applier reads: the partial download is removed and the fetch fails
/// naming both digests.
///
/// Every call fetches. A file already under the digest's name is one this call has not checked, so
/// it is replaced rather than handed back as the layer.
///
/// What the fetch runs for, every hop included, is taken out of `time_left`, the image's share of
/// [`FETCH_TIME_PER_IMAGE`] still unspent ([`spend`]).
pub(super) fn fetch_layer(
    access: &mut Access<'_>,
    layer: &Layer,
    dir: &Path,
    time_left: &mut Duration,
) -> io::Result<PathBuf> {
    // Read for each layer: what the ones before it unpacked to is on the same filesystem.
    let free = crate::storage::free_bytes(dir);
    spend(time_left, |by| {
        fetch_layer_with(layer, dir, free, |mut sink, cap| {
            access.blob(&layer.digest, &mut sink, cap, by)
        })
    })
}

/// The most time one image's fetch may take, its manifests and all its layers together: spent
/// fetch by fetch, as [`super::unpack::TIME_PER_IMAGE`] is spent layer by layer, so an image cannot
/// multiply it by listing more layers or nesting more indexes. The unpack between two layers is
/// not counted, having a time of its own.
///
/// Each wait for the registry is already bounded (a minute per read, in [`http`]), which ends a
/// registry that goes silent but not one that sends a byte just inside each minute: without this,
/// that one holds a provision for as long as the bytes it is allowed last. Set so the largest image
/// the unpack accepts, 64 GiB, arrives at 5 MB/s (40 Mbit/s) with time to spare, in 3 h 49 min;
/// an image of a few hundred megabytes takes about a minute at that rate. The name lookup of each
/// host is not inside it: it keeps the system resolver's own bounds.
pub(in crate::sandbox::distro) const FETCH_TIME_PER_IMAGE: Duration =
    Duration::from_secs(4 * 60 * 60);

/// Run `fetch` with the deadline what is left of `time_left` gives, and take what it ran for out of
/// `time_left`. Refused before it starts once nothing is left, and a failure that spent the rest is
/// reported as this bound rather than as the read it interrupted.
fn spend<T>(
    time_left: &mut Duration,
    fetch: impl FnOnce(Instant) -> io::Result<T>,
) -> io::Result<T> {
    if time_left.is_zero() {
        return Err(out_of_fetch_time());
    }
    let started = Instant::now();
    let fetched = fetch(started + *time_left);
    let spent = started.elapsed();
    let exhausted = spent >= *time_left;
    *time_left = time_left.saturating_sub(spent);
    fetched.map_err(|e| if exhausted { out_of_fetch_time() } else { e })
}

/// Why an image whose share of [`FETCH_TIME_PER_IMAGE`] is spent is not fetched further.
fn out_of_fetch_time() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "this image takes more than {} hours to fetch: stopping rather than waiting on its \
             registry",
            FETCH_TIME_PER_IMAGE.as_secs() / 3600
        ),
    )
}

/// [`fetch_layer`], with the body written by `fetch` into the sink it is handed, held to the cap it
/// is handed ([`cap_within`] the `free` bytes of the filesystem): the transport is the caller's,
/// and what the bytes must be is decided here.
fn fetch_layer_with(
    layer: &Layer,
    dir: &Path,
    free: Option<u64>,
    fetch: impl FnOnce(&mut dyn io::Write, u64) -> io::Result<u64>,
) -> io::Result<PathBuf> {
    let cap = cap_within(layer, free)?;
    let path = dir.join(layer.digest.replace(':', "-"));
    // The download goes to a temp of this fetch's own, created rather than opened: two fetches of
    // one layer never write into one file, and a symlink left at the name is refused rather than
    // followed. A name something already sits at is stepped over, and it is not this fetch's to
    // remove.
    let (partial, file) = crate::sandbox::atomicfile::create_temp_sibling(&path, None)?;
    let landed = (|| -> io::Result<()> {
        let mut sink = HashingWriter {
            inner: file,
            hasher: Sha256::new(),
        };
        let written = fetch(&mut sink, cap)?;
        let got = format!(
            "sha256:{}",
            crate::plugins::catalogue::to_hex(&sink.hasher.finalize())
        );
        if got != layer.digest {
            return Err(io::Error::other(format!(
                "layer {} came back as {got}",
                layer.digest
            )));
        }
        // A stated size is also checked exactly: the cap refuses a body that overruns it, this
        // refuses one that stops short of it.
        if layer.size > 0 && written != layer.size {
            return Err(io::Error::other(format!(
                "layer {} is {written} bytes, the manifest says {}",
                layer.digest, layer.size
            )));
        }
        std::fs::rename(&partial, &path)
    })();
    // Every failure removes the temp, not only a digest mismatch, and the rename's too: what a
    // fetch that stopped leaves is not a layer, and what this function leaves in the directory is
    // the layers it returned.
    landed.inspect_err(|_| {
        let _ = std::fs::remove_file(&partial);
    })?;
    Ok(path)
}

/// A writer that hashes what passes through it, so the digest is computed from the very bytes that
/// land on disk rather than from a second read of the file.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: io::Write> io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The `sha256:` digest of `bytes`, in the spelling a manifest uses.
fn digest_of(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        crate::plugins::catalogue::to_hex(&Sha256::digest(bytes))
    )
}

// Visible to the rest of `distro` for `tests::transient`, which the image store's provisioning test
// asks the same question with.
#[cfg(test)]
pub(in crate::sandbox) mod tests;

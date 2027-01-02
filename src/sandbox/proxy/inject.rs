//! The host-side credential the proxy injects into an allowed request, and the outbound-leak
//! needle it refuses to let leave the cage verbatim. Both hold a secret's value, so both carry a
//! redacted `Debug` — the value must never reach a log or a panic message.

use std::fmt;

use crate::allowlist::Rule;

mod transfer;

pub(crate) use transfer::Transfer;

/// Whether the `by` entry `entry` names the program `named`: by its content for `sha256:<hex>`, by
/// its exact path for an entry with a `/`, and by its file name otherwise.
fn program_is(entry: &str, named: &super::link::Named) -> bool {
    if let Some(hex) = entry.strip_prefix("sha256:") {
        return named.sha256 == hex;
    }
    if entry.contains('/') {
        return named.exe == entry;
    }
    std::path::Path::new(&named.exe)
        .file_name()
        .is_some_and(|name| name == entry)
}

/// Whether any entry of a `by` list names the program `named` ([`program_is`]). Shared by a
/// credential held for named programs and by a destination reserved for them
/// (`[network.reserve]`), so the two read one list the same way.
pub(super) fn named_by(by: &[String], named: &super::link::Named) -> bool {
    by.iter().any(|entry| program_is(entry, named))
}

/// A resolved credential the proxy injects into requests matching its host/path rule. Injection
/// happens only after a request is ALLOWED, and only when `rule` matches the verified CONNECT host
/// and the decrypted path, so the credential reaches exactly one known destination.
#[derive(Clone)]
pub(crate) struct HeaderInjection {
    /// The concrete host/path the secret is scoped to (an `Ip`/`Host`/`Url` rule).
    pub(crate) rule: Rule,
    /// How the headers it puts on a request come to be.
    pub(crate) form: Form,
    /// The programs this credential is injected for (`[secret] by`), each a bare name, an absolute
    /// in-cage path or `sha256:<hex>`; empty for every program. A request whose connection is held
    /// by none of them is forwarded without it ([`Self::injects_for`]), or refused when
    /// [`Self::by_other`] says so.
    pub(crate) by: Vec<String>,
    /// What a request from a program [`Self::by`] does not name gets.
    pub(crate) by_other: crate::config::ByOther,
}

/// The two ways a credential becomes headers on a request.
///
/// They are one type rather than two injection kinds because everything else about them is the
/// same: both are scoped to one rule, both are selected by the same match, both partition the
/// upstream pool, and both must be named to [`Credentials::observe_head`] so the header they
/// replace is not remembered as the cage's own. What differs is *when* the value exists.
#[derive(Clone)]
pub(crate) enum Form {
    /// One header, formed once host-side from the resolved plaintext, before any request existed.
    /// Every auth point whose value is a constant.
    Fixed { header: String, value: String },
    /// Headers computed per request by a signer plugin. The auth points a fixed value cannot
    /// express: a signature over the request, a per-request nonce, a challenge answered in kind.
    Signed(Signed),
}

/// A signer plugin bound to one credential declaration, and the material it was started with.
#[derive(Clone)]
pub(crate) struct Signed {
    /// The plugin's name, for the record and for a refusal that has to say who refused.
    pub(crate) name: String,
    /// The headers the plugin's manifest declared it may set. Known without asking it, which is
    /// what keeps the *selection* of injections pure: which headers a request will carry is
    /// answerable before any plugin runs, and only their values are not.
    pub(crate) sets: Vec<String>,
    /// The request headers the plugin is shown, beyond the method, host, port and target.
    pub(crate) sees: Vec<String>,
    /// The credential resolved at launch, held for one purpose: it is this injection's
    /// **resolve-time material**, which is what a re-resolution has to differ in for a refresh to
    /// mean anything. The plugin received it (or a marker for it) at its handshake; nothing here
    /// puts it on a wire.
    pub(crate) key: String,
    /// The marker standing in for the credential, when the plugin was not given the value itself.
    /// sbx substitutes it into the plugin's own headers on their way to the wire, so the plugin can
    /// place a credential it never learns.
    pub(crate) marker: Option<std::sync::Arc<super::super::broker::SecretMarker>>,
    /// The plugin that forms the headers, as this copy of the credentials holds it.
    pub(crate) signer: Signer,
    /// The digest this plugin's manifest asked for over the request body, if any. Read *before* the
    /// plugin runs, because it decides whether the caller holds the body at all — which is a choice
    /// about how the request is forwarded, not about how it is signed.
    pub(crate) body_digest: Option<crate::plugins::signer::BodyDigest>,
}

/// A signer plugin as one side holds it.
///
/// The supervisor starts the plugin and hands it its credential; the proxy asks it one question per
/// request. The two copies of a credential set therefore hold different things, and a copy holds one
/// kind only: the supervisor's is built by the launch's resolution, the proxy's is decoded from what
/// the supervisor hands over ([`Transfer`]).
#[derive(Clone)]
pub(crate) enum Signer {
    /// The supervisor's: the running plugin, kept alive by this copy, kept by a re-resolution that
    /// finds it unchanged, and handed over as a descriptor. It signs nothing.
    Running(std::sync::Arc<crate::sandbox::signer::SignerProcess>),
    /// The proxy's: the conversation with plugin `id`, serialized, since it answers one question at
    /// a time and a launch may have many requests in flight.
    Asking {
        id: u64,
        channel: std::sync::Arc<std::sync::Mutex<dyn crate::sandbox::signer::Signing>>,
    },
}

impl Signer {
    /// A conversation with `signing` standing in for a plugin, for the tests of what the proxy does
    /// with an answer.
    #[cfg(test)]
    pub(crate) fn asking(signing: impl crate::sandbox::signer::Signing + 'static) -> Self {
        Signer::Asking {
            id: 0,
            channel: std::sync::Arc::new(std::sync::Mutex::new(signing)),
        }
    }
}

impl HeaderInjection {
    /// One header, formed once host-side from the resolved plaintext.
    pub(crate) fn fixed(rule: Rule, header: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            rule,
            form: Form::Fixed {
                header: header.into(),
                value: value.into(),
            },
            by: Vec::new(),
            by_other: crate::config::ByOther::Bare,
        }
    }

    /// This injection, held for the programs `by` names, a request from any other getting what
    /// `by_other` says.
    pub(crate) fn for_programs(mut self, by: &[String], by_other: crate::config::ByOther) -> Self {
        self.by = by.to_vec();
        self.by_other = by_other;
        self
    }

    /// Whether this credential goes to a request whose connection `caller` holds: always when it is
    /// held for no program in particular; otherwise only when `caller` was named and is one of
    /// them. `caller` is asked only in that second case, since naming a program costs the
    /// supervisor a walk of the cage's `/proc`.
    pub(crate) fn injects_for<'a>(
        &self,
        caller: impl FnOnce() -> Option<&'a super::link::Named>,
    ) -> bool {
        if self.by.is_empty() {
            return true;
        }
        caller().is_some_and(|named| named_by(&self.by, named))
    }

    /// The formed value of a fixed injection, for the tests that assert what reaches the wire.
    ///
    /// A signed injection has no such value, and this panics rather than returning an empty one: a
    /// test asserting on a value that does not exist would pass while checking nothing.
    #[cfg(test)]
    pub(crate) fn value(&self) -> &str {
        match &self.form {
            Form::Fixed { value, .. } => value,
            Form::Signed(signed) => {
                panic!(
                    "`{}` signs per request: there is no formed value",
                    signed.name
                )
            }
        }
    }

    /// Whether a `401` from this credential's destination is worth re-resolving on.
    ///
    /// A fixed value can go stale: the upstream refusing it is the destination saying so, and a
    /// fresh resolution may carry a new one. A signed one cannot. There is no token to refresh —
    /// the value is computed per request — so a re-resolution would hand the same key to a newly
    /// spawned plugin cage, once per refusal, for the life of the session.
    pub(crate) fn refreshable(&self) -> bool {
        matches!(self.form, Form::Fixed { .. })
    }

    /// The header names this injection **may** put on a request, answerable without running
    /// anything: the declaration's own, which for a signer is its manifest's `sets_headers`.
    ///
    /// May, not will. A signer decides per request, so what it actually set is read off the formed
    /// pairs instead ([`super::injected_names`]) wherever the difference matters — skipping a
    /// header nothing replaced would leave a credential the cage sent for itself unlearned. This
    /// answers the questions that are about the declaration alone: whether two resolutions describe
    /// the same set of headers ([`Self::same_value`]), and which of two that write one header a request
    /// receives ([`super::matching_injection_ids`]).
    pub(crate) fn header_names(&self) -> Vec<&str> {
        match &self.form {
            Form::Fixed { header, .. } => vec![header.as_str()],
            Form::Signed(signed) => signed.sets.iter().map(String::as_str).collect(),
        }
    }

    /// What a re-resolution has to differ in for a refresh to be worth installing.
    ///
    /// For a fixed injection this is the formed value, which is what the upstream refused. For a
    /// signed one it is the **key**, not the signature: a signature is a function of the request,
    /// so comparing two of them would compare two different requests and always differ — the
    /// refresh's "the source gave back what was just refused" stop would never fire again, and a
    /// host answering `401` forever would spend a resolver run every thirty seconds for the life
    /// of the session.
    fn material(&self) -> &str {
        match &self.form {
            Form::Fixed { value, .. } => value,
            Form::Signed(signed) => &signed.key,
        }
    }

    /// Whether `other` puts the same **resolve-time material** in the same headers — the test for
    /// "the source gave us back what the upstream just refused".
    ///
    /// Deliberately not a comparison of what goes on the wire: a signed injection's wire value is a
    /// function of the request, so two of them differ for reasons that have nothing to do with the
    /// credential. See [`Self::material`].
    fn same_value(&self, other: &Self) -> bool {
        self.header_names() == other.header_names() && self.material() == other.material()
    }
}

// A manual `Debug` that redacts the value — the formed header carries the secret, so it must
// never reach a log or a panic message.
impl fmt::Debug for HeaderInjection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("HeaderInjection");
        s.field("rule", &self.rule)
            .field("by", &self.by)
            .field("by_other", &self.by_other);
        match &self.form {
            Form::Fixed { header, .. } => s.field("header", header).field("value", &"<redacted>"),
            Form::Signed(signed) => s
                .field("signer", &signed.name)
                .field("sets", &signed.sets)
                .field("key", &"<redacted>"),
        };
        s.finish()
    }
}

/// How a caller offers this request's headers to a signer, without any of them having to agree on
/// a representation. The two HTTP/1.1 paths hold a `Vec<(String, String)>` and the HTTP/2 path an
/// `http::HeaderMap`; a signer is shown a named subset of either.
pub(crate) trait HeaderLookup {
    /// The value of a header by case-insensitive name, if the request carries one.
    fn get(&self, name: &str) -> Option<&str>;

    /// Every value carried under this name, in arrival order.
    ///
    /// The two readings answer different questions, and a request that carries the same header
    /// twice is where they part. A signer is shown one value, because it signs the request the
    /// upstream will read and a duplicated credential header is not a shape a signature has an
    /// answer for. [`Credentials::observe_head`] takes them all: what it is asked is whether the
    /// cage sent a credential, and a client library that adds a default `Authorization` beside an
    /// explicit one sent two. Keeping only the first leaves the other unmasked in a capture and in
    /// `sbx net logs --with-headers`, which is the exposure observing exists to close.
    fn for_each(&self, name: &str, f: &mut dyn FnMut(&str));
}

impl HeaderLookup for Vec<(String, String)> {
    fn get(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn for_each(&self, name: &str, f: &mut dyn FnMut(&str)) {
        for (_, value) in self.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)) {
            f(value);
        }
    }
}

/// One request, in the terms an injection needs to form its headers. Only a signed injection reads
/// any of it; a fixed one was formed before the request existed.
pub(crate) struct RequestFacts<'a> {
    pub(crate) method: &'a str,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    /// The request target as it goes on the wire: the path with its query.
    pub(crate) target: &'a str,
    pub(crate) headers: &'a dyn HeaderLookup,
    /// What the caller established about the request body, where a matched signer asked for it (see
    /// [`CredentialSet::wants_body_digest`]). `None` where nothing asked — and a signer that did ask
    /// then refuses the request rather than signing it as though the body were empty.
    pub(crate) body: Option<&'a crate::sandbox::signer::BodyFacts>,
}

/// Why a request could not be given its credential. Carried rather than logged here, so the caller
/// records the refusal on the same chokepoint every other refusal passes through.
pub(crate) struct SignRefusal {
    /// The plugin that could not sign, named because a refusal that does not say who refused
    /// leaves the user auditing every declaration.
    pub(crate) signer: String,
    pub(crate) why: String,
}

/// The signer feed of one proxy, as [`pairs_for`] records to it: where each answer and each
/// refusal is reported, and the history the record is masked with.
pub(crate) struct SignerFeed<'a> {
    pub(crate) events: &'a super::events::Emitter,
    /// Every value the launch has carried ([`Credentials::masking_needles`]), which the logged path
    /// and the capture are masked with too.
    pub(crate) masking: std::sync::Arc<[SecretNeedle]>,
}

/// The `(header, value)` pairs a request's matched injections put on it.
///
/// Fixed injections contribute what they were formed with. A signed one asks its plugin, once per
/// request, and **any failure refuses the request**: a request that could not be signed is never
/// sent unsigned, since it would arrive at the destination as an anonymous one and come back an
/// authentication error for a reason that has nothing to do with the credential.
///
/// `feed` is where each answer and each refusal is reported for the session's signer feed. It is
/// passed in rather than held on the injection because a credential refresh rebuilds every signed
/// injection from scratch (see [`super::CredentialRefresh`]): a reporter carried on one would have
/// to survive that rebuild, and the feed would go quiet after the first refresh with every unit test
/// still green. `None` where no feed was stood up (the tests, and any launch that declares no
/// signer).
///
/// One session's proxies share that feed — the agent's, and one per invocation of a declared
/// operation — but each records against **its own** needles: the set in `creds` and the history in
/// `feed`. A plugin is told one credential, its own declaration's, which the set covers; it is also
/// shown the request, its target and the headers it `sees`, which the cage wrote, and the record
/// quotes the target itself. A token the cage signed in with may ride there after newer learned
/// tokens have pushed it out of the live set, so the record is masked as the logged path and the
/// capture are: with every value the launch has carried, under the rule of the operator's record
/// ([`SecretNeedle::masks_record_for`]). The exception is a credential under the launch's
/// redaction floor, which has no needle anywhere — the launch says so when it resolves it, and this
/// record is no different from the wire in that respect.
pub(crate) fn pairs_for(
    creds: &CredentialSet,
    ids: &[usize],
    req: &RequestFacts<'_>,
    feed: Option<SignerFeed<'_>>,
) -> Result<Vec<(String, String)>, SignRefusal> {
    use crate::sandbox::signer_control::{SignerKind, signer_detail};
    // Composed and redacted here, on the proxy's side, so the line that leaves carries no value a
    // signer was handed. The set this exchange holds is applied beside the history, which is
    // bounded and need not still carry every value of an older set.
    let record = |kind: SignerKind,
                  signer: &str,
                  request: &str,
                  formed: Option<&str>,
                  claimed: Option<&str>| {
        if let Some(feed) = &feed {
            let masks: Vec<&SecretNeedle> = feed
                .masking
                .iter()
                .chain(&creds.needles)
                .filter(|n| n.masks_record_for(req.host))
                .collect();
            feed.events.send(super::events::ProxyEvent::Signer {
                kind,
                detail: signer_detail(signer, request, formed, claimed, &masks),
            });
        }
    };

    let mut out = Vec::with_capacity(ids.len());
    for &i in ids {
        match &creds.injections[i].form {
            Form::Fixed { header, value } => out.push((header.clone(), value.clone())),
            Form::Signed(signed) => {
                let headers = signed
                    .sees
                    .iter()
                    .filter_map(|name| req.headers.get(name).map(|v| (name.clone(), v.to_string())))
                    .collect();
                // What sbx observed of this request, which leads every line on the feed. The values
                // are never in it — the header *names* are what a reader needs, and they are the
                // manifest's own.
                //
                // Built on demand rather than up front: both readers are inside an `if let
                // Some(log)`, so with no feed attached this allocated a string per request the
                // signer saw — refused ones included — and dropped each unread. A signer runs on
                // the request path, which is where that is worth not doing.
                let asked = || format!("{} {}{}", req.method, req.host, req.target);
                // Every refusal goes out through here and is recorded on its way, those decided
                // before the plugin is asked included: the feed is the one place on the host where
                // the reason a request was not sent is written, `sbx net logs` saying only
                // `signer-refused`.
                let refuse = |why: String| {
                    if feed.is_some() {
                        record(SignerKind::Refuse, &signed.name, &asked(), None, Some(&why));
                    }
                    SignRefusal {
                        signer: signed.name.clone(),
                        why,
                    }
                };
                // A plugin that asked for a body digest is never signed *around*: where the caller
                // established nothing, the request is refused rather than put to the plugin without
                // the fact its scheme was written to cover.
                let body = match signed.body_digest {
                    None => None,
                    Some(want) => match req.body {
                        // There is one body and it is digested once, with the algorithm of the
                        // first matched plugin that asked ([`CredentialSet::wants_body_digest`]). A
                        // second plugin asking by another algorithm would be handed a digest it did
                        // not ask for, so it is refused instead.
                        Some(crate::sandbox::signer::BodyFacts::Held { algorithm, .. })
                            if *algorithm != want.name() =>
                        {
                            return Err(refuse(format!(
                                "another plugin signing this request had its body digested by \
                                 {algorithm}, and this plugin's manifest asks for {}",
                                want.name()
                            )));
                        }
                        Some(facts) => Some(facts),
                        None => {
                            return Err(refuse(
                                "sbx established nothing about this request's body, which this \
                                 plugin's manifest asks to be told"
                                    .to_string(),
                            ));
                        }
                    },
                };
                let ask = crate::sandbox::signer::SignRequest {
                    method: req.method,
                    host: req.host,
                    port: req.port,
                    target: req.target,
                    headers,
                    body,
                };
                // A poisoned lock is a panic in another thread's `sign`, which is not a state to
                // sign in: refuse like any other failure rather than reach past it.
                let signed_headers = match &signed.signer {
                    Signer::Asking { channel, .. } => match channel.lock() {
                        Ok(mut channel) => channel.sign(&ask),
                        Err(_) => Err("the signer plugin is in an unusable state".to_string()),
                    },
                    // The supervisor's copy, which signs nothing: a proxy holding one was handed
                    // no conversation.
                    Signer::Running(_) => Err("the proxy holds no conversation with this signer \
                                               plugin"
                        .to_string()),
                };
                match signed_headers {
                    // The marker is substituted here and nowhere else: on the plugin's own bytes,
                    // on their way out, after they were bounded to the headers its manifest
                    // declared. A plugin that placed the marker gets the credential on the wire; it
                    // never learns what it was.
                    Ok(sig) => {
                        if feed.is_some() {
                            let names: Vec<&str> =
                                sig.headers.iter().map(|(n, _)| n.as_str()).collect();
                            record(
                                SignerKind::Sign,
                                &signed.name,
                                &asked(),
                                Some(&names.join(", ")),
                                sig.label.as_deref(),
                            );
                        }
                        out.extend(sig.headers.into_iter().map(
                            |(name, value)| match &signed.marker {
                                Some(marker) => (name, marker.substitute_str(&value)),
                                None => (name, value),
                            },
                        ))
                    }
                    Err(why) => return Err(refuse(why)),
                }
            }
        }
    }
    Ok(out)
}

/// One of the two searches of a [`SecretNeedle`], for a caller that is told which text it is given.
pub(super) type Search = fn(&SecretNeedle, &[u8], usize) -> Option<usize>;

/// The base of [`digest`]: odd, so that a byte weighs in however far it is from the end.
const DIGEST_BASE: u64 = 0x9E37_79B9_7F4A_7C15;

/// `bytes` read as one number in base [`DIGEST_BASE`], modulo 2^64. That of the window one byte
/// further on is had from it in one step whatever its length, which is what [`SecretNeedle::find_in`]
/// is built on.
fn digest(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |sum: u64, &byte| {
        sum.wrapping_mul(DIGEST_BASE).wrapping_add(u64::from(byte))
    })
}

#[cfg(test)]
thread_local! {
    /// How many windows [`SecretNeedle::find_in`] has compared on this thread.
    static WINDOWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };

    /// How many bytes the searches for a needle have been given to look through on this thread.
    static SEARCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many windows of a text `searches` has [`SecretNeedle::find_in`] compare.
#[cfg(test)]
pub(crate) fn windows_in(searches: impl FnOnce()) -> usize {
    WINDOWS.set(0);
    searches();
    WINDOWS.get()
}

/// How many bytes `searches` has the searches for a needle look through, each needle counted.
#[cfg(test)]
pub(crate) fn searched_in(searches: impl FnOnce()) -> usize {
    SEARCHED.set(0);
    searches();
    SEARCHED.get()
}

/// The form a learned needle's destination is recorded and compared under. It is the allowlist's
/// own [`canonical_host`](crate::allowlist::canonical_host) — the same normalization the verdict
/// applies to the host it just authorized — so the two sides cannot drift into disagreeing about
/// what one host is. Every caller passes a host that is already free of its port (the planes carry
/// host and port separately), and canonicalization settles case, a trailing dot, and an IP literal.
fn host_key(host: &str) -> String {
    crate::allowlist::canonical_host(host)
}

/// A configured secret's value the proxy refuses to let leave the cage verbatim in an outbound
/// request head — the egress leak tripwire. Held as raw bytes so the byte-substring scan matches
/// whatever spelling reaches the wire (the plaintext, or its base64 form for Basic). Its `Debug`
/// is redacted so the value can never reach a log or a panic message.
///
/// It also carries the credential's **logical name**, which the wire path ignores (it substitutes
/// length-preserving `*`) and a text sink uses to render `${name}` — one needle set, two
/// renderings. The name is a label, never secret, so `Debug` shows it: it is what makes a redacted
/// `Debug` line diagnosable.
#[derive(Clone)]
pub(crate) struct SecretNeedle {
    name: String,
    bytes: Vec<u8>,
    /// The substring searcher of [`Self::find_in_stream`], built once with the needle rather than
    /// per scan.
    ///
    /// It is here rather than at the call sites because the scan is not a one-off: a response body
    /// from an injection-target host is scanned chunk by chunk for as long as it streams, so a
    /// searcher rebuilt per chunk would pay its setup on every read. The searcher moves tens of
    /// GiB/s where a walk of every position moves less than one, which is the difference between
    /// the scan being invisible next to the relay's own copy and being the thing that caps its
    /// throughput.
    finder: memchr::memmem::Finder<'static>,
    /// The [`digest`] of `bytes`, which [`Self::find_in`] compares with that of each window.
    digest: u64,
    /// What a byte weighs once a whole window has passed over it, by which it leaves the digest.
    leaving: u64,
    /// The Knuth-Morris-Pratt failure table for `bytes`: `fail[i]` is the length of the longest
    /// proper prefix of `bytes[..=i]` that is also a suffix of it.
    ///
    /// It answers one question, [`Self::prefix_suffix_len`], and it is built with the needle for
    /// the same reason the searcher is: that question is asked of every record a size cap cut, and
    /// testing each candidate length in turn would be quadratic in the needle, whose *value* is
    /// chosen by the cage — an `Authorization` of 16 KiB of one repeated byte made the decision
    /// cost 1.4 ms against 22 us for masking 64 KiB beside it, on a host thread outside the cage's
    /// own limits. With this table the walk is linear in the needle and there is no shape of value
    /// that is worse than another.
    fail: Vec<u32>,
    /// Whether this needle was **learned from traffic** rather than derived from a declaration.
    ///
    /// It decides what survives a re-resolution. A declared needle is replaced by the re-resolved
    /// value of the same declaration; an observed one has no declaration behind it, so nothing
    /// replaces it and dropping it is simply losing it — see [`Credentials::replace`].
    observed: bool,
    /// For a **learned** needle, the hosts it may travel to — its own service, lowercased and
    /// without a port. `None` for a declared one.
    ///
    /// The outbound tripwire skips a learned needle on a request bound for one of these, and only
    /// there. What the tripwire exists to stop is the cage taking a credential it acquired for one
    /// service and re-sending it to ANOTHER; scanning it on the way back to its own service refuses
    /// the app's own authenticated traffic instead, so an app that signs itself in cuts its own
    /// session off at the second request.
    ///
    /// It is a set rather than the one host sbx saw, because a service is not one host: an app that
    /// signs in on one name and calls its API on another would otherwise refuse its own traffic on
    /// the second name for the reason above. Which names belong together is not inferable — the
    /// registrable domains of a real pair differ — so it comes from the `[network]
    /// shared_credential` group containing the host it was learned on, and is that host alone when
    /// no group names it. A declared needle keeps `None` and is therefore scanned everywhere, which
    /// stays correct: the cage never holds a declared value in the first place, so its appearance
    /// anywhere — destination included — is a leak.
    dest: Option<Vec<String>>,
    /// Whether a **declared** value has been replaced by a re-resolution. Nothing injects it any
    /// more, and it is searched for as before: see [`RETIRED_MAX`].
    retired: bool,
}

impl SecretNeedle {
    /// A needle whose name is the credential's logical name — for a value a declaration produced.
    pub(crate) fn named(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        let finder = memchr::memmem::Finder::new(&bytes).into_owned();
        let fail = failure_table(&bytes);
        Self {
            name: name.into(),
            digest: digest(&bytes),
            leaving: bytes
                .iter()
                .fold(1, |weight: u64, _| weight.wrapping_mul(DIGEST_BASE)),
            bytes,
            finder,
            fail,
            observed: false,
            dest: None,
            retired: false,
        }
    }

    /// A needle for a credential sbx **saw** rather than issued: an app's own sign-in, remembered by
    /// [`Credentials::observe`] so the tripwires cover it too. `service` is the host it was
    /// travelling to together with any the launch declared to share its credential, which
    /// [`Self::scanned_for`] then exempts — see the field's own note.
    fn learned(name: impl Into<String>, bytes: Vec<u8>, service: Vec<String>) -> Self {
        Self {
            observed: true,
            dest: Some(service),
            ..Self::named(name, bytes)
        }
    }

    /// The length of the longest suffix of `window` that is a **proper prefix** of this needle.
    ///
    /// What a record cut short may still hold of this needle, and no more: a tail that spells its
    /// beginning may be the needle, cut, while a tail that spells no beginning is no part of it.
    /// Ordinary traffic ends in neither, so the usual answer is zero.
    ///
    /// Only the last `len - 1` bytes are walked, because the answer cannot be longer than that and a
    /// suffix of the window that short is a suffix of them too. Walking exactly that many is also
    /// what makes the result a *proper* prefix without testing for it: each byte advances the match
    /// by at most one from a start of zero, so `len - 1` bytes cannot reach `len`, and no full match
    /// is there to fall back from.
    pub(crate) fn prefix_suffix_len(&self, window: &[u8]) -> usize {
        let p = &self.bytes;
        if p.len() < 2 {
            // A single byte has no proper prefix, so nothing about it can straddle a read.
            return 0;
        }
        let from = window.len().saturating_sub(p.len() - 1);
        let mut matched = 0usize;
        for &b in &window[from..] {
            while matched > 0 && p[matched] != b {
                matched = self.fail[matched - 1] as usize;
            }
            if p[matched] == b {
                matched += 1;
            }
        }
        matched
    }

    /// Whether this needle was learned from traffic rather than declared.
    pub(crate) fn is_observed(&self) -> bool {
        self.observed
    }

    /// Whether this needle is a declaration's value that a re-resolution has since replaced.
    fn is_retired(&self) -> bool {
        self.retired
    }

    /// This needle, once the declaration it came from has another value.
    fn into_retired(self) -> Self {
        Self {
            retired: true,
            ..self
        }
    }

    /// Whether the outbound tripwire scans for this needle on a request bound for `host`.
    ///
    /// True for every declared needle, and for a learned one everywhere except the hosts of the
    /// service it was learned on. The comparison is on the same normalized form both sides record
    /// ([`host_key`]), because an exemption that fails to match is invisible: the request is refused
    /// and the reason looks like the credential really did go somewhere it should not.
    pub(crate) fn scanned_for(&self, host: &str) -> bool {
        match &self.dest {
            None => true,
            Some(service) => {
                let host = host_key(host);
                !service
                    .iter()
                    .any(|entry| crate::allowlist::shared_credential_covers(entry, &host))
            }
        }
    }

    /// Whether the **operator's own record** of an exchange with `host` masks this needle: the
    /// traffic capture `sbx net logs` prints, and the request path that enters the event ring and
    /// the pending queue.
    ///
    /// A declared needle is masked everywhere. Its value was issued host-side and the cage never
    /// holds it, so wherever it appears it is a value the operator asked sbx to keep out of sight.
    ///
    /// A learned one is masked on the service it was learned on and nowhere else, which is
    /// [`Self::scanned_for`] read the other way round. The two questions have the same answer for
    /// the same reason: on its own service the value is the app's credential doing its job, so it
    /// is neither scanned as a leak nor printed in the record; anywhere else it is a leak, so it
    /// **is** scanned and it must stay legible in the record, which is where a reader goes to see
    /// where it went.
    ///
    /// The asymmetry matters because a learned needle's bytes are the cage's to choose. It sends a
    /// value in an auth header and the proxy remembers it, so masking learned needles across the
    /// whole record would hand a cage a small budget of arbitrary strings it could make disappear
    /// from what the operator reads, with the seeding request looking exactly like an
    /// authenticated one. Bounded to its own service, that budget buys the cage nothing it did not
    /// already have: bytes it sent to the host it sent them to.
    pub(crate) fn masks_record_for(&self, host: &str) -> bool {
        !self.observed || !self.scanned_for(host)
    }

    /// Whether this needle masks what `other` does, in the record of every exchange `other` masks:
    /// the same bytes, for the same service. A value learned on two services is two needles, since
    /// each masks the record of its own ([`Self::masks_record_for`]).
    fn masks_as(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.observed == other.observed && self.dest == other.dest
    }

    /// The needle bytes — used by the scan, and by the egress tests to confirm a needle was
    /// derived. Deliberately a named method, never `Debug`, so it is only ever read explicitly.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The offset of this needle's first occurrence in `haystack` at or after `from`, if any.
    ///
    /// **Up to the occurrence, the work depends on the lengths alone, never on what the needle
    /// says.** The cage writes most of the text that is searched and can time the answer, and a
    /// search that skips ahead where the bytes differ, as [`Self::find_in_stream`] does, takes the
    /// longer the more of the needle the text spells: enough to try a value one character at a
    /// time. Here every window of the needle's length is reached, each summed up by a [`digest`]
    /// carried over from the one before, and that one number is all that is compared.
    ///
    /// A window with the needle's digest is handed to the searcher, which answers whether it is the
    /// needle, and looks at the rest when it is not: two texts can share a digest without being the
    /// same, but writing one of them takes knowing the other.
    ///
    /// A needle learned from the cage's own traffic is a value the cage sent, so there is nothing
    /// to keep from it, and as many as [`NEEDLE_HISTORY_MAX`] of them can be searched for at once:
    /// it is found at the pace of a stream.
    pub(crate) fn find_in(&self, haystack: &[u8], from: usize) -> Option<usize> {
        if self.observed {
            return self.find_in_stream(haystack, from);
        }
        let (text, len) = (haystack.get(from..)?, self.bytes.len());
        if len == 0 || text.len() < len {
            return None;
        }
        #[cfg(test)]
        SEARCHED.set(SEARCHED.get() + text.len());
        let (first, rest) = text.split_at(len);
        let mut window = digest(first);
        for (at, (&out, &next)) in text.iter().zip(rest).enumerate() {
            #[cfg(test)]
            WINDOWS.set(WINDOWS.get() + 1);
            if window == self.digest {
                return self.find_in_stream(haystack, from + at);
            }
            let left = u64::from(out).wrapping_mul(self.leaving);
            window = window
                .wrapping_mul(DIGEST_BASE)
                .wrapping_add(u64::from(next).wrapping_sub(left));
        }
        #[cfg(test)]
        WINDOWS.set(WINDOWS.get() + 1);
        if window == self.digest {
            return self.find_in_stream(haystack, haystack.len() - len);
        }
        None
    }

    /// [`Self::find_in`] at the pace of a stream, for what a host sends on its way into the cage:
    /// the body of a response and the frames of a WebSocket. How long it takes depends on what the
    /// needle says, so it is for a text that has come over the network, whose own time is in the
    /// answer, and that can be of any length; every other search is [`Self::find_in`].
    pub(crate) fn find_in_stream(&self, haystack: &[u8], from: usize) -> Option<usize> {
        if self.bytes.is_empty() || from > haystack.len() {
            return None;
        }
        #[cfg(test)]
        SEARCHED.set(SEARCHED.get() + haystack.len() - from);
        self.finder.find(&haystack[from..]).map(|at| from + at)
    }

    /// The credential's logical name, for the `${name}` rendering on a text sink.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for SecretNeedle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretNeedle({}, <redacted {} bytes>)",
            self.name,
            self.bytes.len()
        )
    }
}

/// One resolved credential state: the header injections the proxy applies, and the needles its
/// tripwires scan for. They are one type rather than two fields because they are two renderings of
/// the *same* resolved plaintexts — a needle set that does not match the values being injected is
/// worse than none, since the stale value stays tripwired while the live one crosses unwatched.
/// Holding them together makes that pairing structural instead of a rule someone must remember.
///
/// The needles say more than the injections do in one way: once [`Credentials::replace`] has
/// installed the set, they hold the values it replaced as well, up to [`RETIRED_MAX`] of them.
pub(crate) struct CredentialSet {
    pub(crate) injections: Vec<HeaderInjection>,
    pub(crate) needles: Vec<SecretNeedle>,
}

impl CredentialSet {
    /// The digest a matched signer asks to be told over this request's body, if one does.
    ///
    /// Answered from the manifests alone, before any plugin runs, because the answer decides how the
    /// request is *forwarded*: a body sbx must digest is one it holds rather than streams, and that
    /// choice is made before the head goes out. There is one body, and it is held and digested once
    /// however many matched injections ask about it.
    pub(crate) fn wants_body_digest(
        &self,
        ids: &[usize],
    ) -> Option<crate::plugins::signer::BodyDigest> {
        ids.iter().find_map(|&i| match &self.injections[i].form {
            Form::Signed(signed) => signed.body_digest,
            Form::Fixed { .. } => None,
        })
    }

    /// Whether a response from `host` is scanned for a reflected credential before it is relayed
    /// into the cage.
    ///
    /// A configured secret can only re-enter the cage by being *reflected* by a host an injection
    /// targets (an echo or debug endpoint, or one that stores the credential and later returns it),
    /// so the mask is scoped to exactly those hosts. Every other response — notably the large
    /// built-in downloads — is relayed untouched, which is what keeps the scan off the traffic that
    /// could never carry a reflection back.
    ///
    /// The empty-needle short-circuit is load-bearing rather than tidy: it is what keeps a launch
    /// with no secrets from paying for the injection walk on every response it relays.
    ///
    /// Every inspected plane asks this one question of one function, because the answer decides
    /// whether a secret crosses back into the cage: widening it (a `Subdomain` rule, which
    /// [`names_exact_host`](super::names_exact_host) answers `false` for today) must widen it for
    /// HTTP/1.1 and HTTP/2 together, and a plane left behind is a plane relaying the value in clear.
    pub(crate) fn masks_reflection_for(&self, host: &str) -> bool {
        !self.needles.is_empty()
            && self
                .injections
                .iter()
                .any(|inj| super::names_exact_host(host, Some(&inj.rule)))
    }
}

/// What one response is masked against, from its head to its last byte: the values its exchange
/// began under, and every declared one installed since.
///
/// A response can stream for hours past the refresh that replaced a credential, and the host it
/// comes from is sent the new value by every request after it. It reflects that one as readily as
/// the one this exchange carried, so the set is read again as the response goes
/// ([`Self::catch_up`]) rather than once at its head.
///
/// It only grows. A value the response is already searched for may be half read when the set in
/// force lets go of it, and the half still to come would cross unmasked.
pub(crate) struct ResponseMask {
    live: std::sync::Arc<Credentials>,
    began: std::sync::Arc<CredentialSet>,
    /// The set last read, held so that another cannot be found at its address.
    seen: std::sync::Arc<CredentialSet>,
    since: Vec<SecretNeedle>,
}

impl ResponseMask {
    /// The mask of a response from `host` to an exchange that `began` under one set of `live`, or
    /// `None` where such a response is relayed as it comes
    /// ([`CredentialSet::masks_reflection_for`]).
    pub(crate) fn of(
        live: &std::sync::Arc<Credentials>,
        began: &std::sync::Arc<CredentialSet>,
        host: &str,
    ) -> Option<Self> {
        began.masks_reflection_for(host).then(|| Self {
            live: live.clone(),
            began: began.clone(),
            seen: began.clone(),
            since: Vec::new(),
        })
    }

    /// A mask of `needles` alone, for a test of the relay itself.
    #[cfg(test)]
    pub(crate) fn against(needles: &[SecretNeedle]) -> Self {
        let live = std::sync::Arc::new(Credentials::new(
            Vec::new(),
            needles.to_vec(),
            crate::sandbox::redact::MIN_LEN_DEFAULT,
            Vec::new(),
        ));
        let began = live.snapshot();
        Self {
            live,
            seen: began.clone(),
            began,
            since: Vec::new(),
        }
    }

    /// Take in the declared values installed since the last call, and tell whether there are any.
    /// Asked after a read and before it is searched, so that a value is known by the time the host
    /// can have sent it back. An unchanged set costs one pointer comparison.
    ///
    /// A value the cage has sent for itself since is not taken: it holds that one already, and it
    /// can send as many as it likes, each of which would be searched for until the response ends.
    /// A declared value is replaced once in [`MIN_REFRESH_GAP`] at the most.
    pub(crate) fn catch_up(&mut self) -> bool {
        let latest = self.live.snapshot();
        if std::sync::Arc::ptr_eq(&latest, &self.seen) {
            return false;
        }
        let held = self.since.len();
        for needle in latest.needles.iter().filter(|n| !n.is_observed()) {
            if !self.needles().any(|n| n.as_bytes() == needle.as_bytes()) {
                self.since.push(needle.clone());
            }
        }
        self.seen = latest;
        self.since.len() > held
    }

    /// The values to mask.
    pub(crate) fn needles(&self) -> impl Iterator<Item = &SecretNeedle> + Clone {
        self.began.needles.iter().chain(&self.since)
    }
}

/// The live credential state, shared by every consumer that scans or injects: the HTTP/1.1 path, the
/// HTTP/2 path, and the capture ring's masking. A credential can be re-resolved mid-session (an
/// access token the upstream has expired), so this is read through a snapshot rather than borrowed.
///
/// Copy-on-write rather than a plain `RwLock<CredentialSet>`: the read side is the proxy's hottest
/// loop — every request head, every response chunk — and a reader that had to clone the needles
/// would pay for their bytes on each pass, while one holding a guard across a streaming body would
/// block the refresh for as long as the body runs. Swapping an `Arc` costs a refcount either way,
/// and a reader keeps a coherent set for the whole exchange even if a refresh lands mid-flight.
pub(crate) struct Credentials {
    /// The live set. Taken through [`crate::sandbox::locks`], recovering from a panic that poisoned
    /// it, which is live policy rather than a record and so owes its own argument here. The set is
    /// replaced whole, by swapping the `Arc` as the last statement of each writer, so a holder that
    /// panics leaves the previous set intact: never one half-built. What a writer touches before
    /// that swap is [`Self::generation`], which only moves forward and at worst builds a pool key
    /// nothing will match, and [`Self::masking`], which at worst holds one more value than it would
    /// have. Both err on the safe side. The alternative, an empty set handed to every reader after
    /// the panic, applies no credential and blinds the outbound tripwire and the response masking
    /// for the rest of the session without a word.
    current: std::sync::RwLock<std::sync::Arc<CredentialSet>>,
    /// How many times this launch's declared set has been replaced. Not a version of the values and
    /// never derived from them: it is a counter, so nothing about a credential can be read back out
    /// of it. It exists for the upstream pool, whose key is exact in *rules* — which injections a
    /// request carries — and would be equal across a refresh: a connection parked while the old
    /// value was in flight would stay on offer to a request carrying the new one. Counting the
    /// replacements makes the key exact in generations too, without putting a secret in it.
    generation: std::sync::atomic::AtomicU64,
    /// The launch's `[redact] min_len`. Held because [`Credentials::observe`] builds needles of its
    /// own after the launch resolved its declared ones, and a needle it adds must clear the same
    /// floor as those — see [`OBSERVE_MIN_LEN`].
    min_len: usize,
    /// The launch's `[network] shared_credential` groups, canonicalized by the config layer (which
    /// is where a `*.domain` entry keeps its prefix and its domain is normalized). Read once per
    /// learned
    /// needle, to give it the whole service rather than the single host sbx happened to see the
    /// credential going to. Held here rather than consulted per request because
    /// [`SecretNeedle::scanned_for`] runs against every request head: resolving the group at learn
    /// time keeps that a membership test with no reachback.
    shared_credential: Vec<Vec<String>>,
    /// Every needle value this state has carried, bounded: what a traffic capture is masked with.
    /// See [`Credentials::masking_needles`].
    ///
    /// Updated at the two places a value leaves the live set, [`Credentials::replace`] and the
    /// eviction in [`Credentials::observe`], under the write lock that installs the new set, so no
    /// value can be live and then gone without passing through it. Taken while that lock is held
    /// or on its own, never the other way round.
    masking: std::sync::Mutex<std::sync::Arc<[SecretNeedle]>>,
}

impl Credentials {
    /// The state as first resolved, host-side, before the cage started.
    pub(crate) fn new(
        injections: Vec<HeaderInjection>,
        needles: Vec<SecretNeedle>,
        min_len: usize,
        shared_credential: Vec<Vec<String>>,
    ) -> Self {
        Self {
            masking: std::sync::Mutex::new(std::sync::Arc::from(needles.clone())),
            current: std::sync::RwLock::new(std::sync::Arc::new(CredentialSet {
                injections,
                needles,
            })),
            min_len,
            shared_credential,
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The hosts a credential learned on `dest` may travel to: the declared group containing it, or
    /// `dest` alone when no group names it — which is the behaviour that predates the field.
    fn service_of(&self, dest: &str) -> Vec<String> {
        let host = host_key(dest);
        match self.shared_credential.iter().find(|group| {
            group
                .iter()
                .any(|entry| crate::allowlist::shared_credential_covers(entry, &host))
        }) {
            Some(group) => group.clone(),
            None => vec![host],
        }
    }

    /// The floor this state was built with, so a caller that rebuilds one side of it (the test-only
    /// half-replacements) carries the same floor rather than silently reverting to the built-in one.
    #[cfg(test)]
    pub(crate) fn min_len(&self) -> usize {
        self.min_len
    }

    /// Which generation of the declared set is in force. A pool key reads it only through
    /// [`Self::snapshot_with_generation`]: read on its own, it can describe a set other than the one
    /// the caller holds.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The set to use for one exchange. Take it once and keep it: re-reading mid-exchange could
    /// inject one credential and scan for another. A lock a panic poisoned still yields the set in
    /// force, for the reason given at [`Self::current`].
    pub(crate) fn snapshot(&self) -> std::sync::Arc<CredentialSet> {
        crate::sandbox::locks::read_locked(&self.current).clone()
    }

    /// [`Self::snapshot`], with the generation that set belongs to: what an exchange whose upstream
    /// connection may be pooled takes, so that two requests separated by a refresh cannot be
    /// offered one another's parked connection.
    ///
    /// Read together, under the lock [`Self::replace`] installs a set and counts it under. A pool
    /// key is exact in injection positions, and positions are equal across a re-resolution, so a
    /// generation read apart from the set, after a replacement has landed, is the generation every
    /// request under the new set reads as well: the key of a request carrying the old value is then
    /// the key of every request carrying the new one, and the connection it parks is offered to
    /// them.
    pub(crate) fn snapshot_with_generation(&self) -> (std::sync::Arc<CredentialSet>, u64) {
        let current = crate::sandbox::locks::read_locked(&self.current);
        (current.clone(), self.generation())
    }

    /// The needle set a traffic capture is masked with: every value this state has carried, not
    /// only the ones it carries now.
    ///
    /// The live set is necessary and not sufficient, because a capture is filed *after* the
    /// exchange it describes and a re-resolution commonly lands in between: a `401` on this very
    /// exchange is the ordinary way a token is replaced. Retiring a value from injection is not
    /// retiring it from *scanning*. The retired values are recorded when they leave the live set,
    /// rather than noticed by whoever next reads it, so a value that was live only between two
    /// re-resolutions is kept as surely as one a capture happened to see.
    ///
    /// What it costs is the retired values kept in host memory for the life of the launch, never
    /// written, never rendered, and exactly what this state already does with the current ones.
    pub(crate) fn masking_needles(&self) -> std::sync::Arc<[SecretNeedle]> {
        crate::sandbox::locks::locked(&self.masking).clone()
    }

    /// Fold the live set about to be installed into [`Self::masking`]. Called with the write lock on
    /// the live set held, so the two change together.
    fn record_masking(&self, live: &[SecretNeedle]) {
        let mut masking = crate::sandbox::locks::locked(&self.masking);
        *masking = masking_after(&masking, live);
    }

    /// Install a newly resolved state. Exchanges already in flight keep the snapshot they took, so
    /// a refresh never changes what a running request injects halfway through.
    pub(crate) fn replace(&self, set: CredentialSet) {
        let mut current = crate::sandbox::locks::write_locked(&self.current);
        // Counted under the same lock that installs the set, so a pool key read after this cannot
        // see the new values under the old generation. It only ever moves forward, and a reader that
        // saw the previous number simply keeps its own parked connections to itself.
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // What the re-resolution produced is the whole of the *declared* state, and replaces it.
        // What it cannot speak for is what was **learned**: an app's own credential belongs to no
        // declaration, so a re-resolution has nothing to offer in its place and taking the answer
        // wholesale would simply drop it — leaving the value the cage actually authenticates with
        // un-tripwired on the way out, unmasked on the way back, and unmasked in the capture. It is
        // carried across, minus anything the new declared set already covers.
        let mut needles = set.needles;
        let (learned, declared): (Vec<SecretNeedle>, Vec<SecretNeedle>) = current
            .needles
            .iter()
            .filter(|n| !needles.iter().any(|kept| kept.as_bytes() == n.as_bytes()))
            .cloned()
            .partition(SecretNeedle::is_observed);
        // The declared values this set replaces are kept beside it, the newest last. Those replaced
        // before them make room first, and one that is in force again is not among them.
        let (mut retired, replaced): (Vec<SecretNeedle>, Vec<SecretNeedle>) =
            declared.into_iter().partition(SecretNeedle::is_retired);
        retired.extend(replaced.into_iter().map(SecretNeedle::into_retired));
        retired.drain(..retired.len().saturating_sub(RETIRED_MAX));
        needles.extend(learned);
        needles.extend(retired);
        self.record_masking(&needles);
        *current = std::sync::Arc::new(CredentialSet {
            injections: set.injections,
            needles,
        });
    }

    /// Remember a credential the cage sent for itself, so the tripwires cover it too. Reports
    /// whether it was newly kept.
    ///
    /// A credential an app obtained by its own sign-in is invisible to everything here: it belongs
    /// to no declaration, so nothing refuses it on the way out and nothing masks it on the way
    /// back. sbx already *sees* it — it terminates the TLS — so the only question is whether it
    /// retains it. Retaining it costs a value held in host memory, never written; not retaining it
    /// leaves the credential with no protection at all.
    ///
    /// What it does **not** buy is a value hidden from the operator. A learned needle is masked out
    /// of the traffic capture and the logged path for the service it was learned on and nowhere
    /// else ([`SecretNeedle::masks_record_for`]), because the bytes here are the cage's to choose:
    /// a learned needle that masked the whole record would let a cage decide what
    /// `sbx net logs --with-headers` can still show.
    ///
    /// This is a net over the cage's traffic, not a boundary, and it is a net the cage feeds. It
    /// cannot tell a credential an app signed in for from a value sent to occupy a slot, since both
    /// are just header values on allowed requests. What the cap and its eviction settle is which
    /// eight are held; nothing here can settle whether they are the eight that matter.
    ///
    /// Only the injections are authoritative for what gets *sent*: this never adds an injection, so
    /// observing can change what is scanned but never what the cage authenticates as.
    pub(crate) fn observe(&self, header: &str, value: &str, dest: &str) -> bool {
        let credential = credential_in(header, value);
        // The higher of the two floors. `OBSERVE_MIN_LEN` is not itself configurable: it states a
        // *relation* — an inferred credential is held to a stricter floor than a declared one — and
        // that relation is what breaks the moment a launch raises `[redact] min_len` above it. Take
        // the maximum and it holds at every setting.
        if credential.len() < OBSERVE_MIN_LEN.max(self.min_len) {
            return false;
        }
        let bytes = credential.as_bytes();
        // Only the duplicate check refuses. The cap is enforced by eviction below, over the
        // **learned** needles alone, which is what [`OBSERVE_MAX`] bounds: what a cage rotating
        // through values can add, never a declared needle. Counting the whole set turned the
        // ceiling into a switch — `HeaderShape::needles` emits *two* needles for a `basic`-shaped
        // secret, so four declared credentials filled it and this function then learned nothing for
        // the rest of the launch, silently leaving every cage-acquired token outside the redaction
        // and the outbound tripwire.
        {
            let current = self.snapshot();
            if current.needles.iter().any(|n| n.as_bytes() == bytes) {
                return false;
            }
        }
        let mut current = crate::sandbox::locks::write_locked(&self.current);
        // Re-checked under the write lock: two threads can reach the check above with the same new
        // credential, and a duplicate needle would scan the same bytes twice for the same result.
        if current.needles.iter().any(|n| n.as_bytes() == bytes) {
            return false;
        }
        let mut needles = current.needles.clone();
        // Room is made rather than the new value refused, and the two are not the same policy on an
        // adversary that fills this set for free. What goes out is the least recently learned, and
        // only ever a learned one: a declared needle is not what `OBSERVE_MAX` bounds.
        while needles.iter().filter(|n| n.is_observed()).count() >= OBSERVE_MAX {
            let Some(oldest) = needles.iter().position(|n| n.is_observed()) else {
                break;
            };
            needles.remove(oldest);
        }
        needles.push(SecretNeedle::learned(
            format!("observed:{header}"),
            bytes.to_vec(),
            self.service_of(dest),
        ));
        self.record_masking(&needles);
        *current = std::sync::Arc::new(CredentialSet {
            injections: current.injections.clone(),
            needles,
        });
        true
    }

    /// Remember every credential a request head carries, given the head's headers and the names of
    /// the headers this request will have **replaced** by injection.
    ///
    /// The caller must have established that the request was **allowed**: observing a refused one
    /// would let an agent seed the scan set by aiming at hosts it knows are denied.
    ///
    /// A header being injected is skipped, and that exclusion is load-bearing rather than an
    /// optimisation. The value the client put there is stripped and never reaches the wire, so
    /// there is nothing to tripwire — while remembering it would tripwire *the client's own
    /// placeholder*, and the next request carrying that same placeholder would be refused as an
    /// outbound leak. That is the exact shape of the intended setup, where an application holds a
    /// worthless value and sbx substitutes the real one on every request: observing the placeholder
    /// would break the design it exists to protect.
    ///
    /// The exclusion therefore has to answer "is this header being replaced?" with the SAME equality
    /// the replacement uses — [`super::header_name_eq`], which folds `_` onto `-` as well as case.
    /// Matching on case alone here left a gap between the two: an injection declared `X_Api_Key`
    /// still stripped a client's `X-Api-Key` (the strip folds), while this filter did not recognise
    /// the pair, so the placeholder it stripped was learned as a needle and the next request
    /// carrying it was refused as an outbound leak.
    ///
    /// Reads through a [`HeaderLookup`] so every plane can call it with what it already holds: the
    /// HTTP/1.1 planes' parsed pairs, and the HTTP/2 plane's decoded header map. The alternative was
    /// a signature only one plane could satisfy, which is how this ended up running on one plane out
    /// of three in the first place.
    pub(crate) fn observe_head(
        &self,
        headers: &dyn HeaderLookup,
        injected: &[&str],
        dest: &str,
    ) -> usize {
        let mut kept = 0;
        for name in OBSERVED_AUTH_HEADERS
            .iter()
            .filter(|name| !injected.iter().any(|inj| super::header_name_eq(name, inj)))
        {
            headers.for_each(name, &mut |value| {
                if self.observe(name, value, dest) {
                    kept += 1;
                }
            });
        }
        kept
    }
}

/// How many declared values [`Credentials::replace`] goes on searching requests and responses for
/// once they have been replaced.
///
/// A value stops being sent when another takes its place, and nothing else about it changes. The
/// service it is for may honour it until it expires, a host that kept it may return it later, and
/// the cage may hold it from there. What was refused on the way out and masked on the way in is
/// therefore refused and masked still.
///
/// Far fewer than [`NEEDLE_HISTORY_MAX`], which bounds what a record is masked with once the
/// exchange is over: each of these is searched for in every request head and in every read of a
/// response from an injected host, while they are relayed.
pub(crate) const RETIRED_MAX: usize = 32;

/// How many needle values [`Credentials::masking_needles`] keeps: the live ones plus the retired
/// ones. A ceiling rather than an unbounded union because every needle is scanned over every
/// captured part, so the set bounds the masking cost as well as the memory: a launch declaring a
/// handful of credentials and refreshing them all session stays far inside it, and past it the
/// least recently seen values are dropped first.
pub(crate) const NEEDLE_HISTORY_MAX: usize = 256;

/// The masking set once `live` is installed over `history`: `history` with every live value it
/// lacks appended, trimmed to [`NEEDLE_HISTORY_MAX`] without ever dropping a live value.
fn masking_after(
    history: &std::sync::Arc<[SecretNeedle]>,
    live: &[SecretNeedle],
) -> std::sync::Arc<[SecretNeedle]> {
    // The ordinary case, a set that introduces nothing new, costs one comparison per needle and no
    // allocation.
    if live.iter().all(|n| history.iter().any(|h| h.masks_as(n))) {
        return history.clone();
    }
    let mut merged: Vec<SecretNeedle> = history.to_vec();
    for n in live {
        if !merged.iter().any(|h| h.masks_as(n)) {
            merged.push(n.clone());
        }
    }
    // "The live values are appended last" is not enough to make dropping from the front safe, hence
    // the split. A value already in the history is not re-appended by the loop above, since it is
    // already there, so a credential declared once and never re-resolved (a static `API_KEY`) stays
    // at index 0 for the life of the launch while a refreshing OAuth token pushes the set past the
    // cap. A drain from the front would then take the static one, and the next capture would be
    // masked against a set without it: `sbx net logs --with-headers` would print that key in
    // cleartext.
    //
    // `partition` keeps relative order within each half, which is what the drain depends on: each
    // half stays least-recently-seen-first. And the cap yields before a live value does, since the
    // drain never reaches into `live`: exceeding a ceiling that exists to bound scan cost is a
    // cost, while dropping a live needle is a disclosure.
    let (retired, live): (Vec<SecretNeedle>, Vec<SecretNeedle>) = merged
        .into_iter()
        .partition(|h| !live.iter().any(|n| n.masks_as(h)));
    // The retired half holds two unlike things, and the cage decides how much of one there is. A
    // retired *declared* value is one sbx issued and the cage never held: a capture filed after the
    // re-resolution that retired it still contains it, which is the disclosure this history exists
    // to prevent. A retired *learned* value is one the cage taught the proxy and has since rotated
    // past, produced one per request for as long as it likes. Draining the cage's leftovers first
    // is what keeps a few hundred requests from emptying the history of every superseded
    // credential the launch declared.
    let (mut spent, mut superseded): (Vec<SecretNeedle>, Vec<SecretNeedle>) =
        retired.into_iter().partition(|h| h.is_observed());
    let over = (spent.len() + superseded.len() + live.len()).saturating_sub(NEEDLE_HISTORY_MAX);
    let from_spent = over.min(spent.len());
    spent.drain(..from_spent);
    superseded.drain(..(over - from_spent).min(superseded.len()));
    let mut merged = superseded;
    merged.extend(spent);
    merged.extend(live);
    std::sync::Arc::from(merged)
}

/// The Knuth-Morris-Pratt failure table for `pattern` — see [`SecretNeedle::fail`].
fn failure_table(pattern: &[u8]) -> Vec<u32> {
    let mut fail = vec![0u32; pattern.len()];
    let mut matched = 0usize;
    for i in 1..pattern.len() {
        while matched > 0 && pattern[matched] != pattern[i] {
            matched = fail[matched - 1] as usize;
        }
        if pattern[matched] == pattern[i] {
            matched += 1;
        }
        fail[i] = matched as u32;
    }
    fail
}

/// The request headers whose value is a credential worth remembering when the cage sends one of its
/// own. Deliberately a short, explicit list rather than a heuristic: a guess that swept in a
/// correlation id or a trace token would tripwire ordinary traffic and mask ordinary responses. A
/// header whose value a program sends to several hosts by design (`x-amz-security-token`, one
/// session token for every AWS service; `ocp-apim-subscription-key`, one Azure key for every speech
/// endpoint) is left out too: the tripwire would refuse the second host.
const OBSERVED_AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-goog-api-key",
    "private-token",
    "job-token",
    "deploy-token",
    "x-vault-token",
    "x-functions-key",
];

/// Whether a request head carries a credential, in one of the headers one is watched for in
/// ([`OBSERVED_AUTH_HEADERS`]).
///
/// Asked of the head alone: a value too short to be kept, or one already held, is a credential on
/// its way all the same, which is what separates this from the count
/// [`Credentials::observe_head`] gives.
pub(crate) fn carries_a_credential(headers: &dyn HeaderLookup) -> bool {
    let mut found = false;
    for name in OBSERVED_AUTH_HEADERS {
        headers.for_each(name, &mut |value| {
            found |= !credential_in(name, value).is_empty();
        });
    }
    found
}

/// The shortest observed value kept. Higher than the built-in floor for a *declared* secret, because
/// that one was named by a human who accepted the consequence, while this one is inferred: a short
/// value is far likelier to occur by chance in unrelated traffic, and a false needle blocks requests
/// and mutates responses.
///
/// It is a floor of its own rather than a configurable setting, and what it states is a *relation*:
/// an inferred credential is held at least as strictly as a declared one. A launch that raises
/// `[redact] min_len` past this value therefore raises this one with it — see
/// [`Credentials::observe`], which takes the higher of the two.
const OBSERVE_MIN_LEN: usize = 16;

/// The most observed credentials kept. A cage rotating through many values must not grow the scan
/// set without bound, since every needle is scanned against every request head and every response
/// chunk from an injection target.
///
/// Reaching it evicts the least recently learned rather than refusing the new value, and the
/// difference is the whole of what this ceiling is worth against a cage that fills it deliberately.
/// Refusing would mean eight requests to an allowed host settle the set for the rest of the launch,
/// and every credential the app obtains afterwards stays outside the outbound tripwire and the
/// response mask. Under recency the same manoeuvre costs eight further values for every value it
/// wants uncovered, and covers nothing in the window between a credential being seen and those
/// eight arriving. It also fits the ordinary case, an app whose token rotates: the current values
/// are the ones held.
const OBSERVE_MAX: usize = 8;

/// The credential inside an auth header value: the token, with a `Bearer`/`Basic`/`Token` scheme
/// prefix removed however the client cased it, and, in `Authorization`, any other one-word scheme
/// before a one-word credential (`ApiKey`, `SSWS`). The bare token is what matters, since that is
/// the spelling that would appear if it leaked somewhere other than this header. Empty where one of
/// the three stands with no token after it, as a client given an empty variable sends it.
fn credential_in<'a>(header: &str, value: &'a str) -> &'a str {
    let value = value.trim();
    // Case-insensitively, because RFC 9110 makes the auth scheme case-insensitive and clients do use
    // the other spellings (`BEARER`, `bEaReR` from a hand-rolled header). Listing a couple of casings
    // and comparing exactly missed those, and the needle then held the scheme word too: the outbound
    // tripwire only refused the token when it left inside a header spelled exactly that way, and the
    // response masking never matched the bare token at all — which is the spelling that matters,
    // since that is how the credential appears when it leaks somewhere other than this header.
    // `get(..)` rather than an index: the value is attacker-shaped, and a byte offset that lands
    // inside a multi-byte character (`abcdef\u{e9}`) panics a slice while it merely yields `None`
    // here. A panic on this path is a killed proxy thread, not a refused request.
    for scheme in ["bearer", "basic", "token"] {
        if let Some(prefix) = value.get(..scheme.len())
            && prefix.eq_ignore_ascii_case(scheme)
            && let rest = &value[scheme.len()..]
            && (rest.is_empty() || rest.starts_with(' '))
        {
            return rest.trim();
        }
    }
    // `Authorization` is `<scheme> <credentials>` (RFC 9110 §11.4), whatever the scheme is called,
    // so a scheme word left on the needle hides the bare token wherever it leaks without it. Only
    // where the credentials are one word: `Digest` and the signed schemes carry parameters, with
    // spaces between them, and are kept whole. The other headers hold the value itself, and a
    // first word there is part of it.
    if header.eq_ignore_ascii_case("authorization")
        && let Some((scheme, rest)) = value.split_once(' ')
        && is_auth_scheme(scheme)
        && let rest = rest.trim()
        && !rest.is_empty()
        && !rest.contains(char::is_whitespace)
    {
        return rest;
    }
    value
}

/// Whether `word` can be an auth scheme: an RFC 9110 token, the characters a header field name is
/// made of.
fn is_auth_scheme(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// One declared credential, resolved: the headers it puts on a request, and what is watched for so
/// that its value neither leaves the cage nor comes back into it.
pub(crate) type Resolved = (HeaderInjection, Vec<SecretNeedle>);

/// How the credential declared at a position of the set is re-resolved, host-side. A closure rather
/// than a call into the resolver because *what* a credential resolves from belongs to the launch
/// (sources, project root, the `bwrap` to sandbox a plugin with) and *when* to ask again belongs to
/// [`CredentialRefresh`], on the proxy's report of a refusal — this is the seam between the two.
///
/// One declaration at a time, so the failure of a source is that declaration's and no other's.
///
/// It is handed the injection it is replacing, because part of that is *running*: a signed injection
/// holds a plugin process, started once at launch and told its credential at a handshake. A
/// re-resolution that could not see it would have to start a new one for every declared signer on
/// every refresh — a sandbox spawn per `401`, for credentials a `401` says nothing about (see
/// [`HeaderInjection::refreshable`]). What the launch does with it is reuse the process where the
/// credential behind it came back unchanged.
pub(crate) type Refresher =
    Box<dyn Fn(usize, &HeaderInjection) -> std::io::Result<Resolved> + Send + Sync>;

/// The minimum wall-clock gap between two refresh attempts. A refresh is a resolver run, which for a
/// plugin source is a bwrap spawn plus whatever the plugin itself does, so an upstream answering
/// `401` to every request must not turn each one into that. The gap is what makes a broken
/// credential cost a bounded trickle instead of a storm.
const MIN_REFRESH_GAP: std::time::Duration = std::time::Duration::from_secs(30);

/// Re-resolution of the injected credentials, triggered by the upstream refusing the current one.
///
/// The trigger is a `401` rather than a declared expiry: an expiry is a claim about a clock this
/// process does not own, while a `401` is the destination itself saying the credential is no longer
/// accepted. It also covers the cases an expiry cannot — a revoked token, a rotated secret, a
/// session invalidated elsewhere.
///
/// This is the supervisor's side. The proxy only asks, over its link
/// ([`super::link::Link::refresh`]), and installs the set it is handed back: whether to re-resolve
/// at all is decided here, so a proxy asking in a loop is held to the same bounds as one asking
/// once. No attempt runs within [`MIN_REFRESH_GAP`] of the last, and one runs at a time: a request
/// arriving while one is under way is refused rather than queued behind it. And a hopeless
/// credential is given up for good ([`GivenUp`]), alone: one whose source fails once it is refused
/// (the source is broken, not stale), and one whose source returns the very value that was refused,
/// since re-sending it would only be refused again. The others go on being re-resolved.
///
/// A re-resolution asks every source that has not failed, not only those of the credentials that
/// were refused: two declarations often name one source, and a signer's rotated key is learned from
/// no refusal of its own.
pub(crate) struct CredentialRefresh {
    refresher: Refresher,
    /// The supervisor's copy of the credential state: what a re-resolution is compared against and
    /// shown, replaced by each one the proxy is handed. The proxy holds its own copy, which it
    /// replaces with the same set ([`Self::finish`]).
    credentials: std::sync::Arc<Credentials>,
    /// What is watched for each credential of the set in force, by its position: what one that is
    /// not replaced goes on being watched for, since a set lists the needles of all of them as one.
    watched: std::sync::Mutex<Vec<Vec<SecretNeedle>>>,
    state: std::sync::Arc<std::sync::Mutex<RefreshState>>,
    /// The notifier's needle set, when this launch has one. A refresh produces a value the launch
    /// never saw, and an announcement redacts against this set alone: without it the notifier would
    /// mask the credential that has just been superseded and quote the one now in use.
    needles: Option<crate::sandbox::notify_sink::Needles>,
    /// The least time between two attempts: [`MIN_REFRESH_GAP`], shorter only in a test that needs
    /// a second attempt.
    gap: std::time::Duration,
    /// How long a signer plugin a re-resolution replaced is kept: [`RETIRE_AFTER`], shorter only in
    /// a test that waits for one to go.
    retire_after: std::time::Duration,
    /// The most signers a set may name and still cross to the proxy: what one message of the link
    /// hands over ([`super::link::wire::MAX_HANDED`]), lower only in a test.
    handed_max: usize,
}

/// How long a signer plugin a re-resolution replaced is kept alive after it.
///
/// The proxy may be asking it at that moment, through the conversation the set it just replaced
/// held, and the supervisor cannot see that from where it stands. A question and its answer share
/// one [`crate::sandbox::signer::SIGN_DEADLINE`], and the last wait on the socket may outlast it by
/// as much again, so twice that lets one asked just before the replacement be answered. A request
/// that holds the old set longer than that before it asks is refused rather than signed with the
/// key that was just replaced.
const RETIRE_AFTER: std::time::Duration = crate::sandbox::signer::SIGN_DEADLINE.saturating_mul(2);

#[derive(Default)]
struct RefreshState {
    last_attempt: Option<std::time::Instant>,
    /// The credentials whose refusal asks for nothing any more, by their position in the set.
    given_up: std::collections::BTreeMap<usize, GivenUp>,
    /// A re-resolution is under way.
    running: bool,
}

/// Why a credential was given up after it was refused.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GivenUp {
    /// Its source returned the value that was refused. It is still asked when another credential is
    /// refused, and a new value then takes the credential up again.
    Unchanged,
    /// Its source failed, or what it returned could not be handed to the proxy: not asked again.
    Failed,
}

/// A re-resolution [`CredentialRefresh::start`] admitted, for the credentials at the positions it
/// holds. Dropping it lets the next one be admitted: when the re-resolution ends, when it panics,
/// or when it never began because no thread could run it.
pub(crate) struct Started {
    /// Every position the proxy named, one given up before included.
    named: Vec<usize>,
    refused: std::collections::BTreeSet<usize>,
    state: std::sync::Arc<std::sync::Mutex<RefreshState>>,
}

impl Started {
    /// The positions the proxy named, as [`CredentialRefresh::gives_up`] is asked about them.
    pub(super) fn named(&self) -> &[usize] {
        &self.named
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.running = false;
        }
    }
}

impl CredentialRefresh {
    /// Re-resolve `credentials` through `refresher`, `watched` being what the launch watches for each
    /// of them, by position.
    pub(crate) fn new(
        credentials: std::sync::Arc<Credentials>,
        watched: Vec<Vec<SecretNeedle>>,
        refresher: Refresher,
    ) -> Self {
        debug_assert_eq!(watched.len(), credentials.snapshot().injections.len());
        Self {
            refresher,
            credentials,
            watched: std::sync::Mutex::new(watched),
            state: std::sync::Arc::new(std::sync::Mutex::new(RefreshState::default())),
            needles: None,
            gap: MIN_REFRESH_GAP,
            retire_after: RETIRE_AFTER,
            handed_max: super::link::wire::MAX_HANDED,
        }
    }

    /// Announce this launch's refreshes to `needles`, the set the notifier redacts against.
    ///
    /// Separate from [`Self::new`] because a refresh exists wherever credentials do, while a needle
    /// set exists only where a launch stood a notifier up: the tests build the first without the
    /// second, and so does any caller that resolves credentials for something other than a launch.
    pub(crate) fn announcing_to(mut self, needles: crate::sandbox::notify_sink::Needles) -> Self {
        self.needles = Some(needles);
        self
    }

    /// Admit a re-resolution for the credentials the proxy says were refused, by their positions, or
    /// refuse it at once: none of them can be renewed, one under way, or the last attempt within the
    /// gap. Never waits on anything, so the reader that takes in the proxy's requests can ask; the
    /// re-resolution itself runs in [`Self::finish`].
    ///
    /// The proxy names only credentials it injected and still holds ([`refused_in_force`]). What it
    /// says is checked against the set here and nothing more: a position that names no credential,
    /// one with nothing to renew ([`HeaderInjection::refreshable`]) or one given up counts for
    /// nothing, and the bounds are what hold a proxy that names one without cause.
    pub(crate) fn start(&self, refused: &[usize]) -> Option<Started> {
        let current = self.credentials.snapshot();
        let mut state = self.state.lock().ok()?;
        let named = refused.to_vec();
        let refused: std::collections::BTreeSet<usize> = refused
            .iter()
            .copied()
            .filter(|at| {
                let held = current.injections.get(*at);
                held.is_some_and(HeaderInjection::refreshable) && !state.given_up.contains_key(at)
            })
            .collect();
        if refused.is_empty() || state.running {
            return None;
        }
        if let Some(last) = state.last_attempt
            && last.elapsed() < self.gap
        {
            return None;
        }
        state.last_attempt = Some(std::time::Instant::now());
        state.running = true;
        Some(Started {
            named,
            refused,
            state: std::sync::Arc::clone(&self.state),
        })
    }

    /// Whether one of the credentials at the positions `refused` is given up and is not among the
    /// `renewed`, which have a new value the set in force does not hold yet: what sbx puts on its
    /// requests goes on being the value that was refused. Asked whatever became of the refusal,
    /// since a credential given up is refused again on every request, inside the gap or not.
    pub(crate) fn gives_up(&self, refused: &[usize], renewed: &[usize]) -> bool {
        self.state.lock().is_ok_and(|state| {
            let given_up = |at: &usize| state.given_up.contains_key(at) && !renewed.contains(at);
            refused.iter().any(given_up)
        })
    }

    /// Run the re-resolution `started` admitted, and offer the new set to `hand` in the form the
    /// proxy is handed it, with what [`Self::gives_up`] says of the credentials the proxy named,
    /// `hand` saying whether the proxy was. Whether a set was offered: `false`
    /// covers every no-op, no value came back changed or the set cannot make the crossing. A
    /// credential whose refusal brought this and whose value stays is given up.
    pub(crate) fn finish(
        &self,
        started: Started,
        hand: impl FnOnce(Transfer, bool) -> bool,
    ) -> bool {
        let refused = &started.refused;
        let current = self.credentials.snapshot();
        let mut watched = crate::sandbox::locks::locked(&self.watched).clone();
        let mut injections = Vec::with_capacity(current.injections.len());
        let mut changed = Vec::new();
        for (at, standing) in current.injections.iter().enumerate() {
            let resolved = (self.given_up(at) != Some(GivenUp::Failed))
                .then(|| (self.refresher)(at, standing));
            match resolved {
                Some(Ok((injection, needles))) => {
                    if !standing.same_value(&injection) {
                        changed.push(at);
                    } else if refused.contains(&at) {
                        // The commonest way this ends, a static credential that was revoked. Said
                        // once, without any value.
                        crate::diag::warn(&unchanged(standing));
                        self.give_up(at, GivenUp::Unchanged);
                    }
                    injections.push(injection);
                    watched[at] = needles;
                }
                // A source that errors is broken rather than stale; retrying on a timer would only
                // repeat it. Given up, and said: every request after this one meets the refusal
                // that brought it here, and without this line nothing says why.
                Some(Err(e)) if refused.contains(&at) => {
                    crate::diag::warn(&failed(standing, &e, &current.needles));
                    self.give_up(at, GivenUp::Failed);
                    injections.push(standing.clone());
                }
                // Nobody refused this one: its value stays, and its source is not judged on an
                // error met on another's account.
                Some(Err(_)) | None => injections.push(standing.clone()),
            }
        }
        if changed.is_empty() {
            return false;
        }
        let needles = watched.concat();
        // Published before the set is replaced, so there is no instant in which the value in use is
        // one the notifier cannot mask. The old needle stays in the set: it can no longer appear in
        // a request, and masking a value nothing sends costs nothing, where dropping it would leave
        // an in-flight announcement holding the one it was composed against.
        if let Some(shared) = &self.needles {
            crate::sandbox::notify_sink::publish_needles(shared, &needles);
        }
        // Installed only once it is known to make the crossing the proxy's copy makes, in the one
        // message of the link that carries it: a set that cannot cross is installed in neither
        // copy, and the one in force stays, which is the direction a failing source already takes.
        // The supervisor keeps the set itself, not the crossed one: its signers are the running
        // plugins, and the crossed set holds conversations with them, which would leave nothing
        // keeping a plugin alive.
        let set = CredentialSet {
            injections,
            needles,
        };
        let handed = match set
            .encode()
            .and_then(|handed| set.encode().and_then(CredentialSet::decode).map(|_| handed))
            .and_then(|handed| {
                if handed.handed() > self.handed_max {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "the set names {} signers, more than the {} one message hands over",
                            handed.handed(),
                            self.handed_max
                        ),
                    ));
                }
                Ok(handed)
            }) {
            Ok(handed) => handed,
            Err(e) => {
                // Redacted against the values just resolved as well as the ones in force: the
                // error is about the new set.
                let both: Vec<SecretNeedle> = current
                    .needles
                    .iter()
                    .chain(&set.needles)
                    .cloned()
                    .collect();
                for &at in refused {
                    crate::diag::warn(&failed(&current.injections[at], &e, &both));
                    self.give_up(at, GivenUp::Failed);
                }
                return false;
            }
        };
        // Installed in the supervisor's copy only once the proxy was handed it. A set whose answer
        // could not be sent leaves the proxy on the one in force, and a copy that took it anyway
        // would compare the next re-resolution against a value the proxy never injected, find it
        // unchanged, and give the credential up. Dropped here, the set takes with it the plugins the
        // re-resolution started, and the copy keeps the ones in force.
        if !hand(handed, self.gives_up(&started.named, &changed)) {
            return true;
        }
        let replaced = replaced_plugins(&current, &set);
        *crate::sandbox::locks::locked(&self.watched) = watched;
        self.credentials.replace(set);
        if let Ok(mut state) = self.state.lock() {
            state.given_up.retain(|at, _| !changed.contains(at));
        }
        retire(replaced, self.retire_after);
        true
    }

    /// Why the credential at `at` was given up, if it was.
    fn given_up(&self, at: usize) -> Option<GivenUp> {
        self.state.lock().ok()?.given_up.get(&at).copied()
    }

    /// Ask for nothing more when the credential at `at` is refused, for the reason `why`.
    fn give_up(&self, at: usize, why: GivenUp) {
        if let Ok(mut state) = self.state.lock() {
            state.given_up.insert(at, why);
        }
    }

    /// The refresh of `credentials` through a source that answers for all of them at once, for a
    /// test: `answer` is shown the set in force, and is asked once for each credential. What it says
    /// is watched for counts as the first one's.
    #[cfg(test)]
    pub(crate) fn answering(
        credentials: std::sync::Arc<Credentials>,
        answer: impl Fn(
            &[HeaderInjection],
        ) -> std::io::Result<(Vec<HeaderInjection>, Vec<SecretNeedle>)>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let set = credentials.snapshot();
        let mut watched = vec![Vec::new(); set.injections.len()];
        if let Some(first) = watched.first_mut() {
            first.clone_from(&set.needles);
        }
        let shown = std::sync::Arc::clone(&credentials);
        Self::new(
            credentials,
            watched,
            Box::new(move |at, _| {
                let (mut injections, needles) = answer(&shown.snapshot().injections)?;
                let needles = if at == 0 { needles } else { Vec::new() };
                Ok((injections.swap_remove(at), needles))
            }),
        )
    }

    /// [`Self::start`] for the credentials at `refused`, then [`Self::finish`] with a proxy that
    /// takes every set, reporting whether the supervisor's copy changed: a re-resolution as the
    /// tests of the bounds drive one.
    #[cfg(test)]
    pub(crate) fn on_refusal(&self, refused: &[usize]) -> bool {
        self.start(refused)
            .is_some_and(|started| self.finish(started, |_, _| true))
    }

    /// Shorten the gap between two attempts, so a test can make a second one.
    #[cfg(test)]
    pub(crate) fn with_gap(mut self, gap: std::time::Duration) -> Self {
        self.gap = gap;
        self
    }

    /// Shorten how long a replaced signer plugin is kept, so a test can see it go.
    #[cfg(test)]
    pub(crate) fn with_retire_after(mut self, after: std::time::Duration) -> Self {
        self.retire_after = after;
        self
    }

    /// Lower how many signers a set may name and still cross, so a test can pass the bound with a
    /// few plugins rather than the hundreds a message carries.
    #[cfg(test)]
    pub(crate) fn with_handed_max(mut self, max: usize) -> Self {
        self.handed_max = max;
        self
    }
}

/// How a warning names the credential `injection` puts on a request: by the destination and the
/// header its declaration names, which is how the reader finds it.
fn named(injection: &HeaderInjection) -> String {
    let (rule, header) = (
        injection.rule.to_string(),
        injection.header_names().join("`, `"),
    );
    format!(
        "the credential for `{}` (`{}`) was refused",
        crate::diag::visible(&rule),
        crate::diag::visible(&header)
    )
}

/// The warning a refused credential whose source returned the same value leaves.
fn unchanged(injection: &HeaderInjection) -> String {
    format!(
        "{}, and re-resolving it returned the same value — it stays in force, and its refusal is \
         not acted on again this session",
        named(injection)
    )
}

/// The warning a refused credential that could not be renewed leaves. The error can quote what a
/// resolver plugin answered, so it is redacted against `needles` before it reaches the terminal.
fn failed(injection: &HeaderInjection, why: &std::io::Error, needles: &[SecretNeedle]) -> String {
    let (why, _) = crate::sandbox::redact::redact_string(
        &why.to_string(),
        needles,
        &crate::sandbox::redact::Placeholder::Plain,
    );
    // The reason may quote a source's path or a plugin's words, either of which can hold a line
    // feed, and a warning keeps line breaks: it is written on the warning's line.
    format!(
        "{}, and re-resolving it failed ({}) — the value in force stays, and it is not re-resolved \
         again this session",
        named(injection),
        crate::diag::visible(&why)
    )
}

/// The running signer plugins `old` holds and `new` does not: the ones a re-resolution replaced.
fn replaced_plugins(
    old: &CredentialSet,
    new: &CredentialSet,
) -> Vec<std::sync::Arc<crate::sandbox::signer::SignerProcess>> {
    let running =
        |set: &CredentialSet| -> Vec<std::sync::Arc<crate::sandbox::signer::SignerProcess>> {
            set.injections
                .iter()
                .filter_map(|injection| match &injection.form {
                    Form::Signed(Signed {
                        signer: Signer::Running(plugin),
                        ..
                    }) => Some(std::sync::Arc::clone(plugin)),
                    _ => None,
                })
                .collect()
        };
    let kept = running(new);
    let mut replaced: Vec<std::sync::Arc<crate::sandbox::signer::SignerProcess>> = Vec::new();
    for plugin in running(old) {
        if !kept.iter().any(|k| std::sync::Arc::ptr_eq(k, &plugin))
            && !replaced.iter().any(|r| std::sync::Arc::ptr_eq(r, &plugin))
        {
            replaced.push(plugin);
        }
    }
    replaced
}

/// Keep `plugins` alive for `after`, then let them go, which kills them. A thread that cannot be
/// started lets them go at once: the replacement is the set in force either way.
fn retire(
    plugins: Vec<std::sync::Arc<crate::sandbox::signer::SignerProcess>>,
    after: std::time::Duration,
) {
    if plugins.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("sbx-signer-retire".into())
        .spawn(move || {
            std::thread::sleep(after);
            drop(plugins);
        });
}

/// The positions among `carried` of the credentials a refusal says something about: those that can
/// be renewed ([`HeaderInjection::refreshable`]), and whose value in `sent`, the set the request was
/// formed under, is still the one in `held`. A value replaced since is one a renewal has already
/// answered for: asked about again, its source would return the value now in force, which nothing
/// refused, and that would read as a source with nothing newer.
pub(super) fn refused_in_force(
    sent: &CredentialSet,
    held: &CredentialSet,
    carried: &[usize],
) -> Vec<usize> {
    let in_force = |at: &usize| {
        let sent = &sent.injections[*at];
        let held = held.injections.get(*at);
        sent.refreshable() && held.is_some_and(|held| sent.same_value(held))
    };
    carried.iter().copied().filter(in_force).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::sandbox::redact::MIN_LEN_DEFAULT;

    /// A credential state on the built-in redaction floor — what a launch that configures none runs
    /// with. The tests that care about the floor itself call [`Credentials::new`] directly.
    fn default_creds(injections: Vec<HeaderInjection>, needles: Vec<SecretNeedle>) -> Credentials {
        Credentials::new(injections, needles, MIN_LEN_DEFAULT, Vec::new())
    }

    /// A panic in an unrelated holder of the masking set must not stop the set from being read or
    /// from recording the next re-resolution: a capture is masked with it, and a set that could no
    /// longer grow would file the next token in the clear.
    #[test]
    fn a_poisoned_masking_set_is_still_read_and_still_records_a_re_resolution() {
        let creds = Arc::new(default_creds(
            Vec::new(),
            vec![SecretNeedle::named(
                "declared",
                b"declared-value-v1".to_vec(),
            )],
        ));
        let poisoner = Arc::clone(&creds);
        let panicked = std::thread::spawn(move || {
            let _held = poisoner.masking.lock();
            panic!("an unrelated holder gives up mid-flight");
        })
        .join();
        assert!(
            panicked.is_err(),
            "the fixture must actually poison the lock"
        );
        assert!(
            creds.masking.lock().is_err(),
            "…and the standard take must see it poisoned"
        );

        creds.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![SecretNeedle::named(
                "declared",
                b"declared-value-v2".to_vec(),
            )],
        });
        let masking = creds.masking_needles();
        let masking: Vec<&[u8]> = masking.iter().map(SecretNeedle::as_bytes).collect();
        assert_eq!(
            masking,
            [&b"declared-value-v1"[..], &b"declared-value-v2"[..]],
            "the retired value is kept and the new one recorded"
        );
    }

    /// A credential sbx **learned** survives a re-resolution; a declared one is replaced by it.
    ///
    /// The two are not symmetric, and the asymmetry is the whole point. A re-resolution answers for
    /// every declaration, so taking its needles wholesale is right for those. It answers for nothing
    /// an app obtained by its own sign-in, which sbx keeps only because it saw it — so taking the
    /// answer wholesale dropped it, and with it every protection that value had: the outbound
    /// tripwire stopped refusing it on the way out, the response masking stopped masking it on the
    /// way back, and the capture stopped masking it at filing. One `401` from any host carrying a
    /// refreshable declared credential was enough to trigger it.
    ///
    /// The *previous* declared value is no longer injected once the new one lands, and it is still
    /// searched for, as [`RETIRED_MAX`] says.
    #[test]
    fn a_learned_credential_survives_a_re_resolution_and_a_declared_one_is_replaced() {
        let creds = default_creds(
            Vec::new(),
            vec![SecretNeedle::named(
                "declared",
                b"declared-value-v1".to_vec(),
            )],
        );
        assert!(
            creds.observe(
                "authorization",
                "Bearer app-own-token-abcdefgh",
                "host.test"
            ),
            "the app's own credential is remembered"
        );

        // What the launch's refresher produces on a `401`: every declaration re-resolved, and
        // nothing else — it knows nothing of what was learned from traffic.
        creds.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![SecretNeedle::named(
                "declared",
                b"declared-value-v2".to_vec(),
            )],
        });

        let values: Vec<Vec<u8>> = creds
            .snapshot()
            .needles
            .iter()
            .map(|n| n.as_bytes().to_vec())
            .collect();
        assert!(
            values.contains(&b"app-own-token-abcdefgh".to_vec()),
            "the learned credential still has a needle: {:?}",
            values
                .iter()
                .map(|v| String::from_utf8_lossy(v))
                .collect::<Vec<_>>()
        );
        assert!(
            values.contains(&b"declared-value-v2".to_vec()),
            "the re-resolved declared value is in force"
        );
        assert_eq!(
            retired(&creds),
            ["declared-value-v1"],
            "and the one it replaced is known for what it is"
        );
        assert_eq!(values.len(), 3);

        // A second re-resolution does not duplicate what it carried across.
        creds.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![SecretNeedle::named(
                "declared",
                b"declared-value-v3".to_vec(),
            )],
        });
        assert_eq!(creds.snapshot().needles.len(), 4, "carried once, not twice");
        assert_eq!(retired(&creds), ["declared-value-v1", "declared-value-v2"]);

        // ...and a re-resolution that happens to produce the same bytes as a learned needle keeps
        // one of them, not two scanning for the same value.
        creds.replace(CredentialSet {
            injections: Vec::new(),
            needles: vec![SecretNeedle::named(
                "declared",
                b"app-own-token-abcdefgh".to_vec(),
            )],
        });
        let set = creds.snapshot();
        let own = set
            .needles
            .iter()
            .filter(|n| n.as_bytes() == b"app-own-token-abcdefgh");
        assert_eq!(own.count(), 1);
    }

    /// The replaced values `creds` still searches for, the oldest first.
    fn retired(creds: &Credentials) -> Vec<String> {
        creds
            .snapshot()
            .needles
            .iter()
            .filter(|n| n.is_retired())
            .map(|n| String::from_utf8(n.as_bytes().to_vec()).unwrap())
            .collect()
    }

    /// Install `values` as the whole declared state of `creds`.
    fn re_resolved(creds: &Credentials, values: &[&str]) {
        creds.replace(CredentialSet {
            injections: Vec::new(),
            needles: values
                .iter()
                .map(|value| SecretNeedle::named("declared", value.as_bytes().to_vec()))
                .collect(),
        });
    }

    /// The replaced values a state goes on searching for are the newest, whatever number of times
    /// a credential is replaced, and one that comes back into force is no longer one of them.
    #[test]
    fn the_newest_replaced_values_are_kept_and_one_in_force_again_is_not_among_them() {
        let creds = default_creds(Vec::new(), Vec::new());
        let value = |n: usize| format!("declared-value-{n}");
        for n in 0..=RETIRED_MAX + 1 {
            re_resolved(&creds, &["static-value", &value(n)]);
        }
        let newest: Vec<String> = (1..=RETIRED_MAX).map(value).collect();
        assert_eq!(retired(&creds), newest);

        re_resolved(&creds, &["static-value", &value(1)]);
        let mut left: Vec<String> = (2..=RETIRED_MAX + 1).map(value).collect();
        assert_eq!(retired(&creds), left);

        re_resolved(&creds, &["static-value", "another-value"]);
        left.remove(0);
        left.push(value(1));
        assert_eq!(retired(&creds), left, "replaced again, it is the newest");
    }

    /// What a response is masked against grows with the declared values installed while it runs,
    /// and never shrinks: neither when more of them come than a state keeps, nor when the value a
    /// cage sent for itself is pushed out. What the cage sends for itself meanwhile is not taken
    /// in.
    #[test]
    fn a_response_mask_takes_in_what_is_declared_since_and_lets_go_of_nothing() {
        let creds = std::sync::Arc::new(default_creds(
            vec![HeaderInjection::fixed(
                crate::allowlist::classify("api.example.com").unwrap(),
                "authorization".to_string(),
                "Bearer declared-value-0".to_string(),
            )],
            vec![SecretNeedle::named(
                "declared",
                b"declared-value-0".to_vec(),
            )],
        ));
        assert!(creds.observe("authorization", "Bearer first-own-token-000", "own.test"));
        let began = creds.snapshot();
        assert!(ResponseMask::of(&creds, &began, "other.test").is_none());
        let mut mask = ResponseMask::of(&creds, &began, "api.example.com").unwrap();
        let shown = |mask: &ResponseMask| -> Vec<String> {
            mask.needles()
                .map(|n| String::from_utf8(n.as_bytes().to_vec()).unwrap())
                .collect()
        };
        let mut expected = vec![
            "declared-value-0".to_string(),
            "first-own-token-000".to_string(),
        ];
        assert!(!mask.catch_up(), "nothing was installed");
        assert_eq!(shown(&mask), expected);

        for n in 0..=OBSERVE_MAX {
            let own = format!("Bearer later-own-token-{n:03}");
            assert!(creds.observe("authorization", &own, "own.test"));
        }
        assert!(!mask.catch_up(), "none of these was declared");
        assert!(
            std::sync::Arc::ptr_eq(&mask.seen, &creds.snapshot()),
            "the set read is known again, so that it is not gone through at every read"
        );
        for n in 1..=RETIRED_MAX + 2 {
            let value = format!("declared-value-{n}");
            re_resolved(&creds, &[&value]);
            assert!(mask.catch_up(), "{value} is taken in");
            expected.push(value);
        }
        assert!(!mask.catch_up(), "and taken in once");
        assert_eq!(shown(&mask), expected);
    }

    // The formed header value carries the plaintext secret, so its `Debug` must never leak it — the
    // redacted `Debug` is the guard that keeps a secret out of a log line or a panic message.
    #[test]
    fn header_injection_debug_redacts_the_value() {
        let injection = HeaderInjection::fixed(
            crate::allowlist::classify("api.example.com").unwrap(),
            "x-api-key".to_string(),
            "SECRET-TOKEN-abc123".to_string(),
        );
        let shown = format!("{injection:?}");
        assert!(
            !shown.contains("SECRET-TOKEN-abc123"),
            "the secret value must never appear in Debug output: {shown}"
        );
        assert!(
            shown.contains("<redacted>"),
            "the value must render as <redacted>: {shown}"
        );
        // the non-secret fields stay visible, so the Debug is still useful for diagnosis.
        assert!(
            shown.contains("x-api-key"),
            "the header name is kept: {shown}"
        );
    }

    // An exchange decides once which credentials it is working with. A refresh landing mid-flight
    // must not make a request inject one value while its tripwire scans for another: the snapshot a
    // reader already took stays whole, and only the next reader sees the new state.
    #[test]
    fn a_snapshot_survives_a_replacement_and_the_next_reader_sees_the_new_state() {
        let creds = default_creds(
            vec![HeaderInjection::fixed(
                crate::allowlist::classify("api.example.com").unwrap(),
                "authorization".to_string(),
                "Bearer first".to_string(),
            )],
            vec![SecretNeedle::named("tok", b"first".to_vec())],
        );

        let held = creds.snapshot();
        creds.replace(CredentialSet {
            injections: vec![HeaderInjection::fixed(
                crate::allowlist::classify("api.example.com").unwrap(),
                "authorization".to_string(),
                "Bearer second".to_string(),
            )],
            needles: vec![SecretNeedle::named("tok", b"second".to_vec())],
        });

        assert_eq!(
            held.injections[0].value(),
            "Bearer first",
            "an exchange in flight keeps the state it started with"
        );
        assert_eq!(
            held.needles[0].as_bytes(),
            b"first",
            "and its needle matches that same state, never the newer one"
        );

        let fresh = creds.snapshot();
        assert_eq!(fresh.injections[0].value(), "Bearer second");
        assert_eq!(fresh.needles[0].as_bytes(), b"second");
    }

    fn injection(value: &str) -> HeaderInjection {
        HeaderInjection::fixed(
            crate::allowlist::classify("api.example.com").unwrap(),
            "authorization".to_string(),
            value.to_string(),
        )
    }

    /// A re-resolution moves the pool key, so a connection parked under the old credential is never
    /// offered to a request carrying the new one.
    ///
    /// The key is exact in *rules* — which injections a request carries, by position — and no value
    /// ever enters it, deliberately. Across a refresh the positions are identical, so the two sides
    /// of a re-resolution shared parked connections: what the upstream may associate with the
    /// earlier exchange was handed to the later one. Counting the replacements distinguishes them
    /// without putting a secret in a key.
    #[test]
    fn a_re_resolution_moves_what_a_parked_connection_may_be_offered_to() {
        let creds = Arc::new(default_creds(
            vec![injection("Bearer old")],
            vec![SecretNeedle::named("tok", b"old".to_vec())],
        ));
        assert_eq!(creds.generation(), 0, "a launch starts at its first set");

        let before = creds.generation();
        creds.replace(CredentialSet {
            injections: vec![injection("Bearer new")],
            needles: vec![SecretNeedle::named("tok", b"new".to_vec())],
        });
        let after = creds.generation();
        assert_ne!(
            before, after,
            "the key must move, or the two sides of a refresh share parked connections"
        );

        // It counts replacements, not reads: asking twice is the same generation.
        assert_eq!(creds.generation(), after);
    }

    /// The value a refresh resolves reaches the notifier's needle set, and the one it replaced stays.
    ///
    /// An announcement is redacted against that set alone. Seeded once at launch and never added to,
    /// it held the value the upstream had just rejected while the launch ran on a newer one, so a
    /// refusal notice composed after a refresh masked the dead credential and could quote the live
    /// one. The old needle is kept rather than swapped: it can no longer ride a request, and masking
    /// a value nothing sends costs nothing, where dropping it would leave an announcement already in
    /// flight holding the value it was composed against.
    #[test]
    fn a_refresh_publishes_its_new_value_to_the_notifier_that_redacts_with_it() {
        let creds = Arc::new(default_creds(
            vec![injection("Bearer old")],
            vec![SecretNeedle::named("tok", b"old".to_vec())],
        ));
        let shared: crate::sandbox::notify_sink::Needles =
            Arc::new(std::sync::RwLock::new(Vec::new()));
        crate::sandbox::notify_sink::publish_needles(&shared, &creds.snapshot().needles);

        let refresh = CredentialRefresh::answering(creds.clone(), |_| {
            Ok((
                vec![injection("Bearer new")],
                vec![SecretNeedle::named("tok", b"new".to_vec())],
            ))
        })
        .announcing_to(shared.clone());

        assert!(refresh.on_refusal(&[0]), "a first refusal re-resolves");
        let held = shared.read().expect("the needle set");
        let values: Vec<&[u8]> = held.iter().map(SecretNeedle::as_bytes).collect();
        assert!(
            values.contains(&&b"new"[..]),
            "the notifier must be able to mask the value now in use: {values:?}"
        );
        assert!(
            values.contains(&&b"old"[..]),
            "and must not have lost the one an in-flight announcement was composed against"
        );
    }

    /// A refresh replaces both halves at once, and the value the proxy will inject next is the new
    /// one. This is the whole point of the mechanism: an upstream that refused the old credential
    /// gets the re-resolved one on the following request. No notifier is wired, which a caller may
    /// leave out without the refresh failing for it.
    #[test]
    fn a_refusal_re_resolves_and_the_next_snapshot_carries_the_new_value() {
        let creds = Arc::new(default_creds(
            vec![injection("Bearer old")],
            vec![SecretNeedle::named("tok", b"old".to_vec())],
        ));
        let refresh = CredentialRefresh::answering(creds.clone(), |_| {
            Ok((
                vec![injection("Bearer new")],
                vec![SecretNeedle::named("tok", b"new".to_vec())],
            ))
        });

        assert!(refresh.on_refusal(&[0]), "a first refusal re-resolves");
        let set = creds.snapshot();
        assert_eq!(set.injections[0].value(), "Bearer new");
        assert_eq!(
            set.needles[0].as_bytes(),
            b"new",
            "the needle moved with the value it protects"
        );
    }

    /// The re-resolution is handed the state it replaces, which is what lets the launch keep the
    /// part of it that is *running*: a signed injection holds a plugin process, and re-resolving
    /// blind would start a new one for every declared signer on every refresh — a sandbox spawn per
    /// `401`, for credentials a `401` says nothing about.
    #[test]
    fn the_re_resolution_is_shown_the_state_it_replaces() {
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let creds = Arc::new(default_creds(vec![injection("Bearer old")], Vec::new()));
        let refresh = CredentialRefresh::answering(creds, move |standing| {
            recorded
                .lock()
                .unwrap()
                .extend(standing.iter().map(|i| i.value().to_string()));
            Ok((vec![injection("Bearer new")], Vec::new()))
        });

        assert!(refresh.on_refusal(&[0]));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["Bearer old".to_string()],
            "the credential being replaced, as it stands at the moment of the refusal"
        );
    }

    /// An upstream answering `401` to every request must not turn each one into a resolver run. The
    /// second refusal inside the gap is a no-op, and the source is not consulted again.
    #[test]
    fn a_second_refusal_inside_the_gap_does_not_consult_the_source() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let creds = Arc::new(default_creds(vec![injection("Bearer old")], Vec::new()));
        let refresh = CredentialRefresh::answering(creds.clone(), move |_| {
            let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((vec![injection(&format!("Bearer v{n}"))], Vec::new()))
        });

        assert!(refresh.on_refusal(&[0]));
        assert!(!refresh.on_refusal(&[0]), "the second is inside the gap");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the source is consulted once, not per refusal"
        );
    }

    /// A refresh of two credentials, `a.test` then `b.test`, with no gap to hold it: each source
    /// answers what `source` holds for it, an error where that is `None`, and is counted.
    struct Two {
        refresh: Arc<CredentialRefresh>,
        creds: Arc<Credentials>,
        source: Arc<std::sync::Mutex<[Option<&'static str>; 2]>>,
        asked: Arc<std::sync::Mutex<[usize; 2]>>,
    }

    impl Two {
        fn new() -> Self {
            let credential = |at: usize, value: &str| {
                let rule = crate::allowlist::classify(["a.test", "b.test"][at]).unwrap();
                let injection = HeaderInjection::fixed(rule, "authorization", value);
                (
                    injection,
                    vec![SecretNeedle::named("tok", value.as_bytes().to_vec())],
                )
            };
            let start = ["value-a-1", "value-b-1"];
            let (injections, watched): (Vec<_>, Vec<_>) =
                (0..2).map(|at| credential(at, start[at])).unzip();
            let creds = Arc::new(default_creds(injections, watched.concat()));
            let source = Arc::new(std::sync::Mutex::new(start.map(Some)));
            let asked = Arc::new(std::sync::Mutex::new([0; 2]));
            let (held, counted) = (Arc::clone(&source), Arc::clone(&asked));
            let refresher: Refresher = Box::new(move |at, standing| {
                let of = standing.rule.to_string();
                assert!(of.ends_with(["a.test", "b.test"][at]), "{at}: shown {of}");
                counted.lock().unwrap()[at] += 1;
                let value = held.lock().unwrap()[at];
                let value = value.ok_or_else(|| std::io::Error::other("the vault is locked"))?;
                Ok(credential(at, value))
            });
            let refresh = CredentialRefresh::new(creds.clone(), watched, refresher)
                .with_gap(std::time::Duration::ZERO);
            Self {
                refresh: Arc::new(refresh),
                creds,
                source,
                asked,
            }
        }

        fn holds(&self, at: usize, value: Option<&'static str>) {
            self.source.lock().unwrap()[at] = value;
        }

        /// Ask over `link`, as the proxy does, on the account of the credentials at `refused`: says
        /// whether a set came back, and whether one of them is given up, once the supervisor has
        /// settled its own copy, which it does after it answers.
        fn asked_over(&self, link: &super::super::link::Link, refused: &[usize]) -> (bool, bool) {
            let renewal = link.refresh(refused.to_vec());
            let by = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while self.refresh.state.lock().unwrap().running {
                assert!(std::time::Instant::now() < by, "the renewal never ended");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            (renewal.set.is_some(), renewal.given_up)
        }

        /// How often each source was asked since the last call.
        fn asked(&self) -> [usize; 2] {
            std::mem::take(&mut *self.asked.lock().unwrap())
        }

        /// The values in force, which are the ones watched for beside those they replaced.
        fn in_force(&self) -> Vec<String> {
            let set = self.creds.snapshot();
            let values: Vec<_> = set
                .injections
                .iter()
                .map(|i| i.value().to_owned())
                .collect();
            let watched: Vec<_> = set
                .needles
                .iter()
                .filter(|n| !n.is_retired())
                .map(|n| String::from_utf8_lossy(n.as_bytes()).into_owned())
                .collect();
            assert_eq!(values, watched, "what is injected is what is watched for");
            values
        }
    }

    /// Re-resolving to the value the upstream just refused proves the source has nothing newer.
    /// Retrying on a timer would refuse again forever, so that credential is given up, and it alone:
    /// the one beside it, which nothing refused, is renewed when its turn comes.
    #[test]
    fn an_unchanged_value_gives_up_the_credential_that_was_refused_and_no_other() {
        let two = Two::new();
        assert!(!two.refresh.on_refusal(&[0]), "an identical value");
        assert_eq!(two.asked(), [1, 1]);
        assert!(!two.refresh.on_refusal(&[0]), "and it does not try again");
        assert_eq!(two.asked(), [0, 0]);

        two.holds(1, Some("value-b-2"));
        assert!(two.refresh.on_refusal(&[1]), "the other goes on");
        assert_eq!(two.in_force(), ["value-a-1", "value-b-2"]);
    }

    /// A credential given up for want of a newer value is taken up again once its source has one,
    /// learned while another was renewed: two declarations often name one source.
    #[test]
    fn a_credential_given_up_is_taken_up_again_with_a_new_value() {
        let two = Two::new();
        assert!(!two.refresh.on_refusal(&[0]));
        two.holds(0, Some("value-a-2"));
        assert!(!two.refresh.on_refusal(&[0]), "its refusal asks nothing");
        two.holds(1, Some("value-b-2"));
        assert!(two.refresh.on_refusal(&[1]));
        assert_eq!(two.in_force(), ["value-a-2", "value-b-2"]);
        two.holds(0, Some("value-a-3"));
        assert!(
            two.refresh.on_refusal(&[0]),
            "its refusal is acted on again"
        );
        assert_eq!(two.in_force(), ["value-a-3", "value-b-2"]);
    }

    /// A source that errors is broken rather than stale. Its credential is given up rather than the
    /// failure repeated on a timer for the rest of the session: it keeps the value in force, which
    /// goes on being watched for, and its source is not asked again, the other's still is.
    #[test]
    fn a_failing_source_gives_up_the_credential_that_was_refused_and_no_other() {
        let two = Two::new();
        two.holds(0, None);
        assert!(!two.refresh.on_refusal(&[0]));
        assert_eq!(two.asked(), [1, 1]);
        assert!(!two.refresh.on_refusal(&[0]));
        assert_eq!(two.asked(), [0, 0]);

        two.holds(1, Some("value-b-2"));
        assert!(two.refresh.on_refusal(&[1]));
        assert_eq!(two.asked(), [0, 1], "a broken source is left alone");
        assert_eq!(two.in_force(), ["value-a-1", "value-b-2"]);
    }

    /// A source that fails while another credential is renewed holds nothing back, and is not judged
    /// for it: the credential it stands for was not refused, and is renewed once it is.
    #[test]
    fn a_source_failing_on_anothers_account_is_asked_again() {
        let two = Two::new();
        two.holds(0, None);
        two.holds(1, Some("value-b-2"));
        assert!(two.refresh.on_refusal(&[1]));
        assert_eq!(two.in_force(), ["value-a-1", "value-b-2"]);
        two.holds(0, Some("value-a-2"));
        assert!(two.refresh.on_refusal(&[0]));
        assert_eq!(two.in_force(), ["value-a-2", "value-b-2"]);
    }

    /// The positions a refusal names are the proxy's word. One that names no credential, one of a
    /// signer, and none at all ask no source, and a position said twice is one.
    #[test]
    fn a_refusal_that_names_nothing_to_renew_asks_no_source() {
        let two = Two::new();
        for named in [&[][..], &[2], &[usize::MAX, 2]] {
            assert!(two.refresh.start(named).is_none(), "{named:?}");
        }
        assert!(!two.refresh.on_refusal(&[0, 0, 7]));
        assert_eq!(two.asked(), [1, 1]);

        let (process, _plugin) = stand_in();
        let signed = Arc::new(default_creds(vec![signed_by(&process, "k")], Vec::new()));
        let refresh = CredentialRefresh::answering(signed, |_| panic!("asked for a signer"));
        assert!(refresh.start(&[0]).is_none(), "a signer has no token");
    }

    /// The supervisor renews on the account of the credential the proxy named, and is handed over
    /// the link which one that was.
    #[test]
    fn the_link_carries_which_credential_was_refused() {
        let two = Two::new();
        let (link, _supervisor) = super::super::link::refreshing(Arc::clone(&two.refresh));
        let (given_up, renewed) = ((false, true), (true, false));
        assert_eq!(two.asked_over(&link, &[0]), given_up, "no other value");
        two.holds(1, Some("value-b-2"));
        assert_eq!(two.asked_over(&link, &[1]), renewed, "the second has one");
        assert_eq!(two.in_force(), ["value-a-1", "value-b-2"]);
        two.holds(0, Some("value-a-2"));
        let other = (true, true);
        assert_eq!(two.asked_over(&link, &[1]), other, "the first, this time");
        assert_eq!(two.in_force(), ["value-a-2", "value-b-2"]);
    }

    /// Whoever had a credential refused is told whether it is given up, on every refusal and not on
    /// the first alone: when the set that comes back renews another, while a re-resolution runs,
    /// and for a source that fails as for one with nothing newer. One that a new value takes up
    /// again is not, nor one that was not named.
    #[test]
    fn a_refusal_is_told_whether_its_credential_is_given_up() {
        let two = Two::new();
        let (link, _supervisor) = super::super::link::refreshing(Arc::clone(&two.refresh));
        two.holds(1, Some("value-b-2"));
        assert_eq!(two.asked_over(&link, &[0, 1]), (true, true), "the first");
        assert_eq!(two.in_force(), ["value-a-1", "value-b-2"]);
        assert_eq!(two.asked_over(&link, &[0]), (false, true), "once more");
        assert_eq!(two.asked(), [1, 1], "without asking its source again");
        two.holds(1, Some("value-b-3"));
        assert_eq!(
            two.asked_over(&link, &[0, 1]),
            (true, true),
            "beside one that is renewed"
        );

        let running = two.refresh.start(&[1]).expect("the second is admitted");
        let asked = |refused: &[usize]| {
            let renewal = link.refresh(refused.to_vec());
            (renewal.set.is_some(), renewal.given_up)
        };
        assert_eq!(asked(&[0, 1]), (false, true), "while one runs");
        assert_eq!(asked(&[1, 0]), (false, true), "in any order");
        assert_eq!(asked(&[1]), (false, false), "which says nothing of its own");
        assert_eq!(asked(&[7]), (false, false), "no such credential");
        drop(running);

        two.holds(0, Some("value-a-2"));
        two.holds(1, Some("value-b-4"));
        assert_eq!(
            two.asked_over(&link, &[0, 1]),
            (true, false),
            "both renewed"
        );
        assert_eq!(two.in_force(), ["value-a-2", "value-b-4"]);

        two.holds(0, None);
        assert_eq!(
            two.asked_over(&link, &[0]),
            (false, true),
            "a broken source"
        );
    }

    /// What a refused request asks to have renewed: the credentials it carried that a refusal can
    /// say something about, and that are still the ones in force.
    #[test]
    fn only_a_refused_value_still_in_force_is_asked_about() {
        let (process, _plugin) = stand_in();
        let set = |a: &str, b: &str| CredentialSet {
            injections: vec![injection(a), injection(b), signed_by(&process, "k")],
            needles: Vec::new(),
        };
        let (sent, all) = (set("a-1", "b-1"), [0, 1, 2]);
        assert_eq!(refused_in_force(&sent, &sent, &all), [0, 1]);
        assert_eq!(refused_in_force(&sent, &sent, &[1]), [1]);
        assert_eq!(refused_in_force(&sent, &set("a-2", "b-1"), &all), [1]);
        assert_eq!(refused_in_force(&sent, &set("a-2", "b-2"), &all), [0; 0]);
        assert_eq!(refused_in_force(&sent, &sent, &[]), [0; 0]);
    }

    /// What is kept is the token, not the header value: a leaked credential shows up as the bare
    /// token, so that is the spelling the tripwires have to match.
    #[test]
    fn an_observed_credential_is_kept_without_its_scheme_prefix() {
        let creds = default_creds(Vec::new(), Vec::new());
        assert!(creds.observe("authorization", "Bearer tok-0123456789abcdef", "host.test"));
        let set = creds.snapshot();
        assert_eq!(set.needles.len(), 1);
        assert_eq!(set.needles[0].as_bytes(), b"tok-0123456789abcdef");
        assert!(
            set.injections.is_empty(),
            "observing must never change what the cage authenticates as"
        );
    }

    /// A short value occurs by chance in unrelated traffic, and a false needle refuses requests and
    /// mutates responses. The floor is higher than for a declared secret, which a human accepted.
    #[test]
    fn a_short_observed_value_is_not_kept() {
        let creds = default_creds(Vec::new(), Vec::new());
        assert!(!creds.observe("authorization", "Bearer short", "host.test"));
        assert!(creds.snapshot().needles.is_empty());
    }

    /// A service is not one host. A credential learned on one host of a declared group travels to
    /// the others without tripping the wire, and still trips it everywhere else — the third host is
    /// what makes this a test of the scope rather than of the tripwire being off.
    #[test]
    fn a_learned_credential_travels_across_its_declared_service_and_no_further() {
        let creds = Credentials::new(
            Vec::new(),
            Vec::new(),
            MIN_LEN_DEFAULT,
            vec![vec![
                "api.example.test".to_string(),
                "app.example.test".to_string(),
            ]],
        );
        assert!(creds.observe(
            "authorization",
            "Bearer tok-0123456789abcdef",
            "api.example.test"
        ));
        let set = creds.snapshot();
        let needle = set.needles.first().expect("the credential was learned");
        assert!(
            !needle.scanned_for("api.example.test"),
            "the host it was acquired on is exempt, as it was before the field existed"
        );
        assert!(
            !needle.scanned_for("app.example.test"),
            "the other host of the declared service is exempt too — this is the whole field"
        );
        assert!(
            needle.scanned_for("elsewhere.test"),
            "a host outside the group is still scanned: the guard is scoped, not disabled"
        );
    }

    /// A `*.domain` entry covers the apex and every subdomain, and nothing that merely ends in the
    /// same letters — the separator rule an `allow` list's wildcard obeys, asked here through the
    /// same function so it cannot be right in one place and wrong in the other.
    #[test]
    fn a_wildcard_group_covers_the_service_and_stops_at_its_boundary() {
        let creds = Credentials::new(
            Vec::new(),
            Vec::new(),
            MIN_LEN_DEFAULT,
            vec![vec!["*.example.test".to_string()]],
        );
        assert!(creds.observe(
            "authorization",
            "Bearer tok-0123456789abcdef",
            "api.example.test"
        ));
        let set = creds.snapshot();
        let needle = set.needles.first().expect("the credential was learned");
        assert!(
            !needle.scanned_for("api.example.test"),
            "the acquiring host"
        );
        assert!(!needle.scanned_for("app.example.test"), "another subdomain");
        assert!(!needle.scanned_for("example.test"), "the apex");
        assert!(
            needle.scanned_for("example.test.evil.test"),
            "a domain that merely carries the name is outside the group"
        );
        assert!(
            needle.scanned_for("notexample.test"),
            "the separating dot is required, so a bare suffix does not match"
        );
        assert!(needle.scanned_for("elsewhere.test"), "an unrelated host");
    }

    /// With no group naming its host, a learned credential keeps the exemption it had before the
    /// field existed — one host, and one only.
    #[test]
    fn an_undeclared_host_keeps_the_single_host_exemption() {
        let creds = Credentials::new(
            Vec::new(),
            Vec::new(),
            MIN_LEN_DEFAULT,
            vec![vec![
                "api.other.test".to_string(),
                "app.other.test".to_string(),
            ]],
        );
        assert!(creds.observe(
            "authorization",
            "Bearer tok-0123456789abcdef",
            "api.example.test"
        ));
        let set = creds.snapshot();
        let needle = set.needles.first().expect("the credential was learned");
        assert!(!needle.scanned_for("api.example.test"));
        assert!(
            needle.scanned_for("app.other.test"),
            "a group that does not name the acquiring host grants it nothing"
        );
    }

    /// The group and the request's host are compared in one spelling, because an exemption that
    /// fails to match is invisible: the request is refused and the reason names a leak. The two
    /// sides are normalized in different places — the entries by the config layer, which is where a
    /// group is read, and the request's host here — so this covers the half this type owns: an
    /// oddly-spelled destination still meets a canonical group.
    #[test]
    fn a_request_host_is_canonicalized_before_it_meets_its_group() {
        let creds = Credentials::new(
            Vec::new(),
            Vec::new(),
            MIN_LEN_DEFAULT,
            vec![vec![
                "api.example.test".to_string(),
                "app.example.test".to_string(),
            ]],
        );
        assert!(creds.observe(
            "authorization",
            "Bearer tok-0123456789abcdef",
            "API.Example.Test"
        ));
        let set = creds.snapshot();
        let needle = set.needles.first().expect("the credential was learned");
        assert!(
            !needle.scanned_for("APP.EXAMPLE.TEST."),
            "upper case and a trailing root dot still name the group's host"
        );
        assert!(needle.scanned_for("elsewhere.test"));
    }

    /// Lowering the declared floor must not lower this one: an observed credential was inferred
    /// rather than named by a human, so it stays on the stricter of the two.
    #[test]
    fn a_lowered_declared_floor_does_not_lower_the_observed_one() {
        let creds = Credentials::new(Vec::new(), Vec::new(), 4, Vec::new());
        // 12 bytes: over the launch's floor, under the inferred one.
        assert!(!creds.observe("authorization", "Bearer tok-01234567", "host.test"));
        assert!(creds.snapshot().needles.is_empty());
    }

    /// Raising it past the inferred floor does raise this one: a launch that says a credential is
    /// only worth scanning for above 24 bytes means it for the ones it did not declare too.
    #[test]
    fn a_raised_declared_floor_raises_the_observed_one() {
        let creds = Credentials::new(Vec::new(), Vec::new(), 24, Vec::new());
        // 20 bytes: over the inferred floor, under the launch's.
        assert!(!creds.observe("authorization", "Bearer tok-0123456789abcdef", "host.test"));
        assert!(creds.snapshot().needles.is_empty());
        // 26 bytes clears both.
        assert!(creds.observe(
            "authorization",
            "Bearer tok-0123456789abcdefghijkl",
            "host.test"
        ));
        assert_eq!(creds.snapshot().needles.len(), 1);
    }

    /// Every needle is scanned against every request head and every response chunk, so the same
    /// credential seen on a thousand requests must cost one needle, not a thousand.
    #[test]
    fn the_same_credential_is_kept_once_and_the_set_is_capped() {
        let creds = default_creds(Vec::new(), Vec::new());
        assert!(creds.observe("authorization", "Bearer tok-0123456789abcdef", "host.test"));
        assert!(!creds.observe("authorization", "Bearer tok-0123456789abcdef", "host.test"));
        assert_eq!(creds.snapshot().needles.len(), 1);

        for i in 0..20 {
            creds.observe(
                "authorization",
                &format!("Bearer tok-{i:0>20}"),
                "host.test",
            );
        }
        assert_eq!(
            creds.snapshot().needles.len(),
            OBSERVE_MAX,
            "the scan set is bounded whatever the cage rotates through"
        );
    }

    /// Which eight the cap keeps is the cage's choice either way, so it must be the eight most
    /// recent rather than the eight that arrived first.
    ///
    /// The values that fill this set are chosen by the cage: it sends an auth header and the proxy
    /// remembers it. First-come admission therefore let eight requests to an allowed host settle
    /// the set for the whole launch, and a credential the app really signed in for afterwards was
    /// refused entry, so nothing tripwired it on the way out and nothing masked it on the way back.
    /// Recency cannot be gamed the same way: covering a value that has been seen costs the cage
    /// eight further values, every time, and the value is covered from the moment it is seen.
    #[test]
    fn a_credential_seen_after_the_cap_is_full_still_joins_the_scan_set() {
        let creds = default_creds(Vec::new(), Vec::new());
        for i in 0..OBSERVE_MAX {
            assert!(
                creds.observe(
                    "authorization",
                    &format!("Bearer seed-{i:0>20}"),
                    "host.test"
                ),
                "the seeding values are the premise of this test"
            );
        }
        assert_eq!(creds.snapshot().needles.len(), OBSERVE_MAX);

        const LATE: &str = "app-signed-in-0123456789";
        assert!(
            creds.observe("authorization", &format!("Bearer {LATE}"), "host.test"),
            "a credential the app obtains after the cap is full must still be kept"
        );
        let set = creds.snapshot();
        assert_eq!(
            set.needles.len(),
            OBSERVE_MAX,
            "and the set stays bounded: the oldest went out to make room"
        );
        assert!(
            set.needles.iter().any(|n| n.as_bytes() == LATE.as_bytes()),
            "the value the tripwires must cover is the one in the set"
        );
        assert!(
            !set.needles
                .iter()
                .any(|n| n.as_bytes() == b"seed-00000000000000000000"),
            "and the one that made room is the first the cage seeded"
        );
    }

    /// `OBSERVE_MAX` is documented as "The most **observed** credentials kept" — it bounds what a
    /// cage rotating through values can add to a set that is scanned against every request head and
    /// every response chunk. The check counted the whole needle set instead, declared needles
    /// included, which turned a ceiling into a switch: `HeaderShape::needles` emits *two* needles
    /// for a `basic`-shaped secret, so four declared credentials filled it and nothing was ever
    /// learned again — every token the cage obtained by its own sign-in stayed outside the
    /// redaction and the outbound tripwire, silently, on exactly the launches that declare the most.
    #[test]
    fn a_launch_full_of_declared_needles_still_observes_what_the_cage_obtains() {
        let declared: Vec<SecretNeedle> = (0..OBSERVE_MAX)
            .map(|i| {
                SecretNeedle::named(
                    format!("declared-{i}"),
                    format!("declared-value-{i:0>20}").into_bytes(),
                )
            })
            .collect();
        let creds = default_creds(Vec::new(), declared);
        assert_eq!(creds.snapshot().needles.len(), OBSERVE_MAX);

        assert!(
            creds.observe("authorization", "Bearer tok-0123456789abcdef", "host.test"),
            "a declared set at the cap must not stop the cage's own credential being learned"
        );

        // And the cap still binds the population it is about.
        for i in 0..OBSERVE_MAX + 5 {
            creds.observe(
                "authorization",
                &format!("Bearer tok-{i:0>20}"),
                "host.test",
            );
        }
        let set = creds.snapshot();
        let learned = set.needles.iter().filter(|n| n.is_observed()).count();
        assert_eq!(learned, OBSERVE_MAX, "the learned population is bounded");
        assert_eq!(
            set.needles.len(),
            OBSERVE_MAX * 2,
            "and the declared ones were never evicted to make room"
        );
    }

    /// The header list is explicit on purpose: sweeping in a correlation id would tripwire ordinary
    /// traffic and mask ordinary responses.
    #[test]
    fn only_the_named_auth_headers_are_observed() {
        let creds = default_creds(Vec::new(), Vec::new());
        let kept = creds.observe_head(
            &vec![
                ("X-Request-Id".into(), "req-0123456789abcdef".into()),
                (
                    "User-Agent".into(),
                    "some-agent/1.0-with-a-long-name".into(),
                ),
                ("Authorization".into(), "Bearer tok-0123456789abcdef".into()),
            ],
            &[],
            "host.test",
        );
        assert_eq!(kept, 1, "only the auth header counts");
        let set = creds.snapshot();
        assert_eq!(set.needles.len(), 1);
        assert_eq!(set.needles[0].as_bytes(), b"tok-0123456789abcdef");
    }

    /// The headers whole services authenticate by are watched as `Authorization` is, and the one
    /// whose value goes to several hosts by design is not.
    #[test]
    fn a_token_in_the_header_of_its_service_is_observed() {
        for (header, watched) in [
            ("PRIVATE-TOKEN", true),
            ("JOB-TOKEN", true),
            ("Deploy-Token", true),
            ("X-Vault-Token", true),
            ("x-functions-key", true),
            ("X-Amz-Security-Token", false),
        ] {
            let creds = default_creds(Vec::new(), Vec::new());
            let sent = vec![(header.to_string(), "tok-0123456789abcdef".to_string())];
            let kept = creds.observe_head(&sent, &[], "host.test");
            assert_eq!(kept, usize::from(watched), "{header}");
        }
    }

    /// The guide names the headers that are watched, each of them and no other number of them.
    #[test]
    fn the_guide_names_every_header_that_is_watched() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs-site/docs/guide/secrets/redaction.md");
        let page = std::fs::read_to_string(page).unwrap();
        let (_, told) = page
            .split_once("- only these headers are watched (")
            .unwrap();
        let (told, _) = told.split_once(')').unwrap();
        let told: Vec<&str> = told.split('`').skip(1).step_by(2).collect();
        assert_eq!(told, OBSERVED_AUTH_HEADERS);
    }

    /// A credential is told on a head whether or not it is one to keep: a short one, and one that is
    /// held already, travel as much as a new one.
    #[test]
    fn a_head_with_a_credential_is_told_from_one_without() {
        let head = |name: &str, value: &str| vec![(name.to_string(), value.to_string())];
        for (name, value) in [
            ("Authorization", "Basic dTpw"),
            ("authorization", "Bearer tok-0123456789abcdef"),
            ("PRIVATE-TOKEN", "short"),
        ] {
            assert!(carries_a_credential(&head(name, value)), "{name}: {value}");
        }
        for (name, value) in [
            ("X-Request-Id", "req-0123456789abcdef"),
            ("Authorization", ""),
            ("Authorization", "Bearer "),
            ("Authorization", "basic"),
        ] {
            assert!(!carries_a_credential(&head(name, value)), "{name}: {value}");
        }
    }

    /// A request that carries the same credential header twice is observed twice. A client library
    /// that adds a default `Authorization` beside an explicit one sends two, and the one kept is
    /// not necessarily the one that authenticates: the other would stay unmasked in a capture and
    /// in `sbx net logs --with-headers`.
    ///
    /// Teeth: reading the first value alone keeps one needle, and the assertion on the second fails.
    #[test]
    fn every_occurrence_of_a_credential_header_is_observed() {
        let creds = default_creds(Vec::new(), Vec::new());
        let kept = creds.observe_head(
            &vec![
                ("Authorization".into(), "Bearer tok-first-0123456789".into()),
                (
                    "authorization".into(),
                    "Bearer tok-second-0123456789".into(),
                ),
            ],
            &[],
            "host.test",
        );
        assert_eq!(kept, 2, "both values are credentials the cage sent");
        let set = creds.snapshot();
        let needles: Vec<&[u8]> = set.needles.iter().map(|n| n.as_bytes()).collect();
        assert!(
            needles.contains(&b"tok-first-0123456789".as_slice()),
            "the first is kept: {needles:?}"
        );
        assert!(
            needles.contains(&b"tok-second-0123456789".as_slice()),
            "and so is the second: {needles:?}"
        );
    }

    /// A credential held for named programs goes to a request only when its connection is held by
    /// one of them: by file name, by exact path or by content; and to none when nothing was named.
    /// One held for no program in particular never asks who holds the connection.
    #[test]
    fn a_credential_held_for_named_programs_goes_only_to_them() {
        let named = super::super::link::Named {
            exe: "/nix/store/abc-gh/bin/gh".to_string(),
            sha256: "cd".repeat(32),
        };
        let held = |by: &[&str]| {
            HeaderInjection::fixed(
                crate::allowlist::classify("api.github.com").unwrap(),
                "Authorization",
                "Bearer t",
            )
            .for_programs(
                &by.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                crate::config::ByOther::Bare,
            )
        };
        assert!(held(&["gh"]).injects_for(|| Some(&named)));
        assert!(held(&["/nix/store/abc-gh/bin/gh"]).injects_for(|| Some(&named)));
        assert!(held(&[&format!("sha256:{}", "cd".repeat(32))]).injects_for(|| Some(&named)));
        assert!(held(&["git", "gh"]).injects_for(|| Some(&named)));
        assert!(!held(&["git"]).injects_for(|| Some(&named)));
        assert!(!held(&["/usr/bin/gh"]).injects_for(|| Some(&named)));
        assert!(!held(&[&format!("sha256:{}", "00".repeat(32))]).injects_for(|| Some(&named)));
        assert!(
            !held(&["gh"]).injects_for(|| None),
            "nothing named, nothing injected"
        );
        assert!(
            held(&[]).injects_for(|| panic!("a credential for every program asks nobody")),
            "held for no program in particular, it goes to every request"
        );
    }

    /// The interaction that matters most, because it breaks the very setup observing exists to
    /// protect. When sbx injects a header, the client's own value is stripped and never reaches the
    /// wire — and in the intended arrangement that value is a *placeholder* the application carries
    /// on every request. Remembering it would make the next request an outbound leak of a worthless
    /// string, refusing traffic sbx itself arranged.
    #[test]
    fn a_header_that_will_be_injected_is_never_observed() {
        let creds = default_creds(Vec::new(), Vec::new());
        let kept = creds.observe_head(
            &vec![(
                "Authorization".into(),
                "Bearer sbx-placeholder-not-a-real-credential".into(),
            )],
            &["authorization"],
            "host.test",
        );
        assert_eq!(
            kept, 0,
            "an injected header's client value is not a credential"
        );
        assert!(
            creds.snapshot().needles.is_empty(),
            "and nothing is tripwired, so the next request carrying it still passes"
        );
    }

    /// The same exclusion, reached through the spelling a comparison by case alone would let past.
    /// The strip on the injection path compares header names with [`super::header_name_eq`], which
    /// folds `_` onto `-`, and this filter has to as well. With case alone folded here, an
    /// injection declared `X_Api_Key` would strip the client's `X-Api-Key` and this filter would
    /// not recognise the two as the same header — the placeholder would be learned, and the very
    /// next request carrying it refused as an outbound leak.
    ///
    /// Teeth: with the filter back on `eq_ignore_ascii_case`, `kept` is 2 and the placeholder has a
    /// needle. The `Authorization` in the same head is the other half of the assertion — it is not
    /// being injected, so it must still be observed, and a filter that simply dropped everything
    /// could not pass.
    #[test]
    fn an_injected_header_is_excluded_under_every_spelling_the_strip_folds() {
        let creds = default_creds(Vec::new(), Vec::new());
        let kept = creds.observe_head(
            &vec![
                (
                    "X-Api-Key".into(),
                    "sbx-placeholder-not-a-real-credential".into(),
                ),
                ("Authorization".into(), "Bearer tok-0123456789abcdef".into()),
            ],
            // The declaration's own spelling, which the strip folds onto the client's.
            &["X_Api_Key"],
            "host.test",
        );
        assert_eq!(kept, 1, "only the header sbx does not replace is observed");
        let set = creds.snapshot();
        let needles: Vec<Vec<u8>> = set.needles.iter().map(|n| n.as_bytes().to_vec()).collect();
        assert!(
            !needles
                .iter()
                .any(|n| n == b"sbx-placeholder-not-a-real-credential"),
            "the stripped placeholder must not be tripwired: {needles:?}"
        );
        assert_eq!(
            needles,
            vec![b"tok-0123456789abcdef".to_vec()],
            "and the header that does reach the wire is still remembered"
        );
    }

    /// The auth scheme is case-insensitive (RFC 9110), so the needle must be the bare token whichever
    /// way the client spelled it. Comparing a hand-written list of casings exactly left `BEARER
    /// <token>` unstripped, and the needle then carried the scheme word: the outbound tripwire only
    /// refused the token inside a header spelled that same way, and the response masking never
    /// matched the bare token — the one spelling that matters, because it is how the credential looks
    /// when it leaks somewhere other than this header.
    ///
    /// Teeth: with the case-sensitive prefix list, the first assertion reports the needle as
    /// `BEARER tok-…` instead of the token.
    #[test]
    fn a_scheme_prefix_is_stripped_however_the_client_cased_it() {
        for value in [
            "BEARER tok-0123456789abcdef",
            "bEaReR tok-0123456789abcdef",
            "Bearer tok-0123456789abcdef",
        ] {
            assert_eq!(
                credential_in("authorization", value),
                "tok-0123456789abcdef",
                "`{value}` carries the bare token"
            );
        }
        assert_eq!(
            credential_in("authorization", "BASIC dXNlcjpwYXNzd29yZA=="),
            "dXNlcjpwYXNzd29yZA==",
        );
        assert_eq!(
            credential_in("authorization", "TOKEN tok-0123456789abcdef"),
            "tok-0123456789abcdef"
        );

        // And the widening stops at a scheme: a value that merely starts with those letters is a
        // credential in its own right and must be kept whole, or the needle would be a suffix of the
        // secret and the masking would leave the first bytes of it on the wire.
        assert_eq!(
            credential_in("authorization", "bearerish-0123456789abcdef"),
            "bearerish-0123456789abcdef"
        );
        assert_eq!(
            credential_in("authorization", "opaque-token-0123456789"),
            "opaque-token-0123456789"
        );
        // A non-ASCII value whose seventh byte falls inside a character: `None` from `get`, never a
        // panicked proxy thread.
        assert_eq!(
            credential_in("authorization", "abcdef\u{e9}ghij"),
            "abcdef\u{e9}ghij"
        );
    }

    // The needle holds a secret to scan the wire for; its `Debug` reports only the byte length, never
    // the value, and `as_bytes` returns the raw bytes the outbound scan matches against.
    #[test]
    fn secret_needle_debug_redacts_the_value_but_reports_its_length() {
        let secret = b"SECRET-TOKEN-abc123";
        let needle = SecretNeedle::named("test-secret", secret.to_vec());
        assert_eq!(needle.as_bytes(), secret);
        let shown = format!("{needle:?}");
        assert!(
            !shown.contains("SECRET-TOKEN"),
            "the secret must never appear in Debug output: {shown}"
        );
        assert!(
            shown.contains(&format!("{} bytes", secret.len())),
            "the redacted Debug reports the byte length: {shown}"
        );
    }

    // `find_in` is where an empty needle is declined, and the walks that loop on it (the text-sink
    // substitution, the wire's in-place mask) take their termination from that: an empty needle
    // matching at every offset would consume nothing and never let them move on. Asked directly, so
    // a change to it fails here rather than leaving those walks to hang.
    #[test]
    fn an_empty_needle_is_found_nowhere() {
        let empty = SecretNeedle::named("test-secret", Vec::new());
        for from in [0, 3, 6] {
            assert_eq!(empty.find_in(b"abcdef", from), None, "from {from}");
        }
        assert_eq!(empty.find_in(b"", 0), None);
        let needle = SecretNeedle::named("test-secret", b"cd".to_vec());
        assert_eq!(needle.find_in(b"abcdef", 0), Some(2));
        assert_eq!(
            needle.find_in(b"abcdef", 7),
            None,
            "a start past the end finds nothing"
        );
    }

    /// The search compares as many windows whatever the needle says and however much of it the text
    /// spells: a cage that writes the text and times the answer learns nothing of the value.
    #[test]
    fn a_search_takes_the_same_work_whatever_the_needle_says() {
        let value = b"k7Qz9mXw2RtB4vLp8NcJ5hGd3FsY6aEu1WbK0oTi";
        // All but the last character of the value, over and over.
        let mut text: Vec<u8> = Vec::new();
        while text.len() < 4096 {
            text.extend_from_slice(&value[..value.len() - 1]);
            text.push(b'!');
        }
        for spelled in [0, 1, 7, 20, 39] {
            let mut bytes = vec![b'H'; value.len()];
            bytes[..spelled].copy_from_slice(&value[..spelled]);
            let needle = SecretNeedle::named("test-secret", bytes);
            for from in [0, 1000] {
                assert_eq!(
                    windows_in(|| assert_eq!(needle.find_in(&text, from), None)),
                    text.len() - from - value.len() + 1,
                    "{spelled} characters spelled, from {from}"
                );
            }
        }
    }

    /// What looks for a secret in a text of the cage, before it answers the cage or keeps a record,
    /// searches at that pace: up to an occurrence, and past it.
    #[test]
    fn a_text_of_the_cage_is_searched_window_by_window() {
        use crate::sandbox::{proxy, redact};
        let value = b"k7Qz9mXw2RtB".to_vec();
        let needles = [SecretNeedle::named("test-secret", value.clone())];
        let plain = vec![b'k'; 300];
        let holds = [value.as_slice(), &plain].concat();
        let all = plain.len() - value.len() + 1;
        type Site<'a> = (&'static str, usize, &'a dyn Fn());
        let sites: [Site; 4] = [
            ("a request's head", all, &|| {
                assert!(!proxy::carries_secret(&plain, &needles, "host.test"));
            }),
            ("an answer to the cage", 1 + all, &|| {
                proxy::redact_in_place(&mut holds.clone(), &needles);
            }),
            ("a record", 1 + all, &|| {
                proxy::redact_record_in_place(&mut holds.clone(), &needles, "host.test");
            }),
            ("a line of text", 1 + all, &|| {
                redact::redact_named(&holds, &needles, &redact::Placeholder::Plain);
            }),
        ];
        for (site, windows, search) in sites {
            assert_eq!(windows_in(search), windows, "{site}");
        }
    }

    /// The search at the pace of a stream is for what a host sends, and is asked for nowhere else:
    /// the body of a response on each plane, and the frames of a WebSocket.
    #[test]
    fn only_what_a_host_sends_is_searched_at_the_pace_of_a_stream() {
        let mut asked: Vec<String> = Vec::new();
        for path in crate::testutil::crate_sources() {
            if path.ends_with("proxy/inject.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"));
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let times = code
                .map(|line| line.matches("find_in_stream").count())
                .sum();
            asked.extend(std::iter::repeat_n(name, times));
        }
        asked.sort();
        assert_eq!(asked, ["h2mitm.rs", "mod.rs", "wsframe.rs"]);
    }

    /// A value the cage sent itself has nothing to keep from it, and is searched for at the pace of
    /// a stream however many of them were learned.
    #[test]
    fn a_learned_value_is_searched_at_the_pace_of_a_stream() {
        let value = b"tok-0123456789abcdef".to_vec();
        let text = [b"x".repeat(300), value.clone()].concat();
        let learned = SecretNeedle::learned("observed:authorization", value, Vec::new());
        let windows = windows_in(|| assert_eq!(learned.find_in(&text, 0), Some(300)));
        assert_eq!(windows, 0);
    }

    /// Both searches answer as reading every position does, on texts of so few characters that
    /// occurrences abound, overlap and touch both ends.
    #[test]
    fn both_searches_find_the_first_occurrence() {
        let mut state = 1u64;
        let mut bytes = |most: u64| {
            let mut next = |below: u64| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) % below
            };
            let len = next(most + 1);
            (0..len).map(|_| b'a' + next(2) as u8).collect::<Vec<u8>>()
        };
        for _ in 0..4000 {
            let (value, text) = (bytes(5), bytes(24));
            let needle = SecretNeedle::named("test-secret", value.clone());
            for from in 0..=text.len() + 1 {
                let read = (from..text.len())
                    .find(|&at| !value.is_empty() && text[at..].starts_with(&value));
                assert_eq!(needle.find_in(&text, from), read, "{value:?} in {text:?}");
                assert_eq!(
                    needle.find_in_stream(&text, from),
                    read,
                    "{value:?} in {text:?}"
                );
            }
        }
    }

    /// Two texts of one digest: signs laid out as the Thue-Morse sequence weigh nothing in any odd
    /// base once there are 2^11 of them. The one that is not the needle is not taken for it, and
    /// the needle after it is found.
    #[test]
    fn a_window_of_the_same_digest_is_not_taken_for_the_needle() {
        let signs = (0..2048u32).map(|i| i.count_ones() % 2 == 0);
        let value: Vec<u8> = signs.map(|up| if up { b'c' } else { b'a' }).collect();
        let level = vec![b'b'; value.len()];
        assert_eq!(digest(&value), digest(&level));
        let needle = SecretNeedle::named("test-secret", value.clone());
        assert_eq!(needle.find_in(&level, 0), None);
        let text = [level.as_slice(), b"--", value.as_slice()].concat();
        assert_eq!(needle.find_in(&text, 0), Some(level.len() + 2));
    }

    /// A signer scripted to answer, so the injection path is exercised without a sandbox.
    struct FakeSigner(Result<crate::sandbox::signer::Signature, String>);

    impl crate::sandbox::signer::Signing for FakeSigner {
        fn sign(
            &mut self,
            _req: &crate::sandbox::signer::SignRequest<'_>,
        ) -> Result<crate::sandbox::signer::Signature, String> {
            self.0.clone()
        }
    }

    fn signed_injection(
        answer: Result<Vec<(&str, &str)>, &str>,
        marker: Option<std::sync::Arc<crate::sandbox::broker::SecretMarker>>,
    ) -> HeaderInjection {
        let answer = match answer {
            Ok(headers) => Ok(crate::sandbox::signer::Signature {
                headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                label: Some("us-east-1 s3".to_string()),
            }),
            Err(why) => Err(why.to_string()),
        };
        HeaderInjection {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            rule: crate::allowlist::classify("api.example.com").unwrap(),
            form: Form::Signed(Signed {
                name: "demo-signer".to_string(),
                sets: vec!["Authorization".to_string(), "X-Demo-Date".to_string()],
                sees: vec!["Content-Type".to_string()],
                key: "the-key".to_string(),
                marker,
                signer: Signer::asking(FakeSigner(answer)),
                body_digest: None,
            }),
        }
    }

    /// A signer feed over `events` with no history: what a launch that has carried nothing but the
    /// set an exchange holds records with.
    fn no_history(events: &super::super::events::Emitter) -> SignerFeed<'_> {
        SignerFeed {
            events,
            masking: Arc::from(Vec::new()),
        }
    }

    fn facts<'a>(headers: &'a Vec<(String, String)>) -> RequestFacts<'a> {
        RequestFacts {
            method: "GET",
            host: "api.example.com",
            port: 443,
            target: "/v1/thing",
            headers,
            body: None,
        }
    }

    /// The whole point of the type: a signed injection's headers are formed from the request, at
    /// the moment the request exists, and go on the wire like any other injection.
    #[test]
    fn a_signed_injection_puts_the_plugins_headers_on_the_request() {
        let creds = CredentialSet {
            injections: vec![signed_injection(
                Ok(vec![
                    ("Authorization", "SIG abc"),
                    ("X-Demo-Date", "20260813"),
                ]),
                None,
            )],
            needles: Vec::new(),
        };
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let pairs =
            pairs_for(&creds, &[0], &facts(&headers), None).unwrap_or_else(|e| panic!("{}", e.why));
        assert_eq!(
            pairs,
            vec![
                ("Authorization".to_string(), "SIG abc".to_string()),
                ("X-Demo-Date".to_string(), "20260813".to_string()),
            ]
        );
    }

    /// A signer is shown the headers its manifest declares and no other: a cookie or a token the
    /// client sends for itself is not the plugin's to read.
    #[test]
    fn a_signer_is_shown_the_headers_it_declares_and_no_other() {
        use crate::sandbox::signer::{SignRequest, Signature, Signing};
        let texts = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            let text = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
            pairs.iter().map(text).collect()
        };
        type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;
        struct Witness(Seen);
        impl Signing for Witness {
            fn sign(&mut self, req: &SignRequest<'_>) -> Result<Signature, String> {
                *self.0.lock().unwrap() = req.headers.clone();
                Ok(Signature {
                    headers: Vec::new(),
                    label: None,
                })
            }
        }
        let headers = texts(&[
            ("Cookie", "session=1"),
            ("content-type", "application/json"),
            ("Authorization", "Bearer the-client's"),
            ("X-Api-Key", "the-client's"),
            ("Accept", "*/*"),
        ]);
        for (sees, shown) in [
            (
                vec!["Accept", "X-Absent", "Content-Type"],
                vec![("Accept", "*/*"), ("Content-Type", "application/json")],
            ),
            (Vec::new(), Vec::new()),
        ] {
            let seen = Seen::default();
            let mut injection = signed_injection(Ok(Vec::new()), None);
            let Form::Signed(signed) = &mut injection.form else {
                unreachable!("built signed");
            };
            signed.sees = sees.into_iter().map(str::to_string).collect();
            signed.signer = Signer::asking(Witness(seen.clone()));
            let creds = CredentialSet {
                injections: vec![injection],
                needles: Vec::new(),
            };
            *seen.lock().unwrap() = texts(&[("asked", "not yet")]);
            pairs_for(&creds, &[0], &facts(&headers), None).unwrap_or_else(|e| panic!("{}", e.why));
            assert_eq!(*seen.lock().unwrap(), texts(&shown));
        }
    }

    /// What a signer *may* set and what it *did* set are two different lists, and the skip list
    /// `observe_head` is given has to be the second.
    ///
    /// A manifest's `sets_headers` is a ceiling: the plugin decides per request. When it declines
    /// one, the client's own copy of that header is what goes on the wire — nothing replaced it —
    /// so a credential the cage sent for itself there is one to remember. Skipping by the
    /// declaration left it unlearned: unmasked in `sbx net logs`, and outside the outbound tripwire
    /// afterwards, on every plane. The same list is what `reserialize_request` strips by, so the
    /// two answer with one voice.
    ///
    /// `Authorization` is the header under test because it is one this scan looks at at all: the
    /// difference is only ever visible on a header a signer's manifest declares *and* the observer
    /// watches.
    #[test]
    fn a_header_the_signer_declined_to_set_is_still_observed() {
        // The manifest declares two; this plugin sets the other one.
        let creds = CredentialSet {
            injections: vec![signed_injection(
                Ok(vec![("X-Demo-Date", "20260813")]),
                None,
            )],
            needles: Vec::new(),
        };
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let pairs =
            pairs_for(&creds, &[0], &facts(&headers), None).unwrap_or_else(|e| panic!("{}", e.why));

        let declared = creds.injections[0].header_names();
        assert_eq!(
            declared,
            vec!["Authorization", "X-Demo-Date"],
            "the declaration names both, which is the ceiling and not the answer"
        );
        let actually_set = crate::sandbox::proxy::injected_names(&pairs);
        assert_eq!(
            actually_set,
            vec!["X-Demo-Date"],
            "what went on the wire is the other one"
        );

        // The request carries a credential in the header the signer declined, so nothing replaced
        // it and it reached the upstream as the cage wrote it.
        let sent = vec![(
            "Authorization".to_string(),
            "Bearer cage-token-0123456789".to_string(),
        )];

        let by_declaration = default_creds(Vec::new(), Vec::new());
        assert_eq!(
            by_declaration.observe_head(&sent, &declared, "api.example.com"),
            0,
            "the ceiling skips a header nothing replaced"
        );

        let by_answer = default_creds(Vec::new(), Vec::new());
        assert_eq!(
            by_answer.observe_head(&sent, &actually_set, "api.example.com"),
            1,
            "the header the signer left alone carries a credential the cage sent for itself"
        );
        let set = by_answer.snapshot();
        assert_eq!(set.needles.len(), 1);
        assert_eq!(set.needles[0].as_bytes(), b"cage-token-0123456789");
    }

    /// A signer records what it was asked, so a test can assert on the question rather than only on
    /// the answer.
    struct RecordingSigner(std::sync::Arc<std::sync::Mutex<Option<String>>>);

    impl crate::sandbox::signer::Signing for RecordingSigner {
        fn sign(
            &mut self,
            req: &crate::sandbox::signer::SignRequest<'_>,
        ) -> Result<crate::sandbox::signer::Signature, String> {
            use crate::sandbox::signer::BodyFacts;
            *self.0.lock().expect("lock") = Some(match req.body {
                None => "no body stated".to_string(),
                Some(BodyFacts::Held {
                    bytes,
                    algorithm,
                    digest,
                }) => format!("held {bytes} bytes, {algorithm} {digest}"),
                Some(BodyFacts::Unheld { why }) => format!("unheld: {why}"),
            });
            Ok(crate::sandbox::signer::Signature {
                headers: vec![("Authorization".to_string(), "SIG abc".to_string())],
                label: None,
            })
        }
    }

    fn digesting_injection(
        seen: &std::sync::Arc<std::sync::Mutex<Option<String>>>,
    ) -> HeaderInjection {
        HeaderInjection {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            rule: crate::allowlist::classify("api.example.com").unwrap(),
            form: Form::Signed(Signed {
                name: "demo-signer".to_string(),
                sets: vec!["Authorization".to_string()],
                sees: Vec::new(),
                key: "the-key".to_string(),
                marker: None,
                signer: Signer::asking(RecordingSigner(seen.clone())),
                body_digest: Some(crate::plugins::signer::BodyDigest::Sha256),
            }),
        }
    }

    /// Which injections a request receives is answerable from the manifests alone — the caller has
    /// to know whether to hold the body *before* any plugin runs, because holding it is a decision
    /// about how the request is forwarded.
    #[test]
    fn the_digest_a_matched_signer_asks_for_is_known_before_the_plugin_runs() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let creds = CredentialSet {
            injections: vec![
                signed_injection(Ok(vec![("Authorization", "SIG abc")]), None),
                digesting_injection(&seen),
            ],
            needles: Vec::new(),
        };
        assert_eq!(
            creds.wants_body_digest(&[0]),
            None,
            "a signer that asked for no digest leaves the body streaming"
        );
        assert_eq!(
            creds.wants_body_digest(&[0, 1]),
            Some(crate::plugins::signer::BodyDigest::Sha256),
            "one matched injection asking is enough to hold the body"
        );
    }

    /// The facts the caller established reach the plugin that asked for them.
    #[test]
    fn a_signer_that_asked_for_a_digest_is_told_it() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let creds = CredentialSet {
            injections: vec![digesting_injection(&seen)],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        let body = crate::sandbox::signer::BodyFacts::held(
            b"hello",
            crate::plugins::signer::BodyDigest::Sha256,
        );
        let mut req = facts(&headers);
        req.body = Some(&body);
        pairs_for(&creds, &[0], &req, None).unwrap_or_else(|e| panic!("{}", e.why));
        let asked = seen
            .lock()
            .expect("lock")
            .clone()
            .expect("the plugin was asked");
        assert!(
            asked.contains("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
            "the SHA-256 of `hello` reaches the plugin: {asked}"
        );
    }

    /// Fail-closed, and the one refusal that catches a caller which forgot to establish the body: a
    /// plugin whose scheme covers the payload must never be asked as though the request had none.
    #[test]
    fn a_signer_that_asked_for_a_digest_is_never_signed_around() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let creds = CredentialSet {
            injections: vec![digesting_injection(&seen)],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        let refusal = match pairs_for(&creds, &[0], &facts(&headers), None) {
            Err(refusal) => refusal,
            Ok(pairs) => panic!("a body the caller did not establish refuses, got {pairs:?}"),
        };
        assert_eq!(refusal.signer, "demo-signer");
        assert!(refusal.why.contains("body"), "{}", refusal.why);
        assert!(
            seen.lock().expect("lock").is_none(),
            "the plugin is never asked at all"
        );
    }

    /// Fail-closed. A request that could not be signed is not sent unsigned: it would arrive
    /// anonymous and come back an authentication error for a reason unrelated to the credential.
    #[test]
    fn a_signer_that_cannot_answer_refuses_the_request() {
        let creds = CredentialSet {
            injections: vec![signed_injection(
                Err("no credentials for that region"),
                None,
            )],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        let refusal = match pairs_for(&creds, &[0], &facts(&headers), None) {
            Err(refusal) => refusal,
            Ok(pairs) => panic!("a plugin that cannot sign refuses the request, got {pairs:?}"),
        };
        assert_eq!(refusal.signer, "demo-signer");
        assert!(refusal.why.contains("no credentials"), "{}", refusal.why);
    }

    /// The structural posture: the plugin places a marker, sbx substitutes the value on the way
    /// out, and the plugin never learns what it placed.
    #[test]
    fn a_marker_the_plugin_placed_becomes_the_credential_on_the_wire() {
        let marker = std::sync::Arc::new(
            crate::sandbox::broker::SecretMarker::new("s3cr3t-value-here", 8).expect("marker"),
        );
        let token = marker.token();
        let creds = CredentialSet {
            injections: vec![signed_injection(
                Ok(vec![("Authorization", &format!("Custom {token}"))]),
                Some(marker),
            )],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        let pairs =
            pairs_for(&creds, &[0], &facts(&headers), None).unwrap_or_else(|e| panic!("{}", e.why));
        assert_eq!(
            pairs,
            vec![(
                "Authorization".to_string(),
                "Custom s3cr3t-value-here".to_string()
            )],
            "the marker is replaced by the value, on the plugin's own bytes"
        );
    }

    /// A token the cage signed in with is still one it may send after newer learned tokens have
    /// pushed it out of the live set, and the signer feed is the same operator surface as the event
    /// ring and the capture: a request target carrying it to the service it was learned on is
    /// recorded with the token masked, as the record of that exchange masks it there
    /// ([`SecretNeedle::masks_record_for`]).
    #[test]
    fn a_learned_token_pushed_out_of_the_live_set_stays_masked_in_the_signer_feed() {
        use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerRing};
        const EARLY: &str = "early-session-token-0123456789";
        let creds = default_creds(
            vec![signed_injection(
                Ok(vec![("Authorization", "SIG abc")]),
                None,
            )],
            Vec::new(),
        );
        assert!(creds.observe(
            "authorization",
            &format!("Bearer {EARLY}"),
            "api.example.com"
        ));
        for i in 0..OBSERVE_MAX {
            let later = format!("Bearer later-{i:0>20}");
            assert!(creds.observe("authorization", &later, "api.example.com"));
        }
        let held = |set: &[SecretNeedle]| set.iter().any(|n| n.as_bytes() == EARLY.as_bytes());
        let live = creds.snapshot();
        assert!(!held(&live.needles), "pushed out of the live set");
        assert!(
            held(&creds.masking_needles()),
            "and kept in the masking history"
        );
        let target = format!("/v1/thing?session={EARLY}");
        let mut logged = target.clone().into_bytes();
        crate::sandbox::proxy::redact_record_in_place(
            &mut logged,
            &creds.masking_needles(),
            "api.example.com",
        );
        assert!(
            !String::from_utf8_lossy(&logged).contains(EARLY),
            "the logged path of the exchange masks it"
        );

        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = super::super::events::spawn(super::super::events::Sinks {
            signer_log: Some(Arc::clone(&ring)),
            ..Default::default()
        })
        .unwrap();
        let headers = Vec::new();
        let req = RequestFacts {
            target: &target,
            ..facts(&headers)
        };
        let feed = SignerFeed {
            events: &events,
            masking: creds.masking_needles(),
        };
        pairs_for(&live, &[0], &req, Some(feed)).unwrap_or_else(|e| panic!("{}", e.why));
        events.flush();
        let detail = ring.snapshot(None).events[0].detail.clone();
        assert!(detail.contains("GET api.example.com/v1/thing"), "{detail}");
        assert!(
            !detail.contains(EARLY),
            "the signer feed masks it as well: {detail}"
        );
    }

    /// The rule of the operator's record holds both ways: a token the cage signed in with on
    /// another service, pushed out of the live set, stays legible in the signer feed of this one,
    /// as it does in the logged path, which is where a reader goes to see where it went.
    #[test]
    fn a_learned_token_stays_legible_in_the_signer_feed_of_another_service() {
        use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerRing};
        const EARLY: &str = "early-session-token-0123456789";
        let creds = default_creds(
            vec![signed_injection(
                Ok(vec![("Authorization", "SIG abc")]),
                None,
            )],
            Vec::new(),
        );
        assert!(creds.observe(
            "authorization",
            &format!("Bearer {EARLY}"),
            "elsewhere.test"
        ));
        for i in 0..OBSERVE_MAX {
            let later = format!("Bearer later-{i:0>20}");
            assert!(creds.observe("authorization", &later, "elsewhere.test"));
        }
        let target = format!("/v1/thing?session={EARLY}");
        let mut logged = target.clone().into_bytes();
        crate::sandbox::proxy::redact_record_in_place(
            &mut logged,
            &creds.masking_needles(),
            "api.example.com",
        );
        assert!(
            String::from_utf8_lossy(&logged).contains(EARLY),
            "the logged path of the exchange keeps it legible"
        );

        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = super::super::events::spawn(super::super::events::Sinks {
            signer_log: Some(Arc::clone(&ring)),
            ..Default::default()
        })
        .unwrap();
        let headers = Vec::new();
        let req = RequestFacts {
            target: &target,
            ..facts(&headers)
        };
        let feed = SignerFeed {
            events: &events,
            masking: creds.masking_needles(),
        };
        pairs_for(&creds.snapshot(), &[0], &req, Some(feed))
            .unwrap_or_else(|e| panic!("{}", e.why));
        events.flush();
        let detail = ring.snapshot(None).events[0].detail.clone();
        assert!(
            detail.contains(EARLY),
            "the signer feed keeps it legible too: {detail}"
        );
    }

    /// The set an exchange holds masks its record beside the history, which is bounded and need
    /// not still carry every value of an older set: a value of that set is masked in the signer
    /// feed with no history at all.
    #[test]
    fn a_value_of_the_set_an_exchange_holds_is_masked_in_the_signer_feed() {
        use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerRing};
        const HELD: &str = "held-by-this-exchange-0123456789";
        let set = CredentialSet {
            injections: vec![signed_injection(
                Ok(vec![("Authorization", "SIG abc")]),
                None,
            )],
            needles: vec![SecretNeedle::named("tok", HELD.as_bytes().to_vec())],
        };
        let ring = Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = super::super::events::spawn(super::super::events::Sinks {
            signer_log: Some(Arc::clone(&ring)),
            ..Default::default()
        })
        .unwrap();
        let headers = Vec::new();
        let target = format!("/v1/thing?key={HELD}");
        let req = RequestFacts {
            target: &target,
            ..facts(&headers)
        };
        pairs_for(&set, &[0], &req, Some(no_history(&events)))
            .unwrap_or_else(|e| panic!("{}", e.why));
        events.flush();
        let detail = ring.snapshot(None).events[0].detail.clone();
        assert!(detail.contains("GET api.example.com/v1/thing"), "{detail}");
        assert!(!detail.contains(HELD), "{detail}");
    }

    /// What the signer feed is for: a request's credential is formed by a plugin, and neither the
    /// egress log nor the launch note can say which declaration formed it or what it put on. Both
    /// outcomes are recorded — an answer and a refusal — because a feed that only showed failures
    /// would leave "it worked" indistinguishable from "nothing ran".
    #[test]
    fn every_signature_and_every_refusal_reaches_the_feed() {
        use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerKind, SignerRing};

        let ring = std::sync::Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = super::super::events::spawn(super::super::events::Sinks {
            signer_log: Some(std::sync::Arc::clone(&ring)),
            ..Default::default()
        })
        .unwrap();
        let signs = CredentialSet {
            injections: vec![signed_injection(
                Ok(vec![("Authorization", "SIG abc")]),
                None,
            )],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        pairs_for(&signs, &[0], &facts(&headers), Some(no_history(&events)))
            .unwrap_or_else(|e| panic!("{}", e.why));

        let refuses = CredentialSet {
            injections: vec![signed_injection(
                Err("no credentials for that region"),
                None,
            )],
            needles: Vec::new(),
        };
        assert!(
            pairs_for(&refuses, &[0], &facts(&headers), Some(no_history(&events))).is_err(),
            "the scripted refusal refuses"
        );

        events.flush();
        let events = ring.snapshot(None).events;
        assert_eq!(events.len(), 2, "{events:?}");

        assert_eq!(events[0].kind, SignerKind::Sign);
        assert!(
            events[0].detail.contains("demo-signer")
                && events[0].detail.contains("GET api.example.com/v1/thing")
                && events[0].detail.contains("set Authorization"),
            "who formed it, for what request, and which headers it put on: {:?}",
            events[0]
        );
        assert!(
            events[0].detail.contains("us-east-1 s3"),
            "and the plugin's own account of it: {:?}",
            events[0]
        );
        assert!(
            !events[0].detail.contains("SIG abc"),
            "never the value it formed: {:?}",
            events[0]
        );

        assert_eq!(events[1].kind, SignerKind::Refuse);
        assert!(
            events[1].detail.contains("no credentials for that region"),
            "a refusal carries the plugin's reason: {:?}",
            events[1]
        );
    }

    /// A refusal decided before the plugin is asked reaches the feed too: one for a body sbx
    /// established nothing about, and one for a body digested by another algorithm than the
    /// plugin's manifest names. Each is a request that was not sent, and the feed is the one place
    /// on the host where its reason is written.
    #[test]
    fn a_refusal_decided_before_the_plugin_is_asked_reaches_the_feed() {
        use crate::sandbox::signer_control::{SIGNER_RING_CAP, SignerKind, SignerRing};

        let ring = std::sync::Arc::new(SignerRing::new(SIGNER_RING_CAP));
        let events = super::super::events::spawn(super::super::events::Sinks {
            signer_log: Some(std::sync::Arc::clone(&ring)),
            ..Default::default()
        })
        .unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let creds = CredentialSet {
            injections: vec![digesting_injection(&seen)],
            needles: Vec::new(),
        };
        let headers = Vec::new();
        let md5 = crate::sandbox::signer::BodyFacts::Held {
            bytes: 3,
            algorithm: "md5",
            digest: "x".to_string(),
        };
        let shapes = [(None, "established nothing"), (Some(&md5), "md5")];
        for (body, _) in shapes {
            let req = RequestFacts {
                body,
                ..facts(&headers)
            };
            assert!(
                pairs_for(&creds, &[0], &req, Some(no_history(&events))).is_err(),
                "the request is refused"
            );
        }
        events.flush();
        let recorded = ring.snapshot(None).events;
        let missing: Vec<&str> = shapes
            .iter()
            .map(|(_, why)| *why)
            .filter(|why| {
                !recorded.iter().any(|event| {
                    event.kind == SignerKind::Refuse
                        && event
                            .detail
                            .starts_with("demo-signer: GET api.example.com/v1/thing — ")
                        && event.detail.contains(why)
                })
            })
            .collect();
        assert!(
            missing.is_empty(),
            "not on the feed: {missing:?} in {recorded:#?}"
        );
    }

    /// A signature is made for each request, so a destination that refuses one is not answered by a
    /// resolution of the key, and what is shown of the injection names its signer and not its key.
    #[test]
    fn a_signed_injection_is_not_refreshed_and_shows_no_key() {
        let rule = crate::allowlist::classify("api.example.com").unwrap();
        assert!(HeaderInjection::fixed(rule, "x-api-key", "a-value").refreshable());
        let signed = signed_injection(Ok(Vec::new()), None);
        assert!(!signed.refreshable());
        let shown = format!("{signed:?}");
        assert!(!shown.contains("the-key"), "{shown}");
        for kept in ["<redacted>", "demo-signer", "X-Demo-Date"] {
            assert!(shown.contains(kept), "{kept}: {shown}");
        }
    }

    /// Whether a re-resolution brought a new credential, on the arm where the header value cannot
    /// tell: a signed injection's differs per request, so what is compared is the key.
    #[test]
    fn a_signer_with_the_same_key_is_the_same_credential() {
        let same = || signed_injection(Ok(vec![("Authorization", "SIG whatever")]), None);
        assert!(
            same().same_value(&same()),
            "two runs with one key are the same credential, whatever they would sign"
        );
        let mut other = signed_injection(Ok(vec![("Authorization", "SIG whatever")]), None);
        if let Form::Signed(signed) = &mut other.form {
            signed.key = "a-rotated-key".to_string();
        }
        assert!(
            !same().same_value(&other),
            "a rotated key is a new credential"
        );
    }

    /// A signed injection served by `process`, whose credential is `key`.
    fn signed_by(
        process: &Arc<crate::sandbox::signer::SignerProcess>,
        key: &str,
    ) -> HeaderInjection {
        HeaderInjection {
            by_other: crate::config::ByOther::Bare,
            by: Vec::new(),
            rule: crate::allowlist::classify("signed.test").unwrap(),
            form: Form::Signed(Signed {
                name: "demo-sig".to_string(),
                sets: vec!["Authorization".to_string()],
                sees: Vec::new(),
                key: key.to_string(),
                marker: None,
                signer: Signer::Running(Arc::clone(process)),
                body_digest: None,
            }),
        }
    }

    /// A running signer with no plugin behind it, and the plugin's end of its conversation.
    fn stand_in() -> (
        Arc<crate::sandbox::signer::SignerProcess>,
        std::os::unix::net::UnixStream,
    ) {
        let (process, plugin) = crate::sandbox::signer::SignerProcess::stand_in(&["Authorization"]);
        (Arc::new(process), plugin)
    }

    /// A re-resolved set naming more signers than one message of the link hands over is installed
    /// in neither copy: the set in force stays, as it does for a set that does not encode, rather
    /// than be replaced in the supervisor's copy while the proxy, answered with nothing, keeps the
    /// one it has. The same set within the bound is installed, so the bound is what refused it.
    #[test]
    fn a_re_resolved_set_too_many_signers_to_cross_is_installed_in_neither_copy() {
        // A launch's refresh is held to the link's own bound; the knob below only lowers it.
        let launched =
            CredentialRefresh::answering(Arc::new(default_creds(Vec::new(), Vec::new())), |_| {
                Ok((vec![injection("Bearer new")], Vec::new()))
            });
        assert_eq!(launched.handed_max, super::super::link::wire::MAX_HANDED);
        let (process, _plugin) = stand_in();
        for (max, crosses) in [(0, false), (1, true)] {
            let creds = Arc::new(default_creds(
                vec![injection("Bearer old"), signed_by(&process, "the-key")],
                Vec::new(),
            ));
            let signer = Arc::clone(&process);
            let refresh = CredentialRefresh::answering(creds.clone(), move |_| {
                Ok((
                    vec![injection("Bearer new"), signed_by(&signer, "the-key")],
                    Vec::new(),
                ))
            })
            .with_handed_max(max)
            .with_gap(std::time::Duration::ZERO);
            assert_eq!(refresh.on_refusal(&[0]), crosses, "a bound of {max}");
            assert_eq!(
                refresh.start(&[0]).is_some(),
                crosses,
                "a credential whose new value cannot cross is given up"
            );
            let kept = if crosses { "Bearer new" } else { "Bearer old" };
            assert_eq!(
                creds.snapshot().injections[0].value(),
                kept,
                "a bound of {max}"
            );
        }
    }

    /// A re-resolution that rotates one credential and keeps a signer keeps the signer's running
    /// plugin in the supervisor's copy. The copy the proxy is handed holds conversations, not
    /// plugins: kept in its place, it would leave nothing keeping the plugin alive while the proxy
    /// goes on asking it.
    #[test]
    fn a_re_resolution_that_keeps_a_signer_keeps_its_running_plugin() {
        let (process, _plugin) = stand_in();
        let creds = Arc::new(default_creds(
            vec![injection("Bearer old"), signed_by(&process, "the-key")],
            Vec::new(),
        ));
        let refresh = CredentialRefresh::answering(
            creds.clone(),
            // The fixed credential rotated; the signer's came back unchanged, and is kept.
            |standing| {
                Ok((
                    vec![injection("Bearer new"), standing[1].clone()],
                    Vec::new(),
                ))
            },
        );
        assert!(refresh.on_refusal(&[0]), "the fixed credential changed");
        match &creds.snapshot().injections[1].form {
            Form::Signed(Signed {
                signer: Signer::Running(kept),
                ..
            }) => assert!(
                Arc::ptr_eq(kept, &process),
                "the very plugin, still running"
            ),
            _ => panic!("the supervisor's copy lost its running plugin"),
        }
    }

    /// A plugin a re-resolution replaced is not killed the moment it is replaced: the proxy may be
    /// asking it through the set it held until then. It goes once its time is up.
    #[test]
    fn a_replaced_signer_is_kept_for_a_while_then_let_go() {
        const KEPT: std::time::Duration = std::time::Duration::from_millis(400);
        let (old, old_plugin) = stand_in();
        let creds = Arc::new(default_creds(
            vec![injection("Bearer same"), signed_by(&old, "key-one")],
            Vec::new(),
        ));
        drop(old);
        let (new, _new_plugin) = stand_in();
        let refresh = CredentialRefresh::answering(creds.clone(), move |_| {
            Ok((
                vec![injection("Bearer same"), signed_by(&new, "key-two")],
                Vec::new(),
            ))
        })
        .with_retire_after(KEPT);
        let replaced = std::time::Instant::now();
        assert!(
            refresh.on_refusal(&[0]),
            "the signer's key changed, whatever was refused"
        );

        let mut byte = [0u8; 1];
        old_plugin
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        assert_eq!(
            std::io::Read::read(&mut &old_plugin, &mut byte).unwrap(),
            0,
            "the replaced plugin goes once its time is up"
        );
        let after = replaced.elapsed();
        assert!(after >= KEPT, "it went before its time, after {after:?}");
    }

    /// A re-resolved set the proxy was not handed is installed in neither copy: the supervisor's
    /// keeps the set in force, and with it the plugin that set's signer runs, which a replacement
    /// would have retired. The plugin the re-resolution started goes with the set it was started
    /// for.
    #[test]
    fn a_set_the_proxy_was_not_handed_is_dropped_with_its_plugin_and_the_copy_kept() {
        let (old, old_plugin) = stand_in();
        let creds = Arc::new(default_creds(
            vec![injection("Bearer same"), signed_by(&old, "key-one")],
            Vec::new(),
        ));
        drop(old);
        let started_plugin: Arc<std::sync::Mutex<Option<std::os::unix::net::UnixStream>>> =
            Arc::default();
        let slot = Arc::clone(&started_plugin);
        let refresh = CredentialRefresh::answering(creds.clone(), move |_| {
            let (new, new_plugin) = stand_in();
            *slot.lock().unwrap() = Some(new_plugin);
            Ok((
                vec![injection("Bearer same"), signed_by(&new, "key-two")],
                Vec::new(),
            ))
        })
        .with_retire_after(std::time::Duration::ZERO);
        let started = refresh.start(&[0]).expect("a first refusal re-resolves");
        assert!(refresh.finish(started, |_, _| false), "a set was offered");

        match &creds.snapshot().injections[1].form {
            Form::Signed(Signed { key, .. }) => assert_eq!(key, "key-one"),
            _ => panic!("the supervisor's copy lost its signed injection"),
        }
        let mut byte = [0u8; 1];
        old_plugin
            .set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        match std::io::Read::read(&mut &old_plugin, &mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            other => panic!("the plugin of the set in force was let go: {other:?}"),
        }
        let new_plugin = started_plugin
            .lock()
            .unwrap()
            .take()
            .expect("the re-resolution started a plugin");
        new_plugin
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            std::io::Read::read(&mut &new_plugin, &mut byte).unwrap(),
            0,
            "the plugin the lost set was started for goes with it"
        );
    }

    /// A panic that poisoned the live set's lock leaves the set in force: it is still handed to
    /// every exchange, still learns a credential the cage sends, and a re-resolution still replaces
    /// it. Before, the first two answered with an empty set — no credential applied, the tripwire
    /// and the masking blind — and the third returned without installing anything.
    #[test]
    fn a_poisoned_live_set_is_still_read_learned_into_and_replaced() {
        let creds = Arc::new(default_creds(
            vec![injection("Bearer declared-value-v1")],
            vec![SecretNeedle::named(
                "declared",
                b"declared-value-v1".to_vec(),
            )],
        ));
        let poisoner = Arc::clone(&creds);
        let panicked = std::thread::spawn(move || {
            let _held = poisoner.current.write();
            panic!("a writer gives up mid-flight");
        })
        .join();
        assert!(
            panicked.is_err(),
            "the fixture must actually poison the lock"
        );
        assert!(
            creds.current.read().is_err(),
            "…and the standard take must see it poisoned"
        );

        let set = creds.snapshot();
        assert_eq!(set.injections.len(), 1, "the injection is still applied");
        assert_eq!(set.needles.len(), 1, "the needle is still scanned for");

        assert!(
            creds.observe(
                "authorization",
                "Bearer learned-0123456789abcdef",
                "api.example.com"
            ),
            "a credential the cage sends is still learned"
        );
        assert_eq!(creds.snapshot().needles.len(), 2);

        let before = creds.generation();
        creds.replace(CredentialSet {
            injections: vec![injection("Bearer declared-value-v2")],
            needles: vec![SecretNeedle::named(
                "declared",
                b"declared-value-v2".to_vec(),
            )],
        });
        assert_eq!(
            creds.generation(),
            before + 1,
            "the replacement was installed"
        );
        assert!(
            creds
                .snapshot()
                .needles
                .iter()
                .any(|n| n.as_bytes() == b"declared-value-v2"),
            "the new value is the one in force"
        );
    }

    /// In `Authorization`, any one-word scheme before a one-word credential comes off the needle,
    /// whatever the scheme is called. A scheme with parameters, a value with no scheme, and a scheme
    /// word in a header that holds the value itself are kept whole.
    #[test]
    fn any_one_word_authorization_scheme_comes_off_the_needle() {
        for (value, bare) in [
            ("SSWS 00Abc-0123456789abcdef", "00Abc-0123456789abcdef"),
            ("ApiKey key-0123456789abcdef", "key-0123456789abcdef"),
            ("Splunk  tok-0123456789abcdef ", "tok-0123456789abcdef"),
        ] {
            assert_eq!(credential_in("Authorization", value), bare, "{value}");
        }
        for whole in [
            "Digest username=\"a\", response=\"0123456789abcdef\"",
            "AWS4-HMAC-SHA256 Credential=AKID/20261008/x, Signature=0123456789abcdef",
            "opaque-0123456789abcdef",
        ] {
            assert_eq!(credential_in("authorization", whole), whole.trim());
        }
        assert_eq!(
            credential_in("x-api-key", "SSWS 00Abc-0123456789abcdef"),
            "SSWS 00Abc-0123456789abcdef",
            "outside `Authorization` the first word is part of the value"
        );
    }

    /// A signer whose manifest asks for its body digest by one algorithm is refused when the body
    /// was digested by another, rather than handed a digest it did not ask for.
    #[test]
    fn a_signer_handed_a_digest_by_another_algorithm_is_refused() {
        let (process, _plugin) = stand_in();
        let mut injection = signed_by(&process, "the-key");
        let Form::Signed(signed) = &mut injection.form else {
            unreachable!("signed_by builds a signed injection");
        };
        signed.body_digest = Some(crate::plugins::signer::BodyDigest::Sha256);
        let creds = CredentialSet {
            injections: vec![injection],
            needles: Vec::new(),
        };
        let body = crate::sandbox::signer::BodyFacts::Held {
            bytes: 3,
            algorithm: "md5",
            digest: "x".to_string(),
        };
        let headers: Vec<(String, String)> = Vec::new();
        let Err(refusal) = pairs_for(
            &creds,
            &[0],
            &RequestFacts {
                method: "POST",
                host: "signed.test",
                port: 443,
                target: "/",
                headers: &headers,
                body: Some(&body),
            },
            None,
        ) else {
            panic!("a digest by another algorithm must be refused");
        };
        assert!(
            refusal.why.contains("md5") && refusal.why.contains("sha256"),
            "the refusal names both algorithms: {}",
            refusal.why
        );
    }

    /// The warning a re-resolution that gave up leaves is redacted against the needles in force:
    /// a resolver plugin's error can quote the value it was handed.
    #[test]
    fn the_warning_of_a_credential_that_could_not_be_renewed_quotes_no_value() {
        let needles = vec![SecretNeedle::named(
            "declared",
            b"declared-value-v1".to_vec(),
        )];
        let why = std::io::Error::other("the plugin said: declared-value-v1 is expired");
        let line = failed(&injection("Bearer declared-value-v1"), &why, &needles);
        assert!(!line.contains("declared-value-v1"), "{line}");
        for told in ["api.example.com`", "`authorization`", "expired"] {
            assert!(line.contains(told), "{told}: {line}");
        }
        let line = unchanged(&injection("Bearer declared-value-v1"));
        assert!(!line.contains("declared-value-v1"), "{line}");
        assert!(line.contains("api.example.com`"), "{line}");
    }

    /// The reason a re-resolution gave up is written on the warning's own line: a source's path
    /// or a plugin's words that carry a line feed cannot start a line that reads as sbx's.
    #[test]
    fn the_warning_of_a_credential_that_could_not_be_renewed_keeps_to_its_line() {
        let why = std::io::Error::other("tried: file /nonexistent\nsbx: note: forged");
        let line = failed(&injection("Bearer old"), &why, &[]);
        assert!(!line.contains('\n'), "{line:?}");
        assert!(
            line.contains("/nonexistent\\x0asbx: note: forged"),
            "{line:?}"
        );
    }
}

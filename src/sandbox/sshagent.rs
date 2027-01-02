//! The filtering ssh-agent broker (`[ssh_agent] allow`).
//!
//! A cage that must `git push` over ssh needs a *signature* from a key it must never hold. The
//! host's own agent already produces exactly that — but binding the host agent's socket into the
//! cage hands over **every** key the agent holds, for as long as it holds them, plus the ability
//! to add keys, remove one, or wipe the whole set. So sbx never binds that socket. It stands up an
//! agent socket of its own in front of it and speaks the agent protocol on both sides:
//!
//! - the cage gets a socket at [`CAGE_UDS`] and an `SSH_AUTH_SOCK` pointing at it — one socket
//!   file, never the directory that holds it (`$XDG_RUNTIME_DIR` also carries the session bus, the
//!   pulse socket and the gpg agent);
//! - every message the cage sends is classified against an **allowlist of message types**: list
//!   identities, sign, and the one extension that *narrows* what a signature authorises. Add,
//!   remove, remove-all, lock, unlock, smartcard, every other extension, and any type this code
//!   has never heard of are answered [`FAILURE`] and never reach the host agent — so a cage cannot
//!   plant a key in the user's agent, and cannot wipe it either;
//! - the identities answer is rebuilt from the keys `allow` names, and a signature request for any
//!   other key is refused **without contacting the host agent** — a key the config does not name is
//!   neither visible nor usable.
//!
//! Admission is re-derived from the host agent on every request rather than cached, so a key added
//! to or removed from the agent mid-session is reflected immediately, and a signature can never be
//! granted against a stale view.
//!
//! **What this does not contain.** Any code in the cage can authenticate as an allowed key to *any*
//! host that trusts it, for as long as the cage runs. The broker bounds *which key* and *which
//! operation*, never *which destination*: a signature request carries the session it belongs to,
//! not the host it will be spent on. The one message that does name a host —
//! [`SESSION_BIND`] — is sent by the client at its own discretion, so it cannot be the basis of a
//! fence here. It is forwarded rather than refused precisely because the *host* agent can fence on
//! it: a key the user loaded with `ssh-add -h <destination>` keeps that constraint, since the agent
//! needs these messages to check it. Destination scoping therefore exists today, enforced by
//! OpenSSH's agent, and sbx's job is to let it through intact.
//!
//! Both directions hold through this broker: toward the permitted host the constrained key is
//! offered and signs; toward any other, the agent withholds it from the *bound* identities answer
//! entirely, so it is never even offered. An **unbound** listing still shows it — which is what
//! [`admission`] reads, so a constrained key is admitted at launch like any other and the
//! constraint bites at use rather than at admission.

use super::binds::ExtraBind;
use super::sshagent_control::{AgentKind, AgentRing};
use super::written::HostSocket;
use crate::store::Layout;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Where the broker's socket appears in the cage. Under the `/tmp` tmpfs (a writable mountpoint — a
/// bind onto the read-only root would fail). The cage cannot unlink it (a bind-mount target is
/// busy) and cannot reach the host agent's own socket, which is in no mount it holds.
pub(crate) const CAGE_UDS: &str = "/tmp/sbx-ssh-agent.sock";

/// The variable that points a client at [`CAGE_UDS`]. Named rather than spelled inline because a
/// second thing now depends on it: a broker plugin's manifest may not claim this name, which would
/// put its own socket where the agent's belongs.
pub(crate) const AUTH_SOCK_ENV: &str = "SSH_AUTH_SOCK";

/// The generic refusal. Every message the allowlist does not name is answered with this and goes no
/// further; a client reads it as "the agent will not do that", which is exactly true.
const FAILURE: u8 = 5;

/// Ask for the agent's identities.
const REQUEST_IDENTITIES: u8 = 11;

/// The reply to [`REQUEST_IDENTITIES`]: a count, then a `(blob, comment)` pair per key.
const IDENTITIES_ANSWER: u8 = 12;

/// Ask the agent to sign a blob with one of its keys. Its payload begins with the key blob, which is
/// what admission is decided on.
const SIGN_REQUEST: u8 = 13;

/// The reply to [`SIGN_REQUEST`] that carries a signature. The only reply recorded as one.
const SIGN_RESPONSE: u8 = 14;

/// A named, open-ended extension request. Allowed for exactly one name ([`SESSION_BIND`]).
const EXTENSION: u8 = 27;

/// The extension a client uses to tell the agent which host this connection reached, letting the
/// agent enforce the destination constraints a key was loaded with (`ssh-add -h`). Forwarded
/// verbatim: it can only ever *narrow* what the host agent will sign.
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// The largest message either side may send, matching OpenSSH's own agent limit. A longer frame is
/// refused by dropping the connection rather than allocating for it.
const MAX_MESSAGE: usize = 256 * 1024;

/// A cap on concurrent cage connections. An ssh client holds its agent connection open for the life
/// of the session, so this is a ceiling on live sessions, not on signatures; beyond it a connection
/// is closed rather than allowed to pin an unbounded number of threads.
const MAX_CONCURRENT_CONNS: usize = 64;

/// How long a cage connection may say nothing before the broker gives up on it.
///
/// A client connects because it has a request to make: `ssh` opens the socket to ask for the
/// identities, and asks straight away. Silence after connecting has no legitimate reason behind it,
/// and it is not free — a connection that never speaks holds a thread and one of the
/// [`MAX_CONCURRENT_CONNS`] slots, so a cage could open the ceiling's worth of silent connections
/// and leave its own `git push` with no broker to reach. The cage is the side sbx does not trust,
/// so it does not get to hold the channel open for nothing.
///
/// The deadline covers the **first** message only, and is lifted once it is in: an ssh client keeps
/// its agent connection open for the life of the session and is idle between signatures, which is
/// the ordinary case rather than a fault. The same shape, and for the same reason, as the plugin
/// broker's own first-frame bound.
const CAGE_FIRST_MESSAGE: std::time::Duration = std::time::Duration::from_secs(30);

/// One identity the host agent holds: the public key blob it is addressed by, and its comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    blob: Vec<u8>,
    comment: String,
}

impl Identity {
    /// The `SHA256:…` fingerprint, spelled exactly as `ssh-add -l` prints it.
    pub(crate) fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }

    /// How this key is named to a human: its comment when it has one, else its fingerprint. What
    /// the launch note, the grant listing and the decision record all print, so one key reads the
    /// same everywhere.
    pub(crate) fn label(&self) -> String {
        if self.comment.is_empty() {
            self.fingerprint()
        } else {
            self.comment.clone()
        }
    }
}

/// The `SHA256:…` fingerprint of a public key blob, spelled exactly as `ssh-add -l`, `known_hosts`
/// and `ssh-keyscan` print it: base64 of the blob's SHA-256, without padding.
fn fingerprint(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(blob);
    let b64 = crate::config::base64_encode(&digest);
    format!("SHA256:{}", b64.trim_end_matches('='))
}

/// The configured allowlist, resolved against whatever the host agent turns out to hold.
///
/// An entry admits a key when it equals either the key's `SHA256:…` fingerprint or its comment
/// exactly. Both spellings are accepted because both are what `ssh-add -l` puts in front of the
/// user: the fingerprint is exact and survives a re-comment, the comment is what a human
/// recognises. There is no wildcard and no prefix match. A fingerprint names one key, and a comment
/// every key that carries it, one added to the agent later included.
#[derive(Debug, Clone, Default)]
pub(crate) struct Filter {
    allow: Vec<String>,
}

impl Filter {
    pub(crate) fn new(allow: &[String]) -> Self {
        Self {
            allow: allow.to_vec(),
        }
    }

    /// Whether this key may be seen and used by the cage.
    ///
    /// An empty entry admits nothing. The config drops one before it gets here, but compared as a
    /// comment it would equal every key that has none, which is a grant of keys no entry names.
    pub(crate) fn admits(&self, id: &Identity) -> bool {
        let fingerprint = id.fingerprint();
        self.allow.iter().any(|entry| {
            !entry.is_empty() && (entry == &fingerprint || entry.as_str() == id.comment)
        })
    }
}

/// Where an askpass helper is looked for when `[ssh_agent] confirm` is on, after `$SSH_ASKPASS`.
/// The first two are the names a distribution puts on `PATH`; the rest are the paths OpenSSH's own
/// packaging uses. A helper is *found*, never installed: if none of these exists the grant is
/// refused rather than silently degraded to no prompt.
const ASKPASS_NAMES: &[&str] = &["ssh-askpass", "ssh-askpass-fullscreen"];
const ASKPASS_PATHS: &[&str] = &[
    "/usr/lib/openssh/gnome-ssh-askpass",
    "/usr/lib/openssh/gnome-ssh-askpass3",
    "/usr/libexec/openssh/ssh-askpass",
    "/usr/lib/ssh/ssh-askpass",
    "/usr/lib/ssh/x11-ssh-askpass",
];

/// What `[ssh_agent] confirm` comes to on this host, decided before anything is stood up.
///
/// A separate value, and one that is *given* the helper rather than finding it, because the arm
/// that matters most cannot otherwise be reached by a test: [`ASKPASS_PATHS`] is a fixed list no
/// environment shadows, so a host that has a helper installed — every host these tests run on — can
/// never exercise the refusal. Deciding here also means the search happens once, so a launch cannot
/// get two answers from it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// `confirm` was not asked for. The broker runs, and signs without prompting.
    NotAsked,
    /// Asked, and this helper answers for it.
    Prompt(PathBuf),
    /// Asked, and the host has none. The grant is refused **whole** rather than quietly served
    /// without prompts: running the broker anyway would hand the cage a key *and* drop the one
    /// condition it was granted under, which is the failure mode this variant exists to keep
    /// distinct from [`NotAsked`](Self::NotAsked).
    NoHelper,
}

impl Confirmation {
    /// The helper a broker is wired with, which is `None` for both refusing arms — a grant that
    /// asked for prompts and found no helper must never be started with prompting off.
    pub(crate) fn helper(self) -> Option<PathBuf> {
        match self {
            Confirmation::Prompt(path) => Some(path),
            Confirmation::NotAsked | Confirmation::NoHelper => None,
        }
    }
}

/// Resolve `[ssh_agent] confirm` against the helper this host offers, if any.
pub(crate) fn confirmation(asked: bool, askpass: Option<PathBuf>) -> Confirmation {
    match (asked, askpass) {
        // A helper the config never asked to use is not consulted: `confirm` is what turns
        // prompting on, and a host that happens to have one does not turn it on by itself.
        (false, _) => Confirmation::NotAsked,
        (true, Some(helper)) => Confirmation::Prompt(helper),
        (true, None) => Confirmation::NoHelper,
    }
}

/// The host-side per-signature confirmation (`[ssh_agent] confirm`).
///
/// Every signature the cage asks for becomes a prompt **on the host desktop**, and is forwarded to
/// the agent only if it is approved. The cage has no way to see the prompt, answer it, or suppress
/// it: the helper is a host process started by sbx, in sbx's own session, and the only thing that
/// crosses from the cage is the *request* being described.
///
/// Where the helper comes from is the security of this feature. It is resolved from **sbx's own
/// environment** and from fixed host paths — never from the cage's resolved `[env]`, which a project
/// can write: an `SSH_ASKPASS` a config could set would be a program of the config's choosing, run
/// on the host, whose exit status is "yes". The child inherits sbx's environment (it needs
/// `DISPLAY`/`WAYLAND_DISPLAY` to draw at all) and nothing of the cage's.
pub(crate) struct Confirmer {
    askpass: PathBuf,
    /// One prompt at a time. Serialising is both the sane desktop behaviour and a natural bound on
    /// how fast a cage can raise dialogs: without it a burst of requests would open one window per
    /// connection.
    gate: std::sync::Mutex<()>,
}

impl Confirmer {
    pub(crate) fn new(askpass: PathBuf) -> Self {
        Self {
            askpass,
            gate: std::sync::Mutex::new(()),
        }
    }

    /// The askpass helper to use, or `None` when the host has none. `$SSH_ASKPASS` from **sbx's**
    /// environment first (the variable OpenSSH itself honours), then the conventional names and
    /// paths. This is the only place the variable is read, and it is read from the process — never
    /// from a resolved `[env]`, which is the cage's and which a project can write.
    pub(crate) fn askpass() -> Option<PathBuf> {
        Self::askpass_from(
            std::env::var_os("SSH_ASKPASS")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
        )
    }

    /// [`askpass`](Self::askpass) with the environment's contribution passed in, so the search order
    /// is testable without mutating the process environment.
    fn askpass_from(from_env: Option<PathBuf>) -> Option<PathBuf> {
        Self::search(
            from_env,
            ASKPASS_NAMES,
            ASKPASS_PATHS,
            &crate::pathfind::CageWritten::now(),
        )
    }

    /// The search itself, with its candidate lists passed in — so "nothing was found", the case that
    /// refuses the whole grant, is testable on a host that does have a helper.
    fn search(
        from_env: Option<PathBuf>,
        names: &[&str],
        paths: &[&str],
        written: &crate::pathfind::CageWritten,
    ) -> Option<PathBuf> {
        // An `$SSH_ASKPASS` naming nothing is not taken on trust: a helper that cannot start would
        // fail every confirmation, and the fall-through to a real one keeps a stale variable from
        // turning the feature off in practice. Setting the variable means being this user, but
        // the file it names may not be theirs to keep: one in a project, which the cage
        // writes, is whatever a session left there, and its exit status approves a signature, so
        // it is refused, said, and the search goes on.
        //
        // Made absolute first: a relative one is read from the working directory, and started from
        // `PATH` when it holds no `/`, so the file weighed would not be the one run.
        let from_env = from_env.and_then(|p| std::path::absolute(p).ok());
        if let Some(path) = from_env.filter(|p| p.is_file()) {
            let Some(project) = written.met_by(&path) else {
                return Some(path);
            };
            crate::diag::warn(&format!(
                "SSH_ASKPASS names `{}`, which lies in {} or is reached through it, where the cage \
                 writes: it is not used to confirm a signature",
                crate::sandbox::sanitize(&path.display().to_string()),
                written.name(&project)
            ));
        }
        // The one arm where the user holds neither the contents nor the mode of what is found, and
        // what is found decides whether a key gets used — so each match is weighed for owner and
        // mode, and an untrusted one is named on stderr and skipped for a later sound one. Nothing
        // usable here falls through to the fixed paths rather than ending the search, and a host
        // whose only helper is untrusted reaches `None`, which refuses the grant whole.
        for name in names {
            if let Some(found) = crate::store::find_trusted_on_path(name) {
                return Some(found);
            }
        }
        // System paths owned by root, where that verdict would be tautological: whether the file is
        // there at all is the whole question left.
        paths.iter().map(PathBuf::from).find(|p| p.is_file())
    }

    /// Put `prompt` in front of the user and report whether they approved. Anything other than a
    /// clean, successful exit is a refusal — a helper that cannot start, is killed, or reports
    /// cancellation all mean the same thing here, and the fail-closed reading is the only safe one.
    ///
    /// The helper ends with this process: a window left on the screen would ask about a session
    /// that is over, and could be answered for the next one's.
    fn allows(&self, prompt: &str) -> bool {
        // A poisoned gate means another prompt's thread panicked; take the lock anyway rather than
        // turning one panic into a broker that can never confirm again.
        let _held = super::locks::locked(&self.gate);
        super::tied::ends_with_this_process(&mut std::process::Command::new(&self.askpass))
            .arg(prompt)
            // What OpenSSH's own agent sets so a helper draws a yes/no dialog rather than a
            // passphrase entry. A helper that does not know the variable shows its text entry and
            // still exits 0 only when the user accepts, so the meaning of the answer is unchanged.
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// A cursor over an agent message body, refusing to read past its end.
struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        let end = self.at.checked_add(4)?;
        let bytes: [u8; 4] = self.buf.get(self.at..end)?.try_into().ok()?;
        self.at = end;
        Some(u32::from_be_bytes(bytes))
    }

    /// A length-prefixed byte string, the protocol's only compound type.
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let end = self.at.checked_add(len)?;
        let s = self.buf.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
}

/// Append a length-prefixed byte string.
fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Parse an identities answer into its keys, or `None` if the message is not one or is malformed.
/// A malformed answer yields `None` rather than a partial list: half a key set is not a safe basis
/// for admitting anything.
fn parse_identities(body: &[u8]) -> Option<Vec<Identity>> {
    let (&kind, rest) = body.split_first()?;
    if kind != IDENTITIES_ANSWER {
        return None;
    }
    let mut r = Reader::new(rest);
    let count = r.u32()? as usize;
    // A count is attacker-independent here (it comes from the user's own agent), but it still sizes
    // an allocation, so bound it by what the remaining bytes could possibly encode: each key costs
    // at least two length prefixes.
    if count > rest.len() / 8 + 1 {
        return None;
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = r.string()?.to_vec();
        let comment = String::from_utf8_lossy(r.string()?).into_owned();
        ids.push(Identity { blob, comment });
    }
    Some(ids)
}

/// Build an identities answer carrying exactly these keys.
fn identities_answer(ids: &[&Identity]) -> Vec<u8> {
    let mut out = vec![IDENTITIES_ANSWER];
    out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
    for id in ids {
        put_string(&mut out, &id.blob);
        put_string(&mut out, id.comment.as_bytes());
    }
    out
}

/// The key blob a signature request names, or `None` if the payload is malformed.
fn sign_request_key(payload: &[u8]) -> Option<&[u8]> {
    Reader::new(payload).string()
}

/// The name an extension request carries, or `None` if the payload is malformed.
fn extension_name(payload: &[u8]) -> Option<&[u8]> {
    Reader::new(payload).string()
}

/// Read one message body (the frame without its length prefix). An oversized, empty or truncated
/// frame is an error, which ends the connection.
fn read_message(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ssh-agent frame out of range",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(body)
}

/// Write one message body, framed.
fn write_message(w: &mut impl Write, body: &[u8]) -> io::Result<()> {
    w.write_all(&(body.len() as u32).to_be_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// Send a message to the host agent and return its reply body.
fn exchange<S: Read + Write>(host: &mut S, body: &[u8]) -> io::Result<Vec<u8>> {
    write_message(host, body)?;
    read_message(host)
}

/// The host agent's current identities. A reply that is not a well-formed identities answer yields
/// an empty set, which admits nothing — the fail-closed direction.
fn host_identities<S: Read + Write>(host: &mut S) -> io::Result<Vec<Identity>> {
    let reply = exchange(host, &[REQUEST_IDENTITIES])?;
    Ok(parse_identities(&reply).unwrap_or_default())
}

/// One cage connection's decision context: what it may use (shared), where its decisions are
/// recorded (shared), and where its signatures are headed (per connection).
struct Conn<'a> {
    filter: &'a Filter,
    ring: &'a AgentRing,
    /// The host-side confirmation, when `[ssh_agent] confirm` is on. `None` grants an admitted
    /// key's signature silently, which is the default.
    confirm: Option<&'a Confirmer>,
    /// The fingerprint of the server host key this connection last bound itself to, if any.
    ///
    /// A signature request names a key and a session, never a destination — the gap the broker
    /// cannot close. But the client sends [`SESSION_BIND`] on this same connection *before* asking
    /// for the signature (that is how the host agent enforces an `ssh-add -h` constraint), and it
    /// carries the server's host key. So the record can name where a signature went, in the same
    /// `SHA256:…` spelling `known_hosts` and `ssh-keyscan` use. Advisory, and labelled as such: it
    /// is what the client claimed, not something the broker verified.
    bound: Option<String>,
}

impl<'a> Conn<'a> {
    fn new(filter: &'a Filter, ring: &'a AgentRing) -> Self {
        Self {
            filter,
            ring,
            confirm: None,
            bound: None,
        }
    }

    fn with_confirm(mut self, confirm: Option<&'a Confirmer>) -> Self {
        self.confirm = confirm;
        self
    }

    /// How a signature's destination is spelled in the record and in the prompt — empty when the
    /// client never bound this connection to one. Worded as a claim: the host key is what the client
    /// sent, and nothing here has checked that a server holds it.
    fn toward(&self) -> String {
        match &self.bound {
            Some(fp) => format!(" toward a server said to hold {fp}"),
            None => String::new(),
        }
    }
}

/// Decide one request and produce the reply body the cage will receive.
///
/// The message type is an **allowlist**, not a denylist: anything not named here — including a type
/// this code has never seen — is refused without reaching the host agent. A denylist would silently
/// admit every future extension of the protocol.
///
/// Every outcome is recorded in the session's ring, which is what makes the channel auditable: a
/// grant is stated once at launch, but only the record can say whether the cage signed once or a
/// thousand times, and whether it reached for a key it was never given.
fn respond<S: Read + Write>(
    request: &[u8],
    host: &mut S,
    conn: &mut Conn<'_>,
) -> io::Result<Vec<u8>> {
    let refused = vec![FAILURE];
    // Defence at the sink, and unreachable from the socket: [`read_message`] refuses a zero-length
    // frame before one gets here, so the only caller that can produce this is a test. It stays
    // because this function takes a slice rather than a frame, and a caller that hands it an empty
    // one must be answered rather than indexed into.
    let Some((&kind, payload)) = request.split_first() else {
        conn.ring.push(AgentKind::Refuse, "an empty request");
        return Ok(refused);
    };
    match kind {
        // An identities request carries no payload; a frame with one is not the message it claims
        // to be. The answer is rebuilt rather than filtered in place, so nothing of a withheld key
        // — not its blob, not its comment — is ever spelled toward the cage.
        REQUEST_IDENTITIES if payload.is_empty() => {
            let ids = host_identities(host)?;
            let admitted: Vec<&Identity> = ids.iter().filter(|id| conn.filter.admits(id)).collect();
            let names: Vec<String> = admitted.iter().map(|id| id.label()).collect();
            conn.ring.push(
                AgentKind::List,
                &format!(
                    "offered {} ({} withheld)",
                    if names.is_empty() {
                        "no key".to_string()
                    } else {
                        names.join(", ")
                    },
                    ids.len() - admitted.len()
                ),
            );
            Ok(identities_answer(&admitted))
        }
        // The key blob is the whole of admission: the request names it, and only a key the host
        // agent currently holds *and* the config names may be signed with. Re-derived per request,
        // so a key removed from the agent stops working at once.
        SIGN_REQUEST => {
            let Some(blob) = sign_request_key(payload) else {
                conn.ring
                    .push(AgentKind::Refuse, "a malformed signature request");
                return Ok(refused);
            };
            let ids = host_identities(host)?;
            let Some(id) = ids
                .iter()
                .find(|id| id.blob == blob && conn.filter.admits(id))
            else {
                conn.ring.push(
                    AgentKind::Refuse,
                    &format!(
                        "a signature with a key the grant does not name{}",
                        conn.toward()
                    ),
                );
                return Ok(refused);
            };
            let label = id.label();
            let toward = conn.toward();
            // The prompt is raised *before* the request is forwarded, so a refusal means the host
            // agent was never asked — the same shape as an unlisted key, and for the same reason:
            // what is not approved must leave no trace of having been attempted.
            if let Some(confirmer) = conn.confirm
                && !confirmer.allows(&confirm_prompt(&label, &toward))
            {
                conn.ring.push(
                    AgentKind::Refuse,
                    &format!("you declined to let the cage sign with {label}{toward}"),
                );
                return Ok(refused);
            }
            let reply = exchange(host, request)?;
            // The host agent has the last word — a key loaded with `ssh-add -c` or `-h` can still
            // refuse here, and the record must say what happened rather than what was asked.
            match reply.first() {
                Some(&SIGN_RESPONSE) => {
                    conn.ring.push(AgentKind::Sign, &format!("{label}{toward}"));
                    Ok(reply)
                }
                Some(&FAILURE) => {
                    conn.ring.push(
                        AgentKind::Refuse,
                        &format!("your agent declined to sign with {label}{toward}"),
                    );
                    Ok(reply)
                }
                // Neither a signature nor a refusal. Recorded as a signature it would claim one the
                // record cannot vouch for, and relayed it would hand the cage bytes no client can
                // use; the cage is answered the refusal a client knows how to read.
                other => {
                    conn.ring.push(
                        AgentKind::Refuse,
                        &format!(
                            "your agent returned no signature for {label}{toward} (it answered \
                             with {})",
                            other.map_or("an empty message".to_string(), |k| format!(
                                "a message of type {k}"
                            ))
                        ),
                    );
                    Ok(refused)
                }
            }
        }
        // The single allowed extension. It can only narrow what the host agent will sign, so
        // forwarding it costs nothing and preserves the destination constraints a key was loaded
        // with. Every other extension name is refused; a client reads that as "unsupported", which
        // is how an agent without extensions answers too. Not an event of its own — it decides
        // nothing about a credential — but its host key is remembered, so the *signature* it
        // precedes can be recorded with a destination.
        EXTENSION if extension_name(payload) == Some(SESSION_BIND) => {
            conn.bound = session_bind_host_key(payload);
            exchange(host, request)
        }
        _ => {
            conn.ring
                .push(AgentKind::Refuse, &refused_message_name(kind, payload));
            Ok(refused)
        }
    }
}

/// How a refused message type is named in the record. A closed set of literals for the types
/// OpenSSH defines, so nothing the cage controls reaches the record — an unknown type is reported by
/// its number, and an extension by the fact that it is one, never by the name it sent.
fn refused_message_name(kind: u8, payload: &[u8]) -> String {
    // The SSH-1 numbers (7, 8, 9) are named too, and named *as* the SSH-1 form, because a current
    // `ssh-add -D` sends both spellings of the same command. Left unnamed, one wipe attempt would
    // read as a refusal in words plus a mysterious bare type number; named identically, it would
    // read as two attempts. Marked, it reads as what it is: one command, twice on the wire.
    //
    // The *constrained* twins are filed with their plain forms, being the same commands: 24 and 25
    // are key-adds (`SSH_AGENTC_ADD_RSA_ID_CONSTRAINED` and `SSH2_AGENTC_ADD_ID_CONSTRAINED`, what
    // `ssh-add -c` or `-t` sends), and 26 is a smartcard add
    // (`SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED`, what `ssh-add -s <provider> -c` sends). Getting
    // that wrong is not a policy failure — the allowlist refuses every one of them either way — but
    // a record failure, and this record exists so that an operator reading it afterwards sees what
    // was actually attempted. An attempted key implant filed as an attempted key removal reads as
    // housekeeping noise, which is the opposite of what it is.
    let what = match kind {
        7 | 17 | 24 | 25 => "to add a key to your agent",
        8 | 18 => "to remove a key from your agent",
        19 => "to remove every key from your agent",
        9 => "to remove every key from your agent (the SSH-1 spelling of the same command)",
        22 => "to lock your agent",
        23 => "to unlock your agent",
        20 | 21 | 26 => "to add or drop a smartcard in your agent",
        EXTENSION => {
            let named = extension_name(payload).is_some();
            return format!(
                "an extension the broker does not forward{}",
                if named { "" } else { " (unnamed)" }
            );
        }
        other => return format!("a request of type {other}, which the broker does not know"),
    };
    format!("an attempt {what}")
}

/// The words a confirmation prompt puts in front of the user. Short, and specific about the two
/// things that decide the answer: which key, and — when the client bound one — which server. The
/// key's comment comes from the user's own agent and is free-form, so it goes through
/// [`super::lens::sanitize_detail`], as it does on its way to the record: a prompt is the one place
/// a forged newline could rewrite what is being asked, and a character that reorders the line
/// could turn around the name of the key it asks about.
fn confirm_prompt(label: &str, toward: &str) -> String {
    format!(
        "sbx: the sandbox is asking to sign with {}{}.\n\nAllow it?",
        super::lens::sanitize_detail(label),
        super::lens::sanitize_detail(toward)
    )
}

/// The `SHA256:…` fingerprint of the server host key a [`SESSION_BIND`] payload carries, or `None`
/// if it is not shaped like one. The payload is the extension name followed by the host key blob.
fn session_bind_host_key(payload: &[u8]) -> Option<String> {
    let mut r = Reader::new(payload);
    r.string()?; // the extension name, already matched by the caller
    let blob = r.string()?;
    if blob.is_empty() {
        return None;
    }
    Some(fingerprint(blob))
}

/// Connect to the user's own agent, waiting at most `budget` for it to take the connection: one
/// that stopped accepting never does, and would hold the cage's client and its slot for good.
///
/// The budget is the connection's alone. What follows on the stream waits as long as it takes, both
/// ways, since an agent may put a request to its user (`ssh-add -c`) before it answers.
fn reach_host(agent: &HostSocket, budget: std::time::Duration) -> io::Result<UnixStream> {
    let host = agent.connect(budget).map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "it did not take the connection within {} s",
                budget.as_secs()
            ),
        ),
        _ => e,
    })?;
    host.set_write_timeout(None)?;
    Ok(host)
}

/// Serve one cage connection: the first request under `first_message`, then a fresh connection to
/// the host agent, which has as long to take it, and request/response until the client hangs up.
/// Errors end the connection and nothing else — one client's malformed frame must not take down the
/// broker.
///
/// The deadline is a parameter rather than [`CAGE_FIRST_MESSAGE`] read directly so a test can prove
/// a silent connection is given up on without waiting out the real budget.
fn serve_conn(
    mut cage: UnixStream,
    agent: &HostSocket,
    filter: &Filter,
    ring: &AgentRing,
    confirm: Option<&Confirmer>,
    first_message: std::time::Duration,
) -> io::Result<()> {
    // The first message is read under a deadline, and before anything is stood up for this
    // connection — so a cage that connects and says nothing holds neither a connection to the
    // user's own agent nor a slot for longer than the deadline.
    //
    // Both halves are needed and neither replaces the other, on the pairing `serve_exchanges` in
    // [`super::broker`] states in full: the socket timeout so a connection that sends nothing at all
    // does not block in `read` for good, and the wall-clock budget so one that trickles does not
    // extend the wait a frame's length at a time. The timeout alone was not a deadline — a message
    // arrives across several reads (a four-byte length, then a body of the client's own chosen
    // size), each starting a fresh timeout, so a cage sending one byte just inside it held a thread
    // and one of `MAX_CONCURRENT_CONNS` slots for as long as it cared to keep dribbling.
    let deadline = std::time::Instant::now() + first_message;
    cage.set_read_timeout(Some(first_message))?;
    let first = {
        let mut bounded = super::deadline::Deadlined::new(&mut cage, deadline);
        read_message(&mut bounded)
    };
    let mut request = match first {
        Ok(r) => r,
        Err(e) => {
            // A client that connects and closes without asking anything is ordinary (a probe for
            // the socket's existence does exactly that) and is passed over in silence. Running out
            // the deadline is not: it is the one shape that costs the session something, so it is
            // recorded — and the two ways of running it out are recorded apart, since a connection
            // that said nothing and one that said just enough to stay alive are different faults to
            // go looking for. The socket timeout is asked first: a silent client trips both.
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                ring.push(
                    AgentKind::Refuse,
                    "a connection that asked for nothing within the broker's deadline",
                );
            } else if std::time::Instant::now() >= deadline {
                ring.push(
                    AgentKind::Refuse,
                    "a connection that did not finish its first request within the broker's \
                     deadline",
                );
            }
            return Ok(());
        }
    };
    // Lifted for the rest of the connection: an ssh client holds its agent connection open for the
    // whole session and is idle between signatures. The budget goes with it — it bounded the first
    // message, and a session idle between signatures is the ordinary case rather than a fault.
    cage.set_read_timeout(None)?;
    // A failure on the host side is recorded and answered, not only returned: the caller drops the
    // error, and the cage would read a bare hang-up from a channel that stopped working with
    // nothing in `sbx ssh-agent logs` to say why. The cage gets the refusal a client understands,
    // and the connection ends, since an agent that failed once has no stream left to resume.
    let host_failed = |cage: &mut UnixStream, e: io::Error| {
        ring.push(
            AgentKind::Refuse,
            &format!("a request your own agent could not be asked ({e})"),
        );
        let _ = write_message(cage, &[FAILURE]);
    };
    let mut host = match reach_host(agent, first_message) {
        Ok(host) => host,
        Err(e) => {
            host_failed(&mut cage, e);
            return Ok(());
        }
    };
    let mut conn = Conn::new(filter, ring).with_confirm(confirm);
    loop {
        let reply = match respond(&request, &mut host, &mut conn) {
            Ok(reply) => reply,
            Err(e) => {
                host_failed(&mut cage, e);
                return Ok(());
            }
        };
        write_message(&mut cage, &reply)?;
        request = match read_message(&mut cage) {
            Ok(r) => r,
            // EOF or a malformed frame: the client is done with us.
            Err(_) => return Ok(()),
        };
    }
}

/// Accept cage connections until the listener closes, serving each on its own thread. Beyond `most`
/// of them a connection is dropped rather than allowed to pin another thread. `most` is
/// [`MAX_CONCURRENT_CONNS`] outside a test.
pub(crate) fn serve(
    listener: UnixListener,
    agent: HostSocket,
    filter: Filter,
    ring: Arc<AgentRing>,
    confirm: Option<Arc<Confirmer>>,
    most: usize,
) {
    let cap = super::conncap::ConnCap::new(most);
    // What a refusal at the ceiling is recorded as, and when ([`super::conncap::Refusals`]).
    const CEILING: &str = "broker's concurrency ceiling";
    let mut refusals = super::conncap::Refusals::new();
    let mut faults = super::conncap::Faults::of("ssh-agent broker");
    for conn in listener.incoming() {
        let Some(conn) = faults.past(conn) else {
            continue;
        };
        let Some(slot) = cap.take() else {
            // A connection refused for want of a thread is a fact about the session, not about the
            // request: without this line the client simply sees the socket close. Counted rather
            // than written once per refusal, since a refusal costs the caller nothing.
            if let Some(n) = refusals.refused(std::time::Instant::now()) {
                ring.push(
                    AgentKind::Refuse,
                    &super::conncap::Refusals::line(n, CEILING),
                );
            }
            continue;
        };
        if let Some(n) = refusals.served() {
            ring.push(
                AgentKind::Refuse,
                &super::conncap::Refusals::line(n, CEILING),
            );
        }
        let agent = agent.clone();
        let filter = filter.clone();
        let ring = ring.clone();
        let confirm = confirm.clone();
        super::conncap::spawn_conn("ssh-agent broker", move || {
            // Held for the connection's life and given back by its `Drop`, so neither a handler
            // that panics nor a thread the host refuses takes the slot with it.
            let _slot = slot;
            let _ = serve_conn(
                conn,
                &agent,
                &filter,
                &ring,
                confirm.as_deref(),
                CAGE_FIRST_MESSAGE,
            );
        });
    }
}

/// The host socket the user's own agent listens on, from sbx's environment — never from the cage's
/// resolved `[env]`, which a project can write. An unset or empty variable means no agent. A
/// relative one is read from the directory sbx runs in.
pub(crate) fn host_socket() -> Option<PathBuf> {
    // An empty path is an error here, where it would be the directory itself to a `join`.
    std::path::absolute(std::env::var_os("SSH_AUTH_SOCK")?).ok()
}

/// A running broker's host-side resources. The accept loop is detached and dies with sbx (right
/// after the cage); this guard owns the socket file and unlinks it when the launch ends.
pub(crate) struct SshAgent {
    host_uds: PathBuf,
    /// The control socket `sbx ssh-agent log` reads the session's decisions from. Never bound into
    /// the cage: the agent must not read — or amend — the record of what it asked for.
    control_uds: PathBuf,
}

impl Drop for SshAgent {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.host_uds);
        let _ = std::fs::remove_file(&self.control_uds);
    }
}

/// What the launcher must add to the cage for the broker to be reachable.
pub(crate) struct Wiring {
    pub(crate) binds: Vec<ExtraBind>,
    pub(crate) env: Vec<(String, String)>,
}

/// Which of the host agent's keys the configured allowlist admits, and which it withholds. Reported
/// at launch so the grant is visible at the moment it is made.
pub(crate) struct Admission {
    pub(crate) admitted: Vec<String>,
    pub(crate) withheld: usize,
}

/// How long a launch waits for the host agent to list its keys.
///
/// The launch does nothing else meanwhile and says nothing of it, so an agent that takes a
/// connection and never answers, as one forwarded over a link that died does, would leave it
/// looking hung. Long enough for an agent that asks its user to unlock it first: a listing asks for
/// no other confirmation, unlike a signature, which nothing bounds.
const LISTING_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Resolve the allowlist against the host agent's current identities.
pub(crate) fn admission(agent: &HostSocket, filter: &Filter) -> io::Result<Admission> {
    admission_within(agent, filter, LISTING_DEADLINE)
}

/// [`admission`], with the time the agent is given.
fn admission_within(
    agent: &HostSocket,
    filter: &Filter,
    budget: std::time::Duration,
) -> io::Result<Admission> {
    let deadline = std::time::Instant::now() + budget;
    let mut host = agent.connect(budget)?;
    host.set_read_timeout(Some(budget))?;
    host.set_write_timeout(Some(budget))?;
    admit(
        &mut super::deadline::Deadlined::new(&mut host, deadline),
        filter,
    )
    .map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(
            io::ErrorKind::TimedOut,
            format!("it did not list its keys within {} s", budget.as_secs()),
        ),
        _ => e,
    })
}

/// [`admission`] over an agent already reached. A key's label is printed on the launch terminal,
/// so it goes through [`super::lens::sanitize_detail`] as it does on its way to the record, and
/// reads the same in both.
fn admit<S: Read + Write>(host: &mut S, filter: &Filter) -> io::Result<Admission> {
    let ids = host_identities(host)?;
    let mut admitted = Vec::new();
    let mut withheld = 0usize;
    for id in &ids {
        if filter.admits(id) {
            admitted.push(super::lens::sanitize_detail(&id.label()));
        } else {
            withheld += 1;
        }
    }
    Ok(Admission { admitted, withheld })
}

/// The warning [`start`] gives when the socket `sbx ssh-agent log` reads the broker's decisions
/// through cannot be stood up: the broker runs, and nothing reads what it decided. The socket lies
/// under sbx's data directory, which the environment places, so it is written the way
/// [`crate::diag::visible_path`] writes it: a line break in that directory must not start a line
/// that reads as sbx's own.
fn unreadable_log_warning(control_uds: &Path, e: &io::Error) -> String {
    format!(
        "the ssh-agent broker is running, but its decisions cannot be read \
         (`{}`: {e}) — `sbx ssh-agent log` will report no broker for this session",
        crate::diag::visible_path(control_uds)
    )
}

/// Stand up the broker: bind its socket under the data directory, serve it, and return what the
/// cage needs to reach it.
///
/// `confirm_with` is the askpass helper to prompt through when `[ssh_agent] confirm` is on; the
/// caller resolves it before standing anything up, so a host without one refuses the grant instead
/// of running a broker whose promised confirmation would never appear.
pub(crate) fn start(
    layout: &Layout,
    allow: &[String],
    agent: &HostSocket,
    confirm_with: Option<PathBuf>,
    notifier: Arc<super::notify_sink::Notifier>,
    record: Option<&super::lens::RecordWiring>,
) -> io::Result<(SshAgent, Wiring)> {
    // The data directory is owner-only, and this socket is the reason it must be: anything that can
    // connect to it can ask the user's agent for a signature.
    crate::store::ensure(layout)?;
    let dir = super::sshagent_control::agent_control_dir(layout.data_dir());
    super::lens::ensure_control_dir(&dir)?;

    // Keyed by the launcher pid, like the egress and forward sockets, so a crashed predecessor's
    // residue is identifiable — and cleared here, since a stale file would block the bind.
    let host_uds = super::sshagent_control::agent_socket(layout.data_dir(), std::process::id());
    let _ = std::fs::remove_file(&host_uds);
    let listener = UnixListener::bind(&host_uds)?;

    // The session's decision record, and the socket a host-side `sbx ssh-agent log` reads it
    // through. Bound before the broker serves, so the first signature can never beat the reader to
    // it. In the same `0700` directory as the agent socket and, like the egress control socket,
    // **never** bound into the cage. A failure to stand it up is not a reason to refuse the grant:
    // the broker is the fence, the log is the witness — so it degrades to a broker with no reader
    // rather than to no broker at all.
    let ring = Arc::new(
        AgentRing::new(super::sshagent_control::AGENT_RING_CAP)
            .with_notifier(notifier)
            .with_record(super::lens::open_record(record, &dir)),
    );
    let control_uds =
        super::sshagent_control::agent_control_socket(layout.data_dir(), std::process::id());
    let served = ring.clone();
    let guard = SshAgent {
        host_uds: host_uds.clone(),
        control_uds,
    };
    if let Err(e) = super::lens::bind_and_serve(&guard.control_uds, move |control| {
        super::sshagent_control::serve(control, served)
    }) {
        crate::diag::warn(&unreadable_log_warning(&guard.control_uds, &e));
    }

    let filter = Filter::new(allow);
    let agent = agent.clone();
    let serving = ring;
    let confirm = confirm_with.map(|askpass| Arc::new(Confirmer::new(askpass)));
    super::conncap::spawn_server("the ssh-agent broker", move || {
        serve(
            listener,
            agent,
            filter,
            serving,
            confirm,
            MAX_CONCURRENT_CONNS,
        )
    })?;

    Ok((
        guard,
        Wiring {
            // Read-only: the cage runs same-uid, and a read-only bind is enough to `connect()` — the
            // same property the Wayland socket relies on. Only the socket file crosses, never its
            // directory, which holds every other launch's broker socket.
            binds: vec![ExtraBind {
                src: host_uds,
                dest: PathBuf::from(CAGE_UDS),
                writable: false,
            }],
            // `SSH_AUTH_SOCK` is set by sbx and is no reserved name, for the reason the Wayland
            // keys are none: an `[env]` overriding it can only point an in-cage client at
            // a socket that is not this one — self-DoS, never a redirect of the bind, whose source
            // path is sbx's. The host agent's own socket is in no mount the cage holds.
            env: vec![(AUTH_SOCK_ENV.to_string(), CAGE_UDS.to_string())],
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pathfind::CageWritten;
    use crate::sandbox::sshagent_control::AgentEvent;
    use crate::sandbox::written::WrittenTrees;

    /// The broker left without a thread fails its start with an error naming it, and both its own
    /// socket and the control socket beside it, already serving, are gone.
    #[test]
    fn a_broker_without_its_thread_fails_the_start_and_leaves_no_socket() {
        let data = crate::testutil::TmpDir::new();
        // The control socket's server is the first one a start puts up.
        crate::sandbox::conncap::refuse_server(1);
        let started = start(
            &Layout::under(data.path()),
            &[],
            &at(Path::new("/nonexistent/agent.sock")),
            None,
            Arc::new(crate::sandbox::notify_sink::Notifier::disabled()),
            None,
        );
        let error = started
            .map(|_| ())
            .expect_err("the thread is refused")
            .to_string();
        assert!(
            error.starts_with("no thread to serve the ssh-agent broker: "),
            "{error}"
        );
        let left = crate::sandbox::conncap::sockets_under(data.path());
        assert!(left.is_empty(), "{left:?}");
    }

    /// A stand-in for the host agent: replies are queued, requests are recorded. Lets every
    /// decision be tested without an agent, a socket or a key.
    struct FakeAgent {
        /// Replies handed out in order, one per request received.
        replies: Vec<Vec<u8>>,
        /// Every request body the broker forwarded — the record a test asserts *absence* against.
        seen: Vec<Vec<u8>>,
        /// Request bytes not yet forming a whole frame.
        pending: Vec<u8>,
        /// Framed replies waiting to be read back.
        outbox: Vec<u8>,
        read_at: usize,
    }

    impl FakeAgent {
        fn new(replies: Vec<Vec<u8>>) -> Self {
            Self {
                replies,
                seen: Vec::new(),
                pending: Vec::new(),
                outbox: Vec::new(),
                read_at: 0,
            }
        }
    }

    impl Write for FakeAgent {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.pending.extend_from_slice(buf);
            // A whole frame has arrived: record it and queue the next scripted reply.
            while self.pending.len() >= 4 {
                let len = u32::from_be_bytes(self.pending[..4].try_into().unwrap()) as usize;
                if self.pending.len() < 4 + len {
                    break;
                }
                self.seen.push(self.pending[4..4 + len].to_vec());
                self.pending.drain(..4 + len);
                if !self.replies.is_empty() {
                    let reply = self.replies.remove(0);
                    self.outbox
                        .extend_from_slice(&(reply.len() as u32).to_be_bytes());
                    self.outbox.extend_from_slice(&reply);
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for FakeAgent {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let available = &self.outbox[self.read_at.min(self.outbox.len())..];
            let n = available.len().min(buf.len());
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "drained"));
            }
            buf[..n].copy_from_slice(&available[..n]);
            self.read_at += n;
            Ok(n)
        }
    }

    fn id(blob: &[u8], comment: &str) -> Identity {
        Identity {
            blob: blob.to_vec(),
            comment: comment.to_string(),
        }
    }

    /// The scripted identities answer a fake agent replies with.
    fn answer(ids: &[Identity]) -> Vec<u8> {
        let refs: Vec<&Identity> = ids.iter().collect();
        identities_answer(&refs)
    }

    fn sign_request(blob: &[u8]) -> Vec<u8> {
        let mut req = vec![SIGN_REQUEST];
        put_string(&mut req, blob);
        put_string(&mut req, b"data-to-sign");
        req.extend_from_slice(&0u32.to_be_bytes());
        req
    }

    #[test]
    fn a_fingerprint_is_spelled_the_way_ssh_add_prints_it() {
        // The empty blob's SHA-256 is a fixed, published value; base64 of it without padding is
        // what `ssh-add -l` would show for a key whose blob was empty.
        let fp = id(b"", "").fingerprint();
        assert_eq!(fp, "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
        assert!(!fp.ends_with('='), "a fingerprint carries no padding");
    }

    #[test]
    fn an_entry_admits_by_fingerprint_or_by_comment_and_nothing_else() {
        let key = id(b"blob-one", "work-key");
        let other = id(b"blob-two", "personal-key");

        assert!(Filter::new(&[key.fingerprint()]).admits(&key));
        assert!(Filter::new(&["work-key".into()]).admits(&key));
        assert!(!Filter::new(&["work-key".into()]).admits(&other));

        // A comment names every key that carries it, where a fingerprint names one.
        let twin = id(b"blob-three", "work-key");
        assert!(Filter::new(&["work-key".into()]).admits(&twin));
        assert!(!Filter::new(&[key.fingerprint()]).admits(&twin));

        // No wildcard, no prefix, no substring: an entry is the whole of one spelling.
        assert!(!Filter::new(&["*".into()]).admits(&key));
        assert!(!Filter::new(&["work".into()]).admits(&key));
        assert!(!Filter::new(&["work-key-2".into()]).admits(&key));
        let truncated = key.fingerprint()[..20].to_string();
        assert!(!Filter::new(&[truncated]).admits(&key));
    }

    #[test]
    fn the_identities_answer_carries_only_the_admitted_keys() {
        let admitted = id(b"blob-one", "work-key");
        let withheld = id(b"blob-two", "personal-key");
        let mut host = FakeAgent::new(vec![answer(&[admitted.clone(), withheld.clone()])]);
        let filter = Filter::new(&["work-key".into()]);

        let reply = respond(
            &[REQUEST_IDENTITIES],
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();

        assert_eq!(parse_identities(&reply).unwrap(), vec![admitted]);
        // Not merely absent from the parsed list: no byte of the withheld key is in the reply at
        // all, so neither its blob nor its comment is spelled toward the cage.
        assert!(!reply.windows(8).any(|w| w == b"blob-two"));
        assert!(!reply.windows(12).any(|w| w == b"personal-key"));
    }

    #[test]
    fn a_signature_is_granted_for_an_admitted_key_and_refused_for_every_other() {
        let admitted = id(b"blob-one", "work-key");
        let withheld = id(b"blob-two", "personal-key");
        let filter = Filter::new(&["work-key".into()]);
        let signature = vec![14u8, 1, 2, 3];

        // The admitted key: the request reaches the host agent and its signature comes back.
        let mut host = FakeAgent::new(vec![
            answer(&[admitted.clone(), withheld.clone()]),
            signature.clone(),
        ]);
        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(reply, signature);

        // The withheld key: refused, and — the load-bearing half — the host agent never saw the
        // request, so it was never given the chance to sign it.
        let mut host = FakeAgent::new(vec![answer(&[admitted, withheld])]);
        let reply = respond(
            &sign_request(b"blob-two"),
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(reply, vec![FAILURE]);
        assert!(
            host.seen.iter().all(|m| m.first() != Some(&SIGN_REQUEST)),
            "a refused signature must not be forwarded"
        );

        // A key the config names but the agent no longer holds: still refused. Admission is the
        // intersection, re-derived per request.
        let mut host = FakeAgent::new(vec![answer(&[])]);
        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(reply, vec![FAILURE]);
    }

    #[test]
    fn every_message_type_outside_the_allowlist_is_refused_and_never_forwarded() {
        let filter = Filter::new(&["work-key".into()]);
        // Add, add-constrained (both spellings), remove, remove-all, lock, unlock, both smartcard
        // verbs and the constrained smartcard add — and a type this code has never heard of, which
        // is the point of an allowlist.
        for kind in [17u8, 24, 25, 18, 19, 22, 23, 20, 21, 26, 200, 0] {
            let mut host = FakeAgent::new(vec![vec![6u8]]);
            let reply = respond(
                &[kind, 0, 0, 0, 0],
                &mut host,
                &mut Conn::new(&filter, &AgentRing::new(16)),
            )
            .unwrap();
            assert_eq!(reply, vec![FAILURE], "message type {kind} was not refused");
            assert!(
                host.seen.is_empty(),
                "message type {kind} reached the agent"
            );
        }

        // An empty frame decides nothing and is refused like the rest.
        let mut host = FakeAgent::new(vec![vec![6u8]]);
        assert_eq!(
            respond(&[], &mut host, &mut Conn::new(&filter, &AgentRing::new(16))).unwrap(),
            vec![FAILURE]
        );
        assert!(host.seen.is_empty());
    }

    #[test]
    fn only_the_session_binding_extension_is_forwarded() {
        let filter = Filter::new(&["work-key".into()]);

        let mut bind = vec![EXTENSION];
        put_string(&mut bind, SESSION_BIND);
        put_string(&mut bind, b"host-key");
        let mut host = FakeAgent::new(vec![vec![6u8]]);
        assert_eq!(
            respond(
                &bind,
                &mut host,
                &mut Conn::new(&filter, &AgentRing::new(16))
            )
            .unwrap(),
            vec![6u8]
        );
        assert_eq!(host.seen, vec![bind]);

        // Any other extension name is refused without reaching the agent, however plausible.
        for name in [
            &b"restrict-destination-v00@openssh.com"[..],
            &b"query"[..],
            &b""[..],
        ] {
            let mut other = vec![EXTENSION];
            put_string(&mut other, name);
            let mut host = FakeAgent::new(vec![vec![6u8]]);
            assert_eq!(
                respond(
                    &other,
                    &mut host,
                    &mut Conn::new(&filter, &AgentRing::new(16))
                )
                .unwrap(),
                vec![FAILURE]
            );
            assert!(host.seen.is_empty());
        }
    }

    #[test]
    fn an_identities_request_with_a_payload_is_not_an_identities_request() {
        // The frame claims a type whose payload is empty; anything trailing means it is not the
        // message it says it is, so it falls through to the refusal rather than being trusted.
        let filter = Filter::new(&["work-key".into()]);
        let mut host = FakeAgent::new(vec![answer(&[id(b"blob-one", "work-key")])]);
        let reply = respond(
            &[REQUEST_IDENTITIES, 0xff],
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(reply, vec![FAILURE]);
        assert!(host.seen.is_empty());
    }

    /// A signature request that names no key whole is refused before the host's agent is asked
    /// anything, and recorded as what it is.
    #[test]
    fn a_malformed_signature_request_is_refused_without_asking_the_host() {
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let mut host = FakeAgent::new(vec![answer(&[id(b"blob-one", "work-key")])]);
        let reply = respond(
            &[SIGN_REQUEST, 0xff],
            &mut host,
            &mut Conn::new(&filter, &ring),
        )
        .unwrap();
        assert_eq!(reply, vec![FAILURE]);
        assert!(host.seen.is_empty());
        let events = ring.snapshot(None).events;
        let told: Vec<_> = events.iter().map(|e| (e.kind, e.detail.as_str())).collect();
        assert_eq!(told, [(AgentKind::Refuse, "a malformed signature request")]);
    }

    #[test]
    fn a_malformed_answer_admits_nothing() {
        // Truncated key set, count larger than the bytes can hold, wrong type: each yields no
        // identities at all rather than a partial list.
        let mut truncated = vec![IDENTITIES_ANSWER];
        truncated.extend_from_slice(&2u32.to_be_bytes());
        put_string(&mut truncated, b"blob-one");
        assert!(parse_identities(&truncated).is_none());

        let mut absurd = vec![IDENTITIES_ANSWER];
        absurd.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_identities(&absurd).is_none());

        assert!(parse_identities(&[FAILURE]).is_none());
        assert!(parse_identities(&[]).is_none());

        // And a signature request decided against such an answer is refused.
        let filter = Filter::new(&["work-key".into()]);
        let mut host = FakeAgent::new(vec![vec![FAILURE]]);
        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(reply, vec![FAILURE]);
    }

    #[test]
    fn a_frame_beyond_the_protocol_limit_is_refused_before_it_is_allocated() {
        let frame = |announced: usize, sent: usize| {
            let mut frame = (announced as u32).to_be_bytes().to_vec();
            frame.resize(4 + sent, REQUEST_IDENTITIES);
            read_message(&mut &frame[..])
        };
        // Refused for the length announced. The rest never comes, which a reader that had made room
        // for it would report as a frame cut short.
        for announced in [MAX_MESSAGE + 1, 0] {
            let refused = frame(announced, 1).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{announced}");
        }
        // The shortest and the longest a frame may be are read whole.
        for len in [1, MAX_MESSAGE] {
            assert_eq!(frame(len, len).unwrap(), vec![REQUEST_IDENTITIES; len]);
        }
    }

    /// A throwaway `ssh-agent`, killed when the test ends whatever the outcome.
    struct ThrowawayAgent {
        _running: crate::testutil::Spawned,
        sock: PathBuf,
    }

    /// The agent at `path`, where no cage writes.
    fn at(path: &Path) -> HostSocket {
        HostSocket {
            path: path.to_path_buf(),
            trees: WrittenTrees::none(),
        }
    }

    /// `ssh-add`/`ssh-keygen`, run against a given agent socket. Never through the process
    /// environment: two tests sharing it would clear each other's agent mid-run.
    fn ssh(bin: &str, sock: &Path, args: &[&str], cwd: &Path) -> std::process::Output {
        std::process::Command::new(bin)
            .args(args)
            .current_dir(cwd)
            .env("SSH_AUTH_SOCK", sock)
            .output()
            .expect("ssh tool runs")
    }

    /// Start an agent holding two generated keys, and return it with the working directory.
    fn agent_with_two_keys(dir: &Path) -> Option<ThrowawayAgent> {
        for bin in ["ssh-agent", "ssh-add", "ssh-keygen"] {
            if crate::pathfind::find_on_path(bin).is_none() {
                skip_incapable!("skipping ssh-agent broker smoke: no {bin} on PATH");
                return None;
            }
        }
        for (file, comment) in [("alpha", "alpha-key"), ("beta", "beta-key")] {
            let out = std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", file])
                .current_dir(dir)
                .output()
                .expect("ssh-keygen runs");
            assert!(out.status.success(), "generating {file}: {out:?}");
        }

        let sock = dir.join("agent.sock");
        // In the foreground: an agent that detaches is no child of this process, which could then
        // neither wait for it nor be sure its pid still names it.
        let running = std::process::Command::new("ssh-agent")
            .args(["-D", "-a"])
            .arg(&sock)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("ssh-agent runs");
        let mut running = crate::testutil::Spawned(running);
        let limit = std::time::Duration::from_secs(30);
        let serving = crate::testutil::accepts_within(&sock, limit, || {
            matches!(running.try_wait(), Ok(None))
        });
        assert!(serving, "the agent never listened");
        let agent = ThrowawayAgent {
            _running: running,
            sock,
        };

        let out = ssh("ssh-add", &agent.sock, &["alpha", "beta"], dir);
        assert!(out.status.success(), "loading the keys: {out:?}");
        // Only the agent may sign from here on: without the private key files, a signature that
        // succeeds proves the broker carried the request through to the agent.
        for file in ["alpha", "beta"] {
            std::fs::remove_file(dir.join(file)).expect("the private key is removable");
        }
        Some(agent)
    }

    #[test]
    fn a_cage_connection_that_says_nothing_is_given_up_on_and_recorded() {
        // A connection costs the session a thread and one of `MAX_CONCURRENT_CONNS` slots,
        // committed before the cage has said a word. Silent connections could therefore fill the
        // ceiling and leave the cage's own `ssh` with no broker to reach. The deadline is what
        // bounds that, and the record is what makes it visible rather than a channel that
        // mysteriously stops working.
        let (cage, _held) = UnixStream::pair().expect("a socket pair");
        let ring = AgentRing::new(64);

        // The host agent path is deliberately absent: reaching it would be the bug. A silent
        // connection must be given up on before anything is stood up for it.
        let started = std::time::Instant::now();
        serve_conn(
            cage,
            &at(Path::new("/nonexistent/sbx-test-agent.sock")),
            &Filter::default(),
            &ring,
            None,
            std::time::Duration::from_millis(200),
        )
        .expect("a silent connection ends cleanly rather than erroring");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the deadline, not the client, decides when a silent connection ends"
        );

        let events = ring.snapshot(None).events;
        assert_eq!(events.len(), 1, "one decision recorded: {events:?}");
        assert_eq!(events[0].kind, AgentKind::Refuse);
        assert!(
            events[0].detail.contains("asked for nothing"),
            "the record says what happened: {:?}",
            events[0].detail
        );
    }

    #[test]
    fn a_cage_connection_that_trickles_is_given_up_on_at_the_deadline() {
        // The other half of the same bound, and the one a socket timeout alone does not give: a
        // message arrives across several reads, so a client sending one byte just inside the
        // timeout would reset it forever and hold a thread and one of `MAX_CONCURRENT_CONNS` slots
        // for as long as it liked. The budget is wall-clock, so the dribble buys nothing.
        let (cage, mut held) = UnixStream::pair().expect("a socket pair");
        let ring = AgentRing::new(64);
        let first_message = std::time::Duration::from_millis(200);
        let trickle = std::thread::spawn(move || {
            // A well-formed 256-byte frame, sent one byte at a time: well inside the per-read
            // timeout each time, and well past the whole budget in total. The length has to be a
            // real one, or the frame is refused for its size before any deadline is reached.
            // Sent whole it takes a quarter of a minute; the broker letting go ends it sooner.
            let frame = [0u8, 0, 1, 0];
            for byte in frame.iter().chain(&[0xAAu8; 256]) {
                if held.write_all(&[*byte]).is_err() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
        });

        let started = std::time::Instant::now();
        serve_conn(
            cage,
            // Reaching the host agent would be the bug: the first message never completed, so
            // nothing may be stood up for this connection.
            &at(Path::new("/nonexistent/sbx-test-agent.sock")),
            &Filter::default(),
            &ring,
            None,
            first_message,
        )
        .expect("a trickling connection ends cleanly rather than erroring");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the budget ends it at the deadline, not the client at its leisure: {:?}",
            started.elapsed()
        );
        let events = ring.snapshot(None).events;
        assert_eq!(events.len(), 1, "one decision recorded: {events:?}");
        assert_eq!(events[0].kind, AgentKind::Refuse);
        assert!(
            events[0]
                .detail
                .contains("did not finish its first request"),
            "the record separates a dribble from a connection that said nothing: {:?}",
            events[0].detail
        );
        let _ = trickle.join();
    }

    #[test]
    fn a_cage_connection_that_closes_without_asking_is_passed_over_in_silence() {
        // The other half: connecting and closing is what a probe for the socket's existence does,
        // and it costs the session nothing. Recording it would fill `sbx ssh-agent logs` with
        // refusals that are not refusals of anything.
        let (cage, held) = UnixStream::pair().expect("a socket pair");
        drop(held);
        let ring = AgentRing::new(64);
        serve_conn(
            cage,
            &at(Path::new("/nonexistent/sbx-test-agent.sock")),
            &Filter::default(),
            &ring,
            None,
            std::time::Duration::from_secs(30),
        )
        .expect("a closed connection ends cleanly");
        assert!(
            ring.snapshot(None).events.is_empty(),
            "a probe is not a decision: {:?}",
            ring.snapshot(None).events
        );
    }

    /// Past its ceiling the broker closes a connection instead of giving it a thread, and says so
    /// in the session's record; the place of one that ended serves the next.
    #[test]
    fn the_broker_closes_a_connection_past_its_ceiling() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join("broker.sock");
        let listener = UnixListener::bind(&path).expect("the broker socket binds");
        let ring = Arc::new(AgentRing::new(64));
        let served = ring.clone();
        // No agent stands behind it, so what is asked is answered by a failure of the broker's own.
        let agent = at(&tmp.join("no-agent.sock"));
        // Never joined: the accept loop has no end of its own, and goes with the process.
        std::thread::spawn(move || serve(listener, agent, Filter::default(), served, None, 1));
        let within = std::time::Duration::from_secs(30);
        let asks = || {
            let mut cage = UnixStream::connect(&path).expect("the broker is there");
            cage.set_read_timeout(Some(within)).unwrap();
            // A connection closed before its request was read refuses the write or resets the read.
            write_message(&mut cage, &[REQUEST_IDENTITIES])
                .and_then(|()| read_message(&mut cage))
                .map_err(|e| {
                    assert_ne!(
                        e.kind(),
                        io::ErrorKind::WouldBlock,
                        "neither served nor closed"
                    );
                })
        };
        let silent = UnixStream::connect(&path).expect("the first is accepted");
        asks().expect_err("the second is past the ceiling");
        let events = ring.snapshot(None).events;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, AgentKind::Refuse);
        assert!(
            events[0]
                .detail
                .contains("the broker's concurrency ceiling"),
            "{events:?}"
        );
        drop(silent);
        let deadline = std::time::Instant::now() + within;
        while asks().is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "its place is not given back"
            );
        }
    }

    #[test]
    fn a_real_agent_behind_the_broker_exposes_one_key_and_refuses_the_rest() {
        let tmp = crate::testutil::TmpDir::new();
        let dir = tmp.path();
        let Some(agent) = agent_with_two_keys(dir) else {
            return;
        };

        // The broker in front of it, granting `alpha-key` by comment and nothing else.
        let broker_sock = tmp.join("broker.sock");
        let listener = UnixListener::bind(&broker_sock).expect("the broker socket binds");
        let host_sock = at(&agent.sock);
        let ring = Arc::new(AgentRing::new(64));
        let served = ring.clone();
        // Never joined: the accept loop has no end of its own, and goes with the process here as it
        // does in a launch. It waits on a socket nobody can reach once this test's directory is
        // gone.
        std::thread::spawn(move || {
            serve(
                listener,
                host_sock,
                Filter::new(&["alpha-key".to_string()]),
                served,
                None,
                MAX_CONCURRENT_CONNS,
            )
        });

        // What the cage sees: one key. The withheld key is absent from the listing entirely — a
        // plain pass-through would show both, which is what makes this assertion discriminating.
        let listed = ssh("ssh-add", &broker_sock, &["-l"], dir);
        assert!(
            listed.status.success(),
            "listing through the broker: {listed:?}"
        );
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        assert!(
            listed.contains("alpha-key"),
            "the granted key is listed: {listed}"
        );
        assert!(
            !listed.contains("beta-key"),
            "the withheld key must not appear: {listed}"
        );

        std::fs::write(dir.join("message"), b"sign me").expect("the message is writable");

        // The granted key signs for real: the agent holds the only copy of it, so a signature file
        // could not exist unless the request reached it.
        let signed = ssh(
            "ssh-keygen",
            &broker_sock,
            &["-Y", "sign", "-f", "alpha.pub", "-n", "test", "message"],
            dir,
        );
        assert!(
            signed.status.success(),
            "signing with the granted key: {signed:?}"
        );
        assert!(
            dir.join("message.sig").exists(),
            "a real signature came back"
        );
        std::fs::remove_file(dir.join("message.sig")).expect("the signature is removable");

        // The withheld key does not sign, though the agent holds it and would have.
        let refused = ssh(
            "ssh-keygen",
            &broker_sock,
            &["-Y", "sign", "-f", "beta.pub", "-n", "test", "message"],
            dir,
        );
        assert!(
            !refused.status.success(),
            "the withheld key must not sign: {refused:?}"
        );
        assert!(!dir.join("message.sig").exists());

        // And the cage cannot wipe the user's agent — the reason a raw socket bind is not an
        // option. The removal is refused, and the agent still holds both keys afterwards.
        let wipe = ssh("ssh-add", &broker_sock, &["-D"], dir);
        assert!(
            !wipe.status.success(),
            "remove-all must be refused: {wipe:?}"
        );
        let still = ssh("ssh-add", &agent.sock, &["-l"], dir);
        let still = String::from_utf8_lossy(&still.stdout).into_owned();
        assert!(
            still.contains("alpha-key") && still.contains("beta-key"),
            "the host agent kept every key: {still}"
        );

        // Every one of those decisions is in the session's record, which is the only thing that can
        // answer "what did it sign, and what did it try?" after the fact. Asserted against a real
        // OpenSSH client's traffic, not a synthetic one.
        let events = ring.snapshot(None).events;
        let signed: Vec<&AgentEvent> = events
            .iter()
            .filter(|e| e.kind == AgentKind::Sign)
            .collect();
        assert_eq!(
            signed.len(),
            1,
            "one signature, and it names the key: {events:?}"
        );
        assert!(signed[0].detail.contains("alpha-key"), "{signed:?}");

        assert!(
            !events.iter().any(|e| e.detail.contains("beta-key")),
            "the withheld key is in no record: a client that reads the listing first never even \
             asks for it, and what it never asked for it never got: {events:?}"
        );

        let refusals: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == AgentKind::Refuse)
            .map(|e| e.detail.as_str())
            .collect();
        assert!(
            refusals
                .iter()
                .any(|d| d.contains("remove every key from your agent")),
            "the wipe attempt is recorded, in words: {refusals:?}"
        );
        assert!(
            refusals.iter().all(|d| !d.contains("of type ")),
            "a current client's traffic is named, never left as a bare number: {refusals:?}"
        );
        let listings: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == AgentKind::List)
            .map(|e| e.detail.as_str())
            .collect();
        assert!(
            listings
                .iter()
                .any(|d| d.contains("alpha-key") && d.contains("1 withheld")),
            "a listing records what was offered and how much was not: {listings:?}"
        );
    }

    /// A signature request names a key and a session, never a destination. The client binds the
    /// connection to the server's host key first, though — so the record can say where a signature
    /// went, which is the one thing the broker itself cannot bound.
    #[test]
    fn a_signature_is_recorded_toward_the_server_the_connection_was_bound_to() {
        let key = id(b"blob-one", "work-key");
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let mut conn = Conn::new(&filter, &ring);

        let mut bind = vec![EXTENSION];
        put_string(&mut bind, SESSION_BIND);
        put_string(&mut bind, b"the-server-host-key");
        let mut host = FakeAgent::new(vec![vec![6u8]]);
        respond(&bind, &mut host, &mut conn).unwrap();

        let mut host = FakeAgent::new(vec![answer(&[key]), vec![14u8, 1, 2, 3]]);
        respond(&sign_request(b"blob-one"), &mut host, &mut conn).unwrap();

        let events = ring.snapshot(None).events;
        let sign = events
            .iter()
            .find(|e| e.kind == AgentKind::Sign)
            .expect("the signature is recorded");
        assert!(
            sign.detail
                .starts_with("work-key toward a server said to hold SHA256:"),
            "{sign:?}"
        );
        assert!(
            sign.detail.contains(&fingerprint(b"the-server-host-key")),
            "the server is named by the same fingerprint known_hosts uses: {sign:?}"
        );

        // Without a binding the signature is still recorded — just with nothing to say about where
        // it went, which is the honest answer rather than a guess.
        let ring = AgentRing::new(16);
        let mut conn = Conn::new(&filter, &ring);
        let mut host = FakeAgent::new(vec![
            answer(&[id(b"blob-one", "work-key")]),
            vec![14u8, 1, 2, 3],
        ]);
        respond(&sign_request(b"blob-one"), &mut host, &mut conn).unwrap();
        assert_eq!(ring.snapshot(None).events[0].detail, "work-key");
    }

    /// A key's comment reaches the prompt as one line nothing can turn around: the template's own
    /// line breaks are its only ones, and a long comment is cut where the record cuts it.
    #[test]
    fn a_key_comment_cannot_rewrite_or_reorder_the_prompt_that_names_it() {
        let prompt = confirm_prompt(
            "work\u{202e}yek-yolped\u{1b}[2J\nAllow it? yes",
            " toward a server said to hold SHA256:x",
        );
        assert_eq!(
            prompt,
            "sbx: the sandbox is asking to sign with work yek-yolped [2J Allow it? yes toward a \
             server said to hold SHA256:x.\n\nAllow it?"
        );
        let long = confirm_prompt(&"k".repeat(300), "");
        assert!(
            long.contains(&format!(" {}….\n", "k".repeat(199))),
            "{long:?}"
        );
    }

    /// The launch note names an admitted key in the form the record gives it: a comment that would
    /// drive the terminal or reorder the note is one plain line, and the key is still the one the
    /// allowlist matched on.
    #[test]
    fn an_admitted_key_is_named_at_launch_in_the_form_the_record_gives_it() {
        let hostile = "work\u{202e}yek\u{1b}[2J\nwithheld: none";
        let filter = Filter::new(&[hostile.to_string()]);
        let mut host = FakeAgent::new(vec![answer(&[
            id(b"blob-one", hostile),
            id(b"blob-two", "other-key"),
        ])]);
        let admission = admit(&mut host, &filter).unwrap();
        assert_eq!(admission.admitted, vec!["work yek [2J withheld: none"]);
        assert_eq!(admission.withheld, 1);
    }

    /// A script standing in for an askpass helper: it records that it ran, and exits with the code
    /// the test chose. `arg` lands in the recording, so the prompt's text can be asserted on.
    fn fake_askpass(dir: &Path, name: &str, exit: i32) -> PathBuf {
        let path = dir.join(name);
        let log = dir.join(format!("{name}.seen"));
        crate::testutil::write_script(
            &path,
            &format!(
                "printf '%s' \"$1\" >> {0}\nprintf '|%s|' \"$SSH_ASKPASS_PROMPT\" >> {0}\nexit {exit}",
                crate::testutil::sh_word(&log)
            ),
        );
        // Run once past the `ETXTBSY` a just-written executable meets in a multi-threaded test: the
        // broker reads a helper that does not start as a refusal, which is what it is to do.
        crate::testutil::output_past_etxtbsy(std::process::Command::new(&path).arg("warm"));
        std::fs::remove_file(&log).expect("the helper records each run");
        path
    }

    /// The pid the helper of `dir` left there, while it shows its window: a sleep of a length no
    /// other test asks for.
    fn asking(dir: &Path) -> Option<u32> {
        let pid = std::fs::read_to_string(dir.join("pid")).ok()?;
        let pid = pid.trim().parse().ok()?;
        let runs = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        memchr::memmem::find(&runs, b"300.364").map(|_| pid)
    }

    /// Whether `met` holds within ten seconds.
    fn within_ten_seconds(met: impl Fn() -> bool) -> bool {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !met() {
            if std::time::Instant::now() >= until {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        true
    }

    /// A question about a session that is over is not left on the screen.
    #[test]
    fn a_confirmation_ends_with_the_session_that_asks_for_it() {
        let dir = crate::testutil::TmpDir::new();
        let askpass = dir.path().join("askpass");
        let pid = crate::testutil::sh_word(&dir.path().join("pid"));
        crate::testutil::write_script(
            &askpass,
            &format!("[ \"$1\" = warm ] && exit\necho $$ > {pid}\nexec sleep 300.364"),
        );
        crate::testutil::output_past_etxtbsy(std::process::Command::new(&askpass).arg("warm"));
        let entry = concat!(module_path!(), "::a_session_ends_while_it_asks");
        let ran = crate::testutil::run_within(
            crate::testutil::alone(entry, dir.path()).stdin(std::process::Stdio::null()),
            entry,
        );
        let gone = within_ten_seconds(|| asking(dir.path()).is_none());
        if let Some(left) = asking(dir.path()) {
            // SAFETY: plain integer arguments, for the process this test had started.
            unsafe { libc::kill(left as libc::pid_t, libc::SIGKILL) };
        }
        assert!(ran.ended_well(), "{}{}", ran.stdout, ran.stderr);
        assert!(gone, "the window outlives the session");
    }

    /// The body of [`a_confirmation_ends_with_the_session_that_asks_for_it`]: the session is the
    /// process, which ends while the window is there.
    #[test]
    #[ignore = "run alone by `a_confirmation_ends_with_the_session_that_asks_for_it`"]
    fn a_session_ends_while_it_asks() {
        crate::testutil::when_run_alone(|dir| {
            let dir = Path::new(dir);
            let confirmer = Confirmer::new(dir.join("askpass"));
            std::thread::spawn(move || confirmer.allows("Allow it?"));
            match within_ten_seconds(|| asking(dir).is_some()) {
                true => Ok(()),
                false => Err(std::io::Error::other("the helper never asked")),
            }
        });
    }

    /// The confirmation is a *gate*, not a notification: a declined prompt means the host agent is
    /// never asked, so nothing signs — the same shape as an unlisted key.
    #[test]
    fn a_declined_confirmation_refuses_the_signature_and_never_reaches_the_agent() {
        let tmp = crate::testutil::TmpDir::new();
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let confirmer = Confirmer::new(fake_askpass(tmp.path(), "deny", 1));
        let mut host = FakeAgent::new(vec![
            answer(&[id(b"blob-one", "work-key")]),
            vec![14u8, 1, 2, 3],
        ]);

        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &ring).with_confirm(Some(&confirmer)),
        )
        .unwrap();

        assert_eq!(reply, vec![FAILURE]);
        assert!(
            host.seen.iter().all(|m| m.first() != Some(&SIGN_REQUEST)),
            "a declined signature must never be forwarded"
        );
        let events = ring.snapshot(None).events;
        assert_eq!(events[0].kind, AgentKind::Refuse);
        assert!(events[0].detail.contains("you declined"), "{events:?}");

        // The helper was asked in words that name the key, with the hint OpenSSH's own agent sets
        // so a helper draws a yes/no dialog instead of a passphrase entry.
        let seen = std::fs::read_to_string(tmp.path().join("deny.seen")).expect("it ran");
        assert!(seen.contains("work-key"), "{seen}");
        assert!(seen.contains("|confirm|"), "{seen}");
    }

    /// And an approved one signs, so the gate is a gate and not a wall.
    #[test]
    fn an_approved_confirmation_lets_the_signature_through() {
        let tmp = crate::testutil::TmpDir::new();
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let confirmer = Confirmer::new(fake_askpass(tmp.path(), "allow", 0));
        let signature = vec![14u8, 1, 2, 3];
        let mut host = FakeAgent::new(vec![
            answer(&[id(b"blob-one", "work-key")]),
            signature.clone(),
        ]);

        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &ring).with_confirm(Some(&confirmer)),
        )
        .unwrap();

        assert_eq!(reply, signature);
        assert_eq!(ring.snapshot(None).events[0].kind, AgentKind::Sign);
    }

    /// A key the grant does not name is refused *before* any prompt: a cage must not be able to
    /// raise a dialog on the user's desktop by asking for a key it was never given.
    #[test]
    fn an_unlisted_key_is_refused_without_ever_prompting() {
        let tmp = crate::testutil::TmpDir::new();
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let confirmer = Confirmer::new(fake_askpass(tmp.path(), "never", 0));
        let mut host = FakeAgent::new(vec![answer(&[id(b"blob-two", "personal-key")])]);

        let reply = respond(
            &sign_request(b"blob-two"),
            &mut host,
            &mut Conn::new(&filter, &ring).with_confirm(Some(&confirmer)),
        )
        .unwrap();

        assert_eq!(reply, vec![FAILURE]);
        assert!(
            !tmp.path().join("never.seen").exists(),
            "no prompt may be raised for a key that was never granted"
        );
    }

    /// What a launch does with `confirm`, including the arm no host these tests run on can reach.
    ///
    /// `search` is already driven with empty candidate lists above, but reaching the *decision* it
    /// feeds through the launch would search the real host, which may well have a helper. The
    /// distinction that carries the security is between the two arms that both wire no helper: not
    /// asking means sign without prompting, asking and finding none means **no agent at
    /// all**. Collapsing them would hand the cage a key while dropping the condition it is granted
    /// under, and nothing in the types stops that collapse.
    #[test]
    fn confirm_with_no_helper_on_the_host_refuses_the_grant_rather_than_dropping_the_prompt() {
        let helper = PathBuf::from("/usr/lib/openssh/gnome-ssh-askpass");

        assert_eq!(
            confirmation(true, Some(helper.clone())),
            Confirmation::Prompt(helper.clone()),
            "asked, and a helper answers: every signature prompts"
        );
        assert_eq!(
            confirmation(true, None),
            Confirmation::NoHelper,
            "asked, and the host has none: the grant is refused whole"
        );
        assert_eq!(
            confirmation(false, None),
            Confirmation::NotAsked,
            "not asked: the broker runs and signs without prompting"
        );
        assert_eq!(
            confirmation(false, Some(helper.clone())),
            Confirmation::NotAsked,
            "a helper the config never asked for does not turn prompting on by itself"
        );

        // What each arm wires. Both refusing arms yield no helper, and only one of them is allowed
        // to reach `start` — the launch refuses on `NoHelper` before it gets here.
        assert_eq!(Confirmation::Prompt(helper.clone()).helper(), Some(helper));
        assert_eq!(Confirmation::NotAsked.helper(), None);
        assert_eq!(Confirmation::NoHelper.helper(), None);
    }

    /// The helper sbx runs must never be one the *cage's* configuration chose. `$SSH_ASKPASS` is
    /// read from sbx's own environment — a resolved `[env]` is the cage's, and a project can write
    /// it, so honouring it would let a config supply a program whose exit status means "yes".
    #[test]
    fn the_askpass_helper_comes_from_sbxs_environment_not_the_cages_config() {
        // What the environment supplies is taken when it names a real file…
        let tmp = crate::testutil::TmpDir::new();
        let helper = fake_askpass(tmp.path(), "mine", 0);
        assert_eq!(
            Confirmer::askpass_from(Some(helper.clone())).as_deref(),
            Some(helper.as_path())
        );

        // …and not taken on trust when it does not: a stale variable falls through to the
        // conventional helpers rather than becoming a confirmation that fails to start.
        assert_ne!(
            Confirmer::askpass_from(Some(PathBuf::from("/nonexistent/askpass"))).as_deref(),
            Some(Path::new("/nonexistent/askpass"))
        );

        // A host with no helper at all yields nothing — which is what makes the launch refuse the
        // grant rather than run a broker whose confirmation could never appear.
        assert!(
            Confirmer::search(
                None,
                &[],
                &["/nonexistent/askpass"],
                &CageWritten::default()
            )
            .is_none()
        );
        assert!(
            Confirmer::search(
                Some(PathBuf::from("/nonexistent")),
                &[],
                &[],
                &CageWritten::default()
            )
            .is_none()
        );

        // The load-bearing half: that environment is *sbx's*, never the cage's. The launcher hands
        // a resolved `[env]` to the cage and to nothing else, and the variable is read in exactly
        // one place, the process read inside `askpass`. Pinned against the sources, because a
        // second read added later is precisely the mistake that would not fail any other test. A
        // read by way of a constant shows as one more file that names the variable: the other three
        // that do hold it among the names a config may not set, or drop it from what git is given.
        let (mut naming, mut reading) = (Vec::new(), Vec::new());
        for (name, text) in crate::testutil::shipped_sources("src") {
            let named = |needle: &str| vec![name.clone(); text.matches(needle).count()];
            naming.extend(named("\"SSH_ASKPASS\""));
            reading.extend(named("var_os(\"SSH_ASKPASS\")"));
            reading.extend(named("var(\"SSH_ASKPASS\")"));
        }
        assert_eq!(
            reading,
            ["src/sandbox/sshagent.rs"],
            "the askpass may be resolved from one place only: sbx's own environment"
        );
        assert_eq!(
            naming,
            [
                "src/config/mod.rs",
                "src/config/tasks.rs",
                "src/plugins/stores.rs",
                "src/sandbox/sshagent.rs",
            ]
        );
    }

    /// An `$SSH_ASKPASS` that lies in the project, or is reached through it, is refused, its exit
    /// status approving a signature whatever a session left in the file; one outside it is taken.
    #[test]
    fn an_askpass_in_the_project_is_not_used() {
        let tmp = crate::testutil::TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        let project = root.join("proj");
        std::fs::create_dir_all(project.join(".venv/bin")).unwrap();
        let planted = project.join(".venv/bin/ssh-askpass");
        let outside = root.join("ssh-askpass");
        for helper in [&planted, &outside] {
            std::fs::write(helper, b"#!/bin/sh\nexit 0\n").unwrap();
        }
        // A link in the project leads wherever the cage pointed it, and one outside may go through.
        let leads_out = project.join("askpass");
        std::os::unix::fs::symlink(&outside, &leads_out).unwrap();
        let through = root.join("askpass");
        std::os::unix::fs::symlink(&leads_out, &through).unwrap();
        // The same file, spelled from the working directory.
        let relative = |at: &Path| {
            let cwd = std::env::current_dir().unwrap();
            let up: PathBuf = cwd.components().skip(1).map(|_| "..").collect();
            up.join(at.strip_prefix("/").unwrap())
        };
        for refused in [planted, leads_out, through] {
            for spelled in [relative(&refused), refused] {
                assert_eq!(
                    Confirmer::search(
                        Some(spelled.clone()),
                        &[],
                        &[],
                        &CageWritten::project(&project)
                    ),
                    None,
                    "{} is refused, and there is no other",
                    spelled.display()
                );
            }
        }
        let taken = Confirmer::search(
            Some(relative(&outside)),
            &[],
            &[],
            &CageWritten::project(&project),
        )
        .expect("a helper outside the project is taken");
        assert!(taken.is_absolute(), "{} is what is run", taken.display());
        assert_eq!(taken.canonicalize().unwrap(), outside);
        assert_eq!(
            Confirmer::search(
                Some(outside.clone()),
                &[],
                &[],
                &CageWritten::project(&project)
            ),
            Some(outside)
        );
    }

    /// The host agent has the last word: a key loaded with `ssh-add -c` can refuse at the prompt,
    /// and the record must say what happened rather than what was asked for.
    #[test]
    fn an_agent_that_declines_is_recorded_as_a_refusal_not_a_signature() {
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let mut host = FakeAgent::new(vec![answer(&[id(b"blob-one", "work-key")]), vec![FAILURE]]);

        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &ring),
        )
        .unwrap();

        assert_eq!(reply, vec![FAILURE]);
        let events = ring.snapshot(None).events;
        assert_eq!(events[0].kind, AgentKind::Refuse, "{events:?}");
        assert!(
            events[0].detail.contains("your agent declined"),
            "{events:?}"
        );
    }

    #[test]
    fn a_reply_that_is_neither_a_signature_nor_a_refusal_is_not_recorded_as_a_signature() {
        // The record of a signature is the audit trail of what the cage did with the key; one the
        // agent did not return must not be filed there, nor its bytes handed to the cage.
        let filter = Filter::new(&["work-key".into()]);
        let ring = AgentRing::new(16);
        let mut host = FakeAgent::new(vec![answer(&[id(b"blob-one", "work-key")]), vec![28, 1]]);

        let reply = respond(
            &sign_request(b"blob-one"),
            &mut host,
            &mut Conn::new(&filter, &ring),
        )
        .unwrap();

        assert_eq!(
            reply,
            vec![FAILURE],
            "the cage is answered a refusal it can read"
        );
        let events = ring.snapshot(None).events;
        assert_eq!(events[0].kind, AgentKind::Refuse, "{events:?}");
        assert!(
            events[0]
                .detail
                .contains("returned no signature for work-key")
                && events[0].detail.contains("type 28"),
            "{events:?}"
        );
    }

    #[test]
    fn an_empty_entry_admits_no_key_without_a_comment() {
        // Compared as a comment, an empty entry equals every key that has none.
        let bare = id(b"blob-one", "");
        assert!(!Filter::new(&[String::new()]).admits(&bare));
        // The witness: the same key is admitted by an entry that names it.
        assert!(Filter::new(&[bare.fingerprint()]).admits(&bare));
    }

    /// A launch does not wait for good on an agent that takes its connection and says nothing, which
    /// is what an agent forwarded over a dead link does.
    #[test]
    fn an_agent_that_never_lists_its_keys_is_given_up_on() {
        let dir = crate::testutil::TmpDir::new();
        let silent = dir.join("silent.sock");
        // Never accepted: the kernel completes the connection, and nothing reads it.
        let _listener = UnixListener::bind(&silent).expect("bind the silent agent");
        let (answered, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let budget = std::time::Duration::from_secs(1);
            let got = admission_within(&at(&silent), &Filter::default(), budget);
            let _ = answered.send(got.map(|a| a.withheld).map_err(|e| e.to_string()));
        });
        let got = answer
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the listing is given up on");
        assert_eq!(got, Err("it did not list its keys within 1 s".to_string()));
    }

    /// The time an agent has to take the connection is not the time it has to answer: the stream it
    /// gives is under no deadline, either way.
    #[test]
    fn a_connection_to_the_host_agent_carries_no_deadline() {
        let dir = crate::testutil::TmpDir::new();
        let sock = dir.join("agent.sock");
        let _listener = UnixListener::bind(&sock).expect("bind the agent");
        let budget = std::time::Duration::from_secs(5);
        let host = reach_host(&at(&sock), budget).expect("it is taken");
        assert_eq!(host.write_timeout().expect("read the timeout"), None);
        assert_eq!(host.read_timeout().expect("read the timeout"), None);
    }

    /// `SSH_AUTH_SOCK` names the agent from the directory sbx runs in, and an empty one names none.
    #[test]
    fn a_relative_agent_socket_is_read_from_where_sbx_runs() {
        let _env = crate::testutil::env_lock();
        let here = std::env::current_dir().unwrap();
        for (set, want) in [
            ("run/agent.sock", Some(here.join("run/agent.sock"))),
            ("/run/agent.sock", Some(PathBuf::from("/run/agent.sock"))),
            ("", None),
        ] {
            let _set = crate::testutil::EnvVar::set("SSH_AUTH_SOCK", set);
            assert_eq!(host_socket(), want, "{set:?}");
        }
    }

    /// The host's agent is reached through no link a cage could have put on the way, when the
    /// launch lists its keys and at each connection, and what is said names the link.
    #[test]
    fn the_host_agent_is_reached_through_no_link_a_cage_put_there() {
        let dir = crate::testutil::TmpDir::new();
        let (project, sock) = (dir.join("project"), dir.join("agent.sock"));
        std::fs::create_dir(&project).unwrap();
        let listener = UnixListener::bind(&sock).expect("bind the agent");
        let named = project.join("agent.sock");
        std::os::unix::fs::symlink(&sock, &named).unwrap();
        let written = CageWritten::project(&project);
        let linked = HostSocket {
            path: named.clone(),
            trees: WrittenTrees::new(&[], &dir.join("own"), written),
        };
        let budget = std::time::Duration::from_secs(5);
        let why = "project/agent.sock` is a symlink where a cage writes";
        let listed = admission_within(&linked, &Filter::default(), budget);
        let listed = listed.map(drop).expect_err("the link is in the project");
        assert!(listed.to_string().ends_with(why), "{listed}");

        let (cage, mut held) = UnixStream::pair().expect("a socket pair");
        write_message(&mut held, &[REQUEST_IDENTITIES]).expect("ask for the identities");
        let ring = Arc::new(AgentRing::new(16));
        let recorded = Arc::clone(&ring);
        let limit = std::time::Duration::from_secs(30);
        crate::testutil::returns_within(limit, "the refused connection", move || {
            serve_conn(cage, &linked, &Filter::default(), &recorded, None, budget)
        })
        .expect("it ends");
        assert_eq!(read_message(&mut held).expect("an answer"), vec![FAILURE]);
        let events = ring.snapshot(None).events;
        assert!(
            events.len() == 1 && events[0].detail.contains(why),
            "{events:?}"
        );
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "the agent was not asked");
        // The same link, where no cage writes.
        reach_host(&at(&named), budget).expect("a link of the user's is followed");
    }

    /// A host agent that cannot be reached, stopped accepting, or stops answering is recorded and
    /// answered: the caller drops the error, so the cage would otherwise read a bare hang-up, and
    /// `sbx ssh-agent logs` would hold no line about a channel that had stopped working.
    #[test]
    fn a_host_agent_that_fails_is_recorded_and_the_cage_is_answered() {
        let dir = crate::testutil::TmpDir::new();
        // An agent that accepts and hangs up at once: reached, then silent mid-exchange.
        let mute = dir.join("mute.sock");
        let listener = UnixListener::bind(&mute).expect("bind the mute agent");
        let hangs_up = std::thread::spawn(move || {
            if let Ok((conn, _)) = listener.accept() {
                drop(conn);
            }
        });
        let full = dir.join("full.sock");
        let _full = crate::testutil::stopped_accepting(&full);
        for (host, case, why) in [
            (dir.join("absent.sock"), "unreachable", "No such file"),
            (full, "full", "it did not take the connection within 5 s"),
            (mute, "silent", ""),
        ] {
            let (cage, mut held) = UnixStream::pair().expect("a socket pair");
            write_message(&mut held, &[REQUEST_IDENTITIES]).expect("ask for the identities");
            let ring = Arc::new(AgentRing::new(16));
            let recorded = Arc::clone(&ring);
            crate::testutil::returns_within(std::time::Duration::from_secs(60), case, move || {
                let budget = std::time::Duration::from_secs(5);
                let host = at(&host);
                serve_conn(cage, &host, &Filter::default(), &recorded, None, budget)
            })
            .expect("a failed host ends the connection cleanly");
            assert_eq!(
                read_message(&mut held).expect("the cage is answered"),
                vec![FAILURE],
                "{case}: the cage reads a refusal, not a hang-up"
            );
            let events = ring.snapshot(None).events;
            assert!(
                events.len() == 1
                    && events[0].kind == AgentKind::Refuse
                    && events[0]
                        .detail
                        .contains("your own agent could not be asked")
                    && events[0].detail.contains(why),
                "{case}: the record says the agent failed: {events:?}"
            );
        }
        let _ = hangs_up.join();
    }

    /// The confirmation a launch asks for reaches the signatures of the connections it serves: over
    /// the broker a launch stands up, one the user declines is answered with a refusal and never
    /// put to the host agent, and one they accept is signed.
    #[test]
    fn a_broker_stood_up_with_a_helper_asks_before_each_signature() {
        for (exit, signs) in [(1, false), (0, true)] {
            let dir = crate::testutil::TmpDir::new();
            let host_sock = dir.join("host.sock");
            let listener = UnixListener::bind(&host_sock).expect("bind the host agent");
            let (told, asked) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().expect("the broker connects");
                while let Ok(request) = read_message(&mut conn) {
                    let reply = if request.first() == Some(&REQUEST_IDENTITIES) {
                        answer(&[id(b"blob-one", "work-key")])
                    } else {
                        vec![SIGN_RESPONSE, 1, 2, 3]
                    };
                    let _ = told.send(request[0]);
                    write_message(&mut conn, &reply).expect("the broker reads the answer");
                }
            });
            let (_guard, wiring) = start(
                &Layout::under(&dir.join("data")),
                &["work-key".to_string()],
                &at(&host_sock),
                Some(fake_askpass(dir.path(), "askpass", exit)),
                Arc::new(crate::sandbox::notify_sink::Notifier::disabled()),
                None,
            )
            .expect("the broker stands up");

            let mut cage = UnixStream::connect(&wiring.binds[0].src).expect("the cage connects");
            write_message(&mut cage, &sign_request(b"blob-one")).expect("ask for a signature");
            let reply = read_message(&mut cage).expect("the cage is answered");
            drop(cage);
            // What the host agent was asked is all there once its connection has ended.
            let mut requests = Vec::new();
            loop {
                match asked.recv_timeout(std::time::Duration::from_secs(20)) {
                    Ok(request) => requests.push(request),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(e) => panic!("the broker keeps its connection to the agent: {e}"),
                }
            }
            assert_eq!(
                requests.contains(&SIGN_REQUEST),
                signs,
                "{exit}: {requests:?}"
            );
            assert_eq!(reply[0], if signs { SIGN_RESPONSE } else { FAILURE });
            let seen = std::fs::read_to_string(dir.join("askpass.seen")).expect("it ran");
            assert!(seen.contains("work-key"), "{seen}");
        }
    }

    /// A refusal is recorded in words a human can act on, and never in words the cage chose: an
    /// extension is reported as one, never by the name it sent.
    #[test]
    fn a_refusal_is_named_from_a_closed_set_never_from_the_request() {
        assert_eq!(
            refused_message_name(19, &[]),
            "an attempt to remove every key from your agent"
        );
        // `ssh-add -D` sends both spellings; the SSH-1 one says so, so one command does not read as
        // two attempts.
        assert_eq!(
            refused_message_name(9, &[]),
            "an attempt to remove every key from your agent (the SSH-1 spelling of the same command)"
        );
        assert_eq!(
            refused_message_name(17, &[]),
            "an attempt to add a key to your agent"
        );
        assert_eq!(
            refused_message_name(200, &[]),
            "a request of type 200, which the broker does not know"
        );

        let mut payload = Vec::new();
        put_string(&mut payload, b"evil@example detail=forged");
        let named = refused_message_name(EXTENSION, &payload);
        assert!(
            !named.contains("evil@example"),
            "the extension's own name never reaches the record: {named}"
        );
    }

    /// The constrained key-adds are recorded as key-adds, which is the one thing this record is for.
    ///
    /// OpenSSH numbers each add twice: `SSH_AGENTC_ADD_RSA_ID_CONSTRAINED` (24) beside
    /// `SSH_AGENTC_ADD_RSA_IDENTITY` (7), `SSH2_AGENTC_ADD_ID_CONSTRAINED` (25) beside
    /// `SSH2_AGENTC_ADD_IDENTITY` (17), and `SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED` (26) beside
    /// `SSH_AGENTC_ADD_SMARTCARD_KEY` (20). With 26 in the *remove* arm, an attempt to plant a key
    /// — the most alarming thing this broker can witness, and what `ssh-add -s <provider> -c` sends
    /// — would be filed as an attempted removal; with 24 in no arm at all, it would read as a type
    /// the broker has never heard of. The allowlist refuses every one of them whatever they are
    /// called, so nothing is granted either way: what is at stake is the account of it.
    #[test]
    fn a_constrained_key_add_is_recorded_as_a_key_add_and_not_as_a_removal() {
        for kind in [7u8, 17, 24, 25] {
            assert_eq!(
                refused_message_name(kind, &[]),
                "an attempt to add a key to your agent",
                "message type {kind} is a key-add"
            );
        }
        for kind in [20u8, 21, 26] {
            assert_eq!(
                refused_message_name(kind, &[]),
                "an attempt to add or drop a smartcard in your agent",
                "message type {kind} is a smartcard verb"
            );
        }
        for kind in [8u8, 18] {
            assert_eq!(
                refused_message_name(kind, &[]),
                "an attempt to remove a key from your agent",
                "message type {kind} is a key-removal"
            );
        }
    }

    #[test]
    fn an_empty_allowlist_admits_nothing() {
        // The config layer never produces this (an absent or empty `allow` leaves the broker off),
        // but the filter must be closed on its own terms, not by its caller's discipline.
        let key = id(b"blob-one", "work-key");
        assert!(!Filter::new(&[]).admits(&key));

        let mut host = FakeAgent::new(vec![answer(&[key])]);
        let reply = respond(
            &[REQUEST_IDENTITIES],
            &mut host,
            &mut Conn::new(&Filter::new(&[]), &AgentRing::new(16)),
        )
        .unwrap();
        assert_eq!(parse_identities(&reply).unwrap(), vec![]);
    }

    /// The warning a launch gives when the broker's decision record cannot be stood up names its
    /// control socket, which lies under sbx's data directory: a line break in that directory is
    /// written out rather than starting a line that reads as sbx's own.
    #[test]
    fn the_control_socket_an_agent_warning_names_is_written_out() {
        const FORGED: &str = "sbx: note: forged";
        let data = PathBuf::from(format!("/data/o\n{FORGED}"));
        let socket = crate::sandbox::sshagent_control::agent_control_socket(&data, 7);
        let said = unreadable_log_warning(&socket, &io::Error::from_raw_os_error(libc::EACCES));
        assert!(said.contains("its decisions cannot be read"), "{said:?}");
        assert!(
            !said.lines().any(|l| l.starts_with(FORGED)),
            "a line of the warning reads as sbx's own: {said:?}"
        );
    }
}

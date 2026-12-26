//! Who the console answers.
//!
//! It listens on a loopback port, which is not a boundary: every user of the machine reaches it,
//! so does a cage launched with `network = "shared"`, and so does any page open in the browser. Yet
//! what it serves writes the configuration every cage runs under, and approves a project's. So a
//! request is answered only when all of these hold:
//!
//! * its connection was opened by a process of the user running sbx ([`Gate::client_of`]);
//! * it names the console by the one address it was opened at ([`Gate::is_addressed`]), so a page
//!   whose name was made to resolve to this machine is refused;
//! * a call to the API comes from the console's own page ([`Gate::is_own_page`]), and carries the
//!   session token.
//!
//! The token is handed out once, for a ticket printed in the terminal ([`Gate::ticket`]), and the
//! page keeps it in its own storage. It is never a cookie: a browser sends a cookie to every port
//! of a host, and `forward` puts a cage's own server on another port of this one.

use std::net::{SocketAddrV4, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SecureRandom as _;

use crate::sandbox::ServedRequest;
use crate::sandbox::locks::locked;
use crate::trust::hash_bytes;

/// How long a ticket may be exchanged for. A person clicks the link as it is printed; the terminal
/// prints another on demand.
const TICKET_LIVES: Duration = Duration::from_secs(120);

/// A secret as the console keeps it: its hash, so that comparing one takes the same time whatever
/// it is given, and nothing in memory answers for it.
type Hashed = String;

/// The tickets and the sessions of one run of the console, bound to the address it listens at.
///
/// Both lists are taken back after a panic ([`locked`]). Each change to them is a single call, so
/// neither can be left holding a secret it was not given, and a ticket leaves its list before it is
/// weighed, so none is good twice. Refused instead, they would answer nobody until the console is
/// run again.
pub(super) struct Gate {
    at: SocketAddrV4,
    tickets: Mutex<Vec<(Hashed, Instant)>>,
    sessions: Mutex<Vec<Hashed>>,
}

/// A secret nobody can guess, in hexadecimal, or `None` when the system has no randomness to give.
fn secret() -> Option<String> {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Gate {
    pub(super) fn new(at: SocketAddrV4) -> Self {
        Gate {
            at,
            tickets: Mutex::default(),
            sessions: Mutex::default(),
        }
    }

    /// The address the console is reached at, and the only one it answers to.
    pub(super) fn origin(&self) -> String {
        format!("http://{}", self.host())
    }

    /// The address as a browser writes it in a request, which leaves out the port a page is served
    /// at when none is given.
    fn host(&self) -> String {
        match self.at.port() {
            80 => self.at.ip().to_string(),
            _ => self.at.to_string(),
        }
    }

    /// A ticket for one session, good once and for [`TICKET_LIVES`].
    pub(super) fn ticket(&self) -> Option<String> {
        let ticket = secret()?;
        let mut held = locked(&self.tickets);
        held.retain(|(_, until)| *until > Instant::now());
        held.push((hash_bytes(ticket.as_bytes()), Instant::now() + TICKET_LIVES));
        Some(ticket)
    }

    /// The session token `ticket` buys, which spends it, or `None` when it buys none.
    pub(super) fn exchange(&self, ticket: &str) -> Option<String> {
        let given = hash_bytes(ticket.as_bytes());
        {
            let mut held = locked(&self.tickets);
            let at = held.iter().position(|(hash, _)| *hash == given)?;
            let (_, until) = held.swap_remove(at);
            if until <= Instant::now() {
                return None;
            }
        }
        let token = secret()?;
        locked(&self.sessions).push(hash_bytes(token.as_bytes()));
        Some(token)
    }

    /// Whether `request` carries the token of a session this run opened.
    pub(super) fn is_signed_in(&self, request: &ServedRequest) -> bool {
        let Some(token) = request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            return false;
        };
        let given = hash_bytes(token.as_bytes());
        locked(&self.sessions).contains(&given)
    }

    /// Whether `request` names the console by its own address. A name that resolves to this machine
    /// is another origin to the browser that followed it, whoever owns the name.
    pub(super) fn is_addressed(&self, request: &ServedRequest) -> bool {
        request
            .header("host")
            .is_some_and(|host| host == self.host())
    }

    /// Whether a call to the API was made by the console's own page: a browser names the page a
    /// call was made from, and one that names none, or another, is refused.
    pub(super) fn is_own_page(&self, request: &ServedRequest) -> bool {
        request
            .header("origin")
            .is_some_and(|origin| origin == self.origin())
    }

    /// Who is at the other end of `stream`. Root is another user like the others, though it could
    /// do as much without the console.
    pub(super) fn client_of(stream: &TcpStream) -> Client {
        let ends = (stream.peer_addr(), stream.local_addr());
        let uid = match ends {
            (Ok(client), Ok(server)) => crate::sandbox::uid_of_client(client, server),
            _ => None,
        };
        // SAFETY: `geteuid` takes nothing, writes nothing and cannot fail.
        let own = unsafe { libc::geteuid() };
        match uid {
            Some(uid) if uid == own => Client::Own,
            Some(_) => Client::Stranger,
            None => Client::Unknown,
        }
    }
}

/// Who made a connection, as the kernel tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Client {
    /// The user this console runs as.
    Own,
    /// Another user.
    Stranger,
    /// Nobody can tell: a client that has left holds no socket to read it off.
    Unknown,
}

impl Client {
    /// Whether the console answers it.
    pub(super) fn is_served(self) -> bool {
        self == Client::Own
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(headers: &[(&str, &str)]) -> ServedRequest {
        ServedRequest {
            method: "POST".into(),
            target: "/api/overview".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body_len: 0,
        }
    }

    fn gate(at: &str) -> Gate {
        Gate::new(at.parse().unwrap())
    }

    #[test]
    fn a_ticket_buys_one_session_and_no_second() {
        let gate = gate("127.1.2.3:4000");
        let ticket = gate.ticket().unwrap();
        let token = gate.exchange(&ticket).expect("a fresh ticket is good");
        assert!(
            gate.exchange(&ticket).is_none(),
            "a spent ticket buys nothing"
        );
        let bearer = format!("Bearer {token}");
        assert!(gate.is_signed_in(&request(&[("Authorization", &bearer)])));
        let ticket_as_token = format!("Bearer {ticket}");
        assert!(!gate.is_signed_in(&request(&[("Authorization", &ticket_as_token)])));
        assert!(!gate.is_signed_in(&request(&[])));
    }

    #[test]
    fn a_ticket_past_its_time_buys_nothing() {
        let gate = gate("127.1.2.3:4000");
        let ticket = gate.ticket().unwrap();
        gate.tickets.lock().unwrap()[0].1 = Instant::now();
        assert!(gate.exchange(&ticket).is_none());
        assert!(gate.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn a_session_of_another_run_is_not_one_of_this_one() {
        let other = gate("127.1.2.3:4000");
        let token = other.exchange(&other.ticket().unwrap()).unwrap();
        let bearer = format!("Bearer {token}");
        let this = gate("127.1.2.3:4000");
        assert!(!this.is_signed_in(&request(&[("Authorization", &bearer)])));
    }

    #[test]
    fn only_the_address_the_console_was_opened_at_is_answered() {
        let gate = gate("127.1.2.3:4000");
        assert!(gate.is_addressed(&request(&[("Host", "127.1.2.3:4000")])));
        for host in [
            "127.1.2.3",
            "127.1.2.3:4001",
            "127.0.0.1:4000",
            "localhost:4000",
            "rebound.example.com:4000",
            "127.1.2.3:4000.example.com",
        ] {
            assert!(!gate.is_addressed(&request(&[("Host", host)])), "{host}");
        }
        assert!(!gate.is_addressed(&request(&[])));
        assert!(
            !gate.is_addressed(&request(&[
                ("Host", "127.1.2.3:4000"),
                ("Host", "127.1.2.3:4000")
            ])),
            "a header sent twice names nothing"
        );
    }

    /// A browser leaves the port out of both where it is the one it goes to by itself.
    #[test]
    fn a_console_on_the_port_of_the_web_answers_at_its_address() {
        let gate = gate("127.1.2.3:80");
        assert_eq!(gate.origin(), "http://127.1.2.3");
        assert!(gate.is_addressed(&request(&[("Host", "127.1.2.3")])));
        assert!(gate.is_own_page(&request(&[("Origin", "http://127.1.2.3")])));
        assert!(!gate.is_addressed(&request(&[("Host", "127.1.2.3:4000")])));
    }

    #[test]
    fn only_the_consoles_own_page_may_call_the_api() {
        let gate = gate("127.1.2.3:4000");
        assert!(gate.is_own_page(&request(&[("Origin", "http://127.1.2.3:4000")])));
        // Another port of this host is another cage's server, and `null` a sandboxed frame.
        for origin in [
            "http://127.1.2.3:4001",
            "http://127.0.0.1:4000",
            "http://localhost:4000",
            "https://127.1.2.3:4000",
            "null",
        ] {
            assert!(
                !gate.is_own_page(&request(&[("Origin", origin)])),
                "{origin}"
            );
        }
        assert!(!gate.is_own_page(&request(&[])));
    }

    #[test]
    fn a_connection_this_process_opened_is_its_users() {
        let listener = std::net::TcpListener::bind(("127.77.1.3", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (served, _) = listener.accept().unwrap();
        assert_eq!(Gate::client_of(&served), Client::Own);
        // The same question about a connection no socket holds the other end of.
        let (client_at, server_at) = (served.peer_addr().unwrap(), served.local_addr().unwrap());
        drop((client, served));
        let nobody = std::net::SocketAddr::new(client_at.ip(), 1);
        assert_eq!(crate::sandbox::uid_of_client(nobody, server_at), None);
    }

    #[test]
    fn the_user_of_the_console_alone_is_served() {
        for (client, served) in [
            (Client::Own, true),
            (Client::Stranger, false),
            (Client::Unknown, false),
        ] {
            assert_eq!(client.is_served(), served, "{client:?}");
        }
    }

    /// It is refused as nobody the console answers, and is not taken for another user either: a
    /// program that looks at the port and leaves is most often one of the user's own.
    #[test]
    fn a_client_that_has_gone_is_nobody_known() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (served, _) = listener.accept().unwrap();
        drop(client);
        let by = Instant::now() + Duration::from_secs(5);
        loop {
            let client = Gate::client_of(&served);
            assert_ne!(client, Client::Stranger);
            assert_eq!(client.is_served(), client == Client::Own);
            if client == Client::Unknown {
                break;
            }
            assert!(
                Instant::now() < by,
                "a closed end is still read as this user's"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

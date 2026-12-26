//! Where one run of the console is reached.
//!
//! A browser keeps what a server left it by the address and the port it was at: the pages it may
//! show again, and a service worker, which answers in place of the server from then on. It also
//! sends the cookies of an address to every port of it. So at `127.0.0.1`, whatever another server
//! was opened at on the same port, one of a cage that `forward` publishes among them, could open
//! the link in place of the console and read its ticket. Each run is therefore given an address of
//! its own, drawn from `127.0.0.0/8`, the whole of which is this machine.
//!
//! A browser on another machine comes through `ssh -L`, and asks at the address of the tunnel's own
//! end, where many machines have `127.0.0.1` alone. So that one is kept in an ssh session.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

use aws_lc_rs::rand::SecureRandom as _;

/// The address `drawn` makes. Those under `127.0` are left out, where the machine has names and
/// services of its own, and so are those under `127.255`, whose last is no address to listen at.
fn loopback(drawn: [u8; 3]) -> Ipv4Addr {
    Ipv4Addr::new(127, 1 + drawn[0] % 254, drawn[1], drawn[2])
}

/// An address that nothing was likely served at before, or `None` when the system has no randomness to give.
fn drawn() -> Option<Ipv4Addr> {
    let mut bytes = [0u8; 3];
    aws_lc_rs::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(loopback(bytes))
}

/// The address of a run, or `None` for the one a tunnel has: in a session that is `remote`.
fn own(remote: bool) -> Option<Ipv4Addr> {
    if remote { None } else { drawn() }
}

/// Listen on `port`, or on a free one for `0`, at an address of this run's own. The error names
/// where it could not.
pub(super) fn listen(port: u16) -> Result<(TcpListener, SocketAddrV4), (SocketAddrV4, io::Error)> {
    listen_at(own(crate::storage::in_remote_session()), port)
}

/// [`listen`] at `own`, or at `127.0.0.1` where there is none, or where the machine has given its
/// loopback that address alone.
fn listen_at(
    own: Option<Ipv4Addr>,
    port: u16,
) -> Result<(TcpListener, SocketAddrV4), (SocketAddrV4, io::Error)> {
    let at = SocketAddrV4::new(own.unwrap_or(Ipv4Addr::LOCALHOST), port);
    let listener = match TcpListener::bind(at) {
        Err(e) if own.is_some() && e.kind() == io::ErrorKind::AddrNotAvailable => {
            return listen_at(None, port);
        }
        bound => bound.map_err(|e| (at, e))?,
    };
    let port = listener.local_addr().map_err(|e| (at, e))?.port();
    Ok((listener, SocketAddrV4::new(*at.ip(), port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_drawn_from_the_loopback_away_from_the_ones_in_use() {
        for drawn in [[0, 0, 0], [0, 0, 1], [253, 255, 255], [254, 0, 1], [255; 3]] {
            let at = loopback(drawn);
            assert!(at.is_loopback(), "{at}");
            assert!((1..=254).contains(&at.octets()[1]), "{at}");
        }
        assert_eq!(loopback([7, 8, 9]), Ipv4Addr::new(127, 8, 8, 9));
        let some: std::collections::HashSet<_> = (0..8).map(|_| own(false).unwrap()).collect();
        assert!(some.len() > 1, "each run is at the same address");
        assert_eq!(own(true), None, "a tunnel asks at the usual address");
    }

    #[test]
    fn a_console_listens_at_the_address_it_was_given_and_at_no_other() {
        let own = Ipv4Addr::new(127, 77, 1, 2);
        let (listener, at) = listen_at(Some(own), 0).unwrap();
        assert_eq!(std::net::SocketAddr::V4(at), listener.local_addr().unwrap());
        assert_eq!(*at.ip(), own);
        assert_ne!(at.port(), 0);
        listener.set_nonblocking(true).unwrap();
        // Another server may be at the usual address on that port, and is what answers there.
        let _elsewhere = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, at.port()));
        let none = listener.accept().unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::WouldBlock);
        let _here = std::net::TcpStream::connect(at).unwrap();
        assert!(listener.accept().is_ok());
        let (taken, why) = listen_at(Some(own), at.port()).unwrap_err();
        assert_eq!((taken, why.kind()), (at, io::ErrorKind::AddrInUse));
    }

    /// Where the drawn address is none of the machine's, the console is served all the same.
    #[test]
    fn a_machine_without_that_address_serves_the_console_at_the_usual_one() {
        // Of the block kept for documentation, which no machine has.
        for own in [None, Some(Ipv4Addr::new(192, 0, 2, 1))] {
            let (_listener, at) = listen_at(own, 0).unwrap();
            assert_eq!(*at.ip(), Ipv4Addr::LOCALHOST, "{own:?}");
        }
    }
}

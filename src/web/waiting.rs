//! The connections no session has been shown on.
//!
//! Every program of the user reaches the console's port, one of a cage on `network = "shared"`
//! among them, and a connection says nothing of who made it until its request has come. So those
//! are held apart from the calls of a session, at most [`WAITING_MAX`] at a time: one more closes
//! the oldest of them, which has had the longest to say what it wants. A page asks at once, and is
//! answered while another program holds as many connections open as it likes. One that opens them
//! faster than they are read still keeps the page out for as long as it does.

use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use crate::sandbox::locks::locked;

/// How many connections wait at once, each on a thread of its own.
pub(super) const WAITING_MAX: usize = 128;

/// The connections that wait, and how many threads they take.
#[derive(Default)]
pub(super) struct Waiting {
    held: Mutex<Held>,
    left: Condvar,
}

/// The connections that wait, and how many there were: the number names one to its thread.
#[derive(Default)]
struct Held {
    /// The number of the next one to come.
    next: u64,
    /// The ones that were not closed, the oldest first.
    open: VecDeque<(u64, Arc<TcpStream>)>,
    /// How many have not left, one that was closed for another included until its thread is told.
    count: usize,
}

impl Waiting {
    /// Have `stream` wait, and answer the number it leaves by. When as many wait as may, the oldest
    /// is closed, and its thread, which then has nothing to read or to write to, ends first.
    pub(super) fn enter(&self, stream: &Arc<TcpStream>) -> u64 {
        let mut held = locked(&self.held);
        if held.count >= WAITING_MAX
            && let Some((_, oldest)) = held.open.pop_front()
        {
            let _ = oldest.shutdown(Shutdown::Both);
        }
        let full = |held: &mut Held| held.count >= WAITING_MAX;
        let mut held = self
            .left
            .wait_while(held, full)
            .unwrap_or_else(PoisonError::into_inner);
        held.next += 1;
        held.count += 1;
        let number = held.next;
        held.open.push_back((number, Arc::clone(stream)));
        number
    }

    /// The one that entered as `number` waits no longer.
    pub(super) fn leave(&self, number: u64) {
        let mut held = locked(&self.held);
        held.open.retain(|(at, _)| *at != number);
        held.count -= 1;
        self.left.notify_one();
    }

    /// The wait of `number`, which ends with what is answered, however that ends.
    pub(super) fn held(&self, number: u64) -> Turn<'_> {
        Turn {
            waiting: self,
            number,
        }
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        locked(&self.held).count
    }
}

/// The wait of one connection.
pub(super) struct Turn<'a> {
    waiting: &'a Waiting,
    number: u64,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.waiting.leave(self.number);
    }
}

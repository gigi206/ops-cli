//! Taking a lock whose contents are worth more than the panic that touched them.
//!
//! A `Mutex` or `RwLock` is *poisoned* once a thread panics while holding it, and every later take
//! answers `Err` from then on. That default is the right one for data carrying an invariant a panic
//! could have left half-established: refusing to hand it out beats handing out something nobody
//! checked.
//!
//! It is the wrong default for the other half of what this program locks. Which half a lock belongs
//! to is decided once, here, rather than re-decided at each site that takes one.
//!
//! **A lock recovers when what it guards is kept for a reader** — a lens ring, a tally, an
//! invocation log, a registry the run consults. What such a record is worth is precisely that it
//! survived whatever went wrong, so propagating the panic destroys the one thing there was to have.
//! `sbx proc logs`, `sbx task status`, `sbx net stats`, `sbx net logs --with-body` and the answer
//! to a parked `execve` all read through one of these, and one panic in an unrelated handler would
//! turn every one of them into a second panic. Taking the data is sound: these guards hold a queue,
//! a map or a byte buffer whose mutations are single calls, so a panic leaves them valid, at worst
//! without the entry that was being added.
//!
//! **A lock degrades when what it guards is handed back out for reuse** — a pooled upstream
//! connection, a cached resolution, a narrowed rule list, the states a content scan built. There,
//! redoing the work beats reusing something a panic touched mid-flight, and the caller already has a
//! path for "not available". Those sites read the poison rather than take these helpers, and keep
//! it: `proxy/pool.rs`, the resolution cache in `proxy/dns.rs`, `Allowed` in `allowlist/mod.rs` and
//! `OpenLens` in `proc_enforce/open_lens.rs`. Named rather than linked because each is private to
//! its module, so a doc link from here would resolve to nothing.
//!
//! Nine sites recover on neither argument, and each says so where it lives, because a lock that
//! guards a decision rather than data owes that argument in full at its own definition and does not
//! inherit one from here. `ProcOverlay` in `sandbox/proc_enforce/overlay.rs` and `ManualRules` in
//! `sandbox/control` are the live `--session` exec and egress rule overlays: **live policy**, which
//! is neither a record nor a resource. Both recover because their lists cannot be left incomplete by
//! an unwind, and because the panic's alternative — ending the thread that decides every `execve`,
//! or the thread that decides a request — removes the policy entirely rather than weakening it. The
//! third is `Confirmer`'s prompt gate in `sandbox/sshagent.rs`, which guards no data at all: it
//! serialises askpass dialogs so a burst of requests cannot open one window per connection. A
//! prompt thread that panicked must not leave a broker that can never confirm again. The fourth is
//! the table of name lookups in flight in `proxy/dns.rs`, beside the cache that degrades: it guards
//! coordination rather than a reusable result, its mutations are single calls, and a table that
//! refused to hand itself out would leave every caller of every name waiting for an answer that
//! cannot arrive. The fifth is the live credential set in `proxy/inject.rs` (`Credentials`): it is
//! replaced whole by swapping an `Arc`, so an unwind leaves the previous set intact, and the panic's
//! alternative, an empty set, would apply no credential and blind the outbound tripwire and the
//! response masking for the rest of the session. The sixth is the proxy's report queue in
//! `proxy/events.rs` (`Progress` and `Sent`): it numbers the decisions and barriers queued and
//! counts the room left, each mutation a single call, and a queue that refused itself after a
//! panic would stop every later report and flush, panicking each connection thread that reports a
//! request. The seventh is the set of launch directories in `launchdir.rs` (`LIVE_DIRS`): it
//! decides whether a launch may take its directory, each mutation an insert or a remove, and a set
//! that refused itself after a panic would panic every later launch of the process. The eighth is
//! the look for nested repositories under way in `fsmask.rs` (`NestedWalk`): it shares out the
//! directories still to list, a panic leaves it at worst short of its end, which it reports, and a
//! look that refused itself would panic the launch waiting for it. The ninth is the gate of the web
//! console in `web/auth.rs` (`Gate`): it decides who the console answers, each mutation a single
//! call, and a gate that refused itself would panic every later request.
//!
//! The line between the two cases above is what the data is *for*, not what type it has. A record whose reader
//! would act on it as if nothing had happened is the case to look at twice: recovery must not turn
//! an absent record into a confident wrong one. Where a mutation writes a value and its own
//! qualifier as two steps, the qualifier is what a recovered guard has to settle — see
//! `proxy/capture.rs` and `control/capture.rs`, the two halves of the traffic capture, each of which
//! states why its own two steps cannot be interrupted.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Take a mutex, recovering the data when a previous holder panicked. See the module header for
/// which locks may do this and which must not.
pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// [`locked`] for a read-lock.
pub(crate) fn read_locked<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

/// [`locked`] for a write-lock.
pub(crate) fn write_locked<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule itself, held apart from any of its users: a lock a panic has poisoned still yields
    /// what it was guarding, and yields it changed by whatever the panicking holder had already
    /// done. Both halves matter — recovering an empty value would be indistinguishable from having
    /// no record at all, which is the outcome this exists to avoid.
    #[test]
    fn a_poisoned_lock_still_yields_what_it_was_guarding() {
        let m = std::sync::Arc::new(Mutex::new(vec![1u8]));
        let poisoner = std::sync::Arc::clone(&m);
        let panicked = std::thread::spawn(move || {
            let mut g = locked(&poisoner);
            g.push(2);
            panic!("the holder gives up mid-flight");
        })
        .join();
        assert!(
            panicked.is_err(),
            "the fixture must actually poison the lock"
        );
        assert!(
            m.lock().is_err(),
            "…and the standard take must see it poisoned"
        );
        assert_eq!(
            *locked(&m),
            vec![1, 2],
            "including what the holder had already written"
        );
    }

    /// A poisoned lock is recovered here or nowhere. Outside this module, the only production code
    /// that takes the data back from a `PoisonError` is a `Condvar` wait, which hands back the
    /// guard it was given and which [`locked`] cannot stand in for. A lock recovered by hand
    /// anywhere else is one the header never classified, so whether it should recover was decided
    /// nowhere.
    ///
    /// Read from the sources: every recovery [`poison_recoveries`] finds, in the production half of
    /// a shipped source other than this one, belongs to a statement that waits. The population of
    /// waits is checked too.
    #[test]
    fn a_lock_is_recovered_by_hand_only_at_a_condvar_wait() {
        let here = std::path::Path::new(file!());
        let test_only = crate::testutil::test_only_sources();
        let mut waits = 0;
        let mut by_hand = Vec::new();
        for path in crate::testutil::crate_sources() {
            if path.ends_with(here) || test_only.contains(&path) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read a source");
            let production = crate::testutil::production_half(&text);
            for at in poison_recoveries(&production) {
                let start = production[..at].rfind([';', '{', '}']).map_or(0, |i| i + 1);
                let statement = &production[start..at];
                let waits_here = [
                    ".wait(",
                    ".wait_timeout(",
                    ".wait_while(",
                    ".wait_timeout_while(",
                ]
                .iter()
                .any(|wait| statement.contains(wait));
                if waits_here {
                    waits += 1;
                } else {
                    let line = production[..at].lines().count();
                    by_hand.push(format!("{}:{line}", path.display()));
                }
            }
        }
        assert!(waits >= 5, "the guard found only {waits} `Condvar` waits");
        assert!(
            by_hand.is_empty(),
            "these recover a poisoned lock by hand rather than through `locked`: {by_hand:?}"
        );
    }

    /// Where `text` takes the data back from a `PoisonError`, by byte offset, in each form that
    /// does it: the path `PoisonError::into_inner`, whatever combinator carries it, a closure that
    /// calls `into_inner` on its own argument, and a match arm that calls it on the error it binds.
    fn poison_recoveries(text: &str) -> Vec<usize> {
        let mut found: Vec<usize> = text
            .match_indices("PoisonError::into_inner")
            .map(|(at, _)| at)
            .collect();
        for (at, _) in text.match_indices(".into_inner()") {
            let named = text[..at]
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |end| end + 1);
            let name = &text[named..at];
            let lead = text[..named].trim_end();
            let closure = lead
                .strip_suffix('|')
                .is_some_and(|l| l.ends_with(&format!("|{name}")));
            let arm = lead
                .strip_suffix("=>")
                .is_some_and(|l| l.trim_end().ends_with(&format!("Err({name})")));
            if !name.is_empty() && (closure || arm) {
                found.push(at);
            }
        }
        found.sort_unstable();
        found
    }

    /// Each form [`poison_recoveries`] names is found, and an `into_inner` that recovers nothing,
    /// a buffered reader's, is not.
    #[test]
    fn every_form_of_recovery_is_found() {
        for form in [
            "m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)",
            "m.lock().map_err(PoisonError::into_inner)",
            "m.lock().unwrap_or_else(|e| e.into_inner())",
            "match m.lock() { Ok(g) => g, Err(p) => p.into_inner() }",
        ] {
            assert_eq!(poison_recoveries(form).len(), 1, "not found: {form}");
        }
        for other in ["reader.into_inner()", ".map(|r| other.into_inner())"] {
            assert!(poison_recoveries(other).is_empty(), "found: {other}");
        }
    }

    #[test]
    fn a_poisoned_rwlock_yields_to_both_kinds_of_take() {
        let l = std::sync::Arc::new(RwLock::new(7u32));
        let poisoner = std::sync::Arc::clone(&l);
        let _ = std::thread::spawn(move || {
            let _g = write_locked(&poisoner);
            panic!("the holder gives up mid-flight");
        })
        .join();
        assert!(
            l.read().is_err(),
            "the fixture must actually poison the lock"
        );
        assert_eq!(*read_locked(&l), 7);
        *write_locked(&l) = 8;
        assert_eq!(
            *read_locked(&l),
            8,
            "a poisoned lock stays usable, not merely readable"
        );
    }
}

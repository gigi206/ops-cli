//! The rules a running session is given (`sbx net|proc allow|deny --session`), each held until the
//! session ends or, with `--for`, for a time.
//!
//! Shared by the two planes that take such rules, the network's and the programs'. A rule given for
//! a time is left out of a decision taken once its time is over: nothing has to run at that moment
//! for the rule to stop deciding.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How long a session holds a rule it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// Until the session ends.
    Session,
    /// For this long from the moment the session takes it.
    For(Duration),
}

impl Held {
    /// A rule held for `secs` seconds, or `None` for a time no rule is held for: none at all, or one
    /// past the longest a person may name ([`crate::config::DURATION_MAX_SECS`]).
    pub(crate) fn for_secs(secs: u64) -> Option<Held> {
        (1..=crate::config::DURATION_MAX_SECS)
            .contains(&secs)
            .then(|| Held::For(Duration::from_secs(secs)))
    }

    /// Read what a session is sent about a time, in seconds.
    pub(crate) fn read(secs: &str) -> Option<Held> {
        Held::for_secs(secs.parse().ok()?)
    }

    /// The seconds a session is sent for a time, or `None` for a rule held until it ends.
    pub(crate) fn secs(self) -> Option<u64> {
        match self {
            Held::Session => None,
            Held::For(time) => Some(time.as_secs()),
        }
    }
}

/// The word a rule load says its time after, on the wire: `REMEMBER FOR <secs> ALLOW <rule>`. A
/// session that knows no such load reads a verdict there, and refuses the whole line.
const FOR: &str = "FOR ";

/// The start of a rule load that asks for `held`, up to its verdict.
pub(crate) fn remember(held: Held) -> String {
    match held.secs() {
        None => "REMEMBER ".to_string(),
        Some(secs) => format!("REMEMBER {FOR}{secs} "),
    }
}

/// What follows `REMEMBER ` on a rule load, split into how long the rule is to be held and the rest,
/// or `None` for a time no rule is held for.
pub(crate) fn asked(body: &str) -> Option<(Held, &str)> {
    match body.strip_prefix(FOR) {
        None => Some((Held::Session, body)),
        Some(timed) => {
            let (secs, rest) = timed.split_once(' ')?;
            Some((Held::read(secs)?, rest))
        }
    }
}

/// A session's answer to a load that asked for a time, when it holds the rule until it ends: the
/// time asked for changed nothing.
pub(crate) const KEPT: &str = "ok kept";

/// What starts the line that has a session let go of a rule it was given: `FORGET ALLOW <rule>`.
pub(crate) const FORGET: &str = "FORGET ";

/// A session's answer to [`FORGET`] when it was not holding the rule: there was nothing to let go of.
pub(crate) const NOT_HELD: &str = "ok not-held";

/// What became of a rule a session was asked to let go of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LetGo {
    /// It no longer decides there.
    Done,
    /// The session was not holding it: one it never had, or whose time was over.
    NotHeld,
    /// What filters its network did not confirm that it let go of it. The session goes on holding it.
    Unconfirmed,
    /// The session did not take the request: it runs an sbx whose sessions let go of no rule, or it
    /// cannot read this one.
    Refused,
}

impl LetGo {
    /// Read the line a session answers [`FORGET`] with. `unconfirmed` is the one that says its
    /// network did not confirm it, on the plane that has one.
    pub(crate) fn read(line: &str, unconfirmed: Option<&str>) -> LetGo {
        match line {
            "ok" => LetGo::Done,
            NOT_HELD => LetGo::NotHeld,
            _ if unconfirmed == Some(line) => LetGo::Unconfirmed,
            _ => LetGo::Refused,
        }
    }
}

/// The line that says how long the rule listed on the next one is still held, in seconds. A line of
/// its own, so a reader that does not know it lists the rule all the same.
pub(crate) const LEFT: &str = "left=";

/// The line [`LEFT`] of a rule still held for `left`, or nothing for one held until the session
/// ends. Rounded up, so a rule in force is never listed with no time left.
pub(crate) fn left_line(left: Option<Duration>) -> String {
    left.map_or_else(String::new, |left| {
        format!("{LEFT}{}\n", left.as_millis().div_ceil(1000))
    })
}

/// A moment, in milliseconds since the machine started, that counts the time it spends suspended: a
/// rule given for an hour is not held for the night a laptop sleeps through. Every process of the
/// machine reads the same clock, so a moment one of them sets is that moment for the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Until(u64);

impl Until {
    /// The moment `time` from now.
    fn after(time: Duration) -> Until {
        let time = u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
        Until(now().saturating_add(time))
    }

    /// The time left before it, or `None` once it is over.
    pub(crate) fn left(self) -> Option<Duration> {
        let left = self.0.saturating_sub(now());
        (left > 0).then(|| Duration::from_millis(left))
    }
}

/// The milliseconds since the machine started, those it spent suspended included.
fn now() -> u64 {
    let mut at = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `at` is a timespec this function owns, which the call writes and does not keep.
    let read = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut at) };
    // A clock that cannot be read says every time is over: a rule is then left to those the session
    // was started with, never held past what was asked.
    if read != 0 {
        return u64::MAX;
    }
    let secs = u64::try_from(at.tv_sec).unwrap_or_default();
    let millis = u64::try_from(at.tv_nsec / 1_000_000).unwrap_or_default();
    secs.saturating_mul(1000).saturating_add(millis)
}

/// The rules of one verdict a session was given.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Given<R> {
    /// Held until the session ends.
    session: Vec<R>,
    /// Held for a time, each up to a moment. One whose time is over stays here until the next rule
    /// is given, and is left out of everything meanwhile.
    timed: Vec<(R, Until)>,
}

impl<R> Default for Given<R> {
    fn default() -> Self {
        Given {
            session: Vec::new(),
            timed: Vec::new(),
        }
    }
}

impl<R: PartialEq> Given<R> {
    /// Hold `rule` as asked, and say how it is held then and whether that changed anything. A rule
    /// already held until the session ends stays so, whatever time is asked for. One held for a time
    /// is held for the time asked last, so a person can end it sooner as well as later.
    pub(crate) fn hold(&mut self, rule: R, held: Held) -> (Held, bool) {
        self.timed.retain(|(_, until)| until.left().is_some());
        if self.session.contains(&rule) {
            return (Held::Session, false);
        }
        let at = self.timed.iter().position(|(timed, _)| *timed == rule);
        match (held, at) {
            (Held::Session, at) => {
                if let Some(at) = at {
                    self.timed.remove(at);
                }
                self.session.push(rule);
            }
            (Held::For(time), Some(at)) => self.timed[at].1 = Until::after(time),
            (Held::For(time), None) => self.timed.push((rule, Until::after(time))),
        }
        (held, true)
    }

    /// Let go of the rule `is` tells, however it was held, and say whether it was in force.
    pub(crate) fn release(&mut self, is: impl Fn(&R) -> bool) -> bool {
        let in_force = self.in_force().any(&is);
        self.session.retain(|held| !is(held));
        self.timed
            .retain(|(held, until)| !is(held) && until.left().is_some());
        in_force
    }
}

impl<R> Given<R> {
    /// Whether no rule is in force.
    pub(crate) fn is_empty(&self) -> bool {
        self.session.is_empty() && self.timed.iter().all(|(_, until)| until.left().is_none())
    }

    /// The rules in force, each with the time it is still held for, or `None` for one held until the
    /// session ends.
    pub(crate) fn listed(&self) -> impl Iterator<Item = (&R, Option<Duration>)> {
        let session = self.session.iter().map(|rule| (rule, None));
        let timed = self.timed.iter();
        session.chain(timed.filter_map(|(rule, until)| Some((rule, Some(until.left()?)))))
    }

    /// The rules in force.
    pub(crate) fn in_force(&self) -> impl Iterator<Item = &R> {
        self.listed().map(|(rule, _)| rule)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Rules held until the session ends.
    impl<R> From<Vec<R>> for Given<R> {
        fn from(session: Vec<R>) -> Self {
            let timed = Vec::new();
            Given { session, timed }
        }
    }

    impl<R: Clone> Given<R> {
        /// The rules in force, as a list.
        pub(crate) fn rules(&self) -> Vec<R> {
            self.in_force().cloned().collect()
        }
    }

    /// Long enough that no test sees it end.
    pub(crate) const HOUR: Held = Held::For(Duration::from_secs(3600));

    /// A time that is over as soon as a rule is held for it.
    pub(crate) const OVER: Held = Held::For(Duration::ZERO);

    fn listed(given: &Given<&'static str>) -> Vec<(&'static str, bool)> {
        let rows = given.listed();
        rows.map(|(rule, left)| (*rule, left.is_some())).collect()
    }

    #[test]
    fn a_rule_stops_deciding_once_its_time_is_over() {
        let mut given = Given::default();
        assert!(given.is_empty());
        assert_eq!(given.hold("a", OVER), (OVER, true));
        assert!(given.is_empty(), "nothing had to run for it to end");
        assert_eq!(listed(&given), []);
        assert_eq!(given.hold("b", HOUR), (HOUR, true));
        assert_eq!(listed(&given), [("b", true)]);
        assert_eq!(given.timed.len(), 1, "what is over is not kept");
        let left = given.listed().next().unwrap().1.unwrap();
        assert!(left <= Duration::from_secs(3600) && left > Duration::from_secs(3500));

        given.hold("c", Held::For(Duration::from_millis(20)));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(listed(&given), [("b", true)]);
    }

    /// The time asked last is the one that holds, sooner or later than the one before it. A rule held
    /// until the session ends is never given an end.
    #[test]
    fn a_rule_given_again_is_held_as_asked_last_but_never_for_less_than_the_session() {
        let mut given = Given::default();
        given.hold("a", OVER);
        given.hold("a", HOUR);
        assert_eq!(listed(&given), [("a", true)]);
        given.hold("a", OVER);
        assert_eq!(listed(&given), []);

        given.hold("a", HOUR);
        assert_eq!(given.hold("a", Held::Session), (Held::Session, true));
        assert_eq!(listed(&given), [("a", false)]);
        for held in [HOUR, OVER, Held::Session] {
            assert_eq!(given.hold("a", held), (Held::Session, false));
            assert_eq!(listed(&given), [("a", false)]);
        }
    }

    /// A rule let go of decides nothing more, however it was held, and leaves the others as they
    /// are. One whose time was over was not in force, which is what is said of one never held.
    #[test]
    fn a_rule_let_go_of_is_held_no_more() {
        let mut given = Given::default();
        given.hold("session", Held::Session);
        given.hold("timed", HOUR);
        given.hold("other", HOUR);
        given.hold("over", OVER);
        for (rule, was) in [
            ("session", true),
            ("timed", true),
            ("over", false),
            ("never", false),
        ] {
            assert_eq!(given.release(|held| *held == rule), was, "{rule}");
            assert!(!given.release(|held| *held == rule), "{rule} a second time");
        }
        assert_eq!(listed(&given), [("other", true)]);
        assert_eq!(given.timed.len(), 1, "what is over is not kept");
        assert_eq!(given.hold("session", HOUR), (HOUR, true), "held anew");
    }

    /// Every answer a session gives is told apart, one of an older sbx being a refusal.
    #[test]
    fn what_became_of_a_rule_is_read_from_the_answer() {
        let unconfirmed = "err unconfirmed";
        for (line, read) in [
            ("ok", LetGo::Done),
            (NOT_HELD, LetGo::NotHeld),
            (unconfirmed, LetGo::Unconfirmed),
            ("err bad-request", LetGo::Refused),
            ("", LetGo::Refused),
        ] {
            assert_eq!(LetGo::read(line, Some(unconfirmed)), read, "{line}");
        }
        assert_eq!(LetGo::read(unconfirmed, None), LetGo::Refused);
    }

    #[test]
    fn a_time_is_sent_and_read_the_same() {
        for held in [Held::Session, HOUR] {
            let line = format!("{}ALLOW a rule", remember(held));
            let body = line.strip_prefix("REMEMBER ").unwrap();
            assert_eq!(asked(body), Some((held, "ALLOW a rule")));
        }
        let year = crate::config::DURATION_MAX_SECS;
        for bad in ["FOR 0 ALLOW a", "FOR", "FOR ", "FOR 5", "FOR -5 ALLOW a"] {
            assert!(
                asked(bad).is_none_or(|(held, rest)| held == Held::Session && rest == bad),
                "{bad}"
            );
        }
        assert_eq!(asked("FOR 0 ALLOW a"), None);
        assert_eq!(asked(&format!("FOR {} ALLOW a", year + 1)), None);
        assert!(asked(&format!("FOR {year} ALLOW a")).is_some());
    }

    #[test]
    fn the_time_left_is_never_told_as_none_while_the_rule_holds() {
        assert_eq!(left_line(None), "");
        assert_eq!(left_line(Some(Duration::from_millis(1))), "left=1\n");
        assert_eq!(left_line(Some(Duration::from_millis(3000))), "left=3\n");
        assert_eq!(left_line(Some(Duration::from_millis(3001))), "left=4\n");
    }
}

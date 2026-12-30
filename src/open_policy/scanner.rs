//! The automata a list of patterns is compiled into, and the walk of a content through them.
//!
//! The states of an automaton are built as a content asks for them and kept for the next one, which
//! is what makes a byte cost the same whatever the patterns. One state stands for the places all the
//! patterns of an automaton have reached at once, so the states that two patterns ask for multiply
//! where the patterns share one: a list is split into groups of a few ([`GROUP`]), each with an
//! automaton of its own, and a content is walked once for each.
//!
//! A pattern that repeats a wide class after a common start (`a[a-z]{1000}`) has by itself a state
//! for each set of places it may have reached, so some contents ask for a new one at every byte.
//! What a scan builds is therefore counted, and a content that asks for too much is given up
//! ([`Scanned::GaveUp`]).
//!
//! The count is of what is built and not of the time it takes, so it closes a file for its content
//! and never for the machine that reads it. Some contents take long and build little: a step to a
//! state already built costs as much as its patterns have places reached. So the processor time of a
//! scan is bounded as well, far above what a list written to find something takes.
//!
//! [`Scanned::GaveUp`]: super::Scanned::GaveUp

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::{Input, MatchKind};
use regex_syntax::hir::{Hir, HirKind, Look};

/// How many patterns share an automaton. Fewer make more walks of every content, and more make the
/// states of long lists multiply.
const GROUP: usize = 16;

/// What the scanner of a list may take.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// The most bytes of the programs its patterns compile into, all told.
    pub(crate) size: usize,
    /// The most bytes of states kept, shared out between its automata. One that is full drops its
    /// own and goes on, building again those the content asks for again.
    pub(crate) kept: usize,
    /// The most processor time spent for each started MiB of a content.
    pub(crate) spent_per_mib: Duration,
}

impl Bounds {
    /// Those of a launch. The time depends on the machine, so it is several times what the longest
    /// list of credential shapes spends on base64 text, the costliest there is for one: a file is
    /// closed for its content on a slow machine too.
    pub(crate) const OF_A_LAUNCH: Bounds = Bounds {
        size: super::SET_SIZE_LIMIT,
        kept: 64 << 20,
        spent_per_mib: Duration::from_secs(60),
    };
}

/// How many times what is kept may be built for each started MiB of a content: several times what
/// the longest list of credential shapes asks for over base64 text, the costliest there is for one.
pub(super) const FILLS_PER_MIB: usize = 4;

/// How many bytes are walked between two looks at what was built and spent, and at whether the scan
/// is still wanted. A step over a content made to cost takes up to a few milliseconds.
const STRIDE: usize = 64;

/// How a walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// Every byte was walked.
    Reached,
    /// The content asked for more states, or more time, than one of its length is given.
    GaveUp,
    /// The caller asked for the walk to stop.
    Stopped,
}

/// The states built so far by the scans of one scanner, for each of its automata. A scan builds on
/// those of the ones before.
#[derive(Debug)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct Memory(Vec<Cache>);

#[cfg(test)]
impl Memory {
    /// How often the states of an automaton were dropped.
    pub(crate) fn drops(&self) -> usize {
        self.0.iter().map(Cache::clear_count).sum()
    }

    /// The bytes of the states kept.
    pub(crate) fn held(&self) -> usize {
        self.0.iter().map(Cache::memory_usage).sum()
    }
}

/// The patterns of a list, compiled.
#[derive(Debug, Clone)]
pub(super) struct Scanner {
    /// One for each [`GROUP`] of patterns, in the order of the list.
    automata: Vec<Automaton>,
    bounds: Bounds,
}

/// What is left to a scan, for all its automata.
struct Allowance {
    /// The bytes of states it may build.
    built: usize,
    /// The processor time it may spend, and what it is counted from.
    spent: Duration,
    started: (Instant, Duration),
}

impl Allowance {
    /// That of a content of `len` bytes, under `bounds`.
    fn of(len: usize, bounds: &Bounds) -> Self {
        let mib = len.div_ceil(1 << 20).max(1);
        Allowance {
            built: FILLS_PER_MIB * bounds.kept * mib,
            spent: bounds.spent_per_mib * u32::try_from(mib).unwrap_or(u32::MAX),
            started: (Instant::now(), processor_time()),
        }
    }

    /// Whether the time is spent. The processor's is asked for once as much has gone by, which is
    /// never less and costs less to read.
    fn is_spent(&self) -> bool {
        let (at, processor) = self.started;
        at.elapsed() > self.spent && processor_time().saturating_sub(processor) > self.spent
    }
}

/// The processor time this thread has spent, which the programs beside it take none of.
pub(crate) fn processor_time() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a `timespec` the call writes and keeps no hold of. A clock every kernel has
    // is read, so the call cannot fail.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut now) };
    Duration::new(now.tv_sec.unsigned_abs(), now.tv_nsec.unsigned_abs() as u32)
}

impl Scanner {
    /// The scanner of `patterns` under `bounds`, or `None` where they compile into larger programs:
    /// read, a pattern fails for nothing else.
    pub(super) fn build(patterns: &[Hir], bounds: Bounds) -> Option<Self> {
        let share = bounds.kept / patterns.len().div_ceil(GROUP).max(1);
        let mut left = bounds.size;
        let automata = patterns
            .chunks(GROUP)
            .map(|group| Automaton::build(group, &mut left, share))
            .collect::<Option<_>>()?;
        Some(Scanner { automata, bounds })
    }

    /// An empty memory for the scans of this scanner.
    pub(super) fn memory(&self) -> Memory {
        Memory(self.automata.iter().map(|a| a.dfa.create_cache()).collect())
    }

    /// Walk `content`, handing `found` the index of each pattern that matches, once or more. It ends
    /// early once `stop` is set, or once the content has asked for too much.
    pub(super) fn walk(
        &self,
        content: &[u8],
        Memory(memory): &mut Memory,
        stop: &AtomicBool,
        mut found: impl FnMut(usize),
    ) -> End {
        let mut left = Allowance::of(content.len(), &self.bounds);
        for (n, (automaton, memory)) in self.automata.iter().zip(memory).enumerate() {
            let found = |pattern| found(n * GROUP + pattern);
            match automaton.walk(content, memory, &mut left, stop, found) {
                End::Reached => {}
                early => return early,
            }
        }
        End::Reached
    }
}

/// A group of patterns, compiled into one automaton.
#[derive(Debug, Clone)]
struct Automaton {
    dfa: DFA,
    /// The most bytes of states kept.
    kept: usize,
}

impl Automaton {
    /// The automaton of `patterns`, which keeps `share` bytes of states, or `None` where they
    /// compile into a program of more than `left` bytes, which it is taken from.
    fn build(patterns: &[Hir], left: &mut usize, share: usize) -> Option<Self> {
        let config = thompson::Config::new()
            .utf8(false)
            .nfa_size_limit(Some(*left))
            .which_captures(WhichCaptures::None);
        let program = thompson::Compiler::new()
            .configure(config)
            .build_many_from_hir(patterns)
            .ok()?;
        *left = left.saturating_sub(program.memory_usage());
        // Every match and not the leftmost one, so that a walk meets the end of each. A program too
        // large for its share is given the least it needs.
        let config = DFA::config()
            .match_kind(MatchKind::All)
            .cache_capacity(share)
            .skip_cache_capacity_check(true);
        let least = config.get_minimum_cache_capacity(&program);
        let dfa = DFA::builder().configure(config).build_from_nfa(program);
        Some(Automaton {
            dfa: dfa.ok()?,
            kept: least.ok()?.max(share),
        })
    }

    /// [`Scanner::walk`] for the patterns of one group, taking what it builds from `left`.
    fn walk(
        &self,
        content: &[u8],
        memory: &mut Cache,
        left: &mut Allowance,
        stop: &AtomicBool,
        mut found: impl FnMut(usize),
    ) -> End {
        // What was built up to a place, the states kept at the start being those of other scans.
        let (dropped, held) = (memory.clear_count(), memory.memory_usage());
        let built = |memory: &Cache| {
            let fills = memory.clear_count() - dropped;
            (fills * self.kept + memory.memory_usage()).saturating_sub(held)
        };
        // A step fails where a state no longer fits, which is a content given up like the others.
        let start = (self.dfa).start_state_forward(memory, &Input::new(content));
        let Ok(mut at) = start else {
            return End::GaveUp;
        };
        // The matching states met since the states were last dropped: each is read once, or a content
        // that every pattern matches at every byte would cost their product.
        let mut read: HashSet<LazyStateID> = HashSet::new();
        let mut drops = dropped;
        let mut meet = |memory: &Cache, at: LazyStateID| {
            if memory.clear_count() != drops {
                drops = memory.clear_count();
                read.clear();
            }
            if at.is_match() && read.insert(at) {
                for n in 0..self.dfa.match_len(memory, at) {
                    found(self.dfa.match_pattern(memory, at, n).as_usize());
                }
            }
        };
        for bytes in content.chunks(STRIDE) {
            if stop.load(Ordering::Relaxed) {
                return End::Stopped;
            }
            if built(memory) > left.built || left.is_spent() {
                return End::GaveUp;
            }
            for &byte in bytes {
                at = match self.dfa.next_state(memory, at, byte) {
                    Ok(next) => next,
                    Err(_) => return End::GaveUp,
                };
                if at.is_tagged() {
                    meet(memory, at);
                }
            }
        }
        // A match is told one step after its last byte, so the end of the content is a step too.
        match self.dfa.next_eoi_state(memory, at) {
            Ok(end) => meet(memory, end),
            Err(_) => return End::GaveUp,
        }
        left.built = left.built.saturating_sub(built(memory));
        End::Reached
    }
}

/// `pattern` with its word boundaries read over ASCII, as the automaton asks: telling whether a
/// letter written over several bytes stands beside a place takes more than the byte before it.
pub(super) fn over_ascii_words(pattern: Hir) -> Hir {
    if !pattern.properties().look_set().contains_word_unicode() {
        return pattern;
    }
    match pattern.into_kind() {
        HirKind::Look(look) => Hir::look(over_ascii(look)),
        HirKind::Repetition(mut repeated) => {
            repeated.sub = Box::new(over_ascii_words(*repeated.sub));
            Hir::repetition(repeated)
        }
        HirKind::Capture(mut group) => {
            group.sub = Box::new(over_ascii_words(*group.sub));
            Hir::capture(group)
        }
        HirKind::Concat(parts) => Hir::concat(parts.into_iter().map(over_ascii_words).collect()),
        HirKind::Alternation(parts) => {
            Hir::alternation(parts.into_iter().map(over_ascii_words).collect())
        }
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(literal) => Hir::literal(literal.0),
        HirKind::Class(class) => Hir::class(class),
    }
}

/// The ASCII twin of `look`, itself where it reads no word.
fn over_ascii(look: Look) -> Look {
    match look {
        Look::WordUnicode => Look::WordAscii,
        Look::WordUnicodeNegate => Look::WordAsciiNegate,
        Look::WordStartUnicode => Look::WordStartAscii,
        Look::WordEndUnicode => Look::WordEndAscii,
        Look::WordStartHalfUnicode => Look::WordStartHalfAscii,
        Look::WordEndHalfUnicode => Look::WordEndHalfAscii,
        Look::Start
        | Look::End
        | Look::StartLF
        | Look::EndLF
        | Look::StartCRLF
        | Look::EndCRLF
        | Look::WordAscii
        | Look::WordAsciiNegate
        | Look::WordStartAscii
        | Look::WordEndAscii
        | Look::WordStartHalfAscii
        | Look::WordEndHalfAscii => look,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The time of a scan is what it spends itself: not what goes by, so a machine at work elsewhere
    /// closes no more files, nor what the scans before it spent. A longer content is given more.
    #[test]
    fn the_time_of_a_scan_is_what_it_spends() {
        let given = Duration::from_millis(50);
        let bounds = Bounds {
            spent_per_mib: given,
            ..Bounds::OF_A_LAUNCH
        };
        while processor_time() < given * 2 {
            std::hint::spin_loop();
        }
        let left = |len, spent: Duration| {
            let mut left = Allowance::of(len, &bounds);
            while processor_time() - left.started.1 < given / 10 {
                std::hint::spin_loop();
            }
            left.started.0 -= Duration::from_secs(60);
            left.spent -= spent;
            left
        };
        assert!(!left(1, Duration::ZERO).is_spent());
        assert!(left(1, given).is_spent());
        assert!(!left((1 << 20) + 1, given).is_spent());
    }

    /// The patterns a state matches are read once, however many bytes keep the walk in it: a list
    /// each of whose patterns matches at every byte of a content costs one reading, not their product.
    #[test]
    fn the_matches_of_a_state_are_read_once() {
        let patterns: Vec<Hir> = (0..50)
            .map(|n| regex_syntax::parse(&format!("a+b{{0,{n}}}")).unwrap())
            .collect();
        let scanner = Scanner::build(&patterns, Bounds::OF_A_LAUNCH).unwrap();
        let mut told = 0;
        let end = scanner.walk(
            &b"a".repeat(1000),
            &mut scanner.memory(),
            &AtomicBool::new(false),
            |_| told += 1,
        );
        assert_eq!(end, End::Reached);
        assert!((50..=150).contains(&told), "{told}");
    }
}

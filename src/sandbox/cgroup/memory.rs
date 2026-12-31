//! Saying that a cage ran out of memory.
//!
//! A process that takes a cage past its ceiling is killed by the kernel, and the user manager then
//! stops the rest of the scope (`OOMPolicy=stop`, its default). The session ends with the code of a
//! signal nobody sent, the program in it had no time to say why, and the counters that hold the
//! answer go with the scope a few milliseconds later. So they are read while the cage runs.
//!
//! The kernel tells a reader that a counter moved, but no sooner than a hundredth of a second after
//! the last time it did, and a scope does not always live that long past the kill. What it tells
//! first is that the ceiling was met: memory is reclaimed before anything is killed. From there on
//! the counters are read again and again, until they have been still for a second.

use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::super::spec::SandboxSpec;
use super::scope_launcher_pid;

/// How often the counters are read once the ceiling was met.
const CLOSELY: Duration = Duration::from_millis(1);

/// How long they stay still before the reader waits to be told again, and how recent the ceiling is
/// for a cage to have ended at it.
const STILL: Duration = Duration::from_secs(1);

/// How often they are read when nothing is told, for a scope that went without a word.
const IDLE: Duration = Duration::from_millis(500);

/// How often the cage's scope is looked for once it is started, and for how long.
const LOOKS: Duration = Duration::from_millis(5);
const LOOKS_FOR: Duration = Duration::from_secs(30);

/// The reader of one cage's memory counters.
pub(crate) struct MemoryWatch {
    /// The ceiling as the scope was asked for it (`MemoryMax=90%`), when the launch had decided it.
    ceiling: Option<String>,
    reading: Option<Reading>,
    found: Option<String>,
}

/// The thread that reads, and what ends it when dropped.
struct Reading {
    stop: UnixStream,
    thread: JoinHandle<Seen>,
}

/// What the counters came to (`memory.events`, which counts the cgroups below as well).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Seen {
    /// How many times the cage was held at its ceiling.
    max: u64,
    /// How many times that was not enough, and something had to be killed.
    oom: u64,
    /// How many of its processes were killed for memory, whoever ran out.
    killed: u64,
    /// Whether it was held there when it ended.
    at_the_end: bool,
}

impl MemoryWatch {
    /// Ready to watch the cage of `spec`, `None` when its launch runs it under no memory ceiling.
    pub(crate) fn start(spec: &SandboxSpec) -> Option<Self> {
        let ceiling = match &spec.limit_scope {
            Some(scope) => Some(
                scope
                    .properties()
                    .iter()
                    .find(|p| p.starts_with("MemoryMax="))?,
            ),
            // Decided as the cage is started: the scope is looked for then.
            None => None,
        };
        Some(MemoryWatch {
            ceiling: ceiling.cloned(),
            reading: None,
            found: None,
        })
    }

    /// Read the counters of the cage started as the process `launched`. One that cannot be read is
    /// not told of: the limits hold all the same.
    pub(crate) fn follow(&mut self, launched: u32) {
        let Ok((stop, stopped)) = UnixStream::pair() else {
            return;
        };
        self.reading = std::thread::Builder::new()
            .name("memory-watch".into())
            .spawn(move || read(launched, &stopped))
            .ok()
            .map(|thread| Reading { stop, thread });
    }

    /// The cage ended with `code`: stop reading.
    pub(crate) fn ended(&mut self, code: i32) {
        if let Some(Reading { stop, thread }) = self.reading.take() {
            drop(stop);
            let seen = thread.join().unwrap_or_default();
            self.found = finding(seen, code, self.ceiling.as_deref());
        }
    }

    /// What there is to say of it, once it has ended.
    pub(crate) fn finding(self) -> Option<String> {
        self.found
    }
}

/// What `seen` says of a cage that ended with `code`.
fn finding(seen: Seen, code: i32, ceiling: Option<&str>) -> Option<String> {
    let ceiling = ceiling.map_or(String::new(), |c| format!(" (`{c}`)"));
    let killed = match seen.killed {
        1 => "a process".to_string(),
        n => format!("{n} processes"),
    };
    const MORE: &str = "Raise `[limits] memory_max`, or have it do less at once";
    if seen.killed > 0 && seen.oom > 0 {
        return Some(format!(
            "the cage reached its memory ceiling{ceiling}, and the kernel killed {killed} in it. \
             {MORE}"
        ));
    }
    if seen.killed > 0 {
        return Some(format!(
            "this machine ran out of memory, and the kernel killed {killed} in the cage, which was \
             below its own ceiling{ceiling}"
        ));
    }
    let by_signal = [libc::SIGKILL, libc::SIGTERM].map(|signal| 128 + signal);
    (seen.at_the_end && by_signal.contains(&code)).then(|| {
        format!("the cage was held at its memory ceiling{ceiling} when it was killed. {MORE}")
    })
}

/// Read the counters of the scope `launched` is in until it goes or `stopped` closes.
fn read(launched: u32, stopped: &UnixStream) -> Seen {
    let mut seen = Seen::default();
    let Some(mut events) = events_of(launched, stopped) else {
        return seen;
    };
    let mut moved: Option<Instant> = None;
    let lately = |moved: Option<Instant>| moved.is_some_and(|at| at.elapsed() < STILL);
    let mut last = false;
    // A scope that is gone answers with an error, and what was read of it stands.
    while let Ok(now) = counters(&mut events) {
        if now != seen {
            moved = Some(Instant::now());
            seen = now;
        }
        if last {
            break;
        }
        last = match lately(moved) {
            true => closed(stopped, None, CLOSELY),
            false => closed(stopped, Some(&events), IDLE),
        };
    }
    seen.at_the_end = lately(moved);
    seen
}

/// The counters of the scope this process asked for `launched`, once that process is in it: it is
/// `systemd-run` until the user manager has placed it, and the cage from there on.
fn events_of(launched: u32, stopped: &UnixStream) -> Option<File> {
    let until = Instant::now() + LOOKS_FOR;
    while Instant::now() < until {
        let cgroups = std::fs::read_to_string(format!("/proc/{launched}/cgroup")).ok()?;
        if let Some(scope) = scope_in(&cgroups, std::process::id()) {
            return File::open(scope.join("memory.events")).ok();
        }
        if closed(stopped, None, LOOKS) {
            return None;
        }
    }
    None
}

/// The directory of the cage scope launched by the process `by`, in the text of a
/// `/proc/<pid>/cgroup` that names it or a cgroup below it.
fn scope_in(cgroups: &str, by: u32) -> Option<PathBuf> {
    let path = cgroups.lines().find_map(|l| l.strip_prefix("0::/"))?;
    let mut at = PathBuf::from("/sys/fs/cgroup");
    for name in path.split('/') {
        at.push(name);
        if scope_launcher_pid(name) == Some(by) {
            return Some(at);
        }
    }
    None
}

/// The counters as they are now.
fn counters(events: &mut File) -> io::Result<Seen> {
    let mut text = String::new();
    events.rewind()?;
    events.read_to_string(&mut text)?;
    Ok(counted(&text))
}

/// The counters in the text of a `memory.events`.
fn counted(text: &str) -> Seen {
    let of = |name: &str| {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
        line.and_then(|n| n.parse().ok()).unwrap_or(0)
    };
    Seen {
        max: of("max"),
        oom: of("oom"),
        killed: of("oom_kill"),
        at_the_end: false,
    }
}

/// Whether the other end of `stopped` closed within `within`, which a counter that moves cuts short
/// when `events` are given.
fn closed(stopped: &UnixStream, events: Option<&File>, within: Duration) -> bool {
    let mut fds = [
        libc::pollfd {
            fd: stopped.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: events.map_or(-1, |events| events.as_raw_fd()),
            events: libc::POLLPRI,
            revents: 0,
        },
    ];
    let millis = libc::c_int::try_from(within.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: two live `pollfd`s on the stack, with their count; one of `-1` is skipped. A failure
    // is no answer, and the next round asks again.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    fds[0].revents != 0
}

#[cfg(test)]
mod tests {
    use super::super::{Limits, Scope, limiter};
    use super::*;
    use crate::testutil::TmpDir;

    /// A cage in which a program takes more than the ceiling is said to have run out of memory,
    /// though what held the count goes with it. It is started below the scope, as a session is, and
    /// is given no swap.
    #[test]
    fn a_cage_killed_at_its_ceiling_is_told() {
        let data = TmpDir::new();
        let layout = crate::store::Layout::under(&data.path().join("data"));
        let limits = Limits {
            memory_max: Some("64M".into()),
            ..Limits::default()
        };
        let Some(mut limiter) = limiter(&limits, Some(&layout))
            .ok()
            .filter(|l| l.props.iter().any(|p| p == "MemoryMax=64M"))
        else {
            skip_incapable!("skipping the memory ceiling: this host caps no memory");
            return;
        };
        limiter.props.push("MemorySwapMax=0".into());
        let greedy = "sleep 0.2; x=$(head -c 200000000 /dev/zero | tr '\\0' x)";
        let args = ["-c", greedy].map(Into::into).to_vec();
        let scope = Scope(Some(limiter));
        let (program, args) = scope.wrap("/bin/sh".as_ref(), args, "memory-test");
        let mut cage = std::process::Command::new(program)
            .args(args)
            .spawn()
            .expect("the scope is asked for");
        let mut watch = MemoryWatch {
            ceiling: Some("MemoryMax=64M".into()),
            reading: None,
            found: None,
        };
        watch.follow(cage.id());
        let ended = cage.wait().expect("the cage ends");
        // The shell itself may be what the kernel kills, and it has no code of its own then.
        watch.ended(crate::sandbox::launch::status_code(ended));
        // By the kill that was counted, or by the ceiling it was held at where the scope went before
        // the kill could be read: never as a machine that ran out.
        let said = watch.finding().expect("it is said");
        assert!(
            said.contains("its memory ceiling (`MemoryMax=64M`)"),
            "{said}"
        );
    }

    /// What is said follows who ran out, and an end that memory explains no better than anything
    /// else says nothing.
    #[test]
    fn what_is_said_of_the_memory_follows_the_counters() {
        let of = |max, oom, killed, at_the_end| Seen {
            max,
            oom,
            killed,
            at_the_end,
        };
        let said = |seen, code| finding(seen, code, Some("MemoryMax=1G")).unwrap_or_default();
        for (seen, code, expected) in [
            (
                of(9, 1, 1, true),
                0,
                "ceiling (`MemoryMax=1G`), and the kernel killed a process",
            ),
            (
                of(9, 2, 3, false),
                143,
                "the kernel killed 3 processes in it",
            ),
            (of(0, 0, 1, false), 137, "this machine ran out of memory"),
            (of(9, 0, 0, true), 137, "held at its memory ceiling"),
            (of(9, 0, 0, true), 143, "held at its memory ceiling"),
        ] {
            assert!(
                said(seen, code).contains(expected),
                "{seen:?}: {}",
                said(seen, code)
            );
        }
        for (seen, code) in [
            (of(0, 0, 0, false), 137),
            (of(9, 0, 0, false), 137),
            (of(9, 0, 0, true), 0),
            (of(9, 0, 0, true), 1),
        ] {
            assert_eq!(said(seen, code), "", "{seen:?}");
        }
    }

    /// The counters are those of the scope this process asked for: not of one it runs in itself, nor
    /// of the cgroup below where the cage starts.
    #[test]
    fn the_counters_are_those_of_the_scope_that_was_asked_for() {
        let under = "/user.slice/user-1.slice/user@1.service/app.slice";
        let named = format!("0::{under}/sbx-a-0-7.scope/x/sbx-a-1-42.scope/cage\n");
        let scope = scope_in(&named, 42).expect("the scope is named");
        assert!(scope.ends_with("sbx-a-1-42.scope"), "{}", scope.display());
        assert!(
            scope.starts_with("/sys/fs/cgroup/user.slice"),
            "{}",
            scope.display()
        );
        assert_eq!(scope_in(&named, 8), None);
        assert_eq!(scope_in("1:name=systemd:/sbx-a-1-42.scope\n", 42), None);
        let text = "low 0\nhigh 4\nmax 12\noom 2\noom_kill 1\noom_group_kill 0\n";
        let expected = Seen {
            max: 12,
            oom: 2,
            killed: 1,
            at_the_end: false,
        };
        assert_eq!(counted(text), expected);
    }
}

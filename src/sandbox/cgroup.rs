//! Best-effort cgroup v2 resource limits (anti-DoS) for the cage.
//!
//! An autonomous agent in the open cage can fork-bomb, exhaust memory, or peg the
//! CPU — accidentally (a runaway build) or deliberately — and nothing in the
//! namespace/seccomp/egress stack bounds *resource consumption*. This module caps
//! the memory and the number of tasks, by running the cage inside a transient
//! **systemd user scope** carrying the limits. It caps no CPU: the scheduler shares
//! that one out, and a quota would mostly slow a legitimate build.
//!
//! **Why a systemd scope and not a hand-rolled cgroup:** under cgroup v2 the
//! kernel's delegation rule says you may only manage cgroups in a subtree systemd
//! has explicitly delegated to you; creating an ad-hoc cgroup under systemd's own
//! `app.slice` works but is unsanctioned and can be garbage-collected out from
//! under you. `systemd-run --user --scope` asks the user manager to create a
//! proper transient scope it owns, tracks, and auto-removes when empty. It
//! **exec-chains** into the wrapped command (it registers the scope, moves itself
//! in, then `execve`s), so no extra process lingers in the tree and an interactive
//! shell keeps its controlling terminal and job control — it behaves like a plain
//! argv prefix.
//!
//! **The cage starts below the scope:** the limits are files of the scope's own cgroup, owned by
//! this user, so the session's cage is placed in a cgroup below it before bubblewrap roots its
//! cgroup namespace there — see [`cgroup_leaf_step`].
//!
//! **Best-effort, never the boundary:** resource limits are hardening, not the
//! security control (that is the namespace + seccomp + egress layer, which hard-
//! fails). Where there is no cgroup v2, no systemd user session, no `systemd-run`,
//! or a controller is not delegated, the cage launches **without** limits rather
//! than failing — `doctor` is where availability is surfaced.

mod memory;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub(crate) use memory::MemoryWatch;

/// Memory pressure threshold: above this fraction of RAM the kernel reclaims and
/// throttles the cage (a heavy build slows but survives) rather than killing it.
const MEMORY_HIGH: &str = "80%";
/// Hard per-cage memory ceiling: a single runaway allocator is OOM-killed *within
/// its own scope* here, rather than consuming host RAM without bound. Set well
/// above the throttle threshold so a legitimate toolchain build, which throttles
/// at `MEMORY_HIGH` and rarely climbs further, is not killed. The bound is
/// per-cage, not host-global: several concurrent cages each capped relative to
/// total RAM can still sum past it.
const MEMORY_MAX: &str = "90%";
/// Task (process + thread) cap. A fork-bomb needs orders of magnitude more than
/// any real build, so a generous cap stops the DoS without touching even a wide
/// parallel `make -j` with threaded linkers on a many-core host. This is the
/// clearest anti-DoS win of the set: any finite bound stops a fork-bomb inside
/// the cage that started it, while the cost of setting it too high is
/// negligible. It is per-cage like the memory ceiling, and several cages add up
/// the same way.
///
/// It is also the deepest *chain* a cage can build, one process per level, which is what
/// [`crate::observe::MAX_DEPTH`] is measured against.
pub(crate) const TASKS_MAX: u32 = 16384;

/// Overrides for the cage's resource limits, supplied by a trusted `[limits]` config table.
///
/// Each field, when `Some`, replaces the corresponding built-in default; `None` keeps the
/// default. The values are systemd-syntax tokens already validated by [`is_valid_memory_value`]
/// / [`is_valid_tasks_value`] at config-resolution time, so anything here is a value `systemd-run
/// -p` accepts — never a launch-bricking surprise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Override for `MemoryHigh` (the throttle threshold), or `None` for the default.
    pub(crate) memory_high: Option<String>,
    /// Override for `MemoryMax` (the hard ceiling), or `None` for the default.
    pub(crate) memory_max: Option<String>,
    /// Override for `TasksMax` (the process/thread cap), or `None` for the default.
    pub(crate) tasks_max: Option<String>,
}

impl Limits {
    /// The effective `MemoryHigh` value (the override when set, else the default) and whether it
    /// came from a config override — for display by `sbx config` / `doctor`.
    pub(crate) fn memory_high(&self) -> (String, bool) {
        effective(&self.memory_high, MEMORY_HIGH)
    }

    /// The effective `MemoryMax` value and whether it was overridden.
    pub(crate) fn memory_max(&self) -> (String, bool) {
        effective(&self.memory_max, MEMORY_MAX)
    }

    /// The effective `TasksMax` value and whether it was overridden.
    pub(crate) fn tasks_max(&self) -> (String, bool) {
        match &self.tasks_max {
            Some(v) => (v.clone(), true),
            None => (TASKS_MAX.to_string(), false),
        }
    }
}

/// An effective limit value: the override when present, else `default`, with a flag telling the
/// two apart.
fn effective(override_value: &Option<String>, default: &str) -> (String, bool) {
    match override_value {
        Some(v) => (v.clone(), true),
        None => (default.to_string(), false),
    }
}

/// Whether `s` is a memory-limit value `systemd-run -p Memory{High,Max}=` accepts: `infinity`,
/// a percentage `N%` of physical RAM (0 < N ≤ 100, two decimals at most), or a byte quantity
/// ([`memory_bytes`]). The tests ask a real `systemd-run` about each form, so the validator does
/// not accept a value that would later brick a launch. It is stricter than systemd where systemd
/// would read something other than what is written (a percentage with a leading zero is octal to
/// it), and on whitespace (any is rejected), keeping a config value tight and the `-p` token
/// injection-free.
pub(crate) fn is_valid_memory_value(s: &str) -> bool {
    s == "infinity"
        || match s.strip_suffix('%') {
            Some(percent) => is_unit_percent(percent),
            None => memory_bytes(s).is_some(),
        }
}

/// The bytes the quantity `s` stands for: a decimal number with an optional single uppercase
/// `K`/`M`/`G`/`T`/`P`/`E` suffix (base-1024; no `B`, no `i`, no lowercase). `None` when systemd
/// refuses it.
///
/// The shape is not the whole grammar. `99E` is well formed and does not fit the `u64` of bytes
/// systemd counts in; written into the unit, it is refused when the scope is created, so every
/// launch of that project fails, at a point where the config value that caused it is no longer in
/// view. Checked here instead, where the value is still named and the refusal can point at it.
///
/// The arithmetic is systemd's: the digits on each side of the point are an integer of their own,
/// a fraction counts for a whole unit against the ceiling (`15.5E` is refused, under 2^64 as it
/// is), and what is left must be a byte at least and less than `u64::MAX`, which it keeps for
/// `infinity`.
fn memory_bytes(s: &str) -> Option<u64> {
    // `strip_suffix` only strips when the last char is a suffix letter, so a bare integer (last
    // char a digit) is left whole and read as a plain decimal.
    let (number, shift) = match s.as_bytes().last() {
        Some(b'K') => (&s[..s.len() - 1], 10),
        Some(b'M') => (&s[..s.len() - 1], 20),
        Some(b'G') => (&s[..s.len() - 1], 30),
        Some(b'T') => (&s[..s.len() - 1], 40),
        Some(b'P') => (&s[..s.len() - 1], 50),
        Some(b'E') => (&s[..s.len() - 1], 60),
        _ => (s, 0),
    };
    if !is_decimal(number) {
        return None;
    }
    let unit = 1u64 << shift;
    let (whole, decimals) = number.split_once('.').unwrap_or((number, "0"));
    let whole: u64 = whole.parse().ok()?;
    let fraction = decimals
        .bytes()
        .fold(decimals.parse::<u64>().ok()? as f64, |left, _| left / 10.0);
    if whole.checked_add(u64::from(fraction > 0.0))? > u64::MAX / unit {
        return None;
    }
    let bytes = whole * unit + (fraction * unit as f64) as u64;
    (1..u64::MAX).contains(&bytes).then_some(bytes)
}

/// Whether `s` is a `TasksMax=` value systemd accepts: `infinity` or a positive integer (systemd
/// rejects `0`). A percentage (`N%` of the kernel pid limit) is a valid systemd form but is
/// deliberately *not* accepted here: its upper bound is exclusive (systemd rejects `TasksMax=100%`
/// while accepting `MemoryMax=100%`), an asymmetric and surprising boundary for an esoteric
/// feature — a task cap is naturally a count or `infinity`. Verified live against `systemd-run`.
pub(crate) fn is_valid_tasks_value(s: &str) -> bool {
    // `u64::parse` rejects a minus sign, whitespace, or any other non-digit but a leading `+`,
    // which systemd takes too, so a positive integer is the only accepted numeric form. `0` is
    // excluded, since systemd refuses `TasksMax=0`, and so is a leading zero: it has systemd read
    // the number as octal, so `010` is 8 to it, and `08` an error.
    let digits = s.strip_prefix('+').unwrap_or(s);
    s == "infinity" || (!digits.starts_with('0') && s.parse::<u64>().is_ok())
}

/// A non-negative decimal number — `D+` or `D+.D+`, no sign, space, or other character. Rejects
/// the empty string, a bare `.`, and a missing integer or fractional part (`2.`, `.5`).
fn is_decimal(s: &str) -> bool {
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    all_digits(int_part) && frac_part.map(all_digits).unwrap_or(true)
}

/// Whether `s` (the part before a `%`) is a percentage in (0, 100]: a decimal systemd accepts as
/// a fraction of a resource. `0%` and anything over `100%` are rejected, matching systemd, and so
/// are a third decimal, which it does not count, and a zero before another digit, which has it
/// read the number as octal (`010%` is 8% to it, and `08%` an error).
fn is_unit_percent(s: &str) -> bool {
    let (whole, decimals) = s.split_once('.').unwrap_or((s, ""));
    is_decimal(s)
        && decimals.len() <= 2
        && (whole == "0" || !whole.starts_with('0'))
        && matches!(s.parse::<f64>(), Ok(x) if x > 0.0 && x <= 100.0)
}

/// The smallest byte count a memory limit may sensibly carry. The kernel rejects a `MemoryMax`
/// below a page-aligned floor, and a memory value this small is almost always a percentage written
/// without its `%` (the `memory_max = 90` footgun — 90 *bytes*, not 90%). 1 MiB sits comfortably
/// below any real cap yet above any plausible typo, so it separates the mistake from a deliberate
/// (if unusual) tiny value.
const MIN_MEMORY_BYTES: u64 = 1024 * 1024;

/// Whether `token` is a **bare byte count** (a plain number — no `%`, no unit suffix) below the
/// usable floor [`MIN_MEMORY_BYTES`]. A percentage, a unit-suffixed size, or `infinity` is not a
/// plain number and is never flagged — only an unadorned small one is, so the config layer
/// can turn the most likely memory typo into a warning-and-default rather than a bricked launch.
/// Validity is a separate check ([`is_valid_memory_value`]), and one this comes before: `0.8` is
/// not a value systemd takes either, and what it is missing is still its unit.
pub(crate) fn is_bare_byte_count_below_floor(token: &str) -> bool {
    is_decimal(token) && matches!(token.parse::<f64>(), Ok(n) if n < MIN_MEMORY_BYTES as f64)
}

/// The limit profile expressed as systemd unit properties, in `KEY=VALUE` form,
/// each tagged with the cgroup controller it needs so it can be dropped when that
/// controller is not delegated. A `[limits]` override replaces the matching default;
/// an unset field keeps it.
fn profile(limits: &Limits) -> Vec<(&'static str, String)> {
    let memory_high = limits.memory_high.as_deref().unwrap_or(MEMORY_HIGH);
    let memory_max = limits.memory_max.as_deref().unwrap_or(MEMORY_MAX);
    let tasks_max = limits
        .tasks_max
        .clone()
        .unwrap_or_else(|| TASKS_MAX.to_string());
    vec![
        ("memory", format!("MemoryHigh={memory_high}")),
        ("memory", format!("MemoryMax={memory_max}")),
        ("pids", format!("TasksMax={tasks_max}")),
    ]
}

/// The controllers the user manager has delegated, read from the unified
/// hierarchy at this session's `user@<uid>.service`. Empty when the read fails for
/// any reason (no cgroup v2, not under a user manager, a container) — the caller
/// then applies no limits.
fn delegated_controllers() -> Vec<String> {
    // `/proc/self/cgroup` under cgroup v2 is a single `0::<path>` line.
    let Ok(content) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Vec::new();
    };
    let Some(path) = content.lines().find_map(|l| l.strip_prefix("0::")) else {
        return Vec::new();
    };
    // SAFETY: `getuid` always succeeds and only reads the caller's id.
    let uid = unsafe { libc::getuid() };
    let service = controller_source(path, uid);
    let file = format!("/sys/fs/cgroup{service}/cgroup.controllers");
    match std::fs::read_to_string(&file) {
        Ok(s) => s.split_whitespace().map(str::to_owned).collect(),
        Err(_) => Vec::new(),
    }
}

/// The cgroup whose `cgroup.controllers` bounds what a scope can enforce, for a process whose own
/// cgroup is `cgroup_path`.
///
/// [`delegation_root`] answers this wherever the caller sits inside the user's own slice. Where it
/// does not, a user manager may still be running and `systemd-run --user` still register its scope
/// under `user@<uid>.service`: WSL2 starts every process launched through `wsl.exe` under
/// `/init.scope`, outside that slice entirely, so consulting only the caller's own path would find
/// no controller and drop the limits for every launch on such a host. The canonical service path is
/// therefore the fallback, and whether it names a real delegation root is left to the read: a host
/// with no user manager has no such directory, yields no controller, and degrades.
///
/// **The limit.** The caller's own cgroup does not stand between a launch and `systemd-run`, so the
/// manager socket [`limiter`] looks for ([`manager_answers`]) is what separates a container that
/// bind-mounts the host's `/sys/fs/cgroup` and `/run/user/<uid>` from a launch that execs a
/// launcher no manager will answer. A socket that belongs to no manager able to register a scope is
/// the residual, and it ends the launch at `systemd-run`, which names itself.
fn controller_source(cgroup_path: &str, uid: u32) -> String {
    delegation_root(cgroup_path, uid)
        .unwrap_or_else(|| format!("/user.slice/user-{uid}.slice/user@{uid}.service"))
}

/// The cgroup path of the user manager's delegation root (`user@<uid>.service`) for a process whose
/// own cgroup is `cgroup_path`, or `None` when there is no user manager to delegate.
///
/// When the process already runs inside that service tree (a desktop terminal spawned by the user
/// manager) its own `user@<uid>.service` component is the root. But a login/SSH/TTY session lives
/// at `/user.slice/user-<uid>.slice/session-N.scope` — a *sibling* of `user@<uid>.service`, with no
/// `/user@` in its own path — while `systemd-run --user` still registers its scope under
/// `user@<uid>.service`; so for a process under this user's slice the canonical service path is the
/// sound controller upper bound, and searching only the current path would wrongly find nothing and
/// drop the limits for every SSH launch. A cgroup outside this user's slice (a system service, a
/// container, another user's session that `su` was run in) has no user manager of this user's above
/// it and yields `None`.
fn delegation_root(cgroup_path: &str, uid: u32) -> Option<String> {
    let service = format!("/user@{uid}.service");
    if let Some(at) = cgroup_path.find(&service) {
        return Some(cgroup_path[..at + service.len()].to_string());
    }
    if cgroup_path.contains(&format!("/user-{uid}.slice")) {
        return Some(format!("/user.slice/user-{uid}.slice/user@{uid}.service"));
    }
    None
}

/// The systemd unit properties that can actually be enforced here: the profile
/// filtered to the delegated controllers. Building the list from the delegated set
/// sidesteps having to know whether `systemd-run` rejects an undelegated property.
fn enforceable_properties(delegated: &[String], limits: &Limits) -> Vec<String> {
    profile(limits)
        .into_iter()
        .filter(|(ctrl, _)| delegated.iter().any(|d| d == ctrl))
        .map(|(_, prop)| prop)
        .collect()
}

/// What [`limiter`] decides when resource limits can be applied on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Limiter {
    /// The `systemd-run` that asks the user manager for the scope.
    systemd_run: PathBuf,
    /// The enforceable unit properties the scope carries.
    props: Vec<String>,
    /// The step that moves the cage one cgroup below the scope before it starts, or `None` where it
    /// could not be placed (see [`cgroup_leaf_step`]).
    leaf: Option<PathBuf>,
}

/// The single decision both the launch path ([`wrap`]) and the `doctor` probe
/// ([`probe`]) consult: the `systemd-run` launcher, the enforceable unit
/// properties and the leaf step when resource limits can be applied on this host, or the reason
/// none can be — [`LimiterMiss`] — for graceful degradation. Routing both consumers
/// through here means `doctor` can never report a posture a launch would not
/// actually take, and carrying the reason means it need not search a second time
/// to say which posture it is.
fn limiter(limits: &Limits, layout: Option<&crate::store::Layout>) -> Result<Limiter, LimiterMiss> {
    let Some(systemd_run) = crate::store::find_trusted_on_path("systemd-run") else {
        // Reached only when nothing usable was found, so the ordinary launch pays for one search.
        // The second is the unweighed one on purpose: telling "absent" from "refused" is exactly
        // the distinction weighing removes, and it is the one `doctor` has to report.
        return Err(if crate::pathfind::find_on_path("systemd-run").is_some() {
            LimiterMiss::Refused
        } else {
            LimiterMiss::Absent
        });
    };
    // `systemd-run --user` needs a *reachable* user manager, not merely a named runtime dir: a
    // detached, cron, or post-logout context can inherit `XDG_RUNTIME_DIR` while the manager is
    // gone. Require it to answer so a dead session degrades to no-limits rather than hard-failing
    // the launch on a `systemd-run` that cannot register a scope.
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") else {
        return Err(LimiterMiss::NoScope);
    };
    if !manager_answers(Path::new(&runtime)) {
        return Err(LimiterMiss::NoScope);
    }
    let props = enforceable_properties(&delegated_controllers(), limits);
    if props.is_empty() {
        return Err(LimiterMiss::NoScope);
    }
    // Asked here rather than where the argv is built, so the launch, its contract and `doctor`
    // read the same answer: a launcher whose handling of dollars cannot be learned is not one to
    // hand the cage's arguments to.
    if expansion_can_be_disabled(&systemd_run).is_none() {
        return Err(LimiterMiss::Unanswered);
    }
    Ok(Limiter {
        systemd_run,
        props,
        leaf: layout.and_then(cgroup_leaf_step),
    })
}

/// The cgroup leaf step, materialized in `layout`'s engine directory, or `None` where it cannot run
/// from there.
///
/// The scope's limits are files of the scope's own cgroup, owned by this user. A cage left in that
/// cgroup gets a cgroup namespace rooted at it, and a cage whose seccomp relaxation lets it create a
/// user namespace and mount can mount a cgroup2 filesystem of its own and rewrite those files. The
/// step moves the cage into a cgroup below the scope's before bubblewrap creates that namespace, so
/// the files holding the limits are outside every view the cage can mount, while the scope still
/// bounds everything below it.
///
/// Only the launch whose cage may carry a `[seccomp]` relaxation asks for it, by handing its layout
/// to [`Scope::decide`]. A helper cage (a resolve command, a plugin, a pool install, a userland
/// build) keeps the mandatory denylist, which refuses `mount` and every way into a user namespace,
/// so its scope's own cgroup is out of its reach already.
///
/// A data directory mounted `noexec`, or one the step cannot be written to, leaves the launch
/// without the step: the cage then runs in the scope's own cgroup, still limited, and `doctor` says
/// so.
fn cgroup_leaf_step(layout: &crate::store::Layout) -> Option<PathBuf> {
    let step = crate::store::ensure_cgroup_leaf(layout).ok()?;
    mounted_exec(&step).then_some(step)
}

/// Whether the filesystem holding `path` lets a program on it be executed.
fn mounted_exec(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call, and `stat` is a writable
    // buffer of the type `statvfs` fills.
    if unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `statvfs` returned success, so it filled the buffer.
    let stat = unsafe { stat.assume_init() };
    stat.f_flag & libc::ST_NOEXEC == 0
}

/// Whether the user manager under the runtime directory `runtime` has its private socket,
/// `systemd/private`, which is where `systemd-run --user` reaches it.
///
/// The session bus beside it is not a way in: with `systemd/private` missing and `bus` answering,
/// `systemd-run --user --scope` fails ("Failed to connect to user scope bus via local transport")
/// without trying the bus, so a launch let through on the bus alone would stop there.
///
/// The socket is looked at, not dialled: a connection closed before the manager's handshake ends is
/// one the manager writes to its journal as failed, once per launch. A socket a crashed manager left
/// behind is the residual, and it ends the launch at `systemd-run`, which names itself.
fn manager_answers(runtime: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    std::fs::symlink_metadata(runtime.join("systemd/private"))
        .is_ok_and(|meta| meta.file_type().is_socket())
}

/// Why [`limiter`] produced no launcher, carried back so `doctor` can say which of the four it
/// was without searching again.
///
/// A decision that has already been made travels with its reason. Re-deriving it in the report, by
/// calling [`limiter`] and then running the trusted lookup a second time to choose the sentence,
/// would print that lookup's refusal line twice for one note.
enum LimiterMiss {
    /// Nothing named `systemd-run` on `PATH`.
    Absent,
    /// One was found and refused for its ownership or mode. The refusal is already on stderr,
    /// named by the lookup that made it, so the note points at it rather than restating it.
    Refused,
    /// A usable `systemd-run`, but no reachable session to register a transient scope with, or no
    /// delegated controller able to carry any of the asked-for limits.
    NoScope,
    /// A `systemd-run` that did not answer `--help`, so whether it rewrites the cage's arguments
    /// is unknown ([`help_offers_expansion`]).
    Unanswered,
}

impl LimiterMiss {
    /// The one line `doctor` reports for a host where no limit can be applied.
    fn note(&self) -> &'static str {
        match self {
            LimiterMiss::Absent => "systemd-run not found; the cage runs without resource limits",
            LimiterMiss::Refused => {
                "systemd-run refused for its ownership or mode (named above); \
                 the cage runs without resource limits"
            }
            LimiterMiss::NoScope => {
                "no reachable systemd user session or delegated controller; \
                 the cage runs without resource limits"
            }
            LimiterMiss::Unanswered => {
                "systemd-run did not answer `--help` in time; \
                 the cage runs without resource limits"
            }
        }
    }

    /// What the reader can do about it, when it is the host that lacks something: the setting a
    /// distribution under `wsl` starts systemd with, and the page that lists what a scope needs
    /// elsewhere. A refused launcher is told by the lookup, and one that did not answer in time has
    /// nothing to set up.
    fn remedy(&self, wsl: bool) -> Option<&'static str> {
        match self {
            LimiterMiss::NoScope if wsl => Some(
                "under WSL, `systemd=true` under `[boot]` in /etc/wsl.conf gives the distribution \
                 a user session, once it is restarted",
            ),
            LimiterMiss::Absent | LimiterMiss::NoScope => {
                Some("the guide's page on `[limits]` says what the host has to provide")
            }
            LimiterMiss::Refused | LimiterMiss::Unanswered => None,
        }
    }
}

/// How many transient scopes this process has asked for, which is the second half of what makes
/// each one's unit name unique. See [`scope_prefix`] for the first half and why one is not enough.
static SCOPE_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The slug as a unit name can carry it: as given when it is already in the charset
/// [`super::naming::sanitize_label`] produces, which every caller hands over, and sanitized here
/// when it is not, so no slug can break the `--unit=` it is spliced into.
fn unit_slug(slug: &str) -> std::borrow::Cow<'_, str> {
    if slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        std::borrow::Cow::Borrowed(slug)
    } else {
        std::borrow::Cow::Owned(super::naming::sanitize_label(slug))
    }
}

/// The cage scopes a launcher that held this process's pid before it left behind, by name.
///
/// A scope systemd could not collect (see [`scope_prefix`]) keeps its name for good, and its name
/// ends on a pid the kernel hands out again. [`sweep_stale_scopes`] reclaims it only once that pid
/// is dead, and to a launcher that was handed the same pid it reads as its own and live. Read once,
/// before this process asks for a scope: only this process names scopes after its own pid, so
/// nothing found later can be another's.
fn left_under_this_pid() -> &'static std::collections::HashSet<String> {
    static LEFT: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    LEFT.get_or_init(|| {
        let pid = std::process::id();
        cage_scope_dirs()
            .iter()
            .filter_map(|dir| dir.file_name()?.to_str().map(str::to_owned))
            .filter(|name| scope_launcher_pid(name) == Some(pid))
            .collect()
    })
}

/// The next unit name in `seq` for `slug` under `pid` that is not one of `taken`.
fn free_scope_unit(
    slug: &str,
    pid: u32,
    taken: &std::collections::HashSet<String>,
    seq: &std::sync::atomic::AtomicU32,
) -> String {
    loop {
        let name = super::naming::scope_unit(
            slug,
            seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            pid,
        );
        if !taken.contains(&name) {
            return name;
        }
    }
}

/// The argv `systemd-run` is invoked with, up to and including the `--` that ends it: how a scope is
/// asked for, separate from whether one is worth asking for.
///
/// Split from [`Scope::wrapper`] so the two questions do not travel together. Whether any limit can
/// be applied here depends on a delegation root [`limiter`] looks for, and a host without one has
/// nothing to say about how the arguments past `--` are treated — which is what the dollar guard
/// asserts. Folded into one function, that guard could only run where limits were also available,
/// and it went silent on exactly the host whose launcher behaves differently.
fn scope_prefix(systemd_run: &Path, props: &[String], cage_slug: &str) -> Vec<OsString> {
    let mut prefix = vec![
        OsString::from("--user"),
        OsString::from("--scope"),
        // Quiet (no "Running scope as unit" banner) and collect the transient unit once
        // it reaches a terminal state, so repeated launches do not accumulate dead units.
        OsString::from("-q"),
        OsString::from("--collect"),
        // Name the scope after the cage so it reads legibly in `systemctl --user`,
        // `ps`, and `systemd-cgls` instead of the opaque `run-p<pid>-i<pid>.scope`
        // systemd would auto-assign. `systemd-run` fails a launch outright on a live
        // unit-name collision, so uniqueness is load-bearing, not cosmetic — and a slug
        // does not provide it: two cages of one project share one, and a single launcher
        // stands up many (the session's own, a task's, a pool install's, a build's, a
        // resolve command's, a plugin's), often within the same instant.
        //
        // So the name carries both discriminants, drawn here because this is the one
        // place a scope is asked for: the launcher's pid separates processes, and
        // [`SCOPE_SEQ`] separates the cages of one process.
        //
        // Uniqueness rests on those two facts and not on `--collect`, which reclaims a
        // name only once systemd considers the scope finished — and systemd learns that a
        // cgroup emptied through an inotify watch on it. A host with no watch descriptors
        // left never receives that notification: the scope stays `active running` with no
        // tasks in it, so there is no terminal state to collect and the name stays taken
        // for good. Reusing a name is therefore never safe on the strength of `--collect`.
        OsString::from(format!(
            "--unit={}",
            free_scope_unit(
                &unit_slug(cage_slug),
                std::process::id(),
                left_under_this_pid(),
                &SCOPE_SEQ,
            )
        )),
    ];
    // Say what to do with the dollars rather than assume it. `systemd-run` substitutes variable
    // references in the command line it is handed, against the **host's** environment, which would
    // rewrite a cage argument before bwrap ever saw it. Whether it does so with `--scope` is not a
    // fixed thing: systemd 254 made it an option and left it *off* for `--scope` "for backward
    // compatibility reasons", and a later systemd turned it on. A launch that doubles its dollars
    // to survive the substitution is therefore correct on exactly one of those, and broken on the
    // other, where a preamble arrives at the shell with `$$` still in it.
    //
    // Asking for it off makes the question moot: nothing substitutes, so nothing needs escaping.
    // Where the option does not exist the systemd predates it, and that is precisely the era whose
    // behaviour it was kept compatible with — no substitution with `--scope` — so passing the
    // arguments through untouched is right there too.
    if expansion_can_be_disabled(systemd_run) == Some(true) {
        prefix.push(OsString::from("--expand-environment=no"));
    }
    for p in props {
        prefix.push(OsString::from("-p"));
        prefix.push(OsString::from(p));
    }
    prefix.push(OsString::from("--"));
    prefix
}

/// Wrap a bwrap invocation in the resource-limit scope. Returns the program to run
/// and its full argument list (excluding `argv[0]`). With limits available the
/// program becomes `systemd-run` and bwrap is spliced in after `--`; otherwise the
/// pair is returned unchanged so the caller launches bwrap directly.
///
/// For a helper cage, which keeps the mandatory seccomp denylist: no leaf step is placed (see
/// [`cgroup_leaf_step`]). The launch whose cage may carry a relaxation takes its own decision
/// through [`Scope::decide`] with its layout.
pub(crate) fn wrap(
    bwrap: &Path,
    bwrap_argv: Vec<OsString>,
    limits: &Limits,
    cage_slug: &str,
) -> (PathBuf, Vec<OsString>) {
    Scope::decide(limits, None).wrap(bwrap, bwrap_argv, cage_slug)
}

/// The limit decision for one launch, taken once and read by everything that describes or builds
/// that launch: the in-cage contract names its properties, and [`Scope::wrap`] wraps the cage in
/// them.
///
/// Carried rather than re-asked because [`limiter`] reads the host each time it runs: a `PATH`
/// search, the delegated controllers, and on a host whose `systemd-run` candidate is refused, a line
/// naming the refusal. Asked once for the document and again for the argv, a launch would pay that
/// twice, and the two answers would agree only while nothing changed in between. Holding the
/// decision makes them one answer. A contract built from [`profile`] instead would announce a
/// ceiling on every host where `systemd-run`, the user session or a delegated controller is
/// missing, which are precisely the hosts where the cage runs **without** limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scope(Option<Limiter>);

impl Scope {
    /// Take the decision [`limiter`] takes, the one `doctor` reports too. `layout` is handed by
    /// the launch whose cage may carry a `[seccomp]` relaxation, and places the leaf step in its
    /// engine directory ([`cgroup_leaf_step`]); `None` places none.
    pub(crate) fn decide(limits: &Limits, layout: Option<&crate::store::Layout>) -> Self {
        Scope(limiter(limits, layout).ok())
    }

    /// The decision of a host with no limiter: the cage is run as composed, with no scope in front.
    /// For a test that runs the composed command and must not depend on this host's `systemd-run`.
    #[cfg(test)]
    pub(crate) fn unlimited() -> Self {
        Scope(None)
    }

    /// The unit properties this launch will carry, or empty when it carries none.
    pub(crate) fn properties(&self) -> &[String] {
        self.0.as_ref().map_or(&[], |l| l.props.as_slice())
    }

    /// Wrap a bwrap invocation in this scope, as [`wrap`] does for a decision it takes itself.
    pub(crate) fn wrap(
        &self,
        bwrap: &Path,
        bwrap_argv: Vec<OsString>,
        cage_slug: &str,
    ) -> (PathBuf, Vec<OsString>) {
        compose(self.wrapper(cage_slug), bwrap, bwrap_argv)
    }

    /// The `systemd-run` launcher and the argv prefix (ending with `--`) that wraps a
    /// command in a transient scope carrying the enforceable limits, or `None` when no
    /// limit can be applied on this host (graceful degradation).
    ///
    /// Nothing here is dollar-escaped, and nothing needs to be: every value in the prefix is built from
    /// a charset that cannot contain a `$` — [`super::naming::cage_slug`] sanitizes to `[a-z0-9-]`,
    /// [`unit_slug`] holds every slug to that charset, and a limit value has already passed [`is_valid_memory_value`] / [`is_valid_tasks_value`], neither of
    /// which admits one — while the command past `--` is protected by asking the launcher not to
    /// substitute at all.
    ///
    /// Where the leaf step was placed ([`cgroup_leaf_step`]), it follows the `--`, itself ending
    /// with a `--`, so the command it executes is the one the scope would otherwise have run.
    fn wrapper(&self, cage_slug: &str) -> Option<(PathBuf, Vec<OsString>)> {
        let limiter = self.0.as_ref()?;
        let mut prefix = scope_prefix(&limiter.systemd_run, &limiter.props, cage_slug);
        if let Some(leaf) = &limiter.leaf {
            prefix.push(leaf.as_os_str().to_owned());
            prefix.push(OsString::from("--"));
        }
        Some((limiter.systemd_run.clone(), prefix))
    }
}

/// The launcher pid encoded in a cage scope's unit name, or `None` when `name` is not one.
///
/// [`super::naming::scope_unit`] builds the name as `sbx-<slug>-<n>-<pid>.scope`, and a slug may
/// itself contain dashes and digits, so the pid is the segment after the **last** dash. Reading it
/// as a suffix instead would let `sbx-probe-342.scope` answer for pid 42, which would be enough for
/// [`sweep_stale_scopes`] to stop a live cage.
pub(crate) fn scope_launcher_pid(name: &str) -> Option<u32> {
    name.strip_prefix("sbx-")?
        .strip_suffix(".scope")?
        .rsplit_once('-')?
        .1
        .parse()
        .ok()
}

/// This user's own slice — the root every scope walk starts from.
///
/// `/sys/fs/cgroup/user.slice` is the parent of *every* logged-in user's slice and is world-readable
/// on a normal systemd host, so a walk rooted there returns other uids' cage scopes alongside this
/// one's. That matters because both consumers of [`cage_scope_dirs`] read a directory and then act
/// through *this* user's manager: [`sweep_stale_scopes`] decides reclaimability from a
/// `cgroup.procs` it found and then issues `systemctl --user stop <name>`, and the teardown's member
/// lookup takes every directory whose name embeds the target pid and treats their `cgroup.procs` as
/// the cage's members. Scope names are not unique across users — they are derived from a project
/// slug and a launcher pid, both of which two users can share — so a foreign directory answering for
/// a local unit is a decision read from one uid's cgroup and applied to another's.
fn user_slice_root(uid: u32) -> PathBuf {
    PathBuf::from(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice"))
}

/// Every cage scope's cgroup directory under this user's slice.
///
/// The user manager decides where it registers a scope — under `user@<uid>.service/app.slice/` for a
/// desktop session, elsewhere for a login session — so the walk starts at this user's slice rather
/// than assuming a path below it. See [`user_slice_root`] for why the *user's* slice and not the
/// common parent. A cage scope is a leaf here: nothing below one is another cage's scope, so the
/// walk does not descend into it. Unreadable directories are skipped rather than aborting the walk,
/// since every consumer is best-effort and a partial view does less than the whole, never something
/// wrong.
pub(crate) fn cage_scope_dirs() -> Vec<PathBuf> {
    // SAFETY: `getuid` always succeeds and only reads the caller's id.
    cage_scope_dirs_under(&user_slice_root(unsafe { libc::getuid() }))
}

/// The walk [`cage_scope_dirs`] performs, against an explicit root so the tree-shape rules — a cage
/// scope is a leaf, an unreadable directory is skipped — are exercised without a real cgroupfs.
fn cage_scope_dirs_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            // The entry's own type, not what it points at: a link is never walked into, so the walk
            // stays inside the tree it was handed and cannot go round a loop.
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let path = entry.path();
            let is_cage_scope = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| scope_launcher_pid(n).is_some());
            if is_cage_scope {
                found.push(path);
            } else {
                stack.push(path);
            }
        }
    }
    found
}

/// The most cgroups [`subtree_procs`] reads below one scope before it stops and reports the read as
/// incomplete. A launch places its cage one level below the scope; anything deeper was made by the
/// cage itself, and a cage able to create cgroups can create them faster than a walk reads them, so
/// the walk is bounded rather than left to the size of a tree the workload chose.
const SUBTREE_CGROUP_CAP: usize = 4096;

/// The pids of `scope`'s cgroup and of every cgroup below it, as one `cgroup.procs`-shaped text,
/// and whether every one of those cgroups was read.
///
/// A scope's own `cgroup.procs` names only the processes placed in that cgroup itself, not those in
/// cgroups below it. The session's cage starts one level down ([`cgroup_leaf_step`]), and a cage
/// whose seccomp relaxation lets it mount a cgroup2 filesystem can create cgroups below its own and
/// move into them. A reader of the scope's file alone would see an empty cage in both cases, so
/// every member reader goes through this walk.
///
/// The walk is iterative, does not follow links, and stops at [`SUBTREE_CGROUP_CAP`] directories:
/// the part of the tree below the scope is written by the workload. `None` when the scope's own file
/// cannot be read, so a vanished or unreadable scope keeps the meaning it has for every caller. An
/// unreadable cgroup further down, or a walk cut at the cap, yields what was read with `false`, so a
/// caller deciding to reclaim can refuse an incomplete view while a teardown still acts on the
/// processes it did find.
pub(crate) fn subtree_procs(scope: &Path) -> Option<(String, bool)> {
    subtree_procs_within(scope, SUBTREE_CGROUP_CAP)
}

/// [`subtree_procs`], stopped at `cap` directories.
fn subtree_procs_within(scope: &Path, cap: usize) -> Option<(String, bool)> {
    let mut procs = std::fs::read_to_string(scope.join("cgroup.procs")).ok()?;
    let mut complete = true;
    let mut stack = vec![scope.to_path_buf()];
    let mut read = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            complete = false;
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if read == cap {
                return Some((procs, false));
            }
            read += 1;
            let path = entry.path();
            match std::fs::read_to_string(path.join("cgroup.procs")) {
                Ok(more) => {
                    procs.push('\n');
                    procs.push_str(&more);
                }
                Err(_) => complete = false,
            }
            stack.push(path);
        }
    }
    Some((procs, complete))
}

/// What a cage scope's cgroup holds, reduced to the three shapes the reclaim decision turns on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Occupancy {
    /// Nothing at all: the cage is over.
    Empty,
    /// One cage init that never forked a payload — bubblewrap's own setup was cut short, so
    /// nothing ever ran here and nothing ever will.
    Stillborn,
    /// A cage whose init has lost its bubblewrap monitor: the init's parent is not in this cgroup.
    ///
    /// A live cage always holds its monitor. The outer bwrap is the process the scope was created
    /// for — `systemd-run --scope` execs it in place, through the leaf step where one was placed —
    /// and it waits on the init for as long as the init lives, so the init's parent is inside the
    /// scope's subtree, the set this reads ([`subtree_procs`]). An init whose parent is outside it
    /// has been reparented to the user's subreaper: its monitor died while the init was still
    /// setting up, before the init re-armed its own parent-death signal, and the payload runs on
    /// with no one to stop it — held open, for one, by the egress forwarder long after the command
    /// has exited. Read from the processes themselves rather than from the launcher's pid, so it
    /// does not depend on which pid namespace the reader shares with the launcher.
    Unmonitored,
    /// Anything else, every unreadable case included.
    Running,
}

/// The sweep's verdict on one cage scope: reclaimable only once its launcher is gone and the whole
/// subtree holds nothing running. The cgroup is read only when the launcher is known gone.
fn reclaimable_scope(scope: &Path, launcher_alive: bool, proc_root: &Path) -> bool {
    let held = if launcher_alive {
        Occupancy::Running
    } else {
        scope_occupancy(scope, proc_root)
    };
    is_reclaimable(launcher_alive, held)
}

/// What the whole of a cage scope holds, read through [`subtree_procs`]. A scope that cannot be read,
/// or whose subtree was read only in part, answers [`Occupancy::Running`]: the sweep reclaims on
/// this answer, and a process it did not see may be a live cage.
fn scope_occupancy(scope: &Path, proc_root: &Path) -> Occupancy {
    match subtree_procs(scope) {
        Some((procs, true)) => occupancy(&procs, proc_root),
        _ => Occupancy::Running,
    }
}

/// Classify what a `cgroup.procs` holds, reading each pid's facts under `proc_root`.
///
/// The root is a parameter so the classification is exercised against a written tree rather than
/// only against the host's `/proc`, the way [`cage_scope_dirs_under`] takes its own root.
fn occupancy(procs: &str, proc_root: &Path) -> Occupancy {
    let pids: Vec<&str> = procs.split_whitespace().collect();
    match pids.as_slice() {
        [] => Occupancy::Empty,
        [pid] if is_childless_cage_init(pid, proc_root) => Occupancy::Stillborn,
        _ if lost_its_monitor(&pids, proc_root) => Occupancy::Unmonitored,
        _ => Occupancy::Running,
    }
}

/// Whether the cgroup holding `pids` has exactly one cage init, and that init's parent is outside
/// the cgroup (see [`Occupancy::Unmonitored`]).
///
/// Every process is read, and any read that fails answers `false`: the caller reclaims what this
/// returns true for, so a process that cannot be looked at keeps the cage. More than one init is a
/// shape no launch makes, and is left alone like every shape this does not claim to understand.
fn lost_its_monitor(pids: &[&str], proc_root: &Path) -> bool {
    // Compared as numbers, so the answer does not rest on two files spelling a pid alike.
    let Some(members) = pids
        .iter()
        .map(|p| p.parse::<u32>().ok())
        .collect::<Option<Vec<u32>>>()
    else {
        return false;
    };
    let mut inits = 0usize;
    for pid in pids {
        let Ok(status) = crate::session::proc_text(proc_root.join(pid).join("status")) else {
            return false;
        };
        if !leads_a_pid_namespace(&status) {
            continue;
        }
        let Some(parent) = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|p| p.trim().parse::<u32>().ok())
        else {
            return false;
        };
        if members.contains(&parent) {
            return false;
        }
        inits += 1;
    }
    inits == 1
}

/// Whether a `/proc/<pid>/status` describes the init of a nested pid namespace: `NSpid` lists one
/// id per namespace the process is visible in, so an init lists more than one and its innermost
/// is `1`, where an ordinary process lists a single id.
fn leads_a_pid_namespace(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))
        .is_some_and(|ids| {
            let ids: Vec<&str> = ids.split_whitespace().collect();
            ids.len() > 1 && ids.last() == Some(&"1")
        })
}

/// Whether `pid` leads a nested pid namespace and has no child.
///
/// Both facts come from `/proc`, and each is chosen for what it cannot get wrong. `NSpid` lists one
/// id per namespace a process is visible in, so a cage init lists more than one and its innermost
/// is `1`; an ordinary process lists a single id. That is the distinction, rather than `comm`,
/// which would answer differently the moment bubblewrap is shipped under another name. `children`
/// crosses the namespace boundary — a running cage's init lists its payload there when the file is
/// read from the host — so an init with no child is one that never reached the point of forking a
/// payload.
///
/// Every read that fails answers `false`, a kernel built without `CONFIG_PROC_CHILDREN` included:
/// the caller reclaims what this returns true for, so silence must never read as emptiness.
fn is_childless_cage_init(pid: &str, proc_root: &Path) -> bool {
    let dir = proc_root.join(pid);
    let Ok(status) = crate::session::proc_text(dir.join("status")) else {
        return false;
    };
    if !leads_a_pid_namespace(&status) {
        return false;
    }
    // One `children` file per thread, and every one of them has to be both readable and empty.
    let Ok(threads) = std::fs::read_dir(dir.join("task")) else {
        return false;
    };
    let mut read_one = false;
    for thread in threads {
        // A thread that cannot be listed is one whose children go unread, so it keeps the cage.
        let Ok(thread) = thread else {
            return false;
        };
        let Ok(children) = std::fs::read_to_string(thread.path().join("children")) else {
            return false;
        };
        if !children.trim().is_empty() {
            return false;
        }
        read_one = true;
    }
    read_one
}

/// Whether a cage scope can be reclaimed: its launcher is gone **and** nothing under it can still
/// be running.
///
/// Both halves are required, and which way each one fails is the whole safety argument. A live
/// launcher means a cage is running or starting under this scope, and a starting one has a
/// momentarily empty cgroup — between the unit's creation and bwrap being moved into it — so the pid
/// is what covers that window. A cgroup that lists a running process means the cage outlived its
/// launcher (it was reparented), and that is a live cage whatever the pid segment says.
///
/// [`Occupancy::Stillborn`] and [`Occupancy::Unmonitored`] are the occupied shapes that are
/// nevertheless reclaimable. The first is not a cage: bubblewrap's parent-death signal does not survive the `clone` that creates the
/// cage init, and the init re-arms it only at the end of its own setup, so a launcher that dies
/// inside that window leaves an init blocked on a handshake that will never come. It holds no
/// payload and can reach none. The second is a cage that got past that handshake and lost its
/// monitor before re-arming the signal: it runs on, and nothing that supervised it is left.
///
/// An unreadable cgroup answers [`Occupancy::Running`]: leave an orphan behind rather than risk a
/// live cage.
fn is_reclaimable(launcher_alive: bool, occupancy: Occupancy) -> bool {
    !launcher_alive && occupancy != Occupancy::Running
}

/// Stop the cage scopes left behind by launches that are over — best-effort, once per process,
/// before this one creates a scope of its own.
///
/// systemd normally collects a transient scope unaided: it watches the scope's cgroup with inotify
/// and reclaims the unit once the cgroup empties. Installing that watch can fail (the session's
/// inotify budget is shared with every other watcher on the host), and systemd treats the failure as
/// non-fatal. The notification then never arrives, so the scope stays `active running` over an empty
/// cgroup with no path to a terminal state — which also means `--collect` has nothing to collect.
/// Those units accumulate for the life of the session, and each one is walked again by every
/// consumer of [`cage_scope_dirs`], including the teardown's member lookup. This sweep is the
/// fallback for that case and for any other reason a scope outlives its cage.
///
/// The second case it answers is a scope that is *not* empty and is over all the same: a launcher
/// killed while bubblewrap was still building the cage leaves an init that will wait forever, or,
/// a moment later in the same setup, a cage running with no monitor and no supervisor, which
/// nothing else ever collects. [`Occupancy`] is where those shapes are told apart from a cage that
/// is genuinely running.
///
/// [`is_reclaimable`] holds the decision and fails toward leaving an orphan. The launcher pid is
/// checked first so a scope belonging to a live launcher is never even read. The stop is
/// `--no-block`, so finding a large backlog does not delay the launch behind it.
pub(crate) fn sweep_stale_scopes() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // An untrusted match is skipped for a later sound one. Nothing usable leaves the stale
        // scopes in place, which is already this sweep's answer on a host without systemd.
        let Some(systemctl) = crate::store::find_trusted_on_path("systemctl") else {
            return;
        };
        let stale: Vec<OsString> = cage_scope_dirs()
            .into_iter()
            .filter_map(|dir| {
                let name = dir.file_name()?.to_str()?.to_string();
                let alive = crate::session::pid_is_live(scope_launcher_pid(&name)?);
                reclaimable_scope(&dir, alive, Path::new("/proc")).then(|| OsString::from(name))
            })
            .collect();
        if stale.is_empty() {
            return;
        }
        // Bounded: `--no-block` spares the wait for the stop jobs, not the one for the manager to
        // take the request, and this runs on the launch path.
        let _ = super::resolver::output_within(
            std::process::Command::new(systemctl)
                .args(["--user", "stop", "--no-block"])
                .args(&stale),
            SWEEP_DEADLINE,
            "`systemctl --user stop`",
        );
    });
}

/// How long [`sweep_stale_scopes`] waits for the manager to take its stop request.
const SWEEP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long [`expansion_can_be_disabled`] waits for `systemd-run --help`.
const HELP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long `doctor`'s live scope ([`probe`]) may take before it is reported unverified.
const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether this `systemd-run` understands `--expand-environment=`, probed once per process, or
/// `None` when it could not be asked ([`help_offers_expansion`]).
///
/// Asked of the binary rather than derived from a version number, because a version is a second
/// source of truth that can disagree with the program actually on `PATH` — a backport, a container
/// image, a `systemd-run` provided by nix. Reasoning about behaviour from a version is what made a
/// launch depend on a default that is not the same everywhere.
fn expansion_can_be_disabled(systemd_run: &Path) -> Option<bool> {
    static PROBED: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    *PROBED.get_or_init(|| help_offers_expansion(systemd_run, HELP_DEADLINE))
}

/// What `systemd-run --help` says about `--expand-environment=`, waited for no longer than
/// `deadline`.
///
/// Bounded, because the probe runs on the launch path and a launcher that does not answer its own
/// `--help` would otherwise hold the launch with it. A launcher that did not answer, or whose
/// `--help` failed, is `None`, not
/// an old one: reading it as old would leave the flag off, and a launcher that substitutes then
/// writes the host's environment into the cage's arguments. [`limiter`] declines to wrap instead.
fn help_offers_expansion(systemd_run: &Path, deadline: std::time::Duration) -> Option<bool> {
    let out = super::resolver::output_within(
        std::process::Command::new(systemd_run).arg("--help"),
        deadline,
        "`systemd-run --help`",
    )
    .ok()
    .filter(|out| out.status.success())?;
    Some(
        String::from_utf8_lossy(&out.stdout).contains("--expand-environment")
            || String::from_utf8_lossy(&out.stderr).contains("--expand-environment"),
    )
}

/// Pure composition of a launch from an optional scope wrapper: with `Some` the
/// program becomes the launcher and bwrap is spliced in after its prefix;
/// with `None` (limits unavailable) the bwrap invocation is returned unchanged.
///
/// Split out from [`wrap`] so the host-independent degraded branch is testable.
///
/// Neither branch touches a dollar. The degraded one execs bwrap directly, with nothing in between
/// to interpret one; the wrapped one asks the launcher not to substitute at all
/// ([`expansion_can_be_disabled`]), so an argument reaches bwrap as it was written. Escaping here
/// instead — doubling each `$` for the launcher to undo — is what an earlier version did, and it
/// bound every launch to a systemd default that is not the same on every host.
fn compose(
    wrapper: Option<(PathBuf, Vec<OsString>)>,
    bwrap: &Path,
    bwrap_argv: Vec<OsString>,
) -> (PathBuf, Vec<OsString>) {
    match wrapper {
        Some((launcher, mut argv)) => {
            argv.push(bwrap.as_os_str().to_owned());
            argv.extend(bwrap_argv);
            (launcher, argv)
        }
        None => (bwrap.to_path_buf(), bwrap_argv),
    }
}

/// What `doctor` reports about resource limiting: the properties that would be
/// applied and whether a real transient scope carrying them launched.
pub(crate) struct LimitReport {
    /// The enforceable unit properties (e.g. `TasksMax=16384`), empty if none.
    pub(crate) properties: Vec<String>,
    /// A live `systemd-run` scope with those properties ran a trivial command.
    pub(crate) verified: bool,
    /// Why limits are unavailable or unverified, when they are; or, with `verified`, why the cage
    /// would run in the scope's own cgroup rather than below it (see [`cgroup_leaf_step`]).
    pub(crate) note: Option<String>,
    /// What would make limits available, when the host lacks what they need.
    pub(crate) remedy: Option<&'static str>,
}

/// Probe resource limiting by actually launching a trivial transient scope with
/// the enforceable properties — the conclusive check, matching how the security
/// boundary is decided by a live launch rather than inferred. Never fails: an
/// unavailable or non-working limiter is reported, not raised.
pub(crate) fn probe(limits: &Limits, layout: Option<&crate::store::Layout>) -> LimitReport {
    // The verdict comes from the same `limiter()` decision a launch takes, so the
    // report cannot drift from reality; only when limits *would* be applied does
    // the live scope confirm they actually work. Passing the effective `limits`
    // means the live scope also validates a config override, surfacing a bad value
    // in `doctor` rather than at a launch.
    let limiter = match limiter(limits, layout) {
        Ok(limiter) => limiter,
        // Four ways to arrive here and the note must not collapse them, but the distinction is
        // `limiter`'s to make: it already searched, and it already reported any refusal.
        Err(miss) => {
            return LimitReport {
                properties: Vec::new(),
                verified: false,
                note: Some(miss.note().into()),
                remedy: miss.remedy(super::host_is_wsl()),
            };
        }
    };

    let mut cmd = std::process::Command::new(&limiter.systemd_run);
    cmd.args(["--user", "--scope", "-q", "--collect"]);
    for p in &limiter.props {
        cmd.arg("-p").arg(p);
    }
    cmd.arg("--");
    // Through the leaf step when a launch would take it, so the line reports the step too: it moves
    // itself, then runs the launcher's own `--version`, an absolute program that answers without
    // reaching the manager. A move that failed is said on stderr under the step's name.
    match &limiter.leaf {
        Some(leaf) => {
            cmd.arg(leaf)
                .arg("--")
                .arg(&limiter.systemd_run)
                .arg("--version");
        }
        None => {
            cmd.arg("true");
        }
    }
    // Bounded, so a manager that never answers is a line in the report rather than a `doctor` that
    // never returns.
    live_scope_report(
        limiter.props,
        limiter.leaf.is_some(),
        super::resolver::output_within(&mut cmd, PROBE_DEADLINE, "`systemd-run --scope`"),
    )
}

/// What `doctor` reports for the live scope [`probe`] asked for, given how `systemd-run` ended.
///
/// The run's stderr is captured to bound it, so a refusal quotes what `systemd-run` said, folded to
/// one line, rather than leaving the reader with no cause.
fn live_scope_report(
    properties: Vec<String>,
    leaf_placed: bool,
    ran: std::io::Result<std::process::Output>,
) -> LimitReport {
    match ran {
        Ok(out) if out.status.success() => {
            let said = super::resolver::one_line(&out.stderr);
            let note = if !leaf_placed {
                Some(LEAF_ABSENT.to_string())
            } else if said.contains(LEAF_SAYS) {
                Some(said)
            } else {
                None
            };
            LimitReport {
                properties,
                verified: true,
                note,
                remedy: None,
            }
        }
        Ok(out) => {
            let said = super::resolver::one_line(&out.stderr);
            LimitReport {
                properties,
                verified: false,
                note: Some(if said.is_empty() {
                    "systemd-run could not create a limited scope".to_string()
                } else {
                    format!("systemd-run could not create a limited scope: {said}")
                }),
                remedy: None,
            }
        }
        Err(e) => LimitReport {
            properties,
            verified: false,
            note: Some(format!("systemd-run failed to run: {e}")),
            remedy: None,
        },
    }
}

/// The prefix the leaf step writes its stderr lines under, which is how [`live_scope_report`] tells
/// a move that failed from a step that ran clean.
const LEAF_SAYS: &str = "sbx-cgroup-leaf:";

/// What `doctor` says when the leaf step could not be placed.
const LEAF_ABSENT: &str = "the cage runs in its scope's own cgroup, where a cage allowed to mount \
     can change its limits: the leaf step could not be placed in the engine directory";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::process::Command;

    /// What the in-cage contract names is what a launch will really carry, never the profile it
    /// would like to.
    ///
    /// Two properties, and the host decides which of them is the interesting one. Nothing named
    /// may be absent from the profile, on any host. And on a host that applies no limit at all,
    /// or one whose memory controller is not delegated, the answer shrinks with the posture:
    /// reading `profile` instead would write a ceiling into the document of a cage that has
    /// none, which is the false fact that document exists to prevent.
    ///
    /// The equality with `doctor`'s own answer pins the wiring rather than a behaviour: both read
    /// [`limiter`] today, and the assertion is what fails the day one of them is rewired to ask a
    /// different question, which is how the contract and the report would come to describe the
    /// same cage differently.
    #[test]
    fn the_properties_the_contract_names_are_the_ones_a_launch_would_carry() {
        let limits = Limits::default();
        let named = Scope::decide(&limits, None).properties().to_vec();
        if named.is_empty() {
            skip_incapable!("no limit is applied on this host: there is none to name");
            return;
        }
        let asked: Vec<String> = profile(&limits).into_iter().map(|(_, p)| p).collect();
        for prop in &named {
            assert!(
                asked.contains(prop),
                "{prop} is not one the profile asks for"
            );
        }
        assert_eq!(
            named,
            probe(&limits, None).properties,
            "the contract and `doctor` read the same decision"
        );
    }

    #[test]
    fn the_profile_throttles_then_caps_memory_and_bounds_tasks() {
        let p = profile(&Limits::default());
        // Memory is both throttled (high) and hard-capped (max); tasks are bounded.
        assert!(
            p.iter()
                .any(|(c, v)| *c == "memory" && v.starts_with("MemoryHigh="))
        );
        assert!(
            p.iter()
                .any(|(c, v)| *c == "memory" && v.starts_with("MemoryMax="))
        );
        assert!(
            p.iter()
                .any(|(c, v)| *c == "pids" && v.starts_with("TasksMax="))
        );
    }

    /// A caller outside the user's slice still reaches the manager's delegation root.
    ///
    /// WSL2 places every process launched through `wsl.exe` under `/init.scope`, a cgroup carrying
    /// neither `/user@` nor this user's slice, so [`delegation_root`] finds no root to read there.
    /// That host's `systemd-run --user` nevertheless creates a scope under `user@<uid>.service` and
    /// accepts the limit properties, with `cpu`, `memory` and `pids` all delegated.
    ///
    /// Reading nothing is therefore not the same as having nothing delegated. Taken for it, every
    /// cage launched under WSL2 would run uncapped on a host that would have enforced the caps.
    #[test]
    fn a_caller_outside_the_user_slice_still_names_the_canonical_delegation_root() {
        // The WSL2 shape: launched through `wsl.exe`, outside the user slice entirely.
        assert_eq!(
            controller_source("/init.scope", 1000),
            "/user.slice/user-1000.slice/user@1000.service"
        );
        // The two shapes `delegation_root` already answered are untouched by the fallback.
        assert_eq!(
            controller_source(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope",
                1000
            ),
            "/user.slice/user-1000.slice/user@1000.service"
        );
        assert_eq!(
            controller_source("/user.slice/user-1000.slice/session-5.scope", 1000),
            "/user.slice/user-1000.slice/user@1000.service"
        );
        // A caller under another user's slice names its OWN manager, never the other user's: the
        // path is built from the running uid, so it cannot cross the uid boundary. A terminal of
        // that user's desktop, which `su` was run in, is inside their manager's service tree.
        for theirs in [
            "/user.slice/user-42.slice/session-1.scope",
            "/user.slice/user-42.slice/user@42.service/app.slice/x.scope",
        ] {
            assert_eq!(
                controller_source(theirs, 1000),
                "/user.slice/user-1000.slice/user@1000.service",
                "{theirs}"
            );
        }
    }

    #[test]
    fn delegation_root_covers_the_session_scope_not_only_the_service_tree() {
        // A desktop terminal already inside the user manager's service tree: its own service is root.
        assert_eq!(
            delegation_root(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope",
                1000
            )
            .as_deref(),
            Some("/user.slice/user-1000.slice/user@1000.service")
        );
        // Under a cgroup of its own, as in a container that runs systemd, it is named where it is
        // rather than at the path it has on a host.
        let inside = "/machine.slice/box.scope/user.slice/user-1000.slice/user@1000.service";
        assert_eq!(
            delegation_root(&format!("{inside}/app.slice/x.scope"), 1000).as_deref(),
            Some(inside)
        );
        // An SSH/TTY login session is a SIBLING of user@<uid>.service with no `/user@` of its own —
        // the canonical service path is derived from the uid so the limits are not silently dropped.
        assert_eq!(
            delegation_root("/user.slice/user-1000.slice/session-5.scope", 1000).as_deref(),
            Some("/user.slice/user-1000.slice/user@1000.service")
        );
        // A cgroup outside this user's slice has no user manager to delegate.
        assert_eq!(delegation_root("/system.slice/sshd.service", 1000), None);
        assert_eq!(
            delegation_root("/user.slice/user-42.slice/session-1.scope", 1000),
            None
        );
    }

    #[test]
    fn an_override_replaces_the_matching_default_and_leaves_the_rest() {
        // A partial override: only the memory ceiling and task cap are set, so the throttle
        // threshold keeps its default. This is the per-field model — a set field wins, an unset
        // one is untouched.
        let limits = Limits {
            memory_high: None,
            memory_max: Some("16G".to_string()),
            tasks_max: Some("8192".to_string()),
        };
        let p = profile(&limits);
        assert!(
            p.contains(&("memory", format!("MemoryHigh={MEMORY_HIGH}"))),
            "the unset throttle keeps its default: {p:?}"
        );
        assert!(
            p.contains(&("memory", "MemoryMax=16G".to_string())),
            "the ceiling is overridden: {p:?}"
        );
        assert!(
            p.contains(&("pids", "TasksMax=8192".to_string())),
            "the task cap is overridden: {p:?}"
        );
    }

    #[test]
    fn effective_values_report_override_versus_default() {
        let default = Limits::default();
        assert_eq!(default.memory_high(), (MEMORY_HIGH.to_string(), false));
        assert_eq!(default.memory_max(), (MEMORY_MAX.to_string(), false));
        assert_eq!(default.tasks_max(), (TASKS_MAX.to_string(), false));

        let custom = Limits {
            memory_high: None,
            memory_max: Some("16G".to_string()),
            tasks_max: Some("8192".to_string()),
        };
        // The unset field reads as the default (not overridden); the set ones as their override.
        assert_eq!(custom.memory_high(), (MEMORY_HIGH.to_string(), false));
        assert_eq!(custom.memory_max(), ("16G".to_string(), true));
        assert_eq!(custom.tasks_max(), ("8192".to_string(), true));
    }

    #[test]
    fn the_value_validators_accept_systemd_forms_and_reject_the_rest() {
        // Memory: infinity, bounded percentages, and decimal byte sizes with an uppercase
        // base-1024 suffix.
        for ok in [
            "infinity",
            "1%",
            "80%",
            "100%",
            "12.5%",
            "2M",
            "2G",
            "2T",
            "1P",
            "1E",
            "1024K",
            "2.5G",
            "2147483648",
            "33.33%",
            "0.5%",
            "1.5",
            "0.001K",
            "15E",
            "14.5E",
            "15.0E",
            "09G",
        ] {
            assert!(is_valid_memory_value(ok), "memory should accept `{ok}`");
        }
        // Rejected: a `B` suffix, lowercase, an `i` suffix, an out-of-range or zero percentage,
        // whitespace, a bare suffix, and an empty value.
        for bad in [
            "2GB",
            "2MB",
            "2B",
            "2g",
            "2Gi",
            "0%",
            "150%",
            "%",
            "G",
            "",
            "2 G",
            " 2G",
            "80 %",
            "infinity ",
            "-5",
            "2.",
            // More decimals than systemd counts, and a leading zero it reads as octal.
            "33.333%",
            "0.001%",
            "08%",
            "010%",
            // Less than a byte.
            "0",
            "0K",
            "0.0G",
            "0.5",
            "0.0001K",
            // Past what a `u64` of bytes holds, the fraction counted for a whole unit.
            "15.5E",
            "16E",
            "16383.5P",
            "18446744073709551615",
            "0.50000000000000000000G",
        ] {
            assert!(!is_valid_memory_value(bad), "memory should reject `{bad}`");
        }

        // Tasks: infinity or a positive integer. Never `0`, a percentage (deliberately
        // unsupported), a suffix, a minus sign, a decimal, whitespace, or a leading zero, which
        // systemd reads as octal.
        for ok in ["infinity", "1", "+12", "8192", "16384"] {
            assert!(is_valid_tasks_value(ok), "tasks should accept `{ok}`");
        }
        for bad in [
            "0", "50%", "100%", "150%", "8K", "-5", "8 ", "", "1.5", "010", "+010", "08", "+0",
            "++1",
        ] {
            assert!(!is_valid_tasks_value(bad), "tasks should reject `{bad}`");
        }
    }

    #[test]
    fn a_bare_small_memory_integer_is_flagged_but_units_and_percentages_are_not() {
        // The `memory_max = 90` footgun: a bare integer below 1 MiB is almost certainly a
        // percentage missing its `%`, so it is flagged for the config layer to drop.
        for flagged in ["90", "0", "1", "1048575", "0.8", "1.5", "80.0"] {
            assert!(
                is_bare_byte_count_below_floor(flagged),
                "`{flagged}` should be flagged as a likely typo"
            );
        }
        // A deliberate unit, a percentage, `infinity`, or a byte count at/above the floor is never
        // flagged — only a bare small number is.
        for ok in [
            "1048576", "2097152", "64K", "16G", "90%", "infinity", "2.5G",
        ] {
            assert!(
                !is_bare_byte_count_below_floor(ok),
                "`{ok}` must not be flagged"
            );
        }
    }

    #[test]
    fn properties_are_filtered_to_delegated_controllers() {
        let defaults = Limits::default();
        // Only `pids` delegated → only the task cap survives.
        let only_pids = enforceable_properties(&["pids".to_string()], &defaults);
        assert_eq!(only_pids, vec![format!("TasksMax={TASKS_MAX}")]);

        // Only `memory` delegated → both memory properties, no task cap.
        let only_mem = enforceable_properties(&["memory".to_string()], &defaults);
        assert_eq!(
            only_mem,
            vec![
                format!("MemoryHigh={MEMORY_HIGH}"),
                format!("MemoryMax={MEMORY_MAX}"),
            ]
        );

        // Nothing delegated → nothing enforceable (graceful degradation).
        assert!(enforceable_properties(&[], &defaults).is_empty());
    }

    #[test]
    fn compose_is_identity_when_no_scope_is_available() {
        // The degraded branch: limits unavailable → bwrap is launched unchanged. The dollar-carrying
        // argument is the load-bearing case: nothing sits between here and bwrap to interpret it, so
        // escaping it would deliver literal doubled dollars to the cage.
        let bwrap = Path::new("/usr/bin/bwrap");
        let argv = vec![
            OsString::from("--unshare-all"),
            OsString::from("--setenv"),
            OsString::from("X"),
            OsString::from("${HOME}"),
            OsString::from("/bin/sh"),
        ];
        let (prog, full) = compose(None, bwrap, argv.clone());
        assert_eq!(prog, bwrap.to_path_buf());
        assert_eq!(full, argv);
    }

    #[test]
    fn neither_branch_rewrites_a_dollar_in_the_program_or_its_arguments() {
        // Composition hands every byte through as written, program and arguments alike: the wrapped
        // branch keeps the launcher from substituting rather than pre-escaping for it, so what is
        // composed and what bwrap receives are one form.
        let bwrap = Path::new("/opt/pre$fix/bwrap");
        let argv = vec![
            OsString::from("--setenv"),
            OsString::from("X"),
            OsString::from("${HOME}"),
            OsString::from("--bind"),
            OsString::from("/data/a$b"),
            OsString::from("/bin/sh"),
        ];
        let prefix = vec![OsString::from("--scope"), OsString::from("--")];
        let (_prog, full) = compose(
            Some((PathBuf::from("/usr/bin/systemd-run"), prefix)),
            bwrap,
            argv,
        );
        let marker = full.iter().position(|a| a == "--").expect("a -- marker");
        assert_eq!(
            full[marker + 1],
            OsString::from("/opt/pre$fix/bwrap"),
            "the program keeps its single dollar"
        );
        assert_eq!(
            &full[marker + 2..],
            &[
                OsString::from("--setenv"),
                OsString::from("X"),
                OsString::from("${HOME}"),
                OsString::from("--bind"),
                OsString::from("/data/a$b"),
                OsString::from("/bin/sh"),
            ][..]
        );
    }

    /// An argument carrying a dollar must reach the program byte-identical, or cage arguments are
    /// silently rewritten on their way in.
    ///
    /// Driven through the production composition — [`Scope::wrapper`] builds the prefix and
    /// [`compose`] splices the command in — rather than through an invocation assembled here. They
    /// have to be the same one: a hand-written prefix goes on agreeing with itself while the launch
    /// it stands for breaks, and a doubled dollar would then go unseen on every host whose launcher
    /// does not undo the doubling.
    ///
    /// Skips (does not fail) where no user session can create a scope, so it is silent on a
    /// headless host yet has teeth on a session.
    #[test]
    fn a_dollar_argument_reaches_the_program_verbatim() {
        let Some(printf) = crate::pathfind::find_on_path("printf") else {
            skip_incapable!("skipping dollar test: no printf on PATH");
            return;
        };
        let Some(systemd_run) = crate::pathfind::find_on_path("systemd-run") else {
            skip_incapable!("skipping dollar test: no systemd-run on PATH");
            return;
        };
        // The production invocation, with no limit properties: what is under test is how the
        // arguments past `--` are treated, and that does not depend on whether this host delegates
        // a controller. Going through `Scope::wrapper` instead would tie the guard to a delegation
        // root, and it would fall silent on precisely the hosts whose launcher differs.
        let run = |slug: &str, args: &[&str]| -> Option<std::process::Output> {
            let prefix = scope_prefix(&systemd_run, &[], slug);
            let mut argv: Vec<OsString> = vec![OsString::from("%s\n")];
            argv.extend(args.iter().map(|a| OsString::from(*a)));
            let (prog, argv) = compose(Some((systemd_run.clone(), prefix)), &printf, argv);
            Command::new(prog)
                .args(argv)
                .output()
                .ok()
                .filter(|o| o.status.success())
        };
        // A baseline scope must work here, or there is no usable session — then a failure would be
        // the host rather than a drift in what reaches the program, so skip. Its own slug, because
        // a scope is named after the launcher pid and both calls come from this one process.
        if run("dollar-baseline", &["baseline"]).is_none() {
            skip_incapable!("skipping dollar test: cannot create a user scope here");
            return;
        }

        let raw = ["${v%/}", "$HOME", "a$b", "plain"];
        let out = run("dollar-probe", &raw).expect("the scope launches");
        let got: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        let want: Vec<String> = raw.iter().map(|s| s.to_string()).collect();
        assert_eq!(got, want, "arguments must arrive unchanged");
    }

    /// A cage starts in a cgroup strictly below the scope that carries its limits.
    ///
    /// bubblewrap roots the cage's cgroup namespace at the cgroup it starts in. Started in the
    /// scope's own cgroup, a cage whose seccomp relaxation lets it create a user namespace and mount
    /// can mount a cgroup2 filesystem showing that cgroup and write `max` over `memory.max` and
    /// `pids.max`: the files belong to the uid its nested namespace maps to root. Started below it,
    /// the files holding the limits are outside every view the cage can mount.
    ///
    /// Driven through [`Scope::decide`] with a layout, the decision the launch takes, and
    /// [`Scope::wrap`], with a stand-in for bubblewrap that records the cgroup it landed in.
    #[test]
    fn a_cage_starts_below_the_scope_that_carries_its_limits() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TmpDir::new();
        let seen = dir.path().join("cgroup.txt");
        let fake = dir.path().join("fake-bwrap");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\ncat /proc/self/cgroup > {}\n",
                crate::testutil::sh_word(&seen)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let layout = crate::store::Layout::under(&dir.path().join("data"));
        let (program, argv) =
            Scope::decide(&Limits::default(), Some(&layout)).wrap(&fake, Vec::new(), "leaf-probe");
        if program == fake {
            skip_incapable!("skipping the leaf check: this host applies no resource limits");
            return;
        }
        let status = Command::new(&program)
            .args(&argv)
            .status()
            .expect("the scope launches");
        assert!(status.success(), "the scoped stand-in ran: {status}");

        let cgroup = std::fs::read_to_string(&seen).unwrap();
        let path = cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("a cgroup v2 line");
        let path = Path::new(path);
        let scope = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        assert!(
            scope_launcher_pid(scope) == Some(std::process::id()),
            "the cage's cgroup is a child of this launcher's scope, not the scope itself: {cgroup}"
        );
    }

    #[test]
    fn compose_splices_bwrap_after_the_scope_prefix() {
        // The wrapped branch: the launcher runs, with bwrap and its argv after the
        // prefix's `--` marker. A fabricated wrapper keeps this host-independent.
        let bwrap = Path::new("/usr/bin/bwrap");
        let argv = vec![OsString::from("--unshare-all"), OsString::from("/bin/sh")];
        let launcher = PathBuf::from("/usr/bin/systemd-run");
        let prefix = vec![
            OsString::from("--user"),
            OsString::from("--scope"),
            OsString::from("--"),
        ];
        let (prog, full) = compose(Some((launcher.clone(), prefix)), bwrap, argv.clone());
        assert_eq!(prog, launcher);
        let marker = full.iter().position(|a| a == "--").expect("a -- marker");
        assert_eq!(full[marker + 1], bwrap.as_os_str());
        assert_eq!(&full[marker + 2..], &argv[..]);
    }

    #[test]
    fn a_scope_wrapper_names_the_unit_after_the_cage() {
        // The scope carries a legible unit name built from the cage slug, so a running
        // cage is identifiable in `systemctl --user`/`ps`/`systemd-cgls` rather than
        // systemd's opaque `run-p<pid>-i<pid>.scope`. Skips where no user session can
        // create a scope (as the landing test does), so it is silent in a headless CI.
        if crate::pathfind::find_on_path("systemd-run").is_none()
            || std::env::var_os("XDG_RUNTIME_DIR").is_none()
        {
            skip_incapable!("skipping scope-unit test: no systemd user session");
            return;
        }
        let Some((_launcher, prefix)) = Scope::decide(&Limits::default(), None).wrapper("demo-app")
        else {
            skip_incapable!("skipping scope-unit test: no delegated controller");
            return;
        };
        let unit = prefix
            .iter()
            .find_map(|a| a.to_str()?.strip_prefix("--unit="))
            .expect("a --unit= argument is present");
        assert!(
            unit.starts_with("sbx-demo-app-") && unit.ends_with(".scope"),
            "the unit is named after the cage slug: {unit}"
        );
        // The pid segment is the launcher's, keeping concurrent same-slug scopes distinct.
        assert!(
            unit.ends_with(&format!("-{}.scope", std::process::id())),
            "the unit ends on the launcher pid: {unit}"
        );
    }

    /// Two cages of one launcher get two unit names, even when they share a slug.
    ///
    /// A transient unit name is refused while the previous holder is still loaded, and the launcher
    /// pid cannot separate two cages the same process stands up. The helpers a launch runs (a task,
    /// a pool install, a `[distro] run` build, a resolve command, a plugin) follow each other
    /// closely enough that the first name is still held when the second is asked for, so the
    /// difference has to be in the name rather than in the timing.
    #[test]
    fn two_scopes_of_one_launcher_are_named_apart() {
        let Some(systemd_run) = crate::pathfind::find_on_path("systemd-run") else {
            skip_incapable!("skipping the scope-name uniqueness check: no systemd-run");
            return;
        };
        let props = vec!["TasksMax=16384".to_string()];
        let unit_of = |prefix: Vec<OsString>| {
            prefix
                .iter()
                .find_map(|a| Some(a.to_str()?.strip_prefix("--unit=")?.to_string()))
                .expect("a --unit= argument is present")
        };
        let first = unit_of(scope_prefix(&systemd_run, &props, "demo-app"));
        let second = unit_of(scope_prefix(&systemd_run, &props, "demo-app"));
        assert_ne!(
            first, second,
            "one launcher's two cages must not ask for the same transient unit"
        );
        // Both still name the cage and end on the launcher, which is what every reader of a unit
        // name takes from it.
        for unit in [&first, &second] {
            assert!(
                unit.starts_with("sbx-demo-app-")
                    && unit.ends_with(&format!("-{}.scope", std::process::id())),
                "the unit keeps its slug and its pid: {unit}"
            );
        }
    }

    #[test]
    fn a_scope_name_yields_the_launcher_pid_at_the_last_dash() {
        assert_eq!(scope_launcher_pid("sbx-probe-42.scope"), Some(42));
        // A slug carrying its own dashes and digits does not shift the pid segment.
        assert_eq!(scope_launcher_pid("sbx-my-app-2-42.scope"), Some(42));
        // The segment is read whole, so a longer pid ending in the same digits is a different pid.
        // This is what keeps the sweep from mistaking one cage's scope for another's.
        assert_eq!(scope_launcher_pid("sbx-probe-342.scope"), Some(342));
        // Not a cage scope: another unit's name, another unit type, no pid segment at all.
        assert_eq!(scope_launcher_pid("user-1000.slice"), None);
        assert_eq!(scope_launcher_pid("other-probe-42.scope"), None);
        assert_eq!(scope_launcher_pid("sbx-probe-42.service"), None);
        assert_eq!(scope_launcher_pid("sbx-probe-none.scope"), None);
    }

    /// One process under a fake `/proc`: the `NSpid` line [`is_childless_cage_init`] reads, and one
    /// thread whose `children` is written only when `children` is `Some` — `None` writes the
    /// directory without the file, which is the kernel built without `CONFIG_PROC_CHILDREN`.
    fn fake_proc(root: &Path, pid: &str, nspid: &str, children: Option<&str>) {
        fake_proc_lines(root, pid, &format!("NSpid:\t{nspid}\n"), children);
    }

    /// [`fake_proc`] with the `PPid` line [`lost_its_monitor`] reads. The plain one writes none,
    /// which that rule reads as a process it cannot judge.
    fn fake_proc_with_parent(
        root: &Path,
        pid: &str,
        ppid: &str,
        nspid: &str,
        children: Option<&str>,
    ) {
        let lines = format!("PPid:\t{ppid}\nNSpid:\t{nspid}\n");
        fake_proc_lines(root, pid, &lines, children);
    }

    fn fake_proc_lines(root: &Path, pid: &str, lines: &str, children: Option<&str>) {
        let dir = root.join(pid);
        std::fs::create_dir_all(dir.join("task").join(pid)).unwrap();
        std::fs::write(dir.join("status"), format!("Name:\tbwrap\n{lines}")).unwrap();
        if let Some(children) = children {
            std::fs::write(dir.join("task").join(pid).join("children"), children).unwrap();
        }
    }

    #[test]
    fn only_a_dead_launcher_over_a_cgroup_with_nothing_running_is_reclaimable() {
        // The launcher being gone is necessary but never sufficient.
        assert!(is_reclaimable(false, Occupancy::Empty));
        assert!(is_reclaimable(false, Occupancy::Stillborn));
        assert!(is_reclaimable(false, Occupancy::Unmonitored));
        assert!(!is_reclaimable(false, Occupancy::Running));
        // A live launcher holds its scope whatever the cgroup holds — including while it is
        // momentarily empty, the window between the unit's creation and bwrap being moved into it.
        assert!(!is_reclaimable(true, Occupancy::Empty));
        assert!(!is_reclaimable(true, Occupancy::Stillborn));
        assert!(!is_reclaimable(true, Occupancy::Unmonitored));
        assert!(!is_reclaimable(true, Occupancy::Running));
    }

    /// The shape a launcher killed as its cage appears leaves behind: the init and the forwarder it
    /// kept, the init reparented to the user's subreaper, the monitor gone.
    #[test]
    fn a_cage_init_whose_parent_is_outside_the_cgroup_reads_unmonitored() {
        let tmp = TmpDir::new();
        // `2745` is the subreaper, outside the cgroup; `4712` is the payload inside it.
        fake_proc_with_parent(tmp.path(), "4711", "2745", "4711 1", Some("4712\n"));
        fake_proc_with_parent(tmp.path(), "4712", "4711", "4712 2", Some(""));
        assert_eq!(
            occupancy("4711\n4712\n", tmp.path()),
            Occupancy::Unmonitored
        );
        // Two inits in one scope is a shape no launch makes: left alone.
        fake_proc_with_parent(tmp.path(), "4713", "2745", "4713 1", Some(""));
        assert_eq!(
            occupancy("4711\n4712\n4713\n", tmp.path()),
            Occupancy::Running
        );
    }

    /// A cage init alone, with no child, is told by its namespaces and not by its name.
    #[test]
    fn a_stillborn_cage_is_told_whatever_bytes_a_name_holds() {
        let tmp = TmpDir::new();
        fake_proc(tmp.path(), "4711", "4711 1", Some(""));
        let status = b"Name:\tabcdefghijklmn\xc3\nNSpid:\t4711 1\n";
        std::fs::write(tmp.path().join("4711/status"), status).unwrap();
        assert_eq!(occupancy("4711\n", tmp.path()), Occupancy::Stillborn);
    }

    /// A process of the cage whose name is not UTF-8 is judged like any other, and the cage whose
    /// monitor is gone is reclaimed.
    #[test]
    fn a_cage_that_lost_its_monitor_is_told_whatever_bytes_a_name_holds() {
        let tmp = TmpDir::new();
        fake_proc_with_parent(tmp.path(), "4711", "2745", "4711 1", Some("4712\n"));
        fake_proc_with_parent(tmp.path(), "4712", "4711", "4712 2", Some(""));
        let status = b"Name:\tabcdefghijklmn\xc3\nPPid:\t4711\nNSpid:\t4712 2\n";
        std::fs::write(tmp.path().join("4712/status"), status).unwrap();
        assert_eq!(
            occupancy("4711\n4712\n", tmp.path()),
            Occupancy::Unmonitored
        );
    }

    /// A live cage holds its monitor, so its init's parent is in the cgroup: running, whatever
    /// else is there.
    #[test]
    fn a_cage_init_whose_monitor_is_in_the_cgroup_reads_running() {
        let tmp = TmpDir::new();
        fake_proc_with_parent(tmp.path(), "4710", "2000", "4710", Some("4711\n"));
        fake_proc_with_parent(tmp.path(), "4711", "4710", "4711 1", Some("4712\n"));
        fake_proc_with_parent(tmp.path(), "4712", "4711", "4712 2", Some(""));
        assert_eq!(
            occupancy("4710\n4711\n4712\n", tmp.path()),
            Occupancy::Running
        );
        // No init at all is not a lost monitor either.
        assert_eq!(occupancy("4710\n4712\n", tmp.path()), Occupancy::Running);
        // One process of the set that cannot be read keeps the cage.
        assert_eq!(occupancy("4711\n4799\n", tmp.path()), Occupancy::Running);
    }

    /// The sweep never reclaims a scope whose cage lives below the scope's own cgroup.
    ///
    /// A cage that moved into a cgroup under its scope's leaves the scope's `cgroup.procs` empty.
    /// Read alone, that file would make a dead launcher's scope look over, and the sweep would stop
    /// the unit with the cage still running in it. A cgroup further down that cannot be read is a
    /// part of the cage the sweep did not see, so it keeps the scope too.
    #[test]
    fn the_sweep_keeps_a_scope_whose_cage_runs_below_it() {
        let proc_root = TmpDir::new();
        fake_proc_with_parent(proc_root.path(), "4710", "2000", "4710", Some("4711\n"));
        fake_proc_with_parent(proc_root.path(), "4711", "4710", "4711 1", Some("4712\n"));
        fake_proc_with_parent(proc_root.path(), "4712", "4711", "4712 2", Some(""));

        let tree = TmpDir::new();
        let scope = tree.join("sbx-demo-app-0-42.scope");
        let leaf = scope.join("cage");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(scope.join("cgroup.procs"), "").unwrap();
        std::fs::write(leaf.join("cgroup.procs"), "4710\n4711\n4712\n").unwrap();
        assert!(
            !reclaimable_scope(&scope, false, proc_root.path()),
            "a cage running below its scope's cgroup keeps the scope"
        );

        std::fs::write(leaf.join("cgroup.procs"), "").unwrap();
        assert!(
            reclaimable_scope(&scope, false, proc_root.path()),
            "an empty subtree under a dead launcher is reclaimable"
        );

        std::fs::create_dir(leaf.join("unreadable")).unwrap();
        assert!(
            !reclaimable_scope(&scope, false, proc_root.path()),
            "a cgroup below the scope that cannot be read keeps it"
        );
    }

    #[test]
    fn an_empty_cgroup_reads_empty_whatever_the_proc_tree_says() {
        let tmp = TmpDir::new();
        assert_eq!(occupancy("", tmp.path()), Occupancy::Empty);
        assert_eq!(occupancy("\n", tmp.path()), Occupancy::Empty);
        assert_eq!(occupancy("   \n\n", tmp.path()), Occupancy::Empty);
    }

    #[test]
    fn a_lone_cage_init_with_no_payload_reads_stillborn() {
        let tmp = TmpDir::new();
        fake_proc(tmp.path(), "4711", "4711 1", Some(""));
        assert_eq!(occupancy("4711\n", tmp.path()), Occupancy::Stillborn);
    }

    #[test]
    fn a_cage_init_holding_a_payload_reads_running() {
        // `children` crosses the pid-namespace boundary, so a running cage's init names its
        // payload there. This is the assertion that keeps the sweep off a live cage.
        let tmp = TmpDir::new();
        fake_proc(tmp.path(), "4711", "4711 1", Some("4712\n"));
        assert_eq!(occupancy("4711\n", tmp.path()), Occupancy::Running);
    }

    #[test]
    fn a_lone_ordinary_process_reads_running() {
        // A childless process that leads no namespace lists a single id in `NSpid`. Reading it as
        // stillborn would let the sweep stop a scope holding something else entirely.
        let tmp = TmpDir::new();
        fake_proc(tmp.path(), "4711", "4711", Some(""));
        assert_eq!(occupancy("4711\n", tmp.path()), Occupancy::Running);
        // Nor is the innermost id `1` on its own enough: the process must be visible in more than
        // one namespace to be leading one.
        fake_proc(tmp.path(), "4713", "1", Some(""));
        assert_eq!(occupancy("4713\n", tmp.path()), Occupancy::Running);
    }

    #[test]
    fn more_than_one_process_reads_running() {
        // A cage that was interrupted mid-setup leaves exactly one process; anything else is a
        // shape this sweep does not claim to understand, so it is left alone.
        let tmp = TmpDir::new();
        fake_proc(tmp.path(), "4711", "4711 1", Some(""));
        fake_proc(tmp.path(), "4712", "4712 1", Some(""));
        assert_eq!(occupancy("4711\n4712\n", tmp.path()), Occupancy::Running);
    }

    #[test]
    fn a_process_that_cannot_be_read_reads_running() {
        let tmp = TmpDir::new();
        // No entry at all under this root: the process is unreadable, not empty.
        assert_eq!(occupancy("4711\n", tmp.path()), Occupancy::Running);
        // The status is there and the `children` file is not — a kernel without
        // `CONFIG_PROC_CHILDREN`. Silence must not read as emptiness.
        fake_proc(tmp.path(), "4712", "4712 1", None);
        assert_eq!(occupancy("4712\n", tmp.path()), Occupancy::Running);
    }

    #[test]
    fn a_live_cage_reads_running_on_this_host() {
        // Calibrates the predicate against the kernel rather than against a written tree: what
        // `NSpid` and `children` say across a pid-namespace boundary is kernel semantics, and the
        // sweep stops the scope of whatever this call reads as reclaimable.
        let Some(bwrap) = crate::pathfind::find_on_path("bwrap") else {
            skip_incapable!("skipping the cage calibration: no bwrap on PATH");
            return;
        };
        let spawned = Command::new(bwrap)
            .args([
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--unshare-pid",
                "--unshare-user",
                "--die-with-parent",
                "--",
                "sleep",
                "30",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        let Ok(mut outer) = spawned else {
            skip_incapable!("skipping the cage calibration: bwrap could not start");
            return;
        };
        // The cage is up once the outer bwrap names the init it cloned.
        let proc = Path::new("/proc");
        let outer_pid = outer.id();
        let children_of = |pid: &str| proc.join(pid).join("task").join(pid).join("children");
        let mut init = String::new();
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(children_of(&outer_pid.to_string()))
                && let Some(first) = text.split_whitespace().next()
            {
                init = first.to_string();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if init.is_empty() {
            let _ = outer.kill();
            let _ = outer.wait();
            skip_incapable!("skipping the cage calibration: the cage never came up");
            return;
        }
        // ...and the init is only *running a payload* once it has forked one. Between its clone
        // and that fork it is a childless namespace leader — which is exactly the shape
        // `Stillborn` names, so an assertion made in that window reads a starting cage as a
        // reclaimable one. Waited for through `children` directly rather than through
        // `occupancy`, so the thing being asserted is not also the thing being waited on.
        let mut payload = false;
        for _ in 0..100 {
            if std::fs::read_to_string(children_of(&init))
                .is_ok_and(|t| !t.split_whitespace().collect::<Vec<_>>().is_empty())
            {
                payload = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !payload {
            let _ = outer.kill();
            let _ = outer.wait();
            skip_incapable!("skipping the cage calibration: the cage never ran its payload");
            return;
        }
        // What a real scope holds: the monitor, the init and its payload.
        let payload_pids = std::fs::read_to_string(children_of(&init)).unwrap_or_default();
        let whole = format!("{outer_pid}\n{init}\n{payload_pids}");
        let whole_verdict = occupancy(&whole, proc);
        // The same init with its monitor left out of the set: `PPid` read across the namespace
        // boundary names the outer bwrap, which is what the lost-monitor rule turns on.
        let init_verdict = occupancy(&format!("{init}\n{payload_pids}"), proc);
        let outer_verdict = occupancy(&outer_pid.to_string(), proc);
        let _ = outer.kill();
        let _ = outer.wait();
        assert_eq!(
            whole_verdict,
            Occupancy::Running,
            "a cage running a payload under its monitor must never read as reclaimable"
        );
        assert_eq!(
            init_verdict,
            Occupancy::Unmonitored,
            "an init whose parent is not in the set reads as having lost its monitor"
        );
        assert_eq!(
            outer_verdict,
            Occupancy::Running,
            "the bwrap outside the pid namespace leads none, so it is not a cage init"
        );
    }

    /// A scope is a leaf of the walk: one a cage made below its own, under a name it chose, is not
    /// listed beside it. A directory that cannot be read hides what it holds and no more.
    #[test]
    fn the_scope_walk_stops_at_a_scope_and_passes_over_what_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        // Each of the two is the closed one in turn: the order they are walked in is the
        // filesystem's.
        for (open, closed) in [("a.slice", "b.slice"), ("b.slice", "a.slice")] {
            let tmp = TmpDir::new();
            let root = tmp.join("user-1000.slice");
            let mine = root.join(open).join("sbx-web-0-4711.scope");
            let closed = root.join(closed);
            for dir in [&mine.join("sbx-web-0-4712.scope"), &closed] {
                std::fs::create_dir_all(dir).unwrap();
            }
            let shut = |mode| {
                std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            shut(0o000);
            let (found, passes) = (
                cage_scope_dirs_under(&root),
                std::fs::read_dir(&closed).is_ok(),
            );
            shut(0o700);
            assert_eq!(found, [mine]);
            if passes {
                skip_incapable!("skipping: this process reads a directory without a read bit");
                return;
            }
        }
    }

    /// A tree of more cgroups than are read is said to be read in part, whatever its shape: the
    /// reclaim decision keeps the scope of one it did not see whole.
    #[test]
    fn a_tree_of_more_cgroups_than_are_read_is_not_read_whole() {
        for shape in [["a", "b", "c"], ["a", "a/b", "a/b/c"]] {
            let tmp = TmpDir::new();
            std::fs::write(tmp.join("cgroup.procs"), "1\n").unwrap();
            for (n, below) in shape.into_iter().enumerate() {
                let dir = tmp.join(below);
                std::fs::create_dir(&dir).unwrap();
                std::fs::write(dir.join("cgroup.procs"), format!("{}\n", n + 2)).unwrap();
            }
            let read = |cap| {
                let (procs, whole) = subtree_procs_within(tmp.path(), cap).unwrap();
                (procs.split_whitespace().count(), whole)
            };
            assert_eq!(read(3), (4, true), "{shape:?}");
            assert_eq!(read(2), (3, false), "{shape:?}");
        }
    }

    /// The walk is confined to the launching user's own slice.
    ///
    /// A cage scope's unit name carries a project slug and a launcher pid, neither of which is
    /// unique across users, while `/sys/fs/cgroup/user.slice` holds every logged-in user's slice and
    /// is world-readable. A walk rooted at that common parent therefore hands both consumers a
    /// directory that may belong to another uid, and both then act through *this* user's manager:
    /// the sweep stops a unit by name after reading a foreign `cgroup.procs`, and the teardown reads
    /// its member pids from the first directory whose name embeds the target pid. Scoping the walk
    /// is what keeps a decision and the action it drives on the same side of the uid boundary.
    #[test]
    fn the_scope_walk_is_rooted_at_this_users_own_slice() {
        assert_eq!(
            user_slice_root(1000),
            PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice"),
            "the root names the uid, so two users' scopes never share one walk"
        );

        // A stand-in cgroup tree with two users, each holding an identically-named cage scope —
        // the collision the naming scheme permits.
        let tmp = TmpDir::new();
        let slices = tmp.join("user.slice");
        let mine = slices.join("user-1000.slice/user@1000.service/app.slice/sbx-web-4711.scope");
        let theirs = slices.join("user-1001.slice/user@1001.service/app.slice/sbx-web-4711.scope");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&theirs).unwrap();

        assert_eq!(
            cage_scope_dirs_under(&slices.join("user-1000.slice")),
            vec![mine],
            "walking this user's slice finds this user's scope and nothing else"
        );
        // teeth: the common parent really does reach the other user's identically-named scope, so a
        // walk rooted there would put a foreign cgroup in front of the sweep and the teardown.
        assert!(
            cage_scope_dirs_under(&slices).contains(&theirs),
            "the shared parent reaches another user's scope, which is why it is not the root"
        );
    }

    /// A launcher that answers `--help` is read for the flag; one that does not answer in time is
    /// `None`, which [`limiter`] declines on, never `false`, which would leave the flag off.
    #[test]
    fn an_unanswered_help_is_not_read_as_an_old_launcher() {
        let tmp = TmpDir::new();
        let answers = |name: &str, body: &str, deadline: std::time::Duration| {
            let stand_in = tmp.join(name);
            crate::testutil::write_script(&stand_in, body);
            // The first spawn may meet the `ETXTBSY` of a file just written; it is asked again.
            (0..50)
                .find_map(|_| {
                    let started = std::time::Instant::now();
                    let answer = help_offers_expansion(&stand_in, deadline);
                    (answer.is_some() || started.elapsed() >= deadline).then_some(answer)
                })
                .expect("the stand-in ran")
        };
        let long = std::time::Duration::from_secs(30);
        assert_eq!(
            answers("new", "echo '  --expand-environment=BOOL'", long),
            Some(true)
        );
        assert_eq!(answers("old", "echo '  --scope'", long), Some(false));
        assert_eq!(
            answers(
                "hung",
                "exec sleep 30",
                std::time::Duration::from_millis(300)
            ),
            None
        );
        // One whose `--help` fails has not answered either. Asked more than once, since a first
        // spawn the kernel refused for a file just written reads the same.
        let fails = tmp.join("fails");
        crate::testutil::write_script(&fails, "echo '  --scope'; exit 1");
        for _ in 0..20 {
            assert_eq!(help_offers_expansion(&fails, long), None);
        }
    }

    /// A link in the tree is not walked into: a scope reached only through one is not this tree's,
    /// and a link back up would send the walk round for good.
    #[test]
    fn the_scope_walk_does_not_follow_a_link() {
        let tmp = TmpDir::new();
        let root = tmp.join("user-1000.slice");
        let mine = root.join("app.slice/sbx-web-0-4711.scope");
        let elsewhere = tmp.join("elsewhere/sbx-web-0-4712.scope");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&root, root.join("app.slice/up")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("again")).unwrap();
        std::os::unix::fs::symlink(tmp.join("elsewhere"), root.join("out")).unwrap();
        let found = crate::testutil::returns_within(
            std::time::Duration::from_secs(10),
            "the scope walk",
            move || cage_scope_dirs_under(&root),
        );
        assert_eq!(found, vec![mine]);
    }

    /// Two files that spell one pid apart still name one process.
    #[test]
    fn a_monitor_is_matched_by_its_number_not_its_spelling() {
        let tmp = TmpDir::new();
        fake_proc_with_parent(tmp.path(), "4711", "04712", "4711 1", Some("4713\n"));
        fake_proc_with_parent(tmp.path(), "4712", "1", "4712", None);
        assert_eq!(
            occupancy("4711\n4712\n", tmp.path()),
            Occupancy::Running,
            "the init's monitor is in the cgroup"
        );
    }

    /// A name that a launcher before this one, handed the same pid, left behind is skipped rather
    /// than asked for again, which `systemd-run` would refuse.
    #[test]
    fn a_name_left_under_this_pid_is_not_asked_for_again() {
        let seq = std::sync::atomic::AtomicU32::new(0);
        let taken: std::collections::HashSet<String> =
            ["sbx-web-0-4711.scope", "sbx-web-1-4711.scope"]
                .map(String::from)
                .into();
        assert_eq!(
            free_scope_unit("web", 4711, &taken, &seq),
            "sbx-web-2-4711.scope"
        );
        assert_eq!(
            free_scope_unit("api", 4711, &taken, &seq),
            "sbx-api-3-4711.scope"
        );
    }

    #[test]
    fn a_slug_outside_the_unit_charset_is_sanitized() {
        assert!(matches!(
            unit_slug("web-2"),
            std::borrow::Cow::Borrowed("web-2")
        ));
        assert_eq!(unit_slug("a b/$x"), "a-b-x");
    }

    /// The manager is reached as `systemd-run --user` reaches it, on its private socket: the
    /// session bus beside it is not enough, and neither is a path that is not a socket.
    #[test]
    fn the_manager_is_its_private_socket_and_not_the_bus() {
        let tmp = TmpDir::new();
        let runtime = tmp.path();
        assert!(!manager_answers(runtime));
        let _bus = std::os::unix::net::UnixListener::bind(runtime.join("bus")).unwrap();
        assert!(
            !manager_answers(runtime),
            "the bus alone does not stand for the manager"
        );
        std::fs::create_dir_all(runtime.join("systemd/private")).unwrap();
        assert!(
            !manager_answers(runtime),
            "a directory is not the manager's socket"
        );
        std::fs::remove_dir(runtime.join("systemd/private")).unwrap();
        let _private =
            std::os::unix::net::UnixListener::bind(runtime.join("systemd/private")).unwrap();
        assert!(
            manager_answers(runtime),
            "the private socket stands for the manager"
        );
    }

    /// A refused live scope quotes what `systemd-run` said, on one line.
    #[test]
    fn a_refused_live_scope_quotes_the_launchers_reason() {
        use std::os::unix::process::ExitStatusExt as _;
        let refused = |stderr: &[u8]| {
            live_scope_report(
                vec!["TasksMax=16384".into()],
                true,
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(1 << 8),
                    stdout: Vec::new(),
                    stderr: stderr.to_vec(),
                }),
            )
        };
        let report = refused(crate::testutil::HOSTILE_STDERR);
        assert!(!report.verified);
        assert_eq!(
            report.note.as_deref(),
            Some(
                format!(
                    "systemd-run could not create a limited scope: {}",
                    crate::testutil::HOSTILE_STDERR_SHOWN
                )
                .as_str()
            )
        );
        assert_eq!(
            refused(b"").note.as_deref(),
            Some("systemd-run could not create a limited scope")
        );
    }

    /// A scope that starts is reported with what keeps the cage in the cgroup that carries its
    /// limits: the leaf step that could not be placed, or what that step says when it could not
    /// move the cage. It is another program, so its prefix is read here from its own source.
    #[test]
    fn a_cage_left_in_the_cgroup_of_its_limits_is_reported() {
        use std::os::unix::process::ExitStatusExt as _;
        let note = |leaf_placed: bool, stderr: &str| {
            let report = live_scope_report(
                vec!["TasksMax=16384".into()],
                leaf_placed,
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: Vec::new(),
                    stderr: stderr.into(),
                }),
            );
            assert!(report.verified);
            report.note
        };
        assert_eq!(note(true, ""), None);
        assert_eq!(note(true, "Running scope as unit: demo.scope\n"), None);
        assert_eq!(note(false, ""), Some(LEAF_ABSENT.to_string()));
        let stays = format!("{LEAF_SAYS} the cage stays in its resource scope's own cgroup");
        assert_eq!(note(true, &format!("{stays}\n")), Some(stays));
        let step = include_str!("../../proc-shim/src/cgroup_leaf.rs");
        let says = format!("writeln!(io::stderr(), \"{LEAF_SAYS} {{message}}\")");
        assert!(step.contains(&says), "{says}");
    }

    /// The profile properties must produce the intended kernel limits, not merely
    /// parse. Launch a real transient scope carrying them and read the cgroup files
    /// back from inside it. Skips (does not fail) where no systemd user session can
    /// create a scope, so it is silent in a headless CI yet has teeth on a session.
    #[test]
    fn the_profile_properties_land_as_real_cgroup_limits() {
        let Some(systemd_run) = crate::pathfind::find_on_path("systemd-run") else {
            skip_incapable!("skipping cgroup landing test: no systemd-run");
            return;
        };
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            skip_incapable!("skipping cgroup landing test: no systemd user session");
            return;
        }
        let delegated = delegated_controllers();
        let props = enforceable_properties(&delegated, &Limits::default());
        if props.is_empty() {
            skip_incapable!("skipping cgroup landing test: no controller delegated");
            return;
        }

        // The command reports its own scope's limit files.
        let script = "b=/sys/fs/cgroup$(sed 's/^0:://' /proc/self/cgroup); \
             echo \"P=$(cat $b/pids.max 2>/dev/null)\"; \
             echo \"H=$(cat $b/memory.high 2>/dev/null)\"; \
             echo \"M=$(cat $b/memory.max 2>/dev/null)\"";
        let mut cmd = Command::new(&systemd_run);
        cmd.args(["--user", "--scope", "-q", "--collect"]);
        for p in &props {
            cmd.arg("-p").arg(p);
        }
        cmd.args(["--", "bash", "-c", script]);
        let out = cmd.output().expect("run a transient scope");
        if !out.status.success() {
            // A scope of no property tells a host that makes none from a property refused.
            let bare = Command::new(&systemd_run)
                .args(["--user", "--scope", "-q", "--collect", "--", "true"])
                .status();
            assert!(
                !bare.is_ok_and(|status| status.success()),
                "systemd refuses {props:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            skip_incapable!("skipping cgroup landing test: scope did not launch");
            return;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let field = |k: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(k))
                .unwrap_or("")
                .trim()
                .to_string()
        };

        if delegated.iter().any(|c| c == "pids") {
            assert_eq!(
                field("P="),
                TASKS_MAX.to_string(),
                "TasksMax not applied: {s}"
            );
        }
        if delegated.iter().any(|c| c == "memory") {
            // Both legs land: a throttle threshold (high) below a hard cap (max),
            // each a concrete byte count rather than the unbounded `max`.
            let high = field("H=");
            let max = field("M=");
            assert_ne!(high, "max", "MemoryHigh left unbounded: {s}");
            assert_ne!(max, "max", "MemoryMax left unbounded: {s}");
            let (h, m): (u64, u64) = (high.parse().unwrap(), max.parse().unwrap());
            assert!(h < m, "throttle {h} should sit below the hard cap {m}");
        }
    }

    /// Every value form the validators accept must be one a real `systemd-run` accepts — a drift
    /// would let a config override brick *every* launch of a project (the launch execs
    /// `systemd-run`, which exits non-zero before bwrap on a rejected property). Drive a throwaway
    /// scope per form and assert it launches. Memory forms are tried on `MemoryHigh`, which has no
    /// minimum-value floor, so this proves grammar compatibility without a magnitude confound.
    ///
    /// Skips (does not fail) where no user session can create a scope, so it is silent in headless
    /// CI yet has teeth on a session.
    #[test]
    fn every_accepted_value_is_one_systemd_run_accepts() {
        let Some(systemd_run) = crate::pathfind::find_on_path("systemd-run") else {
            skip_incapable!("skipping systemd grammar test: no systemd-run");
            return;
        };
        let launches = |prop: Option<&str>| {
            let mut cmd = Command::new(&systemd_run);
            cmd.args(["--user", "--scope", "-q", "--collect"]);
            if let Some(p) = prop {
                cmd.arg("-p").arg(p);
            }
            cmd.args(["--", "true"]);
            cmd.status().map(|s| s.success()).unwrap_or(false)
        };
        // A baseline scope with no property must launch here, or there is no usable session — then
        // a per-form failure would be the host, not a validator drift, so skip rather than fail.
        if !launches(None) {
            skip_incapable!("skipping systemd grammar test: cannot create a user scope here");
            return;
        }

        let memory = [
            "infinity",
            "1%",
            "80%",
            "100%",
            "12.5%",
            "2M",
            "2G",
            "2T",
            "1P",
            "1024K",
            "2.5G",
            "2147483648",
            "33.33%",
            "0.5%",
            "15E",
            "14.5E",
            "15.0E",
            "09G",
        ];
        for v in memory {
            assert!(is_valid_memory_value(v), "validator should accept `{v}`");
            assert!(
                launches(Some(&format!("MemoryHigh={v}"))),
                "systemd-run rejected `MemoryHigh={v}` the validator accepted"
            );
        }
        // A quantity of a few bytes is left out of the list above: the kernel throttles such a scope
        // until starting `true` takes most of a minute.
        //
        // The other direction, for the forms the validator refuses on systemd's account: were one
        // of them accepted, refusing it would be a rule of sbx's own.
        for v in [
            "33.333%",
            "08%",
            "0K",
            "0.5",
            "15.5E",
            "16383.5P",
            "0.50000000000000000000G",
        ] {
            assert!(!is_valid_memory_value(v), "validator should reject `{v}`");
            assert!(
                !launches(Some(&format!("MemoryHigh={v}"))),
                "systemd-run accepted `MemoryHigh={v}` the validator refuses"
            );
        }

        let tasks = ["infinity", "1", "8192", "16384"];
        for v in tasks {
            assert!(is_valid_tasks_value(v), "validator should accept `{v}`");
            assert!(
                launches(Some(&format!("TasksMax={v}"))),
                "systemd-run rejected `TasksMax={v}` the validator accepted"
            );
        }
    }

    /// A byte quantity has to fit the `u64` systemd counts in, not merely look like one.
    ///
    /// `99E` is well formed and means 99 exbibytes. Accepted here, it would be written into the
    /// unit and refused when the scope is created — so every launch of that project would fail, at
    /// a point where the config value that caused it is out of view.
    #[test]
    fn a_byte_quantity_too_large_for_systemd_is_refused_where_it_is_still_named() {
        for over in ["99E", "1024E", "99999P", "18446744073709551616"] {
            assert!(
                !is_valid_memory_value(over),
                "{over} does not fit a u64 of bytes"
            );
        }
        // The ordinary values are untouched, so the bound cannot be satisfied by refusing suffixes.
        for ok in ["2G", "512M", "1.5G", "8T", "1E", "infinity", "50%"] {
            assert!(is_valid_memory_value(ok), "{ok} is a value systemd takes");
        }
    }

    /// A host that lacks what a scope needs is told what to do about it: the setting that starts
    /// systemd where the kernel is a WSL one, the guide's page elsewhere. A distribution without
    /// `systemd-run` is not told to turn on a systemd it may not have.
    #[test]
    fn a_host_that_lacks_a_session_is_told_what_gives_it_one() {
        let told = |miss: LimiterMiss, wsl| miss.remedy(wsl).unwrap_or("-");
        let page = "the guide's page on `[limits]` says what the host has to provide";
        assert!(told(LimiterMiss::NoScope, true).contains("`systemd=true` under `[boot]`"));
        assert_eq!(told(LimiterMiss::NoScope, false), page);
        for wsl in [true, false] {
            assert_eq!(told(LimiterMiss::Absent, wsl), page);
            assert_eq!(told(LimiterMiss::Refused, wsl), "-");
            assert_eq!(told(LimiterMiss::Unanswered, wsl), "-");
        }

        // The report carries it: a process without a runtime directory reaches no user manager.
        let _env = crate::testutil::env_lock();
        let _runtime = crate::testutil::EnvVar::unset("XDG_RUNTIME_DIR");
        let report = probe(&Limits::default(), None);
        assert!(!report.verified);
        let note = report.note.expect("a host without limits says why");
        let of = [
            LimiterMiss::Absent,
            LimiterMiss::Refused,
            LimiterMiss::NoScope,
        ]
        .into_iter()
        .find(|miss| miss.note() == note)
        .unwrap_or_else(|| panic!("no miss says {note:?}"));
        assert_eq!(report.remedy, of.remedy(crate::sandbox::host_is_wsl()));
    }

    /// The ways `limiter` declines are different things for the reader to do, so the
    /// note must keep them apart — and each must still state the consequence, because a reader who
    /// learns only that something is missing has not been told the cage runs unlimited.
    #[test]
    fn each_way_the_limiter_declines_carries_its_own_note() {
        let notes = [
            LimiterMiss::Absent.note(),
            LimiterMiss::Refused.note(),
            LimiterMiss::NoScope.note(),
            LimiterMiss::Unanswered.note(),
        ];
        const CONSEQUENCE: &str = "the cage runs without resource limits";
        for (i, note) in notes.iter().enumerate() {
            assert!(
                note.ends_with(CONSEQUENCE),
                "a note that does not say what follows: {note:?}"
            );
            assert!(
                note.len() > CONSEQUENCE.len(),
                "a note that is only the consequence names no cause: {note:?}"
            );
            for other in &notes[i + 1..] {
                assert_ne!(note, other, "two of the declines read the same");
            }
        }
    }
}

//! The mandatory seccomp-bpf denylist — kernel-attack-surface reduction layered
//! on top of the namespace cage.
//!
//! bubblewrap drops capabilities and isolates every namespace, but the agent can
//! still *reach* the whole syscall surface. This module narrows it: a
//! **default-allow** filter that refuses a denylist of syscalls which have no
//! legitimate in-cage use and a history of kernel privilege-escalation. It is the
//! consensus shape of serious unprivileged agent sandboxes (Flatpak, greywall,
//! Codex, Anthropic), and it is **unconditional** — the launcher loads it on every
//! cage, the same way [`super::argv`] emits the namespace hardening.
//!
//! ## Three filters, three actions
//!
//! seccompiler compiles one action per filter, and the denylist needs three:
//!
//! - **EPERM** for the surface-reduction set (ptrace, the module/kexec/keyring
//!   families, `bpf`, `perf_event_open`, `io_uring`, `userfaultfd`, …) **and** the
//!   mount/namespace family (`unshare`/`setns`/`mount`/`umount2`/`pivot_root`/
//!   `chroot`, plus `clone` filtered on its `CLONE_NEWUSER`/`CLONE_NEWNS` flags).
//! - **ENOSYS** for `clone3` and the *new* mount API (`fsopen`/`fsmount`/… and
//!   `open_tree`/`move_mount`). ENOSYS — not EPERM — because these are the
//!   *bypass* routes for the EPERM set (a namespace via `clone3`, a mount via
//!   `fsmount`), and ENOSYS lets glibc and tools fall back gracefully
//!   (`clone3`→`clone`, the new mount API→`mount`). Returning EPERM here would
//!   break process creation, since glibc only falls back to `clone` on ENOSYS.
//! - **EAFNOSUPPORT** for `socket` and `socketpair` asked for any family but the
//!   four a cage uses ([`SOCKET_FAMILIES`]). It is what the kernel answers for a
//!   family it was built without, so a program that tries one (a digest through
//!   `AF_ALG`) goes on without it. The other families are kernel code the call alone
//!   has a host load on request, and some reach past the network namespace: a vsock
//!   connects a virtual machine to the host that runs it, where no `[network]` rule
//!   sees it.
//!
//! The three denylists are disjoint and every filter runs on every syscall; since a
//! non-matching filter yields *allow* and an `errno` action outranks *allow*, each
//! denied syscall gets exactly its own filter's action.
//!
//! ## The mount/namespace family and in-cage nix
//!
//! Blocking the mount/ns family removes the userns→mount→overlayfs/pivot_root
//! kernel paths — the most common Linux container-escape class — from the cage.
//! But nix's *build* sandbox creates those same namespaces, so an in-cage
//! `nix build` would hit the filter. The cage is the security boundary, not nix's
//! inner sandbox, so the launcher resolves this by forcing nix's `sandbox = false`
//! (in [`super::binds`]'s structural `NIX_CONFIG`): in-cage builds run without
//! their redundant inner sandbox and never touch the blocked syscalls. The agent
//! already runs arbitrary code in the cage, so this is no escalation.
//!
//! Carve-outs kept *allowed* on purpose: `AF_UNIX` sockets (the egress forwarder's
//! bridge), a `socketpair` of them, and `recvfrom` (toolchain subprocess plumbing).
//!
//! ## Relaxing the denylist — `[seccomp] allow`
//!
//! The denylist is mandatory by default, but a **trusted** config (global or a trusted project) can
//! re-permit a specific denied syscall so a tool that genuinely needs it — a debugger (`ptrace`), a
//! profiler (`perf_event_open`), a runtime using `userfaultfd`, or nested-container tooling
//! (`unshare`/`mount`) — can run in the cage. The grammar is **uniform**: a bare syscall name
//! (`ptrace`, `unshare`, `mount`) lifts the whole syscall, while `clone`/`ioctl`/`socket` — the
//! three *argument-filtered* entries — additionally accept a `:selector` (`clone:newns`,
//! `ioctl:tioclinux`, `socket:vsock`) that lifts only one sub-rule and leaves the rest denied. An
//! empty or absent `allow` list reproduces the mandatory baseline exactly. Loosening is
//! trusted-only (an untrusted project's `[seccomp]` is dropped), and each token that reopens a real
//! escape surface (`clone`→userns, `ioctl`→terminal injection or a line discipline, `socket`→a way
//! out `[network]` does not see, `umount2`→tearing down a mount a nested namespace made,
//! `keyctl`→the login session's keys) is surfaced with a [`Caution`] the resolver turns into a
//! warning.
//!
//! ## The helpers' own filters
//!
//! The egress proxy ([`proxy`]) and the transparent-capture tap ([`tap`]) each run under a filter of
//! their own on top of their cage's, the other way round: a list of what it may call, and `EPERM`
//! for the rest ([`allowlist`]).

#![allow(
    clippy::expect_used,
    reason = "every `expect` here builds a filter from constants this file declares: a rule with one condition, a condition over a literal argument index and mask, and a program compiled from the static rule set. None takes a value from outside, so a failure would be this file disagreeing with itself at startup -- which is the moment to stop, since the alternative is a cage running with no syscall filter"
)]

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;

mod allowlist;
pub(crate) mod proxy;
pub(crate) mod tap;
pub(crate) mod unpack;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("sbx's seccomp denylist is implemented only for x86_64 and aarch64");

#[cfg(target_arch = "x86_64")]
const TARGET_ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const TARGET_ARCH: TargetArch = TargetArch::aarch64;

/// `kexec_file_load`, whose number this has to spell out on aarch64.
///
/// The call exists on every architecture sbx builds for, but the `libc` crate defines the constant
/// only for x86_64 under musl (it has it for aarch64 under glibc, as 294). Dropping the entry where
/// the constant is missing would take the call off the denylist on that target, so the number is
/// written here instead: an unnamed kernel interface is still a kernel interface.
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: i64 = 294;
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: i64 = libc::SYS_kexec_file_load;

/// `open_tree_attr`, whose number this has to spell out: the `libc` crate defines the constant for
/// neither architecture sbx builds for. It is the same on both, the call being one of those numbered
/// alike everywhere.
///
/// It does in one call what `open_tree` and `mount_setattr` do in two, so it belongs with them.
const SYS_OPEN_TREE_ATTR: i64 = 467;

/// `clone`/`unshare` flag for a new user namespace.
const CLONE_NEWUSER: u64 = 0x1000_0000;
/// `clone`/`unshare` flag for a new mount namespace.
const CLONE_NEWNS: u64 = 0x0002_0000;
/// The namespace flags `clone` is refused for, each with the `:selector` that lifts it alone, which
/// is the end of the flag's own name (`CLONE_NEWNS`).
const DENIED_CLONE_FLAGS: [(&str, u64); 2] = [("newuser", CLONE_NEWUSER), ("newns", CLONE_NEWNS)];
/// `ioctl` request that injects bytes into a terminal's input queue.
const TIOCSTI: u64 = 0x5412;
/// `ioctl` request that drives the Linux console (selection, also injection-capable).
const TIOCLINUX: u64 = 0x541C;
/// `ioctl` request that sets a terminal's line discipline, which a kernel built to load one on
/// request (`dev.tty.ldisc_autoload`) answers by loading its module.
const TIOCSETD: u64 = 0x5423;

/// One `ioctl` request the filter refuses.
struct DeniedIoctl {
    /// The `:selector` that lifts it alone.
    selector: &'static str,
    request: u64,
    caution: Caution,
    /// What the in-cage contract says it was for ([`refused_families`]).
    family: &'static str,
}

/// The `ioctl` requests the filter refuses. `ioctl` is ubiquitous, so these alone are.
const DENIED_IOCTLS: [DeniedIoctl; 3] = [
    DeniedIoctl {
        selector: "tiocsti",
        request: TIOCSTI,
        caution: Caution::TerminalInjection,
        family: TERMINAL_INJECTION,
    },
    DeniedIoctl {
        selector: "tioclinux",
        request: TIOCLINUX,
        caution: Caution::TerminalInjection,
        family: TERMINAL_INJECTION,
    },
    DeniedIoctl {
        selector: "tiocsetd",
        request: TIOCSETD,
        caution: Caution::LineDiscipline,
        family: LINE_DISCIPLINE,
    },
];

/// The socket families every cage opens: local sockets, the internet both ways, and netlink, which
/// a program lists its own interfaces and routes with. Any other is refused ([`socket_rules`]), so
/// a family a later kernel adds is refused with them.
const SOCKET_FAMILIES: [libc::c_int; 4] = [
    libc::AF_UNIX,
    libc::AF_INET,
    libc::AF_INET6,
    libc::AF_NETLINK,
];

/// The refused families an `allow` entry can lift alone, each with the `:selector` that names it:
/// the ones a program run in a cage may be made for. The others are lifted with `socket`, all
/// together.
const LIFTED_FAMILIES: [(&str, libc::c_int); 5] = [
    ("alg", libc::AF_ALG),
    ("bluetooth", libc::AF_BLUETOOTH),
    ("can", libc::AF_CAN),
    ("packet", libc::AF_PACKET),
    ("vsock", libc::AF_VSOCK),
];

/// The two calls that open a socket of the family their first argument names.
const SOCKET_CALLS: [i64; 2] = [libc::SYS_socket, libc::SYS_socketpair];

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

/// Match `clone`/`unshare` calls that request the given namespace flag in arg0.
fn arg0_has_flag(flag: u64) -> SeccompRule {
    SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(flag),
            flag,
        )
        .expect("a constant condition is valid"),
    ])
    .expect("a single-condition rule is valid")
}

/// Match an `ioctl` whose request (arg1) equals `request`.
///
/// Compared as a **`Dword`**, and that is the whole of this guard. `ioctl` is
/// `SYSCALL_DEFINE3(ioctl, unsigned int fd, unsigned int cmd, unsigned long arg)`: the kernel takes
/// `cmd` as a 32-bit `unsigned int` and drops whatever rode in the top half of the register. A
/// filter comparing the register's full 64 bits therefore answers a different question from the one
/// the kernel goes on to act on, and `ioctl(fd, 0x1_0000_5412, …)` walks past a `Qword` equality
/// against `0x5412` into a kernel that reads it as `TIOCSTI` and injects into the terminal — the
/// exact escape [`TIOCSTI`] is on this list to close. Every high bit is a fresh spelling, so there
/// is no enumerating them: the comparison has to be the width the kernel uses.
///
/// The masked flag rules beside this one ([`arg0_has_flag`]) are not exposed the same way — a
/// `MaskedEq` looks only at the bits in its mask, so setting others changes nothing — and `clone`
/// does take a 64-bit `flags`, which is why they stay `Qword`.
fn arg1_is(request: u64) -> SeccompRule {
    SeccompRule::new(vec![
        SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, request)
            .expect("a constant condition is valid"),
    ])
    .expect("a single-condition rule is valid")
}

/// Match a `socket` or `socketpair` whose family (arg0) is none of `families`.
///
/// Compared as a `Dword`, the width the kernel reads: both calls take the family as an `int`, so the
/// top half of the register is not part of it.
fn arg0_is_none_of(families: impl Iterator<Item = libc::c_int>) -> SeccompRule {
    SeccompRule::new(
        families
            .map(|family| {
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, family as u64)
                    .expect("a constant condition is valid")
            })
            .collect(),
    )
    .expect("a rule with conditions is valid")
}

/// The syscalls denied outright with EPERM (no namespace/mount semantics, so an unconditional
/// refusal is safe), as `(name, number)` pairs. This is the **single source** for both the
/// compiled filter and the `[seccomp] allow` name lookup, so the set a trusted config can
/// re-permit can never drift from the set the filter denies. Names are the canonical Linux
/// syscall names — the exact tokens `[seccomp] allow` accepts.
fn eperm_unconditional_named() -> Vec<(&'static str, i64)> {
    let v = vec![
        // process inspection/patching of siblings
        ("ptrace", libc::SYS_ptrace),
        ("process_vm_readv", libc::SYS_process_vm_readv),
        ("process_vm_writev", libc::SYS_process_vm_writev),
        // taking a descriptor out of another process: a connection opened by one program, used by
        // another, would wear the identity of the first
        ("pidfd_getfd", libc::SYS_pidfd_getfd),
        // kernel module loading
        ("init_module", libc::SYS_init_module),
        ("finit_module", libc::SYS_finit_module),
        ("delete_module", libc::SYS_delete_module),
        // kexec / reboot
        ("kexec_load", libc::SYS_kexec_load),
        ("kexec_file_load", SYS_KEXEC_FILE_LOAD),
        ("reboot", libc::SYS_reboot),
        // introspection / perf / async-IO that hides syscalls from a filter
        ("bpf", libc::SYS_bpf),
        ("perf_event_open", libc::SYS_perf_event_open),
        ("io_uring_setup", libc::SYS_io_uring_setup),
        ("io_uring_enter", libc::SYS_io_uring_enter),
        ("io_uring_register", libc::SYS_io_uring_register),
        ("userfaultfd", libc::SYS_userfaultfd),
        // kernel keyring
        ("keyctl", libc::SYS_keyctl),
        ("add_key", libc::SYS_add_key),
        ("request_key", libc::SYS_request_key),
        // misc privileged
        ("swapon", libc::SYS_swapon),
        ("swapoff", libc::SYS_swapoff),
        ("acct", libc::SYS_acct),
        ("syslog", libc::SYS_syslog),
        ("sethostname", libc::SYS_sethostname),
        ("setdomainname", libc::SYS_setdomainname),
        ("personality", libc::SYS_personality),
        // mount / namespace family (the container-escape surface)
        ("unshare", libc::SYS_unshare),
        ("setns", libc::SYS_setns),
        ("mount", libc::SYS_mount),
        ("umount2", libc::SYS_umount2),
        ("pivot_root", libc::SYS_pivot_root),
        ("chroot", libc::SYS_chroot),
    ];
    // I/O-port access exists only on x86. The rebinding carries the same `cfg` as the
    // extension it serves, so no target declares a mutability it never uses.
    #[cfg(target_arch = "x86_64")]
    let v = {
        let mut v = v;
        v.extend_from_slice(&[("ioperm", libc::SYS_ioperm), ("iopl", libc::SYS_iopl)]);
        v
    };
    v
}

/// The ENOSYS-denied syscalls as `(name, number)` pairs: `clone3` and the new mount API, so a
/// caller falls back to the (filtered) old syscalls instead of bypassing the EPERM denylist.
///
/// Like [`eperm_unconditional_named`], this is the single source for both the filter and the
/// allow-token lookup.
fn enosys_named() -> Vec<(&'static str, i64)> {
    vec![
        ("clone3", libc::SYS_clone3),
        ("open_tree", libc::SYS_open_tree),
        ("open_tree_attr", SYS_OPEN_TREE_ATTR),
        ("move_mount", libc::SYS_move_mount),
        ("fsopen", libc::SYS_fsopen),
        ("fsconfig", libc::SYS_fsconfig),
        ("fsmount", libc::SYS_fsmount),
        ("fspick", libc::SYS_fspick),
        ("mount_setattr", libc::SYS_mount_setattr),
    ]
}

/// The number of a denied syscall by name — searching both the EPERM and ENOSYS unconditional
/// sets, and not `clone`/`ioctl`/`socket`, which are argument-filtered and handled by name in
/// [`resolve_allow`]. `None` for a name sbx does not deny, so an `allow` entry for it is refused
/// (loosening nothing).
fn denied_number(name: &str) -> Option<i64> {
    eperm_unconditional_named()
        .into_iter()
        .chain(enosys_named())
        .find(|(n, _)| *n == name)
        .map(|(_, nr)| nr)
}

/// The canonical name of a denied syscall by number, for rendering a policy back to tokens
/// (`sbx config`). `clone`/`ioctl`/`socket` are recognized explicitly; every other number is looked
/// up in the two named sets. `None` for a number that is not denied (never happens for a policy built by
/// [`resolve_allow`], whose whole-syscall lifts are all drawn from these sets).
fn denied_name(nr: i64) -> Option<&'static str> {
    if nr == libc::SYS_clone {
        return Some("clone");
    }
    if nr == libc::SYS_ioctl {
        return Some("ioctl");
    }
    if nr == libc::SYS_socket {
        return Some("socket");
    }
    eperm_unconditional_named()
        .into_iter()
        .chain(enosys_named())
        .find(|(_, n)| *n == nr)
        .map(|(n, _)| n)
}

/// The EPERM filter's rules for a given relaxation policy: the unconditional set (minus any
/// syscall the policy lifts wholesale), plus `clone` filtered on the namespace flags the policy has
/// not lifted and `ioctl` filtered on the terminal requests it has not lifted: the two that inject
/// input and the one that changes the line discipline. A default (empty) policy reproduces the full
/// mandatory denylist.
fn eperm_rules(policy: &SeccompPolicy) -> Rules {
    let mut m = Rules::new();
    for (_, nr) in eperm_unconditional_named() {
        if !policy.whole.contains(&nr) {
            m.insert(nr, vec![]); // empty rule vec = match unconditionally
        }
    }
    // clone is also ordinary fork/thread creation; deny only when it asks for a new user or mount
    // namespace — and only for a flag the policy has not lifted. If the whole syscall is lifted, or
    // every namespace flag is, clone is left entirely allowed (no entry).
    if !policy.whole.contains(&libc::SYS_clone) {
        let clone_rules: Vec<SeccompRule> = DENIED_CLONE_FLAGS
            .into_iter()
            .map(|(_, flag)| flag)
            .filter(|f| !policy.clone_flags.contains(f))
            .map(arg0_has_flag)
            .collect();
        if !clone_rules.is_empty() {
            m.insert(libc::SYS_clone, clone_rules);
        }
    }
    // ioctl is ubiquitous; deny only the requests listed that the policy has not lifted.
    if !policy.whole.contains(&libc::SYS_ioctl) {
        let ioctl_rules: Vec<SeccompRule> = DENIED_IOCTLS
            .iter()
            .map(|denied| denied.request)
            .filter(|r| !policy.ioctl_reqs.contains(r))
            .map(arg1_is)
            .collect();
        if !ioctl_rules.is_empty() {
            m.insert(libc::SYS_ioctl, ioctl_rules);
        }
    }
    m
}

/// The families of system call this cage still refuses with `EPERM`, in a form a process inside it
/// can act on, or empty when a relaxation has lifted them all.
///
/// A family is worded by what its calls are for (a debugger, a nested container), so the wording
/// holds only while every one of them is refused: with `ptrace` lifted, a debugger works, and what
/// is left of the family says nothing of one. A family lifted in part is therefore told by the
/// calls still refused, by name.
///
/// For the in-cage contract. A refusal here arrives as a permission error on a call the program
/// was entitled to make on an ordinary host, so a process reads it as a broken installation and
/// goes looking for what to fix: the same misreading a failed `ping` produces one plane over, and
/// the same remedy — say that it was deliberate. Naming the families discloses nothing a single
/// call would not: a refusal is static and total, with no human review to route around, which is
/// what makes this different from `[proc]`, where a list would name by complement what reaches a
/// person.
///
/// Derived from [`eperm_rules`], the same set the filter is compiled from, so a `[seccomp] allow`
/// that lifts a syscall changes what is said here rather than leaving the document asserting a
/// refusal this cage no longer makes. The `ENOSYS` calls and the socket families are deliberately
/// left out: what they answer is what a kernel without the call or the family answers, so a caller
/// falls back and carries on, and a fallback that works is not a fact worth spending a reader's
/// attention on.
pub(crate) fn refused_families(policy: &SeccompPolicy) -> Vec<String> {
    let rules = eperm_rules(policy);
    // Every denied call, by family, and what of it is still refused.
    let mut families: Vec<(&'static str, Vec<Option<String>>)> = Vec::new();
    let mut tell = |family: &'static str, call: String, refused: bool| {
        let call = refused.then_some(call);
        match families.iter_mut().find(|(known, _)| *known == family) {
            Some((_, calls)) => calls.push(call),
            None => families.push((family, vec![call])),
        }
    };
    for (name, nr) in eperm_unconditional_named() {
        let family = family_of(name).unwrap_or(OTHER_PRIVILEGED);
        tell(family, format!("`{name}`"), rules.contains_key(&nr));
    }
    // The two argument-filtered calls carry their family in the rule rather than in the name:
    // `clone` is denied only for the namespace flags left unlifted, `ioctl` only for the requests
    // left unlifted, so the whole syscall being present says nothing on its own.
    for (selector, flag) in DENIED_CLONE_FLAGS {
        let refused = rules.contains_key(&libc::SYS_clone) && !policy.clone_flags.contains(&flag);
        let named = selector.to_ascii_uppercase();
        tell(NAMESPACES, format!("`clone` with `CLONE_{named}`"), refused);
    }
    for denied in &DENIED_IOCTLS {
        let refused =
            rules.contains_key(&libc::SYS_ioctl) && !policy.ioctl_reqs.contains(&denied.request);
        let named = denied.selector.to_ascii_uppercase();
        tell(denied.family, format!("`ioctl` with `{named}`"), refused);
    }
    families
        .into_iter()
        .filter_map(|(family, calls)| {
            let whole = calls.iter().all(Option::is_some);
            let left: Vec<String> = calls.into_iter().flatten().collect();
            match left.as_slice() {
                [] => None,
                _ if whole => Some(family.to_string()),
                [only] => Some(format!("the call {only}")),
                [first @ .., last] => Some(format!("the calls {} and {last}", first.join(", "))),
            }
        })
        .collect()
}

/// Which family a denied syscall belongs to, phrased as what a caller was trying to do rather than
/// as a kernel subsystem: the reader is a process that just met an `EPERM`, not an author of the
/// denylist.
///
/// The groupings are the ones [`eperm_unconditional_named`] already carries as comments, and every
/// name on that list has an arm — asserted by `every_denied_syscall_belongs_to_a_named_family`,
/// which is what makes a syscall added to the denylist fail a test rather than reach the document
/// wearing another family's description. `None` is the honest answer for a name no arm claims, and
/// the caller renders it as [`OTHER_PRIVILEGED`]: vague where it cannot be precise, since a
/// confident wrong sentence is the one failure this document is written against.
fn family_of(name: &str) -> Option<&'static str> {
    Some(match name {
        "ptrace" | "process_vm_readv" | "process_vm_writev" | "pidfd_getfd" => {
            "reading or patching another process, or taking its open files (a debugger, `strace`, \
             a leak sanitizer)"
        }
        "init_module" | "finit_module" | "delete_module" | "kexec_load" | "kexec_file_load"
        | "reboot" => "loading kernel modules, and rebooting",
        "bpf" | "perf_event_open" => {
            "BPF and performance counters (`perf` and profilers built on it)"
        }
        "io_uring_setup" | "io_uring_enter" | "io_uring_register" | "userfaultfd" => {
            "io_uring and userfaultfd"
        }
        "keyctl" | "add_key" | "request_key" => "the kernel keyring",
        "unshare" | "setns" | "mount" | "umount2" | "pivot_root" | "chroot" => NAMESPACES,
        "ioperm" | "iopl" => "direct access to x86 I/O ports",
        "swapon" | "swapoff" | "acct" | "syslog" | "sethostname" | "setdomainname" => {
            "changing this machine's own settings (its hostname, swap, accounting, kernel log)"
        }
        "personality" => "changing this process's execution domain",
        _ => return None,
    })
}

/// What an unclassified denied syscall renders as. Reached only between a syscall being added to
/// the denylist and its arm being written, which the test above turns into a red build rather than
/// a wrong sentence in a document a process acts on.
const OTHER_PRIVILEGED: &str = "other privileged calls";

/// The family both the mount/namespace syscalls and an unlifted `clone` flag belong to. Named once
/// because two arms reach it, and a second spelling would read as a second family in the document.
const NAMESPACES: &str =
    "mounting, and creating namespaces (so a nested container or sandbox does not start here)";

/// The families an unlifted `ioctl` request belongs to.
const TERMINAL_INJECTION: &str = "pushing input into the terminal this cage was started from";
const LINE_DISCIPLINE: &str = "setting the line discipline of a terminal";

/// The ENOSYS filter's rules for a given relaxation policy: `clone3` and the new mount API, minus
/// any the policy lifts wholesale. A default (empty) policy reproduces the full set.
fn enosys_rules(policy: &SeccompPolicy) -> Rules {
    let mut m = Rules::new();
    for (_, nr) in enosys_named() {
        if !policy.whole.contains(&nr) {
            m.insert(nr, vec![]);
        }
    }
    m
}

/// The EAFNOSUPPORT filter's rules for a given relaxation policy: `socket` and `socketpair`, for
/// any family but [`SOCKET_FAMILIES`] and the ones the policy lifts. A bare `socket` lifts both
/// calls, for every family.
fn socket_rules(policy: &SeccompPolicy) -> Rules {
    if policy.whole.contains(&libc::SYS_socket) {
        return Rules::new();
    }
    let families = SOCKET_FAMILIES
        .into_iter()
        .chain(policy.socket_families.iter().copied());
    let rule = arg0_is_none_of(families);
    SOCKET_CALLS
        .into_iter()
        .map(|nr| (nr, vec![rule.clone()]))
        .collect()
}

/// The bit an x32 system call carries in its number (`__X32_SYSCALL_BIT`).
///
/// x32 is a third ABI on x86_64: 32-bit pointers, 64-bit registers. What matters here is how it
/// presents itself to a filter. It reports `AUDIT_ARCH_X86_64`, so the architecture check the
/// compiled filter opens with **passes**, and it carries this bit in the call number, so every rule
/// below compares against a number it can never equal. A denylist whose default action is `Allow`
/// then allows the whole of it.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Refuse anything arriving through the x32 ABI, ahead of the compiled rules.
///
/// Three instructions, prepended rather than woven in: cBPF jumps are relative to the following
/// instruction, so a block placed entirely in front leaves every offset the compiler emitted
/// untouched. It loads the call number, and returns `ENOSYS` for any number carrying
/// [`X32_SYSCALL_BIT`] — the same answer this module already gives for a call it will not let
/// through but does not want to make fatal.
///
/// It is unconditional on purpose, and it cannot be demonstrated on a host whose kernel is built
/// without `CONFIG_X86_X32_ABI` — which is most of them, and is exactly why it is written from the
/// ABI's specification rather than from a reproduction. A guard that only defends the hosts a
/// developer happened to have is not a guard.
#[cfg(target_arch = "x86_64")]
fn refuse_x32(program: &mut BpfProgram) {
    use seccompiler::sock_filter;

    const LD_W_ABS: u16 = 0x20;
    const JMP_JGE_K: u16 = 0x35;
    const RET_K: u16 = 0x06;
    const RET_ERRNO: u32 = 0x0005_0000;
    program.splice(
        0..0,
        [
            // A <- seccomp_data.nr
            sock_filter {
                code: LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // if A >= __X32_SYSCALL_BIT: fall through to the refusal; else skip it
            sock_filter {
                code: JMP_JGE_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            },
            sock_filter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: RET_ERRNO | (libc::ENOSYS as u32),
            },
        ],
    );
}

/// No such ABI here: aarch64 has one system-call convention, and the architecture check the
/// compiled filter opens with is the whole of the answer.
#[cfg(not(target_arch = "x86_64"))]
fn refuse_x32(_program: &mut BpfProgram) {}

/// Compile a rule set with the given match action into raw cBPF bytes, allowing every call it does
/// not name.
fn compile(rules: Rules, match_action: SeccompAction) -> Vec<u8> {
    compile_with(rules, SeccompAction::Allow, match_action)
}

/// Compile a rule set into raw cBPF bytes: `match_action` for the calls it names, `default` for every
/// other one.
fn compile_with(rules: Rules, default: SeccompAction, match_action: SeccompAction) -> Vec<u8> {
    let filter = SeccompFilter::new(rules, default, match_action, TARGET_ARCH)
        .expect("a statically-defined filter is always valid");
    let mut program: BpfProgram = filter.try_into().expect("the filter compiles to cBPF");
    // Every program, not one of them: each is installed on its own, and one that allows what it does
    // not name would let a bypass left open in it through.
    refuse_x32(&mut program);
    serialize(&program)
}

/// Serialize a compiled program to the raw `struct sock_filter` array bytes
/// (native-endian) that `bwrap --add-seccomp-fd` reads.
fn serialize(program: &BpfProgram) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for insn in program {
        bytes.extend_from_slice(&insn.code.to_ne_bytes());
        bytes.push(insn.jt);
        bytes.push(insn.jf);
        bytes.extend_from_slice(&insn.k.to_ne_bytes());
    }
    bytes
}

/// The compiled filters in load order for a given relaxation policy: the EPERM denylist, the ENOSYS
/// denylist, then the EAFNOSUPPORT one. Pure. A filter whose rule set the policy has fully emptied
/// is **omitted**, an empty denylist being a no-op — so the result has three entries for the default
/// (mandatory) policy and fewer only if a trusted config lifts an entire filter's worth of syscalls.
///
/// **Never none, though.** A denylist is not all a compiled filter carries: each one opens with the
/// x32 refusal [`refuse_x32`] prepends and the architecture check seccompiler emits ahead of the
/// rules, and *that* pair is not a denylist entry a config can lift — it is what keeps a foreign
/// ABI from presenting call numbers this cage's supervision was never written against. A policy
/// that lifts every denied syscall would, with no filter left to carry it, hand the cage an
/// `int 0x80` `execve` that the proc-shim's notification filter — native numbers, no `arch` load —
/// never matches, so the exec would run unsupervised. So a policy that empties every rule set still
/// gets one filter: no rules, and the guard alone.
///
/// An empty rule set compiles: seccompiler's `validate` rejects only identical match and mismatch
/// actions, and its code generator short-circuits an empty rule map to the architecture check plus
/// the default action.
fn programs(policy: &SeccompPolicy) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(3);
    for (rules, errno) in [
        (eperm_rules(policy), libc::EPERM),
        (enosys_rules(policy), libc::ENOSYS),
        (socket_rules(policy), libc::EAFNOSUPPORT),
    ] {
        if !rules.is_empty() {
            out.push(compile(rules, SeccompAction::Errno(errno as u32)));
        }
    }
    if out.is_empty() {
        out.push(compile(
            Rules::new(),
            SeccompAction::Errno(libc::ENOSYS as u32),
        ));
    }
    out
}

/// Write each compiled filter into an anonymous in-memory file, ready to hand to
/// `bwrap --add-seccomp-fd`. The descriptors are close-on-exec, and reach bwrap inside the command
/// [`super::argv::compose`] builds, which holds them and hands them to the exec
/// ([`super::argv::CageCommand`]). (No `memfd` seal is applied or needed — the file is written,
/// rewound, and read once by bwrap.)
pub(super) fn memfds(policy: &SeccompPolicy) -> io::Result<Vec<File>> {
    programs(policy)
        .into_iter()
        .map(|p| write_to_memfd(&p))
        .collect()
}

/// The ownership calls, which [`ownership_noop_memfd`] answers with success and does not perform.
/// `chown` and `lchown` exist only on x86; every architecture routes through `fchownat`.
fn ownership_rules() -> Rules {
    let mut m = Rules::new();
    for nr in [libc::SYS_fchown, libc::SYS_fchownat] {
        m.insert(nr, vec![]);
    }
    #[cfg(target_arch = "x86_64")]
    for nr in [libc::SYS_chown, libc::SYS_lchown] {
        m.insert(nr, vec![]);
    }
    m
}

/// A filter that makes every change of ownership succeed without taking place, for a cage mapped
/// to uid 0 in a namespace of its own ([`super::spec::SandboxSpec::rooted_in_its_namespace`]).
///
/// Such a cage holds one id and nothing else, so a `chown` to any other owner or group is
/// `EINVAL`: the id has no mapping. A distribution's package scripts make that call as a matter
/// of course (Debian's `fontconfig-config` gives `/usr/local/share/fonts` to group `staff`), and
/// the install then fails on a step whose outcome nothing keeps: the tree is unpacked and consumed
/// by one host uid, and no owner an image records survives into it. Answering success is what
/// containers-storage calls `ignore_chown_errors`, for the same single mapping. A `chown` to the
/// one mapped id changes nothing either, so skipping every one loses nothing a successful call
/// would have kept.
///
/// `ERRNO(0)` is the kernel's own form of that answer: the call returns 0 and is never executed.
/// It is loaded beside the mandatory filters, never instead of them, and only there: a launch runs
/// as the user's own uid, where a `chown` means what it says.
pub(crate) fn ownership_noop_memfd() -> io::Result<File> {
    write_to_memfd(&compile(ownership_rules(), SeccompAction::Errno(0)))
}

fn write_to_memfd(bytes: &[u8]) -> io::Result<File> {
    super::memfd::write(c"sbx-seccomp", bytes)
}

/// The compiled denylist filters (serialized cBPF) for `policy`, in load order — the
/// same bytes [`memfds`] hands to bwrap, exposed for direct in-process installation
/// by [`install_filters`]. `sbx session attach` needs this because, entering an existing
/// cage's namespaces, there is no bwrap to load the filters for it.
pub(crate) fn filter_bytes(policy: &SeccompPolicy) -> Vec<Vec<u8>> {
    programs(policy)
}

/// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, …)` — the classic filter install
/// (`SECCOMP_MODE_STRICT` is 1, `SECCOMP_MODE_FILTER` is 2).
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// Install each compiled filter on the *calling thread* via `prctl`, stacking them
/// exactly as bwrap's `--add-seccomp-fd` do (a non-matching filter yields
/// *allow*, an `errno` action outranks it). Returns `false` on the first failure.
///
/// Async-signal-safe: called between `fork` and `exec` (in `sbx session attach`'s cage-entry
/// child), it only reads the prebuilt bytes and builds a `sock_fprog` on the stack —
/// no allocation. The caller MUST have set `PR_SET_NO_NEW_PRIVS` first, or an
/// unprivileged install is refused with `EACCES`.
pub(crate) fn install_filters(filters: &[Vec<u8>]) -> bool {
    for bytes in filters {
        // Each cBPF instruction serializes to 8 bytes (see `serialize`).
        let prog = libc::sock_fprog {
            len: (bytes.len() / 8) as libc::c_ushort,
            filter: bytes.as_ptr() as *mut libc::sock_filter,
        };
        // SAFETY: `prog` is a valid `sock_fprog` for the duration of the call, and
        // `PR_SET_SECCOMP` with `SECCOMP_MODE_FILTER` reads it to install the filter
        // on the current thread. No memory is retained past the call.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog,
            )
        };
        if rc != 0 {
            return false;
        }
    }
    true
}

/// A resolved relaxation of the mandatory denylist: which denied syscalls (or argument-filtered
/// sub-rules) a trusted `[seccomp] allow` re-permits. The **default is empty** — the full
/// mandatory denylist, byte-identical to a cage with no `[seccomp]` config. Only a trusted config
/// (global or a trusted project) contributes to it; the layering is a **union** (a security field
/// that only ever subtracts from the denied set, like `forward` only ever adds ports).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SeccompPolicy {
    /// Denied syscalls (by number) lifted wholesale — a bare token like `ptrace`, or a bare
    /// `clone`/`ioctl`/`socket` (which drops all of that syscall's argument-filtered rules).
    whole: BTreeSet<i64>,
    /// `clone` namespace flags lifted individually (a `clone:newns` token), effective only while
    /// `clone` is not lifted wholesale.
    clone_flags: BTreeSet<u64>,
    /// `ioctl` requests lifted individually (an `ioctl:tiocsti` token), effective only while
    /// `ioctl` is not lifted wholesale.
    ioctl_reqs: BTreeSet<u64>,
    /// Socket families lifted individually (a `socket:vsock` token), effective only while `socket`
    /// is not lifted wholesale.
    socket_families: BTreeSet<libc::c_int>,
}

/// What one resolved `[seccomp] allow` token lifts, against the denylist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Allow {
    /// Lift a whole denied syscall (a bare name, including a bare `clone`/`ioctl`/`socket`).
    Whole(i64),
    /// Lift one `clone` namespace flag (`clone:newns`/`clone:newuser`).
    CloneFlag(u64),
    /// Lift one `ioctl` request (`ioctl:tiocsti`, `ioctl:tioclinux`, `ioctl:tiocsetd`).
    IoctlReq(u64),
    /// Lift one socket family (`socket:vsock`, and the others of `LIFTED_FAMILIES`).
    SocketFamily(libc::c_int),
}

/// The escape surface a token reopens — surfaced by the resolver as a graduated warning so a
/// trusted operator sees exactly what they are opening. Tokens that only reduce defense-in-depth
/// (e.g. `ptrace`, `perf_event_open`) carry no caution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caution {
    /// Reopens unprivileged user-namespace creation (bare `clone`, `clone:newuser`, `clone3`).
    Userns,
    /// Reopens injecting input into the controlling terminal (`ioctl:tiocsti`, `ioctl:tioclinux`).
    TerminalInjection,
    /// Reopens setting a terminal's line discipline (`ioctl:tiocsetd`): where the host loads one on
    /// request, the cage picks a kernel module and drives it through a terminal of its own.
    LineDiscipline,
    /// Reopens both of the two above (bare `ioctl`).
    EveryIoctl,
    /// Reopens a socket family beside the four every cage opens (bare `socket`, `socket:vsock` and
    /// the like): what goes through one meets no `[network]` rule and appears in no log, and the
    /// call has a host load the family's kernel module on request.
    SocketFamily,
    /// Reopens making an `io_uring` (`io_uring_setup`), through which a file is opened and a socket
    /// of any family made without the calls that are filtered and watched. The two other calls act
    /// on a ring, and only this one makes it.
    Ring,
    /// Reopens the kernel's keyrings (`keyctl`, `add_key`, `request_key`). A process is handed the
    /// session keyring of the one that started it, so the cage's is the one of the login session
    /// `sbx` was launched from, with the keys kept in it.
    Keyring,
    /// Reopens tearing down a mount (`umount2`). The cage's own mounts are out of its reach: the
    /// cage holds no capability, and a nested namespace receives them locked.
    Unmount,
}

impl Caution {
    /// A short phrase naming what the token reopens, for the resolver's warning.
    pub(crate) fn reopens(self) -> &'static str {
        match self {
            Caution::Userns => "unprivileged user-namespace creation",
            Caution::TerminalInjection => "terminal input injection",
            Caution::LineDiscipline => {
                "setting a terminal's line discipline (kernel code a host may load on request)"
            }
            Caution::EveryIoctl => {
                "terminal input injection, and setting a terminal's line discipline (kernel code \
                 a host may load on request)"
            }
            Caution::SocketFamily => {
                "a kind of socket `[network]` neither rules nor logs (kernel code a host may load \
                 on request)"
            }
            Caution::Ring => {
                "making an io_uring (it opens files `[fs] scan` does not see, and makes any kind \
                 of socket, those `[network]` neither rules nor logs included)"
            }
            Caution::Keyring => {
                "the kernel keyring of the login session sbx runs in, and the keys kept there"
            }
            Caution::Unmount => {
                "tearing down a mount (only one made in a nested namespace: the cage's own, \
                 control-plane pins and `[fs]` masks among them, stay locked)"
            }
        }
    }
}

/// Resolve one `[seccomp] allow` token against the denylist. A bare syscall name lifts the whole
/// syscall; `clone`/`ioctl`/`socket` additionally accept a `:selector` (`clone:newns`,
/// `ioctl:tioclinux`, `socket:vsock`) that lifts only that sub-rule. Returns the lift plus any
/// [`Caution`] the caller should surface. `Err` names why the token is unusable (unknown syscall,
/// bad or superfluous selector) so the caller drops it with a warning — an unrecognized token must
/// loosen nothing (fail-closed). The token is trimmed here; comma-splitting a single string into
/// several tokens is the caller's job.
pub(crate) fn resolve_allow(token: &str) -> Result<(Allow, Option<Caution>), String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("empty entry".to_string());
    }
    if let Some((name, selector)) = token.split_once(':') {
        return match name {
            "clone" => match DENIED_CLONE_FLAGS
                .iter()
                .find(|(name, _)| *name == selector)
            {
                Some((_, flag)) => {
                    let caution = (*flag == CLONE_NEWUSER).then_some(Caution::Userns);
                    Ok((Allow::CloneFlag(*flag), caution))
                }
                None => Err(format!(
                    "unknown clone flag `{selector}` (expected `newuser` or `newns`)"
                )),
            },
            "ioctl" => match DENIED_IOCTLS.iter().find(|d| d.selector == selector) {
                Some(denied) => Ok((Allow::IoctlReq(denied.request), Some(denied.caution))),
                None => Err(format!(
                    "unknown ioctl request `{selector}` (expected `tiocsti`, `tioclinux` or \
                     `tiocsetd`)"
                )),
            },
            "socket" => match LIFTED_FAMILIES.iter().find(|(name, _)| *name == selector) {
                Some((_, family)) => {
                    Ok((Allow::SocketFamily(*family), Some(Caution::SocketFamily)))
                }
                None => Err(format!(
                    "unknown socket family `{selector}` (expected `alg`, `bluetooth`, `can`, \
                     `packet` or `vsock`; `socket` gives every family back)"
                )),
            },
            other => Err(format!(
                "`{other}` takes no `:selector` (only `clone`, `ioctl` and `socket` are \
                 argument-filtered)"
            )),
        };
    }
    match token {
        // The argument-filtered syscalls, lifted wholesale (every flag/request/family). The caution
        // names what the coarse form reopens; the `:selector` form above is the narrow alternative.
        "clone" => Ok((Allow::Whole(libc::SYS_clone), Some(Caution::Userns))),
        "ioctl" => Ok((Allow::Whole(libc::SYS_ioctl), Some(Caution::EveryIoctl))),
        "socket" => Ok((Allow::Whole(libc::SYS_socket), Some(Caution::SocketFamily))),
        name => match denied_number(name) {
            Some(nr) => {
                let caution = match name {
                    "umount2" => Some(Caution::Unmount),
                    "io_uring_setup" => Some(Caution::Ring),
                    "keyctl" | "add_key" | "request_key" => Some(Caution::Keyring),
                    // clone3 cannot be argument-filtered (its flags live behind a struct pointer a
                    // cBPF cannot read), so lifting it reopens unfiltered namespace creation.
                    "clone3" => Some(Caution::Userns),
                    // `unshare(CLONE_NEWUSER)` creates a user namespace exactly as `clone` does,
                    // and there is no `:selector` form to narrow it to the harmless flags — so the
                    // bare token is the wholesale lift. It carried no caution while its two
                    // siblings did, which left the one spelling of this grant that says nothing.
                    "unshare" => Some(Caution::Userns),
                    _ => None,
                };
                Ok((Allow::Whole(nr), caution))
            }
            None => Err(format!("`{name}` is not in sbx's seccomp denylist")),
        },
    }
}

impl SeccompPolicy {
    /// Record one resolved allowance.
    pub(crate) fn allow(&mut self, a: Allow) {
        match a {
            Allow::Whole(nr) => {
                self.whole.insert(nr);
            }
            Allow::CloneFlag(f) => {
                self.clone_flags.insert(f);
            }
            Allow::IoctlReq(r) => {
                self.ioctl_reqs.insert(r);
            }
            Allow::SocketFamily(f) => {
                self.socket_families.insert(f);
            }
        }
    }

    /// Whether this policy relaxes nothing — the mandatory baseline. When true, [`programs`]
    /// yields exactly the three mandatory filters, identical to a cage with no `[seccomp]` config.
    pub(crate) fn is_empty(&self) -> bool {
        self.whole.is_empty()
            && self.clone_flags.is_empty()
            && self.ioctl_reqs.is_empty()
            && self.socket_families.is_empty()
    }

    /// Union another policy's allowances into this one — the merge used for both the
    /// project-over-global baseline and an app overlay onto the baseline. Additive by nature
    /// (a lifted syscall stays lifted), so a trusted layer's relaxation survives an overlay.
    pub(crate) fn union(&mut self, other: &SeccompPolicy) {
        self.whole.extend(&other.whole);
        self.clone_flags.extend(&other.clone_flags);
        self.ioctl_reqs.extend(&other.ioctl_reqs);
        self.socket_families.extend(&other.socket_families);
    }

    /// The canonical, sorted token strings this policy allows — for `sbx config` display. Derived
    /// from the same name tables the parse used, so what is shown can never drift from what the
    /// cage enforces. A `clone`/`ioctl`/`socket` lifted wholesale renders as the bare name; a lifted
    /// flag, request or family renders in its `:selector` form.
    pub(crate) fn tokens(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for nr in &self.whole {
            out.push(denied_name(*nr).unwrap_or("unknown").to_string());
        }
        for (name, flag) in DENIED_CLONE_FLAGS {
            if self.clone_flags.contains(&flag) {
                out.push(format!("clone:{name}"));
            }
        }
        for denied in &DENIED_IOCTLS {
            if self.ioctl_reqs.contains(&denied.request) {
                out.push(format!("ioctl:{}", denied.selector));
            }
        }
        for (name, family) in LIFTED_FAMILIES {
            if self.socket_families.contains(&family) {
                out.push(format!("socket:{name}"));
            }
        }
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One instruction, decoded from the serialized `struct sock_filter` bwrap reads.
    fn insn(bytes: &[u8], at: usize) -> (u16, u8, u8, u32) {
        let w = &bytes[at * 8..at * 8 + 8];
        (
            u16::from_ne_bytes([w[0], w[1]]),
            w[2],
            w[3],
            u32::from_ne_bytes([w[4], w[5], w[6], w[7]]),
        )
    }

    /// Where the architecture check sits in an emitted program: behind the three instructions
    /// [`refuse_x32`] prepends on x86_64, and first on an architecture that has no second ABI.
    #[cfg(target_arch = "x86_64")]
    const ARCH_CHECK_AT: usize = 3;
    #[cfg(not(target_arch = "x86_64"))]
    const ARCH_CHECK_AT: usize = 0;

    /// Every compiled filter opens by refusing the x32 ABI, and the architecture check it was
    /// already opening with still follows.
    ///
    /// Decoded from what [`programs`] actually emits — the bytes bwrap is handed — rather than by
    /// calling the guard and checking the guard. A filter that forgot to apply it would pass the
    /// second and fail this.
    ///
    /// It has to be read out of the instructions rather than exercised, because the ABI it defends
    /// against does not exist on a kernel built without `CONFIG_X86_X32_ABI` — most of them, this
    /// machine included. The constants are spelled out so they can be compared by eye against
    /// `seccomp(2)` instead of trusted through a name.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn every_filter_refuses_the_x32_abi_before_it_looks_at_anything_else() {
        let compiled = programs(&SeccompPolicy::default());
        assert_eq!(compiled.len(), 3, "the default policy emits every filter");
        for program in &compiled {
            // A <- seccomp_data.nr (a word at offset 0)
            assert_eq!(insn(program, 0), (0x20, 0, 0, 0));
            // if A >= 0x40000000 fall through to the return (jt = 0), else skip it (jf = 1)
            assert_eq!(insn(program, 1), (0x35, 0, 1, 0x4000_0000));
            // return ENOSYS: SECCOMP_RET_ERRNO (0x00050000) with the errno in the low bits
            assert_eq!(insn(program, 2), (0x06, 0, 0, 0x0005_0000 | 38));
            assert_eq!(libc::ENOSYS, 38, "the errno the line above spells out");

            // ...and the compiler's own prologue is intact behind it: load the architecture, and
            // kill anything that is not the one this filter was built for.
            assert_eq!(insn(program, ARCH_CHECK_AT), (0x20, 0, 0, 4));
            assert_eq!(insn(program, ARCH_CHECK_AT + 1).0, 0x15);
            assert_eq!(insn(program, ARCH_CHECK_AT + 1).3, 0xc000_003e);
            assert_eq!(
                insn(program, ARCH_CHECK_AT + 2),
                (0x06, 0, 0, 0x8000_0000),
                "an architecture this filter does not know is killed, not allowed"
            );
        }
    }

    use std::io::Read;

    /// `kexec_file_load` is denied on every architecture sbx builds for, under its own number.
    ///
    /// The `libc` crate does not name this constant on every target (see [`SYS_KEXEC_FILE_LOAD`]),
    /// and where the name is missing the compiler proposes `SYS_kexec_load` as a near-match. Taking
    /// that suggestion, or dropping the entry, leaves the denylist naming a call it does not deny —
    /// both are silent, and both are what this refuses.
    #[test]
    fn kexec_file_load_is_denied_under_its_own_number() {
        let named = eperm_unconditional_named();
        let nr = named
            .iter()
            .find_map(|(name, nr)| (*name == "kexec_file_load").then_some(*nr))
            .expect("`kexec_file_load` is on the mandatory denylist");
        assert_ne!(
            nr,
            libc::SYS_kexec_load,
            "`kexec_file_load` carries `kexec_load`'s number; one of the two calls is unfiltered"
        );
        assert!(eperm_rules(&SeccompPolicy::default()).contains_key(&nr));
        // Where `libc` names it, its own constant is the oracle for the number written here.
        #[cfg(target_arch = "x86_64")]
        assert_eq!(nr, libc::SYS_kexec_file_load);
    }

    /// What the in-cage contract is told tracks the filter, not the mandatory list.
    ///
    /// The baseline names the families a process actually meets, and a `[seccomp] allow` that
    /// lifts a family drops it: the document would otherwise assert a refusal this cage no longer
    /// makes, which is the class of false fact it exists to prevent.
    #[test]
    fn the_families_named_in_the_contract_follow_the_filter() {
        let base = refused_families(&SeccompPolicy::default());
        assert!(
            base.iter().any(|f| f.contains("`strace`")),
            "the debugger family is on the mandatory denylist: {base:?}"
        );
        assert!(
            [NAMESPACES, TERMINAL_INJECTION, LINE_DISCIPLINE]
                .iter()
                .all(|family| base.iter().any(|said| said == family)),
            "the two argument-filtered calls carry families of their own: {base:?}"
        );
        // One request lifted takes its own family out, and no other's.
        let mut one = SeccompPolicy::default();
        one.allow(Allow::IoctlReq(TIOCSETD));
        let after = refused_families(&one);
        assert!(
            after.iter().any(|said| said == TERMINAL_INJECTION)
                && !after.iter().any(|said| said == LINE_DISCIPLINE),
            "{after:?}"
        );

        let mut lifted = SeccompPolicy::default();
        for nr in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_getfd,
        ] {
            lifted.allow(Allow::Whole(nr));
        }
        let after = refused_families(&lifted);
        assert!(
            !after.iter().any(|f| f.contains("`strace`")),
            "a lifted family must leave the document with it: {after:?}"
        );
        assert!(
            after.iter().any(|said| said == NAMESPACES),
            "lifting one family says nothing about the others: {after:?}"
        );
    }

    /// The calls refused outright are those the guide lists, neither more nor less: one lost from
    /// the list the filters are built from would be given to the cage while its page says it is
    /// not.
    #[test]
    fn the_calls_refused_are_those_the_guide_lists() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs-site/docs/guide/concepts/enforcement.md");
        let page = std::fs::read_to_string(page).unwrap();
        // The calls of each bullet under `title`, which come after the name of what they share.
        let listed = |title: &str| -> Vec<(String, Vec<String>)> {
            let (_, section) = page.split_once(title).unwrap();
            let section = section.split("\n### ").next().unwrap();
            let bullets = section.split("\n- ").skip(1).map(|bullet| {
                let (shared, calls) = bullet.split_once("**:").unwrap_or((bullet, bullet));
                let calls = calls.split('`').skip(1).step_by(2).map(str::to_string);
                (shared.to_string(), calls.collect())
            });
            bullets.collect()
        };
        let names = |calls: Vec<(&'static str, i64)>| -> BTreeSet<String> {
            calls.iter().map(|(name, _)| name.to_string()).collect()
        };

        let mut told: BTreeSet<String> = listed("### The EPERM set")
            .into_iter()
            .filter(|(shared, _)| !shared.starts_with("**argument-filtered"))
            .flat_map(|(_, calls)| calls)
            .collect();
        // The page names the one architecture that has the last two calls.
        told.remove("x86_64");
        if !cfg!(target_arch = "x86_64") {
            told.retain(|call| !["ioperm", "iopl"].contains(&call.as_str()));
        }
        assert_eq!(names(eperm_unconditional_named()), told);

        let mount_api = listed("### The ENOSYS set")
            .into_iter()
            .find(|(shared, _)| shared.contains("the new mount API"));
        let mut told: BTreeSet<String> = mount_api.unwrap().1.into_iter().collect();
        told.insert("clone3".to_string());
        assert_eq!(names(enosys_named()), told);
    }

    /// The flags and requests the filters compare an argument with are the kernel's own. A call is
    /// refused for asking one of them, so a wrong number refuses another and lets this one by. What
    /// a cage is answered cannot tell for a mount namespace: its kernel refuses that one as well.
    #[test]
    fn the_arguments_refused_are_the_numbers_of_the_system() {
        let flags = [libc::CLONE_NEWUSER, libc::CLONE_NEWNS].map(|flag| flag as u64);
        assert_eq!([CLONE_NEWUSER, CLONE_NEWNS], flags);
        let requests = [libc::TIOCSTI, libc::TIOCLINUX, libc::TIOCSETD]
            .map(|request| u64::from(u32::try_from(request).expect("a request of 32 bits")));
        assert_eq!([TIOCSTI, TIOCLINUX, TIOCSETD], requests);
    }

    /// A family lifted in part is told by the calls still refused, never by what it was for: the
    /// one use the wording gives may be the very one the `allow` opened.
    #[test]
    fn a_family_lifted_in_part_is_told_by_the_calls_left() {
        let told = |tokens: &[&str]| {
            let mut policy = SeccompPolicy::default();
            for token in tokens {
                policy.allow(resolve_allow(token).unwrap().0);
            }
            refused_families(&policy)
        };
        for (tokens, gone, left) in [
            (
                &["ptrace"][..],
                family_of("ptrace").unwrap(),
                "the calls `process_vm_readv`, `process_vm_writev` and `pidfd_getfd`",
            ),
            (
                &["perf_event_open"],
                family_of("bpf").unwrap(),
                "the call `bpf`",
            ),
            (
                &["clone:newuser"],
                NAMESPACES,
                "the calls `unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `chroot` and \
                 `clone` with `CLONE_NEWNS`",
            ),
            (
                &["ioctl:tiocsti"],
                TERMINAL_INJECTION,
                "the call `ioctl` with `TIOCLINUX`",
            ),
        ] {
            let after = told(tokens);
            assert!(
                !after.iter().any(|said| said == gone),
                "{tokens:?}: {after:?}"
            );
            assert!(
                after.iter().any(|said| said == left),
                "{tokens:?}: {after:?}"
            );
            assert_eq!(after.len(), told(&[]).len(), "{tokens:?}: {after:?}");
        }
        // A bare `clone` or `ioctl` lifts every flag and every request.
        let bare = told(&["clone", "ioctl"]);
        assert!(
            !bare
                .iter()
                .any(|said| said.contains("`clone`") || said.contains("`ioctl`")),
            "{bare:?}"
        );
    }

    /// Each row of the guide's table of needs opens what it says it opens: the tokens it gives are
    /// ones an `allow` takes, and the agent is no longer told that the use is refused.
    #[test]
    fn no_need_the_guide_opens_is_still_told_as_refused() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs-site/docs/guide/configuration/seccomp.md");
        let page = std::fs::read_to_string(page).unwrap();
        let mut opened: Vec<String> = Vec::new();
        let mut rows = 0;
        let table = page
            .lines()
            .skip_while(|l| !l.starts_with("| Tool / need |"));
        for row in table.skip(2).take_while(|l| l.starts_with('|')) {
            rows += 1;
            let entry = row.split('|').nth(3).unwrap();
            let own = entry.split('"').skip(1).step_by(2).map(str::to_string);
            // The one row that adds to the row above it says so.
            if !entry.contains("the `bwrap` row") {
                opened.clear();
            }
            opened.extend(own);
            assert!(!opened.is_empty(), "{row}");
            let mut policy = SeccompPolicy::default();
            for token in &opened {
                policy.allow(resolve_allow(token).unwrap().0);
            }
            let said = refused_families(&policy);
            for token in &opened {
                let call = token.split(':').next().unwrap();
                let family = match call {
                    "clone" => Some(NAMESPACES),
                    _ => family_of(call),
                };
                assert!(
                    !said.iter().any(|told| Some(told.as_str()) == family),
                    "{row}: {said:?}"
                );
            }
        }
        assert!(rows > 5, "{rows} row(s) read");
    }

    /// Every denied syscall has a description of its own, so none of them reaches the in-cage
    /// contract wearing another family's.
    ///
    /// The catch-all exists for the window between a syscall joining the denylist and its arm
    /// being written, and this is what closes that window at build time instead of leaving a
    /// confident wrong sentence in a document a process acts on. It walks the denylist itself, so
    /// it covers whatever this target's `cfg` put there.
    #[test]
    fn every_denied_syscall_belongs_to_a_named_family() {
        for (name, _) in eperm_unconditional_named() {
            assert!(
                family_of(name).is_some(),
                "`{name}` is denied but unclassified: it would be announced as \
                 `{OTHER_PRIVILEGED}`, so give it an arm in `family_of`"
            );
        }
    }

    /// A policy that lifts everything leaves nothing to announce, and the section is then absent
    /// rather than empty — the same shape every other plane of that document takes.
    #[test]
    fn a_fully_lifted_policy_names_no_family() {
        let mut lifted = SeccompPolicy::default();
        for (_, nr) in eperm_unconditional_named() {
            lifted.allow(Allow::Whole(nr));
        }
        lifted.allow(Allow::Whole(libc::SYS_clone));
        lifted.allow(Allow::Whole(libc::SYS_ioctl));
        assert!(refused_families(&lifted).is_empty());
    }

    /// Every call that changes an owner is answered by the ownership filter, and nothing else is:
    /// the filter says success without acting, so a call outside this family would be one a build
    /// is told happened when it did not.
    #[test]
    fn the_ownership_filter_covers_the_chown_family_and_only_it() {
        let rules = ownership_rules();
        assert!(rules.contains_key(&libc::SYS_fchown));
        assert!(rules.contains_key(&libc::SYS_fchownat));
        #[cfg(target_arch = "x86_64")]
        {
            assert!(rules.contains_key(&libc::SYS_chown));
            assert!(rules.contains_key(&libc::SYS_lchown));
        }
        for nr in [
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_setgroups,
        ] {
            assert!(
                !rules.contains_key(&nr),
                "a change of identity is not faked: a program that drops privileges checks it did"
            );
        }
        assert!(ownership_noop_memfd().is_ok(), "the filter compiles");
    }

    #[test]
    fn the_denylists_are_disjoint() {
        let eperm = eperm_rules(&SeccompPolicy::default());
        let enosys = enosys_rules(&SeccompPolicy::default());
        let sockets = socket_rules(&SeccompPolicy::default());
        let every: Vec<&i64> = [&eperm, &enosys, &sockets]
            .into_iter()
            .flat_map(|rules| rules.keys())
            .collect();
        let once: BTreeSet<&i64> = every.iter().copied().collect();
        assert_eq!(
            once.len(),
            every.len(),
            "a syscall is in two filters; their actions would compete"
        );
    }

    #[test]
    fn the_eperm_set_covers_the_surface_and_the_mount_ns_family() {
        let m = eperm_rules(&SeccompPolicy::default());
        for nr in [
            libc::SYS_ptrace,
            // the identity of an egress connection is the program holding it, which a borrowed
            // descriptor would forge
            libc::SYS_pidfd_getfd,
            libc::SYS_bpf,
            libc::SYS_io_uring_setup,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_perf_event_open,
            // mount/ns family
            libc::SYS_unshare,
            libc::SYS_mount,
            // `umount2` stays denied by default as surface reduction. What keeps a pinned mountpoint
            // up is the kernel, not this entry: the cage holds no capability, and a nested
            // namespace receives the cage's mounts locked.
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_setns,
        ] {
            assert!(m.contains_key(&nr), "EPERM set is missing syscall {nr}");
        }
        // clone and ioctl are present but conditionally (non-empty rule vecs).
        assert_eq!(m.get(&libc::SYS_clone).map(Vec::len), Some(2));
        assert_eq!(
            m.get(&libc::SYS_ioctl).map(Vec::len),
            Some(DENIED_IOCTLS.len())
        );
    }

    #[test]
    fn the_enosys_set_is_clone3_and_the_new_mount_api() {
        let m = enosys_rules(&SeccompPolicy::default());
        for nr in [
            libc::SYS_clone3,
            libc::SYS_fsopen,
            libc::SYS_fsmount,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_mount_setattr,
            467, // `open_tree_attr`, on x86_64 and on aarch64
        ] {
            assert!(m.contains_key(&nr), "ENOSYS set is missing syscall {nr}");
        }
    }

    #[test]
    fn the_egress_and_toolchain_carve_outs_stay_allowed() {
        let eperm = eperm_rules(&SeccompPolicy::default());
        let enosys = enosys_rules(&SeccompPolicy::default());
        // The egress forwarder (socat TCP-LISTEN→UNIX-CONNECT) needs socket/socketpair/recvfrom;
        // the first two are filtered on their family, elsewhere (`socket_rules`).
        // The inbound forwarder (socat UNIX-LISTEN→TCP-CONNECT) additionally needs the server
        // socket primitives — bind/listen/accept/connect/sendto — which were never denied, but
        // pinning them here guards against a future denylist that would silently break inbound.
        for nr in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_recvfrom,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_connect,
            libc::SYS_sendto,
        ] {
            assert!(!eperm.contains_key(&nr), "carve-out {nr} must stay allowed");
            assert!(
                !enosys.contains_key(&nr),
                "carve-out {nr} must stay allowed"
            );
        }
    }

    /// A `[seccomp] allow` that names every denied syscall empties every rule set — and a filter
    /// carries more than its rules. The architecture check and the x32 refusal are not denylist
    /// entries a config can lift: they are what stops a second ABI from presenting call numbers
    /// this cage's supervision was never written against, and with no filter emitted at all an
    /// `int 0x80` `execve` would reach the proc-shim's notification filter, which compares native
    /// numbers and never matches it — an exec neither denied nor announced.
    ///
    /// The lift is built from the same name tables the filter denies from, so it cannot fall
    /// behind a syscall added to the denylist later; that every rule set really is empty is
    /// asserted first, or the rest of this test would be about a policy that lifts nothing.
    #[test]
    fn a_policy_that_lifts_every_denied_syscall_still_carries_the_abi_guard() {
        let mut policy = SeccompPolicy::default();
        for (name, _) in eperm_unconditional_named()
            .into_iter()
            .chain(enosys_named())
        {
            let (allow, _) = resolve_allow(name).expect("a name the denylist itself spells");
            policy.allow(allow);
        }
        for name in ["clone", "ioctl", "socket"] {
            let (allow, _) = resolve_allow(name).expect("an argument-filtered call, wholesale");
            policy.allow(allow);
        }
        assert!(
            eperm_rules(&policy).is_empty()
                && enosys_rules(&policy).is_empty()
                && socket_rules(&policy).is_empty(),
            "the lift must be total, or this test measures nothing"
        );

        let compiled = programs(&policy);
        assert_eq!(
            compiled.len(),
            1,
            "a fully lifted policy still ships the guard, and only the guard"
        );
        let program = &compiled[0];
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(insn(program, 0), (0x20, 0, 0, 0));
            assert_eq!(insn(program, 1), (0x35, 0, 1, 0x4000_0000));
            assert_eq!(insn(program, 2), (0x06, 0, 0, 0x0005_0000 | 38));
        }
        assert_eq!(insn(program, ARCH_CHECK_AT), (0x20, 0, 0, 4));
        assert_eq!(insn(program, ARCH_CHECK_AT + 1).0, 0x15);
        assert_eq!(
            insn(program, ARCH_CHECK_AT + 2),
            (0x06, 0, 0, 0x8000_0000),
            "a foreign ABI is killed here too, not allowed through an empty denylist"
        );
    }

    #[test]
    fn every_filter_compiles_to_a_non_empty_program() {
        let progs = programs(&SeccompPolicy::default());
        assert_eq!(
            progs.len(),
            3,
            "the default policy yields every mandatory filter"
        );
        for prog in &progs {
            assert!(!prog.is_empty() && prog.len() % 8 == 0);
        }
    }

    #[test]
    fn resolve_allow_parses_bare_names_selectors_and_rejects_unknowns() {
        // A bare unconditional name lifts the whole syscall, no caution.
        assert!(
            matches!(resolve_allow("ptrace"), Ok((Allow::Whole(nr), None)) if nr == libc::SYS_ptrace)
        );
        // A bare argument-filtered name lifts the whole syscall, with its caution.
        assert!(
            matches!(resolve_allow("clone"), Ok((Allow::Whole(nr), Some(Caution::Userns))) if nr == libc::SYS_clone)
        );
        assert!(matches!(
            resolve_allow("ioctl"),
            Ok((Allow::Whole(_), Some(Caution::EveryIoctl)))
        ));
        // The keyrings the cage is handed are the login session's.
        for token in ["keyctl", "add_key", "request_key"] {
            let lifted = resolve_allow(token);
            assert!(
                matches!(lifted, Ok((Allow::Whole(_), Some(Caution::Keyring)))),
                "{token}: {lifted:?}"
            );
        }
        // The two syscalls with a specific, non-default caution.
        assert!(matches!(
            resolve_allow("umount2"),
            Ok((Allow::Whole(_), Some(Caution::Unmount)))
        ));
        assert!(matches!(
            resolve_allow("clone3"),
            Ok((Allow::Whole(_), Some(Caution::Userns)))
        ));
        // `unshare(CLONE_NEWUSER)` creates a user namespace as surely as `clone` does, and takes no
        // `:selector` to narrow it — so the bare token is the wholesale lift and must say so. It
        // was the one spelling of this grant that resolved silently.
        assert!(matches!(
            resolve_allow("unshare"),
            Ok((Allow::Whole(_), Some(Caution::Userns)))
        ));
        // Selectors lift only the named sub-rule; `newns` reopens nothing worth a caution,
        // `newuser` and the ioctl requests do.
        assert!(
            matches!(resolve_allow("clone:newns"), Ok((Allow::CloneFlag(f), None)) if f == CLONE_NEWNS)
        );
        assert!(matches!(
            resolve_allow("clone:newuser"),
            Ok((Allow::CloneFlag(_), Some(Caution::Userns)))
        ));
        assert!(
            matches!(resolve_allow("ioctl:tioclinux"), Ok((Allow::IoctlReq(r), Some(Caution::TerminalInjection))) if r == TIOCLINUX)
        );
        assert!(
            matches!(resolve_allow("ioctl:tiocsetd"), Ok((Allow::IoctlReq(r), Some(Caution::LineDiscipline))) if r == TIOCSETD)
        );
        assert!(resolve_allow("ioctl:tiocgetd").is_err());
        assert!(
            matches!(resolve_allow("socket:vsock"), Ok((Allow::SocketFamily(f), Some(Caution::SocketFamily))) if f == libc::AF_VSOCK)
        );
        assert!(
            matches!(resolve_allow("socket"), Ok((Allow::Whole(nr), Some(Caution::SocketFamily))) if nr == libc::SYS_socket)
        );
        // The call that makes a ring says what goes through one, and the two that use it do not.
        assert!(
            matches!(resolve_allow("io_uring_setup"), Ok((Allow::Whole(nr), Some(Caution::Ring))) if nr == libc::SYS_io_uring_setup)
        );
        for uses in ["io_uring_enter", "io_uring_register"] {
            assert!(matches!(resolve_allow(uses), Ok((Allow::Whole(_), None))));
        }
        // A family every cage opens is not one an entry gives back, and a call filtered under
        // another's name is named by that one.
        assert!(resolve_allow("socket:inet").is_err());
        assert!(resolve_allow("socketpair").is_err());
        // Each token is trimmed (the caller splits a string on commas, this trims the pieces).
        assert!(resolve_allow("  ptrace  ").is_ok());
        // Unknown syscall, unknown selector, a `:selector` on a non-filtered syscall, and empty
        // all fail — a token that resolves nothing must loosen nothing.
        assert!(resolve_allow("read").is_err());
        assert!(resolve_allow("clone:newnet").is_err());
        assert!(resolve_allow("ptrace:foo").is_err());
        assert!(resolve_allow("").is_err());
    }

    #[test]
    fn a_default_policy_denies_the_whole_list_and_a_lift_is_surgical() {
        let default = SeccompPolicy::default();
        assert!(default.is_empty());
        assert!(eperm_rules(&default).contains_key(&libc::SYS_ptrace));

        // Lifting a whole syscall removes exactly it, nothing else.
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("ptrace").unwrap().0);
        let rules = eperm_rules(&p);
        assert!(
            !rules.contains_key(&libc::SYS_ptrace),
            "ptrace should be lifted"
        );
        assert!(
            rules.contains_key(&libc::SYS_keyctl),
            "an unrelated denial must stay"
        );

        // A clone flag lifts only that flag: the clone entry keeps the OTHER flag's rule (one rule
        // left, not two) — the fine grammar's whole point.
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("clone:newns").unwrap().0);
        assert_eq!(
            eperm_rules(&p).get(&libc::SYS_clone).map(Vec::len),
            Some(1),
            "clone:newns must leave clone(CLONE_NEWUSER) denied"
        );

        // Lifting BOTH clone flags drops the clone entry entirely (equivalent to bare `clone`).
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("clone:newns").unwrap().0);
        p.allow(resolve_allow("clone:newuser").unwrap().0);
        assert!(!eperm_rules(&p).contains_key(&libc::SYS_clone));

        // A BARE `clone`/`ioctl` lifts the WHOLE syscall through the `whole` branch — distinct from
        // lifting every sub-rule above (that path builds an empty rule vec; this one short-circuits
        // on `whole.contains`). Both drop the entry, but a bare token must exercise its own branch,
        // and must NOT disturb the *other* arg-filtered syscall's rules.
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("clone").unwrap().0);
        let rules = eperm_rules(&p);
        assert!(
            !rules.contains_key(&libc::SYS_clone),
            "bare `clone` must drop the whole clone entry"
        );
        assert_eq!(
            rules.get(&libc::SYS_ioctl).map(Vec::len),
            Some(DENIED_IOCTLS.len()),
            "lifting `clone` must leave ioctl's rules intact"
        );
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("ioctl").unwrap().0);
        let rules = eperm_rules(&p);
        assert!(
            !rules.contains_key(&libc::SYS_ioctl),
            "bare `ioctl` must drop the whole ioctl entry"
        );
        assert_eq!(
            rules.get(&libc::SYS_clone).map(Vec::len),
            Some(2),
            "lifting `ioctl` must leave clone's two rules intact"
        );

        // An ENOSYS lift removes it from the ENOSYS filter.
        let mut p = SeccompPolicy::default();
        p.allow(resolve_allow("clone3").unwrap().0);
        assert!(!enosys_rules(&p).contains_key(&libc::SYS_clone3));
    }

    #[test]
    fn tokens_round_trip_the_policy_for_display() {
        let mut p = SeccompPolicy::default();
        for t in [
            "ptrace",
            "unshare",
            "clone:newns",
            "ioctl:tioclinux",
            "ioctl:tiocsetd",
            "clone3",
            "socket:vsock",
            "socket:alg",
        ] {
            p.allow(resolve_allow(t).unwrap().0);
        }
        assert_eq!(
            p.tokens(),
            vec![
                "clone3",
                "clone:newns",
                "ioctl:tioclinux",
                "ioctl:tiocsetd",
                "ptrace",
                "socket:alg",
                "socket:vsock",
                "unshare"
            ]
        );
        // A wholesale clone/ioctl/socket renders as the bare name.
        let mut p = SeccompPolicy::default();
        for t in ["clone", "ioctl", "socket"] {
            p.allow(resolve_allow(t).unwrap().0);
        }
        assert_eq!(p.tokens(), vec!["clone", "ioctl", "socket"]);
    }

    #[test]
    fn union_is_additive() {
        let mut base = SeccompPolicy::default();
        base.allow(resolve_allow("ptrace").unwrap().0);
        let mut over = SeccompPolicy::default();
        over.allow(resolve_allow("clone:newns").unwrap().0);
        over.allow(resolve_allow("socket:can").unwrap().0);
        assert!(!over.is_empty());
        base.union(&over);
        assert_eq!(base.tokens(), vec!["clone:newns", "ptrace", "socket:can"]);
    }

    #[test]
    fn the_eperm_filter_actually_blocks_a_denied_syscall() {
        // The set-membership tests prove WHICH syscalls are listed; this proves the compiled filter
        // ENFORCES — a regression that flipped the match action to Allow or broke the codegen would
        // pass those yet fail here, without needing bwrap (so it runs in `cargo test --bins`). The
        // filter is built in the parent and installed in a forked child that runs ONLY
        // async-signal-safe calls (prctl + syscall + _exit), so there is no fork-in-threaded hazard
        // and no test-harness recursion.
        let prog = compile(
            eperm_rules(&SeccompPolicy::default()),
            SeccompAction::Errno(libc::EPERM as u32),
        );
        // SAFETY: the child touches only async-signal-safe libc calls before `_exit`; `prog` is
        // read-only memory shared copy-on-write from the parent (the child allocates nothing).
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let fprog = libc::sock_fprog {
                    len: (prog.len() / 8) as libc::c_ushort,
                    filter: prog.as_ptr() as *mut libc::sock_filter,
                };
                if libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                    &fprog as *const libc::sock_fprog as libc::c_ulong,
                ) != 0
                {
                    // could not install the filter (e.g. a kernel without CONFIG_SECCOMP): skip.
                    libc::_exit(2);
                }
                // a denied syscall must return EPERM (neither succeed nor kill the process)
                let denied = libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0);
                let blocked = denied == -1 && *libc::__errno_location() == libc::EPERM;
                // an allowed syscall must still work
                let allowed_ok = libc::getpid() > 0;
                libc::_exit(if blocked && allowed_ok { 0 } else { 1 });
            }
        }
        let status = crate::testutil::reap(pid);
        assert!(
            libc::WIFEXITED(status),
            "the probe child did not exit normally"
        );
        match libc::WEXITSTATUS(status) {
            0 => {} // enforced: the denied syscall was refused with EPERM, the allowed one ran
            2 => skip_incapable!(
                "skipping seccomp enforcement: filter not installable (no CONFIG_SECCOMP?)"
            ),
            code => panic!("the EPERM filter did not enforce the denylist (probe exit {code})"),
        }
    }

    #[test]
    fn each_memfd_holds_its_compiled_filter() {
        let files = memfds(&SeccompPolicy::default()).expect("memfds");
        let expected = programs(&SeccompPolicy::default());
        assert_eq!(files.len(), 3);
        for (mut f, want) in files.into_iter().zip(expected) {
            let mut got = Vec::new();
            f.read_to_end(&mut got).expect("read memfd");
            assert_eq!(got, want, "memfd content must equal the compiled filter");
        }
    }

    /// `bwrap` plus a capability-bearing user namespace, or `None` to skip.
    fn sandbox_prereq() -> Option<std::path::PathBuf> {
        let bwrap = crate::pathfind::find_on_path("bwrap")?;
        matches!(crate::probe_userns(), crate::Userns::Ok).then_some(bwrap)
    }

    /// The mount set + a `/usr/bin/python3 -c <probe>` spec for the real-cage seccomp tests: host
    /// `/usr` bound read-only so python runs, plus `/proc`/`/dev`/tmpfs on shared net.
    fn probe_spec(probe: &str) -> super::super::spec::SandboxSpec {
        use super::super::spec::{NetPolicy, SandboxSpec};
        use std::ffi::OsString;
        use std::path::PathBuf;
        let mounts = super::super::spec::minimal_userland_mounts();
        SandboxSpec::new(
            PathBuf::from("/tmp"),
            mounts,
            vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
            NetPolicy::Shared,
            vec![
                OsString::from("/usr/bin/python3"),
                OsString::from("-c"),
                OsString::from(probe),
            ],
        )
        .expect("probe spec")
    }

    /// Run `probe` under `policy`'s compiled filters in a real cage, returning its stdout — or
    /// `None` to skip (no bwrap / no capability-bearing userns / no python3). A non-zero bwrap exit
    /// is a test failure (the probe must actually run), not a skip.
    fn run_probe(policy: &SeccompPolicy, probe: &str) -> Option<String> {
        use std::path::PathBuf;
        // Every reason to skip is said here, where the four callers' bare `return` cannot.
        let Some(bwrap) = sandbox_prereq() else {
            skip_incapable!(
                "skipping seccomp cage test: no bwrap or no capability-bearing user namespace"
            );
            return None;
        };
        if !PathBuf::from("/usr/bin/python3").exists() {
            skip_incapable!("skipping seccomp cage test: no /usr/bin/python3 for the probe");
            return None;
        }
        // The policy under test travels on the spec, which is what compiles it: a filter this
        // test also prefixed by hand would be loaded twice, and the mandatory denylist stacked
        // under a relaxation refuses what the relaxation was asked about.
        let spec = probe_spec(probe).with_seccomp(policy.clone());
        // The command holds the filters and the cage's environment and hands them to bwrap.
        let out = super::super::argv::compose(&bwrap, &spec)
            .expect("compose")
            .into_command()
            .output()
            .expect("launch bwrap");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "probe did not run; stdout=\n{stdout}\nstderr=\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some(stdout)
    }

    /// The `ioctl` request comparison must be the width the kernel uses, not the width of the
    /// register — and this proves it against the running kernel rather than against the emitted BPF.
    ///
    /// `ioctl` takes `cmd` as an `unsigned int`, so the top half of the register is dropped before
    /// the kernel acts on it. A `Qword` equality against `0x5412` would let
    /// `ioctl(fd, 0x1_0000_5412, …)` past the filter into a kernel that reads it as `TIOCSTI` and
    /// injects into the terminal: EPERM for the plain spelling, ENOTTY (the tty layer answering, so
    /// the call has *arrived*) for the high-bit one. Every high bit is another spelling, so this is
    /// asserted on more than one of them.
    ///
    /// Installed in a forked child because a filter cannot be taken off a live process, and directly
    /// rather than through a cage so it runs on any host — no bwrap, no user namespaces.
    #[test]
    fn a_denied_ioctl_request_stays_denied_with_the_high_half_set() {
        // Answered through the exit status: the place of the first spelling that got another answer
        // than EPERM, which means the syscall reached the kernel, or this when none did.
        const REFUSED_ALL: i32 = 42;
        // The numbers the kernel goes by, whatever this module takes them for.
        let [sti, linux, setd] = [libc::TIOCSTI, libc::TIOCLINUX, libc::TIOCSETD]
            .map(|request| u64::from(u32::try_from(request).expect("a request of 32 bits")));
        let requests = [
            sti,
            sti | 0x1_0000_0000,
            sti | 0xffff_ffff_0000_0000,
            linux | 0x1_0000_0000,
            setd,
            setd | 0x1_0000_0000,
        ];
        // SAFETY: the child does no allocation between `fork` and `_exit` beyond the filter bytes it
        // was handed before forking, and the parent only waits for it.
        let filters = filter_bytes(&SeccompPolicy::default());
        let status = unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(90);
                }
                if !install_filters(&filters) {
                    libc::_exit(91);
                }
                for (i, req) in requests.iter().enumerate() {
                    *libc::__errno_location() = 0;
                    libc::syscall(libc::SYS_ioctl, 0i64, *req as i64, 0i64);
                    if *libc::__errno_location() != libc::EPERM {
                        libc::_exit(i as i32 + 1);
                    }
                }
                libc::_exit(REFUSED_ALL);
            }
            crate::testutil::reap(pid)
        };
        assert!(libc::WIFEXITED(status), "the child was killed: {status:#x}");
        let status = libc::WEXITSTATUS(status);
        assert_ne!(status, 90, "the child could not set no_new_privs");
        assert_ne!(status, 91, "the child could not install the denylist");
        assert_eq!(
            status,
            REFUSED_ALL,
            "ioctl request {:#x} was not refused with EPERM — it reached the kernel, which reads \
             `cmd` as 32 bits and would act on it",
            requests[(status as usize).saturating_sub(1).min(requests.len() - 1)]
        );
    }

    /// What opening a socket of each family answers under `policy`'s filters, through `socket` and,
    /// for the second of each pair, `socketpair`: the errno, or 0 for one that opened. `None` where
    /// the filters cannot be installed. Asked in a forked child, since a filter cannot be taken off
    /// a live process, and of the kernel rather than of the emitted program.
    fn opened_under(policy: &SeccompPolicy, families: &[u64]) -> Option<Vec<[i32; 2]>> {
        let filters = filter_bytes(policy);
        let mut answers = vec![[0i32; 2]; families.len()];
        let mut ends = [0 as libc::c_int; 2];
        // SAFETY: `pipe2` fills the two-element array it is handed.
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: the child makes only async-signal-safe calls on memory allocated before the fork,
        // and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: as above.
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || !install_filters(&filters)
                {
                    libc::_exit(2);
                }
                let mut pair = [0 as libc::c_int; 2];
                for (family, answer) in families.iter().zip(answers.iter_mut()) {
                    for (nr, errno) in SOCKET_CALLS.iter().zip(answer.iter_mut()) {
                        let rc = libc::syscall(
                            *nr,
                            *family,
                            libc::SOCK_DGRAM as libc::c_long,
                            0 as libc::c_long,
                            pair.as_mut_ptr(),
                        );
                        *errno = if rc < 0 { *libc::__errno_location() } else { 0 };
                    }
                }
                let size = std::mem::size_of_val(answers.as_slice());
                let wrote = libc::write(ends[1], answers.as_ptr().cast(), size);
                libc::_exit(i32::from(wrote != size as isize));
            }
        }
        // SAFETY: both ends were opened above; the read one is owned by the file from here on.
        let mut read = unsafe {
            libc::close(ends[1]);
            <File as std::os::fd::FromRawFd>::from_raw_fd(ends[0])
        };
        let mut bytes = Vec::new();
        read.read_to_end(&mut bytes).expect("read the answers");
        let status = crate::testutil::reap(pid);
        assert!(libc::WIFEXITED(status), "the child did not exit normally");
        match libc::WEXITSTATUS(status) {
            0 => {}
            2 => return None,
            code => panic!("the child could not hand its answers back (exit {code})"),
        }
        let mut numbers = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| i32::from_ne_bytes(*b));
        for answer in &mut answers {
            *answer = [numbers.next().unwrap(), numbers.next().unwrap()];
        }
        Some(answers)
    }

    /// A cage opens the four families it uses and no other, whichever call asks for one.
    ///
    /// The families a cage uses are compared with what the same kernel answers when every family is
    /// given back, so a host without IPv6 is not taken for a filter that refuses it. The others all
    /// answer `EAFNOSUPPORT`, which a kernel that has the family does not: `AF_PACKET`, on every
    /// kernel a distribution ships, answers `EPERM` to a process without `CAP_NET_RAW`.
    #[test]
    fn a_cage_opens_the_socket_families_it_uses_and_no_other() {
        let mandatory = SeccompPolicy::default();
        let used = SOCKET_FAMILIES.map(|f| f as u64);
        let others: Vec<u64> = (0..64u64).filter(|f| !used.contains(f)).collect();
        let Some(answers) = opened_under(&mandatory, &others) else {
            skip_incapable!("skipping: this kernel installs no seccomp filter");
            return;
        };
        for (family, answer) in others.iter().zip(answers) {
            assert_eq!(
                answer,
                [libc::EAFNOSUPPORT; 2],
                "family {family} was answered by the kernel, not by the filter"
            );
        }
        let mut given_back = SeccompPolicy::default();
        given_back.allow(resolve_allow("socket").unwrap().0);
        let answers = opened_under(&mandatory, &used).expect("installed above");
        assert_eq!(
            Some(&answers),
            opened_under(&given_back, &used).as_ref(),
            "a family a cage uses is answered by the kernel: {used:?}"
        );
        // `SOCKET_FAMILIES` starts with the local one, which a `socketpair` is of.
        assert_eq!(
            answers[0], [0; 2],
            "a local socket opens, and a pair of them"
        );
    }

    /// `socket:<family>` gives one family back and `socket` every one, in the rules the kernel is
    /// handed: whether this kernel then has the family is not this filter's answer.
    #[test]
    fn a_socket_family_is_given_back_alone_or_with_the_others() {
        let conditions = |policy: &SeccompPolicy| -> BTreeMap<i64, usize> {
            socket_rules(policy)
                .into_iter()
                .map(|(nr, rules)| (nr, rules.len()))
                .collect()
        };
        let both: BTreeMap<i64, usize> = SOCKET_CALLS.into_iter().map(|nr| (nr, 1)).collect();
        assert_eq!(conditions(&SeccompPolicy::default()), both);
        for (name, family) in LIFTED_FAMILIES {
            let mut one = SeccompPolicy::default();
            one.allow(resolve_allow(&format!("socket:{name}")).unwrap().0);
            assert_eq!(conditions(&one), both, "the other families stay refused");
            let lifted = SOCKET_FAMILIES.into_iter().chain([family]);
            assert_eq!(
                socket_rules(&one),
                SOCKET_CALLS
                    .into_iter()
                    .map(|nr| (nr, vec![arg0_is_none_of(lifted.clone())]))
                    .collect::<Rules>()
            );
        }
        let mut every = SeccompPolicy::default();
        every.allow(resolve_allow("socket").unwrap().0);
        assert!(socket_rules(&every).is_empty());
        assert_eq!(programs(&every).len(), 2, "the two other filters stay");
    }

    /// End-to-end teeth: load the DEFAULT (mandatory) filters into a real cage and confirm the
    /// kernel enforces them — a denied core syscall returns EPERM, a bypass route (`clone3`) returns
    /// ENOSYS, the arg-filtered `clone(CLONE_NEWUSER)`/`ioctl(TIOCSTI)` are refused, and `fork` plus
    /// the `AF_UNIX` carve-out still work.
    #[test]
    fn the_real_cage_enforces_the_denylist() {
        // `clone(CLONE_NEWUSER|SIGCHLD)` and `ioctl(TIOCSTI)` exercise the *argument-filtered*
        // rules; the EPERM action fires before the syscall runs, so the clone probe spawns no
        // child, and `fork()` (clone without namespace flags) must still succeed.
        let probe = format!(
            "import ctypes,os,socket\n\
             l=ctypes.CDLL(None,use_errno=True)\n\
             def e(nr,*a):\n \
              ctypes.set_errno(0); l.syscall(nr,*[ctypes.c_long(x) for x in a]); return ctypes.get_errno()\n\
             print('keyctl',e({keyctl},0,-3,0))\n\
             print('clone3',e({clone3},0,0))\n\
             print('unshare',e({unshare},{newuser}))\n\
             print('clone_newuser',e({clone},{newuser}|{child},0,0,0,0))\n\
             print('ioctl_tiocsti',e({ioctl},0,{tiocsti},0))\n\
             pid=os.fork()\n\
             if pid==0: os._exit(0)\n\
             os.waitpid(pid,0); print('fork','ok')\n\
             s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); print('afunix','ok'); s.close()\n",
            keyctl = libc::SYS_keyctl,
            clone3 = libc::SYS_clone3,
            unshare = libc::SYS_unshare,
            clone = libc::SYS_clone,
            newuser = libc::CLONE_NEWUSER,
            child = libc::SIGCHLD,
            ioctl = libc::SYS_ioctl,
            tiocsti = libc::TIOCSTI,
        );

        let Some(stdout) = run_probe(&SeccompPolicy::default(), &probe) else {
            return;
        };
        assert!(stdout.contains("keyctl 1\n"), "keyctl not EPERM: {stdout}");
        assert!(
            stdout.contains("clone3 38\n"),
            "clone3 not ENOSYS: {stdout}"
        );
        assert!(
            stdout.contains("unshare 1\n"),
            "unshare not EPERM: {stdout}"
        );
        assert!(
            stdout.contains("clone_newuser 1\n"),
            "clone(CLONE_NEWUSER) not EPERM — the userns escape path is open: {stdout}"
        );
        assert!(
            stdout.contains("ioctl_tiocsti 1\n"),
            "ioctl(TIOCSTI) not EPERM — terminal injection is open: {stdout}"
        );
        assert!(
            stdout.contains("fork ok"),
            "fork (clone without namespace flags) was wrongly denied: {stdout}"
        );
        assert!(
            stdout.contains("afunix ok"),
            "AF_UNIX carve-out broke: {stdout}"
        );
    }

    /// The guard-only filter is a program the kernel accepts, not just bytes that decode.
    ///
    /// A fully lifted policy emits one filter with no rules — three instructions of x32 refusal,
    /// three of architecture check, one `ALLOW` — and nothing short of a real launch proves bwrap
    /// loads it and the kernel takes it. The lift is read back through `clone3`: denied it answers
    /// `ENOSYS` (the filter's own action), lifted it reaches the kernel and answers `EINVAL` for
    /// the zero-sized argument struct the probe passes. That distinction is the kernel's own, and
    /// `EINVAL` rather than `EFAULT` is the whole of it: `clone3` rejects a size below its first
    /// version *before* it ever dereferences the pointer, so a bad size never becomes a bad
    /// address. It cannot be produced by a filter that quietly refused to load.
    #[test]
    fn a_fully_lifted_policy_loads_in_a_real_cage() {
        let probe = format!(
            "import ctypes\n\
             l=ctypes.CDLL(None,use_errno=True)\n\
             def e(nr,*a):\n \
              ctypes.set_errno(0); l.syscall(nr,*[ctypes.c_long(x) for x in a]); return ctypes.get_errno()\n\
             print('clone3',e({clone3},0,0))\n",
            clone3 = libc::SYS_clone3,
        );

        let mut policy = SeccompPolicy::default();
        for (name, _) in eperm_unconditional_named()
            .into_iter()
            .chain(enosys_named())
        {
            policy.allow(resolve_allow(name).unwrap().0);
        }
        for name in ["clone", "ioctl", "socket"] {
            policy.allow(resolve_allow(name).unwrap().0);
        }
        assert_eq!(programs(&policy).len(), 1, "one filter, the guard alone");

        let Some(stdout) = run_probe(&policy, &probe) else {
            return;
        };
        assert!(
            stdout.contains("clone3 22\n"),
            "a lifted clone3 must reach the kernel and be refused on its zero-sized argument \
             (EINVAL), not answer the filter's own ENOSYS: {stdout}"
        );
    }

    /// End-to-end teeth for a **bare** `allow` token (`xxx` — the whole-syscall form): a trusted
    /// `allow = ["ptrace"]` lifts the entire syscall, so in a real kernel `ptrace(PTRACE_TRACEME)`
    /// returns 0 (it is EPERM while denied), while an unrelated denial (`keyctl`) stays EPERM — the
    /// lift is surgical.
    #[test]
    fn a_bare_seccomp_allow_lifts_a_whole_syscall_in_a_real_cage() {
        // `ptrace(PTRACE_TRACEME)`, which is request 0, returns 0 on success. `syscall` returns the
        // raw result; the probe prints the errno so the assertion tells a lift from a block.
        let probe = format!(
            "import ctypes\n\
             l=ctypes.CDLL(None,use_errno=True)\n\
             def r(nr,*a):\n \
              ctypes.set_errno(0); rv=l.syscall(nr,*[ctypes.c_long(x) for x in a]); return (rv,ctypes.get_errno())\n\
             rv,er=r({ptrace},0,0,0,0); print('ptrace_traceme',rv,er)\n\
             _,er=r({keyctl},0,-3,0); print('keyctl',er)\n",
            ptrace = libc::SYS_ptrace,
            keyctl = libc::SYS_keyctl,
        );

        let mut policy = SeccompPolicy::default();
        policy.allow(resolve_allow("ptrace").unwrap().0);
        let Some(stdout) = run_probe(&policy, &probe) else {
            return;
        };
        // ptrace lifted wholesale → PTRACE_TRACEME succeeds (return 0, errno 0).
        assert!(
            stdout.contains("ptrace_traceme 0 0\n"),
            "ptrace not lifted (expected TRACEME to succeed): {stdout}"
        );
        // An unrelated denial stays: the lift is surgical, not a blanket relaxation.
        assert!(
            stdout.contains("keyctl 1\n"),
            "keyctl wrongly lifted — a bare `ptrace` must not touch it: {stdout}"
        );
    }

    /// End-to-end teeth for a **selector** `allow` token (`xxx:yyy` — the fine grammar): a trusted
    /// `allow = ["ioctl:tioclinux"]` lifts *only* that request, so in a real kernel
    /// `ioctl(TIOCLINUX)` reaches the kernel (errno **not** EPERM — EFAULT/ENOTTY) while
    /// `ioctl(TIOCSTI)` — the *other* request of the *same* syscall, not lifted — stays EPERM. This
    /// is the crux: the selector lifts one sub-rule, not the whole syscall.
    #[test]
    fn a_seccomp_selector_lifts_only_the_named_sub_rule_in_a_real_cage() {
        // The probe prints each errno (0 on success).
        let probe = format!(
            "import ctypes\n\
             l=ctypes.CDLL(None,use_errno=True)\n\
             def r(nr,*a):\n \
              ctypes.set_errno(0); l.syscall(nr,*[ctypes.c_long(x) for x in a]); return ctypes.get_errno()\n\
             print('ioctl_tioclinux',r({ioctl},0,{tioclinux},0))\n\
             print('ioctl_tiocsti',r({ioctl},0,{tiocsti},0))\n",
            ioctl = libc::SYS_ioctl,
            tioclinux = libc::TIOCLINUX,
            tiocsti = libc::TIOCSTI,
        );

        let mut policy = SeccompPolicy::default();
        policy.allow(resolve_allow("ioctl:tioclinux").unwrap().0);
        let Some(stdout) = run_probe(&policy, &probe) else {
            return;
        };
        // ioctl:tioclinux lifted → the request reaches the kernel, so its errno is NOT EPERM.
        assert!(
            stdout.contains("ioctl_tioclinux ") && !stdout.contains("ioctl_tioclinux 1\n"),
            "ioctl(TIOCLINUX) still blocked by seccomp — the selector did not lift it: {stdout}"
        );
        // ioctl:tiocsti NOT lifted → the OTHER request of the same syscall stays EPERM.
        assert!(
            stdout.contains("ioctl_tiocsti 1\n"),
            "ioctl(TIOCSTI) not EPERM — the selector lifted more than the named request: {stdout}"
        );
    }
}

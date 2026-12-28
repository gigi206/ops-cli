//! The live `--session` rule overlay, folded onto the resolved config policy at every decision.
//!
//! Shared between the supervisor's decide path and the control server that writes it, and the one
//! lock in the tree that recovers from poisoning on an argument [`crate::sandbox::locks`]
//! explicitly declines to supply.

use std::sync::RwLock;
use std::time::Duration;

use crate::proc_policy::{ProcPolicy, ProcRule, Verdict};
use crate::sandbox::given::{Given, Held};
use crate::sandbox::locks::{read_locked, write_locked};

/// Extra allow/deny rules loaded into a **running** enforcing session by `sbx proc allow|deny
/// --session`, folded onto the resolved config policy at every decision (deny wins across both). It
/// is shared (`Arc`) between the supervisor's decide path and the control server that writes it,
/// starts empty, is never persisted, and dies with the session — the proc analogue of the egress
/// `ManualRules` overlay. A rule given for a time is left out of every decision once its time is over
/// ([`Given`]).
///
/// Its lock recovers from a poisoning panic (`sandbox::locks`), and it is the one site there whose
/// argument is not the module's: this is **live policy**, not a record kept for a reader, and a
/// verdict rendered against a rule list a panic left incomplete would be a `deny` the user believes
/// is in force and is not. Two things settle it. The list cannot be left incomplete: every mutation
/// compares strings, then adds, moves or drops one rule, none of which can unwind ([`ProcRule::new`]
/// is total by its own contract, and run before the lock is taken), so a poisoned overlay holds
/// exactly what a completed [`remember`](ProcOverlay::remember) put there. And the alternative is
/// worse in the direction that matters: [`decide`](ProcOverlay::decide) is taken on **every**
/// notified `execve`, so propagating the panic ends the supervisor thread, and a cage whose
/// supervisor has stopped deciding is one where no rule applies at all.
pub(crate) struct ProcOverlay {
    pub(super) inner: RwLock<OverlayInner>,
}

#[derive(Default)]
pub(super) struct OverlayInner {
    allow: Given<ProcRule>,
    deny: Given<ProcRule>,
}

impl OverlayInner {
    /// Whether a rule is in force.
    fn has_rules(&self) -> bool {
        !self.allow.is_empty() || !self.deny.is_empty()
    }

    /// The rules of one verdict: the deny list for a `Deny`, else the allow list.
    fn given(&mut self, verdict: Verdict) -> &mut Given<ProcRule> {
        match verdict {
            Verdict::Deny => &mut self.deny,
            _ => &mut self.allow,
        }
    }
}

impl ProcOverlay {
    pub(crate) fn new() -> ProcOverlay {
        ProcOverlay {
            inner: RwLock::new(OverlayInner::default()),
        }
    }

    /// Whether a rule a session was given is in force, which is what makes a policy that governs
    /// nothing on its own start governing something.
    pub(crate) fn has_rules(&self) -> bool {
        read_locked(&self.inner).has_rules()
    }

    /// Add a rule to the overlay (a `Deny` verdict to the deny list, else the allow list), deduped on
    /// the exact raw string, and say how it is held then ([`Given::hold`]).
    pub(crate) fn remember(&self, verdict: Verdict, rule: &str, held: Held) -> Held {
        let rule = ProcRule::new(rule);
        write_locked(&self.inner).given(verdict).hold(rule, held).0
    }

    /// Take a rule out of the overlay, matched on the exact raw string, and say whether it was in
    /// force. The next start is decided without it.
    pub(crate) fn forget(&self, verdict: Verdict, rule: &str) -> bool {
        let rule = ProcRule::new(rule);
        write_locked(&self.inner)
            .given(verdict)
            .release(|held| *held == rule)
    }

    /// The deny rules in force.
    pub(crate) fn denied(&self) -> Vec<ProcRule> {
        read_locked(&self.inner).deny.in_force().cloned().collect()
    }

    /// Decide an exec target with the current overlay folded onto `base` (a short read-lock held for
    /// the decision). Fast-pathed when the overlay is empty — the common case — to `base.decide`,
    /// mirroring the egress proxy's borrow-when-empty effective policy.
    pub(crate) fn decide(&self, base: &ProcPolicy, caller: &[String], exec_path: &str) -> Verdict {
        let g = read_locked(&self.inner);
        if g.has_rules() {
            base.decide_chain(caller, exec_path, g.allow.in_force(), g.deny.in_force())
        } else {
            base.decide(caller, exec_path)
        }
    }

    /// Snapshot the overlay as its verdict labels and raw rules (allow first, then deny), each with
    /// the time a rule given for one is still held, for `sbx proc rules`.
    pub(crate) fn snapshot(&self) -> Vec<(&'static str, String, Option<Duration>)> {
        let g = read_locked(&self.inner);
        let lists = [("allow", &g.allow), ("deny", &g.deny)];
        let rows = |(verdict, given): (&'static str, &Given<ProcRule>)| {
            let row = |(rule, left): (&ProcRule, _)| (verdict, rule.as_str().to_string(), left);
            given.listed().map(row).collect::<Vec<_>>()
        };
        lists.into_iter().flat_map(rows).collect()
    }
}

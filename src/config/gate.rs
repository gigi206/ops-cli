//! The trust gate: whether a configuration layer may set a security-relevant field at all, and the
//! vocabulary of a field dropped for want of trust.
//!
//! Apart from the resolution engine next door because the two answer different questions. The
//! engine decides which layer a field comes from and folds it into the resolved set; the gate
//! decides whether that layer is trusted enough to have a say. Every gated field asks the gate the
//! same question, which is why the answer is spelled once here rather than once per field.
//!
//! That is a statement about the **vocabulary**, not about the coverage, and the difference is worth
//! writing down. A field added to `RawConfig` breaks the compilation of three exhaustive
//! destructurings, all of them in the override plane: `apply_override`, `overlay_into` and
//! `push_env_source_notices`. Each forces an author to say what a one-shot override does with the
//! new field. Nothing makes the same demand of the layering engine: the fields `resolve` and
//! `resolve_app` gate are reached by hand-written lines, so a field nobody wrote a line for is
//! simply not read there, and `RawApp` has no exhaustive destructuring in the engine at all. Every
//! field shipped today is reached by such a line; what says so is a test, not a compiler, and it
//! holds that a field is read, not that it is gated rightly.
//!
//! The refusal wording lives here for the same reason. A dropped field is visible to a user only as
//! the sentence that says so, and there is more than one producer of that sentence — the gate's own
//! refusal, the dropped binds, and the packages and `nix:` tools the launcher withholds — so the
//! close they must all end on, and [`is_trust_drop`] that reads it, sit beside them instead of
//! hundreds of lines away.

use super::*;

/// The trust verdict one configuration layer is subject to, and what names that layer when it has
/// to refuse a field.
///
/// A security field is honoured only from a trusted layer; an untrusted or changed one gets a
/// warning and the value accumulated so far stands. Every gated field asks that same question, so
/// the layer carries one of these and the decision is made in a single place rather than spelled
/// out once per field. What decides *which* fields ask it is the resolution engine's own list of
/// lines, not this type: see the module header.
pub(super) struct Gate<'a> {
    pub(super) trusted: bool,
    pub(super) state: TrustState,
    /// What names this layer in a warning: the project file, or an app's own source.
    pub(super) source: &'a str,
}

impl Gate<'_> {
    /// Refuse a field, naming it and the remedy — [`refuse_untrusted`] for a layer that has a gate.
    pub(super) fn refuse(&self, what: &str, warnings: &mut Vec<String>) {
        refuse_untrusted(warnings, self.source, what, self.state);
    }

    /// Refuse a whole `[secret]` or `[task]` section in one warning that names what it loses: the
    /// count of its `entries`, its `defaults` table, or both. A section that carried neither says
    /// nothing, since nothing in it would have applied.
    ///
    /// The `defaults` are named because they go with the rest, and a section holding only them
    /// (resolver bindings, task ceilings) was otherwise dropped without a word.
    pub(super) fn refuse_section(
        &self,
        entries: usize,
        noun: &str,
        defaults: Option<&str>,
        warnings: &mut Vec<String>,
    ) {
        let what = match (entries, defaults) {
            (0, None) => return,
            (0, Some(table)) => table.to_string(),
            (n, None) => format!("{n} {noun}"),
            (n, Some(table)) => format!("{n} {noun} and {table}"),
        };
        self.refuse(&what, warnings);
    }

    /// Take `value` outright when the layer is trusted, and record the layer as where it came from.
    ///
    /// For a posture that needs no validation past parsing.
    pub(super) fn take<T>(
        &self,
        slot: &mut T,
        origin: &mut Provenance,
        what: &str,
        value: T,
        warnings: &mut Vec<String>,
    ) {
        if !self.trusted {
            self.refuse(what, warnings);
            return;
        }
        *slot = value;
        *origin = Provenance::Project;
    }

    /// Take a validated replacement when the layer is trusted and validation produced one.
    ///
    /// `validate` sees the value accumulated so far, because a layer's table without a `mode`
    /// inherits it from the layer below. One that returns `None` has already said why in
    /// `warnings`, and the accumulated value stands — so provenance moves only when a value
    /// actually arrives.
    pub(super) fn take_validated<T>(
        &self,
        slot: &mut T,
        origin: &mut Provenance,
        what: &str,
        warnings: &mut Vec<String>,
        validate: impl FnOnce(&mut Vec<String>, &T) -> Option<T>,
    ) {
        if !self.trusted {
            self.refuse(what, warnings);
            return;
        }
        if let Some(value) = validate(warnings, slot) {
            *slot = value;
            *origin = Provenance::Project;
        }
    }

    /// Fold a trusted layer's contribution into an accumulating set.
    ///
    /// Provenance moves only when the layer actually contributed something: an empty contribution
    /// claiming it would make `config show` point at a layer that added nothing.
    ///
    /// `union` is named at the call site rather than assumed, because each set has its own idea of
    /// merging — and because these unions sort the accumulated value as a side effect, so a refused
    /// layer must not reach one at all.
    pub(super) fn union<T>(
        &self,
        acc: &mut Vec<T>,
        origin: &mut Provenance,
        what: &str,
        warnings: &mut Vec<String>,
        contribute: impl FnOnce(&mut Vec<String>) -> Vec<T>,
        union: fn(&mut Vec<T>, Vec<T>),
    ) {
        if !self.trusted {
            self.refuse(what, warnings);
            return;
        }
        let contributed = contribute(warnings);
        if !contributed.is_empty() {
            *origin = Provenance::Project;
        }
        union(acc, contributed);
    }
}

/// Refuse something for want of trust: name the layer, what was dropped, and the remedy.
///
/// The one place a resolution writes `<layer>: ignoring <what> (<reason>)` — the only thing that
/// tells anyone a declared field is not in effect. [`Gate::refuse`] is the method form, for the
/// fields a layer's gate decides. The tool-level guards in the `apply_*` helpers call this directly
/// instead, because they answer a different question — not whether the layer may set a field, but
/// whether it may override one a trusted layer already set — and they answer it where the
/// accumulated set is in hand rather than at the gate.
///
/// `what` is the whole phrase, passed verbatim by the caller — "`gpu` posture", "`forward` ports",
/// "`[devices]`". The nouns differ per field and that is deliberate: this sentence is what a user
/// reads, so it is the caller's to spell, never something derived from a field name here.
///
/// This is not the only producer of a dropped-for-want-of-trust warning — `binds` has a sentence of
/// its own, and the launcher withholds a package in words of its own again ([`is_trust_drop`] is
/// what spans them). What is centralized is one sentence, so that changing it is one edit.
pub(super) fn refuse_untrusted(
    warnings: &mut Vec<String>,
    source: &str,
    what: &str,
    state: TrustState,
) {
    warnings.push(format!(
        "{source}: ignoring {what} ({})",
        untrusted_reason(state)
    ));
}

/// The actionable reason a project's security-relevant value is held back, phrased
/// for the action it implies: a since-*changed* project points at re-approval, a
/// never-trusted one at first approval. Shared by the package launcher and
/// `sbx config` so the two never phrase the same verdict differently.
pub(crate) fn untrusted_reason(state: TrustState) -> &'static str {
    match state {
        TrustState::Changed => CHANGED_REASON,
        _ => UNTRUSTED_REASON,
    }
}

/// Why a security field of a project that was never approved is held back, and the remedy.
const UNTRUSTED_REASON: &str = "untrusted — run `sbx trust`";

/// Why a security field of a project changed since its approval is held back, and the remedy.
const CHANGED_REASON: &str = "changed since it was trusted — re-run `sbx trust`";

/// How the warning for a project table dropped whole for want of trust (`[broker.*]`,
/// `[plugin.*]`) ends.
pub(super) const TRUSTED_PROJECT_ONLY: &str = "honored only from a trusted project (`sbx trust`)";

/// How the warning for binds dropped from a project that was never approved ends.
const BINDS_UNTRUSTED_REMEDY: &str = "run `sbx trust` to review and apply them";

/// How the warning for binds dropped from a project changed since its approval ends.
const BINDS_CHANGED_REMEDY: &str = "re-run `sbx trust` to review and re-approve";

/// Whether a resolution warning is a security field dropped for want of trust.
///
/// Read off the warning's close, where every producer puts its remedy: [`refuse_untrusted`] ends on
/// the reason [`untrusted_reason`] gives, in parentheses, and so does the launcher's line for the
/// packages or `nix:` tools it withholds; [`dropped_binds_warning`] ends on a remedy of its own,
/// and a project table dropped whole on [`TRUSTED_PROJECT_ONLY`]. Each producer writes its close
/// from the constant read here, so the two cannot drift apart. The remedy and not the wording of
/// any one reason, because a producer recognised by nothing is a dropped field the launch never
/// announces — a failure of **silence**, the one thing nothing else catches. A test pins every
/// producer against this.
///
/// The close and not anywhere in the text, because a warning that names an ignored value quotes it,
/// and a value can spell `` `sbx trust` ``: a `timezone` that does would otherwise be announced as
/// a security field dropped where none was.
pub(crate) fn is_trust_drop(warning: &str) -> bool {
    let refused = warning
        .strip_suffix(')')
        .is_some_and(|w| w.ends_with(UNTRUSTED_REASON) || w.ends_with(CHANGED_REASON));
    refused
        || [
            BINDS_UNTRUSTED_REMEDY,
            BINDS_CHANGED_REMEDY,
            TRUSTED_PROJECT_ONLY,
        ]
        .iter()
        .any(|close| warning.ends_with(close))
}

/// Whether a project field applies from a file nobody has trusted, the field named by the key path
/// `segments` a config write takes: the project's `timezone`, and each `[fs]` mask, an app's as well
/// as the project's. Gated beside them are the two keys of `[fs]` that widen what a cage may do.
///
/// The bare `fs` is the table that holds the masks, and applies. An app has no `timezone` of
/// its own. What an untrusted project may say of an app no trusted layer defines, its `cmd` among
/// them, depends on the other layers and not on the key, so it is answered as gated, as is any key
/// not known here.
///
/// The lines of the resolution engine that gate each field are what decides; this is the same
/// answer for a verb that has a key and no resolution, and a test holds the two together.
pub(crate) fn applies_untrusted(segments: &[String]) -> bool {
    let (field, of_app) = match segments {
        [app, _, field @ ..] if app == "app" => (field, true),
        field => (field, false),
    };
    let Some((table, under)) = field.split_first() else {
        return false;
    };
    match (table.as_str(), under) {
        ("fs", []) => true,
        ("timezone", []) => !of_app,
        ("fs", [key, ..]) => !matches!(key.as_str(), "scan_max_kb" | "git_writable"),
        _ => false,
    }
}

/// The warning for security binds dropped from an untrusted project, made actionable: a *changed*
/// file points at re-approval, a never-trusted one at the first approval.
///
/// The binds are named, not only counted. The project tree is writable from the cage, so a bind
/// that appears in a changed file may be one the user never wrote, and this warning is what they
/// read just before the re-approval it suggests: a count tells them something was added, a path
/// tells them what they would be granting. The paths come from a file nothing has vouched for, so
/// the list goes through [`load::one_display_line`] — a newline or an escape sequence in one must
/// not forge or erase the lines around it, nor a right-to-left override make it read as another
/// path.
pub(super) fn dropped_binds_warning(state: TrustState, binds: &[RawBind]) -> String {
    let count = binds.len();
    let named = load::one_display_line(
        &binds
            .iter()
            .map(load::describe_raw_bind)
            .collect::<Vec<_>>()
            .join(", "),
    );
    match state {
        TrustState::Changed => format!(
            "{PROJECT_CONFIG} changed since it was trusted: dropping {count} bind(s) ({named}) — \
             {BINDS_CHANGED_REMEDY}"
        ),
        _ => format!(
            "{PROJECT_CONFIG} is untrusted: dropping {count} bind(s) ({named}) — \
             {BINDS_UNTRUSTED_REMEDY}"
        ),
    }
}

/// Tests that the layering engine still reaches every field a configuration layer can carry.
#[cfg(test)]
mod tests {
    use crate::testutil::function_body;
    use std::path::Path;

    /// A source file of the config plane, read the way a reader would open it.
    fn config_source(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/config")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} is readable: {e}", path.display()))
    }

    /// Whether `body` reads `field` of something, its comments left out: one may name a field the
    /// code under it leaves alone.
    fn reads(body: &str, field: &str) -> bool {
        let code = body.lines().filter(|l| !l.trim_start().starts_with("//"));
        let code: String = code.flat_map(|line| [line, "\n"]).collect();
        code.split('.').skip(1).any(|after| {
            after.trim_start().strip_prefix(field).is_some_and(|end| {
                !end.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
        })
    }

    /// The layering engine reads every field a layer can carry: `resolve` those of a file, and
    /// `resolve_app` those of an app.
    ///
    /// This module's header says that no compiler asks this of the layering engine; this test does.
    /// `apply_override`, `overlay_into` and `push_env_source_notices` are exhaustive, so the
    /// **override** plane cannot forget a field: the compiler refuses. The engine next door has no
    /// such destructuring — `resolve` and `resolve_app` reach their fields by hand-written lines —
    /// so a field nobody writes a line for is simply never read from a layer, silently, and a
    /// security field that is never read is one an untrusted layer is never asked about.
    ///
    /// Each function answers for its own structure: a file and an app carry most of their fields
    /// under one name, and the line that reads an app's says nothing of the project's.
    ///
    /// What it checks is **presence**, not correctness: that the function reads the field somewhere
    /// in its body, which is the one place it can be gated. Whether it is gated rightly there stays
    /// a reading.
    #[test]
    fn the_layering_engine_reads_every_field_a_layer_can_carry() {
        assert!(reads(
            "raw.env = 1;\nlet x = raw\n    .fs\n    .take();",
            "fs"
        ));
        assert!(!reads("raw.env_x = 1;\n// raw.env\nlet env = 2;", "env"));
        // What a loader takes before the engine is given the layers: the keys sbx does not know,
        // which it names, and the bundles, which it folds into the apps that use them.
        for (source, signature, of, taken_before) in [
            (
                "mod.rs",
                "fn resolve(",
                "RawConfig",
                &["bundle", "rest"][..],
            ),
            ("apps.rs", "fn resolve_app(", "RawApp", &["rest"]),
        ] {
            let source = config_source(source);
            let body = function_body(&source, signature).expect("the engine's function");
            let fields = crate::docs_coverage::struct_fields(&config_source("schema.rs"), of);
            assert!(fields.len() > 30, "{of}: {} field(s) read", fields.len());
            let unread: Vec<&str> = fields
                .iter()
                .map(String::as_str)
                // `use` is a word of Rust, so the structure spells that key another way.
                .filter(|field| !reads(body, if *field == "use" { "uses" } else { field }))
                .collect();
            assert_eq!(
                unread, taken_before,
                "`{signature}…)` reads every field of `{of}` but those: one it does not read is \
                 one no layer can set and no gate can refuse"
            );
        }
    }
}

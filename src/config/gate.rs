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
//! field shipped today is reached by such a line; what says so is a reading, not a compiler.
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
/// `segments` a config write takes: an `env` variable, the project's `timezone`, and each `[fs]`
/// mask, an app's as well as the project's. Gated beside them are the `env` names reserved from an
/// untrusted project ([`is_reserved_env_key`]) and the two keys of `[fs]` that widen what a cage
/// may do.
///
/// The bare `env` and `fs` are the tables that hold them, and apply. An app has no `timezone` of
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
        ("env" | "fs", []) => true,
        ("env", [name, ..]) => !is_reserved_env_key(name),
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
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// A source file of the config plane, read the way a reader would open it.
    fn config_source(name: &str) -> String {
        let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/config")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} is readable: {e}", path.display()))
    }

    /// Every field of `RawConfig`, taken from the one list the **compiler** keeps current.
    ///
    /// Not parsed out of the struct: `overlay_into`'s destructuring is exhaustive, so a field added
    /// to `RawConfig` and not added here fails the build. Reading the population from a
    /// compiler-checked site is what keeps this test from going stale in the same way the thing it
    /// guards would. A field is written either bare (`env,`) or dropped on purpose (`distro: _,`),
    /// and both spellings count: what is asked below is whether the engine *reaches* the field, not
    /// what the override plane decides to do with it.
    fn raw_config_fields() -> Vec<String> {
        let src = config_source("overrides.rs");
        let from = src
            .find("fn overlay_into")
            .expect("`overlay_into` is the exhaustive destructuring this test reads");
        let open = src[from..]
            .find("let RawConfig {")
            .map(|i| from + i)
            .expect("`overlay_into` destructures `RawConfig`");
        let close = src[open..]
            .find("} = higher;")
            .map(|i| open + i)
            .expect("the destructuring closes on `higher`");

        let mut out = Vec::new();
        for line in src[open..close].lines().skip(1) {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let name = line
                .strip_suffix(',')
                .map(|n| n.split(':').next().unwrap_or(n).trim())
                .unwrap_or_default();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                out.push(name.to_string());
            }
        }
        assert!(
            out.len() > 30,
            "the destructuring parse found only {} field(s), so it has stopped matching the \
             source's shape and would pass vacuously",
            out.len()
        );
        out
    }

    /// The body of one function, by brace matching from its signature.
    ///
    /// The *function*, not the file: `apply_override` — one of the exhaustive destructurings that
    /// already name every field — lives in `config/mod.rs` beside the engine, so a whole-file
    /// search is satisfied by the very list this test must not read, and would pass over any
    /// omission: a field added to `RawConfig` and read nowhere leaves the file-wide form green.
    ///
    /// The counter is sound only while no literal carries an unbalanced brace inside either body.
    /// One that does truncates the body early rather than failing, which is what the size floor at
    /// the call site is for.
    fn body_of(source: &str, signature: &str) -> String {
        let at = source
            .find(signature)
            .unwrap_or_else(|| panic!("`{signature}` is in this source"));
        let open = at + source[at..].find('{').expect("the signature opens a body");
        let mut depth = 0usize;
        for (i, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return source[open..open + i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("`{signature}` never closes its body");
    }

    /// The layering engine names every field a layer can carry.
    ///
    /// This is the guard this module's header says does not exist. `apply_override`, `overlay_into`
    /// and `push_env_source_notices` are exhaustive, so the **override** plane cannot forget a
    /// field: the compiler refuses. The engine next door has no such destructuring — `resolve` and
    /// `resolve_app` reach their fields by hand-written lines, and `RawApp` is not destructured at
    /// all — so a field nobody writes a line for is simply never read from a layer, silently, and
    /// a security field that is never read is one an untrusted layer was never asked about.
    ///
    /// What it checks is **presence**, not correctness: that each engine function names the field
    /// somewhere in its body, not that it gates it rightly. A field can only be gated where it is
    /// named, so a name absent from both bodies is a field the engine cannot be reading — which is
    /// the failure this exists to make loud. Judging *how* it is read stays a reading.
    #[test]
    fn the_layering_engine_names_every_field_a_layer_can_carry() {
        // Floors per body, not on the pair: a truncation in one would otherwise hide behind the
        // other's size. Each floor sits a little under half its body, low enough that an honest
        // shrink of either function passes and high enough that a brace counter that stopped early
        // does not.
        let resolve = body_of(&config_source("mod.rs"), "fn resolve(");
        let resolve_app = body_of(&config_source("apps.rs"), "fn resolve_app(");
        for (what, body, floor) in [
            ("resolve", &resolve, 25_000),
            ("resolve_app", &resolve_app, 15_000),
        ] {
            assert!(
                body.len() > floor,
                "`{what}`'s body read as {} bytes, under the {floor} floor, so the extraction has \
                 stopped matching the source's shape and this test would pass vacuously",
                body.len()
            );
        }
        let engine = resolve + &resolve_app;
        let named: BTreeSet<&str> = engine
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();

        let unreached: Vec<String> = raw_config_fields()
            .into_iter()
            .filter(|f| !named.contains(f.as_str()))
            .collect();
        assert!(
            unreached.is_empty(),
            "these `RawConfig` fields are named nowhere in the layering engine's own bodies \
             (`resolve` in src/config/mod.rs, `resolve_app` in src/config/apps.rs), so no layer \
             can be setting them and no gate can be refusing them: {unreached:?}"
        );
    }
}

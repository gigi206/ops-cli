//! The inter-field rules a configuration file has to satisfy.
//!
//! Separate from the resolution engine next door because the two answer different questions: the
//! engine decides which layer a field comes from and whether the project is trusted enough to set
//! it, while these decide whether a value the layer already carries is one the launch can act on.
//! They reach no further than the value and the notes they are handed, which is what lets each one
//! be read on its own.
//!
//! Every rule reports the same way: a rejected value is dropped with a note naming the field and
//! the reason, and the load goes on without it. A refusal at this level is a fact about one entry,
//! never a reason to fail the load, so a single bad line cannot cost a project its whole
//! configuration. Where the value dropped was a restriction (an unknown `network` or `proc` mode,
//! a `deny` entry that cannot be read), the layer without it would allow more than it says, so the
//! same note also goes to the refusals a launch stops on; the verbs that only show the
//! configuration still answer.

use super::*;

/// Validate a `[limits]` table into the resolved [`cgroup::Limits`](crate::sandbox::cgroup::Limits),
/// dropping any field whose value systemd would not accept (with a warning naming the field) so a
/// bad value can never reach `systemd-run` and brick a launch. A `None` table, or one whose every
/// field is unset or invalid, yields all-`None` — the built-in defaults. The per-field validators
/// mirror systemd's grammar exactly (verified against a live scope in the cgroup tests).
pub(super) fn validate_limits(
    warnings: &mut Vec<String>,
    source: &str,
    raw: Option<schema::RawLimits>,
) -> crate::sandbox::cgroup::Limits {
    let mut out = crate::sandbox::cgroup::Limits::default();
    let Some(raw) = raw else {
        return out;
    };
    out.memory_high = validate_memory_limit(warnings, source, "memory_high", raw.memory_high);
    out.memory_max = validate_memory_limit(warnings, source, "memory_max", raw.memory_max);
    out.tasks_max = validate_tasks_limit(warnings, source, raw.tasks_max);
    out
}

/// Validate a `[redact] min_len` into the floor it denotes, or `None` when the value is unusable
/// (warned) and the layer below stands.
///
/// The only refusal is `0`. It is not a stricter setting but a meaningless one: a zero-length needle
/// matches at every offset of every byte stream, so it names nothing and bounds nothing. Everything
/// above it is honored as written, including a floor high enough that few credentials clear it —
/// that is a legitimate choice (scan only for values long enough to be unmistakable), and it does
/// not pass in silence: each declared secret left below the floor says so at launch.
pub(super) fn validate_redact_min_len(
    warnings: &mut Vec<String>,
    source: &str,
    value: u64,
) -> Option<usize> {
    let floor = usize::try_from(value).ok().filter(|n| *n > 0);
    if floor.is_none() {
        warnings.push(format!(
            "{source}: ignoring `[redact] min_len = {value}` — the floor must be at least 1 byte \
             (a zero-length value matches everywhere, so it names nothing); the floor in effect is \
             unchanged"
        ));
    }
    floor
}

/// Validate a `timezone` value into the zone name the cage will link `/etc/localtime` to, dropping
/// a malformed one with a warning (the cage keeps `sandbox::binds::DEFAULT_ZONE`).
///
/// This is the **syntactic** half only: the name is interpolated into a path under the cage's zone
/// database, so it is held to what an IANA zone name can be — one or more `/`-separated segments of
/// letters, digits, `_`, `+` and `-`, each non-empty and none of them `.` or `..`, no leading or
/// trailing slash. That rejects both the traversal (`../../etc/shadow`) and the absolute path
/// (`/etc/shadow`) before either becomes a link target. Whether the database actually carries the
/// zone is the launcher's check, because only the launcher has a database to look in.
pub(super) fn validate_timezone(
    warnings: &mut Vec<String>,
    source: &str,
    value: String,
) -> Option<String> {
    if !is_zone_name(&value) {
        warnings.push(format!(
            "{source}: ignoring `timezone = \"{value}\"` — not an IANA zone name (expected a form \
             like `Europe/Paris` or `UTC`); the cage keeps the zone in effect"
        ));
        return None;
    }
    Some(value)
}

/// Validate one `[devices]` entry lexically: an absolute path *strictly under* `/dev/`, with no `..`
/// component (which could escape `/dev`). Returns the `PathBuf`, or a reason it was rejected. No I/O
/// — the device need not exist here (a portable profile may list a device some hosts lack; a missing
/// one is skipped at launch by `--dev-bind-try`). `/dev` itself (and a bare `/dev/`) is refused:
/// rebinding the whole tree would defeat the cage's minimal, hostless `/dev`.
///
/// The check is on the path *spelling*, not the resolved target: the source is deliberately **not**
/// canonicalized. Canonicalizing would need I/O (breaking this function's — and [`resolve`]'s —
/// purity) and would require the device to exist, defeating the portable-profile property above. So
/// a symlink under `/dev` pointing elsewhere (`/dev/foo -> /etc`) would dev-bind its target. Since
/// `[devices]` is trusted-only, that is **self-harm equivalent to a plain read-write bind of the
/// target** (a trusted config can already write `binds = [{ path = "/etc", mode = "rw" }]`), not a
/// new capability — so the lexical check is the proportionate guard.
pub(crate) fn validate_device_path(path: &str) -> Result<PathBuf, &'static str> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("must be an absolute path");
    }
    if p.components().any(|c| c == std::path::Component::ParentDir) {
        return Err("must not contain a `..` component");
    }
    // Strictly under `/dev/`: a `/dev`-prefixed path with a name beyond it. The component count rules
    // out both a non-`/dev` path and the degenerate `/dev` / `/dev/`, which would rebind the whole
    // minimal device tree rather than grant one device.
    if !path.starts_with("/dev/") || p.components().count() <= 2 {
        return Err("must be a path under `/dev/` (e.g. /dev/dri, /dev/kvm)");
    }
    Ok(p.to_path_buf())
}

/// Validate one `forward` list into resolved entries: parse each bare port or `"host:cage"` remap,
/// drop a malformed one with a per-entry warning, and reduce entries sharing a cage port to the
/// last. A collection — the drop-bad-entry, keep-the-rest shape (like a malformed `binds` entry),
/// not the all-or-nothing of a scalar posture — so one bad entry does not void the valid ones.
///
/// Two entries naming the same cage port inside **one** list is not the layering case: no higher
/// layer is speaking, the author simply wrote the same forward twice. Keeping both would wire two
/// in-cage `socat UNIX-LISTEN` on one socket path, where the second loses the race and its host port
/// answers into nothing — a silent black hole. The last entry wins, matching what the layered merge
/// does with the same key, and the warning names both host ports so the dropped one is visible.
pub(super) fn validate_forward(
    warnings: &mut Vec<String>,
    source: &str,
    raw: &[schema::RawForward],
) -> Vec<ForwardPort> {
    let mut out: Vec<ForwardPort> = Vec::with_capacity(raw.len());
    for entry in raw {
        let Some(fwd) = parse_forward_entry(warnings, source, entry) else {
            continue;
        };
        if let Some(prev) = out.iter_mut().find(|f| f.cage == fwd.cage) {
            if prev.host != fwd.host {
                warnings.push(format!(
                    "{source}: `forward` names cage port {cage} twice — keeping host port \
                     {new}, dropping {old}",
                    cage = fwd.cage,
                    new = fwd.host,
                    old = prev.host,
                ));
            }
            *prev = fwd;
        } else {
            out.push(fwd);
        }
    }
    sort_forward(&mut out);
    out
}

/// Validate one memory limit (`memory_high`/`memory_max`): reject — the likely-typo guard — a *bare
/// small byte count*, which is almost always a percentage written without its `%` (`memory_max =
/// 90` meaning 90 bytes, below the kernel floor, which would brick the launch), and a value systemd
/// would not accept. Either rejection falls back to the field's default. The guard comes first: a
/// bare `0.8` is both, and the unit it lacks is what its author can act on.
pub(super) fn validate_memory_limit(
    warnings: &mut Vec<String>,
    source: &str,
    field: &str,
    value: Option<schema::RawLimit>,
) -> Option<String> {
    use crate::sandbox::cgroup;
    let token = value?.as_token();
    if cgroup::is_bare_byte_count_below_floor(&token) {
        warnings.push(format!(
            "{source}: ignoring `limits.{field} = {token}` — a bare number is bytes, so this is \
             {token} bytes (below the usable minimum); did you mean \"{token}%\" or e.g. \
             \"{token}G\"?"
        ));
        return None;
    }
    if !cgroup::is_valid_memory_value(&token) {
        warnings.push(format!(
            "{source}: ignoring invalid `limits.{field}` value `{token}`: it is a percentage \
             (`90%`), a size with an uppercase `K`, `M`, `G`, `T`, `P` or `E` (`16G`), or \
             `infinity`"
        ));
        return None;
    }
    Some(token)
}

/// Validate `tasks_max`: accept `infinity` or a positive integer, dropping anything else with a
/// warning so it falls back to the default.
pub(super) fn validate_tasks_limit(
    warnings: &mut Vec<String>,
    source: &str,
    value: Option<schema::RawLimit>,
) -> Option<String> {
    let token = value?.as_token();
    if crate::sandbox::cgroup::is_valid_tasks_value(&token) {
        Some(token)
    } else {
        warnings.push(format!(
            "{source}: ignoring invalid `limits.tasks_max` value `{token}`: it is a positive \
             integer with no leading zero, or `infinity`"
        ));
        None
    }
}

/// Read an app's `contract` table into how its command is handed the summary, or `None`, with a
/// warning, when the table names no usable channel.
///
/// `cmd` is the argv of the same layer, the one the contract is bound to. A command ending in a
/// shell script takes no contract: an option appended after the script becomes one of its
/// positional parameters, never an option of the program it runs.
///
/// The option must look like one — a leading `-`, and neither the bare `--` that ends option
/// parsing and would turn the summary into an operand, nor the lone `-` that conventionally is one
/// (standard input). A `toml_key` must be a bare or dotted TOML key: the
/// program splits `key=value` at its first `=`, so a key is what keeps the text a value of the
/// setting the profile named, whatever the text holds.
pub(super) fn validate_contract(
    warnings: &mut Vec<String>,
    source: &str,
    raw: schema::RawContract,
    cmd: &[String],
) -> Option<AppContract> {
    if let Some(key) = raw.rest.keys().next() {
        warnings.push(format!(
            "{source}: ignoring `contract` — unknown key `{key}` (the keys are `arg`, a \
             command-line option, and `toml_key`, the config key it assigns the summary's text to)"
        ));
        return None;
    }
    let Some(arg) = raw.arg else {
        warnings.push(format!(
            "{source}: ignoring `contract` — it names no `arg` (the command-line option that takes \
             the summary)"
        ));
        return None;
    };
    // An option name holds no control character, and one that did would also reach the warnings
    // that quote it, a line feed starting a line of its own.
    if !arg.starts_with('-') || arg == "--" || arg == "-" || arg.chars().any(char::is_control) {
        warnings.push(format!(
            "{source}: ignoring `contract` — `arg` must be a command-line option such as \
             `--append-system-prompt-file`, not `{}`",
            arg.escape_debug()
        ));
        return None;
    }
    if let Some(key) = &raw.toml_key
        && !is_toml_dotted_key(key)
    {
        warnings.push(format!(
            "{source}: ignoring `contract` — `toml_key` must be a bare or dotted TOML key such as \
             `developer_instructions`, not `{}`",
            key.escape_debug()
        ));
        return None;
    }
    if super::ends_with_shell_payload(cmd) {
        warnings.push(format!(
            "{source}: ignoring `contract` — `cmd` ends in a shell script, and an option appended \
             after it would reach the script's positional parameters, not the program it runs"
        ));
        return None;
    }
    Some(AppContract {
        arg,
        toml_key: raw.toml_key,
    })
}

/// Whether `key` is a TOML key made of bare segments (`A-Za-z0-9_-`) joined by single dots.
fn is_toml_dotted_key(key: &str) -> bool {
    key.split('.').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// Parse an app's `home_scope` string into [`AppHomeScope`]. An unrecognized value is dropped
/// with a warning and the caller keeps the prior (defaulting to `Global`) — fail-safe, never a
/// silent mis-scope.
pub(super) fn validate_home_scope(
    warnings: &mut Vec<String>,
    source: &str,
    raw: &str,
) -> Option<AppHomeScope> {
    match raw {
        "global" => Some(AppHomeScope::Global),
        "project" => Some(AppHomeScope::Project),
        other => {
            warnings.push(format!(
                "{source}: ignoring unknown home_scope `{other}` (expected \"global\" or \"project\")"
            ));
            None
        }
    }
}

/// Validate a `nixpkgs` override source, returning it when well-formed and warning
/// when not. Dropping a malformed source keeps a bad value from reaching nix.
pub(super) fn validate_nixpkgs(
    warnings: &mut Vec<String>,
    source_label: &str,
    value: String,
) -> Option<String> {
    if is_valid_nixpkgs_source(&value) {
        Some(value)
    } else {
        warnings.push(format!(
            "{source_label}: ignoring malformed nixpkgs source `{value}` — expected a branch or \
             channel name, or a 40-hex revision in lowercase"
        ));
        None
    }
}

/// Validate a `distro` declaration in either spelling, warning on anything
/// [`super::is_valid_distro_source`] refuses.
///
/// Returns the locator and the credential reference beside it, because the two are one decision:
/// dropping a malformed locator has to drop the credential written for it, and keeping a credential
/// whose image was refused would leave a secret resolved for a registry nothing asks any more.
///
/// `None` leaves the cage on the nix-provisioned userland, which is what a config without the
/// field gets: a malformed locator must not strand the launch, and it must not quietly select a
/// substrate other than the one that was written either.
pub(super) fn validate_distro(
    warnings: &mut Vec<String>,
    source_label: &str,
    value: super::schema::DistroField,
) -> Option<super::DistroDecl> {
    let (locator, auth, run) = match value {
        super::schema::DistroField::Locator(locator) => (locator, None, Vec::new()),
        super::schema::DistroField::Table(table) => {
            if let Some(ignored) = distro_table_ignored(source_label, &table) {
                warnings.push(ignored);
                return None;
            }
            // `from` with nothing to run derives nothing, so it is the same as `image` and is
            // taken as one: refusing it would be pedantry about a value that is unambiguous.
            let run = distro_run(&table);
            (table.image.or(table.from)?, table.auth, run)
        }
    };
    if !super::is_valid_distro_source(&locator) {
        warnings.push(format!(
            "{source_label}: ignoring malformed distro locator `{locator}`: it names an image of a \
             registry, by tag or by digest (`oci:docker.io/library/debian:12-slim`)"
        ));
        return None;
    }
    Some(super::DistroDecl { locator, auth, run })
}

/// The load's warning for a `distro` table it ignores over which of its keys stand together, or
/// `None` for one that names a single base: each key may be written on its own, so this is what a
/// write that leaves the table so is told.
pub(super) fn distro_table_ignored(
    source_label: &str,
    table: &super::schema::DistroTable,
) -> Option<String> {
    let why = match (&table.image, &table.from) {
        // Both name the base, and they say different things about what happens to it. Refused by
        // name rather than resolved by precedence: picking one silently would run the cage on a
        // userland the reader did not choose between.
        (Some(_), Some(_)) => {
            "sets both `image` and `from` (`image` takes an image as published, `from` derives one)"
        }
        // `run` turns an image into another one, so it needs the key that says so. Under `image`
        // it would read as "and also run this every launch", which is not what it does and not
        // something sbx offers.
        (Some(_), None) if !distro_run(table).is_empty() => {
            "sets `run` beside `image`; `run` derives a new userland, so its base is written as \
             `from`"
        }
        (None, None) => "names no `image` or `from`",
        _ => return None,
    };
    Some(format!(
        "{source_label}: ignoring a `distro` table that {why}"
    ))
}

/// The commands a `distro` table derives its userland by, trimmed, with the blank ones left out.
fn distro_run(table: &super::schema::DistroTable) -> Vec<String> {
    let commands = table.run.iter().flatten().map(|c| c.trim().to_string());
    commands.filter(|c| !c.is_empty()).collect()
}

/// Validate a `[mise] engine` source, warning on anything [`super::is_valid_mise_engine`] refuses.
///
/// `None` leaves the engine following the global `nixpkgs` source, which is the behaviour a config
/// without the field gets: a malformed value must not strand the engine, and it must not silently
/// select something other than what was written either.
pub(super) fn validate_mise_engine(
    warnings: &mut Vec<String>,
    source_label: &str,
    value: String,
) -> Option<String> {
    if super::is_valid_mise_engine(&value) {
        Some(value)
    } else {
        warnings.push(format!(
            "{source_label}: ignoring malformed `[mise] engine` source `{value}` — expected a \
             channel, a 40-hex revision in lowercase, or \
             `github:<owner>/<repo>/<40-hex revision in lowercase>[#<attr>]`"
        ));
        None
    }
}

/// Validate a `gui` posture string into [`GuiPolicy`]. An unknown posture returns `None`, which
/// leaves the layer below in force, so the note naming it goes to `refusals` too and a launch stops
/// on it: a misspelled `none` must never open the compositor a layer below granted. There is
/// intentionally no `x11` value: X is never offered.
pub(super) fn validate_gui(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    value: &str,
) -> Option<GuiPolicy> {
    match value {
        "none" => Some(GuiPolicy::None),
        "offscreen" => Some(GuiPolicy::Offscreen),
        "wayland" => Some(GuiPolicy::Wayland),
        other => {
            let said = format!(
                "{source_label}: ignoring unknown gui posture `{}` (expected \"none\", \
                 \"offscreen\" or \"wayland\"), and a launch stops rather than run under the \
                 posture below",
                crate::diag::visible(other)
            );
            refusals.push(said.clone());
            warnings.push(said);
            None
        }
    }
}

/// Validate a `proc` field, a bare mode string or a `[proc]` table, into a
/// [`ProcPolicy`](crate::proc_policy::ProcPolicy). An unknown mode returns `None`, which leaves the
/// layer below in force, so the note naming it goes to `refusals` too and a launch stops on it: a
/// misspelled `enforce` must never run under a laxer posture.
///
/// `parent` is the policy of the layer immediately below: a `[proc]` table that omits `mode` inherits
/// its mode from `parent` while keeping its own `allow`/`deny` rules.
pub(super) fn validate_proc(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    field: crate::config::schema::ProcField,
    parent: &crate::proc_policy::ProcPolicy,
) -> Option<crate::proc_policy::ProcPolicy> {
    use crate::config::schema::ProcField;
    use crate::proc_policy::{ProcMode, ProcPolicy};
    let (mode_str, allow, deny) = match field {
        ProcField::Mode(m) => (Some(m), Vec::new(), Vec::new()),
        ProcField::Table(t) => (t.mode, t.allow, t.deny),
    };
    let named_mode = mode_str.is_some();
    let mode = match mode_str {
        Some(m) => match ProcMode::parse(&m) {
            Some(pm) => pm,
            // The layer's whole `[proc]` is left out, so the posture below it stands: a misspelled
            // `enforce` over a global `off` runs the lens off. So a launch stops on it.
            None => {
                let said = format!(
                    "{source_label}: ignoring unknown proc mode `{}` (expected \"off\", \
                     \"observe\", \"enforce\", or \"ask\"), and a launch stops rather than run \
                     under the posture below",
                    crate::diag::visible(&m)
                );
                refusals.push(said.clone());
                warnings.push(said);
                return None;
            }
        },
        // A table with no mode inherits the parent layer's mode, keeping this table's own rules.
        None => parent.mode,
    };
    warn_on_path_shaped_proc_rules(warnings, source_label, mode, &allow, &deny);
    let policy = ProcPolicy::new(mode, &allow, &deny);
    if !named_mode && !mode.enforcing() && !(policy.allow.is_empty() && policy.deny.is_empty()) {
        warnings.push(format!(
            "{source_label}: this `[proc]` table lists rules and names no `mode`, so it runs under \
             `{}`, which enforces none of them — write `mode = \"enforce\"` in it to block what \
             `deny` lists, or `mode = \"ask\"` to be asked about the rest too",
            mode.as_str()
        ));
    }
    let (dropped, mode) = proc_deny_rules_replaced(parent, &policy);
    if !dropped.is_empty() {
        warnings.push(replaced_proc_deny_note(source_label, &dropped, mode));
    }
    Some(policy)
}

/// The `deny` rules of `below` that `laid`, the `[proc]` laid over it, no longer enforces, as they
/// were written. A `[proc]` replaces the one under it, lists included, so each names a program the
/// layer below blocked and this posture lets run. None when `below` enforced nothing. A rule a
/// `deny` of `laid` covers is kept, where the mode of `laid` enforces one. With them, the mode they
/// were enforced under where that of `laid` enforces none, for [`replaced_proc_deny_note`].
pub(super) fn proc_deny_rules_replaced(
    below: &crate::proc_policy::ProcPolicy,
    laid: &crate::proc_policy::ProcPolicy,
) -> (Vec<String>, Option<crate::proc_policy::ProcMode>) {
    let mode = (!laid.enforcing()).then_some(below.mode);
    let rules = below.enforcing().then_some(&below.deny);
    let dropped = rules
        .into_iter()
        .flatten()
        .filter(|rule| !(laid.enforcing() && laid.still_denies(rule)))
        .map(|rule| rule.as_str().to_string())
        .collect();
    (dropped, mode)
}

/// Said where a `[proc]` replaces the one below it, for the `deny` rules it leaves behind: the
/// exec counterpart of [`replaced_deny_note`]. `mode` is the one they were enforced under, named
/// when the posture laid over it enforces none: under one that does, a `deny` applies as it is, and
/// the mode below may be the looser of the two.
pub(super) fn replaced_proc_deny_note(
    source_label: &str,
    entries: &[String],
    mode: Option<crate::proc_policy::ProcMode>,
) -> String {
    let beside = mode.map_or_else(String::new, |mode| {
        format!(", beside `mode = \"{}\"`", mode.as_str())
    });
    let whose = "rules the layer below carried";
    let whom = "what runs here";
    format!(
        "{}. {}{beside}",
        replaced_fact(source_label, "proc", "deny", whose, whom, entries),
        how_to_keep(source_label, "proc", "deny")
    )
}

/// Warn about `[proc]` rules written as a **path** rather than as a basename, where the shape
/// promises more than the lens delivers.
///
/// Both limits are stated in [`crate::proc_policy`] and in the guide, which is the wrong place for
/// them to be stated *only*: they are properties of a rule someone is writing, and a reader of the
/// module header is not that person. The rule grammar accepts both shapes and always will, so this
/// warns rather than refuses.
///
/// Only under a mode where the rules decide something. Under `off` and `observe` nothing is
/// enforced, so a warning would be about a hypothetical.
fn warn_on_path_shaped_proc_rules(
    warnings: &mut Vec<String>,
    source_label: &str,
    mode: crate::proc_policy::ProcMode,
    allow: &[String],
    deny: &[String],
) {
    let mut warn = |list, rules| {
        let note = path_shaped_proc_note(source_label, list, rules);
        warnings.extend(note);
    };
    // A `deny` decides under every enforcing mode.
    if mode.enforcing() {
        warn(super::manage::ProcList::Deny, deny);
    }
    // An `allow` decides where an unmatched target is parked or refused.
    if mode.heeds_allow() {
        warn(super::manage::ProcList::Allow, allow);
    }
}

/// What those of `rules`, entries of the `[proc]` list `list`, that are written as a path are worth
/// less than they look, or `None` where none is: said by a load under a mode the list decides in,
/// and by the verb that adds one ([`super::manage::add_proc_rule`]), for the rule it adds.
pub(super) fn path_shaped_proc_note(
    source_label: &str,
    list: super::manage::ProcList,
    rules: &[String],
) -> Option<String> {
    let named: Vec<String> = rules.iter().filter(|r| r.contains('/')).cloned().collect();
    if named.is_empty() {
        return None;
    }
    let has = quoted_rules(&named);
    Some(match list {
        super::manage::ProcList::Deny => format!(
            "{source_label}: `proc.deny` {has} written as a path, which matches that spelling \
             and no other: no symlink is resolved, so the same program reached by another \
             name still runs. A basename rule (`curl`) holds wherever the program is spelled \
             from, and is the form to reach for."
        ),
        super::manage::ProcList::Allow => format!(
            "{source_label}: `proc.allow` {has} written as a path. Allowing a named path is a \
             guard-rail, not a guarantee: the kernel re-resolves the target after the \
             supervisor has answered, so a sibling thread in the cage can point it elsewhere \
             in between. Refusing a path is not exposed to this; allowing one is."
        ),
    })
}

/// `` `a` `` for one rule and `` `a`, `b` `` for several, with the verb that agrees with the count —
/// so the warning reads as a sentence whichever it is.
fn quoted_rules(rules: &[String]) -> String {
    let list = rules
        .iter()
        .map(|r| format!("`{r}`"))
        .collect::<Vec<_>>()
        .join(", ");
    match rules.len() {
        1 => format!("has {list}"),
        _ => format!("has {list}, each"),
    }
}

/// Validate a `notify` field — either a bare mode string or a `[notify]` table — into a resolved
/// per-event policy, warning on anything unrecognized.
///
/// `parent` is the layer immediately below (the default for the global layer, the resolved baseline
/// for a project or app). A table that omits `mode` inherits `parent` **per event**, so a
/// `[notify.events]` refining one lens leaves the others exactly as the layer below left them.
///
/// Two failure shapes, deliberately different:
/// - an unknown **mode** returns `None`, keeping the layer below rather than guessing — a typo must
///   never silently decide how loud the boundary is;
/// - an unknown **event name** is named in a warning and skipped, since one bad key is no reason to
///   discard the settings written beside it.
pub(super) fn validate_notify(
    warnings: &mut Vec<String>,
    source_label: &str,
    field: crate::config::schema::NotifyField,
    parent: &crate::notify::NotifyPolicy,
) -> Option<crate::notify::NotifyPolicy> {
    use crate::config::schema::{NotifyEvents, NotifyField};
    use crate::notify::{NotifyEvent, NotifyMode, NotifyPolicy};

    /// Parse a mode, naming the offending value and the key it was written under.
    fn mode_of(
        warnings: &mut Vec<String>,
        source_label: &str,
        key: &str,
        s: &str,
    ) -> Option<NotifyMode> {
        match NotifyMode::parse(s) {
            Some(m) => Some(m),
            None => {
                warnings.push(format!(
                    "{source_label}: ignoring unknown notify mode `{s}` for `{key}` \
                     (expected \"off\", \"once\", or \"always\")"
                ));
                None
            }
        }
    }

    let (mode_str, events, repeat_after) = match field {
        NotifyField::Mode(m) => (Some(m), None, None),
        NotifyField::Table(t) => (t.mode, t.events, t.repeat_after),
    };

    // The mode this layer sets for every event, or `None` to keep the parent's per-event modes.
    let base = match mode_str {
        Some(m) => match NotifyMode::parse(&m) {
            Some(mode) => Some(mode),
            None => {
                warnings.push(format!(
                    "{source_label}: ignoring unknown notify mode `{m}` \
                     (expected \"off\", \"once\", or \"always\")"
                ));
                return None;
            }
        },
        None => None,
    };

    let policy = match events {
        // A list is an inclusion: the named events keep speaking, everything else goes quiet. Each
        // named event takes this layer's mode, or — with no `mode` written — the one it already had,
        // so `events = [...]` alone narrows *what* is announced without also changing how often.
        Some(NotifyEvents::List(names)) => {
            let mut policy = NotifyPolicy::uniform(NotifyMode::Off);
            for name in names {
                match NotifyEvent::parse(&name) {
                    Some(event) => {
                        policy = policy.with_event(event, base.unwrap_or(parent.mode_for(event)));
                    }
                    None => warnings.push(unknown_notify_event(source_label, &name)),
                }
            }
            policy
        }
        // A table names a mode per event over this layer's base (or the parent, unchanged).
        Some(NotifyEvents::Map(map)) => {
            let mut policy = base.map(NotifyPolicy::uniform).unwrap_or(*parent);
            for (name, value) in map {
                match NotifyEvent::parse(&name) {
                    Some(event) => {
                        if let Some(mode) = mode_of(warnings, source_label, &name, &value) {
                            policy = policy.with_event(event, mode);
                        }
                    }
                    None => warnings.push(unknown_notify_event(source_label, &name)),
                }
            }
            policy
        }
        None => base.map(NotifyPolicy::uniform).unwrap_or(*parent),
    };

    // The quiet period between repeats. A malformed value keeps the layer below rather than
    // silently announcing every occurrence — the direction a typo must not fail in. Inherited when
    // this layer does not set one, like the modes above.
    let period = match &repeat_after {
        None => parent.repeat_after(),
        Some(raw) => match parse_duration(raw) {
            Ok(period) => period,
            Err(reason) => {
                warnings.push(format!(
                    "{source_label}: ignoring invalid `repeat_after` — {reason}; \
                     keeping the period already in effect"
                ));
                parent.repeat_after()
            }
        },
    };
    // A period is meaningless where nothing ever repeats. Said rather than silently ignored: a
    // reader who set both is expecting one of them to be doing something. Not said of a period
    // already refused above, which has its warning, for what is wrong with it.
    if repeat_after
        .as_deref()
        .is_some_and(|raw| parse_duration(raw).is_ok())
        && NotifyEvent::ALL
            .iter()
            .all(|e| policy.mode_for(*e) != NotifyMode::Always)
    {
        warnings.push(format!(
            "{source_label}: `repeat_after` has no effect — it spaces out repeats, and no event is \
             set to `always`"
        ));
    }
    Some(policy.with_repeat_after(period))
}

/// How a `[network]` table stands to the layer below it.
///
/// [`Layering::Replace`] is the rule everywhere: the table is rebuilt from its own keys, only an
/// omitted `mode` is inherited, and a setting the layer below carried is named in a warning rather
/// than kept. [`Layering::Amend`] is the one exception the repository intends, for a *mode-less*
/// `[app.<name>.network]` project overlay: with no posture of its own such a table is not a policy
/// but an addition to one, and replacing would silently drop the profile's rules, on a single
/// `sbx net allow --app`. [`Layering::OneShot`] amends where it does, for a table a one-shot
/// override carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layering {
    /// Rebuild from this table alone; warn about what the layer below carried and it does not.
    Replace,
    /// Start from the layer below when this table declares no `mode`: its lists are appended to
    /// the lower layer's and a scalar it omits keeps the lower layer's value. A layer with no
    /// network keeps none, and what the table carries is named as without effect.
    Amend,
    /// [`Layering::Amend`], for the one layer that keeps the `shared_credential` groups of a policy
    /// it replaces and counts the rules it drops (`Resolved::apply_override`), so neither is named
    /// among the settings that stop applying.
    OneShot,
}

/// Validate a `network` field, a posture string or a `[network]` table, into a policy. An unknown
/// posture or mode returns `None`, which leaves the layer below in force, so the note naming it
/// goes to `refusals` too and a launch stops on it: a misspelled `none` must never reach the
/// network.
///
/// `parent` is the network of the layer immediately below (the global default for the baseline
/// global layer, the resolved baseline for a project/app): a `[network]` table that omits `mode`
/// inherits its mode from `parent` (see [`mode_from_parent`], and [`Layering::Amend`] for a table
/// that adds to it instead).
pub(super) fn validate_network(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    field: NetworkField,
    groups: &NetGroups,
    parent: &NetworkPolicy,
) -> Option<NetworkPolicy> {
    validate_network_layered(
        warnings,
        refusals,
        source_label,
        &load::FoldOrigin::NONE,
        field,
        groups,
        parent,
        Layering::Replace,
    )
}

/// [`validate_network`], parameterised by how this table stands to the layer below ([`Layering`]).
/// An app's table is read with `folded`, the
/// entries the fold brought it from a bundle ([`load::FoldOrigin`]), so a warning about one names
/// that bundle; every other table, with none.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_network_layered(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    folded: &load::FoldOrigin,
    field: NetworkField,
    groups: &NetGroups,
    parent: &NetworkPolicy,
    layering: Layering,
) -> Option<NetworkPolicy> {
    // Decided here, on the field, because the posture the table inherits follows from it: see the
    // `None` arm of `validate_network_table`.
    let amends_below = layering != Layering::Replace && amends_the_layer_below(&field);
    let table = matches!(field, NetworkField::Table(_));
    let policy = match field {
        NetworkField::Posture(value) => match value.as_str() {
            "none" => Some(NetworkPolicy::Isolated),
            "shared" => Some(NetworkPolicy::Shared),
            // The filtered-egress modes in bare-string form (no carve-out lists): `deny` =
            // deny-by-default (only the built-in set reaches), `allow` = allow-by-default (a
            // denylist; the proxy stays active). Carve-out lists need the `[network]` table.
            "deny" => Some(NetworkPolicy::Allowlist(Box::default())),
            "allow" => Some(NetworkPolicy::Allowlist(Box::new(
                crate::allowlist::EgressPolicy::default()
                    .with_default(crate::allowlist::DefaultAction::Allow),
            ))),
            // `ask` in bare-string form parks every unmatched request with no timeout (an
            // indefinite wait); a bound needs the `[network]` table's `ask_timeout`.
            "ask" => Some(NetworkPolicy::Allowlist(Box::new(
                crate::allowlist::EgressPolicy::default()
                    .with_default(crate::allowlist::DefaultAction::Ask),
            ))),
            // A posture sbx does not know leaves the layer below in force, whatever it was: a
            // `none` misspelled reaches the network. So a launch stops on it.
            other => {
                let said = format!(
                    "{source_label}: ignoring unknown network policy `{}` (expected \"none\", \
                     \"shared\", \"deny\", \"allow\", \"ask\", or an `[network]` table), and a \
                     launch stops rather than run under the layer below",
                    crate::diag::visible(other)
                );
                refusals.push(said.clone());
                warnings.push(said);
                None
            }
        },
        NetworkField::Table(table) => validate_network_table(
            warnings,
            refusals,
            source_label,
            folded,
            table,
            groups,
            parent,
            amends_below,
        ),
    }?;
    // What a posture costs, said where it is laid. It is built from this field alone — only a
    // table's omitted `mode` is inherited — so a setting the layer below carried and this one does
    // not reverts to the built-in value. Every other layered table but `[proc]` amends (`[limits]`
    // merges field by field, `seccomp`/`forward`/`devices`/`ssh_agent`/`fs` union, `[notify]`
    // inherits per event), so a reader has no reason to expect this one to replace.
    //
    // It is warned rather than merged because the rules a posture declares are its own by design,
    // and because the layer that loses a setting is usually not the one that wrote it: `sbx net
    // allow --local` writes a table for a user whose settings live in the global config. The rules
    // are left out of that message, but a posture laid over the global config, a trusted project's
    // or an app profile's, names the `deny` rules and the reservations it drops where it is laid
    // (`replaced_notes`).
    if let (NetworkPolicy::Allowlist(below), NetworkPolicy::Allowlist(laid)) = (parent, &policy)
        && !amends_below
    {
        let mut dropped = laid.settings_dropped_from(below);
        if layering == Layering::OneShot {
            let counted = laid.carries_no_rules();
            dropped.retain(|key| *key != "shared_credential" && !(counted && *key == "mute"));
        }
        if !dropped.is_empty() {
            warnings.push(replaced_settings_note(source_label, &dropped, table));
        }
    }
    Some(policy)
}

/// Whether a `network` field adds to the policy of the layer below rather than replacing it, where
/// its layering lets it ([`Layering::Amend`]): only a table with no `mode` of its own does. A
/// posture string, or a table that names a mode, is a policy of its own.
pub(super) fn amends_the_layer_below(field: &NetworkField) -> bool {
    matches!(field, NetworkField::Table(table) if table.mode.is_none())
}

/// The `deny` rules of `below` that `incoming`, the posture laid over it, no longer carries, as
/// they render: those a replacing posture drops, since an amending one keeps them all. None when
/// `incoming` admits nothing, since no host those rules closed can be reached.
///
/// A rule a `deny` of `incoming` covers ([`Rule::covers`]), a wider one included, is still closed
/// and is not dropped: the note asks the reader to declare the rule again, which would change
/// nothing. Whether a host is out of reach under `incoming` is not asked, since a layer laid over
/// it later (a project's mode-less app overlay, a one-shot override) may still add an `allow`
/// that reaches it, and nothing would then name the rule that closed it.
pub(super) fn deny_rules_replaced(below: &NetworkPolicy, incoming: &NetworkPolicy) -> Vec<String> {
    match below {
        NetworkPolicy::Allowlist(below) => deny_rules_dropped(below.deny_rules(), incoming),
        NetworkPolicy::Isolated | NetworkPolicy::Shared => Vec::new(),
    }
}

/// [`deny_rules_replaced`] for these `rules` of the posture below alone.
pub(super) fn deny_rules_dropped(rules: &[Rule], incoming: &NetworkPolicy) -> Vec<String> {
    let denied = denied_under(incoming);
    let kept = |rule: &Rule| match incoming {
        NetworkPolicy::Isolated => true,
        NetworkPolicy::Shared | NetworkPolicy::Allowlist(_) => denied.covers(rule),
    };
    rules
        .iter()
        .filter(|rule| !rule.builtin && !kept(rule))
        .map(ToString::to_string)
        .collect()
}

/// The destinations `below` reserves for named programs that `incoming`, the posture laid over it,
/// no longer keeps from the others, as they render ([`deny_rules_replaced`] for what a reservation
/// closes). One `incoming` reserves too, for whatever programs, is replaced in the open and not
/// dropped, and one a `deny` of it covers is closed to every program.
pub(super) fn reservations_replaced(
    below: &NetworkPolicy,
    incoming: &NetworkPolicy,
) -> Vec<String> {
    let NetworkPolicy::Allowlist(below) = below else {
        return Vec::new();
    };
    let (denied, reserved) = (denied_under(incoming), reserved_under(incoming));
    let open = |rule: &Rule| match incoming {
        NetworkPolicy::Isolated => false,
        NetworkPolicy::Shared | NetworkPolicy::Allowlist(_) => {
            !denied.covers(rule) && !reserved.contains(&rule.kind.identity())
        }
    };
    let dropped = below.reserved().iter().map(|held| held.rule());
    dropped
        .filter(|rule| open(rule))
        .map(ToString::to_string)
        .collect()
}

/// The `deny` rules of `policy`, to ask which rules they cover whole ([`Rule::covers`]): none under
/// a posture that reads no rule.
pub(super) fn denied_under(policy: &NetworkPolicy) -> crate::allowlist::Covering<'_> {
    crate::allowlist::Covering::of(match policy {
        NetworkPolicy::Isolated | NetworkPolicy::Shared => &[],
        NetworkPolicy::Allowlist(policy) => policy.deny_rules(),
    })
}

/// The destinations `policy` reserves for named programs, whatever programs they are, each by its
/// host and ports ([`super::grants::reservation_of`]).
pub(super) fn reserved_under(
    policy: &NetworkPolicy,
) -> std::collections::HashSet<crate::allowlist::KindIdentity<'_>> {
    let reserved = match policy {
        NetworkPolicy::Isolated | NetworkPolicy::Shared => &[],
        NetworkPolicy::Allowlist(policy) => policy.reserved(),
    };
    let destinations = reserved.iter().map(|held| held.rule().kind.identity());
    destinations.collect()
}

/// The `deny` of `policy` that covers `rule` whole, the first of them.
pub(super) fn deny_covering<'p>(
    policy: &'p crate::allowlist::EgressPolicy,
    rule: &Rule,
) -> Option<&'p Rule> {
    policy.deny_rules().iter().find(|kept| kept.covers(rule))
}

/// Every note on what `incoming`, a posture laid over `below`, leaves behind of the rules that
/// closed something: the `deny` rules, then the reservations. `whom` is what no longer has them.
pub(super) fn replaced_notes(
    below: &NetworkPolicy,
    incoming: &NetworkPolicy,
    source_label: &str,
    whom: &str,
) -> Vec<String> {
    let deny = deny_rules_replaced(below, incoming);
    let reserve = reservations_replaced(below, incoming);
    let whose = "rules the layer below carried";
    let deny = (!deny.is_empty()).then(|| replaced_deny_note(source_label, whose, whom, &deny));
    let whose = "entries the layer below carried";
    let reserve =
        (!reserve.is_empty()).then(|| replaced_reserve_note(source_label, whose, whom, &reserve));
    deny.into_iter().chain(reserve).collect()
}

/// Said where a `network` of its own replaces the layer below, for the settings that layer carried
/// and it resets, `keys` ([`crate::allowlist::EgressPolicy::settings_dropped_from`]). `table` says
/// whether it is written as a table, which can hold them, or as a posture string, which cannot.
pub(super) fn replaced_settings_note(source_label: &str, keys: &[&str], table: bool) -> String {
    let list: Vec<String> = keys.iter().map(|key| format!("`{key}`")).collect();
    let (subject, verb, pronoun) = if keys.len() == 1 {
        ("setting", "does", "it")
    } else {
        ("settings", "do", "them")
    };
    let (what, how) = if table {
        (
            "`[network]` table",
            format!("re-declare {pronoun} in this table to keep {pronoun}"),
        )
    } else {
        (
            "`network` posture",
            format!(
                "to keep {pronoun}, write a `[network]` table with this posture as its `mode` and \
                 re-declare {pronoun} there"
            ),
        )
    };
    format!(
        "{source_label}: this {what} replaces the layer below rather than adding to it, so the \
         {subject} it carried {verb} not apply here: {} — {how}",
        list.join(", ")
    )
}

/// Said where a layer writes a posture of its own over the global config, which replaces the one
/// below it, for the `deny` entries that posture leaves behind: a trusted project's `[network]` or
/// `[app.<name>]`, or an app's profile. `whose` says where the entries were written, and `whom`
/// what no longer has them, `this project` or `this app`.
///
/// A replacing table names only the settings it drops, since replacing the rules is what declaring
/// a table is for. A `deny` is the exception: each is a host the layer below closed and this
/// posture may reach, so they are named and not only counted, unlike in the one-shot override's
/// note for a bare posture (`Resolved::bare_posture_drops_a_table`). Past the first few of a long
/// list, they are counted ([`quoted_entries`]).
pub(super) fn replaced_deny_note(
    source_label: &str,
    whose: &str,
    whom: &str,
    entries: &[String],
) -> String {
    format!(
        "{}. {}",
        replaced_fact(source_label, "network", "deny", whose, whom, entries),
        how_to_keep(source_label, "network", "deny")
    )
}

/// [`replaced_deny_note`] for the destinations a layer below reserved for named programs
/// ([`reservations_replaced`]), with what losing a reservation means.
pub(super) fn replaced_reserve_note(
    source_label: &str,
    whose: &str,
    whom: &str,
    entries: &[String],
) -> String {
    format!(
        "{} — one of them this posture allows is open to every program. {}",
        replaced_fact(source_label, "network", "reserve", whose, whom, entries),
        how_to_keep(source_label, "network", "reserve")
    )
}

/// How the entries of `field`'s `key` a replacing posture left behind are kept. A one-shot override
/// carries one list at a time as a flag, so what is kept beside another is restated through
/// `--config`, as the bare posture's note advises for the rules it counts.
fn how_to_keep(source_label: &str, field: &str, key: &str) -> String {
    if source_label == OVERRIDE_SOURCE {
        "To keep them for this launch, restate them through `--config`".to_string()
    } else {
        format!("To keep them, re-declare them under `{key}` in a `[{field}]` table here")
    }
}

/// How many entries of a list a note quotes before it counts the others ([`quoted_entries`]).
const ENTRIES_QUOTED: usize = 10;

/// `entries` as a note quotes them, made visible: the first [`ENTRIES_QUOTED`], each cut where it is
/// long, and how many others. Each app of a project may have a note on the same list, and a list may
/// be one that blocks thousands of hosts.
pub(super) fn quoted_entries(entries: &[String]) -> String {
    let quoted: Vec<String> = (entries.iter().take(ENTRIES_QUOTED))
        .map(|entry| crate::sandbox::lens::shown_entry(entry))
        .map(|entry| format!("`{}`", crate::diag::visible(&entry)))
        .collect();
    let more = match entries.len().saturating_sub(ENTRIES_QUOTED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!("{}{more}", quoted.join(", "))
}

/// The sentence every note on replaced entries opens with: the `field` that replaced them, the
/// `key` they are under and where they were written, what no longer has them, and the entries
/// ([`quoted_entries`]).
fn replaced_fact(
    source_label: &str,
    field: &str,
    key: &str,
    whose: &str,
    whom: &str,
    entries: &[String],
) -> String {
    format!(
        "{source_label}: this `{field}` posture replaces the one below it rather than adding to \
         it, so `{key}` {whose} do not apply to {whom}: {}",
        quoted_entries(entries)
    )
}

/// Name each key a `[network]` table carries that sbx does not know: the load's note, and the one a
/// write that introduces such a key prints ([`super::unknown_key_notes`]).
pub(super) fn warn_unknown_network_keys(
    warnings: &mut Vec<String>,
    source_label: &str,
    table: &NetworkTable,
) {
    for key in table.rest.keys() {
        warnings.push(format!(
            "{source_label}: ignoring unknown key `{key}` under `[network]` — sbx does not know \
             this field (check the spelling; a newer sbx's fields are ignored here on purpose)"
        ));
    }
}

/// Name every `[network]` field a non-filtering posture leaves inert, so a table that reads like a
/// restriction is not taken for one.
///
/// `none` and `shared` stand up no egress proxy: `none` gives the cage no network at all and
/// `shared` gives it the host's, unfiltered. Every other field in the table is addressed to that
/// proxy, so under either posture it decides nothing. The dangerous half is `shared` with an
/// `allow` list, which reads exactly like "only these hosts" and is in fact "every host", and the
/// author of such a table has no other way to find out.
fn warn_inert_under_posture(
    warnings: &mut Vec<String>,
    source_label: &str,
    posture: &str,
    table: &NetworkTable,
) {
    let inert = keys_addressed_to_the_proxy(table);
    if inert.is_empty() {
        return;
    }
    let named = inert.join("`, `");
    let what = if posture == "none" {
        "gives the cage no network at all"
    } else {
        "gives the cage the host's network, unfiltered"
    };
    // Written with `\` continuations like every other message here: an unbroken literal wrapped by
    // the formatter kept its indentation, and the warning reached the user with two ten-space runs
    // in the middle of its sentences.
    warnings.push(format!(
        "{source_label}: ignoring `{named}` under `[network]` — `mode = \"{posture}\"` {what}, so \
         there is no egress proxy for these to address; a rule list here restricts nothing. Use \
         `mode = \"deny\"` or `\"ask\"` to filter."
    ));
}

/// Name every `[network]` field a table leaves inert by adding to a layer that has no network, as
/// [`warn_inert_under_posture`] does for a table that names that posture itself.
fn warn_inert_over_no_network(
    warnings: &mut Vec<String>,
    source_label: &str,
    table: &NetworkTable,
) {
    let inert = keys_addressed_to_the_proxy(table);
    if !inert.is_empty() {
        warnings.push(inert_over_no_network_note(source_label, &inert));
    }
}

/// The note of [`warn_inert_over_no_network`] for `keys`. The table names no `mode`, so it says
/// whose posture was kept, and that naming one there is what opens a network.
pub(super) fn inert_over_no_network_note(source_label: &str, keys: &[&str]) -> String {
    format!(
        "{source_label}: ignoring `{}` under `[network]` — this table names no `mode` and the layer \
         below is `none`, which gives the cage no network at all, so there is no egress proxy for \
         these to address. Write `mode = \"deny\"` or `\"ask\"` in it to open a filtered network.",
        keys.join("`, `")
    )
}

/// The fields `table` sets that are addressed to the egress proxy, and so decide nothing where a
/// posture stands none up: every one but `mode`, and `groups`, which is reported on its own.
pub(super) fn keys_addressed_to_the_proxy(table: &NetworkTable) -> Vec<&'static str> {
    let mut inert: Vec<&'static str> = Vec::new();
    let mut list = |name: &'static str, present: bool| {
        if present {
            inert.push(name);
        }
    };
    list("allow", !table.allow.is_empty());
    list("deny", !table.deny.is_empty());
    list("mute", !table.mute.is_empty());
    list("http2", !table.http2.is_empty());
    list("dns_cache_ttl", table.dns_cache_ttl.is_some());
    list("pool", table.pool.is_some());
    list("idle_timeout", table.idle_timeout.is_some());
    list("max_connections", table.max_connections.is_some());
    list("body_max_mb", table.body_max_mb.is_some());
    list("ca_roots", table.ca_roots.is_some());
    list("capture", table.capture.is_some());
    list("capture_max_kb", table.capture_max_kb.is_some());
    list("websocket_secret", table.websocket_secret.is_some());
    list("ask_timeout", table.ask_timeout.is_some());
    list("ask_notice", table.ask_notice.is_some());
    list("stats", table.stats.is_some());
    list("default_methods", table.default_methods.is_some());
    list("shared_credential", !table.shared_credential.is_empty());
    list("reserve", !table.reserve.is_empty());
    inert
}

/// Read `[network] idle_timeout`: how long an idle connection is kept, on either leg. `None`, with
/// a warning, for a value that is ignored, which leaves the bound already in force: one that is no
/// duration, and a zero. "Hold nothing" is what `pool = false` says, and reading a zero here as an
/// idle bound would leave a launch reusing connections it closes immediately.
pub(super) fn validate_idle_timeout(
    warnings: &mut Vec<String>,
    source_label: &str,
    raw: &str,
) -> Option<std::time::Duration> {
    match parse_duration(raw) {
        Ok(Some(idle)) => return Some(idle),
        Ok(None) => warnings.push(format!(
            "{source_label}: ignoring `idle_timeout = \"{raw}\"` — a zero idle bound is \
             `pool = false`, which turns connection reuse off on both legs"
        )),
        Err(reason) => warnings.push(format!(
            "{source_label}: ignoring invalid `idle_timeout` — {reason}; the bound already in \
             force stays"
        )),
    }
    None
}

/// Read `[network] max_connections`: how many client connections the proxy serves at once. A zero
/// would refuse every connection and is far likelier a typo than an intent, so it is warned and
/// ignored, leaving the cap already in force: the built-in one under a table that replaces, the
/// layer below's under one that amends. Not called fail-closed: a wider cap inherited from below is
/// not a narrowing.
pub(super) fn validate_max_connections(
    warnings: &mut Vec<String>,
    source_label: &str,
    max: usize,
) -> Option<usize> {
    if max == 0 {
        warnings.push(format!(
            "{source_label}: ignoring `max_connections = 0` — it would refuse every connection; \
             use `network = \"none\"` for a cage with no egress"
        ));
        return None;
    }
    Some(max)
}

/// Read `[network] body_max_mb`: the most of one request body the proxy holds. A zero would refuse
/// every `chunked` request and every signed one, which is a typo rather than a posture, so it is
/// warned and ignored.
pub(super) fn validate_body_max_mb(
    warnings: &mut Vec<String>,
    source_label: &str,
    mb: u64,
) -> Option<u64> {
    if mb == 0 {
        warnings.push(format!(
            "{source_label}: ignoring `body_max_mb = 0` — it would refuse every streamed upload \
             and every request a signer digests"
        ));
        return None;
    }
    Some(mb)
}

/// Read `[network] capture`, how much of each permitted exchange the proxy keeps. A level that is
/// not one is read as `off`, warned: the value names how much plaintext the launch retains.
pub(super) fn validate_capture(
    warnings: &mut Vec<String>,
    source_label: &str,
    raw: &str,
) -> crate::sandbox::control::CaptureLevel {
    crate::sandbox::control::CaptureLevel::parse(raw).unwrap_or_else(|| {
        warnings.push(format!(
            "{source_label}: unknown capture level `{raw}` (expected \"off\", \"headers\", or \
             \"bodies\") — the traffic capture is off"
        ));
        crate::sandbox::control::CaptureLevel::Off
    })
}

/// Read `[network] websocket_secret`, what a secret seen leaving through a WebSocket does. A value
/// that is not one is read as `block`, the strict posture, warned.
pub(super) fn validate_websocket_secret(
    warnings: &mut Vec<String>,
    source_label: &str,
    raw: &str,
) -> crate::allowlist::WebsocketSecret {
    crate::allowlist::WebsocketSecret::parse(raw).unwrap_or_else(|| {
        warnings.push(format!(
            "{source_label}: unknown `websocket_secret` value `{raw}` (expected \"warn\" or \
             \"block\") — the strict posture applies instead: a secret seen leaving a WebSocket \
             is recorded and the tunnel is closed. Write `\"warn\"` to record-and-relay instead"
        ));
        crate::allowlist::WebsocketSecret::Block
    })
}

/// Read `[network] ask_timeout`, which bounds the wait of a parked request: `None` for an
/// indefinite one. A value that is no duration falls back to that, warned, never a hard config
/// failure.
pub(super) fn validate_ask_timeout(
    warnings: &mut Vec<String>,
    source_label: &str,
    raw: &str,
) -> Option<std::time::Duration> {
    parse_duration(raw).unwrap_or_else(|reason| {
        warnings.push(format!(
            "{source_label}: ignoring invalid `ask_timeout` — {reason}; \
             parked requests will wait indefinitely"
        ));
        None
    })
}

/// Validate the table form of `network`: `none`/`shared` behave as the string form; `deny`/`allow`/
/// `ask` classify each declared entry (a malformed one is left out with a note that names what that
/// costs: an `allow` entry leaves its host unreachable, while a `deny` entry would leave the host
/// it named **reachable**, so that one stops a launch too, see [`classify_entries`]); and an
/// **omitted** `mode` inherits the filtering mode from `parent` while keeping this table's own
/// rules.
///
/// `amends_below` says the table is an addition to the layer below rather than a policy of its
/// own, as [`amends_the_layer_below`] decides it under [`Layering::Amend`].
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_network_table(
    warnings: &mut Vec<String>,
    refusals: &mut Vec<String>,
    source_label: &str,
    folded: &load::FoldOrigin,
    table: NetworkTable,
    groups: &NetGroups,
    parent: &NetworkPolicy,
    amends_below: bool,
) -> Option<NetworkPolicy> {
    use crate::allowlist::DefaultAction;
    // Report what this table carries and sbx will not apply, before any posture is decided: the
    // `none`/`shared` arms below return early, and a key passed over in silence reads as a rule in
    // force. A `groups` table surviving to here belongs to a layer that may not define one (the
    // global's own is taken out before validation), so each group in it is named as the scope
    // error it is.
    for name in table.groups.keys() {
        warnings.push(super::inline_group_ignored(source_label, name));
    }
    warn_unknown_network_keys(warnings, source_label, &table);
    // The default action: from an explicit `mode`, or — when omitted — inherited from the parent
    // layer. `none`/`shared` are non-filtering postures that carry no rules, so they return early.
    let action = match table.mode.as_deref() {
        Some(posture @ ("none" | "shared")) => {
            warn_inert_under_posture(warnings, source_label, posture, &table);
            return Some(if posture == "none" {
                NetworkPolicy::Isolated
            } else {
                NetworkPolicy::Shared
            });
        }
        // `deny` = deny-by-default (only what `allow` lists reaches). `allow` = the denylist
        // (everything public reaches except the `deny` carve-outs, proxy still active). `ask` parks
        // an unmatched request for a live decision (allow rules auto-pass, deny rules auto-fail).
        Some("deny") => DefaultAction::Deny,
        Some("allow") => DefaultAction::Allow,
        Some("ask") => DefaultAction::Ask,
        // The table is left out whole, so the layer below stays in force: a launch stops on it, as
        // on an unknown posture above.
        Some(other) => {
            let said = format!(
                "{source_label}: ignoring unknown network mode `{}` (expected \"none\", \
                 \"shared\", \"deny\", \"allow\", or \"ask\"), and a launch stops rather than run \
                 under the layer below",
                crate::diag::visible(other)
            );
            refusals.push(said.clone());
            warnings.push(said);
            return None;
        }
        // An addition to a layer with no network leaves the cage without one: the fallback below
        // would open the filtered network, and the built-in set with it, for a table that only
        // meant to add to what stood, a `capture` or a `deny` as much as an `allow`.
        None if amends_below && matches!(parent, NetworkPolicy::Isolated) => {
            warn_inert_over_no_network(warnings, source_label, &table);
            return Some(NetworkPolicy::Isolated);
        }
        // An addition to a filtering layer keeps that layer's posture, whichever it is. The
        // fallback in `mode_from_parent` exists for a table that **replaces** the layer below: a
        // mode-less table under an allow-by-default parent would be a rule listing whose own
        // `allow` entries are inert, so it is turned into a `deny`. An amending table replaces
        // nothing and opens nothing — a `deny` added to a denylist is the gesture that tightens
        // it, and for an app that is the only way to write one — so reading its parent as `deny`
        // would put the app under a posture nobody chose, and report success for it. Over `shared`,
        // which reads no rule, the fallback stands: it filters, so a rule written there closes the
        // host network rather than going unread beside it.
        None if amends_below => match parent {
            NetworkPolicy::Allowlist(below) => below.default_action(),
            _ => mode_from_parent(parent),
        },
        None => mode_from_parent(parent),
    };
    let mut allow = classify_entries(
        warnings,
        refusals,
        source_label,
        folded,
        Slot::Allow,
        table.allow,
        groups,
    );
    // `reserve` opens each destination it names, to the programs its `by` names only: its rules
    // join `allow`, and the reservations ride the policy for the proxy to ask after an allow. A
    // destination an entry of `allow` opens already, here or in the layer added to, is not opened
    // twice: every listing would show the rule as many times.
    let reserved = parse_reservations(
        warnings,
        refusals,
        source_label,
        folded,
        table.reserve,
        groups,
    );
    let below: &[crate::allowlist::Rule] = match parent {
        NetworkPolicy::Allowlist(below) if amends_below => below.allow_rules(),
        _ => &[],
    };
    if !reserved.is_empty() {
        let opened = allow.iter().chain(below).map(Rule::identity);
        let opened: std::collections::HashSet<_> = opened.collect();
        let more = reserved.iter().map(|r| r.rule());
        let more = more.filter(|rule| !opened.contains(&rule.identity()));
        let more: Vec<Rule> = more.cloned().collect();
        allow.extend(more);
    }
    let deny = classify_entries(
        warnings,
        refusals,
        source_label,
        folded,
        Slot::Deny,
        table.deny,
        groups,
    );
    // `mute` (SELinux `dontaudit`) suppresses a *denied* request's log line — never a verdict — so
    // it classifies with the same grammar as `allow`/`deny` (including `@group` expansion) and is
    // carried on the policy for the proxy to consult at logging time.
    let mute = classify_entries(
        warnings,
        refusals,
        source_label,
        folded,
        Slot::Mute,
        table.mute,
        groups,
    );
    // `http2` names the hosts the proxy speaks HTTP/2 to (ALPN `h2`, for gRPC). It is not an egress
    // rule (no path/method/verdict) — just a host[:port] the proxy MITMs as h2 — so it parses on its
    // own, dropping a malformed entry with a warning (fail-closed: that host keeps HTTP/1.1).
    let http2 = parse_http2_hosts(warnings, source_label, table.http2);
    // `shared_credential` groups the hosts that are one service, so a credential the cage acquired
    // on one of them is not refused on its way to another. Not an egress rule either: it grants no
    // reach, and a host named here is unreachable unless an `allow` rule says otherwise.
    let shared_credential =
        parse_shared_credential(warnings, source_label, folded, table.shared_credential);
    // The amending table starts from the layer below so its rules survive and so a setting this
    // table does not redeclare keeps its value. Every other table is built from its own keys, as
    // the warning at the end of this function says out loud.
    let mut policy = match parent {
        NetworkPolicy::Allowlist(below) if amends_below => {
            let mut p = below
                .as_ref()
                .clone()
                .with_default(action)
                .amended_with(allow, deny, mute);
            // The two remaining list-shaped settings: appended when this table names any, and left
            // to the layer below when it names none. Written as guards rather than folded into
            // `amended_with` because both are `Option`/empty-shaped rather than plain lists.
            if !http2.is_empty() {
                let mut hosts = p.http2_hosts().to_vec();
                hosts.extend(http2);
                p = p.with_http2(hosts);
            }
            if !shared_credential.is_empty() {
                let mut groups: Vec<Vec<String>> =
                    p.shared_credential().iter().map(|g| g.to_vec()).collect();
                groups.extend(shared_credential);
                p = p.with_shared_credential(groups);
            }
            // Appended to the layer below's, as the rules they reserve are.
            p.with_reserved(reserved)
        }
        _ => crate::allowlist::EgressPolicy::new(allow, deny)
            .with_default(action)
            .with_mute(mute)
            .with_http2(http2)
            .with_shared_credential(shared_credential)
            .with_reserved(reserved),
    };
    if action == DefaultAction::Ask {
        let timeout = table
            .ask_timeout
            .as_deref()
            .and_then(|raw| validate_ask_timeout(warnings, source_label, raw));
        // Declared-only when amending: an overlay that says nothing about the parked wait keeps
        // the wait the layer below chose, rather than resetting it to the built-in.
        if !amends_below || table.ask_timeout.is_some() {
            policy = policy.with_ask_timeout(timeout);
        }
        if !amends_below || table.ask_notice.is_some() {
            policy = policy.with_ask_notice(table.ask_notice.unwrap_or(true));
        }
    } else {
        // `ask_timeout`/`ask_notice` are moot outside the effective `ask` mode — flag them rather
        // than silently drop (the effective mode may be inherited, so key off `action`, not the raw
        // `mode` string).
        if table.ask_timeout.is_some() {
            warnings.push(format!(
                "{source_label}: `ask_timeout` is only meaningful under `mode = \"ask\"` — ignored"
            ));
        }
        if table.ask_notice.is_some() {
            warnings.push(format!(
                "{source_label}: `ask_notice` is only meaningful under `mode = \"ask\"` — ignored"
            ));
        }
    }
    // DNS cache TTL for the proxy's resolver (every filtering posture runs one). The proxy resolves
    // each allowed host once and reuses the address for this long, so a long build fetching from one
    // host thousands of times does not re-hit the resolver each request. Optional; default 60s, `0`
    // disables the cache.
    if let Some(secs) = table.dns_cache_ttl {
        policy = policy.with_dns_cache_ttl(Some(std::time::Duration::from_secs(secs)));
    }
    // Upstream connection reuse. Off unless asked for, and never a verdict — it decides how a
    // permitted request is carried, not whether it is.
    if let Some(pool) = table.pool {
        policy = policy.with_pool(pool);
    }
    if let Some(raw) = &table.idle_timeout
        && let Some(idle) = validate_idle_timeout(warnings, source_label, raw)
    {
        policy = policy.with_idle_timeout(Some(idle));
    }
    if let Some(value) = table.max_connections
        && let Some(max) = validate_max_connections(warnings, source_label, value)
    {
        policy = policy.with_max_connections(Some(max));
    }
    if let Some(value) = table.body_max_mb
        && let Some(mb) = validate_body_max_mb(warnings, source_label, value)
    {
        policy = policy.with_body_max(Some(mb.saturating_mul(1024 * 1024)));
    }
    // What the cage's CA bundle contains. Never a verdict — it decides which anchors the cage trusts,
    // not which requests are permitted, and dropping the roots only ever narrows that trust. The one
    // case where they are load-bearing is a splice: `tcp://` hands the stream through untouched, so
    // the client authenticates the real server itself and needs the ordinary roots to do it. Keep
    // them there whatever the field says, and say so — a silently ignored setting reads as applied.
    if let Some(ca_roots) = table.ca_roots {
        if !ca_roots && policy.splices_any() {
            warnings.push(format!(
                "{source_label}: `ca_roots = false` is overridden by a `tcp://` rule — a spliced \
                 stream is authenticated against the real server, so the public roots stay"
            ));
        } else {
            policy = policy.with_ca_roots(ca_roots);
        }
    }
    // The traffic capture: how much of each permitted exchange the proxy keeps for
    // `sbx net logs --with-headers/--with-body`. Never a verdict. An unknown level is refused and
    // `off` applies — fail-closed, since the value names how much plaintext the launch retains.
    // The closed posture is *applied* rather than left to the policy's own default, because the two
    // layerings do not start from the same place: a replacing table is already at `off` here, while
    // an amending overlay starts from the layer below, so dropping the level left that layer's in
    // force — an overlay writing `capture = "of"` to turn the profile's bodies off kept every one
    // of them, under a warning that said the capture was off.
    // The same overlay is why the ceiling is read against the *inherited* level below: a
    // `capture_max_kb` written alone bounds the capture the profile turned on, and reading it
    // against "no level" declared it inert while the bodies it bounds were being kept.
    let mut capture = amends_below.then(|| policy.capture_level());
    if let Some(raw) = &table.capture {
        let level = validate_capture(warnings, source_label, raw);
        // A ceiling this table does not write is the one below for a table that amends, and none
        // for one that replaces, whose policy starts without.
        let ceiling = table.capture_max_kb.or(policy.capture_max_kb());
        policy = policy.with_capture(level, ceiling);
        capture = Some(level);
    } else if let Some(level) = capture.filter(|l| l.captures_bodies())
        && table.capture_max_kb.is_some()
    {
        // The ceiling alone, over a layer that captures bodies: applied to that level rather than
        // dropped, which is what "amends" means for every other setting in this table.
        policy = policy.with_capture(level, table.capture_max_kb);
    }
    // `capture_max_kb` bounds a captured *body*, so it is inert under `off` and `headers` exactly as
    // it is with no `capture` at all. The check keys off the effective level rather than the
    // absence of the key — the same rule `ask_timeout`/`ask_notice` follow above — because the two
    // levels that ignore the ceiling are the ones an author is likeliest to have paired it with.
    if table.capture_max_kb.is_some() && !capture.is_some_and(|level| level.captures_bodies()) {
        warnings.push(format!(
            "{source_label}: `capture_max_kb` is only meaningful with `capture = \"bodies\"` — ignored"
        ));
    }
    // What a secret seen leaving through a WebSocket does. An unreadable value is refused and the
    // closed posture — `block` — applies, the rule the capture level above follows with its own
    // `off`. What the two do not share is which spelling that is: `off` is also the level a policy
    // carries when nothing asked for a capture, while here the unasked-for value is `warn`, the
    // *open* one, so leaving the policy as it stood would have kept the weaker setting in force on
    // a value the operator had every reason to believe was the strict one.
    //
    // The cost of the strict fallback is real and is not hidden: a mistyped `"blocked"` ends a live
    // tunnel on the sighting its author may have meant only to record. What makes that the right
    // side to fall on is that it is *announced* — the launch warns with the value and with the
    // posture it is running instead — while the permissive fallback is the one failure an operator
    // cannot notice from inside a cage, which is the whole point of setting this key.
    //
    // A value of the wrong type (`websocket_secret = true`) never reaches this point: dropping it
    // would leave `warn` in force, so it costs the file instead (`WIDENING_DROPS` in `schema.rs`).
    if let Some(raw) = &table.websocket_secret {
        policy =
            policy.with_websocket_secret(validate_websocket_secret(warnings, source_label, raw));
    }
    Some(NetworkPolicy::Allowlist(Box::new(policy)))
}

/// The scheme an `[open]` key names: schemes are case-insensitive per RFC 3986, so two keys that
/// differ only in case are one entry, here and where a bundle's table is folded into an app's.
pub(super) fn open_scheme(key: &str) -> String {
    key.to_ascii_lowercase()
}

/// Validate an `[open]` table into resolved handlers, dropping and warning on each entry it cannot
/// honor. Dropping is the right failure here: a URI with no handler prints and continues (the
/// router's undeclared behaviour), while a handler kept despite a value sbx did not understand would
/// route a real sign-in click somewhere unintended.
pub(super) fn validate_open(
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    raw: BTreeMap<String, schema::RawOpen>,
) -> BTreeMap<String, OpenHandler> {
    let mut out = BTreeMap::new();
    // Which raw spelling took each folded scheme's slot, so a later spelling that displaces one
    // can name the entry it replaced. `out` is keyed by the folded scheme and does not keep it.
    let mut spelled: BTreeMap<String, String> = BTreeMap::new();
    for (key, entry) in raw {
        let origin = folded.label(source, load::Folded::Open, &key);
        let source: &str = &origin;
        // The comparison the router makes is literal, so the key is folded once here rather than at
        // every match.
        let scheme = open_scheme(&key);
        if !is_valid_uri_scheme(&scheme) {
            warnings.push(open_key_ignored(source, &scheme));
            continue;
        }
        let (cmd, mode) = match entry {
            schema::RawOpen::Argv(cmd) => (Some(cmd), None),
            schema::RawOpen::Detailed(table) => (table.cmd, table.mode),
        };
        let mode = match mode.as_deref() {
            None | Some("exec") => OpenMode::Exec,
            Some("detach") => OpenMode::Detach,
            Some(other) => {
                warnings.push(format!(
                    "{source}: ignoring `[open]` entry `{scheme}` — unknown mode `{other}` \
                     (expected `exec` or `detach`)"
                ));
                continue;
            }
        };
        // An absent `cmd` lands here rather than at the parse layer (see
        // [`schema::RawOpenTable::cmd`]), so the entry that names no program is dropped alone, and
        // not the whole layer with it.
        let argv = cmd.map(schema::RawCmd::into_argv).unwrap_or_default();
        if argv.is_empty() {
            warnings.push(format!(
                "{source}: ignoring `[open]` entry `{scheme}` — it names no program to open with"
            ));
            continue;
        }
        if argv.iter().any(|a| a.chars().any(char::is_control)) {
            warnings.push(format!(
                "{source}: ignoring `[open]` entry `{scheme}` — an argument carries a control \
                 character"
            ));
            continue;
        }
        // Two keys differing only in case are one scheme once folded, and the router holds one
        // handler per scheme, so the later spelling takes the slot. Later in key order, not in
        // the file: the table arrives sorted, so `HTTPS` is read before `https` and gives way to
        // it wherever each was written. It is reported like every
        // other value this table loses: overwritten in silence, the displaced entry left its
        // author believing a click on such a link reaches their program. Both spellings are named,
        // since the folded scheme is what the two have in common and tells their author nothing
        // about which of the entries stopped working.
        if let Some(earlier) = spelled.get(&scheme) {
            warnings.push(format!(
                "{source}: `[open]` entry `{key}` replaces the handler `{earlier}` set — a URI \
                 scheme is case-insensitive, so the two keys are one"
            ));
        }
        spelled.insert(scheme.clone(), key);
        out.insert(scheme, OpenHandler { argv, mode });
    }
    out
}

/// The load's warnings for the `[open]` entries it drops over one of their values alone, through
/// [`validate_open`] itself: what a write is refused for. An entry with no `cmd` yet is judged as
/// if it had one ([`open_left_out`] says what it lacks), and one ignored for its key is not judged,
/// since a write under it is refused for that.
pub(super) fn open_dropped(open: &BTreeMap<String, schema::RawOpen>) -> Vec<String> {
    let mut dropped = Vec::new();
    for (key, entry) in open {
        if !is_valid_uri_scheme(&open_scheme(key)) {
            continue;
        }
        let mut entry = entry.clone();
        if let schema::RawOpen::Detailed(table) = &mut entry {
            table.cmd.get_or_insert_with(any_program);
        }
        let alone = BTreeMap::from([(key.clone(), entry)]);
        validate_open(&mut dropped, "", &load::FoldOrigin::NONE, alone);
    }
    dropped
}

/// The load's warnings for the `[open]` table of `source` over what its entries lack or cost one
/// another: one that has no `cmd`, since an entry is written one key at a time, and one whose
/// scheme another spelling takes. What a write that leaves the table so is told. One ignored for
/// its key is named with the keys the load ignores.
pub(super) fn open_left_out(source: &str, open: &BTreeMap<String, schema::RawOpen>) -> Vec<String> {
    let mut named = open.clone();
    named.retain(|key, _| is_valid_uri_scheme(&open_scheme(key)));
    let mut left_out = Vec::new();
    validate_open(&mut left_out, source, &load::FoldOrigin::NONE, named);
    left_out
}

/// A `cmd` that stands in an entry where none is written, so that the rest of the entry is read.
fn any_program() -> schema::RawCmd {
    schema::RawCmd::Line("program".to_string())
}

/// Validate a `[service]` table into resolved specs, dropping what cannot be honored with a warning
/// that names the service.
///
/// Dropping rather than failing keeps a malformed entry from taking the app down with it: an app
/// whose auxiliary process is missing usually still runs (degraded, and the warning says which one),
/// where a failed launch leaves nothing at all. That is the same trade `[open]` makes, for the same
/// reason.
pub(super) fn validate_service(
    warnings: &mut Vec<String>,
    source: &str,
    folded: &load::FoldOrigin,
    raw: BTreeMap<String, schema::RawService>,
) -> BTreeMap<String, ServiceSpec> {
    let mut out = BTreeMap::new();
    for (name, entry) in raw {
        let origin = folded.label(source, load::Folded::Service, &name);
        let source: &str = &origin;
        // The name reaches a log file name and every diagnostic, so hold it to the charset of a
        // bundle or group name rather than discovering a path separator in it later.
        if !has_name_charset(&name) {
            warnings.push(format!(
                "{source}: ignoring `[service]` entry `{name}` — a name is letters, digits, `.`, \
                 `_` or `-` (64 max)"
            ));
            continue;
        }
        let (cmd, enable, ready) = match entry {
            schema::RawService::Argv(cmd) => (Some(cmd), None, None),
            schema::RawService::Detailed(table) => (table.cmd, table.enable, table.ready),
        };
        // An absent `cmd` lands here rather than at the parse layer (see
        // [`schema::RawServiceTable::cmd`]), so the entry that names no program is dropped alone,
        // and not the whole layer with it.
        let argv = cmd.map(schema::RawCmd::into_argv).unwrap_or_default();
        if argv.is_empty() {
            warnings.push(format!(
                "{source}: ignoring `[service]` entry `{name}` — it names no program to run"
            ));
            continue;
        }
        if argv.iter().any(|a| a.chars().any(char::is_control)) {
            warnings.push(format!(
                "{source}: ignoring `[service]` entry `{name}` — an argument carries a control \
                 character"
            ));
            continue;
        }
        let enable = service_enable(warnings, source, &name, enable);
        let ready = service_ready(warnings, source, &name, ready);
        out.insert(
            name,
            ServiceSpec {
                argv,
                enable,
                ready,
            },
        );
    }
    out
}

/// [`open_dropped`] for a `[service]` table: the entries the load drops for their name or their
/// `cmd`, and each `ready` it ignores, whole or for its `timeout`. An entry's `enable`, whose keys
/// are read together, is left to [`service_left_out`].
pub(super) fn service_dropped(service: &BTreeMap<String, schema::RawService>) -> Vec<String> {
    let mut judged = service.clone();
    for entry in judged.values_mut() {
        if let schema::RawService::Detailed(table) = entry {
            table.cmd.get_or_insert_with(any_program);
            table.enable = None;
        }
    }
    let mut dropped = Vec::new();
    validate_service(&mut dropped, "", &load::FoldOrigin::NONE, judged);
    dropped
}

/// [`open_left_out`] for a `[service]` table: the load's warning for each entry that has no `cmd`,
/// and for each `enable` it ignores, since the keys of a condition are written one at a time too.
pub(super) fn service_left_out(
    source: &str,
    service: &BTreeMap<String, schema::RawService>,
) -> Vec<String> {
    let mut left_out = Vec::new();
    let none = load::FoldOrigin::NONE;
    validate_service(&mut left_out, source, &none, service.clone());
    left_out
}

/// The environment conditions that must all hold for one `[service]` entry to start. Empty starts
/// it unconditionally, which is both the default and where an unreadable condition lands.
///
/// The condition is dropped alone when it cannot be read, rather than taking the service with
/// it, on the same rule as the readiness gate: a qualifier sbx cannot understand must not
/// cost the process the profile is for. The direction of the drop is the safe one — the
/// service starts, which is what the profile asks for when nothing says otherwise.
///
/// The two ways a condition can be unreadable are the two ways `is`/`not` can be wrong: both
/// given (which of them was meant is not guessable) or neither (nothing is being compared).
///
/// A list is an `and`, so a member that cannot be read takes the WHOLE condition with it
/// rather than only itself: dropping one conjunct would silently *loosen* what the profile
/// asked for, and a service running under half a condition is worse than one running under
/// none, which at least matches what an absent `enable` means.
fn service_enable(
    warnings: &mut Vec<String>,
    source: &str,
    name: &str,
    enable: Option<schema::RawEnable>,
) -> Vec<EnvCondition> {
    match enable {
        None => Vec::new(),
        Some(spec) => {
            let raw = match spec {
                schema::RawEnable::One(cond) => vec![cond],
                schema::RawEnable::All(conds) => conds,
            };
            let reason = if raw.is_empty() {
                Some("it lists no condition".to_string())
            } else {
                raw.iter().find_map(|c| {
                    // An omitted `env` arrives as `None` rather than failing the parse of the whole
                    // layer (see [`schema::RawEnableCond::env`]); it reads the same as an empty one
                    // here, since neither names a variable to compare.
                    let Some(var) = c.env.as_deref().filter(|v| !v.is_empty()) else {
                        return Some("a condition names no variable".to_string());
                    };
                    // No variable of the launch can carry it, so the comparison has one answer
                    // whatever is exported.
                    if !is_valid_env_key(var) {
                        return Some(format!(
                            "a condition names `{}`, which no variable can be called",
                            crate::diag::visible(var)
                        ));
                    }
                    match (&c.is, &c.not) {
                        (Some(_), Some(_)) => Some(format!(
                            "the condition on `{var}` sets both `is` and `not`, which cannot \
                             both be it"
                        )),
                        (None, None) => Some(format!(
                            "the condition on `{var}` sets neither `is` nor `not`, so it \
                             compares nothing"
                        )),
                        (Some(schema::RawValues::Any(v)), None)
                        | (None, Some(schema::RawValues::Any(v)))
                            if v.is_empty() =>
                        {
                            Some(format!(
                                "the condition on `{var}` lists no value, so it compares \
                                 nothing"
                            ))
                        }
                        _ => None,
                    }
                })
            };
            match reason {
                Some(reason) => {
                    warnings.push(format!(
                        "{source}: ignoring `enable` of `[service]` entry `{name}` — {reason}; \
                     the service starts unconditionally"
                    ));
                    Vec::new()
                }
                None => raw
                    .into_iter()
                    .map(|c| {
                        let (equals, values) = match (c.is, c.not) {
                            (Some(values), _) => (true, values.into_vec()),
                            (_, Some(values)) => (false, values.into_vec()),
                            // Refused above.
                            #[expect(
                                clippy::unreachable,
                                reason = "a condition carrying neither `is` nor `not` is \
                                          refused before this map runs"
                            )]
                            (None, None) => unreachable!(),
                        };
                        EnvCondition {
                            // Refused above: the scan drops the whole condition unless every
                            // member names a variable.
                            var: c.env.unwrap_or_default(),
                            equals,
                            values,
                        }
                    })
                    .collect(),
            }
        }
    }
}

/// The readiness gate of one `[service]` entry, or `None` to start the app without waiting.
///
/// Every way the gate can be unreadable — a port outside 1-65535, an unparseable timeout, a timeout
/// outside the accepted range — drops the gate with a warning rather than failing the config,
/// matching how [`service_enable`] treats an unreadable condition.
fn service_ready(
    warnings: &mut Vec<String>,
    source: &str,
    name: &str,
    ready: Option<schema::RawServiceReady>,
) -> Option<ServiceReady> {
    let gate = ready?;
    // The port is an `i64` at the parse layer (see [`schema::RawServiceReady::tcp`]), so every
    // integer TOML accepts arrives here and costs this gate alone rather than the whole config
    // layer. Zero is refused beside the out-of-range values, and for the same reason: nothing
    // listens on it, so the gate would wait for a connection that cannot arrive.
    let Some(tcp) = u16::try_from(gate.tcp).ok().filter(|port| *port != 0) else {
        warnings.push(format!(
            "{source}: ignoring `ready` of `[service]` entry `{name}` — {} is not a port a \
             service can listen on (1-65535)",
            gate.tcp
        ));
        return None;
    };
    let timeout = match gate.timeout.as_deref() {
        None => Some(READY_TIMEOUT_DEFAULT),
        Some(raw) => match parse_duration(raw) {
            Ok(d) => d,
            Err(reason) => {
                warnings.push(format!(
                    "{source}: `ready.timeout` of `[service]` entry `{name}` is invalid — \
                     {reason}; using the default"
                ));
                Some(READY_TIMEOUT_DEFAULT)
            }
        },
    };
    // `parse_duration` reads `0` as "no bound"; a readiness gate that never gives up would hang the
    // launch on a service that never binds, which is the one outcome the gate exists to avoid.
    match timeout {
        Some(timeout) => Some(ServiceReady { tcp, timeout }),
        None => {
            warnings.push(format!(
                "{source}: ignoring `ready` of `[service]` entry `{name}` — a timeout of 0 would \
                 wait forever on a service that never binds"
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A warning is a sentence someone reads, and its literal is written to be readable in both
    /// places. Left unbroken, the literal would be wrapped by the formatter where it stands, and
    /// the message would carry its own source indentation: runs of spaces, mid-sentence, in the
    /// middle of the one line a user sees when a rule list is quietly doing nothing.
    #[test]
    fn the_inert_network_fields_warning_carries_no_stray_whitespace() {
        let table: schema::NetworkTable =
            toml::from_str("mode = \"shared\"\nallow = [\"api.example.com\"]\n")
                .expect("a `[network]` table with a non-filtering mode");
        let mut warnings = Vec::new();
        validate_network(
            &mut warnings,
            &mut Vec::new(),
            "t",
            NetworkField::Table(table),
            &NetGroups::new(),
            &NetworkPolicy::default(),
        );
        assert_eq!(
            warnings.len(),
            1,
            "one warning naming the inert field: {warnings:?}"
        );
        assert!(
            !warnings[0].contains("  "),
            "the message is one sentence, not a wrapped source literal: {:?}",
            warnings[0]
        );
        // And still the whole message: the wrapping is what changed, never what it says.
        assert!(
            warnings[0].contains("ignoring `allow` under `[network]`")
                && warnings[0].contains("there is no egress proxy for these to address")
                && warnings[0].ends_with("to filter."),
            "{:?}",
            warnings[0]
        );
    }

    /// `capture_max_kb` bounds a captured *body*, so it is inert under `off` and `headers` exactly
    /// as it is with no `capture` at all. A guard keyed off the absence of `capture` while its
    /// message names the level would let two of the three ways to write the mistake pass in silence
    /// — including `capture = "headers"` beside a ceiling, which reads as bodies being kept.
    #[test]
    fn a_body_ceiling_is_named_under_every_capture_level_that_ignores_it() {
        let warnings_for = |text: &str| -> Vec<String> {
            let table: schema::NetworkTable = toml::from_str(text).expect("a table");
            let mut warnings = Vec::new();
            validate_network(
                &mut warnings,
                &mut Vec::new(),
                "t",
                NetworkField::Table(table),
                &NetGroups::new(),
                &NetworkPolicy::default(),
            );
            warnings
        };
        let base = "mode = \"deny\"\nallow = [\"api.example.com\"]\ncapture_max_kb = 256\n";
        for level in ["", "capture = \"off\"\n", "capture = \"headers\"\n"] {
            let warnings = warnings_for(&format!("{base}{level}"));
            assert!(
                warnings.iter().any(|w| w.contains("capture_max_kb")),
                "a ceiling beside `{level}` bounds nothing, so it is named: {warnings:?}"
            );
        }
        // Under `bodies` the ceiling is the setting doing the work, so nothing is said — or the
        // check above would pass by warning about every capture.
        let bodies = warnings_for(&format!("{base}capture = \"bodies\"\n"));
        assert!(bodies.is_empty(), "{bodies:?}");
    }

    /// A displaced `[open]` handler is named by the spelling that wrote it, not by the folded
    /// scheme. The scheme is what the two entries have in common, so a message carrying it twice
    /// leaves its author unable to tell which of their handlers stopped working — the harm the
    /// warning exists to prevent.
    #[test]
    fn a_displaced_open_handler_is_named_by_the_spelling_that_wrote_it() {
        let raw = BTreeMap::from([
            (
                "HTTP".to_string(),
                schema::RawOpen::Argv(schema::RawCmd::Argv(vec!["firefox".to_string()])),
            ),
            (
                "http".to_string(),
                schema::RawOpen::Argv(schema::RawCmd::Argv(vec!["chromium".to_string()])),
            ),
        ]);
        let mut warnings = Vec::new();
        let out = validate_open(&mut warnings, "t", &load::FoldOrigin::NONE, raw);
        assert_eq!(out.len(), 1, "one scheme, one handler: {out:?}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // Both spellings, and in the order that assigns them their roles: the entry doing the
        // replacing is named first, the handler it displaced second. Naming the pair without the
        // roles would leave the message as uninformative as the folded scheme it replaced.
        let took = warnings[0]
            .find("`http`")
            .expect("the spelling that took the slot is named");
        let displaced = warnings[0]
            .find("`HTTP`")
            .expect("and the spelling it displaced");
        assert!(
            took < displaced,
            "the entry that took the slot is named as the one replacing: {warnings:?}"
        );
    }

    /// A readiness gate names a port, and a port a service cannot listen on costs the gate alone.
    /// The value reaches this validator as an `i64` precisely so the range is answered here, where
    /// the service can be named, rather than at the parse layer where it failed the untagged
    /// `RawService` and took the whole config layer with it.
    #[test]
    fn a_ready_gate_on_an_impossible_port_costs_the_gate_and_not_the_service() {
        let raw: BTreeMap<String, schema::RawService> =
            toml::from_str("[gateway]\ncmd = [\"hermes\"]\nready = { tcp = 70000 }\n")
                .expect("a `[service]` table whose port is out of range");
        let mut warnings = Vec::new();
        let out = validate_service(&mut warnings, "t", &load::FoldOrigin::NONE, raw);
        let gateway = out.get("gateway").expect("the service stands");
        assert!(gateway.ready.is_none(), "only the gate is dropped");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("70000") && warnings[0].contains("1-65535"),
            "the port is named with the range it is outside: {warnings:?}"
        );
    }
}

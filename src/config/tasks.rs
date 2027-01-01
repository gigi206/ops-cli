//! Task validation: turn a `[task.<name>]` declaration into a validated [`TaskSpec`], and fold a
//! config layer's section into the resolved set.
//!
//! Every check fails closed — a malformed task is dropped with a warning naming it, never accepted
//! in a weakened form. What the checks protect, in order of load-bearingness:
//!
//! 1. **The program is sbx's.** `cmd` is an argv list; `cmd[0]` may carry no `{param}` placeholder,
//!    so a caller can never choose or influence the program. Rejecting `;`/`&&` would be theater —
//!    nothing here ever reaches a shell, so those are inert bytes in an argv element; what bounds
//!    the command is the fixed program plus the parameter bounds.
//! 2. **Every caller-supplied value is bounded.** A `{param}` must be declared, and a declaration
//!    must carry a `match` pattern or an `enum` — an unbounded parameter can embed a comparison and
//!    rebuild an exit-status oracle over the credential.
//! 3. **Substitution cannot restructure the argv.** A placeholder substitutes inside the element
//!    that contains it; an unknown placeholder, or a missing value for a parameter with no
//!    `default`, is an error rather than an empty substitution.
//!
//! The inverse of check 1 — letting the caller compose the program, so an agent needing fifteen
//! subcommands of one tool stops needing fifteen declared tasks — is **held on an argument, not
//! merely unbuilt**. Such a tier has to deem the credential disclosed to the caller, and the
//! containment it would be argued from does not hold:
//!
//! - **The oracle.** A caller who writes the program encodes a byte of the credential in its exit
//!   status, which `write_outcome` answers verbatim, one character per call. No packet leaves the
//!   cage, so no allowlist bounds it. Under a *fixed* command that cannot happen: the caller never
//!   authors the program, and every value it supplies is checked against its parameter's bound.
//! - **The part that outlives the oracle**, and the real closer: once the caller holds the value,
//!   this cage's narrow allowlist governs nothing, because the caller spends the credential through
//!   its own, wider one. Lane separation protects a *careless* caller — a credential into a log or
//!   a prompt — never a hostile one, and untrusted is the default posture.
//!
//! The nearest sound thing already ships: a parameterized fixed command. A use case that does not
//! fit is usually one more `param`, not one more tier. Recorded here because the design note that
//! carried this argument no longer exists, and the sentence it replaced — that only the egress
//! allowlist and the empty netns contain the disclosure — reads as an invitation to build it.

use std::collections::{BTreeMap, BTreeSet};

use super::secrets::{
    SourceForm, expand_key, from_faults, from_refs, name_fault, parse_secret_ref, ref_shape,
    sanitize_description, source_form_of, validate_host_secret, validate_secret_target,
};
use super::*;

/// Fold one layer's `[task]` section into `out`, validating each entry. A malformed task is dropped
/// with a warning naming it. A later layer's task with the same name replaces an earlier one
/// (last-wins) with a warning, mirroring how a redeclared secret behaves — a silent shadow would
/// make it unclear which command a caller actually gets. A malformed one takes with it the one it
/// would have replaced, as a secret's does, and is returned for a layer folded onto another's later
/// ([`super::apps::LeftOut`]).
pub(super) fn apply_task_section(
    out: &mut Vec<TaskSpec>,
    warnings: &mut Vec<String>,
    layer: &TaskLayer,
    section: RawTaskSection,
    defaults: &TaskDefaults,
    secret_defaults: &SecretDefaults,
    plugins: &PluginRegistry,
) -> Vec<LeftOutTask> {
    let mut left_out = Vec::new();
    let source = layer.source;
    for (name, raw) in section.tasks {
        let label = super::load::entry_source(source, raw.from_bundle.as_deref()).into_owned();
        match validate_task(
            &name,
            raw,
            &layer.origin,
            defaults,
            secret_defaults,
            plugins,
        ) {
            Ok(task) => {
                warnings.extend(interpreters_noted(&label, &name, &task.spawn, &task.exec));
                upsert_task(out, warnings, &label, task);
            }
            Err(e) => {
                warnings.push(task_left_out(&label, &name, &e));
                left_out.push(LeftOutTask {
                    source: label,
                    name,
                });
            }
        }
    }
    withdraw_tasks(out, warnings, &left_out);
    left_out
}

/// A task the load left out, which would have replaced one of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeftOutTask {
    /// The label of the task, as its own warning names it.
    source: String,
    /// Its name.
    name: String,
}

/// Take out of `out` each task one of `left_out` would have replaced, and say so.
pub(super) fn withdraw_tasks(
    out: &mut Vec<TaskSpec>,
    warnings: &mut Vec<String>,
    left_out: &[LeftOutTask],
) {
    for LeftOutTask { source, name } in left_out {
        let held = out.len();
        out.retain(|task| task.name != *name);
        if out.len() < held {
            warnings.push(format!(
                "{source}: the task `{name}` a layer below declares is not offered either — the one \
                 left out here was written to replace it"
            ));
        }
    }
}

/// The load's warning for the task `name` of `source` it leaves out, for `why`.
pub(super) fn task_left_out(source: &str, name: &str, why: &str) -> String {
    format!("{source}: ignoring task `{name}` — {why}")
}

/// The load's warning for each task of `section`, labelled `source`, that it leaves out for what
/// the task's own fields owe one another ([`fields_agree`]): what a write that leaves a task so is
/// told, since it is taken. A task with a field at fault on its own ([`own_faults`]) is left out
/// for that first, which is the write gate's to say. One whose `inject` or `secret` is at fault
/// besides is left out as well, for the first of its faults.
pub(super) fn tasks_left_out(source: &str, section: &RawTaskSection) -> Vec<String> {
    let tasks = section.tasks.iter();
    tasks
        .filter_map(|(name, raw)| {
            let own = declared_form(name, raw).ok()?;
            let why = fields_agree(raw, &own).err()?;
            Some(task_left_out(source, name, &why))
        })
        .collect()
}

/// The load's warning for each interpreter a task of `section`, labelled `source`, may run
/// ([`interpreters_noted`]), for the tasks the load does not leave out for what their own fields
/// show: what a write that lets a task run one is told.
pub(super) fn tasks_running_interpreters(source: &str, section: &RawTaskSection) -> Vec<String> {
    let noted = |(name, raw): (&String, &RawTask)| {
        let own = declared_form(name, raw).ok()?;
        fields_agree(raw, &own).ok()?;
        let (spawn, exec) = exec_graph(&raw.cmd, raw.spawn.clone(), raw.exec.clone()).ok()?;
        Some(interpreters_noted(source, name, &spawn, &exec))
    };
    section.tasks.iter().filter_map(noted).flatten().collect()
}

/// Which config layer a `[task]` section came from — the same question asked twice: `source` names
/// it to a person reading a warning, `origin` is what each operation the layer declares is stamped
/// with. One value, because a layer that answered the two differently would be a bug. A task a
/// bundle brought into the layer answers both by that bundle instead: its warnings are labelled by
/// [`super::load::entry_source`], its origin by its `from_bundle` stamp.
pub(super) struct TaskLayer<'a> {
    pub(super) source: &'a str,
    pub(super) origin: TaskOrigin,
}

/// Set a task, replacing a same-named earlier one (last-wins) with a warning. The same task brought
/// twice, by a bundle both layers of an app use, replaces nothing and earns none.
pub(super) fn upsert_task(
    out: &mut Vec<TaskSpec>,
    warnings: &mut Vec<String>,
    source: &str,
    task: TaskSpec,
) {
    match out.iter_mut().find(|t| t.name == task.name) {
        Some(slot) if *slot == task => {}
        Some(slot) => {
            warnings.push(format!(
                "{source}: task `{}` overrides an earlier declaration of the same name",
                task.name
            ));
            *slot = task;
        }
        None => out.push(task),
    }
}

/// The label a task is named by where it is folded in after its own layer was resolved — an app's
/// tasks onto the baseline: where it was declared, in the loader's words. An app's origin names the
/// app rather than a file, since its global profile and a project's `[app.<name>]` table stamp the
/// same one; a bundle's names the bundle. The baseline's own origins never reach that fold, and
/// read as their files.
pub(super) fn origin_source(origin: &TaskOrigin) -> String {
    match origin {
        TaskOrigin::Global => super::GLOBAL_CONFIG.to_string(),
        TaskOrigin::Project => super::PROJECT_CONFIG.to_string(),
        TaskOrigin::App(name) => format!("app `{name}`"),
        TaskOrigin::Bundle(name) => super::load::bundle_source(name),
    }
}

/// The section-wide task settings, from `[task.defaults]`. Validated per layer; a later layer
/// overrides field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TaskDefaults {
    /// The wall-clock ceiling a task that sets none inherits.
    pub(super) timeout: std::time::Duration,
    /// The per-stream captured-output ceiling a task that sets none inherits.
    pub(super) max_output: u64,
    /// Whether a substituted credential carries a per-invocation nonce.
    pub(super) nonce: bool,
    /// Which layer's `[task.defaults]` set each ceiling, so a task that inherits one can say where
    /// it came from. Carried here because this is the only place that knows: by the time a task is
    /// validated the layers have already merged into one value.
    pub(super) timeout_from: Ceiling,
    pub(super) max_output_from: Ceiling,
}

/// sbx's built-in task ceilings, used when no layer sets them. A task is a short brokered
/// operation, not a job runner: 30 seconds and 64 KiB per stream are generous for that and keep a
/// misdeclared task from occupying a session or flooding a caller's context.
impl Default for TaskDefaults {
    fn default() -> Self {
        Self {
            timeout: std::time::Duration::from_secs(30),
            max_output: 64 * 1024,
            nonce: false,
            timeout_from: Ceiling::BuiltIn,
            max_output_from: Ceiling::BuiltIn,
        }
    }
}

impl TaskDefaults {
    /// These defaults with a layer's `[task.defaults]` applied over them, field by field. A
    /// malformed value warns and leaves the inherited one — a ceiling is a safety limit, so falling
    /// back to the stricter inherited value is the fail-closed direction.
    pub(super) fn merged_with(
        &self,
        raw: &RawTaskDefaults,
        layer: &TaskLayer,
        warnings: &mut Vec<String>,
    ) -> Self {
        let source = layer.source;
        let mut out = self.clone();
        if let Some(raw_timeout) = &raw.timeout {
            match parse_task_timeout(raw_timeout) {
                Ok(d) => {
                    out.timeout = d;
                    out.timeout_from = Ceiling::Defaults(layer.origin.clone());
                }
                Err(e) => warnings.push(format!(
                    "{source}: ignoring `[task.defaults] timeout` — {e}"
                )),
            }
        }
        if let Some(raw_max) = &raw.max_output {
            match parse_output_cap(raw_max) {
                Ok(n) => {
                    out.max_output = n;
                    out.max_output_from = Ceiling::Defaults(layer.origin.clone());
                }
                Err(e) => warnings.push(format!(
                    "{source}: ignoring `[task.defaults] max_output` — {e}"
                )),
            }
        }
        if let Some(nonce) = raw.nonce {
            out.nonce = nonce;
        }
        out
    }
}

/// Parse a task duration — the same grammar as an `ask_timeout` (`"30s"`, `"5m"`, `"2h"`, or a bare
/// number of seconds) — but a task's ceiling may not be zero/indefinite: an operation that can hang
/// forever holds a caller and a credential open, so "no timeout" is not an available choice.
pub(super) fn parse_task_timeout(raw: &str) -> Result<std::time::Duration, String> {
    match super::parse_duration(raw)? {
        Some(d) => Ok(d),
        None => Err(format!(
            "`{raw}` is zero — a task must have a positive timeout"
        )),
    }
}

/// What [`declared_form`] reads of a task: each of these fields, judged and parsed on its own.
struct Declared {
    params: Vec<TaskParam>,
    network: Vec<Rule>,
    packages: Vec<String>,
    unmask: Vec<String>,
}

/// The task `name` as far as its own fields answer one by one: its name, its program, its `params`,
/// its `env`, `network`, `packages` and `unmask`, and the two keys it may not carry. What is left
/// to [`validate_task`] reads more than that: the defaults a task inherits, the secrets and the
/// plugins its credentials resolve through, and what one field owes another ([`fields_agree`]).
/// Two fields that name one variable are refused here: no further key settles that, so it is not
/// what a task is like on its way to being whole.
fn declared_form(name: &str, raw: &RawTask) -> Result<Declared, String> {
    if let Some((_, why)) = own_faults(name, raw).into_iter().next() {
        return Err(why);
    }
    Ok(Declared {
        params: validate_params(&raw.params)?,
        network: validate_task_network(&raw.network)?,
        packages: validate_task_packages(&raw.packages)?,
        unmask: validate_unmask(&raw.unmask)?,
    })
}

/// Every fault of the task `name` in what [`declared_form`] reads, in the order it reads them, each
/// with the key under the task that holds it, none for the name itself. The load leaves the task
/// out for the first; the write gate of [`super::manage`] names each by its key, and counts them to
/// tell an edit that takes one out from one that brings one.
pub(super) fn own_faults<'a>(name: &str, raw: &'a RawTask) -> Vec<(Vec<&'a str>, String)> {
    use std::slice::from_ref;
    let mut faults = Vec::new();
    faults.extend(validate_task_name(name).err().map(|why| (Vec::new(), why)));
    if let Some(program) = raw.cmd.first() {
        // A blank program names nothing to run, and left to the invocation it would surface as the
        // cage's failed `execve` rather than as this declaration's mistake.
        if program.trim().is_empty() {
            let why = "`cmd[0]` is blank — it names the program sbx runs".to_string();
            faults.push((vec!["cmd"], why));
        }
        // The program must be sbx's choice alone: a placeholder in argv0 would let a caller steer
        // which binary runs, which is the one thing a declared task exists to prevent.
        if placeholders(program).next().is_some() {
            let why = "`cmd[0]` carries a `{param}` placeholder — the program is never \
                       caller-supplied";
            faults.push((vec!["cmd"], why.to_string()));
        }
    }
    // No argument can hold a NUL, so an element carrying one could never be passed: refused with
    // the declaration, which names it, as a parameter's value is when a caller supplies it.
    for (i, arg) in raw.cmd.iter().enumerate() {
        if arg.contains('\0') {
            faults.push((vec!["cmd"], format!("`cmd[{i}]` contains a NUL byte")));
        }
    }
    for (param, bound) in &raw.params {
        let alone = BTreeMap::from([(param.clone(), bound.clone())]);
        let why = validate_params(&alone).err();
        faults.extend(why.map(|why| (vec!["params", param.as_str()], why)));
    }
    for entry in &raw.network {
        let why = validate_task_network(from_ref(entry)).err();
        faults.extend(why.map(|why| (vec!["network"], why)));
    }
    // A NUL cannot be part of an environment entry, so a fixed value carrying one could never be
    // set: refused with the declaration, which names it, rather than when an invocation starts.
    for (var, value) in &raw.env {
        if value.contains('\0') {
            let why = format!("the fixed `env` value of `{var}` contains a NUL byte");
            faults.push((vec!["env", var.as_str()], why));
        }
    }
    // Each plain variable, fixed or the caller's to set, with the key that names it.
    let fixed = raw.env.keys().map(|var| (vec!["env", var.as_str()], var));
    let plain = fixed.chain(raw.env_allow.iter().map(|var| (vec!["env_allow"], var)));
    for (key, var) in plain.clone() {
        faults.extend(validate_env_name(var).err().map(|why| (key, why)));
    }
    // A name sbx sets in the task's cage, over whatever is written here: refused rather than read
    // and dropped. `PATH` and `HOME` are among them and already refused above.
    let owned = crate::sandbox::task::sbx_owned_env_names(!raw.packages.is_empty(), raw.output);
    let is_owned = |var: &str| owned.contains(var) && validate_env_name(var).is_ok();
    let secrets = raw
        .secret
        .keys()
        .map(|var| (vec!["secret", var.as_str()], var));
    for (key, var) in plain
        .clone()
        .chain(secrets)
        .filter(|(_, var)| is_owned(var))
    {
        let why = format!(
            "`{var}` is a name sbx sets in this task's cage itself, so a value given to it here \
             would never reach the command"
        );
        faults.push((key, why));
    }
    for var in raw.env_allow.iter().filter(|var| !is_owned(var)) {
        let why = validate_caller_env_name(var).err();
        faults.extend(why.map(|why| (vec!["env_allow"], why)));
    }
    // A caller-settable name that the declaration also fixes would be ambiguous: the fixed value
    // says "this is sbx's", the allowlist says "the caller's". Refuse rather than pick.
    for clash in raw.env_allow.iter().filter(|v| raw.env.contains_key(*v)) {
        let why = format!(
            "`{clash}` is in `env_allow` and also fixed in `env` — a variable is either the \
             declaration's or the caller's"
        );
        faults.push((vec!["env_allow"], why));
    }
    for (key, var) in plain.filter(|(_, var)| raw.secret.contains_key(*var)) {
        let why = format!(
            "`{var}` is both a credential and a plain environment variable — one name, one source"
        );
        faults.push((key, why));
    }
    // `[proc]`'s key names on a task, refused rather than parsed into silence: what a task's command
    // may run is declared by `spawn`, whose semantics are a task's (a fixed command plus what it may
    // run) and not a session's denylist. Accepting these as aliases would make two spellings of one
    // control, each with a different unmatched default.
    for (field, declared) in [("allow", raw.allow.is_some()), ("deny", raw.deny.is_some())] {
        if declared {
            let why = format!(
                "`{field}` is not a task control — what a task's command may run beside itself is \
                 declared by `spawn`, and what else bounds a task is its fixed `cmd`, the `params` \
                 bounds, and a cage with no network unless `network` declares one"
            );
            faults.push((vec![field], why));
        }
    }
    for entry in &raw.packages {
        let why = validate_task_packages(from_ref(entry)).err();
        faults.extend(why.map(|why| (vec!["packages"], why)));
    }
    for entry in &raw.unmask {
        let why = validate_unmask(from_ref(entry)).err();
        faults.extend(why.map(|why| (vec!["unmask"], why)));
    }
    faults
}

/// What the fields of a task owe one another, as far as its file answers: a `cmd` at all, a
/// placeholder and the parameter it names ([`check_placeholders_declared`]), an `inject` and the
/// `network` that reaches its host ([`stranded_injection`]). A task written one key at a time does
/// not hold it until its last key, so the write gate takes a task that fails it and the write says
/// so ([`tasks_left_out`]), where the load leaves the whole task out.
fn fields_agree(raw: &RawTask, own: &Declared) -> Result<(), String> {
    if raw.cmd.is_empty() {
        return Err("set `cmd` — the argv list sbx runs (never a shell string)".to_string());
    }
    check_placeholders_declared(&raw.cmd, &own.params, raw.output)?;
    let injects = raw.inject.iter().filter_map(|(host, entry)| match entry {
        RawHostSecrets::Many(list) if list.is_empty() => None,
        _ => Some(host.as_str()),
    });
    if own.network.is_empty() && injects.clone().next().is_some() {
        return Err(
            "an `[inject]` credential needs `network` reaching that host — the injection happens \
             in this task's own proxy, which only exists when the task has egress"
                .to_string(),
        );
    }
    if let Some(stranded) = stranded_injection(injects, &own.network) {
        return Err(format!(
            "`inject` names {stranded}, which this task's `network` does not reach over an \
             inspected TLS rule — the injection happens in the task's own proxy, on a request that \
             rule admits, so as written the credential is resolved and never sent"
        ));
    }
    Ok(())
}

/// Validate one `[task.<name>]` entry into a [`TaskSpec`].
pub(super) fn validate_task(
    name: &str,
    raw: RawTask,
    origin: &TaskOrigin,
    defaults: &TaskDefaults,
    secret_defaults: &SecretDefaults,
    plugins: &PluginRegistry,
) -> Result<TaskSpec, String> {
    let own = declared_form(name, &raw)?;
    fields_agree(&raw, &own)?;
    let Declared {
        params,
        network,
        packages,
        unmask,
    } = own;

    let secrets = validate_task_secrets(raw.secret, secret_defaults, plugins)?;
    let injections = validate_task_injections(raw.inject, secret_defaults, plugins)?;

    // Each ceiling with where it came from: the block itself, or whichever layer's
    // `[task.defaults]` the merged defaults last took it from. An operation really is composed of
    // two layers, and a reader shown only the block would go and edit a file that does not contain
    // the value.
    let (timeout, timeout_from) = match &raw.timeout {
        Some(t) => (parse_task_timeout(t)?, Ceiling::Declared),
        None => (defaults.timeout, defaults.timeout_from.clone()),
    };
    let (max_output, max_output_from) = match &raw.max_output {
        Some(m) => (parse_output_cap(m)?, Ceiling::Declared),
        None => (defaults.max_output, defaults.max_output_from.clone()),
    };

    let (spawn, exec) = exec_graph(&raw.cmd, raw.spawn, raw.exec)?;

    Ok(TaskSpec {
        name: name.to_string(),
        description: raw.description.as_deref().map(sanitize_description),
        cmd: raw.cmd,
        params,
        secrets,
        injections,
        env: raw.env,
        env_allow: raw.env_allow,
        stdout: parse_disposition("stdout", raw.stdout.as_ref())?,
        stderr: parse_disposition("stderr", raw.stderr.as_ref())?,
        timeout,
        max_output,
        network,
        nonce: defaults.nonce,
        packages,
        spawn,
        exec,
        output: raw.output,
        unmask,
        // A bundle folded into an app keeps the bundle's name: the fold made the entry look like
        // the app's own, and the bundle is where a reader would go to change it.
        origin: match raw.from_bundle {
            Some(bundle) => TaskOrigin::Bundle(bundle),
            None => origin.clone(),
        },
        timeout_from,
        max_output_from,
    })
}

/// Programs whose whole job is to run whatever they are told, in a language of their own. Listing
/// one does not merely widen the set — it concedes the gate: an interpreter can take a credential
/// apart and put it back together with builtins alone, and nothing it does that way is an `execve`
/// to decide. A declaration is still allowed to make that trade (a command that genuinely shells
/// out has no other option), but it is worth saying out loud.
const OPEN_ENDED: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "fish", "env", "python", "python3", "perl", "ruby", "node",
    "awk", "gawk", "xargs",
];

/// Whether the program `base` names is one of [`OPEN_ENDED`], read with any version suffix off as
/// well: a distribution installs `python3.14`, `perl5.40.1` and `ruby3.3` under those names, and
/// each runs as the interpreter its stem names.
///
/// A `spawn` entry may be a pattern, which admits an interpreter when it matches one's name
/// ([`crate::proc_policy::glob_match`], the matcher the entry is enforced with) or when the text
/// before its first wildcard is one's name, versioned or not: `py*` admits `python`, and
/// `python3.*` admits `python3.14`.
pub(crate) fn names_an_interpreter(base: &str) -> bool {
    let is_one = |name: &str| {
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        OPEN_ENDED.contains(&name) || OPEN_ENDED.contains(&stem)
    };
    match base.split(['*', '?']).next() {
        Some(literal) if literal.len() < base.len() => {
            is_one(literal)
                || OPEN_ENDED
                    .iter()
                    .any(|name| crate::proc_policy::glob_match(base, name))
        }
        _ => is_one(base),
    }
}

/// Read the entries out of one `spawn` declaration, refusing the shapes that are not the field, and
/// return them **unvalidated** — [`spawn_names`] is what judges them, and it needs to
/// know which list it is naming.
///
/// Absent and empty are **different**: absent is no exec supervision at all (the command runs as it
/// always has), empty is a supervised cage where only the command itself may run. That distinction is
/// the field's whole ergonomics, so it is carried as an `Option` rather than flattened to a list.
fn spawn_entries(
    raw: Option<crate::config::schema::RawTaskSpawn>,
) -> Result<Option<Vec<String>>, String> {
    use crate::config::schema::{RawSpawnEntry, RawTaskSpawn};
    // Both spellings of a graph get the same refusal, because they are the same declaration: a
    // reader who guessed the other one deserves the reason and not a different treatment.
    let graph_refusal = || {
        "`spawn` is a flat list of programs; putting a table under one reads as \"this program may \
         run these\", and that is not what is enforced: the exec filter is inherited across `fork` \
         and `exec`, so an entry governs the whole cage at any depth rather than one parent's \
         children. Declare the flat set of programs that may run."
            .to_string()
    };
    let entries: Vec<String> = match raw {
        None => return Ok(None),
        Some(RawTaskSpawn::One(s)) => vec![s],
        Some(RawTaskSpawn::Flat(v)) => v
            .into_iter()
            .map(|entry| match entry {
                RawSpawnEntry::Name(s) => Ok(s),
                RawSpawnEntry::Nested(_) => Err(graph_refusal()),
            })
            .collect::<Result<_, _>>()?,
        Some(RawTaskSpawn::Nested(_)) => return Err(graph_refusal()),
    };
    Ok(Some(entries))
}

/// How a message names a task's own `spawn` list, beside [`node_spawn`] for a node's.
const ROOT_SPAWN: &str = "`spawn`";

/// The header of a task's `[exec.<program>]` section, from the task's own table
/// ([`super::table_header`]).
fn exec_section(program: &str) -> String {
    super::table_header("exec", program)
}

/// How a message names the `spawn` list of the `[exec.<program>]` section.
fn node_spawn(program: &str) -> String {
    format!("`{}`'s `spawn`", exec_section(program))
}

/// What each program a task's `[exec.<program>]` sections name may run, by program.
type ExecNodes = BTreeMap<String, Vec<String>>;

/// What a task's command may run, and what each of those programs may run in turn: the `spawn` list
/// ([`spawn_names`]), absent when the task declares none, and its `[exec.<program>]` sections
/// ([`read_task_exec`]). Read off the declaration alone and printing nothing, so the write gate
/// reads a task by it too ([`exec_faults`]).
fn exec_graph(
    cmd: &[String],
    spawn: Option<crate::config::schema::RawTaskSpawn>,
    exec: BTreeMap<String, crate::config::schema::RawTaskExecNode>,
) -> Result<(Option<Vec<String>>, ExecNodes), String> {
    let mut faults = Vec::new();
    let graph = read_exec_graph(&mut faults, cmd, spawn, exec);
    match faults.into_iter().next() {
        Some(why) => Err(why),
        None => Ok(graph),
    }
}

/// [`exec_graph`] with every fault it meets pushed onto `faults`, in the order it meets them; what
/// it reads past one is of use to the rest of the reading alone.
fn read_exec_graph(
    faults: &mut Vec<String>,
    cmd: &[String],
    spawn: Option<crate::config::schema::RawTaskSpawn>,
    exec: BTreeMap<String, crate::config::schema::RawTaskExecNode>,
) -> (Option<Vec<String>>, ExecNodes) {
    let root = match spawn_entries(spawn) {
        Ok(entries) => Root::of(entries.map(|entries| spawn_names(faults, ROOT_SPAWN, entries))),
        Err(why) => {
            faults.push(why);
            Root::Unread
        }
    };
    let nodes = read_task_exec(faults, cmd, &root, exec);
    match root {
        Root::Lists(names) => (Some(names), nodes),
        Root::Absent | Root::Unread => (None, nodes),
    }
}

/// A task's own `spawn` list as the reading of its `[exec.<program>]` sections needs it.
enum Root {
    /// The task declares none.
    Absent,
    /// The programs it lists.
    Lists(Vec<String>),
    /// One that is not the field: which programs it meant to list is not known.
    Unread,
}

impl Root {
    fn of(names: Option<Vec<String>>) -> Self {
        names.map_or(Self::Absent, Self::Lists)
    }
}

/// Every fault of a task's `spawn` and `[exec.<program>]` sections, read by the function
/// [`validate_task`] reads them by. One costs the loader the whole task, so the write gate of
/// [`super::manage`] holds a task to this, as it does to [`value_faults`].
pub(super) fn exec_faults(raw: &RawTask) -> Vec<String> {
    let mut faults = Vec::new();
    read_exec_graph(&mut faults, &raw.cmd, raw.spawn.clone(), raw.exec.clone());
    faults
}

/// Each entry of a task's `spawn` and of its `[exec.<program>]` lists that admits an interpreter
/// ([`names_an_interpreter`]), by the name it is run under, with how a message names the list.
fn interpreters_listed<'a>(
    spawn: &'a Option<Vec<String>>,
    exec: &'a ExecNodes,
) -> impl Iterator<Item = (String, &'a str)> {
    let own = spawn
        .iter()
        .map(|entries| (ROOT_SPAWN.to_string(), entries));
    let nodes = exec
        .iter()
        .map(|(program, entries)| (node_spawn(program), entries));
    own.chain(nodes).flat_map(|(whose, entries)| {
        let names = entries
            .iter()
            .map(|entry| entry.rsplit('/').next().unwrap_or(entry));
        names
            .filter(|base| names_an_interpreter(base))
            .map(move |base| (whose.clone(), base))
    })
}

/// The load's warning for each interpreter the task `name` of `source` may run
/// ([`interpreters_listed`]): the list is applied as written, and bounds less than it reads.
fn interpreters_noted(
    source: &str,
    name: &str,
    spawn: &Option<Vec<String>>,
    exec: &ExecNodes,
) -> Vec<String> {
    let listed = interpreters_listed(spawn, exec);
    listed
        .map(|(whose, base)| {
            format!(
                "{source}: task `{name}`: {whose} lists `{base}` — an interpreter concedes most of \
                 this guard, since what it does with its own builtins never reaches an `execve` to \
                 decide"
            )
        })
        .collect()
}

/// The interpreters `task` may run ([`interpreters_listed`]), each once, for a reader who is shown
/// the task rather than its lists.
pub(super) fn interpreters_of(task: &TaskSpec) -> std::collections::BTreeSet<&str> {
    let listed = interpreters_listed(&task.spawn, &task.exec);
    listed.map(|(_, base)| base).collect()
}

/// The entries of one `spawn` list — the task's own or a node's — trimmed, with empty ones dropped,
/// and a fault pushed for each the list cannot hold. `whose` names the list in a refusal, since a
/// task can hold several.
fn spawn_names(faults: &mut Vec<String>, whose: &str, entries: Vec<String>) -> Vec<String> {
    for entry in &entries {
        let trimmed = entry.trim();
        faults.extend(crate::proc_policy::validate_rule(trimmed).err());
        if trimmed == "*" || trimmed == "**" {
            faults.push(format!(
                "{whose} lists `{trimmed}`, which allows everything — and that is what leaving \
                 `spawn` out already means. One way to say a thing: remove the key, or name the \
                 programs."
            ));
        } else if pattern_without_a_path(trimmed) {
            faults.push(format!(
                "{whose} lists `{trimmed}`, a pattern that is not a path. A name is looked up as \
                 it is written, so no program answers to this one and the task could never run. \
                 Name the program, or write the pattern as a path, such as `/nix/store/*/bin/git`."
            ));
        } else if matches!(trimmed, "." | "..") {
            faults.push(format!(
                "{whose} lists `{trimmed}`, which is a directory and not a program, so the task \
                 could never run. Name the program, or write its path."
            ));
        }
    }
    entries
        .into_iter()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .collect()
}

/// Whether a `spawn` entry is a pattern where a program name stands: a name is looked up as it is
/// written, so no program answers to it.
pub(crate) fn pattern_without_a_path(entry: &str) -> bool {
    !entry.contains('/') && entry.contains(['*', '?'])
}

/// What one entry of a `spawn` list is refused for ([`spawn_names`]), for a reader who is shown the
/// entry rather than the task.
pub(crate) fn spawn_entry_fault(entry: &str) -> Option<String> {
    let mut faults = Vec::new();
    spawn_names(&mut faults, ROOT_SPAWN, vec![entry.to_string()]);
    faults.into_iter().next()
}

/// Read the `[task.<name>.exec.<program>]` sections against the root `spawn` list, and return them
/// as program → what that program may run, with every fault met pushed onto `faults`.
///
/// A section addresses **a program, wherever it was reached from**: one rule per program, read off
/// the caller's own executable. That is why a section body is flat and why there is no deeper
/// address — a chain-scoped form would decide the same target differently depending on how it was
/// reached, and every deeper spelling would have to be written out.
///
/// Three things are refused rather than accepted-and-ignored, all of them the same failure: a
/// declaration that is read nowhere. A section with no supervisor to enforce it (`spawn` absent), a
/// section nothing can reach, and a section for the command itself — which already has `spawn`.
fn read_task_exec(
    faults: &mut Vec<String>,
    cmd: &[String],
    root: &Root,
    raw: BTreeMap<String, crate::config::schema::RawTaskExecNode>,
) -> ExecNodes {
    if raw.is_empty() {
        return BTreeMap::new();
    }
    if let Root::Absent = root {
        faults.push(
            "`[exec.<program>]` says what a program may run once the command has run it, and \
             nothing enforces that unless the task declares `spawn`: declare it with the programs \
             the command itself may run."
                .to_string(),
        );
    }
    let mut graph = ExecNodes::new();
    for (key, node) in raw {
        let program = key.trim().to_string();
        if program.is_empty() {
            faults.push("`[exec.<program>]` needs a program name".to_string());
            continue;
        }
        if let Err(why) = crate::proc_policy::validate_rule(&program) {
            faults.push(why);
            continue;
        }
        let section = exec_section(&program);
        // A glob may say what *may run*, because there the answer is only yes or no. It cannot say
        // *who is running*: a caller is one program, and two overlapping patterns would both claim
        // it with no honest way to pick. So a name here is literal, and a program admitted by a
        // pattern simply has no node — it may run nothing, which is the fail-closed answer.
        if program.contains('*') || program.contains('?') {
            faults.push(format!(
                "`{section}` is a pattern, and a section names one program: the caller of an \
                 `execve` is a single executable, so two patterns matching it would both claim it. \
                 Write the program, or leave it without a section — it may then run nothing."
            ));
            continue;
        }
        if cmd.first().is_some_and(|c| c.trim() == program) {
            faults.push(format!(
                "`{section}` is the command itself, and what the command may run is `spawn`. \
                 Two declarations of one thing would each be half of it."
            ));
            continue;
        }
        for unknown in node.rest.keys() {
            // A deeper section arrives here as a table under the node, which is the same message: a
            // node is addressed by its program and by nothing else.
            faults.push(format!(
                "`{section}` holds `{unknown}`, which is not a key of a node — a node \
                 declares `spawn`, the programs it may run. A section addresses a program, wherever \
                 that program was reached from, so there is nothing deeper to address."
            ));
        }
        let Some(spawn) = node.spawn else {
            faults.push(format!(
                "`{section}` declares nothing — a node without `spawn` says what a program \
                 may run and then names none of it, which is what having no section already means."
            ));
            continue;
        };
        let entries = match spawn_entries(Some(spawn)) {
            Ok(entries) => spawn_names(faults, &node_spawn(&program), entries.unwrap_or_default()),
            Err(why) => {
                faults.push(why);
                continue;
            }
        };
        // An empty list is meaningful on the task — it is what confines the command, to running
        // nothing else. On a node it is not: a program with no node may
        // already run nothing, so this would be the second way to say one thing.
        if entries.is_empty() {
            faults.push(format!(
                "`{section}` allows nothing, which is what having no section for `{program}` \
                 already means. Remove the section, or name what it may run."
            ));
        }
        graph.insert(program, entries);
    }

    // Reachability, by the spelling each declaration uses: a node is reached when the root list or
    // some reached node names it. A node nothing reaches is a control that is read nowhere — the
    // failure a security-shaped field must never have, and the reason this walks rather than trusts.
    // Nothing is said of it without a list to start from.
    let Root::Lists(root) = root else {
        return graph;
    };
    let mut reached: BTreeSet<&str> = BTreeSet::new();
    let mut queue: Vec<&str> = root.iter().map(String::as_str).collect();
    while let Some(program) = queue.pop() {
        if !reached.insert(program) {
            continue; // already walked: a self-edge and a cycle are both legitimate here
        }
        if let Some(children) = graph.get(program) {
            queue.extend(children.iter().map(String::as_str));
        }
    }
    for orphan in graph.keys().filter(|k| !reached.contains(k.as_str())) {
        faults.push(format!(
            "`{}` says what `{orphan}` may run, but nothing may run `{orphan}`: it is in neither \
             `spawn` nor any section that is itself reachable. Name it where it is run, spelled as \
             it is there.",
            exec_section(orphan)
        ));
    }
    graph
}

/// Validate a task's `unmask` entries against the same grammar `[fs]` uses, so an entry that could
/// never name a mask is refused where it is written rather than shrugged off at launch.
///
/// This checks the *spelling* only. Whether an entry names a path the `[fs] deny` list actually
/// carries is decided at launch, in the one place both lists are in hand — and it is a warning
/// there, not an error, because an entry that matches no mask lifts nothing: the path stays closed.
fn validate_unmask(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        match crate::config::fspolicy::validate_entry(entry) {
            Ok(ok) if out.contains(&ok) => {}
            Ok(ok) => out.push(ok),
            Err(reason) => {
                return Err(format!(
                    "`unmask` entry `{entry}` {reason} — it names an `[fs] deny` entry, in the same \
                     form that list is written in"
                ));
            }
        }
    }
    Ok(out)
}

/// Validate a task's `packages` and return the bare mise tokens (the `mise:` prefix stripped).
///
/// Only `mise:` is accepted, and that is the whole point of the field rather than a limitation of
/// it: every other backend builds host-side into the shared store, which a task cage already mounts
/// read-only, so those binaries are on a task's path with nothing to declare. `mise:` is the one
/// backend that installs *in-cage* under a writable home, so it needs a pool of its own — and this
/// field is what fills it.
///
/// `mise:nix:…` is refused specifically: mise's `nix:` backend builds into the store the *cage*
/// writes, which is the provenance problem the pool exists to solve, and `[packages] nix:` already
/// does the same thing host-side into the shared store.
fn validate_task_packages(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let Some(token) = entry.strip_prefix("mise:") else {
            return Err(format!(
                "`{entry}`: a task's `packages` takes `mise:` entries only — every other backend \
                 builds host-side into the shared store, which a task cage already mounts \
                 read-only, so declare it in `[packages]` and its binaries are on the task's path"
            ));
        };
        let token = token.trim();
        if token.is_empty() {
            return Err("`mise:` with no tool after it".to_string());
        }
        if token.starts_with("nix:") {
            return Err(format!(
                "`{entry}`: mise's `nix:` backend builds into the store the cage writes — declare \
                 it as `[packages] nix:{}` instead, which builds host-side into the shared store",
                token.trim_start_matches("nix:")
            ));
        }
        // The token reaches a `mise install` argv and a filesystem path under the pool. Refuse the
        // characters that would make either ambiguous rather than sanitising them into something
        // the author did not write.
        if token
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        {
            return Err(format!(
                "`{entry}`: a mise tool token carries no whitespace"
            ));
        }
        if token.split('/').any(|c| c == "." || c == "..") {
            return Err(format!("`{entry}`: a mise tool token carries no `.`/`..`"));
        }
        // A leading `-` would read as an option to the `mise` it reaches (`mise:--help` printed
        // the help and installed nothing), and no tool is named that way.
        if token.starts_with('-') {
            return Err(format!(
                "`{entry}`: a mise tool token does not start with `-`"
            ));
        }
        if !out.iter().any(|t| t == token) {
            out.push(token.to_string());
        }
    }
    Ok(out)
}

/// A task name is addressed on a command line and over the control socket, and it names a log line,
/// so it takes the same narrow character set as a secret's logical name.
///
/// It carries one constraint a secret's name does not, and that difference is why the two are
/// checked separately rather than merged: an output-declaring task's directory is this name joined
/// onto the project's output tree, so the name is a **path component**. The shared character set
/// admits `.` — a secret may reasonably be called `stripe.live` — and the two names made of dots
/// alone would therefore address that tree itself and its parent, which an invocation empties
/// before it writes. They are refused here, where the declaration is read, rather than at the join,
/// because a name that cannot address a directory of its own is not one this table can carry.
fn validate_task_name(name: &str) -> Result<(), String> {
    if name == "defaults" {
        return Err("`defaults` is the reserved settings table, not a task name".to_string());
    }
    if name == "." || name == ".." {
        return Err(format!(
            "`{name}` is not a task name — the name is also the directory an invocation writes its \
             output into, and this one addresses that tree's parent rather than a place inside it"
        ));
    }
    if name.is_empty() {
        return Err("a task's name is empty — declare the task as `[task.<name>]`".to_string());
    }
    if let Some(fault) = name_fault(name) {
        return Err(format!("the task's name {fault}"));
    }
    // Every `sbx task` verb reads an argument that begins with `-` as an option, so an operation
    // named that way could be declared and never named on the command line. Checked after the
    // character set, so the name quoted here is one it admitted.
    if name.starts_with('-') {
        return Err(format!(
            "`{name}` is not a task name — it begins with `-`, which `sbx task` reads as an option, \
             so the operation could never be named on the command line"
        ));
    }
    // The verbs that take an invocation or an operation (`show`, `status`, `logs`, `stop`) read a
    // number as an invocation's id, so an operation named that way would start and never be found
    // by its name. A number too large to be an id is held to the same rule, which is the simpler
    // one to state.
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "`{name}` is not a task name — `sbx task` reads a number as the id of an invocation, \
             so the operation could not be asked about by its name"
        ));
    }
    Ok(())
}

/// Validate the parameter declarations. The order is the section's **key** order, not the file's:
/// `RawTask::params` is a `BTreeMap`, so what the author wrote is already gone by the time this
/// runs, and it is key order that a caller sees in a task's listing and in its contract. Nothing
/// depends on it — a parameter is addressed by name — but the promise has to match what is
/// delivered. Each declaration must carry exactly one bound (`match` or `enum`): an unbounded
/// parameter is what turns a fixed command into an oracle.
fn validate_params(raw: &BTreeMap<String, RawTaskParam>) -> Result<Vec<TaskParam>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for (name, param) in raw {
        validate_param_name(name)?;
        let (bound, default) = match param {
            RawTaskParam::Pattern(pattern) => (compile_bound(name, Some(pattern), &[])?, None),
            RawTaskParam::Table(t) => (
                compile_bound(name, t.pattern.as_deref(), &t.choices)?,
                t.default.clone(),
            ),
        };
        // A default must itself satisfy the bound, or the task ships a value it would refuse from a
        // caller — a contradiction that would surface only at invocation.
        if let Some(d) = &default {
            check_value(name, d, &bound).map_err(|e| format!("the `default` of {e}"))?;
        }
        out.push(TaskParam {
            name: name.clone(),
            bound,
            default,
        });
    }
    Ok(out)
}

/// A parameter name appears as `{name}` in `cmd`, so it must not carry the brace grammar itself,
/// nor be the one sbx fills in ([`OUT_PLACEHOLDER`]).
fn validate_param_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a parameter name is empty".to_string());
    }
    if name == OUT_PLACEHOLDER {
        return Err(format!(
            "`{name}` is reserved — it names the output directory sbx supplies, which a caller \
             must not choose"
        ));
    }
    if let Some(bad) = name.chars().find(|c| !is_param_name_char(*c)) {
        return Err(format!(
            "parameter name `{name}` contains `{bad}` — use letters, digits, `_`, or `-`"
        ));
    }
    Ok(())
}

/// Whether `c` may appear in a parameter name: letters, digits, `_` and `-`.
fn is_param_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// Whether `name` is shaped as a declared parameter's name can be: the test
/// [`validate_param_name`] applies, asked as well by a refusal before it quotes a name a caller
/// sent, since a name of another shape is no parameter any task declares.
pub(crate) fn is_param_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(is_param_name_char)
}

/// Whether `param` declares one bound, a `match` or an `enum`, as [`compile_bound`] requires. With
/// both or neither, one is missing or too many, which the write of a single key cannot trade.
pub(super) fn has_one_bound(param: &RawTaskParam) -> bool {
    match param {
        RawTaskParam::Pattern(_) => true,
        RawTaskParam::Table(t) => t.pattern.is_some() == t.choices.is_empty(),
    }
}

/// Build a parameter's bound from the declared `match`/`enum`, requiring exactly one and validating
/// that a pattern compiles here (rather than at invocation, where it would fail a live call).
fn compile_bound(
    name: &str,
    pattern: Option<&str>,
    choices: &[String],
) -> Result<ParamBound, String> {
    match (pattern, choices.is_empty()) {
        (Some(_), false) => Err(format!(
            "parameter `{name}` sets both `match` and `enum` — one bound per parameter"
        )),
        (None, true) => Err(format!(
            "parameter `{name}` is unbounded — set `match = \"<regex>\"` or `enum = [...]`; an \
             unbounded value can carry a comparison and turn the exit status into an oracle"
        )),
        (Some(pattern), true) => {
            // Built in the form [`check_value`] compiles, so anything the anchoring makes
            // unbuildable is reported here rather than at a live call. The bound keeps the author's
            // own source: it is what a task's contract renders, and what a reader has to recognise.
            // Built alone first: `a)|(?:b` is no pattern, yet closes the group the anchoring puts
            // it in and opens another, and what results compiles with neither branch anchored
            // whole.
            regex::Regex::new(pattern)
                .and_then(|_| regex::Regex::new(&anchored(pattern)))
                .map_err(|e| format!("parameter `{name}` has an invalid `match` regex: {e}"))?;
            Ok(ParamBound::Pattern(pattern.to_string()))
        }
        (None, false) => Ok(ParamBound::Choices(choices.to_vec())),
    }
}

/// A declared pattern in the form the bound is actually decided by: anchored so a match must span
/// the whole value.
///
/// Anchoring is not the same as asking whether a match *happens* to span the value, which is what
/// this replaced. `Regex::find` returns the leftmost-**first** match, not the longest one at that
/// offset — the regex crate documents exactly this, with `sam|samwise` matching `sam` in
/// `samwise` — so a value was refused by a pattern that plainly admits it whole whenever an
/// alternation's earlier branch was a prefix of a later one: `match = "prod|prod-eu|staging"`
/// rejected `prod-eu`. With a `default` written that way the refusal landed at load and took the
/// whole task out of the list. `\A`/`\z` put the question to the engine, which then considers the
/// later branch.
///
/// The author's pattern goes inside a non-capturing group so a top-level alternation binds to the
/// whole of it, and no inline flag is added: `(?s:…)` would quietly let the author's `.` match a
/// newline, which *widens* the bound rather than anchoring it. An author's own `^`/`$` still behave
/// — outside multi-line mode they mean the positions `\A`/`\z` mean.
fn anchored(pattern: &str) -> String {
    format!(r"\A(?:{pattern})\z")
}

/// Whether a value satisfies a bound. A pattern must match the **whole** value: an unanchored regex
/// would accept anything containing a match, so the check anchors it here (see [`anchored`]) rather
/// than trusting the author to have written `^…$`.
///
/// The pattern is compiled here, per call, and the bound holds the author's source rather than a
/// built regex on purpose: that source is what a task's contract renders and what a reader has to
/// recognise. The compilation cannot fail, because [`compile_bound`] builds the same anchored form
/// and refuses the declaration when it does not build, so the error arm below is unreachable from a
/// bound this crate produced and exists for the signature rather than for a live call.
pub(crate) fn check_value(name: &str, value: &str, bound: &ParamBound) -> Result<(), String> {
    // Before the bound, because it is a fact about the value rather than about what was declared:
    // a NUL cannot be an argument whatever a pattern admits, and a pattern written with `.` admits
    // one. The environment side of the same request refuses it here too, and the two are the same
    // kind of thing — what the caller supplied — so they answer the same way.
    //
    // Without this the refusal still happened, one layer down and unrecognisably: `Command::spawn`
    // builds a `CString` from each argument and fails on the NUL, so the caller was told the
    // invocation could not start, by an I/O error naming no field, *after* being admitted and given
    // an invocation of its own.
    if value.contains('\0') {
        return Err(format!("parameter `{name}` contains a NUL byte"));
    }
    match bound {
        ParamBound::Pattern(pattern) => {
            let re = regex::Regex::new(&anchored(pattern))
                .map_err(|e| format!("parameter `{name}` has an invalid `match` regex: {e}"))?;
            if re.is_match(value) {
                Ok(())
            } else {
                Err(format!(
                    "parameter `{name}` does not match its declared pattern"
                ))
            }
        }
        ParamBound::Choices(choices) => {
            if choices.iter().any(|c| c == value) {
                Ok(())
            } else {
                Err(format!(
                    "parameter `{name}` is not one of its declared values"
                ))
            }
        }
    }
}

/// The placeholder sbx fills in itself: the invocation's writable output directory. It is **not** a
/// parameter — a caller who could choose where the command writes would choose the project — so the
/// name is reserved, and a declaration may only use it where `output` asks for the directory.
pub(crate) const OUT_PLACEHOLDER: &str = "out";

/// Every `{placeholder}` in `cmd` must name a declared parameter (or the reserved `{out}`), and every
/// declared parameter must be used. An undeclared placeholder would be substituted from nothing (or
/// left literal, worse); an unused parameter is a declaration that silently does nothing.
fn check_placeholders_declared(
    cmd: &[String],
    params: &[TaskParam],
    output: bool,
) -> Result<(), String> {
    let declared: BTreeSet<&str> = params.iter().map(|p| p.name.as_str()).collect();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    for element in cmd {
        for name in placeholders(element) {
            if name == OUT_PLACEHOLDER {
                if !output {
                    return Err(
                        "`cmd` uses `{out}`, but this task declares no `output` — there would be \
                         nothing to substitute, and a task cage keeps nothing it writes"
                            .to_string(),
                    );
                }
                continue;
            }
            if !declared.contains(name) && !is_param_name(name) {
                return Err(format!(
                    "`cmd` uses `{{{name}}}`, which cannot name a parameter — braces in `cmd` hold \
                     a parameter's name and have no escape, so a program text that carries braces \
                     of its own goes in a script the `cmd` runs"
                ));
            }
            if !declared.contains(name) {
                return Err(format!(
                    "`cmd` uses `{{{name}}}`, which is not a declared parameter"
                ));
            }
            used.insert(name);
        }
    }
    if let Some(unused) = declared.iter().find(|d| !used.contains(*d)) {
        return Err(format!(
            "parameter `{unused}` is declared but never used in `cmd`"
        ));
    }
    Ok(())
}

/// The `{name}` placeholders in one argv element, in order. A `{` with no closing `}` (or an empty
/// `{}`) yields nothing — it is a literal brace, not a placeholder, and validation catches a
/// mistyped one through the "declared but never used" check.
pub(crate) fn placeholders(element: &str) -> impl Iterator<Item = &str> {
    let mut rest = element;
    std::iter::from_fn(move || {
        loop {
            let open = rest.find('{')?;
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else {
                rest = "";
                return None;
            };
            let name = &after[..close];
            rest = &after[close + 1..];
            if !name.is_empty() {
                return Some(name);
            }
        }
    })
}

/// Validate the environment-injected credentials, keyed by variable name.
fn validate_task_secrets(
    raw: BTreeMap<String, RawTaskSecret>,
    defaults: &SecretDefaults,
    plugins: &PluginRegistry,
) -> Result<Vec<TaskSecret>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for (var, secret) in &raw {
        let (source, encode) = credential_form(var, secret)?;
        let sources = match source {
            CredentialSource::Key(key) => expand_key(key, defaults, plugins)?,
            CredentialSource::Ref(reff) => vec![parse_secret_ref(reff, plugins)?],
            CredentialSource::From(from) => from_refs(from, "from")?
                .iter()
                .map(|r| parse_secret_ref(r, plugins))
                .collect::<Result<_, _>>()?,
        };
        let description = match secret {
            RawTaskSecret::Ref(_) => None,
            RawTaskSecret::Table(t) => t.description.as_deref().map(sanitize_description),
        };
        out.push(TaskSecret {
            var: var.clone(),
            sources,
            encode,
            description,
        });
    }
    Ok(out)
}

/// Where a task credential's value comes from, as its declaration states it ([`credential_form`]).
pub(super) enum CredentialSource<'a> {
    /// A terse key, expanded through `[secret.defaults]`.
    Key(&'a str),
    /// One explicit `scheme://locator` ref.
    Ref(&'a str),
    /// The explicit `from`: one ref or a fallback chain.
    From(&'a SecretFrom),
}

/// The credential `var` as far as its declaration alone answers, or the first of the faults
/// [`credential_faults`] lists, which costs the loader the whole task.
///
/// The terse form takes both spellings a one-liner plausibly carries, so the common `PGPASSWORD =
/// "sops://f#k"` needs no table: a value holding `://` is a ref, any other a key. A table's `key`
/// is read the same way.
fn credential_form<'a>(
    var: &str,
    secret: &'a RawTaskSecret,
) -> Result<(CredentialSource<'a>, Encoding), String> {
    if let Some(why) = credential_faults(var, secret).into_iter().next() {
        return Err(why);
    }
    let (key, from, encode) = credential_fields(secret);
    let encode = encode.map_or(Ok(Encoding::Raw), |e| credential_encoding(var, e))?;
    let source = match source_form_of(key, from).map_err(|missing| missing.why().to_string())? {
        SourceForm::Key(one) if one.contains("://") => CredentialSource::Ref(one),
        SourceForm::Key(one) => CredentialSource::Key(one),
        SourceForm::From(from) => CredentialSource::From(from),
    };
    Ok((source, encode))
}

/// Every fault of the credential `var` its declaration alone shows, for the loader
/// ([`credential_form`]) and for the write gate ([`super::manage`]) alike: a name a credential may
/// not take ([`validate_env_name`]), an `encode` the renderer does not know, no source form or two
/// ([`source_form_of`]), and a ref without a scheme or with a malformed built-in locator
/// ([`ref_shape`]). What is left reads more than the declaration: a terse key expands through the
/// `[secret.defaults]` a project's file inherits from the global one, and a scheme no built-in
/// resolver claims is the installed plugins' to answer.
pub(super) fn credential_faults(var: &str, secret: &RawTaskSecret) -> Vec<String> {
    let (key, from, encode) = credential_fields(secret);
    let mut faults = Vec::new();
    faults.extend(validate_env_name(var).err());
    faults.extend(encode.and_then(|e| credential_encoding(var, e).err()));
    faults.extend(
        source_form_of(key, from)
            .err()
            .map(|form| form.why().to_string()),
    );
    let reff = key.filter(|key| key.contains("://"));
    faults.extend(reff.and_then(|reff| ref_shape(reff).err()));
    faults.extend(from.into_iter().flat_map(|from| from_faults(from, "from")));
    faults
}

/// The `key`, the `from` and the `encode` a credential's declaration gives, in either spelling.
fn credential_fields(secret: &RawTaskSecret) -> (Option<&str>, Option<&SecretFrom>, Option<&str>) {
    match secret {
        RawTaskSecret::Ref(reff) => (Some(reff.as_str()), None, None),
        RawTaskSecret::Table(t) => (t.key.as_deref(), t.from.as_ref(), t.encode.as_deref()),
    }
}

/// The `encode` of the credential `var`, one of those the renderer knows.
fn credential_encoding(var: &str, encode: &str) -> Result<Encoding, String> {
    Encoding::parse(encode).ok_or_else(|| {
        format!(
            "credential `{var}` has an unknown `encode` `{encode}` (raw, base64, url, json-string)"
        )
    })
}

/// Validate the task's wire-injected credentials, reusing the host-keyed secret validator so a
/// task's injection is bound by exactly the same rules as a session's (concrete host only, a valid
/// header name, one source form).
fn validate_task_injections(
    raw: BTreeMap<String, RawHostSecrets>,
    defaults: &SecretDefaults,
    plugins: &PluginRegistry,
) -> Result<Vec<HeaderSecret>, String> {
    let mut out: Vec<HeaderSecret> = Vec::new();
    for (host, entry) in raw {
        let list = match entry {
            RawHostSecrets::One(s) => vec![s],
            RawHostSecrets::Many(v) => v,
        };
        for one in list {
            let secret = validate_host_secret(&host, &one, defaults, plugins)?;
            // The (target, header) uniqueness `secrets::upsert_secret` keeps for the session path,
            // kept here too. The proxy sends one of two that write one header
            // (`matching_injection_ids`), and for one target that is the last declared, silently
            // and not necessarily the one the author meant.
            //
            // A map key is not the guard it looks like: `Many` lists several secrets under one host,
            // and two host spellings that differ only in case or a trailing dot are two keys that
            // canonicalise to one `to`.
            //
            // Compared on what each declaration WRITES (`headers()`), not on `header`, which for a
            // signed declaration is only the first header its plugin's manifest lists — a label the
            // inventory names it by. Two signers whose manifests lead with different headers and
            // agree on a later one read as unrelated under `header`, and both went to the proxy,
            // which is the doubling this refuses.
            //
            // Refused rather than last-wins-with-a-warning, which is what the session path does,
            // because this one has nowhere to put a warning — `validate_task` returns `Result` and
            // every other thing it rejects is an error. A task is validated before it can run, so
            // the author sees this at the moment they can fix it.
            if let Some((clash, shared)) = out
                .iter()
                .filter(|s| s.to == secret.to)
                .find_map(|s| Some((s, s.header_shared_with(&secret)?)))
            {
                return Err(format!(
                    "`inject` declares `{shared}` twice for {} (as `{}` and `{}`) — a request \
                     carries one; give them different headers or one target",
                    secret.to, clash.name, secret.name
                ));
            }
            out.push(secret);
        }
    }
    Ok(out)
}

/// The first injection destination this task's `network` plainly cannot reach, if any.
///
/// The neighbouring check catches the empty `network`, and its message has always promised more
/// than it looked at: a task that declares `network = ["other.test"]` and injects into
/// `api.test` passed validation, resolved the credential at run time, and sent it nowhere — the
/// request to `api.test` was refused by the task's own proxy before any header was formed. The
/// author sees a task that does not work and no statement of why.
///
/// **Deliberately narrow.** It reports only a destination that *no* rule could name: the moment any
/// rule is a wildcard, a regex or an IP, this answers `None` rather than reason about a family of
/// hosts, because a false refusal here rejects a config that works. The layer is part of the
/// question — a credential is never injected into a `tcp://` splice or an `http://` cleartext
/// request (`validate_host_secret` refuses such a `to` for the same reason) — so only an inspected
/// `Layer::L7` rule counts as reaching it.
///
/// A host that is no target a credential can have is passed over: [`validate_task_injections`]
/// says what is wrong with it.
fn stranded_injection<'a>(
    mut injects: impl Iterator<Item = &'a str>,
    network: &[crate::allowlist::Rule],
) -> Option<String> {
    use crate::allowlist::Layer;
    // A rule that names no single host may name this one: nothing here is decidable then.
    if network.iter().any(|r| r.concrete_host().is_none()) {
        return None;
    }
    injects.find_map(|host| {
        let target = validate_secret_target(host).ok()?;
        let to = target.concrete_host()?;
        let reached = network
            .iter()
            .any(|r| r.layer == Layer::L7 && r.concrete_host() == Some(to));
        (!reached).then(|| to.to_string())
    })
}

/// The names [`validate_caller_env_name`] refuses to a caller by name, whatever their case; the
/// reasons are listed there.
const CALLER_REFUSED_ENV_NAMES: &[&str] = &[
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_ASKPASS",
    "GIT_DIFFTOOL_EXTCMD",
    "GIT_TEST_FSMONITOR",
    "GIT_TEST_MAINT_SCHEDULER",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_ALLOW_PROTOCOL",
    "LESSOPEN",
    "LESSCLOSE",
    "PROMPT_COMMAND",
    "PS1",
    "NIX_CONFIG",
    "NIX_CONF_DIR",
    "NIX_USER_CONF_FILES",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "CURL_HOME",
];

/// The second stage for a name in `env_allow`, after [`validate_env_name`]: a name whose value is a
/// program a tool runs, or the place a tool loads code or commands from. The declaration may fix
/// such a name in `env`, as it may name any program in `cmd`; what it may not do is hand the value
/// to the caller, who could then run code beside the task's credentials. The project is mounted
/// read-only in the task's cage and the caller writes it, so a path the value names is as good as a
/// command.
///
/// - the commands git runs: `GIT_EDITOR` for a commit given no message, `GIT_SEQUENCE_EDITOR` for
///   an interactive rebase's list of steps, `GIT_EXTERNAL_DIFF` for a diff, `GIT_ASKPASS` when a
///   remote asks for credentials, and `GIT_PAGER` with them, although git pages only to a terminal
///   and a task's output never is one; `GIT_DIFFTOOL_EXTCMD` for `git difftool`, and the test
///   knobs `GIT_TEST_FSMONITOR`, run at every `git status`, and `GIT_TEST_MAINT_SCHEDULER`, run by
///   `git maintenance start`;
/// - where git finds its subcommands, the hooks a clone copies in and the repository whose
///   configuration it reads: `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_DIR`, `GIT_COMMON_DIR`;
/// - `GIT_ALLOW_PROTOCOL`, which lets a submodule's `ext::` URL run its command;
/// - `less`'s input filters, `LESSOPEN` and `LESSCLOSE`, which run with no terminal attached;
/// - an interactive bash's prompt hooks, `PROMPT_COMMAND` and `PS1`;
/// - nix's configuration, inline or by file: `NIX_CONFIG`, `NIX_CONF_DIR`, `NIX_USER_CONF_FILES`;
/// - the XDG bases a tool reads its configuration and data under, git's `config` and mise's data
///   directory among them: `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and curl's own, `CURL_HOME`, where
///   it reads a `.curlrc`;
/// - mise's namespace, whole, since several of its names choose the configuration files mise
///   trusts and executes;
/// - the library module paths ([`super::MODULE_LOAD_PATHS`]).
///
/// Not an account of everything a value can steer: a name in `env_allow` reaches the command with
/// any value, and a program may read its own variable as a command line. Whatever the case the
/// name is written in, as for [`validate_env_name`].
pub(super) fn validate_caller_env_name(name: &str) -> Result<(), String> {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("MISE_")
        || CALLER_REFUSED_ENV_NAMES.contains(&upper.as_str())
        || super::MODULE_LOAD_PATHS
            .iter()
            .any(|k| k.eq_ignore_ascii_case(name))
    {
        return Err(format!(
            "`{name}` chooses a program a tool runs or where it loads code from, so a caller may \
             not set it for a task (`env_allow`); the declaration may fix it in `env`"
        ));
    }
    Ok(())
}

/// Classify the task's egress entries. The same grammar as `[network] allow`, so a task's rules read
/// like any other egress rule.
fn validate_task_network(raw: &[String]) -> Result<Vec<Rule>, String> {
    raw.iter()
        .map(|entry| {
            crate::allowlist::classify(entry)
                .map_err(|e| format!("invalid `network` entry `{entry}`: {e}"))
        })
        .collect()
}

/// Whether `c` may appear in an environment variable name: letters, digits and `_`.
fn is_env_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `name` is shaped as an environment variable name: letters, digits and `_`, not led by
/// a digit. The shape alone, which is what a refusal asks before it quotes a name a caller sent:
/// [`validate_env_name`] refuses some names of this shape as well.
pub(crate) fn is_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(is_env_name_char)
}

/// The names [`validate_env_name`] refuses by name in every population, whatever their case.
const REFUSED_ENV_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "IFS",
    "ENV",
    "BASH_ENV",
    // zsh's startup directory: `$ZDOTDIR/.zshenv` runs before every zsh command, `zsh -c`
    // included.
    "ZDOTDIR",
    "SHELL",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "RESOLV_HOST_CONF",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
    // The program git runs for an ssh transport, `GIT_SSH_COMMAND` without the shell.
    "GIT_SSH",
    // The program git runs to reach a `git://` remote, the same transport hook again.
    "GIT_PROXY_COMMAND",
    // The same commands through git's configuration rather than through one variable each:
    // a file named here carries `core.sshCommand`, `core.hooksPath` and the rest. The
    // numbered inline pairs are covered by `validate_env_name`'s prefix list.
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    // The directory half of OpenSSL's trust anchors; the file-valued names are the ones
    // egress sets, matched in `validate_env_name`.
    "SSL_CERT_DIR",
    // git's spelling of that directory, and git's switch that turns its verification off.
    "GIT_SSL_CAPATH",
    "GIT_SSL_NO_VERIFY",
];

/// An environment variable name: the POSIX shape (letters, digits, underscore; not starting with a
/// digit). Rejected outright are the loader- and interpreter-control names, whatever their case: a
/// task's command is sbx's choice, and `LD_PRELOAD`/`BASH_ENV`/`PATH` would hand that choice back to
/// whoever set the variable. This is an allowlist-shaped check on purpose — a trusted config that
/// sets one harms only itself, while a caller reaching in over the control socket is a different
/// actor entirely.
///
/// The list here and [`crate::config::is_reserved_env_key`]'s are not meant to match: they answer
/// different questions about different populations. One way holds all the same, and a test keeps
/// it: a name refused here or to a caller by name is reserved there too, since a value that
/// chooses code chooses it in the user's own session. The prefixes are not
/// held to it: `NIX_LD` refuses `NIX_LDFLAGS` here, a linker setting that is no more reserved there
/// than `LDFLAGS`. They share four facts,
/// each written once: a search path an interpreter imports from
/// ([`super::INTERPRETER_IMPORT_PATHS`]) runs code the value chose before the program's own,
/// `NODE_PATH` for a module absent from `node_modules` and `CLASSPATH` for a `java` given no `-cp`,
/// and so does a runtime's options variable that can name an agent
/// ([`super::RUNTIME_OPTION_HOOKS`]); the CA-bundle names are those egress sets
/// ([`crate::sandbox::egress::CA_FILE_ENV_KEYS`]), and the proxy names those
/// [`super::is_proxy_env_key`] knows. A name the declaration lists in `env_allow` is one whose
/// value the caller supplies, so a declaration trusted by location still cannot hand that choice to
/// the caller.
pub(super) fn validate_env_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("an environment variable name is empty".to_string());
    }
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!("`{name}` starts with a digit"));
    }
    if let Some(bad) = name.chars().find(|c| !is_env_name_char(*c)) {
        return Err(format!(
            "`{name}` contains `{bad}` — a variable name is letters, digits, and `_`"
        ));
    }
    const REFUSED_PREFIXES: &[&str] = &["LD_", "NIX_LD", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"];
    let upper = name.to_ascii_uppercase();
    if REFUSED_PREFIXES.iter().any(|p| upper.starts_with(p))
        || REFUSED_ENV_NAMES.contains(&upper.as_str())
        || super::is_proxy_env_key(name)
        || crate::sandbox::egress::CA_FILE_ENV_KEYS
            .iter()
            .any(|k| k.eq_ignore_ascii_case(name))
        || super::INTERPRETER_IMPORT_PATHS
            .iter()
            .chain(super::RUNTIME_OPTION_HOOKS)
            .any(|k| k.eq_ignore_ascii_case(name))
    {
        return Err(format!(
            "`{name}` steers how a program loads or connects, so it is never settable for a task \
             (the task's command and its trust anchors are sbx's choice)"
        ));
    }
    Ok(())
}

/// Parse a captured-output ceiling: a positive byte count with an optional binary suffix (`B`,
/// `KiB`, `MiB`, or the bare `K`/`M` spellings), e.g. `"64KiB"`, `"1MiB"`, `"4096"`.
///
/// Deliberately **not** [`crate::storage::parse_size`], whose job is sizing a storage volume: that
/// one has no `KiB` and enforces a gigabyte-scale minimum, so a 64 KiB output cap would be rejected
/// as "too small". Same word, different domain — reusing it here would be a bug wearing the costume
/// of code reuse.
pub(super) fn parse_output_cap(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    let malformed = || format!("`{raw}` is not a size (try \"64KiB\", \"1MiB\", \"4096\")");
    let lower = s.to_ascii_lowercase();
    let (digits, mult) = if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024_u64)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('k') {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1)
    } else {
        (lower.as_str(), 1)
    };
    let n: u64 = digits.trim().parse().map_err(|_| malformed())?;
    let bytes = n
        .checked_mul(mult)
        .ok_or_else(|| format!("`{raw}` is too large"))?;
    if bytes == 0 {
        return Err(format!("`{raw}` is zero — it would capture nothing"));
    }
    Ok(bytes)
}

/// The faults of a task's two output dispositions and two ceilings, each read by the function
/// [`validate_task`] reads it by, with the field it is in. One costs the loader the whole task, so
/// the write gate of [`super::manage`] holds a task to this.
pub(super) fn value_faults(raw: &RawTask) -> Vec<(&'static str, String)> {
    let mut faults = Vec::new();
    for (field, value) in [("stdout", &raw.stdout), ("stderr", &raw.stderr)] {
        let read = parse_disposition(field, value.as_ref());
        faults.extend(read.err().map(|why| (field, why)));
    }
    faults.extend(ceiling_faults(
        raw.timeout.as_deref(),
        raw.max_output.as_deref(),
    ));
    faults
}

/// The faults of a `[task.defaults]` table's ceilings, each read by the function
/// [`TaskDefaults::merged_with`] reads it by, with the field it is in. The loader ignores one that
/// fails and keeps the ceiling inherited from below.
pub(super) fn defaults_faults(raw: &RawTaskDefaults) -> Vec<(&'static str, String)> {
    ceiling_faults(raw.timeout.as_deref(), raw.max_output.as_deref())
}

/// The faults of a `timeout` and a `max_output` read as a task or its `[task.defaults]` reads them,
/// for [`value_faults`] and [`defaults_faults`].
fn ceiling_faults(timeout: Option<&str>, max_output: Option<&str>) -> Vec<(&'static str, String)> {
    let timeout = timeout.and_then(|timeout| parse_task_timeout(timeout).err());
    let max_output = max_output.and_then(|cap| parse_output_cap(cap).err());
    let faults = [("timeout", timeout), ("max_output", max_output)];
    faults
        .into_iter()
        .filter_map(|(field, why)| Some((field, why?)))
        .collect()
}

/// Parse an output disposition, defaulting to `show`. An unknown spelling is an error rather than a
/// silent default: `stdout = "mask"` (a spelling that no longer exists, since substitution is now
/// unconditional) must say so instead of quietly showing everything, and so must a `false`.
fn parse_disposition(
    field: &str,
    raw: Option<&AnyShape<String>>,
) -> Result<OutputDisposition, String> {
    match AnyShape::typed(raw, field, "\"show\" or \"hide\"")?.map(String::as_str) {
        None | Some("show") => Ok(OutputDisposition::Show),
        Some("hide") => Ok(OutputDisposition::Hide),
        Some(other) => Err(format!(
            "unknown `{field}` `{other}` — use \"show\" or \"hide\" (secret substitution is \
             unconditional, so there is no \"mask\")"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{RawTaskParamTable, RawTaskSecretTable};

    /// A minimal valid task: a fixed program, one bounded parameter, one credential.
    fn raw_task() -> RawTask {
        RawTask {
            description: Some("Read-only SQL".into()),
            cmd: vec!["psql".into(), "-c".into(), "{sql}".into()],
            params: [(
                "sql".to_string(),
                RawTaskParam::Pattern("^SELECT [a-z, ]+$".into()),
            )]
            .into_iter()
            .collect(),
            secret: [(
                "PGPASSWORD".to_string(),
                RawTaskSecret::Ref("env://DEMO_DB_PASSWORD".into()),
            )]
            .into_iter()
            .collect(),
            ..RawTask::default()
        }
    }

    fn validate(raw: RawTask) -> Result<TaskSpec, String> {
        validate_task(
            "db-query",
            raw,
            &TaskOrigin::Project,
            &TaskDefaults::default(),
            &SecretDefaults::default(),
            &PluginRegistry::default(),
        )
    }

    #[test]
    fn a_minimal_task_validates_with_the_section_defaults() {
        let task = validate(raw_task()).unwrap();
        assert_eq!(task.name, "db-query");
        assert_eq!(task.cmd, vec!["psql", "-c", "{sql}"]);
        assert_eq!(task.params.len(), 1);
        assert_eq!(task.secrets[0].var, "PGPASSWORD");
        assert_eq!(task.secrets[0].encode, Encoding::Raw);
        assert_eq!(task.stdout, OutputDisposition::Show);
        assert_eq!(task.timeout, TaskDefaults::default().timeout);
        assert_eq!(task.max_output, TaskDefaults::default().max_output);
        assert!(task.network.is_empty(), "no egress unless declared");
    }

    // The one property the whole feature rests on: the program is sbx's. A placeholder in argv0
    // would let a caller pick the binary, which is exactly what a declared task exists to prevent.
    #[test]
    fn a_placeholder_in_the_program_is_refused() {
        let mut raw = raw_task();
        raw.cmd[0] = "{sql}".into();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("cmd[0]"), "the error names argv0: {e}");
    }

    /// A blank program is refused when the declaration is read, naming argv0, rather than left to
    /// fail at the `execve` of an invocation. Every spelling the refusal misses is reported
    /// together.
    #[test]
    fn a_blank_program_is_refused() {
        assert!(
            validate(raw_task()).is_ok(),
            "calibration: `psql` is a program"
        );
        let missed: Vec<&str> = ["", " ", "\t"]
            .into_iter()
            .filter(|blank| {
                let mut raw = raw_task();
                raw.cmd[0] = (*blank).to_string();
                !validate(raw).is_err_and(|e| e.contains("cmd[0]"))
            })
            .collect();
        assert!(missed.is_empty(), "a blank program passes: {missed:?}");
    }

    /// A `cmd` element carrying a NUL is refused when the declaration is read, naming the element,
    /// whether it is the program or an argument, and whether it was built here or written in TOML
    /// as `\u0000`. Every element the refusal misses is reported together.
    #[test]
    fn a_cmd_element_with_a_nul_is_refused() {
        let refused = |raw: RawTask, i: usize| {
            validate(raw).is_err_and(|e| e.contains(&format!("cmd[{i}]")) && e.contains("NUL"))
        };
        let mut missed: Vec<String> = [0, 1]
            .into_iter()
            .filter(|&i| {
                let mut raw = raw_task();
                raw.cmd[i].insert(1, '\0');
                !refused(raw, i)
            })
            .map(|i| format!("cmd[{i}]"))
            .collect();
        for (i, text) in [
            (0, "[task.t]\ncmd = [\"ma\\u0000ke\"]\n"),
            (1, "[task.t]\ncmd = [\"make\", \"-\\u0000j\"]\n"),
        ] {
            if !refused(parsed_task(text), i) {
                missed.push(format!("cmd[{i}] written in TOML"));
            }
        }
        assert!(missed.is_empty(), "a NUL passes in {missed:?}");
    }

    /// The warning that an interpreter concedes the exec guard knows an interpreter by its versioned
    /// names too. Every name it misses, and every program it takes for one, is reported together.
    #[test]
    fn a_versioned_interpreter_is_known_as_the_interpreter() {
        assert!(
            names_an_interpreter("python3"),
            "calibration: a listed name is an interpreter"
        );
        let mut wrong: Vec<&str> = ["python3.14", "perl5.40.1", "ruby3.3", "node18", "bash5.2"]
            .into_iter()
            .filter(|name| !names_an_interpreter(name))
            .collect();
        wrong.extend(
            ["make", "gcc12", "git", "3"]
                .into_iter()
                .filter(|name| names_an_interpreter(name)),
        );
        assert!(wrong.is_empty(), "misread: {wrong:?}");
    }

    /// A `spawn` pattern that admits an interpreter is known as one, by what it matches or by the
    /// name before its wildcard, and a pattern that admits none is not. Every pattern misread is
    /// reported together.
    #[test]
    fn a_pattern_that_admits_an_interpreter_is_known_as_one() {
        let mut wrong: Vec<&str> = ["python3.*", "python*", "py*", "node1?", "*thon"]
            .into_iter()
            .filter(|pattern| !names_an_interpreter(pattern))
            .collect();
        wrong.extend(
            ["*.sh", "gcc1*", "mak?"]
                .into_iter()
                .filter(|pattern| names_an_interpreter(pattern)),
        );
        assert!(wrong.is_empty(), "misread: {wrong:?}");
    }

    /// The task `t` of a layer written as TOML, read the way a config file is.
    fn parsed_task(text: &str) -> RawTask {
        let mut dropped = Vec::new();
        let cfg = crate::config::schema::parse_layer(text.as_bytes(), &mut dropped)
            .expect("the layer loads");
        assert!(dropped.is_empty(), "{dropped:?}");
        cfg.task
            .expect("the task section")
            .tasks
            .remove("t")
            .expect("the task")
    }

    /// A fixed `env` value carrying a NUL is refused when the declaration is read, naming the
    /// variable, rather than when an invocation could not set it. TOML writes the byte as
    /// `\u0000`, which is how one reaches a declaration.
    #[test]
    fn a_fixed_env_value_with_a_nul_is_refused() {
        let with = |value: &str| {
            let mut raw = raw_task();
            raw.env = [("GREETING".to_string(), value.to_string())]
                .into_iter()
                .collect();
            validate(raw)
        };
        assert!(with("hello").is_ok(), "calibration: a plain value is fixed");
        let names_it = |outcome: Result<TaskSpec, String>| {
            outcome.is_err_and(|e| e.contains("GREETING") && e.contains("NUL"))
        };
        let mut missed = Vec::new();
        if !names_it(with("hel\0lo")) {
            missed.push("built");
        }
        let written =
            parsed_task("[task.t]\ncmd = [\"make\"]\nenv = { GREETING = \"hel\\u0000lo\" }\n");
        if !names_it(validate(written)) {
            missed.push("written in TOML");
        }
        assert!(
            missed.is_empty(),
            "a NUL passes in a fixed value: {missed:?}"
        );
    }

    #[test]
    fn an_empty_cmd_is_refused() {
        let mut raw = raw_task();
        raw.cmd.clear();
        assert!(validate(raw).unwrap_err().contains("`cmd`"));
    }

    // An unbounded parameter re-opens the exit-status oracle over the credential, so it is refused
    // at validation rather than trusted to be used carefully.
    #[test]
    fn an_unbounded_parameter_is_refused() {
        let mut raw = raw_task();
        raw.params = [("sql".to_string(), RawTaskParam::Table(Default::default()))]
            .into_iter()
            .collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("unbounded"), "{e}");
    }

    #[test]
    fn a_parameter_setting_both_bounds_is_refused() {
        let mut raw = raw_task();
        raw.params = [(
            "sql".to_string(),
            RawTaskParam::Table(RawTaskParamTable {
                pattern: Some("^a$".into()),
                choices: vec!["a".into()],
                default: None,
                rest: BTreeMap::new(),
            }),
        )]
        .into_iter()
        .collect();
        assert!(validate(raw).unwrap_err().contains("both"));
    }

    // A placeholder with no declaration, and a declaration no placeholder uses, are both errors:
    // the first would substitute from nothing, the second is a bound that silently does nothing.
    #[test]
    fn placeholders_and_declarations_must_agree() {
        let mut undeclared = raw_task();
        undeclared.cmd.push("{limit}".into());
        assert!(validate(undeclared).unwrap_err().contains("{limit}"));

        let mut unused = raw_task();
        unused.params.insert(
            "limit".to_string(),
            RawTaskParam::Pattern("^[0-9]+$".into()),
        );
        let e = validate(unused).unwrap_err();
        assert!(e.contains("never used"), "{e}");
    }

    /// Braces that hold what no parameter can be called are a program's own text, and the refusal
    /// says what to do with it: naming a parameter to declare leads nowhere.
    #[test]
    fn braces_that_name_no_parameter_are_said_to_have_no_escape() {
        for literal in ["{print $1}", "{\"a\": 1}", "{{.Name}}"] {
            let mut raw = raw_task();
            raw.cmd.push(literal.to_string());
            let e = validate(raw).unwrap_err();
            assert!(e.contains("have no escape"), "{literal}: {e}");
        }
    }

    /// A pattern that is one only inside the group the anchoring adds is refused: it closes that
    /// group and opens another, and each half is then anchored at one end alone.
    #[test]
    fn a_pattern_that_compiles_only_once_anchored_is_refused() {
        let mut raw = raw_task();
        raw.params = BTreeMap::from([(
            "sql".to_string(),
            RawTaskParam::Pattern("a)|(?:b".to_string()),
        )]);
        let e = validate(raw).unwrap_err();
        assert!(e.contains("invalid `match` regex"), "{e}");
    }

    /// A name sbx sets in the task's cage is refused in `env`, in `env_allow` and as a `secret`,
    /// since the value would be dropped: those every task has, and those `output` and `packages`
    /// bring, which a task without them may give as any other.
    #[test]
    fn a_name_sbx_sets_in_the_cage_is_refused_rather_than_dropped() {
        let refused = |var: &str, output: bool, pool: bool| {
            let mut fixed = raw_task();
            fixed.output = output;
            if pool {
                fixed.packages = vec!["mise:jq".to_string()];
            }
            let (mut allowed, mut secret) = (fixed.clone(), fixed.clone());
            fixed.env.insert(var.to_string(), "value".to_string());
            allowed.env_allow = vec![var.to_string()];
            let reff = RawTaskSecret::Ref("env://A_TOKEN".to_string());
            secret.secret = BTreeMap::from([(var.to_string(), reff)]);
            [fixed, allowed, secret].map(|raw| {
                validate(raw).is_err_and(|e| e.contains("a name sbx sets in this task's cage"))
            })
        };
        for var in ["XDG_CACHE_HOME", "SBX_TASK", "MISE_IGNORED_CONFIG_PATHS"] {
            assert_eq!(refused(var, false, false), [true; 3], "{var}");
        }
        assert_eq!(refused("SBX_TASK_OUT", true, false), [true; 3]);
        assert_eq!(refused("SBX_TASK_OUT", false, false), [false; 3]);
        assert_eq!(refused("MISE_YES", false, true), [true; 3]);
        assert_eq!(refused("MISE_YES", false, false), [false; 3]);
    }

    // A default is a value the task ships, so it must satisfy the same bound a caller's value would
    // — otherwise the task would refuse from a caller what it uses itself.
    #[test]
    fn a_default_must_satisfy_its_own_bound() {
        let mut raw = raw_task();
        raw.params = [(
            "sql".to_string(),
            RawTaskParam::Table(RawTaskParamTable {
                pattern: Some("^SELECT [a-z]+$".into()),
                choices: vec![],
                default: Some("DROP TABLE t".into()),
                rest: BTreeMap::new(),
            }),
        )]
        .into_iter()
        .collect();
        assert_eq!(
            validate(raw).unwrap_err(),
            "the `default` of parameter `sql` does not match its declared pattern",
            "the value at fault is the declaration's, which no caller sent"
        );
    }

    /// A NUL is refused whatever the bound admits, and named as the parameter's.
    ///
    /// A pattern written with `.` admits one, so the bound is not what stops it. Without this the
    /// value reached `Command::spawn`, which builds a `CString` per argument and fails on the NUL:
    /// a refusal, but one that named no field and arrived after the caller had been admitted. The
    /// environment half of the same request already answered here, which is what made the pair
    /// uneven.
    #[test]
    fn a_nul_in_a_parameter_value_is_refused_where_the_env_side_refuses_one() {
        let permissive =
            compile_bound("sql", Some("^.*$"), &[]).expect("a pattern that admits all");
        assert!(
            check_value("sql", "SELECT 1", &permissive).is_ok(),
            "the negative control: an ordinary value still passes"
        );
        let err = check_value("sql", "SELECT\0 1", &permissive)
            .expect_err("a NUL is not an argument, whatever the pattern says");
        assert!(err.contains("sql") && err.contains("NUL"), "{err}");

        // A declared `default` goes through the same gate, so a task cannot ship one either.
        let choice = compile_bound("mode", None, &["a\0b".to_string()]).expect("choices compile");
        assert!(check_value("mode", "a\0b", &choice).is_err());
    }

    // An unanchored pattern must not accept a value that merely *contains* a match: the check
    // anchors it, rather than trusting every author to have written `^…$`.
    #[test]
    fn a_pattern_bound_must_match_the_whole_value() {
        let bound = ParamBound::Pattern("SELECT".into());
        assert!(check_value("sql", "SELECT", &bound).is_ok());
        assert!(
            check_value("sql", "SELECT; DROP TABLE t", &bound).is_err(),
            "a containing value must not pass an unanchored pattern"
        );
    }

    /// A bound must not refuse a value its own pattern accepts.
    ///
    /// `Regex::find` returns the leftmost-**first** match, not the longest one at that offset, so
    /// requiring the found span to cover the value asked a question the engine was not answering:
    /// against `prod-eu`, `prod|prod-eu|staging` reported `prod` (0..4) and the value was refused by
    /// a pattern that plainly admits it whole. The same declaration carrying
    /// `default = "prod-eu"` failed validation, and a task whose validation fails is dropped at
    /// load — so a correct declaration disappeared from the task list altogether.
    #[test]
    fn an_alternation_accepts_the_branch_a_shorter_earlier_one_is_a_prefix_of() {
        let bound =
            compile_bound("target", Some("prod|prod-eu|staging"), &[]).expect("the pattern builds");
        for good in ["prod", "prod-eu", "staging"] {
            assert!(
                check_value("target", good, &bound).is_ok(),
                "`{good}` is exactly one of the declared branches"
            );
        }
        // Anchoring must not have loosened while it was corrected: a value that merely *contains*
        // a match is still refused, from either end.
        for bad in ["prod-eu-2", "xprod", "prod staging", ""] {
            assert!(
                check_value("target", bad, &bound).is_err(),
                "`{bad}` is not the whole of any branch"
            );
        }

        // The load-time half: a `default` on the longer branch no longer costs the task its place.
        let mut raw = raw_task();
        raw.cmd = vec!["psql".into(), "{target}".into()];
        raw.params = [(
            "target".to_string(),
            RawTaskParam::Table(RawTaskParamTable {
                pattern: Some("prod|prod-eu|staging".into()),
                choices: vec![],
                default: Some("prod-eu".into()),
                rest: BTreeMap::new(),
            }),
        )]
        .into_iter()
        .collect();
        let task = validate(raw).expect("a declaration whose default matches its own pattern");
        assert_eq!(task.params[0].default.as_deref(), Some("prod-eu"));
        assert_eq!(
            task.params[0].bound,
            ParamBound::Pattern("prod|prod-eu|staging".to_string()),
            "the bound keeps the author's own source, which the task's contract renders"
        );
    }

    /// The validated parameters come out in the section's **key** order, because `RawTask::params`
    /// is a `BTreeMap` and the authored order does not survive parsing. `validate_params` and the
    /// field it fills, [`TaskSpec::params`], both used to promise declaration order, which nothing
    /// on this path could deliver. Nothing depends on the order — a parameter is addressed by
    /// name — but a caller reading a task's contract sees it, so the promise and the behaviour are
    /// pinned together here: giving the section an order-preserving map later is then a deliberate
    /// change with a failing test attached, not a silent one that leaves the prose wrong again.
    #[test]
    fn the_validated_parameters_come_out_in_key_order_not_in_declaration_order() {
        let mut raw = raw_task();
        raw.cmd = vec![
            "psql".into(),
            "{since}".into(),
            "{until}".into(),
            "{format}".into(),
        ];
        raw.params = [
            ("since".to_string(), RawTaskParam::Pattern("[0-9-]+".into())),
            ("until".to_string(), RawTaskParam::Pattern("[0-9-]+".into())),
            (
                "format".to_string(),
                RawTaskParam::Pattern("csv|json".into()),
            ),
        ]
        .into_iter()
        .collect();
        let task = validate(raw).expect("the declaration is valid");
        assert_eq!(
            task.params
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["format", "since", "until"]
        );
    }

    // The loader-control and interpreter-hook variables would hand the choice of program back to
    // whoever sets them, so they are never settable for a task — fixed or caller-supplied.
    #[test]
    fn loader_and_interpreter_control_variables_are_refused() {
        for var in [
            "LD_PRELOAD",
            "ld_preload",
            "PATH",
            "BASH_ENV",
            "NODE_OPTIONS",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "GIT_SSL_CAPATH",
            "git_ssl_no_verify",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_KEY_0",
            "SSL_CERT_FILE",
            "HTTPS_PROXY",
            // An exported bash function, which bash imports only under a name carrying `%%`: the
            // shape of a variable name refuses it.
            "BASH_FUNC_x%%",
        ] {
            let mut raw = raw_task();
            raw.env_allow = vec![var.to_string()];
            assert!(
                validate(raw).is_err(),
                "`{var}` must never be settable for a task"
            );
        }
    }

    /// A name a task refuses by name, at either stage, is one the review of a project's `[env]`
    /// marks and a broker may not set: a value that chooses code beside a task's credentials
    /// chooses it in the user's own session as well, so a name added to one list and not the other
    /// is a hole in the other.
    #[test]
    fn every_name_a_task_refuses_is_a_reserved_name() {
        let free: Vec<&str> = REFUSED_ENV_NAMES
            .iter()
            .chain(CALLER_REFUSED_ENV_NAMES)
            .copied()
            .filter(|name| !crate::config::is_reserved_env_key(name))
            .collect();
        assert!(
            free.is_empty(),
            "refused for a task but not reserved: {free:?}"
        );
    }

    /// A name whose value is a program a tool runs, or where it loads code from, is refused when
    /// the caller would supply it and admitted when the declaration fixes it or names a credential
    /// by it. Every name either side gets wrong is reported together.
    #[test]
    fn a_name_whose_value_chooses_code_is_refused_to_the_caller_only() {
        let wrong: Vec<String> = [
            "GIT_EDITOR",
            "git_editor",
            "GIT_SEQUENCE_EDITOR",
            "GIT_DIFFTOOL_EXTCMD",
            "GIT_TEST_FSMONITOR",
            "GIT_TEST_MAINT_SCHEDULER",
            "GIT_DIR",
            "git_common_dir",
            "GIT_ALLOW_PROTOCOL",
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",
            "GIT_ASKPASS",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "LESSOPEN",
            "LESSCLOSE",
            "PROMPT_COMMAND",
            "PS1",
            "NIX_CONFIG",
            "NIX_CONF_DIR",
            "NIX_USER_CONF_FILES",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "CURL_HOME",
            "MISE_TRUSTED_CONFIG_PATHS",
            "MISE_GITHUB_TOKEN",
            "mise_env",
            "LIBGL_DRIVERS_PATH",
            "GBM_BACKENDS_PATH",
            "__EGL_VENDOR_LIBRARY_DIRS",
            "__EGL_EXTERNAL_PLATFORM_CONFIG_DIRS",
            "VK_DRIVER_FILES",
            "VK_ADD_DRIVER_FILES",
            "VK_ICD_FILENAMES",
            "VK_LAYER_PATH",
            "VK_ADD_LAYER_PATH",
            "GIO_EXTRA_MODULES",
            "GST_PLUGIN_SYSTEM_PATH_1_0",
            "GST_PLUGIN_PATH",
            "ALSA_PLUGIN_DIR",
            "GTK_MODULES",
            "GTK_PATH",
            "QT_PLUGIN_PATH",
            "qt_plugin_path",
            "OPENSSL_CONF",
        ]
        .into_iter()
        .filter_map(|var| {
            let mut allowed = raw_task();
            allowed.env_allow = vec![var.to_string()];
            let mut fixed = raw_task();
            fixed.env.insert(var.to_string(), "value".to_string());
            let mut secret = raw_task();
            secret.secret.insert(
                var.to_string(),
                RawTaskSecret::Ref("env://DEMO_TOKEN".into()),
            );
            let refused = validate(allowed).is_err_and(|e| e.contains("a caller may not set it"));
            let fixed = validate(fixed);
            let secret = validate(secret);
            (!refused || fixed.is_err() || secret.is_err()).then(|| {
                format!("{var}: caller refused {refused}, fixed {fixed:?}, secret {secret:?}")
            })
        })
        .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The families the gate refuses in every population are refused whole: the program git runs
    /// for ssh beside the command, sudo's askpass beside ssh's, zsh's startup directory beside
    /// `BASH_ENV`, every CA-bundle name egress sets and every proxy name, in any case. The names
    /// are written here a second time, so that one taken off the list the gate reads is missed.
    /// Every name a population admits is reported together.
    #[test]
    fn a_refused_family_is_refused_whole_in_every_population() {
        let admitted: Vec<String> = [
            "PATH",
            "HOME",
            "IFS",
            "ENV",
            "BASH_ENV",
            "ZDOTDIR",
            "SHELL",
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "LOCPATH",
            "NLSPATH",
            "HOSTALIASES",
            "RESOLV_HOST_CONF",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "PERL5OPT",
            "RUBYOPT",
            "GIT_SSH_COMMAND",
            "GIT_SSH",
            "GIT_PROXY_COMMAND",
            "GIT_CONFIG",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "SSH_ASKPASS",
            "SUDO_ASKPASS",
            "GIT_SSL_CAPATH",
            "GIT_SSL_NO_VERIFY",
            "LD_PRELOAD",
            "NIX_LD",
            "NIX_LD_LIBRARY_PATH",
            "SSL_CERT_DIR",
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "NIX_SSL_CERT_FILE",
            "GIT_SSL_CAINFO",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "PIP_CERT",
            "npm_config_cafile",
            "NPM_CONFIG_CAFILE",
            "WS_PROXY",
            "wss_proxy",
        ]
        .into_iter()
        .flat_map(|var| {
            let mut allowed = raw_task();
            allowed.env_allow = vec![var.to_string()];
            let mut fixed = raw_task();
            fixed.env.insert(var.to_string(), "value".to_string());
            let mut secret = raw_task();
            secret.secret.insert(
                var.to_string(),
                RawTaskSecret::Ref("env://DEMO_TOKEN".into()),
            );
            [("env_allow", allowed), ("env", fixed), ("secret", secret)]
                .into_iter()
                .filter(|(_, raw)| {
                    !validate(raw.clone()).is_err_and(|e| e.contains("steers how a program loads"))
                })
                .map(move |(what, _)| format!("{var} in {what}"))
        })
        .collect();
        assert!(admitted.is_empty(), "admitted: {admitted:?}");
    }

    /// A search path an interpreter imports from is refused for a task as `PYTHONPATH` is, whatever
    /// its case: the caller supplies the value of a name in `env_allow`, and the module that value
    /// answers runs before the program's own code. Every name the refusal misses is reported
    /// together.
    #[test]
    fn an_interpreter_import_path_is_refused_for_a_task() {
        let refused = |var: &str| {
            let mut raw = raw_task();
            raw.env_allow = vec![var.to_string()];
            validate(raw).is_err_and(|e| e.contains("steers how a program loads"))
        };
        assert!(
            refused("PYTHONPATH"),
            "calibration: `PYTHONPATH` is refused"
        );
        let mut raw = raw_task();
        raw.env_allow = vec!["MAKEFLAGS".to_string()];
        assert!(
            validate(raw).is_ok(),
            "calibration: an application's own variable is settable"
        );
        let missed: Vec<&str> = [
            "PYTHONHOME",
            "NODE_PATH",
            "node_path",
            "PERL5LIB",
            "PERLLIB",
            "GITPERLLIB",
            "RUBYLIB",
            "CLASSPATH",
            "LUA_PATH",
            "LUA_CPATH",
            "GEM_PATH",
            "R_LIBS",
            "JULIA_LOAD_PATH",
            "PSModulePath",
            "PSMODULEPATH",
        ]
        .into_iter()
        .filter(|var| !refused(var))
        .collect();
        assert!(missed.is_empty(), "settable for a task: {missed:?}");
    }

    /// A runtime's options variable that can name an agent or a startup hook is refused for a task,
    /// whatever its case: a `-javaagent:` in any of the JVM's three spellings loads the agent before
    /// `main`. Every name the refusal misses is reported together.
    #[test]
    fn a_runtime_option_hook_is_refused_for_a_task() {
        let refused = |var: &str| {
            let mut raw = raw_task();
            raw.env_allow = vec![var.to_string()];
            validate(raw).is_err_and(|e| e.contains("steers how a program loads"))
        };
        assert!(
            refused("NODE_OPTIONS"),
            "calibration: `NODE_OPTIONS` is refused"
        );
        let missed: Vec<&str> = [
            "JAVA_TOOL_OPTIONS",
            "java_tool_options",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "DOTNET_STARTUP_HOOKS",
        ]
        .into_iter()
        .filter(|var| !refused(var))
        .collect();
        assert!(missed.is_empty(), "settable for a task: {missed:?}");
    }

    /// A node's `spawn` written with the wrong type is dropped by the layer's recovery, and what is
    /// left is a node that declares nothing — which refuses the task. The drop narrows: nothing
    /// that node would have granted runs.
    #[test]
    fn a_mistyped_node_spawn_refuses_the_task_rather_than_widening_it() {
        let text = "[task.t]\ncmd = [\"make\"]\nspawn = [\"git\"]\n[task.t.exec.git]\nspawn = 5\n";
        let mut dropped = Vec::new();
        let cfg = crate::config::schema::parse_layer(text.as_bytes(), &mut dropped)
            .expect("the layer loads");
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        let raw = cfg
            .task
            .expect("the task section")
            .tasks
            .remove("t")
            .expect("the task");
        let err = validate(raw).expect_err("a node with nothing declared refuses the task");
        assert!(err.contains("declares nothing"), "{err}");
    }

    #[test]
    fn an_exec_policy_on_a_task_is_refused_rather_than_ignored() {
        // Unknown keys are ignored by design, so a security-shaped key sbx does not honour has to be
        // rejected explicitly — otherwise `deny = [...]` reads as a fence and silently is none.
        for (label, apply) in [
            (
                "allow",
                (|r: &mut RawTask| r.allow = Some(crate::config::schema::RawIgnored))
                    as fn(&mut RawTask),
            ),
            ("deny", |r: &mut RawTask| {
                r.deny = Some(crate::config::schema::RawIgnored)
            }),
        ] {
            let mut raw = raw_task();
            apply(&mut raw);
            let err = validate(raw).expect_err("an exec policy must not parse into silence");
            assert!(
                err.contains(label) && err.contains("not a task control"),
                "`{label}` must be refused by name, said plainly: {err}"
            );
        }
    }

    // Absent and empty are different declarations, and the difference is the whole ergonomics of the
    // field: leaving `spawn` out is "do not supervise this at all", while `spawn = []` is "supervise
    // it, and only the command itself may run". Flattening one into the other would either brick
    // every existing task or make the strict form unwritable.
    #[test]
    fn an_absent_spawn_is_not_the_same_declaration_as_an_empty_one() {
        let absent = validate(raw_task()).expect("a task with no spawn");
        assert_eq!(absent.spawn, None, "absent means no supervision at all");

        let mut raw = raw_task();
        raw.spawn = Some(crate::config::schema::RawTaskSpawn::Flat(vec![]));
        let empty = validate(raw).expect("a task declaring an empty spawn");
        assert_eq!(
            empty.spawn,
            Some(vec![]),
            "an empty list is a declaration, not the absence of one"
        );
    }

    // The terse single-program form, since one is the common case.
    #[test]
    fn a_bare_string_spawn_is_one_program() {
        let mut raw = raw_task();
        raw.spawn = Some(crate::config::schema::RawTaskSpawn::One("git".into()));
        assert_eq!(
            validate(raw).expect("a task").spawn,
            Some(vec!["git".to_string()])
        );
    }

    /// A `spawn` list of plain program names.
    fn spawn_names(names: &[&str]) -> crate::config::schema::RawTaskSpawn {
        crate::config::schema::RawTaskSpawn::Flat(
            names
                .iter()
                .map(|n| crate::config::schema::RawSpawnEntry::Name(n.to_string()))
                .collect(),
        )
    }

    // The table form reads as "this program may run these" — a per-parent restriction. What is
    // enforced is the flat set, because the exec filter is inherited across fork and exec. Accepting
    // the table and flattening it would be a declaration that means less than it says, which is the
    // failure this field exists to avoid.
    #[test]
    fn a_nested_spawn_is_refused_rather_than_flattened() {
        let mut raw = raw_task();
        raw.spawn = Some(crate::config::schema::RawTaskSpawn::Nested(
            [("git".to_string(), spawn_names(&["git-remote-https"]))]
                .into_iter()
                .collect(),
        ));
        let e = validate(raw).unwrap_err();
        assert!(
            e.contains("flat list") && e.contains("any depth"),
            "the refusal must say what is enforced instead: {e}"
        );
    }

    // The same declaration, spelled as a table *inside* the list. It has to reach the same refusal:
    // an untagged variant that matches nothing is a deserialization error, and that is reported
    // against the whole file — one mis-shaped key would take every other task down with it.
    #[test]
    fn a_table_inside_the_spawn_list_is_refused_by_name() {
        let mut raw = raw_task();
        raw.spawn = Some(crate::config::schema::RawTaskSpawn::Flat(vec![
            crate::config::schema::RawSpawnEntry::Name("git".into()),
            crate::config::schema::RawSpawnEntry::Nested(
                [("ssh".to_string(), spawn_names(&["gpg"]))]
                    .into_iter()
                    .collect(),
            ),
        ]));
        let e = validate(raw).unwrap_err();
        assert!(
            e.contains("flat list") && e.contains("any depth"),
            "both spellings of a graph get one reason: {e}"
        );
    }

    /// One `[task.<name>.exec.<program>]` section.
    fn node(spawn: &[&str]) -> crate::config::schema::RawTaskExecNode {
        crate::config::schema::RawTaskExecNode {
            spawn: Some(spawn_names(spawn)),
            rest: BTreeMap::new(),
        }
    }

    // The whole point of the graph: what a program may run in turn, addressed by that program.
    #[test]
    fn a_node_says_what_one_program_may_run_in_turn() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["git"]));
        raw.exec = [
            ("git".to_string(), node(&["ssh"])),
            ("ssh".to_string(), node(&["gpg"])),
        ]
        .into_iter()
        .collect();
        let task = validate(raw).expect("a task declaring a chain");
        assert_eq!(task.spawn, Some(vec!["git".to_string()]));
        assert_eq!(task.exec["git"], vec!["ssh".to_string()]);
        assert_eq!(task.exec["ssh"], vec!["gpg".to_string()]);
    }

    // A node with nothing to enforce it is a control that is read nowhere — the failure this field
    // exists to avoid, and the one a security-shaped key must never have.
    #[test]
    fn a_node_without_a_task_spawn_is_refused() {
        let mut raw = raw_task();
        raw.exec = [("git".to_string(), node(&["ssh"]))].into_iter().collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("declares `spawn`"), "{e}");
    }

    // A node nothing can reach says what a program may run when no program may run it. Same failure,
    // caught by walking from the task's own list rather than trusting the declaration.
    #[test]
    fn a_node_nothing_reaches_is_refused() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["git"]));
        raw.exec = [
            ("git".to_string(), node(&["ssh"])),
            ("make".to_string(), node(&["cc"])),
        ]
        .into_iter()
        .collect();
        let e = validate(raw).unwrap_err();
        assert!(
            e.contains("[exec.make]") && e.contains("nothing may run"),
            "{e}"
        );
    }

    // A cycle is legitimate — recursive `make`, a shell that runs a script that runs the shell — so
    // the reachability walk must terminate on one rather than refuse it or spin.
    #[test]
    fn a_cycle_between_nodes_is_reachable_and_terminates() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["make"]));
        raw.exec = [
            ("make".to_string(), node(&["cc", "make"])),
            ("cc".to_string(), node(&["make"])),
        ]
        .into_iter()
        .collect();
        let task = validate(raw).expect("a cycle is a legitimate graph");
        assert_eq!(task.exec.len(), 2);
    }

    // A caller is one executable, so two patterns matching it would both claim it with no honest way
    // to choose. A pattern may still say what *may run*, where the answer is only yes or no.
    #[test]
    fn a_node_key_may_not_be_a_pattern() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["/usr/bin/git*"]));
        raw.exec = [("/usr/bin/git*".to_string(), node(&["ssh"]))]
            .into_iter()
            .collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("is a pattern"), "{e}");
    }

    /// A `spawn` entry that is a pattern has to be a path, in the task's own list and in a node's:
    /// a bare one is looked up as a name, which no program answers to.
    #[test]
    fn a_spawn_pattern_has_to_be_a_path() {
        for (own, nodes) in [
            ("git*", "ssh"),
            ("g?t", "ssh"),
            ("git", "ssh*"),
            ("git", "*sh"),
        ] {
            let mut raw = raw_task();
            raw.spawn = Some(spawn_names(&["git", own]));
            raw.exec = [("git".to_string(), node(&[nodes]))].into_iter().collect();
            let e = validate(raw).unwrap_err();
            assert!(
                e.contains("a pattern that is not a path"),
                "{own}, {nodes}: {e}"
            );
        }
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["git", "/nix/store/*/bin/git*"]));
        raw.exec = [("git".to_string(), node(&["/usr/bin/s?h"]))]
            .into_iter()
            .collect();
        validate(raw).expect("a pattern written as a path is one the list may hold");
    }

    /// A `spawn` list names programs, and a bare `.` or `..` is a directory wherever it is looked
    /// up. It is refused in the task's own list and in a node's; every place that takes one is
    /// reported together.
    #[test]
    fn a_directory_is_no_program_a_spawn_list_may_name() {
        let mut taken = Vec::new();
        for (own, nodes) in [(".", "ssh"), ("..", "ssh"), ("git", "."), ("git", " .. ")] {
            let mut raw = raw_task();
            raw.spawn = Some(spawn_names(&["git", own]));
            raw.exec = [("git".to_string(), node(&[nodes]))].into_iter().collect();
            if !validate(raw).is_err_and(|e| e.contains("a directory and not a program")) {
                taken.push((own, nodes));
            }
        }
        assert!(taken.is_empty(), "taken: {taken:?}");
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&[".git", "..x"]));
        validate(raw).expect("a name that opens on a dot is still a name");
    }

    // What the command may run is `spawn`. A node for the command itself would be the other half of
    // one declaration, and a reader would have to know both to know either.
    #[test]
    fn a_node_for_the_command_itself_is_refused() {
        let mut raw = raw_task();
        raw.cmd = vec!["git".to_string(), "push".to_string()];
        raw.params.clear();
        raw.spawn = Some(spawn_names(&["ssh"]));
        raw.exec = [("git".to_string(), node(&["gpg"]))].into_iter().collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("is the command itself"), "{e}");
    }

    // A deeper section arrives as an unknown key holding a table. Unknown keys are ignored by
    // design, so it has to be refused explicitly or a whole addressing scheme would parse into
    // silence — and a node addresses a program, wherever that program was reached from.
    #[test]
    fn a_deeper_section_is_refused_rather_than_ignored() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["git"]));
        let mut deeper = node(&["ssh"]);
        deeper
            .rest
            .insert("ssh".to_string(), crate::config::schema::RawIgnored);
        raw.exec = [("git".to_string(), deeper)].into_iter().collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("nothing deeper to address"), "{e}");
    }

    // A node allowing nothing is what having no node already means.
    #[test]
    fn an_empty_node_is_refused() {
        let mut raw = raw_task();
        raw.spawn = Some(spawn_names(&["git"]));
        raw.exec = [("git".to_string(), node(&[]))].into_iter().collect();
        let e = validate(raw).unwrap_err();
        assert!(e.contains("allows nothing"), "{e}");
    }

    // Allowing everything is what leaving the key out already means. Two spellings of one thing
    // would make the declaration say nothing about whether its author considered the question.
    #[test]
    fn a_wildcard_spawn_is_refused() {
        for wildcard in ["*", "**"] {
            let mut raw = raw_task();
            raw.spawn = Some(spawn_names(&[wildcard]));
            let e = validate(raw).unwrap_err();
            assert!(
                e.contains("remove the key"),
                "`{wildcard}` must be refused with the alternative: {e}"
            );
        }
    }

    // `{out}` is filled by sbx, not by the caller — so a parameter of that name would be a caller
    // choosing where a credential-bearing command writes. Reserved, and said as such.
    #[test]
    fn a_parameter_cannot_be_named_out() {
        let mut raw = raw_task();
        raw.params.insert(
            "out".to_string(),
            crate::config::schema::RawTaskParam::Pattern("^.+$".into()),
        );
        raw.cmd.push("{out}".into());
        let e = validate(raw).unwrap_err();
        assert!(e.contains("reserved"), "{e}");
    }

    // `{out}` without `output` would substitute from nothing. Refused at load, where the author can
    // still act on it, rather than at the invocation with an unexplainable message.
    #[test]
    fn the_out_placeholder_needs_the_output_declaration() {
        let mut raw = raw_task();
        raw.cmd.push("{out}/dump.sql".into());
        let e = validate(raw.clone()).unwrap_err();
        assert!(e.contains("declares no `output`"), "{e}");

        raw.output = true;
        let task = validate(raw).expect("with output declared it is fine");
        assert!(task.output);
    }

    #[test]
    fn a_variable_cannot_be_both_fixed_and_caller_settable() {
        let mut raw = raw_task();
        raw.env = [("PGCONNECT_TIMEOUT".to_string(), "5".to_string())]
            .into_iter()
            .collect();
        raw.env_allow = vec!["PGCONNECT_TIMEOUT".into()];
        assert!(validate(raw).unwrap_err().contains("env_allow"));
    }

    #[test]
    fn a_variable_cannot_be_both_a_credential_and_plain_environment() {
        let mut raw = raw_task();
        raw.env = [("PGPASSWORD".to_string(), "not-a-secret".to_string())]
            .into_iter()
            .collect();
        assert!(validate(raw).unwrap_err().contains("one name, one source"));
    }

    // `mask` was a real spelling in the design before substitution became unconditional. Silently
    // treating it as `show` would hand back the whole stream to a caller who asked for less.
    #[test]
    fn the_removed_mask_disposition_is_an_explicit_error() {
        let mut raw = raw_task();
        raw.stdout = Some(AnyShape::Typed("mask".into()));
        let e = validate(raw).unwrap_err();
        assert!(e.contains("show") && e.contains("hide"), "{e}");
    }

    /// An output written to be withheld in a type the field does not take costs the task, as an
    /// unknown spelling does: dropped alone, it would leave the stream shown.
    #[test]
    fn a_mistyped_disposition_costs_the_task() {
        for field in ["stdout", "stderr"] {
            for value in ["false", "0", "[]", "{ hide = true }"] {
                let text = format!(
                    "[env]\nKEEPME = \"yes\"\n[task.t]\ncmd = [\"/bin/true\"]\n{field} = {value}\n"
                );
                let mut dropped = Vec::new();
                let raw = crate::config::schema::parse_layer(text.as_bytes(), &mut dropped)
                    .expect("the file loads");
                assert!(dropped.is_empty(), "{field} = {value}: {dropped:?}");
                assert_eq!(raw.env.get("KEEPME").map(String::as_str), Some("yes"));
                let task = raw.task.expect("the tasks").tasks.remove("t").expect("t");
                let why = validate(task).expect_err("the task is left out");
                assert!(
                    why.contains(&format!("`{field}` is not of the type it takes")),
                    "{field} = {value}: {why}"
                );
            }
        }
    }

    // A task that can hang forever holds a caller and a resolved credential open, so "no timeout"
    // is not an available choice — unlike an `ask_timeout`, where indefinite is the default.
    #[test]
    fn a_zero_timeout_is_refused() {
        let mut raw = raw_task();
        raw.timeout = Some("0".into());
        assert!(validate(raw).unwrap_err().contains("positive"));

        let mut bad = raw_task();
        bad.timeout = Some("soon".into());
        assert!(validate(bad).is_err());
    }

    #[test]
    fn a_zero_max_output_is_refused() {
        let mut raw = raw_task();
        raw.max_output = Some("0".into());
        assert!(validate(raw).unwrap_err().contains("capture nothing"));
    }

    // A wire injection happens in the task's own proxy, which only exists when the task has egress.
    // Accepting the pair silently would mean the command sends an unauthenticated request and the
    // author never learns why.
    #[test]
    fn an_injection_without_egress_is_refused() {
        let mut raw = raw_task();
        raw.inject = [(
            "api.example.com".to_string(),
            RawHostSecrets::One(RawHostSecret {
                from_bundle: None,
                by_other: None,
                rest: Default::default(),
                by: None,
                name: None,
                description: None,
                kind: None,
                key: None,
                from: Some(SecretFrom::One("env://DEMO_TOKEN".into())),
                header: Some("Authorization".into()),
                value_type: Some("bearer".into()),
                prefix: None,
                sign: None,
                optional: None,
            }),
        )]
        .into_iter()
        .collect();
        let e = validate(raw.clone()).unwrap_err();
        assert!(e.contains("network"), "{e}");

        raw.network = vec!["api.example.com".into()];
        let task = validate(raw.clone()).unwrap();
        assert_eq!(task.injections.len(), 1);
        assert_eq!(task.network.len(), 1);

        // A `network` that reaches somewhere *else* is the same failure with a full-looking config:
        // the credential resolves and the request it belongs to is refused by this task's own
        // proxy, so the header is never formed. Refused, and the destination is named.
        let mut elsewhere = raw.clone();
        elsewhere.network = vec!["other.example.com".into()];
        let e = validate(elsewhere).unwrap_err();
        assert!(
            e.contains("api.example.com") && e.contains("does not reach"),
            "the refusal must name the destination that is stranded: {e}"
        );

        // A rule that reaches the host but carries no injection is stranded too: a credential is
        // never put on a spliced or cleartext request.
        for unreachable in ["tcp://api.example.com:443", "http://api.example.com"] {
            let mut wrong_layer = raw.clone();
            wrong_layer.network = vec![unreachable.into()];
            let e = validate(wrong_layer).unwrap_err();
            assert!(
                e.contains("api.example.com"),
                "`{unreachable}` carries no injection, so the credential is stranded: {e}"
            );
        }

        // Nothing is claimed about a family of hosts: a wildcard or a regex may well name it, and
        // refusing there would reject a config that works.
        for wide in ["*.example.com", "re:^https://api\\.example\\.com/"] {
            let mut family = raw.clone();
            family.network = vec![wide.into()];
            assert!(
                validate(family).is_ok(),
                "`{wide}` may name the destination, so it must not be refused"
            );
        }
    }

    /// One credential a task injects on `api.example.com`-style hosts: `name` read from
    /// `env://DEMO_<name>`, set as a bearer value on `header`.
    fn host_secret(name: &str, header: &str) -> RawHostSecret {
        RawHostSecret {
            from_bundle: None,
            by_other: None,
            rest: Default::default(),
            by: None,
            name: Some(name.to_string()),
            description: None,
            kind: None,
            key: None,
            from: Some(SecretFrom::One(format!("env://DEMO_{name}"))),
            header: Some(header.to_string()),
            value_type: Some("bearer".into()),
            prefix: None,
            sign: None,
            optional: None,
        }
    }

    /// A task's credential is held to the header rule of a `[secret]`, and a task has nowhere to
    /// put a warning: one naming a header sbx writes itself refuses the task, naming the header.
    #[test]
    fn a_task_credential_on_a_header_sbx_writes_itself_refuses_the_task() {
        for header in ["Host", "content_length", "Keep-Alive"] {
            let mut raw = raw_task();
            raw.network = vec!["api.example.com".into()];
            raw.inject = [(
                "api.example.com".to_string(),
                RawHostSecrets::One(host_secret("token", header)),
            )]
            .into_iter()
            .collect();
            let refused = validate(raw).unwrap_err();
            assert!(
                refused.contains(header) && refused.contains("sbx's to write"),
                "the refusal names the header: {refused}"
            );
        }
    }

    /// Two injections of one header for one target are refused, since a request carries one of them
    /// and the author would not be told which. The session path keeps the last with a warning
    /// (`secrets::upsert_secret`), and a task has nowhere to put one.
    ///
    /// A map key is not the guard it looks like: `Many` lists several secrets under one host, and
    /// two host spellings differing only in case are two keys that canonicalise to one target.
    #[test]
    fn two_injections_of_one_header_to_one_host_are_refused() {
        let secret = host_secret;

        // Two secrets under one host, both defaulting to the same header.
        let mut raw = raw_task();
        raw.network = vec!["api.example.com".into()];
        raw.inject = [(
            "api.example.com".to_string(),
            RawHostSecrets::Many(vec![
                secret("first", "Authorization"),
                secret("second", "Authorization"),
            ]),
        )]
        .into_iter()
        .collect();
        let e = validate(raw).unwrap_err();
        assert!(
            e.contains("Authorization") && e.contains("twice"),
            "the refusal must name the header it would double: {e}"
        );

        // Two host *spellings* that canonicalise to one target: different map keys, one destination.
        let mut cased = raw_task();
        cased.network = vec!["api.example.com".into()];
        cased.inject = [
            (
                "api.example.com".to_string(),
                RawHostSecrets::One(secret("lower", "Authorization")),
            ),
            (
                "API.Example.COM".to_string(),
                RawHostSecrets::One(secret("upper", "Authorization")),
            ),
        ]
        .into_iter()
        .collect();
        assert!(
            validate(cased).is_err(),
            "two spellings of one host must not both inject"
        );

        // Different headers to one host are legitimate and still accepted.
        let mut ok = raw_task();
        ok.network = vec!["api.example.com".into()];
        ok.inject = [(
            "api.example.com".to_string(),
            RawHostSecrets::Many(vec![
                secret("bearer", "Authorization"),
                secret("api-key", "X-Api-Key"),
            ]),
        )]
        .into_iter()
        .collect();
        assert_eq!(validate(ok).unwrap().injections.len(), 2);
    }

    /// The same dedup, asked about what a declaration *writes* rather than what it is named by.
    ///
    /// A signed declaration's `header` is only the first header its plugin's manifest lists — the
    /// label the inventory shows. Two signers for one host whose manifests lead with different
    /// headers and agree on a later one therefore read as unrelated, and both reached the task's
    /// proxy, which puts two copies of the shared header on the request. `upsert_secret` already
    /// compares `headers()` for the session path; the task path compared `header`.
    #[test]
    fn two_signers_sharing_any_header_on_one_host_are_refused() {
        let signer = |name: &str, sets: &[&str]| crate::plugins::signer::SignerPlugin {
            name: name.to_string(),
            dir: std::path::PathBuf::from(format!("/data/plugins/{name}")),
            exec: std::path::PathBuf::from(format!("/data/plugins/{name}/sign")),
            sandbox: Default::default(),
            signer: crate::plugins::signer::SignerSpec {
                sets_headers: sets.iter().map(|s| (*s).to_string()).collect(),
                sees_headers: Vec::new(),
                reads_secret: false,
                body_digest: None,
            },
            version: None,
            description: None,
            host: Default::default(),
        };
        let signed = |name: &str| RawHostSecret {
            from_bundle: None,
            by_other: None,
            rest: Default::default(),
            by: None,
            name: Some(name.to_string()),
            description: None,
            kind: None,
            key: None,
            from: Some(SecretFrom::One("env://DEMO_KEY".into())),
            header: None,
            value_type: None,
            prefix: None,
            sign: Some(AnyShape::Typed(name.to_string())),
            optional: None,
        };
        let task = |plugins: &PluginRegistry| {
            let mut raw = raw_task();
            raw.network = vec!["api.example.com".into()];
            raw.inject = [(
                "api.example.com".to_string(),
                RawHostSecrets::Many(vec![signed("alpha"), signed("beta")]),
            )]
            .into_iter()
            .collect();
            validate_task(
                "db-query",
                raw,
                &TaskOrigin::Project,
                &TaskDefaults::default(),
                &SecretDefaults::default(),
                plugins,
            )
        };

        // Different first headers, one shared later one: `X-Date` would go on the wire twice.
        let shared = PluginRegistry::with_signers([
            signer("alpha", &["Authorization", "X-Date"]),
            signer("beta", &["X-Date", "Signature"]),
        ]);
        let e = task(&shared).unwrap_err();
        assert!(
            e.contains("X-Date") && e.contains("twice"),
            "the refusal must name the header both signers write: {e}"
        );

        // Two signers to one host that share no header write different requests headers and are
        // both legitimate — the guard must not answer "no" to every pair of signers.
        let distinct = PluginRegistry::with_signers([
            signer("alpha", &["Authorization"]),
            signer("beta", &["Signature"]),
        ]);
        let spec =
            task(&distinct).expect("two signers writing different headers are two credentials");
        assert_eq!(spec.injections.len(), 2);
    }

    #[test]
    fn an_unknown_encoding_is_refused_and_a_known_one_is_kept() {
        let mut bad = raw_task();
        bad.secret = [(
            "PGPASSWORD".to_string(),
            RawTaskSecret::Table(RawTaskSecretTable {
                from: Some(SecretFrom::One("env://DEMO_DB_PASSWORD".into())),
                encode: Some("rot13".into()),
                ..Default::default()
            }),
        )]
        .into_iter()
        .collect();
        assert!(validate(bad).unwrap_err().contains("rot13"));

        let mut ok = raw_task();
        ok.secret = [(
            "PGPASSWORD".to_string(),
            RawTaskSecret::Table(RawTaskSecretTable {
                from: Some(SecretFrom::One("env://DEMO_DB_PASSWORD".into())),
                encode: Some("base64".into()),
                description: Some("staging database password".into()),
                ..Default::default()
            }),
        )]
        .into_iter()
        .collect();
        let task = validate(ok).unwrap();
        assert_eq!(task.secrets[0].encode, Encoding::Base64);
        assert_eq!(
            task.secrets[0].description.as_deref(),
            Some("staging database password")
        );
    }

    // The terse credential form accepts both spellings a one-liner plausibly carries: an explicit
    // resolver ref, and a bare key expanded through `[secret.defaults]`.
    #[test]
    fn the_terse_credential_form_takes_a_ref_or_a_defaults_key() {
        let task = validate(raw_task()).unwrap();
        assert_eq!(
            task.secrets[0].sources,
            vec![SecretSource::Env("DEMO_DB_PASSWORD".into())]
        );

        let mut terse = raw_task();
        terse.secret = [(
            "PGPASSWORD".to_string(),
            RawTaskSecret::Ref("db_password".into()),
        )]
        .into_iter()
        .collect();
        // With no `[secret.defaults] order`, a bare key has no resolver to expand through — the
        // failure names that rather than silently treating the key as a literal value.
        assert!(validate(terse).is_err());
    }

    /// The name is joined onto the project's output tree to make the directory an invocation empties
    /// and writes into, so a name that is not a path component of its own would address a tree it
    /// does not own. The dot forms are the two that do, and they are the ones the shared character
    /// set lets through: `.` names the output tree itself — every other task's artifacts — and `..`
    /// names the project tree that holds it, store included.
    #[test]
    fn a_task_cannot_be_named_after_a_directory_it_does_not_own() {
        for name in [".", ".."] {
            let e = validate_task(
                name,
                raw_task(),
                &TaskOrigin::Project,
                &TaskDefaults::default(),
                &SecretDefaults::default(),
                &PluginRegistry::default(),
            )
            .unwrap_err();
            assert!(
                e.contains("output into"),
                "the refusal must name what the directory is: {e}"
            );
        }
        // And a dot inside a name is still a name: the character set admits it, and nothing about
        // `a.b` addresses anywhere but a directory of its own.
        assert!(
            validate_task(
                "db.migrate",
                raw_task(),
                &TaskOrigin::Project,
                &TaskDefaults::default(),
                &SecretDefaults::default(),
                &PluginRegistry::default(),
            )
            .is_ok()
        );
    }

    /// A name every `sbx task` verb would read as an option is refused where it is declared, rather
    /// than accepted and never reachable from the command line; a dash inside a name is still a name.
    #[test]
    fn a_task_cannot_be_named_like_an_option() {
        let validated = |name: &str| {
            validate_task(
                name,
                raw_task(),
                &TaskOrigin::Project,
                &TaskDefaults::default(),
                &SecretDefaults::default(),
                &PluginRegistry::default(),
            )
        };
        for name in ["-x", "--json"] {
            let e = validated(name).unwrap_err();
            assert!(e.contains("reads as an option"), "{name}: {e}");
        }
        assert!(validated("db-migrate").is_ok());
    }

    /// A task's name is refused as a task's: it is the key of a table, which no `name` field gives
    /// and no host stands in for.
    #[test]
    fn a_task_name_is_refused_in_the_words_of_a_task() {
        for (name, said) in [
            (
                "".to_string(),
                "a task's name is empty — declare the task as `[task.<name>]`",
            ),
            (
                "a}b".to_string(),
                "the task's name contains `}` — use letters, digits, `_`, `-`, or `.`",
            ),
            (
                "a".repeat(65),
                "the task's name is longer than 64 characters",
            ),
        ] {
            assert_eq!(validate_task_name(&name), Err(said.to_string()), "{name}");
        }
        assert_eq!(validate_task_name(&"a".repeat(64)), Ok(()));
    }

    /// A number names an invocation, so no operation takes one for its name. One digit among
    /// letters names an operation like any other.
    #[test]
    fn a_task_is_not_named_by_a_number() {
        for name in ["42", "0", "99999999999999999999999"] {
            let why = validate_task_name(name).expect_err(name);
            assert!(why.contains("the id of an invocation"), "{name}: {why}");
        }
        for name in ["4x", "v2", "1.2", "2026-build", "4_2"] {
            assert_eq!(validate_task_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn the_reserved_defaults_name_is_not_a_task() {
        let e = validate_task(
            "defaults",
            raw_task(),
            &TaskOrigin::Project,
            &TaskDefaults::default(),
            &SecretDefaults::default(),
            &PluginRegistry::default(),
        )
        .unwrap_err();
        assert!(e.contains("reserved"), "{e}");
    }

    // A same-named task from a later layer replaces the earlier one and says so: two operations a
    // caller cannot tell apart would be worse than either.
    #[test]
    fn a_redeclared_task_overrides_with_a_warning() {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let first = validate(raw_task()).unwrap();
        let mut second_raw = raw_task();
        second_raw.description = Some("the later one".into());
        let second = validate(second_raw).unwrap();
        upsert_task(&mut out, &mut warnings, "global config", first);
        upsert_task(&mut out, &mut warnings, "app overlay", second);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].description.as_deref(), Some("the later one"));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("db-query"), "{:?}", warnings);
    }

    /// The fold keeps where an operation was **declared**, whatever label its warning carries: the
    /// label is display text derived from the origin ([`origin_source`]), never a value the origin
    /// is read back from.
    #[test]
    fn folding_a_task_onto_the_baseline_keeps_where_it_was_declared() {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let mut task = validate(raw_task()).unwrap();
        task.origin = TaskOrigin::Bundle("psql".to_string());
        upsert_task(&mut out, &mut warnings, "app overlay", task);
        assert_eq!(out[0].origin, TaskOrigin::Bundle("psql".to_string()));
        assert_eq!(out[0].origin.label(), "bundle:psql");
    }

    /// An operation really is composed of two layers: its own block, plus whatever `[task.defaults]`
    /// it inherits. Naming only the block would send a reader to a file that does not contain the
    /// value they are looking at — so a ceiling the block does not set carries where it came from.
    #[test]
    fn a_ceiling_the_task_does_not_set_says_which_layer_it_came_from() {
        let defaults = TaskDefaults::default().merged_with(
            &RawTaskDefaults {
                timeout: Some("90s".into()),
                max_output: None,
                nonce: None,
                ..Default::default()
            },
            &TaskLayer {
                source: "sbx.toml",
                origin: TaskOrigin::Global,
            },
            &mut Vec::new(),
        );

        // Declared in the project, but its timeout is the global config's and its output cap is
        // sbx's own — three layers behind one operation, which is the whole point of the field.
        let inherited = validate_task(
            "db-query",
            raw_task(),
            &TaskOrigin::Project,
            &defaults,
            &SecretDefaults::default(),
            &PluginRegistry::default(),
        )
        .expect("valid");
        assert_eq!(inherited.origin, TaskOrigin::Project);
        assert_eq!(
            inherited.timeout_from.label().as_deref(),
            Some("global [task.defaults]")
        );
        assert_eq!(
            inherited.max_output_from.label().as_deref(),
            Some("sbx default")
        );

        // A task that sets its own says nothing: repeating "declared here" is what a reader already
        // assumes, and `label()` returning `None` is what drops the row.
        let own = validate_task(
            "db-query",
            RawTask {
                timeout: Some("10s".into()),
                max_output: Some("1KiB".into()),
                ..raw_task()
            },
            &TaskOrigin::Project,
            &defaults,
            &SecretDefaults::default(),
            &PluginRegistry::default(),
        )
        .expect("valid");
        assert_eq!(own.timeout, std::time::Duration::from_secs(10));
        assert_eq!(own.timeout_from.label(), None);
        assert_eq!(own.max_output_from.label(), None);
    }

    /// Each origin is named, where a task is folded in after its layer, in the words the loader
    /// labels that layer's warnings with.
    #[test]
    fn a_folded_task_is_named_by_its_origin() {
        let cases = [
            (TaskOrigin::Global, "sbx.toml"),
            (TaskOrigin::Project, ".sbx.toml"),
            (TaskOrigin::App("agent".into()), "app `agent`"),
            (TaskOrigin::Bundle("psql".into()), "bundle `psql`"),
        ];
        for (origin, expected) in cases {
            assert_eq!(origin_source(&origin), expected, "{origin:?}");
        }
    }

    /// Each layer stamps its own, and a bundle's stamp survives the fold that made its entry look
    /// like the app's own.
    #[test]
    fn each_layer_stamps_the_operations_it_declares() {
        let cases = [
            (TaskOrigin::Global, None, "global"),
            (TaskOrigin::Project, None, "project"),
            (TaskOrigin::App("agent".into()), None, "app:agent"),
            // The app layer is what validates a bundle's entry, and the stamp still wins.
            (TaskOrigin::App("agent".into()), Some("psql"), "bundle:psql"),
        ];
        for (origin, from_bundle, expected) in cases {
            let raw = RawTask {
                from_bundle: from_bundle.map(str::to_string),
                ..raw_task()
            };
            let task = validate_task(
                "db-query",
                raw,
                &origin,
                &TaskDefaults::default(),
                &SecretDefaults::default(),
                &PluginRegistry::default(),
            )
            .expect("valid");
            assert_eq!(task.origin.label(), expected);
        }
    }

    // The output cap has its own parser because the storage one means something else entirely (it
    // sizes a volume and rejects anything under a gigabyte). Pin the spellings a task plausibly
    // uses, and that a zero cap is refused rather than silently capturing nothing.
    #[test]
    fn the_output_cap_parser_reads_byte_scale_sizes() {
        assert_eq!(parse_output_cap("4096"), Ok(4096));
        assert_eq!(parse_output_cap("64KiB"), Ok(64 * 1024));
        assert_eq!(parse_output_cap("64kib"), Ok(64 * 1024));
        assert_eq!(parse_output_cap("1MiB"), Ok(1024 * 1024));
        assert_eq!(parse_output_cap("512B"), Ok(512));
        assert_eq!(parse_output_cap(" 8K "), Ok(8 * 1024));
        assert!(parse_output_cap("0").is_err());
        assert!(parse_output_cap("plenty").is_err());
        assert!(parse_output_cap("").is_err());
    }

    // The placeholder scanner underpins both the validation and the substitution, so pin its edge
    // cases: a lone brace is literal, an empty `{}` is not a placeholder.
    #[test]
    fn the_placeholder_scanner_reads_only_real_placeholders() {
        let names: Vec<&str> = placeholders("a{one}b{two}c").collect();
        assert_eq!(names, vec!["one", "two"]);
        assert_eq!(placeholders("no braces").count(), 0);
        assert_eq!(placeholders("{unclosed").count(), 0);
        assert_eq!(placeholders("empty {} here").count(), 0);
        assert_eq!(placeholders("${shell}").collect::<Vec<_>>(), vec!["shell"]);
    }

    // The section ceilings layer field by field, and a malformed value keeps the stricter inherited
    // one rather than silently widening.
    #[test]
    fn the_section_defaults_layer_and_fail_closed() {
        let mut warnings = Vec::new();
        let base = TaskDefaults::default();
        let merged = base.merged_with(
            &RawTaskDefaults {
                timeout: Some("5m".into()),
                nonce: None,
                max_output: Some("1MiB".into()),
                ..Default::default()
            },
            &TaskLayer {
                source: "global config",
                origin: TaskOrigin::Global,
            },
            &mut warnings,
        );
        assert_eq!(merged.timeout, std::time::Duration::from_secs(300));
        assert_eq!(merged.max_output, 1024 * 1024);
        assert!(warnings.is_empty());
        // And each ceiling remembers the layer that set it, which is not the layer a task inheriting
        // it was declared in.
        assert_eq!(
            merged.timeout_from,
            Ceiling::Defaults(TaskOrigin::Global),
            "a ceiling knows which `[task.defaults]` set it"
        );

        let kept = merged.merged_with(
            &RawTaskDefaults {
                timeout: Some("nope".into()),
                nonce: None,
                max_output: Some("0".into()),
                ..Default::default()
            },
            &TaskLayer {
                source: ".sbx.toml",
                origin: TaskOrigin::Project,
            },
            &mut warnings,
        );
        assert_eq!(kept.timeout, merged.timeout, "a bad value keeps the prior");
        assert_eq!(kept.max_output, merged.max_output);
        assert_eq!(warnings.len(), 2, "both are reported: {warnings:?}");
        assert_eq!(
            kept.timeout_from,
            Ceiling::Defaults(TaskOrigin::Global),
            "a refused value leaves the earlier layer's, provenance included — the value shown and \
             the layer named must never come apart"
        );
    }

    /// `packages` takes `mise:` and nothing else, and the prefix comes off — what reaches the pool
    /// is the bare mise token. Duplicates collapse, since the pool installs a tool once.
    #[test]
    fn task_packages_take_mise_and_strip_its_prefix() {
        assert_eq!(
            validate_task_packages(&[
                "mise:aqua:cli/gh".into(),
                "mise:node@22".into(),
                "mise:node@22".into(),
            ])
            .unwrap(),
            vec!["aqua:cli/gh".to_string(), "node@22".to_string()]
        );
        assert!(validate_task_packages(&[]).unwrap().is_empty());
    }

    /// A backend that already builds host-side into the shared store is refused here rather than
    /// given a second provisioning path — and the message says where it belongs.
    #[test]
    fn a_host_side_backend_is_refused_with_where_it_belongs() {
        let e = validate_task_packages(&["nix:jq".into()]).unwrap_err();
        assert!(e.contains("[packages]"), "{e}");
        let e = validate_task_packages(&["flake:github:owner/repo#tool".into()]).unwrap_err();
        assert!(e.contains("[packages]"), "{e}");
    }

    /// mise's own `nix:` backend builds into the store the cage writes — the very provenance problem
    /// the pool exists to solve — so it is refused by name, pointing at the host-side equivalent.
    #[test]
    fn mise_nix_is_refused_pointing_at_the_host_side_backend() {
        let e = validate_task_packages(&["mise:nix:jq".into()]).unwrap_err();
        assert!(e.contains("nix:jq"), "{e}");
    }

    /// A token reaches both a `mise install` argv and a path under the pool, so the characters that
    /// would make either ambiguous are refused rather than quietly rewritten, and so is a leading
    /// `-`, which mise would read as an option.
    #[test]
    fn a_malformed_token_is_refused() {
        for bad in [
            "mise:",
            "mise:  ",
            "mise:a b",
            "mise:../escape",
            "mise:x/../y",
            "mise:--help",
            "mise:-y",
        ] {
            assert!(
                validate_task_packages(&[bad.into()]).is_err(),
                "`{bad}` must be refused"
            );
        }
    }
}

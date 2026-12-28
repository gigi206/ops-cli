//! The two `sbx upgrade` sub-rolls that need a cage — `upgrade_mise_packages` and
//! `upgrade_provision_steps` — with the groups they roll over, the task-pool roll beside them, and
//! the aligned report all three print.
//!
//! Batch drivers over the launch machinery rather than a launch: each one prepares a cage per
//! group, runs a single captured command in it, and reports what moved. Nothing here is on the
//! path an interactive `sbx run` takes.
//!
//! A group is the unit because a roll is only meaningful per home: the baseline packages and each
//! app's own pool install into different trees, and rolling them together would move a version in
//! a cage that never asked for it.

use super::build::build;
use super::cage::{echo_cage_output, run_rolled};
use super::equip::{MISE_BEFORE_MARKER, MISE_STATE_MARKER, mise_state_cmd, mise_upgrade_cmd};
use super::startup::provision_only_cmd;
use super::*;
use crate::sandbox::packages::mise_tool_key;

/// Whether an `sbx upgrade` run applies what it resolves, or only reports it (`--dry-run`).
///
/// One value carried through every channel rather than a flag per call site, because the two
/// modes must select the same work and differ in exactly two places: whether a lock or a signing
/// key is written (or an install run), and the tense the report is written in. A dry run resolves
/// with the same freshness the roll does, so what it announces is what the roll would lock at that
/// moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RollMode {
    /// Resolve, write the locks and run the installs.
    Apply,
    /// Resolve and report; write no lock, pin no key and install nothing.
    DryRun,
}

impl RollMode {
    /// Whether this run writes locks and runs installs.
    pub(crate) fn applies(self) -> bool {
        self == RollMode::Apply
    }

    /// The heading of one channel's report: `sbx upgrade — <what>`, with the flag named under a
    /// dry run so a report pasted elsewhere still says that nothing moved.
    pub(crate) fn heading(self, what: &str) -> String {
        match self {
            RollMode::Apply => format!("sbx upgrade — {what}"),
            RollMode::DryRun => format!("sbx upgrade --dry-run — {what}"),
        }
    }

    /// The wording of one outcome: `done` when the run applied it, `would` when it only reported.
    pub(crate) fn says(self, done: &'static str, would: &'static str) -> &'static str {
        match self {
            RollMode::Apply => done,
            RollMode::DryRun => would,
        }
    }
}

/// Which persistent home a `mise:` package group is equipped in, owning its app name so a
/// group can outlive the config it was derived from. Mirrors [`binds::Runtime`], which borrows
/// the name; [`GroupHome::runtime`] rebuilds the borrowing form at launch.
enum GroupHome {
    /// The project's default shell home — where `sbx run` equip baseline tools.
    ProjectDefault,
    /// An app's home shared across projects (`home_scope = "global"`).
    GlobalApp(String),
    /// An app's per-project home (`home_scope = "project"`).
    ProjectApp(String),
}

impl GroupHome {
    fn runtime(&self) -> binds::Runtime<'_> {
        match self {
            GroupHome::ProjectDefault => binds::Runtime::ProjectDefault,
            GroupHome::GlobalApp(name) => binds::Runtime::GlobalApp(name),
            GroupHome::ProjectApp(name) => binds::Runtime::ProjectApp(name),
        }
    }

    fn label(&self) -> String {
        match self {
            GroupHome::ProjectDefault => "project".to_string(),
            GroupHome::GlobalApp(name) | GroupHome::ProjectApp(name) => format!("app: {name}"),
        }
    }

    /// The app this group belongs to, or `None` for the project baseline — the launch identity
    /// a cage's channel is resolved against (see [`effective_lock_target`]).
    fn app(&self) -> Option<&str> {
        match self {
            GroupHome::ProjectDefault => None,
            GroupHome::GlobalApp(name) | GroupHome::ProjectApp(name) => Some(name),
        }
    }

    /// The bare display name for the report column and the recap list — the app name, or `project`
    /// for the baseline. Unlike [`GroupHome::label`] it carries no `app:` prefix, so a run of them
    /// aligns cleanly.
    fn name(&self) -> String {
        match self {
            GroupHome::ProjectDefault => "project".to_string(),
            GroupHome::GlobalApp(name) | GroupHome::ProjectApp(name) => name.clone(),
        }
    }
}

/// One in-cage `mise:` roll: the home that equips these tokens, the merged config to launch it
/// with, and the tokens to advance.
struct MiseGroup {
    home: GroupHome,
    cfg: crate::config::Resolved,
    tokens: Vec<String>,
}

/// The apps a roll visits: those `only` selects, that have a command, and whose launch is not
/// refused. An app with no command never launches, so nothing equips, provisions or fills a pool
/// for it, and one whose launch is refused would do so in a cage without the restriction that could
/// not be applied.
fn launchable_apps<'a>(
    cfg: &'a crate::config::Resolved,
    only: Option<&'a str>,
) -> impl Iterator<Item = (&'a String, &'a crate::config::ResolvedApp)> {
    cfg.apps.iter().filter(move |(name, app)| {
        only.is_none_or(|want| want == name.as_str())
            && !app.cmd.is_empty()
            && app.refusals.is_empty()
    })
}

/// The `mise:` `[packages]` groups to roll forward — generic over every declared group: the
/// project baseline (equipped in its default home by `sbx run`) and each app
/// (equipped in its own home, keyed by `home_scope`), each with its merged trusted `mise:`
/// token set. A group with no trusted `mise:` token is omitted, and so is an app with no command
/// or whose launch is refused, so a project or app without any produces no cage, and no app is
/// special-cased. Trusted-only
/// by construction, since [`crate::sandbox::packages::mise_packages`] keeps only trusted tokens. Pure
/// over the resolved config (it clones to merge each app), so the grouping is unit-tested
/// without launching a cage.
fn mise_package_groups(cfg: &crate::config::Resolved, only: Option<&str>) -> Vec<MiseGroup> {
    let mut groups = Vec::new();

    // The project baseline, equipped in the default shell home. Dropped under `--app`: the
    // baseline is not an app, so keeping it would make the selector roll project-wide work.
    let baseline = crate::sandbox::packages::mise_packages(&cfg.packages);
    if !baseline.is_empty() && only.is_none() {
        groups.push(MiseGroup {
            home: GroupHome::ProjectDefault,
            cfg: cfg.clone(),
            tokens: baseline,
        });
    }

    // Each app that can launch, in its own home. Merging folds the baseline packages in (an app's
    // cage equips both layers), so the token set is exactly the one the app's launch equips.
    for (name, app) in launchable_apps(cfg, only) {
        let home = match app.home_scope {
            crate::config::AppHomeScope::Global => GroupHome::GlobalApp(name.clone()),
            crate::config::AppHomeScope::Project => GroupHome::ProjectApp(name.clone()),
        };
        let mut merged = cfg.clone();
        merged.merge_app(app.clone());
        let tokens = crate::sandbox::packages::mise_packages(&merged.packages);
        if tokens.is_empty() {
            continue;
        }
        groups.push(MiseGroup {
            home,
            cfg: merged,
            tokens,
        });
    }
    groups
}

/// How many declared `mise:` packages are withheld for being untrusted — across the project
/// baseline and each app's own overlay. Only a count: the per-package withholding reason is
/// already warned on the launch path, so `sbx upgrade` just needs to not read as "none declared".
fn withheld_mise_packages(cfg: &crate::config::Resolved, only: Option<&str>) -> usize {
    let untrusted_mise = |pkgs: &[crate::config::Package]| {
        pkgs.iter()
            .filter(|p| {
                matches!(p.backend, crate::config::Backend::Mise(_))
                    && p.state != crate::trust::TrustState::Trusted
            })
            .count()
    };
    // Under `--app`, count what that app's cage would have equipped and nothing else — both its own
    // packages and the baseline it folds in. Reporting the project's total there would attribute
    // another app's withheld package to this roll.
    let baseline = untrusted_mise(&cfg.packages);
    match only {
        Some(name) => match cfg.apps.get(name) {
            Some(app) => baseline + untrusted_mise(&app.packages),
            None => 0,
        },
        None => {
            baseline
                + cfg
                    .apps
                    .values()
                    .map(|app| untrusted_mise(&app.packages))
                    .sum::<usize>()
        }
    }
}

/// Prepare one roll cage, for the launch identity `app` names (`None` for the project baseline).
///
/// The identity is not decoration: it selects the lock the channel resolves against
/// ([`effective_lock_target`]), and an app resolves against its own. So a roll that walks several
/// groups prepares once per group rather than reusing one preparation, which would provision that
/// app's `nix:` packages — and the base userland under them — against a revision the app's own
/// launch never runs on, the very skew [`Prepared`] documents a single channel per launch to avoid.
///
/// Carries the three postures every roll cage shares: the batch flag (one cage per group, so
/// `build`'s per-cage assembly lines would bury the roll result), no project lane (a roll serves
/// the group's own declarations, whatever project it was started from) and the unresolved-secret
/// rule (a roll fetches packages, so a credential that cannot be resolved now denies its own
/// destination for this cage instead of failing the upgrade).
fn prepare_roll_cage(cwd: &Path, app: Option<&str>) -> Result<Prepared, ExitCode> {
    let mut prep = prepare_in(cwd.to_path_buf(), &crate::config::Override::none(), app)?;
    prep.in_batch = true;
    prep.project_lane = false;
    prep.unresolved_secret = crate::sandbox::egress::Unresolved::DenyDestination;
    Ok(prep)
}

/// The roll cage preparation `slot` holds for `app`, made the first time it is asked for and kept,
/// failure included, so a second unit of the same identity neither prepares nor reports twice;
/// `None` when it could not be made, which the preparation has already said.
fn prepared<'a>(
    slot: &'a mut Option<Result<Prepared, ExitCode>>,
    cwd: &Path,
    app: Option<&str>,
) -> Option<&'a mut Prepared> {
    slot.get_or_insert_with(|| prepare_roll_cage(cwd, app))
        .as_mut()
        .ok()
}

/// Roll the project's and its apps' `mise:` `[packages]` forward, in-cage. A `mise:` package is
/// equipped by `mise use -g --pin <token>` at launch and is frozen there at the installed version —
/// frozen *because* of the pin, which writes the resolved version into the cage's config so a later
/// launch has nothing left to resolve. A floating request would not have held: the tool on the PATH
/// is a mise shim that re-resolves it on every exec. So advancing the version means running
/// `mise upgrade --bump <token>` in the same cage — the equip environment,
/// so the fetch rides the app's egress allowlist. Generic over [`mise_package_groups`]: the
/// project baseline (its default home) and each app (its own home), no app special-cased.
///
/// Trusted-only by construction. Returns whether every group rolled cleanly; a group that fails
/// makes this `false` but never aborts the others.
///
/// Unlike the host-side lock rewrites (`nix:`, the engine, `nix:` tools), the roll needs the
/// sandbox — but only when there is something to roll: the groups are computed from the
/// already-resolved `cfg` first, so a project with no `mise:` package costs nothing here and
/// `sbx upgrade nix`/`all` keeps its cheap, sandbox-free common path. With work to do, a host
/// that cannot sandbox warns and rolls nothing rather than failing (best-effort, like the
/// cgroup limits). A preparation that fails on a host that can (a configuration refused, a lock
/// that cannot be read, a channel that does not resolve) is no such host: it fails the group it
/// was made for.
///
/// Under [`RollMode::DryRun`] nothing is rolled: [`check_mise_packages`] asks each group's home what
/// it holds and what a roll would move it to.
pub(crate) fn upgrade_mise_packages(
    cwd: &Path,
    cfg: &crate::config::Resolved,
    pal: &crate::style::Palette,
    only: Option<&str>,
    mode: RollMode,
) -> bool {
    let (h, warn, dim, r, ok_c) = (pal.head, pal.warn, pal.dim, pal.reset, pal.ok);
    outln!("{h}{}{r}", mode.heading("mise packages"));
    let groups = mise_package_groups(cfg, only);
    // Surface withheld (untrusted) `mise:` packages so an untrusted project does not silently
    // read as "nothing declared" — parity with the `nix:` tools path, which warns the same.
    let withheld = withheld_mise_packages(cfg, only);
    if withheld > 0 {
        outln!(
            "{}",
            crate::style::prose(
                &format!(
                    "  {warn}{withheld} mise: package(s) withheld (untrusted){r} — not rolled; run `sbx trust`."
                ),
                pal
            )
        );
    }
    // The declared operations' own tool pool rolls here too: it is filled by `mise use -g`, which
    // records a spec the launch then short-circuits on, so without this pass a pool tool would be
    // frozen at whatever the first fill resolved.
    let pool_tasks = pool_roll_tasks(cfg, only);
    let pool = pool_tasks.is_some();

    if groups.is_empty() && !pool {
        if withheld == 0 {
            outln!("  {dim}no mise: packages to roll.{r}");
        }
        return true;
    }
    if !mode.applies() {
        return check_mise_packages(cwd, groups, pool, pal);
    }

    // Only now, with something to roll, take on the sandbox prerequisites. A host that cannot run a
    // cage at all rolls nothing and says so once, under the reason it printed; past that, each
    // preparation belongs to the group it is made for, and one that fails fails that group alone.
    if !super::host_can_sandbox() {
        crate::diag::warn("mise packages: skipped — no usable sandbox; see `sbx doctor`");
        return true;
    }
    // The preparation for the identity `only` names (`None`, the project baseline, in a
    // project-wide roll), made against `cwd` the first time a group or the pool needs it, so
    // `--project` builds the roll cages in that project's store and home rather than wherever the
    // command was invoked.
    let mut shared = None;

    // Every group name is known up front, so the result lines are dot-leader aligned to one column
    // even though each prints live (as its cage finishes) to keep progress visible over a long
    // multi-app roll. A closing recap then names exactly which apps advanced.
    let width = report_width(&groups, pool);

    let mut ok = true;
    let mut rolled: Vec<String> = Vec::new();
    // Groups whose roll moved a tool somewhere the versions do not call forward. Kept apart from
    // `rolled` rather than counted with it: the recap's job is to answer "what changed?", and a
    // tool walked back to an earlier release line is the one answer a user has to act on.
    let mut not_forward: Vec<String> = Vec::new();
    let (mut up_to_date, mut skipped, mut failed) = (0usize, 0usize, 0usize);

    for group in groups {
        let MiseGroup { home, cfg, tokens } = group;
        let name = home.name();
        // `network = "none"` cannot fetch — the launch skips the equip there — so skip the roll
        // too (the tool stays at its persisted version). Not a failure: it is the declared posture.
        if matches!(cfg.network, crate::config::NetworkPolicy::Isolated) {
            outln!(
                "{}",
                roll_line(
                    &name,
                    width,
                    &format!("{dim}network \"none\" — skipped{r}"),
                    pal
                )
            );
            skipped += 1;
            continue;
        }

        // A group whose identity is not the shared one resolves against another lock, so it gets
        // its own cage preparation rather than that one.
        let mut own = None;
        let slot = if home.app() == only {
            &mut shared
        } else {
            &mut own
        };
        let Some(prep) = prepared(slot, cwd, home.app()) else {
            outln!(
                "{}",
                roll_line(&name, width, &format!("{warn}failed to prepare{r}"), pal)
            );
            failed += 1;
            ok = false;
            continue;
        };

        // Launch a cage in this group's home with its merged config so `build` sees the right
        // network/packages/home. The baseline warnings were already surfaced by `upgrade_cmd`,
        // so clear them to avoid one repeat per cage. The command is `mise upgrade <tokens>`; the
        // launch's own `mise use -g` equip wrap runs first (a warm no-op once installed, or a
        // fresh equip if the app was never launched), then the upgrade rolls the version.
        let runtime = home.runtime();
        let mut cfg = cfg;
        cfg.warnings.clear();
        prep.cfg = cfg;

        let cmd = mise_upgrade_cmd(
            runtime,
            &prep.userland.mise_bin,
            &prep.userland.shell_bin,
            &tokens,
        );

        // The project's store lock is held to the end of the group: no session records this cage.
        let (spec, guard, _, _store_lock) = match build(prep, runtime, cmd) {
            Ok(v) => v,
            Err(_) => {
                outln!(
                    "{}",
                    roll_line(&name, width, &format!("{warn}failed to launch{r}"), pal)
                );
                failed += 1;
                ok = false;
                continue;
            }
        };
        // Fork-and-wait (never exec-replace) so the next group can run; the guard, if any, is
        // held across the wait so the proxy/forwarder serves the fetch, then dropped as the group
        // ends (unlinks the sockets and CA). The cage's output is captured (not streamed): on a
        // clean roll only mise's own version-transition summary is surfaced; the install/progress
        // noise is shown only when the roll fails, so its cause is visible.
        let (code, out) = run_rolled(prep, &spec, guard);
        // A clean exit is not yet a clean roll: see [`shortfall`].
        let short = match code {
            0 => shortfall(&out, &tokens)
                .unwrap_or_else(|why| Some(format!("could not be checked — {why}"))),
            _ => None,
        };
        if let Some(why) = short {
            outln!(
                "{}",
                roll_line(&name, width, &format!("{warn}{why}{r}"), pal)
            );
            crate::diag::warn(&format!("`{}`: {why}", home.label()));
            echo_cage_output(&out);
            failed += 1;
            ok = false;
        } else if code == 0 {
            // mise does not say "up to date" of every roll that had nothing to do, one of an alias
            // for instance: the pool listings, when they are there, tell that no pin moved.
            let transitions = roll_transitions(&out, &tokens);
            let current = mise_up_to_date(&out) || pool_moves(&out, &tokens).is_some();
            match transitions.as_slice() {
                [] if current => {
                    outln!(
                        "{}",
                        roll_line(&name, width, &format!("{dim}up to date{r}"), pal)
                    );
                    up_to_date += 1;
                }
                [] => {
                    outln!(
                        "{}",
                        roll_line(&name, width, &format!("{ok_c}upgraded{r}"), pal)
                    );
                    rolled.push(name);
                }
                [only] => {
                    // A token that names the app is redundant with the name column, so only the
                    // version delta is shown; a companion tool's token stays, or its versions
                    // would read as the app's own.
                    let delta = match only.split_once(' ') {
                        Some((token, v)) if token_names_app(token, &name) => v,
                        _ => only.as_str(),
                    };
                    match transition_regression(only) {
                        Some(reg) => {
                            outln!(
                                "{}",
                                roll_line(
                                    &name,
                                    width,
                                    &format!("{warn}{delta} — {}{r}", reg.describe()),
                                    pal
                                )
                            );
                            not_forward.push(name);
                        }
                        None => {
                            outln!(
                                "{}",
                                roll_line(&name, width, &format!("{ok_c}{delta}{r}"), pal)
                            );
                            rolled.push(name);
                        }
                    }
                }
                many => {
                    // A group that rolled several tokens: a count on the aligned line, then each
                    // full `<token> <old> → <new>` transition indented below it. One token that did
                    // not move forward names itself on its own line and decides the group's colour,
                    // so a single walked-back tool cannot hide inside a count of its siblings.
                    let back = many
                        .iter()
                        .filter(|t| transition_regression(t).is_some())
                        .count();
                    let status = if back > 0 {
                        format!("{warn}{} tools rolled, {back} not forward{r}", many.len())
                    } else {
                        format!("{ok_c}{} tools rolled{r}", many.len())
                    };
                    outln!("{}", roll_line(&name, width, &status, pal));
                    for t in many {
                        match transition_regression(t) {
                            Some(reg) => outln!("       {warn}{t} — {}{r}", reg.describe()),
                            None => outln!("       {ok_c}{t}{r}"),
                        }
                    }
                    if back > 0 {
                        not_forward.push(name);
                    } else {
                        rolled.push(name);
                    }
                }
            }
        } else {
            outln!(
                "{}",
                roll_line(
                    &name,
                    width,
                    &format!("{warn}mise upgrade exited {code}{r}"),
                    pal
                )
            );
            crate::diag::warn(&format!("`{}`: mise upgrade exited {code}", home.label()));
            echo_cage_output(&out);
            failed += 1;
            ok = false;
        }
    }

    // The task tool pool, rolled host-side rather than in a cage (that is where it is filled). Its
    // own line, because it belongs to the declared operations, not to any app.
    if let Some(tasks) = pool_tasks {
        // Counted into the same tallies the apps use, so the closing recap can never read
        // "nothing to roll" one line under a pool that rolled.
        let layout = crate::store::Layout::from_env();
        let outcome = match pool_step(tasks, layout.as_ref().map(|l| l.data_dir()), cwd) {
            PoolStep::NeverFilled => Ok(false),
            PoolStep::Roll(tasks) => match prepared(&mut shared, cwd, only) {
                Some(prep) => roll_task_pool(cwd, prep, cfg, tasks),
                None => Err("failed to prepare".to_string()),
            },
        };
        match outcome {
            Ok(true) => {
                outln!(
                    "{}",
                    roll_line(TASK_POOL, width, &format!("{ok_c}rolled{r}"), pal)
                );
                rolled.push(TASK_POOL.to_string());
            }
            Ok(false) => {
                outln!(
                    "{}",
                    roll_line(TASK_POOL, width, &format!("{dim}nothing to roll{r}"), pal)
                );
                up_to_date += 1;
            }
            Err(e) => {
                outln!(
                    "{}",
                    roll_line(TASK_POOL, width, &format!("{warn}{e}{r}"), pal)
                );
                failed += 1;
                ok = false;
            }
        }
    }

    // Close with the one line that answers "what changed?": each rolled app — and the task tool
    // pool, when it rolled — by name, plus a tally of the rest, coloured by outcome (a failure
    // paints it a warning, a clean no-op dims).
    let recap = mise_roll_recap(&rolled, &not_forward, up_to_date, skipped, failed);
    let hue = if failed > 0 || !not_forward.is_empty() {
        warn
    } else if rolled.is_empty() {
        dim
    } else {
        ok_c
    };
    outln!("  {hue}{recap}{r}");
    ok
}

/// `cfg` without what building its cage would run, build or install, for a dry run that asks one
/// question of mise in that cage.
///
/// The bundles' install steps and the app's services run before a launch's command. The declared
/// operations have their tool pool filled as the cage is built, and their credentials resolved. The
/// packages other than `mise:` are built by the host, which fetches a prebuilt one its store does not
/// hold yet, for a question only mise answers. The `mise:` ones stay, because the environment that
/// says which releases may be taken fresh derives from them.
fn question_only(mut cfg: crate::config::Resolved) -> crate::config::Resolved {
    cfg.provisions.clear();
    cfg.service.clear();
    cfg.tasks.clear();
    cfg.packages
        .retain(|p| matches!(p.backend, crate::config::Backend::Mise(_)));
    cfg
}

/// The dry run of [`upgrade_mise_packages`]: for each group, what its home holds and what
/// `mise upgrade --bump` would move it to, with nothing installed and no config rewritten.
///
/// A home whose global mise config does not exist on the host has never been equipped, so it is
/// reported as such without a cage. Every other group gets the cage its roll would get, short of what
/// [`question_only`] takes out and of its equip lanes, running [`mise_state_cmd`]. The same egress and
/// environment apply, so `minimum_release_age` and the exemptions an app declares bound the answer
/// exactly as they bound the roll.
///
/// The declared operations' tool pool is named as not checked: its install cage streams its output
/// to the terminal and keeps its configuration inside the pool, so it has no seat for this question.
///
/// Returns whether every group could be asked.
fn check_mise_packages(
    cwd: &Path,
    groups: Vec<MiseGroup>,
    has_pool: bool,
    pal: &crate::style::Palette,
) -> bool {
    let (warn, dim, r, ok_c) = (pal.warn, pal.dim, pal.reset, pal.ok);
    let width = report_width(&groups, has_pool);
    let mut ok = true;
    let mut behind: Vec<String> = Vec::new();
    let layout = crate::store::Layout::from_env();
    for MiseGroup { home, cfg, tokens } in groups {
        let name = home.name();
        let say = |status: String| outln!("{}", roll_line(&name, width, &status, pal));
        if matches!(cfg.network, crate::config::NetworkPolicy::Isolated) {
            say(format!("{dim}network \"none\" — not checked{r}"));
            continue;
        }
        let equipped = layout
            .as_ref()
            .and_then(|layout| binds::home_src(layout.data_dir(), cwd, home.runtime()).ok())
            .is_some_and(|home| home.join(MISE_GLOBAL_CONFIG_REL).is_file());
        if !equipped {
            say(format!(
                "{dim}never equipped — its next launch installs the latest release{r}"
            ));
            continue;
        }
        if layout
            .as_ref()
            .is_some_and(|layout| super::would_seed_project_store(layout, cwd))
        {
            say(format!(
                "{dim}not checked — this project has no store yet, and a launch here would \
                 seed one{r}"
            ));
            continue;
        }
        if let Some(what) = layout
            .as_ref()
            .and_then(|layout| first_pin_of_a_launch(layout, cwd, &cfg, home.app()))
        {
            say(format!(
                "{dim}not checked — a launch here would first pin {what}{r}"
            ));
            continue;
        }
        let mut prep = match prepare_roll_cage(cwd, home.app()) {
            Ok(p) => p,
            Err(_) => {
                say(format!("{warn}failed to prepare{r}"));
                ok = false;
                continue;
            }
        };
        let mut cfg = question_only(cfg);
        cfg.warnings.clear();
        prep.cfg = cfg;
        // The equip lanes would install the very tools whose absence this reports.
        prep.equips = false;
        let runtime = home.runtime();
        let cmd = mise_state_cmd(
            runtime,
            &prep.userland.mise_bin,
            &prep.userland.shell_bin,
            &tokens,
        );
        let (spec, guard, _, _store_lock) = match build(&prep, runtime, cmd) {
            Ok(v) => v,
            Err(_) => {
                say(format!("{warn}failed to launch{r}"));
                ok = false;
                continue;
            }
        };
        let (code, out) = run_rolled(&prep, &spec, guard);
        let checks = match (code, parse_mise_state(&out, &tokens)) {
            (0, Ok(checks)) => checks,
            (code, parsed) => {
                let why = match parsed {
                    Err(why) => why,
                    Ok(_) => format!("mise exited {code}"),
                };
                say(format!("{warn}could not be checked — {why}{r}"));
                crate::diag::warn(&format!("`{}`: the mise check failed", home.label()));
                echo_cage_output(&out);
                ok = false;
                continue;
            }
        };
        let lines = mise_check_lines(&checks, pal);
        let current = checks
            .iter()
            .all(|c| matches!(c, MiseCheck::Current { .. }));
        if current {
            say(format!("{dim}up to date{r}"));
        } else {
            say(format!("{ok_c}{}{r}", mise_check_tally(&checks)));
            for line in lines {
                outln!("       {line}");
            }
            if checks.iter().any(|c| matches!(c, MiseCheck::Behind { .. })) {
                behind.push(name.clone());
            }
        }
    }
    if has_pool {
        outln!(
            "{}",
            roll_line(
                TASK_POOL,
                width,
                &format!("{dim}not checked by a dry run — `sbx upgrade mise` rolls it{r}"),
                pal
            )
        );
    }
    let recap = if behind.is_empty() {
        format!("{dim}nothing would roll.{r}")
    } else {
        format!(
            "{ok_c}{} would roll: {}.{r}",
            behind.len(),
            behind.join(", ")
        )
    };
    outln!("  {recap}");
    ok
}

/// What building this group's cage would pin before anything ran in it, `None` when every lock the
/// preparation resolves already pins what it asks for.
///
/// A cage's preparation resolves the base channel of its launch identity and the mise engine
/// ([`first_channel_pin`]) and, when the project declares one, the distribution image, and each of
/// them writes its lock when it finds none for its source: a seed from the global channel, a first
/// resolution, an image unpacked and pinned. A dry run must write no lock, so a group whose cage
/// would do one of those is not asked, and the reason is said. Pure file reads: no nix, no network.
fn first_pin_of_a_launch(
    layout: &crate::store::Layout,
    cwd: &Path,
    cfg: &crate::config::Resolved,
    app: Option<&str>,
) -> Option<&'static str> {
    if let Some(channel) = first_channel_pin(layout, cwd, cfg, app) {
        return Some(channel);
    }
    if let Some(locator) = cfg.distro.as_deref() {
        let pinned = distro_lock_path(cwd, layout, cfg)
            .ok()
            .and_then(|lock| crate::store::read_lock_lines(&lock).ok().flatten())
            .is_some_and(|(source, key)| source == locator && key.is_some());
        if !pinned {
            return Some("the distribution image");
        }
    }
    None
}

/// Where a home's global mise config sits, relative to the home: the file the launch's
/// `mise use -g --pin` writes, so its absence means the home was never equipped.
const MISE_GLOBAL_CONFIG_REL: &str = ".config/mise/config.toml";

/// What a dry run found for one declared `mise:` tool in one home.
#[derive(Debug, PartialEq, Eq)]
enum MiseCheck {
    /// Installed, and a roll would leave it where it is.
    Current { tool: String, version: String },
    /// Installed, and a roll would move it from `from` to `to`.
    Behind {
        tool: String,
        from: String,
        to: String,
    },
    /// Declared, but not installed in this home: its next launch installs it.
    NotEquipped { tool: String },
    /// Installed, but mise could not ask the tool's registry what is newest.
    Unknown { tool: String, why: String },
}

/// Read what [`mise_state_cmd`] printed into one [`MiseCheck`] per declared tool.
///
/// Where the roll goes is the `bump` of `outdated`, what `mise upgrade --bump` writes, for a tool
/// declared by its name alone. One declared with a version (`node@24`, `node@lts`) is kept within
/// that version, which `bump` does not say: its target is the `latest` of `within`, the answer mise
/// gives without `--bump`, or, where there is nothing to fetch, the installed release the
/// declaration names, from `held`. Both are compared with the pin, since mise compares with
/// whatever is installed.
///
/// A tool absent from both is current only when mise did not say it failed to look it up:
/// mise reports that failure as a warning on stderr, exits 0, and leaves the tool out, which would
/// otherwise read exactly like a tool with nothing newer. Every string here was chosen by a remote
/// registry, so each is sanitised before it reaches a terminal.
fn parse_mise_state(captured: &str, tokens: &[String]) -> Result<Vec<MiseCheck>, String> {
    let (_, after) = captured
        .split_once(MISE_STATE_MARKER)
        .ok_or_else(|| "mise printed no report".to_string())?;
    let doc = serde_json::Deserializer::from_str(after.trim_start())
        .into_iter::<serde_json::Value>()
        .next()
        .and_then(Result::ok)
        .ok_or_else(|| "mise's report is not JSON".to_string())?;
    let text = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_str)
            .map(crate::sandbox::sanitize)
    };
    let mut checks = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let key = mise_tool_key(token);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key.clone());
        let tool = crate::sandbox::sanitize(&key);
        let installed = doc
            .get("ls")
            .and_then(|ls| ls.get(&key))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|e| {
                e.get("installed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            })
            .filter_map(|e| Some((text(e.get("version"))?, text(e.get("install_path")))));
        let pins: Vec<(String, Option<String>)> = installed.collect();
        let Some((version, _)) = pins.first().cloned() else {
            checks.push(MiseCheck::NotEquipped { tool });
            continue;
        };
        let within = || text(doc.get("within")?.get(&key)?.get("latest"));
        let target = if crate::sandbox::packages::without_version(token) == *token {
            doc.get("outdated")
                .and_then(|answer| answer.get(&key))
                .and_then(|entry| Some((text(entry.get("current")), text(entry.get("bump"))?)))
                .map(|(from, to)| (from.unwrap_or_else(|| version.clone()), to))
        } else {
            // A tool declared at two versions has a pin for each. `held` names a directory, which
            // is a version but for a character mise does not write there, as in `ref:main`.
            let is_pinned = |to: &String| {
                pins.iter().any(|(version, path)| {
                    version == to || path.as_deref().and_then(|p| p.rsplit('/').next()) == Some(to)
                })
            };
            within()
                .or_else(|| text(doc.get("held")?.get(at)))
                .filter(|to| !is_pinned(to))
                .map(|to| (version.clone(), to))
        };
        match target {
            Some((from, to)) if to != from => checks.push(MiseCheck::Behind { tool, from, to }),
            _ => {
                checks.push(match lookup_failure(captured, &key) {
                    Some(why) => MiseCheck::Unknown { tool, why },
                    None => MiseCheck::Current { tool, version },
                });
            }
        }
    }
    Ok(checks)
}

/// Why mise could not look up what is newest for `key`, from the warning it prints before it exits 0
/// all the same: `outdated` and `upgrade --bump` word it one way, a plain `upgrade` another. The tool
/// is followed by the version the configuration pins, when it pins one, as every launch does, and
/// one mise builds in is named as it is declared, with its `core:` or without. The words are the
/// registry's as much as mise's, so they are sanitised.
fn lookup_failure(captured: &str, key: &str) -> Option<String> {
    const SAID: [&str; 2] = [
        "Error getting latest version for ",
        "Failed to resolve tool version list for ",
    ];
    captured.lines().find_map(|line| {
        let (_, named) = SAID.iter().find_map(|said| line.split_once(said))?;
        let after = crate::sandbox::packages::filed_as(named).strip_prefix(key)?;
        let why = match after.strip_prefix('@') {
            Some(pinned) => pinned.split_once(": ")?.1,
            None => after.strip_prefix(": ")?,
        };
        Some(crate::sandbox::sanitize(why.trim()))
    })
}

/// How a roll names the tools whose newest version could not be looked up.
fn unchecked_line(tools: &[(String, String)]) -> String {
    let named: Vec<String> = tools
        .iter()
        .map(|(tool, why)| format!("{tool} ({why})"))
        .collect();
    format!("could not be checked: {}", named.join("; "))
}

/// The status column of one group's dry-run line: how many tools would roll, how many are not
/// equipped yet, how many could not be checked. Called only when at least one tool is not current.
fn mise_check_tally(checks: &[MiseCheck]) -> String {
    let count = |f: fn(&MiseCheck) -> bool| checks.iter().filter(|c| f(c)).count();
    let behind = count(|c| matches!(c, MiseCheck::Behind { .. }));
    let missing = count(|c| matches!(c, MiseCheck::NotEquipped { .. }));
    let unknown = count(|c| matches!(c, MiseCheck::Unknown { .. }));
    let mut parts = Vec::new();
    if behind > 0 {
        parts.push(format!("{behind} would roll"));
    }
    if missing > 0 {
        parts.push(format!("{missing} not equipped yet"));
    }
    if unknown > 0 {
        parts.push(format!("{unknown} not checked"));
    }
    parts.join(", ")
}

/// One line per tool that is not current, indented under its group's line. A move the versions do
/// not call forward is named, as the roll names it.
fn mise_check_lines(checks: &[MiseCheck], pal: &crate::style::Palette) -> Vec<String> {
    let (n, ok, warn, dim, r) = (pal.name, pal.ok, pal.warn, pal.dim, pal.reset);
    checks
        .iter()
        .filter_map(|check| match check {
            MiseCheck::Current { .. } => None,
            MiseCheck::Behind { tool, from, to } => {
                Some(match crate::version::regression(from, to) {
                    Some(reg) => {
                        format!("{n}{tool}{r} {from} → {to} — {warn}{}{r}", reg.describe())
                    }
                    None => format!("{n}{tool}{r} {from} → {to} — {ok}would roll forward.{r}"),
                })
            }
            MiseCheck::NotEquipped { tool } => Some(format!(
                "{n}{tool}{r}: {dim}not equipped yet — its next launch installs it.{r}"
            )),
            MiseCheck::Unknown { tool, why } => Some(format!(
                "{n}{tool}{r}: {warn}could not be checked{r} — {why}"
            )),
        })
        .collect()
}

/// One in-cage provision roll: the app whose bundles carry install steps, the merged config to
/// launch it with, and the steps to re-run.
struct ProvisionGroup {
    home: GroupHome,
    cfg: crate::config::Resolved,
    steps: Vec<crate::config::BundleProvision>,
}

/// The apps whose `use`d bundles carry an install step. Only apps: a `provision` is a bundle's
/// field, and a bundle only ever folds into an app, so there is no project-baseline group here —
/// the shape [`mise_package_groups`] needs. An app with no command is omitted (it can never
/// launch, so nothing installs for it), so is one whose launch is refused (its cage would install
/// without the restriction that could not be applied), and the fold has already dropped the steps
/// of an untrusted layer, so this is trusted-only by construction. Pure over the resolved config,
/// so the grouping is unit-tested without launching a cage.
fn provision_groups(cfg: &crate::config::Resolved, only: Option<&str>) -> Vec<ProvisionGroup> {
    let mut groups = Vec::new();
    for (name, app) in launchable_apps(cfg, only) {
        if app.provisions.is_empty() {
            continue;
        }
        let home = match app.home_scope {
            crate::config::AppHomeScope::Global => GroupHome::GlobalApp(name.clone()),
            crate::config::AppHomeScope::Project => GroupHome::ProjectApp(name.clone()),
        };
        let steps = app.provisions.clone();
        let mut merged = cfg.clone();
        merged.merge_app(app.clone());
        groups.push(ProvisionGroup {
            home,
            cfg: merged,
            steps,
        });
    }
    groups
}

/// Run each app's bundle install steps — the roll for an agent that rides no `[packages]` backend.
///
/// A `nix:`/`mise:`/`deb:` package advances by re-resolving a lock; an agent its bundle *installs*
/// (a clone and a build, a vendor script) has no lock to rewrite, so what advances it is running
/// that install again. Which leaves one question, and `force` is it: who decides whether this run
/// installs anything.
///
/// **`force = false`** hands that decision to each step's own guard, and is what `sbx upgrade all`
/// asks for. A guard that compares the upstream release to what is installed then re-installs
/// exactly when something moved, and costs a few bytes of channel read when nothing did — so the
/// command that means "bring everything up to date" brings these up to date too, instead of naming
/// them and walking past. A guard that can only ask whether the agent is installed at all reports
/// nothing to do, which is all it can honestly say.
///
/// **`force = true`** raises `SBX_UPGRADE=1` in the cage, which every shipped guard is written to
/// yield to. One rule decides it, and it has three spellings: the `provision` verb, and naming a
/// single app with `sbx upgrade --app <name>` or `sbx app upgrade <name>`. That is the only thing
/// that advances an agent whose guard *cannot* tell — a checkout of a branch, with no version to
/// compare — and the way to re-install over a guard that is simply wrong.
///
/// The cage is the app's own (its home, packages, egress, environment), so what the roll installs
/// is exactly what the next launch finds. The app's command never runs: the install is the point,
/// and launching the agent would make a version roll a launch. Returns whether every group ran
/// cleanly; a group that fails makes this `false` but never aborts the others.
pub(crate) fn upgrade_provision_steps(
    cwd: &Path,
    cfg: &crate::config::Resolved,
    pal: &crate::style::Palette,
    only: Option<&str>,
    force: bool,
) -> bool {
    let (h, warn, dim, r, ok_c) = (pal.head, pal.warn, pal.dim, pal.reset, pal.ok);
    outln!("{h}sbx upgrade — bundle install steps{r}");
    let groups = provision_groups(cfg, only);
    if groups.is_empty() {
        outln!("  {dim}no bundle install steps to re-run.{r}");
        return true;
    }

    // Only now, with work to do, take on the sandbox prerequisites, as the `mise:` roll does: a
    // host that cannot run a cage at all is told once, and every other preparation is its group's.
    // Every group here is an app, so the shared preparation serves the roll only when one app was
    // named; in a roll of every app, each prepares its own and the baseline is never prepared.
    if !super::host_can_sandbox() {
        crate::diag::warn("install steps: skipped — no usable sandbox; see `sbx doctor`");
        return true;
    }
    let mut shared = None;

    let width = groups
        .iter()
        .map(|g| g.home.name().chars().count())
        .max()
        .unwrap_or(0);
    let mut ok = true;
    let (mut ran, mut skipped, mut failed) = (Vec::new(), 0usize, 0usize);

    for group in groups {
        let ProvisionGroup { home, cfg, steps } = group;
        let name = home.name();
        // An isolated cage cannot fetch, and every install step fetches something. Skipping is the
        // declared posture, not a failure — the same call `upgrade_mise_packages` makes.
        if matches!(cfg.network, crate::config::NetworkPolicy::Isolated) {
            outln!(
                "{}",
                roll_line(
                    &name,
                    width,
                    &format!("{dim}network \"none\" — skipped{r}"),
                    pal
                )
            );
            skipped += 1;
            continue;
        }

        // A group whose identity is not the shared one resolves against another lock, so it gets
        // its own cage preparation rather than that one.
        let mut own = None;
        let slot = if home.app() == only {
            &mut shared
        } else {
            &mut own
        };
        let Some(prep) = prepared(slot, cwd, home.app()) else {
            outln!(
                "{}",
                roll_line(&name, width, &format!("{warn}failed to prepare{r}"), pal)
            );
            failed += 1;
            ok = false;
            continue;
        };

        let runtime = home.runtime();
        let mut cfg = cfg;
        cfg.warnings.clear();
        // The command below IS the install chain, and `build` composes `cfg.provisions` ahead of
        // whatever command it is handed — so leaving them declared here ran every step twice in
        // one cage. `steps` came out of this config before the loop, so clearing it loses nothing,
        // and the composition then finds nothing to compose and passes the command through. The
        // `mise` roll above deliberately keeps its provisions: there the command is `mise upgrade`,
        // so composing the steps ahead of it is the ordinary launch behaviour, not a second copy.
        cfg.provisions.clear();
        // The app's services are cleared for the same reason: the composition writes every enabled
        // one — its launch and its readiness gate — ahead of the command, so a service would start
        // before the install it depends on, die into its log, and hold the roll for the whole
        // gate timeout. Only the install runs here; the services belong to a launch.
        cfg.service.clear();
        // The signal the steps' guards read, and only under `force`: without it each guard answers
        // for itself, which is the whole difference between "bring what moved up to date" and
        // "re-install regardless". It rides the app's `[env]` layer, so it reaches the cage the way
        // every other declared variable does — never on the bwrap argv.
        if force {
            cfg.env.push(("SBX_UPGRADE".to_string(), "1".to_string()));
        }
        prep.cfg = cfg;

        // The project's store lock is held to the end of the group: no session records this cage.
        let (spec, guard, _, _store_lock) = match build(prep, runtime, provision_only_cmd(&steps)) {
            Ok(v) => v,
            Err(_) => {
                outln!(
                    "{}",
                    roll_line(&name, width, &format!("{warn}failed to launch{r}"), pal)
                );
                failed += 1;
                ok = false;
                continue;
            }
        };
        // Fork-and-wait so the next group runs; the guard holds the proxy/forwarder across the
        // fetch. The step's output is echoed on every outcome, `force` included.
        //
        // Under `force` the verdict line reads `re-installed`, which is sbx's inference from an
        // exit status. What can contradict it is a step that reads `SBX_UPGRADE` and deliberately
        // stands down: the step says so on its own output, and `force` is what sets that signal in
        // the first place. So the run that asks for the re-install is both the one that most needs
        // the step's account and the only one in which that account exists at all. The price is
        // volume: this command is as loud as the wider `sbx upgrade`, which echoes every step too.
        let (code, out) = run_rolled(prep, &spec, guard);
        if code == 0 {
            let bundles = step_bundles(&steps);
            // What is KNOWN is the exit status, and the line says no more than that. Under `force`
            // the re-install was asked for, so naming it is fair — but only as the request, not as
            // the outcome: a step may read the signal and decline. Without `force` the guard
            // decided, and sbx cannot see which way — the version a guard compares lives in the
            // vendor's channel and in the vendor's own manifest, which is exactly why the guard is
            // in the step. Either way the step's own output below is what settles it.
            //
            // So the step's own output is what tells the user, and here it is SHOWN rather than
            // dropped: a step that acted says so (`… the release channel moved (a -> b)`), and one
            // that stood down says nothing. That is the step's account, not sbx's inference, which
            // is the only honest form this line can take.
            let verdict = if force {
                format!("{ok_c}re-installed ({bundles}){r}")
            } else {
                format!("{ok_c}install step ran ({bundles}){r}")
            };
            outln!("{}", roll_line(&name, width, &verdict, pal));
            echo_cage_output(&out);
            ran.push(name);
        } else {
            outln!(
                "{}",
                roll_line(
                    &name,
                    width,
                    &format!("{warn}install step exited {code}{r}"),
                    pal
                )
            );
            crate::diag::warn(&format!("`{}`: install step exited {code}", home.label()));
            echo_cage_output(&out);
            failed += 1;
            ok = false;
        }
    }

    let recap = provision_roll_recap(&ran, skipped, failed, force);
    let hue = if failed > 0 {
        warn
    } else if ran.is_empty() {
        dim
    } else {
        ok_c
    };
    outln!("  {hue}{recap}{r}");
    ok
}

/// The bundles a group's steps came from, named in order and each named once — an app may `use`
/// several bundles that install, and the roll line is where a reader learns which ran.
fn step_bundles(steps: &[crate::config::BundleProvision]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for step in steps {
        if !names.contains(&step.bundle.as_str()) {
            names.push(&step.bundle);
        }
    }
    names.join(", ")
}

/// The closing line of a provision roll: which apps re-installed, and a tally of the rest.
fn provision_roll_recap(ran: &[String], skipped: usize, failed: usize, force: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    let (none, some) = if force {
        ("nothing re-installed", "re-installed")
    } else {
        ("no install step ran", "install steps ran")
    };
    if ran.is_empty() {
        parts.push(none.to_string());
    } else {
        parts.push(format!("{some}: {}", ran.join(", ")));
    }
    if skipped > 0 {
        parts.push(format!("{skipped} skipped"));
    }
    if failed > 0 {
        parts.push(format!("{failed} failed"));
    }
    parts.join(" · ")
}

/// The tasks a roll lists the declared operations' tool pool from, or `None` when it does not
/// cover the pool: only a project-wide roll does, and only when one of those tasks declares a tool.
/// The pool belongs to the project's declared operations rather than to any app, so a roll narrowed
/// to one app leaves it alone, as it leaves the project baseline ([`mise_package_groups`]) and,
/// upstream, the engine and the project's `nix:` tools.
///
/// The tasks are the baseline's and those of each app that can launch ([`launchable_apps`]), as
/// its launch merges them over the baseline's. An app's launch fills the same pool, the project's,
/// so a roll that read the baseline's tasks alone would leave the tools of an app's tasks at
/// whatever its first launch resolved. A task an app redeclares appears once per declaration whose
/// tools differ, since what the roll reads from this list is the tools it names. An app never
/// launched in this project names tools the pool does not hold, and `mise upgrade` passes over a
/// tool its configuration does not record.
///
/// Which of these tools the roll names is the task engine's call, made as the launches that filled
/// the pool made it ([`crate::sandbox::task::TaskEngine::declared_packages`]).
fn pool_roll_tasks(
    cfg: &crate::config::Resolved,
    only: Option<&str>,
) -> Option<Vec<crate::config::TaskSpec>> {
    if only.is_some() {
        return None;
    }
    let mut tasks = cfg.tasks.clone();
    for (_, app) in launchable_apps(cfg, None) {
        let mut merged = cfg.clone();
        merged.merge_app(app.clone());
        for task in merged.tasks {
            if !tasks
                .iter()
                .any(|t| t.name == task.name && t.packages == task.packages)
            {
                tasks.push(task);
            }
        }
    }
    tasks
        .iter()
        .any(|task| !task.packages.is_empty())
        .then_some(tasks)
}

/// What a roll does with the declared operations' tool pool once [`pool_roll_tasks`] has said it
/// covers it ([`pool_step`]).
enum PoolStep {
    /// Roll the pool, listing its tools from these tasks.
    Roll(Vec<crate::config::TaskSpec>),
    /// No launch here has filled the pool, so it holds nothing to move. Reported as an empty roll
    /// is, without the cage: preparing and building one first would seed the store of a project
    /// never launched ([`super::would_seed_project_store`]), only for the roll to find no pool.
    NeverFilled,
}

/// The [`PoolStep`] for `tasks` in the project at `cwd`: [`PoolStep::NeverFilled`] when the
/// project's pool is not under `data_dir`, the directory [`roll_task_pool`] rolls (the data
/// directory its preparation resolves the same way). A data directory that cannot be resolved
/// (`None`), or a project whose identity cannot be read, is left to the roll, which says why it
/// cannot go on.
fn pool_step(tasks: Vec<crate::config::TaskSpec>, data_dir: Option<&Path>, cwd: &Path) -> PoolStep {
    let never_filled = data_dir.is_some_and(|data| {
        crate::sandbox::binds::project_runtime_id(cwd)
            .is_ok_and(|id| !crate::sandbox::taskpool::pool_dir(data, &id).is_dir())
    });
    if never_filled {
        PoolStep::NeverFilled
    } else {
        PoolStep::Roll(tasks)
    }
}

/// Roll the declared operations' tool pool forward, listing its tools from `tasks`
/// ([`pool_roll_tasks`]). Returns whether anything was rolled, or the reason it could not run.
///
/// The pool is filled and rolled **host-side**, so unlike an app's `mise:` packages this needs no
/// launch — only a spec to derive the task cage's skeleton from, which is what a pool tool runs
/// against. The spec is built for a command that never executes: `build` is the one place that
/// assembles the cage, and reproducing it here would be a second implementation of the thing whose
/// whole point is to be the same.
fn roll_task_pool(
    cwd: &Path,
    prep: &mut Prepared,
    cfg: &crate::config::Resolved,
    tasks: Vec<crate::config::TaskSpec>,
) -> Result<bool, String> {
    let id = crate::sandbox::binds::project_runtime_id(cwd)
        .map_err(|e| format!("no project tree ({e})"))?;
    // The loop above leaves `prep.cfg` on whichever group last ran against this preparation. The
    // pool belongs to the project's declared operations, not to any app, so restore the baseline
    // before deriving a cage from it — minus its warnings, which `upgrade_cmd` already surfaced and
    // each group cleared for the same reason, so the pool's cage does not print the set once more.
    prep.cfg = cfg.clone();
    prep.cfg.warnings.clear();
    // The project's store lock is held while the pool upgrades: no session records its cages.
    let (spec, guard, _, _store_lock) = build(
        prep,
        binds::Runtime::ProjectDefault,
        vec![OsString::from("/bin/true")],
    )
    .map_err(|_| "cannot assemble a cage".to_string())?;
    let engine = crate::sandbox::task::TaskEngine::from_cage(
        &prep.bwrap,
        &spec,
        &prep.layout,
        cwd,
        cwd,
        tasks,
        cfg.limits.clone(),
        spec.cage_slug(),
        Some(prep.userland.ca_bundle_src.as_path()),
        crate::sandbox::task::CageForwarder {
            socat: prep.userland.socat_bin.clone(),
            shell: prep.userland.shell_bin.clone(),
        },
        cfg.redact_min_len,
    )
    .with_pool(
        crate::sandbox::taskpool::pool_dir(prep.layout.data_dir(), &id),
        prep.userland.mise_bin.clone(),
    );
    let outcome = engine.upgrade_pool().map_err(|e| e.to_string());
    // Dropped only now: the guard holds the launch's runtime files, and the roll runs against the
    // spec derived from them.
    drop(guard);
    match outcome? {
        None => Ok(false),
        Some(run) if run.ok => Ok(true),
        Some(run) => Err(pool_upgrade_failure(&run)),
    }
}

/// The roll report's status line for a pool upgrade that failed.
///
/// The tail quoted is [`crate::sandbox::taskpool::InstallRun::diagnostics`], not the stderr tail
/// alone: mise wraps backends that report a resolution failure on stdout while mise's own stderr
/// carries only progress that trims away to nothing, and this line is the operator's summary of
/// which it was. It lands on the roll report's aligned status column, beside sbx's own lines, so it
/// is sanitised like every other value the cage chose (see [`crate::sandbox::sanitize`]).
fn pool_upgrade_failure(run: &crate::sandbox::taskpool::InstallRun) -> String {
    format!(
        "mise upgrade failed: {}",
        crate::sandbox::sanitize(
            String::from_utf8_lossy(run.diagnostics())
                .trim()
                .lines()
                .last()
                .unwrap_or("no output")
        )
    )
}

/// The version-transition lines mise prints for a successful roll — `<token> <from> → <to>`, one per
/// upgraded tool, indented under an `Upgraded <n> tools:` header — extracted from captured (non-TTY)
/// output. The header is what makes a line a move: mise writes the same arrow in its notice about
/// versions outside the configured range ([`NEWER_OUTSIDE_RANGE`]), which it does not install. Empty
/// when nothing rolled (see [`mise_up_to_date`]). Pure — unit-tested against real mise output.
///
/// Each surviving line goes through [`crate::sandbox::sanitize`] here rather than at the two places
/// that print one, because every one of these lines is a value the cage chose: the token half is
/// whatever the config asked mise to install, and the version half is whatever the backend
/// answered — for the registry, `aqua:` and `npm:` backends, a remote package server's string. The
/// roll report interleaves them with sbx's own trust and failure lines on the launching terminal,
/// so an escape sequence in one erases what sbx said above it.
pub(super) fn mise_transitions(captured: &str) -> Vec<String> {
    let mut under_header = false;
    captured
        .lines()
        .filter(|line| {
            if let Some(count) = line.trim().strip_prefix("Upgraded ") {
                under_header = count.ends_with(" tool:") || count.ends_with(" tools:");
                return false;
            }
            under_header &= line.starts_with(' ') && line.contains(" → ");
            under_header
        })
        .map(|line| crate::sandbox::sanitize(line.trim()))
        .collect()
}

/// The moves of a roll: those mise named ([`mise_transitions`]), then those only the pool listings
/// taken around the upgrade show ([`pool_moves`]).
///
/// mise is silent about an alias (`node@lts`) whose release is installed already, although it moves
/// the pin there. Where it does name such a tool, it prints `(none)` for the version it left when
/// the pin does not spell the alias, and the listing has that version. A tool that was not
/// installed has none in either.
fn roll_transitions(captured: &str, tokens: &[String]) -> Vec<String> {
    let tool = |line: &str| mise_tool_key(line.split(' ').next().unwrap_or_default());
    let mut listed = pool_moves(captured, tokens).unwrap_or_default();
    let mut transitions = mise_transitions(captured);
    for line in &mut transitions {
        let Some(at) = listed.iter().position(|moved| tool(moved) == tool(line)) else {
            continue;
        };
        let moved = listed.remove(at);
        if line.contains(" (none) → ") {
            *line = moved;
        }
    }
    transitions.extend(listed);
    transitions
}

/// The moves a roll made, read from the pool listings taken before and after the upgrade, as
/// `<tool> <old> → <new>` lines in the shape [`mise_transitions`] returns. Empty when no declared
/// tool's active version changed, and `None` when either listing is missing or unreadable, which
/// leaves the caller with what mise said.
///
/// A tool absent before and present after was installed by the roll and is not a move: its first
/// version has nothing to be compared with, and the not-installed check reports the opposite case.
fn pool_moves(captured: &str, tokens: &[String]) -> Option<Vec<String>> {
    let listing = |marker: &str, inner: Option<&str>| -> Option<serde_json::Value> {
        let (_, after) = captured.split_once(marker)?;
        let after = match inner {
            Some(open) => after.trim_start().strip_prefix(open)?,
            None => after,
        };
        serde_json::Deserializer::from_str(after.trim_start())
            .into_iter::<serde_json::Value>()
            .next()?
            .ok()
    };
    let before = listing(MISE_BEFORE_MARKER, None)?;
    let after = listing(MISE_STATE_MARKER, Some("{\"ls\":"))?;
    let active = |doc: &serde_json::Value, key: &str| -> Option<String> {
        doc.get(key)?
            .as_array()?
            .iter()
            .find(|e| {
                e.get("installed").and_then(serde_json::Value::as_bool) == Some(true)
                    && e.get("active").and_then(serde_json::Value::as_bool) != Some(false)
            })?
            .get("version")?
            .as_str()
            .map(crate::sandbox::sanitize)
    };
    let mut moves = Vec::new();
    let mut seen = Vec::new();
    for token in tokens {
        let key = mise_tool_key(token);
        if seen.contains(&key) {
            continue;
        }
        if let (Some(old), Some(new)) = (active(&before, &key), active(&after, &key))
            && old != new
        {
            moves.push(format!("{} {old} → {new}", crate::sandbox::sanitize(&key)));
        }
        seen.push(key);
    }
    Some(moves)
}

/// Whether one `<token> <old> → <new>` transition moved a tool somewhere the two versions do not
/// call forward, and which of the shapes in [`crate::version::Regression`] it was.
///
/// The versions are read off the arrow rather than off a field count: mise writes the token first,
/// and a token carries its backend's own syntax (`aqua:anthropics/claude-code`), so the old version
/// is the last field before the arrow and the new one is everything after it. A line the arrow does
/// not split is not a transition at all, and a pair that says nothing conclusive is not a
/// regression — [`crate::version::regression`] decides which pairs qualify.
fn transition_regression(line: &str) -> Option<crate::version::Regression> {
    let (before, new) = line.split_once(" → ")?;
    let old = before.rsplit(' ').next()?;
    // What mise prints for a tool that had no version.
    if old == "(none)" {
        return None;
    }
    crate::version::regression(old.trim(), new.trim())
}

/// Whether a mise `token` names the app `name` it was rolled for, so the roll line may drop it.
///
/// A group rolls whatever its home equips, which is not always the app's own tool: t3code's home
/// equips `aqua:anthropics/claude-code`, orca-desktop's `opencode`. The token names the app when
/// its last segment, past the backend prefix, the scope or owner and any `[option]` suffix, is the
/// app's name.
fn token_names_app(token: &str, name: &str) -> bool {
    let bare = token.split('[').next().unwrap_or(token);
    let last = bare.rsplit(['/', ':']).next().unwrap_or(bare);
    last == name
}

/// What a roll that exited 0 did not do for the declared tools: those it left uninstalled, and those
/// whose newest version it could not look up. `None` when it did it all. Read from the report
/// [`mise_upgrade_cmd`] prints after the upgrade; an error when that report is missing or unreadable.
///
/// mise answers `All tools are up to date` over a pool that holds nothing, which is what the launch's
/// best-effort equip leaves when a first install fails, and moves nothing for a tool whose registry
/// did not answer. Either way it exits 0, so a clean exit alone would report as current a tool that
/// cannot be installed, or one nobody asked about.
fn shortfall(captured: &str, tokens: &[String]) -> Result<Option<String>, String> {
    let (mut absent, mut unchecked) = (Vec::new(), Vec::new());
    for check in parse_mise_state(captured, tokens)? {
        match check {
            MiseCheck::NotEquipped { tool } => absent.push(tool),
            MiseCheck::Unknown { tool, why } => unchecked.push((tool, why)),
            MiseCheck::Current { .. } | MiseCheck::Behind { .. } => {}
        }
    }
    let mut parts = Vec::new();
    if !absent.is_empty() {
        parts.push(format!("not installed: {}", absent.join(", ")));
    }
    if !unchecked.is_empty() {
        parts.push(unchecked_line(&unchecked));
    }
    Ok((!parts.is_empty()).then(|| parts.join("; ")))
}

/// Whether mise reported nothing to do. mise prints `All tools are up to date` (to stderr) when a
/// roll finds every tool already current, and that line is matched whole: the captured output
/// carries other tools' words too, npm's `up to date, audited <n> packages` for a reinstall that
/// changed nothing among them, and mise has other uses of the phrase. When a version outside the
/// configured range is out, mise prints [`NEWER_OUTSIDE_RANGE`] in place of that line: the tools are
/// as far as their configuration lets them go. Pure — unit-tested against real output.
fn mise_up_to_date(captured: &str) -> bool {
    captured.contains("All tools are up to date") || captured.contains(NEWER_OUTSIDE_RANGE)
}

/// The notice mise prints about a tool whose newest version its configuration does not admit, such
/// as an exact pin. The lines under it name the version held and the one that is out.
const NEWER_OUTSIDE_RANGE: &str =
    "Newer versions are available but do not match the configured version ranges";

/// The name the declared operations' tool pool goes by in the `mise:` roll report.
const TASK_POOL: &str = "task pool";

/// The column the `mise:` roll report aligns its statuses on: the widest of the group names and,
/// when the report has a line for the task pool, of [`TASK_POOL`]. One answer for the roll and its
/// dry run, so every line of either report lands on the same column.
fn report_width(groups: &[MiseGroup], pool: bool) -> usize {
    groups
        .iter()
        .map(|g| g.home.name().chars().count())
        .chain(pool.then_some(TASK_POOL.chars().count()))
        .max()
        .unwrap_or(0)
}

/// One dot-leader-aligned result line for the `mise:` roll report: the group `name`, a run of dots
/// filling toward `width`, then the caller's already-styled `status`. Pure formatting — the dots
/// carry `width - name` + a 3-dot minimum so even the widest name keeps a small gap.
fn roll_line(name: &str, width: usize, status: &str, pal: &crate::style::Palette) -> String {
    let dots = ".".repeat(width.saturating_sub(name.chars().count()) + 3);
    format!(
        "  {}{name}{} {}{dots}{} {status}",
        pal.name, pal.reset, pal.dim, pal.reset
    )
}

/// The one line that closes the `mise:` roll report and answers "which apps changed?": the rolled
/// groups by name, then a parenthesised tally of the rest. Plain text (the caller colours it by
/// outcome); pure, so it is unit-tested. With nothing rolled and nothing wrong it collapses to a
/// single reassuring line rather than "0 apps rolled".
fn mise_roll_recap(
    rolled: &[String],
    not_forward: &[String],
    up_to_date: usize,
    skipped: usize,
    failed: usize,
) -> String {
    let mut tail = Vec::new();
    if up_to_date > 0 {
        tail.push(format!("{up_to_date} up to date"));
    }
    // Named, not just counted, and inside the tally rather than beside the rolled list: these are
    // the groups a user has to look at, and a bare number would send them back to the lines above
    // to find out which.
    if !not_forward.is_empty() {
        tail.push(format!(
            "{} not forward: {}",
            not_forward.len(),
            not_forward.join(", ")
        ));
    }
    if skipped > 0 {
        tail.push(format!("{skipped} skipped"));
    }
    if failed > 0 {
        tail.push(format!("{failed} failed"));
    }
    let tally = if tail.is_empty() {
        String::new()
    } else {
        format!(" ({})", tail.join(", "))
    };

    if rolled.is_empty() {
        if !tail.is_empty() && skipped == 0 && failed == 0 && not_forward.is_empty() {
            format!("all {up_to_date} up to date.")
        } else if tail.is_empty() {
            "nothing to roll.".to_string()
        } else {
            format!("nothing rolled{tally}.")
        }
    } else {
        // No noun: the names are an app's most of the time, but the declared operations' tool pool
        // rolls under this same recap and is not an app. Counting them without naming a kind keeps
        // the line accurate for both rather than mislabelling one.
        format!("{} rolled: {}{tally}.", rolled.len(), rolled.join(", "))
    }
}

mod project_tools;
pub(crate) use project_tools::{app_rolls_project_tools, upgrade_project_tools};

#[cfg(test)]
mod tests;

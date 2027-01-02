//! The sandbox core: a declarative [`spec::SandboxSpec`] and the pure function
//! that turns it into a bubblewrap argv.
//!
//! Security keystone. The Spec is the single description of everything the
//! sandbox exposes; [`argv::to_argv`] adds no exposure of its own and is a pure
//! function of the Spec. So whatever reaches bubblewrap was declared in one
//! place — a security review has a single surface to audit.

// Launch core: the SandboxSpec -> bwrap-argv -> cage pipeline, plus the terminal. Open to the
// crate because `compose` is the one way to turn a spec into a runnable argument list, and the
// storage helper's cage is built outside `sandbox`; everything else in the module is narrower.
pub(crate) mod argv;
// Installing a file so no reader ever sees half of it: temp sibling, then rename.
pub(crate) mod atomicfile;
mod binds;
// Making a directory under a tree the cage can write, with symlinks refused — the rule several
// host-side placements share, stated once.
mod cagedir;
// A launch's own runtime directory bound read-write into its cage: one holder per process, and
// handed over empty and owner-only whatever a predecessor's cage left in it.
mod launchdir;
// Waiting on a cage under a ceiling it cannot outlive — what every host-side runner does when the
// budget runs out, stated once.
mod cagewait;
// The ceiling every host-side accept loop applies to the connections it will serve at once.
pub(crate) mod conncap;
pub(crate) mod deadline;
// Which locks recover from a poisoning panic and which degrade, decided in one place.
mod fhs;
mod launch;
pub(crate) mod locks;
pub(crate) mod memfd;
// Reaches outside `sandbox`: the storage helper's cage names itself with `cage_hostname`, so the
// `sbx-` prefix has one definition rather than a literal per cage.
pub(crate) mod naming;
mod openuri;
// Whether a control socket's peer runs in the supervisor's own PID namespace, which no cage does.
mod caller;
mod peer;
mod pty;
// When a host-side reader takes a control socket's answer to a read as whole: once its `ok` came.
mod reply;
mod smoke;
mod spec;
mod tied;
// What a cage built outside `sandbox` is described with: the storage helper's.
pub(crate) use spec::{Mount, NetPolicy, SandboxSpec, store_tool_mounts};

// Declared operations: a fixed command run in an ephemeral sibling cage with a brokered credential,
// plus the control plane a caller reaches to invoke one and the host-only invocation log.
pub(crate) mod task;
pub(crate) mod task_control;
pub(crate) mod task_shim;
pub(crate) mod taskpool;

// Provisioning & packaging: the nix/mise engines, the package backends, the store.
mod appimage;
mod binary;
#[cfg(test)]
mod catalogue_freshness;
// The wire a broker plugin is driven over: sbx asks about one frame, the plugin answers a verdict.
// Kept apart from the declaration it serves (`crate::plugins::broker`) exactly as the resolver
// runner is kept apart from the manifest it runs.
mod broker;
// The trees a cage writes, and a host socket opened without letting one choose which.
pub(crate) mod broker_control;
mod deb;
pub(crate) mod distro;
pub(crate) mod flake;
pub(crate) mod flake_inline;
mod mise;
mod miseplugin;
pub(crate) mod nixhub;
mod openpgp;
mod packages;
mod prebuilt;
mod projectstore;
mod resolve;
pub(crate) mod written;
// The resolver-plugin runner. Public to the crate for one function only: `sbx plugins info` shows
// where a declared program resolves, and must use the very lookup a launch would.
pub(crate) mod resolver;
mod search;
mod tarball;

// Network egress (Model B): empty netns -> in-cage forwarder -> host MITM proxy.
pub(crate) mod console_control;
mod contract;
pub(crate) mod control;
pub(crate) mod egress;
pub(crate) mod egress_stats;
mod forward;
pub(crate) mod learn;
pub(crate) mod netlearn;
mod netns;
mod nettap;
pub(crate) mod proclearn;
mod proxy;
pub(crate) mod redact;
mod selfcage;

// The observation-lens substrate: the bounded event ring and the per-session control socket the
// filesystem, process and ssh-agent lenses below are each built from.
pub(crate) mod lens;

// Credential brokers: the cage gets the capability, never the secret behind it.
pub(crate) mod sshagent;
pub(crate) mod sshagent_control;

// The signer-plugin runner: what authenticating one outbound request looks like, asked of a plugin
// that holds nothing and reaches nothing, plus the record of what it answered.
pub(crate) mod signer;
pub(crate) mod signer_control;

// The rules a running session is given, which the network's and the programs' planes both take.
pub(crate) mod given;

// In-cage enforcement: seccomp denylist, cgroup limits, exec policy.
pub(crate) mod cgroup;
pub(crate) mod proc_control;
pub(crate) mod proc_enforce;
pub(crate) mod seccomp;

// Filesystem observability.
pub(crate) mod fs_control;
pub(crate) mod fs_watch;
// `pub(crate)` for `sbx test fs`, which answers with the launch's own expansion rather than a
// second reading of the same table.
pub(crate) mod fsmask;
mod maskkeeper;
mod spelling;

// Desktop / GUI holes: Wayland, GPU, audio, the D-Bus portal, theme/notifications.
mod audio;
mod catrust;
mod fonts;
mod gpu;
mod guidata;
// Public to the crate for the guest check only: `sbx upgrade self` names the remedy the Lima guest
// offers when it cannot replace a binary that provisioning installed.
pub(crate) mod lima_mac;
mod notify_relay;
mod notify_sink;
pub(crate) mod portal;
mod theme_relay;
mod wsl;

// Session lifecycle & introspection.
mod attach;
// What a tree occupies extent by extent, for the reports that ask what removing it frees.
pub(crate) mod extents;
pub(crate) mod gc;
pub(crate) mod inspect;
mod observe_feed;
// The `sbx projects` verb: the per-project runtime trees, listed, shown and reaped. Kept apart from
// `launch` because it shares no state with the launch pipeline — it reads and removes the durable
// tree a launch leaves behind, and never builds one.
mod projects;

pub(crate) use appimage::{
    AppImageUpgrade, pinned_hashes as appimage_pinned_hashes, upgrade_project as upgrade_appimage,
    withheld as withheld_appimage_packages,
};
pub(crate) use binary::{
    BinaryUpgrade, pinned_hashes as binary_pinned_hashes, upgrade_project as upgrade_binary,
    withheld as withheld_binary_packages,
};
pub(crate) use cagedir::is_dir_beneath;

pub(crate) use attach::members;
pub(crate) use binds::{
    DEFAULT_ZONE, dir_as_entered, project_id, project_identity, structural_nesting_warning,
    unestablishable_bind_warning,
};
pub(crate) use cgroup::{LimitReport, probe as resource_limits};
pub(crate) use contract::CONTRACT_SUMMARY_INCAGE;
pub(crate) use deb::{
    DebUpgrade, pinned_hashes as deb_pinned_hashes, upgrade_project as upgrade_deb,
    withheld as withheld_deb_packages,
};
pub(crate) use distro::unpack::main as run_unpack;
pub(crate) use flake::{
    FlakeUpgrade, pinned_revs as flake_pinned_revs, upgrade as upgrade_flake,
    withheld as withheld_flake_packages,
};
pub(crate) use gc::{
    AppProjectLocks, InstalledApp, PrunedVersion, SIZE_CAVEAT, Swept, Taken, ToolSpecs, TreeUsage,
    app_trees, classify_tree, directory_at, drop_home_entries, human_bytes, human_bytes_read,
    installed_app_homes, lock_app_projects, mise_tool_specs, project_mise_tool_specs,
    prune_app_tools, prune_stale_versions, purge_app_homes, read_marker, reset_home, tree_usage,
    tree_usage_parts, unreadable,
};
pub(crate) use launch::{
    Brokered, CredentialProbe, Learned, OBSERVE_FEED_ABSENT, RollMode, SessionHeader,
    announced_session, app, app_rolls_project_tools, attach, away_from_the_terminal,
    detach_log_path, distro_lock_path, effective_lock_target, end_session, gc, logged_pids,
    logged_sessions, parse_session_header, run, run_mise, shell_quote, stop,
    superseded_reclaimable_hint, unread_broker_secrets, upgrade_mise_packages,
    upgrade_project_tools, upgrade_provision_steps,
};
#[cfg(test)]
pub(crate) use launch::{Launched, session_header};
pub(crate) use learn::Synthesis;
pub(crate) use maskkeeper::run_keeper;
pub(crate) use naming::cage_name;
pub(crate) use netlearn::Granularity as NetGranularity;
pub(crate) use netns::{run_holder, run_probe};
pub(crate) use nettap::{CaptureSupport, probe_capture, run_tap};
pub(crate) use nixhub::{ToolUpgrade, current_system, parse_nix_tools, upgrade_tools};
/// The one way a value the cage chose is made fit for a line-based wire or a terminal. Re-exported
/// because the host-side process view (`sbx proc ls`) renders the same argv the exec feed does, from
/// outside this module, and a second definition of the rule is how the two would come to disagree.
pub(crate) use observe_feed::{SANITIZED_CHARS, sanitize};
/// The `flake:` references a set of packages rides, withheld ones dropped. Re-exported for the
/// same reason as its `mise:` sibling below: `sbx upgrade`'s closing note asks which apps a
/// replaced flake pin repointed, and it must ask the selection the roll actually makes rather than
/// a lookalike — an inline `[flakes.<name>]` is advanced by no roll at all *because* this is what
/// the `flake:` roll selects. The guard that pins that asserts it against this function too.
pub(crate) use packages::flake_packages;
/// The `mise:` tokens a set of packages equips, untrusted ones withheld. Re-exported so `sbx
/// upgrade --app` can ask the same question the roll asks rather than a lookalike of its own.
pub(crate) use packages::mise_packages;

/// Who holds the client's end of a loopback connection, for the server that has to ask.
pub(crate) use caller::uid_of_client;
pub(crate) use mise::FILE_ENV_KEYS as MISE_FILE_ENV_KEYS;
pub(crate) use prebuilt::prefetch_file;
/// The one outcome type the three prebuilt backends share. `DebUpgrade` and its siblings are
/// aliases of it, so a caller matching on outcomes names the variants through this — a `use` path
/// resolves through modules, and an alias is not one.
pub(crate) use prebuilt::{Upgrade as PrebuiltUpgrade, shown_key as shown_prebuilt_key};
pub(crate) use proclearn::Granularity as ProcGranularity;
pub(crate) use projects::{
    projects_list, projects_rm, projects_show, rm_apply as projects_rm_apply,
};
pub(crate) use projectstore::PROJECT_MARKER;
#[cfg(test)]
pub(crate) use projectstore::hold_project_store;

/// Every socket sbx names under `data_dir` for the process `pid`, each by the function that names
/// it where it is bound, at its widest: with a broker named `broker`, the last port there is, and
/// the last invocation of a task written in five digits. The data directory is capped for them
/// ([`crate::store::Layout`]). The bus of a portal is its daemon's to bind, under a shorter name.
#[cfg(test)]
pub(crate) fn sockets_under(
    data_dir: &std::path::Path,
    pid: u32,
    broker: &str,
) -> Vec<std::path::PathBuf> {
    let last = task::instance(99_999);
    let forwards = forward::forward_dir(data_dir).join(forward::dir_name(pid));
    let mut all = vec![
        proc_enforce::notif_socket(data_dir, pid, ""),
        proc_enforce::notif_socket(data_dir, pid, &last),
        proc_control::proc_control_socket(data_dir, pid),
        fs_control::fs_control_socket(data_dir, pid),
        broker::host_socket(data_dir, broker, pid),
        broker_control::broker_control_socket(data_dir, pid),
        signer_control::signer_control_socket(data_dir, pid),
        sshagent_control::agent_socket(data_dir, pid),
        sshagent_control::agent_control_socket(data_dir, pid),
        lens::control_socket(&console_control::console_control_dir(data_dir), pid),
        task_control::cage_socket(data_dir, pid),
        task_control::log_socket(data_dir, pid),
        forwards.join(forward::socket_name(u16::MAX)),
    ];
    for instance in ["", &last] {
        all.extend(egress::sockets(data_dir, pid, instance));
    }
    all
}

/// The lock a launch still setting up, an `sbx upgrade` step or a collection holds under a data
/// directory, for `sbx storage`, which moves the whole of it.
pub(crate) use projectstore::lock_in_use;
pub(crate) use projectstore::reflink_verdict;
/// The store lock a writer of a lock in a project's tree holds, shared, and its type
/// ([`crate::store::hold_lock_for_write`]).
pub(crate) use projectstore::{ProjectStoreLock, hold_store_of_lock};
/// The `flock` a lock file's guard is taken with, owner-only and closed on exec, saying what it
/// waits for. Re-exported for the channel locks' writer guard
/// ([`crate::store::hold_lock_for_write`]), so the two take their turns one way, and without its
/// wait for the sweep of a tool store ([`crate::storage::sweep_tool_store`]).
pub(crate) use projectstore::{flock_at, try_flock_at};
pub(crate) use proxy::child::main as run_proxy;
pub(crate) use proxy::{
    AddrRefusal, ServedRequest, builtin_allow_rules, folded_header_name, header_name_eq,
    ip_refusal, names_exact_host, one_writer_a_header, reason_in_words, refused_target,
    rule_destination, rule_for, served_request, union_with_builtin,
};
/// A terminal held by sbx for a program it runs, for the web console, whose page is that terminal.
pub(crate) use pty::{
    columns as terminal_columns, on_its_own_terminal, pair as terminal_pair,
    resize as resize_terminal,
};
pub(crate) use search::run as search;
/// The running build's path as the kernel resolves it for the process that asks. Re-exported so
/// `sbx doctor` runs its capture probe through the same image a launch does, not through a path
/// that names nothing once the binary has been replaced.
pub(crate) use selfcage::RUNNING as SELF_EXE;
pub(crate) use smoke::run as smoke;
pub(crate) use tarball::{
    TarballUpgrade, pinned_hashes as tarball_pinned_hashes, upgrade_project as upgrade_tarball,
    withheld as withheld_tarball_packages,
};
pub(crate) use wsl::host_is_wsl;

/// The cage variables sbx sets itself to point a client at a channel it stands up: the ssh-agent
/// socket, the audio socket, the session bus, and the Wayland socket with the directory it is
/// found in. Each is taken from the module that sets it, so the list and the launch cannot drift
/// apart. A broker plugin's `cage_env` may not claim one ([`crate::plugins`]): it would put its own
/// socket where sbx's channel belongs, and the client would never know it was talking to something
/// else.
pub(crate) const CHANNEL_ENV_KEYS: &[&str] = &[
    sshagent::AUTH_SOCK_ENV,
    audio::SERVER_ENV,
    portal::BUS_ADDRESS_ENV,
    launch::WAYLAND_DISPLAY_ENV,
    launch::RUNTIME_DIR_ENV,
];

/// What a launch of `cfg` stops on while it prepares the cage, of what `cfg` alone tells: packages
/// two of which would root at one place, a host port two forwards claim, a variable whose value
/// holds a NUL byte. Each is the launch's own check, so what is said here is what it would say.
///
/// The rest of what stops a launch there, a source that does not resolve or a port another program
/// holds, is only known by trying.
pub(crate) fn foreseen_refusals(cfg: &crate::config::Resolved) -> Vec<String> {
    let ports = forward::relays(&cfg.network).then(|| forward::claimed_twice(&cfg.forward));
    let env = cfg.env.iter();
    packages::refused_by_name(&cfg.packages)
        .into_iter()
        .chain(ports.flatten())
        .chain(env.filter_map(|(key, value)| argv::holds_nul(key, value)))
        .collect()
}

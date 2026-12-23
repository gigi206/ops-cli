//! The sources of the config binds and of the directories held above them and above the project,
//! held open from the launch to the cage, and the check the cage runs on every held source before
//! anything else: these, the project's shared mise pool and the mountpoint pins laid over the home
//! ([`super::held_sources`]).
//!
//! A held source is mounted from its descriptor ([`super::super::spec::HeldSource`]), and bwrap
//! looks up where that object is as it sets the cage up and mounts that path. From 0.10.0 it then
//! checks that what it mounted is the object; Ubuntu 24.04's backport of the option to 0.9.0 does
//! not, so there a parent swapped between that look-up and the mount goes unnoticed. The cage closes
//! that gap from the inside: its first act compares what each held source's path shows with what
//! the launch held, and runs nothing on a difference.

use std::ffi::OsString;
use std::path::Path;

use super::super::spec::{HeldSource, SandboxSpec};

/// Hold each config-declared bind's source open by `O_PATH`, every link on its path refused, for
/// bubblewrap to mount from the descriptor ([`HeldSource`]).
///
/// The paths were canonicalised when the config was read, so a link found on one now is a component
/// replaced since, and the launch is refused rather than the bind dropped: a read-only bind left out
/// can leave the read-write bind it sits in writable beneath it, and a bind the user declared that
/// silently goes missing is a launch that runs on something other than what was asked.
pub(crate) fn hold_bind_sources(binds: &[crate::config::Bind]) -> Result<Vec<HeldSource>, String> {
    binds
        .iter()
        .map(|b| {
            hold_unlinked(&b.path).map_err(|e| {
                format!(
                    "cannot hold the bind source {}: {e}. It was resolved when the config was \
                     read, so a component of its path has been replaced or removed since",
                    crate::diag::visible_path(&b.path)
                )
            })
        })
        .collect()
}

/// Hold each directory laid over itself above the project or a config bind
/// ([`crate::config::held_parents`]) the way [`hold_bind_sources`] holds a bind's source.
///
/// Each lies in a read-write bind, which a cage running beside this launch may write too. Mounted
/// by its path, one that cage replaced with a link would put what the link names in this cage,
/// read-write. The paths are those above a canonical one, so a link found on one now was put there
/// since.
pub(crate) fn hold_parents(parents: &[crate::config::Bind]) -> Result<Vec<HeldSource>, String> {
    parents
        .iter()
        .map(|b| {
            hold_unlinked(&b.path).map_err(|e| {
                format!(
                    "cannot hold {}, a directory above the project or a bind that a read-write bind \
                     lets the cage write: {e}. The path was resolved when the launch started, so a \
                     component of it has been replaced or removed since",
                    crate::diag::visible_path(&b.path)
                )
            })
        })
        .collect()
}

/// Hold what is at the absolute `path`, a link at any component of it refused.
fn hold_unlinked(path: &Path) -> std::io::Result<HeldSource> {
    let rel = path.strip_prefix("/").unwrap_or(path);
    super::super::cagedir::hold_entry_beneath(Path::new("/"), rel)
        .map(|fd| HeldSource::new(path.to_path_buf(), fd))
}

/// The script [`held_source_check`] runs. Its arguments, in order: the `stat` to run, the number of
/// sources, then for each its path, that path as a refusal writes it
/// ([`crate::diag::visible_path`]) and the identity held for it, then the command. The refusal
/// names the bind in that written form, so a line break or an escape in a configured path neither
/// starts a line of its own on the cage's stderr nor reaches the terminal.
///
/// Everything it reads arrives as an argument, so a path from the config is data and never syntax.
/// A path that cannot be read is a difference like any other, and is reported as nothing readable
/// rather than in `stat`'s words: those quote the path again, and GNU `stat` under a UTF-8 locale
/// leaves a reordering character in it as it is.
const CHECK: &str = r#"sbx_stat=$1; sbx_n=$2; shift 2
while [ "$sbx_n" -gt 0 ]; do
  sbx_found=$("$sbx_stat" -c %d:%i -- "$1" 2>/dev/null) || sbx_found='nothing readable'
  if [ "$sbx_found" != "$3" ]; then
    printf 'sbx: the bind at %s is not the source the launch opened (found %s, opened %s), %s\n' \
      "$2" "$sbx_found" "$3" 'so the command was not run' >&2
    exit 125
  fi
  shift 3
  sbx_n=$((sbx_n - 1))
done
exec -- "$@"
"#;

/// The argument list that has the cage check, before it runs its command, that each held source it
/// sees is the object the launch held: empty when the cage sees none.
///
/// It compares the device and inode `stat` reports at the source's path inside the cage with those
/// of the held descriptor, which is what bwrap 0.10.0 and later compare once they have mounted it.
/// The check detects a swap and does not prevent one: a parent replaced while bwrap set the cage up
/// still lands its target there, and the cage exits 125 with the bind named instead of running
/// anything on it. It runs on every bwrap that is handed the descriptors, those that check for
/// themselves included, so the one code path is the one every launch exercises.
///
/// It runs ahead of every wrap the launch composed, so nothing in the cage starts on a mount it has
/// not checked, and it `exec`s the command, which keeps the pid, the signals and the exit status the
/// command would have had. The names it sets are sbx's own (`sbx_…`): one the cage's environment
/// carries is exported, so the command would receive the check's value of it. The shell is started with `-p`, which skips the startup file `BASH_ENV`
/// names and the functions the environment exports: a trusted config may set either, and both would
/// run before the check. They still reach the command, in the environment it inherits. `stat` is
/// run by absolute path from the same coreutils as `env_bin`, whose store path the launch pins
/// read-only, like every program a preamble runs before the cage is filtered.
///
/// The sources checked are the ones the cage sees ([`SandboxSpec::seen_held_sources`]): one mounted
/// and then covered by a later mount would compare that mount and refuse a launch that is sound.
pub(crate) fn held_source_check(
    shell: &Path,
    env_bin: &Path,
    spec: &SandboxSpec,
) -> Result<Vec<OsString>, String> {
    let seen = spec.seen_held_sources();
    if seen.is_empty() {
        return Ok(Vec::new());
    }
    let mut argv = vec![
        shell.as_os_str().to_owned(),
        OsString::from("-p"),
        OsString::from("-c"),
        OsString::from(CHECK),
        // `$0`, a label: the arguments the script reads follow it.
        OsString::from("sbx-bind-check"),
        env_bin.with_file_name("stat").into_os_string(),
        OsString::from(seen.len().to_string()),
    ];
    for held in &seen {
        let identity = held
            .identity()
            .map_err(|e| unreadable_held_source(held.path(), &e))?;
        argv.push(held.dest().as_os_str().to_owned());
        argv.push(OsString::from(crate::diag::visible_path(held.dest())));
        argv.push(OsString::from(identity));
    }
    Ok(argv)
}

/// The refusal [`held_source_check`] gives when it cannot read the identity of a source it holds.
/// The path is written the way [`crate::diag::visible_path`] writes it, as in every refusal here:
/// it is a config's, or lies under sbx's data directory.
pub(super) fn unreadable_held_source(path: &Path, e: &std::io::Error) -> String {
    format!(
        "cannot read the bind source {} it holds: {e}",
        crate::diag::visible_path(path)
    )
}

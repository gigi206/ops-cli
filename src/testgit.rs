// The environment a test hands to the host's git, one definition shared by the unit tests and the
// integration tests.
//
// This file is **included**, not linked, for the reason `testroot.rs` gives: the integration tests
// are separate crates and cannot see into the binary, so `src/testutil.rs` and `tests/common`
// `include!` this text.

/// Hold the host's git that a test starts, directly or through sbx, to the repository's own
/// configuration and what its command line gives it.
///
/// sbx asks the host's git what it reads in a project's repository, and a fixture builds that
/// repository with the same git. Both read more than the repository: a global configuration found
/// through the inherited `HOME` or `XDG_CONFIG_HOME`, the system one, and every `GIT_*` variable
/// of the environment. A `core.hooksPath` among them turns a path of the project read-only, a
/// `commit.gpgSign` fails every commit a fixture makes, and the `GIT_DIR` git exports to the
/// hooks it runs sends a fixture's `git init` and `git config` to the repository it names. A test
/// would then pass, fail or write according to the configuration of whoever runs the suite.
///
/// Every inherited `GIT_*` variable is removed, by prefix so that one a later git adds goes too,
/// and both configuration files then name `/dev/null`: the removal comes first, since it would
/// otherwise take an inherited `GIT_CONFIG_GLOBAL` and the pin with it. `HOME` stays inherited,
/// since a `~` in a bind expands against it. A test that wants a configuration sets it
/// afterwards, since [`std::process::Command::env`] keeps the last value.
pub fn pin_host_git(cmd: &mut std::process::Command) -> &mut std::process::Command {
    pin_host_git_over(cmd, std::env::vars_os())
}

/// [`pin_host_git`] over an explicit parent environment, so a test can hand it the variables a git
/// hook or a shell would export.
pub fn pin_host_git_over(
    cmd: &mut std::process::Command,
    parent: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> &mut std::process::Command {
    use std::os::unix::ffi::OsStrExt as _;
    for (key, _) in parent {
        if key.as_bytes().starts_with(b"GIT_") {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
}

/// The `git` a fixture builds its repository with, held as [`pin_host_git`] says, and from the
/// `git/ignore` and `git/attributes` of the person as well: git reads the two under
/// `XDG_CONFIG_HOME` whatever its configuration files are, and a fixture that commits what they
/// ignore would leave it out. A command that starts sbx is given a configuration directory of its
/// own, so only this one takes the variable away.
///
/// A fixture that commits names its identity on the command line or in the environment, since the
/// configuration it is held from supplies none. Even `git --version` reads that configuration, and
/// one git cannot parse would answer that git is absent.
pub fn git() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    pin_host_git(&mut cmd).env("XDG_CONFIG_HOME", "/dev/null");
    cmd
}

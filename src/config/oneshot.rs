//! What the override flags of one launch come to, told before anything starts: what they grant over
//! the configuration they are laid on, and why the launch would refuse them.
//!
//! The configuration is folded in the order a launch folds it, and by the same functions: the app
//! onto the baseline ([`launched_config`]), then the override over both.

use std::path::Path;

use super::grants::{Grant, grants};
use super::load;
use super::overrides::{CliOverrides, collect};
use super::view::{apply_one_shot, launched_config};

/// What the override flags of one launch come to.
pub(crate) struct OneShot {
    /// Why the launch would stop, which it does before it has started anything.
    pub(crate) refused: Vec<String>,
    /// What it would say, and go on: an entry it sets aside, a flag that does nothing.
    pub(crate) notes: Vec<String>,
    /// What the launch is given that the configuration alone does not give it.
    pub(crate) grants: Vec<Grant>,
}

/// Lay `cli` on what a launch of `app`, or of a command without one, resolves in `cwd`. `None` when
/// no app has that name.
pub(crate) fn one_shot(cwd: &Path, app: Option<&str>, cli: &CliOverrides) -> Option<OneShot> {
    // The launch is of one app: what the others get is not its doing.
    let (baseline, apps, _) = load(cwd).taken_apart();
    let mut plain = match app {
        Some(name) => launched_config(&baseline, apps.get(name)?, None),
        None => baseline,
    };
    plain.warnings.clear();
    let mut told = OneShot {
        refused: Vec::new(),
        notes: Vec::new(),
        grants: Vec::new(),
    };
    // The variables of the environment weigh on the launch with the flags or without them.
    let mut before = plain.clone();
    apply_one_shot(&mut before, cwd, &CliOverrides::default());
    let over = match collect(cli) {
        Ok(over) => over,
        Err(why) => {
            told.refused.push(why);
            return Some(told);
        }
    };
    told.notes.extend(over.notices().iter().cloned());
    let mut after = plain;
    told.refused
        .extend(after.apply_override_channel(&over).err());
    if let Err(why) = after.apply_override(over, Some(cwd)) {
        told.refused.extend(why);
    }
    told.notes.append(&mut after.warnings);
    if told.refused.is_empty() {
        told.grants = grants(before, after);
    }
    Some(told)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{EnvVar, TmpDir, env_lock};

    fn flags(given: &[(&str, &str)]) -> CliOverrides {
        let mut cli = CliOverrides::default();
        for (flag, value) in given {
            cli.values_of(flag).expect(flag).push((*value).into());
        }
        cli
    }

    /// A project of its own with an app of the user's, `body` being the profile.
    fn told(body: &str, app: Option<&str>, given: &[(&str, &str)]) -> Option<OneShot> {
        let _env = env_lock();
        let tmp = TmpDir::new();
        let _home = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let _state = EnvVar::set("XDG_STATE_HOME", tmp.path().join("state"));
        // The flags alone are asked about, not what whoever runs the suite has exported.
        let _ambient = crate::config::overrides::VARIABLES.map(EnvVar::unset);
        let apps = tmp.path().join("sbx/apps");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join("demo.toml"), body).unwrap();
        let project = tmp.path().join("shop");
        std::fs::create_dir(&project).unwrap();
        one_shot(&project, app, &flags(given))
    }

    #[test]
    fn what_the_flags_open_past_the_app_is_told() {
        let body = "cmd = [\"demo\"]\n[network]\nmode = \"deny\"\nallow = [\"api.test\"]\n";
        let once = told(body, Some("demo"), &[("--net", "shared"), ("--env", "A=b")]).unwrap();
        assert_eq!(once.refused, Vec::<String>::new());
        assert!(
            once.grants.iter().any(|g| g.field == "network"),
            "{:?}",
            once.grants
        );
        // What the app has already is not given to it by the flags.
        let same = told(body, Some("demo"), &[("--env", "A=b")]).unwrap();
        assert!(
            same.grants.iter().all(|g| g.field != "network"),
            "{:?}",
            same.grants
        );
        assert!(told(body, Some("other"), &[]).is_none());
    }

    #[test]
    fn what_stops_the_launch_is_told_and_opens_nothing() {
        for (flag, value) in [
            ("--gui", "windowed"),
            ("--limit", "tasks_max"),
            ("--config", "[network"),
            ("--nixpkgs", "not a ref"),
        ] {
            let once = told(
                "cmd = [\"demo\"]\n",
                None,
                &[(flag, value), ("--bind", "/")],
            )
            .unwrap();
            assert!(!once.refused.is_empty(), "{flag}={value} was taken");
            assert!(once.grants.is_empty(), "{flag}={value}: {:?}", once.grants);
        }
        let noted = told("cmd = [\"demo\"]\n", None, &[("--seccomp", "no_such_call")]).unwrap();
        assert!(noted.refused.is_empty() && !noted.notes.is_empty());
    }
}

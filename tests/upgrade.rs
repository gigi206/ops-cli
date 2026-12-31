//! Integration tests for `sbx upgrade`, exercising the built binary end to end.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use std::path::Path;
use std::process::Command;

/// The built binary, with the global config and the trust store isolated by the shared
/// [`common::isolated_sbx`].
///
/// Without it, `sbx upgrade` reads the developer's own `~/.config/sbx` and rolls every app declared
/// there: each launches a cage in the fixture project, provisions that project's packages, and the
/// suite then measures that machine's catalogue — and its network — rather than the one package the
/// test declares. A test that needs a config or a trust store of its own sets the variable again,
/// and that later value is the one the command keeps.
fn sbx() -> Command {
    common::isolated_sbx("upgrade-")
}

#[test]
fn upgrade_rejects_an_unknown_target() {
    // The target is parsed before anything else, so this needs neither nix nor a data
    // directory.
    let out = sbx()
        .args(["upgrade", "bogus"])
        .output()
        .expect("spawn sbx upgrade");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown upgrade target"),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A `--project` that names no directory is refused by its path, and the path is the one typed: a
/// line break in it is written out rather than starting a line that reads as sbx's.
#[test]
fn a_refused_project_path_is_named_written_out() {
    let tmp = TmpDir::prefixed("upgrade", "lfproj");
    let forged = "sbx: note: forged";
    let file = tmp.join(format!("file\n{forged}"));
    std::fs::write(&file, b"").unwrap();
    let mut failed = Vec::new();
    for (path, phrase) in [
        (file, "--project is not a directory"),
        (tmp.join(format!("absent\n{forged}")), "--project"),
    ] {
        let out = sbx()
            .arg("upgrade")
            .arg("--project")
            .arg(&path)
            .output()
            .expect("spawn sbx upgrade");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.code() != Some(2)
            || !err.contains(phrase)
            || err.lines().any(|line| line.starts_with(forged))
        {
            failed.push(err);
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// `upgrade self` on a build from source is refused before anything is read or fetched, and a
/// selector beside `self` is a usage error, judged earlier still. Neither needs nix, a data
/// directory or the network: the data directory given here does not exist, and stays so.
#[test]
fn upgrade_self_refuses_a_build_from_source_and_a_selector() {
    // A stamped build would go on to fetch its release and replace this very binary, which is not
    // a test; only a release build is stamped, and it runs no integration suite.
    if option_env!("SBX_RELEASE_TAG").is_some() {
        skip_incapable!("skipping upgrade self refusal: this build is stamped with a release");
        return;
    }
    let tmp = TmpDir::new("upgrade-self");
    let data = tmp.path().join("data");
    let run = |args: &[&str]| {
        sbx()
            .args(args)
            .env("SBX_DATA_DIR", &data)
            .output()
            .expect("spawn sbx upgrade self")
    };

    let out = run(&["upgrade", "self"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
    assert!(stderr.contains("built from source"), "stderr:\n{stderr}");
    assert!(out.stdout.is_empty(), "nothing is reported as done");

    for args in [
        &["upgrade", "self", "--app", "demo-app"][..],
        &["upgrade", "--project", ".", "self"][..],
    ] {
        let out = run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("takes neither --app nor --project"),
            "{args:?}: {stderr}"
        );
    }
    assert!(!data.exists(), "the refusals created the data directory");
}

/// Whether `log` carries one of the refusals `sbx upgrade` gives before it rolls anything: no usable
/// nix, or a data directory sbx refused or found no base for. Each is the host's failure rather than
/// the roll's.
///
/// Each is read off its own sentence, not off "cannot upgrade" alone: a roll that ran and failed
/// says "cannot upgrade the nixpkgs channel: …" or "cannot upgrade the mise engine: …", and taking
/// either for a host that cannot roll skips the very failure the test is there to catch.
fn refused_before_any_roll(log: &str) -> bool {
    log.contains("— cannot upgrade. See `sbx doctor`.")
        || log.contains("sbx: cannot go on without the data directory refused above.")
        || log.contains("sbx: cannot resolve the data directory")
}

/// Leave a resolution test whose `sbx upgrade` failed, and not on a download: skipped when the host
/// refused to roll at all, or when GitHub's API quota is spent, since every reference these tests
/// resolve goes through it; failed otherwise. A host that can roll and has quota, and still cannot
/// resolve what it declares, has found a regression, which is what [`common::metadata_fetch_fault`] calls a
/// `flake:` reference answered with a 404.
fn leave_a_failed_resolution(what: &str, log: &str) {
    if refused_before_any_roll(log) {
        skip_incapable!("skipping {what}: {log}");
    } else if !common::github_api_has_quota() {
        skip_unreachable!(
            "skipping {what}: github's api quota is spent, and the references resolve through it \
             ({log})"
        );
    } else {
        panic!("{what} failed, and not on a download:\n{log}");
    }
}

/// The revision the per-project flake lock records for `reference`, if any. The lock lives under
/// the single project's directory; each line is `<reference>\t<rev>\t<locked-ref>`.
fn flake_lock_rev(data: &Path, reference: &str) -> Option<String> {
    let projects = data.join("sbx").join("projects");
    for entry in std::fs::read_dir(&projects).ok()?.flatten() {
        let lock = entry.path().join("flake-packages.lock");
        if let Ok(text) = std::fs::read_to_string(&lock) {
            for line in text.lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.first() == Some(&reference) {
                    return parts.get(1).map(|s| s.to_string());
                }
            }
        }
    }
    None
}

#[test]
fn upgrade_flake_pins_and_locks_a_declared_flake_package() {
    // A real resolution of a declared `flake:` package: the `flake:` half of `sbx upgrade` resolves
    // the floating
    // reference to its current immutable revision with `nix flake metadata` and writes the
    // per-project flake lock — a host-side lock rewrite (the new pin builds in-cage at the next
    // launch). Teeth: the lock records a 40-hex revision for the declared reference, and a second
    // run moments later re-resolves to the *same* revision ("unchanged" — idempotent). Needs nix
    // and the network (github); skipped (not failed) where the resolution cannot run.
    let data = TmpDir::new("upg");
    let proj = TmpDir::new("upg");
    let state = TmpDir::new("upg");
    let reference = "github:numtide/flake-utils";
    std::fs::write(
        proj.path().join(".sbx.toml"),
        format!("[packages]\nfutil = \"flake:{reference}\"\n"),
    )
    .unwrap();

    // The flake package is a trusted-only field, so the project must be trusted to be rolled.
    let trusted = sbx()
        .args(["trust", "--yes", ".sbx.toml"])
        .current_dir(proj.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx trust");
    assert!(
        trusted.status.success(),
        "sbx trust failed: {}",
        String::from_utf8_lossy(&trusted.stderr)
    );

    let run = || {
        sbx()
            .args(["upgrade"])
            .current_dir(proj.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .output()
            .expect("spawn sbx upgrade")
    };

    // The flake roll reports a reference that failed to resolve on standard output, and the
    // channel's failure goes to standard error, so both are read, the way the skip always quoted
    // them.
    let logged = || {
        let mut out = run();
        out.stderr.extend_from_slice(&out.stdout);
        out
    };
    let first = match common::probe_with(logged, common::metadata_fetch_fault) {
        common::Probe::Ran(first) => first,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping flake upgrade resolution: a resolution failed on a download, twice ({})",
                why
            );
            return;
        }
        common::Probe::Incapable(log) => {
            leave_a_failed_resolution("flake upgrade resolution", &log);
            return;
        }
    };
    let log = String::from_utf8_lossy(&first.stderr).into_owned();
    // A roll that exits 0 has resolved every reference it declares. One reported as failed under a
    // clean exit is a failure that a script reading the status never sees.
    assert!(
        !log.contains("re-resolve failed"),
        "a roll that exits 0 must report no failed resolution:\n{log}"
    );
    assert!(
        String::from_utf8_lossy(&first.stdout).contains("newly pinned"),
        "a first resolution must pin the flake package:\n{log}"
    );

    let rev1 = flake_lock_rev(data.path(), reference)
        .expect("the flake lock must record a revision for the declared reference");
    assert!(
        rev1.len() == 40 && rev1.bytes().all(|b| b.is_ascii_hexdigit()),
        "the lock revision must be 40-hex, got {rev1}"
    );

    // `sbx config show` surfaces the pin the upgrade just wrote — host-side, no nix, no network.
    // This is the make-or-break for the display: the lock key the upgrade wrote must be the
    // locator the view looks up by, or no rev would ever show. The project is trusted, so the
    // flake package is admitted (not withheld).
    let shown = sbx()
        .args(["config", "show"])
        .current_dir(proj.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .output()
        .expect("spawn sbx config show");
    assert!(
        shown.status.success(),
        "sbx config show failed: {}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let out = String::from_utf8_lossy(&shown.stdout);
    let short = &rev1[..7];
    assert!(
        out.contains(&format!("futil -> flake:{reference}"))
            && out.contains(&format!("@ {short}"))
            && out.contains("pinned"),
        "sbx config show must display the pinned flake revision {short}:\n{out}"
    );

    // A second upgrade moments later resolves the same HEAD — an idempotent no-op. It asks the
    // network again, so a download that fails it skips the test as the first one's does.
    let again = match common::probe_with(logged, common::metadata_fetch_fault) {
        common::Probe::Ran(again) => again,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping the repeat flake upgrade: a resolution failed on a download, twice ({})",
                why
            );
            return;
        }
        common::Probe::Incapable(log) => panic!("a repeat flake upgrade failed:\n{log}"),
    };
    assert!(
        String::from_utf8_lossy(&again.stdout).contains("unchanged"),
        "a repeat flake upgrade should be unchanged:\n{}",
        String::from_utf8_lossy(&again.stdout)
    );
    assert_eq!(
        flake_lock_rev(data.path(), reference).unwrap(),
        rev1,
        "an idempotent re-resolution keeps the same revision"
    );
}

#[test]
fn upgrade_resolves_and_locks_the_default_channel() {
    // A real resolution of the rolling channel: needs nix and the network. Skipped
    // (not failed) where the first `sbx upgrade` cannot run.
    let data = TmpDir::new("upg");
    let proj = TmpDir::new("upg");
    let run = || {
        sbx()
            .args(["upgrade", "nix"])
            .current_dir(proj.path())
            .env("XDG_DATA_HOME", data.path())
            .output()
            .expect("spawn sbx upgrade")
    };

    let first = match common::probe_with(&run, common::metadata_fetch_fault) {
        common::Probe::Ran(first) => first,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping upgrade resolution: the channel's resolution failed on a download, \
                 twice ({})",
                why
            );
            return;
        }
        common::Probe::Incapable(stderr) => {
            leave_a_failed_resolution("upgrade resolution", &stderr);
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("channel"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("first pin"),
        "a first resolution must say so:\n{stdout}"
    );
    // the first resolution writes the global lock
    assert!(
        data.path().join("sbx/nixpkgs.lock").is_file(),
        "upgrade must write the global lock"
    );

    // A second upgrade moments later finds the same channel HEAD — an explicit no-op. It asks the
    // network again, so a download that fails it skips the test as the first one's does.
    let again = match common::probe_with(&run, common::metadata_fetch_fault) {
        common::Probe::Ran(again) => again,
        common::Probe::Unreachable(why) => {
            skip_unreachable!(
                "skipping the repeat upgrade: the channel's resolution failed on a download, \
                 twice ({})",
                why
            );
            return;
        }
        common::Probe::Incapable(log) => panic!("a repeat upgrade failed:\n{log}"),
    };
    assert!(
        String::from_utf8_lossy(&again.stdout).contains("already at the latest"),
        "a repeat upgrade should be a no-op:\n{}",
        String::from_utf8_lossy(&again.stdout)
    );

    // Offline, nix answers the channel from the cache the two upgrades above filled, and exits 0
    // on it. The upgrade says the channel could not be checked, not that it is current, and fails.
    let dead = "http://127.0.0.1:9";
    let offline = sbx()
        .args(["upgrade", "nix"])
        .current_dir(proj.path())
        .env("XDG_DATA_HOME", data.path())
        .env("https_proxy", dead)
        .env("http_proxy", dead)
        .env("all_proxy", dead)
        .output()
        .expect("spawn sbx upgrade");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&offline.stderr),
        String::from_utf8_lossy(&offline.stdout)
    );
    assert!(
        !offline.status.success()
            && log.contains(
                "could not be checked: nix could not reach the source and answered from its cache"
            )
            && !log.contains("already at the latest"),
        "an offline upgrade must fail as unchecked:\n{log}"
    );
}

/// A 40-hex revision with an uppercase digit is not rolled as a branch. Nix reads it as the
/// revision it names, so resolving it through nix and reporting it rolled would treat a pin as a
/// tracked channel: it is refused, the lowercase spelling named, and nix is never asked about it. A
/// fake nix stands in, so no network is needed, and `--dry-run` writes no lock.
#[test]
fn an_uppercase_revision_is_refused_not_rolled_as_a_branch() {
    let (bin, home, config, data, state, proj) = (
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
    );
    let nix = resolving_nix(bin.path());
    let log = bin.path().join("nix.log");
    let upper = "9AE611A455B90CF061D8F332B977E387BDA8E1CA";
    std::fs::create_dir_all(config.path().join("sbx")).unwrap();
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        format!("nixpkgs = \"{upper}\"\n"),
    )
    .unwrap();
    let out = sbx()
        .args(["upgrade", "nix", "--dry-run"])
        .current_dir(proj.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", state.path())
        .env("SBX_NIX_BIN", &nix)
        .env("FAKE_NIX_LOG", &log)
        .output()
        .expect("spawn sbx upgrade");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Asked for the default channel in its place, so the stand-in is what answered.
    let asked = std::fs::read_to_string(&log).expect("the stand-in nix was asked");
    assert!(asked.contains("flake metadata"), "{asked}\n{stderr}");
    assert_eq!(out.status.code(), Some(0), "{stderr}{stdout}");
    assert!(
        !asked.contains(upper),
        "nix was asked to resolve the pin as a branch:\n{asked}\n{stdout}"
    );
    assert!(
        stderr.contains(&format!("ignoring malformed nixpkgs source `{upper}`"))
            && stderr.contains("in lowercase"),
        "the value is not refused with its lowercase spelling named:\n{stderr}{stdout}"
    );
}

/// Write an app profile at `<config>/sbx/apps/<name>.toml` — an imported profile, trusted by
/// location, so its packages are admitted without a trust gate standing in the way.
fn write_profile(config_home: &Path, name: &str, body: &str) {
    let dir = config_home.join("sbx/apps");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.toml")), body).unwrap();
}

fn app_upgrade(config: &Path, data: &Path, proj: &Path, name: &str) -> std::process::Output {
    sbx()
        .args(["app", "upgrade", name])
        .current_dir(proj)
        .env("XDG_CONFIG_HOME", config)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx app upgrade")
}

/// A narrowed roll reaches every backend the app rides, and reaches nothing else.
///
/// A `deb:` package is pinned in a lock that belongs to the project, and the roll of one app attempts
/// it all the same. What it must not touch is the rest of what belongs to the project: the mise
/// engine, the pool of the tasks' tools and the distribution image. The configuration declares the
/// last two, and a roll that is not narrowed is run beside this one to say all three: a word the
/// report never carries would be missing from either.
///
/// A stand-in resolves the channels, and neither address answers, so nothing is downloaded.
#[test]
fn a_narrowed_roll_reaches_the_app_s_backends_and_no_project_wide_work() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    let bin = TmpDir::new("upg");
    let nix = resolving_nix(bin.path());
    let roll = |args: &[&str]| {
        let out = sbx()
            .args(args)
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .env("SBX_NIX_BIN", &nix)
            .env("FAKE_NIX_LOG", bin.path().join("nix.log"))
            .output()
            .expect("spawn sbx");
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        (out.status.code(), log)
    };
    write_profile(
        config.path(),
        "reader",
        "cmd = [\"reader\"]\n\
         [packages]\n\
         reader = \"deb:https://example.invalid/reader.deb\"\n",
    );
    std::fs::write(
        config.path().join("sbx/sbx.toml"),
        "[distro]\nfrom = \"oci:registry.invalid/base:1\"\n\n\
         [task.lint]\ncmd = [\"true\"]\npackages = [\"mise:aqua:demo/tool\"]\n",
    )
    .unwrap();
    // The image is named by its reference: the registry does not resolve, and the line that says so
    // is all the report has of it.
    let project_wide = ["mise engine", "task pool", "oci:registry.invalid/base:1"];
    let (_, whole) = roll(&["upgrade", "--dry-run"]);
    for said in project_wide {
        assert!(
            whole.contains(said),
            "a roll of everything names {said}:\n{whole}"
        );
    }

    let (code, log) = roll(&["app", "upgrade", "reader"]);
    // The `deb:` roll ran: the invalid URL cannot resolve, and the line that says so IS the proof
    // that the backend was attempted rather than named. A routing answer, or a roll that left the
    // app's package out, prints the group's heading and no such line.
    assert!(
        log.contains("deb:https://example.invalid/reader.deb: re-resolve failed"),
        "the app's own backend must be rolled, not named:\n{log}"
    );
    assert_eq!(
        code,
        Some(1),
        "a resolution that failed fails the roll:\n{log}"
    );
    // And nothing project-wide announced itself, there or in the dry run, which is the one of the two
    // that names the pool on every host: rolling it takes a cage, and the stand-in builds none.
    let (code, dry) = roll(&["app", "upgrade", "reader", "--dry-run"]);
    assert_eq!(code, Some(0), "{dry}");
    let log = format!("{log}{dry}");
    for widened in project_wide {
        assert!(
            !log.contains(widened),
            "a roll narrowed to one app must not do project-wide work ({widened}):\n{log}"
        );
    }
}

/// The two refusals a name can earn, each with its own answer and its own exit code.
#[test]
fn app_upgrade_refuses_a_name_that_is_not_a_launchable_app() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    write_profile(config.path(), "ghost", "[packages]\nx = \"nix:hello\"\n");

    // A name no app carries — the typo, pointed at the listing.
    let unknown = app_upgrade(config.path(), data.path(), proj.path(), "nope");
    assert_eq!(unknown.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("no app named `nope`"), "{stderr}");
    assert!(stderr.contains("sbx app ls"), "{stderr}");
    // The verb names itself, not the channel command it shares the sentence with.
    assert!(stderr.contains("sbx: app upgrade:"), "{stderr}");

    // An app with no command never launches, so there is no cage to roll anything in.
    let dead = app_upgrade(config.path(), data.path(), proj.path(), "ghost");
    assert_eq!(dead.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&dead.stderr);
    assert!(stderr.contains("declares no command"), "{stderr}");
}

/// An app that declares nothing at all is refused with the reason, rather than printing a header
/// and exiting 0, which would read as a roll that happened.
///
/// It used to be the second shape: a note and a clean exit, because the verb's job was to route and
/// routing an app that declares nothing is still an answer. Now the verb rolls, so naming an app
/// with nothing to roll is a usage error, and it joins the other three selector refusals at exit 2
/// instead of being the one that reported success.
#[test]
fn app_upgrade_refuses_an_app_that_declares_nothing_to_advance() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    write_profile(config.path(), "bare", "cmd = [\"bare\"]\n");

    let out = app_upgrade(config.path(), data.path(), proj.path(), "bare");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{stderr}");
    assert!(
        stderr.contains("no packages and no install step"),
        "{stderr}"
    );
    // The way out is the project roll, which is the one that can still advance the cage this app
    // launches in.
    assert!(stderr.contains("sbx upgrade"), "{stderr}");
}

/// The selector refusals are reached without a usable data directory, and the roll is not.
///
/// The property this pins used to be the opposite one: a routing answer did not depend on the
/// store, so it stayed whole against a directory sbx refuses. The verb rolls now, so it needs the
/// store like every other roll, and the honest statement is where the line falls. A name that
/// cannot be rolled is still answered from the config alone, which is what keeps a typo from being
/// reported as a broken installation.
#[test]
fn a_name_is_refused_without_a_store_and_the_roll_needs_one() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    write_profile(
        config.path(),
        "reader",
        "cmd = [\"reader\"]\n[packages]\nreader = \"nix:hello\"\n",
    );
    // Past the 74-byte cap the socket paths impose.
    let long = data.path().join("d".repeat(80));
    std::fs::create_dir_all(&long).unwrap();

    let run = |args: &[&str]| {
        sbx()
            .args(args)
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", &long)
            .output()
            .expect("spawn sbx")
    };

    // The fixture really is over the cap: a verb that needs the store says so.
    let control = run(&["app", "ls"]);
    assert!(
        String::from_utf8_lossy(&control.stderr).contains("data directory"),
        "the fixture must actually trip the length cap; stderr:\n{}",
        String::from_utf8_lossy(&control.stderr)
    );

    // A name no app carries is answered from the config, whatever the store's state.
    let typo = run(&["app", "upgrade", "nope"]);
    assert_eq!(typo.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&typo.stderr).contains("no app named `nope`"),
        "stderr:\n{}",
        String::from_utf8_lossy(&typo.stderr)
    );

    // The roll itself cannot start, and says which prerequisite is missing rather than reporting a
    // clean roll of nothing.
    let out = run(&["app", "upgrade", "reader"]);
    assert_ne!(out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("data directory"),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `sbx upgrade <target> --app <name>` against the fixture's homes, with its output as one log.
fn narrowed_roll(
    config: &Path,
    data: &Path,
    proj: &Path,
    target: &str,
    name: &str,
) -> (std::process::Output, String) {
    let out = sbx()
        .args(["upgrade", target, "--app", name])
        .current_dir(proj)
        .env("XDG_CONFIG_HOME", config)
        .env("XDG_DATA_HOME", data)
        .output()
        .expect("spawn sbx upgrade");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    (out, log)
}

/// Make the channel lock of the app `name` unreadable: a directory where the file goes. A roll
/// cage's preparation reads that lock before it resolves any channel, so it fails there, on a host
/// that can sandbox, without fetching anything.
fn break_app_lock(data: &Path, name: &str) {
    std::fs::create_dir_all(data.join(format!("sbx/apps/{name}/nixpkgs.lock"))).unwrap();
}

/// A `mise:` roll whose preparation fails on a host that can sandbox has failed: it names the
/// group, and the upgrade exits non-zero. Reporting "no usable sandbox" and exiting 0 would send the
/// user to `sbx doctor` for a lock `sbx doctor` says nothing about, and tell a script the roll had
/// succeeded.
#[test]
fn a_mise_roll_whose_preparation_fails_is_a_failure_not_a_missing_sandbox() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    write_profile(
        config.path(),
        "reader",
        "cmd = [\"reader\"]\n[packages]\ntool = \"mise:aqua:demo/tool\"\n",
    );
    break_app_lock(data.path(), "reader");

    let (out, log) = narrowed_roll(config.path(), data.path(), proj.path(), "mise", "reader");
    // A host with no nix or no usable data directory stops before any roll, one with no sandbox
    // before any preparation ("the sandbox cannot run"): neither is the case under test.
    if refused_before_any_roll(&log) || log.contains("the sandbox cannot run") {
        skip_incapable!("skipping the failed-preparation roll: {log}");
        return;
    }
    assert!(
        log.contains("nixpkgs.lock") && log.contains("failed to prepare"),
        "the group must fail on the lock it could not read:\n{log}"
    );
    assert!(
        !log.contains("no usable sandbox"),
        "a host that can sandbox must not be reported as one that cannot:\n{log}"
    );
    assert_eq!(out.status.code(), Some(1), "{log}");
}

/// A `resolve` command whose sandbox could not be prepared is reported with what failed, here the
/// lock of the channel its tools come from, and not as a host with no sandbox.
#[test]
fn a_resolve_command_whose_sandbox_cannot_be_prepared_names_what_failed() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    write_profile(
        config.path(),
        "reader",
        "cmd = [\"reader\"]\n[packages]\ntool = \"tarball:resolve\"\n\
         [tarball.tool]\nresolve = [\"echo\", \"https://example.com/tool.tar.gz\"]\n",
    );
    std::fs::create_dir_all(data.path().join("sbx/nixpkgs.lock")).unwrap();

    // Nothing is fetched: the channels are resolved by a `nix` of the test's own.
    let bin = TmpDir::new("nixb");
    let out = sbx()
        .args(["upgrade", "--app", "reader"])
        .current_dir(proj.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env("SBX_NIX_BIN", resolving_nix(bin.path()))
        .env("FAKE_NIX_LOG", bin.path().join("asked"))
        .output()
        .expect("spawn sbx upgrade");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // A host with no nix or no usable data directory stops before any roll, and one with no
    // bubblewrap before any lock: neither is the case under test.
    if refused_before_any_roll(&log) || log.contains("bubblewrap (the sandbox engine)") {
        skip_incapable!("skipping the unprepared resolve command: {log}");
        return;
    }
    let said = log
        .lines()
        .find(|line| line.contains("its resolve command runs in"))
        .unwrap_or_else(|| panic!("no reason is given:\n{log}"));
    assert!(said.contains("nixpkgs.lock"), "{log}");
    assert!(!log.contains("no usable sandbox"), "{log}");
    assert_eq!(out.status.code(), Some(1), "{log}");
}

/// A `nix` stand-in that resolves every reference to a revision of its own, derived from the
/// reference, and appends its arguments to the file `FAKE_NIX_LOG` names: which channel a roll
/// wrote is then read off its lock, with no network.
fn resolving_nix(dir: &Path) -> std::path::PathBuf {
    let nix = dir.join("nix");
    let script = r#"#!/bin/sh
echo "$*" >> "$FAKE_NIX_LOG"
for last; do :; done
rev=$(printf %s "$last" | sha1sum | cut -c1-40)
case "$*" in
*"flake metadata"*--json*) printf '{"revision":"%s","url":"%s/%s"}\n' "$rev" "$last" "$rev" ;;
*"flake metadata"*) printf 'Resolved URL:  %s\nRevision:      %s\n' "$last" "$rev" ;;
*) echo "nix (Nix) 2.34.0" ;;
esac
"#;
    // Written by a child shell, so no descriptor open on it is held across another test's exec.
    let written = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
        ])
        .arg(script)
        .arg(&nix)
        .status()
        .expect("spawn /bin/sh");
    assert!(written.success());
    nix
}

/// The tools a project's mise file names through nix are looked up by a roll, on the host and on
/// the network, once the project is trusted, and not before: a repository just cloned chooses
/// neither what is asked nor what is locked. The same project, approved, is the control that they
/// are.
#[test]
fn a_projects_nix_tools_are_rolled_only_once_it_is_trusted() {
    let (bin, home, config, data, state, proj) = (
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
        TmpDir::new("upg"),
    );
    let nix = resolving_nix(bin.path());
    let log = bin.path().join("nix.log");
    // A mise file is read beside a project config alone, which may be empty.
    std::fs::write(proj.path().join(".sbx.toml"), "").unwrap();
    std::fs::write(
        proj.path().join("mise.toml"),
        "[tools]\n\"nix:jq\" = \"latest\"\n",
    )
    .unwrap();
    let sbx = |args: &[&str]| {
        let _ = std::fs::remove_file(&log);
        let out = sbx()
            .args(args)
            .current_dir(proj.path())
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .env("XDG_STATE_HOME", state.path())
            .env("SBX_NIX_BIN", &nix)
            .env("FAKE_NIX_LOG", &log)
            .output()
            .expect("spawn sbx");
        let asked = std::fs::read_to_string(&log).unwrap_or_default();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        (out.status.code(), said, asked)
    };
    let looked_up = |asked: &str| asked.contains("/v2/pkg?name=jq");
    let locked = || {
        locks_under(data.path())
            .into_keys()
            .any(|name| name.ends_with("tools.lock"))
    };

    let (code, said, asked) = sbx(&["upgrade", "mise"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("its `nix:` tools are not rolled"), "{said}");
    assert!(!looked_up(&asked), "{asked}");
    assert!(!locked(), "{:?}", locks_under(data.path()));

    let (code, said, _) = sbx(&["trust", "--yes"]);
    assert_eq!(code, Some(0), "{said}");
    // The stand-in answers no package, so the lookup is all there is to see of the roll.
    let (_, said, asked) = sbx(&["upgrade", "mise"]);
    assert!(looked_up(&asked), "{asked}\n{said}");
}

/// Every lock under `data`, by its path there and the source its first line names.
fn locks_under(data: &Path) -> std::collections::BTreeMap<String, String> {
    let mut found = std::collections::BTreeMap::new();
    let mut dirs = vec![data.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "lock") {
                let name = path.strip_prefix(data).unwrap().display().to_string();
                // The project's own directory is named after its path, which a test does not choose.
                let name = match name.strip_prefix("sbx/projects/") {
                    Some(rest) => format!("project/{}", rest.split_once('/').unwrap().1),
                    None => name.trim_start_matches("sbx/").to_string(),
                };
                let body = std::fs::read_to_string(&path).unwrap_or_default();
                if !body.is_empty() {
                    found.insert(name, body);
                }
            }
        }
    }
    found
}

/// A roll leaves alone each channel that a configuration it could not take decides, and rolls the
/// others: a global config that cannot be read, a project one that cannot, or a project changed
/// since it was trusted. Resolved without that layer, the global channel would be locked on the
/// default source, or the machine's global lock rewritten for a project that pins its own, and the
/// pins of the packages the layer declares dropped as no longer declared.
///
/// Each row holds the whole of what the roll wrote, so a channel rolled by mistake shows as well as
/// one left out. The rows with nothing set aside are the witnesses: the same command, rolling.
#[test]
fn a_roll_leaves_alone_what_a_configuration_set_aside_decides() {
    let bin = TmpDir::new("nixb");
    let nix = resolving_nix(bin.path());
    let good = "nixpkgs = \"nixos-24.11\"\n[packages]\ntool = \"flake:github:demo/tool\"\n";
    let pin = "nixpkgs = \"nixos-25.05\"\n";
    // Which layer is set aside, and how: the global config, the project one, and what is added to
    // each once the project is trusted.
    let states = [
        ("nothing", None, "", ""),
        ("nothing, a project that pins", Some(pin), "", ""),
        ("the global config", None, "[[[\n", ""),
        (
            "the global config, a project that pins",
            Some(pin),
            "[[[\n",
            "",
        ),
        ("the project config", Some(pin), "", "[[[\n"),
        ("a changed project", Some(pin), "", "# changed\n"),
    ];
    let (global, project, engine, app) = (
        "nixpkgs.lock",
        "project/nixpkgs.lock",
        "mise-engine.lock",
        "apps/demo/nixpkgs.lock",
    );
    let (old, pinned) = ("nixos-24.11", "nixos-25.05");
    // Per command and state: the exit code, whether a channel is said to be left alone, and every
    // lock written with the source it holds. An app inherits a project's pin, so there is no
    // revision of its own to roll under one, whatever the global config says.
    type Cell<'a> = (i32, bool, &'a [(&'a str, &'a str)]);
    let rows: [(&[&str], [Cell; 6]); 4] = [
        (
            &["upgrade", "nix"],
            [
                (0, false, &[(global, old)]),
                (0, false, &[(project, pinned)]),
                (1, true, &[]),
                (0, false, &[(project, pinned)]),
                (1, true, &[]),
                (1, true, &[]),
            ],
        ),
        (
            &["upgrade", "mise"],
            [
                (0, false, &[(engine, old)]),
                (0, false, &[(engine, old)]),
                (1, true, &[]),
                (1, true, &[]),
                (1, true, &[(engine, old)]),
                (1, true, &[(engine, old)]),
            ],
        ),
        (
            &["upgrade", "nix", "--app", "demo"],
            [
                (0, false, &[(app, old)]),
                (1, false, &[]),
                (1, true, &[]),
                (1, false, &[]),
                (1, true, &[]),
                (1, true, &[]),
            ],
        ),
        (
            &["upgrade", "nix", "--dry-run"],
            [
                (0, false, &[]),
                (0, false, &[]),
                (1, true, &[]),
                (0, false, &[]),
                (1, true, &[]),
                (1, true, &[]),
            ],
        ),
    ];
    let mut wrong = Vec::new();
    for (args, per_state) in rows {
        for ((state, body, after_global, after_project), (code, held, expected)) in
            states.into_iter().zip(per_state)
        {
            let (config, data, proj) = (TmpDir::new("upc"), TmpDir::new("upd"), TmpDir::new("upp"));
            let log = config.path().join("nix.log");
            let run = |args: &[&str]| {
                sbx()
                    .args(args)
                    .current_dir(proj.path())
                    .env("XDG_CONFIG_HOME", config.path())
                    .env("XDG_DATA_HOME", data.path())
                    .env("XDG_STATE_HOME", config.path().join("state"))
                    .env("SBX_NIX_BIN", &nix)
                    .env("FAKE_NIX_LOG", &log)
                    .output()
                    .expect("spawn sbx")
            };
            write_profile(config.path(), "demo", "cmd = [\"demo\"]\n");
            if let Some(body) = body {
                let file = proj.path().join(".sbx.toml");
                std::fs::write(&file, body).unwrap();
                let trusted = run(&["trust", "--yes", ".sbx.toml"]);
                assert!(trusted.status.success(), "{trusted:?}");
                std::fs::write(&file, format!("{body}{after_project}")).unwrap();
            }
            let global_file = config.path().join("sbx/sbx.toml");
            std::fs::write(&global_file, format!("{good}{after_global}")).unwrap();
            let _ = std::fs::remove_file(&log);

            let out = run(args);
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            let locks = locks_under(data.path());
            let written: Vec<(&str, bool)> = locks
                .iter()
                .map(|(name, body)| {
                    let source = expected.iter().find(|(n, _)| n == name).map(|(_, s)| *s);
                    (name.as_str(), source.is_some_and(|s| body.contains(s)))
                })
                .collect();
            if written.len() != expected.len()
                || written.iter().any(|(_, right)| !right)
                || out.status.code() != Some(code)
                || held != said.contains("not rolled")
            {
                wrong.push(format!(
                    "{args:?}, set aside: {state}: exit {:?}, locks {locks:?}, expected \
                     {expected:?} and {code}\n{said}",
                    out.status.code()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A roll of everything one app rides, in a project that pins `nixpkgs`: the app inherits the pin, so
/// it has no base revision of its own to roll, and that is said without failing the roll of the
/// rest. `nix` asked for that revision alone, and is refused. Neither touches the project's lock.
#[test]
fn a_roll_of_one_app_under_a_project_pin_rolls_the_rest_of_it() {
    let tools = TmpDir::new("upt");
    let nix = resolving_nix(tools.path());
    let mut wrong = Vec::new();
    for (args, code, refused, applied) in [
        (&["app", "upgrade", "demo"][..], 0, false, true),
        (&["upgrade", "--app", "demo"], 0, false, true),
        (&["app", "upgrade", "demo", "-n"], 0, false, false),
        // Riding the pinned channel alone, an app has no other work: the note is then the answer.
        (&["app", "upgrade", "based"], 0, false, false),
        (&["upgrade", "nix", "--app", "demo"], 1, true, false),
    ] {
        let (config, data, proj) = (TmpDir::new("upc"), TmpDir::new("upd"), TmpDir::new("upp"));
        let run = |args: &[&str]| {
            sbx()
                .args(args)
                .current_dir(proj.path())
                .env("XDG_CONFIG_HOME", config.path())
                .env("XDG_DATA_HOME", data.path())
                .env("XDG_STATE_HOME", config.path().join("state"))
                .env("SBX_NIX_BIN", &nix)
                .env("FAKE_NIX_LOG", config.path().join("nix.log"))
                .output()
                .expect("spawn sbx")
        };
        write_profile(
            config.path(),
            "demo",
            "cmd = [\"demo\"]\n[packages]\ntool = \"flake:github:example/tool\"\n",
        );
        write_profile(
            config.path(),
            "based",
            "cmd = [\"based\"]\n[packages]\ntool = \"nix:hello\"\n",
        );
        std::fs::write(proj.path().join(".sbx.toml"), "nixpkgs = \"nixos-25.05\"\n").unwrap();
        let trusted = run(&["trust", "--yes", ".sbx.toml"]);
        assert!(trusted.status.success(), "{trusted:?}");

        let out = run(args);
        let said = String::from_utf8_lossy(&out.stderr);
        let locks = locks_under(data.path());
        let rolled = locks.len() == 1
            && locks
                .iter()
                .all(|(name, body)| name.contains("flake") && body.contains("github:example/tool"));
        if out.status.code() != Some(code)
            || refused != said.contains("there is no app-only revision")
            || refused == said.contains("its base revision is the project's")
            || (if applied { !rolled } else { !locks.is_empty() })
        {
            wrong.push(format!(
                "{args:?}: exit {:?}, locks {locks:?}\n{said}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A roll that names no app installs nothing in the home of one whose launch is refused, since the
/// restriction that could not be applied would not hold there: it says so and why, and only of that
/// app. The pins of both are in the project's lock, and roll.
#[test]
fn a_roll_that_names_no_app_says_whose_home_it_leaves_as_it_is() {
    let tools = TmpDir::new("upt");
    let nix = resolving_nix(tools.path());
    let (config, data, proj) = (TmpDir::new("upc"), TmpDir::new("upd"), TmpDir::new("upp"));
    let profile = |tool: &str, rest: &str| {
        format!("cmd = [\"run\"]\n[packages]\ntool = \"flake:github:example/{tool}\"\n{rest}")
    };
    write_profile(config.path(), "sound", &profile("sound", ""));
    write_profile(
        config.path(),
        "held",
        &profile("held", "[fs]\ndeny = [\"../x\"]\n"),
    );
    let out = sbx()
        .arg("upgrade")
        .current_dir(proj.path())
        .env("XDG_CONFIG_HOME", config.path())
        .env("XDG_DATA_HOME", data.path())
        .env("XDG_STATE_HOME", config.path().join("state"))
        .env("SBX_NIX_BIN", &nix)
        .env("FAKE_NIX_LOG", config.path().join("nix.log"))
        .output()
        .expect("spawn sbx upgrade");
    let said = String::from_utf8_lossy(&out.stderr);
    let locks = format!("{:?}", locks_under(data.path()));
    assert_eq!(out.status.code(), Some(0), "{said}{locks}");
    assert!(
        said.contains(
            "app `held` is refused at launch, so the roll installs nothing in its home: "
        ) && said.contains("../x"),
        "{said}"
    );
    assert!(!said.contains("app `sound`"), "{said}");
    assert!(
        locks.contains("example/sound") && locks.contains("example/held"),
        "{said}{locks}"
    );
}

/// The pins of the packages a global config declares survive a roll run while that config cannot be
/// read: read as declaring none, they would be dropped as no longer declared, and the next launch
/// would pin whatever is newest.
#[test]
fn a_roll_keeps_the_pins_of_packages_an_unread_config_declares() {
    let bin = TmpDir::new("nixb");
    let nix = resolving_nix(bin.path());
    let (config, data, proj) = (TmpDir::new("upc"), TmpDir::new("upd"), TmpDir::new("upp"));
    let file = config.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let good = "[packages]\ntool = \"flake:github:demo/tool\"\n";
    let roll = |global: String| {
        std::fs::write(&file, global).unwrap();
        let out = sbx()
            .arg("upgrade")
            .current_dir(proj.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_DATA_HOME", data.path())
            .env("SBX_NIX_BIN", &nix)
            .env("FAKE_NIX_LOG", config.path().join("nix.log"))
            .output()
            .expect("spawn sbx upgrade");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), said, locks_under(data.path()))
    };
    let (code, said, pinned) = roll(good.to_string());
    assert_eq!(code, Some(0), "{said}");
    assert!(
        pinned
            .values()
            .any(|lock| lock.contains("github:demo/tool")),
        "the package is pinned to begin with: {pinned:?}\n{said}"
    );
    let (code, said, after) = roll(format!("{good}[[[\n"));
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(after, pinned, "{said}");
}

/// The install-step roll, the same way: a preparation that fails on a host that can sandbox fails
/// the app it was made for.
#[test]
fn an_install_roll_whose_preparation_fails_is_a_failure_not_a_missing_sandbox() {
    let (config, data, proj) = (TmpDir::new("upg"), TmpDir::new("upg"), TmpDir::new("upg"));
    let bundles = config.path().join("sbx/bundles");
    std::fs::create_dir_all(&bundles).unwrap();
    std::fs::write(
        bundles.join("finish.toml"),
        "provision = [\"bash\", \"-c\", \"true\"]\n",
    )
    .unwrap();
    write_profile(
        config.path(),
        "installer",
        "cmd = [\"installer\"]\nuse = [\"finish\"]\n",
    );
    break_app_lock(data.path(), "installer");

    let (out, log) = narrowed_roll(
        config.path(),
        data.path(),
        proj.path(),
        "provision",
        "installer",
    );
    // A host with no nix or no usable data directory stops before any roll, one with no sandbox
    // before any preparation ("the sandbox cannot run"): neither is the case under test.
    if refused_before_any_roll(&log) || log.contains("the sandbox cannot run") {
        skip_incapable!("skipping the failed-preparation install roll: {log}");
        return;
    }
    assert!(
        log.contains("nixpkgs.lock") && log.contains("failed to prepare"),
        "the app must fail on the lock it could not read:\n{log}"
    );
    assert!(
        !log.contains("no usable sandbox"),
        "a host that can sandbox must not be reported as one that cannot:\n{log}"
    );
    assert_eq!(out.status.code(), Some(1), "{log}");
}

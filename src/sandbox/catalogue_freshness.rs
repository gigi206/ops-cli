//! Asks every shipped profile's vendor whether the package it names can still be resolved.
//!
//! **The problem this exists for.** A shipped profile can name a package its vendor no longer
//! publishes: a `deb:github:<owner>/<repo>` source resolves through the latest release's `.deb`
//! asset for the host's architecture, and a vendor that stops attaching assets leaves the app
//! impossible to launch or upgrade. Nothing else in this repository asks a vendor anything: the `every_shipped_*` guards
//! read files, and a file cannot say that the thing it points at is gone.
//!
//! **Why it cannot live in the ordinary suite.** Every check here is a network call to a third
//! party. `cargo test` runs offline, on contributors' machines and in a hosted job that has no
//! business being red because a vendor is having an afternoon. So the vendor check is inert unless
//! `SBX_CATALOGUE_CHECK=1` arms it, and a scheduled run is what arms it — the same shape
//! `test-cage` uses for capability skips, with `skip_unreachable!` because no runner setting makes
//! a vendor dependable.
//!
//! **What a failure means, and what it does not.** A vendor being briefly unreachable fails this
//! run. That is accepted rather than papered over: retrying until green would hide exactly the
//! outage that matters, and the finding here is durable by nature — a vendor that stopped
//! publishing stays stopped. Read a red as "go look", not as "the tree is broken".
//!
//! **What it checks.** The four resolutions that answer "can this package still be found":
//! `github:` prebuilt locators (an asset for this architecture in the latest release), `deb:apt:`
//! indexes (still served, and naming a `.deb` for this architecture that is served too),
//! `<backend>:resolve` commands (they still print a URL, and it is served), and `mise:` specs (mise
//! still names a version). The last needs a mise, which the scheduled run provides through
//! `SBX_CATALOGUE_MISE`; without one those specs are reported **unchecked**, never as passing, and
//! so are the locators that name no vendor to ask ([`Check::NotAsked`]). A locator of any other
//! form fails the ordinary suite until it is given a check, or a reason to have none.
//!
//! **What calibrated it, and it was not a fabricated mutation.** The first armed run reported
//! exactly two packages broken — `amp` and `deepseek-harness` — and nothing else, out of the
//! catalogue's fifty-eight resolutions. Both were real, both had been found by hand hours earlier,
//! and the run reproduced them from the profiles alone. It also exposed a fault of its own: it asked
//! mise the bare question where the cage asks an exempted one, so it would have kept calling those
//! two broken after they were fixed. The `mise:` arm now sets the same
//! `accepts_fresh_releases` exemption the launch sets, and the run is green on all fifty-eight.
//!
//! **What it does not check, measured on the day it was written.** Three of the seven apps broken
//! that day would have survived this module. `deepseek-harness`, `sigit` and `reasonix` resolved
//! their version perfectly and failed at *install*; `junie` and `openfox` resolved and installed and
//! failed at *launch*. Only launching an app catches those, and launching 71 of them is a different
//! run with a different budget. This module answers one question, and the prose above is what keeps
//! its green from being read as a wider one.

use std::collections::BTreeMap;
use std::process::Command;

use crate::config::schema;

/// One thing to ask a vendor about: where it was declared, and what to ask.
#[derive(Debug)]
enum Check {
    /// A `deb:github:<owner>/<repo>` or `appimage:github:…` locator: the latest release must carry
    /// an asset for this architecture.
    GithubAsset { repo: String, ext: &'static str },
    /// A `deb:apt:<index>` locator: the index must still be served, and the `.deb` a launch would
    /// take from it as well.
    AptIndex { declared: String },
    /// A `<backend>:resolve` command: it must still print a URL, and that URL must be served.
    Resolver { argv: Vec<String> },
    /// A `mise:` token: mise must still name a version for it.
    ///
    /// `fresh` carries the layer's `accepts_fresh_releases` verdict for this package, because the
    /// question to ask is the **cage's**, not a bare one: a package the cage exempts from mise's
    /// freshness delay resolves under that exemption and nowhere else. Asking without it reports a
    /// working app as broken, which is how this arm was written the first time.
    MiseSpec { token: String, fresh: bool },
    /// A locator this run asks no vendor about, and why.
    NotAsked { locator: String, why: &'static str },
}

/// The check the package `name`, declared as `locator`, implies: `None` for a `<backend>:resolve`,
/// whose command is read from its own table. An error for a form no arm knows, so a backend added
/// to the catalogue is never passed over without a word.
fn check_of(name: &str, locator: &str, fresh: bool) -> Result<Option<Check>, String> {
    let github = |repo: &str, ext| Check::GithubAsset {
        repo: repo.to_string(),
        ext,
    };
    let not_asked = |why| Check::NotAsked {
        locator: locator.to_string(),
        why,
    };
    let (backend, rest) = locator.split_once(':').unwrap_or((locator, ""));
    Ok(Some(match (backend, rest) {
        ("deb" | "appimage" | "tarball" | "binary", "resolve") => return Ok(None),
        ("mise", token) => Check::MiseSpec {
            token: token.to_string(),
            fresh,
        },
        ("nix", _) => not_asked("an attribute of the pinned nixpkgs, which no vendor serves"),
        ("flake", _) => not_asked("a flake, which only nix resolves"),
        ("deb", rest) if let Some(repo) = rest.strip_prefix("github:") => github(repo, ".deb"),
        ("appimage", rest) if let Some(repo) = rest.strip_prefix("github:") => {
            github(repo, ".appimage")
        }
        ("deb", rest) if let Some(index) = rest.strip_prefix("apt:") => Check::AptIndex {
            declared: index.to_string(),
        },
        _ => {
            return Err(format!(
                "`{name} = \"{locator}\"` has no freshness check: give its form one, or a reason \
                 to have none"
            ));
        }
    }))
}

/// Every check the shipped catalogue implies, keyed by the profile that declares it.
fn shipped_checks() -> Vec<(String, Check)> {
    let mut out = Vec::new();
    for dir in ["examples/bundle", "examples/app"] {
        // The catalogue's own walk: loud on an entry it cannot read, so a profile cannot drop out
        // of the run in silence.
        for path in crate::config::catalogue_tests::shipped_files(dir) {
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            let raw = schema::parse(&std::fs::read(&path).expect("read the profile"))
                .unwrap_or_else(|e| panic!("{} does not parse: {e}", path.display()));
            // A bundle file carries its declarations under `[bundle.<name>]`; an app profile
            // carries them at the root. Both are read, because both ship packages.
            let (packages, resolvers, exempt) = match raw.bundle.get(&stem) {
                Some(b) => (
                    b.packages.clone(),
                    vec![&b.deb, &b.appimage, &b.tarball, &b.binary],
                    b.accepts_fresh_releases.clone(),
                ),
                None => (
                    raw.packages.clone(),
                    vec![&raw.deb, &raw.appimage, &raw.tarball, &raw.binary],
                    raw.accepts_fresh_releases.clone(),
                ),
            };
            for (name, locator) in &packages {
                let check = check_of(name, locator, exempt.contains(name))
                    .unwrap_or_else(|why| panic!("{}: {why}", path.display()));
                out.extend(check.map(|check| (stem.clone(), check)));
            }
            for table in resolvers {
                for entry in table.values() {
                    if !entry.resolve.is_empty() {
                        out.push((
                            stem.clone(),
                            Check::Resolver {
                                argv: entry.resolve.clone(),
                            },
                        ));
                    }
                }
            }
        }
    }
    out
}

/// What a command that exited 0 printed: its standard output, and the start of its standard error.
///
/// The error stream is kept on success too. A resolver piping `curl -fsSL` into `jq` exits 0 when
/// the download fails, since `jq` reads an empty input and the shell has no `pipefail`: its output
/// is empty, and the cause is on its error stream alone.
struct Said {
    out: String,
    err: String,
}

/// Run `argv`, capturing what it prints, with a bound so a hung vendor does not hang the run.
fn run(argv: &[String]) -> Result<Said, String> {
    run_with(argv, &[])
}

/// The same, with environment the cage would have set for this call.
fn run_with(argv: &[String], env: &[(&str, &str)]) -> Result<Said, String> {
    run_fed(argv, env, "")
}

/// The same, with `input` on the command's standard input: where a secret goes, since any user of
/// the machine can read another's command line under `/proc`.
fn run_fed(argv: &[String], env: &[(&str, &str)], input: &str) -> Result<Said, String> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut cmd = Command::new("timeout");
    cmd.arg("120").args(argv);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot spawn: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A command that ended without reading it says so by its status, read below.
        let _ = stdin.write_all(input.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("cannot wait: {e}"))?;
    let err = String::from_utf8_lossy(&out.stderr)
        .trim()
        .chars()
        .take(160)
        .collect::<String>();
    if !out.status.success() {
        return Err(format!("exit {}: {err}", out.status.code().unwrap_or(-1)));
    }
    Ok(Said {
        out: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        err,
    })
}

/// What a command's error stream adds to a failure it exited 0 on: nothing when it said nothing.
fn its_stderr(err: &str) -> String {
    if err.is_empty() {
        String::new()
    } else {
        format!(" (its stderr: {err})")
    }
}

/// Why mise, asked `argv` with the cage's `env`, names no version for `profile`'s `token`, or
/// `None` when it names one.
fn mise_failure(
    profile: &str,
    token: &str,
    argv: &[String],
    env: &[(&str, &str)],
) -> Option<String> {
    match run_with(argv, env) {
        Err(e) => Some(format!("{profile}: mise:{token} did not resolve: {e}")),
        // The empty answer is the whole reason this arm exists: mise reports success and prints
        // nothing when no release clears its freshness delay, so a caller reading only the exit
        // status sees a healthy package that cannot be equipped.
        Ok(said) if said.out.is_empty() => Some(format!(
            "{profile}: mise names NO version for mise:{token} (exit 0, empty output) — it can be \
             neither equipped nor rolled{}",
            its_stderr(&said.err)
        )),
        Ok(_) => None,
    }
}

/// Why `profile`'s resolver no longer resolves, or `None` when it prints an https URL that is
/// still served.
fn resolver_failure(profile: &str, argv: &[String]) -> Option<String> {
    let said = match run(argv) {
        Err(e) => return Some(format!("{profile}: its resolver failed: {e}")),
        Ok(said) => said,
    };
    if !said.out.starts_with("https://") {
        return Some(format!(
            "{profile}: its resolver printed something that is not an https URL: {}{}",
            said.out.chars().take(120).collect::<String>(),
            its_stderr(&said.err)
        ));
    }
    // Printing a URL is half the contract; the other half is that a vendor still serves it. A
    // resolver reading a stale manifest passes the first and fails the second, which is the shape a
    // vendor migration takes.
    unserved(&said.out).map(|e| format!("{profile}: its resolver's URL is not served: {e}"))
}

/// Why `url` is not served, or `None` when it is.
fn unserved(url: &str) -> Option<String> {
    let head = ["curl", "-fsSIL", "--max-time", "60", "-o", "/dev/null", url];
    run(&head.map(str::to_string)).err()
}

/// Why `profile`'s apt index no longer gives a `.deb`, or `None` when the one a launch on this
/// machine would take from it is served. The selection is the launch's own
/// ([`super::deb::select_apt_url`]).
fn apt_failure(profile: &str, declared: &str) -> Option<String> {
    let index = super::deb::index_for_host_arch(declared);
    let get = ["curl", "-fsSL", "--max-time", "60", &index];
    let body = match run(&get.map(str::to_string)) {
        Ok(said) => said.out,
        Err(e) => {
            return Some(format!(
                "{profile}: the apt index {index} is not served: {e}"
            ));
        }
    };
    match super::deb::select_apt_url(&index, &body, false) {
        Err(why) => Some(format!("{profile}: {why}")),
        Ok(pick) => unserved(&pick.url).map(|e| {
            format!(
                "{profile}: the `.deb` its apt index names is not served: {}: {e}",
                pick.url
            )
        }),
    }
}

/// The latest release of `repo`, as GitHub returns it.
///
/// Returned whole rather than reduced to asset names, because the launcher's selector reads the
/// release object itself — handing it a list this module had already filtered would put this
/// module's idea of the rule back in the middle of the check.
fn latest_release(repo: &str) -> Result<serde_json::Value, String> {
    let (argv, headers) = release_request(repo, std::env::var("GITHUB_TOKEN").ok().as_deref());
    let body = run_fed(&argv, &[], &headers)?.out;
    serde_json::from_str(&body).map_err(|e| format!("release JSON does not parse: {e}"))
}

/// The `curl` that asks for the latest release of `repo`, and the headers it reads from its
/// standard input.
fn release_request(repo: &str, token: Option<&str>) -> (Vec<String>, String) {
    let api = format!("https://api.github.com/repos/{repo}/releases/latest");
    // `-f` so an HTTP error is an error here rather than a body to misparse. The token, when the
    // scheduled run provides one, lifts the 60/hour anonymous cap for these GitHub-backed entries.
    // It does not reach the resolvers: each is its profile's own command, whose `curl` sends no
    // token, so they stay on the anonymous cap of the runner's address.
    let mut argv = vec![
        "curl".to_string(),
        "-fsS".to_string(),
        "--max-time".to_string(),
        "60".to_string(),
    ];
    let mut headers = String::new();
    if let Some(token) = token {
        argv.push("-H".into());
        argv.push("@-".into());
        headers = format!("Authorization: Bearer {token}\n");
    }
    argv.push(api);
    (argv, headers)
}

/// The token reaches `curl` on its standard input and never on its command line, which every user
/// of the machine can read. Without a token no header is asked for, so `curl` reads nothing.
#[test]
fn the_release_token_stays_off_the_command_line() {
    let (argv, headers) = release_request("owner/repo", Some("s3cret"));
    assert!(!argv.iter().any(|arg| arg.contains("s3cret")), "{argv:?}");
    assert!(argv.windows(2).any(|w| w == ["-H", "@-"]), "{argv:?}");
    assert_eq!(headers, "Authorization: Bearer s3cret\n");
    let (argv, headers) = release_request("owner/repo", None);
    assert!(!argv.iter().any(|arg| arg == "@-"), "{argv:?}");
    assert_eq!(headers, "");
}

/// Whether the launcher would select an asset from this release, asked of the launcher itself.
///
/// The selection is not re-implemented here, and the difference is not cosmetic: the real rule
/// prefers an architecture token that is **terminal** (`…_amd64.deb`, not `…_amd64-cuda.deb`) and
/// falls back to a mid-name one, so an approximation would pass a release whose only asset the
/// launch refuses — a green on an app that cannot start. This module exists to catch that class, so
/// it asks the function the launch asks: [`prebuilt::select_release_asset`], the one selector every
/// backend resolves through, with this check's `ext` naming the artefact suffix.
fn launcher_selects(json: &serde_json::Value, ext: &str) -> bool {
    super::prebuilt::select_release_asset(json, &super::current_system(), ext).is_some()
}

#[test]
fn every_shipped_package_still_resolves_at_its_vendor() {
    if std::env::var_os("SBX_CATALOGUE_CHECK").is_none() {
        skip_unreachable!(
            "skipping the catalogue freshness check: it calls third-party vendors, so it runs only \
             when SBX_CATALOGUE_CHECK=1 arms it (see this module's header)"
        );
        return;
    }
    let mise = std::env::var("SBX_CATALOGUE_MISE").ok();
    let checks = shipped_checks();
    let asked = checks
        .iter()
        .filter(|(_, check)| !matches!(check, Check::NotAsked { .. }))
        .count();
    assert!(
        asked > 40,
        "the catalogue scan found only {} check(s), so it has stopped matching the profiles' shape \
         and this run would pass vacuously",
        asked
    );

    let mut failed: Vec<String> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();
    let mut not_asked: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    for (profile, check) in &checks {
        match check {
            Check::GithubAsset { repo, ext } => {
                if seen.insert(format!("gh:{repo}{ext}"), ()).is_some() {
                    continue;
                }
                match latest_release(repo) {
                    Err(e) => failed.push(format!("{profile}: {repo} latest release: {e}")),
                    Ok(json) if !launcher_selects(&json, ext) => {
                        let n = json
                            .get("assets")
                            .and_then(|a| a.as_array())
                            .map_or(0, |a| a.len());
                        failed.push(format!(
                            "{profile}: the launcher selects no `{ext}` asset from the latest \
                             release of {repo} ({n} asset(s) in all) — the app cannot be provisioned"
                        ));
                    }
                    Ok(_) => {}
                }
            }
            Check::AptIndex { declared } => {
                if seen.insert(format!("apt:{declared}"), ()).is_none() {
                    failed.extend(apt_failure(profile, declared));
                }
            }
            Check::NotAsked { locator, why } => {
                not_asked
                    .entry(why)
                    .or_default()
                    .push(format!("{profile}: {locator}"));
            }
            Check::Resolver { argv } => {
                let key = format!("resolve:{}", argv.join(" "));
                if seen.insert(key, ()).is_some() {
                    continue;
                }
                failed.extend(resolver_failure(profile, argv));
            }
            Check::MiseSpec { token, fresh } => {
                if seen.insert(format!("mise:{token}:{fresh}"), ()).is_some() {
                    continue;
                }
                let Some(mise) = &mise else {
                    unchecked.push(format!("{profile}: mise:{token}"));
                    continue;
                };
                let argv = vec![mise.clone(), "latest".to_string(), token.clone()];
                // The exemption the cage sets for this package, set here too and in the same form,
                // the package's key: without it the two packages that need one are reported broken
                // while they launch perfectly, and mise matches an exemption by key alone.
                let key = crate::sandbox::packages::mise_tool_key(token);
                let env: Vec<(&str, &str)> = if *fresh {
                    vec![("MISE_MINIMUM_RELEASE_AGE_EXCLUDES", key.as_str())]
                } else {
                    vec![]
                };
                failed.extend(mise_failure(profile, token, &argv, &env));
            }
        }
    }

    for (why, locators) in &not_asked {
        eprintln!(
            "catalogue: {} package(s) were NOT checked ({why}):\n  {}",
            locators.len(),
            locators.join("\n  ")
        );
    }
    if !unchecked.is_empty() {
        eprintln!(
            "catalogue: {} `mise:` spec(s) were NOT checked, because SBX_CATALOGUE_MISE named no \
             mise binary. They are not passing, they are unmeasured:\n  {}",
            unchecked.len(),
            unchecked.join("\n  ")
        );
    }
    assert!(
        failed.is_empty(),
        "{} shipped package(s) can no longer be resolved at their vendor:\n  {}",
        failed.len(),
        failed.join("\n  ")
    );
}

/// Every package the catalogue ships is asked about, or said not to be and why: one of a form the
/// run does not know is refused here, offline, rather than left out of a run that stays green once
/// its vendor is gone.
#[test]
fn every_shipped_package_has_a_check_or_a_reason_to_have_none() {
    let checks = shipped_checks();
    for profile in ["claude-desktop", "codex-desktop"] {
        assert!(
            checks
                .iter()
                .any(|(p, check)| p == profile && matches!(check, Check::AptIndex { .. })),
            "{profile} is installed from an apt index, and nothing asks after it"
        );
    }
    for unknown in ["deb:https://h/x.deb", "npm:x", "tarball:github:o/r", "x"] {
        let why = check_of("demo", unknown, false).expect_err(unknown);
        assert!(why.contains(unknown), "{why}");
    }
}

/// A resolution that exits 0 with no answer says why on its error stream alone, as a resolver
/// piping a failed `curl` into `jq` does, and as mise does when no release clears its delay: the
/// report carries what it said, since its status says nothing. Offline: each command here is a
/// shell that prints the cause and no answer.
#[test]
fn a_resolution_that_exits_0_with_no_answer_is_reported_with_what_it_said() {
    let saying = |cause: &str| -> Vec<String> {
        vec!["sh".into(), "-c".into(), format!("echo '{cause}' >&2")]
    };
    let resolver = resolver_failure("demo", &saying("curl: (22) returned error: 404"))
        .expect("printing no URL is a failure");
    assert!(
        resolver.contains("not an https URL") && resolver.contains("returned error: 404"),
        "{resolver}"
    );
    let mise = mise_failure("demo", "npm:x", &saying("no release clears the delay"), &[])
        .expect("naming no version is a failure");
    assert!(
        mise.contains("NO version") && mise.contains("no release clears the delay"),
        "{mise}"
    );
    assert_eq!(
        resolver_failure("demo", &["sh".into(), "-c".into(), "true".into()]),
        Some("demo: its resolver printed something that is not an https URL: ".to_string()),
        "a resolver that said nothing adds nothing"
    );
}

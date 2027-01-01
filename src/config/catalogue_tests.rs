//! Conformance tests for the **shipped catalogue** under `examples/`: the app profiles, the
//! bundles table and the install steps sbx ships, checked against the schema that accepts them.
//!
//! Kept apart from [`super::tests`], which exercises the resolution engine. These read files from
//! `examples/` and assert on what they declare. The engine serves here only to say what a launch
//! makes of a shipped file ([`shipped_egress_policies`]), never as the subject. A contributor adding
//! a shipped profile has no reason to open the engine's suite, and one changing the engine has no
//! reason to page through these.

use super::schema;
use crate::testutil::TmpDir;

/// Every `*.toml` file directly under `dir`, a directory of the repository, in name order — the one
/// population the catalogue's guards read, and the freshness check
/// ([`crate::sandbox::catalogue_freshness`]) with them.
pub(crate) fn shipped_files(dir: &str) -> Vec<std::path::PathBuf> {
    toml_files_in(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))
}

/// Every `*.toml` file directly under `dir`, in name order.
///
/// Loud on a directory or an entry it cannot read: a guard whose population shrank in silence
/// would pass over the files it lost. A link is listed like the file it names, which is how a
/// shipped file is read.
fn toml_files_in(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let unreadable = |e: std::io::Error| -> ! { panic!("`{}` cannot be read: {e}", dir.display()) };
    let mut out: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| unreadable(e))
        .map(|entry| entry.unwrap_or_else(|e| unreadable(e)).path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    out.sort();
    out
}

/// One shipped bundle, read the way `sbx bundle import` reads it: the file's fields at the top
/// level, its name carried by the file name.
///
/// Every guard below parses through sbx's own reader, so a file this test accepts is one the verb
/// accepts — and a field written in the wrong TOML place (an `allow` under `[packages]`, which
/// parses as an unknown key and vanishes) fails here rather than passing unnoticed.
fn shipped_bundle(path: &std::path::Path) -> schema::RawBundle {
    let bytes = std::fs::read(path).expect("read the bundle");
    super::validate_bundle(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// One shipped file, paired with the tables whose entries a validator may drop one by one, and with
/// the egress lists it declares.
///
/// A single walk rather than a `read_dir` per guard: the guards that follow differ only in which
/// table or list they read, so the population they read is one fact, and two copies of it drift
/// apart the first time a directory is added to the catalogue.
struct ShippedTables {
    /// The file, named the way a launch's own warning names it.
    source: String,
    open: std::collections::BTreeMap<String, schema::RawOpen>,
    service: std::collections::BTreeMap<String, schema::RawService>,
    /// Its `allow`, `mute` and `deny` lists, each under the name a guard's message gives it: a
    /// bundle's from its top level, a profile's from its `[network]` table, and empty for a profile
    /// that writes its posture as a bare mode.
    egress: [(&'static str, Vec<String>); 3],
}

/// Every file of the shipped catalogue that can carry one of those tables, parsed through sbx's own
/// reader.
///
/// Both halves: a bundle carries what rides with a tool, a profile what belongs to one app. The
/// other `examples/` directories hold egress groups and secrets, whose schemas carry neither table.
fn shipped_tables() -> Vec<ShippedTables> {
    let mut out = Vec::new();
    for dir in ["examples/bundle", "examples/app"] {
        for path in shipped_files(dir) {
            let source = format!("{dir}/{}", path.file_name().unwrap().to_string_lossy());
            out.push(if dir == "examples/bundle" {
                let bundle = shipped_bundle(&path);
                ShippedTables {
                    source,
                    open: bundle.open,
                    service: bundle.service,
                    egress: [
                        ("allow", bundle.allow),
                        ("mute", bundle.mute),
                        ("deny", bundle.deny),
                    ],
                }
            } else {
                let bytes = std::fs::read(&path).expect("read the profile");
                let app =
                    schema::parse_app(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                let egress = match app.network {
                    Some(schema::NetworkField::Table(t)) => {
                        [("allow", t.allow), ("mute", t.mute), ("deny", t.deny)]
                    }
                    _ => [
                        ("allow", Vec::new()),
                        ("mute", Vec::new()),
                        ("deny", Vec::new()),
                    ],
                };
                ShippedTables {
                    source,
                    open: app.open,
                    service: app.service,
                    egress,
                }
            });
        }
    }
    out
}

/// Every shipped egress group, by name, with its entries as `sbx net groups import` reads them.
///
/// Parsed with sbx's own reader, so a file this accepts is one the verb accepts: a key written where
/// `entries` belongs names no hosts, and is refused here rather than shipped as an empty group.
fn shipped_groups() -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    for path in shipped_files("examples/net-groups") {
        let entries =
            super::validate_group_file(&std::fs::read(&path).expect("read the group file"))
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        out.insert(
            path.file_stem().unwrap().to_str().unwrap().to_string(),
            entries,
        );
    }
    out
}

/// The egress groups a file's leading comment block tells its reader to import: every
/// `examples/net-groups/<name>.toml` it names, up to the first line that is neither blank nor a
/// comment.
///
/// Only that block counts. An import instruction written further down sits beside the one rule it
/// enables, so it promises nothing about the rest of the file.
fn header_named_groups(text: &str) -> std::collections::BTreeSet<String> {
    text.lines()
        .take_while(|l| {
            let t = l.trim_start();
            t.is_empty() || t.starts_with('#')
        })
        .filter_map(|l| l.split_once("examples/net-groups/"))
        .filter_map(|(_, rest)| rest.split_once(".toml"))
        .map(|(group, _)| group.to_string())
        .collect()
}

/// The row a reference table opens with `` | `name` | ``, or `None` when the page has no such row.
fn table_row<'a>(page: &'a str, name: &str) -> Option<&'a str> {
    page.lines()
        .find(|line| line.starts_with(&format!("| `{name}` |")))
}

/// The trimmed cell `column` of that row, counting the row's name as cell `1`.
fn table_cell(page: &str, name: &str, column: usize) -> Option<String> {
    table_row(page, name)
        .and_then(|line| line.split('|').nth(column))
        .map(|cell| cell.trim().to_string())
}

/// The unknown keys of every host secret an app or a bundle declares, under `[secret]` and in each
/// task's `inject`, as `host: key`: each costs the app that carries it the credential.
fn unknown_host_secret_keys(
    secret: Option<&schema::RawSecretSection>,
    task: Option<&schema::RawTaskSection>,
) -> Vec<String> {
    let injects = task
        .into_iter()
        .flat_map(|t| t.tasks.values())
        .map(|t| &t.inject);
    secret
        .map(|s| &s.hosts)
        .into_iter()
        .chain(injects)
        .flatten()
        .flat_map(|(host, entry)| {
            let entries = match entry {
                schema::RawHostSecrets::One(one) => std::slice::from_ref(one),
                schema::RawHostSecrets::Many(many) => many.as_slice(),
            };
            entries
                .iter()
                .flat_map(move |raw| raw.rest.keys().map(move |key| format!("{host}: {key}")))
        })
        .collect()
}

#[test]
fn no_shipped_profile_carries_a_key_sbx_does_not_know() {
    // The catalogue is the population the app-scoped unknown-key report is loudest on: every profile
    // is parsed on import, and each warning surfaces at launch. A key that is real on the baseline
    // and inert here is a line on every launch of that app, so the catalogue has to be clean for the
    // message to mean anything.
    let mut checked = 0;
    for path in shipped_files("examples/app") {
        let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        assert!(
            raw.rest.is_empty(),
            "{}: unknown key(s) {:?}",
            path.display(),
            raw.rest.keys().collect::<Vec<_>>()
        );
        let stray = unknown_host_secret_keys(raw.secret.as_ref(), raw.task.as_ref());
        assert!(
            stray.is_empty(),
            "{}: unknown key(s) {stray:?}",
            path.display()
        );
        checked += 1;
    }
    // The bundles beside them, on the same rule: a bundle carries no `cmd` and no posture, so one
    // written there would be dropped in silence, and the shipped set is where that would be
    // loudest.
    let mut bundles = 0;
    for path in shipped_files("examples/bundle") {
        // Parsed but NOT validated here: `validate_bundle` refuses an unknown key itself, so going
        // through it would make the assertion below unfailable and this guard decorative. The
        // stray key has to be the thing this test reports.
        let bundle = schema::parse_bundle(&std::fs::read(&path).expect("read the bundle"))
            .expect("the bundle parses");
        assert!(
            bundle.rest.is_empty(),
            "{}: unknown key(s) {:?}",
            path.display(),
            bundle.rest.keys().collect::<Vec<_>>()
        );
        let stray = unknown_host_secret_keys(bundle.secret.as_ref(), bundle.task.as_ref());
        assert!(
            stray.is_empty(),
            "{}: unknown key(s) {stray:?}",
            path.display()
        );
        bundles += 1;
    }
    // The guard asserts its own precondition: a walk that found nothing would pass in silence.
    assert!(checked >= 60, "only {checked} profiles were read");
    assert!(bundles >= 60, "only {bundles} bundles were read");
}

/// The script the shell invocation `argv` runs ([`super::shell_command_string`]), `argv[0]` being the
/// shell.
fn shell_script(argv: &[String]) -> Option<&String> {
    super::shell_command_string(argv).map(|at| &argv[at])
}

/// The lines of `script` that are code: a line whose first non-blank character is `#` is a
/// comment. A comment that follows code on the same line is not told apart, nor is a word inside a
/// string; that would take a shell parser.
fn code_lines(script: &str) -> impl Iterator<Item = &str> {
    script
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
}

/// The launches `script` makes on its lines of code ([`code_lines`]), each on one line: what it
/// `exec`s, which the launch ends on, and what it `set --`s, which the next `exec` passes on.
///
/// Either word counts where it stands as one, after a blank or at the start of its line, so that one
/// inside a pattern (`'^exec "'`) is text. A launch is read to its end, over the lines a trailing
/// `\` continues and over a single-quoted word that spans several.
fn launches(script: &str) -> Vec<String> {
    let opens = |line: &str| {
        ["exec ", "set -- "].iter().any(|word| {
            line.match_indices(word).any(|(at, _)| {
                line[..at]
                    .chars()
                    .next_back()
                    .is_none_or(char::is_whitespace)
            })
        })
    };
    let mut lines = code_lines(script);
    let mut found = Vec::new();
    while let Some(line) = lines.next() {
        if !opens(line) {
            continue;
        }
        let mut launch = line.trim().to_string();
        while launch.ends_with('\\') || launch.matches('\'').count() % 2 == 1 {
            let Some(next) = lines.next() else { break };
            launch = format!(
                "{} {}",
                launch.trim_end_matches('\\').trim_end(),
                next.trim()
            );
        }
        found.push(launch);
    }
    found
}

/// Whether `launch`, one of a script's [`launches`], passes on the arguments the script was given.
fn forwards_its_arguments(launch: &str) -> bool {
    launch.contains("\"$@\"")
}

/// Whether the install step `argv` reads `SBX_UPGRADE` on a line of code ([`code_lines`]).
///
/// The script is taken as its shell runs it ([`shell_script`]), so its first line is read
/// like every other one; a step that is no shell script is searched as its argv.
fn reads_the_upgrade_signal(argv: &[String]) -> bool {
    let script = shell_script(argv)
        .cloned()
        .unwrap_or_else(|| argv.join(" "));
    code_lines(&script).any(|line| line.contains("SBX_UPGRADE"))
}

/// Every shipped profile whose `cmd` is a shell script forwards `"$@"`, on every launch the script
/// makes: one with a branch of its own for the cage's summary has two, and the arguments are lost on
/// the one that leaves them out.
///
/// `sbx app run <name> -- <args>` is in the verb's own synopsis, and sbx honours it by appending
/// the trailing arguments to the declared `cmd`. A profile that wraps its command in `<shell> -c`
/// and never expands `"$@"` therefore accepts those arguments and drops them, exit code 0 — the
/// promise is kept by the launcher and broken by the profile, which is the half no launcher-side
/// fix can reach.
///
/// Where the script stands is read as the launch reads it, a rule held apart from this net, on literal
/// argvs and on the shells themselves; which shells are looked for is written out here, so that a list
/// that lost one does not hide its profiles. A plain argv needs nothing — sbx appends to it and the
/// program reads its own arguments.
#[test]
fn every_shipped_shell_profile_forwards_its_trailing_arguments() {
    const SHELLS: [&str; 5] = ["bash", "sh", "zsh", "dash", "ash"];
    // The launches that pass nothing on, and mean to: two that a launch given no argument reaches,
    // and one written into a script of its own, whose arguments it names.
    const BARE: [(&str, &str); 3] = [
        ("atomic-agent", "exec atomic-agent tui"),
        ("nanobot", "exec nanobot agent"),
        (
            "odysseus",
            r#"exec "$c" --no-sandbox --disable-dev-shm-usage --disable-gpu "\$@""#,
        ),
    ];
    let mut bare = Vec::new();
    let (mut shell_profiles, mut plain) = (0, 0);
    for path in shipped_files("examples/app") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        let argv = match raw.cmd {
            Some(cmd) => cmd.into_argv(),
            None => continue,
        };
        // The script is the command string a shell in the argv runs. Anything else is a program,
        // and its arguments are its own.
        let script = (0..argv.len())
            .filter(|&at| {
                std::path::Path::new(&argv[at])
                    .file_name()
                    .is_some_and(|s| SHELLS.iter().any(|k| s == *k))
            })
            .find_map(|at| shell_script(&argv[at..]));
        let Some(script) = script else {
            plain += 1;
            continue;
        };
        shell_profiles += 1;
        let launches = launches(script);
        assert!(
            launches.iter().any(|launch| forwards_its_arguments(launch)),
            "`examples/app/{name}.toml` wraps its command in a shell but never launches it with \
             `\"$@\"`, so `sbx app run {name} -- <args>` accepts arguments and silently drops them. \
             Add `\"$@\"` to the final `exec`, or drop the shell if the command is a plain argv."
        );
        for launch in launches.iter().filter(|l| !forwards_its_arguments(l)) {
            match BARE.iter().find(|known| **known == (&*name, &**launch)) {
                Some(known) => bare.push(*known),
                None => panic!(
                    "`examples/app/{name}.toml` launches with `{launch}`, which leaves out \
                     `\"$@\"`: `sbx app run {name} -- <args>` drops its arguments there"
                ),
            }
        }
    }
    assert_eq!(bare, BARE, "a launch excused here is no longer shipped");
    // The precondition, asserted rather than assumed: a catalogue that stopped using shell commands
    // would pass this test vacuously, and it would then be guarding nothing.
    assert!(
        shell_profiles >= 15,
        "expected the shipped catalogue to still carry shell-wrapped profiles to guard, found \
         {shell_profiles} (plain argv: {plain})"
    );
}

/// Every shipped Electron profile that gives its cage a bus names the keyring the bus carries.
///
/// Chromium picks its credential store from `XDG_CURRENT_DESKTOP`, which a cage does not set, so a
/// command that names none leaves the app on the plaintext store, with no word of it. Without a bus
/// there is no keyring to name, and naming it leaves the app with no store at all.
///
/// The browser a profile opens a link in is held to the same, since what it keeps is the session of
/// the account one signs in with. One that names a store of its own choice has named one.
///
/// An Electron profile is told by the Wayland flag its command passes, which no other one takes.
#[test]
fn every_shipped_electron_profile_names_the_keyring_of_its_bus_and_no_other_one_does() {
    const KEYRING: &str = "--password-store=gnome-libsecret";
    let (mut electron, mut browsers) = (0, 0);
    let mut wrong = Vec::new();
    for path in shipped_files("examples/app") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        let bus = raw.dbus == Some(true);
        for (scheme, opens) in raw.open {
            let cmd = match opens {
                schema::RawOpen::Argv(cmd) => Some(cmd),
                schema::RawOpen::Detailed(table) => table.cmd,
            };
            let argv = cmd.map(schema::RawCmd::into_argv).unwrap_or_default();
            if argv.first().is_none_or(|program| program != "chromium") {
                continue;
            }
            browsers += 1;
            let store = argv.iter().find(|arg| arg.starts_with("--password-store="));
            if store.is_none_or(|store| (store == KEYRING) != bus) {
                let told = format!("dbus = {bus}, [open] {scheme}: {store:?}");
                wrong.push(format!("examples/app/{name}.toml: {told}"));
            }
        }
        let Some(cmd) = raw.cmd else { continue };
        let script = cmd.into_argv().join("\n");
        let passes = |flag: &str| code_lines(&script).any(|line| line.contains(flag));
        if !passes("--ozone-platform=") {
            continue;
        }
        electron += 1;
        if passes(KEYRING) != bus {
            wrong.push(format!("examples/app/{name}.toml: dbus = {bus}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a command names `{KEYRING}` exactly where its profile sets `dbus = true`: {wrong:#?}"
    );
    // A catalogue whose commands no longer passed the flag would pass over every profile.
    assert!(
        electron >= 10,
        "only {electron} Electron profiles were read"
    );
    assert!(browsers >= 20, "only {browsers} links' browsers were read");
}

/// The shipped command of `aionui` against a stand-in package, whose Node runtime is the one of
/// `system`. The profile's own `command -v aionui` and its own `$HOME` are what place the two
/// trees.
struct AionUi {
    tmp: TmpDir,
    script: String,
}

impl AionUi {
    fn shipping_for(system: Option<&str>) -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let profile = root.join("examples/app/aionui.toml");
        let raw = schema::parse_app(&std::fs::read(&profile).expect("read the profile")).unwrap();
        let argv = raw.cmd.expect("aionui ships a command").into_argv();
        let script = argv.last().expect("the wrapper script").clone();
        assert!(
            script.contains("managed-resources/node"),
            "`examples/app/aionui.toml` no longer stages the bundled Node runtime; this guard now \
             asserts nothing and must be retargeted or removed"
        );
        let made = Self {
            tmp: TmpDir::new(),
            script,
        };
        std::fs::create_dir_all(made.home()).unwrap();
        // The launcher and the runtime are given the store's own modes: read-only, executable,
        // which is the state the staging exists to escape.
        made.writes(&made.app().join("bin/aionui"), "#!/bin/sh\nexit 0\n", 0o555);
        if let Some(system) = system {
            let core = made.app().join("opt/AionUi/resources/bundled-aioncore");
            let node = core
                .join(system)
                .join("managed-resources/node/v24/bin/node");
            made.writes(&node, "#!/bin/sh\necho v24.0.0\n", 0o555);
        }
        made
    }

    fn app(&self) -> std::path::PathBuf {
        self.tmp.path().join("approot")
    }

    fn home(&self) -> std::path::PathBuf {
        self.tmp.path().join("home")
    }

    /// Where the command stages the runtime.
    fn staged(&self) -> std::path::PathBuf {
        self.home().join(".config/AionUi/aionui/runtime/node/v24")
    }

    fn writes(&self, path: &std::path::Path, body: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        crate::testutil::write_executable(path, body);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Play the command, and give what it said on its standard error.
    fn launch(&self) -> String {
        let path = [self.app().join("bin"), "/usr/bin".into(), "/bin".into()];
        let out = crate::testutil::run_within(
            &mut shipped_script(
                &self.script,
                &self.home(),
                &std::env::join_paths(path).unwrap(),
            ),
            "the shipped wrapper",
        );
        assert!(
            out.status.success(),
            "the wrapper failed ({}): {}{}",
            out.status,
            out.stdout,
            out.stderr
        );
        out.stderr
    }
}

/// Each machine's package keeps the runtime under the name of its own system, and the stage finds
/// it whichever it is. One it does not find is said: the app opens on an installation it calls
/// incomplete, and nothing else would tell why.
#[test]
fn the_runtime_of_either_system_is_staged_and_a_missing_one_is_said() {
    for system in ["linux-x64", "linux-arm64"] {
        let aionui = AionUi::shipping_for(Some(system));
        let said = aionui.launch();
        assert!(aionui.staged().join("bin/node").is_file(), "{system}");
        assert!(
            !said.contains("no bundled Node runtime"),
            "{system}: {said}"
        );
    }
    let said = AionUi::shipping_for(None).launch();
    assert!(
        said.contains("sbx: no bundled Node runtime under "),
        "{said}"
    );
}

#[test]
fn a_runtime_staged_out_of_the_store_is_restaged_once_it_stops_running() {
    // `aionui` is the one shipped profile whose wrapper copies a tree OUT of the nix store into the
    // app's persistent home, because the app rewrites files inside it and the store is read-only.
    // The copy keeps the store paths of the revision it came from — `bin/node`'s ELF interpreter,
    // the shebangs of the npm and corepack shims beside it — so a launch that resolves against a
    // newer revision, plus a `gc --prune` of the old one, leaves a tree that is still present,
    // still executable and still writable, and that cannot run. A guard keyed on the tree's
    // presence skips it forever, and the app reports only that its installation is incomplete.
    //
    // This runs the SHIPPED script, unmodified, against a stand-in app root.
    let aionui = AionUi::shipping_for(Some("linux-x64"));
    let dest = aionui.staged();
    let launch = || aionui.launch();
    let write_exec = |path: &std::path::Path, body: &str, mode| aionui.writes(path, body, mode);
    let node = dest.join("bin/node");
    let runs = || {
        std::process::Command::new(&node)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };

    // 1. Nothing staged yet: the runtime lands, writable, and runs.
    launch();
    assert!(runs(), "the first launch did not stage a runnable runtime");
    assert!(
        !node.metadata().unwrap().permissions().readonly(),
        "staged read-only"
    );

    // 2. A relaunch leaves it alone — the marker survives, so nothing was re-copied. Restaging is not
    //    free: it discards whatever the app installed into the tree.
    let marker = dest.join(".installed-by-the-app");
    std::fs::write(&marker, "x").unwrap();
    launch();
    assert!(
        marker.exists(),
        "a healthy runtime was restaged, discarding the app's own install"
    );

    // 3. The revision it was copied from is reclaimed: the file is there, executable and writable,
    //    and its interpreter is not. Presence says fine; running says otherwise.
    write_exec(
        &node,
        "#!/nix/store/0000000000000000-reclaimed/bin/sh\n",
        0o755,
    );
    assert!(!runs(), "the broken-runtime state was not reproduced");
    launch();
    assert!(
        runs(),
        "a runtime whose interpreter was reclaimed was left in place"
    );
    assert!(!marker.exists(), "the tree was not replaced");

    // 4. A stage that never got its write bits: the repair must be able to remove what it replaces,
    //    which `rm -rf` cannot do inside directories it may not write. Reached here through the
    //    guard's exec test, so the removal is exercised whatever the uid.
    let lock_the_stage = || {
        for p in [dest.join("bin"), dest.clone()] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
    };
    write_exec(
        &node,
        "#!/nix/store/0000000000000000-reclaimed/bin/sh\n",
        0o555,
    );
    lock_the_stage();
    launch();
    assert!(runs(), "a read-only stage was not repaired");
    assert!(
        !node.metadata().unwrap().permissions().readonly(),
        "still read-only"
    );

    // 5. The write bits on their own: a stage that RUNS but cannot be written to must restage all
    //    the same, because AionCore rewrites files inside the copy and exec never sees the mode.
    //    That is the guard's `-w` test, and it is the one thing here root cannot observe — `[ -w ]`
    //    asks whether *this* process could write, and for root the answer is yes whatever the mode.
    if unsafe { libc::geteuid() } == 0 {
        skip_incapable!(
            "skipping the aionui stage guard's write-bit test: running as root, where `[ -w ]` is \
             true whatever the mode, so a read-only stage is indistinguishable from a healthy one"
        );
        return;
    }
    write_exec(&node, "#!/bin/sh\necho v24.0.0\n", 0o555);
    lock_the_stage();
    launch();
    assert!(
        !node.metadata().unwrap().permissions().readonly(),
        "a stage that runs but cannot be written to was left in place"
    );
}

#[test]
fn every_shipped_bundle_matches_the_agent_profile_it_was_derived_from() {
    // The shipped bundles under `examples/bundle/` are the single source of truth for what each
    // agent needs: the namesake profile under `examples/app/` restates none of it — it names the
    // bundle with `use = ["<name>"]` and declares nothing the bundle provides. Two artifacts
    // describing one tool is the drift risk this whole feature exists to remove — so it is pinned
    // here, and it is pinnable *because* both are authored in this repo for the same agent. (The
    // general form — inferring the same obligation between two unrelated profiles — is NOT sound: a
    // front-end legitimately exposes a smaller surface than the agent it embeds. Here the
    // obligation is declared by construction, which is the whole difference.)
    //
    // Containment (bundle ⊆ profile) is not what is asked: the profile declares none of the
    // bundle's packages, env or egress, so it would compare against empty lists and prove nothing.
    // Three invariants are pinned instead, against the real artifacts:
    //   1. The namesake profile names THIS bundle — `use = ["<name>"]`, nothing else, save a tool
    //      that renders through another agent, which names that agent's bundle before its own: a
    //      later bundle wins on a package both name, so what the tool pins for itself holds.
    //   2. No duplication: the profile carries no package, env key or egress rule the bundle
    //      provides. (It may carry things the bundle does not — hermes keeps the in-cage
    //      chromium/agent-browser for its web variants, openfox a wider npm rule — but a second
    //      copy of the same requirement is exactly the drift this feature removes.)
    //   3. Every `@group` reference — from a bundle or its namesake profile — resolves to a shipped
    //      fragment under `examples/net-groups/`, so a header's REQUIRES block (and an app's allow
    //      list) can never point at a fragment that does not exist.
    const ENGINES: [(&str, &str); 1] = [("open-design", "opencode")];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let shipped_groups = shipped_groups();

    let mut checked = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();

        // Parsed with sbx's own parser, so a fragment this test accepts is one `sbx bundle import`
        // accepts — and a field written in the wrong TOML place (an `allow` under `[…packages]`,
        // which parses as an unknown key and vanishes) fails the checks below rather than passing
        // unnoticed.
        let bundle = &shipped_bundle(&path);

        let profile_path = root.join(format!("examples/app/{name}.toml"));
        let profile = schema::parse_app(
            &std::fs::read(&profile_path)
                .unwrap_or_else(|e| panic!("bundle `{name}` has no namesake agent profile: {e}")),
        )
        .unwrap();

        // Invariant 1: the namesake profile is thin and names this bundle, after its engine's if it
        // has one.
        let engine = ENGINES.iter().find(|(tool, _)| *tool == name);
        let named: Vec<&str> = engine
            .map(|(_, engine)| *engine)
            .into_iter()
            .chain([name.as_str()])
            .collect();
        assert_eq!(
            profile.uses, named,
            "bundle `{name}` must be named by `use = {named:?}` in `examples/app/{name}.toml` — \
             the namesake profile is thin and names its bundle"
        );

        // Invariant 2: nothing the bundle provides is restated in the profile.
        for key in profile.packages.keys() {
            assert!(
                !bundle.packages.contains_key(key),
                "`examples/app/{name}.toml` declares the package {key}, which the `{name}` bundle \
                 already provisions — one of the two moved"
            );
        }
        for key in profile.env.keys() {
            assert!(
                !bundle.env.contains_key(key),
                "`examples/app/{name}.toml` sets the env var {key}, which the `{name}` bundle \
                 already sets — one of the two moved"
            );
        }
        if let Some(schema::NetworkField::Table(t)) = &profile.network {
            for (label, from, into) in [
                ("allow", &t.allow, &bundle.allow),
                ("deny", &t.deny, &bundle.deny),
                ("mute", &t.mute, &bundle.mute),
            ] {
                for rule in from {
                    if rule.starts_with('@') {
                        // A shared-group reference belongs to the profile (the bundle may carry
                        // group references of its own); it must still resolve — invariant 3.
                        continue;
                    }
                    assert!(
                        !into.contains(rule),
                        "`examples/app/{name}.toml` carries the {label} rule {rule:?}, which the \
                         `{name}` bundle already provides — one of the two moved"
                    );
                }
            }
        }

        // Invariant 3: every @group reference resolves to a shipped fragment.
        for (label, list) in [
            ("allow", &bundle.allow),
            ("deny", &bundle.deny),
            ("mute", &bundle.mute),
        ] {
            for rule in list {
                if let Some(group) = rule.strip_prefix('@') {
                    assert!(
                        shipped_groups.contains_key(group),
                        "bundle `{name}` references @{group} in its {label} list, but \
                         `examples/net-groups/{group}.toml` does not exist — the header's REQUIRES \
                         block would import nothing"
                    );
                }
            }
        }
        if let Some(schema::NetworkField::Table(t)) = &profile.network {
            for (label, list) in [("allow", &t.allow), ("deny", &t.deny), ("mute", &t.mute)] {
                for rule in list {
                    if let Some(group) = rule.strip_prefix('@') {
                        assert!(
                            shipped_groups.contains_key(group),
                            "`examples/app/{name}.toml` references @{group} in its {label} list, \
                             but `examples/net-groups/{group}.toml` does not exist"
                        );
                    }
                }
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 36,
        "expected the shipped agent bundles to be checked, saw {checked}"
    );
}

#[test]
fn every_shipped_exemption_names_a_mise_package_its_own_layer_declares() {
    // `accepts_fresh_releases` names packages, and a name that matches nothing is ignored by
    // design: the list is unioned across a project, an app and its bundles, so a name routinely
    // sits beside a package another layer contributes. That tolerance is right at runtime and
    // useless here, because it makes a TYPO indistinguishable from a correct declaration: the
    // launch proceeds, no warning is printed, and the package it was meant to exempt resolves to no
    // version — the very failure the line was added to remove.
    //
    // So for what this repository ships, the stricter rule holds: a shipped layer names only its
    // own packages, and only `mise:` ones, since no freshness delay governs a `nix:` attribute or a
    // content-hashed prebuilt and exempting one would be a line that cannot do anything.
    let mut checked = 0;
    for dir in ["examples/bundle", "examples/app"] {
        for path in shipped_files(dir) {
            // Both kinds carry their declarations at the root of their own file, and each is read
            // by its own parser. Both are checked against the packages of the same layer.
            let layers: Vec<(Vec<String>, std::collections::BTreeMap<String, String>)> =
                if dir == "examples/bundle" {
                    let bundle = shipped_bundle(&path);
                    vec![(bundle.accepts_fresh_releases, bundle.packages)]
                } else {
                    let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile"))
                        .unwrap();
                    vec![(raw.accepts_fresh_releases, raw.packages)]
                };
            for (named, packages) in layers {
                for pkg_name in named {
                    let declared = packages.get(&pkg_name).unwrap_or_else(|| {
                        panic!(
                            "`{}` names `{pkg_name}` in `accepts_fresh_releases`, but declares no \
                             package by that name — the line would be silently inert",
                            path.display()
                        )
                    });
                    assert!(
                        declared.starts_with("mise:"),
                        "`{}` exempts `{pkg_name}`, which is `{declared}` — no freshness delay \
                         governs that backend, so the line cannot do anything",
                        path.display()
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(
        checked >= 2,
        "expected the shipped exemptions to be checked, saw {checked}"
    );
}

#[test]
fn every_shipped_install_step_yields_to_the_upgrade_signal() {
    // `sbx upgrade provision` re-runs a bundle's install step in the app's cage with
    // `SBX_UPGRADE=1` set. The step's own "already installed" guard is what keeps an ordinary
    // launch from re-installing every time, so a step that never reads that variable takes the
    // guard's short path and does nothing — while the roll, which only sees exit status 0, prints
    // `re-installed`. The channel would be inert for that app and say the opposite, which is
    // exactly what this guard exists to prevent for the steps this repository ships.
    //
    // The variable is looked for in the step's own script rather than in the file text, and only on
    // its lines of code ([`reads_the_upgrade_signal`]). Both filters are load bearing: every bundle
    // carrying a step explains the channel in a TOML comment above it *and* in a shell comment
    // inside it, so a search over either the file or the raw script would pass on a script whose
    // guard no longer reads the variable. A trailing comment on a line of code is not stripped — it
    // would take a shell parser to tell one from a `#` inside a string, and a guard that reads the
    // variable on the same line is not the regression this is watching for.
    let mut checked = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let Some(provision) = shipped_bundle(&path).provision else {
            continue;
        };
        assert!(
            reads_the_upgrade_signal(&provision.into_argv()),
            "`examples/bundle/{name}.toml` carries a `provision` whose script never reads \
             SBX_UPGRADE — a run that forces (`sbx upgrade provision`, or one app named with \
             `-a`) would run it, its own guard would skip the install, and the roll would still \
             report it as re-installed"
        );
        checked += 1;
    }
    assert!(
        checked >= 8,
        "expected the shipped install steps to be checked, saw {checked}"
    );
}

#[test]
fn every_shipped_freshness_exemption_is_named_in_the_bundles_table() {
    // The sibling of the install-step guard above, and for the same reason it exists: the third
    // column is what a reader consults before folding a bundle in, and an `accepts_fresh_releases`
    // belongs there for the sharpest version of that reason. It relaxes a supply-chain protection —
    // the bundle's tool will be installed from a build its vendor published moments ago — which is
    // exactly the kind of thing a reader must not have to open the file to discover.
    //
    // Written as its own guard rather than folded into that one: the two watch different fields,
    // and a single test failing for either would name the wrong fact half the time.
    //
    // An equivalence rather than a presence check, like the resolver and service guards below: a
    // row claiming an exemption the bundle does not declare reports a supply-chain protection
    // relaxed where it is not, which is the more alarming half of the two.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut carriers = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        // Read with sbx's own parser, like the step above: a name written under a sub-table folds
        // into it and never reaches the launch, and grepping the file would not tell.
        let declared = !shipped_bundle(&path).accepts_fresh_releases.is_empty();
        if declared {
            carriers += 1;
        }
        let named =
            table_row(&page, &name).is_some_and(|line| line.contains("freshness exemption"));
        if declared && !named {
            wrong.push(format!(
                "`{name}` lifts the freshness delay for one of its packages and its row does not \
                 say so"
            ));
        } else if named && !declared {
            wrong.push(format!(
                "`{name}`'s row claims a freshness exemption the bundle does not declare, so it \
                 reports a supply-chain protection relaxed where it is not"
            ));
        }
    }
    assert!(
        carriers > 0,
        "no shipped bundle names a freshness exemption, so this guard now asserts nothing"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table disagrees with these bundles about the freshness delay: {wrong:#?}"
    );
}

#[test]
fn every_shipped_install_step_is_named_in_the_bundles_table() {
    // The bundles table's third column is what a reader consults to know what folding a bundle in
    // will bring, and a `provision` is the one entry there that *runs a command in their cage* —
    // the item least safe to leave unsaid. Without this guard nothing would fail when a bundle
    // gains one, and the column would drift.
    //
    // A row is required rather than a bare mention. The words "install step" appear in the page's
    // own prose describing the field, so a search over the whole page would pass on a table that
    // lists none of them. And the step is read with sbx's parser rather than grepped: one named
    // only in a comment is not one a launch runs, and one written under a sub-table would vanish
    // the way a misplaced `allow` does.
    //
    // An equivalence rather than a presence check, for the reason the guards below it give: a row
    // promising a step the bundle does not carry sends a reader to it for an install that will
    // never happen, and this column is only worth consulting if it is wrong in neither direction.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut carriers = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let declared = shipped_bundle(&path).provision.is_some();
        if declared {
            carriers += 1;
        }
        let named = table_row(&page, &name).is_some_and(|line| line.contains("install step"));
        if declared && !named {
            wrong.push(format!(
                "`{name}` carries an install step its row does not name"
            ));
        } else if named && !declared {
            wrong.push(format!(
                "`{name}`'s row promises an install step the bundle does not carry, so folding it \
                 in installs nothing"
            ));
        }
    }
    assert!(
        carriers > 0,
        "no shipped bundle carries an install step, so this guard now asserts nothing"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table disagrees with these bundles about their install step: {wrong:#?}"
    );
}

#[test]
fn every_shipped_bundle_declares_the_packages_its_row_names() {
    // The bundles table's FIRST column is what a reader consults to know what folding a bundle in
    // will install, and this is what holds it to the files: the two guards above watch the third
    // column only, so a row could name a backend its bundle does not use and ship that way. Neither
    // kind of error is visible from the page alone: a row counting one `nix:` package for a bundle
    // that declares none, or a row naming `mise:` for a package whose bundle explains at length
    // that mise cannot serve it at all.
    //
    // The cell's form is the table's own: the number of packages, then their distinct backend
    // prefixes in sorted order, so two `nix:` packages read `2 (`nix:`)`. A bundle with no
    // `[packages]` reads `none`, the word the fourth column already uses for its own empty case,
    // which is what makes it the table's convention rather than one invented here.
    //
    // Packages are read with sbx's parser rather than grepped, for the reason the sibling guards
    // give: a map written under the wrong sub-table folds into it and never reaches a launch, so
    // the row has to describe what a launch installs, not what the file appears to say.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut checked = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let packages = shipped_bundle(&path).packages;
        let want = if packages.is_empty() {
            "none".to_string()
        } else {
            // A value carries its backend as the part before the first colon (`mise:aqua:…`,
            // `flake:github:…`). One without a colon is not a form sbx accepts, so it is quoted
            // whole rather than truncated: the mismatch then names the value the row must explain.
            let backends: std::collections::BTreeSet<String> = packages
                .values()
                .map(|value| match value.split_once(':') {
                    Some((backend, _)) => format!("`{backend}:`"),
                    None => format!("`{value}`"),
                })
                .collect();
            let backends: Vec<String> = backends.into_iter().collect();
            format!("{} ({})", packages.len(), backends.join(", "))
        };
        checked += 1;
        let Some(row) = table_row(&page, &name) else {
            wrong.push(format!("`{name}`: no row in the bundles table at all"));
            continue;
        };
        let got = row.split('|').nth(2).map(str::trim).unwrap_or_default();
        if got != want {
            wrong.push(format!(
                "`{name}`: the row says `{got}`, the bundle declares `{want}`"
            ));
        }
    }
    assert!(
        checked >= 36,
        "expected the shipped bundles to be checked, saw {checked}"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table's packages column does not say what these bundles install: {wrong:#?}"
    );
}

#[test]
fn every_shipped_resolver_table_is_named_in_the_bundles_table() {
    // The third column's last item. A `[tarball.<name>]`, `[deb.<name>]`, `[appimage.<name>]` or
    // `[binary.<name>]` table is what makes a prebuilt package rollable: `sbx upgrade` re-runs its
    // `resolve` command to find the current download URL, so whether a bundle carries one decides
    // whether folding it in leaves the reader with a pin they must bump by hand. That is a property
    // of the same kind as the install step beside it, and it can drift the same way: a row that
    // names the wrong backend for a `binary:resolve` package loses the resolver along with it.
    //
    // The rule is an equivalence, not a presence check, which is where it goes further than its
    // two siblings: a row that claims a resolver the bundle does not declare misleads exactly as
    // much as one that omits the table, and promises a roll that will never happen.
    //
    // `[flakes.<name>]` is deliberately not here. It is an inline source a package refers to, not
    // an auto-upgrade resolver, so the column's own word for these tables does not describe it.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut carriers = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bundle = shipped_bundle(&path);
        // Read as tables rather than as `<name> = "<backend>:resolve"` package values: the sentinel
        // and the table are two halves of one declaration, and it is the table that carries the
        // command a roll runs.
        //
        // What is read is the `resolve` command, not the table around it. A `[<backend>.<name>]`
        // table may also carry `libs` alone — extra nixpkgs attributes decorating a package whose
        // source is already a fixed URL or an index — and such a table rolls nothing, so a row
        // naming a resolver for it would promise a command that does not exist. The presence of
        // the table was an exact proxy only while every shipped one happened to carry a command.
        let carries_resolver = |tables: &std::collections::BTreeMap<String, schema::RawResolve>| {
            tables.values().any(|table| !table.resolve.is_empty())
        };
        let tables = [
            ("tarball", carries_resolver(&bundle.tarball)),
            ("deb", carries_resolver(&bundle.deb)),
            ("appimage", carries_resolver(&bundle.appimage)),
            ("binary", carries_resolver(&bundle.binary)),
        ];
        let carries = table_cell(&page, &name, 3).unwrap_or_default();
        for (backend, declared) in tables {
            if declared {
                carriers += 1;
            }
            // The article in front varies with the backend it introduces (`a `deb:``, `an
            // `appimage:``), so the phrase is matched from the backend on.
            let named = carries.contains(&format!("`{backend}:` resolver"));
            if declared && !named {
                wrong.push(format!(
                    "`{name}` declares a `[{backend}.<name>]` resolver its row does not name: \
                     {carries:?}"
                ));
            } else if named && !declared {
                wrong.push(format!(
                    "`{name}`'s row promises a `{backend}:` resolver the bundle does not declare, \
                     so nothing rolls it: {carries:?}"
                ));
            }
        }
    }
    assert!(
        carriers > 0,
        "no shipped bundle carries a resolver table, so this guard now asserts nothing"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table does not say which bundles carry an auto-upgrade resolver: {wrong:#?}"
    );
}

#[test]
fn every_shipped_bundle_carries_the_counts_its_row_states() {
    // The two numeric items of the same column, and the last of it nothing read. They are what a
    // reader weighs before folding a bundle in: how much egress it will add to the app's allowlist,
    // and how many variables it will set in the launch. Hand-maintained counts drift the way every
    // other cell here did, and a count is the worst of them to check by eye, since a row that is
    // merely out of date looks exactly like one that is right.
    //
    // The egress figure is the three lists a bundle contributes to the consuming app's `[network]`
    // table, `allow` + `mute` + `deny`, because that is the number the reader is deciding about: all
    // three land in that app, and a bundle that muted twenty hosts has added twenty entries to it
    // whatever the verb. The variables are its `[bundle.<name>.env]` map.
    //
    // Both directions again, and both wordings: a clause whose number no longer matches the file,
    // and a clause standing where the bundle declares nothing at all. The singular forms are the
    // table's own (`1 egress entry`, `1 env var`), so a row cannot satisfy this by pluralising a
    // single entry.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut checked = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bundle = shipped_bundle(&path);
        let egress = bundle.allow.len() + bundle.mute.len() + bundle.deny.len();
        let vars = bundle.env.len();
        let carries = table_cell(&page, &name, 3).unwrap_or_default();
        // The cell is a comma-separated list of clauses, each naming one thing the bundle carries.
        let clauses: Vec<&str> = carries
            .split(", ")
            .map(str::trim)
            .filter(|clause| !clause.is_empty())
            .collect();
        let stated = [
            (
                "egress entr",
                egress,
                match egress {
                    1 => "1 egress entry".to_string(),
                    n => format!("{n} egress entries"),
                },
            ),
            (
                "env var",
                vars,
                match vars {
                    1 => "1 env var".to_string(),
                    n => format!("{n} env vars"),
                },
            ),
        ];
        for (marker, count, want) in stated {
            let said: Vec<&str> = clauses
                .iter()
                .copied()
                .filter(|clause| clause.contains(marker))
                .collect();
            let holds = if count == 0 {
                said.is_empty()
            } else {
                said.len() == 1 && said[0] == want
            };
            if !holds {
                let declares = match count {
                    0 => "nothing of the kind".to_string(),
                    _ => format!("`{want}`"),
                };
                wrong.push(format!(
                    "`{name}`: the row states {said:?} where the bundle declares {declares}"
                ));
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 36,
        "expected the shipped bundles to be checked, saw {checked}"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table counts these bundles wrong: {wrong:#?}"
    );
}

#[test]
fn every_shipped_bundle_row_names_the_groups_it_references() {
    // The last column of the bundles table is the import list a reader takes from the page before
    // opening any file: the groups to import beside the bundle. It is derived from the bundle's own
    // references, every list counted, sorted, and `none` when there is no reference, so a reference
    // added to or dropped from the file has to move the row with it.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut checked = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bundle = shipped_bundle(&path);
        let groups = super::group_refs(
            bundle
                .allow
                .iter()
                .chain(&bundle.mute)
                .chain(&bundle.deny)
                .chain(bundle.reserve.keys()),
        );
        let want = if groups.is_empty() {
            "none".to_string()
        } else {
            groups
                .iter()
                .map(|g| format!("`{g}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let said = table_cell(&page, &name, 4).unwrap_or_default();
        if said != want {
            wrong.push(format!(
                "`{name}`: the row names {said:?} where the bundle references {want:?}"
            ));
        }
        checked += 1;
    }
    assert!(
        checked >= 36,
        "expected the shipped bundles to be checked, saw {checked}"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table names the wrong groups for these bundles: {wrong:#?}"
    );
}

#[test]
fn every_shipped_service_is_named_in_the_bundles_table() {
    // The one item of the third column that starts a PROCESS. A `[bundle.<name>.service.<svc>]`
    // declares an auxiliary daemon sbx runs in the cage beside the app for as long as the launch
    // lasts, so folding such a bundle in does more than add a tool and its hosts: it puts a second
    // program in there, listening. That is the least safe thing on this page to leave unsaid, which
    // is the reason the install-step guard above gives for itself, and it applies here with more
    // force: a step exits, a service stays up.
    //
    // Its own test rather than a branch of that one, for the reason written there: the two watch
    // different fields, and a single guard failing for either would name the wrong fact half the
    // time.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");
    let mut wrong = Vec::new();
    let mut carriers = 0;
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bundle = shipped_bundle(&path);
        let declared = !bundle.service.is_empty();
        if declared {
            carriers += 1;
        }
        // An equivalence, like the resolver guard and for its reason: a row promising a daemon the
        // bundle does not declare misleads as much as one that hides the daemon it does.
        let named =
            table_row(&page, &name).is_some_and(|line| line.contains("a background service"));
        if declared && !named {
            wrong.push(format!(
                "`{name}` starts a process in the cage its row does not name"
            ));
        } else if named && !declared {
            wrong.push(format!(
                "`{name}`'s row promises a background service the bundle does not declare"
            ));
        }
    }
    assert!(
        carriers > 0,
        "no shipped bundle declares a service, so this guard now asserts nothing"
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the bundles table does not say which bundles run a process beside the app: {wrong:#?}"
    );
}

#[test]
fn every_shipped_service_survives_the_validation_that_will_read_it() {
    // [`super::validate::validate_service`] DROPS an entry it cannot honor rather than refusing the
    // file: the launch warns, loses the daemon, and starts the app without it. That trade is right
    // for a profile someone wrote by hand — a refused launch leaves them nothing at all — and it is
    // what makes the catalogue's own mistakes invisible. Nothing here is typed at a prompt: a
    // shipped entry the validator drops warns once, inside a launch whose output nobody reads
    // twice, and the app then runs in exactly the degraded state the service was declared to
    // prevent.
    //
    // The guard above reads the field; this one runs the code that will read it. Every rule that
    // decides whether a service lives is applied at launch — the name's shape, an argv that names
    // no program, a control character an argument may not carry — and none of them is expressible
    // as an assertion on the text.
    //
    // "No warning at all" rather than "the entry survived", because `enable` and `ready` are
    // dropped on their own: an entry that keeps its argv and loses its readiness gate leaves the
    // app racing the process it was meant to wait for, and one that loses its `enable` starts a
    // daemon the condition was there to hold back.
    let mut dropped = Vec::new();
    let mut carriers = 0;
    for ShippedTables {
        source, service, ..
    } in shipped_tables()
    {
        if service.is_empty() {
            continue;
        }
        carriers += 1;
        let declared: Vec<String> = service.keys().cloned().collect();
        let mut warnings = Vec::new();
        let kept = super::validate::validate_service(
            &mut warnings,
            &source,
            &super::load::FoldOrigin::NONE,
            service,
        );
        // The warnings name what was dropped and why, so they are the finding rather than a detail
        // of it. The key check stands beside them for the drop that ever stops warning.
        dropped.extend(warnings);
        for name in declared {
            if !kept.contains_key(&name) {
                dropped.push(format!("{source}: `{name}` does not survive validation"));
            }
        }
    }
    assert!(
        carriers > 0,
        "no shipped file declares a service, so this guard now asserts nothing"
    );
    dropped.sort();
    assert!(
        dropped.is_empty(),
        "these shipped services are not honored as they are written — the launch drops what it \
         cannot read and says so in a warning nothing fails on: {dropped:#?}"
    );
}

#[test]
fn every_shipped_open_handler_survives_the_validation_that_will_read_it() {
    // The `[service]` guard's twin, on the table that decides where a link opens.
    // [`super::validate::validate_open`] drops an entry it cannot honor with the same warning and
    // the same silence, and the consequence is quieter still: a URI with no handler is PRINTED and
    // the launch carries on, so a dropped entry surfaces as a sign-in that never opens a browser,
    // with nothing in the app's own output naming a routing table as the reason.
    //
    // The wider half of the two populations, and the one where a hand-written argv is long enough
    // to hide a mistake: the browser handlers carry a dozen flags apiece.
    //
    // The key comparison folds, unlike the service guard's: `validate_open` lowercases the scheme
    // before storing the handler, because RFC 3986 makes schemes case-insensitive while the
    // router's match is literal. Compared unfolded, a profile spelling `HTTPS` would be reported as
    // dropped when it was in fact honored.
    let mut dropped = Vec::new();
    let mut carriers = 0;
    for ShippedTables { source, open, .. } in shipped_tables() {
        if open.is_empty() {
            continue;
        }
        carriers += 1;
        let declared: Vec<String> = open.keys().cloned().collect();
        let mut warnings = Vec::new();
        let kept = super::validate::validate_open(
            &mut warnings,
            &source,
            &super::load::FoldOrigin::NONE,
            open,
        );
        dropped.extend(warnings);
        for scheme in declared {
            if !kept.contains_key(&scheme.to_ascii_lowercase()) {
                dropped.push(format!("{source}: `{scheme}` does not survive validation"));
            }
        }
    }
    assert!(
        carriers > 0,
        "no shipped file declares an `[open]` handler, so this guard now asserts nothing"
    );
    dropped.sort();
    assert!(
        dropped.is_empty(),
        "these shipped URI handlers are not honored as they are written — the launch drops what it \
         cannot read, then prints the link instead of opening it: {dropped:#?}"
    );
}

/// No shipped file tells a person to type a credential on a command line, where the shell's history
/// keeps it and the list of processes shows it: one is typed into a variable of the launch, or
/// piped.
#[test]
fn no_shipped_file_puts_a_credential_on_a_command_line() {
    let names = |text: &str| -> Vec<String> {
        let after = text.split("--env ").skip(1);
        let named = after.filter_map(|rest| rest.split_once('=').map(|(name, _)| name));
        let credential = |name: &&str| {
            let ends = ["_KEY", "_TOKEN", "_AUTH", "_SECRET", "_PASSWORD"];
            !name.contains(char::is_whitespace) && ends.iter().any(|end| name.ends_with(end))
        };
        named.filter(credential).map(str::to_string).collect()
    };
    assert_eq!(names("sbx app run x --env X_API_KEY=… -- y"), ["X_API_KEY"]);
    assert!(names("`--env KEY=VALUE`, `--env LANG=C`, `--env` is X_TOKEN=").is_empty());
    let mut typed = 0;
    for dir in ["examples/app", "examples/bundle"] {
        for path in shipped_files(dir) {
            let text = std::fs::read_to_string(&path).expect("read the file");
            assert_eq!(names(&text), Vec::<String>::new(), "{}", path.display());
            typed += text.matches("read -rs KEY && ").count();
        }
    }
    assert!(typed >= 14, "only {typed} profiles say how to type a key");
}

/// Rovo's command hands its arguments and its input to the vendor's program, which is what its
/// sign-in takes the token through.
#[test]
fn the_rovo_command_hands_its_input_to_the_sign_in_it_is_asked_for() {
    let path = format!("{}/examples/app/rovo.toml", env!("CARGO_MANIFEST_DIR"));
    let raw = schema::parse_app(&std::fs::read(path).expect("read the profile")).unwrap();
    let argv = raw.cmd.expect("the profile declares a command").into_argv();
    let script = shell_script(&argv).expect("the command is a shell script");
    let tmp = TmpDir::new();
    let (bin, home) = (tmp.path().join("bin"), tmp.path().join("home"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    crate::testutil::write_script(&bin.join("acli"), "echo \"$*\"; cat");
    let token = tmp.path().join("token");
    std::fs::write(&token, "the-token").unwrap();
    let mut command = shipped_script(script, &home, &before_host_path(&bin));
    command.args(["rovo", "auth", "login", "--token"]);
    command.stdin(std::fs::File::open(&token).unwrap());
    let out = crate::testutil::run_within(&mut command, "the shipped command");
    assert_eq!(out.stdout, "rovodev auth login --token\nthe-token");
}

/// Every `resolve` command the catalogue ships, each with the file and the package it is for.
fn shipped_resolvers() -> Vec<(String, Vec<String>)> {
    let bundles = shipped_files("examples/bundle").into_iter().map(|path| {
        let raw = shipped_bundle(&path);
        (path, [raw.tarball, raw.deb, raw.appimage, raw.binary])
    });
    let apps = shipped_files("examples/app").into_iter().map(|path| {
        let bytes = std::fs::read(&path).expect("read the profile");
        let raw = schema::parse_app(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        (path, [raw.tarball, raw.deb, raw.appimage, raw.binary])
    });
    let mut found = Vec::new();
    for (path, tables) in bundles.chain(apps) {
        let file = path.file_name().unwrap().to_string_lossy();
        for (package, table) in tables.into_iter().flatten() {
            // A table may hold what goes with an artifact, and no command.
            if !table.resolve.is_empty() {
                found.push((format!("{package} of {file}"), table.resolve));
            }
        }
    }
    assert!(found.len() >= 18, "only {} resolve commands", found.len());
    found
}

/// The far end a shipped `resolve` command asks: a `curl` and a `uname` in place of the host's.
struct Vendor {
    tmp: TmpDir,
}

impl Vendor {
    /// One that answers every request with `body`, or refuses every one with a 503.
    fn answering(body: Option<&str>) -> Self {
        let tmp = TmpDir::new();
        let told = crate::testutil::sh_word(&tmp.path().join("asked"));
        let curl = match body {
            Some(text) => {
                let page = tmp.path().join("page");
                std::fs::write(&page, text).unwrap();
                format!("exec cat {}", crate::testutil::sh_word(&page))
            }
            // What `-w` asks for is written whatever came of the request.
            None => "for a; do [ \"$w\" = -w ] && form=$a; w=$a\n\
                     case $a in https://*) url=$a ;; esac; done\n\
                     case $form in *url_effective*) printf %s \"$url\" ;; esac\n\
                     echo 'curl: (22) The requested URL returned error: 503' >&2; exit 22"
                .to_string(),
        };
        std::fs::create_dir(tmp.path().join("programs")).unwrap();
        for (name, body) in [
            ("curl", curl),
            (
                "uname",
                format!("echo \"uname $*\" >> {told}; echo \"$MACHINE\""),
            ),
        ] {
            crate::testutil::write_script(&tmp.path().join("programs").join(name), &body);
        }
        Self { tmp }
    }

    /// What `command` prints and says on `machine`, and whether it asked which one it is on.
    fn asked_by(&self, command: &[String], machine: &str) -> (crate::testutil::Ran, bool) {
        let asked = self.tmp.path().join("asked");
        std::fs::write(&asked, "").unwrap();
        let mut run = std::process::Command::new(program_on_path(&command[0]));
        run.args(&command[1..])
            .env_clear()
            .env("PATH", before_host_path(&self.tmp.path().join("programs")))
            .env("MACHINE", machine)
            .stdin(std::process::Stdio::null());
        let ran = crate::testutil::run_within(&mut run, "the shipped resolve command");
        let asked = std::fs::read_to_string(&asked).unwrap();
        (ran, asked.lines().any(|line| line == "uname -m"))
    }
}

/// A vendor that does not answer is said to have given no address: a shipped command never composes
/// one around a version it did not read, which the launch would report as a file that is not there
/// and `sbx upgrade --dry-run` as a move.
#[test]
fn every_shipped_resolver_gives_no_address_when_its_vendor_does_not_answer() {
    let vendor = Vendor::answering(None);
    let mut wrong = Vec::new();
    for (package, command) in shipped_resolvers() {
        for machine in ["x86_64", "aarch64"] {
            let (ran, _) = vendor.asked_by(&command, machine);
            let gave = ran.status.success() && !ran.stdout.trim().is_empty();
            if gave || ran.stderr.trim().is_empty() {
                wrong.push(format!("{package}, {machine}: `{}`", ran.stdout.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The build a shipped command names is one for the machine that runs it, which it has to ask: some
/// do before they ask their vendor, and some once it has answered with a version.
#[test]
fn every_shipped_resolver_asks_which_machine_it_is_on() {
    let vendors = [None, Some("1.2.3")].map(Vendor::answering);
    let mut wrong = Vec::new();
    for (package, command) in shipped_resolvers() {
        let asks = |vendor: &Vendor| vendor.asked_by(&command, "aarch64").1;
        if !vendors.iter().any(asks) {
            wrong.push(package);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The commands whose vendor answers alike on every machine name the build of theirs, out of the
/// track that carries it, and refuse a machine the vendor builds for nothing.
#[test]
fn a_shipped_resolver_names_the_build_of_its_machine() {
    if crate::pathfind::find_on_path("jq").is_none() {
        skip_incapable!("skipping: no `jq` on PATH to run the shipped resolve commands with");
        return;
    }
    let assets = |names: &[&str]| -> serde_json::Value {
        let asset = |name: &&str| {
            let url = format!("https://vendor.test/{name}");
            serde_json::json!({"name": name, "browser_download_url": url})
        };
        names.iter().map(asset).collect()
    };
    let openwork = serde_json::json!({"assets": assets(&[
        "openwork-cloud-linux-arm64-0.9.1.AppImage",
        "openwork-cloud-linux-x86_64-0.9.1.AppImage",
        "openwork-linux-arm64-0.9.1.AppImage",
        "openwork-linux-x86_64-0.9.1.AppImage",
        "openwork-linux-x86_64-0.9.1.AppImage.sig",
    ])});
    let release = |tag: &str, day: u32, names: &[&str]| {
        serde_json::json!({
            "draft": false,
            "prerelease": false,
            "tag_name": tag,
            "published_at": format!("2000-01-{day:02}T00:00:00Z"),
            "assets": assets(names),
        })
    };
    // Each track is released beside the other, and either may be the newest of the repository.
    let traycer = serde_json::json!([
        release("v9.0.0", 9, &["traycer-linux-amd64.tar.gz"]),
        release(
            "desktop-v2.0.1",
            8,
            &[
                "traycer-desktop-linux-amd64.deb",
                "traycer-desktop-linux-arm64.deb",
                "traycer-desktop-linux-arm64.AppImage",
            ],
        ),
    ]);
    let archives = [
        "atomic-agent-linux-arm64.tar.gz",
        "atomic-agent-linux-arm64.tar.gz.sha256",
        "atomic-agent-linux-x64.tar.gz",
    ];
    let mut early = release("v0.13.0", 9, &["early/atomic-agent-linux-x64.tar.gz"]);
    early["prerelease"] = true.into();
    let atomic = serde_json::json!([
        release("desktop-v0.0.14", 8, &["stable-linux.yml"]),
        early,
        release("v0.11.1", 2, &["old/atomic-agent-linux-x64.tar.gz"]),
        release("v0.12.0", 7, &archives),
    ]);

    for (package, page, builds) in [
        (
            "openwork of openwork.toml",
            openwork,
            [
                "openwork-linux-x86_64-0.9.1.AppImage",
                "openwork-linux-arm64-0.9.1.AppImage",
            ],
        ),
        (
            "traycer-desktop of traycer-desktop.toml",
            traycer,
            [
                "traycer-desktop-linux-amd64.deb",
                "traycer-desktop-linux-arm64.deb",
            ],
        ),
        (
            "atomic-agent of atomic-agent.toml",
            atomic,
            [
                "atomic-agent-linux-x64.tar.gz",
                "atomic-agent-linux-arm64.tar.gz",
            ],
        ),
    ] {
        let command = shipped_resolver(package);
        let vendor = Vendor::answering(Some(&page.to_string()));
        for (machine, build) in ["x86_64", "aarch64"].iter().zip(builds) {
            let (ran, _) = vendor.asked_by(&command, machine);
            assert_eq!(
                ran.stdout.trim(),
                format!("https://vendor.test/{build}"),
                "{package}, {machine}: {}",
                ran.stderr
            );
        }
        refuses_another_machine(&vendor, &command, package);
    }

    // This one asks the vendor for a build by name, and prints where that sends it.
    let package = "freebuff of freebuff-desktop.toml";
    let command = shipped_resolver(package);
    let vendor = Vendor::answering(None);
    let programs = vendor.tmp.path().join("programs");
    crate::testutil::write_script(&programs.join("curl"), "for a; do :; done; echo \"$a\"");
    for (machine, build) in [
        ("x86_64", "linux-appimage"),
        ("aarch64", "linux-arm64-appimage"),
    ] {
        let (ran, _) = vendor.asked_by(&command, machine);
        let asked = format!("https://freebuff.com/api/desktop/download/{build}");
        assert_eq!(ran.stdout.trim(), asked, "{machine}");
    }
    refuses_another_machine(&vendor, &command, package);
}

/// The shipped `resolve` command of `package`, as [`shipped_resolvers`] names it.
fn shipped_resolver(package: &str) -> Vec<String> {
    let mut all = shipped_resolvers().into_iter();
    let found = all.find(|(name, _)| name == package);
    found.unwrap_or_else(|| panic!("no `{package}`")).1
}

/// `command` stops on a machine its vendor builds for nothing, naming it.
#[track_caller]
fn refuses_another_machine(vendor: &Vendor, command: &[String], package: &str) {
    let (ran, _) = vendor.asked_by(command, "riscv64");
    assert!(!ran.status.success(), "{package} gave `{}`", ran.stdout);
    assert_eq!(ran.stdout, "", "{package}");
    assert!(
        ran.stderr.contains("the vendor publishes no riscv64 build"),
        "{package}: {}",
        ran.stderr
    );
}

/// The shipped `provision` of `<bundle>`, as the script a shell would run.
fn shipped_install_step(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/bundle")
        .join(format!("{name}.toml"));
    let argv = shipped_bundle(&path)
        .provision
        .unwrap_or_else(|| panic!("`examples/bundle/{name}.toml` ships a provision step"))
        .into_argv();
    argv.last()
        .expect("the step's script is its last element")
        .clone()
}

#[test]
fn the_hermes_desktop_install_step_writes_its_marker_and_yields_to_a_roll() {
    // Runs the SHIPPED step, unmodified, against a stand-in home — the two guards above read the
    // step's text, and text is not behaviour. What has to hold is a pair: an ordinary launch writes
    // the marker once and then leaves it alone, and `sbx upgrade provision` (which is `SBX_UPGRADE`
    // in the cage, nothing more) writes it again. A step that only ever wrote would pass the first
    // half; one that only ever skipped would pass the second.
    let script = shipped_install_step("hermes-desktop");
    let tmp = TmpDir::new();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let marker = home.join(".hermes/.install_method");

    let run = |upgrade: bool| {
        let out = crate::testutil::run_within(
            shipped_script(&script, &home, &host_path())
                .env("SBX_UPGRADE", if upgrade { "1" } else { "" }),
            "the shipped step",
        );
        assert!(
            out.status.success(),
            "the step failed ({}): {}{}",
            out.status,
            out.stdout,
            out.stderr
        );
    };

    // 1. A first launch declares the install method.
    run(false);
    assert_eq!(
        std::fs::read_to_string(&marker).expect("the marker was written"),
        "nixos\n"
    );

    // 2. An ordinary relaunch leaves what it finds. Asserted by tampering rather than by a
    //    timestamp: a write of the same bytes is indistinguishable from a skip otherwise.
    std::fs::write(&marker, "pip\n").unwrap();
    run(false);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "pip\n",
        "an ordinary launch overwrote a marker it should have left alone"
    );

    // 3. A roll writes it again, which is what keeps `re-installed` from being a lie.
    run(true);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "nixos\n",
        "the roll left the marker as it found it, so the channel is inert for this app"
    );
}

#[test]
fn the_trae_install_step_reinstalls_a_tool_whose_interpreter_is_gone() {
    // Runs the SHIPPED step, unmodified, against a stand-in home with stand-in `git` and `uv` that
    // record what they were asked. The tool's venv links its interpreter into the nix store, so a
    // channel roll followed by a collection leaves `trae-cli` in place around a dead link: the step
    // must read that as "not installed", while a sound install is left alone on an ordinary launch
    // and re-done on a roll.
    let script = shipped_install_step("trae");
    let tmp = TmpDir::new();
    let home = tmp.path().join("home");
    let stubs = tmp.path().join("stubs");
    let log = tmp.path().join("calls");
    std::fs::create_dir_all(home.join(".local/bin")).unwrap();
    std::fs::create_dir_all(&stubs).unwrap();
    let stub = |name: &str, body: &str| {
        crate::testutil::write_executable(
            &stubs.join(name),
            &format!("#!{}\n{body}", program_on_path("bash").display()),
        );
    };
    // `git clone … <dir>` leaves the checkout's directory; `uv export` its output file.
    stub(
        "git",
        &format!(
            "echo \"git $*\" >> {log}\nfor a; do last=$a; done\nmkdir -p \"$last\"\n",
            log = log.display()
        ),
    );
    stub(
        "uv",
        &format!(
            "echo \"uv $*\" >> {log}\n\
             while [ $# -gt 0 ]; do [ \"$1\" = --output-file ] && : > \"$2\"; shift; done\n",
            log = log.display()
        ),
    );
    let venv = home.join(".local/share/uv/tools/trae-agent");
    let interpreter = venv.join("bin/python");
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    // The entry point stays executable throughout, so the step may not judge by it.
    std::fs::copy(program_on_path("true"), home.join(".local/bin/trae-cli")).unwrap();
    let path = before_host_path(&stubs);

    let installs = |upgrade: bool| -> bool {
        let _ = std::fs::remove_file(&log);
        let out = crate::testutil::run_within(
            shipped_script(&script, &home, &path)
                .env("SBX_UPGRADE", if upgrade { "1" } else { "" }),
            "the shipped step",
        );
        assert!(
            out.status.success(),
            "the step failed ({}): {}{}",
            out.status,
            out.stdout,
            out.stderr
        );
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .any(|line| line.starts_with("uv tool install "))
    };

    // 1. An interpreter collected from under the venv: a dangling link.
    std::os::unix::fs::symlink(tmp.path().join("collected/python3"), &interpreter).unwrap();
    assert!(
        installs(false),
        "the step kept a venv whose interpreter is gone, so every launch ends on a bad interpreter"
    );
    assert!(
        !interpreter.is_symlink(),
        "the step re-installed over the stale venv instead of removing it first"
    );

    // 2. A sound install is left alone on an ordinary launch. Its interpreter is a script of the
    // fixture's own: a host program linked under another name may refuse to run, as a multi-call
    // binary does.
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    stub("interpreter", "exit 0\n");
    std::os::unix::fs::symlink(stubs.join("interpreter"), &interpreter).unwrap();
    assert!(
        !installs(false),
        "an ordinary launch re-installed a tool whose interpreter runs"
    );

    // 3. A roll re-installs the same sound install regardless.
    assert!(installs(true), "the roll left the install as it found it");

    // 4. An install cut short once the venv was made: its interpreter runs, and no tool is there.
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    let _ = std::fs::remove_file(&interpreter);
    std::os::unix::fs::symlink(stubs.join("interpreter"), &interpreter).unwrap();
    std::fs::remove_file(home.join(".local/bin/trae-cli")).unwrap();
    assert!(
        installs(false),
        "the step took a venv without the tool for a finished install"
    );
}

/// A shipped install step, run as it ships against a stand-in home and stand-in programs.
struct InstallStep {
    script: String,
    tmp: TmpDir,
}

impl InstallStep {
    fn of(bundle: &str) -> Self {
        let step = Self {
            script: shipped_install_step(bundle),
            tmp: TmpDir::new(),
        };
        std::fs::create_dir_all(step.home("")).unwrap();
        std::fs::create_dir_all(step.tmp.path().join("programs")).unwrap();
        step
    }

    /// `path` in the home the step runs in.
    fn home(&self, path: &str) -> std::path::PathBuf {
        self.tmp.path().join("home").join(path)
    }

    /// Writes an empty file at `path` of the home, with the directories above it.
    fn has(&self, path: &str) {
        std::fs::create_dir_all(self.home(path).parent().unwrap()).unwrap();
        std::fs::write(self.home(path), "").unwrap();
    }

    /// Answers for the program `name` with the bash script `body`, in which `$CALLS` is the file
    /// [`InstallStep::runs`] gives back.
    fn answers(&self, name: &str, body: &str) -> std::path::PathBuf {
        let program = self.tmp.path().join("programs").join(name);
        let bash = program_on_path("bash");
        let calls = crate::testutil::sh_word(&self.tmp.path().join("calls"));
        let script = format!("#!{}\nCALLS={calls}\n{body}\n", bash.display());
        crate::testutil::write_executable(&program, &script);
        program
    }

    /// One launch: whether the step succeeded, and what the programs wrote in `$CALLS` meanwhile.
    fn runs(&self, upgrade: bool) -> (bool, String) {
        self.runs_with(if upgrade {
            &[("SBX_UPGRADE", "1")]
        } else {
            &[]
        })
    }

    /// [`InstallStep::runs`] of a launch whose environment holds `set` besides.
    fn runs_with(&self, set: &[(&str, &str)]) -> (bool, String) {
        let (ran, calls, _) = self.runs_and_says(set);
        (ran, calls)
    }

    /// [`InstallStep::runs_with`], and what the step said on stderr.
    fn runs_and_says(&self, set: &[(&str, &str)]) -> (bool, String, String) {
        let calls = self.tmp.path().join("calls");
        std::fs::write(&calls, "").unwrap();
        let path = before_host_path(&self.tmp.path().join("programs"));
        let mut run = shipped_script(&self.script, &self.home(""), &path);
        run.envs(set.iter().copied());
        let out = crate::testutil::run_within(&mut run, "the shipped step");
        let calls = std::fs::read_to_string(&calls).unwrap();
        (out.status.success(), calls, out.stderr)
    }
}

/// Junie's own installer downloads its archive into the directory of the version, and points
/// `current` at it last: one cut short is started again, and a launcher that updated itself since
/// is left alone.
#[test]
fn the_junie_install_step_takes_up_an_install_that_was_cut_short() {
    let step = InstallStep::of("junie");
    step.has("mise/node_modules/@jetbrains/junie/package.json");
    step.answers("mise", "echo \"$HOME/mise\"");
    step.answers(
        "node",
        "case \"$1\" in -p) echo 3110.7 ;; *) echo installer >> \"$CALLS\" ;; esac",
    );
    let (again, left) = ((true, "installer\n".to_string()), (true, String::new()));
    let data = ".local/share/junie";

    assert_eq!(step.runs(false), again, "nothing is installed");
    std::fs::create_dir_all(step.home(&format!("{data}/versions/3110.7"))).unwrap();
    assert_eq!(step.runs(false), again, "the directory is empty");
    step.has(&format!("{data}/versions/3110.7/junie.zip"));
    assert_eq!(step.runs(false), again, "the download was cut short");
    step.has(&format!("{data}/versions/3110.7/junie/bin/junie"));
    assert_eq!(step.runs(false), again, "the archive was being unpacked");
    std::os::unix::fs::symlink(
        step.home(&format!("{data}/versions/3110.7")),
        step.home(&format!("{data}/current")),
    )
    .unwrap();
    assert_eq!(
        step.runs(false),
        again,
        "a newer archive was being unpacked"
    );
    std::fs::remove_file(step.home(&format!("{data}/versions/3110.7/junie.zip"))).unwrap();
    step.has(&format!("{data}/versions/3110.7/junie/lib/junie.zip"));
    assert_eq!(step.runs(false), left, "a finished install was done again");

    std::fs::remove_file(step.home(&format!("{data}/current"))).unwrap();
    assert_eq!(step.runs(false), again, "no version was made current");
    step.has(&format!("{data}/versions/3200.1/junie/bin/junie"));
    std::os::unix::fs::symlink(
        step.home(&format!("{data}/versions/3200.1")),
        step.home(&format!("{data}/current")),
    )
    .unwrap();
    assert_eq!(
        step.runs(false),
        left,
        "a launcher that updated itself was undone"
    );
    assert_eq!(step.runs(true), again, "a roll left the install as it was");

    // A roll of the package asks for a version whose directory was made and nothing more, beside
    // the one that is current.
    let asked = step.home(&format!("{data}/versions/3110.7"));
    std::fs::remove_dir_all(&asked).unwrap();
    std::fs::create_dir(&asked).unwrap();
    assert_eq!(step.runs(false), again, "the version asked for is empty");
}

/// Answers for the programs the open-design step calls: a `git` that clones a checkout at the
/// commit `first` and moves it on a fetch to the one the file `upstream` of the home names, a
/// `pnpm`, and a `corepack` that reports the shims it is handed that resolve nowhere.
fn open_design_step() -> InstallStep {
    let step = InstallStep::of("open-design");
    step.answers(
        "git",
        "case \"$1\" in\n\
         clone) echo clone >> \"$CALLS\"; for d; do :; done; mkdir -p \"$d/.git\"\n\
         [ -e \"$HOME/cut\" ] && exit 1; echo first > \"$d/.git/at\" ;;\n\
         fetch) echo fetch >> \"$CALLS\"; cat \"$HOME/upstream\" > .git/fetched ;;\n\
         reset) echo \"$2 $3\" >> \"$CALLS\"; mv .git/fetched .git/at ;;\n\
         rev-parse) cat .git/at ;;\n\
         esac",
    );
    step.answers(
        "pnpm",
        "echo \"pnpm $*\" >> \"$CALLS\"; [ ! -e \"$HOME/cut\" ]",
    );
    step.answers(
        "corepack",
        "for e in \"$3\"/*; do\n\
         if [ -L \"$e\" ] && [ ! -e \"$e\" ]; then echo \"dangling ${e##*/}\" >> \"$CALLS\"; fi\n\
         done",
    );
    step
}

/// A clone cut short does not stand for the checkout, nor an install cut short for an install; a
/// checkout that did not move is left alone; and a refresh, whichever way it is asked for, installs
/// again when the commit moved and keeps what the studio wrote in the checkout.
///
/// The step runs under `set -u`, and an ordinary launch sets neither name that asks for a refresh,
/// so each is read with a default.
#[test]
fn the_open_design_install_step_follows_the_checkout() {
    const INSTALL: &str = "pnpm install --frozen-lockfile\n";
    const REFRESH: &str = "fetch\n--hard FETCH_HEAD\n";
    let step = open_design_step();
    let root = ".local/share/open-design";

    step.has("cut");
    assert_eq!(step.runs(false), (false, "clone\n".to_string()));
    assert!(!step.home(root).exists(), "a cut clone took the name");
    std::fs::remove_file(step.home("cut")).unwrap();
    step.has(&format!("{root}.part/left-by-the-cut-clone"));
    assert_eq!(step.runs(false), (true, format!("clone\n{INSTALL}")));
    assert!(!step.home(&format!("{root}/left-by-the-cut-clone")).exists());
    assert_eq!(step.runs(false), (true, String::new()), "nothing moved");

    step.has(&format!("{root}/.od/app-config.json"));
    std::fs::write(step.home("upstream"), "second\n").unwrap();
    step.has("cut");
    assert_eq!(step.runs(true), (false, format!("{REFRESH}{INSTALL}")));
    std::fs::remove_file(step.home("cut")).unwrap();
    assert_eq!(
        step.runs(false),
        (true, INSTALL.to_string()),
        "an install that was cut short stood for one"
    );
    assert_eq!(
        step.runs(true),
        (true, REFRESH.to_string()),
        "a refresh that moved nothing installed again"
    );

    std::fs::write(step.home("upstream"), "third\n").unwrap();
    assert_eq!(
        step.runs_with(&[("OPEN_DESIGN_SBX_UPDATE", "1")]),
        (true, format!("{REFRESH}{INSTALL}"))
    );
    assert!(step.home(&format!("{root}/.od/app-config.json")).exists());
}

/// Corepack's shims are symlinks into the store, so reclaiming the revision that wrote them leaves
/// them dangling. Corepack resolves a `yarn` shim before it compares targets, which fails on a
/// dangling one and takes the whole `enable` down, and the shim survives that failure. The step
/// hands Corepack a directory holding no dangling shim, and names what it dropped; a sound one it
/// keeps, without a word.
#[test]
fn the_open_design_install_step_drops_the_shims_of_a_reclaimed_revision() {
    let step = open_design_step();
    let shims = step.home(".local/bin");
    std::fs::create_dir_all(&shims).unwrap();
    let sound = step.answers("sound", "");
    let links = |to: &std::path::Path| {
        for name in ["pnpm", "pnpx", "yarn", "yarnpkg"] {
            let _ = std::fs::remove_file(shims.join(name));
            std::os::unix::fs::symlink(to, shims.join(name)).unwrap();
        }
    };

    links(&step.home("reclaimed"));
    let (ran, calls, said) = step.runs_and_says(&[]);
    assert!(ran, "{said}");
    assert!(!calls.contains("dangling"), "{calls}");
    assert!(
        said.contains("dropped the Corepack shims pnpm pnpx yarn yarnpkg,"),
        "{said}"
    );

    links(&sound);
    let (ran, _, said) = step.runs_and_says(&[]);
    assert!(ran, "{said}");
    assert!(!said.contains("dropped"), "{said}");
    assert!(shims.join("yarn").exists(), "a sound shim was dropped");
}

/// The bundle of a coding agent may bring a Node of its own, newer than the one the studio's
/// install step needs, which ships no Corepack. The profile names its own bundle last, so the
/// studio's Node is the one its cage holds whichever of those agents takes the place of its engine.
#[test]
fn the_open_design_profile_keeps_its_node_beside_any_engine() {
    // One engine for each Node the catalogue declares.
    let mut engines = std::collections::BTreeMap::new();
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        if name != "open-design"
            && let Some(node) = shipped_bundle(&path).packages.get("nodejs")
        {
            engines.insert(node.clone(), name);
        }
    }
    assert!(engines.contains_key("nix:nodejs"), "{engines:?}");
    for (node, engine) in engines {
        let resolved = shipped_apps_as(|name, text| match name {
            "open-design" => text.replace("\"opencode\"", &format!("\"{engine}\"")),
            _ => text,
        });
        let app = &resolved.apps["open-design"];
        let held: Vec<_> = app.packages.iter().filter(|p| p.name == "nodejs").collect();
        assert_eq!(held.len(), 1, "{engine}");
        assert_eq!(
            held[0].backend,
            super::Backend::Nix("nodejs_24".to_string()),
            "{engine} brings {node}"
        );
    }
}

/// The command of `open-design` starts what its bundle's step installed: the pnpm of Corepack's
/// shims, in the checkout, with the arguments it was given.
#[test]
fn the_open_design_command_starts_the_checkout_its_install_step_left() {
    let step = InstallStep::of("open-design");
    let root = step.home(".local/share/open-design");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(step.home(".local/bin")).unwrap();
    let pnpm = step.answers("pnpm", "echo \"$PWD $OD_DATA_DIR $*\" >> \"$CALLS\"");
    std::fs::rename(pnpm, step.home(".local/bin/pnpm")).unwrap();
    let profile =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app/open-design.toml");
    let raw = schema::parse_app(&std::fs::read(&profile).expect("read the profile")).unwrap();
    let argv = raw.cmd.expect("open-design ships a command").into_argv();

    let home = step.tmp.path().join("home");
    let config = root.join(".od/app-config.json");
    let starts = || {
        let mut run = shipped_script(argv.last().unwrap(), &home, &host_path());
        run.args(["sbx", "--verbose"]);
        let out = crate::testutil::run_within(&mut run, "the shipped command");
        assert!(out.status.success(), "{}", out.stderr);
        std::fs::read_to_string(&config).unwrap()
    };
    assert_eq!(starts(), "{\"agentId\":\"opencode\"}\n");
    let calls = std::fs::read_to_string(step.tmp.path().join("calls")).unwrap();
    let root = root.display();
    assert_eq!(
        calls,
        format!(
            "{root} {root}/.od tools-dev run web --daemon-port 17456 --web-port 17573 --verbose\n"
        )
    );
    // The engine is seeded once: one chosen in the studio's settings since is kept.
    std::fs::write(&config, "{\"agentId\":\"codex\"}\n").unwrap();
    assert_eq!(starts(), "{\"agentId\":\"codex\"}\n");
}

/// A clone cut short does not stand for the checkout, a venv cut short does not stand for a venv,
/// and a checkout whose workspace holds data is never removed.
#[test]
fn the_odysseus_install_step_takes_up_an_install_that_was_cut_short() {
    let step = InstallStep::of("odysseus");
    let git = |ends: &str| {
        let body = format!(
            "case \"$1\" in\n\
             clone) echo clone >> \"$CALLS\"; for d; do :; done; case \"$d\" in https://*) d=odysseus ;; esac\n\
             mkdir -p \"$d/src\"; {ends}\n\
             echo 'from typing import List' > \"$d/src/agent_loop.py\"; : > \"$d/setup.py\" ;;\n\
             rev-parse) echo abc ;;\n\
             esac"
        );
        step.answers("git", &body);
    };
    let interpreter = step.answers("interpreter", "exit 0");
    let venv = format!(
        "[ \"$2\" = venv ] || exit 0\necho venv >> \"$CALLS\"\nmkdir -p .venv/bin\n\
         ln -s {} .venv/bin/python\n[ -e \"$HOME/cut\" ] && exit 1\n: > .venv/bin/activate",
        crate::testutil::sh_word(&interpreter)
    );
    step.answers("python", &venv);
    step.answers("uv", "echo \"uv $3\" >> \"$CALLS\"");

    git("exit 1");
    assert_eq!(step.runs(false), (false, "clone\n".to_string()));
    git("");
    step.has("cut");
    assert_eq!(step.runs(false), (false, "clone\nvenv\n".to_string()));
    std::fs::remove_file(step.home("cut")).unwrap();
    let whole = "venv\nuv -r\nuv chromadb\n";
    assert_eq!(step.runs(false), (true, whole.to_string()));
    assert_eq!(
        step.runs(false),
        (true, String::new()),
        "a finished install"
    );

    step.has("odysseus/data/app.db");
    step.answers("git", "exit 1");
    assert!(!step.runs(false).0, "the step went on without git");
    assert!(
        step.home("odysseus/data/app.db").exists(),
        "a git that fails cost the workspace its data"
    );
}

/// The binding is compiled for one major version of Node: the step fetches it again when the Node
/// of the cage does not load the one that is there.
#[test]
fn the_openfox_install_step_fetches_a_binding_its_node_does_not_load() {
    let step = InstallStep::of("openfox");
    step.has("mise/node_modules/better-sqlite3/package.json");
    step.has("mise/node_modules/prebuild-install/bin.js");
    step.answers("mise", "echo \"$HOME/mise\"");
    step.answers(
        "node",
        "built=\"$HOME/mise/node_modules/better-sqlite3/build/Release/better_sqlite3.node\"\n\
         now=$(cat \"$HOME/node-major\")\n\
         case \"$1\" in\n\
         -e) [ \"$3\" = \"$HOME/mise/node_modules/better-sqlite3\" ] && [ \"$(cat \"$built\")\" = \"$now\" ] ;;\n\
         *) echo fetched >> \"$CALLS\"; mkdir -p \"${built%/*}\"; printf %s \"$now\" > \"$built\" ;;\n\
         esac",
    );
    let (again, left) = ((true, "fetched\n".to_string()), (true, String::new()));
    std::fs::write(step.home("node-major"), "24").unwrap();
    assert_eq!(step.runs(false), again, "no binding is there");
    assert_eq!(
        step.runs(false),
        left,
        "a binding that loads was fetched again"
    );
    std::fs::write(step.home("node-major"), "26").unwrap();
    assert_eq!(step.runs(false), again, "the binding is for another Node");
    assert_eq!(step.runs(true), again, "a roll left the binding as it was");
}

/// Reasonix reads its provider key from a file of its own and never from the environment, so each
/// of its two commands writes there the placeholder the profile sets, and the key itself never
/// enters the cage. A file that is there already is the person's own.
#[test]
fn each_reasonix_command_writes_the_placeholder_where_the_engine_reads_its_key() {
    for name in ["reasonix", "reasonix-desktop"] {
        let path = format!("{}/examples/app/{name}.toml", env!("CARGO_MANIFEST_DIR"));
        let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        let argv = raw.cmd.expect("the profile declares a command").into_argv();
        let script = shell_script(&argv).expect("the command is a shell script");
        let tmp = TmpDir::new();
        let (bin, home) = (tmp.path().join("pkg/bin"), tmp.path().join("home"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        crate::testutil::write_script(&bin.join(name), "exit 0");
        let launch = |key: Option<&str>| {
            let mut command = shipped_script(script, &home, &before_host_path(&bin));
            command.env_remove("DEEPSEEK_API_KEY");
            command.envs(key.map(|key| ("DEEPSEEK_API_KEY", key)));
            let out = crate::testutil::run_within(command.arg(name), "the shipped command");
            assert!(out.status.success(), "{name}: {}{}", out.stdout, out.stderr);
        };
        let kept = home.join(".reasonix/.env");

        launch(None);
        assert!(!kept.exists(), "{name}");
        launch(Some("placeholder"));
        let told = std::fs::read_to_string(&kept).expect(name);
        assert_eq!(told, "DEEPSEEK_API_KEY=placeholder\n", "{name}");
        use std::os::unix::fs::PermissionsExt;
        let mode = kept.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
        std::fs::write(&kept, "DEEPSEEK_API_KEY=mine\n").unwrap();
        launch(Some("placeholder"));
        let told = std::fs::read_to_string(&kept).unwrap();
        assert_eq!(told, "DEEPSEEK_API_KEY=mine\n", "{name}");
    }
}

#[test]
fn the_reasonix_desktop_command_names_the_service_its_package_ships() {
    // Runs the SHIPPED command against a stand-in package: a `reasonix-desktop` launcher in
    // `<pkg>/bin` that prints the service it was told to start. The real shell looks for its service
    // beside its install only under the literal `/usr/lib/reasonix`, so under the nix store it starts
    // none unless `REASONIX_DESKTOP_SERVICE` names `<pkg>/usr/bin/reasonix-desktop`.
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app/reasonix-desktop.toml");
    let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
    let argv = raw.cmd.expect("the profile declares a command").into_argv();
    let script = shell_script(&argv).expect("the command is a shell script");

    let tmp = TmpDir::new();
    let pkg = tmp.path().join("pkg");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    crate::testutil::write_executable(
        &pkg.join("bin/reasonix-desktop"),
        &format!(
            "#!{}\nprintf '%s' \"$REASONIX_DESKTOP_SERVICE\"\n",
            program_on_path("bash").display()
        ),
    );
    let out = crate::testutil::run_within(
        shipped_script(script, &home, &before_host_path(&pkg.join("bin"))).arg("reasonix-desktop"),
        "the shipped command",
    );
    assert!(
        out.status.success(),
        "the command failed ({}): {}{}",
        out.status,
        out.stdout,
        out.stderr
    );
    let canonical = pkg.canonicalize().unwrap();
    assert_eq!(
        out.stdout,
        canonical
            .join("usr/bin/reasonix-desktop")
            .display()
            .to_string(),
        "the command does not name the service its package ships, so the shell starts none"
    );
}

/// The Traycer host runs in the cage beside the shell, because the CLI would install it as a
/// `systemd --user` service and a cage has no user session: the shell's attempt ended on "the systemd
/// user manager is not reachable" and the host never started. Runs the SHIPPED service against a
/// stand-in package whose CLI records its arguments. Its first install has to accept the store-format
/// loss, which the CLI otherwise refuses without a service manager to consult, and that is sound
/// only while no host was ever installed: a later start must not pass the flag again.
#[test]
fn the_traycer_desktop_host_runs_in_the_cage_and_accepts_a_loss_only_on_a_first_install() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app/traycer-desktop.toml");
    let raw = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
    let argv = match raw.service.get("host") {
        Some(schema::RawService::Argv(cmd)) => cmd.clone().into_argv(),
        Some(schema::RawService::Detailed(table)) => table
            .cmd
            .clone()
            .map(schema::RawCmd::into_argv)
            .unwrap_or_default(),
        None => panic!("the profile declares no `host` service"),
    };
    let script = shell_script(&argv).expect("the service is a shell script");

    let tmp = TmpDir::new();
    let pkg = tmp.path().join("pkg");
    let home = tmp.path().join("home");
    let cli_dir = pkg.join("opt/Traycer/resources/cli/linux-x64");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::create_dir_all(&cli_dir).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let executable = |path: &std::path::Path, body: &str| {
        crate::testutil::write_executable(
            path,
            &format!("#!{}\n{body}", program_on_path("bash").display()),
        );
    };
    executable(&pkg.join("bin/traycer-desktop"), "exit 0\n");
    executable(
        &cli_dir.join("traycer"),
        "printf '%s\\n' \"$*\" >> \"$HOME/calls\"\n\
         if [ \"$1 $2\" = 'host install' ]; then mkdir -p \"$HOME/.traycer/host/install\"; fi\n",
    );
    let run = || {
        let out = crate::testutil::run_within(
            &mut shipped_script(script, &home, &before_host_path(&pkg.join("bin"))),
            "the shipped service",
        );
        assert!(
            out.status.success(),
            "the service failed ({}): {}{}",
            out.status,
            out.stdout,
            out.stderr
        );
        std::fs::read_to_string(home.join("calls")).unwrap_or_default()
    };

    assert_eq!(
        run(),
        "host install --no-service-register --accept-store-format-loss\nhost start\n",
        "a first launch installs the host without a service, then runs it in the foreground"
    );
    std::fs::remove_file(home.join("calls")).unwrap();
    assert_eq!(
        run(),
        "host start\n",
        "once a host is installed, it is started as installed and no loss is accepted again"
    );
}

/// The CLI the shell spawns is a Bun binary that trusts the cage's proxy only through Node's CA
/// variables, and Electron removes `NODE_EXTRA_CA_CERTS` from its children's environment: every
/// registry read then failed with `E_REGISTRY_UNAVAILABLE`. The variable Electron passes through
/// must ride the bundle.
#[test]
fn the_traycer_desktop_bundle_points_the_spawned_cli_at_the_cage_store() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/bundle/traycer-desktop.toml");
    let bundle = shipped_bundle(&path);
    assert_eq!(
        bundle.env.get("NODE_USE_SYSTEM_CA").map(String::as_str),
        Some("1"),
        "the spawned CLI needs `NODE_USE_SYSTEM_CA`: {:?}",
        bundle.env
    );
    assert!(
        bundle
            .allow
            .iter()
            .any(|entry| entry == "tcp://authn.traycer.ai:443"),
        "the shell's own sign-in fetch needs the raw splice: {:?}",
        bundle.allow
    );
}

/// `name`, as an absolute path, found the way a launch finds a program: by walking `PATH`.
///
/// The step below is run with a `PATH` of this fixture's own making, and a program named without a
/// slash is resolved against the CHILD's environment — so the interpreter has to be named outright.
/// Writing `/bin/bash` instead would assume a filesystem layout the hosts sbx targets do not all
/// have.
fn program_on_path(name: &str) -> std::path::PathBuf {
    let path = std::env::var_os("PATH").expect("the test runner has a PATH");
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("`{name}` is not on this host's PATH"))
}

/// The `PATH` of whoever runs the suite.
fn host_path() -> std::ffi::OsString {
    std::env::var_os("PATH").expect("the test runner has a PATH")
}

/// [`host_path`] with `dir` searched first, for a stand-in to be found before the host's own.
fn before_host_path(dir: &std::path::Path) -> std::ffi::OsString {
    let host = host_path();
    std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&host)))
        .expect("a fixture path holds no `:`")
}

/// A run by bash of `script`, a command or a step the catalogue ships, with `home` and `path` for
/// its `HOME` and its `PATH`.
///
/// It is given nothing else of the environment of whoever runs the suite. A shipped script reads
/// variables that name a home of the program's own (`HERMES_HOME`) or force a refresh: inherited,
/// one takes the script out of the fixture, to write in the tree of an agent installed on the host.
fn shipped_script(
    script: &str,
    home: &std::path::Path,
    path: &std::ffi::OsStr,
) -> std::process::Command {
    let mut run = std::process::Command::new(program_on_path("bash"));
    run.arg("-c")
        .arg(script)
        .env_clear()
        .env("HOME", home)
        .env("PATH", path)
        .stdin(std::process::Stdio::null());
    run
}

/// A shipped script runs with its fixture's `HOME` and `PATH`, and reads no variable the runner of
/// the suite holds. `PWD`, `SHLVL` and `_` are bash's own.
#[test]
fn a_shipped_script_inherits_no_variable_of_the_suites_runner() {
    let tmp = TmpDir::new();
    let ran = crate::testutil::run_within(
        &mut shipped_script("env", tmp.path(), &host_path()),
        "the script",
    );
    assert!(ran.status.success(), "{}{}", ran.stdout, ran.stderr);
    let given: std::collections::BTreeSet<&str> = ran
        .stdout
        .lines()
        .filter_map(|line| Some(line.split_once('=')?.0))
        .filter(|name| !matches!(*name, "PWD" | "OLDPWD" | "SHLVL" | "_"))
        .collect();
    assert_eq!(given, ["HOME", "PATH"].into());
    assert!(
        ran.stdout
            .lines()
            .any(|line| line == format!("HOME={}", tmp.path().display())),
        "{}",
        ran.stdout
    );
}

/// What the stand-in `kiro-cli` does when the step calls it.
enum Writer {
    /// States the preference and reports success, as the CLI does when it works.
    States,
    /// Fails outright, and says so.
    Fails,
    /// Returns success having written nothing. The real `kiro-cli settings` has been seen doing
    /// this, which is why the shipped step reads the file back rather than believing the status —
    /// and why a stub that only exits zero models a failure rather than a success.
    ClaimsToHaveStated,
}

/// What the step's `PATH` carries besides the stand-in writer.
enum Search {
    /// The host's own program directories, as a launch has them.
    Host,
    /// The writer alone, so a step reaching for anything else finds nothing.
    WriterOnly,
}

/// The stand-in home, writer and `PATH` the shipped kiro `provision` is exercised against.
///
/// Two guards run that one step: one on the preference it states, one on what it reaches for to
/// decide. Both need the same three stand-ins, so they are built once here.
struct KiroStep {
    /// Held for its `Drop`: every path below lives under it.
    _tmp: TmpDir,
    home: std::path::PathBuf,
    bin: std::path::PathBuf,
    /// The app home's settings file: what the writer writes, and what the step reads to decide.
    settings: std::path::PathBuf,
    /// Where the stand-in writer records the arguments it was called with.
    called: std::path::PathBuf,
    bash: std::path::PathBuf,
    script: String,
}

impl KiroStep {
    fn new() -> Self {
        let tmp = TmpDir::new();
        let (home, bin) = (tmp.join("home"), tmp.join("bin"));
        std::fs::create_dir_all(home.join(".kiro/settings")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        Self {
            settings: home.join(".kiro/settings/cli.json"),
            called: tmp.join("called"),
            bash: program_on_path("bash"),
            script: shipped_install_step("kiro"),
            home,
            bin,
            _tmp: tmp,
        }
    }

    /// Installs the stand-in `kiro-cli`: it records the arguments it was called with, then behaves
    /// as `writer` says.
    fn stub(&self, writer: Writer) {
        let (states, code) = match writer {
            Writer::States => (
                format!(
                    "printf '{{\"telemetry.enabled\": false}}\\n' > {}\n",
                    crate::testutil::sh_word(&self.settings)
                ),
                0,
            ),
            Writer::Fails => (String::new(), 1),
            Writer::ClaimsToHaveStated => (String::new(), 0),
        };
        crate::testutil::write_executable(
            &self.bin.join("kiro-cli"),
            &format!(
                "#!{}\nprintf '%s\\n' \"$*\" >> {}\n{states}exit {code}\n",
                self.bash.display(),
                crate::testutil::sh_word(&self.called)
            ),
        );
    }

    /// Runs the shipped step, and returns what it said on stderr.
    fn run(&self, upgrade: bool, search: Search) -> String {
        let path = match search {
            Search::Host => {
                std::env::join_paths([self.bin.as_path(), "/usr/bin".as_ref(), "/bin".as_ref()])
                    .unwrap()
            }
            Search::WriterOnly => self.bin.clone().into_os_string(),
        };
        let out = crate::testutil::run_within(
            shipped_script(&self.script, &self.home, &path)
                .env("SBX_UPGRADE", if upgrade { "1" } else { "" }),
            "the shipped step",
        );
        assert!(
            out.status.success(),
            "the step failed ({}): {}{}",
            out.status,
            out.stdout,
            out.stderr
        );
        out.stderr
    }

    /// Every call the stand-in writer recorded, one per line.
    fn invocations(&self) -> String {
        std::fs::read_to_string(&self.called).unwrap_or_default()
    }
}

#[test]
fn the_kiro_install_step_states_the_preference_once_and_then_says_what_it_did() {
    // Runs the SHIPPED step against a stand-in home with a stand-in `kiro-cli` that records being
    // called. This step is the one shipped `provision` that must NOT re-do its work on a roll — it
    // states a user preference, and re-imposing one the user has since changed would undo their
    // edit. So what is asserted is the pair the text cannot show: the writer is invoked exactly
    // when the preference is unset, and on a roll that finds it set the step SAYS so instead of
    // going quiet, which is the honesty `sbx upgrade provision` reports on.
    let step = KiroStep::new();

    // 1. Nothing stated yet: the CLI's own settings writer is invoked, with the preference.
    step.stub(Writer::States);
    let quiet = step.run(false, Search::Host);
    assert!(
        step.invocations()
            .contains("settings telemetry.enabled false"),
        "the step did not state the preference through the CLI's own writer: {:?}",
        step.invocations()
    );
    assert_eq!(
        quiet, "",
        "a first launch that succeeded should say nothing"
    );

    // 2. The preference is now stated. A roll must not restate it — and must not go quiet either.
    std::fs::write(&step.settings, "{\"telemetry.enabled\": true}\n").unwrap();
    let before = step.invocations();
    let said = step.run(true, Search::Host);
    assert_eq!(
        step.invocations(),
        before,
        "the roll called the settings writer again, overriding a preference the user may have set"
    );
    assert!(
        said.contains("leaving it as it is"),
        "the roll skipped silently, so `re-installed` would be a lie: {said:?}"
    );

    // 3. A writer that fails is reported rather than swallowed — the same silence, other branch.
    std::fs::remove_file(&step.settings).unwrap();
    step.stub(Writer::Fails);
    let complained = step.run(false, Search::Host);
    assert!(
        complained.contains("could not state"),
        "a failed write said nothing: {complained:?}"
    );

    // 4. The branch the exit status cannot see, and the reason this step reads the file instead. A
    // writer that returns SUCCESS having written nothing is what the real `kiro-cli settings` does
    // here: a step that believed the status reported nothing, left the preference unstated, and —
    // because the gate above reads that same absent file — took this branch again on every launch
    // that followed, announcing a success it never obtained.
    step.stub(Writer::ClaimsToHaveStated);
    assert!(
        !step.settings.exists(),
        "the fixture starts with nothing stated"
    );
    let lied = step.run(false, Search::Host);
    assert!(
        lied.contains("could not state"),
        "a writer that exited zero having written nothing was taken at its word: {lied:?}"
    );
}

#[test]
fn the_kiro_install_step_decides_without_a_program_its_path_may_not_carry() {
    // The step decides whether to state the preference by looking at the app home's settings file.
    // It must answer that question with what a bundle is guaranteed — the shell's builtins and the
    // tools it declares itself — because a probe spawned from `PATH` reports "not found" and "not
    // stated" through the same exit status. On a host whose `PATH` does not carry the probe, a step
    // resting on one reads its own failure as an absence and restates a preference the user has
    // since changed, which is the one thing this step exists not to do.
    //
    // The `PATH` here therefore carries the declared writer and nothing else. That the writer is
    // reachable is the point: the step is free to call it, and what holds is that it does not.
    let step = KiroStep::new();
    step.stub(Writer::States);
    std::fs::write(&step.settings, "{\"telemetry.enabled\": true}\n").unwrap();

    let said = step.run(true, Search::WriterOnly);

    assert_eq!(
        step.invocations(),
        "",
        "the step reached for a program this `PATH` does not carry, read the failure as an unstated \
         preference, and called the writer: {:?}",
        step.invocations()
    );
    assert_eq!(
        std::fs::read_to_string(&step.settings).unwrap(),
        "{\"telemetry.enabled\": true}\n",
        "the stated preference was overwritten"
    );
    assert!(
        said.contains("leaving it as it is"),
        "the step did not report the preference it found: {said:?}"
    );
}

#[test]
fn every_shipped_profile_resolves_the_egress_groups_it_references() {
    // Invariant 3 of the bundle test above reaches a profile only through its namesake bundle, so
    // the profiles that have none — the desktop and web builds, and the agents packaged by a
    // bootstrap or a source checkout — were never checked. They reference groups too, and a
    // reference to a fragment that does not ship is fail-closed: the launch loses the whole lane,
    // and the header's `sbx net groups import` line points at a file that is not there.
    //
    // This walks `examples/app/` directly, so a profile is covered whether or not a bundle exists
    // for it.
    let shipped_groups = shipped_groups();

    let mut checked = 0;
    for path in shipped_files("examples/app") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let profile = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        if let Some(schema::NetworkField::Table(t)) = &profile.network {
            for (label, list) in [("allow", &t.allow), ("deny", &t.deny), ("mute", &t.mute)] {
                for rule in list {
                    if let Some(group) = rule.strip_prefix('@') {
                        assert!(
                            shipped_groups.contains_key(group),
                            "`examples/app/{name}.toml` references @{group} in its {label} list, \
                             but `examples/net-groups/{group}.toml` does not exist — the lane it \
                             names would resolve to nothing"
                        );
                    }
                }
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 60,
        "expected the shipped profiles to be checked, saw {checked}"
    );
}

#[test]
fn every_shipped_profile_header_names_the_egress_groups_it_needs() {
    // A profile's header is the import list a reader follows: the bundle, the profile, and the
    // `sbx net groups import` lines for every fragment the launch resolves. A reader who imports
    // what it names and nothing else must end with a complete lane, so every profile that reaches
    // a group — through its own rules or its bundle's — names it there. A missing line is a group
    // the reader is warned about at import time, and the lane is silently narrower than the
    // profile claims. The bundle header carries the same list
    // (`every_shipped_bundle_header_names_the_egress_groups_it_references`), so a reader importing
    // from either file ends at the same set.
    //
    // Only the LEADING comment block counts, and that is the contract asserted rather than an
    // accident of the current tree. An import instruction written further down sits beside the
    // rule it enables and speaks for that rule alone — hermes points at `openrouter.toml` next to
    // a commented-out, optional `@openrouter` — so it promises nothing about the rest. A group
    // named in a mid-file comment is therefore not read as part of any list.
    //
    // One direction only: everything referenced must be named. The reverse (a header naming a
    // group nothing references) is not asserted, because a header may legitimately name the
    // fragment an optional, commented-out rule would need.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut needing = 0;
    let mut missing: Vec<String> = Vec::new();

    for path in shipped_files("examples/app") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let text = std::fs::read_to_string(&path).expect("read the profile");

        let declared = header_named_groups(&text);

        // What the launch actually resolves: the profile's own group references plus those of
        // every bundle it names, which is what `sbx app import` warns about when one is undefined.
        let profile = schema::parse_app(&std::fs::read(&path).expect("read the profile")).unwrap();
        let mut required: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if let Some(schema::NetworkField::Table(t)) = &profile.network {
            required.extend(super::group_refs(
                t.allow
                    .iter()
                    .chain(&t.deny)
                    .chain(&t.mute)
                    .chain(t.reserve.keys()),
            ));
        }
        for used in &profile.uses {
            let bundle_path = root.join(format!("examples/bundle/{used}.toml"));
            assert!(
                bundle_path.exists(),
                "`examples/app/{name}.toml` names the bundle `{used}`, which ships no file"
            );
            let bundle = shipped_bundle(&bundle_path);
            required.extend(super::group_refs(
                bundle
                    .allow
                    .iter()
                    .chain(&bundle.deny)
                    .chain(&bundle.mute)
                    .chain(bundle.reserve.keys()),
            ));
        }

        if !required.is_empty() {
            needing += 1;
        }
        for group in required.difference(&declared) {
            missing.push(format!(
                "`examples/app/{name}.toml` reaches @{group} through its own rules or its bundle, \
                 and its header does not name it — add `sbx net groups import \
                 examples/net-groups/{group}.toml` to the header's EGRESS GROUPS block"
            ));
        }
    }

    assert!(
        missing.is_empty(),
        "{} header(s) name an incomplete set of egress groups:\n{}",
        missing.len(),
        missing.join("\n")
    );
    assert!(
        needing >= 40,
        "expected the profiles that reach a group to be checked, saw {needing}"
    );
}

#[test]
fn every_shipped_bundle_header_names_the_egress_groups_it_references() {
    // A bundle's header is the list a reader follows before importing it: its REQUIRES block names
    // the fragments to import first. A group the bundle references and the block leaves out is one
    // that reader never imports, so the import warns that it is undefined and the lane resolves to
    // nothing: hosts it would have admitted are refused, refusals it would have muted fill the log.
    //
    // Unlike a profile, a bundle has no choice to make here. Every bundle that references a group
    // carries the block, so the obligation holds for each of them, not only for those that already
    // enumerate.
    let mut referencing = 0;
    let mut missing: Vec<String> = Vec::new();
    for path in shipped_files("examples/bundle") {
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bundle = shipped_bundle(&path);
        let required = super::group_refs(
            bundle
                .allow
                .iter()
                .chain(&bundle.mute)
                .chain(&bundle.deny)
                .chain(bundle.reserve.keys()),
        );
        if required.is_empty() {
            continue;
        }
        referencing += 1;
        let declared =
            header_named_groups(&std::fs::read_to_string(&path).expect("read the bundle"));
        for group in required.iter().filter(|g| !declared.contains(*g)) {
            missing.push(format!(
                "`examples/bundle/{name}.toml` references @{group} but its header never says to \
                 import it — add `sbx net groups import examples/net-groups/{group}.toml` to its \
                 REQUIRES block"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "{} bundle header(s) leave out a group they reference:\n{}",
        missing.len(),
        missing.join("\n")
    );
    assert!(
        referencing >= 40,
        "expected the bundles that reference a group to be checked, saw {referencing}"
    );
}

/// The rules a shipped file writes out although a shipped group carries them too, as
/// `(file, rule)` pairs, each under the reason it is not taken from the group.
///
/// An entry that no longer matches a rule fails the guard that reads this list, so the list cannot
/// keep an exception that is gone.
const RESTATED_ON_PURPOSE: &[(&str, &str)] = &[
    // The OAuth userinfo endpoint. Antigravity takes the in-cage sign-in lane, which leaves this
    // path out on purpose (only some flows read it), and `google-oauth`, the group that carries it,
    // is the other posture: a sign-in opened in the host browser.
    (
        "examples/bundle/antigravity.toml",
        "{GET} https://www.googleapis.com/oauth2/*",
    ),
];

#[test]
fn no_shipped_rule_restates_an_entry_of_a_shipped_group() {
    // A rule written into a profile or a bundle when a shipped group already carries it is a second
    // copy of one decision, and copies drift: the spellcheck dictionary that `chromium-spellcheck`
    // holds, or the hosts of a Google sign-in, would end up admitted in as many spellings as there
    // are files. The cure is the `@group` reference. Where taking the whole group would widen what
    // a file reaches, the file keeps its rule and `RESTATED_ON_PURPOSE` says why.
    //
    // The comparison is textual, on the entry as written. It does not see a rule a wider one
    // already covers, such as a group's `www.gstatic.com` beside a file's `*.gstatic.com`: that is
    // the policy engine's question, and the wider rule is a choice its own comment explains.
    let mut carriers: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (group, entries) in shipped_groups() {
        for entry in entries {
            carriers
                .entry(entry.trim().to_string())
                .or_default()
                .push(group.clone());
        }
    }
    assert!(
        carriers.len() >= 20,
        "the shipped groups carry only {} entries, so the scan would pass vacuously",
        carriers.len()
    );

    let mut restated = Vec::new();
    let mut excused = std::collections::BTreeSet::new();
    for ShippedTables { source, egress, .. } in shipped_tables() {
        for (label, list) in &egress {
            for rule in list {
                let rule = rule.trim();
                let Some(groups) = carriers.get(rule) else {
                    continue;
                };
                if RESTATED_ON_PURPOSE.contains(&(source.as_str(), rule)) {
                    excused.insert((source.clone(), rule.to_string()));
                    continue;
                }
                restated.push(format!(
                    "`{source}` writes {rule:?} in its {label} list, which @{} already carries — \
                     reference the group instead",
                    groups.join(" and @")
                ));
            }
        }
    }
    let stale: Vec<&(&str, &str)> = RESTATED_ON_PURPOSE
        .iter()
        .filter(|(file, rule)| !excused.contains(&(file.to_string(), rule.to_string())))
        .collect();
    assert!(
        restated.is_empty(),
        "{} rule(s) restate an entry a shipped group carries:\n{}",
        restated.len(),
        restated.join("\n")
    );
    assert!(
        stale.is_empty(),
        "RESTATED_ON_PURPOSE names rules no shipped file writes any more: {stale:?}"
    );
}

#[test]
fn every_shipped_group_has_a_row_in_the_groups_page() {
    // The groups page is where a reader finds the shipped fragments by name, the way the catalogue
    // lists the profiles and the bundles page the bundles. Each group needs a row, and the row's two
    // mechanical cells are derived rather than trusted: the list the group is referenced from, read
    // off every shipped file, and the number of entries it carries. A row naming a group that does
    // not ship is refused too, since a reader would look for a file that is not there.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/networking/groups.md"))
        .expect("the groups page exists");
    let groups = shipped_groups();
    let mut slots: std::collections::BTreeMap<String, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for ShippedTables { egress, .. } in shipped_tables() {
        for (label, list) in egress {
            for group in super::group_refs(list.iter()) {
                slots.entry(group).or_default().insert(label);
            }
        }
    }

    let mut wrong = Vec::new();
    for (name, entries) in &groups {
        if table_row(&page, name).is_none() {
            wrong.push(format!("`{name}`: no row in the groups page"));
            continue;
        }
        let list = slots.get(name).map_or_else(
            || "none".to_string(),
            |labels| labels.iter().copied().collect::<Vec<_>>().join(", "),
        );
        let count = match entries.len() {
            1 => "1 entry".to_string(),
            n => format!("{n} entries"),
        };
        for (column, want) in [(2, list), (3, count)] {
            let said = table_cell(&page, name, column).unwrap_or_default();
            if said != want {
                wrong.push(format!(
                    "`{name}`: cell {column} says {said:?} where the catalogue gives {want:?}"
                ));
            }
        }
    }
    for line in page.lines().filter(|l| l.starts_with("| `")) {
        let named = line.split('`').nth(1).unwrap_or_default();
        if !groups.contains_key(named) {
            wrong.push(format!("`{named}`: a row for a group that does not ship"));
        }
    }
    assert!(
        groups.len() >= 10,
        "expected the shipped groups to be checked, saw {}",
        groups.len()
    );
    wrong.sort();
    assert!(
        wrong.is_empty(),
        "the groups page describes these groups wrong: {wrong:#?}"
    );
}

/// The version a URL path names, if it names one: the first run of digits and dots that carries a
/// dot, so `AionUi-2.1.47-final-linux-amd64.deb` answers `2.1.47` and
/// `binary-amd64/Packages` answers nothing.
///
/// The dot is what separates a version from an architecture or an API generation: `amd64`, `x86_64`
/// and a `/v1/` path prefix all carry digits and none of them moves when the vendor ships. Only the
/// path is read, never the host, so `s3.us-west-2.amazonaws.com` cannot be mistaken for one.
fn version_named_in(path: &str) -> Option<String> {
    let bytes: Vec<char> = path.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == '.') {
            i += 1;
        }
        let run: String = bytes[start..i].iter().collect();
        if run.contains('.') && run.trim_end_matches('.').contains('.') {
            return Some(run.trim_end_matches('.').to_string());
        }
    }
    None
}

/// Why a declared package can never reach a version newer than the one it names, or `None` when
/// something moves it.
///
/// **The question the freshness guard does not ask.** `catalogue_freshness` asks whether a package
/// can still be *found*; a URL naming a fixed artifact answers yes forever, however many releases
/// upstream ships after it. A file cannot say that what it points at has been overtaken — but it
/// can say that nothing in the declaration will ever point anywhere else, and that is what this
/// reads.
///
/// **Three shapes freeze.** A `deb:`/`appimage:`/`tarball:`/`binary:` locator that is a URL with a
/// version in its path (the `github:`, `apt:` and `resolve` forms all ask a vendor at every
/// resolve, so they move); a `mise:` token carrying `<tool>@<version>`, which pins mise's own
/// selection; and a `flake:` reference carrying a revision, a version for its `ref` or one in the
/// path of its URL, which pins the input: any other `ref` is a branch, which moves. Everything else
/// moves by construction: `nix:` follows the channel's nixpkgs revision, and an inline
/// `[flakes.<name>]` names no version at all.
///
/// **What it cannot see.** A `resolve` command whose vendor quietly stopped advancing still looks
/// like it moves, because the declaration does. That case needs the vendor asked, which is
/// `catalogue_freshness`'s half of the job; this one runs offline and catches the shape at the
/// moment it is written.
fn frozen_at_the_version_it_names(locator: &str) -> Option<String> {
    // A version as a vendor tags it, with or without a `v` before it.
    let is_a_version = |name: &str| {
        name.strip_prefix('v')
            .unwrap_or(name)
            .starts_with(|c: char| c.is_ascii_digit())
    };
    // The path of a URL alone, what follows its `//` here: a host carries digits that never move.
    let frozen_url = |url: &str| {
        version_named_in(url.split_once('/')?.1)
            .map(|v| format!("the URL names version `{v}` and nothing in the declaration moves it"))
    };
    let (backend, rest) = locator.split_once(':')?;
    match backend {
        "deb" | "appimage" | "tarball" | "binary" => {
            if rest == "resolve" || rest.starts_with("github:") || rest.starts_with("apt:") {
                return None;
            }
            frozen_url(rest.split_once("//")?.1)
        }
        "mise" => {
            // mise spells a version `<tool>@<version>`, and an npm scope spells an `@` that is not
            // one — so only the segment past the last `/` is read, where a scope's `@` cannot be.
            let last = rest.rsplit('/').next().unwrap_or(rest);
            let (_, after) = last.split_once('@')?;
            is_a_version(after).then(|| format!("the token pins mise to version `{after}`"))
        }
        "flake" => {
            // `github:<owner>/<repo>` follows the repo; a third segment, or a `rev=` parameter,
            // pins it to one commit. A URL has as many segments as its host gives it, so there the
            // path is read for a version, as an archive's names one.
            let reference = rest.split('#').next().unwrap_or(rest);
            if reference.contains("rev=") {
                return Some("the flake reference pins a revision".to_string());
            }
            let named = reference
                .split(['?', '&'])
                .find_map(|parameter| parameter.strip_prefix("ref="))
                .map(|name| name.strip_prefix("refs/tags/").unwrap_or(name));
            if let Some(tag) = named.filter(|name| is_a_version(name)) {
                return Some(format!("the flake reference pins the tag `{tag}`"));
            }
            let (_scheme, path) = reference.split_once(':')?;
            if let Some(url) = path.strip_prefix("//") {
                return frozen_url(url.split('?').next().unwrap_or(url));
            }
            (path.split('/').count() > 2)
                .then(|| "the flake reference names a revision after the repository".to_string())
        }
        _ => None,
    }
}

/// The predicate above, held to the shapes this catalogue has actually shipped — including the two
/// that went stale in production, spelled as they were written — and to the other spellings a
/// declaration may give a version.
#[test]
fn the_frozen_declaration_predicate_answers_on_shapes_this_catalogue_has_shipped() {
    // Frozen, under every spelling: a direct URL, a token, a revision, a tag.
    for (locator, why) in [
        (
            "deb:https://github.com/iOfficeAI/AionUi/releases/download/v2.1.47-final/AionUi-2.1.47-final-linux-amd64.deb",
            "2.1.47",
        ),
        (
            "binary:https://storage.googleapis.com/grok-build-public-artifacts/cli/grok-1.0.4-linux-x86_64",
            "1.0.4",
        ),
        ("mise:npm:cline@3.0.55", "3.0.55"),
        ("mise:github:o/r@v1.2.3", "v1.2.3"),
        ("flake:github:o/r?ref=v1.2.3", "v1.2.3"),
        (
            "flake:git+https://h.example/r?dir=nix&ref=refs/tags/1.2.3#x",
            "1.2.3",
        ),
        ("flake:https://h.example/o/r/archive/v1.2.3.tar.gz", "1.2.3"),
        (
            "flake:github:NousResearch/hermes-agent/1a2b3c4#default",
            "revision",
        ),
    ] {
        let answer = frozen_at_the_version_it_names(locator)
            .unwrap_or_else(|| panic!("{locator} is frozen and must be reported"));
        assert!(
            answer.contains(why),
            "{locator}: the reason must name what pins it, saw {answer}"
        );
    }
    // Moving: the live declarations, the documented rolling forms, and a branch or a host whose name
    // carries digits.
    for locator in [
        "deb:resolve",
        "deb:github:iOfficeAI/AionUi",
        "deb:apt:https://downloads.claude.ai/claude-desktop/apt/stable/dists/stable/main/binary-amd64/Packages",
        "deb:https://github.com/o/r/releases/latest/download/app-x86_64.deb",
        "tarball:resolve",
        "binary:resolve",
        "mise:npm:@ampcode/cli",
        "mise:aqua:x.ai/cli/grok",
        "nix:chromium",
        "flake:github:NousResearch/hermes-agent#default",
        "mise:npm:cline@latest",
        "flake:github:o/r?ref=nixos-unstable",
        "flake:git+https://h.example/o/r?ref=refs/heads/1.x",
        "flake:https://h.example/o/r/archive/main.tar.gz?ref=nixos-24.11",
    ] {
        assert_eq!(
            frozen_at_the_version_it_names(locator),
            None,
            "{locator} moves and must not be reported"
        );
    }
}

/// Every package the catalogue ships can reach a newer version than the one it names.
///
/// An app that can only ever run one hand-pinned version is not shipped. The guard that asks a
/// vendor anything asks whether the package can still be *found*, and a fixed URL answers yes for
/// as long as the bytes are served. This one asks whether it can be *left*, which a file can answer
/// on its own.
#[test]
fn no_shipped_package_is_frozen_at_the_version_it_names() {
    let mut checked = 0;
    for dir in ["examples/bundle", "examples/app"] {
        for path in shipped_files(dir) {
            let bytes = std::fs::read(&path).expect("read the file");
            let packages = if dir == "examples/bundle" {
                shipped_bundle(&path).packages
            } else {
                schema::parse_app(&bytes)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
                    .packages
            };
            for (name, locator) in &packages {
                assert_eq!(
                    frozen_at_the_version_it_names(locator),
                    None,
                    "{dir}/{}: `{name}` cannot roll forward — {}. Declare a form that asks the \
                     vendor at each resolve: `<backend>:resolve` with a command that prints the \
                     current URL, `github:<owner>/<repo>`, or `apt:<index>`.",
                    path.file_name().unwrap().to_string_lossy(),
                    frozen_at_the_version_it_names(locator).unwrap_or_default()
                );
                checked += 1;
            }
        }
    }
    // The catalogue's own size calibrates the walk: one that stopped finding files would pass while
    // checking nothing. The floor is well under today's count, so adding a profile never fails it
    // and deleting the directory always does.
    assert!(
        checked >= 140,
        "expected the whole catalogue to be read, saw {checked} package declarations"
    );
}

/// What a shipped app may change on a registry or a forge anybody may publish to, by name. Code of
/// the cage may use such a lane under any token it holds, so an app that installs a package or
/// clones a repository has the reads alone, and one that is given more is written down here.
#[test]
fn a_shipped_app_publishes_only_where_it_is_written_down() {
    let policies = shipped_egress_policies();
    let may = |host: &str, path: &str, method: &str| -> Vec<&str> {
        let allowed = |policy: &crate::allowlist::EgressPolicy| {
            let decided = policy.explain(host, 443, path, method);
            matches!(decided, crate::allowlist::Decision::AllowedBy(_))
        };
        let of = policies.iter().filter(|(_, policy)| allowed(policy));
        of.map(|(name, _)| name.as_str()).collect()
    };
    let npm = "registry.npmjs.org";
    assert!(may(npm, "/a-package", "PUT").is_empty());
    let push = "/someone/theirs.git/git-receive-pack";
    assert_eq!(may("github.com", push, "POST"), ["freebuff-desktop"]);
    let api = may("api.github.com", "/graphql", "POST");
    assert_eq!(api, ["copilot", "freebuff-desktop"]);

    // A lane that carries reads alone opens what each app reads.
    let reads = may(npm, "/a-package", "GET");
    let fetching = [
        "aionui",
        "freebuff-desktop",
        "opencode-desktop",
        "opencode-v2-desktop",
        "openwork",
        "orca-desktop",
    ];
    for name in fetching {
        assert!(reads.contains(&name), "{name}");
    }
    for (host, path, app) in [
        (
            "main.vscode-cdn.net",
            "/extensions/chat.json",
            "antigravity",
        ),
        (
            "hermes-agent.nousresearch.com",
            "/docs/api/model-catalog.json",
            "hermes",
        ),
        (
            "hermes-agent.nousresearch.com",
            "/docs/api/model-catalog.json",
            "hermes-desktop",
        ),
    ] {
        assert!(may(host, path, "GET").contains(&app), "{app}: {host}");
        assert!(may(host, path, "POST").is_empty(), "{host}");
    }
    // The negotiation of a clone is a POST below the very address the step clones.
    let step = shipped_install_step("trae");
    let named = step.split_once("\nrepo_url=\"https://github.com");
    let (repository, _) = named.unwrap().1.split_once('"').unwrap();
    assert!(step.contains("git clone --depth 1 \"$repo_url\""));
    let clone = format!("{repository}/git-upload-pack");
    let clones = may("github.com", &clone, "POST");
    assert!(
        clones.contains(&"trae") && clones.contains(&"t3code"),
        "{clones:?}"
    );
}

/// OpenRouter is a choice of the person's own beside a key: the Hermes apps sign in with an
/// account, and open none of it until that line is uncommented.
#[test]
fn the_hermes_apps_open_no_provider_their_account_does_not_use() {
    let mut read = 0;
    for (name, policy) in shipped_egress_policies() {
        if name.starts_with("hermes") {
            read += 1;
            let decided = policy.explain("openrouter.ai", 443, "/api/v1/chat/completions", "POST");
            let allowed = matches!(decided, crate::allowlist::Decision::AllowedBy(_));
            assert!(!allowed, "{name}");
        }
    }
    assert_eq!(read, 4);
}

/// The account token of these apps goes to two hosts of their service. One whose policy does not
/// group them has the second refused by the tripwire.
#[test]
fn a_shipped_app_groups_the_hosts_its_account_token_goes_to() {
    use crate::allowlist::shared_credential_covers;
    let nous = ["portal.nousresearch.com", "inference-api.nousresearch.com"];
    let policies = shipped_egress_policies();
    for (name, hosts) in [
        (
            "claude-code",
            ["api.anthropic.com", "mcp-proxy.anthropic.com"],
        ),
        ("claude-desktop", ["api.anthropic.com", "claude.ai"]),
        ("hermes", nous),
        ("hermes-desktop", nous),
        ("hermes-web", nous),
        ("hermes-webui", nous),
    ] {
        let of = policies.iter().find(|(app, _)| app == name);
        let (_, policy) = of.unwrap_or_else(|| panic!("`{name}` has no egress policy"));
        let holds =
            |group: &[String], host| group.iter().any(|e| shared_credential_covers(e, host));
        let mut groups = policy.shared_credential().iter();
        assert!(
            groups.any(|group| hosts.iter().all(|host| holds(group, host))),
            "`{name}` does not group {hosts:?}"
        );
    }
}

/// A host a shipped group names is one the app opens. One it does not open is a host the token may
/// travel to the day somebody allows it for another reason.
#[test]
fn a_shipped_credential_group_names_only_hosts_its_app_opens() {
    let mut read = 0;
    for (name, policy) in shipped_egress_policies() {
        let host = |rule: &crate::allowlist::Rule| {
            let rule = rule.to_string();
            let to = rule.split_once("} ").map_or(&*rule, |(_, to)| to);
            let to = to.split_once("://").map_or(to, |(_, to)| to);
            to.split(['/', ':']).next().unwrap_or(to).to_string()
        };
        let open: Vec<String> = policy.allow_rules().iter().map(host).collect();
        for entry in policy.shared_credential().iter().flatten() {
            read += 1;
            let covers = |host: &String| {
                let host = host.trim_start_matches("*.");
                crate::allowlist::shared_credential_covers(entry, host)
            };
            assert!(
                open.iter().any(covers),
                "`{name}` groups `{entry}`, which it does not open"
            );
        }
    }
    assert!(read > 20, "the scan read {read} host(s)");
}

/// One `[secret."<host>"]` block of a page or a profile, commented out or not.
#[derive(Clone, Debug, Default, PartialEq)]
struct KeyBlock {
    /// The destination, without the path a recipe narrows it by.
    host: String,
    /// The variable its `env://` source names on the host.
    variable: String,
    /// The header it writes, and how it shapes the value.
    header: (String, String),
}

/// Every [`KeyBlock`] of `text`.
fn key_blocks(text: &str) -> Vec<KeyBlock> {
    let mut blocks: Vec<KeyBlock> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim_start_matches(['#', ' ']);
        if line.starts_with('[') {
            let named = line.strip_prefix("[secret.\"");
            let host = named.and_then(|rest| rest.split_once("\"]"));
            inside = host.is_some();
            blocks.extend(host.map(|(host, _)| KeyBlock {
                host: host.split('/').next().unwrap_or_default().to_string(),
                ..KeyBlock::default()
            }));
        }
        let (Some(block), Some((key, value))) = (blocks.last_mut(), line.split_once('=')) else {
            continue;
        };
        let value = value.trim_start().strip_prefix('"');
        let Some((value, _)) = value.and_then(|v| v.split_once('"')).filter(|_| inside) else {
            continue;
        };
        match key.trim_end() {
            "from" => {
                let variable = value.strip_prefix("env://").unwrap_or_default();
                block.variable = variable.to_string();
            }
            "header" => block.header.0 = value.to_string(),
            "type" => block.header.1 = value.to_string(),
            _ => {}
        }
    }
    blocks
}

/// A table below a block is no part of it, whatever keys it has.
#[test]
fn a_key_block_ends_where_the_next_table_begins() {
    let text = "#[secret.\"a.test/v1/*\"]\n#from = \"env://A_KEY\"\n#header = \"x-key\"\n\
                #type = \"raw\"\n\n[service.b]\ntype = \"oneshot\"\n";
    let block = KeyBlock {
        host: "a.test".to_string(),
        variable: "A_KEY".to_string(),
        header: ("x-key".to_string(), "raw".to_string()),
    };
    assert_eq!(key_blocks(text), [block]);
}

/// [`key_blocks`] of every shipped profile, each with the profile's name.
fn shipped_key_blocks() -> Vec<(String, KeyBlock)> {
    let of = |path: std::path::PathBuf| {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let profile = std::fs::read_to_string(&path).expect("read the profile");
        let named = move |block| (name.clone(), block);
        key_blocks(&profile).into_iter().map(named)
    };
    shipped_files("examples/app")
        .into_iter()
        .flat_map(of)
        .collect()
}

/// The variable a shipped `[secret]` block reads on the host, commented out or not, is sent to the
/// hosts of one domain. One that two providers' blocks read hands the key of the first to the
/// second, for a person who has it in their shell and uncomments the other.
#[test]
fn no_shipped_profile_sends_the_key_of_one_provider_to_another() {
    use std::collections::BTreeMap;
    let mut sent: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (name, block) in shipped_key_blocks() {
        if block.variable.is_empty() {
            continue;
        }
        let host = &block.host;
        let dot = host.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
        let hosts = sent.entry(block.variable.clone()).or_default();
        hosts.insert(host[dot..].to_string(), name);
    }
    assert!(sent.len() > 15, "the scan read {} variable(s)", sent.len());
    let shared: Vec<_> = sent.iter().filter(|(_, hosts)| hosts.len() > 1).collect();
    assert!(
        shared.is_empty(),
        "a variable is sent to more than one domain, each here with a profile that does: {shared:#?}"
    );
}

/// A provider's recipe and the profiles that call it read its key from the same variable and hand
/// it over in the same header. Following one after the other, a person keeps one key in one
/// variable, and the placeholder is replaced where the client put it.
///
/// Where they differ, the reason is the client's: what it reads, or the header it sends. The rest
/// of the block is the recipe's all the same.
#[test]
fn a_recipe_and_the_profiles_hand_a_provider_its_key_alike() {
    enum Own {
        Variable(&'static str),
        Header(&'static str, &'static str),
    }
    // The host, the one profile it is about or `*`, and what that profile writes of its own.
    const THE_CLIENTS_OWN: [(&str, &str, Own); 3] = [
        // The recipe says to name the header the client sends, and these clients send this one.
        ("api.anthropic.com", "*", Own::Header("x-api-key", "raw")),
        // These two name the variable their agent reads in the cage, and not the vendor's SDKs.
        ("api.meta.ai", "muse", Own::Variable("META_API_KEY")),
        (
            "generativelanguage.googleapis.com",
            "deepagents-code",
            Own::Variable("GOOGLE_API_KEY"),
        ),
    ];
    let with = |recipe: &KeyBlock, own: &Own| {
        let mut block = recipe.clone();
        match own {
            Own::Variable(name) => block.variable = name.to_string(),
            Own::Header(name, kind) => block.header = (name.to_string(), kind.to_string()),
        }
        block
    };
    let recipes = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/secrets");
    let pages = crate::testutil::files_under(&recipes, &["md"]);
    let told: Vec<KeyBlock> = pages
        .iter()
        .filter(|page| page.parent() != Some(recipes.as_path()))
        .flat_map(|page| key_blocks(&crate::testutil::read_listed(page).expect("the recipe")))
        .collect();
    assert!(told.len() > 40, "{} recipe(s) read", told.len());

    let (mut wrong, mut compared) = (Vec::new(), 0);
    let mut excused = std::collections::BTreeSet::new();
    for (name, block) in shipped_key_blocks() {
        let same_host: Vec<&KeyBlock> = told.iter().filter(|r| r.host == block.host).collect();
        if same_host.is_empty() {
            continue;
        }
        compared += 1;
        if same_host.contains(&&block) {
            continue;
        }
        let own = THE_CLIENTS_OWN.iter().position(|(host, who, own)| {
            *host == block.host
                && (*who == name || *who == "*")
                && same_host.iter().any(|recipe| with(recipe, own) == block)
        });
        match own {
            Some(own) => drop(excused.insert(own)),
            None => wrong.push(format!("{name}: {block:?}, and the recipe: {same_host:?}")),
        }
    }
    assert!(compared > 60, "only {compared} blocks were compared");
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(excused.len(), THE_CLIENTS_OWN.len(), "{excused:?}");
}

/// An agent that would replace itself is told not to: the version a launch finds is the one
/// `sbx upgrade` put there, and moves when a person asks for it.
#[test]
fn the_agents_that_update_themselves_leave_their_version_to_sbx() {
    for (name, variable, value) in [
        ("amp", "AMP_SKIP_UPDATE_CHECK", "1"),
        (
            "atomic-agent",
            "ATOMIC_AGENT_UPDATE_CHECK_ON_STARTUP",
            "false",
        ),
        ("auggie", "AUGMENT_DISABLE_AUTO_UPDATE", "1"),
        ("cline", "CLINE_NO_AUTO_UPDATE", "1"),
        ("codebuddy", "DISABLE_AUTOUPDATER", "1"),
        ("droid", "FACTORY_DROID_AUTO_UPDATE_ENABLED", "false"),
        ("grok", "GROK_DISABLE_AUTOUPDATER", "1"),
        ("muse", "MUSE_NO_AUTO_UPDATE", "1"),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("examples/bundle/{name}.toml"));
        let set = shipped_bundle(&path).env.get(variable).cloned();
        assert_eq!(set.as_deref(), Some(value), "{name}: {variable}");
    }
}

/// A profile that opens the host's sound server under a network policy says that the policy does not
/// cover it: the server loads modules that reach the network from the host.
#[test]
fn a_shipped_profile_with_audio_says_what_its_network_policy_does_not_cover() {
    let mut open = 0;
    for path in shipped_files("examples/app") {
        let profile = std::fs::read_to_string(&path).expect("read the profile");
        let Some((before, _)) = profile.split_once("\naudio = true\n") else {
            continue;
        };
        open += 1;
        let comment = before.rsplit("\n").take_while(|line| line.starts_with('#'));
        assert!(
            comment
                .into_iter()
                .any(|line| line.contains("Sound server modules")),
            "{} opens the sound server without saying so",
            path.display()
        );
    }
    assert!(open >= 5, "the scan read {open} profile(s) with audio");
}

/// The catalogue as the loader resolves it: every shipped app, with the shipped groups declared and
/// the shipped bundles folded in.
fn shipped_apps() -> super::Resolved {
    shipped_apps_as(|_, text| text)
}

/// [`shipped_apps`] with each app's profile as `written` gives it, from its name and its text.
fn shipped_apps_as(written: impl Fn(&str, String) -> String) -> super::Resolved {
    let toml_files = |dir: &str| -> Vec<(String, Vec<u8>)> {
        shipped_files(dir)
            .into_iter()
            .map(|p| {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                (stem, std::fs::read(&p).unwrap())
            })
            .collect()
    };

    // The shipped groups, declared where the loader puts them: the global config's own table.
    let mut text = String::from("[network]\nmode = \"deny\"\n\n[network.groups]\n");
    for (name, bytes) in toml_files("examples/net-groups") {
        let group = schema::parse_group(&bytes).unwrap_or_else(|e| panic!("group {name}: {e}"));
        let entries =
            toml::Value::Array(group.entries.into_iter().map(toml::Value::String).collect());
        text.push_str(&format!("\"{name}\" = {entries}\n"));
    }
    let mut global = schema::parse(text.as_bytes()).expect("the groups parse as a global config");
    for (name, bytes) in toml_files("examples/app") {
        let text = written(&name, String::from_utf8(bytes).unwrap());
        let app = schema::parse_app(text.as_bytes()).unwrap_or_else(|e| panic!("app {name}: {e}"));
        global.app.insert(name, app);
    }
    // Each app's `use = [<bundle>, …]` folds in as the loader folds it, so a rule an app takes from
    // its bundle is part of the policy that app launches with.
    let bundles = shipped_files("examples/bundle")
        .into_iter()
        .map(|p| {
            let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
            (stem, shipped_bundle(&p))
        })
        .collect();
    super::load::expand_bundles(
        &mut global.app,
        &bundles,
        &mut super::load::BundleFold::default(),
        super::load::FoldLayer::Profile,
    );
    super::resolve(global, None, &super::PluginRegistry::default())
}

/// The catalogue loads whole, each app with its groups and its bundles, and every app refuses what
/// it does not name. A guard that reads one file alone sees neither a package dropped because its
/// table and its resolver are not named alike, nor an app left without a policy of its own.
#[test]
fn the_shipped_catalogue_loads_whole_and_refuses_by_default() {
    let resolved = shipped_apps();
    assert!(resolved.warnings.is_empty(), "{:#?}", resolved.warnings);
    assert!(resolved.refusals.is_empty(), "{:#?}", resolved.refusals);
    let refuses = |app: &super::ResolvedApp| match &app.network {
        Some(super::NetworkPolicy::Allowlist(policy)) => {
            policy.default_action() == crate::allowlist::DefaultAction::Deny
        }
        _ => false,
    };
    let open: Vec<&String> = resolved
        .apps
        .iter()
        .filter(|(_, app)| !refuses(app))
        .map(|(name, _)| name)
        .collect();
    assert!(open.is_empty(), "open by default: {open:?}");
    let refused: Vec<_> = resolved
        .apps
        .iter()
        .filter(|(_, app)| !app.refusals.is_empty() || !app.warnings.is_empty())
        .map(|(name, app)| (name, &app.refusals, &app.warnings))
        .collect();
    assert!(refused.is_empty(), "{refused:#?}");
    assert_eq!(resolved.apps.len(), shipped_files("examples/app").len());
}

/// The lines of a profile one is invited to uncomment, as the blocks they stand in: a `#` with
/// nothing between it and a key, a table or an entry of a list, which a sentence has a space after.
/// A key its block already has is another choice for it, and a block of its own.
fn commented_blocks(text: &str) -> Vec<std::ops::RangeInclusive<usize>> {
    let key_of = |line: &str| -> Option<String> {
        let (key, _) = line.split_once(" = ")?;
        let named = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
        (!key.is_empty() && key.chars().all(named)).then(|| key.to_string())
    };
    let mut blocks: Vec<std::ops::RangeInclusive<usize>> = Vec::new();
    let (mut keys, mut in_list, mut going) = (Vec::new(), false, false);
    for (at, line) in text.lines().enumerate() {
        let Some(said) = line.trim_start().strip_prefix('#') else {
            (in_list, going) = (false, false);
            continue;
        };
        let key = key_of(said).filter(|_| !in_list);
        let entry = line.starts_with(' ') && said.starts_with(['"', '{']);
        if !(in_list || entry || said.starts_with('[') || said == "]" || key.is_some()) {
            going = false;
            continue;
        }
        if said.starts_with('[') {
            keys.clear();
        }
        let another = key.as_ref().is_some_and(|key| keys.contains(key));
        match blocks.last_mut() {
            Some(block) if going && !another => *block = *block.start()..=at,
            _ => {
                keys.clear();
                blocks.push(at..=at);
            }
        }
        going = true;
        in_list = (in_list || said.trim_end().ends_with("= [")) && said != "]";
        keys.extend(key);
    }
    blocks
}

/// What a shipped profile offers to uncomment holds as it is written once it is uncommented: a key
/// under the table it belongs to, and a block that parses. A block below another table's header
/// would be read as keys of that one, and give nothing.
///
/// A key the profile already sets is what the block is another choice for, and gives way to it.
/// What stands between `<` and `>` is the reader's to replace, and any name does here.
#[test]
fn every_block_a_shipped_profile_offers_to_uncomment_is_read_as_it_is_meant() {
    let uncommented = |text: &str, block: &std::ops::RangeInclusive<usize>| -> String {
        let lines: Vec<&str> = text.lines().collect();
        let offered: Vec<String> = lines[block.clone()]
            .iter()
            .map(|line| line.replacen('#', "", 1).replace(['<', '>'], ""))
            .collect();
        let set = |line: &str| {
            let key = line.split_once(" = ").map(|(key, _)| key);
            key.is_some_and(|key| offered[0].starts_with(&format!("{key} = ")))
        };
        let (before, after) = (&lines[..*block.start()], &lines[block.end() + 1..]);
        let kept = |lines: &[&str]| -> Vec<String> {
            lines
                .iter()
                .filter(|line| !set(line))
                .map(|line| line.to_string())
                .collect()
        };
        [kept(before), offered.clone(), kept(after)]
            .concat()
            .join("\n")
    };
    let mut wrong = Vec::new();
    let mut tried = 0;
    for nth in 0.. {
        let more = std::cell::Cell::new(0);
        let resolved = shipped_apps_as(|_, text| match commented_blocks(&text).get(nth) {
            Some(block) => {
                more.set(more.get() + 1);
                uncommented(&text, block)
            }
            None => text,
        });
        if more.get() == 0 {
            break;
        }
        tried += more.get();
        wrong.extend(resolved.warnings.iter().cloned());
        for (name, app) in &resolved.apps {
            let said = app.refusals.iter().chain(&app.warnings);
            wrong.extend(said.map(|said| format!("{name}, block {}: {said}", nth + 1)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(tried >= 200, "only {tried} blocks were tried");
}

/// A profile that offers a directory of the host's own copy of the app says where it lands: at its
/// host path, which is not where the app looks for its files in the cage. A person who takes it for
/// a shared login would open those files to the cage and have nothing for it.
///
/// A directory of work is told to the app by that very path, and says nothing of it.
#[test]
fn a_shipped_profile_says_where_the_host_files_it_offers_to_bind_appear() {
    let (mut offers, mut wrong) = (0, Vec::new());
    for path in shipped_files("examples/app") {
        let text = std::fs::read_to_string(&path).expect("read the profile");
        let lines: Vec<&str> = text.lines().collect();
        let Some(at) = lines.iter().position(|line| *line == "#binds = [") else {
            continue;
        };
        if lines[at + 1].contains("\"~/work") {
            continue;
        }
        offers += 1;
        let said = lines[..at].iter().rev();
        let mut said: Vec<&str> = said.map_while(|line| line.strip_prefix("# ")).collect();
        said.reverse();
        let said = said.join(" ");
        let told = ["that host path", "those host paths"]
            .iter()
            .any(|at| said.contains(&format!("at {at} and not under the cage's `$HOME`")));
        let promised = ["shares your", "share your", "shares the same login"]
            .iter()
            .any(|promise| said.contains(promise));
        if !told || promised {
            wrong.push(format!("{}: {said}", path.file_name().unwrap().display()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(offers >= 50, "only {offers} profiles were read");
}

/// Every shipped app's egress policy, by app name, as [`shipped_apps`] resolves it: what a launch
/// of that app hands its proxy before the built-in rules are unioned in.
pub(crate) fn shipped_egress_policies() -> Vec<(String, crate::allowlist::EgressPolicy)> {
    shipped_apps()
        .apps
        .iter()
        .filter_map(|(name, app)| match &app.network {
            Some(super::NetworkPolicy::Allowlist(policy)) => {
                Some((name.clone(), (**policy).clone()))
            }
            _ => None,
        })
        .collect()
}

/// Every shipped app's egress policy reaches the proxy intact through the form it is handed
/// ([`crate::allowlist::EgressPolicy::encode`]), with the built-in self-equip rules the proxy
/// unions in, and the rules the shipped groups contribute.
///
/// `==` on a rule ignores `group` and `builtin`, and the SSRF guard reads `builtin`, so equality of
/// the decoded policy proves nothing about them: each rule's two flags are compared on their own,
/// and the bytes are compared after a second encoding. The counts at the end are what keep this
/// from passing on a corpus that never carried the fields it is meant to watch.
#[test]
fn every_shipped_egress_policy_survives_the_transfer_to_the_proxy() {
    use crate::allowlist::{EgressPolicy, Rule};
    let flags = |rules: &[Rule]| -> Vec<(Option<String>, bool)> {
        rules.iter().map(|r| (r.group.clone(), r.builtin)).collect()
    };
    let (mut policies, mut grouped, mut builtin) = (0usize, 0usize, 0usize);
    for (name, policy) in &shipped_egress_policies() {
        // What the proxy works from: the built-ins are unioned in when its context is built.
        let mut allow = policy.allow_rules().to_vec();
        allow.extend(crate::sandbox::builtin_allow_rules());
        let policy = policy
            .clone()
            .with_rules(allow, policy.deny_rules().to_vec());

        let bytes = policy.encode().unwrap();
        let back = EgressPolicy::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(back, policy, "{name}: the decoded policy differs");
        assert_eq!(
            back.encode().unwrap(),
            bytes,
            "{name}: a second encoding differs"
        );
        for (list, a, b) in [
            ("allow", back.allow_rules(), policy.allow_rules()),
            ("deny", back.deny_rules(), policy.deny_rules()),
            ("mute", back.mute_rules(), policy.mute_rules()),
        ] {
            assert_eq!(
                flags(a),
                flags(b),
                "{name}: `{list}` lost a rule's group or builtin flag"
            );
        }
        policies += 1;
        grouped += [
            policy.allow_rules(),
            policy.deny_rules(),
            policy.mute_rules(),
        ]
        .iter()
        .flat_map(|rules| rules.iter())
        .filter(|r| r.group.is_some())
        .count();
        builtin += policy.allow_rules().iter().filter(|r| r.builtin).count();
    }
    assert!(
        policies > 30,
        "only {policies} shipped allowlist policies were checked"
    );
    assert!(
        grouped > 0,
        "no checked rule came from a group, so `group` went unwatched"
    );
    assert!(
        builtin > 0,
        "no checked rule was a built-in, so `builtin` went unwatched"
    );
}

/// The population every guard here reads: the `*.toml` files directly under a directory, a link
/// among them included, in name order.
#[test]
fn the_shipped_files_are_every_toml_directly_under_the_directory_links_included() {
    let dir = TmpDir::new();
    std::fs::write(dir.join("b.toml"), "").unwrap();
    std::fs::write(dir.join("notes.md"), "").unwrap();
    std::fs::create_dir(dir.join("nested")).unwrap();
    std::fs::write(dir.join("nested").join("c.toml"), "").unwrap();
    std::os::unix::fs::symlink(dir.join("b.toml"), dir.join("a.toml")).unwrap();
    let listed = toml_files_in(dir.path());
    assert_eq!(listed, vec![dir.join("a.toml"), dir.join("b.toml")]);
}

/// A script's launches are read off its code, each to its end: a comment launches nothing, a word
/// inside a pattern neither, and an argument on a line a launch continues over is that launch's.
#[test]
fn every_launch_of_a_script_is_read_to_its_end() {
    for (script, made) in [
        ("set -e\nexec app \"$@\"\n", &["exec app \"$@\""][..]),
        ("# exec app \"$@\"\n  exec app\n", &["exec app"]),
        (
            "exec app --a \\\n  --b \\\n  \"$@\"\n",
            &["exec app --a --b \"$@\""],
        ),
        (
            "exec py -c '\nmain()\n' \"$@\"\n",
            &["exec py -c ' main() ' \"$@\""],
        ),
        (
            "if [ -r s ]; then exec app -s \"$@\"; fi\nset -- -x \"$@\"\nexec app\n",
            &[
                "if [ -r s ]; then exec app -s \"$@\"; fi",
                "set -- -x \"$@\"",
                "exec app",
            ],
        ),
        (
            "f=\"$(grep -o '^exec \"[^\"]*\"' f)\"; f=\"${f#exec \\\"}\"\n",
            &[],
        ),
    ] {
        assert_eq!(launches(script), made, "{script:?}");
    }
}

/// A launch forwards its arguments only through a quoted `"$@"`: an unquoted `$@` splits them, and
/// an escaped one is the text of another script.
#[test]
fn only_a_quoted_expansion_forwards_the_arguments() {
    assert!(forwards_its_arguments("exec app --flag \"$@\""));
    for drops in ["exec app", "exec app $@", "exec app \"\\$@\""] {
        assert!(!forwards_its_arguments(drops), "{drops:?}");
    }
}

/// An install step reads the upgrade signal only where `SBX_UPGRADE` is code, its first line
/// included: a mention on a comment line reads nothing.
#[test]
fn only_a_line_of_code_reads_the_upgrade_signal() {
    let step = |script: &str| vec!["bash".to_string(), "-c".to_string(), script.to_string()];
    assert!(reads_the_upgrade_signal(&step(
        "set -e\n[ -n \"${SBX_UPGRADE:-}\" ] || [ ! -e marker ] || exit 0\ninstall\n"
    )));
    for reads_nothing in [
        "# SBX_UPGRADE forces a re-install\nset -e\n[ -e marker ] && exit 0\ninstall\n",
        "set -e\n  # SBX_UPGRADE forces a re-install\n[ -e marker ] && exit 0\ninstall\n",
    ] {
        assert!(
            !reads_the_upgrade_signal(&step(reads_nothing)),
            "{reads_nothing:?}"
        );
    }
}

/// Claude Desktop's own native module (`@ant/claude-native/claude-native-binding.node`) links
/// `libpipewire-0.3.so.0`, which the shared prebuilt library set does not carry, and autoPatchelf
/// refuses the `.deb` outright over an unsatisfied dependency: the app could neither launch nor
/// roll. The bundle names the library for its package alone; this holds it there.
#[test]
fn the_claude_desktop_bundle_carries_the_library_its_native_module_links() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/bundle/claude-desktop.toml");
    let bundle = shipped_bundle(&path);
    let libs = bundle
        .deb
        .get("claude-desktop")
        .map(|table| table.libs.as_slice())
        .unwrap_or_default();
    assert!(
        libs.iter().any(|lib| lib == "pipewire"),
        "the claude-desktop `.deb` needs `pipewire` among its `libs`: {libs:?}"
    );
}

/// Codex Desktop's native `remote-control-device-key.node` addon links the TPM software stack
/// (`libtss2-esys.so.0`, `libtss2-mu.so.0`, `libtss2-tcti-device.so.0`), which the shared prebuilt
/// library set does not carry, and autoPatchelf refuses the `.deb` outright: the app could neither
/// launch nor roll. The bundle names `tpm2-tss` for its package alone; this holds it there.
#[test]
fn the_codex_desktop_bundle_carries_the_library_its_native_module_links() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/bundle/codex-desktop.toml");
    let bundle = shipped_bundle(&path);
    let libs = bundle
        .deb
        .get("codex-desktop")
        .map(|table| table.libs.as_slice())
        .unwrap_or_default();
    assert!(
        libs.iter().any(|lib| lib == "tpm2-tss"),
        "the codex-desktop `.deb` needs `tpm2-tss` among its `libs`: {libs:?}"
    );
}

/// dsh's boot reaches Node's internal module loader through `node-addon-require-builtin`, which
/// recognizes the machine code of the official Node.js builds only: on nixpkgs' node it answers
/// `Unsupported/no-getter` and dsh exits before serving, with no other route to the loader. The
/// bundle names the official build, which mise installs; this holds it there.
#[test]
fn the_deepseek_harness_bundle_runs_on_the_official_node_build() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/bundle/deepseek-harness.toml");
    let bundle = shipped_bundle(&path);
    let node = bundle.packages.get("nodejs");
    assert!(
        node.is_some_and(|locator| locator.starts_with("mise:node@")),
        "the deepseek-harness bundle needs the official node build (`mise:node@…`), not {node:?}"
    );
}

/// MiMo Code's npm package is a Node launcher that downloads the native binary on the first run and
/// unpacks it by spawning `tar -xzf`. The cage's base toolset carries neither `tar` nor `gzip`, so
/// without them the download succeeds and the launch ends on `spawn tar ENOENT`, with nothing to run.
#[test]
fn the_mimo_bundle_carries_the_tools_its_launcher_unpacks_with() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/bundle/mimo.toml");
    let bundle = shipped_bundle(&path);
    for locator in ["nix:gnutar", "nix:gzip"] {
        assert!(
            bundle.packages.values().any(|declared| declared == locator),
            "the mimo bundle needs `{locator}` among its packages: {:?}",
            bundle.packages
        );
    }
}

/// Claude Desktop's login page runs an hCaptcha bot check before any sign-in, and refused, the
/// check never completes and the sign-in buttons do nothing at all, Google's included. The app's
/// resolved policy must let the check post and load its widget.
#[test]
fn the_claude_desktop_policy_lets_the_login_pages_captcha_complete() {
    let policies = shipped_egress_policies();
    let (_, policy) = policies
        .iter()
        .find(|(name, _)| name == "claude-desktop")
        .expect("claude-desktop is a shipped app");
    let allowed = |host: &str, method: &str| {
        matches!(
            policy.explain(host, 443, "/", method),
            crate::allowlist::Decision::AllowedBy(_)
        )
    };
    for host in ["hcaptcha.com", "api.hcaptcha.com", "api2.hcaptcha.com"] {
        for method in ["POST", "OPTIONS"] {
            assert!(
                allowed(host, method),
                "the captcha sends its check to {host} with {method}"
            );
        }
    }
    for host in [
        "js.hcaptcha.com",
        "newassets.hcaptcha.com",
        "c0ffee.w.hcaptcha.com",
    ] {
        assert!(
            allowed(host, "GET"),
            "the captcha loads its widget from {host}"
        );
    }
}

/// A shipped app that signs in with Google in the cage reaches the sign-in page in the locale
/// Google serves it from, and no page of a name that only begins like it.
#[test]
fn the_google_sign_in_group_opens_googles_own_domains_and_no_look_alike() {
    let policies = shipped_egress_policies();
    let (_, policy) = policies
        .iter()
        .find(|(name, _)| name == "antigravity")
        .expect("antigravity is a shipped app");
    for (domain, opened) in [
        ("com", true),
        ("fr", true),
        ("cat", true),
        ("co.uk", true),
        ("com.br", true),
        ("org", false),
        ("wiki", false),
        ("evil.co", false),
        ("ab.cd", false),
        ("co.evil", false),
        ("com.evil.com", false),
    ] {
        let host = format!("accounts.google.{domain}");
        let decided = policy.explain(&host, 443, "/", "POST");
        let allowed = matches!(decided, crate::allowlist::Decision::AllowedBy(_));
        assert_eq!(allowed, opened, "{host}");
    }
}

/// Freebuff's login page runs Cloudflare Turnstile and Google reCAPTCHA before it accepts a
/// sign-in. Refused, the check never completes, the page stops short of the device-code approval
/// the app polls for, and the app stays signed out. Turnstile serves its interactive widget from a
/// subdomain, and reCAPTCHA posts its answer back under its own path on `www.google.com`, which the
/// shared Google sign-in lane opens to reads only.
#[test]
fn the_freebuff_desktop_policy_lets_the_login_pages_human_checks_complete() {
    let policies = shipped_egress_policies();
    let (_, policy) = policies
        .iter()
        .find(|(name, _)| name == "freebuff-desktop")
        .expect("freebuff-desktop is a shipped app");
    let allowed = |host: &str, path: &str, method: &str| {
        matches!(
            policy.explain(host, 443, path, method),
            crate::allowlist::Decision::AllowedBy(_)
        )
    };
    for (host, path, method) in [
        (
            "challenges.cloudflare.com",
            "/cdn-cgi/challenge-platform/h/b/turnstile/x",
            "GET",
        ),
        (
            "challenges.cloudflare.com",
            "/cdn-cgi/challenge-platform/h/b/fo/x",
            "POST",
        ),
        (
            "hagen.challenges.cloudflare.com",
            "/cdn-cgi/challenge-platform/h/b/i/x",
            "GET",
        ),
        ("www.google.com", "/recaptcha/api2/reload", "POST"),
        ("www.google.com", "/recaptcha/api2/clr", "POST"),
    ] {
        assert!(
            allowed(host, path, method),
            "the login page's check sends {method} {host}{path}"
        );
    }
}

/// Once the sign-in completes, the page hands the browser `freebuff://auth/complete`, which brings
/// the app's window back. With no `freebuff` route the in-cage browser finds no handler and shows an
/// empty "Open With…" dialog. The route starts a second instance to relay the link, and that
/// instance dies on Chromium's setuid sandbox check unless it carries `--no-sandbox` too.
#[test]
fn the_freebuff_desktop_profile_routes_its_sign_in_return_link_to_the_app() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app/freebuff-desktop.toml");
    let app = schema::parse_app(&std::fs::read(&path).expect("read the profile"))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let argv = match app.open.get("freebuff") {
        Some(schema::RawOpen::Argv(cmd)) => cmd.clone().into_argv(),
        Some(schema::RawOpen::Detailed(table)) => table
            .cmd
            .clone()
            .map(schema::RawCmd::into_argv)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    assert_eq!(
        argv.first().map(String::as_str),
        Some("freebuff"),
        "`freebuff://` must open the app itself: {argv:?}"
    );
    assert!(
        argv.iter().any(|arg| arg == "--no-sandbox"),
        "the relaying instance needs `--no-sandbox`: {argv:?}"
    );
}

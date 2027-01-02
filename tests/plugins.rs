//! What the plugin listings tell a user about where a plugin came from.
//!
//! A manifest is identical whatever the source, so provenance is recorded at install time and read
//! back here end-to-end: `plugins list` names the source of each installed plugin, and the store
//! listings mark which of their entries are already in place. Most of it exercises the built-in
//! store (compiled into the binary — no fetch, no signature), so it runs everywhere; the one case
//! that needs a real remote store builds a signed one in a local git repository and clones it over
//! `file://`, and skips itself when no working git is on PATH.

#[macro_use]
mod common;
use common::fixture::TmpDir;

use std::path::{Path, PathBuf};
use std::process::Command;

/// `sbx <args>` with a throwaway home (data, state, config all redirected). What else it would
/// inherit is held as [`common::pin_inherited_environment`] says: an exported `SBX_DATA_DIR` wins over
/// the data home, and every install here would land among the developer's own plugins. A path is added
/// with `.arg`, as the OS string it is: the fixture root comes from the environment, and a root that
/// is not UTF-8 has no `&str` to give.
fn sbx(args: &[&str], home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbx"));
    cmd.args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_DATA_HOME", home)
        .env("XDG_STATE_HOME", home)
        .env("XDG_CONFIG_HOME", home);
    common::pin_inherited_environment(&mut cmd);
    cmd
}

/// `sh`, with the environment `sbx` carries, for a program of its own to hand it on. What that
/// command removes is removed here too: its variables alone would leave `sh` whatever else this
/// process inherited.
fn sh_as(sbx: &Command) -> Command {
    let mut sh = Command::new("sh");
    for (name, value) in sbx.get_envs() {
        match value {
            Some(value) => sh.env(name, value),
            None => sh.env_remove(name),
        };
    }
    sh
}

/// The arguments of `cmd`, for a failure message.
fn shown(cmd: &Command) -> String {
    cmd.get_args()
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Both streams of a run as text, held to UTF-8 rather than read lossily: sbx writes text, and a
/// byte that is not would be one it let through, which a lossy read would hide. A failure names the
/// command and shows what was written on both streams.
fn streams(cmd: &Command, out: &std::process::Output) -> (String, String) {
    let text = |name: &str, bytes: &[u8]| match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => panic!(
            "`sbx {}` wrote a {name} that is not UTF-8:\nstdout:\n{}\nstderr:\n{}",
            shown(cmd),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    };
    (text("stdout", &out.stdout), text("stderr", &out.stderr))
}

/// Run `cmd` to completion, asserted to have succeeded, returning stdout. The stream is a pipe, so
/// the output is plain text and can be asserted verbatim.
fn ok(cmd: &mut Command) -> String {
    let out = cmd.output().expect("spawn sbx");
    assert!(
        out.status.success(),
        "`sbx {}` failed: {}",
        shown(cmd),
        String::from_utf8_lossy(&out.stderr)
    );
    streams(cmd, &out).0
}

/// Run `sbx <args>` with a throwaway home, asserted to have succeeded, returning stdout.
fn run(args: &[&str], home: &Path) -> String {
    ok(&mut sbx(args, home))
}

/// `sbx plugins install <source>`, asserted to have succeeded.
fn install(source: &Path, home: &Path) -> String {
    ok(sbx(&["plugins", "install"], home).arg(source))
}

/// A local plugin source directory: a manifest and the executable it names.
fn local_plugin(root: &Path, name: &str, scheme: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name={}\ntype=\"resolver\"\nscheme={}\nexec=\"resolve\"\n",
            common::toml_text(name),
            common::toml_text(scheme)
        ),
    )
    .unwrap();
    let exec = dir.join("resolve");
    std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

#[test]
fn the_listings_say_where_each_installed_plugin_came_from() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");

    // No store configured: the section is stated as empty rather than omitted — an omitted section
    // reads as "there is nothing to configure here".
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        listing.contains("configured plugin stores: (none)"),
        "an empty section must still be named:\n{listing}"
    );
    assert!(
        listing.contains("sbx plugins store add"),
        "the empty section points at how to add one:\n{listing}"
    );

    // A local install records the directory it was copied from — the only thing that can tell one
    // plugin's provenance from another's, since manifests are identical whatever the source.
    let source = local_plugin(src.path(), "kp", "kp");
    install(&source, home.path());
    let list = run(&["plugins", "list"], home.path());
    assert!(
        list.contains(&format!(
            "from: local directory {}",
            std::fs::canonicalize(&source).unwrap().display()
        )),
        "{list}"
    );
    let info = run(&["plugins", "info", "kp"], home.path());
    assert!(
        info.contains("origin:      local directory"),
        "`plugins info` names the source too:\n{info}"
    );

    // Removing it drops the record with the tree.
    run(&["plugins", "rm", "kp"], home.path());
    let list = run(&["plugins", "list"], home.path());
    assert!(
        list.contains("installed resolver plugins: (none)"),
        "{list}"
    );
}

#[test]
fn a_plugin_installed_without_a_record_reads_as_unknown() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    // A plugin placed by hand (or installed before origins were recorded) has no record. The
    // listing must say so plainly instead of guessing a source.
    let source = local_plugin(src.path(), "kp", "kp");
    install(&source, home.path());
    std::fs::remove_file(home.path().join("sbx/plugins/.origins/kp.toml")).unwrap();
    let list = run(&["plugins", "list"], home.path());
    assert!(
        list.contains("from: unknown (installed before sbx recorded plugin origins"),
        "{list}"
    );
    // The records directory is bookkeeping, not a plugin: it must not appear as one.
    assert!(!list.contains(".origins"), "{list}");
}

/// Run `cmd` to completion whatever its exit status, returning the code with both streams — a
/// command that reports a broken state writes to each.
fn both(cmd: &mut Command) -> (i32, String, String) {
    let out = cmd.output().expect("spawn sbx");
    let (stdout, stderr) = streams(cmd, &out);
    (out.status.code().unwrap_or(-1), stdout, stderr)
}

/// Run `sbx <args>` like [`run`], but tolerate any exit status and return the code with both
/// streams.
fn run_both(args: &[&str], home: &Path) -> (i32, String, String) {
    both(&mut sbx(args, home))
}

/// `sbx plugins install <source>`, whatever its exit status, with the code and both streams.
fn install_both(source: &Path, home: &Path) -> (i32, String, String) {
    both(sbx(&["plugins", "install"], home).arg(source))
}

/// Run `sbx <args>` like [`run`], but return the exit code and stderr — the streams a refusal uses.
fn run_failing(args: &[&str], home: &Path) -> (i32, String) {
    let (code, _stdout, stderr) = run_both(args, home);
    (code, stderr)
}

/// A stores directory sbx cannot read fails the two verbs that list it, rather than answer that no
/// store is configured: that is an answer only a directory that was read can give. Both verbs are
/// checked before the test fails.
#[test]
fn an_unreadable_stores_directory_fails_the_listing_rather_than_reporting_none() {
    use std::os::unix::fs::PermissionsExt as _;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let stores = home.path().join("sbx").join("stores");
    std::fs::create_dir_all(stores.join("mine")).unwrap();
    std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The failure provoked is a directory this process may not read, which a process allowed past
    // the mode never meets: the probe asks this process rather than its uid. The mode is restored
    // before anything is asserted.
    if std::fs::read_dir(&stores).is_ok() {
        std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(0o700)).unwrap();
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    }
    let runs = [
        ("list", run_both(&["plugins", "store", "list"], home.path())),
        (
            "update",
            run_both(&["plugins", "store", "update"], home.path()),
        ),
    ];
    std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut answered = Vec::new();
    for (verb, (code, stdout, stderr)) in runs {
        if code == 0 || !stderr.contains("cannot list the configured stores") {
            answered.push(format!(
                "{verb}: exit {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
        }
    }
    assert!(answered.is_empty(), "{}", answered.join("\n\n"));
}

/// The stores a refused store name is answered with are written out: each is the name of a
/// directory under the data directory, which nothing validates on the way in, so a line break in
/// one would start a line that reads as sbx's own and an escape sequence would reach the terminal.
#[test]
fn the_stores_a_refused_store_name_lists_are_written_out() {
    let forged = "sbx: note: forged";
    let home = TmpDir::new("plugins");
    let stores = home.path().join("sbx").join("stores");
    std::fs::create_dir_all(stores.join(format!("o\n{forged}\u{1b}[31m"))).unwrap();
    let (code, stderr) = run_failing(&["plugins", "store", "list", "nope"], home.path());
    assert!(
        code == 2
            && stderr.contains("configured stores: o\\x0asbx: note: forged\\x1b[31m")
            && !stderr.lines().any(|l| l.starts_with(forged))
            && !stderr.contains('\x1b'),
        "exit {code}\n{stderr:?}"
    );
}

#[test]
fn adding_a_store_with_no_trust_anchor_shows_the_key_it_ships_and_configures_nothing() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    // A real signed store: publish a plugin directory, then commit it so it can be cloned.
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let (url, key) = signed_store(
        home.path(),
        repo.path(),
        &home.path().join("signing-key"),
        None,
    );

    // No --key and no --trust: the refusal shows the key the store ships, so the choice is made
    // with the key in view instead of after pinning it.
    let (code, err) = run_failing(
        &["plugins", "store", "add", "--name", "mine", "--url", &url],
        home.path(),
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("this store needs a trust anchor"), "{err}");
    assert!(err.contains(&key), "the shipped key must be shown:\n{err}");
    assert!(
        err.contains(&format!("--key {key}")),
        "the pinning command must be ready to paste:\n{err}"
    );
    assert!(err.contains("--trust"), "{err}");
    assert!(
        err.contains("whoever controls the URL controls the key"),
        "what the shipped key is worth must be stated:\n{err}"
    );

    // Nothing was configured, and no probe residue is left in the data directory.
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        listing.contains("configured plugin stores: (none)"),
        "the refused add must configure nothing:\n{listing}"
    );
    // Every entry is read or the test fails: an entry skipped on an error could be the residue.
    let residue: Vec<_> = std::fs::read_dir(home.path().join("sbx"))
        .expect("the data dir")
        .map(|e| e.expect("an entry of the data dir"))
        .filter(|e| e.file_name().to_string_lossy().starts_with(".store-probe-"))
        .collect();
    assert!(residue.is_empty(), "a probe clone leaked: {residue:?}");

    // The key it printed is the one that actually configures the store.
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &key,
        ],
        home.path(),
    );
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(listing.contains("kp  (kp://)"), "{listing}");
    // A key the user supplied carries no caution — and confirming it again is a no-op, not an
    // error.
    assert!(
        !listing.contains("[key not confirmed elsewhere]"),
        "{listing}"
    );
    let verified = run(
        &["plugins", "store", "verify", "mine", "--key", &key],
        home.path(),
    );
    assert!(verified.contains("nothing to confirm"), "{verified}");
}

#[test]
fn confirming_a_key_accepted_on_first_use_ends_the_standing_caution() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let (_, key) = signed_store(
        home.path(),
        repo.path(),
        &home.path().join("signing-key"),
        None,
    );

    let mut add = sbx(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", ".", "--trust",
        ],
        home.path(),
    );
    let added = ok(add.current_dir(repo.path()));
    // Where it was fetched from is what is recorded, which is not what was typed.
    let from = repo.path().canonicalize().expect("the store's directory");
    assert!(
        added.contains(&format!("\n  from {}\n", from.display())),
        "{added}"
    );
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        listing.contains("[key not confirmed elsewhere]"),
        "{listing}"
    );
    // The marker names the gap; the line under it names the command that closes it.
    assert!(
        listing.contains("confirm its key with: sbx plugins store verify mine"),
        "{listing}"
    );

    // A key that is not this store's changes nothing — the caution stands.
    let (code, err) = run_failing(
        &[
            "plugins",
            "store",
            "verify",
            "mine",
            "--key",
            &"a".repeat(64),
        ],
        home.path(),
    );
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("is not the one you supplied"), "{err}");
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        listing.contains("[key not confirmed elsewhere]"),
        "{listing}"
    );

    // The real key, obtained elsewhere: the caution ends, and what is enforced is unchanged.
    let verified = run(
        &["plugins", "store", "verify", "mine", "--key", &key],
        home.path(),
    );
    assert!(
        verified.contains("the pinned key is the one you supplied"),
        "{verified}"
    );
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        !listing.contains("[key not confirmed elsewhere]"),
        "{listing}"
    );
    assert!(!listing.contains("confirm its key with"), "{listing}");
    let info = run(&["plugins", "store", "info", "mine"], home.path());
    assert!(
        info.contains("a key you supplied out of band, pinned"),
        "{info}"
    );
    assert!(
        info.contains(&key),
        "the pinned key itself is unchanged:\n{info}"
    );
    // The store still works: its catalogue is intact and its plugin still installable.
    run(&["plugins", "store", "install", "mine", "kp"], home.path());
    let list = run(&["plugins", "list"], home.path());
    assert!(list.contains("from: store 'mine'"), "{list}");
}

/// Publish a signed store into `repo` with `key_file`, commit it, and return (url, pubkey).
fn signed_store(home: &Path, repo: &Path, key_file: &Path, rev: Option<&str>) -> (String, String) {
    let mut publish = sbx(&["plugins", "store", "publish"], home);
    publish.arg(repo).arg("--key").arg(key_file);
    if let Some(rev) = rev {
        publish.args(["--rev", rev]);
    }
    let published = ok(&mut publish);
    let key = published
        .lines()
        .find_map(|l| l.strip_prefix("pubkey: "))
        .expect("the published public key")
        .to_string();
    if !repo.join(".git").exists() {
        common::git_run(repo, &["init", "-q"]);
    }
    common::git_run(repo, &["add", "-A"]);
    common::git_run(repo, &["commit", "-qm", "publish"]);
    (common::file_url(repo), key)
}

/// Write a plugin with an explicit version and resolver body, over whatever was there — the shape a
/// store republishes.
fn versioned_plugin(root: &Path, name: &str, scheme: &str, version: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name={}\ntype=\"resolver\"\nscheme={}\nexec=\"resolve\"\nversion={}\n",
            common::toml_text(name),
            common::toml_text(scheme),
            common::toml_text(version)
        ),
    )
    .unwrap();
    let exec = dir.join("resolve");
    // The body is printed as data: written into the format, a `%` or a `\` in it would be read as
    // a directive or an escape, and a `'` would end the quoting.
    std::fs::write(
        &exec,
        format!("#!/bin/sh\nprintf '%s' {}\n", common::sh_word(body)),
    )
    .unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn upgrading_follows_the_digest_and_keeps_what_is_installed_when_it_cannot() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    versioned_plugin(&plugins, "kp", "kp", "1.0.0", "one");
    let key = home.path().join("signing-key");
    let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &pubkey,
        ],
        home.path(),
    );
    run(&["plugins", "store", "install", "mine", "kp"], home.path());

    // Nothing has moved: the installed tree is the one the catalogue pins, and the answer names
    // what it was compared against rather than implying a freshness nothing checked.
    let up = run(&["plugins", "upgrade"], home.path());
    assert!(up.contains("already the build store 'mine' lists"), "{up}");
    assert!(up.contains("cached catalogues"), "{up}");

    // The store republishes **under the same version string** — the case no version comparison can
    // see, and the reason the digest is what decides.
    versioned_plugin(&plugins, "kp", "kp", "1.0.0", "two");
    signed_store(home.path(), repo.path(), &key, Some("2"));
    run(&["plugins", "store", "update", "mine"], home.path());

    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(
        listing.contains("[installed v1.0.0, the store lists a different build of v1.0.0]"),
        "{listing}"
    );

    // `--dry-run` reports and installs nothing.
    let installed_exec = home.path().join("sbx/plugins/kp/resolve");
    let dry = run(&["plugins", "upgrade", "--dry-run"], home.path());
    assert!(dry.contains("different build of v1.0.0"), "{dry}");
    assert!(
        std::fs::read_to_string(&installed_exec)
            .unwrap()
            .contains("one"),
        "--dry-run must change nothing"
    );

    let done = run(&["plugins", "upgrade"], home.path());
    assert!(done.contains("upgraded"), "{done}");
    assert!(
        std::fs::read_to_string(&installed_exec)
            .unwrap()
            .contains("two"),
        "the new tree must be in place"
    );
    // The record follows the tree: an upgraded plugin must not read as tampered with.
    let verified = run(&["plugins", "verify"], home.path());
    assert!(verified.contains("unchanged since install"), "{verified}");

    // Now the property the verb exists for. The store offers a newer build, but its cached checkout
    // no longer reproduces the signed digest — so the upgrade is refused, and what is installed must
    // survive it. Doing this with `rm` then install would have left nothing.
    versioned_plugin(&plugins, "kp", "kp", "2.0.0", "three");
    signed_store(home.path(), repo.path(), &key, Some("3"));
    run(&["plugins", "store", "update", "mine"], home.path());
    std::fs::write(
        home.path()
            .join("sbx/stores/mine/checkout/plugins/kp/resolve"),
        "#!/bin/sh\nprintf 'tampered'\n",
    )
    .unwrap();

    let (code, out, err) = run_both(&["plugins", "upgrade"], home.path());
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("does not match the catalogue"), "{err}");
    assert!(
        std::fs::read_to_string(&installed_exec)
            .unwrap()
            .contains("two"),
        "a refused upgrade must leave the installed plugin untouched"
    );
    let verified = run(&["plugins", "verify"], home.path());
    assert!(verified.contains("unchanged since install"), "{verified}");

    // A plugin the store lists no more cannot be compared: a failure for the one asked about, and
    // said in passing by an upgrade of them all. A catalogue that cannot be read is one for both,
    // since what it lists is not known.
    let upgrades = [
        (&["plugins", "upgrade"][..], 0),
        (&["plugins", "upgrade", "--dry-run"], 0),
        (&["plugins", "upgrade", "kp"], 1),
        (&["plugins", "upgrade", "kp", "--dry-run"], 1),
    ];
    versioned_plugin(&plugins, "other", "other", "1.0.0", "x");
    std::fs::remove_dir_all(plugins.join("kp")).unwrap();
    signed_store(home.path(), repo.path(), &key, Some("4"));
    run(&["plugins", "store", "update", "mine"], home.path());
    for (args, exit) in upgrades {
        let (code, out, err) = run_both(args, home.path());
        assert!(out.contains("no longer lists a plugin named `kp`"), "{out}");
        assert_eq!(code, exit, "{args:?}: {out}{err}");
    }
    // What is installed from the store says it too, and what the store offers does not. Neither a
    // plugin it still lists nor one from elsewhere is said to be withdrawn.
    let from_mine = || run(&["plugins", "store", "list", "--installed"], home.path());
    let alone = from_mine();
    let marked = alone.lines().find(|line| line.trim().starts_with("kp"));
    assert!(
        marked.is_some_and(|line| line.contains("[installed, no longer listed]")),
        "{alone}"
    );
    assert!(!alone.contains("nothing from this store"), "{alone}");
    run(
        &["plugins", "store", "install", "mine", "other"],
        home.path(),
    );
    let elsewhere = TmpDir::new("plugins");
    install(&local_plugin(elsewhere.path(), "own", "own"), home.path());
    let listed = from_mine();
    assert_eq!(listed.matches("no longer listed").count(), 1, "{listed}");
    let rival = local_plugin(&home.path().join("sbx/plugins"), "rival", "kp");
    let contested = from_mine();
    assert!(
        contested.contains("[installed, no longer listed; disabled: scheme kp:// in conflict]"),
        "{contested}"
    );
    std::fs::remove_dir_all(rival).unwrap();
    let offered = run(&["plugins", "store", "list"], home.path());
    assert!(
        offered.contains("other") && !offered.contains("kp"),
        "{offered}"
    );
    let told = document(&["plugins", "store", "list", "--json"], home.path());
    let told = &told["stores"][0]["delisted"];
    let entry = serde_json::json!({
        "name": "kp",
        "version": "1.0.0",
        "why": "installed, no longer listed",
        "other_key": false,
    });
    assert_eq!(told[0], entry, "{told:#}");
    assert_eq!(told.as_array().unwrap().len(), 1, "{told:#}");

    let catalogue = home.path().join("sbx/stores/mine/checkout/catalogue.toml");
    std::fs::write(&catalogue, "not a catalogue").expect("the cached catalogue is there");
    let told = document(&["plugins", "store", "list", "--json"], home.path());
    assert!(told["stores"][0]["delisted"].is_null(), "{told:#}");
    for (args, _) in upgrades {
        let (code, out, err) = run_both(args, home.path());
        assert!(out.contains("catalogue cannot be read"), "{out}");
        assert_eq!(code, 1, "{args:?}: {out}{err}");
    }
}

/// An update names what the listing gained, what it lists as another build, and what it dropped of
/// what is installed from it. One that changes nothing names nothing, and so does the one that
/// replaces a listing that could not be read.
#[test]
fn an_update_names_what_its_listing_gained_changed_and_dropped() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    let lists = |name: &str, body: &str| versioned_plugin(&plugins, name, name, "1.0.0", body);
    for name in ["kp", "same", "spare", "gone", "unused"] {
        lists(name, "one");
    }
    let key = home.path().join("signing-key");
    let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
    let add = [
        "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &pubkey,
    ];
    run(&add, home.path());
    let update = || run(&["plugins", "store", "update", "mine"], home.path());
    let told = |out: &str| out.lines().skip(1).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(told(&update()), [""; 0]);

    // Nothing of the store is installed: there is nothing to bring up to date, nor to remove.
    lists("spare", "two");
    std::fs::remove_dir_all(plugins.join("unused")).unwrap();
    signed_store(home.path(), repo.path(), &key, Some("2"));
    assert_eq!(told(&update()), ["  changed: spare"]);

    for name in ["kp", "same", "gone"] {
        run(&["plugins", "store", "install", "mine", name], home.path());
    }
    lists("kp", "two");
    lists("fresh", "one");
    std::fs::remove_dir_all(plugins.join("gone")).unwrap();
    signed_store(home.path(), repo.path(), &key, Some("3"));
    assert_eq!(
        told(&update()),
        [
            "  new: fresh",
            "  changed: kp — bring an installed one up to date with: sbx plugins upgrade",
            "  no longer listed: gone — installed from this store and still in place; \
             remove one with: sbx plugins rm <name>",
        ]
    );

    let listing = home.path().join("sbx/stores/mine/checkout/catalogue.toml");
    std::fs::write(&listing, "not a catalogue").expect("the cached catalogue is there");
    assert_eq!(told(&update()), [""; 0]);
}

/// A tree changed in place is not the build its store lists, whatever the record says it was
/// installed as. An upgrade puts the build back, by name or not, says that it replaces what was
/// changed, and leaves the state the plugin kept; a dry run says so and touches nothing.
#[test]
fn an_upgrade_puts_back_a_plugin_whose_files_changed() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    versioned_plugin(&plugins, "kp", "kp", "1.0.0", "one");
    let key = home.path().join("signing-key");
    let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
    let add = [
        "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &pubkey,
    ];
    run(&add, home.path());
    run(&["plugins", "store", "install", "mine", "kp"], home.path());
    let placed = home.path().join("sbx/plugins/kp");
    let token = home.path().join("sbx/plugin-state/kp/token");
    std::fs::create_dir_all(token.parent().unwrap()).unwrap();
    std::fs::write(&token, "kept").unwrap();

    let program = placed.join("resolve");
    let edited = || std::fs::write(&program, "#!/bin/sh\necho edited\n").unwrap();
    let linked = || std::os::unix::fs::symlink("resolve", placed.join("leak")).unwrap();
    let ends = |args: &[&str], says: &[&str], never: &str| {
        let out = run(&[&["plugins", "upgrade"], args].concat(), home.path());
        for word in says {
            assert!(out.contains(word), "{args:?}: {word:?} in {out}");
        }
        assert!(!out.contains(never), "{args:?}: {never:?} in {out}");
    };
    let already = "already the build";
    let replaced = "its files had changed since it was installed: they are replaced";
    let lost = "an upgrade replaces its files, and what was changed in them is lost";

    ends(&[], &[already], "put back");
    for (change, named) in [
        (&edited as &dyn Fn(), &[][..]),
        (&edited, &["kp"]),
        (&linked, &["kp"]),
    ] {
        change();
        let dry = [named, &["--dry-run"]].concat();
        let pending = "its files changed since it was installed (store 'mine', rev 1)";
        ends(&dry, &[pending, lost], already);
        run_failing(&["plugins", "verify"], home.path());
        ends(
            named,
            &["put back (the build store 'mine' lists)", replaced],
            already,
        );
        run(&["plugins", "verify"], home.path());
        assert_eq!(std::fs::read_to_string(&token).unwrap(), "kept");
    }

    // The store moves on: what was changed is named beside the version it moves to.
    versioned_plugin(&plugins, "kp", "kp", "2.0.0", "two");
    signed_store(home.path(), repo.path(), &key, Some("2"));
    run(&["plugins", "store", "update", "mine"], home.path());
    ends(&["--dry-run"], &["update available: v1.0.0 → v2.0.0"], lost);
    edited();
    ends(
        &["--dry-run"],
        &["update available: v1.0.0 → v2.0.0", lost],
        already,
    );
    ends(&[], &["upgraded (v1.0.0 → v2.0.0)", replaced], already);
    run(&["plugins", "verify"], home.path());
    versioned_plugin(&plugins, "kp", "kp", "3.0.0", "three");
    signed_store(home.path(), repo.path(), &key, Some("3"));
    run(&["plugins", "store", "update", "mine"], home.path());
    ends(&[], &["upgraded (v2.0.0 → v3.0.0)"], "had changed");
}

/// The plugins of a store stay when it is removed, and an upgrade of them all goes on without it,
/// saying why it leaves them. That is a failure for the one asked for by name. A store that is
/// there and cannot be read is a failure for both.
#[test]
fn an_upgrade_goes_on_without_a_store_that_was_removed() {
    use std::os::unix::fs::PermissionsExt;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    versioned_plugin(&repo.path().join("plugins"), "kp", "kp", "1.0.0", "one");
    let key = home.path().join("signing-key");
    let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
    let add = [
        "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &pubkey,
    ];
    run(&add, home.path());
    run(&["plugins", "store", "install", "mine", "kp"], home.path());

    let stores = home.path().join("sbx/stores");
    let ends = |says: &str, bare: i32| {
        for (args, exit) in [
            (&["plugins", "upgrade"][..], bare),
            (&["plugins", "upgrade", "--dry-run"], bare),
            (&["plugins", "upgrade", "kp"], 1),
        ] {
            let (code, out, err) = run_both(args, home.path());
            assert_eq!(code, exit, "{args:?}: {out}{err}");
            assert!(out.contains(says), "{args:?}: {out}{err}");
        }
    };
    let gone = "store 'mine' is no longer configured — `sbx plugins store add` adds it again";
    let mode = |mode| {
        std::fs::set_permissions(&stores, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let cached = stores.join("mine/checkout/catalogue.toml");
    let kept = std::fs::read(&cached).unwrap();
    std::fs::remove_file(&cached).unwrap();
    ends("its store's catalogue cannot be read", 1);
    std::fs::write(&cached, kept).unwrap();

    run(&["plugins", "store", "rm", "mine"], home.path());
    let listed = run(&["plugins", "list"], home.path());
    assert!(
        listed.contains("kp://"),
        "what the store installed stays: {listed}"
    );
    ends(gone, 0);
    let verified = run(&["plugins", "verify"], home.path());
    assert!(verified.contains("unchanged since install"), "{verified}");

    // A directory of stores that cannot be searched does not tell that the store is gone.
    run(&add, home.path());
    mode(0o000);
    if std::fs::read_dir(&stores).is_ok() {
        mode(0o700);
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    }
    let shut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ends("its store's catalogue cannot be read", 1);
        for args in [
            &["info", "mine"][..],
            &["update", "mine"],
            &["install", "mine", "kp"],
            &["rm", "mine"],
        ] {
            let args = [&["plugins", "store"], args].concat();
            let (code, out, err) = run_both(&args, home.path());
            assert_eq!(code, 1, "{args:?}: {out}{err}");
            assert!(!err.contains("no store named"), "{args:?}: {out}{err}");
        }
    }));
    mode(0o700);
    if let Err(why) = shut {
        std::panic::resume_unwind(why);
    }
}

/// A store removed and another added under its name is not the one a plugin came from. A listing
/// says that the build it offers is signed by another key, and an upgrade of every plugin leaves
/// that one as it is: it takes the plugin only by name, which then belongs to the new store. A
/// plugin whose record has no key is moved as before, and so is a build that is the same.
#[test]
fn a_bare_upgrade_leaves_a_plugin_whose_store_is_signed_by_another_key() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let [first, second] = ["first", "second"].map(|name| {
        let repo = TmpDir::new("plugins");
        for (plugin, body) in [("kp", name), ("old", name), ("same", "same")] {
            versioned_plugin(&repo.path().join("plugins"), plugin, plugin, "1.0.0", body);
        }
        if name == "first" {
            versioned_plugin(&repo.path().join("plugins"), "gone", "gone", "1.0.0", name);
        }
        let key = home.path().join(name);
        let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
        (repo, url, pubkey)
    });
    let add = |(_, url, key): &(TmpDir, String, String)| {
        let args = [
            "plugins", "store", "add", "--name", "mine", "--url", url, "--key", key,
        ];
        run(&args, home.path())
    };
    add(&first);
    for plugin in ["kp", "old", "same", "gone"] {
        run(
            &["plugins", "store", "install", "mine", plugin],
            home.path(),
        );
    }
    let record = home.path().join("sbx/plugins/.origins/old.toml");
    let kept = std::fs::read_to_string(&record).unwrap();
    let (key, rest): (Vec<_>, Vec<_>) = kept.lines().partition(|line| line.starts_with("key = "));
    assert_eq!(key.len(), 1, "{kept}");
    std::fs::write(&record, rest.join("\n")).unwrap();
    run(&["plugins", "store", "rm", "mine"], home.path());
    add(&second);

    let body = |plugin: &str| {
        let exec = home.path().join("sbx/plugins").join(plugin).join("resolve");
        std::fs::read_to_string(exec).unwrap()
    };
    let other = "the store lists a different build of v1.0.0; signed by another key than the one \
                 installed";
    let listing = run(&["plugins", "store", "list"], home.path());
    assert_eq!(listing.matches(other).count(), 1, "{listing}");
    assert!(listing.contains("[installed]"), "{listing}");
    let document = run(&["plugins", "store", "list", "--json"], home.path());
    let document: serde_json::Value = serde_json::from_str(&document).unwrap();
    let told: Vec<_> = document["stores"][0]["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["name"].as_str().unwrap(), &entry["other_key"]))
        .collect();
    let (yes, no) = (true.into(), false.into());
    assert_eq!(told, [("kp", &yes), ("old", &no), ("same", &yes)]);
    let withdrawn = "[installed, no longer listed; the store is signed by another key than the one \
                     it came under]";
    let installed = run(&["plugins", "store", "list", "--installed"], home.path());
    assert_eq!(installed.matches(withdrawn).count(), 1, "{installed}");
    assert_eq!(document["stores"][0]["delisted"][0]["other_key"], true);

    let dry_run = |args: &[&str]| {
        let line = [&["plugins", "upgrade", "--dry-run", "--json"], args].concat();
        let told: serde_json::Value = serde_json::from_str(&run(&line, home.path())).unwrap();
        let rows = told["plugins"].as_array().unwrap().iter();
        rows.map(|row| {
            (
                row["name"].clone(),
                row["other_key"].clone(),
                row["held"].clone(),
            )
        })
        .map(|row| serde_json::json!(row))
        .collect::<Vec<_>>()
    };
    let held = serde_json::json!([
        ["gone", null, false],
        ["kp", true, true],
        ["old", false, false],
        ["same", true, false],
    ]);
    assert_eq!(serde_json::json!(dry_run(&[])), held);
    let named = serde_json::json!([["kp", true, false]]);
    assert_eq!(serde_json::json!(dry_run(&["kp"])), named);

    let left = "left as it is: `sbx plugins upgrade kp` takes it";
    for (args, moved) in [
        (&["plugins", "upgrade", "--dry-run"][..], false),
        (&["plugins", "upgrade"], true),
    ] {
        let said = run(args, home.path());
        assert!(said.contains(other), "{args:?}: {said}");
        assert_eq!(said.matches(left).count(), 1, "{args:?}: {said}");
        assert!(!said.contains("it now comes under"), "{args:?}: {said}");
        assert!(body("kp").contains("first"), "{args:?}: {said}");
        assert_eq!(body("old").contains("second"), moved, "{args:?}: {said}");
    }

    let said = run(&["plugins", "upgrade", "kp"], home.path());
    assert!(body("kp").contains("second"), "{said}");
    assert!(!said.contains("left as it is"), "{said}");
    let taken = "it now comes under the key store 'mine' has today, another than the one it was \
                 installed under";
    assert_eq!(said.matches(taken).count(), 1, "{said}");
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(!listing.contains("another key"), "{listing}");

    // Files that changed are put back from the store, so under its key as well.
    let exec = home.path().join("sbx/plugins/same/resolve");
    std::fs::write(&exec, "#!/bin/sh\necho edited\n").unwrap();
    let said = run(&["plugins", "upgrade"], home.path());
    let changed = "its files changed since it was installed; signed by another key than the one \
                   installed";
    assert!(said.contains(changed), "{said}");
    assert!(
        said.contains("left as it is: `sbx plugins upgrade same` takes it"),
        "{said}"
    );
    assert!(body("same").contains("edited"), "{said}");
    let said = run(&["plugins", "upgrade", "same"], home.path());
    assert!(
        said.contains(taken) && !body("same").contains("edited"),
        "{said}"
    );
}

/// Another build of a plugin may reach more than the one installed. What it gains is said before it
/// is taken, to a person and in the document the console reads, and once it is in place. A build
/// that gains nothing says nothing, and one the upgrade would refuse is refused before.
#[test]
fn an_upgrade_says_what_a_plugin_may_do_more() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    let key = home.path().join("signing-key");
    let publishes = |version: &str, grant: &str| {
        for name in ["kp", "still"] {
            versioned_plugin(&plugins, name, name, version, version);
        }
        let manifest = plugins.join("kp/plugin.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, format!("{text}[sandbox]\n{grant}")).unwrap();
        signed_store(home.path(), repo.path(), &key, None)
    };
    let (url, pubkey) = publishes("1.0.0", "programs = [\"gpg\"]\n");
    let add = ["plugins", "store", "add", "--name", "mine", "--url", &url];
    run(&[&add[..], &["--key", &pubkey]].concat(), home.path());
    for name in ["kp", "still"] {
        run(&["plugins", "store", "install", "mine", name], home.path());
    }
    publishes(
        "1.1.0",
        "programs = [\"gpg\", \"pass\"]\nnetwork = true\nallow_paths = [\"/srv/kp\"]\n",
    );
    run(&["plugins", "store", "update", "mine"], home.path());

    let gains = [
        "reach the network",
        "read `/srv/kp`",
        "run these programs: `pass`",
    ];
    let told = |out: &str, lead: &str| -> Vec<String> {
        out.lines()
            .filter_map(|line| line.trim_start().strip_prefix(lead))
            .map(|gain| gain.trim().to_string())
            .collect()
    };
    let listed = || {
        let doc = document(&["plugins", "store", "list", "--json"], home.path());
        doc["stores"][0]["plugins"].clone()
    };
    let dry = run(&["plugins", "upgrade", "--dry-run"], home.path());
    assert_eq!(told(&dry, "it could then"), gains, "{dry}");
    let doc = listed();
    assert_eq!(doc[0]["gains"], serde_json::json!(gains), "{doc:#}");
    assert_eq!(doc[1]["gains"], serde_json::json!([]), "{doc:#}");
    assert_eq!(doc[0]["refused"], serde_json::Value::Null, "{doc:#}");

    // A checkout that is not what the catalogue pins is read no further than its digest.
    let checkout = home.path().join("sbx/stores/mine/checkout/plugins/kp");
    let manifest = std::fs::read_to_string(checkout.join("plugin.toml")).unwrap();
    std::fs::write(
        checkout.join("plugin.toml"),
        format!("{manifest}state = true\n"),
    )
    .unwrap();
    let (code, out, err) = run_both(&["plugins", "upgrade", "--dry-run"], home.path());
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("cannot upgrade `kp`"), "{err}");
    assert_eq!(told(&out, "it could then"), [""; 0], "{out}");
    let doc = listed();
    assert_eq!(doc[0]["gains"], serde_json::Value::Null, "{doc:#}");
    let refused = doc[0]["refused"].to_string();
    assert!(
        refused.contains("does not match the catalogue"),
        "{refused}"
    );
    std::fs::write(checkout.join("plugin.toml"), manifest).unwrap();

    let done = run(&["plugins", "upgrade"], home.path());
    assert_eq!(told(&done, "it may now"), gains, "{done}");
    let doc = listed();
    assert_eq!(doc[0]["state"], "installed", "{doc:#}");
    assert_eq!(doc[0]["gains"], serde_json::Value::Null, "{doc:#}");

    // Another scheme, then another kind.
    let manifest = plugins.join("kp/plugin.toml");
    for (body, gains) in [
        (
            "type = \"resolver\"\nscheme = \"kq\"\n",
            &["answer for `kq://`, where it answered for `kp://`"][..],
        ),
        (
            "type = \"broker\"\n[broker]\ncage_env = [\"SOCK\"]\n\
             framing = \"length-u32-be\"\nmax_frame = 4096\n",
            &[
                "act as a broker, where it was a resolver",
                "set these variables in the cage: `SOCK`",
            ],
        ),
    ] {
        std::fs::write(
            &manifest,
            format!("name = \"kp\"\nexec = \"resolve\"\n{body}"),
        )
        .unwrap();
        signed_store(home.path(), repo.path(), &key, None);
        run(&["plugins", "store", "update", "mine"], home.path());
        assert_eq!(listed()[0]["gains"], serde_json::json!(gains));
        let dry = run(&["plugins", "upgrade", "--dry-run"], home.path());
        assert_eq!(told(&dry, "it could then"), gains, "{dry}");
        let done = run(&["plugins", "upgrade"], home.path());
        assert_eq!(told(&done, "it may now"), gains, "{done}");
    }
}

#[test]
fn a_store_that_changes_its_key_is_named_and_rotated_only_deliberately() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let key1 = home.path().join("key1");
    let (url, first) = signed_store(home.path(), repo.path(), &key1, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &first,
        ],
        home.path(),
    );

    // The store re-signs under a new identity.
    let key2 = home.path().join("key2");
    let (_, second) = signed_store(home.path(), repo.path(), &key2, Some("2"));

    // `update` refuses and says exactly what happened, instead of an opaque signature failure.
    let (code, err) = run_failing(&["plugins", "store", "update", "mine"], home.path());
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("has CHANGED"), "{err}");
    assert!(err.contains(&first), "the pinned key is shown:\n{err}");
    assert!(err.contains(&second), "the new key is shown:\n{err}");
    assert!(err.contains("sbx plugins store rekey mine"), "{err}");

    // Rotating without a terminal and without --yes is refused: nothing changes a signing identity
    // unattended by accident.
    let (code, err) = run_failing(
        &["plugins", "store", "rekey", "mine", "--key", &second],
        home.path(),
    );
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("SECURITY"), "the alert is shown first:\n{err}");
    assert!(err.contains("pass --yes"), "{err}");
    let info = run(&["plugins", "store", "info", "mine"], home.path());
    assert!(info.contains(&first), "the pin is untouched:\n{info}");

    // A `--key` whose value is missing or not text is refused, even beside `--trust` and `--yes`:
    // read as no key at all, it left `--trust` alone on the line, which re-accepts whatever key
    // the store now ships. The exit is checked on its own, so each shape answers for itself.
    {
        use std::os::unix::ffi::OsStrExt as _;
        let rekey = [
            "plugins", "store", "rekey", "mine", "--trust", "--yes", "--key",
        ];
        for last in [Some(std::ffi::OsStr::from_bytes(b"\xff")), None] {
            let mut cmd = sbx(&rekey, home.path());
            if let Some(last) = last {
                cmd.arg(last);
            }
            let (code, out, err) = both(&mut cmd);
            assert_eq!(
                code,
                2,
                "`{}` is refused:\nstdout:\n{out}stderr:\n{err}",
                shown(&cmd)
            );
            let info = run(&["plugins", "store", "info", "mine"], home.path());
            assert!(info.contains(&first), "the pin is untouched:\n{info}");
        }
    }

    // The filter reaches a remote store's entries too, and says when it has none installed.
    let listing = run(&["plugins", "store", "list", "--installed"], home.path());
    assert!(
        listing.contains("mine"),
        "the store is still named:\n{listing}"
    );
    assert!(
        listing.contains("(nothing from this store is installed)"),
        "{listing}"
    );
    assert!(!listing.contains("kp  (kp://)"), "{listing}");

    // With --yes it rotates, and the store verifies against the new key again.
    let out = run(
        &[
            "plugins", "store", "rekey", "mine", "--key", &second, "--yes",
        ],
        home.path(),
    );
    assert!(out.contains("rotated the key of store 'mine'"), "{out}");
    let info = run(&["plugins", "store", "info", "mine"], home.path());
    assert!(info.contains(&second), "{info}");
    assert!(!info.contains(&first), "the old key is gone:\n{info}");
    run(&["plugins", "store", "update", "mine"], home.path());
}

/// A name that is not a configured store's is the caller's mistake, and `store verify` and `store
/// install` exit 2 for it, as every verb does for a name that names nothing; a configured store
/// whose check or install fails is a run that failed, and exits 1. Given 1 for both, a script could
/// not tell a mistyped store from a store that refused. Each row is held apart, so one that slips
/// is named.
#[test]
fn a_store_verb_tells_a_store_that_is_not_configured_from_one_that_failed() {
    let home = TmpDir::new("plugins");
    let key = "22".repeat(32);
    let mut slipped = Vec::new();
    let mut expect = |args: &[&str], code: i32, said: &str| {
        let (got, _out, err) = run_both(args, home.path());
        if got != code || !err.contains(said) {
            slipped.push(format!(
                "`{}` exited {got}, expected {code} saying {said:?}:\n{err}",
                args.join(" ")
            ));
        }
    };
    for name in ["nope", "../x"] {
        expect(&["plugins", "store", "verify", name, "--key", &key], 2, "");
        expect(&["plugins", "store", "install", name, "kp"], 2, "");
    }
    // Witness: a configured store that refuses exits 1, verify on a key that is not its pinned one
    // and install on a store with no cached catalogue. Its `store.toml` alone is written straight
    // into the data directory, no checkout and no git.
    let store = home.path().join("sbx/stores/mine");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(
        store.join("store.toml"),
        format!(
            "url = \"https://example.invalid/store.git\"\npubkey = \"{}\"\ntrust = \"pinned\"\n",
            "11".repeat(32)
        ),
    )
    .unwrap();
    expect(
        &["plugins", "store", "verify", "mine", "--key", &key],
        1,
        "is not the one you supplied",
    );
    expect(
        &["plugins", "store", "install", "mine", "kp"],
        1,
        "cannot install plugin",
    );
    assert!(slipped.is_empty(), "{}", slipped.join("\n\n"));
}

/// A store verb's flag whose value is missing or not text is refused naming the flag, never read as
/// the flag being absent: read that way it would fall to a bare usage line that does not say which
/// value is wrong, `rekey` would ask for the very `--key` it was given, and an option in the name
/// slot of `verify` would be taken for a store's name. Each shape is held apart, so one that slips
/// is named.
#[test]
fn a_store_flag_without_a_usable_value_is_refused_naming_the_flag() {
    use std::os::unix::ffi::OsStrExt as _;
    let home = TmpDir::new("plugins");
    let raw = std::ffi::OsStr::from_bytes(b"\xff");
    let key = "00".repeat(32);
    // The arguments, the token that ends the line (`None`: none), and what the refusal says.
    let cases: &[(&[&str], Option<&std::ffi::OsStr>, &str)] = &[
        (
            &[
                "plugins", "store", "add", "--url", "u", "--key", &key, "--name",
            ],
            Some(raw),
            "`--name` needs",
        ),
        (
            &[
                "plugins", "store", "add", "--url", "u", "--key", &key, "--name",
            ],
            None,
            "`--name` needs",
        ),
        (
            &[
                "plugins", "store", "add", "--name", "n", "--key", &key, "--url",
            ],
            Some(raw),
            "`--url` needs",
        ),
        (
            &[
                "plugins", "store", "add", "--name", "n", "--key", &key, "--url",
            ],
            None,
            "`--url` needs",
        ),
        (
            &["plugins", "store", "verify", "mine", "--key"],
            Some(raw),
            "`--key` needs",
        ),
        (
            &["plugins", "store", "verify", "mine", "--key"],
            None,
            "`--key` needs",
        ),
        (
            &["plugins", "store", "rekey", "mine", "--key"],
            Some(raw),
            "`--key` needs",
        ),
        (
            &["plugins", "store", "rekey", "mine", "--key"],
            None,
            "`--key` needs",
        ),
        (
            &["plugins", "store", "verify", "-j", "--key", &key],
            None,
            "unexpected argument '-j'",
        ),
    ];
    let mut slipped = Vec::new();
    for (args, last, said) in cases {
        let mut cmd = sbx(args, home.path());
        if let Some(last) = last {
            cmd.arg(last);
        }
        let (code, out, err) = both(&mut cmd);
        if code != 2 || !err.contains(said) {
            slipped.push(format!(
                "`{}` exited {code}, expected 2 saying {said:?}:\nstdout:\n{out}stderr:\n{err}",
                shown(&cmd)
            ));
        }
    }
    assert!(slipped.is_empty(), "{}", slipped.join("\n"));
}

/// Where git stops before it has said which files no clone would hold, a publish says so and goes
/// on: it needs no git otherwise.
#[test]
fn a_publish_says_when_it_cannot_tell_which_files_git_leaves_out() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    std::fs::write(repo.path().join(".git"), "gitdir: nowhere\n").unwrap();
    let mut cmd = sbx(&["plugins", "store", "publish"], home.path());
    let (code, out, err) = both(cmd.arg(repo.path()).args(["--key", "store.key"]));
    assert_eq!(code, 0, "{out}{err}");
    let said = "cannot tell which files under `plugins/` git ignores or does not record (";
    assert!(err.contains(said), "{err}");
    assert!(repo.path().join("catalogue.toml").exists());
}

/// `store publish` holds its flags' values to the same rule: an option in place of `--key` is not
/// taken for the key file, which would have the store's secret signing key generated under that
/// option's name in the current directory, and a `--key` or `--rev` without a value names the flag.
#[test]
fn a_publish_flag_without_a_usable_value_is_refused_and_writes_no_key() {
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let tree = repo.path().to_str().unwrap();
    // The arguments after `publish <tree>`, and what the refusal says.
    let cases: &[(&[&str], &str)] = &[
        (&["--key", "--rev"], "`--key` needs"),
        (&["--key"], "`--key` needs"),
        (&["--key", "k", "--rev"], "`--rev` needs"),
    ];
    let mut slipped = Vec::new();
    for (tail, said) in cases {
        let mut cmd = sbx(&["plugins", "store", "publish", tree], home.path());
        cmd.args(*tail);
        let (code, out, err) = both(&mut cmd);
        if code != 2 || !err.contains(said) {
            slipped.push(format!(
                "`{}` exited {code}, expected 2 saying {said:?}:\nstdout:\n{out}stderr:\n{err}",
                shown(&cmd)
            ));
        }
    }
    for key in ["--rev", "k"] {
        if home.path().join(key).exists() {
            slipped.push(format!("a signing key was written at `{key}`"));
        }
    }
    if repo.path().join("catalogue.toml").exists() {
        slipped.push("the tree was published".to_string());
    }
    assert!(slipped.is_empty(), "{}", slipped.join("\n"));
}

/// A plugin's own `.gitattributes` can have git rewrite its files. A publish refuses one it does
/// rewrite, and where git stops before it has an answer, says so and goes on: it needs no git
/// otherwise. What it compares them with is made where no variable leads: `TMPDIR` may name a
/// directory that is not there, or one in the store itself.
#[test]
fn a_publish_says_when_it_cannot_tell_what_git_makes_of_the_files() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let dir = local_plugin(&repo.path().join("plugins"), "kp", "kp");
    std::fs::write(dir.join("data"), "one\r\n").unwrap();
    let publish = |attributes: &str| {
        std::fs::write(dir.join(".gitattributes"), attributes).unwrap();
        let mut cmd = sbx(&["plugins", "store", "publish"], home.path());
        cmd.env("TMPDIR", "/nonexistent");
        both(cmd.arg(repo.path()).args(["--key", "store.key"]))
    };
    let (code, out, err) = publish("data text\n");
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("plugins/kp/data"), "{err}");
    assert!(!repo.path().join("catalogue.toml").exists());
    // git records no file under this encoding without the mark that tells its byte order.
    let (code, out, err) = publish("data working-tree-encoding=UTF-16\n");
    assert_eq!(code, 0, "{out}{err}");
    assert!(err.contains("cannot tell whether it does ("), "{err}");
    assert!(repo.path().join("catalogue.toml").exists());
}

/// After a trust-on-first-use add, a terminal is asked whether it holds the store's key from
/// elsewhere, then for the key. An answer to either that cannot be read, here one that is not
/// UTF-8, is said with the command that confirms the key later, rather than ending the exchange in
/// silence. Each question is answered so in a run of its own.
#[test]
fn an_answer_the_key_questions_cannot_read_is_said() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let repo = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let signer = TmpDir::new("plugins");
    let (url, _) = signed_store(signer.path(), repo.path(), &signer.path().join("key"), None);

    // The prompt each typed line answers, in order.
    let runs: &[&[(&str, &[u8])]] = &[
        &[("[y/N]", b"\xff\n")],
        &[("[y/N]", b"y\n"), ("empty to skip", b"\xff\n")],
    ];
    for run in runs {
        let home = TmpDir::new("plugins");
        let mut pty = common::pty::Pty::open(None);
        let mut add = sbx(
            &[
                "plugins", "store", "add", "--name", "mine", "--url", &url, "--trust",
            ],
            home.path(),
        );
        add.stdin(pty.stdio())
            .stderr(pty.stdio())
            .stdout(std::process::Stdio::null());
        let _add = common::pty::Reaped(add.spawn().expect("spawn sbx"));
        // The command holds copies of the terminal for its streams, and the session ends only
        // once every copy outside the child is closed.
        drop(add);
        pty.release_slave();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut seen = Vec::new();
        for (prompt, typed) in *run {
            assert!(
                pty.read_until(&mut seen, deadline, |o| {
                    String::from_utf8_lossy(o).contains(prompt)
                }),
                "`{prompt}` is asked:\n{}",
                String::from_utf8_lossy(&seen)
            );
            pty.send(typed);
        }
        pty.read_until(&mut seen, deadline, |_| false);
        let seen = String::from_utf8_lossy(&seen);
        assert!(
            seen.contains("cannot read the answer") && seen.contains("sbx plugins store verify"),
            "an unreadable answer is said:\n{seen}"
        );
    }
}

#[test]
fn the_markers_and_the_installed_filter_agree_on_what_is_in_place() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    local_plugin(&repo.path().join("plugins"), "otp", "otp");
    let key_file = home.path().join("signing-key");
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &key,
        ],
        home.path(),
    );

    // Nothing installed yet: both entries are offered, and the filter shows the store with none.
    let listing = run(&["plugins", "store", "list"], home.path());
    assert!(listing.contains("kp  (kp://)"), "{listing}");
    assert!(!listing.contains("[installed]"), "{listing}");
    let filtered = run(&["plugins", "store", "list", "--installed"], home.path());
    assert!(
        filtered.contains("mine"),
        "the store is still named:\n{filtered}"
    );
    assert!(
        filtered.contains("(nothing from this store is installed)"),
        "{filtered}"
    );
    assert!(!filtered.contains("kp  (kp://)"), "{filtered}");
    // The install hint belongs to the unfiltered listing: under --installed it answers a question
    // that was not asked.
    assert!(!filtered.contains("(install one with:"), "{filtered}");

    // One installed from the store: it is marked, and the filter keeps it and drops the other.
    run(&["plugins", "store", "install", "mine", "kp"], home.path());
    let listing = run(&["plugins", "store", "list"], home.path());
    let kp_line = listing
        .lines()
        .find(|l| l.trim_start().starts_with("kp  "))
        .expect("the kp entry");
    assert!(kp_line.contains("[installed]"), "{listing}");
    let filtered = run(&["plugins", "store", "list", "--installed"], home.path());
    assert!(filtered.contains("kp  (kp://)"), "{filtered}");
    assert!(!filtered.contains("otp  (otp://)"), "{filtered}");

    // A local plugin taking the *name* of the store's other entry: only one can hold it, so that
    // entry names the holder instead of claiming to be installed.
    let shadow = local_plugin(src.path(), "otp", "other");
    install(&shadow, home.path());
    let listing = run(&["plugins", "store", "list"], home.path());
    let otp_line = listing
        .lines()
        .find(|l| l.trim_start().starts_with("otp  "))
        .expect("the otp entry");
    assert!(
        otp_line.contains("[name taken by a local install]"),
        "{listing}"
    );
    assert!(!otp_line.contains("[installed]"), "{listing}");
    // ...and the filter drops it: holding the name is not being installed *from this store*.
    let filtered = run(&["plugins", "store", "list", "--installed"], home.path());
    assert!(!filtered.contains("otp  (otp://)"), "{filtered}");
}

#[test]
fn a_plugin_holding_a_stores_scheme_blocks_that_entry_visibly() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let key_file = home.path().join("signing-key");
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &key,
        ],
        home.path(),
    );

    // A different name, but it claims the scheme the store's entry advertises: the install would be
    // refused on the scheme, which the catalogue alone could never show.
    let squatter = local_plugin(src.path(), "my-kp", "kp");
    install(&squatter, home.path());
    let listing = run(&["plugins", "store", "list"], home.path());
    let kp_line = listing
        .lines()
        .find(|l| l.trim_start().starts_with("kp  "))
        .expect("the kp entry");
    assert!(
        kp_line.contains("[scheme kp:// taken by the installed plugin 'my-kp']"),
        "{listing}"
    );

    // A second hand-placed claimant makes the scheme resolve to nothing — but the entry is *more*
    // blocked, not less: the install is refused on the conflict, so the listing must say so rather
    // than fall back to offering it.
    local_plugin(&home.path().join("sbx/plugins"), "other-kp", "kp");
    let listing = run(&["plugins", "store", "list"], home.path());
    let kp_line = listing
        .lines()
        .find(|l| l.trim_start().starts_with("kp  "))
        .expect("the kp entry");
    assert!(
        kp_line.contains("[scheme kp:// in conflict between `my-kp`, `other-kp`]"),
        "{listing}"
    );
}

#[test]
fn a_verb_given_without_its_argument_prints_usage_instead_of_crashing() {
    // Each of these takes exactly one argument, and the dispatch slices the argv past it to reject
    // extras — a slice that is out of range when the argument is simply missing. Unguarded, it
    // would panic (exit 101) on the most ordinary typo there is: the verb on its own.
    let home = TmpDir::new("plugins");
    for verb in [
        &["plugins", "rm"][..],
        &["plugins", "info"],
        &["plugins", "install"],
        &["plugins", "store", "info"],
        &["plugins", "store", "rm"],
    ] {
        let (code, _out, err) = run_both(verb, home.path());
        assert_ne!(code, 101, "`sbx {}` panicked: {err}", verb.join(" "));
        assert_eq!(code, 2, "`sbx {}`: {err}", verb.join(" "));
        assert!(
            err.contains("usage:"),
            "`sbx {}` must name its usage: {err}",
            verb.join(" ")
        );
    }
    // `verify` is the one whose argument is optional: bare, it checks everything — with nothing
    // installed, that is a clean success, not a usage error.
    let (code, out, err) = run_both(&["plugins", "verify"], home.path());
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("no installed plugins"), "{out}");
}

#[test]
fn plugins_rm_takes_several_names_and_one_failure_spares_the_rest() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    // Two installed plugins on distinct schemes (a scheme claimed twice would disable both).
    let one = local_plugin(src.path(), "demo-one", "one");
    let two = local_plugin(src.path(), "demo-two", "two");
    install(&one, home.path());
    install(&two, home.path());

    // Three names with an absent one in the middle: each plugin is removed on its own, so the
    // failing name is reported without stopping the one after it, and the call exits non-zero.
    let (code, out, err) = run_both(
        &["plugins", "rm", "demo-one", "demo-absent", "demo-two"],
        home.path(),
    );
    assert_eq!(
        code, 2,
        "an absent plugin colours the exit code as a usage error: {err}"
    );
    assert!(
        err.contains("no installed plugin named `demo-absent`"),
        "the failing name is not the one reported: {err}"
    );
    assert!(
        out.contains("demo-one") && out.contains("demo-two"),
        "both removals must be reported:\n{out}"
    );
    let listing = run(&["plugins", "list"], home.path());
    assert!(
        listing.contains("installed resolver plugins: (none)"),
        "the failing name stopped the batch — the name after it was skipped:\n{listing}"
    );
}

/// A plugin is not installed under a name that opens on a `-`: every `sbx plugins` verb reads
/// such a name as an option, so `sbx plugins rm` could never name it again. The install is refused
/// before anything is placed, as a failure (exit 1), whether the name is the manifest's or, with
/// none, the source directory's, and the refusal names the way to choose another.
#[test]
fn an_install_name_that_opens_on_a_dash_is_refused() {
    let src = TmpDir::new("plugins");
    let named = local_plugin(src.path(), "-x", "dashx");
    let unnamed = local_plugin(src.path(), "-y", "dashy");
    std::fs::write(
        unnamed.join("plugin.toml"),
        "type=\"resolver\"\nscheme=\"dashy\"\nexec=\"resolve\"\n",
    )
    .unwrap();
    let mut wrong = Vec::new();
    for (row, source, name) in [("manifest", &named, "-x"), ("directory", &unnamed, "-y")] {
        let home = TmpDir::new("plugins");
        let (code, out, err) = install_both(source, home.path());
        let placed = home.path().join("sbx/plugins").join(name).exists();
        let refused = format!("plugin name `{name}` must not start with `-`");
        if code != 1 || placed || !err.contains(&refused) || !err.contains("set a `name") {
            wrong.push(format!("{row}: exit {code}, placed {placed}:\n{out}{err}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn plugins_rm_rejects_an_unsafe_name_before_removing_anything() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let one = local_plugin(src.path(), "demo-one", "one");
    install(&one, home.path());

    // A path-shaped name is refused, and the valid name ahead of it is left installed: a removal is
    // destructive, so a typo at the end must not cost the names before it.
    let (code, err) = run_failing(&["plugins", "rm", "demo-one", "../escape"], home.path());
    assert_eq!(
        code, 2,
        "an unsafe plugin name is refused as a usage error: {err}"
    );
    assert!(
        err.contains("must not start with a dot"),
        "the refusal must be the name check, not a removal that failed at the sink: {err}"
    );
    let listing = run(&["plugins", "list"], home.path());
    assert!(
        listing.contains("demo-one"),
        "a plugin was removed before the unsafe name was rejected:\n{listing}"
    );
}

/// An install refused because a plugin placed by hand already holds the scheme or the name names a
/// way out that works. `sbx plugins rm` takes the directory's name where the command accepts it,
/// and the remedy names the command there; it accepts no name outside the install-name rules, which
/// keep out a `-` at the start, and the remedy then names the directory, written out, to remove by
/// hand. Every remedy that names the command is run. One row per directory name, each placed as the
/// holder of the scheme and as the holder of the name.
#[test]
fn a_collision_with_a_plugin_placed_by_hand_names_a_way_out_that_works() {
    let src = TmpDir::new("plugins");
    let newcomer = local_plugin(src.path(), "pass", "pass");
    let forged = "sbx: note: forged";
    let line_break = format!("a\n{forged}");
    let mut wrong = Vec::new();
    for placed_as in ["by-hand", "with space", line_break.as_str(), "-dash"] {
        // The one name the command takes, whose remedy must name it.
        let takes = placed_as == "by-hand";
        for (holds, (name, scheme)) in [
            ("the scheme", ("other", "pass")),
            ("the name", ("pass", "other")),
        ] {
            let home = TmpDir::new("plugins");
            let holder_src = TmpDir::new("plugins");
            install(&local_plugin(holder_src.path(), name, scheme), home.path());
            let plugins = home.path().join("sbx/plugins");
            let dir = plugins.join(placed_as);
            std::fs::rename(plugins.join(name), &dir).unwrap();
            let (code, _, err) = install_both(&newcomer, home.path());
            let row = format!("{placed_as:?} holding {holds}");
            if code == 0 {
                wrong.push(format!("{row}: the install was accepted"));
                continue;
            }
            if err.lines().any(|l| l.starts_with(forged)) {
                wrong.push(format!("{row}: a line reads as sbx's own:\n{err}"));
            }
            let named = err
                .split_once("`sbx plugins rm ")
                .and_then(|(_, rest)| rest.split_once('`'));
            match named {
                Some((token, _)) => {
                    let (rm, _, rm_err) = run_both(&["plugins", "rm", token], home.path());
                    if rm != 0 || dir.exists() {
                        wrong.push(format!(
                            "{row}: `sbx plugins rm {token}` exits {rm}, the directory stays: \
                             {}:\n{err}{rm_err}",
                            dir.exists()
                        ));
                    }
                }
                None if takes => {
                    wrong.push(format!("{row}: the command is not named:\n{err}"));
                }
                None => {
                    // What sbx writes of the path past the fixture root, which a test does not
                    // choose.
                    let written = format!("sbx/plugins/{}", placed_as.replace('\n', "\\x0a"));
                    if !(err.contains(&written) && err.contains("by hand")) {
                        wrong.push(format!(
                            "{row}: neither the command nor {written} by hand:\n{err}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every way to remove a plugin a listing names works for the plugin it stands beside. A plugin is
/// removed by the name of its directory, which a listing shows as the plugin's own name: where a
/// tree placed by hand carries another, or one `sbx plugins rm` does not take, the line under it
/// names the command with its directory's name, or its path, written out, to remove by hand, for a
/// resolver, a broker and a signer. So do the claimants of a contested scheme or name, in the
/// listing and in the install it refuses. A plugin an install placed is listed as before.
#[test]
fn every_way_out_a_listing_names_removes_the_plugin_it_stands_beside() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    install(&local_plugin(src.path(), "same", "same"), home.path());
    // Each placed by hand: written under its manifest's name, then moved where it is listed from.
    let place = |made: PathBuf, dir: &str| std::fs::rename(made, plugins.join(dir)).unwrap();
    place(local_plugin(src.path(), "other", "rq"), "rq");
    place(local_plugin(src.path(), "mp", "mp"), "my plugin");
    place(local_broker(src.path(), "brk", ""), "bdir");
    place(
        local_signer(src.path(), "sg", "Authorization", ""),
        "sg dir",
    );
    place(local_plugin(src.path(), "dupa", "dup"), "dup one");
    place(local_plugin(src.path(), "dupb", "dup"), "dup2");
    place(local_plugin(src.path(), "nm", "nma"), "nm a");
    place(local_signer(src.path(), "nm", "Authorization", ""), "nmb");

    let list = run(&["plugins", "list"], home.path());
    let lines: Vec<&str> = list.lines().collect();
    // The lines under the first one that opens with `head`, up to the next one at its depth.
    let under = |head: &str| -> Option<Vec<&str>> {
        let at = lines.iter().position(|l| l.starts_with(head))?;
        let depth = head.len() - head.trim_start().len();
        Some(
            lines[at + 1..]
                .iter()
                .take_while(|l| l.len() - l.trim_start().len() > depth)
                .copied()
                .collect(),
        )
    };
    let mut wrong = Vec::new();
    if !lines.contains(&"  same://  same  no-network") {
        wrong.push("the plugin an install placed: its line changed".to_string());
    }
    let mut commands = Vec::new();
    // None: no line of its own; Some(true): the command; Some(false): the path, by hand.
    for (head, dir, takes) in [
        ("  same://  same", "same", None),
        ("  rq://  other", "rq", Some(true)),
        ("  mp://  mp", "my plugin", Some(false)),
        ("  brk", "bdir", Some(true)),
        ("  sg", "sg dir", Some(false)),
        ("    dup one", "dup one", Some(false)),
        ("    dup2", "dup2", None),
        ("    nm a", "nm a", Some(false)),
        ("    nmb", "nmb", None),
    ] {
        let row = format!("{dir:?} listed as {head:?}");
        let Some(block) = under(head) else {
            wrong.push(format!("{row}: not listed"));
            continue;
        };
        let block = block.join("\n");
        let named = block
            .split_once("`sbx plugins rm ")
            .and_then(|(_, rest)| rest.split_once('`'))
            .map(|(token, _)| token.to_string());
        // What sbx writes of the path past the fixture root, which a test does not choose.
        let written = format!("sbx/plugins/{dir} by hand");
        match takes {
            None if block.lines().any(|l| !l.trim_start().starts_with("from: ")) => {
                wrong.push(format!("{row}: a line of its own:\n{block}"));
            }
            None => {}
            Some(true) => match named {
                Some(token) => commands.push((row, token, plugins.join(dir))),
                None => wrong.push(format!("{row}: the command is not named:\n{block}")),
            },
            Some(false) if named.is_some() || !block.contains(&written) => {
                wrong.push(format!("{row}: not …/{written}:\n{block}"));
            }
            Some(false) => {}
        }
    }
    for (holds, made, by_hand, not) in [
        (
            "the scheme",
            local_plugin(src.path(), "dupc", "dup"),
            "dup one",
            "dup2",
        ),
        (
            "the name",
            local_broker(src.path(), "nm", ""),
            "nm a",
            "nmb",
        ),
    ] {
        let (code, _, err) = install_both(&made, home.path());
        let (written, not) = (
            format!("sbx/plugins/{by_hand}"),
            format!("sbx/plugins/{not}"),
        );
        if code == 0 || !err.contains(&written) || err.contains(&not) {
            wrong.push(format!(
                "an install contesting {holds}: exit {code}, not …/{written} alone by hand:\n{err}"
            ));
        }
    }
    for (row, token, dir) in commands {
        let (rm, _, rm_err) = run_both(&["plugins", "rm", &token], home.path());
        if rm != 0 || dir.exists() {
            wrong.push(format!(
                "{row}: `sbx plugins rm {token}` exits {rm}, the directory stays: {}:\n{rm_err}",
                dir.exists()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}\n{list}", wrong.join("\n"));
}

/// A `nix` that builds without a network: `build` places a package holding `bin/sbxnosuchprog` in
/// the store it is given, and links it where it is told to. The channel is pinned under `home`, so
/// nothing has to be resolved. Beside it stands the `nix-store` sbx asks what a package needs, two
/// store paths for any. Answers the variable that puts it in the place of the machine's.
fn building_nix(dir: &Path, home: &Path) -> (&'static str, PathBuf) {
    let nix = dir.join("nix");
    let script = r#"#!/bin/sh
out=/nix/store/00000000000000000000000000000000-prog
case "$0" in
*/nix-store) echo "$out"; echo /nix/store/11111111111111111111111111111111-lib; exit ;;
esac
while [ $# -gt 0 ]; do
    case "$1" in
    --store) store=$2; shift ;;
    --out-link) link=$2; shift ;;
    build) build=1 ;;
    esac
    shift
done
[ -n "$build" ] || { echo "nix (Nix) 2.34.0"; exit; }
mkdir -p "$store$out/bin" && : > "$store$out/bin/sbxnosuchprog" && ln -sfn "$out" "$link" && echo "$out"
"#;
    // Written by a child shell, so no descriptor open on it is held across another test's exec.
    let written = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\" && ln -s nix \"$2-store\"",
            "sh",
        ])
        .arg(script)
        .arg(&nix)
        .status()
        .expect("spawn /bin/sh");
    assert!(written.success());
    std::fs::create_dir_all(home.join("sbx")).unwrap();
    std::fs::write(home.join("sbx/nixpkgs.lock"), "0".repeat(40)).unwrap();
    ("SBX_NIX_BIN", nix)
}

/// An upgrade builds the program the new manifest declares and the configuration names, as an
/// install does, and answers for a build that fails. Given a name it builds whether or not there is
/// an upgrade, and `--dry-run` builds nothing. The plugin's private state stays through all of it.
#[test]
fn an_upgrade_builds_the_programs_configured_for_the_plugin() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    versioned_plugin(&plugins, "kp", "kp", "1.0.0", "one");
    let key = home.path().join("signing-key");
    let (url, pubkey) = signed_store(home.path(), repo.path(), &key, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &pubkey,
        ],
        home.path(),
    );
    run(&["plugins", "store", "install", "mine", "kp"], home.path());
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        "[plugin.kp]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n",
    )
    .unwrap();
    let token = home.path().join("sbx/plugin-state/kp/token");
    std::fs::create_dir_all(token.parent().unwrap()).unwrap();
    std::fs::write(&token, "kept").unwrap();

    versioned_plugin(&plugins, "kp", "kp", "2.0.0", "two");
    let manifest = plugins.join("kp/plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(
        &manifest,
        format!("{text}[sandbox]\nstate = true\nprograms = [\"sbxnosuchprog\"]\n"),
    )
    .unwrap();
    signed_store(home.path(), repo.path(), &key, Some("2"));
    run(&["plugins", "store", "update", "mine"], home.path());

    let (nix_bin, nix) = building_nix(repo.path(), home.path());
    let upgrade = |nix: &Path, rest: &[&str]| {
        let mut cmd = sbx(&["plugins", "upgrade"], home.path());
        both(cmd.args(rest).env(nix_bin, nix))
    };
    let link = home.path().join("sbx/gcroots/plugins/kp/sbxnosuchprog");
    let built = || std::fs::symlink_metadata(&link).is_ok();

    let (code, out, err) = upgrade(&nix, &["--dry-run"]);
    assert!(code == 0 && !built(), "{code}: {out}{err}");
    // One that builds nothing: the plugin is upgraded, and the command says what is missing.
    let (code, out, err) = upgrade(Path::new("/bin/true"), &[]);
    assert!(out.contains("v1.0.0 → v2.0.0"), "{out}{err}");
    assert!(
        code == 1 && err.contains("cannot provision `sbxnosuchprog`"),
        "{code}: {out}{err}"
    );
    // Nothing left to upgrade: only the plugin asked for by name is built.
    let (code, out, err) = upgrade(&nix, &[]);
    assert!(code == 0 && !built(), "{code}: {out}{err}");
    let (code, out, err) = upgrade(&nix, &["kp", "--dry-run"]);
    assert!(code == 0 && !built(), "{code}: {out}{err}");
    let (code, out, err) = upgrade(Path::new("/bin/true"), &["kp"]);
    assert!(
        code == 1 && err.contains("cannot provision `sbxnosuchprog`"),
        "{code}: {out}{err}"
    );
    let (code, out, err) = upgrade(&nix, &["kp"]);
    assert!(
        code == 0 && built() && out.contains("provisioned `sbxnosuchprog`"),
        "{code}: {out}{err}"
    );
    assert_eq!(std::fs::read_to_string(&token).unwrap(), "kept");

    // One no launch uses, its scheme or its name claimed by another placed by hand or its manifest
    // no longer read, declares nothing to build: said when a program is configured for it.
    let placed = home.path().join("sbx/plugins");
    let other = |scheme: &str, name: &str| {
        versioned_plugin(&placed, "other", scheme, "1.0.0", "x");
        let manifest = placed.join("other/plugin.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(
            &manifest,
            text.replace("name=\"other\"", &format!("name=\"{name}\"")),
        )
        .unwrap();
    };
    let unused = "nothing `[plugin.kp] programs` names was built: the plugin installed as ";
    for (scheme, name, asked) in [
        ("kp", "other", "kp"),
        ("free", "kp", "kp"),
        ("free", "kp", "other"),
    ] {
        other(scheme, name);
        let (code, out, err) = upgrade(&nix, &[asked]);
        assert!(
            code == 1 && err.contains(&format!("{unused}`{asked}` is not in use")),
            "{scheme} {name} {asked}: {code}: {out}{err}"
        );
    }
    let configured = |text: &str| std::fs::write(home.path().join("sbx/sbx.toml"), text).unwrap();
    // With none configured, there is nothing that was not built.
    configured("[plugin.kp]\nenv = { A = \"b\" }\n");
    other("kp", "other");
    let (code, out, err) = upgrade(&nix, &["kp"]);
    assert!(
        code == 0 && !err.contains("is not in use"),
        "{code}: {out}{err}"
    );
    configured("[plugin.other]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n");
    std::fs::write(placed.join("other/plugin.toml"), "not toml [").unwrap();
    let (code, out, err) = upgrade(&nix, &["other"]);
    assert!(
        code == 1
            && err.contains("`[plugin.other] programs` names was built: the plugin installed"),
        "{code}: {out}{err}"
    );
    std::fs::remove_dir_all(placed.join("other")).unwrap();
    configured("[plugin.kp]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n");
    let (code, out, err) = upgrade(&nix, &["kp"]);
    assert!(code == 0, "{code}: {out}{err}");

    // The next build declares another program in its place: what was built for the first is let go,
    // with the configuration naming no program any more, and not by a dry run. What was built for
    // the one it declares stays, its other outputs included.
    let text = std::fs::read_to_string(&manifest).unwrap();
    let text = text.replace("sbxnosuchprog", "sbxother");
    std::fs::write(&manifest, text.replace("2.0.0", "3.0.0")).unwrap();
    signed_store(home.path(), repo.path(), &key, Some("3"));
    run(&["plugins", "store", "update", "mine"], home.path());
    configured("");
    let declared = ["sbxother", "sbxother-man"].map(|name| link.with_file_name(name));
    for at in &declared {
        std::os::unix::fs::symlink("/nix/store/x-other", at).unwrap();
    }
    let (code, out, err) = upgrade(&nix, &["--dry-run"]);
    assert!(
        code == 0 && built() && out.contains("v2.0.0 → v3.0.0"),
        "{code}: {out}{err}"
    );
    let (code, out, err) = upgrade(&nix, &[]);
    assert!(code == 0 && !built(), "{code}: {out}{err}");
    assert!(
        declared.iter().all(|at| at.is_symlink()),
        "a program the plugin declares was let go: {out}{err}"
    );
}

/// `sbx plugins info` counts the store paths a program sbx built needs, which a launch binds as it
/// does a host program's, and says once why a program on `PATH` was passed over, though the page
/// looks it up more than once.
#[test]
fn the_page_of_a_plugin_accounts_for_a_program_sbx_built_and_repeats_no_warning() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let source = local_plugin(src.path(), "kp", "kp");
    let manifest = source.join("plugin.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("[sandbox]\nprograms = [\"sbxnosuchprog\"]\n");
    std::fs::write(&manifest, text).unwrap();
    std::fs::create_dir_all(home.path().join("sbx")).unwrap();
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        "[plugin.kp]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n",
    )
    .unwrap();
    let (nix_bin, nix) = building_nix(src.path(), home.path());
    ok(sbx(&["plugins", "install"], home.path())
        .arg(&source)
        .env(nix_bin, &nix));

    let open = src.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::write(open.join("sbxnosuchprog"), "").unwrap();
    std::fs::set_permissions(
        open.join("sbxnosuchprog"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let path = std::env::join_paths(
        std::iter::once(open.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let (code, out, err) = both(
        sbx(&["plugins", "info", "kp"], home.path())
            .env(nix_bin, &nix)
            .env("PATH", path),
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("(provisioned)"), "{out}{err}");
    let mut page = sbx(&["plugins", "info", "kp", "--json"], home.path());
    let (_, told, _) = both(page.env(nix_bin, &nix));
    let told: serde_json::Value = serde_json::from_str(&told).expect("a document");
    let program = &told["host"]["programs"][0];
    assert_eq!(program["from"], "provisioned", "{told:#}");
    assert_eq!(program["configured"], "hello", "{told:#}");
    let path = program["path"].as_str().expect("where it is");
    assert!(
        out.contains(&format!("{path} (provisioned)")),
        "{path}: {out}"
    );
    assert!(out.contains("nix closure: 2 store paths"), "{out}{err}");
    let said = err
        .lines()
        .filter(|line| line.contains("for the program `sbxnosuchprog`"))
        .count();
    assert_eq!(said, 1, "{err}");
}

/// The way to build a program `[plugin.<name>] programs` configures after the install works. `sbx
/// plugins info` names `sbx plugins upgrade` with the directory's name where an install could have
/// given it, and the directory, written out, to move out by hand where none could. Every remedy it
/// names is carried out: the command run, or the tree moved and the moved copy installed. An install
/// that cannot read its configuration names the command, which takes every name an install places.
#[test]
fn the_way_to_build_a_configured_program_works() {
    let src = TmpDir::new("plugins");
    let forged = "sbx: note: forged";
    let line_break = format!("a\n{forged}");
    let with_program = |name: &str, scheme: &str| {
        let dir = local_plugin(src.path(), name, scheme);
        let manifest = dir.join("plugin.toml");
        let mut text = std::fs::read_to_string(&manifest).unwrap();
        text.push_str("[sandbox]\nprograms = [\"sbxnosuchprog\"]\n");
        std::fs::write(&manifest, text).unwrap();
        dir
    };
    let source = with_program("pass", "pass");
    let mut wrong = Vec::new();
    // What one remedy says, against the directory it is for: the command, run, or the path.
    let mut judge = |row: &str, said: &str, home: &Path, dir: &Path, takes: bool| {
        if said.lines().any(|l| l.starts_with(forged)) {
            wrong.push(format!("{row}: a line reads as sbx's own:\n{said}"));
        }
        let named = said
            .split_once("`sbx plugins upgrade ")
            .and_then(|(_, rest)| rest.split_once('`'));
        match named {
            Some((token, _)) => {
                let tools = TmpDir::new("plugins");
                let (nix_bin, nix) = building_nix(tools.path(), home);
                let (code, out, err) =
                    both(sbx(&["plugins", "upgrade", token], home).env(nix_bin, nix));
                let built = home.join("sbx/gcroots/plugins").join(token);
                if code != 0 || !built.join("sbxnosuchprog").is_symlink() || !dir.is_dir() {
                    wrong.push(format!(
                        "{row}: `sbx plugins upgrade {token}` exits {code} and does not build \
                         it:\n{said}{out}{err}"
                    ));
                }
            }
            None if takes => wrong.push(format!("{row}: the command is not named:\n{said}")),
            None => {
                // What sbx writes of the path past the fixture root, which a test does not choose.
                let name = dir.file_name().unwrap_or_default().to_string_lossy();
                let written = format!("sbx/plugins/{}", name.replace('\n', "\\x0a"));
                if !(said.contains("by moving ")
                    && said.contains(&format!("{written} out of the plugins directory by hand")))
                {
                    wrong.push(format!(
                        "{row}: neither the command nor {written} to move by hand:\n{said}"
                    ));
                    return;
                }
                // Carried out: the tree moved out, then the moved copy installed. The program
                // stays unconfigured for that install, which would otherwise build it with nix.
                let moved = home.join("moved");
                std::fs::rename(dir, &moved).unwrap();
                let _ = std::fs::remove_file(home.join("sbx/sbx.toml"));
                let (code, _, install_err) = install_both(&moved, home);
                if code != 0 {
                    wrong.push(format!(
                        "{row}: the moved copy does not install ({code}):\n{said}{install_err}"
                    ));
                }
            }
        }
    };
    for placed_as in ["by-hand", "with space", line_break.as_str(), "-dash"] {
        let home = TmpDir::new("plugins");
        install(&source, home.path());
        let plugins = home.path().join("sbx/plugins");
        let dir = plugins.join(placed_as);
        std::fs::rename(plugins.join("pass"), &dir).unwrap();
        std::fs::write(
            home.path().join("sbx/sbx.toml"),
            "[plugin.pass]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n",
        )
        .unwrap();
        let info = run(&["plugins", "info", "pass"], home.path());
        let said = info
            .lines()
            .find(|l| l.contains("configured but not built"))
            .unwrap_or(&info)
            .to_string();
        judge(
            &format!("info, {placed_as:?}"),
            &said,
            home.path(),
            &dir,
            placed_as == "by-hand",
        );
    }

    // The install's own remedy, reached when the current directory is gone and so no configuration
    // is read.
    let home = TmpDir::new("plugins");
    let gone = home.path().join("gone");
    std::fs::create_dir(&gone).unwrap();
    let dashed = with_program("dash", "dash");
    let out = sh_as(&sbx(&[], home.path()))
        .args([
            "-c",
            "cd \"$1\" && rmdir \"$1\" && exec \"$2\" plugins install \"$3\"",
            "sh",
        ])
        .arg(&gone)
        .arg(env!("CARGO_BIN_EXE_sbx"))
        .arg(&dashed)
        .output()
        .expect("spawn sh");
    let said = String::from_utf8_lossy(&out.stderr).to_string();
    let dir = home.path().join("sbx/plugins/dash");
    if !dir.is_dir() || !said.contains("is not read") {
        wrong.push(format!(
            "install from a directory that is gone: not reached ({}):\n{said}",
            out.status
        ));
    } else {
        std::fs::write(
            home.path().join("sbx/sbx.toml"),
            "[plugin.dash]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n",
        )
        .unwrap();
        judge("install", &said, home.path(), &dir, true);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_plugin_edited_after_install_is_reported_by_every_inspection_path() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let source = local_plugin(src.path(), "kp", "kp");
    install(&source, home.path());

    // Freshly installed: the tree matches the digest recorded when it was placed.
    let verified = run(&["plugins", "verify"], home.path());
    assert!(
        verified.contains("kp") && verified.contains("unchanged since install"),
        "{verified}"
    );
    let info = run(&["plugins", "info", "kp"], home.path());
    assert!(
        info.contains("integrity:   unchanged since install"),
        "{info}"
    );

    // Edit the manifest in place — the sharpest case, because it carries the sandbox grant, so the
    // registry would otherwise honor a widened grant without a word.
    let manifest = home.path().join("sbx/plugins/kp/plugin.toml");
    let widened = std::fs::read_to_string(&manifest).unwrap() + "\n[sandbox]\nnetwork=true\n";
    std::fs::write(&manifest, widened).unwrap();

    let list = run(&["plugins", "list"], home.path());
    assert!(list.contains("[modified since install]"), "{list}");
    let info = run(&["plugins", "info", "kp"], home.path());
    assert!(
        info.contains("integrity:   MODIFIED since install"),
        "{info}"
    );
    let (code, out, err) = run_both(&["plugins", "verify"], home.path());
    assert_eq!(code, 1, "a changed tree must fail the check: {out}{err}");
    assert!(out.contains("MODIFIED since install"), "{out}");
    // The claim is bounded where the bad news is read: an integrity indicator mistaken for a
    // security boundary is worse than none.
    assert!(err.contains("detects drift, not an attacker"), "{err}");
    let back = "`sbx plugins upgrade <name>` puts back the build its store lists";
    assert!(err.contains(back), "{err}");

    // Reinstalling restores a known tree, and the check goes quiet again.
    run(&["plugins", "rm", "kp"], home.path());
    install(&source, home.path());
    let (code, out, _err) = run_both(&["plugins", "verify"], home.path());
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("unchanged since install"), "{out}");

    // A plugin placed by hand was never attested — a distinct answer from "this changed", and it
    // must not fail the command.
    local_plugin(&home.path().join("sbx/plugins"), "handmade", "hm");
    let (code, out, _err) = run_both(&["plugins", "verify"], home.path());
    assert_eq!(code, 0, "an unattested plugin is not a failure: {out}");
    assert!(out.contains("no digest recorded"), "{out}");

    // Exit 1 means "a tree changed", and only that: a name that names nothing is a usage error, so
    // a script branching on the status can tell a tampered plugin from a typo.
    let (code, _out, err) = run_both(&["plugins", "verify", "no-such-plugin"], home.path());
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("no installed plugin named"), "{err}");
}

/// A plugins directory that cannot be read is said, and fails `verify` and `upgrade`, named plugin
/// or not: an answer that nothing is installed, or that nothing changed, would be about plugins
/// nobody read.
#[test]
fn verify_says_when_the_plugins_directory_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    local_plugin(&plugins, "handmade", "hm");
    std::fs::set_permissions(&plugins, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The failure provoked is a directory this process may not read, which a process allowed past
    // the mode never meets. The mode is restored before anything is asserted.
    if std::fs::read_dir(&plugins).is_ok() {
        std::fs::set_permissions(&plugins, std::fs::Permissions::from_mode(0o700)).unwrap();
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    }
    let mut wrong = Vec::new();
    for args in [
        &["plugins", "verify"][..],
        &["plugins", "verify", "handmade"],
        &["plugins", "upgrade"],
        &["plugins", "upgrade", "handmade"],
    ] {
        let (code, out, err) = run_both(args, home.path());
        if code != 1
            || !err.contains("what is installed cannot be told")
            || format!("{out}{err}").contains("no installed")
        {
            wrong.push(format!("{args:?}: {code}\nstdout:\n{out}stderr:\n{err}"));
        }
    }
    std::fs::set_permissions(&plugins, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What could be read is listed, and the listing fails when not all could: the plugins directory,
/// or the manifest of one plugin. A key nothing answers is then not called unknown, and one that a
/// plugin answers is detailed as ever. A manifest that is read and refused is known not to answer.
#[test]
fn the_plugins_that_cannot_be_read_are_not_said_to_be_absent() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    let mode = |dir: &Path, mode| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let told = |of: &str, all_read: bool| {
        let list = run_both(&["plugins", "list"], home.path());
        let (code, out, err) = run_both(&["plugins", "list", "--json"], home.path());
        let document: serde_json::Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{of}: {e}: {out}{err}"));
        let info = run_both(&["plugins", "info", "absent"], home.path());
        assert_eq!(document["all_read"], all_read, "{of}: {document:#}");
        let (fails, unknown) = if all_read { (0, 2) } else { (1, 1) };
        assert_eq!(
            (list.0, code, info.0),
            (fails, fails, unknown),
            "{of}: {list:?} {info:?}"
        );
        assert_eq!(
            info.2.contains("`absent` is installed cannot be told"),
            !all_read,
            "{of}: {info:?}"
        );
        assert_eq!(
            info.2.contains("nothing installed answers"),
            all_read,
            "{of}: {info:?}"
        );
        (list.1, document)
    };
    let (none, unknown) = (
        "plugins: (none)",
        "plugins: (cannot be told: not every plugin",
    );

    let (list, _) = told("no directory yet", true);
    assert!(list.contains(none), "{list}");
    let refused = local_plugin(&plugins, "refused", "refused");
    std::fs::write(refused.join("plugin.toml"), "not a manifest").unwrap();
    let (list, _) = told("a manifest that is refused", true);
    assert!(list.contains(none), "{list}");

    // A link is never followed to a manifest, whatever this process may read.
    let linked = local_plugin(&plugins, "linked", "linked");
    std::fs::rename(linked.join("plugin.toml"), linked.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", linked.join("plugin.toml")).unwrap();
    let (list, _) = told("a manifest that is a link", false);
    assert!(list.contains(unknown) && !list.contains(none), "{list}");
    local_plugin(&plugins, "kept", "kept");
    let (list, document) = told("one beside it", false);
    assert!(list.contains("kept://"), "{list}");
    assert_eq!(document["resolvers"][0]["name"], "kept", "{document:#}");
    run(&["plugins", "info", "kept"], home.path());
    std::fs::remove_dir_all(linked).unwrap();
    told("all of them read", true);

    // The mode is restored before anything can fail for it: the directory is swept at the end.
    mode(&plugins, 0o000);
    if std::fs::read_dir(&plugins).is_ok() {
        mode(&plugins, 0o700);
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        told("a directory that cannot be read", false)
    }));
    mode(&plugins, 0o700);
    let (list, _) = outcome.unwrap_or_else(|e| std::panic::resume_unwind(e));
    assert!(list.contains(unknown) && !list.contains(none), "{list}");
}

/// A plugin is managed by its directory name, so a tree whose name is not UTF-8 is neither loaded
/// nor passed over in silence: the listing names it rather than listing it as resolving under its
/// manifest name, and `verify`, which reads the directory itself, says it left it out. A file of
/// that kind beside it stays quiet.
#[test]
fn a_plugin_directory_whose_name_is_not_utf8_is_said_and_not_loaded() {
    use std::os::unix::ffi::OsStrExt as _;
    let home = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    let placed = local_plugin(&plugins, "hm", "hm");
    std::fs::rename(
        &placed,
        plugins.join(std::ffi::OsStr::from_bytes(b"latin\xe9")),
    )
    .unwrap();
    // A file of that kind was never a plugin, and no install name can collide with it.
    std::fs::write(plugins.join(std::ffi::OsStr::from_bytes(b"note\xe9")), b"").unwrap();

    let (code, out, err) = run_both(&["plugins", "list"], home.path());
    assert_eq!(code, 0, "{err}");
    assert!(
        !out.contains("hm://") && err.contains(r#""latin\xE9""#) && err.contains("not UTF-8"),
        "the plugin is named and not loaded:\nstdout:\n{out}stderr:\n{err}"
    );
    let (code, out, err) = run_both(&["plugins", "verify"], home.path());
    assert!(
        code == 1 && err.contains(r#""latin\xE9""#) && err.contains("is left out"),
        "verify says what it left out:\nstdout:\n{out}stderr:\n{err}"
    );
    assert!(
        !err.contains(r"note\xE9"),
        "a file is not a plugin left out:\nstderr:\n{err}"
    );
}

/// A grant entry a load drops for want of the variable it starts with is named written out: it is
/// the manifest's text, a TOML string carries a line break, and the warning goes to the terminal.
#[test]
fn a_grant_entry_dropped_for_an_unset_variable_is_written_out() {
    let home = TmpDir::new("plugins");
    let placed = local_plugin(&home.path().join("sbx/plugins"), "unbound", "unbound");
    std::fs::write(
        placed.join("plugin.toml"),
        "name=\"unbound\"\ntype=\"resolver\"\nscheme=\"unbound\"\nexec=\"resolve\"\n\
         [sandbox]\nallow_paths = [\"~/x\\nsbx: note: forged\", \
         \"$XDG_RUNTIME_DIR/x\\nsbx: note: forged\"]\n",
    )
    .unwrap();
    let (code, out, err) = both(
        sbx(&["plugins", "list"], home.path())
            .env_remove("HOME")
            .env_remove("XDG_RUNTIME_DIR"),
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("$HOME is not set")
            && err.contains("$XDG_RUNTIME_DIR is not set")
            && !err.lines().any(|l| l.starts_with("sbx: note: forged")),
        "each dropped entry is named on one line:\nstdout:\n{out}stderr:\n{err}"
    );
}

/// A path a plugin asks to read that this host has no place for is told once by each command that
/// loads the plugin for what it may do: the one that installs it, the listing, in the document
/// where there is one, and its own page, which shows the grant without it. A command that only asks
/// who holds a name says nothing of it, and it is nothing against a tree that is published.
#[test]
fn a_path_this_host_has_no_place_for_is_told_once() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let names = ["kp", "br", "sg"];
    let grant = |name: &str| format!("[sandbox]\nallow_paths=[\"$XDG_RUNTIME_DIR/{name}\"]\n");
    let resolver = local_plugin(src.path(), "kp", "kp");
    let manifest = resolver.join("plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, text + &grant("kp")).unwrap();
    let sources = [
        resolver,
        local_broker(src.path(), "br", &grant("br")),
        local_signer(src.path(), "sg", "X-Sig", &grant("sg")),
    ];
    let without = |cmd: &mut Command| both(cmd.env_remove("XDG_RUNTIME_DIR"));
    let said = |text: &str| {
        names.map(|name| {
            let line = format!("not binding `$XDG_RUNTIME_DIR/{name}`");
            text.matches(&line).count()
        })
    };

    for (at, source) in sources.iter().enumerate() {
        let mut only = [0; 3];
        only[at] = 1;
        let (code, out, err) = without(sbx(&["plugins", "install"], home.path()).arg(source));
        assert_eq!((code, said(&err)), (0, only), "{out}{err}");
        let (code, out, err) = without(sbx(&["plugins", "install"], home.path()).arg(source));
        assert_eq!((code, said(&err)), (1, [0; 3]), "{out}{err}");
        for json in [&[][..], &["--json"]] {
            let args = [&["plugins", "info", names[at]], json].concat();
            let (code, out, err) = without(&mut sbx(&args, home.path()));
            assert_eq!((code, said(&err)), (0, only), "{args:?}: {out}{err}");
        }
    }
    let (code, out, err) = without(&mut sbx(&["plugins", "list"], home.path()));
    assert_eq!((code, said(&err)), (0, [1; 3]), "{out}{err}");
    let (code, out, err) = without(&mut sbx(&["plugins", "list", "--json"], home.path()));
    assert_eq!((code, said(&err)), (0, [0; 3]), "{out}{err}");
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said(&doc["warnings"].to_string()), [1; 3], "{out}");
    // A launch from here warns of it, which `--strict` fails on.
    for (args, ends) in [
        (&["config", "check"][..], 0),
        (&["config", "check", "--strict"], 1),
    ] {
        let (code, out, err) = without(&mut sbx(args, home.path()));
        let both = out + &err;
        assert_eq!((code, said(&both)), (ends, [1; 3]), "{args:?}: {both}");
    }

    let runtime = TmpDir::new("plugins");
    let (code, out, err) =
        both(sbx(&["plugins", "list"], home.path()).env("XDG_RUNTIME_DIR", runtime.path()));
    assert_eq!((code, said(&err)), (0, [0; 3]), "{out}{err}");

    let repo = src.path().join("store");
    std::fs::create_dir_all(repo.join("plugins")).unwrap();
    for (name, source) in names.iter().zip(&sources) {
        std::fs::rename(source, repo.join("plugins").join(name)).unwrap();
    }
    let (code, out, err) = without(
        sbx(&["plugins", "store", "publish"], home.path())
            .arg(&repo)
            .arg("--key")
            .arg(src.path().join("key")),
    );
    assert_eq!((code, said(&err)), (0, [0; 3]), "{out}{err}");
}

/// Run `sbx <args>` from a working directory removed before it starts, the one state in which the
/// current directory cannot be read.
fn run_from_a_removed_cwd(args: &[&str], home: &Path) -> (i32, String, String) {
    let gone = home.join("gone");
    std::fs::create_dir(&gone).unwrap();
    let sbx = sbx(args, home);
    let mut sh = sh_as(&sbx);
    sh.arg("-c")
        .arg(r#"cd "$1" && rmdir "$1" && shift && exec "$@""#)
        .arg("sh")
        .arg(&gone)
        .arg(sbx.get_program())
        .args(sbx.get_args());
    both(&mut sh)
}

/// A plugin's page and its install read the config of the current directory. Where that directory
/// cannot be read, both say so: taken for a config naming nothing, the page would answer that no
/// `[broker.agent]` binds the broker of the grant, and the install would leave the programs of
/// `[plugin.<name>]` unbuilt without a word.
#[test]
fn an_unreadable_current_directory_is_said_rather_than_read_as_no_config() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let dir = local_plugin(src.path(), "hm", "hm");
    let manifest = dir.join("plugin.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("[sandbox]\nprograms = [\"hm-tool\"]\nbrokers = [\"agent\"]\n");
    std::fs::write(&manifest, text).unwrap();

    let (code, out, err) =
        run_from_a_removed_cwd(&["plugins", "install", dir.to_str().unwrap()], home.path());
    assert!(
        code == 0 && err.contains("cannot read the current directory") && err.contains("programs"),
        "the install says what it did not read:\nstdout:\n{out}stderr:\n{err}"
    );
    let (code, out, err) = run_from_a_removed_cwd(&["plugins", "info", "hm"], home.path());
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("cannot read the current directory"),
        "the page says what it did not read:\nstdout:\n{out}stderr:\n{err}"
    );
    assert!(
        !out.contains("no `[broker.agent]` binds it") && out.contains("cannot be told"),
        "the page does not answer for a config it did not read:\n{out}"
    );
}

/// The global config is the one that binds a broker and configures a plugin. One that is there and
/// cannot be read is told from one that says nothing, by the page of each kind of plugin, by the
/// document and by the install, each naming the file's trouble once.
#[test]
fn a_global_config_that_cannot_be_read_is_told_from_one_that_says_nothing() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let grant = "[sandbox]\nprograms=[\"sbxnowhere\"]\n";
    let resolver = local_plugin(src.path(), "vault", "kp");
    let manifest = resolver.join("plugin.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("[sandbox]\nprograms=[\"sbxnowhere\"]\nbrokers=[\"agent\"]\n");
    std::fs::write(&manifest, text).unwrap();
    let broker = local_broker(src.path(), "agent", grant);
    let signer = local_signer(src.path(), "stamp", "authorization", grant);
    let config = home.path().join("sbx/sbx.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();

    for (text, unread) in [("", 0), ("not toml [", 1)] {
        std::fs::write(&config, text).unwrap();
        let said = |args: &[&str]| {
            let (code, out, err) = run_both(args, home.path());
            assert_eq!(code, 0, "{args:?}: {err}");
            let times = err
                .matches("the global config exists but cannot be read")
                .count();
            assert_eq!(times, unread, "{args:?} over `{text}`: {err}");
            // On one line with what it costs, whatever lines the parser's words take.
            let whole = |line: &str| {
                line.contains("the global config exists but cannot be read")
                    && (line.contains(" is not read, so nothing it names is built")
                        || line.ends_with("is not shown"))
            };
            assert_eq!(err.lines().filter(|l| whole(l)).count(), unread, "{err}");
            (out, err)
        };
        for (dir, name) in [(&resolver, "vault"), (&broker, "agent"), (&signer, "stamp")] {
            let (_, err) = said(&["plugins", "install", dir.to_str().unwrap()]);
            let remedy = format!("`sbx plugins upgrade {name}` once it can be read");
            assert_eq!(err.contains(&remedy), unread == 1, "{err}");
        }
        let (resolver, _) = said(&["plugins", "info", "kp"]);
        let (broker, _) = said(&["plugins", "info", "agent"]);
        said(&["plugins", "info", "stamp"]);
        for page in [resolver, broker] {
            assert_eq!(page.contains("cannot be told"), unread == 1, "{page}");
        }
        let (document, _) = said(&["plugins", "info", "agent", "--json"]);
        let document: serde_json::Value = serde_json::from_str(&document).unwrap();
        assert_eq!(document["broker"]["bound_known"], unread == 0, "{document}");
        for name in ["vault", "agent", "stamp"] {
            run(&["plugins", "rm", name], home.path());
        }
    }
}

/// `plugins info` answers "why is my setting not applying" for the whole `[plugin.<name>]` table:
/// the path a configured variable names, which a launch takes over the environment's, and a
/// `programs` entry a launch ignores, with its reason.
#[test]
fn the_page_of_a_plugin_shows_the_host_config_as_a_launch_takes_it() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let grant = "[sandbox]\nprograms=[\"sh\"]\nallow_env_paths=[\"DEMO_STORE\", \"DEMO_HOME\"]\n";
    install(
        &local_signer(src.path(), "demo-signer", "Authorization", grant),
        home.path(),
    );
    let store = src.path().display();
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        format!(
            "[plugin.demo-signer]\nenv = {{ DEMO_STORE = \"{store}\" }}\n\
             programs = {{ sh = \"mise:bash\", other = \"nix:other\" }}\n"
        ),
    )
    .unwrap();
    let mut cmd = sbx(&["plugins", "info", "demo-signer"], home.path());
    cmd.env("DEMO_STORE", "/ambient/store")
        .env("DEMO_HOME", "/ambient/home");
    let (code, out, err) = both(&mut cmd);
    assert_eq!(code, 0, "{err}");
    for line in [
        format!(
            "    allow_env_paths: DEMO_STORE -> {store} (from `[plugin.demo-signer]`), \
             DEMO_HOME -> /ambient/home (nothing is there)\n"
        ),
        "    programs.sh=mise:bash  [ignored: only a `nix:<attribute>` value can be provisioned \
         for a plugin]\n"
            .to_string(),
        "    programs.other=nix:other  [ignored: the plugin's manifest does not run it (it \
         declares: sh)]\n"
            .to_string(),
    ] {
        assert!(out.contains(&line), "{line:?} in:\n{out}");
    }
}

/// What `plugins list` and `plugins info` print from a source they do not vouch for is written as
/// text: the reason an executable would be refused can name a component of the manifest's `exec`,
/// held to no charset, and an `allow_env_paths` variable's value is the host environment's. Printed
/// as it is, an escape in either would reach the terminal, where it could rewrite the lines beside
/// it.
#[test]
fn an_escape_in_a_refusal_or_an_environment_value_is_written_as_text() {
    let home = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    let dir = plugins.join("hm");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        "name=\"hm\"\ntype=\"resolver\"\nscheme=\"hm\"\nexec=\"a\\u001b[2Jb/run\"\n\
         [sandbox]\nallow_env_paths=[\"HM_PATH\"]\n",
    )
    .unwrap();
    // The executable is reached through a link, which a runner refuses, naming the link.
    let elsewhere = home.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join("a\u{1b}[2Jb")).unwrap();

    for args in [&["plugins", "list"][..], &["plugins", "info", "hm"]] {
        let mut cmd = sbx(args, home.path());
        cmd.env("HM_PATH", "/x\u{1b}[2J");
        let (code, out, err) = both(&mut cmd);
        assert_eq!(code, 0, "{args:?}: {err}");
        assert!(
            out.contains("not runnable") && !out.contains('\u{1b}') && !err.contains('\u{1b}'),
            "`sbx {}` writes what it does not vouch for as text:\nstdout:\n{out}stderr:\n{err}",
            args.join(" ")
        );
    }
}

/// What a publish refuses names the tree and the key file the operator gave it written out: a
/// line break in either would end the refusal partway and start a line of its own that reads as
/// sbx's.
#[test]
fn the_tree_and_the_key_file_a_publish_refuses_are_written_out() {
    let home = TmpDir::new("plugins");
    let forged = "sbx: note: forged";
    let odd = home.path().join(format!("odd\n{forged}"));
    let tree = odd.join("store");
    local_plugin(&tree.join("plugins"), "pass", "secret-store");
    std::fs::create_dir(tree.join("catalogue.toml")).unwrap();
    let plain = home.path().join("plain");
    local_plugin(&plain.join("plugins"), "pass", "secret-store");
    let linked = odd.join("linked");
    let plugin = local_plugin(&linked.join("plugins"), "pass", "secret-store");
    std::os::unix::fs::symlink(&plain, plugin.join("out")).unwrap();
    let cases = [
        (
            &tree,
            home.path().join("store.key"),
            "it is not a regular file",
        ),
        (
            &linked,
            home.path().join("store.key"),
            "plugin tree contains a symlink",
        ),
        (
            &plain,
            odd.join("absent").join("store.key"),
            "cannot write the signing key",
        ),
    ];
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|(dir, key, phrase)| {
            let mut cmd = sbx(&["plugins", "store", "publish"], home.path());
            cmd.arg(dir).arg("--key").arg(key);
            let (code, _out, err) = both(&mut cmd);
            (code != 1 || !err.contains(phrase) || err.lines().any(|l| l.starts_with(forged)))
                .then(|| format!("{phrase}: exit {code}\n{err}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// What an install refuses past the manifest names the source the user gave it written out: a
/// line break in its path would end the refusal partway and start a line of its own that reads as
/// sbx's.
#[test]
fn the_source_an_install_refuses_is_written_out() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let forged = "sbx: note: forged";
    let odd = home.path().join(format!("odd\n{forged}"));
    let source = local_plugin(&odd, "pass", "secret-store");
    std::fs::set_permissions(
        source.join("resolve"),
        std::fs::Permissions::from_mode(0o757),
    )
    .unwrap();
    let (code, _out, err) = install_both(&source, home.path());
    assert!(
        code == 1
            && err.contains("is writable by anyone")
            && !err.lines().any(|l| l.starts_with(forged)),
        "exit {code}\n{err}"
    );
}

/// What a plugin verb quotes from the data directory is written out: the directory's own path, which
/// its variable chose, and the name of a directory under `<data>/stores`, which nothing holds to a
/// charset until the store is read. A line break in either would end the warning partway and start
/// a line that reads as sbx's. One row per site, each with a phrase only that site prints, and every
/// row run before any is judged.
#[test]
fn what_a_plugin_verb_quotes_from_the_data_directory_is_written_out() {
    let forged = "sbx: note: forged";
    // Short tags: the data directory is held to the length a socket path leaves it, and the line
    // break below is part of it.
    let unread = TmpDir::new("pl");
    let unread_home = unread.path().join(format!("o\n{forged}"));
    std::fs::create_dir_all(unread_home.join("sbx")).unwrap();
    // A file where the plugins directory goes: its listing fails without a mode to defeat.
    std::fs::write(unread_home.join("sbx/plugins"), "").unwrap();

    let stores = TmpDir::new("pl");
    std::fs::create_dir_all(stores.path().join(format!("sbx/stores/x\n{forged}"))).unwrap();

    let left = TmpDir::new("pl");
    let left_home = left.path().join(format!("o\n{forged}"));
    local_plugin(&left_home.join("sbx/plugins"), "kp", "kp");
    // A file where the plugin's state directory goes: it is moved aside, and the recursive delete
    // that follows refuses it as no directory, so the removal names it as left behind.
    std::fs::create_dir_all(left_home.join("sbx/plugin-state")).unwrap();
    std::fs::write(left_home.join("sbx/plugin-state/kp"), "").unwrap();

    let rows: [(&str, &[&str], &Path); 4] = [
        (
            "what is installed cannot be told",
            &["plugins", "verify"],
            &unread_home,
        ),
        ("store 'x", &["plugins", "store", "list"], stores.path()),
        (
            "store 'x",
            &["plugins", "store", "list", "--json"],
            stores.path(),
        ),
        (
            "could not be deleted and still holds",
            &["plugins", "rm", "kp"],
            &left_home,
        ),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|(phrase, args, home)| {
            let (code, _out, err) = run_both(args, home);
            (!err.contains(phrase) || err.lines().any(|l| l.starts_with(forged)))
                .then(|| format!("{}: {phrase}: exit {code}\n{err}", args.join(" ")))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// What a plugin verb writes on stdout about an installed plugin's directory is written out: a
/// plugin is managed by its directory's name under the data directory, which the load holds to
/// UTF-8 and nothing more, so a line break in it would start a line that reads as sbx's own and an
/// escape sequence would reach the terminal. One row per verb, each against a fresh home: a
/// verification, an upgrade of a plugin no store installed, and a listing whose two plugins claim
/// one scheme.
#[test]
fn the_plugin_directory_a_verb_names_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let mut failed = Vec::new();
    for (phrase, args, twin) in [
        ("o\\x0a", &["plugins", "verify"][..], false),
        (
            "no store to upgrade from",
            &["plugins", "upgrade", "<dir>"][..],
            false,
        ),
        ("claimed by 2 plugins", &["plugins", "list"][..], true),
    ] {
        let home = TmpDir::new("pl");
        let plugins = home.path().join("sbx/plugins");
        local_plugin(&plugins, "kp", "kp");
        std::fs::rename(plugins.join("kp"), plugins.join(&odd)).unwrap();
        if twin {
            local_plugin(&plugins, "kq", "kp");
        }
        let args: Vec<&str> = args
            .iter()
            .map(|a| if *a == "<dir>" { odd.as_str() } else { a })
            .collect();
        let (code, out, err) = run_both(&args, home.path());
        if !out.contains(phrase)
            || !out.contains("o\\x0asbx: note: forged\\x1b[31m")
            || out.lines().any(|l| l.starts_with(forged))
            || out.contains('\x1b')
        {
            failed.push(format!("{}: exit {code}\n{out}\n{err}", args.join(" ")));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// What `plugins info` writes on stdout about a program or the state directory is written out:
/// the state directory sits under the data directory, which `XDG_DATA_HOME` spells; a program is
/// named with the path a `PATH` lookup found it at, or with the target of its out-link under the
/// data directory; and a program configured but not built names the plugin's directory, held to
/// UTF-8 and nothing more. A line break in any of them would start a line that reads as sbx's own
/// and an escape sequence would reach the terminal. One row per site, each against a fresh home.
/// The program a lookup finds sits outside the working directory, which a lookup leaves out as the
/// project, and its forged line holds no colon, which would split the `PATH` entry.
#[test]
fn what_plugins_info_names_a_program_or_its_state_by_is_written_out() {
    use std::os::unix::fs::PermissionsExt;
    let mut failed = Vec::new();
    for (phrase, site) in [
        ("state:", "state"),
        ("programs:", "path"),
        ("programs:", "provisioned"),
        ("programs:", "unbuilt"),
    ] {
        // The state row's data directory carries the forged name, and a data directory is held to
        // the length a socket path leaves it, so that row's forged line is short.
        let forged = match site {
            "path" => "sbx note forged",
            "state" => "sbx: x",
            _ => "sbx: note: forged",
        };
        let odd = format!("o\n{forged}\u{1b}[31m");
        let home = TmpDir::new("pl");
        let bin = TmpDir::new("pb");
        let data = if site == "state" {
            home.path().join(&odd)
        } else {
            home.path().to_path_buf()
        };
        let plugins = data.join("sbx/plugins");
        let source = local_plugin(&plugins, "kp", "kp");
        let manifest = source.join("plugin.toml");
        let grant = if site == "state" {
            "[sandbox]\nstate=true\n"
        } else {
            "[sandbox]\nprograms=[\"kprog\"]\n"
        };
        let text = std::fs::read_to_string(&manifest).unwrap() + grant;
        std::fs::write(&manifest, text).unwrap();
        let mut path = std::ffi::OsString::new();
        match site {
            "path" => {
                let programs = bin.path().join(&odd);
                std::fs::create_dir_all(&programs).unwrap();
                let program = programs.join("kprog");
                std::fs::write(&program, "#!/bin/sh\n").unwrap();
                std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
                path.push(programs.as_os_str());
                path.push(":");
            }
            "provisioned" => {
                let root = format!("/nix/store/{odd}");
                let built = data
                    .join("sbx/store")
                    .join(root.trim_start_matches('/'))
                    .join("bin");
                std::fs::create_dir_all(&built).unwrap();
                std::fs::write(built.join("kprog"), "").unwrap();
                let links = data.join("sbx/gcroots/plugins/kp");
                std::fs::create_dir_all(&links).unwrap();
                std::os::unix::fs::symlink(&root, links.join("kprog")).unwrap();
            }
            "unbuilt" => {
                std::fs::rename(&source, plugins.join(&odd)).unwrap();
                std::fs::write(
                    home.path().join("sbx/sbx.toml"),
                    "[plugin.kp]\nprograms = { kprog = \"nix:hello\" }\n",
                )
                .unwrap();
            }
            _ => {}
        }
        path.push("/usr/bin:/bin");
        let mut cmd = sbx(&["plugins", "info", "kp"], home.path());
        cmd.env("XDG_DATA_HOME", &data).env("PATH", &path);
        let (code, out, err) = both(&mut cmd);
        let escaped = format!("o\\x0a{forged}\\x1b[31m");
        let line = out.lines().find(|l| l.trim_start().starts_with(phrase));
        if !line.is_some_and(|l| l.contains(&escaped))
            || out.lines().any(|l| l.starts_with(forged))
            || out.contains('\x1b')
        {
            failed.push(format!("{site}: exit {code}\n{out}\n{err}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The socket `plugins info` names for a broker is written out: `[broker.<name>] socket` is any
/// absolute path once expanded, so a line break in it would start a line that reads as sbx's own
/// and an escape sequence would reach the terminal.
#[test]
fn the_socket_plugins_info_names_for_a_broker_is_written_out() {
    let forged = "sbx: note: forged";
    let home = TmpDir::new("pl");
    let src = TmpDir::new("pb");
    install(&local_broker(src.path(), "kb", ""), home.path());
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        "[broker.kb]\nsocket = \"/o\\nsbx: note: forged\\u001b[31m\"\n",
    )
    .unwrap();
    let (code, out, err) = run_both(&["plugins", "info", "kb"], home.path());
    let line = out.lines().find(|l| l.trim_start().starts_with("socket:"));
    assert!(
        line.is_some_and(|l| l.contains("/o\\x0asbx: note: forged\\x1b[31m"))
            && !out.lines().any(|l| l.starts_with(forged))
            && !out.contains('\x1b'),
        "exit {code}\n{out}\n{err}"
    );
}

/// The installed plugin a store listing names as holding an entry's scheme or name is written out:
/// it is named by its directory under the data directory, which the load holds to UTF-8 and nothing
/// more, so a line break in it would start a line that reads as sbx's own and an escape sequence
/// would reach the terminal. One row per marker, each against a fresh home whose store's
/// configuration and catalogue are written into the cache directly: a plugin claiming the entry's
/// scheme under another name, and one claiming the entry's name under another scheme.
#[test]
fn the_plugin_a_store_listing_names_as_holder_is_written_out() {
    let forged = "sbx: note: forged";
    let odd = format!("o\n{forged}\u{1b}[31m");
    let mut failed = Vec::new();
    for (phrase, name, scheme) in [
        (
            "[scheme kp:// taken by the installed plugin '",
            "my-kp",
            "kp",
        ),
        ("[name taken by the installed plugin '", "kp", "kq"),
    ] {
        let home = TmpDir::new("pl");
        let store = home.path().join("sbx/stores/mine");
        std::fs::create_dir_all(store.join("checkout")).unwrap();
        std::fs::write(
            store.join("store.toml"),
            format!(
                "url = \"file:///x\"\npubkey = \"{}\"\ntrust = \"pinned\"\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(
            store.join("checkout/catalogue.toml"),
            format!(
                "rev = 1\n\n[plugin.\"kp\"]\ntype = \"resolver\"\nscheme = \"kp\"\n\
                 version = \"1\"\ndescription = \"\"\npath = \"plugins/kp\"\nsha256 = \"{}\"\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let plugins = home.path().join("sbx/plugins");
        local_plugin(&plugins, name, scheme);
        std::fs::rename(plugins.join(name), plugins.join(&odd)).unwrap();
        let (code, out, err) = run_both(&["plugins", "store", "list"], home.path());
        let line = out.lines().find(|l| l.contains("(kp://)"));
        if !line
            .is_some_and(|l| l.contains(phrase) && l.contains("o\\x0asbx: note: forged\\x1b[31m"))
            || out.lines().any(|l| l.starts_with(forged))
            || out.contains('\x1b')
        {
            failed.push(format!("{name}: exit {code}\n{out}\n{err}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The author of a plugin chooses the length of its version and its description, and a store
/// chooses that of those it lists. Every command that shows one shows its start alone, in a
/// document as on a terminal, so that nothing it stands beside is taken out of sight.
#[test]
fn a_version_and_a_description_are_shown_to_a_length() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let version = format!("1.{}", "9".repeat(5000));
    let description = "d".repeat(5000);
    let shown = (
        format!("1.{}…", "9".repeat(61)),
        format!("{}…", "d".repeat(199)),
    );
    // What `args` prints holds neither whole, and the start of each it is said to show.
    let told = |args: &[&str], home: &Path, shows: (usize, usize)| {
        let (code, out, err) = run_both(args, home);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        let both = format!("{out}{err}");
        assert!(!both.contains(&"9".repeat(62)), "{args:?}");
        assert!(!both.contains(&"d".repeat(200)), "{args:?}");
        let times = (
            both.matches(&shown.0).count(),
            both.matches(&shown.1).count(),
        );
        assert_eq!(times, shows, "{args:?}: {both}");
    };
    let lengthen = |source: &Path| {
        let manifest = source.join("plugin.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let kept: String = (text.lines().filter(|line| !line.starts_with("version=")))
            .map(|line| format!("{line}\n"))
            .collect();
        let text = format!("version=\"{version}\"\ndescription=\"{description}\"\n{kept}");
        std::fs::write(&manifest, text).unwrap();
    };

    // Of each kind, from its manifest alone.
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    for source in [
        local_plugin(src.path(), "kp", "kp"),
        local_broker(src.path(), "br", ""),
        local_signer(src.path(), "sg", "X-Sig", ""),
    ] {
        lengthen(&source);
        install(&source, home.path());
    }
    told(&["plugins", "list"], home.path(), (3, 3));
    told(&["plugins", "list", "--json"], home.path(), (3, 3));
    for name in ["kp", "br", "sg"] {
        told(&["plugins", "info", name], home.path(), (1, 1));
        told(&["plugins", "info", name, "--json"], home.path(), (1, 1));
    }

    // From a store, whose catalogue is signed here: a publish refuses both.
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugins = repo.path().join("plugins");
    versioned_plugin(&plugins, "kp", "kp", "1.0.0", "one");
    let key_file = home.path().join("signing-key");
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    let add = [
        "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &key,
    ];
    run(&add, home.path());
    run(&["plugins", "store", "install", "mine", "kp"], home.path());

    // The store at revision `rev`: `entry` is what its catalogue holds.
    let list = |rev: u64, entry: &str| {
        use aws_lc_rs::signature::Ed25519KeyPair;
        let text = format!("rev = {rev}\n{entry}");
        let pair = Ed25519KeyPair::from_pkcs8(&std::fs::read(&key_file).unwrap()).unwrap();
        let signature: String = (pair.sign(text.as_bytes()).as_ref().iter())
            .map(|byte| format!("{byte:02x}"))
            .collect();
        std::fs::write(repo.path().join("catalogue.toml"), text).unwrap();
        std::fs::write(repo.path().join("catalogue.toml.sig"), signature).unwrap();
        common::git_run(repo.path(), &["add", "-A"]);
        common::git_run(repo.path(), &["commit", "-qm", "list"]);
    };
    // The entry of the plugin as its tree is now, whose digest an install elsewhere records.
    let entry = |version: &str, description: &str| {
        let elsewhere = TmpDir::new("plugins");
        install(&plugins.join("kp"), elsewhere.path());
        let record = elsewhere.path().join("sbx/plugins/.origins/kp.toml");
        let record: toml::Table = std::fs::read_to_string(record).unwrap().parse().unwrap();
        format!(
            "[plugin.kp]\ntype = \"resolver\"\nscheme = \"kp\"\nversion = \"{version}\"\n\
             description = \"{description}\"\npath = \"plugins/kp\"\nsha256 = {}\n",
            record["sha256"]
        )
    };
    lengthen(&plugins.join("kp"));
    list(2, &entry(&version, &description));
    told(&add, TmpDir::new("plugins").path(), (1, 0));
    run(&["plugins", "store", "update", "mine"], home.path());
    told(&["plugins", "store", "list"], home.path(), (2, 1));
    told(&["plugins", "store", "list", "--json"], home.path(), (2, 1));
    told(&["plugins", "store", "info", "mine"], home.path(), (2, 1));
    told(&["plugins", "upgrade", "--dry-run"], home.path(), (1, 0));
    told(&["plugins", "upgrade"], home.path(), (1, 0));

    // Another build under the version that is in place, then a version that differs from it past
    // what is shown, then no plugin at all.
    versioned_plugin(&plugins, "kp", "kp", &version, "two");
    list(3, &entry(&version, ""));
    run(&["plugins", "store", "update", "mine"], home.path());
    told(&["plugins", "upgrade"], home.path(), (1, 0));
    let next = format!("{version}8");
    versioned_plugin(&plugins, "kp", "kp", &next, "three");
    list(4, &entry(&next, ""));
    run(&["plugins", "store", "update", "mine"], home.path());
    told(&["plugins", "upgrade", "--dry-run"], home.path(), (2, 0));
    told(&["plugins", "upgrade"], home.path(), (2, 0));
    list(5, "");
    run(&["plugins", "store", "update", "mine"], home.path());
    let installed = ["plugins", "store", "list", "--installed"];
    told(&installed, home.path(), (1, 0));
    told(&[&installed[..], &["--json"]].concat(), home.path(), (1, 0));
}

/// What a store lists is the answer of `store info`, and of what is installed from it: a catalogue
/// that cannot be read fails both, and so does the configuration of a store for the second. A
/// listing of what the stores offer goes on with the others. The reason is said each time, and is
/// in the document.
#[test]
fn a_catalogue_that_cannot_be_read_fails_what_asks_what_it_lists() {
    let home = TmpDir::new("plugins");
    let store = home.path().join("sbx/stores/mine");
    std::fs::create_dir_all(store.join("checkout")).unwrap();
    let key = "ab".repeat(32);
    let configured = format!("url = \"https://example.org/x\"\npubkey = \"{key}\"\n");
    std::fs::write(store.join("store.toml"), &configured).unwrap();
    let catalogue = store.join("checkout/catalogue.toml");
    let verbs = [
        (&["plugins", "store", "info", "mine"][..], 1),
        (&["plugins", "store", "info", "mine", "--json"], 1),
        (&["plugins", "store", "list", "--installed"], 1),
        (&["plugins", "store", "list", "--installed", "--json"], 1),
        (&["plugins", "store", "list"], 0),
        (&["plugins", "store", "list", "--json"], 0),
    ];
    for (written, exits) in [("rev = 1\n", false), ("not a catalogue", true)] {
        std::fs::write(&catalogue, written).unwrap();
        for (args, exit) in verbs {
            let (code, out, err) = run_both(args, home.path());
            assert_eq!(code, if exits { exit } else { 0 }, "{args:?}: {out}{err}");
            assert_eq!(err.contains("catalogue"), exits, "{args:?}: {err}");
            if args.contains(&"--json") {
                let told: serde_json::Value = serde_json::from_str(&out).unwrap();
                // The page of one store is its document, and the listing holds one for each.
                let told = told.get("stores").map_or(&told, |stores| &stores[0]);
                assert_eq!(told["catalogue_readable"], !exits, "{told:#}");
                let why = told["catalogue_error"].as_str();
                assert_eq!(why.is_some(), exits, "{told:#}");
                assert!(why.is_none_or(|why| err.contains(why)), "{told:#}{err}");
            }
        }
    }
    std::fs::write(store.join("store.toml"), "not toml at all [").unwrap();
    for (args, exit) in &verbs[2..] {
        let (code, out, err) = run_both(args, home.path());
        assert_eq!(code, *exit, "{args:?}: {out}{err}");
    }
}

/// A configured store whose configuration cannot be read is said by the JSON listing as by the
/// human one, rather than left out of the document without a word.
#[test]
fn the_json_store_listing_says_a_store_it_cannot_read() {
    let home = TmpDir::new("plugins");
    let store = home.path().join("sbx/stores/mine");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("store.toml"), "not toml at all [").unwrap();
    for args in [
        &["plugins", "store", "list"][..],
        &["plugins", "store", "list", "--json"],
    ] {
        let (code, out, err) = run_both(args, home.path());
        assert_eq!(code, 0, "{args:?}: {err}");
        assert!(
            err.contains("store 'mine'") && err.contains("malformed"),
            "`sbx {}` says the store it cannot read:\nstdout:\n{out}stderr:\n{err}",
            args.join(" ")
        );
    }
}

#[test]
fn a_scheme_claimed_twice_disables_every_claimant_until_one_remains() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    // One plugin installed the supported way…
    let a = local_plugin(src.path(), "vault-a", "vault");
    install(&a, home.path());
    // …and one placed by hand under the data directory, which is the only way to reach a conflict:
    // every install path refuses a scheme that is claimed or contested.
    let plugins_dir = home.path().join("sbx/plugins");
    local_plugin(&plugins_dir, "vault-b", "vault");

    // The listing reports the conflict, names both claimants, and lists neither as resolving.
    let list = run(&["plugins", "list"], home.path());
    assert!(
        list.contains("(none resolving — see the conflicts below)")
            && list.contains("scheme conflicts")
            && list.contains("claimed by 2 plugins"),
        "{list}"
    );
    assert!(
        list.contains("vault-a") && list.contains("vault-b"),
        "{list}"
    );
    assert!(
        !list.contains("vault://  vault-a") && !list.contains("vault://  vault-b"),
        "a contested scheme resolves to nothing:\n{list}"
    );

    // `info` answers with the conflict and the way out, and still fails — the scheme is unusable.
    let (code, out, err) = run_both(&["plugins", "info", "vault"], home.path());
    assert_eq!(code, 1, "stdout:\n{out}stderr:\n{err}");
    assert!(
        out.contains("vault-a") && out.contains("vault-b") && out.contains("sbx plugins rm"),
        "{out}"
    );
    assert!(err.contains("claimed by 2 installed plugins"), "{err}");

    // A third claimant is refused: an ambiguous scheme resolves to nothing, so a guard that only
    // asked "does this scheme resolve?" would let the breakage deepen.
    let c = local_plugin(src.path(), "vault-c", "vault");
    let (code, _out, err) = install_both(&c, home.path());
    assert_ne!(code, 0, "{err}");
    assert!(
        err.contains("claimed by more than one installed plugin"),
        "{err}"
    );
    assert!(!plugins_dir.join("vault-c").exists(), "{err}");

    // And the conflict is not a dead end: removing one claimant restores the other.
    run(&["plugins", "rm", "vault-b"], home.path());
    let list = run(&["plugins", "list"], home.path());
    assert!(!list.contains("scheme conflicts"), "{list}");
    assert!(list.contains("vault://  vault-a"), "{list}");
    let info = run(&["plugins", "info", "vault"], home.path());
    assert!(info.contains("scheme:      vault://"), "{info}");
}

/// A signer plugin source directory: a manifest declaring an auth point, and the executable it
/// names.
fn local_signer(root: &Path, name: &str, sets: &str, extra: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name={}\ntype=\"signer\"\nexec=\"sign\"\n[signer]\nsets_headers=[{}]\n{extra}",
            common::toml_text(name),
            common::toml_text(sets)
        ),
    )
    .unwrap();
    let exec = dir.join("sign");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A broker plugin source directory: a manifest declaring a protocol, and the executable it names.
fn local_broker(root: &Path, name: &str, extra: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name={}\ntype=\"broker\"\nexec=\"broker\"\n[broker]\n\
             cage_env=[\"DEMO_SOCK\"]\nframing=\"line\"\nmax_frame=1024\n{extra}",
            common::toml_text(name)
        ),
    )
    .unwrap();
    let exec = dir.join("broker");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A signer whose grant names a socket is refused at install, not left to fail at the auth point.
///
/// The type guard states that a signer holds nothing which reaches out: no network, no state, no
/// fence of its own. A bound socket is all three at once, and read-only does not narrow what a
/// connected one carries. End to end here because the file type is a fact about the machine, so it
/// is a real socket that has to be on the other end of the entry.
#[test]
fn a_signer_whose_grant_names_a_socket_is_refused_by_name() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let sockets = TmpDir::new("plugins");
    let socket = sockets.path().join("S.agent");
    let _listener = std::os::unix::net::UnixListener::bind(&socket)
        .unwrap_or_else(|e| panic!("binding {}: {e}", socket.display()));

    let dir = src.path().join("greedy");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        format!(
            "name=\"greedy\"\ntype=\"signer\"\nexec=\"sign\"\n\
             [signer]\nsets_headers=[\"Authorization\"]\n\
             [sandbox]\nnetwork=false\nallow_paths=[{}]\n",
            common::toml_str(&socket)
        ),
    )
    .unwrap();
    let exec = dir.join("sign");
    std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (code, _stdout, stderr) = install_both(&dir, home.path());
    assert_ne!(code, 0, "the install must refuse:\n{stderr}");
    assert!(
        stderr.contains("is a socket"),
        "naming what it found:\n{stderr}"
    );
    assert!(stderr.contains("S.agent"), "and the entry:\n{stderr}");

    let list = run(&["plugins", "list"], home.path());
    assert!(!list.contains("greedy"), "nothing is placed:\n{list}");
}

/// sbx's own directories are not a plugin's to read, and `install` says so.
///
/// The `state` grant is a boolean and never a path so that a plugin cannot pick a directory. That
/// only closes if the *other* path list is closed too: the global config directory carries every
/// other plugin's credentials in `[plugin.<name>] env`, in the clear, and the data directory
/// carries the store caches and every plugin's own state. End to end here because the roots are
/// resolved from the environment, and this harness is what redirects it.
#[test]
fn a_manifest_naming_sbxs_own_directories_is_refused_by_name() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");

    // `~/sbx` is the global config directory under this harness's redirected `XDG_CONFIG_HOME`,
    // and `~` is one of the two prefixes a manifest may expand.
    let dir = src.path().join("nosy");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        "name=\"nosy\"\ntype=\"resolver\"\nscheme=\"nosy\"\nexec=\"resolve\"\n\
         [sandbox]\nallow_paths=[\"~/sbx\"]\n",
    )
    .unwrap();
    let exec = dir.join("resolve");
    std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (code, _stdout, stderr) = install_both(&dir, home.path());
    assert_ne!(code, 0, "the install must refuse:\n{stderr}");
    assert!(
        stderr.contains("control plane"),
        "and name what it is refusing:\n{stderr}"
    );
    assert!(
        stderr.contains("allow_paths"),
        "and the list to edit:\n{stderr}"
    );

    let list = run(&["plugins", "list"], home.path());
    assert!(
        !list.contains("nosy"),
        "nothing is placed by a refused install:\n{list}"
    );
}

/// The grant block is not a resolver's privilege.
///
/// `programs`, `allow_paths`, `mask_paths`, `allow_env` and `allow_env_paths` are declarable on
/// every kind, and one `compose_cage` builds all three cages from them, so a broker's and a
/// signer's declaration reach the same places a resolver's do, under the narrower rule on what
/// those paths may be. A page that showed the grant for one kind only
/// would read as a kind that cannot ask — and it would withhold the `programs` probe, which is the
/// answer to "it works on yours and fails on mine": a signer that cannot find its interpreter fails
/// where a resolver that cannot find its CLI does.
#[test]
fn every_kind_of_plugin_shows_the_grant_it_declared() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    // `sh` because the assertion is that the PATH probe ran and resolved something, and it is the
    // one program a machine running these tests certainly has.
    let grant = "[sandbox]\nprograms=[\"sh\"]\nallow_env=[\"DEMO_TOKEN\"]\n";
    let signer = local_signer(src.path(), "demo-signer", "Authorization", grant);
    let broker = local_broker(src.path(), "demo-broker", grant);

    for source in [&signer, &broker] {
        install(source, home.path());
    }

    for (name, kind) in [("demo-signer", "signer"), ("demo-broker", "broker")] {
        let info = run(&["plugins", "info", name], home.path());
        assert!(
            info.contains("  sandbox grant:"),
            "the {kind}'s page carries the grant block:\n{info}"
        );
        assert!(
            info.contains("    programs:    sh -> "),
            "and resolves each declared program against this host's PATH:\n{info}"
        );
        assert!(
            info.contains("    allow_env:    DEMO_TOKEN"),
            "and names what of the environment it is handed:\n{info}"
        );
        // Always printed, even empty: a block whose shape changes per plugin cannot be compared
        // across two of them.
        assert!(
            info.contains("    allow_paths:  (none)") && info.contains("    mask_paths:   (none)"),
            "and keeps the same shape when a field is empty:\n{info}"
        );
        // What the type refuses to bind is stated beside them, for the same reason: read-only
        // governs writes to a filesystem, so a socket in the grant would carry in both directions.
        assert!(
            info.contains("    grant paths: regular files only")
                && info.contains(&format!("a {kind} plugin's `allow_paths`")),
            "and states what its paths may be:\n{info}"
        );
        // The three the loader refuses to this kind are stated as a rule of the type. `brokers:`
        // has no line at all: an empty one would report as a choice what the manifest may not make.
        assert!(
            info.contains(&format!("a {kind} plugin may declare none of the three")),
            "and says the reach it may not ask for:\n{info}"
        );
        assert!(
            !info.contains("    brokers:"),
            "with no empty fence line to read as a declined option:\n{info}"
        );
    }
}

/// The completion oracle answers `<name>` with the registry the page is about.
///
/// A broker and a signer claim no `scheme://`, so their name is the only token that reaches them,
/// and a vocabulary that enumerated resolvers alone would withhold it. And the page-context
/// override that gives `plugins store list <name>` its stores has to be keyed on the `store` page:
/// keyed on the `plugins` verb, it would swallow the sibling pages whose `<name>` is an installed
/// plugin, and `plugins rm|upgrade|verify <name>` would be answered with **store** names.
///
/// Each kind is offered by the token its page takes: a resolver by the scheme it claims on
/// `plugins info`, and by its directory elsewhere.
///
/// Driven through the real oracle against a real registry: the mapping is derived from the help
/// pages, so only the emitted answer says which registry a page ended up pointed at.
#[test]
fn completing_a_plugin_name_offers_every_kind_and_never_a_store() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let sources = [
        local_plugin(src.path(), "demo-resolver", "demo"),
        local_signer(src.path(), "demo-signer", "Authorization", ""),
        local_broker(src.path(), "demo-broker", ""),
    ];
    for source in &sources {
        install(source, home.path());
    }

    // `info` finds the resolver by the scheme it claims, the other pages by its directory, which an
    // install names after the manifest.
    for (page, every_kind) in [
        (["plugins", "info"], ["demo", "demo-broker", "demo-signer"]),
        (
            ["plugins", "rm"],
            ["demo-broker", "demo-resolver", "demo-signer"],
        ),
        (
            ["plugins", "upgrade"],
            ["demo-broker", "demo-resolver", "demo-signer"],
        ),
        (
            ["plugins", "verify"],
            ["demo-broker", "demo-resolver", "demo-signer"],
        ),
    ] {
        let offered: Vec<String> = run(&["__complete", "--", page[0], page[1], ""], home.path())
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect();
        assert_eq!(
            offered, every_kind,
            "`sbx {} {}` completes every installed plugin, whatever its kind",
            page[0], page[1]
        );
    }

    // The other side of the same override: a `store` page still answers with stores, so widening
    // the sibling pages did not widen these. No store is configured here, and a plugin name
    // appearing would be the over-correction.
    for page in [["store", "list"], ["store", "rm"], ["store", "rekey"]] {
        let offered = run(
            &["__complete", "--", "plugins", page[0], page[1], ""],
            home.path(),
        );
        assert!(
            !offered.contains("demo-"),
            "`sbx plugins {} {}` names a store, never an installed plugin:\n{offered}",
            page[0],
            page[1]
        );
    }
}

/// Each word completion offers for an installed plugin is one the verb of its page takes. `plugins
/// info` looks a resolver up by the scheme it claims and a broker or a signer by its name, while
/// `plugins rm|upgrade|verify` name a plugin by its directory, which a tree placed by hand need not
/// have named after its manifest, and which `plugins rm` takes only under the install-name rules.
/// A word completed and then refused would send the user to a usage error from the very key that
/// wrote it. Each word offered is run: `rm` last, and asked to have removed the directory.
#[test]
fn every_plugin_name_completion_offers_is_one_its_verb_takes() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let plugins = home.path().join("sbx/plugins");
    install(
        &local_plugin(src.path(), "demo-resolver", "demo"),
        home.path(),
    );
    install(&local_broker(src.path(), "demo-broker", ""), home.path());
    install(
        &local_signer(src.path(), "demo-signer", "Authorization", ""),
        home.path(),
    );
    // Each placed by hand: written under its manifest's name, then moved where it is found.
    let place = |made: PathBuf, dir: &str| std::fs::rename(made, plugins.join(dir)).unwrap();
    place(local_plugin(src.path(), "other", "rq"), "rq");
    place(local_plugin(src.path(), "mp", "mp"), "my plugin");
    place(local_plugin(src.path(), "dupa", "dup"), "dup1");
    place(local_plugin(src.path(), "dupb", "dup"), "dup2");
    std::os::unix::fs::symlink(plugins.join("rq"), plugins.join("lnk")).unwrap();
    std::fs::create_dir(plugins.join("bare")).unwrap();
    std::fs::create_dir(plugins.join("broken")).unwrap();
    std::fs::write(plugins.join("broken/plugin.toml"), "not a manifest").unwrap();

    // `my plugin` is no name `rm` takes, a link is no plugin, and `rm` refuses a directory
    // carrying no `plugin.toml`. A malformed manifest loads nothing but is still there to remove,
    // and so are the two claimants of `dup`, where removing one is the way out of the conflict;
    // `info` is offered neither, since it answers a contested scheme with the conflict.
    let dirs = [
        "broken",
        "demo-broker",
        "demo-resolver",
        "demo-signer",
        "dup1",
        "dup2",
        "rq",
    ];
    let mut wrong = Vec::new();
    for (verb, expected) in [
        (
            "info",
            &["demo", "demo-broker", "demo-signer", "mp", "rq"][..],
        ),
        ("verify", &dirs[..]),
        ("upgrade", &dirs[..]),
        ("rm", &dirs[..]),
    ] {
        let offered: Vec<String> = run(&["__complete", "--", "plugins", verb, ""], home.path())
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect();
        if offered != expected {
            wrong.push(format!(
                "`plugins {verb}` offers {offered:?}, not {expected:?}"
            ));
        }
        for word in &offered {
            let mut args = vec!["plugins", verb, word.as_str()];
            if verb == "upgrade" {
                args.push("--dry-run");
            }
            let mut cmd = sbx(&args, home.path());
            let out = cmd.output().expect("spawn sbx");
            let (stdout, stderr) = streams(&cmd, &out);
            // `verify` and `upgrade` answer a plugin they cannot vouch for with a failure, and a
            // name that names nothing with a usage error.
            let taken = match verb {
                "info" | "rm" => out.status.success(),
                _ => out.status.code() != Some(2),
            };
            if !taken {
                wrong.push(format!(
                    "`sbx {}`, offered: {:?}\n{stdout}{stderr}",
                    shown(&cmd),
                    out.status.code()
                ));
            }
            if verb == "rm" && plugins.join(word).exists() {
                wrong.push(format!("`sbx plugins rm {word}` left {word} in place"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The one signer manifest field that changes how sbx **forwards** a request rather than what the
/// plugin is shown: declaring it means request bodies to this destination are held before they
/// leave, so it belongs on the page someone reads before installing.
#[test]
fn a_signer_that_asks_for_a_body_digest_says_so_on_its_page() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let source = local_signer(
        src.path(),
        "demo-digest",
        "Authorization",
        "body_digest=\"sha256\"\n",
    );
    install(&source, home.path());
    let info = run(&["plugins", "info", "demo-digest"], home.path());
    assert!(
        info.contains(
            "body:        its sha256 digest, which sbx holds the request body to compute"
        ),
        "{info}"
    );
}

/// The third kind, through the real binary: installed by name, listed as its own section, and
/// inspected by that name rather than by a scheme it does not claim.
#[test]
fn a_signer_installs_under_its_name_and_states_the_auth_point_it_holds() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let source = local_signer(src.path(), "demo-sigv4", "Authorization", "");
    install(&source, home.path());

    let list = run(&["plugins", "list"], home.path());
    assert!(
        list.contains("installed signer plugins:") && list.contains("sets Authorization"),
        "the listing names the kind and what the plugin may put on a request:\n{list}"
    );

    // Named by its name, and by nothing else: a signer claims no `scheme://`.
    let info = run(&["plugins", "info", "demo-sigv4"], home.path());
    assert!(info.contains("signer plugin: demo-sigv4"), "{info}");
    assert!(
        info.contains("sets:        Authorization"),
        "the detail view states the bound on what it may write:\n{info}"
    );
    assert!(
        info.contains("the method, the host and the target only"),
        "and what of the request it is shown:\n{info}"
    );
    assert!(
        info.contains("a marker standing in for it"),
        "and that the plaintext stays out of it by default:\n{info}"
    );
    assert!(
        !info.contains("body:"),
        "a signer that asks for no body digest says nothing about bodies:\n{info}"
    );

    // A plugin's name is one namespace across the kinds reached by it. A broker answering to the
    // same name is placed by hand under another directory, which is the only way to reach the
    // state: every install path refuses a name another plugin already holds.
    let plugins_dir = home.path().join("sbx/plugins");
    let clash = plugins_dir.join("also-demo");
    std::fs::create_dir_all(&clash).unwrap();
    std::fs::write(
        clash.join("plugin.toml"),
        "name=\"demo-sigv4\"\ntype=\"broker\"\nexec=\"broker\"\n[broker]\n\
         cage_env=[\"DEMO_SOCK\"]\nframing=\"line\"\nmax_frame=1024\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let exec = clash.join("broker");
        std::fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Both are disabled, and the name answers as neither.
    let (code, out, err) = run_both(&["plugins", "info", "demo-sigv4"], home.path());
    assert_ne!(code, 0, "stdout:\n{out}stderr:\n{err}");
    assert!(
        err.contains("claimed by 2 installed plugins"),
        "`info` says why the name reaches nothing:\n{err}"
    );
    assert!(
        out.contains("also-demo") && out.contains("sbx plugins rm"),
        "and names every claimant with the way out:\n{out}"
    );

    let listing = run(&["plugins", "list"], home.path());
    assert!(
        listing.contains("(none resolving — see the conflicts below)"),
        "the listing does not pass for an empty one:\n{listing}"
    );
    assert!(
        listing.contains("name conflicts") && listing.contains("claimed by 2 plugins"),
        "the listing reports the conflict as the state it is:\n{listing}"
    );
    assert!(
        listing.contains("also-demo") && listing.contains("demo-sigv4"),
        "and names every claimant to remove:\n{listing}"
    );
    assert!(
        !listing.contains("installed signer plugins:"),
        "a contested name resolves to nothing, so nothing lists as a signer:\n{listing}"
    );
}

/// What a plugin's manifest and the host's config chose is shown by `plugins info`, `list` and
/// `verify` as text that drives nothing, as `sbx config show` shows the same config. Those pages
/// are where a plugin nobody vouched for is judged, by its origin and by whether it changed since
/// its install, and a line it could draw would stand among those.
///
/// A manifest's `description`, `exec`, `allow_paths` and `mask_paths` are held to no charset, and
/// neither are a `[broker.<name>] allow` entry or a `[plugin.<name>] env` value. A tree changed
/// after the install is reported with the name of what changed, which the tree's author or whoever
/// changed it chose.
#[test]
fn plugins_info_writes_what_a_manifest_or_a_config_chose_as_text_that_drives_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");

    let dir = src.path().join("odd");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("plugin.toml"),
        "name=\"odd\"\ntype=\"resolver\"\nscheme=\"odd\"\nexec=\"R01\\u001b[7m\\u202eX\"\n\
         description=\"D07\\u001b[2K\\u202eX\\n  integrity:   forged\"\n\
         [sandbox]\nallow_paths=[\"/nonexistent/P02\\u202eX\"]\n\
         mask_paths=[\"/nonexistent/P02\\u202eX/M03\\u001b[7m\"]\n",
    )
    .unwrap();
    let exec = dir.join("R01\u{1b}[7m\u{202e}X");
    std::fs::write(&exec, "#!/bin/sh\necho secret\n").unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let broker = local_broker(src.path(), "demo-broker", "");
    for source in [&dir, &broker] {
        install(source, home.path());
    }
    std::fs::write(
        home.path().join("sbx").join("sbx.toml"),
        "[broker.demo-broker]\nsocket = \"/dev/null\"\nallow = [\"B04\\u202eX\"]\n\n\
         [plugin.odd]\nenv = { ODD = \"V05\\u001b[7m\\u202eX\" }\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        "/",
        home.path()
            .join("sbx")
            .join("plugins")
            .join("odd")
            .join("L06\u{1b}[7m\u{202e}X"),
    )
    .unwrap();

    let odd = run(&["plugins", "info", "odd"], home.path());
    let broker = run(&["plugins", "info", "demo-broker"], home.path());
    let list = run(&["plugins", "list"], home.path());
    // Drift is a failure, so read the page whatever the status.
    let (_, verify, _) = run_both(&["plugins", "verify"], home.path());
    for (page, text, tags) in [
        (
            "info odd",
            &odd,
            &["R01", "P02", "M03", "V05", "L06", "D07"][..],
        ),
        ("list", &list, &["D07"][..]),
        ("info demo-broker", &broker, &["B04"][..]),
        ("verify", &verify, &["L06"][..]),
    ] {
        assert!(
            !text
                .chars()
                .any(|c| (c.is_control() && c != '\n') || is_reordering(c)),
            "`plugins {page}` wrote a character that drives the terminal:\n{text:?}"
        );
        for tag in tags {
            assert!(text.contains(tag), "`plugins {page}` names {tag}:\n{text}");
        }
        let forged = |line: &str| line.trim_start().starts_with("integrity:   forged");
        assert!(!text.lines().any(forged), "`plugins {page}`:\n{text}");
    }
}

/// A character that changes the order a terminal lays out the line around it.
fn is_reordering(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Run a listing verb and read the document it answers.
fn document(args: &[&str], home: &Path) -> serde_json::Value {
    let out = run(args, home);
    serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("`sbx {}` answers no document ({e}):\n{out}", args.join(" ")))
}

/// Nothing keeps the name of a broker or of a signer from being a scheme, built in or a resolver's.
/// The word alone is then the name, and says that it is a scheme as well, and `<word>://` is the
/// scheme alone: each has a key, whether it works or several plugins claim it, and the completion
/// offers both.
#[test]
fn a_word_that_is_a_name_and_a_scheme_has_a_key_for_each() {
    let home = TmpDir::new("plugins");
    let placed = home.path().join("sbx/plugins");
    local_plugin(&placed, "pass-store", "pass");
    local_signer(&placed, "pass", "Authorization", "");
    local_plugin(&placed, "agent-store", "agent");
    local_broker(&placed, "agent", "");
    local_broker(&placed, "env", "");
    local_plugin(&placed, "both-store", "both");
    std::fs::rename(local_broker(&placed, "both", ""), placed.join("twin")).unwrap();
    local_broker(&placed, "both", "");
    local_signer(&placed, "torn", "Authorization", "");
    local_plugin(&placed, "torn-a", "torn");
    local_plugin(&placed, "torn-b", "torn");
    local_plugin(&placed, "alone", "alone");

    let info = |key: &str| {
        let (code, out, err) = run_both(&["plugins", "info", key, "--json"], home.path());
        let told: serde_json::Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("no document for `{key}` ({e}):\n{out}{err}"));
        let reached = ["dir", "plugins"].map(|field| told[field].to_string());
        let what = [told["kind"].as_str().unwrap(), &reached.join(" ")].join(" ");
        let (in_words, page, _) = run_both(&["plugins", "info", key], home.path());
        assert_eq!(code, in_words, "{key}");
        (code, what, page)
    };
    for (word, name, scheme) in [
        (
            "pass",
            (0, r#"signer "pass" null"#),
            (0, r#"resolver "pass-store" null"#),
        ),
        (
            "agent",
            (0, r#"broker "agent" null"#),
            (0, r#"resolver "agent-store" null"#),
        ),
        (
            "env",
            (0, r#"broker "env" null"#),
            (0, "built-in null null"),
        ),
        (
            "both",
            (1, r#"conflict null ["both","twin"]"#),
            (0, r#"resolver "both-store" null"#),
        ),
        (
            "torn",
            (0, r#"signer "torn" null"#),
            (1, r#"conflict null ["torn-a","torn-b"]"#),
        ),
        (
            "alone",
            (0, r#"resolver "alone" null"#),
            (0, r#"resolver "alone" null"#),
        ),
    ] {
        let as_scheme = format!("{word}://");
        let (code, what, page) = info(word);
        assert_eq!((code, &*what), name, "{word}");
        let also =
            format!("({as_scheme} is a scheme as well: sbx plugins info {as_scheme} details it)");
        assert_eq!(page.contains(&also), word != "alone", "{word}:\n{page}");
        assert!(!page.contains("scheme conflicts"), "{word}:\n{page}");
        let (code, what, page) = info(&as_scheme);
        assert_eq!((code, &*what), scheme, "{as_scheme}");
        assert!(!page.contains("as well"), "{as_scheme}:\n{page}");
        assert!(!page.contains("name conflicts"), "{as_scheme}:\n{page}");
    }
    let (code, _, err) = run_both(&["plugins", "info", "nope://"], home.path());
    assert!(
        code == 2 && err.contains("nothing installed answers 'nope://'"),
        "{code}: {err}"
    );

    let offered = run(&["__complete", "--", "plugins", "info", ""], home.path());
    let offered: Vec<_> = offered
        .lines()
        .filter_map(|l| l.split('\t').next())
        .collect();
    assert_eq!(
        offered,
        [
            "agent", "agent://", "alone", "both://", "env", "pass", "pass://", "torn"
        ]
    );
}

/// `info --json` answers a document whatever the key reaches: the grant, for every kind, and what
/// a launch acts on for the kind that has it.
#[test]
fn info_answers_a_document_for_every_kind_of_plugin() {
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    install(&local_plugin(src.path(), "vault", "kp"), home.path());
    let broker = local_broker(
        src.path(),
        "agent",
        "[sandbox]\nallow_env=[\"DEMO_HOME\"]\n",
    );
    install(&broker, home.path());
    let signer = local_signer(src.path(), "stamp", "authorization", "");
    install(&signer, home.path());

    for (key, name, kind) in [
        ("kp", "vault", "resolver"),
        ("agent", "agent", "broker"),
        ("stamp", "stamp", "signer"),
    ] {
        let told = document(&["plugins", "info", key, "--json"], home.path());
        assert_eq!(told["name"], name, "{told:#}");
        assert_eq!(told["kind"], kind, "{told:#}");
        assert_eq!(told["dir"], name, "{told:#}");
        assert_eq!(told["healthy"], true, "{told:#}");
        assert_eq!(told["unhealthy_why"], serde_json::Value::Null, "{told:#}");
        assert_eq!(told["origin"]["kind"], "local", "{told:#}");
        assert_eq!(told["integrity"], "unchanged", "{told:#}");
        assert_eq!(told["grant"]["network"], false, "{told:#}");
        assert_eq!(told["broker"].is_object(), kind == "broker", "{told:#}");
        assert_eq!(told["signer"].is_object(), kind == "signer", "{told:#}");
    }
    let broker = document(&["plugins", "info", "agent", "--json"], home.path());
    assert_eq!(broker["broker"]["framing"], "line");
    assert_eq!(broker["broker"]["max_frame"], 1024);
    assert_eq!(broker["broker"]["socket_name"], "agent.sock");
    assert!(broker["broker"]["host_deadline"].is_u64(), "{broker:#}");
    assert_eq!(broker["broker"]["bound"], serde_json::Value::Null);
    assert_eq!(broker["grant"]["allow_env"][0], "DEMO_HOME");
    let signer = document(&["plugins", "info", "stamp", "--json"], home.path());
    assert_eq!(signer["signer"]["sets_headers"][0], "authorization");

    // What the listing writes of each kind is in its document too, and so is the reason one cannot
    // run.
    let listed = document(&["plugins", "list", "--json"], home.path());
    let (broker, signer) = (&listed["brokers"][0], &listed["signers"][0]);
    assert_eq!(broker["cage_env"], serde_json::json!(["DEMO_SOCK"]));
    assert_eq!(broker["cage_env_dir"], serde_json::json!([]));
    assert_eq!(broker["at_host_path"], false);
    assert_eq!(signer["sets_headers"], serde_json::json!(["authorization"]));
    assert_eq!(signer["reads_secret"], false);
    let placed = home.path().join("sbx/plugins");
    for (key, program, kind) in [
        ("kp", "vault/resolve", "resolvers"),
        ("agent", "agent/broker", "brokers"),
        ("stamp", "stamp/sign", "signers"),
    ] {
        use std::os::unix::fs::PermissionsExt as _;
        let writable = std::fs::Permissions::from_mode(0o775);
        std::fs::set_permissions(placed.join(program), writable).unwrap();
        let listed = document(&["plugins", "list", "--json"], home.path());
        for told in [
            &listed[kind][0],
            &document(&["plugins", "info", key, "--json"], home.path()),
        ] {
            assert_eq!(told["healthy"], false, "{told:#}");
            let why = told["unhealthy_why"].as_str().unwrap_or_default();
            assert!(why.contains("writable by group or other"), "{told:#}");
        }
    }
    let builtin = document(&["plugins", "info", "env", "--json"], home.path());
    assert_eq!(
        builtin,
        serde_json::json!({ "name": "env", "kind": "built-in", "scheme": "env" })
    );

    // A scheme or a name two plugins placed by hand claim: a document too, and the exit of a key
    // that reaches nothing.
    let placed = home.path().join("sbx/plugins");
    for (dir, manifest) in [
        (
            "one",
            "name=\"one\"\ntype=\"resolver\"\nscheme=\"twice\"\nexec=\"resolve\"\n",
        ),
        (
            "two",
            "name=\"two\"\ntype=\"resolver\"\nscheme=\"twice\"\nexec=\"resolve\"\n",
        ),
    ] {
        local_plugin(&placed, dir, dir);
        std::fs::write(placed.join(dir).join("plugin.toml"), manifest).unwrap();
    }
    std::fs::rename(local_broker(&placed, "same", ""), placed.join("three")).unwrap();
    local_broker(&placed, "same", "");
    for (key, claimed, plugins) in [
        ("twice", "scheme", ["one", "two"]),
        ("same", "name", ["same", "three"]),
    ] {
        let (code, out, err) = run_both(&["plugins", "info", key, "--json"], home.path());
        let told: serde_json::Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("no document for `{key}` ({e}):\n{out}{err}"));
        assert_eq!(
            (code, told),
            (
                1,
                serde_json::json!({ "kind": "conflict", claimed: key, "plugins": plugins })
            ),
            "{err}"
        );
    }
}

/// What opens the repository of a store stands in its address, and no listing hands it on.
#[test]
fn no_listing_shows_what_opens_the_repository_of_a_store() {
    let home = TmpDir::new("plugins");
    let data = home.path().join("sbx");
    let write = |path: &str, text: &str| {
        let path = data.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let url = "https://me:t0ken@git.example.org/x.git";
    let key = "0".repeat(64);
    write(
        "stores/mine/store.toml",
        &format!("url = \"{url}\"\npubkey = \"{key}\"\ntrust = \"tofu\"\n"),
    );
    write("stores/mine/checkout/catalogue.toml", "rev = 1\n");
    local_plugin(&data.join("plugins"), "vault", "kp");
    write(
        "plugins/.origins/vault.toml",
        &format!("kind = \"store\"\nstore = \"mine\"\nurl = \"{url}\"\n"),
    );
    let mut wrong = Vec::new();
    for args in [
        &["plugins", "store", "list", "--json"][..],
        &["plugins", "store", "info", "mine"],
        &["plugins", "list"],
        &["plugins", "list", "--json"],
        &["plugins", "info", "kp"],
        &["plugins", "info", "kp", "--json"],
    ] {
        let out = run(args, home.path());
        if out.contains("t0ken") || !out.contains("https://git.example.org/x.git") {
            wrong.push(format!("sbx {}:\n{out}", args.join(" ")));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The JSON listings say what the human ones mark: where a plugin came from and whether it changed
/// since, and of each entry of a store whether it can be installed, and what is in its way when it
/// cannot.
#[test]
fn the_json_listings_say_what_the_human_ones_mark() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let listed = repo.path().join("plugins");
    for name in ["free", "held", "kept", "moved", "torn"] {
        versioned_plugin(&listed, name, name, "1.0.0", "one");
    }
    let key_file = home.path().join("signing-key");
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    run(
        &[
            "plugins", "store", "add", "--name", "mine", "--url", &url, "--key", &key,
        ],
        home.path(),
    );
    for name in ["kept", "moved"] {
        run(&["plugins", "store", "install", "mine", name], home.path());
    }
    versioned_plugin(&listed, "moved", "moved", "1.1.0", "two");
    signed_store(home.path(), repo.path(), &key_file, None);
    run(&["plugins", "store", "update"], home.path());
    install(&local_plugin(src.path(), "held", "other"), home.path());
    let placed = home.path().join("sbx/plugins");
    local_plugin(&placed, "torn-a", "torn");
    local_plugin(&placed, "torn-b", "torn");
    // Placed by hand, under a directory that is not the name its manifest gives.
    let by_hand = local_plugin(&placed, "by-hand", "hand");
    let manifest = std::fs::read_to_string(by_hand.join("plugin.toml")).unwrap();
    std::fs::write(
        by_hand.join("plugin.toml"),
        manifest.replace("\"by-hand\"", "\"palm\""),
    )
    .unwrap();
    std::fs::write(placed.join("held/resolve"), "#!/bin/sh\necho changed\n").unwrap();

    let stores = document(&["plugins", "store", "list", "--json"], home.path());
    let store = &stores["stores"][0];
    let page = ["plugins", "store", "info", "mine", "--json"];
    assert_eq!(&document(&page, home.path()), store);
    assert_eq!(store["url"], url.as_str(), "{store:#}");
    assert_eq!(store["key"], key.as_str(), "{store:#}");
    let kept = document(
        &["plugins", "store", "list", "--installed", "--json"],
        home.path(),
    );
    let kept: Vec<&str> = kept["stores"][0]["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(kept, ["kept", "moved"], "only what is in place is kept");
    let states: Vec<(&str, &str, Option<&str>)> = store["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let text = |field: &str| entry[field].as_str();
            (text("name").unwrap(), text("state").unwrap(), text("why"))
        })
        .collect();
    assert_eq!(
        states,
        [
            ("free", "free", None),
            ("held", "taken", Some("name taken by a local install")),
            ("kept", "installed", None),
            (
                "moved",
                "other-build",
                Some("update available: v1.0.0 → v1.1.0")
            ),
            (
                "torn",
                "contested",
                Some("scheme torn:// in conflict between `torn-a`, `torn-b`")
            ),
        ]
    );

    let list = document(&["plugins", "list", "--json"], home.path());
    let told: Vec<(&str, &str, &str, &str)> = list["resolvers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["name"].as_str().unwrap(),
                p["dir"].as_str().unwrap(),
                p["origin"]["kind"].as_str().unwrap(),
                p["integrity"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            ("palm", "by-hand", "unknown", "unrecorded"),
            ("kept", "kept", "store", "unchanged"),
            ("moved", "moved", "store", "unchanged"),
            ("held", "held", "local", "modified"),
        ]
    );
    assert_eq!(list["resolvers"][1]["origin"]["store"], "mine", "{list:#}");
    assert_eq!(list["resolvers"][1]["origin"]["url"], url.as_str());
    assert_eq!(list["conflicts"][0]["plugins"][1], "torn-b", "{list:#}");
    assert_eq!(list["name_conflicts"], serde_json::json!([]));
    let by_hand = document(&["plugins", "info", "hand", "--json"], home.path());
    assert_eq!(by_hand["name"], "palm", "{by_hand:#}");
    assert_eq!(by_hand["dir"], "by-hand", "{by_hand:#}");
    // The names a conflict gives are the ones `rm` takes, whatever the manifests call themselves.
    let torn = placed.join("torn-b/plugin.toml");
    let manifest = std::fs::read_to_string(&torn).unwrap();
    std::fs::write(&torn, manifest.replace("\"torn-b\"", "\"rent\"")).unwrap();
    let list = document(&["plugins", "list", "--json"], home.path());
    assert_eq!(list["conflicts"][0]["plugins"][1], "torn-b", "{list:#}");

    // A plugins directory that cannot be read: `--installed` has no answer, and an entry nothing
    // known stands in the way of is not said to be free.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&placed).is_ok() {
        std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    }
    let installed = run_both(&["plugins", "store", "list", "--installed"], home.path());
    let as_json = run_both(
        &["plugins", "store", "list", "--installed", "--json"],
        home.path(),
    );
    let offered = run_both(&["plugins", "store", "list", "--json"], home.path());
    let alone = run_both(&page, home.path());
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        installed.0 == 1 && !installed.1.contains("nothing from this store is installed"),
        "{installed:?}"
    );
    assert_eq!(as_json.0, 1, "{as_json:?}");
    let offered_doc: serde_json::Value = serde_json::from_str(&offered.1).expect("a document");
    assert_eq!(offered.0, 0, "{offered:?}");
    assert!(
        offered_doc["stores"][0]["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["state"].is_null()),
        "{offered_doc:#}"
    );
    let alone_doc: serde_json::Value = serde_json::from_str(&alone.1).expect("a document");
    assert_eq!(alone.0, 0, "{alone:?}");
    assert_eq!(alone_doc, offered_doc["stores"][0]);
}

/// `verify --json` says of each plugin what the listing says, with the same exit and the same words
/// on standard error: a tree that changed, or that cannot be hashed, fails it, and one with no
/// digest recorded does not.
#[test]
fn verify_answers_a_document_with_the_exit_of_its_listing() {
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt as _;
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let verify = |args: &[&str]| {
        let line = [&["plugins", "verify"], args].concat();
        let text = run_both(&line, home.path());
        let (code, out, err) = run_both(&[&line[..], &["--json"]].concat(), home.path());
        assert_eq!((code, &err), (text.0, &text.2), "{args:?}: {out}");
        let told: Value = match out.as_str() {
            "" => Value::Null,
            out => serde_json::from_str(out).unwrap_or_else(|e| panic!("{args:?}: {e}: {out}")),
        };
        (code, told)
    };
    assert_eq!(verify(&[]), (0, json!({"plugins": [], "all_read": true})));

    for name in ["edited", "kept", "linked"] {
        install(&local_plugin(src.path(), name, name), home.path());
    }
    let placed = home.path().join("sbx/plugins");
    std::fs::write(placed.join("edited/resolve"), "#!/bin/sh\necho edited\n").unwrap();
    std::os::unix::fs::symlink("resolve", placed.join("linked/leak")).unwrap();
    local_plugin(&placed, "by-hand", "hand");
    let (code, told) = verify(&[]);
    assert_eq!(code, 1, "{told:#}");
    let why = told["plugins"][3]["why"].clone();
    assert!(why.as_str().is_some_and(|w| w.contains("leak")), "{told:#}");
    let from = |name: &str| json!({"kind": "local", "path": src.path().join(name)});
    let row = |name: &str, integrity: &str, why: &Value, origin: Value| {
        json!({
            "name": name, "integrity": integrity, "why": why, "origin": origin,
        })
    };
    let rows = [
        row(
            "by-hand",
            "unrecorded",
            &Value::Null,
            json!({"kind": "unknown"}),
        ),
        row("edited", "modified", &Value::Null, from("edited")),
        row("kept", "unchanged", &Value::Null, from("kept")),
        row("linked", "unreadable", &why, from("linked")),
    ];
    assert_eq!(told, json!({"plugins": rows, "all_read": true}));
    for (row, exit) in rows.iter().zip([0, 1, 0, 1]) {
        let name = row["name"].as_str().unwrap();
        let alone = json!({"plugins": [row], "all_read": true});
        assert_eq!(verify(&[name]), (exit, alone));
    }
    assert_eq!(verify(&["none"]), (2, Value::Null));

    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&placed).is_ok();
    let unread = (!readable).then(|| verify(&[]));
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Some(unread) = unread else {
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    };
    assert_eq!(unread, (1, json!({"plugins": [], "all_read": false})));
}

/// `upgrade --dry-run --json` says of each plugin what the dry run says of it, with the same exit
/// and the same words on standard error. An upgrade itself has no document: asked for one, it does
/// nothing.
#[test]
fn the_dry_run_of_an_upgrade_answers_a_document() {
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt as _;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let listed = repo.path().join("plugins");
    let key_file = home.path().join("signing-key");
    let names = ["edited", "gone", "moved", "same"];
    for name in names {
        versioned_plugin(&listed, name, name, "1.0.0", "one");
    }
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    let add = ["plugins", "store", "add", "--name", "mine", "--url", &url];
    run(&[&add[..], &["--key", &key]].concat(), home.path());
    for name in names {
        run(&["plugins", "store", "install", "mine", name], home.path());
    }
    install(&local_plugin(src.path(), "own", "own"), home.path());
    let placed = home.path().join("sbx/plugins");
    std::fs::write(placed.join("edited/resolve"), "#!/bin/sh\necho edited\n").unwrap();
    versioned_plugin(&listed, "moved", "moved", "1.1.0", "two");
    let manifest = listed.join("moved/plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, format!("{text}[sandbox]\nnetwork = true\n")).unwrap();
    std::fs::remove_dir_all(listed.join("gone")).unwrap();
    signed_store(home.path(), repo.path(), &key_file, None);
    run(&["plugins", "store", "update", "mine"], home.path());

    let dry_run = |args: &[&str]| {
        let line = [&["plugins", "upgrade", "--dry-run"], args].concat();
        let text = run_both(&line, home.path());
        let (code, out, err) = run_both(&[&line[..], &["--json"]].concat(), home.path());
        assert_eq!((code, &err), (text.0, &text.2), "{args:?}: {out}");
        let told: Value =
            serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}: {out}"));
        (code, told)
    };
    let (code, told) = dry_run(&[]);
    assert_eq!(code, 0, "{told:#}");
    let why = told["plugins"][1]["why"].clone();
    let no_longer = "no longer lists a plugin named `gone`";
    assert!(
        why.as_str().is_some_and(|w| w.contains(no_longer)),
        "{told:#}"
    );
    let rev =
        &document(&["plugins", "store", "list", "--json"], home.path())["stores"][0]["locked_rev"];
    assert!(rev.is_u64(), "{rev}");
    let (edited, same) = (
        json!({
            "name": "edited", "state": "changed", "why": null, "store": "mine", "rev": rev,
            "version": "1.0.0", "listed_version": "1.0.0", "files_changed": true,
            "other_key": false, "held": false, "gains": [], "refused": null,
        }),
        json!({
            "name": "same", "state": "installed", "why": null, "store": "mine", "rev": rev,
            "version": "1.0.0", "listed_version": "1.0.0", "files_changed": false,
            "other_key": false, "held": false, "gains": null, "refused": null,
        }),
    );
    let gone = json!({
        "name": "gone", "state": "unknown", "why": why, "store": "mine", "rev": null,
        "version": "1.0.0", "listed_version": null, "files_changed": null,
        "other_key": null, "held": false, "gains": null, "refused": null,
    });
    let moved = json!({
        "name": "moved", "state": "other-build", "why": null, "store": "mine", "rev": rev,
        "version": "1.0.0", "listed_version": "1.1.0", "files_changed": false,
        "other_key": false, "held": false, "gains": ["reach the network"], "refused": null,
    });
    let own = json!({
        "name": "own", "state": "no-store", "why": null, "store": null, "rev": null,
        "version": null, "listed_version": null, "files_changed": null,
        "other_key": null, "held": false, "gains": null, "refused": null,
    });
    let rows = [edited, gone, moved, own, same];
    assert_eq!(told, json!({"plugins": rows, "all_read": true}));
    for (row, exit) in rows.iter().zip([0, 1, 0, 0, 0]) {
        let name = row["name"].as_str().unwrap();
        let alone = json!({"plugins": [row], "all_read": true});
        assert_eq!(dry_run(&[name]), (exit, alone));
    }

    // A build that is not the one the catalogue pins is refused, and its files were changed here.
    std::fs::write(placed.join("moved/resolve"), "#!/bin/sh\necho edited\n").unwrap();
    let checkout = home.path().join("sbx/stores/mine/checkout");
    std::fs::write(checkout.join("plugins/moved/resolve"), "other").unwrap();
    let (code, told) = dry_run(&[]);
    assert_eq!(code, 1, "{told:#}");
    let row = &told["plugins"][2];
    assert_eq!(row["files_changed"], true, "{row:#}");
    assert_eq!(row["state"], "other-build", "{row:#}");
    assert_eq!(row["gains"], Value::Null, "{row:#}");
    let refused = row["refused"].as_str().unwrap_or_default();
    assert!(refused.contains("does not match the catalogue"), "{row:#}");

    // A catalogue that cannot be read leaves every plugin of its store uncompared.
    std::fs::write(checkout.join("catalogue.toml"), "not a catalogue").unwrap();
    let (code, told) = dry_run(&[]);
    assert_eq!(code, 1, "{told:#}");
    let states = told["plugins"].as_array().unwrap().iter();
    let states: Vec<_> = states.map(|row| row["state"].as_str().unwrap()).collect();
    let unknown = "unknown";
    assert_eq!(states, [unknown, unknown, unknown, "no-store", unknown]);

    let (code, out, err) = run_both(&["plugins", "upgrade", "--json"], home.path());
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    assert!(err.contains("`--json` goes with `--dry-run`"), "{err}");

    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&placed).is_ok();
    let unread = (!readable).then(|| dry_run(&[]));
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Some(unread) = unread else {
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    };
    assert_eq!(unread, (1, json!({"plugins": [], "all_read": false})));
}

/// What a store lists is told before anything of it is placed, and it is what an install then
/// grants: for each kind of plugin, the page and the document of the one listed are those of the
/// one installed, but for what stands in the place of its origin and its record.
#[test]
fn a_store_tells_what_a_plugin_asks_before_it_is_installed() {
    use serde_json::Value;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let listed = repo.path().join("plugins");
    let grant = "[sandbox]\nprograms=[\"sh\", \"sbxunbuilt\"]\nallow_paths=[\"/etc/hostname\"]\n\
                 allow_env=[\"DEMO_ONE\"]\nallow_env_paths=[\"DEMO_TWO\"]\n";
    versioned_plugin(&listed, "vault", "kp", "1.2.0", "one");
    let manifest = listed.join("vault/plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let own = "network=true\nstate=true\nbrokers=[\"agent\"]\n";
    std::fs::write(&manifest, format!("{text}{grant}{own}")).unwrap();
    local_broker(&listed, "agent", grant);
    local_signer(&listed, "stamp", "authorization", grant);
    let key_file = home.path().join("signing-key");
    let (url, key) = signed_store(home.path(), repo.path(), &key_file, None);
    let add = ["plugins", "store", "add", "--name", "mine", "--url", &url];
    run(&[&add[..], &["--key", &key]].concat(), home.path());

    let page = |plugin: &str| run(&["plugins", "store", "info", "mine", plugin], home.path());
    let told = |plugin: &str| {
        let line = ["plugins", "store", "info", "mine", plugin, "--json"];
        document(&line, home.path())
    };
    let before = ["vault", "agent", "stamp"].map(|plugin| (plugin, page(plugin), told(plugin)));
    assert!(
        !home.path().join("sbx/plugins").exists(),
        "nothing is placed"
    );
    let vault = &before[0].1;
    for line in [
        "resolver plugin: vault\n",
        "  scheme:      kp://\n",
        "  version:     1.2.0\n",
        "  listed by:   store 'mine' (rev 1)\n",
        "    network:     true\n",
        "    allow_paths:  /etc/hostname\n",
        "(install it with: sbx plugins store install mine vault)\n",
    ] {
        assert!(vault.contains(line), "{line:?} in:\n{vault}");
    }
    let exec = home.path().join("sbx/plugins/vault/resolve");
    assert!(
        vault.contains(&format!("  exec:        {}\n", exec.display())),
        "{vault}"
    );
    let state = home.path().join("sbx/plugin-state/vault");
    assert!(vault.contains(&format!("({})", state.display())), "{vault}");
    for absent in ["checkout", "origin:", "integrity:"] {
        assert!(!vault.contains(absent), "{absent:?} in:\n{vault}");
    }

    // The program, the protocol, the auth point and the grant.
    let asked = |page: &str| {
        let (_, asked) = page.split_once("\n  exec:").expect("the program");
        let kept = asked
            .lines()
            .filter(|line| !line.starts_with("(install it"));
        kept.map(|line| format!("{line}\n")).collect::<String>()
    };
    let without = |mut told: Value, fields: &[&str]| {
        for field in fields {
            let held = told.as_object_mut().unwrap().remove(*field);
            assert!(held.is_some(), "no `{field}` in {told:#}");
        }
        told
    };
    let entry = [
        "store",
        "rev",
        "sha256",
        "state",
        "why",
        "other_key",
        "gains",
        "refused",
    ];
    let record = ["healthy", "unhealthy_why", "dir", "origin", "integrity"];
    for (plugin, listed_page, listed_document) in before {
        let doc = &listed_document;
        assert_eq!(doc["store"], "mine", "{doc:#}");
        assert_eq!(doc["rev"], 1, "{doc:#}");
        assert_eq!(doc["state"], "free", "{doc:#}");
        assert!(
            doc["sha256"].as_str().is_some_and(|d| d.len() == 64),
            "{doc:#}"
        );
        run(
            &["plugins", "store", "install", "mine", plugin],
            home.path(),
        );
        let key = if plugin == "vault" { "kp" } else { plugin };
        let installed = run(&["plugins", "info", key], home.path());
        assert_eq!(asked(&listed_page), asked(&installed), "{plugin}");
        let installed = document(&["plugins", "info", key, "--json"], home.path());
        assert_eq!(
            without(listed_document, &entry),
            without(installed, &record),
            "{plugin}"
        );
        // Once it is in place, its page says so and offers no install.
        let page = page(plugin);
        assert!(page.contains("(rev 1)  [installed]\n"), "{page}");
        assert!(!page.contains("(install it with"), "{page}");
        assert_eq!(told(plugin)["state"], "installed");
    }

    // A program the config names a package for is built by the install, and is no fault before.
    run(&["plugins", "rm", "stamp"], home.path());
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        "[plugin.stamp]\nprograms = { sbxunbuilt = \"nix:hello\" }\n",
    )
    .unwrap();
    let built = "sbxunbuilt -> nix:hello configured, which an install builds\n";
    let stamp = page("stamp");
    assert!(stamp.contains(built), "{stamp}");

    // What an install refuses has no page, and a word too many is refused.
    let checkout = home.path().join("sbx/stores/mine/checkout/plugins");
    std::fs::write(checkout.join("stamp/sign"), "other").unwrap();
    for (words, exit, says) in [
        (&["mine", "stamp"][..], 1, "does not match the catalogue"),
        (&["mine", "none"], 1, "lists no plugin named `none`"),
        (&["other", "stamp"], 2, "no store named `other`"),
        (&["mine", "--stamp"], 2, "--stamp"),
        (&["mine", "stamp", "agent"], 2, "agent"),
    ] {
        for json in [&[][..], &["--json"]] {
            let line = [&["plugins", "store", "info"], words, json].concat();
            let (code, out, err) = run_both(&line, home.path());
            assert_eq!((code, out.as_str()), (exit, ""), "{line:?}: {err}");
            assert!(err.contains(says), "{line:?}: {err}");
        }
    }
    use std::os::unix::ffi::OsStrExt as _;
    let word = std::ffi::OsStr::from_bytes(b"k\xff");
    let mut line = sbx(&["plugins", "store", "info", "mine"], home.path());
    let (code, out, err) = both(line.arg(word));
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
}

/// What sbx built for the plugin that holds a name is not said to be there for the other plugin a
/// store lists under that name, and is once that one is in place.
#[test]
fn a_listed_plugin_is_not_given_what_was_built_for_the_holder_of_its_name() {
    use std::os::unix::fs::PermissionsExt as _;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let held = TmpDir::new("plugins");
    let grant = "[sandbox]\nprograms=[\"sbxnosuchprog\"]\n";
    local_signer(
        &repo.path().join("plugins"),
        "stamp",
        "authorization",
        grant,
    );
    let source = local_signer(held.path(), "stamp", "x-other", grant);
    let (nix_bin, nix) = building_nix(held.path(), home.path());
    let on = |line: &[&str]| {
        let (code, out, err) = both(sbx(line, home.path()).env(nix_bin, &nix));
        assert_eq!(code, 0, "{line:?}:\n{out}{err}");
        out
    };
    let (url, key) = signed_store(home.path(), repo.path(), &home.path().join("key"), None);
    let add = ["plugins", "store", "add", "--name", "mine", "--url", &url];
    run(&[&add[..], &["--key", &key]].concat(), home.path());
    std::fs::write(
        home.path().join("sbx/sbx.toml"),
        "[plugin.stamp]\nprograms = { sbxnosuchprog = \"nix:hello\" }\n",
    )
    .unwrap();
    on(&["plugins", "install", source.to_str().unwrap()]);
    assert!(on(&["plugins", "info", "stamp"]).contains("(provisioned)"));

    let ask = ["plugins", "store", "info", "mine", "stamp"];
    let told = |line: &[&str]| -> serde_json::Value {
        serde_json::from_str(&on(&[line, &["--json"]].concat())).expect("a document")
    };
    let page = on(&ask);
    assert!(page.contains("[name taken by "), "{page}");
    assert!(
        page.contains("sbxnosuchprog -> nix:hello configured, which an install builds\n"),
        "{page}"
    );
    assert!(!page.contains("nix closure"), "{page}");
    assert!(!page.contains("(install it with"), "{page}");
    let doc = told(&ask);
    assert_eq!(doc["state"], "taken", "{doc:#}");
    let program = &doc["host"]["programs"][0];
    assert!(
        program["from"].is_null() && program["path"].is_null(),
        "{doc:#}"
    );

    on(&["plugins", "rm", "stamp"]);
    on(&["plugins", "store", "install", "mine", "stamp"]);
    let page = on(&ask);
    assert!(page.contains("(provisioned)"), "{page}");
    assert!(page.contains("nix closure: 2 store paths"), "{page}");
    assert_eq!(told(&ask)["host"]["programs"][0]["from"], "provisioned");

    // Where a directory of plugins cannot be read, nothing tells that the name is free.
    on(&["plugins", "rm", "stamp"]);
    assert!(on(&ask).contains("(install it with"));
    let placed = home.path().join("sbx/plugins");
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&placed).is_ok();
    let unread = (!readable).then(|| (on(&ask), told(&ask)));
    std::fs::set_permissions(&placed, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Some((page, doc)) = unread else {
        skip_incapable!("skipping: this process reads a directory without a read bit");
        return;
    };
    assert!(!page.contains("(install it with"), "{page}");
    assert!(doc["state"].is_null(), "{doc:#}");
}

/// A path the plugin asks for that this host has no place for is said with its page, as it is once
/// it is installed: the grant shown is the one without it.
#[test]
fn the_page_of_a_listed_plugin_says_what_it_is_loaded_without() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("plugins");
    let repo = TmpDir::new("plugins");
    let plugin = local_plugin(&repo.path().join("plugins"), "kp", "kp");
    let manifest = plugin.join("plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let grant = "[sandbox]\nallow_paths=[\"$XDG_RUNTIME_DIR/x\"]\n";
    std::fs::write(&manifest, format!("{text}version=\"1.0.0\"\n{grant}")).unwrap();
    let (url, key) = signed_store(home.path(), repo.path(), &home.path().join("key"), None);
    let add = ["plugins", "store", "add", "--name", "mine", "--url", &url];
    run(&[&add[..], &["--key", &key]].concat(), home.path());
    for json in [&[][..], &["--json"]] {
        let line = [&["plugins", "store", "info", "mine", "kp"], json].concat();
        let mut asked = sbx(&line, home.path());
        let (code, out, err) = both(asked.env_remove("XDG_RUNTIME_DIR"));
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("$XDG_RUNTIME_DIR is not set"), "{out}{err}");
    }
}

/// Beside what a manifest asks, `info --json` says what this host has for it, for every kind of
/// plugin: where each program is found, and the entries of `[plugin.<name>]` with why one is left
/// out. Of a config that cannot be read it says that, and what it can still say.
#[test]
fn info_answers_what_this_host_gives_a_plugin() {
    use serde_json::{Value, json};
    let home = TmpDir::new("plugins");
    let src = TmpDir::new("plugins");
    let grant = "[sandbox]\nprograms=[\"sh\", \"sbxunbuilt\", \"sbxnowhere\"]\n\
                 allow_env=[\"DEMO_ONE\"]\nallow_env_paths=[\"DEMO_TWO\"]\n";
    let resolver = local_plugin(src.path(), "vault", "kp");
    let manifest = resolver.join("plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, format!("{text}{grant}")).unwrap();
    install(&resolver, home.path());
    install(&local_broker(src.path(), "agent", grant), home.path());
    let signer = local_signer(src.path(), "stamp", "authorization", grant);
    install(&signer, home.path());
    let config = home.path().join("sbx/sbx.toml");
    let declared = |name: &str| {
        format!(
            "[plugin.{name}]\nenv = {{ DEMO_ONE = \"1\", DEMO_TWO = \"/two\", OTHER = \"x\" }}\n\
             programs = {{ sh = \"nix:dash\", sbxunbuilt = \"nix:hello\", other = \"nix:o\" }}\n"
        )
    };
    std::fs::write(&config, ["vault", "agent", "stamp"].map(declared).concat()).unwrap();

    let host =
        |key: &str| document(&["plugins", "info", key, "--json"], home.path())["host"].clone();
    let undeclared =
        "the plugin's manifest does not run it (it declares: sh, sbxunbuilt, sbxnowhere)";
    // The file the name leads to, which on a host may be another shell.
    let path = std::env::var_os("PATH").unwrap();
    let sh = std::env::split_paths(&path)
        .find_map(|dir| dir.join("sh").canonicalize().ok())
        .expect("a shell on PATH");
    let found = |sh_from: &Value, unbuilt: &Value| {
        json!([
            {"program": "sh", "path": sh, "from": "PATH", "configured": sh_from},
            {"program": "sbxunbuilt", "path": null, "from": null, "configured": unbuilt},
            {"program": "sbxnowhere", "path": null, "from": null, "configured": null},
        ])
    };
    let whole = json!({
        "programs": found(&json!("dash"), &json!("hello")),
        "config_known": true,
        "env": [
            {"name": "DEMO_ONE", "value": "1", "ignored": null},
            {"name": "DEMO_TWO", "value": "/two", "ignored": null},
            {"name": "OTHER", "value": "x", "ignored": "the manifest does not declare it"},
        ],
        "programs_configured": [
            {"program": "other", "locator": "nix:o", "ignored": undeclared},
            {"program": "sbxunbuilt", "locator": "nix:hello", "ignored": null},
            {"program": "sh", "locator": "nix:dash", "ignored": null},
        ],
    });
    for key in ["kp", "agent", "stamp"] {
        assert_eq!(host(key), whole, "{key}");
    }
    std::fs::write(&config, "not toml [").unwrap();
    let bare = json!({
        "programs": found(&Value::Null, &Value::Null),
        "config_known": false,
        "env": [],
        "programs_configured": [],
    });
    for key in ["kp", "agent", "stamp"] {
        assert_eq!(host(key), bare, "{key}");
    }
}

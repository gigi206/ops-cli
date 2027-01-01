//! CA trust for Chromium/Electron GUI apps under a filtering egress posture.
//!
//! Under an allowlist sbx runs a TLS-terminating proxy with a per-session CA and injects that
//! CA into the cage through the CA-file environment variables (`SSL_CERT_FILE`,
//! `NODE_EXTRA_CA_CERTS`, …). Command-line tools honour those, but **Chromium/Electron does
//! not** — it verifies server certificates against its own **NSS database** (`~/.pki/nssdb`),
//! so a graphical app rejects sbx's CA (`ERR_CERT_AUTHORITY_INVALID`) and its UI cannot load.
//!
//! This is conceptually part of the Wayland GUI hole (like fonts): when a GUI cage also runs a
//! filtering posture, sbx provisions `certutil` and prepends a step that imports the bound CA
//! into the cage's NSS db before the app runs. No new trust is granted — the cage already trusts
//! sbx's MITM CA via the env vars; this only extends the *same* trust to the store Chromium
//! reads. Only GUI + filtering cages pay for it (a CLI tool needs nothing, and a `shared`/`none`
//! posture has no MITM CA), so the cost is gated to exactly the cages that need it.

use crate::store::{self, Layout};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// The nixpkgs attribute providing `certutil`, the directory-relative marker its output must
/// contain, and the gcroot name. `nss.tools` is the NSS command-line tools output.
const CERTUTIL: (&str, &str, &str) = ("nss.tools", "bin/certutil", "nss-tools");

/// The NSS nickname for sbx's imported CA, and the prefix the wrap purges. Every per-session CA
/// shares the **same subject DN** (`CN=sbx egress proxy CA`) with a different key, so if several
/// accumulate in the persistent home's `~/.pki/nssdb`, an NSS issuer lookup (which matches by
/// subject) can pick a *stale* one and reject the current MITM cert — the app then fails every
/// HTTPS with `ERR_CERT_AUTHORITY_INVALID`. So the wrap **purges every `sbx-mitm*` entry before
/// re-adding the current CA under this fixed nickname**, keeping exactly one. (This supersedes an
/// earlier content-keyed-nickname scheme that kept every session's CA to dodge a delete-then-add
/// race — the accumulation was assumed harmless; it is not, and frequent breakage in a persistent
/// home outweighs that rare race. See the concurrency note in `wrap`.)
const CA_NICKNAME: &str = "sbx-mitm";

/// The provisioned certutil: the binary to invoke and the store root whose closure the project
/// store must seed (so the cage reads it through `/nix`).
pub(crate) struct CaTrust {
    /// The `certutil` binary, invoked by absolute path from the wrap (never relying on PATH).
    pub(crate) certutil: PathBuf,
    /// The logical store root, to seed into the project store like the font packages.
    pub(crate) root: PathBuf,
}

/// Provision `certutil` into sbx's store against the pinned `nixpkgs`, sharing the revision-keyed
/// `gui` gcroot directory with the fonts (both are GUI-hole provisions on the same channel).
pub(crate) fn provision(nix: &Path, layout: &Layout, nixpkgs: &str) -> io::Result<CaTrust> {
    let (attr, marker, name) = CERTUTIL;
    let gcroot = layout
        .data_dir()
        .join("gcroots")
        .join("gui")
        .join(store::revision_of(nixpkgs))
        .join(name);
    let logical = store::provision(nix, layout, &gcroot, nixpkgs, attr, marker)?;
    Ok(CaTrust {
        certutil: logical.join(marker),
        root: logical,
    })
}

/// Wrap `cmd` so it imports the bound MITM CA into the cage's NSS db, then `exec`s the command.
///
/// The command rides `"$@"` positionally (after the `$0` label), so nothing from config is
/// interpolated into the script — the only interpolated values are the sbx-controlled certutil
/// store path and the fixed cage CA path, neither of which carries a shell metacharacter. Each
/// certutil step is best-effort (`|| true`): a missing/already-initialised db or a concurrent
/// same-home launch must not block the app, and a genuinely broken import degrades to the app's
/// own `ERR_CERT` rather than a launch failure.
pub(crate) fn wrap(
    certutil: &Path,
    bash: &Path,
    env_bin: &Path,
    ca_cage_path: &str,
    cmd: Vec<OsString>,
) -> Vec<OsString> {
    // `mkdir` by absolute store path, for the same reason `certutil` is: this preamble runs before
    // the `[proc]` shim installs its filter, and the cage's PATH leads through directories the cage
    // itself can write (its own store, its mise shims), so a bare name here would let in-cage code
    // choose the cage's first, unfiltered process. The store root it lives in is pinned read-only
    // by `plumbing_pins`, which is what makes the absolute path worth more than the name.
    let mkdir = env_bin.with_file_name("mkdir");
    // Every certutil call reads from `/dev/null`: `-N` on an *existing* db (the persistent home
    // is reused across launches) prompts for confirmation on stdin and would otherwise hang the
    // launch (no tty). The `-N` is also guarded on the db not already existing, so it runs once;
    // stdin redirection is the belt-and-suspenders that keeps any certutil step non-blocking.
    //
    // Purge every prior `sbx-mitm*` CA before re-adding the current one under a fixed nickname, so
    // the persistent home's db holds exactly one. Each session's CA shares the same subject DN with
    // a different key, so several accumulated entries collide on NSS issuer lookup and Chromium
    // rejects the current MITM cert (`ERR_CERT_AUTHORITY_INVALID`) — the accumulation is NOT
    // harmless. This purge is a delete-then-add, superseding the earlier content-keyed nickname that
    // kept every session's CA to avoid a concurrency race: frequent total breakage in a persistent
    // home outweighs that race. Residual (accepted): a concurrent SECOND launch of the same app can
    // delete the CA of the first, still-running instance from the shared db; that instance may then
    // fail *new* TLS validations until its next restart (Chromium plausibly caches trust at startup,
    // so an already-running instance may be unaffected). Rare regardless, because these are
    // single-instance GUI apps (a second `sbx app <name>` hands off to the running one rather than
    // starting a second cage).
    let script = format!(
        "sbx_db=\"$HOME/.pki/nssdb\"\n\
         '{mkdir}' -p \"$sbx_db\"\n\
         [ -f \"$sbx_db/cert9.db\" ] || '{c}' -d \"sql:$sbx_db\" -N --empty-password </dev/null 2>/dev/null || true\n\
         '{c}' -d \"sql:$sbx_db\" -L 2>/dev/null | while read -r sbx_n _; do case \"$sbx_n\" in {nick}*) '{c}' -d \"sql:$sbx_db\" -D -n \"$sbx_n\" </dev/null 2>/dev/null || true;; esac; done\n\
         '{c}' -d \"sql:$sbx_db\" -A -n {nick} -t 'C,,' -i '{ca}' </dev/null 2>/dev/null || true\n",
        c = certutil.to_string_lossy(),
        mkdir = mkdir.to_string_lossy(),
        nick = CA_NICKNAME,
        ca = ca_cage_path,
    );
    let mut out = super::binds::step_ahead(bash, &script, "sbx-ca-trust");
    out.extend(cmd);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The import leaves the command's environment as it was. Run with a stand-in `certutil` that
    /// lists an earlier entry, so the purge runs too.
    #[test]
    fn the_import_changes_nothing_of_the_commands_environment() {
        let dir = crate::testutil::TmpDir::new();
        crate::testutil::write_script(&dir.path().join("certutil"), "echo 'sbx-mitm-old CT,,'");
        let env_bin = crate::pathfind::find_on_path("mkdir")
            .expect("mkdir on PATH")
            .with_file_name("env");
        let argv = wrap(
            Path::new("./certutil"),
            Path::new("bash"),
            &env_bin,
            "/opt/sbx/egress-ca.pem",
            Vec::new(),
        );
        let home = dir.path().to_str().expect("a UTF-8 fixture");
        let changed = crate::testutil::names_a_preamble_changes(
            &argv,
            dir.path(),
            &[("HOME", home), ("DB", "kept"), ("n", "kept")],
        );
        assert!(changed.is_empty(), "the import changes {changed:?}");
    }

    /// The entries of the sessions before leave the database ahead of this one's, and no entry of
    /// another's does. The programs are run by the path they are given: the cage writes its own
    /// `PATH`, so this one is empty.
    #[test]
    fn the_import_leaves_the_database_one_entry_of_sbxs() {
        let dir = crate::testutil::TmpDir::new();
        let certutil = dir.join("certutil");
        crate::testutil::write_script(
            &certutil,
            "[ $# -gt 0 ] || exit 0\n\
             printf '%s\\n' \"$*\" >> \"$HOME/calls\"\n\
             case \"$*\" in\n\
             *' -L') printf '%s CT,,\\n' sbx-mitm sbx-mitm-old Mine ;;\n\
             esac",
        );
        // One run of it says that no other process of the suite still holds it open to write.
        crate::testutil::output_past_etxtbsy(&mut std::process::Command::new(&certutil));
        let on_path = |name| crate::pathfind::find_on_path(name).expect("on PATH");
        let bash = on_path("bash");
        let argv = wrap(
            &certutil,
            &bash,
            &on_path("mkdir").with_file_name("env"),
            "/opt/sbx/egress-ca.pem",
            vec![bash.clone().into(), "-c".into(), "echo ran".into()],
        );
        let home = dir.join("home");
        std::fs::create_dir(&home).unwrap();
        let calls = || {
            let ran = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .env("PATH", "")
                .env("HOME", &home)
                .current_dir(&home)
                .output()
                .expect("run the preamble");
            let said = String::from_utf8_lossy(&ran.stderr);
            assert_eq!(ran.stdout, b"ran\n", "{said}");
            let calls = std::fs::read_to_string(home.join("calls")).expect("certutil was run");
            std::fs::remove_file(home.join("calls")).unwrap();
            let on = format!("-d sql:{}/.pki/nssdb ", home.display());
            let asked = calls
                .lines()
                .map(|call| call.strip_prefix(&on).expect("that one"));
            asked.map(str::to_string).collect::<Vec<_>>()
        };
        let import = [
            "-L",
            "-D -n sbx-mitm",
            "-D -n sbx-mitm-old",
            "-A -n sbx-mitm -t C,, -i /opt/sbx/egress-ca.pem",
        ];
        let first = calls();
        assert_eq!(first[0], "-N --empty-password");
        assert_eq!(first[1..], import);
        // A database that is there is not made again.
        std::fs::write(home.join(".pki/nssdb/cert9.db"), "").unwrap();
        assert_eq!(calls(), import);
    }

    #[test]
    fn wrap_imports_the_ca_then_execs_the_command_positionally() {
        let cmd: Vec<OsString> = ["demo-app", "--no-sandbox"]
            .iter()
            .map(OsString::from)
            .collect();
        let out = wrap(
            Path::new("/nix/store/abc-nss-tools/bin/certutil"),
            Path::new("/nix/store/def-bash/bin/bash"),
            Path::new("/nix/store/ghi-coreutils/bin/env"),
            "/opt/sbx/egress-ca.pem",
            cmd,
        );

        assert_eq!(out[0], OsString::from("/nix/store/def-bash/bin/bash"));
        assert_eq!(out[1], OsString::from("-pc"));
        let script = out[2].to_string_lossy();
        // imports the bound CA into the NSS db Chromium reads, under the fixed nickname
        assert!(script.contains("sql:$sbx_db"));
        assert!(script.contains("-A -n sbx-mitm -t 'C,,' -i '/opt/sbx/egress-ca.pem'"));
        assert!(script.contains("/nix/store/abc-nss-tools/bin/certutil"));
        // Every program the preamble runs is an absolute store path: it is the cage's first
        // process, before the `[proc]` shim filters anything, and the cage writes its own PATH.
        assert!(script.contains("'/nix/store/ghi-coreutils/bin/mkdir' -p \"$sbx_db\""));
        for bare in ["mkdir ", "grep ", "cat "] {
            assert!(
                !script.contains(bare),
                "{bare} is run by name, which the cage's PATH decides: {script}"
            );
        }
        // `-N` only when the db is absent, and every certutil step reads /dev/null so an
        // existing-db confirmation prompt can never hang a tty-less launch (the bug this guards).
        assert!(script.contains("[ -f \"$sbx_db/cert9.db\" ] ||"));
        assert_eq!(script.matches("</dev/null").count(), 3);
        assert!(
            script
                .trim_end()
                .ends_with(crate::sandbox::binds::EXEC_COMMAND)
        );
        // the label, then the command verbatim after it (positional, never in the script)
        assert_eq!(out[3], OsString::from("sbx-ca-trust"));
        assert_eq!(out[4], OsString::from("demo-app"));
        assert_eq!(out[5], OsString::from("--no-sandbox"));
        // the command tokens never leak into the script text
        assert!(!script.contains("demo-app"));
    }
}

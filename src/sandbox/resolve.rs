//! The shared **resolve-command** machinery: run a trusted profile's `resolve = [argv]` command in a
//! hermetic cage and return the download URL it prints, for a prebuilt-binary backend whose upstream
//! URL is version-stamped with no stable `latest` alias.
//!
//! A `tarball:resolve` / `deb:resolve` package embeds a command (e.g. a `curl … | grep … | sed …`
//! pipeline over a vendor version API) that prints the *current* download URL on stdout; sbx runs it,
//! validates the URL, and pins its content hash. `sbx upgrade` re-runs it and rolls forward; a warm
//! launch reuses the pin **without** re-running it (the offline invariant). This module owns the part
//! that is backend-agnostic — the least-privilege cage the command runs in and the URL capture — while
//! each backend supplies its own URL validator (`.tar.gz` vs `.deb`) and builds the resolved URL its
//! own way.

use super::spec::{Mount, NetPolicy, SandboxSpec};
use crate::store::Layout;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// The cage's scratch directory (also `HOME`): a private tmpfs, so a resolve command that writes a
/// temp file has somewhere ephemeral without any host path.
const RESOLVE_HOME: &str = "/tmp";
/// Where sbx's CA bundle is bound, and what the command's TLS clients are pointed at.
const RESOLVE_CA_DEST: &str = "/etc/ssl/certs/ca-bundle.crt";

/// The least-privilege sandbox a `resolve` command runs in: a hermetic bubblewrap cage carrying sbx's
/// base userland (never the host `/usr`), so the command is portable by construction — it sees exactly
/// the shell, coreutils and the curated base tools ([`super::fhs`] is the single source of truth for
/// that set) plus whatever `nix:` tools the app declared (their bins on `PATH`), and a command
/// reaching for a tool that is not there fails cleanly rather than silently depending on the host.
pub(crate) struct ResolveCage<'a> {
    /// The bubblewrap engine to exec.
    pub(crate) bwrap: &'a Path,
    /// The host-side physical path of sbx's store, bound read-only at `/nix`.
    pub(crate) store_src: PathBuf,
    /// The base shell (a logical `/nix/store/…/bin/bash`), symlinked to `/bin/sh`.
    pub(crate) shell_bin: &'a Path,
    /// The host-side physical path of sbx's CA bundle, bound so the command's HTTPS is hermetic.
    pub(crate) ca_bundle: &'a Path,
    /// The `PATH` bin directories (logical store paths): sbx's base tools plus the **project's**
    /// baseline `[packages]` `nix:`/`flake:` bins, so a resolve command can use a tool the base does
    /// not carry by declaring it (e.g. `yq = "nix:yq-go"`).
    ///
    /// Narrower than what a launch puts on `PATH`, and deliberately: the mise `nix:` tools, the
    /// direct prebuilt bins and any app overlay are not here, because assembling them means
    /// provisioning them, which is the expensive half of a launch and not something `sbx upgrade`
    /// should do for every resolver reference. A resolve command that reaches for one of those
    /// fails at upgrade — loudly, one `re-resolve failed` line per package — while launches keep
    /// working off the pin already recorded.
    pub(crate) bins: Vec<PathBuf>,
    /// The resource ceilings this cage runs under. The command is a profile's own, arbitrary and
    /// running on the shared network, so it is bounded like every other cage that runs code sbx did
    /// not write; the caller supplies the configuration's ceilings, since it is the one that loaded
    /// them.
    pub(crate) limits: &'a crate::sandbox::cgroup::Limits,
    /// The name slug the cage is known by, extended with this cage's own role. It is the project's
    /// or app's, so a resolve command shows up under whatever it is resolving for.
    pub(crate) slug: &'a str,
}

/// The owning counterpart of [`ResolveCage`], for `sbx upgrade`. A [`ResolveCage`] borrows its
/// engine, shell and CA bundle, so something must hold them for the whole upgrade; this is that
/// something. Every prebuilt backend needs the identical set, so it is assembled once here rather
/// than three times.
pub(crate) struct UpgradeCage {
    bwrap: PathBuf,
    store_src: PathBuf,
    shell_bin: PathBuf,
    ca_bundle: PathBuf,
    bins: Vec<PathBuf>,
    limits: crate::sandbox::cgroup::Limits,
    slug: String,
}

impl UpgradeCage {
    /// Assemble the resolver sandbox for `sbx upgrade`: the same hermetic base userland a launch
    /// gives a resolve command, plus the project's baseline `[packages]` bins. Not the launch cage's
    /// whole `PATH` — see [`ResolveCage::bins`] for what is left out and why. What could not be
    /// prepared is the error: an engine, a lock, a channel, the base tools. The caller reports each
    /// resolver reference as failed for that reason rather than silently frozen.
    ///
    /// Under [`crate::sandbox::RollMode::DryRun`] the baseline packages are not provisioned, since
    /// that can build or download them; a resolve command then has the base tools alone. The caller
    /// builds no cage at all where resolving the channels would first pin one.
    pub(crate) fn build(
        nix: &Path,
        layout: &Layout,
        project: &Path,
        cfg: &crate::config::Resolved,
        mode: crate::sandbox::RollMode,
    ) -> io::Result<Self> {
        let bwrap = crate::store::try_resolve_bwrap(Some(layout))
            .map_err(|miss| io::Error::other(miss.clause("bubblewrap (the sandbox engine)")))?
            .path;
        // The project's channel, never an app's, and the reason is the CAGE rather than the roll.
        // `sbx upgrade --app` does narrow the prebuilt backends now, so an app's lock exists and
        // could be resolved against — but what runs in here is a resolver command asking a vendor
        // for a URL, under base tools and a shared network. Nothing it does depends on which
        // revision built its `curl`, so binding it to the named app's lock would buy a cage per app
        // and change no answer. A resolver command runs against the same base its project does.
        let nixpkgs = super::launch::effective_lock_target(project, layout, cfg, None)?
            .resolve(nix, layout)?;
        let engine_ref = crate::store::resolve_engine_ref(
            nix,
            layout,
            cfg.mise_engine.as_deref(),
            cfg.nixpkgs_global.as_deref(),
        )?;
        let userland = super::fhs::resolve_userland(nix, layout, &nixpkgs, &engine_ref)?;
        let mut bins = userland.bin_paths.clone();
        // The project's baseline `[packages]` bins, so a resolve command using e.g. `jq` finds it
        // here as it does at launch. Best-effort — the base tools are always present regardless.
        // This is the baseline layer only; `cfg.apps` is not walked and the mise/prebuilt layers are
        // not provisioned, so the set is narrower than a launch's.
        if mode.applies()
            && let Ok(p) =
                super::packages::provision(nix, layout, project, None, &nixpkgs, &cfg.packages)
        {
            bins.extend(p.bins);
        }
        Ok(UpgradeCage {
            bwrap,
            store_src: crate::store::physical_path(layout, Path::new("/nix")),
            shell_bin: userland.shell_bin.clone(),
            ca_bundle: userland.ca_bundle_src,
            bins,
            // The same ceilings a launch of this project would run under: a roll runs the project's
            // resolve commands, so it is the project's configuration that says how much they may
            // consume. There is no app here for the same reason there is no app lock above.
            limits: cfg.limits.clone(),
            slug: super::naming::cage_slug(None, project),
        })
    }

    /// Lend the borrowed cage a resolve command runs in, valid for as long as this value lives.
    pub(crate) fn as_cage(&self) -> ResolveCage<'_> {
        ResolveCage {
            bwrap: self.bwrap.as_path(),
            store_src: self.store_src.clone(),
            shell_bin: self.shell_bin.as_path(),
            ca_bundle: self.ca_bundle.as_path(),
            bins: self.bins.clone(),
            limits: &self.limits,
            slug: &self.slug,
        }
    }
}

/// Build the sandbox spec for one resolve-command run. Pure (the cage inputs in, a [`SandboxSpec`]
/// out), so the bind/env/network shape is testable without launching bubblewrap.
fn resolve_cage_spec(
    cage: &ResolveCage,
    command: &[String],
) -> Result<SandboxSpec, super::spec::SpecError> {
    let mounts = vec![
        // sbx's store, read-only — the base tools and any `nix:` tool resolve their libraries here.
        Mount::RoBind {
            src: cage.store_src.clone(),
            dest: PathBuf::from("/nix"),
        },
        // `/bin/sh` for a `["sh", "-c", …]` command; `/bin` joins PATH below so bare `sh` resolves.
        Mount::Symlink {
            target: cage.shell_bin.to_path_buf(),
            dest: PathBuf::from("/bin/sh"),
        },
        Mount::Proc {
            dest: PathBuf::from("/proc"),
        },
        Mount::Dev {
            dest: PathBuf::from("/dev"),
        },
        Mount::Tmpfs {
            dest: PathBuf::from(RESOLVE_HOME),
        },
        // Host DNS so the command can resolve the vendor API host; `try`, so a host missing one does
        // not fail the run (it fails closed inside if it genuinely needs what is absent).
        Mount::RoBindTry {
            src: PathBuf::from("/etc/resolv.conf"),
            dest: PathBuf::from("/etc/resolv.conf"),
        },
        Mount::RoBindTry {
            src: PathBuf::from("/etc/nsswitch.conf"),
            dest: PathBuf::from("/etc/nsswitch.conf"),
        },
        Mount::RoBindTry {
            src: PathBuf::from("/etc/hosts"),
            dest: PathBuf::from("/etc/hosts"),
        },
        // sbx's own CA bundle (not the host's), so the command's HTTPS trust is hermetic.
        Mount::RoBind {
            src: cage.ca_bundle.to_path_buf(),
            dest: PathBuf::from(RESOLVE_CA_DEST),
        },
    ];

    // PATH: `/bin` (the `sh` symlink) first, then the base tools + the app's `nix:` bins.
    let mut path = String::from("/bin");
    for dir in &cage.bins {
        path.push(':');
        path.push_str(&dir.to_string_lossy());
    }
    let env = vec![
        ("HOME".to_string(), RESOLVE_HOME.to_string()),
        ("PATH".to_string(), path),
        ("SSL_CERT_FILE".to_string(), RESOLVE_CA_DEST.to_string()),
        ("CURL_CA_BUNDLE".to_string(), RESOLVE_CA_DEST.to_string()),
    ];

    SandboxSpec::new(
        PathBuf::from(RESOLVE_HOME),
        mounts,
        env,
        // Shared network: the resolver must reach the vendor version API. It is trusted (a trusted
        // profile), sandboxed (no host FS, no secrets), and its printed URL is validated — the same
        // posture a network-granted secret-resolver plugin runs under.
        NetPolicy::Shared,
        command.iter().map(OsString::from).collect(),
    )
    .map(|s| s.with_cage_slug(format!("{}-resolve", cage.slug)))
}

/// Run a `resolve` command in its hermetic cage and return the validated download URL it prints. Fails
/// closed: a non-zero exit reports the command's **stderr** as one line ([`explained`]) and
/// never its stdout; empty output, non-UTF-8 output, or output that `validate` rejects is a hard
/// error. `validate` is the backend's URL check (so an arbitrary command still cannot point sbx at
/// a non-`https` or shell/nix-injecting source) and `kind` names the expected shape (e.g.
/// `` `.tar.gz` `` / `` `.deb` ``) in the error message.
///
/// `allow_insecure_http` is the launch's resolved posture, handed to `validate` so this URL — which
/// the command chose, and which therefore never passed through config validation — is judged by the
/// same rule a declared locator is. Without it the two would answer differently on the same value.
pub(crate) fn resolve_url(
    cage: &ResolveCage,
    name: &str,
    command: &[String],
    validate: fn(&str, bool) -> bool,
    allow_insecure_http: bool,
    kind: &str,
) -> io::Result<String> {
    let spec = resolve_cage_spec(cage, command).map_err(|e| {
        io::Error::other(format!(
            "cannot build the resolve sandbox for `{name}`: {e:?}"
        ))
    })?;
    // Through the shared launch command rather than by composing an argv here: that is what carries
    // the mandatory seccomp filters and the resource scope this cage is bounded by, and the
    // descriptors the composed list names (the filters and the cage's environment), which the
    // command holds and hands to its exec.
    let mut command = super::launch::cage_command(cage.bwrap, &spec, cage.limits)?.into_command();
    // Bounded like every other host-side step: the command is a profile's own — typically a `curl`
    // over a vendor API with no deadline of its own — and a plain `output()` waits as long as the
    // far end keeps the connection open without sending, which would hang the launch (and
    // `sbx upgrade`, which re-runs every resolver) with nothing to report. The window is the one
    // [`super::resolver::HOST_RESOLUTION_DEADLINE`] draws for a resolution that runs a program sbx
    // did not write against a link it knows nothing about, and the wait ends whatever still holds
    // the pipe.
    let out = match super::resolver::output_within(
        &mut command,
        super::resolver::HOST_RESOLUTION_DEADLINE,
        &format!("the `{name}` resolve command"),
    ) {
        Ok(out) => out,
        // The timeout already names the command and what happened to it; a spawn failure does not.
        Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(e),
        Err(e) => {
            return Err(io::Error::other(format!(
                "could not run the `{name}` resolve command: {e}"
            )));
        }
    };
    if !out.status.success() {
        let failed = format!("the `{name}` resolve command failed");
        return Err(explained(&failed, &out.stderr));
    }
    // A command that ends on a pipeline succeeds as its last program does, so a `curl` that got no
    // answer leaves an exit status of zero, no address, and its reason on stderr.
    validate_download_url(name, out.stdout, validate, allow_insecure_http, kind)
        .map_err(|refused| explained(&refused.to_string(), &out.stderr))
}

/// The error saying that `what` happened to a `resolve` command, with what the command gave as the
/// reason. Its stderr is a profile's command talking about a vendor's answer, so it goes through
/// [`super::resolver::one_line`]: whole, on the one line a terminal shows as written. Pure, so it
/// is testable without bubblewrap.
fn explained(what: &str, stderr: &[u8]) -> io::Error {
    let detail = super::resolver::one_line(stderr);
    io::Error::other(if detail.is_empty() {
        what.to_string()
    } else {
        format!("{what}: {detail}")
    })
}

/// Validate a resolve command's captured stdout as a download URL: valid UTF-8, non-empty after
/// trimming, and accepted by the backend's `validate` (so an arbitrary command cannot point sbx at a
/// non-`https` or injecting source). Pure over the raw bytes, so it is testable without bubblewrap.
///
/// A URL the validator refuses is quoted in the refusal the way the command's stderr is
/// ([`super::resolver::one_line_detail`]): on one line, bounded. It is text that failed the check,
/// carried from a vendor's answer, and may hold a line break, a terminal sequence, or the whole of a
/// page the command printed in place of a URL.
fn validate_download_url(
    name: &str,
    stdout: Vec<u8>,
    validate: fn(&str, bool) -> bool,
    allow_insecure_http: bool,
    kind: &str,
) -> io::Result<String> {
    let url = String::from_utf8(stdout)
        .map_err(|_| {
            io::Error::other(format!(
                "the `{name}` resolve command printed non-UTF-8 output"
            ))
        })?
        .trim()
        .to_string();
    if url.is_empty() {
        return Err(io::Error::other(format!(
            "the `{name}` resolve command printed no download URL"
        )));
    }
    if !validate(&url, allow_insecure_http) {
        return Err(io::Error::other(format!(
            "the `{name}` resolve command printed a URL that is not a valid {kind} source: {}",
            super::resolver::one_line_detail(url.as_bytes())
        )));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed `resolve` command is reported with all of its stderr, on one line nothing in it
    /// can drive or reorder, and a stderr that folds to nothing adds nothing.
    #[test]
    fn a_failed_resolve_command_is_reported_as_one_line_that_drives_nothing() {
        use crate::testutil::{HOSTILE_STDERR, HOSTILE_STDERR_SHOWN};
        assert_eq!(
            explained("the `tool` resolve command failed", HOSTILE_STDERR).to_string(),
            format!("the `tool` resolve command failed: {HOSTILE_STDERR_SHOWN}")
        );
        assert_eq!(
            explained("the `tool` resolve command failed", b" \n\x1b\n").to_string(),
            "the `tool` resolve command failed"
        );
    }

    fn a_cage<'a>(store: &Path, shell: &'a Path, ca: &'a Path, bins: &[&str]) -> ResolveCage<'a> {
        ResolveCage {
            // The spec is built purely (no exec), so this path is never run.
            bwrap: Path::new("/run/bwrap"),
            store_src: store.to_path_buf(),
            shell_bin: shell,
            ca_bundle: ca,
            bins: bins.iter().map(PathBuf::from).collect(),
            limits: &INERT_LIMITS,
            slug: "demo-app",
        }
    }

    /// What the resolve command `probe` gives when `bwrap`, a stand-in, answers in the place of its
    /// cage.
    fn resolved_under(bwrap: &Path, limits: &crate::sandbox::cgroup::Limits) -> io::Result<String> {
        resolved_as(bwrap, limits, |_, _| true)
    }

    /// [`resolved_under`], for a backend that takes the addresses `validate` does.
    fn resolved_as(
        bwrap: &Path,
        limits: &crate::sandbox::cgroup::Limits,
        validate: fn(&str, bool) -> bool,
    ) -> io::Result<String> {
        let cage = ResolveCage {
            bwrap,
            store_src: PathBuf::from("/data/store/nix"),
            shell_bin: Path::new("/nix/store/abc-bash/bin/bash"),
            ca_bundle: Path::new("/data/store/ca-bundle.crt"),
            bins: Vec::new(),
            limits,
            slug: "demo-app",
        };
        let command = vec!["sh".to_string(), "-c".to_string(), "true".to_string()];
        resolve_url(&cage, "probe", &command, validate, false, "`.tar.gz`")
    }

    /// The default ceilings, which is what a configuration declaring no `[limits]` resolves to.
    static INERT_LIMITS: crate::sandbox::cgroup::Limits = crate::sandbox::cgroup::Limits {
        memory_high: None,
        memory_max: None,
        tasks_max: None,
    };

    fn contains_pair(argv: &[OsString], flag: &str, first: &str) -> bool {
        argv.windows(2).any(|w| w[0] == flag && w[1] == first)
    }
    fn contains_setenv(argv: &[OsString], key: &str, val: &str) -> bool {
        argv.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == key && w[2] == val)
    }

    #[test]
    fn the_resolve_cage_is_hermetic_networked_and_runs_the_command_as_argv() {
        let cage = a_cage(
            Path::new("/data/store/nix"),
            Path::new("/nix/store/abc-bash/bin/bash"),
            Path::new("/data/store/nix/store/def-cacert/etc/ssl/certs/ca-bundle.crt"),
            &["/nix/store/ghi-curl/bin"],
        );
        let command = vec!["sh".to_string(), "-c".to_string(), "curl -s x".to_string()];
        let spec = resolve_cage_spec(&cage, &command).expect("valid spec");
        let argv = super::super::argv::to_argv(&spec);
        // The cage's variables travel on a descriptor, not in the world-readable argument list.
        let env = super::super::argv::env_args(&spec);

        // sbx's store is bound at /nix (hermetic — never the host /usr), /bin/sh points at the base bash
        assert!(contains_pair(&argv, "--ro-bind", "/data/store/nix"));
        assert!(contains_pair(
            &argv,
            "--symlink",
            "/nix/store/abc-bash/bin/bash"
        ));
        // the network is SHARED (the resolver must reach the vendor API) — no empty netns
        assert!(!argv.iter().any(|a| a == "--unshare-net"), "{argv:?}");
        // sbx's own CA bundle is bound and pointed at (hermetic TLS, not the host store)
        assert!(contains_pair(
            &argv,
            "--ro-bind",
            "/data/store/nix/store/def-cacert/etc/ssl/certs/ca-bundle.crt"
        ));
        assert!(contains_setenv(
            &env,
            "SSL_CERT_FILE",
            "/etc/ssl/certs/ca-bundle.crt"
        ));
        // PATH is /bin (for the sh symlink) plus the app's nix: bins (so `jq = "nix:jq"` reaches it)
        assert!(contains_setenv(
            &env,
            "PATH",
            "/bin:/nix/store/ghi-curl/bin"
        ));
        assert!(
            !argv.iter().any(|a| a == "--setenv"),
            "no variable may reach the argument list: {argv:?}"
        );
        // the command is passed verbatim as the argv after `--`
        let dashes = argv
            .iter()
            .position(|a| a == "--")
            .unwrap_or_else(|| panic!("the command follows a `--`: {argv:?}"));
        assert_eq!(
            &argv[dashes + 1..],
            &[
                OsString::from("sh"),
                OsString::from("-c"),
                OsString::from("curl -s x"),
            ]
        );
    }

    #[test]
    fn validate_download_url_enforces_utf8_nonempty_and_the_backend_validator() {
        // The backend supplies the URL shape; here a stand-in `.tar.gz` validator (https + `.tar.gz`).
        fn is_targz(u: &str, allow_insecure_http: bool) -> bool {
            (u.starts_with("https://") || (allow_insecure_http && u.starts_with("http://")))
                && u.ends_with(".tar.gz")
        }
        // a valid URL passes (trimmed of the trailing newline a command prints)
        let ok = validate_download_url(
            "app",
            b"https://e/App.tar.gz\n".to_vec(),
            is_targz,
            false,
            "x",
        )
        .unwrap();
        assert_eq!(ok, "https://e/App.tar.gz");
        // Bytes that are not UTF-8 are refused, whatever reading them as best one can would give.
        let unread = b"https://e/\xff.tar.gz".to_vec();
        let why = validate_download_url("app", unread, is_targz, false, "x").unwrap_err();
        assert_eq!(
            why.to_string(),
            "the `app` resolve command printed non-UTF-8 output"
        );
        // empty output, a validator-rejected URL, and a plaintext/non-URL are each fail-closed
        assert!(validate_download_url("app", b"  \n".to_vec(), is_targz, false, "x").is_err());
        assert!(
            validate_download_url("app", b"https://e/app.zip".to_vec(), is_targz, false, "x")
                .is_err()
        );
        assert!(validate_download_url("app", b"not-a-url".to_vec(), is_targz, false, "x").is_err());
        // a non-https (injecting/plaintext) URL is refused before any fetch
        assert!(
            validate_download_url("app", b"http://e/App.tar.gz".to_vec(), is_targz, false, "x")
                .is_err()
        );
        // ...and admitted only under the launch's `allow_insecure_http`, which is the point of
        // carrying it here: this URL was chosen by the resolve command, so it never passed through
        // config validation, and it has to get the same answer a declared locator would get. The
        // `false` arm above and this one are the same call differing in that one bit.
        assert_eq!(
            validate_download_url(
                "app",
                b"http://e/App.tar.gz\n".to_vec(),
                is_targz,
                true,
                "x"
            )
            .unwrap(),
            "http://e/App.tar.gz"
        );
        // The opt-in widens the scheme and nothing else: the shape check still refuses.
        assert!(
            validate_download_url("app", b"http://e/app.zip".to_vec(), is_targz, true, "x")
                .is_err()
        );
    }

    /// A URL the validator refuses is quoted on one line, bounded, with nothing a terminal acts
    /// on: a line break in it, a terminal sequence or a page's worth of text printed in place of a
    /// URL does not reach the launching terminal as it came. Each shape is checked on its own, and
    /// every refusal that carries one through is named.
    #[test]
    fn a_refused_url_is_quoted_on_one_bounded_line() {
        let refuse = |_: &str, _: bool| false;
        let long = format!("https://e/{}", "a".repeat(4096));
        let mut leaked = Vec::new();
        for (what, printed) in [
            ("a line break", "https://e/a\nsbx: note: forged".to_string()),
            ("an escape", "https://e/a\x1b[2Jb".to_string()),
            ("a page", long),
        ] {
            let why = validate_download_url("app", printed.into_bytes(), refuse, false, "x")
                .expect_err("the validator refuses")
                .to_string();
            if why.contains('\n') || why.contains('\x1b') || why.chars().count() > 400 {
                leaked.push(format!("{what}: {why:?}"));
            }
        }
        assert!(leaked.is_empty(), "{leaked:?}");
    }

    #[test]
    fn a_resolve_cage_carries_the_mandatory_seccomp_filters() {
        // The command a backend's `resolve` step runs is arbitrary and comes from a trusted layer,
        // which makes the filters no less mandatory here than on a session. The argument list
        // bubblewrap is handed is what decides it, so it is read back from a stand-in that records
        // it and answers with a URL the caller accepts.
        let tmp = crate::testutil::TmpDir::new();
        let dump = tmp.join("argv.txt");
        let fake = tmp.join("fake-bwrap");
        let body = format!(
            "printf '%s\\n' \"$@\" > {}\necho https://example.com/x.tar.gz\n",
            crate::testutil::sh_word(&dump)
        );
        crate::testutil::write_script(&fake, &body);
        let url = resolved_under(&fake, &INERT_LIMITS).expect("the recorded cage answers");
        assert_eq!(url, "https://example.com/x.tar.gz");

        let argv = std::fs::read_to_string(&dump).unwrap();
        assert!(
            argv.lines().any(|l| l == "--add-seccomp-fd"),
            "a resolve cage is handed no seccomp filter: {argv}"
        );
    }

    /// A command that fails has given no address, one it printed before it failed included.
    #[test]
    fn an_address_printed_by_a_command_that_fails_is_not_taken() {
        let tmp = crate::testutil::TmpDir::new();
        let fake = tmp.join("fake-bwrap");
        let body = "echo https://example.com/x.tar.gz\necho 'no release' >&2\nexit 1\n";
        crate::testutil::write_script(&fake, body);
        let why = resolved_under(&fake, &INERT_LIMITS).expect_err("the command failed");
        assert_eq!(
            why.to_string(),
            "the `probe` resolve command failed: no release"
        );
    }

    /// A command that succeeds and gives no address to take is refused with the reason it gave: a
    /// pipeline ends as its last program does, so a `curl` that got no answer is heard on stderr
    /// alone.
    #[test]
    fn a_command_that_gives_no_address_is_refused_with_the_reason_it_gave() {
        let tmp = crate::testutil::TmpDir::new();
        let fake = tmp.join("fake-bwrap");
        let refusal = |printed: &str| {
            let body = format!("{printed}\necho 'curl: (22) error: 403' >&2\n");
            crate::testutil::write_script(&fake, &body);
            resolved_as(&fake, &INERT_LIMITS, |url, _| url.ends_with(".tar.gz"))
                .expect_err("no address was given")
                .to_string()
        };
        assert_eq!(
            refusal(""),
            "the `probe` resolve command printed no download URL: curl: (22) error: 403"
        );
        assert_eq!(
            refusal("echo https://example.com/x.zip"),
            "the `probe` resolve command printed a URL that is not a valid `.tar.gz` source: \
             https://example.com/x.zip: curl: (22) error: 403"
        );
    }

    /// A resolve command runs inside sbx's own resource scope.
    ///
    /// The command is a profile's, not sbx's, and it runs on the shared network with whatever the
    /// project's tools give it: a runaway there is bounded the way a runaway in a session is. Read
    /// from inside the cage rather than off the command line, so what is asserted is the control
    /// group the process actually landed in.
    #[test]
    fn a_resolve_cage_runs_inside_the_resource_limit_scope() {
        let tmp = crate::testutil::TmpDir::new();
        let seen = tmp.join("cgroup.txt");
        let fake = tmp.join("fake-bwrap");
        // The stand-in also answers with a URL, or the caller fails before there is anything to
        // read back.
        let body = format!(
            "cat /proc/self/cgroup > {}\necho https://example.com/x.tar.gz\n",
            crate::testutil::sh_word(&seen)
        );
        crate::testutil::write_script(&fake, &body);

        // Whether this host can carry a scope at all is the launch path's own decision, taken
        // against the same ceilings the cage will run under: where it applies none there is nothing
        // to assert, and saying so is not the same as passing.
        let limits = crate::sandbox::cgroup::Limits::default();
        let (wrapper, _) = crate::sandbox::cgroup::wrap(&fake, Vec::new(), &limits, "probe");
        if wrapper == fake {
            skip_incapable!(
                "skipping the resolve scope check: this host applies no resource limits"
            );
            return;
        }

        resolved_under(&fake, &limits).expect("the recorded cage answers");

        let cgroup = std::fs::read_to_string(&seen).unwrap();
        let unit = format!("-{}.scope", std::process::id());
        assert!(
            cgroup.contains("sbx-demo-app-resolve-") && cgroup.contains(&unit),
            "a resolve cage runs outside sbx's own resource scope: {cgroup}"
        );
    }
}

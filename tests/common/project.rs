//! One project under test, and the redirected homes a verb reads around it.
//!
//! The suites that drive the host-side verbs do it one way: a temporary working directory, the
//! three XDG bases pointed away from the developer's own, the locale pinned, and an `sbx` spawned
//! with all of them applied, from inside the project or outside it. One copy of that per suite
//! would drift.
//!
//! The redirection is the point, not a convenience: a suite that misses one of the three bases
//! reads the developer's real global config, trust store or app homes, and then passes or fails on
//! what is installed on that machine.
//!
//! Only the part every suite shares lives here. A suite's own staging — a fabricated project tree,
//! a plugin directory, a mise install — is its own business, and it adds those as further methods
//! on this type: the module is compiled into each test binary rather than linked, so `Project` is
//! a local type there and an inherent `impl` is the natural place for them.

use super::fixture::TmpDir;

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

/// A project directory plus the three XDG bases a launch resolves against.
pub struct Project {
    /// The working directory: `.sbx.toml`, `.mise.toml`, and whatever else a test stages.
    pub proj: TmpDir,
    /// `XDG_CONFIG_HOME` — the global `sbx.toml` and the imported app profiles under `sbx/apps/`.
    pub config_home: TmpDir,
    /// `XDG_STATE_HOME` — the trust store.
    pub state_home: TmpDir,
    /// `XDG_DATA_HOME` — per-project runtime trees, app homes, plugins, sessions, gcroots.
    pub data_home: TmpDir,
    /// Created on first call to [`Project::scratch`], since most suites never ask for one.
    scratch: OnceLock<TmpDir>,
    /// The label the four directories carry, kept for the scratch directory made later.
    tag: String,
}

impl Project {
    /// Four fresh directories, each labelled `tag` so a leftover names the suite that left it. The
    /// scratch directory, made on demand, carries the same label.
    pub fn new(tag: &str) -> Self {
        Project {
            proj: TmpDir::new(tag),
            config_home: TmpDir::new(tag),
            state_home: TmpDir::new(tag),
            data_home: TmpDir::new(tag),
            scratch: OnceLock::new(),
            tag: tag.to_owned(),
        }
    }

    /// An `sbx` invocation from `dir`, with the three homes redirected.
    ///
    /// The locale, the data directory and the host's git are held as
    /// [`super::pin_inherited_environment`] says.
    pub fn cmd_in(&self, dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbx"));
        cmd.args(args)
            .current_dir(dir)
            .env("XDG_CONFIG_HOME", self.config_home.path())
            .env("XDG_STATE_HOME", self.state_home.path())
            .env("XDG_DATA_HOME", self.data_home.path());
        super::pin_inherited_environment(&mut cmd);
        cmd
    }

    /// An `sbx` invocation from the project directory.
    pub fn cmd(&self, args: &[&str]) -> Command {
        self.cmd_in(self.proj.path(), args)
    }

    /// Run `sbx <args>` from `dir` to completion.
    ///
    /// The project config lives in `proj`, so running from anywhere else is running with no project
    /// config at all — which is what a user does whenever they launch a global app from outside a
    /// project, and the only way to ask what changes when just the working directory does.
    pub fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        self.cmd_in(dir, args).output().expect("spawn sbx")
    }

    /// Run `sbx <args>` from the project directory to completion.
    pub fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().expect("spawn sbx")
    }

    /// Run `sbx <args>` from the project directory to completion, asserted to have succeeded: an
    /// assertion on what the verb printed then reads the output of a run that did what it was asked.
    /// See [`super::output_ok`].
    #[track_caller]
    pub fn run_ok(&self, args: &[&str]) -> Output {
        super::output_ok(&mut self.cmd(args))
    }

    /// Run `sbx <args> <path> <rest>` from the project directory to completion, `path` passed as
    /// the OS string it is.
    ///
    /// A fixture path starts at the fixture root, which comes from the environment and may hold
    /// bytes outside UTF-8. Whether the verb accepts such a path is the test's question; turning it
    /// into a `&str` for [`Project::run`] would fail the test before the verb ever saw it.
    pub fn run_with_path(&self, args: &[&str], path: &Path, rest: &[&str]) -> Output {
        self.cmd(args)
            .arg(path)
            .args(rest)
            .output()
            .expect("spawn sbx")
    }

    /// A directory outside the project, for the trees a test binds or installs *from*.
    ///
    /// Outside on purpose: an install that is meant to copy its source in has to be given a source
    /// the destination does not already contain, or the test proves nothing.
    pub fn scratch(&self) -> &Path {
        self.scratch.get_or_init(|| TmpDir::new(&self.tag)).path()
    }

    /// Write the global `<config>/sbx/sbx.toml`.
    pub fn write_global(&self, body: &str) {
        let dir = self.config_home.path().join("sbx");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sbx.toml"), body).unwrap();
    }

    /// Read the global config back, or the empty string when nothing has written it — the shape a
    /// test wants when asking what a management verb merged into it.
    ///
    /// Only an absent file reads as empty. One that is there and cannot be read — a directory in
    /// its place, bytes that are not UTF-8 — fails the test at the line that asked, since the empty
    /// string would satisfy an assertion that a verb left the global config alone.
    #[track_caller]
    pub fn global_config(&self) -> String {
        let path = self.global_path();
        match std::fs::read_to_string(&path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => panic!("the global config {}: {e}", path.display()),
        }
    }

    /// Where the global `sbx.toml` is, whether or not it is there.
    pub fn global_path(&self) -> PathBuf {
        self.config_home.path().join("sbx/sbx.toml")
    }

    /// Write the project's `.sbx.toml`.
    pub fn write_project(&self, body: &str) {
        std::fs::write(self.proj.path().join(".sbx.toml"), body).unwrap();
    }

    /// The project's tree in the data directory, under the name sbx gives it.
    pub fn tree(&self) -> PathBuf {
        let project = std::fs::canonicalize(self.proj.path()).unwrap();
        let projects = self.data_home.path().join("sbx/projects");
        projects.join(project_id(&project))
    }

    /// Say that the tree `id` of the data directory is this project's, as a launch in it does, and
    /// hand that tree back.
    pub fn own_tree(&self, id: &str) -> PathBuf {
        let tree = self.data_home.path().join("sbx/projects").join(id);
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join("project"),
            self.proj.path().as_os_str().as_bytes(),
        )
        .unwrap();
        tree
    }

    /// Put a plain file where the registry of sessions belongs, whatever it held, so that listing
    /// it answers `ENOTDIR`.
    ///
    /// That is neither of the two states a listing absorbs: a missing directory means no sessions,
    /// and a single unreadable record is skipped so one bad entry cannot blank the answer. What is
    /// left is a verb that cannot know which sessions are live.
    pub fn break_the_registry(&self) {
        let sessions = self.data_home.path().join("sbx/sessions");
        std::fs::create_dir_all(sessions.parent().unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&sessions);
        std::fs::write(&sessions, b"not a directory").unwrap();
    }

    /// Write an imported app profile at [`Project::profile_path`] — the artifact `sbx app import`
    /// produces, trusted by its location beside the global config. A global app exists only as a
    /// profile file; an inline `[app.<name>]` in `sbx.toml` is refused, so every test that needs
    /// one routes through here.
    pub fn write_profile(&self, name: &str, body: &str) {
        let path = self.profile_path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// Where `sbx app import` places the profile for `name`.
    pub fn profile_path(&self, name: &str) -> PathBuf {
        self.config_home
            .path()
            .join(format!("sbx/apps/{name}.toml"))
    }

    /// Write a bundle at [`Project::bundle_path`] — the artifact `sbx bundle import` produces,
    /// trusted by its location beside the global config. A bundle exists only as a file; an inline
    /// `[bundle.<name>]` in `sbx.toml` is ignored, so every test that needs one routes through
    /// here.
    pub fn write_bundle(&self, name: &str, body: &str) {
        let path = self.bundle_path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// Where `sbx bundle import` places the bundle for `name`.
    pub fn bundle_path(&self, name: &str) -> PathBuf {
        self.config_home
            .path()
            .join(format!("sbx/bundles/{name}.toml"))
    }

    /// Write an egress group at [`Project::group_path`], from its entries — the artifact
    /// `sbx net groups import` produces. Each entry lands in the `entries` array as the TOML string
    /// that holds it, quoted and escaped by [`super::toml_text`], so a test states them exactly as
    /// an author would, whatever characters they carry.
    pub fn write_group(&self, name: &str, entries: &[&str]) {
        let path = self.group_path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let body = format!(
            "entries = [{}]\n",
            entries
                .iter()
                .map(|e| super::toml_text(e))
                .collect::<Vec<_>>()
                .join(", ")
        );
        std::fs::write(path, body).unwrap();
    }

    /// Where `sbx net groups import` places the group for `name`.
    pub fn group_path(&self, name: &str) -> PathBuf {
        self.config_home
            .path()
            .join(format!("sbx/net-groups/{name}.toml"))
    }
}

/// The name sbx gives the tree of the project at `path`, a canonical path. sbx writes that
/// derivation out itself, so that no release of std moves it: were std's to, the tests that lay a
/// tree out under this name would find the project not known and fail.
pub fn project_id(path: &Path) -> String {
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

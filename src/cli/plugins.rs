//! `sbx plugins <subcommand>`: inspect and manage resolver plugins and the signed plugin stores —
//! `list`/`info`/`verify` (host-level inspection), `install`/`rm`/`upgrade` (place a local plugin
//! directory, remove an installed one, move a store-installed one to what its store lists now), and
//! `store add|publish|update|install|verify|rekey|info|list|rm` (the git-hosted, Ed25519-signed
//! catalogue). The user-facing confirmation renderers it calls
//! (`render_plugin_installed`/`render_store_*`/…) stay at the crate root, shared with the
//! `app`/`config` confirmations and their common test.

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::cli::confirm::{
    render_plugin_installed, render_publish_key_warning, render_published, render_removed,
    render_store_configured, render_store_moves, render_store_needs_key, render_store_rekey_alert,
    render_store_rekeyed, render_store_tofu, render_store_updated, render_store_verified,
};
use crate::plugins::{catalogue, stores};
use crate::{diag, help, layout_or_fail, plugins, store, style};

/// `sbx plugins <subcommand>`: inspect and manage the installed plugins. Host-level, like `doctor`
/// — it reads `<data>/plugins`, not a project's `.sbx.toml`. The inspection verbs, the placement
/// verbs and the whole `store` tree dispatch from here; anything else is named and answered with
/// the page, whose Subcommands list is the surface (no inert stubs).
pub(crate) fn plugins_cmd(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        Some("list") | Some("ls") => {
            let (json, rest) = crate::split_json_flag(&args[1..]);
            match crate::cli::reject_extra(&["plugins", "list"], &rest) {
                Err(code) => code,
                Ok(()) => plugins_list(json),
            }
        }
        Some("info") => {
            let (json, rest) = crate::split_json_flag(&args[1..]);
            match crate::cli::reject_option_as_name(&["plugins", "info"], rest.first()).and_then(
                |()| crate::cli::reject_extra(&["plugins", "info"], rest.get(1..).unwrap_or(&[])),
            ) {
                Err(code) => code,
                Ok(()) => plugins_info(rest.first().and_then(|a| a.to_str()), json),
            }
        }
        Some("install") => {
            match crate::cli::reject_option_as_name(&["plugins", "install"], args.get(1)).and_then(
                |()| {
                    crate::cli::reject_extra(&["plugins", "install"], args.get(2..).unwrap_or(&[]))
                },
            ) {
                Err(code) => code,
                Ok(()) => plugins_install(args.get(1)),
            }
        }
        Some("rm") => plugins_remove(&args[1..]),
        Some("upgrade") => plugins_upgrade(&args[1..]),
        Some("verify") => {
            let (json, rest) = crate::split_json_flag(&args[1..]);
            match crate::cli::reject_option_as_name(&["plugins", "verify"], rest.first()).and_then(
                |()| crate::cli::reject_extra(&["plugins", "verify"], rest.get(1..).unwrap_or(&[])),
            ) {
                Err(code) => code,
                // A name that is not text is refused by name: folded into `None` it would read as
                // "no name given", which this verb answers by verifying every installed plugin —
                // so an unrelated modified tree would report as the named one having changed.
                Ok(()) => match rest.first().map(|a| a.to_str()) {
                    Some(None) => {
                        diag::error("sbx: plugins verify: argument is not valid UTF-8");
                        ExitCode::from(2)
                    }
                    given => plugins_verify(given.flatten(), json),
                },
            }
        }
        Some("store") => plugins_store(&args[1..]),
        // Unknown or no subcommand: name the mistake (if any), then print the full page so its
        // Subcommands list guides, like bare `sbx net`/`sbx config`.
        _ => {
            // The token itself, not its UTF-8 reading: one that has none was typed too, and is
            // named rather than answered as a bare `sbx plugins`.
            if let Some(tok) = args.first() {
                diag::error(&format!("sbx: plugins: unknown subcommand {tok:?}"));
            }
            err!("{}", help::page_usage(&["plugins"]).unwrap_or_default());
            ExitCode::from(2)
        }
    }
}

/// What a caller of [`plugin_args`] asks of a plugin verb.
#[derive(Clone, Copy)]
pub(crate) enum Ask<'a> {
    /// Install the plugin in a directory.
    Install(&'a str),
    /// Install a plugin a store lists.
    Take {
        store: &'a str,
        plugin: &'a str,
    },
    Remove(&'a str),
    /// Bring one plugin, or each, to the build its store lists.
    Upgrade(Option<&'a str>),
    /// Configure a store, or tell the key it ships when it is given nothing to trust it by.
    AddStore {
        name: &'a str,
        url: &'a str,
        trust: Anchor<'a>,
    },
    /// Fetch one store, or each, again.
    UpdateStore(Option<&'a str>),
    /// Confirm the key pinned for a store with one obtained elsewhere.
    ConfirmKey {
        store: &'a str,
        key: &'a str,
    },
    /// Replace the key pinned for a store with one obtained elsewhere. The command asks a terminal
    /// to confirm it, and is told here that the caller did.
    ChangeKey {
        store: &'a str,
        key: &'a str,
    },
    RemoveStore(&'a str),
    /// Sign the plugins of a directory into a store, as revision `rev`, with the key kept in a file.
    Publish {
        dir: &'a str,
        key_file: &'a str,
        rev: u64,
    },
}

/// What a store is to be trusted by when it is added.
#[derive(Clone, Copy)]
pub(crate) enum Anchor<'a> {
    /// Nothing yet: the key it ships is shown, and nothing is configured.
    None,
    /// The key it ships.
    Shipped,
    /// A key obtained elsewhere.
    Key(&'a str),
}

/// The arguments of `sbx` that do what is asked, or what is wrong with a name, a path or a key in
/// it.
///
/// A name is held to the rule of an install name and a key is written out in lower case, never read
/// from a file: neither can be taken for an option or for a path. The verbs still judge what they
/// are given.
pub(crate) fn plugin_args(ask: Ask<'_>) -> Result<Vec<OsString>, String> {
    let named = |name: &'_ str| plugins::validate_install_name(name).map(|()| name.to_string());
    let from = |store: &'_ str| plugins::validate_store_name(store).map(|()| store.to_string());
    let written = |key: &str| {
        let key = key.trim();
        if key.starts_with('@') {
            return Err("a key is given as its 64 hexadecimal characters".to_string());
        }
        stores::parse_pubkey_arg(&key.to_ascii_lowercase()).map(|key| catalogue::to_hex(&key))
    };
    let full = |path: &str, what: &str| {
        let whole = Path::new(path).is_absolute().then(|| path.to_string());
        whole.ok_or_else(|| format!("{what} is named by its full path"))
    };
    let mut line: Vec<String> = Vec::new();
    match ask {
        Ask::Install(dir) => {
            line.extend(["install".into(), full(dir, "the directory of a plugin")?]);
        }
        Ask::Take { store, plugin } => {
            line.extend(["store".into(), "install".into()]);
            line.extend([from(store)?, named(plugin)?]);
        }
        Ask::Remove(plugin) => line.extend(["rm".into(), named(plugin)?]),
        Ask::Upgrade(plugin) => {
            line.push("upgrade".into());
            line.extend(plugin.map(named).transpose()?);
        }
        Ask::AddStore { name, url, trust } => {
            stores::validate_url(url)?;
            if url.starts_with('-') {
                return Err("the store URL begins with a dash".to_string());
            }
            line.extend(["store".into(), "add".into(), "--name".into(), from(name)?]);
            line.extend(["--url".into(), url.into()]);
            match trust {
                Anchor::None => {}
                Anchor::Shipped => line.push("--trust".into()),
                Anchor::Key(key) => line.extend(["--key".into(), written(key)?]),
            }
        }
        Ask::UpdateStore(store) => {
            line.extend(["store".into(), "update".into()]);
            line.extend(store.map(from).transpose()?);
        }
        Ask::ConfirmKey { store, key } => {
            line.extend(["store".into(), "verify".into(), from(store)?]);
            line.extend(["--key".into(), written(key)?]);
        }
        Ask::ChangeKey { store, key } => {
            line.extend(["store".into(), "rekey".into(), from(store)?]);
            line.extend(["--key".into(), written(key)?, "--yes".into()]);
        }
        Ask::RemoveStore(store) => line.extend(["store".into(), "rm".into(), from(store)?]),
        Ask::Publish { dir, key_file, rev } => {
            line.extend(["store".into(), "publish".into()]);
            line.push(full(dir, "the directory of a store")?);
            line.extend(["--key".into(), full(key_file, "the signing key")?]);
            line.extend(["--rev".into(), rev.to_string()]);
        }
    }
    let line = std::iter::once("plugins".into()).chain(line);
    Ok(line.map(OsString::from).collect())
}

/// Resolve the registry of installed resolver plugins from the data directory, or report why it
/// could not be located. Shared by `list` and `info`; the layout is returned alongside so a caller
/// can also read each plugin's recorded origin, and the warnings of the load so it can surface them
/// (why a plugin that was discovered was dropped as malformed, or what one is loaded without).
fn load_plugin_registry() -> Result<(store::Layout, plugins::PluginRegistry, Vec<String>), ExitCode>
{
    let layout = layout_or_fail()?;
    let mut warnings = Vec::new();
    // The quiet form: a scheme conflict is rendered from the registry itself here (naming every
    // claimant and the way out), so relaying it as a warning too would say it twice.
    let registry = plugins::PluginRegistry::load_quiet(&layout.plugins_dir(), &mut warnings);
    Ok((layout, registry, warnings))
}

/// What is installed right now, in the three shapes a store listing has to answer: which install
/// *directories* are taken (and by which origin), which *schemes* are claimed, and which *manifest
/// names* are. All three matter, because an install refuses on each of them — so a listing that
/// knew only about directories would still let a user pick an entry that cannot be installed.
struct InstalledIndex {
    /// Every plugin directory under `<data>/plugins`, keyed by its directory name — the name an
    /// install would take. A directory whose manifest is malformed is included: it holds the name
    /// regardless, so a listing must report it as taken.
    by_name: std::collections::BTreeMap<String, InstalledPlugin>,
    /// Scheme → the directory name claiming it, for the plugins the registry actually resolved.
    by_scheme: std::collections::BTreeMap<String, String>,
    /// Scheme → every directory name claiming it, when more than one does. An ambiguous scheme
    /// resolves to nothing, so it is absent from `by_scheme` — but an install is refused on it all
    /// the same, so a listing that stayed silent here would offer an entry that cannot be placed.
    conflicts: std::collections::BTreeMap<String, Vec<String>>,
    /// Manifest name → the directory name claiming it, for every kind: the name is one namespace
    /// across them, and a resolver claims it besides its scheme. Separate from `by_name` because the
    /// two can differ: an install sbx performed names the directory after the manifest, but a
    /// hand-placed tree may not, and the install checks the manifest name as its own refusal (see
    /// `install_inner`).
    by_plugin_name: std::collections::BTreeMap<String, String>,
    /// Manifest name → every directory name claiming it, when more than one does — the name-side
    /// counterpart of `conflicts`, and refused by an install for the same reason.
    name_conflicts: std::collections::BTreeMap<String, Vec<String>>,
    /// Entry name → what sits there, for an entry of `<data>/plugins` that is no directory: a link,
    /// which discovery names and skips rather than follows, or a file. Neither is a plugin, so no
    /// other index holds it, and yet the install refuses the name it sits under.
    strays: std::collections::BTreeMap<String, &'static str>,
    /// Whether every plugin directory was read. What was not is named by a warning, and an answer
    /// built on the others does not hold of all of them.
    whole: bool,
}

/// How to phrase an installed build the store no longer lists. The *fact* is always the digest
/// difference; the version strings only name it, and only as far as they can be ordered — an
/// unorderable pair says the two differ rather than which is newer, and a republish under the same
/// version string says exactly that.
fn drift_wording(have: &str, listed: &str) -> String {
    if have.is_empty() || listed.is_empty() {
        return "installed, the store lists a different build".to_string();
    }
    let (same, order) = (have == listed, crate::version::version_order(have, listed));
    let (have, listed) = (plugins::shown_version(have), plugins::shown_version(listed));
    if same {
        return format!("installed v{have}, the store lists a different build of v{listed}");
    }
    match order {
        Some(std::cmp::Ordering::Less) => format!("update available: v{have} → v{listed}"),
        Some(std::cmp::Ordering::Greater) => {
            format!("ahead of the store: installed v{have}, listed v{listed}")
        }
        // Equal-but-different strings (`1.0` vs `1.0.0`) are still a different build.
        Some(std::cmp::Ordering::Equal) => {
            format!("installed v{have}, the store lists a different build (v{listed})")
        }
        None => format!("installed v{have}, the store lists v{listed}"),
    }
}

/// What a completed move to the store's build is called, in the past tense.
///
/// The store's listing is what `sbx plugins upgrade` syncs to, and a store may list an *older*
/// build than the one installed: a rollback is a thing a store operator does, and a plugin pinned
/// to a catalogue follows it. The move happens either way, but reporting it as an upgrade would
/// name something that did not happen and would hide the one case worth seeing — a plugin walked
/// back to an earlier version, with whatever that version was missing. The pending side already
/// says "ahead of the store" ([`drift_wording`]); this is the same fact after the fact.
///
/// Anything the versions cannot settle (either side unnamed, unorderable, equal-but-rebuilt) keeps
/// the ordinary word: the digest changed, and nothing says it went backwards.
fn move_verb(have: &str, listed: &str) -> &'static str {
    match crate::version::version_order(have, listed) {
        Some(std::cmp::Ordering::Greater) => "downgraded",
        _ => "upgraded",
    }
}

/// What an upgrade did, as its line says it: the verb, then between what and what.
///
/// `have` is the version of the build that was replaced and `placed` that of the one in its place,
/// each read from its own manifest: the listing the comparison read may have changed by the time
/// the build is placed. `restores` says that comparison found the listed build to be the installed
/// one, whose files had changed.
fn moved_by_an_upgrade(
    have: &str,
    placed: &str,
    restores: bool,
    store: &str,
) -> (&'static str, String) {
    if restores && have == placed {
        return ("put back", format!("the build store '{store}' lists"));
    }
    let between = if have.is_empty() || placed.is_empty() {
        format!("from store '{store}'")
    } else if have == placed {
        format!("to a new build of v{}", plugins::shown_version(placed))
    } else {
        format!(
            "v{} → v{}",
            plugins::shown_version(have),
            plugins::shown_version(placed)
        )
    };
    (move_verb(have, placed), between)
}

/// One installed plugin, as a store listing needs it: where it came from, the version its own
/// manifest declares (absent when the manifest did not load or declares none), and the scheme it
/// is disabled over, if any.
struct InstalledPlugin {
    origin: plugins::origin::Origin,
    version: Option<String>,
    /// The digest recorded when this plugin was placed, when there is one — the installed side of
    /// the comparison against a catalogue's pinned `sha256`.
    digest: Option<String>,
    /// Whether the store it came from is signed by another key now
    /// ([`plugins::origin::Origin::under_another_key`]).
    other_key: bool,
    /// The ambiguous key this plugin claims, when it is one of several claimants — the plugin is
    /// in place but disabled, which a bare `[installed]` marker would hide.
    disabled_over: Option<Contested>,
}

impl InstalledPlugin {
    /// What a listing says of another build than this one, which its store lists as `listed`.
    fn moved_to(&self, listed: &str) -> String {
        let have = self.version.as_deref().unwrap_or("").trim();
        self.and_its_key(drift_wording(have, listed))
    }

    /// What `said` of the build its store lists, with the change of key there is to say of it.
    fn and_its_key(&self, mut said: String) -> String {
        if self.other_key {
            said.push_str("; signed by another key than the one installed");
        }
        said
    }

    /// What a listing says of this one when its store lists no plugin of its name any more.
    fn withdrawn(&self) -> String {
        let mut said = "installed, no longer listed".to_string();
        if let Some(over) = &self.disabled_over {
            said.push_str(&format!("; disabled: {}", over.phrase()));
        }
        if self.other_key {
            said.push_str("; the store is signed by another key than the one it came under");
        }
        said
    }
}

/// Whether the store `origin` names is signed by another key than the one it had when the plugin
/// was installed. A store that is gone, or whose configuration cannot be read, tells nothing.
fn signed_by_another(layout: &store::Layout, origin: &plugins::origin::Origin) -> bool {
    let plugins::origin::Origin::Store { store, .. } = origin else {
        return false;
    };
    stores::read_configured(layout, store)
        .is_ok_and(|store| origin.under_another_key(&store.pubkey))
}

/// The key an installed plugin is disabled over, in the namespace it claims it in. Both are
/// carried, rather than the scheme alone, because a plugin reached by name is disabled by the same
/// rule and would otherwise render as installed and working.
#[derive(Clone)]
enum Contested {
    Scheme(String),
    Name(String),
}

impl Contested {
    /// How a listing says it, naming the namespace: the remedy is the same (`plugins rm`), but
    /// which key to look at is not.
    fn phrase(&self) -> String {
        match self {
            Contested::Scheme(scheme) => format!("scheme {scheme}:// in conflict"),
            Contested::Name(name) => format!("the name {name} claimed twice"),
        }
    }
}

/// How one entry of a store's catalogue stands on this machine: whether it is in place from that
/// store, and what refuses its install when something does. Each `String` is what a listing says of
/// it.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Nothing holds its name or its scheme.
    Free,
    /// In place, as the build the store lists.
    Installed,
    /// In place, as another build than the one the store lists.
    OtherBuild(String),
    /// In place and reaching nothing, since it claims what another plugin claims too.
    Disabled(String),
    /// Another plugin holds its name or its scheme.
    Taken(String),
    /// Several plugins claim its name or its scheme.
    Contested(String),
}

impl Standing {
    /// The word a document says it by, and what a listing says of it.
    fn told(&self) -> (&'static str, Option<&str>) {
        match self {
            Standing::Free => ("free", None),
            Standing::Installed => ("installed", None),
            Standing::OtherBuild(why) => ("other-build", Some(why)),
            Standing::Disabled(why) => ("disabled", Some(why)),
            Standing::Taken(why) => ("taken", Some(why)),
            Standing::Contested(why) => ("contested", Some(why)),
        }
    }

    /// The trailing marker of the entry in a listing. One a user can simply install carries none.
    fn marker(&self, pal: &style::Palette) -> String {
        let r = pal.reset;
        match self {
            Standing::Free => String::new(),
            Standing::Installed => format!("  {}[installed]{r}", pal.ok),
            Standing::OtherBuild(why) | Standing::Taken(why) => format!("  {}[{why}]{r}", pal.warn),
            Standing::Disabled(why) => format!("  {}[installed, disabled: {why}]{r}", pal.err),
            Standing::Contested(why) => format!("  {}[{why}]{r}", pal.err),
        }
    }
}

impl InstalledIndex {
    /// Scan the plugins directory: the directory names (with their recorded origins), the schemes
    /// the registry resolved, and the manifest names every kind claims.
    fn scan(layout: &store::Layout) -> Self {
        let mut warnings = Vec::new();
        let plugins_dir = layout.plugins_dir();
        let registry = plugins::PluginRegistry::load_quiet(&plugins_dir, &mut warnings);
        // Key the manifest data by *directory* name, which is what an install collides on — a
        // hand-placed plugin may declare a manifest `name` that differs from its directory.
        let mut versions = std::collections::BTreeMap::new();
        let mut by_scheme = std::collections::BTreeMap::new();
        // Every kind claims its manifest *name*, a resolver as well as the scheme-less kinds, so it
        // is indexed here rather than read off `by_name` below: the two are not the same key — a
        // hand-placed tree may declare a manifest name its directory does not carry, and the
        // manifest name is what an install refuses on.
        let mut by_plugin_name = std::collections::BTreeMap::new();
        for p in registry.resolvers() {
            versions.insert(p.dir_name().to_string(), p.version.clone());
            by_scheme.insert(p.scheme.clone(), p.dir_name().to_string());
            by_plugin_name.insert(p.name.clone(), p.dir_name().to_string());
        }
        // Every kind carries a version, and a listing that only read the resolvers would call a
        // broker or a signer versionless whatever its manifest declared. Only the scheme index is
        // a resolver's alone.
        for (name, dir_name, version) in registry
            .brokers()
            .map(|p| (p.name.clone(), p.dir_name(), p.version.clone()))
            .chain(
                registry
                    .signers()
                    .map(|p| (p.name.clone(), p.dir_name(), p.version.clone())),
            )
        {
            versions.insert(dir_name.to_string(), version);
            by_plugin_name.insert(name, dir_name.to_string());
        }
        // A conflict's claimants are disabled, so they carry no manifest data here — only the key
        // that disabled them, which is what their marker has to say.
        let mut conflicts = std::collections::BTreeMap::new();
        let mut disabled = std::collections::BTreeMap::new();
        for (scheme, claimants) in registry.conflicts() {
            for dir_name in claimants {
                disabled.insert(dir_name.clone(), Contested::Scheme(scheme.to_string()));
            }
            conflicts.insert(scheme.to_string(), claimants.to_vec());
        }
        // A contested *name* disables its claimants exactly as a contested scheme does, and an
        // install is refused on it for the same reason — so it is recorded twice over: against the
        // claimants, so a plugin in place and reaching nothing does not read as working, and
        // against the name itself, so an entry that cannot be placed is not offered. Kept apart
        // from `conflicts` because they are different namespaces, one per kind of plugin.
        let mut name_conflicts = std::collections::BTreeMap::new();
        for (name, claimants) in registry.name_conflicts() {
            for dir_name in claimants {
                disabled.insert(dir_name.clone(), Contested::Name(name.to_string()));
            }
            name_conflicts.insert(name.to_string(), claimants.to_vec());
        }

        let mut by_name = std::collections::BTreeMap::new();
        let mut strays = std::collections::BTreeMap::new();
        // What cannot be read is said rather than passed over: every answer built on this index —
        // what a listing offers, what `upgrade` and `verify` go through — would otherwise leave an
        // unreadable plugin out without a word, and `verify` would report on the rest alone. The
        // directory is the data directory's, whose path its variable chose, so a line break in it is
        // written out in both warnings that name it.
        let shown_dir = diag::visible_path(&plugins_dir);
        let mut whole = true;
        let entries = match std::fs::read_dir(&plugins_dir) {
            Ok(entries) => Some(entries),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                whole = false;
                diag::warn(&format!(
                    "plugins: cannot read {shown_dir} ({e}) — what is installed cannot be told"
                ));
                None
            }
        };
        if let Some(entries) = entries {
            for entry in entries {
                let e = match entry {
                    Ok(e) => e,
                    Err(why) => {
                        whole = false;
                        diag::warn(&format!(
                            "plugins: cannot read an entry of {shown_dir} ({why}) — it is left out"
                        ));
                        continue;
                    }
                };
                let ft = match e.file_type() {
                    Ok(ft) => ft,
                    Err(why) => {
                        whole = false;
                        diag::warn(&format!(
                            "plugins: `{}` is left out — its type cannot be read ({why})",
                            plugins::shown_name(&e.file_name())
                        ));
                        continue;
                    }
                };
                // Every surface built on this index names a plugin by its directory, so one whose
                // name is not UTF-8 cannot be listed, verified or upgraded here, and discovery
                // refuses to load it. A directory is said rather than skipped, so it does not go
                // unseen, quoted with its bytes escaped so it can be told apart and typed back to
                // rename it. Anything else was never a plugin, and no install name, which is
                // UTF-8, can collide with it.
                let name = match e.file_name().into_string() {
                    Ok(name) => name,
                    Err(raw) => {
                        if ft.is_dir() {
                            whole = false;
                            diag::warn(&format!(
                                "plugins: {raw:?} is left out — its name is not UTF-8: rename it"
                            ));
                        }
                        continue;
                    }
                };
                // Dot-prefixed entries are sbx's own bookkeeping (the origin records, a staging
                // tree caught mid-install), never a plugin: an install name may not begin with a
                // dot.
                if name.starts_with('.') {
                    continue;
                }
                if !ft.is_dir() {
                    let what = if ft.is_symlink() {
                        "a symbolic link"
                    } else {
                        "a file"
                    };
                    strays.insert(name, what);
                    continue;
                }
                let version = versions.get(&name).cloned().flatten();
                let origin = plugins::origin::read(layout, &name);
                let disabled_over = disabled.get(&name).cloned();
                let digest = origin.digest().map(str::to_string);
                let other_key = signed_by_another(layout, &origin);
                by_name.insert(
                    name,
                    InstalledPlugin {
                        origin,
                        version,
                        digest,
                        other_key,
                        disabled_over,
                    },
                );
            }
        }
        InstalledIndex {
            by_name,
            by_scheme,
            conflicts,
            by_plugin_name,
            name_conflicts,
            strays,
            whole,
        }
    }

    /// Say that no installed plugin is named `name`, the usage exit, or that it cannot be told.
    fn refuse_unknown(&self, name: &str) -> ExitCode {
        let name = diag::visible(name);
        if self.whole {
            diag::error(&format!("sbx: no installed plugin named `{name}`"));
            return ExitCode::from(2);
        }
        cannot_be_told(&name)
    }

    /// Whether the installed plugin of this name came from *this* store — the single fact behind
    /// both the `[installed]` marker and the `--installed` filter, so the two can never disagree
    /// about what "installed" means.
    fn installed_from(&self, name: &str, store: &str) -> bool {
        self.by_name
            .get(name)
            .is_some_and(|p| p.origin.is_store(store))
    }

    /// The plugins installed from `store` that `catalogue`, which it lists now, does not name, by
    /// the directory each is in. A store has no other way to withdraw a plugin, and its entries
    /// alone cannot tell of it.
    fn delisted<'a>(
        &'a self,
        store: &'a str,
        catalogue: &'a catalogue::Catalogue,
    ) -> impl Iterator<Item = (&'a str, &'a InstalledPlugin)> {
        self.by_name
            .iter()
            .filter(|(name, plugin)| {
                plugin.origin.is_store(store) && !catalogue.plugins.contains_key(name.as_str())
            })
            .map(|(name, plugin)| (name.as_str(), plugin))
    }

    /// How one entry of a store's listing stands: installed from this very store, or blocked because
    /// its name or scheme is already taken by something else.
    fn standing(
        &self,
        name: &str,
        scheme: Option<&str>,
        listed_version: Option<&str>,
        listed_sha256: Option<&str>,
        store: &str,
    ) -> Standing {
        // A link or a file under the name is no plugin, but the install refuses the name all the
        // same, and says what is there: so does this.
        if let Some(what) = self.strays.get(name) {
            return Standing::Taken(format!("name taken by {what}"));
        }
        if let Some(installed) = self.by_name.get(name) {
            if !self.installed_from(name, store) {
                // The two-stores-one-name case (and the local-install-shadows-a-store case): the
                // name is taken, so installing this entry would be refused. Name the holder rather
                // than claiming the entry is installed — it is not *this* plugin that is.
                return Standing::Taken(format!("name taken by {}", installed.origin.short()));
            }
            // In place, but claiming a scheme someone else claims too: it resolves nothing, so a
            // bare `[installed]` would read as working.
            if let Some(over) = &installed.disabled_over {
                return Standing::Disabled(over.phrase());
            }
            // Is what is installed the artifact this store lists *now*? The digests answer that
            // exactly — the catalogue pins the tree it offers, and the install recorded the tree it
            // placed — so this is a fact, not the guess a version comparison would make. It also
            // catches the case versions cannot: a republish under the same version string.
            let listed = listed_version.unwrap_or("").trim();
            let have = installed.version.as_deref().unwrap_or("").trim();
            if let (Some(theirs), Some(ours)) = (listed_sha256, installed.digest.as_deref()) {
                if theirs != ours {
                    return Standing::OtherBuild(installed.moved_to(listed));
                }
                return Standing::Installed;
            }
            // No digest on one side (a record predating them, or a source that pins none): fall
            // back to reporting the version strings without claiming a direction.
            if !listed.is_empty() && !have.is_empty() && listed != have {
                return Standing::OtherBuild(format!(
                    "installed v{}, listed v{}",
                    plugins::shown_version(have),
                    plugins::shown_version(listed)
                ));
            }
            return Standing::Installed;
        }
        if let Some(scheme) = scheme {
            // The name is free, but a scheme is claimed by exactly one plugin — an install would be
            // refused for the scheme instead, which is far from obvious from a listing.
            // Written out: the holder is named by its directory, held to UTF-8 and nothing more.
            if let Some(other) = self.by_scheme.get(scheme) {
                return Standing::Taken(format!(
                    "scheme {scheme}:// taken by the installed plugin '{}'",
                    diag::visible(other)
                ));
            }
            // The name is free and nothing *resolves* that scheme — but several plugins claim it,
            // and an install is refused on that too.
            if let Some(claimants) = self.conflicts.get(scheme) {
                return Standing::Contested(format!(
                    "scheme {scheme}:// in conflict between {}",
                    plugins::quoted_list(claimants)
                ));
            }
        }
        // Every kind also claims its *manifest* name, which the `by_name` check above does not
        // answer — that one is keyed by directory, and the two part company for a hand-placed tree.
        // The install checks the manifest name after a resolver's scheme, so this does too, or a
        // listing offers an entry the install refuses, or names another reason than the refusal.
        // Written out, as the scheme's holder above is.
        if let Some(other) = self.by_plugin_name.get(name) {
            return Standing::Taken(format!(
                "name taken by the installed plugin '{}'",
                diag::visible(other)
            ));
        }
        if let Some(claimants) = self.name_conflicts.get(name) {
            return Standing::Contested(format!(
                "name in conflict between {}",
                plugins::quoted_list(claimants)
            ));
        }
        Standing::Free
    }
}

/// Say that whether a plugin answers to `name`, as it is shown, is not known since not all that is
/// installed could be read. That is a failure, where a name nothing answers is a usage error.
fn cannot_be_told(name: &str) -> ExitCode {
    diag::error(&format!(
        "sbx: whether a plugin named `{name}` is installed cannot be told: not every plugin \
         directory could be read"
    ));
    ExitCode::FAILURE
}

/// `sbx plugins list`: the reserved built-in schemes (never claimable by a plugin) and every
/// installed resolver plugin — its scheme, name, version, network grant, and one-line description.
/// A plugin whose executable would be refused at launch (not owner-only, not a regular file) is
/// flagged here, using the very check the runner enforces, so the gap between "discovered" and
/// "runnable" is visible. Discovery warnings (a malformed manifest, an ambiguous scheme) go to
/// stderr. What could be read is listed, and the command fails when not all could: the listing may
/// then lack a plugin that is installed. No nix, no network, no launch.
fn plugins_list(json: bool) -> ExitCode {
    let (layout, registry, warnings) = match load_plugin_registry() {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    let code = if registry.all_read() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };

    if json {
        // One array per kind rather than one flat list with a `kind` field, because that is the
        // distinction the human listing makes and it is load-bearing: a `scheme://` reaches a
        // resolver, never a broker. Flattening them would suggest otherwise.
        // Three projections rather than one generic row: the kinds answer different questions, and
        // what identifies each is different — a resolver is reached by its `scheme://`, a broker by
        // the framing it speaks. A common shape would have to drop exactly that.
        let doc = serde_json::json!({
            "builtin_schemes": plugins::builtin_schemes(),
            "resolvers": registry
                .resolvers()
                .map(|p| with_record(&layout, p.dir_name(), p.check_exec(), serde_json::json!({
                    "name": p.name,
                    "scheme": p.scheme,
                    "version": p.version.as_deref().map(plugins::shown_version),
                    "description": p.description.as_deref().map(plugins::shown_description),
                    "network": p.sandbox.network,
                })))
                .collect::<Vec<_>>(),
            "brokers": registry
                .brokers()
                .map(|p| with_record(&layout, p.dir_name(), p.check_exec(), serde_json::json!({
                    "name": p.name,
                    "version": p.version.as_deref().map(plugins::shown_version),
                    "description": p.description.as_deref().map(plugins::shown_description),
                    "framing": p.broker.framing.token(),
                    "max_frame": p.broker.max_frame,
                    "inspect_replies": p.broker.inspect_replies,
                    "at_host_path": p.broker.at_host_path,
                    "cage_env": p.broker.cage_env,
                    "cage_env_dir": p.broker.cage_env_dir,
                    "network": p.sandbox.network,
                })))
                .collect::<Vec<_>>(),
            "signers": registry
                .signers()
                .map(|p| with_record(&layout, p.dir_name(), p.check_exec(), serde_json::json!({
                    "name": p.name,
                    "version": p.version.as_deref().map(plugins::shown_version),
                    "description": p.description.as_deref().map(plugins::shown_description),
                    "sets_headers": p.signer.sets_headers,
                    "reads_secret": p.signer.reads_secret,
                    "network": p.sandbox.network,
                })))
                .collect::<Vec<_>>(),
            // A conflict is why an installed plugin does not resolve, so it belongs in the document
            // that says which ones do: without it a reader sees a plugin listed and absent from the
            // resolving set with nothing to explain the gap.
            "conflicts": registry
                .conflicts()
                .map(|(scheme, names)| serde_json::json!({ "scheme": scheme, "plugins": names }))
                .collect::<Vec<_>>(),
            "name_conflicts": registry
                .name_conflicts()
                .map(|(name, names)| serde_json::json!({ "name": name, "plugins": names }))
                .collect::<Vec<_>>(),
            "warnings": warnings,
            "all_read": registry.all_read(),
        });
        if let Err(code) = crate::print_json("plugins list", &doc) {
            return code;
        }
        return code;
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    outln!(
        "{h}built-in schemes{r} (always resolve, never a plugin): {n}{}{r}",
        plugins::builtin_schemes().join(", ")
    );
    if registry.is_empty() {
        // "none" means none that *resolve*: a plugin contesting a scheme is installed but
        // disabled, so point at the section that accounts for it rather than imply an empty tree.
        // Deliberately not a claim about *every* plugin present — one may have been dropped as
        // malformed, which is a different reason reported on a different stream.
        let contested =
            registry.conflicts().next().is_some() || registry.name_conflicts().next().is_some();
        let why = if contested {
            " (none resolving — see the conflicts below)"
        } else if !registry.all_read() {
            " (cannot be told: not every plugin directory could be read)"
        } else {
            " (none)"
        };
        outln!("{h}installed resolver plugins:{r}{why}");
    } else {
        outln!("{h}installed resolver plugins:{r}");
        for p in registry.resolvers() {
            let net = if p.sandbox.network {
                "network"
            } else {
                "no-network"
            };
            out!("  {n}{}://{r}  {n}{}{r}", p.scheme, p.name);
            if let Some(v) = &p.version {
                out!("  v{}", plugins::shown_version(v));
            }
            out!("  {dim}{net}{r}");
            print_health(&layout, p.dir_name(), p.check_exec(), &pal);
            outln!();
            print_description(p.description.as_deref(), &pal);
            print_provenance(&layout, p.dir_name(), &pal);
            print_removal(&p.dir, &p.name, &pal);
        }
        outln!("{dim}(remove one with: sbx plugins rm <name>){r}");
    }
    // Brokers are listed apart from resolvers, and named by what reaches them. The two answer
    // different questions — a resolver is asked for a value, a broker stands in front of a host
    // resource — and folding them into one list would suggest a `scheme://` reaches a broker.
    if registry.brokers().next().is_some() {
        outln!("{h}installed broker plugins:{r}");
        for p in registry.brokers() {
            out!("  {n}{}{r}", p.name);
            if let Some(v) = &p.version {
                out!("  v{}", plugins::shown_version(v));
            }
            out!(
                "  {dim}{} frames, max {} bytes{r}",
                p.broker.framing.token(),
                p.broker.max_frame
            );
            if p.broker.inspect_replies {
                out!("  {dim}rules on replies{r}");
            }
            print_health(&layout, p.dir_name(), p.check_exec(), &pal);
            outln!();
            print_description(p.description.as_deref(), &pal);
            outln!(
                "    {dim}found in the cage: {}{r}",
                how_the_cage_finds_it(p)
            );
            print_provenance(&layout, p.dir_name(), &pal);
            print_removal(&p.dir, &p.name, &pal);
        }
    }
    // Signers are listed apart again, and named by what a `[[secret]]` writes to be signed by them.
    // What identifies one is the headers it may set: that is the whole of what it can put on a
    // request, and the line says it rather than making the reader open the manifest.
    if registry.signers().next().is_some() {
        outln!("{h}installed signer plugins:{r}");
        for p in registry.signers() {
            out!("  {n}{}{r}", p.name);
            if let Some(v) = &p.version {
                out!("  v{}", plugins::shown_version(v));
            }
            out!("  {dim}sets {}{r}", p.signer.sets_headers.join(", "));
            if p.signer.reads_secret {
                out!("  {dim}reads the secret{r}");
            }
            print_health(&layout, p.dir_name(), p.check_exec(), &pal);
            outln!();
            print_description(p.description.as_deref(), &pal);
            print_provenance(&layout, p.dir_name(), &pal);
            print_removal(&p.dir, &p.name, &pal);
        }
    }
    print_conflicts(&layout, &registry, None, &pal);
    outln!("{dim}(browse the configured stores with: sbx plugins store list){r}");
    for w in &warnings {
        diag::warn_config(w);
    }
    code
}

/// The two markers that say something is wrong with an installed plugin, printed at the end of its
/// line (no newline of their own): an executable the runner would refuse, and drift since the
/// install measured against the digest recorded then.
///
/// Only the states that say something is wrong are shown. A plugin that matches its digest, or one
/// that never had a digest recorded, would otherwise add a column of noise to every line.
fn print_health(
    layout: &store::Layout,
    dir_name: &str,
    runnable: Result<(), String>,
    pal: &style::Palette,
) {
    let (err, r) = (pal.err, pal.reset);
    // The reason can name a component of the manifest's `exec`, held to no charset, so it is
    // written as text: an escape in it could otherwise rewrite the markers beside it.
    if let Err(why) = runnable {
        out!("  {err}[not runnable: {}]{r}", diag::visible(&why));
    }
    match plugins::integrity(layout, dir_name) {
        plugins::Integrity::Modified => out!("  {err}[modified since install]{r}"),
        plugins::Integrity::Unreadable(_) => out!("  {err}[cannot be hashed]{r}"),
        plugins::Integrity::Intact | plugins::Integrity::Unrecorded => {}
    }
}

/// The manifest's one-line description, indented under the plugin, when it has one.
///
/// Sanitized on the way out. A manifest is third-party TOML — the whole point of the integrity and
/// origin lines beside it is that its author is not trusted — so its free text can carry escape
/// sequences, and this lands on a terminal. Unfiltered, a description could repaint the very
/// `[modified since install]` and origin markers a person runs `sbx plugins list` to read —
/// [`sanitize_detail`](crate::sandbox::lens::sanitize_detail) is the treatment the lens wire
/// already gives every field it cannot vouch for, and its doc names a terminal as the other sink.
fn print_description(description: Option<&str>, pal: &style::Palette) {
    if let Some(desc) = description {
        let desc = crate::sandbox::lens::sanitize_detail(desc);
        outln!("    {}{desc}{}", pal.dim, pal.reset);
    }
}

/// Where a plugin came from. A manifest is identical whatever the source, so the origin record is
/// the only place the answer exists. Keyed on the directory name, which is what the install (and
/// the record) uses and which may differ from the manifest's `name` for a hand-placed tree.
fn print_provenance(layout: &store::Layout, dir_name: &str, pal: &style::Palette) {
    outln!(
        "    {}from: {}{}",
        pal.dim,
        plugins::origin::read(layout, dir_name).label(),
        pal.reset
    );
}

/// The way to remove a listed plugin shown as `name` whose directory carries another, or one
/// `sbx plugins rm` does not take, which only a tree placed by hand can: the listing's
/// `sbx plugins rm <name>` would not remove it ([`plugins::listed_removal`]).
fn print_removal(dir: &Path, name: &str, pal: &style::Palette) {
    if let Some(way) = plugins::listed_removal(dir, name) {
        outln!("    {}{way}{}", pal.dim, pal.reset);
    }
}

/// The ambiguous keys, if any: a key claimed by more than one installed plugin resolves to nothing
/// and every claimant is disabled. Reported on stdout, beside the plugins that *do* resolve,
/// because it is the state of the installed set — not a passing diagnostic — and it stays until the
/// user removes all but one claimant. `only` narrows the report to a single key of one namespace,
/// for the caller that was asked about that one.
///
/// Both namespaces are rendered here: a resolver's `scheme://`, and the **name** a broker and a
/// signer are each reached by. They are separate sections because the remedy reads differently
/// (one says a scheme must be unique, the other a name), and one function because a caller that
/// showed only one would leave a plugin listed nowhere and explained nowhere.
fn print_conflicts(
    layout: &store::Layout,
    registry: &plugins::PluginRegistry,
    only: Option<&Contested>,
    pal: &style::Palette,
) {
    let (n, dim, err, r) = (pal.name, pal.dim, pal.err, pal.reset);
    let claimant_lines = |claimants: &[String]| {
        // Written out: a plugin is named by its directory's name, which the load holds to UTF-8
        // and nothing more.
        for dir_name in claimants {
            outln!(
                "    {n}{}{r}  {dim}from: {}{r}",
                diag::visible(dir_name),
                plugins::origin::read(layout, dir_name).label()
            );
            let dir = layout.plugins_dir().join(dir_name);
            if let Some(way) = plugins::listed_removal(&dir, dir_name) {
                outln!("      {dim}{way}{r}");
            }
        }
    };
    let mut any = false;
    for (scheme, claimants) in registry.conflicts() {
        if only.is_some_and(|over| !matches!(over, Contested::Scheme(asked) if asked == scheme)) {
            continue;
        }
        if !any {
            outln!("{err}scheme conflicts{r} (every claimant below is disabled):");
            any = true;
        }
        outln!(
            "  {n}{scheme}://{r}  {err}claimed by {} plugins{r}",
            claimants.len()
        );
        claimant_lines(claimants);
    }
    if any {
        outln!("{dim}(a scheme must be unique: remove all but one with sbx plugins rm <name>){r}");
    }
    let mut any_name = false;
    for (name, claimants) in registry.name_conflicts() {
        if only.is_some_and(|over| !matches!(over, Contested::Name(asked) if asked == name)) {
            continue;
        }
        if !any_name {
            outln!("{err}name conflicts{r} (every claimant below is disabled):");
            any_name = true;
        }
        outln!(
            "  {n}{name}{r}  {err}claimed by {} plugins{r}",
            claimants.len()
        );
        claimant_lines(claimants);
    }
    if any_name {
        outln!(
            "{dim}(a plugin's name must be unique: remove all but one with sbx plugins rm \
             <name>){r}"
        );
    }
}

/// `sbx plugins install <dir>`: copy a local plugin directory into the data dir, where it becomes
/// trusted by location. A deliberate user act (an agent in the cage cannot run it); the staged copy
/// is validated exactly as the launcher will and refused, fail-closed, on any flaw. The other way
/// in is `sbx plugins store install <store> <plugin>`, which adds a signature and a content hash to
/// the same placement. No fetch, no network.
fn plugins_install(source: Option<&OsString>) -> ExitCode {
    let Some(source) = source else {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "install"])
        ));
        return ExitCode::from(2);
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    match plugins::install(&layout, Path::new(source)) {
        Ok(installed) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!(
                "{}",
                render_plugin_installed(
                    &installed.name,
                    installed.scheme.as_deref(),
                    installed.kind,
                    None,
                    &pal,
                )
            );
            provision_configured_programs(&layout, &installed.name)
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot install plugin: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// What a plugin's page leaves out when the config is not read.
const GRANT_UNREAD: &str = "what the config grants this plugin is not shown";

/// The config the current directory resolves, for the lines of a plugin's page or install that
/// read it. `None` when the directory cannot be read, or the global config, the one layer that
/// binds a broker and configures a plugin. Which one is said here, once, followed by
/// `consequence`: those lines would otherwise answer "nothing configured" about a config no one
/// looked at.
fn config_here(consequence: &str) -> Option<crate::config::Resolved> {
    let unread = |why: &str| {
        diag::warn(&format!("plugins: {why} — {consequence}"));
        None
    };
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(e) => return unread(&format!("cannot read the current directory ({e})")),
    };
    let resolved = crate::config::load(&cwd);
    match resolved.unread_global() {
        Some(why) => unread(&diag::one_line(why)),
        None => Some(resolved),
    }
}

/// What an install or an upgrade says about one program it was configured to provision: found on
/// `PATH`, or built into sbx's store. Both paths are written out: one is where the program found
/// on `PATH` really lives, any directory on the machine, and the other the store path a build
/// produced. The plugin's name passed the install name rule and the program's the program name
/// rule.
fn provisioned_line(plugin_name: &str, one: &plugins::programs::Provisioned) -> String {
    match one {
        plugins::programs::Provisioned::OnPath { path } => format!(
            "  {plugin_name}: already on PATH at {} (the configured package is unused)",
            diag::visible_path(path)
        ),
        plugins::programs::Provisioned::Built { program, path } => format!(
            "  {plugin_name}: provisioned `{program}` at {}",
            diag::visible_path(path)
        ),
    }
}

/// Build whatever `[plugin.<name>] programs` names for the plugin installed in the directory
/// `dir_name`, and report it.
///
/// Runs here rather than at launch because a plugin's program is **project-independent**: it is
/// installed once and any project's secret may route through it, so provisioning it during a launch
/// would run a project-scoped path to produce a project-independent artifact and re-ask the question
/// every time. An install runs it, since that is when a user expects a build, and so does an
/// upgrade, whose new manifest may ask for a program the old one did not. `sbx plugins upgrade
/// <name>` runs it whatever became of the upgrade, which makes it the way to build an entry added
/// *after* installing: [`plugins::rebuild_remedy`] names it, and it leaves the plugin's private
/// state where a removal would delete it.
///
/// A build failure fails the command. The placement already succeeded and is not undone: the plugin
/// is there, and what could not be built is named so the user can fix the attribute and build it
/// again. Reporting success over a program the plugin cannot start would only move the failure to
/// the first secret.
///
/// What was built for a program the manifest no longer declares is let go first, whether or not the
/// configuration names one to build.
///
/// A plugin whose scheme or name another one claims too, or whose manifest can no longer be read,
/// is not in use, and declares no program a build could answer for. Where one is configured for it,
/// that is a failure too, said rather than passed over.
fn provision_configured_programs(layout: &store::Layout, dir_name: &str) -> ExitCode {
    let mut load_warnings = Vec::new();
    let registry = plugins::PluginRegistry::load_quiet(&layout.plugins_dir(), &mut load_warnings);
    // Looked up by directory, which is what the verbs take and what the programs are filed under. The
    // name the manifest declares, the key `[plugin.<name>]` answers under, may differ in a tree
    // placed by hand. Every kind runs a program, so every kind is searched.
    let served = registry
        .resolvers()
        .find(|p| p.dir_name() == dir_name)
        .map(|p| (p.name.as_str(), &p.sandbox.programs))
        .or_else(|| {
            registry
                .brokers()
                .find(|p| p.dir_name() == dir_name)
                .map(|p| (p.name.as_str(), &p.sandbox.programs))
        })
        .or_else(|| {
            registry
                .signers()
                .find(|p| p.dir_name() == dir_name)
                .map(|p| (p.name.as_str(), &p.sandbox.programs))
        });
    if let Some((_, programs)) = served {
        plugins::programs::forget_undeclared(layout, dir_name, programs);
    }
    // One that is not served is configured under the name it contests, or else under its
    // directory's, which an install gives it.
    let contested = || {
        let mut conflicts = registry.name_conflicts();
        conflicts.find(|(_, claimants)| claimants.iter().any(|one| one == dir_name))
    };
    let plugin_name = match served {
        Some((name, _)) => name,
        None => contested().map_or(dir_name, |(name, _)| name),
    };
    let Some(resolved) = config_here(&format!(
        "`{} programs` is not read, so nothing it names is built: if it names a program the plugin \
         runs, build it {} once it can be read",
        crate::config::table_header("plugin", plugin_name),
        plugins::rebuild_remedy(&layout.plugins_dir().join(dir_name))
    )) else {
        return ExitCode::SUCCESS;
    };
    let Some(raw) = resolved.plugin.get(plugin_name) else {
        return ExitCode::SUCCESS;
    };
    let Some((_, programs)) = served else {
        if raw.programs.is_empty() {
            return ExitCode::SUCCESS;
        }
        diag::error(&format!(
            "sbx: nothing `{} programs` names was built: the plugin installed as `{}` is not in \
             use, and `sbx plugins list` says why",
            crate::config::table_header("plugin", plugin_name),
            diag::visible(dir_name)
        ));
        return ExitCode::FAILURE;
    };
    let mut warnings = Vec::new();
    let wanted =
        crate::config::validated_programs(plugin_name, programs, &raw.programs, &mut warnings);
    for w in &warnings {
        diag::warn_config(w);
    }
    if wanted.is_empty() {
        return ExitCode::SUCCESS;
    }
    let Some(nix) = store::resolve_nix(Some(layout)) else {
        diag::error(&format!(
            "sbx: `{} programs` names a package to provision, but there is no nix to build it with",
            crate::config::table_header("plugin", plugin_name)
        ));
        return ExitCode::FAILURE;
    };
    // The **global** channel pin, never a project's: this artifact outlives the directory the
    // install happened to be run from, so pinning it to that project's nixpkgs would make one
    // plugin's tool differ per project while a single out-link claims to hold all of them.
    let nixpkgs = match store::LockTarget::global(layout, resolved.nixpkgs_global.as_deref())
        .resolve(&nix, layout)
    {
        Ok(n) => n,
        Err(e) => {
            diag::error(&format!("sbx: cannot resolve the nixpkgs channel: {e}"));
            return ExitCode::FAILURE;
        }
    };
    match plugins::programs::provision(layout, &nix, &nixpkgs, dir_name, &wanted) {
        Ok(done) => {
            for one in &done {
                outln!("{}", provisioned_line(plugin_name, one));
            }
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// `sbx plugins store <subcommand>`: the plugin stores, every one of which is configured — sbx
/// ships no catalogue of its own. `list` shows each configured store and the plugins it lists;
/// `add` configures and fetches a remote signed store (a git repository whose catalogue is
/// verified against a public key); `publish` signs a catalogue into a store repository (the
/// operator's side); `update` re-fetches one or all configured stores (re-verifying against the
/// pinned key and refusing a revision that would roll back); `install` installs a plugin a
/// configured store lists; `verify` confirms a store's key against one obtained elsewhere;
/// `rekey` accepts a deliberate rotation of that key; `info` details one configured store; `rm`
/// removes one.
fn plugins_store(args: &[OsString]) -> ExitCode {
    match args.first().and_then(|a| a.to_str()) {
        Some("list") | Some("ls") => plugins_store_list_cmd(&args[1..]),
        Some("add") => plugins_store_add(&args[1..]),
        Some("publish") => plugins_store_publish(&args[1..]),
        Some("update") => plugins_store_update(&args[1..]),
        Some("install") => plugins_store_install(&args[1..]),
        Some("verify") => plugins_store_verify(&args[1..]),
        Some("rekey") => plugins_store_rekey(&args[1..]),
        Some("info") => {
            const PATH: &[&str] = &["plugins", "store", "info"];
            let (json, rest) = crate::split_json_flag(&args[1..]);
            let (name, plugin) = (rest.first(), rest.get(1));
            match crate::cli::reject_option_as_name(PATH, name)
                .and_then(|()| crate::cli::reject_option_as_name(PATH, plugin))
                .and_then(|()| crate::cli::reject_extra(PATH, rest.get(2..).unwrap_or(&[])))
            {
                Err(code) => code,
                Ok(()) => match plugin.map(|word| word.to_str()) {
                    // Read as no plugin named, it would answer for the whole store.
                    Some(None) => {
                        diag::error("sbx: plugins store info: argument is not valid UTF-8");
                        ExitCode::from(2)
                    }
                    plugin => {
                        plugins_store_info(name.and_then(|a| a.to_str()), plugin.flatten(), json)
                    }
                },
            }
        }
        Some("rm") => {
            match crate::cli::reject_option_as_name(&["plugins", "store", "rm"], args.get(1))
                .and_then(|()| {
                    crate::cli::reject_extra(
                        &["plugins", "store", "rm"],
                        args.get(2..).unwrap_or(&[]),
                    )
                }) {
                Err(code) => code,
                Ok(()) => plugins_store_remove(args.get(1).and_then(|a| a.to_str())),
            }
        }
        // Unknown or no subcommand: name the mistake (if any), then print the full page so its
        // Subcommands list guides, like bare `sbx net`/`sbx config`.
        _ => {
            // The token itself, not its UTF-8 reading: one that has none was typed too, and is
            // named rather than answered as a bare `sbx plugins store`.
            if let Some(tok) = args.first() {
                diag::error(&format!("sbx: plugins store: unknown subcommand {tok:?}"));
            }
            err!(
                "{}",
                help::page_usage(&["plugins", "store"]).unwrap_or_default()
            );
            ExitCode::from(2)
        }
    }
}

/// What a `--key` takes, as the refusal of a missing or unusable one names it.
const KEY_VALUE: &str = "a key (<hex|@file>)";

/// The value after `flag`, or the usage exit having said why there is none. Held to
/// [`crate::cli::option_value`]'s rule, so a missing value, an option in its place or one that is
/// not text is refused naming the flag, never read as the flag being absent.
fn flag_value<'a>(
    it: &mut std::slice::Iter<'a, OsString>,
    verb: &str,
    flag: &str,
    what: &str,
    usage: &str,
) -> Result<&'a str, ExitCode> {
    crate::cli::option_value(it.next(), verb, flag, what).map_err(|why| {
        diag::error(&why);
        errln!("{usage}");
        ExitCode::from(2)
    })
}

/// What `sbx plugins store add` is asked to configure. Neither a `key` nor `trust` asks for the key
/// the store ships, and configures nothing.
#[derive(Debug, PartialEq, Eq)]
struct StoreAdd<'a> {
    name: &'a str,
    url: &'a str,
    key: Option<&'a str>,
    trust: bool,
}

/// What the arguments of `store add` ask for, or the usage exit having said what they do not.
fn parse_store_add_args(args: &[OsString]) -> Result<StoreAdd<'_>, ExitCode> {
    const VERB: &str = "plugins store add";
    let usage = format!(
        "sbx: usage: {}",
        help::synopsis_of(&["plugins", "store", "add"])
    );
    let (mut name, mut url, mut key) = (None, None, None);
    let mut trust = false;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.to_str() {
            Some("--name") => {
                name = Some(flag_value(&mut it, VERB, "--name", "a store name", &usage)?)
            }
            Some("--url") => url = Some(flag_value(&mut it, VERB, "--url", "a URL", &usage)?),
            // A `--key` with nothing usable after it is a usage error, not the absence of the flag:
            // folded into `None` it would read as "no trust anchor given" and send the verb down the
            // staging-clone path, which fetches the store over the network before refusing.
            Some("--key") => key = Some(flag_value(&mut it, VERB, "--key", KEY_VALUE, &usage)?),
            Some("--trust") => trust = true,
            other => {
                diag::error(&format!(
                    "sbx: unexpected argument '{}'",
                    diag::visible(other.unwrap_or("(non-UTF-8)"))
                ));
                errln!("{usage}");
                return Err(ExitCode::from(2));
            }
        }
    }
    let (Some(name), Some(url)) = (name, url) else {
        errln!("{usage}");
        return Err(ExitCode::from(2));
    };

    // The trust anchor is exactly one of --key (pin a known key) or --trust (accept the shipped one).
    if key.is_some() && trust {
        diag::error(
            "sbx: --key and --trust are mutually exclusive: --key pins a key you supply, \
             --trust accepts the key the store ships",
        );
        return Err(ExitCode::from(2));
    }
    Ok(StoreAdd {
        name,
        url,
        key,
        trust,
    })
}

/// `sbx plugins store add --name <n> --url <git-url> (--key <hex|@file> | --trust)`: configure a
/// remote signed plugin store and fetch it for the first time. The repository is cloned, its
/// catalogue verified, and the verified result cached under the data directory. A deliberate user
/// act (an agent in the cage cannot run it). The store's trust anchor comes from exactly one of two
/// mutually exclusive flags: `--key` pins a public key the user obtained out of band (the strong
/// form), while `--trust` accepts the key the store ships on first use (weaker — no first-fetch
/// authenticity; the pinned key's fingerprint is printed for out-of-band verification). One of the
/// two is required: a store with no verifying key would be unsigned, refused fail-closed.
fn plugins_store_add(args: &[OsString]) -> ExitCode {
    let StoreAdd {
        name,
        url,
        key,
        trust,
    } = match parse_store_add_args(args) {
        Ok(asked) => asked,
        Err(code) => return code,
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(git) = store::resolve_git() else {
        diag::error("sbx: git is not on PATH — a remote plugin store is a git repository");
        return ExitCode::FAILURE;
    };

    // No trust anchor: refuse, but refuse *usefully*. A store that ships a key is fetched into a
    // throwaway staging clone so the key can be shown before any decision — naming the two flags
    // without showing what `--trust` would pin put the key in front of the user only after it had
    // been trusted. No store is configured here: the fetch is discarded and the exit is non-zero.
    if key.is_none() && !trust {
        return report_missing_trust_anchor(&layout, name, url, &git);
    }

    let result = match key {
        Some(key) => {
            let pubkey = match stores::parse_pubkey_arg(key) {
                Ok(k) => k,
                Err(why) => {
                    diag::error(&format!("sbx: invalid --key: {why}"));
                    return ExitCode::from(2);
                }
            };
            stores::add(&layout, name, url, pubkey, &git)
        }
        None => stores::add_tofu(&layout, name, url, &git),
    };

    match result {
        Ok(added) => {
            // Trust on first use pinned a key sbx could not pre-verify: surface it loudly on stderr
            // (so it is never silently swallowed in a scripted run) with the full key for an
            // out-of-band comparison, while the configured-store report goes to stdout. Each line's
            // palette is decided from the stream it actually goes to.
            if added.tofu {
                let epal = style::Palette::for_stream(std::io::stderr().is_terminal());
                errln!(
                    "{}",
                    render_store_tofu(&catalogue::to_hex(&added.pubkey), &added.name, &epal)
                );
            }
            let cat = &added.catalogue;
            let labels: Vec<(String, String)> = cat
                .plugins
                .values()
                .map(|e| (catalogue_label(e), plugins::shown_version(&e.version)))
                .collect();
            let plugins: Vec<(&str, &str, &str)> = cat
                .plugins
                .keys()
                .zip(labels.iter())
                .map(|(p, (what, version))| (p.as_str(), what.as_str(), version.as_str()))
                .collect();
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            out!(
                "{}",
                render_store_configured(&added.name, &added.url, cat.rev, &plugins, &pal)
            );
            if added.tofu {
                offer_verification(&layout, &added.name);
            }
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot add store: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// One line typed at a prompt of [`offer_verification`], or `None` once one cannot be read — the
/// terminal gone, or bytes that are not UTF-8. That is said, with the command that confirms the key
/// later: the person who started answering is owed more than an exchange that stops.
fn read_answer() -> Option<String> {
    use std::io::BufRead;
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(_) => Some(line),
        Err(e) => {
            diag::warn(&format!(
                "cannot read the answer ({e}): the store is configured, and its key can be \
                 confirmed later with `sbx plugins store verify`"
            ));
            None
        }
    }
}

/// Ask, right after a trust-on-first-use add, whether the user already holds the store's key from
/// somewhere else — and confirm it on the spot if so, saving a second command. Only on a terminal
/// (both stdin and stderr): a scripted or piped run behaves exactly as it did, and the printed
/// `next:` step is the whole instruction there.
///
/// The question is deliberately about *where the key came from*, and it never offers the key just
/// printed as an answer: the point of confirming is a second source, so a prompt that invited a
/// paste of the store's own key would only make the caution disappear without making it false.
///
/// Declining is the default and costs nothing — the same command remains available later.
fn offer_verification(layout: &store::Layout, name: &str) {
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return;
    }
    let pal = style::Palette::for_stream(true);
    let (dim, r) = (pal.dim, pal.reset);
    if !diag::prompt(&format!(
        "\n  do you have this key from a source this store does not control? {dim}[y/N]{r} "
    )) {
        return;
    }
    let Some(line) = read_answer() else {
        return;
    };
    if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return;
    }
    if !diag::prompt(&format!(
        "  paste it {dim}(hex, or @file — empty to skip){r}: "
    )) {
        return;
    }
    let Some(key) = read_answer() else {
        return;
    };
    let key = key.trim();
    if key.is_empty() {
        return;
    }
    let pubkey = match stores::parse_pubkey_arg(key) {
        Ok(k) => k,
        Err(why) => {
            diag::error(&format!("sbx: invalid key: {why}"));
            diag::hint(
                "     the store is configured; confirm it later with `sbx plugins store verify`",
            );
            return;
        }
    };
    match stores::verify_key(layout, name, pubkey) {
        Ok(outcome) => errln!(
            "{}",
            render_store_verified(name, outcome == stores::Verified::AlreadyPinned, &pal)
        ),
        // A mismatch does not undo the add: a mistyped paste is far likelier than a substituted
        // store, and the resulting state (configured, still flagged) is exactly the one the add
        // produced. What it must not do is stay quiet about which way the disagreement could go.
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            diag::hint(&format!(
                "     if that key is the one this store should have, it is not this store — \
                 remove it with `sbx plugins store rm {name}`"
            ));
        }
    }
}

/// The refusal for `store add` with no `--key` and no `--trust`, made actionable: fetch the key the
/// store ships (into a staging clone that is thrown away) and print it with the two commands that
/// act on it. Always non-zero, and no store is configured whatever the probe finds — the fetch's
/// only trace is the data directory itself, created if missing as any staging verb would.
///
/// A store that ships no key, an unreachable URL, or an unusable repository each fall back to
/// naming the two flags: the probe is a convenience, so its failure must not obscure the actual
/// requirement (its reason is still reported, since it is usually the real problem).
fn report_missing_trust_anchor(
    layout: &store::Layout,
    name: &str,
    url: &str,
    git: &Path,
) -> ExitCode {
    match stores::shipped_pubkey(layout, url, git) {
        Ok(pubkey) => {
            let pal = style::Palette::for_stream(std::io::stderr().is_terminal());
            err!(
                "{}",
                render_store_needs_key(name, url, &catalogue::to_hex(&pubkey), &pal)
            );
        }
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            diag::error(
                "sbx: supply --key <hex|@file> to pin a known key, or --trust to accept the key \
                 the store ships on first use",
            );
        }
    }
    ExitCode::from(2)
}

/// `sbx plugins store publish <dir> --key <key-file> [--rev <n>]`: sign a directory of resolver
/// plugins into a store. It writes a `catalogue.toml` (pinning each plugin by a content digest), a
/// detached signature, the store's `pubkey`, and a `.gitattributes`; the operator then commits and
/// hosts the result. The producing counterpart of `store add` — an operator tool, never reachable
/// from a cage. The signing key is reused if the file exists (so the store keeps its identity
/// across publishes) or generated and persisted owner-only on first use; it is the store's secret
/// and never leaves the operator's host.
fn plugins_store_publish(args: &[OsString]) -> ExitCode {
    const VERB: &str = "plugins store publish";
    let usage = format!(
        "sbx: usage: {}",
        help::synopsis_of(&["plugins", "store", "publish"])
    );
    let mut dir: Option<&OsStr> = None;
    let mut key: Option<&OsStr> = None;
    let mut rev: Option<u64> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            // A path, so it may be any bytes, but held to the same rule about what follows the
            // flag: taken as the key file, an option would have the store's secret signing key
            // generated under its name in the current directory.
            Some("--key") => {
                match crate::cli::option_os(it.next(), "--key", "the signing key file") {
                    Ok(v) => key = Some(v),
                    Err(why) => {
                        diag::error(&format!("sbx: {VERB}: {why}"));
                        errln!("{usage}");
                        return ExitCode::from(2);
                    }
                }
            }
            Some("--rev") => {
                let value = match flag_value(&mut it, VERB, "--rev", "a revision number", &usage) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match value.parse::<u64>() {
                    Ok(n) => rev = Some(n),
                    Err(_) => {
                        diag::error("sbx: --rev must be a non-negative integer");
                        return ExitCode::from(2);
                    }
                }
            }
            Some(flag) if flag.starts_with('-') => {
                diag::error(&format!(
                    "sbx: unexpected argument '{}'",
                    diag::visible(flag)
                ));
                errln!("{usage}");
                return ExitCode::from(2);
            }
            // Anything else (including a non-UTF-8 path) is the positional directory.
            _ => {
                if dir.is_some() {
                    diag::error("sbx: publish takes a single directory");
                    errln!("{usage}");
                    return ExitCode::from(2);
                }
                dir = Some(arg.as_os_str());
            }
        }
    }
    let (Some(dir), Some(key)) = (dir, key) else {
        errln!("{usage}");
        return ExitCode::from(2);
    };

    match stores::publish(Path::new(dir), Path::new(key), rev) {
        Ok(published) => {
            // The key file just written or reused is the store's identity; warn loudly so it is
            // never treated as a throwaway. The public key, on stdout, is what consumers pin. Each
            // line's palette is decided from the stream it actually goes to.
            let epal = style::Palette::for_stream(std::io::stderr().is_terminal());
            errln!("{}", render_publish_key_warning(Path::new(key), &epal));
            let pubkey = catalogue::to_hex(&published.pubkey);
            let plugins: Vec<(&str, &str)> = published
                .plugins
                .iter()
                .map(|(name, scheme)| (name.as_str(), scheme.as_str()))
                .collect();
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!(
                "{}",
                render_published(published.rev, &plugins, &pubkey, &pal)
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot publish store: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// Split `store update`'s arguments into the store to re-fetch — `None` for every configured one —
/// or the first token the verb does not take. Pure, so the accepted shapes are pinned without a
/// data directory.
///
/// A second name and an option this verb does not have are both refused rather than absorbed. A
/// dropped second name would re-fetch a subset of what was asked and still exit 0, and a token like
/// `--all` read as a store name reports "cannot update store '--all'" — a failure to find a store,
/// for what is really a flag that does not exist.
fn parse_store_update_args(args: &[OsString]) -> Result<Option<&str>, String> {
    let mut only: Option<&str> = None;
    for a in args {
        match a.to_str() {
            Some(word) if !word.starts_with('-') && only.is_none() => only = Some(word),
            other => return Err(other.unwrap_or("(non-UTF-8)").to_string()),
        }
    }
    Ok(only)
}

/// `sbx plugins store update [name]`: re-fetch one configured remote store, or every configured
/// store when no name is given. Each re-fetch re-verifies the catalogue against the store's
/// pinned key (a compromised remote cannot rotate it) and refuses a revision that would roll
/// back, replacing the cache atomically. A deliberate user act. When updating all stores, a
/// failure on one is reported and the rest still run, with a non-zero exit if any failed.
fn plugins_store_update(args: &[OsString]) -> ExitCode {
    let only = match parse_store_update_args(args) {
        Ok(only) => only,
        Err(bad) => {
            diag::error(&format!(
                "sbx: unexpected argument '{}'",
                diag::visible(&bad)
            ));
            errln!(
                "sbx: usage: {}",
                help::synopsis_of(&["plugins", "store", "update"])
            );
            return ExitCode::from(2);
        }
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(git) = store::resolve_git() else {
        diag::error("sbx: git is not on PATH — a remote plugin store is a git repository");
        return ExitCode::FAILURE;
    };

    let names: Vec<String> = match only {
        Some(name) => vec![name.to_string()],
        None => {
            let all = match stores::list(&layout) {
                Ok(all) => all,
                Err(why) => {
                    diag::error(&format!("sbx: cannot list the configured stores: {why}"));
                    return ExitCode::FAILURE;
                }
            };
            if all.is_empty() {
                let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
                let (dim, r) = (pal.dim, pal.reset);
                outln!(
                    "{dim}no remote stores are configured \
                     (add one with: sbx plugins store add --name <n> --url <git-url> --key <hex>){r}"
                );
                return ExitCode::SUCCESS;
            }
            all
        }
    };

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let mut failed = false;
    let mut absent = false;
    for name in &names {
        match stores::update(&layout, name, &git) {
            Ok(u) => {
                outln!(
                    "{}",
                    render_store_updated(
                        &u.name,
                        u.old_rev,
                        u.new_rev,
                        u.catalogue.plugins.len(),
                        &pal
                    )
                );
                let moves = told_moves(&layout, &u, &pal);
                if !moves.is_empty() {
                    outln!("{moves}");
                }
            }
            Err(why) => {
                diag::error(&format!(
                    "sbx: cannot update store '{}': {why}",
                    diag::visible(name)
                ));
                if stores::is_configured(&layout, name) {
                    failed = true;
                } else {
                    absent = true;
                }
            }
        }
    }
    // A name with no store under it is a usage error (2); an update that failed is a run that
    // failed (1), and it is the one that says so when a batch holds both.
    if failed {
        ExitCode::FAILURE
    } else if absent {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// The lines that say what `updated` changed in its store's listing. Of the plugins it dropped, the
/// ones installed from it are named: a store cannot remove what it has handed out, and nothing else
/// says that one is no longer looked after.
fn told_moves(
    layout: &crate::store::Layout,
    updated: &stores::Updated,
    pal: &style::Palette,
) -> String {
    let stores::Moves {
        added,
        changed,
        gone,
    } = &updated.moves;
    let (mut upgrades, mut withdrawn) = (false, Vec::new());
    // The plugins directory is read for what it answers alone: reading it says what it cannot read.
    if !(changed.is_empty() && gone.is_empty()) {
        let installed = InstalledIndex::scan(layout);
        let held = |name: &String| installed.installed_from(name, &updated.name);
        upgrades = changed.iter().any(held);
        withdrawn.extend(gone.iter().filter(|name| held(name)).cloned());
    }
    render_store_moves(added, changed, upgrades, &withdrawn, pal)
}

/// The exit for a store operation that failed on `name`: a name no store is configured under is a
/// usage error (2), the exit every verb gives a name that names nothing; anything else is a run
/// that failed (1).
fn store_failure(layout: &crate::store::Layout, name: &str) -> ExitCode {
    if stores::is_configured(layout, name) {
        ExitCode::FAILURE
    } else {
        ExitCode::from(2)
    }
}

/// Split `store install`'s arguments into the store and the plugin it names, `None` when fewer
/// than those two operands were given (which the caller answers with the synopsis), or the first
/// token the verb does not take. Pure, so the accepted shapes are pinned without a data directory.
///
/// This verb installs exactly one plugin, so a third operand is refused rather than dropped:
/// `store install mine kp vault` placing `kp` alone and exiting 0 reports a success the user reads
/// as covering both, and only the next launch tells them otherwise.
fn parse_store_install_args(args: &[OsString]) -> Result<Option<(&str, &str)>, String> {
    let mut operands: Vec<&str> = Vec::new();
    for a in args {
        match a.to_str() {
            Some(word) if !word.starts_with('-') && operands.len() < 2 => operands.push(word),
            other => return Err(other.unwrap_or("(non-UTF-8)").to_string()),
        }
    }
    Ok(match operands.as_slice() {
        [store, plugin] => Some((*store, *plugin)),
        _ => None,
    })
}

/// `sbx plugins store install <store> <plugin>`: install a resolver plugin a configured store
/// lists, by name. The store's cached catalogue (verified when the store was added or updated)
/// pins the plugin's content by hash; the install verifies that hash, reconciles the catalogue's
/// advertised name and scheme against the plugin's manifest, and places it exactly as a local
/// install would. A deliberate user act. Reads only the owner-only cache — no fetch, no network.
/// A name that is not a configured store's exits 2; a configured store that refuses exits 1.
fn plugins_store_install(args: &[OsString]) -> ExitCode {
    let operands = match parse_store_install_args(args) {
        Ok(operands) => operands,
        Err(bad) => {
            diag::error(&format!(
                "sbx: unexpected argument '{}'",
                diag::visible(&bad)
            ));
            errln!(
                "sbx: usage: {}",
                help::synopsis_of(&["plugins", "store", "install"])
            );
            return ExitCode::from(2);
        }
    };
    let Some((store_name, plugin_name)) = operands else {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "store", "install"])
        ));
        return ExitCode::from(2);
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    match stores::install_plugin(&layout, store_name, plugin_name) {
        Ok(installed) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!(
                "{}",
                render_plugin_installed(
                    &installed.name,
                    installed.scheme.as_deref(),
                    installed.kind,
                    Some(store_name),
                    &pal,
                )
            );
            provision_configured_programs(&layout, &installed.name)
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot install plugin: {why}"));
            store_failure(&layout, store_name)
        }
    }
}

/// `sbx plugins store info <name> [<plugin>] [--json]`: a configured remote store in detail — its
/// origin URL, the pinned public key, the accepted catalogue revision, and each plugin it lists —
/// or one of those plugins ([`info_of_a_listed_plugin`]). Reads only the owner-only cache (trusted
/// by location): no fetch, no network. What it lists is the answer, so a catalogue that cannot be
/// read fails it.
fn plugins_store_info(name: Option<&str>, plugin: Option<&str>, json: bool) -> ExitCode {
    let Some(name) = name else {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "store", "info"])
        ));
        return ExitCode::from(2);
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let cfg = match stores::read_configured(&layout, name) {
        Ok(cfg) => cfg,
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            return store_failure(&layout, name);
        }
    };
    if let Some(plugin) = plugin {
        return info_of_a_listed_plugin(&layout, &cfg, plugin, json);
    }
    let catalogue = stores::cached_catalogue(&layout, name);
    if json {
        let installed = InstalledIndex::scan(&layout);
        let doc = store_document(&layout, &cfg, &catalogue, &installed, false);
        if let Err(code) = crate::print_json("plugins store info", &doc) {
            return code;
        }
        return match catalogue {
            Ok(_) => ExitCode::SUCCESS,
            Err(why) => {
                diag::error(&format!("sbx: store '{name}': {why}"));
                ExitCode::FAILURE
            }
        };
    }

    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    outln!("{h}store{r} {n}'{}'{r}", cfg.name);
    outln!("  url:      {}", stores::shown_url(&cfg.url));
    outln!("  key:      {}", catalogue::to_hex(&cfg.pubkey));
    if cfg.tofu {
        // Three facts a user has to hold together, so none is left implied: the catalogue *is*
        // checked, that check cannot establish whose key it is, and the pin still has teeth.
        outln!("  trust:    the key this store shipped, accepted on first use");
        outln!("            the catalogue verifies against it on every fetch, but nothing");
        outln!("            outside this store confirms the key is its author's");
        outln!("            (a later key change is still refused)");
        outln!(
            "            {dim}confirm it with: sbx plugins store verify {name} \
             --key <the key you obtained>{r}"
        );
    } else {
        outln!("  trust:    a key you supplied out of band, pinned");
    }
    outln!("  revision: {}", cfg.locked_rev);
    match catalogue {
        Ok(cat) if cat.plugins.is_empty() => outln!("  plugins:  (none)"),
        Ok(cat) => {
            // The same rows `store list` prints, including which are already in place and what
            // holds the name or scheme of those that are not — the catalogue alone cannot say.
            let installed = InstalledIndex::scan(&layout);
            outln!("  plugins:");
            print_listed(
                &listed_from_catalogue(&cat),
                name,
                &installed,
                false,
                "    ",
                &pal,
            );
            outln!(
                "  {dim}(see what one asks for with: sbx plugins store info {name} <plugin>){r}"
            );
            outln!("  {dim}(install one with: sbx plugins store install {name} <plugin>){r}");
        }
        Err(why) => {
            diag::error(&format!("sbx: store '{name}': {why}"));
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// `sbx plugins store info <name> <plugin>`: what a plugin the store `cfg` lists declares and asks
/// to reach, before anything of it is placed. It is the page [`plugins_info`] has of an installed
/// one, read from the checkout the signed catalogue pins.
fn info_of_a_listed_plugin(
    layout: &store::Layout,
    cfg: &stores::Configured,
    name: &str,
    json: bool,
) -> ExitCode {
    let store = cfg.name.as_str();
    let mut unplaced = Vec::new();
    let (entry, plugin) = match stores::listed_plugin(layout, store, name, &mut unplaced) {
        Ok(listed) => listed,
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            return ExitCode::FAILURE;
        }
    };
    for line in &unplaced {
        diag::warn(line);
    }
    let installed = InstalledIndex::scan(layout);
    let listed = Listed::of(name, &entry);
    if json {
        let here = config_here(GRANT_UNREAD);
        let here = here.as_ref();
        let (mut doc, dir, grant) = match &plugin {
            plugins::Plugin::Resolver(p) => (resolver_document(p), &p.dir, &p.sandbox),
            plugins::Plugin::Broker(p) => (broker_document(p, here), &p.dir, &p.sandbox),
            plugins::Plugin::Signer(p) => (signer_document(p), &p.dir, &p.sandbox),
        };
        let built = listed
            .in_place_from(store, &installed)
            .then_some(dir.as_path());
        doc["host"] = host_document(layout, built, name, grant, here);
        // How it stands here, in the fields the listing of the store has for it.
        let row = listed.document(layout, store, &installed);
        for field in ["sha256", "state", "why", "other_key", "gains", "refused"] {
            doc[field] = row[field].clone();
        }
        doc["store"] = store.into();
        doc["rev"] = cfg.locked_rev.into();
        return match crate::print_json("plugins store info", &doc) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let standing = listed.standing(store, &installed);
    let tree = Tree::Listed {
        store,
        rev: cfg.locked_rev,
        marker: standing.marker(&pal),
        in_place: listed.in_place_from(store, &installed),
    };
    match &plugin {
        plugins::Plugin::Resolver(p) => info_resolver(layout, p, &tree, &pal),
        plugins::Plugin::Broker(p) => info_broker(layout, p, &tree, &pal),
        plugins::Plugin::Signer(p) => info_signer(layout, p, &tree, &pal),
    }
    if installed.whole && standing == Standing::Free {
        outln!(
            "{}(install it with: sbx plugins store install {store} {name}){}",
            pal.dim,
            pal.reset
        );
    }
    ExitCode::SUCCESS
}

/// The store and the key the arguments of `store verify` name, or the usage exit having said what
/// they do not.
fn parse_store_verify_args(args: &[OsString]) -> Result<(&str, &str), ExitCode> {
    let usage = format!(
        "sbx: usage: {}",
        help::synopsis_of(&["plugins", "store", "verify"])
    );
    let (mut name, mut key) = (None, None);
    let mut it = args.iter();
    while let Some(tok) = it.next() {
        match tok.to_str() {
            Some("--key") => {
                key = Some(flag_value(
                    &mut it,
                    "plugins store verify",
                    "--key",
                    KEY_VALUE,
                    &usage,
                )?)
            }
            Some(other) if !other.starts_with('-') && name.is_none() => name = Some(other),
            other => {
                diag::error(&format!(
                    "sbx: unexpected argument '{}'",
                    diag::visible(other.unwrap_or("(non-UTF-8)"))
                ));
                errln!("{usage}");
                return Err(ExitCode::from(2));
            }
        }
    }
    let (Some(name), Some(key)) = (name, key) else {
        errln!("{usage}");
        return Err(ExitCode::from(2));
    };
    Ok((name, key))
}

/// `sbx plugins store verify <name> --key <hex|@file>`: confirm a configured store's pinned key
/// against one obtained from a source the store does not control. It is the way out of the
/// trust-on-first-use caution, which otherwise stands forever — a warning that can never be
/// resolved is one a user stops reading.
///
/// It changes no enforcement: the pinned key is untouched, and a fetch verifies the catalogue
/// against it either way. A mismatch is refused and changes nothing, and exits 1; a name that is
/// not a configured store's exits 2, as an unknown name does everywhere. No fetch, no network.
fn plugins_store_verify(args: &[OsString]) -> ExitCode {
    let (name, key) = match parse_store_verify_args(args) {
        Ok(asked) => asked,
        Err(code) => return code,
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let pubkey = match stores::parse_pubkey_arg(key) {
        Ok(k) => k,
        Err(why) => {
            diag::error(&format!("sbx: invalid --key: {why}"));
            return ExitCode::from(2);
        }
    };
    match stores::verify_key(&layout, name, pubkey) {
        Ok(outcome) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!(
                "{}",
                render_store_verified(name, outcome == stores::Verified::AlreadyPinned, &pal)
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            store_failure(&layout, name)
        }
    }
}

/// `sbx plugins store rekey <name> (--key <hex|@file> | --trust) [--yes]`: replace the key pinned
/// for a configured store, for a store that legitimately rotated its signing key — which `update`
/// refuses, correctly, since a pinned key is the whole point.
///
/// Loud by construction: the alert names both keys and what the exchange means, and a terminal is
/// asked to confirm. Without a terminal it refuses unless `--yes` says the operator meant it, so
/// nothing rotates a signing identity unattended by accident. `--trust` re-accepts whatever the
/// store now ships, which is the weak form and is flagged as such afterwards.
fn plugins_store_rekey(args: &[OsString]) -> ExitCode {
    let usage = format!(
        "sbx: usage: {}",
        help::synopsis_of(&["plugins", "store", "rekey"])
    );
    let (mut name, mut key) = (None, None);
    let (mut trust, mut yes) = (false, false);
    let mut it = args.iter();
    while let Some(tok) = it.next() {
        match tok.to_str() {
            // Read as the flag's absence, a `--key` whose value is missing or not text would leave
            // `--trust` alone on the line, and that re-accepts whatever key the store now ships.
            Some("--key") => {
                match flag_value(&mut it, "plugins store rekey", "--key", KEY_VALUE, &usage) {
                    Ok(v) => key = Some(v),
                    Err(code) => return code,
                }
            }
            Some("--trust") => trust = true,
            Some("--yes") => yes = true,
            Some(other) if !other.starts_with('-') && name.is_none() => name = Some(other),
            other => {
                diag::error(&format!(
                    "sbx: unexpected argument '{}'",
                    diag::visible(other.unwrap_or("(non-UTF-8)"))
                ));
                errln!("{usage}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(name) = name else {
        errln!("{usage}");
        return ExitCode::from(2);
    };
    if key.is_some() && trust {
        diag::error(
            "sbx: --key and --trust are mutually exclusive: --key pins a key you supply, \
             --trust re-accepts the one the store now ships",
        );
        return ExitCode::from(2);
    }
    if key.is_none() && !trust {
        diag::error(
            "sbx: supply --key <hex|@file> with the new key, or --trust to re-accept the one \
             the store now ships (weaker)",
        );
        return ExitCode::from(2);
    }
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let Some(git) = store::resolve_git() else {
        diag::error("sbx: git is not on PATH — a remote plugin store is a git repository");
        return ExitCode::FAILURE;
    };
    let cfg = match stores::read_configured(&layout, name) {
        Ok(cfg) => cfg,
        Err(why) => {
            diag::error(&format!("sbx: {why}"));
            return store_failure(&layout, name);
        }
    };
    let choice = match key {
        Some(k) => match stores::parse_pubkey_arg(k) {
            Ok(k) => stores::TrustChoice::Pinned(k),
            Err(why) => {
                diag::error(&format!("sbx: invalid --key: {why}"));
                return ExitCode::from(2);
            }
        },
        None => stores::TrustChoice::Tofu,
    };

    // The alert precedes the fetch: what it describes — replacing this store's signing identity —
    // is decided here, whatever the new key turns out to be.
    let epal = style::Palette::for_stream(std::io::stderr().is_terminal());
    let new_shown = match &choice {
        stores::TrustChoice::Pinned(k) => catalogue::to_hex(k),
        stores::TrustChoice::Tofu => "(whatever key the store now ships)".to_string(),
    };
    err!(
        "{}",
        render_store_rekey_alert(name, &catalogue::to_hex(&cfg.pubkey), &new_shown, &epal)
    );
    if !yes && !crate::cli::confirm::ask("rotate this store's key?", "this rotation is intentional")
    {
        diag::error("sbx: not rotating the store's key");
        return ExitCode::FAILURE;
    }

    match stores::rekey(&layout, name, &choice, &git) {
        Ok(done) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!(
                "{}",
                render_store_rekeyed(
                    &done.name,
                    &catalogue::to_hex(&done.old_pubkey),
                    &catalogue::to_hex(&done.new_pubkey),
                    done.tofu,
                    done.rev,
                    done.catalogue.plugins.len(),
                    &pal
                )
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot rotate the store's key: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// `sbx plugins store rm <name>`: remove a configured remote store from the cache. Host-level,
/// like `add`; refuses a name that is not configured.
fn plugins_store_remove(name: Option<&str>) -> ExitCode {
    let Some(name) = name else {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "store", "rm"])
        ));
        return ExitCode::from(2);
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    match stores::remove(&layout, name) {
        Ok(()) => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_removed(Some("store"), name, &pal));
            ExitCode::SUCCESS
        }
        Err(why) => {
            diag::error(&format!("sbx: cannot remove store: {why}"));
            store_failure(&layout, name)
        }
    }
}

/// `sbx plugins store list`: every configured store with its accepted revision, expanded to the
/// plugins it lists — each with its scheme, version, description, and whether it is already
/// installed from that store. No fetch, no network.
fn plugins_store_list_cmd(args: &[OsString]) -> ExitCode {
    let (json, args) = crate::split_json_flag(args);
    let args = &args[..];
    let (only_installed, only_store) = match parse_store_list_args(args) {
        Ok(parsed) => parsed,
        Err(bad) => {
            diag::error(&format!(
                "sbx: unexpected argument '{}'",
                diag::visible(&bad)
            ));
            errln!(
                "sbx: usage: {}",
                help::synopsis_of(&["plugins", "store", "list"])
            );
            return ExitCode::from(2);
        }
    };
    plugins_store_list(only_installed, only_store.as_deref(), json)
}

/// Split `store list`'s arguments into (`--installed`, the store to restrict to), or the first
/// argument that is neither. Pure, so the accepted shapes are pinned without a data directory.
///
/// A bare word names the store. Listing every configured store stays the default, but once there
/// is more than one that stops answering "what does *this* one offer" without the reader
/// filtering by eye. A second bare word is an error rather than a silent overwrite: it means the
/// caller expected something the verb does not do.
fn parse_store_list_args(args: &[OsString]) -> Result<(bool, Option<String>), String> {
    let mut only_installed = false;
    let mut only_store: Option<String> = None;
    for a in args {
        match a.to_str() {
            Some("--installed") => only_installed = true,
            Some(word) if !word.starts_with('-') && only_store.is_none() => {
                only_store = Some(word.to_string());
            }
            other => return Err(other.unwrap_or("(non-UTF-8)").to_string()),
        }
    }
    Ok((only_installed, only_store))
}

/// One listed plugin: the shape `store list` and `store info` both reduce a catalogue to.
///
/// Rendering them through one function keeps the two listings identical in what they show and in
/// what `--installed` means.
struct Listed<'a> {
    name: &'a str,
    /// What kind of plugin the source lists. It decides how the entry names itself, since only one
    /// kind has a namespace to name.
    kind: crate::plugins::PluginKind,
    /// The scheme, for a resolver. `None` for a broker, which claims none.
    scheme: Option<&'a str>,
    version: Option<&'a str>,
    description: Option<&'a str>,
    /// The digest the catalogue pins for this entry, when it comes from one. It is the exact
    /// artifact the store lists, so comparing it against what an install recorded answers "is what
    /// I have the build this store offers" without reading a version string at all.
    sha256: Option<&'a str>,
}

impl Listed<'_> {
    /// Whether the entry is in place from `store`: what `--installed` keeps.
    fn in_place_from(&self, store: &str, installed: &InstalledIndex) -> bool {
        installed.installed_from(self.name, store)
    }
}

impl<'a> Listed<'a> {
    /// The plugin a catalogue lists as `name`.
    fn of(name: &'a str, entry: &'a catalogue::CatalogueEntry) -> Self {
        Listed {
            name,
            kind: entry.kind,
            scheme: entry.scheme.as_deref(),
            version: Some(&entry.version),
            description: Some(&entry.description),
            sha256: Some(&entry.sha256),
        }
    }

    /// How it stands on this machine, listed by `store`.
    fn standing(&self, store: &str, installed: &InstalledIndex) -> Standing {
        installed.standing(self.name, self.scheme, self.version, self.sha256, store)
    }

    /// It as a document, listed by `store`.
    fn document(
        &self,
        layout: &store::Layout,
        store: &str,
        installed: &InstalledIndex,
    ) -> serde_json::Value {
        // An entry nothing known stands in the way of may still be held by a plugin that could not
        // be read.
        let standing = self.standing(store, installed);
        let untold = !installed.whole && standing == Standing::Free;
        let standing = (!untold).then_some(standing);
        let told = standing.as_ref().map(Standing::told);
        let other = matches!(standing, Some(Standing::OtherBuild(_)));
        let gains = other.then(|| stores::gains_ahead(layout, store, self.name));
        let held = installed.by_name.get(self.name);
        // Told of the build it was as well: files that changed are put back from the store, whose
        // key is then the one the plugin comes under.
        let here = other || standing == Some(Standing::Installed);
        let other_key = here.then(|| held.is_some_and(|held| held.other_key));
        serde_json::json!({
            "name": self.name,
            "kind": self.kind.token(),
            "scheme": self.scheme,
            "version": self.version.map(plugins::shown_version),
            "description": self.description.map(plugins::shown_description),
            "sha256": self.sha256,
            "state": told.map(|(state, _)| state),
            "why": told.and_then(|(_, why)| why),
            "other_key": other_key,
            "gains": gains.as_ref().and_then(|gains| gains.as_ref().ok()),
            "refused": gains.as_ref().and_then(|gains| gains.as_ref().err()),
        })
    }
}

/// Print one source's entries at `indent`, keeping only the installed ones when asked, and return
/// how many were shown — so the caller can say a source has nothing installed rather than leaving a
/// bare heading. Every entry carries the marker that says whether it is in place, or what holds its
/// name or scheme.
fn print_listed(
    entries: &[Listed],
    store: &str,
    installed: &InstalledIndex,
    only_installed: bool,
    indent: &str,
    pal: &style::Palette,
) -> usize {
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let mut shown = 0;
    for e in entries {
        if only_installed && !e.in_place_from(store, installed) {
            continue;
        }
        shown += 1;
        out!(
            "{indent}{n}{}{r}  {dim}({}){r}",
            e.name,
            match e.scheme {
                Some(scheme) => format!("{scheme}://"),
                None => e.kind.token().to_string(),
            }
        );
        if let Some(v) = e.version.filter(|v| !v.is_empty()) {
            out!("  v{}", plugins::shown_version(v));
        }
        outln!("{}", e.standing(store, installed).marker(pal));
        if let Some(d) = e.description.filter(|d| !d.is_empty()) {
            outln!("{indent}  {dim}{}{r}", plugins::shown_description(d));
        }
    }
    shown
}

/// Print at `indent` the plugins installed from `store` that `catalogue` no longer lists. Returns
/// how many there are.
fn print_delisted(
    catalogue: &catalogue::Catalogue,
    store: &str,
    installed: &InstalledIndex,
    indent: &str,
    pal: &style::Palette,
) -> usize {
    let mut shown = 0;
    for (name, plugin) in installed.delisted(store, catalogue) {
        shown += 1;
        out!("{indent}{}{name}{}", pal.name, pal.reset);
        if let Some(v) = plugin.version.as_deref().filter(|v| !v.is_empty()) {
            out!("  v{}", plugins::shown_version(v));
        }
        outln!("  {}[{}]{}", pal.warn, plugin.withdrawn(), pal.reset);
    }
    shown
}

/// The line closing a store's block: how to install from it, or — under `--installed`, with
/// nothing shown — that nothing from it is in place. One of the two always prints, so a store is
/// never left as a heading with no explanation.
///
/// A store is the only source a plugin is listed from: sbx ships no catalogue of its own, so the
/// command and the phrasing are this one case rather than a parameter.
fn print_store_footer(
    shown: usize,
    only_installed: bool,
    indent: &str,
    store: &str,
    pal: &style::Palette,
) {
    let (dim, r) = (pal.dim, pal.reset);
    if !only_installed {
        outln!("{indent}{dim}(install one with: sbx plugins store install {store} <plugin>){r}");
    } else if shown == 0 {
        outln!("{indent}{dim}(nothing from this store is installed){r}");
    }
}

/// How a catalogue entry names its namespace: the scheme a resolver answers for, or the type of a
/// plugin that claims none. One place, so a listing and a confirmation never spell it differently.
fn catalogue_label(e: &catalogue::CatalogueEntry) -> String {
    match &e.scheme {
        Some(scheme) => format!("{scheme}://"),
        None => e.kind.token().to_string(),
    }
}

/// The entries a remote catalogue lists, in the shared shape.
fn listed_from_catalogue(cat: &catalogue::Catalogue) -> Vec<Listed<'_>> {
    cat.plugins
        .iter()
        .map(|(name, e)| Listed::of(name, e))
        .collect()
}

/// One configured store as a document: what it is, and each plugin its catalogue lists with how it
/// stands on this machine. `only_installed` keeps the entries in place from it.
fn store_document(
    layout: &store::Layout,
    cfg: &stores::Configured,
    catalogue: &Result<catalogue::Catalogue, String>,
    installed: &InstalledIndex,
    only_installed: bool,
) -> serde_json::Value {
    let name = cfg.name.as_str();
    let entries: Vec<serde_json::Value> = match catalogue {
        Ok(cat) => listed_from_catalogue(cat)
            .iter()
            .filter(|e| !only_installed || e.in_place_from(name, installed))
            .map(|e| e.document(layout, name, installed))
            .collect(),
        Err(_) => Vec::new(),
    };
    serde_json::json!({
        "name": name,
        "url": stores::shown_url(&cfg.url),
        "key": catalogue::to_hex(&cfg.pubkey),
        "locked_rev": cfg.locked_rev,
        // The human listing marks this `[key not confirmed elsewhere]`; the field says the same
        // thing without the bracket, because it is the one fact here a consumer might gate on.
        "key_unconfirmed": cfg.tofu,
        "catalogue_readable": catalogue.is_ok(),
        "catalogue_error": catalogue.as_ref().err(),
        // Null when what the store lists is not known.
        "delisted": catalogue.as_ref().ok().map(|catalogue| installed
            .delisted(name, catalogue)
            .map(|(name, plugin)| serde_json::json!({
                "name": name,
                "version": plugin.version.as_deref().map(plugins::shown_version),
                "why": plugin.withdrawn(),
                "other_key": plugin.other_key,
            }))
            .collect::<Vec<_>>()),
        "plugins": entries,
    })
}

/// The body of `store list`. `only_installed` keeps just the entries in place from the source being
/// listed, for answering "what do I actually have from here" without reading past everything on
/// offer. The sources themselves are still all shown: a store with nothing installed says so,
/// rather than vanishing and leaving the user unsure whether it is configured at all.
fn plugins_store_list(only_installed: bool, only_store: Option<&str>, json: bool) -> ExitCode {
    // The stores are in the data directory, so without one the answer is not that there are none.
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let installed = InstalledIndex::scan(&layout);
    // What is installed is the whole of what `--installed` asks, so the command fails when that
    // could not all be read, nor what a store lists. Without the flag the listing still answers
    // what the stores it could read offer.
    let untold = !installed.whole;
    let mut unread = untold;
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);

    // Configured stores, read from their owner-only caches (trusted by location). Each is expanded
    // down to its plugins: a bare count would say a store has something to offer without saying
    // what, which is the one question this command exists to answer.
    // The store names are the answer this command gives, so a stores directory that cannot be read
    // fails it: rendering the listing anyway would print "no remote stores are configured" under
    // the warning that says they could not be read.
    let mut names = match stores::list(&layout) {
        Ok(names) => names,
        Err(why) => {
            diag::error(&format!("sbx: cannot list the configured stores: {why}"));
            return ExitCode::FAILURE;
        }
    };
    // A name that matches nothing is refused rather than rendered as an empty listing: "no such
    // store" and "this store lists nothing" are different answers, and only one of them is a typo.
    if let Some(want) = only_store {
        if !names.iter().any(|n| n == want) {
            diag::error(&format!(
                "sbx: no configured plugin store named '{}'",
                diag::visible(want)
            ));
            if !names.is_empty() {
                let shown: Vec<String> = names.iter().map(|n| diag::visible(n)).collect();
                errln!("sbx: configured stores: {}", shown.join(", "));
            }
            return ExitCode::from(2);
        }
        names.retain(|n| n == want);
    }
    // The two "nothing to list" exits come before the human listing and after the JSON one: a
    // consumer asking for a document must get one whether or not there are stores, or it has to
    // tell an empty result from a command that printed prose. The human reader wants the opposite —
    // the line that says how to add a store.
    if names.is_empty() {
        if json {
            if let Err(code) = crate::print_json(
                "plugins store list",
                &serde_json::json!({ "stores": Vec::<serde_json::Value>::new() }),
            ) {
                return code;
            }
            return ExitCode::SUCCESS;
        }
        outln!("{h}configured plugin stores:{r} (none)");
        outln!(
            "  {dim}(add one with: sbx plugins store add --name <n> --url <git-url> \
             --key <hex>){r}"
        );
        return ExitCode::SUCCESS;
    }
    if json {
        let mut stores_out: Vec<serde_json::Value> = Vec::new();
        for name in &names {
            // Said as the human listing says it: a configured store that leaves the document
            // without a word reads as one that is not configured. The name is a directory of
            // `<data>/stores` as `stores::list` found it, which is what was just refused, so it is
            // written out.
            let cfg = match stores::read_configured(&layout, name) {
                Ok(cfg) => cfg,
                Err(why) => {
                    unread = true;
                    diag::warn(&format!("store '{}': {why}", diag::visible(name)));
                    continue;
                }
            };
            let catalogue = stores::cached_catalogue(&layout, name);
            if let Err(why) = &catalogue {
                unread = true;
                diag::warn(&format!("store '{name}': {why}"));
            }
            stores_out.push(store_document(
                &layout,
                &cfg,
                &catalogue,
                &installed,
                only_installed,
            ));
        }
        if let Err(code) = crate::print_json(
            "plugins store list",
            &serde_json::json!({ "stores": stores_out }),
        ) {
            return code;
        }
    } else {
        outln!("{h}configured plugin stores{r} (update with: sbx plugins store update <name>):");
        for name in &names {
            // A name refused here is a directory of `<data>/stores` held to nothing yet: written
            // out, as the JSON listing writes it.
            let cfg = match stores::read_configured(&layout, name) {
                Ok(cfg) => cfg,
                Err(why) => {
                    unread = true;
                    diag::warn(&format!("store '{}': {why}", diag::visible(name)));
                    continue;
                }
            };
            let catalogue = stores::cached_catalogue(&layout, name);
            let detail = match &catalogue {
                Ok(cat) => {
                    let count = cat.plugins.len();
                    format!("{count} plugin{}", if count == 1 { "" } else { "s" })
                }
                Err(_) => "catalogue unreadable".to_string(),
            };
            // What is missing is a *second source* for the key, not verification as such: the
            // catalogue is signature-checked against this key on every fetch. The marker states the
            // gap; the line under it names the command that closes it, because a flag with no way
            // out is one a user learns to scroll past. A key the user supplied needs neither.
            let marker = if cfg.tofu {
                format!("  {}[key not confirmed elsewhere]{r}", pal.warn)
            } else {
                String::new()
            };
            outln!(
                "  {n}{name}{r}  {dim}(rev {}, {detail}){r}{marker}",
                cfg.locked_rev
            );
            if cfg.tofu {
                outln!(
                    "    {dim}(confirm its key with: sbx plugins store verify {name} \
                 --key <the key you obtained>){r}"
                );
            }
            match &catalogue {
                Ok(cat) => {
                    let mut shown = print_listed(
                        &listed_from_catalogue(cat),
                        name,
                        &installed,
                        only_installed,
                        "    ",
                        &pal,
                    );
                    if only_installed {
                        shown += print_delisted(cat, name, &installed, "    ", &pal);
                    }
                    if shown > 0 || !untold || !only_installed {
                        print_store_footer(shown, only_installed, "    ", name, &pal);
                    }
                }
                Err(why) => {
                    unread = true;
                    diag::warn(&format!("store '{name}': {why}"));
                }
            }
        }
    }
    if unread && only_installed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The plugins the arguments of `rm` name, each once, or the usage exit having said what they do
/// not.
fn parse_remove_args(args: &[OsString]) -> Result<Vec<&str>, ExitCode> {
    let mut names: Vec<&str> = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some(tok) if tok.starts_with('-') => {
                diag::error(&format!(
                    "sbx: plugins rm: unknown option `{}`",
                    diag::visible(tok)
                ));
                diag::error(&format!(
                    "sbx: usage: {}",
                    help::synopsis_of(&["plugins", "rm"])
                ));
                return Err(ExitCode::from(2));
            }
            Some(tok) => names.push(tok),
            None => {
                diag::error("sbx: plugins rm: argument is not valid UTF-8");
                return Err(ExitCode::from(2));
            }
        }
    }
    if names.is_empty() {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "rm"])
        ));
        return Err(ExitCode::from(2));
    }
    for name in &names {
        if let Err(why) = plugins::validate_install_name(name) {
            diag::error(&format!("sbx: cannot remove plugin: {why}"));
            return Err(ExitCode::from(2));
        }
    }
    crate::cli::dedupe_names(&mut names);
    Ok(names)
}

/// `sbx plugins rm <name>...`: remove installed plugins by the name of their directory, which
/// `list` shows as the plugin's own name, and names under the plugin where a tree placed by hand
/// carries another ([`plugins::listed_removal`]). Host-level, like `install`; refuses an unsafe
/// name or a directory that is not a plugin.
///
/// Several names may be given in one call, like `sbx app rm`. Each is removed independently, so one
/// name failing (not installed, or a directory carrying no `plugin.toml`) leaves the others removed
/// and only colours the exit code. Every name is validated *before* the first removal — a removal is
/// destructive, so a typo at the end of the list must not cost the plugins before it — which is also
/// what keeps an unsafe name away from the data directory it would be joined to.
fn plugins_remove(args: &[OsString]) -> ExitCode {
    let names = match parse_remove_args(args) {
        Ok(names) => names,
        Err(code) => return code,
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let mut had_error = false;
    let mut absent = false;
    for name in &names {
        match plugins::remove(&layout, name) {
            Ok(removed) => {
                outln!("{}", render_removed(None, name, &pal));
                let (dim, r) = (pal.dim, pal.reset);
                if !removed.installed {
                    outln!("  {dim}it was no longer installed: this is what it had left{r}");
                }
                if removed.state {
                    outln!("  {dim}its private state, what it kept between runs, went with it{r}");
                }
                // What could not be deleted is named. The plugin is gone from the registry either
                // way (its tree was renamed aside first), but a leftover state directory holds
                // what a `state = true` plugin persisted, which for a resolver is a live
                // credential: a verb that reported the removal has to report that too. It lies under
                // the data directory, whose path its variable chose: written out.
                for path in removed.left {
                    diag::warn(&format!(
                        "`{name}` is removed, but `{}` could not be deleted and still holds what \
                         the plugin kept — remove it by hand",
                        diag::visible_path(&path)
                    ));
                }
            }
            Err(why) => {
                diag::error(&format!("sbx: cannot remove plugin: {why}"));
                match why {
                    plugins::RemoveError::Unknown(_) => absent = true,
                    plugins::RemoveError::Failed(_) => had_error = true,
                }
            }
        }
    }
    // A name with nothing to remove is a usage error (2); a removal that failed is a run that failed
    // (1), and it is the one that says so when a batch holds both.
    if had_error {
        ExitCode::FAILURE
    } else if absent {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// What an installed plugin's store says about it now — the one comparison `upgrade` and the store
/// listings both make. Everything is read from the *cached* catalogue, so it is only as current as
/// the last `sbx plugins store update`; the revision travels with the verdict so no output can
/// claim currency without saying against what.
struct StoreVerdict {
    store: String,
    rev: u64,
    listed_version: String,
    /// `false` when the catalogue pins a different tree than the one that was installed.
    current: bool,
    /// Why no comparison was possible, when none was.
    unknown: Option<String>,
    /// Whether that is because the store's catalogue could not be read, rather than something known
    /// of the plugin: whether its store lists another build is then not known.
    unread: bool,
}

/// Ask a plugin's origin store what it lists for it now.
fn store_verdict(
    layout: &store::Layout,
    dir_name: &str,
    installed: &InstalledPlugin,
) -> Option<StoreVerdict> {
    let plugins::origin::Origin::Store { store: name, .. } = &installed.origin else {
        return None;
    };
    let unknown = |why: String, unread: bool| {
        Some(StoreVerdict {
            store: name.clone(),
            rev: 0,
            listed_version: String::new(),
            current: false,
            unknown: Some(why),
            unread,
        })
    };
    // A store that was removed leaves its plugins in place, so this is known of the plugin and is
    // not a catalogue that could not be read.
    if !stores::is_configured(layout, name) {
        let why = format!(
            "store '{}' is no longer configured — `sbx plugins store add` adds it again, for new \
             versions",
            diag::visible(name)
        );
        return unknown(why, false);
    }
    let catalogue = match stores::cached_catalogue(layout, name) {
        Ok(c) => c,
        Err(why) => {
            return unknown(
                format!("its store's catalogue cannot be read ({why})"),
                true,
            );
        }
    };
    let Some(entry) = catalogue.plugins.get(dir_name) else {
        let why = format!("store '{name}' no longer lists a plugin named `{dir_name}`");
        return unknown(why, false);
    };
    let Some(ours) = installed.digest.as_deref() else {
        return unknown(
            "no digest was recorded when it was installed — reinstall it to make it comparable"
                .to_string(),
            false,
        );
    };
    Some(StoreVerdict {
        store: name.clone(),
        rev: catalogue.rev,
        listed_version: entry.version.clone(),
        current: entry.sha256 == ours,
        unknown: None,
        unread: false,
    })
}

/// Tell what a build may do that the one it replaces could not ([`plugins::Installed::gains`]), a
/// line for each after `lead`, under the line of its plugin.
fn tell_gains(lead: &str, gains: &[String], pal: &style::Palette) {
    for gain in gains {
        outln!("    {}{lead} {gain}{}", pal.warn, pal.reset);
    }
}

/// What the arguments of `upgrade` ask for.
#[derive(Debug, PartialEq, Eq)]
struct UpgradeAsk<'a> {
    /// The plugin they name, or every one installed from a store.
    name: Option<&'a str>,
    dry_run: bool,
    /// The dry run as a document.
    json: bool,
}

/// What the arguments of `upgrade` ask for, or the usage exit having said what they do not.
fn parse_upgrade_args(args: &[OsString]) -> Result<UpgradeAsk<'_>, ExitCode> {
    let mut name: Option<&str> = None;
    let (mut dry_run, mut json) = (false, false);
    for a in args {
        match a.to_str() {
            Some("--dry-run") => dry_run = true,
            Some("--json") => json = true,
            Some(tok) if !tok.starts_with('-') && name.is_none() => name = Some(tok),
            other => {
                diag::error(&format!(
                    "sbx: plugins upgrade: unexpected argument {:?}",
                    other.unwrap_or("(not utf-8)")
                ));
                diag::note(&format!(
                    "usage: {}",
                    help::synopsis_of(&["plugins", "upgrade"])
                ));
                return Err(ExitCode::from(2));
            }
        }
    }
    // The document tells what an upgrade would do. One that does it builds programs, whose output
    // would share the stream with it.
    if json && !dry_run {
        diag::error("sbx: plugins upgrade: `--json` goes with `--dry-run`");
        diag::note(&format!(
            "usage: {}",
            help::synopsis_of(&["plugins", "upgrade"])
        ));
        return Err(ExitCode::from(2));
    }
    Ok(UpgradeAsk {
        name,
        dry_run,
        json,
    })
}

/// What an upgrade finds of one installed plugin.
enum Due {
    /// It came from no store: there is nothing to upgrade it from.
    NoStore,
    /// It cannot be compared ([`StoreVerdict::unknown`]).
    Unknown(StoreVerdict),
    /// It is the build its store lists.
    Current(StoreVerdict),
    /// It would be replaced: its store lists another build, or its files are not the ones that were
    /// installed any more (`changed`).
    Stale {
        verdict: StoreVerdict,
        changed: bool,
    },
}

/// What an upgrade finds of the plugin installed in `dir_name`.
///
/// The record tells which build was installed and the tree what became of it: one that changed is
/// replaced by the build it was, as one the store has moved on from is.
fn due(layout: &store::Layout, dir_name: &str, installed: &InstalledPlugin) -> Due {
    let Some(verdict) = store_verdict(layout, dir_name, installed) else {
        return Due::NoStore;
    };
    if verdict.unknown.is_some() {
        return Due::Unknown(verdict);
    }
    let changed = plugins::integrity(layout, dir_name).is_a_change();
    match verdict.current && !changed {
        true => Due::Current(verdict),
        false => Due::Stale { verdict, changed },
    }
}

/// `sbx plugins upgrade --dry-run --json`: the document of what an upgrade would do to `targets`,
/// with the exit code the same dry run has as text. `named` is whether one was asked for by name,
/// and `all_read` whether every plugin directory could be read.
fn print_dues(
    layout: &store::Layout,
    index: &InstalledIndex,
    targets: &[String],
    named: bool,
    all_read: bool,
) -> ExitCode {
    let mut answered = all_read;
    let mut rows = Vec::new();
    for dir_name in targets {
        let Some(installed) = index.by_name.get(dir_name) else {
            continue;
        };
        let due = due(layout, dir_name, installed);
        if let Due::Unknown(verdict) = &due {
            answered &= !(verdict.unread || named);
        }
        let (row, refused) = due_document(layout, dir_name, installed, &due, named);
        if let Some(why) = refused {
            answered = false;
            diag::error(&format!("sbx: cannot upgrade `{dir_name}`: {why}"));
        }
        rows.push(row);
    }
    let doc = serde_json::json!({ "plugins": rows, "all_read": all_read });
    match crate::print_json("plugins upgrade", &doc) {
        Err(code) => code,
        Ok(()) if answered => ExitCode::SUCCESS,
        Ok(()) => ExitCode::FAILURE,
    }
}

/// One plugin of `upgrade --dry-run --json`: what `due` holds of it, and what an upgrade would make
/// of it. `named` is whether it was asked for by name. The second half is why an upgrade would fail
/// on it, when it would.
fn due_document(
    layout: &store::Layout,
    dir_name: &str,
    installed: &InstalledPlugin,
    due: &Due,
    named: bool,
) -> (serde_json::Value, Option<String>) {
    let (state, verdict, changed) = match due {
        Due::NoStore => ("no-store", None, None),
        Due::Unknown(verdict) => ("unknown", Some(verdict), None),
        Due::Current(verdict) => ("installed", Some(verdict), Some(false)),
        Due::Stale { verdict, changed } if verdict.current => {
            ("changed", Some(verdict), Some(*changed))
        }
        Due::Stale { verdict, changed } => ("other-build", Some(verdict), Some(*changed)),
    };
    let compared = verdict.filter(|verdict| verdict.unknown.is_none());
    let gains = match due {
        Due::Stale { verdict, .. } => Some(stores::gains_ahead(layout, &verdict.store, dir_name)),
        _ => None,
    };
    let (gains, refused) = match gains {
        Some(Ok(gains)) => (Some(gains), None),
        Some(Err(why)) => (None, Some(why)),
        None => (None, None),
    };
    let document = serde_json::json!({
        "name": dir_name,
        "state": state,
        "why": verdict.and_then(|verdict| verdict.unknown.as_deref()),
        "store": verdict.map(|verdict| &verdict.store),
        "rev": compared.map(|verdict| verdict.rev),
        "version": installed.version.as_deref().map(plugins::shown_version),
        "listed_version": compared.map(|verdict| plugins::shown_version(&verdict.listed_version)),
        "files_changed": changed,
        "other_key": compared.map(|_| installed.other_key),
        // A bare upgrade leaves it as it is, for the key its store has today.
        "held": matches!(due, Due::Stale { .. }) && installed.other_key && !named,
        "gains": gains,
        "refused": refused,
    });
    (document, refused)
}

/// `sbx plugins upgrade [<name>] [--dry-run [--json]]`: replace installed plugins with what their
/// store lists now. Bare, it considers every plugin installed from a store, like `store update`.
///
/// The decision is the **digest**, not the version string: the catalogue pins the tree it offers
/// and the install recorded the tree it placed, so "you already have this" is a fact rather than a
/// version comparison's guess — and a republish under an unchanged version is still seen.
///
/// A build whose store is signed by another key than the installed one's is taken only for the
/// plugin asked for by name: the store may be another one under the same name.
///
/// The replacement keeps the installed plugin until the new tree is in place, so an upgrade that
/// fails leaves what was there. That is the whole reason this is a verb and not documentation
/// telling a user to `rm` and install again: `rm` deletes first, and a failure after it leaves
/// nothing installed.
///
/// A plugin it replaced has its configured programs built, as an install has, and so does the one it
/// is given by name, replaced or not ([`provision_configured_programs`]).
fn plugins_upgrade(args: &[OsString]) -> ExitCode {
    let UpgradeAsk {
        name,
        dry_run,
        json,
    } = match parse_upgrade_args(args) {
        Ok(asked) => asked,
        Err(code) => return code,
    };
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let index = InstalledIndex::scan(&layout);
    let targets: Vec<String> = match name {
        Some(one) => {
            if !index.by_name.contains_key(one) {
                return index.refuse_unknown(one);
            }
            vec![one.to_string()]
        }
        None => index.by_name.keys().cloned().collect(),
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (n, dim, ok, warn, r) = (pal.name, pal.dim, pal.ok, pal.warn, pal.reset);
    // Whether something asked about was not answered for: a plugin directory or a catalogue that
    // cannot be read or, for the one asked for by name, anything else that leaves it uncompared.
    let mut unanswered = name.is_none() && !index.whole;
    if unanswered {
        diag::error("sbx: not every installed plugin could be read, so not every one is upgraded");
    }
    if json {
        return print_dues(&layout, &index, &targets, name.is_some(), !unanswered);
    }

    // Each with whether its files are not the ones that were installed any more.
    let mut stale: Vec<(String, StoreVerdict, bool)> = Vec::new();
    for dir_name in &targets {
        let Some(installed) = index.by_name.get(dir_name) else {
            continue;
        };
        match due(&layout, dir_name, installed) {
            // Named only when it was asked for by name, so a bare run is not a list of things it
            // will never do.
            Due::NoStore => {
                // Written out: a plugin no store installed may be one whose directory was named
                // by hand, held to UTF-8 and nothing more.
                if name.is_some() {
                    outln!(
                        "  {n}{}{r}  {dim}installed from {} — no store to upgrade from{r}",
                        diag::visible(dir_name),
                        installed.origin.short()
                    );
                }
            }
            Due::Unknown(v) => {
                unanswered |= v.unread || name.is_some();
                outln!(
                    "  {n}{dir_name}{r}  {warn}cannot be compared{r} {dim}({}){r}",
                    v.unknown.as_deref().unwrap_or_default()
                );
            }
            Due::Stale { verdict, changed } => stale.push((dir_name.clone(), verdict, changed)),
            Due::Current(v) => outln!(
                "  {n}{dir_name}{r}  {ok}already the build store '{}' lists{r} {dim}(rev {}){r}",
                v.store,
                v.rev
            ),
        }
    }

    // The one asked for by name, whatever becomes of its upgrade: the way to build a program
    // configured after the install.
    let build = |dir_name: &str| {
        dry_run || provision_configured_programs(&layout, dir_name) == ExitCode::SUCCESS
    };
    if stale.is_empty() {
        let built = name.is_none_or(build);
        // The claim is only ever about the cached catalogue, so it says so rather than implying a
        // freshness nothing checked.
        outln!(
            "{dim}(compared against the cached catalogues — `sbx plugins store update` re-fetches them){r}"
        );
        return if built && !unanswered {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let mut failed = 0usize;
    for (dir_name, v, changed) in &stale {
        let Some(installed) = index.by_name.get(dir_name) else {
            continue;
        };
        let have = installed.version.as_deref().unwrap_or("").trim();
        // Bare, the command moves every plugin along its own store. One signed by another key may
        // be another publisher's under the same name: only the person who names the plugin takes
        // it.
        let held = installed.other_key && name.is_none();
        if dry_run || held {
            let said = if v.current {
                installed.and_its_key("its files changed since it was installed".to_string())
            } else {
                installed.moved_to(v.listed_version.trim())
            };
            outln!(
                "  {n}{dir_name}{r}  {warn}{said}{r} {dim}(store '{}', rev {}){r}",
                v.store,
                v.rev
            );
        }
        if dry_run && *changed {
            outln!(
                "    {warn}an upgrade replaces its files, and what was changed in them is lost{r}"
            );
        }
        if held {
            outln!(
                "    {warn}left as it is: `sbx plugins upgrade {}` takes it{r}",
                crate::config::view::shell_word(dir_name)
            );
        }
        if held && !dry_run {
            continue;
        }
        if dry_run {
            match stores::gains_ahead(&layout, &v.store, dir_name) {
                Ok(gains) => tell_gains("it could then", &gains, &pal),
                Err(why) => {
                    failed += 1;
                    diag::error(&format!("sbx: cannot upgrade `{dir_name}`: {why}"));
                }
            }
            continue;
        }
        match stores::upgrade_plugin(&layout, &v.store, dir_name, &installed.origin) {
            // Past tense needs its own sentence: the pending wording ("update available: …") reads
            // as a thing still to do once it has been done.
            Ok(placed) => {
                let now = placed.version.as_deref().unwrap_or("").trim();
                let (verb, moved) = moved_by_an_upgrade(have, now, v.current, &v.store);
                outln!("  {n}{dir_name}{r}  {ok}{verb}{r} {dim}({moved}){r}");
                if *changed {
                    outln!(
                        "    {warn}its files had changed since it was installed: they are replaced{r}"
                    );
                }
                if installed.other_key {
                    outln!(
                        "    {warn}it now comes under the key store '{}' has today, another than \
                         the one it was installed under{r}",
                        v.store
                    );
                }
                tell_gains("it may now", &placed.gains, &pal);
            }
            Err(why) => {
                failed += 1;
                diag::error(&format!("sbx: cannot upgrade `{dir_name}`: {why}"));
                if name.is_none() {
                    continue;
                }
            }
        }
        if !build(dir_name) {
            failed += 1;
        }
    }
    if dry_run {
        outln!("{dim}(run without --dry-run to apply; compared against the cached catalogues){r}");
    }
    if failed > 0 || unanswered {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// `sbx plugins verify [<name>] [--json]`: re-hash one installed plugin's tree — or every one — and
/// compare it against the digest recorded when it was placed. On demand only, as the `list` marker
/// and the `info` line that read the same digest are: it reads every file of every plugin, which is
/// why it never runs on the launch path. What sets it apart is its exit, which a script can branch
/// on.
///
/// Exit is non-zero when a tree **changed**, or could not be checked. A plugin with no recorded
/// digest is reported plainly and does not fail the command: nothing was attested, which is a
/// different answer from "this was tampered with" and calls for a different action (reinstall,
/// which records one).
fn plugins_verify(name: Option<&str>, json: bool) -> ExitCode {
    let layout = match layout_or_fail() {
        Ok(l) => l,
        Err(code) => return code,
    };
    let index = InstalledIndex::scan(&layout);
    let names: Vec<String> = match name {
        Some(one) => {
            if !index.by_name.contains_key(one) {
                // A usage exit, not a verification failure: this command promises that non-zero
                // *one* means a tree changed or could not be checked, so a name that names nothing
                // must not be able to impersonate that answer for a script branching on the status.
                return index.refuse_unknown(one);
            }
            vec![one.to_string()]
        }
        None => index.by_name.keys().cloned().collect(),
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let (n, dim, ok, warn, err, r) = (pal.name, pal.dim, pal.ok, pal.warn, pal.err, pal.reset);
    let unchecked = name.is_none() && !index.whole;
    if unchecked {
        diag::error("sbx: not every installed plugin could be read, so not every one is checked");
    } else if names.is_empty() && !json {
        outln!("no installed plugins to verify");
    }
    let mut changed = 0usize;
    let mut rows = Vec::new();
    for dir_name in &names {
        let verdict = plugins::integrity(&layout, dir_name);
        if json {
            changed += usize::from(verdict.is_a_change());
            rows.push(serde_json::json!({
                "name": dir_name,
                "integrity": verdict.token(),
                "why": match &verdict {
                    plugins::Integrity::Unreadable(why) => Some(why),
                    _ => None,
                },
                "origin": plugins::origin::read(&layout, dir_name).document(),
            }));
            continue;
        }
        let line = match &verdict {
            plugins::Integrity::Intact => {
                format!("{ok}unchanged since install{r}")
            }
            plugins::Integrity::Modified => {
                changed += 1;
                format!("{err}MODIFIED since install{r}")
            }
            plugins::Integrity::Unrecorded => format!(
                "{warn}no digest recorded{r} {dim}(installed before sbx recorded one, or placed \
                 by hand — reinstall to record one){r}"
            ),
            plugins::Integrity::Unreadable(why) => {
                changed += 1;
                // The error quotes names inside the installed tree, which its author chose, or
                // whoever changed it since: written as text, as every value on these pages is.
                format!("{err}cannot be hashed{r} {dim}({}){r}", diag::visible(why))
            }
        };
        // Written out: the directory's name is held to UTF-8 and nothing more.
        outln!("  {n}{}{r}  {line}", diag::visible(dir_name));
        if verdict == plugins::Integrity::Modified {
            outln!(
                "    {dim}from: {}{r}",
                plugins::origin::read(&layout, dir_name).label()
            );
        }
    }
    if json {
        let doc = serde_json::json!({ "plugins": rows, "all_read": !unchecked });
        if let Err(code) = crate::print_json("plugins verify", &doc) {
            return code;
        }
    }
    if changed == 0 {
        return if unchecked {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    // What this does and does not mean, stated where the user reads the bad news — an integrity
    // indicator mistaken for a boundary is worse than none.
    diag::error(&format!(
        "sbx: {changed} plugin{} no longer match{} what was installed — `sbx plugins upgrade <name>` \
         puts back the build its store lists; reinstall one that came from no store (`sbx plugins rm \
         <name>`, which also deletes the private state the plugin kept, then install it again). \
         This detects drift, not an attacker: the record lives in the same owner-only directory as \
         the plugin",
        if changed == 1 { "" } else { "s" },
        if changed == 1 { "es" } else { "" },
    ));
    ExitCode::FAILURE
}

/// What `sbx plugins info <key>` reports when nothing installed answers the key.
///
/// The verb takes three namespaces — a built-in scheme, the scheme a resolver claims, and the name
/// a broker or a signer is registered under — so the miss names all three. Naming only the resolver
/// schemes answers about a namespace the reader may never have been using: a mistyped signer name
/// then reads as "your signer is not installed as a resolver", which is not a thing.
fn nothing_answers(key: &str) -> String {
    format!(
        "sbx: nothing installed answers '{}' — no installed resolver plugin claims it as a \
         scheme, and no broker or signer is installed under that name",
        diag::visible(key)
    )
}

/// What `plugins info` says of a resolver's `state` grant. Named even when absent, and named
/// *loudly* when present: every other line of the grant is read-only, so the one that is not is the
/// line a reader most needs to find. A plugin whose directory gives its state no place is refused
/// at launch, and the line says so rather than naming an empty path.
fn state_grant(p: &plugins::ResolverPlugin) -> String {
    if !p.sandbox.state {
        return "no (nothing the plugin writes outlives the run)".to_string();
    }
    match crate::sandbox::resolver::state_dir(p) {
        // Written out: the directory sits under the data directory, which its variable spells.
        Some(dir) => format!(
            "yes — a private writable directory that survives the run ({})",
            diag::visible_path(&dir)
        ),
        None => format!(
            "yes — but {} gives it no place, so a launch refuses the plugin",
            p.dir.display()
        ),
    }
}

/// `sbx plugins info <scheme|name>`: the full manifest and sandbox grant of the plugin a key
/// reaches — a resolver by the scheme it claims, a broker or a signer by its name, neither of which
/// claims a scheme. A built-in scheme is reported as such (not an error); a key nothing installed
/// answers is a non-zero "no such plugin" naming all three namespaces, since the reader's key was
/// in one of them. Like `list`, host-level and side-effect-free.
///
/// Nothing keeps a name and a scheme apart, so a word can be both. Alone it is the name before it
/// is the scheme, and `<scheme>://` is the scheme alone: whatever is installed has a key that
/// reaches it. The page of a name says when the word is a scheme too.
fn plugins_info(key: Option<&str>, json: bool) -> ExitCode {
    let Some(key) = key else {
        diag::error(&format!(
            "sbx: usage: {}",
            help::synopsis_of(&["plugins", "info"])
        ));
        return ExitCode::from(2);
    };
    let (layout, registry, warnings) = match load_plugin_registry() {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let as_scheme = key.strip_suffix("://");
    if as_scheme.is_none()
        && let Some(code) = info_of_a_name(&layout, &registry, key, json, &pal)
    {
        if !json {
            print_also_a_scheme(&registry, key, &pal);
        }
        return code;
    }
    let scheme = as_scheme.unwrap_or(key);
    if plugins::builtin_schemes().contains(&scheme) {
        if json {
            let doc = serde_json::json!({ "name": scheme, "kind": "built-in", "scheme": scheme });
            return match crate::print_json("plugins info", &doc) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => code,
            };
        }
        outln!("{scheme}: a built-in resolver (compiled into sbx, not a plugin)");
        return ExitCode::SUCCESS;
    }
    if let Some(claimants) = registry.conflict(scheme) {
        let over = Contested::Scheme(scheme.to_string());
        return info_of_a_conflict(&layout, &registry, &over, claimants, json, &pal);
    }
    let Some(p) = registry.resolver(scheme) else {
        // Nothing claims the key, or the plugin that does is malformed: that reason lives in the
        // load warnings, re-emitted here.
        for w in &warnings {
            diag::warn_config(w);
        }
        if !registry.all_read() {
            return cannot_be_told(&diag::visible(key));
        }
        diag::error(&nothing_answers(key));
        diag::hint("       `sbx plugins list` shows every installed plugin.");
        // A name that names nothing is a usage error, the exit every verb gives it.
        return ExitCode::from(2);
    };
    tell_unplaced(&registry, p.dir_name());
    if json {
        let here = config_here(GRANT_UNREAD);
        let on_host = host_document(&layout, Some(&p.dir), &p.name, &p.sandbox, here.as_ref());
        let doc = resolver_document(p);
        return print_info_json(&layout, p.dir_name(), p.check_exec(), doc, on_host);
    }
    info_resolver(&layout, p, &Tree::Placed(p.check_exec()), &pal);
    ExitCode::SUCCESS
}

/// What the page of a plugin is about, which decides what it says of the files beside the manifest.
enum Tree<'a> {
    /// The plugin that is installed, with why sbx would not run its program when it would not.
    Placed(Result<(), String>),
    /// The one a store lists at this revision, whose files are still those of the store.
    Listed {
        store: &'a str,
        rev: u64,
        /// How it stands on this machine, as the listing of the store marks it.
        marker: String,
        /// Whether what its name holds here is a build of it, which was installed from that store.
        in_place: bool,
    },
}

impl Tree<'_> {
    /// The directory the programs sbx built for the plugin of `dir` are found by, or `None` when
    /// those built under that name are another plugin's.
    fn built<'a>(&self, dir: &'a Path) -> Option<&'a Path> {
        match self {
            Tree::Placed(_) => Some(dir),
            Tree::Listed { in_place, .. } => in_place.then_some(dir),
        }
    }
}

/// The page of a resolver plugin: its scheme and its sandbox grant.
fn info_resolver(
    layout: &store::Layout,
    p: &plugins::ResolverPlugin,
    tree: &Tree<'_>,
    pal: &style::Palette,
) {
    let (h, n, err, r) = (pal.head, pal.name, pal.err, pal.reset);
    outln!("{h}resolver plugin:{r} {n}{}{r}", p.name);
    outln!("  scheme:      {n}{}://{r}", p.scheme);
    print_about(
        layout,
        &About {
            version: p.version.as_deref(),
            description: p.description.as_deref(),
            dir_name: p.dir_name(),
            exec: &p.exec,
        },
        tree,
        pal,
    );
    let here = config_here(GRANT_UNREAD);
    outln!("  sandbox grant:");
    outln!("    network:     {}", p.sandbox.network);
    outln!("    state:       {}", state_grant(p));
    let asked = Asked {
        dir: &p.dir,
        name: &p.name,
        grant: &p.sandbox,
        brokers: Some(&p.sandbox.brokers),
    };
    print_shared_grant(layout, &asked, here.as_ref(), tree, pal);
    print_plugin_host_config(&p.name, &p.sandbox, here.as_ref(), err, r);
}

/// Detail what is installed under `name`, the token `sbx plugins list` prints for a broker and a
/// signer and the one a config names, or `None` when neither is. One name reaches only one of them:
/// the registry disables both when two plugins claim it, and that conflict is then what is there.
fn info_of_a_name(
    layout: &store::Layout,
    registry: &plugins::PluginRegistry,
    name: &str,
    json: bool,
    pal: &style::Palette,
) -> Option<ExitCode> {
    if let Some(b) = registry.broker(name) {
        tell_unplaced(registry, b.dir_name());
        return Some(if json {
            let here = config_here(GRANT_UNREAD);
            let on_host = host_document(layout, Some(&b.dir), &b.name, &b.sandbox, here.as_ref());
            let doc = broker_document(b, here.as_ref());
            print_info_json(layout, b.dir_name(), b.check_exec(), doc, on_host)
        } else {
            info_broker(layout, b, &Tree::Placed(b.check_exec()), pal);
            ExitCode::SUCCESS
        });
    }
    if let Some(s) = registry.signer(name) {
        tell_unplaced(registry, s.dir_name());
        return Some(if json {
            let here = config_here(GRANT_UNREAD);
            let on_host = host_document(layout, Some(&s.dir), &s.name, &s.sandbox, here.as_ref());
            print_info_json(
                layout,
                s.dir_name(),
                s.check_exec(),
                signer_document(s),
                on_host,
            )
        } else {
            info_signer(layout, s, &Tree::Placed(s.check_exec()), pal);
            ExitCode::SUCCESS
        });
    }
    let claimants = registry.name_conflict(name)?;
    let over = Contested::Name(name.to_string());
    Some(info_of_a_conflict(
        layout, registry, &over, claimants, json, pal,
    ))
}

/// Say what the plugin installed in `dir_name` is loaded without on this host: its page shows the
/// grant as it is loaded, where the entry is missing.
fn tell_unplaced(registry: &plugins::PluginRegistry, dir_name: &str) {
    for line in registry.unplaced_of(dir_name) {
        diag::warn(line);
    }
}

/// Say, under the page of the name `word`, that it is a scheme too, and the key that details it.
fn print_also_a_scheme(registry: &plugins::PluginRegistry, word: &str, pal: &style::Palette) {
    if plugins::builtin_schemes().contains(&word)
        || registry.resolver(word).is_some()
        || registry.conflict(word).is_some()
    {
        outln!(
            "{}({word}:// is a scheme as well: sbx plugins info {word}:// details it){}",
            pal.dim,
            pal.reset
        );
    }
}

/// Report the key that `over` names, which `claimants` all claim: the conflict is what a reader who
/// asks for it has to learn, and it fails since the key reaches nothing.
fn info_of_a_conflict(
    layout: &store::Layout,
    registry: &plugins::PluginRegistry,
    over: &Contested,
    claimants: &[String],
    json: bool,
    pal: &style::Palette,
) -> ExitCode {
    let (claimed, key, so) = match over {
        Contested::Scheme(scheme) => ("scheme", scheme, "resolves to nothing"),
        Contested::Name(name) => ("name", name, "reaches none of them"),
    };
    if !json {
        print_conflicts(layout, registry, Some(over), pal);
    } else if let Err(code) = print_conflict_json(claimed, key, claimants) {
        return code;
    }
    diag::error(&format!(
        "sbx: the {claimed} '{key}' is claimed by {} installed plugins and {so} until exactly one \
         remains",
        claimants.len()
    ));
    ExitCode::FAILURE
}

/// Print the document of a key that several plugins claim as their scheme or their name, which
/// `claimed` says: `claimants` are the directories they are installed in, as `list` gives them.
fn print_conflict_json(claimed: &str, key: &str, claimants: &[String]) -> Result<(), ExitCode> {
    let doc = serde_json::json!({ "kind": "conflict", claimed: key, "plugins": claimants });
    crate::print_json("plugins info", &doc)
}

/// `doc` with what the data directory holds of the plugin it is about: whether its program is one
/// sbx runs (`runnable`) and why not, the name `rm` takes, where it came from, and whether it still
/// matches what was installed.
fn with_record(
    layout: &store::Layout,
    dir_name: &str,
    runnable: Result<(), String>,
    mut doc: serde_json::Value,
) -> serde_json::Value {
    doc["healthy"] = runnable.is_ok().into();
    doc["unhealthy_why"] = runnable.err().into();
    doc["dir"] = dir_name.into();
    doc["origin"] = plugins::origin::read(layout, dir_name).document();
    doc["integrity"] = plugins::integrity(layout, dir_name).token().into();
    doc
}

/// Print the document of one installed plugin, `on_host` being what [`host_document`] found of it.
fn print_info_json(
    layout: &store::Layout,
    dir_name: &str,
    runnable: Result<(), String>,
    doc: serde_json::Value,
    on_host: serde_json::Value,
) -> ExitCode {
    let mut doc = with_record(layout, dir_name, runnable, doc);
    doc["host"] = on_host;
    match crate::print_json("plugins info", &doc) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

/// What this host gives the plugin `name`, apart from what its manifest asks: where each program
/// its grant names is found here and now ([`find_programs`], with `built`), and what the host's
/// `[plugin.<name>]` holds, each entry with why a launch ignores it when it does. `config_known` is
/// false when the config was not read, and `env` and `programs_configured` are then empty for that
/// reason alone.
fn host_document(
    layout: &store::Layout,
    built: Option<&Path>,
    name: &str,
    grant: &plugins::SandboxGrant,
    here: Option<&crate::config::Resolved>,
) -> serde_json::Value {
    let found: Vec<_> = find_programs(layout, built, name, &grant.programs, here)
        .into_iter()
        .map(|found| {
            let (path, from) = match found.at {
                Some((path, At::Path)) => (Some(path), Some("PATH")),
                Some((path, At::Provisioned)) => (Some(path), Some("provisioned")),
                None => (None, None),
            };
            serde_json::json!({
                "program": found.program,
                "path": path.map(|path| path.display().to_string()),
                "from": from,
                "configured": found.configured,
            })
        })
        .collect();
    let raw = here.and_then(|resolved| resolved.plugin.get(name));
    let env: Vec<_> = raw
        .iter()
        .flat_map(|raw| &raw.env)
        .map(|(key, value)| {
            let ignored = (!declares_env(grant, key)).then_some(UNDECLARED_ENV);
            serde_json::json!({ "name": key, "value": value, "ignored": ignored })
        })
        .collect();
    let configured: Vec<_> = raw
        .iter()
        .flat_map(|raw| &raw.programs)
        .map(|(program, locator)| {
            let ignored = crate::config::program_attr(&grant.programs, program, locator).err();
            serde_json::json!({ "program": program, "locator": locator, "ignored": ignored })
        })
        .collect();
    serde_json::json!({
        "programs": found,
        "config_known": here.is_some(),
        "env": env,
        "programs_configured": configured,
    })
}

/// What a plugin may run, read and reach: the reason `info` exists, so the document carries it
/// whole. `state_dir` is said apart from `state`, since it is null both where there is no grant and
/// where the plugin's directory gives the state no place.
fn grant_document(grant: &plugins::SandboxGrant, state_dir: Option<PathBuf>) -> serde_json::Value {
    let shown = |paths: &[PathBuf]| -> Vec<String> {
        paths.iter().map(|p| p.display().to_string()).collect()
    };
    serde_json::json!({
        "network": grant.network,
        "state": grant.state,
        "state_dir": state_dir.map(|dir| dir.display().to_string()),
        "programs": grant.programs,
        "allow_paths": shown(&grant.allow_paths),
        "mask_paths": shown(&grant.mask_paths),
        "allow_env": grant.allow_env,
        "allow_env_paths": grant.allow_env_paths,
        "brokers": grant.brokers,
    })
}

/// The document of an installed resolver.
fn resolver_document(p: &plugins::ResolverPlugin) -> serde_json::Value {
    let state_dir = p
        .sandbox
        .state
        .then(|| crate::sandbox::resolver::state_dir(p))
        .flatten();
    serde_json::json!({
        "name": p.name,
        "kind": "resolver",
        "scheme": p.scheme,
        "version": p.version.as_deref().map(plugins::shown_version),
        "description": p.description.as_deref().map(plugins::shown_description),
        "exec": p.exec.display().to_string(),
        "grant": grant_document(&p.sandbox, state_dir),
    })
}

/// The document of an installed broker: its grant, the protocol it rules on, and the host resource
/// the global config binds it to. `bound` is null when none does; `bound_known` is false when that
/// config is not read.
fn broker_document(
    p: &plugins::broker::BrokerPlugin,
    here: Option<&crate::config::Resolved>,
) -> serde_json::Value {
    let bound = here
        .and_then(|cfg| cfg.brokers.iter().find(|b| b.name == p.name))
        .map(|b| serde_json::json!({ "socket": b.socket.describe(), "allow": b.allow }));
    serde_json::json!({
        "name": p.name,
        "kind": "broker",
        "version": p.version.as_deref().map(plugins::shown_version),
        "description": p.description.as_deref().map(plugins::shown_description),
        "exec": p.exec.display().to_string(),
        "grant": grant_document(&p.sandbox, None),
        "broker": {
            "framing": p.broker.framing.token(),
            "max_frame": p.broker.max_frame,
            "host_deadline": p.broker.host_deadline.as_secs(),
            "socket_name": p.broker.socket_name,
            "cage_env": p.broker.cage_env,
            "cage_env_dir": p.broker.cage_env_dir,
            "at_host_path": p.broker.at_host_path,
            "host_greets": p.broker.host_greets,
            "inspect_replies": p.broker.inspect_replies,
            "uses_secret": p.broker.uses_secret,
            "bound_known": here.is_some(),
            "bound": bound,
        },
    })
}

/// The document of an installed signer: its grant and what it holds at the auth point.
fn signer_document(p: &plugins::signer::SignerPlugin) -> serde_json::Value {
    serde_json::json!({
        "name": p.name,
        "kind": "signer",
        "version": p.version.as_deref().map(plugins::shown_version),
        "description": p.description.as_deref().map(plugins::shown_description),
        "exec": p.exec.display().to_string(),
        "grant": grant_document(&p.sandbox, None),
        "signer": {
            "sets_headers": p.signer.sets_headers,
            "sees_headers": p.signer.sees_headers,
            "reads_secret": p.signer.reads_secret,
            "body_digest": p.signer.body_digest.map(|algorithm| algorithm.name()),
        },
    })
}

/// What an installed plugin says about itself, whatever its type: the manifest's display fields,
/// plus the two facts only the data directory holds — where it came from and whether it still
/// matches what was installed.
struct About<'a> {
    version: Option<&'a str>,
    description: Option<&'a str>,
    /// The directory name, which is what the origin record and the digest are filed under. It may
    /// differ from the manifest's `name` for a hand-placed tree, and these two lines are about the
    /// tree on disk rather than about what the manifest calls itself.
    dir_name: &'a str,
    exec: &'a Path,
}

/// The `sbx plugins info` block every type shares, under the line naming the plugin.
///
/// Unlike `list`, every integrity state is named here: `info` is the detail view, and "this matches
/// what was installed" is exactly the reassurance a user opens it for. Of a plugin a store lists,
/// the store stands in the place of both: nothing is recorded of it, and its tree was held to what
/// the signed catalogue pins before its manifest was read.
fn print_about(layout: &store::Layout, about: &About<'_>, tree: &Tree<'_>, pal: &style::Palette) {
    let (err, r) = (pal.err, pal.reset);
    // Both are the manifest author's free text, and this page's purpose is to let a person check
    // an untrusted plugin — so neither may be able to rewrite the integrity and origin lines below.
    let sanitized = |v: Option<&str>, absent: &'static str| {
        v.map(crate::sandbox::lens::sanitize_detail)
            .unwrap_or_else(|| absent.to_string())
    };
    outln!(
        "  version:     {}",
        plugins::shown_version(&sanitized(about.version, "(unset)"))
    );
    outln!("  description: {}", sanitized(about.description, "(none)"));
    match tree {
        Tree::Listed {
            store, rev, marker, ..
        } => {
            outln!("  listed by:   store '{store}' (rev {rev}){marker}");
        }
        Tree::Placed(_) => {
            outln!(
                "  origin:      {}",
                plugins::origin::read(layout, about.dir_name).label()
            );
            outln!(
                "  integrity:   {}",
                match plugins::integrity(layout, about.dir_name) {
                    plugins::Integrity::Intact => "unchanged since install".to_string(),
                    plugins::Integrity::Modified =>
                        format!("{err}MODIFIED since install{r} (verify with: sbx plugins verify)"),
                    plugins::Integrity::Unrecorded =>
                        "no digest recorded (installed before sbx recorded one, or placed by hand)"
                            .to_string(),
                    plugins::Integrity::Unreadable(why) => {
                        format!("{err}cannot be hashed{r} ({})", diag::visible(&why))
                    }
                }
            );
        }
    }
    // The manifest names the program by a relative path held to no charset, so it is written as
    // text: below the integrity and origin lines, an escape in it could otherwise rewrite them.
    out!("  exec:        {}", diag::visible_path(about.exec));
    match tree {
        Tree::Placed(Err(why)) => outln!("  {err}[not runnable: {}]{r}", diag::visible(why)),
        Tree::Placed(Ok(())) | Tree::Listed { .. } => outln!(),
    }
}

/// The `sbx plugins info` line for a program that `[plugin.<name>] programs` configures and
/// nothing has built yet, carrying the way to build it ([`plugins::rebuild_remedy`]), which comes
/// back through [`provision_configured_programs`].
fn unbuilt_program_line(program: &str, attr: &str, dir: &Path, err: &str, r: &str) -> String {
    // The program and the attribute are held to a charset where the manifest and the config are
    // read; the plugin's directory is named as `sbx plugins upgrade` takes it, or written out.
    format!(
        "{program} -> {err}nix:{attr} configured but not built{r} (build it {})",
        plugins::rebuild_remedy(dir)
    )
}

/// Which of the two places a launch takes a plugin's program from.
enum At {
    /// The `PATH` of this host, which wins over a package configured for the program.
    Path,
    /// The package `[plugin.<name>] programs` configures, already built.
    Provisioned,
}

/// Where one program of a grant is found on this host.
struct FoundProgram<'a> {
    program: &'a str,
    at: Option<(PathBuf, At)>,
    /// The attribute the host's config builds it from, which a launch uses where `PATH` has no such
    /// program.
    configured: Option<String>,
}

/// Where each of `programs`, which the grant of the plugin `name` names, is found **here and
/// now**, in the order a launch looks: on `PATH`, then among those sbx built for the plugin of the
/// directory `built`, when there is one. Nothing here builds: the answer must be free to ask.
///
/// Takes the grant's parts rather than a plugin, because every kind of plugin runs a program and
/// the question is the same for all three: a signer that cannot find its interpreter fails exactly
/// where a resolver that cannot find its CLI does.
fn find_programs<'a>(
    layout: &store::Layout,
    built: Option<&Path>,
    name: &str,
    programs: &'a [String],
    here: Option<&crate::config::Resolved>,
) -> Vec<FoundProgram<'a>> {
    let built = built.map(|dir| plugins::dir_name_of(dir, name));
    let configured: std::collections::BTreeMap<String, String> = here
        .and_then(|c| c.plugin.get(name).cloned())
        .map(|raw| {
            let mut ignored = Vec::new();
            crate::config::validated_programs(name, programs, &raw.programs, &mut ignored)
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    programs
        .iter()
        .map(|program| {
            let on_path = crate::sandbox::resolver::locate_program(program);
            let at = on_path.map(|path| (path, At::Path)).or_else(|| {
                let path = plugins::programs::provisioned(layout, built?, program)?;
                Some((path, At::Provisioned))
            });
            FoundProgram {
                program,
                at,
                configured: configured.get(program).cloned(),
            }
        })
        .collect()
}

/// One `sbx plugins info` grant line per declared program, resolved against the same `PATH` a
/// launch would search, so the listing answers the question a user actually has: will this plugin
/// find its tool on *this* machine, and which one will it get. A program that resolves to nothing
/// is flagged rather than merely listed — it is the difference between a plugin that works and one
/// that fails at the first secret.
///
/// Four states are possible and each has a different remedy, so each is said rather than collapsed
/// into "found" and "missing": on `PATH` (any configured package is inert); not on `PATH` but
/// already provisioned; not on `PATH`, configured, and **not yet built** — the state a user reaches
/// by adding `programs` after installing, whose remedy [`unbuilt_program_line`] spells out, and the
/// state before an install, which builds it; and neither, which is what fails a launch.
fn print_grant_programs(
    layout: &store::Layout,
    dir: &Path,
    name: &str,
    programs: &[String],
    here: Option<&crate::config::Resolved>,
    tree: &Tree<'_>,
    pal: &style::Palette,
) {
    let (err, r) = (pal.err, pal.reset);
    if programs.is_empty() {
        outln!("    programs:    (none)");
        return;
    }
    let shown = find_programs(layout, tree.built(dir), name, programs, here)
        .into_iter()
        .map(|found| {
            let name = found.program;
            // Written out: a path is a `PATH` entry's, the environment's, or is read off an
            // out-link under the data directory.
            match (found.at, found.configured) {
                (Some((path, At::Path)), None) => {
                    format!("{name} -> {}", diag::visible_path(&path))
                }
                (Some((path, At::Path)), Some(_)) => format!(
                    "{name} -> {} (on PATH, so the configured package is unused)",
                    diag::visible_path(&path)
                ),
                (Some((path, At::Provisioned)), _) => {
                    format!("{name} -> {} (provisioned)", diag::visible_path(&path))
                }
                (None, Some(attr)) => match tree {
                    Tree::Placed(_) => unbuilt_program_line(name, &attr, dir, err, r),
                    Tree::Listed { .. } => {
                        format!("{name} -> nix:{attr} configured, which an install builds")
                    }
                },
                (None, None) => format!("{name} -> {err}not on PATH{r}"),
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    outln!("    programs:    {shown}");
}

/// What a plugin asks for, and the directory and the name it is answered under.
struct Asked<'a> {
    dir: &'a Path,
    name: &'a str,
    grant: &'a plugins::SandboxGrant,
    /// The broker fences of a resolver, `None` for the kinds that may ask for none.
    brokers: Option<&'a [String]>,
}

/// The `sbx plugins info` grant lines every kind of plugin shares.
///
/// `programs`, `allow_paths`, `mask_paths`, `allow_env` and `allow_env_paths` are declarable on
/// every type: one cage description is built from the grant for all three, so printing them from
/// one place is what keeps the three pages saying so — a page that shows the grant for one kind and
/// not the others reads as a kind that cannot ask, which is the opposite of what the loader does.
/// What a broker's and a signer's paths may *be* is narrower, and
/// [`print_kind_path_rule`] states that above this block.
///
/// `brokers` is the exception, and it is said apart from the grant: a broker and a signer are
/// refused the field at load, so an empty line here would report as a choice what is a rule of the
/// type.
fn print_shared_grant(
    layout: &store::Layout,
    asked: &Asked<'_>,
    here: Option<&crate::config::Resolved>,
    tree: &Tree<'_>,
    pal: &style::Palette,
) {
    let (err, r) = (pal.err, pal.reset);
    let Asked {
        dir, name, grant, ..
    } = *asked;
    print_grant_programs(layout, dir, name, &grant.programs, here, tree, pal);
    print_grant_paths("allow_paths", &grant.allow_paths);
    print_grant_masks(&grant.mask_paths);
    print_grant_env("allow_env", &grant.allow_env);
    let configured = here
        .and_then(|cfg| cfg.plugin.get(name))
        .map(|raw| &raw.env);
    print_grant_env_paths(name, &grant.allow_env_paths, configured, err, r);
    if let Some(brokers) = asked.brokers {
        print_grant_brokers(brokers, here);
    }
    // The closure, when a declared program lives in the nix store. Shown because it is the one part
    // of the grant no manifest names, so it would otherwise be the largest thing a launch binds and
    // the only one a reader cannot see coming.
    let built = tree.built(dir);
    if let Some(n) = crate::sandbox::resolver::nix_closure_paths(built, &grant.programs) {
        outln!("    nix closure: {n} store paths, so a store-installed program can run");
    }
}

/// The `sbx plugins info` line stating what a broker's or a signer's grant paths may be.
///
/// Printed beside the three grants the type refuses, and for the same reason: it is a rule of the
/// type rather than a choice this manifest made, and the reader deciding whether to install the
/// process that will stand in front of their credential is owed the whole rule. A resolver has no
/// such line, having no such rule.
fn print_kind_path_rule(kind: &str) {
    outln!(
        "    grant paths: regular files only — a {kind} plugin's `allow_paths` and \
         `allow_env_paths` may not name a socket, a FIFO or a directory"
    );
}

/// One `sbx plugins info` grant line listing read-only path binds, or `(none)`.
fn print_grant_paths(label: &str, paths: &[PathBuf]) {
    if paths.is_empty() {
        outln!("    {label}:  (none)");
    } else {
        let joined = visible_paths(paths);
        outln!("    {label}:  {joined}");
    }
}

/// One `sbx plugins info` grant line listing the paths hidden inside the grant, or `(none)`.
///
/// Printed right under `allow_paths` because it only ever reads against it: a mask is a subtraction
/// from a path the line above granted, and the two apart would leave a reader summing them by hand.
/// Always printed, even empty — a grant block whose shape changes per plugin cannot be compared
/// across two of them, and "nothing is hidden here" is itself the answer to a fair question.
fn print_grant_masks(paths: &[PathBuf]) {
    if paths.is_empty() {
        outln!("    mask_paths:   (none)");
        return;
    }
    let joined = visible_paths(paths);
    outln!("    mask_paths:   {joined} (hidden inside the grant above)");
}

/// A manifest's path list for a grant line, joined, each path written as text by
/// [`diag::visible`]: `allow_paths` and `mask_paths` are held to where they point, not to what
/// they spell.
fn visible_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| diag::visible_path(p))
        .collect::<Vec<_>>()
        .join(", ")
}

/// One `sbx plugins info` grant line listing passed-through environment variables, or `(none)`.
fn print_grant_env(label: &str, keys: &[String]) {
    if keys.is_empty() {
        outln!("    {label}:    (none)");
    } else {
        outln!("    {label}:    {}", keys.join(", "));
    }
}

/// `sbx plugins info <name>` for a broker plugin.
///
/// The same detail view a resolver gets, minus the scheme it has none of, plus the protocol facts
/// that decide what a launch does with it. Kept beside the resolver's rather than merged with it:
/// the two share an identity and a grant, and nothing else — a single function would spend its
/// length saying which half applies. What they do share is printed by one function
/// ([`print_shared_grant`]), which is what keeps the claim in this sentence true.
fn info_broker(
    layout: &crate::store::Layout,
    p: &crate::plugins::broker::BrokerPlugin,
    tree: &Tree<'_>,
    pal: &style::Palette,
) {
    let (h, n, err, r) = (pal.head, pal.name, pal.err, pal.reset);
    outln!("{h}broker plugin:{r} {n}{}{r}", p.name);
    print_about(
        layout,
        &About {
            version: p.version.as_deref(),
            description: p.description.as_deref(),
            dir_name: p.dir_name(),
            exec: &p.exec,
        },
        tree,
        pal,
    );
    outln!("  protocol:");
    outln!("    framing:     {}", p.broker.framing.token());
    outln!("    max frame:   {} bytes", p.broker.max_frame);
    outln!(
        "    host wait:   {} seconds for one exchange",
        p.broker.host_deadline.as_secs()
    );
    outln!("    found in the cage: {}", how_the_cage_finds_it(p));
    outln!(
        "    greeting:    {}",
        match p.broker.host_greets {
            true => "the host resource speaks first",
            false => "the cage speaks first",
        }
    );
    outln!(
        "    replies:     {}",
        match p.broker.inspect_replies {
            true => "ruled on by the plugin",
            false => "passed through unseen",
        }
    );
    outln!(
        "    credential:  {}",
        match p.broker.uses_secret {
            true => "may be handed a marker standing in for one (`[broker.<name>] secret`)",
            false => "never handed one",
        }
    );
    // The host resource is the config's to name, so it is read from there rather than from the
    // manifest — and a broker nothing binds is the difference between installed and in use.
    let here = config_here(GRANT_UNREAD);
    let bound = here.as_ref().map(|cfg| {
        cfg.brokers
            .iter()
            .find(|b| b.name == p.name)
            .map(|b| (b.socket.describe(), b.allow.clone()))
    });
    match bound {
        None => outln!("  bound by the global config: cannot be told (the config is not read)"),
        Some(Some((socket, allow))) => {
            outln!("  bound by the global config:");
            // Written out: a Unix socket is any absolute path the global config names.
            outln!("    socket:      {n}{}{r}", diag::visible(&socket));
            outln!(
                "    allow:       {}",
                match allow.is_empty() {
                    true => "(none — the plugin is handed an empty grant)".to_string(),
                    // The policy is handed to the plugin verbatim and held to no charset: shown
                    // as text, as `sbx config show` shows the same list.
                    false => allow
                        .iter()
                        .map(|a| diag::visible(a))
                        .collect::<Vec<_>>()
                        .join(", "),
                }
            );
        }
        Some(None) => outln!(
            "  bound by the global config: no — add `{} socket` to stand it up",
            crate::config::table_header("broker", &p.name)
        ),
    }
    outln!("  sandbox grant:");
    // Stated rather than left out, because "can the process fencing my credential reach the
    // network" is a fair question with a firm answer, and the answer is a rule of the type rather
    // than a choice this manifest made.
    outln!(
        "    network:     no, and neither state nor a broker fence — a broker plugin may declare \
         none of the three"
    );
    print_kind_path_rule("broker");
    let asked = Asked {
        dir: &p.dir,
        name: &p.name,
        grant: &p.sandbox,
        brokers: None,
    };
    print_shared_grant(layout, &asked, here.as_ref(), tree, pal);
    print_plugin_host_config(&p.name, &p.sandbox, here.as_ref(), err, r);
}

/// `sbx plugins info <name>` for a signer plugin. Two questions it has to answer that no other
/// type does: exactly which headers this plugin may put on a request, and whether it is handed the
/// credential's plaintext or a marker standing in for one.
fn info_signer(
    layout: &store::Layout,
    p: &crate::plugins::signer::SignerPlugin,
    tree: &Tree<'_>,
    pal: &style::Palette,
) {
    let (h, n, err, r) = (pal.head, pal.name, pal.err, pal.reset);
    outln!("{h}signer plugin:{r} {n}{}{r}", p.name);
    print_about(
        layout,
        &About {
            version: p.version.as_deref(),
            description: p.description.as_deref(),
            dir_name: p.dir_name(),
            exec: &p.exec,
        },
        tree,
        pal,
    );
    outln!("  auth point:");
    outln!("    sets:        {}", p.signer.sets_headers.join(", "));
    outln!(
        "    sees:        {}",
        match p.signer.sees_headers.is_empty() {
            true => "the method, the host and the target only".to_string(),
            false => format!(
                "the method, the host and the target, plus {}",
                p.signer.sees_headers.join(", ")
            ),
        }
    );
    outln!(
        "    credential:  {}",
        match p.signer.reads_secret {
            true => "the plaintext, which it needs to compute a signature from",
            false => "a marker standing in for it, which sbx substitutes on the way out",
        }
    );
    // Printed only where a manifest asked, because it is what changes how sbx *forwards* a request
    // and not merely what the plugin is shown: a reader deciding whether to install this plugin is
    // deciding whether their request bodies are held before they leave.
    if let Some(algorithm) = p.signer.body_digest {
        outln!(
            "    body:        its {} digest, which sbx holds the request body to compute",
            algorithm.name()
        );
    }
    let here = config_here(GRANT_UNREAD);
    outln!("  sandbox grant:");
    outln!(
        "    network:     no, and neither state nor a broker fence — a signer plugin may declare \
         none of the three"
    );
    print_kind_path_rule("signer");
    let asked = Asked {
        dir: &p.dir,
        name: &p.name,
        grant: &p.sandbox,
        brokers: None,
    };
    print_shared_grant(layout, &asked, here.as_ref(), tree, pal);
    print_plugin_host_config(&p.name, &p.sandbox, here.as_ref(), err, r);
}

/// What this host answers a plugin, from `[plugin.<name>]` in the resolved config.
///
/// Read through the config layer rather than from the manifest, because that is where the table is
/// layered and gated: an untrusted project's is already dropped by the time it gets here, so what
/// is printed is what a launch would use. Kept on its own lines under the grant — the grant is what
/// the plugin asked for and was signed with, this is what the machine supplies, and reading them as
/// one block would blur which of the two a line came from.
///
/// A variable the manifest does not declare is shown as ignored rather than omitted, and so is a
/// program a launch would not provision, with the reason it gives: the config says it, so the
/// answer to "why is it not applying" belongs here. One printer for every type, because
/// `[plugin.<name>]` means the same thing whatever the plugin does with it.
fn print_plugin_host_config(
    name: &str,
    grant: &plugins::SandboxGrant,
    here: Option<&crate::config::Resolved>,
    err: &str,
    r: &str,
) {
    let Some(raw) = here.and_then(|resolved| resolved.plugin.get(name)) else {
        return;
    };
    if raw.env.is_empty() && raw.programs.is_empty() {
        return;
    }
    outln!(
        "  host config (`{}`):",
        crate::config::table_header("plugin", name)
    );
    for (k, v) in &raw.env {
        let declared = declares_env(grant, k);
        // A config's key and value, held to no charset: shown as text, as `sbx config show` does.
        let (k, v) = (diag::visible(k), diag::visible(v));
        match declared {
            true => outln!("    {k}={v}"),
            false => outln!("    {k}={v}  {err}[ignored: {UNDECLARED_ENV}]{r}"),
        }
    }
    for (program, locator) in &raw.programs {
        outln!(
            "    {}",
            configured_program_line(&grant.programs, program, locator, err, r)
        );
    }
}

/// Why a launch ignores a variable of `[plugin.<name>] env` that [`declares_env`] refuses.
const UNDECLARED_ENV: &str = "the manifest does not declare it";

/// Whether the manifest asks for the variable `key`, which is what a launch hands it on.
fn declares_env(grant: &plugins::SandboxGrant, key: &str) -> bool {
    (grant.allow_env.iter().chain(&grant.allow_env_paths)).any(|declared| declared == key)
}

/// One `[plugin.<name>] programs` entry as [`print_plugin_host_config`] shows it, with why a launch
/// ignores it when it does. The verdict is the launch's own ([`crate::config::program_attr`]).
fn configured_program_line(
    declared: &[String],
    program: &str,
    locator: &str,
    err: &str,
    r: &str,
) -> String {
    let entry = diag::visible(&format!("programs.{program}={locator}"));
    match crate::config::program_attr(declared, program, locator) {
        Ok(_) => entry,
        Err(why) => format!("{entry}  {err}[ignored: {}]{r}", diag::visible(&why)),
    }
}

/// How a cage reaches this broker's socket, in the terms its own manifest declared: the variables
/// pointed at it, the address it stands at, or both.
///
/// Every form is named, because a listing that showed only one of them printed an empty list for a
/// broker declaring the others — and an empty list reads as "reaches nothing", which is the one
/// thing it never means.
fn how_the_cage_finds_it(p: &crate::plugins::broker::BrokerPlugin) -> String {
    let mut parts = Vec::new();
    if p.broker.at_host_path {
        parts.push("at the host resource's own path".to_string());
    }
    if !p.broker.cage_env.is_empty() {
        parts.push(format!("${}", p.broker.cage_env.join(", $")));
    }
    if !p.broker.cage_env_dir.is_empty() {
        parts.push(format!(
            "${} (the directory holding it)",
            p.broker.cage_env_dir.join(", $")
        ));
    }
    parts.join(", ")
}

/// The `brokers` grant, and whether this machine answers it.
///
/// Shown even when empty, like every other line of the grant, and resolved against the config
/// rather than printed from the manifest: a name no global `[broker.<name>]` binds is answered by
/// nothing at launch, and a reader asking "does my `pass://` reach the agent?" is asking exactly
/// that. The plugin's own directory is never consulted here — only the two declarations that have
/// to agree.
fn print_grant_brokers(names: &[String], here: Option<&crate::config::Resolved>) {
    if names.is_empty() {
        outln!("    brokers:     (none)");
        return;
    }
    let bound: Option<Vec<&str>> =
        here.map(|cfg| cfg.brokers.iter().map(|b| b.name.as_str()).collect());
    let shown: Vec<String> = names
        .iter()
        .map(|name| {
            let table = crate::config::table_header("broker", name);
            match &bound {
                None => format!("{name} (whether a `{table}` binds it cannot be told)"),
                Some(bound) if bound.contains(&name.as_str()) => name.clone(),
                Some(_) => format!("{name} (no `{table}` binds it — the plugin runs without it)"),
            }
        })
        .collect();
    outln!("    brokers:     {}", shown.join(", "));
}

/// The `allow_env_paths` grant, resolved the way a launch would resolve it: each variable with the
/// path it currently names, so the answer to "will my relocated store be reachable?" comes before
/// the first secret rather than during it.
///
/// `configured` is the `env` this host's `[plugin.<name>]` table gives the plugin `name`, which a
/// launch takes over the same name in sbx's own environment. An unset variable is not a fault — the
/// manifest's own `allow_paths` then apply — so it is said plainly. A value a launch drops is called
/// out, with the reason the launch gives, and so is a path where nothing stands.
fn print_grant_env_paths(
    name: &str,
    keys: &[String],
    configured: Option<&std::collections::BTreeMap<String, String>>,
    err: &str,
    r: &str,
) {
    if keys.is_empty() {
        outln!("    allow_env_paths: (none)");
        return;
    }
    let shown: Vec<String> = keys
        .iter()
        .map(|k| match configured.and_then(|env| env.get(k)) {
            Some(value) => {
                let shown = env_path_shown(k, Some(value.clone()), err, r);
                format!(
                    "{shown} (from `{}`)",
                    crate::config::table_header("plugin", name)
                )
            }
            None => env_path_shown(k, std::env::var(k).ok(), err, r),
        })
        .collect();
    outln!("    allow_env_paths: {}", shown.join(", "));
}

/// One `allow_env_paths` variable as [`print_grant_env_paths`] shows it: the path it names, or why
/// a launch drops it. The verdict is the launch's own ([`crate::sandbox::resolver::unbindable`]),
/// so the listing cannot show as bound a value the launch drops.
fn env_path_shown(key: &str, value: Option<String>, err: &str, r: &str) -> String {
    match value {
        None => format!("{key} -> unset (the manifest's own paths apply)"),
        // An environment value, held to no charset: shown as text, as a config's values are.
        Some(v) => match crate::sandbox::resolver::unbindable(&v) {
            // The mount is a `try`, so a launch goes on without it and the plugin finds nothing.
            None if std::fs::symlink_metadata(&v)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                format!("{key} -> {err}{} (nothing is there){r}", diag::visible(&v))
            }
            None => format!("{key} -> {}", diag::visible(&v)),
            Some(why) => format!(
                "{key} -> {err}{} (it {why}, so a launch drops it){r}",
                diag::visible(&v)
            ),
        },
    }
}

#[cfg(test)]
mod tests {

    /// A `state` grant is said with the directory a launch binds, and where the plugin's directory
    /// gives the state no place, which the launcher refuses, the line says that rather than naming
    /// an empty path as the directory.
    #[test]
    fn a_state_grant_with_no_place_says_the_launch_refuses_it() {
        let plugin = |dir: &str, state: bool| crate::plugins::ResolverPlugin {
            name: "kp".to_string(),
            scheme: "kp".to_string(),
            dir: std::path::PathBuf::from(dir),
            exec: std::path::PathBuf::from("resolve"),
            sandbox: crate::plugins::SandboxGrant {
                state,
                ..Default::default()
            },
            version: None,
            description: None,
            host: Default::default(),
        };
        assert_eq!(
            super::state_grant(&plugin("/data/plugins/kp", true)),
            "yes — a private writable directory that survives the run (/data/plugin-state/kp)"
        );
        assert_eq!(
            super::state_grant(&plugin("/kp", true)),
            "yes — but /kp gives it no place, so a launch refuses the plugin"
        );
        assert!(super::state_grant(&plugin("/kp", false)).starts_with("no "));
    }

    #[test]
    fn store_list_takes_a_store_name_a_flag_or_both() {
        use std::ffi::OsString;
        let os = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
        assert_eq!(
            super::parse_store_list_args(&os(&[])).unwrap(),
            (false, None)
        );
        assert_eq!(
            super::parse_store_list_args(&os(&["--installed"])).unwrap(),
            (true, None)
        );
        assert_eq!(
            super::parse_store_list_args(&os(&["sbx-plugins"])).unwrap(),
            (false, Some("sbx-plugins".to_string()))
        );
        // Order must not matter: a user types whichever came to mind first.
        assert_eq!(
            super::parse_store_list_args(&os(&["--installed", "sbx-plugins"])).unwrap(),
            (true, Some("sbx-plugins".to_string()))
        );
        assert_eq!(
            super::parse_store_list_args(&os(&["sbx-plugins", "--installed"])).unwrap(),
            (true, Some("sbx-plugins".to_string()))
        );
        // An unknown flag, and a second name, are refused rather than absorbed.
        assert_eq!(
            super::parse_store_list_args(&os(&["--nope"])).unwrap_err(),
            "--nope"
        );
        assert_eq!(
            super::parse_store_list_args(&os(&["a", "b"])).unwrap_err(),
            "b"
        );
    }

    use super::*;
    use crate::plugins::origin::Origin;
    use std::collections::BTreeMap;

    /// An index describing exactly what a test needs installed, without touching a data directory.
    fn index(entries: &[(&str, &str, Origin, Option<&str>)]) -> InstalledIndex {
        let mut by_name = BTreeMap::new();
        let mut by_scheme = BTreeMap::new();
        for (name, scheme, origin, version) in entries {
            by_name.insert(
                (*name).to_string(),
                InstalledPlugin {
                    origin: origin.clone(),
                    version: version.map(str::to_string),
                    digest: origin.digest().map(str::to_string),
                    other_key: false,
                    disabled_over: None,
                },
            );
            by_scheme.insert((*scheme).to_string(), (*name).to_string());
        }
        InstalledIndex {
            by_name,
            by_scheme,
            conflicts: BTreeMap::new(),
            by_plugin_name: BTreeMap::new(),
            name_conflicts: BTreeMap::new(),
            strays: BTreeMap::new(),
            whole: true,
        }
    }

    /// An index whose only installed plugins are the claimants of one ambiguous scheme: in place,
    /// resolving nothing. The scheme is deliberately absent from `by_scheme` — that is exactly what
    /// the registry does with it.
    fn conflicted_index(scheme: &str, claimants: &[&str], origin: Origin) -> InstalledIndex {
        let mut by_name = BTreeMap::new();
        for name in claimants {
            by_name.insert(
                (*name).to_string(),
                InstalledPlugin {
                    origin: origin.clone(),
                    version: None,
                    digest: None,
                    other_key: false,
                    disabled_over: Some(Contested::Scheme(scheme.to_string())),
                },
            );
        }
        InstalledIndex {
            by_name,
            by_scheme: BTreeMap::new(),
            conflicts: BTreeMap::from([(
                scheme.to_string(),
                claimants.iter().map(|c| (*c).to_string()).collect(),
            )]),
            by_plugin_name: BTreeMap::new(),
            name_conflicts: BTreeMap::new(),
            strays: BTreeMap::new(),
            whole: true,
        }
    }

    /// An index holding one hand-placed scheme-less plugin whose manifest `name` is not its
    /// directory name — the only way the two name indexes can disagree, and the case a scan of
    /// directories alone cannot see.
    fn hand_placed_broker(dir_name: &str, manifest_name: &str) -> InstalledIndex {
        InstalledIndex {
            by_name: BTreeMap::from([(
                dir_name.to_string(),
                InstalledPlugin {
                    origin: Origin::Unknown,
                    version: None,
                    digest: None,
                    other_key: false,
                    disabled_over: None,
                },
            )]),
            by_scheme: BTreeMap::new(),
            conflicts: BTreeMap::new(),
            by_plugin_name: BTreeMap::from([(manifest_name.to_string(), dir_name.to_string())]),
            name_conflicts: BTreeMap::new(),
            strays: BTreeMap::new(),
            whole: true,
        }
    }

    fn plain() -> style::Palette {
        style::Palette::for_stream(false)
    }

    #[test]
    fn a_plugin_installed_from_this_store_reads_installed() {
        let idx = index(&[(
            "kp",
            "kp",
            Origin::Store {
                store: "mine".to_string(),
                url: None,
                key: None,
                sha256: None,
            },
            Some("1.0.0"),
        )]);
        assert_eq!(
            idx.standing("kp", Some("kp"), Some("1.0.0"), None, "mine")
                .marker(&plain()),
            "  [installed]"
        );
    }

    #[test]
    fn two_stores_listing_one_name_name_the_holder_instead_of_claiming_installed() {
        // Only one plugin can hold a name: an install from the second store would be refused, so
        // its listing must say who holds it rather than showing a misleading `[installed]`.
        let idx = index(&[(
            "kp",
            "kp",
            Origin::Store {
                store: "mine".to_string(),
                url: None,
                key: None,
                sha256: None,
            },
            None,
        )]);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "other")
                .marker(&plain()),
            "  [name taken by store 'mine']"
        );
        // The same rule across sources: a local install shadows a store's entry, and a built-in
        // shadows both.
        let idx = index(&[(
            "kp",
            "kp",
            Origin::Local {
                path: None,
                sha256: None,
            },
            None,
        )]);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [name taken by a local install]"
        );
        // A plugin installed before origins were recorded holds the name just as firmly.
        let idx = index(&[("kp", "kp", Origin::Unknown, None)]);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [name taken by an unknown source]"
        );
    }

    #[test]
    fn a_free_name_whose_scheme_is_taken_says_so() {
        // The install would be refused on the scheme, not the name — invisible from a catalogue.
        let idx = index(&[(
            "other",
            "kp",
            Origin::Local {
                path: None,
                sha256: None,
            },
            None,
        )]);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [scheme kp:// taken by the installed plugin 'other']"
        );
    }

    #[test]
    fn a_scheme_claimed_twice_blocks_the_entry_and_names_every_claimant() {
        // Nothing resolves the scheme, yet an install is refused on it — so the entry is not
        // offered, and the marker says who has to be removed for it to become installable.
        let idx = conflicted_index(
            "kp",
            &["one", "two"],
            Origin::Local {
                path: None,
                sha256: None,
            },
        );
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [scheme kp:// in conflict between `one`, `two`]"
        );
    }

    #[test]
    fn a_claimant_of_a_conflicted_scheme_is_not_reported_as_working() {
        // It is installed from this very store, so the name path would have said `[installed]` —
        // which for a plugin that resolves nothing is the most misleading answer available.
        let store = Origin::Store {
            store: "mine".to_string(),
            url: None,
            key: None,
            sha256: None,
        };
        let idx = conflicted_index("kp", &["kp", "kp-fork"], store);
        assert_eq!(
            idx.standing("kp", Some("kp"), Some("1.0.0"), None, "mine")
                .marker(&plain()),
            "  [installed, disabled: scheme kp:// in conflict]"
        );
    }

    /// What is built for a verb, without the words that name it, once those are what is expected.
    fn built(ask: Ask<'_>, verb: &[&str]) -> Vec<OsString> {
        let line = plugin_args(ask).unwrap();
        let (named, rest) = line.split_at(verb.len());
        assert_eq!(named, verb);
        rest.to_vec()
    }

    /// Each verb reads back from its own parser what was asked, so that nothing given can be taken
    /// for something else.
    #[test]
    fn what_is_built_for_a_verb_is_what_its_parser_reads() {
        const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let took = built(
            Ask::Take {
                store: "mine",
                plugin: "kp",
            },
            &["plugins", "store", "install"],
        );
        assert_eq!(parse_store_install_args(&took), Ok(Some(("mine", "kp"))));
        let removed = built(Ask::Remove("kp"), &["plugins", "rm"]);
        assert_eq!(parse_remove_args(&removed), Ok(vec!["kp"]));
        for plugin in [None, Some("kp")] {
            let line = built(Ask::Upgrade(plugin), &["plugins", "upgrade"]);
            let asked = UpgradeAsk {
                name: plugin,
                dry_run: false,
                json: false,
            };
            assert_eq!(parse_upgrade_args(&line), Ok(asked));
            let line = built(Ask::UpdateStore(plugin), &["plugins", "store", "update"]);
            assert_eq!(parse_store_update_args(&line), Ok(plugin));
        }
        let (name, url) = ("mine", "https://example.org/x");
        for (trust, key, shipped) in [
            (Anchor::None, None, false),
            (Anchor::Shipped, None, true),
            (Anchor::Key(KEY), Some(KEY), false),
            (Anchor::Key(&format!(" {KEY}\n")), Some(KEY), false),
        ] {
            let ask = Ask::AddStore { name, url, trust };
            let line = built(ask, &["plugins", "store", "add"]);
            let asked = StoreAdd {
                name,
                url,
                key,
                trust: shipped,
            };
            assert_eq!(parse_store_add_args(&line), Ok(asked));
        }
        let confirmed = built(
            Ask::ConfirmKey {
                store: "mine",
                key: KEY,
            },
            &["plugins", "store", "verify"],
        );
        assert_eq!(parse_store_verify_args(&confirmed), Ok(("mine", KEY)));
        assert_eq!(
            built(Ask::RemoveStore("mine"), &["plugins", "store", "rm"]),
            ["mine"]
        );
        assert_eq!(
            built(Ask::Install("/work/kp"), &["plugins", "install"]),
            ["/work/kp"]
        );
        let shouted = KEY.to_uppercase();
        let ask = Ask::ChangeKey {
            store: "mine",
            key: &shouted,
        };
        assert_eq!(
            built(ask, &["plugins", "store", "rekey"]),
            ["mine", "--key", KEY, "--yes"]
        );
        let ask = Ask::Publish {
            dir: "/work/store",
            key_file: "/keys/store.key",
            rev: 7,
        };
        assert_eq!(
            built(ask, &["plugins", "store", "publish"]),
            ["/work/store", "--key", "/keys/store.key", "--rev", "7"]
        );
    }

    #[test]
    fn what_could_be_taken_for_an_option_or_a_file_builds_nothing() {
        // A file that holds a key: were it read, the key would be taken.
        let held = crate::testutil::TmpDir::new();
        let file = held.join("key");
        std::fs::write(&file, "00".repeat(32)).unwrap();
        let named = format!("@{}", file.display());
        assert!(stores::parse_pubkey_arg(&named).is_ok());
        let add = |name, url, trust| plugin_args(Ask::AddStore { name, url, trust });
        let url = "https://example.org/x";
        let refused = [
            plugin_args(Ask::Install("kp")),
            plugin_args(Ask::Install("--json")),
            plugin_args(Ask::Install("")),
            plugin_args(Ask::Take {
                store: "--mine",
                plugin: "kp",
            }),
            plugin_args(Ask::Take {
                store: "mine",
                plugin: "-kp",
            }),
            plugin_args(Ask::Remove("--all")),
            plugin_args(Ask::Remove("../kp")),
            plugin_args(Ask::Remove("")),
            plugin_args(Ask::Upgrade(Some("--dry-run"))),
            plugin_args(Ask::UpdateStore(Some("-x"))),
            plugin_args(Ask::RemoveStore("-x")),
            add("--trust", url, Anchor::None),
            add("mine", "--upload-pack=x", Anchor::None),
            add("mine", "", Anchor::None),
            add("mine", "https://x\ny", Anchor::None),
            add("mine", url, Anchor::Key(&named)),
            add("mine", url, Anchor::Key(&format!(" {named}"))),
            add("mine", url, Anchor::Key("--trust")),
            add("mine", url, Anchor::Key("abcd")),
            add("mine", url, Anchor::Key("")),
            plugin_args(Ask::ConfirmKey {
                store: "mine",
                key: &named,
            }),
            plugin_args(Ask::ChangeKey {
                store: "mine",
                key: &named,
            }),
            plugin_args(Ask::ChangeKey {
                store: "mine",
                key: "--trust",
            }),
            plugin_args(Ask::ChangeKey {
                store: "--trust",
                key: &"00".repeat(32),
            }),
            plugin_args(Ask::Publish {
                dir: "store",
                key_file: "/k",
                rev: 1,
            }),
            plugin_args(Ask::Publish {
                dir: "/store",
                key_file: "--rev",
                rev: 1,
            }),
        ];
        for (at, built) in refused.iter().enumerate() {
            assert!(built.is_err(), "{at}: {built:?}");
        }
        // The name of a store is refused as one.
        let key = &"00".repeat(32);
        for ask in [
            Ask::Take {
                store: "-x",
                plugin: "kp",
            },
            Ask::AddStore {
                name: "-x",
                url,
                trust: Anchor::None,
            },
            Ask::UpdateStore(Some("-x")),
            Ask::ConfirmKey { store: "-x", key },
            Ask::ChangeKey { store: "-x", key },
            Ask::RemoveStore("-x"),
        ] {
            let why = plugin_args(ask).unwrap_err();
            assert!(why.starts_with("store name `-x` "), "{why}");
        }
    }

    /// A consumer of the JSON listing goes by the word, and the person by what stands beside it.
    #[test]
    fn each_standing_has_a_word_of_its_own_and_says_what_its_marker_does() {
        let why = || "said of it".to_string();
        for (standing, word) in [
            (Standing::Free, "free"),
            (Standing::Installed, "installed"),
            (Standing::OtherBuild(why()), "other-build"),
            (Standing::Disabled(why()), "disabled"),
            (Standing::Taken(why()), "taken"),
            (Standing::Contested(why()), "contested"),
        ] {
            let (told, beside) = standing.told();
            assert_eq!(told, word);
            let marked = standing.marker(&plain());
            assert_eq!(
                marked.contains("said of it"),
                beside.is_some(),
                "{word}: {marked}"
            );
        }
    }

    #[test]
    fn an_installable_entry_carries_no_marker() {
        let idx = index(&[(
            "other",
            "vault",
            Origin::Local {
                path: None,
                sha256: None,
            },
            None,
        )]);
        assert_eq!(
            idx.standing("kp", Some("kp"), Some("1.0.0"), None, "mine")
                .marker(&plain()),
            ""
        );
    }

    #[test]
    fn a_version_that_drifted_from_the_listing_reports_both() {
        // With no digest on either side there is nothing to compare but the strings, so neither is
        // called newer — the fallback for a record predating digests.
        let store = |v: Option<&str>| {
            index(&[(
                "kp",
                "kp",
                Origin::Store {
                    store: "mine".to_string(),
                    url: None,
                    key: None,
                    sha256: None,
                },
                v,
            )])
        };
        assert_eq!(
            store(Some("1.0.0"))
                .standing("kp", Some("kp"), Some("2.0.0"), None, "mine")
                .marker(&plain()),
            "  [installed v1.0.0, listed v2.0.0]"
        );
        // A version missing on either side is not a drift, just less to say.
        assert_eq!(
            store(None)
                .standing("kp", Some("kp"), Some("2.0.0"), None, "mine")
                .marker(&plain()),
            "  [installed]"
        );
    }

    /// An installed plugin from store 'mine' pinning `digest`, at `version`.
    fn store_index(digest: &str, version: &str) -> InstalledIndex {
        index(&[(
            "kp",
            "kp",
            Origin::Store {
                store: "mine".to_string(),
                url: None,
                key: None,
                sha256: Some(digest.to_string()),
            },
            Some(version),
        )])
    }

    #[test]
    fn the_digest_decides_whether_a_listing_offers_an_upgrade() {
        // Same tree: nothing to do, whatever the version strings would suggest.
        let idx = store_index(&"a".repeat(64), "1.0.0");
        assert_eq!(
            idx.standing(
                "kp",
                Some("kp"),
                Some("1.0.0"),
                Some(&"a".repeat(64)),
                "mine"
            )
            .marker(&plain()),
            "  [installed]"
        );
        // A different tree with an ordered pair of versions: a direction can be named.
        assert_eq!(
            idx.standing(
                "kp",
                Some("kp"),
                Some("1.1.0"),
                Some(&"b".repeat(64)),
                "mine"
            )
            .marker(&plain()),
            "  [update available: v1.0.0 → v1.1.0]"
        );
        // The case a version comparison cannot see at all: a republish under the same version.
        assert_eq!(
            idx.standing(
                "kp",
                Some("kp"),
                Some("1.0.0"),
                Some(&"b".repeat(64)),
                "mine"
            )
            .marker(&plain()),
            "  [installed v1.0.0, the store lists a different build of v1.0.0]"
        );
        // A store that rolled back is not an upgrade, and saying so is the point of ordering.
        assert_eq!(
            idx.standing(
                "kp",
                Some("kp"),
                Some("0.9.0"),
                Some(&"b".repeat(64)),
                "mine"
            )
            .marker(&plain()),
            "  [ahead of the store: installed v1.0.0, listed v0.9.0]"
        );
    }

    /// Two versions too long to be shown whole are cut, and compared whole: one that differs past
    /// what is shown is another version, with a digest to tell the builds apart or without.
    #[test]
    fn versions_are_compared_whole_and_shown_cut() {
        let long = |end: &str| format!("1{}.{end}", ".9".repeat(2500));
        let (have, listed) = (long("1"), long("2"));
        let cut = plugins::shown_version(&have);
        assert_eq!(cut, plugins::shown_version(&listed));
        assert_eq!(cut.chars().count(), plugins::VERSION_SHOWN);
        for (listed, said) in [
            (&listed, format!("update available: v{cut} → v{cut}")),
            (
                &have,
                format!("installed v{cut}, the store lists a different build of v{cut}"),
            ),
        ] {
            assert_eq!(drift_wording(&have, listed), said);
        }
        let origin = Origin::Store {
            store: "mine".to_string(),
            url: None,
            key: None,
            sha256: None,
        };
        let index = index(&[("kp", "kp", origin, Some(&have))]);
        let standing = |listed: &str| index.standing("kp", None, Some(listed), None, "mine");
        assert_eq!(
            standing(&listed),
            Standing::OtherBuild(format!("installed v{cut}, listed v{cut}"))
        );
        assert_eq!(standing(&have), Standing::Installed);
    }

    #[test]
    fn drift_wording_states_a_difference_when_it_cannot_state_a_direction() {
        assert_eq!(
            drift_wording("2026-08-01", "2026-08-02"),
            "installed v2026-08-01, the store lists v2026-08-02"
        );
        assert_eq!(
            drift_wording("", "1.0.0"),
            "installed, the store lists a different build"
        );
    }

    /// A store may list an older build than the one installed, and `upgrade` syncs to the listing
    /// either way. Reporting that as an upgrade would name something that did not happen and hide
    /// the case worth seeing: a plugin walked back to an earlier version.
    #[test]
    fn a_move_back_to_an_older_listing_is_not_called_an_upgrade() {
        assert_eq!(move_verb("2.0.0", "1.0.0"), "downgraded");
        assert_eq!(move_verb("1.2.0", "1.2.0-rc1"), "downgraded");
        assert_eq!(move_verb("1.0.0", "2.0.0"), "upgraded");
        // Nothing says it went backwards: an unnamed side, an unorderable pair, or the same version
        // rebuilt all keep the ordinary word.
        assert_eq!(move_verb("", "1.0.0"), "upgraded");
        assert_eq!(move_verb("1.0.0", ""), "upgraded");
        assert_eq!(move_verb("latest", "1.0.0"), "upgraded");
        assert_eq!(move_verb("1.0", "1.0.0"), "upgraded");
    }

    /// The line of an upgrade names the version that was placed, and says "put back" only where
    /// that is the version that was there.
    #[test]
    fn an_upgrade_is_told_by_the_build_it_placed() {
        for (have, placed, restores, said) in [
            ("1.0", "2.0", false, "upgraded v1.0 → v2.0"),
            ("2.0", "1.0", false, "downgraded v2.0 → v1.0"),
            ("1.0", "1.0", false, "upgraded to a new build of v1.0"),
            ("", "2.0", false, "upgraded from store 'mine'"),
            ("1.0", "", false, "upgraded from store 'mine'"),
            ("1.0", "1.0", true, "put back the build store 'mine' lists"),
            ("", "", true, "put back the build store 'mine' lists"),
            ("1.0", "2.0", true, "upgraded v1.0 → v2.0"),
        ] {
            let (verb, between) = moved_by_an_upgrade(have, placed, restores, "mine");
            assert_eq!(format!("{verb} {between}"), said);
        }
    }

    /// An entry a listing leaves unmarked is one it says can be installed, so the marker has to
    /// know every namespace an install refuses on — including the one no scheme index covers.
    ///
    /// A broker and a signer claim their manifest `name`, and an install refuses a name another
    /// installed plugin declares. For a hand-placed tree that name need not be the directory name,
    /// which is what `by_name` is keyed by — so a directory-only index would report the entry as
    /// free and `plugins store install` would then refuse it, naming a plugin the listing never
    /// mentions.
    #[test]
    fn a_scheme_less_entry_whose_manifest_name_is_taken_is_not_offered_as_installable() {
        let idx = hand_placed_broker("vault-dev", "vault-broker");
        assert_eq!(
            idx.standing("vault-broker", None, Some("1.0.0"), None, "mine")
                .marker(&plain()),
            "  [name taken by the installed plugin 'vault-dev']",
            "the marker names the directory `sbx plugins rm` takes, which is the way out"
        );
        // The directory name is still answered by the directory index, on its own terms.
        assert_eq!(
            idx.standing("vault-dev", None, None, None, "mine")
                .marker(&plain()),
            "  [name taken by an unknown source]"
        );
        // And a name no installed plugin declares stays installable.
        assert_eq!(
            idx.standing("kp", None, None, None, "mine")
                .marker(&plain()),
            ""
        );
    }

    /// A name two plugins declare disables both and is refused by an install exactly as an
    /// ambiguous scheme is, so a listing must not offer it either.
    #[test]
    fn a_manifest_name_claimed_twice_blocks_the_entry_and_names_every_claimant() {
        // A contested name resolves to no plugin, so it is absent from `by_plugin_name` — that is
        // what the registry does with it — and only the conflict map can answer for it.
        let mut idx = hand_placed_broker("vault-dev", "vault-broker");
        idx.by_plugin_name.clear();
        idx.name_conflicts.insert(
            "vault-broker".to_string(),
            vec!["vault-dev".to_string(), "vault-fork".to_string()],
        );
        assert_eq!(
            idx.standing("vault-broker", None, None, None, "mine")
                .marker(&plain()),
            "  [name in conflict between `vault-dev`, `vault-fork`]"
        );
    }

    /// `plugins info` shows each path-valued variable as a launch resolves it: a value the launch
    /// drops, relative or climbing with `..`, is called out as dropped, never shown as a path the
    /// cage will have. The verdict is the launch's own, so the two cannot disagree.
    #[test]
    fn a_path_valued_variable_is_shown_as_the_launch_resolves_it() {
        let shown = |value: Option<&str>| env_path_shown("S", value.map(str::to_string), "", "");
        let store = crate::testutil::TmpDir::new();
        let there = store.path().display().to_string();
        assert_eq!(shown(Some(&there)), format!("S -> {there}"));
        assert_eq!(
            shown(Some(&format!("{there}/gone"))),
            format!("S -> {there}/gone (nothing is there)")
        );
        assert_eq!(
            shown(Some("/srv/nope/../store")),
            "S -> /srv/nope/../store (it climbs with `..`, so a launch drops it)"
        );
        assert_eq!(
            shown(Some("rel/store")),
            "S -> rel/store (it is not an absolute path, so a launch drops it)"
        );
        assert_eq!(shown(None), "S -> unset (the manifest's own paths apply)");
    }

    /// A resolver claims its manifest name besides its scheme, and an install refuses it on either,
    /// the scheme first. A listing that answered the name for the scheme-less kinds alone would
    /// offer a resolver entry whose name a hand-placed resolver declares, and the install would
    /// then refuse it. Read from a scanned tree, so the index a listing is built from is what
    /// answers.
    #[test]
    fn a_resolver_entry_whose_manifest_name_is_taken_is_not_offered() {
        use std::os::unix::fs::PermissionsExt as _;
        let data = crate::testutil::TmpDir::new();
        let layout = store::Layout::under(data.path());
        let place = |dir: &str, name: &str, scheme: &str| {
            let at = layout.plugins_dir().join(dir);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(
                at.join("plugin.toml"),
                format!("name=\"{name}\"\ntype=\"resolver\"\nscheme=\"{scheme}\"\nexec=\"run\"\n"),
            )
            .unwrap();
            std::fs::write(at.join("run"), "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(at.join("run"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        };
        place("vault-dev", "kp", "vault");

        let idx = InstalledIndex::scan(&layout);
        assert_eq!(
            idx.standing("kp", Some("kp"), Some("1.0.0"), None, "mine")
                .marker(&plain()),
            "  [name taken by the installed plugin 'vault-dev']"
        );
        // The scheme is named first when both are held, as the install's refusal names it.
        assert_eq!(
            idx.standing("kp", Some("vault"), None, None, "mine")
                .marker(&plain()),
            "  [scheme vault:// taken by the installed plugin 'vault-dev']"
        );
        // A name no installed plugin declares stays installable.
        assert_eq!(
            idx.standing("pass", Some("pass"), None, None, "mine")
                .marker(&plain()),
            ""
        );

        // A second resolver under that name contests it, and the entry names both claimants.
        place("vault-fork", "kp", "vaultb");
        let idx = InstalledIndex::scan(&layout);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [name in conflict between `vault-dev`, `vault-fork`]"
        );
    }

    /// A link or a file under an entry's name is not a plugin, so neither the registry nor the
    /// directory index holds it, and yet the install refuses the name it sits under. The listing
    /// names what is there, as the install's refusal does, rather than offering the entry.
    #[test]
    fn an_entry_whose_name_a_link_or_a_file_holds_is_not_offered() {
        let data = crate::testutil::TmpDir::new();
        let outside = crate::testutil::TmpDir::new();
        let layout = store::Layout::under(data.path());
        std::fs::create_dir_all(layout.plugins_dir()).unwrap();
        std::os::unix::fs::symlink(outside.path(), layout.plugins_dir().join("kp")).unwrap();
        std::fs::write(layout.plugins_dir().join("pass"), "").unwrap();

        let idx = InstalledIndex::scan(&layout);
        assert_eq!(
            idx.standing("kp", Some("kp"), None, None, "mine")
                .marker(&plain()),
            "  [name taken by a symbolic link]"
        );
        assert_eq!(
            idx.standing("pass", None, None, None, "mine")
                .marker(&plain()),
            "  [name taken by a file]"
        );
        // A name nothing sits under stays installable.
        assert_eq!(
            idx.standing("otp", Some("otp"), None, None, "mine")
                .marker(&plain()),
            ""
        );
    }

    /// The remedy for a program configured after the install has to be one the user can run.
    ///
    /// `sbx plugins install` takes a source directory, not an installed plugin's name, and refuses
    /// a name that is already installed, and `sbx plugins rm` deletes the private state the plugin
    /// kept. What builds the program and leaves the rest alone is the upgrade given the name.
    #[test]
    fn a_program_configured_after_installing_is_told_a_command_that_can_run() {
        let line = unbuilt_program_line("keepassxc-cli", "keepassxc", Path::new("/d/kp"), "", "");
        assert!(
            line.contains("build it with `sbx plugins upgrade kp`"),
            "{line}"
        );
        assert!(
            line.contains("nix:keepassxc"),
            "the attribute that would be built is still named: {line}"
        );
    }

    /// What an install says it provisioned is written out: a program found on `PATH` is named by
    /// where it really lives, which any directory on the machine can be, so a line break in it
    /// would start a line that reads as sbx's own and an escape sequence would reach the terminal.
    /// Both arms, since a built program's path is written by the same line.
    #[test]
    fn what_an_install_says_it_provisioned_is_written_out() {
        use plugins::programs::Provisioned;
        let path = PathBuf::from("/o\nsbx: note: forged\u{1b}[31m/kprog");
        for (phrase, one) in [
            (
                "  kp: already on PATH at ",
                Provisioned::OnPath { path: path.clone() },
            ),
            (
                "  kp: provisioned `kprog` at ",
                Provisioned::Built {
                    program: "kprog".to_string(),
                    path: path.clone(),
                },
            ),
        ] {
            let line = provisioned_line("kp", &one);
            assert!(
                line.starts_with(&format!("{phrase}/o\\x0asbx: note: forged\\x1b[31m/kprog"))
                    && !line.contains('\n')
                    && !line.contains('\x1b'),
                "{phrase}: {line:?}"
            );
        }
    }

    /// `plugins info` answers three namespaces, so a miss names three — a mistyped broker or
    /// signer name told only about resolver schemes is answered about a namespace the reader was
    /// never using.
    #[test]
    fn a_miss_on_a_broker_or_signer_name_is_not_reported_as_an_unclaimed_scheme() {
        let msg = nothing_answers("aws-sigv4x");
        assert!(msg.contains("aws-sigv4x"), "{msg}");
        assert!(
            msg.contains("broker") && msg.contains("signer"),
            "the miss must cover the name namespace the verb also accepts: {msg}"
        );
    }

    /// The two placement verbs refuse a token they would otherwise drop.
    ///
    /// `store install mine kp vault` must not place `kp`, print one success line and exit 0,
    /// leaving the user to discover at the next launch that `vault` is not installed. Nor may
    /// `store update --all` read the flag as a store name and fail with "cannot update store
    /// '--all'", a missing store for something that is not one. Both are usage errors, and both say
    /// so.
    #[test]
    fn the_store_placement_verbs_refuse_a_token_they_do_not_read() {
        use std::ffi::OsString;
        let os = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
        assert_eq!(
            super::parse_store_install_args(&os(&["mine", "kp"])).unwrap(),
            Some(("mine", "kp"))
        );
        // Fewer than the two operands is the usage case, answered with the synopsis rather than
        // with a token that was never typed.
        assert_eq!(
            super::parse_store_install_args(&os(&["mine"])).unwrap(),
            None
        );
        assert_eq!(super::parse_store_install_args(&os(&[])).unwrap(), None);
        assert_eq!(
            super::parse_store_install_args(&os(&["mine", "kp", "vault"])).unwrap_err(),
            "vault"
        );
        assert_eq!(
            super::parse_store_install_args(&os(&["mine", "kp", "--dry-run"])).unwrap_err(),
            "--dry-run"
        );

        assert_eq!(super::parse_store_update_args(&os(&[])).unwrap(), None);
        assert_eq!(
            super::parse_store_update_args(&os(&["mine"])).unwrap(),
            Some("mine")
        );
        assert_eq!(
            super::parse_store_update_args(&os(&["mine", "other"])).unwrap_err(),
            "other"
        );
        assert_eq!(
            super::parse_store_update_args(&os(&["--all"])).unwrap_err(),
            "--all"
        );
    }
}

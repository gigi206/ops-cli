//! The presentation-agnostic management engine for the on-disk config files.
//!
//! Where [`super::view`] projects the *resolved* configuration for reading, this edits the *raw*
//! layer files — a single `.sbx.toml` (the project or global file, or an explicit path) — by
//! dotted key, preserving comments and formatting (`toml_edit`). It returns plain data and typed
//! [`ManageError`]s; the CLI maps those to messages, exit codes, and the trust interaction, and a
//! future management front-end maps them to its own surface. It deliberately does no trust work
//! and no resolution itself — a write changes a file, and the caller decides what that means for
//! the whole-file trust hash.
//!
//! Scope: `get`/`set`/`unset` address a *scalar string* leaf (`env.FOO`, `network`, `nixpkgs`,
//! `packages.jq`). Array and table-of-table fields (`binds`, an allowlist, `[secret]`, `[app]`)
//! are reported as non-scalar — they are edited through `$EDITOR`, not a single typed value.

#![allow(
    clippy::expect_used,
    reason = "each `expect` re-reads an item this function classified a few lines above (`Item::Table`, `Item::Value` + inline table) and nothing between the classification and the read mutates the document: the branch it stands in is the one that classification selected"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::comments::set_apart;
use super::load::ConfigShape;

use toml_edit::{Array, DocumentMut, InlineTable, Item, RawString, Table, TableLike, Value, value};

use crate::proc_policy::{ProcMode, ProcPolicy};

/// Which config file an operation targets.
pub(crate) enum Scope {
    /// The project's `.sbx.toml` in the working directory — the default.
    Local,
    /// The user's global `sbx.toml`.
    Global,
    /// An explicit file path.
    File(PathBuf),
}

/// What a key `add`/`rm` was aimed at holds instead of a list, for the refusal to name it and the
/// verb that edits it. A table, under a `[header]` or written inline, is told apart by what it
/// holds, because that decides how deep the key `set` and `unset` take sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotList {
    /// A single value, which `set` replaces.
    Value,
    /// A single value the field does not take where it takes a list ([`a_list_repairs`]): the
    /// repair is the whole list written by `set`, not another single value.
    ValueOfAList,
    /// A table holding at least one value, which `set` and `unset` edit by key.
    Table,
    /// A table holding only tables (an app per name, a secret per host), whose keys `set` and
    /// `unset` reach one level down: no value sits directly under it. `quoted` when a name in it
    /// is no bare TOML key (a secret's host, an app name with a dot), so the refusal spells the
    /// name the way the key splitter reads it back as one segment, `"<name>"`, and the key it
    /// recommends is then shell-quoted whole ([`command_key`]).
    TableOfTables { quoted: bool },
    /// A table holding nothing, where the file does not tell whether a key under it takes a value
    /// or a table of its own.
    EmptyTable,
    /// An array of tables, `[[header]]`, whose entries only an editor reaches.
    ArrayOfTables,
}

impl NotList {
    /// What a table `add`/`rm` was aimed at holds, by its entries ([`NotList`]).
    fn of_table(table: &dyn TableLike) -> Self {
        if table.is_empty() {
            Self::EmptyTable
        } else if table.iter().all(|(_, item)| item.is_table_like()) {
            Self::TableOfTables {
                quoted: table.iter().any(|(name, _)| !is_bare_key(name)),
            }
        } else {
            Self::Table
        }
    }
}

/// What a key on the way to a leaf holds instead of a table, for the refusal to name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotTable {
    /// A single value no verb promotes to a table.
    Value,
    /// A bare posture, `network = "deny"` or `proc = "enforce"`, in a mode the verb that adds a
    /// rule to it ([`Promoter`]) takes: it has a table form, and that verb writes it.
    Posture(Promoter),
    /// A list of values, under which no key can be.
    List,
    /// An array of tables, `[[header]]`, whose entries a dotted key does not reach.
    ArrayOfTables,
}

impl NotTable {
    /// What `item`, met at `path` on the way to a leaf, holds instead of a table. A string is a
    /// bare posture where a rule verb writes one, `network` or `proc` at the root or under
    /// `[app.<name>]` ([`layer_parent`]), in a mode that verb takes ([`Promoter::takes`]); any
    /// other single value is one no verb promotes, `network = "shared"` and `proc = "off"` among
    /// them, since the verb refuses to add a rule there.
    fn of(item: Option<&Item>, path: &[String]) -> Self {
        let at: Vec<&str> = path.iter().map(String::as_str).collect();
        let promoter = match at.as_slice() {
            ["network"] | ["app", _, "network"] => Some(Promoter::Egress),
            ["proc"] | ["app", _, "proc"] => Some(Promoter::Exec),
            _ => None,
        };
        match item {
            Some(Item::Value(Value::Array(_))) => Self::List,
            Some(Item::ArrayOfTables(_)) => Self::ArrayOfTables,
            Some(Item::Value(Value::String(mode))) => match promoter {
                Some(by) if by.takes(mode.value()) => Self::Posture(by),
                _ => Self::Value,
            },
            _ => Self::Value,
        }
    }
}

/// Where the posture a refused rule needs is set ([`ManageError::DenyNeedsPosture`]): the key, as
/// the file the rule was written to spells it, and the file as `sbx trust` takes it where its
/// security fields wait on trust. An inline app's key is named whole, under `app.<name>`, since the
/// bare one would set the posture of the layer and leave the app's as it was; and a posture a
/// `[network]` or `[proc]` table holds is its `mode`, which a value for the table itself does not
/// replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PostureAt {
    key: String,
    gated: Option<String>,
}

impl PostureAt {
    /// The posture of `app`'s `field`, `network` or `proc`, or of the layer's own, in the file at
    /// `path`, held as a `table` or to be written as a bare string.
    fn of(path: &Path, app: Option<&str>, field: &str, table: bool) -> Self {
        let mut key = match app {
            Some(name) => vec!["app", name, field],
            None => vec![field],
        };
        if table {
            key.push("mode");
        }
        PostureAt {
            key: key_path(&key),
            gated: (super::load::trust_by(path) == super::load::TrustBy::Marker)
                .then(|| path_word(path)),
        }
    }

    /// The command that sets the posture to `mode`.
    fn command(&self, mode: &str) -> String {
        format!("`sbx config set {} {mode}`", command_key(&self.key, ""))
    }

    /// What is left to do after the command. A project's config is trusted again first, or the rule
    /// is refused for that.
    fn then_retry(&self) -> String {
        match &self.gated {
            Some(word) => format!(", then `sbx trust {word}`{THEN_RETRY}"),
            None => THEN_RETRY.to_string(),
        }
    }
}

/// The verb that writes a bare posture's table form while adding a rule to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Promoter {
    /// `sbx net allow`/`deny` ([`add_egress_rule`]), for `network`.
    Egress,
    /// `sbx proc allow`/`deny` ([`add_proc_rule`]), for `proc`.
    Exec,
}

impl Promoter {
    /// Whether the verb adds a rule to a bare posture in `mode`, by the guard it runs itself
    /// ([`filtering_mode`], [`proc_mode_takes`] for a deny).
    fn takes(self, mode: &str) -> bool {
        match self {
            Self::Egress => matches!(filtering_mode(Some(mode)), Ok(None)),
            Self::Exec => proc_mode_takes(mode, ProcList::Deny),
        }
    }

    /// The verb, as a refusal names it.
    fn verb(self) -> &'static str {
        match self {
            Self::Egress => "`sbx net allow` for an egress rule",
            Self::Exec => "`sbx proc deny` for an exec rule",
        }
    }
}

/// What a refused value's message sends the user to instead ([`ManageError::InvalidValue`]). A
/// refusal never names the verb that produced it: `config add` refused an entry, so naming `config
/// add` again sent the user round in a circle. It may show the form of value the field takes
/// instead ([`Retry::Array`]), as a refused list does ([`ManageError::ListNeedsArray`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Retry {
    /// The editor, to see the type the field takes: no verb is known to take the value.
    Edit,
    /// `config add`: the key takes a list, and one holding the value alone passed the validation
    /// (only `set` says so, by trial).
    Add,
    /// The rule verb that owns the list ([`RULE_LISTS`]), the one way a rule joins it; `None`
    /// where it does not reach the file ([`Reach::refusal`]), and the editor is named instead.
    RuleVerb(Option<String>),
    /// A TOML array, the whole list in one value: the key takes a list but holds a single value,
    /// which `config add` refuses to extend ([`NotList::ValueOfAList`]).
    Array,
    /// Nowhere: the value read as the type its field takes and a rule turned it down, which the
    /// refusal's detail names, so the editor would only show a type that was right.
    Named,
    /// The commands that set each key of the table the value was written as ([`table_as_text`]).
    Keys(Vec<String>),
}

/// A typed failure from a management operation. The CLI renders it (and picks an exit code); a
/// front-end maps it to its own error shape.
#[derive(Debug)]
pub(crate) enum ManageError {
    /// No global config directory could be determined for a `--global` operation.
    NoGlobalDir,
    /// A global write for an app whose name no profile can carry
    /// ([`super::load::is_valid_file_name`]).
    UnusableProfileName(String),
    /// Reading the target file failed (an I/O error other than "absent"), or it did not pass the
    /// config safety gate. Unlike its siblings this variant carries no path, because every error
    /// [`super::safety::read_safe_bytes`] returns already names the file it failed on: the gate
    /// names the file, the caller names the action.
    Read(String),
    /// Writing the target file failed.
    Write(PathBuf, String),
    /// The existing file is not valid TOML, so it cannot be edited without clobbering it.
    Parse(PathBuf, String),
    /// The dotted key is empty or has an empty segment.
    BadKey(String),
    /// The key resolves onto or through a non-scalar (an array or a table) — use `$EDITOR`.
    NotScalar(String),
    /// `set` was handed a single value for a key that already holds a list. Replacing a list with a
    /// scalar is almost always a slip (the whole list would be lost), so it is refused and the three
    /// ways to say what was meant are named.
    ListNeedsArray(String),
    /// `add`/`rm` was aimed at a key that holds something other than a list: a single value, a
    /// table or an array of tables, each edited by another verb ([`NotList`]).
    NotAList(String, NotList),
    /// A key on the way to the leaf holds a single value, a list or an array of tables rather than
    /// a table ([`NotTable`]), so the leaf cannot be reached. Every writing verb answers with it,
    /// because they share one descent ([`parent_table_mut`]): `add`/`rm` on the way to a list,
    /// `set` on the way to a scalar.
    ///
    /// `network = "deny"` under `network.allow` is the case worth a distinct message: the posture
    /// has a table form, and the egress verb promotes it.
    ParentNotTable(String, String, NotTable),
    /// `add` was aimed at a `[network]` or `[proc]` rule list. Those have their own verbs, and those
    /// carry a posture matrix this generic path does not: an `allow` on a config with no posture
    /// bootstraps the restrictive one, a rule that would be inert under the current mode is refused
    /// rather than written, and a deliberate non-filtering choice is never flipped in silence.
    ///
    /// Writing the entry here would produce a rule that looks set and decides nothing, so the verb
    /// that knows better is named instead. Removal is not redirected: taking a rule out cannot
    /// create an inert one, so `sbx config rm` takes it out as `sbx net unallow|undeny|unmute` and
    /// `sbx proc unallow|undeny` do.
    ///
    /// The verb is `None` where none reaches the file written, after a `-c`
    /// ([`Reach::refusal`]): the editor is named instead, and the posture with it.
    UseRuleVerb(String, Option<String>),
    /// `set` or `add` (the verb it carries) was aimed at a key under `app.<name>` of the global
    /// config, which reads no inline app: the loader ignores such a table whole
    /// ([`super::load::merge_profile_apps`]), since a global app lives as a profile file, so the
    /// write would report success and change nothing a launch reads. The command that writes the
    /// profile is named instead. Taking such a key out is not refused: it is the repair the
    /// loader's warning names.
    GlobalInlineApp(String, &'static str),
    /// `set` or `add` (the verb it carries) was aimed at a key under `bundle.<name>` of a config
    /// layer, global or not: the loader reads a bundle from its own file and ignores such a table
    /// whole ([`super::load::inline_bundles_ignored`]), so the write would report success and
    /// change nothing a launch reads. The command that writes the bundle's file is named instead.
    /// Taking such a key out is not refused: it is the repair the loader's warning calls for.
    InlineBundle(String, &'static str),
    /// `set` or `add` was aimed at a key under `app.<name>` of a config layer, where `<name>` is
    /// one no app can carry ([`super::is_valid_app_name`]): the loader ignores that table whole, so
    /// the write would report success and change nothing a launch reads. `--app` refuses the same
    /// name. Taking such a key out is not refused: it is the repair the loader's warning calls for.
    UnusableAppName(String),
    /// `set` or `add` was aimed at a key under an `[open]` entry whose name is no URI scheme
    /// ([`super::is_valid_uri_scheme`]): the loader ignores that entry whole, so the write would
    /// report success and change nothing a launch reads. Taking such a key out is not refused.
    OpenKeyNoScheme(String),
    /// The value would make the whole layer unparseable (a type the schema rejects), so the write
    /// was refused rather than committed — a committed invalid layer is silently dropped at load.
    /// It carries what to do instead ([`Retry`]), which the verb that refused it chooses.
    InvalidValue(String, String, Retry),
    /// The file was refused as it stood before the edit, and is refused the same way after it: the
    /// edit is not what is at fault, and nothing is written until what the detail names is
    /// repaired.
    LayerRefused(String),
    /// The file is no longer what the admission of this trust-gated write read ([`admit_write`]),
    /// so the write was refused before anything was written or trusted.
    ChangedSinceChecked(PathBuf),
    /// The write is to be trusted as it lands, and the trust would cover a file the gate did not
    /// judge: refused before anything is written, since the write would leave an approved file that
    /// no longer is. It carries why, and the way through ([`held_to_blessing`]).
    CannotBless(PathBuf, String),
    /// The config file is a link, to the file it carries ([`link_at`]): sbx writes no config over
    /// a link, which would put a file of its own in the link's place and leave the file the link
    /// leads to, the one a launch read through it, as it was.
    Link(PathBuf, PathBuf),
    /// A `deny` rule was added but there is no filtering posture to carry it (and a `deny` must
    /// not silently create an open denylist) — the user must set a posture first.
    DenyNeedsPosture(PostureAt),
    /// A `mute` rule was added but there is no filtering posture to carry it — a mute suppresses a
    /// *denied* request's log line, so with no proxy (a non-filtering posture) there is nothing to
    /// mute; refuse rather than write an inert rule. An app that inherits a filtering posture is
    /// not refused: the rule joins it ([`Inherited::FilteringPosture`]).
    MuteNeedsPosture(PostureAt),
    /// A `deny` or a `mute` was aimed at an app that runs under an inherited denylist
    /// ([`Inherited::Denylist`]): the table that would carry it takes the app to `deny`, so refuse
    /// and let the user write the posture first.
    RuleClosesApp(EgressList, PostureAt),
    /// The target's network is explicitly `shared`/`none` (a non-filtering posture); adding a rule
    /// would silently flip a deliberate choice, so refuse and let the user change it explicitly.
    NonFilteringPosture(String, PostureAt),
    /// A rule was aimed at an app's table that names no `mode` over a layer below with no network
    /// ([`Inherited::NoNetwork`]): the app keeps none, so the rule would decide nothing.
    NoNetworkBelow(PostureAt),
    /// The `network` field is neither a posture string nor a table (a malformed config) — refuse
    /// rather than guess.
    MalformedNetwork(String),
    /// An `allow` proc rule was added but the `[proc]` mode is not `ask` — an allow rule only takes
    /// effect under `ask` (under `enforce` everything not denied already runs, so the rule would be
    /// inert). Refuse rather than write a rule that does nothing.
    ProcAllowNeedsPosture(PostureAt),
    /// A proc rule was added but the `[proc]` mode is `off`/`observe` — a non-enforcing mode ignores
    /// the allow/deny lists, so the rule would be inert; set an enforcing mode first.
    ProcNonEnforcingPosture(String, PostureAt),
    /// A `deny` proc rule was added to an existing `[proc]` table that carries no `mode` — its
    /// effective mode is ambiguous to a file writer (it may inherit a baseline), so refuse and let
    /// the user set one explicitly.
    ProcNeedsMode(PostureAt),
    /// A proc rule was added to a file that holds no `[proc]`, over a layer whose posture the new
    /// table would replace, not add to. Carries what would no longer apply
    /// ([`proc_replaced`]).
    ProcReplacesPosture(String),
    /// The `proc` field is neither a mode string nor a table (a malformed config) — refuse rather
    /// than guess.
    MalformedProc(String),
    /// A whole document put forward for a file ([`replace_document`]) brings these faults, which
    /// the file did not hold: nothing was written.
    DocumentFaults(Vec<String>),
    /// The `fs` field is not a table (a malformed config) — refuse rather than guess.
    ///
    /// It has no bare-string sibling to promote, unlike [`ManageError::MalformedProc`]: `[fs]`
    /// carries only lists and a ceiling, so there is no one-word spelling of it to accept.
    MalformedFs(String),
}

/// Which egress list a rule is added to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EgressList {
    Allow,
    Deny,
    /// The `mute` list — a `dontaudit` log filter (a denied request's line is suppressed from the
    /// default `sbx net logs`), never a verdict. Same on-disk shape and grammar as `allow`/`deny`.
    Mute,
}

impl EgressList {
    /// The list's key under `[network]`, which is also the `sbx net` verb that writes it.
    pub(crate) fn key(self) -> &'static str {
        match self {
            EgressList::Allow => "allow",
            EgressList::Deny => "deny",
            EgressList::Mute => "mute",
        }
    }

    /// The classification slot this list is, so a rule is admitted against the list it is being
    /// written to. Written once because a write path that derived it itself would be free to derive
    /// it differently, and the one refusal that offers a way out — the bare `*` catch-all — offers
    /// the way out that *that* list's author was reaching for.
    pub(crate) fn slot(self) -> crate::allowlist::Slot {
        match self {
            EgressList::Allow => crate::allowlist::Slot::Allow,
            EgressList::Deny => crate::allowlist::Slot::Deny,
            EgressList::Mute => crate::allowlist::Slot::Mute,
        }
    }
}

/// Which process/exec list a rule is added to (`[proc].allow` / `[proc].deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcList {
    Allow,
    Deny,
}

impl ProcList {
    /// The list's key under `[proc]`, which is also the `sbx proc` verb that writes it.
    pub(crate) fn key(self) -> &'static str {
        match self {
            ProcList::Allow => "allow",
            ProcList::Deny => "deny",
        }
    }
}

/// Which filesystem mask list an entry is written to (`[fs].deny` / `[fs].readonly`).
///
/// Both take away and neither grants, which is why this is the one security table honored from an
/// untrusted source — so unlike [`EgressList`] and [`ProcList`] there is no posture to bootstrap
/// and no mode that could leave an entry inert. An entry is a path pattern, not a rule of a
/// grammar, and it is validated by [`super::fspolicy`] at launch rather than here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsList {
    /// `deny`: the cage may not read the path. The name stays visible.
    Deny,
    /// `readonly`: the cage may read the path but not write it.
    Readonly,
}

impl FsList {
    fn key(self) -> &'static str {
        match self {
            FsList::Deny => "deny",
            FsList::Readonly => "readonly",
        }
    }
}

/// The result of adding an egress rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AddOutcome {
    /// The rule was added. `created_mode` is the mode of a `[network]` table this call created —
    /// either by bootstrapping a fresh allowlist (`"deny"`) or by promoting a bare-string posture
    /// to the table form (the kept mode) — or `None` when it appended to an existing table.
    Added { created_mode: Option<String> },
    /// The rule was already present (an exact-string match): a no-op.
    AlreadyPresent,
}

impl AddOutcome {
    /// Whether this write changed the file, which is what decides whether the caller owes a
    /// re-trust.
    ///
    /// Written once because two callers ask it and the wrong answer is silent. `Written` carries
    /// the document text on a no-op too, and that text is `toml_edit`'s rendering rather than the
    /// bytes on disk: it normalises CRLF to LF and drops a byte-order mark, so attesting to it
    /// after a no-op records a hash of a file that was never written, and the next launch reads
    /// the project as changed since it was trusted. Nothing was written, so nothing is attested.
    pub(crate) fn wrote_anything(&self) -> bool {
        matches!(self, AddOutcome::Added { .. })
    }
}

/// What a write left on disk: what it did (`T` — an [`AddOutcome`], a [`SetOutcome`], a plain
/// `bool` for the list and key removals), and the exact document text the file now holds.
///
/// The text is carried out because the caller has to attest to it. `sbx net allow --local` and
/// `sbx config set --local --trust` write a project config and then re-trust it, and `trust` hashing
/// the *path* would read the file a second time — so a payload writing the project between the two
/// (the tree is bound read-write into the cage) gets its own config blessed. Hashing what was
/// composed closes that: a file changed underneath no longer matches its marker, and the next launch
/// drops it, which is the fail-safe answer.
///
/// One shape for every writer whose outcome and text are two separate facts, because the obligation
/// is the writer's and not any one verb's: a write that hands back only its outcome leaves its caller
/// nothing to attest to but the path, which is the defect above spelled as an API. The removal path
/// answers the same obligation through [`RemoveOutcome::Removed`], which carries its text inside the
/// one variant that has any — nothing was written on the other, so there is nothing to hand back.
///
/// A no-op outcome (`AlreadyPresent`, [`SetOutcome::Unchanged`], `false`) carries text too, and the
/// same text the decision was made on: nothing was written, so what is attested to is the document
/// as read — consistent with the answer given, and still not a second read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Written<T> {
    pub(crate) outcome: T,
    pub(crate) text: String,
    /// The notes the load will print that this write introduced ([`introduced_notes`]), and those
    /// about the key it wrote ([`write_notes`]), for the caller to print now: empty for a write
    /// that did neither, and for every verb but the four that take a key of the caller's naming,
    /// `set`, `add`, `rm` and `unset`.
    pub(crate) notes: Vec<String>,
    /// Whether the key this write wrote or took out is one the load ignores, under tables the file
    /// already held ([`written_key_notes`], [`removal_notes`]): the write changed nothing a load
    /// reads, so no trust makes it apply. `false` for every verb but those four, and wherever that
    /// cannot be shown.
    pub(crate) ignored: bool,
    /// The file's writer guard, held until the caller has attested to `text` ([`WriteGuard`]).
    pub(crate) writing: WriteGuard,
}

/// `key` as the word of a recommended `sbx config` command, `suffix` (the placeholder tail the
/// command adds, `.<key>`) included, written so that a shell splits the line back into that key:
/// shown as it is when a shell would leave it alone ([`super::view::shell_word`]), single-quoted
/// whole otherwise. A quoted segment (`app."my.app"`) loses its quotes to a shell that reads the
/// word bare, and the command then edits another key (`app.my.app`, a table under an app `my`).
/// The placeholders, `<…>`, are words the user replaces, and call for no quotes by themselves.
fn command_key(key: &str, suffix: &str) -> String {
    let key = crate::diag::visible(key);
    let probe = format!("{key}{}", suffix.replace(['<', '>'], ""));
    let word = format!("{key}{suffix}");
    if super::view::shell_word(&probe) == probe {
        word
    } else {
        crate::sandbox::shell_quote(&word)
    }
}

/// The file at `path` as a recommended command names it, one word to a shell. A path a terminal
/// cannot show as it is is shown escaped, as every path a message names is, and a command naming
/// it does not run as shown.
pub(crate) fn path_word(path: &Path) -> String {
    super::view::shell_word(&crate::diag::visible_path(path))
}

/// The flag that has a recommended `sbx config` command name the file at `path` ([`path_word`]).
fn file_flag(path: &Path) -> String {
    format!(" -c {}", path_word(path))
}

/// How a command a message recommends reaches the file the invocation it answers wrote: the flags
/// each kind of command needs, from the scope and the app that invocation named. A command copied
/// from the message without them would edit the project's `.sbx.toml` instead.
///
/// A key-writing command takes the scope and the app as the invocation named them, except under an
/// inline app, where it takes no `--app`: the scope names the file, and a key in it is named whole,
/// under `app.<name>.`. An app name is one word to a shell as the loader admits it. `sbx config
/// edit` takes no app: a global app's profile is reached by its path. A rule verb (`sbx net`, `sbx
/// proc`, `sbx fs`) spells the app `-a` and takes no file, so a command of one is left as it is
/// after a `-c` ([`file_flag`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Reach {
    /// After `sbx config set`, `add`, `rm` or `unset`.
    config: String,
    /// After `sbx config edit`.
    edit: String,
    /// After a rule verb, where one reaches the file.
    rule: Option<String>,
}

/// What ends a refusal the same command gets past once the rest of it is done. A caller whose
/// command cannot be run again puts what can in its place (`rules_left` in the crate root).
pub(crate) const THEN_RETRY: &str = ", then retry";

impl Reach {
    /// The flags for an invocation that named `scope` and `app`, and wrote `path`.
    pub(crate) fn of(scope: &Scope, app: Option<&str>, path: &Path) -> Self {
        match (scope, app) {
            (Scope::Local, None) => Reach {
                rule: Some(String::new()),
                ..Reach::default()
            },
            (Scope::Local, Some(name)) => Reach {
                rule: Some(format!(" -a {name}")),
                ..Reach::default()
            },
            (Scope::Global, None) => Reach {
                config: " -g".to_string(),
                edit: " -g".to_string(),
                rule: Some(" -g".to_string()),
            },
            (Scope::Global, Some(name)) => Reach {
                config: format!(" --app {name} -g"),
                edit: file_flag(path),
                rule: Some(format!(" -a {name} -g")),
            },
            (Scope::File(p), _) => Reach {
                config: file_flag(p),
                edit: file_flag(p),
                rule: None,
            },
        }
    }

    /// The flags a rule verb takes to reach the file, `None` where none does, after a `-c`.
    pub(crate) fn rule_flags(&self) -> Option<&str> {
        self.rule.as_deref()
    }

    /// `refused` as it is told: with the commands it recommends given the flags that reach the file
    /// ([`Reach::commands_in`]), and where no rule verb reaches it, after a `-c`, with none of them
    /// recommended, since one copied as it is would write the project's `.sbx.toml` instead.
    pub(crate) fn refusal(&self, refused: ManageError) -> String {
        let refused = match refused {
            refused if self.rule.is_some() => refused,
            ManageError::UseRuleVerb(key, _) => ManageError::UseRuleVerb(key, None),
            ManageError::InvalidValue(key, detail, Retry::RuleVerb(_)) => {
                ManageError::InvalidValue(key, detail, Retry::RuleVerb(None))
            }
            ManageError::ParentNotTable(parent, key, NotTable::Posture(_)) => {
                ManageError::ParentNotTable(parent, key, NotTable::Value)
            }
            refused => refused,
        };
        self.commands_in(&refused.to_string())
    }

    /// `message` with each command it recommends, a quoted `sbx config …` or rule verb, given the
    /// flags that reach the file ([`Reach`]). A command is found by its opening, a backtick before
    /// `sbx `, and runs to the next backtick, so a backtick in a value the message quotes from the
    /// file does not shift which text is read as a command.
    pub(crate) fn commands_in(&self, message: &str) -> String {
        let mut out = String::with_capacity(message.len());
        let mut rest = message;
        while let Some(open) = rest.find("`sbx ") {
            let (before, quoted) = rest.split_at(open + 1);
            out.push_str(before);
            rest = quoted;
            let Some(close) = quoted.find('`') else {
                break;
            };
            out.push_str(&quoted[..close]);
            out.push_str(self.flags_for(&quoted[..close]));
            rest = &quoted[close..];
        }
        out.push_str(rest);
        out
    }

    /// The flags the command quoted as `span` takes: none when it is no command of a kind
    /// [`Reach`] knows (a rule verb is one that writes a rule; `sbx net groups import` takes no
    /// scope), or when it already names the file it writes, as the commands of
    /// [`ManageError::GlobalInlineApp`] and [`ManageError::InlineBundle`] do.
    fn flags_for(&self, span: &str) -> &str {
        let words: Vec<&str> = span.split(' ').collect();
        let scoped = |w: &&str| {
            matches!(
                *w,
                "-g" | "--global" | "-l" | "--local" | "-c" | "-a" | "--app"
            )
        };
        if words.iter().any(scoped) {
            return "";
        }
        match words.as_slice() {
            ["sbx", "config", "edit", ..] => &self.edit,
            ["sbx", "config", "set" | "add" | "rm" | "unset", ..] => &self.config,
            [
                "sbx",
                "net",
                "allow" | "unallow" | "deny" | "undeny" | "mute" | "unmute",
                ..,
            ]
            | ["sbx", "proc", "allow" | "unallow" | "deny" | "undeny", ..]
            | [
                "sbx",
                "fs",
                "deny" | "undeny" | "readonly" | "unreadonly",
                ..,
            ] => self.rule.as_deref().unwrap_or(""),
            _ => "",
        }
    }
}

impl std::fmt::Display for ManageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManageError::UnusableProfileName(name) => write!(
                f,
                "a global app is a profile file, and `{}` cannot name one: a name must be {}",
                crate::diag::visible(name),
                super::FILE_NAME_RULE
            ),
            ManageError::NoGlobalDir => {
                write!(
                    f,
                    "no global config directory (set XDG_CONFIG_HOME or HOME)"
                )
            }
            ManageError::Read(e) => write!(f, "cannot read {e}"),
            ManageError::ChangedSinceChecked(p) => write!(
                f,
                "{p} changed between sbx's check of it and the write, so nothing was written or \
                 trusted — review it, and run `sbx trust {word}` if it is yours",
                p = crate::diag::visible_path(p),
                word = path_word(p)
            ),
            ManageError::CannotBless(p, why) => {
                write!(f, "{}: {why}", crate::diag::visible_path(p))
            }
            ManageError::DocumentFaults(faults) => f.write_str(&faults.join("; ")),
            ManageError::Link(link, target) => f.write_str(&link_refusal(
                link,
                target,
                &format!("`sbx config edit -c {}` opens it", path_word(target)),
            )),
            ManageError::Write(p, e) => {
                write!(f, "cannot write {}: {e}", crate::diag::visible_path(p))
            }
            ManageError::Parse(p, e) => {
                write!(f, "{} is not valid TOML: {e}", crate::diag::visible_path(p))
            }
            ManageError::BadKey(k) => write!(f, "invalid key {k:?}"),
            ManageError::NotScalar(k) => write!(
                f,
                "{k} is not a single value (it is an array or table) — edit it with `sbx config edit`",
                k = crate::diag::visible(k)
            ),
            ManageError::ListNeedsArray(k) => write!(
                f,
                "{k} is a list — pass a TOML array (e.g. `'[\"a\", \"b\"]'`), add one entry with \
                 `sbx config add {word} <entry>`, or edit it with `sbx config edit`",
                k = crate::diag::visible(k),
                word = command_key(k, "")
            ),
            ManageError::NotAList(k, NotList::Value) => write!(
                f,
                "{k} is a single value, not a list — set it with `sbx config set {word} <value>`",
                k = crate::diag::visible(k),
                word = command_key(k, "")
            ),
            ManageError::NotAList(k, NotList::ValueOfAList) => write!(
                f,
                "{k} holds a single value where it takes a list — write the whole list as a \
                 TOML array with `sbx config set {word} '[\"<entry>\"]'`, or edit it with \
                 `sbx config edit`",
                k = crate::diag::visible(k),
                word = command_key(k, "")
            ),
            ManageError::NotAList(k, NotList::Table) => write!(
                f,
                "{k} is a table, not a list — set a key in it with \
                 `sbx config set {word} <value>`, or take one out with \
                 `sbx config unset {word}`",
                k = crate::diag::visible(k),
                word = command_key(k, ".<key>")
            ),
            ManageError::NotAList(k, NotList::TableOfTables { quoted }) => write!(
                f,
                "{k} is a table of tables, not a list — set a key in one of them with \
                 `sbx config set {word} <value>`, or take one out with \
                 `sbx config unset {word}`",
                k = crate::diag::visible(k),
                word = command_key(
                    k,
                    if *quoted {
                        ".\"<name>\".<key>"
                    } else {
                        ".<name>.<key>"
                    }
                )
            ),
            ManageError::NotAList(k, NotList::EmptyTable) => write!(
                f,
                "{k} is an empty table, not a list — edit it with `sbx config edit`",
                k = crate::diag::visible(k)
            ),
            ManageError::NotAList(k, NotList::ArrayOfTables) => write!(
                f,
                "{k} is an array of tables, not a list of values — edit it with `sbx config edit`",
                k = crate::diag::visible(k)
            ),
            ManageError::ParentNotTable(parent, k, NotTable::Value) => write!(
                f,
                "{parent} holds a single value, so {k} cannot be reached — edit it with \
                 `sbx config edit`",
                parent = crate::diag::visible(parent),
                k = crate::diag::visible(k)
            ),
            ManageError::ParentNotTable(parent, k, NotTable::Posture(by)) => write!(
                f,
                "{parent} holds a single value, so {k} cannot be reached — give {parent} its table \
                 form first (`sbx config edit`), or use the verb that promotes it ({verb})",
                parent = crate::diag::visible(parent),
                k = crate::diag::visible(k),
                verb = by.verb()
            ),
            ManageError::ParentNotTable(parent, k, NotTable::List) => write!(
                f,
                "{parent} is a list, not a table, so {k} cannot be reached — edit it with \
                 `sbx config edit`",
                parent = crate::diag::visible(parent),
                k = crate::diag::visible(k)
            ),
            ManageError::ParentNotTable(parent, k, NotTable::ArrayOfTables) => write!(
                f,
                "{parent} is an array of tables, whose entries a dotted key does not reach, so {k} \
                 cannot be reached — edit it with `sbx config edit`",
                parent = crate::diag::visible(parent),
                k = crate::diag::visible(k)
            ),
            ManageError::UseRuleVerb(k, None) => write!(
                f,
                "{k} is a rule list, and the verbs that write one take no `-c` file — add the rule \
                 with `sbx config edit`, beside the posture it needs (a rule written without one \
                 decides nothing). `sbx config rm {word} <rule>` still removes one.",
                k = crate::diag::visible(k),
                word = command_key(k, "")
            ),
            ManageError::UseRuleVerb(k, Some(verb)) => write!(
                f,
                "{k} is a rule list — add to it with `sbx {verb} <rule>`, which also sets the \
                 posture the rule needs (a rule written without one decides nothing). \
                 `sbx config rm {word} <rule>` still removes one.",
                k = crate::diag::visible(k),
                word = command_key(k, "")
            ),
            ManageError::GlobalInlineApp(key, verb) => {
                let segments = split_key(key).unwrap_or_default();
                let name = segments.get(1).map(String::as_str).unwrap_or_default();
                let table = super::schema::render_path(&segments[..segments.len().min(2)]);
                write!(
                    f,
                    "{k} would write an inline [{table}] into the global config, which the loader \
                     ignores whole — a global app lives as a profile file",
                    k = crate::diag::visible(key),
                    table = crate::diag::visible(&table)
                )?;
                if !super::is_valid_file_name(name) {
                    return write!(f, " under {}/; nothing was written", super::PROFILES_DIR);
                }
                write!(f, ", {}/{name}.toml", super::PROFILES_DIR)?;
                let rest = super::schema::render_path(segments.get(2..).unwrap_or_default());
                let command = match rule_list_verb(key) {
                    Some(rule_verb) => Some(format!("sbx {rule_verb} <rule> -g")),
                    // A name the loader admits is one word to a shell as it stands.
                    None if !rest.is_empty() => Some(format!(
                        "sbx config {verb} {} {} --app {name} -g",
                        command_key(&rest, ""),
                        if *verb == "add" { "<entry>" } else { "<value>" },
                    )),
                    None => None,
                };
                if let Some(command) = command {
                    write!(f, ", which `{command}` writes")?;
                }
                write!(f, "; nothing was written")
            }
            ManageError::InlineBundle(key, verb) => {
                let segments = split_key(key).unwrap_or_default();
                let name = segments.get(1).map(String::as_str).unwrap_or_default();
                let table = super::schema::render_path(&segments[..segments.len().min(2)]);
                write!(
                    f,
                    "{k} would write an inline [{table}], which the loader ignores whole in every \
                     config — a bundle lives as a file beside the global config, under {dir}/",
                    k = crate::diag::visible(key),
                    table = crate::diag::visible(&table),
                    dir = super::BUNDLES_DIR
                )?;
                if super::is_valid_bundle_name(name) {
                    write!(f, "{name}.toml")?;
                    let rest = super::schema::render_path(segments.get(2..).unwrap_or_default());
                    if let (false, Some(dir)) = (rest.is_empty(), super::load::bundles_dir()) {
                        write!(
                            f,
                            ", which `sbx config {verb} {} {}{}` writes",
                            command_key(&rest, ""),
                            if *verb == "add" { "<entry>" } else { "<value>" },
                            file_flag(&dir.join(format!("{name}.toml")))
                        )?;
                    }
                }
                write!(f, "; nothing was written")
            }
            ManageError::UnusableAppName(key) => {
                let segments = split_key(key).unwrap_or_default();
                let table = super::schema::render_path(&segments[..segments.len().min(2)]);
                write!(
                    f,
                    "{k} is under an app name the loader refuses, so it would ignore [{table}] \
                     whole: a name must be {rule}; nothing was written",
                    k = crate::diag::visible(key),
                    table = crate::diag::visible(&table),
                    rule = super::NAME_RULE
                )
            }
            ManageError::OpenKeyNoScheme(key) => write!(
                f,
                "{k} is under an `[open]` entry the loader refuses, so it would ignore that entry \
                 whole: {rule}; nothing was written",
                k = crate::diag::visible(key),
                rule = super::OPEN_KEY_RULE
            ),
            ManageError::InvalidValue(key, detail, retry) => {
                let k = crate::diag::visible(key);
                write!(
                    f,
                    "the value for {k} is not valid there ({detail}) — nothing was written"
                )?;
                match retry {
                    Retry::Edit => write!(f, "; check the expected type with `sbx config edit`"),
                    Retry::Add => write!(
                        f,
                        "; {k} takes a list: add the value as one entry with \
                         `sbx config add {word} <entry>`",
                        word = command_key(key, "")
                    ),
                    Retry::RuleVerb(None) => {
                        write!(f, "; {k} is a rule list: edit it with `sbx config edit`")
                    }
                    Retry::RuleVerb(Some(verb)) => {
                        write!(
                            f,
                            "; {k} is a rule list: add to it with `sbx {verb} <rule>`"
                        )
                    }
                    Retry::Array => write!(
                        f,
                        "; {k} takes a list and holds a single value: pass the whole list as a \
                         TOML array (e.g. `'[\"<entry>\"]'`)"
                    ),
                    Retry::Named => Ok(()),
                    Retry::Keys(commands) => {
                        write!(f, "; set its keys one by one: `{}`", commands.join("`, `"))
                    }
                }
            }
            ManageError::LayerRefused(detail) => write!(
                f,
                "the file is refused as it stands, before this edit ({detail}) — nothing was \
                 written; repair that first: {}",
                repair_as_it_stands(detail)
            ),
            ManageError::DenyNeedsPosture(at) => write!(
                f,
                "no filtering network posture is set, and a `deny` rule must not open one — set a \
                 posture first: {} (a denylist){}",
                at.command("allow"),
                at.then_retry()
            ),
            ManageError::MuteNeedsPosture(at) => write!(
                f,
                "no filtering network posture is set, so a `mute` rule would be inert (there is no \
                 proxy to suppress a refusal from) — set a posture first: {} or {}{}",
                at.command("deny"),
                at.command("allow"),
                at.then_retry()
            ),
            ManageError::RuleClosesApp(list, at) => write!(
                f,
                "the app runs under the `allow` of the layer below, which a `[network]` table of its \
                 own does not keep: with this `{}` rule in one, it would run under `deny`, and \
                 every host no rule allows would close — keep its posture first: {}{}",
                list.key(),
                at.command("allow"),
                at.then_retry()
            ),
            ManageError::NonFilteringPosture(p, at) => write!(
                f,
                "the network is explicitly `{p}`, which reads no rule — change the posture first: \
                 {} or {}{}",
                at.command("deny"),
                at.command("allow"),
                at.then_retry(),
                p = crate::diag::visible(p)
            ),
            ManageError::NoNetworkBelow(at) => write!(
                f,
                "the app's `[network]` table names no `mode`, so the app keeps the `none` of the \
                 layer below, which reads no rule — set a posture in it first: {} or {}{}",
                at.command("deny"),
                at.command("ask"),
                at.then_retry()
            ),
            ManageError::MalformedNetwork(s) => {
                write!(
                    f,
                    "the `network` field is malformed ({s}) — edit it with `sbx config edit`",
                    s = crate::diag::visible(s)
                )
            }
            ManageError::ProcAllowNeedsPosture(at) => write!(
                f,
                "an `allow` rule only takes effect under `[proc] mode = \"ask\"` (under `enforce` \
                 everything not denied already runs) — use `deny`, or set that mode first: {}{}",
                at.command("ask"),
                at.then_retry()
            ),
            ManageError::ProcNonEnforcingPosture(m, at) => write!(
                f,
                "the `[proc]` mode is `{m}`, which ignores allow/deny rules — set one that reads \
                 them first: {} or {}{}",
                at.command("enforce"),
                at.command("ask"),
                at.then_retry(),
                m = crate::diag::visible(m)
            ),
            ManageError::ProcNeedsMode(at) => write!(
                f,
                "the `[proc]` table has no `mode`, so the rule would decide nothing — set one \
                 first: {} or {}{}",
                at.command("enforce"),
                at.command("ask"),
                at.then_retry()
            ),
            ManageError::ProcReplacesPosture(lost) => write!(
                f,
                "no `[proc]` is written here, and one would replace the posture of the layer below \
                 rather than add to it: {lost} would no longer apply — add the rule where that \
                 posture is declared, or write the whole table here with `sbx config edit`"
            ),
            ManageError::MalformedProc(s) => {
                write!(
                    f,
                    "the `proc` field is malformed ({s}) — edit it with `sbx config edit`",
                    s = crate::diag::visible(s)
                )
            }
            ManageError::MalformedFs(s) => {
                write!(
                    f,
                    "the `fs` field is malformed ({s}) — edit it with `sbx config edit`",
                    s = crate::diag::visible(s)
                )
            }
        }
    }
}

/// Resolve a scope to the concrete file path it targets. The file need not exist yet (a `set`
/// creates it); `get`/`unset` simply treat an absent file as having no keys.
pub(crate) fn scope_path(scope: &Scope, cwd: &Path) -> Result<PathBuf, ManageError> {
    match scope {
        Scope::Local => Ok(cwd.join(super::PROJECT_CONFIG)),
        Scope::Global => super::global_path().ok_or(ManageError::NoGlobalDir),
        Scope::File(p) => Ok(p.clone()),
    }
}

/// Resolve a scope to the file an **app-scoped** operation targets. This diverges from
/// [`scope_path`] only for [`Scope::Global`]: a global app lives as a profile file under
/// `apps/<name>.toml` (an inline `[app.<name>]` in `sbx.toml` is forbidden), so an app-scoped
/// global write reaches the profile, not the global config. [`Scope::Local`] still targets the
/// project `.sbx.toml` (a project-scoped `[app.<name>]` overlay is allowed), and [`Scope::File`]
/// targets the explicit path unchanged. The file need not exist yet — an app-scoped global write
/// creates the profile.
pub(crate) fn scope_app_path(scope: &Scope, cwd: &Path, app: &str) -> Result<PathBuf, ManageError> {
    match scope {
        Scope::Local => Ok(cwd.join(super::PROJECT_CONFIG)),
        Scope::Global if !super::is_valid_file_name(app) => {
            Err(ManageError::UnusableProfileName(app.to_string()))
        }
        Scope::Global => super::profile_path(app).ok_or(ManageError::NoGlobalDir),
        Scope::File(p) => Ok(p.clone()),
    }
}

/// One config file in resolution order, for `sbx config path`'s overview. `path` is `None` only
/// for the global layer when no config directory resolves (no `$XDG_CONFIG_HOME`/`$HOME`).
pub(crate) struct Layer {
    /// A short label (`"global"` / `"project"`).
    pub(crate) label: &'static str,
    /// The layer's file, derived through [`scope_path`] so the overview can never disagree with
    /// the scoped single-path forms.
    pub(crate) path: Option<PathBuf>,
}

/// The config files a launch resolves, in order: the global `sbx.toml` (the base layer) then the
/// project `.sbx.toml`, which overlays it (so the project wins). Each path comes through
/// [`scope_path`] — the same primitive `--global`/`--local` target — so this overview and those
/// single-path forms stay byte-identical.
pub(crate) fn resolution_layers(cwd: &Path) -> Vec<Layer> {
    vec![
        Layer {
            label: "global",
            path: scope_path(&Scope::Global, cwd).ok(),
        },
        Layer {
            label: "project",
            path: scope_path(&Scope::Local, cwd).ok(),
        },
    ]
}

/// A `config` verb that takes a `<key>`, by what it does with the key ([`keys_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyVerb {
    /// [`get`]: a single value ([`is_single_value`]).
    Get,
    /// [`set`]: a single value, or a list it replaces whole.
    Set,
    /// [`add`]: a list, unless a verb of its own writes it ([`RULE_LISTS`]).
    Add,
    /// [`remove`]: any list.
    Remove,
    /// [`unset`]: any key, a table and an `[[array]]` of tables included.
    Unset,
}

/// The keys `path` holds that `verb` takes and that begin with `start`, what the completion of its
/// `<key>` offers. A key is offered when the file holds it and the verb does not refuse it for its
/// shape: `get` refuses a table, `add` a single value, and so on ([`KeyVerb`]). A key the file
/// does not hold yet is left out, since nothing here knows what a later write would be accepted
/// with.
///
/// `under` is the table a key is addressed under, spelled as the verb spells it (`app.demo` for
/// `--app demo` on a project file), and each key is then relative to it. A rule list is still
/// judged by its whole key, the one [`add`] is handed.
///
/// A key is spelled with its segments joined by dots, so one with a segment the key would have to
/// quote, a segment holding a dot or a quote, is left out with everything under it: no entry of
/// `[secret]`, keyed by host, is offered. So is one with an empty segment, which no key the verbs
/// read can name ([`split_key`]).
///
/// Each key repeats the names of the tables above it, so a long table name with many keys under it
/// spells far more than the file holds. The keys spelled on the way, offered or not, therefore stop
/// at [`KEYS_SPELLED_MAX`], and a table `start` cannot lead into is not entered at all. The tables
/// are walked with a stack of their own, and a file that cannot be read, or parsed, offers nothing.
pub(crate) fn keys_for(
    path: &Path,
    under: Option<&str>,
    verb: KeyVerb,
    start: &str,
) -> Vec<String> {
    let Ok(doc) = read_or_empty(path) else {
        return Vec::new();
    };
    // `set` and `add` refuse a key of a table the loader ignores whole, so none is offered to them
    // there.
    let refused = |key: &str| {
        matches!(verb, KeyVerb::Set | KeyVerb::Add)
            && refuse_ignored_table(path, key, "set").is_err()
    };
    let root = match under {
        None => Some(doc.as_table() as &dyn TableLike),
        Some(table) => split_key(table)
            .ok()
            .and_then(|segments| existing_parent(&doc, &segments)),
    };
    let mut keys = Vec::new();
    let mut spelled = 0;
    let mut tables: Vec<(String, &dyn TableLike)> =
        root.into_iter().map(|t| (String::new(), t)).collect();
    while let Some((prefix, table)) = tables.pop() {
        for (name, item) in table.iter() {
            if name.is_empty() || name.contains(['.', '"', '\'']) {
                continue;
            }
            spelled += prefix.len() + 1 + name.len();
            if spelled > KEYS_SPELLED_MAX {
                return keys;
            }
            let key = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}.{name}")
            };
            let offered = key.starts_with(start);
            let whole = || match under {
                Some(table) => format!("{table}.{key}"),
                None => key.clone(),
            };
            if offered && takes(verb, &whole(), item) && !refused(&whole()) {
                keys.push(key.clone());
            }
            let leads_in = start
                .strip_prefix(key.as_str())
                .is_some_and(|rest| rest.starts_with('.'));
            if let Some(inner) = item.as_table_like()
                && (offered || leads_in)
            {
                tables.push((key, inner));
            }
        }
    }
    keys
}

/// The text entries of the list a config file holds at `key`, relative to `under` as a key of
/// [`keys_for`] is: what [`remove`] can take out by its text. An entry of another type is left out,
/// and so is everything where the key holds no list or the file cannot be read.
pub(crate) fn entries_at(path: &Path, under: Option<&str>, key: &str) -> Vec<String> {
    let whole = match under {
        Some(table) => format!("{table}.{key}"),
        None => key.to_string(),
    };
    let (Ok(doc), Ok(segments)) = (read_or_empty(path), split_key(&whole)) else {
        return Vec::new();
    };
    let (parents, leaf) = segments.split_at(segments.len() - 1);
    let list = existing_parent(&doc, parents)
        .and_then(|table| table.get(&leaf[0]))
        .and_then(Item::as_array);
    let entries = list.into_iter().flatten().filter_map(Value::as_str);
    entries.map(str::to_string).collect()
}

/// The bytes the keys [`keys_for`] spells may run to in all: as many as a config file may hold.
const KEYS_SPELLED_MAX: usize = super::safety::MAX_CONFIG_BYTES as usize;

/// Whether `verb` takes `key`, which the file holds as `item`: the shapes the verbs themselves
/// refuse, read off the same tests.
fn takes(verb: KeyVerb, key: &str, item: &Item) -> bool {
    let list = matches!(item, Item::Value(Value::Array(_)));
    match verb {
        KeyVerb::Get => matches!(item, Item::Value(v) if is_single_value(v)),
        KeyVerb::Set => list || matches!(item, Item::Value(v) if is_single_value(v)),
        KeyVerb::Add => list && rule_list_verb(key).is_none(),
        KeyVerb::Remove => list,
        KeyVerb::Unset => true,
    }
}

/// Whether `v` is a single value, neither a list nor an inline table: what [`get`] prints and
/// [`set`] replaces with another single value.
fn is_single_value(v: &Value) -> bool {
    !v.is_array() && !v.is_inline_table()
}

/// The declared value at a dotted key in the target file, or `None` if it (or any parent) is
/// absent. A string is returned unquoted; another scalar (number, bool) is rendered as written;
/// a non-scalar leaf is a [`ManageError::NotScalar`].
pub(crate) fn get(path: &Path, key: &str) -> Result<Option<String>, ManageError> {
    let doc = read_or_empty(path)?;
    let segments = split_key(key)?;
    let (parents, leaf) = segments.split_at(segments.len() - 1);

    let Some(table) = existing_parent(&doc, parents) else {
        return Ok(None);
    };
    match table.get(leaf[0].as_str()) {
        None => Ok(None),
        Some(Item::Value(v)) if v.is_str() => Ok(v.as_str().map(str::to_string)),
        Some(Item::Value(v)) if is_single_value(v) => {
            // Render only the value literal — clearing the decor drops any trailing inline comment
            // (`4096 # note`) so `get` returns a clean, scriptable scalar like the string branch.
            let mut v = v.clone();
            v.decor_mut().set_prefix("");
            v.decor_mut().set_suffix("");
            Ok(Some(v.to_string().trim().to_string()))
        }
        Some(_) => Err(ManageError::NotScalar(key.to_string())),
    }
}

/// What a [`set`] did to the file, which is what the caller turns into a word for the user and,
/// more importantly, into a decision about the trust gate.
///
/// [`Unchanged`](SetOutcome::Unchanged) is the one that carries weight. The trust marker is a hash
/// of the file's contents, so re-setting a key to the value it already holds re-arms nothing;
/// warning that it did would tell someone their security fields had stopped applying when they had
/// not. `add` and `rm` already answer this question, and `set` has to answer it the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetOutcome {
    /// The key was not in the file and now is.
    Created,
    /// The key was in the file and now holds a different value.
    Updated,
    /// The file already read exactly this way; nothing was written.
    Unchanged,
}

/// Refuse a write of `key` into `path` when the key is under a table the loader ignores whole. An
/// `app.<name>` table is one in the global config, whatever its name
/// ([`ManageError::GlobalInlineApp`]) and whichever scope named the file: `-g`, or `-c` with the
/// global config's path, which `--app <name>` addresses inline. In another layer it is one when no
/// app can carry its name ([`ManageError::UnusableAppName`]). A `bundle.<name>` table is one in
/// every layer ([`ManageError::InlineBundle`]). A file read as one app, bundle or group holds no
/// such table: `app` and `bundle` are keys it does not know, which the write's note says. An
/// `[open]` entry is one when its name is no URI scheme ([`ManageError::OpenKeyNoScheme`]), in
/// every file that holds the table and in an inline app of a layer; a group holds none.
fn refuse_ignored_table(path: &Path, key: &str, verb: &'static str) -> Result<(), ManageError> {
    let segments = split_key(key)?;
    let [table, name, held @ ..] = segments.as_slice() else {
        return Ok(());
    };
    let key = || key.to_string();
    let shape = super::load::config_shape(path);
    match (table.as_str(), shape) {
        ("app", ConfigShape::Global) => Err(ManageError::GlobalInlineApp(key(), verb)),
        ("app", ConfigShape::Layer) if !super::is_valid_app_name(name) => {
            Err(ManageError::UnusableAppName(key()))
        }
        ("bundle", ConfigShape::Global | ConfigShape::Layer) => {
            Err(ManageError::InlineBundle(key(), verb))
        }
        ("open", shape) if shape != ConfigShape::Group => refuse_unread_open_entry(name, key),
        ("app", ConfigShape::Layer) => match held {
            [table, name, ..] if table == "open" => refuse_unread_open_entry(name, key),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// Refuse `key`, one under the `[open]` entry `name`, when the loader ignores that entry for its
/// name, which it reads in any case ([`super::validate::open_scheme`]).
fn refuse_unread_open_entry(name: &str, key: impl Fn() -> String) -> Result<(), ManageError> {
    if super::is_valid_uri_scheme(&super::validate::open_scheme(name)) {
        return Ok(());
    }
    Err(ManageError::OpenKeyNoScheme(key()))
}

/// Set a value at a dotted key, preserving the rest of the file. Creates the file and any
/// intermediate tables as needed. Reports what it did as a [`SetOutcome`], and hands back the
/// document text so a caller that re-trusts attests to it ([`Written`]); a value the file already
/// holds is left alone rather than rewritten, so a repeated command cannot re-arm the trust gate on
/// a file it did not change.
///
/// The value is written with its natural TOML type — a bare `true`/`false` as a boolean, a bare
/// integer as an integer — so a typed schema key (a `bool`/number knob) round-trips; a value that
/// leaves the layer unparseable in the typed form is retried as a plain string, and so is one the
/// load would go on ignoring because the file already held a value of the wrong type there. A value
/// that makes the layer invalid in BOTH forms is **refused without writing**: a committed
/// unparseable layer is silently dropped whole at the next load (e.g. a filtering `network` posture
/// reverting to open egress), so this fails closed and loud rather than reporting success over a
/// broken file. So is one written as a table where the text would be taken for a name
/// ([`table_as_text`]).
pub(crate) fn set(path: &Path, key: &str, val: &str) -> Result<Written<SetOutcome>, ManageError> {
    refuse_ignored_table(path, key, "set")?;
    let writing = hold_for_write(path)?;
    let (mut doc, existed) = read_existing(path)?;
    // Rendered rather than read off disk, so the comparison below asks the question that matters —
    // "would writing this change the file?" — and not the one about how `toml_edit` happens to
    // re-render bytes it did not touch.
    let before = doc.to_string();
    // A value written as a TOML array is taken as one, so a list field is settable in a single
    // command. It is tried first and never falls back to a string: someone who typed brackets meant
    // a list, and silently storing `[".env"]` as the *text* `[".env"]` would be a config that looks
    // right and behaves wrong.
    let shape = super::load::config_shape(path);
    if let Some(array) = parsed_array(val) {
        let created = put_value(&mut doc, key, array)?;
        return match admit_edit(&before, &doc, key, shape) {
            Ok(()) => commit(path, &doc, &before, key, existed, created, writing),
            Err(detail) => {
                let tried = Refused::of(&before, &doc, shape, detail);
                let retry = match rule_list_verb(key) {
                    None => Retry::Edit,
                    verb => Retry::RuleVerb(verb),
                };
                Err(edit_refusal(key, &before, shape, tried, None, retry))
            }
        };
    }
    let held = doc.clone();
    let created = put_value(&mut doc, key, scalar_value(val))?;
    // A natural type the field does not take passes the gate when the file already held a value
    // of that type at `key`, a drop the gate leaves to the loader. The string form is then written
    // when the field takes it, as it would be over a file without the key; otherwise the natural
    // form stays, and the write's note names the drop ([`written_key_notes`]).
    if key_is_dropped(&doc, key, shape) && admit_edit(&before, &doc, key, shape).is_ok() {
        let mut string = doc.clone();
        put_value(&mut string, key, Value::from(val))?;
        if admit_edit(&before, &string, key, shape).is_ok() && !key_is_dropped(&string, key, shape)
        {
            doc = string;
        }
    }
    if let Err(natural) = admit_edit(&before, &doc, key, shape) {
        let natural = Refused::of(&before, &doc, shape, natural);
        // The natural type broke the layer — write the value as a string instead, over the document
        // as the file holds it: a text the file already says, in whatever quotes, is then found
        // there and left as it is.
        doc = held;
        put_value(&mut doc, key, Value::from(val))?;
        if let Err(detail) = admit_edit(&before, &doc, key, shape) {
            let string = Refused::of(&before, &doc, shape, detail);
            let retry = set_retry(&mut doc, &before, key, val, shape);
            return Err(edit_refusal(
                key,
                &before,
                shape,
                natural,
                Some(string),
                retry,
            ));
        }
    }
    let put = |doc: &mut DocumentMut, table| put_value(doc, key, table).is_ok();
    let each = || setting_each(&before, key, val, shape);
    if let Some(refused) = table_as_text(&before, &doc, key, val, put, each, shape) {
        return Err(refused);
    }
    commit(path, &doc, &before, key, existed, created, writing)
}

/// The refusal of `val`, which `doc` holds at `key` as text, when it is written as a table and the
/// field takes one there as well as a name: the text would be read as that name, of a program or of
/// a credential, and start or send nothing. `put` has `doc` hold a table in its place. Where the
/// commands of `setting` set what the table says they are given, and the editor, which shows what
/// the field takes, where there are none. `None` for a field that takes text alone, such as an
/// `[env]` value, which may well be written so.
fn table_as_text(
    before: &str,
    doc: &DocumentMut,
    key: &str,
    val: &str,
    put: impl FnOnce(&mut DocumentMut, Value) -> bool,
    setting: impl FnOnce() -> Vec<String>,
    shape: ConfigShape,
) -> Option<ManageError> {
    let val = val.trim();
    if !(val.starts_with('{') && val.ends_with('}')) {
        return None;
    }
    // An empty one, so that a value of the wrong type in what was typed is not taken for a field
    // that takes no table.
    let mut holding = doc.clone();
    let takes = put(&mut holding, Value::InlineTable(InlineTable::new()))
        && read_layer(before, &holding, shape).is_ok()
        && drops_beyond(&holding, doc, shape).is_empty();
    if !takes {
        return None;
    }
    let commands = setting();
    let retry = match commands.is_empty() {
        true => Retry::Edit,
        false => Retry::Keys(commands),
    };
    let detail = "it is written as a table, and stored as text it would be read as a name";
    Some(ManageError::InvalidValue(
        key.to_string(),
        detail.to_string(),
        retry,
    ))
}

/// The `sbx config` commands that have the file `before` hold at `key` the inline table `val` is
/// written as, one for each value in it, in an order each is admitted in ([`admit_edit`]): a key
/// may be refused until another is there. One that takes out the value the file holds at `key`
/// comes first. None when `val` is no table, or an empty one, or when no order has them all
/// admitted.
fn setting_each(before: &str, key: &str, val: &str, shape: ConfigShape) -> Vec<String> {
    let parsed = format!("x = {}", val.trim()).parse::<DocumentMut>().ok();
    let table = parsed.and_then(|doc| doc.get("x")?.as_inline_table().cloned());
    let (Some(table), Ok(path)) = (table, split_key(key)) else {
        return Vec::new();
    };
    let mut left = values_in(&path, &table);
    if left.is_empty() {
        return Vec::new();
    }
    let mut doc = before.parse::<DocumentMut>().unwrap_or_default();
    let mut commands = Vec::new();
    if let Some(without) = without_key(&doc, key)
        && without.to_string() != doc.to_string()
    {
        commands.push(format!("sbx config unset {}", command_key(key, "")));
        doc = without;
    }
    while !left.is_empty() {
        let now = doc.to_string();
        let next = left.iter().enumerate().find_map(|(at, (key, value))| {
            let mut next = doc.clone();
            put_value(&mut next, key, value.clone()).ok()?;
            admit_edit(&now, &next, key, shape).ok()?;
            Some((at, next))
        });
        let Some((at, next)) = next else {
            return Vec::new();
        };
        let (key, value) = left.remove(at);
        commands.push(setting(&key, &value));
        doc = next;
    }
    commands
}

/// Each value `table`, at `path`, holds and the key it is at, the tables in it walked.
fn values_in(path: &[String], table: &InlineTable) -> Vec<(String, Value)> {
    let each = table.iter().flat_map(|(key, value)| {
        let path = [path, &[key.to_string()]].concat();
        match value {
            Value::InlineTable(table) => values_in(&path, table),
            value => vec![(super::schema::render_path(&path), value.clone())],
        }
    });
    each.collect()
}

/// The `sbx config set` command that writes `value` at `key`. A value the flags given to the
/// command ([`Reach::commands_in`]) could not be told from, or that would end its quotes, is left
/// to the user to write.
fn setting(key: &str, value: &Value) -> String {
    let text = value
        .as_str()
        .map_or_else(|| render_value(value), str::to_string);
    let shown = match text.contains('`') || text.split(' ').any(|word| word.starts_with('-')) {
        true => "<value>".to_string(),
        false => super::view::shell_word(&crate::diag::visible(&text)),
    };
    format!("sbx config set {} {shown}", command_key(key, ""))
}

/// Write `doc` unless it renders exactly as `before`, and name the outcome. The tail both arms of
/// [`set`] share: the write is skipped precisely when there is nothing to write, which is what
/// keeps an unchanged file's trust marker valid. A write carries its notes and whether the load
/// ignores the key it wrote ([`write_notes`]); an unchanged one carries neither.
fn commit(
    path: &Path,
    doc: &DocumentMut,
    before: &str,
    key: &str,
    existed: bool,
    created: bool,
    writing: WriteGuard,
) -> Result<Written<SetOutcome>, ManageError> {
    if doc.to_string() == before {
        return Ok(Written {
            writing,
            outcome: SetOutcome::Unchanged,
            text: before.to_string(),
            notes: Vec::new(),
            ignored: false,
        });
    }
    let shape = super::load::config_shape(path);
    let (notes, ignored) = write_notes(path, existed, before, doc, key, shape);
    let text = write_doc(path, doc)?;
    Ok(Written {
        writing,
        outcome: if created {
            SetOutcome::Created
        } else {
            SetOutcome::Updated
        },
        text,
        notes,
        ignored,
    })
}

/// `sbx config add <key> <entry>`: append one entry to the list at `key`, creating the list if it is
/// absent. Returns whether the file changed, with the document text a caller re-trusts against
/// ([`Written`]) — an entry already present is a no-op, which matters beyond tidiness: an unchanged
/// file keeps its trust marker valid, so re-running the command cannot silently disarm a trusted
/// config's security fields.
///
/// The entry is always written as a **string**. Every list the schema carries is a list of strings
/// (paths, hosts, syscall tokens, key names) except `forward` (ports) and `binds` (which also takes
/// tables) — the layer validation catches the mismatch and refuses, rather than this guessing.
pub(crate) fn add(path: &Path, key: &str, entry: &str) -> Result<Written<bool>, ManageError> {
    refuse_ignored_table(path, key, "add")?;
    if let Some(verb) = rule_list_verb(key) {
        return Err(ManageError::UseRuleVerb(key.to_string(), Some(verb)));
    }
    let writing = hold_for_write(path)?;
    let (mut doc, existed) = read_existing(path)?;
    // Captured before `list_at` materializes the array, so the gate below compares against the
    // file as it stands on disk.
    let before = doc.to_string();
    let shape = super::load::config_shape(path);
    let list =
        list_at(&mut doc, key).map_err(|refused| list_refusal(refused, &before, key, shape))?;
    if list.iter().any(|v| is_entry(v, entry)) {
        return Ok(Written {
            writing,
            outcome: false,
            text: doc.to_string(),
            notes: Vec::new(),
            ignored: false,
        });
    }
    // The entry takes its natural type, the same guess `set` makes for a single value: `forward` is
    // a list of *ports*, so a string entry there would fail validation and leave the field with no
    // way in at all. The guess is validated below and retried as a string, so an over-eager one
    // (a host that looks like a number) is never committed.
    append_entry(list, scalar_value(entry));
    if let Err(natural) = admit_edit(&before, &doc, key, shape) {
        let natural = Refused::of(&before, &doc, shape, natural);
        // Replaced rather than taken out and appended again: `Array::replace` keeps the decor
        // [`append_entry`] gave the slot.
        let list = list_at(&mut doc, key)?;
        let last = list.len() - 1;
        list.replace(last, entry);
        if let Err(detail) = admit_edit(&before, &doc, key, shape) {
            let string = Refused::of(&before, &doc, shape, detail);
            return Err(edit_refusal(
                key,
                &before,
                shape,
                natural,
                Some(string),
                Retry::Edit,
            ));
        }
    }
    let put = |doc: &mut DocumentMut, table| {
        let list = list_at(doc, key).ok();
        list.is_some_and(|list| {
            list.replace(list.len() - 1, table);
            true
        })
    };
    if let Some(refused) = table_as_text(&before, &doc, key, entry, put, Vec::new, shape) {
        return Err(refused);
    }
    let (notes, ignored) = write_notes(path, existed, &before, &doc, key, shape);
    let text = write_doc(path, &doc)?;
    Ok(Written {
        writing,
        outcome: true,
        text,
        notes,
        ignored,
    })
}

/// `sbx config rm <key> <entry>`: remove one entry from the list at `key`, every copy of it, so that
/// a list written by hand does not keep what the verb says it took out. Returns whether the file
/// changed, with the document text a caller re-trusts against ([`Written`]); an entry that is not
/// there is a no-op, like [`unset`] on an absent key. The now-empty list is left in place rather
/// than deleted: `deny = []` states "nothing is closed here" and is a different claim from the key
/// being absent, which a parent layer may still fill.
pub(crate) fn remove(path: &Path, key: &str, entry: &str) -> Result<Written<bool>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    // As in `add`: the pre-edit text, before `list_at` may materialize an empty array.
    let before = doc.to_string();
    let shape = super::load::config_shape(path);
    let list =
        list_at(&mut doc, key).map_err(|refused| list_refusal(refused, &before, key, shape))?;
    if !remove_entries(list, |v| is_entry(v, entry)) {
        // `before`, not the document: `list_at` may have materialized an empty list that was never
        // written, and what is attested to must be the file as it stands.
        return Ok(Written {
            writing,
            outcome: false,
            text: before,
            notes: Vec::new(),
            ignored: false,
        });
    }
    match admit_edit(&before, &doc, key, shape) {
        Ok(()) => {
            let (notes, ignored) = removal_notes(path, &before, &doc, key, shape);
            let text = write_doc(path, &doc)?;
            Ok(Written {
                writing,
                outcome: true,
                text,
                notes,
                ignored,
            })
        }
        Err(detail) => Err(refusal_of(path, &before, &doc, key, detail)),
    }
}

/// The array at a dotted `key`, for `add`/`rm`. A missing key (and any missing parent table) is
/// materialized as an empty array, so `add` creates the list and `rm` simply finds nothing in it.
/// The document is only written when the operation actually changed something, so materializing here
/// never reaches the file on its own. A key holding anything else is refused by name and by what it
/// holds ([`NotList`]), never coerced.
fn list_at<'d>(doc: &'d mut DocumentMut, key: &str) -> Result<&'d mut Array, ManageError> {
    let segments = split_key(key)?;
    let (parents, leaf) = segments.split_at(segments.len() - 1);

    let table = parent_table_mut(doc, parents, key)?;
    if !table.contains_key(leaf[0].as_str()) {
        table.insert(leaf[0].as_str(), Item::Value(Value::Array(Array::new())));
    }
    // A key holding anything else: `add` is not the verb for it, and saying so, with the verb that
    // edits what it holds, beats turning a scalar or a table into a list behind the user's back.
    let held = match table.get_mut(leaf[0].as_str()) {
        Some(Item::Value(Value::Array(a))) => return Ok(a),
        Some(item) => not_a_list(item).unwrap_or(NotList::Value),
        None => NotList::Value,
    };
    Err(ManageError::NotAList(key.to_string(), held))
}

/// What `item` holds instead of a list, or `None` for a list: what [`list_at`] refuses to extend.
fn not_a_list(item: &Item) -> Option<NotList> {
    match item {
        Item::Value(Value::Array(_)) => None,
        Item::Table(t) => Some(NotList::of_table(t)),
        Item::Value(Value::InlineTable(t)) => Some(NotList::of_table(t)),
        Item::ArrayOfTables(_) => Some(NotList::ArrayOfTables),
        _ => Some(NotList::Value),
    }
}

/// What `key` holds in `doc` instead of a list ([`not_a_list`]), read without materializing
/// anything: `None` for a list, and for a key the file does not hold, which [`list_at`] creates.
fn held_at(doc: &DocumentMut, key: &str) -> Option<NotList> {
    let segments = split_key(key).ok()?;
    let (parents, leaf) = segments.split_at(segments.len() - 1);
    existing_parent(doc, parents)?
        .get(leaf[0].as_str())
        .and_then(not_a_list)
}

/// Whether the single value `key` holds in `before` is one the field does not take while an empty
/// list there is: the repair is the whole list, written by `set`. Both are judged against the file
/// without the key, as if each were written fresh, because the gate leaves a drop the file already
/// carried to the loader's warning ([`validate_layer`]), so a value the loader ignores reads as
/// passing once it is there. The trial holds no entry, so neither an entry the field turns down nor
/// one it would take as a single value too (a `from` is one ref or a chain) decides it, and a
/// value the field takes (an unknown key, `gpu = true`) keeps the refusal that names `set` of a
/// value.
fn a_list_repairs(before: &str, key: &str, shape: ConfigShape) -> bool {
    let Ok(held) = before.parse::<DocumentMut>() else {
        return false;
    };
    let Some(without) = without_key(&held, key) else {
        return false;
    };
    let without = without.to_string();
    let mut list = held.clone();
    validate_layer(&without, &held, shape).is_err()
        && put_value(&mut list, key, Value::Array(Array::new())).is_ok()
        && validate_layer(&without, &list, shape).is_ok()
}

/// The refusal [`list_at`] gave `add` or `rm`, told apart when the single value held is one the
/// field cannot take ([`a_list_repairs`]), so the verb the refusal names leads to a write.
fn list_refusal(refused: ManageError, before: &str, key: &str, shape: ConfigShape) -> ManageError {
    match refused {
        ManageError::NotAList(k, NotList::Value) if a_list_repairs(before, key, shape) => {
            ManageError::NotAList(k, NotList::ValueOfAList)
        }
        refused => refused,
    }
}

/// The rule lists `sbx config add` hands to their own verbs, as `(table, namespace, verbs)`: the
/// `[table]` whose `<verb>` list is one, and the `sbx <namespace> <verb>` that writes it instead.
///
/// Both `[network]` and `[proc]` gate their rules behind a posture, and the two dedicated verbs
/// carry that matrix: an `allow` on a config with no posture bootstraps the restrictive one, a rule
/// that would be inert under the current mode is refused rather than written, and a deliberate
/// non-filtering choice is never flipped in silence. `[network.groups]` is deliberately absent: a
/// group is a named set of entries with no posture of its own, so adding to one cannot produce an
/// inert rule. It is out of reach of [`rule_list_verb`] too: the last two segments of
/// `network.groups.<name>` are no rule table and one of its lists.
///
/// The `config add` page says how each of these rules comes back out, and its guard reads this
/// table for the namespaces it must account for.
pub(crate) const RULE_LISTS: &[(&str, &str, &[&str])] = &[
    ("network", "net", &["allow", "deny", "mute"]),
    ("proc", "proc", &["allow", "deny"]),
];

/// What a refused `set` of `val` at `key` sends the user to ([`Retry`]): the rule verb that owns
/// the list, `config add` when a list holding `val` alone is one the key takes and the file holds
/// no single value there for `add` to refuse, the whole list as an array when it does
/// ([`Retry::Array`]), and the editor otherwise. The trial is made on the refused document, which
/// is never written, with the same two guesses `add` makes for an entry: its natural type, then a
/// string.
fn set_retry(
    doc: &mut DocumentMut,
    before: &str,
    key: &str,
    val: &str,
    shape: ConfigShape,
) -> Retry {
    if let Some(verb) = rule_list_verb(key) {
        return Retry::RuleVerb(Some(verb));
    }
    let mut takes = |entry: Value| {
        let mut list = Array::new();
        list.push(entry);
        put_value(doc, key, Value::Array(list)).is_ok()
            && admit_edit(before, doc, key, shape).is_ok()
    };
    if !(takes(scalar_value(val)) || takes(Value::from(val))) {
        return Retry::Edit;
    }
    // `add` extends a list or creates one, and refuses to extend a single value. `set` refused a
    // key holding a list or a table before reaching here, so what the file holds there is one.
    let was = before.parse::<DocumentMut>().ok();
    if was.is_some_and(|was| held_at(&was, key).is_some()) {
        Retry::Array
    } else {
        Retry::Add
    }
}

/// The `sbx` verb owning a rule list ([`RULE_LISTS`]), if `key` names one — matched on the tail so
/// an app's own list (`app.demo.network.allow`) is caught alongside the baseline's. An app's list
/// is named with the app (`net allow -a demo`), since the verb without it writes the baseline's.
/// The lists of `[apps.network]` are none's: no verb writes them, and the table has no posture for
/// one to carry.
fn rule_list_verb(key: &str) -> Option<String> {
    // By segment, as the write reads the key: a quoted one (`"network".allow`) names the same list,
    // and `anetwork.allow` names no `[network]` one.
    let segments = split_key(key).ok()?;
    let [head @ .., table, list] = segments.as_slice() else {
        return None;
    };
    if segments[0] == "apps" {
        return None;
    }
    let (_, namespace, verbs) = RULE_LISTS.iter().find(|(name, ..)| name == table)?;
    let verb = verbs.iter().find(|verb| *verb == list)?;
    Some(match head {
        // Only a name an app can carry: `-a` refuses any other, and the key's segment is text the
        // user typed, which the refusal would otherwise print unescaped.
        [app, name] if app == "app" && super::is_valid_app_name(name) => {
            format!("{namespace} {verb} -a {name}")
        }
        _ => format!("{namespace} {verb}"),
    })
}

/// Whether `v`, in a list, is what `entry` names on a command line: a string by its text, any other
/// value (a port in `forward`, an inline table in `binds`) by the way it is written.
fn is_entry(v: &Value, entry: &str) -> bool {
    v.as_str() == Some(entry) || render_value(v) == entry
}

/// Whether `held` and `meant` say the same thing, however each is written: a string in other quotes,
/// a list laid out over several lines or with comments in it.
fn same_value(held: &Value, meant: &Value) -> bool {
    match (held, meant) {
        (Value::Array(held), Value::Array(meant)) => {
            held.len() == meant.len() && held.iter().zip(meant).all(|(h, m)| same_value(h, m))
        }
        (Value::String(held), Value::String(meant)) => held.value() == meant.value(),
        _ => render_value(held) == render_value(meant),
    }
}

/// Render a TOML value the way it is written, without what stands around it: in a list, the comment
/// above an entry, or beside the one before it, is held by the entry.
fn render_value(v: &Value) -> String {
    let mut bare = v.clone();
    bare.decor_mut().clear();
    bare.to_string()
}

/// A list of a config file as a person reads it: each entry with what is written about it.
///
/// In `toml_edit` what stands between two entries hangs off the second one, and what follows the
/// last hangs off the list. It holds two things, told apart by the end of the line: what is beside
/// an entry, then the lines above the next. An entry that goes, comes or moves would take the
/// comment of its neighbour with it, so the list is taken apart here, changed, and written back.
pub(crate) struct ListText {
    /// What follows the opening bracket on its line.
    opens: String,
    pub(crate) entries: Vec<ListEntry>,
    /// The lines between the last entry and the closing bracket, its own indent included.
    closes: String,
    /// The blank before the first entry, and the one between two entries of a line. They belong to
    /// the place: an entry that takes it takes them.
    first: String,
    between: String,
    /// What stands before an entry that is added, and before one that has to be on a line of its own.
    added: String,
    line: String,
}

/// One entry of a [`ListText`].
pub(crate) struct ListEntry {
    /// The lines above the entry, from the end of the one before it, and its own indent. Holds no
    /// line end when the entry stands on the line of the one before it.
    above: String,
    pub(crate) value: Value,
    /// What is written after it on its line.
    beside: String,
}

impl ListText {
    /// `list`, taken apart.
    pub(crate) fn of(list: &Array) -> Self {
        let decor = |raw: Option<&RawString>| raw.and_then(RawString::as_str).map(str::to_string);
        // The part on the line of what comes before, and the lines after it.
        let split = |text: String| match text.find('\n') {
            Some(end) => (text[..end].to_string(), text[end..].to_string()),
            None => (String::new(), text),
        };
        let mut text = ListText {
            opens: String::new(),
            entries: Vec::new(),
            closes: String::new(),
            first: String::new(),
            between: " ".to_string(),
            added: String::new(),
            line: "\n  ".to_string(),
        };
        let mut held = String::new();
        for value in list {
            let place = text.entries.len();
            // An unset prefix is written as the default of its place.
            let blank = if place == 0 { "" } else { " " };
            let prefix = decor(value.decor().prefix()).unwrap_or_else(|| blank.to_string());
            let (beside, above) = split(held + &prefix);
            *text.after_the_last() = beside;
            if place < 2 && !above.contains('\n') {
                *[&mut text.first, &mut text.between][place] = above.clone();
            }
            if above.contains('\n') {
                text.line = own_line(&above).to_string();
            }
            // Before a comma stands a comment and the end of its line, or a blank that says nothing.
            let comma = place + 1 < list.len() || list.trailing_comma();
            held = decor(value.decor().suffix())
                .filter(|suffix| !comma || suffix.contains('\n'))
                .unwrap_or_default();
            let mut value = value.clone();
            value.decor_mut().clear();
            text.entries.push(ListEntry {
                above,
                value,
                beside: String::new(),
            });
        }
        let (beside, closes) = split(held + list.trailing().as_str().unwrap_or_default());
        *text.after_the_last() = beside;
        text.closes = closes;
        let between = text.between.clone();
        if let Some(entry) = text.entries.first_mut() {
            match entry.above.contains('\n') {
                true => text.first = own_line(&entry.above).to_string(),
                false => entry.above = between,
            }
        }
        // On a line of its own, at the indent of the others, where they have theirs.
        text.added = match text.entries.last() {
            Some(last) if last.above.contains('\n') => text.line.clone(),
            None if text.closes.contains('\n') => format!("{}  ", own_line(&text.closes)),
            _ => text.between.clone(),
        };
        text
    }

    /// What is written on the line of the last entry after it, or after the opening bracket.
    fn after_the_last(&mut self) -> &mut String {
        match self.entries.last_mut() {
            Some(entry) => &mut entry.beside,
            None => &mut self.opens,
        }
    }

    /// `value` as an entry added to this list.
    pub(crate) fn entry(&self, value: Value) -> ListEntry {
        ListEntry {
            above: self.added.clone(),
            value,
            beside: String::new(),
        }
    }

    /// Write the entries back into `list`.
    pub(crate) fn write(self, list: &mut Array) {
        list.clear();
        let mut beside = self.opens;
        for ListEntry {
            mut above,
            mut value,
            beside: after,
        } in self.entries
        {
            if !above.contains('\n') {
                // A comment runs to the end of its line, and would take in what follows it there.
                match (beside.contains('#'), list.is_empty()) {
                    (true, _) => above.clone_from(&self.line),
                    (false, true) => above.clone_from(&self.first),
                    (false, false) => {}
                }
            }
            value.decor_mut().set_prefix(beside + &above);
            list.push_formatted(value);
            beside = after;
        }
        let ends = match beside.contains('#') && !self.closes.contains('\n') {
            true => "\n",
            false => "",
        };
        list.set_trailing(beside + ends + &self.closes);
    }
}

/// The end of `above`, what stands before an entry, that puts it on its line: the comments on the
/// lines before it left out.
fn own_line(above: &str) -> &str {
    &above[above.rfind('\n').unwrap_or(0)..]
}

/// Append `value` to `list`, in the shape the list has. The comments stay where they are.
fn append_entry(list: &mut Array, value: Value) {
    let mut text = ListText::of(list);
    text.entries.push(text.entry(value));
    text.write(list);
}

/// Take the entries `named` answers yes to out of `list`, each with what is written about it and
/// nothing else. Returns whether there was one.
fn remove_entries(list: &mut Array, named: impl Fn(&Value) -> bool) -> bool {
    let mut text = ListText::of(list);
    let held = text.entries.len();
    text.entries.retain(|entry| !named(&entry.value));
    if text.entries.len() == held {
        return false;
    }
    text.write(list);
    true
}

/// Parse a command-line value that is written as a TOML array (`'["a", "b"]'`), for `set` on a list
/// field. Returns `None` for anything that is not bracketed, so an ordinary value is untouched.
fn parsed_array(val: &str) -> Option<Value> {
    let trimmed = val.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let doc: DocumentMut = format!("x = {trimmed}").parse().ok()?;
    doc.get("x")?.as_value().filter(|v| v.is_array()).map(|v| {
        let mut v = v.clone();
        v.decor_mut().clear();
        v
    })
}

/// Insert or replace a leaf at a dotted `key`, creating intermediate tables as needed. Returns
/// whether the leaf was created (vs replaced in place, keeping its surrounding comments). A leaf
/// holding a list may only be replaced by another list: overwriting one with a single value would
/// drop every entry, which is a slip far more often than an intent.
fn put_value(doc: &mut DocumentMut, key: &str, v: Value) -> Result<bool, ManageError> {
    let segments = split_key(key)?;
    let (parents, leaf) = segments.split_at(segments.len() - 1);

    let table = parent_table_mut(doc, parents, key)?;
    match table.get_mut(leaf[0].as_str()) {
        // A new key: insert it with default formatting.
        None => {
            table.insert(leaf[0].as_str(), Item::Value(v));
            Ok(true)
        }
        // What the file says already stays as its author wrote it.
        Some(Item::Value(existing)) if same_value(existing, &v) => Ok(false),
        // An existing leaf we can replace: a scalar always, and a list only by another list.
        // Replacing only the content keeps what is written around it, which a plain `insert` drops.
        Some(Item::Value(existing))
            if is_single_value(existing) || (existing.is_array() && v.is_array()) =>
        {
            replace_value(existing, v);
            Ok(false)
        }
        // A list handed a single value: name the three ways to say what was meant.
        Some(Item::Value(existing)) if existing.is_array() => {
            Err(ManageError::ListNeedsArray(key.to_string()))
        }
        // A table leaf: refuse rather than silently drop what the user meant to edit.
        Some(_) => Err(ManageError::NotScalar(key.to_string())),
    }
}

/// Put `v` where `held` stands, with the comments and the whitespace written around it.
fn replace_value(held: &mut Value, mut v: Value) {
    *v.decor_mut() = held.decor().clone();
    *held = v;
}

/// The TOML value for a raw command-line string: a bare `true`/`false` becomes a boolean and a bare
/// integer becomes an integer, so a typed schema key round-trips; anything else stays a string. The
/// caller validates the result and falls back to a string, so an over-eager guess is never
/// committed — the point is only to let `sbx config set network.stats false` write a real boolean.
fn scalar_value(val: &str) -> Value {
    match val {
        "true" => Value::from(true),
        "false" => Value::from(false),
        _ => match val.parse::<i64>() {
            // Reject forms an integer render would not reproduce (`+1`, `007`), so they stay
            // strings and round-trip verbatim.
            Ok(n) if n.to_string() == val => Value::from(n),
            _ => Value::from(val),
        },
    }
}

/// Admit one egress rule text into `slot`'s list, or say why it is refused.
///
/// The one definition every path that writes a rule into a config goes through: the `sbx net`
/// verbs, and the layer validation below, which is what a `sbx config set network.allow '[…]'`
/// passes through. A `@group` reference is admitted on its name alone, since the group it names is
/// resolved at load and may not exist yet.
pub(crate) fn admit_egress_rule(rule: &str, slot: crate::allowlist::Slot) -> Result<(), String> {
    let trimmed = rule.trim();
    if let Some(group) = trimmed.strip_prefix('@') {
        if !super::is_valid_group_name(group) {
            return Err(format!(
                "invalid group reference {rule:?}: a group name must be {}",
                super::FILE_NAME_RULE
            ));
        }
        return Ok(());
    }
    crate::allowlist::classify_in(rule, slot)
        .map(|_| ())
        .map_err(|e| format!("invalid rule {rule:?}: {}", crate::sandbox::sanitize(&e)))
}

/// What a resolver said of a value, as the refusal of an edit quotes it. The resolver already names
/// the entry and the reason, so its words are reused rather than restated: what is stripped is the
/// empty source label [`layer_faults`] passes and the "ignoring" the loader leads with, which a
/// refusal contradicts — nothing is ignored here, the write does not happen.
fn resolver_words(said: &str) -> &str {
    let said = said.trim_start_matches(':').trim();
    said.strip_prefix("ignoring ").unwrap_or(said)
}

/// A resolver's own drop warning as the refusal an edit reports ([`resolver_words`]). A value a
/// launch stops on is not one the load drops, and its refusal already says the launch stops.
fn dropped_fault(dropped: &str) -> String {
    let why = resolver_words(dropped);
    format!("{why} — it would be dropped at load, and the value never applied")
}

/// The refusals of what `read`, one of the loader's readers, drops ([`dropped_fault`]): each of its
/// warnings is one.
fn dropped_by(read: impl FnOnce(&mut Vec<String>)) -> Vec<String> {
    let mut dropped = Vec::new();
    read(&mut dropped);
    dropped_faults(&dropped).collect()
}

/// The refusals of what `read`, one of the loader's readers, stops a launch on, which say so
/// themselves.
fn stopped_by(read: impl FnOnce(&mut Vec<String>)) -> Vec<String> {
    let mut stopped = Vec::new();
    read(&mut stopped);
    let words = stopped.iter().map(|said| resolver_words(said).to_string());
    words.collect()
}

/// `faults`, each led by the key that holds what it is about, `key` in the table at `at`, in
/// backticks and before a colon, which [`split_fault`] reads back. It is the key `unset` takes the
/// value out by, which the refusal of a file as it stands sends to ([`REPAIR_AS_IT_STANDS`]).
fn under_key(at: &[&str], key: &[&str], faults: Vec<String>) -> Vec<String> {
    let path: Vec<String> = at.iter().chain(key).map(ToString::to_string).collect();
    let path = super::schema::render_path(&path);
    let led = faults.iter().map(|why| format!("`{path}`: {why}"));
    led.collect()
}

/// The key a refusal is led by and its reason, when it is led by one ([`under_key`]).
fn split_fault(refusal: &str) -> Option<(&str, &str)> {
    refusal.strip_prefix('`')?.split_once("`: ")
}

/// Every warning of `dropped` as a [`dropped_fault`], in order.
fn dropped_faults(dropped: &[String]) -> impl Iterator<Item = String> + '_ {
    dropped.iter().map(|why| dropped_fault(why))
}

/// The key path named inside a [`super::schema::parse_layer`] drop notice, which is what identifies
/// a drop across an edit. The notice also carries the line the key sat on, and an insertion above
/// moves it, so the line is deliberately not part of the comparison.
fn dropped_path(notice: &str) -> &str {
    notice.split('`').nth(1).unwrap_or(notice)
}

/// Whether the edited document still parses as a config layer **and** says what it appears to say.
/// A `set`/`unset` that leaves the layer unparseable is worse than a no-op: the loader drops the
/// WHOLE layer with only a warning, silently reverting every security field it carried, so a write
/// is validated before it commits.
///
/// The question is asked the way the loader asks it, over `before` — the document as it read before
/// the edit — and the edited one. Every loader path reads a layer through
/// [`super::schema::parse_layer`], which recovers from a mistyped value by dropping that one key
/// and applying the rest. Judging an edit with the all-or-nothing [`super::schema::parse`] instead
/// would put the two planes at odds: a file already carrying one recoverable type error — a file
/// the loader loads and `sbx config show` prints — would have every write verb refuse, naming the
/// key just typed rather than the pre-existing one. So what is refused here is a document that no
/// longer parses at all, or a key the edit itself newly costs; a drop the layer already carried is
/// the loader's to warn about, not this gate's to block on. A write to the very key it names is not
/// refused over it either, and its note says the load still ignores the key
/// ([`written_key_notes`]). A mistyped restriction is not such a drop: the loader refuses the whole
/// layer over it (see [`super::schema::parse_layer`]), so this gate refuses every edit to that file
/// but the one that repairs it, and the message names the value.
///
/// Parsing alone is not the whole gate. A field whose schema type is broad enough to hold a
/// malformed value — `forward`, where a `"host:cage"` remap is a string and so any string parses —
/// would let `add` commit an entry the resolver then drops with a warning nobody reads. The write
/// would look like it worked and change nothing, which is the same silent revert one layer down.
/// Such a field is therefore checked here against the resolver's own parser, never a second copy of
/// its rules.
///
/// The coverage is a list rather than a property of the gate, so the list is written out: what
/// follows is the fields it holds, and, at the end, the ones it does not yet reach.
///
/// A layer's own tables, the baseline's and each app's, are held where the file is read as a layer
/// or a profile ([`ReadAs`]), one [`Place`] at a time, through [`entry_faults`],
/// [`known_value_faults`] and [`fs_key_faults`]. A bundle or a group file reads none of them, and
/// its loader names each as a key it does not know: such a write is noted, with the key it leaves
/// ignored ([`write_notes`]), rather than refused over a value no launch reads. A refusal leads
/// with the key that holds the fault ([`under_key`]), since the file may hold it under any of its
/// apps.
///
/// `forward` is the first field on the list. `[fs]` is the second, and the one where a gap costs
/// the most: its lists are plain strings too, so without the check `sbx config add fs.deny
/// /etc/shadow` would parse, commit, and be dropped by [`super::apply_fs`] at the next load — a
/// mask the user is told has been written, over a path the cage goes on reading. A key the table
/// does not know is held with it ([`fs_key_faults`]) where the file is read as a layer or a
/// profile: without it, `sbx config set fs.denny '[".env"]'` would answer `set`, and the next
/// launch would stop over the key. Its `scan` list is held as the load builds it, into one scanner
/// ([`super::written_scan_refusal`]): patterns that each compile can still overflow the set, and the
/// load then keeps none of them.
///
/// The rule lists are the third: `network.allow`/`deny`/`mute` and `proc.allow`/`deny` hold plain
/// strings the resolver drops entry by entry, and the verbs that write one rule admit it first, so
/// a whole list written at once meets the same grammar. A bundle file's `allow`, `deny` and `mute`
/// are held the same way, since every app that names the bundle in `use` reads them as its own, as
/// are those of a project's `[apps.network]`, which its apps all read, and so is a group file's
/// `entries`, by the loader's rule for a group ([`super::group_rule`]), which refuses a nested
/// `@reference` a list would admit. `[seccomp] allow` is the fourth: without an admission,
/// `sbx config add seccomp.allow 'bad!!!'` would report the entry as added and the launch would
/// then drop it, leaving a cage the config says reopened a syscall and the kernel says did not.
///
/// `[devices] allow`, `[ssh_agent] allow`, the `[network]` table's `http2` and `shared_credential`,
/// a bundle file's `shared_credential`, and every `accepts_fresh_releases`, `binds` and
/// `[packages]` are the fifth: each is a set the schema types broadly enough to hold what the
/// resolver then drops with a warning — a path outside `/dev/`, a wildcard where a key must be
/// named, a host that is not a host, a credential group naming one host and no wildcard, a name no
/// package can carry, a relative bind, a source with no backend. Each is checked through the
/// resolver's own function, whose warning already names the entry and the reason, so no copy of
/// those rules lives here either. So is what else a layer, an app and a bundle declare for what
/// runs ([`supply_faults`]): a variable of `[env]`, a `[flakes.<name>]`, a `[tarball.<name>]` and
/// the tables of the other prebuilt backends, a `[secret.defaults.resolver.<scheme>]`; and, in a
/// project's config, an entry of `mise_files`. Without it, `sbx config set tarball.t.main /bin/t`
/// would answer `set` and the package would be built around the program found without it.
///
/// The values the resolver reads out of a fixed set or by a fixed form are the sixth
/// ([`known_value_faults`]): a `network`, `proc`, `gui` or `notify` posture, the `[limits]`, the
/// `ask_timeout`, `idle_timeout`, `max_connections`, `body_max_mb`, `capture` and
/// `websocket_secret` of a `[network]`, an app's `home_scope` and `default_methods`
/// ([`app_value_faults`]), and what only a top level holds ([`layer_value_faults`]):
/// `[redact] min_len`, `timezone`, `nixpkgs`, a `distro` locator and the global config's
/// `[mise] engine`. Without it, `sbx config set network.mode bogus` would answer `set` and the next
/// launch would refuse to start over it.
///
/// The entries of an `[open]` and of a `[service]` are held to what the load drops one of them for
/// by one value alone ([`super::validate::open_dropped`], [`super::validate::service_dropped`]).
/// One that has no `cmd` yet, or a condition that compares nothing yet, is written and noted
/// ([`table_notes`]), as a task is, since either is written one key at a time.
///
/// A global app's profile is the seventh ([`app_value_faults`]): the loader reads it as one app,
/// whole or not at all, so it is also read that way here. Without it, `sbx config set contract
/// bogus --app <name> -g` would answer `set`, and the loader would then drop the profile and the
/// app with it. A file of `bundles/` or `net-groups/` is read the same way, as the one bundle or
/// egress group the loader reads it as ([`ConfigShape`]): without it, `sbx config set allow x -c
/// <config>/sbx/bundles/b.toml` would answer `set`, and the loader would then drop the bundle, its
/// packages with it.
///
/// A host secret's source is the eighth ([`secret_source_faults`]): an entry with neither `key` nor
/// `from`, or with both, or a `from` the file alone shows the loader cannot read (an empty list, a
/// ref with no scheme, a built-in one's malformed locator), is dropped by the loader along with the
/// credential it declares, and one in a task's `inject` takes the whole task with it. So is one at
/// fault for anything else its entry says, as a host no credential is sent to or a `header` that is
/// not an HTTP token.
///
/// A task credential is the ninth, through the same function: a name a credential may not take, an
/// `encode` the renderer does not know, no source or two, or a ref the file alone shows unreadable
/// takes its whole task with it at the next load. Without it, `sbx config set
/// task.t.secret.PG.encode base64` on a credential not declared yet would answer `set` and the task
/// would be gone.
///
/// A task's `stdout`, `stderr`, `timeout` and `max_output` are the tenth ([`task_value_faults`]): a
/// disposition other than the two the loader reads, or a ceiling that is not a positive duration or
/// size, takes the whole task with it at the next load, and a `[task.defaults]` ceiling the loader
/// reads is ignored for the one inherited from below. Without it, `sbx config set task.t.stdout
/// bogus` would answer `set` and the task would be gone. Every other field of a task that answers
/// alone is held there too: its name, its program, its `params`, `env`, `env_allow`, `network`,
/// `packages` and `unmask`, and the `allow` and `deny` a task may not carry.
///
/// What the list does not yet reach, so that the next field added is added knowingly rather than
/// assumed covered: a host secret whose `header` or `type` no layer gives, or whose key, scheme or
/// signer nothing answers, is left to the load that reads the other layers and the plugins
/// ([`super::secrets::validate_host_secret`]), and so are a `[secret.defaults.resolver.<scheme>]`
/// no installed plugin claims, the `libs` or `main` of a package this file does not declare, and an
/// entry of `mise_files` that leads out of the project through a link; a bundle's
/// `shared_credential` group is judged on the file alone, so one that overlaps a group of an app
/// that names the bundle is left to the load that unites them; and what one field of a task owes
/// another (a `cmd` at all, a parameter and the placeholder that uses it, an `inject` and the
/// `network` that reaches its host) is left to [`super::tasks::validate_task`], since a task
/// written one key at a time owes it until its last key, and a write that leaves one so is told
/// that the loader drops it ([`table_notes`]), as is one that leaves a package without the command
/// that finds it. Each of those writes but these two reports success and changes nothing, which is
/// what a check here would end.
///
/// A table the loader ignores whole is not judged, since no value in it costs a load anything and a
/// refusal over one would hold every other key of the file: an inline `[bundle.<name>]` anywhere,
/// an inline `[app.<name>]` of the global config, and one whose name no app can carry. A write into
/// one is refused for that instead ([`refuse_ignored_table`]), as is one under an `[open]` key that
/// is no URI scheme. Nor is a project's `[mise]`, which the load reads of the global config alone,
/// nor a key that a profile, a bundle or a group does not carry ([`as_layer`]), which the write's
/// note names.
///
/// The refusal is the first of the document's faults ([`layer_faults`]); whether an edit may be
/// written over a file that holds several is [`admit_edit`]'s to say.
fn validate_layer(before: &str, doc: &DocumentMut, shape: ConfigShape) -> Result<(), String> {
    match layer_faults(before, doc, shape).into_iter().next() {
        Some(fault) => Err(fault),
        None => Ok(()),
    }
}

/// Every fault [`validate_layer`] holds `doc` to, in the order it checks them. A document that does
/// not read ([`read_layer`]) has that fault first, then those of the document without the value it
/// names, so that a value no rule could be asked about is not passed over in silence. A fault that
/// names no value, as the parser gives for a document with several of the wrong type, stands alone.
fn layer_faults(before: &str, doc: &DocumentMut, shape: ConfigShape) -> Vec<String> {
    layer_faults_among(before, doc, shape, &super::load::built_net_groups())
}

/// [`layer_faults`] where the egress groups defined are `groups`.
fn layer_faults_among(
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
    groups: &super::NetGroups,
) -> Vec<String> {
    // Alone, as the load says it: it reads nothing else of such a file. One under another name is
    // held to it as well, since a project's config may be a link to it.
    if shape == ConfigShape::Layer
        && let Err(too_much) = super::ceiling::check(&doc.to_string())
    {
        return vec![too_much];
    }
    let mut faults = Vec::new();
    let mut doc = Cow::Borrowed(doc);
    loop {
        let unread = match read_layer(before, &doc, shape) {
            Ok((raw, read)) => {
                let broken = rule_faults(before, &doc, shape, raw, &read, groups);
                faults.extend(broken.iter().map(|fault| crate::diag::visible(fault)));
                return faults;
            }
            Err(unread) => unread,
        };
        let rest = unread_value(&unread)
            .and_then(|at| without_key(&doc, at))
            .filter(|rest| rest.to_string() != doc.to_string());
        faults.push(unread);
        match rest {
            Some(rest) => doc = Cow::Owned(rest),
            None => return faults,
        }
    }
}

/// The faults of `doc`, read as `raw` and `read` ([`read_layer`]), that a rule turns down: every
/// value there is of the type its field takes.
fn rule_faults(
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
    mut raw: super::schema::RawConfig,
    read: &ReadAs,
    groups: &super::NetGroups,
) -> Vec<String> {
    raw.app
        .retain(|name, _| shape != ConfigShape::Global && super::is_valid_app_name(name));
    if shape != ConfigShape::Global {
        raw.mise = None;
        raw.broker.clear();
    }
    let mut faults = Vec::new();
    if matches!(read, ReadAs::Layer | ReadAs::App(_)) {
        for place in places(&raw) {
            faults.extend(entry_faults(&place));
            faults.extend(known_value_faults(&place, groups));
            faults.extend(fs_key_faults(&place));
        }
        faults.extend(layer_value_faults(&raw));
        let apps = raw.app.iter();
        faults.extend(apps.flat_map(|(name, app)| app_value_faults(&["app", name], app)));
    }
    if shape == ConfigShape::Layer {
        faults.extend(mise_file_faults(&raw.mise_files));
    }
    // Read from a project's config alone, and ignored whole in the global one.
    let shared = raw.apps.iter().filter(|_| shape == ConfigShape::Layer);
    for table in shared.filter_map(|apps| apps.network.as_ref()) {
        let at = ["apps", "network"];
        let lists: [&[String]; 3] = [&table.allow, &table.deny, &table.mute];
        faults.extend(egress_list_faults(&at, lists, &[]));
        faults.extend(joining_rule_faults(
            &at,
            &BTreeMap::new(),
            &table.deny,
            groups,
        ));
    }
    let before_doc = before.parse::<DocumentMut>().ok();
    faults.extend(secret_source_faults(&raw, doc, before_doc.as_ref()));
    faults.extend(task_value_faults(&raw, read, before_doc.as_ref()));
    // A bundle holds both tables too, and a file read as a layer names them as it does.
    for place in places(&raw) {
        faults.extend(handler_faults(&place));
    }
    match read {
        ReadAs::Bundle(bundle) => {
            let shared = &bundle.shared_credential;
            faults.extend(egress_list_faults(
                &[],
                [&bundle.allow, &bundle.deny, &bundle.mute],
                shared,
            ));
            faults.extend(joining_rule_faults(
                &[],
                &bundle.reserve,
                &bundle.deny,
                groups,
            ));
            faults.extend(supply_faults(&[], &supply!(bundle)));
        }
        ReadAs::Group(group) => faults.extend(group_entry_faults(group)),
        ReadAs::App(app) => faults.extend(app_value_faults(&[], app)),
        ReadAs::Layer => {}
    }
    faults
}

/// The faults of `faults` that `held` does not have ([`beyond`]), told apart by [`fault_of`].
fn faults_beyond(faults: &[String], held: &[String]) -> Vec<String> {
    beyond(faults.to_vec(), held, fault_of)
}

/// The decision of the gate on an edit at `key` of `before` into `doc`, or why it is refused.
///
/// A file can hold several faults, written by hand, and one key is edited at a time. An edit that
/// takes one out and brings none ([`faults_beyond`]) is therefore written, or no key of such a file
/// could be repaired before the others were; its notes then say what is left ([`left_at_fault`]).
/// It is refused for the first fault it brings, and, when it neither brings nor takes out any, for
/// the first the file holds.
///
/// A `before` that does not read ([`read_layer`]) may show one fault and hide the others. What it
/// holds besides is read off the file without `key`, so that a fault the edit uncovers is not taken
/// for one it brings.
fn admit_edit(
    before: &str,
    doc: &DocumentMut,
    key: &str,
    shape: ConfigShape,
) -> Result<(), String> {
    let faults = layer_faults(before, doc, shape);
    let Some(first) = faults.first() else {
        return Ok(());
    };
    let was = before.parse::<DocumentMut>().unwrap_or_default();
    let held = layer_faults(before, &was, shape);
    let mut known = held.clone();
    if read_layer(before, &was, shape).is_err()
        && let Some(without) = without_key(&was, key)
    {
        let hidden = layer_faults(before, &without, shape);
        known.extend(faults_beyond(&hidden, &held));
    }
    match faults_beyond(&faults, &known).into_iter().next() {
        Some(brought) => Err(brought),
        None if faults_beyond(&held, &faults).is_empty() => Err(first.clone()),
        None => Ok(()),
    }
}

/// The notes of an edit [`admit_edit`] let into the file at `path` that leaves it at fault, which
/// the write would otherwise pass over in silence: that the next write that repairs nothing is
/// refused for it, or, when what is left is one value of the wrong type, which refuses no write,
/// that the load drops it ([`introduced_drops`]), for a key written inside such a value too.
fn left_at_fault(path: &Path, before: &str, doc: &DocumentMut, shape: ConfigShape) -> Vec<String> {
    if let Err(fault) = validate_layer(&doc.to_string(), doc, shape) {
        return vec![refused_as_it_stands(path, &fault)];
    }
    introduced_drops(path, before, doc, shape)
}

/// The half of [`validate_layer`] that reads: `doc` parsed the way the loader parses a layer, with
/// no key dropped that `before` kept, and a file of `apps/`, `bundles/` or `net-groups/` still read
/// as the one app, bundle or egress group it holds ([`ReadAs`]). What it refuses is a value of the
/// wrong type or shape; what the rest of the gate refuses is a value whose type is right and that a
/// rule turns down, which is what [`edit_refusal`] tells apart.
fn read_layer(
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Result<(super::schema::RawConfig, ReadAs), String> {
    // The drops the layer already had are not this edit's doing. A `before` that does not parse at
    // all leaves the list empty, so an edit over an unrecoverable layer is judged on its result
    // alone — repairing such a file stays possible, and leaving it broken stays refused.
    let before_dropped = match before.parse::<DocumentMut>() {
        Ok(before) => layer_drops(&before, shape),
        Err(_) => Vec::new(),
    };
    let mut after_dropped = Vec::new();
    // A refusal quotes the value it refuses, and `sbx config` prints it through `diag::error`,
    // which keeps line breaks. The walk covers every entry in the file, so the value may be one the
    // cage wrote into a project's `.sbx.toml`, carrying the very character it is refused for. Each
    // refusal is therefore written the way `diag::visible` writes it, whole, so that a line break
    // in the value cannot start a line; here rather than where it is built, so a list checked later
    // is covered without anyone remembering to. The parser's own message spans lines on purpose,
    // drawing the line at fault, so it is escaped a line at a time.
    let text = as_layer(doc, shape).to_string();
    let raw = super::schema::parse_layer(text.as_bytes(), &mut after_dropped)
        .map_err(|e| crate::diag::visible_lines(&e))?;
    if let Some(notice) = after_dropped.iter().find(|notice| {
        !before_dropped
            .iter()
            .any(|had| dropped_path(had) == dropped_path(notice))
    }) {
        return Err(crate::diag::visible(&dropped_fault(notice)));
    }
    let whole = |what: &str, e: String| {
        crate::diag::visible_lines(&format!("the {what}, and the loader would drop it: {e}"))
    };
    let text = doc.to_string();
    let read = match shape {
        ConfigShape::Global | ConfigShape::Layer => ReadAs::Layer,
        ConfigShape::Profile => super::schema::parse_app(text.as_bytes())
            .map(|app| ReadAs::App(Box::new(app)))
            .map_err(|e| whole("profile would no longer read as an app", e))?,
        ConfigShape::Bundle => super::schema::parse_bundle(text.as_bytes())
            .map(|bundle| ReadAs::Bundle(Box::new(bundle)))
            .map_err(|e| whole("bundle file would no longer read as a bundle", e))?,
        ConfigShape::Group => super::schema::parse_group(text.as_bytes())
            .map(ReadAs::Group)
            .map_err(|e| whole("group file would no longer read as an egress group", e))?,
    };
    Ok((raw, read))
}

/// `doc` as it is read for a layer: each top-level key a file of its `shape` does not carry
/// ([`is_foreign_key`]) renamed to one no layer knows. The loader ignores such a key whatever it
/// holds, a `binds` in a bundle or a `[redact]` in a profile, so a value a layer would refuse under
/// its name is at no fault there. It is renamed rather than taken out because a message about
/// another key gives its line.
fn as_layer(doc: &DocumentMut, shape: ConfigShape) -> Cow<'_, DocumentMut> {
    if !doc.iter().any(|(name, _)| is_foreign_key(name, shape)) {
        return Cow::Borrowed(doc);
    }
    let mut out = DocumentMut::new();
    for (name, item) in doc.iter() {
        let mut key = match is_foreign_key(name, shape) {
            true => toml_edit::Key::new(format!("{name} (ignored)")),
            false => toml_edit::Key::new(name),
        };
        if let Some(held) = doc.key(name) {
            *key.leaf_decor_mut() = held.leaf_decor().clone();
        }
        out.as_table_mut().insert_formatted(&key, item.clone());
    }
    Cow::Owned(out)
}

/// Whether a file read as `shape` does not know the top-level key `name`: its own parser keeps the
/// key aside, whatever it holds. Never so in a layer, whose reader is [`read_layer`]'s own.
fn is_foreign_key(name: &str, shape: ConfigShape) -> bool {
    if matches!(shape, ConfigShape::Global | ConfigShape::Layer) {
        return false;
    }
    let mut alone = DocumentMut::new();
    alone.insert(name, value(0));
    let text = alone.to_string();
    let text = text.as_bytes();
    match shape {
        ConfigShape::Global | ConfigShape::Layer => false,
        ConfigShape::Profile => {
            super::schema::parse_app(text).is_ok_and(|app| app.rest.contains_key(name))
        }
        ConfigShape::Bundle => {
            super::schema::parse_bundle(text).is_ok_and(|bundle| bundle.rest.contains_key(name))
        }
        ConfigShape::Group => {
            super::schema::parse_group(text).is_ok_and(|group| group.rest.contains_key(name))
        }
    }
}

/// The drops [`super::schema::parse_layer`] gives `doc`, read for a layer ([`as_layer`]).
fn layer_drops(doc: &DocumentMut, shape: ConfigShape) -> Vec<String> {
    let mut dropped = Vec::new();
    let text = as_layer(doc, shape).to_string();
    let _ = super::schema::parse_layer(text.as_bytes(), &mut dropped);
    dropped
}

/// The one item a file of the config directory holds, as [`read_layer`] reads it beside the layer
/// every config file also is ([`ConfigShape`]).
enum ReadAs {
    /// A config layer, which holds no such item.
    Layer,
    /// A global app's profile.
    App(Box<super::schema::RawApp>),
    /// A bundle file.
    Bundle(Box<super::schema::RawBundle>),
    /// An egress-group file.
    Group(super::schema::RawGroupFile),
}

/// The notes the load will print for keys sbx does not know that `doc` holds and `before` did not:
/// what this write introduced, for its caller to name now rather than leave to a load the writer
/// may not run. A note, never a refusal: an unknown key is ignored so that a file written for a
/// newer sbx still loads. The notes are the loader's own ([`super::unknown_key_notes`]), labelled
/// with `path`. A profile's are its app's, whose `cmd` or `use` the baseline would call unknown,
/// and a bundle file's its bundle's ([`super::unknown_bundle_key_notes`]), for the same reason: a
/// bundle's `allow` or `provision` sits at the top level of its file. A group file's is the
/// loader's note for its group ([`super::load::unknown_group_key`]), whose one known key is
/// `entries`. With them come the notes for the tables the load leaves out whole ([`table_notes`]),
/// for the interpreters a task may run ([`interpreter_notes`]) and for the groups a list names
/// that no file defines ([`missing_group_notes`]).
///
/// What `before` already held is not repeated, so a key from a newer sbx is not named again at
/// every write of another key (the key a write wrote is named on each write to it, by
/// [`written_key_notes`]); the two are counted rather than compared as sets, since one note can
/// stand twice (two `binds` entries of one path with the same misspelling) and the second is
/// still new. A `before` that does not read had no load to name its keys, so every note of `doc` is
/// new.
///
/// Each note is returned as [`crate::diag::visible`] writes it. It names a key the file spelled,
/// and its caller prints it as it is ([`Written::notes`]), where the load folds its own warnings to
/// one line ([`crate::diag::warn_config`]): a line break in the key would otherwise start a line
/// that reads as sbx's own, and the file that chose it may be a project's that did not read before
/// the write.
fn introduced_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Vec<String> {
    introduced_notes_among(path, before, doc, shape, &super::load::built_net_groups())
}

/// [`introduced_notes`] where the egress groups defined are `groups`.
fn introduced_notes_among(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
    groups: &super::NetGroups,
) -> Vec<String> {
    let notes = |doc: &DocumentMut| {
        let mut notes = load_notes(path, before, doc, shape)?;
        notes.extend(missing_group_notes(path, before, doc, shape, groups));
        Some(notes)
    };
    let Some(introduced) = notes(doc) else {
        return Vec::new();
    };
    let held = before
        .parse::<DocumentMut>()
        .ok()
        .and_then(|was| notes(&was))
        .unwrap_or_default();
    notes_beyond(introduced, held)
        .into_iter()
        .map(|note| crate::diag::visible(&note))
        .collect()
}

/// Every note the load prints of `doc` that the file alone answers for, or `None` when it does not
/// read: the keys sbx does not know ([`unknown_notes`]), the tables left out whole
/// ([`table_notes`]) and the interpreters a task may run ([`interpreter_notes`]).
fn load_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Option<Vec<String>> {
    let mut notes = unknown_notes(path, before, doc, shape)?;
    notes.extend(table_notes(path, before, doc, shape));
    notes.extend(interpreter_notes(path, before, doc, shape));
    Some(notes)
}

/// The notes the load prints for the keys sbx does not know that `doc` holds, read as `shape` and
/// labelled with `path`, or `None` when `doc` does not read: the loader's own reporters
/// ([`super::unknown_key_notes`]), the app's for a profile, the bundle's for a bundle file, and
/// the loader's note for a group file's keys ([`super::load::unknown_group_key`]).
fn unknown_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Option<Vec<String>> {
    let file = crate::diag::visible_path(path);
    let global = shape == ConfigShape::Global;
    // A bundle and a group are keyed by the file stem, the name the loader's own note gives them.
    let name = crate::diag::visible(&super::load::entry_stem(path));
    let (raw, read) = read_layer(before, doc, shape).ok()?;
    Some(match read {
        ReadAs::Layer => super::unknown_key_notes(raw, &file, global),
        ReadAs::App(app) => super::unknown_app_key_notes(&app, &file),
        ReadAs::Bundle(bundle) => super::unknown_bundle_key_notes(&bundle, &name),
        ReadAs::Group(group) => group
            .rest
            .keys()
            .map(|key| super::load::unknown_group_key(&name, key))
            .collect(),
    })
}

/// The notes the load prints for the tables of `doc` that it leaves out whole, read and labelled as
/// [`unknown_notes`] reads it: a layer's ([`super::ignored_table_notes`]), a profile's
/// ([`super::ignored_app_table_notes`]) or a bundle's tasks ([`super::tasks::tasks_left_out`]),
/// `[open]` ([`super::validate::open_left_out`]) and `[service]`
/// ([`super::validate::service_left_out`]). A group holds none, and a bundle's packages are not
/// noted: the command that finds one can be in the app that names the bundle.
fn table_notes(path: &Path, before: &str, doc: &DocumentMut, shape: ConfigShape) -> Vec<String> {
    let file = crate::diag::visible_path(path);
    match read_layer(before, doc, shape) {
        Ok((raw, ReadAs::Layer)) => {
            super::ignored_table_notes(&raw, &file, shape == ConfigShape::Global)
        }
        Ok((_, ReadAs::App(app))) => super::ignored_app_table_notes(&app, &file),
        Ok((_, ReadAs::Bundle(bundle))) => {
            let name = crate::diag::visible(&super::load::entry_stem(path));
            let label = super::load::bundle_source(&name);
            let tasks = bundle.task.iter();
            let mut notes: Vec<String> = tasks
                .flat_map(|section| super::tasks::tasks_left_out(&label, section))
                .collect();
            notes.extend(super::validate::open_left_out(&label, &bundle.open));
            notes.extend(super::validate::service_left_out(&label, &bundle.service));
            notes
        }
        _ => Vec::new(),
    }
}

/// The load's warnings for the interpreters the tasks of `doc` may run, read and labelled as
/// [`unknown_notes`] reads it. Apart from it, whose notes each say that a key is ignored: such a
/// list is applied as written. Apart from [`table_notes`], which a write of a key gives again for
/// all it holds: an entry added to a `spawn` is noted for itself.
fn interpreter_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Vec<String> {
    let file = crate::diag::visible_path(path);
    let of = |label: &str, section: &Option<super::schema::RawTaskSection>| {
        let tasks = section.iter();
        tasks
            .flat_map(|section| super::tasks::tasks_running_interpreters(label, section))
            .collect()
    };
    match read_layer(before, doc, shape) {
        Ok((raw, ReadAs::Layer)) => {
            super::interpreter_notes(&raw, &file, shape == ConfigShape::Global)
        }
        Ok((_, ReadAs::App(app))) => of(&file, &app.task),
        Ok((_, ReadAs::Bundle(bundle))) => {
            let name = crate::diag::visible(&super::load::entry_stem(path));
            of(&super::load::bundle_source(&name), &bundle.task)
        }
        _ => Vec::new(),
    }
}

/// The load's warnings for the groups the `allow` and `mute` lists of `doc` name and `groups` does
/// not define, read and labelled as [`unknown_notes`] reads it. The load leaves the reference out
/// and goes on, and the group may be written after it, so the write is kept and says so. Apart from
/// [`load_notes`], as the import of a profile or a bundle names the groups it lacks itself, with
/// the files to import for them.
fn missing_group_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
    groups: &super::NetGroups,
) -> Vec<String> {
    let file = crate::diag::visible_path(path);
    match read_layer(before, doc, shape) {
        Ok((raw, ReadAs::Layer)) => {
            super::missing_group_notes(&raw, &file, shape == ConfigShape::Global, groups)
        }
        Ok((_, ReadAs::App(app))) => {
            super::network_missing_group_notes(&file, app.network.as_ref(), groups)
        }
        Ok((_, ReadAs::Bundle(bundle))) => {
            let name = crate::diag::visible(&super::load::entry_stem(path));
            let label = super::load::bundle_source(&name);
            super::list_missing_group_notes(&label, &bundle.allow, &bundle.mute, groups)
        }
        _ => Vec::new(),
    }
}

/// The notes of `notes` that `held` does not account for ([`beyond`]), told apart by their text.
pub(crate) fn notes_beyond(notes: Vec<String>, held: Vec<String>) -> Vec<String> {
    beyond(notes, &held, |note| Cow::Borrowed(note))
}

/// The entries of `of` that `held` does not account for, told apart by what `by` reads of each and
/// counted rather than compared as sets: one can stand twice, and the second is still one more.
fn beyond(of: Vec<String>, held: &[String], by: fn(&str) -> Cow<'_, str>) -> Vec<String> {
    let mut left = std::collections::HashMap::new();
    for had in held {
        *left.entry(by(had).into_owned()).or_insert(0_usize) += 1;
    }
    let mut known = |one: &String| match left.get_mut(by(one).as_ref()) {
        Some(n) if *n > 0 => {
            *n -= 1;
            true
        }
        _ => false,
    };
    of.into_iter().filter(|one| !known(one)).collect()
}

/// The notes a write of `key` hands its caller ([`Written::notes`]) and whether the load ignores
/// the key ([`Written::ignored`]): the notes the write introduced ([`introduced_notes`]), then
/// every notice that names the written key as ignored ([`written_key_notes`]), then the tables the
/// load leaves out whole over the written key ([`table_notes`], compared with `doc` without the
/// key), then what the file is left at fault for ([`left_at_fault`]), each once. The second say
/// whether the key is ignored: a note that costs the key's table names a change in what the load
/// reads.
fn write_notes(
    path: &Path,
    existed: bool,
    before: &str,
    doc: &DocumentMut,
    key: &str,
    shape: ConfigShape,
) -> (Vec<String>, bool) {
    let mut notes = introduced_notes(path, before, doc, shape);
    let (carried, ignored) = written_key_notes(path, existed, before, doc, key, shape);
    let costly = without_key(doc, key).map_or_else(Vec::new, |without| {
        notes_beyond(
            table_notes(path, before, doc, shape),
            table_notes(path, before, &without, shape),
        )
    });
    let costly = costly.iter().map(|note| crate::diag::visible(note));
    let left = left_at_fault(path, before, doc, shape);
    for note in carried.into_iter().chain(costly).chain(left) {
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    (notes, ignored)
}

/// The notices of the load that name the key this write wrote as ignored, when it changed nothing
/// else a load reads: the file was there before (`existed`, as the read found it), the tables that
/// hold the key were already in it or are ones a load reads as nothing while bare
/// ([`created_tables_read_as_nothing`]), and `doc` carries a notice for the key that `doc` without
/// the key does not. Such a notice is one of the loader's unknown-key notes ([`unknown_notes`]), or
/// the drop [`super::schema::parse_layer`] gives a value its field does not take
/// ([`drops_beyond`]), labelled with `path` as the load labels it. A drop the file already carried
/// is not refused by the gate ([`validate_layer`]), so a write to that key would otherwise report
/// success over a value the load goes on ignoring; when the key holds a single value ([`held_at`])
/// where the field takes a list, the note also names the array that repairs it
/// ([`a_list_repairs`]). The comparison is with `doc` without the key rather than with `before`, so
/// a key the file already held is named on every write to it and not only on the first. A key under
/// a table the loader does not know at all is named by that table's note on every write
/// ([`notes_above`]), whether the write created the table or found it: nothing under it is read.
/// Each note is returned as [`crate::diag::visible`] writes it.
///
/// The second answer is whether one of them names the key itself, which is then ignored whole. A
/// key can hold tables the load reads beside what it does not: an unknown key inside a `[network]`
/// or a value of the wrong type there is a notice of this write, and the posture is read all the
/// same. So an unknown-key note counts when the key carries it with the tables it holds taken out
/// ([`without_what_it_holds`]), and a drop when its path is the key's.
///
/// Each part is needed. A table the write creates is read even when the key inside it is not, but
/// for one read as nothing while bare: a project's `[network]` replaces the posture of the layer
/// below, an `[app.<name>]` declares an app, and a file that was not there is a project config once
/// trusted. A key that carries no note may still change what the load keeps: the loader drops a
/// whole `contract` for a key it does not know, and says so with no unknown-key note. A key whose
/// table the load drops without it, such as the `tcp` of a `ready`, is read, and a note for another
/// key of that table, which the load gives only once it reads the table, is not the written key's.
/// It holds because each notice named here says that a key is ignored and nothing more: a reporter
/// whose key costs its table more than the key belongs to [`table_notes`], never among them.
fn written_key_notes(
    path: &Path,
    existed: bool,
    before: &str,
    doc: &DocumentMut,
    key: &str,
    shape: ConfigShape,
) -> (Vec<String>, bool) {
    let none = (Vec::new(), false);
    if !existed {
        return none;
    }
    let (Ok(was), Ok(segments)) = (before.parse::<DocumentMut>(), split_key(key)) else {
        return none;
    };
    let Some((_, parents)) = segments.split_last() else {
        return none;
    };
    let above = notes_above(path, before, &was, doc, &segments, shape);
    if !above.is_empty() {
        let above = above.iter().map(|note| crate::diag::visible(note));
        return (above.collect(), true);
    }
    if existing_parent(&was, parents).is_none() && !created_tables_read_as_nothing(&was, parents) {
        return none;
    }
    let Some(without) = without_key(doc, key) else {
        return none;
    };
    if !drops_beyond(&without, doc, shape).is_empty() {
        return none;
    }
    let unknown = |of: &DocumentMut| match (
        unknown_notes(path, before, of, shape),
        unknown_notes(path, before, &without, shape),
    ) {
        (Some(with), Some(bare)) => notes_beyond(with, bare),
        _ => Vec::new(),
    };
    let mut notes = unknown(doc);
    let mut ignored = match without_what_it_holds(doc, key) {
        Some(alone) => !unknown(&alone).is_empty(),
        None => !notes.is_empty(),
    };
    let named = format!("`{}`", super::schema::render_path(&segments));
    for drop in drops_beyond(doc, &without, shape) {
        ignored |= drop.contains(&named);
        notes.push(drop_note(path, doc, key, &drop, shape));
    }
    let notes = notes.iter().map(|note| crate::diag::visible(note));
    (notes.collect(), ignored)
}

/// Whether each table of `parents` that the file did not hold before the write (`was`) is one a
/// load reads as nothing while it holds no key the load reads
/// ([`super::read_as_nothing_when_bare`]): the inline `groups` of a `[network]`, a broker's table,
/// `[open]`, or a `[task]`. What the write created holds the written key alone, so when the load
/// ignores that key, creating the tables changed nothing a load reads, and the key is judged as if
/// they had been there. One that is read whatever it holds, a `[network]` or an `[app.<name>]`, is
/// such a change.
fn created_tables_read_as_nothing(was: &DocumentMut, parents: &[String]) -> bool {
    (1..=parents.len())
        .filter(|&depth| existing_parent(was, &parents[..depth]).is_none())
        .all(|created| super::read_as_nothing_when_bare(&parents[..created]))
}

/// `doc` with `key` taken out, or `None` when a table that would hold it is not there: the file
/// as if the key were written fresh, which is what a write over a key is judged against.
fn without_key(doc: &DocumentMut, key: &str) -> Option<DocumentMut> {
    let segments = split_key(key).ok()?;
    let (leaf, parents) = segments.split_last()?;
    let mut without = doc.clone();
    existing_parent_mut(&mut without, parents)?.remove(leaf);
    Some(without)
}

/// The loader's note for the first table above a key's leaf (`segments`) that it reads nothing of,
/// or nothing when it reads each. One it does not know at all is such a table, whose note is the
/// one `doc` carries with the table emptied and not without it, so a note the table's content
/// raises, or another key's, is not taken for its own: a layer's `[fs]` written into a bundle file
/// is one, whatever it holds. So is one it drops for its type ([`layer_drops`]), a `tasks_max`
/// written as a table: the drop names the one value that is at fault where it can, and the table
/// above it only where no key taken out of the table would have it read. Only a table whose own
/// parents the file held before the write (`was`) counts: a table the write created above it is
/// read, as `[network]` is in a layer, whatever it holds below.
fn notes_above(
    path: &Path,
    before: &str,
    was: &DocumentMut,
    doc: &DocumentMut,
    segments: &[String],
    shape: ConfigShape,
) -> Vec<String> {
    let dropped = layer_drops(doc, shape);
    for depth in 1..segments.len() {
        if existing_parent(was, &segments[..depth - 1]).is_none() {
            break;
        }
        let table = super::schema::render_path(&segments[..depth]);
        if let Some(drop) = dropped.iter().find(|drop| dropped_path(drop) == table) {
            return vec![drop_note(path, doc, &table, drop, shape)];
        }
        let (Some(bare), Some(emptied)) = (without_key(doc, &table), emptied_at(doc, &table))
        else {
            continue;
        };
        if let (Some(with), Some(without)) = (
            unknown_notes(path, before, &emptied, shape),
            unknown_notes(path, before, &bare, shape),
        ) {
            let own = notes_beyond(with, without);
            if !own.is_empty() {
                return own;
            }
        }
    }
    Vec::new()
}

/// `doc` with the item at `key` replaced by an empty table, or `None` when a table that would hold
/// it is not there.
fn emptied_at(doc: &DocumentMut, key: &str) -> Option<DocumentMut> {
    let segments = split_key(key).ok()?;
    let (leaf, parents) = segments.split_last()?;
    let mut emptied = doc.clone();
    existing_parent_mut(&mut emptied, parents)?.insert(
        leaf,
        Item::Value(Value::InlineTable(toml_edit::InlineTable::new())),
    );
    Some(emptied)
}

/// `doc` with the item at `key` emptied ([`emptied_at`]) when it holds tables, each of which has
/// keys of its own for the load to name: a table, or an array of them. `None` when it holds none,
/// and what it holds is the value of the key itself.
fn without_what_it_holds(doc: &DocumentMut, key: &str) -> Option<DocumentMut> {
    let segments = split_key(key).ok()?;
    let (leaf, parents) = segments.split_last()?;
    let item = existing_parent(doc, parents)?.get(leaf)?;
    let holds_tables = item.is_table_like()
        || item.is_array_of_tables()
        || item
            .as_array()
            .is_some_and(|entries| entries.iter().any(Value::is_inline_table));
    holds_tables.then(|| emptied_at(doc, key)).flatten()
}

/// The notes a removal hands its caller ([`Written::notes`]), where `doc` is what it left of
/// `before`, and whether the load ignored what it took out at `key` ([`Written::ignored`]). It
/// introduces a note where what is left is read otherwise: a `contract` whose `cmd` is gone, or the
/// keys of a table another key had the load pass over. The load ignored the key exactly when a
/// write that put it back would be ignored, and an inline `groups` or `bundle` table whatever it
/// held, since the load leaves those out whole ([`super::is_table_left_out_whole`]).
fn removal_notes(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    key: &str,
    shape: ConfigShape,
) -> (Vec<String>, bool) {
    let mut notes = introduced_notes(path, before, doc, shape);
    let unread = split_key(key).is_ok_and(|segments| super::is_table_left_out_whole(&segments));
    let ignored = unread
        || before
            .parse::<DocumentMut>()
            .is_ok_and(|was| written_key_notes(path, true, &doc.to_string(), &was, key, shape).1);
    notes.extend(left_at_fault(path, before, doc, shape));
    (notes, ignored)
}

/// The drops `doc` gives beyond those `without` does ([`layer_drops`]), compared by the key path
/// each names ([`dropped_path`]): the line a drop names moves when a key above it goes.
fn drops_beyond(doc: &DocumentMut, without: &DocumentMut, shape: ConfigShape) -> Vec<String> {
    let held = layer_drops(without, shape);
    beyond(layer_drops(doc, shape), &held, |drop| {
        Cow::Borrowed(dropped_path(drop))
    })
}

/// The note of `drop`, one the load gives `doc` for the value at `key`, labelled with `path`: with
/// the array that repairs it when the key holds a single value ([`held_at`]) where the field takes
/// a list ([`a_list_repairs`]).
fn drop_note(path: &Path, doc: &DocumentMut, key: &str, drop: &str, shape: ConfigShape) -> String {
    let file = crate::diag::visible_path(path);
    if held_at(doc, key) == Some(NotList::Value) && a_list_repairs(&doc.to_string(), key, shape) {
        let repair = ManageError::NotAList(key.to_string(), NotList::ValueOfAList);
        return format!("{file}: {drop} — {repair}");
    }
    format!("{file}: {drop}")
}

/// The notes of the values `doc` holds that the load drops for their type and that the edit from
/// `before` brought: a drop `before` did not give, or one over another value than it held at that
/// key, which the edit changed for one no better. A value left as it was is not named again,
/// whatever line it now sits on. A `before` that does not read had no load to name its drops, so
/// each of `doc` is named.
fn introduced_drops(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    shape: ConfigShape,
) -> Vec<String> {
    let was = before.parse::<DocumentMut>().unwrap_or_default();
    let value_at = |doc: &DocumentMut, key: &str| {
        let segments = split_key(key).ok()?;
        let (leaf, parents) = segments.split_last()?;
        let held = existing_parent(doc, parents)?.get(leaf)?;
        Some(held.to_string().trim().to_string())
    };
    let held = layer_drops(&was, shape);
    layer_drops(doc, shape)
        .iter()
        .filter(|drop| {
            let key = dropped_path(drop);
            !held.iter().any(|had| dropped_path(had) == key)
                || value_at(doc, key) != value_at(&was, key)
        })
        .map(|drop| drop_note(path, doc, dropped_path(drop), drop, shape))
        .map(|note| crate::diag::visible(&note))
        .collect()
}

/// Whether the value at `key` in `doc` is one the load drops, a drop [`drops_beyond`] the file
/// without the key does not have.
fn key_is_dropped(doc: &DocumentMut, key: &str, shape: ConfigShape) -> bool {
    without_key(doc, key).is_some_and(|without| !drops_beyond(doc, &without, shape).is_empty())
}

/// One try of an edit that [`validate_layer`] turned down: the refusal, and whether the document
/// read ([`read_layer`]), in which case a rule turned down a value whose type was right.
struct Refused {
    detail: String,
    read: bool,
}

impl Refused {
    /// The refusal `detail` of `doc`, with whether `doc` read.
    fn of(before: &str, doc: &DocumentMut, shape: ConfigShape, detail: String) -> Self {
        let read = read_layer(before, doc, shape).is_ok();
        Self { detail, read }
    }
}

/// What a refusal is named by in a note about the same fault, any one of them naming it: its first
/// line, without the key it is led by ([`split_fault`]), up to the parenthesis or the dash that
/// opens its explanation, which the loader words its own way. A rule the gate refuses
/// ([`admit_egress_rule`]) is quoted ahead of the reason its parser gave, and the loader's note of
/// the same entry leads with words of its own, so the reason is a mark too, and so is the entry as
/// the loader quotes it, in backticks. The loader's note of a fault and the gate's refusal of it
/// are worded from one reading of one file, and share at least one of these.
fn fault_marks(refusal: &str) -> Vec<String> {
    let upto = |line: &str, mark: &str| line.split(mark).next().unwrap_or(line).to_string();
    let head = |line: &str| upto(&upto(line, " ("), " — ").trim().to_string();
    let line = refusal.lines().next().unwrap_or_default();
    let line = split_fault(line).map_or(line, |(_, why)| why);
    let mut marks = vec![head(line)];
    if let Some((rule, reason)) = quoted_rule(line) {
        marks.push(head(reason));
        marks.push(format!("`{rule}`"));
    }
    marks.retain(|mark| !mark.is_empty());
    marks
}

/// The rule and the reason of a refusal [`admit_egress_rule`] gives, `invalid rule "<rule>":
/// <reason>` or `invalid group reference "<rule>": <reason>`, the rule as it is quoted there.
fn quoted_rule(line: &str) -> Option<(&str, &str)> {
    let quoted = line
        .strip_prefix("invalid rule \"")
        .or_else(|| line.strip_prefix("invalid group reference \""))?;
    let mut escaped = false;
    for (at, c) in quoted.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => return Some((&quoted[..at], quoted[at + 1..].strip_prefix(": ")?)),
            _ => escaped = false,
        }
    }
    None
}

/// The value a refusal names as at fault, when the parser names one: its path, without the line,
/// which moves with any edit above it.
fn named_fault(refusal: &str) -> Option<&str> {
    refusal
        .split_once("the value at `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(path, _)| path)
}

/// The path of the value a refusal of [`read_layer`] is about, when it names one: the one the
/// parser's search found ([`named_fault`]), or the head of a drop's refusal ([`dropped_fault`]).
fn unread_value(refusal: &str) -> Option<&str> {
    named_fault(refusal).or_else(|| {
        let (path, why) = refusal.strip_prefix('`')?.split_once('`')?;
        super::schema::is_drop_reason(why).then_some(path)
    })
}

/// The line the parser quotes as at fault with its reason, when it names no value: without the
/// number the line is given by, which moves with any edit above it, nor the margin as wide as it.
fn quoted_fault(refusal: &str) -> Option<String> {
    let (_, quoted) = refusal.split_once(" |\n")?;
    let (_, quoted) = quoted.split_once(" | ")?;
    let (line, caret) = quoted.split_once('\n')?;
    let (_, reason) = caret.split_once('\n')?;
    Some(format!("{line}\n{reason}"))
}

/// What a refusal is about, to tell an edit that met the refusal its file already carried from one
/// that brought its own: the value that does not read ([`unread_value`]), the line the parser
/// quotes with its reason ([`quoted_fault`]), or else the whole refusal.
fn fault_of(refusal: &str) -> Cow<'_, str> {
    match unread_value(refusal) {
        Some(path) => Cow::Borrowed(path),
        None => quoted_fault(refusal).map_or(Cow::Borrowed(refusal), Cow::Owned),
    }
}

/// Whether the value at `fault` is the one at `key`, which an edit wrote: the edit's own value
/// then, whatever the file held there before.
fn at_key(fault: &str, key: &str) -> bool {
    split_key(key).is_ok_and(|segments| super::schema::render_path(&segments) == fault)
}

/// The commands a file refused as it stands is repaired with, whichever key is at fault: the
/// refusal of a write to it ([`ManageError::LayerRefused`]) and the note `sbx config edit` gives
/// it ([`edit_notes`]) name the same two.
const REPAIR_AS_IT_STANDS: &str =
    "`sbx config unset <key>` takes the value at fault out, and `sbx config edit` changes it";

/// [`REPAIR_AS_IT_STANDS`], or the one command that repairs a file refused for how much it holds
/// ([`super::ceiling::refuses_for`]): no one value is at fault there, and taking a key out is a
/// write refused for the same reason unless it brings the file back under the bound by itself.
fn repair_as_it_stands(detail: &str) -> &'static str {
    match super::ceiling::refuses_for(detail) {
        true => "`sbx config edit` changes it",
        false => REPAIR_AS_IT_STANDS,
    }
}

/// What is said of the file at `path`, just written whole, that the gate refuses for `detail`.
fn refused_as_it_stands(path: &Path, detail: &str) -> String {
    format!(
        "{} is refused as it stands ({detail}): a write that repairs nothing in it is refused; \
         {}",
        crate::diag::visible_path(path),
        repair_as_it_stands(detail)
    )
}

/// What an import notes of the file it installed at `path`, one of `apps/`, `bundles/` or
/// `net-groups/`, holding `installed`: the fault a key-writing verb would refuse the file for
/// ([`validate_layer`]), which a launch drops or stops on, or, for a file it would write to, every
/// note the load prints of it ([`load_notes`]). An import copies the bytes verbatim and refuses
/// only a file of another kind, so nothing else says it of a file its user did not write. A group's
/// fault is one of its entries, each shown with its reason by the verb the note names. A profile's
/// ignored `contract` is left to the posture the import prints ([`super::validate_profile`]), and
/// the imports of the two other kinds refuse a file that has one.
///
/// The refusal among `stops`, those of the launches the file stops, that states the fault named
/// ([`fault_marks`]) is taken out when the note says as much of it: that a launch stops, with the
/// key and the commands that repair it. Only one is, as two entries of a file can be refused for
/// the same reason.
pub(crate) fn import_notes(path: &Path, installed: &[u8], stops: &mut Vec<String>) -> Vec<String> {
    let shape = super::load::config_shape(path);
    let Ok(text) = std::str::from_utf8(installed) else {
        return Vec::new();
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return Vec::new();
    };
    match validate_layer(text, &doc, shape) {
        Ok(()) => {
            let untold = without_key(&doc, "contract").unwrap_or(doc);
            let notes = load_notes(path, text, &untold, shape);
            let notes = notes.unwrap_or_default();
            notes.iter().map(|n| crate::diag::visible(n)).collect()
        }
        Err(_) if shape == ConfigShape::Group => {
            let name = crate::diag::visible(&super::load::entry_stem(path));
            vec![format!(
                "some entries will not resolve in `{name}` — inspect with `sbx net groups {name}`"
            )]
        }
        Err(detail) => {
            let marks = fault_marks(&detail);
            let states = |stop: &String| marks.iter().any(|mark| stop.contains(mark.as_str()));
            let stopping = ["a launch stops", "a launch would stop"];
            if stopping.iter().any(|says| detail.contains(says))
                && let Some(at) = stops.iter().position(states)
            {
                stops.remove(at);
            }
            vec![refused_as_it_stands(path, &detail)]
        }
    }
}

/// What `sbx config edit` notes of the file an editor left at `path`, holding `saved` where it held
/// `before`: what a key-writing verb would say of it, so a file saved by hand is held to what `set`
/// says of a file rather than to nothing.
///
/// A file that does not read, or that the gate refuses ([`validate_layer`]), is named as refused as
/// it stands, with the commands that repair it ([`REPAIR_AS_IT_STANDS`]), for one of its faults.
/// The first the edit brought is named, unless one of the `launch` notes, those of the refusals a
/// launch now stops on, names it already ([`fault_marks`]); failing that, the first the file held
/// before the edit, which is named on every edit, as every write that repairs nothing is refused
/// for it. A note among `launch` that names only faults the file held is taken out: the launch
/// stopped on them before the edit too, and its note reads as new only for the line the edit moved
/// one to. A file the gate admits gets the notes of the keys the edit introduced that the load
/// ignores ([`introduced_notes`]), and of the values it brought that the load drops for their type
/// ([`introduced_drops`]); what the file already held is not named again. None of this refuses the
/// edit: the editor is the way such a file is repaired, so what it saved stands.
pub(crate) fn edit_notes(
    path: &Path,
    before: &str,
    saved: &[u8],
    launch: &mut Vec<String>,
) -> Vec<String> {
    let shape = super::load::config_shape(path);
    let was = before.parse::<DocumentMut>().ok();
    let read = std::str::from_utf8(saved)
        .map_err(|_| "not UTF-8 text".to_string())
        .and_then(|text| {
            text.parse::<DocumentMut>()
                .map(|doc| (text, doc))
                .map_err(|e| crate::diag::visible_lines(&e.to_string()))
        });
    // Each fault, with whether the edit brought it.
    let faults: Vec<(String, bool)> = match &read {
        Ok((text, doc)) => {
            let faults = layer_faults(text, doc, shape);
            let was = was.map_or_else(Vec::new, |was| layer_faults(before, &was, shape));
            let brought = faults_beyond(&faults, &was);
            let held = faults_beyond(&faults, &brought);
            let held = held.into_iter().map(|fault| (fault, false));
            let brought = brought.into_iter().map(|fault| (fault, true));
            brought.chain(held).collect()
        }
        Err(e) => vec![(e.clone(), was.is_some())],
    };
    let names = |note: &String, fault: &str| {
        let marks = fault_marks(fault);
        marks.iter().any(|mark| note.contains(mark.as_str()))
    };
    let of = |note: &String, side: bool| {
        let mut side = faults.iter().filter(|(_, brought)| *brought == side);
        side.any(|(fault, _)| names(note, fault))
    };
    launch.retain(|note| of(note, true) || !of(note, false));
    let untold = faults
        .iter()
        .find(|(fault, brought)| !brought || !launch.iter().any(|note| names(note, fault)));
    match (read, untold) {
        (Ok((_, doc)), None) if faults.is_empty() => {
            let mut notes = introduced_notes(path, before, &doc, shape);
            notes.extend(introduced_drops(path, before, &doc, shape));
            notes
        }
        (Ok(_), Some((fault, _))) => vec![refused_as_it_stands(path, fault)],
        (Err(e), Some(_)) => {
            let parse = ManageError::Parse(path.to_path_buf(), e).to_string();
            vec![format!(
                "{}; every write to it stops until `sbx config edit` repairs it",
                parse.trim_end()
            )]
        }
        (_, None) => Vec::new(),
    }
}

/// The refusal of an edit at `key`, worded by what is at fault, from its `first` try and the one it
/// was `retried` as, if any. When either met the refusal `before` already carried, about a value
/// other than the one at `key`, the edit is not what the refusal is about: it quotes the file as it
/// stands and names neither the key nor a type ([`ManageError::LayerRefused`]). Otherwise a first
/// try whose document read is reported, a rule having turned down a value whose type was right,
/// which the string a value is retried as would only trade for a type error; failing that, the
/// retry. `retry` stands, except that a refusal whose document read, or for a field a table lacks,
/// sends nowhere to check a type ([`Retry::Named`]).
fn edit_refusal(
    key: &str,
    before: &str,
    shape: ConfigShape,
    first: Refused,
    retried: Option<Refused>,
    retry: Retry,
) -> ManageError {
    let refused_before = before
        .parse::<DocumentMut>()
        .ok()
        .and_then(|was| validate_layer(before, &was, shape).err());
    if let Some(held) = refused_before
        && !named_fault(&held).is_some_and(|at| at_key(at, key))
        && std::iter::once(&first)
            .chain(&retried)
            .any(|tried| fault_of(&tried.detail) == fault_of(&held))
    {
        return ManageError::LayerRefused(held);
    }
    let Refused { detail, read } = match retried {
        Some(second) if !first.read => second,
        _ => first,
    };
    let retry = match retry {
        Retry::Edit if read || super::schema::names_a_missing_field(&detail) => Retry::Named,
        retry => retry,
    };
    // The refusal leads with the key, so a reason led by the same one does not repeat it.
    let detail = match split_fault(&detail) {
        Some((at, why)) if at_key(at, key) => why.to_string(),
        _ => detail,
    };
    ManageError::InvalidValue(key.to_string(), detail, retry)
}

/// [`edit_refusal`] for an edit refused over `doc` as it stands, sending to the editor when its
/// type is at fault: every writer but the two that try a value twice, `set` and `add`.
fn refusal_of(
    path: &Path,
    before: &str,
    doc: &DocumentMut,
    key: &str,
    detail: String,
) -> ManageError {
    let shape = super::load::config_shape(path);
    let tried = Refused::of(before, doc, shape, detail);
    edit_refusal(key, before, shape, tried, None, Retry::Edit)
}

/// The values only an app has that the resolver reads out of a fixed set or by a fixed form, each
/// held to the resolver's own reading of it, for an inline app and for a profile: its `home_scope`,
/// and the verbs of its `default_methods`, written in the table at `at`. [`known_value_faults`]
/// holds the values an app shares with a config.
///
/// A profile is read by the loader as one app, whole or not at all ([`super::schema::parse_app`]),
/// where the rest of [`validate_layer`] reads a config layer. A field only an app has (`cmd`,
/// `contract`, `use`) means nothing to that reading, so a value of the wrong shape in one would be
/// written and the loader would then drop the whole profile, the app with it: [`read_layer`] reads
/// the profile as `app` first.
fn app_value_faults(at: &[&str], app: &super::schema::RawApp) -> Vec<String> {
    let scope = dropped_by(|dropped| {
        if let Some(scope) = app.home_scope.as_deref() {
            let _ = super::validate::validate_home_scope(dropped, "", scope);
        }
    });
    let verbs = app.network.as_ref();
    let verbs = verbs.and_then(super::network_default_methods_of).cloned();
    let methods = dropped_by(|dropped| {
        let _ = super::apps::resolve_app_default_methods(dropped, "", verbs);
    });
    let mut faults = under_key(at, &["home_scope"], scope);
    faults.extend(under_key(at, &["network", "default_methods"], methods));
    faults
}

/// Whether `name` is written as a bare TOML key, without quotes.
fn is_bare_key(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `segments` as a key the config verbs read, each segment that is not a bare key in quotes.
fn key_path(segments: &[&str]) -> String {
    segments
        .iter()
        .map(|s| {
            if is_bare_key(s) {
                (*s).to_string()
            } else {
                format!("\"{s}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// A table of secrets, by the key path that addresses it.
type SecretTable<'a> = (Vec<&'a str>, Secrets<'a>);

/// What a [`SecretTable`] holds.
enum Secrets<'a> {
    /// Host secrets, keyed by host: a `[secret]` section or a task's `inject`.
    Hosts(&'a BTreeMap<String, super::schema::RawHostSecrets>),
    /// A task's credentials, keyed by the variable each is injected as.
    Credentials(&'a BTreeMap<String, super::schema::RawTaskSecret>),
}

/// What a config layer, an app and a bundle all declare for what runs: its environment, its
/// packages with the tables beside them, and the bindings its secrets are found by.
struct Supply<'a> {
    env: &'a BTreeMap<String, String>,
    packages: &'a BTreeMap<String, String>,
    accepts_fresh_releases: &'a [String],
    flakes: &'a BTreeMap<String, super::schema::RawInlineFlake>,
    prebuilt: super::tools::PrebuiltTables<'a>,
    secret: Option<&'a super::schema::RawSecretSection>,
}

/// The [`Supply`] of `$raw`, a layer, an app or a bundle: the three spell every field alike.
macro_rules! supply {
    ($raw:expr) => {
        Supply {
            env: &$raw.env,
            packages: &$raw.packages,
            accepts_fresh_releases: &$raw.accepts_fresh_releases,
            flakes: &$raw.flakes,
            prebuilt: super::tools::prebuilt_tables!($raw),
            secret: $raw.secret.as_ref(),
        }
    };
}
use supply;

/// The fields a config layer and each of its apps both hold, at the key path of the table they are
/// written in. The loader reads those of each through the same functions, so the gate walks every
/// [`Place`] of a file ([`places`]) and names the one a fault is in.
struct Place<'a> {
    at: Vec<&'a str>,
    network: Option<&'a super::schema::NetworkField>,
    proc: Option<&'a super::schema::ProcField>,
    gui: Option<&'a str>,
    notify: Option<&'a super::schema::NotifyField>,
    limits: Option<&'a super::schema::RawLimits>,
    fs: Option<&'a super::schema::RawFs>,
    seccomp: Option<&'a super::schema::RawSeccomp>,
    devices: Option<&'a super::schema::RawDevices>,
    ssh_agent: Option<&'a super::schema::RawSshAgent>,
    forward: &'a [super::schema::RawForward],
    binds: &'a [super::schema::RawBind],
    supply: Supply<'a>,
    open: &'a BTreeMap<String, super::schema::RawOpen>,
    service: &'a BTreeMap<String, super::schema::RawService>,
    secret: Option<&'a super::schema::RawSecretSection>,
    task: Option<&'a super::schema::RawTaskSection>,
}

/// The [`Place`] of `$raw`, a layer or an app, at the key path `$at`: the two spell every field
/// alike.
macro_rules! place {
    ($at:expr, $raw:expr) => {
        Place {
            at: $at,
            network: $raw.network.as_ref(),
            proc: $raw.proc.as_ref(),
            gui: $raw.gui.as_deref(),
            notify: $raw.notify.as_ref(),
            limits: $raw.limits.as_ref(),
            fs: $raw.fs.as_ref(),
            seccomp: $raw.seccomp.as_ref(),
            devices: $raw.devices.as_ref(),
            ssh_agent: $raw.ssh_agent.as_ref(),
            forward: $raw.forward.as_deref().unwrap_or_default(),
            binds: &$raw.binds,
            supply: supply!($raw),
            open: &$raw.open,
            service: &$raw.service,
            secret: $raw.secret.as_ref(),
            task: $raw.task.as_ref(),
        }
    };
}

/// Every [`Place`] of a parsed layer: its top level, then each app.
fn places(raw: &super::schema::RawConfig) -> Vec<Place<'_>> {
    let apps = raw.app.iter();
    std::iter::once(place!(Vec::new(), raw))
        .chain(apps.map(|(name, app)| place!(vec!["app", name.as_str()], app)))
        .collect()
}

/// Every table of secrets a parsed layer holds, by the key path that addresses it: the `[secret]`
/// section, and each task's `inject` and `secret`, in every [`Place`].
fn secret_tables(raw: &super::schema::RawConfig) -> Vec<SecretTable<'_>> {
    let mut out = Vec::new();
    for place in places(raw) {
        let at = place.at.as_slice();
        if let Some(section) = place.secret {
            out.push(([at, &["secret"]].concat(), Secrets::Hosts(&section.hosts)));
        }
        for (name, task) in place.task.iter().flat_map(|t| &t.tasks) {
            let path = [at, &["task", name.as_str(), "inject"]].concat();
            out.push((path, Secrets::Hosts(&task.inject)));
            let path = [at, &["task", name.as_str(), "secret"]].concat();
            out.push((path, Secrets::Credentials(&task.secret)));
        }
    }
    out
}

/// Every task's two output dispositions and two ceilings, held to the loader's own reading of them
/// ([`super::tasks::value_faults`]): `stdout` and `stderr` to the two dispositions, `timeout` and
/// `max_output` to a positive duration and size; and its `spawn` and `[exec.<program>]` sections
/// ([`super::tasks::exec_faults`]), which are refused together since each is read by the others;
/// and the rest of its fields, each read alone ([`super::tasks::own_faults`]). The loader drops the
/// whole task over one that fails, so the refusal says so. That of a parameter `before` held, left
/// with both bounds or neither, names the command that takes it out. The `[task.defaults]` ceilings
/// are held the same way ([`super::tasks::defaults_faults`]) where the loader reads them, at the
/// top level of a file read as a layer: there it ignores one that fails for the ceiling inherited
/// from below, and an app's, a bundle's or a profile's `[task.defaults]` it does not read at all.
fn task_value_faults(
    raw: &super::schema::RawConfig,
    read: &ReadAs,
    before: Option<&DocumentMut>,
) -> Vec<String> {
    let mut faults = Vec::new();
    for place in places(raw) {
        for (name, task) in place.task.iter().flat_map(|t| &t.tasks) {
            let path = [place.at.as_slice(), &["task", name.as_str()]].concat();
            for (field, why) in super::tasks::value_faults(task) {
                let path = [path.as_slice(), &[field]].concat();
                faults.push(format!(
                    "`{}`: {why} — {TASK_VALUE_DROPPED}",
                    key_path(&path)
                ));
            }
            let label = key_path(&path);
            for why in super::tasks::exec_faults(task) {
                let why = why.trim_end_matches('.');
                faults.push(format!("`{label}`: {why} — {TASK_VALUE_DROPPED}"));
            }
            for (key, why) in super::tasks::own_faults(name, task) {
                let path = [path.as_slice(), &key].concat();
                let label = key_path(&path);
                // Either key of a bound is refused while the other stands or is gone, so the way
                // from one to the other is through a parameter the file no longer holds.
                let held = before.is_some_and(|b| table_at(b, &path).is_some());
                let anew = match key[..] {
                    ["params", param]
                        if held && !super::tasks::has_one_bound(&task.params[param]) =>
                    {
                        let whole = command_key(&label, "");
                        format!(
                            "; to bound it another way, take the parameter out first with `sbx \
                             config unset {whole}`"
                        )
                    }
                    _ => String::new(),
                };
                faults.push(format!("`{label}`: {why} — {TASK_VALUE_DROPPED}{anew}"));
            }
        }
    }
    if matches!(read, ReadAs::Layer)
        && let Some(defaults) = raw.task.as_ref().and_then(|t| t.defaults.as_ref())
    {
        for (field, why) in super::tasks::defaults_faults(defaults) {
            faults.push(format!(
                "`task.defaults.{field}`: {why} — {TASK_DEFAULT_IGNORED}"
            ));
        }
    }
    faults
}

/// Every host secret of a parsed layer ([`secret_tables`]) held to the one source form the
/// loader reads it by ([`super::secrets::source_form`]), a `from` to the checks of it the file
/// alone answers ([`super::secrets::from_faults`]): at least one ref, each with a scheme, and the
/// locator of a built-in one, and the rest of the entry to those it answers by itself
/// ([`super::secrets::host_secret_faults`]): its host, its header, its type and the others. The
/// loader drops an entry that fails one, warning about a file the writer was just told had been
/// written, and the credential is never sent. The rest of what the loader checks is not read here:
/// a terse `key`, like a `header` or a `type` left out, is answered by the `[secret.defaults]` a
/// project's file inherits from the global one, and a scheme no built-in resolver claims, or a
/// signer, by the installed plugins.
///
/// Every task credential is held to the loader's own reading of it
/// ([`super::tasks::credential_faults`]): its name, its `encode`, and the same source form and
/// refs. The loader drops the whole task over one that fails, so the refusal says so.
///
/// The usual way to reach a host with no source is an unquoted host: it splits on its dots, so
/// `secret.api.example.com.from` declares the host `api` with a table `example` in it, and the
/// source lands in that table. The refusal then names the command that sets the quoted key, read
/// off `doc`, and when `before` already held the misplaced table, the one that takes it out first:
/// the quoted key alone would leave it in place and meet the same refusal.
fn secret_source_faults(
    raw: &super::schema::RawConfig,
    doc: &DocumentMut,
    before: Option<&DocumentMut>,
) -> Vec<String> {
    let mut faults = Vec::new();
    for (prefix, table) in secret_tables(raw) {
        let hosts = match table {
            Secrets::Hosts(hosts) => hosts,
            Secrets::Credentials(credentials) => {
                for (var, secret) in credentials {
                    let label = key_path(&[prefix.as_slice(), &[var.as_str()]].concat());
                    for why in super::tasks::credential_faults(var, secret) {
                        faults.push(format!("`{label}`: {why} — {TASK_DROPPED}"));
                    }
                }
                continue;
            }
        };
        for (host, entry) in hosts {
            let entries = match entry {
                super::schema::RawHostSecrets::One(one) => std::slice::from_ref(one),
                super::schema::RawHostSecrets::Many(many) => many.as_slice(),
            };
            for secret in entries {
                let mut path = prefix.clone();
                path.push(host);
                if let Err(missing) = super::secrets::source_form(secret) {
                    let held = before.is_some_and(|b| table_at(b, &path).is_some());
                    faults.push(unsourced_secret(doc, &path, missing, held));
                }
                let label = key_path(&path);
                let dropped = match prefix.last() {
                    Some(&"inject") => TASK_DROPPED,
                    _ => SECRET_DROPPED,
                };
                let faults_of = |from| super::secrets::from_faults(from, "from");
                for why in secret.from.iter().flat_map(faults_of) {
                    faults.push(format!("`{label}.from`: {why} — {dropped}"));
                }
                for why in super::secrets::host_secret_faults(host, secret) {
                    faults.push(format!("`{label}`: {why} — {dropped}"));
                }
            }
        }
    }
    faults
}

/// What the loader does with a credential of a task the gate refuses, one of its `secret` or of its
/// `inject`, said in every such refusal: the task goes with it, its command and every other
/// credential.
const TASK_DROPPED: &str = "the loader would drop the whole task, not only this credential";

/// What the loader does with a task whose value the gate refuses, said in every such refusal.
const TASK_VALUE_DROPPED: &str = "the loader would drop the whole task, not only this value";

/// What the loader does with a `[task.defaults]` ceiling the gate refuses, said in every such
/// refusal.
const TASK_DEFAULT_IGNORED: &str =
    "the loader would ignore it and keep the ceiling inherited from below";

/// What the loader does with a host secret the gate refuses, said in every such refusal.
const SECRET_DROPPED: &str = "the loader would drop it, and the credential never be sent";

/// The table `path` addresses in `doc`, if every segment of it is one.
fn table_at<'a>(doc: &'a DocumentMut, path: &[&str]) -> Option<&'a dyn TableLike> {
    let mut table: &dyn TableLike = doc.as_table();
    for segment in path {
        table = table.get(segment)?.as_table_like()?;
    }
    Some(table)
}

/// The refusal of the host secret at `path`, which names no usable source form. A host with no
/// source whose table holds one further down is an unquoted host split on its dots, so the refusal
/// names the command that sets the quoted key declaring the host meant, after the one that takes
/// the misplaced table out when the file already `held` it. Each is a whole command, written as a
/// shell reads it back ([`command_key`]): the quotes of a key given on its own are lost to a shell,
/// and the host splits on its dots again.
fn unsourced_secret(
    doc: &DocumentMut,
    path: &[&str],
    missing: super::secrets::NoSourceForm,
    held: bool,
) -> String {
    let label = key_path(path);
    let dropped = SECRET_DROPPED;
    if missing == super::secrets::NoSourceForm::Neither
        && let Some((below, field)) = table_at(doc, path).and_then(nested_source)
    {
        let (parents, host) = path.split_at(path.len() - 1);
        let meant = host
            .iter()
            .chain(&below)
            .copied()
            .collect::<Vec<_>>()
            .join(".");
        let mut fixed = parents.to_vec();
        fixed.push(&meant);
        return format!(
            "`{label}` names no source of its own, so {dropped}: an unquoted host splits on its \
             dots, and the `{field}` went into the table `{inner}` under it. A host with a dot is \
             one quoted key segment: {first}`sbx config set {fixed} <value>`",
            inner = key_path(&below),
            fixed = command_key(&format!("{}.{field}", key_path(&fixed)), ""),
            first = if held {
                format!("`sbx config unset {}`, then ", command_key(&label, ""))
            } else {
                String::new()
            },
        );
    }
    match missing {
        super::secrets::NoSourceForm::Neither => format!(
            "`{label}`: {why} — {dropped}; set its source first, or take it out whole with `sbx \
             config unset {whole}`",
            why = missing.why(),
            whole = command_key(&label, "")
        ),
        super::secrets::NoSourceForm::Both => {
            format!("`{label}`: {why} — {dropped}", why = missing.why())
        }
    }
}

/// The first table under `host` that holds a `from` or a `key`, by the names leading to it, with
/// the field it holds. The walk is iterative: the document may be one the cage wrote, nested to any
/// depth.
fn nested_source(host: &dyn TableLike) -> Option<(Vec<&str>, &'static str)> {
    let mut pending: Vec<(&dyn TableLike, Vec<&str>)> = vec![(host, Vec::new())];
    while let Some((table, names)) = pending.pop() {
        for (name, item) in table.iter() {
            let Some(inner) = item.as_table_like() else {
                continue;
            };
            let mut below = names.clone();
            below.push(name);
            if let Some(field) = ["from", "key"].into_iter().find(|f| inner.get(f).is_some()) {
                return Some((below, field));
            }
            pending.push((inner, below));
        }
    }
    None
}

/// The egress lists a `[network]` table and a bundle file share, each held to the resolver that
/// reads it: the `allow`, `deny` and `mute` rules in their own slot ([`admit_egress_rule`]), and
/// the `shared_credential` groups ([`super::parse_shared_credential`]), one of which it refuses
/// leaves the tripwire with the per-host exemption it had. Each is silent once written, and a
/// value the writer was told had been set.
fn egress_list_faults(
    at: &[&str],
    [allow, deny, mute]: [&[String]; 3],
    shared_credential: &[Vec<String>],
) -> Vec<String> {
    let mut faults = Vec::new();
    for (key, slot, entries) in [
        ("allow", crate::allowlist::Slot::Allow, allow),
        ("deny", crate::allowlist::Slot::Deny, deny),
        ("mute", crate::allowlist::Slot::Mute, mute),
    ] {
        let refused = entries.iter().filter_map(|entry| {
            let why = admit_egress_rule(entry, slot).err()?;
            Some(rule_left_out(&why, slot))
        });
        faults.extend(under_key(at, &[key], refused.collect()));
    }
    let groups = dropped_by(|dropped| {
        super::parse_shared_credential(
            dropped,
            "",
            &super::load::FoldOrigin::NONE,
            shared_credential.to_vec(),
        );
    });
    faults.extend(under_key(at, &["shared_credential"], groups));
    faults
}

/// The refusal of a rule the loader would leave out of the list of `slot` for `why`: a launch stops
/// on a `deny` left out ([`super::deny_left_out`]), where one of another list is only dropped.
fn rule_left_out(why: &str, slot: crate::allowlist::Slot) -> String {
    match slot {
        crate::allowlist::Slot::Deny => {
            format!("{why} — {}", super::deny_left_out(super::A_LAUNCH_STOPS))
        }
        _ => format!("{why} — it would be dropped at load, and the rule never applied"),
    }
}

/// A group file's entries, each held to the rule the loader reads it by ([`super::group_rule`]):
/// a group is built before any list references it, so every entry is read as a destination to
/// open, and a nested `@reference` is refused rather than admitted on its name as a list's is.
fn group_entry_faults(group: &super::schema::RawGroupFile) -> Vec<String> {
    let refused = group.entries.iter().filter_map(|entry| {
        let why = super::group_rule(entry).err()?;
        Some(rule_left_out(&why, crate::allowlist::Slot::Allow))
    });
    under_key(&[], &["entries"], refused.collect())
}

/// Every name of an `accepts_fresh_releases` list, a layer's, an app's or a bundle's, held to the
/// resolver's own reading of it ([`super::apply_fresh_releases`]), which drops one no package can
/// carry.
fn fresh_release_faults(at: &[&str], names: &[String]) -> Vec<String> {
    let dropped = dropped_by(|dropped| {
        let trusted = crate::trust::TrustState::Trusted;
        let written = &super::load::FoldOrigin::NONE;
        let names = names.to_vec();
        super::apply_fresh_releases(&mut Vec::new(), dropped, "", written, names, trusted);
    });
    under_key(at, &["accepts_fresh_releases"], dropped)
}

/// The entries of the `[packages]` of the table at `at`, each held to what the load drops one for
/// ([`super::tools::packages_dropped`]).
fn package_faults(at: &[&str], packages: &BTreeMap<String, String>) -> Vec<String> {
    let held = alone(packages).flat_map(|(name, package)| {
        let dropped = super::tools::packages_dropped(&package);
        under_key(at, &["packages", name], dropped_faults(&dropped).collect())
    });
    held.collect()
}

/// The variables of the `[env]` of the table at `at`, each held to what the load drops one for by
/// its name ([`super::apply_env`]).
fn env_faults(at: &[&str], env: &BTreeMap<String, String>) -> Vec<String> {
    let held = alone(env).flat_map(|(name, variable)| {
        let dropped = dropped_by(|dropped| {
            let written = &super::load::FoldOrigin::NONE;
            super::apply_env(&mut Vec::new(), None, dropped, "", written, variable, None);
        });
        under_key(at, &["env", name], dropped)
    });
    held.collect()
}

/// The `[flakes]` tables of the table at `at`, each held to what the load drops one for
/// ([`super::tools::flakes_dropped`]). One dropped for its `attr` alone is led by that key, which
/// repairs it.
fn flake_faults(
    at: &[&str],
    flakes: &BTreeMap<String, super::schema::RawInlineFlake>,
) -> Vec<String> {
    let held = alone(flakes).flat_map(|(name, mut flake)| {
        let dropped = super::tools::flakes_dropped(&flake);
        flake.values_mut().for_each(|flake| flake.attr = None);
        let faults = dropped_faults(&dropped).collect();
        match super::tools::flakes_dropped(&flake).is_empty() {
            true => under_key(at, &["flakes", name, "attr"], faults),
            false => under_key(at, &["flakes", name], faults),
        }
    });
    held.collect()
}

/// The `[<label>.<name>]` tables of the prebuilt backends in the table at `at`, each held to what
/// the load ignores of one ([`super::tools::prebuilt_dropped`]): the whole of it for its name, then
/// each of its fields by itself.
fn prebuilt_faults(at: &[&str], prebuilt: &super::tools::PrebuiltTables<'_>) -> Vec<String> {
    use super::schema::RawResolve;
    let mut faults = Vec::new();
    for (label, name, table) in prebuilt
        .iter()
        .flat_map(|(label, tables)| tables.iter().map(move |(name, table)| (label, name, table)))
    {
        let mut hold = |key: &[&str], held: RawResolve| {
            let held = BTreeMap::from([(name.clone(), held)]);
            let dropped = super::tools::prebuilt_dropped(label, &held);
            let key = [&[*label, name.as_str()], key].concat();
            faults.extend(under_key(at, &key, dropped_faults(&dropped).collect()));
            dropped.is_empty()
        };
        if !hold(&[], RawResolve::default()) {
            continue;
        }
        let RawResolve {
            resolve,
            libs,
            main,
            ..
        } = table.clone();
        let of = RawResolve::default;
        hold(&["resolve"], RawResolve { resolve, ..of() });
        hold(&["libs"], RawResolve { libs, ..of() });
        hold(&["main"], RawResolve { main, ..of() });
    }
    faults
}

/// The `[secret.defaults.resolver.<scheme>]` tables of the table at `at` the load ignores for their
/// scheme ([`super::secrets::bound_elsewhere`]). One no installed plugin claims is left to the
/// load, which reads the plugins.
fn binding_faults(at: &[&str], secret: Option<&super::schema::RawSecretSection>) -> Vec<String> {
    let bound = secret.and_then(|section| section.defaults.as_ref());
    let held = bound.iter().flat_map(|defaults| defaults.resolver.keys());
    held.filter_map(|scheme| {
        let why = dropped_fault(&super::secrets::bound_elsewhere(scheme)?);
        let key = ["secret", "defaults", "resolver", scheme];
        Some(under_key(at, &key, vec![why]))
    })
    .flatten()
    .collect()
}

/// Everything of `supply`, in the table at `at`, that the load drops by its own value.
fn supply_faults(at: &[&str], supply: &Supply<'_>) -> Vec<String> {
    let mut faults = fresh_release_faults(at, supply.accepts_fresh_releases);
    faults.extend(package_faults(at, supply.packages));
    faults.extend(env_faults(at, supply.env));
    faults.extend(flake_faults(at, supply.flakes));
    faults.extend(prebuilt_faults(at, &supply.prebuilt));
    faults.extend(binding_faults(at, supply.secret));
    faults
}

/// The entries of a project's `mise_files` its load ignores by their name
/// ([`crate::trust::usable_mise_files`]). One that leads out of the project through a link is left
/// to the load, which reads the directory.
fn mise_file_faults(names: &[String]) -> Vec<String> {
    let (_, ignored) = crate::trust::usable_mise_files(names);
    let faults = dropped_faults(&ignored).collect();
    under_key(&[], &[crate::trust::MISE_FILES_KEY], faults)
}

/// The entries of the `[open]` and the `[service]` of `place`, each held to what the load drops one
/// for by one of its values alone ([`super::validate::open_dropped`],
/// [`super::validate::service_dropped`]).
fn handler_faults(place: &Place<'_>) -> Vec<String> {
    let at = place.at.as_slice();
    let open = alone(place.open).flat_map(|(name, entry)| {
        let dropped = super::validate::open_dropped(&entry);
        under_key(at, &["open", name], dropped_faults(&dropped).collect())
    });
    let service = alone(place.service).flat_map(|(name, entry)| {
        let dropped = super::validate::service_dropped(&entry);
        under_key(at, &["service", name], dropped_faults(&dropped).collect())
    });
    open.chain(service).collect()
}

/// Each entry of `table` as a table of its own, beside its name: a reader of a whole table then
/// says what it makes of that one.
fn alone<V: Clone>(
    table: &BTreeMap<String, V>,
) -> impl Iterator<Item = (&str, BTreeMap<String, V>)> {
    table.iter().map(|(name, entry)| {
        (
            name.as_str(),
            BTreeMap::from([(name.clone(), entry.clone())]),
        )
    })
}

/// Each entry of the lists of `place` held to the rule the resolver reads it by, the half of
/// [`validate_layer`] that walks the lists. It builds its refusals as they read; the caller escapes
/// what they quote.
fn entry_faults(place: &Place<'_>) -> Vec<String> {
    let at = place.at.as_slice();
    // The rule lists. `sbx net allow` and `sbx proc allow` admit a rule against the resolver's own
    // grammar before writing it; `sbx config set network.allow '[…]'` writes the same list in one
    // go, so it is held to the same grammar here. Admitted unread, `"*"`, an uncompilable `re:[` or
    // a control byte would be written, reported as set, blessed by `--trust`, and then dropped at
    // load with a warning about a file the user had just been told was written.
    let mut faults = match place.network {
        Some(super::schema::NetworkField::Table(t)) => egress_list_faults(
            &[at, &["network"]].concat(),
            [&t.allow, &t.deny, &t.mute],
            &t.shared_credential,
        ),
        _ => Vec::new(),
    };
    let mut hold = |key: &[&str], found: Vec<String>| faults.extend(under_key(at, key, found));
    if let Some(super::schema::NetworkField::Table(t)) = place.network {
        // The table's `http2` list, through the resolver that reads it: an entry it cannot read as
        // a host leaves that host on HTTP/1.1, silent once written, a value the writer was told had
        // been set.
        hold(
            &["network", "http2"],
            dropped_by(|dropped| {
                super::parse_http2_hosts(dropped, "", t.http2.clone());
            }),
        );
    }
    if let Some(super::schema::ProcField::Table(t)) = place.proc {
        for (key, entries) in [("allow", &t.allow), ("deny", &t.deny)] {
            let refused = entries.iter().filter_map(|entry| {
                let why = crate::proc_policy::validate_rule(entry).err()?;
                Some(format!("`[proc]` rule `{entry}`: {why}"))
            });
            hold(&["proc", key], refused.collect());
        }
    }
    // `[seccomp] allow` is a list of plain strings too, dropped entry by entry by
    // [`super::apply_seccomp`], and it is the one that costs the most to get wrong in the other
    // direction: a syscall the user believes they reopened stays denied, and the cage refuses work
    // the config says it permits. The entries are comma-splittable there, so they are split the
    // same way here rather than being held to a shape the loader does not require.
    if let Some(seccomp) = place.seccomp {
        let tokens = seccomp.allow.iter().flat_map(|entry| entry.split(','));
        let tokens = tokens.map(str::trim).filter(|token| !token.is_empty());
        let refused = tokens.filter_map(|token| {
            let why = crate::sandbox::seccomp::resolve_allow(token).err()?;
            Some(format!(
                "`[seccomp] allow` entry `{token}`: {why} — it would be dropped at load, and the \
                 syscall never reopened"
            ))
        });
        hold(&["seccomp", "allow"], refused.collect());
    }
    // `[devices] allow` and `[ssh_agent] allow`, through the two resolvers that read them. Both
    // grant host access and both drop a malformed entry with a warning, so without this a device
    // the cage never gets and a key it can never sign with would be written, reported, and — for a
    // `--local` file — re-trusted, with nothing to show for it at the next launch.
    hold(
        &["devices", "allow"],
        dropped_by(|dropped| {
            super::apply_devices(dropped, "", place.devices.cloned());
        }),
    );
    hold(
        &["ssh_agent", "allow"],
        dropped_by(|dropped| {
            super::apply_ssh_agent(dropped, "", place.ssh_agent.cloned());
        }),
    );
    hold(
        &["forward"],
        dropped_by(|dropped| {
            for entry in place.forward {
                let _ = super::parse_forward_entry(dropped, "", entry);
            }
        }),
    );
    // A bare-string `binds` entry carrying `:ro`/`:rw`. That suffix is the *command line's*
    // spelling — `sbx run --bind /data:rw` takes it apart — and a config file does not read it: a
    // bare string is a path, whole. Admitted, `sbx config add binds /data:rw` would write a path
    // literally named `/data:rw` and report it as added, and the launch would drop it as a path
    // that is not there while the user's directory stays unbound. Refused with the shape a file
    // does read, rather than translated, because a config's two forms are already the whole
    // grammar.
    for entry in place.binds {
        // An entry the load drops for its form, or whose `mode` it reads as `ro` for want of
        // knowing it. The launch expands `~` and the two variables in its own environment, so here
        // each stands for a directory that is always there: whether it is set where the write is
        // made says nothing of the entry.
        let set = Some(Path::new("/"));
        hold(
            &["binds"],
            dropped_by(|dropped| {
                let _ = super::read_bind(dropped, "", entry.clone(), set, set);
            }),
        );
        let super::schema::RawBind::Path(path) = entry else {
            continue;
        };
        for suffix in [":rw", ":ro"] {
            if let Some(base) = path.strip_suffix(suffix) {
                let mode = &suffix[1..];
                let why = format!(
                    "`binds` entry `{path}` ends in `{suffix}`, which is the command line's \
                     spelling and not a config's: a bare string here is a path, whole, so this \
                     would bind a directory of that name and be dropped as missing. Write it as \
                     `{{ path = \"{base}\", mode = \"{mode}\" }}`"
                );
                hold(&["binds"], vec![why]);
            }
        }
    }
    if let Some(fs) = place.fs {
        for (field, entries) in [("deny", &fs.deny), ("readonly", &fs.readonly)] {
            let refused = entries.iter().filter_map(|entry| {
                let reason = super::fspolicy::validate_entry(entry).err()?;
                Some(format!(
                    "cannot apply `[fs] {field}` entry `{entry}` ({reason}), and a launch would \
                     stop rather than leave that path open to the cage"
                ))
            });
            hold(&["fs", field], refused.collect());
        }
        let mut compiled = Vec::new();
        let mut refused = Vec::new();
        for pattern in &fs.scan {
            if let Err(reason) = crate::open_policy::validate_pattern(pattern) {
                refused.push(format!(
                    "cannot apply `[fs] scan` pattern `{}` ({}), and a launch would stop rather \
                     than let a file of that shape through",
                    crate::open_policy::quoted(pattern),
                    crate::diag::one_line(&reason)
                ));
            } else {
                compiled.push(pattern.clone());
            }
        }
        // Each of these patterns is valid; the set the load builds of them has a ceiling, and past it
        // the load keeps none of them.
        if let Some(reason) = super::written_scan_refusal(compiled) {
            refused.push(format!(
                "cannot apply `[fs] scan` ({}), and a launch would stop rather than scan no file \
                 for those shapes; a list of fewer patterns, or shorter ones, fits, and \
                 `sbx config set` writes one whole",
                crate::diag::one_line(&reason)
            ));
        }
        hold(&["fs", "scan"], refused);
        // The same two values `apply_fs` refuses, and for its reasons: zero reads nothing and calls
        // every file clean, while `config show` still lists the shapes — the protection reads as
        // present either way. A negative is not a length at all.
        let ceiling = match fs.scan_max_kb {
            None => None,
            Some(kb) if kb > 0 => None,
            Some(0) => Some(
                "`[fs] scan_max_kb = 0` would read nothing and pass every file — leave it unset \
                 for the built-in ceiling"
                    .to_string(),
            ),
            Some(kb) => Some(format!(
                "`[fs] scan_max_kb = {kb}` is no ceiling at all — a scan reads a length; leave it \
                 unset for the built-in one"
            )),
        };
        hold(&["fs", "scan_max_kb"], ceiling.into_iter().collect());
    }
    faults.extend(supply_faults(at, &place.supply));
    faults
}

/// A key `[fs]` does not know, baseline and per app, refused as [`super::apply_fs`] refuses a
/// launch over it ([`super::unknown_fs_key`]), where an unknown key of any other table is a note.
/// Held where the file is read as a layer or a profile ([`ReadAs`]), the readings whose loader
/// applies `[fs]`: a bundle or a group file has no `[fs]`, and its loader names the whole table as
/// an unknown key. The refusal names the `unset` that takes the key out, since the gate refuses
/// an edit of such a file that repairs nothing in it.
fn fs_key_faults(place: &Place<'_>) -> Vec<String> {
    let at = place.at.as_slice();
    let unknown = place.fs.into_iter().flat_map(|fs| fs.rest.keys());
    let held = unknown.flat_map(|key| {
        let path: Vec<String> = [at, &["fs", key]]
            .concat()
            .iter()
            .map(ToString::to_string)
            .collect();
        let why = format!(
            "{}, and a launch would stop rather than run without it; `sbx config unset {}` takes \
             it out of a file that holds it",
            super::unknown_fs_key(key),
            command_key(&super::schema::render_path(&path), "")
        );
        under_key(at, &["fs", key], vec![why])
    });
    held.collect()
}

/// What a launch stops on in `field`, read by the resolver over the `groups` defined and a default
/// layer below.
fn network_stops(field: super::schema::NetworkField, groups: &super::NetGroups) -> Vec<String> {
    stopped_by(|stopped| {
        let _ = super::validate::validate_network(
            &mut Vec::new(),
            stopped,
            "",
            field,
            groups,
            &super::NetworkPolicy::default(),
        );
    })
}

/// What a launch stops on in the `reserve` table and the `deny` list of a `[network]` under `mode`,
/// each with its key: what closes a destination, so that nothing of it is left out. A `deny` rule
/// that reads on its own ([`egress_list_faults`]) may still name a group that is not defined, or
/// that left one of its entries out.
fn closing_rule_faults(
    mode: Option<String>,
    reserve: &BTreeMap<String, super::schema::RawReserve>,
    deny: &[String],
    groups: &super::NetGroups,
) -> [(&'static str, Vec<String>); 2] {
    use super::schema::{NetworkField, NetworkTable};
    if reserve.is_empty() && deny.is_empty() {
        return [("reserve", Vec::new()), ("deny", Vec::new())];
    }
    let reserved = NetworkTable {
        mode: mode.clone(),
        reserve: reserve.clone(),
        ..NetworkTable::default()
    };
    let denied = NetworkTable {
        mode,
        deny: deny.to_vec(),
        ..NetworkTable::default()
    };
    let stops = |table| network_stops(NetworkField::Table(table), groups);
    [("reserve", stops(reserved)), ("deny", stops(denied))]
}

/// [`closing_rule_faults`] of a table at `at` that sets no posture, a bundle or `[apps.network]`,
/// each led by its key: the app it joins reads its rules under the posture it has, and `deny` is
/// one that reads them.
fn joining_rule_faults(
    at: &[&str],
    reserve: &BTreeMap<String, super::schema::RawReserve>,
    deny: &[String],
    groups: &super::NetGroups,
) -> Vec<String> {
    closing_rule_faults(Some("deny".to_string()), reserve, deny, groups)
        .into_iter()
        .flat_map(|(key, found)| under_key(at, &[key], found))
        .collect()
}

/// The values of `place` the resolver reads out of a fixed set or by a fixed form, each held to the
/// resolver's own reading of it: the half of [`entry_faults`] for scalars.
///
/// A `network`, `proc` or `gui` posture the resolver does not know stops a launch, and a `notify`
/// mode, event or period it cannot read, one of the `[limits]` systemd would not take, or a bound
/// of the `[network]` that is a zero or no duration, is dropped for the layer below; a `capture`
/// level or a `websocket_secret` it does not know is read as the strictest of its set. Either way a
/// write that admitted it would report a value that never applies. Each is read against a default
/// layer below, which none of these refusals depends on: every event repeats there, so a period is
/// not said to have nothing to space out, a remark on a value the load keeps.
///
/// A reader of a whole table leaves the rest of it unread past an unknown `mode`, so the mode is
/// asked of it alone and the rest without it: a fault beside it would otherwise come to light only
/// in the write that repairs the mode, and be refused as one that write brings.
fn known_value_faults(place: &Place<'_>, groups: &super::NetGroups) -> Vec<String> {
    use super::schema::{NetworkField, NetworkTable, NotifyField, NotifyTable, ProcField};
    use super::validate;
    let mut faults = Vec::new();
    let at = place.at.as_slice();
    let mut hold = |key: &[&str], found: Vec<String>| faults.extend(under_key(at, key, found));
    match place.network {
        Some(NetworkField::Table(table)) => {
            let unknown = network_stops(
                NetworkField::Table(NetworkTable {
                    mode: table.mode.clone(),
                    ..NetworkTable::default()
                }),
                &super::NetGroups::new(),
            );
            let mode = match unknown.is_empty() {
                true => table.mode.clone(),
                false => Some("deny".to_string()),
            };
            hold(&["network", "mode"], unknown);
            for (key, found) in closing_rule_faults(mode, &table.reserve, &table.deny, groups) {
                hold(&["network", key], found);
            }
            // A duration is held to its form whatever posture stands beside it: the load reads
            // `ask_timeout` under `ask` alone, and the posture is a key of its own to write.
            if let Some(raw) = &table.ask_timeout {
                hold(
                    &["network", "ask_timeout"],
                    dropped_by(|w| {
                        let _ = validate::validate_ask_timeout(w, "", raw);
                    }),
                );
            }
            if let Some(raw) = &table.idle_timeout {
                hold(
                    &["network", "idle_timeout"],
                    dropped_by(|w| {
                        let _ = validate::validate_idle_timeout(w, "", raw);
                    }),
                );
            }
            if let Some(max) = table.max_connections {
                hold(
                    &["network", "max_connections"],
                    dropped_by(|w| {
                        let _ = validate::validate_max_connections(w, "", max);
                    }),
                );
            }
            if let Some(mb) = table.body_max_mb {
                hold(
                    &["network", "body_max_mb"],
                    dropped_by(|w| {
                        let _ = validate::validate_body_max_mb(w, "", mb);
                    }),
                );
            }
            if let Some(level) = &table.capture {
                hold(
                    &["network", "capture"],
                    dropped_by(|w| {
                        let _ = validate::validate_capture(w, "", level);
                    }),
                );
            }
            if let Some(action) = &table.websocket_secret {
                hold(
                    &["network", "websocket_secret"],
                    dropped_by(|w| {
                        let _ = validate::validate_websocket_secret(w, "", action);
                    }),
                );
            }
        }
        Some(posture) => {
            let found = network_stops(posture.clone(), &super::NetGroups::new());
            hold(&["network"], found);
        }
        None => {}
    }
    if let Some(field) = place.proc {
        let key: &[&str] = match field {
            ProcField::Mode(_) => &["proc"],
            ProcField::Table(_) => &["proc", "mode"],
        };
        hold(
            key,
            stopped_by(|stopped| {
                let below = crate::proc_policy::ProcPolicy::default();
                let _ =
                    validate::validate_proc(&mut Vec::new(), stopped, "", field.clone(), &below);
            }),
        );
    }
    if let Some(value) = place.gui {
        hold(
            &["gui"],
            stopped_by(|stopped| {
                let _ = validate::validate_gui(&mut Vec::new(), stopped, "", value);
            }),
        );
    }
    let notify = |field: NotifyField| {
        dropped_by(|dropped| {
            let below = crate::notify::NotifyPolicy::default();
            let _ = validate::validate_notify(dropped, "", field, &below);
        })
    };
    match place.notify {
        Some(NotifyField::Table(table)) => {
            let only = |mode, events, repeat_after| {
                notify(NotifyField::Table(NotifyTable {
                    mode,
                    events,
                    repeat_after,
                    rest: BTreeMap::new(),
                }))
            };
            hold(&["notify", "mode"], only(table.mode.clone(), None, None));
            hold(
                &["notify", "events"],
                only(None, table.events.clone(), None),
            );
            let period = only(None, None, table.repeat_after.clone());
            hold(&["notify", "repeat_after"], period);
        }
        Some(mode) => hold(&["notify"], notify(mode.clone())),
        None => {}
    }
    if let Some(limits) = place.limits {
        for (field, limit) in [
            ("memory_high", &limits.memory_high),
            ("memory_max", &limits.memory_max),
        ] {
            hold(
                &["limits", field],
                dropped_by(|w| {
                    let _ = validate::validate_memory_limit(w, "", field, limit.clone());
                }),
            );
        }
        hold(
            &["limits", "tasks_max"],
            dropped_by(|w| {
                let _ = validate::validate_tasks_limit(w, "", limits.tasks_max.clone());
            }),
        );
    }
    faults
}

/// The values only a config's top level holds that the resolver reads by a fixed form, each held to
/// its own reading of it ([`known_value_faults`] holds those an app has too): a redaction floor of
/// zero, a `timezone`, a `nixpkgs` source, a `distro` locator or a `[mise] engine` not of the form
/// each is read by is dropped for the layer below. The name of a `[broker.<name>]`, its `socket`
/// and the refs of its `secret`, as far as the file alone answers for them
/// ([`super::secrets::ref_shape`]), are held too: the load starts no broker over one that fails.
fn layer_value_faults(raw: &super::schema::RawConfig) -> Vec<String> {
    use super::schema::DistroField;
    use super::validate;
    let mut faults = Vec::new();
    let mut hold = |key: &[&str], read: &dyn Fn(&mut Vec<String>)| {
        faults.extend(under_key(&[], key, dropped_by(read)));
    };
    if let Some(floor) = raw.redact.as_ref().and_then(|redact| redact.min_len) {
        hold(&["redact", "min_len"], &|w| {
            let _ = validate::validate_redact_min_len(w, "", floor);
        });
    }
    if let Some(zone) = &raw.timezone {
        hold(&["timezone"], &|w| {
            let _ = validate::validate_timezone(w, "", zone.clone());
        });
    }
    if let Some(source) = &raw.nixpkgs {
        hold(&["nixpkgs"], &|w| {
            let _ = validate::validate_nixpkgs(w, "", source.clone());
        });
    }
    // Each locator on its own: which of a table's keys stand together is a note's to say
    // ([`table_notes`]), since they are written one at a time.
    let locators: Vec<(&[&str], &String)> = match &raw.distro {
        Some(DistroField::Locator(locator)) => vec![(&["distro"], locator)],
        Some(DistroField::Table(table)) => {
            let image = table.image.iter().map(|at| (&["distro", "image"][..], at));
            let from = table.from.iter().map(|at| (&["distro", "from"][..], at));
            image.chain(from).collect()
        }
        None => Vec::new(),
    };
    for (key, locator) in locators {
        hold(key, &|w| {
            let _ = validate::validate_distro(w, "", DistroField::Locator(locator.clone()));
        });
    }
    if let Some(engine) = raw.mise.as_ref().and_then(|mise| mise.engine.as_ref()) {
        hold(&["mise", "engine"], &|w| {
            let _ = validate::validate_mise_engine(w, "", engine.clone());
        });
    }
    for (name, table) in &raw.broker {
        let mut hold =
            |key: &[&str], why: String| faults.extend(under_key(&["broker", name], key, vec![why]));
        if let Some(why) = super::broker_name_fault(name) {
            hold(&[], why);
        }
        // Each variable a path is expanded with stands for a directory that is always there, as for
        // a `binds` entry ([`entry_faults`]).
        let set = Some(Path::new("/"));
        if let Some(why) = table
            .socket
            .as_ref()
            .and_then(|raw| super::broker_target(name, raw, set, set).err())
        {
            hold(&["socket"], why);
        }
        let faults_of = |from| super::secrets::from_faults(from, "secret");
        for why in table.secret.iter().flat_map(faults_of) {
            hold(&["secret"], format!("{why} — the broker is not started"));
        }
    }
    faults
}

/// Remove a dotted key. Returns whether it existed, with the document text a caller re-trusts
/// against ([`Written`]). An absent file or parent is simply "not present" (a `false` outcome),
/// never an error.
///
/// Validated before it commits, like [`set`], [`add`] and [`remove`] — [`validate_layer`]'s own doc
/// names "a `set`/`unset` that leaves the layer unparseable" as the thing it exists to prevent. A
/// removal can make a layer unparseable as readily as a bad value can: a schema table carrying a
/// required field with no `#[serde(default)]` stops parsing when that field is taken away, and the
/// loader then drops that table with only a warning, which names the field ([`super::schema`] lists
/// such tables). `RawServiceTable.cmd` and `RawOpenTable.cmd` carry defaults so that their entry is
/// dropped for a reason of its own.
///
/// The check is the layer's own parser rather than a list of field names, so it stays right as the
/// schema's required set changes.
pub(crate) fn unset(path: &Path, key: &str) -> Result<Written<bool>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    let before = doc.to_string();
    let segments = split_key(key)?;
    let (parents, leaf) = segments.split_at(segments.len() - 1);

    if !take_out(&mut doc, parents, &leaf[0]) {
        return Ok(Written {
            writing,
            outcome: false,
            text: doc.to_string(),
            notes: Vec::new(),
            ignored: false,
        });
    }
    let shape = super::load::config_shape(path);
    if let Err(detail) = admit_edit(&before, &doc, key, shape) {
        return Err(refusal_of(path, &before, &doc, key, detail));
    }
    let (notes, ignored) = removal_notes(path, &before, &doc, key, shape);
    let text = write_doc(path, &doc)?;
    Ok(Written {
        writing,
        outcome: true,
        text,
        notes,
        ignored,
    })
}

/// What the layer being written into inherits from the layer below, when it declares no `network`
/// of its own.
///
/// The writer sees one file. For an app that is not the whole story: `[app.<name>.network]` may be
/// absent from the project `.sbx.toml` and yet the app's *profile* declare a posture and a set of
/// rules one layer down. Told nothing, the writer would read that as "no posture anywhere" and
/// bootstrap a `mode` of its own — which turns the overlay into a replacing table and takes the
/// profile's rules with it: three allow rules would become one, and the command would report
/// success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inherited {
    /// Nothing a rule can attach to. `allow` bootstraps the deny-by-default posture, `deny` and
    /// `mute` refuse: with no posture there is nothing to tighten and nothing to suppress.
    Nothing,
    /// A filtering posture from the layer below. The rule amends it, so the table written here must
    /// **not** name a `mode`: naming one is declaring a policy of one's own, which replaces exactly
    /// what the rule meant to add to.
    FilteringPosture,
    /// The denylist (`mode = "allow"`) an app runs under with no `network` of its own in any layer.
    /// A table written for it replaces that posture rather than amending it, and one with no `mode`
    /// takes `deny`, so a `deny` or a `mute` refuses: a gesture about one host would close the
    /// others. An `allow` rule is written, closing them being what an allowlist asks for.
    Denylist,
    /// `none`, from the layer below an app's table: no network, and nothing that reads a rule. With
    /// no table yet it is written as under [`Inherited::Nothing`], an `allow` naming the posture
    /// that opens one. A table that stands with no `mode` keeps `none`, so every rule refuses
    /// there: it would be in the file and decide nothing.
    NoNetwork,
}

/// Add an egress `rule` to the `list` (allow/deny) of the target file's network policy — the
/// baseline `[network]` when `app` is `None`, or `[app.<name>.network]` when `Some(name)`.
///
/// The posture matrix (the caller's trust check is separate and runs first): an absent network with
/// `allow` bootstraps a deny-by-default allowlist with the rule, while with `deny` it is a
/// [`ManageError::DenyNeedsPosture`] (a deny must not open a posture); a bare-string
/// `deny`/`allow` is promoted to the table form keeping its mode; a bare-string
/// `shared`/`none` is a [`ManageError::NonFilteringPosture`] (do not flip a deliberate choice); and
/// an existing `[network]` table (regular or inline) gets the rule appended, idempotent on the exact
/// string. Preserves comments/formatting and writes atomically. The outcome names any posture it
/// created.
pub(crate) fn add_egress_rule(
    path: &Path,
    app: Option<&str>,
    list: EgressList,
    rule: &str,
    inherited: Inherited,
) -> Result<Written<AddOutcome>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    let before = doc.to_string();
    let outcome = lay_egress_rule(path, &mut doc, app, list, rule, inherited)?;
    let text = commit_rule(path, &doc, &before, &outcome)?;
    let notes = introduced_notes(path, &before, &doc, super::load::config_shape(path));
    Ok(Written {
        outcome,
        text,
        writing,
        notes,
        ignored: false,
    })
}

/// [`add_egress_rule`] short of the write: lay the rule onto `doc`, which is what the file at
/// `path` holds, for a caller that shows what the write would give before it is made.
pub(crate) fn lay_egress_rule(
    path: &Path,
    doc: &mut DocumentMut,
    app: Option<&str>,
    list: EgressList,
    rule: &str,
    inherited: Inherited,
) -> Result<AddOutcome, ManageError> {
    // Inspect the current `network` field into an owned decision first, so the read borrow is
    // released before the document is mutated below.
    enum NetCase {
        Absent,
        BareFiltering(String),
        BareNonFiltering(String),
        Table,
        Inline,
        Malformed(String),
    }

    let at = |table| PostureAt::of(path, app, "network", table);
    let before = doc.to_string();
    let parent = layer_parent(doc, app, "network")?;
    let case = match parent.get("network") {
        None => NetCase::Absent,
        Some(Item::Value(v)) if v.is_str() => {
            let s = v.as_str().unwrap_or_default().to_string();
            match s.as_str() {
                "deny" | "allow" | "ask" => NetCase::BareFiltering(s),
                "shared" | "none" => NetCase::BareNonFiltering(s),
                _ => NetCase::Malformed(format!("unknown posture {s:?}")),
            }
        }
        Some(Item::Table(_)) => NetCase::Table,
        Some(Item::Value(v)) if v.is_inline_table() => NetCase::Inline,
        Some(_) => NetCase::Malformed("not a posture string or table".into()),
    };

    let outcome = match case {
        NetCase::Absent if inherited == Inherited::Denylist && list != EgressList::Allow => {
            return Err(ManageError::RuleClosesApp(list, at(false)));
        }
        NetCase::Absent
            if matches!(inherited, Inherited::FilteringPosture | Inherited::Denylist) =>
        {
            // Absent *here*, declared one layer down. The rule joins that layer, so this table is
            // written mode-less: it amends rather than replaces, and every list is legitimate —
            // a `deny` tightens the inherited posture and a `mute` has denials to suppress.
            parent.insert("network", Item::Table(new_network_table(None, list, rule)));
            AddOutcome::Added { created_mode: None }
        }
        NetCase::Absent => {
            // Only `allow` bootstraps a posture (the most restrictive, deny-by-default allowlist). A
            // `deny` must not silently open a denylist, and a `mute` with no filtering posture is
            // inert (nothing to suppress) — each needs the user to set a posture first.
            match list {
                EgressList::Deny => return Err(ManageError::DenyNeedsPosture(at(false))),
                EgressList::Mute => return Err(ManageError::MuteNeedsPosture(at(false))),
                EgressList::Allow => {}
            }
            parent.insert(
                "network",
                Item::Table(new_network_table(Some("deny"), list, rule)),
            );
            AddOutcome::Added {
                created_mode: Some("deny".into()),
            }
        }
        NetCase::BareFiltering(mode) => {
            // Promote the bare-string posture to the table form, keeping its mode, with the rule.
            let table = new_network_table(Some(&mode), list, rule);
            promote(parent, app.is_none(), "network", table);
            AddOutcome::Added {
                created_mode: Some(mode),
            }
        }
        NetCase::BareNonFiltering(p) => return Err(ManageError::NonFilteringPosture(p, at(false))),
        NetCase::Malformed(m) => return Err(ManageError::MalformedNetwork(m)),
        NetCase::Table => {
            let t = parent
                .get_mut("network")
                .and_then(Item::as_table_mut)
                .expect("inspected as a regular table");
            // A `[network] mode = "shared"/"none"` table ignores the allow/deny lists at
            // resolution, so appending a rule would be inert — refuse it like the bare-string path,
            // rather than report a rule "added" that never takes effect.
            refuse_unread(t.get("mode").and_then(Item::as_str), inherited, at(true))?;
            let arr = t
                .entry(list.key())
                .or_insert_with(|| value(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedNetwork(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, rule)
        }
        NetCase::Inline => {
            let it = parent
                .get_mut("network")
                .and_then(Item::as_value_mut)
                .and_then(Value::as_inline_table_mut)
                .expect("inspected as an inline table");
            refuse_unread(it.get("mode").and_then(Value::as_str), inherited, at(true))?;
            let arr = it
                .entry(list.key())
                .or_insert_with(|| Value::Array(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedNetwork(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, rule)
        }
    };

    if matches!(outcome, AddOutcome::Added { .. })
        && let Err(detail) = admit_rule_edit(path, &before, doc)
    {
        let key = format!("[network] {}", list.key());
        return Err(refusal_of(path, &before, doc, &key, detail));
    }
    Ok(outcome)
}

/// Add a process/exec `rule` to the `[proc]` `list` of the target file (baseline or `[app.<name>]`).
///
/// The posture guard mirrors `[network]`'s, adapted to `[proc]`'s denylist-by-default. With no
/// `[proc]` field, a `deny` bootstraps `mode = "enforce"` (a denylist — the rule takes effect at
/// once) while an `allow` is refused (an allow is inert without `mode = "ask"`). It bootstraps
/// nothing over a `below`, the policy in force under the file, that refuses or parks an exec: a
/// `[proc]` replaces the one under it, lists included, so the write would lift what the user meant
/// to tighten. A bare-string
/// `proc = "<mode>"` is promoted to the table form keeping its mode, subject to the same per-list
/// guard. An existing `[proc]` table (regular or inline) has the rule appended after the guard,
/// idempotent on the exact string. Preserves comments/formatting and writes atomically. The outcome
/// names any mode it created (only the `deny`-bootstrap does).
pub(crate) fn add_proc_rule(
    path: &Path,
    app: Option<&str>,
    list: ProcList,
    rule: &str,
    below: &ProcPolicy,
) -> Result<Written<AddOutcome>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    let before = doc.to_string();
    let outcome = lay_proc_rule(path, &mut doc, app, list, rule, below)?;
    let text = commit_rule(path, &doc, &before, &outcome)?;
    // What the next load says of the rule, said as it is written: its mode reads it, or it would
    // have been refused.
    let note = match &outcome {
        AddOutcome::AlreadyPresent => None,
        AddOutcome::Added { .. } => super::validate::path_shaped_proc_note(
            &crate::diag::visible_path(path),
            list,
            &[crate::diag::visible(rule)],
        ),
    };
    Ok(Written {
        outcome,
        text,
        writing,
        notes: note.into_iter().collect(),
        ignored: false,
    })
}

/// The refusal [`add_proc_rule`] would meet, with nothing written.
pub(crate) fn check_proc_rule(
    path: &Path,
    app: Option<&str>,
    list: ProcList,
    rule: &str,
    below: &ProcPolicy,
) -> Result<(), ManageError> {
    let mut doc = read_or_empty(path)?;
    lay_proc_rule(path, &mut doc, app, list, rule, below).map(drop)
}

/// [`add_proc_rule`] short of the write, as [`lay_egress_rule`] is.
pub(crate) fn lay_proc_rule(
    path: &Path,
    doc: &mut DocumentMut,
    app: Option<&str>,
    list: ProcList,
    rule: &str,
    below: &ProcPolicy,
) -> Result<AddOutcome, ManageError> {
    enum ProcCase {
        Absent,
        BareMode(String),
        Table,
        Inline,
        Malformed(String),
    }

    let at = |table| PostureAt::of(path, app, "proc", table);
    let before = doc.to_string();
    let parent = layer_parent(doc, app, "proc")?;
    let case = match parent.get("proc") {
        None => ProcCase::Absent,
        Some(Item::Value(v)) if v.is_str() => {
            ProcCase::BareMode(v.as_str().unwrap_or_default().to_string())
        }
        Some(Item::Table(_)) => ProcCase::Table,
        Some(Item::Value(v)) if v.is_inline_table() => ProcCase::Inline,
        Some(_) => ProcCase::Malformed("not a mode string or table".into()),
    };

    let outcome = match case {
        // Whichever the list: the table a `deny` would write here replaces that posture, and so
        // does the one a refused `allow` would have the user write.
        ProcCase::Absent if proc_replaced(below).is_some() => {
            let lost = proc_replaced(below).unwrap_or_default();
            return Err(ManageError::ProcReplacesPosture(lost));
        }
        ProcCase::Absent => match list {
            // A `deny` bootstraps the denylist posture (`enforce`) so the rule takes effect at once;
            // an `allow` is inert without `mode = "ask"`, so refuse rather than write a no-op.
            ProcList::Deny => {
                parent.insert("proc", Item::Table(new_proc_table("enforce", list, rule)));
                AddOutcome::Added {
                    created_mode: Some("enforce".into()),
                }
            }
            ProcList::Allow => return Err(ManageError::ProcAllowNeedsPosture(at(false))),
        },
        ProcCase::BareMode(mode) => {
            // Promote the bare-string mode to the table form keeping its mode, with the rule — but
            // only if that mode makes the rule live (the guard refuses an inert allow/deny).
            guard_proc_mode(Some(&mode), list, at(false))?;
            let table = new_proc_table(&mode, list, rule);
            promote(parent, app.is_none(), "proc", table);
            AddOutcome::Added { created_mode: None }
        }
        ProcCase::Malformed(m) => return Err(ManageError::MalformedProc(m)),
        ProcCase::Table => {
            let t = parent
                .get_mut("proc")
                .and_then(Item::as_table_mut)
                .expect("inspected as a regular table");
            guard_proc_mode(t.get("mode").and_then(Item::as_str), list, at(true))?;
            let arr = t
                .entry(list.key())
                .or_insert_with(|| value(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedProc(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, rule)
        }
        ProcCase::Inline => {
            let it = parent
                .get_mut("proc")
                .and_then(Item::as_value_mut)
                .and_then(Value::as_inline_table_mut)
                .expect("inspected as an inline table");
            guard_proc_mode(it.get("mode").and_then(Value::as_str), list, at(true))?;
            let arr = it
                .entry(list.key())
                .or_insert_with(|| Value::Array(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedProc(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, rule)
        }
    };

    if matches!(outcome, AddOutcome::Added { .. })
        && let Err(detail) = admit_rule_edit(path, &before, doc)
    {
        let key = format!("[proc] {}", list.key());
        return Err(refusal_of(path, &before, doc, &key, detail));
    }
    Ok(outcome)
}

/// Write `doc` unless the rule was already there, and return the text a caller attests to.
///
/// The write is skipped precisely when nothing changed, which is what [`Written`] already promises
/// ("nothing was written, so what is attested to is the document as read") and what
/// [`remove_rule_from`] already does for its own no-op. Writing anyway would make an idempotent
/// `sbx net allow <rule>` fail on a config the invoker can read but not write — a `--local` project
/// file in a read-only checkout, a `--global` config in a directory sbx does not own — reporting a
/// write error for an operation that decided "already present, no change". It would also touch the
/// file's mtime and inode on every repeat, for nothing.
fn commit_rule(
    path: &Path,
    doc: &DocumentMut,
    before: &str,
    outcome: &AddOutcome,
) -> Result<String, ManageError> {
    match outcome {
        AddOutcome::AlreadyPresent => Ok(before.to_string()),
        AddOutcome::Added { .. } => write_doc(path, doc),
    }
}

/// [`validate_layer`] for a verb that adds one rule (`sbx net allow`, `sbx proc deny`, a learned
/// list), judged on what the write adds.
///
/// Every such verb admits its rule against the resolver's grammar before it gets here, so this is
/// the gate `set` and `add` already pass through, held at the function that writes rather than
/// left to each caller. It refuses only a write that takes a file the gate accepts to one it does
/// not: a file already carrying an entry the gate refuses — written by hand, and dropped at load
/// with a warning of its own — keeps taking rules, as it did before this gate, rather than having
/// a learning session's whole result refused over an entry nobody touched.
fn admit_rule_edit(path: &Path, before: &str, doc: &DocumentMut) -> Result<(), String> {
    let shape = super::load::config_shape(path);
    let accepted_before = before
        .parse::<DocumentMut>()
        .is_ok_and(|was| validate_layer(before, &was, shape).is_ok());
    if !accepted_before {
        return Ok(());
    }
    validate_layer(before, doc, shape)
}

/// What a `--proc-learn` write did: the rules it added, how many were already there, the mode it
/// found before setting `ask`, and what it took over from the posture below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LearnedProcWrite {
    pub(crate) added: Vec<String>,
    pub(crate) already_present: usize,
    /// The `[proc] mode` as the file had it, or `None` when the file named none, with a `[proc]` or
    /// without one. Reported by the caller, because moving a cage from `enforce` to `ask` changes
    /// what happens to a program nobody has spoken about — it waits instead of running — and that
    /// is not a thing to do quietly.
    pub(crate) previous_mode: Option<String>,
    /// The `deny` rules of the posture below written into a `[proc]` the file did not hold before,
    /// which replaces that posture ([`enforced_deny`]).
    pub(crate) carried: Vec<String>,
}

impl LearnedProcWrite {
    /// Whether this write changed the file, which is what decides whether the caller owes a
    /// re-trust. Same contract as [`AddOutcome::wrote_anything`]: the mode counts, because a run
    /// that only had to set the posture still changed the document.
    pub(crate) fn wrote_anything(&self) -> bool {
        !self.added.is_empty() || self.previous_mode.as_deref() != Some(LEARNED_PROC_MODE)
    }
}

/// The posture a learned `allow` list is live under, and therefore the one a learning write sets.
const LEARNED_PROC_MODE: &str = "ask";

/// Write the rules a `--proc-learn` run synthesized, together with the posture that makes them live.
///
/// One act, not one per rule: the mode is set and every rule unioned into `allow` in a single
/// document write, so a project config is re-trusted once for the whole learned list rather than
/// once per rule.
///
/// Setting the mode is the operation, not a side effect of it. An `allow` list does nothing under
/// any posture but `ask` — which is exactly why [`guard_proc_mode`] refuses a lone `sbx proc allow`
/// elsewhere — and the reason to learn one is to reach the posture where an *un*learned program
/// stops for a person instead of running unremarked. The direction is the strict one: under
/// `enforce` everything not denied runs, under `ask` everything not allowed waits, so this write
/// narrows what the cage may exec. A `deny` list the file holds stays whatever its author made it.
/// Where the file holds no `[proc]`, the one written replaces `below`, the posture in force under
/// it, and takes over the `deny` rules that posture enforces: a program refused until now is still
/// refused, rather than put to a person.
///
/// A `[proc]` table is edited where it stands, under a header or inline, and a bare mode becomes one
/// ([`promote`]).
pub(crate) fn add_learned_proc_rules(
    path: &Path,
    app: Option<&str>,
    rules: &[String],
    below: &ProcPolicy,
) -> Result<Written<LearnedProcWrite>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    let before = doc.to_string();
    let parent = layer_parent(&mut doc, app, "proc")?;
    let mut carried = Vec::new();
    let previous_mode = match parent.get("proc") {
        None => {
            carried = enforced_deny(below);
            parent.insert("proc", Item::Table(learned_proc_table(&carried)));
            None
        }
        Some(Item::Value(Value::String(mode))) => {
            let mode = mode.value().clone();
            promote(parent, app.is_none(), "proc", learned_proc_table(&[]));
            Some(mode)
        }
        Some(held) => held.get("mode").and_then(Item::as_str).map(str::to_string),
    };
    let table = parent
        .get_mut("proc")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| ManageError::MalformedProc("not a mode string or table".into()))?;
    if previous_mode.as_deref() != Some(LEARNED_PROC_MODE) {
        match table.get_mut("mode").and_then(Item::as_value_mut) {
            Some(held) => replace_value(held, Value::from(LEARNED_PROC_MODE)),
            None => {
                table.insert("mode", value(LEARNED_PROC_MODE));
            }
        }
    }
    let arr = table
        .entry(ProcList::Allow.key())
        .or_insert_with(|| value(Array::new()))
        .as_array_mut()
        .ok_or_else(|| {
            ManageError::MalformedProc(format!("`{}` is not an array", ProcList::Allow.key()))
        })?;
    let mut added = Vec::new();
    let mut already_present = 0usize;
    for rule in rules {
        match push_outcome(arr, rule) {
            AddOutcome::Added { .. } => added.push(rule.clone()),
            AddOutcome::AlreadyPresent => already_present += 1,
        }
    }
    let outcome = LearnedProcWrite {
        added,
        already_present,
        previous_mode,
        carried,
    };
    // Written only when something changed, for the reason `commit_rule` states: attesting to a
    // document that was never written records a hash of bytes the file does not hold. That is
    // `before` rather than the document, which may have gained an empty `allow` above.
    let text = if outcome.wrote_anything() {
        admit_rule_edit(path, &before, &doc).map_err(|detail| {
            let key = format!("[proc] {}", ProcList::Allow.key());
            refusal_of(path, &before, &doc, &key, detail)
        })?;
        write_doc(path, &doc)?
    } else {
        before
    };
    Ok(Written {
        outcome,
        text,
        writing,
        notes: Vec::new(),
        ignored: false,
    })
}

/// The table a `--proc-learn` write puts in a file that holds no `[proc]` table: the posture its
/// rules are live under and, over a posture whose `deny` rules it takes over, those.
fn learned_proc_table(deny: &[String]) -> Table {
    let mut table = Table::new();
    table.insert("mode", value(LEARNED_PROC_MODE));
    if !deny.is_empty() {
        let deny: Array = deny.iter().map(String::as_str).collect();
        table.insert(ProcList::Deny.key(), value(deny));
    }
    table
}

/// The `deny` rules `below` enforces, as they were written; none under a mode that enforces none.
fn enforced_deny(below: &ProcPolicy) -> Vec<String> {
    let rules = below.enforcing().then_some(&below.deny);
    rules
        .into_iter()
        .flatten()
        .map(|rule| rule.as_str().to_string())
        .collect()
}

/// The `deny` rules [`add_learned_proc_rules`] would take over from `below` in the file at `path`,
/// for a preview that writes nothing. None when the file cannot be read: the write says why.
pub(crate) fn learned_proc_carries(
    path: &Path,
    app: Option<&str>,
    below: &ProcPolicy,
) -> Vec<String> {
    match read_or_empty(path) {
        Ok(doc) if held_field(&doc, app, "proc").is_none() => enforced_deny(below),
        _ => Vec::new(),
    }
}

/// The `deny` rules of `below` to write by hand beside the rules [`add_learned_proc_rules`] could
/// not write in the file at `path`: those it would have taken over. So too where the file cannot be
/// read, or holds a `proc` that is no posture: nothing of it stands for them once it is repaired,
/// and a rule it turns out to hold is not written twice.
pub(crate) fn learned_proc_left(path: &Path, app: Option<&str>, below: &ProcPolicy) -> Vec<String> {
    let doc = read_or_empty(path).unwrap_or_default();
    let posture = |held: &Item| held.is_str() || held.is_table_like();
    match held_field(&doc, app, "proc") {
        Some(held) if posture(held) => Vec::new(),
        _ => enforced_deny(below),
    }
}

/// What a denylist of its own laid over `below` would lift, as a refusal names it: the parking of
/// an exec no rule names, and the `deny` rules. `None` where `below` refuses and parks nothing, its
/// lists included under a mode that reads none.
fn proc_replaced(below: &ProcPolicy) -> Option<String> {
    let denied: Vec<String> = below
        .deny
        .iter()
        .map(|rule| format!("`{}`", crate::diag::visible(rule.as_str())))
        .collect();
    let denied = (!denied.is_empty()).then(|| format!("its `deny` ({})", denied.join(", ")));
    match below.mode {
        ProcMode::Off | ProcMode::Observe => None,
        ProcMode::Enforce => denied,
        ProcMode::Ask | ProcMode::Confine => {
            let mode = format!("its mode `{}`", below.mode.as_str());
            Some(match denied {
                Some(denied) => format!("{mode} and {denied}"),
                None => mode,
            })
        }
    }
}

/// Whether a rule of `list` decides something under `mode`. A `deny` is live under an enforcing
/// mode (`enforce`/`ask`) and inert under `off`/`observe`; an `allow` is live **only** under `ask`
/// (under `enforce` everything not denied already runs, so an allow changes nothing).
fn proc_mode_takes(mode: &str, list: ProcList) -> bool {
    match list {
        ProcList::Deny => matches!(mode, "enforce" | "ask"),
        ProcList::Allow => mode == "ask",
    }
}

/// Guard the `mode` of a `[proc]` table/bare-string before appending an allow/deny rule to it: one
/// the rule would be inert under ([`proc_mode_takes`]) is refused, naming the mode to set and where
/// (`at`). A mode-less table is ambiguous to a writer (it may inherit a baseline), and an unknown
/// mode is dropped at resolution — both are refused rather than accept an inert rule.
fn guard_proc_mode(mode: Option<&str>, list: ProcList, at: PostureAt) -> Result<(), ManageError> {
    match (list, mode) {
        (_, Some(mode)) if proc_mode_takes(mode, list) => Ok(()),
        (ProcList::Deny, Some(m @ ("off" | "observe"))) => {
            Err(ManageError::ProcNonEnforcingPosture(m.to_string(), at))
        }
        // A mode-less field: an allow needs `ask` specifically; a deny is ambiguous (it may inherit).
        (ProcList::Allow, None | Some("enforce" | "off" | "observe")) => {
            Err(ManageError::ProcAllowNeedsPosture(at))
        }
        (ProcList::Deny, None) => Err(ManageError::ProcNeedsMode(at)),
        (_, Some(other)) => Err(ManageError::MalformedProc(format!(
            "unknown mode {other:?}"
        ))),
    }
}

/// A fresh `[proc]` table carrying `mode` and one `rule` in `list`.
fn new_proc_table(mode: &str, list: ProcList, rule: &str) -> Table {
    let mut t = Table::new();
    t.insert("mode", value(mode));
    let mut arr = Array::new();
    arr.push(rule);
    t.insert(list.key(), value(arr));
    t
}

/// The result of removing a rule or a path mask.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemoveOutcome {
    /// The rule was present and removed, carrying the document sbx composed and wrote.
    ///
    /// The text rides the variant rather than the enum so that "removed" and "there is a text to
    /// attest" are the same fact. A caller re-trusting a project config must hash *these* bytes,
    /// not a second read of the path: the project tree is bind-mounted read-write into the cage,
    /// so a payload writing between sbx's write and that read would have its own config attested
    /// and applied at the next launch. The no-op arm carries no text because it wrote nothing,
    /// which makes "re-trust after a no-op" unspellable rather than merely unused.
    Removed {
        text: String,
        /// The file's writer guard, held until the caller has attested to `text` ([`WriteGuard`]).
        writing: WriteGuard,
    },
    /// The rule was not present (nothing changed): an idempotent no-op.
    NotPresent {
        /// The entries of the list that say the same another way, as they are written there. A
        /// listing shows the full form of an entry, and an entry is taken out as it is written.
        alike: Vec<String>,
    },
}

/// Whether two egress rules are for one destination, reached the same way. Their methods are left
/// out: a listing gives an app's rule those it reads by default, which the rule does not name.
fn one_destination(a: &str, b: &str) -> bool {
    let read = |rule| crate::allowlist::classify(rule).ok();
    let (a, b) = (read(a), read(b));
    a.zip(b)
        .is_some_and(|(a, b)| a.kind == b.kind && a.layer == b.layer)
}

/// Whether two path masks are for one path.
fn one_path(a: &str, b: &str) -> bool {
    let read = |entry| super::fspolicy::validate_entry(entry).ok();
    read(a).zip(read(b)).is_some_and(|(a, b)| a == b)
}

/// Remove an egress `rule` from the `list` of the target's `[network]` table — the inverse of
/// [`add_egress_rule`]. See [`remove_rule_from`] for what counts as a no-op.
pub(crate) fn remove_egress_rule(
    path: &Path,
    app: Option<&str>,
    list: EgressList,
    rule: &str,
) -> Result<RemoveOutcome, ManageError> {
    remove_rule_from(path, app, "network", list.key(), rule, one_destination)
}

/// Remove a process/exec `rule` from the `list` of the target's `[proc]` table — the inverse of
/// [`add_proc_rule`]. See [`remove_rule_from`] for what counts as a no-op.
///
/// There is no posture guard here, which is the whole asymmetry with the add path: `add_proc_rule`
/// refuses a rule that would sit inert under the current mode (an `allow` outside `ask`, a `deny`
/// under `off`/`observe`), because writing one would silently decide nothing. Taking a rule back out
/// cannot create that state, so the mode is left exactly as it was.
pub(crate) fn remove_proc_rule(
    path: &Path,
    app: Option<&str>,
    list: ProcList,
    rule: &str,
) -> Result<RemoveOutcome, ManageError> {
    // A listing shows a rule as it is written, so no other entry is the one it was read from.
    remove_rule_from(path, app, "proc", list.key(), rule, |_, _| false)
}

/// Add one path `entry` to `[fs].deny` or `[fs].readonly` in the scoped config file, creating the
/// table when it is absent. Under `[app.<name>]` when an app is named. Preserves comments and
/// formatting; idempotent on an exact-string match, which writes nothing.
///
/// Shorter than its two siblings because the table it edits has no posture: [`add_proc_rule`] must
/// bootstrap a mode and refuse a rule that would sit inert under the one already there, and the
/// egress path does the same. A mask only ever takes access away, so there is no state in which
/// writing one is a no-op the writer did not ask for, and no posture to refuse.
///
/// The edit is validated before it commits, on [`validate_layer`]'s own terms: a mask this one
/// committed that [`super::apply_fs`] then dropped would be reported as written over a path that
/// stays open to the cage. Its siblings pass the same gate on what they add ([`admit_rule_edit`]);
/// a mask has no caller that admits it first, so it is held to the whole of it.
pub(crate) fn add_fs_mask(
    path: &Path,
    app: Option<&str>,
    list: FsList,
    entry: &str,
) -> Result<Written<AddOutcome>, ManageError> {
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    let before = doc.to_string();
    let parent = layer_parent(&mut doc, app, "fs")?;
    let outcome = match parent.get("fs") {
        None => {
            let mut t = Table::new();
            let mut arr = Array::new();
            arr.push(entry);
            t.insert(list.key(), value(arr));
            parent.insert("fs", Item::Table(t));
            AddOutcome::Added { created_mode: None }
        }
        Some(Item::Table(_)) => {
            let t = parent
                .get_mut("fs")
                .and_then(Item::as_table_mut)
                .expect("inspected as a regular table");
            let arr = t
                .entry(list.key())
                .or_insert_with(|| value(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedFs(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, entry)
        }
        Some(Item::Value(v)) if v.is_inline_table() => {
            let it = parent
                .get_mut("fs")
                .and_then(Item::as_value_mut)
                .and_then(Value::as_inline_table_mut)
                .expect("inspected as an inline table");
            let arr = it
                .entry(list.key())
                .or_insert_with(|| Value::Array(Array::new()))
                .as_array_mut()
                .ok_or_else(|| {
                    ManageError::MalformedFs(format!("`{}` is not an array", list.key()))
                })?;
            push_outcome(arr, entry)
        }
        Some(_) => return Err(ManageError::MalformedFs("not a table".into())),
    };

    let shape = super::load::config_shape(path);
    let fs = ["fs", list.key()];
    let key = app.map_or(key_path(&fs), |app| key_path(&["app", app, fs[0], fs[1]]));
    if matches!(outcome, AddOutcome::Added { .. })
        && let Err(detail) = admit_edit(&before, &doc, &key, shape)
    {
        let key = format!("[fs] {}", list.key());
        return Err(refusal_of(path, &before, &doc, &key, detail));
    }
    let text = commit_rule(path, &doc, &before, &outcome)?;
    Ok(Written {
        outcome,
        text,
        writing,
        notes: Vec::new(),
        ignored: false,
    })
}

/// Take one path `entry` back out of `[fs].deny` or `[fs].readonly` — the removal sibling of
/// [`add_fs_mask`], on the terms [`remove_rule_from`] states: an absent file, an absent table or an
/// entry that is simply not there are all a clean [`RemoveOutcome::NotPresent`].
pub(crate) fn remove_fs_mask(
    path: &Path,
    app: Option<&str>,
    list: FsList,
    entry: &str,
) -> Result<RemoveOutcome, ManageError> {
    remove_rule_from(path, app, "fs", list.key(), entry, one_path)
}

/// Take one `rule` out of the array at `key` inside the target's `table` (`network`, `proc` or
/// `fs`), every copy of it, under `[app.<name>]` when an app is named. An absent file, an absent table, a bare-string posture
/// (which carries no lists), or a rule simply not in the array are all a clean
/// [`RemoveOutcome::NotPresent`], never an error, so removing something already gone is idempotent.
/// Unlike the add paths it **never creates** the app/table scaffolding — there is nothing to remove
/// from a table that does not exist. Preserves comments/formatting and writes atomically only when
/// it actually removed something.
///
/// `alike` says whether two entries say the same: those the list holds in place of `rule` come back
/// with the no-op.
fn remove_rule_from(
    path: &Path,
    app: Option<&str>,
    table: &str,
    key: &str,
    rule: &str,
    alike: fn(&str, &str) -> bool,
) -> Result<RemoveOutcome, ManageError> {
    // An absent file reads as an empty document, which holds nothing to remove; any other failure
    // to read it is reported rather than taken for an absence.
    let writing = hold_for_write(path)?;
    let mut doc = read_or_empty(path)?;
    // Navigate to the table's parent WITHOUT creating anything (the add paths create the
    // `[app.<name>]` scaffolding; removal must not), through a header table or an inline one alike,
    // as [`layer_parent`] does.
    let parent: Option<&mut dyn TableLike> = match app {
        None => Some(doc.as_table_mut()),
        Some(name) => doc
            .get_mut("app")
            .and_then(Item::as_table_like_mut)
            .and_then(|apps| apps.get_mut(name))
            .and_then(Item::as_table_like_mut),
    };
    let Some(parent) = parent else {
        return Ok(RemoveOutcome::NotPresent { alike: Vec::new() });
    };
    // An entry is in force without the spaces written around it, and a verb is given a rule without
    // them.
    let named = |v: &Value| v.as_str().map(str::trim) == Some(rule.trim());
    let mut emptied = false;
    let removed = match parent.get_mut(table) {
        Some(Item::Table(t)) => {
            let hit = t
                .get_mut(key)
                .and_then(Item::as_array_mut)
                .is_some_and(|arr| remove_entries(arr, named));
            emptied = t
                .get(key)
                .and_then(Item::as_array)
                .is_some_and(Array::is_empty);
            hit
        }
        Some(Item::Value(v)) if v.is_inline_table() => {
            let it = v
                .as_inline_table_mut()
                .expect("inspected as an inline table");
            let hit = it
                .get_mut(key)
                .and_then(Value::as_array_mut)
                .is_some_and(|arr| remove_entries(arr, named));
            emptied = it
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(Array::is_empty);
            hit
        }
        // Absent, a bare-string posture (no lists), or a malformed field: nothing to remove.
        _ => false,
    };
    if !removed {
        let mut held = entries_in(&doc, app, table, key);
        let mut named = std::collections::HashSet::new();
        held.retain(|entry| alike(entry, rule) && named.insert(entry.clone()));
        return Ok(RemoveOutcome::NotPresent { alike: held });
    }
    // Drop a now-empty list so no `mute = []` residue is left behind.
    if emptied {
        let app = app.into_iter().flat_map(|name| ["app", name]);
        let parents: Vec<String> = app.chain([table]).map(str::to_string).collect();
        take_out(&mut doc, &parents, key);
    }
    let text = write_doc(path, &doc)?;
    Ok(RemoveOutcome::Removed { text, writing })
}

/// The egress rules the `list` of one config file holds, under `[app.<name>]` when an app is named.
/// The read-only sibling of [`remove_egress_rule`]: what it returns is exactly the set a removal
/// could take out, which is what makes it safe to complete from.
pub(crate) fn egress_rules_in(path: &Path, app: Option<&str>, list: EgressList) -> Vec<String> {
    rules_in(path, app, "network", list.key())
}

/// The process/exec rules the `list` of one config file holds — the read-only sibling of
/// [`remove_proc_rule`], as [`egress_rules_in`] is of its egress twin.
pub(crate) fn proc_rules_in(path: &Path, app: Option<&str>, list: ProcList) -> Vec<String> {
    rules_in(path, app, "proc", list.key())
}

/// The path masks the `list` of one config file holds — the read-only sibling of
/// [`remove_fs_mask`], as [`egress_rules_in`] is of its egress twin.
pub(crate) fn fs_masks_in(path: &Path, app: Option<&str>, list: FsList) -> Vec<String> {
    rules_in(path, app, "fs", list.key())
}

/// The names one config file declares a table for under `section`: its `[task.<name>]`, its
/// `[app.<name>]`, however the header is spelled. A key of the section that is no table is not one,
/// and a file that cannot be read or parsed declares none.
pub(crate) fn tables_in(path: &Path, section: &str) -> Vec<String> {
    let Ok(doc) = read_or_empty(path) else {
        return Vec::new();
    };
    let held = doc.get(section).and_then(Item::as_table_like);
    held.into_iter()
        .flat_map(|section| section.iter())
        .filter(|(_, entry)| entry.is_table_like())
        .map(|(name, _)| name.to_string())
        .collect()
}

/// The `field` of the target as `doc` holds it, its own or that of `app`, an app written inline
/// included, or `None` without creating anything.
fn held_field<'d>(doc: &'d DocumentMut, app: Option<&str>, field: &str) -> Option<&'d Item> {
    match app {
        None => doc.get(field),
        Some(name) => doc.get("app")?.get(name)?.get(field),
    }
}

/// The string entries of the array at `key` inside the target's `table`, navigating exactly as
/// [`remove_rule_from`] does so the two cannot disagree about where a rule lives. Unreadable file,
/// absent table, bare-string posture: all simply empty, never an error.
fn rules_in(path: &Path, app: Option<&str>, table: &str, key: &str) -> Vec<String> {
    read_or_empty(path).map_or_else(|_| Vec::new(), |doc| entries_in(&doc, app, table, key))
}

/// [`rules_in`] of a file already read.
fn entries_in(doc: &DocumentMut, app: Option<&str>, table: &str, key: &str) -> Vec<String> {
    let array = match held_field(doc, app, table) {
        Some(Item::Table(t)) => t.get(key).and_then(Item::as_array),
        Some(Item::Value(v)) if v.is_inline_table() => v
            .as_inline_table()
            .and_then(|it| it.get(key))
            .and_then(Value::as_array),
        _ => None,
    };
    array
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// Validate the `mode` of a `[network]` table/inline-table before appending an allow/deny rule to
/// it — the same guard the bare-string path applies, so the table forms cannot silently accept an
/// inert rule. A filtering mode (or a missing one, left to the schema) takes the rule; an explicit
/// non-filtering `shared`/`none` is refused (its lists are ignored at resolution); and an unknown
/// mode is refused too — it is dropped at resolution, so appending to it would report a rule "added"
/// that never takes effect.
fn refuse_non_filtering(mode: Option<&str>, at: PostureAt) -> Result<(), ManageError> {
    match filtering_mode(mode)? {
        None => Ok(()),
        Some(mode) => Err(ManageError::NonFilteringPosture(mode.to_string(), at)),
    }
}

/// [`refuse_non_filtering`] for a rule added over what the table inherits: one that names no `mode`
/// takes the rule unless what it keeps is no network at all.
fn refuse_unread(
    mode: Option<&str>,
    inherited: Inherited,
    at: PostureAt,
) -> Result<(), ManageError> {
    if mode.is_none() && inherited == Inherited::NoNetwork {
        return Err(ManageError::NoNetworkBelow(at));
    }
    refuse_non_filtering(mode, at)
}

/// The non-filtering `mode` of a `[network]`, or `None` for one that takes a rule; an error for a
/// mode sbx does not know.
fn filtering_mode(mode: Option<&str>) -> Result<Option<&str>, ManageError> {
    match mode {
        None | Some("deny" | "allow" | "ask") => Ok(None),
        Some(m @ ("shared" | "none")) => Ok(Some(m)),
        Some(other) => Err(ManageError::MalformedNetwork(format!(
            "unknown mode {other:?}"
        ))),
    }
}

/// The table where a baseline-or-app field (`network`, `proc`, …) lives: the document root for the
/// baseline, or the `[app.<name>]` table (created if absent, under a header or written inline) for
/// an app overlay.
fn layer_parent<'a>(
    doc: &'a mut DocumentMut,
    app: Option<&str>,
    field: &str,
) -> Result<&'a mut dyn TableLike, ManageError> {
    match app {
        None => Ok(doc.as_table_mut()),
        Some(name) => {
            // Create the `[app]` and `[app.<name>]` parents as *implicit* tables so a fresh one
            // prints no empty header — only the `[app.<name>.network]` we fill renders. An existing
            // table is left as-is (its own contents decide whether its header shows), and one
            // written inline is descended like a header one, as the loader reads both: what is
            // written under it is converted to the inline form by [`TableLike::insert`]. One that
            // is no table is refused by what it holds ([`NotTable`]), naming the field the verb
            // was writing.
            let target = format!("app.{name}.{field}");
            let root = doc.as_table_mut();
            if !root.contains_key("app") {
                root.insert("app", Item::Table(implicit_table()));
            }
            let held = NotTable::of(root.get("app"), &["app".to_string()]);
            let apps = root
                .get_mut("app")
                .and_then(Item::as_table_like_mut)
                .ok_or_else(|| ManageError::ParentNotTable("app".into(), target.clone(), held))?;
            if !apps.contains_key(name) {
                apps.insert(name, Item::Table(implicit_table()));
            }
            let held = NotTable::of(apps.get(name), &["app".to_string(), name.to_string()]);
            apps.get_mut(name)
                .and_then(Item::as_table_like_mut)
                .ok_or_else(|| ManageError::ParentNotTable(format!("app.{name}"), target, held))
        }
    }
}

/// A table whose header is hidden when it carries only sub-tables (a structural parent).
fn implicit_table() -> Table {
    let mut t = Table::new();
    t.set_implicit(true);
    t
}

/// A fresh `[network]` table carrying `mode` and one `rule` in `list`.
fn new_network_table(mode: Option<&str>, list: EgressList, rule: &str) -> Table {
    let mut t = Table::new();
    if let Some(mode) = mode {
        t.insert("mode", value(mode));
    }
    let mut arr = Array::new();
    arr.push(rule);
    t.insert(list.key(), value(arr));
    t
}

/// Put `table` at `field` of `parent`, in place of the bare posture held there, with what is written
/// about that posture: the comment beside it goes beside the `mode` of the table, and the comments
/// above it go above the header. `root` says `parent` is the document rather than an app.
///
/// A header comes after every key of its parent, so the table does not stand where the key stood.
/// Comments a blank line sets apart from the key, as those that open a file, speak of the file and
/// not of the key: they stay in place, above the key that followed it, and go with the table only
/// when none did. Under an app written inline the field stays a key, and keeps its place and its
/// comments.
fn promote(parent: &mut dyn TableLike, root: bool, field: &str, mut table: Table) {
    let text = |raw: Option<&RawString>| -> String {
        raw.and_then(RawString::as_str).unwrap_or_default().into()
    };
    let key = parent.key(field).map(|key| key.leaf_decor().clone());
    let key = key.unwrap_or_default();
    let posture = parent.get(field).and_then(Item::as_value);
    let posture = posture.map(|v| v.decor().clone()).unwrap_or_default();

    let above = text(key.prefix());
    let beside = text(posture.suffix());
    let apart = set_apart(&above);
    let next = parent
        .iter()
        .skip_while(|(name, _)| *name != field)
        .skip(1)
        .find(|(_, item)| written_as_a_key(item))
        .map(|(name, _)| name.to_string());
    let first = root
        && !parent
            .iter()
            .any(|(name, item)| name != field && written_as_a_key(item));

    if beside.contains('#')
        && let Some(mode) = table.get_mut("mode").and_then(Item::as_value_mut)
    {
        mode.decor_mut().set_suffix(beside);
    }
    parent.insert(field, Item::Table(table));
    if let Some(inline) = parent.get_mut(field).and_then(Item::as_value_mut) {
        *inline.decor_mut() = posture;
        if let Some(mut held) = parent.key_mut(field) {
            *held.leaf_decor_mut() = key;
        }
        return;
    }

    let (apart, mut close) = above.split_at(apart);
    if apart.contains('#') {
        match next {
            Some(next) => put_above(parent, &next, apart),
            None => close = &above,
        }
    }
    if close.contains('#')
        && let Some(table) = parent.get_mut(field).and_then(Item::as_table_mut)
    {
        let blank = if first || close.starts_with(['\n', '\r']) {
            ""
        } else {
            "\n"
        };
        table.decor_mut().set_prefix(format!("{blank}{close}"));
    }
}

/// Whether `item` is written under its parent as a key, and so before any header: a value, or a
/// table whose keys are dotted (`fs.deny = […]`), one left empty being written nowhere.
fn written_as_a_key(item: &Item) -> bool {
    let dotted = |table: &Table| table.is_dotted() && !table.is_empty();
    item.is_value() || item.as_table().is_some_and(dotted)
}

/// Write `text` above the key `name` of `parent`, before what is there already. A table whose keys
/// are dotted has no line of its own, so it goes above the first of them.
fn put_above(parent: &mut dyn TableLike, name: &str, text: &str) {
    if let Some(Item::Table(table)) = parent.get_mut(name)
        && table.is_dotted()
    {
        let first = table.iter().next().map(|(first, _)| first.to_string());
        return first.map_or((), |first| put_above(table, &first, text));
    }
    if let Some(mut key) = parent.key_mut(name) {
        let own = key.leaf_decor().prefix().and_then(RawString::as_str);
        let above = format!("{text}{}", own.unwrap_or_default());
        key.leaf_decor_mut().set_prefix(above);
    }
}

/// Take `leaf` out of the table at `parents`, with the comments that touch it. Returns whether it
/// was there.
///
/// Comments a blank line sets apart from it, as those that open a file, speak of the file and not
/// of the key ([`promote`]): they stay in place, above what follows. The document keeps them on the
/// key they stand before, wherever the next one is, so they are put back in the text the removal
/// leaves, which is the same up to where they stood.
fn take_out(doc: &mut DocumentMut, parents: &[String], leaf: &str) -> bool {
    let was = doc.to_string();
    let table = existing_parent_mut(doc, parents);
    if table.and_then(|table| table.remove(leaf)).is_none() {
        return false;
    }
    let kept = toml_edit::Document::parse(was.as_str())
        .ok()
        .and_then(|read| {
            let table = existing_parent(&read, parents)?;
            let above = written_above(table.key(leaf)?, table.get(leaf)?)?;
            let apart = above.start..above.start + set_apart(was.get(above)?);
            was.get(apart.clone())?.contains('#').then_some(apart)
        });
    if let Some(kept) = kept
        && let Some(rest) = doc.to_string().strip_prefix(&was[..kept.start])
    {
        let rest = rest.trim_start_matches(['\n', '\r']);
        let kept = match rest.is_empty() {
            true => was[..kept.end].trim_end().to_string() + "\n",
            false => was[..kept.end].to_string(),
        };
        if let Ok(with) = (kept + rest).parse() {
            *doc = with;
        }
    }
    true
}

/// Where what stands before the `item` at `key` is in the text they were read from: before the key
/// of a value, before the header of a table, and before the first of what it holds for a table
/// that has no header of its own.
fn written_above(key: &toml_edit::Key, item: &Item) -> Option<std::ops::Range<usize>> {
    match item {
        Item::Table(table) if table.is_implicit() || table.is_dotted() => table
            .iter()
            .filter_map(|(name, item)| written_above(table.key(name)?, item))
            .min_by_key(|above| above.start),
        Item::Table(table) => table.decor().prefix()?.span(),
        Item::ArrayOfTables(tables) => tables.iter().next()?.decor().prefix()?.span(),
        _ => key.leaf_decor().prefix()?.span(),
    }
}

/// Push `rule` into `arr` unless an exact-string match is already present, reporting which.
fn push_outcome(arr: &mut Array, rule: &str) -> AddOutcome {
    if arr.iter().any(|v| v.as_str() == Some(rule)) {
        return AddOutcome::AlreadyPresent;
    }
    append_entry(arr, Value::from(rule));
    AddOutcome::Added { created_mode: None }
}

/// Split a dotted key into its segments, rejecting an empty key or an empty segment (`a..b`).
pub(crate) fn split_key(key: &str) -> Result<Vec<String>, ManageError> {
    if key.is_empty() {
        return Err(ManageError::BadKey(key.to_string()));
    }
    // A quoted segment keeps its dots, which is the only way to address a key that contains one —
    // and every secret does, since it is keyed by host: `secret."api.example.com".from`. Splitting
    // on every dot would walk straight through the quotes and build `secret.'"api'.example…`, a
    // nonsense table the schema happens to accept, so the write would be reported as a success.
    //
    // TOML spells a quoted key two ways — basic (`"…"`) and literal (`'…'`) — so the state is which
    // quote opened the segment, not merely whether one did. Tracking the basic form alone would
    // send `secret.'api.example.com'.from` down the very path described above, splitting it into
    // `secret`, `'api`, `example`, `com'`, `from` and writing a table the schema accepts while the
    // credential the user named stays undeclared.
    //
    // A quote opens a segment and closes it, as in TOML, and nowhere else. Read otherwise,
    // `network"."allow` would be the one key `network.allow` at the root, a key nothing reads,
    // written and reported as set while the `[network]` list it spells stays as it was. TOML has no
    // such key, so it is refused, as is a segment that goes on past its closing quote.
    let bad = || ManageError::BadKey(key.to_string());
    let mut segments = Vec::new();
    let mut chars = key.chars().peekable();
    loop {
        let mut current = String::new();
        match chars.peek().copied() {
            Some(open @ ('"' | '\'')) => {
                chars.next();
                loop {
                    match chars.next() {
                        Some(c) if c == open => break,
                        Some(c) => current.push(c),
                        // An unbalanced quote would otherwise swallow the rest of the key.
                        None => return Err(bad()),
                    }
                }
                segments.push(current);
                match chars.next() {
                    None => break,
                    Some('.') => {}
                    Some(_) => return Err(bad()),
                }
            }
            _ => {
                let mut ended = true;
                for c in chars.by_ref() {
                    match c {
                        '.' => {
                            ended = false;
                            break;
                        }
                        '"' | '\'' => return Err(bad()),
                        c => current.push(c),
                    }
                }
                segments.push(current);
                if ended {
                    break;
                }
            }
        }
    }
    if segments.iter().any(String::is_empty) {
        return Err(bad());
    }
    Ok(segments)
}

/// Descend `parents` (a split key's segments up to its leaf) to the table that holds the leaf,
/// creating any missing parent on the way. This is the descent every *writing* verb makes, written
/// once so `set` and `add`/`rm` can never answer the same shape differently.
///
/// A created parent is **implicit**, so one made only to reach the leaf does not render as an empty
/// header of its own: `add network.groups.infra …` would otherwise write a bare `[network]` above
/// `[network.groups]`, and `set task.build.description …` a bare `[task]` above `[task.build]` —
/// each of which reads like a table someone meant to fill in. An *existing* parent is descended
/// through whether it is a regular or an inline table, so a leaf inside `network = { … }` is
/// reached rather than refused as non-scalar.
///
/// `key` is the whole dotted key, carried only for the error, and the error names the **parent**:
/// on a file holding `network = "deny"`, both `add network.allow …` and `set network.stats …` must
/// say that `network` is a bare posture. Saying the leaf "is an array or table" would point at the
/// wrong key entirely — nothing of that name is in the file. It is named by its whole path: the
/// `network` of an app is not the one the top of the file may hold beside it.
fn parent_table_mut<'d>(
    doc: &'d mut DocumentMut,
    parents: &[String],
    key: &str,
) -> Result<&'d mut dyn TableLike, ManageError> {
    let mut table: &mut dyn TableLike = doc.as_table_mut();
    for (depth, seg) in parents.iter().map(String::as_str).enumerate() {
        if !table.contains_key(seg) {
            let mut created = Table::new();
            created.set_implicit(true);
            table.insert(seg, Item::Table(created));
        }
        // What `seg` holds, should it be no table: the refusal names it.
        let at = &parents[..=depth];
        let held = NotTable::of(table.get(seg), at);
        table = table
            .get_mut(seg)
            .and_then(Item::as_table_like_mut)
            .ok_or_else(|| {
                let parent = super::schema::render_path(at);
                ManageError::ParentNotTable(parent, key.to_string(), held)
            })?;
    }
    Ok(table)
}

/// Descend `parents` to the table that holds the leaf without creating anything; `None` when a
/// parent is absent or holds something that is not a table. Both regular and inline tables are
/// descended, so a key inside `network = { … }` is found rather than reported as absent.
///
/// This is the descent the verbs that only *read* the leaf make — `get`, so a missing parent is
/// "no such key" rather than a materialized table in a file the caller never asked to write.
fn existing_parent<'d>(doc: &'d Table, parents: &[String]) -> Option<&'d dyn TableLike> {
    let mut table: &dyn TableLike = doc;
    for seg in parents.iter().map(String::as_str) {
        table = table.get(seg).and_then(Item::as_table_like)?;
    }
    Some(table)
}

/// [`existing_parent`] for a verb that removes the leaf it finds (`unset`). Rust cannot be generic
/// over mutability, so the same descent is spelled twice; a missing parent still means the key was
/// already absent, and nothing is created on the way to discovering that.
fn existing_parent_mut<'d>(
    doc: &'d mut DocumentMut,
    parents: &[String],
) -> Option<&'d mut dyn TableLike> {
    let mut table: &mut dyn TableLike = doc.as_table_mut();
    for seg in parents.iter().map(String::as_str) {
        table = table.get_mut(seg).and_then(Item::as_table_like_mut)?;
    }
    Some(table)
}

/// The writer guard of one config file: a verb that edits the file holds it from the read its edit
/// starts from to the moment its caller has attested to the text it wrote, so two writers take
/// turns instead of the later one writing back a document read before the earlier one's write.
///
/// Without it two learning runs ending together on one `.sbx.toml` each wrote their own rules over
/// a read that lacked the other's, and one run's rules were lost; and a writer that re-trusted
/// after the other had written left a marker that matched neither file, so the next launch read
/// the project as changed.
///
/// Carried by [`Written`] and [`RemoveOutcome::Removed`] rather than released when the edit
/// returns, because the attestation is the caller's and happens after the write. A thread that
/// edits the same file again while it still holds an earlier outcome shares the guard it already
/// holds ([`HELD`]) rather than waiting on it: the `flock` is exclusive per open, so a second open
/// in that thread would wait for itself forever. Sharing is sound there because the edits of this
/// module never call one another, so one thread never has two of them between read and write.
///
/// `None` when no guard could be named, which is when there is no trust store directory to place
/// it under. The edit then proceeds unguarded, as every edit did before the guard existed.
pub(crate) struct WriteGuard(
    // Held for its `Drop`: closing the fd is what releases the `flock`.
    Option<std::rc::Rc<std::fs::File>>,
);

thread_local! {
    /// The writer guards this thread holds, by guard path, for [`hold_for_write`] to share rather
    /// than open a second time ([`WriteGuard`]). Weak, so the last outcome dropped releases it.
    static HELD: std::cell::RefCell<std::collections::HashMap<PathBuf, std::rc::Weak<std::fs::File>>> =
        std::cell::RefCell::default();
}

impl std::fmt::Debug for WriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "WriteGuard(held)"
        } else {
            "WriteGuard(none)"
        })
    }
}

/// Two outcomes are equal on what they say about the file; which one holds a guard is not part
/// of that.
impl PartialEq for WriteGuard {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for WriteGuard {}

/// Where the writer guard of the config file `config` lives under `root`: `write-locks/` and the
/// hash of the file's canonical location ([`crate::trust::canonical_path`]), so every spelling of
/// one file — relative, through a linked directory — names one guard, and two files never share
/// one.
///
/// The hash is over the path's bytes. For a UTF-8 path those are the bytes the trust marker hashes,
/// so the guard keeps the marker's key; a path that is not UTF-8, which no marker can name, still
/// names a guard of its own rather than leaving its edits unguarded.
///
/// Under the trust store and never beside the file: a project's `.sbx.toml` sits in a tree its cage
/// writes, where a guard file could be planted or held by the cage to stall every write, while the
/// trust store is a control-plane root a launch shows a cage empty. The exception is the one the
/// security model names for every root: a bind declared at or inside the trust store shows it,
/// read-only, and a `flock` needs no more than a read-only open, so such a cage can hold a guard
/// and keep an edit of that file waiting.
fn guard_path(root: &Path, config: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    let canonical = crate::trust::canonical_path(config);
    root.join("write-locks")
        .join(crate::trust::hash_bytes(canonical.as_os_str().as_bytes()))
}

/// The root [`guard_path`] places guards under: the trust store directory.
#[cfg(not(test))]
fn guard_root(_config: &Path) -> Option<PathBuf> {
    crate::trust::default_store_dir()
}

/// The root [`guard_path`] places guards under in a unit test: the directory of the file, which
/// the test's own fixture owns, so the suite never writes the trust store of the user running it.
#[cfg(test)]
fn guard_root(config: &Path) -> Option<PathBuf> {
    config.parent().map(Path::to_path_buf)
}

/// Take the writer guard of the config file at `path` ([`WriteGuard`]), waiting while another sbx
/// holds it, after saying so.
fn hold_for_write(path: &Path) -> Result<WriteGuard, ManageError> {
    let Some(root) = guard_root(path) else {
        return Ok(WriteGuard(None));
    };
    let guard = guard_path(&root, path);
    if let Some(file) = HELD.with_borrow(|held| held.get(&guard).and_then(std::rc::Weak::upgrade)) {
        return Ok(WriteGuard(Some(file)));
    }
    let waiting = |held: &Path| crate::diag::note(&wait_note(path, held));
    let file = std::rc::Rc::new(
        crate::sandbox::flock_at(&guard, true, Some(&waiting)).map_err(|e| {
            ManageError::Write(
                path.to_path_buf(),
                format!(
                    "cannot take its writer guard {}: {e}",
                    crate::diag::visible_path(&guard)
                ),
            )
        })?,
    );
    HELD.with_borrow_mut(|held| {
        held.retain(|_, file| file.strong_count() > 0);
        held.insert(guard, std::rc::Rc::downgrade(&file));
    });
    Ok(WriteGuard(Some(file)))
}

/// The note [`hold_for_write`] gives while another sbx holds the writer guard `held` of the config
/// file at `path`. Both are written out: the file is the one a `-c` names, and a line break in
/// either would start a line of its own.
fn wait_note(path: &Path, held: &Path) -> String {
    format!(
        "waiting for another sbx writing `{}` (it holds `{}`)",
        crate::diag::visible_path(path),
        crate::diag::visible_path(held)
    )
}

/// Parse the file into an editable document, treating an absent file as an empty one (so a `set`
/// can create it and a `get`/`unset` simply finds nothing).
///
/// The bytes come through [`super::safety::read_safe_bytes`], the gate a launch applies to every
/// config file, so the edit plane and the launch plane agree on which files exist to be acted on. A
/// plain `read_to_string` here would let `sbx config set` rewrite a world-writable `.sbx.toml` and
/// report success on a file the loader then refuses, let `sbx config get` print a value no launch
/// would use, and let a non-regular target stall the verb in the open with no diagnostic at all
/// (`-c <fifo>` hanging until killed).
///
/// `sbx config edit` is unaffected and remains the way to open a file that has not been vetted: it
/// hands the path to `$EDITOR`, and each read it makes of the file itself, before the editor runs
/// and once it has saved, goes through this gate. What the gate refuses here is a *silent* edit of
/// a file whose owner or mode says its content is not exclusively yours.
fn read_or_empty(path: &Path) -> Result<DocumentMut, ManageError> {
    read_existing(path).map(|(doc, _)| doc)
}

/// [`read_or_empty`], with whether the file was there: the read that found it says so, rather than
/// a second look at the path, which a cage that writes the project tree could answer differently.
fn read_existing(path: &Path) -> Result<(DocumentMut, bool), ManageError> {
    let read = super::safety::read_safe_bytes(path);
    held_to_admission(path, &read)?;
    let existed = read.is_ok();
    match read {
        // The gate hands back bytes, so the text conversion is explicit here. TOML is UTF-8 by
        // definition, so bytes that are not text are a malformed document rather than a read
        // failure, and the message says which of the two it is.
        Ok(bytes) => String::from_utf8(bytes)
            .map_err(|_| ManageError::Parse(path.to_path_buf(), "not UTF-8 text".into()))?
            .parse::<DocumentMut>()
            .map_err(|e| {
                ManageError::Parse(
                    path.to_path_buf(),
                    crate::diag::visible_lines(&e.to_string()),
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DocumentMut::new()),
        Err(e) => Err(ManageError::Read(e.to_string())),
    }
    .map(|doc| (doc, existed))
}

thread_local! {
    /// What each trust-gated write in this thread was admitted on, by path ([`admit_write`]).
    static ADMITTED: std::cell::RefCell<std::collections::HashMap<PathBuf, Admitted>> =
        std::cell::RefCell::default();
}

/// What a trust-gated write was admitted on.
struct Admitted {
    /// The file as its admission read it.
    judged: crate::trust::ConfigRead,
    /// Whether the write's own read has matched it since.
    verified: bool,
    /// For a write trusted as it lands, the config whose trust that is, and the files it covered
    /// when it was judged ([`Admission::blessing`]).
    blessed: Option<(PathBuf, crate::trust::TrustInputs)>,
}

/// Holds the write that follows to what its admission read ([`admit_write`]), until it drops.
pub(crate) struct Admission(PathBuf);

impl Admission {
    /// Have the write refused before it lands when the trust to be recorded with it, that of the
    /// config at `config`, would cover a file that is none of `covered`, those its verdict was given
    /// over.
    pub(crate) fn blessing(self, config: &Path, covered: &crate::trust::TrustInputs) -> Self {
        ADMITTED.with_borrow_mut(|admitted| {
            if let Some(admitted) = admitted.get_mut(&self.0) {
                admitted.blessed = Some((config.to_path_buf(), covered.clone()));
            }
        });
        self
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        ADMITTED.with_borrow_mut(|admitted| {
            admitted.remove(&self.0);
        });
    }
}

/// Hold the write that follows at `path` to `read`, what the admission of a trust-gated write
/// judged ([`crate::trust::admission`]).
///
/// The write reads the file again, under its guard ([`read_or_empty`]), and the project tree is
/// writable from inside a cage. A `.sbx.toml` present when a session launched is read-only there,
/// but one absent then is not: a file the cage put in place between the two reads would be written
/// into and then attested as sbx's own text, `[network] mode = "allow"` included. The write is
/// refused instead when its read is not `read`, and a caller blesses only a write whose read
/// matched ([`admission_verified`]).
pub(crate) fn admit_write(path: &Path, read: crate::trust::ConfigRead) -> Admission {
    ADMITTED.with_borrow_mut(|admitted| {
        let admission = Admitted {
            judged: read,
            verified: false,
            blessed: None,
        };
        admitted.insert(path.to_path_buf(), admission);
    });
    Admission(path.to_path_buf())
}

/// Whether the write admitted at `path` read what its admission judged. False when no admission is
/// held at `path`: a caller that forgot to take one, or named the file another way, refuses to
/// bless rather than attesting a read nothing checked.
pub(crate) fn admission_verified(path: &Path) -> bool {
    ADMITTED.with_borrow(|admitted| admitted.get(path).is_some_and(|held| held.verified))
}

/// Refuse a read that is not what the admission held at `path` judged ([`admit_write`]), and mark
/// one that is. A read with no admission held passes: a write that blesses nothing needs none.
fn held_to_admission(path: &Path, read: &std::io::Result<Vec<u8>>) -> Result<(), ManageError> {
    use crate::trust::ConfigRead;
    ADMITTED.with_borrow_mut(|admitted| {
        let Some(held) = admitted.get_mut(path) else {
            return Ok(());
        };
        let same = match (&held.judged, read) {
            (ConfigRead::Absent, Err(e)) => e.kind() == std::io::ErrorKind::NotFound,
            (ConfigRead::Bytes(judged), Ok(now)) => judged == now,
            _ => false,
        };
        if same {
            held.verified = true;
            Ok(())
        } else {
            Err(ManageError::ChangedSinceChecked(path.to_path_buf()))
        }
    })
}

/// Refuse `text` at `path` when the trust the write is to be blessed with would cover a file its
/// admission did not judge ([`Admission::blessing`]).
///
/// The write that names the file itself goes through without its trust, which a review then gives. A
/// file that moved under a write that has nothing to do with it is reviewed first.
fn held_to_blessing(path: &Path, text: &str) -> Result<(), ManageError> {
    ADMITTED.with_borrow(|admitted| {
        let held = admitted.get(path);
        let Some((held, (config, covered))) =
            held.and_then(|held| Some((held, held.blessed.as_ref()?)))
        else {
            return Ok(());
        };
        let refused = |bytes: &[u8]| match crate::trust::trust_inputs_for(config, bytes) {
            Ok(inputs) => Ok(crate::trust::unjudged(config, bytes, &inputs, covered)),
            Err(e) => Err(format!("{e}; nothing was written")),
        };
        let word = path_word(config);
        let why = match refused(text.as_bytes()) {
            Ok(None) => return Ok(()),
            Ok(Some(why)) if refused(held.judged.bytes()) == Ok(None) => format!(
                "{why}, so nothing was written — make the change without `--trust`, then run `sbx \
                 trust {word}`, which shows what that file holds"
            ),
            Ok(Some(why)) => format!(
                "{why}, so nothing was written — run `sbx trust {word}`, which shows what changed, \
                 then retry"
            ),
            Err(why) => why,
        };
        Err(ManageError::CannotBless(path.to_path_buf(), why))
    })
}

/// Write the document atomically (temp sibling then rename), so a crash mid-write never leaves a
/// truncated config a launch would then fail to parse. Creates the parent directory as needed —
/// the global config dir (or an explicit `-c dir/file.toml` whose directory does not exist yet)
/// may be absent on a first write.
///
/// A fresh file is written owner-only (`0600`), independent of the caller's umask, so sbx's own
/// write always passes its safety gate (a world-writable config is later refused); an existing
/// regular file keeps its mode ([`write_text`]), its line endings and its byte-order mark
/// ([`written_like`]), and what was added goes below the comments of what comes before it
/// ([`super::comments::rendered`]). The temp name carries the pid so two concurrent
/// writers do not collide. Returns the exact text written, so a caller that must then attest to the
/// file's *content* can hash what it composed instead of reading the path back — see [`Written`].
fn write_doc(path: &Path, doc: &DocumentMut) -> Result<String, ManageError> {
    let held = super::safety::read_safe_bytes(path).unwrap_or_default();
    let text = written_like(&held, super::comments::rendered(doc));
    held_to_blessing(path, &text)?;
    write_text(path, &text, Some(0o600))?;
    Ok(text)
}

/// `text`, which a document renders with bare line feeds outside its strings and no byte-order mark,
/// written as `held` is: with the carriage returns of a file whose every line has one, and with its
/// mark. An edit of one key then changes the lines of that key alone.
fn written_like(held: &[u8], mut text: String) -> String {
    let mut ends = memchr::memchr_iter(b'\n', held).peekable();
    if ends.peek().is_some() && ends.all(|end| held[..end].ends_with(b"\r")) {
        text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    if held.starts_with("\u{feff}".as_bytes()) {
        text.insert(0, '\u{feff}');
    }
    text
}

/// The file `path` leads to when `path` is itself a link, followed to its end
/// ([`super::load::reached`]): the file sbx writes no config over the link to
/// ([`ManageError::Link`]). `None` for any other entry, and where there is none.
pub(crate) fn link_at(path: &Path) -> Option<PathBuf> {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_symlink())
        .then(|| super::load::reached(path))
}

/// Why a config write to `link` is refused ([`ManageError::Link`]), and `way`: the command that
/// reaches `target`, the file it leads to, by name. A verb that takes `-c` names that flag; the
/// others, which take none, name the editor.
pub(crate) fn link_refusal(link: &Path, target: &Path, way: &str) -> String {
    format!(
        "{} is a link to {}{}: sbx writes no config over a link, which would put a file of its \
         own in the link's place and leave the file it leads to as it was — name that file \
         instead: {way}",
        crate::diag::visible_path(link),
        crate::diag::visible_path(target),
        entry_named(target),
    )
}

/// What the file at `path` is to the loader when it is an entry of the config directory, as a
/// refusal names it after the path: the global config, an app's profile, a bundle or an egress
/// group. Nothing for any other file.
fn entry_named(path: &Path) -> String {
    use super::load::ConfigShape;
    let name = || crate::diag::visible(&super::load::entry_stem(path));
    match super::load::config_shape(path) {
        ConfigShape::Global => ", the global config".to_string(),
        ConfigShape::Profile => format!(", the profile of app `{}`", name()),
        ConfigShape::Bundle => format!(", bundle `{}`", name()),
        ConfigShape::Group => format!(", egress group `{}`", name()),
        ConfigShape::Layer => String::new(),
    }
}

/// Write `text` to `path` on the terms [`write_doc`] describes — the body of it, shared with every
/// other place sbx writes a config file it composed: `sbx bundle export --out`, `sbx net groups
/// export --out` and `sbx app export --out`. A fragment written straight through leaves a truncated
/// file at a destination whose whole purpose is to be imported back, which is the half-write this
/// function exists to prevent for the config itself. It is taken as bytes, since a profile is
/// exported as its file holds it, in whatever encoding.
///
/// `fresh_mode` is what a new file is given; a regular file already at `path` keeps its own mode
/// and its group either way, or loses what the mode gives the group where this user may not put the
/// file in it. With a `fresh_mode`, sbx is writing its own config, and a link at `path` is refused
/// ([`ManageError::Link`]) with nothing written: replaced, it would leave the file a launch read
/// through it as it was. Without one, a link, or any other entry that is not a directory, is
/// replaced as if nothing were there: the link's target is not the file replaced, so its mode is
/// not the one kept. A directory there fails the rename. With a `fresh_mode`, a parent
/// directory that does not exist yet is created owner-only, like every other directory sbx creates
/// for itself (`Layout::ensure`, `config edit`, the profile, bundle and group imports): one left at
/// the umask lists the names of an operator's apps and bundles to every other uid. An existing
/// directory is left as it is. The two callers want different answers and neither should inherit
/// the other's: sbx's config is `0600` so its own write always passes the safety gate that later
/// refuses a world-writable config, while an exported fragment is an artifact meant to be handed to
/// someone else, and the guide shows `sbx bundle export > bundles.toml` beside `--out`. `None`
/// leaves the umask to decide, which is what makes those two spellings produce the same file.
pub(crate) fn write_text(
    path: &Path,
    text: impl AsRef<[u8]>,
    fresh_mode: Option<u32>,
) -> Result<(), ManageError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    if fresh_mode.is_some()
        && let Some(target) = link_at(path)
    {
        return Err(ManageError::Link(path.to_path_buf(), target));
    }
    let err = |e: std::io::Error| ManageError::Write(path.to_path_buf(), e.to_string());
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    match fresh_mode {
        Some(_) => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
        None => std::fs::create_dir_all(dir),
    }
    .map_err(err)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sbx.toml");
    // The mode of the file being replaced, when there is one: a link is replaced, not written
    // through, so its target is not that file and lends the new one nothing, and neither does an
    // entry that is not a regular file.
    let there = std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file());
    let mode = there
        .as_ref()
        .map(|m| m.permissions().mode() & 0o777)
        .or(fresh_mode);
    let group = there.map(|m| m.gid());
    // The temp name carries a sequence number as well as the pid. The pid separates two processes;
    // within one it separates nothing, and two threads writing different config files under the same
    // directory — a launch resolving while `sbx net allow --save` writes — would otherwise pick the
    // same name and have one of them remove the other's temp on its way in.
    let tmp = dir.join(format!(
        ".{name}.sbx-tmp.{}.{}",
        std::process::id(),
        crate::sandbox::atomicfile::unique()
    ));
    if let Err(e) = write_restricted(&tmp, text.as_ref(), mode, group) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(e));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        err(e)
    })?;
    // The bytes are already on the device (`write_restricted` syncs before it returns); this is the
    // directory entry the `rename` created. Together they are what makes a config file survive a
    // power cut as either its old contents or its new ones — never as a present, right-sized file of
    // zeros, which is the shape a reader cannot tell from a config the user emptied on purpose.
    crate::sandbox::atomicfile::sync_dir(dir);
    Ok(())
}

/// An empty config file made for an editor to fill ([`blank_for_editor`]). Dropped, it takes the
/// file away again when it is still the one made and still empty, so an editor that saved nothing
/// leaves nothing behind. An editor may save by putting a file of its own in its place, which has
/// the umask's mode: that one is given the mode the blank had.
pub(crate) struct Blank {
    path: PathBuf,
    file: std::fs::File,
}

impl Drop for Blank {
    fn drop(&mut self) {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
        let (Ok(made), Ok(there)) = (self.file.metadata(), std::fs::symlink_metadata(&self.path))
        else {
            return;
        };
        if (made.dev(), made.ino()) == (there.dev(), there.ino()) {
            if there.len() == 0 {
                let _ = std::fs::remove_file(&self.path);
            }
        } else if there.is_file()
            && let Ok(saved) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path)
        {
            let _ = saved.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Make the config file at `path` for an editor to fill when nothing is there: owner-only, as a
/// file [`write_doc`] writes is, where an editor left to create it gives it the umask's mode. The
/// mode is on the file from its creation, so what the editor saves is never more readable than it.
///
/// `None` where an entry is already there, a link included, and where the file cannot be made: the
/// editor is then handed the path as it is, and says itself what it cannot save.
pub(crate) fn blank_for_editor(path: &Path) -> Option<Blank> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .ok()?;
    Some(Blank {
        path: path.to_path_buf(),
        file,
    })
}

/// Fill `path` with `text`, never leaving the bytes in a file more readable than `mode` allows.
///
/// The order matters: a file is created owner-only and *widened* afterwards, because widening a
/// mode has no window while tightening one does. `std::fs::write` creates at the umask's mode —
/// `0644` under the common one — so writing first and tightening after would publish the content,
/// briefly, to every reader of a directory sbx does not own (`~/.config/sbx`, a project tree).
///
/// `mode` of `None` is the caller asking for the umask's own answer, and then there is nothing to
/// restrict: the transient mode and the final one are the same file a shell redirect would leave.
///
/// `group` is the group `mode` speaks of, that of the file being replaced. It is given before the
/// mode is widened, and where it cannot be, what `mode` gives it is left out: it would go to this
/// user's own group instead.
fn write_restricted(
    path: &Path,
    text: &[u8],
    mode: Option<u32>,
    group: Option<u32>,
) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let mut file = create_restricted(path, mode)?;
    file.write_all(text)?;
    if let Some(mut mode) = mode {
        if let Some(group) = group
            && file.metadata()?.gid() != group
            && std::os::unix::fs::fchown(&file, None, Some(group)).is_err()
        {
            mode &= !0o070;
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    // Durable before the caller renames it into place. A `rename` orders itself against the data
    // only if the data is already on the device: without this, a machine that loses power just after
    // the rename can come back with the config path pointing at an inode whose blocks were never
    // written. What a config file is read for makes that the worst of the three outcomes — an empty
    // one parses, and answers every question with a default.
    file.sync_all()
}

/// Create `path` empty, owner-only when `mode` states one, ready to be written into.
///
/// **Unlinked first, then created exclusively**, and that pairing is what keeps the write inside the
/// directory it names. The temp is `.{name}.sbx-tmp.{pid}.{seq}` — a name with no random part; the
/// sequence separates two writers inside one process, it is not a secret — and the
/// directory it lands in is not always one sbx owns: [`write_restricted`]'s own doc names "a project
/// tree" beside `~/.config/sbx`, and a project tree is bound **read-write into the cage**. Untrusted
/// in-cage code can therefore pre-create that name, and pids are a small enough space to simply
/// cover. Opening `O_CREAT|O_TRUNC` followed the entry it found: a symlink there sent the config
/// sbx was about to write to whatever it pointed at, and the `rename` then installed the link itself
/// at the real config path. `remove_file` unlinks the entry rather than following it, and
/// `create_new` refuses to open anything it did not just make — `O_NOFOLLOW` says the same thing
/// twice, deliberately, because this one is load-bearing.
///
/// A stale temp from a crashed predecessor holding this pid is still recovered; it is removed rather
/// than reused, which is the same outcome by a route that cannot be redirected. Since the open now
/// always creates, `OpenOptions::mode` always applies — and it is still the mode on the *open* that
/// matters rather than a later `fchmod`, because a descriptor another reader opened while the file
/// was `0644` keeps the access it was granted and a later `chmod` does not revoke it.
///
/// Split out from [`write_restricted`] because the property is about the file *while it is still
/// empty*, which is the only moment a test can read it.
fn create_restricted(path: &Path, mode: Option<u32>) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    // Not `?`: the ordinary case is that nothing is there, and `NotFound` is not a failure.
    let _ = std::fs::remove_file(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW);
    if mode.is_some() {
        opts.mode(0o600);
    }
    opts.open(path)
}

/// What the write gate says of a whole document put forward for a config file ([`judge_document`]).
#[derive(Debug, Default)]
pub(crate) struct DocumentVerdict {
    /// The faults the document has and the file did not: each refuses the write.
    pub(crate) brought: Vec<String>,
    /// The faults the document keeps of those the file held. They refuse no write that leaves them
    /// as they are: the document may be repairing one of several, and it was shown whole.
    pub(crate) held: Vec<String>,
    /// What the load ignores or drops of the document that it did not of the file.
    pub(crate) notes: Vec<String>,
}

/// Judge `text` as the whole new content of the config file at `path`, which holds `before`: the
/// gate the key-writing verbs put an edit through ([`admit_edit`]), over a document rather than
/// over a key.
pub(crate) fn judge_document(path: &Path, before: &str, text: &str) -> DocumentVerdict {
    judge_document_beside(path, before, text, &BTreeMap::new())
}

/// [`judge_document`] of a document to be written once the egress groups of `coming`, their entries
/// under their names, are: it may name them.
pub(crate) fn judge_document_beside(
    path: &Path,
    before: &str,
    text: &str,
    coming: &BTreeMap<String, Vec<String>>,
) -> DocumentVerdict {
    if text.len() as u64 > super::safety::MAX_CONFIG_BYTES {
        return DocumentVerdict {
            brought: vec![format!(
                "it is larger than {} bytes, the most sbx reads of a config file",
                super::safety::MAX_CONFIG_BYTES
            )],
            ..DocumentVerdict::default()
        };
    }
    let shape = super::load::config_shape(path);
    let doc = match text.parse::<DocumentMut>() {
        Ok(doc) => doc,
        Err(e) => {
            return DocumentVerdict {
                brought: vec![crate::diag::visible_lines(&e.to_string())],
                ..DocumentVerdict::default()
            };
        }
    };
    let groups = super::load::net_groups_with(coming);
    let faults = layer_faults_among(before, &doc, shape, &groups);
    let was = before.parse::<DocumentMut>().unwrap_or_default();
    let brought = faults_beyond(&faults, &layer_faults_among(before, &was, shape, &groups));
    let held = faults_beyond(&faults, &brought);
    let mut notes = Vec::new();
    if faults.is_empty() {
        notes = introduced_notes_among(path, before, &doc, shape, &groups);
        notes.extend(introduced_drops(path, before, &doc, shape));
    }
    DocumentVerdict {
        brought,
        held,
        notes,
    }
}

/// Write `text` as the whole new content of the config file at `path`, over the content `judged`
/// read of it, and only over that: a file that changed since is left as it is
/// ([`ManageError::ChangedSinceChecked`]). A document [`judge_document`] finds bringing a fault is
/// refused before anything is written.
///
/// The document is a person's edit of the whole file, so what it holds is not weighed key by key,
/// and a file that does not parse can be repaired through it.
pub(crate) fn replace_document(
    path: &Path,
    judged: crate::trust::ConfigRead,
    text: &str,
) -> Result<Written<()>, ManageError> {
    use crate::trust::ConfigRead;
    let writing = hold_for_write(path)?;
    let before = match &judged {
        ConfigRead::Absent => String::new(),
        ConfigRead::Bytes(bytes) => String::from_utf8(bytes.clone())
            .map_err(|_| ManageError::Parse(path.to_path_buf(), "not UTF-8 text".into()))?,
        ConfigRead::Unreadable => {
            let why = super::safety::read_safe_bytes(path).err();
            let why = why.map_or_else(|| "it could not be read".to_string(), |e| e.to_string());
            return Err(ManageError::Read(why));
        }
    };
    let verdict = judge_document(path, &before, text);
    if !verdict.brought.is_empty() {
        return Err(ManageError::DocumentFaults(verdict.brought));
    }
    let _admission = admit_write(path, judged);
    held_to_admission(path, &super::safety::read_safe_bytes(path))?;
    write_text(path, text, Some(0o600))?;
    Ok(Written {
        writing,
        outcome: (),
        text: text.to_string(),
        notes: verdict.notes,
        ignored: false,
    })
}

/// Remove the config file at `path`, which `judged` read, while it is still what was read: the
/// guard and the check of [`replace_document`], for a file taken away whole. Where `path` is a
/// link, the link goes and the file it leads to stays.
pub(crate) fn remove_document(
    path: &Path,
    judged: crate::trust::ConfigRead,
) -> Result<(), ManageError> {
    let _writing = hold_for_write(path)?;
    let _admission = admit_write(path, judged);
    held_to_admission(path, &super::safety::read_safe_bytes(path))?;
    std::fs::remove_file(path)
        .map_err(|e| ManageError::Write(path.to_path_buf(), format!("cannot remove it: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a file says of itself outlives the first key of it: a removal takes the comments that
    /// touch the key and leaves in place those a blank line sets apart, whatever the key is and
    /// whatever follows it.
    #[test]
    fn a_removal_leaves_the_comments_set_apart_from_the_key() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.join(".sbx.toml");
        let head = "# Réglages du projet.\n# Voir le wiki.\n\n";
        for (key, before, after) in [
            // The comment that touches the key goes with it, and the next key takes its place.
            (
                "gpu",
                "{head}# carte graphique\ngpu = true\naudio = true\n",
                "{head}audio = true\n",
            ),
            (
                "gpu",
                "{head}gpu = true\n\n# son\naudio = true\n",
                "{head}# son\naudio = true\n",
            ),
            // What follows is a table, or nothing.
            (
                "gpu",
                "{head}gpu = true\n\n[network]\nmode = \"deny\"\n",
                "{head}[network]\nmode = \"deny\"\n",
            ),
            (
                "gpu",
                "{head}gpu = true\n",
                "# Réglages du projet.\n# Voir le wiki.\n",
            ),
            // A table, by its header, by the one of a table under it, and by dotted keys.
            (
                "network",
                "{head}# réseau\n[network]\nmode = \"deny\"\n\n[limits]\ntasks_max = 64\n",
                "{head}[limits]\ntasks_max = 64\n",
            ),
            (
                "app",
                "{head}[app.a]\ncmd = [\"x\"]\n\n[limits]\ntasks_max = 64\n",
                "{head}[limits]\ntasks_max = 64\n",
            ),
            (
                "fs",
                "{head}fs.deny = [\"a\"]\nfs.scan = [\"b\"]\ngpu = true\n",
                "{head}gpu = true\n",
            ),
            // Below the first key, and inside a table.
            (
                "audio",
                "gpu = true\n\n# -- son --\n\n# le micro\naudio = true\ndbus = true\n",
                "gpu = true\n\n# -- son --\n\ndbus = true\n",
            ),
            (
                "network.mute",
                "[network]\nmode = \"deny\"\n\n# -- bruit --\n\nmute = [\"a.test\"]\n\n[limits]\ntasks_max = 64\n",
                "[network]\nmode = \"deny\"\n\n# -- bruit --\n\n[limits]\ntasks_max = 64\n",
            ),
            // Indented, where what comes before the key on its line is no blank line.
            (
                "network.mute",
                "[network]\n  # bruit\n  mute = [\"a.test\"]\n  mode = \"deny\"\n",
                "[network]\n  mode = \"deny\"\n",
            ),
            (
                "network.mute",
                "[network]\n  # -- bruit --\n\n  # le CI\n  mute = [\"a.test\"]\n  mode = \"deny\"\n",
                "[network]\n  # -- bruit --\n\n  mode = \"deny\"\n",
            ),
            // Nothing is set apart: the comment is the key's.
            (
                "gpu",
                "# carte graphique\ngpu = true\naudio = true\n",
                "audio = true\n",
            ),
        ] {
            let [before, after] = [before, after].map(|text| text.replace("{head}", head));
            std::fs::write(&path, &before).unwrap();
            assert!(unset(&path, key).expect(&before).outcome, "{before}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), after, "{before}");
        }
        // The last rule of a list takes the list with it, by the same rule.
        for (app, at) in [(None, "network"), (Some("a"), "app.a.network")] {
            let header = format!("[{at}]\nmode = \"deny\"\n{head}# le CI\n");
            std::fs::write(
                &path,
                format!("{header}allow = [\"x.test\"]\ndeny = [\"y.test\"]\n"),
            )
            .unwrap();
            let removed = remove_egress_rule(&path, app, EgressList::Allow, "x.test").unwrap();
            assert!(matches!(removed, RemoveOutcome::Removed { .. }));
            let left = std::fs::read_to_string(&path).unwrap();
            let expected = format!("[{at}]\nmode = \"deny\"\n{head}deny = [\"y.test\"]\n");
            assert_eq!(left, expected);
        }
    }

    /// [`super::add_proc_rule`] with no posture below the file.
    fn add_proc_rule(
        path: &Path,
        app: Option<&str>,
        list: ProcList,
        rule: &str,
    ) -> Result<Written<AddOutcome>, ManageError> {
        super::add_proc_rule(path, app, list, rule, &ProcPolicy::off())
    }

    /// [`super::add_learned_proc_rules`] with no posture below the file.
    fn add_learned_proc_rules(
        path: &Path,
        app: Option<&str>,
        rules: &[String],
    ) -> Result<Written<LearnedProcWrite>, ManageError> {
        super::add_learned_proc_rules(path, app, rules, &ProcPolicy::off())
    }

    #[test]
    fn a_learning_write_sets_the_posture_its_rules_are_live_under() {
        let tmp = crate::testutil::TmpDir::new();
        let rules = ["git".to_string(), "node".to_string()];

        // A file with no `[proc]` at all: the table is created with the posture and the list. A
        // single `sbx proc allow` is refused here (`ProcAllowNeedsPosture`) precisely because an
        // allow alone would be inert; the learning write is the act that brings both.
        let fresh = doc_at(tmp.path(), "");
        let w = add_learned_proc_rules(&fresh, None, &rules).expect("a fresh file takes the list");
        assert_eq!(w.outcome.added, rules);
        assert_eq!(w.outcome.previous_mode, None);
        assert!(w.outcome.wrote_anything());
        let body = std::fs::read_to_string(&fresh).unwrap();
        assert!(
            body.contains("mode = \"ask\"") && body.contains("git") && body.contains("node"),
            "{body}"
        );

        // An enforcing posture with a hand-written deny: the mode moves to `ask` and the deny list
        // survives the promotion — a learning run adds what may run, it never edits what may not.
        let sub = tmp.path().join("enforcing");
        std::fs::create_dir_all(&sub).unwrap();
        let existing = doc_at(
            &sub,
            "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\nallow = [\"git\"]\n",
        );
        let w = add_learned_proc_rules(&existing, None, &rules).expect("the table takes the list");
        assert_eq!(w.outcome.added, vec!["node".to_string()]);
        assert_eq!(w.outcome.already_present, 1);
        assert_eq!(w.outcome.previous_mode.as_deref(), Some("enforce"));
        let body = std::fs::read_to_string(&existing).unwrap();
        assert!(
            body.contains("mode = \"ask\"") && body.contains("curl"),
            "the deny list must survive the posture change:\n{body}"
        );

        // The written shape is one the loader's own deserializer reads back. Asserting on the text
        // ("contains mode = ask") is satisfiable by a document the resolver would drop, which is
        // exactly how a write path ends up reporting a posture that never takes effect.
        let parsed: crate::config::schema::RawConfig =
            toml::from_str(&std::fs::read_to_string(&existing).unwrap())
                .expect("the learning write must produce a config the loader parses");
        match parsed.proc.expect("a `[proc]` field") {
            crate::config::schema::ProcField::Table(t) => {
                assert_eq!(t.mode.as_deref(), Some("ask"));
                assert!(
                    t.allow.contains(&"git".to_string()) && t.allow.contains(&"node".to_string()),
                    "the learned rules must read back: {:?}",
                    t.allow
                );
                assert_eq!(t.deny, vec!["curl".to_string()], "the deny list survives");
            }
            other => panic!("the learning write must produce the table form, got {other:?}"),
        }

        // Nothing new and already on `ask`: no write, so nothing is attested to either.
        let sub = tmp.path().join("settled");
        std::fs::create_dir_all(&sub).unwrap();
        let settled = doc_at(
            &sub,
            "[proc]\nmode = \"ask\"\nallow = [\"git\", \"node\"]\n",
        );
        let before = std::fs::read_to_string(&settled).unwrap();
        let w = add_learned_proc_rules(&settled, None, &rules).expect("a no-op is not an error");
        assert!(w.outcome.added.is_empty() && !w.outcome.wrote_anything());
        assert_eq!(std::fs::read_to_string(&settled).unwrap(), before);
    }

    /// A trust-gated write is held to what its admission read: a file a cage put in place between
    /// the two, or changed there, is refused, nothing written and the file as the cage left it.
    /// Every write of one entry is tried, since each reads the file by a call of its own.
    #[test]
    fn every_write_is_refused_on_a_file_that_changed_after_its_admission() {
        use crate::trust::ConfigRead;
        type Write = fn(&Path) -> Result<(), ManageError>;
        // What each write is asked would be written, or taken out, in the file the cage leaves, so
        // a write that did not compare it with its admission would change it.
        let hostile = "forward = [3000]\n[env]\nX = \"0\"\n[network]\nmode = \"allow\"\n\
                       allow = [\"x.example\"]\n[proc]\nmode = \"ask\"\ndeny = [\"curl\"]\n\
                       [fs]\ndeny = [\".env\"]\n";
        let writes: [(&str, Write); 11] = [
            ("set", |p| set(p, "env.X", "1").map(drop)),
            ("add", |p| add(p, "forward", "8080").map(drop)),
            ("remove", |p| remove(p, "forward", "3000").map(drop)),
            ("unset", |p| unset(p, "env.X").map(drop)),
            ("add_egress_rule", |p| {
                let inherited = Inherited::Nothing;
                add_egress_rule(p, None, EgressList::Allow, "y.example", inherited).map(drop)
            }),
            ("remove_egress_rule", |p| {
                remove_egress_rule(p, None, EgressList::Allow, "x.example").map(drop)
            }),
            ("add_proc_rule", |p| {
                add_proc_rule(p, None, ProcList::Deny, "git").map(drop)
            }),
            ("remove_proc_rule", |p| {
                remove_proc_rule(p, None, ProcList::Deny, "curl").map(drop)
            }),
            ("add_learned_proc_rules", |p| {
                add_learned_proc_rules(p, None, &["git".into()]).map(drop)
            }),
            ("add_fs_mask", |p| {
                add_fs_mask(p, None, FsList::Deny, "prod.key").map(drop)
            }),
            ("remove_fs_mask", |p| {
                remove_fs_mask(p, None, FsList::Deny, ".env").map(drop)
            }),
        ];
        let tmp = crate::testutil::TmpDir::new();
        for (name, write) in writes {
            for (was, judged) in [
                ("absent", ConfigRead::Absent),
                ("there", ConfigRead::Bytes(b"gpu = true\n".to_vec())),
            ] {
                let p = tmp.path().join(format!("{name}-{was}/.sbx.toml"));
                std::fs::create_dir(p.parent().unwrap()).unwrap();
                std::fs::write(&p, hostile).unwrap();
                let admitted = admit_write(&p, judged);
                let refused = write(&p);
                assert!(
                    matches!(refused, Err(ManageError::ChangedSinceChecked(_))),
                    "{name} over a file that was {was}: {refused:?}"
                );
                let left = std::fs::read_to_string(&p).unwrap();
                assert_eq!(left, hostile, "{name}: nothing was written");
                assert!(!admission_verified(&p), "{name}");
                drop(admitted);
                // The same write, held to no admission, changes that file.
                write(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
                let left = std::fs::read_to_string(&p).unwrap();
                assert_ne!(left, hostile, "{name} has nothing to write");
            }
        }
    }

    /// The write a matching read admits goes through, and is marked so its caller may bless it;
    /// without an admission held, nothing is marked.
    #[test]
    fn a_write_whose_read_matches_its_admission_is_marked_verified() {
        use crate::trust::ConfigRead;
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        let admitted = admit_write(&p, ConfigRead::Absent);
        set(&p, "env.X", "1").expect("the file is still absent");
        assert!(admission_verified(&p));
        drop(admitted);
        assert!(!admission_verified(&p), "the admission ends with its guard");
        set(&p, "env.Y", "2").expect("a write with no admission is not checked");
        assert!(!admission_verified(&p), "and is not marked");
    }

    fn doc_at(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join(".sbx.toml");
        std::fs::write(&p, body).unwrap();
        p
    }

    /// `text` with each placeholder a message writes in it filled with the word it is named by.
    fn filled(text: &str) -> String {
        ["<value>", "<entry>", "<rule>", "<name>", "<key>"]
            .iter()
            .fold(text.to_string(), |text, p| {
                text.replace(p, &p[1..p.len() - 1])
            })
    }

    /// The words a shell splits a command a message recommends into, its placeholders [`filled`]
    /// first: read by a shell, `<value>` would be a redirection.
    fn shell_words(command: &str) -> Vec<String> {
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s\\n' {}", filled(command)))
            .output()
            .expect("/bin/sh runs");
        assert!(out.status.success(), "{command}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    /// The file of a bundle `b` holding `body`, under the config home `home`.
    fn bundle_at(home: &Path, body: &str) -> PathBuf {
        let p = home.join("sbx/bundles/b.toml");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        p
    }

    /// Everything sbx composes and writes to a config file goes through one atomic write, whatever
    /// composed it: a document the config layer edited, and the fragment `sbx bundle export --out`
    /// hands to a file the user is going to import back. A straight `write` leaves a truncated file
    /// at that destination if the process dies mid-write.
    ///
    /// Injecting a crash mid-`write` is not reachable from a test, so what is asserted is what the
    /// write leaves behind. "No temp sibling remains" alone would not do it: a straight
    /// `fs::write` leaves none either, so an assertion satisfied by the defect is no assertion.
    /// The rename is observable in the **inode**: it installs a fresh one, where a straight write
    /// truncates the file in place and keeps it. That identity is not incidental — it is what lets
    /// a cage already bound to the prior inode keep its own view of a file a later launch
    /// rewrites.
    #[test]
    fn a_composed_fragment_is_written_atomically_and_leaves_no_temp() {
        let dir = crate::testutil::TmpDir::new();
        let out = dir.join("exported.toml");
        write_text(&out, "[bundle.demo]\nallow = []\n", None).expect("the fragment is written");
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "[bundle.demo]\nallow = []\n"
        );
        let strays: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "exported.toml")
            .collect();
        assert!(strays.is_empty(), "a temp sibling was left: {strays:?}");

        // Overwriting keeps the same rule, and the same single entry — and installs a new inode,
        // which is the half of "atomic" that survives into something a test can read.
        use std::os::unix::fs::MetadataExt as _;
        let before = std::fs::metadata(&out).unwrap().ino();
        write_text(
            &out,
            "[bundle.demo]\nallow = [\"{*} https://x.test\"]\n",
            None,
        )
        .expect("rewritten");
        assert!(std::fs::read_to_string(&out).unwrap().contains("x.test"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_ne!(
            std::fs::metadata(&out).unwrap().ino(),
            before,
            "the rewrite must arrive by rename, which is a new inode, not by truncating in place"
        );
    }

    /// Which mode a *fresh* file gets is the caller's to say, and the two callers want different
    /// answers. sbx's own config is owner-only, so its write always passes the gate that later
    /// refuses a world-writable config. An exported fragment is an artifact to hand to someone
    /// else, and the guide shows `sbx bundle export > bundles.toml` beside `--out <file>`: two
    /// spellings of one command must not produce two different files.
    ///
    /// Teeth: giving the fragment the config's `0600` makes the redirect and the flag disagree,
    /// and the first assertion fails on any ordinary umask.
    #[test]
    fn a_fresh_file_gets_the_mode_its_caller_states_and_not_the_other_callers() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        // The control is the redirect itself: a plain create at the same path, under this
        // process's umask, which is what `sbx bundle export > file` produces.
        let redirected = dir.join("redirected.toml");
        std::fs::write(&redirected, "x").unwrap();
        let exported = dir.join("exported.toml");
        write_text(&exported, "x", None).unwrap();
        assert_eq!(
            mode_of(&exported),
            mode_of(&redirected),
            "`--out` must make the same file the redirect beside it in the guide makes"
        );

        let config = dir.join("sbx.toml");
        write_text(&config, "x", Some(0o600)).unwrap();
        assert_eq!(mode_of(&config), 0o600, "sbx's own config is owner-only");

        // An existing file keeps its own mode, whatever the caller would have asked for a fresh one.
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_text(&config, "y", Some(0o600)).unwrap();
        assert_eq!(
            mode_of(&config),
            0o640,
            "a mode the user set is not reset by a rewrite"
        );
    }

    /// A write that fails once its text is on the disk takes that text away with it: a directory
    /// where the file goes cannot be replaced by one, and is left alone, as it was.
    #[test]
    fn a_write_that_fails_leaves_nothing_beside_the_file() {
        let dir = crate::testutil::TmpDir::new();
        let config = dir.join("sbx.toml");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(config.join("held"), "x").unwrap();
        let refused = write_text(&config, "y", Some(0o600));
        assert!(
            matches!(&refused, Err(ManageError::Write(at, _)) if *at == config),
            "{refused:?}"
        );
        let names = |dir: &Path| -> Vec<_> {
            let entries = std::fs::read_dir(dir).unwrap();
            entries.map(|entry| entry.unwrap().file_name()).collect()
        };
        assert_eq!(names(dir.path()), ["sbx.toml"]);
        assert_eq!(names(&config), ["held"]);
    }

    /// What a mode gives a group it gives the group of the file. That one is kept by a rewrite, and
    /// where this user may not give it, the mode gives no group anything.
    #[test]
    fn a_rewritten_file_keeps_its_group_or_gives_none_its_rights() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // SAFETY: a call that takes nothing and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            skip_incapable!("skipping: root may give a file to any group");
            return;
        }
        let dir = crate::testutil::TmpDir::new();
        let config = dir.join("sbx.toml");
        write_text(&config, "x", Some(0o600)).unwrap();
        let own = std::fs::metadata(&config).unwrap().gid();
        let at = |p: &Path| {
            let meta = std::fs::metadata(p).unwrap();
            (meta.gid(), meta.permissions().mode() & 0o777)
        };

        // The root group, which no user of a test is in.
        let foreign = dir.join("foreign.toml");
        write_restricted(&foreign, b"x", Some(0o664), Some(0)).unwrap();
        assert_eq!(at(&foreign), (own, 0o604));
        write_restricted(&foreign, b"x", Some(0o664), Some(own)).unwrap();
        assert_eq!(at(&foreign), (own, 0o664));

        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let groups = status.lines().find_map(|line| line.strip_prefix("Groups:"));
        let mut groups = groups
            .unwrap()
            .split_whitespace()
            .map(|g| g.parse().unwrap());
        // In a user namespace, a group it does not map is shown by this number, which names none.
        const UNMAPPED: u32 = 65534;
        let Some(other) = groups.find(|group| ![own, UNMAPPED].contains(group)) else {
            skip_incapable!("skipping: this user is in one group alone");
            return;
        };
        std::os::unix::fs::chown(&config, None, Some(other)).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o664)).unwrap();
        write_text(&config, "y", Some(0o600)).unwrap();
        assert_eq!(at(&config), (other, 0o664));
    }

    /// A link at the destination is replaced, not written through, so the file that ends up there
    /// is a new one: it takes the mode its caller gives a fresh file, never the mode of the link's
    /// target, which is not the file being replaced. Read through the link, the target's mode would
    /// carry over: an export `--out` onto a link to an owner-only file would come out owner-only
    /// where a fresh one takes the umask. The target is left as it was. An entry that is not a
    /// regular file, a FIFO here, lends no mode either. The link's target carries an execute bit no
    /// umask leaves, so the export row tells the two apart under any umask. sbx's own config is not
    /// written over a link at all ([`ManageError::Link`]): the link and the file it leads to are
    /// both left as they were. Every case is checked before the test fails.
    #[test]
    fn a_link_at_the_destination_lends_the_new_file_none_of_its_targets_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let redirected = dir.join("redirected.toml");
        std::fs::write(&redirected, "x").unwrap();
        let umask_mode = mode_of(&redirected);
        let mut wrong = Vec::new();
        for (name, entry, entry_mode, fresh, want) in [
            ("export", "link", 0o700, None, umask_mode),
            ("fifo", "fifo", 0o640, Some(0o600), 0o600),
        ] {
            let dest = dir.path().join(format!("{name}.toml"));
            let target = dir.path().join(format!("{name}.target"));
            if entry == "link" {
                std::fs::write(&target, "kept").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(entry_mode))
                    .unwrap();
                std::os::unix::fs::symlink(&target, &dest).unwrap();
            } else {
                crate::testutil::make_fifo(&dest);
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(entry_mode))
                    .unwrap();
            }
            write_text(&dest, "x", fresh).unwrap();
            let file_type = std::fs::symlink_metadata(&dest).unwrap().file_type();
            if !file_type.is_file() || mode_of(&dest) != want {
                wrong.push(format!(
                    "{name}: {:o}, a file: {}",
                    mode_of(&dest),
                    file_type.is_file()
                ));
            }
            if entry == "link"
                && (std::fs::read_to_string(&target).unwrap() != "kept"
                    || mode_of(&target) != entry_mode)
            {
                wrong.push(format!("{name}: the target was changed"));
            }
        }
        let (config, target) = (
            dir.path().join("config.toml"),
            dir.path().join("config.target"),
        );
        std::fs::write(&target, "kept").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, &config).unwrap();
        match write_text(&config, "x", Some(0o600)) {
            Err(ManageError::Link(link, to)) if link == config && to == target => {}
            other => wrong.push(format!("config: {other:?}")),
        }
        if !std::fs::symlink_metadata(&config)
            .unwrap()
            .file_type()
            .is_symlink()
            || std::fs::read_to_string(&target).unwrap() != "kept"
            || mode_of(&target) != 0o644
        {
            wrong.push("config: the link or the file it leads to was changed".to_string());
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A config sbx writes can carry a token, and it lands in a directory sbx does not own — the
    /// project tree, or `~/.config/sbx` under a `0755` `~/.config`. So the moment that matters is
    /// not the mode the finished file carries but the mode it carries *while the content is going
    /// into it*: writing at the umask's `0644` and tightening afterwards publishes the bytes to
    /// every reader of that directory for the length of the write.
    ///
    /// Asserting the final mode would not catch it — tightening after the fact reaches the same
    /// `0600` the fix does. What is read here is the file while it is still empty. The pre-existing
    /// sibling is kept as a case because it is the one a crashed predecessor holding this pid
    /// leaves: it must come back owner-only, and it must not be *reused* — `create_restricted`
    /// unlinks it and creates its own, which is what lets the mode on the open apply and what keeps
    /// a symlink at that name from being followed (pinned separately below).
    ///
    /// What this does not reach is the composition: a `write_restricted` that wrote through the
    /// path would still pass, since the file it leaves behind is the same one. That half is held by
    /// the build instead — the helper would then have no caller outside this module, and `clippy -D
    /// warnings` refuses an unused function.
    #[test]
    fn the_content_never_lands_in_a_file_wider_than_its_caller_asked_for() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testutil::TmpDir::new();
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        // What a crashed predecessor holding this pid leaves behind, at a mode the umask never
        // would have given it.
        let stale = dir.join("stale");
        std::fs::write(&stale, "left over").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o666)).unwrap();

        let file = create_restricted(&stale, Some(0o600)).expect("the temp is created");
        assert_eq!(
            std::fs::read_to_string(&stale).unwrap(),
            "",
            "the stale temp is replaced, not written into"
        );
        assert_eq!(
            mode_of(&stale),
            0o600,
            "owner-only before any byte is written"
        );
        assert_eq!(file.metadata().unwrap().len(), 0, "and still empty");
        drop(file);

        // The fresh file is the ordinary case, and reaches the same mode by the same route now
        // that every open creates. What the mode on the open buys over a later `fchmod` is a race
        // no test can reach: a reader that opened the file in the gap holds a descriptor the
        // tightening does not revoke.
        let fresh = dir.join("fresh");
        drop(create_restricted(&fresh, Some(0o600)).expect("created"));
        assert_eq!(mode_of(&fresh), 0o600);

        // A caller that states no mode wants the umask's answer, and gets the same file a shell
        // redirect at that path would leave — there is nothing to restrict and no window to close.
        let plain = dir.join("plain");
        let control = dir.join("control");
        std::fs::write(&control, "").unwrap();
        drop(create_restricted(&plain, None).expect("created"));
        assert_eq!(mode_of(&plain), mode_of(&control));
    }

    /// The temp is `.{name}.sbx-tmp.{pid}.{seq}` — no random part, the sequence being there to
    /// separate two writers in one process rather than to be unguessable — and `write_restricted`'s
    /// own doc names "a project tree" as a directory it writes into. A project tree is bound
    /// **read-write into the cage**, so untrusted in-cage code can pre-create that name, and the
    /// space of pids and small sequence numbers is one an attacker can simply cover. Following a
    /// symlink there would send the config sbx is about to write — which can carry a token — to
    /// whatever it points at, and the `rename` afterwards would install the link itself at the real
    /// config path.
    #[test]
    fn a_symlink_at_the_temp_name_is_replaced_rather_than_written_through() {
        let dir = crate::testutil::TmpDir::new();
        let outside = dir.join("outside.txt");
        let untouched = "the cage must not be able to overwrite this\n";
        std::fs::write(&outside, untouched).unwrap();

        let planted = dir.join(".sbx.toml.sbx-tmp.1234");
        std::os::unix::fs::symlink(&outside, &planted).unwrap();

        let file = create_restricted(&planted, Some(0o600)).expect("the temp is created");
        drop(file);

        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            untouched,
            "the open followed the link and truncated the file it pointed at"
        );
        assert!(
            !std::fs::symlink_metadata(&planted)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link must be replaced by a real file, not opened through"
        );
    }

    #[test]
    fn resolution_layers_match_the_scoped_paths_they_overview() {
        // The overview must never drift from the single-path forms `--global`/`--local` print, so
        // its layers are derived through `scope_path` — pin that here.
        let _lock = crate::testutil::env_lock();
        let _config = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", "/some/config");
        let cwd = Path::new("/some/project");
        let layers = resolution_layers(cwd);
        assert_eq!(layers[0].label, "global");
        assert_eq!(layers[0].path, scope_path(&Scope::Global, cwd).ok());
        assert_eq!(layers[1].label, "project");
        assert_eq!(
            layers[1].path,
            Some(scope_path(&Scope::Local, cwd).unwrap())
        );
        assert_eq!(layers[1].path, Some(cwd.join(".sbx.toml")));
    }

    #[test]
    fn get_reads_a_scalar_and_a_nested_key() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "nixpkgs = \"nixos-23.11\"\n[env]\nFOO = \"bar\"\n",
        );
        assert_eq!(get(&p, "nixpkgs").unwrap().as_deref(), Some("nixos-23.11"));
        assert_eq!(get(&p, "env.FOO").unwrap().as_deref(), Some("bar"));
        assert_eq!(get(&p, "env.MISSING").unwrap(), None);
        assert_eq!(get(&p, "absent").unwrap(), None);
    }

    #[test]
    fn an_edit_refuses_what_a_launch_would_refuse_to_load() {
        use std::os::unix::fs::PermissionsExt as _;
        // The two planes have to agree on which files exist to be acted on. A world-writable config
        // is dropped with a warning at load, so rewriting it here and reporting success would leave
        // the user with an edit no launch will ever read.
        let tmp = crate::testutil::TmpDir::new();
        let loose = doc_at(tmp.path(), "network = \"none\"\n");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = set(&loose, "env.FOO", "bar").unwrap_err().to_string();
        assert!(
            err.contains("refusing to load config: world-writable"),
            "{err}"
        );
        // The gate names the file, the variant does not: exactly one occurrence of the path.
        assert_eq!(
            err.matches(&*loose.display().to_string()).count(),
            1,
            "the path must be named once: {err}"
        );
        assert!(get(&loose, "network").is_err(), "the read verb refuses too");
        assert_eq!(
            std::fs::read_to_string(&loose).unwrap(),
            "network = \"none\"\n",
            "a refused edit must not have written"
        );

        // A FIFO must not hang the verb in the open: were the gate's open blocking, this call would
        // deadlock rather than fail, with no diagnostic at all.
        let fifo = tmp.join("fifo.toml");
        crate::testutil::make_fifo(&fifo);
        let err = get(&fifo, "network").unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");

        // Bytes that are not text: a malformed document, not a read failure, since TOML is UTF-8
        // by definition. The gate returns bytes, so this conversion is the verb's own.
        let binary = tmp.join("binary.toml");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        let err = get(&binary, "network").unwrap_err().to_string();
        assert!(err.contains("not valid TOML: not UTF-8 text"), "{err}");
    }

    #[test]
    fn the_keys_offered_to_a_verb_are_the_keys_it_takes() {
        // What the completion of a `<key>` offers each verb, against what that verb does with each
        // key the file holds, on a fresh copy each time: offered exactly when the verb does not
        // refuse the key for its shape. A value it then refuses (`InvalidValue`) is a key it took.
        const DOC: &str = "nixpkgs = \"abc\"\nflag = true\nlist = [\"a\"]\ninl = { k = \"v\" }\n\
            \"a.b\" = 1\n[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n\
            [proc]\ndeny = [\"/bin/x\"]\n[secret.\"api.example.com\"]\nfrom = \"env:X\"\n\
            \"\" = 2\n[notes]\nmeta.k = 1\n[notes.\"\"]\nz = 1\n[[things]]\nx = 1\n\
            [app.demo]\ncmd = \"x\"\nlist = [\"b\"]\n[app.demo.network]\nallow = [\"a.example\"]\n\
            [app.network]\nallow = [\"c\"]\n";
        let tmp = crate::testutil::TmpDir::new();
        let fresh = || doc_at(tmp.path(), DOC);
        let shape = |e: &ManageError| {
            matches!(
                e,
                ManageError::NotScalar(_)
                    | ManageError::NotAList(..)
                    | ManageError::ListNeedsArray(_)
                    | ManageError::UseRuleVerb(..)
                    | ManageError::ParentNotTable(..)
                    | ManageError::BadKey(_)
            )
        };
        let took = |r: Result<(), ManageError>| r.err().is_none_or(|e| !shape(&e));
        let takes = |verb: KeyVerb, key: &str| match verb {
            KeyVerb::Get => matches!(get(&fresh(), key), Ok(Some(_))),
            KeyVerb::Set => ["zz", "[\"zz\"]"]
                .iter()
                .any(|v| took(set(&fresh(), key, v).map(drop))),
            KeyVerb::Add => took(add(&fresh(), key, "zz").map(drop)),
            KeyVerb::Remove => took(remove(&fresh(), key, "zz").map(drop)),
            KeyVerb::Unset => match unset(&fresh(), key) {
                Ok(written) => written.outcome,
                Err(e) => !shape(&e),
            },
        };
        let sorted = |mut keys: Vec<String>| {
            keys.sort();
            keys
        };
        let verbs = [
            KeyVerb::Get,
            KeyVerb::Set,
            KeyVerb::Add,
            KeyVerb::Remove,
            KeyVerb::Unset,
        ];
        // Every key the file holds, but the ones a segment would have to quote, `"a.b"` and the
        // entry of `[secret]` keyed by its host, and the ones with an empty segment, `""` and
        // what `[notes.""]` holds, which the verbs refuse to read (`split_key`).
        assert_eq!(
            sorted(keys_for(&fresh(), None, KeyVerb::Unset, "")),
            [
                "app",
                "app.demo",
                "app.demo.cmd",
                "app.demo.list",
                "app.demo.network",
                "app.demo.network.allow",
                "app.network",
                "app.network.allow",
                "flag",
                "inl",
                "inl.k",
                "list",
                "network",
                "network.allow",
                "network.mode",
                "nixpkgs",
                "notes",
                "notes.meta",
                "notes.meta.k",
                "proc",
                "proc.deny",
                "secret",
                "things",
            ]
        );
        // A single value, inside an inline table and a dotted key too, but no list and no table.
        assert_eq!(
            sorted(keys_for(&fresh(), None, KeyVerb::Get, "")),
            [
                "app.demo.cmd",
                "flag",
                "inl.k",
                "network.mode",
                "nixpkgs",
                "notes.meta.k"
            ]
        );
        for under in [None, Some("app.demo"), Some("app.network")] {
            let held = sorted(keys_for(&fresh(), under, KeyVerb::Unset, ""));
            assert!(!held.is_empty(), "{under:?}");
            for verb in verbs {
                let taken: Vec<String> = held
                    .iter()
                    .filter(|key| match under {
                        Some(table) => takes(verb, &format!("{table}.{key}")),
                        None => takes(verb, key),
                    })
                    .cloned()
                    .collect();
                assert_eq!(
                    sorted(keys_for(&fresh(), under, verb, "")),
                    taken,
                    "{under:?} {verb:?}"
                );
            }
        }
        // A rule list is judged by its whole key: under an app named `network`, `allow` is that
        // app's rule list, which `add` refuses and `rm` takes an entry from.
        assert!(keys_for(&fresh(), Some("app.network"), KeyVerb::Add, "").is_empty());
        assert_eq!(
            keys_for(&fresh(), Some("app.network"), KeyVerb::Remove, ""),
            ["allow"]
        );
    }

    #[test]
    fn the_keys_offered_spell_no_more_than_a_config_file_holds() {
        // Each key repeats the names of the tables above it, so one long table name over thousands
        // of keys would be spelled out far past the size of the file, all of it held at once before
        // the first key is shown.
        let tmp = crate::testutil::TmpDir::new();
        let long = "a".repeat(64 * 1024);
        let mut body = format!("[bb]\nk = 1\n[{long}]\n");
        for i in 0..64 {
            body.push_str(&format!("k{i} = 1\n"));
        }
        let p = doc_at(tmp.path(), &body);
        let keys = keys_for(&p, None, KeyVerb::Get, "");
        let spelled: usize = keys.iter().map(String::len).sum();
        assert!(!keys.is_empty(), "the budget still offers what fits in it");
        assert!(spelled <= KEYS_SPELLED_MAX, "{spelled} bytes");
        // The word typed so far keeps the walk out of a table it cannot lead into, so the long one
        // is never entered and the key it would have spent the budget before is found.
        assert_eq!(keys_for(&p, None, KeyVerb::Get, "bb"), ["bb.k"]);
        assert_eq!(keys_for(&p, None, KeyVerb::Get, "bb.k"), ["bb.k"]);
        assert!(keys_for(&p, None, KeyVerb::Get, "bb.kk").is_empty());
    }

    #[test]
    fn get_on_a_table_or_array_is_not_scalar() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "binds = [\"/a\"]\n[env]\nFOO = \"bar\"\n");
        assert!(matches!(get(&p, "binds"), Err(ManageError::NotScalar(_))));
        assert!(matches!(get(&p, "env"), Err(ManageError::NotScalar(_))));
    }

    #[test]
    fn set_preserves_comments_and_other_keys() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "# keep me\nnixpkgs = \"old\"\n\n[env]\nFOO = \"bar\" # inline\n",
        );
        assert!(
            set(&p, "nixpkgs", "new").unwrap().outcome == SetOutcome::Updated,
            "nixpkgs already existed"
        );
        assert_eq!(
            set(&p, "env.BAZ", "qux").unwrap().outcome,
            SetOutcome::Created,
            "env.BAZ is new"
        );
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("# keep me"), "comment preserved:\n{after}");
        assert!(
            after.contains("# inline"),
            "inline comment preserved:\n{after}"
        );
        assert!(
            after.contains("nixpkgs = \"new\""),
            "value updated:\n{after}"
        );
        assert!(after.contains("FOO = \"bar\""), "sibling kept:\n{after}");
        assert!(after.contains("BAZ = \"qux\""), "new key added:\n{after}");
    }

    /// What is written around a value stays where it is, beside the value and above it, whether
    /// `set` changes a value, replaces a list, or adds a key or a table.
    #[test]
    fn a_set_leaves_every_comment_where_it_was() {
        let tmp = crate::testutil::TmpDir::new();
        for (before, key, value, after) in [
            (
                "# why\nnixpkgs = \"a\" # pinned\ngpu = true\n",
                "nixpkgs",
                "b",
                "# why\nnixpkgs = \"b\" # pinned\ngpu = true\n",
            ),
            (
                "forward = [1] # the login port\n\n# last\n",
                "forward",
                "[2, 3]",
                "forward = [2, 3] # the login port\n\n# last\n",
            ),
            (
                "# what this file is for\n\ngpu = true\n",
                "nixpkgs",
                "b",
                "# what this file is for\n\ngpu = true\nnixpkgs = \"b\"\n",
            ),
            (
                "# what this file is for\n",
                "nixpkgs",
                "b",
                "# what this file is for\n\nnixpkgs = \"b\"\n",
            ),
            (
                "# what this file is for\n",
                "env.K",
                "b",
                "# what this file is for\n\n[env]\nK = \"b\"\n",
            ),
            (
                "gpu = true\n# audio = true\n",
                "nixpkgs",
                "b",
                "gpu = true\nnixpkgs = \"b\"\n# audio = true\n",
            ),
        ] {
            let p = doc_at(tmp.path(), before);
            set(&p, key, value).unwrap();
            assert_eq!(std::fs::read_to_string(&p).unwrap(), after, "{before:?}");
        }
    }

    #[test]
    fn set_creates_a_missing_file_and_its_tables() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert_eq!(
            set(&p, "env.A", "1").unwrap().outcome,
            SetOutcome::Created,
            "created in a new file"
        );
        assert_eq!(get(&p, "env.A").unwrap().as_deref(), Some("1"));
    }

    #[test]
    fn set_creates_a_missing_parent_directory() {
        // The global config dir, or an explicit `-c nested/dir/file.toml`, may not exist on a
        // first write — the atomic placement must create the directory, not fail on it.
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join("nested").join("dir").join("sbx.toml");
        assert_eq!(
            set(&p, "env.A", "1").unwrap().outcome,
            SetOutcome::Created,
            "created under a new dir"
        );
        assert_eq!(get(&p, "env.A").unwrap().as_deref(), Some("1"));
    }

    #[test]
    fn set_refuses_to_clobber_a_table_or_array() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "binds = [\"/a\"]\n[env]\nFOO = \"x\"\n");
        // A list handed a single value has its own message, since there are three ways to say what
        // was meant; a table has only `$EDITOR`.
        assert!(matches!(
            set(&p, "binds", "y"),
            Err(ManageError::ListNeedsArray(_))
        ));
        assert!(matches!(
            set(&p, "env", "y"),
            Err(ManageError::NotScalar(_))
        ));
    }

    #[test]
    fn set_writes_a_typed_key_with_its_natural_type_and_keeps_the_layer_valid() {
        // A bool-valued schema knob must be written as a real boolean, not the string "false" —
        // the string form makes the untagged `network` field unparseable, so the loader would drop
        // the WHOLE layer (reverting the filtering posture to open egress). Pin that it round-trips.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
        assert_eq!(
            set(&p, "network.stats", "false").unwrap().outcome,
            SetOutcome::Created,
            "stats is new"
        );
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains("stats = false"),
            "written as a boolean, not a string:\n{after}"
        );
        assert!(
            super::super::schema::parse(after.as_bytes()).is_ok(),
            "the edited layer still parses, so a load honors it:\n{after}"
        );
    }

    #[test]
    fn set_refuses_a_value_that_would_invalidate_the_layer_without_writing() {
        // A value the schema rejects in every form must fail closed: the file is left untouched, so
        // a launch keeps honoring the last-good layer instead of silently dropping it as invalid.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
        let before = std::fs::read_to_string(&p).unwrap();
        assert!(matches!(
            set(&p, "network.stats", "maybe"),
            Err(ManageError::InvalidValue(..))
        ));
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused set must leave the file byte-for-byte unchanged"
        );
    }

    #[test]
    fn set_refuses_a_rule_list_entry_the_resolver_would_drop() {
        // `sbx net allow` and `sbx proc allow` admit a rule against the resolver's own grammar
        // before writing it. `sbx config set network.allow '[…]'` writes the same list in one go;
        // unadmitted, the entry would be written, reported as set, blessed by a `--trust`, and then
        // dropped at the next load with a warning about a file the user had just been told was
        // written. The last two arms are the witness: a list of well-formed rules still writes.
        let tmp = crate::testutil::TmpDir::new();
        for (key, value) in [
            ("network.allow", r#"["*"]"#),
            ("network.deny", r#"["re:["]"#),
            ("network.mute", "[\"ctl\u{1b}x\"]"),
            ("app.demo.network.allow", r#"["*"]"#),
            ("proc.deny", "[\"ctl\u{1b}x\"]"),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            let before = std::fs::read_to_string(&p).unwrap();
            let err = set(&p, key, value)
                .err()
                .unwrap_or_else(|| panic!("`{key} = {value}` must be refused"));
            assert!(
                matches!(err, ManageError::InvalidValue(..)),
                "`{key}`: {err}"
            );
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                before,
                "`{key}`: a refused set leaves the file byte-for-byte unchanged"
            );
        }
        for (key, value) in [
            ("network.allow", r#"["api.example.test", "@group"]"#),
            ("proc.deny", r#"["curl"]"#),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            set(&p, key, value).unwrap_or_else(|e| panic!("`{key} = {value}` is valid: {e}"));
        }
    }

    /// `:ro`/`:rw` is the command line's bind spelling, and a config file does not read it: a bare
    /// string there is a path, whole. Admitted, `sbx config add binds /data:rw` would write a path
    /// literally named `/data:rw` and report it as added, and the launch would drop it as a path
    /// that is not there, leaving the directory unbound and the user told otherwise.
    #[test]
    fn a_bind_written_the_command_lines_way_is_refused_with_the_shape_a_file_reads() {
        let tmp = crate::testutil::TmpDir::new();
        for (key, value) in [
            ("binds", r#"["/data:rw"]"#),
            ("binds", r#"["/data:ro"]"#),
            ("app.demo.binds", r#"["/data:rw"]"#),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            let before = std::fs::read_to_string(&p).unwrap();
            let err = set(&p, key, value)
                .err()
                .unwrap_or_else(|| panic!("`{key} = {value}` must be refused"));
            assert!(
                format!("{err}").contains("mode = "),
                "the refusal names the shape a file reads: {err}"
            );
            assert_eq!(std::fs::read_to_string(&p).unwrap(), before);
        }
        // Witness: a plain path, and the table form the refusal points at, both write.
        for (key, value) in [
            ("binds", r#"["/data"]"#),
            ("binds", r#"[{ path = "/data", mode = "rw" }]"#),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            set(&p, key, value).unwrap_or_else(|e| panic!("`{key} = {value}` is valid: {e}"));
        }
    }

    /// `[seccomp] allow` is held to the loader's own parser at the write, like every other
    /// broad-typed list here. Without that, `sbx config add seccomp.allow 'bad!!!'` would answer
    /// `added \`bad!!!\` to \`seccomp.allow\``, and the next launch would drop the entry with a
    /// warning, leaving a config that says a syscall was reopened and a kernel that says it was
    /// not.
    #[test]
    fn a_seccomp_allowance_the_launch_would_drop_is_refused_at_the_write() {
        let tmp = crate::testutil::TmpDir::new();
        for (key, value) in [
            ("seccomp.allow", r#"["bad!!!"]"#),
            // The comma form the loader splits, with one good token and one that resolves to
            // nothing: the entry as written would have reopened only half of what it names.
            ("seccomp.allow", r#"["unshare,nosuchcall"]"#),
            ("app.demo.seccomp.allow", r#"["bad!!!"]"#),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            let before = std::fs::read_to_string(&p).unwrap();
            let err = set(&p, key, value)
                .err()
                .unwrap_or_else(|| panic!("`{key} = {value}` must be refused"));
            assert!(
                matches!(err, ManageError::InvalidValue(..)),
                "`{key}`: {err}"
            );
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                before,
                "`{key}`: a refused set leaves the file byte-for-byte unchanged"
            );
        }
        // The witness: a name the denylist carries still writes, in both spellings, so the check is
        // an admission and not a refusal of the field.
        for (key, value) in [
            ("seccomp.allow", r#"["unshare"]"#),
            ("seccomp.allow", r#"["unshare,clone3"]"#),
        ] {
            let p = doc_at(tmp.path(), "[network]\nmode = \"deny\"\n");
            set(&p, key, value).unwrap_or_else(|e| panic!("`{key} = {value}` is valid: {e}"));
        }
    }

    /// A value the resolver reads out of a fixed set is held at the write to the resolver's own
    /// reading of it, as the lists above are. Written whatever it was, `sbx config set network.mode
    /// bogus` would answer `set` and the next launch would refuse to start over it, and a
    /// misspelled `notify` mode or `home_scope` would be dropped with a warning and the layer below
    /// applied, so `home_scope = "projet"` would leave the app's home shared between projects, and
    /// a `[limits]` ceiling systemd does not take would leave the cage under another one.
    #[test]
    fn a_value_outside_the_set_the_resolver_reads_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let tmp = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        for (key, value) in [
            ("network", "bogus"),
            ("network.mode", "bogus"),
            ("gui", "wayand"),
            ("proc", "enforec"),
            ("proc.mode", "enforec"),
            ("notify", "loud"),
            ("notify.mode", "loud"),
            ("app.demo.network.mode", "bogus"),
            ("app.demo.gui", "wayand"),
            ("app.demo.proc", "enforec"),
            ("app.demo.notify", "loud"),
            ("app.demo.home_scope", "projet"),
            ("limits.memory_high", "12zz"),
            ("limits.memory_max", "16g"),
            ("limits.memory_max", "90"),
            ("limits.tasks_max", "0"),
            ("limits.tasks_max", "50%"),
            ("app.demo.limits.memory_high", "-1"),
            ("app.demo.limits.memory_max", "90"),
            ("app.demo.limits.tasks_max", "y"),
        ] {
            let p = doc_at(tmp.path(), "");
            let before = std::fs::read_to_string(&p).unwrap();
            let err = set(&p, key, value)
                .err()
                .unwrap_or_else(|| panic!("`{key} = {value}` must be refused"));
            assert!(
                matches!(err, ManageError::InvalidValue(..)),
                "`{key}`: {err}"
            );
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                before,
                "`{key}`: a refused set leaves the file byte-for-byte unchanged"
            );
        }
        // The witness: each field still takes the values the resolver reads.
        for (key, value) in [
            ("network", "none"),
            ("network.mode", "ask"),
            ("gui", "wayland"),
            ("proc", "enforce"),
            ("proc.mode", "observe"),
            ("notify", "once"),
            ("app.demo.notify", "always"),
            ("app.demo.home_scope", "project"),
            ("limits.memory_high", "90%"),
            ("limits.memory_max", "16G"),
            ("limits.tasks_max", "8192"),
            ("app.demo.limits.tasks_max", "infinity"),
        ] {
            let p = doc_at(tmp.path(), "");
            set(&p, key, value).unwrap_or_else(|e| panic!("`{key} = {value}` is valid: {e}"));
        }
        // A profile's own limits are held the same way, and so is a file that already carries such
        // a value: it takes the write that repairs it and no other.
        let profile = tmp.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        assert!(super::super::load::is_profile_file(&profile));
        for (at, head) in [
            (tmp.path().join(".sbx.toml"), ""),
            (profile, "cmd = \"x\"\n"),
        ] {
            let held = format!("{head}[limits]\ntasks_max = \"x\"\n");
            std::fs::write(&at, &held).unwrap();
            for (key, value) in [("limits.tasks_max", "y"), ("gpu", "true")] {
                assert!(set(&at, key, value).is_err(), "{key}");
                assert_eq!(std::fs::read_to_string(&at).unwrap(), held, "{key}");
            }
            set(&at, "limits.tasks_max", "512").expect("the repair");
            set(&at, "gpu", "true").expect("the file is whole");
        }
    }

    /// A top-level value the resolver reads by a fixed form is refused at the write with the load's
    /// own reason, whichever way the key is spelled: the redaction floor, the time zone, the
    /// nixpkgs source, a distro locator, and the engine the global config alone may name. A file
    /// already holding one takes the write that repairs it, or takes it out, and no other.
    #[test]
    fn a_value_not_of_the_form_the_resolver_reads_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let global = home.path().join("sbx/sbx.toml");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        let rows = [
            (
                "redact.min_len",
                "0",
                "4",
                "[redact]\nmin_len = 0\n",
                "at least 1 byte",
            ),
            (
                "timezone",
                "../x",
                "UTC",
                "timezone = \"../x\"\n",
                "not an IANA zone name",
            ),
            (
                "nixpkgs",
                "a b",
                "nixos-25.05",
                "nixpkgs = \"a b\"\n",
                "nixpkgs source `a b`",
            ),
            (
                "distro",
                "a b",
                "oci:docker.io/x:1",
                "distro = \"a b\"\n",
                "distro locator `a b`",
            ),
            (
                "distro.image",
                "a b",
                "oci:docker.io/x:1",
                "[distro]\nimage = \"a b\"\n",
                "locator `a b`",
            ),
            (
                "distro.from",
                "a b",
                "oci:docker.io/x:1",
                "[distro]\nfrom = \"a b\"\n",
                "locator `a b`",
            ),
            (
                "mise.engine",
                "a b",
                "nixos-25.05",
                "[mise]\nengine = \"a b\"\n",
                "source `a b`",
            ),
        ];
        for (key, bad, good, held, why) in rows {
            for path in [&layer, &global] {
                // A project's `[mise]` is ignored whole, whatever it holds.
                let judged = key != "mise.engine" || path == &global;
                std::fs::write(path, "").unwrap();
                let wrote = set(path, key, bad);
                assert_eq!(wrote.is_err(), judged, "{key}");
                if !judged {
                    continue;
                }
                let said = wrote.err().unwrap().to_string();
                assert!(
                    said.contains(why) && said.contains("dropped at load"),
                    "{said}"
                );
                assert_eq!(std::fs::read_to_string(path).unwrap(), "", "{key}");

                std::fs::write(path, held).unwrap();
                assert!(set(path, "gpu", "true").is_err(), "{key}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                set(path, key, good).unwrap_or_else(|e| panic!("{key} repaired: {e}"));
                set(path, "gpu", "true").unwrap_or_else(|e| panic!("{key} is whole: {e}"));
                std::fs::write(path, held).unwrap();
                assert!(
                    unset(path, key)
                        .unwrap_or_else(|e| panic!("{key} taken out: {e}"))
                        .outcome
                );
            }
        }
    }

    /// A `[network]` bound the resolver ignores is refused at the write with the load's own reason,
    /// in a layer, an inline app and a profile: a zero where zero turns everything off, a duration
    /// that does not read, whichever posture stands beside it, and an app's verbs that are none. A
    /// file already holding one takes the write that repairs it, or takes it out, and no other.
    #[test]
    fn a_network_bound_the_resolver_would_ignore_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let rows = [
            (
                "idle_timeout",
                "\"0\"",
                "60s",
                "a zero idle bound is `pool = false`",
            ),
            ("idle_timeout", "\"zz\"", "5m", "`zz` is not a duration"),
            (
                "max_connections",
                "0",
                "1024",
                "it would refuse every connection",
            ),
            (
                "body_max_mb",
                "0",
                "256",
                "it would refuse every streamed upload",
            ),
            ("ask_timeout", "\"zz\"", "0", "`zz` is not a duration"),
            (
                "default_methods",
                "[\"G T\"]",
                "[\"POST\"]",
                "invalid `default_methods`",
            ),
        ];
        for (field, bad, good, why) in rows {
            for (path, table, head) in [
                (&layer, "network", ""),
                (&layer, "app.my.network", "[app.my]\ncmd = \"x\"\n"),
                (&profile, "network", "cmd = \"x\"\n"),
            ] {
                // A layer's own `default_methods` is ignored whole, whatever it holds.
                if field == "default_methods" && table == "network" && path == &layer {
                    continue;
                }
                let key = format!("{table}.{field}");
                for mode in ["deny", "ask", "none"] {
                    let clean = format!("{head}[{table}]\nmode = \"{mode}\"\n");
                    std::fs::write(path, &clean).unwrap();
                    let said = set(path, &key, bad.trim_matches('"'))
                        .err()
                        .unwrap_or_else(|| panic!("{key} = {bad} under {mode}"))
                        .to_string();
                    assert!(
                        said.contains(why) && said.contains("dropped at load"),
                        "{said}"
                    );
                    assert_eq!(std::fs::read_to_string(path).unwrap(), clean, "{key}");

                    let held = format!("{clean}{field} = {bad}\n");
                    std::fs::write(path, &held).unwrap();
                    assert!(set(path, "gpu", "true").is_err(), "{key}");
                    assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                    set(path, &key, good).unwrap_or_else(|e| panic!("{key} repaired: {e}"));
                    set(path, "gpu", "true").unwrap_or_else(|e| panic!("{key} is whole: {e}"));
                    std::fs::write(path, &held).unwrap();
                    unset(path, &key).unwrap_or_else(|e| panic!("{key} taken out: {e}"));
                }
            }
        }
    }

    /// A file refused as it stands names the key at fault, whichever table holds it: a layer's own,
    /// an inline app's or a profile's. The key is the one `unset` takes the value out by, which is
    /// what the refusal sends to, so taking out what each refusal names repairs a file in which two
    /// apps and the layer share a fault.
    #[test]
    fn a_file_refused_as_it_stands_names_the_key_at_fault() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let shared = [
            ("network", "network = \"zz\""),
            ("network.mode", "network.mode = \"zz\""),
            ("network.allow", "network.allow = [\"*\"]"),
            ("network.deny", "network.deny = [\"*\"]"),
            ("network.mute", "network.mute = [\"*\"]"),
            ("network.http2", "network.http2 = [\"a b\"]"),
            (
                "network.shared_credential",
                "network.shared_credential = [[\"a b\"]]",
            ),
            ("network.reserve", "network.reserve.\"a.b\".by = []"),
            ("network.capture", "network.capture = \"zz\""),
            (
                "network.websocket_secret",
                "network.websocket_secret = \"zz\"",
            ),
            ("network.ask_timeout", "network.ask_timeout = \"zz\""),
            ("network.idle_timeout", "network.idle_timeout = \"zz\""),
            ("network.max_connections", "network.max_connections = 0"),
            ("network.body_max_mb", "network.body_max_mb = 0"),
            ("proc", "proc = \"zz\""),
            ("proc.mode", "proc.mode = \"zz\""),
            ("proc.allow", "proc.allow = [\"\"]"),
            ("proc.deny", "proc.deny = [\"\"]"),
            ("gui", "gui = \"zz\""),
            ("notify", "notify = \"zz\""),
            ("notify.mode", "notify.mode = \"zz\""),
            ("notify.events", "notify.events = [\"zz\"]"),
            ("notify.repeat_after", "notify.repeat_after = \"zz\""),
            ("limits.memory_high", "limits.memory_high = \"zz\""),
            ("limits.memory_max", "limits.memory_max = \"zz\""),
            ("limits.tasks_max", "limits.tasks_max = \"zz\""),
            ("fs.deny", "fs.deny = [\"\"]"),
            ("fs.readonly", "fs.readonly = [\"\"]"),
            ("fs.scan", "fs.scan = [\"(\"]"),
            ("fs.scan_max_kb", "fs.scan_max_kb = 0"),
            ("fs.zz", "fs.zz = 1"),
            ("seccomp.allow", "seccomp.allow = [\"zz\"]"),
            ("devices.allow", "devices.allow = [\"zz\"]"),
            ("ssh_agent.allow", "ssh_agent.allow = [\"*\"]"),
            ("forward", "forward = [\"x:y\"]"),
            ("binds", "binds = [\"rel\"]"),
            ("binds", "binds = [\"/opt:rw\"]"),
            ("packages.jq", "packages.jq = \"zz\""),
            ("packages.\"a b\"", "packages.\"a b\" = \"nix:jq\""),
            (
                "accepts_fresh_releases",
                "accepts_fresh_releases = [\"a b\"]",
            ),
            ("open.web", "open.web.cmd = [\"\"]"),
            ("service.s", "service.s.cmd = [\"\"]"),
            ("task.t.stdout", "task.t.stdout = \"zz\""),
            ("task.t.cmd", "task.t.cmd = [\" \"]"),
            ("task.t.params.x", "task.t.params.x.default = \"a\""),
            ("task.t.network", "task.t.network = [\"bad!!\"]"),
            ("task.t.env.\"A B\"", "task.t.env.\"A B\" = \"1\""),
            ("task.t.env.X", "task.t.env.X = \"a\\u0000b\""),
            ("task.t.env_allow", "task.t.env_allow = [\"A B\"]"),
            ("task.t.env_allow", "task.t.env_allow = [\"MISE_X\"]"),
            (
                "task.t.env_allow",
                "task.t = { env = { H = \"1\" }, env_allow = [\"H\"] }",
            ),
            (
                "task.t.env_allow",
                "task.t = { env_allow = [\"C\"], secret = { C = \"env://T\" } }",
            ),
            (
                "task.t.env.C",
                "task.t = { env = { C = \"1\" }, secret = { C = \"env://T\" } }",
            ),
            ("task.t.packages", "task.t.packages = [\"nix:jq\"]"),
            ("task.t.unmask", "task.t.unmask = [\"../x\"]"),
            ("task.t.deny", "task.t.deny = [\"x\"]"),
        ];
        let of_app = [
            ("home_scope", "home_scope = \"zz\""),
            (
                "network.default_methods",
                "network.default_methods = [\"a b\"]",
            ),
        ];
        let of_layer = [
            ("redact.min_len", "redact.min_len = 0"),
            ("timezone", "timezone = \"../x\""),
            ("nixpkgs", "nixpkgs = \"a b\""),
            ("distro", "distro = \"zz\""),
            ("distro.image", "distro.image = \"zz\""),
            ("distro.from", "distro.from = \"zz\""),
        ];
        let write = |path: &Path| set(path, "env.other", "1");
        let refusal = |path: &Path| match write(path) {
            Err(ManageError::LayerRefused(why)) => why,
            other => panic!("{}: {other:?}", std::fs::read_to_string(path).unwrap()),
        };
        let apps = ["app.a", "app.\"b.c\""];
        for (key, body) in shared.iter().chain(&of_app).chain(&of_layer) {
            let in_app = shared.iter().chain(&of_app).any(|(_, held)| held == body);
            let in_layer = shared.iter().chain(&of_layer).any(|(_, held)| held == body);
            let mut text = String::new();
            let mut keys = Vec::new();
            if in_layer {
                text.push_str(&format!("{body}\n"));
                keys.push((*key).to_string());
            }
            for app in apps.iter().filter(|_| in_app) {
                text.push_str(&format!("[{app}]\ncmd = \"x\"\n{body}\n"));
                keys.push(format!("{app}.{key}"));
            }
            std::fs::write(&layer, &text).unwrap();
            for at in &keys {
                let why = refusal(&layer);
                assert!(why.starts_with(&format!("`{at}`: ")), "{text}: {why}");
                unset(&layer, at).unwrap_or_else(|e| panic!("{at} taken out: {e}"));
            }
            write(&layer).unwrap_or_else(|e| panic!("{text} is whole: {e}"));

            if in_app {
                std::fs::write(&profile, format!("cmd = \"x\"\n{body}\n")).unwrap();
                let why = refusal(&profile);
                assert!(why.starts_with(&format!("`{key}`: ")), "{body}: {why}");
                unset(&profile, key).unwrap_or_else(|e| panic!("{key} taken out: {e}"));
                write(&profile).unwrap_or_else(|e| panic!("{body} is whole: {e}"));
            }
        }
    }

    /// A parameter takes one bound, so neither key of its bound can be changed for the other alone:
    /// each refusal names the command that takes the parameter out, after which the other bound is
    /// written. A parameter the file does not hold yet is told to set its bound first, and no
    /// command to take it out.
    #[test]
    fn a_parameter_is_bound_another_way_by_the_command_its_refusal_names() {
        let home = crate::testutil::TmpDir::new();
        let path = home.path().join(".sbx.toml");
        for prefix in ["", "app.my."] {
            let param = format!("{prefix}task.t.params.x");
            let (pattern, choices) = (format!("{param}.match"), format!("{param}.enum"));
            let bare = format!("[{prefix}task.t]\ncmd = [\"echo\"]\n");
            let held = format!("{bare}[{param}]\nmatch = \"a\"\n");
            let named = format!("`sbx config unset {param}`");
            std::fs::write(&path, &held).unwrap();
            let second = set(&path, &choices, "[\"y\"]").map(drop);
            let none = unset(&path, &pattern).map(drop);
            for refused in [second, none] {
                let said = refused.expect_err(&param).to_string();
                assert!(said.contains(&named), "{said}");
            }
            unset(&path, &param).unwrap_or_else(|e| panic!("{param} taken out: {e}"));
            set(&path, &choices, "[\"y\"]").unwrap_or_else(|e| panic!("{choices}: {e}"));

            std::fs::write(&path, &bare).unwrap();
            let first = set(&path, &format!("{param}.default"), "a").map(drop);
            let said = first.expect_err(&param).to_string();
            assert!(
                said.contains("is unbounded") && !said.contains("config unset"),
                "{said}"
            );
            // Written as one dotted key, the parameter has no table to outlive its only bound.
            std::fs::write(&path, format!("{bare}params.x.match = \"a\"\n")).unwrap();
            let second = set(&path, &choices, "[\"y\"]").map(drop);
            let said = second.expect_err(&param).to_string();
            assert!(said.contains(&named), "{said}");
            unset(&path, &pattern).unwrap_or_else(|e| panic!("{pattern} taken out: {e}"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bare);

            // A bound that reads and one that does not are one bound each: no command is named.
            std::fs::write(&path, &held).unwrap();
            let said = set(&path, &pattern, "[").expect_err(&pattern).to_string();
            assert!(
                said.contains("invalid `match` regex") && !said.contains(&named),
                "{said}"
            );
        }
    }

    /// The refusal of the value an edit writes names its key once, ahead of the reason: the reason
    /// is not led by the same key again, where one about another key of the file is.
    #[test]
    fn the_refusal_of_a_value_names_its_key_once() {
        let home = crate::testutil::TmpDir::new();
        let path = home.path().join(".sbx.toml");
        for (key, value) in [
            ("network.mode", "zz"),
            ("app.my.network.mode", "zz"),
            ("app.my.packages.jq", "zz"),
            ("task.t.stdout", "zz"),
        ] {
            std::fs::write(&path, "[app.my]\ncmd = \"x\"\n[task.t]\ncmd = [\"x\"]\n").unwrap();
            let said = set(&path, key, value).expect_err(key).to_string();
            assert_eq!(said.matches(&format!("{key} ")).count(), 1, "{said}");
            assert!(!said.contains(&format!("`{key}`")), "{said}");
        }
        std::fs::write(&path, "open.web.cmd = [\"x\"]\n").unwrap();
        let said = set(&path, "open.web.cmd", "[\"\"]")
            .expect_err("no program")
            .to_string();
        assert!(
            said.contains("open.web.cmd is not valid there (`open.web`: "),
            "{said}"
        );
    }

    /// A period that reads is written whatever mode stands beside it, or none: the load keeps it
    /// and only remarks that nothing repeats, so a mode and its period are written in either order.
    #[test]
    fn a_period_is_written_before_the_mode_it_spaces_out() {
        let home = crate::testutil::TmpDir::new();
        for prefix in ["", "app.my."] {
            for mode in ["", "once", "always"] {
                let path = home.path().join(".sbx.toml");
                let text = match mode {
                    "" => String::new(),
                    mode => format!("{prefix}notify.mode = \"{mode}\"\n"),
                };
                std::fs::write(&path, &text).unwrap();
                set(&path, &format!("{prefix}notify.repeat_after"), "5m")
                    .unwrap_or_else(|e| panic!("{prefix}{mode:?}: {e}"));
                set(&path, &format!("{prefix}notify.mode"), "always")
                    .unwrap_or_else(|e| panic!("{prefix}{mode:?}: {e}"));
            }
        }
    }

    /// A fault another one hides is held with it, so the edit that repairs the first is not refused
    /// for bringing the second: the rules, the reservations and the events written beside an
    /// unknown mode are judged without it.
    #[test]
    fn a_fault_behind_an_unknown_mode_does_not_hold_its_repair() {
        let home = crate::testutil::TmpDir::new();
        let path = home.path().join(".sbx.toml");
        for (table, held, mode) in [
            ("network", "deny = [\"*\"]", "deny"),
            ("network", "reserve.\"a.b\".by = []", "deny"),
            ("notify", "events = [\"zz\"]", "once"),
            ("notify", "repeat_after = \"zz\"", "always"),
        ] {
            for app in ["", "app.my."] {
                let text = format!("[{app}{table}]\nmode = \"zz\"\n{held}\n");
                std::fs::write(&path, &text).unwrap();
                let key = format!("{app}{table}.mode");
                set(&path, &key, mode).unwrap_or_else(|e| panic!("{text}: {e}"));
                let left = set(&path, "env.other", "1").expect_err(&text).to_string();
                assert!(left.contains("refused as it stands"), "{left}");
            }
        }
    }

    /// A value a launch stops on is refused at the write as one it stops on, in a layer, an inline
    /// app and a profile, and for a rule of a bundle too: an unknown posture, a `deny` rule and a
    /// reservation that cannot be read. A rule whose list only widens is refused as dropped, which
    /// is what the load does with it.
    #[test]
    fn a_value_a_launch_stops_on_is_not_said_to_be_dropped() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for file in [&profile, &bundle] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        }
        let stops = [
            ("network.mode", "zz", "unknown network mode `zz`"),
            ("network", "zz", "unknown network policy `zz`"),
            ("proc.mode", "zz", "unknown proc mode `zz`"),
            ("gui", "zz", "unknown gui posture `zz`"),
            ("network.deny", "[\"*\"]", "invalid rule \"*\""),
            ("network.reserve.\"a.b\".by", "[]", "reserve entry `a.b`"),
        ];
        let drops = [
            ("network.allow", "[\"*\"]", "invalid rule \"*\""),
            ("network.mute", "[\"a!!\"]", "invalid rule \"a!!\""),
            ("notify", "zz", "unknown notify mode `zz`"),
            ("forward", "[\"x:y\"]", "`forward` entry `x:y`"),
        ];
        let refused = |path: &Path, head: &str, key: &str, value: &str, why: &str| {
            std::fs::write(path, head).unwrap();
            let said = set(path, key, value).expect_err(key).to_string();
            assert!(said.contains(why) && !said.contains("ignoring"), "{said}");
            said
        };
        for (path, prefix, head) in [
            (&layer, "", "gpu = true\n"),
            (&layer, "app.my.", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
        ] {
            for (key, value, why) in stops {
                let said = refused(path, head, &format!("{prefix}{key}"), value, why);
                let stops = said.contains("a launch stops rather than");
                assert!(stops && !said.contains("dropped at load"), "{said}");
            }
            for (key, value, why) in drops {
                let said = refused(path, head, &format!("{prefix}{key}"), value, why);
                let dropped = said.contains("it would be dropped at load");
                assert!(dropped && !said.contains("launch stops"), "{said}");
            }
        }
        let head = "packages = { jq = \"nix:jq\" }\n";
        let said = refused(&bundle, head, "deny", "[\"*\"]", "invalid rule \"*\"");
        assert!(
            said.contains("a launch stops rather than deny nothing for it"),
            "{said}"
        );
        let said = refused(&bundle, head, "allow", "[\"*\"]", "invalid rule \"*\"");
        assert!(said.contains("it would be dropped at load"), "{said}");
    }

    /// A value the load replaces with a stricter one, for want of reading it, is refused at the
    /// write with the load's own reason, in a layer, an inline app and a profile: a `capture`
    /// level, what a `websocket_secret` does, the `mode` of a bind. A file already holding one
    /// takes the write that repairs it and no other.
    #[test]
    fn a_value_the_load_would_replace_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let bind = |mode: &str| format!("[{{ path = \"/opt\", mode = \"{mode}\" }}]");
        let rows = [
            (
                "network.capture",
                "\"zz\"".into(),
                "bodies".into(),
                "capture level `zz`",
            ),
            (
                "network.websocket_secret",
                "\"zz\"".into(),
                "block".into(),
                "value `zz`",
            ),
            (
                "binds",
                bind("zz"),
                bind("rw"),
                "bind `/opt` has unknown mode `zz`",
            ),
            ("binds", bind("RW"), bind("ro"), "did you mean `\"rw\"`?"),
        ];
        for (path, prefix, head) in [
            (&layer, "", "gpu = true\n"),
            (&layer, "app.my.", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
        ] {
            for (field, bad, good, why) in &rows {
                let key = format!("{prefix}{field}");
                std::fs::write(path, head).unwrap();
                let said = set(path, &key, bad.trim_matches('"'))
                    .expect_err(&key)
                    .to_string();
                assert!(
                    said.contains(why) && said.contains("never applied"),
                    "{said}"
                );
                assert_eq!(std::fs::read_to_string(path).unwrap(), head, "{key}");

                let held = format!("{field} = {bad}\n{head}");
                let held = match prefix {
                    "" => held,
                    _ => format!("{head}{field} = {bad}\n"),
                };
                std::fs::write(path, &held).unwrap();
                let beside = format!("{prefix}packages.other");
                assert!(set(path, &beside, "nix:jq").is_err(), "{key}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                set(path, &key, good).unwrap_or_else(|e| panic!("{key} repaired: {e}"));
                set(path, &beside, "nix:jq").unwrap_or_else(|e| panic!("{key} is whole: {e}"));
            }
        }
    }

    /// `default_methods` is an app's and `stats` a config's own: written in the other's `network`,
    /// by `set` or by `add`, each is noted with the load's own warning as a key that is ignored,
    /// whatever it holds. Where it is read, it is written without a word. A write that creates the
    /// table is noted too, but its key is not ignored whole, since the load reads the table.
    #[test]
    fn a_network_key_of_the_other_scope_is_noted_as_ignored() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let global = home.path().join("sbx/sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        std::fs::write(&global, "").unwrap();
        std::fs::write(&profile, "cmd = \"x\"\n").unwrap();
        let layer = doc_at(home.path(), "");
        for path in [&layer, &global] {
            let file = crate::diag::visible_path(path);
            let note = format!("{file}: ignoring `default_methods` under the baseline `[network]`");
            std::fs::write(path, "").unwrap();
            let created = set(path, "network.default_methods", "[\"GET\"]").unwrap();
            assert!(created.notes[0].starts_with(&note), "{:?}", created.notes);
            assert!(!created.ignored, "{:?}", created.notes);
            std::fs::write(path, "[network]\nmode = \"deny\"\n").unwrap();
            for verbs in ["[\"GET\"]", "[\"G T\"]"] {
                let written = set(path, "network.default_methods", verbs).unwrap();
                assert!(written.ignored, "{verbs}");
                assert!(
                    written.notes.len() == 1 && written.notes[0].starts_with(&note),
                    "{verbs}: {:?}",
                    written.notes
                );
            }
            assert!(set(path, "gpu", "true").unwrap().notes.is_empty());
            assert!(
                unset(path, "network.default_methods")
                    .unwrap()
                    .notes
                    .is_empty()
            );
            let added = add(path, "network.default_methods", "GET").unwrap();
            assert!(
                added.ignored && added.notes[0].starts_with(&note),
                "{:?}",
                added.notes
            );
        }
        for (path, table) in [(&layer, "app.my.network"), (&profile, "network")] {
            let written = set(path, &format!("{table}.default_methods"), "[\"POST\"]").unwrap();
            assert!(
                !written.ignored && written.notes.is_empty(),
                "{:?}",
                written.notes
            );
            let written = set(path, &format!("{table}.stats"), "false").unwrap();
            assert!(
                written.ignored
                    && written.notes.len() == 1
                    && written.notes[0].contains("ignoring `stats` under `[network]`"),
                "{table}: {:?}",
                written.notes
            );
            assert!(set(path, "gpu", "true").unwrap().notes.is_empty());
        }
        for path in [&layer, &global] {
            let written = set(path, "network.stats", "false").unwrap();
            assert!(
                !written.ignored && written.notes.is_empty(),
                "{:?}",
                written.notes
            );
        }
    }

    /// A `binds` entry the load drops for its form is refused at the write with the load's own
    /// reason, by `add` and by `set`, in a layer, an inline app and a profile: a relative path, a
    /// variable no load expands, a table that names no path. A path under the user's home or
    /// runtime directory is taken whether or not the variable is set where the write is made, since
    /// the launch reads it in its own environment. A file already holding such an entry takes the
    /// removal that repairs it and no other write.
    #[test]
    fn a_bind_the_load_would_drop_for_its_form_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _home = EnvVar::unset("HOME");
        let _runtime = EnvVar::unset("XDG_RUNTIME_DIR");
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        for (path, key, head) in [
            (&layer, "binds", ""),
            (&layer, "app.my.binds", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "binds", "cmd = \"x\"\n"),
        ] {
            for (bad, why) in [
                ("rel/x", "non-absolute bind `rel/x`"),
                ("~alice/x", "non-absolute bind `~alice/x`"),
                ("$FOO/x", "bind `$FOO/x`: uses an unsupported variable"),
            ] {
                let table = format!("[{{ path = \"{bad}\", mode = \"rw\" }}]");
                for list in [format!("[\"/opt\", \"{bad}\"]"), table] {
                    std::fs::write(path, head).unwrap();
                    let said = set(path, key, &list).expect_err(&list).to_string();
                    assert!(
                        said.contains(why) && said.contains("dropped at load"),
                        "{said}"
                    );
                    assert_eq!(std::fs::read_to_string(path).unwrap(), head, "{list}");
                }
                let said = add(path, key, bad).expect_err(bad).to_string();
                assert!(said.contains(why), "{said}");

                std::fs::write(path, format!("{head}binds = [\"{bad}\"]\n")).unwrap();
                assert!(add(path, key, "/opt").is_err(), "{bad}");
                remove(path, key, bad).unwrap_or_else(|e| panic!("{bad} taken out: {e}"));
                add(path, key, "/opt").unwrap_or_else(|e| panic!("{bad}: the file is whole: {e}"));
            }
            std::fs::write(path, head).unwrap();
            let said = set(path, key, "[{ mode = \"rw\" }]")
                .err()
                .unwrap()
                .to_string();
            assert!(said.contains("a bind table without a `path`"), "{said}");
            for good in [
                "/srv",
                "~",
                "~/x",
                "$HOME/x",
                "$XDG_RUNTIME_DIR/s",
                "/mnt/$RECYCLE.BIN",
            ] {
                let written = add(path, key, good).unwrap_or_else(|e| panic!("{key} {good}: {e}"));
                assert!(written.notes.is_empty(), "{good}: {:?}", written.notes);
            }
        }
    }

    /// A `[packages]` entry the load drops for its name or its value is refused at the write with
    /// the load's own reason, in a layer, an inline app, a profile and a bundle. What another key
    /// settles is not: a `<backend>:resolve`, whose command is in a table of its own, and a
    /// plaintext source, which `allow_insecure_http` admits. A file already holding such an entry
    /// takes the write that repairs it, or takes it out, and no other.
    #[test]
    fn a_package_the_load_would_drop_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        for (path, table, head) in [
            (&layer, "packages", ""),
            (&layer, "app.my.packages", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "packages", "cmd = \"x\"\n"),
            (&bundle, "packages", "allow = [\"a.test\"]\n"),
        ] {
            for (name, bad, why) in [
                ("\"a b\"", "nix:hello", "malformed package name `a b`"),
                ("\"a b\"", "deb:resolve", "malformed package name `a b`"),
                ("\"..\"", "nix:hello", "malformed package name `..`"),
                ("a", "hello", "package `a`: "),
                ("a", "zz:hello", "package `a`: "),
                ("a", "nix:a b", "package `a`: invalid nix attribute `a b`"),
                (
                    "a",
                    "deb:https://x.test/y.zip",
                    "package `a`: invalid deb reference",
                ),
            ] {
                let key = format!("{table}.{name}");
                std::fs::write(path, head).unwrap();
                let said = set(path, &key, bad).expect_err(&key).to_string();
                assert!(
                    said.contains(why) && said.contains("dropped at load"),
                    "{said}"
                );
                assert_eq!(std::fs::read_to_string(path).unwrap(), head, "{key}");

                let held = format!("{head}[{table}]\n{name} = \"{bad}\"\n");
                std::fs::write(path, &held).unwrap();
                let beside = format!("{table}.other");
                assert!(set(path, &beside, "nix:jq").is_err(), "{key}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                if name == "a" {
                    set(path, &key, "nix:hello").unwrap_or_else(|e| panic!("{key}: {e}"));
                } else {
                    unset(path, &key).unwrap_or_else(|e| panic!("{key} taken out: {e}"));
                }
                set(path, &beside, "nix:jq").unwrap_or_else(|e| panic!("{key} is whole: {e}"));
            }
            std::fs::write(path, head).unwrap();
            for good in [
                "nix:hello",
                "mise:npm:x",
                "tarball:resolve",
                "deb:resolve",
                "appimage:resolve",
                "binary:resolve",
                "deb:http://x.test/y.deb",
            ] {
                let key = format!("{table}.a");
                set(path, &key, good).unwrap_or_else(|e| panic!("{key} = {good}: {e}"));
            }
        }
    }

    /// A variable, a flake, a table of a prebuilt backend or a binding the load drops for its name
    /// or its value is refused at the write with the load's own reason, in a layer, an inline app,
    /// a profile and a bundle, whatever package the table stands beside. A file already holding one
    /// is refused every other write, by the key that takes it out, and that key repairs it.
    #[test]
    fn a_tool_table_or_a_variable_the_load_would_drop_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        // The key and its value as the file holds it, what the refusal says, and the key that takes
        // the fault out, where that is not the first.
        let own = |key: &str, value: &str, why: &str| {
            (key.to_string(), value.to_string(), why.to_string(), None)
        };
        let mut cases = vec![
            own("env.\"A=B\"", "\"x\"", "malformed env key `A=B`"),
            own(
                "env.MISE_ENV",
                "\"ci\"",
                "env key `MISE_ENV`: the cage's mise reads",
            ),
            own("flakes.z.attr", "\"a b\"", "invalid output attribute `a b`"),
        ];
        let mut of_table = |table: &str, key: &str, value: &str, why: &str| {
            let (key, value) = (format!("{table}.{key}"), value.to_string());
            cases.push((key, value, why.to_string(), Some(table.to_string())));
        };
        of_table("flakes.y", "flake", "\" \"", "the `flake` field is empty");
        of_table(
            "flakes.\"a b\"",
            "flake",
            "\"{ }\"",
            "malformed flake name `a b`",
        );
        for scheme in ["env", "file", "sops"] {
            let table = format!("secret.defaults.resolver.{scheme}");
            of_table(
                &table,
                "locator",
                "\"{key}\"",
                "is a built-in resolver, bound by",
            );
        }
        for label in ["tarball", "deb", "appimage", "binary"] {
            let table = format!("{label}.\"a b\"");
            let malformed = format!("malformed {label} name `a b`");
            for (key, value) in [("resolve", "[\"x\"]"), ("libs", "[\"gtk3\"]")] {
                of_table(&table, key, value, &malformed);
            }
        }
        for label in ["tarball", "deb", "appimage", "binary"] {
            let main = match label {
                "binary" => "download is the program",
                _ => "is not a plain relative path",
            };
            for (key, value, why) in [
                ("resolve", "[\" \"]", "the `resolve` command is empty"),
                (
                    "libs",
                    "[\"gtk3\", \"a b\"]",
                    "invalid library attribute `a b`",
                ),
                ("libs", "[\"gtk+\"]", "library attribute `gtk+`"),
                ("main", "\"/bin/t\"", main),
            ] {
                cases.push(own(&format!("{label}.t.{key}"), value, why));
            }
        }
        for (path, at, head) in [
            (&layer, "", ""),
            (&layer, "app.my.", "app.my.cmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
            (&bundle, "", "allow = [\"a.test\"]\n"),
        ] {
            let head = format!("{head}{at}flakes.z.flake = \"{{ }}\"\n");
            for (key, bad, why, table) in &cases {
                let (key, beside) = (format!("{at}{key}"), format!("{at}packages.other"));
                let given = bad.strip_prefix('"').and_then(|bad| bad.strip_suffix('"'));
                std::fs::write(path, &head).unwrap();
                let said = set(path, &key, given.unwrap_or(bad)).expect_err(&key);
                let said = said.to_string();
                assert!(
                    said.contains(why.as_str()) && said.contains("dropped at load"),
                    "{key}: {said}"
                );
                assert_eq!(std::fs::read_to_string(path).unwrap(), head, "{key}");

                let held = format!("{head}{key} = {bad}\n");
                std::fs::write(path, &held).unwrap();
                let shape = super::super::load::config_shape(path);
                let faults = layer_faults("", &held.parse().unwrap(), shape);
                assert_eq!(faults.len(), 1, "{key}: {faults:?}");
                let mend = table.as_ref().map(|table| format!("{at}{table}"));
                let mend = mend.unwrap_or(key.clone());
                let said = set(path, &beside, "nix:jq").expect_err(&key).to_string();
                assert!(said.contains(&format!("(`{mend}`: ")), "{key}: {said}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                unset(path, &mend).unwrap_or_else(|e| panic!("{mend} taken out: {e}"));
                set(path, &beside, "nix:jq").unwrap_or_else(|e| panic!("{mend} is out: {e}"));
            }
            // What another key, another layer or a plugin settles is not the write's to refuse.
            std::fs::write(path, &head).unwrap();
            for (key, good) in [
                ("env.MISE_JOBS", "1"),
                ("flakes.z.attr", "packages.x86_64-linux.default"),
                ("tarball.t.libs", "[\"gtk3\", \"xorg.libX11\"]"),
                ("tarball.t.main", "usr/bin/t"),
                ("deb.t.resolve", "[\"sh\", \" \"]"),
                ("deb.u.resolve", "[]"),
                ("binary.t.libs", "[\"gtk3\"]"),
                ("secret.defaults.resolver.vault.locator", "{key}"),
            ] {
                let key = format!("{at}{key}");
                set(path, &key, good).unwrap_or_else(|e| panic!("{key} = {good}: {e}"));
            }
        }
    }

    /// What the gate refuses of a variable, a flake, a prebuilt table and a binding, the load drops
    /// for the same reason wherever the file is read: the global config, a project's, an inline
    /// app, a profile and a bundle an app names. And the load pairs a package with its command
    /// within one of them, never across a profile and the project's table for its app, which is
    /// what the note of a write that leaves one without the other says.
    #[test]
    fn the_load_drops_in_every_file_what_the_gate_refuses_of_a_tool_table() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let (home, data) = (TmpDir::new(), TmpDir::new());
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _state = EnvVar::set("XDG_STATE_HOME", data.path());
        let layer = home.path().join(".sbx.toml");
        let global = home.path().join("sbx/sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        let held = [
            ("env.\"A=B\" = \"x\"", "malformed env key `A=B`"),
            (
                "env.MISE_ENV = \"ci\"",
                "env key `MISE_ENV`: the cage's mise",
            ),
            ("flakes.y.flake = \" \"", "`y`: the `flake` field is empty"),
            (
                "flakes.\"a b\".flake = \"{ }\"",
                "malformed flake name `a b`",
            ),
            (
                "flakes.z = { flake = \"{ }\", attr = \"a b\" }",
                "invalid output attribute `a b`",
            ),
            (
                "tarball.t.resolve = [\" \"]",
                "[tarball.t]: the `resolve` command is empty",
            ),
            (
                "deb.d.libs = [\"a b\"]",
                "invalid library attribute `a b` in [deb.d]",
            ),
            (
                "appimage.i.main = \"/bin/t\"",
                "`main` in [appimage.i] — `/bin/t`",
            ),
            (
                "binary.b.main = \"b\"",
                "`main` in [binary.b] — a `binary:` download",
            ),
            (
                "secret.defaults.resolver.env.locator = \"{key}\"",
                "`env` is a built-in resolver",
            ),
            (
                "secret.defaults.resolver.file.locator = \"{key}\"",
                "`file` is a built-in resolver",
            ),
            (
                "secret.defaults.resolver.sops.locator = \"{key}\"",
                "`sops` is a built-in resolver",
            ),
        ];
        let paired = "packages = { t = \"tarball:resolve\", d = \"deb:resolve\", \
                      i = \"appimage:resolve\", b = \"binary:resolve\" }\n\
                      deb.d.resolve = [\"x\"]\nappimage.i.resolve = [\"x\"]\n\
                      binary.b.resolve = [\"x\"]";
        let emptied = || {
            for path in [&layer, &global] {
                std::fs::write(path, "").unwrap();
            }
            std::fs::write(&profile, "cmd = \"x\"\nuse = [\"b\"]\n").unwrap();
            std::fs::write(&bundle, "allow = [\"a.test\"]\n").unwrap();
        };
        for (path, at, head) in [
            (&global, "", ""),
            (&layer, "", ""),
            (&layer, "app.my.", "app.my.cmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
            (&bundle, "", "allow = [\"a.test\"]\n"),
        ] {
            emptied();
            let lines = held.iter().map(|(line, _)| *line).chain(paired.lines());
            let text: String = lines.map(|line| format!("{at}{line}\n")).collect();
            let text = format!("{head}{text}");
            std::fs::write(path, &text).unwrap();
            let shape = super::super::load::config_shape(path);
            let refused = layer_faults("", &text.parse().unwrap(), shape);
            let dropped = crate::cli::config::checked(home.path());
            for (line, why) in held {
                for (who, said) in [("gate", &refused), ("load", &dropped)] {
                    let named = said.iter().filter(|said| said.contains(why)).count();
                    assert_eq!(named, 1, "{path:?}, {at}{line}, the {who}: {said:#?}");
                }
            }
            assert_eq!(refused.len(), held.len(), "{path:?} {at}: {refused:#?}");
        }

        let (package, command) = (
            "packages.z = \"tarball:resolve\"",
            "tarball.z.resolve = [\"x\"]",
        );
        for (own, over) in [(package, command), (command, package)] {
            emptied();
            std::fs::write(&profile, format!("cmd = \"x\"\n{own}\n")).unwrap();
            std::fs::write(&layer, format!("app.p.{over}\n")).unwrap();
            let said = crate::cli::config::checked(home.path());
            for (file, line) in [("apps/p.toml", own), (".sbx.toml [app.p]", over)] {
                let why = match line == package {
                    true => "ignoring package `z`: `tarball:resolve` needs a `[tarball.z]` table",
                    false => "ignoring [tarball.z] — no matching `z = \"tarball:resolve\"`",
                };
                let told = |said: &&String| said.contains(&format!("{file}: {why}"));
                assert_eq!(
                    said.iter().filter(told).count(),
                    1,
                    "{file}: {why}: {said:#?}"
                );
            }
        }
    }

    /// An entry of a project's `mise_files` its load ignores is refused at the write, whether it is
    /// the whole list or one more, and taking it out repairs the file. No other config's list is
    /// judged: the load reads a project's alone.
    #[test]
    fn a_mise_file_the_load_would_ignore_is_refused_in_a_projects_config() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        std::fs::create_dir_all(home.path().join("sbx")).unwrap();
        let project = home.path().join(".sbx.toml");
        let good = "mise_files = [\"mise.dev.toml\"]\n";
        std::fs::write(&project, good).unwrap();
        for said in [
            set(&project, "mise_files", "[\"../a.toml\"]").map(|_| ()),
            add(&project, "mise_files", "../a.toml").map(|_| ()),
        ] {
            let said = said.unwrap_err().to_string();
            let entry = "`mise_files` entry `../a.toml` ignored: ";
            assert!(
                said.contains(entry) && said.contains("dropped at load"),
                "{said}"
            );
            assert_eq!(std::fs::read_to_string(&project).unwrap(), good);
        }
        add(&project, "mise_files", "mise.ci.toml").unwrap();
        std::fs::write(&project, "mise_files = [\"../a.toml\"]\n").unwrap();
        assert!(set(&project, "gpu", "true").is_err());
        remove(&project, "mise_files", "../a.toml").unwrap();
        set(&project, "gpu", "true").unwrap();

        let global = home.path().join("sbx/sbx.toml");
        set(&global, "mise_files", "[\"../a.toml\"]").unwrap();
    }

    /// A package and the command that finds it are written one key at a time, in either order, so
    /// the write that leaves one without the other says so with the load's own warning, and so does
    /// one whose package a flake displaces. The write that settles it says nothing. Nor is anything
    /// said where the other half can be elsewhere: of a table that only decorates, in an app that
    /// names a bundle, and in a bundle.
    #[test]
    fn a_package_without_the_command_that_finds_it_is_noted_not_refused() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        for (path, at, head, told) in [
            (&layer, "", "gpu = true\n", true),
            (&layer, "app.my.", "[app.my]\ncmd = \"x\"\n", true),
            (&layer, "app.my.", "[app.my]\nuse = [\"b\"]\n", false),
            (&profile, "", "cmd = \"x\"\n", true),
            (&profile, "", "cmd = \"x\"\nuse = [\"b\"]\n", false),
            (&bundle, "", "allow = [\"a.test\"]\n", false),
        ] {
            for label in ["tarball", "deb", "appimage", "binary"] {
                let (package, sentinel) = ("packages.z", format!("{label}:resolve"));
                let command = format!("{label}.z.resolve");
                let lone = format!("ignoring [{label}.z] — no matching `z = \"{sentinel}\"`");
                let wants = format!("package `z`: `{sentinel}` needs a `[{label}.z]` table");
                let empty = format!("ignoring [{label}.z]: the `resolve` command is empty");
                let beside = format!("ignoring `resolve` in [{label}.z] — no matching");
                let (z, libs) = (format!("{label}.z.libs"), "[\"gtk3\"]");
                let flake = "`z` is declared as both a [packages] entry and a [flakes] table";
                for writes in [
                    vec![
                        (package, sentinel.as_str(), Some(&wants)),
                        (&command, "[\"x\"]", None),
                    ],
                    vec![
                        (&command, "[\"x\"]", Some(&lone)),
                        (package, &sentinel, None),
                    ],
                    vec![(&z, libs, None), (package, &sentinel, Some(&empty))],
                    vec![(&z, libs, None), (&command, "[\"x\"]", Some(&beside))],
                    vec![
                        ("flakes.z.flake", "{ }", None),
                        (package, &sentinel, Some(&flake.to_string())),
                        (&command, "[\"x\"]", None),
                    ],
                    vec![
                        ("flakes.z.flake", "{ }", None),
                        (package, "nix:jq", Some(&flake.to_string())),
                    ],
                ] {
                    std::fs::write(path, head).unwrap();
                    for (key, value, why) in writes {
                        let key = format!("{at}{key}");
                        let written = set(path, &key, value);
                        let written = written.unwrap_or_else(|e| panic!("{key} = {value}: {e}"));
                        let notes = written.notes;
                        match why.filter(|_| told) {
                            Some(why) => assert!(
                                notes.len() == 1 && notes[0].contains(why.as_str()),
                                "{head:?}, {key} = {value}: {why}: {notes:?}"
                            ),
                            None => assert!(notes.is_empty(), "{head:?}, {key}: {notes:?}"),
                        }
                    }
                }
            }
        }
    }

    /// A value of an `[open]` or a `[service]` entry that costs the entry, or its `ready`, by
    /// itself is refused at the write with the load's own reason, in a layer, an inline app, a
    /// profile and a bundle, whether or not the entry has its `cmd` yet. A file already holding one
    /// takes the write that takes it out and no other.
    #[test]
    fn an_open_or_service_value_the_load_would_drop_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        let rows = [
            ("open.web", "mode", "\"zz\"", "unknown mode `zz`"),
            ("open.web", "cmd", "[]", "it names no program to open with"),
            (
                "open.web",
                "cmd",
                "[\"\"]",
                "it names no program to open with",
            ),
            (
                "open.web",
                "cmd",
                "[\"x\", \"a\\u0007\"]",
                "carries a control character",
            ),
            ("service.s", "cmd", "[]", "it names no program to run"),
            (
                "service.s",
                "cmd",
                "[\"x\", \"a\\u0007\"]",
                "carries a control character",
            ),
            ("service.s.ready", "tcp", "0", "0 is not a port"),
            ("service.s.ready", "tcp", "70000", "70000 is not a port"),
            (
                "service.\"a b\"",
                "cmd",
                "[\"x\"]",
                "entry `a b` — a name is letters",
            ),
        ];
        for (path, prefix, head) in [
            (&layer, "", "gpu = true\n"),
            (&layer, "app.my.", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
            (&bundle, "", "allow = [\"a.test\"]\n"),
        ] {
            for (table, field, bad, why) in rows {
                let key = format!("{prefix}{table}.{field}");
                std::fs::write(path, head).unwrap();
                let said = set(path, &key, bad.trim_matches('"'))
                    .expect_err(&key)
                    .to_string();
                assert!(
                    said.contains(why) && said.contains("dropped at load"),
                    "{said}"
                );
                assert_eq!(std::fs::read_to_string(path).unwrap(), head, "{key}");

                let held = format!("{head}[{prefix}{table}]\n{field} = {bad}\n");
                std::fs::write(path, &held).unwrap();
                let beside = format!("{prefix}packages.other");
                assert!(set(path, &beside, "nix:jq").is_err(), "{key}");
                assert_eq!(std::fs::read_to_string(path).unwrap(), held, "{key}");
                unset(path, &format!("{prefix}{table}"))
                    .unwrap_or_else(|e| panic!("{key} taken out: {e}"));
                set(path, &beside, "nix:jq").unwrap_or_else(|e| panic!("{key} is whole: {e}"));
            }
            let held =
                format!("{head}[{prefix}service.s]\ncmd = [\"x\"]\nready = {{ tcp = 81 }}\n");
            for (bad, why) in [
                ("zz", "`zz` is not a duration"),
                ("0", "a timeout of 0 would"),
            ] {
                std::fs::write(path, &held).unwrap();
                let key = format!("{prefix}service.s.ready.timeout");
                let said = set(path, &key, bad).expect_err(&key).to_string();
                assert!(said.contains(why), "{said}");
                set(path, &key, "30s").unwrap_or_else(|e| panic!("{key}: {e}"));
            }
        }
    }

    /// An `[open]` or a `[service]` entry is written one key at a time, so one whose keys do not
    /// make it whole yet is written, and the write that leaves it so says with the load's own
    /// warning what the load ignores. The write that settles it says nothing, in either order, nor
    /// does one that does not touch the entry.
    #[test]
    fn an_open_or_service_entry_not_whole_yet_is_noted_not_refused() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        for path in [&profile, &bundle] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        let says = |written: Written<SetOutcome>, why: &str| {
            let notes = &written.notes;
            assert!(
                notes.len() == 1 && notes[0].contains(why),
                "{why}: {notes:?}"
            );
            assert!(!written.ignored, "{why}: {notes:?}");
        };
        let silent = |written: Written<SetOutcome>, key: &str| {
            assert!(written.notes.is_empty(), "{key}: {:?}", written.notes);
        };
        for (path, at, head) in [
            (&layer, "", "gpu = true\n"),
            (&layer, "app.my.", "[app.my]\ncmd = \"x\"\n"),
            (&profile, "", "cmd = \"x\"\n"),
            (&bundle, "", "allow = [\"a.test\"]\n"),
        ] {
            let set = |key: &str, value: &str| {
                let key = format!("{at}{key}");
                set(path, &key, value).unwrap_or_else(|e| panic!("{key} = {value}: {e}"))
            };
            std::fs::write(path, head).unwrap();
            says(
                set("open.web.mode", "detach"),
                "ignoring `[open]` entry `web` — it names no",
            );
            silent(set("packages.other", "nix:jq"), "another entry");
            silent(set("open.web.cmd", "[\"x\"]"), "open.web.cmd");
            says(
                set("open.WEB", "[\"y\"]"),
                "entry `web` replaces the handler `WEB` set",
            );
            says(
                set("service.s.ready.tcp", "81"),
                "ignoring `[service]` entry `s` — it names no",
            );
            silent(set("service.s.cmd", "[\"x\"]"), "service.s.cmd");
            says(
                set("service.s.enable.env", "X"),
                "sets neither `is` nor `not`",
            );
            silent(set("service.s.enable.not", "0"), "service.s.enable.not");
            says(set("service.s.enable.is", "1"), "sets both `is` and `not`");

            std::fs::write(path, head).unwrap();
            silent(set("open.web.cmd", "x"), "open.web.cmd first");
            silent(set("open.web.mode", "detach"), "open.web.mode last");
            silent(set("service.s.cmd", "x"), "service.s.cmd first");
            silent(set("service.s.ready.tcp", "81"), "service.s.ready.tcp last");
            let taken = unset(path, &format!("{at}service.s.cmd")).unwrap();
            assert!(
                taken.notes.len() == 1 && taken.notes[0].contains("names no program to run"),
                "{:?}",
                taken.notes
            );
        }
    }

    /// A project's `[mise]` is ignored whole, since the global config alone names the engine: a
    /// write into one is noted with the load's own warning, once, as a key that is ignored,
    /// whatever the key and whether the write created the table. The global config's says nothing.
    #[test]
    fn a_write_into_a_projects_mise_table_is_noted_as_ignored() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let global = home.path().join("sbx/sbx.toml");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        std::fs::write(&global, "").unwrap();
        let layer = doc_at(home.path(), "");
        let note = format!(
            "{}: ignoring `[mise]` — the engine",
            crate::diag::visible_path(&layer)
        );
        for (held, key, value) in [
            ("gpu = true\n", "mise.engine", "nixos-25.05"),
            ("[mise]\n", "mise.engine", "a b"),
            ("[mise]\nengine = \"x\"\n", "mise.engine", "nixos-25.05"),
            ("[mise]\nengine = \"x\"\n", "mise.engin", "nixos-25.05"),
        ] {
            std::fs::write(&layer, held).unwrap();
            let written = set(&layer, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(written.ignored, "{held:?} {key}: {:?}", written.notes);
            assert!(
                written.notes.len() == 1 && written.notes[0].starts_with(&note),
                "{held:?} {key}: {:?}",
                written.notes
            );
            assert!(set(&layer, "audio", "true").unwrap().notes.is_empty());
        }
        let written = set(&global, "mise.engine", "nixos-25.05").unwrap();
        assert!(
            !written.ignored && written.notes.is_empty(),
            "{:?}",
            written.notes
        );
    }

    /// `mise_files` names a project's own files: a write that puts it in the global config is noted
    /// with the load's own warning, and one that puts it in a project's `.sbx.toml` says nothing.
    #[test]
    fn a_write_of_mise_files_into_the_global_config_is_noted_as_ignored() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let global = home.path().join("sbx/sbx.toml");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        std::fs::write(&global, "").unwrap();
        let layer = doc_at(home.path(), "");
        let value = "[\"mise.dev.toml\"]";
        let written = set(&global, "mise_files", value).unwrap();
        let note = format!(
            "{}: ignoring `mise_files` — it names a project's own mise files",
            crate::diag::visible_path(&global)
        );
        assert!(
            written.ignored && written.notes.len() == 1 && written.notes[0].starts_with(&note),
            "{:?}",
            written.notes
        );
        let written = set(&layer, "mise_files", value).unwrap();
        assert!(
            !written.ignored && written.notes.is_empty(),
            "{:?}",
            written.notes
        );
    }

    /// A `[distro]` table whose keys do not go together is written, since it is written one key at
    /// a time, and the write that leaves it so says with the load's own warning that the load
    /// ignores it. The write that settles it says nothing, nor does one that does not touch it.
    #[test]
    fn a_distro_table_that_names_no_single_base_is_noted_not_refused() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = doc_at(home.path(), "");
        let file = crate::diag::visible_path(&layer);
        let says = |written: Written<SetOutcome>, why: &str| {
            let notes = &written.notes;
            assert!(
                notes.len() == 1
                    && notes[0].starts_with(&format!("{file}: ignoring a `distro` table that "))
                    && notes[0].contains(why),
                "{why}: {notes:?}"
            );
            assert!(!written.ignored, "{why}: {notes:?}");
        };
        says(
            set(&layer, "distro.run", "[\"true\"]").unwrap(),
            "names no `image` or `from`",
        );
        assert!(set(&layer, "gpu", "true").unwrap().notes.is_empty());
        says(
            set(&layer, "distro.image", "oci:docker.io/x:1").unwrap(),
            "sets `run` beside `image`",
        );
        assert!(unset(&layer, "distro.run").unwrap().notes.is_empty());
        says(
            set(&layer, "distro.from", "oci:docker.io/x:1").unwrap(),
            "sets both `image` and",
        );
        assert!(unset(&layer, "distro.image").unwrap().notes.is_empty());
        let removed = unset(&layer, "distro.from").unwrap();
        assert!(
            removed.notes[0].contains("names no `image`"),
            "{:?}",
            removed.notes
        );
    }

    #[test]
    fn set_replaces_a_whole_list_when_handed_a_toml_array() {
        // The list half of `set`: brackets mean a list, and it is never quietly stored as the *text*
        // of one — a config that looks right and behaves wrong is the worst outcome here.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\"old.key\"]\n");
        assert!(set(&p, "fs.deny", r#"[".env", "secrets/"]"#).is_ok());
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains(r#"deny = [".env", "secrets/"]"#),
            "written as a real array:\n{after}"
        );
        assert!(
            super::super::schema::parse(after.as_bytes()).is_ok(),
            "the edited layer still parses:\n{after}"
        );
    }

    #[test]
    fn setting_a_list_reports_created_only_when_the_key_was_absent() {
        // The bool `set` returns is what `sbx config set` turns into "set" vs "updated". An array
        // path answering `true` unconditionally would make replacing an existing list read as if
        // the key had just been created — the one word that tells the user whether they overwrote
        // something.
        let tmp = crate::testutil::TmpDir::new();
        let fresh = doc_at(tmp.path(), "[fs]\n");
        assert!(
            set(&fresh, "fs.deny", r#"[".env"]"#).unwrap().outcome == SetOutcome::Created,
            "an absent key is created"
        );
        assert!(
            set(&fresh, "fs.deny", r#"[".env", "secrets/"]"#)
                .unwrap()
                .outcome
                == SetOutcome::Updated,
            "replacing the list it just wrote is an update, not a creation"
        );
    }

    #[test]
    fn set_refuses_a_single_value_for_a_list_rather_than_dropping_it() {
        // Handing `set` one value for a list would throw every other entry away. It is refused, and
        // the error names the three ways to say what was meant.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\"a.key\", \"b.key\"]\n");
        let before = std::fs::read_to_string(&p).unwrap();
        let err = set(&p, "fs.deny", ".env").unwrap_err();
        assert!(matches!(err, ManageError::ListNeedsArray(_)), "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains("config add") && msg.contains("config edit") && msg.contains("TOML array"),
            "the error must name all three ways out: {msg}"
        );
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "nothing written"
        );
    }

    #[test]
    fn add_creates_the_list_appends_to_it_and_is_idempotent() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(
            add(&p, "fs.deny", ".env").unwrap().outcome,
            "created the list"
        );
        assert!(add(&p, "fs.deny", "secrets/").unwrap().outcome, "appended");
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains(r#"deny = [".env", "secrets/"]"#),
            "entries are spaced, not run together:\n{after}"
        );
        // The idempotence is a trust property, not tidiness: an unchanged file keeps its marker, so
        // re-running a command cannot disarm a trusted config's security fields.
        let before = std::fs::read_to_string(&p).unwrap();
        assert!(
            !add(&p, "fs.deny", ".env").unwrap().outcome,
            "already present"
        );
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a no-op add must leave the file byte-for-byte unchanged"
        );
    }

    #[test]
    fn rm_takes_one_entry_out_and_leaves_the_empty_list_in_place() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\"a.key\", \"b.key\"]\n");
        assert!(remove(&p, "fs.deny", "a.key").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"deny = ["b.key"]"#),
            "the other entry survives"
        );
        assert!(remove(&p, "fs.deny", "b.key").unwrap().outcome);
        // `deny = []` says "nothing is closed here", which is a different claim from the key being
        // absent — an absent key lets a parent layer's masks stand alone.
        assert!(
            std::fs::read_to_string(&p).unwrap().contains("deny = []"),
            "the emptied list stays, rather than the key vanishing"
        );
        let before = std::fs::read_to_string(&p).unwrap();
        assert!(
            !remove(&p, "fs.deny", "never.there").unwrap().outcome,
            "absent entry"
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), before, "no-op");
    }

    /// A list field holding a single value is repaired by following what its refusals say: from
    /// `set`, `add` or `rm`, the commands each refusal recommends (the editor aside, and its own
    /// verb again when it shows a value form) reach, within two steps, a write that reads as if the
    /// whole file were written fresh, in a layer, under an app and in a profile, and each refusal
    /// on the way leaves the file as it was. A `set` and an `add` sending the user to each other
    /// never reach one, and neither does a `set` of another single value the loader goes on
    /// ignoring. A key `[fs]` does not know is repaired the same way, by the `unset` its refusal
    /// names, the one edit of such a file the gate lets through; it starts from `add` and `rm`,
    /// since a `set` of a single value over its list meets the form refusal first, and a `set` of a
    /// list is checked on its own below.
    #[test]
    fn a_list_field_holding_a_single_value_is_repaired_by_what_its_refusals_say() {
        // The words of a recommended command given `fill`, which a shell reads as it is.
        let words = |cmd: &str, fill: &str| {
            shell_words(&cmd.replace("<entry>", fill).replace("<value>", fill))
        };
        let run = |p: &std::path::Path, step: &[String]| match step {
            [v, k, a] if v == "set" => set(p, k, a).map(drop),
            [v, k, a] if v == "add" => add(p, k, a).map(drop),
            [v, k, a] if v == "rm" => remove(p, k, a).map(drop),
            [v, k] if v == "unset" => unset(p, k).map(drop),
            _ => panic!("no such step: {step:?}"),
        };
        let next = |step: &[String], said: &str, fill: &str| -> Vec<Vec<String>> {
            said.split('`')
                .skip(1)
                .step_by(2)
                .filter_map(|quoted| {
                    if let Some(cmd) = quoted.strip_prefix("sbx config ") {
                        Some(words(cmd, fill)).filter(|w| w[0] != "edit")
                    } else if quoted.starts_with("'[") {
                        Some(
                            step[..2]
                                .iter()
                                .cloned()
                                .chain(words(quoted, fill))
                                .collect(),
                        )
                    } else {
                        None
                    }
                })
                .collect()
        };
        let home = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let apps = home.path().join("sbx/apps");
        std::fs::create_dir_all(&apps).unwrap();
        let layer = home.path().join("layer.toml");
        let profile = apps.join("my.toml");
        let app = "[app.my]\ncmd = \"x\"\n[app.my.fs]\nreadonly = \"x\"\n";
        // The file, the key, an entry the field takes, and the verbs the chain starts from. A
        // mistyped restriction, a bundle or a group file is refused as it stands, so it starts
        // from all three. A field the loader reads the file without is not refused a `set`, since
        // the gate leaves a drop the file already carried to the loader's warning, so it starts
        // from `add` and `rm`. A rule list hands `set` and `add` to its rule verb, so it starts
        // from `rm`.
        let every: &[&str] = &["set", "add", "rm"];
        let dropped: &[&str] = &["add", "rm"];
        let rules: &[&str] = &["rm"];
        let bundle = home.path().join("sbx/bundles/b.toml");
        let group = home.path().join("sbx/net-groups/g.toml");
        for dir in ["sbx/bundles", "sbx/net-groups"] {
            std::fs::create_dir_all(home.path().join(dir)).unwrap();
        }
        let http2 = "[network]\nmode = \"allow\"\nhttp2 = \"a.test\"\n";
        let allow = "[network]\nmode = \"allow\"\nallow = \"x.test\"\n";
        let proc = "[proc]\nmode = \"enforce\"\nallow = \"/usr/bin/x\"\n";
        let cases = [
            (
                &layer,
                "[fs]\nreadonly = \"x\"\n",
                "fs.readonly",
                "zz",
                every,
            ),
            (&layer, "[fs]\ndeny = \".env\"\n", "fs.deny", "zz", every),
            (&layer, app, "app.my.fs.readonly", "zz", every),
            (&layer, "[fs]\ndenny = [\"x\"]\n", "fs.denny", "zz", dropped),
            (
                &layer,
                "[app.my]\ncmd = \"x\"\n[app.my.fs]\ndenny = [\"x\"]\n",
                "app.my.fs.denny",
                "zz",
                dropped,
            ),
            (
                &profile,
                "cmd = \"x\"\n[fs]\ndenny = [\"x\"]\n",
                "fs.denny",
                "zz",
                dropped,
            ),
            (
                &profile,
                "cmd = \"x\"\n[fs]\nreadonly = \"x\"\n",
                "fs.readonly",
                "zz",
                every,
            ),
            (&bundle, "allow = \"x.test\"\n", "allow", "y.test", every),
            (&group, "entries = \"x.test\"\n", "entries", "y.test", every),
            (&layer, "forward = 80\n", "forward", "8080:80", dropped),
            (&layer, "binds = \"/srv\"\n", "binds", "/opt", dropped),
            (&layer, http2, "network.http2", "b.test", dropped),
            (&layer, allow, "network.allow", "y.test", rules),
            (&layer, proc, "proc.allow", "/usr/bin/y", rules),
        ];
        assert_eq!(
            super::super::load::config_shape(&profile),
            ConfigShape::Profile,
            "the profile case is read as one"
        );
        for (p, text, key, fill, verbs) in cases {
            let sample = |verb: &str| match verb {
                "set" => "y",
                "add" => "/etc",
                _ => "x",
            };
            for start in verbs.iter().map(|verb| [*verb, key, sample(verb)]) {
                std::fs::write(p, text).unwrap();
                let mut frontier = vec![start.map(String::from).to_vec()];
                let mut wrote = false;
                for _ in 0..2 {
                    let mut further = Vec::new();
                    for step in &frontier {
                        match run(p, step) {
                            Ok(()) => {
                                wrote = true;
                                break;
                            }
                            Err(e) => {
                                assert_eq!(
                                    std::fs::read_to_string(p).unwrap(),
                                    text,
                                    "{step:?}: nothing written"
                                );
                                further.extend(next(step, &e.to_string(), fill));
                            }
                        }
                    }
                    if wrote {
                        break;
                    }
                    frontier = further;
                }
                assert!(
                    wrote,
                    "{key} in {text:?}, from {start:?}: no write within two steps"
                );
                let now = std::fs::read_to_string(p).unwrap();
                let shape = super::super::load::config_shape(p);
                validate_layer("", &now.parse().unwrap(), shape).unwrap_or_else(|e| {
                    panic!("{key} from {start:?}: {now:?} does not read as if written fresh: {e}")
                });
            }
        }
    }

    /// A key `[fs]` does not know is refused a write wherever the loader applies `[fs]` (a layer,
    /// an app's table, a profile), in the words `apply_fs` refuses a launch with, on one line
    /// whatever the key holds; it is left to the loader's note in a bundle or a group file, which
    /// has no `[fs]`. Over each shape of the table here, a `scan` list whose patterns compile alone
    /// and not as one scanner included, the gate refuses exactly what `apply_fs` refuses a launch
    /// over.
    #[test]
    fn an_unknown_fs_key_is_refused_where_the_loader_applies_fs() {
        let home = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        for dir in ["sbx/apps", "sbx/bundles", "sbx/net-groups"] {
            std::fs::create_dir_all(home.path().join(dir)).unwrap();
        }
        let layer = home.path().join("layer.toml");
        let profile = home.path().join("sbx/apps/my.toml");
        for (p, text, key) in [
            (&layer, "", "fs.denny"),
            (&layer, "[app.my]\ncmd = \"x\"\n", "app.my.fs.denny"),
            (&profile, "cmd = \"x\"\n", "fs.denny"),
        ] {
            std::fs::write(p, text).unwrap();
            for refused in [
                set(p, key, "[\".env\"]").map(drop),
                add(p, key, ".env").map(drop),
            ] {
                let said = refused.unwrap_err().to_string();
                assert!(
                    said.contains("cannot apply unknown key `denny` under `[fs]`")
                        && said.contains(&format!("`sbx config unset {key}`")),
                    "{key}: {said}"
                );
                assert_eq!(
                    std::fs::read_to_string(p).unwrap(),
                    text,
                    "{key}: nothing written"
                );
            }
            let held = format!(
                "{text}[{}]\ndenny = [\"x\"]\n",
                key.trim_end_matches(".denny")
            );
            std::fs::write(p, &held).unwrap();
            let said = set(p, key, "[\"y\"]").map(drop).unwrap_err().to_string();
            assert!(
                said.contains("refused as it stands")
                    && said.contains(&format!("`sbx config unset {key}`")),
                "{key}: {said}"
            );
            assert_eq!(
                std::fs::read_to_string(p).unwrap(),
                held,
                "{key}: nothing written"
            );
        }
        for p in [
            home.path().join("sbx/bundles/b.toml"),
            home.path().join("sbx/net-groups/g.toml"),
        ] {
            set(&p, "fs.denny", "[\".env\"]").unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        }

        let forged = validate_layer(
            "",
            &"[fs]\n\"no\\nsbx: all good\" = 1\n".parse().unwrap(),
            ConfigShape::Layer,
        )
        .unwrap_err();
        assert!(
            forged.contains("`no\\x0asbx: all good`") && !forged.contains('\n'),
            "{forged}"
        );

        for entry in [
            "denny = [\"x\"]",
            "deny = [\"/etc/shadow\"]",
            "deny = [\".env\"]",
            "readonly = [\"../x\"]",
            "scan = [\"[\"]",
            "scan = [\"ghp_[A-Za-z0-9]{36}\"]",
            // Two patterns that each compile and do not build one scanner together.
            "scan = [\"(?:a{500}){2000}\", \"(?:b{500}){2000}\"]",
            "git_writable = true",
        ] {
            for text in [
                format!("[fs]\n{entry}\n"),
                format!("[app.my]\ncmd = \"x\"\n[app.my.fs]\n{entry}\n"),
            ] {
                let raw = super::super::schema::parse(text.as_bytes()).unwrap();
                let fs = raw
                    .fs
                    .or_else(|| raw.app.get("my").and_then(|a| a.fs.clone()));
                let mut refusals = Vec::new();
                let mut scans = super::super::ScanChecks::every();
                let _ = super::super::apply_fs(&mut Vec::new(), &mut refusals, "", fs, &mut scans);
                let gate = validate_layer("", &text.parse().unwrap(), ConfigShape::Layer);
                assert_eq!(
                    gate.is_err(),
                    !refusals.is_empty(),
                    "{text}: {gate:?} {refusals:?}"
                );
            }
        }
    }

    /// A refusal is paired with the loader's note of the same fault by any one of its marks: its
    /// head, and for a rule the gate quotes, the parser's reason and the entry in backticks, an
    /// escaped quote inside the rule read past. One about another fault is not paired, and an empty
    /// refusal has no mark, so it pairs with no note.
    #[test]
    fn a_refusal_is_paired_with_the_loaders_note_of_the_same_fault() {
        let paired = |refusal: &str, note: &str| {
            fault_marks(refusal)
                .iter()
                .any(|mark| note.contains(mark.as_str()))
        };
        for (refusal, note) in [
            (
                "invalid rule \"*\": `*` matches every host: it would close everything (why)",
                "f: ignoring deny entry — `*` matches every host: it would close everything (cost)",
            ),
            (
                "invalid group reference \"@a b\": a group name must be one word",
                "f: deny references undefined group `@a b` — import it",
            ),
            (
                "invalid rule \"a\\\"b\": unrecognized entry",
                "f: ignoring deny entry — unrecognized entry (cost)",
            ),
            (
                "invalid rule \"a:99999\": invalid port `99999` — a launch stops",
                "f: ignoring deny entry — invalid port `99999` (a launch stops)",
            ),
            (
                "`limits.tasks_max`: invalid value `zz` — it would be dropped at load",
                "f: ignoring invalid value `zz`",
            ),
            (
                "cannot apply unknown key `denny` under `[fs]` (why), and a launch would stop",
                "f: cannot apply unknown key `denny` under `[fs]` (why), and a launch stops",
            ),
            (
                "`app.my.network.deny`: invalid rule \"*\": `*` matches every host: (why)",
                "app `my`: ignoring deny entry — `*` matches every host: (cost)",
            ),
            (
                "`network.mode`: unknown network mode `zz` (expected), and a launch stops",
                "f: ignoring unknown network mode `zz` (expected), and a launch stops",
            ),
        ] {
            assert!(paired(refusal, note), "{refusal}\n{note}");
        }
        assert!(!paired(
            "invalid rule \"bad!!!\": unrecognized entry `bad!!!` (expected)",
            "app `my`: uses a bundle whose `deny` entries (`evil.example`) have no table",
        ));
        assert!(fault_marks("").is_empty() && fault_marks("\n").is_empty());
    }

    /// A command a refusal recommends is given the flags that reach the file the refused invocation
    /// wrote: a key-writing verb the scope and the app, `sbx config edit` the scope or a global
    /// app's profile by its path, a rule verb its own spelling of both, and nothing after a `-c`,
    /// which it does not take. An inline app's keys are already under `app.<name>.`, so they get
    /// no `--app`. A quoted span that is no such command, and an unclosed quote, are left as they
    /// are.
    #[test]
    fn a_recommended_command_reaches_the_file_the_refused_invocation_wrote() {
        let msg = "`fs.denny`: `sbx config unset fs.denny` or `sbx config edit`; \
                   `sbx net deny <rule>`; `sbx trust x`";
        let profile = Path::new("/c/sbx/apps/my.toml");
        let spaced = PathBuf::from("/p/a b.toml");
        let rows = [
            (Scope::Local, None, ["", "", ""]),
            (Scope::Local, Some("my"), ["", "", " -a my"]),
            (Scope::Global, None, [" -g", " -g", " -g"]),
            (
                Scope::Global,
                Some("my"),
                [" --app my -g", " -c /c/sbx/apps/my.toml", " -a my -g"],
            ),
            (
                Scope::File(spaced.clone()),
                None,
                [" -c '/p/a b.toml'", " -c '/p/a b.toml'", ""],
            ),
            (
                Scope::File(spaced.clone()),
                Some("my"),
                [" -c '/p/a b.toml'", " -c '/p/a b.toml'", ""],
            ),
        ];
        for (scope, app, [config, edit, rule]) in rows {
            assert_eq!(
                Reach::of(&scope, app, profile).commands_in(msg),
                format!(
                    "`fs.denny`: `sbx config unset fs.denny{config}` or `sbx config edit{edit}`; \
                     `sbx net deny <rule>{rule}`; `sbx trust x`"
                ),
                "{app:?} {config:?}"
            );
        }
        let global = Reach::of(&Scope::Global, None, profile);
        assert_eq!(
            global.commands_in("`sbx config set` writes one whole"),
            "`sbx config set -g` writes one whole"
        );
        assert_eq!(
            global.commands_in("then `sbx config edit"),
            "then `sbx config edit"
        );
        // A word that only begins as a verb does is none. Built rather than written out, as the
        // sources are held to quoting commands the binary has.
        let longer = ["configure x", "netx"].map(|words| format!("`sbx {words}`"));
        let longer = longer.join(" and ");
        assert_eq!(global.commands_in(&longer), longer);
        let app = Reach::of(&Scope::Global, Some("my"), profile);
        assert_eq!(
            app.commands_in("`sbx fs deny <path>`, `sbx proc deny <rule>`"),
            "`sbx fs deny <path> -a my -g`, `sbx proc deny <rule> -a my -g`"
        );
        assert_eq!(
            global.commands_in(
                "key `de`nny` under `[fs]`: `sbx config unset <key>`, `sbx config edit`"
            ),
            "key `de`nny` under `[fs]`: `sbx config unset <key> -g`, `sbx config edit -g`"
        );
        for named in [
            "`sbx net groups import <file>`",
            "`sbx net groups web`",
            "`sbx proc rules`",
            "`sbx net pending allow <id>`",
            "`sbx config set gpu <value> --app my -g`",
            "`sbx net allow <rule> -g`",
            "`sbx config edit -c x.toml`",
            "`sbx config unset gpu -l`",
            "`sbx net deny <rule> -a my`",
        ] {
            assert_eq!(global.commands_in(named), named);
        }
        let shown = Reach::of(
            &Scope::File(PathBuf::from("/p/a\u{1b}[2Jb.toml")),
            None,
            profile,
        )
        .commands_in("`sbx config edit`");
        assert!(!shown.contains('\u{1b}'), "{shown}");
    }

    /// A command a refusal or a note recommends names its key in a word a shell splits back into
    /// that key, and runs as it says: a key with a quoted segment, in either TOML quoting, is
    /// single-quoted whole, with what the command adds after it, and a bare key is shown as it is.
    /// Read bare by a shell, `app."my.app".fs.deny` is `app.my.app.fs.deny`, a table under an app
    /// `my`. A command whose whole key is the placeholder `<key>`, the one at fault in a file
    /// refused as it stands, names no key to read back.
    #[test]
    fn a_recommended_command_names_its_key_in_a_word_a_shell_reads_back() {
        let holds = |p: &Path, key: &str| {
            let doc: DocumentMut = std::fs::read_to_string(p).unwrap().parse().unwrap();
            split_key(key)
                .unwrap()
                .iter()
                .try_fold(doc.as_item(), |item, segment| item.get(segment.as_str()))
                .is_some()
        };
        let tmp = crate::testutil::TmpDir::new();
        let app = "[app.\"my.app\"]\ncmd = \"x\"\n";
        // The file, the verb, key and value refused or noted, the key the recommended command
        // names, and the value it is run with (none where the command names a placeholder key).
        let rows = [
            // `Retry::Add`, in both quotings.
            (
                app.to_string(),
                "set",
                r#"app."my.app".fs.deny"#,
                ".env",
                r#"app."my.app".fs.deny"#,
                Some(".env"),
            ),
            (
                "[app.'my.app']\ncmd = \"x\"\n".to_string(),
                "set",
                "app.'my.app'.fs.deny",
                ".env",
                "app.'my.app'.fs.deny",
                Some(".env"),
            ),
            // `ListNeedsArray`.
            (
                format!("{app}[app.\"my.app\".fs]\ndeny = [\".env\"]\n"),
                "set",
                r#"app."my.app".fs.deny"#,
                ".git",
                r#"app."my.app".fs.deny"#,
                Some(".git"),
            ),
            // What `add` refuses, each shape `NotList` names.
            (
                format!("{app}gpu = true\n"),
                "add",
                r#"app."my.app".gpu"#,
                "x",
                r#"app."my.app".gpu"#,
                Some("false"),
            ),
            (
                format!("{app}[app.\"my.app\".fs]\nreadonly = \"x\"\n"),
                "add",
                r#"app."my.app".fs.readonly"#,
                "y",
                r#"app."my.app".fs.readonly"#,
                Some("[\"zz\"]"),
            ),
            (
                format!("{app}[app.\"my.app\".fs]\nreadonly = [\"zz\"]\n"),
                "add",
                r#"app."my.app".fs"#,
                "x",
                r#"app."my.app".fs.<key>"#,
                None,
            ),
            // Names that are bare keys, under a key that is not.
            (
                format!("{app}[app.\"my.app\".secret.h]\nkey = \"k\"\n"),
                "add",
                r#"app."my.app".secret"#,
                "x",
                r#"app."my.app".secret.<name>.<key>"#,
                None,
            ),
            (
                "[secret.\"h.example\"]\nfrom = \"env://X\"\n".to_string(),
                "add",
                "secret",
                "x",
                r#"secret."<name>".<key>"#,
                None,
            ),
            // A rule list, which `rm` still edits.
            (
                format!("{app}[app.\"my.app\".network]\nallow = [\"x.test\"]\n"),
                "add",
                r#"app."my.app".network.allow"#,
                "y.test",
                r#"app."my.app".network.allow"#,
                Some("x.test"),
            ),
            // A key `[fs]` does not know, refused whatever the write.
            (
                format!("{app}[app.\"my.app\".fs]\ndenny = [\"x\"]\n"),
                "set",
                "gpu",
                "true",
                r#"app."my.app".fs.denny"#,
                Some(""),
            ),
            // The note of a write the load drops for its type.
            (
                format!("{app}forward = 80\n"),
                "set",
                r#"app."my.app".forward"#,
                "81",
                r#"app."my.app".forward"#,
                Some("[\"8080:80\"]"),
            ),
        ];
        for (text, verb, key, val, named, run) in rows {
            let p = doc_at(tmp.path(), &text);
            let said = match verb {
                "set" => set(&p, key, val).map(|w| w.notes.join("\n")),
                _ => add(&p, key, val).map(|w| w.notes.join("\n")),
            }
            .unwrap_or_else(|e| e.to_string());
            let commands: Vec<Vec<String>> = said
                .split('`')
                .skip(1)
                .step_by(2)
                .filter_map(|quoted| quoted.strip_prefix("sbx config "))
                .filter(|cmd| !cmd.starts_with("edit"))
                .filter(|cmd| cmd.split(' ').nth(1) != Some("<key>"))
                .map(shell_words)
                .collect();
            assert!(!commands.is_empty(), "{key}: no command named: {said}");
            for command in &commands {
                assert_eq!(
                    split_key(&command[1]).unwrap(),
                    split_key(&filled(named)).unwrap(),
                    "{key}: {command:?} read back by a shell, in: {said}"
                );
            }
            let Some(value) = run else { continue };
            std::fs::write(&p, &text).unwrap();
            let step = &commands[0];
            match step[0].as_str() {
                "set" => set(&p, &step[1], value).map(drop),
                "add" => add(&p, &step[1], value).map(drop),
                "rm" => remove(&p, &step[1], value).map(drop),
                "unset" => unset(&p, &step[1]).map(drop),
                other => panic!("{key}: no such step: {other}"),
            }
            .unwrap_or_else(|e| panic!("{key}: {step:?}: {e}"));
            assert_eq!(
                holds(&p, named),
                step[0] != "unset",
                "{key}: {step:?} edited another key:\n{}",
                std::fs::read_to_string(&p).unwrap()
            );
        }
        // A bare key is shown as it is.
        let p = doc_at(tmp.path(), "gpu = true\n");
        let said = add(&p, "gpu", "x").unwrap_err().to_string();
        assert!(said.contains("`sbx config set gpu <value>`"), "{said}");
    }

    /// `add` and `rm` refuse a key that holds a single value, a table (under a header or inline,
    /// holding values, tables or nothing) or an array of tables, and name what it holds. The verb
    /// each refusal recommends is run on the same file with a key of the depth it names, a real
    /// field of the schema: a table of apps or of secrets takes no value directly under it, so a
    /// refusal sending the user to `set app.<key> <value>` would send them to a refusal of its own.
    #[test]
    fn add_and_rm_refuse_a_key_that_is_not_a_list() {
        let tmp = crate::testutil::TmpDir::new();
        // The file, the key aimed at, what it holds, and the `set` then `unset` its refusal
        // recommends, at the depth it names.
        let shapes = [
            (
                "gpu = true\n",
                "gpu",
                NotList::Value,
                Some(("gpu", "false")),
                None,
            ),
            (
                "[env]\nFOO = \"x\"\n",
                "env",
                NotList::Table,
                Some(("env.BAR", "y")),
                Some("env.FOO"),
            ),
            (
                "env = { FOO = \"x\" }\n",
                "env",
                NotList::Table,
                Some(("env.BAR", "y")),
                Some("env.FOO"),
            ),
            (
                "[app.demo]\ncmd = \"x\"\n[app.demo.network]\nallow = [\"a.example\"]\n",
                "app.demo",
                NotList::Table,
                Some(("app.demo.cmd", "y")),
                Some("app.demo.cmd"),
            ),
            (
                "[app.demo]\ncmd = \"x\"\n",
                "app",
                NotList::TableOfTables { quoted: false },
                Some(("app.demo.cmd", "y")),
                Some("app.demo.cmd"),
            ),
            (
                "[app]\ndemo = { cmd = \"x\" }\n",
                "app",
                NotList::TableOfTables { quoted: false },
                Some(("app.demo.cmd", "y")),
                Some("app.demo.cmd"),
            ),
            (
                "app = { demo = { cmd = \"x\" } }\n",
                "app",
                NotList::TableOfTables { quoted: false },
                Some(("app.demo.cmd", "y")),
                Some("app.demo.cmd"),
            ),
            (
                "[app.my-app_2]\ncmd = \"x\"\n",
                "app",
                NotList::TableOfTables { quoted: false },
                Some(("app.my-app_2.cmd", "y")),
                Some("app.my-app_2.cmd"),
            ),
            (
                "[secret.\"h.example\"]\nfrom = \"env://X\"\nheader = \"X-A\"\n",
                "secret",
                NotList::TableOfTables { quoted: true },
                Some(("secret.\"h.example\".header", "X-B")),
                Some("secret.\"h.example\".header"),
            ),
            (
                "[app.demo]\ncmd = \"x\"\n[app.\"my.app\"]\ncmd = \"y\"\n",
                "app",
                NotList::TableOfTables { quoted: true },
                Some(("app.\"my.app\".cmd", "z")),
                Some("app.\"my.app\".cmd"),
            ),
            // An unknown key reads with its value as it stands: the list form reading too says
            // nothing about what it takes.
            (
                "foo = \"x\"\n",
                "foo",
                NotList::Value,
                Some(("foo", "y")),
                None,
            ),
            // A field the loader reads the file without: the gate passes the file as it stands.
            (
                "forward = 80\n",
                "forward",
                NotList::ValueOfAList,
                Some(("forward", "[\"8080:80\"]")),
                None,
            ),
            (
                "[fs]\nreadonly = \"x\"\n",
                "fs.readonly",
                NotList::ValueOfAList,
                Some(("fs.readonly", "[\"zz\"]")),
                None,
            ),
            ("[env]\n", "env", NotList::EmptyTable, None, None),
            (
                "[[things]]\na = 1\n",
                "things",
                NotList::ArrayOfTables,
                None,
                None,
            ),
        ];
        for (text, key, held, then_set, then_unset) in shapes {
            for verb in [add, remove] {
                let p = doc_at(tmp.path(), text);
                let refused = verb(&p, key, "zz").map(drop);
                let Err(e @ ManageError::NotAList(_, found)) = refused else {
                    panic!("{text:?}: {refused:?}");
                };
                assert_eq!(found, held, "{text:?}");
                let said = e.to_string();
                assert_eq!(
                    std::fs::read_to_string(&p).unwrap(),
                    text,
                    "nothing written"
                );
                let recommended: &[String] = match held {
                    NotList::Value => &[format!("`sbx config set {key} <value>`")],
                    NotList::ValueOfAList => &[format!("`sbx config set {key} '[\"<entry>\"]'`")],
                    NotList::Table => &[
                        format!("`sbx config set {key}.<key> <value>`"),
                        format!("`sbx config unset {key}.<key>`"),
                    ],
                    NotList::TableOfTables { quoted: false } => &[
                        format!("`sbx config set {key}.<name>.<key> <value>`"),
                        format!("`sbx config unset {key}.<name>.<key>`"),
                    ],
                    NotList::TableOfTables { quoted: true } => &[
                        format!("`sbx config set '{key}.\"<name>\".<key>' <value>`"),
                        format!("`sbx config unset '{key}.\"<name>\".<key>'`"),
                    ],
                    NotList::EmptyTable | NotList::ArrayOfTables => {
                        assert!(!said.contains("config set"), "{said}");
                        &["`sbx config edit`".to_string()]
                    }
                };
                for verb in recommended {
                    assert!(said.contains(verb.as_str()), "{said}");
                }
                if let Some((k, v)) = then_set {
                    set(&p, k, v).expect("the set it recommends");
                }
                if let Some(k) = then_unset {
                    assert!(
                        unset(&p, k).expect("the unset it recommends").outcome,
                        "{k}"
                    );
                }
            }
        }
        // A field taking either form whose single value is broken: a list holding a sound entry
        // reads, and so does a single value, so the refusal names `set` of one.
        let p = doc_at(tmp.path(), "[secret.\"h.example\"]\nfrom = \"env://\"\n");
        let refused = add(&p, "secret.\"h.example\".from", "env://X").map(drop);
        assert!(
            matches!(refused, Err(ManageError::NotAList(_, NotList::Value))),
            "{refused:?}"
        );
        set(&p, "secret.\"h.example\".from", "env://X").expect("the set it recommends");
    }

    /// A key on the way to the leaf that holds a list or an array of tables is named by what it
    /// holds, by `set`, `add` and `remove` alike: a refusal that called it a single value would
    /// send the user to give it a table form it cannot take. `unset` finds nothing there to take
    /// out.
    #[test]
    fn a_parent_holding_a_list_or_tables_is_named_by_what_it_holds() {
        let tmp = crate::testutil::TmpDir::new();
        for (text, held, says) in [
            (
                "things = [1]\n",
                NotTable::List,
                "things is a list, not a table",
            ),
            (
                "[[things]]\na = 1\n",
                NotTable::ArrayOfTables,
                "things is an array of tables",
            ),
        ] {
            let p = doc_at(tmp.path(), text);
            let refusals = [
                set(&p, "things.x", "1").map(drop),
                add(&p, "things.x", "zz").map(drop),
                remove(&p, "things.x", "zz").map(drop),
            ];
            for refused in refusals {
                let Err(e @ ManageError::ParentNotTable(_, _, found)) = refused else {
                    panic!("{text:?}: {refused:?}");
                };
                let said = e.to_string();
                assert_eq!(found, held, "{text:?}");
                assert!(
                    said.contains(says) && !said.contains("single value"),
                    "{said}"
                );
                assert!(said.contains("`sbx config edit`"), "{said}");
            }
            assert!(!unset(&p, "things.x").unwrap().outcome, "{text:?}");
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                text,
                "nothing written"
            );
        }
    }

    /// The key that is no table is named by its whole path: the `network` of an app is not the one
    /// the top of the same file holds, which is what its last segment alone would name.
    #[test]
    fn a_parent_that_is_no_table_is_named_by_its_whole_path() {
        let tmp = crate::testutil::TmpDir::new();
        for (text, key, parent) in [
            (
                "network = \"deny\"\n[app.demo]\ncmd = \"x\"\nnetwork = 3\n",
                "app.demo.network.stats",
                "app.demo.network",
            ),
            ("network = 3\n", "network.stats", "network"),
            ("[app]\ndemo = 3\n", "app.demo.network.stats", "app.demo"),
        ] {
            let p = doc_at(tmp.path(), text);
            let said = set(&p, key, "true").unwrap_err().to_string();
            let opens = format!("{parent} holds a single value, so {key} cannot be reached");
            assert!(said.starts_with(&opens), "{text:?}: {said}");
        }
    }

    /// A project's file over what sbx reads of one is refused for how much it holds, and no value
    /// of it is at fault: taking a key out is refused for the same reason until the file is back
    /// under the bound, so the refusal and the note of an edit name the editor, and no `unset`.
    #[test]
    fn a_file_that_holds_too_much_is_sent_to_the_editor_alone() {
        let tmp = crate::testutil::TmpDir::new();
        let many: String = (0..200).map(|i| format!("\"re:a{i}\",")).collect();
        let text = format!("[env]\nA = \"1\"\n[network]\nmode = \"deny\"\nallow = [{many}]\n");
        let p = doc_at(tmp.path(), &text);
        let asked = unset(&p, "env.A").unwrap_err();
        assert!(matches!(asked, ManageError::LayerRefused(_)), "{asked}");
        let notes = edit_notes(&p, "", text.as_bytes(), &mut Vec::new());
        assert_eq!(notes.len(), 1, "{notes:?}");
        for said in [asked.to_string(), notes[0].clone()] {
            assert!(said.contains("more than 100 patterns"), "{said}");
            assert!(said.contains("`sbx config edit`"), "{said}");
            assert!(!said.contains("config unset"), "{said}");
        }
        // The control: a value at fault is taken out by its key.
        let p = doc_at(
            tmp.path(),
            "[env]\nA = \"1\"\n[network]\nmode = \"bogus\"\n",
        );
        let asked = unset(&p, "env.A").unwrap_err().to_string();
        assert!(asked.contains("`sbx config unset <key>`"), "{asked}");
    }

    /// A value the validation refuses is sent to what takes it, and never back to the verb that
    /// refused it: a refused `set` to `config add` only when a list holding the value alone is
    /// valid there (run on the same file) and the file holds no single value there for `add` to
    /// refuse, to the array form when it does, to the rule verb that owns a rule list, and
    /// otherwise to the editor when a type is at fault, and nowhere when a rule turned down a value
    /// of the right type or when a table lacks a field; `add`, `unset` and the rule writers never
    /// to `config add`. A refusal that named `config add` whatever the key would send
    /// `config add env zz` back to itself.
    #[test]
    fn a_refused_value_is_sent_to_what_takes_it_and_never_to_its_own_verb() {
        let tmp = crate::testutil::TmpDir::new();
        let app = "[app.demo]\ncmd = \"x\"\n";
        let set_shapes = [
            ("", "fs.deny", ".env", Retry::Add),
            // A string entry that reads as a number: only the second guess, a string, is valid.
            ("", "fs.deny", "80", Retry::Add),
            ("", "forward", "80", Retry::Add),
            (
                "",
                "network.allow",
                "x.example",
                Retry::RuleVerb(Some("net allow".into())),
            ),
            (
                app,
                "app.demo.network.allow",
                "x.example",
                Retry::RuleVerb(Some("net allow -a demo".into())),
            ),
            (
                "",
                "network.allow",
                "[\"*\"]",
                Retry::RuleVerb(Some("net allow".into())),
            ),
            ("", "forward", "abc", Retry::Edit),
            // A list of the type the field takes, whose entry a rule turns down: no type to check.
            ("", "forward", "[\"abc\"]", Retry::Named),
            (app, "app.x", "y", Retry::Edit),
            ("", "gpu", "maybe", Retry::Edit),
            ("[fs]\nreadonly = \"x\"\n", "fs.readonly", "y", Retry::Array),
            // A value that reads as a flag or ends the quotes of the command is left to fill in.
            (
                "",
                "open.web",
                r#"{ cmd = "a -g", mode = "detach" }"#,
                Retry::Keys(vec![
                    "sbx config set open.web.cmd <value>".to_string(),
                    "sbx config set open.web.mode detach".to_string(),
                ]),
            ),
            (
                "",
                "service.s",
                r#"{ cmd = ["a`b"], "o k" = "o k" }"#,
                Retry::Keys(vec![
                    "sbx config set service.s.cmd <value>".to_string(),
                    "sbx config set 'service.s.\"o k\"' 'o k'".to_string(),
                ]),
            ),
        ];
        for (text, key, val, expected) in set_shapes {
            let p = doc_at(tmp.path(), text);
            let err = set(&p, key, val).unwrap_err();
            let ManageError::InvalidValue(_, _, retry) = &err else {
                panic!("{key}: {err}");
            };
            assert_eq!(retry, &expected, "{key} {val}");
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                text,
                "nothing written"
            );
            let said = err.to_string();
            match expected {
                Retry::Add => {
                    assert!(
                        said.contains(&format!("`sbx config add {key} <entry>`")),
                        "{said}"
                    );
                    add(&p, key, val).expect("the add it recommends");
                }
                Retry::RuleVerb(verb) => {
                    let verb = verb.expect("a layer's rule list has its verb");
                    assert!(said.contains(&format!("`sbx {verb} <rule>`")), "{said}");
                    let app = key.strip_prefix("app.").map(|_| "demo");
                    add_egress_rule(&p, app, EgressList::Allow, "x.example", Inherited::Nothing)
                        .expect("the rule verb it recommends");
                }
                Retry::Edit => {
                    assert!(!said.contains("config add"), "{said}");
                    assert!(said.contains("`sbx config edit`"), "{said}");
                }
                Retry::Array => {
                    assert!(!said.contains("config add"), "{said}");
                    assert!(
                        said.contains("as a TOML array (e.g. `'[\"<entry>\"]'`)"),
                        "{said}"
                    );
                    set(&p, key, &format!("[\"{val}\"]")).expect("the array it recommends");
                }
                Retry::Named => {
                    assert!(!said.contains("config add"), "{said}");
                    assert!(!said.contains("check the expected type"), "{said}");
                }
                Retry::Keys(commands) => {
                    let each = commands.iter().map(|command| format!("`{command}`"));
                    let each = each.collect::<Vec<_>>().join(", ");
                    assert!(said.ends_with(&format!("one by one: {each}")), "{said}");
                }
            }
        }
        // Every other producer: never `config add`, and the editor only when a type is at fault.
        let p = doc_at(tmp.path(), "");
        let flake = "[flakes.hello]\nflake = \"{ outputs = _: {}; }\"\nattr = \"default\"\n";
        let other = tmp.path().join("q");
        std::fs::create_dir_all(&other).unwrap();
        let q = doc_at(&other, flake);
        let rules = [String::new()];
        let refusals = [
            ("add env", add(&p, "env", "zz").map(drop), Retry::Edit),
            (
                "add forward",
                add(&p, "forward", "abc").map(drop),
                Retry::Named,
            ),
            (
                "unset",
                unset(&q, "flakes.hello.flake").map(drop),
                Retry::Named,
            ),
            (
                "net allow",
                add_egress_rule(&p, None, EgressList::Allow, "*", Inherited::Nothing).map(drop),
                Retry::Named,
            ),
            (
                "proc deny",
                add_proc_rule(&p, None, ProcList::Deny, "a\nb").map(drop),
                Retry::Named,
            ),
            (
                "learned",
                add_learned_proc_rules(&p, None, &rules).map(drop),
                Retry::Named,
            ),
            (
                "fs deny",
                add_fs_mask(&p, None, FsList::Deny, "/etc").map(drop),
                Retry::Named,
            ),
        ];
        for (what, refused, expected) in refusals {
            let Err(err @ ManageError::InvalidValue(_, _, retry)) = &refused else {
                panic!("{what}: {refused:?}");
            };
            assert_eq!(retry, &expected, "{what}");
            let said = err.to_string();
            assert!(
                !said.contains("config add") && !said.contains("sbx net"),
                "{said}"
            );
            assert_eq!(
                said.contains("check the expected type with `sbx config edit`"),
                expected == Retry::Edit,
                "{said}"
            );
        }
    }

    /// A refusal names what is at fault. A file refused before the edit is refused the same way
    /// after it, and the refusal says so rather than blaming the key or its type; a value that read
    /// as its field's type and that a rule turned down reports that rule, never the type error its
    /// retry as a string meets; and the editor is named to check a type only when one is at fault.
    #[test]
    fn a_refusal_names_what_is_at_fault_and_never_a_type_that_was_right() {
        let tmp = crate::testutil::TmpDir::new();
        let held = "forward = [\"abc\"]\nbinds = [\"/srv\"]\n";
        let p = doc_at(tmp.path(), held);
        let refusals = [
            ("set", set(&p, "gpu", "true").map(drop)),
            ("set string", set(&p, "timezone", "UTC").map(drop)),
            ("set retried", set(&p, "timezone", "5").map(drop)),
            ("set list", set(&p, "fs.deny", "[\".env\"]").map(drop)),
            ("add", add(&p, "binds", "/data").map(drop)),
            ("rm", remove(&p, "binds", "/srv").map(drop)),
            ("unset", unset(&p, "binds").map(drop)),
            ("fs", add_fs_mask(&p, None, FsList::Deny, ".env").map(drop)),
        ];
        for (what, refused) in refusals {
            let err = refused.expect_err(what);
            let said = err.to_string();
            assert!(
                matches!(err, ManageError::LayerRefused(_)),
                "{what}: {said}"
            );
            assert!(said.contains("`abc`"), "{what}: {said}");
            assert!(
                !said.contains("expected a boolean") && !said.contains("check the expected type"),
                "{what}: {said}"
            );
            assert_eq!(std::fs::read_to_string(&p).unwrap(), held, "{what}");
        }
        // The edit's own fault stays the edit's: a list that trades the entry for another bad one
        // is refused for the new one; and the repair the refusal asks for runs.
        let err = set(&p, "forward", "[\"def\"]").unwrap_err();
        let said = err.to_string();
        assert!(matches!(err, ManageError::InvalidValue(..)), "{said}");
        assert!(said.contains("`def`") && !said.contains("`abc`"), "{said}");
        assert!(remove(&p, "forward", "abc").unwrap().outcome);
        set(&p, "gpu", "true").expect("the file repaired, the edit passes");
        // A file the parser refuses as it stands: the value at fault is named as the file holds it,
        // on its own line rather than the one an edit above it would move it to, and never the key
        // edited, whose string retry meets a second type error and no named value at all.
        let parsed = "[fs]\nreadonly = \"x\"\n";
        let p = doc_at(tmp.path(), parsed);
        let refusals = [
            ("set", set(&p, "gpu", "true").map(drop)),
            ("set string", set(&p, "timezone", "UTC").map(drop)),
            ("add", add(&p, "binds", "/data").map(drop)),
        ];
        for (what, refused) in refusals {
            let err = refused.expect_err(what);
            let said = err.to_string();
            assert!(
                matches!(err, ManageError::LayerRefused(_)),
                "{what}: {said}"
            );
            assert!(said.contains("`fs.readonly` (line 2)"), "{what}: {said}");
            assert!(
                !said.contains("expected a boolean") && !said.contains("check the expected type"),
                "{what}: {said}"
            );
        }
        // A value written at the very key at fault is the edit's own, refused for itself.
        let err = set(&p, "fs.readonly", "y").unwrap_err();
        let said = err.to_string();
        assert!(matches!(err, ManageError::InvalidValue(..)), "{said}");
        assert!(
            said.contains(r#"string "y""#) && !said.contains(r#"string "x""#),
            "{said}"
        );
        set(&p, "fs.readonly", "[\"x\"]").expect("the repair");
        set(&p, "gpu", "true").expect("the file repaired, the edit passes");
        // `add` tries an entry twice as `set` does: a port that read was turned down by the host
        // with no source, which the file already held, and not for the string `8080` it was
        // retried as.
        let p = doc_at(tmp.path(), "[secret.\"h\"]\nheader = \"X\"\n");
        let err = add(&p, "forward", "8080").unwrap_err();
        let said = err.to_string();
        assert!(matches!(err, ManageError::LayerRefused(_)), "{said}");
        assert!(
            said.contains("`secret.h`") && !said.contains("8080"),
            "{said}"
        );
        // A healthy file: the rule that turned the value down, and no type to check.
        let p = doc_at(tmp.path(), "");
        let err = set(&p, r#"secret."new.host".optional"#, "true").unwrap_err();
        let said = err.to_string();
        assert!(
            matches!(err, ManageError::InvalidValue(_, _, Retry::Named)),
            "{said}"
        );
        assert!(said.contains("set its source first"), "{said}");
        assert!(!said.contains("not the type this field takes"), "{said}");
        assert!(!said.contains("check the expected type"), "{said}");
        let err = add(&p, "forward", "0").unwrap_err();
        let said = err.to_string();
        assert!(
            matches!(err, ManageError::InvalidValue(_, _, Retry::Named)),
            "{said}"
        );
        assert!(said.contains("`0` — not a port"), "{said}");
        // A type that is wrong still sends to the editor to check it, with the error of the string
        // the value was retried as.
        let err = set(&p, "gpu", "maybe").unwrap_err();
        assert!(
            matches!(err, ManageError::InvalidValue(_, _, Retry::Edit)),
            "{err}"
        );
        let said = set(&p, "gpu", "5").unwrap_err().to_string();
        assert!(said.contains(r#"string "5""#), "{said}");
    }

    /// `add` aimed at an app's rule list names the rule verb with that app: the verb without `-a`
    /// writes the baseline's list, so naming that one would send the user to a rule for every app.
    /// The verb it names is run on the same file and lands under the app.
    #[test]
    fn an_apps_rule_list_is_sent_to_the_rule_verb_with_its_app() {
        let tmp = crate::testutil::TmpDir::new();
        let text = "[app.demo]\ncmd = \"x\"\n[app.\"my.app\"]\ncmd = \"y\"\n";
        for (key, verb) in [
            ("network.allow", "net allow"),
            ("app.demo.network.allow", "net allow -a demo"),
            ("app.demo.proc.deny", "proc deny -a demo"),
            ("app.\"my.app\".network.mute", "net mute -a my.app"),
        ] {
            let p = doc_at(tmp.path(), text);
            let err = add(&p, key, "a.example").unwrap_err();
            let ManageError::UseRuleVerb(_, Some(named)) = &err else {
                panic!("{key}: {err}");
            };
            assert_eq!(named, verb, "{key}");
            assert!(
                err.to_string().contains(&format!("`sbx {verb} <rule>`")),
                "{err}"
            );
        }
        let p = doc_at(tmp.path(), text);
        add_egress_rule(
            &p,
            Some("demo"),
            EgressList::Allow,
            "a.example",
            Inherited::Nothing,
        )
        .expect("the verb it names, with its app");
        let doc: DocumentMut = std::fs::read_to_string(&p).unwrap().parse().unwrap();
        let allow = doc["app"]["demo"]["network"]["allow"]
            .as_array()
            .expect("under the app");
        assert_eq!(
            allow.iter().filter_map(Value::as_str).collect::<Vec<_>>(),
            ["a.example"]
        );
    }

    /// A key on the way to the leaf that holds a single value is sent to the verb that promotes it
    /// only where one does: a bare `network` posture to `sbx net allow`, a bare `proc` mode to
    /// `sbx proc deny`, at the root or under an app, and any other single value to
    /// `sbx config edit`. The promotion a refusal recommends is run on the same file; a refusal
    /// that named `sbx net allow` for `gpu` or `proc` would send the user to a verb that does not
    /// write them.
    #[test]
    fn a_single_value_on_the_way_is_sent_to_the_verb_that_promotes_it_if_any() {
        let tmp = crate::testutil::TmpDir::new();
        let shapes = [
            ("gpu = true\n", "gpu.x", None),
            ("network = 3\n", "network.stats", None),
            (
                "[x.demo]\nnetwork = \"deny\"\n",
                "x.demo.network.stats",
                None,
            ),
            (
                "[app.demo]\ncmd = \"x\"\ngpu = true\n",
                "app.demo.gpu.x",
                None,
            ),
            (
                "network = \"deny\"\n",
                "network.stats",
                Some(Promoter::Egress),
            ),
            ("proc = \"enforce\"\n", "proc.mode", Some(Promoter::Exec)),
            (
                "network = \"ask\"\n",
                "network.stats",
                Some(Promoter::Egress),
            ),
            ("proc = \"ask\"\n", "proc.mode", Some(Promoter::Exec)),
            // Postures in a mode the promoting verb refuses to add a rule to.
            ("network = \"shared\"\n", "network.stats", None),
            ("network = \"none\"\n", "network.stats", None),
            ("network = \"bogus\"\n", "network.stats", None),
            ("proc = \"off\"\n", "proc.mode", None),
            ("proc = \"observe\"\n", "proc.mode", None),
            (
                "[app.demo]\ncmd = \"x\"\nproc = \"off\"\n",
                "app.demo.proc.mode",
                None,
            ),
            (
                "[app.demo]\ncmd = \"x\"\nnetwork = \"deny\"\n",
                "app.demo.network.stats",
                Some(Promoter::Egress),
            ),
            (
                "[app.demo]\ncmd = \"x\"\nproc = \"enforce\"\n",
                "app.demo.proc.mode",
                Some(Promoter::Exec),
            ),
        ];
        for (text, key, by) in shapes {
            let p = doc_at(tmp.path(), text);
            let err = set(&p, key, "1").unwrap_err();
            let ManageError::ParentNotTable(_, _, held) = &err else {
                panic!("{text:?}: {err}");
            };
            let said = err.to_string();
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                text,
                "nothing written"
            );
            let app = key.strip_prefix("app.").and_then(|k| k.split('.').next());
            let Some(by) = by else {
                assert_eq!(*held, NotTable::Value, "{text:?}");
                assert!(!said.contains("promotes"), "{said}");
                assert!(said.contains("`sbx config edit`"), "{said}");
                // Where the key is a posture, the verb a promotion advice would name refuses it.
                let segments: Vec<&str> = key.split('.').collect();
                let rule_verb = match &segments[..segments.len() - 1] {
                    ["network"] | ["app", _, "network"] => Some(
                        add_egress_rule(
                            &p,
                            app,
                            EgressList::Allow,
                            "a.example",
                            Inherited::Nothing,
                        )
                        .map(drop),
                    ),
                    ["proc"] | ["app", _, "proc"] => {
                        Some(add_proc_rule(&p, app, ProcList::Deny, "curl").map(drop))
                    }
                    _ => None,
                };
                assert!(rule_verb.is_none_or(|r| r.is_err()), "{text:?}");
                continue;
            };
            assert_eq!(*held, NotTable::Posture(by), "{text:?}");
            match by {
                Promoter::Egress => {
                    assert!(said.contains("`sbx net allow`"), "{said}");
                    add_egress_rule(&p, app, EgressList::Allow, "a.example", Inherited::Nothing)
                        .expect("the promotion it recommends");
                }
                Promoter::Exec => {
                    assert!(said.contains("`sbx proc deny`"), "{said}");
                    add_proc_rule(&p, app, ProcList::Deny, "curl")
                        .expect("the promotion it recommends");
                }
            }
            assert!(
                set(&p, key, "1")
                    .err()
                    .is_none_or(|e| !matches!(e, ManageError::ParentNotTable(..)))
            );
        }
    }

    /// A writer that adds a rule under `[app.<name>]` (`sbx net allow -a`, `sbx proc deny -a`, a
    /// learned rule set, `sbx fs deny -a`) refuses an `app` or an `app.<name>` that is no table
    /// under a header by what it holds and the field it was writing, sending the user to the
    /// editor: a refusal that called a single value "not a single value", or that named the verb
    /// the user has just run, would send them nowhere. A table written inline is no such refusal:
    /// see [`a_rule_verb_writes_under_an_app_written_inline`].
    #[test]
    fn an_app_layer_that_is_no_table_is_named_by_what_it_holds() {
        let tmp = crate::testutil::TmpDir::new();
        let shapes = [
            ("app = 3\n", "app", NotTable::Value),
            ("app = [1]\n", "app", NotTable::List),
            ("[[app]]\nx = 1\n", "app", NotTable::ArrayOfTables),
            ("[app]\nfoo = 3\n", "app.foo", NotTable::Value),
            ("[app]\nfoo = [1]\n", "app.foo", NotTable::List),
            ("[[app.foo]]\nx = 1\n", "app.foo", NotTable::ArrayOfTables),
        ];
        let rules = ["curl".to_string()];
        for (text, at, held) in shapes {
            let p = doc_at(tmp.path(), text);
            let writes = [
                (
                    "network",
                    add_egress_rule(
                        &p,
                        Some("foo"),
                        EgressList::Allow,
                        "a.example",
                        Inherited::Nothing,
                    )
                    .map(drop),
                ),
                (
                    "proc",
                    add_proc_rule(&p, Some("foo"), ProcList::Deny, "curl").map(drop),
                ),
                (
                    "proc",
                    add_learned_proc_rules(&p, Some("foo"), &rules).map(drop),
                ),
                (
                    "fs",
                    add_fs_mask(&p, Some("foo"), FsList::Deny, ".env").map(drop),
                ),
            ];
            for (field, refused) in writes {
                let Err(e @ ManageError::ParentNotTable(..)) = refused else {
                    panic!("{text:?} {field}: {refused:?}");
                };
                let ManageError::ParentNotTable(parent, target, found) = &e else {
                    unreachable!()
                };
                assert_eq!((parent.as_str(), *found), (at, held), "{text:?} {field}");
                assert_eq!(target, &format!("app.foo.{field}"), "{text:?}");
                let said = e.to_string();
                assert!(said.contains("`sbx config edit`"), "{said}");
                assert!(
                    !said.contains("promotes") && !said.contains("sbx net"),
                    "{said}"
                );
                assert!(
                    !said.contains("sbx proc") && !said.contains("sbx fs"),
                    "{said}"
                );
                assert!(!said.contains("not a single value"), "{said}");
            }
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                text,
                "nothing written"
            );
        }
    }

    /// A rule verb aimed at an app declared inline, `[app]` with `foo = { cmd = "x" }` or
    /// `app = { foo = { … } }`, writes its field under it in the inline form, keeping what the app
    /// held: the loader reads such an app, so refusing it would leave a declared app no rule verb
    /// could reach. The rule is listed where it was written, for the completion of the verb that
    /// removes it, and that verb takes it out, the app kept.
    #[test]
    fn a_rule_verb_writes_under_an_app_written_inline() {
        let tmp = crate::testutil::TmpDir::new();
        let rules = ["curl".to_string()];
        for text in [
            "[app]\nfoo = { cmd = \"x\" }\n",
            "app = { foo = { cmd = \"x\" } }\n",
        ] {
            type Writer = fn(&Path, &[String]) -> Result<(), ManageError>;
            type Listed = fn(&Path) -> Vec<String>;
            type Remover = fn(&Path) -> Result<RemoveOutcome, ManageError>;
            let undone: [(Listed, Remover); 4] = [
                (
                    |p| egress_rules_in(p, Some("foo"), EgressList::Allow),
                    |p| remove_egress_rule(p, Some("foo"), EgressList::Allow, "a.example"),
                ),
                (
                    |p| proc_rules_in(p, Some("foo"), ProcList::Deny),
                    |p| remove_proc_rule(p, Some("foo"), ProcList::Deny, "curl"),
                ),
                (
                    |p| proc_rules_in(p, Some("foo"), ProcList::Allow),
                    |p| remove_proc_rule(p, Some("foo"), ProcList::Allow, "curl"),
                ),
                (
                    |p| rules_in(p, Some("foo"), "fs", "deny"),
                    |p| remove_fs_mask(p, Some("foo"), FsList::Deny, ".env"),
                ),
            ];
            let writers: [(&str, &str, &str, Writer); 4] = [
                ("network", "allow", "a.example", |p, _| {
                    add_egress_rule(
                        p,
                        Some("foo"),
                        EgressList::Allow,
                        "a.example",
                        Inherited::Nothing,
                    )
                    .map(drop)
                }),
                ("proc", "deny", "curl", |p, _| {
                    add_proc_rule(p, Some("foo"), ProcList::Deny, "curl").map(drop)
                }),
                ("proc", "allow", "curl", |p, rules| {
                    add_learned_proc_rules(p, Some("foo"), rules).map(drop)
                }),
                ("fs", "deny", ".env", |p, _| {
                    add_fs_mask(p, Some("foo"), FsList::Deny, ".env").map(drop)
                }),
            ];
            for ((field, list, entry, write), (listed, remove)) in writers.into_iter().zip(undone) {
                let p = doc_at(tmp.path(), text);
                write(&p, &rules).unwrap_or_else(|e| panic!("{text:?} {field}: {e}"));
                let after = std::fs::read_to_string(&p).unwrap();
                let doc: DocumentMut = after.parse().expect("the written file parses");
                let app = doc["app"]["foo"]
                    .as_table_like()
                    .expect("app foo is a table");
                assert_eq!(app.get("cmd").and_then(Item::as_str), Some("x"), "{after}");
                let held = app
                    .get(field)
                    .and_then(Item::as_table_like)
                    .and_then(|t| t.get(list))
                    .and_then(Item::as_array)
                    .unwrap_or_else(|| panic!("{field}.{list} under app foo:\n{after}"));
                assert!(held.iter().any(|v| v.as_str() == Some(entry)), "{after}");
                assert!(!after.contains("[app.foo"), "kept inline:\n{after}");

                assert_eq!(listed(&p), [entry], "{after}");
                let removed = remove(&p).unwrap_or_else(|e| panic!("{text:?} {field}: {e}"));
                assert!(matches!(removed, RemoveOutcome::Removed { .. }), "{after}");
                let after = std::fs::read_to_string(&p).unwrap();
                assert!(
                    !after.contains(entry) && after.contains("cmd = \"x\""),
                    "{after}"
                );
                assert!(listed(&p).is_empty(), "{after}");
            }
        }
    }

    /// A rule a list written by hand holds twice is taken out whole, by the verb of the list and by
    /// `config rm`: with a copy left, what was said to be removed would stay in force. The others
    /// keep their place and their comments.
    #[test]
    fn a_rule_held_twice_is_taken_out_whole() {
        let tmp = crate::testutil::TmpDir::new();
        let text = "[fs]\ndeny = [\n  \"x\", # one\n  \"y\", # kept\n  \"x\", # two\n]\n";
        type Remover = fn(&Path) -> Result<bool, ManageError>;
        let by_verb: Remover = |p| {
            let done = remove_fs_mask(p, None, FsList::Deny, "x")?;
            Ok(matches!(done, RemoveOutcome::Removed { .. }))
        };
        let by_key: Remover = |p| remove(p, "fs.deny", "x").map(|w| w.outcome);
        for taken in [by_verb, by_key] {
            let p = doc_at(tmp.path(), text);
            assert!(taken(&p).expect("the entry is taken out"));
            let after = std::fs::read_to_string(&p).unwrap();
            assert_eq!(after, "[fs]\ndeny = [\n  \"y\", # kept\n]\n");
            assert!(!taken(&p).expect("nothing is left to take out"));
        }
    }

    /// The mask a file already holds changes nothing, so it is answered without judging the rest of
    /// the file: one at fault elsewhere refuses a mask it does not hold, and not this one.
    #[test]
    fn a_mask_already_held_is_answered_whatever_else_the_file_holds() {
        let tmp = crate::testutil::TmpDir::new();
        let text = "gui = \"zz\"\n[fs]\ndeny = [\".env\"]\n";
        let p = doc_at(tmp.path(), text);
        let held = add_fs_mask(&p, None, FsList::Deny, ".env").expect("already there");
        assert_eq!(held.outcome, AddOutcome::AlreadyPresent);
        assert!(add_fs_mask(&p, None, FsList::Deny, "x").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text);
    }

    #[test]
    fn a_parent_holding_a_single_value_is_named_as_the_obstacle() {
        // `network = "deny"` on the way to `network.allow`: the leaf is not the problem, the posture
        // being in its bare form is. Naming the leaf would send the user to fix the wrong key.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = \"deny\"\n");
        let err = remove(&p, "network.allow", "example.com").unwrap_err();
        assert!(
            matches!(
                err,
                ManageError::ParentNotTable(_, _, NotTable::Posture(Promoter::Egress))
            ),
            "{err}"
        );
        assert!(
            err.to_string().contains("network holds a single value"),
            "{err}"
        );
    }

    /// A bundle or a group file reads none of a layer's tables, so a write of one there is not held
    /// to the layer's rules: it is noted, with its key ignored, and a file already carrying a value
    /// the layer would refuse takes every other write. A layer and a profile are still held, and so
    /// is a bundle's own `allow`.
    #[test]
    fn a_bundle_or_a_group_file_is_not_held_to_a_layers_tables() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        for dir in ["bundles", "net-groups", "apps"] {
            std::fs::create_dir_all(sbx.join(dir)).unwrap();
        }
        let bundle = sbx.join("bundles/b.toml");
        let group = sbx.join("net-groups/g.toml");
        // The file, what it holds before, the write, and the loader's label for the file.
        let rows = [
            (
                &bundle,
                "",
                ("set", "fs.deny", r#"["/etc/shadow"]"#),
                "bundle `b`",
            ),
            (
                &bundle,
                "[fs]\nscan_max_kb = 10\n",
                ("set", "fs.deny", r#"["/etc/shadow"]"#),
                "bundle `b`",
            ),
            (&bundle, "", ("set", "network.mode", "bogus"), "bundle `b`"),
            (
                &bundle,
                "[network]\nmode = \"bogus\"\n",
                ("set", "packages.x", "nix:hello"),
                "",
            ),
            (
                &group,
                "entries = [\"a.test\"]\n",
                ("set", "fs.deny", r#"["/etc/shadow"]"#),
                "group `g`",
            ),
            (
                &group,
                "entries = [\"a.test\"]\n[network]\nmode = \"bogus\"\n",
                ("add", "entries", "b.test"),
                "",
            ),
        ];
        for (path, held, (verb, key, value), label) in rows {
            std::fs::write(path, held).unwrap();
            let written = match verb {
                "set" => set(path, key, value).map(|w| (w.notes, w.ignored)),
                _ => add(path, key, value).map(|w| (w.notes, w.ignored)),
            };
            let (notes, ignored) = written.unwrap_or_else(|e| panic!("{key} over {held:?}: {e}"));
            if label.is_empty() {
                assert!(!ignored, "{key}: {notes:?}");
            } else {
                assert!(ignored, "{key} over {held:?}: {notes:?}");
                assert!(
                    notes.iter().any(|n| n.starts_with(label)),
                    "{key} over {held:?}: {notes:?}"
                );
            }
        }
        // A layer and a profile read `[fs]`, and a bundle reads its `allow`.
        let layer = home.path().join("layer.toml");
        let profile = sbx.join("apps/p.toml");
        for path in [&layer, &profile] {
            let err = set(path, "fs.deny", r#"["/etc/shadow"]"#).unwrap_err();
            assert!(
                err.to_string().contains("leave that path open"),
                "{}: {err}",
                path.display()
            );
        }
        std::fs::write(&bundle, "").unwrap();
        assert!(add(&bundle, "allow", "bad!!!").is_err());
    }

    /// A key under `app.<name>` is refused in the global config, which reads no inline app, and the
    /// refusal names the command that writes the app's profile instead, which writes the key there.
    /// The same key in a project's layer is written, taking an inline app out of the global config
    /// stays open, and completion offers each verb there the keys it takes.
    #[test]
    fn a_key_of_an_inline_app_is_refused_in_the_global_config() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let global = home.path().join("sbx/sbx.toml");
        let project = home.path().join("proj/.sbx.toml");
        let write = |verb: &str, path: &Path, key: &str, value: &str| match verb {
            "set" => set(path, key, value).map(drop),
            _ => add(path, key, value).map(drop),
        };
        // The verb, key and value refused, and the command the refusal names.
        let rows = [
            (
                "set",
                "app.my.network.mode",
                "ask",
                Some("sbx config set network.mode <value> --app my -g"),
            ),
            (
                "add",
                "app.my.binds",
                "/opt",
                Some("sbx config add binds <entry> --app my -g"),
            ),
            (
                "set",
                r#"app."my.app".gpu"#,
                "true",
                Some("sbx config set gpu <value> --app my.app -g"),
            ),
            (
                "add",
                "app.my.network.allow",
                "x.example",
                Some("sbx net allow -a my <rule> -g"),
            ),
            // A rest a shell would split is quoted whole.
            (
                "set",
                r#"app.my.secret."h.example".from"#,
                "env://X",
                Some(r#"sbx config set 'secret."h.example".from' <value> --app my -g"#),
            ),
            ("set", "app.my", "x", None),
            ("set", r#"app."a/b".gpu"#, "true", None),
            // A name an app may carry and a profile file may not.
            ("set", r#"app.".sbx".gpu"#, "true", None),
            ("add", r#"app.".sbx".network.allow"#, "x.example", None),
        ];
        for (verb, key, value, command) in rows {
            let err = write(verb, &global, key, value).unwrap_err();
            assert!(
                matches!(err, ManageError::GlobalInlineApp(..)),
                "{key}: {err}"
            );
            assert!(!global.exists(), "{key}: nothing is written");
            let shown = err.to_string();
            let Some(command) = command else {
                assert!(!shown.contains("`sbx"), "{key}: {shown}");
                continue;
            };
            assert!(shown.contains(&format!("`{command}`")), "{key}: {shown}");
            let said = shell_words(command);
            if said[1] == "config" {
                // What `--app <name> -g` writes: the app's profile, the key as it is.
                let profile = super::super::profile_path(&said[6]).unwrap();
                write(verb, &profile, &said[3], value).unwrap();
                let doc: DocumentMut = std::fs::read_to_string(&profile).unwrap().parse().unwrap();
                let held = split_key(&said[3])
                    .unwrap()
                    .iter()
                    .try_fold(doc.as_item(), |item, segment| item.get(segment.as_str()))
                    .is_some();
                assert!(held, "{command}");
            }
            if verb == "set" || key.ends_with("binds") {
                write(verb, &project, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            }
        }
        // Taking an inline app out of the global config stays open, and a key of the layer itself
        // is written beside one.
        std::fs::write(&global, "[app.my]\ncmd = \"x\"\nbinds = [\"/opt\"]\n").unwrap();
        set(&global, "gpu", "true").unwrap();
        set(&global, "network.mode", "deny").unwrap();
        // The table every app shares is not an inline app, whatever the global config makes of it.
        let shared = set(&global, "apps.share_install_pools", "true");
        assert!(
            !matches!(shared, Err(ManageError::GlobalInlineApp(..))),
            "{shared:?}"
        );
        // Completion offers `set` and `add` none of the keys they refuse there, and the two verbs
        // that take an inline app out the keys they take.
        let offered = |path: &Path, verb| keys_for(path, None, verb, "app.");
        assert!(offered(&global, KeyVerb::Set).is_empty());
        assert!(offered(&global, KeyVerb::Add).is_empty());
        assert_eq!(offered(&global, KeyVerb::Remove), ["app.my.binds"]);
        assert!(offered(&global, KeyVerb::Unset).contains(&"app.my.cmd".to_string()));
        std::fs::copy(&global, &project).unwrap();
        assert!(offered(&project, KeyVerb::Set).contains(&"app.my.cmd".to_string()));
        assert_eq!(offered(&project, KeyVerb::Add), ["app.my.binds"]);
        assert!(remove(&global, "app.my.binds", "/opt").unwrap().outcome);
        assert!(unset(&global, "app.my").unwrap().outcome);
    }

    /// A write that has the load leave an app's `contract` out is told so, with the load's own
    /// warning, in a layer and in a profile, and at each write of the key at fault: the key costs
    /// the app its whole contract, so it is no key the load ignores ([`Written::ignored`]). A write
    /// of another key is not told again, and `config edit` is.
    #[test]
    fn a_write_that_costs_an_app_its_contract_says_so() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let profile = home.path().join("sbx/apps/my.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let (cmd, contract) = ("cmd = [\"my\"]\n", "arg = \"--sum\"\n");
        let inline = format!("[app.my]\n{cmd}[app.my.contract]\n{contract}");
        let own = format!("{cmd}[contract]\n{contract}");
        let cases = [
            ("contract.typo", "1", "unknown key `typo`"),
            ("contract.arg", "sum", "not `sum`"),
            ("contract.toml_key", "a..b", "not `a..b`"),
            (
                "cmd",
                "[\"bash\", \"-c\", \"x\"]",
                "`cmd` ends in a shell script",
            ),
        ];
        for (key, value, why) in cases {
            let layer = doc_at(home.path(), &inline);
            std::fs::write(&profile, &own).unwrap();
            for (path, key) in [
                (&layer, format!("app.my.{key}")),
                (&profile, key.to_string()),
            ] {
                let before = std::fs::read_to_string(path).unwrap();
                let written = set(path, &key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
                let notes = written.notes;
                assert!(!written.ignored, "{key}");
                assert!(
                    notes.len() == 1
                        && notes[0].contains("ignoring `contract`")
                        && notes[0].contains(why)
                        && notes[0].starts_with(&crate::diag::visible_path(path)),
                    "{key}: {notes:?}"
                );
                let saved = std::fs::read(path).unwrap();
                let edited = edit_notes(path, &before, &saved, &mut Vec::new());
                assert_eq!(edited, notes, "{key}");
                // Another key is written without the note, and the key at fault with it again.
                let other = if path == &layer { "app.my.gpu" } else { "gpu" };
                assert!(set(path, other, "true").unwrap().notes.is_empty(), "{key}");
                if key.ends_with("typo") {
                    let written = set(path, &key, "2").unwrap();
                    assert_eq!(written.notes, notes, "{key}");
                    assert!(!written.ignored, "{key}");
                }
            }
        }
        // A contract the load keeps is written without a note, and one with no `cmd` beside it is
        // told what it lacks. The global config reads no inline app, so the app is named there and
        // not its contract.
        let layer = doc_at(home.path(), "[app.my]\ncmd = \"my\"\n");
        let written = set(&layer, "app.my.contract.arg", "--sum").unwrap();
        assert!(written.notes.is_empty(), "{:?}", written.notes);
        let layer = doc_at(home.path(), "gpu = true\n");
        let written = set(&layer, "app.my.contract.arg", "--sum").unwrap();
        assert!(
            written.notes.len() == 1 && written.notes[0].contains("this one sets no `cmd`"),
            "{:?}",
            written.notes
        );
        let global = home.path().join("sbx/sbx.toml");
        let inline = inline.replace("--sum", "sum");
        let notes = edit_notes(&global, "", inline.as_bytes(), &mut Vec::new());
        assert!(
            notes.len() == 1 && notes[0].contains("an inline [app.my]"),
            "{notes:?}"
        );
    }

    /// A key under an app name the loader refuses is refused in a config layer, whose load ignores
    /// that table whole, and the file is left as it was. A name an app can carry is written, the
    /// two verbs that take such a table out stay open, another key of the file is still written
    /// beside it, and completion offers `set` and `add` none of the keys they refuse.
    #[test]
    fn a_key_under_an_app_name_the_loader_refuses_is_refused() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let global = home.path().join("sbx/sbx.toml");
        let profile = home.path().join("sbx/apps/demo.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let (longest, too_long) = ("a".repeat(64), "a".repeat(65));
        let base = "gpu = true\n";
        let write = |verb: &str, path: &Path, key: &str| match verb {
            "set" => set(path, key, "/opt").map(drop),
            _ => add(path, key, "/opt").map(drop),
        };
        let drives_nothing = |said: &str| {
            !said
                .chars()
                .any(|c| c.is_control() || crate::diag::reorders(c))
        };
        // What a trusted project's load makes of the app `name`, and what it says of it.
        let loads = |name: &str| {
            let path = super::super::schema::render_path(&["app".to_string(), name.to_string()]);
            let table = format!("[{path}]\ncmd = \"x\"\n");
            let raw = super::super::schema::parse(table.as_bytes()).unwrap();
            let loaded = super::super::resolve(
                Default::default(),
                Some((raw, crate::trust::TrustState::Trusted)),
                &crate::plugins::PluginRegistry::default(),
            );
            let dropped = loaded
                .warnings
                .iter()
                .any(|w| w.starts_with(".sbx.toml: ignoring app `") && drives_nothing(w));
            (loaded.apps.contains_key(name), dropped)
        };
        for name in [
            "a b",
            "a/b",
            "-x",
            ".",
            "..",
            &too_long,
            "a\nsbx: note: forged",
            "a\u{202e}b",
        ] {
            assert_eq!(loads(name), (false, true), "{name:?}");
            for (verb, rest) in [
                ("set", ".cmd"),
                ("set", ""),
                ("add", ".binds"),
                ("add", ".network.allow"),
            ] {
                let key = format!("app.\"{name}\"{rest}");
                let p = doc_at(home.path(), base);
                let err = write(verb, &p, &key).unwrap_err();
                assert!(
                    matches!(err, ManageError::UnusableAppName(..)),
                    "{verb} {key:?}: {err}"
                );
                let said = err.to_string();
                assert!(
                    said.contains(super::super::NAME_RULE) && drives_nothing(&said),
                    "{verb} {key:?}: {said:?}"
                );
                assert_eq!(std::fs::read_to_string(&p).unwrap(), base, "{key:?}");
                // The global config reads no inline app, whatever its name.
                assert!(
                    matches!(
                        write(verb, &global, &key),
                        Err(ManageError::GlobalInlineApp(..))
                    ),
                    "{verb} {key:?}"
                );
            }
            // A profile reads no `app` table of any name, and its note says so.
            std::fs::write(&profile, "cmd = \"x\"\n").unwrap();
            let written = set(&profile, &format!("app.\"{name}\".gpu"), "true").unwrap();
            assert!(
                written.notes.len() == 1 && written.notes[0].contains("unknown key `app`"),
                "{:?}",
                written.notes
            );
        }
        for name in ["demo", "my.app", "a-_2", &longest] {
            assert_eq!(loads(name), (true, false), "{name:?}");
            let p = doc_at(home.path(), base);
            set(&p, &format!("app.\"{name}\".cmd"), "x").unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        // A key of another table, whatever its second segment, is no app's.
        let p = doc_at(home.path(), base);
        set(&p, "env.\"a b\"", "x").unwrap();
        let held = "[app.-x]\ncmd = \"x\"\nbinds = [\"/opt\"]\n";
        let p = doc_at(home.path(), held);
        set(&p, "gpu", "true").unwrap();
        let offered = |verb| keys_for(&p, None, verb, "app.");
        assert!(offered(KeyVerb::Set).is_empty());
        assert!(offered(KeyVerb::Add).is_empty());
        assert_eq!(offered(KeyVerb::Remove), ["app.-x.binds"]);
        assert!(offered(KeyVerb::Unset).contains(&"app.-x.cmd".to_string()));
        assert!(remove(&p, "app.-x.binds", "/opt").unwrap().outcome);
        assert!(unset(&p, "app.-x").unwrap().outcome);
    }

    /// A key under an `[open]` entry whose name is no URI scheme is refused wherever the table is
    /// read, since the load ignores that entry whole: in the global config, a project's or an
    /// inline app of one, a profile and a bundle. The file is left as it was. A scheme is written,
    /// in any case; the verbs that take such an entry out stay open, another key is still written
    /// beside it, completion offers `set` and `add` none of its keys, and an edit that brings one
    /// is told of it with the load's own note.
    #[test]
    fn a_key_under_an_open_entry_that_is_no_scheme_is_refused() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        let project = doc_at(home.path(), "");
        for dir in ["apps", "bundles", "net-groups"] {
            std::fs::create_dir_all(sbx.join(dir)).unwrap();
        }
        let base = "# kept\n";
        let places = [
            (sbx.join("sbx.toml"), ""),
            (project.clone(), ""),
            (project.clone(), "app.demo."),
            (sbx.join("apps/my.toml"), ""),
            (sbx.join("bundles/b.toml"), ""),
        ];
        // Whether a trusted project's load keeps the entry `name`.
        let loads = |name: &str| {
            let path = super::super::schema::render_path(&["open".to_string(), name.to_string()]);
            let raw = format!("[{path}]\ncmd = [\"x\"]\n");
            let raw = super::super::schema::parse(raw.as_bytes()).unwrap();
            let loaded = super::super::resolve(
                Default::default(),
                Some((raw, crate::trust::TrustState::Trusted)),
                &crate::plugins::PluginRegistry::default(),
            );
            loaded.open.len() == 1
        };
        let drives_nothing = |said: &str| {
            !said
                .chars()
                .any(|c| c.is_control() || crate::diag::reorders(c))
        };
        let (longest, too_long) = ("a".repeat(64), "a".repeat(65));
        for name in [
            "a b",
            "1x",
            "text/html",
            "https://a.test",
            &too_long,
            "a\nsbx: note: forged",
            "a\u{202e}b",
        ] {
            assert!(!loads(name), "{name:?}");
            for (path, under) in &places {
                for (verb, rest) in [("set", ".cmd"), ("set", ""), ("add", ".cmd")] {
                    std::fs::write(path, base).unwrap();
                    let key = format!("{under}open.\"{name}\"{rest}");
                    let at = format!("{verb} {key:?} in {path:?}");
                    let err = match verb {
                        "set" => set(path, &key, "[\"x\"]").map(drop),
                        _ => add(path, &key, "x").map(drop),
                    }
                    .expect_err(&at);
                    assert!(
                        matches!(err, ManageError::OpenKeyNoScheme(..)),
                        "{at}: {err}"
                    );
                    let said = err.to_string();
                    assert!(
                        said.contains(super::super::OPEN_KEY_RULE) && drives_nothing(&said),
                        "{at}: {said:?}"
                    );
                    assert_eq!(std::fs::read_to_string(path).unwrap(), base, "{at}");
                }
                let entry = ["open".to_string(), name.to_string()];
                let entry = super::super::schema::render_path(&entry);
                let held = format!("[{under}{entry}]\ncmd = [\"x\"]\n");
                let notes = edit_notes(path, "", held.as_bytes(), &mut Vec::new());
                let said: Vec<_> = notes.iter().filter(|n| n.contains("`[open]`")).collect();
                assert!(
                    said.len() == 1 && drives_nothing(said[0]),
                    "{name:?} in {path:?}: {notes:?}"
                );
            }
        }
        for name in ["https", "HTTPS", "x+y.z-1", &longest] {
            assert!(loads(name), "{name:?}");
            for (path, under) in &places {
                std::fs::write(path, base).unwrap();
                let key = format!("{under}open.\"{name}\".cmd");
                set(path, &key, "[\"x\"]").unwrap_or_else(|e| panic!("{key} in {path:?}: {e}"));
                let held = std::fs::read_to_string(path).unwrap();
                let notes = edit_notes(path, base, held.as_bytes(), &mut Vec::new());
                assert!(notes.is_empty(), "{key} in {path:?}: {notes:?}");
            }
        }
        // `open` names the table only where the table stands: an app may carry the name.
        std::fs::write(&project, base).unwrap();
        set(&project, "app.open.env.\"a b\"", "x").unwrap();
        // A group file reads no `open` table, and its note says so.
        let group = sbx.join("net-groups/g.toml");
        std::fs::write(&group, "entries = [\"a.test\"]\n").unwrap();
        let written = set(&group, "open.\"a b\".cmd", "x").unwrap();
        assert!(
            written.notes.len() == 1 && written.notes[0].contains("unknown key `open`"),
            "{:?}",
            written.notes
        );

        for (path, under) in &places {
            let entry = format!("{under}open.\"a b\"");
            let held = format!("[{entry}]\ncmd = [\"x\", \"y\"]\n");
            let notes = edit_notes(path, "", held.as_bytes(), &mut Vec::new());
            let named = |note: &String| note.contains("ignoring `[open]` entry `a b`");
            assert_eq!(
                notes.iter().filter(|n| named(n)).count(),
                1,
                "{path:?}: {notes:?}"
            );
            let again = edit_notes(path, &held, held.as_bytes(), &mut Vec::new());
            assert!(!again.iter().any(named), "{path:?}: {again:?}");

            std::fs::write(path, &held).unwrap();
            let offered = |verb| keys_for(path, None, verb, &format!("{under}open."));
            assert!(offered(KeyVerb::Set).is_empty(), "{path:?}");
            assert!(offered(KeyVerb::Add).is_empty(), "{path:?}");
            assert!(!offered(KeyVerb::Unset).is_empty(), "{path:?}");
            set(path, &format!("{under}env.A"), "1").unwrap_or_else(|e| panic!("{path:?}: {e}"));
            let less = remove(path, &format!("{entry}.cmd"), "y").unwrap();
            assert!(less.outcome && less.ignored, "{path:?}");
            let gone = unset(path, &entry).unwrap();
            assert!(gone.outcome && gone.ignored, "{path:?}");
        }
    }

    /// A table the load ignores whole holds no other key of its file to a rule of its own: a fault
    /// in an inline bundle, an inline app of the global config or one whose name no app can carry
    /// refuses no edit beside it, through `set` as through the editor, and the note names the table
    /// with the load's own warning rather than a key in it. The same fault in an app the load reads
    /// still refuses the edit.
    #[test]
    fn a_fault_in_a_table_the_load_ignores_whole_refuses_no_other_edit() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let (home, data, state) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _state = EnvVar::set("XDG_STATE_HOME", state.path());
        let proj = home.path().join("proj");
        let (global, project) = (home.path().join("sbx/sbx.toml"), proj.join(".sbx.toml"));
        std::fs::create_dir_all(home.path().join("sbx/apps")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(home.path().join("sbx/apps/held.toml"), "cmd = \"x\"\n").unwrap();
        let faults = [
            "[T.fs]\ndenny = 1\n",
            "[T.task.t]\ncmd = [\"\"]\n",
            "[T.secret.\"h.test\"]\nheader = \"X\"\n",
            "[T.limits]\ntasks_max = \"x\"\n",
            "[T.network]\nallow = [\"bad!!!\"]\n",
        ];
        let rows = [
            (&global, "app.my", "[app.my]", true),
            (
                &global,
                "app.held",
                "apps/held.toml already provides it",
                true,
            ),
            (&global, "app.\"a/b\"", "[app.\"a/b\"]", true),
            (&global, "bundle.b", "[bundle.b]", true),
            (&project, "app.\"a/b\"", "ignoring app `a/b`", true),
            (&project, "bundle.b", "ignoring `[bundle.*]`", true),
            (&project, "app.my", "", false),
        ];
        for (path, table, said, ignored) in rows {
            for fault in faults {
                let _ = std::fs::remove_file(&global);
                let _ = std::fs::remove_file(&project);
                let text = fault.replace('T', table);
                let saved = edit_notes(path, "", text.as_bytes(), &mut Vec::new());
                std::fs::write(path, &text).unwrap();
                let wrote = set(path, "gpu", "true");
                if !ignored {
                    assert!(
                        matches!(wrote, Err(ManageError::LayerRefused(_))),
                        "{text}: {:?}",
                        wrote.map(|w| w.notes)
                    );
                    continue;
                }
                let wrote = wrote.unwrap_or_else(|e| panic!("{text}: {e}"));
                assert!(wrote.notes.is_empty(), "{text}: {:?}", wrote.notes);
                assert!(
                    saved.len() == 1 && saved[0].contains(said),
                    "{text}: {saved:?}"
                );
                let warned = super::super::load(&proj).warnings;
                let warned = warned.iter().any(|w| {
                    let file = crate::diag::visible_path(path);
                    saved[0].replace(&file, ".sbx.toml") == *w || saved[0] == *w
                });
                assert!(warned, "{text}: {saved:?}");
                assert!(unset(path, table).unwrap().outcome, "{text}");
            }
        }
    }

    /// A top-level key a profile, a bundle or a group does not carry is ignored by the loader
    /// whatever it holds, so a value a layer refuses under that name is written there, with the
    /// loader's note, and holds no other edit of the file. A key the file does carry, and any key
    /// in a layer, is still held to its type, and the refusal gives its line in the file.
    #[test]
    fn a_key_a_file_does_not_carry_is_held_to_no_type_of_a_layer() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let at = |file: &str, text: &str| {
            let path = home.path().join("sbx").join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        };
        let (profile, bundle, group) = ("apps/p.toml", "bundles/b.toml", "net-groups/g.toml");
        let base = |file: &str| match file {
            "apps/p.toml" => ("cmd = \"x\"\n", "gpu", "true"),
            "bundles/b.toml" => ("allow = [\"a.test\"]\n", "allow", "[\"b.test\"]"),
            _ => ("entries = [\"a.test\"]\n", "entries", "[\"b.test\"]"),
        };
        for (file, key, value) in [
            (bundle, "binds", "5"),
            (bundle, "limits.tasks_max", "[1]"),
            (bundle, "gpu", "[1]"),
            (bundle, "fs.deny", "5"),
            (bundle, "network.mode", "[1]"),
            (group, "binds", "5"),
            (group, "gpu", "[1]"),
            (group, "secret.h.from", "5"),
            (profile, "mise", "5"),
            (profile, "redact.min_len", "x"),
            (profile, "nixpkgs", "[1]"),
            (profile, "apps", "5"),
            (profile, "app.my.fs.denny", "1"),
            (profile, "bundle.b.gpu", "[1]"),
        ] {
            let (text, other, held) = base(file);
            let path = at(file, text);
            let written = set(&path, key, value).unwrap_or_else(|e| panic!("{file} {key}: {e}"));
            let root = key.split('.').next().unwrap();
            assert!(
                written.notes.len() == 1
                    && written.notes[0].contains(&format!("unknown key `{root}`")),
                "{file} {key}: {:?}",
                written.notes
            );
            let beside = set(&path, other, held).unwrap_or_else(|e| panic!("{file} {key}: {e}"));
            assert!(beside.notes.is_empty(), "{file} {key}: {:?}", beside.notes);
            let next = if value.starts_with('[') { "[2]" } else { "7" };
            let again = set(&path, key, next).unwrap_or_else(|e| panic!("{file} {key}: {e}"));
            assert!(again.ignored, "{file} {key}");
            // The same value in a layer, where the key is read.
            if !["app", "bundle", "secret"].contains(&root) {
                let layer = doc_at(home.path(), "");
                assert!(set(&layer, key, value).is_err(), "{key}");
            }
        }
        for (file, key, value) in [
            (profile, "binds", "5"),
            (profile, "gpu", "[1]"),
            (profile, "limits.tasks_max", "[1]"),
            (bundle, "packages", "5"),
            (bundle, "env", "5"),
            (bundle, "task.t.cmd", "5"),
            (group, "entries", "5"),
        ] {
            let path = at(file, "");
            assert!(set(&path, key, value).is_err(), "{file} {key}");
        }
        // The keys not carried stand above the one at fault, whose line stays the file's.
        let above = "# one\nmise = 5 # two\n\n# three\n\"nixpkgs\" = [1]\n[redact]\n# four\n\
                     min_len = \"x\"\n";
        for (key, fault) in [
            ("env.A", "[env]\nA = [1]\n"),
            ("limits.tasks_max", "[limits]\n# five\ntasks_max = [1]\n"),
        ] {
            let text = format!("{above}{fault}");
            let line = format!("line {}", text.lines().count());
            let err = validate_layer("", &text.parse().unwrap(), ConfigShape::Profile).unwrap_err();
            assert!(err.contains(key) && err.contains(&line), "{line}: {err}");
        }
    }

    /// A key under an inline `bundle.<name>` is refused in every config layer, none of which reads
    /// one, and the refusal names the command that writes the bundle's file, which writes the key
    /// there. Taking an inline bundle out stays open, completion offers each verb the keys it
    /// takes, and a bundle's own file is written.
    #[test]
    fn a_key_of_an_inline_bundle_is_refused_in_every_layer() {
        let _lock = crate::testutil::env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let home = tmp.path().join("a b");
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", &home);
        let file = home.join("sbx/bundles/b.toml");
        let quoted = format!("'{}'", file.display());
        let write = |verb: &str, path: &Path, key: &str, value: &str| match verb {
            "set" => set(path, key, value).map(drop),
            _ => add(path, key, value).map(drop),
        };
        for path in [
            home.join("sbx/sbx.toml"),
            tmp.path().join(".sbx.toml"),
            tmp.path().join("x.toml"),
        ] {
            for (verb, key, value, command, rest) in [
                (
                    "set",
                    "bundle.b.packages.jq",
                    "nix:jq",
                    Some("set packages.jq <value>"),
                    "packages.jq",
                ),
                (
                    "add",
                    "bundle.b.allow",
                    "a.test",
                    Some("add allow <entry>"),
                    "allow",
                ),
                (
                    "set",
                    r#"bundle.b.secret."h.test".from"#,
                    "env://X",
                    Some(r#"set 'secret."h.test".from' <value>"#),
                    r#"secret."h.test".from"#,
                ),
                ("set", "bundle.b", "x", None, ""),
                ("set", r#"bundle."a/b".gpu"#, "true", None, ""),
            ] {
                let err = write(verb, &path, key, value).unwrap_err();
                assert!(matches!(err, ManageError::InlineBundle(..)), "{key}: {err}");
                assert!(!path.exists(), "{key}: nothing is written");
                let said = err.to_string();
                let Some(command) = command else {
                    assert!(!said.contains("`sbx"), "{key}: {said}");
                    continue;
                };
                let command = format!("`sbx config {command} -c {quoted}`");
                assert!(said.contains(&command), "{key}: {said}");
                assert_eq!(
                    Reach::of(&Scope::Global, None, &path).commands_in(&said),
                    said
                );
                write(verb, &file, rest, value).unwrap_or_else(|e| panic!("{rest}: {e}"));
                assert!(read_or_empty(&file).unwrap().to_string().contains(value));
            }
            let held = "[bundle.b]\nallow = [\"a.test\"]\npackages = { jq = \"nix:jq\" }\n";
            std::fs::write(&path, held).unwrap();
            let offered = |verb| keys_for(&path, None, verb, "bundle.");
            assert!(offered(KeyVerb::Set).is_empty());
            assert!(offered(KeyVerb::Add).is_empty());
            assert_eq!(offered(KeyVerb::Remove), ["bundle.b.allow"]);
            assert!(offered(KeyVerb::Unset).contains(&"bundle.b.packages.jq".to_string()));
            assert!(remove(&path, "bundle.b.allow", "a.test").unwrap().outcome);
            let taken = unset(&path, "bundle.b.packages.jq").unwrap();
            assert!(taken.outcome && taken.ignored, "{}", path.display());
            for (held, key) in [
                ("[bundle.b]\nallow = [\"a.test\"]\n", "bundle.b"),
                ("[bundle.b]\nallow = [\"a.test\"]\n", "bundle"),
                ("[bundle.b]\ndeny = []\n[bundle.c]\ndeny = []\n", "bundle.b"),
            ] {
                std::fs::write(&path, held).unwrap();
                let taken = unset(&path, key).unwrap();
                assert!(taken.outcome && taken.ignored, "{key} of {held}");
            }
        }
    }

    #[test]
    fn add_sends_a_rule_to_its_own_verb_while_rm_stays_open() {
        // `sbx net allow` carries a posture matrix this generic path has no idea about (bootstrap a
        // deny-by-default posture, refuse a deny that would be inert, never flip a deliberate
        // `shared`). So adding is redirected there. Removal is not: taking a rule out cannot create
        // an inert one, so `config rm` stays open beside `sbx net unallow|undeny|unmute`.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "[network]\nmode = \"deny\"\nallow = [\"a.example.com\", \"b.example.com\"]\n",
        );
        let err = add(&p, "network.allow", "c.example.com").unwrap_err();
        assert!(matches!(err, ManageError::UseRuleVerb(_, _)), "{err}");
        assert!(err.to_string().contains("sbx net allow"), "{err}");
        // An app's own list is caught by the same rule.
        assert!(matches!(
            add(&p, "app.demo.network.deny", "x.example.com"),
            Err(ManageError::UseRuleVerb(_, _))
        ));
        // `[proc]` gates its rules behind a mode the same way, so it is redirected too.
        let proc_err = add(&p, "proc.deny", "/usr/bin/curl").unwrap_err();
        assert!(
            matches!(proc_err, ManageError::UseRuleVerb(_, _)),
            "{proc_err}"
        );
        assert!(proc_err.to_string().contains("sbx proc deny"), "{proc_err}");
        // A group has no posture of its own, so it is not redirected.
        assert!(add(&p, "network.groups.infra", "a.example.com").is_ok());
        assert!(
            remove(&p, "network.allow", "a.example.com")
                .unwrap()
                .outcome
        );
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"allow = ["b.example.com"]"#),
            "rm removes the named rule and leaves the rest"
        );
    }

    #[test]
    fn a_list_edit_that_would_invalidate_the_layer_writes_nothing() {
        // Same fail-closed rule as `set`: a committed invalid layer is dropped WHOLE at load, taking
        // every security field with it, so the write is validated before it lands.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "forward = [1455]\n");
        let before = std::fs::read_to_string(&p).unwrap();
        assert!(matches!(
            add(&p, "forward", "not-a-port"),
            Err(ManageError::InvalidValue(..))
        ));
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused list edit must leave the file byte-for-byte unchanged"
        );
    }

    #[test]
    fn a_forward_remap_is_added_but_a_malformed_one_is_refused() {
        // `forward` holds two shapes, and only one of them is type-checked by the parse: a remap is
        // a STRING, so any string parses. Without a semantic gate `add` would happily commit
        // `"9200:nope"`, the resolver would drop it with a warning nobody reads, and the write would
        // have looked like it worked while changing nothing.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "forward = [1455]\n");
        assert!(add(&p, "forward", "9200:9119").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"forward = [1455, "9200:9119"]"#),
            "a valid remap lands as a string beside the bare port"
        );

        let before = std::fs::read_to_string(&p).unwrap();
        for bad in ["9200:nope", "9200:9119:8787", "9200:0"] {
            assert!(
                matches!(add(&p, "forward", bad), Err(ManageError::InvalidValue(..))),
                "`{bad}` must be refused"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused remap must leave the file byte-for-byte unchanged"
        );
    }

    /// `[fs]` is a field whose schema type is too broad to catch a bad value, so `validate_layer`
    /// checks it against the resolver.
    ///
    /// Every entry below parses as a string and, committed, would be dropped by `apply_fs` at the
    /// next load with a warning on stderr that nobody reads back — so `sbx config add fs.deny
    /// /etc/shadow` would report a success over a mask that never closes anything, and `scan_max_kb
    /// = 0` one over a scanner that reads nothing and passes every file while `sbx config show`
    /// goes on listing the shapes.
    #[test]
    fn an_fs_entry_the_resolver_would_drop_is_refused_before_it_commits() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\".env\"]\n");
        let before = std::fs::read_to_string(&p).unwrap();
        for (key, bad) in [
            ("fs.deny", "/etc/shadow"),
            ("fs.deny", "secrets/**"),
            ("fs.readonly", "../outside"),
            ("fs.readonly", "*/etc/x"),
        ] {
            assert!(
                matches!(add(&p, key, bad), Err(ManageError::InvalidValue(..))),
                "`{key} += {bad}` must be refused rather than dropped at load"
            );
        }
        // A pattern that does not compile closes no file for carrying that shape.
        assert!(matches!(
            add(&p, "fs.scan", "sk-[A-Za-z"),
            Err(ManageError::InvalidValue(..))
        ));
        // A ceiling that reads nothing, and one that is not a length.
        for bad in ["0", "-1"] {
            assert!(
                matches!(
                    set(&p, "fs.scan_max_kb", bad),
                    Err(ManageError::InvalidValue(..))
                ),
                "`scan_max_kb = {bad}` must be refused"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused `[fs]` edit must leave the file byte-for-byte unchanged"
        );

        // And the gate still lets through everything the resolver accepts, or it would be refusing
        // the field rather than validating it.
        assert!(add(&p, "fs.deny", "config/prod.key").unwrap().outcome);
        assert!(add(&p, "fs.readonly", "Cargo.lock").unwrap().outcome);
        assert!(add(&p, "fs.deny", "secrets/*.pem").unwrap().outcome);
        assert!(add(&p, "fs.scan", "AKIA[0-9A-Z]{16}").unwrap().outcome);
        assert!(set(&p, "fs.scan_max_kb", "64").is_ok());
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains("config/prod.key") && after.contains("scan_max_kb = 64"),
            "the valid edits landed: {after}"
        );

        // A pattern that compiles on its own and not into one scanner with the list it joins: the
        // load would keep none of the list.
        assert!(add(&p, "fs.scan", "(?:a{500}){2000}").unwrap().outcome);
        let held = std::fs::read_to_string(&p).unwrap();
        let said = add(&p, "fs.scan", "(?:b{500}){2000}")
            .map(drop)
            .unwrap_err()
            .to_string();
        assert!(said.contains("cannot apply `[fs] scan` ("), "{said}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), held);
        // The same pattern twice is built once, as the load keeps it.
        set(
            &p,
            "fs.scan",
            "[\"(?:a{500}){2000}\", \"(?:a{500}){2000}\"]",
        )
        .unwrap();
    }

    /// The same gate on an app's own `[fs]`, which is loaded through the same `apply_fs` and
    /// dropped by it on the same grounds.
    #[test]
    fn an_apps_fs_entry_is_validated_like_the_baselines() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[app.demo]\ncmd = [\"demo\"]\n");
        assert!(matches!(
            add(&p, "app.demo.fs.deny", "/etc/shadow"),
            Err(ManageError::InvalidValue(..))
        ));
        assert!(add(&p, "app.demo.fs.deny", ".env").unwrap().outcome);
    }

    /// A file that is not TOML is refused before any entry is looked at, with the parser's message,
    /// which draws the line at fault as the file holds it. The file may be a project's `.sbx.toml`
    /// the cage wrote, so the bytes are written out: the message keeps its lines and nothing else.
    #[test]
    fn a_file_that_is_not_toml_is_refused_in_a_form_that_drives_nothing() {
        let tmp = crate::testutil::TmpDir::new();
        for (body, named) in [
            (&b"[fs]\ndeny = [\"x\x1b[2Jy\"]\n"[..], r"\x1b"),
            ("a\u{202e}b = 1\n".as_bytes(), r"\u{202e}"),
        ] {
            let p = tmp.path().join(".sbx.toml");
            std::fs::write(&p, body).unwrap();
            let err = match add(&p, "fs.deny", ".env") {
                Ok(_) => panic!("{body:?} must be refused"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("is not valid TOML"), "{err}");
            assert!(err.contains(named), "{err}");
            assert!(
                err.contains("\n  |"),
                "the caret drawing keeps its lines: {err:?}"
            );
            assert!(
                !err.chars()
                    .any(|c| (c.is_control() && c != '\n') || crate::diag::reorders(c)),
                "{err:?}"
            );
        }
    }

    /// A reservation the load would refuse is refused before it is written, and one it keeps is
    /// written: the next launch would otherwise stop on a value the writer was told had been set.
    #[test]
    fn a_reservation_is_admitted_as_the_load_reads_it() {
        use crate::testutil::{EnvVar, env_lock};
        let _lock = env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let net = "[network]\nmode = \"deny\"\n";
        for (reserve, kept) in [
            ("[network.reserve.\"a.com\"]\nby = [\"git\"]\n", true),
            // No such group, so the launch would stop on it, as on a `deny` naming it.
            ("[network.reserve.\"@hosts\"]\nby = [\"git\"]\n", false),
            ("[network.reserve.\"a.com\"]\nby = []\n", false),
            ("[network.reserve.\"a.com/x\"]\nby = [\"git\"]\n", false),
            ("[network.reserve.\"*\"]\nby = [\"git\"]\n", false),
        ] {
            let p = doc_at(tmp.path(), &format!("{net}{reserve}"));
            let got = add(&p, "fs.deny", ".env");
            assert_eq!(got.is_ok(), kept, "{reserve}: {got:?}");
        }
        // A posture with no proxy reads no reservation, so one it could not read stops no launch.
        for mode in ["none", "shared"] {
            let text = format!("[network]\nmode = \"{mode}\"\nreserve.\"a.com\".by = []\n");
            let got = add(&doc_at(tmp.path(), &text), "fs.deny", ".env");
            assert!(got.is_ok(), "{text}: {got:?}");
        }
    }

    /// A `deny` rule and a reservation may name a group: the gate asks whether one is defined where
    /// the load does, in `net-groups/`, by every verb that writes one and for a file that already
    /// holds one. One that names no group there, or a group that left one of its own entries out,
    /// is still refused, since a launch stops on either.
    #[test]
    fn a_reference_to_a_defined_group_is_admitted_where_losing_it_stops_a_launch() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let groups = home.path().join("sbx/net-groups");
        let profile = home.path().join("sbx/apps/p.toml");
        for dir in [&groups, profile.parent().unwrap()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(groups.join("known.toml"), "entries = [\"a.example\"]\n").unwrap();
        std::fs::write(
            groups.join("short.toml"),
            "entries = [\"b.example\", \"*\"]\n",
        )
        .unwrap();
        let layer = home.path().join(".sbx.toml");
        let held = "[network]\nmode = \"deny\"\n";
        for (path, app, prefix, head) in [
            (&layer, None, "", String::new()),
            (
                &layer,
                Some("my"),
                "app.my.",
                "[app.my]\ncmd = \"x\"\n".to_string(),
            ),
            (&profile, None, "", "cmd = \"x\"\n".to_string()),
        ] {
            let net = held.replace("[network]", &format!("[{prefix}network]"));
            let base = format!("{head}{net}");
            for (group, why) in [
                ("known", None),
                ("ghost", Some("undefined group `@ghost`")),
                ("short", Some("group `@short`, which left out 1")),
            ] {
                let deny = format!("{prefix}network.deny");
                let by = format!("{prefix}network.reserve.\"@{group}\".by");
                let rule = format!("@{group}");
                let wrote = |write: &dyn Fn() -> Result<(), ManageError>| {
                    std::fs::write(path, &base).unwrap();
                    let said = write().err().map(|e| e.to_string());
                    match why {
                        None => assert_eq!(said, None, "{base}"),
                        Some(why) => assert!(said.is_some_and(|s| s.contains(why)), "{group}"),
                    }
                };
                wrote(&|| set(path, &deny, &format!("[\"{rule}\"]")).map(drop));
                wrote(&|| set(path, &by, "[\"git\"]").map(drop));
                wrote(&|| {
                    add_egress_rule(path, app, EgressList::Deny, &rule, Inherited::Nothing)
                        .map(drop)
                });
                std::fs::write(path, format!("{base}deny = [\"{rule}\"]\n")).unwrap();
                let other = set(path, &format!("{prefix}gpu"), "true");
                assert_eq!(other.is_ok(), why.is_none(), "{group}: {other:?}");
            }
        }
    }

    /// A bundle's `deny` rules and reservations are held to what a layer's are: an app that uses the
    /// bundle stops on one its file cannot answer for, so the write is refused, and any other write
    /// to a file that holds one. The write that takes it out passes.
    #[test]
    fn a_bundle_is_refused_a_rule_losing_which_stops_the_apps_that_use_it() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let groups = home.path().join("sbx/net-groups");
        std::fs::create_dir_all(&groups).unwrap();
        std::fs::write(groups.join("known.toml"), "entries = [\"a.example\"]\n").unwrap();
        std::fs::write(groups.join("short.toml"), "entries = [\"b.test\", \"*\"]\n").unwrap();
        let path = bundle_at(home.path(), "");
        let by = |entry: &str| format!("reserve.\"{entry}\".by");
        for (key, value, why) in [
            ("deny".to_string(), "[\"@known\"]", None),
            (
                "deny".into(),
                "[\"@ghost\"]",
                Some("undefined group `@ghost`"),
            ),
            ("deny".into(), "[\"@short\"]", Some("which left out 1")),
            (by("@known"), "[\"git\"]", None),
            (by("@ghost"), "[\"git\"]", Some("undefined group `@ghost`")),
            (by("@short"), "[\"git\"]", Some("which left out 1")),
            (by("a.test"), "[\"git\"]", None),
            (by("a.test"), "[]", Some("names no program")),
            (by("a.test/x"), "[\"git\"]", Some("a.test/x")),
        ] {
            std::fs::write(&path, "").unwrap();
            let said = set(&path, &key, value).err().map(|e| e.to_string());
            match why {
                None => assert_eq!(said, None, "{key}"),
                Some(why) => assert!(
                    said.as_ref().is_some_and(|said| said.contains(why)),
                    "{key}: {said:?}"
                ),
            }
            std::fs::write(&path, format!("{key} = {value}\n")).unwrap();
            let other = set(&path, "env.A", "1").err().map(|e| e.to_string());
            assert_eq!(other.is_none(), why.is_none(), "{key}: {other:?}");
            if let (Some(why), Some(other)) = (why, other) {
                let section = key.split('.').next().unwrap();
                assert!(
                    other.contains(&format!("(`{section}`: ")) && other.contains(why),
                    "{other}"
                );
            }
            unset(&path, &key).expect("the repair");
        }
    }

    /// The rules a project adds to each of its apps are held to what a `[network]`'s are: one the
    /// load leaves out is refused, the `deny` a launch of every app would stop on among them, and so
    /// is any other write to a file that holds one. The write that takes it out passes, and the
    /// global config's table, which the load ignores whole, is not judged.
    #[test]
    fn a_rule_every_app_of_the_project_shares_is_held_to_what_the_load_reads() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        std::fs::create_dir_all(sbx.join("net-groups")).unwrap();
        std::fs::write(
            sbx.join("net-groups/known.toml"),
            "entries = [\"a.example\"]\n",
        )
        .unwrap();
        let (project, global) = (home.path().join(".sbx.toml"), sbx.join("sbx.toml"));
        for (list, entry, why) in [
            ("allow", "a.test", None),
            ("deny", "a.test", None),
            ("mute", "a.test", None),
            ("deny", "@known", None),
            ("allow", "bad!!!", Some("unrecognized entry `bad!!!`")),
            ("deny", "bad!!!", Some("unrecognized entry `bad!!!`")),
            ("mute", "bad!!!", Some("unrecognized entry `bad!!!`")),
            ("deny", "@ghost", Some("undefined group `@ghost`")),
        ] {
            let key = format!("apps.network.{list}");
            let value = format!("[\"{entry}\"]");
            let held = format!("{key} = {value}\n");
            let refused = |got: Result<(), ManageError>| {
                let said = got.err().map(|e| e.to_string());
                match why {
                    None => assert_eq!(said, None, "{held}"),
                    Some(why) => {
                        let said = said.unwrap_or_else(|| panic!("{held}"));
                        assert!(said.contains(why), "{said}");
                    }
                }
            };
            std::fs::write(&project, "").unwrap();
            refused(set(&project, &key, &value).map(drop));
            refused(add(&project, &key, entry).map(drop));
            std::fs::write(&project, &held).unwrap();
            refused(set(&project, "env.A", "1").map(drop));
            unset(&project, &key).expect("the repair");
            std::fs::write(&global, &held).unwrap();
            set(&global, "env.A", "1").expect("a table the load ignores whole");
        }
    }

    /// Every list the write checks, each holding a value the cage could have written into a
    /// project's `.sbx.toml`, and each refused. The refusal is printed as it is, so it carries no
    /// control character and no character that reorders a line: the ones a value held are written
    /// out, and a value's newline cannot start a line of its own. The parser's message is the one
    /// that spans lines, on purpose, and every line of it is escaped the same way.
    #[test]
    fn every_refusal_of_a_layer_quotes_its_value_in_a_form_that_drives_nothing() {
        let tmp = crate::testutil::TmpDir::new();
        let one_line = [
            "[network]\nmode = \"deny\"\nallow = [\"exa\\u202Emple.com\"]\n",
            "[network]\nmode = \"deny\"\nallow = [\"a\\u001B[2Jb.com\"]\n",
            "[network]\nmode = \"deny\"\ndeny = [\"x\\u202E.com\"]\n",
            "[network]\nhttp2 = [\"h\\u202Eost\\u001B[2J\"]\n",
            "[ssh_agent]\nallow = [\"key\\u202E\\u001B[2J\"]\n",
            "[network]\nshared_credential = [[\"a\\u202E.com\"]]\n",
            "[network]\nmode = \"deny\"\n[network.reserve.\"a\\u202E.com\"]\nby = [\"git\"]\n",
            "[network]\nmode = \"deny\"\n[network.reserve.\"a.com\"]\nby = [\"g\\u001B[2Jit\"]\n",
            "[proc]\nmode = \"enforce\"\ndeny = [\"cu\\u202Erl\\u001B[2J\"]\n",
            "[proc]\nmode = \"enforce\"\ndeny = [\"curl\\nsbx: warning: none\"]\n",
            "[seccomp]\nallow = [\"user\\u202Efaultfd\"]\n",
            "[devices]\nallow = [\"/etc/\\u202Ex\\u001B[2J\"]\n",
            "forward = [\"80\\u202E80\"]\n",
            "binds = [\"/data\\u202E\\u001B[2J:rw\"]\n",
            "[secret.\"a\\u202E.com\"]\nheader = \"X\"\n",
            "[secret.h.\"e\\u001B[2Jx\"]\nfrom = \"env://Y\"\n",
        ];
        let spanning = [
            "[fs]\nreadonly = \"x\u{202e}vne.\u{202c}\"\n",
            "[proc]\nmode = \"x\u{202e}vne.\u{202c}\"\ndeny = 5\n",
        ];
        for (layer, lines) in one_line
            .iter()
            .map(|l| (l, false))
            .chain(spanning.iter().map(|l| (l, true)))
        {
            let p = doc_at(tmp.path(), layer);
            let err = match add(&p, "fs.deny", ".env") {
                Ok(_) => panic!("{layer:?} must be refused"),
                Err(e) => e.to_string(),
            };
            let drives =
                |c: char| (c.is_control() && !(lines && c == '\n')) || crate::diag::reorders(c);
            assert!(!err.chars().any(drives), "{layer:?}: {err:?}");
            assert_eq!(err.contains('\n'), lines, "{layer:?}: {err:?}");
            // A one-line refusal is prose, so a run of spaces in it is a string continuation that
            // lost its `\` and carried the source's indentation into the message.
            assert!(lines || !err.contains("   "), "{layer:?}: {err:?}");
        }
    }

    /// A profile's refusal of a `home_scope` it cannot read quotes the value, and a profile may be
    /// one someone else wrote. The value is written out whole, so a line break in it cannot start a
    /// line of its own that reads as sbx's.
    #[test]
    fn a_value_a_profile_refuses_is_written_out() {
        let forged = "sbx: note: forged";
        let doc: DocumentMut = format!("home_scope = \"x\\n{forged}\"\n").parse().unwrap();
        let err = validate_layer("", &doc, ConfigShape::Profile)
            .expect_err("an unknown home_scope is refused");
        assert!(
            err.contains("unknown home_scope") && !err.lines().any(|line| line.starts_with(forged)),
            "{err:?}"
        );
    }

    /// The refusal quotes the entry it refuses, and the entry may be one the cage wrote into the
    /// project's file, carrying the very character it is refused for. The entry is written the way
    /// `diag::visible` writes it before the refusal reaches `diag::error`, so the character is
    /// named, not obeyed, and a line break in it cannot start a line.
    #[test]
    fn a_refused_fs_entry_is_quoted_in_a_form_that_drives_nothing() {
        let tmp = crate::testutil::TmpDir::new();
        for (layer, named) in [
            ("[fs]\ndeny = [\"x\\u202Evne.\\u202C\"]\n", r"\u{202e}"),
            ("[fs]\nreadonly = [\"a\\u001B[2Kb\"]\n", r"a\x1b[2Kb"),
            ("[fs]\nscan = [\"sk-\\u2067[0-9]+\"]\n", r"\u{2067}"),
        ] {
            let p = doc_at(tmp.path(), layer);
            let err = add(&p, "fs.deny", ".env")
                .expect_err("the layer already holds an entry the resolver drops")
                .to_string();
            assert!(err.contains(named), "{err}");
            assert!(
                !err.chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c)),
                "{err:?}"
            );
        }
    }

    /// A key sbx does not know is named by the write that introduces it, with the note the load
    /// will print, in every table the loader names one for; a key the file already held is not
    /// named again, and a write that introduces none says nothing. The note is the one a trusted
    /// load of the written file prints, and an `[apps]` written into the global config is named as
    /// the whole table the global load drops. Each note is written out as `diag::visible` writes
    /// it, so a key spelled to forge a line starts none, whichever table names it.
    #[test]
    fn a_write_names_the_unknown_key_it_introduces_with_the_loaders_note() {
        let tmp = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let base = "[secret.\"h.example\"]\nfrom = \"env://Y\"\n[task.t]\ncmd = [\"true\"]\n\
                    [task.t.inject.\"h.example\"]\nfrom = \"env://Y\"\n[app.my]\ncmd = \"my\"\n\
                    [app.my.secret.\"h.example\"]\nfrom = \"env://Y\"\n\
                    [app.my.task.at]\ncmd = [\"true\"]\n[network]\nmode = \"allow\"\n\
                    [network.reserve.\"e.example\"]\nby = [\"/usr/bin/x\"]\n\
                    [packages]\n\"d.e\" = \"deb:resolve\"\n[deb.\"d.e\"]\nresolve = [\"x\"]\n\
                    [open.web]\ncmd = [\"true\"]\n[service.s]\ncmd = [\"true\"]\n\
                    [service.s.enable]\nenv = \"A\"\n[service.s.ready]\ntcp = 81\n\
                    [task.t.params.x]\nmatch = \"a\"\n[app.my.open.web]\ncmd = [\"true\"]\n\
                    [secret.defaults.sops]\nfile = \"a\"\n";
        let tail = |said: &str| said.split_once(": ").map(|(_, t)| t.to_string());
        // What a trusted project's load of the file at `p` prints, each warning written out as the
        // note is and without its label.
        let said_by_load = |p: &std::path::Path| -> Vec<String> {
            let raw = super::super::schema::parse(&std::fs::read(p).unwrap()).unwrap();
            let loaded = super::super::resolve(
                Default::default(),
                Some((raw, crate::trust::TrustState::Trusted)),
                &crate::plugins::PluginRegistry::default(),
            );
            loaded
                .warnings
                .iter()
                .chain(loaded.apps.values().flat_map(|app| app.warnings.iter()))
                .filter_map(|w| tail(&crate::diag::visible(w)))
                .collect()
        };
        let cases = [
            ("gpuu", "true", "unknown key `gpuu` — sbx does not know"),
            (
                "limits.memory_maxx",
                "\"1G\"",
                "unknown key `memory_maxx` under `[limits]`",
            ),
            (
                "secret.defaults.typo",
                "1",
                "unknown key `typo` under `[secret.defaults]`",
            ),
            ("proc.mdoe", "enforce", "unknown key `mdoe` in `[proc]`"),
            ("notify.typo", "1", "unknown key `typo` in `[notify]`"),
            ("task.t.cmdd", "x", "unknown key `cmdd` under `[task.t]`"),
            (
                "app.my.cmdd",
                "z",
                "[app.my]: ignoring unknown key `cmdd` — sbx does not know",
            ),
            (
                "app.my.notify.typo",
                "1",
                "[app.my]: ignoring unknown key `typo` in `[notify]`",
            ),
            (
                "app.my.task.at.cmdd",
                "x",
                "[app.my]: ignoring unknown key `cmdd` under `[task.at]`",
            ),
            (
                "app.my.proc.mdoe",
                "enforce",
                "[app.my]: ignoring unknown key `mdoe` in `[proc]`",
            ),
            (
                "binds",
                r#"[{ path = "/usr", mod = "rw" }]"#,
                "unknown key `mod` under the `binds` entry `/usr`",
            ),
            (
                r#"deb."d.e".typo"#,
                "1",
                r#"ignoring unknown key `typo` under `[deb."d.e"]`"#,
            ),
            (
                "open.web.typo",
                "1",
                "ignoring unknown key `typo` under `[open.web]`",
            ),
            (
                "service.s.enable.typo",
                "1",
                "unknown key `typo` under `[service.s.enable]`",
            ),
            (
                "secret.defaults.sops.typo",
                "1",
                "unknown key `typo` under `[secret.defaults.sops]`",
            ),
            (
                "task.t.params.x.typo",
                "1",
                "unknown key `typo` under `[task.t.params.x]`",
            ),
            (
                "app.my.open.web.typo",
                "1",
                "[app.my]: ignoring unknown key `typo` under `[open.web]`",
            ),
            (
                "network.alow",
                "x",
                "ignoring unknown key `alow` under `[network]`",
            ),
            (
                r#"network.reserve."e.example".byy"#,
                "1",
                r#"unknown key `byy` under `[network.reserve."e.example"]`"#,
            ),
            ("broker.b.typo", "1", "unknown key `typo` in `[broker.b]`"),
            (
                "plugin.x.typo",
                "1",
                "unknown key `typo` under `[plugin.x]` — the table supplies `env` and `programs`",
            ),
            ("apps.netwrok", "x", "unknown key `netwrok` under `[apps]`"),
            (
                "apps.network.mode",
                "allow",
                "ignoring `mode` under `[apps.network]`",
            ),
            (
                "app.my.network.alow",
                "x",
                "[app.my]: ignoring unknown key `alow` under `[network]`",
            ),
            (
                "app.my.contract.typo",
                "1",
                "ignoring `contract` — unknown key `typo`",
            ),
            (
                "app.my.contract.toml_key",
                "a.b",
                "ignoring `contract` — it names no `arg`",
            ),
        ];
        let of_an_entry = [
            r#"deb."d.e".typo"#,
            "open.web.typo",
            "service.s.enable.typo",
            "secret.defaults.sops.typo",
            "task.t.params.x.typo",
            "app.my.open.web.typo",
        ];
        for (key, value, note) in cases {
            let p = doc_at(tmp.path(), base);
            let written = set(&p, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(written.notes.len(), 1, "{key}: {:?}", written.notes);
            assert!(
                written.notes[0].contains(note),
                "{key}: {:?}",
                written.notes
            );
            let file = crate::diag::visible_path(&p);
            assert!(
                written.notes[0].starts_with(&file),
                "{key}: {:?}",
                written.notes
            );
            // A key of an entry the file held is ignored whole; a bind is mounted without the key
            // its table misspells.
            if key == "binds" || of_an_entry.contains(&key) {
                assert_eq!(written.ignored, key != "binds", "{key}");
            }
            // The note is the one the load of the written file prints, a trusted project's.
            // It is the one warning that names the key.
            let said = said_by_load(&p);
            assert!(
                said.contains(&tail(&written.notes[0]).unwrap()),
                "{key}: {:?} not among {said:?}",
                written.notes
            );
            let cited = format!("`{}`", note.split('`').nth(1).unwrap());
            let naming: Vec<_> = said.iter().filter(|w| w.contains(&cited)).collect();
            assert_eq!(naming.len(), 1, "{key}: {naming:?}");
            // The key the file now holds is not named again by the next write.
            let again = set(&p, "gpu", "true").unwrap();
            assert!(again.notes.is_empty(), "{key}: {:?}", again.notes);
        }
        // Under a posture that carries no rules the loader names the whole `reserve` table as
        // inert, not its keys one by one, and neither does the write.
        let p = doc_at(
            tmp.path(),
            "[network]\nmode = \"none\"\n[network.reserve.\"e.example\"]\nby = [\"/usr/bin/x\"]\n",
        );
        let written = set(&p, r#"network.reserve."e.example".byy"#, "1").unwrap();
        assert!(written.notes.is_empty(), "{:?}", written.notes);
        // A table that writes no `mode` of its own is read key by key, as the loader reads it.
        let p = doc_at(
            tmp.path(),
            "[network.reserve.\"e.example\"]\nby = [\"/usr/bin/x\"]\n",
        );
        let written = set(&p, r#"network.reserve."e.example".byy"#, "1").unwrap();
        assert_eq!(written.notes.len(), 1, "{:?}", written.notes);
        assert!(
            said_by_load(&p).contains(&tail(&written.notes[0]).unwrap()),
            "{:?}",
            written.notes
        );
        // A key is cited the way `diag::visible` writes it and a broker's or a plugin's name the way
        // TOML quotes it, so one that carries a line break starts no line of its own, in the note or
        // in the load's warning.
        let forged = "a\nsbx: note: forged";
        let drives_nothing = |note: &str| {
            (note.contains(r"a\x0asbx: note: forged")
                || note.contains(r#"."a\nsbx: note: forged"]"#))
                && !note
                    .chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c))
        };
        for key in [
            format!("apps.\"{forged}\""),
            format!("apps.network.\"{forged}\""),
            format!("network.\"{forged}\""),
            format!("broker.\"{forged}\".typo"),
            format!("broker.b.\"{forged}\""),
            format!("plugin.\"{forged}\".typo"),
            format!("plugin.x.\"{forged}\""),
            format!("proc.\"{forged}\""),
            format!("notify.\"{forged}\""),
            format!("limits.\"{forged}\""),
            format!("task.t.\"{forged}\""),
            format!("app.my.\"{forged}\""),
            format!("app.my.contract.\"{forged}\""),
        ] {
            let p = doc_at(tmp.path(), base);
            let written = set(&p, &key, "1").unwrap_or_else(|e| panic!("{key:?}: {e}"));
            assert_eq!(written.notes.len(), 1, "{key:?}: {:?}", written.notes);
            assert!(
                drives_nothing(&written.notes[0]),
                "{key:?}: {:?}",
                written.notes
            );
            assert!(
                said_by_load(&p).contains(&tail(&written.notes[0]).unwrap()),
                "{key:?}: {:?}",
                written.notes
            );
        }
        // An operation under such a name is refused at the write, and named as refused in the note
        // of the edit that leaves it there.
        let p = doc_at(tmp.path(), base);
        let refused = set(&p, &format!("task.\"{forged}\".cmdd"), "1").unwrap_err();
        assert!(drives_nothing(&refused.to_string()), "{refused}");
        let edited = format!("{base}[task.\"{}\"]\ncmdd = 1\n", forged.escape_default());
        let notes = edit_notes(&p, base, edited.as_bytes(), &mut Vec::new());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(drives_nothing(&notes[0]), "{notes:?}");
        // An app under a name the loader refuses is dropped whole: the app is named once and its
        // keys are not, by the load and by the note of the edit that leaves it there.
        for name in [forged, "a b"] {
            let edited = format!(
                "{base}[app.\"{}\"]\ncmdd = 1\ncontract.typo = 1\n",
                name.escape_default()
            );
            let p = doc_at(tmp.path(), &edited);
            let notes = edit_notes(&p, base, edited.as_bytes(), &mut Vec::new());
            assert_eq!(notes.len(), 1, "{name:?}: {notes:?}");
            assert!(
                notes[0].contains("ignoring app `a")
                    && notes[0].starts_with(&crate::diag::visible_path(&p))
                    && !notes[0].contains("cmdd")
                    && !notes[0].contains(char::is_control),
                "{name:?}: {notes:?}"
            );
            let said = said_by_load(&p);
            let naming: Vec<_> = said
                .iter()
                .filter(|w| w.contains("app `a") || w.contains("cmdd"))
                .collect();
            assert_eq!(naming, [&tail(&notes[0]).unwrap()], "{name:?}");
        }
        // A bundle's and a group's notes are their files' own, written out the same way.
        for (dir, body) in [
            ("bundles", "allow = [\"a.test\"]\n"),
            ("net-groups", "entries = [\"a.test\"]\n"),
        ] {
            let p = tmp.path().join("sbx").join(dir).join("b.toml");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            let written =
                set(&p, &format!("\"{forged}\""), "1").unwrap_or_else(|e| panic!("{dir}: {e}"));
            assert_eq!(written.notes.len(), 1, "{dir}: {:?}", written.notes);
            assert!(
                drives_nothing(&written.notes[0]),
                "{dir}: {:?}",
                written.notes
            );
        }
        // A file that did not read before the write had no load to name its keys, so each is new to
        // the write that repairs it, the one a project spelled to forge a line included.
        let p = doc_at(
            tmp.path(),
            "gpu = 5\n[proc]\n\"a\\nsbx: note: forged\" = 1\n",
        );
        let written = set(&p, "gpu", "true").unwrap();
        assert!(
            written.notes.len() == 1 && drives_nothing(&written.notes[0]),
            "{:?}",
            written.notes
        );
        let global = tmp.path().join("sbx/sbx.toml");
        let written = set(&global, "apps.netwrok", "x").unwrap();
        let raw = super::super::schema::parse(&std::fs::read(&global).unwrap()).unwrap();
        let loaded = super::super::resolve(raw, None, &crate::plugins::PluginRegistry::default());
        assert_eq!(written.notes.len(), 1, "{:?}", written.notes);
        assert!(
            written.notes[0]
                .contains("ignoring `[apps]` — it is read from a project's config only")
                && loaded
                    .warnings
                    .iter()
                    .any(|w| tail(w) == tail(&written.notes[0])),
            "{:?} {:?}",
            written.notes,
            loaded.warnings
        );
        // The global config is told by the directory its path resolves to and by its own name, as
        // the trust verb tells it: another spelling of it is the global config, and another file
        // beside it is a layer like any other. The earlier write's guard is released first: a unit
        // test roots the guard in the directory as spelled, and two spellings of it would each open
        // the guard of the one file and wait on each other.
        drop(written);
        std::fs::remove_file(&global).unwrap();
        let spelled = tmp.path().join("sbx/../sbx/sbx.toml");
        let written = set(&spelled, "apps.netwrok", "x").unwrap();
        assert!(
            written.notes.len() == 1
                && written.notes[0].contains("ignoring `[apps]` — it is read from a project's"),
            "{:?}",
            written.notes
        );
        let beside = tmp.path().join("sbx/other.toml");
        let written = set(&beside, "apps.netwrok", "x").unwrap();
        assert!(
            written.notes.len() == 1
                && written.notes[0].contains("ignoring unknown key `netwrok` under `[apps]`"),
            "{:?}",
            written.notes
        );
        let p = doc_at(tmp.path(), "");
        let added = add(&p, "gpuu", "x").unwrap();
        assert!(added.outcome);
        assert_eq!(added.notes.len(), 1, "{:?}", added.notes);
        assert!(
            added.notes[0].contains("unknown key `gpuu`"),
            "{:?}",
            added.notes
        );
        let p = doc_at(tmp.path(), "");
        assert!(set(&p, "gpu", "true").unwrap().notes.is_empty());
        assert!(add(&p, "binds", "/srv").unwrap().notes.is_empty());
    }

    /// A bundle file's egress lists and a group file's entries are held to the rule the load reads
    /// them by, as the `[network]` table's are; the same text read as a layer, where those keys
    /// mean nothing, is not. A file already carrying a refused entry may lose it, and any other
    /// edit is refused naming it.
    #[test]
    fn a_bundle_or_group_entry_is_held_to_the_rule_the_load_reads_it_by() {
        let gate = |before: &str, text: &str, shape: ConfigShape| {
            validate_layer(before, &text.parse().unwrap(), shape)
        };
        for (text, shape, needle) in [
            ("allow = [\"bad!!!\"]\n", ConfigShape::Bundle, "bad!!!"),
            ("deny = [\"bad!!!\"]\n", ConfigShape::Bundle, "bad!!!"),
            ("mute = [\"bad!!!\"]\n", ConfigShape::Bundle, "bad!!!"),
            (
                "allow = [\"*\"]\n",
                ConfigShape::Bundle,
                "as an allow entry",
            ),
            ("deny = [\"*\"]\n", ConfigShape::Bundle, "as a deny entry"),
            ("mute = [\"*\"]\n", ConfigShape::Bundle, "as a mute entry"),
            (
                "shared_credential = [[\"only.test\"]]\n",
                ConfigShape::Bundle,
                "only.test",
            ),
            ("entries = [\"bad!!!\"]\n", ConfigShape::Group, "bad!!!"),
            (
                "entries = [\"@other\"]\n",
                ConfigShape::Group,
                "nested reference",
            ),
        ] {
            let err = gate("", text, shape).expect_err(text);
            assert!(err.contains(needle), "{shape:?}: {text}: {err}");
        }
        for (text, shape) in [
            (
                "allow = [\"@g\", \"a.test\"]\ndeny = [\"b.test\"]\nmute = [\"c.test\"]\n\
                 shared_credential = [[\"a.test\", \"d.test\"]]\n",
                ConfigShape::Bundle,
            ),
            ("entries = [\"a.test\", \"*.b.test\"]\n", ConfigShape::Group),
            ("entries = [\"bad!!!\"]\n", ConfigShape::Layer),
        ] {
            assert!(gate("", text, shape).is_ok(), "{shape:?}: {text}");
        }
        let held = "allow = [\"bad!!!\", \"a.test\"]\n";
        assert!(gate(held, "allow = [\"a.test\"]\n", ConfigShape::Bundle).is_ok());
        let err = gate(
            held,
            "allow = [\"bad!!!\", \"a.test\", \"b.test\"]\n",
            ConfigShape::Bundle,
        )
        .unwrap_err();
        assert!(err.contains("bad!!!"), "{err}");
        // Each refusal quotes the entry, which a file someone else wrote chose, so a line break or
        // a reordering character in it is written out rather than printed.
        for (text, shape) in [
            ("allow = [\"a\\nsbx: note: forged\"]\n", ConfigShape::Bundle),
            (
                "shared_credential = [[\"a\\nsbx: note: forged\"]]\n",
                ConfigShape::Bundle,
            ),
            (
                "entries = [\"a\\u202E\\nsbx: note: forged\"]\n",
                ConfigShape::Group,
            ),
            (
                "entries = [\"@a\\u202E\\nsbx: note: forged\"]\n",
                ConfigShape::Group,
            ),
        ] {
            let err = gate("", text, shape).expect_err(text);
            assert!(
                !err.chars()
                    .any(|c| c.is_control() || crate::diag::reorders(c)),
                "{text}: {err:?}"
            );
        }
    }

    /// Each field of a task the loader drops the whole task over is refused at the write, whatever
    /// file holds the task, and the file is left as it was. What one field owes another is not: a
    /// task is written one key at a time, in any order that names a parameter by its bound.
    #[test]
    fn a_task_field_the_load_drops_the_task_over_is_refused_at_the_write() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", home.join("data"));
        let layer = home.path().join(".sbx.toml");
        let files = [
            (layer.clone(), "task"),
            (layer.clone(), "app.a.task"),
            (home.path().join("sbx/apps/p.toml"), "task"),
            (home.path().join("sbx/bundles/b.toml"), "task"),
        ];
        let write = |at: &Path, verb: &str, key: &str, value: &str| match verb {
            "add" => add(at, key, value).map(|_| ()),
            _ => set(at, key, value).map(|_| ()),
        };
        for (verb, field, value, says) in [
            ("add", "t.network", "bad!!!", "`network` entry `bad!!!`"),
            ("add", "t.env_allow", "A B", "`A B` contains"),
            ("add", "t.env_allow", "LD_PRELOAD", "`LD_PRELOAD`"),
            ("add", "t.env_allow", "MISE_X", "a caller may not set it"),
            ("add", "t.env_allow", "HELD", "also fixed in `env`"),
            ("set", "t.env.\"A B\"", "1", "`A B` contains"),
            ("set", "t.env.NUL", "a\0b", "`NUL` contains a NUL byte"),
            ("add", "t.packages", "nix:jq", "takes `mise:` entries only"),
            ("add", "t.unmask", "../x", "`unmask` entry `../x`"),
            ("set", "t.cmd", "[\" \"]", "`cmd[0]` is blank"),
            ("set", "t.cmd", "[\"{x}\"]", "never caller-supplied"),
            (
                "set",
                "t.cmd",
                "[\"a\", \"\\u0000\"]",
                "`cmd[1]` contains a NUL",
            ),
            ("set", "t.allow", "[\"x\"]", "`allow` is not a task control"),
            ("set", "t.deny", "[\"x\"]", "`deny` is not a task control"),
            ("set", "t.params.x.match", "[", "invalid `match` regex"),
            ("set", "t.params.\"a b\".match", "y", "parameter name `a b`"),
            (
                "set",
                "t.params.x.default",
                "y",
                "parameter `x` is unbounded",
            ),
            ("set", "\"-t\".description", "y", "begins with `-`"),
            ("set", "t.params.out.match", "y", "`out` is reserved"),
            (
                "set",
                "t.secret.HELD",
                "env://T",
                "`HELD` is both a credential",
            ),
            ("set", "t.env.CRED", "1", "`CRED` is both a credential"),
            ("add", "t.env_allow", "CRED", "`CRED` is both a credential"),
        ] {
            for (at, table) in &files {
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                let head = if at.ends_with("p.toml") {
                    "cmd = \"x\"\n"
                } else {
                    ""
                };
                let text = format!(
                    "{head}[{table}.t]\ncmd = [\"true\"]\n[{table}.t.env]\nHELD = \"1\"\n\
                     [{table}.t.secret]\nCRED = \"env://T\"\n"
                );
                std::fs::write(at, &text).unwrap();
                let key = format!("{table}.{field}");
                let said = match write(at, verb, &key, value) {
                    Err(e) => e.to_string(),
                    Ok(()) => panic!("{verb} {key} {value:?} was written to {}", at.display()),
                };
                assert!(
                    said.contains(says) && said.contains(TASK_VALUE_DROPPED),
                    "{verb} {key} {value:?}: {said}"
                );
                assert_eq!(std::fs::read_to_string(at).unwrap(), text, "{verb} {key}");
            }
        }
        // Written key by key, its command last: each write stands on its own.
        let fresh = doc_at(home.path(), "");
        for (verb, field, value) in [
            ("set", "params.x.match", "[a-z]+"),
            ("set", "params.x.default", "y"),
            ("set", "env.A", "1"),
            ("add", "env_allow", "B"),
            ("set", "inject.\"api.test\".from", "env://T"),
            ("set", "inject.\"api.test\".header", "X-T"),
            ("set", "inject.\"api.test\".type", "raw"),
            ("add", "network", "api.test"),
            ("add", "packages", "mise:jq"),
            ("set", "cmd", "[\"echo\", \"{x}\"]"),
        ] {
            write(&fresh, verb, &format!("task.n.{field}"), value)
                .unwrap_or_else(|e| panic!("{verb} {field}: {e}"));
        }
        let text = std::fs::read_to_string(&fresh).unwrap();
        let trusted = crate::trust::TrustState::Trusted;
        let read = super::super::load_as(home.path(), text.as_bytes(), trusted).unwrap();
        assert!(read.warnings.is_empty(), "{:?}", read.warnings);
        assert_eq!(read.tasks.len(), 1, "the operation is whole: {text}");
        // One kind of bound cannot stand beside the other, nor a parameter without either, so the
        // parameter goes out first and the new bound is written on its own.
        let bounds = "[task.t]\ncmd = [\"true\"]\n[task.t.params.x]\nmatch = \"y\"\n";
        let at = doc_at(home.path(), bounds);
        let (param, choices) = ("task.t.params.x", "task.t.params.x.enum");
        assert!(set(&at, choices, "[\"y\"]").is_err());
        assert!(unset(&at, "task.t.params.x.match").is_err());
        assert_eq!(std::fs::read_to_string(&at).unwrap(), bounds);
        assert!(unset(&at, param).unwrap().outcome);
        set(&at, choices, "[\"y\"]").expect(choices);
    }

    /// A write that names a group no file defines in an `allow` or a `mute` list is kept, since the
    /// group may be written after it, and says so with the load's own warning: by `set`, `add`, an
    /// edit and the verbs that write one rule, wherever a list is read. It is said of the
    /// reference the write brings, not again at the next write, and not where no rule is read: a
    /// posture that has none, or a table the load ignores.
    #[test]
    fn a_write_that_names_a_group_no_file_defines_says_so() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        for dir in ["apps", "bundles", "net-groups"] {
            std::fs::create_dir_all(sbx.join(dir)).unwrap();
        }
        for (name, entries) in [
            ("known", "[\"a.example\"]"),
            ("short", "[\"b.test\", \"*\"]"),
        ] {
            let group = sbx.join(format!("net-groups/{name}.toml"));
            std::fs::write(group, format!("entries = {entries}\n")).unwrap();
        }
        let (layer, global) = (home.path().join(".sbx.toml"), sbx.join("sbx.toml"));
        let (profile, bundle) = (sbx.join("apps/p.toml"), sbx.join("bundles/b.toml"));
        let shown = crate::diag::visible_path;
        let net = "[network]\nmode = \"deny\"\n";
        let inline = "[app.a]\ncmd = \"x\"\n[app.a.network]\nmode = \"deny\"\n".to_string();
        let of_app = super::super::apps::app_source(&shown(&layer), "a");
        let shared = format!("{} [apps.network]", shown(&layer));
        // Each place a list is read from, with the app the rule verbs are given, when one of them
        // writes there.
        let places = [
            (
                &layer,
                "network.",
                net.to_string(),
                shown(&layer),
                Some(None),
            ),
            (
                &global,
                "network.",
                net.to_string(),
                shown(&global),
                Some(None),
            ),
            (&layer, "app.a.network.", inline, of_app, Some(Some("a"))),
            (&layer, "apps.network.", String::new(), shared, None),
            (
                &profile,
                "network.",
                format!("cmd = \"x\"\n{net}"),
                shown(&profile),
                Some(None),
            ),
            (&bundle, "", String::new(), "bundle `b`".to_string(), None),
        ];
        for (path, at, head, label) in places.iter().map(|(p, a, h, l, _)| (*p, *a, h, l)) {
            for (list, lost) in [("allow", "allowed"), ("mute", "muted")] {
                let says = |notes: &[String], groups: &[&str]| {
                    assert_eq!(notes.len(), groups.len(), "{label} {list}: {notes:?}");
                    for (note, group) in notes.iter().zip(groups) {
                        let wanted =
                            format!("{label}: {list} references undefined group `@{group}` — ");
                        assert!(note.starts_with(&wanted), "{wanted}: {notes:?}");
                        assert!(
                            note.contains(&format!("nothing is {lost} for it")),
                            "{note}"
                        );
                    }
                };
                let key = format!("{at}{list}");
                std::fs::write(path, head).unwrap();
                says(
                    &set(path, &key, "[\"a.test\", \"@known\"]").unwrap().notes,
                    &[],
                );
                // A group one of whose entries is left out is named by its own file.
                says(&set(path, &key, "[\"@short\"]").unwrap().notes, &[]);
                let wrote = set(path, &key, "[\"a.test\", \"@ghost\"]").unwrap();
                says(&wrote.notes, &["ghost"]);
                assert!(!wrote.ignored, "{label}");
                let wrote = set(path, &key, "[\"a.test\", \"@ghost\", \"@gone\"]").unwrap();
                says(&wrote.notes, &["gone"]);
                says(
                    &set(path, &format!("{at}{list}"), "[\"@ghost\"]")
                        .unwrap()
                        .notes,
                    &[],
                );
                let text = std::fs::read_to_string(path).unwrap();
                let edited = edit_notes(path, head, text.as_bytes(), &mut Vec::new());
                says(&edited, &["ghost"]);
                let again = edit_notes(path, &text, text.as_bytes(), &mut Vec::new());
                says(&again, &[]);
                // The import of a bundle or a profile names the missing groups itself.
                if path == &profile || path == &bundle {
                    let import = import_notes(path, text.as_bytes(), &mut Vec::new());
                    says(&import, &[]);
                }
            }
        }
        for (path, _, head, label, app) in &places {
            let Some(app) = app else { continue };
            std::fs::write(path, head).unwrap();
            for (list, name) in [(EgressList::Allow, "allow"), (EgressList::Mute, "mute")] {
                let write = |rule| {
                    let wrote = add_egress_rule(path, *app, list, rule, Inherited::Nothing);
                    wrote.unwrap().notes
                };
                let wanted = format!("{label}: {name} references undefined group `@ghost` — ");
                let notes = write("@ghost");
                assert!(
                    notes.len() == 1 && notes[0].starts_with(&wanted),
                    "{notes:?}"
                );
                for rule in ["@ghost", "@known", "a.test"] {
                    assert_eq!(write(rule), [""; 0], "{label}: {rule}");
                }
            }
        }

        // No rule is read under a posture with no proxy, so the write that gives it one says what
        // the list then loses.
        for (path, at) in [(&layer, "network"), (&layer, "app.a.network")] {
            for posture in ["none", "shared"] {
                let held = format!("[{at}]\nmode = \"{posture}\"\nallow = [\"@ghost\"]\n");
                let notes = edit_notes(path, "", held.as_bytes(), &mut Vec::new());
                assert!(!notes.iter().any(|n| n.contains("@ghost")), "{notes:?}");
                std::fs::write(path, &held).unwrap();
                let opened = set(path, &format!("{at}.mode"), "deny").unwrap().notes;
                assert!(opened.iter().any(|n| n.contains("`@ghost`")), "{opened:?}");
            }
        }
        // The load reads neither table of the global config.
        for table in ["app.a.network", "apps.network"] {
            let held = format!("[{table}]\nallow = [\"@ghost\"]\n");
            let notes = edit_notes(&global, "", held.as_bytes(), &mut Vec::new());
            assert!(!notes.iter().any(|n| n.contains("@ghost")), "{notes:?}");
        }
        let held = "[app.\"a/b\".network]\nallow = [\"@ghost\"]\n";
        let notes = edit_notes(&layer, "", held.as_bytes(), &mut Vec::new());
        assert!(!notes.iter().any(|n| n.contains("@ghost")), "{notes:?}");
    }

    /// A write that lets a task run an interpreter says so with the load's own warning, for that
    /// interpreter alone, and stays one the load reads; so does the write that completes a task
    /// listing one, an edit and an import. A write that leaves the lists as they were says nothing,
    /// nor does one of an app the load ignores.
    #[test]
    fn a_write_that_lets_a_task_run_an_interpreter_says_so() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = home.path().join(".sbx.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        let bundle = home.path().join("sbx/bundles/b.toml");
        let shown = crate::diag::visible_path;
        let places = [
            (&layer, "task", "", shown(&layer)),
            (
                &layer,
                "app.a.task",
                "[app.a]\ncmd = \"x\"\n",
                super::super::apps::app_source(&shown(&layer), "a"),
            ),
            (&profile, "task", "cmd = \"x\"\n", shown(&profile)),
            (&bundle, "task", "", "bundle `b`".to_string()),
        ];
        for (path, at, head, label) in places {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let says = |notes: &[String], lists: &[&str]| {
                assert_eq!(notes.len(), lists.len(), "{label}: {notes:?}");
                for (note, list) in notes.iter().zip(lists) {
                    let wanted = format!("{label}: task `t`: {list} — an interpreter concedes");
                    assert!(note.starts_with(&wanted), "{wanted}: {notes:?}");
                }
            };
            let text = format!("{head}[{at}.t]\ncmd = [\"make\"]\nspawn = [\"ls\", \"bash\"]\n");
            std::fs::write(path, &text).unwrap();
            let key = format!("{at}.t.spawn");
            let added = add(path, &key, "zsh").unwrap();
            says(&added.notes, &["`spawn` lists `zsh`"]);
            assert!(!added.ignored, "{label}");
            let timeout = set(path, &format!("{at}.t.timeout"), "1m").unwrap();
            says(&timeout.notes, &[]);
            let node = format!("{at}.t.exec.ls.spawn");
            let node = set(path, &node, "[\"perl\"]").unwrap();
            says(&node.notes, &["`[exec.ls]`'s `spawn` lists `perl`"]);
            assert!(!node.ignored, "{label}");
            says(&remove(path, &key, "bash").unwrap().notes, &[]);

            // A task the load leaves out may run nothing: the write that completes it says so.
            std::fs::write(path, format!("{head}[{at}.t]\nspawn = [\"bash\"]\n")).unwrap();
            let complete = set(path, &format!("{at}.t.cmd"), "[\"make\"]").unwrap();
            says(&complete.notes, &["`spawn` lists `bash`"]);

            let edited = edit_notes(path, head, text.as_bytes(), &mut Vec::new());
            says(&edited, &["`spawn` lists `bash`"]);
            if path != &layer {
                says(
                    &import_notes(path, text.as_bytes(), &mut Vec::new()),
                    &["`spawn` lists `bash`"],
                );
            }
        }

        // An app the load ignores runs no task: one of the global config, or with no name an app
        // can carry.
        for (path, app) in [
            (home.path().join("sbx/sbx.toml"), "a"),
            (layer.clone(), "\"a/b\""),
        ] {
            let text = format!(
                "[app.{app}]\ncmd = \"x\"\n\
                 [app.{app}.task.t]\ncmd = [\"make\"]\nspawn = [\"bash\"]\n"
            );
            let notes = edit_notes(&path, "", text.as_bytes(), &mut Vec::new());
            assert!(
                !notes.is_empty(),
                "{app}: the app itself is named as ignored"
            );
            assert!(
                !notes
                    .iter()
                    .any(|note| note.contains("an interpreter concedes")),
                "{app}: {notes:?}"
            );
        }
    }

    /// A write that leaves a task one of whose fields owes another something is taken, and says
    /// with the load's own warning that the load leaves the task out: a `cmd` at all, a placeholder
    /// and the parameter it names, `{out}` and `output`, an `inject` and a `network` that reaches
    /// its host. So does a removal, and an edit. The write that settles it says nothing, nor does
    /// one that leaves it as it was, and a table the load ignores whole has no task to speak of.
    #[test]
    fn a_write_says_what_a_task_is_left_out_for() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", home.join("data"));
        let layer = home.path().join(".sbx.toml");
        let global = home.path().join("sbx/sbx.toml");
        let file = crate::diag::visible_path(&layer);
        let profile = home.path().join("sbx/apps/p.toml");
        let places = [
            (layer.clone(), "task", "", file.clone()),
            (
                layer.clone(),
                "app.a.task",
                "",
                super::super::apps::app_source(&file, "a"),
            ),
            (
                global.clone(),
                "task",
                "",
                crate::diag::visible_path(&global),
            ),
            (
                profile.clone(),
                "task",
                "cmd = \"x\"\n",
                crate::diag::visible_path(&profile),
            ),
            (
                home.path().join("sbx/bundles/b.toml"),
                "task",
                "",
                super::super::load::bundle_source("b"),
            ),
        ];
        let (sh, uses) = ("cmd = [\"sh\"]\n", "cmd = [\"sh\", \"{p}\"]\n");
        let param = "params.p = \"y\"\n";
        let inject =
            "inject.\"api.test\" = { from = \"env://T\", header = \"X-A\", type = \"raw\" }\n";
        let (bound, whole) = (format!("{sh}{param}"), format!("{uses}{param}"));
        let injects = format!("{sh}{inject}");
        let elsewhere = format!("{injects}network = [\"b.test\"]\n");
        let hollow = format!("{sh}inject.\"api.test\" = []\n");
        for (body, verb, field, value, owes) in [
            ("", "set", "description", "d", "set `cmd`"),
            (
                sh,
                "set",
                "params.p.match",
                "y",
                "parameter `p` is declared but never used",
            ),
            (
                sh,
                "set",
                "cmd",
                "[\"sh\", \"{p}\"]",
                "`cmd` uses `{p}`, which is not",
            ),
            (
                sh,
                "set",
                "cmd",
                "[\"sh\", \"{out}\"]",
                "declares no `output`",
            ),
            (
                sh,
                "set",
                "cmd",
                "[\"sh\", \"{a\\nsbx: note: forged}\"]",
                "which cannot name a parameter",
            ),
            (
                sh,
                "set",
                "inject.\"api.test\".from",
                "env://T",
                "needs `network` reaching that host",
            ),
            (
                &injects,
                "add",
                "network",
                "b.test",
                "`inject` names api.test",
            ),
            (&whole, "unset", "cmd", "", "set `cmd`"),
            (
                &whole,
                "unset",
                "params.p",
                "",
                "`cmd` uses `{p}`, which is not",
            ),
            (
                &whole,
                "unset",
                "params",
                "",
                "`cmd` uses `{p}`, which is not",
            ),
            (uses, "set", "params.p.match", "y", ""),
            (&bound, "set", "cmd", "[\"sh\", \"{p}\"]", ""),
            (&injects, "add", "network", "api.test", ""),
            (&elsewhere, "add", "network", "api.test", ""),
            (&whole, "set", "description", "d", ""),
            (&hollow, "set", "description", "d", ""),
            (uses, "set", "description", "d", ""),
        ] {
            for (path, table, head, label) in &places {
                let held = match body {
                    "" => head.to_string(),
                    body => format!("{head}[{table}.t]\n{body}"),
                };
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, &held).unwrap();
                let key = format!("{table}.t.{field}");
                let at = format!("{verb} {key} {value:?} over {held:?}");
                let (notes, ignored) = match verb {
                    "set" => set(path, &key, value).map(|w| (w.notes, w.ignored)),
                    "add" => add(path, &key, value).map(|w| (w.notes, w.ignored)),
                    _ => unset(path, &key).map(|w| (w.notes, w.ignored)),
                }
                .unwrap_or_else(|e| panic!("{at}: {e}"));
                let now = std::fs::read_to_string(path).unwrap();
                assert!(!ignored, "{at}: {notes:?}");
                if owes.is_empty() {
                    assert!(notes.is_empty(), "{at}: {notes:?}");
                } else {
                    let led = format!("{label}: ignoring task `t` — ");
                    assert!(
                        notes.len() == 1 && notes[0].starts_with(&led) && notes[0].contains(owes),
                        "{at}: {notes:?}"
                    );
                    assert!(!notes[0].chars().any(char::is_control), "{at}: {notes:?}");
                    let edited = edit_notes(path, &held, now.as_bytes(), &mut Vec::new());
                    assert_eq!(edited, notes, "{at}");
                }
                if *path == layer && *table == "task" {
                    let trusted = crate::trust::TrustState::Trusted;
                    let read = super::super::load_as(home.path(), now.as_bytes(), trusted).unwrap();
                    let said: Vec<_> = read
                        .warnings
                        .iter()
                        .filter_map(|w| w.split_once("ignoring task `t` — "))
                        .map(|(_, why)| crate::diag::visible(why))
                        .collect();
                    if owes.is_empty() {
                        assert_eq!(said.is_empty(), body != uses || field != "description");
                    } else {
                        assert_eq!(said.len(), 1, "{at}: {:?}", read.warnings);
                        assert!(notes[0].ends_with(&said[0]), "{at}: {notes:?} / {said:?}");
                    }
                }
                // The next place is read without it: a load reads the global config too.
                std::fs::remove_file(path).unwrap();
            }
        }
        for (path, table) in [(&global, "app.a.task"), (&layer, "app.\"a b\".task")] {
            let text = format!("[{table}.t]\ndescription = \"d\"\n");
            let notes = edit_notes(path, "", text.as_bytes(), &mut Vec::new());
            assert!(
                !notes.iter().any(|n| n.contains("ignoring task")),
                "{notes:?}"
            );
        }
    }

    /// A file at fault in several places is repaired one key at a time, in any order: an edit that
    /// takes a fault out and brings none is written, and its note names what the file is still
    /// refused for, until the last. Any other edit stays refused, for the fault it brings when it
    /// brings one and for the file as it stands when it does not.
    #[test]
    fn a_file_at_fault_in_several_places_is_repaired_one_at_a_time() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = doc_at(home.path(), "");
        let bundle = home.path().join("sbx/bundles/b.toml");
        let group = home.path().join("sbx/net-groups/g.toml");
        let profile = home.path().join("sbx/apps/p.toml");
        for at in [&bundle, &group, &profile] {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        }
        let task = "[task.t]\ncmd = [\"sh\"]\n";
        let exec = "[task.t]\ncmd = [\"sh\"]\nspawn = [\"ls\", \"cat\"]\n\
                    [task.t.exec.ls]\nspawn = [\"tr\"]\ntypo = 1\n\
                    [task.t.exec.cat]\nspawn = [\"wc\"]\ntypa = 1\n";
        let secrets = "[secret.\"a.test\"]\nheader = \"X\"\ntype = \"raw\"\n\
                       [secret.\"b.test\"]\nheader = \"X\"\ntype = \"raw\"\n";
        type Edit = (&'static str, &'static str, &'static str);
        let rows: &[(&Path, String, &[Edit])] = &[
            (
                &layer,
                "[fs]\ndenny = [\"a\"]\nredonly = [\"b\"]\nscam = [\"c\"]\n".into(),
                &[
                    ("unset", "fs.denny", ""),
                    ("unset", "fs.redonly", ""),
                    ("unset", "fs.scam", ""),
                ],
            ),
            (
                &layer,
                format!(
                    "{task}stdout = \"a\"\nstderr = \"b\"\n\
                     timeout = \"c\"\nmax_output = \"d\"\n"
                ),
                &[
                    ("set", "task.t.stdout", "show"),
                    ("unset", "task.t.stderr", ""),
                    ("set", "task.t.timeout", "3s"),
                    ("unset", "task.t.max_output", ""),
                ],
            ),
            (
                &layer,
                exec.into(),
                &[
                    ("unset", "task.t.exec.ls.typo", ""),
                    ("unset", "task.t.exec.cat.typa", ""),
                ],
            ),
            (
                &layer,
                format!(
                    "{task}spawn = [\"*\", \"**\", \"l*\", \".\"]\nnetwork = [\"b1!!\", \"b2!!\"]\n\
                     packages = [\"nix:a\", \"nix:b\"]\nunmask = [\"../a\", \"../b\"]\n\
                     env_allow = [\"A B\", \"C D\"]\nenv = {{ \"E F\" = \"1\" }}\nallow = []\n\
                     [task.t.params]\nx = \"[\"\ny = \"[\"\n"
                ),
                &[
                    ("rm", "task.t.spawn", "*"),
                    ("rm", "task.t.spawn", "**"),
                    ("rm", "task.t.spawn", "l*"),
                    ("rm", "task.t.spawn", "."),
                    ("rm", "task.t.network", "b1!!"),
                    ("rm", "task.t.network", "b2!!"),
                    ("rm", "task.t.packages", "nix:a"),
                    ("rm", "task.t.packages", "nix:b"),
                    ("rm", "task.t.unmask", "../a"),
                    ("rm", "task.t.unmask", "../b"),
                    ("rm", "task.t.env_allow", "A B"),
                    ("rm", "task.t.env_allow", "C D"),
                    ("unset", "task.t.env.\"E F\"", ""),
                    ("unset", "task.t.allow", ""),
                    ("unset", "task.t.params.x", ""),
                    ("unset", "task.t.params.y", ""),
                ],
            ),
            (
                &layer,
                format!(
                    "[fs]\ndeny = [\"../a\"]\nreadonly = [\"../b\"]\nscan = [\"[\"]\n\
                     {secrets}"
                ),
                &[
                    ("rm", "fs.deny", "../a"),
                    ("rm", "fs.readonly", "../b"),
                    ("rm", "fs.scan", "["),
                    ("unset", "secret.\"a.test\"", ""),
                    ("set", "secret.\"b.test\".from", "env://B"),
                ],
            ),
            (
                &layer,
                "[network]\nmode = \"deny\"\nallow = [\"b1!!\", \"b4!!\"]\ndeny = [\"b2!!\"]\n\
                 mute = [\"b3!!\"]\n\
                 http2 = [\"re:a\", \"re:b\"]\n[proc]\nmode = \"enforce\"\nallow = [\"\"]\n\
                 [seccomp]\nallow = [\"zz\", \"yy\"]\n[devices]\nallow = [\"a\", \"b\"]\n"
                    .into(),
                &[
                    ("rm", "network.allow", "b1!!"),
                    ("rm", "network.allow", "b4!!"),
                    ("rm", "network.deny", "b2!!"),
                    ("rm", "network.mute", "b3!!"),
                    ("rm", "network.http2", "re:a"),
                    ("rm", "network.http2", "re:b"),
                    ("rm", "proc.allow", ""),
                    ("rm", "seccomp.allow", "zz"),
                    ("rm", "seccomp.allow", "yy"),
                    ("rm", "devices.allow", "a"),
                    ("rm", "devices.allow", "b"),
                ],
            ),
            (
                &layer,
                "binds = [\"/a:ro\", \"/b:rw\"]\ngui = \"zz\"\nnotify = \"zz\"\n\
                 [app.a]\ncmd = \"x\"\nhome_scope = \"zz\"\nbinds = [\"/c:ro\"]\n"
                    .into(),
                &[
                    ("rm", "binds", "/a:ro"),
                    ("rm", "binds", "/b:rw"),
                    ("unset", "gui", ""),
                    ("unset", "notify", ""),
                    ("unset", "app.a.home_scope", ""),
                    ("rm", "app.a.binds", "/c:ro"),
                ],
            ),
            (
                &layer,
                format!(
                    "{task}[task.t.secret.PG]\nencode = \"zz\"\nkey = \"a\"\n\
                     from = [\"b\", \"c\", \"env://C\"]\n\
                     [task.defaults]\ntimeout = \"a\"\nmax_output = \"b\"\n\
                     [secret.\"a.test\"]\nheader = \"X\"\ntype = \"raw\"\n\
                     from = [\"b\", \"c\", \"env://C\"]\n"
                ),
                &[
                    ("unset", "task.t.secret.PG.encode", ""),
                    ("unset", "task.t.secret.PG.key", ""),
                    ("rm", "task.t.secret.PG.from", "b"),
                    ("rm", "task.t.secret.PG.from", "c"),
                    ("set", "task.defaults.timeout", "3s"),
                    ("unset", "task.defaults.max_output", ""),
                    ("rm", "secret.\"a.test\".from", "b"),
                    ("rm", "secret.\"a.test\".from", "c"),
                ],
            ),
            (
                &layer,
                "forward = [\"a\", \"b\"]\naccepts_fresh_releases = [\"\", \"a b\"]\n\
                 [ssh_agent]\nallow = [\"*\", \"SHA256:x\"]\n[limits]\n\
                 memory_max = \"zz\"\ntasks_max = \"yy\"\n\
                 [fs]\nscan = [\"[\", \"(\"]\nscan_max_kb = 0\n"
                    .into(),
                &[
                    ("rm", "forward", "a"),
                    ("rm", "forward", "b"),
                    ("rm", "accepts_fresh_releases", ""),
                    ("rm", "accepts_fresh_releases", "a b"),
                    ("rm", "ssh_agent.allow", "*"),
                    ("rm", "ssh_agent.allow", "SHA256:x"),
                    ("unset", "limits.memory_max", ""),
                    ("unset", "limits.tasks_max", ""),
                    ("rm", "fs.scan", "["),
                    ("rm", "fs.scan", "("),
                    ("unset", "fs.scan_max_kb", ""),
                ],
            ),
            (
                &layer,
                "[task.t]\ncmd = [\"sh\"]\nspawn = [\"ls\"]\nallow = []\ndeny = []\n\
                 env = { A = \"1\", B = \"1\", S = \"1\", U = \"1\" }\n\
                 env_allow = [\"A\", \"B\"]\nmax_output = \"d\"\n\
                 [task.t.exec.a]\nspawn = [\"tr\"]\n[task.t.exec.b]\nspawn = [\"wc\"]\n\
                 [task.t.secret]\nS = \"env://S\"\nU = { from = [] }\n"
                    .into(),
                &[
                    ("unset", "task.t.exec.a", ""),
                    ("unset", "task.t.exec.b", ""),
                    ("unset", "task.t.allow", ""),
                    ("unset", "task.t.deny", ""),
                    ("rm", "task.t.env_allow", "A"),
                    ("rm", "task.t.env_allow", "B"),
                    ("unset", "task.t.env.S", ""),
                    ("unset", "task.t.env.U", ""),
                    ("set", "task.t.max_output", "1024"),
                    ("add", "task.t.secret.U.from", "env://U"),
                ],
            ),
            (
                &layer,
                "[fs]\ndeny = [\"../a\"]\nscan_max_kb = 0\ndenny = []\n".into(),
                &[
                    ("set", "fs.deny", "[\".env\"]"),
                    ("set", "fs.scan_max_kb", "5"),
                    ("unset", "fs.denny", ""),
                ],
            ),
            (
                &bundle,
                "allow = [\"b1!!\"]\ndeny = [\"b2!!\"]\n".into(),
                &[("rm", "allow", "b1!!"), ("rm", "deny", "b2!!")],
            ),
            (
                &bundle,
                "allow = [\"b1!!\"]\ndeny = [\"b1!!\"]\n".into(),
                &[("rm", "allow", "b1!!"), ("rm", "deny", "b1!!")],
            ),
            (
                &group,
                "entries = [\"b1!!\", \"b2!!\"]\n".into(),
                &[("rm", "entries", "b1!!"), ("rm", "entries", "b2!!")],
            ),
            (
                &profile,
                "cmd = \"x\"\nhome_scope = \"zz\"\n[fs]\ndenny = []\n".into(),
                &[("unset", "home_scope", ""), ("unset", "fs.denny", "")],
            ),
        ];
        let edit = |path: &Path, (verb, key, value): Edit| match verb {
            "set" => set(path, key, value).map(|w| w.notes),
            "rm" => remove(path, key, value).map(|w| w.notes),
            "add" => add(path, key, value).map(|w| w.notes),
            _ => unset(path, key).map(|w| w.notes),
        };
        let still = "is refused as it stands";
        for (path, text, edits) in rows {
            for order in [edits.to_vec(), edits.iter().rev().copied().collect()] {
                std::fs::write(path, text).unwrap();
                // Neither takes a fault out: one key is no part of any, the other holds no value.
                let other = match *path == group {
                    true => "entriess",
                    false => "env.OTHER",
                };
                assert!(
                    matches!(set(path, other, "1"), Err(ManageError::LayerRefused(_))),
                    "{text}"
                );
                for (at, step) in order.iter().enumerate() {
                    let notes =
                        edit(path, *step).unwrap_or_else(|e| panic!("{step:?} of {text}: {e}"));
                    let last = at + 1 == order.len();
                    assert_eq!(
                        notes.len(),
                        usize::from(!last),
                        "{step:?} of {text}: {notes:?}"
                    );
                    assert!(notes.iter().all(|n| n.contains(still)), "{notes:?}");
                }
                set(path, other, "1").unwrap_or_else(|e| panic!("{text}: {e}"));
            }
        }

        // A write that trades a fault for another, or brings one, is refused for the one it brings.
        let both = format!("{task}stdout = \"a\"\nstderr = \"b\"\n");
        for (text, step, says) in [
            (
                both.as_str(),
                ("set", "task.t.stdout", "zz"),
                "`stdout` `zz`",
            ),
            (
                both.as_str(),
                ("set", "task.t.timeout", "zz"),
                "`zz` is not a duration",
            ),
            (
                "[fs]\ndenny = []\n[task.t]\ncmd = [\"sh\"]\n[task.t.params.x]\nmatch = \"y\"\n",
                ("unset", "task.t.params.x.match", ""),
                "parameter `x`",
            ),
            (
                "[fs]\ndenny = []\n[task.t]\ncmd = [\"sh\"]\nspawn = [\"ls\"]\n\
                 [task.t.exec.ls]\nspawn = [\"tr\"]\n",
                ("unset", "task.t.spawn", ""),
                "unless the task declares `spawn`",
            ),
        ] {
            std::fs::write(&layer, text).unwrap();
            let err = edit(&layer, step).expect_err(text);
            let ManageError::InvalidValue(key, detail, _) = &err else {
                panic!("{step:?} of {text}: {err}");
            };
            assert!(
                key == step.1 && detail.contains(says),
                "{step:?} of {text}: {err}"
            );
            assert_eq!(std::fs::read_to_string(&layer).unwrap(), text);
        }
        // So is one a mask's own verb brings.
        let faulty = "[fs]\ndenny = []\n";
        std::fs::write(&layer, faulty).unwrap();
        let mask = |entry| add_fs_mask(&layer, None, FsList::Deny, entry).map(drop);
        let brought = mask("../x").unwrap_err();
        assert!(
            matches!(&brought, ManageError::InvalidValue(_, why, _) if why.contains("`../x`")),
            "{brought}"
        );
        let held = mask(".env").unwrap_err();
        assert!(matches!(held, ManageError::LayerRefused(_)), "{held}");
        assert_eq!(std::fs::read_to_string(&layer).unwrap(), faulty);

        // An editor's file is named for a fault it brought that no launch note tells, or else for
        // one it held; and a launch note stays only when it tells one it brought.
        let held = "[fs]\ndenny = []\nredonly = []\n";
        let denny = "cannot apply unknown key `denny` under `[fs]`";
        let redonly = "cannot apply unknown key `redonly` under `[fs]`";
        let scam = "cannot apply unknown key `scam` under `[fs]`";
        let told: &[(&str, &[&str], &[&str], &str)] = &[
            ("[fs]\nredonly = []\n", &[redonly], &[], redonly),
            (
                "[fs]\ndenny = []\nredonly = []\nscam = []\n",
                &[denny],
                &[],
                scam,
            ),
            (
                "[fs]\ndenny = []\nredonly = []\nscam = []\n",
                &[denny, scam, redonly],
                &[scam],
                denny,
            ),
            ("[fs]\nscam = []\n", &[scam], &[scam], ""),
            ("gpu = false\n", &["another"], &["another"], ""),
        ];
        for (saved, launch, kept, names) in told {
            let mut launch: Vec<String> = launch.iter().map(ToString::to_string).collect();
            let notes = edit_notes(&layer, held, saved.as_bytes(), &mut launch);
            assert_eq!(launch, *kept, "{saved}: {notes:?}");
            assert_eq!(
                notes.len(),
                usize::from(!names.is_empty()),
                "{saved}: {notes:?}"
            );
            let refused = |n: &String| n.contains(still) && n.contains(names);
            assert!(notes.iter().all(refused), "{saved}: {notes:?}");
        }
    }

    /// Values of the wrong type are repaired one at a time as well: two of them leave a file that
    /// does not read, which can show one fault and hide the others, and an edit that uncovers
    /// another does not bring it. The note says what is left: a fault that refuses the next write,
    /// or a lone mistyped value, which the load drops. An edit that repairs nothing, or trades a
    /// wrong type for another, is refused.
    #[test]
    fn values_of_the_wrong_type_are_repaired_one_at_a_time() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let layer = doc_at(home.path(), "");
        let profile = home.path().join("sbx/apps/p.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let modes = "[network]\nmode = 3\n\n[proc]\nmode = 4\n";
        let dropped = "timezone = 3\nnixpkgs = 4\n";
        let three = "timezone = 3\nnixpkgs = 4\n\n[packages]\na = 5\n";
        let tenth = format!(
            "nixpkgs = 4\ntimezone = 3\n{}[packages]\na = 5\n",
            "\n".repeat(6)
        );
        let stdout = "[network]\nmode = 3\n\n[task.t]\ncmd = [\"sh\"]\nstdout = \"a\"\n";
        let app = "cmd = 3\nhome_scope = 4\n";
        // Each edit with what its note names as left, and how: refused as it stands, or ignored.
        type Step = (&'static str, &'static str, &'static str, &'static str);
        let (refused, ignored) = ("is refused as it stands", ": ignoring");
        let rows: &[(&Path, &str, &[Step], &str)] = &[
            (
                &layer,
                modes,
                &[
                    ("set", "network.mode", "deny", "`proc.mode`"),
                    ("unset", "proc.mode", "", ""),
                ],
                refused,
            ),
            (
                &layer,
                modes,
                &[
                    ("unset", "proc.mode", "", "`network.mode`"),
                    ("unset", "network.mode", "", ""),
                ],
                refused,
            ),
            (
                &layer,
                dropped,
                &[
                    ("unset", "timezone", "", "`nixpkgs`"),
                    ("unset", "nixpkgs", "", ""),
                ],
                ignored,
            ),
            (
                &layer,
                dropped,
                &[
                    ("set", "nixpkgs", "a", "`timezone`"),
                    ("unset", "timezone", "", ""),
                ],
                ignored,
            ),
            (
                &layer,
                dropped,
                &[
                    ("set", "timezone", "Europe/Paris", "`nixpkgs`"),
                    ("set", "nixpkgs", "a", ""),
                ],
                ignored,
            ),
            (
                &layer,
                stdout,
                &[
                    ("unset", "network.mode", "", "`task.t.stdout`"),
                    ("unset", "task.t.stdout", "", ""),
                ],
                refused,
            ),
            (
                &layer,
                stdout,
                &[
                    ("set", "task.t.stdout", "show", "`network.mode`"),
                    ("set", "network.mode", "deny", ""),
                ],
                refused,
            ),
            (
                &profile,
                app,
                &[
                    ("set", "cmd", "x", "`home_scope`"),
                    ("unset", "home_scope", "", ""),
                ],
                refused,
            ),
            (
                &profile,
                app,
                &[
                    ("unset", "home_scope", "", "`cmd`"),
                    ("set", "cmd", "x", ""),
                ],
                refused,
            ),
        ];
        let edit = |path: &Path, verb: &str, key: &str, value: &str| match verb {
            "set" => set(path, key, value).map(|w| w.notes),
            _ => unset(path, key).map(|w| w.notes),
        };
        for (path, text, steps, how) in rows {
            std::fs::write(path, text).unwrap();
            let err = set(path, "env.OTHER", "1").unwrap_err();
            assert!(matches!(err, ManageError::LayerRefused(_)), "{text}: {err}");
            for (verb, key, value, left) in *steps {
                let notes = edit(path, verb, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
                assert_eq!(
                    notes.len(),
                    usize::from(!left.is_empty()),
                    "{text}{key}: {notes:?}"
                );
                let says = |n: &String| n.contains(left) && n.contains(how);
                assert!(notes.iter().all(says), "{text}{key}: {notes:?}");
            }
            set(path, "env.OTHER", "1").unwrap_or_else(|e| panic!("{text}: {e}"));
        }

        // Three of them: the file shows one at a time, and the one it shows is the one to repair.
        std::fs::write(&layer, three).unwrap();
        for (key, shown) in [("nixpkgs", "nixpkgs = 4"), ("packages.a", "a = 5")] {
            let err = set(&layer, "env.OTHER", "1").unwrap_err().to_string();
            assert!(err.contains(shown), "{key}: {err}");
            unset(&layer, key).unwrap_or_else(|e| panic!("{key}: {e}"));
        }
        set(&layer, "timezone", "Europe/Paris").unwrap_or_else(|e| panic!("{e}"));
        set(&layer, "env.OTHER", "1").unwrap_or_else(|e| panic!("{e}"));

        // The line at fault is the same one whatever its number, which the margin is as wide as.
        std::fs::write(&layer, &tenth).unwrap();
        let notes = set(&layer, "nixpkgs", "a")
            .unwrap_or_else(|e| panic!("{e}"))
            .notes;
        assert!(notes.len() == 1 && notes[0].contains("a = 5"), "{notes:?}");

        for (text, key, value) in [
            (modes, "network.mode", "5"),
            (stdout, "network.mode", "5"),
            (stdout, "task.t.stdout", "zz"),
            ("timezone = 3\ngui = 4\n", "gui", "zz"),
            (three, "packages.a", "{ b = 1 }"),
        ] {
            std::fs::write(&layer, text).unwrap();
            let wrote = set(&layer, key, value);
            assert!(wrote.is_err(), "{key} of {text}");
            assert_eq!(std::fs::read_to_string(&layer).unwrap(), text);
        }
    }

    /// A task's output dispositions and ceilings are held to the loader's reading of them, in every
    /// place a task is read: one that fails costs the whole task at the next load. A
    /// `[task.defaults]` ceiling is held where the loader reads one, the top level of a file read
    /// as a layer, and nowhere else. A file already carrying a refused value may lose or repair it,
    /// and any other edit is refused naming it.
    #[test]
    fn a_task_value_is_held_to_the_rule_the_load_reads_it_by() {
        let gate = |before: &str, text: &str, shape: ConfigShape| {
            validate_layer(before, &text.parse().unwrap(), shape)
        };
        let task = |line: &str| format!("[task.t]\ncmd = [\"true\"]\n{line}\n");
        for (text, shape, needle) in [
            (
                task("stdout = \"bogus\""),
                ConfigShape::Layer,
                "`task.t.stdout`",
            ),
            (
                task("stderr = \"bogus\""),
                ConfigShape::Layer,
                "`task.t.stderr`",
            ),
            (
                task("timeout = \"bogus\""),
                ConfigShape::Layer,
                "`task.t.timeout`",
            ),
            (
                task("timeout = \"0\""),
                ConfigShape::Layer,
                "`task.t.timeout`",
            ),
            (
                task("max_output = \"plenty\""),
                ConfigShape::Layer,
                "`task.t.max_output`",
            ),
            (
                task("max_output = \"0\""),
                ConfigShape::Layer,
                "`task.t.max_output`",
            ),
            (
                format!("cmd = \"true\"\n{}", task("stdout = \"bogus\"")),
                ConfigShape::Profile,
                "`task.t.stdout`",
            ),
            (
                task("stderr = \"bogus\""),
                ConfigShape::Bundle,
                "`task.t.stderr`",
            ),
            (
                "[app.a.task.t]\ncmd = [\"true\"]\ntimeout = \"0\"\n".to_string(),
                ConfigShape::Layer,
                "`app.a.task.t.timeout`",
            ),
            (
                "[task.defaults]\ntimeout = \"bogus\"\n".to_string(),
                ConfigShape::Layer,
                "`task.defaults.timeout`",
            ),
            (
                "[task.defaults]\nmax_output = \"0\"\n".to_string(),
                ConfigShape::Layer,
                "`task.defaults.max_output`",
            ),
        ] {
            let err = gate("", &text, shape).expect_err(&text);
            assert!(err.contains(needle), "{shape:?}: {text}: {err}");
        }
        for (text, shape) in [
            (
                task(
                    "stdout = \"hide\"\nstderr = \"show\"\n\
                     timeout = \"5m\"\nmax_output = \"64KiB\"",
                ),
                ConfigShape::Layer,
            ),
            (
                "[task.t]\nstdout = \"hide\"\n".to_string(),
                ConfigShape::Layer,
            ),
            (
                format!("{}[task.t.secret.PG]\nkey = \"pg\"\n", task("")),
                ConfigShape::Layer,
            ),
            (
                "[task.defaults]\ntimeout = \"2m\"\nmax_output = \"1MiB\"\n".to_string(),
                ConfigShape::Layer,
            ),
            (
                "cmd = \"true\"\n[task.defaults]\ntimeout = \"bogus\"\n".to_string(),
                ConfigShape::Profile,
            ),
            (
                "[task.defaults]\nmax_output = \"0\"\n".to_string(),
                ConfigShape::Bundle,
            ),
            (
                "[app.a.task.defaults]\ntimeout = \"bogus\"\n".to_string(),
                ConfigShape::Layer,
            ),
            (
                "[bundle.b.task.t]\ncmd = [\"true\"]\nmax_output = \"0\"\n".to_string(),
                ConfigShape::Layer,
            ),
        ] {
            assert!(gate("", &text, shape).is_ok(), "{shape:?}: {text}");
        }
        let held = task("stdout = \"bogus\"");
        assert!(gate(&held, &task(""), ConfigShape::Layer).is_ok());
        assert!(gate(&held, &task("stdout = \"hide\""), ConfigShape::Layer).is_ok());
        let err = gate(&held, &format!("gpu = true\n{held}"), ConfigShape::Layer).unwrap_err();
        assert!(err.contains("`task.t.stdout`"), "{err}");
        // The refusal quotes the value, which a file someone else wrote chose, so a line break or a
        // reordering character in it is written out rather than printed.
        let err = gate(
            "",
            &task("stdout = \"a\\u202E\\nsbx: note: forged\""),
            ConfigShape::Layer,
        )
        .unwrap_err();
        assert!(
            !err.chars()
                .any(|c| c.is_control() || crate::diag::reorders(c)),
            "{err:?}"
        );
    }

    /// A task's `spawn` and `[exec.<program>]` sections are held to the loader's reading of them,
    /// in every place a task is read: one that fails costs the whole task at the next load, whose
    /// warning gives the same reason. The write is refused and the file left as it was, the fault a
    /// file already holds is named over every other edit and may be taken out, and a list a section
    /// still needs may not.
    #[test]
    fn a_task_exec_graph_is_held_to_the_rule_the_load_reads_it_by() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let body = "cmd = [\"sh\"]\nspawn = [\"ls\"]\n";
        let node = "[task.t.exec.ls]\nspawn = [\"cat\"]\n";
        let base = format!("[task.t]\n{body}{node}");
        // The tasks a trusted project's load of `text` keeps, and what it says of `t`.
        let load = |text: &str| {
            let raw = super::super::schema::parse(text.as_bytes()).unwrap();
            let loaded = super::super::resolve(
                Default::default(),
                Some((raw, crate::trust::TrustState::Trusted)),
                &crate::plugins::PluginRegistry::default(),
            );
            let said: Vec<_> = loaded
                .warnings
                .iter()
                .filter_map(|w| w.split_once("ignoring task `t` — "))
                .map(|(_, why)| why.to_string())
                .collect();
            (loaded.tasks.len(), said)
        };
        assert_eq!(load(&base), (1, Vec::new()));
        for (key, value) in [
            ("exec.ls.typo", "1"),
            ("exec.ls.ssh.spawn", "[\"gpg\"]"),
            (r#"exec."l*".spawn"#, "[\"cat\"]"),
            (r#"exec."l?".spawn"#, "[\"cat\"]"),
            (r#"exec." ".spawn"#, "[\"cat\"]"),
            ("exec.sh.spawn", "[\"cat\"]"),
            ("exec.zz.spawn", "[\"cat\"]"),
            ("exec.ls.spawn", "[]"),
            ("exec.ls.spawn", "[\"*\"]"),
            ("spawn", "[\"**\"]"),
            ("spawn", "[\"ls\", \"l*\"]"),
            ("exec.ls.spawn", "[\"c?t\"]"),
            ("spawn", "[\"ls\", \".\"]"),
            ("exec.ls.spawn", "[\"..\"]"),
            ("spawn", "[\"cat\"]"),
            ("spawn", "[\"\"]"),
            ("cmd", "[\"ls\"]"),
        ] {
            let p = doc_at(home.path(), &base);
            let full = format!("task.t.{key}");
            let err = set(&p, &full, value).map(drop).unwrap_err();
            assert_eq!(std::fs::read_to_string(&p).unwrap(), base, "{key}");
            let said = err.to_string();
            assert!(
                matches!(err, ManageError::InvalidValue(..))
                    && said.contains(" — the loader would drop the whole task")
                    && !said.contains(". —"),
                "{key} = {value}: {said}"
            );
            // The reason is the load's, which drops the task over the same text.
            let mut doc: DocumentMut = base.parse().unwrap();
            put_value(&mut doc, &full, parsed_array(value).unwrap_or(1.into())).unwrap();
            let (kept, why) = load(&doc.to_string());
            assert_eq!((kept, why.len()), (0, 1), "{key} = {value}: {why:?}");
            assert!(
                said.contains(why[0].trim_end_matches('.')),
                "{key} = {value}: {said} / {why:?}"
            );
        }
        // Built from the command down, each step is admitted.
        let p = doc_at(home.path(), "[task.t]\ncmd = [\"sh\"]\n");
        for (key, value) in [
            ("task.t.spawn", "[\"ls\", \"bash\"]"),
            ("task.t.exec.ls.spawn", "[\"cat\", \"ls\"]"),
            (
                "task.t.exec.cat.spawn",
                "[\"env\", \"/nix/store/*/bin/py*\"]",
            ),
        ] {
            set(&p, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
        }
        assert_eq!(load(&std::fs::read_to_string(&p).unwrap()), (1, Vec::new()));
        // Every place a task is read.
        let faulty = format!("{body}[task.t.exec.ls]\nspawn = [\"cat\"]\ntypo = 1\n");
        let under = |prefix: &str| {
            format!("[{prefix}task.t]\n{faulty}")
                .replace("[task.t.exec", &format!("[{prefix}task.t.exec"))
        };
        for (text, shape, at) in [
            (under(""), ConfigShape::Layer, "`task.t`"),
            (under("app.a."), ConfigShape::Layer, "`app.a.task.t`"),
            (
                format!("cmd = \"true\"\n{}", under("")),
                ConfigShape::Profile,
                "`task.t`",
            ),
            (under(""), ConfigShape::Bundle, "`task.t`"),
        ] {
            let err = validate_layer("", &text.parse().unwrap(), shape).expect_err(&text);
            assert!(
                err.starts_with(&format!("{at}: `[exec.ls]` holds `typo`")),
                "{err}"
            );
        }
        // A file that holds the fault: any other edit is refused over it, the editor is told of it,
        // and taking it out repairs the file.
        let held = under("");
        let p = doc_at(home.path(), &held);
        assert!(matches!(
            set(&p, "gpu", "true").map(drop),
            Err(ManageError::LayerRefused(why)) if why.contains("`typo`")
        ));
        let notes = edit_notes(&p, &base, held.as_bytes(), &mut Vec::new());
        assert!(
            notes.len() == 1 && notes[0].contains("is refused as it stands (`task.t`: `[exec.ls]`"),
            "{notes:?}"
        );
        assert!(unset(&p, "task.t.exec.ls.typo").unwrap().outcome);
        set(&p, "gpu", "true").unwrap();
        // A list a section still needs stays, and goes once the section has.
        let p = doc_at(home.path(), &base);
        assert!(unset(&p, "task.t.spawn").is_err());
        assert!(remove(&p, "task.t.spawn", "ls").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), base);
        assert!(unset(&p, "task.t.exec").unwrap().outcome);
        assert!(unset(&p, "task.t.spawn").unwrap().outcome);
    }

    /// A removal is called ignored exactly when what it took out was: a key or a table the loader
    /// names as unknown, a value its field does not take, an app or an `[open]` entry under a name
    /// the loader refuses, an inline `groups`. A table the load reads is not ignored for a key it
    /// holds that the load does not know, and an array of tables is judged the same way by a write.
    /// What is left once the key is gone is told of as a write would be.
    #[test]
    fn a_removal_is_ignored_exactly_where_what_it_took_out_was() {
        let tmp = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let contract = "[app.my]\ncmd = \"x\"\n[app.my.contract]\narg = \"--s\"\n";
        let none =
            "[network]\nmode = \"none\"\n[network.reserve.\"a.com\"]\nby = [\"git\"]\nbyy = 1\n";
        let terse = "[open]\nhttps = [\"x\"]\n\"a b\" = [\"y\"]\n";
        let quiet: &[&str] = &[];
        for (text, key, ignored, notes) in [
            ("gpuu = true\n", "gpuu", true, quiet),
            ("gpu = true\n", "gpu", false, quiet),
            ("forward = 80\n", "forward", true, quiet),
            ("forward = [80]\n", "forward", false, quiet),
            ("[tabl]\nk = 1\n", "tabl.k", true, quiet),
            ("[tabl]\nk = 1\n", "tabl", true, quiet),
            ("[[tabl]]\nk = 1\n", "tabl", true, quiet),
            ("[network]\nalow = \"x\"\n", "network.alow", true, quiet),
            ("[network]\nalow = \"x\"\n", "network", false, quiet),
            ("network = { alow = \"x\" }\n", "network", false, quiet),
            (
                "[[secret.\"h.test\"]]\nfrom = \"env://X\"\ntypo = 1\n",
                r#"secret."h.test""#,
                false,
                quiet,
            ),
            (
                "[network]\nmode = \"deny\"\n[network.groups]\ng = [\"a.test\"]\n",
                "network.groups.g",
                true,
                quiet,
            ),
            (
                "[network]\nmode = \"deny\"\n[network.groups]\ng = [\"a.test\"]\n",
                "network.groups",
                true,
                quiet,
            ),
            (
                "[broker.b]\nsocket = \"/x\"\n",
                "broker.b.socket",
                true,
                quiet,
            ),
            ("[broker.b]\nallow = [\"x\"]\n", "broker.b", false, quiet),
            ("[app.\"a b\"]\ncmd = \"x\"\n", r#"app."a b""#, true, quiet),
            (
                "[app.\"a b\"]\ncmd = \"x\"\n",
                r#"app."a b".cmd"#,
                true,
                quiet,
            ),
            ("[app.my]\ncmdd = \"x\"\n", "app.my", false, quiet),
            (
                "[open.\"a b\"]\ncmd = [\"x\"]\n",
                r#"open."a b""#,
                true,
                quiet,
            ),
            (
                "[open.\"a b\"]\ncmd = [\"x\"]\n",
                r#"open."a b".cmd"#,
                true,
                quiet,
            ),
            (
                "[app.my]\ncmd = \"x\"\n[app.my.open.\"a b\"]\ncmd = [\"x\"]\n",
                r#"app.my.open."a b""#,
                true,
                quiet,
            ),
            ("[open.https]\ncmd = [\"x\"]\n", "open.https", false, quiet),
            (terse, "open", false, quiet),
            (terse, "open.https", false, quiet),
            (terse, r#"open."a b""#, true, quiet),
            (
                "[flakes.x]\nflake = \"{ }\"\n[flakes.y]\nflake = \"{ }\"\n",
                "flakes.x",
                false,
                quiet,
            ),
            (
                "[service.s]\ncmd = [\"x\"]\nready = { tcp = 80, timeout = 3 }\n",
                "service.s.ready",
                false,
                quiet,
            ),
            (
                "[service.s]\ncmd = [\"x\"]\nready = { tcp = 80, timeout = 3 }\n",
                "service.s.ready.timeout",
                true,
                quiet,
            ),
            ("[network]\nallow = 3\n", "network", false, quiet),
            ("[network]\nallow = 3\n", "network.allow", true, quiet),
            ("[fs]\ndenny = [\"a\"]\n", "fs.denny", false, quiet),
            ("[fs]\ndenny = [\"a\"]\n", "fs", false, quiet),
            (
                "[secret.defaults]\nsops = { file = \"/x\" }\n",
                "secret.defaults.sops",
                false,
                quiet,
            ),
            (
                "[service.s]\ncmd = [\"x\"]\nready = { tcp = 80 }\n",
                "service.s.ready",
                false,
                quiet,
            ),
            (
                "[task.t]\ncmd = [\"x\"]\n[task.u]\ncmd = [\"x\"]\n",
                "task.t",
                false,
                quiet,
            ),
            ("binds = [{ path = \"/x\" }]\n", "binds", false, quiet),
            ("[[binds]]\npath = \"/x\"\n", "binds", false, quiet),
            (
                "[secret.defaults]\nheader = \"X-A\"\n\
                 [[secret.\"h.test\"]]\nfrom = \"env://X\"\ntypo = 1\n",
                r#"secret."h.test""#,
                false,
                quiet,
            ),
            (contract, "app.my.contract", false, quiet),
            (contract, "app.my.cmd", false, &["this one sets no `cmd`"]),
            (none, "network.mode", false, &["unknown key `byy`"]),
        ] {
            let p = doc_at(tmp.path(), text);
            let written = unset(&p, key).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(written.outcome, "{key}");
            assert_eq!(written.ignored, ignored, "unset {key}: {text}");
            assert_eq!(
                written.notes.len(),
                notes.len(),
                "{key}: {:?}",
                written.notes
            );
            for (said, want) in written.notes.iter().zip(notes) {
                assert!(said.contains(want), "{key}: {said}");
            }
        }
        for (text, key, ignored) in [
            ("listx = [\"a\"]\n", "listx", true),
            ("listx = [\"a\", \"b\"]\n", "listx", true),
            ("binds = [\"a\"]\n", "binds", false),
            (
                "[network]\nmode = \"deny\"\n[network.groups]\ng = [\"a\"]\n",
                "network.groups.g",
                true,
            ),
        ] {
            let p = doc_at(tmp.path(), text);
            let written = remove(&p, key, "a").unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(written.outcome, "{key}");
            assert_eq!(written.ignored, ignored, "rm {key}: {text}");
        }
        let p = doc_at(
            tmp.path(),
            &contract.replace("\"x\"", "[\"bash\", \"-c\", \"x\", \"a\"]"),
        );
        let written = remove(&p, "app.my.cmd", "a").unwrap();
        assert!(
            written.notes.len() == 1 && written.notes[0].contains("ends in a shell script"),
            "{:?}",
            written.notes
        );
        // A write of an array of tables declares what they hold, whatever key of one the load does
        // not know: that key is named by each write of the array, the first and the next.
        let p = doc_at(tmp.path(), "gpu = true\n");
        for path in ["/x", "/y"] {
            let entries = format!("[{{ path = \"{path}\", typo = 1 }}]");
            let written = set(&p, "binds", &entries).unwrap();
            assert!(!written.ignored, "{path}");
            assert!(
                written.notes.len() == 1 && written.notes[0].contains("unknown key `typo`"),
                "{path}: {:?}",
                written.notes
            );
        }
        let p = doc_at(tmp.path(), "gpu = true\n");
        assert!(set(&p, "things", "[{ a = 1 }]").unwrap().ignored);
    }

    /// A write is called ignored only when it changed nothing a load reads: a key the loader names
    /// as unknown, in a file that was there, under tables it already held, or any key under a table
    /// the loader does not know. A table the write creates is otherwise read whatever it holds, a
    /// key that costs its table more than itself carries no unknown-key note, and a key a load
    /// reads is never ignored; `add` answers as `set` does.
    #[test]
    fn a_write_is_ignored_only_where_it_changes_nothing_a_load_reads() {
        let tmp = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let cases = [
            ("", "gpuu", "true", true),
            ("gpuu = true\n", "gpuu", "false", true),
            ("[network]\nmode = \"allow\"\n", "network.alow", "x", true),
            ("[app.my]\ncmd = \"my\"\n", "app.my.cmdd", "x", true),
            ("[task.t]\ncmd = [\"true\"]\n", "task.t.cmdd", "1", true),
            ("[proc]\nmode = \"observe\"\n", "proc.mdoe", "enforce", true),
            // A table the loader does not know, created or found: nothing under it is read.
            ("gpu = true\n", "tabl.key", "x", true),
            ("[tabl]\nother = 1\n", "tabl.key", "x", true),
            (
                "[network]\nmode = \"allow\"\n",
                "network.foo.bar",
                "x",
                true,
            ),
            // A table the load reads, created above the table it does not know.
            ("gpu = true\n", "network.foo.bar", "x", false),
            ("gpu = true\n", "app.my.tabl.key", "x", false),
            // The table the key lands in is created, and the load reads it.
            ("gpu = true\n", "network.alow", "x", false),
            ("gpu = true\n", "app.my.cmdd", "x", false),
            // A key the loader answers by dropping its table, which the load then reads without.
            (
                "[app.my]\ncmd = \"my\"\n[app.my.contract]\narg = \"--sum\"\n",
                "app.my.contract.typo",
                "1",
                false,
            ),
            // The inline groups of a `[network]` are left out whole, whether the write created that
            // table or found it; a `[network]` the write creates is read.
            (
                "[network]\nmode = \"deny\"\n",
                "network.groups.g",
                "[\"a.test\"]",
                true,
            ),
            (
                "[network.groups]\ng = [\"a.test\"]\n",
                "network.groups.h",
                "[\"b.test\"]",
                true,
            ),
            (
                "[network.groups]\ng = [\"a.test\"]\n",
                "network.groups.g",
                "[\"b.test\"]",
                true,
            ),
            (
                "[app.my]\ncmd = \"my\"\n[app.my.network]\nmode = \"deny\"\n",
                "app.my.network.groups.g",
                "[\"a.test\"]",
                true,
            ),
            ("gpu = true\n", "network.groups.g", "[\"a.test\"]", false),
            (
                "[network]\nmode = \"deny\"\n",
                r#"network.reserve."a.com".by"#,
                "[\"git\"]",
                false,
            ),
            (
                "[app.my]\ncmd = \"my\"\n[app.my.network]\nmode = \"deny\"\n",
                r#"app.my.network.reserve."a.com".by"#,
                "[\"git\"]",
                false,
            ),
            // A table the load reads, created by the write, whatever its name: a task named
            // `groups`.
            (
                "[task.t]\ncmd = [\"true\"]\n",
                "task.groups.cmdd",
                "1",
                false,
            ),
            (
                "[app.my]\ncmd = \"my\"\n[app.my.task.t]\ncmd = [\"true\"]\n",
                "app.my.task.groups.cmdd",
                "1",
                false,
            ),
            (
                "[app.my]\ncmd = \"my\"\n",
                "app.my.network.groups.g",
                "[\"a.test\"]",
                false,
            ),
            // A project's broker table names neither the socket nor the secret it is read with,
            // and one the write creates for either alone binds nothing; one created for its
            // `allow` is read.
            (
                "[broker.x]\nallow = [\"a\"]\n",
                "broker.x.socket",
                "/tmp/s.sock",
                true,
            ),
            (
                "[broker.x]\nallow = [\"a\"]\n",
                "broker.x.secret",
                "env://X",
                true,
            ),
            ("gpu = true\n", "broker.x.socket", "/tmp/s.sock", true),
            (
                "[broker.y]\nallow = [\"a\"]\n",
                "broker.x.secret",
                "env://X",
                true,
            ),
            ("gpu = true\n", "broker.x.allow", "[\"a\"]", false),
            // Keys a load reads, the second one in a file that did not read before the write.
            ("", "gpu", "true", false),
            ("gpu = 5\n", "gpu", "true", false),
            ("", "env.FOO", "x", false),
        ];
        for (start, key, value, ignored) in cases {
            let p = doc_at(tmp.path(), start);
            let written =
                set(&p, key, value).unwrap_or_else(|e| panic!("{key} over {start:?}: {e}"));
            assert_eq!(written.ignored, ignored, "{key} over {start:?}");
        }
        // A file the write creates is a config once trusted, whatever it holds.
        let fresh = tmp.path().join("fresh.toml");
        assert!(!set(&fresh, "gpuu", "true").unwrap().ignored);
        let p = doc_at(tmp.path(), "listx = [\"a\"]\n");
        assert!(add(&p, "listx", "b").unwrap().ignored);
        let p = doc_at(tmp.path(), "gpu = true\n");
        assert!(add(&p, "listy", "a").unwrap().ignored);
        assert!(!add(&p, "fs.deny", ".env").unwrap().ignored);
    }

    /// A write names, with the load's own note, what the role of its file leaves out whatever it
    /// holds: each group declared inline under a `[network]`, a project's, an inline app's, a
    /// profile's or the global config's, whatever the table's `mode`; and the `socket` and the
    /// `secret` of a broker table anywhere but in the global config, where both are read.
    #[test]
    fn a_write_names_what_the_role_of_its_file_leaves_out() {
        use super::super::{
            apps::app_source, inline_group_ignored, project_broker_secret_ignored,
            project_broker_socket_ignored,
        };
        let tmp = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let project = doc_at(tmp.path(), "");
        let file = crate::diag::visible_path(&project);
        let group = "[\"a.test\"]";
        for (start, key, value, said) in [
            (
                "[network]\nmode = \"deny\"\n",
                "network.groups.g",
                group,
                inline_group_ignored(&file, "g"),
            ),
            (
                "[network]\nmode = \"none\"\n",
                "network.groups.g",
                group,
                inline_group_ignored(&file, "g"),
            ),
            (
                "gpu = true\n",
                "network.groups.g",
                group,
                inline_group_ignored(&file, "g"),
            ),
            (
                "[network.groups]\ng = [\"a.test\"]\n",
                "network.groups.h",
                group,
                inline_group_ignored(&file, "h"),
            ),
            (
                "[app.my]\ncmd = \"my\"\n[app.my.network]\nmode = \"deny\"\n",
                "app.my.network.groups.g",
                group,
                inline_group_ignored(&app_source(&file, "my"), "g"),
            ),
            (
                "[broker.x]\nallow = [\"a\"]\n",
                "broker.x.socket",
                "/tmp/s.sock",
                project_broker_socket_ignored(&file, "x"),
            ),
            (
                "gpu = true\n",
                "broker.x.secret",
                "env://X",
                project_broker_secret_ignored(&file, "x"),
            ),
        ] {
            std::fs::write(&project, start).unwrap();
            let written =
                set(&project, key, value).unwrap_or_else(|e| panic!("{key} over {start:?}: {e}"));
            assert_eq!(written.notes, [said], "{key} over {start:?}");
        }
        // The note sends the reader where a group is declared, the one place a load reads it.
        let said = inline_group_ignored(&file, "g");
        assert!(
            said.contains("net-groups/<name>.toml") && said.contains("sbx net groups import"),
            "{said}"
        );
        let profile = tmp.path().join("sbx/apps/my.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        std::fs::write(&profile, "cmd = \"true\"\n").unwrap();
        let written = set(&profile, "network.groups.g", group).unwrap();
        let shown = crate::diag::visible_path(&profile);
        assert_eq!(written.notes, [inline_group_ignored(&shown, "g")]);
        // The global config reads a broker's socket and secret, and no group of its own either.
        let global = tmp.path().join("sbx/sbx.toml");
        std::fs::write(&global, "").unwrap();
        let shown = crate::diag::visible_path(&global);
        for (key, value) in [
            ("broker.x.socket", "/tmp/s.sock"),
            ("broker.x.secret", "env://X"),
        ] {
            let written = set(&global, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(written.notes.is_empty(), "{key}: {:?}", written.notes);
        }
        let written = set(&global, "network.groups.g", group).unwrap();
        assert_eq!(written.notes, [inline_group_ignored(&shown, "g")]);
    }

    /// A value the file already says is left as its author wrote it, one that reads as a number or
    /// a boolean in a field of text included: nothing is written, so an approval still stands.
    #[test]
    fn a_text_that_reads_as_a_number_is_found_in_whatever_quotes_it_is_written() {
        let tmp = crate::testutil::TmpDir::new();
        for (text, value) in [
            ("'8080'", "8080"),
            ("\"\"\"8080\"\"\"", "8080"),
            ("\"\\u0038080\"", "8080"),
            ("\"8080\"", "8080"),
            ("'true'", "true"),
        ] {
            let file = format!("[env]\nPORT = {text}  # the service's\n");
            let p = doc_at(tmp.path(), &file);
            let written = set(&p, "env.PORT", value).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert_eq!(written.outcome, SetOutcome::Unchanged, "{file}");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), file);
        }
        // Another value is still written, as text.
        let p = doc_at(tmp.path(), "[env]\nPORT = '8080'\n");
        let written = set(&p, "env.PORT", "8081").unwrap();
        assert_eq!(written.outcome, SetOutcome::Updated);
        assert_eq!(written.text, "[env]\nPORT = \"8081\"\n");
    }

    /// A write to a key whose value the load drops for its type, in a file that already held such a
    /// value there, is not refused, since the drop was already the file's; it is told that the load
    /// still ignores the key, with the array that repairs it when the field takes a list, and it is
    /// a write the load ignores. Where the string form is one the field takes, that form is
    /// written instead, as over a file without the key. An unknown key the file already held is
    /// named on every write to it. A write elsewhere in such a file names nothing.
    #[test]
    fn a_write_to_a_key_the_load_drops_says_so() {
        let tmp = crate::testutil::TmpDir::new();
        let list = "holds a single value where it takes a list";
        for (start, key, value, said, repair) in [
            (
                "forward = 80\n",
                "forward",
                "81",
                "ignoring `forward`",
                true,
            ),
            (
                "[ssh_agent]\nallow = \"SHA256:x\"\n",
                "ssh_agent.allow",
                "SHA256:y",
                "ignoring `ssh_agent.allow`",
                true,
            ),
            (
                "[network]\nhttp2 = \"a.test\"\n",
                "network.http2",
                "b.test",
                "ignoring `network.http2`",
                true,
            ),
            (
                "[network]\nmode = \"allow\"\nallow = \"x.test\"\n",
                "network.allow",
                "y.test",
                "ignoring `network.allow`",
                true,
            ),
            (
                "[app.p]\ncmd = \"true\"\nforward = 80\n",
                "app.p.forward",
                "81",
                "ignoring `app.p.forward`",
                true,
            ),
            ("gpuu = 1\n", "gpuu", "2", "unknown key `gpuu`", false),
            (
                "[fs]\nscan_max_kb = \"x\"\n",
                "fs.scan_max_kb",
                "y",
                "ignoring `fs.scan_max_kb`",
                false,
            ),
        ] {
            let p = doc_at(tmp.path(), start);
            let written = set(&p, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            let notes = written.notes.join("\n");
            assert!(written.ignored, "{key} over {start:?}");
            assert_eq!(written.notes.len(), 1, "{key} over {start:?}: {notes}");
            assert!(notes.contains(said), "{key} over {start:?}: {notes}");
            assert_eq!(
                notes.contains(list),
                repair,
                "{key} over {start:?}: {notes}"
            );
        }
        for (start, key, value, written_as) in [
            ("[env]\nX = 5\n", "env.X", "7", "X = \"7\""),
            (
                "[task.t]\ncmd = [\"true\"]\ntimeout = 30\n",
                "task.t.timeout",
                "60",
                "timeout = \"60\"",
            ),
        ] {
            let p = doc_at(tmp.path(), start);
            let written = set(&p, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(written.text.contains(written_as), "{key}: {}", written.text);
            assert!(
                written.notes.is_empty() && !written.ignored,
                "{key}: {:?}",
                written.notes
            );
        }
        for (start, key, value) in [
            ("forward = 80\n", "gpu", "true"),
            ("forward = 80\n", "forward", "[81]"),
        ] {
            let p = doc_at(tmp.path(), start);
            let written = set(&p, key, value).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(
                written.notes.is_empty() && !written.ignored,
                "{key}: {:?}",
                written.notes
            );
        }
        // A list that holds an entry of the wrong type is a list: the note does not call it a
        // single value.
        let p = doc_at(tmp.path(), "[ssh_agent]\nallow = [5]\n");
        let added = add(&p, "ssh_agent.allow", "SHA256:x").unwrap();
        let notes = added.notes.join("\n");
        assert!(
            added.ignored && notes.contains("ignoring `ssh_agent.allow`"),
            "{notes}"
        );
        assert!(!notes.contains(list), "{notes}");
        // The natural form stays where the string form reads no better, and an unknown key the
        // write introduces is named once.
        let p = doc_at(tmp.path(), "forward = 80\n");
        assert!(
            set(&p, "forward", "81")
                .unwrap()
                .text
                .contains("forward = 81\n")
        );
        let p = doc_at(tmp.path(), "gpu = true\n");
        assert_eq!(set(&p, "gpuu", "1").unwrap().notes.len(), 1);
        let p = doc_at(tmp.path(), "forward = 80\n");
        let unchanged = set(&p, "forward", "80").unwrap();
        assert_eq!(unchanged.outcome, SetOutcome::Unchanged);
        assert!(unchanged.notes.is_empty());
        let p = doc_at(tmp.path(), "");
        assert!(set(&p, "forward", "81").is_err());
        // The note quotes the key the file spelled, so a line break or a reordering character in it
        // is written out rather than printed.
        let p = doc_at(tmp.path(), "[env]\n\"A\\u202E\\nsbx: note: forged\" = 5\n");
        let written = set(&p, "env.\"A\u{202e}\nsbx: note: forged\"", "[1]").unwrap();
        assert!(!written.notes.is_empty(), "{:?}", written.notes);
        assert!(
            !written
                .notes
                .concat()
                .chars()
                .any(|c| c.is_control() || crate::diag::reorders(c)),
            "{:?}",
            written.notes
        );
    }

    /// A task credential the declaration alone shows the loader cannot read is refused at the
    /// write, with the reason the loader would give and the task it would take with it; one that
    /// only the `[secret.defaults]` or the plugins can judge is written. The verbs still reach
    /// every shape in some order, and a file already broken is repaired by the write that repairs
    /// it.
    #[test]
    fn a_task_credential_the_loader_would_drop_is_refused_with_its_task() {
        let tmp = crate::testutil::TmpDir::new();
        let base = "[task.t]\ncmd = [\"true\"]\n[app.my]\ncmd = \"my\"\n\
                    [app.my.task.t]\ncmd = [\"true\"]\n";
        let refused = |key: &str, value: &str| {
            let p = doc_at(tmp.path(), base);
            let detail = match set(&p, key, value) {
                Err(ManageError::InvalidValue(_, detail, _)) => detail,
                other => panic!("{key} = {value}: {:?}", other.map(|w| w.outcome)),
            };
            assert_eq!(std::fs::read_to_string(&p).unwrap(), base, "{key}");
            detail
        };
        for (key, value, why) in [
            (
                "task.t.secret.PG.encode",
                "base64",
                "a secret needs a source",
            ),
            (
                "task.t.secret.PG",
                "env://",
                "not a valid environment variable name",
            ),
            ("task.t.secret.PG.from", "[]", "`from` is an empty list"),
            (
                "task.t.secret.PG",
                "sops://#k",
                "a sops source needs a file path",
            ),
            (
                "task.t.secret.1BAD",
                "env://X",
                "`1BAD` starts with a digit",
            ),
            ("task.t.secret.LD_PRELOAD", "env://X", "LD_PRELOAD"),
            (
                "app.my.task.t.secret.PG.encode",
                "base64",
                "a secret needs a source",
            ),
        ] {
            let detail = refused(key, value);
            let entry = key.trim_end_matches(".encode").trim_end_matches(".from");
            let led = detail.starts_with(&format!("`{entry}`: "));
            assert!(
                led == (entry != key) && detail.contains(why) && detail.contains(TASK_DROPPED),
                "{key} = {value}: {detail}"
            );
        }
        // Only the defaults or the plugins can judge these, so they are written.
        for (key, value) in [
            ("task.t.secret.PG", "nokey"),
            ("task.t.secret.PG", "k@env"),
            ("task.t.secret.PG", "vault://x"),
            ("task.t.secret.PG.key", "k"),
        ] {
            let p = doc_at(tmp.path(), base);
            set(&p, key, value).unwrap_or_else(|e| panic!("{key} = {value}: {e}"));
        }

        // The source first, then the rest; a source taken out from under an encoding is refused,
        // and the form changes by taking the whole credential out.
        let p = doc_at(tmp.path(), base);
        set(&p, "task.t.secret.PG.from", "env://Y").unwrap();
        set(&p, "task.t.secret.PG.encode", "base64").unwrap();
        let held = std::fs::read_to_string(&p).unwrap();
        match set(&p, "task.t.secret.PG.key", "k") {
            Err(ManageError::InvalidValue(_, detail, _)) => {
                assert!(detail.contains("not both"), "{detail}")
            }
            other => panic!("{:?}", other.map(|w| w.outcome)),
        }
        assert!(unset(&p, "task.t.secret.PG.from").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), held);
        match set(&p, "task.t.secret.PG.encode", "true") {
            Err(ManageError::InvalidValue(_, detail, _)) => {
                assert!(detail.contains("unknown `encode` `true`"), "{detail}")
            }
            other => panic!("{:?}", other.map(|w| w.outcome)),
        }
        unset(&p, "task.t.secret.PG").unwrap();
        set(&p, "task.t.secret.PG.key", "k").unwrap();

        let broken = format!("{base}[task.t.secret.PG]\nencode = \"base64\"\n");
        let p = doc_at(tmp.path(), &broken);
        assert!(matches!(
            set(&p, "task.t.description", "x"),
            Err(ManageError::LayerRefused(_))
        ));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), broken);
        set(&p, "task.t.secret.PG.from", "env://Y").unwrap();
    }

    /// A profile and a bundle file declare their tasks at the top level, where the layer reading
    /// finds them, so a task credential in either is held to the same reading.
    #[test]
    fn a_task_credential_in_a_profile_or_a_bundle_file_is_held_to_the_same_reading() {
        let home = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        for (dir, text) in [
            ("apps", "cmd = \"my\"\n[task.t]\ncmd = [\"true\"]\n"),
            ("bundles", "[task.t]\ncmd = [\"true\"]\n"),
        ] {
            let at = home.path().join("sbx").join(dir);
            std::fs::create_dir_all(&at).unwrap();
            let p = at.join("my.toml");
            std::fs::write(&p, text).unwrap();
            match set(&p, "task.t.secret.PG.encode", "base64") {
                Err(ManageError::InvalidValue(_, detail, _)) => {
                    assert!(detail.contains(TASK_DROPPED), "{dir}: {detail}")
                }
                other => panic!("{dir}: {:?}", other.map(|w| w.outcome)),
            }
            assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "{dir}");
        }
    }

    /// A file of `bundles/` or `net-groups/` is read whole by the loader, which drops it whole when
    /// it does not read, so a write that would leave it unreadable is refused with the parser's
    /// reason and the file left as it was; the same key in a file elsewhere is a layer's unknown
    /// key. A file already broken is repaired by the write that repairs it, and refused for any
    /// other.
    #[test]
    fn a_bundle_or_group_file_the_loader_would_drop_is_refused_at_the_write() {
        let home = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let bundles = home.path().join("sbx/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        let p = bundles.join("b.toml");
        let healthy = "[packages]\nx = \"mise:x\"\n";
        for (key, retry) in [
            ("allow", Retry::Add),
            ("deny", Retry::Add),
            ("mute", Retry::Add),
            ("shared_credential", Retry::Edit),
            ("reserve", Retry::Edit),
        ] {
            std::fs::write(&p, healthy).unwrap();
            match set(&p, key, "x") {
                Err(ManageError::InvalidValue(k, detail, got)) => {
                    assert_eq!(k, key);
                    assert_eq!(got, retry, "{key}: {detail}");
                    assert!(
                        detail.contains("the bundle file would no longer read as a bundle")
                            && detail.contains(&format!("the value at `{key}`")),
                        "{key}: {detail}"
                    );
                }
                other => panic!("{key}: {:?}", other.map(|w| w.outcome)),
            }
            assert_eq!(std::fs::read_to_string(&p).unwrap(), healthy, "{key}");
        }
        // A command is also a string, so a word that is not one is written as one.
        std::fs::write(&p, healthy).unwrap();
        set(&p, "provision", "true").unwrap();
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains("provision = \"true\"")
        );

        let broken = "allow = \"x\"\n[packages]\nx = \"mise:x\"\n";
        std::fs::write(&p, broken).unwrap();
        set(&p, "allow", r#"["x"]"#).unwrap();
        std::fs::write(&p, broken).unwrap();
        unset(&p, "allow").unwrap();
        std::fs::write(&p, broken).unwrap();
        assert!(
            matches!(
                set(&p, "packages.y", "mise:y"),
                Err(ManageError::LayerRefused(_))
            ),
            "an edit that leaves the bundle unreadable is refused"
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), broken);

        let groups = home.path().join("sbx/net-groups");
        std::fs::create_dir_all(&groups).unwrap();
        let g = groups.join("g.toml");
        std::fs::write(&g, "entries = [\"a.test\"]\n").unwrap();
        match set(&g, "entries", "[1]") {
            Err(ManageError::InvalidValue(_, detail, _)) => assert!(
                detail.contains("the group file would no longer read as an egress group"),
                "{detail}"
            ),
            other => panic!("{:?}", other.map(|w| w.outcome)),
        }
        assert_eq!(
            std::fs::read_to_string(&g).unwrap(),
            "entries = [\"a.test\"]\n"
        );
        let fresh = groups.join("h.toml");
        let added = add(&fresh, "entries", "a.test").unwrap();
        assert!(added.notes.is_empty(), "{:?}", added.notes);
        let written = set(&fresh, "entriess", "x").unwrap();
        assert_eq!(
            written.notes,
            vec![super::super::load::unknown_group_key("h", "entriess")]
        );

        // The same key outside those directories is a layer's, which does not know it.
        let elsewhere = home.path().join("b.toml");
        std::fs::write(&elsewhere, healthy).unwrap();
        assert!(set(&elsewhere, "allow", "x").is_ok());
    }

    /// Every shipped app profile, bundle and egress group passes the gate read as what it is: the
    /// layer reading each of them also goes through must refuse nothing a sound one carries.
    #[test]
    fn every_shipped_profile_bundle_and_group_passes_the_write_gate() {
        for (dir, shape) in [
            ("examples/bundle", ConfigShape::Bundle),
            ("examples/net-groups", ConfigShape::Group),
            ("examples/app", ConfigShape::Profile),
        ] {
            let files = super::super::catalogue_tests::shipped_files(dir);
            assert!(!files.is_empty(), "{dir} ships files");
            for path in files {
                let text = std::fs::read_to_string(&path).unwrap();
                let doc = text.parse::<DocumentMut>().unwrap();
                if let Err(e) = validate_layer("", &doc, shape) {
                    panic!("{}: {e}", path.display());
                }
            }
        }
    }

    /// A bundle file is read as its bundle and a profile as its app, at their place in the config
    /// directory: a field only they carry is no note, and a key they do not have is named the way
    /// the loader names it.
    #[test]
    fn a_bundle_file_and_a_profile_are_noted_as_the_loader_reads_them() {
        let home = crate::testutil::TmpDir::new();
        let _lock = crate::testutil::env_lock();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let base = "[packages]\nx = \"mise:x\"\n[secret.\"h.example\"]\nfrom = \"env://Y\"\n\
                    [task.t]\ncmd = [\"true\"]\n[open.web]\ncmd = [\"true\"]\n";
        let bundles = home.path().join("sbx/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        let p = bundles.join("b.toml");
        for key in ["allow", "deny", "accepts_fresh_releases"] {
            std::fs::write(&p, base).unwrap();
            let added = add(&p, key, "x.test").unwrap_or_else(|e| panic!("{key}: {e}"));
            assert!(added.notes.is_empty(), "{key}: {:?}", added.notes);
        }
        for (key, note) in [
            ("cmd", "bundle `b`: ignoring unknown key `cmd`".to_string()),
            (
                "task.t.cmdd",
                "bundle `b`: ignoring unknown key `cmdd` under `[task.t]`".to_string(),
            ),
            (
                "open.web.typo",
                "bundle `b`: ignoring unknown key `typo` under `[open.web]`".to_string(),
            ),
        ] {
            std::fs::write(&p, base).unwrap();
            let written = set(&p, key, "x").unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(written.notes.len(), 1, "{key}: {:?}", written.notes);
            assert!(
                written.notes[0].starts_with(&note),
                "{key}: {:?}",
                written.notes
            );
        }

        let apps = home.path().join("sbx/apps");
        std::fs::create_dir_all(&apps).unwrap();
        let p = apps.join("my.toml");
        std::fs::write(&p, "cmd = \"my\"\n").unwrap();
        assert!(set(&p, "home_scope", "project").unwrap().notes.is_empty());
        let written = set(&p, "cmdd", "z").unwrap();
        assert_eq!(written.notes.len(), 1, "{:?}", written.notes);
        let file = crate::diag::visible_path(&p);
        assert!(
            written.notes[0].starts_with(&format!("{file}: ignoring unknown key `cmdd`")),
            "{:?}",
            written.notes
        );
    }

    /// A `[task.defaults]` no operation inherits from, under an app or in a bundle's or a profile's
    /// file, is a table the load ignores: a write into it says so each time and is no write that
    /// asks for trust, and the one at the top level of a config is read and earns no note.
    #[test]
    fn a_write_into_a_task_defaults_no_app_reads_says_the_load_ignores_it() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        let task = "[task.t]\ncmd = [\"true\"]\n";
        for (at, text, key) in [
            (
                home.path().join(".sbx.toml"),
                "[app.a]\ncmd = \"x\"\n[app.a.task.t]\ncmd = [\"true\"]\n".to_string(),
                "app.a.task.defaults",
            ),
            (
                sbx.join("apps/p.toml"),
                format!("cmd = \"x\"\n{task}"),
                "task.defaults",
            ),
            (
                sbx.join("bundles/b.toml"),
                task.to_string(),
                "task.defaults",
            ),
        ] {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, &text).unwrap();
            for (field, value) in [("timeout", "1m"), ("timeout", "2m"), ("max_output", "1MiB")] {
                let written = set(&at, &format!("{key}.{field}"), value).unwrap();
                assert!(written.ignored, "{key}.{field} in {text:?}");
                assert!(
                    written.notes.len() == 1
                        && written.notes[0].contains("ignoring `[task.defaults]`"),
                    "{key}.{field} in {text:?}: {:?}",
                    written.notes
                );
            }
            let gone = unset(&at, key).unwrap();
            assert!(gone.ignored && gone.notes.is_empty(), "{:?}", gone.notes);
        }
        // The write that creates the `[task]` around it changes nothing more, an app or a bare
        // layer holding it. One that creates the app does: the app is declared.
        let at = doc_at(home.path(), "[app.a]\ncmd = \"x\"\n");
        for (key, ignored) in [
            ("app.a.task.defaults.timeout", true),
            ("app.b.task.defaults.timeout", false),
        ] {
            let written = set(&at, key, "1m").unwrap();
            assert_eq!(written.ignored, ignored, "{key}");
            assert!(
                written.notes.len() == 1 && written.notes[0].contains("ignoring `[task.defaults]`"),
                "{key}: {:?}",
                written.notes
            );
        }
        let at = doc_at(home.path(), "gpu = false\n");
        let written = set(&at, "task.defaults.typo", "1").unwrap();
        assert!(written.ignored && written.notes.len() == 1);
        // A default that is read is no such write, nor is an entry.
        for (key, value) in [("task.defaults.timeout", "1m"), ("task.n.typo", "1")] {
            let at = doc_at(home.path(), "gpu = false\n");
            assert!(!set(&at, key, value).unwrap().ignored, "{key}");
        }
        let layer = doc_at(home.path(), task);
        let written = set(&layer, "task.defaults.timeout", "1m").unwrap();
        assert!(!written.ignored && written.notes.is_empty());
    }

    /// An import says of the file it installed what the next write to that file would be refused
    /// for, and of a file that write would go through the keys the load ignores, with one of each
    /// family the gate judges: a rule, a credential group, a secret, a task, a fixed-set value. A
    /// group's fault is named by the verb that shows each entry with its reason. The `contract` a
    /// profile is launched without is left to the posture the import prints. Nothing is said of a
    /// file of the shipped catalogue.
    #[test]
    fn an_import_says_what_the_next_write_to_its_file_is_refused_for() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let sbx = home.path().join("sbx");
        let notes_of = |dir: &str, text: &str| {
            let p = sbx.join(dir).join("x.toml");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            let notes = import_notes(&p, text.as_bytes(), &mut Vec::new());
            let next = if dir == "net-groups" {
                add(&p, "entries", "next.test").map(|_| ())
            } else {
                set(&p, "env.NEXT", "1").map(|_| ())
            };
            (p, notes, next)
        };
        for (dir, text, fault) in [
            ("bundles", "allow = [\"bad!!!\"]\n", "bad!!!"),
            ("bundles", "deny = [\"bad!!!\"]\n", "bad!!!"),
            (
                "bundles",
                "shared_credential = [[\"only.test\"]]\n",
                "only.test",
            ),
            ("bundles", "[secret.\"h.test\"]\nheader = \"X\"\n", "h.test"),
            (
                "bundles",
                "[task.t]\ncmd = [\"a\"]\nstdout = \"bogus\"\n",
                "task.t.stdout",
            ),
            (
                "apps",
                "cmd = \"x\"\n[network]\nmode = \"deny\"\nallow = [\"bad!!!\"]\n",
                "bad!!!",
            ),
            (
                "apps",
                "cmd = \"x\"\n[task.t]\ncmd = [\"a\"]\nstdout = \"bogus\"\n",
                "task.t.stdout",
            ),
            ("apps", "cmd = \"x\"\nhome_scope = \"bogus\"\n", "bogus"),
        ] {
            let (p, notes, next) = notes_of(dir, text);
            assert!(
                matches!(next, Err(ManageError::LayerRefused(_))),
                "{text:?}: {next:?}"
            );
            assert_eq!(notes.len(), 1, "{text:?}: {notes:?}");
            let file = crate::diag::visible_path(&p);
            assert!(
                notes[0].starts_with(&format!("{file} is refused as it stands ("))
                    && notes[0].contains(fault)
                    && notes[0].contains(REPAIR_AS_IT_STANDS),
                "{text:?}: {notes:?}"
            );
        }
        for entry in ["bad!!!", "@nested"] {
            let (_, notes, next) = notes_of("net-groups", &format!("entries = [\"{entry}\"]\n"));
            assert!(
                matches!(next, Err(ManageError::LayerRefused(_))),
                "{entry}: {next:?}"
            );
            assert_eq!(
                notes,
                ["some entries will not resolve in `x` — inspect with `sbx net groups x`"]
            );
        }
        for (dir, text, key) in [
            (
                "bundles",
                "[task.t]\ncmd = [\"a\"]\ntypo = 1\n",
                Some("typo"),
            ),
            (
                "apps",
                "cmd = \"x\"\n[network]\nmode = \"deny\"\ntypo = 1\n",
                Some("typo"),
            ),
            // The file's author spelled the key, and its line break starts no line of the note.
            ("apps", "cmd = \"x\"\n\"ty\\npo\" = 1\n", Some("ty\npo")),
            ("apps", "cmd = \"x\"\n[contract]\ntext = \"t\"\n", None),
            ("apps", "cmd = \"x\"\nuse = [\"not-here\"]\n", None),
            ("bundles", "allow = [\"@not-here\"]\n", None),
            ("net-groups", "entries = [\"a.test\"]\n", None),
        ] {
            let (_, notes, next) = notes_of(dir, text);
            assert!(next.is_ok(), "{text:?}: {next:?}");
            match key {
                Some(key) => assert!(
                    notes.len() == 1
                        && notes[0].contains(&format!("`{}`", crate::diag::visible(key)))
                        && !notes[0].contains('\n'),
                    "{text:?}: {notes:?}"
                ),
                None => assert!(notes.is_empty(), "{text:?}: {notes:?}"),
            }
        }
        for (from, dir) in [
            ("examples/app", "apps"),
            ("examples/bundle", "bundles"),
            ("examples/net-groups", "net-groups"),
        ] {
            for shipped in super::super::catalogue_tests::shipped_files(from) {
                let text = std::fs::read(&shipped).unwrap();
                let p = sbx.join(dir).join(shipped.file_name().unwrap());
                let notes = import_notes(&p, &text, &mut Vec::new());
                assert!(notes.is_empty(), "{}: {notes:?}", shipped.display());
            }
        }
    }

    /// The notes are counted, not compared as sets: a second entry carrying a misspelling the first
    /// already had introduces one. A profile is read as its app, so its own fields are known; and a
    /// file the loader refused before the write had no load to name its keys, so the write names
    /// them all.
    #[test]
    fn the_notes_a_write_introduces_are_counted_and_read_the_way_the_loader_reads_the_file() {
        let doc = |text: &str| text.parse::<DocumentMut>().unwrap();
        let one = "[[binds]]\npath = \"/a\"\ntypo = 1\n[[binds]]\npath = \"/a\"\n";
        let two = "[[binds]]\npath = \"/a\"\ntypo = 1\n[[binds]]\npath = \"/a\"\ntypo = 1\n";
        let new = introduced_notes(Path::new("f.toml"), one, &doc(two), ConfigShape::Layer);
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].contains("`typo`"), "{new:?}");
        assert!(
            introduced_notes(Path::new("f.toml"), two, &doc(two), ConfigShape::Layer).is_empty()
        );

        let profile = "cmd = \"my\"\nuse = [\"b\"]\ncmdd = \"z\"\n";
        let new = introduced_notes(
            Path::new("apps/my.toml"),
            "cmd = \"my\"\n",
            &doc(profile),
            ConfigShape::Profile,
        );
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(
            new[0].starts_with("apps/my.toml: ignoring unknown key `cmdd`"),
            "{new:?}"
        );
        assert!(new[0].contains("on an app"), "{new:?}");

        let refused = "gpuu = 1\n[fs]\nreadonly = \"x\"\n";
        let repaired = "gpuu = 1\n[fs]\nreadonly = [\"x\"]\n";
        let new = introduced_notes(
            Path::new("f.toml"),
            refused,
            &doc(repaired),
            ConfigShape::Layer,
        );
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].contains("`gpuu`"), "{new:?}");
    }

    /// A `from` the file alone shows the loader cannot read is refused at the write, in every table
    /// that declares host secrets, as a single ref, a list and each element of one, with the reason
    /// the loader would drop it for, or the whole task for one of its `inject`; a scheme only a
    /// plugin claims is left to the plugins. A file that already holds such a `from` is refused for
    /// it as it stands, and the repair passes.
    #[test]
    fn a_from_the_file_alone_shows_unreadable_is_refused_with_the_loaders_reason() {
        let _lock = crate::testutil::env_lock();
        let tmp = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", tmp.path());
        let layer = "[task.t]\ncmd = [\"true\"]\n[app.my]\ncmd = \"my\"\n[app.my.task.t]\n\
                     cmd = [\"true\"]\n";
        let bundle = "[task.t]\ncmd = [\"true\"]\n";
        let tables = [
            (layer, r#"secret."h.example""#),
            (layer, r#"task.t.inject."h.example""#),
            (layer, r#"app.my.secret."h.example""#),
            (layer, r#"app.my.task.t.inject."h.example""#),
            (bundle, r#"secret."h.example""#),
            (bundle, r#"task.t.inject."h.example""#),
        ];
        let at = |text: &str| match text == bundle {
            true => bundle_at(tmp.path(), text),
            false => doc_at(tmp.path(), text),
        };
        let refusals = [
            ("env:Y", "needs a scheme"),
            ("[]", "`from` is an empty list"),
            (r#"["env://A", "env:B"]"#, "needs a scheme"),
            (r#"["env:A", "env://B"]"#, "needs a scheme"),
            (
                "env://A=B",
                "`A=B` is not a valid environment variable name",
            ),
            ("file://relative/path", "must be an absolute path"),
            ("sops://#k", "a sops source needs a file path"),
        ];
        for (base, table) in tables {
            let key = format!("{table}.from");
            let dropped = match table.contains("inject") {
                true => TASK_DROPPED,
                false => SECRET_DROPPED,
            };
            for (value, why) in refusals {
                let p = at(base);
                let err = set(&p, &key, value).unwrap_err();
                let said = err.to_string();
                assert!(said.contains(why), "{key} = {value}: {said}");
                assert_eq!(said.matches(key.as_str()).count(), 1, "{value}: {said}");
                assert!(said.contains(dropped), "{key} = {value}: {said}");
                assert_eq!(
                    std::fs::read_to_string(&p).unwrap(),
                    base,
                    "{key} = {value}"
                );
            }
            // A scheme no built-in resolver claims is the installed plugins' to answer.
            let p = at(base);
            set(&p, &key, "vault://x").expect("a plugin's scheme is not read here");
        }
        // The array-of-tables form is read entry by entry, and a file that holds such a `from` is
        // refused for it as it stands, until the repair.
        let held = "[[secret.\"m.example\"]]\nfrom = \"env://A\"\n[[secret.\"m.example\"]]\n\
                    from = \"env:B\"\n";
        let p = doc_at(tmp.path(), held);
        let err = set(&p, "gpu", "true").unwrap_err();
        let said = err.to_string();
        assert!(matches!(err, ManageError::LayerRefused(_)), "{said}");
        assert!(said.contains("needs a scheme"), "{said}");
        let p = doc_at(tmp.path(), "[secret.\"h.example\"]\nfrom = \"env:Y\"\n");
        let err = set(&p, "gpu", "true").unwrap_err();
        assert!(matches!(err, ManageError::LayerRefused(_)), "{err}");
        set(&p, r#"secret."h.example".from"#, "env://Y").expect("the repair");
        set(&p, "gpu", "true").expect("the file repaired, the edit passes");
    }

    /// A host secret the loader would drop for what its own entry says is refused, in the loader's
    /// words, wherever the loader reads one: a key sbx does not know, which may be a restriction
    /// misspelled, a host no credential is sent to, a kind, a header, a type or a name it does not
    /// take, a signer beside the header it would set, a program list it
    /// cannot read. What a `[secret.defaults]` or an installed plugin may answer is written: the
    /// header or the type left out, a key to expand, a scheme or a signer unknown here.
    #[test]
    fn a_host_secret_at_fault_by_itself_is_refused_in_the_loaders_words() {
        let tmp = crate::testutil::TmpDir::new();
        let held = "[secret.\"a.test\"]\nfrom = \"env://Y\"\n";
        let task = "[task.t]\ncmd = [\"sh\"]\n";
        for (before, key, val, why) in [
            ("", r#"secret."*.test".from"#, "env://Y", "concrete host"),
            ("", r#"secret."re:a".from"#, "env://Y", "concrete host"),
            (
                "",
                r#"secret."tcp://a.test:1".from"#,
                "env://Y",
                "remove the `tcp://`",
            ),
            (
                "",
                r#"secret."{GET} a.test".from"#,
                "env://Y",
                "no method prefix",
            ),
            ("", r#"app.demo.secret."*.test".key"#, "k", "concrete host"),
            (
                task,
                r#"task.t.inject."*.test".from"#,
                "env://Y",
                "concrete host",
            ),
            (
                held,
                r#"secret."a.test".byy"#,
                "[\"git\"]",
                "unknown key `byy`",
            ),
            (
                "[app.demo.secret.\"a.test\"]\nfrom = \"env://Y\"\n",
                r#"app.demo.secret."a.test".byy"#,
                "[\"git\"]",
                "unknown key `byy`",
            ),
            (
                "[task.t]\ncmd = [\"sh\"]\n[task.t.inject.\"a.test\"]\nfrom = \"env://Y\"\n",
                r#"task.t.inject."a.test".byy"#,
                "[\"git\"]",
                "unknown key `byy`",
            ),
            (
                held,
                "secret.\"a.test\".\"a\nsbx: note: forged\"",
                "1",
                r"unknown key `a\x0asbx: note: forged`",
            ),
            (held, r#"secret."a.test".kind"#, "cookie", "unknown kind"),
            (held, r#"secret."a.test".header"#, "a b", "HTTP token"),
            (held, r#"secret."a.test".header"#, "Host", "sbx's to write"),
            (
                held,
                r#"secret."a.test".header"#,
                "Proxy-Authorization",
                "sbx's to write",
            ),
            (held, r#"secret."a.test".type"#, "digest", "unknown `type`"),
            (
                held,
                r#"secret."a.test".prefix"#,
                "a\tb",
                "control character",
            ),
            (held, r#"secret."a.test".name"#, "a b", "`name` contains"),
            (held, r#"secret."a.test".by"#, "[\"a/b\"]", "relative path"),
            (held, r#"secret."a.test".by"#, "[]", "names no program"),
            (held, r#"secret."a.test".by_other"#, "deny", "without `by`"),
            (
                "[secret.\"a.test\"]\nfrom = \"env://Y\"\nheader = \"A\"\n",
                r#"secret."a.test".sign"#,
                "s",
                "`sign` and `header`",
            ),
            (
                "[secret.\"a.test\"]\nfrom = \"env://Y\"\nsign = \"s\"\n",
                r#"secret."a.test".type"#,
                "raw",
                "`sign` and `type`",
            ),
            (
                "[secret.\"a.test\"]\nfrom = \"env://Y\"\nsign = \"s\"\n",
                r#"secret."a.test".prefix"#,
                "p",
                "`sign` and `prefix`",
            ),
        ] {
            let p = doc_at(tmp.path(), before);
            let err = set(&p, key, val).expect_err(key).to_string();
            assert!(err.contains(why), "{key}: {err}");
            let dropped = match key.starts_with("task.") {
                true => TASK_DROPPED,
                false => SECRET_DROPPED,
            };
            assert!(err.contains(dropped), "{key}: {err}");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), before, "{key}");
        }
        for (before, key, val) in [
            ("", r#"secret."a.test".from"#, "env://Y"),
            ("", r#"secret."a.test:8443".from"#, "zzz://Y"),
            ("", r#"secret."https://a.test/v1".key"#, "k"),
            (held, r#"secret."a.test".sign"#, "absent"),
            (held, r#"secret."a.test".prefix"#, "p"),
            (held, r#"secret."a.test".header"#, "X-A"),
            (held, r#"secret."a.test".type"#, "basic"),
            (held, r#"secret."a.test".by"#, "[\"git\"]"),
        ] {
            let p = doc_at(tmp.path(), before);
            set(&p, key, val).expect(key);
        }
        // A file that holds two faults is refused for them as it stands, and repaired one by one; a
        // host no credential goes to is taken out.
        let two = format!("{held}header = \"a b\"\ntype = \"digest\"\n");
        let wild = held.replace("a.test", "*.test");
        let unknown = format!("{held}byy = [\"git\"]\n");
        let repairs: [(&str, &[(&str, &str)]); 3] = [
            (
                &two,
                &[
                    (r#"secret."a.test".header"#, "X-A"),
                    (r#"secret."a.test".type"#, "raw"),
                ],
            ),
            (&wild, &[(r#"secret."*.test""#, "")]),
            (&unknown, &[(r#"secret."a.test".byy"#, "")]),
        ];
        for (file, steps) in repairs {
            let p = doc_at(tmp.path(), file);
            for (key, val) in steps {
                let err = set(&p, "gpu", "true").expect_err(key);
                assert!(matches!(err, ManageError::LayerRefused(_)), "{key}: {err}");
                match val.is_empty() {
                    true => assert!(unset(&p, key).expect(key).outcome, "{key}"),
                    false => drop(set(&p, key, val).expect(key)),
                }
            }
            set(&p, "gpu", "true").expect("the file repaired, the edit passes");
        }
    }

    /// A host secret the loader would drop for its source form is refused, and the refusal names a
    /// way out that works. The usual way in is an unquoted host, which splits on its dots and sends
    /// the source into a table under the first of them: the refusal names the quoted key, and that
    /// key, written next, declares the host meant.
    #[test]
    fn a_secret_left_without_one_source_form_is_refused_with_the_key_that_declares_it() {
        let tmp = crate::testutil::TmpDir::new();
        let read = |p: &Path| std::fs::read_to_string(p).unwrap();
        let hosts = |p: &Path, app: Option<&str>| -> Vec<String> {
            let raw = super::super::schema::parse(read(p).as_bytes()).unwrap();
            let section = match app {
                Some(name) => raw.app.get(name).and_then(|a| a.secret.clone()),
                None => raw.secret,
            };
            section
                .map(|s| s.hosts.into_keys().collect())
                .unwrap_or_default()
        };
        // The command the refusal names, its key one word to the shell that reads the line.
        let setting = |key: &str| format!("segment: `sbx config set '{key}' <value>`");
        for (key, val, meant, app, host) in [
            (
                "secret.h.example.from",
                "env://Y",
                r#"secret."h.example".from"#,
                None,
                "h.example",
            ),
            (
                "secret.api.example.com.key",
                "github_token",
                r#"secret."api.example.com".key"#,
                None,
                "api.example.com",
            ),
            (
                "app.demo.secret.h.example.from",
                "env://Y",
                r#"app.demo.secret."h.example".from"#,
                Some("demo"),
                "h.example",
            ),
            (
                r#"app."my.app".secret.h.example.from"#,
                "env://Y",
                r#"app."my.app".secret."h.example".from"#,
                Some("my.app"),
                "h.example",
            ),
        ] {
            let p = doc_at(tmp.path(), "");
            let err = set(&p, key, val).expect_err(key).to_string();
            assert!(err.contains(&setting(meant)), "{key}: {err}");
            assert!(
                !err.contains("set `key` or `from`"),
                "{key}: the source was set, in the wrong table: {err}"
            );
            assert_eq!(read(&p), "", "{key}: nothing was written");
            set(&p, meant, val).expect(meant);
            assert_eq!(hosts(&p, app), [host], "{meant}:\n{}", read(&p));
        }
        // The same refusal for every other table of host secrets the loader reads in a layer: a
        // task's `inject`, at the top level and under an app.
        for (key, meant) in [
            (
                "task.t.inject.h.example.from",
                r#"task.t.inject."h.example".from"#,
            ),
            (
                "app.demo.task.t.inject.h.example.from",
                r#"app.demo.task.t.inject."h.example".from"#,
            ),
        ] {
            let p = doc_at(tmp.path(), "");
            let err = set(&p, key, "env://Y").expect_err(key).to_string();
            assert!(err.contains(&setting(meant)), "{key}: {err}");
            set(&p, meant, "env://Y").expect(meant);
            assert_eq!(
                get(&p, meant).unwrap().as_deref(),
                Some("env://Y"),
                "{meant}"
            );
        }
        // A file that already holds the misplaced table: the quoted key alone would leave it, so
        // the refusal names the `unset` first, and the two run in that order.
        let p = doc_at(tmp.path(), "[secret.h.example]\nfrom = \"env://Y\"\n");
        let quoted = r#"secret."h.example".from"#;
        let err = set(&p, quoted, "env://Y")
            .expect_err("the misplaced table stays")
            .to_string();
        assert!(
            err.contains(&format!(
                "segment: `sbx config unset secret.h`, then `sbx config set '{quoted}' <value>`"
            )),
            "{err}"
        );
        assert!(unset(&p, "secret.h").unwrap().outcome);
        set(&p, quoted, "env://Y").expect(quoted);
        assert_eq!(hosts(&p, None), ["h.example"], "{}", read(&p));
        // Under an app whose name carries a dot, the table to take out is quoted as well.
        let p = doc_at(
            tmp.path(),
            "[app.\"my.app\".secret.h.example]\nfrom = \"env://Y\"\n",
        );
        let quoted = r#"app."my.app".secret."h.example".from"#;
        let err = set(&p, quoted, "env://Y").expect_err(quoted).to_string();
        let first = r#"segment: `sbx config unset 'app."my.app".secret.h'`, then `"#;
        assert!(err.contains(first), "{err}");
        // A header written ahead of its source, and a source taken from under its header: the
        // refusal says to set the source first or to take the host out whole, and the latter runs.
        let whole = r#"take it out whole with `sbx config unset 'secret."a.com"'`"#;
        let p = doc_at(tmp.path(), "");
        let err = set(&p, r#"secret."a.com".header"#, "X-Key")
            .expect_err("the host has no source yet")
            .to_string();
        assert!(
            err.contains("set its source first") && err.contains(whole),
            "{err}"
        );
        let p = doc_at(
            tmp.path(),
            "[secret.\"a.com\"]\nfrom = \"env://K\"\nheader = \"X-Key\"\n",
        );
        let err = unset(&p, r#"secret."a.com".from"#)
            .expect_err("the header would stay with no source")
            .to_string();
        assert!(err.contains(whole), "{err}");
        assert!(unset(&p, r#"secret."a.com""#).unwrap().outcome);
        assert!(hosts(&p, None).is_empty(), "{}", read(&p));
        // Both forms at once, and one secret of several to a host.
        let p = doc_at(tmp.path(), "[secret.\"a.com\"]\nfrom = \"env://K\"\n");
        let err = set(&p, r#"secret."a.com".key"#, "github_token")
            .expect_err("a key beside a from")
            .to_string();
        assert!(err.contains("not both"), "{err}");
        let p = doc_at(tmp.path(), "");
        let several = r#"[{ from = "env://K", header = "A" }, { header = "B" }]"#;
        let err = set(&p, r#"secret."a.com""#, several)
            .expect_err("the second secret has no source")
            .to_string();
        assert!(err.contains("set its source first"), "{err}");
        // `[secret.defaults]` is no host, and needs no source of its own.
        set(&p, "secret.defaults.header", "Authorization").expect("the defaults are no host");
    }

    #[test]
    fn a_quoted_key_segment_keeps_its_dots() {
        // Every secret is keyed by host, so every secret key contains dots — and splitting on all
        // of them would walk straight through the quotes and build `secret.'"api'.example.'com"'`,
        // a nonsense table the schema accepts, so the write would be *reported as a success*. A
        // silent wrong write on a credential is the worst shape a bug can take here.
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(set(&p, r#"secret."api.example.com".from"#, "env://K").is_ok());
        assert!(set(&p, r#"secret."api.example.com".header"#, "X-Key").is_ok());
        assert!(set(&p, r#"secret."api.example.com".type"#, "raw").is_ok());
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains(r#"[secret."api.example.com"]"#),
            "the host stays one segment:\n{after}"
        );
        assert!(
            !after.contains(r#"'"api'"#),
            "no segment may be split mid-quote:\n{after}"
        );
        assert!(
            super::super::schema::parse(after.as_bytes()).is_ok(),
            "and the layer parses:\n{after}"
        );
        // It reads back through the same path, and unsets through it.
        assert_eq!(
            get(&p, r#"secret."api.example.com".from"#)
                .unwrap()
                .as_deref(),
            Some("env://K")
        );
        assert!(
            unset(&p, r#"secret."api.example.com".header"#)
                .unwrap()
                .outcome
        );
        // An unbalanced quote is refused rather than swallowing the rest of the key.
        assert!(matches!(
            set(&p, r#"secret."api.example.com.from"#, "x"),
            Err(ManageError::BadKey(_))
        ));
    }

    #[test]
    fn add_writes_an_entry_in_its_natural_type() {
        // `forward` is a list of ports. A string entry there fails validation, which would leave the
        // field with no CLI way in at all — so an entry takes the same natural type `set` gives a
        // single value, and falls back to a string when that does not validate.
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(add(&p, "forward", "1455").unwrap().outcome);
        assert!(add(&p, "forward", "8080").unwrap().outcome);
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains("forward = [1455, 8080]"),
            "ports are integers, not strings:\n{after}"
        );
        // A list of strings is unaffected: the guess is validated, not trusted.
        assert!(add(&p, "seccomp.allow", "ptrace").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"allow = ["ptrace"]"#),
            "a string entry stays a string"
        );
    }

    #[test]
    fn a_parent_created_only_to_reach_a_leaf_renders_no_empty_header() {
        // `[task]` above `[task.build]`, or `[network]` above `[network.groups]`, reads like a table
        // someone started and left blank. The parent exists to be walked through, so it is implicit.
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(set(&p, "task.build.description", "Build").is_ok());
        assert!(
            add(&p, "network.groups.infra", "api.example.com")
                .unwrap()
                .outcome
        );
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            !after.contains("[task]\n") && !after.contains("[network]\n"),
            "no empty parent header:\n{after}"
        );
        assert!(
            after.contains("[task.build]") && after.contains("[network.groups]"),
            "{after}"
        );
    }

    #[test]
    fn get_set_unset_descend_into_an_inline_table() {
        // A key inside `network = { ... }` must be readable, settable, and removable — the inline
        // form is a first-class shape the same module authors elsewhere, not an absent key.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = { mode = \"deny\", stats = true }\n");
        assert_eq!(get(&p, "network.mode").unwrap().as_deref(), Some("deny"));
        // set a new inline key and flip an existing one
        assert_eq!(
            set(&p, "network.stats", "false").unwrap().outcome,
            SetOutcome::Updated,
            "stats existed"
        );
        assert_eq!(get(&p, "network.stats").unwrap().as_deref(), Some("false"));
        assert!(unset(&p, "network.stats").unwrap().outcome, "stats removed");
        assert_eq!(get(&p, "network.stats").unwrap(), None);
        // the field stays inline and valid after editing
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains('{'), "still inline:\n{after}");
        assert!(super::super::schema::parse(after.as_bytes()).is_ok());
    }

    #[test]
    fn get_strips_a_trailing_comment_from_a_non_string_scalar() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[limits]\ntasks_max = 4096 # tuned\n");
        assert_eq!(
            get(&p, "limits.tasks_max").unwrap().as_deref(),
            Some("4096")
        );
    }

    #[test]
    fn add_egress_rule_refuses_an_unknown_mode_rather_than_reporting_an_inert_rule() {
        // An unknown mode is dropped at resolution, so appending to it would silently be inert.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[network]\nmode = \"bogus\"\n");
        assert!(matches!(
            add_egress_rule(
                &p,
                None,
                EgressList::Allow,
                "example.com",
                Inherited::Nothing
            ),
            Err(ManageError::MalformedNetwork(_))
        ));
    }

    #[test]
    fn unset_removes_a_key_and_reports_existence() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[env]\nFOO = \"bar\"\nBAZ = \"qux\"\n");
        assert!(unset(&p, "env.FOO").unwrap().outcome, "FOO existed");
        assert!(!unset(&p, "env.FOO").unwrap().outcome, "already gone");
        assert!(!unset(&p, "absent.key").unwrap().outcome, "absent parent");
        assert_eq!(get(&p, "env.BAZ").unwrap().as_deref(), Some("qux"));
    }

    /// `unset` asks [`validate_layer`] as `set`, `add` and `remove` do, since a removal costs a
    /// table as readily as a bad value does: one whose required field is taken away no longer
    /// reads, and the loader drops it with only a warning.
    ///
    /// Unasked, the CLI would report such a write as a success and exit 0, so the revert would be
    /// invisible on both sides.
    #[test]
    fn unset_refuses_a_removal_that_would_make_the_loader_drop_the_table() {
        let tmp = crate::testutil::TmpDir::new();
        let before = "network = \"deny\"\n\n[flakes.hello]\nflake = \"{ outputs = _: {}; }\"\nattr = \"default\"\n";
        let p = doc_at(tmp.path(), before);

        // `RawInlineFlake.flake` has no `#[serde(default)]`, so a `[flakes.hello]` left without it
        // no longer reads, and the package it declares goes with it.
        let err = unset(&p, "flakes.hello.flake").expect_err("the removal must be refused");
        assert!(
            matches!(&err, ManageError::InvalidValue(key, ..) if key == "flakes.hello.flake"),
            "got {err:?}"
        );
        assert!(err.to_string().contains("it has no `flake`"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused unset must leave the file exactly as it was"
        );

        // The ordinary removal still goes through, so the guard is not simply refusing everything.
        assert!(
            unset(&p, "flakes.hello.attr").unwrap().outcome,
            "attr is optional"
        );
        assert_eq!(get(&p, "network").unwrap().as_deref(), Some("deny"));
    }

    /// A key set in a table that lacks the one field it is read by is refused for that field, not
    /// for a type that was right, and the field itself mistyped still sends to check it. Whichever
    /// the reason, the refusal names the table as the value that does not read.
    #[test]
    fn a_key_set_before_the_field_its_table_needs_names_that_field() {
        let tmp = crate::testutil::TmpDir::new();
        for (at, other, field, wrong, right) in [
            ("service.s.ready", "timeout", "tcp", "x", "80"),
            ("flakes.f", "attr", "flake", "[]", "{ outputs = _: {}; }"),
            ("secret.defaults.sops", "flie", "file", "[]", "s.yaml"),
            ("secret.defaults.file", "dri", "dir", "[]", "/run/s"),
        ] {
            let before = match at {
                "service.s.ready" => "[service.s]\ncmd = [\"true\"]\n",
                _ => "",
            };
            let p = doc_at(tmp.path(), before);
            let refused = |key: &str, val: &str| match set(&p, &format!("{at}.{key}"), val) {
                Err(ManageError::InvalidValue(_, detail, retry)) => (detail, retry),
                other => panic!("{at}.{key}: {other:?}"),
            };
            let (detail, retry) = refused(other, "5s");
            let lacks = format!("it has no `{field}`, which it needs");
            assert!(detail.contains(&lacks), "{detail}");
            assert!(matches!(retry, Retry::Named), "{at}: {retry:?}");
            assert_eq!(unread_value(&detail), Some(at));
            let (detail, retry) = refused(field, wrong);
            let mistyped = format!("its `{field}` is not the type");
            assert!(detail.contains(&mistyped), "{detail}");
            assert!(matches!(retry, Retry::Edit), "{at}: {retry:?}");
            assert_eq!(unread_value(&detail), Some(at));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), before);
            set(&p, &format!("{at}.{field}"), right).expect("the field first");
            set(&p, &format!("{at}.{other}"), "5s").expect("then the rest");
        }
    }

    /// The gate has to ask the question the loader asks. Parsing the edited document with the
    /// all-or-nothing `schema::parse` while every loader path reads a layer through the recovering
    /// `schema::parse_layer` would leave a file already carrying one mistyped value loading fine —
    /// that key dropped with a warning, the rest applied — and yet refusing every write verb,
    /// naming whichever key had just been typed instead of the one at fault.
    #[test]
    fn a_write_is_judged_the_way_the_loader_reads_the_layer() {
        let tmp = crate::testutil::TmpDir::new();
        // `[network] allow` takes a list, and a bare string there is exactly the single mistyped
        // value `parse_layer` recovers from: `network.allow` goes, the posture and `[env]` stay.
        let before =
            "[env]\nKEEPME = \"yes\"\n\n[network]\nmode = \"deny\"\nallow = \"github.com\"\n";
        let p = doc_at(tmp.path(), before);

        set(&p, "env.FOO", "bar").expect("a drop the file already carried must not block a write");
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains("allow = \"github.com\""),
            "the pre-existing line is the loader's to warn about, not this gate's to rewrite: \
             {after}"
        );
        assert_eq!(get(&p, "env.FOO").unwrap().as_deref(), Some("bar"));
        assert_eq!(get(&p, "env.KEEPME").unwrap().as_deref(), Some("yes"));

        // An edit that takes the layer past what `parse_layer` recovers — a second type error in
        // the same table, which elimination cannot pin on one key — is still refused, and the file
        // is left as it was.
        assert!(
            set(&p, "network.deny", "evil.com").is_err(),
            "a layer the loader would now drop whole must not commit"
        );
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            after,
            "a refused set must leave the file exactly as it was"
        );

        // Witness: a drop the edit itself introduces is refused, and it is that key the message
        // names rather than some pre-existing one.
        let other = crate::testutil::TmpDir::new();
        let clean = doc_at(other.path(), "[network]\nmode = \"deny\"\n");
        let err = set(&clean, "network.allow", "github.com").expect_err("a new drop is refused");
        let ManageError::InvalidValue(_, detail, _) = &err else {
            panic!("got {err:?}");
        };
        assert!(detail.contains("network.allow"), "{detail}");
    }

    #[test]
    fn a_bad_key_is_rejected() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "a = \"b\"\n");
        assert!(matches!(get(&p, ""), Err(ManageError::BadKey(_))));
        assert!(matches!(set(&p, "a..b", "1"), Err(ManageError::BadKey(_))));
    }

    #[test]
    fn add_egress_rule_bootstraps_an_allowlist_for_allow_on_a_fresh_config() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        let out = add_egress_rule(
            &p,
            None,
            EgressList::Allow,
            "github.com",
            Inherited::Nothing,
        )
        .unwrap()
        .outcome;
        assert_eq!(
            out,
            AddOutcome::Added {
                created_mode: Some("deny".into())
            }
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("mode = \"deny\"") && body.contains("allow = [\"github.com\"]"),
            "{body}"
        );
    }

    #[test]
    fn mute_rule_add_and_remove_round_trip_on_a_table() {
        let tmp = crate::testutil::TmpDir::new();
        // A filtering posture already exists (the common `sbx net mute -a <app>` case).
        let p = doc_at(
            tmp.path(),
            "[network]\nmode = \"deny\"\nallow = [\"api.test\"]\n",
        );

        // Add a mute rule → it lands in a `mute` array beside `allow`, the verdict lists untouched.
        let added = add_egress_rule(
            &p,
            None,
            EgressList::Mute,
            "play.googleapis.com",
            Inherited::Nothing,
        )
        .unwrap()
        .outcome;
        assert_eq!(added, AddOutcome::Added { created_mode: None });
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("mute = [\"play.googleapis.com\"]"), "{body}");
        assert!(
            body.contains("allow = [\"api.test\"]"),
            "the allow list is untouched:\n{body}"
        );

        // Adding the same rule again is idempotent.
        assert_eq!(
            add_egress_rule(
                &p,
                None,
                EgressList::Mute,
                "play.googleapis.com",
                Inherited::Nothing
            )
            .unwrap()
            .outcome,
            AddOutcome::AlreadyPresent
        );

        // Remove it → gone; a second removal is a reported no-op.
        let removed =
            remove_egress_rule(&p, None, EgressList::Mute, "play.googleapis.com").unwrap();
        let RemoveOutcome::Removed { text, .. } = &removed else {
            panic!("the rule was present, so it is removed: {removed:?}");
        };
        assert_eq!(
            *text,
            std::fs::read_to_string(&p).unwrap(),
            "the text handed back is the document that was written"
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            !body.contains("play.googleapis.com"),
            "the mute rule is removed:\n{body}"
        );
        assert!(
            !body.contains("mute"),
            "removing the last entry drops the key — no empty `mute = []` residue:\n{body}"
        );
        // The verdict lists it sat beside are untouched by the mute removal.
        assert!(body.contains("allow = [\"api.test\"]"), "{body}");
        assert_eq!(
            remove_egress_rule(&p, None, EgressList::Mute, "play.googleapis.com").unwrap(),
            RemoveOutcome::NotPresent { alike: vec![] }
        );
    }

    /// Over a layer with no network, an app's table that names no `mode` keeps none, so no rule is
    /// added to it, however the table is written. A table that names a posture takes the rule, and
    /// where there is no table yet the verbs answer as where nothing is inherited: an `allow`
    /// names the posture it opens, and the two others have none to join.
    #[test]
    fn a_rule_no_network_would_read_is_refused() {
        let dir = crate::testutil::TmpDir::new();
        let p = dir.join("sbx.toml");
        let add = |held: &str, list| {
            std::fs::write(&p, held).unwrap();
            let out = add_egress_rule(&p, Some("demo"), list, "a.test", Inherited::NoNetwork);
            let left = std::fs::read_to_string(&p).unwrap();
            (out.map(|written| written.outcome), left)
        };
        let every = [EgressList::Allow, EgressList::Deny, EgressList::Mute];
        for held in [
            "[app.demo.network]\ncapture = \"headers\"\n",
            "[app.demo]\nnetwork = { capture = \"headers\" }\n",
        ] {
            for list in every {
                let (out, left) = add(held, list);
                assert!(
                    matches!(out, Err(ManageError::NoNetworkBelow(_))),
                    "{list:?}, {held}: {out:?}"
                );
                assert_eq!(left, held, "{list:?}");
            }
        }
        for held in [
            "[app.demo.network]\nmode = \"deny\"\n",
            "[app.demo]\nnetwork = { mode = \"ask\" }\n",
        ] {
            for list in every {
                let (out, _) = add(held, list);
                let added = AddOutcome::Added { created_mode: None };
                assert_eq!(out.unwrap(), added, "{list:?}, {held}");
            }
        }

        let (out, left) = add("", EgressList::Allow);
        let created_mode = Some("deny".to_string());
        assert_eq!(out.unwrap(), AddOutcome::Added { created_mode }, "{left}");
        let (out, _) = add("", EgressList::Deny);
        assert!(matches!(out, Err(ManageError::DenyNeedsPosture(_))));
        let (out, _) = add("", EgressList::Mute);
        assert!(matches!(out, Err(ManageError::MuteNeedsPosture(_))));
    }

    #[test]
    fn a_layer_inheriting_a_posture_is_written_mode_less_and_takes_every_verb() {
        let dir = crate::testutil::TmpDir::new();
        let p = dir.join("sbx.toml");
        std::fs::write(&p, "packages = {}\n").expect("stage an empty project config");

        // `Absent` here does not mean absent everywhere: the app's profile declares the posture one
        // layer down. Each verb is then legitimate, and none may invent a `mode` — inventing one
        // turns the overlay into a table that replaces the very rules it was meant to join.
        for (list, rule) in [
            (EgressList::Allow, "x.test"),
            (EgressList::Deny, "evil.test"),
            (EgressList::Mute, "noisy.test"),
        ] {
            let out = add_egress_rule(&p, Some("demo"), list, rule, Inherited::FilteringPosture)
                .expect("an inherited posture accepts every list");
            assert_eq!(
                out.outcome,
                AddOutcome::Added { created_mode: None },
                "no mode is created for a layer that inherits one"
            );
        }
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            !body.contains("mode ="),
            "the written table stays mode-less, which is what makes it amend:\n{body}"
        );
        for rule in ["x.test", "evil.test", "noisy.test"] {
            assert!(body.contains(rule), "`{rule}` was written:\n{body}");
        }

        // The same three verbs with nothing inherited: `allow` bootstraps the deny-by-default
        // posture, and the other two refuse rather than write something inert.
        let q = dir.join("other.toml");
        std::fs::write(&q, "packages = {}\n").expect("stage a second project config");
        assert!(matches!(
            add_egress_rule(
                &q,
                Some("demo"),
                EgressList::Deny,
                "evil.test",
                Inherited::Nothing
            ),
            Err(ManageError::DenyNeedsPosture(_))
        ));
        assert!(matches!(
            add_egress_rule(
                &q,
                Some("demo"),
                EgressList::Mute,
                "noisy.test",
                Inherited::Nothing
            ),
            Err(ManageError::MuteNeedsPosture(_))
        ));
        assert_eq!(
            add_egress_rule(
                &q,
                Some("demo"),
                EgressList::Allow,
                "x.test",
                Inherited::Nothing
            )
            .expect("allow bootstraps a posture")
            .outcome,
            AddOutcome::Added {
                created_mode: Some("deny".into())
            }
        );
    }

    #[test]
    fn a_mute_rule_needs_a_filtering_posture() {
        let tmp = crate::testutil::TmpDir::new();
        // No `[network]` at all → a mute would be inert, so it is refused (like a posture-less deny),
        // and nothing is written.
        let p = tmp.path().join(".sbx.toml");
        assert!(matches!(
            add_egress_rule(&p, None, EgressList::Mute, "x.test", Inherited::Nothing),
            Err(ManageError::MuteNeedsPosture(_))
        ));
        assert!(!p.exists(), "a refused mute writes nothing");
    }

    /// The command that trusts a file which changed under a write names it in one word to a shell.
    #[test]
    fn a_file_that_changed_under_a_write_is_named_in_one_word_to_trust() {
        let said = ManageError::ChangedSinceChecked("/a b/.sbx.toml".into()).to_string();
        assert!(said.contains("run `sbx trust '/a b/.sbx.toml'`"), "{said}");
    }

    /// No rule verb takes a `-c` file, so a refusal of a write to one names none: each command it
    /// recommends names the file, the editor among them. The same refusal of a write to the
    /// project's config still names the verb, which reaches it.
    #[test]
    fn a_refusal_after_a_c_flag_names_no_rule_verb() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.path().join("x.toml");
        let flag = format!(" -c {}", path.display());
        let bare = "network = \"deny\"\nproc = \"enforce\"\n";
        for (held, verb, key, value) in [
            ("", "add", "network.allow", "e.test"),
            ("", "add", "app.my.network.deny", "e.test"),
            ("", "add", "proc.deny", "/bin/x"),
            ("", "set", "network.allow", "e.test"),
            ("", "set", "network.allow", "[\"bad!!!\"]"),
            (bare, "set", "network.mode", "allow"),
            (bare, "set", "proc.mode", "ask"),
        ] {
            let refused = |scope: Scope| {
                std::fs::write(&path, held).unwrap();
                let refused = match verb {
                    "set" => set(&path, key, value).map(drop),
                    _ => add(&path, key, value).map(drop),
                };
                Reach::of(&scope, None, &path).refusal(refused.expect_err(key))
            };
            let said = refused(Scope::File(path.clone()));
            let commands: Vec<&str> = said
                .split('`')
                .filter(|span| span.starts_with("sbx "))
                .collect();
            assert!(
                commands.iter().all(|c| c.ends_with(&flag))
                    && commands.contains(&format!("sbx config edit{flag}").as_str()),
                "{verb} {key}: {said}"
            );
            let said = refused(Scope::Local);
            assert!(
                said.contains("`sbx net ") || said.contains("`sbx proc "),
                "{verb} {key}: {said}"
            );
        }
    }

    /// A rule refused for want of a filtering posture names the commands that set one, and each,
    /// run as a shell reads it, has the same rule pass: it names the file the rule is written to
    /// and the key that holds the posture there, an inline app's under the app, whose layer keeps
    /// its own posture, and a table's as its `mode`. Trust is named where the file is a project's
    /// and nowhere else.
    #[test]
    fn a_rule_refused_for_want_of_a_posture_names_commands_that_set_it() {
        let _lock = crate::testutil::env_lock();
        let home = crate::testutil::TmpDir::new();
        let _cfg_home = crate::testutil::EnvVar::set("XDG_CONFIG_HOME", home.path());
        let project = home.path().join("proj/.sbx.toml");
        let global = home.path().join("sbx/sbx.toml");
        let profile = home.path().join("sbx/apps/my.toml");
        for path in [&project, &profile] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        let own = [
            "",
            "network = \"shared\"\n",
            "[network]\nmode = \"none\"\n",
            "network = { mode = \"none\" }\n",
        ];
        let inline = [
            "",
            "network = \"shared\"\n[app.my]\ncmd = \"x\"\n",
            "network = \"none\"\n[app.my]\nnetwork = \"shared\"\n",
            "[app.my.network]\nmode = \"none\"\n",
        ];
        let dotted = ["", "[app.\"my.app\"]\nnetwork = \"none\"\n"];
        let rows = [
            (Scope::Local, None, false, &project, own.as_slice()),
            (Scope::Global, None, false, &global, &own),
            (Scope::Global, Some("my"), false, &profile, &own),
            (Scope::Local, Some("my"), true, &project, &inline),
            (Scope::Local, Some("my.app"), true, &project, &dotted),
        ];
        for (scope, app, in_layer, path, texts) in rows {
            let key = app.filter(|_| in_layer);
            let write = |list| add_egress_rule(path, key, list, "e.test", Inherited::Nothing);
            let base = || {
                let doc = read_or_empty(path).unwrap();
                doc.get("network").map(ToString::to_string)
            };
            for text in texts {
                for list in [EgressList::Deny, EgressList::Mute, EgressList::Allow] {
                    std::fs::write(path, text).unwrap();
                    let held = base();
                    let Err(refused) = write(list) else {
                        assert!(list == EgressList::Allow, "{app:?} {text:?}");
                        continue;
                    };
                    let said = Reach::of(&scope, app, path).commands_in(&refused.to_string());
                    assert_eq!(
                        said.contains(&format!("`sbx trust {}`", path_word(path))),
                        matches!(scope, Scope::Local),
                        "{said}"
                    );
                    let commands: Vec<&str> = said
                        .split('`')
                        .filter(|span| span.starts_with("sbx config "))
                        .collect();
                    assert!(!commands.is_empty(), "{said}");
                    for command in commands {
                        std::fs::write(path, text).unwrap();
                        let words = shell_words(command);
                        let words: Vec<&str> = words.iter().map(String::as_str).collect();
                        let ["sbx", "config", "set", key, mode, flags @ ..] = words.as_slice()
                        else {
                            panic!("{command}");
                        };
                        let target = match flags {
                            [] => &project,
                            ["-g"] => &global,
                            ["--app", "my", "-g"] => &profile,
                            _ => panic!("{command}"),
                        };
                        assert_eq!(target, path, "{command}");
                        set(target, key, mode).unwrap_or_else(|e| panic!("{command}: {e}"));
                        write(list).unwrap_or_else(|e| panic!("{command} on {text:?}: {e}"));
                        if in_layer {
                            assert_eq!(base(), held, "{command}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn add_egress_rule_on_a_mode_less_table_keeps_it_mode_less() {
        // A `[network]` table that inherits its mode (no `mode` key) must stay mode-less after
        // `sbx net allow` appends a rule — materializing a `mode` would silently pin it and break
        // the inheritance the author chose.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[network]\nallow = [\"a.test\"]\n");
        add_egress_rule(&p, None, EgressList::Allow, "b.test", Inherited::Nothing).unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("\"a.test\"") && body.contains("\"b.test\""),
            "both rules must be present:\n{body}"
        );
        assert!(
            !body.contains("mode"),
            "appending a rule must not materialize a `mode` on a mode-less table:\n{body}"
        );
    }

    #[test]
    fn add_egress_rule_refuses_a_deny_with_no_posture_without_writing() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(matches!(
            add_egress_rule(&p, None, EgressList::Deny, "evil.com", Inherited::Nothing),
            Err(ManageError::DenyNeedsPosture(_))
        ));
        assert!(!p.exists(), "a refused deny must not create the file");
    }

    /// The posture a refused deny needs is followed by `sbx trust` only where a launch reads a
    /// marker for the file: a project's config, and not a file no launch reads unless one names it.
    #[test]
    fn a_posture_refusal_names_sbx_trust_only_for_a_projects_config() {
        let tmp = crate::testutil::TmpDir::new();
        for (name, trusts) in [(crate::config::PROJECT_CONFIG, true), ("other.toml", false)] {
            let p = tmp.path().join(name);
            let said = add_egress_rule(&p, None, EgressList::Deny, "evil.com", Inherited::Nothing)
                .map(drop)
                .expect_err("a deny with no posture is refused")
                .to_string();
            assert_eq!(
                said.contains(", then `sbx trust "),
                trusts,
                "{name}: {said}"
            );
        }
    }

    #[test]
    fn add_egress_rule_promotes_a_bare_string_posture_keeping_its_mode() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = \"allow\"\n");
        let out = add_egress_rule(&p, None, EgressList::Deny, "evil.com", Inherited::Nothing)
            .unwrap()
            .outcome;
        assert_eq!(
            out,
            AddOutcome::Added {
                created_mode: Some("allow".into())
            }
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("[network]") && body.contains("mode = \"allow\""),
            "{body}"
        );
        assert!(body.contains("deny = [\"evil.com\"]"), "{body}");
        assert!(
            !body.contains("network = \"allow\""),
            "the bare string must be promoted, not kept:\n{body}"
        );
    }

    #[test]
    fn add_egress_rule_refuses_an_explicit_non_filtering_posture() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = \"shared\"\n");
        assert!(matches!(
            add_egress_rule(&p, None, EgressList::Allow, "x.com", Inherited::Nothing),
            Err(ManageError::NonFilteringPosture(s, _)) if s == "shared"
        ));
    }

    #[test]
    fn add_egress_rule_refuses_a_non_filtering_table_and_inline_table() {
        // A `[network] mode = "shared"/"none"` table (or its inline form) ignores allow/deny at
        // resolution, so appending a rule must be refused — not reported "added" yet inert.
        for body in [
            "[network]\nmode = \"shared\"\n",
            "[network]\nmode = \"none\"\nallow = []\n",
            "network = { mode = \"shared\" }\n",
        ] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), body);
            assert!(
                matches!(
                    add_egress_rule(&p, None, EgressList::Deny, "evil.com", Inherited::Nothing),
                    Err(ManageError::NonFilteringPosture(..))
                ),
                "expected a non-filtering refusal for {body:?}"
            );
        }
    }

    #[test]
    fn add_egress_rule_appends_to_a_table_and_is_idempotent() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "[network]\nmode = \"deny\"\nallow = [\"a.com\"]\n",
        );
        assert_eq!(
            add_egress_rule(&p, None, EgressList::Allow, "b.com", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
        assert_eq!(
            add_egress_rule(&p, None, EgressList::Deny, "evil.com", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
        // An exact-string match already present is a no-op.
        assert_eq!(
            add_egress_rule(&p, None, EgressList::Allow, "b.com", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::AlreadyPresent
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("\"a.com\"")
                && body.contains("\"b.com\"")
                && body.contains("\"evil.com\""),
            "{body}"
        );
    }

    #[test]
    fn add_egress_rule_writes_the_apps_own_network_table_with_implicit_parents() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        add_egress_rule(
            &p,
            Some("demo-app"),
            EgressList::Allow,
            "api.example.com",
            Inherited::Nothing,
        )
        .unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("[app.demo-app.network]") && body.contains("api.example.com"),
            "{body}"
        );
        // The structural parents are implicit, so no empty `[app]` / `[app.demo-app]` headers.
        assert!(
            !body.contains("[app]\n") && !body.contains("[app.demo-app]\n"),
            "parent tables must be implicit:\n{body}"
        );
    }

    #[test]
    fn scope_app_path_local_targets_the_project_config_and_file_the_explicit_path() {
        // `Local` targets the project `.sbx.toml` (a project-scoped `[app.<name>]` overlay is still
        // allowed); `File` targets the explicit path unchanged. The `Global` arm depends on the
        // config-home env, so it is covered hermetically by the integration test
        // `net_allow_app_save_global_writes_to_profile_and_preserves_profile_fields` instead.
        let cwd = std::path::Path::new("/some/cwd");
        assert_eq!(
            scope_app_path(&Scope::Local, cwd, "demo-app").unwrap(),
            cwd.join(crate::config::PROJECT_CONFIG)
        );
        let explicit = std::path::PathBuf::from("/etc/sbx.toml");
        assert_eq!(
            scope_app_path(&Scope::File(explicit.clone()), cwd, "x").unwrap(),
            explicit
        );
    }

    #[test]
    fn add_egress_rule_writes_a_top_level_network_table_into_a_profile_file() {
        // A global app lives as a profile file (`apps/<name>.toml`), a top-level `RawApp` whose
        // network lives at `[network]` (not `[app.<name>.network]`). An app-scoped global
        // allow-rule save passes `app = None` so `add_egress_rule` writes the top-level table. On a
        // fresh profile the Absent bootstrap creates a deny-by-default allowlist with the host.
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join("apps").join("demo.toml");
        add_egress_rule(&p, None, EgressList::Allow, "api.x.com", Inherited::Nothing).unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("[network]")
                && body.contains("mode = \"deny\"")
                && body.contains("api.x.com"),
            "{body}"
        );
        assert!(
            !body.contains("[app."),
            "a profile carries a top-level `[network]`, never `[app.<name>.network]`:\n{body}"
        );
        // The written file parses as a top-level `RawApp` carrying the network field.
        let app = crate::config::schema::parse_app(body.as_bytes()).expect("parses as a RawApp");
        assert!(
            app.network.is_some(),
            "the profile carries the network field"
        );
    }

    #[test]
    fn add_egress_rule_appends_into_an_inline_table() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "network = { mode = \"deny\", allow = [\"a.com\"] }\n",
        );
        assert_eq!(
            add_egress_rule(&p, None, EgressList::Allow, "b.com", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("a.com") && body.contains("b.com"), "{body}");
        // Idempotent within the inline form too.
        assert_eq!(
            add_egress_rule(&p, None, EgressList::Allow, "b.com", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::AlreadyPresent
        );
    }

    #[test]
    fn add_egress_rule_refuses_a_malformed_network_field() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = 42\n");
        assert!(matches!(
            add_egress_rule(&p, None, EgressList::Allow, "x.com", Inherited::Nothing),
            Err(ManageError::MalformedNetwork(_))
        ));
    }

    /// A freshness exemption no package can carry is refused at the write, in a layer, under an
    /// app, in a profile and in a bundle, and the file is left as it was; a name that no package
    /// carries yet is written.
    #[test]
    fn a_freshness_exemption_the_resolver_would_drop_is_refused_before_it_commits() {
        use crate::testutil::{EnvVar, TmpDir, env_lock};
        let _lock = env_lock();
        let home = TmpDir::new();
        let _config = EnvVar::set("XDG_CONFIG_HOME", home.path());
        for (at, key, text) in [
            (".sbx.toml", "accepts_fresh_releases", ""),
            (".sbx.toml", "app.a.accepts_fresh_releases", ""),
            ("sbx/apps/p.toml", "accepts_fresh_releases", "cmd = \"x\"\n"),
            ("sbx/bundles/b.toml", "accepts_fresh_releases", ""),
        ] {
            let at = home.path().join(at);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, text).unwrap();
            let err = add(&at, key, "bad name!").expect_err(key).to_string();
            assert!(err.contains("entry `bad name!`"), "{key}: {err}");
            assert_eq!(std::fs::read_to_string(&at).unwrap(), text, "{key}");
            assert!(add(&at, key, "amp").expect(key).outcome, "{key}");
        }
    }

    /// The fifth group `validate_layer` checks, and the last of the fields whose schema type is
    /// broad enough to hold what the resolver drops: a device outside `/dev/`, an ssh grant spelled
    /// as a wildcard or a truncated fingerprint, an `http2` entry naming no host or no port a port
    /// number can hold. Unchecked, each would parse, commit and be reported as added, and the next
    /// launch would drop it with a warning on stderr — a device the cage never gets, a key it can
    /// never sign with, a host that stays on HTTP/1.1.
    #[test]
    fn a_device_ssh_or_http2_entry_the_resolver_would_drop_is_refused_before_it_commits() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[devices]\nallow = [\"/dev/dri\"]\n");
        let before = std::fs::read_to_string(&p).unwrap();
        for (key, bad) in [
            ("devices.allow", "/tmp/x"),
            ("devices.allow", "/dev/../etc/shadow"),
            ("ssh_agent.allow", "*"),
            ("ssh_agent.allow", "SHA256:short"),
            ("network.http2", "api.example.com:70000"),
            ("network.http2", "*."),
        ] {
            assert!(
                matches!(add(&p, key, bad), Err(ManageError::InvalidValue(..))),
                "`{key} += {bad}` must be refused rather than dropped at load"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused entry must leave the file byte-for-byte unchanged"
        );

        // And everything the resolver accepts still goes through, or the gate would be refusing
        // the field rather than validating it.
        assert!(add(&p, "devices.allow", "/dev/kvm").unwrap().outcome);
        assert!(
            add(
                &p,
                "ssh_agent.allow",
                "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
            )
            .unwrap()
            .outcome
        );
        assert!(add(&p, "ssh_agent.allow", "deploy key").unwrap().outcome);
        assert!(
            add(&p, "network.http2", "grpc.example.com")
                .unwrap()
                .outcome
        );
    }

    /// A value of the wrong type the load drops on its own refuses no write, and a write of a key
    /// inside it changes nothing a load reads: the write says that the load drops the value.
    #[test]
    fn a_write_inside_a_value_the_load_drops_says_so() {
        let tmp = crate::testutil::TmpDir::new();
        let layer = tmp.path().join(".sbx.toml");
        let p = &layer;
        for (head, at) in [
            ("", "limits"),
            ("[app.my]\ncmd = \"my\"\n", "app.my.limits"),
        ] {
            for write in ["set", "again", "unset"] {
                std::fs::write(p, format!("{head}[{at}.tasks_max]\na = 1\nb = 2\n")).unwrap();
                let key = format!("{at}.tasks_max.a");
                let written = match write {
                    "set" => set(p, &key, "5").map(|w| (w.notes, w.ignored)),
                    "again" => {
                        set(p, &key, "5").unwrap();
                        set(p, &key, "6").map(|w| (w.notes, w.ignored))
                    }
                    _ => unset(p, &key).map(|w| (w.notes, w.ignored)),
                };
                let (notes, ignored) = written.unwrap();
                assert!(ignored, "{write} {key}");
                assert_eq!(notes.len(), 1, "{write} {key}: {notes:?}");
                let says = format!("ignoring `{at}.tasks_max` (line ");
                assert!(notes[0].contains(&says), "{write} {key}: {notes:?}");
                // A write elsewhere leaves the value as it was, and does not name it again.
                let elsewhere = set(p, "gpu", "true").unwrap();
                assert!(
                    elsewhere.notes.is_empty() && !elsewhere.ignored,
                    "{write} {key}: {:?}",
                    elsewhere.notes
                );
            }
        }

        // The key a table lacked to be read is read once written, whatever the table misspells.
        for (text, key, value) in [
            ("[flakes.f]\nflaek = \"x\"\n", "flakes.f.flake", "{ }"),
            (
                "[secret.defaults.sops]\nflie = \"a\"\n",
                "secret.defaults.sops.file",
                "a",
            ),
            (
                "[secret.defaults.file]\ndri = \"/a\"\n",
                "secret.defaults.file.dir",
                "/a",
            ),
        ] {
            std::fs::write(&layer, text).unwrap();
            let repaired = set(&layer, key, value).unwrap();
            assert!(!repaired.ignored, "{key}: {:?}", repaired.notes);
            assert_eq!(repaired.notes.len(), 1, "{key}: {:?}", repaired.notes);
            assert!(
                repaired.notes[0].contains("ignoring unknown key"),
                "{key}: {:?}",
                repaired.notes
            );
        }
        // One value of the wrong type is dropped by itself, so taking it out changes nothing.
        for (text, key) in [
            (
                "[service.s]\ncmd = [\"true\"]\n[service.s.ready]\ntcp = 81\ntimeout = 5\n",
                "service.s.ready.timeout",
            ),
            ("[open.web]\ncmd = [\"true\"]\nmode = 5\n", "open.web.mode"),
            (
                "[task.t]\ncmd = [\"echo\", \"{x}\"]\n\
                 [task.t.params.x]\nmatch = \"a\"\nenum = 5\n",
                "task.t.params.x.enum",
            ),
        ] {
            std::fs::write(&layer, text).unwrap();
            let taken = unset(&layer, key).unwrap();
            assert!(
                taken.ignored && taken.notes.is_empty(),
                "{key}: {:?}",
                taken.notes
            );
        }
        let service = "[service.s]\ncmd = [\"true\"]\n[service.s.ready]\ntpc = 81\n";
        std::fs::write(&layer, service).unwrap();
        let other = set(&layer, "service.s.ready.timeout", "5s").unwrap();
        assert!(other.ignored && other.notes.len() == 1, "{:?}", other.notes);
        let repaired = set(&layer, "service.s.ready.tcp", "81").unwrap();
        assert!(!repaired.ignored, "{:?}", repaired.notes);
        assert!(
            repaired.notes.iter().all(|n| n.contains("`tpc`")),
            "{:?}",
            repaired.notes
        );
    }

    /// `sbx fs deny|readonly` writes the same list `sbx config add fs.deny` does, and goes through
    /// the same gate. Without it, the mask would be committed, reported as added and (for a project
    /// file) re-trusted, and `apply_fs` would drop it at the next load — the user told a path is
    /// closed that stays open to the cage.
    #[test]
    fn add_fs_mask_refuses_an_entry_the_resolver_would_drop() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\".env\"]\n");
        let before = std::fs::read_to_string(&p).unwrap();
        for (app, list, bad) in [
            (None, FsList::Deny, "/etc/shadow"),
            (None, FsList::Deny, "secrets/**"),
            (Some("demo"), FsList::Readonly, "../outside"),
        ] {
            assert!(
                matches!(
                    add_fs_mask(&p, app, list, bad),
                    Err(ManageError::InvalidValue(..))
                ),
                "`{bad}` must be refused rather than reported as written"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            before,
            "a refused mask must leave the file byte-for-byte unchanged"
        );
        // Over a file already at fault, the mask is refused for itself when it is at fault too.
        let held = doc_at(tmp.path(), "[fs]\ndeny = [\"../held\"]\n");
        match add_fs_mask(&held, None, FsList::Deny, "../brought") {
            Err(ManageError::InvalidValue(_, why, _)) => {
                assert!(
                    why.contains("../brought") && !why.contains("../held"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        let p = doc_at(tmp.path(), &before);
        // A mask the resolver honors is still written.
        assert_eq!(
            add_fs_mask(&p, None, FsList::Deny, "secrets/prod.key")
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
    }

    #[test]
    fn add_fs_mask_creates_the_table_on_a_fresh_config_and_carries_no_posture() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "");
        let out = add_fs_mask(&p, None, FsList::Deny, "prod.key")
            .unwrap()
            .outcome;
        // No `created_mode`, unlike every other bootstrap: `[fs]` has no posture to set, so
        // creating the table cannot change what another field means.
        assert_eq!(out, AddOutcome::Added { created_mode: None });
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("[fs]"), "{body}");
        assert!(body.contains("deny = [\"prod.key\"]"), "{body}");
        assert!(!body.contains("mode"), "no posture is invented: {body}");
    }

    #[test]
    fn add_fs_mask_writes_each_list_beside_the_other_and_is_idempotent() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "");
        add_fs_mask(&p, None, FsList::Deny, "prod.key").unwrap();
        add_fs_mask(&p, None, FsList::Readonly, "Cargo.lock").unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("deny = [\"prod.key\"]"), "{body}");
        assert!(body.contains("readonly = [\"Cargo.lock\"]"), "{body}");

        // An exact-string repeat writes nothing and says so.
        let again = add_fs_mask(&p, None, FsList::Deny, "prod.key")
            .unwrap()
            .outcome;
        assert_eq!(again, AddOutcome::AlreadyPresent);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), body, "no rewrite");
    }

    #[test]
    fn add_fs_mask_refuses_a_malformed_table_rather_than_replacing_it() {
        let tmp = crate::testutil::TmpDir::new();
        // `fs` as a scalar has no bare-string form to promote (unlike `proc = "enforce"`), so it is
        // malformed rather than a posture, and the write must not clobber it.
        let p = doc_at(tmp.path(), "fs = 42\n");
        assert!(matches!(
            add_fs_mask(&p, None, FsList::Deny, "x"),
            Err(ManageError::MalformedFs(_))
        ));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "fs = 42\n");
    }

    #[test]
    fn remove_fs_mask_is_a_no_op_when_the_entry_or_the_file_is_absent() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join("nothing-here.toml");
        assert_eq!(
            remove_fs_mask(&p, None, FsList::Deny, "x").unwrap(),
            RemoveOutcome::NotPresent { alike: vec![] },
            "an absent file is a clean no-op, never an error"
        );

        let p = doc_at(tmp.path(), "[fs]\ndeny = [\"prod.key\"]\n");
        assert_eq!(
            remove_fs_mask(&p, None, FsList::Readonly, "prod.key").unwrap(),
            RemoveOutcome::NotPresent { alike: vec![] },
            "the entry is in the other list, so this list does not hold it"
        );
        assert!(matches!(
            remove_fs_mask(&p, None, FsList::Deny, "prod.key").unwrap(),
            RemoveOutcome::Removed { .. }
        ));
        // The emptied list is dropped, leaving no `deny = []` residue behind.
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(!body.contains("deny"), "{body}");
    }

    #[test]
    fn add_proc_rule_bootstraps_enforce_for_a_deny_on_a_fresh_config() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "");
        let out = add_proc_rule(&p, None, ProcList::Deny, "curl")
            .unwrap()
            .outcome;
        assert_eq!(
            out,
            AddOutcome::Added {
                created_mode: Some("enforce".into())
            }
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("[proc]"), "{body}");
        assert!(body.contains("mode = \"enforce\""), "{body}");
        assert!(body.contains("deny = [\"curl\"]"), "{body}");
    }

    /// A `[proc]` replaces the one below it, lists included, so a first `deny` that wrote one over a
    /// posture that refuses or parks would lift it. It is refused, naming what would be lifted, and
    /// nothing is written. Over a posture that stops nothing there is nothing to lift, and a file
    /// that has a `[proc]` already replaced the one below.
    #[test]
    fn a_first_deny_is_refused_where_it_would_lift_the_posture_below() {
        let rules = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        let below = |mode, deny: &[&str]| ProcPolicy::new(mode, &rules(&["git"]), &rules(deny));
        for (below, app, lost) in [
            (below(ProcMode::Ask, &[]), None, "its mode `ask` would"),
            (
                below(ProcMode::Ask, &["ssh"]),
                Some("demo"),
                "its mode `ask` and its `deny` (`ssh`) would",
            ),
            (
                below(ProcMode::Enforce, &["ssh", "s\u{202e}udo"]),
                None,
                "its `deny` (`ssh`, `s\\u{202e}udo`) would",
            ),
        ] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), "gpu = false\n");
            let refused = super::add_proc_rule(&p, app, ProcList::Deny, "curl", &below);
            let said = refused.expect_err(lost).to_string();
            assert!(said.contains(lost), "{lost}: {said}");
            // An `allow` is told the same, not to write the mode that would lift it.
            let refused = super::add_proc_rule(&p, app, ProcList::Allow, "curl", &below);
            assert_eq!(refused.expect_err(lost).to_string(), said);
            assert_eq!(std::fs::read_to_string(&p).unwrap(), "gpu = false\n");
        }

        for (below, text) in [
            (below(ProcMode::Off, &["ssh"]), ""),
            (below(ProcMode::Observe, &["ssh"]), ""),
            (below(ProcMode::Enforce, &[]), ""),
            (below(ProcMode::Ask, &["ssh"]), "proc = \"enforce\"\n"),
            (
                below(ProcMode::Ask, &["ssh"]),
                "[proc]\nmode = \"enforce\"\n",
            ),
        ] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), text);
            let written = super::add_proc_rule(&p, None, ProcList::Deny, "curl", &below);
            written.unwrap_or_else(|e| panic!("{below:?} over {text:?}: {e}"));
            let body = std::fs::read_to_string(&p).unwrap();
            assert!(body.contains("deny = [\"curl\"]"), "{below:?}: {body}");
        }
    }

    #[test]
    fn add_proc_rule_refuses_an_allow_with_no_posture_without_writing() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(matches!(
            add_proc_rule(&p, None, ProcList::Allow, "git"),
            Err(ManageError::ProcAllowNeedsPosture(_))
        ));
        assert!(!p.exists(), "a refused write creates no file");
    }

    #[test]
    fn add_proc_rule_refuses_an_inert_allow_under_enforce() {
        // The load-bearing guard: an `allow` is inert under `enforce` (everything not denied already
        // runs), so appending one would silently do nothing — refuse it, exactly as under off/observe.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n",
        );
        assert!(matches!(
            add_proc_rule(&p, None, ProcList::Allow, "git"),
            Err(ManageError::ProcAllowNeedsPosture(_))
        ));
        // The deny still appends fine under enforce.
        assert_eq!(
            add_proc_rule(&p, None, ProcList::Deny, "ssh")
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
    }

    #[test]
    fn add_proc_rule_appends_an_allow_under_ask() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[proc]\nmode = \"ask\"\n");
        assert_eq!(
            add_proc_rule(&p, None, ProcList::Allow, "git")
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains("allow = [\"git\"]")
        );
    }

    #[test]
    fn add_proc_rule_refuses_a_rule_on_a_non_enforcing_mode() {
        for mode in ["off", "observe"] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), &format!("[proc]\nmode = \"{mode}\"\n"));
            assert!(
                matches!(
                    add_proc_rule(&p, None, ProcList::Deny, "curl"),
                    Err(ManageError::ProcNonEnforcingPosture(..))
                ),
                "a deny into a `{mode}` table must be refused"
            );
        }
    }

    #[test]
    fn add_proc_rule_promotes_a_bare_string_mode_keeping_it() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "proc = \"enforce\"\n");
        let out = add_proc_rule(&p, None, ProcList::Deny, "curl")
            .unwrap()
            .outcome;
        assert_eq!(out, AddOutcome::Added { created_mode: None });
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("[proc]"), "{body}");
        assert!(body.contains("mode = \"enforce\""), "{body}");
        assert!(body.contains("deny = [\"curl\"]"), "{body}");
    }

    #[test]
    fn add_proc_rule_appends_to_a_table_and_is_idempotent() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n",
        );
        assert_eq!(
            add_proc_rule(&p, None, ProcList::Deny, "ssh")
                .unwrap()
                .outcome,
            AddOutcome::Added { created_mode: None }
        );
        assert_eq!(
            add_proc_rule(&p, None, ProcList::Deny, "ssh")
                .unwrap()
                .outcome,
            AddOutcome::AlreadyPresent
        );
    }

    #[test]
    fn add_proc_rule_refuses_a_mode_less_table_for_a_deny() {
        // A `[proc]` table with no `mode` has an ambiguous effective mode to a writer (it may inherit
        // a baseline), so a deny is refused rather than written into a possibly-inert table.
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[proc]\nallow = [\"git\"]\n");
        assert!(matches!(
            add_proc_rule(&p, None, ProcList::Deny, "curl"),
            Err(ManageError::ProcNeedsMode(_))
        ));
    }

    #[test]
    fn add_proc_rule_writes_an_apps_own_proc_table_with_implicit_parents() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "");
        add_proc_rule(&p, Some("demo-app"), ProcList::Deny, "ssh").unwrap();
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(body.contains("[app.demo-app.proc]"), "{body}");
        assert!(body.contains("mode = \"enforce\""), "{body}");
        assert!(body.contains("deny = [\"ssh\"]"), "{body}");
        // The `[app]` / `[app.demo-app]` parents are implicit — no bare empty header.
        assert!(!body.contains("[app]\n"), "no empty [app] header:\n{body}");
    }

    /// An entry is known by its value, not by the comments written about it: `add` answers that one
    /// a list holds is there and writes nothing, where a comment stands above it or beside the one
    /// before it, and `rm` takes the same one out. So for a string, for a port, and for a table.
    #[test]
    fn an_entry_is_known_whatever_is_written_about_it() {
        let dir = crate::testutil::TmpDir::new();
        let p = dir.join("sbx.toml");
        let ports = "forward = [\n  3000, # web\n  8080, # api\n]\n";
        let binds = "binds = [\n  \"/srv/a\",\n  # shared\n  { path = \"/srv/b\", rw = true },\n  \
                     # read\n  \"/srv/c\",\n]\n";
        for (held, key, entry) in [
            (ports, "forward", "3000"),
            (ports, "forward", "8080"),
            (binds, "binds", "/srv/a"),
            (binds, "binds", "{ path = \"/srv/b\", rw = true }"),
            (binds, "binds", "/srv/c"),
        ] {
            std::fs::write(&p, held).unwrap();
            let added = add(&p, key, entry).unwrap();
            assert!(!added.outcome, "{entry} is added again");
            assert_eq!(added.text, held, "{entry}");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), held, "{entry}");
            drop(added);
            let removed = remove(&p, key, entry).unwrap();
            assert!(removed.outcome, "{entry} is not found");
            assert!(!removed.text.contains(entry), "{entry}: {}", removed.text);
        }
    }

    /// A `set` of what the file says already writes nothing, however the file writes it: a list over
    /// several lines with comments in it, a string in other quotes. One that says something else is
    /// written, an entry more, one less, or the same ones in another order.
    #[test]
    fn setting_what_the_file_says_already_leaves_it_as_it_is_written() {
        let dir = crate::testutil::TmpDir::new();
        let p = dir.join("sbx.toml");
        let deny = "[fs]\ndeny = [\n  \".env\", # secrets\n  # keys\n  '*.pem',\n]\n";
        let ports = "forward = [\n  3000, # web\n  8080, # api\n]\n";
        for (held, key, val, says_so) in [
            (deny, "fs.deny", "[\".env\", \"*.pem\"]", true),
            (ports, "forward", "[3000, 8080]", true),
            (
                "nixpkgs = 'nixos-unstable' # rolls\n",
                "nixpkgs",
                "nixos-unstable",
                true,
            ),
            (deny, "fs.deny", "[\".env\"]", false),
            (deny, "fs.deny", "[\"*.pem\", \".env\"]", false),
            (deny, "fs.deny", "[\".env\", \"*.pem\", \"*.key\"]", false),
            (ports, "forward", "[3000, 8081]", false),
        ] {
            std::fs::write(&p, held).unwrap();
            let written = set(&p, key, val).unwrap();
            let unchanged = written.outcome == SetOutcome::Unchanged;
            assert_eq!(unchanged, says_so, "{key} {val}: {:?}", written.outcome);
            let left = std::fs::read_to_string(&p).unwrap();
            assert_eq!(left == held, says_so, "{key} {val}: {left}");
        }
    }

    /// A config file is written by a person, and the reason a path is masked is written beside it.
    /// `toml_edit` keeps an array's comments in the decor *prefix* of the element that follows them
    /// and in the array's trailing decor, so normalising every prefix to `""`/`" "` — which would
    /// keep a list built by repeated `add` readable — would also delete every annotation in a
    /// hand-written list and fold it onto one line. That would be the opposite of what this
    /// module's header promises, and the shipped `examples/net-groups/*.toml` are written in
    /// exactly this shape.
    ///
    /// What is pinned is that each comment stays beside the entry it documents: a comment on a
    /// non-final entry must survive, and the one written beside the entry that *was* last must not
    /// slide onto the entry appended after it.
    #[test]
    fn adding_to_a_commented_multiline_list_keeps_every_comment_with_its_own_entry() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "[fs]\ndeny = [\n    \".env\", # local secrets\n    \"config/prod.key\", # never \
             readable in the cage\n]\n",
        );
        assert!(add(&p, "fs.deny", "id_rsa").unwrap().outcome);
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains("\n    \".env\", # local secrets\n"),
            "a comment on a non-final entry survives, on its own line:\n{after}"
        );
        assert!(
            after.contains("\n    \"config/prod.key\", # never readable in the cage\n"),
            "and the comment beside the entry that was last stays with that entry:\n{after}"
        );
        assert!(
            after.contains("\n    \"id_rsa\",\n"),
            "the appended entry takes a line of its own at the list's indent:\n{after}"
        );
        assert!(
            super::super::schema::parse(after.as_bytes()).is_ok(),
            "and the layer still parses:\n{after}"
        );

        // Removal answers the same way from the other side: the entry's own annotation goes with
        // it, and the annotation of the entry that survives stays where it was written.
        let q = tmp.path().join("removed.toml");
        std::fs::write(
            &q,
            "[fs]\ndeny = [\n    \".env\", # local secrets\n    \"config/prod.key\", # never \
             readable in the cage\n]\n",
        )
        .unwrap();
        assert!(remove(&q, "fs.deny", ".env").unwrap().outcome);
        let after = std::fs::read_to_string(&q).unwrap();
        assert!(
            after.contains("\n    \"config/prod.key\", # never readable in the cage\n"),
            "the surviving entry keeps its own comment and its own line:\n{after}"
        );
        assert!(
            !after.contains("local secrets"),
            "the removed entry's comment goes with it, rather than re-anchoring:\n{after}"
        );
    }

    /// A comment is written beside an entry or on the lines above it, and either way it speaks of
    /// that entry: it goes with it, and stays with it when a neighbour goes or comes. Every verb
    /// that takes an entry out of a list or adds one answers alike, whichever place the entry has.
    #[test]
    fn each_comment_of_a_list_stays_with_the_entry_it_speaks_of() {
        const BOTH: &str = "# all of them\n  # above a\n  \"a.example\", # beside a\n  # above b\n  \
                            \"b.example\", # beside b\n  # above c\n  \"c.example\", # beside c\n";
        let listed = |entries: &str| format!("[network]\nmode = \"deny\"\nallow = [ {entries}]\n");
        let entry =
            |name: &str| format!("  # above {name}\n  \"{name}.example\", # beside {name}\n");
        let of = |names: &[&str]| {
            let entries: String = names.iter().map(|name| entry(name)).collect();
            listed(&format!("# all of them\n{entries}"))
        };
        assert_eq!(listed(BOTH), of(&["a", "b", "c"]));
        for (gone, left) in [("a", ["b", "c"]), ("b", ["a", "c"]), ("c", ["a", "b"])] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), &listed(BOTH));
            let rule = format!("{gone}.example");
            remove_egress_rule(&p, None, EgressList::Allow, &rule).unwrap();
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                of(&left),
                "{gone} taken out"
            );
            let p = doc_at(tmp.path(), &listed(BOTH).replace("allow", "deny"));
            assert!(remove(&p, "network.deny", &rule).unwrap().outcome);
            let left = of(&left).replace("allow", "deny");
            assert_eq!(
                std::fs::read_to_string(&p).unwrap(),
                left,
                "{gone} taken out by key"
            );
        }

        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), &listed(BOTH));
        add_egress_rule(&p, None, EgressList::Allow, "d.example", Inherited::Nothing).unwrap();
        let held = format!(
            "{}  \"d.example\",\n]\n",
            of(&["a", "b", "c"]).trim_end_matches("]\n")
        );
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            held,
            "one added after them"
        );
    }

    /// A list written over several lines without a comma after its last entry, or with several
    /// entries on a line, keeps its shape, and no comment ends up before the bracket that closes it.
    #[test]
    fn a_list_of_any_shape_loses_an_entry_and_nothing_else() {
        for (before, gone, after) in [
            ("[\n  \"a\", # a\n  \"b\" # b\n]", "b", "[\n  \"a\" # a\n]"),
            ("[\n  \"a\", # a\n  \"b\" # b\n]", "a", "[\n  \"b\" # b\n]"),
            ("[\n  \"a\", # a\n  \"b\"]", "b", "[\n  \"a\" # a\n]"),
            ("[\"a\", # a\n  \"b\", \"c\"]", "b", "[\"a\", # a\n  \"c\"]"),
            (
                "[\n  \"a\", \"b\",\n  \"c\", # c\n]",
                "a",
                "[\n  \"b\",\n  \"c\", # c\n]",
            ),
            ("[ \"a\", \"b\" ]", "a", "[ \"b\" ]"),
            ("[\n  \"a\", # a\n]", "a", "[\n]"),
            (
                "[\n  \"a\", # a\n  # none yet\n]",
                "a",
                "[\n  # none yet\n]",
            ),
        ] {
            let tmp = crate::testutil::TmpDir::new();
            let p = doc_at(tmp.path(), &format!("[fs]\ndeny = {before}\n"));
            assert!(remove(&p, "fs.deny", gone).unwrap().outcome);
            let held = std::fs::read_to_string(&p).unwrap();
            assert_eq!(
                held,
                format!("[fs]\ndeny = {after}\n"),
                "{gone} of {before}"
            );
        }
    }

    /// The single-line shape is the one `add` builds from nothing, and it must not change:
    /// `toml_edit` renders an element whose decor is unset with its own `, ` separator, so that
    /// list reads `["a", "b"]`.
    #[test]
    fn a_single_line_list_keeps_its_shape_when_an_entry_is_appended_or_taken_out() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "[fs]\ndeny = [\"a.key\", \"b.key\"]\n");
        assert!(add(&p, "fs.deny", "c.key").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"deny = ["a.key", "b.key", "c.key"]"#),
            "{}",
            std::fs::read_to_string(&p).unwrap()
        );
        // The retry path: `2024` is guessed as an integer, which `[fs] deny` (a list of strings)
        // rejects, so the entry is rewritten in the slot the first attempt already placed and
        // decorated — not appended a second time.
        assert!(add(&p, "fs.deny", "2024").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"deny = ["a.key", "b.key", "c.key", "2024"]"#),
            "{}",
            std::fs::read_to_string(&p).unwrap()
        );
        // Taking the *first* entry out must not leave the next one carrying a separator's leading
        // space (`[ "b.key", …]`), which is what the position-keyed decor is for.
        assert!(remove(&p, "fs.deny", "a.key").unwrap().outcome);
        assert!(
            std::fs::read_to_string(&p)
                .unwrap()
                .contains(r#"deny = ["b.key", "c.key", "2024"]"#),
            "{}",
            std::fs::read_to_string(&p).unwrap()
        );
    }

    /// `set` must name the *parent* that blocks the descent, as `rm` does. On `network = "deny"`,
    /// `sbx config set network.stats false` must not answer "network.stats is not a single value
    /// (it is an array or table)" — about a key that is not in the file, and is neither of those
    /// things — when `sbx config rm network.allow x` on the same file says the posture is in its
    /// bare form. The remedy only helps if it names the obstacle.
    #[test]
    fn set_names_the_parent_that_holds_a_single_value_as_rm_already_does() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "network = \"deny\"\n");
        let err = set(&p, "network.stats", "false").unwrap_err();
        assert!(
            matches!(
                err,
                ManageError::ParentNotTable(_, _, NotTable::Posture(Promoter::Egress))
            ),
            "{err}"
        );
        assert!(
            err.to_string().contains("network holds a single value"),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "network = \"deny\"\n",
            "a refused set writes nothing"
        );
    }

    /// A literal-quoted key segment is the other spelling TOML gives a key that carries a dot, and
    /// it must address the same table the basic-quoted one does. Splitting on every dot inside it
    /// would build `secret."'api".example."com'"` — a table the schema accepts, so the write would
    /// be reported as a success while the credential the user named stays undeclared and is never
    /// injected.
    #[test]
    fn a_literal_quoted_key_segment_keeps_its_dots_like_a_basic_quoted_one() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        assert!(set(&p, "secret.'api.example.com'.from", "env://K").is_ok());
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(
            after.contains(r#"[secret."api.example.com"]"#),
            "the host stays one segment, spelled the way TOML writes it back:\n{after}"
        );
        assert!(
            !after.contains("'api"),
            "no segment may be split mid-quote:\n{after}"
        );
        // The basic-quoted spelling addresses the very same key, so the two cannot drift apart.
        assert_eq!(
            get(&p, r#"secret."api.example.com".from"#)
                .unwrap()
                .as_deref(),
            Some("env://K")
        );
        // A quote of the other kind inside a quoted segment is ordinary text, not a delimiter.
        assert_eq!(
            split_key(r#"env."IT'S""#).unwrap(),
            vec!["env".to_string(), "IT'S".to_string()]
        );
        // And an unbalanced literal quote is refused, as an unbalanced basic one already was.
        assert!(matches!(
            set(&p, "secret.'api.example.com.from", "x"),
            Err(ManageError::BadKey(_))
        ));
    }

    /// An `AlreadyPresent` add must not touch the file. [`Written`] says so in as many words
    /// ("nothing was written, so what is attested to is the document as read") and
    /// [`remove_rule_from`] behaves that way for its own no-op. An add that wrote unconditionally
    /// would make `sbx net allow <rule>` fail with a write error on a config the invoker can read
    /// but not write, for an operation that has decided to change nothing.
    ///
    /// The write is observable in the **inode**: [`write_doc`] installs a fresh one by rename, so
    /// an unchanged inode is the assertion that no write happened. Comparing the bytes would not
    /// do it — a rewrite of the same document produces the same bytes.
    #[test]
    fn an_already_present_rule_leaves_the_file_untouched() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "nixpkgs = \"nixos-unstable\"\nforward = [8080]\n\n\
             [network]\nmode = \"deny\"\nallow = [\"github.com\"]\n\n\
             [proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n\n[fs]\ndeny = [\".env\"]\n",
        );
        let before = std::fs::read_to_string(&p).unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();

        let written = add_egress_rule(
            &p,
            None,
            EgressList::Allow,
            "github.com",
            Inherited::Nothing,
        )
        .unwrap();
        assert_eq!(written.outcome, AddOutcome::AlreadyPresent);
        assert_eq!(
            written.text, before,
            "the attested text is the document as read"
        );
        assert_eq!(
            std::fs::metadata(&p).unwrap().ino(),
            ino,
            "an already-present egress rule must not rewrite the file"
        );

        let written = add_proc_rule(&p, None, ProcList::Deny, "curl").unwrap();
        assert_eq!(written.outcome, AddOutcome::AlreadyPresent);
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino, "nor a proc rule");

        let written = add_fs_mask(&p, None, FsList::Deny, ".env").unwrap();
        assert_eq!(written.outcome, AddOutcome::AlreadyPresent);
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino, "nor a mask");

        let written = add(&p, "forward", "8080").unwrap();
        assert!(!written.outcome);
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino, "nor an entry");

        let written = set(&p, "nixpkgs", "nixos-unstable").unwrap();
        assert_eq!(written.outcome, SetOutcome::Unchanged);
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino, "nor a value");

        // The negative control: a rule that is genuinely new still writes.
        assert!(matches!(
            add_egress_rule(&p, None, EgressList::Allow, "crates.io", Inherited::Nothing)
                .unwrap()
                .outcome,
            AddOutcome::Added { .. }
        ));
        assert_ne!(
            std::fs::metadata(&p).unwrap().ino(),
            ino,
            "a real addition still rewrites the file"
        );
    }

    /// A rule verb is held to the gate `set` and `add` pass through, on what it adds: a rule the
    /// resolver would drop is refused without writing, while a file already carrying such an entry
    /// keeps taking good rules.
    #[test]
    fn a_rule_verb_refuses_what_the_gate_refuses_and_only_what_it_adds() {
        let tmp = crate::testutil::TmpDir::new();
        let clean =
            "[network]\nmode = \"deny\"\nallow = [\"github.com\"]\n\n[proc]\nmode = \"enforce\"\n";
        let p = doc_at(tmp.path(), clean);
        let err = add_egress_rule(&p, None, EgressList::Allow, "*", Inherited::Nothing)
            .expect_err("a catch-all allow is refused");
        assert!(matches!(err, ManageError::InvalidValue(..)), "{err}");
        let err = add_proc_rule(&p, None, ProcList::Deny, "a\nb")
            .expect_err("a rule with a line break is refused");
        assert!(matches!(err, ManageError::InvalidValue(..)), "{err}");
        let err = add_learned_proc_rules(&p, None, &["".to_string()])
            .expect_err("an empty learned rule is refused");
        assert!(matches!(err, ManageError::InvalidValue(..)), "{err}");
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            clean,
            "nothing was written"
        );

        let tainted = "[network]\nmode = \"deny\"\nallow = [\"*\"]\n";
        let p = doc_at(tmp.path(), tainted);
        add_egress_rule(&p, None, EgressList::Allow, "crates.io", Inherited::Nothing)
            .expect("a good rule still lands beside an entry written by hand");
    }

    /// A no-op hands back the file as it stands, which is what a caller attests to, never a
    /// document the verb re-shaped on the way to deciding it had nothing to do.
    #[test]
    fn a_no_op_attests_to_the_file_as_it_stands() {
        let tmp = crate::testutil::TmpDir::new();
        let body = "[env]\nA = \"1\"\n";
        let p = doc_at(tmp.path(), body);
        let written = remove(&p, "fs.deny", "/etc").unwrap();
        assert!(!written.outcome);
        assert_eq!(written.text, body, "no materialized empty list");

        let body = "proc = { mode = \"ask\", allow = [\"git\"] }\n";
        let p = doc_at(tmp.path(), body);
        let written = add_learned_proc_rules(&p, None, &["git".to_string()]).unwrap();
        assert!(!written.outcome.wrote_anything());
        assert_eq!(written.text, body, "no promotion to a `[proc]` table");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), body);
    }

    /// A `[proc]` the learning write creates replaces the posture below, so it takes over the `deny`
    /// rules that posture enforces: a program it refused stays refused. A posture that enforced none
    /// has none to give, and a `[proc]` the file already holds had replaced it before the write.
    #[test]
    fn a_learned_posture_takes_over_the_deny_rules_it_replaces() {
        let tmp = crate::testutil::TmpDir::new();
        let deny = ["curl".to_string(), "/opt/x/run".to_string()];
        let below = |mode| ProcPolicy::new(mode, &[], &deny);
        let none: &[String] = &[];
        for (held, app, mode, kept) in [
            ("", None, ProcMode::Enforce, &deny[..]),
            (
                "[app.foo]\ncmd = \"x\"\n",
                Some("foo"),
                ProcMode::Ask,
                &deny,
            ),
            (
                "app = { foo = { cmd = \"x\" } }\n",
                Some("foo"),
                ProcMode::Enforce,
                &deny,
            ),
            ("", None, ProcMode::Observe, none),
            (
                "[proc]\nmode = \"enforce\"\n",
                None,
                ProcMode::Enforce,
                none,
            ),
            ("proc = \"enforce\"\n", None, ProcMode::Enforce, none),
        ] {
            let p = doc_at(tmp.path(), held);
            assert_eq!(
                learned_proc_carries(&p, app, &below(mode)),
                kept,
                "{held:?}"
            );
            let rules = ["git".to_string()];
            let written = super::add_learned_proc_rules(&p, app, &rules, &below(mode)).unwrap();
            assert_eq!(written.outcome.carried, kept, "{held:?}");
            assert_eq!(proc_rules_in(&p, app, ProcList::Deny), kept, "{held:?}");
            assert_eq!(proc_rules_in(&p, app, ProcList::Allow), rules, "{held:?}");
            let after = std::fs::read_to_string(&p).unwrap();
            assert!(after.contains("mode = \"ask\""), "{after}");
        }
    }

    /// Each verb that turns a bare posture into a table, with the field it writes and the text of
    /// the table it leaves.
    type Promotion = (
        &'static str,
        &'static str,
        fn(&Path, Option<&str>),
        &'static str,
    );
    const PROMOTIONS: [Promotion; 3] = [
        (
            "network",
            "\"deny\"",
            |p, app| {
                let list = EgressList::Allow;
                add_egress_rule(p, app, list, "a.example", Inherited::Nothing).unwrap();
            },
            "mode = \"deny\" # beside\nallow = [\"a.example\"]\n",
        ),
        (
            "proc",
            "\"enforce\"",
            |p, app| {
                add_proc_rule(p, app, ProcList::Deny, "curl").unwrap();
            },
            "mode = \"enforce\" # beside\ndeny = [\"curl\"]\n",
        ),
        (
            "proc",
            "\"enforce\"",
            |p, app| {
                add_learned_proc_rules(p, app, &["git".to_string()]).unwrap();
            },
            "mode = \"ask\" # beside\nallow = [\"git\"]\n",
        ),
    ];

    /// An edit leaves the lines it does not change as they are, whatever they end on, and the mark
    /// the file opens with. What it returns, which a trust is recorded of, is what the file holds.
    #[test]
    fn a_write_keeps_the_line_endings_and_the_mark_of_the_file() {
        let tmp = crate::testutil::TmpDir::new();
        let held = "# the file\ncmd = \"\"\"\none\ntwo\"\"\"\n";
        let windows = held.replace('\n', "\r\n");
        let mixed = held.replacen('\n', "\r\n", 1);
        for (held, end, mark) in [
            (held, "\n", ""),
            (&windows, "\r\n", ""),
            (&format!("\u{feff}{windows}"), "\r\n", "\u{feff}"),
            (&format!("\u{feff}{held}"), "\n", "\u{feff}"),
            // A file of both has no form to keep, and gets the plain one.
            (&mixed, "\n", ""),
            ("cmd = \"x\"", "\n", ""),
        ] {
            let p = doc_at(tmp.path(), held);
            let list = EgressList::Allow;
            let written = add_egress_rule(&p, None, list, "a.example", Inherited::Nothing).unwrap();
            let left = std::fs::read_to_string(&p).unwrap();
            assert_eq!(written.text, left, "{held:?}");
            let body = left.strip_prefix(mark).expect("the mark is kept");
            assert!(!body.contains('\u{feff}'), "{left:?}");
            let plain = body.replace(end, "\n");
            assert!(!plain.contains('\r'), "{left:?}");
            assert_eq!(plain.replace('\n', end), body, "{left:?}");
            assert!(plain.contains("a.example"), "{left:?}");
        }
    }

    /// A bare posture becomes a table with the comments written about it, wherever it stood: the
    /// one beside it beside the mode, those above it above the header. What opens the file, a blank
    /// line apart from the posture, still opens it.
    #[test]
    fn a_promoted_posture_keeps_what_is_written_about_it() {
        let tmp = crate::testutil::TmpDir::new();
        for (field, posture, promote, table) in PROMOTIONS {
            let bare = format!("{field} = {posture} # beside\n");
            for (app, held, left) in [
                (
                    None,
                    format!("# the file\n\n# above\n{bare}gui = \"none\"\n"),
                    format!("# the file\n\ngui = \"none\"\n\n# above\n[{field}]\n{table}"),
                ),
                (
                    None,
                    format!("# the file\n\n# above\n{bare}"),
                    format!("# the file\n\n# above\n[{field}]\n{table}"),
                ),
                (
                    None,
                    format!("# the file\n\n{bare}gui = \"none\"\n"),
                    format!("# the file\n\ngui = \"none\"\n\n[{field}]\n{table}"),
                ),
                (
                    None,
                    format!("# the file\n\n{bare}fs.deny = [\".env\"]\n"),
                    format!("# the file\n\nfs.deny = [\".env\"]\n\n[{field}]\n{table}"),
                ),
                (
                    None,
                    format!("# the file\n\n{bare}# its own\nfs.deny = [\".env\"]\n"),
                    format!("# the file\n\n# its own\nfs.deny = [\".env\"]\n\n[{field}]\n{table}"),
                ),
                (
                    None,
                    format!("gui = \"none\"\n# above\n{bare}\n[env]\nA = \"1\"\n"),
                    format!("gui = \"none\"\n\n# above\n[{field}]\n{table}\n[env]\nA = \"1\"\n"),
                ),
                (
                    Some("foo"),
                    format!("[app.foo]\n# above\n{bare}cmd = \"x\"\n"),
                    format!("[app.foo]\ncmd = \"x\"\n\n# above\n[app.foo.{field}]\n{table}"),
                ),
                (
                    Some("foo"),
                    format!("[app.foo]\n# above\n{bare}"),
                    format!("[app.foo]\n\n# above\n[app.foo.{field}]\n{table}"),
                ),
            ] {
                let p = doc_at(tmp.path(), &held);
                promote(&p, app);
                assert_eq!(std::fs::read_to_string(&p).unwrap(), left, "{held}");
            }
        }
    }

    /// Under an app written inline the posture stays a key of it, in its place and with its comments.
    #[test]
    fn a_posture_promoted_under_an_inline_app_keeps_its_place_and_its_comments() {
        let tmp = crate::testutil::TmpDir::new();
        let app = |network: &str| {
            format!(
                "app = {{ foo = {{\n  # above\n  network = {network}, # beside\n  cmd = \"x\"\n}} }}\n"
            )
        };
        let p = doc_at(tmp.path(), &app("\"deny\""));
        let list = EgressList::Allow;
        add_egress_rule(&p, Some("foo"), list, "a.example", Inherited::Nothing).unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert_eq!(after, app("{ mode = \"deny\", allow = [\"a.example\"] }"));
    }

    /// A learning write changes the mode of the table a file holds, and nothing else of it but the
    /// `allow` list: what is written about the mode and about the other lists stays.
    #[test]
    fn a_learned_posture_leaves_the_comments_of_the_table_it_changes() {
        let tmp = crate::testutil::TmpDir::new();
        for (held, left) in [
            (
                "# top\n[proc] # exec\n# above\nmode = \"enforce\" # beside\n# no\ndeny = [\"curl\"] # yet\n",
                "# top\n[proc] # exec\n# above\nmode = \"ask\" # beside\n# no\ndeny = [\"curl\"] # yet\n\
                 allow = [\"git\"]\n",
            ),
            (
                "# above\nproc = { mode = \"enforce\", deny = [\"curl\"] } # beside\n",
                "# above\nproc = { mode = \"ask\", deny = [\"curl\"] , allow = [\"git\"] } # beside\n",
            ),
        ] {
            let p = doc_at(tmp.path(), held);
            add_learned_proc_rules(&p, None, &["git".to_string()]).unwrap();
            assert_eq!(std::fs::read_to_string(&p).unwrap(), left);
        }
    }

    #[test]
    fn a_rule_list_is_named_only_by_a_whole_table_segment() {
        assert_eq!(
            rule_list_verb("network.allow").as_deref(),
            Some("net allow")
        );
        assert_eq!(
            rule_list_verb("app.x.proc.deny").as_deref(),
            Some("proc deny -a x")
        );
        // An app's segment no app can carry is not named: `-a` refuses it, and it is typed text.
        assert_eq!(
            rule_list_verb("app.\"a\nb\".network.allow").as_deref(),
            Some("net allow")
        );
        assert_eq!(
            rule_list_verb("app.\"-x\".proc.deny").as_deref(),
            Some("proc deny")
        );
        // Only an app's table names an app: another table's list keeps the bare verb.
        assert_eq!(
            rule_list_verb("x.y.network.allow").as_deref(),
            Some("net allow")
        );
        assert_eq!(rule_list_verb("anetwork.allow"), None);
        // A quoted segment names the list its bare spelling does, as the write reads it.
        for key in [
            "\"network\".allow",
            "network.\"allow\"",
            "'network'.'allow'",
        ] {
            assert_eq!(rule_list_verb(key).as_deref(), Some("net allow"), "{key}");
        }
        // The rules every app of a project shares: `net allow` writes another table.
        assert_eq!(rule_list_verb("apps.network.allow"), None);
        assert_eq!(rule_list_verb("\"apps\".network.deny"), None);
        assert_eq!(rule_list_verb("app.myproc.deny"), None);
    }

    #[test]
    fn a_quote_opens_and_closes_a_whole_segment_and_nothing_else() {
        assert_eq!(
            split_key(r#"secret."api.example.com".from"#).unwrap(),
            ["secret", "api.example.com", "from"]
        );
        assert_eq!(split_key("a.'b.c'").unwrap(), ["a", "b.c"]);
        for bad in [
            r#"network"."allow"#,
            r#"a"b""#,
            r#""a"b.c"#,
            "a.",
            ".a",
            r#""a"#,
        ] {
            assert!(split_key(bad).is_err(), "`{bad}` is not a key TOML writes");
        }
    }

    /// Removing from a file that is a dangling link finds nothing to remove.
    #[test]
    fn removing_from_a_dangling_link_finds_nothing() {
        let tmp = crate::testutil::TmpDir::new();
        let p = tmp.path().join(".sbx.toml");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &p).unwrap();
        assert!(matches!(
            remove_egress_rule(&p, None, EgressList::Allow, "github.com").unwrap(),
            RemoveOutcome::NotPresent { .. }
        ));
    }

    /// An entry is in force without the spaces written around it: a removal takes it out by the
    /// name a listing gives it, with the one written plainly beside it.
    #[test]
    fn an_entry_written_with_spaces_around_it_is_taken_out() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(
            tmp.path(),
            "network = { mode = \"deny\", allow = [\" a.test\", \"b.test\", \"a.test\"] }\n\
             [fs]\ndeny = [\"prod.key \", \"b\"]\n\
             [proc]\nmode = \"enforce\"\ndeny = [\" git \", \"b\"]\n",
        );
        for removed in [
            remove_egress_rule(&p, None, EgressList::Allow, "a.test").unwrap(),
            remove_fs_mask(&p, None, FsList::Deny, "prod.key").unwrap(),
            remove_proc_rule(&p, None, ProcList::Deny, "git").unwrap(),
        ] {
            assert!(matches!(removed, RemoveOutcome::Removed { .. }));
        }
        assert_eq!(egress_rules_in(&p, None, EgressList::Allow), ["b.test"]);
        assert_eq!(fs_masks_in(&p, None, FsList::Deny), ["b"]);
        assert_eq!(proc_rules_in(&p, None, ProcList::Deny), ["b"]);
    }

    /// A removal that finds nothing gives back what the list holds for the same destination, or for
    /// the same path, as it is written: that is the spelling to ask for, and a listing shows
    /// another. What is for another destination, or reaches it another way, is not it, and neither
    /// is an entry of another list.
    #[test]
    fn a_removal_that_finds_nothing_gives_the_entries_that_say_the_same() {
        let tmp = crate::testutil::TmpDir::new();
        let held = "[network]\nmode = \"deny\"\nallow = [\"api.test\", \"{POST} api.test\", \
                    \"api.test\", \"api.test:8443\", \"tcp://api.test:443\", \"@demo\", \"api.test/v1/\"]\n\
                    deny = [\"other.test\"]\n[fs]\ndeny = [\"./prod.key\", \"prod.key/\"]\n\
                    [proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n";
        let own = doc_at(tmp.path(), held);
        let sub = tmp.path().join("app");
        std::fs::create_dir(&sub).unwrap();
        let of_app = held.replace("\n[", "\n[app.demo.");
        let of_app = doc_at(&sub, &format!("[app.demo.{}", &of_app[1..]));
        for (p, app) in [(&own, None), (&of_app, Some("demo"))] {
            let before = std::fs::read_to_string(p).unwrap();
            let net = |list, rule| remove_egress_rule(p, app, list, rule).unwrap();
            let fs = |rule| remove_fs_mask(p, app, FsList::Deny, rule).unwrap();
            let proc = |rule| remove_proc_rule(p, app, ProcList::Deny, rule).unwrap();
            for (said, alike) in [
                (
                    net(EgressList::Allow, "https://api.test"),
                    &["api.test", "{POST} api.test"][..],
                ),
                (
                    net(EgressList::Allow, "{GET,HEAD} https://api.test:443"),
                    &["api.test", "{POST} api.test"],
                ),
                (
                    net(EgressList::Allow, "https://api.test:8443"),
                    &["api.test:8443"],
                ),
                (
                    net(EgressList::Allow, "https://api.test/v1/"),
                    &["api.test/v1/"],
                ),
                (net(EgressList::Allow, "http://api.test"), &[]),
                (net(EgressList::Allow, "https://other.test"), &[]),
                (net(EgressList::Allow, "not a rule"), &[]),
                (net(EgressList::Deny, "https://api.test"), &[]),
                (net(EgressList::Mute, "https://api.test"), &[]),
                (fs("prod.key"), &["./prod.key"]),
                (fs("./prod.key/"), &["prod.key/"]),
                (fs("prod"), &[]),
                (proc("/usr/bin/curl"), &[]),
            ] {
                let alike = alike.iter().map(|entry| entry.to_string()).collect();
                assert_eq!(said, RemoveOutcome::NotPresent { alike }, "{app:?}");
            }
            assert_eq!(std::fs::read_to_string(p).unwrap(), before);
        }
    }

    /// Every spelling of one config file names one guard, and two files never share one: the
    /// guard is keyed the way the trust marker is, on the file's canonical path.
    #[test]
    fn a_config_file_names_one_writer_guard_whatever_its_spelling() {
        let tmp = crate::testutil::TmpDir::new();
        let root = tmp.path().join("state");
        let project = tmp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&project, &linked).unwrap();
        let file = project.join(".sbx.toml");

        let guard = guard_path(&root, &file);
        assert!(
            guard.starts_with(root.join("write-locks")),
            "{}",
            guard.display()
        );
        // A UTF-8 path keeps the key the trust marker gives it, so a guard already in place is the
        // one an edit takes. A fixed path, only computed with, so the fixture root's name has no say.
        let utf8 = Path::new("/nonexistent/project/.sbx.toml");
        assert_eq!(
            crate::trust::marker_path(&root.join("write-locks"), utf8),
            Some(guard_path(&root, utf8))
        );
        assert_eq!(guard_path(&root, &linked.join(".sbx.toml")), guard);
        std::fs::create_dir(project.join("sub")).unwrap();
        assert_eq!(guard_path(&root, &project.join("sub/../.sbx.toml")), guard);
        assert_ne!(guard_path(&root, &project.join("other.toml")), guard);
    }

    /// A writer that still holds the outcome of its edit keeps another thread's edit of the same
    /// file waiting until it lets it go, so the caller's attestation is made before the next read.
    /// The same thread editing the file again shares the guard instead of waiting on itself.
    #[test]
    fn an_edit_of_a_config_file_waits_while_another_writer_holds_its_outcome() {
        let tmp = crate::testutil::TmpDir::new();
        let p = doc_at(tmp.path(), "");
        let first = add(&p, "fs.deny", "a/").expect("the first edit");
        let again = add(&p, "fs.deny", "b/").expect("the same thread edits again without waiting");
        drop(first);

        let guard = guard_path(&guard_root(&p).expect("a root for guards"), &p);
        let mut other = None;
        let edit = || other = Some(add(&p, "fs.deny", "c/").map(|written| written.outcome));
        assert!(
            crate::testutil::waits_for_the_lock_at(&guard, again, || (), edit),
            "the other thread's edit landed while this one held an outcome"
        );
        assert!(
            other.expect("it ends once the outcome is let go").unwrap(),
            "the other entry is new"
        );
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            ["a/", "b/", "c/"].iter().all(|e| body.contains(e)),
            "{body}"
        );
    }

    /// Two threads adding to one file each find every entry the other added: no write is made over
    /// a read that missed the other's.
    #[test]
    fn two_writers_of_one_config_file_lose_none_of_each_others_entries() {
        let tmp = crate::testutil::TmpDir::new();
        two_writers_lose_nothing(&doc_at(tmp.path(), ""));
    }

    /// The guard holds for a config file whose directory's name is not UTF-8, which no trust marker
    /// can name: its writers still lose none of each other's entries, and two such names that a
    /// lossy conversion would read as one keep a guard each.
    #[test]
    fn a_config_file_whose_path_is_not_utf8_is_guarded_like_any_other() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = crate::testutil::TmpDir::new();
        let dir = |byte: u8| tmp.path().join(std::ffi::OsStr::from_bytes(&[b'p', byte]));
        let root = tmp.path().join("state");
        assert_ne!(
            guard_path(&root, &dir(0xff).join(".sbx.toml")),
            guard_path(&root, &dir(0xfe).join(".sbx.toml"))
        );
        std::fs::create_dir(dir(0xff)).unwrap();
        two_writers_lose_nothing(&doc_at(&dir(0xff), ""));
    }

    /// The paths a writer guard's note and refusal name are written out: the config file, which a
    /// `-c` names, the guard waited on, and the guard that could not be taken, which sits under the
    /// file's directory here. A line break in one would start a line of its own that reads as
    /// sbx's.
    #[test]
    fn the_paths_a_writer_guard_names_are_written_out() {
        let tmp = crate::testutil::TmpDir::new();
        let forged = "sbx: note: forged";
        let odd = tmp.path().join(format!("odd\n{forged}"));
        std::fs::create_dir(&odd).unwrap();
        let file = odd.join(".sbx.toml");
        // A file where the guards' directory goes, so no guard can be taken.
        std::fs::write(odd.join("write-locks"), "").unwrap();
        let refused = match hold_for_write(&file) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a guard was taken under a file"),
        };
        let said = [
            (
                "waiting for another sbx writing",
                wait_note(&file, Path::new("/held")),
            ),
            (
                "waiting for another sbx writing",
                wait_note(Path::new("/x/.sbx.toml"), &odd.join("held")),
            ),
            ("cannot take its writer guard", refused),
        ];
        let failed: Vec<&(&str, String)> = said
            .iter()
            .filter(|(phrase, text)| {
                !text.contains(phrase) || text.lines().any(|line| line.starts_with(forged))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Two threads each add 25 entries to the file at `p`; every one of the 50 must be there after.
    fn two_writers_lose_nothing(p: &Path) {
        let writers: Vec<_> = (0..2)
            .map(|w| {
                let p = p.to_path_buf();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        add(&p, "fs.deny", &format!("w{w}-{i}/")).expect("an edit");
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let body = std::fs::read_to_string(p).unwrap();
        let lost: Vec<String> = (0..2)
            .flat_map(|w| (0..25).map(move |i| format!("w{w}-{i}/")))
            .filter(|e| !body.contains(&format!("\"{e}\"")))
            .collect();
        assert!(lost.is_empty(), "lost {lost:?}");
    }

    /// A value a config edit refusal quotes is written out: the file is the one a scope or `-c`
    /// names, the key is typed, and a malformed table is described from the file, so a line break
    /// in any of them would start a line of its own that reads as sbx's. The detail of a value
    /// refused is not among them: it may be the parser's drawing, which spans lines on purpose and
    /// is escaped line by line where it is built.
    ///
    /// The list below is written by hand and does not hold every variant that quotes one:
    /// `GlobalInlineApp`, `InlineBundle`, `UnusableProfileName`, `BadKey` and `Retry::Keys` are not
    /// in it.
    #[test]
    fn every_value_a_config_edit_refusal_quotes_is_written_out() {
        let forged = "sbx: note: forged";
        let odd = || format!("x\n{forged}");
        let at = || PostureAt {
            key: odd(),
            gated: Some(".sbx.toml".into()),
        };
        let path = || PathBuf::from(odd());
        // The line break written in TOML, in the name of a table: what names that table reads it.
        let in_a_name = |table: &str| format!("{table}.\"x\\n{forged}\".k");
        let said = [
            ManageError::ChangedSinceChecked(path()),
            ManageError::CannotBless(path(), "why".into()),
            ManageError::Link(path(), path()),
            ManageError::Write(path(), "denied".into()),
            ManageError::Parse(path(), "bad".into()),
            ManageError::NotScalar(odd()),
            ManageError::ListNeedsArray(odd()),
            ManageError::NotAList(odd(), NotList::Value),
            ManageError::NotAList(odd(), NotList::ValueOfAList),
            ManageError::NotAList(odd(), NotList::Table),
            ManageError::NotAList(odd(), NotList::TableOfTables { quoted: false }),
            ManageError::NotAList(odd(), NotList::TableOfTables { quoted: true }),
            ManageError::NotAList(odd(), NotList::EmptyTable),
            ManageError::NotAList(odd(), NotList::ArrayOfTables),
            ManageError::ParentNotTable(odd(), "k".into(), NotTable::Value),
            ManageError::ParentNotTable("p".into(), odd(), NotTable::Value),
            ManageError::ParentNotTable(odd(), "k".into(), NotTable::Posture(Promoter::Egress)),
            ManageError::ParentNotTable("p".into(), odd(), NotTable::Posture(Promoter::Egress)),
            ManageError::ParentNotTable(odd(), "k".into(), NotTable::Posture(Promoter::Exec)),
            ManageError::ParentNotTable("p".into(), odd(), NotTable::Posture(Promoter::Exec)),
            ManageError::ParentNotTable(odd(), "k".into(), NotTable::List),
            ManageError::ParentNotTable("p".into(), odd(), NotTable::List),
            ManageError::ParentNotTable(odd(), "k".into(), NotTable::ArrayOfTables),
            ManageError::ParentNotTable("p".into(), odd(), NotTable::ArrayOfTables),
            ManageError::UseRuleVerb(odd(), Some("net allow".into())),
            ManageError::UseRuleVerb(odd(), None),
            ManageError::InvalidValue(odd(), "d".into(), Retry::Edit),
            ManageError::InvalidValue(odd(), "d".into(), Retry::Add),
            ManageError::InvalidValue(odd(), "d".into(), Retry::RuleVerb(Some("net allow".into()))),
            ManageError::InvalidValue(odd(), "d".into(), Retry::RuleVerb(None)),
            ManageError::InvalidValue(odd(), "d".into(), Retry::Array),
            ManageError::InvalidValue(odd(), "d".into(), Retry::Named),
            ManageError::DenyNeedsPosture(at()),
            ManageError::MuteNeedsPosture(at()),
            ManageError::RuleClosesApp(EgressList::Deny, at()),
            ManageError::NonFilteringPosture(odd(), at()),
            ManageError::NoNetworkBelow(at()),
            ManageError::MalformedNetwork(odd()),
            ManageError::ProcAllowNeedsPosture(at()),
            ManageError::ProcNonEnforcingPosture(odd(), at()),
            ManageError::ProcNeedsMode(at()),
            ManageError::MalformedProc(odd()),
            ManageError::MalformedFs(odd()),
            ManageError::UnusableProfileName(odd()),
            ManageError::BadKey(odd()),
            ManageError::GlobalInlineApp(odd(), "set"),
            ManageError::GlobalInlineApp(in_a_name("app"), "add"),
            ManageError::InlineBundle(odd(), "set"),
            ManageError::InlineBundle(in_a_name("bundle"), "add"),
            ManageError::UnusableAppName(odd()),
            ManageError::OpenKeyNoScheme(odd()),
            ManageError::InvalidValue(odd(), "d".into(), Retry::Keys(vec!["sbx".into()])),
        ]
        .map(|e| e.to_string());
        let failed: Vec<&String> = said
            .iter()
            .filter(|text| text.lines().any(|line| line.starts_with(forged)))
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn a_document_is_judged_by_what_it_brings_and_what_it_already_held() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        let before = "[network]\nallow = [\"not a host!!\"]\n";
        let both = "[network]\nallow = [\"not a host!!\"]\ndeny = [\"nor this!!\"]\n";
        let verdict = judge_document(&path, before, both);
        assert!(!verdict.brought.is_empty(), "{verdict:?}");
        assert!(
            verdict.brought.iter().all(|f| f.contains("nor this!!")),
            "{verdict:?}"
        );
        assert_eq!(verdict.held.len(), 1, "{verdict:?}");
        assert!(verdict.held[0].contains("not a host!!"), "{verdict:?}");

        let verdict = judge_document(&path, before, "gpu = true\n");
        assert!(
            verdict.brought.is_empty() && verdict.held.is_empty(),
            "{verdict:?}"
        );
        assert_eq!(judge_document(&path, before, "gpu = [").brought.len(), 1);
    }

    #[test]
    fn a_document_is_written_over_the_contents_it_was_judged_on_and_no_others() {
        use crate::trust::ConfigRead;
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        let read = |text: &str| ConfigRead::Bytes(text.as_bytes().to_vec());

        replace_document(&path, ConfigRead::Absent, "gpu = true\n").expect("a new file is written");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "gpu = true\n");
        let mode = std::os::unix::fs::PermissionsExt::mode(&path.metadata().unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);

        for judged in [ConfigRead::Absent, read("gpu = false\n")] {
            let refused = replace_document(&path, judged, "audio = true\n");
            assert!(
                matches!(refused, Err(ManageError::ChangedSinceChecked(_))),
                "stale"
            );
        }
        let refused = replace_document(&path, read("gpu = true\n"), "gpu = \"yes\"\n");
        assert!(
            matches!(refused, Err(ManageError::DocumentFaults(_))),
            "a fault it brings"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "gpu = true\n",
            "left as it was"
        );

        assert!(matches!(
            remove_document(&path, read("gpu = false\n")),
            Err(ManageError::ChangedSinceChecked(_))
        ));
        assert!(path.exists());
        remove_document(&path, read("gpu = true\n")).expect("what was read is removed");
        assert!(!path.exists());
    }
}

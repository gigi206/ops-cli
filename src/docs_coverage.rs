//! Tests that the user guide still describes the whole product.
//!
//! Four surfaces are meant to be documented exhaustively: every CLI verb has a reference page,
//! every config field a launch accepts is named somewhere in the guide, every shipped app profile
//! appears in the catalogue, and every refusal category the proxy answers with is named in the
//! networking guide. Each of those held when written, but only by hand: nothing failed when a new
//! verb, field, profile or refusal reason arrived without its prose, so the gap surfaced when a
//! reader looked for it rather than when it was introduced. These tests move that to build time.
//!
//! They check *presence*, never accuracy: a page that exists but says the wrong thing still passes,
//! and no test here can tell whether prose is true. What they buy is that nothing ships silently
//! undocumented.
//!
//! One check is of a different kind and is kept here because it has the same failure mode. The guide
//! writes no em dash of its own, a rule applied across it once by hand and reintroduced afterwards
//! because nothing failed when a new one arrived. That is a claim about *how* a sentence is written
//! rather than whether it exists, so it is the one place in this module that reads wording. It still
//! answers presence in the end: what it refuses is a character, never an argument.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod examples;
mod pointers;

/// The guide's root, resolved from the crate rather than the working directory so the tests run
/// from anywhere.
fn guide() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("docs-site/docs/guide")
}

/// Every guide page, as its path and its contents.
///
/// Kept per file rather than pre-joined because code-fence state must not cross a page boundary:
/// one page whose fences do not balance would otherwise invert every page after it in the walk,
/// and the resulting check would be wrong in a way that looks like a documentation gap. The path
/// rides along so a check that finds a bad line can name where it is.
fn guide_pages() -> Vec<(PathBuf, String)> {
    crate::testutil::files_under(&guide(), &["md"])
        .into_iter()
        .filter_map(|path| Some((path.clone(), crate::testutil::read_listed(&path)?)))
        .collect()
}

/// The `.md` stems of one guide directory, without their extension.
fn page_stems(subdir: &str) -> BTreeSet<String> {
    let mut stems = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(guide().join(subdir)) else {
        panic!(
            "the guide has no `{subdir}/` directory: {}",
            guide().display()
        );
    };
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("the guide's `{subdir}/` cannot be listed: {e}"))
            .path();
        if path.extension().is_some_and(|e| e == "md")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            stems.insert(stem.to_string());
        }
    }
    stems
}

/// Every top-level verb has a `cli/<verb>.md`, and every such page names a real verb.
///
/// Both directions matter: a verb with no page is undocumented, and a page whose verb is gone is
/// worse than missing, since it documents something a reader cannot run.
#[test]
fn every_cli_verb_has_a_reference_page() {
    let verbs: BTreeSet<String> = crate::help::subcommands_of(&[])
        .into_iter()
        .map(|(name, _)| name.to_string())
        .collect();
    let mut pages = page_stems("cli");
    // The section's own landing page belongs to no verb.
    pages.remove("index");

    let undocumented: Vec<&String> = verbs.difference(&pages).collect();
    assert!(
        undocumented.is_empty(),
        "these verbs have no docs-site/docs/guide/cli/<verb>.md page: {undocumented:?}"
    );

    let orphaned: Vec<&String> = pages.difference(&verbs).collect();
    assert!(
        orphaned.is_empty(),
        "these cli pages name no verb the binary offers: {orphaned:?}"
    );
}

/// The part of the guide where a config field is *written* rather than merely mentioned: the
/// contents of every fenced code block, plus every markdown table row.
///
/// This is what stops the check below from passing vacuously. A field whose name is an ordinary
/// word (`env`, `name`, `network`, `plugin`, `type`) occurs constantly in prose, so asking whether
/// the guide contains that word answers nothing: the whole schema could go undocumented and the
/// test would still be green. Those two surfaces are where the guide actually shows a field, in
/// the form a reader would type it, and neither is reachable by writing an English sentence.
fn documented_surface(pages: &[(PathBuf, String)]) -> String {
    let mut out = String::new();
    for (_, page) in pages {
        // Fence state is per page, never carried into the next one.
        let mut in_fence = false;
        for line in page.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if !in_fence && !trimmed.starts_with('|') {
                continue;
            }
            // Runs of spaces collapse to one, because the guide aligns its assignments
            // (`nonce      = false`) and a field would otherwise look undocumented for having
            // been laid out tidily.
            let mut last_space = false;
            for c in trimmed.chars() {
                if c == ' ' {
                    if !last_space {
                        out.push(' ');
                    }
                    last_space = true;
                } else {
                    out.push(c);
                    last_space = false;
                }
            }
            out.push('\n');
        }
    }
    out
}

/// A struct field's name and type, given what follows its visibility: `foo: Bar` yields
/// `("foo", "Bar")`, while a `struct`/`enum`/`fn` declaration yields nothing (only fields are
/// documented surface).
fn field_decl(rest: &str) -> Option<(String, String)> {
    let (name, ty) = rest.split_once(':')?;
    let is_field = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    is_field.then(|| {
        (
            name.to_string(),
            ty.trim().trim_end_matches(',').trim().to_string(),
        )
    })
}

/// Whether a field's type makes it a **family of sections** (`[name.<key>]`) rather than a value.
///
/// The discriminator is the map's value type, not the map itself: `BTreeMap<String, String>` is an
/// inline table of scalars a reader writes as `env = { A = "1" }`, whereas
/// `BTreeMap<String, RawPluginConfig>` is a family of sections written as `[plugin.vault]`.
///
/// "Starts with an uppercase letter" does not separate the two on its own, `String` and `Vec` being
/// uppercase as well, so the container types are named and excluded. Getting this backwards is not
/// a harmless miss: it demands a section header for a field that has none, and the resulting
/// failure reads as a documentation gap that no amount of documenting can close.
fn is_section_family(ty: &str) -> bool {
    if !ty.starts_with("BTreeMap") && !ty.starts_with("HashMap") {
        return false;
    }
    let Some(args) = ty.split_once('<').map(|(_, rest)| rest) else {
        return false;
    };
    let Some(value) = args.split(',').nth(1).map(str::trim) else {
        return false;
    };
    let container = ["String", "Vec<", "Option<", "BTreeMap<", "HashMap<", "Box<"]
        .iter()
        .any(|c| value.starts_with(c));
    !container && value.starts_with(|c: char| c.is_ascii_uppercase())
}

/// Every field the config schema accepts, as `(toml name, type, is declared at the root)`.
///
/// The names are read out of the schema source, because a Rust struct carries no runtime list of
/// its fields. Three serde attributes decide what a reader would actually write: `rename` gives the
/// TOML spelling (so `value_type` is written `type`), `skip` marks a field that is never read from
/// a file at all, and `flatten` marks one whose *name is never written* — the reader types the
/// inner keys directly (`[task.db-query]`, not `tasks`), so the Rust name is an implementation
/// detail with nothing to document.
///
/// The root flag is what lets a caller hold a top-level field to a stricter rule than a nested one:
/// the root of the file is the surface a reader scans, and the one they cannot reconstruct from a
/// worked example somewhere else.
fn schema_fields() -> BTreeSet<(String, String, bool)> {
    let source =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config/schema.rs"))
            .expect("the config schema source is readable");

    // `(toml name, type, is a top-level section)`. The last one is what decides how strictly the
    // field must be shown: a family of sections at the root of the file is the one shape a reader
    // cannot guess from a field table, so it alone must appear as a header.
    let mut fields: BTreeSet<(String, String, bool)> = BTreeSet::new();
    let mut renamed: Option<String> = None;
    let mut skipped = false;
    let mut at_root = false;
    for line in source.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("pub(crate) struct ") {
            at_root = rest.starts_with("RawConfig");
        }
        if line.starts_with("#[serde(") || line.starts_with("#[cfg_attr(") {
            if let Some(rest) = line.split("rename = \"").nth(1)
                && let Some(name) = rest.split('"').next()
            {
                renamed = Some(name.to_string());
            }
            // `skip` alone; `skip_serializing_if` still describes a field a file may set.
            // `flatten` hides the name from the file entirely: the reader writes the inner keys.
            if line.contains("skip)") || line.contains("skip,") || line.contains("flatten") {
                skipped = true;
            }
            continue;
        }
        if let Some((name, ty)) = line.strip_prefix("pub(crate) ").and_then(field_decl) {
            if !skipped {
                fields.insert((renamed.clone().unwrap_or(name), ty, at_root));
            }
            renamed = None;
            skipped = false;
        } else if !line.is_empty() && !line.starts_with("///") && !line.starts_with("//") {
            renamed = None;
            skipped = false;
        }
    }
    assert!(
        fields.len() > 50,
        "the schema parse found only {} field(s), so it has stopped matching the source's shape \
         and would pass vacuously",
        fields.len()
    );
    fields
}

/// Every config field the schema accepts is *shown* in the guide, in the form a reader writes it.
///
/// What this does **not** check: a field name is not unique across the schema, so a field of one
/// table is satisfied by the same name documented under another (`env` appears both as the
/// top-level table and inside `[plugin.<name>]`). Closing that would need each field's full TOML
/// path, which the struct nesting alone does not give. The check is presence in the right *form*,
/// which is what makes the common-word hole harmless, not presence in the right *place*.
#[test]
fn every_config_field_is_shown_in_the_guide() {
    let fields = schema_fields();
    let pages = guide_pages();
    let guide = pages
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let surface = documented_surface(&pages);
    assert!(
        surface.len() > guide.len() / 20,
        "the code-block and table extraction found almost nothing ({} of {} bytes), so it has \
         stopped matching the guide's shape and every field would look undocumented",
        surface.len(),
        guide.len()
    );

    let missing: Vec<String> = fields
        .iter()
        .filter(|(name, ty, at_root)| {
            if *at_root && is_section_family(ty) {
                // A top-level family of sections is only really documented once its header form is
                // shown: `[plugin.vault]` teaches the shape, a bare `plugin` teaches nothing. Held
                // to this only at the root, since the same type nested inside a table is often
                // written inline instead (`params = { sql = "..." }`).
                !guide.contains(&format!("[{name}."))
            } else {
                // The forms a reader types: an assignment, a section header (whether top-level or
                // qualified, since `[task.defaults]` documents `defaults` as surely as
                // `[defaults]` would), or the name set as code in a field table.
                ![
                    format!("{name} ="),
                    format!("{name}="),
                    format!("[{name}]"),
                    format!("[{name}."),
                    format!(".{name}]"),
                    format!(".{name}."),
                    format!("`{name}`"),
                ]
                .iter()
                .any(|form| shows(&surface, form))
            }
        })
        .map(|(name, _, _)| name.clone())
        .collect();
    assert!(
        missing.is_empty(),
        "these config fields are never shown in a code block or a field table in the guide, so a \
         reader is never told how to write them: {missing:?}"
    );
}

/// Whether `text` holds `form` as a key would be written: a form that begins with a key's own
/// characters must not be the tail of a longer key, so `rename = ` does not show `name`, nor
/// `my-env = ` show `env`. A form that begins with punctuation (`[name]`, `.name.`) carries its
/// own boundary.
fn shows(text: &str, form: &str) -> bool {
    let is_key_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if !form.starts_with(is_key_char) {
        return text.contains(form);
    }
    text.match_indices(form)
        .any(|(at, _)| !text[..at].ends_with(is_key_char))
}

/// A field's assignment is shown only by its own key, never as the tail of a longer one.
#[test]
fn a_longer_key_does_not_show_the_field_it_ends_with() {
    assert!(shows("name = \"x\"", "name ="));
    assert!(shows("[app]\nname = 1", "name ="));
    assert!(shows("app.name = 1", "name ="));
    assert!(!shows("rename = 1", "name ="));
    assert!(!shows("my-env = 1", "env ="));
    assert!(!shows("allow_env = 1", "env ="));
    assert!(!shows("v2env = 1", "env ="));
    assert!(shows("rename = 1\nname = 2", "name ="));
    assert!(shows("[plugin.vault]", "[plugin."));
}

/// Every root-level config field has a row in the configuration overview's field map.
///
/// A field documented only in the prose of the page that owns it is reachable by search and by
/// nothing else. The map in `configuration/index.md` is the one surface that answers "what can this
/// file contain", so a field missing from it is invisible to the reader who is scanning rather than
/// looking a name up: `allow_insecure_http` sat in a code block on the packages page for exactly
/// that reason, a security field nobody could find.
///
/// Held to the root only. A nested field belongs to the table above it and is documented on that
/// table's own page, which the map already points at.
#[test]
fn every_root_config_field_has_a_row_in_the_field_map() {
    let page = std::fs::read_to_string(guide().join("configuration/index.md"))
        .expect("docs-site/docs/guide/configuration/index.md must exist");
    let map = section_of(&page, "## The fields")
        .expect("the configuration overview must carry a `## The fields` map");

    let missing: Vec<String> = schema_fields()
        .iter()
        .filter(|(_, _, at_root)| *at_root)
        .map(|(name, _, _)| name.clone())
        // The map names a family of sections by its header form, and a scalar by its bare name.
        .filter(|name| {
            ![
                format!("`{name}`"),
                format!("`[{name}]`"),
                format!("`[{name}."),
            ]
            .iter()
            .any(|form| map.contains(form))
        })
        .collect();
    assert!(
        missing.is_empty(),
        "these root-level fields have no row in the field map of \
         docs-site/docs/guide/configuration/index.md, so a reader scanning the schema never meets \
         them: {missing:?}"
    );
}

/// The counts the guide writes for the shipped profiles and bundles are the real ones.
///
/// Three pages state how many profiles and bundles the repository ships, and a reader takes those
/// numbers as the shape of the catalogue: "all 71 name a bundle" is an argument, not decoration.
/// Adding one profile makes every one of them wrong, silently, because prose does not fail to
/// compile. The catalogue guard below proves each profile is *listed*; this one proves the guide
/// still knows how many there are.
///
/// How many of them name their own bundle, and how many need a shared group, is counted in the files
/// too: both are stated as a fraction of the profiles, and a profile added moves the two halves.
#[test]
fn the_shipped_counts_the_guide_states_are_the_real_ones() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let shipped = |dir: &str| -> std::collections::BTreeMap<String, toml::Table> {
        crate::testutil::files_under(&root.join(dir), &["toml"])
            .into_iter()
            .filter_map(|path| {
                let name = path.file_stem()?.to_str()?.to_string();
                let text = crate::testutil::read_listed(&path)?;
                let table = text
                    .parse()
                    .unwrap_or_else(|e| panic!("{} does not parse: {e}", path.display()));
                Some((name, table))
            })
            .collect()
    };
    let (apps, tools) = (shipped("examples/app"), shipped("examples/bundle"));
    let (profiles, bundles) = (apps.len(), tools.len());
    assert!(
        profiles > 20 && bundles > 20,
        "the example scan found {profiles} profile(s) and {bundles} bundle(s), so it has stopped \
         matching the tree's shape and would pass vacuously"
    );

    // A number reads as a count only next to `shipped` or `importable`, so `1-64 characters` and
    // `4 per host` are not mistaken for one. The phrasings in use are `71 shipped profiles`,
    // `71 importable starter profiles` and `64 shipped bundles`. What is counted otherwise is read
    // by the sentence that states it, below.
    fn names_a_group(rules: &toml::Table) -> bool {
        ["allow", "deny", "mute"]
            .into_iter()
            .filter_map(|list| rules.get(list)?.as_array())
            .flatten()
            .any(|rule| rule.as_str().is_some_and(|rule| rule.starts_with('@')))
    }
    let uses = |app: &toml::Table| -> Vec<String> {
        let named = app.get("use").and_then(|used| used.as_array());
        named
            .into_iter()
            .flatten()
            .filter_map(|name| Some(name.as_str()?.to_string()))
            .collect()
    };
    let using = apps.values().filter(|app| !uses(app).is_empty()).count();
    let own = apps
        .iter()
        .filter(|(name, app)| uses(app).contains(name))
        .count();
    let grouped = apps
        .values()
        .filter(|app| {
            let bundled = uses(app).into_iter().filter_map(|name| tools.get(&name));
            let own = app.get("network").and_then(|network| network.as_table());
            bundled.chain(own).any(names_a_group)
        })
        .count();
    let mut stated = [
        (r"[0-9]+ of the ([0-9]+)\b", profiles),
        (r"([0-9]+) of the [0-9]+ name their own", own),
        (r"\(([0-9]+) of the [0-9]+\) also need", grouped),
        (r"\bAll ([0-9]+) name a bundle", using),
        (r"\bother ([0-9]+) (?:name another|consume)", profiles - own),
        (r"\bthe total, ([0-9]+) profiles", profiles),
        (r"\bships \*\*([0-9]+) reusable tool bundles", bundles),
    ]
    .map(|(claim, want)| {
        let claim = regex::Regex::new(claim).expect("the claim's pattern compiles");
        (claim, want, 0)
    });
    let mut wrong: Vec<String> = Vec::new();
    for (path, page) in guide_pages() {
        let flat = page.split_whitespace().collect::<Vec<_>>().join(" ");
        let at = path.display().to_string();
        for (noun, want) in [("profiles", profiles), ("bundles", bundles)] {
            for (i, _) in flat.match_indices(noun) {
                // `i` is a byte index, and the guide writes characters that are several bytes
                // wide, so the window before the noun is counted in characters: subtracting a
                // byte count could land inside one and panic.
                let before = &flat[..i];
                let start = before.char_indices().rev().nth(39).map_or(0, |(b, _)| b);
                let head = &before[start..];
                if !head.contains("shipped") && !head.contains("importable") {
                    continue;
                }
                let Some(num) = head
                    .split(|c: char| !c.is_ascii_digit())
                    .rfind(|t| !t.is_empty())
                else {
                    continue;
                };
                if num.parse::<usize>() != Ok(want) {
                    wrong.push(format!("{at}: `{num} ... {noun}` (there are {want})"));
                }
            }
        }
        for (claim, want, read) in &mut stated {
            for found in claim.captures_iter(&flat) {
                *read += 1;
                if found[1].parse::<usize>() != Ok(*want) {
                    wrong.push(format!("{at}: `{}` (it is {want})", &found[0]));
                }
            }
        }
    }
    // A sentence reworded is one no longer read, which would pass while holding nothing.
    for (claim, _, read) in &stated {
        assert!(*read > 0, "no page of the guide states `{claim}`");
    }
    assert!(
        wrong.is_empty(),
        "the guide states counts the repository no longer has: {wrong:?}"
    );
}

/// A bundle's field table names every field a bundle may carry.
///
/// The table under "What a bundle may carry" is read as exhaustive, and the prose beneath it says
/// so in as many words: the line it draws is "the design, not a shortlist". Nothing held it to the
/// struct, and it drifted three times, always the same way: a field arrives, the launch reads it,
/// the table does not learn of it. `binary` was the sharpest of the three, sitting beside the row
/// that already named its three sibling resolvers.
///
/// Fields come from the source rather than a list written here, for the reason the table itself
/// failed: a hand-list goes stale exactly as the prose did, and the guard would then assert only
/// that someone once agreed with themselves.
///
/// `rest` is the one field left out, and the only one that can be: `#[serde(flatten)]` makes it the
/// holder for keys sbx does not know, reported at launch rather than declared by anyone.
#[test]
fn every_bundle_field_is_named_in_the_bundles_field_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("src/config/schema.rs"))
        .expect("the config schema source is readable");
    let page = std::fs::read_to_string(root.join("docs-site/docs/guide/configuration/bundles.md"))
        .expect("the bundles page exists");

    // The first column of that one table, not the page: a field named anywhere in the prose, or in
    // the second column listing what a bundle deliberately does NOT carry, would answer the wrong
    // question.
    let carries: String = page
        .lines()
        .skip_while(|line| !line.starts_with("| Carries |"))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| line.split('|').nth(1))
        .collect::<Vec<_>>()
        .join(" ");

    let fields = struct_fields(&source, "RawBundle");
    assert!(
        fields.len() > 10,
        "the RawBundle parse found only {} field(s), so it has stopped matching the source's shape \
         and would pass vacuously",
        fields.len()
    );
    let missing: Vec<String> = fields
        .into_iter()
        .filter(|field| field != "rest")
        .filter(|field| !carries.contains(&format!("`{field}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "a bundle may carry these fields and the bundles page's field table does not name them, \
         though it reads as the whole list: {missing:?}"
    );
}

/// Every verb of sbx has its counterpart in the web console, or the guide says that it is left to the
/// terminal.
///
/// A verb is written under the call of the page that answers for it, so a new one fails here until
/// it is given one or named in the guide, and so does a call the page no longer makes.
#[test]
fn the_console_answers_for_every_verb_or_the_guide_leaves_it_to_the_terminal() {
    const ANSWERED: &[(&str, &[&str])] = &[
        ("start", &["run", "app run"]),
        ("overview", &["version", "bundle", "net groups"]),
        ("document", &["config get", "config path"]),
        ("effective", &["config show"]),
        ("preview", &["config check"]),
        (
            "apply",
            &[
                "config set",
                "config add",
                "config rm",
                "config unset",
                "config edit",
                "net allow",
                "net unallow",
                "net deny",
                "net undeny",
                "net mute",
                "net unmute",
                "proc allow",
                "proc unallow",
                "proc deny",
                "proc undeny",
                "fs deny",
                "fs undeny",
                "fs readonly",
                "fs unreadonly",
            ],
        ),
        ("rules", &["net rules", "proc rules"]),
        ("remove", &["bundle rm"]),
        (
            "import",
            &["app import", "bundle import", "net groups import"],
        ),
        (
            "export",
            &["app export", "bundle export", "net groups export"],
        ),
        ("approve", &["trust"]),
        ("revoke", &["untrust"]),
        (
            "live",
            &[
                "session ls",
                "net pending",
                "net pending watch",
                "proc pending",
            ],
        ),
        ("inside", &["proc ls", "proc live", "net live"]),
        (
            "answer",
            &[
                "net pending allow",
                "net pending deny",
                "proc pending allow",
                "proc pending deny",
            ],
        ),
        ("stop", &["session stop"]),
        ("attach", &["session attach"]),
        (
            "journal",
            &[
                "logs",
                "net logs",
                "proc logs",
                "ssh-agent logs",
                "task logs",
            ],
        ),
        ("written", &["fs logs"]),
        ("output", &["session logs"]),
        ("counts", &["net stats"]),
        ("tasks", &["task list", "task secrets", "task show"]),
        ("invoke", &["task run"]),
        ("invocations", &["task status"]),
        ("result", &["task result"]),
        ("halt", &["task stop"]),
        (
            "ask",
            &[
                "test net",
                "test fs",
                "test proc",
                "secret list",
                "secret check",
                "doctor",
                "search",
                "app show",
            ],
        ),
        ("roll", &["upgrade", "app upgrade"]),
        ("storage", &["storage status"]),
        ("measure", &["store", "projects list", "app list"]),
        ("clean", &["gc", "projects rm", "app rm", "app prune"]),
        (
            "volume",
            &[
                "storage init",
                "storage migrate",
                "storage use",
                "storage up",
                "storage down",
                "storage unuse",
            ],
        ),
        (
            "plugins",
            &[
                "plugins list",
                "plugins verify",
                "plugins store list",
                "plugins store info",
            ],
        ),
        ("plugin", &["plugins info"]),
        (
            "act",
            &[
                "plugins install",
                "plugins rm",
                "plugins upgrade",
                "plugins store add",
                "plugins store update",
                "plugins store install",
                "plugins store verify",
                "plugins store rekey",
                "plugins store rm",
                "plugins store publish",
            ],
        ),
    ];
    // A family is answered for by its verbs, and the verb that starts the console needs no
    // counterpart in it.
    let mut left: BTreeSet<String> = crate::help::all_paths()
        .into_iter()
        .filter(|path| !crate::help::synopsis_of(path).contains("<subcommand>"))
        .map(|path| path.join(" "))
        .filter(|verb| verb != "web")
        .collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |file: &str| std::fs::read_to_string(root.join(file)).expect("it is readable");
    let page = read("src/web/assets/app.js");
    let mut wrong = Vec::new();
    for (call, verbs) in ANSWERED {
        if !["call", "keepAsking"]
            .iter()
            .any(|by| page.contains(&format!("{by}(\"{call}\"")))
        {
            wrong.push(format!("the page never calls `{call}`"));
        }
        for verb in *verbs {
            if !left.remove(*verb) {
                wrong.push(format!("`sbx {verb}` is no verb, or is written twice"));
            }
        }
    }
    let guide = read("docs-site/docs/guide/cli/web.md");
    let (_, rest) = guide
        .split_once("\n## What stays in the terminal\n")
        .expect("the guide says what stays in the terminal");
    let told: BTreeSet<String> = rest
        .split("\n## ")
        .next()
        .into_iter()
        .flat_map(str::lines)
        .filter_map(|line| line.strip_prefix("| [`sbx ")?.split_once('`'))
        .map(|(verb, _)| verb.to_string())
        // It is an argument of a verb the page does run.
        .filter(|verb| verb != "upgrade self")
        .collect();
    if told != left {
        wrong.push(format!(
            "the guide leaves {told:?} to the terminal, and the page has no counterpart for {left:?}"
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The web console's forms offer every setting the schema has, and none it does not.
///
/// The catalogue its page draws them from is written by hand, for the wording. A field missing from
/// it cannot be set from the console, which says of it that it does not know the key; a field the
/// schema dropped is one the page writes for nothing.
#[test]
fn the_console_offers_every_setting_the_schema_has() {
    /// What a table holds that no form offers: keys read to be refused by name, or ignored where
    /// they stand.
    const NOT_OFFERED: &[(&str, &str)] = &[
        ("RawConfig", "bundle"),
        ("RawTask", "allow"),
        ("RawTask", "deny"),
        ("NetworkTable", "groups"),
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(root.join("src/config/schema.rs"))
        .expect("the config schema source is readable");
    let catalogue = std::fs::read_to_string(root.join("src/web/assets/catalogue.json"))
        .expect("the console's catalogue is readable");
    let catalogue: serde_json::Value = serde_json::from_str(&catalogue).expect("it is JSON");
    let types = catalogue["types"].as_object().expect("it has types");
    assert!(
        types.len() > 30,
        "the catalogue holds {} tables only",
        types.len()
    );

    let mut wrong = Vec::new();
    for (name, table) in types {
        let offered: BTreeSet<&str> = table["fields"]
            .as_array()
            .expect("a table has fields")
            .iter()
            .map(|field| field["key"].as_str().expect("a field has a key"))
            .collect();
        let declared = struct_fields(&source, name);
        // Entries under names the writer chooses stand in a field the schema flattens, which the
        // catalogue writes `*`; any other flattened field holds the keys sbx does not know.
        let unspelled = unspelled_fields(&source, name);
        for field in declared.iter().filter(|field| !unspelled.contains(*field)) {
            if !offered.contains(field.as_str()) && !NOT_OFFERED.contains(&(name, field)) {
                wrong.push(format!("`{name}.{field}` is not offered"));
            }
        }
        for key in offered
            .iter()
            .filter(|key| **key != "*" && !declared.contains(**key))
        {
            wrong.push(format!("`{name}.{key}` is no field of the schema"));
        }
        // A field that opens another table names one the catalogue has.
        for field in table["fields"].as_array().into_iter().flatten() {
            if let Some(opens) = field["type"].as_str()
                && !types.contains_key(opens)
            {
                wrong.push(format!(
                    "`{name}.{}` opens `{opens}`, which is not there",
                    field["key"]
                ));
            }
        }
    }
    // Each setting of a scope is reached from a section.
    let sections = catalogue["sections"].as_array().expect("it has sections");
    let placed: BTreeSet<&str> = sections
        .iter()
        .flat_map(|section| section["fields"].as_array().into_iter().flatten())
        .filter_map(serde_json::Value::as_str)
        .collect();
    for scope in ["RawConfig", "RawApp", "RawBundle", "RawGroupFile"] {
        for field in types[scope]["fields"].as_array().into_iter().flatten() {
            let key = field["key"].as_str().unwrap_or_default();
            // The apps of a project are edited as a scope of their own.
            if !placed.contains(key) && (scope, key) != ("RawConfig", "app") {
                wrong.push(format!("`{scope}.{key}` stands in no section"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "src/web/assets/catalogue.json: {wrong:#?}"
    );
}

/// The fields of `struct <name>` that are no key of its table, read out of `source`: the ones serde
/// flattens, and the ones it skips, which the loader fills.
fn unspelled_fields(source: &str, name: &str) -> BTreeSet<String> {
    let body = source
        .split_once(&format!("struct {name} {{"))
        .and_then(|(_, rest)| rest.split("\n}").next())
        .unwrap_or("");
    let mut unspelled = false;
    let mut out = BTreeSet::new();
    for line in body.lines().map(str::trim) {
        if line.starts_with("#[") {
            unspelled |= line.contains("flatten") || line == "#[serde(skip)]";
        } else if let Some((field, _)) = line.strip_prefix("pub(crate) ").and_then(field_decl)
            && std::mem::take(&mut unspelled)
        {
            out.insert(field);
        }
    }
    out
}

/// A struct the schema does not declare under the name asked for is a failure, not a struct with no
/// fields.
#[test]
#[should_panic(expected = "the schema no longer declares `struct RawGone {`")]
fn a_struct_the_schema_no_longer_declares_fails_the_check() {
    struct_fields(
        "pub(crate) struct RawKept {\n    pub(crate) a: u8,\n}\n",
        "RawGone",
    );
}

/// The TOML spellings of `struct <name>`'s fields, read out of `source`.
///
/// Shared by the two checks that hold a page to a struct: one reads the keys an example may use,
/// the other the fields a table must name. Both would otherwise hand-list them, which is the drift
/// they exist to catch. The schema's own check that every field is classed reads them here too. A struct `source` does not declare as `struct <name> {` fails the check
/// that asked for it: read as no fields, it would hold the page to nothing, and a caller that joins
/// two structs' fields would pass on the other's alone.
pub(crate) fn struct_fields(source: &str, name: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let (_, rest) = source
        .split_once(&format!("struct {name} {{"))
        .unwrap_or_else(|| panic!("the schema no longer declares `struct {name} {{`"));
    let body = rest.split("\n}").next().unwrap_or("");
    let mut renamed: Option<String> = None;
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with("#[") {
            if let Some(rest) = line.split("rename = \"").nth(1)
                && let Some(name) = rest.split('"').next()
            {
                renamed = Some(name.to_string());
            }
            continue;
        }
        if let Some((name, _)) = line.strip_prefix("pub(crate) ").and_then(field_decl) {
            out.insert(renamed.take().unwrap_or(name));
        } else if !line.is_empty() && !line.starts_with("//") {
            renamed = None;
        }
    }
    out
}

/// Every named-table example in the guide uses keys the struct behind it actually has.
///
/// A worked example is the part of a page a reader copies, so an example that cannot work is worse
/// than no example: it fails in the reader's config, not in ours. The schema is additive by design,
/// unknown keys being ignored rather than refused, which is exactly why nothing else catches this:
/// `[secret.github] resolver = "env://TOKEN"` parses, loads, and silently declares a credential for
/// a host named `github` with no header. It sat in the flagship how-to until it was read.
///
/// Scoped to the families whose tables are keyed by a name the writer chooses (`[secret."host"]`,
/// `[task.<name>]`, `[app.<name>]`, `[bundle.<name>]`), because those are the ones a key-name check
/// cannot reach by looking at the top level alone.
#[test]
fn every_named_table_example_uses_real_keys() {
    let source =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config/schema.rs"))
            .expect("the config schema source is readable");

    // (the table family, the struct its named entries deserialize into, extra keys it reserves)
    let families: Vec<(&str, BTreeSet<String>)> = vec![
        (
            "secret",
            struct_fields(&source, "RawHostSecret")
                .into_iter()
                .chain(struct_fields(&source, "RawSecretDefaults"))
                .chain(["defaults".to_string()])
                .collect(),
        ),
        (
            "task",
            struct_fields(&source, "RawTask")
                .into_iter()
                .chain(struct_fields(&source, "RawTaskDefaults"))
                .chain(["defaults".to_string()])
                .collect(),
        ),
        ("app", struct_fields(&source, "RawApp")),
        ("bundle", struct_fields(&source, "RawBundle")),
    ];
    for (family, fields) in &families {
        assert!(
            fields.len() > 3,
            "the field scan for `{family}` found {} field(s), so it has stopped matching the \
             schema's shape and would pass vacuously",
            fields.len()
        );
    }

    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        for block in toml_blocks(&page) {
            let Ok(doc) = block.parse::<toml::Table>() else {
                // A fragment that is not a whole document (two forms in one fence, an
                // elided body) is not this test's business; the site build reads them as prose.
                continue;
            };
            for (family, fields) in &families {
                let Some(toml::Value::Table(named)) = doc.get(*family) else {
                    continue;
                };
                for (entry_name, entry) in named {
                    // `[[secret."host"]]` is an array of the same shape.
                    let rows: Vec<&toml::Value> = match entry {
                        toml::Value::Array(rows) => rows.iter().collect(),
                        other => vec![other],
                    };
                    for row in rows {
                        let Some(row) = row.as_table() else { continue };
                        for key in row.keys() {
                            // A sub-table is a nested family of its own (`[task.x.secret]`,
                            // `[app.x.network]`) — and it is named by the parent struct's own
                            // field, so it is already in `fields` and needs no exception. The
                            // exception that used to stand here excused *every* key whose value
                            // was a table, which is the shape a mistyped section takes:
                            // `[task.db-query.bogus]` read as a nested family nobody had to
                            // declare. Measured both ways on an injected one, it passed with the
                            // exception and is caught without it, while the shipped pages stay
                            // green either way.
                            if !fields.contains(key) {
                                let at = path.display().to_string();
                                offenders.push(format!("{at}: [{family}.{entry_name}] `{key}`"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these worked examples name keys the schema has no field for, so a reader who copies one \
         gets a declaration that parses and does nothing: {offenders:?}"
    );
}

/// Every worked example of the guide that reads as a config keeps each value it writes.
///
/// A key written below a `[table]` header belongs to that table, so a root key placed after one
/// (`accepts_fresh_releases` under `[packages]`) is read as an entry of it, of the wrong type, and
/// the load ignores it with a warning: the example does not do what the page says it does. An
/// example of another file, a `mise.toml` or most plugin manifests, is read here as a config too,
/// and its keys are ones a config does not know rather than values it drops. A broker's manifest
/// is the exception, left out by the `framing` its `[broker]` states: a config's `[broker]` holds
/// the brokers it names and no value of its own.
#[test]
fn every_example_keeps_each_value_it_writes() {
    let mut read = 0;
    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        for block in toml_blocks(&page) {
            let Ok(doc) = block.parse::<toml::Table>() else {
                // Two forms in one fence, or an elided body: prose, as above.
                continue;
            };
            if doc
                .get("broker")
                .is_some_and(|b| b.get("framing").is_some())
            {
                continue;
            }
            let mut dropped = Vec::new();
            let parsed = crate::config::schema::parse_layer(block.as_bytes(), &mut dropped);
            read += 1;
            let why = parsed.err().into_iter().chain(dropped);
            offenders.extend(why.map(|why| format!("{}: {why}", path.display())));
        }
    }
    assert!(read > 100, "the scan read {read} example(s)");
    assert!(
        offenders.is_empty(),
        "these worked examples write a value the load ignores: {offenders:#?}"
    );
}

/// No example narrows the reads of a host sbx opens whole by itself. Under a filtering posture such a
/// rule closes nothing, and its reader takes the rest of the host for shut.
#[test]
fn no_example_narrows_the_reads_of_a_host_sbx_opens_by_itself() {
    use crate::allowlist::{Decision, EgressPolicy};
    fn allowed(value: &toml::Value, found: &mut Vec<String>) {
        let Some(table) = value.as_table() else {
            return;
        };
        for (key, value) in table {
            match value.as_array() {
                Some(rules) if key == "allow" => {
                    found.extend(rules.iter().filter_map(|r| r.as_str().map(String::from)))
                }
                _ => allowed(value, found),
            }
        }
    }
    let own = EgressPolicy::new(crate::sandbox::builtin_allow_rules(), Vec::new());
    let narrows = |rule: &str| {
        let (verbs, to) = match rule.strip_prefix('{').and_then(|r| r.split_once("} ")) {
            Some((verbs, to)) => (verbs, to),
            None => ("GET", rule),
        };
        let reads = verbs.split(',').all(|v| matches!(v.trim(), "GET" | "HEAD"));
        let to = to.strip_prefix("https://").unwrap_or(to);
        let whole = |(host, _path)| own.explain(host, 443, "/", "GET");
        let whole = to.split_once('/').map(whole);
        reads && matches!(whole, Some(Decision::AllowedBy(_)))
    };
    assert!(narrows("github.com/acme/*") && narrows("{GET,HEAD} https://api.github.com/repos/*"));
    assert!(!narrows("{POST} github.com/acme/*") && !narrows("github.com"));

    let mut read = 0;
    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        for block in toml_blocks(&page) {
            let Ok(doc) = block.parse::<toml::Table>() else {
                // Two forms in one fence, or an elided body: prose, as above.
                continue;
            };
            let mut rules = Vec::new();
            allowed(&toml::Value::Table(doc), &mut rules);
            read += rules.len();
            let narrow = rules.iter().filter(|rule| narrows(rule));
            offenders.extend(narrow.map(|rule| format!("{}: {rule}", path.display())));
        }
    }
    assert!(read > 100, "the scan read {read} rule(s)");
    assert!(
        offenders.is_empty(),
        "these examples narrow a host that stays open whole: {offenders:#?}"
    );
}

/// The body of the section a heading line opens on a guide page: from the line after `heading`
/// (the whole line, `### Scope`) to the next heading of its level or above, or to the end of the
/// page; `None` when the page has no such line. A check confined to a section reads nothing past
/// it, so a mention further down the page cannot satisfy it.
fn section_of<'a>(page: &'a str, heading: &str) -> Option<&'a str> {
    let level = heading.len() - heading.trim_start_matches('#').len();
    let (_, body) = page.split_once(&format!("\n{heading}\n"))?;
    let mut at = 0usize;
    for line in body.split_inclusive('\n') {
        let hashes = line.len() - line.trim_start_matches('#').len();
        if (2..=level).contains(&hashes) && line[hashes..].starts_with(' ') {
            return Some(&body[..at.saturating_sub(1)]);
        }
        at += line.len();
    }
    Some(body)
}

/// A section ends at the next heading of its level or above, and holds the deeper ones.
#[test]
fn a_section_ends_at_the_next_heading_of_its_level() {
    let page = "# Page\n## A\nx\n### Scope\nin\n##no-space\n#### Deeper\nkept\n## B\nout\n";
    assert_eq!(
        section_of(page, "### Scope"),
        Some("in\n##no-space\n#### Deeper\nkept")
    );
    assert_eq!(
        section_of(page, "## A"),
        Some("x\n### Scope\nin\n##no-space\n#### Deeper\nkept")
    );
    assert_eq!(section_of(page, "## B"), Some("out\n"));
    assert_eq!(section_of(page, "### Missing"), None);
}

/// Every fenced `toml` block of a page, as its own string. The opening fence is `toml` as its
/// whole language word, with or without what follows it (a `title=` the site renders, a trailing
/// space): a block the scan did not open is one whose keys no check reads.
fn toml_blocks(page: &str) -> Vec<String> {
    let opens = |fence: &str| {
        fence
            .strip_prefix("```toml")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
    };
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in page.lines() {
        match (&mut current, line.trim_start()) {
            (None, fence) if opens(fence) => current = Some(String::new()),
            (Some(_), fence) if fence.starts_with("```") => {
                out.push(current.take().unwrap_or_default());
            }
            (Some(buf), _) => {
                buf.push_str(line);
                buf.push('\n');
            }
            _ => {}
        }
    }
    out
}

/// A `toml` fence opens a block whatever follows its language word, and only that language does.
#[test]
fn a_toml_fence_with_a_title_still_opens_a_block() {
    let page =
        "```toml title=\"a.toml\"\nx = 1\n```\n```toml \ny = 2\n```\n```tomlish\nz = 3\n```\n";
    assert_eq!(toml_blocks(page), ["x = 1\n", "y = 2\n"]);
}

/// Every shipped app profile appears in the catalogue page.
///
/// The catalogue is the only place a reader can discover a profile by name, so one that is shipped
/// but unlisted is one nobody imports.
///
/// A table **row** is required rather than a bare mention, for the reason
/// [`every_upgrade_target_has_a_row_in_its_reference_page`] spells out: a profile stem is an
/// ordinary word or a package name that the page's prose, its `import` examples and other profiles'
/// rows already carry, so a substring match passed for 27 of the 71 stems with their rows deleted —
/// it guarded the page against nothing for those.
#[test]
fn every_shipped_app_profile_is_in_the_catalogue() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/app");
    let catalogue = std::fs::read_to_string(guide().join("apps/catalog.md"))
        .expect("the catalogue page exists");

    let mut missing = Vec::new();
    let mut seen = 0usize;
    for entry in std::fs::read_dir(&dir).expect("the shipped profiles are readable") {
        let path = entry.expect("a shipped profile's entry is readable").path();
        if !path.extension().is_some_and(|e| e == "toml") {
            continue;
        }
        seen += 1;
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if !catalogue.contains(&format!("| `{name}` |")) {
            missing.push(name);
        }
    }
    assert!(seen > 0, "no profiles found under {}", dir.display());
    missing.sort();
    assert!(
        missing.is_empty(),
        "these shipped profiles are absent from the catalogue page: {missing:?}"
    );
}

/// A profile the catalogue calls BYOK carries the `[secret]` block its reader is told to uncomment,
/// or is named among those that have none: the key given to one of these is in the cage, which the
/// page says is not so of the others.
#[test]
fn a_profile_the_catalogue_calls_byok_keeps_the_key_out_or_is_named() {
    let catalogue = std::fs::read_to_string(guide().join("apps/catalog.md")).expect("the page");
    let names = |text: &str| -> BTreeSet<String> {
        let quoted = text.split('`').skip(1).step_by(2);
        quoted.map(str::to_string).collect()
    };
    let told = catalogue
        .split_once("Some BYOK profiles have no `[secret]` block to uncomment: ")
        .and_then(|(_, rest)| rest.split_once(". "))
        .expect("the page names the profiles that carry no block");

    let mut read = 0;
    let mut without = BTreeSet::new();
    for path in crate::config::catalogue_tests::shipped_files("examples/app") {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let row = format!("| `{name}` |");
        let row = catalogue.lines().find(|line| line.starts_with(&row));
        if !row.is_some_and(|row| row.contains("BYOK")) {
            continue;
        }
        read += 1;
        let profile = std::fs::read_to_string(&path).expect("a shipped profile");
        let has = |line: &str| line.trim_start_matches(['#', ' ']).starts_with("[secret");
        if !profile.lines().any(has) {
            without.insert(name);
        }
    }
    assert!(read > 30, "{read} row(s) say BYOK");
    assert_eq!(names(told.0), without, "the profiles that carry no block");
}

/// Every `sbx upgrade` target has a row in the reference page's table.
///
/// A channel the binary offers but the page never lists is invisible: the reader cannot ask for
/// what they do not know exists. This is asserted against `TARGETS` itself rather than a literal
/// kept by hand, so the two sources stay independent — the code declares the channels, the page
/// documents them, and neither is written from the other.
///
/// A table row is required rather than a bare mention, and the distinction is what makes the check
/// mean anything: every one of these words (`all`, `nix`, `mise`, `binary`) occurs in the page's
/// prose already, so `contains(target)` would pass on a page that lists nothing.
#[test]
fn every_upgrade_target_has_a_row_in_its_reference_page() {
    let page = std::fs::read_to_string(guide().join("cli/upgrade.md"))
        .expect("docs-site/docs/guide/cli/upgrade.md must exist");
    let missing: Vec<&str> = crate::cli::upgrade::TARGETS
        .iter()
        .copied()
        .filter(|target| !page.contains(&format!("| `{target}` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "these `sbx upgrade` targets have no row in docs-site/docs/guide/cli/upgrade.md: {missing:?}"
    );

    // The synopsis names the same set a second time, and it drifted the same way. Comparing it to
    // the binary's own synopsis keeps the page's first line from becoming a stale copy.
    let synopsis = crate::help::synopsis_of(&["upgrade"]);
    assert!(
        page.contains(synopsis),
        "the page's synopsis is not the binary's; expected to find:\n{synopsis}"
    );
}

/// The words one document offers as `sbx upgrade` targets, read in the two shapes that make the
/// offer structural rather than incidental.
///
/// * A **synopsis**: the alternatives of a bracketed group after `sbx upgrade`, read only when the
///   group actually alternates (it contains a `|`). A bracket holding one word is an optional
///   operand, `[target]` or `[--project <path>]`, and reading those would report a metavariable as
///   a stale target. Bounded to the line the bracket opens on, because a synopsis never wraps and
///   an unbounded scan would run past the end of a Rust string literal to whatever `]` came next.
/// * A **target table**: the first cell of every row under a header row whose first column is
///   `Target`. That is the shape a reference table takes, and the shape a stale one keeps after the
///   word it names stops being accepted.
///
/// A bare `sbx upgrade <word>` in prose is deliberately NOT read. The word after the command is
/// ordinary English at least as often as it is a target (``sbx upgrade`` rolls the project), so a
/// check that guessed would fail on sentences instead of on claims, and a guard that cries wolf is
/// removed rather than obeyed.
fn offered_upgrade_targets(text: &str) -> BTreeSet<String> {
    const OPEN: &str = "sbx upgrade [";
    let mut out = BTreeSet::new();
    for line in text.lines() {
        for (at, _) in line.match_indices(OPEN) {
            let rest = &line[at + OPEN.len()..];
            let Some(end) = rest.find(']') else {
                continue;
            };
            let group = &rest[..end];
            if !group.contains('|') {
                continue;
            }
            out.extend(
                group
                    .split('|')
                    .map(|word| word.trim().trim_matches('`').trim())
                    .filter(|word| !word.is_empty())
                    .map(str::to_string),
            );
        }
    }
    let mut in_target_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(body) = trimmed.strip_prefix('|') else {
            in_target_table = false;
            continue;
        };
        let first = body.split('|').next().unwrap_or_default().trim();
        if first.eq_ignore_ascii_case("target") {
            in_target_table = true;
            continue;
        }
        // The alignment row that separates a header from its body carries no cell.
        if !first.is_empty() && first.chars().all(|c| c == '-' || c == ':') {
            continue;
        }
        if in_target_table {
            let word = first.trim_matches('`').trim();
            if !word.is_empty() {
                out.insert(word.to_string());
            }
        }
    }
    out
}

/// No document offers a word as an `sbx upgrade` target that the parser refuses.
///
/// The other direction of [`every_upgrade_target_has_a_row_in_its_reference_page`], and the one
/// nothing held. That guard asks whether every target is documented, which a REMOVAL satisfies for
/// free: a word struck from `TARGETS` keeps every row and every synopsis it already had, and the
/// suite stays green while the pages go on offering it.
///
/// It is not a hypothetical. When the five package backends stopped being targets, three
/// statements of the surface survived the sweep that removed the command form, each in a shape a
/// `grep` for `sbx upgrade <backend>` could not see: a table of bare backend names headed `Target`,
/// a synopsis in a module header, and a synopsis in a concepts page. The first was found by
/// reading, not by a check.
///
/// Rust sources are scanned beside the guide because one of the three was a module header. A
/// reader opening `src/cli/upgrade.rs` meets that line first, and no documentation guard had ever
/// reached it.
#[test]
fn no_document_offers_an_upgrade_target_the_parser_refuses() {
    let known: BTreeSet<&str> = crate::cli::upgrade::TARGETS.iter().copied().collect();
    let documents: Vec<(String, String)> = guide_pages()
        .into_iter()
        .map(|(path, text)| (path.display().to_string(), text))
        .chain(crate::testutil::crate_and_test_sources())
        .collect();

    // The control, and it is not decoration: the extractor must be shown to read something before
    // its silence is read as a verdict. The reference page states the whole set in both shapes, so
    // a reader that returned nothing at all would satisfy the assertion below on emptiness alone.
    let reference = std::fs::read_to_string(guide().join("cli/upgrade.md"))
        .expect("docs-site/docs/guide/cli/upgrade.md must exist");
    let found = offered_upgrade_targets(&reference);
    for target in &known {
        assert!(
            found.contains(*target),
            "the reader found no offer of `{target}` on the reference page, so its silence \
             elsewhere proves nothing: {found:?}"
        );
    }

    let mut offenders: Vec<String> = Vec::new();
    for (where_, text) in &documents {
        for word in offered_upgrade_targets(text) {
            if !known.contains(word.as_str()) {
                offenders.push(format!("{where_}: `{word}`"));
            }
        }
    }
    offenders.sort();
    assert!(
        offenders.is_empty(),
        "these offer an `sbx upgrade` target the parser refuses (known: {:?}):\n  {}",
        crate::cli::upgrade::TARGETS,
        offenders.join("\n  ")
    );
}

/// The `sbx app` subcommand family is enumerated in prose twice, and both enumerations are the real
/// set, in the real order.
///
/// This is the drift a new subcommand actually causes. The dispatcher and the help table are
/// already tied together (`tests/help.rs` resolves every accepted path to a page), but the two
/// *sentences* that name the family are hand-written and go stale in silence: a reader is told the
/// verb has seven subcommands while the binary offers eight, and nothing fails. Asserted against
/// [`crate::help::subcommands_of`] rather than a literal kept here, so the code declares the set and
/// the prose is checked against it — neither is written from the other.
///
/// **Narrow on purpose.** The same check over every verb with subcommands was measured and refused:
/// 13 verbs document a subcommand as a table row or a section heading instead of an enumeration
/// (`sbx config get`, `sbx plugins install`, `sbx net deny` and 18 more), which is legitimate prose,
/// not drift. `app` is the verb that carries an explicit ordered enumeration in both places, so it
/// is the one that can be checked exactly rather than approximately.
///
/// **"Both places" means the two enumerations, not the whole page.** The reference page also opens
/// with a synopsis block listing each subcommand's grammar, and this says nothing about it: deleting
/// that block leaves this test green (checked). Guarding it too would mean matching a synopsis whose
/// wording legitimately differs from `help.rs`'s — the drift 14.2 measured and left alone across 13
/// pages. What is asserted here is the one sentence that names the family, in both artifacts.
#[test]
fn the_app_subcommand_enumeration_is_the_real_set_in_both_places() {
    let subs: Vec<&str> = crate::help::subcommands_of(&["app"])
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let enumeration = format!("`{}`", subs.join("`/`"));

    let page = std::fs::read_to_string(guide().join("cli/app.md"))
        .expect("docs-site/docs/guide/cli/app.md must exist");
    assert!(
        page.contains(&enumeration),
        "docs-site/docs/guide/cli/app.md does not enumerate the real subcommand set; \
         expected to find:\n{enumeration}"
    );

    let help = crate::help::page_usage(&["app"]).expect("the `app` page must exist");
    assert!(
        help.contains(&enumeration),
        "`sbx app --help` does not enumerate its own subcommands; expected to find:\n{enumeration}"
    );
}

/// Every tree the file-write feed stops watching is named in the page's scope section.
///
/// This one guards a blind spot rather than a feature. `IGNORED_COMPONENTS` removes trees from
/// observation, so a name added there and nowhere else makes the feed quieter about something a
/// reader still believes it reports. That is the failure this catches: not an undocumented
/// capability, but an undocumented *absence*, which no reader can discover by using the tool.
///
/// The search is confined to the `### Scope` section, where the limits are stated, so a mention
/// elsewhere on the page cannot satisfy it. It checks presence, never wording, and it says nothing
/// about the consequence of the gap: that a hook written under `.git` is executed outside the cage
/// is prose in the security model, and no test can hold it there.
#[test]
fn every_unwatched_tree_is_named_in_the_file_feed_page() {
    let page = std::fs::read_to_string(guide().join("cli/fs.md"))
        .expect("docs-site/docs/guide/cli/fs.md must exist");
    let scope = section_of(&page, "### Scope")
        .expect("the page must keep a `### Scope` section stating what is not watched");
    let missing: Vec<&str> = crate::sandbox::fs_watch::IGNORED_COMPONENTS
        .iter()
        .copied()
        .filter(|tree| !scope.contains(&format!("`{tree}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "these trees are excluded from the file-write feed but unnamed in the scope section of \
         docs-site/docs/guide/cli/fs.md: {missing:?}"
    );
}

/// The names `doctor`'s `check(status, name, detail)` calls in `source` give their checks, each
/// read as the call's second argument when that is a literal of lowercase letters, digits, spaces
/// and dashes; or, as the error, the start of every call whose name is not one. A call this cannot
/// read is never passed over: its check would be one the page is never held to, and the guard
/// would pass on the calls it could read.
fn check_labels(source: &str) -> Result<Vec<String>, Vec<String>> {
    let (mut labels, mut unread) = (Vec::new(), Vec::new());
    for rest in source.split(".check(").skip(1) {
        // `check("ok", "storage", …)`: the status, then the name.
        let name = rest.split('"').nth(3).map(str::trim).unwrap_or_default();
        let literal_second = rest
            .split('"')
            .take(3)
            .collect::<String>()
            .matches(',')
            .count()
            == 1;
        if literal_second
            && !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ' || c == '-')
        {
            labels.push(name.to_string());
        } else {
            unread.push(format!(
                "  .check({}",
                rest.lines().next().unwrap_or_default()
            ));
        }
    }
    if unread.is_empty() {
        Ok(labels)
    } else {
        Err(unread)
    }
}

/// A `check` call is read only by its literal name, and one whose name is not a literal is
/// reported rather than passed over.
#[test]
fn a_check_named_by_anything_but_a_literal_is_reported() {
    let source = r#"r.check("ok", "storage", &d); r.check("warn", "cgroup v2-unified", "");"#;
    assert_eq!(
        check_labels(source),
        Ok(vec!["storage".to_string(), "cgroup v2-unified".to_string()])
    );
    let unread = check_labels(r#"r.check("ok", label, "x"); r.check("ok", "nix", "")"#)
        .expect_err("a check named by a variable cannot be read");
    // Read as the old scrape did, this call named a check `x`: the third literal stood in for the
    // name, and a letter is on every page.
    assert_eq!(unread, [r#"  .check("ok", label, "x"); r"#]);
}

/// Whether the page on `doctor` explains the check `label`: a line of a sample report shows it, or
/// the first line of a bullet under "What it checks" names it. Most of the names are ordinary words
/// of that page, so the word anywhere else on it says nothing of the check.
fn explains_the_check(page: &str, label: &str) -> bool {
    let sampled = page.lines().any(|line| {
        line.trim_start()
            .strip_prefix("[ ok ] ")
            .and_then(|shown| shown.strip_prefix(label))
            .is_some_and(|rest| rest.starts_with("  "))
    });
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let label = words(label);
    let mut checks = page
        .lines()
        .skip_while(|line| *line != "## What it checks")
        .skip(1)
        .take_while(|line| !line.starts_with("## "));
    sampled
        || checks.any(|line| {
            line.strip_prefix("- ")
                .is_some_and(|first| words(first).windows(label.len()).any(|at| at == label))
        })
}

/// A page that merely uses a check's name does not explain the check.
#[test]
fn a_check_is_explained_by_a_report_or_by_a_bullet_alone() {
    let page = "# doctor\n\nThe store is not the sandbox.\n\n```console\n  \
                [ ok ] nix               /nix/bin/nix\n         · the channel is held\n  \
                [ ok ] resource limits   capped\n```\n\n\
                ## What it checks\n\n- **The distribution image** (`distro`), when one is pinned,\n  \
                in the store.\n- **Unprivileged user namespaces.** The boundary.\n\n\
                ## As a document\n\n- the capture\n";
    for (label, explained) in [
        ("nix", true),
        ("resource limits", true),
        ("resource", false),
        ("distro", true),
        ("user namespaces", true),
        ("store", false),
        ("sandbox", false),
        ("channel", false),
        ("capture", false),
        ("name", false),
    ] {
        assert_eq!(explains_the_check(page, label), explained, "{label}");
    }
}

/// Every check `sbx doctor` can print is explained on the page about its output
/// ([`explains_the_check`]).
///
/// `doctor`'s lines are the first thing a new user reads, and the page carries both a sample run
/// and a bullet per check. Neither is generated, so a check added to the command is a line the
/// reader meets with nothing to look it up by. The labels are read out of the source that prints
/// them, so this cannot pass by agreeing with a stale copy.
///
/// One direction only: the page may describe a check in more words than its label, and may name
/// things that are not checks.
#[test]
fn every_check_doctor_prints_is_named_on_its_page() {
    // Every check goes through `Report::check(status, name, detail)`, so the name is read out of
    // the second argument of those calls.
    let labels = check_labels(include_str!("cli/doctor.rs")).unwrap_or_else(|unread| {
        panic!(
            "these `check` calls in src/cli/doctor.rs name their check with something this guard \
             cannot read, so the page is never held to them: give each a literal name of lowercase \
             letters, digits, spaces and dashes\n{}",
            unread.join("\n")
        )
    });
    assert!(
        labels.len() > 5,
        "the check lines in src/cli/doctor.rs no longer read as ones: {labels:?}"
    );

    let page = std::fs::read_to_string(guide().join("getting-started/doctor.md"))
        .expect("docs-site/docs/guide/getting-started/doctor.md must exist");
    for label in &labels {
        assert!(
            explains_the_check(&page, label),
            "`sbx doctor` prints a `{label}` line that its own page neither shows in a sample \
             report nor names at the head of a check"
        );
    }
}

/// Every refusal category the proxy's own reference table lists is named in the guide's list of
/// them.
///
/// Both lists claim to be complete, and both are written by hand, so a new category lands in the
/// table beside the code that emits it and the guide keeps a shorter list that still says
/// "every refusal". That is what happened: five categories, `asked-denied` among them, were
/// answered by the proxy and shown by `sbx net logs` while appearing nowhere in the guide, so a
/// reader who met one had no page to look it up on.
///
/// The rustdoc table is the source of truth because it sits next to the emitting code; this only
/// asserts that the guide names each of its tokens. It says nothing about the reverse direction:
/// the guide legitimately names sub-categories (`bad-request:head`) that are not rows of their own,
/// and describing a category in more or fewer words than the table is prose, not drift.
#[test]
fn every_refusal_category_the_proxy_documents_is_named_in_the_guide() {
    // A row of the reference table reads `//! | `403` | `denied-default` | meaning …`; the header
    // and the separator carry no backticked status, which is what tells them apart from a row.
    let categories: Vec<String> = include_str!("sandbox/proxy/mod.rs")
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.strip_prefix("//! |")?.split('|').collect();
            let (status, token) = (cells.first()?.trim(), cells.get(1)?.trim());
            (status.starts_with('`') && token.starts_with('`'))
                .then(|| token.trim_matches('`').to_string())
        })
        .collect();
    assert!(
        categories.len() > 10,
        "the refusal table in src/sandbox/proxy/mod.rs no longer reads as one: {categories:?}"
    );

    let page = std::fs::read_to_string(guide().join("networking/architecture.md"))
        .expect("docs-site/docs/guide/networking/architecture.md must exist");
    let list = section_of(&page, "## Refusal reasons")
        .expect("the page must keep a `## Refusal reasons` section");
    let missing: Vec<&String> = categories
        .iter()
        .filter(|token| !list.contains(&format!("`{token}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "these refusal categories are documented beside the proxy but named nowhere in the \
         refusal-reasons section of docs-site/docs/guide/networking/architecture.md: {missing:?}"
    );
}

/// Every source path the trusted-computing-base section of the architecture page cites exists.
///
/// That section names, module by module, the code that reads what a cage chose, so that "one binary
/// makes the trusted computing base something you can point at" can be checked against the source
/// rather than taken on trust. The check is only as good as the names: a module renamed, split or
/// moved leaves a row pointing at nothing, and a reader auditing the list meets a gap where the
/// code went while nothing has failed.
///
/// A cell may write a later path relative to the directory of the `src/` path before it on its line
/// (`link/judge.rs` after `src/sandbox/proxy/link.rs`), and it is resolved that way. Only a `src/`
/// path sets that directory, so two relative paths in a row resolve against the same one, and a
/// relative path with no `src/` path before it on its line has nothing to resolve against and
/// fails. A path written with a trailing `/` names a directory, any other a file.
///
/// It checks presence only: a module that reads what a cage chose and is missing from the tables is
/// not something a scrape of the tables can see.
#[test]
fn every_source_path_the_trusted_computing_base_cites_exists() {
    let page = std::fs::read_to_string(guide().join("concepts/architecture.md"))
        .expect("docs-site/docs/guide/concepts/architecture.md must exist");
    // The section runs to the next heading of its own level; its `### ` tables stay inside it.
    let section = section_of(&page, "## The trusted computing base")
        .expect("the page must keep a `## The trusted computing base` section");

    let (cited, missing, unanchored) =
        cited_sources(section, Path::new(env!("CARGO_MANIFEST_DIR")));
    assert!(
        cited > 30,
        "the trusted-computing-base section of docs-site/docs/guide/concepts/architecture.md no \
         longer reads as a list of modules: {cited} source paths found"
    );
    assert!(
        unanchored.is_empty(),
        "these relative source paths in the trusted-computing-base section have no `src/` path \
         before them on their line to resolve against: {unanchored:?}"
    );
    assert!(
        missing.is_empty(),
        "the trusted-computing-base section of docs-site/docs/guide/concepts/architecture.md \
         cites paths that name no source file under `src/`: {missing:?}"
    );
}

/// The source paths `section` cites, resolved against `root` as
/// [`every_source_path_the_trusted_computing_base_cites_exists`] describes: how many, the ones that
/// name nothing, and the relative ones with no `src/` path before them on their line. A path that
/// climbs (`..`) or is absolute names nothing here: `src/../Cargo.toml` is a file of the repository
/// and no source, and one that leaves `src/` is no module of the trusted computing base.
fn cited_sources(section: &str, root: &Path) -> (usize, Vec<String>, Vec<String>) {
    use std::path::Component;
    let (mut cited, mut missing, mut unanchored) = (0, Vec::new(), Vec::new());
    for line in section.lines() {
        let mut base: Option<&str> = None;
        // Every other piece of a line split on backticks is the inside of a code span.
        for span in line.split('`').skip(1).step_by(2) {
            let path = if span.starts_with("src/") {
                base = Some(span);
                PathBuf::from(span)
            } else if span.ends_with(".rs") {
                let Some(base) = base else {
                    unanchored.push(span.to_string());
                    continue;
                };
                let dir = if base.ends_with('/') {
                    Path::new(base)
                } else {
                    Path::new(base).parent().unwrap_or(Path::new(base))
                };
                dir.join(span)
            } else {
                continue;
            };
            cited += 1;
            let climbs = path
                .components()
                .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir));
            let target = root.join(&path);
            let found = !climbs
                && if span.ends_with('/') {
                    target.is_dir()
                } else {
                    target.is_file()
                };
            if !found {
                let resolved = if path == Path::new(span) {
                    span.to_string()
                } else {
                    format!("{span} (resolved as {})", path.display())
                };
                missing.push(if climbs {
                    format!("{resolved} (climbs out of `src/`)")
                } else {
                    resolved
                });
            }
        }
    }
    (cited, missing, unanchored)
}

/// A cited path that climbs out of `src/`, or is absolute, names nothing, even where it leads to a
/// file that exists.
#[test]
fn a_cited_source_path_that_climbs_out_names_nothing() {
    let root = crate::testutil::TmpDir::new();
    std::fs::create_dir_all(root.join("src/proxy")).unwrap();
    std::fs::write(root.join("src/proxy/link.rs"), "").unwrap();
    std::fs::write(root.join("Cargo.toml"), "").unwrap();
    std::fs::write(root.join("outside.rs"), "").unwrap();
    // An absolute path that exists wherever the tests run: this crate's own entry point.
    let absolute = format!("{}/src/main.rs", env!("CARGO_MANIFEST_DIR"));
    let section = format!(
        "| `src/proxy/link.rs` |\n| `src/../Cargo.toml` |\n| `src/proxy/link.rs`, `../../outside.rs` |\n| `src/proxy/link.rs`, `{absolute}` |\n"
    );
    let (cited, missing, unanchored) = cited_sources(&section, root.path());
    assert_eq!(cited, 6);
    assert_eq!(
        missing,
        [
            "src/../Cargo.toml (climbs out of `src/`)".to_string(),
            "../../outside.rs (resolved as src/proxy/../../outside.rs) (climbs out of `src/`)"
                .to_string(),
            format!("{absolute} (climbs out of `src/`)"),
        ]
    );
    assert!(unanchored.is_empty(), "{unanchored:?}");
}

/// How wide a slice around an em dash must be found under `src/` for the dash to count as a
/// quotation rather than prose.
///
/// Twelve characters each side is enough to identify the message it belongs to, and short enough to
/// survive assembly: the guide shows a withheld-package warning as one line, while the binary builds
/// that line from a wrapper format and a separate trust-state clause, so no single literal in `src/`
/// holds all of it.
const QUOTED_WINDOW: usize = 12;

/// Every `.rs` file under `src/`, concatenated: the corpus a quoted guide line is checked against.
fn rust_sources() -> String {
    let mut out = String::new();
    for path in crate::testutil::crate_sources() {
        if let Some(text) = crate::testutil::read_listed(&path) {
            out.push_str(&text);
            out.push('\n');
        }
    }
    out
}

/// The character ranges of a line covered by inline code spans, so a dash inside one can be told
/// from a dash in prose.
///
/// Indices are into `chars`, not bytes, because an em dash is three bytes and the windowing above
/// counts characters. A closing run of at least the opener's length closes the span: the guide uses
/// the doubled form when the quoted text itself contains a backtick (a warning that names a config
/// key), and the single backticks inside it must not be read as the close.
fn code_spans(chars: &[char]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '`' {
            i += 1;
            continue;
        }
        let open = i;
        while i < chars.len() && chars[i] == '`' {
            i += 1;
        }
        let ticks = i - open;
        let body = i;
        let mut close = None;
        while i < chars.len() {
            if chars[i] != '`' {
                i += 1;
                continue;
            }
            let run = i;
            while i < chars.len() && chars[i] == '`' {
                i += 1;
            }
            if i - run >= ticks {
                close = Some(run);
                break;
            }
        }
        match close {
            Some(end) => out.push((body, end)),
            // An unbalanced span: nothing after it is a span, so stop rather than guess.
            None => break,
        }
    }
    out
}

/// No page of the guide holds a `\n` written as two characters in its prose: pasted from a string
/// of the sources in place of a line break, it reaches the reader as it is. One in a code span or a
/// fenced block is text a page means to show.
#[test]
fn the_guide_writes_its_line_breaks_as_line_breaks() {
    let mut read = 0;
    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        let mut in_fence = false;
        for (n, line) in page.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            let spans = code_spans(&chars);
            for at in chars.windows(2).enumerate() {
                let (i, ['\\', 'n']) = at else { continue };
                read += 1;
                if !in_fence && !spans.iter().any(|&(from, to)| (from..to).contains(&i)) {
                    offenders.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
    }
    assert!(
        read > 0,
        "no page shows a `\\n` at all: the walk reads nothing"
    );
    assert!(offenders.is_empty(), "{}", offenders.join("\n"));
}

/// The guide writes no em dash of its own, and this is what fails when one arrives.
///
/// The joints an em dash makes are written `:`, `,`, `;` or with parentheses. The rule was applied
/// across the whole guide once and came back anyway, eight prose occurrences at a time, because
/// nothing failed when one was introduced: it surfaced only when someone counted. That is the shape
/// this module exists to move to build time.
///
/// **The exception is real and cannot be dropped**: a line that quotes what the binary prints
/// carries whatever punctuation the binary uses, and rewriting it would make the page lie about the
/// screen. So a dash is accepted in exactly two positions, and both were measured before being
/// allowed.
///
/// Inside a fenced block, unconditionally. The fence's tag does not separate a transcript from an
/// authored snippet, so it cannot be the discriminator: the `sh` blocks of the `proc` and `fs` pages
/// paste a feed header sbx prints, and a tag-based rule would flag real output as prose. The
/// residual is named rather than closed: a hand-written comment inside a `toml` fence is authoring,
/// and this check does not see it.
///
/// Outside a fence, only inside an inline code span whose surroundings are found under `src/`. Both
/// halves are load bearing. The span alone would let any dash through on a backtick, and the source
/// match alone would accept a sentence that happens to share twelve characters with a message.
///
/// One place the rule covers is deliberately out of scope: the landing page's transcript
/// (`docs-site/src/pages/index.tsx`) is quoted output end to end, and its one dash sits beside a
/// colour escape in `src/cli/doctor.rs`, so no window taken from the page can match the source. It
/// is checked by reading, not here.
#[test]
fn the_guide_writes_no_em_dash_outside_the_output_it_quotes() {
    let sources = rust_sources();
    let root = format!("{}/", env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        // Fence state is per page, never carried into the next one.
        let mut in_fence = false;
        for (n, line) in page.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence || !line.contains('—') {
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            let spans = code_spans(&chars);
            for (i, c) in chars.iter().enumerate() {
                if *c != '—' {
                    continue;
                }
                let window: String = chars
                    [i.saturating_sub(QUOTED_WINDOW)..(i + QUOTED_WINDOW + 1).min(chars.len())]
                    .iter()
                    .collect();
                if spans.iter().any(|(a, b)| (*a..*b).contains(&i)) && sources.contains(&window) {
                    continue;
                }
                let at = path.display().to_string().replace(&root, "");
                offenders.push(format!("{at}:{}  {}", n + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "the guide does not write em dashes: use `:`, `,`, `;` or parentheses. If the line quotes \
         what the binary prints, put it in a fenced block or an inline code span whose text matches \
         the message in `src/`, and it is accepted.\n{}",
        offenders.join("\n")
    );
}

/// The text of each string literal a source line holds whole, its escapes as written: plain ones
/// (`"…"`, a `\"` inside included) and raw ones (`r"…"`, `r#"…"#`). Read one by one, so the code
/// between two literals on the line is never taken for one, and a `\n` in one exempts that literal
/// alone. A character literal (`'"'`) holds no string, a `//` outside a literal ends the line's
/// code, and a literal the line opens without closing, the head of one that runs on, ends the scan.
///
/// Each line is read on its own, with no memory of the one before: the last line of a literal that
/// runs on is read from its closing quote as though that quote opened one.
fn line_literals(line: &str) -> Vec<&str> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => break,
            b'r' if (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
                && matches!(b.get(i + 1), Some(b'#' | b'"')) =>
            {
                let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
                let open = i + 1 + hashes;
                if b.get(open) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                let close = format!("\"{}", "#".repeat(hashes));
                let Some(len) = line[open + 1..].find(&close) else {
                    break;
                };
                out.push(&line[open + 1..open + 1 + len]);
                i = open + 1 + len + close.len();
            }
            b'\'' => {
                // `'"'` and `'\"'` are characters; any other quote (a lifetime) is passed over.
                i += match (b.get(i + 1), b.get(i + 2), b.get(i + 3)) {
                    (Some(b'\\'), _, Some(b'\'')) => 4,
                    (Some(_), Some(b'\''), _) => 3,
                    _ => 1,
                };
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                if j >= b.len() {
                    break;
                }
                out.push(&line[i + 1..j]);
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// A line's literals are read one by one: never the code between two of them, an escaped quote and
/// a raw string's own quotes kept inside theirs, a character literal no string at all.
#[test]
fn each_literal_of_a_line_is_read_on_its_own() {
    // The gap is built rather than written, so this file's own lines carry none for the guard.
    let gap = " ".repeat(4);
    let line = format!(r#"println!("a\n{{}}", "first part of a sentence{gap}lost");"#);
    assert_eq!(
        line_literals(&line),
        [
            r"a\n{}".to_string(),
            format!("first part of a sentence{gap}lost")
        ]
    );
    assert_eq!(
        line_literals(r#"let q = '"'; let s = "x \" y"; let e = '\"';"#),
        [r#"x \" y"#]
    );
    assert_eq!(
        line_literals(r###"let r = r#"raw "inner" text"#; fn f<'a>(x: &'a str) {}"###),
        [r#"raw "inner" text"#]
    );
    assert_eq!(line_literals(r#"let s = "runs on \"#), Vec::<&str>::new());
    assert_eq!(line_literals(r#"f("said"); // "a comment""#), ["said"]);
}

/// A message literal does not run its own indentation through the middle of a sentence.
///
/// A long literal is wrapped with a trailing `\`, which makes Rust drop the newline **and** the
/// indentation under it. Lose the backslash and the indentation stays, as a run of spaces sitting
/// inside the sentence a user reads. Three shipped messages carried one: the unresolved-credential
/// warning, the `[plugin.*]` refusal and the proxy's body-budget answer. No other guard here looks
/// at message text, so all three were found by reading a terminal rather than the tree.
///
/// The rule has to separate prose from alignment, because a run of spaces is also how a report
/// lines its columns up and that must go on working. Three conditions, each measured against this
/// tree before being written down:
///
/// * the literal carries no `\n`. One that renders several lines is aligning them, which is what
///   the help pages and the `sbx task` usage do.
/// * the gap is four spaces or more between two **lowercase** letters. Two spaces is a deliberate
///   separator in a benchmark line or a fixture, and a digit or a capital on either side is a
///   column.
/// * at least four words precede the gap inside the literal. `doctor`'s status report writes one
///   word and then pads (`bubblewrap        not found`), where a sentence that lost its backslash
///   has a whole clause behind it.
///
/// What it does not see, named rather than implied: a message assembled from several literals by
/// concatenation, a gap whose sentence is shorter than four words, and a literal on the line that
/// closes one an earlier line opened ([`line_literals`] reads each line on its own).
#[test]
fn no_message_literal_runs_its_indentation_through_a_sentence() {
    let paths = crate::testutil::crate_sources();

    // The crate's regex has no look-around, so the letters bounding the gap are part of the match
    // and the prefix is taken one byte past its start.
    let gap = regex::Regex::new(r"[a-z] {4,}[a-z]").expect("the gap pattern compiles");
    let manifest = format!("{}/", env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();
    for path in paths {
        let Some(text) = crate::testutil::read_listed(&path) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for literal in line_literals(line) {
                if literal.contains("\\n") {
                    continue;
                }
                for m in gap.find_iter(literal) {
                    if literal[..m.start() + 1].split_whitespace().count() >= 4 {
                        let at = path.display().to_string().replace(&manifest, "");
                        offenders.push(format!("{at}:{}  {}", n + 1, line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "a run of spaces sits inside a sentence, which is what a wrapped literal leaves behind when \
         its trailing `\\` is missing: Rust drops the newline and the indentation only when the \
         backslash is there. Put it back rather than deleting the spaces by hand, so the next wrap \
         cannot reintroduce them. If the line is aligning columns rather than writing prose, it \
         reads as prose to this guard: give the padded field a shorter label, or render it with \
         `{{:width$}}`.\n{}",
        offenders.join("\n")
    );
}

/// The module-level items in `src/` that carry no doc comment today.
///
/// A grandfather list, not a permission: every entry is a gap this guard was switched on around,
/// and the test fails just as loudly on an entry that no longer applies, so the list can only
/// shrink. Keyed by `(file under `src/`, item name)` rather than by line so it survives every edit
/// that does not change what is documented.
const UNDOCUMENTED_MODULE_ITEMS: &[(&str, &str)] = &[
    ("cli/app.rs", "nothing_written"),
    ("cli/app.rs", "parse_app_rm"),
    ("cli/gc.rs", "run"),
    ("cli/logs.rs", "read_net_rows"),
    ("cli/logs.rs", "read_task_rows"),
    ("cli/projects.rs", "projects_list_cmd"),
    ("cli/projects.rs", "projects_rm_cmd"),
    ("cli/search.rs", "run"),
    ("cli/storage.rs", "down"),
    ("cli/storage.rs", "fail"),
    ("cli/storage.rs", "init"),
    ("cli/storage.rs", "parse_opts"),
    ("cli/storage.rs", "render"),
    ("cli/storage.rs", "status"),
    ("cli/storage.rs", "status_next_step"),
    ("cli/storage.rs", "storage_cmd"),
    ("cli/storage.rs", "up"),
    ("cli/task.rs", "RunOutputView"),
    ("cli/task.rs", "listing_args"),
    ("cli/task.rs", "one_plane"),
    ("config/schema.rs", "NetworkField"),
    ("config/view.rs", "NetworkView"),
    ("main.rs", "read_sysctl"),
    ("pathfind.rs", "is_executable"),
    ("paths.rs", "BaseView"),
    ("paths.rs", "ChildView"),
    ("paths.rs", "EntryView"),
    ("plugins/catalogue.rs", "RawCatalogue"),
    ("plugins/catalogue.rs", "RawEntry"),
    ("plugins/stores.rs", "RawStoreToml"),
    ("sandbox/argv.rs", "lit"),
    ("sandbox/argv.rs", "path"),
    ("sandbox/broker.rs", "hex_digit"),
    ("sandbox/control/capture.rs", "CaptureInner"),
    ("sandbox/control/mod.rs", "Inner"),
    ("sandbox/control/mod.rs", "LogInner"),
    ("sandbox/control/mod.rs", "ManualInner"),
    ("sandbox/launch/mod.rs", "prepare_config"),
    ("sandbox/lens.rs", "Inner"),
    ("sandbox/netns.rs", "to_cstring"),
    ("sandbox/notify_relay.rs", "HostNotifications"),
    ("sandbox/proc_enforce/mod.rs", "start_inner"),
    ("sandbox/proc_enforce/mod.rs", "wrap_command"),
    ("sandbox/proc_enforce/notify.rs", "notif_id_valid_code"),
    ("sandbox/proc_enforce/notify.rs", "notif_recv_code"),
    ("sandbox/proc_enforce/notify.rs", "notif_send_code"),
    ("sandbox/proc_enforce/notify.rs", "seccomp_ioc"),
    ("sandbox/proc_enforce/overlay.rs", "OverlayInner"),
    ("sandbox/proc_enforce/pending.rs", "Parked"),
    ("sandbox/projectstore.rs", "acquire_shared_gc_lock"),
    ("sandbox/proxy/bench.rs", "signing_injection"),
    ("sandbox/proxy/dns.rs", "default_resolve"),
    ("sandbox/proxy/inject.rs", "RefreshState"),
    ("sandbox/proxy/ssrf.rs", "classify_ip"),
    ("sandbox/proxy/ssrf.rs", "classify_v4"),
    ("sandbox/proxy/ssrf.rs", "classify_v6"),
    ("sandbox/seccomp.rs", "write_to_memfd"),
    ("sandbox/task_control.rs", "Inner"),
    ("sandbox/theme_relay.rs", "HostSettings"),
    ("session.rs", "close_fd"),
    ("storage.rs", "lock_image"),
];

/// One module-level item declaration: the file it is in, its name, and whether a doc comment sits
/// directly above it.
struct ItemDoc {
    file: String,
    name: String,
    documented: bool,
}

/// Every module-level `fn`/`struct`/`enum`/`trait`/`union` in `src/`, with whether it is documented.
///
/// Deliberately a line scanner and not a parse: the question is "does a `///` sit above this
/// declaration", which is exactly what a reader sees, and a real parser would answer a subtly
/// different question (a doc *attribute*, wherever it came from). Three regions are skipped because
/// nothing in them is expected to carry prose of its own — a `impl Trait for Type` body, whose
/// methods inherit the trait's documentation; anything under `mod tests`; and any item attributed
/// `#[test]` or `#[cfg(test)]`. Files named `tests.rs` / `*_tests.rs` are skipped whole, being
/// test-only modules.
fn module_level_items() -> Vec<ItemDoc> {
    let patterns = ItemPatterns::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for path in crate::testutil::crate_sources() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "tests.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        if let Some(text) = crate::testutil::read_listed(&path) {
            out.extend(items_in(&text, &rel, &patterns));
        }
    }
    out
}

/// The three line shapes [`items_in`] reads: an item declaration, the head of an
/// `impl Trait for Type` block, and the head of a `mod tests` block.
struct ItemPatterns {
    item: regex::Regex,
    trait_impl: regex::Regex,
    mod_tests: regex::Regex,
}

impl ItemPatterns {
    fn new() -> Self {
        Self {
            item: regex::Regex::new(
                r#"^(?:pub(?:\([a-z(): ]+\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?(?:fn|struct|enum|trait|union)\s+([A-Za-z_][A-Za-z0-9_]*)"#,
            )
            .expect("the item pattern compiles"),
            trait_impl: regex::Regex::new(r"^\s*impl(?:<[^>]*>)?\s+.*\s+for\s+")
                .expect("the impl pattern compiles"),
            mod_tests: regex::Regex::new(r"^\s*(?:#\[cfg\(test\)\]\s*)?mod\s+tests\s*\{")
                .expect("the tests pattern compiles"),
        }
    }
}

/// The module-level items of one source file, `text`, named for `file`, as
/// [`module_level_items`] describes.
fn items_in(text: &str, file: &str, patterns: &ItemPatterns) -> Vec<ItemDoc> {
    let is_attr = |l: &str| l.trim_start().starts_with("#[") || l.trim_start().starts_with("#![");
    let is_doc = |l: &str| l.trim_start().starts_with("///");
    let lines: Vec<&str> = text.lines().collect();
    let starts: Vec<usize> = text
        .split_inclusive('\n')
        .scan(0, |at, line| {
            let start = *at;
            *at += line.len();
            Some(start)
        })
        .collect();
    let mut out = Vec::new();
    // The last line of the region being skipped. Its end is the brace that closes the one the
    // region opens with, counting only the braces that are code: one in a string, such as the
    // `{{` a `Display` impl writes, would otherwise hold the region open past its end and pass over
    // every item after it.
    let mut skip_until: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if skip_until.is_some_and(|end| i > end) {
            skip_until = None;
        }
        if skip_until.is_none()
            && ((patterns.trait_impl.is_match(line) && line.trim_end().ends_with('{'))
                || patterns.mod_tests.is_match(line))
        {
            let open = starts[i] + line.rfind('{').unwrap_or(0);
            skip_until = Some(
                crate::testutil::closing_delimiter(text.as_bytes(), open)
                    .map_or(lines.len(), |at| starts.partition_point(|&s| s <= at) - 1),
            );
        }
        if skip_until.is_none()
            && !line.starts_with([' ', '\t'])
            && let Some(caps) = patterns.item.captures(line)
        {
            let mut j = i;
            let mut in_test = false;
            while j > 0 && is_attr(lines[j - 1]) {
                if lines[j - 1].contains("#[test") || lines[j - 1].contains("#[cfg(test)") {
                    in_test = true;
                }
                j -= 1;
            }
            if !in_test {
                out.push(ItemDoc {
                    file: file.to_string(),
                    name: caps[1].to_string(),
                    documented: j > 0 && is_doc(lines[j - 1]),
                });
            }
        }
    }
    out
}

/// A skipped region ends at the brace that closes it, whatever braces the strings inside it hold,
/// and the items after it are read.
#[test]
fn a_brace_in_a_string_does_not_hold_a_skipped_region_open() {
    let text = "impl std::fmt::Display for X {\n    fn fmt(&self, f: &mut Formatter) -> Result {\n        f.write_str(\"{{\")\n    }\n}\nfn after() {}\n/// Documented.\nfn kept() {}\n";
    let names: Vec<(String, bool)> = items_in(text, "x.rs", &ItemPatterns::new())
        .into_iter()
        .map(|it| (it.name, it.documented))
        .collect();
    assert_eq!(
        names,
        [("after".to_string(), false), ("kept".to_string(), true)]
    );
}

/// Every module-level item carries a doc comment, or is a named pre-existing gap.
///
/// This closes a failure mode nothing else here catches. A doc comment belongs to whatever item
/// follows it, so when a refactor moves, renames or deletes an item and leaves its `///` block
/// behind, the block silently becomes the *next* item's documentation — and the compiler, clippy
/// and `mise run rustdoc` all stay green, because the block still parses and its intra-doc links
/// still resolve. Only a reader notices, and only if they happen to read that item's prose against
/// its code. Forty-seven such blocks had accumulated when this test was written.
///
/// What makes it catchable is the other half of the same event: the severed block leaves its
/// rightful owner with no documentation at all. So this checks presence, in the spirit of the rest
/// of the module — it cannot tell whether prose is true, only that an item which had prose still
/// has some.
#[test]
fn every_module_level_item_carries_a_doc_comment() {
    let allowed: BTreeSet<(&str, &str)> = UNDOCUMENTED_MODULE_ITEMS.iter().copied().collect();
    let items = module_level_items();

    let mut undocumented = Vec::new();
    let mut seen = BTreeSet::new();
    for it in &items {
        let key = (it.file.as_str(), it.name.as_str());
        if it.documented {
            continue;
        }
        seen.insert((it.file.clone(), it.name.clone()));
        if !allowed.contains(&key) {
            undocumented.push(format!("{}: {}", it.file, it.name));
        }
    }
    assert!(
        undocumented.is_empty(),
        "these module-level items carry no doc comment. If a refactor moved one, its `///` block \
         is most likely still sitting above whichever item now follows it — where it reads as that \
         item's documentation. Move the block back rather than writing a new one:\n{}",
        undocumented.join("\n")
    );

    let stale: Vec<String> = UNDOCUMENTED_MODULE_ITEMS
        .iter()
        .filter(|(f, n)| !seen.contains(&((*f).to_string(), (*n).to_string())))
        .map(|(f, n)| format!("{f}: {n}"))
        .collect();
    assert!(
        stale.is_empty(),
        "`UNDOCUMENTED_MODULE_ITEMS` names items that are now documented or gone. Drop these \
         entries so the list keeps shrinking:\n{}",
        stale.join("\n")
    );
}

/// The width doc comments in this crate wrap at, and the discriminator this check rests on.
///
/// A doc line that reaches the margin ended *because it wrapped*; a short one ended because its
/// author ended the paragraph. Both can close a sentence, and only the second is a paragraph break,
/// so the length is what tells one from the other. Measured rather than guessed: 283 adjacent pairs
/// in `src/` close a sentence on a full-width line and continue in the same paragraph, against 110
/// that closed it short. Without this bound the check would flag all 393 and be unusable.
const DOC_WRAP: usize = 96;

/// Sentence-ending abbreviations, which end in a period without ending a sentence.
const DOC_ABBREVIATIONS: &[&str] = &["e.g.", "i.e.", "etc.", "vs.", "cf."];

/// A doc comment's separator is not decoration: a block that lost its item merges into the next one
/// exactly here.
///
/// The first guard catches the *victim* — the item left with no prose. This one catches the
/// *merge*, and it reaches where the other cannot: a struct field, an enum variant, a second summary
/// line on the same function. Two of the forty-seven severed blocks lived below module level, and
/// nothing but this would see them come back.
///
/// What it asserts is that a paragraph break inside a doc block is written as one. A `///` line that
/// closes a sentence well short of the margin ([`DOC_WRAP`]) ended a paragraph, so a bare `///` has
/// to follow it before the next paragraph opens. That is already how the crate is written — 1751
/// separators against the 110 that were missing when this was added — so the rule records existing
/// practice rather than imposing a new one.
///
/// Markdown structure is exempt: list items and their indented continuations, and anything inside a
/// fenced block, where a blank line changes what renders rather than how it reads.
///
/// The bound leaves a gap it cannot close: a severed block whose last line happens to land within a
/// few characters of the margin reads as a wrapped line and passes. That is roughly one in
/// twenty-five, and the price of a check that is quiet on the other twenty-four.
#[test]
fn a_paragraph_break_inside_a_doc_comment_is_written_as_one() {
    let list_item = regex::Regex::new(r"^([*+-] |[0-9]+[.)] )").expect("the list pattern compiles");
    let mut offenders = Vec::new();
    for (path, text) in crate::testutil::crate_and_test_sources() {
        offenders.extend(unseparated_paragraphs(&text, &path, &list_item));
    }
    assert!(
        offenders.is_empty(),
        "a paragraph ends on each of these lines and the next one opens another, with no `///` \
         between them. If that is a new paragraph, separate it with a bare `///`. If the block \
         below it belongs to an item that moved, it is documenting the wrong thing now — put it \
         back rather than separating it:\n{}",
        offenders.join("\n")
    );
}

/// The lines of one source file, `text`, named for `path`, where a doc paragraph ends and the next
/// opens with no bare `///` between them, as
/// [`a_paragraph_break_inside_a_doc_comment_is_written_as_one`] describes.
///
/// A doc line is `///` followed by its text, with or without the space the crate writes: a
/// `///Text` line is text too: read as a separator, it would hide a merge. Only a bare `///`
/// separates, and `////` is a plain comment.
fn unseparated_paragraphs(text: &str, path: &str, list_item: &regex::Regex) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let body = |l: &str| -> Option<String> {
        let rest = l.trim_start().strip_prefix("///")?;
        if rest.starts_with('/') {
            return None;
        }
        Some(rest.strip_prefix(' ').unwrap_or(rest).to_string())
    };
    let mut fenced = false;
    let mut in_fence = Vec::with_capacity(lines.len());
    for line in &lines {
        if body(line).is_some_and(|b| b.starts_with("```")) {
            fenced = !fenced;
        }
        in_fence.push(fenced);
    }

    let mut offenders = Vec::new();
    for i in 0..lines.len().saturating_sub(1) {
        let (Some(cur), Some(next)) = (body(lines[i]), body(lines[i + 1])) else {
            continue;
        };
        if in_fence[i] || in_fence[i + 1] {
            continue;
        }
        if [&cur, &next]
            .iter()
            .any(|b| list_item.is_match(b) || b.starts_with(char::is_whitespace))
        {
            continue;
        }
        if !cur.ends_with(['.', '!', '?'])
            || DOC_ABBREVIATIONS.iter().any(|a| cur.ends_with(a))
            || lines[i].chars().count() >= DOC_WRAP
        {
            continue;
        }
        if next.starts_with(|c: char| c.is_uppercase() || "`[*".contains(c)) {
            offenders.push(format!("{path}:{}  {}", i + 1, cur));
        }
    }
    offenders
}

/// A doc line written without its space is still text, so a merge it opens is found; a bare `///`
/// is the separator, and `////` no doc line at all.
#[test]
fn a_doc_line_without_its_space_is_still_text() {
    let list_item = regex::Regex::new(r"^([*+-] |[0-9]+[.)] )").expect("the list pattern compiles");
    let text = [
        "/// A first paragraph.",
        "///A second one, merged.",
        "fn a() {}",
        "/// Kept apart.",
        "///",
        "/// By its separator.",
        "fn b() {}",
        "//// A plain comment.",
        "/// Documents c.",
        "fn c() {}",
    ]
    .join("\n");
    assert_eq!(
        unseparated_paragraphs(&text, "x.rs", &list_item),
        ["x.rs:1  A first paragraph."]
    );
}

/// Where a line offers a one-shot config blob that opens with a table header and goes on with a key
/// on the same line, `'[network] capture = "bodies"'`: the byte offset of each blob. Every flag that
/// takes a blob is matched, `--config` and the `SBX_CONFIG=` variable, quoted either way and with
/// the quote escaped, as a Rust literal writes it.
///
/// `typed` says the text is read as it stands, as a page of the guide is. A `\n` after the header is
/// then a backslash and a letter, which a shell hands over as they are between its quotes, and not
/// the line break a Rust literal makes of them.
///
/// TOML ends a table header at the line, so such a blob is refused at the launch with a parse error
/// on the key. Its dotted form (`'network.capture = "bodies"'`) says the same in one line.
fn one_line_table_blobs(text: &str, typed: bool) -> Vec<usize> {
    let gap: &[&str] = if typed {
        &[" ", "\t", "\\n"]
    } else {
        &[" ", "\t"]
    };
    let mut out = Vec::new();
    for flag in ["--config", "SBX_CONFIG="] {
        for (at, _) in text.match_indices(flag) {
            let rest = text[at + flag.len()..].trim_start_matches([' ', '\t']);
            let rest = rest.strip_prefix('\\').unwrap_or(rest);
            let Some(rest) = rest.strip_prefix(['\'', '"']) else {
                continue;
            };
            let Some(rest) = rest.strip_prefix('[') else {
                continue;
            };
            let name_len = rest
                .find(|c: char| !(c.is_ascii_lowercase() || c == '_' || c == '.'))
                .unwrap_or(rest.len());
            let rest = &rest[name_len..];
            if name_len > 0
                && rest
                    .strip_prefix(']')
                    .and_then(|r| gap.iter().find_map(|gap| r.strip_prefix(gap)))
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphabetic()))
            {
                out.push(at);
            }
        }
    }
    out
}

/// What a reader is told to type must run. Three messages sbx printed and four guide pages offered a
/// `--config` blob that opened the `[network]` table and set `capture` on the same line, which the
/// launch refuses with a TOML parse error, and the one-line form is the natural one to write next
/// to the ones already there.
#[test]
fn no_one_shot_blob_offered_to_a_reader_opens_a_table_on_its_own_line() {
    let mut found = Vec::new();
    let sources = crate::testutil::crate_sources()
        .into_iter()
        .filter_map(|path| Some((path.clone(), crate::testutil::read_listed(&path)?)));
    let pages = guide_pages().into_iter().map(|page| (page, true));
    for ((path, text), typed) in pages.chain(sources.map(|source| (source, false))) {
        for at in one_line_table_blobs(&text, typed) {
            let line = text[..at].lines().count().max(1);
            found.push(format!("{}:{line}", path.display()));
        }
    }
    assert!(
        found.is_empty(),
        "a blob opening a table header on one line is refused at the launch; write the key \
         dotted (`network.capture = …`) instead: {found:?}"
    );
}

/// Each spelling the guard reads, and what it leaves alone. Built with `format!` so this file does
/// not itself carry the shape the guard above sweeps for.
#[test]
fn a_one_line_table_blob_is_found_in_each_spelling() {
    let header = |table: &str| format!("[{table}]");
    for blob in [
        format!(
            "sbx run --config '{} capture = \"bodies\"'",
            header("network")
        ),
        format!("--config \"{} deny = []\"", header("fs")),
        format!("`--config \\'{} capture = 1\\'`", header("network")),
        format!("SBX_CONFIG='{} mode = \"ask\"'", header("proc")),
    ] {
        for typed in [false, true] {
            assert_eq!(one_line_table_blobs(&blob, typed).len(), 1, "{blob}");
        }
    }
    // Written out in a page, the line break is two characters the launch reads as they are.
    let escaped = format!("--config '{}\\ncapture = 1'", header("network"));
    assert_eq!(one_line_table_blobs(&escaped, true).len(), 1, "{escaped}");
    assert!(
        one_line_table_blobs(&escaped, false).is_empty(),
        "{escaped}"
    );
    for fine in [
        "sbx run --config 'network.capture = \"bodies\"'".to_string(),
        "--config @extra.toml".to_string(),
        format!("a `{} capture` key", header("network")),
    ] {
        for typed in [false, true] {
            assert!(one_line_table_blobs(&fine, typed).is_empty(), "{fine}");
        }
    }
}

//! What the guide sends its reader to: the files it has them import, the commands it has them run,
//! and the lists that say they are complete.

use std::collections::BTreeSet;
use std::path::Path;

use super::{guide, guide_pages};

/// The heading that says where the shipped profiles, bundles and egress groups come from.
const SHIPPED: &str = "#get-the-shipped-profiles";

/// The front page of the site, whose commands are its own.
fn front_page() -> String {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs-site/src/pages/index.tsx");
    std::fs::read_to_string(page).expect("the front page exists")
}

/// A page that has the reader import a file of `examples/` says where that file is.
///
/// An installed `sbx` is the binary alone, so the command fails on a path the reader never had. The
/// page links the heading that has them get a copy, or gives the `git clone` itself.
#[test]
fn a_page_that_imports_a_shipped_file_says_where_it_comes_from() {
    let import = regex::Regex::new(r"\bsbx (?:app|bundle|net groups) import \S*\bexamples/")
        .expect("compiles");
    let (with, without): (Vec<_>, Vec<_>) = guide_pages()
        .into_iter()
        .map(|(page, text)| (page.display().to_string(), text))
        .chain([("docs-site/src/pages/index.tsx".to_string(), front_page())])
        .filter(|(_, text)| import.is_match(text))
        .partition(|(_, text)| text.contains(SHIPPED) || text.contains("git clone"));
    assert!(with.iter().any(|(page, _)| page.ends_with(".tsx")));
    assert!(with.len() > 4, "the pages no longer import shipped files");
    let without: Vec<_> = without.iter().map(|(page, _)| page).collect();
    assert!(
        without.is_empty(),
        "these pages import a file of `examples/` without saying where it comes from; link \
         `apps/{SHIPPED}`: {without:#?}"
    );
    let home = std::fs::read_to_string(guide().join("apps/index.md")).expect("the page exists");
    assert!(home.contains("\n## Get the shipped profiles\n"));
}

/// A provider's recipe tells the refusal of sbx from the answer of the service.
///
/// Both may be a `403`, and a service answers `401` to a wrong key as to none, so a recipe that
/// reads the status alone has the reader look at the network for a key, or take a refusal of sbx
/// for a sign that the key arrived. The command shows the status its text goes by, the service's
/// own: `curl -i` would show the `200` that opens the tunnel first, before a refusal too.
#[test]
fn every_recipe_tells_the_refusal_of_sbx_from_the_services() {
    let recipes = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/secrets");
    let status = regex::Regex::new(r"`[2-4]\d\d`").expect("compiles");
    let mut read = 0;
    let mut offenders = Vec::new();
    for page in crate::testutil::files_under(&recipes, &["md"]) {
        let text = crate::testutil::read_listed(&page).expect("the recipe is read");
        let Some((_, verifying)) = text.split_once("## Verifying\n") else {
            continue;
        };
        read += 1;
        let words = verifying.split_whitespace().collect::<Vec<_>>().join(" ");
        // Read without its code marks (U+0060): written here with them, the sentence would be one
        // more command for the guard on the commands this crate names.
        let plain = words.replace('\u{60}', "");
        let told = plain.contains("sbx egress refused this request is sbx's own")
            && (words.contains("%{http_code}") || !status.is_match(&words));
        if !told || words.contains("and that the allowlist") {
            offenders.push(page.display().to_string());
        }
    }
    assert!(read > 40, "{read} recipe(s) read");
    assert!(offenders.is_empty(), "{offenders:#?}");
}

/// No page says that `sbx config` alone shows something: it prints its help, and `show` or `check`
/// is what answers.
#[test]
fn no_page_reads_an_answer_in_the_bare_config_command() {
    let bare = r"\[?`sbx config`(?:\]\([^)]*\))?";
    let said = regex::Regex::new(&format!(
        r"{bare}\s+(?:shows|names|prints|says|reports|states|lists)\b|\b(?:in|check|read)\s+{bare}"
    ))
    .expect("compiles");
    let found: Vec<String> = guide_pages()
        .iter()
        .flat_map(|(page, text)| {
            said.find_iter(text)
                .map(|m| format!("{}: {}", page.display(), m.as_str()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(found.is_empty(), "`sbx config` answers nothing: {found:#?}");
}

/// Every file that reads terminal sequences a program of the cage wrote is in the architecture
/// page's list of the code that reads what the cage writes.
///
/// That list is what a reader checks the trusted code against, and it says it goes module by module.
#[test]
fn every_reader_of_terminal_sequences_is_in_the_list_of_trusted_code() {
    let page =
        std::fs::read_to_string(guide().join("concepts/architecture.md")).expect("the page exists");
    let uses =
        regex::Regex::new(r"use crate::escapes::(?:\{[^}]*\bParser\b|Parser\b)").expect("compiles");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readers: Vec<String> = crate::testutil::crate_sources()
        .into_iter()
        .filter(|path| crate::testutil::read_listed(path).is_some_and(|text| uses.is_match(&text)))
        .map(|path| {
            path.strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string()
        })
        .collect();
    assert!(
        readers.len() > 1,
        "no file reads terminal sequences: {readers:?}"
    );
    for reader in &readers {
        let directory = reader
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        assert!(
            page.contains(&format!("`{reader}`")) || page.contains(&format!("`{directory}/`")),
            "{reader} reads what a program of the cage writes, and concepts/architecture.md does \
             not name it"
        );
    }
}

/// Every environment variable the code reads by a literal name is on the page that says it lists
/// them all.
///
/// A name the page may leave out is one a test makes up for itself: they start with `SBX_TEST_`.
#[test]
fn every_variable_the_code_reads_is_on_its_page() {
    let page = std::fs::read_to_string(guide().join("reference/environment-variables.md"))
        .expect("the page exists");
    let read =
        regex::Regex::new(r#"\benv::var(?:_os)?\(\s*"([A-Z][A-Z0-9_]*)"|\bset\("([A-Z_]+)"\)"#)
            .expect("compiles");
    let mut names = BTreeSet::new();
    for path in crate::testutil::crate_sources() {
        let Some(text) = crate::testutil::read_listed(&path) else {
            continue;
        };
        for found in read.captures_iter(&text) {
            let name = found
                .get(1)
                .or(found.get(2))
                .expect("one of the two matched");
            names.insert(name.as_str().to_string());
        }
    }
    assert!(names.len() > 15, "the reads are no longer found: {names:?}");
    let missing: Vec<&String> = names
        .iter()
        .filter(|name| !name.starts_with("SBX_TEST_"))
        .filter(|name| !page.contains(&format!("`{name}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "reference/environment-variables.md does not name these variables: {missing:?}"
    );
}

/// The reason a page quotes for a refused request is one sbx gives: a filter written after it finds
/// what it looks for.
#[test]
fn every_refusal_a_page_quotes_is_one_sbx_gives() {
    use crate::sandbox::reason_in_words;
    let word = r"([a-z0-9]+(?:-[a-z0-9]+)+(?::[a-z-]+)?)";
    // A line of a log, and a status with its reason.
    let quoted = regex::Regex::new(&format!(
        r"\b(?:deny|blocked)\b[^()\n]*\({word}\)|\b403\b[ `(]+{word}"
    ))
    .expect("compiles");
    let unknown = reason_in_words("no-such-reason");
    let (mut read, mut offenders) = (0, Vec::new());
    let guide = guide_pages()
        .into_iter()
        .map(|(page, text)| (page.display().to_string(), text));
    for (page, text) in guide.chain([("the front page".to_string(), front_page())]) {
        for quote in quoted.captures_iter(&text) {
            let reason = quote.get(1).or(quote.get(2)).expect("one of the two");
            read += 1;
            if reason_in_words(reason.as_str()) == unknown {
                offenders.push(format!("{page}: {}", reason.as_str()));
            }
        }
    }
    assert!(read > 8, "{read} refusal(s) read");
    assert!(
        offenders.is_empty(),
        "sbx gives none of these: {offenders:#?}"
    );
}

/// The front page sorts the fields as the page on trust does: what it says any project may set is
/// what that page says, and what it says waits for trust holds every field that page names there.
#[test]
fn the_front_page_sorts_the_fields_as_the_trust_page_does() {
    let bare = |field: &str| field.trim_matches(['[', ']']).to_string();
    let trust =
        std::fs::read_to_string(guide().join("concepts/trust.md")).expect("the page exists");
    let row = trust
        .lines()
        .find(|line| line.starts_with("| Fields |"))
        .expect("the page has its table of fields");
    let quoted = regex::Regex::new(r"`([^`]+)`").expect("compiles");
    let cells: Vec<BTreeSet<String>> = row
        .split('|')
        .skip(2)
        .map(|cell| quoted.captures_iter(cell).map(|c| bare(&c[1])).collect())
        .collect();

    let front = front_page();
    let panels = front
        .split_once("const FIELD_PANELS")
        .and_then(|(_, rest)| rest.split_once("\n];"))
        .expect("the front page has its panels of fields")
        .0;
    let (any, trusted) = panels
        .split_once("gated: true")
        .expect("one panel waits for trust");
    let lists = regex::Regex::new(r"(?s)fields: \[(.*?)\n?\s*\],").expect("compiles");
    let literal = regex::Regex::new(r"'([^']+)'").expect("compiles");
    let fields = |panel: &str| -> BTreeSet<String> {
        lists
            .captures_iter(panel)
            .flat_map(|list| {
                literal
                    .captures_iter(&list[1])
                    .map(|c| bare(&c[1]))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let ungated: BTreeSet<String> = cells[0].union(&cells[1]).cloned().collect();
    assert_eq!(fields(any), ungated, "what any project may set");
    let named = fields(trusted);
    let missing: Vec<&String> = cells[2]
        .iter()
        .filter(|field| !named.contains(*field))
        .collect();
    assert!(missing.is_empty(), "the front page leaves out {missing:?}");
}

//! What the guide sends its reader to: the files it has them import, the commands it has them run,
//! and the lists that say they are complete.

use std::collections::BTreeSet;
use std::path::Path;

use super::guide;

/// The front page of the site, whose commands are its own.
fn front_page() -> String {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs-site/src/pages/index.tsx");
    std::fs::read_to_string(page).expect("the front page exists")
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
        let told = words.contains("`sbx egress refused this request` is sbx's own")
            && (words.contains("%{http_code}") || !status.is_match(&words));
        if !told || words.contains("and that the allowlist") {
            offenders.push(page.display().to_string());
        }
    }
    assert!(read > 40, "{read} recipe(s) read");
    assert!(offenders.is_empty(), "{offenders:#?}");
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

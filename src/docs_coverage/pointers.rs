//! What the guide sends its reader to: the files it has them import, the commands it has them run,
//! and the lists that say they are complete.

use std::path::Path;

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

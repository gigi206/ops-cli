//! Tests that every release carries the software bill of materials (SBOM) of the binary it carries,
//! and that the SBOM names what a first launch fetches.
//!
//! The SBOM is written and checked by `.github/actions/build-static-sbx`, which stops the build on a
//! component it leaves out. Two things are outside what that check can see. It writes a file, and
//! three workflows each decide in three places which files travel: one that forgot the SBOM would
//! publish the binary alone, on a green run. And it reads what is in the binary, where the base of a
//! cage is not: the SBOM lists that base from a table of its own.

use std::collections::BTreeSet;

use crate::testutil::production_half;

/// The contents of `relative`, a file of the repository.
fn read(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{relative} is readable: {e}"))
}

/// How many times `text` names the file `<asset><extension>` for each way a workflow writes an
/// asset, the matrix expression and the two published names.
fn named(text: &str, extension: &str) -> Vec<usize> {
    [
        "${{ matrix.asset }}",
        "sbx-linux-x86_64",
        "sbx-linux-aarch64",
    ]
    .iter()
    .map(|asset| text.matches(&format!("{asset}{extension}")).count())
    .collect()
}

/// Each publishing workflow hands the SBOM over wherever it hands the checksum over: in the upload
/// of a build, in the list of files a release must have, and in the release itself.
#[test]
fn every_release_carries_the_sbom_beside_the_checksum() {
    for workflow in ["release", "nightly", "latest"] {
        let relative = format!(".github/workflows/{workflow}.yml");
        let text = read(&relative);
        let checksums = named(&text, ".sha256");
        assert_eq!(
            checksums,
            [1, 2, 2],
            "{relative} no longer names the checksums where this test reads them"
        );
        assert_eq!(
            named(&text, ".cdx.json"),
            checksums,
            "{relative} hands over a checksum in a place where it leaves the SBOM out"
        );
    }
}

/// The strings `text` writes between `open` and the next double quote.
fn quoted_after<'a>(text: &'a str, open: &str) -> Vec<&'a str> {
    text.split(open)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

/// The part of `text` from the line holding `start` to the next line that is `end` alone.
fn block<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` is no longer written"));
    let rest = &text[from..];
    &rest[..rest.find(&format!("\n{end}\n")).expect("the block closes")]
}

/// The packages the SBOM says a first launch fetches are the ones the base of a cage is made of.
#[test]
fn the_sbom_names_what_a_first_launch_fetches() {
    let source = read("src/sandbox/fhs.rs");
    let source = production_half(&source);
    // An output of a package (`glibc.bin`) is the package; `stdenv.cc.cc.lib` is a path to one.
    let package = |attr: &str| {
        attr.strip_suffix(".out")
            .or_else(|| attr.strip_suffix(".bin"))
            .unwrap_or(attr)
            .to_string()
    };
    let mut fetched: BTreeSet<String> = quoted_after(&source, "realise(\"")
        .into_iter()
        .map(package)
        .collect();
    let tools = quoted_after(block(&source, "const BASE_TOOLS", "];"), "    (\"");
    assert!(
        fetched.len() >= 9 && tools.len() >= 10,
        "the base is no longer written where this test reads it: {fetched:?}, {tools:?}"
    );
    fetched.extend(tools.into_iter().map(package));
    // Neither goes through `realise`: the archive is built for the host's own languages, and `mise`
    // has a lock of its own.
    for (call, name) in [
        ("provision_locale_archive(", "glibcLocales"),
        ("provision_engine(", "mise"),
    ] {
        assert!(source.contains(call), "`{call}` is no longer called");
        fetched.insert(name.to_string());
    }

    let script = read(".github/actions/build-static-sbx/sbom.py");
    let listed: BTreeSet<String> = quoted_after(
        block(&script, "FETCHED_ON_FIRST_LAUNCH = [", "]"),
        "\n    \"",
    )
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        listed, fetched,
        "FETCHED_ON_FIRST_LAUNCH in sbom.py (left) is not what `src/sandbox/fhs.rs` fetches (right)"
    );
}

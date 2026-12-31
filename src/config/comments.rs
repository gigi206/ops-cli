//! Where the comments of a config file stand once a key or a table is added to it.
//!
//! `toml_edit` hangs a comment on what follows it: those a file opens with on its first key or
//! header, those it ends with on the document. So a key or a table added at either end, or between
//! two tables, is written between a comment and what it was written under. The licence a file opens
//! with is no longer its first line, and a setting kept in reserve under `[env]`, as `# B = "2"`,
//! stands under the `[network]` that was added, where taking its `#` off sets another key.
//!
//! What was added is moved below such comments in the text the document gives, so that the values,
//! and the words of every comment, are the ones it gives.

use std::ops::Range;

use toml_edit::{Document, DocumentMut, Item, RawString, Table};

/// The text of `doc`, each key and each table added to it since it was read standing below the
/// comments that were written under what comes before it.
///
/// It is the document's own text where no comment is in the way, and wherever moving one would give
/// a file that says anything else.
pub(crate) fn rendered(doc: &DocumentMut) -> String {
    let text = doc.to_string();
    let moved = below_comments(doc, &text);
    agreeing(moved, text)
}

/// `moved` where it says what `text` does, and `text` otherwise.
fn agreeing(moved: Option<String>, text: String) -> String {
    match moved {
        Some(moved) if says_the_same(&moved, &text) => moved,
        _ => text,
    }
}

/// How much of `above`, what stands before a key, a blank line sets apart from it. The spaces the
/// key is indented by end it, and are no line.
pub(super) fn set_apart(above: &str) -> usize {
    let mut apart = 0;
    let mut end = 0;
    for line in above.split_inclusive('\n') {
        end += line.len();
        if line.ends_with('\n') && line.trim().is_empty() {
            apart = end;
        }
    }
    apart
}

/// How much of `above`, what stands between two tables, touches the first of them: its lines up to
/// a blank one, or none when no blank line parts them from the second.
fn touching(above: &str) -> usize {
    let mut end = 0;
    for line in above.split_inclusive('\n') {
        if line.trim().is_empty() {
            return end;
        }
        end += line.len();
    }
    0
}

/// What a file is made of, in the order it is written: the keys it opens with, then each table that
/// has a header.
struct Block {
    /// Where what stands before it is, the comments above it.
    above: Range<usize>,
    /// Whether it was added to the document since that was read.
    added: bool,
}

impl Block {
    /// The block whose first key or header, written at `at`, has `prefix` before it.
    fn at(prefix: Option<&RawString>, at: Range<usize>, added: bool) -> Self {
        let above = prefix.and_then(RawString::span);
        Block {
            above: above.unwrap_or(at.start..at.start),
            added,
        }
    }
}

/// `text`, which `doc` renders as, with each run of blocks added to it below the comments that
/// belong to what comes before. `None` when nothing was added.
fn below_comments(doc: &DocumentMut, text: &str) -> Option<String> {
    let read = Document::parse(text).ok()?;
    let mut blocks = Vec::from_iter(first_key(doc, &read));
    headers(doc, &read, &mut blocks);
    blocks.sort_by_key(|block| block.above.start);
    if !blocks.iter().any(|block| block.added) {
        return None;
    }
    let end = read.trailing().span().unwrap_or(text.len()..text.len());

    let mut moved = String::with_capacity(text.len() + 2);
    let mut copied = 0;
    let mut at = 0;
    while at < blocks.len() {
        let run = blocks[at..].iter().take_while(|block| block.added).count();
        if run == 0 {
            at += 1;
            continue;
        }
        let next = blocks.get(at + run);
        let gap = next.map_or(end.clone(), |next| next.above.clone());
        let above = text.get(gap.clone())?;
        // Nothing comes after the comments that end a file, and nothing before those that open it,
        // which speak of the file once a blank line sets them apart. Between two tables, only what
        // touches the first one is known to be about it.
        let stays = match (next, at) {
            (None, _) => above.len(),
            (Some(_), 0) => set_apart(above),
            (Some(_), _) => touching(above),
        };
        let (stays, rest) = above.split_at(stays);
        if stays.contains('#') {
            let first = blocks[at].above.start;
            moved.push_str(text.get(copied..first)?);
            moved.push_str(stays);
            if set_apart(stays) < stays.len() {
                moved.push_str(if stays.ends_with('\n') { "\n" } else { "\n\n" });
            }
            moved.push_str(text.get(first..gap.start)?.trim_start_matches('\n'));
            if next.is_some() && !rest.starts_with('\n') {
                moved.push('\n');
            }
            copied = gap.start + stays.len();
        }
        at += run;
    }
    moved.push_str(text.get(copied..)?);
    Some(moved)
}

/// The keys `read` holds before any header, as a block: added when the first of them was, one added
/// to others being written after them. `doc` is the document `read` is the text of.
fn first_key(doc: &Table, read: &Table) -> Option<Block> {
    let keys = read
        .iter()
        .filter_map(|(name, item)| match (item, doc.get(name)?) {
            (Item::Value(_), _) => {
                let key = read.key(name)?;
                // A key read from a file has something before it, be it nothing; one added has none.
                let added = doc.key(name)?.leaf_decor().prefix().is_none();
                Some(Block::at(key.leaf_decor().prefix(), key.span()?, added))
            }
            (Item::Table(item), Item::Table(held)) if item.is_dotted() => first_key(held, item),
            _ => None,
        });
    keys.min_by_key(|block| block.above.start)
}

/// The tables that have a header under `read`, whose document is `doc`, each one a block.
fn headers(doc: &Table, read: &Table, blocks: &mut Vec<Block>) {
    let mut each = |held: &Table, item: &Table| {
        if !item.is_implicit() && !item.is_dotted() {
            let prefix = item.decor().prefix();
            // Only a table read from a file has a place in it.
            let added = held.position().is_none();
            blocks.extend(item.span().map(|at| Block::at(prefix, at, added)));
        }
        headers(held, item, blocks);
    };
    for (name, item) in read.iter() {
        match (doc.get(name), item) {
            (Some(Item::Table(held)), Item::Table(item)) => each(held, item),
            (Some(Item::ArrayOfTables(held)), Item::ArrayOfTables(items)) => {
                held.iter()
                    .zip(items.iter())
                    .for_each(|(held, item)| each(held, item));
            }
            _ => {}
        }
    }
}

/// Whether two texts hold the same values and the same lines, in whatever order: the one a file is
/// approved and launched by, the other nobody wrote again.
fn says_the_same(one: &str, other: &str) -> bool {
    fn lines(text: &str) -> Vec<&str> {
        let written = text.lines().filter(|line| !line.trim().is_empty());
        let mut lines = Vec::from_iter(written);
        lines.sort_unstable();
        lines
    }
    let values = |text: &str| text.parse::<toml::Table>().ok();
    values(one) == values(other) && lines(one) == lines(other)
}

#[cfg(test)]
mod tests {
    use super::super::manage::{self, EgressList, FsList, Inherited, ProcList};
    use super::*;
    use crate::proc_policy::ProcPolicy;
    use std::path::Path;

    /// An edit a verb makes to the config file at a path.
    type Edit = fn(&Path);

    fn set_nixpkgs(path: &Path) {
        manage::set(path, "nixpkgs", "nixos-unstable").expect("the key is written");
    }

    fn give_an_app_dbus(path: &Path) {
        manage::set(path, "app.x.dbus", "true").expect("the key is written");
    }

    fn allow_a_host(path: &Path) {
        let (list, inherited) = (EgressList::Allow, Inherited::Nothing);
        manage::add_egress_rule(path, None, list, "a.test", inherited)
            .expect("the rule is written");
    }

    fn allow_a_host_to_an_app(path: &Path) {
        let (list, inherited) = (EgressList::Allow, Inherited::Nothing);
        let written = manage::add_egress_rule(path, Some("x"), list, "a.test", inherited);
        written.expect("the rule is written");
    }

    fn deny_a_program(path: &Path) {
        let below = ProcPolicy::default();
        let written = manage::add_proc_rule(path, None, ProcList::Deny, "curl", &below);
        written.expect("the rule is written");
    }

    fn mask_a_file(path: &Path) {
        manage::add_fs_mask(path, None, FsList::Deny, ".env").expect("the mask is written");
    }

    fn list_a_release(path: &Path) {
        manage::add(path, "accepts_fresh_releases", "jq").expect("the entry is written");
    }

    /// What the file at `path` holds once `edit` is made to `before`.
    fn edited(path: &Path, before: &str, edit: Edit) -> String {
        std::fs::write(path, before).unwrap();
        edit(path);
        std::fs::read_to_string(path).unwrap()
    }

    /// What is added to a file goes below the comments written under what comes before it, whichever
    /// verb adds it: the file, a table, the keys it opens with. Taking it out again gives the file
    /// back as it was.
    #[test]
    fn what_is_added_goes_below_the_comments_of_what_comes_before() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        const HOST: &str = "[network]\nmode = \"deny\"\nallow = [\"a.test\"]\n";
        // (what the file holds, the edit, what it holds then, the key that takes it out)
        let cases: &[(&str, Edit, String, &str)] = &[
            // The comment a file opens with, apart from its first header.
            (
                "# Mine.\n\n[network]\nmode = \"deny\"\n",
                set_nixpkgs,
                "# Mine.\n\nnixpkgs = \"nixos-unstable\"\n\n[network]\nmode = \"deny\"\n".into(),
                "nixpkgs",
            ),
            (
                "# Mine.\n\n# What it reaches.\n[network]\nmode = \"deny\"\n",
                list_a_release,
                "# Mine.\n\naccepts_fresh_releases = [\"jq\"]\n\n# What it reaches.\n[network]\n\
                 mode = \"deny\"\n"
                    .into(),
                "accepts_fresh_releases",
            ),
            // Nothing but comments.
            (
                "# Mine.\n",
                set_nixpkgs,
                "# Mine.\n\nnixpkgs = \"nixos-unstable\"\n".into(),
                "nixpkgs",
            ),
            (
                "# Mine.\n",
                allow_a_host,
                format!("# Mine.\n\n{HOST}"),
                "network",
            ),
            // The comments a file ends with.
            (
                "[env]\nA = \"1\"\n# B = \"2\"\n",
                allow_a_host,
                format!("[env]\nA = \"1\"\n# B = \"2\"\n\n{HOST}"),
                "network",
            ),
            (
                "[env]\nA = \"1\"\n\n# B = \"2\"\n",
                deny_a_program,
                "[env]\nA = \"1\"\n\n# B = \"2\"\n\n[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n".into(),
                "proc",
            ),
            (
                "fs.deny = [\".env\"]\n# timezone = \"UTC\"\n",
                deny_a_program,
                "fs.deny = [\".env\"]\n# timezone = \"UTC\"\n\n[proc]\nmode = \"enforce\"\ndeny = [\"curl\"]\n".into(),
                "proc",
            ),
            (
                "nixpkgs = \"nixos-unstable\"\n# timezone = \"UTC\"\n",
                mask_a_file,
                "nixpkgs = \"nixos-unstable\"\n# timezone = \"UTC\"\n\n[fs]\ndeny = [\".env\"]\n"
                    .into(),
                "fs",
            ),
            // Those that touch a table another follows.
            (
                "[app.x]\ncmd = [\"true\"]\n# gpu = true\n\n[env]\nA = \"1\"\n",
                allow_a_host_to_an_app,
                "[app.x]\ncmd = [\"true\"]\n# gpu = true\n\n[app.x.network]\nmode = \"deny\"\n\
                 allow = [\"a.test\"]\n\n[env]\nA = \"1\"\n"
                    .into(),
                "app.x.network",
            ),
            // The same, where the tables of one key are not written together.
            (
                "[app.x]\ndbus = true\n\n[env]\nA = \"1\"\n# B = \"2\"\n\n[app.y]\ndbus = true\n",
                allow_a_host,
                format!(
                    "[app.x]\ndbus = true\n\n[env]\nA = \"1\"\n# B = \"2\"\n\n{HOST}\n[app.y]\n\
                     dbus = true\n"
                ),
                "network",
            ),
        ];
        for (before, edit, after, added) in cases {
            assert_eq!(edited(&path, before, *edit), *after, "{before}");
            assert!(
                manage::unset(&path, added)
                    .expect("it is taken out")
                    .outcome
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), *before, "{after}");
        }
    }

    /// A comment that stands with what follows it, or that nothing says is about what comes before,
    /// stays above what follows: a title over a table, a comment touching a header.
    #[test]
    fn a_comment_about_what_follows_stays_with_it() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        const APP: &str = "[app.x]\ncmd = [\"true\"]\n";
        const HOST: &str = "\n[app.x.network]\nmode = \"deny\"\nallow = [\"a.test\"]\n";
        for rest in [
            "\n# What every cage gets.\n\n[env]\nA = \"1\"\n",
            "\n# What every cage gets.\n[env]\nA = \"1\"\n",
            "# What every cage gets.\n[env]\nA = \"1\"\n",
            "\n[env]\nA = \"1\"\n",
        ] {
            let after = edited(&path, &format!("{APP}{rest}"), allow_a_host_to_an_app);
            assert_eq!(after, format!("{APP}{HOST}{rest}"));
        }
        for keys in ["fs.deny = [\".env\"]", "gpu = true"] {
            let rest = "\n# What it reaches.\n\n[app.x.network]\nmode = \"deny\"\n";
            let after = edited(&path, &format!("{keys}\n{rest}"), give_an_app_dbus);
            assert_eq!(after, format!("{keys}\n\n[app.x]\ndbus = true\n{rest}"));
        }
        let after = edited(&path, "# About it.\n[env]\nA = \"1\"\n", set_nixpkgs);
        let written = "nixpkgs = \"nixos-unstable\"\n# About it.\n[env]\nA = \"1\"\n";
        assert_eq!(after, written);
    }

    /// The first key of a table that had none gives it a header, over those of the tables it holds:
    /// it goes below the comment the file opens with.
    #[test]
    fn a_header_given_to_the_first_table_goes_below_the_comment_a_file_opens_with() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        let before = "# Mine.\n\n[app.x.network]\nmode = \"deny\"\n";
        assert_eq!(
            edited(&path, before, give_an_app_dbus),
            "# Mine.\n\n[app.x]\ndbus = true\n\n[app.x.network]\nmode = \"deny\"\n"
        );
    }

    /// A posture written as a word becomes a table at the end of the file: the comments that stood
    /// under it stay among the file's keys, and its own goes with it.
    #[test]
    fn a_posture_that_becomes_a_table_goes_below_the_comments_that_ended_the_file() {
        let tmp = crate::testutil::TmpDir::new();
        let path = tmp.join(".sbx.toml");
        let before = "# What it reaches.\nnetwork = \"deny\"\n# gpu = true\n";
        assert_eq!(
            edited(&path, before, allow_a_host),
            "# gpu = true\n\n# What it reaches.\n[network]\nmode = \"deny\"\nallow = [\"a.test\"]\n"
        );
    }

    /// Several additions made at once, as a form does, each go below the comments they would cut.
    #[test]
    fn several_additions_each_go_below_the_comments_they_would_cut() {
        let before = "[app.x]\ncmd = [\"a\"]\n# gpu = true\n\n[env]\nA = \"1\"\n# B = \"2\"";
        let mut doc: DocumentMut = before.parse().unwrap();
        let mut table = Table::new();
        table.insert("mode", toml_edit::value("deny"));
        doc["app"]["x"]["proc"] = Item::Table(table.clone());
        doc["app"]["x"]["network"] = Item::Table(table.clone());
        doc["proc"] = Item::Table(table.clone());
        doc["network"] = Item::Table(table);
        assert_eq!(
            rendered(&doc),
            "[app.x]\ncmd = [\"a\"]\n# gpu = true\n\n[app.x.proc]\nmode = \"deny\"\n\n\
             [app.x.network]\nmode = \"deny\"\n\n[env]\nA = \"1\"\n# B = \"2\"\n\n\
             [proc]\nmode = \"deny\"\n\n[network]\nmode = \"deny\"\n"
        );
    }

    /// A document nothing was added to is written as it stands, and so is one to which nothing was
    /// added where a comment is.
    #[test]
    fn a_document_with_no_comment_in_the_way_is_written_as_it_stands() {
        for text in [
            "",
            "# Mine.\n\n[env]\nA = \"1\"\n\n\n# B = \"2\"\n",
            "# Mine.\na = 1\n\n[[b]]\n# c\n\n[[b]]\nc = 1\n# d",
        ] {
            let mut doc: DocumentMut = text.parse().unwrap();
            assert_eq!(rendered(&doc), text);
            doc.remove("env");
            assert_eq!(rendered(&doc), doc.to_string());
        }
        let mut doc: DocumentMut = "a = 1\n\n[env]\nA = \"1\"\n".parse().unwrap();
        doc["b"] = toml_edit::value(2);
        doc["env"]["B"] = toml_edit::value("2");
        doc["fs"] = Item::Table(Table::new());
        assert_eq!(rendered(&doc), doc.to_string());
    }

    /// A text is taken for another only when it holds the same values and the same comments.
    #[test]
    fn a_text_that_says_anything_else_is_told_apart() {
        let text = "# One.\na = 1\n\n[b]\n# Two.\nc = 2\n";
        assert!(says_the_same("a = 1\n# One.\n[b]\nc = 2\n\n# Two.\n", text));
        for other in [
            "# One.\na = 1\n\n[b]\nc = 2\n",
            "# One.\na = 1\n\n[b]\n# Two.\n# Two.\nc = 2\n",
            "# One.\n[b]\n# Two.\na = 1\nc = 2\n",
            "# One.\na = 1\n\n[b\n# Two.\nc = 2\n",
        ] {
            assert!(!says_the_same(other, text), "{other}");
        }
        // The same lines in an order that is no file.
        assert!(!says_the_same("1,\na = [\n]\n", "a = [\n1,\n]\n"));

        let taken = |moved: &str| agreeing(Some(moved.to_string()), text.to_string());
        assert_eq!(taken("a = 1\n"), text);
        let moved = "a = 1\n# One.\n[b]\nc = 2\n# Two.\n";
        assert_eq!(taken(moved), moved);
    }
}

//! What a forced import changes: the file it replaced against the one it wrote, setting by setting,
//! as the warning of the import says it.

use super::ReplacedFile;
use crate::config::schema::shown_key;
use crate::diag;
use std::collections::{BTreeMap, HashMap};

/// The warning of an import that replaced a file whose bytes were others: what the new one no longer
/// declares, what it declares on top, the lists it orders otherwise, and where the previous one is.
/// `noun` is what the sentence calls the file: a `profile`, a `bundle`, an `egress group`.
///
/// Both sides are said, since the gaining one is the one that widens what an app may reach, and only
/// two files that declare the same are said to differ in their layout. A few settings of each side
/// are named in full, to recognize one's own edit by; past that the count stands in, the previous
/// file being the better place to read the rest.
pub(super) fn warning(noun: &str, name: &str, replaced: &ReplacedFile, incoming: &[u8]) -> String {
    let previous = String::from_utf8_lossy(&replaced.previous);
    let kept = diag::visible_path(&replaced.kept);
    match Changes::between(&previous, &String::from_utf8_lossy(incoming)) {
        None => format!(
            "replaced {noun} `{name}`: the new one differs only in comments or layout — the \
             previous one is kept at {kept}"
        ),
        Some(changes) => format!(
            "replaced {noun} `{name}`: the new one {} — the previous one is kept at {kept}, so a \
             per-machine entry can be read back from there",
            changes.told()
        ),
    }
}

/// What tells two files apart.
struct Changes {
    /// What an entry of the two sides below is: a `setting`, or a `line` of a file that is not TOML.
    unit: &'static str,
    dropped: Vec<String>,
    added: Vec<String>,
    /// The lists whose entries, those both files hold, are not in the same order: a command, or the
    /// order a credential's sources are tried in, is another one then.
    reordered: Vec<String>,
}

impl Changes {
    /// What tells `previous` from `incoming`, or `None` when they declare the same.
    ///
    /// The file replaced may have been edited by hand into one no TOML reader takes. It is then
    /// compared line by line, and never found to declare the same.
    fn between(previous: &str, incoming: &str) -> Option<Self> {
        let read = |text: &str| text.parse::<toml::Table>().ok();
        let (unit, was, now) = match (read(previous), read(incoming)) {
            (Some(was), Some(now)) if was == now => return None,
            (Some(was), Some(now)) => ("setting", Declared::by(&was), Declared::by(&now)),
            _ => ("line", Declared::lines(previous), Declared::lines(incoming)),
        };
        let kept_order = |path: &String, list: &[String]| {
            let other = now.lists.get(path).map_or(&[][..], Vec::as_slice);
            split(list, other).0 == split(other, list).0
        };
        Some(Changes {
            unit,
            dropped: split(&was.settings, &now.settings).1,
            added: split(&now.settings, &was.settings).1,
            reordered: (was.lists.iter())
                .filter(|(path, list)| !kept_order(path, list))
                .map(|(path, _)| path.clone())
                .collect(),
        })
    }

    /// The changes as the end of a sentence about the new file.
    fn told(&self) -> String {
        let count = |n: usize| format!("{n} {}{}", self.unit, if n == 1 { "" } else { "s" });
        let mut parts = Vec::new();
        if let n @ 1.. = self.dropped.len() {
            let named = named(&self.dropped);
            parts.push(format!("no longer declares {} ({named})", count(n)));
        }
        if let n @ 1.. = self.added.len() {
            let (count, named) = (count(n), named(&self.added));
            parts.push(format!(
                "declares {count} the previous one did not ({named})"
            ));
        }
        if !self.reordered.is_empty() {
            let named = named(&self.reordered);
            parts.push(format!("holds the entries of {named} in another order"));
        }
        if parts.is_empty() {
            return format!("cannot be compared with it {0} by {0}", self.unit);
        }
        parts.join(", and ")
    }
}

/// The first few of `entries`, and how many more there are.
fn named(entries: &[String]) -> String {
    const NAMED: usize = 3;
    let mut named: Vec<String> = entries.iter().map(|entry| format!("`{entry}`")).collect();
    let rest = named.len().saturating_sub(NAMED);
    named.truncate(NAMED);
    let more = if rest > 0 {
        format!(" and {rest} more")
    } else {
        String::new()
    };
    format!("{}{more}", named.join(", "))
}

/// What one file declares, each entry on one line.
#[derive(Default)]
struct Declared {
    /// `<key> = <value>` for each setting, `<key>: <entry>` for each entry of a list: one that moved
    /// from a list to another is a change to both.
    settings: Vec<String>,
    /// The entries of each list by the key that holds it, in the order they are written.
    lists: BTreeMap<String, Vec<String>>,
}

impl Declared {
    /// What `table` declares.
    fn by(table: &toml::Table) -> Self {
        let mut declared = Declared::default();
        declared.gather(table, "");
        declared
    }

    /// Add what `table`, found under the key `at`, declares.
    fn gather(&mut self, table: &toml::Table, at: &str) {
        for (key, value) in table {
            let path = match at {
                "" => shown_key(key),
                at => format!("{at}.{}", shown_key(key)),
            };
            match value {
                toml::Value::Table(table) if !table.is_empty() => self.gather(table, &path),
                toml::Value::Array(list) if !list.is_empty() => {
                    let entries: Vec<String> = list.iter().map(spelled).collect();
                    let named = entries.iter().map(|entry| format!("{path}: {entry}"));
                    self.settings.extend(named);
                    self.lists.insert(path, entries);
                }
                value => self.settings.push(format!("{path} = {}", spelled(value))),
            }
        }
    }

    /// The lines of `text`, those that are blank or a comment left out.
    fn lines(text: &str) -> Self {
        let lines = text.lines().map(str::trim);
        Declared {
            settings: lines
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(diag::visible)
                .collect(),
            ..Declared::default()
        }
    }
}

/// `value` as TOML spells it, on one line whatever it holds.
fn spelled(value: &toml::Value) -> String {
    diag::visible(&value.to_string())
}

/// The entries of `one` that `other` holds too, each matched once, then those it does not hold.
fn split(one: &[String], other: &[String]) -> (Vec<String>, Vec<String>) {
    let mut left: HashMap<&str, usize> = HashMap::new();
    for entry in other {
        *left.entry(entry).or_default() += 1;
    }
    one.iter()
        .cloned()
        .partition(|entry| match left.get_mut(entry.as_str()) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The warning of an import of `incoming` over `previous`, without what every one ends on.
    fn said(previous: &str, incoming: &str) -> String {
        let replaced = ReplacedFile {
            previous: previous.as_bytes().to_vec(),
            kept: PathBuf::from("/c/demo.toml.replaced"),
        };
        let whole = warning("bundle", "demo", &replaced, incoming.as_bytes());
        let (said, back) = whole.split_once(" — ").expect("both halves");
        assert!(
            back.starts_with("the previous one is kept at /c/demo.toml.replaced"),
            "{whole}"
        );
        let said = said.strip_prefix("replaced bundle `demo`: the new one ");
        said.expect("the sentence is about the new one").to_string()
    }

    const LAYOUT: &str = "differs only in comments or layout";

    /// An entry that goes from one list to another is lost by the one and gained by the other,
    /// though its own line stays as it was.
    #[test]
    fn an_entry_moved_to_another_list_is_named_on_both_sides() {
        let lists = |mute: &str, allow: &str| format!("mute = [\n{mute}]\nallow = [\n{allow}]\n");
        assert_eq!(
            said(
                &lists("  \"a.test\",\n  \"b.test\",\n", "  \"c.test\",\n"),
                &lists("  \"a.test\",\n", "  \"b.test\",\n  \"c.test\",\n"),
            ),
            "no longer declares 1 setting (`mute: \"b.test\"`), and declares 1 setting the previous \
             one did not (`allow: \"b.test\"`)"
        );
        // So is a setting that goes from one table to another.
        assert_eq!(
            said(
                "[limits]\nmemory_max = \"1G\"\n",
                "memory_max = \"1G\"\n[limits]\n"
            ),
            "no longer declares 1 setting (`limits.memory_max = \"1G\"`), and declares 2 settings \
             the previous one did not (`limits = {}`, `memory_max = \"1G\"`)"
        );
    }

    /// Comments, indentation, the order of the keys and the shape of a list or a table declare
    /// nothing.
    #[test]
    fn what_declares_nothing_is_layout() {
        let previous =
            "# old\ncmd = \"demo\"\n[network]\nmode = \"deny\"\nallow = [\"a\", \"b\"]\n";
        for reworded in [
            "# new\ncmd = \"demo\"\n[network]\n  mode = \"deny\"\n  allow = [\n    \"a\",\n    \"b\",\n  ]\n",
            "network = { allow = [\"a\", \"b\"], mode = \"deny\" }\ncmd = 'demo'\n",
        ] {
            assert_eq!(said(previous, reworded), LAYOUT, "{reworded}");
        }
    }

    /// The order of a list is part of what it says, whatever else of it changed: a command is one.
    #[test]
    fn a_list_in_another_order_is_not_layout() {
        for (previous, incoming, told) in [
            (
                "cmd = [\"a\", \"b\"]\nx.y = [1, 2]\n",
                "cmd = [\"b\", \"a\"]\nx.y = [2, 1]\n",
                "holds the entries of `cmd`, `x.y` in another order",
            ),
            (
                "cmd = [\"a\", \"b\", \"c\"]\n",
                "cmd = [\"c\", \"a\"]\n",
                "no longer declares 1 setting (`cmd: \"b\"`), and holds the entries of `cmd` in \
                 another order",
            ),
            (
                "cmd = [\"a\", \"b\"]\n",
                "cmd = [\"a\", \"c\", \"b\"]\n",
                "declares 1 setting the previous one did not (`cmd: \"c\"`)",
            ),
            (
                "cmd = [\"a\", \"a\"]\n",
                "cmd = [\"a\"]\n",
                "no longer declares 1 setting (`cmd: \"a\"`)",
            ),
        ] {
            assert_eq!(said(previous, incoming), told, "{previous} -> {incoming}");
        }
    }

    /// The first few of each side are named, and the rest counted.
    #[test]
    fn a_few_settings_are_named_and_the_rest_counted() {
        let many: String = (0..5).map(|i| format!("k{i} = {i}\n")).collect();
        assert_eq!(
            said(&many, ""),
            "no longer declares 5 settings (`k0 = 0`, `k1 = 1`, `k2 = 2` and 2 more)"
        );
        assert_eq!(
            said("", "a = 1\nb = 2\nc = 3\n"),
            "declares 3 settings the previous one did not (`a = 1`, `b = 2`, `c = 3`)"
        );
        assert_eq!(
            said("", "allow = []\n"),
            "declares 1 setting the previous one did not (`allow = []`)"
        );
    }

    /// A file edited by hand into one that is not TOML is compared by its lines, and is never said
    /// to declare what the new one does.
    #[test]
    fn a_previous_file_that_does_not_read_is_compared_line_by_line() {
        assert_eq!(
            said("# mine\na = 1\nb =\n\n", "a = 1\nc = 3\n"),
            "no longer declares 1 line (`b =`), and declares 1 line the previous one did not \
             (`c = 3`)"
        );
        assert_eq!(
            said("[t]\na = 1\n[t]\n", "[t]\na = 1\n"),
            "no longer declares 1 line (`[t]`)"
        );
        // The same lines, which only the new one's order makes TOML.
        assert_eq!(
            said("a = 1\na = 1\n[t]\n", "a = 1\n[t]\na = 1\n"),
            "cannot be compared with it line by line"
        );
    }

    /// The two files are text their authors chose, a key and a value included, and the warning stays
    /// on its line.
    #[test]
    fn a_setting_is_named_on_one_line_whatever_it_holds() {
        let told = said(
            "",
            "a = \"\"\"\nx\nforged\u{202e}\"\"\"\n\"k\\nforged\" = 1\nb = [\"\"\"\ny\nz\"\"\"]\n",
        );
        assert!(!told.contains(['\n', '\u{202e}']), "{told:?}");
        assert!(told.contains("declares 3 settings"), "{told}");
    }
}

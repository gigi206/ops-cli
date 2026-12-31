//! A config file brought to hold what a form says, keeping how it is written.
//!
//! The page edits a document as plain values. Writing those values out would be a new file: its
//! comments, its order and its spelling gone. So the file is walked beside them, and only what
//! differs is touched: a value that is the same is left as it stands, comment and all, a list
//! keeps the entries it still holds, and a key the form no longer has is taken out.

use serde_json::{Map, Value as Json};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::config::manage::{ListEntry, ListText};

/// The keys an object of the form holds.
type Object = Map<String, Json>;

/// The value of a TOML document as the page reads it. A date is given as its text: no field of the
/// schema takes one.
pub(super) fn to_json(doc: &DocumentMut) -> Json {
    table_json(doc.as_table())
}

/// A table as an object, in the order it is written.
fn table_json(table: &dyn TableLike) -> Json {
    Json::Object(
        table
            .iter()
            .filter(|(_, item)| !item.is_none())
            .map(|(key, item)| (key.to_string(), item_json(item)))
            .collect(),
    )
}

/// Whatever stands under a key.
fn item_json(item: &Item) -> Json {
    match item {
        Item::None => Json::Null,
        Item::Value(value) => value_json(value),
        Item::Table(table) => table_json(table),
        Item::ArrayOfTables(tables) => Json::Array(tables.iter().map(|t| table_json(t)).collect()),
    }
}

/// A value written on a line: a date reads as its text, which JSON has no type for.
fn value_json(value: &Value) -> Json {
    match value {
        Value::String(s) => Json::from(s.value().as_str()),
        Value::Integer(i) => Json::from(*i.value()),
        Value::Float(f) => Json::from(*f.value()),
        Value::Boolean(b) => Json::from(*b.value()),
        Value::Datetime(d) => Json::from(d.value().to_string()),
        Value::Array(list) => Json::Array(list.iter().map(value_json).collect()),
        Value::InlineTable(table) => table_json(table),
    }
}

/// `before`, a config file, brought to hold exactly `want`. An error names what the form holds that
/// a config file cannot, or why the file does not read.
pub(super) fn reconcile(before: &str, want: &Object) -> Result<String, String> {
    let read = |text: &str| {
        text.parse::<DocumentMut>()
            .map_err(|e| crate::diag::visible_lines(&e.to_string()))
    };
    // As the document is written back, whose lines end one way whatever the file's did.
    let held = read(before)?.to_string();
    // The comment a file opens with hangs, to `toml_edit`, off its first key, and goes where that
    // key goes. Written apart from it by a blank line, it speaks of the file.
    let (opening, rest) = held.split_at(opening_comment(&held));
    let mut doc = read(rest)?;
    into_table(doc.as_table_mut(), want, &mut Vec::new())?;
    let text = crate::config::comments::rendered(&doc);
    // The key that opened the file may have left the blank line after it.
    let text = match opening {
        "" => text.as_str(),
        _ => text.trim_start_matches('\n'),
    };
    let apart = match opening.lines().last() {
        Some(line) if !line.trim().is_empty() && !text.is_empty() => {
            if opening.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            }
        }
        _ => "",
    };
    Ok(format!("{opening}{apart}{text}"))
}

/// Where the comment `text` opens with ends, the blank line that sets it apart from the first key
/// included, or 0 when it opens with none. One that nothing follows is all of the text.
fn opening_comment(text: &str) -> usize {
    let (mut at, mut end) = (0, 0);
    let mut speaks = false;
    for line in text.split_inclusive('\n') {
        let held = line.trim();
        if !held.is_empty() && !held.starts_with('#') {
            return end;
        }
        at += line.len();
        speaks |= !held.is_empty();
        if speaks && held.is_empty() {
            end = at;
        }
    }
    if speaks { at } else { 0 }
}

/// Where an object of the form lands in the file, which decides how a new one is written.
type At = Vec<String>;

/// `at` without the `app.<name>` it may open with: an app's tables are written as the project's.
fn within(at: &[String]) -> &[String] {
    match at {
        [app, _, rest @ ..] if app == "app" => rest,
        _ => at,
    }
}

/// Whether a new object at `at` is written on one line, `ready = { tcp = 8100 }`: a small one, deep
/// enough to be a value of its section rather than a section.
fn is_small(at: &[String], object: &Object) -> bool {
    let plain = |v: &Json| !v.is_object() && !v.is_array();
    within(at).len() >= 3 && object.len() <= 3 && object.values().all(plain)
}

/// Whether a new list of objects at `at` is written as `[[tables]]`: the credentials of one host.
fn is_list_of_sections(at: &[String]) -> bool {
    matches!(within(at), [family, _] if family == "secret")
        || matches!(within(at), [task, _, inject, _] if task == "task" && inject == "inject")
}

/// Bring a `[table]` to `want`, touching the keys that differ.
fn into_table(table: &mut Table, want: &Object, at: &mut At) -> Result<(), String> {
    let gone: Vec<String> = table
        .iter()
        .map(|(key, _)| key)
        .filter(|key| want.get(*key).is_none_or(Json::is_null))
        .map(str::to_string)
        .collect();
    for key in gone {
        table.remove(&key);
    }
    for (key, value) in want.iter().filter(|(_, value)| !value.is_null()) {
        at.push(key.clone());
        let held = table.get(key).filter(|item| !item.is_none());
        match held.map(item_json) {
            Some(held) if held == *value => {}
            Some(_) => change(table, key, value, at)?,
            None => {
                table.insert(key, new_item(value, at)?);
            }
        }
        at.pop();
    }
    Ok(())
}

/// Bring the item `table` holds at `key` to `value`, which it differs from.
fn change(table: &mut Table, key: &str, value: &Json, at: &mut At) -> Result<(), String> {
    let Some(item) = table.get_mut(key) else {
        return Ok(());
    };
    match (&mut *item, value) {
        (Item::Table(inner), Json::Object(want)) => return into_table(inner, want, at),
        (Item::ArrayOfTables(tables), Json::Array(want)) if want.iter().all(Json::is_object) => {
            return into_sections(tables, want, at);
        }
        // One section of a key becomes one of several, or the other way round.
        (Item::Table(inner), Json::Array(want))
            if is_list_of_sections(at) && !want.is_empty() && want.iter().all(Json::is_object) =>
        {
            let mut section = std::mem::take(inner);
            section.set_dotted(false);
            let mut tables = ArrayOfTables::new();
            tables.push(section);
            into_sections(&mut tables, want, at)?;
            *item = Item::ArrayOfTables(tables);
            return Ok(());
        }
        (Item::ArrayOfTables(tables), Json::Object(want)) => {
            let is: Vec<Json> = tables.iter().map(|table| table_json(table)).collect();
            let kept = is.iter().position(|table| table == value).unwrap_or(0);
            let mut section = (std::mem::take(tables).into_iter().nth(kept)).unwrap_or_default();
            into_table(&mut section, want, at)?;
            *item = Item::Table(section);
            return Ok(());
        }
        (Item::Value(held), _) if !(value.is_object() && !held.is_inline_table()) => {
            return change_value(held, value, at);
        }
        _ => {}
    }
    // The shape changes: `network = "deny"` becomes a `[network]` table, or the other way round.
    // The comment written above it stays above it.
    let above = above(table, key).filter(|text| text.contains('#'));
    let mut fresh = new_item(value, at)?;
    if let (Item::Table(inner), Some(above)) = (&mut fresh, &above) {
        inner
            .decor_mut()
            .set_prefix(format!("\n{}", above.trim_start_matches('\n')));
    }
    let is_value = fresh.is_value();
    table.remove(key);
    table.insert(key, fresh);
    if let (true, Some(above), Some(mut key)) = (is_value, above, table.key_mut(key)) {
        key.leaf_decor_mut()
            .set_prefix(above.trim_start_matches('\n'));
    }
    Ok(())
}

/// What is written above the item `table` holds at `key`: above its header, or above the first of its
/// keys where they are dotted, `network.mode = "deny"`.
fn above(table: &Table, key: &str) -> Option<String> {
    let written = match table.get(key)? {
        Item::Table(inner) if inner.is_dotted() => return above(inner, inner.iter().next()?.0),
        Item::Table(inner) => inner.decor().prefix()?,
        _ => table.key(key)?.leaf_decor().prefix()?,
    };
    written.as_str().map(str::to_string)
}

/// Bring `held` to `value`, keeping what is written around it.
fn change_value(held: &mut Value, value: &Json, at: &mut At) -> Result<(), String> {
    match (&mut *held, value) {
        (Value::Array(list), Json::Array(want)) => return into_list(list, want, at),
        (Value::InlineTable(table), Json::Object(want)) => return into_inline(table, want, at),
        _ => {}
    }
    let mut fresh = new_value(value, at)?;
    *fresh.decor_mut() = held.decor().clone();
    *held = fresh;
    Ok(())
}

/// Bring a `{ table }` written on a line to `want`, touching the keys that differ.
fn into_inline(table: &mut InlineTable, want: &Object, at: &mut At) -> Result<(), String> {
    let gone: Vec<String> = table
        .iter()
        .map(|(key, _)| key)
        .filter(|key| want.get(*key).is_none_or(Json::is_null))
        .map(str::to_string)
        .collect();
    for key in gone {
        table.remove(&key);
    }
    for (key, value) in want.iter().filter(|(_, value)| !value.is_null()) {
        at.push(key.clone());
        match table.get_mut(key) {
            Some(held) if value_json(held) == *value => {}
            Some(held) => change_value(held, value, at)?,
            None => {
                table.insert(key, new_value(value, at)?);
            }
        }
        at.pop();
    }
    Ok(())
}

/// Bring `list` to `want`: an entry it still holds stays as it is written, wherever it goes, with
/// what is written about it. One that is changed where it stands keeps that too, and one that is
/// gone takes it with it.
fn into_list(list: &mut Array, want: &[Json], at: &mut At) -> Result<(), String> {
    let mut text = ListText::of(list);
    let (is, mut held): (Vec<Json>, Vec<Option<ListEntry>>) = std::mem::take(&mut text.entries)
        .into_iter()
        .map(|entry| (value_json(&entry.value), Some(entry)))
        .unzip();
    for (value, found) in want.iter().zip(paired(&is, want)) {
        let entry = found.and_then(|idx| held[idx].take());
        text.entries.push(match entry {
            Some(mut entry) => {
                if value_json(&entry.value) != *value {
                    change_value(&mut entry.value, value, at)?;
                }
                entry
            }
            None => text.entry(new_value(value, at)?),
        });
    }
    text.write(list);
    Ok(())
}

/// Which of `held` each of `want` is, if any.
fn paired(held: &[Json], want: &[Json]) -> Vec<Option<usize>> {
    let mut taken = vec![false; held.len()];
    let mut from: Vec<Option<usize>> = Vec::new();
    for value in want {
        let found = (0..held.len()).find(|idx| !taken[*idx] && held[*idx] == *value);
        if let Some(idx) = found {
            taken[idx] = true;
        }
        from.push(found);
    }
    // One that is none of them is the entry that stood after the one before it, said otherwise,
    // when nothing else is.
    let mut next = 0;
    for found in &mut from {
        if found.is_none() && taken.get(next) == Some(&false) {
            taken[next] = true;
            *found = Some(next);
        }
        next = found.map_or(next, |idx| idx + 1);
    }
    from
}

/// Bring the `[[tables]]` of one key to `want`: one they still hold stays as it is written, with the
/// comments about it, and so does one that is changed.
fn into_sections(tables: &mut ArrayOfTables, want: &[Json], at: &mut At) -> Result<(), String> {
    let is: Vec<Json> = tables.iter().map(|table| table_json(table)).collect();
    let mut from = paired(&is, want);
    // A section is written where it stands in the file. In another order than theirs, or behind a
    // new one, they are matched by their place.
    let kept = from.iter().take_while(|found| found.is_some()).count();
    if !from[..kept].is_sorted() || from[kept..].iter().any(Option::is_some) {
        let by_place = |idx| (idx < is.len()).then_some(idx);
        from = (0..want.len()).map(by_place).collect();
    }
    let mut held: Vec<Option<Table>> = std::mem::take(tables).into_iter().map(Some).collect();
    for (value, found) in want.iter().zip(from) {
        let Json::Object(want) = value else { continue };
        let mut table = found.and_then(|idx| held[idx].take()).unwrap_or_default();
        into_table(&mut table, want, at)?;
        tables.push(table);
    }
    Ok(())
}

/// A value the file does not hold yet, written where `at` says.
fn new_item(value: &Json, at: &mut At) -> Result<Item, String> {
    match value {
        Json::Object(object) if !is_small(at, object) => {
            let mut table = new_table(object, at)?;
            // A table that only holds tables needs no header of its own: `[app.demo]` says `app`.
            table.set_implicit(!table.is_empty() && table.iter().all(|(_, item)| !item.is_value()));
            Ok(Item::Table(table))
        }
        Json::Array(list)
            if !list.is_empty() && list.iter().all(Json::is_object) && is_list_of_sections(at) =>
        {
            let mut tables = ArrayOfTables::new();
            into_sections(&mut tables, list, at)?;
            Ok(Item::ArrayOfTables(tables))
        }
        _ => new_value(value, at).map(Item::Value),
    }
}

/// A `[table]` holding `object`.
fn new_table(object: &Object, at: &mut At) -> Result<Table, String> {
    let mut table = Table::new();
    into_table(&mut table, object, at)?;
    Ok(table)
}

/// `value` as TOML writes it on a line.
fn new_value(value: &Json, at: &mut At) -> Result<Value, String> {
    let named = |at: &At, why: &str| format!("`{}` {why}", at.join("."));
    match value {
        Json::Null => Err(named(at, "holds nothing")),
        Json::Bool(b) => Ok(Value::from(*b)),
        Json::String(s) => Ok(Value::from(s.as_str())),
        Json::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Ok(Value::from(i)),
            (None, Some(f)) if n.is_f64() => Ok(Value::from(f)),
            _ => Err(named(at, "is a number a config file cannot hold")),
        },
        Json::Array(entries) => {
            let mut list = Array::new();
            for entry in entries {
                list.push_formatted(new_value(entry, at)?);
            }
            Ok(Value::Array(list))
        }
        Json::Object(object) => {
            let mut table = InlineTable::new();
            into_inline(&mut table, object, at)?;
            Ok(Value::InlineTable(table))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `before` with the form's values put through `edit`.
    fn edited(before: &str, edit: impl FnOnce(&mut Json)) -> String {
        let doc: DocumentMut = before.parse().expect("the fixture is TOML");
        let mut want = to_json(&doc);
        edit(&mut want);
        let text = reconcile(before, want.as_object().unwrap()).expect("the form reconciles");
        let read: DocumentMut = text.parse().expect("what is written is TOML");
        assert_eq!(
            to_json(&read),
            want,
            "the file holds what the form says:\n{text}"
        );
        text
    }

    const FILE: &str = r#"# My project.

# Keep in step with CI.
nixpkgs = "nixos-23.11"   # pinned

[network]
mode = "deny"
allow = [
  "api.github.com",  # issues
  "*.nixos.org",
  "crates.io",       # builds
]

[secret."api.github.com"]   # read-only token
from = "env://GITHUB_TOKEN"
header = "Authorization"
type = "bearer"
"#;

    #[test]
    fn a_form_nobody_touched_leaves_the_file_byte_for_byte() {
        assert_eq!(edited(FILE, |_| {}), FILE);
    }

    #[test]
    fn a_changed_value_keeps_the_comment_beside_it() {
        let text = edited(FILE, |v| v["nixpkgs"] = json!("nixos-unstable"));
        assert_eq!(text, FILE.replace("nixos-23.11", "nixos-unstable"));
    }

    #[test]
    fn a_list_gains_and_loses_entries_and_the_others_keep_their_comments() {
        let text = edited(FILE, |v| {
            v["network"]["allow"] = json!(["api.github.com", "crates.io", "pypi.org"]);
        });
        assert!(text.contains("\"api.github.com\",  # issues\n"), "{text}");
        assert!(text.contains("# builds\n  \"pypi.org\""), "{text}");
        assert!(!text.contains("nixos.org"), "{text}");
    }

    #[test]
    fn a_list_put_in_another_order_is_written_in_that_order() {
        let text = edited("use = [\"a\", \"b\", \"c\"]\n", |v| {
            v["use"] = json!(["c", "a", "b"]);
        });
        assert_eq!(text, "use = [\"c\", \"a\", \"b\"]\n");
        let text = edited("use = [\"a\", \"b\"]\n", |v| {
            v["use"] = json!(["b", "x", "a"])
        });
        assert_eq!(text, "use = [\"b\", \"x\", \"a\"]\n");
    }

    #[test]
    fn a_word_becomes_a_table_under_the_comment_it_had() {
        let before = "# How we reach out.\nnetwork = \"deny\"\ntimezone = \"UTC\"\n";
        let text = edited(before, |v| {
            v["network"] = json!({ "mode": "deny", "allow": ["crates.io"] });
        });
        assert_eq!(
            text,
            "timezone = \"UTC\"\n\n# How we reach out.\n[network]\nallow = [\"crates.io\"]\n\
             mode = \"deny\"\n"
        );
        let back = edited(&text, |v| v["network"] = json!("deny"));
        assert!(
            back.contains("# How we reach out.\nnetwork = \"deny\"\n"),
            "{back}"
        );
    }

    #[test]
    fn the_comment_a_file_opens_with_outlives_its_first_key() {
        let text = edited(FILE, |v| {
            v.as_object_mut().unwrap().remove("nixpkgs");
        });
        assert!(text.starts_with("# My project.\n\n[network]\n"), "{text}");
        assert!(!text.contains("Keep in step"), "{text}");
    }

    /// The comments a file ends with stay under the table they were written in, whatever tables a
    /// form adds after it.
    #[test]
    fn the_comments_a_file_ends_with_stay_under_their_table() {
        let before = "# My project.\n\n[env]\nA = \"1\"\n# B = \"2\"\n";
        let text = edited(before, |v| {
            v["network"] = json!({ "mode": "deny" });
            v["proc"] = json!({ "mode": "ask" });
        });
        let added = "\n[network]\nmode = \"deny\"\n\n[proc]\nmode = \"ask\"\n";
        assert_eq!(text, format!("{before}{added}"));
    }

    /// Whatever the first key becomes: one written before it, one where there was none, or one in a
    /// file whose lines end as another system ends them.
    #[test]
    fn the_comment_a_file_opens_with_is_written_once() {
        let opens = "# My project.\n# Ask before changing it.\n";
        for before in [
            format!("{opens}\n[network]\nmode = \"deny\"\n"),
            format!("{opens}\ntimezone = \"UTC\"\n"),
            format!("{opens}\n"),
            opens.to_string(),
            opens.trim_end().to_string(),
            format!("{opens}\n[network]\nmode = \"deny\"\n").replace('\n', "\r\n"),
        ] {
            let text = edited(&before, |v| v["gpu"] = json!(true));
            assert!(
                text.starts_with(&format!("{opens}\n")),
                "{before:?}: {text:?}"
            );
            assert_eq!(
                text.matches("# My project.").count(),
                1,
                "{before:?}: {text:?}"
            );
            assert!(text.contains("gpu = true\n"), "{before:?}: {text:?}");
            assert!(!text.contains('\r'), "{before:?}: {text:?}");
        }
    }

    #[test]
    fn each_entry_of_a_list_keeps_the_comments_written_about_it() {
        let entry = |host: &str, about: &str| format!("  # {about}\n  \"{host}\", # {about} too\n");
        let of = |entries: &[(&str, &str)]| {
            let entries: String = entries
                .iter()
                .map(|(host, about)| entry(host, about))
                .collect();
            format!("[network]\nallow = [\n{entries}]\n")
        };
        let (npm, pay, docs) = (
            ("npmjs.org", "npm"),
            ("pay.example", "pay"),
            ("docs.rs", "docs"),
        );
        let before = of(&[npm, pay, docs]);
        for (now, want) in [
            (json!(["pay.example", "docs.rs"]), of(&[pay, docs])),
            (json!(["npmjs.org", "docs.rs"]), of(&[npm, docs])),
            (json!(["npmjs.org", "pay.example"]), of(&[npm, pay])),
            // A changed entry is the same one said otherwise: what is written about it stays.
            (
                json!(["npmjs.com", "pay.example", "docs.rs"]),
                of(&[("npmjs.com", "npm"), pay, docs]),
            ),
            (
                json!(["npmjs.org", "pay.test", "docs.rs"]),
                of(&[npm, ("pay.test", "pay"), docs]),
            ),
            // Two edits before a save are told apart as one is.
            (
                json!(["npmjs.com", "docs.rs"]),
                of(&[("npmjs.com", "npm"), docs]),
            ),
            (
                json!(["docs.rs", "npmjs.org", "pay.example"]),
                of(&[docs, npm, pay]),
            ),
        ] {
            let text = edited(&before, |v| v["network"]["allow"] = now.clone());
            assert_eq!(text, want, "{now}");
        }
    }

    #[test]
    fn a_new_section_is_written_as_a_person_would() {
        let text = edited("", |v| {
            *v = json!({
                "app": { "demo": { "cmd": ["demo"], "network": { "mode": "deny" } } },
                "secret": { "api.example.com": [
                    { "from": "env://A", "header": "X-A" },
                    { "from": "env://B", "header": "X-B" },
                ] },
                "service": { "db": { "cmd": ["db"], "ready": { "tcp": 8100 } } },
                "binds": ["/ro", { "path": "/rw", "mode": "rw" }],
            });
        });
        for line in [
            "[app.demo]\n",
            "[app.demo.network]\n",
            "[[secret.\"api.example.com\"]]\n",
            "[service.db]\n",
            "ready = { tcp = 8100 }\n",
            "binds = [\"/ro\", { mode = \"rw\", path = \"/rw\" }]\n",
        ] {
            assert!(text.contains(line), "{line}\nin:\n{text}");
        }
        assert!(
            !text.contains("[app]\n") && !text.contains("[secret]\n"),
            "{text}"
        );
    }

    #[test]
    fn one_credential_of_several_goes_without_the_others() {
        let before = "[[secret.h]]\nkey = \"a\" # first\n\n[[secret.h]]\nkey = \"b\" # second\n\n\
                      [[secret.h]]\nkey = \"c\" # third\n";
        let text = edited(before, |v| {
            v["secret"]["h"].as_array_mut().unwrap().remove(1);
        });
        assert!(
            text.contains("# first") && text.contains("# third"),
            "{text}"
        );
        assert!(!text.contains("# second"), "{text}");
    }

    #[test]
    fn a_credential_that_is_changed_as_another_goes_keeps_its_comments() {
        let one = |about: &str, key: &str| format!("# {about}\n[[secret.h]]\nkey = \"{key}\"\n");
        let before = [one("prod", "a"), one("staging", "b"), one("old", "c")].join("\n");
        let text = edited(&before, |v| {
            v["secret"]["h"] = json!([{ "key": "new" }, { "key": "b" }]);
        });
        assert_eq!(text, [one("prod", "new"), one("staging", "b")].join("\n"));
        let text = edited(&before, |v| {
            v["secret"]["h"] = json!([{ "key": "b" }, { "key": "new" }]);
        });
        // With the blank line that parted it from the one before.
        let kept = [String::new(), one("staging", "b"), one("old", "new")].join("\n");
        assert_eq!(text, kept);
        // In another order, each is still what the form says ([`edited`]).
        for order in [["c", "b", "a"], ["new", "a", "b"], ["b", "new", "a"]] {
            edited(&before, |v| {
                v["secret"]["h"] = order.iter().map(|key| json!({ "key": key })).collect();
            });
        }
        // Nor does a section that stands elsewhere come between.
        let apart = "[app.x]\ncmd = \"x\"\n[[secret.h]]\nkey = \"a\"\n[app.y]\ncmd = \"y\"\n";
        edited(apart, |v| {
            v["secret"]["h"] = json!([{ "key": "new" }, { "key": "a" }]);
        });
    }

    #[test]
    fn a_section_that_becomes_one_of_several_keeps_its_comments_and_back() {
        let one = "# the host\n[secret.h] # bearer\n# read only\nkey = \"a\" # ci\n";
        let several = one.replace("[secret.h]", "[[secret.h]]") + "\n[[secret.h]]\nkey = \"b\"\n";
        let text = edited(one, |v| {
            v["secret"]["h"] = json!([{ "key": "a" }, { "key": "b" }]);
        });
        assert_eq!(text, several);
        let text = edited(&several, |v| v["secret"]["h"] = json!({ "key": "a" }));
        assert_eq!(text, one);
        let text = edited(&several, |v| v["secret"]["h"] = json!({ "key": "b" }));
        assert!(!text.contains('#'), "{text}");
        // Written with dotted keys, it has no header of its own to begin with.
        let text = edited("# ci\nsecret.h.key = \"a\"\n", |v| {
            v["secret"]["h"] = json!([{ "key": "a" }, { "key": "b" }]);
        });
        assert!(text.contains("# ci"), "{text}");
    }

    #[test]
    fn a_dotted_key_that_becomes_a_word_keeps_the_comment_above_it() {
        let text = edited("# closed\nnetwork.mode = \"deny\"\n", |v| {
            v["network"] = json!("deny");
        });
        assert_eq!(text, "# closed\nnetwork = \"deny\"\n");
    }

    #[test]
    fn a_value_no_file_can_hold_is_refused_by_name() {
        let want = json!({ "limits": { "tasks_max": u64::MAX } });
        let refused = reconcile("", want.as_object().unwrap()).unwrap_err();
        assert!(refused.contains("limits.tasks_max"), "{refused}");
        let refused = reconcile("a = [", want.as_object().unwrap()).unwrap_err();
        assert!(!refused.is_empty());
    }
}

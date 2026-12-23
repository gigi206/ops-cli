//! What one entry of a list does, in words for the page.
//!
//! The page shows a list one line per entry: the entry, a few words beside it, and each thing it
//! does once the line is opened. A list of destinations, of programs, of project files, of system
//! calls and of devices each has a grammar and an effect of its own, so each has a module that
//! reads an entry with the code a launch reads it with.
//!
//! What is described is the text the page holds, saved or not.

mod files;
mod network;
mod programs;
mod system;

use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::api::Answer;
use crate::diag;

/// The entries of one list to describe, by what the list is about.
#[derive(Deserialize)]
#[serde(tag = "about", rename_all = "lowercase")]
pub(super) enum Listed {
    /// Destinations of a `[network]`.
    Network(network::Listed),
    /// Programs of a `[proc]`.
    Programs(programs::Listed),
    /// Project files of an `[fs]`.
    Files(files::Listed),
    /// System calls of a `[seccomp]`.
    Syscalls(system::Listed),
    /// Device paths of a `[devices]`.
    Devices(system::Listed),
}

/// Describe each entry of a list, in the order given.
pub(super) fn describe(args: &Listed) -> Answer {
    let rules = match args {
        Listed::Network(args) => network::describe(args)?,
        Listed::Programs(args) => programs::describe(args),
        Listed::Files(args) => files::describe(args),
        Listed::Syscalls(args) => system::syscalls(args),
        Listed::Devices(args) => system::devices(args),
    };
    Ok(json!({ "rules": rules }))
}

/// An entry the page can tell of: the few words for its line, whether they call for a look, and
/// each thing it does, by name.
fn row(text: &str, gist: &str, wide: bool, facts: &[(&str, String)]) -> Json {
    let facts: Vec<Json> = facts
        .iter()
        .map(|(name, say)| json!([diag::visible(name), diag::visible(say)]))
        .collect();
    json!({
        "rule": diag::visible(text),
        "gist": diag::visible(gist),
        "wide": wide,
        "facts": facts,
    })
}

/// An entry that does nothing it was written for: the few words for its line, and why.
fn fault(text: &str, gist: &str, why: &str) -> Json {
    let why = diag::visible(&diag::one_line(why));
    json!({ "rule": diag::visible(text), "gist": gist, "fault": why })
}

/// `words` as a sentence lists them: `GET, HEAD and POST`.
fn sentence<S: AsRef<str>>(words: &[S]) -> String {
    let words: Vec<&str> = words.iter().map(S::as_ref).collect();
    match words.split_last() {
        Some((last, [])) => last.to_string(),
        Some((last, before)) => format!("{} and {last}", before.join(", ")),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::api::tests::Desk;
    use super::*;

    impl Desk {
        /// What the page is told of `rules`, in `list` of a list about `about`, with what else the
        /// page says of it.
        pub(super) fn told(
            &self,
            about: &str,
            list: &str,
            with: Json,
            rules: &[&str],
        ) -> Vec<Json> {
            let mut args = json!({ "about": about, "list": list, "rules": rules });
            args.as_object_mut()
                .unwrap()
                .extend(with.as_object().unwrap().clone());
            let told = self.get("rules", args)["rules"].as_array().unwrap().clone();
            assert_eq!(told.len(), rules.len());
            told
        }
    }

    /// What `told` says under `name`.
    pub(super) fn fact<'a>(told: &'a Json, name: &str) -> Option<&'a str> {
        let facts = told["facts"].as_array().unwrap();
        let held = facts.iter().find(|fact| fact[0] == name)?;
        held[1].as_str()
    }

    /// The page asks about each list its catalogue marks, by the mark and the key it has there.
    #[test]
    fn every_list_the_catalogue_marks_is_described() {
        let desk = Desk::new();
        let catalogue: Json =
            serde_json::from_slice(include_bytes!("../assets/catalogue.json")).unwrap();
        let mut asked = Vec::new();
        for (name, table) in catalogue["types"].as_object().unwrap() {
            for field in table["fields"].as_array().unwrap() {
                if let Some(about) = field["rule"].as_str() {
                    let key = field["key"].as_str().unwrap();
                    let entry = field["placeholder"].as_str().unwrap();
                    let told = &desk.told(about, key, json!({}), &[entry])[0];
                    assert!(told["fault"].is_null(), "{name}.{key}: {told}");
                    asked.push(format!("{name}.{key}"));
                }
            }
        }
        for held in ["NetworkTable.mute", "ProcTable.deny", "RawFs.scan"] {
            assert!(asked.iter().any(|name| name == held), "{asked:?}");
        }
    }
}

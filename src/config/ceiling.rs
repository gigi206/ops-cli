//! What a project's `.sbx.toml` may hold, beside the size the [safety gate](super::safety) holds it
//! to.
//!
//! Every command run in a project reads that file before anyone approved it, and `sbx trust`,
//! `sbx config check` and the web console read it as if it were approved, to say what an approval
//! would bring. What reads it sets entries against one another, an app against the baseline or a
//! warning against the refusals, and compiles each pattern: both cost far more than the bytes they
//! are written in. The bounds are the file's, asked before anything is made of it, so that no reader
//! of it has to keep one of its own.

/// The most keys and list entries the file holds, those of every table counted. A configuration
/// written by hand holds a few dozen.
const MAX_ENTRIES: usize = 5_000;

/// The most patterns the file holds, in its egress rules and its tasks' parameters. Each is compiled
/// on its own, and one written in a few bytes may take a megabyte whatever its program weighs.
const MAX_PATTERNS: usize = 100;

/// The most the programs of these patterns weigh together, in bytes: what one may weigh alone.
const MAX_PROGRAMS: usize = 10 << 20;

/// The most the network policies a project gives its apps take together, in bytes, beside the room
/// for [`COPIES_OF_THE_BASELINE`]. Each is a policy of its own: the rules of the layers below are
/// copied into it where its table adds to their list or narrows them to verbs of its own, and those
/// of a group where it names one. What they take is the product of the apps and of rules the file may
/// only name. A list an app leaves as it is stays shared, and is not counted.
const MAX_APP_POLICIES: usize = 128 << 20;

/// How many apps may copy the baseline whole, whatever it weighs: how long the user's own lists are is
/// not what refuses a project. What the project's own `[network]` adds to the baseline counts there
/// too, and is held by what a file may weigh and hold ([`check`]).
const COPIES_OF_THE_BASELINE: usize = 20;

/// An amount that what a configuration declares any number of draws from together.
pub(super) struct Allowance {
    left: usize,
    passed: bool,
}

impl Allowance {
    pub(super) const fn of(amount: usize) -> Self {
        Self {
            left: amount,
            passed: false,
        }
    }

    /// What the network policies of a project's apps draw from ([`MAX_APP_POLICIES`]), over a
    /// baseline of this weight.
    pub(super) const fn of_app_policies(baseline: usize) -> Self {
        let copies = baseline.saturating_mul(COPIES_OF_THE_BASELINE);
        Self::of(MAX_APP_POLICIES.saturating_add(copies))
    }

    /// Takes `amount` from what is left, and tells whether there was as much.
    pub(super) fn affords(&mut self, amount: usize) -> bool {
        let rest = self.left.checked_sub(amount);
        match rest {
            Some(rest) => self.left = rest,
            None => self.passed = true,
        }
        rest.is_some()
    }

    /// Whether more was asked of it than was left.
    pub(super) fn passed(&self) -> bool {
        self.passed
    }
}

/// What stops every launch of a project whose apps' network policies pass what they may take
/// together ([`Allowance::of_app_policies`]), and what keeps it from being approved. In words that
/// depend on nothing but the file: a stop already there is told from a new one by its text.
pub(super) fn app_policies_refused(source: &str) -> String {
    format!(
        "{source}: the network rules of its apps take more than {} MiB together, beside room for \
         {COPIES_OF_THE_BASELINE} copies of the `[network]` they add to: some apps are read without \
         what this file gives them, so no review lists it whole, it cannot be approved, and a \
         launch stops. Give fewer apps a `network` here, or have them add to shorter lists",
        MAX_APP_POLICIES >> 20
    )
}

/// How a refusal for the number of entries or of patterns opens.
const IT_HOLDS_MORE: &str = "it holds more than";

/// How a refusal for what the patterns weigh or how they are written opens.
const ITS_PATTERNS: &str = "the patterns of its `re:` rules and its tasks' parameters are";

/// Whether `why` is one of the refusals [`check`] gives.
pub(super) fn refuses_for(why: &str) -> bool {
    [IT_HOLDS_MORE, ITS_PATTERNS]
        .iter()
        .any(|opens| why.starts_with(opens))
}

/// Why a project's config that holds `text` is refused whole, if it is. One that is no TOML passes:
/// the reader it is for says where it stops being some.
pub(super) fn check(text: &str) -> Result<(), String> {
    let Ok(table) = text.parse::<toml::Table>() else {
        return Ok(());
    };
    let mut held = Held::default();
    held.walk_table(&table);
    if held.entries > MAX_ENTRIES {
        return Err(format!(
            "{IT_HOLDS_MORE} {MAX_ENTRIES} keys and list entries, the most sbx reads of a \
             project's config"
        ));
    }
    if held.patterns.len() > MAX_PATTERNS {
        return Err(format!(
            "{IT_HOLDS_MORE} {MAX_PATTERNS} patterns, in its `re:` rules and its tasks' \
             parameters, the most sbx reads of a project's config"
        ));
    }
    weigh(&held.patterns).map_err(|why| format!("{ITS_PATTERNS} {why}"))
}

/// Why `patterns` are not read and compiled within the bounds of one file, if they are not. The
/// programs are weighed as one set, whose build stops where it passes [`MAX_PROGRAMS`].
fn weigh(patterns: &[&str]) -> Result<(), String> {
    crate::open_policy::read_within_bounds(patterns)?;
    // One that is no pattern is refused where it is read, and would keep the others from being
    // weighed.
    let valid = patterns
        .iter()
        .filter(|pattern| regex_syntax::parse(pattern).is_ok());
    regex::RegexSetBuilder::new(valid)
        .dot_matches_new_line(true)
        .size_limit(MAX_PROGRAMS)
        .build()
        .map(drop)
        .map_err(|_| {
            "larger together than sbx compiles for a project's config: name narrower classes than \
             `\\w` or `\\p{…}`, and repeat them less"
                .to_string()
        })
}

/// What a walk of the document found, wherever it stands: a rule is one in any list or key that
/// takes it, and a field added to the schema is counted as the others are.
#[derive(Default)]
struct Held<'a> {
    entries: usize,
    patterns: Vec<&'a str>,
}

impl<'a> Held<'a> {
    fn walk_table(&mut self, table: &'a toml::Table) {
        self.entries += table.len();
        for (key, value) in table {
            self.patterns.extend(crate::allowlist::pattern_of(key));
            if key == "params" {
                self.take_parameters(value);
            }
            self.walk(value);
        }
    }

    fn walk(&mut self, value: &'a toml::Value) {
        match value {
            toml::Value::String(entry) => {
                self.patterns.extend(crate::allowlist::pattern_of(entry));
            }
            toml::Value::Array(entries) => {
                self.entries += entries.len();
                entries.iter().for_each(|entry| self.walk(entry));
            }
            toml::Value::Table(table) => self.walk_table(table),
            _ => {}
        }
    }

    /// The patterns of a task's `params`, each written alone or under `match`, and with no `re:`.
    fn take_parameters(&mut self, params: &'a toml::Value) {
        for param in params.as_table().into_iter().flat_map(toml::Table::values) {
            let pattern = param.get("match").unwrap_or(param);
            self.patterns.extend(pattern.as_str());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> String {
        check(text).expect_err(&text[..text.len().min(80)])
    }

    /// A file may hold as many patterns as the bound of the shapes a rule on a URL takes.
    #[test]
    fn a_project_config_holds_as_many_rules_on_a_url_as_the_bound() {
        for shape in [
            r"^https://api\.github\.com/v3/(repos|orgs)/",
            r"^https://api\.github\.com/repos/[^/]+/[^/]+/(issues|pulls)/[0-9]+(/comments)?(\?.*)?$",
            r"(?i)^https://[a-z0-9-]+\.example\.com/v[0-9]+/.*$",
            r"^https://[^/]+\.example\.com/[^?]*\?.*X-Signature=[0-9a-f]{64}.*$",
            r"^https://registry\.npmjs\.org/(@[^/]+/)?[^/]+/-/[^/]+\.tgz$",
            r"^https://[\w.-]+\.example\.com/[\w./-]+$",
            r"^https://example\.com/\d{4}/\d{2}/\d{2}/.*",
        ] {
            let rules: String = (0..MAX_PATTERNS)
                .map(|i| format!("'re:{shape}{i}',"))
                .collect();
            assert_eq!(
                check(&format!("network.allow = [{rules}]")),
                Ok(()),
                "{shape}"
            );
        }
    }

    /// The entries counted are those of every table and list, so that no shape of a file goes past
    /// the bound, and one that holds as many as the bound is read.
    #[test]
    fn a_project_config_holds_so_many_entries_and_no_more() {
        let list = |count: usize| format!("fs.deny = [{}]\n", "\"a\",".repeat(count));
        assert_eq!(check(&list(MAX_ENTRIES - 2)), Ok(()));
        assert!(refused(&list(MAX_ENTRIES - 1)).contains("keys and list entries"));
        let tables: String = (0..MAX_ENTRIES / 2)
            .map(|i| format!("[app.a{i}]\ncmd = \"x\"\n"))
            .collect();
        assert!(refused(&tables).contains("keys and list entries"));
        // What does not parse is named by its reader, by the line.
        assert_eq!(check(&format!("{}[", list(MAX_ENTRIES))), Ok(()));
    }

    /// A pattern counts wherever the file writes one: the bound on their number and the one on their
    /// weight are the file's, and not a list's.
    #[test]
    fn the_patterns_of_a_project_config_are_bounded_together_wherever_they_stand() {
        // Each under the size one pattern may have alone, and over it twice.
        let heavy = r"\\w{120}";
        for (first, second) in [
            (
                format!("[network]\nallow = [\"re:{heavy}\"]\n"),
                format!("deny = [\"{{GET}} re:{heavy}\"]\n"),
            ),
            (
                format!("[network]\nmute = [\"re:{heavy}\"]\n"),
                format!("[apps.network]\nallow = [\" re: {heavy}\"]\n"),
            ),
            (
                format!("[app.a.network]\nallow = [\"re:{heavy}\"]\n"),
                format!("[app.b.network.reserve.\"re:{heavy}\"]\nby = [\"x\"]\n"),
            ),
            (
                format!("[task.t]\nnetwork = [\"re:{heavy}\"]\n"),
                format!("[task.t.params]\na = \"{heavy}\"\n"),
            ),
            (
                format!("[secret.\"a.test\"]\nto = \"re:{heavy}\"\n"),
                format!("[task.t.params]\na = {{ match = \"{heavy}\" }}\n"),
            ),
        ] {
            assert_eq!(check(&first), Ok(()), "{first}");
            let both = format!("{first}{second}");
            assert!(refused(&both).contains("larger together"), "{both}");
        }
        let many = |count: usize| {
            let rules: String = (0..count).map(|i| format!("\"re:a{i}\",")).collect();
            format!("[network]\nallow = [{rules}]\n")
        };
        assert_eq!(check(&many(MAX_PATTERNS)), Ok(()));
        assert!(refused(&many(MAX_PATTERNS + 1)).contains("100 patterns"));
        // Read before any is compiled, by what they are written in and by what they name.
        let long = format!("\"re:{}\",", "a".repeat(700)).repeat(95);
        assert!(refused(&format!("network.allow = [{long}]")).contains("65536 bytes"));
        let wide = "\"re:(?i)[\\\\s\\\\S]\",".repeat(90);
        assert!(
            refused(&format!("network.allow = [{wide}]")).contains("too wide to read together")
        );
        // What is no pattern keeps no other from being weighed.
        let broken = format!("network.allow = [\"re:(\", \"re:{heavy}\", \"re:{heavy}\"]");
        assert!(refused(&broken).contains("larger together"));
        assert_eq!(check("network.allow = [\"re:(\", \"re:a\"]"), Ok(()));
    }

    /// Each refusal for how much a file holds is known for one, and a fault of a value is not.
    #[test]
    fn a_refusal_for_how_much_a_file_holds_is_known_for_one() {
        let rules = |rule: &str, count: usize| {
            let list = format!("\"re:{rule}\",").repeat(count);
            format!("network.allow = [{list}]")
        };
        for text in [
            format!("fs.deny = [{}]\n", "\"a\",".repeat(MAX_ENTRIES)),
            rules("a", MAX_PATTERNS + 1),
            rules(r"\\w{120}", 2),
            rules("(?i)[\\\\s\\\\S]", 90),
        ] {
            let why = refused(&text);
            assert!(refuses_for(&why), "{why}");
        }
        assert!(!refuses_for("`network.mode`: unknown mode `bogus`"));
    }
}

//! The command dispatchers, read out of their own sources: what the guards of [`crate::cli`] and
//! [`crate::help`] hold the help table to.
//!
//! A text scan is a net, not a proof. It holds the shapes the dispatchers are written in, and the
//! guards fail when it finds none for a command the table gives children to.

/// One dispatcher: the command path it routes under, and the arms it routes with.
pub(crate) struct Dispatcher {
    /// Where its `match` stands, for a message.
    pub(crate) at: String,
    pub(crate) path: Vec<String>,
    pub(crate) arms: Vec<Arm>,
}

/// One arm of a dispatcher that takes a verb.
pub(crate) struct Arm {
    /// Where it stands, for a message.
    pub(crate) at: String,
    /// The spellings it accepts, in the order they are written. Never empty.
    pub(crate) names: Vec<String>,
}

/// The words of a `&["a", "b"]` slice literal starting at `from`, or `None` if it is not one.
fn slice_words(line: &str, from: usize) -> Option<Vec<String>> {
    let rest = line[from..].strip_prefix("&[")?;
    let end = rest.find(']')?;
    let inner = &rest[..end];
    // A quoted list alternates outside/inside: take the odd positions, and reject anything
    // with an unquoted token between them (a path built from a variable is not a literal).
    let mut words = Vec::new();
    let mut parts = 0;
    for (idx, part) in inner.split('"').enumerate() {
        parts = idx + 1;
        if idx % 2 == 1 {
            words.push(part.to_string());
        } else if !part.trim_matches([' ', ',']).is_empty() {
            return None;
        }
    }
    (!words.is_empty() && parts % 2 == 1).then_some(words)
}

/// The command path a dispatcher runs under, read from what it already writes down: the
/// `sbx …` synopsis opening its doc comment, and the page paths its body names. Every
/// candidate is checked against the help table and the shortest wins, since a body may also
/// name a child's page (`config` names `config show`, `plugins store` names its `add`).
fn declared_path(doc: &str, body: &str) -> Option<Vec<String>> {
    let mut candidates: Vec<Vec<String>> = Vec::new();
    // From the doc synopsis: take words after "`sbx " while the path stays a known one.
    if let Some(at) = doc.find("`sbx ") {
        let mut path: Vec<String> = Vec::new();
        for word in doc[at + 5..].split_whitespace() {
            let word = word.trim_end_matches('`');
            if !word
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                break;
            }
            let mut deeper = path.clone();
            deeper.push(word.to_string());
            let refs: Vec<&str> = deeper.iter().map(String::as_str).collect();
            if !crate::help::is_command_path(&refs) {
                break;
            }
            path = deeper;
        }
        if !path.is_empty() {
            candidates.push(path);
        }
    }
    // From the body: every `&["…"]` slice literal that names a page.
    for (i, _) in body.match_indices("&[") {
        if let Some(words) = slice_words(body, i) {
            let refs: Vec<&str> = words.iter().map(String::as_str).collect();
            if crate::help::is_command_path(&refs) && !words.is_empty() {
                candidates.push(words);
            }
        }
    }
    candidates.sort_by_key(Vec::len);
    candidates.into_iter().next()
}

/// Every dispatcher under `src/cli`, found by the idiom they all share — `match` on the first
/// argument read as a string — rather than by a list kept here. Finding them is the whole
/// point: a list would go stale exactly like the table it is held against.
///
/// The corpus comes from [`crate::testutil::cli_sources`], which descends into the verb
/// directories: a family split across `<verb>.rs` and `<verb>/` keeps its dispatcher in the
/// module root by convention, and this scan is what would have to notice if one ever did not.
pub(crate) fn all() -> Vec<Dispatcher> {
    const IDIOM: &str = ".first().and_then(|a| a.to_str())";
    let mut found = Vec::new();
    for file in crate::testutil::cli_sources() {
        let text = std::fs::read_to_string(&file).expect("a cli source must be readable");
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let t = line.trim();
            if !(t.starts_with("match ") && t.contains(IDIOM) && t.ends_with('{')) {
                continue;
            }
            // The enclosing function, and the doc comment above it.
            let is_fn = |line: &str| {
                let t = line.trim_start();
                let t = t.strip_prefix("pub").map_or(t, |r| {
                    r.split_once(' ').map_or(r, |(vis, rest)| {
                        if vis.is_empty() || vis.starts_with('(') {
                            rest
                        } else {
                            t
                        }
                    })
                });
                t.starts_with("fn ")
            };
            let mut start = n;
            while start > 0 && !is_fn(lines[start]) {
                start -= 1;
            }
            let mut doc_from = start;
            while doc_from > 0 && lines[doc_from - 1].trim_start().starts_with("///") {
                doc_from -= 1;
            }
            let doc = lines[doc_from..start].join("\n");
            let (arms, body) = arms_of(&lines[n..], "Some(");
            let Some(path) = declared_path(&doc, &body) else {
                panic!(
                    "{}:{}: this dispatcher names no command path, so nothing can check what it \
                     routes — open its doc comment with the `sbx <path> …` synopsis it dispatches \
                     under",
                    file.display(),
                    n + 1
                )
            };
            found.push(Dispatcher {
                at: format!("{}:{}", file.display(), n + 1),
                path,
                arms: placed(&file, n, arms),
            });
        }
    }
    found.push(root());
    found
}

/// The root dispatcher, read the same way and answered by the same properties.
///
/// [`super::dispatch`] takes its verb as an already-extracted `&str` from `main`, so it does
/// not spell the idiom [`all`] looks for. Left out of the population, a verb wired into the root
/// `match` with no page would run, appear in neither `--help` nor completion, and have its
/// refusal print a usage line naming something else, with every guard green.
fn root() -> Dispatcher {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/mod.rs");
    let text = std::fs::read_to_string(&file).expect("the root dispatcher must be readable");
    let signature = text
        .find("pub(crate) fn dispatch(name: &str")
        .expect("the root dispatcher is where its own doc says it is");
    let matched = text[signature..]
        .find("\n    match name {")
        .expect("its match on the verb");
    let from = signature + matched + 1;
    let lines: Vec<&str> = text[from..].lines().collect();
    let (mut arms, _) = arms_of(&lines, "\"");
    // A leading `__` is this CLI's mark for a verb sbx invokes on itself: the netns holder it
    // re-execs and the completion oracle a shell script calls. Neither is a command a user types,
    // so neither has a page, and the help sweep does not offer them either.
    arms.retain(|(_, names)| !names.iter().any(|name| name.starts_with("__")));
    Dispatcher {
        at: format!("{}: the root dispatcher", file.display()),
        path: Vec::new(),
        arms: placed(&file, text[..from].lines().count(), arms),
    }
}

/// `arms`, as [`arms_of`] reads them from the line of `file` with `above` lines over it.
fn placed(file: &std::path::Path, above: usize, arms: Vec<(usize, Vec<String>)>) -> Vec<Arm> {
    arms.into_iter()
        .map(|(line, names)| Arm {
            at: format!("{}:{}", file.display(), above + line + 1),
            names,
        })
        .collect()
}

/// The arms of the match the first of `lines` opens whose pattern begins with `opens`, each as the
/// line it starts on, counted from that first one, and the spellings it accepts. Also the text of
/// that match.
///
/// Its own arms, and not those of a match nested inside it: depth is counted from the match's own
/// brace, and only depth 1 is its own arm list. A nested match holds a different vocabulary
/// (`config` reads flags in its fallback), and reading those as routed subcommands is how a
/// hand-rolled scan lies.
fn arms_of(lines: &[&str], opens: &str) -> (Vec<(usize, Vec<String>)>, String) {
    // The depth each line begins at.
    let mut depths = Vec::new();
    let mut depth = 0;
    for line in lines {
        depths.push(depth);
        depth += line.matches('{').count();
        depth = depth.saturating_sub(line.matches('}').count());
        if depth == 0 {
            break;
        }
    }
    let body = lines[..depths.len()].join("\n");
    let arms = logical_arms(&body)
        .iter()
        .filter(|(at, arm)| depths[*at] == 1 && arm.trim_start().starts_with(opens))
        .map(|(at, arm)| (*at, arm_names(arm)))
        .filter(|(_, names)| !names.is_empty())
        .collect();
    (arms, body)
}

/// The spellings one match arm accepts: the string literals left of its `=>`. `Some("list") |
/// Some("ls") =>` and `Some("list" | "ls") =>` both yield `["list", "ls"]`; an arm that accepts one
/// name yields one, and carries no alias.
fn arm_names(arm: &str) -> Vec<String> {
    let Some((pattern, _)) = arm.split_once("=>") else {
        return Vec::new();
    };
    let quoted = pattern.split('"').skip(1).step_by(2);
    quoted.map(str::to_string).collect()
}

/// Each match arm of `text` as one line, with the line number it starts on: the line holding its
/// `=>`, joined to the lines of the same pattern above it.
///
/// rustfmt breaks a pattern that outgrows the line into one alternative per line, the `=>` on the
/// last only: `Some("list")` over `| Some("ls") =>`, or `Some(` over `"rm"` over `| "remove",` over
/// `) =>`. Read line by line, such an arm would offer one spelling and no alias, and a spelling
/// added to a long arm would pass unchecked. A line belongs to the pattern below it unless it is
/// where something else ends or opens: a block (`{`, `}`), an arm, an argument list or a struct (a
/// line ending in `,` that is not a `|` alternative), a comment, or a blank line. rustfmt ends
/// every arm that is not a block with a `,`, so an arm above is told by that.
fn logical_arms(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let continues = |line: &str| {
        let t = line.trim();
        !t.is_empty()
            && !t.starts_with("//")
            && !t.ends_with('{')
            && t != "}"
            && (!t.ends_with(',') || t.starts_with('|'))
    };
    let mut arms = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("=>") {
            continue;
        }
        let mut start = i;
        while start > 0 && continues(lines[start - 1]) {
            start -= 1;
        }
        arms.push((start, lines[start..=i].join(" ")));
    }
    arms
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pattern rustfmt broke across lines is read whole, in each of the shapes it breaks one
    /// into; a comment, an argument list or a neighbouring arm above it is not part of it.
    #[test]
    fn an_arm_broken_across_lines_is_read_whole() {
        let text = "\
        match args.first().map(String::as_str) {
            Some(\"list\")
            | Some(\"ls\")
            | Some(\"enumerate\") => list(&args[1..]),
            // The removal verbs: \"rm\" and \"remove\".
            Some(
                \"remove\"
                | \"rm\",
            ) => rm(&args[1..]),
            Some(\"show\") => show(
                \"one\",
                \"two\",
            ),
            Some(\"edit\") => {
                edit(\"three\")
            }
            Some(\"new\") | Some(\"add\") => add(),

            \"session\"
            | \"sessions\" => session(rest),
        }";
        let arms = logical_arms(text);
        let read: Vec<(usize, String)> = arms
            .iter()
            .map(|(at, arm)| (*at, arm_names(arm).join(" ")))
            .collect();
        let expected = [
            (1, "list ls enumerate"),
            (5, "remove rm"),
            (9, "show"),
            (13, "edit"),
            (16, "new add"),
            (18, "session sessions"),
        ];
        assert_eq!(read, expected.map(|(at, names)| (at, names.to_string())));
    }

    /// A match is read to its own closing brace: an arm of a match nested in it and one of the
    /// function below are not its own, nor is an arm that binds a name or maps an option's value.
    #[test]
    fn the_arms_read_are_those_of_the_match_alone() {
        let text = "\
match args.first().map(String::as_str) {
    Some(
        \"list\"
        | \"ls\",
    ) => match args.get(1) {
        Some(\"inner\") => one(),
        _ => two(),
    },
    \"value\" => three(),
    Some(\"show\") => show(),
    Some(other) => refuse(other),
    None => usage(),
}
    Some(\"below\") => four(),";
        let lines: Vec<&str> = text.lines().collect();
        let (arms, body) = arms_of(&lines, "Some(");
        let read: Vec<(usize, String)> = arms
            .iter()
            .map(|(at, names)| (*at, names.join(" ")))
            .collect();
        assert_eq!(read, [(1, "list ls".to_string()), (9, "show".to_string())]);
        assert!(body.ends_with("None => usage(),\n}"), "{body}");
    }
}

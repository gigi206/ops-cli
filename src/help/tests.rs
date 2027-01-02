use super::render::{item, paint_inline_code, paint_synopsis};
use super::*;
use crate::style::Palette;

/// A stream that is no terminal: no color, and no width.
fn captured() -> Sheet {
    Sheet {
        pal: Palette::plain(),
        columns: None,
    }
}

/// A terminal that is painted, `columns` wide when it gives its size.
fn painted(columns: Option<usize>) -> Sheet {
    Sheet {
        pal: Palette::colored(),
        columns,
    }
}

/// `text` without the sequences that paint it.
fn unpainted(text: &str) -> String {
    let sequence = regex::Regex::new("\x1b\\[[0-9;]*m").expect("a pattern");
    sequence.replace_all(text, "").into_owned()
}

/// Count the ANSI styling in a rendered string and assert it is balanced: every color span
/// is closed by a reset (opens == resets), at least one span exists, and the output never
/// ends mid-span. A captured test stream is never a TTY, so this is the only place the
/// *colored* branch is actually exercised.
fn assert_balanced(s: &str) {
    assert!(s.contains("\x1b["), "expected color");
    let escapes = s.matches("\x1b[").count();
    let resets = s.matches("\x1b[0m").count();
    // Every escape is either an opening color or a reset, and the two must match.
    assert_eq!(
        escapes,
        2 * resets,
        "unbalanced spans: {escapes} escapes vs {resets} resets"
    );
    assert!(
        !s.trim_end().ends_with("\x1b["),
        "output must not end mid-span"
    );
}

#[test]
fn colored_render_balances_every_span() {
    // A page with a header, options, and a subcommand list exercises all three colors.
    let page = find(&["app"]).expect("app page");
    assert_balanced(&render(page, &painted(None)));
    assert_balanced(&top_level(&painted(None)));
}

/// On a terminal a description is folded at the last column and goes on under its own start, or is
/// set under its key where there is too little room beside it. Anywhere else it is one line.
#[test]
fn a_description_is_folded_at_the_last_column_of_the_terminal() {
    let row = |sheet: &Sheet| {
        let mut out = String::new();
        let desc = "Print `all` of the configuration, as the launch reads it.";
        item(&mut out, sheet.pal.flag, "--json", 10, desc, sheet);
        unpainted(&out)
    };
    let one = "  --json      Print all of the configuration, as the launch reads it.\n";
    let wide = one.len() - 1;
    for (columns, shown) in [
        (None, one),
        (Some(wide), one),
        (
            Some(wide - 1),
            "  --json      Print all of the configuration, as the launch reads\n              it.\n",
        ),
        (
            Some(44),
            "  --json      Print all of the\n              configuration, as the launch\n              \
             reads it.\n",
        ),
        (
            Some(43),
            "  --json\n      Print all of the configuration, as\n      the launch reads it.\n",
        ),
    ] {
        assert_eq!(row(&painted(columns)), shown, "{columns:?}");
    }
    // The backticks that are kept where nothing is painted take a column each.
    let plain = |columns| Sheet {
        columns,
        ..captured()
    };
    assert_eq!(
        row(&plain(None)),
        "  --json      Print `all` of the configuration, as the launch reads it.\n"
    );
    assert_eq!(
        row(&plain(Some(wide))),
        "  --json      Print `all` of the configuration, as the launch reads\n              it.\n"
    );
}

/// No row of the help passes the last column of a usual terminal, and each has the same words on
/// any of them.
#[test]
fn every_row_of_the_help_fits_its_terminal_and_keeps_its_words() {
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    for page in PAGES {
        let below = subcommands_of(page.path).into_iter();
        for (key, desc) in page.options.iter().copied().chain(below) {
            let row = |columns| {
                let mut out = String::new();
                item(&mut out, "", key, key.len(), desc, &painted(columns));
                unpainted(&out)
            };
            for columns in [120, 80, 60] {
                let shown = row(Some(columns));
                assert_eq!(words(&shown), words(&row(None)), "{:?}", page.path);
                for line in shown.lines() {
                    assert!(
                        line.chars().count() <= columns || line.trim() == key,
                        "{:?} at {columns}: {line}",
                        page.path
                    );
                }
            }
        }
    }
}

/// Each list a page may hold is folded: its options, its subcommands, and the commands of the whole
/// program.
#[test]
fn every_list_of_the_help_is_folded() {
    for (heading, path) in [
        ("Options:", &["run"][..]),
        ("Subcommands:", &["net"]),
        ("Commands:", &[]),
    ] {
        let widest = |columns| {
            let sheet = painted(columns);
            let shown = match find(path) {
                Some(page) => render(page, &sheet),
                None => top_level(&sheet),
            };
            let shown = unpainted(&shown);
            let rows = shown.lines().skip_while(|line| *line != heading).skip(1);
            let rows = rows.take_while(|line| !line.is_empty());
            rows.map(|line| line.chars().count()).max().expect("rows")
        };
        assert!(widest(None) > 60, "{heading}");
        assert!(widest(Some(60)) <= 60, "{heading}");
    }
}

/// A folded option group changes where a row is PRINTED and nothing else.
///
/// The two halves are what make the fold safe. The rendered page must show the heading and must not
/// give a folded target a line of its own, or the fold did not happen; and `options_of` must still
/// answer every one of them, because that table is what completion walks — a target that stops
/// completing is a capability quietly removed, which is the opposite of what folding is for.
#[test]
fn a_folded_option_group_moves_the_row_without_removing_it() {
    let page = find(&["upgrade"]).expect("upgrade page");
    let rendered = render(page, &captured());
    // Spelled out rather than read back from `OPTION_GROUPS`, so this asserts the members instead
    // of restating the table. Every one of them is here: a member left out could take a line of its
    // own unseen.
    let folded = ["nix", "mise", "distro"];

    assert!(
        rendered.contains("narrow to one channel:"),
        "the heading must be rendered:\n{rendered}"
    );
    for name in folded {
        assert!(
            !rendered
                .lines()
                .any(|l| l.trim_start().starts_with(&format!("{name} "))),
            "`{name}` must not keep an option line of its own:\n{rendered}"
        );
    }
    // The group sits between the operands and the flags, which is where every folded row belongs:
    // they are operands themselves.
    let heading = rendered.find("narrow to one channel:").expect("heading");
    let flag = rendered.find("-a, --app").expect("a flag row");
    assert!(heading < flag, "the group precedes the flags:\n{rendered}");

    let offered: Vec<&str> = crate::help::options_of(&["upgrade"])
        .iter()
        .map(|(f, _)| *f)
        .collect();
    for name in folded {
        assert!(
            offered.contains(&name),
            "`{name}` must still be offered to completion: {offered:?}"
        );
    }
}

#[test]
fn plain_render_emits_no_escapes() {
    let page = find(&["app"]).expect("app page");
    assert!(!render(page, &captured()).contains('\x1b'));
    assert!(!top_level(&captured()).contains('\x1b'));
}

#[test]
fn maybe_help_stops_at_a_double_dash() {
    use std::ffi::OsString;
    let v = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };

    // A leading help flag — or one after a subcommand, or after a non-`--` flag — is sbx's.
    assert!(maybe_help("app", &v(&["--help"])).is_some());
    assert!(maybe_help("app", &v(&["-h"])).is_some());
    assert!(maybe_help("app", &v(&["import", "--help"])).is_some());
    assert!(maybe_help("app", &v(&["run", "--help"])).is_some());
    assert!(maybe_help("stop", &v(&["--all", "--help"])).is_some());

    // A help flag *after* a `--` belongs to the launched command — `sbx app run <name> -- --help`
    // passes `--help` through, so sbx does not intercept it.
    assert!(maybe_help("app", &v(&["run", "demo-app", "--", "--help"])).is_none());
    assert!(maybe_help("app", &v(&["run", "demo-app", "--", "-h"])).is_none());
    // No help flag at all runs the command.
    assert!(maybe_help("app", &v(&["run", "demo-app", "--", "-c"])).is_none());
    assert!(maybe_help("app", &v(&["run", "demo-app"])).is_none());
}

/// The `--verdict` help must name every value the flag accepts.
///
/// The flag parses with [`crate::sandbox::control::LogVerdict::parse`], which takes the whole
/// verdict set, and the completion values and the error messages derive from
/// [`crate::sandbox::control::LogVerdict::TOKENS`]. This page is prose, so it gets a guard instead:
/// a verdict it left out would be a working filter nobody could find.
#[test]
fn the_verdict_option_names_every_verdict_it_accepts() {
    let page = find(&["net", "logs"]).expect("net logs page");
    let (_, text) = page
        .options
        .iter()
        .find(|(name, _)| name.starts_with("--verdict"))
        .expect("the page documents `--verdict`");
    for token in crate::sandbox::control::LogVerdict::TOKENS {
        assert!(
            text.contains(token),
            "`--verdict` accepts `{token}` but its help does not name it: {text}"
        );
    }
}

#[test]
fn every_page_renders_balanced_in_color() {
    // Guard the whole table, not just one page: a future page that forgets a reset is caught.
    for page in PAGES {
        assert_balanced(&render(page, &painted(None)));
    }
}

#[test]
fn paint_synopsis_wraps_only_metavariables() {
    let pal = Palette::colored();
    let painted = paint_synopsis("sbx session stop <id>...|--all [--delay <secs>]", &pal);
    // Each `<…>` span (angle brackets included) is wrapped; literals stay untouched.
    assert!(painted.contains("\x1b[1m<id>\x1b[0m"));
    assert!(painted.contains("\x1b[1m<secs>\x1b[0m"));
    assert!(painted.contains("--all"));
    assert!(!painted.contains("\x1b[1m--all")); // a literal flag is never painted as a metavar

    // A plain palette returns the input byte-for-byte.
    assert_eq!(
        paint_synopsis("sbx session stop <id>...|--all", &Palette::plain()),
        "sbx session stop <id>...|--all"
    );

    // An unterminated `<` is emitted verbatim — never a dangling open span.
    let weird = paint_synopsis("sbx x <unterminated", &pal);
    assert!(weird.ends_with("<unterminated"));
    assert!(!weird.trim_end().ends_with("\x1b["));
}

#[test]
fn paint_inline_code_strips_backticks_and_wraps_the_content() {
    let pal = Palette::colored();
    let painted = paint_inline_code("run `sbx help run` for the `--config` reference", &pal);
    // Backticks are dropped; the inner token is wrapped in the code style + reset.
    assert!(painted.contains("\x1b[36msbx help run\x1b[0m"));
    assert!(painted.contains("\x1b[36m--config\x1b[0m"));
    assert!(
        !painted.contains('`'),
        "backticks must be dropped when styled"
    );

    // A metavariable inside a code span stays literal text (only the whole span is styled).
    let meta = paint_inline_code("Run `sbx help <command>` for details", &pal);
    assert!(meta.contains("\x1b[36msbx help <command>\x1b[0m"));

    // Color off: the string is returned byte-for-byte, backticks kept.
    assert_eq!(
        paint_inline_code("run `sbx help run`", &Palette::plain()),
        "run `sbx help run`"
    );

    // A lone backtick is emitted verbatim — never a dangling open span.
    let weird = paint_inline_code("an `unterminated span", &pal);
    assert!(weird.ends_with("`unterminated span"));
    assert!(!weird.trim_end().ends_with("\x1b["));
}

/// Whether `text` names `phrase` as a whole command rather than as the head of a longer one:
/// `sbx task log` must not be considered advertised by a `sbx task logs` sitting in the prose.
fn names_command(text: &str, phrase: &str) -> bool {
    text.match_indices(phrase).any(|(at, _)| {
        text[at + phrase.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric() && c != '-' && c != '_')
    })
}

/// The inline-code spans of one page: its summary, its option rows and their descriptions,
/// and its details prose. A command is quoted in a span wherever a page names one, so the
/// span is the unit a claim about a command is made in. Read the way [`paint_inline_code`]
/// reads them — the odd halves of a split on the backtick.
fn code_spans_of(page: &Page) -> Vec<&'static str> {
    let mut texts: Vec<&'static str> = vec![page.summary, page.details];
    for &(row, desc) in page.options {
        texts.push(row);
        texts.push(desc);
    }
    texts
        .into_iter()
        .flat_map(|text| text.split('`').skip(1).step_by(2))
        .collect()
}

/// The options the rows of a page name, in each of their spellings.
fn flags_of(page: &Page) -> Vec<String> {
    page.options
        .iter()
        .flat_map(|(names, _)| names.split(&[',', ' ', '|', '='][..]))
        .filter(|t| t.starts_with('-'))
        .map(|t| {
            t.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .to_string()
        })
        .collect()
}

/// Whether a quoted word is shaped like a command name. The table writes them lowercase, so
/// a flag, a metavariable, a dotted key or an example value is not one and is left alone.
fn is_command_word(tok: &str) -> bool {
    tok.starts_with(|c: char| c.is_ascii_lowercase())
        && tok.chars().all(|c| c.is_ascii_lowercase() || c == '-')
}

/// No page sends a reader to a command the binary does not have.
///
/// A page is where a refusal's remediation is written, so a command named here is read at the
/// moment something already failed — and both ways it goes stale are silent. A verb that never
/// existed — a bare `stop`, where the verb is `sbx session stop` — is one. A namespace named
/// without the subcommand it requires is the other: `sbx app <name>` is not a launch, because
/// an app name is never a subcommand — an app may itself be named `run`, and is launched as
/// `sbx app run <name>` either way.
///
/// Both halves are read out of the table rather than from a list kept here. The head of a
/// quoted `sbx …` names a top-level command; and where that command's own page carries no
/// options — the namespaces, whose whole grammar is their subcommands — the word after it names
/// one of them.
#[test]
fn no_page_names_a_command_the_binary_does_not_have() {
    let mut broken: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for page in PAGES {
        let named = |what: String| format!("sbx {}: {what}", page.path.join(" "));
        for span in code_spans_of(page) {
            let mut words = span.split_whitespace();
            if words.next() != Some("sbx") {
                continue;
            }
            let Some(head) = words.next().filter(|w| is_command_word(w)) else {
                continue;
            };
            // `help` is a real verb, and the one with no page of its own.
            if head == "help" {
                continue;
            }
            checked += 1;
            let head = canonical(&[], head);
            let Some(owner) = find(&[head]) else {
                broken.push(named(format!("`{span}` names no command `{head}`")));
                continue;
            };
            // A namespace takes a subcommand and nothing else: its page documents no option
            // or operand of its own, and every word it accepts has a page one level down.
            if !owner.options.is_empty() || children(&[head]).is_empty() {
                continue;
            }
            let Some(next) = words
                .next()
                .filter(|w| is_command_word(w) || w.starts_with(['<', '[']))
            else {
                continue;
            };
            if find(&[head, canonical(&[head], next)]).is_none() {
                broken.push(named(format!(
                    "`{span}` names no `{head}` subcommand `{next}`"
                )));
            }
        }
    }
    assert!(
        broken.is_empty(),
        "these pages quote a command the dispatcher would refuse:\n{}",
        broken.join("\n")
    );
    // A sweep that read no span at all would pass while guarding nothing.
    assert!(checked > 150, "only {checked} quoted commands swept");
}

/// What a namespace page says of its verbs holds for each of them: the `task` page lists the verbs
/// a cage cannot reach, in the help and in the guide, and every verb whose own page says
/// `(host-only)` is on both lists.
#[test]
fn the_task_pages_list_every_host_only_verb() {
    let guide = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs-site/docs/guide/cli/task.md"
    );
    let guide = std::fs::read_to_string(guide).expect("the `task` page of the guide");
    let help = find(&["task"]).expect("the `task` page").details;
    let host_only: Vec<&str> = PAGES
        .iter()
        .filter(|p| p.path.first() == Some(&"task") && p.summary.contains("(host-only)"))
        .filter_map(|p| p.path.get(1).copied())
        .collect();
    assert!(host_only.len() > 3, "{host_only:?}");
    for (text, at) in [(help, "the help"), (guide.as_str(), "the guide")] {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let (before, _) = flat.split_once("**host-only**").expect("the list");
        let list = before.rsplit(". ").next().unwrap_or(before);
        let missing: Vec<_> = host_only
            .iter()
            .filter(|verb| !list.contains(&format!("`{verb}`")))
            .collect();
        assert!(missing.is_empty(), "{at} leaves out {missing:?}: {list}");
    }
}

/// The page of a feed `[observe] record` keeps says so. Without it, a reader takes what the feed
/// holds for gone with the session, when it is on disk and `sbx logs` reads it.
#[test]
fn the_page_of_a_recorded_feed_says_what_keeps_it() {
    let feeds: Vec<&Page> = PAGES
        .iter()
        .filter(|p| p.path.last() == Some(&"logs") && p.path != ["session", "logs"])
        .collect();
    assert!(feeds.len() >= 6, "only {} pages of a feed", feeds.len());
    let silent: Vec<String> = feeds
        .iter()
        .filter(|p| !p.details.contains("`[observe] record`"))
        .map(|p| p.path.join(" "))
        .collect();
    assert!(silent.is_empty(), "{silent:?}");
}

/// Each argument a usage line asks for has a row that says what it is, as each option has. An
/// argument is looked for by any of the forms it is offered under, `<url|tcp://host:port>` by its
/// `<url>`. An option's value is described by the row of the option, and a verb named in a
/// namespace's usage line has a page of its own. `sbx mise` hands its arguments to another program.
#[test]
fn every_argument_of_a_usage_line_has_a_row() {
    let value = regex::Regex::new(r"(?:--?[A-Za-z-]+[ =]|[=:])<[^>]*>").expect("the value pattern");
    let argument = regex::Regex::new(r"<([^>]+)>").expect("the argument pattern");
    let (mut bare, mut read) = (Vec::new(), 0);
    for page in PAGES {
        let namespace = page.options.is_empty() && !children(page.path).is_empty();
        if namespace || page.path == ["mise"] {
            continue;
        }
        let usage = page.synopsis.split(" | ").next().unwrap_or_default();
        let usage = value.replace_all(usage, "");
        for found in argument.captures_iter(&usage) {
            read += 1;
            let named = |form: &str| page.options.iter().any(|(name, _)| name.contains(form));
            let described = named(&found[0])
                || found[1].split('|').any(|form| {
                    named(&format!("<{form}>"))
                        || page.options.iter().any(|(name, _)| *name == form)
                });
            if !described {
                bare.push(format!("{}: {}", page.path.join(" "), &found[0]));
            }
        }
    }
    assert!(bare.is_empty(), "{bare:?}");
    assert!(read > 50, "only {read} arguments read");
}

/// The description of an option is one run of text. A line break in one starts the next line at the
/// left margin, under the prose, where the options are aligned in a column.
#[test]
fn no_option_description_breaks_its_line() {
    let broken: Vec<String> = PAGES
        .iter()
        .flat_map(|page| page.options.iter().map(move |option| (page, option)))
        .filter(|(_, (name, said))| name.contains('\n') || said.contains('\n'))
        .map(|(page, (name, _))| format!("{}: {name}", page.path.join(" ")))
        .collect();
    assert!(broken.is_empty(), "{broken:?}");
}

/// A bundle is a file taken from elsewhere, so the page read before importing one names what it can
/// have run, and not only what it installs.
#[test]
fn the_bundle_page_names_what_a_bundle_runs() {
    let details = find(&["bundle"]).expect("the `bundle` page").details;
    for field in ["`provision`", "`service`", "`[task.<name>]`"] {
        assert!(details.contains(field), "{field}: {details}");
    }
}

/// One Rust source with the line breaks a quoted span may wrap across closed up: leading
/// whitespace, a comment's `///`/`//!`/`//` continuation marker, and a string literal's trailing
/// `\` (with the `\n` a page's prose puts before it) are dropped, and the lines are joined by a
/// single space.
///
/// A quoted command is written the way prose is written, so it wraps like prose: the same span
/// crosses a line break in a doc comment and in a diagnostic alike. Splitting such a file line by
/// line would cut the span in two and sweep neither half, which is silence reported as a pass.
fn unwrapped_source(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, raw) in text.lines().enumerate() {
        let mut line = raw.trim_start();
        for marker in ["///", "//!", "//"] {
            if let Some(rest) = line.strip_prefix(marker) {
                line = rest.trim_start();
                break;
            }
        }
        let line = line.trim_end();
        let line = line.strip_suffix('\\').unwrap_or(line);
        let line = line.strip_suffix("\\n").unwrap_or(line);
        if i > 0 {
            out.push(' ');
        }
        out.push_str(line);
    }
    out
}

/// The inline-code spans of a source that quote an `sbx` command: each opens with a backtick and
/// `sbx`, and runs to the next backtick.
///
/// Found by their opening rather than by pairing backticks from the top of the file, because a
/// source is not one text the way a page's prose is: a lone backtick in a char literal or a message
/// flips every pairing after it, and a split on the backtick then reads each command quoted beyond
/// it as prose and each stretch of prose as a span, so the rest of that file goes unchecked without
/// a word.
fn sbx_spans(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices("`sbx").filter_map(|(at, _)| {
        let span = &text[at + 1..];
        span.find('`').map(|end| &span[..end])
    })
}

/// A command quoted after a lone backtick is still read, where pairing backticks from the top of
/// the file takes it for prose.
#[test]
fn a_command_quoted_after_a_lone_backtick_is_still_read() {
    let text = "let tick = '`'; // run `sbx session stop`, then `sbx gc`";
    assert_eq!(
        sbx_spans(text).collect::<Vec<_>>(),
        ["sbx session stop", "sbx gc"]
    );
}

/// No source sends a reader to a command the binary does not have, either.
///
/// [`no_page_names_a_command_the_binary_does_not_have`] guards the help table, which is where a
/// remedy is *documented*. The same remedy is also *printed* — by the refusal itself, and by the
/// hint under it — and explained in the comments beside the code that prints it, and none of those
/// are pages. A refusal could send the user to a top-level `stop` verb while its own page says
/// `sbx session stop`: the page sweep reads the page and has nothing to say about the message.
///
/// The unit is the same inline-code span, taken here from every `.rs` file in the crate, so a
/// diagnostic, a doc comment and an ordinary comment are all held to it — a comment naming a verb
/// is what the next reader of that code repeats into a message.
///
/// Only the *top-level* verb is checked. The page sweep's second half — a namespace named without
/// the subcommand it requires — is not applied to the sources: the comments write `sbx app <name>`
/// throughout as shorthand for a launch, where the verb is `sbx app run <name>`.
#[test]
fn no_source_names_a_command_the_binary_does_not_have() {
    let mut broken: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for path in crate::testutil::crate_sources() {
        let text = unwrapped_source(&std::fs::read_to_string(&path).expect("a crate source"));
        let shown = path.display().to_string();
        for span in sbx_spans(&text) {
            let mut words = span.split_whitespace();
            if words.next() != Some("sbx") {
                continue;
            }
            let Some(head) = words.next().filter(|w| is_command_word(w)) else {
                continue;
            };
            // `help` is a real verb, and the one with no page of its own.
            if head == "help" {
                continue;
            }
            checked += 1;
            let head = canonical(&[], head);
            if find(&[head]).is_none() {
                broken.push(format!("{shown}: `{span}` names no command `{head}`"));
            }
        }
    }
    assert!(
        broken.is_empty(),
        "these sources quote a command the dispatcher would refuse:\n{}",
        broken.join("\n")
    );
    // A sweep that read no span at all would pass while guarding nothing.
    assert!(checked > 150, "only {checked} quoted commands swept");
}

/// The words of a command that are its own, `sbx` left out: those before what joins it to another
/// command, a redirection, a comment, or the `--` that gives the rest to a program.
fn own_words(command: &str) -> Vec<&str> {
    let mut words = Vec::new();
    for word in command.split_whitespace().skip(1) {
        if matches!(word, "|" | "||" | "&&" | "&" | "--") || word.starts_with(['#', '>']) {
            break;
        }
        let bare = word.trim_end_matches(';');
        words.extend((!bare.is_empty()).then_some(bare));
        if bare != word {
            break;
        }
    }
    words
}

/// Why `command` is none the binary takes, or `None`: a verb it does not have, or an option that no
/// page of that verb lists. Several names with `|` between them are each read in turn.
fn misquoted(command: &str) -> Option<String> {
    let mut words = own_words(command).into_iter().peekable();
    // `help` is a real verb, and the one with no page of its own.
    words.next_if_eq(&"help");
    let mut paths: Vec<Vec<&str>> = vec![Vec::new()];
    while let [path] = paths.as_slice()
        && !children(path).is_empty()
        && let Some(names) = words.next_if(|word| word.split('|').all(is_command_word))
    {
        let named: Vec<Vec<&str>> = names
            .split('|')
            .map(|name| [path.as_slice(), &[canonical(path, name)]].concat())
            .collect();
        if let Some(missing) = named.iter().find(|path| find(path).is_none()) {
            // What a verb takes beside its subcommands is an operand of its own.
            let operand = find(path).is_some_and(|page| !page.options.is_empty());
            return (!operand).then(|| format!("there is no `sbx {}`", missing.join(" ")));
        }
        paths = named;
    }
    // What follows `mise` is given to it as it is.
    if matches!(paths[0].as_slice(), [] | ["mise"]) {
        return None;
    }
    let listed: Vec<String> = PAGES
        .iter()
        .filter(|page| {
            paths
                .iter()
                .any(|path| path.starts_with(page.path) || page.path.starts_with(path))
        })
        .flat_map(flags_of)
        .collect();
    words
        .flat_map(|word| word.split(['|', '/']))
        .map(|word| {
            let name = word.split('=').next().unwrap_or(word);
            name.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        })
        .find(|name| {
            name.trim_start_matches('-')
                .starts_with(|c: char| c.is_ascii_lowercase())
                && name.starts_with('-')
                && !matches!(*name, "-h" | "--help")
                && !listed.iter().any(|flag| flag == name)
        })
        .map(|flag| format!("`sbx {}` takes no `{flag}`", paths[0].join(" ")))
}

/// Each way a command is misquoted is told, and what is well quoted is not.
#[test]
fn a_quoted_command_is_read_to_its_options() {
    for (command, wrong) in [
        ("sbx stop", Some("there is no \u{60}sbx stop`")),
        ("sbx help stop", Some("there is no \u{60}sbx stop`")),
        ("sbx session halt", Some("there is no `sbx session halt`")),
        (
            "sbx net allow|refuse <rule>",
            Some("there is no `sbx net refuse`"),
        ),
        (
            "sbx gc --everything",
            Some("`sbx gc` takes no `--everything`"),
        ),
        ("sbx gc [-p|--prune]", Some("`sbx gc` takes no `-p`")),
        (
            "sbx net allow a.test -x",
            Some("`sbx net allow` takes no `-x`"),
        ),
        ("sbx gc --prune; sort --reverse log", None),
        ("sbx gc --prune | tee -a log", None),
        ("sbx gc # --everything", None),
        ("sbx run --detach -- npm test --watch", None),
        ("sbx mise use -g aqua:jq", None),
        ("sbx projects ls --json", None),
        ("sbx upgrade nix --dry-run", None),
        ("sbx help net allow", None),
        ("sbx <command> --help", None),
    ] {
        assert_eq!(misquoted(command).as_deref(), wrong, "{command}");
    }
}

/// The commands a guide page or a README quotes, each with the line its paragraph ends on or its
/// own starts on: the code spans of its prose, and the lines of its blocks that are typed, which a
/// `console` one writes after a `$`.
fn commands_of_a_page(page: &str) -> Vec<(usize, String)> {
    let mut commands = Vec::new();
    let mut prose = String::new();
    let mut fence: Option<&str> = None;
    let mut typed: Option<(usize, String)> = None;
    let lines = page.lines().chain([""]).enumerate();
    for (at, line) in lines.map(|(at, line)| (at + 1, line.trim())) {
        if let Some(language) = line.strip_prefix("```") {
            fence = fence.is_none().then_some(language);
        }
        if line.is_empty() || line.starts_with("```") {
            commands.extend(sbx_spans(&prose).map(|span| (at, span.to_string())));
            prose.clear();
            continue;
        }
        let Some(language) = fence else {
            prose.extend([line, " "]);
            continue;
        };
        let (start, before) = typed.take().unwrap_or((at, String::new()));
        let whole = before + line;
        if let Some(begun) = whole.strip_suffix('\\') {
            typed = Some((start, begun.to_string()));
            continue;
        }
        let command = match language {
            "toml" | "json" | "mermaid" | "markdown" => None,
            "console" => whole.strip_prefix("$ "),
            _ => Some(whole.strip_prefix("$ ").unwrap_or(&whole)),
        };
        // A variable set for the command stands before it.
        let command = command.map(|command| {
            command.trim_start_matches(|c: char| c.is_ascii_uppercase() || c == '_')
        });
        commands.extend(
            command
                .and_then(|command| match command.strip_prefix('=') {
                    Some(value) => value.split_once(' ').map(|(_, command)| command),
                    None => Some(command),
                })
                .filter(|command| command.starts_with("sbx "))
                .map(|command| (start, command.to_string())),
        );
    }
    commands
}

/// The commands the comments of a shipped file quote, each with its line: their code spans, and the
/// lines set in by three spaces or more.
fn commands_of_comments(file: &str) -> Vec<(usize, String)> {
    let mut commands = Vec::new();
    let mut prose = String::new();
    for (at, line) in file.lines().chain([""]).enumerate() {
        let comment = line.trim_start().strip_prefix('#').unwrap_or("");
        let said = comment.trim();
        if comment.starts_with("   ") && said.starts_with("sbx ") {
            commands.push((at + 1, said.to_string()));
        }
        if said.is_empty() {
            commands.extend(sbx_spans(&prose).map(|span| (at, span.to_string())));
            prose.clear();
        } else {
            prose.extend([said, " "]);
        }
    }
    commands
}

/// A command is found wherever a page or a comment writes one, and the output beside it is not
/// taken for one.
#[test]
fn the_commands_of_a_document_are_found_in_each_of_its_places() {
    let page = "Run `sbx gc\n--all` then `git gc`.\n\n```sh\nX=1 sbx run \\\n  -- true\n```\n\
        ```console\n$ sbx path\nsbx on-disk locations\n```\n```\nsbx gc [--prune]\n```\n\
        ```toml\nsbx = \"no command\"\n```\nLast, `sbx web`.";
    let found = commands_of_a_page(page);
    let found: Vec<_> = found.iter().map(|(at, c)| (*at, c.as_str())).collect();
    assert_eq!(
        found,
        [
            (3, "sbx gc --all"),
            (5, "sbx run -- true"),
            (9, "sbx path"),
            (13, "sbx gc [--prune]"),
            (19, "sbx web"),
        ]
    );
    let file =
        "# sbx runs it. See `sbx net\n# rules`:\n#\n#     sbx app run x\nname = \"x\"\n# `sbx gc`";
    let found = commands_of_comments(file);
    let found: Vec<_> = found.iter().map(|(at, c)| (*at, c.as_str())).collect();
    assert_eq!(
        found,
        [(2, "sbx net rules"), (4, "sbx app run x"), (6, "sbx gc")]
    );
}

/// What a page quotes that is no command it offers: a refusal it shows, or words sbx prints.
const QUOTED_TO_BE_REFUSED: &[(&str, &str)] = &[
    ("cli/storage.md", "sbx storage use --size"),
    ("configuration/fs.md", "sbx fs rules"),
    (".md", "sbx egress refused this request"),
];

/// The guide, the READMEs and the files an app is imported from offer no command the binary would
/// refuse: each verb they write has a page, and each option is on it.
///
/// The help pages and the sources are held to the same by
/// [`no_page_names_a_command_the_binary_does_not_have`] and
/// [`no_source_names_a_command_the_binary_does_not_have`]. A reader takes a command from here to a
/// shell as it is written.
#[test]
fn no_document_offers_a_command_the_binary_does_not_have() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = crate::testutil::files_under(&root.join("docs-site/docs/guide"), &["md"]);
    files.extend(crate::testutil::files_under(
        &root.join("examples"),
        &["md", "toml"],
    ));
    files.push(root.join("README.md"));
    let mut broken: Vec<String> = Vec::new();
    let mut excused = std::collections::BTreeSet::new();
    let mut checked = [0usize; 2];
    for path in files {
        let Some(text) = crate::testutil::read_listed(&path) else {
            continue;
        };
        let shown = path.display().to_string();
        let page = shown.ends_with(".md");
        let commands = if page {
            commands_of_a_page(&text)
        } else {
            commands_of_comments(&text)
        };
        checked[usize::from(page)] += commands.len();
        for (at, command) in commands {
            let Some(why) = misquoted(&command) else {
                continue;
            };
            match QUOTED_TO_BE_REFUSED
                .iter()
                .find(|(file, text)| shown.ends_with(file) && command.starts_with(text))
            {
                Some(known) => _ = excused.insert(known),
                None => broken.push(format!("{shown}:{at}: `{command}`: {why}")),
            }
        }
    }
    assert!(
        broken.is_empty(),
        "these documents offer a command the binary would refuse:\n{}",
        broken.join("\n")
    );
    assert_eq!(
        excused.len(),
        QUOTED_TO_BE_REFUSED.len(),
        "a quotation left aside is no longer there, or is a command now: {excused:?}"
    );
    // A sweep that read no command at all would pass while guarding nothing.
    assert!(checked[0] > 900, "only {checked:?} quoted commands swept");
    assert!(checked[1] > 1500, "only {checked:?} quoted commands swept");
}

/// The `config add` page redirects a rule *write* to the verb that owns it, and the same paragraph
/// tells the reader how a rule comes back out. The second half is a claim about the table's own
/// removal verbs, and it goes stale when one is added: the page would say `sbx config rm` is the
/// only way out, while `sbx net unallow|undeny|unmute` and `sbx proc unallow|undeny` each have a
/// page and are dispatched.
///
/// Asserted against what the code declares rather than against lists kept here. The namespaces
/// are those whose rule lists `config add` hands to their own verbs
/// ([`crate::config::manage::RULE_LISTS`]), so a rule list redirected tomorrow is one this
/// paragraph has to account for; and a removal verb is the `un` form of one of those verbs that the
/// namespace has, so an `unlock` or an `unuse` is not taken for one. Each is looked for under its
/// own namespace, in a quoted command whose verb may be an alternation (`sbx net
/// unallow|undeny|unmute`): a `sbx net unallow` on the page does not account for `sbx proc
/// unallow`.
#[test]
fn the_config_add_page_accounts_for_every_rule_removal_verb() {
    let page = find(&["config", "add"]).expect("the `config add` page");
    // Every `(namespace, verb)` a quoted `sbx <namespace> <verb>[|<verb>…]` on the page names.
    let named: Vec<(&str, &str)> = code_spans_of(page)
        .into_iter()
        .flat_map(|span| {
            let mut words = span.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some("sbx"), Some(namespace), Some(verbs)) => {
                    verbs.split('|').map(|verb| (namespace, verb)).collect()
                }
                _ => Vec::new(),
            }
        })
        .collect();
    let mut unnamed: Vec<String> = Vec::new();
    let mut removals = 0usize;
    for &(_, namespace, verbs) in crate::config::manage::RULE_LISTS {
        let offered = subcommands_of(&[namespace]);
        for verb in verbs {
            let removal = format!("un{verb}");
            if !offered.iter().any(|(name, _)| *name == removal) {
                continue;
            }
            removals += 1;
            if !named.contains(&(namespace, removal.as_str())) {
                unnamed.push(format!("sbx {namespace} {removal}"));
            }
        }
    }
    assert!(
        unnamed.is_empty(),
        "the `config add` page describes removal without naming these verbs, which take a \
         rule back out in the vocabulary it was written in: {unnamed:?}"
    );
    assert!(removals >= 5, "only {removals} removal verbs found");
}

#[test]
fn the_alias_table_is_well_formed() {
    for &(parent, alias, name) in ALIASES {
        assert!(
            is_command_path(parent),
            "the path {alias:?} is read under, {parent:?}, is not a command"
        );
        let mut spelled = parent.to_vec();
        spelled.push(alias);
        assert!(
            find(&spelled).is_none(),
            "{spelled:?} has a page of its own — an alias must not shadow a command"
        );
        assert_ne!(alias, name, "{spelled:?} cannot stand for itself");
        assert_eq!(
            canonical(parent, name),
            name,
            "{spelled:?} stands for {name:?}, which is itself an alias — aliases must not chain"
        );
        assert_eq!(
            ALIASES
                .iter()
                .filter(|(p, a, _)| *p == parent && *a == alias)
                .count(),
            1,
            "{spelled:?} is declared more than once"
        );
    }
}

#[test]
fn every_alias_is_advertised_on_the_page_that_owns_it() {
    // An accepted spelling nobody documents is left to be discovered by trial, and — worse — reads
    // as if the surface it belongs to were the one exception. The page that owns the canonical name
    // carries the mention.
    for &(parent, alias, name) in ALIASES {
        let mut canonical_path = parent.to_vec();
        canonical_path.push(name);
        let page =
            find(&canonical_path).unwrap_or_else(|| panic!("{canonical_path:?} has no page"));
        let mut prose = format!("{}\n{}\n{}", page.synopsis, page.summary, page.details);
        for (flag, desc) in page.options {
            prose.push_str(&format!("\n{flag}\n{desc}"));
        }
        let spelled = format!(
            "sbx {}",
            parent
                .iter()
                .copied()
                .chain([alias])
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert!(
            names_command(&prose, &spelled),
            "{:?}: the page must advertise `{spelled}`",
            page.path
        );
    }
}

#[test]
fn an_alias_resolves_to_the_page_of_the_name_it_stands_for() {
    fn v(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }
    assert_eq!(resolve_path("plugins", &v(&["ls"])), ["plugins", "list"]);
    assert_eq!(
        resolve_path("plugins", &v(&["store", "ls"])),
        ["plugins", "store", "list"]
    );
    assert_eq!(resolve_path("sessions", &v(&[])), ["session"]);
    // An alias below an alias: each level is folded before the next is looked up, so the
    // subcommand is read under `session` rather than under the `sessions` the user typed.
    assert_eq!(resolve_path("sessions", &v(&["list"])), ["session", "ls"]);
    assert_eq!(resolve_path("tasks", &v(&["log"])), ["task", "logs"]);
    // A canonical name is untouched, and an unknown token still stops the descent at the
    // deepest page that exists.
    assert_eq!(
        resolve_path("plugins", &v(&["store", "add"])),
        ["plugins", "store", "add"]
    );
    assert_eq!(resolve_path("plugins", &v(&["bogus"])), ["plugins"]);
    // A top-level alias is a command, so the help flag is intercepted before dispatch.
    assert!(is_command("sessions"));
    assert!(!is_command("bogus"));
}

/// The subcommand spellings one match arm accepts: the string literals left of its `=>`,
/// flags dropped. `Some("list") | Some("ls") =>` and `Some("list" | "ls") =>` both yield
/// `["list", "ls"]`; an arm that accepts one name yields one, and carries no alias.
fn arm_names(line: &str) -> Vec<&str> {
    let Some((head, _)) = line.split_once("=>") else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut rest = head;
    while let Some(open) = rest.find('"') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else { break };
        names.push(&after[..close]);
        rest = &after[close + 1..];
    }
    names.retain(|n| !n.starts_with('-'));
    names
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

/// A pattern rustfmt broke across lines is read whole, in each of the shapes it breaks one into;
/// a comment, an argument list or a neighbouring arm above it is not part of it.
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
    let read: Vec<(usize, Vec<&str>)> =
        arms.iter().map(|(at, arm)| (*at, arm_names(arm))).collect();
    assert_eq!(
        read,
        [
            (1, vec!["list", "ls", "enumerate"]),
            (5, vec!["remove", "rm"]),
            (9, vec!["show"]),
            (13, vec!["edit"]),
            (16, vec!["new", "add"]),
            (18, vec!["session", "sessions"]),
        ]
    );
}

/// Where every dispatcher lives and what it dispatches below: the source path relative to
/// `src/cli`, the function, and the command path its match arms are subcommands of. One file may
/// hold two (`plugins`, and the `store` namespace under it). A dispatcher missing from this list
/// is not silently unchecked — an alias arm found outside every listed function fails the scan.
///
/// The path is relative rather than a bare file name because a verb family split into `<verb>.rs`
/// beside a `<verb>/` puts more than one `logs.rs` under `src/cli`, and a bare name would key both
/// of them onto the same row.
const DISPATCHERS: &[(&str, &str, &[&str])] = &[
    ("mod.rs", "dispatch", &[]),
    ("app.rs", "app_cmd", &["app"]),
    ("fs.rs", "fs_cmd", &["fs"]),
    ("net.rs", "net_cmd", &["net"]),
    ("plugins.rs", "plugins_cmd", &["plugins"]),
    ("plugins.rs", "plugins_store", &["plugins", "store"]),
    ("proc.rs", "proc_cmd", &["proc"]),
    ("proc.rs", "proc_pending", &["proc", "pending"]),
    ("projects.rs", "projects_cmd", &["projects"]),
    ("secret.rs", "secret_cmd", &["secret"]),
    ("session.rs", "session_cmd", &["session"]),
    ("sshagent.rs", "ssh_agent_cmd", &["ssh-agent"]),
    ("storage.rs", "storage_cmd", &["storage"]),
    ("task.rs", "task_cmd", &["task"]),
];

/// The half-open line range a top-level `fn` occupies in `text`: its signature through the
/// closing brace in column 0.
///
/// A range must end at that brace, not run to the end of the file: an unterminated one would
/// swallow the arms of every function below it, which turns a real mismatch into a pass.
fn body_lines(text: &str, func: &str) -> std::ops::Range<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let signature = format!("fn {func}(");
    let start = lines
        .iter()
        .position(|l| {
            l.starts_with(&signature) || l.starts_with(&format!("pub(crate) {signature}"))
        })
        .unwrap_or_else(|| panic!("no `fn {func}` in the dispatcher sources"));
    let end = lines[start..]
        .iter()
        .position(|l| *l == "}")
        .map(|at| start + at)
        .unwrap_or_else(|| panic!("`fn {func}` has no closing brace in column 0"));
    start..end
}

/// Every verb the dispatchers accept, read out of their sources: `(parent path, its spellings,
/// where it was read)`, one entry per match arm, the canonical spelling first.
///
/// Two shapes carry a subcommand. A namespace dispatcher matches an `Option<&str>`, so
/// its arms are recognized by the `Some(` before the `=>` — which also keeps the scan off the
/// arms that map an *option value* (`--source session|manual`). The top-level dispatcher
/// matches a plain `&str`, so its arms are read without that marker, from its function alone.
///
/// A text scan is a net, not a proof: an alias spelled some third way would slip past it. It
/// holds the shapes the code actually uses, and fails the moment one of them grows a spelling
/// the table does not know.
fn dispatched_arms() -> Vec<(&'static [&'static str], Vec<String>, String)> {
    let cli = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli");

    let mut arms = Vec::new();
    for source in crate::testutil::cli_sources() {
        let file = source
            .strip_prefix(&cli)
            .unwrap_or(&source)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&source).expect("a dispatcher source is readable");
        let dispatchers: Vec<(&[&str], std::ops::Range<usize>)> = DISPATCHERS
            .iter()
            .filter(|(f, _, _)| *f == file)
            .map(|(_, func, parent)| (*parent, body_lines(&text, func)))
            .collect();
        // Two dispatchers in one file must not overlap: a range that reached into the next
        // function would read its arms under the wrong parent, and a mismatch would pass.
        for (i, (parent, body)) in dispatchers.iter().enumerate() {
            for (other, next) in &dispatchers[i + 1..] {
                assert!(
                    body.end <= next.start || next.end <= body.start,
                    "in {file}, the bodies read for {parent:?} and {other:?} overlap"
                );
            }
        }

        for (i, line) in logical_arms(&text) {
            let line = line.as_str();
            let within = dispatchers.iter().find(|(_, body)| body.contains(&i));
            // Outside a known dispatcher only the `Some(...)` shape is read, so an arm that
            // maps an option value to a variant is not mistaken for a subcommand alias.
            let marked = line
                .split_once("=>")
                .is_some_and(|(head, _)| head.contains("Some("));
            if within.is_none() && !marked {
                continue;
            }
            let names = arm_names(line);
            if names.is_empty() {
                continue;
            }
            let parent = match within {
                Some((parent, _)) => *parent,
                None => {
                    assert!(
                        names.len() < 2,
                        "src/cli/{file}:{} dispatches {names:?} from outside every function \
                         DISPATCHERS lists — add it, so its aliases are checked too",
                        i + 1
                    );
                    continue;
                }
            };
            arms.push((
                parent,
                names.iter().map(|n| (*n).to_string()).collect(),
                format!("src/cli/{file}:{}", i + 1),
            ));
        }
    }
    arms
}

/// Every pair of spellings the dispatchers accept for one verb: `(parent path, first spelling,
/// second spelling, where it was read)`, from [`dispatched_arms`].
fn dispatched_alias_pairs() -> Vec<(&'static [&'static str], String, String, String)> {
    let mut pairs = Vec::new();
    for (parent, names, at) in dispatched_arms() {
        for other in &names[1..] {
            pairs.push((parent, names[0].clone(), other.clone(), at.clone()));
        }
    }
    pairs
}

#[test]
fn every_verb_a_namespace_dispatcher_runs_has_a_page() {
    // A verb with no page of its own answers `sbx help <verb>` with "no help for", its `--help`
    // shows its parent's page, and its completion offers its parent's options: the help, the
    // error synopses and the completion all derive from the page table.
    let arms: Vec<_> = dispatched_arms()
        .into_iter()
        .filter(|(parent, _, _)| !parent.is_empty())
        .collect();
    assert!(
        arms.len() >= 60,
        "the scan found only {} namespace arms — its shapes no longer match the dispatchers",
        arms.len()
    );
    let missing: Vec<String> = arms
        .iter()
        .filter(|(parent, names, _)| {
            !names.iter().any(|name| {
                let mut path = parent.to_vec();
                path.push(name.as_str());
                find(&path).is_some()
            })
        })
        .map(|(parent, names, at)| format!("{at}: sbx {} {names:?}", parent.join(" ")))
        .collect();
    assert!(missing.is_empty(), "verbs with no page: {missing:#?}");
}

#[test]
fn every_dispatched_alias_is_declared_in_the_table() {
    // The dispatchers own what they accept; this table owns what help, completion and the
    // option lists resolve. A spelling in one and not the other is a verb that runs but whose
    // `--help` lands on its parent's page — the bug this table was written for. Both
    // directions are checked: an undeclared alias resolves to nothing, and a declared one no
    // dispatcher accepts documents a verb that refuses to run.
    let pairs = dispatched_alias_pairs();
    assert!(
        pairs.len() >= 19,
        "the scan found only {} alias arms — its shapes no longer match the dispatchers",
        pairs.len()
    );
    for (parent, a, b, at) in &pairs {
        let declared = ALIASES.iter().any(|(p, alias, name)| {
            p == parent && ((alias == a && name == b) || (alias == b && name == a))
        });
        assert!(
            declared,
            "{at} accepts both {a:?} and {b:?} under {parent:?}, which ALIASES does not declare"
        );
    }
    for &(parent, alias, name) in ALIASES {
        assert!(
            pairs.iter().any(|(p, a, b, _)| *p == parent
                && ((a == alias && b == name) || (a == name && b == alias))),
            "no dispatcher accepts {alias:?} for {name:?} under {parent:?}"
        );
    }
}

#[test]
fn top_level_commands_are_listed_alphabetically() {
    // Parse the rendered command column and assert its order — the user-visible property.
    let plain = top_level(&captured());
    let block = plain
        .split_once("Commands:\n")
        .and_then(|(_, rest)| rest.split_once("\n\nRun "))
        .map(|(cmds, _)| cmds)
        .expect("command block");
    let listed: Vec<&str> = block
        .lines()
        .map(|l| l.split_whitespace().next().unwrap())
        .collect();
    let mut sorted = listed.clone();
    sorted.sort_unstable();
    assert_eq!(
        listed, sorted,
        "top-level commands must render alphabetically"
    );
    // Every command is present (nothing dropped), and the declaration order was reordered.
    assert_eq!(
        listed.len(),
        PAGES.iter().filter(|p| p.path.len() == 1).count()
    );
}

/// Whether the sentence a run of flags sits in denies it rather than offering it ("There is no
/// `--purge`/`--gc` pair here"): the word `no`, whatever its case, in the prose from the start of
/// that sentence (a `.`, `!`, `?` or line break ends one) up to the run. The prose only, and the
/// word only: a `no` inside a code span, a flag (`--no-trust`) or a hyphenated word (`no-op`)
/// denies nothing, nor does a word that merely ends in it.
fn denies_the_run(details: &str, at: usize) -> bool {
    let sentence_start = details[..at]
        .rfind(['.', '!', '?', '\n'])
        .map_or(0, |i| i + 1);
    details[sentence_start..at]
        .split('`')
        .step_by(2)
        .flat_map(|prose| prose.split(|c: char| !c.is_alphanumeric() && c != '-'))
        .any(|word| word.eq_ignore_ascii_case("no"))
}

/// A run is denied only by the word `no` in its own sentence, whatever its case, and not by a word
/// that merely ends in it, by a `no` inside a flag or a code span, or by a `no` in the sentence
/// before, however that one ends.
#[test]
fn only_its_own_sentence_saying_no_denies_a_run() {
    let cases = [
        ("There is no `--purge`/`--gc` pair here", true),
        ("No `--purge`/`--gc` pair here", true),
        ("Play the piano with `-l`/`-g`", false),
        ("Pass `--no-trust`/`--trust`", false),
        ("A no-op unless `-l`/`-g`", false),
        ("Set `mode = no`, then pass `-l`/`-g`", false),
        ("Is there no default? Pass `-l`/`-g`", false),
        ("There is no default! Pass `-l`/`-g`", false),
        ("There is no default. Pass `-l`/`-g`", false),
        ("There is no default\nPass `-l`/`-g`", false),
    ];
    let wrong: Vec<&str> = cases
        .iter()
        .filter(|(text, denied)| denies_the_run(text, text.find("`/`").unwrap()) != *denied)
        .map(|(text, _)| *text)
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A run of flags the prose offers together must be flags that page actually takes.
///
/// A page that groups three flags of which its verb takes two sends the reader who tries the third
/// to an unknown-option error. A wrong flag is worse than a missing one, because it is spent before
/// it is doubted.
///
/// The unit is the **run**, not the lone mention, and that is what makes this checkable: prose
/// legitimately names another command's flag in passing ("`sbx proc rules` lists the live
/// `--session` overlay"), and no syntactic rule tells that apart from a claim about this page. But
/// a slash-joined run — `` `-l`/`-g`/`-c` `` — is one sentence offering one set, so every member
/// answers for the same page. A page inherits its ancestors' rows and speaks for its descendants',
/// since a namespace page describes what its subcommands take.
#[test]
fn no_page_offers_a_run_of_flags_one_of_which_it_does_not_take() {
    let mut wrong: Vec<String> = Vec::new();
    for page in PAGES {
        let mut allowed: Vec<String> = Vec::new();
        for other in PAGES {
            if page.path.starts_with(other.path) || other.path.starts_with(page.path) {
                allowed.extend(flags_of(other));
            }
        }
        // A run is `<code>`/`<code>`[/`<code>`…]: the separator is what marks the members as one
        // offer rather than as separate mentions. A page may also name a run to say it does *not*
        // take it ("There is no `--purge`/`--gc` pair here, unlike `sbx app rm`"), which is a
        // correct sentence about the same tokens — so a run the prose denies is not one it offers.
        let details = page.details;
        for (at, run) in details
            .match_indices("`/`")
            .map(|(i, _)| (i, &details[i..]))
        {
            if denies_the_run(details, at) {
                continue;
            }
            // Rebuild each side of a separator into the token it names.
            let before = details[..at].rsplit('`').next().unwrap_or("");
            let after = run
                .trim_start_matches("`/`")
                .split('`')
                .next()
                .unwrap_or("");
            for token in [before, after] {
                let token = token.trim();
                if token.len() > 1
                    && token.starts_with('-')
                    && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !allowed.iter().any(|a| a == token)
                {
                    wrong.push(format!("{}: offers `{token}`", page.path.join(" ")));
                }
            }
        }
    }
    wrong.sort();
    wrong.dedup();
    assert!(
        wrong.is_empty(),
        "these pages offer a run of flags containing one they do not take:\n  {}",
        wrong.join("\n  ")
    );
}

/// The functions that read options from a command line, by file under `src/`, each with the verbs
/// it reads them for.
const OPTION_READERS: &[(&str, &str, &[&[&str]])] = &[
    ("cli/app.rs", "app_cmd", &[&["app", "list"]]),
    ("cli/app.rs", "app_export", &[&["app", "export"]]),
    ("cli/app.rs", "app_show", &[&["app", "show"]]),
    ("cli/app.rs", "parse_app_launch", &[&["app", "run"]]),
    ("cli/app.rs", "parse_app_rm", &[&["app", "rm"]]),
    ("cli/app.rs", "parse_prune_args", &[&["app", "prune"]]),
    ("cli/bundle.rs", "bundle_export", &[&["bundle", "export"]]),
    ("cli/bundle.rs", "bundle_list", &[&["bundle"]]),
    ("cli/config.rs", "config_show", &[&["config", "show"]]),
    (
        "cli/config/check.rs",
        "config_check",
        &[&["config", "check"]],
    ),
    ("cli/config/edit.rs", "config_edit", &[&["config", "edit"]]),
    ("cli/gc.rs", "parse", &[&["gc"]]),
    ("cli/logs.rs", "run_merged", &[&["logs"]]),
    (
        "cli/logs.rs",
        "run",
        &[&["fs", "logs"], &["proc", "logs"], &["ssh-agent", "logs"]],
    ),
    (
        "cli/mod.rs",
        "import_args",
        &[&["app", "import"], &["bundle", "import"]],
    ),
    ("cli/mod.rs", "parse_run_launch", &[&["run"]]),
    (
        "cli/net/groups.rs",
        "net_groups_export",
        &[&["net", "groups", "export"]],
    ),
    (
        "cli/net/groups.rs",
        "net_groups_list",
        &[&["net", "groups"]],
    ),
    ("cli/net/live.rs", "parse_live_args", &[&["net", "live"]]),
    ("cli/net/logs.rs", "parse_log_args", &[&["net", "logs"]]),
    (
        "cli/net/pending.rs",
        "net_pending_answer",
        &[&["net", "pending", "allow"], &["net", "pending", "deny"]],
    ),
    (
        "cli/net/pending.rs",
        "net_pending_list",
        &[&["net", "pending"]],
    ),
    (
        "cli/net/pending.rs",
        "parse_watch_args",
        &[&["net", "pending", "watch"]],
    ),
    ("cli/net/rules.rs", "net_rules", &[&["net", "rules"]]),
    ("cli/net/stats.rs", "net_stats", &[&["net", "stats"]]),
    (
        "cli/plugins.rs",
        "parse_store_add_args",
        &[&["plugins", "store", "add"]],
    ),
    (
        "cli/plugins.rs",
        "parse_store_list_args",
        &[&["plugins", "store", "list"]],
    ),
    (
        "cli/plugins.rs",
        "parse_store_verify_args",
        &[&["plugins", "store", "verify"]],
    ),
    (
        "cli/plugins.rs",
        "parse_upgrade_args",
        &[&["plugins", "upgrade"]],
    ),
    (
        "cli/plugins.rs",
        "plugins_store_publish",
        &[&["plugins", "store", "publish"]],
    ),
    (
        "cli/plugins.rs",
        "plugins_store_rekey",
        &[&["plugins", "store", "rekey"]],
    ),
    ("cli/proc.rs", "parse_proc_live_args", &[&["proc", "live"]]),
    ("cli/proc.rs", "proc_ls", &[&["proc", "ls"]]),
    ("cli/proc.rs", "proc_rules", &[&["proc", "rules"]]),
    ("cli/projects.rs", "parse_rm_args", &[&["projects", "rm"]]),
    (
        "cli/projects.rs",
        "projects_list_cmd",
        &[&["projects", "list"]],
    ),
    (
        "cli/projects.rs",
        "projects_show_cmd",
        &[&["projects", "show"]],
    ),
    ("cli/search.rs", "parse_search_args", &[&["search"]]),
    ("cli/secret.rs", "secret_list", &[&["secret", "list"]]),
    (
        "cli/secret/check.rs",
        "secret_check",
        &[&["secret", "check"]],
    ),
    ("cli/session.rs", "parse_logs_args", &[&["session", "logs"]]),
    ("cli/session.rs", "parse_stop_args", &[&["session", "stop"]]),
    (
        "cli/storage.rs",
        "parse_opts",
        &[
            &["storage", "init"],
            &["storage", "migrate"],
            &["storage", "use"],
            &["storage", "status"],
            &["storage", "up"],
            &["storage", "down"],
        ],
    ),
    (
        "cli/storage.rs",
        "parse_opts_for",
        &[
            &["storage", "init"],
            &["storage", "migrate"],
            &["storage", "use"],
            &["storage", "status"],
            &["storage", "up"],
            &["storage", "down"],
        ],
    ),
    ("cli/store.rs", "store_cmd", &[&["store"]]),
    (
        "cli/task.rs",
        "listing_args",
        &[
            &["task", "list"],
            &["task", "secrets"],
            &["task", "status"],
            &["task", "show"],
            &["task", "stop"],
            &["task", "logs"],
        ],
    ),
    ("cli/task.rs", "task_result", &[&["task", "result"]]),
    ("cli/task.rs", "task_run", &[&["task", "run"]]),
    ("cli/test.rs", "parse_fs_test_args", &[&["test", "fs"]]),
    ("cli/test.rs", "parse_net_test_args", &[&["test", "net"]]),
    ("cli/test.rs", "parse_proc_test_args", &[&["test", "proc"]]),
    ("cli/trust.rs", "parse_trust_args", &[&["trust"]]),
    ("cli/upgrade.rs", "app_upgrade_cmd", &[&["app", "upgrade"]]),
    ("cli/upgrade.rs", "parse_upgrade_args", &[&["upgrade"]]),
    ("cli/web.rs", "parse", &[&["web"]]),
    ("main.rs", "path_cmd", &[&["path"]]),
    (
        "main.rs",
        "split_for_flag",
        &[
            &["net", "allow"],
            &["net", "deny"],
            &["net", "pending", "allow"],
            &["net", "pending", "deny"],
            &["proc", "allow"],
            &["proc", "deny"],
        ],
    ),
    (
        "main.rs",
        "split_json_flag",
        &[&["plugins", "info"], &["proc", "rules"], &["session", "ls"]],
    ),
    (
        "main.rs",
        "split_scope",
        &[
            &["config", "set"],
            &["config", "add"],
            &["config", "rm"],
            &["config", "unset"],
            &["config", "edit"],
        ],
    ),
    (
        "main.rs",
        "split_session_flags",
        &[
            &["fs", "deny"],
            &["net", "allow"],
            &["net", "deny"],
            &["proc", "allow"],
            &["proc", "deny"],
        ],
    ),
    (
        "main.rs",
        "take_override_flag",
        &[&["run"], &["app", "run"]],
    ),
];

/// The functions that hold the text of an option and read none from a command line, by file under
/// `src/`, each with what it is there for.
const NO_OPTION_READERS: &[(&str, &str, &str)] = &[
    ("cli/app.rs", "prune_args", "writes the line of a prune"),
    ("cli/app.rs", "purge_args", "writes the line of a removal"),
    ("cli/completion.rs", "cursor_value_kind", "completes one"),
    ("cli/completion.rs", "flag_literals", "completes one"),
    ("cli/completion.rs", "walk_operands", "completes one"),
    ("cli/config.rs", "config_cmd", "names one in a refusal"),
    ("cli/doctor.rs", "safe_bare_repository", "asks git"),
    ("cli/gc.rs", "gc_args", "writes the line of a sweep"),
    ("cli/mod.rs", "unknown_run_flag", "names one in a refusal"),
    ("cli/plugins.rs", "plugin_args", "writes the line of a verb"),
    (
        "cli/storage.rs",
        "storage_args",
        "writes the line of a verb",
    ),
    ("cli/upgrade.rs", "roll_args", "writes the line of a roll"),
    ("cli/upgrade_self.rs", "version_of", "asks the new binary"),
    ("main.rs", "nix_version_within", "asks nix"),
    ("main.rs", "run", "takes one for the verb it spells"),
];

/// The top-level functions of a source that hold the text of an option, each with those it holds.
/// What a comment quotes and what the tests give are left out, and so is the help, which every
/// verb answers before its own reading.
fn options_held(source: &str) -> Vec<(String, std::collections::BTreeSet<String>)> {
    let signature = regex::Regex::new(r"^(?:pub(?:\([a-z]+\))? )?fn (\w+)").expect("a pattern");
    let option = regex::Regex::new(r#""(--?[a-z][a-z0-9-]*)""#).expect("a pattern");
    let mut held: Vec<(String, std::collections::BTreeSet<String>)> = Vec::new();
    let mut within = false;
    for line in crate::testutil::production_half(source).lines() {
        if let Some(name) = signature.captures(line) {
            held.push((name[1].to_string(), std::collections::BTreeSet::new()));
            within = true;
        }
        if within && !line.trim_start().starts_with("//") {
            let found = option.captures_iter(line).map(|flag| flag[1].to_string());
            let found = found.filter(|flag| !matches!(flag.as_str(), "-h" | "--help"));
            held.last_mut().expect("a signature").1.extend(found);
        }
        // What follows a function is none of it, a table of options included.
        within &= line != "}";
    }
    held.retain(|(_, options)| !options.is_empty());
    held
}

/// An option is found in the function that holds it, and nowhere else.
#[test]
fn the_options_of_a_function_are_its_own() {
    let source = "const ALL: &[&str] = &[\"--table\"];\n\
        fn read(a: &str) {\n    // \"--said\"\n    match a {\n        \"-y\" | \"--yes\" => {}\n        \
        \"--help\" => {}\n    }\n}\nconst MORE: &str = \"--more\";\n\
        pub(crate) fn none() {\n    say(\"--no option\");\n}\n\
        #[cfg(test)]\nmod tests {\n    fn given() {\n        read(\"--test\");\n    }\n}\n";
    let held = options_held(source);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].0, "read");
    assert!(held[0].1.iter().eq(["--yes", "-y"]), "{held:?}");
}

/// An option a parser reads is on the page of its verb, or the help, the refusals and the
/// completion all leave it out: one taken in silence is one nobody is told of.
///
/// Where several verbs share a parser, a page of one of them answers for it: the verb that does not
/// take one of its options refuses it itself.
#[test]
fn every_option_a_parser_reads_is_on_a_page() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = crate::testutil::cli_sources();
    files.retain(|path| !crate::testutil::is_test_only_source(path));
    files.push(src.join("main.rs"));
    let mut missing: Vec<String> = Vec::new();
    let mut read = std::collections::BTreeSet::new();
    for path in files {
        let file = path.strip_prefix(&src).expect("a source of the crate");
        let file = file.to_str().expect("a source has a plain name");
        let text = std::fs::read_to_string(&path).expect("a crate source");
        for (function, options) in options_held(&text) {
            let is_this = |of: &str, name: &str| of == file && name == function;
            if NO_OPTION_READERS
                .iter()
                .any(|(of, name, _)| is_this(of, name))
            {
                read.insert((file.to_string(), function));
                continue;
            }
            let Some((_, _, verbs)) = OPTION_READERS
                .iter()
                .find(|(of, name, _)| is_this(of, name))
            else {
                missing.push(format!(
                    "src/{file}: `{function}` holds {options:?} and is in neither list"
                ));
                continue;
            };
            let listed: Vec<String> = verbs
                .iter()
                .map(|verb| find(verb).unwrap_or_else(|| panic!("no page for {verb:?}")))
                .flat_map(flags_of)
                .collect();
            missing.extend(
                options
                    .iter()
                    .filter(|option| !listed.contains(option))
                    .map(|option| {
                        format!(
                            "src/{file}: `{function}` reads `{option}`, on no page of {verbs:?}"
                        )
                    }),
            );
            read.insert((file.to_string(), function));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
    let listed = OPTION_READERS.iter().map(|(file, name, _)| (*file, *name));
    let gone: Vec<_> = listed
        .chain(
            NO_OPTION_READERS
                .iter()
                .map(|(file, name, _)| (*file, *name)),
        )
        .filter(|(file, name)| !read.contains(&(file.to_string(), name.to_string())))
        .collect();
    assert!(gone.is_empty(), "listed, and holds no option: {gone:?}");
}

/// The sweeps of `tests/argv.rs` that run a verb with a token it cannot mean, each a const of rows:
/// a verb's words, then the arguments it legitimately takes.
const ARGV_SWEEPS: &[&str] = &[
    "READ_ONLY_VERBS",
    "READ_ONLY_VERBS_TAKING_ANY_NUMBER_OF_NAMES",
    "VERBS_TAKING_AN_OPTIONAL_PATH",
    "SECOND_POSITIONALS",
];

const WRITES: &str = "writes or removes a file";
const LAUNCHES: &str = "launches a cage, or runs a command in one";
const NETWORK: &str = "asks the network";
const ANSWERS: &str = "acts on a running session: answers a parked request, or stops what runs";
const GROUP: &str = "dispatches to its subcommand pages";
const MOUNTS: &str = "mounts or unmounts a volume";
const SERVES: &str = "serves a page until it is interrupted";

/// The pages the sweeps of `tests/argv.rs` leave out, each with the reason. A sweep runs its verb
/// with a token it cannot mean and counts on the verb refusing it, so a verb that writes, launches
/// or fetches is left out: one that took the token would act on it. A read-only verb whose refusal
/// fails a sweep is not left out here; the refusal is the defect.
const NOT_SWEPT: &[(&str, &str)] = &[
    ("app", GROUP),
    ("app import", WRITES),
    ("app prune", WRITES),
    ("app rm", WRITES),
    ("app run", LAUNCHES),
    ("app upgrade", NETWORK),
    ("bundle import", WRITES),
    ("bundle rm", WRITES),
    ("config", GROUP),
    ("config add", WRITES),
    ("config edit", WRITES),
    ("config rm", WRITES),
    ("config set", WRITES),
    ("config unset", WRITES),
    ("fs", GROUP),
    ("fs deny", WRITES),
    ("fs readonly", WRITES),
    ("fs undeny", WRITES),
    ("fs unreadonly", WRITES),
    ("gc", WRITES),
    ("mise", LAUNCHES),
    ("net", GROUP),
    ("net allow", WRITES),
    ("net deny", WRITES),
    ("net groups import", WRITES),
    ("net mute", WRITES),
    ("net pending allow", ANSWERS),
    ("net pending deny", ANSWERS),
    ("net unallow", WRITES),
    ("net undeny", WRITES),
    ("net unmute", WRITES),
    ("plugins", GROUP),
    ("plugins install", WRITES),
    ("plugins rm", WRITES),
    ("plugins store", GROUP),
    ("plugins store add", NETWORK),
    ("plugins store install", WRITES),
    ("plugins store publish", WRITES),
    ("plugins store rekey", WRITES),
    ("plugins store rm", WRITES),
    ("plugins store update", NETWORK),
    ("plugins store verify", WRITES),
    ("plugins upgrade", NETWORK),
    ("proc", GROUP),
    ("proc allow", WRITES),
    ("proc deny", WRITES),
    ("proc pending allow", ANSWERS),
    ("proc pending deny", ANSWERS),
    ("proc unallow", WRITES),
    ("proc undeny", WRITES),
    ("projects", GROUP),
    ("projects rm", WRITES),
    ("run", LAUNCHES),
    ("search", NETWORK),
    ("secret", GROUP),
    ("session", GROUP),
    ("session attach", LAUNCHES),
    ("session stop", ANSWERS),
    ("ssh-agent", GROUP),
    ("storage", GROUP),
    ("storage down", MOUNTS),
    ("storage init", WRITES),
    ("storage migrate", WRITES),
    ("storage unuse", WRITES),
    ("storage up", MOUNTS),
    ("storage use", WRITES),
    ("task", GROUP),
    ("task run", LAUNCHES),
    ("task stop", ANSWERS),
    ("test", GROUP),
    ("upgrade", NETWORK),
    ("web", SERVES),
];

/// The rows of the `&[&[&str]]` const `name` that `source` declares, each as its words. A row's
/// literals hold no quote, so a word is the text between two of them. A line that is a comment is
/// dropped first, since a comment may quote a word of its own.
fn argv_rows(source: &str, name: &str) -> Vec<Vec<String>> {
    let at = source
        .find(&format!("const {name}: "))
        .unwrap_or_else(|| panic!("tests/argv.rs declares no `{name}`"));
    let open = at
        + source[at..]
            .find("= &[")
            .unwrap_or_else(|| panic!("`{name}` is not a slice"))
        + "= &".len();
    let close = crate::testutil::closing_delimiter(source.as_bytes(), open)
        .unwrap_or_else(|| panic!("`{name}` never closes"));
    let code: Vec<&str> = source[open + 1..close]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    code.join("\n")
        .split("&[")
        .skip(1)
        .map(|row| {
            let row = &row[..row.find(']').unwrap_or(row.len())];
            row.split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_string)
                .collect()
        })
        .collect()
}

/// Every page is either swept by `tests/argv.rs` or named in [`NOT_SWEPT`] with the reason.
///
/// The sweeps are lists written by hand, since only a person knows which arguments a verb takes,
/// so a verb added to the table is swept by none of them until someone lists it, and the suite's
/// promise that no verb accepts an argument it does not use holds only for the verbs it names. A
/// row probes the longest page its leading words name, the words after it being the arguments the
/// verb takes, and a row that probes no page, or a page both swept and left out, is named too.
#[test]
fn every_page_is_swept_by_the_argv_suite_or_left_out_by_name() {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/argv.rs"))
        .expect("read tests/argv.rs");
    let pages: Vec<String> = all_paths().iter().map(|path| path.join(" ")).collect();
    let mut swept = std::collections::BTreeSet::new();
    let mut wrong = Vec::new();
    for sweep in ARGV_SWEEPS {
        for row in argv_rows(&source, sweep) {
            match (1..=row.len())
                .rev()
                .map(|n| row[..n].join(" "))
                .find(|words| pages.contains(words))
            {
                Some(page) => {
                    swept.insert(page);
                }
                None => wrong.push(format!("{sweep}: `sbx {}` probes no page", row.join(" "))),
            }
        }
    }
    for (page, _) in NOT_SWEPT {
        if !pages.iter().any(|p| p == page) {
            wrong.push(format!("NOT_SWEPT: `sbx {page}` has no page"));
        }
        if swept.contains(*page) {
            wrong.push(format!(
                "`sbx {page}` is swept, and NOT_SWEPT leaves it out"
            ));
        }
    }
    for page in &pages {
        if !swept.contains(page) && !NOT_SWEPT.iter().any(|(p, _)| p == page) {
            wrong.push(format!(
                "`sbx {page}`: no sweep of tests/argv.rs probes it, and NOT_SWEPT does not say why"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "list each page in a sweep of tests/argv.rs with the arguments it takes, or name it in \
         NOT_SWEPT with the reason it cannot be probed:\n  {}",
        wrong.join("\n  ")
    );
}

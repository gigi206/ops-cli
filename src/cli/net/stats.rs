//! `sbx net stats` — the per-host allow/deny/blocked counters a launch recorded.
//!
//! Reads back the tallies each session wrote under `<data>/egress`, folds the long tail of
//! destinations into a single row so the busiest hosts stay legible, renders the table, and
//! clears the counters under `--reset`. The one `net` subsystem that opens no control socket.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;

use crate::{config_cwd, egress_dir_or_fail};
use crate::{diag, sandbox, style};

/// `sbx net stats [--app <name>] [--reset] [--json]`: report the per-host egress decision counters a
/// project's launches recorded — how often each destination was allowed, denied by a rule, or
/// stopped by a security guard (SSRF, an outbound-secret tripwire, a domain-fronting mismatch).
/// Read-only and host-side: it aggregates the session files under `<data>/egress`, with no launch,
/// nix, or network. `--reset` clears this project's recorded files instead.
pub(super) fn net_stats(args: &[OsString]) -> ExitCode {
    let mut app: Option<String> = None;
    let mut reset = false;
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--reset") => reset = true,
            Some("--app") | Some("-a") => {
                match crate::cli::option_value(it.next(), "net stats", "--app", "an app name") {
                    Ok(v) => app = Some(v.to_string()),
                    Err(why) => {
                        diag::error(&why);
                        return ExitCode::from(2);
                    }
                }
            }
            _ => {
                diag::error(&format!(
                    "sbx: net stats: {}",
                    crate::cli::unexpected_argument(arg, &["net", "stats"])
                ));
                return ExitCode::from(2);
            }
        }
    }
    // `--reset` reports how many files it cleared; pairing it with `--json` is meaningless — flag it
    // rather than silently pick one.
    if reset && json {
        diag::error("sbx: net stats: `--reset` does not combine with `--json`");
        return ExitCode::from(2);
    }

    let cwd = match config_cwd() {
        Ok(d) => d,
        Err(code) => return code,
    };
    // The key of the canonical project path is exactly what `egress::start` writes into each
    // session file's `project=` header, so a read here matches what a launch recorded, and nothing
    // a neighbour did: one derivation, [`sandbox::egress_stats::project_key`].
    let canon = match sandbox::project_identity(&cwd) {
        Ok((_, canon)) => canon,
        Err(e) => {
            diag::error(&format!("sbx: cannot resolve the project directory: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let Some(project) = sandbox::egress_stats::project_key(&canon) else {
        diag::error(&format!(
            "sbx: net stats: the path of this project, {}, is not UTF-8 text, which the stats \
             files cannot carry: no launch here records egress stats.",
            diag::visible_path(&canon)
        ));
        return ExitCode::FAILURE;
    };
    let egress_dir = match egress_dir_or_fail() {
        Ok(d) => d.join("egress"),
        Err(code) => return code,
    };

    if reset {
        let (n, missed) = sandbox::egress_stats::reset(&egress_dir, project, app.as_deref());
        let scope = app
            .as_ref()
            .map(|a| format!(" for app {}", diag::visible(a)))
            .unwrap_or_default();
        outln!("reset {n} egress stat file(s){scope}");
        return name_missed(&missed, "not reset");
    }

    let (tally, missed) = sandbox::egress_stats::aggregate(&egress_dir, project, app.as_deref());
    if json {
        let rows: Vec<_> = tally
            .hosts
            .iter()
            .map(|(host, c)| {
                serde_json::json!({
                    "host": host,
                    "allow": c.allow,
                    "deny": c.deny,
                    "blocked": c.blocked,
                    "first_allowed": tally.first.get(host),
                })
            })
            .collect();
        // `null` when nothing was folded, the shape the observability page documents: the key is
        // always there, and holds counts only past the cap. Those counts are in no row above, so a
        // consumer summing the rows must add them to get the total the proxy decided.
        let overflow = (tally.overflow.total() > 0).then(|| {
            serde_json::json!({
                "allow": tally.overflow.allow,
                "deny": tally.overflow.deny,
                "blocked": tally.overflow.blocked,
            })
        });
        // On the same terms as the fold above: `null` when the tap answered nothing.
        let resolutions = (tally.resolutions > 0).then_some(tally.resolutions);
        crate::cli::print_document(&format!(
            "{}\n",
            serde_json::json!({
                "project": project,
                "app": app,
                "stats": rows,
                "overflow": overflow,
                "resolutions": resolutions,
            })
        ));
        return name_missed(&missed, NOT_COUNTED);
    }
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    let now = sandbox::egress_stats::now();
    crate::cli::print_document(&render_stats(project, app.as_deref(), &tally, now, &pal));
    name_missed(&missed, NOT_COUNTED)
}

/// What [`name_missed`] says of a file a total lacks: which project it counts for is in the file.
const NOT_COUNTED: &str = "whatever it counts for this project is not shown";

/// Name on standard error each stat file the pass could not get through, with `outcome`, what that
/// did to the answer. The exit code of the verb: a failure (1) when there is one, since the answer
/// given beside it is not whole.
fn name_missed(missed: &sandbox::egress_stats::Missed, outcome: &str) -> ExitCode {
    for (path, e) in missed {
        diag::warn(&format!(
            "net stats: {}: {e}; {outcome}",
            diag::visible_path(path)
        ));
    }
    if missed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The host-column label for the destinations folded past the per-session cap in `sbx net stats`.
/// Named once because it is both printed in that column and counted into the column's width: a
/// label wider than the width it is padded to would shift its own counts out from under the
/// headers they belong to.
const FOLD_LABEL: &str = "(other hosts)";

/// Render the per-host egress stats table — a pure presenter (its layout is asserted in a
/// test): a project/app header, then one row per destination with its allow/deny/blocked counts,
/// busiest first (ties broken by host for stable output). One let out for the first time in the day
/// before `now` says so at the end of its row, where the new ones stand out
/// ([`sandbox::egress_stats::Tally::tells_the_new`]). An empty result says nothing has been
/// recorded yet and when recording happens.
///
/// Every name is shown the way [`diag::visible`] writes it: the project's path is whatever its
/// directories are called, and a host is read back from a file on disk, so neither may start a
/// line of its own or drive the terminal. The host column is as wide as the widest host as shown.
fn render_stats(
    project: &str,
    app: Option<&str>,
    tally: &sandbox::egress_stats::Tally,
    now: u64,
    pal: &style::Palette,
) -> String {
    use std::fmt::Write as _;
    let (h, n, dim, r) = (pal.head, pal.name, pal.dim, pal.reset);
    let mut o = String::new();
    let scope = app
        .map(|a| format!(" · app {}", diag::visible(a)))
        .unwrap_or_default();
    let project = diag::visible(project);
    let _ = writeln!(o, "{h}egress stats{r} {dim}({project}{scope}){r}");
    if tally.is_empty() {
        let _ = writeln!(
            o,
            "  {dim}nothing recorded yet \
             (stats accrue while a filtering posture — allowlist/ask — runs){r}"
        );
        return o;
    }
    // Busiest host first; ties by host name so the order is stable run to run.
    let mut rows: Vec<(&String, &sandbox::egress_stats::Counts)> = tally.hosts.iter().collect();
    rows.sort_by(|(ha, a), (hb, b)| b.total().cmp(&a.total()).then(ha.cmp(hb)));
    let stand_out = tally.tells_the_new(now);
    let new = |host: &str| {
        let ago = tally.first_way_out(host, now)?;
        (stand_out && tally.is_new(host, now))
            .then(|| format!("  {dim}first allowed {} ago{r}", crate::format_age(ago)))
    };
    let rows: Vec<(String, &sandbox::egress_stats::Counts, String)> = rows
        .into_iter()
        .map(|(host, c)| (diag::visible(host), c, new(host).unwrap_or_default()))
        .collect();
    // The folded-destinations row below prints its label in the host column, so that label is part
    // of the column's width: padded to a narrower one it would overflow and push its own counts
    // right of the ALLOW/DENY/BLOCKED headers they belong to, the one row whose numbers a reader
    // would then misread.
    let folded = &tally.overflow;
    let fold_w = if folded.total() > 0 {
        FOLD_LABEL.len()
    } else {
        0
    };
    let host_w = rows
        .iter()
        .map(|(host, ..)| host.chars().count())
        .max()
        .unwrap_or(0)
        .max(4)
        .max(fold_w);
    let _ = writeln!(
        o,
        "  {dim}{:<host_w$}  {:>6}  {:>6}  {:>7}{r}",
        "HOST", "ALLOW", "DENY", "BLOCKED"
    );
    for (host, c, new) in rows {
        let _ = writeln!(
            o,
            "  {n}{:<host_w$}{r}  {:>6}  {:>6}  {:>7}{new}",
            host, c.allow, c.deny, c.blocked
        );
    }
    // The destinations past the per-session cap, as one row. Shown only when something was folded,
    // and named rather than left out: a total that silently omitted them would be the one number
    // here nobody could reconcile.
    if folded.total() > 0 {
        let _ = writeln!(
            o,
            "  {dim}{:<host_w$}{r}  {:>6}  {:>6}  {:>7}",
            FOLD_LABEL, folded.allow, folded.deny, folded.blocked
        );
    }
    // Below the table rather than a column in it: a resolution is not a decision, so it belongs in
    // none of the three the rows add up. Shown only when the tap answered something, so a session
    // that ran none prints what it printed before this line existed.
    if tally.resolutions > 0 {
        let _ = writeln!(
            o,
            "  {dim}names the cage resolved through the capture tap:{r} {}",
            tally.resolutions
        );
    }
    o
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_stats_tabulates_hosts_busiest_first() {
        use sandbox::egress_stats::Counts;
        let p = style::Palette::plain();

        // Empty → the project header plus the "nothing recorded yet" line.
        let empty = sandbox::egress_stats::Tally::default();
        let out = render_stats("/home/u/proj", None, &empty, 0, &p);
        assert!(
            out.contains("/home/u/proj") && out.contains("nothing recorded yet"),
            "{out}"
        );

        let mut counts = std::collections::BTreeMap::new();
        counts.insert(
            "quiet.test".to_string(),
            Counts {
                allow: 1,
                deny: 0,
                blocked: 0,
            },
        );
        counts.insert(
            "busy.test".to_string(),
            Counts {
                allow: 40,
                deny: 2,
                blocked: 1,
            },
        );
        let tally = sandbox::egress_stats::Tally {
            hosts: counts,
            ..Default::default()
        };
        let out = render_stats("/home/u/proj", Some("demo"), &tally, 0, &p);
        assert!(
            !out.contains("(other hosts)"),
            "no fold row when nothing was folded: {out}"
        );
        // The app scope is shown in the header, and the columns are present.
        assert!(out.contains("app demo"), "{out}");
        assert!(
            out.contains("HOST")
                && out.contains("ALLOW")
                && out.contains("DENY")
                && out.contains("BLOCKED"),
            "{out}"
        );
        // Busiest host first: busy.test (total 43) precedes quiet.test (total 1).
        let busy = out.find("busy.test").unwrap();
        let quiet = out.find("quiet.test").unwrap();
        assert!(busy < quiet, "busiest host must sort first:\n{out}");
    }

    /// A name the table shows is written out on its own line: the project's path, the app and a
    /// host read back from disk each carry a newline, a line separator, an escape sequence and a
    /// character that reorders the line here, and the table has as many lines as it has for plain
    /// names, none of them raw. Each name is made hostile on its own, and every one that reaches
    /// the table raw is named.
    #[test]
    fn every_name_the_table_shows_is_written_out_on_its_line() {
        use sandbox::egress_stats::{Counts, Tally};
        let p = style::Palette::plain();
        let hostile = "a\nb\u{2028}c\x1b[2Jd\u{202e}e";
        let one_host = |host: &str| Tally {
            hosts: [(
                host.to_string(),
                Counts {
                    allow: 1,
                    deny: 0,
                    blocked: 0,
                },
            )]
            .into(),
            ..Default::default()
        };
        let plain_host = one_host("h.test");
        let render = |what: &str, v: &str| match what {
            "project" => render_stats(v, Some("demo"), &plain_host, 0, &p),
            "app" => render_stats("/p", Some(v), &plain_host, 0, &p),
            _ => render_stats("/p", Some("demo"), &one_host(v), 0, &p),
        };
        let raw = |c: char| {
            (c.is_control() && c != '\n') || diag::reorders(c) || diag::separates_lines(c)
        };
        let leaked: Vec<String> = ["project", "app", "host"]
            .into_iter()
            .filter_map(|what| {
                let (plain, shown) = (render(what, "x"), render(what, hostile));
                (shown.chars().any(raw) || shown.lines().count() != plain.lines().count())
                    .then(|| format!("{what}: {shown:?}"))
            })
            .collect();
        assert!(leaked.is_empty(), "{}", leaked.join("\n"));
    }

    /// The host column is as wide as the widest host in characters, the unit the formatter pads in:
    /// a host that is not ASCII takes no more room than its letters, so its counts sit right after
    /// it, under their headers.
    #[test]
    fn the_host_column_is_as_wide_as_its_widest_host_in_characters() {
        use sandbox::egress_stats::{Counts, Tally};
        let tally = Tally {
            hosts: [(
                "ääääää".to_string(),
                Counts {
                    allow: 1,
                    deny: 0,
                    blocked: 0,
                },
            )]
            .into(),
            ..Default::default()
        };
        let out = render_stats("/p", None, &tally, 0, &style::Palette::plain());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[1..],
            [
                "  HOST     ALLOW    DENY  BLOCKED",
                "  ääääää       1       0        0"
            ],
            "{out}"
        );
    }

    /// The destinations past the per-session cap get one row of their own, named rather than left
    /// out: a listing whose numbers did not add up to what the proxy decided would be the one figure
    /// here nobody could reconcile.
    #[test]
    fn render_stats_shows_the_folded_destinations_as_their_own_row() {
        use sandbox::egress_stats::{Counts, Tally};
        let p = style::Palette::plain();
        let tally = Tally {
            hosts: [(
                "busy.test".to_string(),
                Counts {
                    allow: 40,
                    deny: 0,
                    blocked: 0,
                },
            )]
            .into_iter()
            .collect(),
            overflow: Counts {
                allow: 0,
                deny: 44,
                blocked: 2,
            },
            ..Tally::default()
        };
        let out = render_stats("/home/u/proj", None, &tally, 0, &p);
        let folded = out
            .lines()
            .find(|l| l.contains("(other hosts)"))
            .unwrap_or_else(|| panic!("no fold row:\n{out}"));
        assert!(folded.contains("44") && folded.contains("2"), "{folded:?}");

        // ...and a tally holding *only* folded counts is a listing, not "nothing recorded yet".
        let only_folded = Tally {
            overflow: Counts {
                allow: 0,
                deny: 7,
                blocked: 0,
            },
            ..Default::default()
        };
        let out = render_stats("/home/u/proj", None, &only_folded, 0, &p);
        assert!(!out.contains("nothing recorded yet"), "{out}");
        assert!(out.contains("(other hosts)"), "{out}");
    }

    /// A host let out for the first time in the last day says so on its row, and no other does: not
    /// one let out before, nor one whose date nobody kept or is still to come, nor one only ever
    /// refused. Where every host let out is new, none says it.
    #[test]
    fn a_host_first_allowed_in_the_last_day_says_so_on_its_row() {
        use sandbox::egress_stats::{Counts, NEW_FOR, Tally};
        let now = 10 * NEW_FOR;
        let counts = |allow, deny| Counts {
            allow,
            deny,
            blocked: 0,
        };
        let mut tally = Tally {
            hosts: [
                ("new.test", counts(3, 0)),
                ("edge.test", counts(2, 0)),
                ("refused.test", counts(0, 5)),
            ]
            .map(|(host, counts)| (host.to_string(), counts))
            .into(),
            first: [("new.test", now - 7200), ("edge.test", now - NEW_FOR + 1)]
                .map(|(host, at)| (host.to_string(), at))
                .into(),
            ..Tally::default()
        };
        let told = |tally: &Tally| -> Vec<String> {
            let out = render_stats("/p", None, tally, now, &style::Palette::plain());
            let rows = out.lines().filter(|line| line.contains("first allowed"));
            rows.map(|row| row.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect()
        };
        assert_eq!(told(&tally), Vec::<String>::new());

        for (host, at) in [
            ("past.test", Some(now - NEW_FOR)),
            ("ahead.test", Some(now + 60)),
            ("undated.test", None),
        ] {
            tally.hosts.insert(host.to_string(), counts(1, 0));
            if let Some(at) = at {
                tally.first.insert(host.to_string(), at);
            }
        }
        assert_eq!(
            told(&tally),
            [
                "new.test 3 0 0 first allowed 2h00m ago",
                "edge.test 2 0 0 first allowed 23h59m ago",
            ]
        );
    }

    /// The fold row prints its label in the host column, so the label is part of that column's
    /// width. Sized from the recorded hosts alone, a project whose destinations are all short pads
    /// the wider label into a narrower field, and the one row whose counts nobody can cross-check
    /// against a host name is also the one row that sits out from under its headers.
    #[test]
    fn the_folded_row_stays_under_its_headers_when_every_recorded_host_is_short() {
        use sandbox::egress_stats::{Counts, Tally};
        let p = style::Palette::plain();
        let tally = Tally {
            // Shorter than `(other hosts)`, which is the whole point of the case.
            hosts: [(
                "pypi.org".to_string(),
                Counts {
                    allow: 12,
                    deny: 0,
                    blocked: 0,
                },
            )]
            .into_iter()
            .collect(),
            overflow: Counts {
                allow: 0,
                deny: 44,
                blocked: 2,
            },
            ..Tally::default()
        };
        let out = render_stats("/home/u/proj", None, &tally, 0, &p);
        let row = |needle: &str| -> String {
            out.lines()
                .find(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("no {needle} row:\n{out}"))
                .to_string()
        };
        let header = row("HOST");
        let host = row("pypi.org");
        let folded = row("(other hosts)");

        // A plain palette emits no escapes and every numeric column has a fixed width, so the rows
        // line up exactly when they are the same length — no trailing space can hide a shift.
        assert_eq!(host.len(), header.len(), "host row vs header:\n{out}");
        assert_eq!(folded.len(), header.len(), "fold row vs header:\n{out}");
        // And the fold row's counts sit in the columns they are counts of: a right-aligned field
        // ends where its right-aligned header does.
        assert_eq!(
            folded.find("44").map(|i| i + 2),
            header.find("DENY").map(|i| i + 4),
            "the folded deny count must end in the DENY column:\n{out}"
        );
    }
}

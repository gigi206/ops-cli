//! `sbx trust [--show] [--yes] [path]` and `sbx untrust [path]`: the trust gate's recording side —
//! vouch for a project config's current contents (content-hashed, direnv model) or revoke that
//! trust.
//!
//! Recording shows what it records. The project tree is writable from the cage, so the contents
//! a user is asked to approve may not be the ones they wrote: `sbx trust` prints how they differ
//! from what was last approved — or all of them, when nothing was — and asks before granting.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::ExitCode;

use crate::diag::{visible, visible_path};
use crate::{config, diag, help, style, trust};

/// The config path an `sbx trust`/`untrust` invocation targets: the given path,
/// or the project `.sbx.toml` in the current directory by default.
fn config_path_arg(arg: Option<OsString>) -> std::path::PathBuf {
    arg.map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(".sbx.toml"))
}

/// Resolve the trust store directory or report why it cannot be located. The
/// absolute-path requirement is a security control (a relative base could let a
/// cloned repo pre-approve itself), so an unresolved store is a hard failure.
fn trust_store_dir() -> Result<std::path::PathBuf, ExitCode> {
    trust::default_store_dir().ok_or_else(|| {
        crate::diag::error(
            "sbx: cannot locate the trust store — set HOME or XDG_STATE_HOME to an absolute path.",
        );
        ExitCode::FAILURE
    })
}

/// What sbx says of a file [`config::TrustBy::Unrecorded`] covers, wherever a verb would otherwise
/// speak of its trust: that none is recorded for it, and why. Only what holds of any such file is
/// said: whether a project's `.sbx.toml` links to it is not known here. Each verb adds what that
/// means for it.
pub(crate) fn no_trust_recorded(path: &Path) -> String {
    format!(
        "no trust is recorded for {}: a launch reads a marker only for a project's `.sbx.toml`, \
         and one that names the file (`sbx run --config @{}`) applies it as written",
        visible_path(path),
        config::manage::path_word(path)
    )
}

/// `sbx trust [--yes] [path]` vouches for a project config's current contents, after showing them;
/// `sbx trust --show [path]` reports its trust state without changing it. `--show` is honored in
/// any position, and an unknown flag or a second path is a usage error — recording trust is the
/// most security-sensitive write in the tool, so a mistyped `--show` must never fall through to it.
pub(crate) fn trust_cmd(args: Vec<OsString>) -> ExitCode {
    let TrustArgs { show, yes, path } = match parse_trust_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            crate::diag::error(&format!(
                "sbx: {msg} — usage: {}",
                help::synopsis_of(&["trust"])
            ));
            return ExitCode::from(2);
        }
    };
    let path = config_path_arg(path);
    // A file trusted **by location** (the global config, or a file of `apps/`, `bundles/` or
    // `net-groups/` beside it): no reader ever looks for a marker on one, so recording one writes a
    // file nothing consults and says a gate was closed that does not exist. `--show` then reported
    // a verdict — "trusted", and "changed since it was trusted" after the next edit — about a gate
    // the loader never opens. The editing verbs answer from the same predicate.
    match config::trust_by(&path) {
        config::TrustBy::Location => {
            diag::note(&format!(
                "{} is trusted by location; `sbx trust` is not needed",
                visible_path(&path)
            ));
            return ExitCode::SUCCESS;
        }
        config::TrustBy::Unrecorded => {
            diag::note(&format!(
                "{}; `sbx trust` records nothing",
                no_trust_recorded(&path)
            ));
            return ExitCode::SUCCESS;
        }
        config::TrustBy::Marker => {}
    }
    if show {
        show_trust(&path)
    } else {
        record_trust(&path, yes)
    }
}

/// `sbx trust`'s parsed arguments.
#[derive(Debug, PartialEq, Eq)]
struct TrustArgs {
    /// `--show`: report the state, change nothing.
    show: bool,
    /// `--yes`: record without asking — the answer a script gives, since it has no terminal.
    yes: bool,
    /// The config to act on; the project `.sbx.toml` of the current directory when absent.
    path: Option<OsString>,
}

/// Parse `sbx trust`'s arguments. `--show` and `--yes` are honored in any position, and both at
/// once, an unknown flag or a second path is an error — recording trust is the tool's most security-sensitive
/// write, so a mistyped or trailing `--show` must never fall through to it. A pure helper (tested).
fn parse_trust_args(args: Vec<OsString>) -> Result<TrustArgs, String> {
    let mut parsed = TrustArgs {
        show: false,
        yes: false,
        path: None,
    };
    for arg in args {
        match arg.to_str() {
            Some("--show") => parsed.show = true,
            Some("--yes") => parsed.yes = true,
            Some(tok) if tok.starts_with('-') => {
                return Err(format!("unknown flag {}", visible(tok)));
            }
            // Not UTF-8 and flag-shaped: still a flag, named by its debug form since it has no text.
            None if arg.as_bytes().starts_with(b"-") => {
                return Err(format!("unknown flag {arg:?}"));
            }
            _ => {
                if parsed.path.is_some() {
                    return Err(format!(
                        "trust takes a single path, and {arg:?} is a second one"
                    ));
                }
                parsed.path = Some(arg);
            }
        }
    }
    if parsed.show && parsed.yes {
        return Err(
            "`--yes` records the trust that `--show` only reports: give one of them".into(),
        );
    }
    Ok(parsed)
}

/// Record trust for a config's current contents, so its security-relevant fields are honored
/// until the file changes again: [`review_and_trust`], then the line that says what came of it.
fn record_trust(path: &Path, yes: bool) -> ExitCode {
    let store_dir = match trust_store_dir() {
        Ok(d) => d,
        Err(code) => return code,
    };
    match review_and_trust(&store_dir, path, yes, &[]) {
        TrustOutcome::Recorded => {
            let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
            outln!("{}", render_trust_recorded(path, &pal));
            ExitCode::SUCCESS
        }
        TrustOutcome::Declined => {
            diag::error(&format!("sbx: not trusting {}", visible_path(path)));
            ExitCode::FAILURE
        }
        TrustOutcome::Failed(e) => {
            crate::diag::error(&format!("sbx: cannot trust {e}"));
            ExitCode::FAILURE
        }
    }
}

/// What came of a trust a verb set out to record.
#[derive(Debug)]
pub(crate) enum TrustOutcome {
    /// The marker was written.
    Recorded,
    /// Nobody approved what the review showed: the answer was no, or there was no terminal to ask
    /// and no `--yes`. Nothing was written.
    Declined,
    /// The config or a file its trust covers could not be read, what it grants could not be listed
    /// whole, or the marker could not be written. Nothing was written.
    Failed(std::io::Error),
}

/// Show what trusting a config grants, ask, and record trust over the bytes that were shown.
///
/// The contents are read once, shown, and those very bytes are what gets hashed
/// ([`trust::trust_written`]): the tree is writable from the cage, so a second read after the
/// question would attest to whatever was written while the user was reading. A config that already
/// matches its marker grants nothing new and is re-recorded without a question. The review goes to
/// stderr; the caller says what came of it.
///
/// `stops` are the refusals a launch met since the caller wrote the file. The review shows those
/// the approval brings ([`Approval::stops`]), and each other one is noted ahead of it, or alone
/// when there is no review to show.
pub(crate) fn review_and_trust(
    store_dir: &Path,
    path: &Path,
    yes: bool,
    stops: &[String],
) -> TrustOutcome {
    let note_but = |shown: &[String]| {
        for stop in stops.iter().filter(|stop| !shown.contains(stop)) {
            diag::note(stop);
        }
    };
    let review = match Review::of(store_dir, path) {
        Ok(review) => review,
        Err(e) => {
            note_but(&[]);
            return TrustOutcome::Failed(e);
        }
    };
    if review.state != trust::TrustState::Trusted {
        let shown = review.shown(store_dir, path);
        let epal = style::Palette::for_stream(std::io::stderr().is_terminal());
        note_but(match &shown.approval {
            Some(Ok(approval)) => &approval.stops,
            _ => &[],
        });
        err!(
            "{}",
            render_trust_review(
                path,
                shown.known,
                &shown.files,
                shown.approval.as_ref(),
                &epal
            )
        );
        if matches!(&shown.approval, Some(Ok(approval)) if !approval.whole) {
            return TrustOutcome::Failed(unlisted(path));
        }
        if !yes && !crate::cli::confirm::ask("trust these contents?", "these contents are intended")
        {
            return TrustOutcome::Declined;
        }
    } else {
        note_but(&[]);
    }
    match review.record(store_dir, path) {
        Ok(()) => TrustOutcome::Recorded,
        Err(e) => TrustOutcome::Failed(e),
    }
}

/// One read of a config and of the files its trust covers: the bytes an approval is about.
pub(crate) struct Review {
    /// The verdict over what was read.
    pub(crate) state: trust::TrustState,
    /// The hash of what was read, the one a marker would hold: two reviews of the same contents
    /// carry the same one, so an answer can name the contents it was given for.
    pub(crate) digest: String,
    sbx: Vec<u8>,
    covered: trust::TrustInputs,
}

/// What a person is shown of a [`Review`] before they answer.
pub(crate) struct ShownReview {
    /// Whether a copy of the contents last approved is on record.
    pub(crate) known: bool,
    /// The files read, and those the approval covered that are gone.
    pub(crate) files: Vec<ShownFile>,
    /// What approving them brings ([`approval_of`]).
    pub(crate) approval: Option<Result<Approval, String>>,
}

impl Review {
    /// Read `path` and the files its trust covers, once.
    pub(crate) fn of(store_dir: &Path, path: &Path) -> std::io::Result<Self> {
        let sbx = crate::config::safety::read_safe_bytes(path)?;
        let covered = trust::trust_inputs_for(path, &sbx)?;
        let digest = trust::content_hash(&sbx, &covered);
        Ok(Review {
            state: trust::verdict_for_hash(store_dir, path, &digest),
            digest,
            sbx,
            covered,
        })
    }

    /// What there is to show of what was read. The configuration is resolved twice for it, so a
    /// caller that shows nothing asks for nothing.
    pub(crate) fn shown(&self, store_dir: &Path, path: &Path) -> ShownReview {
        let before = trust::approved(store_dir, path);
        ShownReview {
            known: before.is_some(),
            files: files_of(path, before.as_ref(), (&self.sbx, &self.covered)),
            approval: approval_of(path, before.as_ref(), &self.sbx, &self.covered),
        }
    }

    /// Record trust over the bytes this review read ([`attest`]): what changed since no longer
    /// matches the marker, and is not approved with them.
    pub(crate) fn record(&self, store_dir: &Path, path: &Path) -> std::io::Result<()> {
        attest(store_dir, path, &self.sbx, &self.covered)
    }
}

/// Record trust for the config at `path` over `text`, which the caller composed or showed, and the
/// files it covers as they were admitted ([`trust::trust_written`]).
///
/// Refused when what `text` grants cannot be listed whole. How much of a config is read depends on
/// the user's own lists too, so what no review showed and no write told could come to apply later,
/// under an approval given without it. Contents approved already are recorded again as they are.
pub(crate) fn attest(
    store_dir: &Path,
    path: &Path,
    text: &[u8],
    covered: &trust::TrustInputs,
) -> std::io::Result<()> {
    let digest = trust::content_hash(text, covered);
    if trust::verdict_for_hash(store_dir, path, &digest) != trust::TrustState::Trusted
        && let Some(cwd) = project_of(path)
        && config::load_as(cwd, text, trust::TrustState::Trusted)
            .is_ok_and(|resolved| resolved.leaves_app_rules_out())
    {
        return Err(unlisted(path));
    }
    trust::trust_written(store_dir, path, text, covered)
}

/// Why no trust is recorded for contents whose grants are not all listed, and what comes before
/// another try: the verbs that report it end on the `sbx trust` to run.
fn unlisted(path: &Path) -> std::io::Error {
    let said = format!(
        "{}: {UNLISTED}: shorten them, or give fewer apps a `network`, first",
        visible_path(path)
    );
    std::io::Error::new(std::io::ErrorKind::InvalidData, said)
}

/// What keeps a config from being approved when its apps hold more network rules than sbx reads.
pub(crate) const UNLISTED: &str = "what it grants cannot be listed whole, since the network rules \
                                   of its apps take more room together than sbx reads";

/// What approving a config brings, as [`render_approval`] shows it.
pub(crate) struct Approval {
    /// What it grants ([`config::grants`]), what the mise files it covers declare
    /// ([`config::mise_grants`]) and the sops files it covers ([`config::sops_grants`]).
    pub(crate) grants: Vec<config::Grant>,
    /// Whether the contents last approved say the same: what changed is a comment, or how the files
    /// are written.
    same: bool,
    /// What a launch stops on once it is given, and does not without it
    /// ([`config::refusals_introduced`]).
    pub(crate) stops: Vec<String>,
    /// Whether `grants` holds all it grants, without which it is not recorded ([`attest`]).
    whole: bool,
}

/// The project `path` is the config of, or `None` when it is not a file the loader reads as one.
fn project_of(path: &Path) -> Option<&Path> {
    if path.file_name() != Some(std::ffi::OsStr::new(config::PROJECT_CONFIG)) {
        return None;
    }
    let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    Some(directory.unwrap_or(Path::new(".")))
}

/// What approving `now` and the files its trust covers brings, read off the resolved configuration:
/// over the approved contents when a copy is on record and still resolves, else over the same
/// contents left untrusted — which is what the project gets without the approval.
///
/// `None` when `path` is not a file the loader reads as a project config, since resolving it would
/// describe a configuration no launch applies. An error when `now` itself does not resolve: the
/// text diff is then all the review can show.
fn approval_of(
    path: &Path,
    approved: Option<&(Vec<u8>, trust::TrustInputs)>,
    now: &[u8],
    covered: &trust::TrustInputs,
) -> Option<Result<Approval, String>> {
    let cwd = project_of(path)?;
    let after = match config::load_as(cwd, now, trust::TrustState::Trusted) {
        Ok(resolved) => resolved,
        Err(e) => return Some(Err(e)),
    };
    let before = approved
        .and_then(|(old, _)| config::load_as(cwd, old, trust::TrustState::Trusted).ok())
        .map_or_else(
            || config::load_as(cwd, now, trust::TrustState::Untrusted),
            Ok,
        );
    Some(before.map(|before| {
        let stops = config::refusals_introduced(&before, &after);
        let whole = !after.leaves_app_rules_out();
        let mut grants = config::grants(before, after);
        let was = approved.map(|(_, was)| was);
        grants.extend(config::mise_grants(was, covered));
        grants.extend(config::sops_grants(was, covered));
        config::sort_grants(&mut grants);
        let read = |sbx: &[u8]| std::str::from_utf8(sbx).ok()?.parse::<toml::Table>().ok();
        let same = approved.is_some_and(|(old, was)| {
            read(old) == read(now) && config::covers_the_same(was, covered)
        });
        Approval {
            grants,
            same,
            stops,
            whole,
        }
    }))
}

/// One file of what a trust covers, as it was approved and as it is. The bytes are what the approval
/// is about: two contents that differ in bytes no reader tells apart are not the same.
pub(crate) struct ShownFile {
    /// The name it is shown under.
    pub(crate) name: String,
    /// What was approved, or `None` for a file the approval did not cover, or when no copy of what
    /// it covered is on record.
    pub(crate) was: Option<Vec<u8>>,
    /// What was read, or `None` for a file that is gone.
    pub(crate) now: Option<Vec<u8>>,
}

/// The files a trust covers, each beside its approved contents: the config as it was given, then
/// each mise file by its path relative to the project, then each sops file the config names, under
/// `sops:`, then what the approval covered and is no longer there. A sops file is shown as it is on
/// disk, ciphertext and metadata: the metadata is what decides where the host's `sops` fetches its
/// key, so a change to it is what the review must show.
///
/// The config is held to the config, and a covered file to the covered file of its name: the config
/// is named as it was typed, from any directory, and a project may name a mise file the same way.
fn files_of(
    path: &Path,
    approved: Option<&(Vec<u8>, trust::TrustInputs)>,
    (sbx, covered): (&[u8], &trust::TrustInputs),
) -> Vec<ShownFile> {
    let config = path.display().to_string();
    let named = |tag: &str| {
        if tag == config {
            format!("{tag} (a file its trust covers)")
        } else {
            tag.to_string()
        }
    };
    let before = approved.map_or(&[][..], |(_, covered)| covered);
    let of = |set: &[(String, Vec<u8>)], tag: &str| {
        let held = set.iter().find(|(held, _)| held == tag);
        held.map(|(_, bytes)| bytes.clone())
    };
    let gone = before.iter().filter(|(tag, _)| of(covered, tag).is_none());
    let mut files = vec![ShownFile {
        was: approved.map(|(sbx, _)| sbx.clone()),
        now: Some(sbx.to_vec()),
        name: config.clone(),
    }];
    files.extend(covered.iter().chain(gone).map(|(tag, _)| ShownFile {
        name: named(tag),
        was: of(before, tag),
        now: of(covered, tag),
    }));
    files
}

/// The review printed before a trust is recorded: what the approval brings ([`render_approval`]),
/// then per file what changed since the approved contents — or, when none are
/// recorded, every line, since all of it is being granted — and last how many of the grants are
/// marked ([`render_marked`]). A file that appeared shows as all added,
/// one that went away as all removed, and an unchanged file is not shown. An empty file has no line
/// to show, so its coming or going is said in words. A pure presenter (its layout is asserted in a
/// test).
fn render_trust_review(
    path: &Path,
    known: bool,
    files: &[ShownFile],
    approval: Option<&Result<Approval, String>>,
    pal: &style::Palette,
) -> String {
    let (n, dim, r) = (pal.name, pal.dim, pal.reset);
    let shown_path = visible_path(path);
    let mut out = if known {
        format!("sbx: {n}{shown_path}{r} changed since it was trusted; trusting it grants:\n")
    } else {
        format!(
            "sbx: {n}{shown_path}{r} {dim}(no approved contents on record){r}; trusting it grants:\n"
        )
    };
    if let Some(approval) = approval {
        out.push_str(&render_approval(approval, pal));
    }
    for ShownFile { name, was, now } in files {
        if known && was == now {
            continue;
        }
        let (old, new) = (was.as_deref(), now.as_deref());
        out.push_str(&format!("{n}--- {}{r}\n", visible(name)));
        out.push_str(&match (old.unwrap_or_default(), new.unwrap_or_default()) {
            (b"", b"") if new.is_some() => format!("{dim}(an empty file){r}\n"),
            (b"", b"") => format!("{dim}(an empty file, no longer there){r}\n"),
            (old, new) => render_line_diff(old, new, pal),
        });
    }
    if let Some(Ok(approval)) = approval {
        out.push_str(&render_marked(&approval.grants, pal));
    }
    out
}

/// How many of `grants` carry each mark of [`render_approval`], as the line a review ends on: the
/// files shown in between may have taken them off the screen by the time the question is asked.
/// Empty where none is marked.
fn render_marked(grants: &[config::Grant], pal: &style::Palette) -> String {
    let of = |risk| grants.iter().filter(|g| g.risk == risk).count();
    let counted: Vec<String> = [
        (of(config::Risk::High), pal.err, "!!"),
        (of(config::Risk::Notable), pal.warn, "!"),
    ]
    .into_iter()
    .filter(|(count, ..)| *count > 0)
    .map(|(count, hue, mark)| format!("{count} marked {hue}{mark}{}", pal.reset))
    .collect();
    if counted.is_empty() {
        return String::new();
    }
    format!(
        "sbx: of the grants listed above, {}\n",
        diag::first_named(&counted, counted.len())
    )
}

/// How many apps the line of a grant names before it counts the rest: a project may give one thing
/// to every app it declares.
const APPS_NAMED: usize = 5;

/// What an approval brings: its grants, one per line, most serious first, then each refusal a
/// launch stops on once it is given. A grant is marked `!!` in the error hue for a
/// [`config::Risk::High`] grant, `!` in the caution hue for a [`config::Risk::Notable`] one (two
/// marks rather than two hues alone, so the difference survives a pipe), then the apps it belongs
/// to, the field, what is granted and why it is flagged. Every value a config wrote goes through
/// [`visible`], since the config is the project's. A pure presenter.
fn render_approval(approval: &Result<Approval, String>, pal: &style::Palette) -> String {
    let (dim, r) = (pal.dim, pal.reset);
    let Approval {
        grants,
        same,
        stops,
        ..
    } = match approval {
        Ok(approval) => approval,
        Err(e) => {
            return format!(
                "  {dim}grants could not be computed: {}{r}\n",
                visible(&diag::one_line(e))
            );
        }
    };
    let mut out = String::new();
    if grants.is_empty() {
        let said = match same {
            true => "no security field changes",
            false => "nothing more is granted",
        };
        out.push_str(&format!("  {dim}{said}{r}\n"));
    }
    for g in grants {
        let mark = match g.risk {
            config::Risk::High => format!("{}!!{r}", pal.err),
            config::Risk::Notable => format!("{}! {r}", pal.warn),
            config::Risk::Info => "  ".to_string(),
        };
        let named = visible(&diag::first_named(&g.apps, APPS_NAMED));
        let scope = match g.apps.len() {
            0 => String::new(),
            1 => format!("app {named}, "),
            _ => format!("apps {named}, "),
        };
        let why = if g.why.is_empty() {
            String::new()
        } else {
            format!(" {dim}— {}{r}", visible(&g.why))
        };
        out.push_str(&format!(
            "  {mark} {scope}{}: {}{why}\n",
            g.field,
            visible(&g.what)
        ));
    }
    for why in stops {
        out.push_str(&format!(
            "  {}a launch then stops{r}: {}\n",
            pal.err,
            visible(why)
        ));
    }
    out
}

/// What is said under a line that ends its file without a break.
pub(crate) const UNENDED: &str = "no line break at the end of the file";

/// One changed line of a diff ([`line_diff`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChangedLine<'a> {
    /// The line numbers, in the old text and in the new one, of the run of changes this line
    /// opens; `None` for a line that carries a run on.
    pub(crate) opens: Option<(usize, usize)>,
    /// Whether the line is added, or removed.
    pub(crate) added: bool,
    /// The line, with the break that ends it.
    line: &'a [u8],
}

impl ChangedLine<'_> {
    /// The line as a person is to read it, without its break: a carriage return before the break,
    /// a character that acts on what is around it and a byte that is no text are written out.
    pub(crate) fn shown(&self) -> String {
        let line = self.line.strip_suffix(b"\n").unwrap_or(self.line);
        visible(&diag::spelled_out(line))
    }

    /// Whether the line ends the file without a break, which its text does not show.
    pub(crate) fn unended(&self) -> bool {
        !self.line.ends_with(b"\n")
    }
}

/// The lines `new` changes of `old`, in order, unchanged ones left out. A line is its bytes, the
/// break that ends it included, so contents that differ give at least one.
///
/// The common head and tail are set aside first, and the middle is matched by longest common
/// subsequence. A middle too large for that table is given as removed in full and added in full:
/// more than the change, never less, which is the direction a review may err in.
pub(crate) fn line_diff<'a>(old: &'a [u8], new: &'a [u8]) -> Vec<ChangedLine<'a>> {
    let lines =
        |bytes: &'a [u8]| -> Vec<&'a [u8]> { bytes.split_inclusive(|b| *b == b'\n').collect() };
    let (a, b) = (lines(old), lines(new));
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    let (mut out, mut i, mut j, mut in_run) = (Vec::new(), 0, 0, false);
    for op in diff_ops(am, bm) {
        if op == Op::Same {
            (i, j, in_run) = (i + 1, j + 1, false);
            continue;
        }
        let added = op == Op::Add;
        out.push(ChangedLine {
            opens: (!in_run).then_some((head + i + 1, head + j + 1)),
            added,
            line: if added { bm[j] } else { am[i] },
        });
        in_run = true;
        if added {
            j += 1;
        } else {
            i += 1;
        }
    }
    out
}

/// [`line_diff`] as the terminal shows it: removed lines under `-`, added ones under `+`, each run
/// of changes introduced by the line numbers it starts at, and a last line with no break followed by
/// a line under `\` that says so. A pure presenter.
fn render_line_diff(old: &[u8], new: &[u8], pal: &style::Palette) -> String {
    let mut out = String::new();
    for line in line_diff(old, new) {
        if let Some((was, now)) = line.opens {
            out.push_str(&format!("{}@@ -{was} +{now} @@{}\n", pal.dim, pal.reset));
        }
        let (mark, hue) = if line.added {
            ('+', pal.ok)
        } else {
            ('-', pal.err)
        };
        out.push_str(&format!("{hue}{mark}{}{}\n", line.shown(), pal.reset));
        if line.unended() {
            out.push_str(&format!("{}\\ {UNENDED}{}\n", pal.dim, pal.reset));
        }
    }
    out
}

/// One step of a line diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Same,
    Del,
    Add,
}

/// The largest LCS table [`diff_ops`] builds, in cells; past it the middle is replaced whole.
const MAX_DIFF_CELLS: usize = 4_000_000;

/// The edit script from `a` to `b`, by longest common subsequence. Every line of `a` is consumed
/// by a `Same` or a `Del`, every line of `b` by a `Same` or an `Add`, in order.
fn diff_ops<T: PartialEq>(a: &[T], b: &[T]) -> Vec<Op> {
    let (n, m) = (a.len(), b.len());
    if n.saturating_mul(m) > MAX_DIFF_CELLS {
        return std::iter::repeat_n(Op::Del, n)
            .chain(std::iter::repeat_n(Op::Add, m))
            .collect();
    }
    // `lcs[i][j]`: the longest common subsequence of `a[i..]` and `b[j..]`.
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut ops) = (0, 0, Vec::with_capacity(n + m));
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            ops.push(Op::Same);
            (i, j) = (i + 1, j + 1);
        } else if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
            ops.push(Op::Add);
            j += 1;
        } else {
            ops.push(Op::Del);
            i += 1;
        }
    }
    ops
}

/// The confirmation line for a recorded trust — the resulting `trusted` state word in green,
/// matching how `sbx trust --show` renders that state. A pure presenter (its colored layout is
/// asserted in a test); every span is empty under a non-terminal.
fn render_trust_recorded(path: &Path, pal: &style::Palette) -> String {
    let shown_path = visible_path(path);
    format!("sbx: {}trusted{} {shown_path}", pal.ok, pal.reset)
}

/// Report a config's current trust state and, when it is not trusted, what approving it would
/// bring ([`render_approval`]). A query never changes anything, so it succeeds whatever the state —
/// the verdict is the message, not the exit code. A config that cannot be read reports its verdict
/// alone, since the verdict is what was asked.
fn show_trust(path: &Path) -> ExitCode {
    let store_dir = match trust_store_dir() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let state = trust::state(&store_dir, path);
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!("{}", render_trust_verdict(path, state, &pal));
    if state != trust::TrustState::Trusted
        && let Ok(sbx) = crate::config::safety::read_safe_bytes(path)
        && let Ok(covered) = trust::trust_inputs_for(path, &sbx)
        && let Some(approval) = approval_of(
            path,
            trust::approved(&store_dir, path).as_ref(),
            &sbx,
            &covered,
        )
    {
        out!("{}", render_approval(&approval, &pal));
    }
    ExitCode::SUCCESS
}

/// Render a trust verdict — a pure presenter (so its colored layout is asserted in a test). The
/// state word carries the conventional hue: `trusted` green, `untrusted` yellow (the default
/// state, security fields simply not applied — a caution, not an error), and `changed` red (it
/// was trusted and has since drifted, so re-approval is needed). Only the state word is colored;
/// the re-approval hint stays plain. Every span is empty under a non-terminal.
fn render_trust_verdict(path: &Path, state: trust::TrustState, pal: &style::Palette) -> String {
    let (ok, warn, err, r) = (pal.ok, pal.warn, pal.err, pal.reset);
    let verdict = match state {
        trust::TrustState::Trusted => format!("{ok}trusted{r}"),
        trust::TrustState::Untrusted => format!("{warn}untrusted{r}"),
        trust::TrustState::Changed => {
            let word = config::manage::path_word(path);
            format!(
                "{err}changed{r} since it was trusted — re-run `sbx trust {word}` to re-approve"
            )
        }
    };
    format!("sbx: {} is {verdict}", visible_path(path))
}

/// `sbx untrust [path]`: revoke a project config's trust, so its security-relevant
/// fields stop applying until it is trusted again.
pub(crate) fn untrust_cmd(args: Vec<OsString>) -> ExitCode {
    // `untrust` takes at most one path and defines no flag, so a leading `-` is a typo rather than
    // a relative path. Read as a path it would revoke nothing and *report success*, which is the
    // one answer a revocation must never give when it did not happen.
    if let Some(bad) = args
        .first()
        .filter(|a| a.to_string_lossy().starts_with('-'))
    {
        // A token with no text is named by its debug form, as `trust` names it.
        let named = bad
            .to_str()
            .map_or_else(|| format!("{bad:?}"), |text| format!("'{}'", visible(text)));
        diag::error(&format!("sbx: untrust takes no option {named}"));
        errln!("sbx: usage: {}", help::synopsis_of(&["untrust"]));
        return ExitCode::from(2);
    }
    if let Err(code) = crate::cli::reject_extra(&["untrust"], args.get(1..).unwrap_or_default()) {
        return code;
    }
    let path = config_path_arg(args.into_iter().next());
    // The same answers as `trust`: a file trusted by location, or one no trust is recorded for,
    // has no marker to revoke, and answering "was not trusted" about it would describe a gate that
    // does not exist.
    match config::trust_by(&path) {
        config::TrustBy::Location => {
            diag::note(&format!(
                "{} is trusted by location; there is no marker to revoke",
                visible_path(&path)
            ));
            return ExitCode::SUCCESS;
        }
        config::TrustBy::Unrecorded => {
            diag::note(&format!(
                "{}; there is no marker to revoke",
                no_trust_recorded(&path)
            ));
            return ExitCode::SUCCESS;
        }
        config::TrustBy::Marker => {}
    }
    let store_dir = match trust_store_dir() {
        Ok(d) => d,
        Err(code) => return code,
    };
    let result = match trust::untrust(&store_dir, &path) {
        Ok(existed) => existed,
        Err(e) => {
            crate::diag::error(&format!(
                "sbx: cannot revoke trust for {}: {e}",
                visible_path(&path)
            ));
            return ExitCode::FAILURE;
        }
    };
    let pal = style::Palette::for_stream(std::io::stdout().is_terminal());
    outln!("{}", render_untrust_result(&path, result, &pal));
    ExitCode::SUCCESS
}

/// The confirmation line for `sbx untrust`. When a marker existed it is revoked — the result is
/// the untrusted default, so `revoked` takes the caution hue that `--show` gives that state; when
/// none existed it is a benign no-op, with the note dimmed. A pure presenter, asserted in a test.
fn render_untrust_result(path: &Path, existed: bool, pal: &style::Palette) -> String {
    let shown_path = visible_path(path);
    if existed {
        format!(
            "sbx: {}revoked{} trust for {shown_path}",
            pal.warn, pal.reset
        )
    } else {
        format!(
            "sbx: {shown_path} was not trusted; {}nothing to revoke{}",
            pal.dim, pal.reset
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::Path;

    #[test]
    fn trust_verdict_is_plain_text_when_uncolored() {
        let p = style::Palette::plain();
        let path = Path::new("/p/.sbx.toml");
        assert_eq!(
            render_trust_verdict(path, trust::TrustState::Trusted, &p),
            "sbx: /p/.sbx.toml is trusted"
        );
        assert_eq!(
            render_trust_verdict(path, trust::TrustState::Untrusted, &p),
            "sbx: /p/.sbx.toml is untrusted"
        );
        assert_eq!(
            render_trust_verdict(Path::new("/p q/x.toml"), trust::TrustState::Changed, &p),
            "sbx: /p q/x.toml is changed since it was trusted — re-run `sbx trust '/p q/x.toml'` \
             to re-approve",
            "the command names the file shown, one word to a shell"
        );
    }

    #[test]
    fn parse_trust_args_honors_show_in_any_position_and_rejects_stray_tokens() {
        let os = |s: &str| OsString::from(s);
        // `--show` after the path must SHOW, not record trust — the security-sensitive default.
        let parsed = parse_trust_args(vec![os("./repo/.sbx.toml"), os("--show")]).unwrap();
        assert!(parsed.show, "trailing --show must be honored");
        assert_eq!(parsed.path, Some(os("./repo/.sbx.toml")));
        // `--show` first, path after.
        let parsed = parse_trust_args(vec![os("--show"), os("p.toml")]).unwrap();
        assert!(parsed.show);
        assert_eq!(parsed.path, Some(os("p.toml")));
        // `--yes` in either position, and not mistaken for `--show`.
        let parsed = parse_trust_args(vec![os("p.toml"), os("--yes")]).unwrap();
        assert_eq!(
            parsed,
            TrustArgs {
                show: false,
                yes: true,
                path: Some(os("p.toml"))
            }
        );
        // No args: record the default path, asking first.
        assert_eq!(
            parse_trust_args(vec![]).unwrap(),
            TrustArgs {
                show: false,
                yes: false,
                path: None
            }
        );
        // An unknown flag or a second path is rejected (so a typo cannot fall through to a record).
        assert!(parse_trust_args(vec![os("--shwo")]).is_err());
        // Whoever typed both believes the contents were trusted, and `--show` records nothing.
        for both in [["--show", "--yes"], ["--yes", "--show"]] {
            let refused = parse_trust_args(both.map(os).to_vec()).unwrap_err();
            assert!(refused.contains("give one of them"), "{refused}");
        }
        assert!(parse_trust_args(vec![os("--y")]).is_err());
        assert_eq!(
            parse_trust_args(vec![os("a.toml"), os("b.toml")]).unwrap_err(),
            r#"trust takes a single path, and "b.toml" is a second one"#
        );
    }

    #[test]
    fn a_token_that_is_not_utf8_is_a_flag_when_it_starts_with_a_dash() {
        use std::os::unix::ffi::OsStringExt as _;

        let bytes = |b: &[u8]| OsString::from_vec(b.to_vec());
        let err = parse_trust_args(vec![OsString::from("--show"), bytes(b"-\xff")]).unwrap_err();
        assert_eq!(err, r#"unknown flag "-\xFF""#);
        // A path that is not UTF-8 is still the path.
        let parsed = parse_trust_args(vec![bytes(b"\xff.toml")]).unwrap();
        assert_eq!(parsed.path, Some(bytes(b"\xff.toml")));
    }

    /// The lines `trust`, `trust --show` and `untrust` print on stdout name the path written out,
    /// as the review on stderr does: a glob or a completion can hand sbx a name a cage or an archive
    /// chose, and its escape sequences would otherwise reach the terminal. A printable name is shown
    /// as it is.
    #[test]
    fn every_line_naming_the_path_writes_its_control_characters_out() {
        let p = style::Palette::plain();
        let path = Path::new("a\u{1b}[2Jb\r/.sbx.toml");
        let lines = [
            ("recorded", render_trust_recorded(path, &p)),
            (
                "verdict",
                render_trust_verdict(path, trust::TrustState::Untrusted, &p),
            ),
            ("revoked", render_untrust_result(path, true, &p)),
            ("nothing to revoke", render_untrust_result(path, false, &p)),
        ];
        for (render, line) in &lines {
            assert!(!line.chars().any(char::is_control), "{render}: {line:?}");
            assert!(
                line.contains("a\\x1b[2Jb\\x0d/.sbx.toml"),
                "{render}: {line:?}"
            );
        }
        assert_eq!(
            render_trust_verdict(
                Path::new("/p/été/.sbx.toml"),
                trust::TrustState::Trusted,
                &p
            ),
            "sbx: /p/été/.sbx.toml is trusted"
        );
    }

    /// An approval is taken of what a review lists, so a project whose apps hold more network rules
    /// than sbx reads is not approved, by `--yes` no more than by an answer: how much is read depends
    /// on lists the project does not hold, and the rest could come to apply later. One within what is
    /// read is approved, as is a config no launch reads as a project's.
    #[test]
    fn a_review_that_cannot_list_all_it_grants_is_not_approved() {
        use crate::testutil::{EnvVar, TmpDir, config_of_long_app_policies, env_lock};
        let _lock = env_lock();
        let (home, data, store) = (TmpDir::new(), TmpDir::new(), TmpDir::new());
        let _cfg = EnvVar::set("XDG_CONFIG_HOME", home.path());
        let _data = EnvVar::set("SBX_DATA_DIR", data.path());
        let _state = EnvVar::set("XDG_STATE_HOME", data.path());
        for (name, apps, approved) in [
            (config::PROJECT_CONFIG, 200, false),
            (config::PROJECT_CONFIG, 20, true),
            ("other.toml", 200, true),
        ] {
            let project = TmpDir::new();
            let path = project.path().join(name);
            std::fs::write(&path, config_of_long_app_policies(apps)).unwrap();
            let outcome = review_and_trust(store.path(), &path, true, &[]);
            let state = Review::of(store.path(), &path).unwrap().state;
            match outcome {
                TrustOutcome::Recorded => assert!(approved, "{name}: {apps}"),
                TrustOutcome::Failed(why) => {
                    assert!(!approved, "{name}: {apps}: {why}");
                    let said = why.to_string();
                    assert!(said.contains("cannot be listed whole"), "{said}");
                }
                TrustOutcome::Declined => panic!("{name}: {apps}: nobody was asked"),
            }
            assert_eq!(state == trust::TrustState::Trusted, approved, "{name}");
        }

        // A verb that composed the text is refused as an answer is, and contents approved already
        // are recorded again: how much of them is read may have changed with the lists below.
        let project = TmpDir::new();
        let path = project.path().join(config::PROJECT_CONFIG);
        let text = config_of_long_app_policies(200);
        std::fs::write(&path, &text).unwrap();
        // Nobody is asked for an answer that could not be recorded.
        let unasked = review_and_trust(store.path(), &path, false, &[]);
        assert!(
            matches!(&unasked, TrustOutcome::Failed(why) if why.to_string().ends_with("first")),
            "{unasked:?}"
        );
        let (text, covered) = (text.as_bytes(), trust::TrustInputs::new());
        let refused = attest(store.path(), &path, text, &covered).unwrap_err();
        assert!(
            refused.to_string().contains("cannot be listed whole"),
            "{refused}"
        );
        assert_eq!(
            Review::of(store.path(), &path).unwrap().state,
            trust::TrustState::Untrusted
        );
        trust::trust_written(store.path(), &path, text, &covered).unwrap();
        attest(store.path(), &path, text, &covered).unwrap();
    }

    /// The files a trust covers as a review holds them, the config first.
    fn covered(set: &[(&str, &str)]) -> (Vec<u8>, trust::TrustInputs) {
        let mut files = set
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()));
        let (_, config) = files.next().expect("a config");
        (config, files.collect())
    }

    /// The review of `now`, over `was` when it was approved, for the config typed as `path`.
    fn review_of(
        path: &str,
        was: Option<&(Vec<u8>, trust::TrustInputs)>,
        (sbx, inputs): &(Vec<u8>, trust::TrustInputs),
        approval: Option<&Result<Approval, String>>,
    ) -> String {
        let path = Path::new(path);
        let files = files_of(path, was, (sbx, inputs));
        let plain = style::Palette::plain();
        render_trust_review(path, was.is_some(), &files, approval, &plain)
    }

    /// A project may name a mise file by the path its config was typed under. Each is held to its
    /// own: both are shown at a first approval, told apart by name, and the one that changes since
    /// is the one shown, whichever it is, as one that appears or goes is.
    #[test]
    fn a_covered_file_named_as_the_config_was_typed_is_shown_for_itself() {
        let typed = "demo/.sbx.toml";
        let (before, after) = ("[tools]\nnode = \"22\"\n", "[tools]\nnode = \"24\"\n");
        let was = covered(&[("", "gpu = true\n"), (typed, before)]);
        let first = review_of(typed, None, &was, None);
        assert!(
            first.ends_with(
                "--- demo/.sbx.toml\n@@ -1 +1 @@\n+gpu = true\n\
                 --- demo/.sbx.toml (a file its trust covers)\n@@ -1 +1 @@\n+[tools]\n+node = \"22\"\n"
            ),
            "{first}"
        );
        let heads = |now: &(Vec<u8>, trust::TrustInputs)| -> Vec<String> {
            let shown = review_of(typed, Some(&was), now, None);
            shown
                .lines()
                .skip(1)
                .filter(|line| !line.starts_with("@@"))
                .map(str::to_string)
                .collect()
        };
        let other = "--- demo/.sbx.toml (a file its trust covers)";
        assert_eq!(
            heads(&covered(&[("", "gpu = true\n"), (typed, after)])),
            [other, "+node = \"24\"", "-node = \"22\""]
        );
        assert_eq!(
            heads(&covered(&[("", "gpu = false\n"), (typed, before)])),
            ["--- demo/.sbx.toml", "+gpu = false", "-gpu = true"]
        );
        assert_eq!(
            heads(&covered(&[("", "gpu = true\n")])),
            [other, "-[tools]", "-node = \"22\""]
        );
    }

    /// The approval is about bytes, so a change its lines do not show by their text is shown: a line
    /// ending, the break at the end of the file, a byte that is no text, a file with no line.
    #[test]
    fn a_change_the_text_of_a_line_does_not_show_is_shown() {
        let one = |bytes: Option<&[u8]>| -> (Vec<u8>, trust::TrustInputs) {
            let other = bytes.map(|b| ("mise.toml".to_string(), b.to_vec()));
            (b"x = 1\n".to_vec(), other.into_iter().collect())
        };
        type Bytes<'a> = Option<&'a [u8]>;
        let cases: [(Bytes, Bytes, &str); 8] = [
            (Some(b"a\n"), Some(b"a\r\n"), "@@ -1 +1 @@\n+a\\x0d\n-a\n"),
            (
                Some(b"a\n"),
                Some(b"a"),
                "@@ -1 +1 @@\n+a\n\\ no line break at the end of the file\n-a\n",
            ),
            (
                Some(b"a"),
                Some(b"a\n"),
                "@@ -1 +1 @@\n+a\n-a\n\\ no line break at the end of the file\n",
            ),
            (
                Some(b"a \xff\n"),
                Some(b"a \xfe\n"),
                "@@ -1 +1 @@\n+a \\xfe\n-a \\xff\n",
            ),
            // The byte, and the four characters it is written as.
            (
                Some(b"a \xff\n"),
                Some(b"a \\xff\n"),
                "@@ -1 +1 @@\n+a \\xff\n-a \\xff\n",
            ),
            (None, Some(b""), "(an empty file)\n"),
            (Some(b""), None, "(an empty file, no longer there)\n"),
            (Some(b""), Some(b"\n"), "@@ -1 +1 @@\n+\n"),
        ];
        for (was, now, shows) in cases {
            let review = review_of("p", Some(&one(was)), &one(now), None);
            assert_eq!(
                review,
                format!(
                    "sbx: p changed since it was trusted; trusting it grants:\n--- mise.toml\n{shows}"
                ),
                "{was:?} -> {now:?}"
            );
        }
    }

    #[test]
    fn the_review_shows_what_changed_since_the_approval_and_nothing_else() {
        // The scenario the review exists for: the cage appends a bind to a trusted config, and the
        // user is asked to re-approve. The added path is what they must see.
        let was = covered(&[
            (".sbx.toml", "network = \"filter\"\nenv = { A = \"1\" }\n"),
            ("mise.toml", "[tools]\nnode = \"22\"\n"),
        ]);
        let now = covered(&[
            (
                ".sbx.toml",
                "network = \"filter\"\nbinds = [\"/home/u/.ssh\"]\nenv = { A = \"1\" }\n",
            ),
            ("mise.toml", "[tools]\nnode = \"22\"\n"),
        ]);
        assert_eq!(
            review_of(".sbx.toml", Some(&was), &now, None),
            "sbx: .sbx.toml changed since it was trusted; trusting it grants:\n\
             --- .sbx.toml\n\
             @@ -2 +2 @@\n\
             +binds = [\"/home/u/.ssh\"]\n"
        );
    }

    #[test]
    fn the_grants_lead_the_review_most_serious_first_and_say_why() {
        let p = style::Palette::plain();
        let grant = |app: Option<&str>, field, what: &str, risk, why: &str| config::Grant {
            apps: app.map(str::to_string).into_iter().collect(),
            field,
            what: what.to_string(),
            risk,
            why: why.to_string(),
        };
        let grants = vec![
            grant(
                None,
                "secret",
                "https://api.example.com (Authorization)",
                config::Risk::High,
                "a credential is injected here",
            ),
            grant(
                Some("demo"),
                "forward",
                "1455",
                config::Risk::Notable,
                "host loopback port",
            ),
            grant(
                None,
                "network",
                "allow https://example.com",
                config::Risk::Info,
                "",
            ),
        ];
        let several = |count: usize| config::Grant {
            apps: (1..=count).map(|n| format!("a{n}")).collect(),
            ..grant(None, "forward", "1455", config::Risk::Info, "")
        };
        let approval = |grants, stops: &[&str]| {
            Ok(Approval {
                grants,
                same: stops.is_empty(),
                stops: stops.iter().map(ToString::to_string).collect(),
                whole: true,
            })
        };
        let now = covered(&[(".sbx.toml", "x = 1\n")]);
        let said = approval(grants, &["app `demo`: refused"]);
        assert_eq!(
            review_of(".sbx.toml", None, &now, Some(&said)),
            "sbx: .sbx.toml (no approved contents on record); trusting it grants:\n  \
             !! secret: https://api.example.com (Authorization) — a credential is injected here\n  \
             !  app demo, forward: 1455 — host loopback port\n     \
             network: allow https://example.com\n  \
             a launch then stops: app `demo`: refused\n\
             --- .sbx.toml\n\
             @@ -1 +1 @@\n\
             +x = 1\n\
             sbx: of the grants listed above, 1 marked !! and 1 marked !\n"
        );
        // The marks are counted again under the files, each that some grant carries.
        let marked = |risks: &[config::Risk]| {
            let grants = risks.iter().map(|&risk| grant(None, "task", "t", risk, ""));
            render_marked(&grants.collect::<Vec<_>>(), &p)
        };
        use config::Risk::{High, Info, Notable};
        let above = "sbx: of the grants listed above,";
        for (risks, said) in [
            (&[][..], String::new()),
            (&[Info, Info], String::new()),
            (&[High, Info, High], format!("{above} 2 marked !!\n")),
            (&[Notable, Info], format!("{above} 1 marked !\n")),
        ] {
            assert_eq!(marked(risks), said);
        }
        assert_eq!(
            render_approval(&approval(vec![], &[]), &p),
            "  no security field changes\n"
        );
        // A grant many apps receive is one line, which names the first of them.
        assert_eq!(
            render_approval(&approval(vec![several(2), several(5), several(7)], &[]), &p),
            "     apps a1 and a2, forward: 1455\n     \
             apps a1, a2, a3, a4 and a5, forward: 1455\n     \
             apps a1, a2, a3, a4, a5 and 2 more, forward: 1455\n"
        );
        // What stops is said where nothing is granted too, one line each, whatever the config wrote
        // in it.
        assert_eq!(
            render_approval(&approval(vec![], &["one\n!! forged\u{202e}", "two"]), &p),
            "  nothing more is granted\n  \
             a launch then stops: one\\x0a!! forged\\u{202e}\n  \
             a launch then stops: two\n"
        );
        // A reason can name what the config wrote, as that of a task which may run an interpreter.
        let open = grant(
            None,
            "task",
            "t",
            config::Risk::Notable,
            "may run `bash*\n!! forged\u{202e}`",
        );
        assert_eq!(
            render_approval(&approval(vec![open], &[]), &p),
            "  !  task: t — may run `bash*\\x0a!! forged\\u{202e}`\n"
        );
        assert_eq!(
            render_approval(&Err("bad \x1b[31mtoml\nline".to_string()), &p),
            format!(
                "  grants could not be computed: {}\n",
                visible(&diag::one_line("bad \x1b[31mtoml\nline"))
            )
        );
    }

    #[test]
    fn the_review_shows_every_line_when_nothing_was_approved_and_a_file_that_appeared() {
        let now = covered(&[(".sbx.toml", "binds = [\"/a\"]\n")]);
        assert_eq!(
            review_of(".sbx.toml", None, &now, None),
            "sbx: .sbx.toml (no approved contents on record); trusting it grants:\n\
             --- .sbx.toml\n\
             @@ -1 +1 @@\n\
             +binds = [\"/a\"]\n"
        );
        // A mise file created since the approval shows whole; one removed shows as removed.
        let was = covered(&[(".sbx.toml", "x = 1\n"), (".tool-versions", "node 20\n")]);
        let now = covered(&[(".sbx.toml", "x = 1\n"), ("mise.toml", "[tools]\n")]);
        let out = review_of(".sbx.toml", Some(&was), &now, None);
        assert!(
            out.contains("--- mise.toml\n@@ -1 +1 @@\n+[tools]\n"),
            "{out}"
        );
        assert!(
            out.contains("--- .tool-versions\n@@ -1 +1 @@\n-node 20\n"),
            "{out}"
        );
        assert!(
            !out.contains("--- .sbx.toml"),
            "an unchanged file is not shown:\n{out}"
        );
    }

    #[test]
    fn the_line_diff_replays_into_the_new_text() {
        // Whatever the script, applying it to the old lines must give the new ones — including the
        // fallback past the table limit, which replaces the middle whole.
        let cases = [
            ("a\nb\nc\n", "a\nx\nc\n"),
            ("", "a\nb\n"),
            ("a\nb\n", ""),
            ("a\nb\nc\nd\n", "b\nd\ne\n"),
            ("same\n", "same\n"),
        ];
        for (old, new) in cases {
            let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
            let (mut i, mut j, mut out) = (0, 0, Vec::new());
            for op in diff_ops(&a, &b) {
                match op {
                    Op::Same => {
                        assert_eq!(a[i], b[j]);
                        out.push(a[i]);
                        (i, j) = (i + 1, j + 1);
                    }
                    Op::Del => i += 1,
                    Op::Add => {
                        out.push(b[j]);
                        j += 1;
                    }
                }
            }
            assert_eq!(
                (i, j, out),
                (a.len(), b.len(), b.clone()),
                "{old:?} -> {new:?}"
            );
        }
        let big: Vec<String> = (0..3000).map(|n| n.to_string()).collect();
        let big: Vec<&str> = big.iter().map(String::as_str).collect();
        let ops = diff_ops(&big, &big[1..]);
        assert_eq!(
            ops.iter().filter(|o| **o == Op::Del).count(),
            3000,
            "past the limit"
        );
        assert_eq!(ops.iter().filter(|o| **o == Op::Add).count(), 2999);
    }

    /// A config the cage created is shown whole, so what it holds reaches the terminal at the
    /// moment the user decides what to grant. A character that would act on the terminal is shown
    /// as an escape instead, whichever line or name carries it, and a tab stays a tab.
    #[test]
    fn the_review_shows_a_character_that_acts_on_the_terminal_as_an_escape() {
        let now = covered(&[
            (
                ".sbx.toml",
                "a = 1\x1b[1A\x1b[2K\nb = 2\rc = 3\nd = \"\u{202e}x\u{2028}y\"\te = 4\n",
            ),
            ("mise\x07.toml", "[tools]\n"),
        ]);
        let out = review_of("p\x1b/.sbx.toml", None, &now, None);
        assert!(
            !out.contains(['\x1b', '\r', '\x07', '\u{202e}', '\u{2028}']),
            "a raw control character reached the review: {out:?}"
        );
        assert!(out.contains("p\\x1b/.sbx.toml"), "{out:?}");
        assert!(out.contains("+a = 1\\x1b[1A\\x1b[2K\n"), "{out:?}");
        assert!(out.contains("+b = 2\\x0dc = 3\n"), "{out:?}");
        assert!(
            out.contains("+d = \"\\u{202e}x\\u{2028}y\"\te = 4\n"),
            "{out:?}"
        );
        assert!(out.contains("--- mise\\x07.toml\n"), "{out:?}");
    }

    #[test]
    fn the_review_colors_removals_and_additions() {
        let p = style::Palette::colored();
        let out = render_line_diff(b"a\n", b"b\n", &p);
        assert!(out.contains(&format!("{}-a{}", p.err, p.reset)), "{out:?}");
        assert!(out.contains(&format!("{}+b{}", p.ok, p.reset)), "{out:?}");
    }

    #[test]
    fn trust_verdict_maps_each_state_to_its_hue_and_resets() {
        // The ON path: each state word takes its own span (green/yellow/red) and resets — a
        // swapped hue (the failure plain output cannot see) is caught here.
        let p = style::Palette::colored();
        let path = Path::new("/p/.sbx.toml");
        let cases = [
            (trust::TrustState::Trusted, p.ok, "trusted"),
            (trust::TrustState::Untrusted, p.warn, "untrusted"),
            (trust::TrustState::Changed, p.err, "changed"),
        ];
        for (state, span, word) in cases {
            let out = render_trust_verdict(path, state, &p);
            assert!(
                out.contains(&format!("{span}{word}{}", p.reset)),
                "{word} must be wrapped in its own span and reset:\n{out}"
            );
        }
    }

    #[test]
    fn trust_confirmations_are_plain_text_when_uncolored() {
        let p = style::Palette::plain();
        let path = Path::new("/p/.sbx.toml");
        assert_eq!(render_trust_recorded(path, &p), "sbx: trusted /p/.sbx.toml");
        assert_eq!(
            render_untrust_result(path, true, &p),
            "sbx: revoked trust for /p/.sbx.toml"
        );
        assert_eq!(
            render_untrust_result(path, false, &p),
            "sbx: /p/.sbx.toml was not trusted; nothing to revoke"
        );
    }

    #[test]
    fn trust_confirmations_carry_the_resulting_state_hue() {
        // The ON path: `trusted` green (matching the verdict), `revoked` yellow (the result is the
        // untrusted default), and the no-op note dimmed — each closed with a reset.
        let p = style::Palette::colored();
        let path = Path::new("/p/.sbx.toml");
        assert!(
            render_trust_recorded(path, &p).contains(&format!("{}trusted{}", p.ok, p.reset)),
            "a recorded trust must show `trusted` in green"
        );
        assert!(
            render_untrust_result(path, true, &p)
                .contains(&format!("{}revoked{}", p.warn, p.reset)),
            "a revocation must show `revoked` in the caution hue"
        );
        assert!(
            render_untrust_result(path, false, &p)
                .contains(&format!("{}nothing to revoke{}", p.dim, p.reset)),
            "a no-op revocation must dim the note"
        );
    }

    #[test]
    fn a_line_diff_opens_each_run_with_the_lines_it_starts_at() {
        let lines = |old: &str, new: &str| {
            line_diff(old.as_bytes(), new.as_bytes())
                .iter()
                .map(|line| (line.opens, line.added, line.shown()))
                .collect::<Vec<_>>()
        };
        assert_eq!(lines("a\nb\n", "a\nb\n"), []);
        assert_eq!(
            lines("a\nb\nc\n", "a\nc\nd\n"),
            [
                (Some((2, 2)), false, "b".to_string()),
                (Some((4, 3)), true, "d".to_string()),
            ]
        );
        assert_eq!(lines("", "a\n"), [(Some((1, 1)), true, "a".to_string())]);
    }
}

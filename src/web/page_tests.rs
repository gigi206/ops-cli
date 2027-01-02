//! The page as a person has it: served by the console, and driven in a real browser.
//!
//! What the server answers is tested beside its code. Here is what only a browser tells: that each
//! page draws, reads out and fits, that what is typed gets where it goes, and that what the page
//! asks for is what the server knows.
//!
//! They run where a Chrome is installed. `SBX_REQUIRE_BROWSER=1` has a machine without one fail them,
//! which is how the workflow that must run them is held to it.

mod browser;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value as Json;

use self::browser::Browser;
use super::api::tests::Desk;
use super::counts::tests::{counted, let_out};
use super::finished::tests::Was;
use super::live::tests::{Launched, Machine, bound, registered};
use super::tasks::tests::{offers, task};
use super::traffic::tests::{filed, kept_in, request};
use super::volume::Kept;
use super::volume::tests::{able, unable, written};
use super::written::tests::writes;
use super::*;
use crate::sandbox;
use crate::sandbox::control::{
    CaptureLevel, CapturePart, HttpVer, LogVerdict, Plane, Proto, RpcKind, Verdict,
};
use crate::sandbox::egress_stats::StatKind;
use crate::sandbox::fs_control::{FsKind, FsRing, fs_control_dir, fs_control_socket};
use crate::sandbox::lens::record_path;
use crate::sandbox::task_control::tests::plane_at;
use crate::session::{Kind, Registry, Session, SessionRuntime, read_start_ticks};
use crate::testutil::{Spawned, TmpDir};

/// A console on a project of its own, and the browser its page is open in.
struct Stage {
    /// Dropped first: its page asks the console of the project for as long as it is open.
    browser: Browser,
    console: Arc<Console>,
    desk: Desk,
    /// Where the browser keeps what it knows.
    _profile: TmpDir,
    /// Given back last, once the browser has ended.
    _place: Place,
}

/// How many browsers run at once. More of them than a machine has room for are each too slow for
/// what a test waits for.
const AT_ONCE: usize = 4;

/// One of the [`AT_ONCE`] browsers there may be.
struct Place;

static TAKEN: Mutex<usize> = Mutex::new(0);
static GIVEN_BACK: Condvar = Condvar::new();

impl Place {
    /// Wait for one.
    fn take() -> Self {
        let taken = TAKEN.lock().unwrap();
        let full = |taken: &mut usize| *taken >= AT_ONCE;
        *GIVEN_BACK.wait_while(taken, full).unwrap() += 1;
        Place
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        *TAKEN.lock().unwrap() -= 1;
        GIVEN_BACK.notify_one();
    }
}

/// An error of a script, a promise whose failure nothing took and a load the policy refused fail
/// the test at its end, whatever it came to look at. One that provokes some takes them first.
impl Drop for Stage {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let thrown = self.browser.thrown();
            assert!(thrown.is_empty(), "the page let fall: {thrown:#?}");
        }
    }
}

impl Stage {
    /// Open the page on what `writes` puts in the folders of the desk, or `None` where there is no
    /// browser. The console runs a script of the project in place of `sbx`, the one named as the verb.
    fn open(writes: impl FnOnce(&Desk)) -> Option<Self> {
        Self::on(|desk| {
            writes(desk);
            desk.data_dir()
        })
    }

    /// [`Self::open`], on the data directory `sets` answers, which is the plain one unless a record
    /// in that of the desk names a volume.
    fn on(sets: impl FnOnce(&Desk) -> PathBuf) -> Option<Self> {
        let Some(exe) = browser::installed() else {
            skip_incapable!("skipping a test of the console's page: no Chrome is on PATH");
            return None;
        };
        let place = Place::take();
        let desk = Desk::new();
        let data = sets(&desk);
        let lacks = if desk.project().join("unable").exists() {
            unable
        } else {
            able
        };
        let base = match crate::storage::read_pointer(&desk.data_dir()) {
            Ok(None) => data.clone(),
            _ => desk.data_dir(),
        };
        let kept = Kept::under(base, written, lacks);
        let (listener, at) = address::listen(0).unwrap();
        let state = api::State::starting_with(Some(data), "/bin/sh".into()).keeping(kept);
        let console = Arc::new(Console::new(Gate::new(at), desk.project(), state, true));
        let served = Arc::clone(&console);
        let address = link(&console.gate).unwrap();
        // It ends with the process: a listener has no end of its own.
        std::thread::spawn(move || take_each(&served, listener.incoming()));
        let profile = TmpDir::new();
        let mut browser = Browser::start(&exe, profile.path(), &address);
        browser.opens(&address);
        browser.settles();
        Some(Stage {
            browser,
            console,
            desk,
            _profile: profile,
            _place: place,
        })
    }

    /// Start `command` in a terminal of the page, and wait until it reads `ready`.
    fn starts(&mut self, command: &str) {
        self.browser.goes("#/start");
        self.browser.fills("Command", command);
        self.browser.presses("Start it");
        // It starts at a size of its own, and is then given the one the window has room for.
        self.browser.until(
            "sbx.screen().includes('ready') && (sbx.size().rows !== 30 || sbx.size().columns !== 100)",
        );
        // Once more when its font has come, whose characters are of another width.
        self.browser
            .tells("document.fonts.ready.then(() => new Promise((then) => setTimeout(then, 200)))");
        self.browser.settles();
    }

    /// Wait until the terminal reads `text`, whatever rows it is on.
    #[track_caller]
    fn reads(&mut self, text: &str) {
        self.browser
            .until(&format!("sbx.screen().includes({text:?})"));
    }

    fn script(&self, verb: &str) -> PathBuf {
        self.desk.project().join(verb)
    }
}

fn lines(told: &Json) -> Vec<&str> {
    told.as_array()
        .unwrap()
        .iter()
        .filter_map(Json::as_str)
        .collect()
}

/// A program for each thing a terminal is tested for. What it is typed is shown as characters.
const PROGRAMS: &str = r#"
stty raw -echo
case "$*" in
  *keys*) printf 'ready '; exec cat -vT ;;
  *modes*) printf '\033[?1h\033[?2004h\033[?1000h\033[?1006hready '; exec cat -vT ;;
  *colours*) printf 'ready \033[1;32mgood\033[0m \033[48;2;10;20;30mdeep\033[0m \346\227\245x\r\n'; exec cat ;;
  *names*) printf 'ready '; n=0; while [ $n -lt 900 ]; do n=$((n+1)); printf '\033]2;step %s\007' $n; sleep 0.1; done ;;
  *ends*) printf 'one\r\ntwo\r\nready\r\n'; head -c 1 > /dev/null; exit 7 ;;
esac
"#;

fn with_programs(desk: &Desk) {
    std::fs::write(desk.project().join("run"), PROGRAMS).unwrap();
}

/// What the sweep below is worth: each of its checks fails on a page that has what it looks for.
#[test]
fn the_checks_of_a_page_see_what_is_wrong_with_one() {
    let Some(mut stage) = Stage::open(|_| {}) else {
        return;
    };
    assert_eq!(stage.browser.tells("sbx.wrong()"), serde_json::json!([]));
    for (breaks, seen) in [
        (
            "el.style.color = '#c9c4bc'; el.textContent = 'pale'",
            "pale",
        ),
        (
            "el.append(document.createElement('button'))",
            "no name: button",
        ),
        (
            "el.tabIndex = 0; el.style.outline = '2px solid #e0dcd4'; el.focus()",
            "the line around it",
        ),
        (
            "el.id = 'one'; el.append(el.cloneNode())",
            "two elements are one",
        ),
        (
            "el.setAttribute('aria-describedby', 'none')",
            "names nothing",
        ),
        (
            "el.style.width = '200vw'; el.textContent = 'x'",
            "scrolls sideways",
        ),
        ("Promise.reject('late')", "rejection: late"),
        ("el.setAttribute('onclick', 'x()'); el.click()", "policy: "),
    ] {
        stage.browser.tells(&format!(
            "(() => {{ document.querySelector('#broken')?.remove(); const el = document.createElement('p'); \
             const box = document.createElement('div'); box.id = 'broken'; box.append(el); \
             document.querySelector('.page').append(box); {breaks}; }})()"
        ));
        stage
            .browser
            .tells("new Promise((then) => setTimeout(then, 50))");
        let wrong = stage.browser.tells("sbx.wrong()");
        let wrong = lines(&wrong);
        assert!(
            wrong.iter().any(|line| line.contains(seen)),
            "{breaks}: {wrong:?}"
        );
    }
    // A page that could not be drawn says so in its own place, and is whole in every other way.
    stage.browser.tells(
        "(() => { globalThis.fetch = () => Promise.reject(new Error('broken')); \
         dispatchEvent(new Event('hashchange')); })()",
    );
    stage
        .browser
        .until("sbx.text('.page h2') === 'This page could not be read'");
    let wrong = stage.browser.tells("sbx.wrong()");
    let told = "in the place of the page: This page could not be read";
    assert!(
        lines(&wrong).iter().any(|line| line.starts_with(told)),
        "{wrong:?}"
    );
}

/// Every page the page links to, from the first on: as it is, in the dark, and on a small screen.
#[test]
fn every_page_can_be_read() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("sbx.toml", GLOBAL);
        desk.write_global("apps/agent.toml", APP);
        desk.write_global("bundles/tools.toml", BUNDLE);
        desk.write_global("net-groups/hosts.toml", GROUP);
        desk.approved(PROJECT);
        let asked =
            [StatKind::Allow, StatKind::Deny, StatKind::Blocked].map(|kind| ("api.test", kind));
        counted(&desk.data_dir(), &desk.project(), Some("agent"), &asked);
        let was = Was {
            project: &desk.project(),
            app: Some("agent"),
            pid: std::process::id(),
            ticks: 1,
        };
        was.execs(&desk.data_dir()).push(1, "git status");
        printed(&desk.data_dir(), &desk.project(), (4321, 1), "built\n");
    }) else {
        return;
    };
    // Each of them is read whole, so that the pages have something to show.
    for of in [serde_json::json!({}), serde_json::json!({ "app": "agent" })] {
        let warnings = stage.desk.get("effective", of)["warnings"].clone();
        assert!(warnings.as_array().is_none_or(Vec::is_empty), "{warnings}");
    }
    let mut found = vec!["#/".to_string()];
    let mut bad = Vec::new();
    let mut at = 0;
    while let Some(hash) = found.get(at).cloned() {
        at += 1;
        stage.browser.goes(&hash);
        for link in lines(&stage.browser.tells("sbx.links()")) {
            if !found.iter().any(|had| had == link) {
                found.push(link.into());
            }
        }
        // What is folded is read too.
        stage.browser.tells(
            "document.querySelectorAll('.page details').forEach((el) => { el.open = true; })",
        );
        stage.browser.settles();
        for (width, dark) in [(1280, false), (1280, true), (375, false)] {
            stage.browser.sized(width, 820, dark);
            stage.browser.tells("new Promise(requestAnimationFrame)");
            for wrong in lines(&stage.browser.tells("sbx.wrong()")) {
                bad.push(format!(
                    "{hash} at {width}{}: {wrong}",
                    if dark { " in the dark" } else { "" }
                ));
            }
        }
        stage.browser.sized(1280, 820, false);
    }
    assert!(at > 60, "{at} pages: {found:#?}");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

const GLOBAL: &str = r#"
timezone = "Europe/Paris"

[network]
mode = "deny"
allow = ["api.example.com", "{GET} https://cdn.example.com/v1/*", "@hosts", "tcp://db.example.com:5432"]
deny = ["*.ads.example.com"]
mute = ["telemetry.example.com"]

[proc]
mode = "ask"
allow = ["git"]
deny = ["curl", "ssh*"]

[limits]
memory_max = "8G"

[env]
EDITOR = "vi"
"#;
const APP: &str = r#"
cmd = ["agent", "--fast"]
use = ["tools"]

[network]
mode = "deny"
allow = ["agent.example.com"]
default_methods = ["GET"]
"#;
const BUNDLE: &str = "[packages]\njq = \"nix:jq\"\n";
const GROUP: &str = "entries = [\"a.example.com\", \"b.example.com\"]\n";
const PROJECT: &str = r#"
[fs]
deny = ["secrets/*.key"]

[seccomp]
allow = ["ptrace"]

[task.build]
description = "Build it"
cmd = ["make", "{what}"]
params = { what = "^[a-z]+$" }
network = ["registry.example.com"]
"#;

/// A setting changed in its form: shown, saved as shown, and never over what someone else wrote.
#[test]
fn a_change_is_shown_then_saved_and_never_over_another() {
    let Some(mut stage) = Stage::open(|desk| desk.approved("# Ours.\n\n[env]\nA = \"1\"\n")) else {
        return;
    };
    let held = |stage: &Stage| std::fs::read_to_string(stage.desk.config()).unwrap();
    stage.browser.goes("#/edit/project/-/environment");
    stage.browser.fills("Time zone", "Europe/Paris");
    stage.browser.press("Tab");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('timezone = \"Europe/Paris\"')");
    assert!(
        !held(&stage).contains("Paris"),
        "written before it was saved"
    );
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("sbx.text('body').includes('Saved and trusted')");
    let saved = held(&stage);
    assert!(
        saved.starts_with("# Ours.\n\n") && saved.contains("timezone = \"Europe/Paris\""),
        "{saved}"
    );
    assert_eq!(stage.desk.trust_word(), "trusted");

    stage.browser.fills("Time zone", "Asia/Tokyo");
    stage.browser.press("Tab");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('Asia/Tokyo')");
    let theirs = saved.replace("Paris", "Rome");
    std::fs::write(stage.desk.config(), &theirs).unwrap();
    stage.browser.presses("Save and trust");
    stage.browser.until("sbx.named('Load the file again')");
    assert_eq!(held(&stage), theirs);
    stage.browser.presses("Load the file again");
    stage
        .browser
        .until("sbx.field('Time zone').value === 'Europe/Rome'");
}

/// The files that hold credentials are looked for, and the entries that close them join the draft
/// once a person kept them: nothing is written before it is saved.
#[test]
fn files_to_close_are_found_and_added_to_the_draft() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.approved("[fs]\ndeny = [\"old.txt\"]\n");
        desk.holds(&[
            "old.txt",
            ".env",
            "api/.env",
            "api/.env.example",
            "tls/a.pem",
        ]);
    }) else {
        return;
    };
    let deny = "JSON.stringify([...document.querySelectorAll('dialog .ticks code')].map((at) => at.textContent))";
    stage.browser.goes("#/edit/global/-/files");
    assert_eq!(
        stage
            .browser
            .tells("Boolean(sbx.named('Find files to close…'))"),
        false,
        "an entry of every project names no file of this one"
    );
    stage.browser.goes("#/edit/project/-/files");
    stage.browser.presses("Find files to close…");
    stage
        .browser
        .until("document.querySelector('dialog .ticks')");
    assert_eq!(
        stage.browser.tells(deny),
        r#"[".env","api/.env","tls/*.pem"]"#
    );
    stage
        .browser
        .clicks("[...document.querySelectorAll('dialog .ticks input')].at(-1)");
    stage.browser.presses("Add to the unreadable files");
    stage
        .browser
        .until("!document.querySelector('dialog[open]')");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('api/.env')");
    let held = || std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(!held().contains(".env"), "written before it was saved");
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("sbx.text('body').includes('Saved and trusted')");
    let saved = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(
        saved.contains(r#"deny = ["old.txt", ".env", "api/.env"]"#),
        "{saved}"
    );

    // What is closed now is counted and not proposed again.
    stage.browser.presses("Find files to close…");
    stage
        .browser
        .until("document.querySelector('dialog .ticks')");
    assert_eq!(stage.browser.tells(deny), r#"["tls/*.pem"]"#);
    stage
        .browser
        .until("sbx.text('dialog').includes('2 other files of these kinds are closed already')");
    stage
        .browser
        .clicks("document.querySelector('dialog .ticks input')");
    stage
        .browser
        .until("sbx.named('Add to the unreadable files').disabled");
}

/// What the project turned into while the window was open is told before the entries join the draft,
/// and what the window cannot offer an entry for is told in it.
#[test]
fn files_to_close_are_tried_before_they_join_the_draft() {
    fn reads(folder: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let app = "[app.demo]\ncmd = \"demo\"\n";
    let Some(mut stage) = Stage::open(|desk| {
        desk.approved(app);
        desk.holds(&[".env", "tls/a.pem", "a[1]/.env", "shut/x"]);
        reads(&desk.project().join("shut"), 0);
    }) else {
        return;
    };
    let draft = "sbx.text('.ink-pane')";
    let shut = stage.desk.project().join("shut");
    stage.browser.goes("#/edit/here/demo/files");
    stage.browser.presses("Find files to close…");
    stage
        .browser
        .until("document.querySelector('dialog .ticks')");
    let said = stage.browser.tells("sbx.text('dialog')").to_string();
    assert!(said.contains("No entry can name a[1]/.env."), "{said}");
    assert!(said.contains("1 folder could not be read"), "{said}");
    reads(&shut, 0o700);

    let many: Vec<String> = (0..300).map(|n| format!("tls/{n}.pem")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    stage.desk.holds(&many);
    stage.browser.presses("Add to the unreadable files");
    stage
        .browser
        .until("sbx.text('dialog').includes('No sandbox would start with all of these')");
    for file in many {
        std::fs::remove_file(stage.desk.project().join(file)).unwrap();
    }
    std::fs::remove_file(stage.desk.project().join(".env")).unwrap();
    stage.browser.presses("Add to the unreadable files");
    stage
        .browser
        .until("sbx.text('dialog').includes('entry .env matches nothing')");
    stage.browser.presses("Back");
    stage
        .browser
        .until("document.querySelector('dialog .ticks')");
    assert_eq!(
        stage.browser.tells(&format!("{draft}.includes('.env')")),
        false
    );
    stage.browser.presses("Add to the unreadable files");
    stage.browser.until("sbx.named('Add them')");
    stage.browser.presses("Add them");
    stage
        .browser
        .until("!document.querySelector('dialog[open]')");
    stage.browser.until(&format!("{draft}.includes('.env')"));
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("sbx.text('body').includes('Saved and trusted')");
    let saved = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(
        saved.contains("[app.demo.fs]\ndeny = [\".env\", \"tls/*.pem\"]"),
        "{saved}"
    );

    // What one entry a file cannot close is told, and nothing is said not to be there.
    let many: Vec<String> = (0..300).map(|n| format!("tls/{n}.key")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    stage.desk.holds(&many);
    stage.browser.presses("Find files to close…");
    stage
        .browser
        .until("sbx.text('dialog').includes('Still open: tls/*.key.')");
    let said = stage.browser.tells("sbx.text('dialog')").to_string();
    assert!(!said.contains("was found"), "{said}");
    assert!(
        said.contains("1 other file of these kinds is closed already"),
        "{said}"
    );
}

/// What a file holds is told in the order it is written in, wherever it stands in the file.
#[test]
fn a_character_that_reorders_a_line_is_written_out() {
    let text = "[task.build]\ncmd = [\"make\"]\ndescription = \"\"\"\n\u{202e}one\n\u{202e}two\n\u{202e}three # four\"\"\"\n";
    let Some(mut stage) = Stage::open(|desk| desk.approved(text)) else {
        return;
    };
    stage.browser.goes("#/edit/project/-/tasks");
    let line = "[...document.querySelectorAll('.entry > summary')].find((line) => line.innerText.includes('build'))";
    let about = format!("{line}?.querySelector('.about').textContent");
    let told = "\\u{202e}one";
    stage.browser.until(&format!("{about} === {told:?}"));
    // Opened and closed, its line is written again, as the browser tells of it.
    for open in ["true", "false"] {
        stage.browser.tells(&format!(
            "(() => {{ globalThis.toggled = new Promise((then) => \
             {line}.parentElement.addEventListener('toggle', () => then(true), {{ once: true }})); }})()"
        ));
        stage.browser.clicks(line);
        assert_eq!(stage.browser.tells("toggled"), true);
        stage
            .browser
            .until(&format!("{line}.parentElement.open === {open}"));
    }
    assert_eq!(stage.browser.tells(&about), told);
    stage.browser.presses("Whole file");
    let file = "document.querySelector('pre.toml').textContent";
    stage.browser.until(&format!("{file}.includes('two')"));
    let shown = stage.browser.tells(file);
    let shown = shown.as_str().unwrap();
    assert!(!shown.contains('\u{202e}'), "{shown:?}");
    assert_eq!(shown.matches("\\u{202e}").count(), 3, "{shown:?}");
}

/// A save is told as one whatever becomes of the page after it, and what is changed before the file
/// is read again is laid on what was saved.
#[test]
fn a_save_is_told_when_the_file_cannot_be_read_after_it() {
    let text = |ttl: u32| format!("[network]\nmode = \"deny\"\ndns_cache_ttl = {ttl}\n");
    let Some(mut stage) = Stage::open(|desk| desk.approved(&text(15))) else {
        return;
    };
    stage.browser.goes("#/edit/project/-/network");
    answers_no_more_once_saved(&mut stage.browser);
    let name = "Remember an address for, in seconds";
    let button =
        |name: &str| format!("Boolean(sbx.named({name:?}, document.querySelector('.ink-pane')))");
    stage.browser.fills(name, "20");
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("document.querySelector('dialog')?.innerText.startsWith('Saved and trusted')");
    stage.browser.reads(NOT_READ);
    assert_eq!(
        std::fs::read_to_string(stage.desk.config()).unwrap(),
        text(20)
    );
    stage.browser.presses("Close");
    stage.browser.reads("Saved, and not read again");
    let told = stage.browser.tells("sbx.text('.ink-pane .verdict')");
    let told = told.as_str().unwrap();
    assert!(told.contains("the console is busy"), "{told}");
    assert_eq!(
        stage
            .browser
            .tells("sbx.text('body').includes('This cannot be written')"),
        false
    );
    let offers_nothing = |stage: &mut Stage| {
        for gone in ["Discard", "Save and trust", "Save only"] {
            let there = format!("{} && !sbx.named({gone:?}).disabled", button(gone));
            assert_eq!(stage.browser.tells(&there), false, "{gone}");
        }
    };
    offers_nothing(&mut stage);
    // Still busy, it says so again.
    stage.browser.presses("Read it again");
    stage.browser.settles();
    assert_eq!(stage.browser.tells(&button("Read it again")), true);

    stage.browser.presses("Edit as text");
    stage.browser.reads("Read the file again first");
    let writing = "Boolean(document.querySelector('.ink-pane textarea'))";
    assert_eq!(stage.browser.tells(writing), false);

    stage.browser.fills(name, "30");
    stage
        .browser
        .until("sbx.text('.ink-pane [aria-pressed=true]') === 'Changes'");
    stage.browser.settles();
    offers_nothing(&mut stage);
    // What was saved is still what is shown.
    assert_eq!(
        stage
            .browser
            .tells("sbx.text('.ink-pane .toml').includes('dns_cache_ttl = 20')"),
        true
    );
    stage.browser.tells("globalThis.busy = false");
    stage.browser.presses("Read it again");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('dns_cache_ttl = 30') && sbx.text('.ink-pane').includes('dns_cache_ttl = 20')");
    assert_eq!(stage.browser.tells(&button("Read it again")), false);
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("!sbx.text('.ink-pane').includes('= 20')");
    assert_eq!(
        std::fs::read_to_string(stage.desk.config()).unwrap(),
        text(30)
    );
}

/// The same of a text, which the forms take over from once the file is read again.
#[test]
fn a_text_that_is_saved_is_edited_on_until_the_file_is_read_again() {
    let text = |ttl: u32| format!("[network]\nmode = \"deny\"\ndns_cache_ttl = {ttl}\n");
    let Some(mut stage) = Stage::open(|desk| desk.approved(&text(15))) else {
        return;
    };
    let name = "Remember an address for, in seconds";
    let is = |ttl: u32| format!("sbx.field({name:?})?.value === '{ttl}'");
    let written = |stage: &Stage| std::fs::read_to_string(stage.desk.config()).unwrap();
    stage.browser.goes("#/edit/project/-/network");
    answers_no_more_once_saved(&mut stage.browser);
    stage.browser.presses("Edit as text");
    stage.browser.fills("Text of the file", &text(20));
    stage.browser.presses("Save and trust");
    stage.browser.reads("This page could not be read again");
    stage.browser.presses("Close");
    assert_eq!(written(&stage), text(20));
    stage.browser.presses("Whole file");
    stage.browser.reads("Read the file again first");
    stage.browser.fills("Text of the file", &text(30));
    stage.browser.tells("globalThis.busy = false");
    stage.browser.presses("Read it again");
    stage.browser.until("!sbx.named('Read it again')");
    let field = "document.querySelector('.ink-pane textarea')?.value";
    assert_eq!(stage.browser.tells(field), text(30));
    stage.browser.tells("globalThis.kept = true");
    stage.browser.presses("Save and trust");
    stage.browser.until(&is(30));
    assert_eq!(written(&stage), text(30));

    // Forms laid on a text that was saved are laid on the file once it is read again.
    stage.browser.presses("Edit as text");
    stage.browser.fills("Text of the file", &text(40));
    for dark in [false, true] {
        stage.browser.sized(1280, 820, dark);
        assert_eq!(
            stage.browser.tells("document.activeElement.tagName"),
            "TEXTAREA"
        );
        assert_eq!(stage.browser.wrong(), Vec::<String>::new());
    }
    stage.browser.presses("Whole file");
    stage.browser.until(&is(40));
    stage.browser.tells("globalThis.kept = false");
    stage.browser.presses("Save and trust");
    stage.browser.reads("This page could not be read again");
    stage.browser.presses("Close");
    stage.browser.fills(name, "50");
    stage.browser.tells("globalThis.busy = false");
    stage.browser.presses("Read it again");
    stage.browser.until("!sbx.named('Read it again')");
    let changed = |browser: &mut Browser, is: bool| {
        browser.until(&format!("Boolean(sbx.named('Discard')) === {is}"));
    };
    changed(&mut stage.browser, true);
    stage.browser.fills(name, "40");
    changed(&mut stage.browser, false);
}

/// Have the console answer no more for a file once it is saved, until `busy` is taken back, or not at
/// all when `kept` is set.
fn answers_no_more_once_saved(browser: &mut Browser) {
    answers_no_more_once(browser, "apply", "document");
}

/// Have the console answer the calls `names` no more once it has done one that is `done`, which is
/// looked for in its name and what it was given, until `busy` is taken back, or not at all when
/// `kept` is set. They are refused as by a console that is busy, or with the status `answered`.
fn answers_no_more_once(browser: &mut Browser, done: &str, names: &str) {
    browser.tells(&format!(
        "(() => {{ const real = fetch; globalThis.fetch = async (address, asked) => {{ \
         if (/\\/({names})$/.test(address) && globalThis.busy) \
         return new Response(JSON.stringify({{ error: 'the console is busy' }}), {{ status: globalThis.answered ?? 503 }}); \
         const answer = await real(address, asked); \
         if (/\\/({done})/.test(address + asked.body) && answer.ok && !globalThis.kept) globalThis.busy = true; \
         return answer; }}; }})()"
    ));
}

/// What the page tells when it could not be read again.
const NOT_READ: &str = "This page could not be read again: the console is busy";

/// What was done is told as done when the page cannot be read after it, which is told beside.
#[test]
fn an_approval_is_told_when_the_page_cannot_be_read_after_it() {
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.config(), "binds = [\"/srv/media\"]\n").unwrap();
    }) else {
        return;
    };
    let title = "sbx.text('dialog[open] h2')";
    stage.browser.presses("Settings not approved");
    stage.browser.reads("/srv/media");
    answers_no_more_once(&mut stage.browser, "(approve|revoke)", "overview");
    stage.browser.presses("Trust these contents");
    stage.browser.reads(NOT_READ);
    assert_eq!(stage.browser.tells(title), "Trusted");
    assert_eq!(stage.desk.trust_word(), "trusted");
    // The same button has it read once the console answers.
    stage.browser.presses("Close");
    stage
        .browser
        .tells("globalThis.busy = false; globalThis.kept = true");
    stage.browser.presses("Trust these contents");
    stage.browser.until("sbx.text('.chip').includes('Trusted')");

    stage.browser.tells("globalThis.kept = false");
    stage.browser.presses("Take back your approval");
    stage.browser.agrees("Take it back");
    stage.browser.reads(NOT_READ);
    assert_eq!(stage.browser.tells(title), "Your approval is taken back");
    assert_eq!(stage.desk.trust_word(), "untrusted");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A page left through the history while its change is saved is not looked for after it, and the
/// one it led to tells how things are then.
#[test]
fn a_page_left_while_its_change_is_saved_is_not_drawn_after_it() {
    let Some(mut stage) = Stage::open(|desk| desk.approved("timezone = \"UTC\"\n")) else {
        return;
    };
    let (paris, rome) = ("Europe/Paris", "Europe/Rome");
    let stops = "Saved. A launch stops until you approve it.";
    for (call, button, zone, says, offers) in [
        (
            "document",
            "Save and trust",
            paris,
            "Saved and trusted",
            "Take back your approval",
        ),
        ("apply", "Save only", rome, stops, "Trust these contents"),
    ] {
        stage.browser.goes("#/trust");
        stage.browser.goes("#/edit/project/-/environment");
        stage.browser.fills("Time zone", zone);
        stage
            .browser
            .until(&format!("!sbx.named({button:?})?.disabled"));
        let real = "globalThis.fetched = fetch, globalThis.answers = undefined";
        stage.browser.tells(real);
        holds_back(&mut stage.browser, call);
        stage.browser.presses(button);
        stage.browser.until("globalThis.answers");
        stage
            .browser
            .tells("history.back(), globalThis.fetch = fetched");
        stage
            .browser
            .until("sbx.text('h1') === 'Trust' && sbx.named('Take back your approval')");
        stage.browser.tells("answers()");
        stage.browser.reads(says);
        assert_eq!(stage.browser.tells("sbx.text('dialog')"), "");
        stage.browser.until(&format!("sbx.named({offers:?})"));
    }
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The page that says the session ended has nothing told over it, and one that a person comes back
/// to stays as it was when it cannot be read again.
#[test]
fn a_page_that_cannot_be_read_after_it_has_nothing_laid_over_it() {
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.config(), "binds = [\"/srv/media\"]\n").unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/trust");
    stage.browser.reads("/srv/media");
    answers_no_more_once(&mut stage.browser, "overview", "review");
    std::fs::write(stage.desk.config(), "binds = [\"/srv/other\"]\n").unwrap();
    stage.desk.write_global("bundles/tools.toml", BUNDLE);
    stage.browser.tells("dispatchEvent(new Event('focus'))");
    stage.browser.until("globalThis.busy");
    stage.browser.settles();
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 200))");
    stage.browser.reads("/srv/media");

    stage
        .browser
        .tells("globalThis.busy = false; globalThis.kept = true");
    stage.browser.goes("#/");
    stage.browser.goes("#/trust");
    stage.browser.reads("/srv/other");
    answers_no_more_once(&mut stage.browser, "approve", "overview");
    stage
        .browser
        .tells("globalThis.kept = false; globalThis.answered = 401");
    stage.browser.presses("Trust these contents");
    stage.browser.reads("Open the console from your terminal");
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 200))");
    assert_eq!(
        stage
            .browser
            .tells("document.querySelectorAll('dialog').length"),
        0
    );
    assert_eq!(stage.desk.trust_word(), "trusted");
}

/// The same of a rule that was read and saved for later launches.
#[test]
fn a_rule_is_told_saved_when_the_page_cannot_be_read_after_it() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"ask\"\n");
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    machine.request("GET", "/v1");
    stage.browser.goes("#/requests");
    stage.browser.until("sbx.named('Always')");
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    stage.browser.presses("Always");
    stage.browser.presses("Allow");
    stage.browser.until("sbx.named('Save the rule')");
    answers_no_more_once(&mut stage.browser, "apply", "overview");
    stage.browser.presses("Save the rule");
    stage.browser.reads(NOT_READ);
    stage.browser.reads("The rule is saved");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("api.test"), "{kept}");
}

/// The same of what is deleted and of what is brought in, whose page is another one, or has files
/// left to bring in.
#[test]
fn a_file_is_told_gone_or_brought_in_when_the_page_cannot_be_read_after_it() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/agent.toml", APP);
        desk.write_global("bundles/tools.toml", BUNDLE);
        // It cannot be kept there, so it is not replaced.
        std::fs::create_dir(desk.config_dir().join("bundles/tools.toml.replaced")).unwrap();
    }) else {
        return;
    };
    let after = r#"(remove|import.*"write":true)"#;
    answers_no_more_once(&mut stage.browser, after, "overview");
    stage.browser.goes("#/edit/app/agent/");
    stage.browser.presses("Delete");
    stage.browser.agrees("Delete");
    stage.browser.reads("Deleted");
    stage.browser.reads("This page could not be read");
    assert_eq!(stage.browser.tells("location.hash"), "#/apps");
    assert!(!stage.desk.config_dir().join("apps/agent.toml").exists());

    stage.browser.tells("globalThis.busy = false");
    let given = stage.desk.project().join("given");
    std::fs::create_dir(&given).unwrap();
    let files = [
        ("hosts.toml", GROUP),
        ("tools.toml", "[packages]\nyq = \"nix:yq\"\n"),
    ];
    let files = files.map(|(name, text)| {
        std::fs::write(given.join(name), text).unwrap();
        given.join(name)
    });
    stage.browser.goes("#/import");
    stage.browser.chooses("Choose files…", &files);
    stage.browser.presses("Import the 2 files");
    stage.browser.reads(NOT_READ);
    assert_eq!(
        stage.browser.tells("sbx.text('dialog[open] h2')"),
        "Imported 1 of 2"
    );
    stage.browser.reads("tools was not imported: ");
    stage.browser.presses("Close");
    assert_eq!(
        stage
            .browser
            .tells("document.querySelectorAll('.page .entry').length"),
        1,
        "what is imported is done with"
    );
    assert!(
        stage
            .desk
            .config_dir()
            .join("net-groups/hosts.toml")
            .exists()
    );
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The time a rule has left changes each second towards its end, and nothing else of its row does:
/// the button the keyboard is on stays, whatever comes and goes around it.
#[test]
fn the_button_of_a_rule_stays_while_its_time_runs() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let me = machine.get("live", serde_json::json!({}))["sessions"][0].clone();
    let does = |call: &str, verdict: &str, rule: &str, seconds: u64| {
        let of = serde_json::json!({ "pid": me["pid"], "start": me["start"], "about": "network",
            "verdict": verdict, "rule": rule, "seconds": seconds });
        machine.get(call, of);
    };
    does("give", "allow", "old.test", 59);
    does("give", "allow", "one.test", 59);
    does("give", "allow", "two.test", 59);
    does("give", "deny", "ads.test", 59);
    unfolds(&mut stage.browser, std::process::id());
    let (rows, button) = (
        "[...document.querySelectorAll('.given:not(.flows) li')]",
        "sbx.named('Take back https://two.test')",
    );
    let left = format!("{button}.closest('li').innerText.match(/(\\d+) s left/)?.[1]");
    stage.browser.until(&format!("{button} && {left}"));
    stage.browser.tells(&format!(
        "globalThis.former = {button}, former.focus(), globalThis.then = {left}"
    ));
    // The times run, and a rule goes from before it as another comes.
    stage.browser.until(&format!("{left} !== then"));
    assert_eq!(
        stage.browser.tells("document.activeElement === former"),
        true
    );
    does("forget", "allow", "old.test", 0);
    does("give", "allow", "for.test", 3600);
    stage.browser.until(&format!(
        "{rows}.map((row) => row.querySelector('code').innerText).join() \
         === 'https://one.test,https://two.test,https://for.test,https://ads.test'"
    ));
    assert_eq!(
        stage.browser.tells("document.activeElement === former"),
        true
    );

    // Taken back, it leaves the keyboard on the one that takes its place.
    stage.browser.press("Enter");
    stage.browser.reads("It decides nothing any more");
    assert_eq!(
        stage
            .browser
            .tells("document.activeElement.getAttribute('aria-label')"),
        "Take back https://for.test"
    );
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The same of a rule given to a session, and taken back. Its card says that it is out of date.
#[test]
fn a_rule_given_to_a_session_is_told_so_when_it_cannot_be_read_after_it() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    unfolds(&mut stage.browser, std::process::id());
    stage.browser.until("sbx.field('Rule')");
    answers_no_more_once(&mut stage.browser, "(give|forget)", "inside");
    stage.browser.fills("Rule", "api.test");
    stage.browser.press("Enter");
    stage.browser.reads("It decides from now on");
    stage.browser.until("sbx.field('Rule').value === ''");
    stage
        .browser
        .reads("This may be out of date. the console is busy");
    stage.browser.tells("globalThis.busy = false");
    stage
        .browser
        .until("sbx.named('Take back https://api.test')");
    stage.browser.presses("Take back https://api.test");
    stage.browser.reads("It decides nothing any more");
    // It is not offered again, and the keyboard goes on from there.
    assert_eq!(
        stage
            .browser
            .tells("sbx.named('Take back https://api.test') ?? 'gone'"),
        "gone"
    );
    assert_eq!(
        stage
            .browser
            .tells("document.activeElement === sbx.field('Rule')"),
        true
    );
    stage
        .browser
        .reads("This may be out of date. the console is busy");
    drop(machine);
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The same of what is started: a task, and what turns the page to how it goes.
#[test]
fn what_is_started_is_told_so_when_the_page_cannot_be_read_after_it() {
    let (mut machine, mut plane) = (None, None);
    let Some(mut stage) = Stage::on(|desk| {
        for verb in ["run", "upgrade"] {
            std::fs::write(desk.project().join(verb), "echo ran").unwrap();
        }
        let machine = machine.insert(Machine::on(&desk.project()));
        plane = offers(machine, vec![task("lint")], "ends 0");
        machine.data.path().into()
    }) else {
        return;
    };
    let Some(_plane) = plane else { return };
    let unread = |browser: &mut Browser| {
        browser.until("sbx.text('.page h2') === 'This page could not be read'");
        assert_eq!(browser.tells("document.activeElement.className"), "page");
        browser.tells("globalThis.busy = false");
        browser.presses("Try again");
        browser.until("sbx.text('.page h2') !== 'This page could not be read'");
    };
    within(&mut stage.browser, std::process::id(), "Run its tasks");
    stage.browser.until("sbx.named('Run it')");
    answers_no_more_once(&mut stage.browser, "invoke", "invocations");
    stage.browser.fills("table", "users");
    stage.browser.presses("Run it");
    stage
        .browser
        .reads("It has started, and shows with the runs once they can be read.");
    stage.browser.tells("globalThis.busy = false");
    stage.browser.reads("Done in");

    stage.browser.goes("#/upgrade");
    answers_no_more_once(&mut stage.browser, "roll\\{", "rolling");
    stage.browser.presses("Check what would move");
    unread(&mut stage.browser);
    stage.browser.goes("#/start");
    stage.browser.presses("In the background");
    stage.browser.fills("Command", "make");
    answers_no_more_once(&mut stage.browser, "start\\{", "starting");
    stage.browser.presses("Start it");
    unread(&mut stage.browser);

    stage.browser.goes("#/storage");
    answers_no_more_once(&mut stage.browser, "measure\\{", "measured");
    stage.browser.presses("Measure what takes room");
    stage
        .browser
        .reads("This may be out of date. the console is busy");
    stage.browser.tells("globalThis.busy = false");
    stage.browser.until("sbx.named('Measure again')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A browser gives a page nothing of what is typed in a field for a number while it is none.
#[test]
fn a_number_that_is_not_one_yet_leaves_the_one_that_was_there() {
    let text = "[network]\nmode = \"deny\"\ndns_cache_ttl = 15\n";
    let Some(mut stage) = Stage::open(|desk| desk.approved(text)) else {
        return;
    };
    stage.browser.goes("#/edit/project/-/network");
    let name = "Remember an address for, in seconds";
    let field = format!("sbx.field({name:?})");
    stage.browser.fills(name, "20e");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('dns_cache_ttl = 20')");
    stage.browser.settles();
    let is_marked = format!("{field}.matches(':invalid')");
    assert_eq!(stage.browser.tells(&is_marked), true);
    stage.browser.types("1");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('dns_cache_ttl = 200')");
    assert_eq!(stage.browser.tells(&is_marked), false);
    stage.browser.fills(name, "");
    stage
        .browser
        .until("!sbx.text('.ink-pane').includes('+dns_cache_ttl') && !sbx.text('.ink-pane').includes('= 200')");
}

#[test]
fn a_setting_is_found_by_its_name() {
    let Some(mut stage) = Stage::open(|_| {}) else {
        return;
    };
    stage.browser.press("Ctrl+k");
    stage.browser.until("sbx.field('Find')");
    stage.browser.types("time zone");
    stage.browser.press("Enter");
    stage
        .browser
        .until("location.hash === '#/edit/project/-/environment/timezone'");
}

/// So is a page, by its name or by what it is for, and what can be done from anywhere.
#[test]
fn a_page_and_what_can_be_done_are_found_from_anywhere() {
    let Some(mut stage) = Stage::open(|desk| desk.write_global("apps/agent.toml", APP)) else {
        return;
    };
    let found = "[...document.querySelectorAll('.finder-box [role=option]')]\
                 .map((option) => option.innerText.replace(/\\s+/g, ' ')).join('/')";
    // What concerns one app waits to be asked for: a machine may have many.
    stage.browser.press("Ctrl+k");
    stage
        .browser
        .until(&format!("{found}.includes('Storage page')"));
    let all = stage.browser.tells(found);
    assert!(!all.as_str().unwrap().contains("Upgrade agent"), "{all}");
    stage.browser.press("Escape");

    for (words, first, leads) in [
        ("stor", "Storage page", "#/storage"),
        ("disk space", "Storage page", "#/storage"),
        ("start", "Start a session action", "#/start"),
        ("start agent", "Start agent action", "#/start/agent"),
        ("upgrade agent", "Upgrade agent action", "#/upgrade/agent"),
        (
            "import",
            "Import apps, bundles or network groups action",
            "#/import",
        ),
        ("agent", "agent app", "#/edit/app/agent/"),
    ] {
        stage.browser.goes("#/trust");
        stage.browser.press("Ctrl+k");
        stage.browser.until("sbx.field('Find')");
        stage.browser.types(words);
        stage
            .browser
            .until(&format!("{found}.startsWith({first:?})"));
        stage.browser.press("Enter");
        stage.browser.until(&format!("location.hash === {leads:?}"));
        stage.browser.settles();
    }

    // One that is no page is done, where the person is.
    let theme = stage
        .browser
        .tells("document.documentElement.dataset.theme");
    stage.browser.goes("#/trust");
    stage.browser.press("Ctrl+k");
    // It comes before one the word is only about.
    stage.browser.types("switch");
    stage
        .browser
        .until(&format!("{found}.startsWith('Switch between')"));
    stage.browser.press("Enter");
    stage.browser.until(&format!(
        "document.documentElement.dataset.theme !== {theme}"
    ));
    assert_eq!(stage.browser.tells("location.hash"), "#/trust");
}

/// An app and a bundle may have one name, and a tab each.
#[test]
fn a_tab_tells_whose_settings_it_holds() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/tools.toml", APP);
        desk.write_global("bundles/tools.toml", BUNDLE);
        desk.write_global("net-groups/tools.toml", GROUP);
    }) else {
        return;
    };
    let mut titles = Vec::new();
    for (page, says) in [
        ("#/edit/app/tools/packages", "tools app"),
        ("#/edit/here/tools/packages", "tools app in this project"),
        ("#/edit/bundle/tools/packages", "tools bundle"),
        ("#/edit/group/tools/", "tools network group"),
        ("#/edit/global/-/packages", "every project"),
        ("#/edit/project/-/packages", "Packages"),
    ] {
        stage.browser.goes(page);
        stage
            .browser
            .until(&format!("document.title.split(', ').includes({says:?})"));
        titles.push(stage.browser.tells("document.title").to_string());
    }
    let told = titles.len();
    titles.sort_unstable();
    titles.dedup();
    assert_eq!(titles.len(), told, "{titles:?}");
}

/// A list of apps tells what each starts and which run, as they come, and leads to what is done
/// with one.
#[test]
fn the_apps_tell_what_runs_and_lead_to_what_is_done_with_them() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/another.toml", "gpu = true\n");
        desk.write_global("apps/demo.toml", "cmd = [\"demo\", \"--serve\"]\n");
        std::fs::create_dir_all(desk.data_dir()).unwrap();
    }) else {
        return;
    };
    let row = |name: &str| format!("document.querySelector('.app[data-app={name}]')");
    let runs = format!("sbx.shown({}.querySelector('.runs'))", row("demo"));
    for page in ["#/", "#/apps"] {
        stage.browser.goes(page);
        stage.browser.until(&format!(
            "{}?.innerText.includes('Starts demo --serve')",
            row("demo")
        ));
        assert_eq!(stage.browser.tells(&runs), false, "{page}");
    }
    // One with nothing to start leads to where that is said.
    let another = row("another");
    assert_eq!(
        stage.browser.tells(&format!(
            "Boolean({another}.querySelector('a[href*=start]'))"
        )),
        false
    );
    stage.browser.clicks(&format!(
        "[...{another}.querySelectorAll('a')].find((a) => a.innerText === 'Give it one')"
    ));
    stage
        .browser
        .until("location.hash === '#/edit/app/another/command'");

    // It is told in place: what is typed over the list stays.
    stage.browser.goes("#/apps");
    stage.browser.fills("Filter, or name a new app", "dem");
    stage.browser.until(&format!("!{another}"));
    registered(&stage.desk.data_dir(), Path::new("/work/shop"));
    let told = |words: &str| {
        format!(
            "{}.querySelector('.runs').innerText === {words:?}",
            row("demo")
        )
    };
    stage.browser.until(&told("1 running elsewhere"));
    registered(&stage.desk.data_dir(), &stage.desk.project());
    stage.browser.until(&told("1 running"));
    assert_eq!(
        stage
            .browser
            .tells("sbx.field('Filter, or name a new app').value"),
        "dem"
    );
    // The overview begins with what runs.
    stage.browser.goes("#/");
    stage
        .browser
        .until("document.querySelector('.app')?.dataset.app === 'demo'");
    for (button, leads) in [
        ("Upgrade demo", "#/upgrade/demo"),
        ("Start demo", "#/start/demo"),
    ] {
        stage.browser.goes("#/");
        stage.browser.presses(button);
        stage.browser.until(&format!("location.hash === {leads:?}"));
    }
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The text of a file that does not read as TOML follows the file: what is written there from
/// elsewhere is what the field shows, and what is typed next is added to it and not laid over it.
/// What was typed already stays.
#[test]
fn the_text_of_a_file_follows_what_is_written_elsewhere() {
    let Some(mut stage) = Stage::open(|desk| std::fs::write(desk.config(), "[network\n").unwrap())
    else {
        return;
    };
    let field = "document.querySelector('.ink-pane textarea')";
    let looks = |stage: &mut Stage| stage.browser.tells("dispatchEvent(new Event('focus'))");
    stage.browser.goes("#/edit/project/-/environment");
    stage
        .browser
        .until(&format!("{field}?.value === '[network\\n'"));
    std::fs::write(stage.desk.config(), "[network\n# Theirs.\n").unwrap();
    looks(&mut stage);
    stage
        .browser
        .until(&format!("{field}.value === '[network\\n# Theirs.\\n'"));
    stage
        .browser
        .fills("Text of the file", "[network]\n# Theirs.\n");
    // The text reads now, which the page has worked out before it can be saved.
    stage.browser.reads("Saved without trust");
    stage.browser.presses("Save");
    stage.browser.reads("Saved. Review it to trust it.");
    let saved = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert_eq!(saved, "[network]\n# Theirs.\n");

    std::fs::write(stage.desk.config(), "[network\n").unwrap();
    looks(&mut stage);
    stage
        .browser
        .until(&format!("{field}?.value === '[network\\n'"));
    stage.browser.fills("Text of the file", "# Mine.");
    stage
        .browser
        .tells(&format!("{field}.setSelectionRange(2, 2)"));
    std::fs::write(stage.desk.config(), "[network\n# Theirs.\n").unwrap();
    looks(&mut stage);
    stage
        .browser
        .reads("the file changed since this page read it");
    let typed = format!("{field}.value + {field}.selectionStart");
    assert_eq!(stage.browser.tells(&typed), "# Mine.2");
}

/// What was asked of a project and comes once the page has turned to another is not taken for what
/// the other one holds: neither whether it is approved, nor its file.
#[test]
fn what_comes_late_of_a_project_is_not_told_of_the_next() {
    let two = |desk: &Desk| desk.config_dir().join("two");
    let Some(mut stage) = Stage::open(|desk| {
        desk.approved("# First.\n");
        std::fs::create_dir_all(two(desk)).unwrap();
        let second = two(desk).join(crate::config::PROJECT_CONFIG);
        std::fs::write(second, "# Second.\n").unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/");
    stage.browser.reads("Trusted");
    holds_each(&mut stage.browser, "overview|document");
    let environment = "location.hash = '#/edit/project/-/environment'";
    stage.browser.tells(environment);
    stage.browser.until("queue.came === 2");
    stage
        .browser
        .clicks("document.querySelector('button.project')");
    let folder = two(&stage.desk);
    let folder = folder.to_str().unwrap();
    stage.browser.fills("Folder of the project", folder);
    stage.browser.press("Enter");
    stage.browser.until("queue.came === 3");
    stage.browser.tells("queue[2]()");
    // The page is on the other project, whose own answers have still to come.
    stage.browser.until("queue.came === 5");
    stage.browser.reads("Settings not approved");
    stage.browser.tells("Promise.all([queue[0](), queue[1]()])");
    assert_eq!(
        stage.browser.tells("sbx.text('.chip')"),
        "Settings not approved"
    );
    stage.browser.tells("Promise.all([queue[3](), queue[4]()])");
    stage.browser.until("sbx.field('Time zone')");
    stage.browser.settles();
    let pane = stage.browser.tells("sbx.text('.ink-pane')");
    assert!(pane.as_str().unwrap().contains(folder), "{pane}");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// Of two answers to one question, the one asked for last is how things are, whichever comes first.
/// What was begun on the first to come stays.
#[test]
fn the_answer_asked_for_last_is_how_things_are() {
    let zone = |name: &str| format!("timezone = \"{name}\"\n");
    let field = "sbx.field('Time zone')";
    for later_first in [true, false] {
        let Some(mut stage) = Stage::open(|desk| desk.approved(&zone("Europe/Rome"))) else {
            return;
        };
        let page = &mut stage.browser;
        let gives = |page: &mut Browser, of: [usize; 2]| {
            page.tells(&format!("Promise.all({of:?}.map((n) => queue[n]()))"));
        };
        page.goes("#/");
        page.reads("Trusted");
        holds_each(page, "overview|document");
        page.tells("location.hash = '#/edit/project/-/network'");
        page.until("queue.came === 2");
        std::fs::write(stage.desk.config(), zone("Asia/Tokyo")).unwrap();
        page.tells("location.hash = '#/edit/project/-/environment'");
        page.until("queue.came === 4");
        if later_first {
            gives(page, [2, 3]);
            page.until(field);
            page.settles();
            page.fills("Time zone", "Europe/Paris");
            page.press("Tab");
            page.until("sbx.text('.ink-pane').includes('Europe/Paris')");
            page.settles();
            gives(page, [0, 1]);
        } else {
            gives(page, [0, 1]);
            gives(page, [2, 3]);
        }
        // The file is read once more, for the two of them are not told apart.
        page.until("queue.came === 5");
        page.tells("queue[4]()");
        page.until(field);
        page.settles();
        let chip = page.tells("sbx.text('.chip')");
        assert_eq!(chip, "Changed since you approved it", "{later_first}");
        let held = if later_first {
            "Europe/Paris"
        } else {
            "Asia/Tokyo"
        };
        assert_eq!(page.tells(&format!("{field}.value")), held);
        // What a page drawn anew takes from the file is the same.
        page.tells("location.hash = '#/edit/project/-/network'");
        page.until("queue.came === 7");
        gives(page, [5, 6]);
        page.tells("location.hash = '#/edit/project/-/environment'");
        page.until("queue.came === 9");
        gives(page, [7, 8]);
        page.until(field);
        assert_eq!(page.tells(&format!("{field}.value")), held);
        assert_eq!(page.wrong(), Vec::<String>::new());
    }
}

/// What is typed and not added stays where it is when the page is drawn anew for what changed while
/// the person was at another window, with the keyboard on it, and is not added by itself. What has
/// no line there any more is told.
#[test]
fn what_is_typed_and_not_added_outlives_a_change_made_elsewhere() {
    let task = "[task.build]\ncmd = [\"make\"]\n";
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("bundles/tools.toml", BUNDLE);
        desk.approved(task);
    }) else {
        return;
    };
    let writes = |stage: &mut Stage, text: &str| {
        std::fs::write(stage.desk.config(), text).unwrap();
        stage.browser.tells("dispatchEvent(new Event('focus'))");
    };
    let changed = "Boolean(sbx.named('Discard'))";
    let line = |label: &str| format!("document.querySelector('[data-adds][aria-label={label:?}]')");
    let (name, at_once) = (line("Name"), line("Add to Accept releases at once"));
    stage.browser.goes("#/edit/project/-/packages");
    stage.browser.fills("Name", "yq");
    stage
        .browser
        .clicks("document.querySelector('.page .more summary')");
    stage
        .browser
        .fills("Add to Accept releases at once", "node");
    stage
        .browser
        .tells(&format!("{at_once}.setSelectionRange(1, 2)"));
    writes(&mut stage, &format!("{task}[packages]\njq = \"nix:jq\"\n"));
    stage.browser.until("sbx.named('Remove jq')");
    let held = format!(
        "[{name}.value, {at_once}.value, {at_once}.closest('details').open, \
         document.activeElement === {at_once}, {at_once}.selectionStart, {at_once}.selectionEnd].join()"
    );
    assert_eq!(stage.browser.tells(&held), "yq,node,true,true,1,2");
    assert_eq!(stage.browser.tells(changed), false);

    // An entry it was typed in is unfolded again, as long as the file has it.
    stage.browser.fills("Add to Accept releases at once", "");
    stage.browser.goes("#/edit/project/-/tasks");
    stage
        .browser
        .clicks("document.querySelector('.page .entry summary')");
    stage
        .browser
        .fills("Add to Destinations it may reach", "db.internal");
    let more = format!("{task}description = \"Build it\"\n");
    writes(&mut stage, &more);
    stage
        .browser
        .until("sbx.field('What it does')?.value === 'Build it'");
    let adds = line("Add to Destinations it may reach");
    let held = format!("[{adds}.value, document.activeElement === {adds}].join()");
    assert_eq!(stage.browser.tells(&held), "db.internal,true");
    assert_eq!(stage.browser.tells("sbx.text('.toasts')"), "");
    writes(&mut stage, &more.replace("task.build", "task.ship"));
    stage.browser.reads(
        "This page changed elsewhere, and has no line any more for what you typed and did not add: “db.internal”.",
    );
    assert_eq!(stage.browser.tells(changed), false);

    // The lists of names are filtered by it.
    stage.browser.goes("#/bundles");
    let filter = line("Filter, or name a new bundle");
    stage.browser.fills("Filter, or name a new bundle", "to");
    stage
        .desk
        .write_global("bundles/spare.toml", "[packages]\nyq = \"nix:yq\"\n");
    stage.browser.tells("dispatchEvent(new Event('focus'))");
    stage
        .browser
        .until("sbx.text('.map a[href=\"#/bundles\"] .count') === '2'");
    stage.browser.until(&format!(
        "{filter}?.value === 'to' && document.activeElement === {filter}"
    ));
    assert_eq!(stage.browser.tells("sbx.text('.names')"), "tools");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A console that takes what it is asked and answers nothing, as one that is suspended does, is
/// told on every page, and what waits is not told as nothing. The page goes on once it answers.
#[test]
fn a_console_that_does_not_answer_is_told_on_every_page() {
    let Some(mut stage) = Stage::open(|_| ()) else {
        return;
    };
    let page = &mut stage.browser;
    page.tells(
        "(() => { const [real, after] = [fetch, AbortSignal.timeout.bind(AbortSignal)]; \
         AbortSignal.timeout = (ms) => after(ms / 100); \
         globalThis.fetch = (address, asked) => address.endsWith(`/${globalThis.silent}`) \
         ? new Promise((_, fails) => asked.signal?.addEventListener('abort', () => fails(asked.signal.reason))) \
         : real(address, asked); })()",
    );
    // The page asks anew when it is looked at, and has the console prove itself first.
    let looks = "document.dispatchEvent(new Event('visibilitychange'))";
    let menu = "sbx.text('[data-live=requests]')";
    let told = format!("{STRIP}.includes('The console does not answer.')");
    page.goes("#/");
    page.until("document.title === 'shop (sbx)'");
    assert_eq!(page.tells(menu), "");
    for call in ["live", "proof"] {
        page.tells(&format!("globalThis.silent = {call:?}"));
        page.tells(looks);
        page.until(&told);
        assert_eq!(page.tells(menu), "?", "{call}");
        assert_eq!(
            page.tells("document.querySelector('[data-live=requests]').matches('.waits')"),
            true
        );
        assert_eq!(page.tells("document.title"), "(?) shop (sbx)");
        if call == "live" {
            // The page of what waits says it beside that, once.
            page.goes("#/requests");
            page.reads("The console does not answer.");
            assert_eq!(page.tells(STRIP), "");
            page.goes("#/");
            page.until(&told);
        }
        page.tells("globalThis.silent = ''");
        page.tells(looks);
        page.until(&format!("{STRIP} === ''"));
        assert_eq!(page.tells(menu), "", "{call}");
    }
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// Have each answer of the calls `names` wait in `queue`, in the order they were asked for:
/// `queue[n]()` gives it to the page, and ends once the page has done with it. `queue.came` counts
/// the ones the console has given, which tell how things were by then.
fn holds_each(browser: &mut Browser, names: &str) {
    browser.tells(&format!(
        "(() => {{ const real = fetch; globalThis.queue = Object.assign([], {{ came: 0 }}); globalThis.fetch = async (address, ...rest) => {{ \
         const answer = real(address, ...rest); \
         if (/\\/({names})$/.test(address)) await new Promise((then) => {{ \
         answer.finally(() => {{ queue.came += 1; }}); queue.push(() => {{ then(); \
         return new Promise((then) => setTimeout(then, 100)); }}); }}); \
         return answer; }}; }})()"
    ));
}

/// Where the settings of the project cannot be read, the apps are still there to be opened.
#[test]
fn the_apps_are_listed_where_the_settings_are_broken() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/agent.toml", APP);
        std::fs::write(desk.config(), "[network\n").unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/apps");
    stage.browser.until("sbx.named('Start agent')");
    stage.browser.presses("agent");
    stage
        .browser
        .until("location.hash.startsWith('#/edit/app/agent')");
}

/// A session reads its settings when it starts, which a save says where one runs that read them.
#[test]
fn a_save_tells_which_sessions_keep_their_former_settings() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.write_global("apps/other.toml", "cmd = \"other\"\n");
        desk.approved("[env]\nA = \"1\"\n");
        registered(&desk.data_dir(), &desk.project());
    }) else {
        return;
    };
    let mut saves = |page: &str, button: &str| {
        // What the last save said is gone with the page it was said on.
        stage.browser.reloads();
        stage.browser.goes(&format!("{page}desktop"));
        stage.browser.until("sbx.field('Hidden display')");
        stage.browser.clicks("sbx.field('Hidden display')");
        stage
            .browser
            .until("sbx.text('.ink-pane').includes('offscreen')");
        stage.browser.presses(button);
        stage.browser.until("sbx.text('.toasts').includes('Saved')");
        stage.browser.tells("sbx.text('.toasts')").to_string()
    };
    for (page, button) in [
        ("#/edit/project/-/", "Save and trust"),
        ("#/edit/app/demo/", "Save"),
        ("#/edit/global/-/", "Save"),
    ] {
        let told = saves(page, button);
        assert!(
            told.contains("runs now, and keeps the settings it started with"),
            "{page}: {told}"
        );
    }
    let told = saves("#/edit/app/other/", "Save");
    assert!(!told.contains("runs now"), "{told}");
}

/// Where a page has two parts, a wide window shows them side by side and a narrow one in turn.
#[test]
fn a_page_in_two_parts_takes_the_width_there_is() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/agent.toml", APP);
        let script = "echo one; ".repeat(60);
        desk.write_global(
            "apps/wordy.toml",
            &format!("cmd = [\"sh\", \"-c\", \"{script}\"]\n"),
        );
    }) else {
        return;
    };
    for page in [
        "#/",
        "#/sessions",
        "#/start",
        "#/checks",
        "#/storage",
        "#/plugins",
    ] {
        stage.browser.goes(page);
        stage.browser.until("document.querySelector('.two')");
        for (width, aside) in [(1680, true), (1280, true), (900, false), (375, false)] {
            stage.browser.sized(width, 900, false);
            stage.browser.tells("new Promise(requestAnimationFrame)");
            let is = stage.browser.tells(
                "(([a, b]) => b.getBoundingClientRect().left > a.getBoundingClientRect().right)\
                 (document.querySelector('.two').children)",
            );
            assert_eq!(is, aside, "{page} at {width}");
            assert_eq!(
                stage.browser.wrong(),
                Vec::<String>::new(),
                "{page} at {width}"
            );
        }
    }
}

/// What a session waits for is counted wherever the page is, answered from it, and kept as a rule
/// once the person has read it.
#[test]
fn a_request_is_answered_and_its_rule_kept_from_the_page() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"ask\"\n");
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let parked = machine.request("POST", "/v1");
    machine.program(1, "/usr/bin/git");
    stage.browser.until("document.title.includes('2')");
    stage.browser.goes("#/requests");
    let card = "document.querySelector('.parked[aria-label=\"api.test:443\"]')";
    let says = |words: &str| format!("{card}?.innerText.includes({words:?})");
    stage.browser.until(&says("waiting "));
    assert_eq!(
        stage.browser.tells(&says("gave up")),
        false,
        "it still waits"
    );
    machine.requests.asked_as(parked.seq, 1);
    machine.requests.gave_up(1);
    stage.browser.until(&says(", gave up"));
    stage
        .browser
        .reads("One that gave up is not sent: a longer answer decides the next.");
    // How long an answer holds is chosen on one line, whatever the width, and so is what it is for.
    stage.browser.sized(375, 820, false);
    stage
        .browser
        .until("document.querySelectorAll('.parked').length === 2");
    let rows = "[...document.querySelectorAll('.parked .segments')].filter(sbx.shown).map((of) => \
                [of.children.length, new Set([...of.children].map((button) => button.offsetTop)).size].join()).sort().join(' ')";
    assert_eq!(stage.browser.tells(rows), "4,1 4,1");
    let git = |button: &str| {
        format!("sbx.named({button:?}, document.querySelector('.parked[aria-label=git]'))")
    };
    stage.browser.clicks(&git("Always"));
    stage.browser.until(&format!("{rows} === '2,1 4,1 4,1'"));
    stage.browser.clicks(&git("Once"));
    stage.browser.sized(1280, 820, false);
    // What just came under the pointer is not answered by a press meant for something else.
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    let of = |name: &str, button: &str| {
        format!("sbx.named({button:?}, document.querySelector('.parked[aria-label={name:?}]'))")
    };
    stage.browser.clicks(&of("git", "Deny"));
    stage
        .browser
        .until("!document.querySelector('.parked[aria-label=git]')");
    assert_eq!(machine.waiting(), Vec::<u64>::new());

    // For an hour: the session decides alone after that answer, and says how long it still does.
    machine.program(2, "/usr/bin/git");
    stage
        .browser
        .until("document.querySelector('.parked[aria-label=git]')");
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    stage.browser.clicks(&of("git", "One hour"));
    stage.browser.clicks(&of("git", "Any git"));
    stage
        .browser
        .reads("the same way, wherever its file is, for an hour, then asks again.");
    stage.browser.clicks(&of("git", "Allow"));
    stage
        .browser
        .until("!document.querySelector('.parked[aria-label=git]')");
    assert_eq!(machine.waiting(), Vec::<u64>::new());
    let held = machine.overlay.snapshot();
    let left = held[0].2.expect("held for a time").as_secs();
    assert_eq!((held.len(), held[0].0, &*held[0].1), (1, "allow", "git"));
    assert!((3500..=3600).contains(&left), "{left}");

    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    stage.browser.clicks(&of("api.test:443", "Always"));
    stage.browser.clicks(&of("api.test:443", "Allow"));
    stage.browser.until("sbx.named('Save the rule')");
    assert_eq!(machine.requests.wait(parked, None), Verdict::Allow);
    stage.browser.presses("Save the rule");
    stage.browser.until("!document.querySelector('dialog')");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("api.test"), "{kept}");
    assert_eq!(stage.desk.trust_word(), "trusted");

    // The session now holds that answer until it ends: an hour changes nothing, and that is said.
    let again = machine.request("GET", "/v2");
    stage.browser.until("document.querySelector('.parked')");
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    stage.browser.clicks(&of("api.test:443", "One hour"));
    stage.browser.clicks(&of("api.test:443", "Allow"));
    stage
        .browser
        .until("document.querySelector('dialog[open]')");
    stage
        .browser
        .reads("its session already answers this way until it ends, so the time changes nothing.");
    assert_eq!(machine.requests.wait(again, None), Verdict::Allow);
    stage.browser.presses("Close");
    stage.browser.until("!document.querySelector('dialog')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A press meant for something else may fall on what just came under the pointer: it answers
/// nothing, and the same button answers once it has stood there.
#[test]
fn what_just_came_is_not_answered_by_a_press_meant_for_something_else() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.approved("[proc]\nmode = \"ask\"\n");
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    stage.browser.goes("#/requests");
    // The clock stands still from before the request comes until its button was pressed, however
    // long the machine takes in between.
    stage.browser.tells(
        "(() => { const at = performance.now(); performance.now = () => at; \
         new MutationObserver((_, watch) => { \
         const card = document.querySelector('.parked'); \
         const allow = card && sbx.named('Allow', card); \
         if (!allow) return; \
         watch.disconnect(); allow.click(); delete performance.now; globalThis.pressed = true; \
         }).observe(document.body, { childList: true, subtree: true }); })()",
    );
    machine.program(1, "/usr/bin/git");
    stage.browser.until("globalThis.pressed");
    stage.browser.settles();
    assert_eq!(machine.waiting(), [1]);

    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 700))");
    let allow = "sbx.named('Allow', document.querySelector('.parked'))";
    stage.browser.clicks(allow);
    stage.browser.until("!document.querySelector('.parked')");
    assert_eq!(machine.waiting(), Vec::<u64>::new());
}

/// A line that says something was refused says why, and leads to what lets it through: at once in its
/// session, and in the later ones once the rule was read.
#[test]
fn what_was_refused_is_explained_and_let_through_from_its_line() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n");
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let logs = |host, verdict, reason| {
        machine.log.push(
            false,
            host,
            443,
            Some("GET"),
            Some("/v1"),
            verdict,
            reason,
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
    };
    logs("api.test", LogVerdict::Deny, "denied-default");
    logs("leak.test", LogVerdict::Blocked, "outbound-secret");
    logs("held.test", LogVerdict::Deny, "supervisor-denied");
    logs("example.com", LogVerdict::Allow, "allowed");
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("example.com");
    let asks = "document.querySelectorAll('.journal .why').length";
    assert_eq!(stage.browser.tells(asks), 4, "one for each line");
    let why = |host: &str| {
        format!(
            "[...document.querySelectorAll('.journal .why')].find((el) => el.closest('.what').textContent.includes({host:?}))"
        )
    };
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        assert_eq!(stage.browser.wrong(), Vec::<String>::new());
        stage.browser.clicks(&why("api.test"));
        stage.browser.reads("api.test:443 was refused");
        stage
            .browser
            .reads("No rule in the network policy allows this host.");
        stage.browser.until("sbx.named('Save the rule')");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
    stage.browser.sized(1280, 820, false);

    stage.browser.clicks(&why("held.test"));
    stage
        .browser
        .reads("No rule of the network settings changes that.");
    stage.browser.presses("Close");

    // A guard is no rule.
    stage.browser.clicks(&why("leak.test"));
    stage.browser.reads("leak.test:443 was stopped");
    stage.browser.reads("No rule lets it through.");
    assert_eq!(
        stage.browser.tells(
            "[...document.querySelectorAll('dialog button')].map((el) => el.innerText).join()"
        ),
        "Close"
    );
    stage.browser.presses("Close");

    // One that a rule can still open is not said to be closed to all of them.
    logs("inner.test", LogVerdict::Blocked, "ssrf-blocked");
    stage
        .browser
        .until(&format!("Boolean({})", why("inner.test")));
    stage.browser.clicks(&why("inner.test"));
    stage.browser.reads(
        "No rule is offered: one that names this exact host opens a private address, and none \
         opens a link-local one.",
    );
    stage
        .browser
        .until("!document.querySelector('dialog').innerText.includes('No rule lets it through')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
    stage.browser.presses("Close");

    stage.browser.clicks(&why("api.test"));
    stage.browser.presses("Allow in this session");
    stage.browser.until("!document.querySelector('dialog')");
    let me = machine.get("live", serde_json::json!({}))["sessions"][0].clone();
    let about = serde_json::json!({ "pid": me["pid"], "start": me["start"] });
    let given = machine.get("inside", about)["rules"].to_string();
    assert!(given.contains("https://api.test"), "{given}");
    let before = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(!before.contains("api.test"), "{before}");

    stage.browser.clicks(&why("api.test"));
    stage.browser.presses("Save the rule");
    stage.browser.until("!document.querySelector('dialog')");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("api.test"), "{kept}");
    assert_eq!(stage.desk.trust_word(), "trusted");
    stage.browser.clicks(&why("api.test"));
    stage
        .browser
        .reads("The settings let it through as they are.");
    // There is no rule to show, but for the one the button gives: the one that was saved, with the
    // methods it is read with.
    stage
        .browser
        .reads("The rule its session would be given is {GET,HEAD} https://api.test.");
    stage.browser.presses("Close");

    // What the search looks for is what a line says, and not the button beside it.
    stage.browser.fills("Find in these lines", "why?");
    stage
        .browser
        .until("document.querySelector('.journal').dataset.empty === 'No line matches.'");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// All that was refused is looked at together, and what the person ticks is let through: in the
/// session, and in later launches by one change that is shown before it is saved.
#[test]
fn what_was_refused_is_sorted_and_let_through_at_once() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"deny\"\nallow = [\"example.com\"]\n");
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let pushed = |host: &str, path: &str, verdict: LogVerdict, reason: &str| {
        machine.log.push(
            false,
            host,
            443,
            Some("GET"),
            Some(path),
            verdict,
            reason,
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
    };
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    // The log of the session holds four of them, and the page all that it read.
    let first = [
        ("example.com", "/", LogVerdict::Allow, "allowed"),
        ("rare.test", "/", LogVerdict::Deny, "denied-default"),
        ("api.test", "/a", LogVerdict::Deny, "denied-default"),
        ("api.test", "/b", LogVerdict::Deny, "denied-default"),
    ];
    let then = [
        ("api.test", "/c", LogVerdict::Deny, "denied-default"),
        ("cdn.test", "/", LogVerdict::Deny, "denied-default"),
        ("cdn.test", "/", LogVerdict::Deny, "denied-default"),
        ("leak.test", "/", LogVerdict::Blocked, "outbound-secret"),
    ];
    for (some, said) in [(first, "Sort 3 refusals"), (then, "Sort 7 refusals")] {
        for (host, path, verdict, reason) in some {
            pushed(host, path, verdict, reason);
        }
        stage.browser.until(&format!("sbx.named({said:?})"));
    }
    let listed =
        "[...document.querySelectorAll('dialog .ticks code')].map((el) => el.innerText).join()";
    let off = |name: &str| {
        format!(
            "[...document.querySelectorAll('dialog button')].find((el) => el.innerText === {name:?}).disabled"
        )
    };
    let tick = |name: &str| {
        format!(
            "[...document.querySelectorAll('dialog .ticks label')].find((el) => el.textContent.includes({name:?})).querySelector('input')"
        )
    };

    let missing = "sbx.text('dialog').includes('Lines are missing from the page')";
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        stage.browser.presses("Sort 7 refusals");
        stage
            .browser
            .until("document.querySelector('dialog .ticks')");
        assert_eq!(stage.browser.tells(listed), "api.test,cdn.test,rare.test");
        stage
            .browser
            .reads("Refused 3 times. No rule in the network policy allows this host.");
        assert_eq!(
            stage
                .browser
                .tells("document.querySelectorAll('dialog input:checked').length"),
            0,
            "nothing is let through but what is chosen"
        );
        assert_eq!(stage.browser.tells(missing), false);
        assert_eq!(stage.browser.tells(&off("See the change")), true);
        assert_eq!(stage.browser.tells(&off("Allow in this session")), true);
        stage
            .browser
            .clicks("document.querySelector('dialog summary')");
        stage.browser.reads("leak.test:443");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
    stage.browser.sized(1280, 820, false);

    // The lines that are shown are the ones that are sorted.
    stage.browser.fills("Find in these lines", "api.test");
    stage.browser.until("sbx.named('Sort 3 refusals')");
    stage.browser.fills("Find in these lines", "");
    stage.browser.presses("Sort 7 refusals");
    stage
        .browser
        .until("document.querySelector('dialog .ticks')");
    stage.browser.clicks(&tick("api.test"));
    stage.browser.clicks(&tick("rare.test"));
    stage.browser.presses("Allow in this session");
    stage
        .browser
        .reads("This session allows these 2 from now on.");
    let me = machine.get("live", serde_json::json!({}))["sessions"][0].clone();
    let about = serde_json::json!({ "pid": me["pid"], "start": me["start"] });
    let given = machine.get("inside", about)["rules"].to_string();
    assert!(
        given.contains("https://api.test") && given.contains("https://rare.test"),
        "{given}"
    );
    assert!(!given.contains("cdn.test"), "{given}");

    // The same ones, for the launches to come. A step back keeps what was ticked.
    stage.browser.presses("See the change");
    stage
        .browser
        .reads("These rules have the later launches of");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
    let before = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(!before.contains("api.test"), "{before}");
    stage.browser.presses("Back");
    stage.browser.clicks(&tick("rare.test"));
    stage.browser.presses("See the change");
    stage.browser.reads("let api.test:443 through.");
    stage.browser.presses("Save");
    stage.browser.until("!document.querySelector('dialog')");
    stage.browser.reads("Later launches allow api.test:443.");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(
        kept.contains("api.test") && !kept.contains("rare.test"),
        "{kept}"
    );
    assert_eq!(stage.desk.trust_word(), "trusted");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // More at once than the log of the session holds, so some go by unread.
    for n in 0..6 {
        pushed(
            &format!("h{n}.test"),
            "/",
            LogVerdict::Deny,
            "denied-default",
        );
    }
    stage.browser.reads("went by before this page could read");
    stage.browser.clicks("[...document.querySelectorAll('.tools button')].find((el) => el.innerText.startsWith('Sort'))");
    stage.browser.until(missing);
}

/// The refusals are sorted from the lines, so whatever keeps one of them off the page is told there.
#[test]
fn refusals_are_sorted_with_word_of_the_lines_that_are_missing() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("network = \"deny\"\n");
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    request(&machine, LogVerdict::Deny, Proto::Https);
    stage.browser.tells(
        "(() => { const ask = fetch; globalThis.fetch = async (...asked) => { \
           const got = await ask(...asked); \
           if (!String(asked[0]).endsWith('/journal')) return got; \
           const said = await got.json(); \
           change(said, said.feeds.find((feed) => feed.name === 'proc') ?? said.feeds[0]); \
           return new Response(JSON.stringify(said)); }; })()",
    );
    for (what, missing) in [
        ("", false),
        ("said.left = 3", true),
        ("said.missed = 2", true),
        ("feed.cut = true", true),
        ("feed.gaps = [{ at: 1, said: 'a file' }]", true),
        (
            "Object.assign(feed, { state: 'silent', why: 'no answer' })",
            true,
        ),
        (
            "Object.assign(feed, { state: 'unreadable', why: 'damaged' })",
            true,
        ),
    ] {
        stage.browser.goes("#/sessions");
        stage.browser.tells(&format!(
            "(globalThis.change = (said, feed) => {{ {what} }}, 0)"
        ));
        within(
            &mut stage.browser,
            std::process::id(),
            "Follow what it does",
        );
        stage.browser.presses("Sort 1 refusal");
        stage.browser.reads("Refused 1 time.");
        assert_eq!(
            stage
                .browser
                .tells("sbx.text('dialog').includes('Lines are missing from the page')"),
            missing,
            "{what}"
        );
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
}

/// What was let through is denied from its line: in the session at once, and in later launches by the
/// rule that is shown before it is saved.
#[test]
fn what_was_let_through_is_denied_from_its_line() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(
            "[network]\nmode = \"deny\"\nallow = [\"api.test\"]\n[proc]\nmode = \"ask\"\nallow = [\"jq\"]\n",
        );
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    request(&machine, LogVerdict::Allow, Proto::Https);
    machine.execs.push_verdict(1, "", "/usr/bin/jq", "allow");
    machine
        .execs
        .push_verdict(1, "", "/tmp/a`is.sbx`b", "allow");
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("/usr/bin/jq");

    // It takes no eye off the lines until one is pointed at, by the mouse or by the keyboard.
    let button = "[...document.querySelectorAll('.journal .aside')].find((el) => el.closest('.what').textContent.includes('api.test'))";
    let seen = format!("getComputedStyle({button}).opacity");
    assert_eq!(stage.browser.tells(&seen), "0");
    stage.browser.tells(&format!("{button}.focus()"));
    assert_eq!(stage.browser.tells(&seen), "1");

    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        stage.browser.clicks(button);
        stage.browser.reads("Deny api.test:443?");
        stage.browser.reads("whatever the method or the path");
        stage.browser.reads("what is already open goes on");
        stage.browser.until("sbx.named('Save the rule')");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
    stage.browser.sized(1280, 820, false);

    stage.browser.clicks(button);
    stage.browser.presses("Deny in this session");
    stage.browser.until("!document.querySelector('dialog')");
    stage
        .browser
        .reads("This session denies api.test:443 from now on.");
    let me = machine.get("live", serde_json::json!({}))["sessions"][0].clone();
    let about = serde_json::json!({ "pid": me["pid"], "start": me["start"] });
    let given = machine.get("inside", about)["rules"].clone();
    assert_eq!(given[0]["verdict"], "deny", "{given}");
    assert_eq!(given[0]["rule"], "https://api.test", "{given}");
    let before = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(!before.contains("deny = ["), "{before}");

    stage.browser.clicks(button);
    stage.browser.presses("Save the rule");
    stage.browser.until("!document.querySelector('dialog')");
    stage.browser.reads("Later launches deny api.test:443.");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("deny = [\"api.test\"]"), "{kept}");
    assert_eq!(stage.desk.trust_word(), "trusted");
    stage.browser.clicks(button);
    stage.browser.reads("The settings deny it as they are.");
    stage.browser.presses("Close");

    // A name is no more than one, whatever it holds.
    stage
        .browser
        .clicks("document.querySelector('.journal [aria-label^=\"Deny /tmp/a\"]')");
    stage.browser.reads("names every program called");
    assert_eq!(
        stage.browser.tells(
            "[...document.querySelectorAll('dialog p')].find((el) => el.textContent.startsWith('The rule names')) \
             .querySelector('code').textContent"
        ),
        "a`is.sbx`b"
    );
    stage.browser.presses("Close");
    stage.browser.until("!document.querySelector('dialog')");

    // A program goes on, and its next start is refused.
    stage
        .browser
        .clicks("document.querySelector('.journal [aria-label=\"Deny /usr/bin/jq\"]')");
    stage.browser.reads("names every program called jq");
    stage.browser.presses("This file");
    stage.browser.reads("names this file alone");
    let on = "document.activeElement.textContent + document.activeElement.ariaPressed";
    assert_eq!(stage.browser.tells(on), "This filetrue");
    stage.browser.presses("Deny in this session");
    stage.browser.until("!document.querySelector('dialog')");
    stage
        .browser
        .reads("This session denies /usr/bin/jq from now on.");
    stage
        .browser
        .clicks("document.querySelector('.journal [aria-label=\"Deny /usr/bin/jq\"]')");
    stage.browser.presses("Deny in this session");
    stage.browser.until("!document.querySelector('dialog')");
    stage
        .browser
        .reads("This session denies any jq from now on.");
    let held = machine.overlay.snapshot();
    let denies = |rule: &str| ("deny", rule.to_string(), None);
    assert_eq!(held, [denies("/usr/bin/jq"), denies("jq")]);

    stage
        .browser
        .clicks("document.querySelector('.journal [aria-label=\"Deny /usr/bin/jq\"]')");
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
    }
    stage.browser.presses("Save the rule");
    stage.browser.until("!document.querySelector('dialog')");
    stage.browser.reads("Later launches deny any jq.");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("deny = [\"jq\"]"), "{kept}");

    // The choice is there while a rule can still be given, or saved.
    let offers = "[...document.querySelectorAll('dialog button')].map((el) => el.innerText).join()";
    let program = "document.querySelector('.journal [aria-label=\"Deny /usr/bin/jq\"]')";
    stage.browser.clicks(program);
    stage.browser.reads("The settings deny it as they are.");
    assert_eq!(
        stage.browser.tells(offers),
        "Any jq,This file,Close,Deny in this session"
    );
    stage.browser.presses("Close");
    stage.desk.approved(&before);
    std::fs::remove_dir_all(machine.data.path().join("sessions")).unwrap();
    stage.browser.reads("This session has ended.");
    stage.browser.clicks(program);
    stage.browser.until("sbx.named('Save the rule')");
    assert_eq!(
        stage.browser.tells(offers),
        "Any jq,This file,Close,Save the rule"
    );
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A request that was let through opens on what it carried, where its session keeps it. One still
/// under way says so, and is read again from there.
#[test]
fn what_a_request_carried_is_read_from_its_line() {
    let mut kept = None;
    let Some(mut stage) = Stage::on(|desk| {
        let (machine, _) = kept.insert(kept_in(&desk.project(), CaptureLevel::Bodies));
        machine.data.path().into()
    }) else {
        return;
    };
    let (machine, ring) = kept.unwrap();
    let whole = request(&machine, LogVerdict::Allow, Proto::Https);
    let long = format!("{{\"q\":\"{}\"}}", "wide".repeat(200));
    filed(
        &ring,
        whole,
        &[
            (
                CapturePart::ReqHead,
                &b"POST /v1 HTTP/1.1\r\nhost: api.test\r\n\r\n"[..],
                false,
            ),
            (CapturePart::Injected, b"authorization\n", false),
            (CapturePart::ReqBody, long.as_bytes(), true),
            (CapturePart::ResHead, b"HTTP/1.1 200 OK\r\n\r\n", false),
            (CapturePart::ResBody, b"<b id=\"planted\">done</b>", false),
        ],
    );
    let going = request(&machine, LogVerdict::Allow, Proto::Http);
    machine.log.expect_capture(going);
    request(&machine, LogVerdict::Deny, Proto::Https);
    request(&machine, LogVerdict::Allow, Proto::Tcp);

    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    let buttons =
        "[...document.querySelectorAll('.journal .why')].map((el) => el.innerText).join()";
    stage
        .browser
        .until(&format!("{buttons} === 'Open,Deny,Open,Deny,Why?'"));
    let nth = |at: usize| format!("document.querySelectorAll('.journal .why')[{at}]");
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        stage.browser.clicks(&nth(0));
        stage.browser.reads("POST /v1 HTTP/1.1\nhost: api.test");
        stage
            .browser
            .reads("Added by sbx, without the value: authorization");
        stage.browser.reads("Only the first 808 B were kept.");
        stage.browser.reads("<b id=\"planted\">done</b>");
        let top = stage
            .browser
            .tells("document.querySelector('dialog').scrollTop");
        assert_eq!(top, 0, "it opens on its beginning at {width}");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
    stage.browser.sized(1280, 820, false);

    stage.browser.clicks(&nth(2));
    stage.browser.reads("is kept once it is over");
    filed(
        &ring,
        going,
        &[(CapturePart::ResBody, b"it is over now", false)],
    );
    machine.log.capture_settled(going, true);
    stage.browser.presses("Read again");
    stage.browser.reads("it is over now");
    stage
        .browser
        .until("!sbx.named('Read again') && document.activeElement.innerText === 'Close'");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// Answer at `socket` what `say` gives for each command, and leave without an answer the one it gives
/// nothing for.
fn answered(socket: &Path, mut say: impl FnMut(&str) -> Option<String> + Send + 'static) {
    let listener = bound(socket);
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for mut conn in listener.incoming().flatten() {
            let mut command = String::new();
            let _ = BufReader::new(&conn).read_line(&mut command);
            match say(command.trim()) {
                Some(answer) => {
                    let _ = conn.write_all(answer.as_bytes());
                }
                None => held.push(conn),
            }
        }
    });
}

/// The requests a session tells of: when each was made, the answer it got and the host.
fn requests_at(asked: &[(u64, &str, String)]) -> String {
    let lines = asked.iter().enumerate().map(|(n, (at, verdict, host))| {
        let seq = n + 1;
        format!("event seq={seq} at={at} port=443 verdict={verdict} proto=https reason=x host={host} method=GET path=/ plane=agent\n")
    });
    format!(
        "head={}\namended=0\n{}ok\n",
        asked.len(),
        lines.collect::<String>()
    )
}

/// What a session does not say at once is asked for again: the lines read before are opened as the
/// later ones are.
#[test]
fn a_session_slow_to_say_it_keeps_traffic_has_its_lines_opened_later() {
    let mut started = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = started.insert(TmpDir::new()).path().to_path_buf();
        let me = registered(&data, &desk.project());
        let mut asked = 0;
        answered(
            &sandbox::control::control_socket(&data, me.pid),
            move |command| match command {
                "TRAFFIC" => {
                    asked += 1;
                    (asked > 1).then(|| "captures=bodies\nok\n".into())
                }
                of if of.starts_with("LOG after=1") => Some("head=1\namended=0\nok\n".into()),
                of if of.starts_with("LOG") => {
                    Some(requests_at(&[(1, "allow", "slow.test".into())]))
                }
                _ => Some("ok\n".into()),
            },
        );
        data
    }) else {
        return;
    };
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("slow.test");
    stage
        .browser
        .until("document.querySelector('.journal .why')?.innerText === 'Open'");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// Tab stops once in the lines of a session, however many of them have buttons: at the line looked
/// at, then at the one the keyboard was left on, and at the last one when that one shows no more.
/// The arrows, Home and End go from it to the others.
#[test]
fn the_lines_of_a_session_are_one_stop_of_the_keyboard() {
    let mut started = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = started.insert(TmpDir::new()).path().to_path_buf();
        let me = registered(&data, &desk.project());
        let mut asked: Vec<_> = (0..100)
            .map(|n| (1_700_000_000_000 + 1000 * n, "allow", format!("h{n}.test")))
            .collect();
        asked[3].1 = "deny";
        let all = requests_at(&asked);
        answered(
            &sandbox::control::control_socket(&data, me.pid),
            move |command| {
                Some(match command {
                    "TRAFFIC" => "captures=bodies\nok\n".into(),
                    of if of.starts_with("LOG after=100") => "head=100\namended=0\nok\n".into(),
                    of if of.starts_with("LOG") => all.clone(),
                    _ => "ok\n".into(),
                })
            },
        );
        data
    }) else {
        return;
    };
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage
        .browser
        .until("document.querySelectorAll('.journal button').length === 199");
    // The button named, with the host of its line: the one the keyboard is on, or each one Tab
    // would stop at.
    let told = |of: &str| {
        format!(
            "{of}.map((el) => `${{el.innerText}} ${{el.closest('.what')?.textContent.match(/h\\d+/)?.[0]}}`).join()"
        )
    };
    let on = told("[document.activeElement]");
    let stops =
        told("[...document.querySelectorAll('.journal button')].filter((el) => el.tabIndex === 0)");
    stage.browser.until(&format!("{stops} === 'Open h99'"));

    let lines = "document.querySelector('.journal')";
    stage
        .browser
        .tells(&format!("{lines}.focus(), {lines}.scrollTop = 0"));
    for (key, reached) in [
        ("Tab", "Open h0"),
        ("ArrowUp", "Open h0"),
        ("ArrowRight", "Deny h0"),
        ("ArrowRight", "Deny h0"),
        ("ArrowLeft", "Open h0"),
        ("ArrowLeft", "Open h0"),
        ("ArrowRight", "Deny h0"),
        ("ArrowDown", "Deny h1"),
        ("ArrowDown", "Deny h2"),
        ("ArrowDown", "Why? h3"),
        ("ArrowRight", "Why? h3"),
        ("ArrowLeft", "Why? h3"),
        ("ArrowUp", "Open h2"),
        ("ArrowLeft", "Open h2"),
        ("End", "Open h99"),
        ("Home", "Open h0"),
        ("ArrowDown", "Open h1"),
    ] {
        stage.browser.press(key);
        assert_eq!(stage.browser.tells(&on), reached, "{key}");
        assert_eq!(stage.browser.tells(&stops), reached, "{key}");
    }
    stage.browser.press("Tab");
    assert_eq!(
        stage
            .browser
            .tells(&format!("{lines}.contains(document.activeElement)")),
        false,
        "the next stop is past the lines"
    );
    // The lines are read again meanwhile, and the keyboard comes back where it was.
    stage.browser.tells(
        "globalThis.reads = performance.getEntriesByType('resource').filter((e) => e.name.endsWith('/journal')).length",
    );
    stage.browser.until(
        "performance.getEntriesByType('resource').filter((e) => e.name.endsWith('/journal')).length > reads + 1",
    );
    stage.browser.press("Shift+Tab");
    assert_eq!(stage.browser.tells(&on), "Open h1");

    // Only a line that shows is stopped at, from the moment the lines are chosen: read in the same
    // turn of the page, ahead of the next lines of the session, which have the stop chosen too.
    for (words, left) in [("h2", "Open h29"), ("none of them", ""), ("", "Open h99")] {
        let then = stage.browser.tells(&format!(
            "(() => {{ const el = sbx.field('Find in these lines'); el.value = {words:?}; \
             el.dispatchEvent(new Event('input', {{ bubbles: true }})); return {stops}; }})()"
        ));
        assert_eq!(then, left, "{words:?}");
    }
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The time line marks when the lines shown happened, and goes to one of them. It has one control,
/// whose keys go over the times where nothing happened.
#[test]
fn the_time_line_of_a_session_goes_to_a_time() {
    let mut started = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = started.insert(TmpDir::new()).path().to_path_buf();
        let me = registered(&data, &desk.project());
        // A minute of requests, one each second, an hour of silence, then the last one.
        let hour = 3_600_000;
        let from = 1_700_000_000_000;
        let mut asked: Vec<_> = (0..60)
            .map(|n| (from + 1000 * n, "allow", format!("h{n}.test")))
            .collect();
        asked[20].1 = "deny";
        asked.push((from + hour, "allow", "last.test".into()));
        let all = requests_at(&asked);
        answered(
            &sandbox::control::control_socket(&data, me.pid),
            move |command| {
                Some(match command {
                    of if of.starts_with("LOG after=61") => "head=61\namended=0\nok\n".into(),
                    of if of.starts_with("LOG") => all.clone(),
                    _ => "ok\n".into(),
                })
            },
        );
        data
    }) else {
        return;
    };
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("last.test");
    let marks =
        "[...document.querySelectorAll('.lanes [data-lane=net] i')].map((el) => el.dataset.tone)";
    let here = "document.querySelector('[data-here] .what')?.textContent ?? ''";
    let value = "Number(sbx.field('Go to a time').value)";
    // The whole minute is within two parts of the hour.
    assert_eq!(
        stage.browser.tells(marks),
        serde_json::json!(["refused", "", ""])
    );
    assert_eq!(stage.browser.tells(value), 119, "it is on the last line");
    let tall = "(() => { const [a, b] = [...document.querySelectorAll('.lanes i')].map((el) => el.offsetHeight); return a > b; })()";
    assert_eq!(
        stage.browser.tells(tall),
        true,
        "a refusal is told by its height too"
    );

    stage.browser.tells("sbx.field('Go to a time').focus()");
    stage.browser.press("ArrowLeft");
    stage.browser.until(&format!("{here}.includes('h59.test')"));
    assert_eq!(
        stage.browser.tells(value),
        1,
        "the hour of silence is passed over"
    );
    let seen = "(() => { const [a, b] = ['[data-here]', '.journal'].map((of) => document.querySelector(of).getBoundingClientRect()); return a.top >= b.top && a.bottom <= b.bottom; })()";
    assert_eq!(stage.browser.tells(seen), true, "the line is in view");
    let said = "sbx.field('Go to a time').getAttribute('aria-valuetext').length > 0";
    assert_eq!(stage.browser.tells(said), true);
    stage.browser.press("ArrowRight");
    stage
        .browser
        .until(&format!("{here}.includes('last.test')"));
    let end = "(() => { const el = document.querySelector('.journal'); return el.scrollHeight - el.clientHeight - el.scrollTop < 1; })()";
    assert_eq!(
        stage.browser.tells(end),
        true,
        "the lines are followed again"
    );

    // Scrolled by hand, it follows what is in view.
    stage
        .browser
        .tells("document.querySelector('.journal').scrollTop = 0");
    stage.browser.until(&format!("{value} === 0"));
    // It tells the lines that are shown, whatever chooses them.
    stage.browser.fills("Find in these lines", "h2");
    stage
        .browser
        .until(&format!("{marks}.join() === ',refused,,,,,,,,,'"));
    stage.browser.fills("Find in these lines", "h20.test");
    stage
        .browser
        .until("!sbx.field('Go to a time').checkVisibility()");
    stage.browser.fills("Find in these lines", "");
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        stage
            .browser
            .until("sbx.field('Go to a time').checkVisibility()");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
    }
}

/// The overview names what waits for a person in its project, and the addresses refused that no rule
/// is about. What waits in another project is counted in the top bar, and is not named there.
#[test]
fn the_overview_names_what_waits_and_what_no_rule_is_about() {
    let mut machine = None;
    let mut other = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"deny\"\n");
        let machine = machine.insert(Machine::on(&desk.project()));
        let data = machine.data.path();
        let asked = [("api.test", StatKind::Deny), ("api.test", StatKind::Deny)];
        counted(data, &desk.project(), Some("demo"), &asked);
        other = Some(desk.config_dir());
        data.into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let asks = "(document.querySelector('.awaits')?.innerText ?? 'no page')";
    stage.browser.reads("No rule is about these addresses.");
    stage.browser.reads("Refused 2 times in demo");
    assert_eq!(stage.browser.tells(asks), "");

    let _waiting = machine.request("GET", "/v1");
    stage
        .browser
        .until(&format!("{asks}.includes('asks to reach it')"));
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
    }
    stage.browser.presses("Set a rule: api.test in demo");
    stage
        .browser
        .until("location.hash === '#/edit/app/demo/network'");

    // The same session, of another project. The page has read it once it tells the app runs there.
    drop(registered(machine.data.path(), &other.unwrap()));
    stage.browser.goes("#/");
    stage.browser.reads("1 running elsewhere");
    stage.browser.reads("1 waiting");
    stage.browser.until(&format!("{asks} === ''"));
}

/// A click on the notification of a question opens the page of what waits, whichever project the
/// session is of. With the data in a volume, what hears it is beside the volume, not in it.
#[test]
fn a_clicked_notification_opens_the_page_of_what_waits() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.config_dir()));
        let (image, data) = (desk.project().join("v.btrfs"), machine.data.path());
        std::fs::write(&image, data.to_str().unwrap()).unwrap();
        crate::storage::write_pointer(&desk.data_dir(), &image).unwrap();
        data.into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let _waiting = machine.request("GET", "/v1");
    let (hand, handed) = std::sync::mpsc::channel();
    let data = machine.data.path();
    answer_clicks(&stage.console, data, move |link, token| {
        let _ = hand.send((link.to_string(), token.map(str::to_string)));
    })
    .unwrap();
    let hears = format!("web/control-{}.sock", std::process::id());
    let socket = std::fs::read_link(data.join(&hears)).unwrap();
    assert_eq!(socket, stage.desk.data_dir().join(&hears));
    assert!(crate::sandbox::console_control::open_requests(
        data,
        Some("front")
    ));
    let (link, token) = handed.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(token.as_deref(), Some("front"));
    // Another page of the console is open there, and the link takes its place.
    stage.browser.opens(&link);
    stage.browser.until("location.hash === '#/requests'");
    stage.browser.reads("api.test:443");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The overview names the addresses a session went to for the first time, until a rule names them.
#[test]
fn the_overview_names_where_a_session_went_for_the_first_time() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved("[network]\nmode = \"allow\"\n");
        let (data, project) = (desk.data_dir(), desk.project());
        let met = [
            ("known.test", None),
            ("new.test", Some(7300)),
            ("next.test", Some(10_900)),
            ("last.test", Some(14_500)),
        ];
        let_out(&data, &project, 1, &met);
        let asked = [("late.test", StatKind::Allow)];
        counted(&data, &project, Some("demo"), &asked);
    }) else {
        return;
    };
    // How long ago the last one was depends on when this is read.
    let told = "[...document.querySelectorAll('.notice li > span')].map((at) => at.innerText.replace(/\\s+/g, ' ').replace(/ First reached .*(?= in demo)/, '')).join('|')";
    stage.browser.reads("Reached for the first time");
    assert_eq!(
        stage.browser.tells(told),
        "late.test in demo|new.test First reached 2 h ago|next.test First reached 3 h ago"
    );
    let listed = "[...document.querySelectorAll('.counts tbody th')].map((at) => at.firstChild.data).sort().join()";
    stage.browser.presses("See 1 more among the connections");
    let new = "last.test,late.test,new.test,next.test";
    stage.browser.until(&format!("{listed} === {new:?}"));
    stage.browser.reads("First reached 4 h ago");
    let fits = |stage: &mut Stage| {
        for (width, dark) in [(1280, false), (375, true)] {
            stage.browser.sized(width, 820, dark);
            assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        }
    };
    fits(&mut stage);
    stage.browser.clicks("sbx.field('New only')");
    let all = "known.test,last.test,late.test,new.test,next.test";
    stage.browser.until(&format!("{listed} === {all:?}"));
    stage.browser.goes("#/");
    stage.browser.reads("Reached for the first time");
    fits(&mut stage);
    stage
        .desk
        .approved("[network]\nmode = \"allow\"\ndeny = [\"new.test\", \"next.test\", \"last.test\", \"late.test\"]\n");
    stage.browser.goes("#/connections");
    stage.browser.reads("known.test");
    stage.browser.goes("#/");
    stage.browser.reads("Start a session");
    stage.browser.until("document.querySelector('.page .two')");
    let page = stage.browser.tells("sbx.text('.page')").to_string();
    assert!(!page.contains("Reached for the first time"), "{page}");
}

/// A change of the network rules is tried on what the sessions of the project asked for, before it
/// is saved. A change of anything else has nothing to try.
#[test]
fn a_change_of_the_rules_is_tried_on_past_requests() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        desk.approved(
            "[network]\nmode = \"deny\"\nallow = [\"{POST} api.test\", \"other.test\"]\n",
        );
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    for _ in 0..3 {
        request(&machine, LogVerdict::Allow, Proto::Https);
    }
    let offered = "Boolean(sbx.named('Try it on past requests'))";
    stage.browser.goes("#/edit/project/-/network");
    stage.browser.reads("other.test");
    assert_eq!(stage.browser.tells(offered), false, "nothing is changed");
    stage.browser.presses("Edit as text");
    let env = "[network]\nmode = \"deny\"\nallow = [\"{POST} api.test\", \"other.test\"]\n\n[env]\nA = \"b\"\n";
    stage.browser.fills("Text of the file", env);
    stage.browser.until("sbx.named('Save and trust')");
    assert_eq!(stage.browser.tells(offered), false, "no rule is changed");
    let less = "[network]\nmode = \"deny\"\nallow = [\"other.test\"]\n";
    stage.browser.fills("Text of the file", less);
    stage.browser.until(offered);
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        if width == 375 {
            stage.browser.presses("Review and save");
        }
        stage.browser.presses("Try it on past requests");
        stage
            .browser
            .reads("3 of the 3 requests of 1 session are answered another way.");
        stage.browser.reads("Refused with this change");
        stage.browser.reads("POST api.test/v1");
        stage
            .browser
            .reads("3 times, let through as saved, in demo");
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
        stage.browser.presses("Close");
        stage.browser.until("!document.querySelector('dialog')");
    }
}

/// A session that keeps no traffic opens no line, and says which setting has one keep it.
#[test]
fn a_session_that_keeps_no_traffic_leads_to_the_setting() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        desk.write_global("apps/demo.toml", "cmd = \"demo\"\n");
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    request(&machine, LogVerdict::Allow, Proto::Https);
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("api.test");
    let buttons =
        "[...document.querySelectorAll('.journal .why')].map((el) => el.innerText).join()";
    assert_eq!(stage.browser.tells(buttons), "Deny", "nothing to open");
    stage
        .browser
        .clicks("document.querySelector('.activity .more summary')");
    stage.browser.presses("Go to the setting");
    stage
        .browser
        .until("document.getElementById('s-network.capture')?.checkVisibility()");
    // The session runs an app, which may have a policy of its own.
    let place = stage.browser.tells("location.hash");
    assert_eq!(place, "#/edit/app/demo/network/network.capture");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

#[test]
fn a_terminal_sends_each_key_as_a_terminal_does() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("keys");
    let mut sent = String::new();
    for (chord, shown) in [
        ("a", "a"),
        ("é", "M-CM-)"),
        ("Enter", "^M"),
        ("Shift+Enter", "^[^M"),
        ("Tab", "^I"),
        ("Shift+Tab", "^[[Z"),
        ("Backspace", "^?"),
        ("Ctrl+Backspace", "^H"),
        ("Escape", "^["),
        ("ArrowUp", "^[[A"),
        ("Shift+ArrowUp", "^[[1;2A"),
        ("Ctrl+ArrowLeft", "^[[1;5D"),
        ("Home", "^[[H"),
        ("Delete", "^[[3~"),
        ("PageUp", "^[[5~"),
        ("F1", "^[OP"),
        ("F5", "^[[15~"),
        ("Alt+b", "^[b"),
        ("Ctrl+c", "^C"),
        // The browser's, which pastes.
        ("Ctrl+v", ""),
        // The page has a meaning for it anywhere else.
        ("Ctrl+k", "^K"),
        ("Ctrl+[", "^["),
        ("Ctrl+_", "^_"),
    ] {
        stage.browser.press(chord);
        sent += shown;
        stage.reads(&format!("ready {sent}"));
    }
    assert_eq!(
        stage.browser.tells("document.querySelector('dialog')"),
        Json::Null
    );

    // The way out for a keyboard, which goes back to the page and to the page's own keys.
    stage.browser.press("Ctrl+Shift+ArrowUp");
    stage
        .browser
        .until("document.activeElement.closest('.titled')");
    stage.browser.press("Ctrl+k");
    stage
        .browser
        .until("document.querySelector('dialog[open]')");
}

#[test]
fn a_terminal_gives_a_program_the_forms_it_asks_for() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("modes");
    // A browser lets a page copy where it takes the address for one of this machine.
    assert_eq!(
        stage
            .browser
            .tells("isSecureContext && 'clipboard' in navigator"),
        true
    );
    stage.browser.press("ArrowUp");
    stage.reads("ready ^[OA");
    // The mark that ends what is pasted is not taken from what is pasted, whole or in pieces.
    stage.browser.tells(
        "(() => { const held = new DataTransfer(); \
         held.setData('text/plain', 'a\\nb\\x1b[20\\x1b[201~1~\\x9b201~\\tc'); \
         document.activeElement.dispatchEvent(new ClipboardEvent('paste', { clipboardData: held, \
         bubbles: true, cancelable: true })); })()",
    );
    stage.reads("^[OA^[[200~a^Mb[20[201~1~201~^Ic^[[201~");
    let place = stage.browser.tells(
        "(() => { const { x, y, width, height } = document.querySelector('.sheet').getBoundingClientRect(); \
         const { columns, rows } = sbx.size(); \
         return [x + (width / columns) * 3.5, y + (height / rows) * 2.5]; })()",
    );
    let (x, y) = (place[0].as_f64().unwrap(), place[1].as_f64().unwrap());
    stage.browser.clicks_at((x, y));
    stage.reads("^[[201~^[[<0;4;3M^[[<0;4;3m");
}

#[test]
fn a_terminal_draws_what_a_program_wrote_and_finds_it_again() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("colours");
    stage.reads("\u{65e5}x");
    let look = "(() => { const run = (text) => [...document.querySelectorAll('.sheet span')].find((el) => el.textContent === text); \
                const good = getComputedStyle(run('good')); \
                return [good.fontWeight, good.color !== getComputedStyle(document.querySelector('.terminal')).color, \
                getComputedStyle(run('deep')).backgroundColor, \
                Math.round(run('\u{65e5}').getBoundingClientRect().width / run('good').getBoundingClientRect().width * 4)]; })()";
    let looks = serde_json::json!(["700", true, "rgb(10, 20, 30)", 2]);
    assert_eq!(stage.browser.tells(look), looks);

    // The console holds the screen, and not the page.
    stage.browser.reloads();
    stage.reads("\u{65e5}x");
    assert_eq!(stage.browser.tells(look), looks);
    stage.browser.press("x");
    stage.reads("x");

    // The program is told of the size of the window.
    let before = stage.browser.tells("sbx.size()");
    stage.browser.sized(700, 500, false);
    stage
        .browser
        .until(&format!("sbx.size().columns < {}", before["columns"]));

    stage.browser.presses("Close it");
    stage.browser.presses("Close it");
    stage.browser.until("location.hash === '#/sessions'");
}

/// The address of a console that has ended is free for any program. One that listens there is asked
/// who it is, and given nothing else: not the token, nor what is typed or edited.
#[test]
fn nothing_is_given_to_what_took_the_place_of_the_console() {
    // What the other program answers may have the right form.
    let stands_in = |answer: &str, then: &str| {
        format!(
            "(() => {{ globalThis.sent = []; globalThis.fetch = async (address, {{ headers, body }}) => {{ \
             if (globalThis.ended) throw new TypeError('no connection'); \
             sent.push([address, headers.Authorization ?? null, body]); \
             return new Response(JSON.stringify({answer}), {{ status: 200 }}); }}; {then} }})()"
        )
    };
    let guess = "{ proof: '0'.repeat(64) }";
    for (how, stands_in) in [
        ("seen to end", stands_in("{}", "globalThis.ended = true;")),
        (
            "the window is back",
            stands_in("{}", "dispatchEvent(new Event('focus'));"),
        ),
        (
            "the tab is back",
            stands_in(
                guess,
                "document.dispatchEvent(new Event('visibilitychange'));",
            ),
        ),
        (
            "nobody looks",
            stands_in(
                "{}",
                "Object.defineProperty(document, 'hidden', { configurable: true, value: true });",
            ),
        ),
    ] {
        let Some(mut stage) = Stage::open(with_programs) else {
            return;
        };
        stage.starts("keys");
        stage.browser.tells(&stands_in);
        match how {
            // It was seen to end, before another took its place.
            "seen to end" => {
                stage.browser.types("x");
                stage.browser.reads("may not have reached the program");
                stage.browser.tells("globalThis.ended = false");
                stage.browser.presses("Type again");
                stage.browser.types("secret");
            }
            "nobody looks" => stage.browser.types("secret"),
            _ => {}
        }
        stage.browser.reads("something else answers at its address");
        assert_eq!(
            stage.browser.tells("sessionStorage.getItem('sbx-session')"),
            Json::Null
        );
        let sent = stage.browser.tells("sent");
        let sent = sent.as_array().unwrap();
        assert_eq!(sent.len(), 1, "{how}: {sent:?}");
        assert_eq!(
            (&sent[0][0], &sent[0][1]),
            (&"/api/proof".into(), &Json::Null)
        );
        let body: Json = serde_json::from_str(sent[0][2].as_str().unwrap()).unwrap();
        let named: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            (named, body["nonce"].as_str().unwrap().len()),
            (vec!["nonce"], 64)
        );
    }
}

/// Each proof the page asks for is of a number it never used: the console proves itself to whoever
/// asks, so the answer to a number used before is one another program may have heard.
#[test]
fn each_proof_is_asked_for_a_number_of_its_own() {
    let mut asked = std::collections::BTreeSet::new();
    for page in 1..=2 {
        let Some(mut stage) = Stage::open(|_| ()) else {
            return;
        };
        stage.browser.tells(
            "(() => { globalThis.nonces = []; const real = fetch; \
             globalThis.fetch = (address, ...rest) => { \
             if (address.endsWith('/proof')) nonces.push(JSON.parse(rest[0].body).nonce); \
             return real(address, ...rest); }; })()",
        );
        for doubt in 1..=2 {
            stage.browser.tells("dispatchEvent(new Event('focus'))");
            stage.browser.until(&format!("nonces.length >= {doubt}"));
            stage.browser.settles();
        }
        let nonces = stage.browser.tells("nonces");
        for nonce in lines(&nonces) {
            let drawn = nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit());
            assert!(drawn, "{nonce}");
            assert!(asked.insert(nonce.to_string()), "{nonce}, page {page}");
        }
    }
    assert!(asked.len() >= 4, "{asked:?}");
}

/// A browser that cannot check a proof is told as what it is, and not as another program.
#[test]
fn a_browser_that_cannot_check_a_proof_is_told_so() {
    let Some(mut stage) = Stage::open(|_| ()) else {
        return;
    };
    stage.browser.tells(
        "(() => { Object.defineProperty(crypto, 'subtle', { value: undefined }); \
         dispatchEvent(new Event('focus')); })()",
    );
    stage.browser.reads("This browser cannot check");
}

/// A session that ends takes nothing that was not saved with it: the page shows it, as the text it
/// would write or as the settings that were changed, and asks before it is left.
#[test]
fn what_was_not_saved_is_shown_once_the_session_has_ended() {
    let text = |ttl: u32| format!("[network]\nmode = \"deny\"\ndns_cache_ttl = {ttl}\n");
    let name = "Remember an address for, in seconds";
    let ends = "(() => { const real = fetch; globalThis.fetch = async (address, ...rest) => \
                address.endsWith('/proof') ? real(address, ...rest) \
                : new Response(JSON.stringify({ error: 'this session has ended: run `sbx web` again' }), \
                { status: 401 }); })()";
    let looks = "dispatchEvent(new Event('focus'))";
    let asks = "!dispatchEvent(new Event('beforeunload', { cancelable: true }))";
    let shown = "document.querySelector('.signin textarea')?.value";
    for how in ["told", "untold", "text", "since", "nothing"] {
        let Some(mut stage) = Stage::open(|desk| desk.approved(&text(15))) else {
            return;
        };
        stage.browser.goes("#/edit/project/-/network");
        let held = match how {
            "told" => {
                stage.browser.fills(name, "20");
                stage
                    .browser
                    .until("sbx.text('.ink-pane').includes('dns_cache_ttl = 20')");
                stage.browser.settles();
                stage.browser.tells(ends);
                stage.browser.tells(looks);
                Some(text(20))
            }
            // What it would write is never known: the session ends as that is asked for.
            "untold" => {
                stage.browser.settles();
                stage.browser.tells(ends);
                stage.browser.fills(name, "2");
                Some("# Changed and not saved\nnetwork.dns_cache_ttl = 2".into())
            }
            "text" => {
                stage.browser.presses("Edit as text");
                stage.browser.fills("Text of the file", "[network\n");
                stage.browser.settles();
                stage.browser.tells(ends);
                stage.browser.tells(looks);
                Some("[network\n".into())
            }
            // It was saved, and could not be read again before it was changed once more.
            "since" => {
                answers_no_more_once_saved(&mut stage.browser);
                stage.browser.fills(name, "20");
                stage.browser.presses("Save and trust");
                stage.browser.reads("This page could not be read again");
                stage.browser.presses("Close");
                // What the file held before, which the page still has.
                stage.browser.fills(name, "15");
                stage
                    .browser
                    .until("sbx.text('.ink-pane [aria-pressed=true]') === 'Changes'");
                stage.browser.tells(ends);
                stage.browser.tells(looks);
                Some("# Changed and not saved\nnetwork.dns_cache_ttl = 15".into())
            }
            _ => {
                stage.browser.settles();
                stage.browser.tells(ends);
                stage.browser.tells(looks);
                None
            }
        };
        stage
            .browser
            .reads("this session has ended: run sbx web again");
        assert_eq!(
            stage.browser.tells(shown).as_str(),
            held.as_deref(),
            "{how}"
        );
        assert_eq!(stage.browser.tells(asks), held.is_some(), "{how}");
    }
}

/// What is typed reaches the program whole and in its order, or stops where some of it was lost: the
/// rest alone would be another command than the one typed.
#[test]
fn what_is_typed_stops_where_some_of_it_was_lost() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("keys");
    stage.browser.tells(
        "(() => { const real = fetch; globalThis.sent = 0; globalThis.fetch = async (address, ...rest) => { \
         if (!address.endsWith('/type')) return real(address, ...rest); \
         globalThis.sent += 1; \
         if (globalThis.fails === 'lost') throw new TypeError('lost'); \
         return globalThis.fails === 'busy' \
         ? new Response(JSON.stringify({ error: 'the console is busy' }), { status: 503 }) \
         : real(address, ...rest); }; })()",
    );
    let fails =
        |stage: &mut Stage, how: &str| stage.browser.tells(&format!("globalThis.fails = {how:?}"));
    stage.browser.types("ab");
    stage.reads("ready ab");
    fails(&mut stage, "busy");
    stage.browser.types("cd");
    stage.browser.reads("the console is busy");
    stage.browser.types("ef");
    fails(&mut stage, "");
    stage.reads("ready abcdef");

    fails(&mut stage, "lost");
    stage.browser.types("g");
    stage
        .browser
        .reads("Some of what you typed may not have reached the program");
    fails(&mut stage, "");
    stage.browser.types("hi");
    stage.browser.settles();
    stage.browser.presses("Type again");
    stage.browser.types("jk");
    stage.reads("ready abcdefjk");
    let told = "sbx.text('body').includes('may not have reached')";
    assert_eq!(stage.browser.tells(told), false);

    // Nothing is sent for a terminal that is not on the page.
    fails(&mut stage, "busy");
    stage.browser.types("z");
    stage.browser.reads("the console is busy");
    stage.browser.goes("#/sessions");
    let sent_after = |stage: &mut Stage| {
        let sent = "new Promise((then) => setTimeout(() => then(sent), 800))";
        stage.browser.tells(sent)
    };
    let sent = sent_after(&mut stage);
    assert_eq!(sent_after(&mut stage), sent);
}

/// A browser opens six connections to a console at most, and a terminal at rest answers after
/// twenty seconds.
#[test]
fn a_terminal_that_was_left_holds_up_nothing() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("keys");
    let at = stage.browser.tells("location.hash");
    let from = Instant::now();
    for _ in 0..7 {
        stage.browser.goes("#/sessions");
        stage.browser.goes(at.as_str().unwrap());
        stage.reads("ready");
        // It is asked for whole, and then waited for.
        stage
            .browser
            .tells("new Promise((then) => setTimeout(then, 100))");
    }
    stage.browser.press("x");
    stage.reads("ready x");
    assert!(
        from.elapsed() < Duration::from_secs(15),
        "{:?}",
        from.elapsed()
    );
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

#[test]
fn a_terminal_takes_the_whole_window_and_gives_it_back() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("keys");
    let before = stage.browser.tells("sbx.size()");
    let wider = format!(
        "sbx.size().columns > {} && sbx.size().rows > {}",
        before["columns"], before["rows"]
    );
    // It holds more characters when they are smaller, though its box is the same.
    let sized =
        |size: &str| format!("document.querySelector('.terminal').style.fontSize = '{size}'");
    stage.browser.tells(&sized("0.6rem"));
    let more = format!("sbx.size().columns > {} * 1.2", before["columns"]);
    stage.browser.until(&more);
    stage.browser.tells(&sized(""));
    let same = format!("sbx.size().columns === {}", before["columns"]);
    stage.browser.until(&same);

    stage.browser.presses("Full screen");
    stage.browser.until(&wider);
    stage.browser.until(
        "!sbx.shown(document.querySelector('.map')) && !sbx.shown(document.querySelector('.bar'))",
    );
    assert_eq!(stage.browser.tells("sbx.wrong()"), serde_json::json!([]));
    // The keyboard is still the program's, Escape among its keys.
    stage.browser.press("Escape");
    stage.reads("ready ^[");
    stage.browser.press("Ctrl+Shift+F");
    stage.browser.until(&same);

    // A page that is not a terminal has its top and its menu.
    stage.browser.press("Ctrl+Shift+F");
    stage.browser.until(&wider);
    stage.browser.goes("#/sessions");
    stage
        .browser
        .until("sbx.shown(document.querySelector('.map'))");
}

/// A program renames its window as often as it wants. What the keyboard is on stays there, and goes
/// to what is left when what it is on goes.
#[test]
fn the_buttons_of_a_terminal_stay_as_its_program_renames_it() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        with_programs(desk);
        machine
            .insert(Machine::on(&desk.project()))
            .data
            .path()
            .into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let renamed = "(() => { const name = () => document.querySelector('.lead b')?.textContent; \
                   globalThis.held = document.activeElement; const was = name(); \
                   return new Promise((then) => { const look = () => \
                   name() !== was ? then(document.activeElement === held && held.textContent) \
                   : setTimeout(look, 20); look(); }); })()";
    stage.starts("names");
    stage.browser.until("document.querySelector('.lead b')");
    stage.browser.tells("sbx.named('Close it').focus()");
    for _ in 0..2 {
        assert_eq!(stage.browser.tells(renamed), "Close it");
    }

    let parked = machine.request("GET", "/v1");
    stage.browser.presses("Full screen");
    let asks = "sbx.named('1 request waits for you', document.querySelector('.activity'))";
    stage.browser.until(asks);
    stage.browser.tells(&format!("{asks}.focus()"));
    assert_eq!(stage.browser.tells(renamed), "1 request waits for you");
    machine.requests.withdraw(parked);
    stage
        .browser
        .until("document.activeElement === sbx.named('Leave full screen')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

#[test]
fn a_terminal_whose_program_has_ended_says_how_and_keeps_what_it_wrote() {
    let Some(mut stage) = Stage::open(with_programs) else {
        return;
    };
    stage.starts("ends");
    stage.browser.press("Enter");
    stage
        .browser
        .until("sbx.text('.state').includes('exit status: 7')");
    stage.reads("two");
    // Nothing is left under the last line, which would push it out of view.
    let last = "document.querySelector('.sheet').lastElementChild.textContent";
    assert_eq!(stage.browser.tells(last), "ready");
    stage.browser.goes("#/sessions");
    stage.browser.until("sbx.named('See what it left')");
}

#[test]
fn a_launch_in_the_background_is_cancelled_from_the_page() {
    let Some(mut stage) = Stage::open(|desk| {
        let script = "echo fetching; sleep 60 & wait; echo ran > ran";
        std::fs::write(desk.project().join("run"), script).unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/start");
    stage.browser.presses("In the background");
    stage.browser.fills("Command", "npm run dev");
    stage
        .browser
        .until("sbx.text('.page').includes('sbx run --detach --observe -- npm run dev')");
    stage.browser.presses("Start it");
    stage
        .browser
        .until("sbx.text('.journal').includes('fetching')");
    stage.browser.presses("Cancel it");
    stage
        .browser
        .until("sbx.text('h1') === 'The start was cancelled'");
    stage.browser.presses("Change it");
    stage.browser.until("sbx.named('Start it')");
    assert!(!stage.script("ran").exists());
}

/// A launch in the background leads to what its session prints, unless the person has gone
/// elsewhere by then.
#[test]
fn a_launch_in_the_background_leads_to_what_its_session_prints() {
    let mut child = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = desk.data_dir();
        let slept = child.insert(asleep(&data, desk.project(), "listening on 3000\n"));
        let script = format!(
            "sleep 0.5; echo 'sbx: started `it` as detached session '{}' (logs: /l)' >&2",
            slept.id()
        );
        std::fs::write(desk.project().join("run"), script).unwrap();
        data
    }) else {
        return;
    };
    let child = child.unwrap();
    let starts = |stage: &mut Stage| {
        stage.browser.goes("#/start");
        stage.browser.presses("In the background");
        stage.browser.fills("Command", "npm run dev");
        stage.browser.presses("Start it");
    };
    starts(&mut stage);
    stage.browser.reads("listening on 3000");
    let at = stage.browser.tells("location.hash");
    let of = format!("#/activity/{}/", child.id());
    assert!(at.as_str().unwrap().starts_with(&of), "{at}");

    holds_back(&mut stage.browser, "leave");
    starts(&mut stage);
    stays_elsewhere(&mut stage.browser);
}

/// What a program prints with no end of line is one line, which would grow for as long as the page
/// is open.
#[test]
fn a_line_that_never_ends_is_cut_and_says_so() {
    let mut child = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = desk.data_dir();
        let text = format!("short\n{}", "a".repeat(3_000));
        child = Some(asleep(&data, desk.project(), &text));
        data
    }) else {
        return;
    };
    let child = child.unwrap();
    within(&mut stage.browser, child.id(), "Follow what it does");
    stage.browser.presses("Output");
    let line = "document.querySelector('.journal').lastElementChild";
    stage
        .browser
        .until(&format!("{line}?.textContent.length === 3000"));
    let log = sandbox::detach_log_path(&stage.desk.data_dir(), child.id());
    let mut log = std::fs::OpenOptions::new().append(true).open(log).unwrap();
    let mut prints = |text: &str| log.write_all(text.as_bytes()).unwrap();
    prints(&"b".repeat(1_005));
    stage.browser.until(&format!(
        "{line}.textContent === 'a'.repeat(3000) + 'b'.repeat(1000) + ' … 5 more characters not shown'"
    ));
    prints(&"c".repeat(10));
    stage.browser.reads("15 more characters not shown");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
    // Written again, as a progress bar is, it is another text.
    prints("\rdone");
    stage
        .browser
        .until(&format!("{line}.textContent === 'done'"));
    prints("\nnext");
    stage
        .browser
        .until(&format!("{line}.textContent === 'next'"));
}

/// Have the page wait for the answers of the call `name` until `answers()` lets them come.
fn holds_back(browser: &mut Browser, name: &str) {
    browser.tells(&format!(
        "(() => {{ const real = fetch; globalThis.fetch = (address, ...rest) => address.endsWith('/{name}') \
         ? new Promise((then) => {{ globalThis.answers = () => then(real(address, ...rest)); }}) \
         : real(address, ...rest); }})()"
    ));
}

/// Go to another page once a call is held back, let its answer come, and see that the page stays.
#[track_caller]
fn stays_elsewhere(browser: &mut Browser) {
    browser.until("globalThis.answers");
    browser.goes("#/trust");
    browser.tells("answers()");
    browser.until("sbx.settled()");
    browser.tells("new Promise((then) => setTimeout(then, 300))");
    assert_eq!(browser.tells("location.hash"), "#/trust");
    assert_eq!(browser.tells("sbx.text('h1')"), "Trust");
}

/// What is asked for one launch is told before it starts, given to it, and saved nowhere.
#[test]
fn a_session_starts_with_what_is_asked_for_it_alone() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("apps/agent.toml", APP);
        desk.write_global("bundles/tools.toml", BUNDLE);
        std::fs::write(
            desk.project().join("run"),
            "stty -echo; echo \"ran: $*\"; cat",
        )
        .unwrap();
        std::fs::write(
            desk.project().join("app"),
            "stty -echo; echo \"app: $*\"; cat",
        )
        .unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/start");
    stage.browser.fills("Command", "make");
    stage
        .browser
        .presses("Change something for this launch only");
    stage.browser.picks("Network", "shared");
    stage.browser.reads("What this gives it, for this launch");
    stage
        .browser
        .fills("Add to Environment variables", "DEBUG=a b");
    stage.browser.press("Enter");
    stage.browser.until(
        "sbx.text('.page').includes(\"sbx run --observe --net=shared '--env=DEBUG=a b' -- make\")",
    );
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // What would stop it is told before it is started, which it then cannot be.
    stage.browser.fills("Add to Limits", "memory_max");
    stage.browser.press("Enter");
    stage.browser.reads("It would not start with this");
    assert_eq!(stage.browser.tells("sbx.named('Start it').disabled"), true);
    stage.browser.presses("Remove memory_max");
    stage.browser.until("!sbx.named('Start it').disabled");
    stage.browser.presses("Start it");
    stage.reads("ran: --observe --net=shared --env=DEBUG=a b -- make");
    assert!(!stage.desk.config().exists(), "it was saved");

    // It is still there for the next one, and goes when it is told to.
    stage.browser.goes("#/start");
    stage
        .browser
        .until("sbx.field('Network').value === 'shared'");
    stage.browser.presses("Clear all of it");
    stage.browser.until(
        "sbx.field('Network').value === '' && sbx.text('.page').includes('sbx run --observe -- make')",
    );

    stage.browser.presses("An app");
    stage.browser.presses("Learn what this app needs");
    stage.browser.picks("The addresses it is refused", "path");
    stage.browser.picks("The programs it runs", "name");
    stage.browser.picks("The rules", "project");
    stage.browser.reads("they are added with that setting");
    // Under a setting that leaves nothing to learn, the page says so in place of the choice.
    stage.browser.picks("Network", "shared");
    stage.browser.picks("Programs that may run", "ask");
    stage.browser.reads("no address is refused");
    stage.browser.reads("learned from your answers");
    stage
        .browser
        .until("!/--(net|proc)-learn/.test(sbx.text('.page'))");
    stage.browser.presses("Clear all of it");
    stage.browser.until("sbx.field('The programs it runs')");
    // sbx records nothing of a run that learns, and the page does not say that it does.
    stage.browser.until(
        "sbx.field('Record the programs').disabled && !sbx.field('Record the programs').checked",
    );
    stage.browser.presses("Start it");
    stage.reads("app: run agent --net-learn=path --proc-learn=name --local");
}

/// What a project asks for is read before it is approved, and the approval can be taken back.
#[test]
fn a_project_is_approved_and_the_approval_taken_back() {
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.config(), "binds = [\"/srv/media\"]\n").unwrap();
    }) else {
        return;
    };
    stage.browser.presses("Settings not approved");
    stage.browser.reads("/srv/media");
    stage.browser.presses("Trust these contents");
    stage.browser.until("sbx.text('.chip').includes('Trusted')");
    assert_eq!(stage.desk.trust_word(), "trusted");
    stage.browser.presses("Take back your approval");
    stage.browser.agrees("Take it back");
    stage
        .browser
        .until("sbx.text('.chip').includes('Settings not approved')");
    assert_eq!(stage.desk.trust_word(), "untrusted");
}

/// What every app of a project is given is one line of its review, which names the first of them and
/// unfolds the names of all.
#[test]
fn a_grant_of_many_apps_is_one_line_that_holds_their_names() {
    let Some(mut stage) = Stage::open(|desk| {
        let app = |n: usize| format!("[app.a{n}]\ncmd = [\"x\"]\nbinds = [\"/srv/media\"]\n");
        let apps: String = (1..=7).map(app).collect();
        std::fs::write(
            desk.config(),
            apps + "[app.a8]\ncmd = [\"x\"]\nbinds = [\"/srv/own\"]\n",
        )
        .unwrap();
    }) else {
        return;
    };
    stage.browser.presses("Settings not approved");
    stage.browser.reads("/srv/media");
    let line = "[...document.querySelectorAll('.grants li')].filter((line) => line.innerText.includes('/srv/media'))";
    assert_eq!(stage.browser.tells(&format!("{line}.length")), 1);
    let said = format!("{line}[0].querySelector('.what').innerText.trim()");
    assert_eq!(
        stage.browser.tells(&said),
        "binds /srv/media (ro) for a1, a2, a3, a4, a5 and 2 more"
    );
    stage.browser.presses("All 7 apps");
    stage.browser.reads("a1, a2, a3, a4, a5, a6, a7");
    let alone = "[...document.querySelectorAll('.grants .what')].some((what) => what.innerText.trim() === 'binds /srv/own (ro) for a8')";
    stage.browser.until(alone);
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The last program taken out of the list a credential is held to gives it to every one: the list
/// says so where it is emptied, and the file is left with no list, which a launch reads that way.
#[test]
fn a_credential_held_to_no_program_says_who_is_given_it() {
    let Some(mut stage) = Stage::open(|desk| {
        let secret =
            "[secret.\"api.test\"]\nfrom = \"env://TOKEN\"\nheader = \"X-Key\"\nby = [\"gh\"]\n";
        desk.approved(secret);
    }) else {
        return;
    };
    let said = "[...document.querySelectorAll('.list > .hint')].some((line) => line.checkVisibility() && line.innerText === 'None is named: every program of the sandbox is given it.')";
    stage.browser.goes("#/edit/project/-/credentials");
    stage
        .browser
        .until("sbx.text('.page').includes('api.test')");
    stage.browser.clicks("[...document.querySelectorAll('.entry > summary')].find((entry) => entry.innerText.includes('api.test'))");
    stage.browser.until("sbx.named('Remove gh')");
    assert_eq!(stage.browser.tells(said), false);
    stage.browser.presses("Remove gh");
    stage.browser.until(said);
    stage.browser.presses("Save and trust");
    stage
        .browser
        .until("sbx.text('body').includes('Saved and trusted')");
    let kept = std::fs::read_to_string(stage.desk.config()).unwrap();
    assert!(kept.contains("X-Key") && !kept.contains("by ="), "{kept}");
    stage
        .browser
        .fills("Add to Only for these programs", "curl");
    stage.browser.press("Enter");
    stage.browser.until(&format!("!{said}"));
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The page a link leads to takes the place of one that may have the same field, and may come in
/// the middle of a word: what a test types goes in the page that stays.
#[test]
fn what_is_typed_after_a_link_goes_in_the_page_it_leads_to() {
    let Some(mut stage) = Stage::open(|_| ()) else {
        return;
    };
    stage.browser.goes("#/edit/app/helper/");
    stage
        .browser
        .tells("globalThis.former = sbx.field('Add to Command'), sbx.delays(300)");
    assert_eq!(stage.browser.tells("former.isConnected"), true);
    stage.browser.presses("Command");
    stage.browser.fills("Add to Command", "helper");
    assert_eq!(
        stage.browser.tells("former.isConnected"),
        false,
        "it was typed in the page that was on its way out",
    );
    stage.browser.press("Enter");
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('cmd = \"helper\"')");
    assert_eq!(stage.browser.wrong(), [""; 0]);
}

/// A button that moves as it is about to be pressed is pressed where it goes, and what takes its
/// place is not.
#[test]
fn a_press_reaches_what_it_is_for_though_the_page_moves() {
    let Some(mut stage) = Stage::open(|_| ()) else {
        return;
    };
    stage.browser.tells(
        "(() => { globalThis.pressed = []; \
         const button = (name) => { const el = document.createElement('button'); \
         el.textContent = name; el.style.cssText = 'display: block; height: 60px'; \
         el.onclick = () => pressed.push(name); return el; }; \
         const wanted = button('Wanted'); \
         document.querySelector('.page').prepend(wanted); \
         addEventListener('mousemove', () => wanted.before(button('In its place')), \
         { once: true, capture: true }); })()",
    );
    stage.browser.presses("Wanted");
    assert_eq!(
        stage.browser.tells("pressed"),
        serde_json::json!(["Wanted"])
    );
}

/// An app, a bundle and a group are each a file of their own, made from the page and deleted there.
#[test]
fn what_the_library_holds_is_created_and_deleted_from_the_page() {
    let Some(mut stage) = Stage::open(|desk| {
        desk.write_global("bundles/spare.toml", "[packages]\njq = \"nix:jq\"\n");
        desk.write_global("net-groups/hosts.toml", GROUP);
    }) else {
        return;
    };
    let app = stage.desk.config_dir().join("apps/helper.toml");
    stage.browser.goes("#/apps");
    stage.browser.fills("Filter, or name a new app", "helper");
    stage.browser.presses("Create");
    stage.browser.presses("Command");
    stage.browser.until("sbx.field('Add to Command')");
    assert!(!app.exists(), "a name alone makes no file");
    for word in ["helper", "--serve"] {
        stage.browser.fills("Add to Command", word);
        stage.browser.press("Enter");
    }
    stage
        .browser
        .until("sbx.text('.ink-pane').includes('--serve')");
    stage.browser.presses("Save");
    stage.browser.until("sbx.named('Delete')");
    let held = std::fs::read_to_string(&app).unwrap();
    assert!(held.contains("cmd = [\"helper\", \"--serve\"]"), "{held}");

    for (page, file) in [
        ("#/edit/app/helper/", "apps/helper.toml"),
        ("#/edit/bundle/spare/", "bundles/spare.toml"),
        ("#/edit/group/hosts/", "net-groups/hosts.toml"),
    ] {
        let file = stage.desk.config_dir().join(file);
        stage.browser.goes(page);
        stage.browser.presses("Delete");
        stage
            .browser
            .until("document.querySelector('dialog[open]')");
        assert!(file.exists(), "{page}: gone before it was agreed to");
        stage.browser.agrees("Delete");
        stage.browser.reads("Deleted");
        assert!(!file.exists(), "{page}: still there");
        stage.browser.reloads();
    }
}

/// An app is brought in with what it names, over what is here once that is shown, and given out as
/// the file it is.
#[test]
fn files_are_brought_in_and_given_out_from_the_page() {
    let Some(mut stage) = Stage::open(|_| ()) else {
        return;
    };
    let given = stage.desk.project().join("given");
    std::fs::create_dir(&given).unwrap();
    let app = APP.replace("allow = [", "allow = [\"@hosts\", ");
    let file = |name: &str, text: &[u8]| {
        let file = given.join(name);
        std::fs::write(&file, text).unwrap();
        file
    };
    let agent = file("agent.toml", app.as_bytes());
    let others = [
        file("tools.toml", BUNDLE.as_bytes()),
        file("hosts.toml", GROUP.as_bytes()),
    ];
    let held = |stage: &Stage, name: &str| {
        std::fs::read_to_string(stage.desk.config_dir().join(name)).unwrap_or_default()
    };
    stage.browser.goes("#/apps");
    stage.browser.presses("Import…");
    stage.browser.chooses("Choose files…", &[agent]);
    stage.browser.reads("App, new");
    stage.browser.reads("command: agent --fast");
    stage
        .browser
        .reads("It names what is not here: the bundle tools, the network group hosts.");
    stage.browser.chooses("Choose files…", &others);
    stage.browser.reads("Bundle, new");
    stage
        .browser
        .until("!sbx.text('.page').includes('what is not here')");
    assert_eq!(stage.browser.wrong(), [""; 0]);
    stage.browser.fills("Its name here", "helper");
    stage.browser.press("Enter");
    stage.browser.until(
        "[...document.querySelectorAll('.page summary b')].some((el) => el.innerText === 'helper')",
    );
    stage
        .browser
        .until("document.activeElement === sbx.field('Its name here')");
    assert_eq!(held(&stage, "apps/helper.toml"), "", "written unasked");
    stage.browser.presses("Import the 3 files");
    stage.browser.reads("3 files are imported.");
    stage
        .browser
        .until("location.hash.startsWith('#/edit/app/helper/')");
    assert_eq!(held(&stage, "apps/helper.toml"), app);
    assert_eq!(held(&stage, "bundles/tools.toml"), BUNDLE);
    assert_eq!(held(&stage, "net-groups/hosts.toml"), GROUP);

    let out = stage.desk.project().join("out");
    std::fs::create_dir(&out).unwrap();
    stage.browser.downloads_to(&out);
    for (page, name, text) in [
        ("#/edit/app/helper/", "helper.toml", app.as_str()),
        ("#/edit/group/hosts/", "hosts.toml", GROUP),
    ] {
        stage.browser.goes(page);
        stage.browser.presses("Export");
        stage.browser.reads(&format!("{name} is exported."));
        let by = std::time::Instant::now() + Duration::from_secs(20);
        while std::fs::read_to_string(out.join(name)).unwrap_or_default() != text {
            assert!(std::time::Instant::now() < by, "{name} was not given");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // One takes the place of the bundle here, and two are none of what can be imported.
    let newer = "[packages]\nyq = \"nix:yq\"\n";
    stage.browser.goes("#/import");
    assert_eq!(
        stage
            .browser
            .tells("document.querySelectorAll('.page .entry').length"),
        0,
        "what is imported is done with"
    );
    let dropped = format!(
        "(() => {{ const given = new DataTransfer(); \
         for (const [name, text] of [['tools.toml', {newer:?}], ['odd.toml', 'colour = 1'], \
         ['bytes.toml', new Uint8Array([255, 254])]]) given.items.add(new File([text], name)); \
         document.querySelector('.drop').dispatchEvent(new DragEvent('drop', {{ dataTransfer: given }})); }})()"
    );
    stage.browser.tells(&dropped);
    stage
        .browser
        .reads("Bundle, takes the place of the one here");
    stage.browser.reads("It is not UTF-8 text");
    stage.browser.reads("2 files cannot be imported.");
    stage.browser.reads("colour is not a field of a bundle");
    assert_eq!(stage.browser.wrong(), [""; 0]);
    let entry = |name: &str| {
        format!(
            "[...document.querySelectorAll('.page .entry')].find((el) => el.querySelector('b').innerText === '{name}')"
        )
    };
    for name in ["odd", "bytes"] {
        assert_eq!(
            stage
                .browser
                .tells("sbx.named('Import the 3 files')?.disabled ?? sbx.named('Import the 2 files').disabled"),
            true
        );
        let out = format!("sbx.named('Leave it out', {})", entry(name));
        stage.browser.clicks(&out);
        stage.browser.until(&format!("!{}", entry(name)));
    }
    stage
        .browser
        .until("sbx.text('.page .diff').includes('nix:yq')");
    stage.browser.presses("Import it");
    // Where the one it replaces is kept has to be read, so it stays until it is closed.
    stage
        .browser
        .reads("the bundle `tools` that was here is kept at ");
    stage.browser.presses("Close");
    stage.browser.until("!document.querySelector('dialog')");
    assert_eq!(held(&stage, "bundles/tools.toml"), newer);
}

/// A session in the background, which is `sleep`, and what it is said to have printed. It ends with
/// the test, if not before.
fn asleep(data: &std::path::Path, project: PathBuf, text: &str) -> Spawned {
    let child = Spawned(Command::new("sleep").arg("120").spawn().expect("sleep"));
    let session = Session {
        project,
        pid: child.id(),
        start_ticks: read_start_ticks(child.id()).unwrap(),
        kind: Kind::Run,
        runtime: SessionRuntime::Project,
        detached: true,
    };
    Registry::at(data).register(&session).unwrap();
    let named = (session.pid, session.start_ticks);
    printed(data, &session.project, named, text);
    child
}

/// The log of the session a pid and a start time name, which ran in the background and printed
/// `text`.
fn printed(
    data: &std::path::Path,
    project: &std::path::Path,
    (pid, ticks): (u32, u64),
    text: &str,
) {
    let launched = sandbox::Launched {
        ticks,
        app: None,
        project: project.to_str().unwrap().to_string(),
    };
    let log = sandbox::detach_log_path(data, pid);
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    let header = sandbox::session_header(pid, 2, Some(&launched));
    std::fs::write(log, format!("{header}\n{text}")).unwrap();
}

/// The card of the session `pid` among the ones of the page.
fn card(pid: u32) -> String {
    format!("document.querySelector('.entry:has(a[href*=\"/{pid}/\"])')")
}

/// Open the card of the session `pid`, unless it is.
fn unfolds(browser: &mut Browser, pid: u32) {
    let card = card(pid);
    browser.goes("#/sessions");
    browser.until(&card);
    if browser.tells(&format!("{card}.open")) != true {
        browser.clicks(&format!("{card}.querySelector('summary')"));
        // What it is filled with moves the buttons under it.
        browser.tells("new Promise(requestAnimationFrame)");
        browser.settles();
    }
}

/// Press `name` in the card of the session `pid`.
fn within(browser: &mut Browser, pid: u32, name: &str) {
    let card = card(pid);
    unfolds(browser, pid);
    browser.clicks(&format!("sbx.named({name:?}, {card})"));
}

#[test]
fn what_a_session_does_and_prints_is_read_then_it_is_stopped() {
    let (mut machine, mut child) = (None, None);
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        let data = machine.data.path();
        child = Some(asleep(
            data,
            desk.project(),
            "\u{1b}[32mlistening\u{1b}[0m on 3000\n",
        ));
        data.into()
    }) else {
        return;
    };
    let (machine, mut child) = (machine.unwrap(), child.unwrap());
    let to = |verdict| {
        machine.log.push(
            false,
            "api.test",
            443,
            Some("GET"),
            Some(&format!("/{verdict:?}")),
            verdict,
            "no-rule",
            Proto::Https,
            HttpVer::H1,
            RpcKind::None,
            Plane::Agent,
        );
    };
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    to(LogVerdict::Deny);
    stage.browser.reads("/Deny");
    to(LogVerdict::Allow);
    stage.browser.reads("/Allow");
    stage.browser.clicks("sbx.field('Refused or asked only')");
    stage.browser.until(
        "!sbx.text('.journal').includes('/Allow') && sbx.text('.journal').includes('/Deny')",
    );

    // It is given a rule it did not wait for, and says it holds it.
    let own = card(std::process::id());
    unfolds(&mut stage.browser, std::process::id());
    stage.browser.picks("What the rule does", "deny");
    stage.browser.fills("Rule", "*");
    stage.browser.presses("Give it this rule");
    stage
        .browser
        .until(&format!("{own}.querySelector('.notice.bad, .bad')"));
    stage.browser.fills("Rule", "ads.example.com");
    stage.browser.press("Enter");
    stage.browser.until(&format!(
        "{own}.querySelector('.given:not(.flows)')?.innerText.replace(/\\s+/g, ' ').includes('Refuses https://ads.example.com')"
    ));
    // The next one is typed at once.
    stage
        .browser
        .until("sbx.field('Rule').value === '' && document.activeElement === sbx.field('Rule')");
    // For a time, it says how much of it is left. What is left out of the log has none to choose.
    stage.browser.picks("What the rule does", "mute");
    assert_eq!(
        stage
            .browser
            .tells("sbx.field('How long it decides') ?? 'none'"),
        "none"
    );
    stage.browser.picks("What the rule does", "allow");
    stage.browser.picks("How long it decides", "600");
    stage.browser.fills("Rule", "for.example.com");
    stage.browser.press("Enter");
    stage.browser.reads("It decides for 10 minutes");
    stage.browser.until(&format!(
        "/Allows https:\\/\\/for\\.example\\.com \\d+ min left/.test({own}.querySelector('.given:not(.flows)')?.innerText.replace(/\\s+/g, ' '))"
    ));
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // Each of them is taken back from its own button, and the next one is at hand.
    let given = format!(
        "[...{own}.querySelectorAll('.given:not(.flows) code')].map((el) => el.innerText).join()"
    );
    assert_eq!(
        stage.browser.tells(&given),
        "https://for.example.com,https://ads.example.com"
    );
    stage.browser.presses("Take back https://ads.example.com");
    stage.browser.reads("It decides nothing any more");
    stage
        .browser
        .until(&format!("{given} === 'https://for.example.com'"));
    stage.browser.until(
        "document.activeElement?.getAttribute('aria-label') === 'Take back https://for.example.com'",
    );
    stage.browser.press("Enter");
    stage.browser.until(&format!(
        "{own}.innerText.includes('An answer given for the session shows here')"
    ));
    stage
        .browser
        .until("document.activeElement === sbx.field('Rule')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // One that filters nothing is offered no rule to give it.
    let bare = card(child.id());
    unfolds(&mut stage.browser, child.id());
    stage.browser.until(&format!(
        "{bare}.innerText.includes('there is no rule to give it') \
         && {bare}.innerText.includes('sbx does not filter its network')"
    ));

    within(&mut stage.browser, child.id(), "Read what it prints");
    stage.browser.reads("listening on 3000");

    within(&mut stage.browser, child.id(), "Stop it");
    stage.browser.agrees("Stop it");
    assert!(!child.wait().unwrap().success());
    stage.browser.until(&format!("!{}", card(child.id())));

    // What it printed is still read, and the page leads to what has the next ones keep a record.
    stage
        .browser
        .clicks("document.querySelector('.ended a[href$=\"/output\"]')");
    stage.browser.reads("listening on 3000");
    stage.browser.presses("Activity");
    stage.browser.presses("the setting for it");
    stage
        .browser
        .until("document.getElementById('s-observe.record')?.checkVisibility()");
}

/// A session opens on what its command runs, and what sbx runs around it is counted and shown when
/// asked for.
#[test]
fn what_sbx_runs_around_a_command_is_folded_under_it() {
    let mut launched = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = desk.data_dir();
        std::fs::create_dir_all(&data).unwrap();
        launched = Some(Launched::under(&data, &desk.project()));
        data
    }) else {
        return;
    };
    let pid = launched.as_ref().unwrap().0.id();
    unfolds(&mut stage.browser, pid);
    let shown = format!(
        "[...{}.querySelectorAll('.tree')].filter(sbx.shown).map((tree) => tree.innerText).join('/')",
        card(pid)
    );
    // The program stands where a tree begins, whatever is above it.
    stage
        .browser
        .until(&format!("/^\\d+ {{2}}sleep 121/m.test({shown})"));
    let programs = stage.browser.tells(&shown);
    assert!(
        !programs.as_str().unwrap().contains("__net-tap"),
        "{programs}"
    );
    stage
        .browser
        .clicks(&format!("{}.querySelector('.more > summary')", card(pid)));
    stage.browser.until(&format!(
        "{shown}.includes('  sh __net-tap') && {0}.innerText.includes('With the 2 processes of sbx around') \
         && {0}.querySelectorAll('.tree .own').length === 2",
        card(pid)
    ));
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

#[test]
fn the_processes_that_are_not_listed_are_counted() {
    let mut launched = None;
    let Some(mut stage) = Stage::on(|desk| {
        let data = desk.data_dir();
        std::fs::create_dir_all(&data).unwrap();
        launched = Some(Launched::crowded(&data, &desk.project()));
        data
    }) else {
        return;
    };
    let pid = launched.as_ref().unwrap().0.id();
    unfolds(&mut stage.browser, pid);
    stage.browser.until(&format!(
        "{}.innerText.includes('1 more process not listed.')",
        card(pid)
    ));
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The card of a session follows it by itself while it is unfolded, and leaves alone what the person
/// types and unfolds in it.
#[test]
fn an_unfolded_session_is_followed_under_what_the_person_does() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().to_path_buf()
    }) else {
        return;
    };
    let flows = &machine.as_ref().unwrap().flows;
    let pid = std::process::id();
    unfolds(&mut stage.browser, pid);
    let card = card(pid);
    stage.browser.until(&format!(
        "{card}.innerText.includes('None. A short request is over')"
    ));
    stage.browser.fills("Rule", "api.te");
    let around = format!("{card}.querySelector('.more > summary')");
    stage.browser.clicks(&around);

    flows.open(1, "db.internal", 5432, Proto::Tcp);
    flows.count(1, 2048, 5);
    let open = format!("{card}.querySelector('.flows').innerText");
    stage.browser.until(&format!(
        "/^db\\.internal:5432\\s+TCP, for \\d+ s: 2\\.0 KiB sent, 5 B received$/.test({open})"
    ));
    // The row stays the same one, with what is selected in it.
    stage.browser.tells(&format!(
        "getSelection().selectAllChildren({card}.querySelector('.flows code'))"
    ));
    flows.count(1, 4096, 5);
    stage
        .browser
        .until(&format!("{open}.includes('4.0 KiB sent')"));
    assert_eq!(
        stage.browser.tells("getSelection().toString()"),
        "db.internal:5432"
    );
    assert_eq!(
        stage.browser.tells(&format!(
            "[sbx.field('Rule').value, {card}.querySelector('.more').open, document.activeElement === {around}].join()"
        )),
        "api.te,true,true"
    );
    flows.close(1);
    stage.browser.until(&format!(
        "{open} === '' && {card}.innerText.includes('None. A short request is over')"
    ));

    // Nothing more is asked of it once it is folded.
    let asked =
        "performance.getEntriesByType('resource').filter((e) => e.name.endsWith('/inside')).length";
    let past = |browser: &mut Browser| {
        browser.tells(&format!(
            "new Promise((done) => setTimeout(() => done({asked}), 1500))"
        ))
    };
    let before = stage.browser.tells(asked);
    stage.browser.until(&format!("{asked} > {before}"));
    stage
        .browser
        .clicks(&format!("{card}.querySelector('summary')"));
    let folded = past(&mut stage.browser);
    assert_eq!(past(&mut stage.browser), folded);
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A session that stops answering says nothing of what it holds, which is told as such, and what was
/// being typed for it is still there once it answers again.
#[test]
fn a_session_that_stops_answering_loses_nothing_that_was_typed() {
    let silent = Arc::new(AtomicBool::new(false));
    let hushed = silent.clone();
    let mut data = None;
    let Some(mut stage) = Stage::on(|desk| {
        let dir = data.insert(TmpDir::new()).path().to_path_buf();
        let session = registered(&dir, &desk.project());
        let socket = bound(&sandbox::control::control_socket(&dir, session.pid));
        std::thread::spawn(move || {
            let mut left = Vec::new();
            for asked in socket.incoming().map_while(Result::ok) {
                if hushed.load(Ordering::Relaxed) {
                    left.push(asked);
                    continue;
                }
                let _ = BufReader::new(&asked).read_line(&mut String::new());
                let _ = (&asked).write_all(b"ok\n");
            }
        });
        dir
    }) else {
        return;
    };
    let pid = std::process::id();
    unfolds(&mut stage.browser, pid);
    let says = |words: &str| format!("{}.innerText.includes({words:?})", card(pid));
    stage
        .browser
        .until(&says("None. A short request is over before it shows here"));
    stage.browser.fills("Rule", "api.te");
    silent.store(true, Ordering::Relaxed);
    stage
        .browser
        .until(&says("The session did not say them (no answer in time)."));
    assert_eq!(stage.browser.tells("sbx.field('Rule').value"), "api.te");
    silent.store(false, Ordering::Relaxed);
    stage
        .browser
        .until(&says("None. A short request is over before it shows here"));
    assert_eq!(stage.browser.tells("sbx.field('Rule').value"), "api.te");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A task of a session is run with what is typed for it, followed until it is over, and stopped.
#[test]
fn a_task_of_a_session_is_run_followed_and_stopped_from_the_page() {
    let (mut machine, mut plane, mut other) = (None, None, None);
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        // It waits for the file named as its table, then says what it was given.
        let cage = format!(
            "table=${{@: -1}}\nuntil [ -e {}/\"${{table%%$'\\n'*}}\" ]; do sleep 0.05; done\n\
             printf '%s=%s;' \"${{@: -2}}\"\n[ \"$table\" = users ] || {{ echo broken >&2; ends 3; }}",
            desk.project().display()
        );
        let mut quiet = task("quiet");
        quiet.params = Vec::new();
        plane = offers(machine, vec![task("dump"), quiet], &cage);
        let data = machine.data.path();
        let child = asleep(data, desk.project(), "");
        let its = plane_at(data, child.id(), vec![task("lint")], None);
        other = Some((child, its));
        data.into()
    }) else {
        return;
    };
    let Some(_plane) = plane else { return };
    let (mut child, _its) = other.unwrap();
    let browser = &mut stage.browser;
    let entry = |of: &str| {
        format!(
            "[...document.querySelectorAll('.tasks .entry')].find((e) => e.querySelector('summary').innerText.includes({of:?}))"
        )
    };
    // The runs are listed from the latest, and numbered on from those of every session this process
    // stood for. One number is drawn here, so that none of them is ever the first.
    sandbox::task::next_invocation();
    let numbers =
        "[...document.querySelectorAll('.tasks .no')].map((n) => Number(n.textContent.slice(1)))";
    let latest = |browser: &mut Browser, nth: usize| {
        browser.until(&format!("{numbers}.length === {nth}"));
        let no = browser.tells(&format!("{numbers}[0]"));
        format!(
            "[...document.querySelectorAll('.tasks .entry')].find((e) => e.querySelector('.no')?.textContent === '#{no}')"
        )
    };
    within(browser, std::process::id(), "Run its tasks");
    browser.until("sbx.text('.tasks').includes('None yet.')");
    browser.until(&format!("Boolean({})", entry("What dump does")));
    browser.clicks(&format!(
        "{}.querySelector('summary')",
        entry("What dump does")
    ));
    browser.until("sbx.text('.tasks .facts').includes('dump {depth} {table}')");
    assert_eq!(browser.wrong(), Vec::<String>::new());

    // What the session refuses is said beside the form, which keeps what is in it. The field left
    // as it was is not sent: the task takes its default by itself.
    // What a run left is told as that of one whose own programs were refused, more of them than it
    // names once `more` is set.
    browser.tells(
        "{ const was = fetch; window.sent = []; window.more = false; window.fetch = async (at, asked) => {
             if (at.endsWith('invoke')) sent.push(JSON.parse(asked.body));
             const said = await was(at, asked);
             if (!at.endsWith('result')) return said;
             const refused = [{ caller: '/bin/psql', target: '/bin/sh' }, { caller: null, target: '/bin/base64' }];
             const left = { ...(await said.json()), refused, refused_more: more };
             return new Response(JSON.stringify(left), { status: said.status, headers: said.headers });
           }; true }",
    );
    let kept =
        |run: &str| format!("{run}.querySelector('.notice')?.innerText.replace(/\\s+/g, ' ')");
    let named = "It was kept from starting: /bin/sh, asked for by /bin/psql /bin/base64";
    browser.fills("table", "USERS");
    browser.press("Enter");
    browser.until(
        "sbx.text('.tasks form .notice.bad').includes('does not match its declared pattern')",
    );
    let refused = latest(browser, 1);
    browser.until(&format!("{refused}?.innerText.includes('Refused')"));
    assert_eq!(
        browser.tells("sent.map(({ params, env }) => ({ params, env }))"),
        serde_json::json!([{ "params": { "table": "USERS" }, "env": {} }])
    );

    browser.fills("table", "users");
    browser.picks("depth", "0");
    browser.press("Enter");
    let first = latest(browser, 2);
    browser.until(&format!(
        "{first}?.open && {first}.innerText.includes('Running for')"
    ));
    std::fs::write(stage.desk.project().join("users"), "").unwrap();
    browser.until(&format!(
        "{first}.querySelector('.journal')?.innerText.includes('all=users;')"
    ));
    assert_eq!(
        browser.tells(&format!("{first}.innerText.includes('Done in')")),
        true
    );
    assert_eq!(browser.wrong(), Vec::<String>::new());

    assert_eq!(browser.tells(&kept(&first)), named);
    browser.tells("window.more = true");

    // The field holds lines, and a run that failed says so.
    browser.clicks("sbx.field('table')");
    browser.press("Shift+Enter");
    browser.types("roles");
    browser.press("Enter");
    let second = latest(browser, 3);
    browser.until(&format!("{second}?.innerText.includes('Failed with 3')"));
    browser.until(&format!(
        "{second}.innerText.includes('Its errors') && {second}.innerText.includes('broken')"
    ));
    assert_eq!(
        browser.tells(&kept(&second)),
        format!("{named} And others, past the first 2.")
    );

    // One that would wait for ever is stopped where it is.
    browser.fills("table", "nowhere");
    browser.press("Enter");
    let third = latest(browser, 4);
    browser.until(&format!("{third}?.innerText.includes('Running for')"));
    browser.clicks(&format!("sbx.named('Stop it', {third})"));
    browser.agrees("Stop it");
    browser.until(&format!("{third}.innerText.includes('Stopped after')"));
    assert_eq!(
        browser.tells(&format!(
            "((all) => all.every((no, i) => !i || no < all[i - 1]))({numbers})"
        )),
        true,
        "from the latest"
    );
    assert_eq!(browser.wrong(), Vec::<String>::new());

    // A session that offers one task has it open, until it ends.
    within(browser, child.id(), "Run its tasks");
    browser.until("sbx.named('Run it') && sbx.text('.tasks').includes('What lint does')");
    child.kill().unwrap();
    child.wait().unwrap();
    browser.until("sbx.text('.tasks .notice').includes('This session has ended.')");
    assert_eq!(
        browser.tells("document.querySelector('.tasks form')"),
        Json::Null
    );
}

/// The files a session writes, those that run later first, while it runs and once it has ended.
#[test]
fn what_a_session_wrote_is_listed_with_what_runs_later_first() {
    let (mut machine, mut child) = (None, None);
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        let data = machine.data.path();
        let one = child.insert(asleep(data, desk.project(), ""));
        let was = Was {
            project: &desk.project(),
            app: Some("agent"),
            pid: one.id(),
            ticks: read_start_ticks(one.id()).unwrap(),
        };
        let left = FsRing::new(4).with_record(Some(was.record(fs_control_dir(data))));
        left.push(FsKind::Write, ".envrc");
        left.push(FsKind::Write, "notes.md");
        let other = Was {
            pid: 4321,
            ticks: 1,
            ..was
        };
        other.execs(data).push(1, "git status");
        data.into()
    }) else {
        return;
    };
    let (machine, mut child) = (machine.unwrap(), child.unwrap());
    let listed = |of: &str| {
        format!(
            "[...document.querySelectorAll('.files[aria-label={of:?}] tbody th code')].map((cell) => cell.innerText).join()"
        )
    };
    // One that tells nothing of its files says what it takes.
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.presses("Files written");
    stage
        .browser
        .reads("This session does not record the files it writes.");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    let ring = writes(machine.data.path(), std::process::id());
    stage
        .browser
        .reads("Nothing yet. A file shows here once it is written.");
    for (kind, path) in [
        (FsKind::Create, "src"),
        (FsKind::Write, "src/cart.rs"),
        (FsKind::Write, "web/package.json"),
    ] {
        ring.push(kind, path);
    }
    let first = listed("Read these first");
    let others = listed("The files");
    stage
        .browser
        .until(&format!("{first} === 'web/package.json'"));
    // A folder is told by the files in it.
    assert_eq!(stage.browser.tells(&others), "src/cart.rs");
    stage
        .browser
        .reads("Run by your next install or run with npm, pnpm or yarn");
    // A file that took the place of a folder is a file, whatever was written in the folder; and a
    // folder with nothing in it is none.
    std::fs::write(stage.desk.project().join("Makefile"), "").unwrap();
    std::fs::create_dir(stage.desk.project().join("empty")).unwrap();
    for (kind, path) in [
        (FsKind::Write, "Makefile/x"),
        (FsKind::Remove, "Makefile/x"),
        (FsKind::Create, "empty"),
        (FsKind::Create, "Makefile"),
    ] {
        ring.push(kind, path);
    }
    stage
        .browser
        .until(&format!("{first} === 'Makefile,web/package.json'"));
    assert_eq!(stage.browser.tells(&others), "src/cart.rs");
    ring.push(FsKind::Remove, "Makefile");
    stage
        .browser
        .until(&format!("{first} === 'web/package.json'"));
    for path in [
        ".github/workflows/release.yml",
        "src/old.rs",
        "src/total.rs",
    ] {
        ring.push(FsKind::Write, path);
    }
    ring.push(FsKind::Remove, "src/old.rs");
    stage.browser.until(&format!(
        "{first} === '.github/workflows/release.yml,web/package.json'"
    ));
    stage
        .browser
        .until(&format!("{others} === 'src/cart.rs,src/total.rs'"));
    stage.browser.reads("2 files are no longer there");
    stage
        .browser
        .clicks("sbx.named('What this list does not tell')");
    stage.browser.reads("node_modules");
    // What is unfolded, selected or under the keyboard stays so when another file comes.
    let selected = "getSelection().toString()";
    stage.browser.tells(
        "getSelection().selectAllChildren(document.querySelector('.files code')); \
         [...document.querySelectorAll('.more summary')].at(-1).focus()",
    );
    assert_eq!(
        stage.browser.tells(selected),
        ".github/workflows/release.yml"
    );
    ring.push(FsKind::Write, "README.md");
    ring.gap("the watch stopped, `why`");
    stage
        .browser
        .until(&format!("{others}.startsWith('README.md')"));
    stage.browser.reads("Not everything was seen:");
    stage.browser.reads("the watch stopped, why");
    stage.browser.reads("node_modules");
    assert_eq!(
        stage.browser.tells(selected),
        ".github/workflows/release.yml"
    );
    assert_eq!(
        stage.browser.tells("document.activeElement.innerText"),
        "What this list does not tell"
    );
    for (width, dark) in [(1280, false), (375, true)] {
        stage.browser.sized(width, 820, dark);
        assert_eq!(stage.browser.wrong(), Vec::<String>::new(), "at {width}");
    }
    stage.browser.sized(1280, 820, false);
    stage.browser.fills("Find a file", "TOTAL");
    stage.browser.until(&format!("{others} === 'src/total.rs'"));
    assert_eq!(stage.browser.tells(&first), "");
    stage.browser.reads("1 of 7 files");
    stage.browser.fills("Find a file", "nowhere");
    stage.browser.reads("No file matches.");

    // Changes the session let go of before the page read them are told.
    stage.browser.goes("#/sessions");
    for n in 0..3 {
        ring.push(FsKind::Write, &format!("f{n}"));
    }
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("Not everything was seen:");
    stage.browser.presses("Files written");
    stage
        .browser
        .reads("went by before this page could read them: a file may be missing here.");

    // One that ends leaves what it recorded.
    let its = writes(machine.data.path(), child.id());
    its.push(FsKind::Write, "seen.md");
    within(&mut stage.browser, child.id(), "Follow what it does");
    stage.browser.presses("Files written");
    stage.browser.until(&format!("{others} === 'seen.md'"));
    std::fs::remove_file(fs_control_socket(machine.data.path(), child.id())).unwrap();
    stage
        .browser
        .reads("The session does not tell what it writes any more");
    child.kill().unwrap();
    child.wait().unwrap();
    stage.browser.presses("Read all it wrote");
    stage.browser.reads("This is what it left on disk.");
    stage.browser.until(&format!("{first} === '.envrc'"));
    assert_eq!(stage.browser.tells(&others), "notes.md");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // Another one kept a record of its programs alone.
    stage.browser.goes("#/activity/4321/1/files");
    stage
        .browser
        .reads("This session did not record the files it wrote.");
    assert_eq!(
        stage
            .browser
            .tells("sbx.text('.page').includes('No file it wrote is recorded.')"),
        false
    );
}

/// The page holds what several answers named, so it keeps to the number each one keeps to.
#[test]
fn the_files_that_run_later_are_held_to_the_same_number() {
    let mut machine = None;
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        machine.data.path().into()
    }) else {
        return;
    };
    let machine = machine.unwrap();
    let ring = writes(machine.data.path(), std::process::id());
    // Three files are the most, in place of thousands.
    stage.browser.tells(
        "(() => { const real = fetch; globalThis.fetch = async (address, ...rest) => { \
         const answer = await real(address, ...rest); \
         return address.endsWith('/written') && answer.ok \
         ? new Response(JSON.stringify({ ...await answer.json(), most: 3 })) : answer; }; })()",
    );
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.presses("Files written");
    stage
        .browser
        .reads("Nothing yet. A file shows here once it is written.");
    let listed = "[...document.querySelectorAll('.files tbody th code')].map((cell) => cell.innerText).sort().join()";
    let mut first = true;
    for (path, held) in [
        ("notes.md", "notes.md"),
        ("a/Makefile", "a/Makefile,notes.md"),
        ("b/Makefile", "a/Makefile,b/Makefile,notes.md"),
        ("c/Makefile", "a/Makefile,b/Makefile,c/Makefile"),
        ("d/Makefile", "b/Makefile,c/Makefile,d/Makefile"),
        // One that does not run later leaves before them.
        ("last.md", "b/Makefile,c/Makefile,d/Makefile"),
        ("e/Makefile", "c/Makefile,d/Makefile,e/Makefile"),
    ] {
        ring.push(FsKind::Write, path);
        if std::mem::take(&mut first) {
            stage.browser.settles();
        }
        stage.browser.until(&format!("{listed} === {held:?}"));
    }
}

/// Narrowed to an app, to an address and to what was refused, then forgotten.
#[test]
fn where_the_project_connected_is_read_and_cleared_from_the_page() {
    let Some(mut stage) = Stage::open(|desk| {
        let count = |app, asked: &[(&str, StatKind)]| {
            counted(&desk.data_dir(), &desk.project(), app, asked);
        };
        count(None, &[("shell.test", StatKind::Allow)]);
        let both = [("api.test", StatKind::Allow), ("ads.test", StatKind::Deny)];
        count(Some("agent"), &both);
    }) else {
        return;
    };
    // When an address was first reached depends on when this is read.
    let rows = "[...document.querySelectorAll('.counts tbody tr')].map((row) => row.innerText.replace(/First reached.*/, '').trim().split(/\\s+/).join(' '))";
    let reads = |browser: &mut Browser, wanted: &[&str]| {
        let wanted = serde_json::json!(wanted).to_string();
        browser.until(&format!("JSON.stringify({rows}) === {wanted:?}"));
    };
    stage.browser.goes("#/connections");
    let whole = [
        "ads.test Check it 0 1 0",
        "api.test 1 0 0",
        "shell.test 1 0 0",
    ];
    reads(&mut stage.browser, &whole);
    stage.browser.reads("3 addresses, 3 requests in all.");
    // Only what was refused stands out, and a zero is no refusal.
    let stands_out = "[...document.querySelectorAll('.counts td')].filter((cell) => getComputedStyle(cell).fontWeight > 500).map((cell) => cell.parentElement.firstChild.firstChild.data)";
    assert_eq!(
        stage.browser.tells(stands_out),
        serde_json::json!(["ads.test"])
    );
    stage.browser.picks("Whose connections", "agent");
    reads(&mut stage.browser, &whole[..2]);
    stage.browser.clicks("sbx.field('Refused or stopped only')");
    reads(&mut stage.browser, &whole[..1]);
    // An address that was refused leads to what the rules say of it today.
    stage.browser.presses("Check it: ads.test");
    stage
        .browser
        .until("sbx.field('Address')?.value === 'https://ads.test'");
    stage.browser.goes("#/connections");
    reads(&mut stage.browser, &whole);
    stage.browser.picks("Whose connections", "agent");
    reads(&mut stage.browser, &whole[..2]);
    stage.browser.fills("Find an address", "API");
    reads(&mut stage.browser, &whole[1..2]);

    stage.browser.presses("Clear the counters");
    stage.browser.agrees("Clear them");
    stage.browser.reads("Nothing is counted for agent.");
    let chosen = stage.browser.tells("sbx.field('Whose connections').value");
    assert_eq!(chosen, "agent");
    stage.browser.picks("Whose connections", "");
    stage.browser.fills("Find an address", "");
    reads(&mut stage.browser, &whole[2..]);
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // Nothing left says how a session comes to be counted, and leads to the setting.
    stage.browser.presses("Clear the counters");
    stage.browser.agrees("Clear them");
    stage
        .browser
        .reads("Nothing is counted for this project yet.");
    stage.browser.presses("the count is turned off");
    stage
        .browser
        .until("document.getElementById('s-network.stats')?.checkVisibility()");
}

/// A total that lacks a file is not given as whole, nor the counters as cleared.
#[test]
fn a_file_of_counters_that_cannot_be_read_is_named() {
    let Some(mut stage) = Stage::open(|desk| {
        let asked = [("shell.test", StatKind::Allow)];
        counted(&desk.data_dir(), &desk.project(), None, &asked);
        std::fs::create_dir(desk.data_dir().join("egress/stats-1-1-1")).unwrap();
    }) else {
        return;
    };
    let named = "document.querySelector('.missed')?.innerText.includes('stats-1-1-1')";
    stage.browser.goes("#/connections");
    stage.browser.reads("1 address, 1 request in all.");
    stage.browser.until(named);
    stage.browser.presses("Clear the counters");
    stage.browser.agrees("Clear them");
    stage.browser.reads("These files could not be cleared");
    stage
        .browser
        .until("document.querySelector('dialog li')?.innerText.includes('stats-1-1-1')");
    stage.browser.presses("Close");
    stage
        .browser
        .reads("Nothing is counted for this project yet.");
    stage.browser.until(named);
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// The total is every request, whatever the number of addresses.
#[test]
fn the_connections_past_those_listed_are_in_the_total() {
    let Some(mut stage) = Stage::open(|desk| {
        let names: Vec<String> = (0..300).map(|n| format!("h{n}.test")).collect();
        let asked: Vec<_> = names.iter().map(|name| (&**name, StatKind::Deny)).collect();
        counted(&desk.data_dir(), &desk.project(), None, &asked);
    }) else {
        return;
    };
    stage.browser.goes("#/connections");
    stage.browser.reads("Other addresses");
    stage.browser.reads(", 300 requests in all.");
    stage.browser.reads("1 name was looked up beside them");
    stage.browser.fills("Find an address", "h299");
    stage
        .browser
        .until("!sbx.text('.page').includes('Other addresses')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
}

/// A session that ended leaves the list of the ones that run, and is read from what it left.
#[test]
fn a_session_that_ended_is_found_again_and_read_whole() {
    let (mut machine, mut child) = (None, None);
    let Some(mut stage) = Stage::on(|desk| {
        let machine = machine.insert(Machine::on(&desk.project()));
        let (project, data) = (desk.project(), machine.data.path());
        let was = |pid, ticks| Was {
            project: &project,
            app: Some("agent"),
            pid,
            ticks,
        };
        // One that ran in the background and recorded nothing.
        printed(
            data,
            &project,
            (4321, 1),
            "\u{1b}[1mbuilt\u{1b}[0m in 3 s\n",
        );
        let gone = was(std::process::id(), 1);
        let did = gone.execs(data);
        did.push(1, "git status");
        did.push_verdict(1, "", "/usr/bin/curl", "deny");
        did.push_verdict(1, "", "/usr/bin/jq", "allow");
        let unread = record_path(&fs_control_dir(data), gone.pid, gone.ticks);
        std::fs::create_dir_all(unread).unwrap();
        // The ones that run keep a record too.
        let child = child.insert(asleep(data, project.clone(), "all green\n"));
        let ticks = |pid| read_start_ticks(pid).unwrap();
        let brief = was(child.id(), ticks(child.id())).execs(data);
        brief.push(1, "npm test");
        let execs = was(std::process::id(), ticks(std::process::id())).execs(data);
        for command in ["cargo build", "cargo test"] {
            execs.push(1, command);
        }
        data.into()
    }) else {
        return;
    };
    let (machine, mut child) = (machine.unwrap(), child.unwrap());
    let asked = "performance.getEntriesByType('resource').filter((e) => e.name.endsWith('/journal')).length";
    let me = card(std::process::id());

    stage.browser.goes("#/sessions");
    stage.browser.reads("The ones of this project");
    assert_eq!(
        stage
            .browser
            .tells("document.querySelectorAll('.ended').length"),
        2
    );
    stage.browser.clicks("sbx.named('What it did')");
    stage.browser.reads("git status");
    stage.browser.reads("This is what it left on disk.");
    stage.browser.reads("Files: cannot read the session record");
    let title = stage.browser.tells("sbx.text('h1')");
    assert_eq!(title, "sbx-agent");
    // A line of it is asked about for the app it ran.
    stage.browser.presses("Why? /usr/bin/curl");
    stage.browser.reads("no app is named agent any more");
    stage.browser.presses("Close");
    // There is no session left to give a rule to.
    stage.browser.presses("Sort 1 refusal");
    stage.browser.reads("1 refusal no rule is offered for");
    stage.browser.reads("no app is named agent any more");
    stage.browser.reads("Lines are missing from the page");
    assert_eq!(
        stage.browser.tells(
            "[...document.querySelectorAll('dialog button')].map((el) => el.innerText).join()"
        ),
        "Close"
    );
    stage.browser.presses("Close");
    stage
        .browser
        .clicks("document.querySelector('.journal [aria-label=\"Deny /usr/bin/jq\"]')");
    stage
        .browser
        .reads("No rule is offered for later launches: no app is named agent any more.");
    assert_eq!(
        stage.browser.tells(
            "[...document.querySelectorAll('dialog button')].map((el) => el.innerText).join()"
        ),
        "Close"
    );
    stage.browser.presses("Close");
    let before = stage.browser.tells(asked);
    stage
        .browser
        .tells("new Promise((then) => setTimeout(then, 1500))");
    assert_eq!(stage.browser.tells(asked), before, "it is asked for once");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // One that ends goes from the list of those that run to the other one.
    stage.browser.goes("#/sessions");
    let running = card(child.id());
    stage.browser.until(&running);
    child.kill().unwrap();
    child.wait().unwrap();
    let ended = format!(
        "document.querySelector('.ended a[href*=\"/{}/\"]')",
        child.id()
    );
    stage.browser.until(&format!("!{running} && {ended}"));
    stage.browser.clicks(&ended);
    stage.browser.reads("npm test");
    // It left both, and each of the two pages leads to the other.
    stage.browser.presses("Output");
    stage.browser.reads("all green");
    stage.browser.reads("This session has ended.");
    stage.browser.presses("Activity");
    stage.browser.reads("npm test");

    // One left what it printed alone, and one what it did alone.
    stage.browser.goes("#/sessions");
    let only = |pid: u32| {
        format!(
            "[...document.querySelectorAll('.ended')].find((row) => row.querySelector('a[href*=\"/{pid}/\"]'))?.innerText"
        )
    };
    stage
        .browser
        .until(&format!("!{}.includes('What it did')", only(4321)));
    stage.browser.until(&format!(
        "!{}.includes('What it printed')",
        only(std::process::id())
    ));
    stage
        .browser
        .clicks("document.querySelector('.ended a[href*=\"/4321/\"]')");
    stage.browser.reads("built in 3 s");
    stage.browser.presses("Activity");
    stage
        .browser
        .reads("This project has no record of what it did.");
    stage
        .browser
        .goes(&format!("#/activity/{}/1/output", std::process::id()));
    stage
        .browser
        .reads("What it printed is not on this machine any more.");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());

    // One that ends while it is read has lines here already: the whole of it takes their place.
    machine.execs.push(1, "cargo build");
    within(
        &mut stage.browser,
        std::process::id(),
        "Follow what it does",
    );
    stage.browser.reads("cargo build");
    let registry = machine.data.path().join("sessions");
    std::fs::remove_dir_all(registry).unwrap();
    stage
        .browser
        .reads("What it did just before may be missing here.");
    stage.browser.presses("Read all it did");
    stage.browser.reads("cargo test");
    let twice = "sbx.text('.journal').split('cargo build').length - 1";
    assert_eq!(stage.browser.tells(twice), 1);
    stage.browser.goes("#/sessions");
    stage.browser.until(&format!("!{me}"));
}

/// One entry of the home of an app goes once it was looked at, and the app with all of its homes from
/// either of its two places.
#[test]
fn what_an_app_keeps_goes_from_the_page() {
    let script = r#"
app() { echo "{\"name\": \"$1\", \"profile\": $2, \"home_bytes\": 4096, \"home_locations\": \"global\", \"unreadable\": 0}"; }
case "$*" in
  "list --json") echo "{\"apps\": [$(app agent true), $(app old false), $(app spare true)], \"total_bytes\": 8192}" ;;
  "show agent --json") echo '{"homes": [{"location": "global", "entries": [{"rel": ".cache", "bytes": 2048, "unreadable": 0}]}],
    "pools": [{"project_id": "0123456789abcdef", "bytes": 512, "unreadable": 0, "tools": [{"token": "mise:nix:jq"}]},
      {"project_id": "fedcba9876543210", "bytes": 0, "unreadable": 0, "tools": []}]}' ;;
  "rm spare --purge") rm "$(cat apps)/spare.toml" ;;
  *) echo "asked: $*" ;;
esac"#;
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.project().join("app"), script).unwrap();
        let apps = desk.config_dir().join("apps");
        std::fs::write(desk.project().join("apps"), apps.display().to_string()).unwrap();
        for app in ["agent", "bare", "spare"] {
            desk.write_global(&format!("apps/{app}.toml"), "cmd = [\"agent\"]\n");
        }
        std::fs::create_dir_all(desk.data_dir().join("apps/agent/home/.cache")).unwrap();
    }) else {
        return;
    };
    let page = &mut stage.browser;
    let opens = |page: &mut Browser, app: &str| {
        page.goes("#/storage");
        page.clicks(&format!(
            "[...document.querySelectorAll('.page summary')].find((el) => el.querySelector('b').innerText === {app:?})"
        ));
    };
    page.goes("#/storage");
    page.presses("Measure what takes room");
    page.until("sbx.named('Measure again')");
    opens(page, "agent");
    page.presses("See what it holds");
    page.until("sbx.text('.answer').includes('mise:nix:jq')");
    // What a launch leaves empty is nothing it holds.
    assert_eq!(page.tells("sbx.text('.answer').includes('fedcba')"), false);
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.presses("Remove .cache…");
    page.reads("What would go");
    page.reads("asked: prune agent --drop .cache\n");
    page.presses("Remove it…");
    page.until("sbx.text('dialog h2') === 'Remove .cache from the home of agent?'");
    page.agrees("Remove it");
    page.reads("The cleaning has ended");
    page.reads("asked: prune agent --drop .cache --yes");
    page.presses("Done");

    // An app that is not in the list any more can still have a home.
    page.until("sbx.named('Measure again')");
    opens(page, "old");
    page.presses("Delete its home…");
    page.until("sbx.text('dialog h2') === 'Delete the home of old?'");
    page.agrees("Delete");
    page.reads("asked: rm old --purge");
    page.presses("Done");
    page.until("sbx.named('Measure again')");
    opens(page, "agent");
    page.presses("Delete the app and its home…");
    page.agrees("Delete");
    page.reads("asked: rm agent --purge");
    page.presses("Done");
    page.until("sbx.named('Measure again')");

    // The menu counts the apps that are left.
    assert_eq!(
        page.tells("sbx.text('.map a[href=\"#/apps\"] .count')"),
        "3"
    );
    opens(page, "spare");
    page.presses("Delete the app and its home…");
    page.agrees("Delete");
    page.reads("The cleaning has ended");
    page.presses("Done");
    page.until("sbx.named('Measure again')");
    assert_eq!(
        page.tells("sbx.text('.map a[href=\"#/apps\"] .count')"),
        "2"
    );

    // The home is offered with the file on the page of the app, when there is one.
    page.goes("#/edit/app/agent/");
    page.presses("Delete");
    page.until("document.querySelector('dialog input')");
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.agrees("Cancel");
    page.clicks("sbx.named('Delete')");
    page.clicks("document.querySelector('dialog input')");
    page.agrees("Delete");
    page.reads("asked: rm agent --purge");
    page.presses("Done");
    page.goes("#/edit/app/bare/");
    page.presses("Delete");
    page.until("document.querySelector('dialog h2')");
    assert_eq!(
        page.tells("document.querySelector('dialog input') === null"),
        true
    );
    page.agrees("Delete");
    page.reads("Deleted");
    let apps = stage.desk.config_dir().join("apps");
    assert!(apps.join("agent.toml").exists() && !apps.join("bare.toml").exists());
}

/// Looked at first, then done, with what it says on the page all along, and stopped when asked.
#[test]
fn an_upgrade_is_checked_run_and_stopped_from_the_page() {
    let script = "echo \"asked: $*\"; case \"$*\" in *--dry-run*) exit 0 ;; esac; sleep 60 & wait";
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.project().join("upgrade"), script).unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/upgrade");
    stage.browser.presses("Check what would move");
    stage.browser.reads("What an upgrade would move");
    stage.browser.reads("asked: all --dry-run");
    stage.browser.presses("Upgrade");
    stage
        .browser
        .until("sbx.text('h1') === 'Upgrading' && sbx.text('.journal').includes('asked: all')");
    assert_eq!(stage.browser.wrong(), Vec::<String>::new());
    // It is told of wherever the page is meanwhile.
    stage.browser.goes("#/");
    stage.browser.goes("#/upgrade");
    stage.browser.presses("Stop it");
    stage.browser.reads("Stopped before its end");
    stage.browser.presses("Done");
    stage.browser.until("sbx.named('Check what would move')");
}

/// What a page asked for may be answered once the person has gone to another, where they stay.
#[test]
fn an_answer_does_not_bring_back_a_page_that_was_left() {
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.project().join("upgrade"), "echo asked").unwrap();
    }) else {
        return;
    };
    stage.browser.goes("#/upgrade");
    holds_back(&mut stage.browser, "roll");
    stage.browser.presses("Check what would move");
    stays_elsewhere(&mut stage.browser);
}

/// A folder of a plugin that could not be read is not taken for one that is not there: the page
/// says that there may be others, and does not say that there is none.
#[test]
fn the_plugins_that_could_not_be_read_are_not_said_to_be_absent() {
    const SCRIPT: &str = r#"case "$*" in
  "list --json") echo "{\"resolvers\": [], \"brokers\": [], \"signers\": [], \"conflicts\": [], \"name_conflicts\": [], \"warnings\": [], \"all_read\": $(cat whole)}"; grep -q true whole ;;
  "store list --json") echo '{"stores": []}' ;;
esac"#;
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.project().join("plugins"), SCRIPT).unwrap();
        std::fs::write(desk.project().join("whole"), "false").unwrap();
    }) else {
        return;
    };
    let whole = stage.desk.project().join("whole");
    let page = &mut stage.browser;
    let (none, some) = (
        "No plugin is installed yet",
        "there may be plugins that are not shown",
    );
    page.goes("#/plugins");
    page.reads(some);
    page.until(&format!("!sbx.text('.page').includes({none:?})"));
    std::fs::write(whole, "true").unwrap();
    page.goes("#/");
    page.goes("#/plugins");
    page.reads(none);
    page.until(&format!("!sbx.text('.page').includes({some:?})"));
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// A resolver is asked for by its scheme written as one, since a signer or a broker may have the
/// same word for its name, and the page says why its program cannot run.
#[test]
fn a_resolver_is_asked_for_by_its_scheme() {
    const SCRIPT: &str = r#"about='"name": "store", "version": null, "description": null, "dir": "store", "healthy": false, "unhealthy_why": "its mode is 0775", "integrity": "unchanged", "origin": {"kind": "unknown"}'
case "$*" in
  "list --json") echo "{\"resolvers\": [{$about, \"scheme\": \"pass\"}], \"brokers\": [], \"signers\": [], \"conflicts\": [], \"name_conflicts\": [], \"warnings\": [], \"all_read\": true}" ;;
  "store list --json") echo '{"stores": []}' ;;
  "info pass:// --json") echo "{$about, \"grant\": {\"network\": false, \"programs\": [], \"allow_paths\": [], \"mask_paths\": [], \"allow_env\": [], \"allow_env_paths\": [], \"brokers\": [], \"state\": false}}" ;;
  *) echo "asked: $*" >&2; exit 2 ;;
esac"#;
    let Some(mut stage) =
        Stage::open(|desk| std::fs::write(desk.project().join("plugins"), SCRIPT).unwrap())
    else {
        return;
    };
    let page = &mut stage.browser;
    page.goes("#/plugins");
    page.clicks("document.querySelector('.page .entries summary')");
    page.reads("Its program cannot run as it is: its mode is 0775.");
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// A plugin a store lists is installed once the person has seen all it may reach, and not when they
/// turn it down. One of which that cannot be told can be installed all the same.
#[test]
fn a_plugin_is_installed_once_what_it_may_reach_was_shown() {
    const SCRIPT: &str = r#"lists() { echo "{\"name\": \"$1\", \"kind\": \"resolver\", \"scheme\": \"$1\", \"version\": \"1.0\", \"description\": null, \"state\": \"free\", \"why\": null, \"gains\": null, \"refused\": null, \"other_key\": false}"; }
case "$*" in
  "list --json") echo '{"resolvers": [], "brokers": [], "signers": [], "conflicts": [], "name_conflicts": [], "warnings": [], "all_read": true}' ;;
  "store list --json") echo "{\"stores\": [{\"name\": \"mine\", \"url\": \"https://example.org/x\", \"key\": \"00\", \"locked_rev\": 3, \"key_unconfirmed\": false, \"catalogue_readable\": true, \"plugins\": [$(lists kp), $(lists odd)]}]}" ;;
  "store info mine kp --json") echo 'one path has no place here' >&2
    echo '{"name": "kp", "version": "1.0", "description": "Reads a vault.", "grant": {"network": true, "programs": ["gpg"], "allow_paths": ["/vault"], "mask_paths": [], "allow_env": [], "allow_env_paths": [], "brokers": [], "state": false}}' ;;
  "store info "*) echo 'its files are not the ones it lists' >&2; exit 1 ;;
  *) echo "asked: $*" ;;
esac"#;
    let Some(mut stage) =
        Stage::open(|desk| std::fs::write(desk.project().join("plugins"), SCRIPT).unwrap())
    else {
        return;
    };
    let page = &mut stage.browser;
    let install = |page: &mut Browser, nth: usize| {
        page.goes("#/");
        page.goes("#/plugins");
        page.clicks(&format!(
            "[...document.querySelectorAll('.offers button')].filter((el) => el.textContent === 'Install…')[{nth}]"
        ));
        page.until("sbx.named('Install it')");
    };
    let says = |page: &mut Browser, text: &str| {
        page.until(&format!("sbx.text('dialog').includes({text:?})"));
    };
    install(page, 0);
    for text in [
        "Install kp?",
        "Reads a vault.",
        "one path has no place here",
        "The store mine, https://example.org/x",
        "What it may reach",
        "gpg",
        "/vault",
    ] {
        says(page, text);
    }
    let wrong = "cannot run";
    page.until(&format!("!sbx.text('dialog').includes({wrong:?})"));
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.agrees("Cancel");
    page.settles();
    assert_eq!(page.tells("sbx.text('h1')"), "Plugins");

    install(page, 1);
    says(page, "its files are not the ones it lists");
    page.agrees("Install it");
    page.reads("asked: store install mine odd");
    page.presses("Done");
    install(page, 0);
    page.agrees("Install it");
    page.reads("asked: store install mine kp");
}

/// A plugin whose files changed is offered the build its store lists, and the person is told that
/// what was changed in them is lost before anything runs: on its card, in the list of the store,
/// and where several are taken at once.
#[test]
fn a_plugin_whose_files_changed_is_put_back_once_that_is_agreed_to() {
    const SCRIPT: &str = r#"about() { echo "\"name\": \"$1\", \"version\": \"1.0\", \"description\": null, \"dir\": \"$1\", \"healthy\": true, \"integrity\": \"$2\", \"origin\": {\"kind\": \"store\", \"store\": \"mine\", \"url\": null}"; }
one() { echo "{$(about "$1" "$2"), \"scheme\": \"$1\"}"; }
lists() { echo "{\"name\": \"$1\", \"kind\": \"resolver\", \"scheme\": \"$1\", \"version\": \"$3\", \"description\": null, \"state\": \"$2\", \"why\": null, \"gains\": null, \"refused\": null, \"other_key\": ${4:-false}}"; }
case "$*" in
  "list --json") echo "{\"resolvers\": [$(one same unchanged), $(one edited modified), $(one odd unreadable), $(one moved modified), $(one next unchanged), $(one gone modified), $(one signed modified)], \"brokers\": [], \"signers\": [], \"conflicts\": [], \"name_conflicts\": [], \"warnings\": [], \"all_read\": true}" ;;
  "store list --json") echo "{\"stores\": [{\"name\": \"mine\", \"url\": \"https://example.org/x\", \"key\": \"00\", \"locked_rev\": 3, \"key_unconfirmed\": false, \"catalogue_readable\": true, \"plugins\": [$(lists same installed 1.0), $(lists edited installed 1.0), $(lists odd installed 1.0), $(lists moved other-build 2.0), $(lists next other-build 2.0), $(lists signed installed 1.0 true)]}]}" ;;
  "info "*) name=${2%%:*}; case $name in same|next) how=unchanged ;; odd) how=unreadable ;; *) how=modified ;; esac
    echo "{$(about "$name" "$how"), \"grant\": {\"network\": false, \"programs\": [], \"allow_paths\": [], \"mask_paths\": [], \"allow_env\": [], \"allow_env_paths\": [], \"brokers\": [], \"state\": false}}" ;;
  *) echo "asked: $*" ;;
esac"#;
    let Some(mut stage) =
        Stage::open(|desk| std::fs::write(desk.project().join("plugins"), SCRIPT).unwrap())
    else {
        return;
    };
    let page = &mut stage.browser;
    let card = |page: &mut Browser, name: &str| {
        page.goes("#/");
        page.goes("#/plugins");
        page.clicks(&format!(
            "[...document.querySelectorAll('.page .entries summary')].find((el) => el.querySelector('b').textContent === {name:?})"
        ));
        page.reads("What it may reach");
        page.settles();
    };
    let buttons = |page: &mut Browser| {
        let all = "[...document.querySelectorAll('.page .entry[open] .row.end')][0]";
        let told = page.tells(&format!(
            "[...{all}.querySelectorAll('button')].map((el) => el.textContent)"
        ));
        lines(&told).join(" | ")
    };
    let lost = "They are replaced, and what was changed in them is lost.";
    let by_hand = "remove it and install it again";
    for (name, offers) in [
        ("same", "Remove…"),
        ("edited", "Put its files back… | Remove…"),
        ("odd", "Put its files back… | Remove…"),
        ("moved", "Take v2.0… | Remove…"),
        ("next", "Take v2.0 | Remove…"),
        ("gone", "Remove…"),
        ("signed", "Put its files back… | Remove…"),
    ] {
        card(page, name);
        assert_eq!(buttons(page), offers, "{name}");
        let advised = page.tells(&format!("sbx.text('.page').includes({by_hand:?})"));
        assert_eq!(advised, name == "gone", "{name}");
    }
    let once = |page: &mut Browser, button: &str, says: &[&str], yes: &str, asked: &str| {
        page.presses(button);
        for text in says {
            page.until(&format!("sbx.text('dialog').includes({text:?})"));
        }
        page.agrees(yes);
        page.reads(asked);
        page.presses("Done");
    };
    card(page, "edited");
    let title = "Replace the files of edited?";
    let asked = "asked: upgrade edited";
    once(
        page,
        "Put its files back…",
        &[title, lost],
        "Put them back",
        asked,
    );
    card(page, "signed");
    let (title, key) = ("Take signed under another key?", "signed by another key");
    let asked = "asked: upgrade signed";
    once(
        page,
        "Put its files back…",
        &[title, key, lost],
        "Put them back",
        asked,
    );
    card(page, "moved");
    let title = "Replace the files of moved?";
    once(
        page,
        "Take v2.0…",
        &[title, lost],
        "Take it",
        "asked: upgrade moved",
    );
    page.goes("#/");
    page.goes("#/plugins");
    page.clicks("[...document.querySelectorAll('.offers button')].find((el) => el.textContent === 'Take v2.0…')");
    page.until(&format!("sbx.text('dialog').includes({lost:?})"));
    page.agrees("Cancel");
    let (all, one) = (
        "Take the version the store lists for all 2…",
        |name: &str| format!("The files of {name} were changed: they are replaced"),
    );
    page.presses(all);
    for name in ["edited", "odd", "moved"] {
        page.until(&format!("sbx.text('dialog').includes({:?})", one(name)));
    }
    page.until("sbx.text('dialog').includes('Change 4 plugins?')");
    for name in ["same", "next", "gone", "signed"] {
        page.until(&format!("!sbx.text('dialog').includes({:?})", one(name)));
    }
    page.agrees("Cancel");
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// The key of a store, and what a signature makes of a folder, are shown before anything is run: it
/// is run as it was shown, or not at all.
#[test]
fn what_a_store_is_known_by_is_shown_before_it_changes() {
    const OLD: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let script = format!(
        r#"case "$*" in
  "list --json") echo '{{"resolvers": [], "brokers": [], "signers": [], "conflicts": [], "name_conflicts": [], "builtin_schemes": [], "warnings": [], "all_read": true}}' ;;
  "store list --json") echo '{{"stores": [{{"name": "mine", "url": "https://example.org/x", "key": "{OLD}", "locked_rev": 3, "key_unconfirmed": false, "catalogue_readable": true, "plugins": []}}]}}' ;;
  *) echo "asked: $*" ;;
esac"#
    );
    let Some(mut stage) = Stage::open(|desk| {
        std::fs::write(desk.project().join("plugins"), script).unwrap();
        let store = desk.data_dir().join("work");
        std::fs::create_dir_all(store.join("plugins")).unwrap();
        std::fs::write(store.join("catalogue.toml"), "rev = 4\n").unwrap();
    }) else {
        return;
    };
    let store = stage.desk.data_dir().join("work");
    let project = stage.desk.project();
    let page = &mut stage.browser;
    let unfolds = |page: &mut Browser, name: &str| {
        page.goes("#/");
        page.goes("#/plugins");
        page.clicks(&format!(
            "[...document.querySelectorAll('.page summary')].find((el) => el.textContent === {name:?})"
        ));
    };
    unfolds(page, "Its author changed the key");
    page.fills("The new key", "@/etc/hostname");
    page.presses("Change the key…");
    page.reads("64 hexadecimal characters");
    let new = "AB".repeat(32);
    page.fills("The new key", &new);
    page.presses("Change the key…");
    page.until(&format!(
        "sbx.text('dialog').includes('It has: {OLD}') && sbx.text('dialog').includes('It would have: {}')",
        new.to_lowercase()
    ));
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.agrees("Cancel");
    page.until("!sbx.named('Change the key…').disabled");
    page.presses("Change the key…");
    page.agrees("Change the key");
    page.reads("The key is changed");
    page.reads(&format!(
        "asked: store rekey mine --key {} --yes",
        new.to_lowercase()
    ));
    page.presses("Done");

    let key = |at: &Path| at.join("k").display().to_string();
    let asks = |page: &mut Browser, key: &str, revision: &str| {
        unfolds(page, "Sign a store of your own");
        page.fills("Folder of the store", store.to_str().unwrap());
        page.fills("Key file", key);
        page.fills("Revision", revision);
        page.presses("Sign it…");
    };
    asks(page, "store.key", "");
    page.reads("the signing key is named by its full path");
    for revision in ["-1", "1.5", "x"] {
        asks(page, &key(&project), revision);
        page.reads("A revision is a whole number.");
    }
    for (at, revision, says) in [
        (&project, "", "It becomes revision 5."),
        (&project, "", "That file is in the folder of this project"),
        (&store, "7", "It becomes revision 7."),
        (&store, "7", "That file is in the folder itself"),
        (&store, "2", "The folder is at revision 4 already"),
    ] {
        asks(page, &key(at), revision);
        page.until(&format!("sbx.text('dialog').includes({says:?})"));
        assert_eq!(page.wrong(), Vec::<String>::new());
        page.agrees("Cancel");
    }
    // A key that has come since is not the one that was to be made.
    let kept = store.parent().unwrap().to_owned();
    asks(page, &key(&kept), "");
    page.until("sbx.text('dialog').includes('There is no key yet')");
    assert_eq!(
        page.tells("sbx.text('dialog').includes('That file')"),
        false
    );
    std::fs::write(kept.join("k"), "").unwrap();
    page.agrees("Sign it");
    page.reads("look again");
    page.presses("Sign it…");
    page.until("sbx.text('dialog').includes('It is signed with the key in')");
    page.agrees("Sign it");
    page.reads("The store is signed");
    page.reads(&format!(
        "asked: store publish {} --key {} --rev 5",
        store.display(),
        key(&kept)
    ));
}

/// A `sbx storage` that keeps its records as the real one does, with the folder the volume is on
/// written in its file. `$plain` is the plain directory.
const STORAGE: &str = r#"
plain=$(cat plain)
echo "asked: $*"
case "$1" in
  init) echo out > "$3" ;;
  migrate|use) echo "$plain-in-it" > "$3"; printf 'image = "%s"\n' "$3" > "$plain/storage.toml" ;;
  unuse) rm "$plain/storage.toml" ;;
  down) echo out > v.btrfs; rm -r "$plain-in-it" ;;
  up) [ ! -e stuck ] || { echo "no loop device"; exit 1; }; echo "$plain-in-it" > v.btrfs; mkdir "$plain-in-it" ;;
esac"#;

fn keeps_records(desk: &Desk) {
    std::fs::create_dir_all(desk.data_dir()).unwrap();
    std::fs::write(desk.project().join("storage"), STORAGE).unwrap();
    std::fs::write(
        desk.project().join("plain"),
        desk.data_dir().to_str().unwrap(),
    )
    .unwrap();
}

/// The strip every page has once the data is somewhere else, as it reads.
const STRIP: &str = "(document.querySelector('.strip:not([hidden])')?.innerText ?? '')";

#[test]
fn a_volume_is_created_and_the_data_moved_into_it_from_the_page() {
    let Some(mut stage) = Stage::open(|desk| {
        keeps_records(desk);
        std::fs::create_dir(desk.data_dir().join("store")).unwrap();
    }) else {
        return;
    };
    let image = stage.desk.project().join("v.btrfs").display().to_string();
    let plain = stage.desk.data_dir().display().to_string();
    let page = &mut stage.browser;
    page.goes("#/storage");
    page.fills("File", "v.btrfs");
    page.presses("Create it");
    page.reads("give the image's absolute path");
    page.fills("File", &image);
    page.fills("It can grow to", "20G");
    page.clicks(
        "[...document.querySelectorAll('.page summary')].find((el) => el.textContent === 'Less common')",
    );
    page.fills("Label", "mine");
    page.clicks("document.querySelector('.more input[type=checkbox]')");
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.presses("Create it");
    page.reads("The volume is created");
    page.reads(&format!(
        "asked: init --image {image} --size 20G --label mine --metadata-dup"
    ));

    // The folder holds data, which the volume would hide: it goes with it.
    page.presses("Have sbx use it…");
    page.until("sbx.text('dialog h2') === 'Move the data into the volume?'");
    page.until(&format!("sbx.text('dialog').includes({plain:?})"));
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.agrees("Move it");
    page.reads("The data is in the volume");
    page.reads(&format!("asked: migrate --image {image}"));

    // This console reads the former place, and says so wherever the person goes.
    page.until(&format!("{STRIP}.includes('run sbx web again')"));
    page.goes("#/sessions");
    page.until(&format!("{STRIP}.includes('run sbx web again')"));
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.sized(375, 820, false);
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.sized(1280, 820, false);
    page.goes("#/storage");
    page.presses("Done");
    page.reads("Nothing is lost");
    assert_eq!(
        page.tells("document.querySelectorAll('.page button').length"),
        0
    );
}

#[test]
fn an_empty_folder_gives_way_to_a_volume_that_exists() {
    let Some(mut stage) = Stage::open(|desk| {
        keeps_records(desk);
        std::fs::write(desk.project().join("unable"), "").unwrap();
    }) else {
        return;
    };
    let image = stage.desk.project().join("v.btrfs").display().to_string();
    let page = &mut stage.browser;
    page.goes("#/storage");
    // It can be tried all the same: the person may know more than what was looked at.
    page.reads("This machine cannot mount one: loop devices are unavailable (/dev/loop-control).");
    page.sized(375, 820, true);
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.sized(1280, 820, false);
    page.presses("One that exists");
    page.fills("File", &image);
    page.presses("Use it…");
    page.until("sbx.text('dialog h2') === 'Keep the data in the volume?'");
    page.agrees("Cancel");
    page.until("!sbx.named('Use it…').disabled");
    page.presses("Use it…");
    page.agrees("Use it");
    page.reads("sbx keeps its data in the volume");
    page.reads(&format!("asked: use --image {image}"));
}

/// A volume that takes no write is told at the top of the page of what it holds, the commands that
/// bring it back as such.
#[test]
fn a_volume_that_takes_no_write_is_told_on_the_storage_page() {
    let Some(mut stage) = Stage::open(keeps_records) else {
        return;
    };
    let page = &mut stage.browser;
    page.tells(
        "(() => { const real = fetch; globalThis.fetch = async (address, asked) => { \
         const answer = await real(address, asked); \
         if (!address.endsWith('/storage')) return answer; \
         const place = { ...await answer.json(), read_only: 'it takes no write: `sbx storage up`' }; \
         return new Response(JSON.stringify(place)); }; })()",
    );
    page.goes("#/storage");
    page.reads("it takes no write: sbx storage up");
    assert_eq!(
        page.tells("document.querySelector('.notice.bad code').innerText"),
        "sbx storage up"
    );
    assert_eq!(page.wrong(), Vec::<String>::new());
}

#[test]
fn a_volume_is_detached_mounted_again_and_left_from_the_page() {
    let Some(mut stage) = Stage::on(|desk| {
        keeps_records(desk);
        let (image, on) = (
            desk.project().join("v.btrfs"),
            format!("{}-in-it", desk.data_dir().display()),
        );
        std::fs::write(&image, &on).unwrap();
        crate::storage::write_pointer(&desk.data_dir(), &image).unwrap();
        std::fs::create_dir_all(&on).unwrap();
        on.into()
    }) else {
        return;
    };
    let project = stage.desk.project();
    let page = &mut stage.browser;
    page.goes("#/storage");
    page.presses("Detach the volume…");
    page.agrees("Detach it");
    page.reads("The volume is detached");
    page.reads("asked: down");
    page.until(&format!("{STRIP}.includes('not mounted')"));
    page.goes("#/sessions");
    page.clicks("document.querySelector('.strip a')");
    page.presses("Done");
    page.until("sbx.named('Mount the volume')");
    assert_eq!(page.wrong(), Vec::<String>::new());
    std::fs::write(project.join("stuck"), "").unwrap();
    page.presses("Mount the volume");
    page.reads("The volume was not mounted");
    page.reads("no loop device");
    std::fs::remove_file(project.join("stuck")).unwrap();
    page.presses("Back");
    page.presses("Mount the volume");
    page.reads("The volume is mounted");
    page.until(&format!("{STRIP} === ''"));
    page.presses("Done");

    // What was read before is read again, with nothing to start anew.
    page.presses("Go back to a plain folder…");
    page.until("sbx.text('dialog').includes('It holds nothing')");
    assert_eq!(page.wrong(), Vec::<String>::new());
    page.agrees("Go back");
    page.reads("sbx keeps its data in the plain folder");
    page.reads("asked: unuse");
    page.until(&format!("{STRIP}.includes('run sbx web again')"));
}

/// A page that is left while a test asks it something answers with an error, and the one that takes its
/// place is asked in turn.
#[test]
fn what_a_page_was_left_with_is_asked_of_the_next_one() {
    let Some(mut stage) = Stage::open(|_| {}) else {
        return;
    };
    stage.browser.until(
        "sessionStorage.again ? globalThis.sbx?.settled() : new Promise(() => { sessionStorage.again = 1; location.reload(); })",
    );
}

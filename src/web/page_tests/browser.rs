//! A browser a test drives: the Chrome of the machine, without a window, over the pipe it takes its
//! commands from.
//!
//! The pipe is private to the two processes, where a debugging port would answer any user of the
//! machine; and its end is the end of the browser, so a test that panics leaves none running.
//!
//! It is a module of the integration suite too (`tests/web.rs`), so it uses nothing of the crate.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

/// How long the browser is given for what a test waits for.
const PATIENCE: Duration = Duration::from_secs(30);

/// Set up in every page before its own script.
const CHECKS: &str = include_str!("checks.js");

/// The names a Chrome goes by, the first found on `PATH` being used.
const NAMES: [&str; 4] = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
];

/// What Chrome answers of a page that was left while it was asked something.
const LEFT: &str = "Inspected target navigated or closed";

/// The descriptors Chrome reads its commands from and answers on.
const COMMANDS: RawFd = 3;
const ANSWERS: RawFd = 4;

/// A running browser, and the one tab a test has in it.
pub(super) struct Browser {
    process: Child,
    /// Where its commands are written. Closing it ends the browser.
    commands: Option<std::io::PipeWriter>,
    said: Receiver<Json>,
    count: u64,
    /// The session of the one tab.
    tab: Option<String>,
}

/// The Chrome of this machine. A machine without one skips the tests that ask for it, unless
/// `SBX_REQUIRE_BROWSER` is set, which has them fail.
pub(super) fn installed() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut places = std::env::split_paths(&path).flat_map(|dir| NAMES.map(|name| dir.join(name)));
    let found = places.find(|place| place.is_file());
    let required = std::env::var_os("SBX_REQUIRE_BROWSER");
    assert!(
        found.is_some() || required.is_none_or(|v| v.is_empty() || v == "0"),
        "SBX_REQUIRE_BROWSER is set, and no Chrome is on PATH"
    );
    found
}

impl Browser {
    /// Start the Chrome at `exe`, on an empty page. What it keeps of a person, which is nobody here,
    /// goes in the folder `profile`. It is given the server of the page `link` to talk to, and
    /// nothing else.
    pub(super) fn start(exe: &Path, profile: &Path, link: &str) -> Self {
        let host = link.trim_start_matches("http://");
        let host = host
            .split([':', '/'])
            .next()
            .expect("a link names its host");
        let (reads, commands) = std::io::pipe().expect("a pipe");
        let (answers, writes) = std::io::pipe().expect("a pipe");
        let mut command = Command::new(exe);
        command
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-gpu",
                "--disable-sync",
                "--password-store=basic",
            ])
            .arg(format!(
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {host}"
            ))
            .arg(format!("--user-data-dir={}", profile.display()))
            .env("HOME", profile)
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let (from, to) = (reads.as_raw_fd(), writes.as_raw_fd());
        // SAFETY: `fcntl` and `dup2` are async-signal-safe, and are all the closure calls. Both ends
        // are moved out of the way first, since either may stand at the number of the other.
        unsafe {
            command.pre_exec(move || {
                let from = libc::fcntl(from, libc::F_DUPFD_CLOEXEC, 10);
                let to = libc::fcntl(to, libc::F_DUPFD_CLOEXEC, 10);
                if from == -1
                    || to == -1
                    || libc::dup2(from, COMMANDS) == -1
                    || libc::dup2(to, ANSWERS) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = command.spawn().expect("the browser starts");
        drop((reads, writes));
        let (tells, said) = channel();
        std::thread::spawn(move || {
            for message in BufReader::new(answers).split(0).map_while(Result::ok) {
                let message = serde_json::from_slice(&message).expect("the browser speaks JSON");
                if tells.send(message).is_err() {
                    return;
                }
            }
        });
        let mut browser = Browser {
            process,
            commands: Some(commands),
            said,
            count: 0,
            tab: None,
        };
        let tab = browser.ask("Target.createTarget", json!({ "url": "about:blank" }));
        let named = json!({ "targetId": tab["targetId"], "flatten": true });
        let tab = browser.ask("Target.attachToTarget", named);
        browser.tab = tab["sessionId"].as_str().map(str::to_owned);
        browser.ask("Page.enable", json!({}));
        browser.ask(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": CHECKS }),
        );
        browser.sized(1280, 820, false);
        browser
    }

    /// What the browser answers to the command `method`.
    #[track_caller]
    pub(super) fn ask(&mut self, method: &str, params: Json) -> Json {
        match self.asks(method, params) {
            Ok(answer) => answer,
            Err(error) => panic!("`{method}`: {error}"),
        }
    }

    /// What the browser answers to the command `method`, or the error it gives.
    #[track_caller]
    fn asks(&mut self, method: &str, params: Json) -> Result<Json, Json> {
        self.count += 1;
        let id = self.count;
        let mut command = json!({ "id": id, "method": method, "params": params });
        if let Some(tab) = &self.tab {
            command["sessionId"] = json!(tab);
        }
        let commands = self.commands.as_mut().expect("the browser runs");
        let sent = commands.write_all(format!("{command}\0").as_bytes());
        sent.unwrap_or_else(|e| panic!("the browser takes no `{method}`: {e}"));
        let by = Instant::now() + PATIENCE;
        loop {
            let left = by.saturating_duration_since(Instant::now());
            let said = self.said.recv_timeout(left);
            let mut said = said.unwrap_or_else(|e| panic!("no answer to `{method}`: {e}"));
            // The rest is what it tells of by itself.
            if said["id"] == id {
                return match said["error"].take() {
                    Json::Null => Ok(said["result"].take()),
                    error => Err(error),
                };
            }
        }
    }

    /// Open `address` in the tab.
    pub(super) fn opens(&mut self, address: &str) {
        self.ask("Page.navigate", json!({ "url": address }));
    }

    /// Give the page this size, in the light or in the dark.
    pub(super) fn sized(&mut self, width: u32, height: u32, dark: bool) {
        let size = json!({
            "width": width, "height": height, "deviceScaleFactor": 1, "mobile": false,
        });
        self.ask("Emulation.setDeviceMetricsOverride", size);
        let scheme = if dark { "dark" } else { "light" };
        let media = json!({ "features": [{ "name": "prefers-color-scheme", "value": scheme }] });
        self.ask("Emulation.setEmulatedMedia", media);
    }

    /// What `expression` is worth in the page, once it is known if it is a promise.
    #[track_caller]
    pub(super) fn tells(&mut self, expression: &str) -> Json {
        match self.told(expression) {
            Some(told) => told,
            None => panic!("the page was left before it told: {expression}"),
        }
    }

    /// What `expression` is worth in the page, or nothing when the page was left before it told.
    #[track_caller]
    fn told(&mut self, expression: &str) -> Option<Json> {
        let asked = json!({
            "expression": expression, "awaitPromise": true, "returnByValue": true,
            "userGesture": true,
        });
        let mut told = match self.asks("Runtime.evaluate", asked) {
            Ok(told) => told,
            Err(error) if error["message"] == LEFT => return None,
            Err(error) => panic!("{expression}\n{error}"),
        };
        let failed = &told["exceptionDetails"];
        assert!(failed.is_null(), "{expression}\n{failed:#}");
        Some(told["result"]["value"].take())
    }

    /// Wait until `expression` is true in the page, or in the one that takes its place meanwhile.
    #[track_caller]
    pub(super) fn until(&mut self, expression: &str) {
        let by = Instant::now() + PATIENCE;
        let asked = format!("Promise.resolve({expression}).then(Boolean)");
        while self.told(&asked) != Some(Json::Bool(true)) {
            if Instant::now() > by {
                let page = self.tells("location.hash + '\\n' + document.body.innerText");
                let page = page.as_str().unwrap_or_default();
                panic!("never came: {expression}\nthe page is at {page}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Press a key as a person does, with what is held meanwhile: `Ctrl+Shift+ArrowUp`.
    pub(super) fn press(&mut self, chord: &str) {
        // The key may be the sign itself.
        let last = chord.char_indices().next_back().map_or(0, |(at, _)| at);
        let (held, key) = match chord[..last].rfind('+') {
            Some(at) => (&chord[..at], &chord[at + 1..]),
            None => ("", chord),
        };
        let mut modifiers = 0;
        for name in held.split('+').filter(|name| !name.is_empty()) {
            modifiers |= match name {
                "Alt" => 1,
                "Ctrl" => 2,
                "Shift" => 8,
                _ => panic!("`{name}` is not held with a key"),
            };
        }
        let (code, text) = match key {
            "Enter" => (13, "\r"),
            "Tab" => (9, ""),
            "Escape" => (27, ""),
            "Backspace" => (8, ""),
            "Delete" => (46, ""),
            "ArrowLeft" => (37, ""),
            "ArrowUp" => (38, ""),
            "ArrowRight" => (39, ""),
            "ArrowDown" => (40, ""),
            // Only a letter or a digit is numbered as its character is: `.` would be Delete.
            _ if key.len() == 1 && key.as_bytes()[0].is_ascii_alphanumeric() => {
                (key.as_bytes()[0].to_ascii_uppercase().into(), key)
            }
            _ if key.chars().count() == 1 => (0, key),
            _ => (0, ""),
        };
        let mut event = json!({
            "type": "keyDown", "key": key, "modifiers": modifiers,
            "windowsVirtualKeyCode": code,
        });
        if modifiers & 3 == 0 {
            event["text"] = json!(text);
        }
        self.ask("Input.dispatchKeyEvent", event.clone());
        event["type"] = json!("keyUp");
        event["text"] = json!("");
        self.ask("Input.dispatchKeyEvent", event);
    }

    /// Type `text`, one key after another, with Enter for the end of a line.
    pub(super) fn types(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                '\n' => self.press("Enter"),
                _ => self.press(&c.to_string()),
            }
        }
    }

    /// Press the left button of the mouse at a place of the page, then let go of it.
    pub(super) fn clicks_at(&mut self, (x, y): (f64, f64)) {
        for kind in ["mouseMoved", "mousePressed", "mouseReleased"] {
            let held = if kind == "mouseMoved" { "none" } else { "left" };
            let event = json!({ "type": kind, "x": x, "y": y, "button": held, "clickCount": 1 });
            self.ask("Input.dispatchMouseEvent", event);
        }
    }

    /// Wait until the page has drawn all it asked for.
    #[track_caller]
    pub(super) fn settles(&mut self) {
        self.until("globalThis.sbx?.settled()");
    }

    /// Turn the page to `hash`.
    #[track_caller]
    pub(super) fn goes(&mut self, hash: &str) {
        self.tells(&format!("location.hash = {hash:?}"));
        self.tells("new Promise(requestAnimationFrame)");
        self.settles();
    }

    /// Load the page again, and wait until it is another one.
    #[track_caller]
    pub(super) fn reloads(&mut self) {
        self.tells("globalThis.before = true");
        self.ask("Page.reload", json!({}));
        self.until("!globalThis.before && globalThis.sbx?.settled()");
    }

    /// Wait until the page reads `text`.
    #[track_caller]
    pub(super) fn reads(&mut self, text: &str) {
        self.until(&format!("sbx.text('body').includes({text:?})"));
    }

    /// Click the button or the link that reads `name`, in the dialog when one is open.
    #[track_caller]
    pub(super) fn presses(&mut self, name: &str) {
        self.clicks(&format!("sbx.named({name:?})"));
    }

    /// Click the button `name` of the dialog, once it is open.
    #[track_caller]
    pub(super) fn agrees(&mut self, name: &str) {
        self.until("document.querySelector('dialog[open]')");
        self.presses(name);
        self.until("!document.querySelector('dialog[open]')");
    }

    /// Put `text` in the field labelled `name`, in place of what it holds, once the page has drawn
    /// all it asked for: a page on its way out has the same field, and goes in the middle of a word.
    #[track_caller]
    pub(super) fn fills(&mut self, name: &str, text: &str) {
        self.settles();
        self.clicks(&format!("sbx.field({name:?})"));
        self.tells(&format!("sbx.field({name:?}).select()"));
        match text {
            "" => self.press("Delete"),
            _ => self.types(text),
        }
    }

    /// Pick the choice `value` of the list labelled `name`, once it is there.
    #[track_caller]
    pub(super) fn picks(&mut self, name: &str, value: &str) {
        self.until(&format!("sbx.field({name:?})"));
        let held = self.tells(&format!(
            "(() => {{ const el = sbx.field({name:?}); el.value = {value:?}; \
             el.dispatchEvent(new Event('change', {{ bubbles: true }})); return el.value; }})()"
        ));
        assert_eq!(held, value, "`{name}` has no such choice");
    }

    /// Choose `files` in the field labelled `name`, once it is there.
    #[track_caller]
    pub(super) fn chooses(&mut self, name: &str, files: &[PathBuf]) {
        let field = format!("sbx.field({name:?})");
        self.until(&field);
        let field = self.ask("Runtime.evaluate", json!({ "expression": field }));
        let chosen = json!({ "files": files, "objectId": field["result"]["objectId"] });
        self.ask("DOM.setFileInputFiles", chosen);
        self.settles();
    }

    /// Have what the page gives out be put in `dir`.
    pub(super) fn downloads_to(&mut self, dir: &Path) {
        let to = json!({ "behavior": "allow", "downloadPath": dir });
        self.ask("Browser.setDownloadBehavior", to);
    }

    /// What is wrong with the page as it is now.
    #[track_caller]
    pub(super) fn wrong(&mut self) -> Vec<String> {
        serde_json::from_value(self.tells("sbx.wrong()")).expect("a list")
    }

    /// What the scripts of the page let fall since it was loaded or last asked. Nothing for a page
    /// that is not the console's.
    pub(super) fn thrown(&mut self) -> Vec<String> {
        let thrown = self.told("globalThis.sbx?.thrown() ?? []");
        thrown.map_or_else(Vec::new, |thrown| {
            serde_json::from_value(thrown).expect("a list")
        })
    }

    /// Click what `expression` is, once it is there. The page may move between the look and the
    /// press, as a pane slides or an answer comes above: a press that falls beside is kept from
    /// what is there, and done again where the thing is by then.
    #[track_caller]
    pub(super) fn clicks(&mut self, expression: &str) {
        let by = Instant::now() + PATIENCE;
        loop {
            self.until(expression);
            let at = self.tells(&format!("sbx.aims({expression})"));
            if let (Some(x), Some(y)) = (at[0].as_f64(), at[1].as_f64()) {
                self.clicks_at((x, y));
                // A press may have had the page be left.
                if self.told("sbx.fell()") != Some(Json::Bool(false)) {
                    return;
                }
            }
            assert!(Instant::now() < by, "no press reached it: {expression}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        drop(self.commands.take());
        let by = Instant::now() + Duration::from_secs(10);
        while Instant::now() < by {
            if !matches!(self.process.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

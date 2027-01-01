//! A terminal in the page, for what draws on one or asks questions in one: an agent, a shell in a
//! running sandbox.
//!
//! The console holds the terminal and what is on it ([`screen`]), and the page draws what it is told
//! changed ([`Terminals::told`]). So a page that is loaded again finds its terminal as it was, and what
//! a sandbox writes is text by the time it reaches the page.
//!
//! What runs in one ends with it, as in a window that is closed: when the page closes it
//! ([`Terminals::close`]), and when the console stops, which is the end of its terminals.

mod screen;
mod width;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value as Json, json};

use self::screen::{DRAWS_WITHIN, Had, Screen};
use super::api::{Answer, shown};
use super::http::Response;
use super::runs::{self, once_given};
use crate::sandbox::locks::locked;
use crate::{sandbox, session};

/// The most terminals held at once.
const TERMINALS_MAX: usize = 16;

/// How long a page waits for something to change before it is answered that nothing did. It asks
/// again at once: a browser that left holds its place no longer than this.
const WAITS: Duration = Duration::from_secs(20);

/// How long what comes after a first change is waited for, so that the two are drawn as one.
const GATHERS: Duration = Duration::from_millis(8);

/// How long what a program writes is drawn before the pages may look, for how long they then may,
/// and how many bytes are drawn between two looks at the time. A few bytes can ask for the whole
/// screen, and a lock is not given in turn to who waits for it.
const DRAWS_FOR: Duration = Duration::from_millis(5);
const LETS_LOOK: Duration = Duration::from_millis(1);
const DRAWN_AT_ONCE: usize = 16;

/// The most bytes typed that the program has not read.
const TYPED_MAX: usize = 4 * 1024 * 1024;

/// How long a terminal is read once its program has ended, and for how long it has to be quiet.
const DRAINS: Duration = Duration::from_secs(1);
const QUIET_MS: libc::c_int = 100;

/// The size of the terminal in the page.
#[derive(Clone, Copy, Deserialize)]
pub(super) struct Size {
    columns: usize,
    rows: usize,
}

/// What to run in a terminal, and where.
pub(super) struct Asked {
    pub(super) project: PathBuf,
    /// What a person calls it, as one line.
    pub(super) what: String,
    /// What the page asked for, given back to it with the rest.
    pub(super) of: Json,
    pub(super) args: Vec<OsString>,
    pub(super) size: Size,
    /// The data directory it uses, when it is not left to find it.
    pub(super) data_dir: Option<PathBuf>,
}

/// The terminal a call is about.
#[derive(Deserialize)]
pub(super) struct Named {
    id: u64,
}

/// What the page has of a terminal, and whether it waits for more.
#[derive(Deserialize)]
pub(super) struct Seen {
    id: u64,
    #[serde(flatten)]
    had: Had,
    #[serde(default)]
    waits: bool,
}

/// What a person typed, as the keys send it.
#[derive(Deserialize)]
pub(super) struct Typed {
    id: u64,
    text: String,
}

/// The size the page has for a terminal.
#[derive(Deserialize)]
pub(super) struct Fit {
    id: u64,
    #[serde(flatten)]
    size: Size,
}

/// The terminals of this console.
pub(super) struct Terminals {
    /// The `sbx` that is run.
    exe: PathBuf,
    held: Mutex<Table>,
}

/// The terminals, and how many there were: the number names one to the page.
///
/// They are kept to be read, so they are taken back after a panic: a number may then have named none.
#[derive(Default)]
struct Table {
    count: u64,
    all: BTreeMap<u64, Arc<Terminal>>,
}

/// One terminal, and the program in it.
struct Terminal {
    id: u64,
    project: PathBuf,
    what: String,
    of: Json,
    began: Instant,
    /// The process of the program, and its start time.
    process: (u32, Option<u64>),
    master: OwnedFd,
    /// Written to when there is something new to do for the thread that reads the terminal.
    wake: File,
    state: Mutex<State>,
    /// Told each time the state changes.
    moved: Condvar,
}

/// What changes while a terminal runs.
struct State {
    screen: Screen,
    /// What was typed and is not written to the terminal yet.
    typed: VecDeque<u8>,
    /// How the program ended.
    status: Option<Result<ExitStatus, String>>,
    /// Whether all it wrote is on the screen.
    over: bool,
}

impl Terminals {
    pub(super) fn with(exe: PathBuf) -> Self {
        Terminals {
            exe,
            held: Mutex::default(),
        }
    }

    /// Run what is `asked` in a new terminal, or say why nothing was run. The answer is its number.
    pub(super) fn open(&self, asked: Asked) -> Result<u64, Response> {
        // One that has ended makes room, looked for before the table is held for good.
        let full = locked(&self.held).all.len() >= TERMINALS_MAX;
        let ended = (full.then(|| self.all()).into_iter().flatten())
            .find(|one| locked(&one.state).over)
            .map(|one| one.id);
        let mut held = locked(&self.held);
        let room = if held.all.len() >= TERMINALS_MAX {
            // Another call may have taken its room since.
            let Some(id) = ended.filter(|id| held.all.contains_key(id)) else {
                let why = format!("{TERMINALS_MAX} terminals are open: close one first");
                return Err(Response::refusal(409, &why));
            };
            Some(id)
        } else {
            None
        };
        let id = held.count + 1;
        let terminal = Terminal::open(id, &self.exe, asked)
            .map_err(|e| Response::refusal(500, &format!("sbx could not be run: {e}")))?;
        if let Some(room) = room {
            held.all.remove(&room);
        }
        held.count = id;
        held.all.insert(id, terminal);
        Ok(id)
    }

    fn named(&self, id: u64) -> Result<Arc<Terminal>, Response> {
        (locked(&self.held).all.get(&id).cloned())
            .ok_or_else(|| Response::refusal(404, "this terminal is closed"))
    }

    /// Every terminal. They are looked into once the table is let go of: one that is busy is waited
    /// for, and the others are not to wait with it.
    fn all(&self) -> Vec<Arc<Terminal>> {
        locked(&self.held).all.values().cloned().collect()
    }

    /// Whether what one of them runs has not ended.
    pub(super) fn any_open(&self) -> bool {
        self.all().iter().any(|one| !locked(&one.state).over)
    }

    /// The terminals, for the pages that list what runs.
    pub(super) fn listed(&self) -> Json {
        let all = self.all();
        let all = all.iter().map(|one| {
            let state = locked(&one.state);
            json!({
                "id": one.id,
                "project": shown(&one.project),
                "what": one.what,
                "of": one.of,
                "pid": one.process.0,
                "start": one.process.1.map(|start| start.to_string()),
                "title": state.screen.title(),
                "over": state.over,
            })
        });
        Json::Array(all.collect())
    }

    /// What changed on a terminal since what the page had of it, once something did.
    pub(super) fn told(&self, args: &Seen) -> Answer {
        let one = self.named(args.id)?;
        let state = one.once_moved(args.had, args.waits);
        let mut told = state.screen.since(args.had);
        told["id"] = json!(one.id);
        told["project"] = shown(&one.project).into();
        told["what"] = one.what.as_str().into();
        told["of"] = one.of.clone();
        told["pid"] = one.process.0.into();
        told["start"] = json!(one.process.1.map(|start| start.to_string()));
        told["age"] = one.began.elapsed().as_secs().into();
        told["over"] = match &state.status {
            Some(status) if state.over => json!({
                "code": status.as_ref().ok().and_then(ExitStatus::code),
                "why": status.as_ref().map_or_else(Clone::clone, ToString::to_string),
            }),
            _ => Json::Null,
        };
        Ok(told)
    }

    /// Give the program what was typed.
    pub(super) fn typed(&self, args: &Typed) -> Answer {
        let one = self.named(args.id)?;
        let mut state = locked(&one.state);
        if state.status.is_some() {
            return Err(Response::refusal(
                409,
                "what ran in this terminal has ended",
            ));
        }
        if state.typed.len() + args.text.len() > TYPED_MAX {
            let why = "the program does not read what is typed: it may be stopped or stuck";
            return Err(Response::refusal(409, why));
        }
        state.typed.extend(args.text.as_bytes());
        drop(state);
        one.wake();
        Ok(json!({}))
    }

    /// Give a terminal the size it has in the page.
    pub(super) fn fit(&self, args: &Fit) -> Answer {
        let one = self.named(args.id)?;
        let mut state = locked(&one.state);
        if state.screen.size() == (args.size.columns, args.size.rows) {
            return Ok(json!({}));
        }
        let (columns, rows) = state.screen.resize(args.size.columns, args.size.rows);
        // Before the screen is let go of, so that two pages leave both at the same size. One whose
        // program has ended has nobody to tell.
        let _ = sandbox::resize_terminal(one.master.as_fd(), columns as u16, rows as u16);
        drop(state);
        one.moved.notify_all();
        Ok(json!({}))
    }

    /// Close a terminal: what still runs in it is asked to end, and killed if it does not.
    pub(super) fn close(&self, args: &Named) -> Answer {
        let one = self.named(args.id)?;
        let goes_on = locked(&one.state).status.is_none();
        if goes_on {
            runs::end(one.process, || ())?;
        }
        locked(&self.held).all.remove(&args.id);
        Ok(json!({}))
    }
}

impl Terminal {
    fn open(id: u64, exe: &std::path::Path, asked: Asked) -> io::Result<Arc<Self>> {
        let screen = Screen::new(asked.size.columns, asked.size.rows);
        let (columns, rows) = screen.size();
        let (master, slave) = sandbox::terminal_pair(columns as u16, rows as u16)?;
        // SAFETY: the flags are read from and written to a descriptor owned here.
        if unsafe {
            let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
        } == -1
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `eventfd` takes a count and flags, and returns a fresh descriptor or -1.
        let wake = match unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) } {
            -1 => return Err(io::Error::last_os_error()),
            // SAFETY: the descriptor was just opened, and nothing else names it.
            fd => File::from(unsafe { OwnedFd::from_raw_fd(fd) }),
        };
        let mut command = crate::web::sbx_in(exe, &asked.project);
        command
            .args(&asked.args)
            .envs(asked.data_dir.map(|dir| ("SBX_DATA_DIR", dir)))
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor")
            // They tell of the terminal the console was started in.
            .env_remove("LINES")
            .env_remove("COLUMNS")
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        sandbox::on_its_own_terminal(&mut command);
        let waits = once_given(|(one, child): (Arc<Terminal>, Child)| one.wait(child))?;
        let reads = once_given(|one: Arc<Terminal>| one.relay())?;
        let child = command.spawn()?;
        // The end of the program is told by its terminal, which the command must not hold open.
        drop(command);
        let terminal = Arc::new(Terminal {
            id,
            project: asked.project,
            what: asked.what,
            of: asked.of,
            began: Instant::now(),
            process: (child.id(), session::read_start_ticks(child.id())),
            master,
            wake,
            state: Mutex::new(State {
                screen,
                typed: VecDeque::new(),
                status: None,
                over: false,
            }),
            moved: Condvar::new(),
        });
        // Each waits for it, so it is there to take it.
        let _ = waits.send((Arc::clone(&terminal), child));
        let _ = reads.send(Arc::clone(&terminal));
        Ok(terminal)
    }

    /// Have the thread that reads the terminal look at what changed.
    fn wake(&self) {
        // It is refused only by a count that is not read yet, which wakes the thread as well.
        let _ = (&self.wake).write(&1u64.to_ne_bytes());
    }

    fn wait(&self, mut child: Child) {
        let status = child.wait().map_err(|e| e.to_string());
        locked(&self.state).status = Some(status);
        self.wake();
    }

    /// The state, once it is past what the page `had`: at once unless it `waits`, and after
    /// [`WAITS`] at the latest.
    fn once_moved(&self, had: Had, waits: bool) -> std::sync::MutexGuard<'_, State> {
        let mut state = locked(&self.state);
        if !waits {
            return state;
        }
        let by = Instant::now() + WAITS;
        while state.screen.clock() == had.seen && !state.over {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return state;
            }
            state = self.woken(state, left);
        }
        drop(state);
        std::thread::sleep(GATHERS);
        state = locked(&self.state);
        // A program that begins one drawing after another is waited for as long as for one.
        let by = Instant::now() + DRAWS_WITHIN;
        while let Some(left) = state.screen.held_for()
            && !state.over
        {
            let left = left.min(by.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                break;
            }
            state = self.woken(state, left);
        }
        state
    }

    fn woken<'a>(
        &self,
        state: std::sync::MutexGuard<'a, State>,
        within: Duration,
    ) -> std::sync::MutexGuard<'a, State> {
        let (state, _) = (self.moved.wait_timeout(state, within))
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
    }

    /// Put what the program writes on the screen, and give it what is typed, until it has ended.
    fn relay(&self) {
        let mut bytes = vec![0; 64 * 1024];
        // The terminal is lost to a program that closed it, which may go on.
        let mut open = true;
        let mut ends_by = None;
        loop {
            let (typing, ended) = {
                let state = locked(&self.state);
                (!state.typed.is_empty(), state.status.is_some())
            };
            if ended {
                let by = *ends_by.get_or_insert_with(|| Instant::now() + DRAINS);
                if !open || Instant::now() >= by {
                    break;
                }
            }
            let writes = if typing { libc::POLLOUT } else { 0 };
            let watch = |fd, events| libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let master = if open { self.master.as_raw_fd() } else { -1 };
            let mut on = [
                watch(master, libc::POLLIN | writes),
                watch(self.wake.as_raw_fd(), libc::POLLIN),
            ];
            let within = if ended { QUIET_MS } else { -1 };
            // SAFETY: `on` is an array of two `pollfd` that outlives the call.
            let ready = unsafe { libc::poll(on.as_mut_ptr(), 2, within) };
            if ready == 0 {
                break;
            }
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if on[1].revents != 0 {
                let _ = (&self.wake).read(&mut [0; 8]);
            }
            let has = on[0].revents;
            if has & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                open = self.read(&mut bytes);
            }
            if has & libc::POLLOUT != 0 {
                self.give();
            }
        }
        locked(&self.state).over = true;
        self.moved.notify_all();
    }

    /// Read the terminal once: whether there is more to come from it.
    fn read(&self, bytes: &mut [u8]) -> bool {
        // SAFETY: `read` writes at most as many bytes as the slice it is given holds.
        let n = unsafe {
            libc::read(
                self.master.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        let Ok(n) = usize::try_from(n) else {
            let kind = io::Error::last_os_error().kind();
            return matches!(kind, io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock);
        };
        self.draw(&bytes[..n]);
        n > 0
    }

    /// Put `bytes` on the screen, and let the pages look at it on the way when that is long.
    fn draw(&self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let mut state = locked(&self.state);
            let from = Instant::now();
            while !bytes.is_empty() && from.elapsed() < DRAWS_FOR {
                let (next, rest) = bytes.split_at(bytes.len().min(DRAWN_AT_ONCE));
                state.screen.write(next);
                bytes = rest;
            }
            let replies = state.screen.replies();
            if state.typed.len() + replies.len() <= TYPED_MAX {
                state.typed.extend(replies);
            }
            drop(state);
            self.moved.notify_all();
            // After the last part too: the next read would otherwise take the lock again at once.
            if from.elapsed() >= LETS_LOOK {
                std::thread::sleep(LETS_LOOK);
            }
        }
    }

    /// Write some of what was typed to the terminal.
    fn give(&self) {
        let mut state = locked(&self.state);
        let next = state.typed.as_slices().0;
        // SAFETY: `write` reads at most as many bytes as the slice it is given holds.
        let n = unsafe { libc::write(self.master.as_raw_fd(), next.as_ptr().cast(), next.len()) };
        match usize::try_from(n) {
            Ok(n) => drop(state.typed.drain(..n)),
            Err(_) => {
                drop(state);
                // It was said to have room, and may be asked again for as long as it has none.
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::testutil::TmpDir;

    /// How long a terminal is given to show what a test waits for.
    const PATIENCE: Duration = Duration::from_secs(20);

    /// A console whose `sbx` is a shell, and a terminal in it that runs `script`.
    fn runs(script: &str) -> (Terminals, u64) {
        let terminals = Terminals::with("/bin/sh".into());
        let id = open(&terminals, script).unwrap();
        (terminals, id)
    }

    fn open(terminals: &Terminals, script: &str) -> Result<u64, u16> {
        let asked = Asked {
            project: "/".into(),
            what: "a test".into(),
            of: json!({ "app": null }),
            args: vec!["-c".into(), script.into()],
            size: Size {
                columns: 40,
                rows: 5,
            },
            data_dir: None,
        };
        terminals.open(asked).map_err(|refusal| refusal.status())
    }

    /// A terminal whose program has ended.
    pub(in crate::web) fn ended(terminals: &Terminals) -> u64 {
        let id = open(terminals, "true").unwrap();
        once(terminals, id, |told| !told["over"].is_null());
        // The threads that followed it are done with it too.
        let by = Instant::now() + PATIENCE;
        while Arc::strong_count(&locked(&terminals.held).all[&id]) > 1 {
            assert!(Instant::now() < by, "{id} is followed after its end");
            std::thread::sleep(Duration::from_millis(1));
        }
        id
    }

    /// What `looks` answers when a terminal is opened after it began to look at them all, and before
    /// it was done with `busy`.
    pub(in crate::web) fn opens_while_looked_at<T: Send>(
        terminals: &Terminals,
        busy: u64,
        looks: impl FnOnce() -> T + Send,
    ) -> T {
        let one = locked(&terminals.held).all[&busy].clone();
        let known = Arc::strong_count(&one);
        std::thread::scope(|scope| {
            let state = locked(&one.state);
            let told = scope.spawn(looks);
            let by = Instant::now() + PATIENCE;
            while Arc::strong_count(&one) <= known {
                assert!(Instant::now() < by, "it does not look at the terminals");
                std::thread::sleep(Duration::from_millis(1));
            }
            let id = open(terminals, "exec cat").unwrap();
            drop(state);
            let told = told.join().unwrap();
            assert!(terminals.close(&Named { id }).is_ok());
            told
        })
    }

    fn whole(terminals: &Terminals, id: u64) -> Json {
        let args = json!({ "id": id, "seen": 0, "past": 0 });
        terminals
            .told(&serde_json::from_value(args).unwrap())
            .unwrap_or_else(|_| panic!("terminal {id} is closed"))
    }

    /// The rows as they read.
    pub(in crate::web) fn rows(told: &Json) -> Vec<String> {
        let text = |run: &Json| run[0].as_str().unwrap().to_owned();
        let row = |row: &Json| row[1].as_array().unwrap().iter().map(text).collect();
        told["rows"].as_array().unwrap().iter().map(row).collect()
    }

    /// What is told of a terminal once it is as `wanted`.
    fn once(terminals: &Terminals, id: u64, wanted: impl Fn(&Json) -> bool) -> Json {
        let by = Instant::now() + PATIENCE;
        loop {
            let told = whole(terminals, id);
            if wanted(&told) {
                return told;
            }
            assert!(Instant::now() < by, "still {told}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn shows(line: &str) -> impl Fn(&Json) -> bool {
        move |told| rows(told).iter().any(|row| row == line)
    }

    fn typed(terminals: &Terminals, id: u64, text: &str) -> Result<Json, u16> {
        let text = text.to_owned();
        (terminals.typed(&Typed { id, text })).map_err(|refusal| refusal.status())
    }

    /// The page draws every program, whatever terminal the console was started from: the type is
    /// the page's own, and the size is the terminal's, which a variable of a shell would
    /// contradict.
    #[test]
    fn a_program_is_told_of_the_page_and_not_of_the_consoles_own_terminal() {
        use crate::testutil::{EnvVar, env_lock};
        let _lock = env_lock();
        let _own = [
            EnvVar::set("TERM", "dumb"),
            EnvVar::set("COLORTERM", "no"),
            EnvVar::set("LINES", "99"),
            EnvVar::set("COLUMNS", "9"),
        ];
        let (terminals, id) = runs("echo $TERM $COLORTERM ${LINES-none} ${COLUMNS-none}; exec cat");
        once(&terminals, id, shows("xterm-256color truecolor none none"));
        assert!(terminals.close(&Named { id }).is_ok());
    }

    #[test]
    fn a_program_has_a_terminal_of_the_size_of_the_page() {
        let (terminals, id) =
            runs("test -t 0 && test -t 2 && stty size; read line; stty size; exec cat");
        once(&terminals, id, shows("5 40"));
        let size = Size {
            columns: 60,
            rows: 4,
        };
        assert!(terminals.fit(&Fit { id, size }).is_ok());
        typed(&terminals, id, "x\r").unwrap();
        let told = once(&terminals, id, shows("4 60"));
        assert_eq!((&told["columns"], &told["height"]), (&json!(60), &json!(4)));
        assert_eq!(told["over"], Json::Null);
        assert!(terminals.close(&Named { id }).is_ok());
        assert!(terminals.listed().as_array().unwrap().is_empty());
    }

    #[test]
    fn what_is_typed_is_read_and_ctrl_c_interrupts() {
        let (terminals, id) =
            runs("trap 'echo stopped; exit 3' INT; echo ready; while :; do sleep 0.05; done");
        once(&terminals, id, shows("ready"));
        typed(&terminals, id, "\u{3}").unwrap();
        let told = once(&terminals, id, |told| !told["over"].is_null());
        assert!(
            rows(&told).iter().any(|row| row.ends_with("stopped")),
            "{told}"
        );
        assert_eq!(told["over"]["code"], 3);
        // What it left is still there to read, and it takes no more.
        assert_eq!(typed(&terminals, id, "x"), Err(409));
        assert!(
            !terminals.listed()[0]["over"]
                .as_bool()
                .is_none_or(|over| !over)
        );
    }

    /// A program that asks where its cursor is waits for the answer to come as if it were typed.
    #[test]
    fn a_program_is_given_the_answer_to_what_it_asks_its_terminal() {
        let (terminals, id) = runs(
            "stty -icanon -echo min 1; printf '\\033[3;5H\\033[6n'; \
             told=$(dd bs=1 count=6 2>/dev/null); printf '\\nread %s\\n' \"${told#?}\"",
        );
        once(&terminals, id, shows("read [3;5R"));
    }

    /// What waits for a program that reads nothing is bounded, whether a person typed it or the
    /// program asked for it.
    #[test]
    fn a_program_that_reads_nothing_leaves_no_more_than_so_much_waiting() {
        let (terminals, id) = runs("stty raw -echo; echo ready; exec sleep 300.371");
        once(&terminals, id, |told| {
            rows(told).iter().any(|row| row.contains("ready"))
        });
        let one = terminals.named(id).unwrap_or_else(|_| panic!("closed"));
        let fills = || {
            let mut state = locked(&one.state);
            let left = TYPED_MAX - state.typed.len();
            state.typed.extend(std::iter::repeat_n(b'x', left));
        };
        // Each is many times what the kernel takes for a program that does not read.
        const ASKED: usize = 50_000;
        fills();
        one.draw(&b"\x1b[6n".repeat(ASKED));
        let waits = locked(&one.state).typed.len();
        assert!(waits <= TYPED_MAX, "{waits} bytes wait for the program");

        fills();
        let text = "y".repeat(4 * ASKED);
        let refused = terminals.typed(&Typed { id, text }).unwrap_err();
        assert_eq!(
            (refused.status(), refused.why().as_deref()),
            (
                409,
                Some("the program does not read what is typed: it may be stopped or stuck")
            )
        );
        // There is room again once some of it is gone.
        locked(&one.state).typed.clear();
        assert!(typed(&terminals, id, "y").is_ok());
        assert!(terminals.close(&Named { id }).is_ok());
    }

    #[test]
    fn a_page_that_waits_is_answered_when_something_is_written() {
        let (terminals, id) = runs("read line; echo \"got $line\"; exec cat");
        let told = whole(&terminals, id);
        let args = json!({ "id": id, "seen": told["seen"], "past": 0, "waits": true });
        let seen: Seen = serde_json::from_value(args).unwrap();
        let from = Instant::now();
        std::thread::scope(|scope| {
            let waits = scope.spawn(|| terminals.told(&seen).map_err(|r| r.status()));
            typed(&terminals, id, "hello\r").unwrap();
            assert!(
                !waits.join().unwrap().unwrap()["rows"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        });
        assert!(
            from.elapsed() < WAITS,
            "it was answered for want of anything new"
        );
        once(&terminals, id, shows("got hello"));
        assert!(terminals.close(&Named { id }).is_ok());
    }

    /// The page would be left without an answer, and one that left would keep its place.
    #[test]
    fn a_program_that_begins_drawing_again_and_again_is_not_waited_for() {
        let script = "for i in $(seq 100); do printf '\\033[?2026l\\033[?2026h'; sleep 0.05; done";
        let (terminals, id) = runs(script);
        let told = once(&terminals, id, |told| told["seen"] != 0);
        let args = json!({ "id": id, "seen": told["seen"], "past": 0, "waits": true });
        let from = Instant::now();
        assert!(
            terminals
                .told(&serde_json::from_value(args).unwrap())
                .is_ok()
        );
        assert!(
            from.elapsed() < Duration::from_secs(3),
            "{:?}",
            from.elapsed()
        );
        assert!(terminals.close(&Named { id }).is_ok());
    }

    /// A few bytes can clear the whole screen, and a block of them takes seconds.
    #[test]
    fn a_page_looks_at_a_terminal_while_it_is_drawn() {
        let (terminals, id) = runs("exec cat");
        let size = Size {
            columns: 500,
            rows: 300,
        };
        assert!(terminals.fit(&Fit { id, size }).is_ok());
        let one = terminals.named(id).unwrap_or_else(|_| panic!("closed"));
        let from = locked(&one.state).screen.clock();
        let block = ["\x1bc".repeat(1000), "the end".into()].concat();
        std::thread::scope(|scope| {
            scope.spawn(|| one.draw(block.as_bytes()));
            let told = once(&terminals, id, |told| told["seen"].as_u64().unwrap() > from);
            assert!(!shows("the end")(&told), "it was drawn whole first");
        });
        assert!(shows("the end")(&whole(&terminals, id)));
        assert!(terminals.close(&Named { id }).is_ok());
    }

    #[test]
    fn a_terminal_that_is_busy_holds_up_no_other() {
        let (terminals, busy) = runs("exec cat");
        for _ in 1..TERMINALS_MAX {
            open(&terminals, "exec cat").unwrap();
        }
        let one = terminals.named(busy).unwrap_or_else(|_| panic!("closed"));
        let lists = || drop(terminals.listed());
        let looks = || assert!(terminals.any_open());
        let opens = || assert_eq!(open(&terminals, "true"), Err(409));
        let asks: [&(dyn Fn() + Sync); 3] = [&lists, &looks, &opens];
        std::thread::scope(|scope| {
            let held = locked(&one.state);
            for ask in asks {
                scope.spawn(ask);
                std::thread::sleep(Duration::from_millis(200));
                assert!(terminals.held.try_lock().is_ok(), "the others wait");
            }
            drop(held);
        });
        for one in terminals.listed().as_array().unwrap() {
            let id = one["id"].as_u64().unwrap();
            assert!(terminals.close(&Named { id }).is_ok());
        }
    }

    /// Two tabs of different sizes can show one terminal.
    #[test]
    fn the_program_has_the_size_of_the_screen_whoever_gave_it_last() {
        let (terminals, id) = runs("exec cat");
        let one = terminals.named(id).unwrap_or_else(|_| panic!("closed"));
        let meet = std::sync::Barrier::new(3);
        // The two are on one processor: the one that waits often runs as soon as the other lets it
        // in, before that one goes on.
        // SAFETY: the set is of the type and the size the calls expect, and this thread's to fill.
        let alone = unsafe {
            let mut alone: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(libc::sched_getcpu().unsigned_abs() as usize, &mut alone);
            alone
        };
        std::thread::scope(|scope| {
            for columns in [60, 80] {
                let (terminals, meet) = (&terminals, &meet);
                scope.spawn(move || {
                    // SAFETY: as above, for the thread that calls it alone.
                    unsafe { libc::sched_setaffinity(0, size_of_val(&alone), &raw const alone) };
                    for turn in 0..300 {
                        let rows = 5 + turn % 2;
                        let size = Size { columns, rows };
                        meet.wait();
                        let _ = terminals.fit(&Fit { id, size });
                        meet.wait();
                    }
                });
            }
            let mut apart = 0;
            for _ in 0..300 {
                let held = locked(&one.state);
                meet.wait();
                std::thread::sleep(Duration::from_millis(1));
                drop(held);
                meet.wait();
                // SAFETY: the call fills the structure it is given, of the type it expects.
                let given = unsafe {
                    let mut size: libc::winsize = std::mem::zeroed();
                    libc::ioctl(one.master.as_raw_fd(), libc::TIOCGWINSZ, &raw mut size);
                    (usize::from(size.ws_col), usize::from(size.ws_row))
                };
                apart += usize::from(given != locked(&one.state).screen.size());
            }
            assert_eq!(apart, 0, "times the two were not at one size");
        });
        assert!(terminals.close(&Named { id }).is_ok());
    }

    /// What runs in it would go on, with nothing left in the page to end it from.
    #[test]
    fn a_terminal_whose_program_cannot_be_named_stays_open() {
        let (terminals, id) = runs("exec cat");
        let one = terminals.named(id).unwrap_or_else(|_| panic!("closed"));
        let (columns, rows) = locked(&one.state).screen.size();
        let unnamed = Terminal {
            id,
            project: one.project.clone(),
            what: one.what.clone(),
            of: Json::Null,
            began: one.began,
            process: (one.process.0, None),
            master: one.master.try_clone().unwrap(),
            wake: one.wake.try_clone().unwrap(),
            state: Mutex::new(State {
                screen: Screen::new(columns, rows),
                typed: VecDeque::new(),
                status: None,
                over: false,
            }),
            moved: Condvar::new(),
        };
        let puts = |one| locked(&terminals.held).all.insert(id, one);
        puts(Arc::new(unnamed));
        let refused = terminals.close(&Named { id }).err().map(|r| r.status());
        assert_eq!(refused, Some(500));
        assert!(terminals.named(id).is_ok());
        puts(one);
        assert!(terminals.close(&Named { id }).is_ok());
    }

    /// The end of the console closes its terminals, which is what ends the programs in them.
    #[test]
    fn a_program_whose_terminal_goes_away_is_hung_up_on() {
        let dir = TmpDir::new();
        let told = dir.path().join("told");
        let script = format!(
            "trap 'echo gone > {}; exit' HUP; echo ready; while :; do sleep 0.05; done",
            told.display()
        );
        let (terminals, id) = runs(&script);
        once(&terminals, id, shows("ready"));
        let (pid, start) = locked(&terminals.held).all[&id].process;
        // The threads of the console go with it, and here the descriptor alone is closed.
        let one = locked(&terminals.held).all.remove(&id).unwrap();
        // SAFETY: the null device is put in place of the terminal, which has no other copy here.
        assert_ne!(
            unsafe {
                libc::dup2(
                    File::open("/dev/null").unwrap().as_raw_fd(),
                    one.master.as_raw_fd(),
                )
            },
            -1
        );
        // The thread that reads the terminal holds what it waits on.
        one.wake();
        let by = Instant::now() + PATIENCE;
        while !told.exists() {
            assert!(Instant::now() < by, "{pid} {start:?} goes on");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_terminal_that_ended_gives_way_to_a_new_one_and_one_that_runs_does_not() {
        let (mut terminals, first) = runs("exec cat");
        for _ in 1..TERMINALS_MAX {
            open(&terminals, "exec cat").unwrap();
        }
        assert_eq!(open(&terminals, "true"), Err(409));
        typed(&terminals, first, "\u{4}").unwrap();
        once(&terminals, first, |told| !told["over"].is_null());
        // Nothing takes its place when what was asked cannot be run.
        let exe = std::mem::replace(&mut terminals.exe, "/nowhere/sbx".into());
        assert_eq!(open(&terminals, "true"), Err(500));
        assert!(terminals.named(first).is_ok());
        terminals.exe = exe;
        let last = open(&terminals, "true").unwrap();
        assert_eq!(last, TERMINALS_MAX as u64 + 1);
        let gone = json!({ "id": first });
        let gone: Named = serde_json::from_value(gone).unwrap();
        assert_eq!(terminals.close(&gone).err().map(|r| r.status()), Some(404));
        for one in terminals.listed().as_array().unwrap() {
            let id = one["id"].as_u64().unwrap();
            assert!(terminals.close(&Named { id }).is_ok());
        }
    }
}

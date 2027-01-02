//! Integration tests for `sbx web` as a command: how it stands in the terminal it was typed in,
//! where it does not start, and what its page makes of the answers of the other verbs, which are
//! asked of the real ones here. The rest is tested beside its code, in `src/web`.

#[macro_use]
mod common;
use common::fixture::TmpDir;
use common::procs::Reaped;
use common::pty::{Pty, controlled_through};

#[path = "../src/web/page_tests/browser.rs"]
#[allow(dead_code)]
mod browser;
use browser::Browser;

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// `program` in a project of `home`, which holds the directories of its user too, under the terminal
/// `pty`. What else it inherits is held as [`common::pin_inherited_environment`] says.
fn in_terminal(program: &str, home: &Path, pty: &Pty) -> Command {
    let project = home.join("shop");
    std::fs::create_dir_all(&project).unwrap();
    let mut command = Command::new(program);
    common::pin_inherited_environment(&mut command)
        .current_dir(project)
        .stdin(pty.stdio())
        .stdout(pty.stdio())
        .stderr(pty.stdio());
    for (var, at) in [
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_DATA_HOME", "data"),
    ] {
        command.env(var, home.join(at));
    }
    controlled_through(&mut command, 0);
    command
}

/// The links printed so far, in order.
fn links(out: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(out)
        .split_whitespace()
        .filter(|word| word.starts_with("http://127.") && word.contains("#ticket="))
        .map(str::to_string)
        .collect()
}

/// The first line of what the console behind `link` answers for its page, or why there is none.
fn page_of(link: &str) -> std::io::Result<String> {
    let host = link
        .trim_start_matches("http://")
        .split('/')
        .next()
        .expect("a link names its host");
    let mut stream = TcpStream::connect(host)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(stream, "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    let text = String::from_utf8_lossy(&answer);
    Ok(text.lines().next().unwrap_or_default().to_string())
}

/// A process that is no child of the test, killed however the test ends. It is held by a pidfd, so
/// one that ended, and whose pid another process has since, is signalled nothing.
struct KilledJob(std::os::fd::OwnedFd);

impl KilledJob {
    fn of(pid: libc::pid_t) -> Self {
        use std::os::fd::FromRawFd as _;
        // SAFETY: `pidfd_open` only reads `pid`; it returns a new descriptor, or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(fd >= 0, "pid {pid}: {}", std::io::Error::last_os_error());
        // SAFETY: the descriptor was just opened, and nothing else owns it.
        KilledJob(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) })
    }
}

impl Drop for KilledJob {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `pidfd_send_signal` with a null `siginfo` sends the signal as `kill` would, to
        // the process the pidfd pins. A refusal means that process has exited.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        }
    }
}

/// A job in the background that reads its terminal is stopped by the kernel. The console reads it to
/// give another link on Enter, and has pages to answer all the same.
#[test]
fn a_console_in_the_background_answers_and_reads_the_terminal_once_it_is_back() {
    let home = TmpDir::new("w");
    let mut pty = Pty::open(None);
    // The shell keeps the terminal until it has read a line, then gives it to the console. It tells
    // the console's pid first: a job is in a group of its own, which the shell's end leaves
    // running.
    let script = "set -m; \"$SBX\" web --no-open & echo \"job=$!\"; read -r line; fg";
    let mut command = in_terminal("bash", home.path(), &pty);
    command
        .args(["--norc", "-c", script])
        .env("SBX", env!("CARGO_BIN_EXE_sbx"));
    let _shell = Reaped(command.spawn().expect("spawn bash"));
    // What still holds the terminal here would keep its end from being told.
    drop(command);
    pty.release_slave();
    let mut out = Vec::new();
    let by = Instant::now() + Duration::from_secs(60);
    let ready = |out: &[u8]| String::from_utf8_lossy(out).contains("Press Enter");
    assert!(
        pty.read_until(&mut out, by, ready),
        "no console: {}",
        String::from_utf8_lossy(&out)
    );
    let said = String::from_utf8_lossy(&out).into_owned();
    let job = said
        .split_whitespace()
        .find_map(|word| word.strip_prefix("job="))
        .and_then(|pid| pid.parse().ok())
        .expect("the console's pid");
    let _console = KilledJob::of(job);
    let link = links(&out).pop().expect("a link");
    // Past the time its thread takes to read the terminal.
    std::thread::sleep(Duration::from_millis(500));
    let page = page_of(&link);
    assert!(
        page.as_ref().is_ok_and(|said| said.contains("200")),
        "in the background: {page:?}"
    );

    pty.send(b"\n");
    let printed = |out: &[u8]| links(out).len() > 1;
    while !printed(&out) && Instant::now() < by {
        pty.send(b"\n");
        pty.read_until(&mut out, Instant::now() + Duration::from_secs(1), printed);
    }
    assert!(
        printed(&out),
        "no other link once it is back: {}",
        String::from_utf8_lossy(&out)
    );
    // Ctrl-C reaches the console, which holds the terminal, and the shell ends with it.
    pty.send(b"\x03");
    while pty.read_into(&mut out, 300) {
        assert!(Instant::now() < by, "the console outlived Ctrl-C");
    }
    assert!(page_of(&link).is_err(), "the console outlived Ctrl-C");
}

/// Ctrl-D ends a read of the terminal, and not the terminal: Enter gives a link after it too.
#[test]
fn enter_gives_a_link_after_ctrl_d_was_typed() {
    let home = TmpDir::new("w");
    let mut pty = Pty::open(None);
    let mut command = in_terminal(env!("CARGO_BIN_EXE_sbx"), home.path(), &pty);
    command.args(["web", "--no-open"]);
    let _console = Reaped(command.spawn().expect("spawn sbx"));
    drop(command);
    pty.release_slave();
    let mut out = Vec::new();
    let by = Instant::now() + Duration::from_secs(60);
    let ready = |out: &[u8]| String::from_utf8_lossy(out).contains("Press Enter");
    assert!(
        pty.read_until(&mut out, by, ready),
        "no console: {}",
        String::from_utf8_lossy(&out)
    );
    pty.send(b"\x04");
    // Until that read has ended, which leaves no trace.
    std::thread::sleep(Duration::from_millis(500));
    pty.send(b"\n");
    let printed = |out: &[u8]| links(out).len() > 1;
    let by = Instant::now() + Duration::from_secs(20);
    assert!(
        pty.read_until(&mut out, by, printed),
        "no other link: {}",
        String::from_utf8_lossy(&out)
    );
}

/// Have what opens the browser of `command` be a program in `home` that writes, in the file this
/// returns, the group and the session it runs in, the link, and the two activation tokens.
fn notes_what_it_opens(command: &mut std::process::Command, home: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let opener = bin.join("xdg-open");
    // Its group and its session are the fifth and the sixth field of its record. It is also run with
    // nowhere to write, to see that it can be.
    std::fs::write(
        &opener,
        "#!/bin/sh\n[ -n \"$OPENED\" ] || exit 0\nread -r _ _ _ _ group session _ < /proc/$$/stat\n\
         echo \"$group $session $1 $XDG_ACTIVATION_TOKEN $DESKTOP_STARTUP_ID\" > \"$OPENED.part\"\nmv \"$OPENED.part\" \"$OPENED\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
    common::settle_program(&opener);
    let opened = home.join("opened");
    let path = std::env::var_os("PATH").unwrap_or_default();
    let search = std::iter::once(bin).chain(std::env::split_paths(&path));
    command
        .env("PATH", std::env::join_paths(search).unwrap())
        .env("OPENED", &opened)
        .env_remove("XDG_ACTIVATION_TOKEN")
        .env_remove("DESKTOP_STARTUP_ID");
    opened
}

/// A session whose notification is clicked has the console open the page of what waits, one started
/// with `--no-open` too, and the browser is handed the token that lets it come to the front. A
/// console with no desktop of this machine to open it on listens for no click.
#[test]
fn a_click_on_a_notification_opens_the_page_of_what_waits() {
    for (wayland, x11, remote, listens) in [
        ("wayland-9", "", None, true),
        ("", ":9", None, true),
        ("", "", None, false),
        ("wayland-9", ":9", Some("SSH_CONNECTION"), false),
    ] {
        let home = TmpDir::new("w");
        let project = home.path().join("shop");
        std::fs::create_dir(&project).unwrap();
        let mut command = common::isolated_sbx("");
        let opened = notes_what_it_opens(&mut command, home.path());
        command
            .args(["web", "--no-open"])
            .current_dir(project)
            .env("XDG_DATA_HOME", home.path())
            .env("WAYLAND_DISPLAY", wayland)
            .env("DISPLAY", x11)
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_TTY")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped());
        if let Some(remote) = remote {
            command.env(remote, "192.0.2.1 50000 192.0.2.2 22");
        }
        let mut console = Reaped(command.spawn().expect("spawn sbx"));
        let mut link = String::new();
        let out = console.0.stdout.take().expect("its output");
        std::io::BufReader::new(out)
            .read_line(&mut link)
            .expect("a link");
        // It answers once it has done all it does at its start.
        let page = page_of(link.trim());
        assert!(
            page.as_ref().is_ok_and(|said| said.contains("200")),
            "{link}: {page:?}"
        );
        let name = format!("sbx/web/control-{}.sock", console.0.id());
        let socket = home.path().join(name);
        assert_eq!(socket.exists(), listens, "{wayland} {x11} {remote:?}");
        if !listens {
            continue;
        }

        let mut asks = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        asks.write_all(b"REQUESTS token=front_TIME7\n").unwrap();
        let mut answer = String::new();
        asks.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "ok\n");
        let by = Instant::now() + Duration::from_secs(20);
        while !opened.exists() && Instant::now() < by {
            std::thread::sleep(Duration::from_millis(20));
        }
        let said = std::fs::read_to_string(&opened).expect("nothing was opened");
        let words: Vec<&str> = said.split_whitespace().collect();
        let origin = link.split('#').next().unwrap();
        assert!(words[2].starts_with(origin), "{said}");
        assert!(words[2].ends_with("&page=requests"), "{said}");
        assert_eq!(words[3..], ["front_TIME7", "front_TIME7"], "{said}");
    }
}

/// The browser that opens the page may be started by this very command, and stays when Ctrl-C stops
/// the console: it is not of the group the terminal signals.
#[test]
fn the_browser_is_opened_apart_from_the_terminal() {
    let home = TmpDir::new("w");
    let mut pty = Pty::open(None);
    let mut command = in_terminal(env!("CARGO_BIN_EXE_sbx"), home.path(), &pty);
    let opened = notes_what_it_opens(&mut command, home.path());
    command.arg("web");
    let console = Reaped(command.spawn().expect("spawn sbx"));
    pty.release_slave();
    let mut out = Vec::new();
    let by = Instant::now() + Duration::from_secs(60);
    while !opened.exists() && Instant::now() < by {
        pty.read_into(&mut out, 100);
    }
    let said = std::fs::read_to_string(&opened).unwrap_or_else(|e| {
        panic!(
            "nothing was opened ({e}): {}",
            String::from_utf8_lossy(&out)
        )
    });
    let words: Vec<&str> = said.split_whitespace().collect();
    assert_eq!(words[2], links(&out)[0], "{said}");
    // The console leads the group and the session of its terminal here.
    let own = console.0.id().to_string();
    assert!(words[0] != own && words[1] != own, "{said} against {own}");
}

/// The page names its project in what it asks, as text. Served from such a folder it could ask
/// nothing, and the link would be spent on it.
#[test]
fn a_console_does_not_start_in_a_folder_the_page_could_not_name() {
    use std::os::unix::ffi::OsStringExt as _;
    let home = TmpDir::new("w");
    let folder = home
        .path()
        .join(std::ffi::OsString::from_vec(b"shop-\xff".to_vec()));
    std::fs::create_dir(&folder).unwrap();
    let mut command = common::isolated_sbx("");
    let mut console = Reaped(
        command
            .args(["web", "--no-open"])
            .current_dir(&folder)
            .env("XDG_DATA_HOME", home.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sbx"),
    );
    let by = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = console.0.try_wait().expect("its status") {
            break status;
        }
        assert!(
            Instant::now() < by,
            "it serves from a folder no page can name"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut said = String::new();
    let mut stderr = console.0.stderr.take().expect("its errors");
    stderr.read_to_string(&mut said).expect("its errors");
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(said.contains("not text"), "{said}");
}

/// What the console behind `link` answers to the call `name` of its page, made with `args` by the
/// session `token`.
fn call(link: &str, token: &str, name: &str, args: &serde_json::Value) -> serde_json::Value {
    let host = link
        .trim_start_matches("http://")
        .split('/')
        .next()
        .expect("a link names its host");
    let body = args.to_string();
    let mut stream = TcpStream::connect(host).expect("the console answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /api/{name} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
         Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    assert!(head.starts_with("HTTP/1.1 200 "), "{name}: {answer}");
    serde_json::from_str(body).expect("an answer is JSON")
}

/// A command the page asks for is given the `PATH` the console was started with. The console takes
/// out of its own the entries that lie in the project it was started in, which is the home directory
/// for one started there, and the command is for another project: left with what the console kept, it
/// would find no `nix` in `~/.nix-profile/bin` and say it is not installed.
#[test]
fn a_command_of_the_page_is_given_the_path_the_console_was_started_with() {
    let home = TmpDir::new("w");
    let (project, tools) = (home.path().join("shop"), home.path().join("tools"));
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(&tools).unwrap();
    let seen = home.path().join("seen");
    let at = common::sh(&seen);
    common::write_executable(
        &tools.join("git"),
        &format!("#!/bin/sh\nprintf %s \"$PATH\" > {at}.part && mv {at}.part {at}\n"),
    );
    let path = std::env::join_paths([tools.as_path(), Path::new("/usr/bin")]).unwrap();
    let mut command = common::isolated_sbx("");
    for (var, at) in [
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_DATA_HOME", "data"),
    ] {
        command.env(var, home.path().join(at));
    }
    let mut console = Reaped(
        command
            .args(["web", "--no-open"])
            .current_dir(home.path())
            .env("PATH", &path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sbx"),
    );
    let mut link = String::new();
    std::io::BufReader::new(console.0.stdout.take().expect("its output"))
        .read_line(&mut link)
        .expect("a link");
    let ticket = link.trim().split("#ticket=").nth(1).expect("a ticket");
    let ticket = ticket.split('&').next().unwrap();
    let opened = call(
        &link,
        "",
        "session",
        &serde_json::json!({ "ticket": ticket }),
    );
    let token = opened["token"].as_str().expect("a session");
    let machine = serde_json::json!({ "project": project, "of": { "what": "machine" } });
    call(&link, token, "ask", &machine);
    // `doctor` asks `git` one setting.
    let by = Instant::now() + Duration::from_secs(60);
    while !seen.exists() && Instant::now() < by {
        std::thread::sleep(Duration::from_millis(20));
    }
    let given =
        std::fs::read_to_string(&seen).expect("the `git` of the console's `PATH` was not run");
    assert_eq!(given, path.to_string_lossy());
}

/// The page of a console started in a project of `home`, or `None` where there is no browser.
fn page(home: &Path) -> Option<(Browser, Reaped)> {
    let Some(exe) = browser::installed() else {
        skip_incapable!("skipping a test of the console's page: no Chrome is on PATH");
        return None;
    };
    let project = home.join("shop");
    std::fs::create_dir_all(&project).unwrap();
    let mut command = common::isolated_sbx("");
    for (var, at) in [
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_DATA_HOME", "data"),
    ] {
        command.env(var, home.join(at));
    }
    let mut console = Reaped(
        command
            .args(["web", "--no-open"])
            .current_dir(project)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sbx"),
    );
    let mut link = String::new();
    let out = console.0.stdout.take().expect("its output");
    std::io::BufReader::new(out)
        .read_line(&mut link)
        .expect("a link");
    let mut browser = Browser::start(&exe, &home.join("browser"), &link);
    browser.opens(link.trim());
    browser.settles();
    Some((browser, console))
}

/// Write a plugin which can be installed, named as the directory `at` is.
fn write_plugin(at: &Path) {
    let name = at.file_name().unwrap().to_str().unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(at).unwrap();
    std::fs::write(
        at.join("plugin.toml"),
        format!(
            "name = \"{name}\"\ntype = \"resolver\"\nscheme = \"{name}\"\nexec = \"resolve\"\n"
        ),
    )
    .unwrap();
    let resolve = at.join("resolve");
    std::fs::write(&resolve, "#!/bin/sh\necho secret\n").unwrap();
    std::fs::set_permissions(&resolve, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// What a page draws is the answer of another verb: one that changes shape shows here.
#[test]
fn the_page_reads_what_the_other_verbs_answer() {
    let home = TmpDir::new("w");
    let config = home.path().join("config/sbx");
    std::fs::create_dir_all(config.join("apps")).unwrap();
    std::fs::write(
        config.join("sbx.toml"),
        "[network]\nmode = \"deny\"\nallow = [\"api.example.com\"]\n\n\
         [secret.\"api.example.com\"]\nkey = \"env://SBX_TEST_ABSENT\"\n",
    )
    .unwrap();
    std::fs::write(config.join("apps/demo.toml"), "cmd = [\"demo\"]\n").unwrap();
    let kept = home.path().join("data/sbx/apps/demo/home/history");
    std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
    std::fs::write(&kept, "typed once").unwrap();
    let plugin = home.path().join("kp");
    write_plugin(&plugin);
    let Some((mut page, _console)) = page(home.path()) else {
        return;
    };
    let right = |page: &mut Browser| {
        assert_eq!(page.wrong(), Vec::<String>::new());
        assert_eq!(page.tells("sbx.text('.notice.bad')"), "");
    };

    page.goes("#/plugins");
    page.presses("A plugin in a folder");
    page.fills("Folder", plugin.to_str().unwrap());
    page.presses("Install it");
    page.reads("It is installed");
    page.presses("Done");
    page.clicks("[...document.querySelectorAll('.page summary')].find((el) => el.textContent.startsWith('kp'))");
    page.until("sbx.named('Remove…')");
    right(&mut page);
    page.presses("Remove…");
    page.agrees("Remove it");
    page.reads("It is removed");
    page.presses("Done");
    page.reads("No plugin is installed yet");

    page.goes("#/storage");
    page.presses("Measure what takes room");
    page.until("sbx.named('Measure again')");
    let unfolds = |page: &mut Browser| {
        page.clicks("[...document.querySelectorAll('.page summary')].find((el) => el.textContent.startsWith('demo'))");
    };
    unfolds(&mut page);
    page.until("sbx.named('Empty its home…')");
    let part = kept.with_file_name("part");
    std::fs::write(&part, "of it").unwrap();
    page.presses("See what it holds");
    page.until("sbx.named('Remove part…')");
    right(&mut page);
    page.presses("Remove part…");
    page.reads("What would go");
    assert!(part.exists(), "gone at a look");
    page.presses("Remove it…");
    page.agrees("Remove it");
    page.reads("The cleaning has ended");
    assert!(kept.exists() && !part.exists(), "not that part alone");
    page.presses("Done");
    page.until("sbx.named('Measure again')");
    unfolds(&mut page);
    page.presses("Empty its home…");
    page.reads("What its home holds");
    assert!(kept.exists(), "gone at a look");
    page.presses("Empty it…");
    page.agrees("Empty it");
    page.reads("The cleaning has ended");
    assert!(!kept.exists(), "still there");
    page.presses("Done");
    // What it freed is measured again.
    page.until("sbx.named('Measure again')");
    unfolds(&mut page);
    page.presses("Delete the app and its home…");
    page.agrees("Delete");
    page.reads("The cleaning has ended");
    let home = kept.parent().unwrap();
    assert!(!home.exists() && !config.join("apps/demo.toml").exists());
    page.presses("Done");
    page.until("sbx.named('Measure again')");

    page.goes("#/checks");
    for (address, answer) in [
        ("https://api.example.com/v1", "allowed"),
        ("https://other.example.com/", "refused"),
    ] {
        page.fills("Address", address);
        page.presses("Ask");
        page.until(&format!(
            "sbx.text('.says').toLowerCase().includes({answer:?}) && sbx.text('.printed').includes('example.com')"
        ));
    }
    // Where nothing is decided of programs, no verdict begins a line.
    page.presses("A program");
    page.fills("Program", "git");
    page.presses("Ask");
    page.until("sbx.text('.says') === 'It runs'");
    page.presses("Look for all of them");
    // In its own box: the answer on the program names the key too. The box is over the next button,
    // which moves when the answer is drawn.
    page.until("sbx.text('#check-credentials ~ .answer').includes('SBX_TEST_ABSENT')");
    page.presses("Check this machine");
    page.until("/This machine can(not)? run a sandbox/.test(sbx.text('.page'))");
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// A version that lets a plugin do more says so on its card and among what its store lists, and is
/// taken only once that is agreed to.
#[test]
fn a_plugin_that_would_do_more_is_taken_once_that_is_agreed_to() {
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("w");
    let repo = home.path().join("store");
    let [plugin, still] = ["kp", "still"].map(|name| repo.join("plugins").join(name));
    write_plugin(&plugin);
    write_plugin(&still);
    let Some((mut page, _console)) = page(home.path()) else {
        return;
    };
    let sbx = |args: &[&str]| {
        let mut command = common::isolated_sbx("");
        for (var, at) in [
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_DATA_HOME", "data"),
        ] {
            command.env(var, home.path().join(at));
        }
        let out = command
            .arg("plugins")
            .args(args)
            .output()
            .expect("spawn sbx");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {said}");
    };
    let key = home.path().join("key");
    let signs = |key: &Path| {
        let [repo, key] = [&repo, key].map(|path| path.to_str().unwrap());
        sbx(&["store", "publish", repo, "--key", key]);
        if !Path::new(repo).join(".git").exists() {
            common::git_run(Path::new(repo), &["init", "-q"]);
        }
        common::git_run(Path::new(repo), &["add", "-A"]);
        common::git_run(Path::new(repo), &["commit", "-qm", "publish"]);
    };
    let publishes = || signs(&key);
    publishes();
    let trusted = std::fs::read_to_string(repo.join("pubkey")).unwrap();
    let url = common::file_url(&repo);
    let add = ["store", "add", "--name", "mine", "--url", &url, "--key"];
    sbx(&[&add[..], &[trusted.trim()]].concat());
    for name in ["kp", "still"] {
        sbx(&["store", "install", "mine", name]);
    }
    let manifest = std::fs::read_to_string(plugin.join("plugin.toml")).unwrap();
    std::fs::write(
        plugin.join("plugin.toml"),
        format!("{manifest}[sandbox]\nnetwork = true\nprograms = [\"pass\"]\n"),
    )
    .unwrap();
    std::fs::write(still.join("NOTES"), "another build\n").unwrap();
    publishes();
    sbx(&["store", "update", "mine"]);

    page.goes("#/plugins");
    page.until("sbx.text('.offers').includes('reach the network')");
    // Laid out as text, and not as the row of a plugin with its button.
    page.until(
        "getComputedStyle(document.querySelector('.offers .notice li')).display === 'list-item'",
    );
    page.presses("Take the version the store lists for all 2…");
    page.until("sbx.text('dialog').includes('kp may then: reach the network; run')");
    page.until("!sbx.text('dialog').includes('still')");
    page.agrees("Cancel");
    page.clicks("document.querySelector('.entries .entry summary')");
    page.until("sbx.text('.inside > .notice.waits').includes('run these programs: pass')");

    // One sbx would refuse says why, whole, and is not offered.
    let checkout = home
        .path()
        .join("data/sbx/stores/mine/checkout/plugins/kp/plugin.toml");
    let listed = std::fs::read_to_string(&checkout).unwrap();
    std::fs::write(&checkout, format!("{listed}state = true\n")).unwrap();
    page.goes("#/checks");
    page.goes("#/plugins");
    page.until("sbx.text('.offers .notice.bad').includes('does not match the catalogue')");
    page.clicks("document.querySelector('.entries .entry summary')");
    page.until("sbx.text('.inside > .notice.bad').includes('does not match the catalogue')");
    // Narrower than the digests the refusal quotes.
    page.sized(390, 844, false);
    page.until(
        "[...document.querySelectorAll('.notice')].every((el) => el.scrollWidth <= el.clientWidth)",
    );
    page.until(
        "![...document.querySelectorAll('.inside > .row button, .offers li:first-child button')].some((el) => el.textContent.startsWith('Take'))",
    );
    page.sized(1280, 900, false);
    std::fs::write(&checkout, listed).unwrap();
    page.goes("#/checks");
    page.goes("#/plugins");
    page.clicks("document.querySelector('.entries .entry summary')");
    page.until("sbx.text('.inside > .notice.waits').includes('reach the network')");
    page.presses("Take the store's version…");
    page.until("sbx.text('dialog').includes('Let kp do more?')");
    page.until("sbx.text('dialog').includes('reach the network')");
    let installed = home.path().join("data/sbx/plugins/kp/plugin.toml");
    assert_eq!(std::fs::read_to_string(&installed).unwrap(), manifest);
    page.agrees("Take it");
    page.reads("it may now reach the network");
    assert_ne!(std::fs::read_to_string(&installed).unwrap(), manifest);
    page.presses("Done");

    // Once the store is signed by another key, each is taken alone, with that said.
    std::fs::write(plugin.join("NOTES"), "another build\n").unwrap();
    signs(&home.path().join("second.key"));
    let second = std::fs::read_to_string(repo.join("pubkey")).unwrap();
    sbx(&["store", "rekey", "mine", "--key", second.trim(), "--yes"]);
    page.goes("#/checks");
    page.goes("#/plugins");
    page.until("sbx.text('.offers').split('signed by another key').length === 3");
    page.until("!sbx.text('.page').includes('the store lists for all')");
    page.presses("Take the store's version…");
    page.until("sbx.text('dialog').includes('Take kp under another key?')");
    page.until("!sbx.text('dialog').includes('may do what')");
    page.agrees("Take it");
    page.reads("kp  upgraded");
    assert_eq!(page.wrong(), Vec::<String>::new());
}

/// A folder is signed, added as a store, then signed with another key. A store takes the key that
/// signs what it lists, and keeps the one it has when it is given another.
#[test]
fn a_store_is_signed_and_its_key_changed_from_the_page() {
    use std::os::unix::fs::MetadataExt as _;
    if !common::git_works() {
        skip_incapable!("skipping: no working git on PATH");
        return;
    }
    let home = TmpDir::new("w");
    let repo = home.path().join("store");
    write_plugin(&repo.join("plugins/kp"));
    let Some((mut page, _console)) = page(home.path()) else {
        return;
    };
    let unfolds = |page: &mut Browser, name: &str| {
        page.clicks(&format!(
            "[...document.querySelectorAll('.page summary')].find((el) => el.textContent.startsWith({name:?}))"
        ));
    };
    // Sign the folder with the key at `file`, have git keep it, and answer the key others trust.
    let signs = |page: &mut Browser, file: &str, revision: u32| {
        let file = home.path().join(file);
        page.goes("#/plugins");
        unfolds(page, "Sign a store of your own");
        page.fills("Folder of the store", repo.to_str().unwrap());
        page.fills("Key file", file.to_str().unwrap());
        page.presses("Sign it…");
        page.until(&format!(
            "sbx.text('dialog').includes('It becomes revision {revision}.')"
        ));
        page.until("sbx.text('dialog').includes('There is no key yet')");
        assert!(!file.exists(), "made before it was agreed to");
        page.agrees("Sign it");
        page.reads("The store is signed");
        page.presses("Done");
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        if revision == 1 {
            common::git_run(&repo, &["init", "-q"]);
        }
        common::git_run(&repo, &["add", "-A"]);
        common::git_run(&repo, &["commit", "-qm", "publish"]);
        std::fs::read_to_string(repo.join("pubkey")).unwrap()
    };
    let first = signs(&mut page, "first.key", 1);
    page.fills("Name", "mine");
    page.fills("Address", &common::file_url(&repo));
    page.fills("Key", &first);
    page.presses("Add the store");
    page.reads("The store is added");
    page.presses("Done");

    let second = signs(&mut page, "second.key", 2);
    page.presses("Look for new versions");
    page.reads("The store was not updated");
    page.presses("Back");
    let gives = |page: &mut Browser, key: &str| {
        unfolds(page, "Its author changed the key");
        page.fills("The new key", key);
        page.presses("Change the key…");
        page.until(&format!(
            "sbx.text('dialog').includes('It has: {first}') && sbx.text('dialog').includes('It would have: {key}')"
        ));
        page.agrees("Change the key");
    };
    gives(&mut page, &"0".repeat(64));
    page.reads("The key is not changed");
    page.presses("Back");
    let has = |page: &mut Browser, key: &str, revision: u32| {
        page.until(&format!(
            "sbx.text('.entry .facts').includes({key:?}) && sbx.text('.entry .facts').includes('Revision\\n{revision}')"
        ));
    };
    has(&mut page, &first, 1);
    gives(&mut page, &second);
    page.reads("The key is changed");
    page.presses("Done");
    has(&mut page, &second, 2);
    assert_eq!(page.wrong(), Vec::<String>::new());
}

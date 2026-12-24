//! Integration tests for `sbx web` as a command: how it stands in the terminal it was typed in, and
//! where it does not start. What it answers is tested beside its code, in `src/web`.

mod common;
use common::fixture::TmpDir;
use common::pty::{Pty, Reaped, controlled_through};

use std::io::{Read as _, Write as _};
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
        .filter(|word| word.starts_with("http://127.0.0.1:") && word.contains("#ticket="))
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

/// A job in the background that reads its terminal is stopped by the kernel. The console reads it to
/// give another link on Enter, and has pages to answer all the same.
#[test]
fn a_console_in_the_background_answers_and_reads_the_terminal_once_it_is_back() {
    let home = TmpDir::new("w");
    let mut pty = Pty::open(None);
    // The shell keeps the terminal until it has read a line, then gives it to the console.
    let script = "set -m; \"$SBX\" web --no-open & read -r line; fg";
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

/// The browser that opens the page may be started by this very command, and stays when Ctrl-C stops
/// the console: it is not of the group the terminal signals.
#[test]
fn the_browser_is_opened_apart_from_the_terminal() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TmpDir::new("w");
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let opener = bin.join("xdg-open");
    // Its group and its session are the fifth and the sixth field of its record. It is also run with
    // nowhere to write, to see that it can be.
    std::fs::write(
        &opener,
        "#!/bin/sh\n[ -n \"$OPENED\" ] || exit 0\nread -r _ _ _ _ group session _ < /proc/$$/stat\n\
         echo \"$group $session $1\" > \"$OPENED.part\"\nmv \"$OPENED.part\" \"$OPENED\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
    common::settle_program(&opener);
    let opened = home.path().join("opened");
    let mut pty = Pty::open(None);
    let path = std::env::var_os("PATH").unwrap_or_default();
    let search = std::iter::once(bin).chain(std::env::split_paths(&path));
    let mut command = in_terminal(env!("CARGO_BIN_EXE_sbx"), home.path(), &pty);
    command
        .arg("web")
        .env("PATH", std::env::join_paths(search).unwrap())
        .env("OPENED", &opened);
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

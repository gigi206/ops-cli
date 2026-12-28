//! Disks a test mounts for itself, where the case of a name is not all there is to it: one that
//! folds case in this kernel, and one whose server does without the kernel knowing it.
//!
//! Each needs mounts of the test's own to make ([`crate::testutil::alone_with_mounts`]), and
//! answers why this host has none where it has not: a skip, and not a pass.

use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};

/// What a test run alone writes when this host has no disk of the kind it is about, before why.
const NONE_HERE: &str = "sbx-disk: none here: ";

/// Say that this host has no disk of the kind the test is about, which ends the test.
pub(crate) fn none_here(why: &str) -> io::Result<()> {
    let why = why.trim().replace('\n', " ");
    crate::testutil::written(&format!("{NONE_HERE}{why}\n"))
}

/// Why the disk was missing, in what a test run alone wrote ([`none_here`]).
pub(crate) fn missing(written: &str) -> Option<String> {
    // Not at the start of its line, where the harness has written the name of the test.
    let said = written.lines().find_map(|l| l.split_once(NONE_HERE));
    said.map(|(_, why)| why.to_string())
}

/// A directory of `dir` that folds case by itself, in a tmpfs mounted there with `casefold`.
pub(crate) fn casefolded(dir: &Path) -> io::Result<Result<PathBuf, String>> {
    let mount = dir.join("cf");
    std::fs::create_dir(&mount)?;
    let mounted = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "-o", "casefold", "tmpfs"])
        .arg(&mount)
        .output()?;
    if !mounted.status.success() {
        return Ok(Err(String::from_utf8_lossy(&mounted.stderr).into_owned()));
    }
    let folded = mount.join("folded");
    std::fs::create_dir(&folded)?;
    let flagged = std::process::Command::new("chattr")
        .arg("+F")
        .arg(&folded)
        .output();
    if !flagged.as_ref().is_ok_and(|out| out.status.success()) {
        return Ok(Err(format!("chattr +F {flagged:?}")));
    }
    Ok(Ok(folded))
}

/// How a [`shared`] disk numbers what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Numbers {
    /// One number per file, whatever name it was asked by.
    PerFile,
    /// One number per name it was asked by, as a server that knows files by their path does.
    PerSpelling,
}

/// The files of a [`shared`] disk: the directory each is in, its name, and whether it is a
/// directory. A file's number is its place here and one more, the first being the root.
const FILES: [(u64, &str, bool); 9] = [
    (0, "", true),
    (1, "key.txt", false),
    (1, "closed", true),
    (3, "inside.txt", false),
    (1, "1234", false),
    (1, "été", false),
    (1, ".sbx.toml", false),
    (1, "sbx", true),
    (1, "grows", false),
];

/// The place of the file that is another each time the disk is asked about it, as one the cage
/// writes under its other name is: it holds as many bytes as there were questions, and changed as
/// many seconds after the epoch.
const GROWS: u64 = FILES.len() as u64;

/// A read-only disk whose server finds a file under its name in any case, which this kernel does
/// not know, mounted in a directory of `dir`: what a folder a Mac or Windows shares is to a guest.
/// It is served by a thread of this process, holds [`FILES`], and goes with the process.
pub(crate) fn shared(dir: &Path, numbers: Numbers) -> io::Result<Result<PathBuf, String>> {
    let device = match std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/fuse")
    {
        Ok(device) => OwnedFd::from(device),
        Err(e) => return Ok(Err(format!("/dev/fuse: {e}"))),
    };
    let mount = dir.join(format!("{numbers:?}"));
    std::fs::create_dir(&mount)?;
    let options = format!(
        "fd={},rootmode=40000,user_id=0,group_id=0\0",
        device.as_raw_fd()
    );
    let at = std::ffi::CString::new(mount.as_os_str().as_encoded_bytes())?;
    // SAFETY: each pointer is to a NUL-terminated string that outlives the call.
    let rc = unsafe {
        libc::mount(
            c"sbx-test".as_ptr(),
            at.as_ptr(),
            c"fuse".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            options.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Ok(Err(format!("a fuse mount: {}", io::Error::last_os_error())));
    }
    std::thread::spawn(move || serve(&std::fs::File::from(device), numbers));
    Ok(Ok(mount))
}

/// Answer the kernel's requests (`linux/fuse.h`) until the disk is unmounted.
fn serve(mut device: &std::fs::File, numbers: Numbers) {
    use io::{Read as _, Write as _};
    // Large enough for the requests of a disk nothing writes to, and what the kernel asks for.
    let mut request = vec![0u8; 1 << 17];
    // The number given out for each name asked, from past the files' own.
    let mut asked: Vec<(u64, String)> = Vec::new();
    // How many times the disk was asked what [`GROWS`] is.
    let mut grown = 0;
    while let Ok(len) = device.read(&mut request) {
        let word = |at: usize| u32::from_ne_bytes(request[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_ne_bytes(request[at..at + 8].try_into().unwrap());
        let (op, unique, node, body) = (word(4), long(8), long(16), &request[40..len]);
        let first = FILES.len() as u64 + 1;
        // The file a number stands for.
        let file = |node: u64, asked: &[(u64, String)]| match node.checked_sub(first) {
            Some(at) => asked[at as usize].0,
            None => node,
        };
        let answer: Result<Vec<u8>, i32> = match op {
            // FORGET and BATCH_FORGET take no answer.
            2 | 42 => continue,
            // INIT: the version of the header these numbers are from, and the limits left at none.
            26 => Ok([
                7u32.to_ne_bytes().to_vec(),
                31u32.to_ne_bytes().to_vec(),
                vec![0; 56],
            ]
            .concat()),
            // LOOKUP
            1 => {
                let parent = file(node, &asked);
                let name = String::from_utf8_lossy(body.strip_suffix(b"\0").unwrap_or(body));
                let folded = |name: &str| name.to_lowercase();
                match FILES
                    .iter()
                    .position(|f| f.0 == parent && folded(f.1) == folded(&name))
                {
                    Some(at) => {
                        let at = at as u64 + 1;
                        let number = match numbers {
                            Numbers::PerFile => at,
                            Numbers::PerSpelling => {
                                let key = (at, name.into_owned());
                                let place = asked.iter().position(|a| *a == key);
                                first
                                    + place.unwrap_or_else(|| {
                                        asked.push(key);
                                        asked.len() - 1
                                    }) as u64
                            }
                        };
                        // The number, its generation, and answers the kernel may keep for a second.
                        let head = [number, 0, 1, 1, 0].map(u64::to_ne_bytes).concat();
                        Ok([head, attributes(number, at, &mut grown)].concat())
                    }
                    None => Err(libc::ENOENT),
                }
            }
            // GETATTR
            3 => {
                let head = [1u64, 0].map(u64::to_ne_bytes).concat();
                Ok([head, attributes(node, file(node, &asked), &mut grown)].concat())
            }
            // OPENDIR and OPEN, by no handle.
            27 | 14 => Ok(vec![0; 16]),
            // READDIR, in one answer.
            28 if long(48) == 0 => {
                let parent = file(node, &asked);
                let inside = FILES.iter().enumerate().filter(|(_, f)| f.0 == parent);
                Ok(inside
                    .flat_map(|(at, (_, name, _))| {
                        let mut entry = [at as u64 + 1, at as u64 + 1]
                            .map(u64::to_ne_bytes)
                            .concat();
                        entry.extend((name.len() as u32).to_ne_bytes());
                        entry.extend([0; 4]);
                        entry.extend(name.as_bytes());
                        entry.resize(entry.len().next_multiple_of(8), 0);
                        entry
                    })
                    .collect())
            }
            // READ, in one answer.
            15 if long(48) == 0 && file(node, &asked) == GROWS => Ok(vec![b'x'; grown as usize]),
            // The end of a directory and of a file, and what closes them.
            28 | 15 | 18 | 25 | 29 => Ok(Vec::new()),
            _ => Err(libc::ENOSYS),
        };
        let (error, body) = match answer {
            Ok(body) => (0, body),
            Err(errno) => (-errno, Vec::new()),
        };
        let mut reply = (16 + body.len() as u32).to_ne_bytes().to_vec();
        reply.extend(error.to_ne_bytes());
        reply.extend(unique.to_ne_bytes());
        reply.extend(body);
        // One the kernel no longer waits for is refused, and the next is read.
        let _ = device.write(&reply);
    }
}

/// The attributes of the file `at`, under the `number` it is known by, `grown` counting the
/// questions about [`GROWS`].
fn attributes(number: u64, at: u64, grown: &mut u64) -> Vec<u8> {
    *grown += u64::from(at == GROWS);
    let size = if at == GROWS { *grown } else { 0 };
    let mode = if FILES[at as usize - 1].2 {
        libc::S_IFDIR | 0o755
    } else {
        libc::S_IFREG | 0o644
    };
    // The number, the size, a count of blocks, and the times: read, written, changed.
    let head = [number, size, 0, 0, 0, size].map(u64::to_ne_bytes).concat();
    // The parts of a second, the mode, one link, the owner, no device, the block size, no flag.
    let tail = [0, 0, 0, mode, 1, 0, 0, 0, 4096, 0].map(u32::to_ne_bytes);
    [head, tail.concat()].concat()
}

//! Config-file safety gate.
//!
//! Before any config file's bytes are acted on, it is refused unless it is a
//! plain regular file, owned by us, and not world-writable. The decision is a
//! pure `fstat` on the already-open descriptor — so the metadata that is checked
//! and the bytes that are read belong to the same inode, closing the rename
//! window a separate path-based check would reopen.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Pure safety decision for a config file's owner uid and mode.
///
/// Split out from the I/O so the owner-mismatch branch (`file_uid != euid`) is
/// unit-testable without a foreign-owned file (which would otherwise need root).
///
/// Refuses a non-regular file, one not owned by us, or a world-writable one;
/// group-writable (`0o020`) is tolerated — only the other-write bit (`0o002`) is
/// checked. `mode` is the full `st_mode` (type bits included), so the
/// regular-file test reads its `S_IFMT` field. `what` names the kind of file in a refusal.
fn verdict(file_uid: u32, mode: u32, euid: u32, what: &str) -> io::Result<()> {
    // A non-regular file (FIFO, socket, device, directory) must never be loaded: a device could
    // feed back attacker-controlled bytes, a FIFO would stall a reader. The owner/mode checks alone
    // do not catch it. (The descriptor is opened `O_NONBLOCK` so a writer-less FIFO reaches this
    // refusal instead of hanging the open — see `read_safe_bytes`.)
    if mode & libc::S_IFMT != libc::S_IFREG {
        return Err(refuse(what, "not a regular file"));
    }
    if file_uid != euid {
        return Err(refuse(
            what,
            &format!("owned by uid {file_uid}, expected {euid}"),
        ));
    }
    if mode & 0o002 != 0 {
        return Err(refuse(what, "world-writable"));
    }
    Ok(())
}

/// The most a config file may be before it is refused unread.
///
/// The gate's own checks are on the inode, not the size, so without this a repository could ship a
/// multi-gibibyte `.sbx.toml` — one long comment line compresses to little in a pack, so the clone
/// stays cheap — and every sbx invocation in that directory would read it whole into host memory
/// before the parser ever saw a key. `sbx run`, `sbx config show`, a shell-prompt integration and
/// `sbx trust` all take this path. The ceiling is three orders of magnitude above the largest
/// profile this repository ships (~21 KiB), so it bounds the attack without bounding any use.
pub(super) const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// A refusal carries `PermissionDenied`, the closest kind to "this file is not
/// trustworthy to load". `what` is the kind of file, as the reader knows it.
fn refuse(what: &str, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing to load {what}: {why}"),
    )
}

/// Apply the owner/mode verdict to an already-open file (its `fstat`), so the
/// safety decision covers the same inode whose bytes a caller reads through that
/// descriptor. `path` and `what` are used only to name the file, and its kind, in an error.
fn check_safe_file(f: &std::fs::File, path: &Path, what: &str) -> io::Result<()> {
    gate(f.metadata().map(|m| (m.uid(), m.mode())), path, what)
}

/// [`check_safe_file`]'s decision over the descriptor's owner and mode, or over the error its
/// `fstat` gave: either way an error names the file once, as [`read_safe_bytes`] promises its
/// callers. Split from the `fstat` so the failing arm, which no file can be made to produce on
/// demand, is tested.
fn gate(owner_and_mode: io::Result<(u32, u32)>, path: &Path, what: &str) -> io::Result<()> {
    let (uid, mode) = owner_and_mode.map_err(|e| with_path(&e, path))?;
    // The owner check uses the EFFECTIVE uid (`geteuid`), the identity whose
    // files we are willing to act on; a pure syscall, musl-safe.
    // SAFETY: `geteuid` takes no argument and only reads this process's own effective uid — the
    // identity the verdict below weighs the file's owner against.
    let euid = unsafe { libc::geteuid() };
    verdict(uid, mode, euid, what).map_err(|e| with_path(&e, path))
}

/// Open `path`, gate the OPEN descriptor with [`check_safe_file`], and read its
/// raw bytes from that same descriptor.
///
/// One open serves the `fstat` and the read, so the validated metadata and the
/// consumed bytes cannot belong to two different files (the trust hash and the
/// later parse act on exactly these bytes).
///
/// **Every error returned names the file**, so a caller renders it under an action and does not
/// prefix the path a second time: `ignoring {e}`, `cannot trust {e}`, `cannot read {e}`. The gate
/// names the file, the caller names the action. It has to be this way round because the gate is the
/// only layer that knows *which* file failed when a caller reads several under one verb: a trust
/// verdict covers a sibling mise file, and "refusing to load config" about the wrong one of the two
/// is worse than unhelpful. A caller that also renders errors of its own (a parse failure, a store
/// write) names the path in those, since nothing else will.
pub(crate) fn read_safe_bytes(path: &Path) -> io::Result<Vec<u8>> {
    read_safe_bytes_as(path, "config")
}

/// [`read_safe_bytes`] for a file that may be absent: `None` when nothing stands at `path`.
pub(crate) fn read_if_present(path: &Path) -> io::Result<Option<Vec<u8>>> {
    if_present(path, read_safe_bytes(path))
}

/// The entries of the directory `dir`, or `None` when nothing stands there. An error names it.
pub(crate) fn list_if_present(dir: &Path) -> io::Result<Option<std::fs::ReadDir>> {
    if_present(dir, std::fs::read_dir(dir).map_err(|e| with_path(&e, dir)))
}

/// What opening `path` gave, `None` when nothing stands there ([`standing_at`]). A link whose target
/// is missing opens as an absent file does and is an error here, naming the link: what the file
/// says is unknown, where an absent one says nothing.
fn if_present<T>(path: &Path, opened: io::Result<T>) -> io::Result<Option<T>> {
    let error = match opened {
        Ok(opened) => return Ok(Some(opened)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => e,
        Err(e) => return Err(e),
    };
    let Some(at) = standing_at(path)? else {
        return Ok(None);
    };
    Err(match std::fs::read_link(&at) {
        Ok(target) => with_path(
            &io::Error::other(format!(
                "a link to {}, which is not there",
                crate::diag::visible_path(&target)
            )),
            &at,
        ),
        // It was put there since `path` was opened.
        Err(_) => io::Error::other(error),
    })
}

/// What stands at `path`, whether or not it can be read: `path` itself, a link that leads nowhere
/// included, or the link among the directories leading to it whose target is missing, as one to
/// dotfiles not mounted yet. `None` when nothing does. An error when that cannot be told.
pub(crate) fn standing_at(path: &Path) -> io::Result<Option<PathBuf>> {
    for at in path.ancestors() {
        match std::fs::symlink_metadata(at) {
            Ok(_) => {
                let missing =
                    || std::fs::metadata(at).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                return Ok((at == path || missing()).then(|| at.to_path_buf()));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(with_path(&e, at)),
        }
    }
    Ok(None)
}

/// [`read_safe_bytes`] for a file the gate covers that is not a config, `what` naming its kind in
/// a refusal: the trust gate reads the sops files a project names through the same checks, and a
/// reader told a "config" was refused would look for the wrong file.
pub(crate) fn read_safe_bytes_as(path: &Path, what: &str) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // Open non-blocking: a writer-less FIFO would otherwise hang this `O_RDONLY` open indefinitely,
    // before the verdict below could refuse it as a non-regular file. For a regular file
    // `O_NONBLOCK` is a no-op on reads, so the bytes read are unaffected.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| with_path(&e, path))?;
    check_safe_file(&f, path, what)?;
    // Read one byte past the ceiling so "exactly at the ceiling" and "over it" are distinguishable,
    // the way `read_line_bounded` distinguishes them in the proxy's framing reader.
    let mut out = Vec::new();
    f.by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| with_path(&e, path))?;
    if out.len() as u64 > MAX_CONFIG_BYTES {
        return Err(with_path(
            &refuse(what, &format!("larger than {MAX_CONFIG_BYTES} bytes")),
            path,
        ));
    }
    Ok(out)
}

/// Prefix an error with the file path, so a failure that aborts a command names
/// which file failed rather than emitting a bare, unactionable I/O error. The path is written out
/// ([`crate::diag::visible_path`]): a caller prints the error under an action, and a directory a
/// project, an archive or a cage named can carry a line break.
fn with_path(e: &io::Error, path: &Path) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("{}: {e}", crate::diag::visible_path(path)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TmpDir;
    use std::os::unix::fs::PermissionsExt;

    /// A regular file's `st_mode`: the permission bits OR'd with the `S_IFREG`
    /// type bits, so `verdict`'s regular-file gate sees a real file.
    fn reg(perm: u32) -> u32 {
        perm | libc::S_IFREG
    }

    #[test]
    fn read_safe_bytes_refuses_a_fifo_without_hanging() {
        // A writer-less FIFO must be refused as a non-regular file, not hang the open — the whole
        // point of the non-blocking open. (Were the open blocking, this test would deadlock.)
        use std::ffi::CString;
        let tmp = TmpDir::new();
        let p = tmp.join("cfg");
        let c = {
            use std::os::unix::ffi::OsStrExt as _;
            CString::new(p.as_os_str().as_bytes()).unwrap()
        };
        assert_eq!(
            unsafe { libc::mkfifo(c.as_ptr(), 0o600) },
            0,
            "mkfifo({p:?}) failed"
        );
        let err = read_safe_bytes(&p).expect_err("a FIFO must be refused, not read");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("not a regular file"));
    }

    /// The descriptor's `fstat` failing, as on a FUSE mount whose daemon died, is named under the
    /// file like a refused verdict, and once: the callers render the error under an action and add
    /// no path of their own.
    #[test]
    fn a_failed_fstat_names_the_file_once_as_a_refused_verdict_does() {
        let path = Path::new("/x/.sbx.toml");
        let failed = gate(Err(io::Error::from_raw_os_error(libc::EIO)), path, "config");
        // SAFETY: `geteuid` takes no argument and only reads this process's effective uid.
        let euid = unsafe { libc::geteuid() };
        let refused = gate(Ok((euid, reg(0o666))), path, "config");
        for err in [failed.unwrap_err(), refused.unwrap_err()] {
            assert_eq!(err.to_string().matches("/x/.sbx.toml").count(), 1, "{err}");
        }
    }

    /// The file an error names is written out: callers print the error under an action, and a
    /// directory a project, an archive or a cage named can carry a line break that would otherwise
    /// start a line of its own.
    #[test]
    fn the_file_an_error_names_is_written_out() {
        let dir = TmpDir::new();
        let unpacked = dir.join("unpacked\nsbx: note: forged");
        std::fs::create_dir(&unpacked).unwrap();
        let err = read_safe_bytes(&unpacked.join(".sbx.toml")).unwrap_err();
        let said = err.to_string();
        assert!(!said.contains('\n'), "{said:?}");
        assert!(said.contains("unpacked\\x0asbx: note: forged"), "{said:?}");
    }

    #[test]
    fn verdict_accepts_an_owned_non_world_writable_regular_file() {
        assert!(verdict(1000, reg(0o644), 1000, "config").is_ok());
        // group-writable is tolerated
        assert!(verdict(1000, reg(0o664), 1000, "config").is_ok());
    }

    #[test]
    fn verdict_refuses_a_foreign_owner() {
        let err = verdict(1234, reg(0o600), 1000, "config").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("owned by uid 1234"));
    }

    #[test]
    fn verdict_refuses_a_world_writable_file() {
        let err = verdict(1000, reg(0o666), 1000, "config").unwrap_err();
        assert!(err.to_string().contains("world-writable"));
    }

    #[test]
    fn verdict_refuses_a_non_regular_file() {
        // a directory's mode: no S_IFREG bits
        let err = verdict(1000, libc::S_IFDIR | 0o755, 1000, "config").unwrap_err();
        assert!(err.to_string().contains("not a regular file"));
    }

    #[test]
    fn read_safe_bytes_reads_an_owned_file_and_names_a_missing_one() {
        let dir = TmpDir::new();
        let ok = dir.join("ok.toml");
        std::fs::write(&ok, b"hello").unwrap();
        assert_eq!(read_safe_bytes(&ok).unwrap(), b"hello");

        let err = read_safe_bytes(&dir.join("absent.toml")).unwrap_err();
        assert!(
            err.to_string().contains("absent.toml"),
            "a missing file must name the path; got: {err}"
        );
    }

    /// Nothing at a path is an absent file or directory, and a link leading to nothing is not: the
    /// file itself, or a directory on the way to it. What stands there and is not the file, a
    /// directory link that resolves included, leaves the file absent.
    #[test]
    fn a_link_that_leads_nowhere_is_not_an_absent_file() {
        let dir = TmpDir::new();
        let link = |to: &str, at: &str| {
            std::os::unix::fs::symlink(dir.join(to), dir.join(at)).unwrap();
            dir.join(at)
        };
        std::fs::create_dir(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/a.toml"), b"a").unwrap();
        let through = link("real", "through");
        assert_eq!(
            read_if_present(&through.join("a.toml")).unwrap().unwrap(),
            b"a"
        );
        for absent in [
            dir.join("b.toml"),
            dir.join("no/b.toml"),
            through.join("b.toml"),
        ] {
            assert_eq!(standing_at(&absent).unwrap(), None, "{absent:?}");
            assert!(read_if_present(&absent).unwrap().is_none(), "{absent:?}");
            assert!(list_if_present(&absent).unwrap().is_none(), "{absent:?}");
        }

        let (file, directory) = (link("gone", "c.toml"), link("gone\nx", "dotfiles"));
        let again = link("c.toml", "again.toml");
        for (path, at) in [
            (file.clone(), &file),
            (again.clone(), &again),
            (directory.join("sbx/sbx.toml"), &directory),
        ] {
            assert_eq!(standing_at(&path).unwrap().as_ref(), Some(at), "{path:?}");
            for e in [
                read_if_present(&path).map(|_| ()).unwrap_err(),
                list_if_present(&path).map(|_| ()).unwrap_err(),
            ] {
                let said = e.to_string();
                assert_ne!(e.kind(), io::ErrorKind::NotFound, "{said}");
                assert!(
                    said.starts_with(&format!("{}: a link to ", at.display()))
                        && said.ends_with(", which is not there")
                        && !said.contains('\n'),
                    "{said}"
                );
            }
        }
    }

    /// A config larger than the ceiling is refused unread rather than pulled into host memory.
    ///
    /// The gate's other checks are on the inode and say nothing about size, so a repository could
    /// ship a `.sbx.toml` of arbitrary length — cheap to clone, one long comment line — and every
    /// sbx invocation in that directory read it whole before the parser saw a key. The file at
    /// exactly the ceiling is loaded, so the refusal cannot be satisfied by refusing everything.
    #[test]
    fn read_safe_bytes_refuses_a_config_over_the_ceiling_and_loads_one_at_it() {
        let dir = TmpDir::new();
        let at = dir.join("at.toml");
        std::fs::write(&at, vec![b'#'; MAX_CONFIG_BYTES as usize]).unwrap();
        assert_eq!(
            read_safe_bytes(&at).unwrap().len(),
            MAX_CONFIG_BYTES as usize,
            "a file exactly at the ceiling is still loaded whole"
        );

        let over = dir.join("over.toml");
        std::fs::write(&over, vec![b'#'; MAX_CONFIG_BYTES as usize + 1]).unwrap();
        // Matched rather than `unwrap_err`, which would print the whole mebibyte on failure.
        let err = match read_safe_bytes(&over) {
            Ok(loaded) => panic!(
                "a config over the ceiling was read whole: {} bytes",
                loaded.len()
            ),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("larger than") && err.to_string().contains("over.toml"),
            "the refusal names the ceiling and the file: {err}"
        );
    }

    #[test]
    fn read_safe_bytes_refuses_a_world_writable_file() {
        let dir = TmpDir::new();
        let f = dir.join("loose.toml");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = read_safe_bytes(&f).unwrap_err();
        assert!(err.to_string().contains("world-writable"));
    }
}

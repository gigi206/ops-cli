//! One layer of an image applied by a process of its own: what `sbx __unpack` runs, and how a
//! provision starts one.
//!
//! A layer is a third party's archive: the registry chose its bytes and the image's author its
//! members. [`super::layers`] refuses every member that would land outside the tree, and this puts
//! a wall behind that check. The process that parses the layer runs in a cage whose only writable
//! path is the tree being assembled, with no network and nothing else of the host but the
//! read-only userland and sbx's own binary ([`crate::sandbox::selfcage`]). A flaw in where a member
//! lands then writes inside that tree, and nowhere else.
//!
//! ## One process per layer
//!
//! The layers of an image share nothing in memory but the budget, two counts. Everything else a
//! layer reads of the ones before it (the target of a whiteout, a directory an opaque marker
//! empties, the source of a hard link) it reads from the tree on disk. So the budget crosses as
//! arguments and comes back as one line, and each layer is parsed by a process that has seen no
//! other.
//!
//! `sbx __unpack <media type> <bytes spent> <entries spent> <bytes free>` reads the layer on its
//! standard input and applies it over [`ROOT`], within what the store's filesystem had free as the
//! layer began ([`Budget::within`]), which the parent reads since the cage has no view of it. It
//! prints `spent <bytes> <entries>` and exits 0, or prints why it stopped on its standard error and
//! exits 1. Both are read bounded ([`RESULT_MAX`], [`MESSAGE_MAX`]), and an exit of 0 without that
//! one line is a failure.
//!
//! ## What the cage holds against
//!
//! A bug that would place a member outside the tree: the cage has nothing else to write to. A flaw
//! that hands someone the child's execution: the child runs under a list of the calls its work
//! makes ([`crate::sandbox::seccomp::unpack`]), installed before it reads the layer, so it opens no
//! socket, runs no program and starts no process. The budget is still enforced by the code in the
//! child, so it holds against what it held against before, and not against a child made to lie
//! about what it spent. The cage bounds where the child writes, not how much.
//!
//! How long it runs is the parent's to bound, since a child made to spin never says so: the layers
//! of an image share [`TIME_PER_IMAGE`], and a child still running when the image's share is spent
//! is killed with its cage.

use super::layers::{self, Budget};
use crate::sandbox::selfcage;
use crate::sandbox::spec::{Mount, NetPolicy, SandboxSpec};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ExitCode, ExitStatus};
use std::time::{Duration, Instant};

/// Where the tree being assembled is, inside the unpack's cage.
const ROOT: &str = "/rootfs";

/// The most of the unpack's standard output read. Its one line, `spent <bytes> <entries>`, is at
/// most 48 bytes.
const RESULT_MAX: usize = 64;

/// The most of a refusal's text kept. A refusal quotes the member it refused, whose path is bounded
/// only by what the tar reader may hold (a megabyte); what is past this is read and dropped, so the
/// child never waits on a full pipe, and the message says it was cut.
const MESSAGE_MAX: usize = 16 * 1024;

/// The most time one image's layers may take to unpack, all of them together: spent layer by
/// layer, like the budget, so an image cannot multiply it by listing more layers.
///
/// Set from the costliest shapes the ceilings allow, measured on the unpack as it is: a member at
/// the bottom of a 4 KiB path takes 0.6 ms, so a million entries take ten minutes, and 64 GiB
/// written at 100 MB/s, a slow disk's pace, take eleven. An image that reaches both ceilings at
/// once is inside this more than twice over, and a real one is minutes below it. On a kernel
/// without `openat2` such a member takes 2.7 ms, and the million entries forty-five minutes, still
/// inside it. Only the unpack counts: the fetch has a time of its own,
/// [`super::registry::FETCH_TIME_PER_IMAGE`].
pub(super) const TIME_PER_IMAGE: Duration = Duration::from_secs(60 * 60);

/// How often the parent looks whether a layer's unpack has ended. A layer often takes a few tens
/// of milliseconds, and each look it waits for is added to the provision.
const POLL: Duration = Duration::from_millis(20);

/// Apply the layer at `blob` over `rootfs`, in a cage of its own started by `bwrap`, carrying
/// `budget` from the layers before it on to the ones after, and taking what it runs for out of
/// `time_left`, the image's share of [`TIME_PER_IMAGE`] still unspent.
pub(super) fn apply(
    bwrap: &Path,
    blob: &Path,
    media_type: &str,
    rootfs: &Path,
    budget: &mut Budget,
    time_left: &mut Duration,
) -> io::Result<()> {
    if time_left.is_zero() {
        return Err(out_of_time());
    }
    // The cage binds the tree, so it has to exist before the first layer does.
    std::fs::create_dir_all(rootfs)?;
    let layer = File::open(blob)?;
    let (bytes, entries) = budget.spent();
    // Read before each layer rather than once for the image: the blob being applied sits on the
    // same filesystem, and what the layers before it wrote is gone from it. A filesystem that
    // cannot say leaves the ceiling where it is.
    let free = crate::storage::free_bytes(rootfs).unwrap_or(u64::MAX);
    let args = vec![
        OsString::from("__unpack"),
        media_type.into(),
        bytes.to_string().into(),
        entries.to_string().into(),
        free.to_string().into(),
    ];
    let started = Instant::now();
    let ended = process::run(bwrap, rootfs, layer, args, started + *time_left);
    *time_left = time_left.saturating_sub(started.elapsed());
    let (bytes, entries) = outcome(&ended?)?;
    *budget = Budget::resumed(bytes, entries);
    Ok(())
}

/// Why an image whose share of [`TIME_PER_IMAGE`] is spent is not unpacked further.
fn out_of_time() -> io::Error {
    io::Error::other(format!(
        "this image's layers take more than {} minutes to unpack: stopping rather than waiting on \
         them",
        TIME_PER_IMAGE.as_secs() / 60
    ))
}

/// `sbx __unpack <media type> <bytes spent> <entries spent> <bytes free>`: apply the layer on
/// standard input over [`ROOT`], and say what the image has spent with it. Started by [`apply`], in
/// its cage.
pub(crate) fn main(argv: &[OsString]) -> ExitCode {
    ExitCode::from(run(
        argv,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    ))
}

/// What [`main`] does, answering on `out` and `err`: put this process under the unpack's own
/// filters ([`crate::sandbox::seccomp::unpack`]) before anything of the layer is read, then apply
/// the layer on standard input over [`ROOT`]. Returns the exit code.
fn run(argv: &[OsString], out: &mut impl Write, err: &mut impl Write) -> u8 {
    if let Err(e) = crate::sandbox::seccomp::unpack::confine() {
        let _ = writeln!(err, "sbx: __unpack: {e}");
        return 1;
    }
    let layer = match io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => File::from(fd),
        Err(e) => {
            let _ = writeln!(
                err,
                "sbx: __unpack: cannot read the layer on standard input: {e}"
            );
            return 1;
        }
    };
    serve(argv, layer, Path::new(ROOT), out, err)
}

/// The unpack of one layer over `root`, as [`main`] runs it in the cage, answering on `out` and
/// `err`. Returns the exit code.
fn serve(
    argv: &[OsString],
    layer: File,
    root: &Path,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let count = |arg: &OsString| arg.to_str().and_then(|n| n.parse::<u64>().ok());
    let parsed = match argv {
        [media, bytes, entries, free] => media
            .to_str()
            .zip(count(bytes).zip(count(entries)).zip(count(free))),
        _ => None,
    };
    let Some((media_type, ((bytes, entries), free))) = parsed else {
        let _ = writeln!(
            err,
            "sbx: __unpack: expects a media type, then the bytes and the entries spent so far, \
             then the bytes free on the store's filesystem"
        );
        return 2;
    };
    let mut budget = Budget::resumed(bytes, entries).within(free);
    match layers::apply(layer, media_type, root, &mut budget) {
        Ok(()) => {
            let (bytes, entries) = budget.spent();
            match writeln!(out, "spent {bytes} {entries}").and_then(|()| out.flush()) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}

/// How one layer's unpack ended: its status, what it wrote on each stream, bounded, and whether
/// the parent killed it for running past the image's time.
struct Ended {
    status: ExitStatus,
    out: Bounded,
    message: Bounded,
    out_of_time: bool,
}

/// What a stream held, up to a bound, and whether it held more.
#[derive(Default)]
struct Bounded {
    kept: Vec<u8>,
    cut: bool,
}

/// Read `from` to its end, keeping at most `max` bytes. The rest is read and dropped rather than
/// left unread, so a writer at the other end of a pipe is never left blocked on it.
fn bounded(mut from: impl Read, max: usize) -> Bounded {
    let mut kept = Vec::new();
    let _ = (&mut from).take(max as u64).read_to_end(&mut kept);
    let cut = io::copy(&mut from, &mut io::sink()).is_ok_and(|n| n > 0);
    Bounded { kept, cut }
}

/// What the image has spent once a layer's unpack ended, or why the layer was not applied.
fn outcome(ended: &Ended) -> io::Result<(u64, u64)> {
    // Before the status, which for a child the parent killed is only the signal it sent.
    if ended.out_of_time {
        return Err(out_of_time());
    }
    if ended.status.success() {
        return spent(&ended.out).ok_or_else(|| {
            io::Error::other("a layer's unpack ended without saying what it spent")
        });
    }
    let said = String::from_utf8_lossy(&ended.message.kept);
    let said = said.trim_end();
    let why = match (said.is_empty(), ended.status.code()) {
        (false, _) if ended.message.cut => format!("{said} [cut at {MESSAGE_MAX} bytes]"),
        (false, _) => said.to_string(),
        (true, Some(code)) => format!("a layer's unpack exited with status {code}"),
        (true, None) => format!(
            "a layer's unpack was killed by signal {}",
            ended.status.signal().unwrap_or_default()
        ),
    };
    Err(io::Error::other(why))
}

/// The one line a successful unpack prints, `spent <bytes> <entries>`, and nothing else.
fn spent(out: &Bounded) -> Option<(u64, u64)> {
    if out.cut {
        return None;
    }
    let line = std::str::from_utf8(&out.kept).ok()?.strip_suffix('\n')?;
    let mut words = line.strip_prefix("spent ")?.split(' ');
    let count = |word: Option<&str>| {
        word.filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()))?
            .parse::<u64>()
            .ok()
    };
    let bytes = count(words.next())?;
    let entries = count(words.next())?;
    words.next().is_none().then_some((bytes, entries))
}

/// The cage a layer's unpack runs in ([`selfcage::spec`]): no network, and nothing of the host but
/// the read-only userland, the binary open as `binary` (`copy`'d when its file is gone), and the
/// tree `rootfs`, writable, at [`ROOT`].
fn cage(binary: RawFd, copy: bool, rootfs: &Path, args: Vec<OsString>) -> io::Result<SandboxSpec> {
    selfcage::spec(
        "a layer's unpack",
        binary,
        copy,
        vec![Mount::Bind {
            src: rootfs.to_path_buf(),
            dest: ROOT.into(),
        }],
        NetPolicy::Isolated,
        args,
    )
}

/// Read what `child`, a layer's unpack, writes on its two pipes, and wait for it, killing it with
/// its cage once `deadline` has passed ([`crate::sandbox::cagewait::wait_capped`]).
///
/// Both streams are drained on threads of their own, so a child that fills one pipe is never left
/// waiting while this reads the other, and one that writes nothing and never ends still meets the
/// deadline: this thread only waits. It is the thread that started the child, so the parent-death
/// signal bubblewrap arms, which follows the starting thread, cannot fire early.
///
/// The streams are joined after the wait, on the path that stops early too ([`abandon`]), and
/// their end is what says the cage has gone with bubblewrap: the caller removes the tree on an
/// error, and a child still writing into it would race that removal.
fn collect(mut child: Child, deadline: Instant) -> io::Result<Ended> {
    let out = drain(child.stdout.take(), RESULT_MAX, "sbx-unpack-out");
    let message = drain(child.stderr.take(), MESSAGE_MAX, "sbx-unpack-err");
    let (out, message) = match (out, message) {
        (Ok(out), Ok(message)) => (out, message),
        (Err(e), Ok(drained)) | (Ok(drained), Err(e)) => {
            return Err(abandon(child, Some(drained), e));
        }
        (Err(e), Err(_)) => return Err(abandon(child, None, e)),
    };
    let (status, out_of_time) = crate::sandbox::cagewait::wait_capped(&mut child, deadline, POLL)?;
    Ok(Ended {
        status,
        out: out.join().unwrap_or_default(),
        message: message.join().unwrap_or_default(),
        out_of_time,
    })
}

/// Stop `child` when one of its streams got no thread to drain it, and hand back `why`.
///
/// Not returned before the cage is gone, for the removal [`collect`] names: the child is killed and
/// reaped, then the stream that was `drained` is joined, since its end, as on the path that read
/// both, is what says the cage has gone with bubblewrap. Reaping bubblewrap alone does not say it:
/// the cage's processes die after it, once its death has reached them.
fn abandon(
    mut child: Child,
    drained: Option<std::thread::JoinHandle<Bounded>>,
    why: io::Error,
) -> io::Error {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(drained) = drained {
        let _ = drained.join();
    }
    why
}

/// Read `stream` to its end on a thread named `name`, keeping at most `max` bytes of it.
fn drain(
    stream: Option<impl Read + Send + 'static>,
    max: usize,
    name: &str,
) -> io::Result<std::thread::JoinHandle<Bounded>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || stream.map(|s| bounded(s, max)).unwrap_or_default())
}

/// The unpack as a process in its cage.
#[cfg(not(test))]
mod process {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::process::Stdio;

    /// Run `sbx` with `args` in the cage [`cage`] describes, `layer` on its standard input, and
    /// wait for it until `deadline` ([`collect`]).
    pub(super) fn run(
        bwrap: &Path,
        rootfs: &Path,
        layer: File,
        args: Vec<OsString>,
        deadline: Instant,
    ) -> io::Result<Ended> {
        let (binary, copy) = selfcage::running()?;
        let spec = cage(binary.as_raw_fd(), copy, rootfs, args)?;
        let mut command = selfcage::command(bwrap, &spec, binary)?.into_command();
        command
            .stdin(layer)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = command.spawn();
        // Read by bwrap by now, or never: this process's copies go at once.
        drop(command);
        collect(started?, deadline)
    }
}

/// The unpack run by this process instead.
#[cfg(test)]
mod process {
    use super::*;

    /// A test binary is not sbx and cannot be started as `sbx __unpack`, and a host without user
    /// namespaces has no cage to start. This runs [`serve`] here instead, over `rootfs` itself, and
    /// reads what it wrote through the same bounds, so everything but the process and the cage is
    /// the unpack's own. The cage is tested on its own, by running this test binary in it, and the
    /// wait for the process, deadline included, by running [`collect`] on a child of its own.
    pub(super) fn run(
        _bwrap: &Path,
        rootfs: &Path,
        layer: File,
        args: Vec<OsString>,
        _deadline: Instant,
    ) -> io::Result<Ended> {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = serve(&args[1..], layer, rootfs, &mut out, &mut err);
        Ok(Ended {
            status: ExitStatus::from_raw(i32::from(code) << 8),
            out: bounded(&out[..], RESULT_MAX),
            message: bounded(&err[..], MESSAGE_MAX),
            out_of_time: false,
        })
    }
}

#[cfg(test)]
mod tests;

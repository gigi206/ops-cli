//! In-cage observability — read-only, host-side, unprivileged.
//!
//! Given a running session's recorded pid, snapshot the cage's **process tree**
//! from `/proc` — the `sbx proc ls` view. It needs no privilege and no
//! cooperation from the cage: the launcher process (or bubblewrap itself on the
//! exec path) is the root, and every cage process is one of its descendants in
//! host pid-space, so a plain `/proc` walk from that root sees the whole tree.
//!
//! This is the first lens of the observability stack; the exec/filesystem event
//! feeds build on the same host-side vantage point. The tree builder and the
//! renderers are pure over an injected process table, so they are unit-tested
//! without touching `/proc`; only [`read_proc_table`] does I/O.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;

/// One process in a cage's tree: host-side pid, `comm`, argv, and its children.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ProcNode {
    pub(crate) pid: u32,
    pub(crate) comm: String,
    #[serde(flatten)]
    pub(crate) cmdline: Cmdline,
    pub(crate) children: Vec<ProcNode>,
}

/// The arguments of a process, as many of them as were read ([`Cmdline::read`]).
///
/// They are kept as the one text the kernel gives, and told apart when they are shown. A process
/// chooses how many it has, and one by one they take some twenty times the room.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Cmdline {
    #[serde(rename = "args", serialize_with = "one_by_one")]
    raw: Vec<u8>,
    /// Whether the process has more than was read.
    pub(crate) cut: bool,
}

/// The arguments `raw` holds, as a list.
fn one_by_one<S: serde::Serializer>(raw: &[u8], to: S) -> Result<S::Ok, S::Error> {
    to.collect_seq(arguments(raw))
}

impl Cmdline {
    /// The first `most` bytes of `/proc/<pid>/cmdline`. Empty for a kernel thread or a process whose
    /// command line is unreadable, which is then shown by its `comm`.
    pub(crate) fn read(pid: u32, most: usize) -> Self {
        let mut raw = Vec::new();
        let read = std::fs::File::open(format!("/proc/{pid}/cmdline"))
            .and_then(|file| file.take(most as u64 + 1).read_to_end(&mut raw));
        if read.is_err() {
            return Self::default();
        }
        let cut = raw.len() > most;
        raw.truncate(most);
        raw.shrink_to_fit();
        Cmdline { raw, cut }
    }

    pub(crate) fn args(&self) -> Vec<String> {
        argv_of(&self.raw)
    }

    #[cfg(test)]
    pub(crate) fn of(args: &[&str]) -> Self {
        let raw = args.iter().flat_map(|arg| [arg.as_bytes(), b"\0"].concat());
        Cmdline {
            raw: raw.collect(),
            cut: false,
        }
    }
}

/// The most bytes read of the command line of each process. They are more than a view shows of one,
/// whatever its characters ([`crate::sandbox::SANITIZED_CHARS`], of four bytes each at most), so
/// what is cut here is cut there too.
const CMDLINE_SHOWN: usize = 4 * (crate::sandbox::SANITIZED_CHARS + 1);

/// How many bytes past [`CMDLINE_SHOWN`] the command lines of a table hold together, for a reader
/// that wants them whole. A machine has a handful that long, and a cage can have thousands.
const CMDLINES_WHOLE: usize = 16 * 1024 * 1024;

/// A flat process-table row: the parent pid, `comm`, and argv. Kept separate
/// from [`ProcNode`] so the tree builder is a pure function of an injectable
/// table — the same shape [`read_proc_table`] produces from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcInfo {
    pub(crate) ppid: u32,
    pub(crate) comm: String,
    pub(crate) cmdline: Cmdline,
}

/// A built tree, and what did not fit in it.
///
/// The two travel together because the second is only known while the first is being built, and
/// a snapshot that quietly dropped part of a process tree would read exactly like one taken of a
/// smaller tree. Every consumer of the tree therefore also holds the number it is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcTree {
    pub(crate) root: ProcNode,
    /// Processes that sit below [`MAX_DEPTH`] and are not placed.
    pub(crate) deeper: usize,
}

/// How deep a chain of processes is placed before the walk stops descending.
///
/// The walk is recursive, and its depth is the cage's to choose: a process tree is as deep as the
/// chain of `fork`s that made it, bounded only by the cgroup's `pids.max` (16384). Measured on this
/// host, `build_tree` followed by `render_human` and [`document`] overflows between 3000 and 4000 on
/// the 2 MiB stack a spawned thread gets. A ceiling well under that is what keeps `sbx proc ls` from
/// being a way for the thing it observes to end it.
///
/// 256 is far above any real tree — a shell running `make` running `cc` running `ld` is under ten —
/// and less than a tenth of the measured limit, so the margin holds on a host with a tighter
/// `ulimit -s` than this one. What is cut is reported rather than dropped.
pub(crate) const MAX_DEPTH: usize = 256;

/// Build the tree rooted at `root` from a flat table. Pure. Children are ordered
/// by pid for a stable render; a `visited` set makes a malformed parent graph
/// (a self-parent or a cycle from a `/proc` read race) terminate rather than
/// recurse forever, and [`MAX_DEPTH`] stops a chain deep enough to exhaust the stack. Returns
/// `None` if `root` is not in the table (it exited).
pub(crate) fn build_tree(table: &BTreeMap<u32, ProcInfo>, root: u32) -> Option<ProcTree> {
    let mut kids: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, info) in table {
        if pid != info.ppid {
            kids.entry(info.ppid).or_default().push(pid);
        }
    }
    let mut visited = BTreeSet::new();
    let mut deeper = 0usize;
    let root = node(root, table, &kids, &mut visited, 0, &mut deeper)?;
    Some(ProcTree { root, deeper })
}

/// One node and its descendants, to a depth of [`MAX_DEPTH`].
///
/// At the ceiling the walk stops and counts what it did not place — the whole subtree, not just
/// its first row, so the number the caller reports is the number of processes it is not showing.
fn node(
    pid: u32,
    table: &BTreeMap<u32, ProcInfo>,
    kids: &BTreeMap<u32, Vec<u32>>,
    visited: &mut BTreeSet<u32>,
    depth: usize,
    deeper: &mut usize,
) -> Option<ProcNode> {
    let info = table.get(&pid)?;
    if !visited.insert(pid) {
        return None; // already placed — break any cycle
    }
    let mut children = Vec::new();
    if let Some(cs) = kids.get(&pid) {
        for &c in cs {
            if depth + 1 >= MAX_DEPTH {
                *deeper += count_below(c, kids, visited);
                continue;
            }
            if let Some(n) = node(c, table, kids, visited, depth + 1, deeper) {
                children.push(n);
            }
        }
    }
    Some(ProcNode {
        pid,
        comm: info.comm.clone(),
        cmdline: info.cmdline.clone(),
        children,
    })
}

/// How many processes hang off `pid`, itself included, without building any of them.
///
/// An explicit stack: this is reached exactly when the recursion has been stopped for being too
/// deep, so counting recursively would spend the stack the ceiling exists to protect. `visited`
/// is shared with the walk, which keeps a cycle finite here as it does there and keeps a process
/// from being counted after it was placed.
fn count_below(pid: u32, kids: &BTreeMap<u32, Vec<u32>>, visited: &mut BTreeSet<u32>) -> usize {
    let mut n = 0usize;
    let mut stack = vec![pid];
    while let Some(p) = stack.pop() {
        if !visited.insert(p) {
            continue;
        }
        n += 1;
        if let Some(cs) = kids.get(&p) {
            stack.extend(cs.iter().copied());
        }
    }
    n
}

/// Read `/proc` into a flat process table (host pid-space). Best-effort: an
/// entry that races away mid-read is simply skipped. Each command line is read as far as a view
/// shows it ([`CMDLINE_SHOWN`]).
pub(crate) fn read_proc_table() -> BTreeMap<u32, ProcInfo> {
    table_with(0)
}

/// [`read_proc_table`], the command lines longer than a view shows sharing `room` more bytes.
fn table_with(mut room: usize) -> BTreeMap<u32, ProcInfo> {
    let mut table = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return table;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = crate::session::proc_text(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(ppid) = parse_ppid(&stat) else {
            continue;
        };
        let comm = crate::session::proc_text(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let cmdline = Cmdline::read(pid, CMDLINE_SHOWN + room);
        room -= cmdline.raw.len().saturating_sub(CMDLINE_SHOWN);
        table.insert(
            pid,
            ProcInfo {
                ppid,
                comm,
                cmdline,
            },
        );
    }
    table
}

/// The process tree of the cage rooted at `root_pid`, read live from `/proc`, its command lines
/// `whole` or as far as a view shows them.
pub(crate) fn tree(root_pid: u32, whole: bool) -> Option<ProcTree> {
    build_tree(
        &table_with(if whole { CMDLINES_WHOLE } else { 0 }),
        root_pid,
    )
}

/// Whether `comm` is the name of a program that sets a launch up around its command: bubblewrap,
/// systemd-run on the scoped path, and the relay that carries a cage's connections.
///
/// **Honest limit: `comm` is chosen by the process this is deciding about.** A task can set its own
/// `comm` with `prctl(PR_SET_NAME)` — the kernel takes any 15 bytes — so anything the cage runs can
/// name itself `bwrap` and drop out of what is built on it. This is a hole in *observation*, not in
/// enforcement: nothing here decides whether a command runs, and the seccomp user-notification path
/// that does (`[proc] mode = "enforce"`) reads the executable through the supervisor's own view of
/// the caller, never a self-chosen string.
///
/// Closing it needs an identity the *launch* holds and the observed process cannot write — the pid
/// of the bwrap this supervisor spawned, or the systemd-run scope it created — rather than a name
/// read back out of `/proc`. That is a different shape of filter and it belongs to whoever wires
/// the observer to the launch it observes; it is named here rather than left for a reader to
/// discover that a filter on a self-chosen value filters nothing against a process that minds.
pub(crate) fn is_plumbing(comm: &str) -> bool {
    matches!(comm, "bwrap" | "systemd-run" | "socat")
}

/// Which processes of the session rooted at `root` are the launch's own, `root` among them, rather
/// than what its command runs.
///
/// They are read from `root` down, and a process is the launch's only under one that is: past the
/// first other program, everything is that program's, whatever it runs. Under the launch, its
/// helpers are told by two readings. A program that sets a launch up is told by its name
/// ([`is_plumbing`]). One that is sbx again is told by its file, which `same_file` answers for a
/// pid ([`runs_the_file_of`]), and by its arguments: the verb of a helper, which begins with `__`
/// and which no one types, or the arguments of its own parent, which a process has between its
/// fork and the program it is about to run. The file alone would take a command that is sbx,
/// `sbx run -- sbx version`, for the launch around it.
pub(crate) fn own(
    table: &BTreeMap<u32, ProcInfo>,
    root: u32,
    same_file: impl Fn(u32) -> bool,
) -> BTreeSet<u32> {
    let mut kids: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, info) in table {
        kids.entry(info.ppid).or_default().push(pid);
    }
    let mut own = BTreeSet::from([root]);
    let mut stack = vec![root];
    while let Some(parent) = stack.pop() {
        let of_parent = table.get(&parent).map(|info| &info.cmdline);
        for &pid in kids.get(&parent).into_iter().flatten() {
            let info = &table[&pid];
            let mut args = arguments(&info.cmdline.raw);
            let some = args.next().is_some();
            let helper = args.next().is_some_and(|verb| verb.starts_with("__"));
            let forked = some && of_parent == Some(&info.cmdline);
            let of_launch = is_plumbing(&info.comm) || ((helper || forked) && same_file(pid));
            if of_launch && own.insert(pid) {
                stack.push(pid);
            }
        }
    }
    own
}

/// Whether the process `pid` runs the same file as `other`, by the file itself: a cage has it at
/// another path. `false` when either cannot be read, so that what is not known is shown.
pub(crate) fn runs_the_file_of(pid: u32, other: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let file = |pid: u32| {
        let held = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
        Some((held.dev(), held.ino()))
    };
    file(pid).is_some_and(|it| file(other) == Some(it))
}

/// Extract field 4 (parent pid) from `/proc/<pid>/stat`. Field 2 (`comm`) is
/// parenthesised and may contain spaces and `)`, so the clean fields start after
/// the final `)`: there field 3 (state) is first and field 4 (ppid) second.
fn parse_ppid(stat: &str) -> Option<u32> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

/// The arguments a `/proc/<pid>/cmdline` holds, each ended by a NUL. Pure.
///
/// An empty argument is kept where it stands: `grep "" file` and `grep file` are two commands. The
/// NULs the text ends in are all dropped, whatever their number: a process that wrote a shorter
/// title over its own argv leaves the rest of it as NULs, and those are no arguments. So an empty
/// argument at the very end of a command is not told from them, and is the one that does not show.
pub(crate) fn argv_of(raw: &[u8]) -> Vec<String> {
    arguments(raw).map(Cow::into_owned).collect()
}

/// [`argv_of`], one at a time.
fn arguments(raw: &[u8]) -> impl Iterator<Item = Cow<'_, str>> {
    let last = raw.iter().rposition(|&b| b != 0);
    last.into_iter()
        .flat_map(|last| raw[..=last].split(|&b| b == 0))
        .map(String::from_utf8_lossy)
}

/// A process as one line of text: its arguments joined by a space, an empty one written `''` so that
/// it is seen, or `[comm]` when it has none (a kernel thread, or a cmdline that could not be read).
/// Not sanitised: whoever shows it does that. Pure.
pub(crate) fn command_line(comm: &str, args: &[String]) -> String {
    if args.is_empty() {
        return format!("[{comm}]");
    }
    let shown: Vec<&str> = args
        .iter()
        .map(|arg| if arg.is_empty() { "''" } else { arg })
        .collect();
    shown.join(" ")
}

/// Render the tree as an indented human view (does not include a header line —
/// the caller prints the session context). Root at the shallowest indent.
///
/// A tree that hit [`MAX_DEPTH`] ends with the count it is not showing, rather than ending as
/// though the last line it printed were a leaf.
pub(crate) fn render_human(tree: &ProcTree) -> String {
    let mut out = String::new();
    for line in lines(tree) {
        let indent = "  ".repeat(line.depth + 1);
        out.push_str(&format!("{indent}{}  {}\n", line.pid, line.command));
    }
    if tree.deeper > 0 {
        out.push_str(&format!(
            "  … {} process(es) deeper than {MAX_DEPTH} are not shown\n",
            tree.deeper
        ));
    }
    out
}

/// One process of a tree as a person reads it: how far below the root it stands, its pid, and its
/// command.
pub(crate) struct TreeLine {
    pub(crate) depth: usize,
    pub(crate) pid: u32,
    pub(crate) command: String,
}

/// The processes of `tree` from its root down, each above the ones it started.
///
/// The command is sanitised before it is placed on a line, because none of it is ours: `argv` is
/// whatever the process set, and `comm` is 16 bytes `prctl(PR_SET_NAME)` accepts without inspecting
/// them. A newline in either would put a second line in this view under a pid and an indent the
/// process chose, and an escape would drive the terminal reading it. The same treatment the exec and
/// filesystem feeds give their own free-form field, through the same definition; [`document`] needs
/// none, since the serialiser escapes what it emits.
pub(crate) fn lines(tree: &ProcTree) -> Vec<TreeLine> {
    let mut out = Vec::new();
    push_lines(&tree.root, 0, &mut out);
    out
}

/// The lines of `n` and of what it started, for [`lines`].
fn push_lines(n: &ProcNode, depth: usize, out: &mut Vec<TreeLine>) {
    let cmd = crate::sandbox::sanitize(&command_line(&n.comm, &n.cmdline.args()));
    out.push(TreeLine {
        depth,
        pid: n.pid,
        command: truncate(&cmd, 120),
    });
    for c in &n.children {
        push_lines(c, depth + 1, out);
    }
}

/// The JSON document a `--json` view gives of `tree`, the tree of `session`: the count of what did
/// not fit is a sibling of the tree, zero for every one that fits.
///
/// Written out as it is walked: a value of it whole takes many times the room of its text, and the
/// cage chooses how much there is of it.
pub(crate) fn document(session: serde_json::Value, tree: &ProcTree) -> serde_json::Result<String> {
    #[derive(serde::Serialize)]
    struct Document<'a> {
        session: serde_json::Value,
        tree: &'a ProcNode,
        deeper: usize,
    }
    serde_json::to_string(&Document {
        session,
        tree: &tree.root,
        deeper: tree.deeper,
    })
}

/// Truncate to `max` chars with a trailing ellipsis (char-boundary safe).
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn info(ppid: u32, comm: &str, args: &[&str]) -> ProcInfo {
        ProcInfo {
            ppid,
            comm: comm.to_string(),
            cmdline: Cmdline::of(args),
        }
    }

    fn table(rows: &[(u32, ProcInfo)]) -> BTreeMap<u32, ProcInfo> {
        rows.iter().cloned().collect()
    }

    /// A process is in the table whatever its name holds: one left out takes with it every process
    /// below it, and a process names itself.
    #[test]
    fn a_process_is_in_the_table_whatever_bytes_its_name_holds() {
        let named = crate::testutil::Named::cut_mid_letter();
        let table = read_proc_table();
        let shown = table.get(&named.pid).map(|i| (i.ppid, i.comm.as_str()));
        let me = std::process::id();
        assert_eq!(shown, Some((me, "abcdefghijklmn\u{fffd}")));
    }

    /// An empty argument is one, in the JSON and on the line a person reads. The NULs a process that
    /// rewrote its title leaves at the end are none, however many.
    #[test]
    fn an_empty_argument_is_kept_and_a_titles_padding_is_not() {
        assert_eq!(argv_of(b"grep\0\0file\0"), ["grep", "", "file"]);
        assert_eq!(argv_of(b"grep\0file\0"), ["grep", "file"]);
        assert_eq!(argv_of(b"daemon: idle\0\0\0\0"), ["daemon: idle"]);
        assert_eq!(argv_of(b"no terminator"), ["no terminator"]);
        assert!(argv_of(b"\0\0").is_empty() && argv_of(b"").is_empty());

        let node = |args: &[u8]| ProcNode {
            pid: 7,
            comm: "grep".to_string(),
            cmdline: Cmdline {
                raw: args.to_vec(),
                cut: false,
            },
            children: Vec::new(),
        };
        let kept = node(b"grep\0\0file\0");
        assert_eq!(
            serde_json::to_value(&kept).unwrap()["args"],
            serde_json::json!(["grep", "", "file"])
        );
        let mut shown = Vec::new();
        push_lines(&kept, 0, &mut shown);
        push_lines(&node(b""), 0, &mut shown);
        let shown: Vec<&str> = shown.iter().map(|line| line.command.as_str()).collect();
        assert_eq!(shown, ["grep '' file", "[grep]"]);
    }

    /// A process chooses how long its command line is, and a view shows the start of it: what is
    /// held of one does not grow with it. A reader that wants them whole has them so, and is told of
    /// one that is not.
    #[test]
    fn what_is_held_of_a_command_line_does_not_grow_with_it() {
        let long = "x".repeat(100_000);
        let mut children = [(); 2].map(|()| crate::testutil::waiting_with(&[&long]));
        let pid = children[0].id();
        let held = |table: BTreeMap<u32, ProcInfo>| table[&pid].cmdline.clone();
        let shown = held(read_proc_table());
        assert_eq!((shown.raw.len(), shown.cut), (CMDLINE_SHOWN, true));
        assert_eq!(shown.args()[..2], ["sh", "-c"]);
        let whole = held(table_with(CMDLINES_WHOLE));
        assert_eq!((whole.args()[4].len(), whole.cut), (long.len(), false));
        // The room is one for all of them.
        let some = table_with(1000);
        assert!(children.iter().all(|child| some[&child.id()].cmdline.cut));
        let past = |info: &ProcInfo| info.cmdline.raw.len().saturating_sub(CMDLINE_SHOWN);
        assert_eq!(some.values().map(past).sum::<usize>(), 1000);
        let told = tree(pid, true).unwrap();
        let told: serde_json::Value =
            serde_json::from_str(&document(serde_json::json!({ "pid": pid }), &told).unwrap())
                .unwrap();
        assert_eq!(told["tree"]["args"][4], long.as_str());
        assert_eq!(
            (
                &told["tree"]["cut"],
                &told["deeper"],
                &told["session"]["pid"]
            ),
            (&false.into(), &0.into(), &pid.into())
        );
        for child in &mut children {
            drop(child.stdin.take());
            child.wait().unwrap();
        }
    }

    #[test]
    fn build_tree_nests_children_under_their_parent() {
        // 100 (bwrap) -> 200 (agent) -> {300 (rg), 301 (git)}; 999 is unrelated.
        let t = table(&[
            (100, info(1, "bwrap", &["bwrap", "--unshare-all"])),
            (200, info(100, "node", &["node", "/store/agent"])),
            (300, info(200, "rg", &["rg", "TODO"])),
            (301, info(200, "git", &["git", "commit"])),
            (999, info(1, "other", &["other"])),
        ]);
        let tree = build_tree(&t, 100).expect("root present");
        let root = &tree.root;
        assert_eq!(root.pid, 100);
        assert_eq!(root.children.len(), 1);
        let agent = &root.children[0];
        assert_eq!(agent.pid, 200);
        // children sorted by pid
        let kids: Vec<u32> = agent.children.iter().map(|c| c.pid).collect();
        assert_eq!(kids, vec![300, 301]);
        // 999 is not under 100
        assert!(!render_human(&tree).contains("other"));
    }

    #[test]
    fn a_chain_deeper_than_the_ceiling_is_cut_and_counted() {
        // The depth of a process tree is the cage's to choose — one `fork` per level, up to the
        // cgroup's `pids.max` — while the walk that reads it is recursive and runs in sbx. Measured
        // on this host before the ceiling: 4000 levels overflow an 8 MiB stack and 1500 overflow a
        // 2 MiB one, so a cage could end `sbx proc ls` by being deep.
        //
        // The fixture is the cgroup's own `pids.max`, which is the deepest chain a cage can build
        // and the number the measurement above says the walk does not survive. So this is the
        // remedy under the case it exists for, not a scaled-down stand-in for it.
        let depth = crate::sandbox::cgroup::TASKS_MAX as usize;
        let rows: Vec<(u32, ProcInfo)> = (1..=depth as u32)
            .map(|pid| (pid, info(pid.saturating_sub(1), "p", &["p"])))
            .collect();
        let t = table(&rows);

        let tree = build_tree(&t, 1).expect("root present");
        let mut n = &tree.root;
        let mut placed = 1usize;
        while let Some(c) = n.children.first() {
            placed += 1;
            n = c;
        }
        assert_eq!(
            placed, MAX_DEPTH,
            "the walk places exactly the ceiling's worth of levels"
        );
        assert_eq!(
            tree.deeper,
            depth - MAX_DEPTH,
            "every process below the ceiling is counted, not just the first"
        );
        assert!(
            render_human(&tree).ends_with(&format!(
                "… {} process(es) deeper than {MAX_DEPTH} are not shown\n",
                depth - MAX_DEPTH
            )),
            "the human view says what it is not showing"
        );
    }

    #[test]
    fn what_sets_a_launch_up_is_known_by_its_name() {
        assert!(is_plumbing("bwrap"));
        assert!(is_plumbing("systemd-run"));
        assert!(is_plumbing("socat"));
        assert!(!is_plumbing("node"));
        assert!(!is_plumbing("rg"));
    }

    /// A launch as it stands: the supervisor, the proxy in a cage of its own, the holder of the
    /// network namespace, and the command's cage with the tap beside the command.
    fn launched() -> BTreeMap<u32, ProcInfo> {
        table(&[
            (10, info(1, "sbx", &["sbx", "run", "--", "make"])),
            (
                11,
                info(10, "bwrap", &["bwrap", "--", "/sbx", "__proxy", "7"]),
            ),
            (12, info(11, "sbx", &["/sbx", "__proxy", "7"])),
            (13, info(10, "38", &["/proc/self/fd/38", "__netns-holder"])),
            (14, info(13, "bwrap", &["bwrap"])),
            (15, info(14, "sbx", &["/sbx", "__net-tap", "/egress.sock"])),
            (16, info(14, "make", &["make", "all"])),
            (17, info(16, "cc", &["cc", "a.c"])),
        ])
    }

    #[test]
    fn the_launch_is_told_from_what_its_command_runs() {
        let table = launched();
        let of_sbx = |pid| [12, 13, 15].contains(&pid);
        assert_eq!(own(&table, 10, of_sbx), (10..16).collect());
        // Where a file could not be read, the helper is shown, and what is under it.
        assert_eq!(own(&table, 10, |_| false), [10, 11].into());
        // The words of a helper on another file are any program's to have.
        let tap = |pid| pid != 15 && of_sbx(pid);
        assert_eq!(own(&table, 10, tap), (10..15).collect());
    }

    /// The file sbx is run from can be reached from a cage, and so can the names of the launch.
    #[test]
    fn a_program_of_the_cage_is_not_taken_for_the_launch() {
        let mut table = launched();
        // Started by the command, the launch's own words, name and file hide nothing.
        table.insert(18, info(16, "bwrap", &["bwrap"]));
        table.insert(19, info(16, "sbx", &["/sbx", "__net-tap", "/egress.sock"]));
        // A command that is sbx is a command.
        table.insert(16, info(14, "sbx", &["sbx", "version"]));
        assert_eq!(own(&table, 10, |_| true), (10..16).collect());
    }

    /// Between its fork and the program it is about to run, a helper is its parent again.
    #[test]
    fn a_launch_that_has_just_forked_is_still_the_launch() {
        let mut table = launched();
        table.insert(18, info(10, "sbx", &["sbx", "run", "--", "make"]));
        assert!(own(&table, 10, |pid| pid == 18).contains(&18));
        // One that has exited has no arguments, and is no copy of a parent that has none.
        let gone = [(10, info(1, "sbx", &[])), (18, info(10, "sbx", &[]))];
        assert_eq!(own(&gone.into(), 10, |_| true), [10].into());
    }

    /// The parent graph is read while it changes, and may close on itself.
    #[test]
    fn a_launch_read_in_a_loop_is_walked_once() {
        let table = table(&[
            (5, info(6, "bwrap", &["bwrap"])),
            (6, info(5, "bwrap", &["bwrap"])),
            (7, info(7, "bwrap", &["bwrap"])),
        ]);
        assert_eq!(own(&table, 5, |_| true), [5, 6].into());
        assert_eq!(own(&table, 7, |_| true), [7].into());
    }

    #[test]
    fn a_process_is_known_by_the_file_it_runs() {
        let me = std::process::id();
        let mut other = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // Between its fork and its exec it still runs the file of this process.
        let started = std::time::Instant::now();
        while runs_the_file_of(other.id(), me) && started.elapsed().as_secs() < 10 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let told = (
            runs_the_file_of(me, me),
            runs_the_file_of(other.id(), other.id()),
            runs_the_file_of(other.id(), me),
            runs_the_file_of(0, 0),
        );
        other.kill().unwrap();
        other.wait().unwrap();
        assert_eq!(told, (true, true, false, false));
    }

    #[test]
    fn build_tree_returns_none_for_an_absent_root() {
        let t = table(&[(1, info(0, "init", &["init"]))]);
        assert_eq!(build_tree(&t, 4242), None);
    }

    #[test]
    fn build_tree_terminates_on_a_cycle() {
        // A malformed graph from a /proc read race: 5 is its own ancestor.
        let t = table(&[(5, info(6, "a", &["a"])), (6, info(5, "b", &["b"]))]);
        let tree = build_tree(&t, 5).expect("root present");
        let root = &tree.root;
        // 6 appears once as a child; the back-edge to 5 is broken by `visited`.
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].pid, 6);
        assert!(root.children[0].children.is_empty());
    }

    #[test]
    fn render_uses_argv_and_falls_back_to_comm_in_brackets() {
        let t = table(&[
            (10, info(1, "sh", &["sh", "-c", "sleep 1"])),
            (11, info(10, "kthread", &[])), // empty argv -> [comm]
        ]);
        let out = render_human(&build_tree(&t, 10).unwrap());
        assert!(out.contains("10  sh -c sleep 1"), "argv joined: {out}");
        assert!(out.contains("11  [kthread]"), "comm fallback: {out}");
        // child is indented deeper than its parent
        let root_line = out.lines().find(|l| l.contains("10  sh")).unwrap();
        let kid_line = out.lines().find(|l| l.contains("11  [kthread]")).unwrap();
        let lead = |l: &str| l.len() - l.trim_start().len();
        assert!(lead(kid_line) > lead(root_line));
    }

    /// A process names itself in this view, so the view holds it to one line. `argv` is whatever it
    /// passed to `execve` and `comm` is whatever it handed `prctl(PR_SET_NAME)`, neither inspected by
    /// the kernel: a newline in either would otherwise add a line here, under a pid and an indent of
    /// the process's choosing, and an escape would reach the terminal reading it.
    #[test]
    fn a_process_cannot_add_a_line_to_the_tree_by_naming_itself() {
        let t = table(&[
            (
                10,
                info(1, "sh", &["sh", "-c", "x\n      4242  /bin/su root"]),
            ),
            // The same through `comm`, on the argv-less path that falls back to it.
            (11, info(10, "a\n      4243  /bin/su root", &[])),
        ]);
        let out = render_human(&build_tree(&t, 10).unwrap());
        assert_eq!(
            out.lines().count(),
            2,
            "one line per process, two processes: {out:?}"
        );
        for forged in ["4242", "4243"] {
            assert!(
                !out.lines().any(|l| l.trim_start().starts_with(forged)),
                "a process put itself in the tree under a pid it chose: {out:?}"
            );
        }
        // An escape sequence does not reach the terminal either.
        let t = table(&[(20, info(1, "sh", &["sh", "\u{1b}[2J"]))]);
        let out = render_human(&build_tree(&t, 20).unwrap());
        assert!(!out.contains('\u{1b}'), "an escape survived: {out:?}");
    }

    #[test]
    fn to_json_carries_pid_args_and_nested_children() {
        let t = table(&[
            (1, info(0, "root", &["root"])),
            (2, info(1, "kid", &["kid", "arg"])),
        ]);
        let j = serde_json::to_value(&build_tree(&t, 1).unwrap().root).unwrap();
        assert_eq!(j["pid"], 1);
        assert_eq!(j["children"][0]["pid"], 2);
        assert_eq!(j["children"][0]["args"][1], "arg");
    }

    #[test]
    fn truncate_is_char_boundary_safe() {
        assert_eq!(truncate("héllo", 100), "héllo");
        let t = truncate("héllo wörld", 4);
        assert_eq!(t.chars().count(), 4);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn tree_reads_a_real_process_subtree_from_proc() {
        // Spawn a shell that forks a child `sleep` and waits — a real 2-level tree
        // in host /proc — then assert `tree()` roots at the shell and captures the
        // child. Mirrors the registry's descendant test.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn test shell");
        let root_pid = child.id();

        // The wait asks the question the assertion asks: not "does the shell have a child" but
        // "is that child `sleep`". The two are not the same moment — a forked child carries its
        // parent's argv until it execs — so a loop that stops at the weaker condition can hand
        // the assertion a child still showing the shell's own command line. Stopping only on the
        // stronger one makes any such transient state something the deadline absorbs rather than
        // something the assertion reads.
        let execed = |n: &ProcNode| {
            n.children
                .first()
                .and_then(|c| c.cmdline.args().into_iter().next())
                .is_some_and(|a| a.contains("sleep"))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let found = loop {
            if let Some(t) = tree(root_pid, false)
                && execed(&t.root)
            {
                break Some(t);
            }
            if Instant::now() >= deadline {
                break tree(root_pid, false);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let node = &found.expect("the shell must be in /proc").root;
        assert_eq!(node.pid, root_pid);
        assert_eq!(node.children.len(), 1, "the shell should have one child");
        assert!(
            node.children[0]
                .cmdline
                .args()
                .first()
                .is_some_and(|a| a.contains("sleep")),
            "child is the sleep: {:?}",
            node.children[0].cmdline.args()
        );

        // The `sleep` first: killed after the shell, it would be left to a subreaper for its 30 s.
        // Neither pid can have been reused when it is killed: the `sleep` is alive within those
        // 30 s, and the shell is this test's child, unreaped until the `wait` below.
        for pid in [node.children[0].pid, root_pid] {
            // SAFETY: `kill` takes two integers and no pointer.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        child.wait().expect("reap the test shell");
    }
}

//! What one entry of a task's lists does.
//!
//! A task runs in a sandbox of its own, which the session's rules on destinations and programs do
//! not reach. Its destinations are served by a proxy that knows its list alone. The programs it
//! lists are the only ones that run beside its command, each by the path its name is found at. The
//! project files closed to the session are closed to it too, and it unmasks some for itself alone.

use serde::Deserialize;
use serde_json::Value as Json;

use super::files::covered;
use super::network::{numbers, of_a_task};
use super::programs::{every, named};
use super::{fault, row};
use crate::allowlist::{EgressPolicy, Layer, Ports, Rule, RuleKind, classify};
use crate::config::fspolicy::validate_entry;
use crate::config::tasks::{names_an_interpreter, spawn_entry_fault};
use crate::proc_policy::{ProcRule, basename};
use crate::sandbox::egress::{proxy_exempt, tcp_destinations, unreachable_loopback_rules};

/// The list an entry stands in.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum List {
    Network,
    Spawn,
    Unmask,
}

/// The entries of one list to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    list: List,
    /// The program a `spawn` list is about, where it is not the task's own command.
    caller: Option<String>,
    rules: Vec<String>,
}

/// Describe each entry of a list, in the order given.
pub(super) fn describe(args: &Listed) -> Vec<Json> {
    let rules = args.rules.iter();
    rules
        .map(|text| match args.list {
            List::Network => reached(text),
            List::Spawn => started(text, args.caller.as_deref()),
            List::Unmask => opened(text),
        })
        .collect()
}

/// One destination, and what stands for it inside the task's sandbox.
fn reached(text: &str) -> Json {
    let rule = match classify(text) {
        Ok(rule) => rule,
        Err(why) => return fault(text, "not a rule", &why),
    };
    let mut told = of_a_task(&rule);
    let (short, ways) = ways_there(&rule);
    told.gist.push_str(short);
    // Beside the connection, before what calls for a look.
    let last = told
        .facts
        .iter()
        .position(|(name, _)| *name == "Worth a look");
    let at = last.unwrap_or(told.facts.len());
    told.facts.splice(at..at, ways);
    row(text, &told.gist, told.wide, &told.facts)
}

/// How a command gets to a destination, where it is not by asking the proxy for it as a web client
/// does: what that adds to the line, and each way there.
fn ways_there(rule: &Rule) -> (&'static str, Vec<(&'static str, String)>) {
    let alone = EgressPolicy::new(vec![rule.clone()], Vec::new());
    if !unreachable_loopback_rules(&alone).is_empty() {
        let way = "most clients look for this name in the sandbox itself, and never ask the proxy \
                   for it. A tcp:// rule with a port leads to the one of this machine";
        return (
            ", missed by most clients",
            vec![("From the command", way.into())],
        );
    }
    if rule.layer != Layer::L4 {
        return ("", Vec::new());
    }
    let plan = tcp_destinations(&alone);
    let answering: Vec<u16> = plan
        .destinations
        .into_iter()
        .flat_map(|d| d.ports)
        .collect();
    let by_ssh: Vec<u16> = plan
        .connect_only
        .into_iter()
        .flat_map(|d| d.ports)
        .collect();
    if answering.is_empty() && by_ssh.is_empty() {
        let way = "nothing answers for it in the sandbox, so the client has to open a tunnel \
                   through the proxy itself";
        return (
            ", through a tunnel only",
            vec![("From the command", way.into())],
        );
    }
    let named = |held: &[u16]| {
        let word = if held.len() == 1 { "port" } else { "ports" };
        let held = held.iter().map(|port| (*port, *port)).collect();
        format!("{word} {}", numbers(&Ports::Ranges(held)))
    };
    let mut ways = Vec::new();
    if !answering.is_empty() {
        let whose = match on_loopback(&rule.kind) {
            true => ", and finds the service of this machine",
            false => "",
        };
        let ports = named(&answering);
        ways.push((
            "From the command",
            format!("connects to {ports} as it would outside a sandbox{whose}"),
        ));
    }
    if !by_ssh.is_empty() {
        let ports = named(&by_ssh);
        ways.push((
            "With ssh",
            format!(
                "gets to {ports} as it would outside a sandbox. Another client has to open a \
                 tunnel through the proxy itself"
            ),
        ));
    }
    ("", ways)
}

/// Whether a rule names a loopback host, which is this machine's for the proxy that dials it.
fn on_loopback(kind: &RuleKind) -> bool {
    match kind {
        RuleKind::Ip(ip, _) => ip.is_loopback(),
        RuleKind::Host(host, _) => proxy_exempt(host),
        RuleKind::Url { .. } | RuleKind::Subdomain(..) | RuleKind::Regex { .. } => false,
    }
}

/// One program: how it is found, who may start it, and what it may start in turn.
fn started(text: &str, caller: Option<&str>) -> Json {
    if let Some(why) = spawn_entry_fault(text) {
        let why = why.trim_end_matches('.');
        return fault(text, "not saved", &format!("sbx does not save it: {why}."));
    }
    let entry = text.trim();
    let rule = ProcRule::new(entry);
    if rule.pattern().is_empty() {
        return fault(text, "matches nothing", "No program has this path.");
    }
    let every = every(&rule);
    let pattern = rule.pattern().contains(['*', '?']);
    let (gist, programs) = match rule.on_path() {
        _ if every => ("every program", "every program".to_string()),
        true => named(&rule),
        false => (
            "the one its sandbox has",
            format!(
                "{entry}, the one found on the PATH of the task's sandbox as it starts. A file of \
                 that name elsewhere is refused. The task does not run if there is none"
            ),
        ),
    };
    let who = caller.unwrap_or("the command");
    let effect = match (every, pattern) {
        (true, _) => format!("{who} may start any, so the list stops nothing"),
        (false, true) => format!(
            "{who} may start it. If it is a script, the program its first line names has to be \
             listed too"
        ),
        (false, false) => format!(
            "{who} may start it. If it is a script, {who} may start the program its first line \
             names too"
        ),
    };
    let mut facts = vec![
        ("Programs", programs),
        ("Effect", effect),
        (
            "In turn",
            "it starts nothing, unless what it may run in turn is listed. One that is the same \
             program file as the command, or as the interpreter of its script, may start what the \
             command may"
                .into(),
        ),
    ];
    if names_an_interpreter(basename(entry)) {
        facts.push((
            "Worth a look",
            "it lets an interpreter run, which does much of what other programs do without \
             starting one. Nothing checks that"
                .into(),
        ));
    }
    row(text, gist, every, &facts)
}

/// One closed file, or several, that the task may read.
fn opened(text: &str) -> Json {
    let entry = match validate_entry(text) {
        Ok(entry) => entry,
        Err(why) => {
            let why = format!("sbx does not save it: the entry {why}.");
            return fault(text, "not saved", &why);
        }
    };
    let entry = entry.trim_end_matches('/');
    let (gist, covers) = covered(entry);
    let mut facts = vec![
        ("Covers", covers),
        (
            "In the task's sandbox",
            "it can be read, if the unreadable files of the project include it. If they do not, \
             the entry changes nothing. A file closed through a link is named by where it is, not \
             by the link"
                .into(),
        ),
    ];
    if entry.contains('/') {
        facts.push((
            "Worth a look",
            "if its folder is closed as a whole, the entry has to name the folder: the files in \
             it do not open one by one"
                .into(),
        ));
    }
    row(text, &gist, false, &facts)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;
    use super::*;
    use crate::allowlist::{Decision, L4Decision};
    use crate::config::fspolicy::FsPolicy;
    use crate::proc_policy::{CallerGraph, ProcPolicy, Verdict};
    use crate::sandbox::fsmask::{Decoys, expand, task_mounts};
    use crate::testutil::TmpDir;

    /// A task's proxy takes a destination for every method, whatever the apps of the machine keep
    /// to, and knows nothing of the session's credentials.
    #[test]
    fn a_task_destination_is_told_as_its_own_proxy_decides() {
        let desk = Desk::new();
        desk.write_global(
            "sbx.toml",
            "[secret.\"a.test\"]\nfrom = \"env://TOKEN\"\nheader = \"Authorization\"\ntype = \"bearer\"\n",
        );
        let told = &desk.told("tasks", "network", json!({}), &["a.test"])[0];
        assert_eq!(told["gist"], "every method");
        assert_eq!(
            fact(told, "Methods"),
            Some("every method, but no WebSocket")
        );
        assert_eq!(
            fact(told, "Connection"),
            Some("HTTPS, which the proxy reads")
        );
        assert_eq!(fact(told, "From the command"), None);
        assert_eq!(fact(told, "Worth a look"), None);
        let alone = |entry| EgressPolicy::new(vec![classify(entry).unwrap()], vec![]);
        for (method, allowed) in [("GET", true), ("DELETE", true), ("WS", false)] {
            let policy = alone("a.test");
            let decision = policy.explain("a.test", 443, "/", method);
            assert_eq!(
                matches!(decision, Decision::AllowedBy(_)),
                allowed,
                "{method}"
            );
        }
        let told = &desk.told("tasks", "network", json!({}), &["re:.*"])[0];
        assert_eq!(told["wide"], true, "{told}");
    }

    /// One destination, what its line adds, each way to it, and the ports that have a listener and
    /// those ssh alone is wired for.
    type Way = (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static [u16],
        &'static [u16],
    );

    const WAYS: &[Way] = &[
        (
            "tcp://db.test:5432",
            "raw TCP",
            &[(
                "From the command",
                "connects to port 5432 as it would outside a sandbox",
            )],
            &[5432],
            &[],
        ),
        (
            "tcp://localhost:6379",
            "raw TCP",
            &[(
                "From the command",
                "connects to port 6379 as it would outside a sandbox, and finds the service of \
                 this machine",
            )],
            &[6379],
            &[],
        ),
        (
            "tcp://127.0.0.1:6379",
            "raw TCP",
            &[(
                "From the command",
                "connects to port 6379 as it would outside a sandbox, and finds the service of \
                 this machine",
            )],
            &[6379],
            &[],
        ),
        (
            "tcp://git.test:22",
            "raw TCP",
            &[(
                "With ssh",
                "gets to port 22 as it would outside a sandbox. Another client has to open a \
                 tunnel through the proxy itself",
            )],
            &[],
            &[22],
        ),
        (
            "tcp://git.test:22,8022,9022",
            "raw TCP",
            &[
                (
                    "From the command",
                    "connects to ports 8022 and 9022 as it would outside a sandbox",
                ),
                (
                    "With ssh",
                    "gets to port 22 as it would outside a sandbox. Another client has to open a \
                     tunnel through the proxy itself",
                ),
            ],
            &[8022, 9022],
            &[22],
        ),
        ("tcp://db.test:*", TUNNELLED, &[NO_ANSWER], &[], &[]),
        ("tcp://db.test:5000-5010", TUNNELLED, &[NO_ANSWER], &[], &[]),
        ("tcp://10.0.0.5:5432", TUNNELLED, &[NO_ANSWER], &[], &[]),
        ("tcp://localhost:18043", TUNNELLED, &[NO_ANSWER], &[], &[]),
    ];

    const TUNNELLED: &str = "raw TCP, through a tunnel only";
    const NO_ANSWER: (&str, &str) = (
        "From the command",
        "nothing answers for it in the sandbox, so the client has to open a tunnel through the \
         proxy itself",
    );

    #[test]
    fn a_raw_destination_is_told_by_what_answers_for_it_in_the_sandbox() {
        let desk = Desk::new();
        for (entry, gist, ways, listening, by_ssh) in WAYS {
            let told = &desk.told("tasks", "network", json!({}), &[entry])[0];
            assert_eq!(told["gist"], *gist, "{entry}");
            for name in ["From the command", "With ssh"] {
                let says = ways.iter().find(|way| way.0 == name).map(|way| way.1);
                assert_eq!(fact(told, name), says, "{entry}: {name}");
            }
            let rule = classify(entry).unwrap();
            let policy = EgressPolicy::new(vec![rule], vec![]);
            let plan = tcp_destinations(&policy);
            let open: Vec<u16> = plan
                .destinations
                .into_iter()
                .flat_map(|d| d.ports)
                .collect();
            let ssh: Vec<u16> = plan
                .connect_only
                .into_iter()
                .flat_map(|d| d.ports)
                .collect();
            assert_eq!((&open[..], &ssh[..]), (*listening, *by_ssh), "{entry}");
        }
        // One with no listener is open all the same to a client that asks the proxy.
        let policy = EgressPolicy::new(vec![classify("tcp://10.0.0.5:5432").unwrap()], vec![]);
        let asked = policy.l4_decision("10.0.0.5", 5432);
        assert!(matches!(asked, L4Decision::Splice(_)));
    }

    #[test]
    fn a_loopback_destination_most_clients_miss_is_told_as_such() {
        let desk = Desk::new();
        for (entry, missed) in [
            ("localhost", true),
            ("http://127.0.0.1:8080", true),
            ("tcp://localhost:8080", false),
            ("a.test", false),
        ] {
            let told = &desk.told("tasks", "network", json!({}), &[entry])[0];
            let gist = told["gist"].as_str().unwrap();
            assert_eq!(gist.contains("missed by most clients"), missed, "{gist}");
            let policy = EgressPolicy::new(vec![classify(entry).unwrap()], vec![]);
            let held = unreachable_loopback_rules(&policy);
            assert_eq!(!held.is_empty(), missed, "{entry}");
        }
    }

    /// What becomes of `path` when a caller may start `rule` alone, and is the one or another.
    fn verdict(rule: &str, caller: &str, path: &str) -> Verdict {
        let held = vec![ProcRule::new(rule)];
        let callers = [("/bin/make".to_string(), held)].into();
        ProcPolicy::confined(CallerGraph { callers }).decide(&[caller.to_string()], path)
    }

    #[test]
    fn a_task_program_is_told_by_how_it_is_found() {
        let desk = Desk::new();
        let one = |entry: &str, with| desk.told("tasks", "spawn", with, &[entry])[0].clone();
        let told = one("git", json!({}));
        assert_eq!(told["gist"], "the one its sandbox has");
        assert_eq!(
            fact(&told, "Effect"),
            Some(
                "the command may start it. If it is a script, the command may start the program \
                 its first line names too"
            )
        );
        assert_eq!(fact(&told, "Worth a look"), None);
        let told = one("ssh", json!({ "caller": "git" }));
        // A caller is known by its executable, so one that is the command's own has its list.
        let turn = fact(&told, "In turn").unwrap();
        assert!(
            turn.contains("the same program file as the command"),
            "{turn}"
        );
        let effect = fact(&told, "Effect").unwrap();
        assert!(effect.starts_with("git may start it."), "{effect}");

        // A path is compared as it is written, and nothing it admits starts a program in turn.
        let store = "/nix/store/*/bin/git";
        let told = one(store, json!({}));
        assert_eq!(told["gist"], "paths that match");
        assert_eq!(told["wide"], false);
        let effect = fact(&told, "Effect").unwrap();
        assert!(effect.contains("has to be listed too"), "{effect}");
        let git = "/nix/store/x-git/bin/git";
        assert_eq!(verdict(store, "/bin/make", git), Verdict::Allow);
        assert_eq!(verdict(store, "/bin/make", "/tmp/git"), Verdict::Deny);
        assert_eq!(verdict(store, git, git), Verdict::Deny);
    }

    #[test]
    fn a_pattern_that_confines_nothing_is_marked() {
        let desk = Desk::new();
        for (entry, every) in [
            ("/*", true),
            ("*/*", true),
            ("/usr/*", false),
            ("/", false),
            ("/*/*", false),
        ] {
            let told = &desk.told("tasks", "spawn", json!({}), &[entry])[0];
            assert_eq!(told["wide"], every, "{entry}");
            assert_eq!(told["gist"] == "every program", every, "{entry}");
            let all = ["/x", "/usr/bin/git", "/tmp/a/b/c"]
                .iter()
                .all(|path| verdict(entry, "/bin/make", path) == Verdict::Allow);
            assert_eq!(all, every, "{entry}");
        }
    }

    #[test]
    fn an_interpreter_is_worth_a_look() {
        let desk = Desk::new();
        for (entry, noted) in [
            ("bash", true),
            ("python3.14", true),
            ("/nix/store/*/bin/py*", true),
            ("git", false),
            ("/nix/store/*/bin/git", false),
        ] {
            let told = &desk.told("tasks", "spawn", json!({}), &[entry])[0];
            assert_eq!(fact(told, "Worth a look").is_some(), noted, "{told}");
        }
    }

    #[test]
    fn a_program_entry_that_starts_nothing_is_told_why() {
        let desk = Desk::new();
        for (entry, gist) in [
            ("git*", "not saved"),
            ("ld?", "not saved"),
            (".", "not saved"),
            ("..", "not saved"),
            ("./", "matches nothing"),
            ("*", "not saved"),
            ("**", "not saved"),
            ("", "not saved"),
            ("a\nb", "not saved"),
        ] {
            let told = &desk.told("tasks", "spawn", json!({}), &[entry])[0];
            assert_eq!(told["gist"], gist, "{entry:?}");
            let why = told["fault"].as_str().unwrap();
            assert!(why.ends_with('.') && !why.ends_with(".."), "{why}");
            assert!(!why.contains('\n'), "{why}");
        }
    }

    /// An entry of `unmask` opens what it names among the closed files, and closes over the rest.
    #[test]
    fn an_opened_file_is_told_by_what_it_lifts() {
        let desk = Desk::new();
        let tmp = TmpDir::new();
        let root = tmp.path().canonicalize().unwrap();
        for file in [".env", "secrets/key", "certs/a.pem", "certs/b.pem"] {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        let mut policy = FsPolicy::default();
        for entry in [".env", "secrets/", "certs/*.pem"] {
            policy.deny.push(validate_entry(entry).unwrap());
        }
        let expanded = expand(&root, &policy, &[], None);
        let decoys = Decoys {
            file: PathBuf::from("/decoy/file"),
            dir: PathBuf::from("/decoy/dir"),
        };
        let closed = |unmask: &[String]| -> Vec<PathBuf> {
            let (mounts, _) = task_mounts(&expanded, &decoys, &root, unmask);
            let within = |at: &Path| at.strip_prefix(&root).unwrap().to_path_buf();
            let mut held: Vec<PathBuf> = mounts.iter().map(|mask| within(mask.dest())).collect();
            held.sort();
            held
        };
        let all = closed(&[]);
        for (entry, gist, look, opens) in [
            (".env", "at the top of the project", false, &[".env"][..]),
            ("secrets/", "at the top of the project", false, &["secrets"]),
            ("secrets/key", "in secrets", true, &[]),
            ("certs/a.pem", "in certs", true, &["certs/a.pem"]),
            (
                "certs/*.pem",
                "names that match, in certs",
                true,
                &["certs/a.pem", "certs/b.pem"],
            ),
            ("other", "at the top of the project", false, &[]),
        ] {
            let told = &desk.told("tasks", "unmask", json!({}), &[entry])[0];
            assert_eq!(told["gist"], gist, "{entry}");
            assert_eq!(fact(told, "Worth a look").is_some(), look, "{entry}");
            let left = closed(&[validate_entry(entry).unwrap()]);
            let opened: Vec<_> = all.iter().filter(|path| !left.contains(path)).collect();
            let opens: Vec<PathBuf> = opens.iter().map(PathBuf::from).collect();
            assert_eq!(opened, opens.iter().collect::<Vec<_>>(), "{entry}");
        }
        // A closed file is known by where it is, whatever link it was closed through.
        std::os::unix::fs::symlink("secrets/key", root.join("link")).unwrap();
        policy.deny = vec![validate_entry("link").unwrap()];
        let expanded = expand(&root, &policy, &[], None);
        for (entry, held) in [("link", 1), ("secrets/key", 0)] {
            let unmask = [validate_entry(entry).unwrap()];
            let (mounts, _) = task_mounts(&expanded, &decoys, &root, &unmask);
            assert_eq!(mounts.len(), held, "{entry}");
        }
        for told in desk.told("tasks", "unmask", json!({}), &["../x", "/etc/passwd", ""]) {
            assert_eq!(told["gist"], "not saved", "{told}");
        }
    }

    #[test]
    fn a_destination_a_task_cannot_hold_is_told_why_and_paints_nothing() {
        let desk = Desk::new();
        let entries = ["@hosts", "*", "a b", "a\u{202e}.test"];
        for told in desk.told("tasks", "network", json!({}), &entries) {
            assert_eq!(told["gist"], "not a rule", "{told}");
            assert!(!told.to_string().contains('\u{202e}'), "{told}");
        }
    }
}

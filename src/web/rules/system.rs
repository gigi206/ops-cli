//! What one entry of `[seccomp] allow` or of `[devices] allow` gives back.
//!
//! Both lists hold names rather than rules, and an entry sbx does not know loosens nothing: a
//! launch leaves it out and goes on.

use serde::Deserialize;
use serde_json::Value as Json;

use super::{fault, row, sentence};
use crate::config::validate_device_path;
use crate::sandbox::seccomp::{Allow, resolve_allow};

/// The entries of one list to describe.
#[derive(Deserialize)]
pub(in crate::web) struct Listed {
    rules: Vec<String>,
}

/// Describe each entry of a list of system calls, in the order given.
pub(super) fn syscalls(args: &Listed) -> Vec<Json> {
    args.rules.iter().map(|text| syscall(text)).collect()
}

/// Describe each entry of a list of devices, in the order given.
pub(super) fn devices(args: &Listed) -> Vec<Json> {
    args.rules.iter().map(|text| device(text)).collect()
}

/// One entry of system calls, which may hold several, separated by commas.
fn syscall(text: &str) -> Json {
    let calls = text
        .split(',')
        .map(str::trim)
        .filter(|call| !call.is_empty());
    let (mut facts, mut left_out) = (Vec::new(), Vec::new());
    let mut reopened: Vec<&str> = Vec::new();
    for call in calls {
        match resolve_allow(call) {
            Ok((allow, caution)) => {
                facts.push((call, given_back(allow).to_string()));
                let reopens = caution.map(|caution| caution.reopens());
                reopened.extend(reopens.filter(|reopens| !reopened.contains(reopens)));
            }
            Err(why) => {
                facts.push((call, format!("left out: {why}")));
                left_out.push(why);
            }
        }
    }
    if left_out.len() == facts.len() {
        let why = match left_out.is_empty() {
            true => "it names no system call".into(),
            false => left_out.join("; "),
        };
        return fault(text, "left out", &format!("A launch leaves it out: {why}."));
    }
    let gist = match (left_out.len(), reopened.is_empty()) {
        (0, true) => String::new(),
        (0, false) => "with a known risk".into(),
        (n, _) => format!("{n} of {} left out", facts.len()),
    };
    let wide = !gist.is_empty();
    if !reopened.is_empty() {
        facts.push(("Worth a look", format!("reopens {}", sentence(&reopened))));
    }
    row(text, &gist, wide, &facts)
}

/// How much of a system call an entry gives back.
fn given_back(allow: Allow) -> &'static str {
    match allow {
        Allow::Whole(_) => "given back whole",
        Allow::CloneFlag(_) | Allow::IoctlReq(_) | Allow::SocketFamily(_) => {
            "given back for this use alone"
        }
    }
}

/// One device path, and what stands there on this machine.
fn device(text: &str) -> Json {
    let path = match validate_device_path(text.trim()) {
        Ok(path) => path,
        Err(why) => {
            let why = format!("A launch leaves it out: it {why}.");
            return fault(text, "left out", &why);
        }
    };
    // Where the path leads, links followed: what the sandbox gets is what stands there.
    let held = std::fs::canonicalize(&path);
    let folder = held.as_ref().is_ok_and(|held| held.is_dir());
    let (gist, wide, here) = match &held {
        Err(_) => (
            "not on this machine",
            false,
            "nothing there now. A sandbox starts without it".to_string(),
        ),
        Ok(held) if !held.starts_with("/dev") => (
            "leads out of /dev",
            true,
            // As it is written: one through `/proc/self` leads elsewhere for each process.
            match std::fs::read_link(&path) {
                Ok(to) => format!("a link to {}, which the sandbox gets", to.display()),
                Err(_) => "through a link. The sandbox gets what it leads to".into(),
            },
        ),
        Ok(_) if folder => (
            "a folder of devices",
            false,
            "a folder. The sandbox gets every device in it".into(),
        ),
        Ok(_) => ("", false, "there. The sandbox gets it".into()),
    };
    let mut facts = vec![("On this machine", here)];
    if held.is_ok() {
        facts.push((
            "Access",
            "read and write, as far as your account may".into(),
        ));
    }
    row(text, gist, wide, &facts)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::super::api::tests::Desk;
    use super::super::tests::fact;

    #[test]
    fn a_system_call_is_told_by_what_it_gives_back() {
        let desk = Desk::new();
        let entries = [
            "ptrace",
            "clone:newns",
            "umount2",
            "clone:newuser, ioctl:tiocsti,unshare",
            "ptrace,read",
            "socket:vsock",
        ];
        let told = desk.told("syscalls", "allow", json!({}), &entries);
        assert_eq!(told[0]["gist"], "");
        assert_eq!(fact(&told[0], "ptrace"), Some("given back whole"));
        let one_use = fact(&told[1], "clone:newns");
        assert_eq!(one_use, Some("given back for this use alone"));
        assert_eq!(told[1]["wide"], false);
        assert_eq!(told[2]["gist"], "with a known risk");
        assert_eq!(told[2]["wide"], true);
        // Two calls that reopen the same thing are told of it once.
        assert_eq!(
            fact(&told[3], "Worth a look"),
            Some("reopens unprivileged user-namespace creation and terminal input injection")
        );
        let one_family = fact(&told[5], "socket:vsock");
        assert_eq!(one_family, Some("given back for this use alone"));
        assert_eq!(told[5]["gist"], "with a known risk");
        assert_eq!(told[4]["gist"], "1 of 2 left out");
        assert!(fact(&told[4], "read").unwrap().starts_with("left out: "));
        let faults = desk.told(
            "syscalls",
            "allow",
            json!({}),
            &["read", " , ", "a\u{1b}[2J"],
        );
        for told in faults {
            assert_eq!(told["gist"], "left out", "{told}");
            let why = told["fault"].as_str().unwrap();
            assert!(why.starts_with("A launch leaves it out: "), "{told}");
            assert!(!why.contains('\u{1b}'), "{told}");
        }
    }

    #[test]
    fn a_device_is_told_by_what_stands_there() {
        let desk = Desk::new();
        let entries = ["/dev/null", "/dev/pts", "/dev/no-such-device", "/dev/fd"];
        let told = desk.told("devices", "allow", json!({}), &entries);
        assert_eq!(told[0]["gist"], "");
        assert_eq!(told[1]["gist"], "a folder of devices");
        assert_eq!(told[2]["gist"], "not on this machine");
        assert!(told[..3].iter().all(|told| told["wide"] == false));
        assert_eq!(told[3]["wide"], true);
        assert_eq!(
            fact(&told[3], "On this machine"),
            Some("a link to /proc/self/fd, which the sandbox gets")
        );
        assert!(fact(&told[2], "Access").is_none(), "{}", told[2]);
        for told in desk.told(
            "devices",
            "allow",
            json!({}),
            &["/etc/passwd", "/dev/../etc", ""],
        ) {
            assert_eq!(told["gist"], "left out", "{told}");
        }
    }
}

//! What a build of a plugin may do that the one it replaces could not.
//!
//! A manifest carries the grant its plugin runs under, so another build of a plugin may reach more
//! than the installed one: a resolver that read a file and had no network may come back with one. The
//! signature of a store says who published the build, not that its rights are the same, so whoever
//! replaces a plugin is told what it gains.

use super::broker::BrokerSpec;
use super::signer::SignerSpec;
use super::{Plugin, SandboxGrant, quoted_list};
use std::path::{Path, PathBuf};

/// What `after` may do that `before` could not, or all it may do where there is none to compare it
/// with, each as a clause that follows "it may". One clause for each kind of right, naming all that
/// is new under it: what reaches a credential or the network comes first, so that a long list of
/// names does not come before it.
///
/// The grant, and what a broker or a signer declares of itself, are taken apart by the name of each
/// field, so a right added to one of them does not go untold: the build stops until it is placed
/// among those told or those that give nothing.
pub(super) fn gained(before: Option<&Plugin>, after: &Plugin) -> Vec<String> {
    // A plugin of another kind stands elsewhere, and none of its rights compares with what it had.
    let same = before.filter(|before| before.kind() == after.kind());
    let was = before
        .filter(|_| same.is_none())
        .map(|before| format!(", where it was a {}", before.type_token()));
    let mut told = Vec::new();
    match after {
        Plugin::Resolver(now) => {
            let had = match same {
                Some(Plugin::Resolver(had)) => Some(had),
                _ => None,
            };
            if had.is_none_or(|had| had.scheme != now.scheme) {
                let was = had
                    .map(|had| format!(", where it answered for `{}://`", had.scheme))
                    .or(was);
                let was = was.unwrap_or_default();
                told.push(format!("answer for `{}://`{was}", now.scheme));
            }
            grant(had.map(|had| &had.sandbox), &now.sandbox, &mut told);
        }
        Plugin::Broker(now) => {
            let had = match same {
                Some(Plugin::Broker(had)) => Some(had),
                _ => None,
            };
            if had.is_none() {
                told.push(format!("act as a broker{}", was.unwrap_or_default()));
            }
            broker(had.map(|had| &had.broker), &now.broker, &mut told);
            grant(had.map(|had| &had.sandbox), &now.sandbox, &mut told);
        }
        Plugin::Signer(now) => {
            let had = match same {
                Some(Plugin::Signer(had)) => Some(had),
                _ => None,
            };
            if had.is_none() {
                told.push(format!("act as a signer{}", was.unwrap_or_default()));
            }
            signer(had.map(|had| &had.signer), &now.signer, &mut told);
            grant(had.map(|had| &had.sandbox), &now.sandbox, &mut told);
        }
    }
    told
}

/// Tell the names of `now` that none of `had` is, after `clause`, when there are some.
fn names(clause: &str, now: &[String], had: &[&[String]], told: &mut Vec<String>) {
    let new = |name: &&String| !had.iter().any(|had| had.contains(name));
    let new: Vec<String> = now.iter().filter(new).cloned().collect();
    if !new.is_empty() {
        told.push(format!("{clause} {}", quoted_list(&new)));
    }
}

/// What the grant `now` gives that `had` did not.
fn grant(had: Option<&SandboxGrant>, now: &SandboxGrant, told: &mut Vec<String>) {
    let none = SandboxGrant::default();
    let had = had.unwrap_or(&none);
    let SandboxGrant {
        programs,
        allow_paths,
        allow_env,
        mask_paths,
        allow_env_paths,
        network,
        state,
        brokers,
    } = now;
    if *network && !had.network {
        told.push("reach the network".into());
    }
    let shown = |paths: Vec<&PathBuf>| -> Vec<String> {
        paths.iter().map(|p| p.display().to_string()).collect()
    };
    // A path below one it had is told as well: what is bound for it is what it leads to, which can
    // stand outside the directory it is in.
    let read = allow_paths.iter().filter(|p| !had.allow_paths.contains(p));
    names("read", &shown(read.collect()), &[], told);
    // A mask hides, so one that is gone gives: the path is read again where the grant still reaches
    // it and nothing else hides it.
    let under = |path: &Path, among: &[PathBuf]| among.iter().any(|of| path.starts_with(of));
    let seen =
        (had.mask_paths.iter()).filter(|path| !under(path, mask_paths) && under(path, allow_paths));
    let seen = shown(seen.collect());
    if !seen.is_empty() {
        told.push(format!(
            "read {}, which was hidden from it",
            quoted_list(&seen)
        ));
    }
    names(
        "read the paths these variables hold:",
        allow_env_paths,
        &[&had.allow_env_paths],
        told,
    );
    // A variable whose value was bound was passed as well.
    names(
        "read these variables:",
        allow_env,
        &[&had.allow_env, &had.allow_env_paths],
        told,
    );
    names("run these programs:", programs, &[&had.programs], told);
    names("go through these brokers:", brokers, &[&had.brokers], told);
    if *state && !had.state {
        told.push("keep files from one run to the next".into());
    }
}

/// What a broker is given by `now` that `had` did not give it.
fn broker(had: Option<&BrokerSpec>, now: &BrokerSpec, told: &mut Vec<String>) {
    let BrokerSpec {
        cage_env,
        cage_env_dir,
        uses_secret,
        inspect_replies,
        // How its protocol is spoken, what it is refused with, and where its clients look for the
        // socket: each serves the resource a config names, and reaches nothing else.
        socket_name: _,
        at_host_path: _,
        framing: _,
        max_frame: _,
        deny_frame: _,
        host_greets: _,
        host_deadline: _,
    } = now;
    if *uses_secret && had.is_none_or(|had| !had.uses_secret) {
        told.push("send the credential configured for it, which it cannot read".into());
    }
    if *inspect_replies && had.is_none_or(|had| !had.inspect_replies) {
        told.push("read what the service answers".into());
    }
    let sets = [cage_env.as_slice(), cage_env_dir].concat();
    let set: Vec<&[String]> = had
        .iter()
        .flat_map(|had| [had.cage_env.as_slice(), had.cage_env_dir.as_slice()])
        .collect();
    names("set these variables in the cage:", &sets, &set, told);
}

/// What a signer is given by `now` that `had` did not give it.
fn signer(had: Option<&SignerSpec>, now: &SignerSpec, told: &mut Vec<String>) {
    let SignerSpec {
        sets_headers,
        sees_headers,
        reads_secret,
        body_digest,
    } = now;
    if *reads_secret && had.is_none_or(|had| !had.reads_secret) {
        told.push("read the credential itself".into());
    }
    // One header, however its name is spelled.
    let new = |now: &[String], had: Option<&Vec<String>>| -> Vec<String> {
        let had = had.map_or(&[][..], Vec::as_slice);
        let held = |name: &String| had.iter().any(|h| crate::sandbox::header_name_eq(h, name));
        now.iter().filter(|name| !held(name)).cloned().collect()
    };
    let sets = new(sets_headers, had.map(|had| &had.sets_headers));
    names("set these headers:", &sets, &[], told);
    let sees = new(sees_headers, had.map(|had| &had.sees_headers));
    names("read these headers:", &sees, &[], told);
    if let Some(digest) = body_digest
        && had.is_none_or(|had| had.body_digest != Some(*digest))
    {
        told.push(format!(
            "read the {} digest of what a request carries",
            digest.name()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::{Expansion, admit_manifest};

    /// The plugin a manifest of `lines` declares.
    fn plugin(lines: &str) -> Plugin {
        let exp = Expansion {
            home: Some("/home/u".into()),
            runtime: Some("/run/user/1000".into()),
        };
        let raw = toml::from_str(&format!("name = \"p\"\nexec = \"run\"\n{lines}")).unwrap();
        admit_manifest(Path::new("/plugins/p"), raw, &exp, &mut Vec::new()).unwrap()
    }

    fn told(before: &str, after: &str) -> Vec<String> {
        gained(Some(&plugin(before)), &plugin(after))
    }

    const RESOLVER: &str = "type = \"resolver\"\nscheme = \"p\"\n[sandbox]\n";
    const BROKER: &str = "type = \"broker\"\n[broker]\ncage_env = [\"SOCK\"]\n\
                          framing = \"length-u32-be\"\nmax_frame = 4096\n";
    const SIGNER: &str = "type = \"signer\"\n[signer]\nsets_headers = [\"Authorization\"]\n";

    /// Each right a manifest gives is told when the build before did not have it, and is not when it
    /// did, or when it is the one that lost it.
    #[test]
    fn each_right_a_build_gains_is_told_and_one_it_had_is_not() {
        for (kind, right, gain) in [
            (RESOLVER, "network = true", "reach the network"),
            (
                RESOLVER,
                "state = true",
                "keep files from one run to the next",
            ),
            (
                RESOLVER,
                "programs = [\"gpg\", \"pass\"]",
                "run these programs: `gpg`, `pass`",
            ),
            (
                RESOLVER,
                "allow_paths = [\"~/.x\", \"/y\"]",
                "read `/home/u/.x`, `/y`",
            ),
            (RESOLVER, "allow_env = [\"A\"]", "read these variables: `A`"),
            (
                RESOLVER,
                "allow_env_paths = [\"A\"]",
                "read the paths these variables hold: `A`",
            ),
            (
                RESOLVER,
                "brokers = [\"gpg-agent\"]",
                "go through these brokers: `gpg-agent`",
            ),
            (
                BROKER,
                "uses_secret = true",
                "send the credential configured for it, which it cannot read",
            ),
            (
                BROKER,
                "inspect_replies = true",
                "read what the service answers",
            ),
            (
                BROKER,
                "cage_env_dir = [\"DIR\"]",
                "set these variables in the cage: `DIR`",
            ),
            (
                BROKER,
                "[sandbox]\nprograms = [\"gpg\"]",
                "run these programs: `gpg`",
            ),
            (SIGNER, "reads_secret = true", "read the credential itself"),
            (
                SIGNER,
                "sees_headers = [\"Date\"]",
                "read these headers: `Date`",
            ),
            (
                SIGNER,
                "body_digest = \"sha256\"",
                "read the sha256 digest of what a request carries",
            ),
            (
                SIGNER,
                "[sandbox]\nprograms = [\"gpg\"]",
                "run these programs: `gpg`",
            ),
        ] {
            let with = format!("{kind}{right}\n");
            assert_eq!(told(kind, &with), [gain], "{right}");
            assert_eq!(told(&with, &with), [""; 0], "{right}");
            assert_eq!(told(&with, kind), [""; 0], "{right}");
        }
    }

    /// Of a list, what is new is told and the rest is not. A header is the same one however it is
    /// spelled, and a variable that names a path was read already.
    #[test]
    fn of_a_list_what_is_new_is_told() {
        let of = |kind: &str, line: &str| format!("{kind}{line}\n");
        let two = told(
            &of(RESOLVER, "programs = [\"a\"]"),
            &of(RESOLVER, "programs = [\"b\", \"a\", \"c\"]"),
        );
        assert_eq!(two, ["run these programs: `b`, `c`"]);
        let sees = |names: &str| of(SIGNER, &format!("sees_headers = [{names}]"));
        assert_eq!(told(&sees("\"X-Date\""), &sees("\"x_date\"")), [""; 0]);
        let sets = SIGNER.replace("\"Auth", "\"X-Date\", \"auth");
        assert_eq!(told(SIGNER, &sets), ["set these headers: `X-Date`"]);
        let path = of(RESOLVER, "allow_env_paths = [\"A\"]");
        assert_eq!(told(&path, &of(RESOLVER, "allow_env = [\"A\"]")), [""; 0]);
    }

    /// A path hidden no more is one that is read, unless something else hides it still or nothing
    /// the build is given reaches it.
    #[test]
    fn a_path_no_longer_hidden_is_told_where_it_is_read() {
        let of = |paths: &str, masks: &str| {
            format!("{RESOLVER}allow_paths = [{paths}]\nmask_paths = [{masks}]\n")
        };
        let before = of("\"/k\"", "\"/k/a/b\"");
        let seen = "read `/k/a/b`, which was hidden from it";
        assert_eq!(told(&before, &of("\"/k\"", "")), [seen]);
        assert_eq!(told(&before, &of("\"/k\"", "\"/k/a\"")), [""; 0]);
        let longer = of("\"/k\"", "\"/k/a/bc\"");
        assert_eq!(told(&before, &longer), [seen]);
        let seen = "read `/k/a/bc`, which was hidden from it";
        assert_eq!(told(&longer, &before), [seen]);
        assert_eq!(told(&before, &of("", "")), [""; 0]);
    }

    /// A build that answers for another scheme says so. One of another kind has all its rights told,
    /// as one with nothing to compare it with has.
    #[test]
    fn a_change_of_kind_or_of_scheme_is_told_first() {
        let reads = format!("{RESOLVER}network = true\nallow_paths = [\"/y\"]\n");
        let other = reads.replace("scheme = \"p\"", "scheme = \"q\"");
        let answers = "answer for `q://`, where it answered for `p://`";
        assert_eq!(told(&reads, &other), [answers]);

        let broker = format!("{BROKER}[sandbox]\nallow_paths = [\"/y\"]\n");
        let set = "set these variables in the cage: `SOCK`";
        let acts = "act as a broker, where it was a resolver";
        assert_eq!(told(&reads, &broker), [acts, set, "read `/y`"]);
        assert_eq!(
            told(&broker, &reads),
            [
                "answer for `p://`, where it was a broker",
                "reach the network",
                "read `/y`"
            ]
        );
        let signs = "act as a signer, where it was a broker";
        let sets = "set these headers: `Authorization`";
        assert_eq!(told(&broker, SIGNER), [signs, sets]);

        for (alone, told) in [
            (
                reads.as_str(),
                &["answer for `p://`", "reach the network", "read `/y`"][..],
            ),
            (&broker, &["act as a broker", set, "read `/y`"]),
            (SIGNER, &["act as a signer", sets]),
        ] {
            assert_eq!(gained(None, &plugin(alone)), told);
        }
    }

    /// A name is written out, so none can start a line that reads as sbx's, nor end its quotation.
    #[test]
    fn a_name_that_would_misread_is_written_out() {
        for (path, written) in [
            ("/x\\u202e\\ny", "/x\\u{202e}\\x0ay"),
            ("/x`. It may: `y", "/x\\x60. It may: \\x60y"),
        ] {
            let paths = format!("{RESOLVER}allow_paths = [\"{path}\"]\n");
            assert_eq!(told(RESOLVER, &paths), [format!("read `{written}`")]);
        }
    }
}

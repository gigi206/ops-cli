//! `sbx ssh-agent <subcommand>`: the credential lens of a running session — what the cage asked the
//! ssh-agent broker for, and what it got. Currently one subcommand, `logs` (alias `log`), read
//! host-side from the session's decision ring through the shared lens view in [`crate::cli::logs`].

use std::ffi::OsString;
use std::process::ExitCode;

use crate::cli::logs;
use crate::{format_log_time, help, sandbox, style};

/// `sbx ssh-agent <subcommand>`. Currently one subcommand, `logs`; `log` is accepted as an alias.
pub(crate) fn ssh_agent_cmd(args: &[OsString]) -> ExitCode {
    if let Some(code) = help::maybe_help("ssh-agent", args) {
        return code;
    }
    match args.first().and_then(|a| a.to_str()) {
        Some("logs") | Some("log") => agent_logs(&args[1..]),
        // The bare verb prints the page, and a word that names no subcommand, UTF-8 or not, is
        // refused by name.
        _ => crate::cli::unknown_subcommand(&["ssh-agent"], args),
    }
}

/// `sbx ssh-agent logs [<id>] [-n|--lines <N>] [-f|--follow] [--json]`: the signature feed of a
/// running session — every key offered, every signature produced, and everything the broker turned
/// away. A session without a broker is reported as such (distinct from an empty feed): its config
/// grants no key, or its launch could stand none up and said why. See [`crate::cli::logs::run`] for
/// the flags and the follow loop it shares with its sibling lenses.
fn agent_logs(args: &[OsString]) -> ExitCode {
    logs::run(
        args,
        &logs::LogView {
            verb: "ssh-agent logs",
            page: &["ssh-agent", "logs"],
            session_verb: "ssh-agent logs",
            feed: "ssh-agent feed",
            socket: sandbox::sshagent_control::agent_control_socket,
            dir: sandbox::sshagent_control::agent_control_dir,
            read: sandbox::sshagent_control::read_agent_log,
            absent: |pid| {
                format!(
                    "sbx: ssh-agent logs: session {pid} has no ssh-agent broker — its config \
                     grants no key (`[ssh_agent] allow`), or its launch stood none up and said why \
                     when it started."
                )
            },
            write_event: write_agent_event,
        },
    )
}

/// Write one broker decision to `out`: a human line (`hh:mm:ss  kind  detail`) or a JSON object (one
/// per line, so a `--follow` stream is valid NDJSON). Returns the write result so the caller ends
/// cleanly on a closed downstream pipe rather than panicking.
fn write_agent_event(
    out: &mut dyn std::io::Write,
    session_pid: u32,
    e: &sandbox::sshagent_control::AgentEvent,
    json: bool,
    pal: &style::Palette,
) -> std::io::Result<()> {
    if json {
        let obj = serde_json::json!({
            "session_pid": session_pid,
            "seq": e.seq,
            "at_epoch_ms": crate::cli::json_epoch_ms(e.at_epoch_ms),
            "kind": e.kind.token(),
            "detail": e.detail,
        });
        writeln!(out, "{obj}")
    } else {
        let (dim, r) = (pal.dim, pal.reset);
        let time = format_log_time(e.at_epoch_ms);
        writeln!(out, "  {dim}{time}{r}  {:<7}  {}", e.kind.token(), e.detail)
    }
}

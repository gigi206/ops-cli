//! The task client the cage gets: a generated shell script, not sbx.
//!
//! # Why not sbx itself
//!
//! The crossing socket has to be reachable from inside — an agent that cannot reach it cannot
//! invoke a declared operation at all. What crosses *with* it is a choice, and handing over the
//! whole sbx binary would make the cage's safety rest on a **negative** property: that no part of
//! sbx's data directory or config is ever bound, so every subcommand but `task` has nothing to act
//! on. Nothing would enforce that. A cage already binds the project, the app homes and the tool
//! pools; one more mount touching the data directory would turn an inert binary into a live one
//! with no test failing.
//!
//! So the cage gets a client that **cannot** express anything else: three verbs, one socket, and a
//! default branch that refuses every other word. The property is positive and readable in one
//! script rather than asserted about a binary.
//!
//! # Why a script rather than a second binary
//!
//! Every ingredient is already in the cage unconditionally: the shell, coreutils, and `socat` (the
//! egress forwarder, carried in every cage regardless of network posture). The wire protocol frames
//! payloads by length in both directions, so it needs no parser beyond `read` and a byte copy. A
//! script is therefore generated at launch from this module — nothing to compile, embed, pin or
//! ship, and no build in which the client is accidentally missing.
//!
//! # The drift this must not have
//!
//! Sharing one binary would buy one real property: client and server could never disagree about the
//! wire. That is paid back here by testing the generated script against the **real** plane and the
//! **real** response writer, so a change to either side fails a test rather than reaching a user.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

/// How much longer than the longest operation the client waits for an answer: for what an invocation
/// does around its command, which its `timeout` does not count (a credential resolved, a proxy
/// started). Far past either, so that reaching it means a plane that is stuck.
const ANSWER_MARGIN: Duration = Duration::from_secs(24 * 60 * 60);

/// Quote a path for the script. Store paths never contain a quote, but a generated file that
/// interpolates a path must not depend on that being true.
fn quote(value: &Path) -> String {
    format!("'{}'", value.to_string_lossy().replace('\'', "'\\''"))
}

/// `path` as socat reads it in an address: its separators `:` and `,`, the `!` of its `!!`, the
/// quotes and brackets it pairs, and `\` itself, each escaped with a `\`, so the address names the
/// path as it is. The launch passes a constant that holds none of them.
fn socat_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if matches!(
            c,
            '\\' | '"' | '\'' | ':' | ',' | '!' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Render the in-cage task client.
///
/// Every external command is named by absolute path: the agent owns `PATH` inside the cage, and a
/// client that resolved `head` through it would break — or behave differently — for reasons that
/// have nothing to do with the task plane. The socket is used only inside socat addresses, so it is
/// written as one ([`socat_path`]).
///
/// `longest` is the longest `timeout` an operation of the session declares: the client waits for an
/// answer that long and [`ANSWER_MARGIN`] more.
pub(crate) fn render(
    bash: &Path,
    socat: &Path,
    head: &Path,
    socket: &str,
    longest: Duration,
) -> String {
    format!(
        r##"#!{bash}
# The task client this sandbox exposes. Generated per session by sbx, and deliberately NOT the sbx
# binary: the only words it understands are the declared-operation verbs, so no code that could act
# on sbx's own state is reachable from inside the cage. Every decision — the program a task runs,
# its bounds, its credential, its ceilings — belongs to the plane behind the socket. This frames a
# request and renders the answer, nothing more.
set -u
# The wire frames every payload by BYTE length, so `${{#value}}` must count bytes rather than
# characters. Without this a non-ASCII parameter would announce fewer bytes than it writes and
# desynchronise the stream.
LC_ALL=C
export LC_ALL

sock={socket}
socat={socat}
head={head}

# How long to keep reading the answer after the request has been written. socat's default is half a
# second: it treats "this side stopped talking" as "the exchange is nearly over" and tears the
# connection down. An operation is a *command being run* on the other end — the default timeout is
# thirty seconds and a declaration may raise it — so at the default this client reads a truncated
# answer for anything but an instant operation, while the same call succeeds host-side. Waiting is
# safe: the plane closes the connection when the operation ends, and a plane that died closes it too.
# The bound is the longest timeout this session declares and a day more, so it is only ever reached
# by a plane that is alive and stuck.
wait_for_answer={wait_for_answer}

die() {{
    printf 'sbx: %s\n' "$1" >&2
    exit "$2"
}}

unreachable() {{
    printf 'sbx: task: cannot reach the task plane\n' >&2
    printf '       the session may have ended, or its config declares no `[task.<name>]`.\n' >&2
    exit 1
}}

# The plane answered and the answer stopped early. Distinct from never reaching it: the operation may
# well have run, so the one thing this must not do is invent an exit code for it.
truncated_answer() {{
    printf 'sbx: task run: the answer from the task plane stopped early\n' >&2
    printf '       the operation may have run; its result is unknown.\n' >&2
    exit 1
}}

# The caller's own output took no more of the operation's. What is left on descriptor 3 is what the
# command printed, not the plane's answer, so nothing reads on: a line of it that said `exit 0` would
# become the operation's exit code. The status is `$head`'s. 141 is a reader that left (`… | sed 1q`),
# which ends this client as it ends any program, without a word.
unwritten() {{
    exec 3<&-
    [ "$1" = 141 ] && exit 141
    printf 'sbx: task run: the output could not be written; the operation has run\n' >&2
    exit 1
}}

usage() {{
    printf 'sbx task — the declared operations this sandbox offers\n\n' >&2
    printf 'Usage:\n' >&2
    printf '  sbx task list                           what this session offers\n' >&2
    printf '  sbx task secrets                        the credentials they carry\n' >&2
    printf '  sbx task run <name> [-p KEY=VALUE]...   invoke one\n' >&2
}}

# A task name and a parameter key travel on a header line, which spaces and newlines delimit.
# Refusing the rest of the character set here turns a request that would desynchronise the stream
# into a local error, rather than a puzzling refusal from the far side.
safe_word() {{
    case $1 in
        '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    return 0
}}

# The bare word `list`/`secrets` take is an **operation name**, exactly as on the host, where it
# narrows the listing to that one. It was read as a session id here and dropped, so `sbx task list
# build` showed the whole inventory in the cage and only `build` on the host, from one command,
# with nothing said. Echoed back through `filter` and applied by `inventory`. A flag is refused: it
# would name something this client does not do (`--session` among them, which a cage cannot answer:
# it reaches one plane, its own).
check_inventory_args() {{
    local verb=$1 arg seen=0
    shift
    filter=
    for arg in "$@"; do
        case $arg in
            -*) die "task $verb: unexpected argument \"$arg\"" 2 ;;
            *)
                [ "$seen" = 0 ] || die "task $verb: unexpected argument \"$arg\"" 2
                safe_word "$arg" || die "task $verb: \"$arg\" is not an operation name" 2
                filter=$arg
                seen=1
                ;;
        esac
    done
}}

# `LIST` and `SECRETS` answer with `<prefix> <tab-separated fields>` lines and close with `ok`. The
# response is plain text bounded by the inventory's size, so it is read in one go; only `run` needs
# byte-exact streaming.
inventory() {{
    local command=$1 prefix=$2 empty=$3 verb=$4 response line shown=0 known= name=
    response=$(printf '%s\n' "$command" | "$socat" -t "$wait_for_answer" - "UNIX-CONNECT:$sock" 2>/dev/null) ||
        unreachable
    # Finished on `ok`, or on the `err` that stands in its place. Anything else was cut short, and is
    # refused before a row of it is printed: a partial listing reads as a whole one, and an empty
    # answer as a session that declares nothing.
    case $'\n'$response in
        *$'\nok' | *$'\nerr '*) ;;
        *) die "task $verb: the answer from the task plane stopped early" 1 ;;
    esac
    while IFS= read -r line; do
        case $line in
            ok) break ;;
            'err '*) die "task: ${{line#err }}" 1 ;;
            "$prefix "*)
                line=${{line#"$prefix "}}
                # The operation this row is about, for the filter and for the "what IS here" list.
                # The two answers name it in different places, as the host's own two filters do: a
                # `LIST` row leads with the name, a `SECRETS` row carries a `task=<name>` field
                # among the rest. That field is looked for between the variable's name and the
                # trailing description, split on the tabs that delimit them, as the host reads it:
                # the description is free text, which may say `task=<name>` in a sentence or hold a
                # word the shell would expand into file names.
                if [ "$command" = LIST ]; then
                    name=${{line%%$'\t'*}}
                else
                    name=
                    local fields i
                    IFS=$'\t' read -r -a fields <<< "$line"
                    for (( i = 1; i < ${{#fields[@]}} - 1; i++ )); do
                        case ${{fields[i]}} in task=*) name=${{fields[i]#task=}} ;; esac
                    done
                fi
                case " $known " in
                    *" $name "*) ;;
                    *) known="${{known:+$known, }}$name" ;;
                esac
                [ -z "$filter" ] || [ "$name" = "$filter" ] || continue
                shown=1
                printf '%s\n' "${{line//$'\t'/  }}"
                ;;
        esac
    done <<< "$response"
    if [ "$shown" = 0 ]; then
        # A filter that matched nothing is not the same answer as an empty inventory, and the host
        # says which: "did I misspell it, or is it not declared?" is answered by the list.
        if [ -n "$filter" ] && [ -n "$known" ]; then
            printf 'sbx: task %s: no operation "%s" here\n' "$verb" "$filter" >&2
            printf '       declared here: %s\n' "$known" >&2
            exit 2
        fi
        printf '%s\n' "$empty"
    fi
    exit 0
}}

# Copy one length-framed stream from the response to a file descriptor. `-1` means the declaration
# hides that stream: nothing follows it, not even a framing newline. `head` reads exactly the
# announced count from the pipe, so the bytes reach the caller untouched — a payload carrying NUL or
# the protocol's own keywords is copied, never interpreted.
copy_stream() {{
    local len=$1 fd=$2
    [ "$len" = '-1' ] && return 0
    case $len in
        '' | *[!0-9]*) unreachable ;;
    esac
    if [ "$len" -gt 0 ]; then
        if [ "$fd" = 1 ]; then
            "$head" -c "$len" <&3
        else
            "$head" -c "$len" <&3 >&2
        fi || unwritten "$?"
    fi
    # The payload is followed by a newline that frames it and is not part of it. An empty payload
    # still carries one, so it is consumed unconditionally and the next header line starts clean.
    IFS= read -r -u 3 _ || true
}}

run_task() {{
    local name='' kind kv key value i=0
    local kinds=() pairs=()
    while [ $# -gt 0 ]; do
        case $1 in
            --param | -p | --env | -e)
                case $1 in
                    --param | -p) kind=param ;;
                    *) kind=env ;;
                esac
                [ $# -ge 2 ] || die "task run: \`$1\` needs KEY=VALUE" 2
                kv=$2
                case $kv in
                    ?*=*) ;;
                    *) die "task run: \`$1 $kv\` is not KEY=VALUE" 2 ;;
                esac
                key=${{kv%%=*}}
                safe_word "$key" || die "task run: \`$key\` is not a usable name" 2
                kinds+=("$kind")
                pairs+=("$kv")
                shift 2
                ;;
            --session)
                # One plane is reachable from here, so the id is accepted and ignored.
                [ $# -ge 2 ] || die 'task run: `--session` needs a session id' 2
                case $2 in
                    -*) die "task run: \`--session\` needs a session id, and \`$2\` is an option" 2 ;;
                esac
                shift 2
                ;;
            -*) die "task run: unexpected argument \"$1\"" 2 ;;
            *)
                [ -z "$name" ] || die "task run: unexpected argument \"$1\"" 2
                name=$1
                shift
                ;;
        esac
    done
    [ -n "$name" ] || die 'task run: name the operation to run' 2
    safe_word "$name" || die "task run: \`$name\` is not an operation name" 2

    # The whole request is known before any of the answer is, so it is written in one direction and
    # the reply read back from the same connection — no interleaving to get wrong.
    exec 3< <(
        exec "$socat" -t "$wait_for_answer" - "UNIX-CONNECT:$sock" 2>/dev/null < <(
            printf 'RUN %s\n' "$name"
            i=0
            while [ "$i" -lt "${{#pairs[@]}}" ]; do
                kv=${{pairs[$i]}}
                value=${{kv#*=}}
                printf '%s %s %s\n' "${{kinds[$i]}}" "${{kv%%=*}}" "${{#value}}"
                printf '%s\n' "$value"
                i=$((i + 1))
            done
            printf 'run\n'
        )
    )
    # `$socat` itself, whose status is read below when the answer is incomplete. It holds the
    # connection, whose end is what tells the plane that nobody waits for the operation any more, so
    # it ends with this client: a signal that ends this one alone would leave it waiting.
    plane=$!
    trap 'kill "$plane" 2>/dev/null' EXIT

    local line heard=0 complete=0 code=0 redacted=0 truncated=0 timed_out=0 stopped=0 elapsed=0 nonce='' refused='' more=0 output=''
    while IFS= read -r -u 3 line; do
        heard=1
        case $line in
            ok) complete=1; break ;;
            'err '*)
                # A refusal is not the command failing: nothing ran. 125 keeps the two tellable
                # apart, the convention `env` uses for the same distinction.
                exec 3<&-
                die "task run: ${{line#err }}" 125
                ;;
            'exit '*) code=${{line#exit }} ;;
            'redacted '*) redacted=${{line#redacted }} ;;
            'truncated '*) truncated=${{line#truncated }} ;;
            'timed-out '*) timed_out=${{line#timed-out }} ;;
            'stopped '*) stopped=${{line#stopped }} ;;
            'elapsed-ms '*) elapsed=${{line#elapsed-ms }} ;;
            'nonce '*) nonce=${{line#nonce }} ;;
            'refused-exec '*) refused="$refused${{line#refused-exec }}
" ;;
            'refused-more '*) more=${{line#refused-more }} ;;
            'output '*) output=${{line#output }} ;;
            'stdout '*) copy_stream "${{line#stdout }}" 1 ;;
            'stderr '*) copy_stream "${{line#stderr }}" 2 ;;
        esac
    done
    exec 3<&-
    trap - EXIT
    # A response that stopped before `ok` was cut short; reporting the command's exit code from a
    # truncated answer would be inventing a result. Unless none of it ever came: `$socat` exits 1 on
    # a connect that does not happen (a missing socket, a refused one, a plane that reset before it
    # read the request) and 0 on a plane that read the request and then closed, so an exit of 1 and
    # not a byte of answer mean nothing ran, which is what the host says too. Exactly 1: a `$socat`
    # killed by a signal may have been killed after the request was sent, and the operation it asked
    # for may have run. A last line without its newline is read into `line` as `read` reports the end.
    if [ "$complete" != 1 ]; then
        [ -n "$line" ] && heard=1
        if [ "$heard" = 0 ]; then
            wait "$plane"
            [ "$?" = 1 ] && unreachable
        fi
        truncated_answer
    fi

    [ "$timed_out" = 1 ] &&
        printf 'sbx: warning: the operation was killed at its timeout after %sms\n' "$elapsed" >&2
    # Said out loud for the same reason as the timeout: the result of a stopped operation is a
    # partial one, and an exit code alone would read as the command's own failure.
    [ "$stopped" = 1 ] &&
        printf 'sbx: warning: the operation was stopped after %sms\n' "$elapsed" >&2
    [ "$truncated" = 1 ] &&
        printf 'sbx: warning: the output reached the operation'"'"'s `max_output` and was truncated\n' >&2
    # What the operation was not allowed to run. Said out loud because the refusal is invisible
    # otherwise: the program that was refused decides for itself whether to mention it, and many say
    # nothing — leaving an empty result that reads like a command that simply found nothing.
    # `output` arrives as "<bytes> <path>": where the artifacts are, and how much was written.
    if [ -n "$output" ]; then
        printf 'sbx: the operation wrote %s byte(s) to %s\n' "${{output%% *}}" "${{output#* }}" >&2
    fi
    if [ -n "$refused" ]; then
        printf 'sbx: warning: the operation was not allowed to run:\n' >&2
        # Each line arrives as "<caller> <target>": what may run depends on who is running it, so the
        # target alone would send a reader to add an entry that may already be there.
        printf '%s' "$refused" | while IFS= read -r refusal; do
            [ -n "$refusal" ] && printf '  %s  ->  %s\n' "${{refusal%% *}}" "${{refusal#* }}" >&2
        done
        if [ "$more" = 1 ]; then
            printf '  %s\n' '{refused_more}' >&2
        fi
        printf 'sbx: note: this operation declares `spawn`; list the target there when the caller is the command itself, and under `[task.<name>.exec.<caller>]` otherwise.\n' >&2
    fi
    if [ "$redacted" != 0 ]; then
        if [ -n "$nonce" ]; then
            # With the nonce on, report it: a `${{NAME@nonce}}` in the text is unforgeable only
            # because the nonce arrives out of band, here.
            printf 'sbx: warning: %s credential value(s) were substituted out of the output (this invocation'"'"'s nonce is %s)\n' \
                "$redacted" "$nonce" >&2
        else
            printf 'sbx: warning: %s credential value(s) were substituted out of the output\n' "$redacted" >&2
        fi
    fi

    # The plane writes the command's code here, which a process returns as one byte. A code no
    # process returns (not a run of digits, or one past 255) is a failure, never success: the rule
    # of the host's `exit_byte`, so a response this client cannot trust does not read as a command
    # that worked. The range is tested only once the value is digits, and a test the shell cannot
    # make on a number too long for it fails the same way.
    case $code in
        '' | *[!0-9]*) code=1 ;;
    esac
    [ "$code" -le 255 ] 2>/dev/null || code=1
    exit "$code"
}}

case ${{1-}} in
    task) shift ;;
    *)
        # The refusal is the DEFAULT branch, not a denylist: a verb this client has never heard of
        # is not exposed, so a new sbx subcommand cannot become reachable here by being added.
        printf 'sbx: only the task plane is exposed inside the sandbox — try `sbx task list`\n' >&2
        exit 2
        ;;
esac

case ${{1-}} in
    list | ls)
        shift
        check_inventory_args list "$@"
        inventory LIST task 'no declared operations' list
        ;;
    secrets)
        shift
        check_inventory_args secrets "$@"
        inventory SECRETS secret 'no credentials are carried by the declared operations' secrets
        ;;
    run)
        shift
        run_task "$@"
        ;;
    logs | log)
        # Host-only by construction: the recorded party does not get to read the record.
        die 'task logs: the invocation log is not readable from inside the cage' 2
        ;;
    status | stop)
        # Host-only too, and for a second reason: an invocation id is per session, so a caller here
        # could watch and end an invocation the human at the terminal started — and same-uid leaves
        # nothing to tell the two callers apart. Named rather than left to the unknown-verb branch,
        # because "it does not exist" would send a caller hunting for a spelling that never works.
        die "task $1: watching and stopping operations is host-side only" 2
        ;;
    -h | --help | help | '')
        usage
        exit 2
        ;;
    *) die "task: unknown subcommand \`$1\`" 2 ;;
esac
"##,
        bash = bash.display(),
        socket = quote(Path::new(&socat_path(socket))),
        socat = quote(socat),
        head = quote(head),
        wait_for_answer = longest.saturating_add(ANSWER_MARGIN).as_secs(),
        refused_more = super::task_control::refused_more(),
    )
}

/// Write the client at `path`, replacing any leftover, and make it executable and read-only.
///
/// Mode `0555`: it is bound read-only into the cage anyway, but a file the *host* side cannot
/// accidentally rewrite is one less way for the two to disagree.
pub(crate) fn write(
    path: &Path,
    bash: &Path,
    socat: &Path,
    head: &Path,
    socket: &str,
    longest: Duration,
) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, render(bash, socat, head, socket, longest))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o555))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn rendered() -> String {
        render(
            Path::new("/store/bash/bin/bash"),
            Path::new("/store/socat/bin/socat"),
            Path::new("/store/coreutils/bin/head"),
            "/tmp/sbx-task.sock",
            Duration::from_secs(30),
        )
    }

    // The shebang and every external command are absolute. The agent owns `PATH` inside the cage,
    // so a client that resolved any of them through it would be resolving through the adversary.
    #[test]
    fn every_program_the_client_runs_is_named_by_absolute_path() {
        let script = rendered();
        assert!(script.starts_with("#!/store/bash/bin/bash\n"), "{script}");
        assert!(
            script.contains("socat='/store/socat/bin/socat'"),
            "{script}"
        );
        assert!(
            script.contains("head='/store/coreutils/bin/head'"),
            "{script}"
        );
        // Neither of the two is invoked bare. That nothing else is, [`run_client`] holds the client
        // to, which runs it with a `PATH` that finds nothing.
        for bare in [" socat ", " head ", "$(socat", "`socat"] {
            assert!(
                !script.contains(bare),
                "a bare `{bare}` would resolve through the agent's PATH: {script}"
            );
        }
    }

    // The socket is baked in rather than read from the environment: the agent controls its own
    // environment, and a client that followed `$SBX_TASK_SOCKET` would follow whatever it was
    // pointed at.
    #[test]
    fn the_socket_is_baked_in_not_taken_from_the_environment() {
        let script = rendered();
        assert!(script.contains("sock='/tmp/sbx-task.sock'"), "{script}");
        assert!(
            !script.contains("SBX_TASK_SOCKET"),
            "the client must not resolve its socket through the environment: {script}"
        );
    }

    // The whole point of the split: no word but `task` reaches anything, and the refusal is the
    // default branch rather than a list of denied verbs — so a subcommand added to sbx tomorrow
    // cannot become reachable here by omission.
    #[test]
    fn the_client_exposes_the_task_plane_and_refuses_every_other_word() {
        let script = rendered();
        // The first `case` is the whole gate. Read it back and check what it can match: `task`,
        // and a catch-all that refuses. Anything else appearing here would be a second door.
        let gate = script
            .split_once("case ${1-} in")
            .and_then(|(_, rest)| rest.split_once("esac"))
            .map(|(gate, _)| gate)
            .expect("the client opens with the top-level gate");
        let labels: Vec<&str> = gate
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_suffix(')')
                    .or_else(|| l.trim().split_once(')').map(|(head, _)| head))
            })
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert_eq!(
            labels,
            vec!["task", "*"],
            "the gate must admit `task` and refuse everything else: {gate}"
        );
        assert!(
            gate.contains("only the task plane is exposed"),
            "the refusal must say what is and is not here: {gate}"
        );
    }

    // Byte semantics are load-bearing: `${#value}` announces the length the wire reads back, and
    // under a UTF-8 locale it would count characters and desynchronise the stream.
    #[test]
    fn the_client_pins_byte_semantics_for_payload_lengths() {
        let script = rendered();
        assert!(script.contains("LC_ALL=C"), "{script}");
        assert!(script.contains("${#value}"), "{script}");
    }

    // A path carrying a quote must not be able to end the string it is interpolated into.
    #[test]
    fn an_interpolated_path_cannot_escape_its_quoting() {
        let quoted = quote(&PathBuf::from("/store/it's/bin/socat"));
        assert_eq!(quoted, r"'/store/it'\''s/bin/socat'");
    }

    // The socket reaches socat through its address grammar, which splits on `:` and `,`, stops at
    // `!!`, and pairs quotes and brackets: each of those, and `\`, is escaped, and nothing else is.
    #[test]
    fn the_socket_is_written_as_socat_reads_an_address() {
        assert_eq!(
            socat_path(r#"/r/a b/q"b\s/it's/c:o,m!!(x)[y]{z}%41/sock"#),
            r#"/r/a b/q\"b\\s/it\'s/c\:o\,m\!\!\(x\)\[y\]\{z\}%41/sock"#
        );
        let script = render(
            Path::new("/store/bash/bin/bash"),
            Path::new("/store/socat/bin/socat"),
            Path::new("/store/coreutils/bin/head"),
            "/r/c:o/sock",
            Duration::from_secs(30),
        );
        assert!(script.contains(r"sock='/r/c\:o/sock'"), "{script}");
    }

    /// Render the client with a **stub** in place of `socat` — a script that ignores its arguments
    /// and prints `reply` — so the parts of this client that are logic rather than plumbing can be
    /// run rather than only read. Returns the client's path and the directory holding both.
    fn client_answering(reply: &str) -> (crate::testutil::TmpDir, PathBuf) {
        client_answering_with(reply, 0)
    }

    /// [`client_answering`], with the stub then exiting `status`, as socat does when it could not
    /// connect (1) or when the far end closed (0).
    fn client_answering_with(reply: &str, status: i32) -> (crate::testutil::TmpDir, PathBuf) {
        let dir = crate::testutil::TmpDir::new();
        let socat = dir.path().join("socat");
        // What the shell does by itself and nothing else: the `PATH` it is run with is the
        // client's.
        let answers = format!(
            "while read -r _; do :; done\nprintf '%s' {}\nexit {status}",
            quote_sh(reply)
        );
        crate::testutil::write_script(&socat, &answers);
        let path = dir.path().join("task-client");
        // The stand-in is named from the directory the client runs in (`run_client`), the way a
        // launch names a store path: the fixture root never enters the script.
        // The cage's `head` is GNU's, and a host may carry another one, which ends with 0 when its
        // reader leaves, and keep GNU's under `gnuhead`.
        let head = crate::pathfind::find_on_path("gnuhead")
            .or_else(|| crate::pathfind::find_on_path("head"))
            .expect("head");
        write(
            &path,
            Path::new("/usr/bin/bash"),
            Path::new("./socat"),
            &head,
            "/tmp/sbx-task.sock",
            Duration::from_secs(30),
        )
        .expect("write the client");
        (dir, path)
    }

    /// Single-quote for `/bin/sh`, for the stub above.
    fn quote_sh(text: &str) -> String {
        format!("'{}'", text.replace('\'', r"'\''"))
    }

    /// Run the client at `path` as the cage does, under a `PATH` that finds nothing: a command it
    /// named by its word alone would be the agent's to choose, and here is not found.
    fn run_client(path: &Path, args: &[&str]) -> (i32, String, String) {
        // Through the shared wait, because the client was written by this same test binary a moment
        // ago: see `testutil::output_past_etxtbsy`.
        let out = crate::testutil::output_past_etxtbsy(
            std::process::Command::new(path)
                .args(args)
                .env("PATH", "/nonexistent")
                .env("LC_ALL", "C")
                .current_dir(path.parent().expect("the client sits in its fixture")),
        );
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!said.contains("not found"), "{args:?}: {said}");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            said,
        )
    }

    /// The bare word `list` and `secrets` take is an **operation name**, and on the host it narrows
    /// the listing to that one. A client that read it as a session id and dropped it would show the
    /// whole inventory in the cage where the host shows one operation, for the same command, with
    /// nothing said about the difference.
    #[test]
    fn the_client_narrows_a_listing_to_the_operation_named() {
        let reply = "task build\tparams=\tstdout=show\ntask deploy\tparams=env\tstdout=hide\nok\n";
        let (_dir, client) = client_answering(reply);

        let (code, out, _) = run_client(&client, &["task", "list"]);
        assert_eq!(code, 0);
        assert!(
            out.contains("build") && out.contains("deploy"),
            "unfiltered, every operation is listed: {out}"
        );

        let (code, out, _) = run_client(&client, &["task", "list", "deploy"]);
        assert_eq!(code, 0, "a name that is there is not an error");
        assert!(
            out.contains("deploy") && !out.contains("build"),
            "the listing must narrow to the operation named: {out}"
        );

        // A name that is not there is its own answer, and it says what IS there — the same question
        // the host answers with the list rather than a bare "no match".
        let (code, _, err) = run_client(&client, &["task", "list", "nope"]);
        assert_eq!(code, 2, "a name nothing carries is a usage error");
        assert!(
            err.contains("no operation \"nope\"")
                && err.contains("build")
                && err.contains("deploy"),
            "the refusal must name what is declared here: {err}"
        );
    }

    /// `--session` takes a value the cage ignores, so a flag standing in that slot would go with
    /// it: `task run build --session --json` would answer in text with its `--json` gone. Refused,
    /// as the host refuses the same line.
    #[test]
    fn the_client_refuses_an_option_as_the_sessions_value() {
        let (_dir, client) = client_answering("ok\n");
        let (code, _, err) = run_client(&client, &["task", "run", "build", "--session", "--json"]);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("is an option"), "{err}");
    }

    /// The other listing verb names its operation in a field rather than in the first column, which
    /// is how the host's own two filters differ.
    #[test]
    fn the_client_narrows_credentials_by_the_operation_that_carries_them() {
        let reply = "secret TOKEN\ttask=build\tvia=env\nsecret KEY\ttask=deploy\tvia=header\nok\n";
        let (_dir, client) = client_answering(reply);

        let (code, out, _) = run_client(&client, &["task", "secrets", "deploy"]);
        assert_eq!(code, 0);
        assert!(
            out.contains("KEY") && !out.contains("TOKEN"),
            "only the named operation's credentials: {out}"
        );

        let (code, _, err) = run_client(&client, &["task", "secrets", "nope"]);
        assert_eq!(code, 2);
        assert!(err.contains("build") && err.contains("deploy"), "{err}");
    }

    /// A credential belongs to the operation its `task=` field names, read among the fields between
    /// the variable's name and the trailing description, as the host reads it. The description is
    /// free text the operator wrote: it can say `task=<another>` in a sentence, and a `*` in it is a
    /// word the shell would expand into the names of the files beside the client. Both shapes are
    /// asked before anything is asserted, so a run names each one that is misread.
    #[test]
    fn a_credential_belongs_to_its_task_field_whatever_its_description_says() {
        let shapes = [
            ("said in the description", "read task=intruder first"),
            ("a pattern in the description", "*"),
        ];
        let mut misread = Vec::new();
        for (shape, description) in shapes {
            let reply = format!("secret TOKEN\ttask=build\tencode=raw\t{description}\nok\n");
            let (dir, client) = client_answering(&reply);
            std::fs::write(dir.path().join("task=intruder"), "").expect("a file the pattern finds");
            let (code, out, err) = run_client(&client, &["task", "secrets", "build"]);
            if code != 0 || !out.contains("TOKEN") {
                misread.push(format!("{shape}: exit {code}, {out}{err}"));
            }
        }
        assert!(misread.is_empty(), "{misread:#?}");
    }

    /// A run whose socat failed before a byte of the answer arrived never reached the plane, and
    /// nothing ran: it says so, as the host does when its connect fails. One whose answer stopped
    /// after the plane had it — socat ending cleanly with nothing said, or failing once something
    /// had arrived — may well have run, and says that instead, as does one whose socat was killed,
    /// which can happen after the request was sent. In socat's terms: a missing socket, a refused
    /// connect and a plane reset before it read the request exit 1; a plane that read the request
    /// and then closed or died exits 0; a socat sent `SIGTERM` while it waited exits 143.
    #[test]
    fn a_run_tells_a_plane_it_never_reached_from_an_answer_cut_short() {
        let shapes = [
            (
                "nothing arrived and socat failed",
                "",
                1,
                "cannot reach the task plane",
            ),
            ("nothing arrived and socat ended", "", 0, "stopped early"),
            (
                "a line arrived and socat failed",
                "exit 0\n",
                1,
                "stopped early",
            ),
            (
                "part of a line arrived and socat failed",
                "exi",
                1,
                "stopped early",
            ),
            (
                "nothing arrived and socat was killed",
                "",
                143,
                "stopped early",
            ),
        ];
        let mut wrong = Vec::new();
        for (shape, reply, status, says) in shapes {
            let (_dir, client) = client_answering_with(reply, status);
            let (code, _, err) = run_client(&client, &["task", "run", "build"]);
            if code != 1 || !err.contains(says) {
                wrong.push(format!("{shape}: exit {code}, {err}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A listing cut short is refused and nothing of it printed: rows that arrived would read as
    /// the whole inventory, and an answer of nothing at all as a session that declares no operation.
    #[test]
    fn a_listing_cut_short_is_not_a_listing() {
        let mut wrong = Vec::new();
        for (verb, reply) in [
            ("list", ""),
            ("list", "task build\tparams=\n"),
            ("list", "task build\tparams=\no"),
            ("secrets", ""),
            ("secrets", "secret TOKEN\ttask=build\tvia=env\n"),
        ] {
            let (_dir, client) = client_answering(reply);
            let (code, out, err) = run_client(&client, &["task", verb]);
            if code != 1 || !out.is_empty() || !err.contains("stopped early") {
                wrong.push(format!("{verb} on {reply:?}: exit {code}, {out:?}, {err}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// An output the caller's own descriptor does not take whole ends the run there. The rest of it
    /// is still on the wire: read on as the answer, a line the command printed would give the run
    /// its exit code, here `exit 0` for an operation that exited 3.
    #[test]
    fn an_output_that_cannot_be_written_is_not_read_as_the_answer() {
        let printed = format!("{}\nexit 0\nok\n", "x".repeat(200_000));
        let reply = format!(
            "exit 3\nstdout {}\n{printed}\nstderr -1\nok\n",
            printed.len()
        );
        let (dir, _client) = client_answering(&reply);
        let run = |to: &str| {
            let out = crate::testutil::output_past_etxtbsy(
                std::process::Command::new("/usr/bin/bash")
                    .args(["-c", &format!("./task-client task run build {to}")])
                    .current_dir(dir.path()),
            );
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let (code, _, err) = run(">/dev/full");
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("the output could not be written"), "{err}");

        let (_, codes, err) = run("| : ; echo ${PIPESTATUS[0]}");
        assert_eq!(codes, "141\n", "a reader that left: {err}");
        assert!(!err.contains("sbx:"), "and nothing is said of it: {err}");
    }

    /// The client waits for its answer longer than the longest operation the session declares may
    /// run, and a declaration may allow one more than a day.
    #[test]
    fn the_client_outwaits_the_longest_operation() {
        let script = render(
            Path::new("/store/bash/bin/bash"),
            Path::new("/store/socat/bin/socat"),
            Path::new("/store/coreutils/bin/head"),
            "/tmp/sbx-task.sock",
            Duration::from_secs(48 * 3600),
        );
        assert!(script.contains("\nwait_for_answer=259200\n"), "{script}");
    }

    /// The code a run exits with follows the host's rule ([`crate::cli::task::exit_byte`]) for any
    /// value the plane's `exit` line could carry: the expected code is the host's own answer for the
    /// same line, so the two ends cannot drift apart unseen. A value no process returns is a
    /// failure, never success. What the operation printed on each of its two streams comes with it.
    /// Every value is asked before anything is asserted.
    #[test]
    fn a_runs_exit_code_follows_the_hosts_rule() {
        let mut wrong = Vec::new();
        for written in ["7", "abc", "-3", "300", "99999999999999999999"] {
            let reply = format!("exit {written}\nstdout 4\nsaid\nstderr 4\ntold\nok\n");
            let (_dir, client) = client_answering(&reply);
            let (code, out, err) = run_client(&client, &["task", "run", "build"]);
            let host = i32::from(crate::cli::task::exit_byte(written.parse().unwrap_or(-1)));
            if (code, out.as_str(), err.as_str()) != (host, "said", "told") {
                wrong.push(format!(
                    "`exit {written}`: the client exits {code}, the host {host}: {out:?}, {err:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// An empty inventory and a filter that matched nothing are different answers, and only the
    /// second is an error.
    #[test]
    fn an_empty_inventory_is_not_a_failed_filter() {
        let (_dir, client) = client_answering("ok\n");
        let (code, out, _) = run_client(&client, &["task", "list"]);
        assert_eq!(code, 0);
        assert!(out.contains("no declared operations"), "{out}");

        let (code, out, _) = run_client(&client, &["task", "list", "build"]);
        assert_eq!(
            code, 0,
            "nothing is declared at all, so there is nothing to have misspelled"
        );
        assert!(out.contains("no declared operations"), "{out}");
    }

    // The client is executable and not writable: it is bound read-only into the cage, and a host
    // side that cannot rewrite it either is one fewer way for the two ends to disagree.
    #[test]
    fn the_written_client_is_executable_and_read_only() {
        let dir = crate::testutil::TmpDir::new();
        let path = dir.path().join("task-client");
        write(
            &path,
            Path::new("/store/bash/bin/bash"),
            Path::new("/store/socat/bin/socat"),
            Path::new("/store/coreutils/bin/head"),
            "/tmp/sbx-task.sock",
            Duration::from_secs(30),
        )
        .expect("write the client");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o555, "mode was {mode:o}");
    }
}

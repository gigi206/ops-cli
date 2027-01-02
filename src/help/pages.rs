//! The page table itself: one [`Page`] per command and subcommand, and nothing else.
//!
//! Flat, and one file, on purpose. The single source of truth the module header claims is exactly
//! this — one slice with one definition site — and sharding it per namespace would buy localized
//! diffs at the price of the one failure this shape cannot have: a group of pages nobody
//! aggregates, missing from the surface in silence. The table is read by grepping for a `path:`
//! row rather than from top to bottom, which is why it sits apart from the engine rendering it.

use super::Page;

/// The `<rule>` argument text `net allow` and `net deny` both take.
///
/// One definition rather than two identical ~700-character literals. `src/help.rs` is, by
/// `CLAUDE.md`'s own statement, the single source `--help`, the error synopses and the completion
/// surface all derive from — so two copies of the grammar are two places to correct it, and
/// correcting one is a page that describes a language the parser does not speak. `net mute` keeps
/// its own shorter text on purpose: it cross-references this grammar rather than restating it, and
/// a mute is not a rule that allows or denies.
const EGRESS_RULE_ARG: &str = "an egress rule. A bare host (or `https://host`) is inspected over TLS on port 443; add `:port`/`:*`/`:a,b` to widen. Forms: a host, `*.domain`, `host/path`, IP, or `re:<regex>`, optionally prefixed `{GET,POST}` to scope it to those HTTP verbs. `http://host` is an inspected *cleartext* rule (plaintext, default port 80) — the same HTTP policy without TLS; opt-in, so it never carries a credential. `tcp://host:port` is a raw (uninspected) L4 tunnel — it must name a port; `tcp://host:*` opens every port and protocol. `@<group>` references a reusable `[network.groups]` group (defined in the global config), expanded to its entries at launch";

/// The `--session` option text `net allow` and `net deny` both take.
///
/// Its `proc` twins read *enforcing* session(s) and are deliberately not this string: a proc rule
/// only reaches a session under `[proc]`, and `proc allow` carries a caveat of its own. Those two
/// differ from each other by exactly that caveat.
const EGRESS_SESSION_OPT: &str = "load the rule into the live overlay of the running session(s) instead of a config file (writes nothing, no re-trust); the proxy folds it into its effective policy, so it takes effect immediately on any filtering-posture session (allowlist, denylist, ask). It dies with the session. Scopes to the current project by default";

/// What `--for` does on a verb that loads a rule into running sessions, for the network and for
/// programs alike.
const HELD_FOR_OPT: &str = "with `--session`, hold the rule for this long (`90s`, `10m`, `1h`) instead of until the session ends. Given again, the time asked last counts; a rule already held until the session ends stays so";

/// The option texts `proc pending allow` and `proc pending deny` share.
const PARKED_EXEC_OPT: &str = "the parked exec, `<session-pid>.<notif-id>` as `sbx proc pending` lists it, or `<session-pid>.*` for every exec parked in that session, which keeps no rule";
const REMEMBER_EXEC_FOR_OPT: &str = "with `--session`, remember the answer for this long (`90s`, `10m`, `1h`) instead of until the session ends; not with `--save`, which keeps a rule";
const SAVE_EXEC_LOCAL_OPT: &str =
    "with `--save`: write the .sbx.toml of the project the session runs in (the default)";
const SAVE_EXEC_GLOBAL_OPT: &str = "with `--save`: write the global sbx.toml";
const PARKED_EXEC_APP_OPT: &str = "assert that the id is a session of this app; with `--save`, write under its `[app.<name>.proc]`, where the rule of an app with a `[proc]` of its own goes in any case";

/// The `--session` option text of the verbs that take a rule back out: `net unallow`, `undeny` and
/// `unmute`, `proc unallow` and `undeny`.
const TAKE_BACK_OPT: &str = "take the rule back from the running session(s) instead of a config file (writes nothing, no re-trust): one loaded with `--session`, or kept from an answer with `--session`. Scopes to the current project by default";

/// What `--all` does on a verb that takes a rule back from running sessions.
const TAKE_BACK_ALL_OPT: &str = "with `--session`, take it back from every reachable session (all projects), not just the current one's";

/// Every command and subcommand. Entries may be declared in any order — the renderer sorts
/// both the top-level command list and each subcommand listing alphabetically.
pub(super) const PAGES: &[Page] = &[
    // ---- top-level commands -------------------------------------------------------
    Page {
        path: &["version"],
        synopsis: "sbx version",
        summary: "print the version of this sbx build",
        options: &[],
        details: "Writes the version to stdout and exits 0. `sbx --version` and `sbx -V` are\n\
            accepted spellings of the same command, so a script probing for a version finds it\n\
            under whichever one it tries.\n\n\
            A published build adds the release it was published as, its tag and its commit:\n\
            `sbx 0.1.0 (latest, 0a9ad1c)`. That release is the one `sbx upgrade self` follows. A\n\
            build from source prints the version alone, and has no release to follow.\n\n\
            The version names the sbx build and nothing else. It says nothing about the engines a\n\
            launch drives: bubblewrap and nix are resolved at run time, and `sbx doctor` is what\n\
            reports the ones a given host offers.",
    },
    Page {
        path: &["doctor"],
        synopsis: "sbx doctor [--json]",
        summary: "verify the runtime prerequisites before anything can run",
        options: &[(
            "--json",
            "emit the checks as a document (each with its status, detail and context lines) plus the remediation, for a CI gate",
        )],
        details: "Checks the load-bearing requirements: capability-bearing unprivileged user\n\
            namespaces (the security boundary everything rests on), the bubblewrap engine,\n\
            and the nix binary that drives the user-owned store. A missing requirement is a\n\
            hard failure with a remediation hint — never a silent fallback to a weaker\n\
            engine. Also reports best-effort resource limiting and the store location and\n\
            channel revision.",
    },
    Page {
        path: &["completion"],
        synopsis: "sbx completion <bash|zsh>",
        summary: "print the shell completion script for a shell",
        options: &[
            ("bash", "the bash completion script"),
            ("zsh", "the zsh completion script"),
        ],
        details: "Writes a completion script to stdout. The shell is required, and one that is not\n\
            supported is refused by name rather than guessed at.\n\n\
            The script holds no copy of the command tree: it forwards the words typed so far to\n\
            sbx, which answers from the same table that renders these help pages — so completion\n\
            cannot drift from the CLI, and a command added tomorrow completes with no script to\n\
            regenerate. Command and subcommand names complete at every depth, option names once\n\
            a word begins with `-`, and the values the table names are completed from sbx's own\n\
            registries: the live sessions' ids, the configured stores, installed plugins, the\n\
            app profiles, the per-project trees, the config keys and task sections of the\n\
            files in front of this one, plus the cells the grammar itself spells out (a\n\
            `bash`/`zsh`, an upgrade target, a `--net` posture). Only a path is left to the\n\
            shell's own file completion; everything after a `--` belongs to the launched\n\
            command, so `sbx run -- ls <TAB>` completes files rather than sbx's verbs.\n\n\
            Load it into the current shell with `source <(sbx completion bash)` (or `zsh`), or\n\
            install it once: bash reads\n\
            `~/.local/share/bash-completion/completions/sbx`, zsh reads an `_sbx` file on its\n\
            `$fpath`. zsh needs its completion system initialised — `autoload -U compinit &&\n\
            compinit` in `~/.zshrc` — before either form works.",
    },
    Page {
        path: &["run"],
        synopsis: "sbx run [--detach] [--observe] [override flags] [--] [command [args...]]",
        summary: "run a command inside the project sandbox, or open its shell",
        options: &[
            (
                "--detach",
                "run in the background as a session `sbx session ls` can see",
            ),
            (
                "--observe",
                "record what the command does: its processes (`sbx proc logs`) and its file writes in \
                 the project (`sbx fs logs`). A non-interactive run under a non-enforcing `[proc]` \
                 mode and with no `[fs] scan` also streams the processes on stderr, as \
                 `[sbx:exec]` lines. Such a run samples them, so a command shorter than a poll \
                 tick may not appear",
            ),
            (
                "--config <toml|@file>",
                "one-shot config override: inline TOML (or @file) shaped like an sbx.toml, setting \
                 almost any field (a declaration such as `distro` or `[task]` is ignored with a \
                 notice); repeatable, later wins",
            ),
            (
                "--env KEY=VALUE",
                "one-shot override of a single cage environment variable; repeatable",
            ),
            (
                "--net <posture>",
                "one-shot network posture: none | shared | ask | allow | deny; the list forms \
                 allow=host1,host2 | deny=host1,host2 mean the opposite of the bare word (below), \
                 and each entry may be an `@<group>` reference",
            ),
            ("--gui <none|offscreen|wayland>", "one-shot display posture"),
            (
                "--proc <off|observe|enforce|ask>",
                "one-shot process/exec posture (a bare mode; --config sets the allow/deny lists)",
            ),
            (
                "--notify <off|once|always>",
                "one-shot notification mode, applied to every event (--config sets the \
                 per-event table)",
            ),
            ("--nixpkgs <ref>", "one-shot nixpkgs channel or revision"),
            (
                "--bind <path[:ro|:rw]>",
                "one-shot host bind (read-only by default); repeatable",
            ),
            (
                "--forward <port|host:cage[,…]>",
                "one-shot host loopback forward into the cage: a port (1455, an OAuth callback) or \
                 a host:cage remap (9200:9119, same cage service on a free host port); repeatable, \
                 folds onto the config by cage port",
            ),
            (
                "--limit <key>=<value>",
                "one-shot cgroup limit: memory_high | memory_max | tasks_max; repeatable",
            ),
            (
                "--package <package>=<backend:locator>",
                "one-shot package (e.g. hello=nix:hello); repeatable",
            ),
            (
                "--seccomp <token[,token…]>",
                "one-shot relaxation of the syscall denylist (e.g. ptrace, clone:newuser); repeatable",
            ),
            (
                "--device <path>",
                "one-shot host device grant, one path per flag (e.g. /dev/kvm); repeatable",
            ),
            (
                "--fs <mask>",
                "one-shot filesystem mask, `deny=<path>` or `readonly=<path>`, one per flag (e.g. deny=prod.key); repeatable, and it adds to the configured masks rather than replacing them",
            ),
            (
                "--gpu[=true|false]",
                "one-shot GPU posture (bare --gpu means true); --gpu=false disables it",
            ),
            (
                "--audio[=true|false]",
                "one-shot audio posture (bare --audio means true); --audio=false disables it",
            ),
            (
                "--dbus[=true|false]",
                "one-shot in-cage desktop portal (bare --dbus means true)",
            ),
            ("--", "end sbx's own flags; everything after runs literally"),
        ],
        details: "Runs <command> inside the project sandbox and propagates its exit status. A `--`\n\
            separates sbx's flags from the command's, so `sbx run -- --detach` runs the\n\
            literal `--detach`. Before it, a flag `sbx run` does not know is refused rather\n\
            than taken for the command.\n\n\
            With no command, `sbx run` opens the project shell: on a terminal, an interactive\n\
            shell with job control and a synthetic identity (the host home and the rest of the\n\
            host filesystem are absent — confidentiality by absence); on a pipe, a\n\
            non-interactive shell reading its script from stdin. An interactive command (a real\n\
            terminal on stdin, not `--detach`) runs under a private controlling terminal too, so\n\
            a TUI gets job control; a non-tty launch keeps inherited stdio, and a detached one reads\n\
            nothing, writes to its session's log (`sbx session logs`) and exits 0 once the session\n\
            has started. No other descriptor sbx was started with reaches the cage: it closes them\n\
            before the launch.\n\n\
            One-shot overrides change the configuration for a single launch without editing a file.\n\
            The whole-schema `--config` takes inline TOML (or `@<file>`) shaped exactly like an\n\
            `sbx.toml`, so it can set almost any field; the typed flags\n\
            `--env`/`--net`/`--gui`/`--proc`/`--notify`/`--nixpkgs`/`--bind`/`--forward`/`--limit`/\n\
            `--package`/`--seccomp`/`--device`/`--fs`/`--gpu`/`--audio`/`--dbus` are ergonomic\n\
            shorthands for one field\n\
            each. The\n\
            booleans `--gpu`/`--audio`/`--dbus` are optional-value (bare means `true`, or\n\
            `=true`/`=false`); the rest take a\n\
            value. `--net` takes the five bare postures the config's `network = \"…\"` string\n\
            takes (`none`, `shared`, `ask`, `allow`, `deny`), plus two list shorthands that read\n\
            like two of them and mean the reverse: `allow=host1,host2` restricts egress to those\n\
            hosts and the read-only built-in set sbx equips itself from (a deny-by-default\n\
            allowlist) where bare `allow` opens by default with an empty\n\
            deny list, and `deny=host1,host2` mirrors it. An entry in either list may be an\n\
            `@<group>` reference, resolved against the egress groups the global config declares\n\
            (`sbx net groups`), so a launch names the set the policy already names instead of\n\
            spelling its hosts out again. A name no group defines is dropped from `allow=` with a\n\
            warning, and refuses the launch from `deny=` (exit 2), since leaving it out would\n\
            open what it names. So `--net allow` is the posture to reach\n\
            for — the catch-all `--net 'allow=re:.*'` opens the same doors the long way round, and\n\
            `sbx net logs` records the two alike. A bare posture replaces the\n\
            whole `network` field, lists included (so `--net deny` discards a project's allowlist\n\
            rather than tightening it, and bare `ask` waits indefinitely, carrying no\n\
            `ask_timeout`): keep a mode and its rules together in a `--config` blob's `[network]`\n\
            table.\n\
            `--proc` sets only the exec *mode* — the one-shot allow/deny lists live in a\n\
            `--config` blob's `[proc]` table (or `sbx proc allow/deny --session` after launch);\n\
            `--notify` likewise sets one mode for every event, and the per-event table and\n\
            `repeat_after` live in a `--config` blob's `[notify]` table. Every\n\
            override flag has an environment\n\
            equivalent — `SBX_CONFIG`, `SBX_ENV_<KEY>`, `SBX_NET`, `SBX_GUI`, `SBX_PROC`,\n\
            `SBX_NOTIFY`, `SBX_NIXPKGS`,\n\
            `SBX_BIND`,\n\
            `SBX_FORWARD`, `SBX_LIMIT_<key>`, `SBX_PACKAGE_<name>`, `SBX_SECCOMP`, `SBX_DEVICE`,\n\
            `SBX_FS`, `SBX_GPU`, `SBX_AUDIO`, `SBX_DBUS`; `--detach` and `--observe` have\n\
            none.\n\
            Precedence, lowest to highest:\n\
            `SBX_CONFIG < SBX_* typed < --config < --* typed` — the command line always beats the\n\
            environment, and a typed flag beats the blob. Scalars\n\
            (`net`/`gui`/`proc`/`notify`/`nixpkgs`/`gpu`/`audio`/`dbus`)\n\
            replace;\n\
            collections (`env`/`bind`/`forward`/`limit`/`package`/`seccomp`/`device`/`fs`) union —\n\
            `forward` keyed by its cage port, so naming one already forwarded moves it rather than\n\
            opening a second hole, while `seccomp`/`device`/`fs` keep what their own `SBX_*` names\n\
            beside what the flag does, so no spelling of `--fs` lifts a mask. An override\n\
            is the final word: it beats a trusted project config and an app's own posture — including\n\
            `--seccomp`/`--device`, which relax the denylist and grant a device a config file gates\n\
            trusted-only (the invoker outranks any config layer, so it may set exactly what a trusted\n\
            config already can — note `--seccomp` widens the in-cage kernel attack surface, so an\n\
            ambient `SBX_SECCOMP` is worth checking). A malformed override is a hard error (it never\n\
            silently launches a different posture); a security field set from the environment prints a\n\
            notice.",
    },
    Page {
        path: &["mise"],
        synopsis: "sbx mise <args...>",
        summary: "run the in-cage mise to self-equip a project's toolchain",
        options: &[],
        details: "Passes its arguments through to the mise that runs inside the cage, so an agent\n\
            can self-equip a project's tools into the project's own store, e.g.\n\
            `sbx mise install nix:jq` or `sbx mise use -g aqua:BurntSushi/ripgrep`.\n\
            For mise's own help, run `sbx mise help`.",
    },
    Page {
        path: &["app"],
        synopsis: "sbx app <subcommand> [args...]",
        summary: "launch or manage named application profiles",
        options: &[],
        details: "A named application profile (a project [app.<name>] overlay, or an imported\n\
            apps/<name>.toml profile — a global app lives as a profile file, not inline in\n\
            sbx.toml) runs inside the project sandbox, each with its own persistent isolated home.\n\n\
            `export`/`import`/`list`/`prune`/`rm`/`run`/`show`/`upgrade` are the subcommands:\n\
            `sbx app run <name>` launches one, `sbx app upgrade <name>` advances it, and the rest\n\
            manage the profiles. Launching always goes through `run`, so an app\n\
            name is never a subcommand — an app may be named `run`, `show`, etc. and is still\n\
            launched as `sbx app run <name>`.",
    },
    Page {
        path: &["app", "run"],
        synopsis: "sbx app run <name> [--detach] [--observe] [--net-learn[=level]] \
                   [--proc-learn[=level]] [[--global|--local] [--dry-run]] [override flags] \
                   [-- <args>...]",
        summary: "launch a named application profile in the project sandbox",
        options: &[
            (
                "--detach",
                "launch the app in the background as a session `sbx session ls` can see",
            ),
            (
                "--observe",
                "record what the app does: its processes (`sbx proc logs`) and its file writes in the \
                 project (`sbx fs logs`). A non-interactive run under a non-enforcing `[proc]` mode \
                 and with no `[fs] scan` also streams the processes on stderr, as `[sbx:exec]` \
                 lines. Such a run samples them, so a command shorter than a poll tick may not \
                 appear",
            ),
            (
                "--net-learn[=domain|path|exact]",
                "run under the app's real posture, then add the egress rules it was refused for \
                 lack of one to the app's profile (default level `domain`)",
            ),
            (
                "--proc-learn[=name|path]",
                "run under the app's real posture, then add the programs it ran to the app's \
                 `[proc] allow` list and set `mode = \"ask\"`, so a program it did not run waits \
                 for a decision (default level `name`, the basename; refused under `ask`, which \
                 already puts an unmatched exec to a person)",
            ),
            (
                "-g, --global / -l, --local",
                "with --net-learn/--proc-learn, write the learned rules to the global app profile \
                 / the project config (default local)",
            ),
            (
                "--dry-run",
                "with --net-learn/--proc-learn, print the rules that would be added without \
                 writing them",
            ),
            (
                "<name>",
                "the application profile to launch: an imported app, or one the project \
                 declares in an `[app.<name>]` overlay",
            ),
            (
                "--config <toml|@file>",
                "one-shot config override for this launch, beating the app's own posture; \
                 repeatable (see `sbx help run`)",
            ),
            (
                "--env KEY=VALUE",
                "one-shot override of a single cage environment variable; repeatable",
            ),
            (
                "--net <posture>",
                "one-shot network posture: none | shared | ask | allow | deny, or the list forms \
                 allow=host1,host2 | deny=host1,host2 (see `sbx help run`)",
            ),
            ("--gui <none|offscreen|wayland>", "one-shot display posture"),
            (
                "--proc <off|observe|enforce|ask>",
                "one-shot process/exec posture (a bare mode; --config sets the allow/deny lists)",
            ),
            (
                "--notify <off|once|always>",
                "one-shot notification mode, applied to every event",
            ),
            ("--nixpkgs <ref>", "one-shot nixpkgs channel or revision"),
            (
                "--bind <path[:ro|:rw]>",
                "one-shot host bind (read-only by default); repeatable",
            ),
            (
                "--forward <port|host:cage[,…]>",
                "one-shot host loopback forward into the cage; repeatable, folds onto the \
                 config by cage port",
            ),
            (
                "--limit <key>=<value>",
                "one-shot cgroup limit: memory_high | memory_max | tasks_max; repeatable",
            ),
            (
                "--package <package>=<backend:locator>",
                "one-shot package (e.g. hello=nix:hello); repeatable",
            ),
            (
                "--seccomp <token[,token…]>",
                "one-shot relaxation of the syscall denylist (e.g. ptrace, clone:newuser); repeatable",
            ),
            (
                "--device <path>",
                "one-shot host device grant, one path per flag (e.g. /dev/kvm); repeatable",
            ),
            (
                "--fs <mask>",
                "one-shot filesystem mask, `deny=<path>` or `readonly=<path>`, one per flag (e.g. deny=prod.key); repeatable, and it adds to the configured masks rather than replacing them",
            ),
            (
                "--gpu[=true|false]",
                "one-shot GPU posture (bare --gpu means true); --gpu=false disables it",
            ),
            (
                "--audio[=true|false]",
                "one-shot audio posture (bare --audio means true); --audio=false disables it",
            ),
            (
                "--dbus[=true|false]",
                "one-shot in-cage desktop portal (bare --dbus means true)",
            ),
        ],
        details: "`sbx app run <name>` launches a named application profile (a project [app.<name>]\n\
            overlay, or an imported apps/<name>.toml profile — a global app lives as a profile file,\n\
            not inline in sbx.toml) inside the project sandbox, each with its own persistent isolated\n\
            home.\n\n\
            Arguments after a `--` are appended to the app's declared command, so you can pass a\n\
            flag to the launched program without editing the profile — e.g. `sbx app run\n\
            demo-app -- -c` runs the profile's `demo-app` command with `-c` (resume the previous\n\
            session). They are ordinary launch-time arguments; the app's posture (network, binds,\n\
            secrets, home) is fixed by the profile and unchanged.\n\n\
            When the profile's command is a shell script (`[\"bash\", \"-c\", ...]`), sbx inserts the\n\
            app's name as the script's `$0` before appending, so the first argument arrives as `$1`\n\
            rather than being absorbed as the shell's own name. The script must still expand `\"$@\"`\n\
            for the arguments to reach the program it runs; a profile that declares its own element\n\
            after the script keeps it, and sbx adds nothing.\n\n\
            A one-shot override (`--config` or a typed flag, and their `SBX_*` environment\n\
            equivalents) is applied *after* the app's overlay, so it is the final word — e.g.\n\
            `sbx app run demo-app --net none` cuts the app's network for one run. Note that\n\
            overriding an app's network drops its read-by-default verb filter (an override posture is\n\
            all-verbs, like a Mode-A launch); scope it with `{GET,HEAD}` rules in a `--config`\n\
            `[network]` if you need to keep it. See `sbx help run` for the full precedence rules.\n\n\
            `--net-learn` discovers an app's egress needs: it runs the app under its own (unchanged)\n\
            posture — nothing is opened, so a request the allowlist refuses stays refused — and turns\n\
            each such refusal into the allow rule that would have admitted it, writing them to the\n\
            app's profile (or, with `--dry-run`, only printing them). It needs a filtering posture\n\
            (mode allow/deny/ask); a `shared`/`none` app logs no egress to learn from. Only a\n\
            plain \"not allowed yet\" refusal is learned — a deliberate `deny` rule and a security\n\
            block (SSRF, host-mismatch, an outbound secret) are never turned into a rule. Run it\n\
            again after adding rules to catch a host only reachable once an earlier one is allowed.\n\
            Only the app's own egress is learned: a declared task runs behind a proxy of its own, so\n\
            what that task's `network` list turns down is skipped (and counted in the notes) rather\n\
            than opened in the app's profile, as is a destination an `ask` posture would have put to\n\
            a person. Under `--net-learn` and `--proc-learn` alike, a rule that would let in what you\n\
            refused during the run with a `--session` deny rule is skipped, and a note says so.\n\
            The level sets how wide each rule is: `domain` opens the whole host (`{*} https://host`),\n\
            `path` its first path section (`{*} https://host/v1/*`), `exact` the one endpoint\n\
            (`{POST} https://host/v1/chat`). It is foreground-only (not with `--detach`).\n\n\
            The rules land in the project config by default (`--local`), or in the app's global\n\
            profile with `-g`. Prefer `-g` for an app that is already an imported profile: for one\n\
            defined only inline in a project .sbx.toml, it writes a partial apps/<name>.toml, which\n\
            holds the rules and no `cmd`. The project's own `network` for that app then replaces\n\
            those rules when it names a `mode`, and adds to them when it names none.",
    },
    Page {
        path: &["search"],
        synopsis: "sbx search <query> [--json]",
        summary: "discover the nix: tools a project can declare, via nixhub",
        options: &[
            (
                "<query>",
                "a package name, which leads with its versions, or a word to look for",
            ),
            (
                "--json",
                "emit every match, and the versions of the package the query names, as a document",
            ),
        ],
        details: "Queries nixhub for tools to declare. A fuzzy query lists matches; a query that\n\
            names a package exactly leads with that package's versions and the lines to\n\
            declare it in `[tools]` or `[packages]`. Host-side and read-only — it resolves\n\
            nothing into the sandbox and needs no trust.\n\
            \n\
            A `nix:` package builds even when its licence is unfree: sbx permits it for every\n\
            entry in `[packages]`, not only for ones known to be proprietary, since a licence\n\
            cannot be known before evaluating. Declaring an attribute therefore accepts its\n\
            licence, and sbx neither asks nor reports which ones were unfree. To check one:\n\
            `nix eval 'nixpkgs#<attr>.meta.unfree'`.",
    },
    Page {
        path: &["test"],
        synopsis: "sbx test <subcommand> <target>",
        summary: "check whether an access would be allowed, and why",
        options: &[],
        details: "A diagnostic surface meant to grow with sbx's access controls. No launch, no nix,\n\
            no network — it reports a verdict against the resolved policy.\n\
            \n\
            Every subcommand resolves that policy the way a launch resolves it: a named app's\n\
            overlay first, then the ambient `SBX_*` one-shot override, which beats the overlay\n\
            exactly as it does at launch. A verdict read while the shell carries an override is\n\
            therefore the verdict that launch would get. Command-line override flags belong to the\n\
            launching verbs and are not taken here.\n\
            \n\
            Where that launch would refuse, on a config file that cannot be read or a restriction\n\
            sbx cannot apply, no verdict is given either (exit 2).",
    },
    Page {
        path: &["net"],
        synopsis: "sbx net <subcommand> [args...]",
        summary: "inspect the egress policy, its rules, and parked `ask` requests",
        options: &[],
        details: "The egress-policy surface. `rules` lists the effective allow/deny rules by source;\n\
            `groups` lists the reusable egress groups (`net-groups/<name>.toml`, referenced by\n\
            `@<name>`) and resolves one to its entries; `allow`/`deny <rule>` persist a rule to\n\
            config, or load it into running sessions with `--session`, and `unallow`/`undeny` take\n\
            one back out of either; `mute`/`unmute <rule>` add/remove a log-suppression\n\
            (`dontaudit`) rule; `pending` lists and answers requests parked by the `ask` posture;\n\
            `stats` reports the per-host allow/deny/blocked decision counters launches recorded;\n\
            `logs` is the live, per-request egress log of a running session; and `live` is a\n\
            `top`-style view of the egress tunnels currently open. Host-side — no launch, no nix.\n\
            (Distinct from `sbx test net <url>`, which tests one URL against the policy.)",
    },
    Page {
        path: &["proc"],
        synopsis: "sbx proc <subcommand> [args...]",
        summary: "observe — and, under [proc] enforcement, block — what a sandbox execs",
        options: &[],
        details: "The in-cage process/exec surface, sibling of `sbx net`. `sbx proc ls` snapshots a\n\
            session's process tree and `sbx proc live` watches it redrawn — both read-only, host-side,\n\
            and always available (they read `/proc` with no privilege, no cage cooperation, no\n\
            launch). `sbx proc logs` is the exec-event feed: the processes the agent has spawned, in\n\
            order, each with its enforcement verdict when the session is enforcing. `sbx proc pending`\n\
            lists — and decides — the execs an `ask`-mode session has parked. `sbx proc allow`/`deny`\n\
            persist an exec rule to a config file's `[proc]` list — or, with `--session`, load it into a\n\
            running session live — and `sbx proc unallow`/`undeny` take one back out of either;\n\
            `sbx proc rules` lists those live rules (the sibling of `sbx net`).\n\
            \n\
            Enforcement is configured by `[proc]` (a trusted-only security field): `enforce` blocks a\n\
            denied exec target before the syscall runs, `ask` parks an unmatched one for a decision.\n\
            \n\
            Run one of the subcommands below.",
    },
    Page {
        path: &["proc", "ls"],
        synopsis: "sbx proc ls [<id>] [--json]  (alias: sbx proc list)",
        summary: "snapshot a running session's process tree",
        options: &[
            (
                "<id>",
                "the NAME or the PID `sbx session ls` shows, of any project; omit it when this \
                project has one live session",
            ),
            (
                "--json",
                "emit the tree as JSON instead of the indented view",
            ),
        ],
        details: "Shows the tree of processes the agent has spawned inside the cage, read host-side from\n\
            `/proc` — the launcher (or bubblewrap on the exec path) is the root, and every cage\n\
            process is one of its descendants. No privilege, no cage cooperation, no launch. With no\n\
            id this project's sole live session is used; otherwise name one by the NAME or PID\n\
            `sbx session ls` shows for every project.",
    },
    Page {
        path: &["proc", "live"],
        synopsis: "sbx proc live [<id>] [-i|--interval <secs>] [--json]",
        summary: "watch a running session's process tree, redrawn live",
        options: &[
            (
                "<id>",
                "the NAME or the PID `sbx session ls` shows, of any project; omit it when this \
                project has one live session",
            ),
            (
                "-i, --interval <secs>",
                "redraw interval in seconds (default 1)",
            ),
            (
                "--json",
                "emit one snapshot object per tick (NDJSON), for a pipe",
            ),
        ],
        details: "The `top`-style live view of `sbx proc ls`: the process tree an agent has spawned inside\n\
            its cage, redrawn in place on an interval until the session ends or you interrupt, so you\n\
            see processes start and finish in real time. Requires a terminal; `--json` streams one\n\
            snapshot per tick and works in a pipe. Read-only and host-side — it just polls `/proc`.\n\
            With no id this project's sole live session is used, the same scope `sbx proc logs`\n\
            resolves; otherwise name one by the NAME or PID `sbx session ls` shows for every\n\
            project.",
    },
    Page {
        path: &["proc", "logs"],
        synopsis: "sbx proc logs [<id>] [-n <N>] [-f|--follow] [--json]  \
                   (alias: sbx proc log)",
        summary: "the exec-event feed of an observed session",
        options: &[
            (
                "<id>",
                "a session's NAME or PID while it runs, its PID once it has finished; omit it to \
                 use this project's sole live session, or to list its finished ones",
            ),
            ("-n, --lines <N>", "show only the last N events"),
            (
                "-f, --follow",
                "stream new events until the session ends (Ctrl+C to stop)",
            ),
            ("--json", "emit one object per event (NDJSON), for a pipe"),
        ],
        details: "The exec-event feed — the processes an agent spawns inside its cage, in order, with the\n\
            time each was first seen. Unlike `sbx proc ls`/`live` (which snapshot the tree of any\n\
            session), this reads a recorded event stream, so the session must have been launched\n\
            with observation on: `--observe`, a `[proc] mode` other than `off`, or an `[fs] scan`. A\n\
            session with none of them is reported as unobserved, not empty.\n\
            \n\
            It is the way to watch an observed session from another terminal — and the only way to\n\
            watch a detached (`--detach`) one, which has no terminal for the inline feed. With no id\n\
            this project's sole live session is used; otherwise name one by its NAME or PID.\n\
            \n\
            A session that has **ended** is read too, when it ran under `[observe] record` — its\n\
            events are on disk rather than in the supervisor's memory. With none of this project's\n\
            sessions live, this lists the ones it recorded so that one can be named.\n\
            \n\
            Each line carries a verdict: `observe` for a non-enforcing run (a `/proc` poll, so a\n\
            process shorter than one tick can be missed), or, under `[proc] mode = enforce`/`ask` or\n\
            an `[fs] scan`, the real `allow`/`deny`/`ask`, and `absent` for a refused file that was\n\
            not there (the seccomp supervisor captures every exec exactly).",
    },
    Page {
        path: &["proc", "pending"],
        synopsis: "sbx proc pending [-a <app>] [--json] | sbx proc pending allow|deny <id> [-a <app>] [--session ...] [--save ...]",
        summary: "list and decide the execs an ask-mode session has parked",
        options: &[
            (
                "-a, --app <name>",
                "limit the listing to one app's session(s)",
            ),
            (
                "--json",
                "emit the parked execs as JSON, each with the id `pending allow|deny` takes",
            ),
        ],
        details: "Under `[proc] mode = \"ask\"`, an exec matching neither the `allow` nor `deny`\n\
            list is parked — the process blocks in the syscall — awaiting a decision. With no\n\
            verb, lists the parked execs across the live sessions, under the app and the project\n\
            of each, each with its `<session-pid>.<notif-id>` id, the cage pid, how long it has\n\
            waited, and its path; `allow <id>` lets one run, `deny <id>` refuses it (EPERM, never\n\
            running). A parked exec not decided within two minutes is auto-denied (fail-closed), so\n\
            a process tree never hangs on a stalled decision. A session holds at most 256 of them,\n\
            and refuses the next one at once. A program that is not there is not parked: the exec\n\
            fails as it would with no policy.",
    },
    Page {
        path: &["proc", "pending", "allow"],
        synopsis: "sbx proc pending allow <id> [-a <app>] [--session [--for <duration>]] [--save [-l|-g]]",
        summary: "let a parked exec run (optionally remembering or saving a rule)",
        options: &[
            ("<id>", PARKED_EXEC_OPT),
            (
                "--session",
                "also have the session let this program run from now on without asking",
            ),
            ("--for <duration>", REMEMBER_EXEC_FOR_OPT),
            (
                "--save",
                "also write an allow rule for it to a config file, for the launches to come (scope below)",
            ),
            ("-l, --local", SAVE_EXEC_LOCAL_OPT),
            ("-g, --global", SAVE_EXEC_GLOBAL_OPT),
            ("-a, --app <name>", PARKED_EXEC_APP_OPT),
        ],
        details: "The parked exec continues as if no rule had stopped it. The answer is for that\n\
            exec alone unless a rule is kept with it. An id the session no longer holds is\n\
            refused: decided already, auto-denied after two minutes, or left by a program that is\n\
            gone.\n\
            \n\
            `--session` and `--save` keep a rule that names the path the exec is listed at and no\n\
            other: `sbx proc allow` writes one that names every program of a name. They combine.\n\
            Whatever refuses the rule does so before the answer is given, and the program goes on\n\
            waiting: an exec listed with its program behind it, as a script is, has no rule of its\n\
            own, and a config file takes no rule its `[proc]` would not read. A project that\n\
            leaves `[proc]` to the global config is one of those, and `-g` writes there.\n\
            \n\
            The rule goes to the `[proc]` that the session's launches read: the one of the app it\n\
            runs where that app has its own, the one of the config otherwise. Where the rule still\n\
            does not decide the program, a `deny` standing over it for instance, a warning names\n\
            the `sbx test proc` command that says what does. A program under `/nix/store` changes\n\
            path when its package is updated, and its rule no longer names it then.",
    },
    Page {
        path: &["proc", "pending", "deny"],
        synopsis: "sbx proc pending deny <id> [-a <app>] [--session [--for <duration>]] [--save [-l|-g]]",
        summary: "refuse a parked exec (optionally remembering or saving a rule)",
        options: &[
            ("<id>", PARKED_EXEC_OPT),
            (
                "--session",
                "also have the session refuse this program from now on without asking",
            ),
            ("--for <duration>", REMEMBER_EXEC_FOR_OPT),
            (
                "--save",
                "also write a deny rule for it to a config file, for the launches to come (scope below)",
            ),
            ("-l, --local", SAVE_EXEC_LOCAL_OPT),
            ("-g, --global", SAVE_EXEC_GLOBAL_OPT),
            ("-a, --app <name>", PARKED_EXEC_APP_OPT),
        ],
        details: "The parked exec fails with EPERM and never runs. The answer is for that exec\n\
            alone unless a rule is kept with it. An id the session no longer holds is refused:\n\
            decided already, auto-denied after two minutes, or left by a program that is gone.\n\
            \n\
            `--session` and `--save` keep the rule `sbx proc pending allow --help` describes, which\n\
            names the path the exec is listed at and no other, in the same places and under the\n\
            same conditions: the same program at another path still runs or asks. `sbx proc deny`\n\
            writes one that refuses every program of a name.",
    },
    Page {
        path: &["proc", "allow"],
        synopsis: "sbx proc allow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]",
        summary: "persist an allow rule to a config file's [proc] list (or load it live with --session)",
        options: &[
            (
                "<rule>",
                "an exec-target glob (`*`/`?`). Without a `/` it matches the basename (`curl` matches any `curl` on PATH); with a `/` it matches the full exec path (`/usr/bin/*`, `/nix/store/*/bin/git`)",
            ),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the rule under that app's `[app.<name>.proc]`; with `--session`, scope the live load to that app's session(s)",
            ),
            (
                "--session",
                "load the rule into the live overlay of the running enforcing session(s) instead of a config file (writes nothing, no re-trust); it takes effect immediately and dies with the session. An `allow` only loads into an `ask` session (inert under `enforce`). Scopes to the current project by default",
            ),
            ("--for <duration>", HELD_FOR_OPT),
            (
                "--all",
                "with `--session`, widen the live load to every reachable session (all projects), not just the current one",
            ),
        ],
        details: "Adds a rule to the `[proc]` allow list. An `allow` rule only takes effect under\n\
            `mode = \"ask\"` (it exempts a target from parking); under `enforce` everything not denied\n\
            already runs, so an allow there is inert and is refused. Set `mode = \"ask\"` first (or use\n\
            `deny`). Writing the project config re-trusts it (it must be absent or already trusted\n\
            first); the global config and app profiles are trusted by location. `deny` always wins\n\
            over `allow`.\n\
            \n\
            `--session` instead loads the rule into the **live overlay** of the running enforcing\n\
            session(s), which the supervisor folds into every decision — so a target it allows runs\n\
            unasked on an `ask` session from then on. It writes no file (no re-trust) and dies with the\n\
            session; the config-scope flags do not apply. An `execve` already waiting still waits\n\
            (decide it with `sbx proc pending`): the rule governs future execs.\n\
            \n\
            `--for` ends the rule before the session does: an exec after that time parks again. A\n\
            program started within it runs on. `sbx proc rules` lists what is left. A session on an\n\
            older sbx refuses the load rather than hold the rule for good.",
    },
    Page {
        path: &["proc", "unallow"],
        synopsis: "sbx proc unallow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "remove an allow rule from a config file's [proc] list, or from running sessions with --session",
        options: &[
            (
                "<rule>",
                "the allow rule to remove — an exact-string match, but for the spaces around it, of what the file holds, as `sbx config show --details` lists it",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            (
                "-a, --app <name>",
                "edit that app's `[app.<name>.proc]`; with `--session`, take it back from that app's session(s) alone",
            ),
            ("--session", TAKE_BACK_OPT),
            ("--all", TAKE_BACK_ALL_OPT),
        ],
        details: "Removes an `allow` rule added by `sbx proc allow`. Idempotent: removing a rule that is\n\
            not there is a reported no-op, not an error. Editing the project config re-trusts it\n\
            (only when something actually changed); the global config and app profiles are trusted\n\
            by location.\n\
            \n\
            This one **tightens**: an `allow` exempts a target from parking under `mode = \"ask\"`, so\n\
            taking it out means that target parks again and waits for a decision. The mode itself is\n\
            left alone. The add path refuses a rule that would sit inert under the current mode,\n\
            because writing one would silently decide nothing; taking a rule out cannot create that\n\
            state, so there is nothing to guard here.\n\
            \n\
            An emptied list is dropped rather than left as `allow = []`. Read the result back with\n\
            `sbx config show --details`, not `sbx proc rules` — that lists the live `--session`\n\
            overlay, which holds no rule of a config file.\n\
            \n\
            A table left with no key stays, and still replaces the one of the layer below. Where that\n\
            changes the policy, a note says so and gives the command that takes the table out.\n\
            \n\
            `--session` takes the rule back from the running session(s) instead, as `sbx proc rules`\n\
            lists it: the next exec is decided without it, so under `ask` the target parks again. A\n\
            program started by then runs on. A session that was not holding the rule is a reported\n\
            no-op. One on an older sbx takes no rule back, and the command exits 1.",
    },
    Page {
        path: &["proc", "deny"],
        synopsis: "sbx proc deny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]",
        summary: "persist a deny rule to a config file's [proc] list (or load it live with --session)",
        options: &[
            (
                "<rule>",
                "an exec-target glob (`*`/`?`). Without a `/` it matches the basename (`curl` blocks any `curl` on PATH); with a `/` it matches the full exec path (`/usr/bin/*`, `/nix/store/*/bin/git`)",
            ),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the rule under that app's `[app.<name>.proc]`; with `--session`, scope the live load to that app's session(s)",
            ),
            (
                "--session",
                "load the rule into the live overlay of the running enforcing session(s) instead of a config file (writes nothing, no re-trust); it takes effect immediately and dies with the session. Scopes to the current project by default",
            ),
            ("--for <duration>", HELD_FOR_OPT),
            (
                "--all",
                "with `--session`, widen the live load to every reachable session (all projects), not just the current one",
            ),
        ],
        details: "Adds a rule to the `[proc]` deny list — the target is blocked before its `execve` runs\n\
            (EPERM, the syscall never runs), and `deny` always wins over `allow`. On a fresh project\n\
            with no `[proc]` yet, `deny` bootstraps `mode = \"enforce\"` (a denylist), so it takes\n\
            effect at once; an existing `off`/`observe` mode is refused (a rule would be inert). It is\n\
            refused as well where the layer below parks an exec or denies one: a `[proc]` replaces the\n\
            one below it, so the write would lift what is in force there, which the refusal names.\n\
            Writing the project config re-trusts it (it must be absent or already trusted first); the\n\
            global config and app profiles are trusted by location.\n\
            \n\
            `--session` instead loads the rule into the **live overlay** of the running enforcing\n\
            session(s) — so a `--session deny` cuts a target immediately (deny wins over any allow). It\n\
            writes no file (no re-trust) and dies with the session; the config-scope flags do not\n\
            apply. It does not retroactively deny an `execve` already parked (decide that with\n\
            `sbx proc pending`); it governs future execs.\n\
            \n\
            `--for` lifts the deny before the session ends: once that time is over, what the session\n\
            was started with decides again. `sbx proc rules` lists what is left. A session on an older\n\
            sbx refuses the load, and denies nothing more.",
    },
    Page {
        path: &["proc", "undeny"],
        synopsis: "sbx proc undeny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "remove a deny rule from a config file's [proc] list, or from running sessions with --session",
        options: &[
            (
                "<rule>",
                "the deny rule to remove — an exact-string match, but for the spaces around it, of what the file holds, as `sbx config show --details` lists it",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            (
                "-a, --app <name>",
                "edit that app's `[app.<name>.proc]`; with `--session`, take it back from that app's session(s) alone",
            ),
            ("--session", TAKE_BACK_OPT),
            ("--all", TAKE_BACK_ALL_OPT),
        ],
        details: "Removes a `deny` rule added by `sbx proc deny`. Idempotent: removing a rule that is not\n\
            there is a reported no-op, not an error. Editing the project config re-trusts it (only\n\
            when something actually changed); the global config and app profiles are trusted by\n\
            location.\n\
            \n\
            This is the removal that **widens what may exec**, and it widens further here than its\n\
            egress namesake does. Under `mode = \"enforce\"` the deny list is the whole blocklist:\n\
            anything unmatched already runs, so removing the last deny leaves enforcement switched\n\
            on and blocking nothing. There is no allowlist behind it to keep constraining, the way an\n\
            egress policy still has one. The mode is left as it was, so this does not turn\n\
            enforcement off; it empties what enforcement acts on.\n\
            \n\
            An emptied list is dropped rather than left as `deny = []`. Read the result back with\n\
            `sbx config show --details`, not `sbx proc rules` — that lists the live `--session`\n\
            overlay, which holds no rule of a config file.\n\
            \n\
            A table left with no key stays, and still replaces the one of the layer below. Where that\n\
            changes the policy, a note says so and gives the command that takes the table out.\n\
            \n\
            `--session` takes the rule back from the running session(s) instead, as `sbx proc rules`\n\
            lists it: the next exec is decided by what the session was started with, and its other\n\
            live rules. A session that was not holding the rule is a reported no-op. One on an older\n\
            sbx takes no rule back, and the command exits 1.",
    },
    Page {
        path: &["proc", "rules"],
        synopsis: "sbx proc rules [-a|--app <name>] [--all] [--json]",
        summary: "list the live --session rule overlay of the running enforcing session(s)",
        options: &[
            ("--json", "emit the live session rules as JSON"),
            ("-a, --app <name>", "list only the session(s) of that app"),
            (
                "--all",
                "list every reachable session (all projects), not just the current one",
            ),
        ],
        details: "Lists the exec rules loaded live with `sbx proc allow`/`deny --session` across the running\n\
            enforcing session(s). These are session-scoped and never written to config, so nothing else\n\
            surfaces them — the config-file `[proc]` rules are shown by `sbx config show --details`.\n\
            Scopes to the current project by default; `-a <app>` narrows it to one app's sessions,\n\
            `--all` widens it.\n\
            A rule given a time with `--for` is listed with what is left of it.",
    },
    Page {
        path: &["logs"],
        synopsis: "sbx logs [<id>] [--feed <a,b,...>] [-n <N>] [-f|--follow] [--json]  \
                   (alias: sbx log)",
        summary: "every feed of one session, interleaved in time",
        options: &[
            (
                "<id>",
                "a session's NAME or PID while it runs, its PID once it has finished; omit it to \
                 use this project's sole live session, or to list its finished ones",
            ),
            (
                "--feed <a,b,...>",
                "only these feeds: proc, signer, net, fs, ssh, broker, task",
            ),
            ("-n, --lines <N>", "show only the last N events"),
            (
                "-f, --follow",
                "keep streaming until the last feed ends (Ctrl+C stops)",
            ),
            (
                "--json",
                "one JSON object per line (NDJSON), with a `feed` field",
            ),
        ],
        details: "One session's every feed in one column of time: what it execs (`proc`), where it goes\n\
            (`net`), what it writes (`fs`), what it asked your keys to sign (`ssh`), what a broker\n\
            plugin ruled on (`broker`), what a signer plugin formed for its requests (`signer`), and\n\
            the declared operations it invoked (`task`). Several are also readable on their own —\n\
            `sbx proc logs`, `sbx net logs`, `sbx fs logs`, `sbx ssh-agent logs`, `sbx task logs` —\n\
            and those show more of their own detail; this one answers the question none of them can,\n\
            which is what happened in what order. `broker` and `signer` are read here and nowhere\n\
            else.\n\
            \n\
            A finished session is read from the records its feeds left, when it ran under\n\
            `[observe] record`; every feed here keeps one, and a feed that recorded nothing is named\n\
            with its reason like any other. With none of this project's sessions live, the ones it\n\
            recorded are listed.\n\
            \n\
            A feed that is not recording is **named, with the reason**, before the events. That is\n\
            the point: a feed nothing stood up and a feed with nothing to say both come back empty,\n\
            and only that line tells them apart. Most sessions record two or three — `proc` needs\n\
            `--observe`, a `[proc] mode` other than `off` or an `[fs] scan`; `fs` needs `--observe`,\n\
            `net` a filtering `[network] mode`, `ssh` an `[ssh_agent] allow`, `broker` a\n\
            `[broker.<name>]`, `signer` a `[[secret]]` with `sign`, `task` a `[task]`\n\
            table.\n\
            \n\
            Rows are ordered by when each event **happened**. A task invocation is therefore placed\n\
            where it began, not where its record was written when it ended — otherwise a slow\n\
            operation would read as having followed everything that ran while it was still going.\n\
            \n\
            Host-side and read-only: it stands nothing up, and reaches the same owner-only control\n\
            sockets the per-feed verbs use. None of them is ever bound into the cage, so what is\n\
            recorded here is out of reach of what is recorded.\n\
            \n\
            This is not `sbx session logs`, which is a different thing: that one is the agent's own\n\
            stdout and stderr, held on disk for a detached session. This one is what sbx observed.",
    },
    Page {
        path: &["fs"],
        synopsis: "sbx fs <subcommand> [args...]",
        summary: "observe the files a running sandbox writes, and mask project paths in the cage",
        options: &[],
        details: "The filesystem lens of a running session, sibling of `sbx proc` (processes) and `sbx net`\n\
            (egress). `sbx fs logs` is the file-write feed: the files the agent creates, writes,\n\
            deletes, or moves in its project tree, observed host-side with inotify — available for a\n\
            session launched with observation on (`sbx run --observe`).\n\
            \n\
            The other four verbs write the config table of the same name. A `[fs] deny` entry makes a\n\
            project path unreadable in every cage the session builds (the name stays visible, opening\n\
            it returns EACCES; a denied directory reads empty, and everything under it is ENOENT),\n\
            while `[fs] readonly` leaves the real content readable and refuses writes (EROFS). Both\n\
            mask by mounting over the path inside the cage, so the host file is never modified,\n\
            moved, or copied.\n\
            \n\
            These masks are honored from an untrusted project too: they can only close a path of the\n\
            project that declares them. The two keys of `[fs]` that widen, `git_writable` and\n\
            `scan_max_kb`, need a trusted layer. Layers union, so `sbx fs undeny` widens only within\n\
            the layer it edits, and `sbx config show` prints the effective masks, `--global` and\n\
            `--local` those of one file. A single launch takes one with `--fs deny=<path>`, and one\n\
            declared operation may read through a mask with `[task.<name>] unmask`.\n\
            \n\
            Unlike its two siblings this family has no `rules` verb and no `--session` form. A mask\n\
            is a mount and a cage's mounts are fixed when it is built, so there is no live overlay to\n\
            list or to load into: what `sbx net rules` and `sbx proc rules` show is exactly that\n\
            overlay, and the effective masks are already in `sbx config show`.\n\
            \n\
            Run one of the subcommands below.",
    },
    Page {
        path: &["fs", "deny"],
        synopsis: "sbx fs deny <path> [-l|--local|-g|--global] [-a|--app <name>]",
        summary: "persist a path mask to a config file's [fs] deny list",
        options: &[
            (
                "<path>",
                "a project-relative path or glob (`prod.key`, `certs/*.pem`, `secrets/`). A trailing `/` names a directory, which closes whatever appears inside it later",
            ),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the mask under that app's `[app.<name>.fs]`",
            ),
        ],
        details: "Adds an entry to the `[fs]` deny list: the path is closed to the cage from the next\n\
            launch on. The name stays visible and the host file is never touched — only the content\n\
            is masked, by mounting over the path inside the cage.\n\
            \n\
            There is no `--session` form, and that is structural rather than an omission: a mask is a\n\
            mount, and a cage's mounts are fixed when it is built, so `[fs]` resolves at launch and\n\
            has no live overlay to load into. Close the path and relaunch, or reach for\n\
            `[fs] scan`, which asks at every open instead of at launch.\n\
            \n\
            Layers union and no layer can undo one below it, so this only ever adds. Writing the\n\
            project config re-trusts it (it must be absent or already trusted first) — the gate is\n\
            about the re-trust, which covers the whole file, not about the mask: a mask is honored\n\
            from an untrusted project, because it can only take access away.",
    },
    Page {
        path: &["fs", "undeny"],
        synopsis: "sbx fs undeny <path> [-l|--local|-g|--global] [-a|--app <name>]",
        summary: "remove a path mask from a config file's [fs] deny list (the inverse of `sbx fs deny`)",
        options: &[
            (
                "<path>",
                "the deny entry to remove — an exact-string match, but for the spaces around it, of what the file holds (`sbx config show` lists the normalized form, `prod.key` for `./prod.key`)",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            ("-a, --app <name>", "edit that app's `[app.<name>.fs]`"),
        ],
        details: "Removes an entry added by `sbx fs deny`. Idempotent: removing one that is not there is a\n\
            reported no-op, not an error. Editing the project config re-trusts it (only when\n\
            something actually changed).\n\
            \n\
            This removal **widens what the cage can read**, and it widens only within the layer it\n\
            edits. Masks union across layers, so taking an entry out of the project config leaves a\n\
            global or app entry for the same path in force; `sbx config show` lists what still\n\
            stands, and `--global` or `--local` what one file sets.",
    },
    Page {
        path: &["fs", "readonly"],
        synopsis: "sbx fs readonly <path> [-l|--local|-g|--global] [-a|--app <name>]",
        summary: "persist a path mask to a config file's [fs] readonly list",
        options: &[
            (
                "<path>",
                "a project-relative path or glob (`Cargo.lock`, `.git/config`). A trailing `/` names a directory",
            ),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the mask under that app's `[app.<name>.fs]`",
            ),
        ],
        details: "Adds an entry to the `[fs]` readonly list: the path keeps its real content and stays\n\
            readable in the cage, and a write to it is refused (EROFS). The complement of\n\
            `sbx fs deny`, for a file a build must read but nothing should edit.\n\
            \n\
            One hole is worth knowing before relying on it: a mask covers a *path*, not an inode. A\n\
            second hard link to the same file inside the project reaches it around the mask — and for\n\
            a `readonly` entry that second name is writable, not merely readable. sbx warns at launch\n\
            when a masked file has more than one link.\n\
            \n\
            Everything else — no `--session` form, the union across layers, the trust gate on a\n\
            project write — is as `sbx fs deny` describes it.",
    },
    Page {
        path: &["fs", "unreadonly"],
        synopsis: "sbx fs unreadonly <path> [-l|--local|-g|--global] [-a|--app <name>]",
        summary: "remove a path mask from a config file's [fs] readonly list (the inverse of `sbx fs readonly`)",
        options: &[
            (
                "<path>",
                "the readonly entry to remove — an exact-string match, but for the spaces around it, of what the file holds (`sbx config show` lists the normalized form, `prod.key` for `./prod.key`)",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            ("-a, --app <name>", "edit that app's `[app.<name>.fs]`"),
        ],
        details: "Removes an entry added by `sbx fs readonly`, making the path writable again in the cage\n\
            from the next launch on. Idempotent, and it widens only within the layer it edits, on the\n\
            terms `sbx fs undeny` states.\n\
            \n\
            The verb is spelled after what it undoes, like `sbx net unmute` and `sbx proc undeny`: a\n\
            mask is taken back out with the vocabulary it was written in.",
    },
    Page {
        path: &["fs", "logs"],
        synopsis: "sbx fs logs [<id>] [-n <N>] [-f|--follow] [--json]  \
                   (alias: sbx fs log)",
        summary: "the file-write feed of an observed session",
        options: &[
            (
                "<id>",
                "a session's NAME or PID while it runs, its PID once it has finished; omit it to \
                 use this project's sole live session, or to list its finished ones",
            ),
            ("-n, --lines <N>", "show only the last N events"),
            (
                "-f, --follow",
                "stream new events until the session ends (Ctrl+C to stop)",
            ),
            ("--json", "emit one object per event (NDJSON), for a pipe"),
        ],
        details: "The file-write feed — the files an agent creates, writes (`write` is a completed\n\
            write-and-close), deletes (`remove`), or moves (`rename`) in its project tree, in order,\n\
            with the time each change was seen. Observed host-side with inotify (no privilege, no cage\n\
            cooperation), so the session must have been launched with observation on: `sbx run\n\
            --observe` (or `sbx app run <name> --observe`, the same flag that feeds `sbx proc logs`). A\n\
            session without it is reported as unobserved, not empty.\n\
            \n\
            It is the way to watch an observed session from another terminal — and the only way to\n\
            watch a detached (`--detach`) one. With no id this project's sole live session is used;\n\
            otherwise name one by its NAME or PID.\n\
            \n\
            A session that has **ended** is read too, when it ran under `[observe] record`, which\n\
            keeps its events on disk; without it they go with the session.\n\
            \n\
            Scope: only the project tree is watched. The per-project nix store and the app home are\n\
            excluded as provisioning/state noise, build/VCS/vendor trees (`.git`, `node_modules`,\n\
            `target`, `.venv`) are filtered out, and the cage's `/tmp` is a private tmpfs invisible\n\
            to the host.",
    },
    Page {
        path: &["ssh-agent"],
        synopsis: "sbx ssh-agent <subcommand> [args...]",
        summary: "what a running sandbox asked your ssh keys to sign",
        options: &[],
        details: "The credential lens of a running session, sibling of `sbx net` (egress), `sbx fs`\n\
            (files) and `sbx proc` (processes). A cage granted a key through `[ssh_agent] allow`\n\
            never holds it — it asks a filtering broker, which asks your own agent. `sbx ssh-agent\n\
            logs` is the record of those asks.\n\
            \n\
            Run one of the subcommands below.",
    },
    Page {
        path: &["ssh-agent", "logs"],
        synopsis: "sbx ssh-agent logs [<id>] [-n <N>] [-f|--follow] [--json]  \
                   (alias: sbx ssh-agent log)",
        summary: "the signature feed of a session with a granted key",
        options: &[
            (
                "<id>",
                "a session's NAME or PID while it runs, its PID once it has finished; omit it to \
                 use this project's sole live session, or to list its finished ones",
            ),
            ("-n, --lines <N>", "show only the last N events"),
            (
                "-f, --follow",
                "stream new decisions until the session ends (Ctrl+C to stop)",
            ),
            ("--json", "emit one object per event (NDJSON), for a pipe"),
        ],
        details: "One line per decision the ssh-agent broker made, in order, with the time it was made:\n\
            \n\
              list     which granted keys were offered, and how many were withheld\n\
              sign     a signature was produced — with which key, and toward which server\n\
              refuse   a request was turned away, and why\n\
            \n\
            A signature request names a key and a session, never a destination. But an ssh client\n\
            binds the connection to the server's host key first (that is how an `ssh-add -h`\n\
            constraint is enforced), so a signature is recorded `toward a server said to hold\n\
            SHA256:…` — the same spelling `known_hosts` uses. It is what the client said, not\n\
            something sbx verified.\n\
            \n\
            Read host-side over a socket under the data directory that is never bound into the\n\
            cage, so the agent can neither read the record of what it asked for nor amend it. The\n\
            ring lives in the launcher's memory for the life of the session, and nothing is written\n\
            to disk unless `[observe] record` is on. A session whose config grants no key has no\n\
            broker, and is reported as such — distinct from a broker nothing has asked anything of.",
    },
    Page {
        path: &["secret"],
        synopsis: "sbx secret <subcommand> [args...]",
        summary: "the credentials this configuration declares, and whether they resolve",
        options: &[],
        details: "What credentials this project carries and what they are for, by name, and with `check`\n\
            whether each one resolves. A value is never shown. `list` reads none either and resolves\n\
            no source: an inventory that decrypted a sops file to print a name would be a way to make\n\
            sbx decrypt on demand.\n\
            \n\
            Both answer for the configuration a launch from the same shell would have, the `SBX_*`\n\
            variables included.\n\
            \n\
            The wire-injected ones (`[secret.\"host\"]`) are brokered into a request by the egress\n\
            proxy, so the value never enters the cage. The ones of a declared operation\n\
            (`[task.<name>.secret]`) are read from its environment. The one a `[broker.<name>]`\n\
            places and the one of the `[distro]` registry are read by sbx, on the host.\n\
            `sbx secrets` is an alias.",
    },
    Page {
        path: &["secret", "list"],
        synopsis: "sbx secret list [-a|--app <name>] [--sources]  (alias: sbx secret ls) [--json]",
        summary: "the declared credentials, by name",
        options: &[
            (
                "--json",
                "emit the inventory as JSON (always with the resolver chain, never a value)",
            ),
            (
                "-a, --app <name>",
                "fold that app's overlay, so the inventory is what `sbx app run <name>` would carry",
            ),
            (
                "--sources",
                "also show where each value would come from, by locator (a variable name, a file path)",
            ),
        ],
        details: "One line per credential: its name, where it goes (a destination host for a wire\n\
            injection, the operation for a task credential, or that a broker places it or the\n\
            `[distro]` registry asks for it), `optional` for one a launch goes on without, and its\n\
            description.\n\
            \n\
            Set `name` and `description` on a `[secret.\"host\"]` entry to make this listing legible —\n\
            a credential with no name is listed under its destination host. A name is also what a\n\
            substituted value is reported as (`${NAME}`) in a task's output, so keep names\n\
            non-sensitive.\n\
            \n\
            Exits 2 on a configuration a launch refuses.",
    },
    Page {
        path: &["secret", "check"],
        synopsis: "sbx secret check [<ref>] [-a|--app <name>] [--json]",
        summary: "resolve the credentials without launching, and say which do not",
        options: &[
            (
                "<ref>",
                "a `scheme://locator` to resolve alone, whether an entry names it or not (default: every credential)",
            ),
            (
                "--json",
                "print what came of each credential as a JSON document (never a value)",
            ),
            (
                "-a, --app <name>",
                "fold that app's overlay, so what is checked is what `sbx app run <name>` resolves",
            ),
        ],
        details: "Reads the source of each credential the way a launch reads it, and prints one line per\n\
            credential: the source that answered, or why none did, never the value.\n\
            \n\
            With <ref>, a `scheme://locator` such as `env://GH_TOKEN` or `sops://secrets.yaml#token`,\n\
            that reference alone is resolved, declared or not: a way to try one before writing it as\n\
            the `from` of an entry. A reference with no scheme is refused without being repeated,\n\
            since it may be the secret itself.\n\
            \n\
            [FAIL] is a credential that does not resolve. [warn] is one whose entry says\n\
            `optional = true`: a launch goes on and denies its destination. It is also the credential\n\
            of a broker a launch gives the cage none of, or whose plugin places none: the line says\n\
            why, and no source of it is read. The exit code is 1 when there is a [FAIL], 0 otherwise,\n\
            and 2 when the configuration is one a launch refuses.\n\
            \n\
            The sources are really read, host-side: sops decrypts, and a resolver plugin runs in its\n\
            sandbox, where it may ask to unlock a vault, reach its network or renew a session, as it\n\
            does at a launch. A project nobody approved declares no credential, so none of its sources\n\
            is read.\n\
            \n\
            An entry the configuration leaves out, one with no `type` or whose scheme no plugin\n\
            claims, is no credential to resolve: a warning names it and the exit code does not count\n\
            it. `sbx config check --strict` is what fails on one.\n\
            \n\
            That a source answers does not say the value is the right one: nothing is sent to the\n\
            destination, and a `sign` plugin is not started.",
    },
    Page {
        path: &["task"],
        synopsis: "sbx task <subcommand> [args...]",
        summary: "list and invoke the declared operations a session offers",
        options: &[],
        details: "A **declared operation** is a fixed command sbx runs on a caller's behalf, in an\n\
            ephemeral sibling cage, with a credential the caller never holds — so an agent can use a\n\
            token or a database password without the value ever entering its own cage. Declared as\n\
            `[task.<name>]` in a trusted config, an app profile, or a bundle.\n\
            \n\
            The caller influences exactly two things: the declared `params` (each bounded by a\n\
            `match` pattern or an `enum`) and the variable names in `env_allow`. The program, the\n\
            environment, the credential and the ceilings are the declaration's.\n\
            \n\
            Every verb takes the thing it is about as its argument — an operation, an invocation for\n\
            `result`, either one for `status`, `show`, `stop` and `logs` — and `--session <id>` names\n\
            which session. `run`, `result` and `stop` need it when more than one session offers\n\
            operations, and when the only one was not launched from this directory. An **invocation\n\
            id** is the number `status` shows while it runs and the one its line in `logs` carries\n\
            afterwards; it is not a session id.\n\
            \n\
            `list`, `secrets` and `run` work both inside the cage (where the agent uses them) and on\n\
            the host, so an operation is testable exactly as the agent sees it. `status`, `show`,\n\
            `stop`, `result`, `logs` and `run --detach` are **host-only**, and by construction: they\n\
            live on a socket that is never bound into a cage. The record is not for the recorded party\n\
            to read, and an invocation id is per session — a cage that could stop one could stop the\n\
            invocation *you* started. `--detach` is there too because a detached invocation is only\n\
            reachable through those verbs: a caller that could start one without being able to watch\n\
            or end it would be creating invocations nobody owns, several at once.\n\
            \n\
            `sbx tasks` is an alias for the whole namespace.\n\
            \n\
            A task's program must come from a tree no cage can write. Every host-side package backend\n\
            (`nix:`, a remote `flake:`, `deb:`, `appimage:`, `tarball:`) already is one.\n\
            A `mise:` tool is not — it installs in-cage under a writable home — so a task declares it\n\
            in its own `packages` and sbx fills a per-project pool host-side, mounted read-only.",
    },
    Page {
        path: &["task", "list"],
        synopsis: "sbx task list [<operation>] [--session <id>] [--json]  (alias: sbx task ls)",
        summary: "the operations a session offers, with their parameters and ceilings",
        options: &[
            ("<operation>", "show only this one; omit it for all of them"),
            (
                "--session <id>",
                "the session to ask (host-side, when several offer operations)",
            ),
            (
                "--json",
                "print the operations as one JSON document on stdout (host-side only)",
            ),
        ],
        details: "One row per operation: its name, its parameter names and its timeout. A column appears\n\
            only when some operation makes it worth showing — a hidden stream, an output directory,\n\
            a missing tool — because a column that reads the same on every line is not information.\n\
            \n\
            A `RUNNING` column appears while something is running, holding **how many** invocations\n\
            of that operation are live (several at once is ordinary; `sbx task status` shows them\n\
            individually). Host-side only — a cage cannot reach the socket that knows.\n\
            \n\
            With no `--session`, every session offering operations is listed and a `SESSION` column\n\
            says which is which. `run`, `result` and `stop` make you name one instead, unless the only\n\
            one was launched from this directory: reading is harmless, but guessing which session to\n\
            *run* in would use the wrong credential.\n\
            \n\
            A `MISSING TOOLS` column marks an operation whose declared `packages` are not in the tool\n\
            pool as declared. The pool is filled best-effort at launch: that operation is refused when\n\
            the pool holds another version of the tool and fails at exec otherwise, and this is where\n\
            it shows before you invoke it.\n\
            \n\
            A `DECLARED IN` column says which config holds each operation's `[task.<name>]` block —\n\
            `global`, `project`, `app:<name>` or `bundle:<name>`, the same `kind:name` spelling\n\
            `sbx session ls` uses — and appears only when they do not all agree, like the others. It never overlaps with `sbx session ls`,\n\
            which names the app and the project but no bundle: the rows disagree exactly when more\n\
            than one source contributed, which is exactly when that listing cannot answer it.\n\
            `sbx task show <operation>` gives it either way, and adds where an inherited ceiling\n\
            came from — an operation is composed of its own block plus whatever `[task.defaults]`\n\
            it inherits, and those can be different files.\n\
            \n\
            Inside the cage the session is implicit (a caller may only reach its own).",
    },
    Page {
        path: &["task", "secrets"],
        synopsis: "sbx task secrets [<operation>] [--session <id>] [--json]",
        summary: "the credentials the operations carry — names and descriptions only",
        options: &[
            ("<operation>", "show only what this one carries"),
            ("--session <id>", "the session to ask"),
            (
                "--json",
                "print the credentials as one JSON document on stdout (host-side only)",
            ),
        ],
        details: "Names, the operation each belongs to, the encoding it is rendered with, and its\n\
            description. Never a value, and never a source locator: what a caller needs to know is\n\
            which credentials an operation carries, not where they come from.\n\
            \n\
            A credential's name is what a substituted value is reported as (`${NAME}`) if it ever\n\
            reaches the output — so keep names non-sensitive.",
    },
    Page {
        path: &["task", "run"],
        synopsis: "sbx task run <operation> [--param KEY=VALUE]... [--env KEY=VALUE]... [--detach] [--session <id>] [--json]",
        summary: "invoke one declared operation",
        options: &[
            (
                "<operation>",
                "the operation to run, as `sbx task list` shows it",
            ),
            (
                "-p, --param KEY=VALUE",
                "a declared parameter's value; repeatable. Refused unless it satisfies the declared bound",
            ),
            (
                "-e, --env KEY=VALUE",
                "a variable the declaration's `env_allow` permits; repeatable",
            ),
            (
                "--detach",
                "start it and print its invocation id instead of waiting; collect it with `sbx task result` (host-side only)",
            ),
            (
                "--session <id>",
                "the session to run in (host-side, when several offer operations or the only one was not launched from this directory)",
            ),
            (
                "--json",
                "print the whole result as one JSON document on stdout, streams included",
            ),
        ],
        details: "The exit code is the command's own, so an operation composes in a script like the program\n\
            it wraps; a *refusal* — an unknown operation, a value outside its bound, an unlisted\n\
            variable, an exhausted quota — is exit **125** and never runs anything, so it stays\n\
            distinguishable from the command having run and failed.\n\
            \n\
            stdout and stderr are returned only if the declaration shows them, and every credential\n\
            value found in either is replaced by `${NAME}` first. That substitution is hygiene, not a\n\
            boundary: it catches the dominant accident (a credential echoed into an error message)\n\
            and cannot catch a value the command itself transformed. The count of substitutions is\n\
            reported, and it is the trustworthy signal — a `${NAME}` in the text could have been\n\
            printed by the command.\n\
            \n\
            Apart from that substitution the streams are the command's bytes, written out\n\
            unescaped: a redirect captures exactly what it printed, and a control sequence in its\n\
            output reaches your terminal as it would if you had run the program there. Pipe the\n\
            output through `cat -v` to read it as text.\n\
            \n\
            With `--json` everything above becomes fields of one document on stdout — the two streams\n\
            among them, so nothing interleaves with it, and the warnings printed as prose otherwise\n\
            (`timed_out`, `stopped`, `truncated`, `redacted`, `refused`, `output`) are values rather\n\
            than text to match. `refused` names a hundred programs at most, and `refused_more` says\n\
            whether there were others. A withheld stream is `null` and an empty one is `\"\"`. A\n\
            refusal is a document too, with `error` set and `exit` null: nothing ran.\n\
            \n\
            `--detach` starts the operation and returns straight away, printing the invocation id on\n\
            stdout and nothing else — so `id=$(sbx task run --detach <name>)` is the whole of it.\n\
            Everything a caller could act on is still decided before that id is handed back (an\n\
            unknown operation, a value outside its bound, an output directory another invocation is\n\
            already using), so an id means the operation is running. What can only fail later — a\n\
            credential that will not resolve — is held and reported by `sbx task result`.\n\
            \n\
            At most **4** detached invocations run at once, separately from the session's call quota:\n\
            each holds a cage, a proxy and a scope of its own, and the quota bounds how many are ever\n\
            started rather than how many run together. Detached or not, an invocation dies with its\n\
            session — the plane that runs it is part of it. The session stops it, waits a second at\n\
            most for it to end, and warns of one that takes longer, which `sbx logs` shows as `cut`\n\
            when the session keeps a record.",
    },
    Page {
        path: &["task", "result"],
        synopsis: "sbx task result <invocation> [--session <id>] [--json]",
        summary: "collect what a detached invocation produced (host-only)",
        options: &[
            (
                "<invocation>",
                "the id `sbx task run --detach` returned; never an operation name, which would name several",
            ),
            (
                "--session <id>",
                "the session that ran it, when it was not launched from this directory or several offer operations",
            ),
            ("--json", "the same document `sbx task run --json` prints"),
        ],
        details: "Identical to what a foreground `sbx task run` would have printed, down to the exit code:\n\
            detaching changes *when* a result arrives and nothing about what it is. The streams are\n\
            already substituted and truncated exactly as they would have been.\n\
            \n\
            Reading a result does not consume it — a session holds the last **32**, so collecting one\n\
            twice is fine and older ones are eventually dropped to make room. Four answers are\n\
            distinguished rather than merged, because they call for different things: the result\n\
            itself; *still running* (`sbx task status` watches it); *finished but no longer held*;\n\
            and *no such invocation*. An invocation of the foreground is named as such, while it\n\
            runs as well as after: its result goes to the caller that waits for it and is never\n\
            kept here.",
    },
    Page {
        path: &["task", "status"],
        synopsis: "sbx task status [<invocation>|<operation>] [--session <id>] [--json]",
        summary: "the operations this session is running right now (host-only)",
        options: &[
            (
                "<invocation>|<operation>",
                "narrow to one invocation id, or to one operation's invocations",
            ),
            (
                "--session <id>",
                "the session to ask, when several offer operations",
            ),
            (
                "--json",
                "print the invocations as one JSON document on stdout",
            ),
        ],
        details: "One line per invocation in flight: its id, which operation it is, how long it has been\n\
            running, the pid of its cage, and its state — `running`, `detached` (nobody is waiting\n\
            for it), or `stopping` (a stop has been asked for and it has not ended yet).\n\
            \n\
            The id is the **invocation's**, and it is the same number everywhere: `sbx task stop`\n\
            takes it, `sbx task result` collects a detached one by it, and the line the invocation\n\
            leaves in `sbx task logs` carries it.\n\
            \n\
            A caller blocked on its own `sbx task run` cannot see it here — it is waiting for the\n\
            answer. This is the view from another terminal, which is also the only place a stop can\n\
            come from, and it is where a `--detach`ed invocation is watched from start to finish.",
    },
    Page {
        path: &["task", "show"],
        synopsis: "sbx task show <invocation>|<operation> [--session <id>] [--json]",
        summary: "everything about one invocation or one operation (host-only)",
        options: &[
            (
                "<invocation>|<operation>",
                "an invocation id, running or finished, or an operation's name",
            ),
            (
                "--session <id>",
                "which session to ask, when several declare the same name",
            ),
            (
                "--json",
                "print what the session says of it as one JSON document on stdout",
            ),
        ],
        details: "The listings answer \"what is there\" a line at a time; this answers \"what is *that*\" in\n\
            full: for a running invocation its state, pid and elapsed time, and the command with this\n\
            invocation's parameters substituted in; for one that is over, what the log kept. Both\n\
            then carry the declaration it runs under — the ceilings, the streams, what it may reach\n\
            on the network, which tools it needs, and which credentials it carries.\n\
            \n\
            A detached invocation reads as `detached` while it runs; once it is over its state is how\n\
            it *ended* and a separate `detached` line says so. The two are orthogonal — a detached\n\
            invocation can equally have finished, been stopped, or timed out — and that line is what\n\
            says its result went to `sbx task result` rather than to a caller.\n\
            \n\
            **Never an environment value.** A task's credentials are resolved for one invocation and\n\
            held nowhere this can reach, so their absence is structural rather than a filter; what is\n\
            shown is their names, which is what a substituted value is reported as anyway.\n\
            \n\
            A field with nothing to say is left out rather than printed blank, and a value longer\n\
            than 65,536 characters is cut there and ends in `…`.",
    },
    Page {
        path: &["task", "stop"],
        synopsis: "sbx task stop <invocation|operation> [--session <id>]",
        summary: "end one running invocation (host-only)",
        options: &[
            (
                "<invocation|operation>",
                "the invocation id `sbx task status` shows, or the operation's name when only one of its invocations is running",
            ),
            (
                "--session <id>",
                "the session it is running in, when several offer operations or the only one was not launched from this directory",
            ),
        ],
        details: "The cage is torn down, so nothing the operation started outlives it. The caller gets its\n\
            result with whatever the command produced up to that point, marked **stopped** — which\n\
            stays distinct from the timeout that ends an invocation the same way, because one is the\n\
            declaration's ceiling firing and the other is you deciding.\n\
            \n\
            Stopping is not instant, and the answer says which happened. A request that arrives while\n\
            the invocation is still resolving a credential or standing up its proxy is honored once\n\
            that step returns; until then this reports that it was asked to stop and is still\n\
            finishing, and exits non-zero. Naming an invocation that has already ended says so.\n\
            \n\
            An artifact left in a `output = true` directory stays as the stopped command left it:\n\
            partial, and only the next invocation clears it.",
    },
    Page {
        path: &["task", "logs"],
        synopsis: "sbx task logs [<invocation>|<operation>] [--session <id>] [--json]  (alias: sbx task log)",
        summary: "a session's invocation log (host-only)",
        options: &[
            (
                "<invocation>|<operation>",
                "only this invocation id, or only this operation's invocations",
            ),
            ("--session <id>", "the session whose log to read"),
            (
                "--json",
                "print the invocations as one JSON document on stdout",
            ),
        ],
        details: "One line per invocation: its id, when it finished, which operation, the exit code, how\n\
            many credential values were substituted out, whether the output was truncated, whether\n\
            the timeout fired or a stop ended it, and how long it took. A refusal is recorded too,\n\
            with its reason.\n\
            \n\
            `ID` is the invocation's own id — the one `sbx task status` showed while it ran. It is\n\
            drawn when the invocation starts and the line is written when it ends, so two overlapping\n\
            invocations appear in the order they finished and their ids can read out of order. An id\n\
            of `-` marks a request refused before it was admitted at all.\n\
            \n\
            Neither the command nor any parameter value is recorded: the command is fixed by the\n\
            declaration, and a value can carry a secret. The log is in-RAM, bounded, and dies with\n\
            the session unless `[observe] record` keeps it on disk, where `sbx logs <id>` reads it\n\
            once the session is over. It is not readable from inside the cage, because the recorded\n\
            party does not get to read the record.",
    },
    Page {
        path: &["plugins"],
        synopsis: "sbx plugins <subcommand> [args...]",
        summary: "inspect and manage plugins and plugin stores",
        options: &[],
        details: "Host-level — installed plugins are read from the data directory. `info`,\n\
            `install`, `store install` and `upgrade` also read the config of the current directory\n\
            for `[plugin.<name>]`: run them from the project that declares it. A resolver plugin\n\
            declares a `scheme://` sbx can route a secret `from` reference to; a broker and a\n\
            signer are named by their own name, the first fencing a host resource and the second\n\
            forming the credential that authenticates one request.",
    },
    Page {
        path: &["session"],
        synopsis: "sbx session <subcommand> [args...]",
        summary: "inspect and control the live sandbox sessions",
        options: &[],
        details: "A session is a live sandbox cage. `sbx session ls` lists them, `sbx session logs`\n\
            shows a detached one's output, `sbx session attach` runs a shell or a command inside\n\
            one, and `sbx session stop` ends them. Host-side — reads the on-disk session registry\n\
            (daemonless), launches nothing. `sbx sessions` is an alias.\n\
            \n\
            Run one of the subcommands below.",
    },
    Page {
        path: &["session", "ls"],
        synopsis: "sbx session ls  (alias: sbx session list) [--json]",
        summary: "list the live sandbox sessions",
        options: &[(
            "--json",
            "emit the sessions as JSON (age in seconds, not `2h13m`)",
        )],
        details: "Lists the live sandbox sessions from the on-disk registry (daemonless). Reading\n\
            the registry re-validates and prunes dead records, so the list is always\n\
            current. An app session shows its app name, so you can tell which sessions are\n\
            agents. MODE says how each was launched: `detached` for a background daemon\n\
            (`--detach`), whose output `sbx session logs` can read, or `foreground` for one\n\
            running in the terminal that started it.",
    },
    Page {
        path: &["session", "logs"],
        synopsis: "sbx session logs <id> [-f] [-n <N>] [--all]  (alias: sbx session log)",
        summary: "show a detached session's output",
        options: &[
            ("<id>", "the PID reported when the session was detached"),
            ("-f, --follow", "keep streaming until the session exits"),
            (
                "-n, --lines <N>",
                "show only the last N lines of the initial listing",
            ),
            (
                "--all",
                "show every session that wrote to this log, not just the most recent",
            ),
        ],
        details: "A session started with --detach has no terminal, so its output is redirected to\n\
            `<data>/logs/<id>.log`. This reads that file back. A foreground session has no log —\n\
            its output is on the terminal that started it — and `sbx session ls` marks which is\n\
            which in its MODE column.\n\
            \n\
            The id is required and is resolved straight to the log file, never through the\n\
            session registry: the registry drops a record as soon as the process dies, so a\n\
            lookup would fail in exactly the case this command exists for — reading why a\n\
            background agent stopped. It works the same on a session that exited hours ago as on\n\
            a running one; `--follow` on an exited session prints and returns rather than waiting\n\
            for output that will never come. When the session registry cannot be read, whether\n\
            the session still runs is not known: `--follow` prints the log and exits 1 rather\n\
            than wait for an end it could not see.\n\
            \n\
            The log's bytes go to stdout unchanged, so redirecting captures the agent's output as\n\
            it wrote it; the context line goes to stderr. Unchanged means unescaped: a control\n\
            sequence the agent printed reaches your terminal as it would have in the foreground,\n\
            and `| cat -v` shows it as text. Two kinds of line are sbx's own, marked `=== … ===` and\n\
            written before the agent's first byte: a header naming the session, its app and its\n\
            project, which only --all shows, and one `=== sbx trust-drop: … ===` per security field\n\
            the trust gate dropped from this launch. That note is here because a detached session\n\
            states its dropped fields on the terminal it is about to lose — this is the only record\n\
            that outlives it. What sbx says once the agent runs is an ordinary `sbx: warning:` line\n\
            among the agent's output. Logs are keyed by PID and appended to, so a PID the kernel\n\
            later reuses writes into the same file — the header line separates them and only the\n\
            most recent session is shown unless you pass --all.\n\
            Host-side: reads a file, launches nothing. The hundred most recent logs are kept, and a\n\
            running session's log is never removed. `sbx gc --logs` removes the others sooner.",
    },
    Page {
        path: &["session", "attach"],
        synopsis: "sbx session attach <id> [-- command [args...]]",
        summary: "run a shell or a command inside a running session's live cage",
        options: &[
            (
                "<id>",
                "the NAME or the PID `sbx session ls` shows for the session",
            ),
            (
                "-- command [args...]",
                "run this command in the cage instead of an interactive shell",
            ),
        ],
        details: "Joins the running cage the way `docker exec` does — the agent's live processes, its\n\
            real /tmp, and its network. With no command it opens an interactive shell (needs a\n\
            terminal); with `-- command` it runs that command: through a pty when stdin is a\n\
            terminal (interactive, job control), through inherited stdio when it is a pipe or\n\
            script (clean bytes, so it composes with pipes and redirection). The command's exit\n\
            status becomes sbx's. Either way it re-applies the cage's confinement — the full seccomp\n\
            denylist (what `[seccomp] allow` re-permits stays refused), no_new_privs, and dropped\n\
            capabilities. The session's `[proc]` and `[fs] scan` rules and its resource limits do\n\
            not cover it. Provisions nothing and reads no config; needs a live session\n\
            (run `sbx session ls`). A bare shell keeps running until you type `exit`; the agent\n\
            keeps running either way.",
    },
    Page {
        path: &["session", "stop"],
        synopsis: "sbx session stop [--delay <secs>] [--] <id>...|--all",
        summary: "stop running sessions",
        options: &[
            (
                "<id>...",
                "the NAME or the PID `sbx session ls` shows, for each session to stop",
            ),
            (
                "--all",
                "stop every live session (mutually exclusive with explicit ids)",
            ),
            (
                "--delay <secs>",
                "seconds to wait after SIGTERM before SIGKILL (default 10; 0 = at once)",
            ),
            (
                "--",
                "end sbx's own flags; every later word is an id, even --all",
            ),
        ],
        details: "Sends SIGTERM to what runs in the cage, then SIGKILL to what is left after the grace\n\
            delay, which several sessions share. Either ids or --all is required, not both. --all\n\
            targets every session, interactive shells included.",
    },
    Page {
        path: &["trust"],
        synopsis: "sbx trust [--yes] [path] | sbx trust --show [path]",
        summary: "vouch for a project config's current contents",
        options: &[
            ("[path]", "the config to act on (default ./.sbx.toml)"),
            (
                "--show",
                "report the trust state and what approving would grant, without changing it",
            ),
            (
                "--yes",
                "record without asking (required without a terminal, e.g. in a script)",
            ),
        ],
        details: "Vouches for a config's current contents, so its security-relevant fields are\n\
            honored until the file changes again. Trust is bound to the file's contents, so\n\
            any edit re-arms the gate, and a project changed since it was trusted stops a launch\n\
            until it is re-approved (`sbx config show` still answers, and says so). `[fs]` is the\n\
            one table this does not govern: it can only close project paths off inside the cage,\n\
            so it applies whether or not the file is trusted, except its two keys that widen\n\
            instead (`scan_max_kb`, `git_writable`).\n\
            \n\
            The trust also covers the mise files beside the config, those its `mise_files`\n\
            lists, and every sops file it names in the project: a `sops://` source there is\n\
            decrypted only as the bytes approved here.\n\
            \n\
            Before recording, it prints what the trust grants: first each host, credential,\n\
            bind, port or relaxation the approval opens, resolved as a launch would and marked\n\
            !! (hard to take back) or ! (a named hole); then the lines of the config, of its mise\n\
            files and of its sops files that changed since they were last approved, or every line\n\
            when nothing was approved before; then how many of the grants are marked. It then\n\
            asks a terminal to confirm; without one it refuses unless --yes is given. A config\n\
            that already matches its approval is recorded without a question, since it grants\n\
            nothing new. One whose apps hold more network rules than sbx reads together is shown\n\
            and refused, --yes or not: what it grants cannot be listed whole.\n\
            \n\
            Only a project's .sbx.toml has a trust to record, under its own path: a project\n\
            whose .sbx.toml links elsewhere is trusted by trusting that link. The global config,\n\
            app profiles, bundles and egress groups are trusted by location, and no trust is\n\
            recorded for any other file; a launch that names one (`sbx run --config @<file>`)\n\
            applies it as written. For either, sbx trust says so and records nothing.",
    },
    Page {
        path: &["untrust"],
        synopsis: "sbx untrust [path]",
        summary: "revoke a project config's trust",
        options: &[("[path]", "the config to act on (default ./.sbx.toml)")],
        details: "Revokes a config's trust, so its security-relevant fields stop applying until it\n\
            is trusted again. A file trusted by location, or one no trust is recorded for (see\n\
            `sbx trust`), has none to revoke, and the answer says so.",
    },
    Page {
        path: &["web"],
        synopsis: "sbx web [--port <port>] [--no-open]",
        summary: "configure sandboxes, check what they allow, start them, upgrade them, free the room they take, install plugins and answer what they ask, from a browser on this machine",
        options: &[
            (
                "--port <port>",
                "the port to listen on, 1 to 65535, but for the few no browser opens (default: one that is free)",
            ),
            ("--no-open", "print the link without opening a browser"),
        ],
        details: "Serves a page on this machine for as long as the command runs, prints the link to it\n\
            and opens it in the desktop's browser; Ctrl-C stops it, and nothing listens\n\
            otherwise. It opens on the project of the current directory.\n\n\
            Every setting of the project, of the global config, of the apps, the bundles and\n\
            the egress groups has its form there. The file is shown beside it as it would be\n\
            written, comments kept, with what is refused and what the change grants, and it is\n\
            written when you save. A project's config is trusted as `sbx trust` does it: over\n\
            contents the page showed, and no others. A credential is written as the reference\n\
            that finds it, and its value is never shown. A tool is found by name, as\n\
            `sbx search` does it, and added to the packages. Apps, bundles and egress groups are\n\
            brought in from files, and given out as the files the `import` of `sbx app`,\n\
            `sbx bundle` and `sbx net groups` reads.\n\n\
            Before anything starts, the page answers what `sbx test`, `sbx secret check` and\n\
            `sbx doctor` do: whether an address, a file or a program is allowed, whether the\n\
            credentials are found, which reads them, and whether this machine can run a\n\
            sandbox.\n\n\
            A command or an app is started there, in a terminal of the page that ends with the\n\
            console, or as a detached session of the project, which goes on when the console\n\
            stops. It can be given settings of its own for that launch, and learn what its app\n\
            needs. The sessions of the machine are listed, with what each runs, and can be\n\
            stopped or given a rule, and a shell is opened in one as `sbx session attach` does\n\
            it. What one does is followed as it happens, in the lines `sbx logs` shows, and so\n\
            is what a detached one prints, without its colours and cursor moves. Both are read\n\
            once it has ended too: what it did when it kept a record, and what it printed.\n\n\
            The tasks a session declares are run from a form with their parameters, listed\n\
            while they run, stopped, and what they printed is read, as `sbx task` does it.\n\n\
            `sbx upgrade` is run there too, for the project or for one app, or as a dry run\n\
            first. What it says is shown as it goes, and it can be stopped. `self` is left to\n\
            the terminal.\n\n\
            Every address the project's sessions asked for is listed with how often it was\n\
            allowed, denied and blocked, and the counters are cleared, as `sbx net stats` does\n\
            it.\n\n\
            What the data directory holds is measured on request, by project and by app. What\n\
            nothing uses any more is looked for, then removed when you agree, as `sbx gc`,\n\
            `sbx projects rm` and `sbx app prune` do it. What the home of an app holds is\n\
            listed, one part of it is removed, or the app with all of it, as `sbx app rm\n\
            --purge` does it. The data is moved into a volume, which is also detached\n\
            and left, as `sbx storage` does it: the console has to be started again once the\n\
            data is somewhere else.\n\n\
            The plugins are listed with what each may reach, installed from a signed store or\n\
            from a directory, brought to the version their store lists, and removed, as\n\
            `sbx plugins` does it. A store is given the new key its author tells, and a\n\
            directory of your own is signed into one.\n\n\
            What a session waits for you to decide, a network request or a program under\n\
            `mode = \"ask\"`, is allowed or denied for once, for the session or for good. The last\n\
            answers for the session at once, then shows the rule that does so for later launches\n\
            and the line it takes in the project's config, written when you save it. While the\n\
            console runs, a click on the desktop's notification of what waits opens it there,\n\
            with `--no-open` too.\n\n\
            The link opens one session, once, within two minutes; Enter in the terminal prints\n\
            another. The page answers the user who started it alone, at that address alone.",
    },
    Page {
        path: &["config"],
        synopsis: "sbx config <subcommand>",
        summary: "inspect and edit the project configuration",
        options: &[],
        details: "Inspect or edit the configuration for the current project. `sbx config show` prints\n\
            the resolved, trust-gated view a launch would use (add --json for the machine-readable\n\
            model); check says whether a launch would refuse it, as an exit code; get/set/add/rm/unset\n\
            read and edit a single raw layer file; path prints which file a scope targets; and edit\n\
            opens it in your editor.\n\
            \n\
            Run `sbx config show` for the resolved configuration, or one of the subcommands below.",
    },
    Page {
        path: &["config", "get"],
        synopsis: "sbx config get <key> [-l|--local|-g|--global|-c <file>] [-a|--app <name>]",
        summary: "read a value from a single config file",
        options: &[
            ("<key>", "a dotted key, e.g. env.FOO or nixpkgs"),
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "-a, --app <name>",
                "address the key under that app (app.<name>.<key> inline, or -g reads its profile)",
            ),
        ],
        details: "Prints the value declared at a dotted key in one layer file. This is the raw declared\n\
            value in that file — for the effective resolved value across layers, use `sbx config\n\
            show` (or `sbx config show --json`). An unset key exits 1; an array or table value is\n\
            edited with `sbx config edit`, not read as a single value.\n\
            \n\
            A program reading the output gets the value as the file holds it. On a terminal, a\n\
            control character, a character that reorders a line or a line separator is written\n\
            out as an escape (\\x1b, \\u{202e}, \\u{2028}, a line break as \\x0a).\n\
            \n\
            --app <name> addresses an app's config: inline (a project .sbx.toml) it reads\n\
            app.<name>.<key>; with -g it reads the top-level key from the app's profile file\n\
            (apps/<name>.toml).",
    },
    Page {
        path: &["config", "set"],
        synopsis: "sbx config set <key> <value> [-l|--local|-g|--global|-c <file>] [-a|--app <name>] [--trust]",
        summary: "set a value in a config file (comments preserved)",
        options: &[
            ("<key>", "a dotted key, e.g. env.FOO or network"),
            (
                "<value>",
                "the value to set; a TOML array (e.g. '[\"a\", \"b\"]') sets a whole list",
            ),
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "-a, --app <name>",
                "address the key under that app (app.<name>.<key> inline, or -g writes its profile)",
            ),
            (
                "--trust",
                "re-trust the file after writing (applies its security fields at once)",
            ),
        ],
        details: "Writes a value at a dotted key, preserving the file's other keys, comments, and\n\
            formatting. Creates the file and intermediate tables as needed. A config that is a\n\
            link is not written over, which would leave the file it leads to as it was: the\n\
            write is refused, naming the command that writes that file by name, with -c; so\n\
            are `sbx config add`, `rm` and `unset`. `sbx config edit` edits through the link.\n\
            \n\
            The value is written in the type the schema expects: `true`/`false` become booleans and\n\
            a bare number becomes an integer, so `set network.stats false` writes a real boolean\n\
            rather than the string that would make the loader drop the whole layer. A value written\n\
            as a TOML array sets a **whole list** — `set fs.deny '[\".env\", \"secrets/\"]'` — and\n\
            replaces whatever was there. Handing a list a single value is refused rather than\n\
            dropping its other entries; to change one entry, use `sbx config add`/`sbx config rm`.\n\
            \n\
            --app <name> addresses an app's config: inline (a project .sbx.toml) it writes\n\
            app.<name>.<key>; with -g it writes the top-level key into the app's profile file\n\
            (apps/<name>.toml, created if absent). So `set network ask --app demo -g` sets a\n\
            global app's posture, and `set network.mode ask --app demo -g` tunes its table.\n\
            \n\
            The trust gate hashes the whole file, so any edit re-arms it: after writing a project\n\
            file you had trusted, a launch stops until you run `sbx trust`. Pass --trust to\n\
            re-trust in one step (this blesses the whole current file). Which is why --trust is\n\
            refused on a file that was never trusted, or was changed since: sbx blesses\n\
            the delta it wrote, never bytes you have not read. Review it and run `sbx trust`, or use\n\
            `sbx config edit --trust`, which shows you what trusting it grants first. The global\n\
            config and app profiles are trusted by location, so a write to either needs no trust,\n\
            nor does one to a file either of them links to, which -c writes as that entry. A -c\n\
            file the .sbx.toml here links to is written under the trust of that .sbx.toml. No\n\
            trust is recorded for any other -c file not named .sbx.toml, since a launch reads a\n\
            marker only for a project's .sbx.toml: a write there says so, and --trust records\n\
            nothing. A timezone and a mask of [fs] need no trust. A record with several fields, or a\n\
            multi-line flake, is easier to write in `sbx config edit`.",
    },
    Page {
        path: &["config", "add"],
        synopsis: "sbx config add <key> <entry> [-l|--local|-g|--global|-c <file>] [-a|--app <name>] [--trust]",
        summary: "add one entry to a list field, leaving the rest of the list alone",
        options: &[
            (
                "<key>",
                "a dotted key holding a list, e.g. fs.deny or seccomp.allow",
            ),
            ("<entry>", "the entry to add; already present is a no-op"),
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "-a, --app <name>",
                "address the key under that app (app.<name>.<key> inline, or -g writes its profile)",
            ),
            (
                "--trust",
                "re-trust the file after writing (applies its security fields at once)",
            ),
        ],
        details: "Appends one entry to the list at <key>, creating the list (and its table) if absent.\n\
            The rest of the list, the file's other keys, and its comments are untouched — which is\n\
            what separates this from `sbx config set <key> '[…]'`, where you restate the whole list\n\
            and can drop an entry by omission. So `config add fs.deny .env` adds one path where\n\
            `config set fs.deny '[\".env\", \"secrets/\"]'` replaces the whole list.\n\
            \n\
            An entry already in the list changes nothing and says so. That is worth knowing rather\n\
            than assuming: an unchanged file keeps its trust marker, so repeating the command cannot\n\
            disarm a trusted config's security fields.\n\
            \n\
            Egress and exec rules are not added here. `[network]` and `[proc]` gate their rules\n\
            behind a posture, and `sbx net allow`/`deny`/`mute` and `sbx proc allow`/`deny` carry\n\
            that matrix: they bootstrap the restrictive posture when there is none, and refuse a\n\
            rule that would sit inert under the current mode. Writing one here would look set and\n\
            decide nothing, so it is refused with the verb to use. Removal is not redirected —\n\
            `sbx config rm` takes an `allow`/`deny` rule back out, and so do `sbx net\n\
            unallow|undeny|unmute` and `sbx proc unallow|undeny` in the vocabulary the rule was\n\
            written in (they also drop a list they empty, where `config rm` leaves `allow = []`).\n\
            \n\
            The trust gate hashes the whole file, so a write re-arms it; --trust re-blesses the file\n\
            in one step (the global config and app profiles are trusted by location and need none).\n\
            On a file that was never trusted, or was changed since, --trust is refused: it would\n\
            bless bytes you have not read. Run `sbx trust`, or `sbx config edit --trust`.",
    },
    Page {
        path: &["config", "rm"],
        synopsis: "sbx config rm <key> <entry> [-l|--local|-g|--global|-c <file>] [-a|--app <name>] [--trust]",
        summary: "remove one entry from a list field",
        options: &[
            (
                "<key>",
                "a dotted key holding a list, e.g. fs.deny or network.allow",
            ),
            ("<entry>", "the entry to remove; not present is a no-op"),
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "-a, --app <name>",
                "address the key under that app (app.<name>.<key> inline, or -g edits its profile)",
            ),
            (
                "--trust",
                "re-trust the file after writing (applies its security fields at once)",
            ),
        ],
        details: "Removes one entry from the list at <key>, leaving the other entries and the file's\n\
            comments in place. An entry that is not there changes nothing (and so never re-arms\n\
            trust), the same as `sbx config unset` on a key that was not set. --trust is refused on\n\
            a file that was never trusted, or was changed since: it would bless bytes you have not\n\
            read (run `sbx trust`, or `sbx config edit --trust`).\n\
            \n\
            Removing the last entry leaves an empty list rather than deleting the key: `deny = []`\n\
            states that nothing is closed here, which is a different claim from the key being\n\
            absent and a parent layer's entries standing alone. Use `sbx config unset <key>` for\n\
            that.\n\
            \n\
            Unlike `add`, this works on `[network]` and `[proc]` rule lists: taking a rule out\n\
            cannot leave an inert one behind, which is the hazard `add` is redirected to avoid.\n\
            `sbx net unallow|undeny|unmute` and `sbx proc unallow|undeny` do the same removal in the\n\
            vocabulary the rule was written in; this is the lower-level route to it. The one visible\n\
            difference: those verbs drop a list they empty, while this keeps `deny = []` to state\n\
            that the layer closes nothing.",
    },
    Page {
        path: &["config", "unset"],
        synopsis: "sbx config unset <key> [-l|--local|-g|--global|-c <file>] [-a|--app <name>] [--trust]",
        summary: "remove a key from a config file",
        options: &[
            ("<key>", "a dotted key to remove, e.g. env.FOO"),
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "-a, --app <name>",
                "address the key under that app (app.<name>.<key> inline, or -g edits its profile)",
            ),
            ("--trust", "re-trust the file after writing"),
        ],
        details: "Removes a dotted key from one layer file. Removing a key that is not set changes\n\
            nothing (and so never re-arms trust). A removal that does change a trusted project\n\
            file re-arms its trust gate, the same as `set` (the global config and app profiles\n\
            are trusted by location, so a removal there needs no re-trust). And as with `set`,\n\
            --trust is refused on a file that was never trusted, or was changed since — it would\n\
            bless bytes you have not read (run `sbx trust`, or `sbx config edit --trust`).\n\
            \n\
            --app <name> addresses an app's config: inline (a project .sbx.toml) it removes\n\
            app.<name>.<key>; with -g it removes the top-level key from the app's profile file\n\
            (apps/<name>.toml). So `unset network.mode --app demo -g` drops a global app's mode,\n\
            leaving a table that takes a `deny` or an `ask` from the layer below, and is `deny` over\n\
            any other.",
    },
    Page {
        path: &["config", "path"],
        synopsis: "sbx config path [-l|--local|-g|--global|-c <file>]",
        summary: "show the config files in resolution order, or one scope's path",
        options: &[
            (
                "(no flag)",
                "list every config layer in resolution order, marking which exist",
            ),
            ("-l, --local", "print only the project .sbx.toml path"),
            ("-g, --global", "print only the global sbx.toml path"),
            (
                "-c, --config <file>",
                "print only this explicit config file path",
            ),
        ],
        details: "With no scope flag, lists the config files a launch resolves — the global sbx.toml\n\
            (the base) then the project .sbx.toml (which overlays it) — and whether each exists,\n\
            so it is clear where sbx looks even before any file is created. With a scope flag,\n\
            prints just that file's path (the one get/set/add/rm/unset/edit would touch) — for scripting\n\
            and for locating the global config. For resolved values, see `sbx config show`.",
    },
    Page {
        path: &["config", "edit"],
        synopsis: "sbx config edit [-l|--local|-g|--global|-c <file>] [--trust [--yes]]",
        summary: "open a config file in your editor",
        options: &[
            ("-l, --local", "the project .sbx.toml (the default)"),
            ("-g, --global", "the global sbx.toml"),
            ("-c, --config <file>", "an explicit config file"),
            (
                "--trust",
                "after editing, show what the file grants and re-trust it once confirmed",
            ),
            (
                "--yes",
                "with --trust, record without asking (required without a terminal, e.g. in a script)",
            ),
        ],
        details: "Opens the target file in $VISUAL or $EDITOR (falling back to vi) — the way to edit\n\
            fields `set` does not handle as a single value, such as binds, an allowlist, secrets,\n\
            or app tables. A `binds` entry is an absolute host path, bound read-only by default;\n\
            write it as a table `{ path = \"/abs/path\", mode = \"rw\" }` to bind it read-write\n\
            (the cage writes through to the host path). A leading `~`, `$HOME`, or\n\
            `$XDG_RUNTIME_DIR` is expanded from your environment, so a portable config need not\n\
            hard-code an absolute home path; any other `$VAR` is refused. `binds` is a security\n\
            field, honored only\n\
            from a trusted source. sbx's own state (its data, trust, and config directories) is\n\
            protected either way: a read-write bind aimed at or inside one of them is forced\n\
            read-only with a warning, while a broad read-write bind that merely contains them (e.g.\n\
            `mode = \"rw\"` on your whole home) stays read-write with those directories pinned\n\
            read-only in place — so the rest of the tree is writable but the agent still cannot\n\
            alter what sbx runs or trusts.\n\
            An edit that changes a file you had trusted re-arms its trust gate, so it warns to\n\
            re-run `sbx trust`; pass --trust to re-trust it as the editor closes. sbx then shows\n\
            what the file grants, as `sbx trust` does (the lines changed since it was last\n\
            approved, or every line when nothing was), and asks a terminal to confirm; without one\n\
            it refuses unless --yes is given. What is trusted is the contents it showed: a change\n\
            made after that is not. A file that already matches its approval is re-recorded\n\
            without a question. All of this is about a gated file: the global config is trusted by\n\
            location and has no marker to re-arm, so --trust there says it is not needed and\n\
            stores nothing; on a -c file no trust is recorded for, it says it records nothing\n\
            (see `sbx config set`).\n\
            \n\
            This is the one verb whose --trust also blesses a file that was never trusted — `set`,\n\
            `add`, `rm` and `unset` refuse that. The difference is the review: what is blessed is\n\
            what sbx showed you and you confirmed.",
    },
    Page {
        path: &["config", "check"],
        synopsis: "sbx config check [--strict] [--json]",
        summary: "check the configuration without launching, for a script or a CI job",
        options: &[
            (
                "--strict",
                "exit 1 on a warning too, not only on what stops a launch",
            ),
            (
                "--json",
                "print the findings as a JSON document (for scripts and tooling)",
            ),
        ],
        details: "Resolves the configuration a launch from this directory reads, the project's\n\
            .sbx.toml, the global config and the imported profiles, bundles and egress groups, and\n\
            prints what that launch would say. No launch, no nix, no network, and nothing is\n\
            written.\n\
            \n\
            [FAIL] is what stops a launch: a file that cannot be read or parsed, a restriction that\n\
            cannot be applied, a posture sbx does not know, two packages rooted under one name, one\n\
            host port forwarded twice, a NUL byte in an [env] value. One that names an app stops\n\
            that app alone. [warn] is what a launch says and goes on from: a value or an unknown key\n\
            it leaves out, and also a remark on a setting that does apply, such as a syscall\n\
            `[seccomp] allow` reopens.\n\
            \n\
            The exit code is 1 when there is a [FAIL], 0 otherwise. With --strict a [warn] exits 1\n\
            too, which is what catches a mistyped key in a CI job.\n\
            \n\
            A project is checked as it applies once `sbx trust` approves it, so a fresh checkout\n\
            nobody approved is checked in full, its security fields included. A note says when the\n\
            file is not approved on this machine; that alone does not change the exit code. Nothing\n\
            is approved by the check.\n\
            \n\
            Some answers depend on the machine: a bind whose path does not exist here, a credential\n\
            whose resolver plugin is not installed here. The SBX_* variables of a one-shot override\n\
            are not read, since they are no file. For the resolved values, see `sbx config show`.",
    },
    Page {
        path: &["config", "show"],
        synopsis: "sbx config show [--json] [--details] [-a|--app <name>] [-g|--global|-l|--local|-d|--default]",
        summary: "show the resolved configuration for the current project",
        options: &[
            (
                "--json",
                "print the resolved configuration as JSON (for scripts and tooling)",
            ),
            (
                "--details",
                "expand what each app overlay's entries are (env values, package backend lines, credential shapes, the full text of a command carrying an inline script), plus the postures left at their default and the allowlist machinery (mute, http2, built-ins)",
            ),
            (
                "-a, --app <name>",
                "show one app's effective configuration, each field tagged default, inherited, or set by the app",
            ),
            (
                "-g, --global",
                "show only what the global config (and imported profiles) contributes",
            ),
            (
                "-l, --local",
                "show only what the project .sbx.toml contributes",
            ),
            (
                "-d, --default",
                "show the built-in defaults alone (no config)",
            ),
        ],
        details: "Shows the resolved configuration for the current project — the layered global and\n\
            project environment, binds, packages, tools, network, GUI, secrets, the closed and\n\
            read-only project paths, the declared operations, resource limits, the seccomp\n\
            relaxation, the host device grant, the ssh-agent grant, and app profiles, after the\n\
            trust gate has dropped\n\
            anything an untrusted project may not set. Each value is tagged with where it came\n\
            from — (default), (global), or\n\
            (project), colored by level. Warnings explain what was dropped and why. No launch,\n\
            no nix, no network.\n\
            \n\
            A single-source flag restricts the view to one layer (over the built-in defaults),\n\
            so the provenance tags read as that layer's own additions: --global shows what the\n\
            global config plus any imported app profiles set (the project is ignored), --local\n\
            what the project .sbx.toml sets (the global config and profiles ignored), and\n\
            --default the built-in defaults alone. The flags are mutually exclusive; with none,\n\
            the full layered configuration is shown. Each has a short form — -g, -l, -d, and -a\n\
            for --app; note -d is --default, so --details has no short form.\n\
            \n\
            --local still reads the bundle and egress-group files the project's `use` and\n\
            @<name> references name, so they resolve as they do at launch. What depends on a\n\
            posture, such as a bundle's deny entries with no table to land in, is weighed over\n\
            the built-in defaults there: the full view is the one a launch follows.\n\
            \n\
            Each app in the roster shows the command it runs. A command carrying an inline\n\
            script — a `[\"bash\", \"-c\", …]` profile, which most shipped profiles are — is named\n\
            by its shape, `bash -c (62 lines)`, rather than printed: the text is a page of\n\
            shell, and shown whole it would swallow the fields that follow. --details prints\n\
            the display whole on one line, and --app <name> lays the script out under the\n\
            `cmd:` label, one indented line per script line.\n\
            \n\
            With --app <name>, the view is one app's effective configuration — the baseline\n\
            folded with the app's overlay — each field tagged (app:global)/(app:project) when the\n\
            app set it, (inherited) when a config layer set it and the app takes that value,\n\
            (override) when an SBX_* variable did, or (default) when no layer set it at all. What\n\
            no app declares is there as well, the distribution and the time zone among it. (It\n\
            does not combine with a single-source flag.)\n\
            \n\
            A posture left entirely at its default is not printed: it says the same thing for\n\
            every app on the machine, and such lines crowd out the few fields that tell this\n\
            app from another. They are named together on one line — at their default: proc, gui,\n\
            … — so nothing is hidden without being listed, and --details prints them all in\n\
            place.\n\
            \n\
            What an app *adds* is named in the compact view, not counted: its own variables,\n\
            binds, packages and credentials by name, followed by how many baseline entries it\n\
            inherits. Its allow and deny rules are listed there too — which hosts an app may reach\n\
            is the answer this view is opened for, and a count sends the reader to a second\n\
            command. With --details each entry is expanded to what it *is*: an env value (the\n\
            in-cage placeholder — an injected credential's value is never shown, sbx\n\
            reads it host-side at launch), a package's full backend line with what its own table\n\
            says (main, libs, resolve), a credential's shape and sources. --details also carries\n\
            the allowlist machinery the compact view counts instead: the muted hosts, the HTTP/2\n\
            designations and the always-allowed built-in set, none of which change what the app\n\
            can reach. The [proc] rules are counted in the compact view and listed one per line\n\
            with --details.\n\
            \n\
            The nixpkgs line beside the packages is the channel the app's nix: packages and its\n\
            base userland are built from. It is the one field of this view the *directory*\n\
            decides rather than the app: a launch resolves the channel from the working\n\
            directory, so the same app run from a project with a trusted nixpkgs pin builds\n\
            against that pin, and run from anywhere else against the global channel. Its origin\n\
            tag — (project pin), (global) or (default) — is what says which of the two you got.\n\
            It reads (override) when SBX_NIXPKGS names the channel instead.\n\
            \n\
            With --json, the same resolved model is printed as a JSON document (warnings\n\
            included as a field) — the machine-readable form the human output renders, already\n\
            carrying every app's env, binds, packages, rules, and injected credentials in full.",
    },
    Page {
        path: &["upgrade"],
        synopsis: "sbx upgrade [all|nix|mise|distro|provision|self] [-a <name>] [--project <path>] [-n]",
        summary: "roll managed channels forward (versions move only here)",
        options: &[
            (
                "all",
                "roll every channel and run the bundles' install steps (the default)",
            ),
            (
                "nix",
                "the nixpkgs channel (base userland + native nix: packages)",
            ),
            (
                "mise",
                "the mise engine, the project's mise tools (nix: and the rest), mise: packages, \
                 and the task tool pool",
            ),
            (
                "distro",
                "the declared distribution image (re-resolves its tag to the digest served now)",
            ),
            (
                "provision",
                "re-run the apps' bundle install steps in-cage, regardless of their guards",
            ),
            (
                "self",
                "replace the sbx binary with what its release serves now (never part of all)",
            ),
            (
                "-a, --app <name>",
                "narrow the roll to one app — every channel it rides (leaves the engine, the project's nix: tools, the baseline and the image alone)",
            ),
            (
                "--project <path>",
                "roll another project instead of the current directory",
            ),
            (
                "-n, --dry-run",
                "say what each channel would move to, writing no lock and installing nothing",
            ),
        ],
        details: "Rolls managed channels forward by re-resolving and rewriting their locks, so\n\
            versions advance only here, never on an sbx binary update.\n\
            \n\
            Each source nix resolves for a roll (the channel, a `flake:` reference, a package\n\
            index, a release) is asked of the network afresh, even one a launch resolved minutes\n\
            ago. Where the network does not answer, nix hands back the answer it had before and\n\
            still succeeds. A roll refuses that answer rather than reporting the lock up to\n\
            date: it says the source could not be checked, quoting nix's warning, keeps the\n\
            lock, and exits non-zero. A launch, which may run offline, keeps the answer nix had.\n\
            \n\
            A config file that cannot be read, or a project changed since it was trusted, stops a\n\
            launch. A roll names the parts that layer decides, leaves their locks alone, rolls\n\
            the others and exits non-zero: rolled without it, they would move to what the\n\
            configuration does not ask for.\n\
            \n\
            A `mise:` package rolls in its app's cage, and one still not installed after the\n\
            roll (its first install refused, say, by the egress allowlist) fails that app with\n\
            mise's output rather than reading as up to date.\n\
            \n\
            `provision` is the channel for an agent that rides no `[packages]` backend: its\n\
            bundle INSTALLS it (a clone and a build, a vendor script), so there is no lock to\n\
            rewrite and what advances it is running that install again. Each such app's install\n\
            step re-runs in the app's own cage — its home, packages, egress and environment.\n\
            The app's command never runs: the install is the point.\n\
            \n\
            `all` runs those steps too, with each step's OWN guard in charge: a guard that\n\
            compares the upstream release to what is installed re-installs exactly when something\n\
            moved, and costs a few bytes of channel read when nothing did. What `provision` adds\n\
            is `SBX_UPGRADE=1` in the cage, which every guard is written to yield to, so the\n\
            install runs REGARDLESS. That is what an agent whose guard cannot detect a new\n\
            release needs — a checkout of a branch has no version to compare — and it is how to\n\
            re-install over a guard that is simply wrong.\n\
            \n\
            `distro` re-resolves the image a `distro` locator names and rewrites its lock: a\n\
            moving tag like `latest` advances to the digest the registry serves now, and a locator\n\
            that already carries a digest resolves to itself and reports no change. The new root\n\
            filesystem is unpacked at the next launch, not here. The lock is the project's when a\n\
            project declared the image and the shared one otherwise, which is the rule the nixpkgs\n\
            channel follows. It is the one target `--app` cannot narrow, and structurally so: an\n\
            app profile has no `distro` field, so the image is the project's and there is no\n\
            per-app unit to select.\n\
            \n\
            `-a, --app <name>` narrows the roll to ONE app, across every channel that app rides.\n\
            It is the answer to \"advance this one thing\", and it is deliberately not spelled as a\n\
            backend: which of them an app declares is in its profile, not in the user's head.\n\
            `sbx app upgrade <name>` is the same roll under its own name.\n\
            \n\
            What a narrowed roll reaches is the app's own layer — its `[packages]` and the\n\
            bundles folded under it — plus its bundles' install steps and the `mise:` set its\n\
            cage equips. What it leaves alone is everything project-wide: the mise engine, the\n\
            project's `nix:` tools, the task tool pool, the project baseline's packages and the\n\
            distribution image. A `mise:` package of the baseline is the exception: the app's cage\n\
            equips it too, so the copy in the app's home rolls. The roll also prunes nothing —\n\
            dropping a lock entry no layer declares any more is a statement about the project, which\n\
            a roll narrowed to one app never makes. An app name that selects no work is refused with\n\
            the reason — unknown, unlaunchable, declaring nothing of its own, or not riding the\n\
            channel you typed — rather than reported as a clean roll of nothing.\n\
            \n\
            Naming ONE app also FORCES the install step, exactly as the `provision` verb does: a\n\
            user who typed the name is asking for that app to be re-installed, not polled. Only\n\
            an unscoped `all` leaves each step's own guard in charge, because forcing there would\n\
            mean a cage and a download for every app in the project.\n\
            \n\
            THE PACKAGE BACKENDS ARE NOT TARGETS. `flake`, `deb`, `appimage`, `tarball` and\n\
            `binary` are rolled by `all` and cannot be typed. They were targets only because\n\
            there was no per-app unit to narrow by, so advancing one app meant first reading its\n\
            profile to learn which backend it rode. `--app` is that unit, and it asks the\n\
            question a user actually has. What remains typable is the work no app carries: the\n\
            nixpkgs revision, the mise engine with the project's tools and task pool, and the\n\
            distribution image — plus `provision`, which is not a backend at all.\n\
            \n\
            THE BASE CHANNEL IS THE ONE PLACE `all` IS NOT THE UNION OF THE PER-APP ROLLS. An\n\
            app is pinned in a base lock of its own the first time it launches, seeded from the\n\
            shared one. An unscoped roll refreshes the shared lock — what a cage naming no app\n\
            resolves — and leaves every app's own pin exactly where it is. That is the point of\n\
            the per-app lock: an app advances when it is named, not when something else rolls.\n\
            So a roll says how many apps its revision left behind, and `nix -a <name>` is what\n\
            advances one. An app seeded at the revision the roll confirmed is not among them.\n\
            \n\
            `nix --app <name>` is refused in a project that pins `nixpkgs`. A pin outranks an\n\
            app's own lock, because an app launch builds the project's declared packages too and\n\
            those must come from the pinned revision — so there is no app-only revision to roll\n\
            there, and rolling the pin under a per-app flag would be project-wide work.\n\
            \n\
            `--project <path>` retargets every roll at another project — exactly as running the\n\
            command from that directory would, with the same trust gate, pin, and locks. The path\n\
            must be an existing directory.\n\
            \n\
            `self` REPLACES THE SBX BINARY and rolls no channel. A published build knows the\n\
            release it came from (`sbx version` names it): a rolling tag such as `latest` is\n\
            fetched again, and a version tag follows the newest stable release, never an older\n\
            one. The checksum published beside the binary is read first, afresh like every source\n\
            a roll asks, and when it names the binary running now nothing is downloaded.\n\
            Otherwise the new binary is downloaded with that digest enforced, run once with\n\
            `--version`, and renamed over the old one only if it runs within 30 seconds and names\n\
            the release it was fetched from. The checksum comes from the same release, so it\n\
            proves the download whole, not the release genuine. A build from source has no\n\
            release and is refused, as is a binary in a directory you cannot write: replace that\n\
            one the way it was installed. Sessions already running keep the sbx they started with\n\
            until they end. `all` never includes `self`, and `self` takes neither `--app` nor\n\
            `--project`.\n\
            \n\
            `-n, --dry-run` RESOLVES EVERY CHANNEL THE ROLL WOULD AND WRITES NO LOCK, and nothing is\n\
            installed. Resolving a channel or a `flake:` still downloads that repository's source.\n\
            It takes the same target, `--app` and `--project`, so it answers for exactly the roll it\n\
            precedes, and it reports in that roll's words: `from → to`, what is already current,\n\
            what would be pinned or pruned. What a version means differs by channel. The nixpkgs\n\
            channel and the mise engine report a nixpkgs revision, not the version of each package\n\
            built from it; the `nix:` tools and the `mise:` packages report versions; a `flake:`\n\
            package reports a revision; the image reports a digest.\n\
            \n\
            The prebuilt backends (`deb`, `appimage`, `tarball`, `binary`) pin a content hash, and\n\
            only a download computes one, so a dry run downloads none of them and compares URLs: a\n\
            source that now names another URL is reported with both, and a URL that did not move is\n\
            reported as unverified, since the bytes behind it may still have changed. A resolve\n\
            command that prints the URL already pinned is reported as unchanged, which is the roll's\n\
            own decision there. It runs with the base tools only, without the project's packages,\n\
            which a dry run does not build. An apt repository met for the first time has its\n\
            signature checked, with the key fetched from keys.openpgp.org, and that key is named\n\
            without being pinned: the roll pins it.\n\
            \n\
            The `mise:` packages are asked in each app's cage, with its egress and environment and\n\
            without its install steps, services or equip: `mise outdated --bump` names where\n\
            `mise upgrade --bump` would go, under the same `minimum_release_age` window. A package\n\
            declared with a version or an alias (`mise:node@24`, `mise:node@lts`) rolls within it,\n\
            and that is the move announced. It is a second command, not the roll minus a write, so\n\
            a release that would then fail to install is still announced. An app never launched has\n\
            nothing installed and is named as such without a cage; a tool declared since its last\n\
            launch is named as not equipped yet. That cage carries only the app's `mise:` packages,\n\
            so it builds none of the others.\n\
            \n\
            A group, or a resolve command, whose cage would first pin a lock (a channel never\n\
            resolved here, an image never unpacked) is named as not checked, since a dry run\n\
            writes no lock. So is one in a project never launched, whose cage would first create\n\
            and fill the project's store.\n\
            \n\
            What a dry run cannot report it names. An install step records no version (it may\n\
            install the agent, rebuild part of a package or write a setting), so the apps that\n\
            carry one are listed as not checked, and `provision --dry-run` is refused. The\n\
            declared operations' tool pool is not checked either. `self --dry-run` reads the\n\
            release's checksum, or the newest stable tag, and says whether another build is served,\n\
            without downloading it.",
    },
    Page {
        path: &["gc"],
        synopsis: "sbx gc [--all] [--prune] [--optimise] | sbx gc --logs [--all] [--prune]",
        summary: "reclaim sbx's nix store space",
        options: &[
            (
                "--all",
                "also collect the shared store across every project (orphaned closures), and \
                 sweep the unpacked distribution images nothing names any more, the runtime \
                 files of launches that are gone and what an unfinished removal or volume \
                 creation left",
            ),
            ("--prune", "actually reclaim (default is a dry run)"),
            (
                "--optimise, --optimize",
                "deduplicate the store afterwards: replace identical files by hardlinks to one \
                 copy. Applies immediately — asking for it is the consent — and reports the bytes \
                 and inodes freed. Covers this project's store, and the shared store under --all.",
            ),
            (
                "--logs",
                "remove the logs of detached sessions that ended, and nothing else: of this \
                 project, or of every one under --all. A dry run without --prune.",
            ),
        ],
        details: "By default it sweeps the current project's store. Reclamation is irreversible, so\n\
            the destructive form is opt-in.\n\
            \n\
            `--all` additionally collects the shared store — the closures no live project or\n\
            locked channel revision still roots — under an exclusive lock. It also removes the\n\
            unpacked distribution images nothing names any more, and the per-launch runtime files\n\
            (the egress CA and its sockets, the forwarder and portal runtime directories) left\n\
            behind when a cage ended on a signal rather than exiting cleanly. Every launch already\n\
            sweeps those files, so this matters for a data directory nothing launches from any more.\n\
            So it does for what an interrupted `sbx projects rm` or `sbx app rm --purge` left aside,\n\
            which a launch of the project removes as well, and for the btrfs-progs that a volume\n\
            creation cut short left (see `sbx help storage`).\n\
            Per-session egress statistics are never swept — they are what `sbx net stats` reads;\n\
            `sbx net stats --reset` is their purge.\n\
            \n\
            Nor is what a detached session printed, which `sbx session logs` reads after the session\n\
            is gone: `--logs` removes that, and collects no store. The log of a session still\n\
            running stays. Without `--all`, so does one in which sbx does not find this project\n\
            alone.\n\
            \n\
            With `--all`, a run that collected the shared store succeeds even where this project's\n\
            store could not be; one that collected neither fails. A directory with no store of its\n\
            own counts as collected.\n\
            \n\
            Removing whole per-project runtime *trees* (a project whose directory is gone, or a\n\
            markerless legacy tree) is `sbx projects rm` — see `sbx help projects`. After a tree\n\
            is removed, its store closures are reclaimed by `sbx gc --all --prune`, or in one step\n\
            with `sbx projects rm <id> --gc`.\n\
            \n\
            `--optimise` reclaims a different kind of waste: duplication rather than garbage. A\n\
            per-project store is seeded from the shared store by copy — never by hardlink, since a\n\
            same-uid write in the cage would otherwise reach through the link and corrupt the\n\
            shared copy — so every seeded file arrives as its own inode and identical content is\n\
            held several times over. Deduplicating *within* one store is safe where linking across\n\
            stores is not: nix keeps its `.links` pool under the store root it is given, so files\n\
            can only ever be linked to others in the same store, which the cage may already write\n\
            to freely. Writable files are left alone. Unlike a collection this deletes nothing, so\n\
            it applies immediately rather than defaulting to a dry run; run it after a `--prune`\n\
            so nothing about to be collected is deduplicated first (passing both does this).\n\
            \n\
            What it occupies before and after is `sbx store`.",
    },
    Page {
        path: &["storage"],
        synopsis: "sbx storage <subcommand> [args...]",
        summary: "manage a compressed, self-growing volume for sbx's data directory",
        options: &[],
        details: "sbx's data directory is the one tree that grows without bound — the shared nix\n\
            store, a runtime tree per project, a home per app — and it is inode-heavy by nature.\n\
            On a filesystem whose inode table is fixed when it is created, it can crowd the host\n\
            long before the disk is full. A volume puts that tree inside a single host file: one\n\
            inode instead of hundreds of thousands, compressed, and occupying only what is\n\
            written.\n\
            \n\
            It also turns a copy into a share. sbx seeds each per-project store from the shared\n\
            one, which on an ordinary filesystem is a physical copy; on the volume's filesystem\n\
            the two share their blocks instead.\n\
            \n\
            The whole chain runs unprivileged: the filesystem is created from a seed directory so\n\
            its root belongs to you, and `udisks` performs the attach and the mount over D-Bus,\n\
            which its shipped policy grants to a locally active session without authentication.\n\
            That bounds where this works — a remote, headless or inactive session falls under a\n\
            rule requiring administrator authentication and cannot mount unattended. A volume is\n\
            therefore never a prerequisite: the first interactive launch of a fresh install\n\
            adopts one without asking where it can be mounted, keeps the plain directory when it\n\
            cannot be set up, and points a data directory that already holds data at `migrate`,\n\
            once. An agent, a pipe or CI never has its storage decided for it.\n\
            \n\
            Adopting a volume by hand is one act — `sbx storage use` — and everything follows\n\
            from it: sbx records the volume and mounts it whenever it needs it, including after a\n\
            reboot, with no variable to carry and nothing to run by hand. The record is one\n\
            quoted line naming the image, so `--image` takes any absolute path that carries no\n\
            quote, backslash or control character; one that does is refused when you give it,\n\
            rather than written and read back as a different path later.\n\
            \n\
            If a volume sbx is set to use cannot be mounted, sbx stops rather than carrying on\n\
            with an empty directory — the mount point exists only while mounted and lives on a\n\
            tmpfs, so continuing would provision into RAM and report an empty store as the truth.\n\
            The refusal names the way out: `sbx doctor` run from your desktop session mounts it,\n\
            and `unuse` goes back to the plain directory. `SBX_DATA_DIR` overrides all of this\n\
            for a one-off.\n\
            \n\
            The one thing sbx cannot ship is `udisks`: it is a system daemon, and the privilege\n\
            lives with it rather than with any binary. Everything else it provides — if the host\n\
            has no `mkfs.btrfs`, sbx provisions `btrfs-progs` into a store set apart from its\n\
            own, runs it in a sandbox and removes that store once the volume is formatted, so\n\
            creating a volume depends on no distribution package and the volume can still be\n\
            adopted. Using one needs no `btrfs` binary at all.",
    },
    Page {
        path: &["storage", "init"],
        synopsis: "sbx storage init [--image <path>] [--size <n>] [--label <fs-label>] \
                   [--metadata-dup]",
        summary: "create the volume (refuses to touch an existing one)",
        options: &[
            (
                "--image <path>",
                "the image file (default: beside the data directory)",
            ),
            ("--size <n>", "logical size, e.g. 200G (default 200G)"),
            (
                "--label <fs-label>",
                "filesystem label, which names the mount point",
            ),
            (
                "--metadata-dup",
                "write every metadata block twice (default: once)",
            ),
        ],
        details: "Creates the volume and stops there: `sbx storage use` is what makes sbx keep\n\
            its data in it.\n\
            \n\
            `init` writes the filesystem's metadata once (the `single` profile), where\n\
            `mkfs.btrfs` on its own writes it twice (`dup`). The second copy would sit in the\n\
            same image file on the same disk, which an SSD may merge into one anyway, and it\n\
            costs a metadata-sized share of the volume. `--metadata-dup` keeps the two copies, so\n\
            a metadata block that goes bad is repaired from its twin rather than taking part of\n\
            the volume with it. The profile is fixed when the volume is created; changing it\n\
            later is a privileged `btrfs balance`.",
    },
    Page {
        path: &["storage", "migrate"],
        synopsis: "sbx storage migrate [--image <path>] [--force]",
        summary: "copy the existing data directory into the volume, then use it",
        options: &[
            (
                "--image <path>",
                "the image file (default: beside the data directory)",
            ),
            (
                "--force",
                "proceed although the volume already holds data, or the disk its image is on has less \
                 room than the data takes (never while a sandbox runs)",
            ),
        ],
        details: "`migrate` is the command that moves a data directory's store, projects and app\n\
            homes: it copies everything into the volume, writes it to the disk, checks what landed\n\
            against the original, and only then switches over, setting the old directory aside\n\
            under a dated name rather than deleting it. The original stays authoritative for the\n\
            whole copy, so an interruption before the switch leaves the installation exactly as\n\
            it was; it asks again for a running sandbox right before the switch.\n\
            \n\
            The copy needs room twice: in the volume, and on the disk its image is on, which\n\
            grows as the copy fills it. It refuses to start short of either, or when it cannot\n\
            read one; compression makes the copy smaller than the data, so `--force` waives the\n\
            second.\n\
            \n\
            It refuses while a sandbox is still running from the data directory or from the\n\
            volume, while a launch still setting up, an `sbx upgrade` step or an `sbx gc` is at\n\
            work in one, and when either cannot be told; `--force` does not waive that. It\n\
            refuses too while `$SBX_DATA_DIR` is set, since sbx would read the directory it names\n\
            and not the volume.\n\
            \n\
            What it copies is the plain directory, never a volume. To move a volume to another\n\
            disk, copy its image: stop every session, `sbx storage down`, `sbx storage unuse`,\n\
            `cp -p --sparse=always` the image to its new place, then `sbx storage use --image`\n\
            the copy. To move the data into another volume, create that one, mount both with\n\
            `sbx storage up`, copy what the first holds into it with `cp -a`, and once that has\n\
            ended without an error, `sbx storage use --force --image` the second and\n\
            `sbx storage down --image` the first.",
    },
    Page {
        path: &["storage", "use"],
        synopsis: "sbx storage use [--image <path>] [--force]",
        summary: "make sbx keep its data there, mounting it automatically from now on",
        options: &[
            (
                "--image <path>",
                "the image file (default: beside the data directory)",
            ),
            (
                "--force",
                "proceed although the data directory holds data or sbx follows another volume \
                 (never while a sandbox runs)",
            ),
        ],
        details: "`use` refuses when the data directory already holds a store, projects, app homes\n\
            or plugins: adopting a volume does not move them, it hides them. It refuses for the same\n\
            reason when sbx already follows another volume — there the data directory holds only\n\
            the pointer, so nothing looks at risk, yet the adopted volume's store would be hidden\n\
            just as silently and `unuse` would return to the plain directory rather than to it.\n\
            Run `unuse` first to switch deliberately, or `migrate` to move the data into the\n\
            volume.\n\
            \n\
            It refuses while a sandbox is still running from the data directory it would switch\n\
            away from, while a launch still setting up, an `sbx upgrade` step or an `sbx gc` is\n\
            at work there, and when either cannot be told; `--force` does not waive that.",
    },
    Page {
        path: &["storage", "status"],
        synopsis: "sbx storage status [--image <path>] [--json]",
        summary: "where the volume stands, and what it costs the host",
        options: &[
            (
                "--image <path>",
                "the image file (default: the volume sbx uses, else beside the data directory)",
            ),
            ("--json", "emit the status as a JSON document"),
        ],
        details: "Freed space returns to the host in the background rather than the instant a\n\
            file is deleted, so the host figure `status` reports can lag a deletion by a moment.\n\
            `status` reports as `reclaimable` what the image still carries beyond live data. The\n\
            part the kernel has queued returns on its own; the rest waits for a `sudo fstrim` on the\n\
            mount point, which `status` names once the figure reaches a gigabyte.\n\
            \n\
            `host disk` is the room left on the disk that holds the image, which the image takes as\n\
            it fills: once that disk is full the volume turns read-only, so `status` says when less\n\
            than a gigabyte is left.\n\
            \n\
            The data an earlier `sbx storage migrate` set aside is named for as long as it is there,\n\
            with the command that deletes it once sbx reads its data from the volume.",
    },
    Page {
        path: &["storage", "up"],
        synopsis: "sbx storage up [--image <path>]",
        summary: "mount it now (rarely needed: sbx mounts it when it needs it)",
        options: &[(
            "--image <path>",
            "the image file (default: the volume sbx uses, else beside the data directory)",
        )],
        details: "sbx mounts the volume it uses whenever it needs it; `up` exists for the rare\n\
            time you want the mount without waiting for the next command. Mounting is not\n\
            adopting: `sbx storage use` is.",
    },
    Page {
        path: &["storage", "down"],
        synopsis: "sbx storage down [--image <path>]",
        summary: "unmount and detach it",
        options: &[(
            "--image <path>",
            "the image file (default: the volume sbx uses, else beside the data directory)",
        )],
        details: "Refuses while a sandbox is still running from the volume, and when the session\n\
            registry cannot be read to tell. A volume that is not mounted is said to be so, and\n\
            that is no failure. A volume sbx is set to use is mounted again by the next command\n\
            that needs it; `sbx storage unuse` stops that.",
    },
    Page {
        path: &["storage", "unuse"],
        synopsis: "sbx storage unuse",
        summary: "go back to the ordinary data directory, leaving the volume untouched",
        options: &[],
        details: "Reverses `sbx storage use`: sbx keeps its data in the plain directory again,\n\
            and the volume and everything in it are left as they are, so `use` goes back to it.\n\
            It is also the way out when a volume sbx is set to use cannot be mounted.",
    },
    Page {
        path: &["store"],
        synopsis: "sbx store [--shared] [--json]",
        summary: "report what sbx occupies on disk, subtree by subtree",
        options: &[
            (
                "--shared",
                "read every file's extents: what each subtree holds alone, and what is shared",
            ),
            ("--json", "emit the report as a JSON document"),
        ],
        details: "The footprint of sbx's whole data directory, largest subtree first, each with its\n\
            size and its inode count. `sbx app list` accounts for the app homes and `sbx projects\n\
            list` for the per-project runtime trees; this covers everything, including the shared\n\
            nix store, which is routinely the largest tree and which `sbx gc` describes only in\n\
            terms of what is *reclaimable*, never what is there.\n\
            \n\
            Inodes are reported because a filesystem can run out of them while it still has free\n\
            space: some filesystems fix the size of their inode table when they are created, and a\n\
            nix store is inode-heavy. Others allocate inodes on demand and have no such limit.\n\
            \n\
            Sizes count the blocks the filesystem allocates, and count a hardlinked file once —\n\
            a nix store deduplicates identical files, so counting each name would roughly double\n\
            the figure. Whether a size is exact depends on the filesystem, so the sentence under the\n\
            figures says which case this one is. A filesystem that shares storage between files\n\
            (copy-on-write) reports a store's full size even though a store seeded by a clone shares\n\
            most of its storage with the store it came from — and the real footprint is smaller\n\
            still where the filesystem compresses. A block count sees neither saving, so the sizes\n\
            are stated as upper bounds rather than guessed at; where the filesystem shares nothing,\n\
            they are exact.\n\
            \n\
            `--shared` asks the filesystem instead. It reads every file's extents (FIEMAP, which\n\
            needs no privilege), adds an `exclusive` column — the file data no other subtree\n\
            references, which is what removing that subtree alone frees inside the filesystem —\n\
            and closes with a breakdown: the data every file references, what sharing saves, and\n\
            the distinct data left. Those figures are before compression, which no per-file query\n\
            reports. On a storage volume the breakdown goes on to what the filesystem stores, data\n\
            and metadata; the step between distinct and stored data holds compression and\n\
            allocation together, so it is given as a difference, never as a ratio. Every file is\n\
            opened, so it takes several times longer than the plain report, and an entry that\n\
            cannot be read is counted rather than left out in silence.\n\
            \n\
            When sbx's data is in a storage volume, a line under the header reports the image's\n\
            real on-host cost — after btrfs compression and sharing, the concrete number those\n\
            upper bounds only allude to.\n\
            \n\
            All but read-only: a filesystem walk and a pair of probe files removed again, no nix, no\n\
            network, no sandbox. Nothing is reclaimed here — that is `sbx gc --all --prune` for\n\
            store closures, `sbx projects rm <id>` for a runtime tree, and `sbx app rm <name>\n\
            --purge` for an app's home.",
    },
    Page {
        path: &["projects"],
        synopsis: "sbx projects <subcommand> [args...]",
        summary: "list and remove per-project runtime trees",
        options: &[],
        details: "The per-project runtime trees live under `<data>/projects/<id>` and hold each\n\
            project's writable store, isolated home, and locks. `sbx projects list` lists them\n\
            (richer than `sbx path`'s projects section — it adds each tree's size); `sbx\n\
            projects rm` removes them. `sbx project` is an alias for the whole namespace.",
    },
    Page {
        path: &["projects", "list"],
        synopsis: "sbx projects list [--json]  (alias: sbx projects ls)",
        summary: "list every runtime tree with its state, size, and last-used date",
        options: &[("--json", "emit the trees as a JSON document")],
        details: "**The size column is what a tree holds on its own.** A tree's store is seeded\n\
            from the shared one, path for path, and on a filesystem that shares blocks (btrfs,\n\
            xfs with reflinks) the seed shares them rather than copying, so removing a tree does\n\
            not free its store. The seeded part is therefore left out of the column, and only\n\
            what was *built into* this tree counts. The header names both figures, the second\n\
            being what the tree reads with its store included. The column is not what the disk\n\
            gets back: a compressing volume stored those bytes smaller, and on an image freed\n\
            blocks return to the host only after a discard. `sbx storage status` reports the\n\
            volume's own numbers, which are the ones to plan against.\n\
            \n\
            A tree holding a directory sbx cannot read has its size given as a minimum (`at least\n\
            12.0 KiB`), and so are the totals: a line below the table counts what could not be\n\
            read, `unreadable` on each tree in --json.",
    },
    Page {
        path: &["projects", "rm"],
        synopsis: "sbx projects rm <id>... [--dead] [--markerless] [-n] [-y] [--gc] [-f]  \
                   (alias: sbx projects remove)",
        summary: "remove per-project runtime trees",
        options: &[
            (
                "<id>...",
                "the tree(s) to remove, by the id `sbx projects list` shows; immediate, since \
                 naming one is consent",
            ),
            (
                "--dead",
                "sweep every `dead` tree: its project directory is gone, the directory that held it is \
                 not (dry run unless --yes)",
            ),
            (
                "--markerless",
                "also sweep markerless legacy trees, no deadness proof (needs --yes)",
            ),
            ("-n, --dry-run", "preview a targeted rm instead of removing"),
            (
                "-y, --yes",
                "apply a --dead / --markerless sweep (they preview by default)",
            ),
            (
                "--gc",
                "after a real removal, collect the shared store's now-orphaned closures",
            ),
            (
                "-f, --force",
                "allow removing the current project's own tree",
            ),
        ],
        details: "A named `rm <id>` removes immediately (you named it, so it is not an accident);\n\
            pass `--dry-run` to preview first. The bulk selectors `--dead` and `--markerless`\n\
            preview by default and require `--yes` to apply, since they act on more than one\n\
            tree. A tree a live session holds is always refused — stop it with `sbx session stop`\n\
            first — and the current project is refused without `--force`.\n\
            \n\
            Removing a tree is host-side only and leaves its store closures for `sbx gc` to\n\
            reclaim; `--gc` runs that shared-store collection in the same command.",
    },
    Page {
        path: &["path"],
        synopsis: "sbx path [--json]",
        summary: "show every directory sbx uses on disk, grouped by XDG base",
        options: &[("--json", "emit the layout as a JSON document for scripting")],
        details: "Lists the on-disk locations sbx owns — the data, config, and state trees — and\n\
            marks which exist, so it is clear where sbx puts things even before any file is\n\
            created. Under `projects/` it enumerates each project's runtime tree and annotates it\n\
            with a liveness state — `live` (a running session holds it), `idle` (the project\n\
            directory still exists, just not active, or went together with the one that held it),\n\
            `dead` (the project is gone, the directory that held it is not — removable by `sbx\n\
            projects rm --dead`), `markerless` (a legacy tree pre-dating marker\n\
            recording), `unknown` (the session registry could not be read, so no tree's\n\
            liveness was established), or `unreadable` (its marker is there and cannot be read,\n\
            or names no usable path, so its project is unknown) — plus the last-used date, and (via `sbx projects list`) its size. Under `apps/`\n\
            it lists each global app home, and under the config root each imported profile,\n\
            bundle and host group. Read-only: no trust gate, no network. For the config\n\
            files in resolution order, see `sbx config path`.",
    },
    // ---- app subcommands ----------------------------------------------------------
    Page {
        path: &["app", "upgrade"],
        synopsis: "sbx app upgrade <name> [-n]",
        summary: "advance one app: every channel it rides",
        options: &[
            ("<name>", "the app to advance"),
            (
                "-n, --dry-run",
                "say what the roll would move, writing no lock and installing nothing",
            ),
        ],
        details: "Advances a named app without asking which channel it rides: sbx reads what the\n\
            app declares and rolls all of it. The same roll as `sbx upgrade --app <name>`, under\n\
            its own name, because \"advance this app\" is the question a user actually has and\n\
            answering it should not start with reading the app's profile.\n\n\
            What a narrowed roll reaches is the app's OWN layer — its `[packages]` and the bundles\n\
            folded under it — plus its bundles' install steps and the `mise:` set its cage equips.\n\
            Its `nix:` packages roll against the app's own nixpkgs lock, which a global\n\
            `sbx upgrade nix` does not move. An inline `[flakes.<name>]` rolls nowhere: it pins its\n\
            inputs in its own source and rebuilds when that source changes, so no channel advances\n\
            it.\n\n\
            It also rolls the project's own non-`nix:` mise tools in this app's home, unless the\n\
            app reads the pool `sbx run` fills, whose copy the project's roll moves.\n\n\
            What it leaves alone is everything that belongs to the project rather than to this\n\
            app: the mise engine, the project's `nix:` tools, the task tool pool, the baseline's\n\
            packages, and the distribution image, which no app can declare. A `mise:` package of the\n\
            baseline is the exception: this app's cage equips it too, so the copy in its home rolls.\n\
            The roll also prunes nothing — dropping a lock entry no layer declares any more is a\n\
            statement about the project, and a roll narrowed to one app never makes one, so another\n\
            app's pin is never touched.\n\n\
            The install step runs without a further flag and is FORCED past its own guard: naming\n\
            one app is a request to re-install it, not to poll it. Only an unscoped `sbx upgrade`\n\
            leaves each guard in charge, where forcing would mean a cage and a download for every\n\
            app in the project. Nothing gates it, so the cost is named before the cage is built\n\
            rather than after. To roll only the cheap half, use `sbx upgrade mise --app <name>` —\n\
            which the notice points at only for an app that has packages to roll, since it refuses\n\
            one that declares none.\n\n\
            An app name that selects no work is refused with the reason rather than reported as a\n\
            clean roll of nothing: unknown, never launchable, or declaring no packages and no\n\
            install step of its own.\n\n\
            `-n, --dry-run` reports what this roll would move and does none of it, exactly as\n\
            `sbx upgrade --app <name> --dry-run`: no lock is written, nothing is installed, and the\n\
            install step is named rather than run. `sbx upgrade` describes what each channel can and\n\
            cannot report without applying.",
    },
    Page {
        path: &["app", "import"],
        synopsis: "sbx app import <file> [--as <new-name>] [-f|--force] [--with-deps]",
        summary: "place a portable app profile (trusted by location)",
        options: &[
            (
                "<file>",
                "the portable profile (a top-level TOML app definition) to import",
            ),
            (
                "--as <new-name>",
                "name the imported app (default: the source file's stem)",
            ),
            (
                "-f, --force",
                "overwrite an existing profile of the same name (naming what it drops)",
            ),
            (
                "--with-deps",
                "also import the bundles and egress groups it names, from files beside it",
            ),
        ],
        details: "The deliberate command IS the consent — an agent in the cage cannot run it, and the\n\
            profile stays inert until `sbx app run <name>` launches it. The granted posture is\n\
            printed so the act is informed. The bytes are copied verbatim.\n\
            \n\
            Without --force, a profile of that name already on disk is refused rather than\n\
            replaced. With it, the settings the incoming file no longer declares are named, and\n\
            so are those it declares on top, and the bytes it replaced are kept beside it as\n\
            `<name>.toml.replaced` — a per-machine rule or credential added by hand can be read\n\
            back from there. That copy is not a profile (only `*.toml` is read) and is removed\n\
            with `sbx app rm <name>`. A profile that is a link is refused, --force or not, since\n\
            the file it leads to would stay as it was: remove the link to import there.\n\
            \n\
            A profile is not self-contained: it names bundles in `use` and egress groups as\n\
            `@<name>`, both of which live in the global config. By default the import names\n\
            what is missing and leaves the writing to you. With --with-deps it also imports\n\
            them, taking each from the file sitting beside the profile in the same catalogue\n\
            (`bundle/<name>.toml`, `net-groups/<name>.toml`) and only when that file really\n\
            declares the name. Only the referenced names are merged, never the rest of a\n\
            fragment, and nothing already declared is replaced. If any reference has no file\n\
            behind it, nothing at all is written — including the profile.",
    },
    Page {
        path: &["app", "export"],
        synopsis: "sbx app export <name> [--out <file>]",
        summary: "write a named app out as a portable profile",
        options: &[
            ("<name>", "the app to export"),
            (
                "--out <file>",
                "write to a file (default: stdout, composable and clobber-safe)",
            ),
        ],
        details: "An imported profile is emitted verbatim; an inline app is serialized to a minimal\n\
            profile, as authored (security fields and all — import is the trust act, not\n\
            export). The exported file re-imports identically.",
    },
    Page {
        path: &["app", "rm"],
        synopsis: "sbx app rm <name>... [--purge] [--gc]",
        summary: "remove imported profiles (and, with --purge, the apps' homes + tools)",
        options: &[
            (
                "<name>...",
                "the app(s) to remove; name several and each is removed on its own",
            ),
            (
                "--purge",
                "also remove the app's isolated home(s): its mise tools, config, and login state",
            ),
            (
                "--gc",
                "after --purge, sweep the current project's nix store (requires --purge)",
            ),
        ],
        details: "Without --purge, removes only an imported profile (a file in the profiles\n\
            directory); a project [app.<name>] overlay lives in that project's .sbx.toml and is\n\
            yours to edit there. With --purge it also removes the app's per-app home(s) — the\n\
            global one and any per-project ones — which hold the tools its mise: backends\n\
            installed, its config, and its login state; those are freed immediately. A missing\n\
            profile is tolerated under --purge (the homes may still exist). The shared per-project\n\
            nix store is not touched by --purge alone: add --gc to sweep the current project's\n\
            store in the same command (equivalent to `sbx gc --prune` there), or run that yourself\n\
            in each project the app used to reclaim its nix:/flake: closures. A purge refuses while\n\
            a session of the app is still running.\n\
            \n\
            Several names may be given in one call. Each app is removed independently — one name\n\
            failing (no profile, a live session) leaves the others removed and only makes the exit\n\
            code non-zero — while an invalid name is rejected before anything is removed. The --gc\n\
            sweep runs once for the whole call, since the store it collects is shared.",
    },
    Page {
        path: &["app", "list"],
        synopsis: "sbx app list  (alias: sbx app ls) [--shared] [--json]",
        summary: "list apps with their profile and installed home",
        options: &[
            (
                "--shared",
                "read every file's extents and add what purging each app frees inside the filesystem",
            ),
            ("--json", "emit the apps as JSON (home sizes in bytes)"),
        ],
        details: "One row per app: whether it has an imported profile (the `import`/`rm` artifact) and\n\
            whether it has an installed home on disk (with its disk size; `sbx app show` says what\n\
            that home is made of)\n\
            — which `sbx app rm <name> --purge` removes. An app can have a profile with no home yet\n\
            (never launched), or a home with no profile (launched from an inline/project app, or a\n\
            profile since removed). The `HOME` column names where that state lives: `global` is the\n\
            app's single shared home, `N project home(s)` are the per-project homes of a\n\
            `home_scope = \"project\"` app, and `N project mise pool(s)` are *not* homes — they are\n\
            the per-project mise install pools a global app self-equipped a tool into. The empty\n\
            pool every launch creates is not listed, though its size still counts (a purge removes\n\
            it); `sbx app show <name>` breaks every pool down, empty ones included.\n\
            \n\
            Every size here is the size of the **data** a home holds, not the space removing it\n\
            returns: a compressing volume stored those bytes smaller, and a block shared with\n\
            another tree survives until its last reference goes. `sbx storage status` reports what\n\
            the volume actually holds. A home holding a directory sbx cannot read has its size\n\
            given as a minimum (`at least 8.0 KiB`), and so is the total: a line below the table\n\
            counts what could not be read, `unreadable` on each app in --json.\n\
            \n\
            `--shared` reads every file's extents in the data directory (FIEMAP, no privilege\n\
            needed), with each app owning the trees `--purge` removes, and adds to each row its\n\
            `exclusive` bytes: the file data no other tree references, which is what the purge\n\
            frees inside the filesystem. That figure is before compression, leaves the shared\n\
            per-project nix store to `sbx gc`, and reaches the host only once the space is\n\
            discarded. Every file is opened, so it takes several times longer than the plain\n\
            listing, and an entry that cannot be read is counted.\n\
            \n\
            `sbx app ls` is the same command. The full resolved app set —\n\
            inline, project, and profile apps with their gating — is `sbx config show`.",
    },
    Page {
        path: &["projects", "show"],
        synopsis: "sbx projects show <id> [--json]",
        summary: "show one runtime tree's realized-on-disk detail (store roots, tools, size)",
        options: &[
            ("<id>", "the tree id (as `sbx projects list` shows it)"),
            ("--json", "emit the detail as a JSON document for scripting"),
        ],
        details: "The realized-on-disk detail for one per-project runtime tree: its state and size (broken\n\
            down store / home / other), the nixpkgs channel or pin it resolves against, the store\n\
            roots built in its (shared) store grouped by backend — `nix`, `deb`, `appimage`,\n\
            `tarball`, `binary` (a host-side `flake:` build is provisioned like a `nix:` one, so it\n\
            appears under `nix`) — the mise tools in its own home, and, when the project directory still exists, the project's\n\
            declared packages/tools that are **not** built yet (an untrusted one flagged `withheld`,\n\
            distinct from a trusted one simply not equipped yet). The store is shared by the project\n\
            and every app launched in it, so the roots include app packages; an app's launch\n\
            roots its builds apart, and they do not count as built for the project's own\n\
            declarations. A dead tree (its project directory gone) shows realized state only. The\n\
            `disk` line leads with what the tree holds **on its own** (what its apps keep there,\n\
            its home, and whatever was built into its store) and reports the store separately,\n\
            since a store seeded from the shared one is not freed by removing the tree. Store\n\
            roots or a lock that cannot be read are an error naming the path, not a tree with\n\
            none.\n\
            Read-only: no sandbox, no nix, no network. For an app rather than a tree, see\n\
            `sbx app show <name>`.",
    },
    Page {
        path: &["app", "prune"],
        synopsis: "sbx app prune <name>|--all [--stale] [--drop <entry>]... [--reset] [--yes]",
        summary: "remove an app home's undeclared mise tools, named entries of it, or all of it",
        options: &[
            ("<name>", "the app whose home(s) to prune"),
            ("--all", "sweep every app that has an installed home"),
            (
                "--stale",
                "also drop installed versions no activation asks for",
            ),
            (
                "--drop <entry>",
                "also take this entry of each home, named as `sbx app show` lists it (repeatable)",
            ),
            (
                "--reset",
                "take everything the app's home(s) and mise pools hold, keeping its profile",
            ),
            ("-y, --yes", "apply the removal (previews by default)"),
        ],
        details: "Removes the mise tools an app's home(s) carry that the app's config does not declare —\n\
            the `installed (undeclared)` leftovers `sbx app show` surfaces (a tool from a former\n\
            profile, or one added by hand). Each is deleted from the home's `mise/installs/` and\n\
            dropped from that home's `mise/config.toml` `[tools]` so a later launch does not\n\
            re-equip it. It previews by default — listing what would go, with sizes — and applies\n\
            only with `--yes`. Every home the app has (the global one and any per-project ones) is\n\
            covered. Declared tools, those the mise files of a home's projects ask for, the app's\n\
            login/session state, and any `nix:`/`deb:`/`flake:` build are left untouched. To\n\
            remove the whole home instead, see `sbx app rm --purge`.\n\
            \n\
            `--drop <entry>` also takes one entry of each home, named relative to the home exactly\n\
            as `sbx app show` lists it (`.rustup`, `.local/share/pnpm`). Nothing about the name is\n\
            interpreted: what a directory holds is yours to judge, which is why `show` lists a home\n\
            rather than sorting it — an app's own data and a package manager's downloads sit side by\n\
            side and their names do not tell them apart. A name that resolves outside the home is\n\
            skipped, one that is not there reports nothing, and the flag repeats.\n\
            \n\
            `--reset` takes everything: every home, its configuration and its login state included,\n\
            and the per-project mise pools a global app self-equipped into. What survives is what\n\
            the app *declares*, so the next launch builds the home again from the profile. It acts\n\
            on one named app rather than under `--all`, and it stands instead of the other flags\n\
            rather than beside them. Removing the declaration too is `sbx app rm --purge`.\n\
            \n\
            Every size printed is the size of the **data**: what the disk gets back can be less,\n\
            because a compressing volume stored those bytes smaller and a block shared with another\n\
            tree survives until its last reference goes. `sbx storage status` reports what the\n\
            volume actually holds, and on an image the freed blocks return to the host only after a\n\
            discard.\n\
            \n\
            `--stale` additionally drops, from each pool, an installed **version** no activation\n\
            asks for. That is a different question from an undeclared tool: the tool may be\n\
            declared and current, while an older version of it sits in a per-project pool that\n\
            nothing reaches any more. The activations read are the app's own record, which is\n\
            app-global, and the project's mise file, where a `mise use` without `-g` writes; an\n\
            alias (`latest`, `2`) is resolved against the pool rather than matched as text. Where\n\
            the pool has no link for one, `2` keeps the versions that begin with `2.` or `2-`, and\n\
            `latest` keeps every version. A tool no activation mentions **at all** is left alone:\n\
            that means the file asking for it may simply not have been read, and a pool whose\n\
            project directory is gone is skipped for the same reason (`sbx projects rm --dead` is\n\
            the verb for those trees). A file that says what to keep and cannot be read leaves the\n\
            pool alone too, and the sweep fails.\n\
            \n\
            For a per-project pool a third source is read: the activation record of every other app\n\
            that has run in that project, whether or not it installed anything there. Where the\n\
            project sets `[apps] share_install_pools`, a version this app no longer asks for may be the\n\
            one a neighbour found here and never installed itself. They are read whether or not the\n\
            project shares, since with sharing off they name versions no launch resolves from this\n\
            pool, so reading them can only keep a version and never remove one. A project whose list\n\
            of apps cannot be read leaves the pool alone, names it and exits non-zero.\n\
            \n\
            `--all` sweeps every app that has an installed home rather than one named — it widens\n\
            the scope the way `sbx gc --all` does, and means something different there. Naming an\n\
            app and `--all` together is refused.\n\
            \n\
            `--yes` is refused while a session of that app is running: the tools live in the home\n\
            that session is using, so deleting them takes an interpreter or a `PATH` entry out from\n\
            under a command in flight. Stop it with `sbx session stop` and retry. Under `--all` such\n\
            an app is skipped and named instead, so one running agent does not hold up the rest, and\n\
            the sweep then exits non-zero. The preview deletes nothing and stays available.\n\
            \n\
            A tool is declared when the app or the baseline it runs over declares it, in the\n\
            working directory or in a project the home serves: its own for a per-project home, and\n\
            every project the app was launched in for the global one. A home whose project is gone\n\
            is left alone and named.\n\
            \n\
            Which tools are undeclared is read from the configuration, so an app's tools are left\n\
            alone while its configuration is one a launch refuses: a config file that cannot be\n\
            read, a bundle it uses that cannot be found, or a project changed since it was approved.\n\
            A declared tool would otherwise read as undeclared. The preview and `--yes` both name\n\
            the reason and exit non-zero; `--stale`, `--drop` and `--reset` read the home rather\n\
            than the configuration, and go on.",
    },
    Page {
        path: &["app", "show"],
        synopsis: "sbx app show <name> [--json]",
        summary: "show one app's realized-on-disk detail (installed tools, packages, home size)",
        options: &[
            ("<name>", "the app to inspect"),
            ("--json", "emit the detail as a JSON document for scripting"),
        ],
        details: "The realized-on-disk detail for one app: its profile source, its isolated home(s) with\n\
            on-disk size (and what each one holds, largest first), and each declared package\n\
            annotated with whether it is actually installed. A `mise:` tool is read from the app's\n\
            home; a `deb:`/`appimage:`/`tarball:`/`binary:` build lives in the per-project nix\n\
            store, so it is reported as pinned in N project tree(s) (see `sbx projects show`); a\n\
            `nix:` or remote `flake:` package as built in the N tree(s) where this app's own launch\n\
            built it; an inline `[flakes.<name>]` one by the out-link its build leaves in the home.\n\
            A place those trees are read from that cannot be read is an error naming it, not a\n\
            package reported `not installed`. A package a launch would not provision because an\n\
            untrusted layer declared it reads `withheld`, distinct from `not installed`. A mise tool\n\
            of a home that nothing declares is listed as `installed (undeclared)`, and as one that\n\
            `may be declared`, with the reason, where the project of that home is gone or a\n\
            configuration the home is launched under cannot be read. Every size\n\
            in the disk breakdown is the size of the **data** held, not the space removing it\n\
            returns: a compressing volume stored those bytes smaller, and a block shared with\n\
            another tree survives until its last reference goes; `sbx storage status` reports what\n\
            the volume holds. Read-only: no trust gate, no launch, no network. For the app's\n\
            *declared* configuration with provenance, see `sbx config show --app <name>`; for the\n\
            full realized state of a project tree, `sbx projects show <id>`.",
    },
    // ---- test subcommands ---------------------------------------------------------
    Page {
        path: &["test", "net"],
        synopsis: "sbx test net [--app <name>] [-X|--method <verb>] [--json] <url|tcp://host:port>",
        summary: "test a URL (or an http:///tcp:// target) against the resolved network policy",
        options: &[
            (
                "<url>",
                "the URL (or a bare host, completed to https) to test. `http://host` tests the inspected-cleartext path (opt-in — only an `http://` rule opens it); `tcp://host:port` tests a raw L4 splice instead",
            ),
            (
                "-a, --app <name>",
                "test against that app's effective policy (baseline + overlay), not the baseline",
            ),
            (
                "-X, --method <verb>",
                "the HTTP method to test (default GET); a method-scoped rule like `{GET} host` only matches that verb (ignored for a tcp:// target — a raw stream has no method)",
            ),
            (
                "--json",
                "emit the verdict as a JSON document, what the lines say around it included",
            ),
        ],
        details: "Reports ALLOWED/DENIED/WOULD ASK and the rule that decides it, against the effective\n\
            egress policy a launch serves: the built-in self-equip allow-set is included, and a\n\
            declared credential injection is noted (by header and source, never the value, and not\n\
            resolved). A destination `[network.reserve]` holds is reported with the programs it is\n\
            held for. A `tcp://host:port` target instead reports SPLICED/NOT SPLICED — whether a\n\
            `tcp://` rule would tunnel it raw (uninspected) or it would take the inspected L7 path,\n\
            whose verdict for a GET follows where a deny suppressed the splice.\n\
            Reflects the trust gate (an untrusted project's policy is dropped). No nix.",
    },
    Page {
        path: &["test", "fs"],
        synopsis: "sbx test fs [--app <name>] [--json] [--] <path>",
        summary: "test a project path against the resolved [fs] masks",
        options: &[
            (
                "<path>",
                "the project path to ask about, absolute or relative to the project. It need not exist: a denied directory closes the names that appear inside it later, and that is the answer this reports; an entry that will close it from the next launch on is named. A path in a read-write bind is answered too, for the files the project's git reads there. Write `--` before one that opens with a dash",
            ),
            (
                "-a, --app <name>",
                "test against that app's effective policy (baseline + overlay), not the baseline",
            ),
            (
                "--json",
                "emit the verdict as a JSON document, what the lines say around it included",
            ),
        ],
        details: "Reports DENIED/READ-ONLY/OPEN against the `[fs]` masks a launch mounts, and names the\n\
            entry that decides — with the covering path when a directory above the target is what\n\
            closes it. The verdict comes from the same expansion the launch binds, so it cannot\n\
            drift from the mounts; the expansion's own warnings (an entry matching nothing, a\n\
            symbolic link an entry goes through, a second hard link to a closed file, a path git\n\
            tracks, a project whose root is itself a git directory or has the shape of one beside\n\
            its `.git`) are printed here too, and a refusal is fatal here because it is fatal to\n\
            a launch. Symlinks are followed, since a mask names a link's target rather than the\n\
            link, except on the way to the files git reads, where a link refuses the launch.\n\
            \n\
            What it does not answer is `[fs] scan`, the other half of the same table: that lens\n\
            decides at each open on what a file holds, so there is no verdict without the bytes and\n\
            the launch that reads them. Its presence is reported, never a result.\n\
            \n\
            Unlike its siblings, this one does not report a trust gate on the masks, because there\n\
            is none: a project closing its own files off gains nothing it could turn on the user,\n\
            so `deny` and `readonly` apply from an untrusted project too. The two gated keys are\n\
            `scan_max_kb`, which raises how much of a file the content lens reads past, and\n\
            `git_writable`, which lifts the read-only default on what git reads in the project\n\
            (`.git/hooks/`, `.git/config`, a `.git` file, `.git/modules/`). Those defaults, and the\n\
            project config and its mise files, are reported as protected by sbx itself. So is every\n\
            path of a project that is in one of sbx's own directories, its configuration's or its\n\
            data's: a launch mounts it read-only. No launch, no nix.",
    },
    Page {
        path: &["test", "proc"],
        synopsis: "sbx test proc [--app <name>] [--caller <path>]... [--json] <program>",
        summary: "test a program against the resolved [proc] exec policy",
        options: &[
            (
                "<program>",
                "the exec target to test: a full in-cage path (`/nix/store/…/bin/git`), as the supervisor would see it, or a name alone (`curl`), which only the rules without a `/` are compared with",
            ),
            (
                "-a, --app <name>",
                "test against that app's effective policy (baseline + overlay), not the baseline",
            ),
            (
                "--caller <path>",
                "one link of the chain that leads to the exec, outermost first; repeatable. Only a `[proc.callers]` graph reads it, and under one a verdict without it answers a different question",
            ),
            (
                "--json",
                "emit the verdict as a JSON document, what the lines say around it included",
            ),
        ],
        details: "Reports ALLOWED/DENIED/PARKED against the effective `[proc]` policy a launch\n\
            enforces, and names the mode that decides an unmatched program. The verdict comes from\n\
            the same function the supervisor calls on a real `execve`, so it cannot drift from the\n\
            wire. Under `off` and `observe` every program runs, so there is no verdict to give.\n\
            Reflects the trust gate (an untrusted project's policy is dropped). No launch, no nix.\n\
            \n\
            What it cannot answer is the part that needs a live process. On a real `execve` the\n\
            supervisor resolves the target through the calling process's own `/proc` entry, follows\n\
            a `#!` line and a dynamic loader's argument to the program they really run, and decides\n\
            each of them; a target it cannot read is refused as soon as the policy holds a rule. Here\n\
            the program is taken as given, so this answers what the *rules* say, not what a\n\
            particular exec would resolve to. A rule that holds a path is not compared with a name\n\
            typed alone: one that could change the verdict is named.",
    },
    // ---- net subcommands ----------------------------------------------------------
    Page {
        path: &["net", "rules"],
        synopsis: "sbx net rules [-a|--app <name>] [-s|--source config|builtin|session] [-f|--filter <substr>] [-e|--expand] [--json]",
        summary: "list the effective egress rules by source",
        options: &[
            (
                "-a, --app <name>",
                "list the effective rules for that app (its `[app.<name>.network]` folded onto the baseline), not the baseline's",
            ),
            (
                "-s, --source <src>",
                "show only one source: config (the configuration's rules, the `SBX_*` variables' included), builtin (the always-allowed self-equip set), or session (live `--session` rules)",
            ),
            (
                "-f, --filter <substr>",
                "show only rules whose text contains <substr> (case-insensitive); implies --expand, so a host inside a group still matches",
            ),
            (
                "-e, --expand",
                "expand each egress group (`net-groups/<name>.toml`) to its hosts (each tagged `@<group>`); by default a group shows as one `@<name>` row",
            ),
            ("--json", "emit the mode and rules as JSON"),
        ],
        details: "Lists the allow/deny rules of the effective filtering posture, each tagged config or\n\
            built-in, reflecting the trust gate (an untrusted project's rules are dropped). Every\n\
            rule names its layer: an inspected-over-TLS rule shows `https://` (a bare host is https on\n\
            443), an inspected-cleartext rule shows `http://` (default port 80), a raw L4 rule shows\n\
            `tcp://`; a `re:` regex shows neither (its pattern carries its own).\n\
            A rule that came from an egress group shows as a single `@<name>` reference;\n\
            `--expand` unfolds it to its hosts, each noting its `@<group>` origin (resolve one\n\
            directly with `sbx net groups <name>`). Under `shared`/`none` there are no rules. `--app\n\
            <name>` shows what `sbx app run <name>` would launch with — the same effective policy `sbx\n\
            test net --app` tests a URL against. The `SBX_*` variables count, as for a launch from\n\
            the same shell, and a configuration a launch refuses exits 2.\n\
            \n\
            `--source session` instead queries the live sessions\n\
            for the rules loaded into their overlay with `sbx net allow|deny --session` (or a `net\n\
            pending … --session` answer) — this project's sessions by default, or `-a <app>`'s\n\
            session(s) — each with the time left when it was given one (`--for`). No launch, no nix.",
    },
    Page {
        path: &["bundle"],
        synopsis: "sbx bundle [<name>…] [--json] | sbx bundle export|import|rm …",
        summary: "list reusable tool bundles, or show one in full",
        options: &[
            (
                "<name>…",
                "show the named bundle(s) in full (with no name, list every bundle and what it contributes)",
            ),
            ("--json", "emit the bundles as JSON"),
        ],
        details: "A bundle is everything one tool needs to be INSTALLED and to REACH its\n\
            own services: its `packages`, the `env` it reads, its `allow`/`deny`/`mute` egress rules,\n\
            and its `[secret]` credential. An app names one with `use = [\"<name>\"]` and it is folded\n\
            in before resolution — so an orchestrator that drives another agent's CLI states that\n\
            agent's requirements once instead of copying them, and the copies cannot drift apart.\n\
            It may also carry what RUNS: a `provision` command that finishes the install and a\n\
            `service` run beside the app, both in the cage of an app that names it, and\n\
            `[task.<name>]` operations. Read a bundle file before importing it.\n\
            A bundle carries NOTHING about the shape of the cage: no `cmd`, no `binds`, `forward`,\n\
            `devices`, `ssh_agent`, `seccomp` or `limits`, and none of the postures (`network` mode,\n\
            `gui`, `gpu`,\n\
            `audio`, `dbus`, `proc`, `home_scope`) — using one can add a tool, its environment, its\n\
            egress and its credential, never widen what the cage exposes of the host. Bundles are\n\
            global-only (like egress groups), so this command has no scope flag: each bundle is a file\n\
            under `bundles/<name>.toml` beside the global config, named by that file. `import` and\n\
            `rm` change it; the listing and `export` only read it. No launch, no nix.",
    },
    Page {
        path: &["bundle", "export"],
        synopsis: "sbx bundle export [<name>…] [-o|--out <file>] [--out-dir <dir>]",
        summary: "write tool bundles as portable bundle files",
        options: &[
            (
                "<name>…",
                "export only the named bundle(s) (default: every bundle)",
            ),
            (
                "-o, --out <file>",
                "write the single selected bundle to <file> instead of stdout",
            ),
            (
                "--out-dir <dir>",
                "write one <name>.toml per bundle into <dir>",
            ),
        ],
        details: "Emits each bundle in the portable form `sbx bundle import` reads: its fields at the top\n\
            level, its name carried by the file. One bundle goes to stdout by default\n\
            (`sbx bundle export demo > demo.toml`) or to `--out <file>`; several need\n\
            `--out-dir <dir>`, which writes one `<name>.toml` per bundle, because a bundle file holds\n\
            one bundle. The inverse of `import`. Source comments are not carried (a bundle is data).\n\
            Read-only, no launch.",
    },
    Page {
        path: &["bundle", "rm"],
        synopsis: "sbx bundle rm <name>...",
        summary: "delete one or more bundle files from the global config",
        options: &[(
            "<name>...",
            "the bundle(s) to remove, as `sbx bundle` lists them",
        )],
        details: "Deletes `bundles/<name>.toml`, the removal half of the cycle `sbx bundle import` opens.\n\
            A bundle is one entry in one file named by that file, so removing the bundle is removing\n\
            the file, and nothing else is left behind to reclaim.\n\
            \n\
            There is no `--purge`/`--gc` pair here, unlike `sbx app rm`, and the difference is\n\
            structural: an app owns runtime state (a home, the tools its backends installed), while\n\
            a bundle is a declaration that contributes packages, environment and rules to the apps\n\
            that name it in `use`. Whatever those apps provisioned belongs to them, and is reclaimed\n\
            with `sbx app rm --purge` or `sbx gc`.\n\
            \n\
            An app profile still naming the bundle is reported, not refused: the removal is what\n\
            you asked for, and that app's launch refuses from then on, naming the `use` that\n\
            names nothing. Saying it here says it while the decision can still be changed. Only\n\
            the global profiles are searched — a project's own `[app.<name>] use` is not, since\n\
            there is no register of every project on the machine.",
    },
    Page {
        path: &["bundle", "import"],
        synopsis: "sbx bundle import <file> [--as <new-name>] [-f|--force]",
        summary: "file a bundle under bundles/<name>.toml",
        options: &[
            ("<file>", "a bundle file (e.g. from `sbx bundle export`)"),
            (
                "--as <new-name>",
                "file it under <name> instead of the source file's name",
            ),
            (
                "-f, --force",
                "overwrite a bundle whose name already exists (default: refuse)",
            ),
        ],
        details: "Copies the file into `bundles/<name>.toml` beside the global config, where the loader\n\
            reads it. The name comes from the file — its own stem, or `--as <new-name>` — so one name\n\
            lives in one place; the bytes are copied verbatim, so the author's comments survive.\n\
            Bundles are global-only, and that directory is trusted by location — the deliberate\n\
            command is the consent (an agent in the cage cannot run it), so there is no prompt.\n\
            A name that already exists is refused unless `--force`, and a bundle file that is a\n\
            link is refused either way, since the file it leads to would stay as it was: remove\n\
            the link to import there. A bundle that would grant egress or a credential is named\n\
            after the import — inspect it with `sbx bundle <name>` before an app uses it. An\n\
            imported bundle is INERT until an app names it in `use`. An app *profile* is a\n\
            different artifact, and one handed here is refused: import it with `sbx app import`.\n\
            \n\
            A forced overwrite keeps the file it replaced beside it as `<name>.toml.replaced`, and\n\
            names both what the incoming bundle no longer declares and what it declares on top — a\n\
            widening is as worth reading as a loss. Re-import that copy to put the previous bundle\n\
            back.",
    },
    Page {
        path: &["net", "groups"],
        synopsis: "sbx net groups [<name>…] [--json] | sbx net groups export|import|rm …",
        summary: "list reusable egress groups, or resolve one to its entries",
        options: &[
            (
                "<name>…",
                "resolve the named group(s) to their authored entries (with no name, list every group and its entry count)",
            ),
            ("--json", "emit the groups and their entries as JSON"),
        ],
        details: "A group is a named set of egress entries declared once beside the global config and\n\
            referenced from a `[network]` allow/deny list with `@<name>`, so a set of hosts is shared\n\
            across apps instead of rewritten per profile. Each group is a file under\n\
            `net-groups/<name>.toml`, named by that file. Groups are global-only, so this command has\n\
            no scope flag. `sbx net groups` lists the\n\
            groups; `sbx net groups <name>` shows what `@<name>` expands to; `export`/`import` move\n\
            groups between machines and `rm` removes them. A malformed or nested entry is flagged.\n\
            Add a reference with `sbx net allow @<name>`. Read-only (except `import` and `rm`), no\n\
            launch.",
    },
    Page {
        path: &["net", "groups", "export"],
        synopsis: "sbx net groups export [<name>…] [-o|--out <file>] [--out-dir <dir>]",
        summary: "write egress groups as portable group files",
        options: &[
            (
                "<name>…",
                "export only the named group(s) (default: every group)",
            ),
            (
                "-o, --out <file>",
                "write the single selected group to <file> instead of stdout",
            ),
            (
                "--out-dir <dir>",
                "write one <name>.toml per group into <dir>",
            ),
        ],
        details: "Emits each group in the portable form `sbx net groups import` reads: its entries under\n\
            `entries`, its name carried by the file. One group goes to stdout by default\n\
            (`sbx net groups export ci > ci.toml`) or to `--out <file>`; several need\n\
            `--out-dir <dir>`, which writes one `<name>.toml` per group. The inverse of `import`.\n\
            Source comments are not carried (a group is data). Read-only, no launch.",
    },
    Page {
        path: &["net", "groups", "import"],
        synopsis: "sbx net groups import <file> [--as <new-name>] [-f|--force]",
        summary: "file an egress group under net-groups/<name>.toml",
        options: &[
            ("<file>", "a group file (e.g. from `sbx net groups export`)"),
            (
                "--as <new-name>",
                "file it under <name> instead of the source file's name",
            ),
            (
                "-f, --force",
                "overwrite a group whose name already exists (default: refuse)",
            ),
        ],
        details: "Copies the file into `net-groups/<name>.toml` beside the global config, where the loader\n\
            reads it. The name comes from the file — its own stem, or `--as <new-name>` — and the bytes\n\
            are copied verbatim, so the author's comments survive. Groups are global-only, and that\n\
            directory is trusted by location — the deliberate command is the consent (an agent in the\n\
            cage cannot run it), so there is no prompt. A name that already exists is refused\n\
            unless `--force`, and a group file that is a link is refused either way, since the\n\
            file it leads to would stay as it was: remove the link to import there. A group\n\
            carrying an entry that will not resolve (a malformed or nested one) is flagged after\n\
            the import — inspect it with `sbx net groups <name>`. Imported groups are inert\n\
            until referenced by a `[network]` allow/deny with `@<name>`.\n\
            \n\
            A forced overwrite keeps the file it replaced beside it as `<name>.toml.replaced`, and\n\
            names both what the incoming group no longer declares and what it declares on top.",
    },
    Page {
        path: &["net", "groups", "rm"],
        synopsis: "sbx net groups rm <name>...",
        summary: "delete one or more egress groups from the global config",
        options: &[(
            "<name>...",
            "the group(s) to remove, as `sbx net groups` lists them",
        )],
        details: "Deletes `net-groups/<name>.toml`, the removal half of the cycle `sbx net groups import`\n\
            opens, and the `<name>.toml.replaced` a forced import kept beside it.\n\
            \n\
            Rules that still name the group as `@<name>` are reported, not refused: the removal is\n\
            what you asked for. The warning names the settings, the apps and the bundles that hold\n\
            one, in the global config and in this project, and what each launch that stops is\n\
            refused for. An `allow` or a `mute` entry whose group is gone is left out, and a launch\n\
            does not start where a `deny` or a reservation names it. The rules of another project\n\
            are not searched, since there is no register of every project on the machine.",
    },
    Page {
        path: &["net", "allow"],
        synopsis: "sbx net allow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]",
        summary: "persist an allow rule to a config file (or load it live with --session)",
        options: &[
            ("<rule>", EGRESS_RULE_ARG),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the rule under that app's `[app.<name>.network]`; with `--session`, scope the live load to that app's session(s)",
            ),
            ("--session", EGRESS_SESSION_OPT),
            ("--for <duration>", HELD_FOR_OPT),
            (
                "--all",
                "with `--session`, widen the live load to every reachable session (all projects), not just the current one",
            ),
        ],
        details: "Validates the rule, then adds it. With no filtering posture yet, `allow` bootstraps a\n\
            deny-by-default allowlist, except in an app's table that names no `mode` over a `none`\n\
            below: the app keeps `none`, so the rule is refused until the table names one.\n\
            Writing the project config re-trusts it (it must be absent or\n\
            already trusted first); the global config is trusted by location. A config that is a\n\
            link is refused, which a write would replace: the refusal names the\n\
            `sbx config edit -c <file>` that opens the file it leads to.\n\
            \n\
            A `deny` wins over an `allow`: when one covers the rule whole, the write says that it opens\n\
            nothing, and which `deny` that is.\n\
            \n\
            `--session` instead loads the rule into the **live overlay** of the running session(s), which\n\
            the proxy folds into its effective policy — so it takes effect immediately, on an allowlist\n\
            or denylist session as well as `ask` (a `--session allow` opens an otherwise-denied host, a\n\
            `--session deny` cuts an allowed one; deny wins). It is the proactive sibling of `sbx net\n\
            pending allow <id> --session`, which decides a request that already parked. It writes no\n\
            file — so, unlike a config write, it never re-trusts the project — and dies with the session.\n\
            The config-scope flags (`-l`/`-g`) do not apply with `--session`; scope the sessions\n\
            with `-a <app>`/`--all`. Only a filtering posture runs the proxy, so a `shared`/`none`\n\
            session has nothing to load into.\n\
            \n\
            `--for` ends the rule before the session does: every request is judged as it comes, so\n\
            the first one after that time is judged without it, on a connection the rule let in too.\n\
            What it let through is not cut: a tunnel (`tcp://`), a WebSocket or a long answer opened\n\
            within the time runs on until one side ends it. `sbx net rules --source session` lists\n\
            what is left. A session on an older sbx refuses the load rather than hold the rule for\n\
            good.",
    },
    Page {
        path: &["net", "unallow"],
        synopsis: "sbx net unallow <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "remove an allow rule from a config file, or from running sessions with --session",
        options: &[
            (
                "<rule>",
                "the allow rule to remove — an exact-string match, but for the spaces around it, of what the file holds (`sbx net rules` lists the full form, `https://api.test` for `api.test`)",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            (
                "-a, --app <name>",
                "edit that app's `[app.<name>.network]`; with `--session`, take it back from that app's session(s) alone",
            ),
            ("--session", TAKE_BACK_OPT),
            ("--all", TAKE_BACK_ALL_OPT),
        ],
        details: "Removes an `allow` rule added by `sbx net allow`. Idempotent: removing a rule that is not\n\
            present is a reported no-op, not an error. Editing the project config re-trusts it (only\n\
            when something actually changed); the global config and app profiles are trusted by\n\
            location.\n\
            \n\
            The posture is left in place. `allow` sets one because a rule written without one decides\n\
            nothing, while taking a rule back out cannot leave that inert state behind — so removing\n\
            the last allow leaves a closed posture with nothing allowed, reaching only the built-in\n\
            self-equip set. That is stricter than before, never looser.\n\
            \n\
            An emptied list is dropped rather than left as `allow = []`. This is the one visible\n\
            difference from `sbx config rm network.allow <rule>`, which keeps the empty list to state\n\
            that this layer closes nothing.\n\
            \n\
            A table left with no key stays, and still replaces the one of the layer below. Where that\n\
            changes the policy, a note says so and gives the command that takes the table out.\n\
            \n\
            `--session` takes the rule back from the running session(s) instead, as `sbx net rules\n\
            --source session` lists it. Their next request is decided without it: by what the session\n\
            was started with, and its other live rules. What the rule let through is not cut: a tunnel\n\
            (`tcp://`), a WebSocket or a long answer opened by then runs on until one side ends it. A\n\
            session that was not holding the rule is a reported no-op. One on an older sbx takes no\n\
            rule back, and the command exits 1.",
    },
    Page {
        path: &["net", "deny"],
        synopsis: "sbx net deny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--for <duration>] [--all]]",
        summary: "persist a deny rule to a config file (or load it live with --session)",
        options: &[
            ("<rule>", EGRESS_RULE_ARG),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the rule under that app's `[app.<name>.network]`; with `--session`, scope the live load to that app's session(s)",
            ),
            ("--session", EGRESS_SESSION_OPT),
            ("--for <duration>", HELD_FOR_OPT),
            (
                "--all",
                "with `--session`, widen the live load to every reachable session (all projects), not just the current one",
            ),
        ],
        details: "Validates the rule, then adds it (deny always wins over allow). A deny needs an existing\n\
            filtering posture — it will not open one — so set the posture first on a fresh config.\n\
            Writing the project config re-trusts it; the global config is trusted by location.\n\
            \n\
            `--session` instead loads the rule into the **live overlay** of the running session(s), which\n\
            the proxy folds into its effective policy — so a `--session deny` cuts a host immediately on\n\
            an allowlist or denylist session as well as `ask` (deny wins over any allow). It writes no\n\
            file and dies with the session. The config-scope flags (`-l`/`-g`) do not apply with\n\
            `--session`; scope the sessions with `-a <app>`/`--all`.\n\
            \n\
            `--for` lifts the deny before the session ends: once that time is over, what the session\n\
            was started with decides again, and a host it allows is reached again. `sbx net rules\n\
            --source session` lists what is left. A session on an older sbx refuses the load, and\n\
            denies nothing more.",
    },
    Page {
        path: &["net", "undeny"],
        synopsis: "sbx net undeny <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "remove a deny rule from a config file, or from running sessions with --session",
        options: &[
            (
                "<rule>",
                "the deny rule to remove — an exact-string match, but for the spaces around it, of what the file holds (`sbx net rules` lists the full form, `https://api.test` for `api.test`)",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            (
                "-a, --app <name>",
                "edit that app's `[app.<name>.network]`; with `--session`, take it back from that app's session(s) alone",
            ),
            ("--session", TAKE_BACK_OPT),
            ("--all", TAKE_BACK_ALL_OPT),
        ],
        details: "Removes a `deny` rule added by `sbx net deny`. Idempotent: removing a rule that is not\n\
            present is a reported no-op, not an error. Editing the project config re-trusts it (only\n\
            when something actually changed); the global config and app profiles are trusted by\n\
            location.\n\
            \n\
            This is the one removal that **widens** what the cage can reach. `unallow` can only take a\n\
            permission away; taking a deny out lets through whatever the rest of the policy already\n\
            said — which on a denylist posture is everything that host answers. It passes the same\n\
            trust gate as any other rule write (an untrusted project config is refused, and a real\n\
            change re-trusts it), but read the result back with `sbx net rules` rather than assuming\n\
            the host stayed closed.\n\
            \n\
            An emptied list is dropped rather than left as `deny = []`. This is the one visible\n\
            difference from `sbx config rm network.deny <rule>`, which keeps the empty list to state\n\
            that this layer closes nothing.\n\
            \n\
            A table left with no key stays, and still replaces the one of the layer below. Where that\n\
            changes the policy, a note says so and gives the command that takes the table out.\n\
            \n\
            `--session` takes the rule back from the running session(s) instead, as `sbx net rules\n\
            --source session` lists it. Their next request is decided without it, so a host the\n\
            session was started with a right to reach is reached again. A session that was not holding\n\
            the rule is a reported no-op. One on an older sbx takes no rule back, and the command exits\n\
            1.",
    },
    Page {
        path: &["net", "mute"],
        synopsis: "sbx net mute <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "suppress a denied request's log line without changing the verdict (SELinux `dontaudit`)",
        options: &[
            (
                "<rule>",
                "an egress rule, the same grammar as `allow`/`deny` (a host, `*.domain`, `host/path`, IP, `re:<regex>`, an optional `{GET,POST}` verb prefix, or `@<group>`). It matches a *denied* request whose log line should be kept out of the default `sbx net logs`",
            ),
            ("-l, --local", "write the project .sbx.toml (the default)"),
            ("-g, --global", "write the global sbx.toml"),
            (
                "-a, --app <name>",
                "write the rule under that app's `[app.<name>.network]` (e.g. an imported profile); with `--session`, scope the live load to that app's session(s)",
            ),
            (
                "--session",
                "load the mute into the live overlay of the running session(s) instead of a config file (writes nothing, no re-trust); it takes effect immediately and dies with the session. Scopes to the current project by default",
            ),
            (
                "--all",
                "with `--session`, widen the live load to every reachable session (all projects)",
            ),
        ],
        details: "Adds a `mute` (`dontaudit`) rule: a request matching it is still **denied** and still\n\
            **counted** in `sbx net stats` — only its line is kept out of the default `sbx net logs`\n\
            (see it with `sbx net logs --all`). It is a log filter, never a verdict: it cannot open\n\
            egress. Use it to quiet the refusals you have deliberately left denied (telemetry, feature\n\
            flags, an optional CDN) so the actionable ones stand out.\n\
            \n\
            A config write needs an existing filtering posture (there is nothing to suppress under\n\
            `shared`/`none`), so set one first on a fresh config; it re-trusts the project config (it\n\
            must be absent or already trusted first), while the global config and app profiles are\n\
            trusted by location. Remove a rule with `sbx net unmute`.\n\
            \n\
            `--session` instead loads the mute into the **live overlay** of the running session(s),\n\
            which the proxy folds into its effective policy — so it quiets the log immediately, on\n\
            any filtering-posture session. It writes no file (no re-trust) and dies with the session;\n\
            scope it with `-a <app>`/`--all`, and take it back with `sbx net unmute --session`.\n\
            \n\
            A mute quiets both surfaces a denied request reaches — its log line and its desktop\n\
            notification — but only for a `deny`. A security-guard `blocked` (a refused credential\n\
            leak, an SSRF target, a `host-mismatch`) is not a deny, and no mute reaches it: a rule\n\
            in the config must not be able to hide the guards. If it is that notification you want\n\
            to stop seeing, the lever is `[notify]` — `[notify.events] network = \"once\"` announces\n\
            each distinct problem once, `sbx run --notify off` silences one launch — and the\n\
            refusal still reaches `sbx net logs` either way.",
    },
    Page {
        path: &["net", "unmute"],
        synopsis: "sbx net unmute <rule> [-l|--local|-g|--global] [-a|--app <name>] [--session [--all]]",
        summary: "remove a mute rule from a config file, or from running sessions with --session",
        options: &[
            (
                "<rule>",
                "the mute rule to remove — an exact-string match, but for the spaces around it, of what the file holds (`sbx net rules` lists the full form, `https://api.test` for `api.test`)",
            ),
            ("-l, --local", "edit the project .sbx.toml (the default)"),
            ("-g, --global", "edit the global sbx.toml"),
            (
                "-a, --app <name>",
                "edit that app's `[app.<name>.network]`; with `--session`, take it back from that app's session(s) alone",
            ),
            ("--session", TAKE_BACK_OPT),
            ("--all", TAKE_BACK_ALL_OPT),
        ],
        details: "Removes a `mute` rule added by `sbx net mute`. Idempotent: unmuting a rule that is not\n\
            present is a reported no-op, not an error. Editing the project config re-trusts it (only\n\
            when something actually changed); the global config and app profiles are trusted by\n\
            location.\n\
            \n\
            A table left with no key stays, and still replaces the one of the layer below. Where that\n\
            changes the policy, a note says so and gives the command that takes the table out.\n\
            \n\
            `--session` takes the rule back from the running session(s) instead, as `sbx net rules\n\
            --source session` lists it: the refusals that follow are listed again, and the ones muted\n\
            by then stay behind `sbx net logs --all`. A session that was not holding the rule is a\n\
            reported no-op. One on an older sbx takes no rule back, and the command exits 1.",
    },
    Page {
        path: &["net", "pending"],
        synopsis: "sbx net pending [-a <app>] [--json] | sbx net pending allow|deny <id>|--all [-a <app>] [--save ...] | sbx net pending watch [-i <secs>]",
        summary: "list and answer egress requests parked by the `ask` posture",
        options: &[
            (
                "-a, --app <name>",
                "limit the listing / `--all` drain to one app's session(s)",
            ),
            ("--json", "list the pending requests as JSON"),
        ],
        details: "Under `[network] mode = \"ask\"` a request no rule decides parks until answered. With no\n\
            verb, lists what is parked across every live ask-mode session, each with its method,\n\
            its target and a `<pid>.<seq>@<ticks>` id — the trailing tag names the session\n\
            incarnation the id belongs to, so a verdict cannot be applied by a later session that\n\
            was given the same pid;\n\
            identical retries (same method, same URL) collapse to a single `×N` line. `allow <id>`/\n\
            `deny <id>` answer that request and every retry of it at once; `allow|deny --all` drain\n\
            every parked request; `watch` redraws the listing live. `--app <name>` scopes the\n\
            listing or the `--all` drain to one app's session(s). No launch, no nix, no network.\n\
            \n\
            A line ends with `gave up` once the program is seen to have stopped waiting: allowing\n\
            that request sends nothing, and a rule kept with the answer decides the next one. A\n\
            request safe to repeat, as a `GET` is, may say so minutes later, so a line without the\n\
            words is not a promise that something still waits.",
    },
    Page {
        path: &["net", "pending", "watch"],
        synopsis: "sbx net pending watch [-i|--interval <secs>] [-a|--app <name>]",
        summary: "redraw the parked-request listing live until interrupted",
        options: &[
            (
                "-i, --interval <secs>",
                "seconds between refreshes (default 2)",
            ),
            (
                "-a, --app <name>",
                "limit the listing to one app's session(s)",
            ),
        ],
        details: "Polls the same live control sockets as `sbx net pending` and redraws the listing in\n\
            place every few seconds (top-style — the terminal scrollback is preserved), so a parked\n\
            request appears as soon as an agent triggers it. Answer it from another shell with\n\
            `sbx net pending allow|deny <id>`; the watch picks up the change on the next refresh.\n\
            Ctrl-C quits, and the watch ends on its own once its terminal is gone. Needs a terminal —\n\
            for a pipe or a script use the one-shot listing (`--json`).\n\
            A session that was reached and did not answer in full is named in the frame, for as long\n\
            as it does not answer, so it is not read as one with nothing parked. No launch, no nix,\n\
            no network.",
    },
    Page {
        path: &["net", "pending", "allow"],
        synopsis: "sbx net pending allow <id> [-a <app>] [--session [--for <duration>]] [--save [-l|-g]] | sbx net pending allow --all [-a <app>] [--session] [--save [-l|-g]]",
        summary: "allow a parked egress request (optionally remembering or saving a rule)",
        options: &[
            ("<id>", "the id from `sbx net pending` or the launch notice"),
            (
                "--all",
                "allow every parked request at once (every session, or with `-a <app>` only that app's)",
            ),
            (
                "--session",
                "also remember the host:port for this live session, so it is not re-asked",
            ),
            (
                "--for <duration>",
                "with `<id>` and `--session`, remember it for this long (`90s`, `10m`, `1h`) instead of until the session ends; not with `--save`, which keeps a rule",
            ),
            (
                "--save",
                "also persist an allow rule for each request answered (scope below; by id or in bulk with --all)",
            ),
            (
                "-l, --local",
                "with --save: write the project .sbx.toml (the default; with --all, drains only this project)",
            ),
            ("-g, --global", "with --save: write the global sbx.toml"),
            (
                "-a, --app <name>",
                "scope to an app: with `<id>` assert the id is that app's session; with `--all` limit the drain to it; with `--save` write under its `[app.<name>.network]`, where the rule of an app with a `[network]` of its own goes in any case",
            ),
        ],
        details: "Unblocks the parked request — and every identical retry, same method and URL —\n\
            letting it proceed. `--session` remembers the exact host:port for the running session,\n\
            whatever the method, so it is not re-asked; `--save` persists an allow rule for the same\n\
            host:port, so later launches allow the request. An app reads a rule with no method as its\n\
            `default_methods`, so the rule saved for a method they leave out is `{*} <host>`, which\n\
            covers them all. A WebSocket upgrade never parks: only a rule naming `{WS}` admits one. The\n\
            unblock sticks even if a save fails. A saved rule meets the same grammar `sbx net allow`\n\
            applies, so a destination no rule can be written for is refused (exit 2) and nothing is\n\
            written. The two combine; the id addresses one request of one live session. A session that\n\
            did not give its answer in full is named, and the command exits 2: whether the request was\n\
            answered is not known.\n\
            \n\
            The rule goes to the `[network]` that the session's launches read: the one of the app it\n\
            runs where that app has its own, the one of the config otherwise. Where the rule still does\n\
            not decide the request, a `deny` standing over it for instance, a warning names the\n\
            `sbx test net` command that says what does.\n\
            \n\
            `--for` has the session ask again once that time is over. What the answer let through runs\n\
            on past it: see `sbx net allow --help`. A session on an older sbx remembers nothing for a\n\
            time: it answers this one request, and the command says so.\n\
            \n\
            `--all` instead drains every request parked across every reachable session at once — or,\n\
            with `-a <app>`, only that app's session(s). A point-in-time bulk allow (one parked after\n\
            the drain still waits), reported per session so a cross-agent grant is visible. It composes\n\
            with `--session`, and with `--save`: `--all --save` (default `--local`) drains only the\n\
            *current project's* sessions and saves to the project config — never machine-wide, so one\n\
            project's requests can never land in another's config; `--all --save --global` drains across\n\
            sessions and saves to the global config. Each rule is the one an answer by id saves, in the\n\
            same `[network]`. A session on an older sbx says the host alone, so its rule covers port 443\n\
            and, in an app, its `default_methods`: the command says so. A `--local` save pre-flights the\n\
            trust gate before the (irreversible) drain. A session the drain reached that did not answer\n\
            it in full is named, and the drain exits 2: what it answered there is not known.",
    },
    Page {
        path: &["net", "pending", "deny"],
        synopsis: "sbx net pending deny <id> [-a <app>] [--session [--for <duration>]] [--save [-l|-g]] | sbx net pending deny --all [-a <app>] [--session] [--save [-l|-g]]",
        summary: "deny a parked egress request (optionally remembering or saving a rule)",
        options: &[
            ("<id>", "the id from `sbx net pending` or the launch notice"),
            (
                "--all",
                "deny every parked request at once (every session, or with `-a <app>` only that app's)",
            ),
            (
                "--session",
                "also remember the host:port as denied for this live session, so it is not re-asked",
            ),
            (
                "--for <duration>",
                "with `<id>` and `--session`, remember it for this long (`90s`, `10m`, `1h`) instead of until the session ends; not with `--save`, which keeps a rule",
            ),
            (
                "--save",
                "also persist a deny rule for each request answered (scope below; by id or in bulk with --all)",
            ),
            (
                "-l, --local",
                "with --save: write the project .sbx.toml (the default; with --all, drains only this project)",
            ),
            ("-g, --global", "with --save: write the global sbx.toml"),
            (
                "-a, --app <name>",
                "scope to an app: with `<id>` assert the id is that app's session; with `--all` limit the drain to it; with `--save` write under its `[app.<name>.network]`, where the rule of an app with a `[network]` of its own goes in any case",
            ),
        ],
        details: "Refuses the parked request — and every identical retry, same method and URL — (the proxy\n\
            returns a 403 to the cage). `--session` remembers the host:port as denied for the running\n\
            session (it is not re-asked); `--save` persists a deny rule for the same host:port, so\n\
            later launches deny it. The answer sticks even if a save fails. A saved rule meets the\n\
            same grammar `sbx net deny` applies, so a destination no rule can be written for is\n\
            refused (exit 2) and nothing is written. A session that did not give its answer in full is\n\
            named, and the command exits 2: whether the request was answered is not known.\n\
            \n\
            The rule goes to the `[network]` that the session's launches read: the one of the app it\n\
            runs where that app has its own, the one of the config otherwise. Where the rule still does\n\
            not decide the request, a warning names the `sbx test net` command that says what does.\n\
            \n\
            `--for` has the session ask again once that time is over. A session on an older sbx\n\
            remembers nothing for a time: it answers this one request, and the command says so.\n\
            \n\
            `--all` instead drains every request parked across every reachable session at once — or,\n\
            with `-a <app>`, only that app's session(s). A point-in-time bulk deny (one parked after\n\
            the drain still waits), reported per session. It composes with `--session`, and with\n\
            `--save`: `--all --save` (default `--local`) drains only the *current project's* sessions\n\
            and saves to the project config; `--all --save --global` drains across sessions and saves to\n\
            the global config. Each rule is the one an answer by id saves, in the same `[network]`. A\n\
            session on an older sbx says the host alone, so its rule covers port 443: the command says\n\
            so. A `--local` save pre-flights the trust gate before the (irreversible) drain. A session\n\
            the drain reached that did not answer it in full is named, and the drain exits 2: what it\n\
            answered there is not known.",
    },
    Page {
        path: &["net", "stats"],
        synopsis: "sbx net stats [-a|--app <name>] [--reset] [--json]",
        summary: "per-host egress decision counters (allow / deny / blocked)",
        options: &[
            (
                "-a, --app <name>",
                "scope to the sessions of that app, not the whole project",
            ),
            (
                "--reset",
                "clear this project's recorded stat files instead of showing them (ended sessions; a live session's counters reappear on its next request)",
            ),
            ("--json", "emit the counters as JSON"),
        ],
        details: "Reports, per destination host, how many requests this project's launches allowed,\n\
            denied by a rule (or an `ask` decision), or had blocked by a guard or a ceiling of the\n\
            proxy's — SSRF, the outbound-secret tripwire, a domain-fronting host mismatch, a\n\
            destination or a credential held for other programs, a signer that refused, or a limit\n\
            reached. Each request is counted once. Counters accrue while a filtering posture (deny /\n\
            allow / ask) runs and persist after the session; they are owner-only under the data dir.\n\
            A host let out for the first time in the last day says so at the end of its row, unless\n\
            every host let out is new. Transport/protocol failures (DNS, an unreachable upstream, a\n\
            malformed request) are not a policy verdict and are not counted.\n\
            Recording is on by default; a trusted `[network] stats = false` turns it off. Host-side\n\
            and read-only — no launch, no nix, no network.",
    },
    Page {
        path: &["net", "logs"],
        synopsis: "sbx net logs [-a|--app <name>] [--host <h>] [--verdict <v>] \
                   [-n <N>] [--all] [--with-query] [--with-status] [--with-headers] [--with-body] \
                   [-f|--follow] [-i|--interval <secs>] [--json]  (alias: sbx net log)",
        summary: "the live, per-request egress log of a running session",
        options: &[
            (
                "-a, --app <name>",
                "only the sessions of that app; without it, every running session, whatever its project",
            ),
            (
                "--host <h>",
                "only events whose destination host is <h>, in any case",
            ),
            (
                "--verdict <v>",
                "only events with this verdict: allow, deny, blocked, error, or resolved (a name \
                       the cage asked for, which is not a decision)",
            ),
            (
                "-n, --lines <N>",
                "show only the last N events of each session",
            ),
            (
                "--all",
                "also show refusals a `[network] mute` rule suppressed (tagged `muted`); the \
                       default view omits them (they stay counted in `sbx net stats`)",
            ),
            (
                "--with-query",
                "keep the URL query in the shown path (dropped by default; already \
                              secret-redacted)",
            ),
            (
                "--with-status",
                "show the upstream HTTP status (200/404/…) — completed L7 requests \
                               only; `-` for an L4 splice, a refusal, or an error",
            ),
            (
                "--with-headers",
                "show each exchange's request and response heads, when the session \
                                captured them (`[network] capture`)",
            ),
            (
                "--with-body",
                "show the captured bodies too (implies `--with-headers`); needs \
                             `[network] capture = \"bodies\"`",
            ),
            (
                "-f, --follow",
                "after the initial listing, keep appending new events (a `tail -f`) \
                              until Ctrl-C",
            ),
            (
                "-i, --interval <secs>",
                "the `--follow` poll interval in seconds (default 1)",
            ),
            (
                "--json",
                "emit the events as JSON (one object per line under `--follow`)",
            ),
        ],
        details: "A chronological, per-request record of every egress decision the proxy made this\n\
            session — the session id (the PID `sbx session ls` shows), the local `hh:mm:ss` time, host:port,\n\
            method, path, verdict, and the reason category. It is read from the same control sockets\n\
            `sbx net pending` uses, and `sbx net log` is an accepted alias.\n\
            \n\
            LIVE-ONLY: the log lives in the running session's memory and goes with it. Nothing is\n\
            written to disk unless `[observe] record` asked for it, and `sbx logs <id>` reads that\n\
            record back. This verb shows a session while it runs (watch it from another terminal),\n\
            not after. Only a filtering posture (`deny`/`allow`/`ask`) has a proxy, so only those\n\
            sessions have a log. Under `--follow`, a session that ends waits for the follow's next\n\
            read, at most two seconds, before its log goes, so what arrived since the last read\n\
            (often the status and traffic of the last exchange) is shown. A session that starts and\n\
            ends between two polls is never read, and a follow whose next read would come later than\n\
            that is not waited for. A session that takes the PID of one that ended between two polls\n\
            shows as that one ending, then is read from the start of its log. A session the opening\n\
            listing could not read is held to `-n` when a poll first reads it.\n\
            \n\
            Verdicts are a superset of `sbx net stats`: allow, deny, blocked (a security/protocol\n\
            guard), and `error` — a request that was allowed but did not complete (DNS failure, an\n\
            unreachable host, a rejected certificate). `error` is diagnostic and is NOT one of the\n\
            stats counters, so the log's lines do not reconcile with `sbx net stats` totals.\n\
            \n\
            `--with-status` adds the upstream HTTP status (200/404/5xx) the server answered — for a\n\
            completed L7 (inspected `https://` or `http://`) request only; an L4 (`tcp://`) splice,\n\
            a refusal, or an error shows `-` (no HTTP response to read). This is the server's answer\n\
            to a delivered request, distinct from the egress verdict: an allowed request can still\n\
            get a 404. Under `--follow --with-status`, an event whose response has not yet returned\n\
            first appears with no status, then reappears once, carrying its status and tagged\n\
            `update`, when the response lands (a live `tail` cannot un-print a line, so the status\n\
            arrives as a follow-up); the one-shot listing shows each event's status directly. Under\n\
            `--json`, each object carries `seq`, the event's number in its session, and under\n\
            `--follow` also `update`, true on an event shown again: leaving those out leaves one\n\
            object per event.\n\
            \n\
            A WebSocket is flagged `ws` on its line (it opens with a `101` status, which only an\n\
            upgrade produces) — shown even without `--with-status`, since a long-lived bidirectional\n\
            tunnel reads differently from a one-shot request.\n\
            \n\
            MUTE (SELinux `dontaudit`): a `[network] mute` rule suppresses a *denied* request's line\n\
            from this view — never its verdict (the request is still refused) and never its count\n\
            (`sbx net stats` still records it). Muted refusals live in a separate ring, so a chatty\n\
            muted host (telemetry, feature flags) can never evict a real event; `--all` folds them\n\
            back in, each tagged `muted`. Use it to keep the log focused on the refusals worth acting\n\
            on while still being able to see everything on demand.\n\
            \n\
            The URL query is dropped from the shown path by default (a token can ride in a query);\n\
            `--with-query` keeps it — already redacted, since the proxy masks configured secret\n\
            values before an event enters the log.\n\
            \n\
            TRAFFIC (`--with-headers` / `--with-body`): with `[network] capture` on, each inspected\n\
            exchange also carries what actually crossed — the request and response heads, and under\n\
            `--with-body` the leading bytes of each body. It prints as an indented block under the\n\
            event line, `>` for what the cage sent and `<` for what came back. Nothing is shown for\n\
            a session that does not capture; turn it on for one launch with\n\
            `sbx run --config \'network.capture = \"bodies\"\'`, or in a trusted config file.\n\
            \n\
            What a capture never contains: any configured secret (every value is masked before the\n\
            bytes are stored) and any credential sbx injects (the head recorded is the client\'s own,\n\
            taken before the injection — the injected headers are listed by NAME only).\n\
            \n\
            SECRET SIGHTINGS: separately from the capture, and shown with NO flag asked for, a `!`\n\
            line under an event reports a configured secret seen crossing that exchange's WebSocket,\n\
            by name and direction. It is a report, not a verdict: an open tunnel is relayed\n\
            byte-exact, so unlike an outbound `403` or a masked response NOTHING was blocked or\n\
            masked, and the line says so. Each credential is reported once per direction, so a\n\
            tunnel adds at most two lines per configured secret on top of the four below. It runs\n\
            whenever a secret is configured, whether or not the launch captures.\n\
            \n\
            A `!` line also says that the destination refused (`401`) the credential sbx put on a\n\
            request and that sbx could not renew it: its source failed or had nothing newer, as the\n\
            launch's own warning says, so the next request meets the same refusal. Under `--json`\n\
            that is `credential_not_renewed`.\n\
            \n\
            Every inspected path is covered: HTTPS, inspected cleartext, HTTP/2 and gRPC\n\
            (`[network] http2` — its head is rendered rather than copied, keeping the real\n\
            pseudo-header names and no invented reason phrase), and a WebSocket (its handshake\n\
            including the upstream `101`, then the messages each direction carried, UNMASKED; control\n\
            frames carry no application data and are skipped). A WebSocket is shown in steps because\n\
            a tunnel outlives its handshake: the handshake at the `101`, then EACH DIRECTION as its\n\
            capture fills, then once more at close if that changed anything — four lines of\n\
            traffic over a tunnel's whole life at the very most, never showing what it already\n\
            showed, and a transcript shown while the tunnel is open is marked cut. What a capture does not\n\
            cover: a `tcp://` splice (no HTTP head exists to read) and a refused request (nothing\n\
            was forwarded). A `permessage-deflate` WebSocket is decompressed, so a compressed tunnel\n\
            reads like a plain one. A body is shown as text when it is text, and summarized as\n\
            `<N byte(s) of binary data>` when it is not — a compressed body is captured compressed\n\
            and reads that way. Under `--json` every part is base64-encoded, so a binary body\n\
            survives intact.\n\
            \n\
            A capture is bounded three ways: per body (`[network] capture_max_kb`, default 8 KiB),\n\
            per exchange count, and by a total byte budget past which the OLDEST captures are\n\
            dropped — the drop is reported, and a body that was cut is marked, never trimmed in\n\
            silence (at its cap, or because the exchange was filed while more was still arriving —\n\
            a prefix is never shown as if it were whole). Unlike the log, which `[observe] record`\n\
            can keep, it lives only in the running session\'s memory: never written to disk, never\n\
            bound into the cage, gone when the session exits.\n\
            \n\
            `--follow` prints the current listing, then appends new events as they happen (a\n\
            `tail -f`) until Ctrl-C, polling every `--interval` seconds (default 1). What a session\n\
            let go of before the first read of it, or between two polls, is counted, never silently\n\
            skipped; a session that ends is noted. The append shape is pipe-friendly, and `--json`\n\
            streams one event object per line. An exchange whose traffic is still being captured\n\
            appears first as a bare line, then once more — complete, with its traffic, and its\n\
            status under `--with-status` — when it finishes, so a followed exchange is never\n\
            printed piecemeal.\n\
            Host-side and read-only — no launch, no nix, no network.",
    },
    Page {
        path: &["net", "live"],
        synopsis: "sbx net live [-a|--app <name>] [-i|--interval <secs>] [--json]",
        summary: "a live view of the egress tunnels currently open (a `top` for connections)",
        options: &[
            (
                "-a, --app <name>",
                "only the sessions of that app; without it, every running session, whatever its project",
            ),
            (
                "-i, --interval <secs>",
                "the redraw interval in seconds (default 1)",
            ),
            (
                "--json",
                "emit one snapshot object per tick (NDJSON) instead of the redraw; works in a \
                        pipe and needs no terminal",
            ),
        ],
        details: "Shows the egress tunnels open RIGHT NOW — one line per flow: destination host:port, the\n\
            transport (`https` inspected TLS, `http` inspected cleartext, `tcp` raw L4 splice), how\n\
            long it has been open, and the bytes transferred each way (`↑` client→upstream,\n\
            `↓` upstream→client). Rows are grouped by session (the PID `sbx session ls` shows) so several\n\
            agents are told apart. Redrawn in place on the interval until Ctrl-C, like `top`.\n\
            \n\
            This is the OPEN CONNECTIONS, distinct from `sbx net logs` (the history of decided\n\
            requests). Because the proxy closes each inspected request after one response, short API\n\
            calls flash by in well under a second; the durable rows are raw `tcp://` tunnels (SSH, a\n\
            database wire), WebSockets, and large L7 transfers in progress (a download, a streamed\n\
            completion). If nothing durable is open, the view is legitimately empty.\n\
            \n\
            Byte semantics: on an inspected `https`/`http` flow the counters are application bytes\n\
            (the proxy sees the plaintext); on a raw `tcp` splice they are the encrypted bytes on the\n\
            wire (the tunnel is opaque). Only a filtering posture (`deny`/`allow`/`ask`) runs a proxy,\n\
            so only those sessions have flows.\n\
            \n\
            The redraw needs a terminal; use `--json` to script it (one snapshot object per tick,\n\
            each flow carrying its session, destination, transport, age, and byte totals). Read live\n\
            from the same control sockets `sbx net logs` uses — host-side, no launch, no nix, no\n\
            network.\n\
            \n\
            A session that was reached and did not answer in full is named in the frame, under its\n\
            own header, for as long as it does not answer, so it is not read as one with nothing\n\
            open; each `--json` snapshot lists such sessions under `unanswered`, each as a `pid` and\n\
            an `error`.",
    },
    // ---- plugins subcommands ------------------------------------------------------
    Page {
        path: &["plugins", "list"],
        synopsis: "sbx plugins list  (alias: sbx plugins ls) [--json]",
        summary: "list installed plugins and built-in schemes",
        options: &[("--json", "emit the plugins as JSON, one array per kind")],
        details: "Shows the reserved built-in schemes and every installed plugin, listed by kind:\n\
            a resolver by the scheme it claims, a broker by the protocol it fences, a signer\n\
            by the headers it may set. Each line carries the version, whether it is runnable,\n\
            and where it came from (a named store, or a local directory by path).\n\
            \n\
            A key claimed by more than one plugin resolves to nothing: every claimant is\n\
            listed as disabled, and stays so until all but one are removed. That holds for a\n\
            scheme and for a plugin name alike.\n\
            \n\
            Exits 1 when a plugin directory could not be read, having listed the others.",
    },
    Page {
        path: &["plugins", "info"],
        synopsis: "sbx plugins info <scheme|name> [--json]",
        summary: "show a plugin's manifest and sandbox grant",
        options: &[
            (
                "--json",
                "emit the manifest, the sandbox grant and what this host gives it as JSON",
            ),
            (
                "<scheme|name>",
                "the resolver scheme, or the plugin name, to detail; `<scheme>://` is the scheme alone",
            ),
        ],
        details: "Includes where the plugin came from. A resolver is named by the scheme it\n\
            claims; a broker and a signer claim none, so each is named by its own name. A word\n\
            that is both is the name, and `<scheme>://` is the scheme alone.\n\
            \n\
            A broker's page adds the protocol facts a launch acts on and whether the global\n\
            config binds it at all; a signer's states its auth point: the headers it may set,\n\
            what of the request it is shown, whether it is handed the credential's plaintext\n\
            or a marker standing in for one, and whether sbx holds the request body to tell\n\
            it a digest.\n\
            \n\
            A built-in scheme is reported as such; a scheme several plugins claim is a\n\
            non-zero miss that names every claimant (all disabled until one remains); any\n\
            other miss re-emits the load warnings, so a plugin dropped as malformed explains\n\
            itself, and exits 1 rather than 2 when a plugin directory could not be read.",
    },
    Page {
        path: &["plugins", "install"],
        synopsis: "sbx plugins install <dir>",
        summary: "install a plugin from a local directory",
        options: &[("<dir>", "the plugin directory to copy in")],
        details: "A deliberate user act (an agent in the cage cannot run it). The staged copy is\n\
            validated exactly as the launcher will and refused, fail-closed, on any flaw. The\n\
            other way in is `sbx plugins store install`, which adds a signature and a content\n\
            hash to the same placement.\n\
            \n\
            This is also where a program the plugin needs gets built, when the host has none and\n\
            `[plugin.<name>] programs` names a `nix:` attribute for it — here rather than at\n\
            launch, since a plugin's program belongs to the plugin and not to any one project.\n\
            A `programs` entry added after installing is not picked up by running this again: an\n\
            install over a name already taken is refused. `sbx plugins upgrade <name>` builds it.",
    },
    Page {
        path: &["plugins", "rm"],
        synopsis: "sbx plugins rm <name>...",
        summary: "remove installed plugins",
        options: &[(
            "<name>...",
            "the installed plugin(s) to remove (the token `list` shows)",
        )],
        details: "Several names may be given in one call. Each plugin is removed independently —\n\
            one name failing (not installed, or a directory carrying no plugin.toml) leaves the\n\
            others removed and only makes the exit code non-zero — while an unsafe name is\n\
            rejected before anything is removed.\n\
            \n\
            The private state of a plugin declaring `state = true` goes with it, and what it kept\n\
            there, a single-use refresh token for one, cannot be brought back. A name whose tree is\n\
            already gone is removed for what is left under it.",
    },
    Page {
        path: &["plugins", "upgrade"],
        synopsis: "sbx plugins upgrade [name] [--dry-run] [--json]",
        summary: "replace installed plugins with what their store lists now",
        options: &[
            (
                "[name]",
                "the plugin to upgrade (the token `rm` takes); every store-installed one when omitted",
            ),
            ("--dry-run", "report what would change, install nothing"),
            (
                "--json",
                "with `--dry-run`, print that report as one JSON document on stdout",
            ),
        ],
        details: "What decides is the **digest**, not the version string: a store's catalogue pins\n\
            the tree it offers and an install records the tree it placed, so \"you already\n\
            have this\" is a fact — and a republish under an unchanged version is still seen.\n\
            Version numbers only phrase the difference, and only when they can be ordered.\n\
            \n\
            The new tree is staged and verified exactly as an install verifies it, then\n\
            swapped in; the installed plugin is kept until that succeeds, so an upgrade that\n\
            fails leaves what you had. Comparisons read the *cached* catalogue — run\n\
            `sbx plugins store update` first for a fresh answer.\n\
            \n\
            A plugin whose files changed since it was installed is replaced too, by the build its\n\
            store lists: what was changed in them is lost, and its private state stays.\n\
            \n\
            What the new build may do that the installed one could not is said under it, a line\n\
            for each kind of right: the network, a path, a variable, a program, a credential.\n\
            It is said and not refused, so read `--dry-run` before an upgrade: the same lines are\n\
            there. A build that is not what the signed catalogue pins, or whose manifest is not\n\
            valid, is refused by it as by the upgrade, with exit code 1.\n\
            \n\
            A store signed by another key than when a plugin was installed from it may be another\n\
            publisher's: its key was rotated, or it was removed and another was added under its\n\
            name. A bare `upgrade` names such a plugin and leaves it as it is; `upgrade <name>`\n\
            takes it.\n\
            \n\
            The programs `[plugin.<name>] programs` names are then built, as an install builds\n\
            them, for each plugin replaced. Given a name, they are built whether or not there was\n\
            anything to replace, whatever the plugin came from: that is how one configured after\n\
            the install is built. `--dry-run` builds nothing.\n\
            \n\
            Exit 1 means an upgrade or a build failed, or that a plugin could not be read or\n\
            compared: the catalogue of its store cannot be read or, for the one named, its store no\n\
            longer lists it or was removed, or no digest was recorded when it was installed.",
    },
    Page {
        path: &["plugins", "verify"],
        synopsis: "sbx plugins verify [name] [--json]",
        summary: "check installed plugins against the digest recorded at install",
        options: &[
            (
                "[name]",
                "the plugin's install name (the token `rm` takes); every one when omitted",
            ),
            (
                "--json",
                "print the verdicts as one JSON document on stdout",
            ),
        ],
        details: "Re-hashes each plugin's tree and compares it against the digest its origin\n\
            record holds. Exit 1 means a tree changed, or that one or the directory it is\n\
            in could not be read, and only that; a name that names no installed plugin is a\n\
            usage error (2), and a plugin with no recorded digest is reported plainly without\n\
            failing the command.\n\
            \n\
            This detects drift — a plugin edited in place and forgotten, a careless third\n\
            party — not an attacker: the record lives in the same owner-only directory as\n\
            the plugin, so whatever can rewrite one can rewrite the other. It reads every\n\
            file of every plugin, so it is a verb you run, never part of a launch.",
    },
    Page {
        path: &["plugins", "store"],
        synopsis: "sbx plugins store <subcommand> [args...]",
        summary: "manage signed plugin stores",
        options: &[],
        details: "A remote signed store is a git repository whose catalogue is verified against a\n\
            pinned public key, with anti-rollback on the revision.",
    },
    // ---- plugins store subcommands ------------------------------------------------
    Page {
        path: &["plugins", "store", "list"],
        synopsis: "sbx plugins store list [<name>] [--installed]  (alias: sbx plugins store ls) [--json]",
        summary: "list the configured plugin stores and what they offer",
        options: &[
            ("--json", "emit the stores and their catalogues as JSON"),
            (
                "[<name>]",
                "only this store, instead of every configured one",
            ),
            (
                "--installed",
                "only what is installed from each store, listed by it or not any more",
            ),
        ],
        details: "Every configured store with its accepted revision and the plugins it lists,\n\
            or just one when named. Each entry is marked [installed] when it is the one in\n\
            place, or names what holds its name or scheme otherwise — two stores can list a\n\
            plugin of the same name, but only one can hold it. A name matching no configured\n\
            store is an error naming the ones there are, since an empty listing would read as\n\
            'this store offers nothing'. No fetch, no network.\n\
            \n\
            What cannot be read is said, and `--installed` then exits 1: what is installed from\n\
            that store is not known.",
    },
    Page {
        path: &["plugins", "store", "add"],
        synopsis: "sbx plugins store add --name <n> --url <git-url> (--key <hex|@file> | --trust)",
        summary: "configure and fetch a remote signed store",
        options: &[
            ("--name <n>", "a local name for the store"),
            (
                "--url <git-url>",
                "the store's git repository, by its address or its path on this machine",
            ),
            (
                "--key <hex|@file>",
                "pin a public key obtained out of band (the strong form)",
            ),
            (
                "--trust",
                "accept the key the store ships on first use (weaker — trust-on-first-use)",
            ),
        ],
        details: "Exactly one of --key or --trust is required: a store with no verifying key would\n\
            be unsigned, refused fail-closed. With --trust the pinned key's fingerprint is\n\
            printed for out-of-band verification. With neither, sbx fetches the store into a\n\
            throwaway clone, shows the key it ships, and stops without configuring anything.",
    },
    Page {
        path: &["plugins", "store", "publish"],
        synopsis: "sbx plugins store publish <dir> --key <key-file> [--rev <n>]",
        summary: "sign a store repository's plugins into its catalogue",
        options: &[
            (
                "<dir>",
                "the store repository, holding its plugins of every kind under `plugins/`",
            ),
            (
                "--key <key-file>",
                "the signing key (reused if it exists, else generated owner-only)",
            ),
            (
                "--rev <n>",
                "the catalogue revision (monotonic; consumers refuse a rollback); one past the \
                 existing catalogue's when omitted",
            ),
        ],
        details: "The producing counterpart of `store add` — an operator tool, never reachable from\n\
            a cage. The signing key is the store's secret and never leaves the operator's\n\
            host; the public key it prints is what consumers pin.\n\
            \n\
            In a git repository, a file under `plugins/` that git ignores is refused by name: it\n\
            would be signed and reach no clone, so every consumer would refuse the plugin. A\n\
            `.git` under `plugins/` is refused for the same reason, in a repository or not: git\n\
            records a commit for the directory that holds one, and none of its files. The commit it\n\
            recorded stays after the `.git` is deleted, and is refused until the files take its\n\
            place. So is a file a `.gitattributes` under `plugins/` has git rewrite, its line\n\
            ends or an `$Id$`: a clone would hold other bytes than the ones signed.\n\
            \n\
            A version over 64 characters or a description over 200 is refused as well: a listing\n\
            would show it cut.",
    },
    Page {
        path: &["plugins", "store", "update"],
        synopsis: "sbx plugins store update [name]",
        summary: "re-fetch one or all configured stores",
        options: &[(
            "[name]",
            "a configured store to update (default: every one)",
        )],
        details: "Each re-fetch re-verifies the catalogue against the store's pinned key and refuses\n\
            a revision that would roll back, replacing the cache atomically.\n\
            \n\
            It then names the plugins the store lists for the first time, those it lists as another\n\
            build, and those installed from it that it no longer lists. Nothing installed moves:\n\
            `sbx plugins upgrade` does that, and `sbx plugins rm` removes one.",
    },
    Page {
        path: &["plugins", "store", "install"],
        synopsis: "sbx plugins store install <store> <plugin>",
        summary: "install a plugin a configured store lists",
        options: &[
            ("<store>", "the configured store"),
            ("<plugin>", "the plugin it lists, by name"),
        ],
        details: "The cached, verified catalogue pins the plugin's content by hash; the install\n\
            verifies that hash and places it exactly as a local install would. Nothing is fetched\n\
            for the plugin itself; a program its `[plugin.<name>]` configuration names is then\n\
            built, as any install does, which may fetch it.",
    },
    Page {
        path: &["plugins", "store", "verify"],
        synopsis: "sbx plugins store verify <name> --key <hex|@file>",
        summary: "confirm a store's key against one obtained elsewhere",
        options: &[
            ("<name>", "the configured store whose key to confirm"),
            (
                "--key <hex|@file>",
                "the key you obtained from a source the store does not control",
            ),
        ],
        details: "The way out of trust-on-first-use: a key accepted from the store itself is flagged\n\
            until a second source confirms it. This changes no enforcement — the pinned key is\n\
            untouched — it records that you compared them, so the caution stops being shown. A\n\
            key that does not match is refused and changes nothing. No fetch, no network.",
    },
    Page {
        path: &["plugins", "store", "rekey"],
        synopsis: "sbx plugins store rekey <name> (--key <hex|@file> | --trust) [--yes]",
        summary: "replace the key pinned for a store that rotated its signing key",
        options: &[
            ("<name>", "the configured store whose key to replace"),
            ("--key <hex|@file>", "the new key, obtained out of band"),
            (
                "--trust",
                "re-accept whatever key the store now ships (weaker — flagged afterwards)",
            ),
            (
                "--yes",
                "confirm without a terminal (for an intentional scripted rotation)",
            ),
        ],
        details: "A store that rotates its signing key makes `update` fail, correctly — a pinned key\n\
            is the point. This is the deliberate way through: it names both keys, states what an\n\
            unannounced rotation means, and asks a terminal to confirm. The rollback floor is\n\
            carried over, and the new key must actually sign the fetched catalogue.",
    },
    Page {
        path: &["plugins", "store", "info"],
        synopsis: "sbx plugins store info <name> [<plugin>] [--json]",
        summary: "detail a configured remote store, or a plugin it lists",
        options: &[
            ("<name>", "the configured store to detail"),
            (
                "<plugin>",
                "a plugin it lists: what it asks to run, read and reach, before it is installed",
            ),
            (
                "--json",
                "emit the store and its catalogue, or the plugin, as JSON",
            ),
        ],
        details: "Its origin URL, the pinned public key, whether that key was supplied or merely\n\
            accepted on first use, the accepted revision, and each plugin it lists, marked as\n\
            installed from this store or blocked by what holds the name or scheme. Reads only\n\
            the owner-only cache: no fetch, no network. Exits 1 when that catalogue cannot be\n\
            read.\n\
            \n\
            With `<plugin>`, the page `sbx plugins info` has of an installed plugin, for the\n\
            one an install would place: its manifest and its sandbox grant, as this host answers\n\
            them. Nothing is placed. A plugin an install would refuse, because its content is not\n\
            what the signed catalogue pins or is not what it lists, is refused here and exits 1.",
    },
    Page {
        path: &["plugins", "store", "rm"],
        synopsis: "sbx plugins store rm <name>",
        summary: "remove a configured remote store",
        options: &[("<name>", "the configured store to remove")],
        details: "Forgets the store and its trusted key, and removes what was fetched of it. The plugins\n\
            installed from it stay, and go on working: `sbx plugins rm` takes one out. Without the\n\
            store `sbx plugins upgrade` has nothing newer to offer them.",
    },
];

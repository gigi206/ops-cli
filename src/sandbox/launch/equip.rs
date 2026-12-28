//! The in-cage tool-equip vocabulary: the two mise invocations, the command wraps that write them
//! into a launch, and the sanitizer that puts a token on a terminal.
//!
//! The halves are kept as one unit because neither is correct alone: the pairing of the pin at
//! equip time with the bump on the roll is what [`MISE_EQUIP_VERB`] states, and a file carrying
//! only one of them would carry half a rule. The equip half is reached from the builder, the roll
//! half from `sbx upgrade`, and the constants both read sit beside the prose that explains why.
//!
//! Everything a wrap emits is written as separate argv elements rather than pasted into a shell
//! string: a package token comes from a project file, so it is data, and a shell that re-read it
//! would find syntax.

use super::startup::shell_quote;
use super::*;

/// The mise invocation that equips an app's `[packages] mise:` tools, and the one that rolls them.
///
/// They are a pair and are kept side by side because neither is correct alone: `--pin` freezes the
/// cage's config at the installed version (without it the tool's shim re-resolves on every exec and
/// the app stops launching the day upstream publishes), and `--bump` is what still advances an
/// exact pin (a plain `upgrade` keeps the config's range, and after a pin that range is one
/// version, so the roll would report everything up to date and move nothing). Named constants
/// rather than literals at the call sites, so the pairing is one thing a test can hold.
pub(super) const MISE_EQUIP_VERB: &str = "use -g --pin";
const MISE_ROLL_FLAG: &str = "--bump";

/// The file that keeps the tokens the last [`EquipVerb::PinGlobally`] equip installed, one per line
/// as they were declared, quoted for the script. It sits beside the global mise config, whose pins
/// it is about, and not in the pool: a token's options may hold a credential, and other cages read
/// a pool (`[apps] read_project_pool`). In a home without that directory the list is not kept, and
/// each launch hands the tokens over as declared.
const EQUIPPED_TOKENS: &str = "\"$HOME/.config/mise/.sbx-equipped\"";

/// What an equip script asks mise to do with the tokens it is handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EquipVerb<'a> {
    /// `mise use -g --pin` every token ([`MISE_EQUIP_VERB`]): the app's `[packages] mise:` lane,
    /// whose pin lives in the cage's own config and moves only on `sbx upgrade`.
    ///
    /// mise resolves an alias (`node@lts`) or `latest` against the newest upstream release each
    /// time it is handed one, whatever the config pins, and one `latest` has it resolve the other
    /// tokens of the call that way too. So a token already equipped is handed over at the version
    /// its pin names, which mise answers from what is installed. Equipped means that the last equip
    /// that succeeded was given this very token ([`EQUIPPED_TOKENS`]), and that the pinned version
    /// is installed. A token that is new, or declared differently, is handed over as declared, and
    /// so is one whose pin is not a plain version, such as `ref:main`, and one whose tool another
    /// token declares at another version: `mise upgrade` leaves the pins of such a tool where they
    /// are, and it is the launch that moves them. The list of tokens carries no version: the pin
    /// stays the one place that has it, so a roll, or an agent that updates its own tool, moves it
    /// there alone.
    PinGlobally,
    /// `mise install` only the tokens no installed version satisfies: the project's lane, the
    /// tools of the project's own mise file.
    ///
    /// A version is not chosen at launch. mise resolves a token it is handed by name against the
    /// newest upstream release, even when an installed version already satisfies it: `tool@2`
    /// with 2.0.0 installed reinstalls as soon as 2.0.1 is published, and under an app's egress
    /// that fetch is refused at every launch. `mise where` answers from what is installed,
    /// in the cage's own pool and in every pool `MISE_SHARED_INSTALL_DIRS` names, so a token it
    /// resolves is left alone and only the rest is installed, which is what a plain `mise install`
    /// does with the same file. Moving a satisfied tool to a newer release is the roll's job.
    ///
    /// A `mise reshim` closes the step, missing tools or not. A tool reaches the cage's `PATH`
    /// through a shim in the cage's own pool, and mise writes one only when it installs something:
    /// a tool resolved from a shared pool into a pool that installs nothing would otherwise stay off
    /// the `PATH`.
    ///
    /// A copy `mise where` finds outside the cage's own pool is one another cage installed, at a
    /// path of its own. mise records that path in some of what it installs: the links of an `aqua:`
    /// tool's `.mise-bins`, those of a `pipx:` tool's `bin`, the interpreter named by the scripts of
    /// the latter. Read at another path they lead nowhere, while mise counts the tool as installed:
    /// it neither installs it nor finds it. So a copy one of whose commands cannot run here is
    /// installed again, in the cage's own pool, at the version the copy has. And the links of the
    /// cage's own pool are made relative ([`relative_pool_links`]), so a cage that reads it seldom
    /// has to.
    ///
    /// `suggest_project_pool` is set for a global app that does not read the pool `sbx run` fills.
    /// Such an app fetches the project's tools under its own egress, which usually refuses their
    /// hosts, and the failure mise prints names a URL, not the remedy: when the install fails, the
    /// script then prints [`PROJECT_POOL_HINT`].
    ///
    /// `env_bin` is the coreutils `env`, whose siblings the script calls.
    InstallMissing {
        suggest_project_pool: bool,
        env_bin: &'a Path,
    },
}

/// What a launch prints before it installs its own copy of a tool another cage installed.
const OWN_COPY_NOTE: &str = "sbx: note: a tool installed by another sandbox of this project does \
     not run in this one; installing its own copy";

/// The lines of a script that make the links of the cage's own mise pool relative.
///
/// mise links an `aqua:` tool's `.mise-bins` and a `pipx:` tool's `bin` to the absolute path the
/// install has in the cage that makes it. Another cage reads the pool at another path
/// (`[apps] share_install_pools`, `[apps] read_project_pool`), where such a link leads nowhere.
/// Relative, it leads to the same file from both.
///
/// Only a link into the pool itself is rewritten, and only one that sits where mise puts it: a
/// version alias (`latest`) or a `bin` that is a link reaches a directory seen under its own name.
/// `readlink` and `ln` are called by absolute path, for the reason [`wrap_flake_equip`] gives, and
/// a pool with nothing to rewrite costs one process.
pub(super) fn relative_pool_links(env_bin: &Path) -> String {
    let sibling = |name| shell_quote(&env_bin.with_file_name(name).to_string_lossy());
    let (readlink, ln) = (sibling("readlink"), sibling("ln"));
    format!(
        "sbx_d=\"${{MISE_DATA_DIR:-$HOME/.local/share/mise}}\"; sbx_l=()\n\
         for sbx_f in \"$sbx_d\"/installs/*/*/{{.mise-bins,bin}}/*; do\n\
         [ -L \"$sbx_f\" ] && [ ! -L \"${{sbx_f%/*}}\" ] && [ ! -L \"${{sbx_f%/*/*}}\" ] && sbx_l+=(\"$sbx_f\")\n\
         done\n\
         if [ \"${{#sbx_l[@]}}\" -gt 0 ]; then\n\
         mapfile -t sbx_to <<< \"$({readlink} -- \"${{sbx_l[@]}}\")\"\n\
         [ \"${{#sbx_to[@]}}\" -eq \"${{#sbx_l[@]}}\" ] && for sbx_k in \"${{!sbx_l[@]}}\"; do\n\
         case \"${{sbx_to[sbx_k]}}\" in \"$sbx_d\"/installs/*)\n\
         {ln} -sfn -- \"../../../${{sbx_to[sbx_k]#\"$sbx_d\"/installs/}}\" \"${{sbx_l[sbx_k]}}\" 1>&2;;\n\
         esac; done; fi\n"
    )
}

/// What a global app's launch prints when it could not install a tool of the project's mise file:
/// the grant that lets it run the copy `sbx run` installs instead of fetching its own.
pub(super) const PROJECT_POOL_HINT: &str = "sbx: note: a tool of the project's mise file could \
     not be installed in this app's cage; if `sbx run` installs it, this app runs that copy once \
     the project's `[apps] read_project_pool` is not `false`";

/// The global option that runs a mise invocation as if started at `/`, outside the project.
///
/// An app's `[packages] mise:` tools live in a pool of their own (the app-global one for a global
/// app), shared by every project the app is launched from, so how they are installed and rolled
/// must not depend on the project at hand. Run from the project directory, mise reads the
/// project's own `mise.toml` too, and a backend that declares an install dependency takes it from
/// there: an `npm:` tool then requires the `node` that file names, which the app's egress cannot
/// fetch, and the install fails (`requires configured install dependency 'node@26'`) for a tool
/// that installs cleanly anywhere else. From `/` only the home's global config applies, and the
/// dependency falls back to the `node` on the cage's PATH. The project's own tools (lane 2, a plain
/// `install`) are the one equip that reads that file on purpose, so they never take this.
pub(super) const MISE_OUTSIDE_PROJECT: &str = "-C /";

/// The line a launch prints before equipping an app's `mise:` tools.
///
/// Built here rather than formatted at the call site so the announcement and the invocation read
/// from the same constant: a launch that names one command and runs another sends whoever reads the
/// transcript looking for the wrong thing, and that is precisely what a hand-written copy of the
/// verb drifts into.
///
/// The tokens are written through [`mise_token_display`], as the project's own tools are. These
/// were held to the mise token grammar when the configuration was read, which admits no character
/// the sanitizer replaces; one longer than its cap is cut on this line, which only names it as
/// declared, while mise is handed all of it, at the version it is pinned to. The line is safe for
/// the terminal by how it is built rather than by what its tokens happen to contain.
pub(super) fn equip_announcement(tokens: &[String]) -> String {
    format!(
        "sbx: equipping app packages in-cage via mise {MISE_EQUIP_VERB}: {}",
        mise_token_display(tokens)
    )
}

/// The `mise upgrade <tokens>` command for one roll group, preceded by the home's pool listing
/// after [`MISE_BEFORE_MARKER`] and followed by its [`mise_ls_report`] closed with an empty
/// `outdated`. The rolled tokens are the group's
/// `[packages] mise:` tools, which for a **global app** live in the app-global home pool (Lane-1
/// `mise use -g` pins them there). The cage's ambient primary for a global app is the *per-project*
/// pool, which does not hold them, so a plain `mise upgrade` there would find nothing and silently
/// roll nothing — a regression of a shipped command. So for a global app the roll is pinned to the
/// app-global pool ([`mise_pool_pin`]); other runtimes have a single pool
/// (the home), already the ambient primary. The tokens ride `"$@"` positionally and the two
/// interpolated values go through [`shell_quote`], and the tokens follow a `--` so none reads as an
/// option to mise. Both values are sbx's own — the mise path it
/// resolved and a fixed cage path — so nothing untrusted reaches the script either way; quoting them
/// makes that a property of how the line is built rather than of what the values happen to contain,
/// which is the form that survives a path acquiring a space.
///
/// The report is what tells a tool that is current from one that was never installed. The launch's
/// equip runs before this command and is best-effort, so a tool whose install fails there (its
/// registry or its attestation host refused by the egress allowlist) leaves nothing behind, and
/// `mise upgrade` over nothing says `All tools are up to date` and exits 0, exactly as it does over
/// a current pool. Only the pool's own listing separates the two. `set -e` keeps a failing upgrade
/// the cage's exit status, so the report is printed only after an upgrade that succeeded. Both run
/// with [`MISE_OUTSIDE_PROJECT`], for the reason given there.
///
/// `--bump` is the other half of the launch's `use -g --pin`. A plain `mise upgrade` keeps whatever
/// range the config states, and after a pin that range is one exact version: the roll would report
/// every tool as already up to date and move nothing, which is a shipped command going quiet.
///
/// `--bump` takes the latest and rewrites the pin, so the version advances here and only here —
/// which is the whole contract. Measured against a config still saying `latest` (every app before
/// its first launch on this code): `--bump` behaves exactly as the plain form did, so the change
/// carries no regression for a pool that has not been pinned yet.
///
/// `MISE_PIN` has that rewritten pin be an exact version for every token. Without it `--bump`
/// writes back the alias of a tool declared by one (`node@lts`), and the config then names whatever
/// upstream calls so, a version that need not be installed. It is mise's setting rather than the
/// `--pin` flag of `upgrade`, which a mise older than 2026.11 refuses.
pub(super) fn mise_upgrade_cmd(
    runtime: binds::Runtime,
    mise: &Path,
    bash: &Path,
    tokens: &[String],
) -> Vec<OsString> {
    let mise = mise_outside_project(mise);
    let script = format!(
        "set -e; {pin}printf '%s\\n' '{MISE_BEFORE_MARKER}'; {mise} ls --global --json; \
         MISE_PIN=1 {mise} upgrade {MISE_ROLL_FLAG} -- \"$@\"; {report}; printf '{{}}}}\\n'",
        pin = mise_pool_pin(runtime),
        report = mise_ls_report(&mise),
    );
    let mut cmd = vec![
        bash.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from(script),
        // `$0` — a label; the tokens are `$1..$n`.
        OsString::from("sbx-mise-upgrade"),
    ];
    cmd.extend(tokens.iter().map(OsString::from));
    cmd
}

/// The quoted mise path followed by [`MISE_OUTSIDE_PROJECT`], for an invocation that acts on the
/// app's own pool.
fn mise_outside_project(mise: &Path) -> String {
    format!(
        "{} {MISE_OUTSIDE_PROJECT}",
        shell_quote(&mise.to_string_lossy())
    )
}

/// The `export MISE_DATA_DIR=…; ` a script opens with so its mise reads the pool the launch
/// equipped: the app-global one for a global app, nothing for the runtimes whose ambient primary
/// already is that pool. The pools the cage reads beside it are left out, as the launch's equip
/// leaves them out: a version one of them holds is not one this pool has.
fn mise_pool_pin(runtime: binds::Runtime) -> String {
    match binds::app_equip_data_dir(runtime) {
        Some(data_dir) => format!(
            "export MISE_DATA_DIR={}; unset MISE_SHARED_INSTALL_DIRS; ",
            shell_quote(&data_dir)
        ),
        None => String::new(),
    }
}

/// The opening of the document [`mise_state_cmd`] and [`mise_upgrade_cmd`] print after
/// [`MISE_STATE_MARKER`]: `{"ls":` the home's global config with what it has installed
/// (`mise ls --global --json`), then `,"outdated":`, which each caller closes with its own value.
/// `mise` is the already-quoted path.
fn mise_ls_report(mise: &str) -> String {
    format!(
        "printf '%s\\n{{\"ls\":' '{MISE_STATE_MARKER}'; {mise} ls --global --json; \
         printf ',\"outdated\":'"
    )
}

/// The line [`mise_upgrade_cmd`] prints before the pool listing it takes ahead of the upgrade.
///
/// mise names a version move only when it installed something, and not always from where: a tool
/// declared by an alias (`node@lts`) moves from `(none)`, or, when the release the alias names is
/// installed already, without a line, as does no move at all. The listing before and the one after
/// are what tell these apart.
pub(super) const MISE_BEFORE_MARKER: &str = "@@sbx-mise-before@@";

/// The line [`mise_state_cmd`] prints before its JSON document, so the reader finds the document
/// whatever a wrap printed on stdout ahead of it.
pub(super) const MISE_STATE_MARKER: &str = "@@sbx-mise-state@@";

/// The command a dry run asks a group's home with: what that home's global mise config holds
/// (`mise ls --global --json`) and what `mise upgrade --bump` would move it to
/// (`mise outdated --bump --json <tokens>`, then the same without `--bump`), then the installed
/// version each token names (`mise where <token>`), printed as one JSON document
/// `{"ls": …, "outdated": …, "within": …, "held": […]}` after [`MISE_STATE_MARKER`].
///
/// Each question is needed. `outdated` lists only what is behind: a tool that is current and one
/// that was never installed are both absent from it, and only `ls` tells them apart. The roll keeps
/// a tool declared with a version (`node@24`, `node@lts`) within that version, where `--bump`
/// answers for the newest release of all, or for none: the answer without it is the one that
/// holds. That one compares with what is installed rather than with the pin, and so is silent when
/// the release the roll takes is in the pool already, which `held` then has: one entry per token in
/// order, the name of the directory it is installed in, or `null`. The name is one the cage chose,
/// so it is held to the characters of a plain version before it goes into the document.
///
/// Run through bash in every runtime, with the same `MISE_DATA_DIR` pin and the same
/// [`MISE_OUTSIDE_PROJECT`] [`mise_upgrade_cmd`] takes, so `ls` reads the installs the roll would
/// advance and `outdated` answers for the roll's own configuration. `set -e` makes a failing
/// mise the cage's exit status. The tokens ride `"$@"` positionally after a `--` and the two
/// interpolated values go through [`shell_quote`], for the reasons given there.
pub(super) fn mise_state_cmd(
    runtime: binds::Runtime,
    mise: &Path,
    bash: &Path,
    tokens: &[String],
) -> Vec<OsString> {
    let mise = mise_outside_project(mise);
    let script = format!(
        "set -e; {pin}{report}; {mise} outdated {MISE_ROLL_FLAG} --json -- \"$@\"; \
         printf ',\"within\":'; {mise} outdated --json -- \"$@\"; printf ',\"held\":['; sbx_c=\n\
         for sbx_t in \"$@\"; do sbx_v=\"$({mise} where -- \"$sbx_t\" 2>/dev/null)\" || sbx_v=\n\
         sbx_v=\"${{sbx_v##*/}}\"\n\
         case \"$sbx_v\" in ''|*[!0-9A-Za-z._+-]*) sbx_v=null;; *) sbx_v=\"\\\"$sbx_v\\\"\";; esac\n\
         printf '%s%s' \"$sbx_c\" \"$sbx_v\"; sbx_c=,\n\
         done; printf ']}}\\n'",
        pin = mise_pool_pin(runtime),
        report = mise_ls_report(&mise),
    );
    let mut cmd = vec![
        bash.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from(script),
        // `$0` — a label; the tokens are `$1..$n`.
        OsString::from("sbx-mise-state"),
    ];
    cmd.extend(tokens.iter().map(OsString::from));
    cmd
}

/// A list of mise tool tokens, rendered for the launching terminal.
///
/// The tokens [`declared_equip_tokens`] produces are a `[tools]` key and version copied verbatim
/// out of the project's `.mise.toml` — a file a hostile repo fully controls, and one whose tools
/// are named when it is withheld too. A quoted TOML key is an arbitrary string, so it can carry
/// `\r`, `\n` or a CSI sequence, and both of the launch messages that name these tools go straight
/// to the terminal that started sbx. Printed raw, a tool called `"x\u{1b}[2K\rsbx: trusted"` scrubs
/// the trust warnings sbx printed just above it and writes its own in their place, which is the one
/// thing the launching terminal is there to say. [`crate::sandbox::sanitize`] is applied per token
/// rather than once over the joined line so that a legitimately long list is not truncated to a
/// single value's cap.
///
/// Display only — the tokens actually handed to mise stay raw, since they ride `"$@"` positionally
/// (see [`wrap_mise_equip`]) and must reach it exactly as the project wrote them.
pub(super) fn mise_token_display<'a>(tokens: impl IntoIterator<Item = &'a String>) -> String {
    tokens
        .into_iter()
        .map(|t| crate::sandbox::sanitize(t))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `<token>@<version>` install specs for the project's non-`nix:` mise tools — the tools
/// the launcher auto-equips in-cage rather than host-provisioning. Empty when the project
/// declares no mise file, and when it is not approved as it stands: installing a tool has the
/// cage's mise read the file, which runs the code the file names before anything is fetched, so the
/// egress policy is no control over it. A launch says what it leaves out ([`withheld_mise`]).
pub(super) fn auto_equip_tokens(cfg: &crate::config::Resolved) -> Vec<String> {
    if cfg.withholds_project_mise() {
        return Vec::new();
    }
    declared_equip_tokens(cfg)
}

/// The warning for a project whose mise files are withheld for want of trust, naming the files,
/// their `[env]` when one sets variables ([`declares_env`]) and the tools they declare that
/// [`auto_equip_tokens`] would equip; `None` when they are honoured or there are none. It closes on the reason and its remedy (`crate::config::untrusted_reason`), the
/// close a trust drop is recognised by. The `nix:` tools have a line of their own
/// ([`crate::sandbox::nixhub::withheld`]).
pub(super) fn withheld_mise(cfg: &crate::config::Resolved) -> Option<String> {
    let mise = cfg
        .mise
        .as_ref()
        .filter(|mise| mise.state != crate::trust::TrustState::Trusted)?;
    let mut what = Vec::new();
    if declares_env(&mise.files) {
        what.push("its `[env]` is not mapped into the cage".to_string());
    }
    let tools = declared_equip_tokens(cfg);
    if !tools.is_empty() {
        what.push(format!(
            "its tools [{}] are not equipped",
            mise_token_display(&tools)
        ));
    }
    let what = match what.is_empty() {
        true => String::new(),
        false => format!("{}, and ", what.join(", ")),
    };
    Some(format!(
        "withholding mise file(s) `{}`: {what}the cage's own mise does not read the project's \
         files ({})",
        mise.name,
        crate::config::untrusted_reason(mise.state)
    ))
}

/// Whether one of the project's mise files sets environment variables: an `[env]`, or one of the
/// keys mise read for the same end before it (`env_file`, `dotenv`, `env_path`). A file that does
/// not parse is one whose variables are unknown, and counts as setting some; `.tool-versions` holds
/// tools alone.
fn declares_env(files: &[(String, Vec<u8>)]) -> bool {
    files
        .iter()
        .filter(|(name, _)| name != crate::trust::TOOL_VERSIONS_NAME)
        .any(|(_, bytes)| {
            let table = std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| toml::from_str::<toml::Table>(text).ok());
            table.is_none_or(|table| {
                ["env", "env_file", "dotenv", "env_path"]
                    .iter()
                    .any(|key| table.contains_key(*key))
            })
        })
}

/// The install specs of every non-`nix:` tool the project's mise files declare, whatever the
/// project's trust: what [`auto_equip_tokens`] equips and [`withheld_mise`] names. A pure re-parse
/// of the already-loaded files, independent of the host-side `nix:` path.
///
/// A tool the cage's `MISE_DISABLE_TOOLS` names is left out. mise honours that variable when it
/// reads a config, but a tool handed to `mise install` by name is installed regardless, so passing
/// it would undo the setting: a project that provides `rust` through its own rustup and disables
/// mise's would see every launch try, and fail, to fetch the toolchain it opted out of.
fn declared_equip_tokens(cfg: &crate::config::Resolved) -> Vec<String> {
    let disabled = disabled_mise_tools(&cfg.env);
    cfg.mise
        .as_ref()
        .map(|m| {
            crate::sandbox::nixhub::parse_nix_tools(&m.files)
                .non_nix
                .into_iter()
                .filter(|t| !disabled.contains(&crate::sandbox::packages::filed_as(&t.token)))
                .map(|t| format!("{}@{}", t.token, t.version))
                .collect()
        })
        .unwrap_or_default()
}

/// The tools the cage's `MISE_DISABLE_TOOLS` names: the last value `env` sets for it, split on the
/// commas mise reads it with. Empty when it is unset.
fn disabled_mise_tools(env: &[(String, String)]) -> Vec<&str> {
    env.iter()
        .rev()
        .find(|(key, _)| key == "MISE_DISABLE_TOOLS")
        .map(|(_, value)| {
            value
                .split(',')
                .map(str::trim)
                .filter(|tool| !tool.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Wrap `cmd` so the cage equips a set of mise tools before running it: a static bash that runs
/// mise on the tokens as `verb` says (its stdout redirected to stderr so a piped command's stdout
/// stays clean) and then `exec`s the real command — which therefore stays the cage's main process,
/// leaving an interactive `sbx run`'s pty job control unchanged. [`EquipVerb::PinGlobally`] runs
/// `mise use -g --pin <tokens>`, each at the version it is pinned to when it has one;
/// [`EquipVerb::InstallMissing`] asks `mise where` about each token
/// and runs `mise install` on those it does not resolve, and runs no install at all when it
/// resolves every one, since mise reads an empty list as "the whole config"; the copies of another
/// cage that do not run here are installed again, and a `mise reshim`
/// follows either way, for the reasons [`EquipVerb::InstallMissing`] gives. The verb is an
/// sbx-chosen literal interpolated **unquoted**, because `use -g` has to reach mise as two words;
/// the tokens and the command ride `"$@"` positionally, and the mise path goes through
/// [`shell_quote`], so a token from an untrusted config can never inject shell. The tokens follow a
/// `--`, so none of them can read as an option to mise either: the project's lane takes its tokens
/// from the project's own `.mise.toml`, which no declaration check has seen. Best-effort: a
/// failed equip does not abort the command (the missing tool surfaces when it is used), matching
/// the self-equip posture rather than the host `nix:` hard-fail guarantee. A `where` that fails
/// for any reason counts its token as missing, so the doubt costs an install attempt, never a
/// tool left out.
///
/// `outside_project` runs every mise invocation of the script with [`MISE_OUTSIDE_PROJECT`]: the
/// app's lane sets it, so the project's own mise file shapes neither the equip nor the repair,
/// and the project's lane, which equips exactly that file, does not. The exec'd command keeps the
/// cage's working directory either way.
///
/// `mise_data_dir`, when `Some`, pins **only the equip step's** `MISE_DATA_DIR` (the exec'd command
/// keeps the cage's ambient value). This is how a global app's Lane-1 `mise use -g` installs an app
/// package into the app-global home pool while the ambient primary is the per-project pool. The
/// step then reads that pool alone, `MISE_SHARED_INSTALL_DIRS` emptied: the app's packages follow
/// its home into every project, and mise would count one as installed for finding it in a pool only
/// this project's cages read. The
/// value is an sbx-owned fixed cage path ([`binds::mise_app_global_data_dir`]) and it is quoted
/// through [`shell_quote`] rather than wrapped in a pair of literal quotes, so the assignment holds
/// whatever the path turns out to contain instead of holding because of what it contains today.
///
/// A `pipx:` token is also **repaired** before the equip, when its install no longer runs. mise's
/// pipx backend builds a virtualenv whose `bin/python` links to the absolute store path of the
/// interpreter it was built on. When the home's nixpkgs pin moves, that interpreter leaves the cage
/// and the link dangles, while mise still counts the version as installed: the equip does nothing,
/// a roll with no newer upstream release does nothing, and the app no longer starts. So each
/// installed version whose `bin/python` link dangles is reinstalled with `mise install --force` at
/// the same version, in the same data dir the equip uses, with a notice naming the tool. Only the
/// tokens handed in here are repaired: an install directory is examined when its name reduces to
/// the [`mise_key`](crate::sandbox::inspect::mise_key) of a handed token's tool, without its
/// `[options]` or version ([`crate::sandbox::packages::mise_tool_key`]), since mise names the
/// directory after the tool alone, splitting and lowercasing a word in capitals, and the name
/// cannot be spelled from the token. The reinstall keeps the options the token declares
/// ([`crate::sandbox::packages::without_version`]). The version alias links mise keeps beside the
/// real directories are skipped, and the check is bash tests and globs only, so a launch where
/// nothing is broken runs no extra process.
///
/// Every variable the script sets is named `sbx_…`: a name the cage's environment carries is
/// exported already, so the command the script `exec`s would receive the script's value of it.
///
/// The version is the one value the cage chooses: it is the name of a directory in the cage's
/// writable pool, and it reaches both mise's version spec and the launching terminal, where mise
/// prints it. So a directory whose name is anything but a plain version (digits, letters, `.`, `_`,
/// `+`, `-`) is left alone: no escape sequence reaches the terminal that way, and no `ref:` or
/// `path:` form reaches mise.
pub(super) fn wrap_mise_equip(
    mise: &Path,
    bash: &Path,
    verb: EquipVerb,
    tokens: &[String],
    mise_data_dir: Option<&str>,
    outside_project: bool,
    cmd: Vec<OsString>,
) -> Vec<OsString> {
    let n = tokens.len();
    let data_dir_prefix = match mise_data_dir {
        Some(dir) => format!(
            "MISE_DATA_DIR={} MISE_SHARED_INSTALL_DIRS= ",
            shell_quote(dir)
        ),
        None => String::new(),
    };
    let mise = match outside_project {
        true => mise_outside_project(mise),
        false => shell_quote(&mise.to_string_lossy()),
    };
    // `(locator, key, display name)` per `pipx:` token, all three riding `"$@"`. The locator is the
    // token without its version, its options kept. The key is the `mise_key` of its tool, options
    // and version off, which the directory mise installs it under reduces to as well: mise names
    // that directory after the tool alone and splits and lowercases a word in capitals, so its name
    // cannot be derived from the token. The display name is the tool alone, since the notice
    // reaches the launching terminal and an option's value may carry a credential.
    let repairs: Vec<[String; 3]> = tokens
        .iter()
        .filter_map(|token| {
            let tool = crate::sandbox::packages::mise_tool_key(token);
            tool.starts_with("pipx:").then(|| {
                let locator = crate::sandbox::packages::without_version(token);
                [
                    locator.clone(),
                    crate::sandbox::inspect::mise_key(&tool),
                    crate::sandbox::sanitize(&tool),
                ]
            })
        })
        .collect();
    let m = repairs.len();
    let repair = if m == 0 {
        String::new()
    } else {
        let data_dir = match mise_data_dir {
            Some(dir) => shell_quote(dir),
            None => "\"${MISE_DATA_DIR:-$HOME/.local/share/mise}\"".to_string(),
        };
        format!(
            "sbx_d={data_dir}\n\
             sbx_a=$(({n} + 1)); sbx_k={m}\n\
             while [ \"$sbx_k\" -gt 0 ]; do\n\
             sbx_loc=\"${{!sbx_a}}\"; sbx_b=$((sbx_a + 1)); sbx_key=\"${{!sbx_b}}\"; sbx_c=$((sbx_a + 2)); sbx_shown=\"${{!sbx_c}}\"\n\
             for sbx_t in \"$sbx_d\"/installs/*; do\n\
             sbx_n=\"${{sbx_t##*/}}\"; sbx_n=\"${{sbx_n//[!0-9A-Za-z]/}}\"; [ \"${{sbx_n,,}}\" = \"$sbx_key\" ] || continue\n\
             for sbx_v in \"$sbx_t\"/*; do\n\
             [ -d \"$sbx_v\" ] && [ ! -L \"$sbx_v\" ] || continue\n\
             case \"${{sbx_v##*/}}\" in ''|*[!0-9A-Za-z._+-]*) continue;; esac\n\
             for sbx_py in \"$sbx_v\"/*/bin/python; do\n\
             if [ -L \"$sbx_py\" ] && [ ! -e \"$sbx_py\" ]; then\n\
             echo \"sbx: $sbx_shown: the Python its environment was built on is no longer in the cage; reinstalling it\" 1>&2\n\
             {data_dir_prefix}{mise} install --force \"$sbx_loc@${{sbx_v##*/}}\" 1>&2\n\
             break\n\
             fi\n\
             done\n\
             done\n\
             done\n\
             sbx_a=$((sbx_a + 3)); sbx_k=$((sbx_k - 1))\n\
             done\n"
        )
    };
    // The spec each token is asked for under, at the version it is pinned to or at the one a copy
    // of another cage has.
    let locators: Vec<String> = tokens
        .iter()
        .map(|token| crate::sandbox::packages::without_version(token))
        .collect();
    let before_locators = n + 3 * m;
    let equip = match verb {
        EquipVerb::PinGlobally => {
            // The version is one the cage chose, hence the plain form asked of it, as the repair
            // above asks it.
            format!(
                "sbx_use=(\"${{@:1:{n}}}\"); sbx_was=()\n\
                 [ -f {EQUIPPED_TOKENS} ] && mapfile -t sbx_was < {EQUIPPED_TOKENS}\n\
                 for ((sbx_k = 1; sbx_k <= {n}; sbx_k++)); do\n\
                 sbx_b=$(({before_locators} + sbx_k)); sbx_loc=\"${{!sbx_b}}\"\n\
                 for sbx_t in \"${{sbx_was[@]}}\"; do [ \"$sbx_t\" = \"${{!sbx_k}}\" ] || continue\n\
                 {mise} where -- \"$sbx_loc\" > /dev/null 2>&1 || break\n\
                 sbx_v=\"$({mise} current -- \"$sbx_loc\" 2>/dev/null)\"\n\
                 case \"$sbx_v\" in ''|*[!0-9A-Za-z._+-]*) ;; *) sbx_use[sbx_k - 1]=\"$sbx_loc@$sbx_v\";; esac\n\
                 break\n\
                 done\n\
                 done\n\
                 if {mise} {MISE_EQUIP_VERB} -- \"${{sbx_use[@]}}\" 1>&2; then\n\
                 [ \"${{sbx_was[*]}}\" = \"${{*:1:{n}}}\" ] || {{ printf '%s\\n' \"${{@:1:{n}}}\" > {EQUIPPED_TOKENS}; }} 2>/dev/null\n\
                 fi",
                mise = format_args!("{data_dir_prefix}{mise}"),
            )
        }
        EquipVerb::InstallMissing {
            suggest_project_pool,
            env_bin,
        } => {
            let hint = match suggest_project_pool {
                true => format!(" || echo {} 1>&2", shell_quote(PROJECT_POOL_HINT)),
                false => String::new(),
            };
            // `mise bin-paths` names the directories a tool's commands are in; for a tool it names
            // none for, the copy is left alone. A command is taken not to run when it is a link to
            // nothing, or a script whose interpreter is not there.
            // The version is a name the other cage chose: one that is not a plain version is left
            // alone, as the repair above leaves it.
            format!(
                "sbx_d=\"${{MISE_DATA_DIR:-$HOME/.local/share/mise}}\"; sbx_missing=(); sbx_own=()\n\
                 for ((sbx_k = 1; sbx_k <= {n}; sbx_k++)); do\n\
                 sbx_t=\"${{!sbx_k}}\"\n\
                 sbx_p=\"$({mise} where -- \"$sbx_t\" 2>/dev/null)\" || {{ sbx_missing+=(\"$sbx_t\"); continue; }}\n\
                 case \"$sbx_p\" in ''|\"$sbx_d\"/*) continue;; esac\n\
                 case \"${{sbx_p##*/}}\" in ''|*[!0-9A-Za-z._+-]*) continue;; esac\n\
                 sbx_n=; mapfile -t sbx_l <<< \"$({mise} bin-paths -- \"$sbx_t\" 2>/dev/null)\"\n\
                 for sbx_b in \"${{sbx_l[@]}}\"; do [ -n \"$sbx_b\" ] || continue; for sbx_f in \"$sbx_b\"/*; do\n\
                 if [ -L \"$sbx_f\" ] && [ ! -e \"$sbx_f\" ]; then sbx_n=1; break 2; fi\n\
                 [ -f \"$sbx_f\" ] && [ -x \"$sbx_f\" ] && [ -r \"$sbx_f\" ] || continue\n\
                 sbx_v=; read -r -N 2 sbx_v < \"$sbx_f\"; [ \"$sbx_v\" = '#!' ] || continue\n\
                 read -r -n 4096 sbx_v sbx_c _ < \"$sbx_f\"; sbx_v=\"${{sbx_v#??}}\"; sbx_v=\"${{sbx_v:-$sbx_c}}\"\n\
                 case \"$sbx_v\" in /*) [ -e \"$sbx_v\" ] || {{ sbx_n=1; break 2; }};; esac\n\
                 done; done\n\
                 [ -z \"$sbx_n\" ] || {{ sbx_b=$(({before_locators} + sbx_k)); sbx_own+=(\"${{!sbx_b}}@${{sbx_p##*/}}\"); }}\n\
                 done\n\
                 if [ \"${{#sbx_missing[@]}}\" -gt 0 ]; then \
                 {mise} install -- \"${{sbx_missing[@]}}\" 1>&2{hint}; fi\n\
                 if [ \"${{#sbx_own[@]}}\" -gt 0 ]; then echo {note} 1>&2; \
                 {mise} install --force -- \"${{sbx_own[@]}}\" 1>&2; fi\n\
                 {links}{mise} reshim 1>&2",
                mise = format_args!("{data_dir_prefix}{mise}"),
                note = shell_quote(OWN_COPY_NOTE),
                links = relative_pool_links(env_bin),
            )
        }
    };
    let script = format!(
        "{repair}{equip}; shift {shifted}; {exec}",
        shifted = before_locators + n,
        exec = crate::sandbox::binds::EXEC_COMMAND,
    );
    let mut out = vec![
        bash.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from(script),
        // `$0` — a label; the tokens are `$1..$n`, then one `(locator, key, display name)`
        // triple per repaired `pipx:` token, then the locators, one per token; the command is what
        // remains after `shift`.
        OsString::from("sbx-mise-equip"),
    ];
    out.extend(tokens.iter().map(OsString::from));
    out.extend(repairs.into_iter().flatten().map(OsString::from));
    out.extend(locators.into_iter().map(OsString::from));
    out.extend(cmd);
    out
}

/// Where the cage registers what a collection of its project's store keeps.
pub(super) const FLAKE_GCROOTS: &str = "/nix/var/nix/gcroots";

/// Wrap `cmd` so the cage builds a set of flake packages before running it: a static bash
/// that, for each `(ref, target, good, key)` quadruple, runs `nix build <ref> --no-write-lock-file
/// --out-link <target>` unless the target is already realised, points the `good` out-link, the one
/// `PATH` resolves through, at the build, registers a host-resolvable gc root for it,
/// then `exec`s the real command (which stays the cage's main process, leaving an interactive `sbx run`'s pty
/// job control unchanged). Only the absolute `nix` path, the coreutils paths, the out-link parent
/// directory, the gc-root directory, and the integer count of quadruples are interpolated into the
/// script, each path through [`shell_quote`] — the refs, out-links, and keys ride `"$@"`
/// positionally, so a value from config can never inject shell. The short-circuit
/// `[ -e "$target/bin" ]` dereferences the out-link symlink into the cage's `/nix` (the per-project
/// store): a path already present skips the build (a warm no-op that also works offline), while a
/// dangling cross-project out-link (the `home_scope = "global"` residual) rebuilds.
///
/// The gc root is the same pattern mise's plugin uses for its installs: a symlink under `gcroots`
/// ([`FLAKE_GCROOTS`] in a launch) whose target is the build's `/nix/store/<hash>` path — host-resolvable
/// (the relocated store reads it both in-cage and host-side), unlike the in-cage `--out-link`
/// indirect root nix also creates, whose `/home/sandbox/…` target dangles host-side. Keyed by the
/// **package name** and overwritten (`ln -sfn`) every launch: a roll re-points the one root to the
/// new build, dropping the old store path, so a host-side `sbx gc` keeps the current build and
/// collects the rolled-away one with no per-home enumeration. Written unconditionally (warm or
/// fresh) so an older store missing the root self-heals.
///
/// A build that fails falls back to the last good one, and is not attempted again until its target
/// changes: a `<target>.failed` marker says so. With no good build the command does not run, and
/// the marker is neither written nor heeded, so the next launch tries again: the failure may have
/// been a host the allowlist lacked, or no network, and nothing is saved by not trying. `mkdir`/`ln`/`readlink`/`touch`/`rm`
/// are invoked by absolute store path like `nix` itself, not by name: this preamble is the cage's
/// first process and runs before the `[proc]` shim installs its filter, while the cage's PATH leads
/// through directories the cage can write (its own store, its mise shims) — a bare name there would
/// let in-cage code choose what runs unfiltered. `plumbing_pins` pins the coreutils store root
/// read-only, which is what makes the absolute path worth more than the name.
pub(super) fn wrap_flake_equip(
    nix: &Path,
    bash: &Path,
    env_bin: &Path,
    flake_dir: &Path,
    gcroots: &Path,
    quads: &[(String, PathBuf, PathBuf, String)],
    cmd: Vec<OsString>,
) -> Vec<OsString> {
    let n = quads.len();
    let mkdir = env_bin.with_file_name("mkdir");
    let touch = env_bin.with_file_name("touch");
    let rm = env_bin.with_file_name("rm");
    let readlink = env_bin.with_file_name("readlink");
    let ln = env_bin.with_file_name("ln");
    // Per package (`$1` ref, `$2` build target, `$3` good out-link, `$4` key): build the target if
    // it is neither warm nor already known-failed (a `<target>.failed` marker, so a broken pin that
    // has a good build to run on is tried once per build target, not on every launch, and an edited
    // flake — a new content-keyed target — is attempted afresh). On success the good out-link (what PATH resolves
    // through) is promoted to the
    // fresh build and any marker cleared; on failure it is left at the last good build so the app
    // still runs, with a loud notice. Only the target/good pair is marked (never a package whose
    // target *is* its good — it has no second key to clear the marker, so it retries as before).
    // The hard-fail (exit 1) is reserved for the case where no prior good build exists at all.
    let script = format!(
        "{mkdir} -p {dir}\n\
         sbx_n={n}\n\
         while [ \"$sbx_n\" -gt 0 ]; do\n\
         sbx_ref=\"$1\"; sbx_target=\"$2\"; sbx_good=\"$3\"; sbx_key=\"$4\"\n\
         if [ ! -e \"$sbx_target/bin\" ] && {{ [ ! -e \"$sbx_target.failed\" ] || [ ! -e \"$sbx_good/bin\" ]; }}; then\n\
         {nix} build \"$sbx_ref\" --no-write-lock-file --out-link \"$sbx_target\" 1>&2\n\
         [ -e \"$sbx_target/bin\" ] || [ \"$sbx_target\" = \"$sbx_good\" ] || [ ! -e \"$sbx_good/bin\" ] || {touch} \"$sbx_target.failed\"\n\
         fi\n\
         if [ -e \"$sbx_target/bin\" ]; then\n\
         {rm} -f \"$sbx_target.failed\"\n\
         sbx_sp=$({readlink} -f \"$sbx_target\")\n\
         [ \"$sbx_target\" != \"$sbx_good\" ] && {ln} -sfn \"$sbx_sp\" \"$sbx_good\"\n\
         elif [ -e \"$sbx_good/bin\" ]; then\n\
         sbx_sp=$({readlink} -f \"$sbx_good\")\n\
         echo \"sbx: flake '$sbx_key': build failed — falling back to the last good build; a new revision (or, for an inline flake, an edit) triggers a fresh build, and so does removing $sbx_target.failed in the cage\" 1>&2\n\
         else\n\
         echo \"sbx: flake '$sbx_key': the build failed and there is no prior build to fall back to; the next launch tries again\" 1>&2\n\
         exit 1\n\
         fi\n\
         [ -n \"$sbx_sp\" ] && {mkdir} -p {roots} \
         && {ln} -sfn \"$sbx_sp\" {roots}/sbx-flake-\"$sbx_key\"\n\
         shift 4\n\
         sbx_n=$((sbx_n - 1))\n\
         done\n\
         {exec}",
        dir = shell_quote(&flake_dir.to_string_lossy()),
        roots = shell_quote(&gcroots.to_string_lossy()),
        exec = crate::sandbox::binds::EXEC_COMMAND,
        nix = shell_quote(&nix.to_string_lossy()),
        mkdir = shell_quote(&mkdir.to_string_lossy()),
        touch = shell_quote(&touch.to_string_lossy()),
        rm = shell_quote(&rm.to_string_lossy()),
        readlink = shell_quote(&readlink.to_string_lossy()),
        ln = shell_quote(&ln.to_string_lossy()),
    );
    let mut out = vec![
        bash.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from(script),
        // `$0` — a label; the quads are `$1..$4n`, the command is what remains after the shifts.
        OsString::from("sbx-flake-equip"),
    ];
    for (reference, target, good, key) in quads {
        out.push(OsString::from(reference));
        out.push(target.as_os_str().to_os_string());
        out.push(good.as_os_str().to_os_string());
        out.push(OsString::from(key));
    }
    out.extend(cmd);
    out
}

#[cfg(test)]
mod tests;

//! The worked examples of the guide and of the site's front page, read by the engine a launch reads a
//! configuration with.
//!
//! An example is the part of a page a reader copies, and one that parses may still do nothing, or
//! refuse what the page says it opens. Each is given to `sbx config check --strict` as the file it is
//! written for, on a machine that has the shipped bundles and groups and no plugin.

use super::{guide, guide_pages, toml_blocks};
use crate::allowlist::Decision;
use crate::config::NetworkPolicy;
use crate::testutil::{EnvLock, EnvVar, TmpDir, env_lock};
use std::path::{Path, PathBuf};

/// The configuration an example is read in: one project, and a global config directory of its own.
struct Machine {
    config: PathBuf,
    project: TmpDir,
    _dirs: [TmpDir; 3],
    _env: [EnvVar; 3],
    _lock: EnvLock,
}

/// The file an example is written for, and the example as that file, with what the rest of the
/// configuration needs to read it.
struct Placed {
    file: &'static str,
    text: String,
    project: &'static str,
}

impl Machine {
    fn new() -> Self {
        let lock = env_lock();
        let dirs = [TmpDir::new(), TmpDir::new(), TmpDir::new()];
        let keys = ["XDG_CONFIG_HOME", "SBX_DATA_DIR", "XDG_STATE_HOME"];
        let env = std::array::from_fn(|i| EnvVar::set(keys[i], dirs[i].path()));
        let config = dirs[0].path().join("sbx");
        std::fs::create_dir_all(config.join("apps")).unwrap();
        for (from, to) in [("bundle", "bundles"), ("net-groups", "net-groups")] {
            let to = config.join(to);
            std::fs::create_dir_all(&to).unwrap();
            let shipped = format!("examples/{from}");
            for file in crate::config::catalogue_tests::shipped_files(&shipped) {
                std::fs::copy(&file, to.join(file.file_name().unwrap())).unwrap();
            }
        }
        Self {
            config,
            project: TmpDir::new(),
            _dirs: dirs,
            _env: env,
            _lock: lock,
        }
    }

    /// What `read` answers of the project while `example` is where it belongs.
    fn with<T>(&self, example: &Placed, read: impl FnOnce(&Path) -> T) -> T {
        let own = self.project.path().join(PROJECT);
        std::fs::write(&own, example.project).unwrap();
        let file = match example.file {
            PROJECT => own,
            global => self.config.join(global),
        };
        std::fs::write(&file, &example.text).unwrap();
        let read = read(self.project.path());
        std::fs::remove_file(&file).unwrap();
        read
    }

    /// What `sbx config check --strict` says of `example`. One written for the project's file that
    /// is as it should be in the global config has nothing said of it: some tables are read there
    /// alone.
    fn findings(&self, example: &Placed) -> Vec<String> {
        let said = self.with(example, crate::cli::config::checked);
        if said.is_empty() || example.file != PROJECT {
            return said;
        }
        let global = Placed {
            file: "sbx.toml",
            text: example.text.clone(),
            project: "",
        };
        match self.with(&global, crate::cli::config::checked).is_empty() {
            true => Vec::new(),
            false => said,
        }
    }
}

/// The project's own file, where an example goes unless it is written for another.
const PROJECT: &str = ".sbx.toml";

/// `example` as the file it is written for, told by the keys it has at its root and by the comment
/// that names it. None for the files sbx does not read as a configuration of its own: a plugin's
/// manifest and a `mise.toml`.
fn placed(example: &str) -> Option<Placed> {
    let doc = example.parse::<toml::Table>().ok()?;
    let has = |keys: &[&str]| keys.iter().any(|key| doc.contains_key(*key));
    let named = example.lines().next().filter(|line| line.starts_with('#'));
    let of_a_bundle = named.is_some_and(|line| line.contains("bundles/"));
    let manifest = doc
        .get("broker")
        .is_some_and(|b| b.get("framing").is_some());
    if manifest || has(&["exec", "sandbox", "tools"]) {
        return None;
    }
    let (file, text, project) = if of_a_bundle || has(&["provision"]) {
        let user =
            "[app.reader]\ncmd = \"x\"\nuse = [\"example\"]\nnetwork = { mode = \"deny\" }\n";
        ("bundles/example.toml", example.to_string(), user)
    } else if has(&["entries"]) {
        let user = "[network]\nmode = \"deny\"\nallow = [\"@example\"]\n";
        ("net-groups/example.toml", example.to_string(), user)
    } else if has(&["params"]) {
        // The table it is a part of is the one its own sub-tables name, where it has a command.
        let tasks = doc.get("task").and_then(|task| task.as_table());
        let name = tasks.and_then(|tasks| tasks.keys().next());
        let table = match name.filter(|_| has(&["cmd"])) {
            Some(name) => format!("[task.{name}]\n"),
            None => "[task.example]\ncmd = [\"x\", \"{sql}\"]\n".to_string(),
        };
        (PROJECT, table + example, "")
    } else if has(&["cmd", "use"]) {
        ("apps/example.toml", example.to_string(), "")
    } else if has(&["allow", "deny", "shared_credential"]) {
        (
            PROJECT,
            format!("[network]\nmode = \"deny\"\n{example}"),
            "",
        )
    } else if has(&["enable", "ready"]) {
        (
            PROJECT,
            format!("[service.example]\ncmd = \"x\"\n{example}"),
            "",
        )
    } else {
        (PROJECT, example.to_string(), "")
    };
    Some(Placed {
        file,
        text,
        project,
    })
}

/// Every TOML example a reader is shown, under the page that shows it.
fn examples() -> Vec<(String, String)> {
    let mut examples = Vec::new();
    for (path, page) in guide_pages() {
        let page_name = path.strip_prefix(guide()).unwrap().display().to_string();
        let blocks = toml_blocks(&page).into_iter();
        examples.extend(blocks.map(|block| (page_name.clone(), block)));
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let front = std::fs::read_to_string(root.join(FRONT_PAGE)).unwrap();
    let samples = front_page_samples(&front);
    assert!(samples.len() >= 4, "the front page shows {}", samples.len());
    examples.extend(
        samples
            .into_iter()
            .map(|text| (FRONT_PAGE.to_string(), text)),
    );
    examples
}

const FRONT_PAGE: &str = "docs-site/src/pages/index.tsx";

/// The constants of the front page that hold a sample of a configuration.
fn front_page_samples(source: &str) -> Vec<String> {
    let declared = regex::Regex::new(r"(?m)^const [A-Z_]+ = `([^`]*)`;$").unwrap();
    let texts = declared.captures_iter(source).map(|c| c[1].to_string());
    texts
        .filter(|text| text.parse::<toml::Table>().is_ok())
        .collect()
}

/// What the check says of an example that is as it should be: the page, the words of the finding, and
/// why the reader does not meet it, or is meant to.
const EXPECTED: &[(&str, &str, &str)] = &[
    ("cli/plugins.md", "resolver scheme `pass://`", PLUGIN),
    ("cli/secret.md", "set `cmd`", PART),
    (
        "configuration/binds.md",
        "No such file or directory",
        "the reader's own directories",
    ),
    (
        "configuration/broker.md",
        "in the global config, so nothing binds",
        "the project's half of a broker",
    ),
    (
        "configuration/bundles.md",
        "uses bundle `a`",
        "a name that stands for any bundle",
    ),
    (
        "configuration/bundles.md",
        "uses bundle `b`",
        "a name that stands for any bundle",
    ),
    (
        "configuration/network.md",
        "undefined group `@ci-hosts`",
        GROUP,
    ),
    (
        "configuration/secret.md",
        "resolver scheme `vault://`",
        PLUGIN,
    ),
    (
        "configuration/secret.md",
        "`aws-sigv4`, which is not an installed",
        PLUGIN,
    ),
    (
        "configuration/secret.md",
        "no installed resolver plugin claims `vault-demo://`",
        PLUGIN,
    ),
    (
        "configuration/secret.md",
        "unknown resolver `vault-demo`",
        PLUGIN,
    ),
    (
        "configuration/task.md",
        "overrides an earlier declaration",
        "what the example shows",
    ),
    ("networking/groups.md", "undefined group `@", GROUP),
    ("networking/rules.md", "undefined group `@ci-hosts`", GROUP),
    (
        "plugins/configuring.md",
        "no secret uses a plugin by that name",
        PART,
    ),
    (
        "plugins/signer.md",
        "`aws-sigv4`, which is not an installed",
        PLUGIN,
    ),
    ("plugins/signer.md", "resolver scheme `pass://`", PLUGIN),
    ("secrets/oauth.md", "resolver scheme `pass://`", PLUGIN),
    ("secrets/oauth.md", "resolver scheme `openai://`", PLUGIN),
    (
        "secrets/resolvers.md",
        "no installed resolver plugin claims `vault-demo://`",
        PLUGIN,
    ),
    (
        "secrets/resolvers.md",
        "unknown resolver `vault-demo`",
        PLUGIN,
    ),
    (
        "secrets/resolvers.md",
        "`[secret.defaults.sops] file` is unset",
        "set by an example above it",
    ),
    ("tasks/credentials.md", "set `cmd`", PART),
    (
        "tasks/execution.md",
        "`spawn` lists `bash`",
        "what the page warns of",
    ),
    ("tasks/parameters.md", "set `cmd`", PART),
];

const PLUGIN: &str = "a plugin the page has the reader install";
const PART: &str = "the part of a declaration the page is about";
const GROUP: &str = "a group the reader writes";

/// Every example a reader may copy is one the check has nothing to say of, but for what
/// [`EXPECTED`] names.
#[test]
fn the_check_has_nothing_to_say_of_an_example() {
    let machine = Machine::new();
    let mistake = placed("netwrok = \"deny\"\n").unwrap();
    assert_eq!(machine.findings(&mistake).len(), 1);

    let mut offenders = Vec::new();
    let mut met = vec![false; EXPECTED.len()];
    let mut read = 0;
    for (page, text) in examples() {
        let Some(example) = placed(&text) else {
            continue;
        };
        read += 1;
        for said in machine.findings(&example) {
            let expects = |(on, words, _): &(&str, &str, &str)| *on == page && said.contains(words);
            match EXPECTED.iter().position(expects) {
                Some(at) => met[at] = true,
                None => offenders.push(format!("{page}: {said}")),
            }
        }
    }
    assert!(read > 250, "the scan read {read} example(s)");
    assert!(
        offenders.is_empty(),
        "`sbx config check --strict` finds something in these worked examples: {offenders:#?}"
    );
    // The directories of the first may exist on the machine that runs this.
    let unmet = EXPECTED
        .iter()
        .zip(met)
        .filter(|(e, met)| !met && !e.1.contains("No such file"));
    let unmet: Vec<_> = unmet.map(|(expected, _)| expected).collect();
    assert!(
        unmet.is_empty(),
        "no example says this any more: {unmet:#?}"
    );
}

/// An app an example gives a key reaches the API the key is for: at the host the provider's recipe
/// names, and with the verb a model is asked by, which a bare host of an app does not open.
#[test]
fn an_example_app_reaches_the_api_it_holds_a_key_of() {
    let machine = Machine::new();
    let known: Vec<String> = guide_pages()
        .iter()
        .filter(|(path, _)| path.starts_with(guide().join("secrets/providers")))
        .flat_map(|(_, page)| toml_blocks(page))
        .filter_map(|block| block.parse::<toml::Table>().ok())
        .filter_map(|doc| {
            Some(
                doc.get("secret")?
                    .as_table()?
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .map(|to| to.split('/').next().unwrap().to_string())
        .collect();

    let mut read = 0;
    let mut offenders = Vec::new();
    for (page, text) in examples() {
        let Some(example) = placed(&text).filter(|example| example.text.contains("secret")) else {
            continue;
        };
        let resolved = machine.with(&example, |cwd| crate::config::load_approved(cwd).0);
        let (baseline, apps, _) = resolved.taken_apart();
        for (name, app) in apps {
            let mut launched = baseline.clone();
            launched.merge_app(app);
            let NetworkPolicy::Allowlist(policy) = &launched.network else {
                continue;
            };
            for secret in &launched.secrets {
                let host = secret.to.concrete_host().unwrap();
                read += 1;
                let asked = policy.explain(host, 443, "/", "POST");
                if !known.iter().any(|known| known == host) {
                    offenders.push(format!("{page}: {name}: no recipe names `{host}`"));
                } else if !matches!(asked, Decision::AllowedBy(_)) {
                    offenders.push(format!("{page}: {name}: a POST to `{host}` is {asked:?}"));
                }
            }
        }
    }
    assert!(read >= 5, "the scan read {read} credential(s) of an app");
    assert!(offenders.is_empty(), "{offenders:#?}");
}

/// The examples of one provider's recipe go in one file without a word from the check.
#[test]
fn the_examples_of_a_recipe_go_together() {
    let machine = Machine::new();
    let mut read = 0;
    let mut offenders = Vec::new();
    for (path, page) in guide_pages() {
        if !path.starts_with(guide().join("secrets/providers")) {
            continue;
        }
        let whole = toml_blocks(&page).join("\n");
        let Some(example) = placed(&whole) else {
            offenders.push(format!("{}: they do not make one file", path.display()));
            continue;
        };
        read += 1;
        let said = machine.findings(&example).into_iter();
        offenders.extend(said.map(|said| format!("{}: {said}", path.display())));
    }
    assert!(read > 30, "the scan read {read} recipe(s)");
    assert!(offenders.is_empty(), "{offenders:#?}");
}

//! The volume sbx can keep its data in: the verbs of `sbx storage`, run for the person ([`Runs`]),
//! and whether the data is still where this console found it.
//!
//! A console answers from the data directory it found when it started, which a process works out
//! once. A command it runs works it out again. Once the data is somewhere else, whether that was
//! asked from the page or from a terminal, the two would speak of different places: from then on the
//! calls that read the data, or have a command read it, are refused with the reason ([`Kept::moved`]).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};

use super::api::{Answer, project_dir, shown};
use super::http::Response;
use super::live;
use super::runs::{Asked, Kind, Runs, as_typed};
use super::terminal::Terminals;
use crate::cli::storage::{Ask, holds_data, storage_args};
use crate::storage::{self, State};
use crate::{diag, store};

/// Where sbx kept its data when this console started.
pub(super) struct Kept {
    /// The plain data directory, which holds the record of the volume that is followed. There is
    /// none when `SBX_DATA_DIR` names where the data is, and no volume is looked for then.
    base: Option<PathBuf>,
    /// The file of the volume that was followed.
    image: Option<PathBuf>,
    /// How the state of a volume is read.
    look: fn(&Path) -> io::Result<State>,
    /// What this machine lacks to mount one.
    lacks: fn() -> Option<String>,
}

/// Where the data is, once it is not where the console reads it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Moved {
    /// In another place, which another console would read.
    Elsewhere,
    /// Where it should be, though this console found no data directory when it started.
    Unfound,
    /// In a volume that is not mounted, and that the next command would mount.
    Detached,
    /// In a place that cannot be told.
    Unknown(String),
}

impl fmt::Display for Moved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Moved::Elsewhere => f.write_str(
                "sbx does not keep its data where this console reads it any more. Stop the console \
                 with Ctrl-C where it runs, then run `sbx web` again.",
            ),
            Moved::Unfound => f.write_str(
                "sbx found no data directory when this console started. Stop the console with \
                 Ctrl-C where it runs, then run `sbx web` again. If it says so once more, \
                 `sbx doctor` tells why.",
            ),
            Moved::Detached => {
                f.write_str("sbx keeps its data in a volume, which is not mounted now.")
            }
            Moved::Unknown(why) => write!(f, "Where sbx keeps its data cannot be told: {why}"),
        }
    }
}

impl Moved {
    /// What the page is told of it.
    pub(super) fn told(&self) -> Json {
        let how = match self {
            Moved::Elsewhere | Moved::Unfound => "elsewhere",
            Moved::Detached => "detached",
            Moved::Unknown(_) => "unknown",
        };
        json!({ "how": how, "why": diag::visible(&self.to_string()) })
    }

    pub(super) fn refusal(&self) -> Response {
        Response::refusal(409, &diag::visible(&self.to_string()))
    }
}

impl Kept {
    /// Where the environment of this process says it is.
    pub(super) fn here() -> Self {
        let plain = || store::Layout::default_data_dir();
        let base = (!store::data_dir_overridden()).then(plain).flatten();
        base.map_or_else(Self::named, |base| {
            Self::under(base, storage::state, storage::mount_blocker)
        })
    }

    /// In a directory that was named, which no volume takes the place of.
    pub(super) fn named() -> Self {
        Kept {
            base: None,
            image: None,
            look: storage::state,
            lacks: storage::mount_blocker,
        }
    }

    /// In `base`, or in the volume its record names, whose state `look` reads. `lacks` tells what is
    /// missing to mount one.
    pub(super) fn under(
        base: PathBuf,
        look: fn(&Path) -> io::Result<State>,
        lacks: fn() -> Option<String>,
    ) -> Self {
        Kept {
            image: storage::read_pointer(&base).ok().flatten(),
            base: Some(base),
            look,
            lacks,
        }
    }

    /// The file of the volume that is followed.
    pub(super) fn image(&self) -> Option<&Path> {
        self.image.as_deref()
    }

    /// The plain directory, while the data is kept in it for want of a volume.
    pub(super) fn plain(&self) -> Option<&Path> {
        self.base.as_deref().filter(|_| self.image.is_none())
    }

    /// The plain directory, while the data is kept in a volume: what is written there does not go
    /// with it.
    pub(super) fn beside(&self) -> Option<&Path> {
        self.base.as_deref().filter(|_| self.image.is_some())
    }

    /// Where the data is now, when that is not `data_dir`, the directory the console found.
    pub(super) fn moved(&self, data_dir: Option<&Path>) -> Option<Moved> {
        let unknown = |e: io::Error| Some(Moved::Unknown(e.to_string()));
        let now = match storage::read_pointer(self.base.as_deref()?) {
            Ok(now) => now,
            Err(e) => return unknown(e),
        };
        if now != self.image {
            return Some(Moved::Elsewhere);
        }
        match (self.look)(&now?) {
            Ok(State::Mounted { mount_point, .. }) if data_dir == Some(mount_point.as_path()) => {
                None
            }
            Ok(State::Mounted { .. }) if data_dir.is_none() => Some(Moved::Unfound),
            Ok(State::Mounted { .. }) => Some(Moved::Elsewhere),
            Ok(State::Absent | State::Detached | State::Attached { .. }) => Some(Moved::Detached),
            Err(e) => unknown(e),
        }
    }

    /// What the page can offer: the plain directory and what adopting a volume would do to it, and
    /// the file a volume is created in when none is named. Nothing when no volume is looked for.
    pub(super) fn offered(&self) -> Json {
        let Some(base) = self.base.as_deref() else {
            return Json::Null;
        };
        let image = base.parent().map(storage::default_image);
        json!({
            "followed": self.image.is_some(),
            "dir": shown(base),
            "holds": holds_data(base),
            "image": image.as_deref().and_then(Path::to_str),
            "exists": image.is_some_and(|image| image.exists()),
            "blocker": (self.lacks)(),
        })
    }
}

/// What to do with a volume.
#[derive(Deserialize)]
pub(super) struct Act {
    project: String,
    of: What,
}

/// One verb of `sbx storage`. `image` is the file of a volume.
#[derive(Deserialize, Serialize)]
#[serde(tag = "what", rename_all = "kebab-case")]
enum What {
    /// Create one that can grow to `size`, whose metadata is written `twice` or once.
    Create {
        image: String,
        size: String,
        label: Option<String>,
        twice: bool,
    },
    /// Copy the data into it, and keep it there from then on.
    Migrate { image: String },
    /// Keep the data in it from now on.
    Use { image: String },
    /// Keep the data in the plain directory again.
    Unuse,
    /// Mount the one that is followed.
    Up,
    /// Unmount and detach the one that is followed.
    Down,
}

impl What {
    fn ask(&self) -> Ask<'_> {
        match self {
            What::Create {
                image,
                size,
                label,
                twice,
            } => Ask::Create {
                image,
                size,
                label: label.as_deref(),
                twice: *twice,
            },
            What::Migrate { image } => Ask::Migrate(image),
            What::Use { image } => Ask::Use(image),
            What::Unuse => Ask::Unuse,
            What::Up => Ask::Up,
            What::Down => Ask::Down,
        }
    }

    /// Whether it can be done with the data where `moved` says: only what brings it back, or gives up
    /// on where it is.
    fn fits(&self, moved: &Moved) -> bool {
        match moved {
            Moved::Elsewhere | Moved::Unfound => false,
            Moved::Detached => matches!(self, What::Up | What::Unuse),
            Moved::Unknown(_) => matches!(self, What::Unuse),
        }
    }
}

/// Do what is asked, or say why nothing was run.
pub(super) fn act(
    data_dir: Option<&Path>,
    kept: &Kept,
    runs: &Runs,
    terminals: &Terminals,
    args: &Act,
) -> Answer {
    let project = project_dir(&args.project)?;
    let line =
        storage_args(args.of.ask()).map_err(|why| Response::refusal(422, &diag::visible(&why)))?;
    if kept.base.is_none() {
        let why = "`SBX_DATA_DIR` names where this console reads the data, whatever a volume holds";
        return Err(Response::refusal(409, why));
    }
    if let Some(moved) = kept.moved(data_dir)
        && !args.of.fits(&moved)
    {
        return Err(moved.refusal());
    }
    let moves = !matches!(args.of, What::Create { .. } | What::Up);
    if moves {
        idle(data_dir, terminals)?;
    }
    let asked = Asked {
        kind: Kind::Volume,
        project,
        what: as_typed(&line),
        of: json!(args.of),
        args: line,
        may_stop: false,
    };
    // One may have been opened since they were looked at.
    let id = runs.run_if(asked, || match moves && terminals.any_open() {
        true => Err(in_use()),
        false => Ok(()),
    })?;
    Ok(json!({ "id": id }))
}

/// Refuse to have the data anywhere else while a session uses it where it is, or while a terminal is
/// open, which may be starting one: `sbx storage unuse` asks nothing of the sessions, and one left in
/// the former place is in the list of no command.
fn idle(data_dir: Option<&Path>, terminals: &Terminals) -> Result<(), Response> {
    // The terminals first: one that ends as they are looked at has left its session to be found.
    if terminals.any_open() {
        return Err(in_use());
    }
    let live = data_dir.map_or_else(|| Ok(Vec::new()), live::live_sessions)?;
    match live.is_empty() {
        true => Ok(()),
        false => Err(in_use()),
    }
}

/// The answer to a page that would have the data go from under what uses it.
fn in_use() -> Response {
    let why = "a session is running: stop every session, and close the terminals, first";
    Response::refusal(409, why)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::live::tests::registered;
    use super::super::runs::tests::Bench;
    use super::super::terminal::tests as terminals;
    use super::*;

    /// The state of a volume as a test writes it in its file: the directory it is mounted on, or
    /// `out`. Anything else cannot be told.
    pub(in crate::web) fn written(image: &Path) -> io::Result<State> {
        match std::fs::read_to_string(image) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::Absent),
            Err(e) => Err(e),
            Ok(told) => match told.trim() {
                "out" => Ok(State::Detached),
                at if at.starts_with('/') => Ok(State::Mounted {
                    loop_dev: "/dev/loop7".into(),
                    mount_point: at.into(),
                    options: String::new(),
                }),
                other => Err(io::Error::other(other.to_owned())),
            },
        }
    }

    /// A machine that can mount a volume.
    pub(in crate::web) fn able() -> Option<String> {
        None
    }

    /// One that cannot.
    pub(in crate::web) fn unable() -> Option<String> {
        Some("loop devices are unavailable (/dev/loop-control)".into())
    }

    /// A console whose `sbx` writes what it was asked, with its data kept the way `sets` leaves the
    /// plain directory, which it is given with the file of a volume.
    fn bench(sets: impl FnOnce(&Path, &Path)) -> (Bench, PathBuf, PathBuf) {
        let bench = Bench::new("echo \"$0\" \"$@\"");
        let base = bench.data();
        std::fs::create_dir_all(&base).unwrap();
        let image = bench.project().join("v.btrfs");
        sets(&base, &image);
        (
            bench.keeping(Kept::under(base.clone(), written, able)),
            base,
            image,
        )
    }

    /// The plain directory is told beside a volume alone: with none, it is where the data is.
    #[test]
    fn the_plain_directory_is_beside_the_data_only_with_a_volume() {
        for followed in [false, true] {
            let (_bench, base, image) = bench(|base, image| {
                if followed {
                    storage::write_pointer(base, image).unwrap();
                }
            });
            let kept = Kept::under(base.clone(), written, able);
            assert_eq!(kept.image(), followed.then_some(image.as_path()));
            assert_eq!(kept.beside(), followed.then_some(base.as_path()));
        }
    }

    fn act(bench: &Bench, of: Json) -> (u16, Json) {
        bench.call("volume", json!({ "project": bench.project(), "of": of }))
    }

    fn acted(bench: &Bench) -> Json {
        bench.once("moving", &json!({}), |told| {
            told["run"]["came"]["state"] == "ended"
        })
    }

    #[test]
    fn data_that_is_somewhere_else_is_told() {
        let tmp = crate::testutil::TmpDir::new();
        let (base, image) = (tmp.path().join("sbx"), tmp.path().join("v.btrfs"));
        std::fs::create_dir_all(&base).unwrap();
        let mounted = tmp.path().join("mounted");
        let says = |what: &str| std::fs::write(&image, what).unwrap();
        let plain = Kept::under(base.clone(), written, able);
        assert_eq!(plain.moved(Some(&base)), None);
        assert_eq!(plain.plain(), Some(base.as_path()));

        storage::write_pointer(&base, &image).unwrap();
        says(mounted.to_str().unwrap());
        assert_eq!(plain.moved(Some(&base)), Some(Moved::Elsewhere));
        let followed = Kept::under(base.clone(), written, able);
        assert_eq!((followed.image(), followed.plain()), (Some(&*image), None));
        assert_eq!(followed.moved(Some(&mounted)), None);
        // It was mounted once the console had started without it, or on another folder.
        assert_eq!(followed.moved(None), Some(Moved::Unfound));
        assert_eq!(followed.moved(Some(&base)), Some(Moved::Elsewhere));
        says("out");
        assert_eq!(followed.moved(Some(&mounted)), Some(Moved::Detached));
        says("no loop device can be read");
        let Some(Moved::Unknown(why)) = followed.moved(Some(&mounted)) else {
            panic!("a state that cannot be read is told");
        };
        assert_eq!(why, "no loop device can be read");
        std::fs::remove_file(&image).unwrap();
        assert_eq!(followed.moved(Some(&mounted)), Some(Moved::Detached));
        storage::write_pointer(&base, &tmp.path().join("other.btrfs")).unwrap();
        assert_eq!(followed.moved(Some(&mounted)), Some(Moved::Elsewhere));
        storage::clear_pointer(&base).unwrap();
        assert_eq!(followed.moved(Some(&mounted)), Some(Moved::Elsewhere));
        std::fs::create_dir(base.join(storage::POINTER)).unwrap();
        for kept in [&plain, &followed] {
            assert!(matches!(kept.moved(Some(&base)), Some(Moved::Unknown(_))));
        }
        assert_eq!(Kept::named().moved(Some(&base)), None);
    }

    /// Each of these would answer from the place the data has left, or run something that looks for
    /// it in the other one.
    #[test]
    fn what_needs_the_data_is_refused_once_it_has_moved() {
        let (bench, base, image) = bench(|_, _| {});
        let ask = |name: &str| {
            let args = json!({
                "project": bench.project(), "app": null, "words": ["true"], "observe": false,
                "of": { "what": "upgrade", "plugin": null }, "check": true,
            });
            bench.call(name, args)
        };
        assert_eq!(ask("live").1["moved"], Json::Null);
        assert_eq!(ask("finished").0, 200);
        storage::write_pointer(&base, &image).unwrap();
        for name in [
            "start", "roll", "clean", "act", "measure", "finished", "counts", "give", "forget",
            "answer", "attach", "tasks", "invoke", "ahead", "ask", "journal", "output", "leaves",
        ] {
            let (status, refused) = ask(name);
            assert_eq!(status, 409, "{name}: {refused}");
            assert!(
                refused["error"]
                    .as_str()
                    .unwrap()
                    .contains("run `sbx web` again"),
                "{name}: {refused}"
            );
        }
        refuses_each(&bench, "run `sbx web` again");
        assert_eq!(bench.call("cleaning", json!({})).1["run"], Json::Null);
        let (status, live) = ask("live");
        assert_eq!((status, &live["moved"]["how"]), (200, &json!("elsewhere")));
        assert_eq!(ask("storage").1["moved"], live["moved"]);
        assert_eq!(ask("overview").0, 200);
    }

    /// Nothing is done to a volume, whatever is asked: `why` is what each is refused for.
    fn refuses_each(bench: &Bench, why: &str) {
        for of in [
            json!({ "what": "create", "image": "/v", "size": "20G", "label": null, "twice": false }),
            json!({ "what": "migrate", "image": "/v" }),
            json!({ "what": "use", "image": "/v" }),
            json!({ "what": "unuse" }),
            json!({ "what": "up" }),
            json!({ "what": "down" }),
        ] {
            let (status, refused) = act(bench, of.clone());
            assert_eq!(status, 409, "{of}: {refused}");
            let told = refused["error"].as_str().unwrap();
            assert!(told.contains(why), "{of}: {told}");
        }
        assert_eq!(bench.call("moving", json!({})).1["run"], Json::Null);
    }

    /// The sessions are looked for where the console reads, and what moves the data under those it
    /// does not see would leave them in a place no command lists.
    #[test]
    fn no_volume_is_touched_from_a_console_that_reads_elsewhere_than_sbx() {
        let (found, ..) = bench(|base, image| {
            storage::write_pointer(base, image).unwrap();
            std::fs::write(image, "/run/media/nobody/sbx-storage").unwrap();
        });
        refuses_each(&found.reading(None), "sbx found no data directory");
        let (named, ..) = bench(|_, _| {});
        refuses_each(
            &named.keeping(Kept::named()),
            "`SBX_DATA_DIR` names where this console reads the data",
        );
    }

    fn detached(base: &Path, image: &Path) {
        storage::write_pointer(base, image).unwrap();
        std::fs::write(image, "out").unwrap();
    }

    /// The page has to say so, on a console that found no data directory when it started.
    #[test]
    fn a_volume_that_could_not_be_mounted_is_told_and_can_be_mounted_or_left() {
        let (bench, ..) = bench(detached);
        told_and_left(&bench.reading(None));
    }

    /// The folder a volume is mounted on goes with it.
    #[test]
    fn a_volume_that_was_detached_is_told_and_can_be_mounted_or_left() {
        let (bench, base, _) = bench(detached);
        let bench = bench.reading(Some("/run/media/nobody/sbx-storage".into()));
        assert!(base.exists());
        told_and_left(&bench);
    }

    fn told_and_left(bench: &Bench) {
        let (status, live) = bench.call("live", json!({}));
        assert_eq!((status, &live["moved"]["how"]), (200, &json!("detached")));
        assert_eq!(live["sessions"], json!([]));
        for (of, may) in [
            (json!({ "what": "up" }), true),
            (json!({ "what": "unuse" }), true),
            (json!({ "what": "down" }), false),
            (json!({ "what": "use", "image": "/v" }), false),
            (json!({ "what": "migrate", "image": "/v" }), false),
        ] {
            let (status, told) = act(bench, of.clone());
            assert_eq!(status == 200, may, "{of}: {told}");
            if may {
                acted(bench);
            } else {
                assert!(
                    told["error"].as_str().unwrap().contains("not mounted"),
                    "{told}"
                );
            }
        }
    }

    #[test]
    fn a_volume_that_cannot_be_read_can_only_be_left() {
        let (bench, ..) = bench(|base, image| {
            storage::write_pointer(base, image).unwrap();
            std::fs::write(image, "no loop device can be read").unwrap();
        });
        let (status, refused) = act(&bench, json!({ "what": "up" }));
        assert_eq!(status, 409, "{refused}");
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("no loop device can be read")
        );
        assert_eq!(act(&bench, json!({ "what": "unuse" })).0, 200);
        assert_eq!(acted(&bench)["text"], "storage unuse\n");
    }

    #[test]
    fn what_is_asked_of_a_volume_is_the_verb_a_person_types() {
        let (bench, ..) = bench(|_, _| {});
        for (of, line) in [
            (
                json!({ "what": "create", "image": "/v", "size": "20G", "label": null, "twice": false }),
                "storage init --image /v --size 20G",
            ),
            (
                json!({ "what": "create", "image": "/v", "size": "1T", "label": "mine", "twice": true }),
                "storage init --image /v --size 1T --label mine --metadata-dup",
            ),
            (
                json!({ "what": "migrate", "image": "/v" }),
                "storage migrate --image /v",
            ),
            (
                json!({ "what": "use", "image": "/v" }),
                "storage use --image /v",
            ),
            (json!({ "what": "unuse" }), "storage unuse"),
            (json!({ "what": "up" }), "storage up"),
            (json!({ "what": "down" }), "storage down"),
        ] {
            let (status, begun) = act(&bench, of.clone());
            assert_eq!(status, 200, "{of}: {begun}");
            let ended = acted(&bench);
            assert_eq!(ended["text"], format!("{line}\n"));
            assert_eq!(ended["run"]["id"], begun["id"]);
            assert_eq!(ended["run"]["of"], of);
        }
        for of in [
            json!({ "what": "use", "image": "v.btrfs" }),
            json!({ "what": "migrate", "image": "--force" }),
            json!({ "what": "create", "image": "/v", "size": "--force", "label": null, "twice": false }),
            json!({ "what": "create", "image": "/v", "size": "20G", "label": "--force", "twice": false }),
        ] {
            assert_eq!(act(&bench, of.clone()).0, 422, "{of}");
        }
    }

    /// `sbx storage unuse` asks nothing of the sessions, so nothing else keeps one from being left in
    /// a place no command lists.
    #[test]
    fn the_data_stays_where_it_is_while_a_session_or_a_terminal_uses_it() {
        let (bench, base, _) = bench(|_, _| {});
        let changes = |bench: &Bench, may: bool| {
            for of in [
                json!({ "what": "migrate", "image": "/v" }),
                json!({ "what": "use", "image": "/v" }),
                json!({ "what": "unuse" }),
                json!({ "what": "down" }),
            ] {
                let (status, told) = act(bench, of.clone());
                assert_eq!(status, if may { 200 } else { 409 }, "{of}: {told}");
                if may {
                    acted(bench);
                } else {
                    let told = told["error"].as_str().unwrap();
                    assert!(told.contains("stop every session"), "{of}: {told}");
                }
            }
        };
        changes(&bench, true);
        std::fs::write(bench.project().join("run"), "echo ready; read -r _").unwrap();
        let (status, begun) = bench.call(
            "start",
            json!({
                "project": bench.project(), "app": null, "words": ["true"], "observe": false,
                "terminal": { "columns": 80, "rows": 24 },
            }),
        );
        assert_eq!(status, 200, "{begun}");
        changes(&bench, false);
        // A volume that is only created is not where the data goes.
        let create = json!({
            "what": "create", "image": "/v", "size": "20G", "label": null, "twice": false,
        });
        assert_eq!(act(&bench, create).0, 200);
        acted(&bench);
        assert_eq!(
            bench.call("close", json!({ "id": begun["terminal"] })).0,
            200
        );
        changes(&bench, true);
        registered(&base, &bench.project());
        changes(&bench, false);
    }

    /// The sessions and the terminals are looked at one after the other, and one may be opened before
    /// that ends.
    #[test]
    fn a_terminal_opened_while_the_others_are_looked_at_holds_the_data_where_it_is() {
        let dir = crate::testutil::TmpDir::new();
        let base = dir.path().join("sbx");
        std::fs::create_dir_all(&base).unwrap();
        let kept = Kept::under(base.clone(), written, able);
        let runs = Runs::with("/bin/true".into());
        let terminals = Terminals::with("/bin/sh".into());
        let ended = terminals::ended(&terminals);
        let args = json!({ "project": dir.path(), "of": { "what": "down" } });
        let args: Act = serde_json::from_value(args).unwrap();
        let down =
            || super::act(Some(&base), &kept, &runs, &terminals, &args).map_err(|e| e.status());
        let refused = terminals::opens_while_looked_at(&terminals, ended, down);
        assert_eq!(refused, Err(409));
    }

    /// Without this, the first launch in a terminal adopts a volume, and its session runs where this
    /// console does not look.
    #[test]
    fn a_session_started_in_a_terminal_keeps_its_data_where_the_console_reads_it() {
        const TELLS: &str = "echo \"at=${SBX_DATA_DIR-}.\"; read -r _";
        let _lock = crate::testutil::env_lock();
        let _unset = crate::testutil::EnvVar::unset("SBX_DATA_DIR");
        let starts = |bench: &Bench| {
            std::fs::write(bench.project().join("run"), TELLS).unwrap();
            let args = json!({
                "project": bench.project(), "app": null, "words": ["true"], "observe": false,
                "terminal": { "columns": 500, "rows": 5 },
            });
            let (status, begun) = bench.call("start", args);
            assert_eq!(status, 200, "{begun}");
            let seen = json!({ "id": begun["terminal"], "seen": 0, "past": 0 });
            let line = |told: &Json| {
                let whole = |row: &String| row.starts_with("at=") && row.ends_with('.');
                terminals::rows(told).into_iter().find(whole)
            };
            line(&bench.once("screen", &seen, |told| line(told).is_some())).unwrap()
        };
        let (plain, base, _) = bench(|_, _| {});
        assert_eq!(starts(&plain), format!("at={}.", base.display()));
        let (followed, ..) = bench(|base, image| {
            storage::write_pointer(base, image).unwrap();
            std::fs::write(image, base.to_str().unwrap()).unwrap();
        });
        // A launch finds the volume by itself, from the pointer.
        assert_eq!(starts(&followed), "at=.");
    }

    #[test]
    fn no_session_starts_in_a_terminal_while_the_volume_changes() {
        let (bench, ..) = bench(|_, _| {});
        std::fs::write(
            bench.project().join("storage"),
            "until [ -e go ]; do sleep 0.02; done",
        )
        .unwrap();
        let start = || {
            let args = json!({
                "project": bench.project(), "app": null, "words": ["true"], "observe": false,
                "terminal": { "columns": 80, "rows": 24 },
            });
            bench.call("start", args)
        };
        assert_eq!(act(&bench, json!({ "what": "down" })).0, 200);
        let (status, refused) = start();
        assert_eq!(status, 409, "{refused}");
        assert!(refused["error"].as_str().unwrap().contains("the volume"));
        std::fs::write(bench.project().join("go"), "").unwrap();
        acted(&bench);
        assert_eq!(start().0, 200);
    }

    #[test]
    fn what_the_page_can_offer_is_told_of_the_plain_directory() {
        let (bench, base, _) = bench(|_, _| {});
        let offered = |bench: &Bench| bench.call("storage", json!({})).1["volumes"].clone();
        let told = offered(&bench);
        assert_eq!(told["followed"], false);
        assert_eq!(told["holds"], false);
        assert_eq!(told["exists"], false);
        let image = storage::default_image(base.parent().unwrap());
        assert_eq!(told["image"], image.to_str().unwrap());
        std::fs::create_dir(base.join("store")).unwrap();
        std::fs::write(&image, "").unwrap();
        let told = offered(&bench);
        assert_eq!(
            (&told["holds"], &told["exists"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(told["blocker"], Json::Null);
        let stuck = bench.keeping(Kept::under(base, written, unable));
        assert_eq!(offered(&stuck)["blocker"], json!(unable()));
        assert_eq!(offered(&Bench::new("true")), Json::Null);
    }
}

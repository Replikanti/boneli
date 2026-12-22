//! `boneli check`: everything a run needs of the configuration and the
//! host, without a run (ADR-093, D6). The store of `store.root` is not
//! opened: it has one user at a time (ADR-012), and a check must not fail
//! because a run is under way. Its root is held to the rules only. The
//! playbooks, where `[agent.claude_code]` names them, are loaded and
//! logged by id and version (ADR-099). The GitHub App key, where
//! `[forge.github]` names it, is read and parsed, with no network call
//! (ADR-114, D1). `[replica.agent]` and `[env_builder]` are logged as
//! read, and the start builds the image store's agent pins from the
//! former (ADR-112, D2).

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use boneli_forge_github::App;
use boneli_private_dir::{check_ancestor_dirs, prepare_root};
use boneli_sys::fs::check_dir_writable;

use boneli_json::Value;

use crate::config::Config;
use crate::log::{self, Level, Log};
use crate::sandbox::{ADAPTERS, Adapter};
use crate::{EXIT_CONFIG, EXIT_OK, config, playbooks, startup};

/// Runs the command and gives its exit code.
pub fn command(path: &Path, out: &mut dyn Write, log: &Log) -> u8 {
    with(path, ADAPTERS, out, log)
}

fn with(path: &Path, adapters: &[Adapter], out: &mut dyn Write, log: &Log) -> u8 {
    let config = match config::load(path) {
        Ok(config) => config,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(path)), ("error", problem.into())];
                log.event(Level::Error, "config.error", fields);
            }
            return EXIT_CONFIG;
        }
    };
    // Before anything is made: the playbooks are configuration too, and a
    // run reads them before its first pod (ADR-099).
    if let Some(claude_code) = &config.claude_code {
        match playbooks::load(&claude_code.playbooks) {
            Ok(loaded) => loaded.log(log),
            Err(e) => {
                for problem in e.problems {
                    let fields = [
                        ("dir", log::path(&claude_code.playbooks)),
                        ("error", problem.into()),
                    ];
                    log.event(Level::Error, "playbooks.error", fields);
                }
                return EXIT_CONFIG;
            }
        }
    }
    // The App key, before anything is made: a key a debug run would
    // refuse (a mode of 0644, a symlink, no key) is found here and not at
    // the start of a paid run. Opening the App reads and parses the key
    // and nothing else; no token is asked for (ADR-114, D1).
    if let Some(forge) = &config.forge {
        let opened = App::open(
            forge.client_id.clone(),
            forge.installation_id,
            &forge.key_file,
        );
        if let Err(e) = opened {
            let fields = [
                ("file", log::path(path)),
                ("error", format!("forge.github.key_file {e}").into()),
            ];
            log.event(Level::Error, "config.error", fields);
            return EXIT_CONFIG;
        }
    }
    log_onboarding(&config, log);
    let started = check_store_root(&config.store_root)
        .map_err(|e| format!("store.root: {e}"))
        .and_then(|()| startup::start(&config, adapters, log));
    let runtime = match started {
        Ok(runtime) => runtime,
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let adapter = runtime.adapter;
    drop(runtime);
    // A closed standard output is the reader's choice; the exit code says
    // the same.
    let _ = writeln!(
        out,
        "ok: the configuration and this host hold for the sandbox adapter {adapter}"
    );
    EXIT_OK
}

/// One line for each of `[replica.agent]` and `[env_builder]` the file
/// has, with the values a build runs under, so an operator sees them
/// before the first build. The images are the operator's catalogue, the
/// hosts names of the operator's; neither is a secret.
fn log_onboarding(config: &Config, log: &Log) {
    if let Some(policy) = &config.replica_agent {
        let images = policy
            .images()
            .iter()
            .map(|i| Value::from(format!("{}@{}", i.image, i.digest)))
            .collect::<Vec<_>>();
        let hosts = policy
            .agent_egress()
            .iter()
            .map(|h| Value::from(h.as_str()))
            .collect::<Vec<_>>();
        let pod = policy.max_pod();
        let command = policy.max_command();
        log.event(
            Level::Info,
            "replica.agent",
            [
                ("images", Value::from(images)),
                ("egress", Value::from(hosts)),
                ("max_memory_bytes", pod.memory_bytes.into()),
                ("max_processes", u64::from(pod.processes).into()),
                ("max_cpu_millis", u64::from(pod.cpu_millis).into()),
                ("max_workspace_bytes", pod.workspace_bytes.into()),
                ("max_workspace_inodes", pod.workspace_inodes.into()),
                ("max_tmp_bytes", pod.tmp_bytes.into()),
                ("max_shm_bytes", pod.shm_bytes.into()),
                ("max_wall_ms", command.wall_ms.into()),
                ("max_output_bytes", command.output_bytes.into()),
            ],
        );
    }
    if let Some(builder) = &config.env_builder {
        let image = &builder.pod.image;
        log.event(
            Level::Info,
            "env_builder",
            [
                ("attempts", u64::from(builder.budget.attempts).into()),
                (
                    "cost_micro_usd",
                    builder.budget.budget.cost_micro_usd.into(),
                ),
                ("duration_ms", builder.budget.budget.duration_ms.into()),
                ("model", builder.job.model.as_str().into()),
                ("max_turns", u64::from(builder.job.max_turns).into()),
                (
                    "max_job_cost_micro_usd",
                    builder.job.max_job_cost_micro_usd.into(),
                ),
                ("job_wall_ms", builder.job.limits.wall_ms.into()),
                ("job_output_bytes", builder.job.limits.output_bytes.into()),
                (
                    "pod_image",
                    format!("{}@{}", image.image, image.digest).into(),
                ),
                ("pod_user", u64::from(builder.pod.user).into()),
            ],
        );
    }
}

/// Whether the store may open at `root`, by the rules it opens under
/// (ADR-021, D2) and by what the kernel lets this process do there: a root
/// that is there is checked as it is, and for one that is missing the
/// directory it would be made in. Makes nothing and takes no lock. What the
/// store finds in the root is not looked at.
fn check_store_root(root: &Path) -> Result<(), String> {
    let there = |dir: &Path| fs::symlink_metadata(dir).is_ok();
    let dir = if there(root) {
        // It makes only a missing root.
        let root = prepare_root(root, &|_| Ok(())).map_err(|e| e.to_string())?;
        // The store syncs it, for which it opens it.
        File::open(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        root
    } else {
        let above = root.ancestors().find(|dir| there(dir));
        let above = above.unwrap_or(Path::new("/"));
        let above = above
            .canonicalize()
            .map_err(|e| format!("{}: {e}", above.display()))?;
        check_ancestor_dirs(&above).map_err(|e| e.to_string())?;
        above
    };
    check_dir_writable(&dir)
        .map_err(|e| format!("{}: this user cannot write there: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use boneli_app::Sandbox;
    use boneli_memory::MemorySandbox;
    use boneli_store_fs::FsStore;

    use crate::log::tests::{Lines, text};
    use crate::sandbox::Inputs;
    use crate::work::tests::Scratch;

    fn memory(_: Inputs<'_>) -> Result<Box<dyn Sandbox>, String> {
        Ok(Box::new(MemorySandbox::new(Vec::new())))
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// `check` on a whole configuration below `scratch` with `store` as
    /// `store.root`: the exit code and the error, if there is one.
    fn check(scratch: &Scratch, store: &Path) -> (u8, Option<String>) {
        let (code, lines) = check_with(scratch, store, "");
        let error = lines
            .objects()
            .iter()
            .find(|o| text(o, "event") == "start.failed")
            .map(|o| text(o, "error"));
        (code, error)
    }

    /// `check` as above, with `extra` lines at the end of the file: the
    /// exit code and the log.
    fn check_with(scratch: &Scratch, store: &Path, extra: &str) -> (u8, Lines) {
        let dir = scratch.path().display();
        let egress = scratch.path().join("egress");
        fs::write(&egress, "#!/bin/sh\n").expect("write");
        chmod(&egress, 0o755);
        let file = scratch.path().join("boneli.toml");
        let config = format!(
            "work = \"{dir}/w\"\n[store]\nroot = \"{}\"\n[images]\nroot = \"{dir}/i\"\n\
             [sandbox.linux]\nshim = \"{dir}/shim\"\n[egress]\nbinary = \"{dir}/egress\"\n{extra}",
            store.display()
        );
        fs::write(&file, config).expect("write");
        chmod(&file, 0o600);
        let (log, lines) = Lines::log();
        let mut out = Vec::new();
        let code = with(&file, &[("linux", memory)], &mut out, &log);
        assert_eq!(out.is_empty(), code != EXIT_OK);
        (code, lines)
    }

    fn entries(dir: &Path) -> Vec<PathBuf> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("an entry").path())
            .collect();
        entries.sort();
        entries
    }

    /// A root the first run would refuse is refused here, before anything
    /// is made.
    #[test]
    fn a_store_root_that_would_be_refused_is_refused() {
        type Break = fn(&Path) -> PathBuf;
        let cases: [(&str, Break); 5] = [
            ("no group or other permission", |s| {
                fs::create_dir(s.join("s")).expect("mkdir");
                chmod(&s.join("s"), 0o750);
                s.join("s")
            }),
            ("must be a directory", |s| {
                fs::write(s.join("s"), "").expect("write");
                s.join("s")
            }),
            // Missing, below a directory anyone may write.
            ("not be writable by its group or others", |s| {
                fs::create_dir(s.join("open")).expect("mkdir");
                chmod(&s.join("open"), 0o777);
                s.join("open/a/s")
            }),
            // The same, reached through a symlink.
            ("not be writable by its group or others", |s| {
                fs::create_dir_all(s.join("open/private")).expect("mkdir");
                chmod(&s.join("open"), 0o777);
                symlink(s.join("open/private"), s.join("link")).expect("symlink");
                s.join("link/s")
            }),
            ("No such file", |s| {
                symlink(s.join("nowhere"), s.join("s")).expect("symlink");
                s.join("s")
            }),
        ];
        for (want, broken) in cases {
            let scratch = Scratch::new();
            let store = broken(scratch.path());
            let (code, error) = check(&scratch, &store);
            let error = error.unwrap_or_else(|| panic!("{want}: no error"));
            assert_eq!(code, EXIT_CONFIG, "{error}");
            assert!(error.starts_with("store.root: "), "{error}");
            assert!(error.contains(want), "{want}: {error}");
            for made in ["w", "i"] {
                assert!(!scratch.path().join(made).exists(), "{want}: {made}");
            }
            assert!(!scratch.path().join("open/a").exists());
        }
    }

    /// Whether this process is root, which the modes do not bind.
    fn is_root() -> bool {
        let me = fs::metadata("/proc/self").expect("/proc/self");
        std::os::unix::fs::MetadataExt::uid(&me) == 0
    }

    /// The rules hold but the runner cannot write there: refused here as by
    /// the store itself, whose own answer is the measure, so that this test
    /// says something as root too.
    #[test]
    fn a_store_root_the_runner_cannot_use_is_refused() {
        // The mode of the directory `d`, the root in it or itself, and
        // whether a user that is not root can use that.
        for (mode, root, ok) in [
            (0o500, "d", false),
            (0o600, "d", false),
            (0o000, "d", false),
            // The store syncs its root, which opens it for reading.
            (0o300, "d", false),
            (0o700, "d", true),
            (0o500, "d/s", false),
            (0o500, "d/a/s", false),
            (0o600, "d/s", false),
            (0o000, "d/s", false),
            (0o300, "d/a/s", true),
        ] {
            let scratch = Scratch::new();
            let dir = scratch.path().join("d");
            let store = scratch.path().join(root);
            fs::create_dir(&dir).expect("mkdir");
            chmod(&dir, mode);
            let (code, error) = check(&scratch, &store);
            let mode_after = fs::metadata(&dir).expect("stat").permissions().mode() & 0o7777;
            chmod(&dir, 0o700);
            let made = entries(&dir);
            chmod(&dir, mode);
            let opened = FsStore::open(&store).map(drop);
            chmod(&dir, 0o700);

            let case = format!("{root}, {mode:o}: {error:?}, the store: {opened:?}");
            assert_eq!(code == EXIT_OK, opened.is_ok(), "{case}");
            assert_eq!(code == EXIT_OK, ok || is_root(), "{case}");
            assert_eq!(mode_after, mode, "{case}");
            assert_eq!(made, [] as [PathBuf; 0], "{case}");
            if let Some(error) = error {
                assert_eq!(code, EXIT_CONFIG, "{case}");
                let at = format!("store.root: {}: ", dir.display());
                assert!(error.starts_with(&at), "{case}");
                assert!(error.contains("Permission denied"), "{case}");
                assert!(!scratch.path().join("w").exists(), "{case}");
            }
        }
    }

    /// The directories of the system above a missing root.
    #[test]
    fn a_store_root_below_a_system_directory_is_refused() {
        for (above, store) in [
            ("/", "/boneli-no-such/store"),
            ("/srv", "/srv/boneli-no-such/store"),
            ("/root", "/root/store"),
        ] {
            let there = Path::new(above).exists();
            let (code, error) = check(&Scratch::new(), Path::new(store));
            // Nothing is made, also where root may.
            assert!(!Path::new("/boneli-no-such").exists());
            assert!(!Path::new("/srv/boneli-no-such").exists());
            if is_root() {
                // Root may write there, or in a user namespace may not.
                let refused = error.is_some_and(|e| e.starts_with("store.root: "));
                assert_eq!(code == EXIT_CONFIG, refused, "{store}");
                continue;
            }
            assert_eq!(code, EXIT_CONFIG, "{store}");
            let error = error.expect("an error");
            let at = if there { above } else { "/" };
            assert!(error.starts_with(&format!("store.root: {at}: ")), "{error}");
            assert!(error.contains("Permission denied"), "{error}");
        }
    }

    /// A missing root is fine where a run may make it, and is not made.
    #[test]
    fn a_missing_store_root_is_not_made() {
        let scratch = Scratch::new();
        for store in ["s", "deep/er/s"] {
            let store = scratch.path().join(store);
            assert_eq!(check(&scratch, &store), (EXIT_OK, None));
            assert!(!store.exists());
        }
        assert!(!scratch.path().join("deep").exists());
    }

    /// The playbooks are loaded before anything is made, and a directory
    /// they refuse ends the check with 2 (ADR-099).
    #[test]
    fn playbooks_are_loaded_first() {
        let scratch = Scratch::new();
        let store = scratch.path().join("s");
        let playbooks = crate::playbooks::tests::four();
        let extra = format!(
            "[agent.claude_code]\n{}",
            crate::config::tests::AGENT_KEYS.replace(
                "playbooks = \"/p\"",
                &format!("playbooks = \"{}\"", playbooks.path().display())
            )
        );
        let (code, lines) = check_with(&scratch, &store, &extra);
        assert_eq!(code, EXIT_OK);
        let events = lines.events();
        assert_eq!(events[..4], ["playbook.loaded"; 4], "{events:?}");
        assert!(
            events[4..].iter().all(|e| e != "playbook.loaded"),
            "{events:?}"
        );
        assert!(
            events.contains(&String::from("sandbox.selected")),
            "{events:?}"
        );

        fs::remove_file(playbooks.path().join("fix.toml")).expect("rm");
        let scratch = Scratch::new();
        let (code, lines) = check_with(&scratch, &store, &extra);
        assert_eq!(code, EXIT_CONFIG);
        let objects = lines.objects();
        assert_eq!(objects.len(), 1, "{objects:?}");
        assert_eq!(text(&objects[0], "event"), "playbooks.error");
        assert!(text(&objects[0], "error").contains("fix"), "{objects:?}");
        assert!(!scratch.path().join("w").exists());
    }

    /// The plan's edge cases: with `[forge.github]`, `check` reads the App
    /// key under the rules of secret files (ADR-106, D4) and refuses one
    /// it cannot use as a `config.error` naming `forge.github.key_file`,
    /// before anything is made. The key is the forge crate's test key,
    /// which protects nothing. No dial is made: nothing in `check` holds a
    /// `Dial`, and the run gets as far as the sandbox it builds.
    #[test]
    fn check_reads_the_forge_key() {
        let pem = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../boneli-forge-github/tests/data/test-only-rsa-2048.key");
        let pem = fs::read(pem).expect("the forge crate's test key");
        type Make = fn(&Path, &[u8]) -> PathBuf;
        let cases: [(&str, Make, Option<&str>); 6] = [
            ("0600", |d, k| key(d, k, 0o600), None),
            ("0400", |d, k| key(d, k, 0o400), None),
            ("0644", |d, k| key(d, k, 0o644), Some("mode")),
            ("0700", |d, k| key(d, k, 0o700), Some("mode")),
            (
                "a symlink",
                |d, k| {
                    let target = key(d, k, 0o600);
                    symlink(&target, d.join("link.pem")).expect("symlink");
                    d.join("link.pem")
                },
                Some("symlink"),
            ),
            (
                "no key",
                |d, _| key(d, b"this file holds no PEM section\n", 0o600),
                Some("no usable key"),
            ),
        ];
        for (case, make, refused) in cases {
            let scratch = Scratch::new();
            let keys = scratch.path().join("keys");
            fs::create_dir(&keys).expect("mkdir");
            let file = make(&keys, &pem);
            let extra = format!(
                "[forge.github]\n{}",
                crate::config::tests::FORGE_KEYS.replace(
                    "key_file = \"/etc/boneli/app.pem\"",
                    &format!("key_file = \"{}\"", file.display())
                )
            );
            let (code, lines) = check_with(&scratch, &scratch.path().join("s"), &extra);
            let objects = lines.objects();
            match refused {
                None => {
                    assert_eq!(code, EXIT_OK, "{case}: {objects:?}");
                    assert!(
                        objects.iter().all(|o| text(o, "event") != "config.error"),
                        "{case}: {objects:?}"
                    );
                }
                Some(want) => {
                    assert_eq!(code, EXIT_CONFIG, "{case}");
                    assert_eq!(objects.len(), 1, "{case}: {objects:?}");
                    assert_eq!(text(&objects[0], "event"), "config.error", "{case}");
                    let error = text(&objects[0], "error");
                    assert!(
                        error.starts_with("forge.github.key_file "),
                        "{case}: {error}"
                    );
                    assert!(error.contains(want), "{case}: {error}");
                    assert!(!error.contains("BEGIN"), "{case}: {error}");
                    // Refused before anything is made.
                    assert!(!scratch.path().join("w").exists(), "{case}");
                }
            }
        }
    }

    /// `bytes` as `keys/app.pem` of `mode`.
    fn key(keys: &Path, bytes: &[u8], mode: u32) -> PathBuf {
        let path = keys.join("app.pem");
        fs::write(&path, bytes).expect("write");
        chmod(&path, mode);
        path
    }

    /// A store another process holds passes, and is left as it is.
    #[test]
    fn a_held_store_is_ok() {
        let scratch = Scratch::new();
        let root = scratch.path().join("s");
        let held = FsStore::open(&root).expect("the store");
        let before = entries(&root);
        assert_eq!(check(&scratch, &root), (EXIT_OK, None));
        assert_eq!(entries(&root), before);
        FsStore::open(&root).expect_err("still held");
        drop(held);
    }

    /// `[replica.agent]` and `[env_builder]` are logged as read, before
    /// the start, whose policy line names the pins; an image the policy
    /// would refuse to an agent ends the check (ADR-112, D2).
    #[test]
    fn check_logs_the_onboarding_tables() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let tables = |image: &str| {
            format!(
                "[replica.agent]\negress = []\n[[replica.agent.images]]\nimage = \"{image}\"\n\
                 digest = \"{digest}\"\n[replica.agent.max_pod]\nmemory_bytes = 1\nprocesses = 1\n\
                 cpu_millis = 1\nworkspace_bytes = 1\nworkspace_inodes = 1\ntmp_bytes = 1\n\
                 shm_bytes = 1\n[replica.agent.max_command]\nwall_ms = 1\noutput_bytes = 1\n\
                 [env_builder]\nattempts = 1\ncost_micro_usd = 2\nduration_ms = 3\n\
                 [env_builder.job]\nmodel = \"haiku\"\nmax_turns = 4\n\
                 max_job_cost_micro_usd = 2\nwall_ms = 3\noutput_bytes = 5\n\
                 [env_builder.pod]\nimage = \"{image}\"\ndigest = \"{digest}\"\nuser = 1000\n\
                 memory_bytes = 1073741824\nprocesses = 64\ncpu_millis = 1000\n\
                 workspace_bytes = 1048576\nworkspace_inodes = 1000\ntmp_bytes = 1048576\n\
                 shm_bytes = 1048576\n"
            )
        };
        let scratch = Scratch::new();
        let store = scratch.path().join("s");
        let (code, lines) = check_with(&scratch, &store, &tables("library/node"));
        assert_eq!(code, EXIT_OK, "{:?}", lines.events());
        assert_eq!(
            lines.events(),
            [
                "replica.agent",
                "env_builder",
                "sandbox.selected",
                "images.policy"
            ]
        );
        let objects = lines.objects();
        let agent = format!("{:?}", objects[0]);
        assert!(agent.contains(&format!("library/node@{digest}")), "{agent}");
        assert_eq!(text(&objects[1], "model"), "haiku");
        let policy = format!("{:?}", objects[3]);
        assert!(
            policy.contains(&format!("docker.io/library/node@{digest}")),
            "{policy}"
        );

        let scratch = Scratch::new();
        let store = scratch.path().join("s");
        let (code, lines) = check_with(&scratch, &store, &tables("node"));
        assert_eq!(code, EXIT_CONFIG);
        let error = lines
            .objects()
            .iter()
            .find(|o| text(o, "event") == "start.failed")
            .map(|o| text(o, "error"))
            .expect("start.failed");
        assert!(
            error.contains("every agent pull of it would be refused"),
            "{error}"
        );
    }
}

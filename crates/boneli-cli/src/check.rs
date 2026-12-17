//! `boneli check`: everything a run needs of the configuration and the
//! host, without a run (ADR-093, D6). The store of `store.root` is not
//! opened: it has one user at a time (ADR-012), and a check must not fail
//! because a run is under way. Its root is held to the rules only.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use boneli_private_dir::{Error, check_ancestor_dirs, prepare_root};

use crate::log::{self, Level, Log};
use crate::sandbox::{ADAPTERS, Adapter};
use crate::{EXIT_CONFIG, EXIT_OK, config, startup};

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

/// Whether the store may open at `root`, by the rules it opens under
/// (ADR-021, D2): a root that is there is checked as it is, and for one
/// that is missing the directory it would be made in. Makes nothing and
/// takes no lock. What the store finds in the root is not looked at.
fn check_store_root(root: &Path) -> Result<(), Error> {
    let there = |dir: &Path| fs::symlink_metadata(dir).is_ok();
    if there(root) {
        // It makes only a missing root.
        return prepare_root(root, &|_| Ok(())).map(drop);
    }
    let above = root.ancestors().find(|dir| there(dir));
    let above = above.unwrap_or(Path::new("/"));
    let resolved = above
        .canonicalize()
        .map_err(|source: io::Error| Error::Io {
            path: above.to_path_buf(),
            source,
        })?;
    check_ancestor_dirs(&resolved)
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
        let dir = scratch.path().display();
        let egress = scratch.path().join("egress");
        fs::write(&egress, "#!/bin/sh\n").expect("write");
        chmod(&egress, 0o755);
        let file = scratch.path().join("boneli.toml");
        let config = format!(
            "work = \"{dir}/w\"\n[store]\nroot = \"{}\"\n[images]\nroot = \"{dir}/i\"\n\
             [sandbox.linux]\nshim = \"{dir}/shim\"\n[egress]\nbinary = \"{dir}/egress\"\n",
            store.display()
        );
        fs::write(&file, config).expect("write");
        chmod(&file, 0o600);
        let (log, lines) = Lines::log();
        let mut out = Vec::new();
        let code = with(&file, &[("linux", memory)], &mut out, &log);
        assert_eq!(out.is_empty(), code != EXIT_OK);
        let error = lines
            .objects()
            .iter()
            .find(|o| text(o, "event") == "start.failed")
            .map(|o| text(o, "error"));
        (code, error)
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
}

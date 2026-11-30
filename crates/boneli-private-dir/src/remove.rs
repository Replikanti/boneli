//! Removing a tree of any depth with few descriptors ([`remove_tree`]).

use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// One directory on the way down: its path and the subdirectories still
/// to remove.
struct Level {
    path: PathBuf,
    subdirs: Vec<OsString>,
}

impl Level {
    /// Gives `path` `u+rwx` (final modes may be 0), lists it once, removes
    /// every entry that is not a directory, and keeps the names of the
    /// subdirectories. The listing's descriptor is closed when this
    /// returns.
    fn open(path: PathBuf) -> io::Result<Level> {
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            fs::set_permissions(&path, Permissions::from_mode(mode | 0o700))?;
        }
        let mut subdirs = Vec::new();
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                subdirs.push(entry.file_name());
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Level { path, subdirs })
    }
}

/// Removes `top` and everything under it and returns how many directories
/// it listed. It holds at most one directory descriptor at any time,
/// whatever the depth (std's `remove_dir_all` holds one per level), and
/// lists every directory exactly once, so a wide tree costs one pass. The
/// names of the subdirectories still to visit are kept in memory instead,
/// at most the tree's entry count. A `top` that does not exist is removed
/// already (`Ok(0)`), and one that is no directory, a symlink included, is
/// unlinked itself.
///
/// Paths are used throughout, so a tree made by path-based calls (a
/// layer's unpacker, a seal's copier) fits `PATH_MAX`; a deeper one fails
/// with `ENAMETOOLONG` and is left in part. Only for a tree no other user
/// can change meanwhile: below a private root, as [`crate::prepare_root`]
/// makes one.
pub fn remove_tree(top: &Path) -> io::Result<u64> {
    match fs::symlink_metadata(top) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return fs::remove_file(top).map(|()| 0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    }
    let mut listings = 1;
    let mut chain = vec![Level::open(top.to_path_buf())?];
    while let Some(level) = chain.last_mut() {
        match level.subdirs.pop() {
            Some(name) => {
                let next = level.path.join(name);
                chain.push(Level::open(next)?);
                listings += 1;
            }
            None => {
                fs::remove_dir(&level.path)?;
                chain.pop();
            }
        }
    }
    Ok(listings)
}

#[cfg(test)]
mod tests {
    use super::remove_tree;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// `<temp dir>/boneli-remove-<tag>-<pid>-<n>`, removed on drop by the
    /// code under test.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("boneli-remove-{tag}-{}-{n}", std::process::id()));
            fs::create_dir(&path).expect("create the scratch dir");
            Scratch(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = remove_tree(&self.0);
        }
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Every directory is listed once, so removing a wide tree is linear:
    /// 1,000 sibling directories take 1,001 listings, not one listing of
    /// the parent per child (review measured 28 s for 80,000).
    #[test]
    fn removal_lists_each_directory_once() {
        let scratch = Scratch::new("wide");
        let root = scratch.0.join("tree");
        fs::create_dir(&root).expect("root");
        for i in 0..1000 {
            let d = root.join(format!("d{i}"));
            fs::create_dir(&d).expect("dir");
            fs::write(d.join("f"), b"x").expect("file");
        }
        chmod(&root.join("d7"), 0o000);
        let listings = remove_tree(&root).expect("removed");
        assert_eq!(listings, 1001);
        assert!(!root.exists());
    }

    /// What is not a directory is unlinked, never followed: at the top and
    /// inside.
    #[test]
    fn removal_follows_no_symlink() {
        let scratch = Scratch::new("links");
        let kept = scratch.0.join("kept");
        fs::create_dir(&kept).expect("dir");
        fs::write(kept.join("f"), b"x").expect("file");
        let root = scratch.0.join("tree");
        fs::create_dir(&root).expect("root");
        symlink(&kept, root.join("inside")).expect("symlink");
        symlink("/nonexistent", root.join("dangling")).expect("symlink");
        assert_eq!(remove_tree(&root).expect("removed"), 1);
        assert!(!root.exists());
        symlink(&kept, scratch.0.join("top")).expect("symlink");
        assert_eq!(remove_tree(&scratch.0.join("top")).expect("removed"), 0);
        assert!(scratch.0.join("top").symlink_metadata().is_err());
        assert!(kept.join("f").exists(), "what the links named stays");
        assert_eq!(
            remove_tree(&scratch.0.join("top")).expect("gone already"),
            0
        );
        assert_eq!(remove_tree(&kept.join("f")).expect("a file"), 0);
        assert!(!kept.join("f").exists());
    }

    /// Set in the re-run of this test under its soft descriptor limit.
    const UNDER_LIMIT: &str = "BONELI_REMOVE_TREE_LIMIT";

    /// A tree 1,500 levels deep, the deepest a seal's test makes, is
    /// removed under a soft `RLIMIT_NOFILE` of 64, below which std's
    /// `remove_dir_all` fails at 64 levels (ADR-042, D6). The limit is set
    /// by the shell that re-runs this test alone.
    #[test]
    fn remove_tree_deep_under_low_nofile() {
        if std::env::var_os(UNDER_LIMIT).is_none() {
            let exe = std::env::current_exe().expect("current_exe");
            let status = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "ulimit -Sn 64 && exec \"$0\" --exact \"$1\" --nocapture --test-threads=1",
                ])
                .arg(exe)
                .arg("remove::tests::remove_tree_deep_under_low_nofile")
                .env(UNDER_LIMIT, "64")
                .status()
                .expect("re-run under the limit");
            assert!(status.success(), "{status}");
            return;
        }
        let scratch = Scratch::new("deep");
        let root = scratch.0.join("tree");
        let deep = (0..1500).fold(root.clone(), |dir, _| dir.join("d"));
        fs::create_dir_all(&deep).expect("a deep tree");
        fs::write(deep.join("f"), b"x").expect("file");
        // The positive control: the limit is in force, so std's remover,
        // one descriptor per level, cannot do it.
        let std_way = fs::remove_dir_all(&root);
        assert!(std_way.is_err(), "std removed it under the limit");
        assert!(deep.exists());
        assert_eq!(remove_tree(&root).expect("removed"), 1501);
        assert!(!root.exists());
    }
}

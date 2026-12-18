//! Removing a tree of any depth with few descriptors ([`remove_tree`]).

use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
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
///
/// A `top` that ends in `/`, `.` or `..` is `InvalidInput`, and nothing is
/// removed: the kernel resolves such a path to what a symlink there leads
/// to, so the tree behind the link would go and not the link.
pub fn remove_tree(top: &Path) -> io::Result<u64> {
    remove_tree_where(top, &|_| Ok(()))
}

/// [`remove_tree`], asking `enter` before it lists each directory, `top`
/// included: an error from it ends the removal with that error, and the
/// directory is neither listed nor removed. What was removed before stays
/// removed. The sweep of `work` passes a check that the directory is on
/// the mount it started on, so a mount below is never crossed (ADR-095,
/// amendment of 2026-12-18): the paths are those `enter` sees, and nothing
/// else can change the tree meanwhile, as for [`remove_tree`].
pub fn remove_tree_where(top: &Path, enter: &dyn Fn(&Path) -> io::Result<()>) -> io::Result<u64> {
    if !names_itself(top) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    match fs::symlink_metadata(top) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return fs::remove_file(top).map(|()| 0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    }
    enter(top)?;
    let mut listings = 1;
    let mut chain = vec![Level::open(top.to_path_buf())?];
    while let Some(level) = chain.last_mut() {
        match level.subdirs.pop() {
            Some(name) => {
                let next = level.path.join(name);
                enter(&next)?;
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

/// Whether `lstat` of `path` is the file its last component names, not what
/// a symlink there leads to: it ends in a name.
fn names_itself(path: &Path) -> bool {
    let last = path.as_os_str().as_bytes().rsplit(|b| *b == b'/').next();
    !matches!(last, None | Some(b"" | b"." | b".."))
}

#[cfg(test)]
mod tests {
    use super::{names_itself, remove_tree, remove_tree_where};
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

    /// `enter` is asked before each directory is listed, the top included,
    /// and a refusal leaves that directory and what is in it: the walk ends
    /// with the refusal's error.
    ///
    /// Which of `a` and `b` the walk enters first is the listing's order,
    /// which the file system decides (tmpfs lists the newest entry first,
    /// ext4 by name hash): a walk that enters `b` first removes it before
    /// the refusal at `a/kept`. So the test makes the tree in both orders,
    /// which on tmpfs forces both walks, and makes `b` again before the
    /// pass that counts, whose tree is then always the same five
    /// directories.
    #[test]
    fn removal_asks_before_each_directory() {
        for b_first in [false, true] {
            let scratch = Scratch::new("enter");
            let root = scratch.0.join("tree");
            fs::create_dir(&root).expect("dirs");
            if b_first {
                fs::create_dir(root.join("b")).expect("dirs");
            }
            fs::create_dir_all(root.join("a/kept/inner")).expect("dirs");
            if !b_first {
                fs::create_dir(root.join("b")).expect("dirs");
            }
            fs::write(root.join("a/kept/inner/f"), b"x").expect("file");
            let asked = std::cell::RefCell::new(Vec::new());
            let refuse_kept = |dir: &Path| {
                asked
                    .borrow_mut()
                    .push(dir.strip_prefix(&root).expect("below").to_path_buf());
                if dir.ends_with("kept") {
                    Err(std::io::Error::other("refused"))
                } else {
                    Ok(())
                }
            };
            let got = remove_tree_where(&root, &refuse_kept).expect_err("refused");
            assert_eq!(got.to_string(), "refused");
            assert!(root.join("a/kept/inner/f").exists());
            let asked = asked.into_inner();
            assert_eq!(asked.first().map(PathBuf::as_path), Some(Path::new("")));
            assert!(asked.contains(&PathBuf::from("a/kept")), "{asked:?}");
            assert!(!asked.contains(&PathBuf::from("a/kept/inner")), "{asked:?}");
            // `b` was entered, and so removed, exactly when it came first.
            assert_eq!(
                root.join("b").exists(),
                !asked.contains(&PathBuf::from("b")),
                "{asked:?}"
            );
            let refuse_top = |_: &Path| Err(std::io::Error::other("top"));
            remove_tree_where(&root, &refuse_top).expect_err("refused");
            assert!(root.join("a").exists());
            // The same tree for the count, whichever walk came first.
            fs::create_dir_all(root.join("b")).expect("dirs");
            let every = std::cell::Cell::new(0);
            let count = |_: &Path| {
                every.set(every.get() + 1);
                Ok(())
            };
            assert_eq!(
                remove_tree_where(&root, &count).expect("removed"),
                5,
                "b first: {b_first}"
            );
            assert_eq!(every.get(), 5);
            assert!(!root.exists());
        }
    }

    /// A top that ends in a slash, `.` or `..` names what a symlink there
    /// leads to, not the link: refused, and nothing is removed.
    #[test]
    fn removal_refuses_a_top_that_follows() {
        let scratch = Scratch::new("slash");
        let dir = scratch.0.join("d");
        fs::create_dir(&dir).expect("dir");
        let kept = scratch.0.join("kept");
        fs::create_dir_all(kept.join("sub")).expect("dirs");
        fs::write(kept.join("f"), b"x").expect("file");
        symlink(&kept, dir.join("l")).expect("symlink");
        let base = dir.join("l").into_os_string().into_string().expect("UTF-8");
        for tail in ["/", "//", "/.", "/./", "/..", "/sub/..", "/sub/../"] {
            let top = format!("{base}{tail}");
            let got = remove_tree(Path::new(&top));
            assert!(kept.join("f").exists(), "{top}: removed the target");
            assert!(kept.join("sub").exists(), "{top}: removed the target");
            assert_eq!(
                got.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::InvalidInput),
                "{top}"
            );
        }
    }

    /// The forms `remove_tree` refuses, without calling it on any of them.
    #[test]
    fn top_forms() {
        for refused in [
            "", "/", "//", ".", "..", "./", "a/", "a//", "a/.", "a/..", "/a/", "/a/.", "/a/..",
        ] {
            assert!(!names_itself(Path::new(refused)), "{refused:?}");
        }
        for taken in [
            "a", "/a", "./a", "../a", "a/./b", "a/../b", "a//b", "...", ".a", "a.", "a/.b",
        ] {
            assert!(names_itself(Path::new(taken)), "{taken:?}");
        }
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
            let run = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "ulimit -Sn 64 && exec \"$0\" --exact \"$1\" --nocapture --test-threads=1",
                ])
                .arg(exe)
                .arg("remove::tests::remove_tree_deep_under_low_nofile")
                .env(UNDER_LIMIT, "64")
                .output()
                .expect("re-run under the limit");
            let out = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success(), "{}: {out}", run.status);
            // A name that matches no test is a success of 0 tests.
            assert!(out.contains("test result: ok. 1 passed"), "{out}");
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

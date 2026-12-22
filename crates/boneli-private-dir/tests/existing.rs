//! `boneli_private_dir::existing` on real directories (ADR-078 D8,
//! ADR-100 D11): the rules of a private directory the operator made, and
//! its lock.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use boneli_private_dir::existing::{Existing, ExistingError, MAX_PATH_BYTES, open_existing};

/// A directory under `CARGO_TARGET_TMPDIR`, resolved, removed on drop.
/// `tag` is unique in this file.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("existing-{tag}-{}", std::process::id()));
        fs::create_dir_all(&path).expect("create the test's temp dir");
        TempDir(path.canonicalize().expect("resolve the test's temp dir"))
    }

    /// A directory `name` of mode `mode`.
    fn dir(&self, name: &str, mode: u32) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn refused(path: &Path) -> ExistingError {
    open_existing(path, &[]).expect_err("refused")
}

#[test]
fn a_private_directory_opens_and_nothing_else() {
    let tmp = TempDir::new("rules");
    let good = tmp.dir("good", 0o700);
    assert_eq!(open_existing(&good, &[]).expect("good").path(), good);
    assert_eq!(refused(Path::new("good")), ExistingError::NotAbsolute);
    assert_eq!(refused(Path::new("")), ExistingError::NotAbsolute);
    assert_eq!(
        refused(&tmp.dir("wide", 0o750)),
        ExistingError::Rule("is not of mode 0700")
    );
    let file = tmp.0.join("file");
    fs::write(&file, b"").expect("a file");
    assert_eq!(refused(&file), ExistingError::Rule("is not a directory"));
    let link = tmp.0.join("link");
    symlink(&good, &link).expect("a link");
    assert_eq!(refused(&link), ExistingError::Rule("is a symlink"));
    let missing = tmp.0.join("missing");
    assert_eq!(refused(&missing), ExistingError::Io(ErrorKind::NotFound));
    assert!(!missing.exists(), "nothing is created");
}

/// The bound is the kernel's own: at it the path is looked up, one byte
/// above it is refused before.
#[test]
fn a_path_is_at_most_4095_bytes() {
    let path = |len: usize| {
        let text = format!("/{}", "a/".repeat(len / 2));
        PathBuf::from(&text[..len])
    };
    assert_eq!(MAX_PATH_BYTES, 4_095);
    let at = path(MAX_PATH_BYTES);
    assert_eq!(at.as_os_str().len(), 4_095);
    assert_eq!(refused(&at), ExistingError::Io(ErrorKind::NotFound));
    assert_eq!(refused(&path(MAX_PATH_BYTES + 1)), ExistingError::TooLong);
}

/// The places it must lie outside of are compared resolved, and the error
/// names the first by its index.
#[test]
fn a_directory_inside_another_is_named_by_index() {
    let tmp = TempDir::new("inside");
    let (one, two) = (tmp.dir("one", 0o755), tmp.dir("two", 0o755));
    let inner = tmp.dir("two/inner", 0o700);
    let alias = tmp.0.join("alias");
    symlink(&two, &alias).expect("a link");
    let missing = tmp.0.join("missing");
    let inside = |outside: &[&Path]| open_existing(&inner, outside);
    assert_eq!(inside(&[&one, &two]), Err(ExistingError::Inside(1)));
    assert_eq!(inside(&[&alias, &two]), Err(ExistingError::Inside(0)));
    assert_eq!(inside(&[&inner]), Err(ExistingError::Inside(0)), "itself");
    assert!(inside(&[&one, &missing]).is_ok());
    // Named through a link above it, it opens as resolved.
    let named = alias.join("inner");
    assert_eq!(open_existing(&named, &[&one]).expect("open").path(), inner);
    assert_eq!(
        open_existing(&named, &[&one, &two]),
        Err(ExistingError::Inside(1))
    );
    // A name that only begins alike is another directory.
    let beside = tmp.dir("two-more", 0o700);
    assert!(open_existing(&beside, &[&two]).is_ok());
}

#[test]
fn the_lock_has_one_holder_and_is_no_link() {
    let tmp = TempDir::new("lock");
    let path = tmp.dir("dir", 0o700);
    let open = || -> Existing { open_existing(&path, &[]).expect("open") };
    assert!(!path.join("lock").exists(), "opening takes no lock");
    let first = open().take_lock().expect("the first");
    let mode = fs::metadata(path.join("lock")).expect("stat");
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert_eq!(open().take_lock().err(), Some(ExistingError::Locked));
    drop(first);
    drop(open().take_lock().expect("free again"));
    fs::remove_file(path.join("lock")).expect("rm");
    let elsewhere = tmp.0.join("elsewhere");
    symlink(&elsewhere, path.join("lock")).expect("a link");
    assert_eq!(open().take_lock().err(), Some(ExistingError::LockIsSymlink));
    assert!(!elsewhere.exists(), "nothing is made through the link");
}

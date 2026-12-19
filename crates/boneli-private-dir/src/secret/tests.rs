//! The secret-file rules on real files, and the owner rule on facts.

use super::*;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// The token bounds of `boneli-agent-claude-code`, as plain numbers: this
/// crate has no edge to it.
const MIN: usize = 27;
const MAX: usize = 8_192;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("boneli-secret-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create the scratch dir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod");
        Scratch(path)
    }

    /// A file `name` holding `bytes`, of mode `mode`.
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn token(len: usize) -> Vec<u8> {
    vec![b'a'; len]
}

fn read(path: &Path) -> Result<Vec<u8>, SecretFileError> {
    read_secret_file(path, MIN, MAX).map(|s| s.as_bytes().to_vec())
}

/// The plan's edge case `secret_file_rules` (ADR-106, D4).
#[test]
fn secret_file_rules() {
    let dir = Scratch::new();
    for mode in [0o600, 0o400] {
        let path = dir.file(&format!("ok-{mode:o}"), &token(40), mode);
        assert_eq!(read(&path), Ok(token(40)), "{mode:o}");
    }
    for mode in [
        0o640, 0o644, 0o700, 0o604, 0o620, 0o200, 0o000, 0o4600, 0o1600,
    ] {
        let path = dir.file(&format!("bad-{mode:o}"), &token(40), mode);
        assert_eq!(read(&path), Err(SecretFileError::Mode(mode)), "{mode:o}");
    }
    let target = dir.file("target", &token(40), 0o600);
    let link = dir.0.join("link");
    symlink(&target, &link).expect("symlink");
    assert_eq!(read(&link), Err(SecretFileError::Symlink));
    assert_eq!(read(&dir.0), Err(SecretFileError::NotRegular));
    for relative in ["token", "./token", "~/token", ""] {
        assert_eq!(
            read(Path::new(relative)),
            Err(SecretFileError::NotAbsolute),
            "{relative:?}"
        );
    }
    assert_eq!(
        read(&dir.0.join("absent")),
        Err(SecretFileError::Io(io::ErrorKind::NotFound))
    );

    // Sizes: empty, one under, at both bounds, one over; the newline.
    let empty = dir.file("empty", b"", 0o600);
    assert_eq!(read(&empty), Err(SecretFileError::TooShort { min: MIN }));
    let newline = dir.file("newline", b"\n", 0o600);
    assert_eq!(read(&newline), Err(SecretFileError::TooShort { min: MIN }));
    let short = dir.file("short", &token(MIN - 1), 0o600);
    assert_eq!(read(&short), Err(SecretFileError::TooShort { min: MIN }));
    let at_min = dir.file("min", &token(MIN), 0o600);
    assert_eq!(read(&at_min), Ok(token(MIN)));
    let at_max = dir.file("max", &token(MAX), 0o600);
    assert_eq!(read(&at_max), Ok(token(MAX)));
    let mut max_newline = token(MAX);
    max_newline.push(b'\n');
    let at_max_nl = dir.file("max-nl", &max_newline, 0o600);
    assert_eq!(read(&at_max_nl), Ok(token(MAX)));
    let over = dir.file("over", &token(MAX + 1), 0o600);
    assert_eq!(read(&over), Err(SecretFileError::TooLarge { max: MAX }));
    let mut over_nl = token(MAX + 1);
    over_nl.push(b'\n');
    let over_nl = dir.file("over-nl", &over_nl, 0o600);
    assert_eq!(read(&over_nl), Err(SecretFileError::TooLarge { max: MAX }));
    let huge = dir.file("huge", &token(1 << 20), 0o600);
    assert_eq!(read(&huge), Err(SecretFileError::TooLarge { max: MAX }));

    // Exactly one trailing newline goes; nothing else is trimmed.
    let mut one = token(40);
    one.push(b'\n');
    assert_eq!(read(&dir.file("one", &one, 0o600)), Ok(token(40)));
    let mut two = token(40);
    two.extend_from_slice(b"\n\n");
    let mut kept = token(40);
    kept.push(b'\n');
    assert_eq!(read(&dir.file("two", &two, 0o600)), Ok(kept));
    let mut crlf = token(40);
    crlf.extend_from_slice(b"\r\n");
    let mut kept = token(40);
    kept.push(b'\r');
    assert_eq!(read(&dir.file("crlf", &crlf, 0o600)), Ok(kept));
    let mut spaced = b" ".to_vec();
    spaced.extend(token(40));
    spaced.push(b' ');
    assert_eq!(
        read(&dir.file("spaced", &spaced, 0o600)),
        Ok(spaced.clone())
    );

    // The opened file: `open_secret_file` holds the same rules.
    assert!(open_secret_file(&at_min).is_ok());
    assert_eq!(
        open_secret_file(&link).map(|_| ()),
        Err(SecretFileError::Symlink)
    );
}

/// Another owner, which no test user can produce on a real file: the
/// rule on facts.
#[test]
fn secret_file_owner_rule() {
    let facts = SecretFacts {
        symlink: false,
        regular: true,
        uid: 1000,
        mode: 0o100_600,
    };
    assert_eq!(secret_file_problem(&facts, 1000), None);
    assert_eq!(
        secret_file_problem(&facts, 1001),
        Some(SecretFileError::Owner {
            owner: 1000,
            process: 1001
        })
    );
    assert_eq!(
        secret_file_problem(&SecretFacts { uid: 0, ..facts }, 1000),
        Some(SecretFileError::Owner {
            owner: 0,
            process: 1000
        })
    );
    // The type rules come before the owner.
    assert_eq!(
        secret_file_problem(
            &SecretFacts {
                symlink: true,
                uid: 0,
                ..facts
            },
            1000
        ),
        Some(SecretFileError::Symlink)
    );
    assert_eq!(
        secret_file_problem(
            &SecretFacts {
                regular: false,
                uid: 0,
                ..facts
            },
            1000
        ),
        Some(SecretFileError::NotRegular)
    );
}

/// No error text holds a byte of the file.
#[test]
fn errors_never_quote_the_file() {
    let dir = Scratch::new();
    let marker = b"SECRET-MARKER-0123456789-abcdefgh";
    let mut over = marker.repeat(300);
    over.truncate(MAX + 5);
    for (name, bytes, mode) in [
        ("mode", marker.to_vec(), 0o644),
        ("over", over, 0o600),
        ("short", marker[..10].to_vec(), 0o600),
    ] {
        let path = dir.file(name, &bytes, mode);
        let err = read(&path).expect_err(name);
        let text = format!("{err} {err:?}");
        assert!(!text.contains("SECRET"), "{name}: {text}");
    }
    let ok = read_secret_file(&dir.file("ok", marker, 0o600), MIN, MAX).expect("reads");
    assert!(!format!("{ok:?}").contains("SECRET"));
}

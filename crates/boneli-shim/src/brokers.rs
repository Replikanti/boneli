//! The forwarded broker sockets (ADR-050, D3): each must be a socket at
//! `BrokerName::socket_inside`, the path the adapter binds it at. The check
//! reads the entry with `symlink_metadata` only, so no broker sees a
//! connection, and logs one, before the program asks for it.

use std::fmt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use boneli_app::{BROKER_DIR, BrokerName};

/// Why a forwarded broker is refused.
#[derive(Debug)]
pub struct BrokerError {
    /// The socket's path.
    pub path: PathBuf,
    /// What is there instead.
    pub why: String,
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the broker socket {} {} (is the broker given to this sandbox?)",
            self.path.display(),
            self.why
        )
    }
}

/// The broker's socket inside the container.
pub fn socket(broker: &BrokerName) -> PathBuf {
    PathBuf::from(broker.socket_inside())
}

/// Checks that `broker`'s socket path is a socket, with the broker
/// directory at `dir` instead of [`BROKER_DIR`] (for the tests).
pub fn check_in(dir: &Path, broker: &BrokerName) -> Result<PathBuf, BrokerError> {
    let inside = socket(broker);
    let path = match inside.strip_prefix(BROKER_DIR) {
        Ok(rest) => dir.join(rest),
        Err(_) => inside,
    };
    let refuse = |why: String| BrokerError {
        path: path.clone(),
        why,
    };
    let kind = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta.file_type(),
        Err(e) => return Err(refuse(format!("cannot be read: {e}"))),
    };
    if kind.is_socket() {
        return Ok(path);
    }
    let what = if kind.is_symlink() {
        "a symlink"
    } else if kind.is_dir() {
        "a directory"
    } else if kind.is_file() {
        "a regular file"
    } else {
        "not a socket"
    };
    Err(refuse(format!("is {what}, not a socket")))
}

/// Checks `broker`'s socket at its path inside the container.
pub fn check(broker: &BrokerName) -> Result<PathBuf, BrokerError> {
    check_in(Path::new(BROKER_DIR), broker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn socket_kinds() {
        let dir = crate::test_dir("brokers");
        let name = |n: &str| BrokerName::parse(n).expect("a valid name");
        let _listener = UnixListener::bind(dir.join("live.sock")).expect("bind");
        // A socket without a listener is still a socket.
        drop(UnixListener::bind(dir.join("gone.sock")).expect("bind"));
        std::fs::write(dir.join("file.sock"), b"").expect("a file");
        std::fs::create_dir(dir.join("dir.sock")).expect("a directory");
        std::os::unix::fs::symlink(dir.join("live.sock"), dir.join("link.sock")).expect("a link");
        assert_eq!(
            check_in(&dir, &name("live")).expect("a socket"),
            dir.join("live.sock")
        );
        assert!(check_in(&dir, &name("gone")).is_ok());
        for (broker, said) in [
            ("file", "a regular file"),
            ("dir", "a directory"),
            ("link", "a symlink"),
            ("missing", "cannot be read"),
        ] {
            let e = check_in(&dir, &name(broker)).expect_err(broker);
            assert!(e.to_string().contains(said), "{broker}: {e}");
            assert_eq!(e.path, dir.join(format!("{broker}.sock")));
        }
        assert_eq!(
            socket(&name("egress")),
            Path::new("/run/boneli/egress.sock")
        );
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}

//! The App's private key file (ADR-014, D6).
//!
//! The key comes from a file, never from an environment variable, which
//! every child process would inherit. The file is read once, by
//! [`load_key`], under the one set of rules for secret files in
//! `boneli_private_dir::secret` (ADR-102, D4): an absolute path to a
//! regular file, not a symlink, owned by the process's uid, mode 0600 or
//! 0400. Disclosure is the threat; replacement is not (a swapped key only
//! signs JWTs GitHub refuses), so no ancestor directory is checked.

use std::fmt;
use std::path::Path;

use boneli_https::{KeyError, RsaSha256Key};
pub use boneli_private_dir::secret::SecretFileError;
use boneli_private_dir::secret::read_secret_file;

/// Why [`load_key`] refused. No variant carries key bytes or a parser's
/// quote of them.
#[derive(Debug)]
pub enum KeyFileError {
    /// The file breaks a rule of secret files, or could not be read; too
    /// large is longer than [`RsaSha256Key::MAX_PEM_LEN`] and one newline.
    File(SecretFileError),
    /// The content is not a key `RsaSha256Key` accepts.
    Key(KeyError),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFileError::File(e) => write!(f, "the key file: {e}"),
            KeyFileError::Key(e) => write!(f, "the key file holds no usable key: {e}"),
        }
    }
}

impl std::error::Error for KeyFileError {}

/// Reads the App key from `path` (see the module), at most
/// [`RsaSha256Key::MAX_PEM_LEN`] bytes and one newline, and parses it.
/// The buffer is wiped on every path ([`RsaSha256Key::from_pem`] wipes
/// what it is given).
pub fn load_key(path: &Path) -> Result<RsaSha256Key, KeyFileError> {
    let secret =
        read_secret_file(path, 1, RsaSha256Key::MAX_PEM_LEN).map_err(KeyFileError::File)?;
    let mut pem = secret.take();
    RsaSha256Key::from_pem(&mut pem).map_err(KeyFileError::Key)
}

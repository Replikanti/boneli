//! The transports `fetch_base` accepts (ADR-010, D5).
//!
//! A URL is checked before any process starts and reaches git only after
//! `--`, so it can never be read as an option. Only `https://` is a
//! production transport for a forge; `file://` serves the case repositories
//! of the case commands and the adapter's own tests.

use std::fmt;

/// Which URL forms `fetch_base` accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transports {
    /// `https://<host>/<path>` only. Production roots use this.
    Https,
    /// `https://` and `file:///<absolute path>`, for case repositories and
    /// for tests over local fixture repositories.
    HttpsAndFile,
}

/// Why a URL is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlProblem {
    /// Whitespace, a control character or NUL.
    Character,
    /// Not `https://` (lowercase), or `file://` where it is not accepted.
    Scheme,
    /// No host, or no `/` after it.
    Host,
    /// Userinfo (`@`) in the authority: credentials never ride in a URL.
    Userinfo,
    /// A `file://` URL with a host, a relative path, or a `.`, `..` or empty
    /// component.
    FilePath,
}

impl fmt::Display for UrlProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UrlProblem::Character => "the URL holds whitespace, a control character or NUL",
            UrlProblem::Scheme => "the URL's scheme is not an accepted transport",
            UrlProblem::Host => "the URL has no host or no path after it",
            UrlProblem::Userinfo => "the URL carries userinfo",
            UrlProblem::FilePath => {
                "a file URL must be file:/// and an absolute path without ., .. or empty components"
            }
        })
    }
}

/// Which accepted form a URL has. A push matches on it, because a repository
/// on the local disk runs its receiving side here (ADR-133).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remote {
    /// `https://<host>/<path>`.
    Https,
    /// `file:///<absolute path>`.
    File,
}

impl Transports {
    /// Whether `url` is accepted, and why not.
    pub fn check(self, url: &str) -> Result<(), UrlProblem> {
        self.remote(url).map(|_| ())
    }

    /// The form of `url` when it is accepted, and why not.
    pub(crate) fn remote(self, url: &str) -> Result<Remote, UrlProblem> {
        if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(UrlProblem::Character);
        }
        if let Some(rest) = url.strip_prefix("https://") {
            let (authority, _) = rest.split_once('/').ok_or(UrlProblem::Host)?;
            if authority.contains('@') {
                return Err(UrlProblem::Userinfo);
            }
            if authority.is_empty() {
                return Err(UrlProblem::Host);
            }
            return Ok(Remote::Https);
        }
        match (self, url.strip_prefix("file://")) {
            (Transports::HttpsAndFile, Some(path)) => {
                let absolute = path.strip_prefix('/').ok_or(UrlProblem::FilePath)?;
                let bad = absolute
                    .split('/')
                    .any(|c| c.is_empty() || c == "." || c == "..");
                if bad {
                    return Err(UrlProblem::FilePath);
                }
                Ok(Remote::File)
            }
            _ => Err(UrlProblem::Scheme),
        }
    }

    /// `GIT_ALLOW_PROTOCOL`.
    pub(crate) fn allow_protocol(self) -> &'static str {
        match self {
            Transports::Https => "https",
            Transports::HttpsAndFile => "https:file",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every accepted URL is `https://` or `file:///<absolute path>`, so
    /// "on the local disk" is `File` and nothing else (ADR-133).
    #[test]
    fn remote_names_the_accepted_form() {
        use Transports::{Https, HttpsAndFile};
        for transports in [Https, HttpsAndFile] {
            assert_eq!(transports.remote("https://h/r"), Ok(Remote::Https));
            // A path after a host stays the host's.
            assert_eq!(transports.remote("https://h/file:///x"), Ok(Remote::Https));
        }
        assert_eq!(HttpsAndFile.remote("file:///x"), Ok(Remote::File));
        assert_eq!(Https.remote("file:///x"), Err(UrlProblem::Scheme));
        for (url, problem) in [
            ("/x", UrlProblem::Scheme),
            ("x", UrlProblem::Scheme),
            ("./x", UrlProblem::Scheme),
            ("../x", UrlProblem::Scheme),
            ("~/x", UrlProblem::Scheme),
            ("file:/x", UrlProblem::Scheme),
            ("file:x", UrlProblem::Scheme),
            ("FILE:///x", UrlProblem::Scheme),
            ("ssh://h/x", UrlProblem::Scheme),
            ("host:x", UrlProblem::Scheme),
            ("ext::sh -c x", UrlProblem::Character),
            ("ext::x", UrlProblem::Scheme),
            ("file://host/x", UrlProblem::FilePath),
            ("file://~/x", UrlProblem::FilePath),
        ] {
            assert_eq!(HttpsAndFile.remote(url), Err(problem), "{url:?}");
            assert!(Https.remote(url).is_err(), "{url:?}");
        }
    }
}

//! The GitHub forge of a debug run (ADR-014; ADR-114, D4): the App read
//! from `[forge.github]`, its token source on the program's dial, the git
//! adapter's credentials from that source, and the rule that the replica's
//! repository is the forge's.
//!
//! - **One repository value.** The replica's `[repository] url` is what
//!   `DebugRequest.repo`, the agent, the verifier and the git credentials
//!   get, and the forge pushes to `forge.github.repository`'s git URL
//!   (ADR-023, D3). The run starts only when the two are the same bytes,
//!   `https://github.com/<owner>/<name>.git`: a case variant or another
//!   spelling of the same repository is refused, not normalized, since the
//!   credentials answer for exactly one URL (ADR-014, D3) and a second
//!   spelling would fetch without them and push with them.
//! - **Credentials for that URL only.** [`TokenCredentials`] gives the
//!   installation token's `Authorization` for the forge's own URL and
//!   `None` for every other (ADR-014, D3 and D12), so a fetch of anything
//!   else carries no token.
//! - **No token before it is needed.** The source mints its first token at
//!   the run's first fetch (`InstallationTokens` requests nothing until
//!   then), so a wrong App or installation fails at `fetch`, before any
//!   paid job. A dry run opens no App at all (ADR-114, D8).

use std::sync::Arc;

use boneli_app::RepoUrl;
use boneli_forge_github::{App, GitHubRepository, InstallationTokens, Limits, SystemClock};
use boneli_git_cli::Credentials;

use crate::config::ForgeKeys;
use crate::tls::KexRouter;

/// The App of `keys`: its key read once under the rules of secret files
/// (ADR-014, D6). The error names the key and never holds the key's bytes.
pub fn open_app(keys: &ForgeKeys) -> Result<App, String> {
    App::open(keys.client_id.clone(), keys.installation_id, &keys.key_file)
        .map_err(|e| format!("forge.github.key_file {e}"))
}

/// The token source of `app` for `keys.repository`, on the program's dial,
/// so the forge's own requests go through `tls.proxy` and take the key
/// exchange `tls.classical_hosts` gives `api.github.com` (ADR-016, D7).
/// Nothing is requested here.
pub fn open_tokens(app: App, keys: &ForgeKeys, dial: KexRouter) -> Arc<InstallationTokens> {
    Arc::new(InstallationTokens::open(
        app,
        keys.repository.clone(),
        Arc::new(dial),
        Arc::new(SystemClock),
        Limits::GITHUB,
    ))
}

/// Where the git credentials come from: the installation's token source.
/// A trait so the bridge is tested without GitHub.
pub trait TokenSource: Send + Sync {
    /// The one git URL the tokens are for.
    fn repository_url(&self) -> RepoUrl;
    /// The `Authorization` value for git over HTTPS; the error never holds
    /// a secret (ADR-014).
    fn git_authorization(&self) -> Result<String, String>;
}

impl TokenSource for InstallationTokens {
    fn repository_url(&self) -> RepoUrl {
        InstallationTokens::repository_url(self)
    }

    fn git_authorization(&self) -> Result<String, String> {
        InstallationTokens::git_authorization(self)
    }
}

/// The git adapter's credentials from the forge's token source, for its
/// own repository URL only: the bridge of `boneli-acceptance`'s live
/// forge test, here in the program.
pub struct TokenCredentials(pub Arc<dyn TokenSource>);

impl Credentials for TokenCredentials {
    fn authorization(&self, url: &RepoUrl) -> Result<Option<String>, String> {
        if *url == self.0.repository_url() {
            self.0.git_authorization().map(Some)
        } else {
            Ok(None)
        }
    }
}

impl std::fmt::Debug for TokenCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TokenCredentials")
            .field(&self.0.repository_url())
            .finish()
    }
}

/// Why the replica's repository is not the forge's, or `None` when it is,
/// byte for byte. The message names the two keys and the form, never a
/// value: a repository name is the operator's own, and a log travels
/// further than the file (ADR-114, D1).
pub fn repository_problem(replica: &RepoUrl, forge: &GitHubRepository) -> Option<String> {
    (*replica != forge.git_url()).then(|| {
        String::from(
            "[repository] url must be exactly the git URL of forge.github.repository, \
             https://github.com/<owner>/<name>.git, byte for byte: one repository value is \
             fetched, verified and pushed (ADR-114, D4)",
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SECRET: &str = "Basic eC1hY2Nlc3MtdG9rZW46Z2hzX3NlY3JldA==";

    /// A token source that counts its mints.
    pub(crate) struct Counting {
        pub(crate) url: RepoUrl,
        pub(crate) minted: AtomicUsize,
    }

    impl TokenSource for Counting {
        fn repository_url(&self) -> RepoUrl {
            self.url.clone()
        }

        fn git_authorization(&self) -> Result<String, String> {
            self.minted.fetch_add(1, Ordering::SeqCst);
            Ok(String::from(SECRET))
        }
    }

    fn repository() -> GitHubRepository {
        GitHubRepository::parse("owner/name").expect("a repository")
    }

    /// The plan's edge case: the forge URL gets the token, a case variant,
    /// the URL without `.git` or another repository gets none, and asks
    /// the source for nothing.
    #[test]
    fn credentials_only_for_the_forge_repository() {
        let source = Arc::new(Counting {
            url: repository().git_url(),
            minted: AtomicUsize::new(0),
        });
        let credentials = TokenCredentials(Arc::clone(&source) as Arc<dyn TokenSource>);
        let url = |text: &str| RepoUrl::new(String::from(text));
        assert_eq!(
            credentials.authorization(&url("https://github.com/owner/name.git")),
            Ok(Some(String::from(SECRET)))
        );
        assert_eq!(source.minted.load(Ordering::SeqCst), 1);
        for other in [
            "https://github.com/Owner/Name.git",
            "https://github.com/owner/name",
            "https://github.com/owner/name.git/",
            "https://github.com/owner/other.git",
            "http://github.com/owner/name.git",
            "git@github.com:owner/name.git",
        ] {
            assert_eq!(credentials.authorization(&url(other)), Ok(None), "{other}");
        }
        assert_eq!(source.minted.load(Ordering::SeqCst), 1);
        let shown = format!("{credentials:?}");
        assert!(!shown.contains(SECRET), "{shown}");
    }

    /// The plan's edge case: only the forge's git URL, byte for byte,
    /// passes; every other spelling is refused, and the message names the
    /// keys and the form, neither the replica's value nor the forge's
    /// repository (reviewer R5).
    #[test]
    fn forge_repository_must_be_the_replicas() {
        let forge = GitHubRepository::parse("acme/invoices").expect("a repository");
        let url = |text: &str| RepoUrl::new(String::from(text));
        assert_eq!(
            repository_problem(&url("https://github.com/acme/invoices.git"), &forge),
            None
        );
        for other in [
            "https://github.com/Acme/Invoices.git",
            "https://github.com/acme/invoices",
            "https://github.com/acme/invoices.git/",
            "http://github.com/acme/invoices.git",
            "git@github.com:acme/invoices.git",
            // Cyrillic а in the owner.
            "https://github.com/\u{430}cme/invoices.git",
        ] {
            let why = repository_problem(&url(other), &forge).expect("refused");
            assert!(
                why.contains("https://github.com/<owner>/<name>.git"),
                "{other}: {why}"
            );
            for value in ["acme", "invoices", "Acme", other] {
                assert!(!why.contains(value), "{other}: {value} in {why}");
            }
        }
    }
}

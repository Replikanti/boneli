//! The registry client (ADR-009, D9 to D12): manifests and blobs by
//! digest over the OCI distribution API, the token flow, registry
//! credentials (ADR-039), the host allowlist and redirects, error
//! classification and limits.
//!
//! - Every request goes to an allowlisted host: the registry's API host,
//!   one of its token hosts, or (for blob redirects only) a host under one
//!   of its redirect suffixes, matched on a dot boundary, or one of its
//!   exact redirect hosts, compared whole (ADR-035). `https` only,
//!   certificates verified by the `Dial` (D10).
//! - `Authorization` goes to the API host and port only (the token, or
//!   the credentials after the API host's own `Basic` challenge), and to
//!   an allowlisted token host the credentials on the token request only,
//!   after the API host's `Bearer` challenge named it; never to a
//!   redirect host (ADR-039, D2). Only `Client::send` writes the field,
//!   from the value its caller passes, so every fetch, the signature
//!   lookups included, follows one rule.
//! - No failure detail carries a secret: details name hosts, ports,
//!   digests and statuses, never a field value or body the server sent,
//!   and every detail a client returns is passed through
//!   [`BasicCredentials::redact`] and [`boneli_https::redact`] over the
//!   tokens it received (ADR-039, D4).
//! - Every byte used is checked against its digest: a document before it
//!   is parsed, a blob before it is renamed into place. A blob must be
//!   exactly its descriptor's size.
//! - One connection per attempt, no reuse, and a deadline per fetch:
//!   `setup + size / min_rate`, its token request and redirects included.
//!   A request gets a second attempt only when `boneli-http` refused it
//!   before writing it (input or the end of the stream, or a reset, on
//!   the new connection), a `GET` without a body under the same deadline
//!   (ADR-061, amending ADR-009 D11; ADR-066).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use boneli_http::{Connection, Method, RequestBody, RequestHead, ResponseHead, Target};
use boneli_https::{BasicCredentials, Dial, Sha256, Timed};

use crate::auth::{self, Scheme};
use crate::error::{Error, PullError, failed};
use crate::manifest::{self, Descriptor, Document, ImageConfig, Manifest};
use crate::reference::{Digest, Reference, RegistryHost, Repository};
use crate::url::{self, Url};

/// The most redirects a blob fetch follows, Go `net/http`'s limit (D10).
pub const MAX_REDIRECTS: usize = 10;

/// The port of a registry, token or redirect host without one.
const HTTPS_PORT: u16 = 443;

/// An allowlisted registry (D10), with its credentials if it has any
/// (ADR-039). `Debug` shows whether credentials are set, never them.
#[derive(Clone, PartialEq, Eq)]
pub struct Registry {
    name: String,
    api: (String, u16),
    auth_hosts: Vec<(String, u16)>,
    redirect_suffixes: Vec<String>,
    redirect_hosts: Vec<String>,
    credentials: Option<BasicCredentials>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("name", &self.name)
            .field("api", &self.api)
            .field("auth_hosts", &self.auth_hosts)
            .field("redirect_suffixes", &self.redirect_suffixes)
            .field("redirect_hosts", &self.redirect_hosts)
            .field(
                "credentials",
                &format_args!(
                    "{}",
                    if self.credentials.is_some() {
                        "[redacted]"
                    } else {
                        "None"
                    }
                ),
            )
            .finish()
    }
}

impl Registry {
    /// A registry:
    ///
    /// - `name`: the host an image name uses for it (`docker.io`);
    /// - `api_host`: the host, with an optional port, that serves `/v2/`
    ///   (`registry-1.docker.io`); an image name may use it too;
    /// - `auth_hosts`: the hosts a token realm may name;
    /// - `redirect_suffixes`: `.`-prefixed suffixes of the hosts a blob
    ///   request may be redirected to (`.docker.com`), matched on a dot
    ///   boundary, port 443 only. Exact hosts come from
    ///   [`Registry::with_redirect_hosts`]; this registry has none.
    ///
    /// Every host must pass the grammar of ADR-003.
    pub fn new(
        name: &str,
        api_host: &str,
        auth_hosts: &[&str],
        redirect_suffixes: &[&str],
    ) -> Result<Registry, Error> {
        let host = |text: &str| {
            url::host_port(text)
                .map(|(h, p)| (h, p.unwrap_or(HTTPS_PORT)))
                .map_err(|e| Error::InvalidRegistry(format!("{:?}: {e}", url::mask_userinfo(text))))
        };
        let (name, name_port) = host(name)?;
        if name_port != HTTPS_PORT || name.contains(':') {
            return Err(Error::InvalidRegistry(format!(
                "the name {name:?} must be a host without a port"
            )));
        }
        let mut suffixes = Vec::with_capacity(redirect_suffixes.len());
        for suffix in redirect_suffixes {
            let rest = suffix.strip_prefix('.').ok_or_else(|| {
                Error::InvalidRegistry(format!(
                    "redirect suffix {:?} must start with .",
                    url::mask_userinfo(suffix)
                ))
            })?;
            let (rest, port) = host(rest)?;
            if port != HTTPS_PORT || suffix.contains(':') {
                return Err(Error::InvalidRegistry(format!(
                    "redirect suffix {:?} must be a host without a port",
                    url::mask_userinfo(suffix)
                )));
            }
            suffixes.push(format!(".{rest}"));
        }
        Ok(Registry {
            name,
            api: host(api_host)?,
            auth_hosts: auth_hosts
                .iter()
                .map(|h| host(h))
                .collect::<Result<_, _>>()?,
            redirect_suffixes: suffixes,
            redirect_hosts: Vec::new(),
            credentials: None,
        })
    }

    /// Docker Hub, as measured on 2026-11-16: images under `docker.io`,
    /// the API at `registry-1.docker.io`, tokens from `auth.docker.io`,
    /// blobs redirected to `production.cloudfront.docker.com`. And, seen
    /// only in two `oci-acceptance` runs on GitHub-hosted x86_64 runners
    /// (2026-11-23 and 2026-11-24, #117) and in none of the measurement
    /// runs of 2026-11-24, blobs redirected to the S3 host
    /// `docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`, admitted
    /// as an exact host (ADR-035).
    pub fn docker_hub() -> Registry {
        Registry {
            name: "docker.io".to_owned(),
            api: ("registry-1.docker.io".to_owned(), HTTPS_PORT),
            auth_hosts: vec![("auth.docker.io".to_owned(), HTTPS_PORT)],
            redirect_suffixes: vec![".docker.com".to_owned()],
            redirect_hosts: vec![
                "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com".to_owned(),
            ],
            credentials: None,
        }
    }

    /// This registry with `hosts` as its exact redirect hosts, replacing
    /// any before: a blob request may also be redirected to one of them,
    /// compared whole, port 443 only (ADR-035). Each entry is a name in
    /// the grammar of ADR-003 as the URL parser returns it: lowercase, no
    /// port, no IP address, no leading `.` (that is a suffix, see
    /// [`Registry::new`]). An empty list admits no host.
    pub fn with_redirect_hosts(mut self, hosts: &[&str]) -> Result<Registry, Error> {
        let mut exact = Vec::with_capacity(hosts.len());
        for text in hosts {
            let refuse = |why: &str| {
                Error::InvalidRegistry(format!(
                    "redirect host {:?} must be {why}",
                    url::mask_userinfo(text)
                ))
            };
            if text.starts_with('.') {
                return Err(refuse("an exact host, not a suffix"));
            }
            let (host, port) = url::host_port(text).map_err(|e| {
                Error::InvalidRegistry(format!("{:?}: {e}", url::mask_userinfo(text)))
            })?;
            if port.is_some() {
                return Err(refuse("a name without a port"));
            }
            if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
                return Err(refuse("a name, not an IP address"));
            }
            if host != *text {
                return Err(refuse("lowercase"));
            }
            exact.push(host);
        }
        self.redirect_hosts = exact;
        Ok(self)
    }

    /// This registry with `credentials`, replacing any before (ADR-039,
    /// D2): sent to its API host after that host's own `Basic` challenge,
    /// or to one of its token hosts on the token request after the API
    /// host's `Bearer` challenge named it; never to a redirect host,
    /// another registry or a proxy. Where they come from is the
    /// composition root's business (ADR-039, D3): a file under ADR-014
    /// D6's rules, never the environment, the command line or an image
    /// name.
    pub fn with_credentials(mut self, credentials: BasicCredentials) -> Registry {
        self.credentials = Some(credentials);
        self
    }

    /// The name images use for this registry.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the registry host of an image name is this registry: its
    /// name without a port, or its API host with no port or the API port.
    fn serves(&self, host: &RegistryHost) -> bool {
        match host.port() {
            None => host.host() == self.name || host.host() == self.api.0,
            Some(port) => host.host() == self.api.0 && port == self.api.1,
        }
    }

    /// Whether an image name could mean either of the two: one's name or
    /// API host, its port aside, is the other's. [`select`] takes the first
    /// that serves a host, so a signature rule on the name of the second
    /// would not be asked of such an image.
    pub fn shares_a_host(&self, other: &Registry) -> bool {
        [&self.name, &self.api.0]
            .into_iter()
            .any(|host| *host == other.name || *host == other.api.0)
    }

    fn is_api(&self, url: &Url) -> bool {
        url.host == self.api.0 && url.port == self.api.1
    }

    /// Whether a blob request may go to `url`: the API host, or on port
    /// 443 a host strictly under a redirect suffix or equal to an exact
    /// redirect host (ADR-035). A suffix starts with `.` and a host never
    /// does (ADR-003 grammar), so `ends_with` alone means strictly under,
    /// on a label boundary.
    fn redirect_allowed(&self, url: &Url) -> bool {
        self.is_api(url)
            || (url.port == HTTPS_PORT
                && (self
                    .redirect_suffixes
                    .iter()
                    .any(|s| url.host.ends_with(s.as_str()))
                    || self.redirect_hosts.contains(&url.host)))
    }

    fn api_url(&self, target: String) -> Url {
        Url {
            host: self.api.0.clone(),
            port: self.api.1,
            target,
        }
    }
}

/// The registry for `reference`: the one its host names, or `default`
/// when the name has no host. A host that no registry serves is refused.
pub fn select<'r>(
    registries: &'r [Registry],
    default: &'r Registry,
    reference: &Reference,
) -> Result<&'r Registry, PullError> {
    match reference.registry() {
        None => Ok(default),
        Some(host) => registries.iter().find(|r| r.serves(host)).ok_or_else(|| {
            failed(format!(
                "the registry {:?} is not on the allowlist",
                match host.port() {
                    Some(port) => format!("{}:{port}", host.host()),
                    None => host.host().to_owned(),
                }
            ))
        }),
    }
}

/// The limits of the registry client (D12). No defaults; a zero is
/// refused, and every limit is inclusive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchLimits {
    document: boneli_json::Limits,
    max_token_bytes: usize,
    max_head_bytes: usize,
    max_headers: usize,
    max_layers: usize,
    max_blob_bytes: u64,
    max_pull_bytes: u64,
}

impl FetchLimits {
    /// - `document`: an index, manifest or config: bytes, depth, values;
    /// - `max_token_bytes`: a token response body;
    /// - `max_head_bytes`, `max_headers`: a response head;
    /// - `max_layers`: layers of a manifest;
    /// - `max_blob_bytes`: a blob's descriptor size, checked before the
    ///   request;
    /// - `max_pull_bytes`: the descriptor sizes of a manifest's config and
    ///   layers, summed: what one pull downloads, checked when the
    ///   manifest is read.
    pub fn new(
        document: boneli_json::Limits,
        max_token_bytes: usize,
        max_head_bytes: usize,
        max_headers: usize,
        max_layers: usize,
        max_blob_bytes: u64,
        max_pull_bytes: u64,
    ) -> Result<FetchLimits, Error> {
        for (value, what) in [
            (max_token_bytes as u64, "max_token_bytes"),
            (max_head_bytes as u64, "max_head_bytes"),
            (max_headers as u64, "max_headers"),
            (max_layers as u64, "max_layers"),
            (max_blob_bytes, "max_blob_bytes"),
            (max_pull_bytes, "max_pull_bytes"),
        ] {
            if value == 0 {
                return Err(Error::InvalidLimits(what));
            }
        }
        Ok(FetchLimits {
            document,
            max_token_bytes,
            max_head_bytes,
            max_headers,
            max_layers,
            max_blob_bytes,
            max_pull_bytes,
        })
    }

    /// The limits of an index, manifest or config.
    pub(crate) fn document_limits(&self) -> &boneli_json::Limits {
        &self.document
    }

    /// Layers of a manifest.
    pub(crate) fn max_layers(&self) -> usize {
        self.max_layers
    }

    fn token(&self) -> Result<boneli_json::Limits, PullError> {
        boneli_json::Limits::new(
            self.max_token_bytes,
            self.document.max_depth(),
            self.document.max_values(),
        )
        .map_err(|e| failed(format!("token limits: {e}")))
    }

    fn http(&self) -> Result<boneli_http::Limits, PullError> {
        // Body sizes are checked by the client against what it expects.
        boneli_http::Limits::new(self.max_head_bytes, self.max_headers, u64::MAX)
            .map_err(|e| failed(format!("HTTP limits: {e}")))
    }
}

/// The time limits of the registry client (D12). No defaults; a zero is
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    io: Duration,
    setup: Duration,
    min_rate: u64,
}

impl Timeouts {
    /// - `io`: each read and write;
    /// - `setup` and `min_rate` (bytes per second): the deadline of a
    ///   fetch of `size` bytes is `setup + size / min_rate`.
    pub fn new(io: Duration, setup: Duration, min_rate: u64) -> Result<Timeouts, Error> {
        if io.is_zero() {
            return Err(Error::InvalidLimits("io"));
        }
        if setup.is_zero() {
            return Err(Error::InvalidLimits("setup"));
        }
        if min_rate == 0 {
            return Err(Error::InvalidLimits("min_rate"));
        }
        Ok(Timeouts {
            io,
            setup,
            min_rate,
        })
    }

    fn deadline(&self, size: u64) -> Result<Instant, PullError> {
        let nanos = u128::from(size) * 1_000_000_000 / u128::from(self.min_rate);
        u64::try_from(nanos)
            .ok()
            .map(Duration::from_nanos)
            .and_then(|transfer| self.setup.checked_add(transfer))
            .and_then(|total| Instant::now().checked_add(total))
            .ok_or_else(|| failed(format!("no deadline for a fetch of {size} bytes")))
    }
}

/// A fetched document: its bytes, checked against its digest, and the
/// response's `Content-Type`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// The body.
    pub bytes: Vec<u8>,
    /// The `Content-Type`, if the response had a readable one.
    pub content_type: Option<String>,
}

/// An image resolved to the manifest for its platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The index the reference named, if it named one.
    pub index: Option<Digest>,
    /// The digest of the platform's manifest.
    pub manifest_digest: Digest,
    /// The platform's manifest.
    pub manifest: Manifest,
    /// Its config.
    pub config: ImageConfig,
}

/// Where [`Client::resolve_with`] keeps the documents it fetched: indexes,
/// manifests and configs, by digest. The store keeps them on disk and
/// re-hashes them on every read (ADR-009, D8).
pub(crate) trait Documents {
    /// The document `digest`, if it is kept and its bytes still hash to it.
    fn get(&mut self, digest: &Digest) -> Result<Option<Fetched>, PullError>;
    /// Keeps the document `digest`, whose bytes were checked against it.
    fn put(&mut self, digest: &Digest, fetched: &Fetched) -> Result<(), PullError>;
}

/// Keeps nothing: every document is fetched.
struct NoDocuments;

impl Documents for NoDocuments {
    fn get(&mut self, _: &Digest) -> Result<Option<Fetched>, PullError> {
        Ok(None)
    }

    fn put(&mut self, _: &Digest, _: &Fetched) -> Result<(), PullError> {
        Ok(())
    }
}

/// What one exchange ended in.
enum Step<T> {
    Done(T),
    Unauthorized(Result<Scheme, String>),
    Redirect(Url),
}

/// What is being fetched, for error classification (D11).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Manifest,
    Blob,
    /// A signature tag, a referrers listing or a signature blob (ADR-029):
    /// a second `401` is `Failed`, never `NotFound`.
    Signature,
}

/// A tag a signature lookup reads, built only from a digest (ADR-029):
/// cosign's `sha256-<hex>.sig` and `sha256-<hex>.att` (ADR-036), or the
/// referrers tag schema's `sha256-<hex>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureTag {
    /// `sha256-<hex>.sig`.
    Sig(Digest),
    /// `sha256-<hex>`, the fallback when the referrers API answers `404`.
    Referrers(Digest),
    /// `sha256-<hex>.att`, cosign's attestations (ADR-036).
    Att(Digest),
}

impl SignatureTag {
    fn text(self) -> String {
        match self {
            SignatureTag::Sig(d) => format!("sha256-{}.sig", d.hex()),
            SignatureTag::Referrers(d) => format!("sha256-{}", d.hex()),
            SignatureTag::Att(d) => format!("sha256-{}.att", d.hex()),
        }
    }
}

/// A client for one pull from one registry: it holds the `Authorization`
/// value for the API host, a token or the registry's credentials, which
/// is reused within the pull and set again once per fetch on a `401` (D9;
/// ADR-039, D2).
pub struct Client<'a> {
    registry: &'a Registry,
    dial: &'a dyn Dial,
    limits: &'a FetchLimits,
    timeouts: &'a Timeouts,
    /// `Bearer <token>` or `Basic <credentials>`, for the API host only.
    authorization: Option<String>,
    /// Every token received, for [`Client::redact`].
    tokens: Vec<String>,
    /// The API host answered a request with a document, a blob or a
    /// redirect to one: the repository exists.
    authorized: bool,
}

impl<'a> Client<'a> {
    /// A client without a token.
    pub fn new(
        registry: &'a Registry,
        dial: &'a dyn Dial,
        limits: &'a FetchLimits,
        timeouts: &'a Timeouts,
    ) -> Client<'a> {
        Client {
            registry,
            dial,
            limits,
            timeouts,
            authorization: None,
            tokens: Vec::new(),
            authorized: false,
        }
    }

    /// Resolves `reference` to its platform's manifest and config: the
    /// document it names; if that is an index, the one entry for the
    /// platform and its manifest; then the config, once every layer is
    /// within `max_blob_bytes` and the config and layers together within
    /// `max_pull_bytes`. The config must list one `diff_id` per layer, and
    /// its platform must be the requested one: for a manifest named
    /// directly a mismatch is `NotFound`, for one selected from an index
    /// it is `Failed`, because the index said otherwise.
    pub fn resolve(&mut self, reference: &Reference) -> Result<Resolved, PullError> {
        let result = self.resolve_with(reference, &mut NoDocuments);
        result.map_err(|e| self.redact(e))
    }

    /// `e` with every run of the registry's credentials and of every
    /// token this client received taken out of its detail (ADR-039, D4):
    /// the backstop for text a server that holds them chose, such as a
    /// host it redirected to or a signature it served.
    pub(crate) fn redact(&self, e: PullError) -> PullError {
        let clean = |detail: String| {
            let detail = match &self.registry.credentials {
                Some(credentials) => credentials.redact(&detail),
                None => detail,
            };
            let tokens: Vec<&str> = self.tokens.iter().map(String::as_str).collect();
            boneli_https::redact(&detail, &tokens)
        };
        match e {
            PullError::NotFound(detail) => PullError::NotFound(clean(detail)),
            PullError::Failed(detail) => PullError::Failed(clean(detail)),
        }
    }

    /// The `Authorization` value for a request to `url`: the token or the
    /// credentials, to the API host only (ADR-039, D2).
    fn api_authorization(&self, url: &Url) -> Option<&str> {
        self.authorization
            .as_deref()
            .filter(|_| self.registry.is_api(url))
    }

    /// [`Client::resolve`], taking each document from `documents` when it
    /// is kept there and keeping every one it fetches.
    pub(crate) fn resolve_with(
        &mut self,
        reference: &Reference,
        documents: &mut dyn Documents,
    ) -> Result<Resolved, PullError> {
        let repo = reference.repository();
        let digest = reference.digest();
        let platform = reference.platform();
        let top = self.kept_document(documents, repo, digest, None, &|_| true)?;
        let (index, manifest_digest, manifest) = match top {
            Document::Manifest(m) => (None, *digest, m),
            Document::Index(index) => {
                let entry = manifest::select(&index, platform)?;
                let d = entry.descriptor.clone();
                let usable = |doc: &Document| matches!(doc, Document::Manifest(m) if m.media_type == d.media_type);
                match self.kept_document(documents, repo, &d.digest, Some(d.size), &usable)? {
                    Document::Manifest(m) if m.media_type == d.media_type => {
                        (Some(*digest), d.digest, m)
                    }
                    Document::Manifest(m) => {
                        return Err(failed(format!(
                            "manifest {} is {:?}, but the index says {:?}",
                            d.digest, m.media_type, d.media_type
                        )));
                    }
                    Document::Index(_) => {
                        return Err(failed(format!(
                            "manifest {} is a nested index, which is refused",
                            d.digest
                        )));
                    }
                }
            }
        };
        for layer in &manifest.layers {
            self.check_blob_size(&layer.descriptor)?;
        }
        self.check_pull_size(&manifest)?;
        let config = self.get_config(documents, repo, &manifest.config)?;
        if config.diff_ids.len() != manifest.layers.len() {
            return Err(failed(format!(
                "config {} lists {} diff_ids for {} layers",
                manifest.config.digest,
                config.diff_ids.len(),
                manifest.layers.len()
            )));
        }
        if !platform.matches(&config.os, &config.architecture, config.variant.as_deref()) {
            let detail = format!(
                "config {} is for {}/{}{}, not {platform}",
                manifest.config.digest,
                config.os,
                config.architecture,
                config
                    .variant
                    .as_deref()
                    .map(|v| format!("/{v}"))
                    .unwrap_or_default()
            );
            return Err(match index {
                None => PullError::NotFound(detail),
                Some(_) => failed(detail),
            });
        }
        Ok(Resolved {
            index,
            manifest_digest,
            manifest,
            config,
        })
    }

    /// The index or manifest `digest`, parsed: from `documents` when the
    /// kept copy parses and is `usable` here, otherwise fetched, and kept
    /// only when it parses and is `usable`. The bytes of a kept copy are
    /// its digest's (re-hashed on read), but its `.type` is what the
    /// response it was fetched with said, and another repository or a
    /// signature lookup may have served the same bytes with another type
    /// (review of #57 PR 3): such a copy is fetched again from this
    /// repository and replaced, never trusted, and a document this pull
    /// cannot use is never kept, so it cannot spoil another image's pull.
    fn kept_document(
        &mut self,
        documents: &mut dyn Documents,
        repo: &Repository,
        digest: &Digest,
        size: Option<u64>,
        usable: &dyn Fn(&Document) -> bool,
    ) -> Result<Document, PullError> {
        if let Some(kept) = documents.get(digest)?
            && let Ok(doc) = self.document(&kept, digest)
            && usable(&doc)
        {
            return Ok(doc);
        }
        let fetched = self.fetch_manifest(repo, digest, size)?;
        let doc = self.document(&fetched, digest)?;
        if usable(&doc) {
            documents.put(digest, &fetched)?;
        }
        Ok(doc)
    }

    fn document(&self, fetched: &Fetched, digest: &Digest) -> Result<Document, PullError> {
        manifest::parse_document(
            &fetched.bytes,
            fetched.content_type.as_deref(),
            &self.limits.document,
            self.limits.max_layers,
        )
        .map_err(|e| failed(format!("manifest {digest}: {e}")))
    }

    /// Fetches the index or manifest `digest`; `size` is its exact size
    /// when a descriptor gave it. The body is at most the document limit
    /// and must hash to `digest`. A `404` on the manifest the reference
    /// named (`size` is `None`), or a `401` with a fresh token before
    /// anything was authorized, is `NotFound`; a `404` on a manifest an
    /// index named (`size` is its descriptor's) is `Failed`, because the
    /// index says it exists (D11).
    pub fn get_manifest(
        &mut self,
        repo: &Repository,
        digest: &Digest,
        size: Option<u64>,
    ) -> Result<Fetched, PullError> {
        let result = self.fetch_manifest(repo, digest, size);
        result.map_err(|e| self.redact(e))
    }

    /// [`Client::get_manifest`] without the redaction, which the caller
    /// of a whole pull applies once.
    fn fetch_manifest(
        &mut self,
        repo: &Repository,
        digest: &Digest,
        size: Option<u64>,
    ) -> Result<Fetched, PullError> {
        let max = self.limits.document.max_bytes() as u64;
        if let Some(size) = size
            && size > max
        {
            return Err(failed(format!(
                "manifest {digest} has {size} bytes, more than the limit of {max}"
            )));
        }
        let deadline = self.timeouts.deadline(size.unwrap_or(max))?;
        let url = self
            .registry
            .api_url(format!("/v2/{repo}/manifests/{digest}"));
        let what = format!("manifest {digest}");
        let mut fresh = false;
        loop {
            let step = self.send(
                &url,
                Some(manifest::ACCEPT),
                self.api_authorization(&url),
                deadline,
                |head, body| match head.status {
                    200 => {
                        let bytes = read_document(body, size, max, &what)?;
                        if Digest::of(&bytes) != *digest {
                            return Err(failed(format!(
                                "{what} does not match its digest; got {}",
                                Digest::of(&bytes)
                            )));
                        }
                        let content_type = head
                            .headers
                            .get("content-type")
                            .and_then(|v| std::str::from_utf8(v).ok())
                            .map(str::to_owned);
                        Ok(Step::Done(Fetched {
                            bytes,
                            content_type,
                        }))
                    }
                    401 => Ok(Step::Unauthorized(challenge(head))),
                    404 => {
                        let detail = format!("{} has no {what} in {repo} (404)", url.host);
                        Err(match size {
                            None => PullError::NotFound(detail),
                            Some(_) => failed(format!("{detail}, but the index names it")),
                        })
                    }
                    status => Err(status_error(&url, status, &what)),
                },
            )?;
            match step {
                Step::Done(fetched) => {
                    self.authorized = true;
                    return Ok(fetched);
                }
                Step::Unauthorized(c) => {
                    self.reauthenticate(c, repo, deadline, &mut fresh, Kind::Manifest, &what)?
                }
                Step::Redirect(_) => {
                    return Err(failed(format!("{what}: an unexpected redirect")));
                }
            }
        }
    }

    /// Fetches the document a signature tag names (ADR-029): `200` gives
    /// its bytes, at most the document limit, which the caller hashes;
    /// `404` gives `None`; every other status, and a redirect, fails.
    pub(crate) fn get_tag_document(
        &mut self,
        repo: &Repository,
        tag: SignatureTag,
        accept: &str,
    ) -> Result<Option<Fetched>, PullError> {
        let url = self
            .registry
            .api_url(format!("/v2/{repo}/manifests/{}", tag.text()));
        let what = format!("tag {}", tag.text());
        self.get_optional_document(repo, &url, accept, &what)
    }

    /// The referrers of `digest` (OCI 1.1): `200` gives the listing, at
    /// most the document limit; `404` gives `None`, a registry without the
    /// API, whose caller falls back to the tag schema; every other status,
    /// and a redirect, fails.
    pub(crate) fn get_referrers(
        &mut self,
        repo: &Repository,
        digest: &Digest,
    ) -> Result<Option<Fetched>, PullError> {
        let url = self
            .registry
            .api_url(format!("/v2/{repo}/referrers/{digest}"));
        let what = format!("the referrers of {digest}");
        self.get_optional_document(repo, &url, manifest::OCI_INDEX, &what)
    }

    /// One document from the API host that may be absent: `200` (at most
    /// the document limit), `404` as `None`, the token flow of D9 with a
    /// second `401` `Failed` (D11), nothing else.
    fn get_optional_document(
        &mut self,
        repo: &Repository,
        url: &Url,
        accept: &str,
        what: &str,
    ) -> Result<Option<Fetched>, PullError> {
        let max = self.limits.document.max_bytes() as u64;
        let deadline = self.timeouts.deadline(max)?;
        let mut fresh = false;
        loop {
            let authorization = self.api_authorization(url);
            let step =
                self.send(
                    url,
                    Some(accept),
                    authorization,
                    deadline,
                    |head, body| match head.status {
                        200 => {
                            let bytes = read_document(body, None, max, what)?;
                            let content_type = head
                                .headers
                                .get("content-type")
                                .and_then(|v| std::str::from_utf8(v).ok())
                                .map(str::to_owned);
                            Ok(Step::Done(Some(Fetched {
                                bytes,
                                content_type,
                            })))
                        }
                        404 => Ok(Step::Done(None)),
                        401 => Ok(Step::Unauthorized(challenge(head))),
                        status => Err(status_error(url, status, what)),
                    },
                )?;
            match step {
                Step::Done(fetched) => {
                    self.authorized = true;
                    return Ok(fetched);
                }
                Step::Unauthorized(c) => {
                    self.reauthenticate(c, repo, deadline, &mut fresh, Kind::Signature, what)?
                }
                Step::Redirect(_) => {
                    return Err(failed(format!("{what}: an unexpected redirect")));
                }
            }
        }
    }

    /// Fetches the blob `descriptor` into memory (ADR-029): a size above
    /// `max` is refused before any request; the body must be exactly the
    /// descriptor's size and digest. Redirects as for every blob (D10).
    pub(crate) fn get_small_blob(
        &mut self,
        repo: &Repository,
        descriptor: &Descriptor,
        max: u64,
    ) -> Result<Fetched, PullError> {
        if descriptor.size > max {
            return Err(failed(format!(
                "blob {} has {} bytes, more than the limit of {max}",
                descriptor.digest, descriptor.size
            )));
        }
        let mut bytes = Vec::new();
        self.fetch_blob(repo, descriptor, &mut bytes)?;
        Ok(Fetched {
            bytes,
            content_type: None,
        })
    }

    /// Fetches the blob `descriptor` into a temporary file next to `dest`
    /// and renames it to `dest` only when it is exactly `size` bytes that
    /// hash to its digest; on any error the temporary file is removed and
    /// `dest` is untouched. A size above `max_blob_bytes` is refused before
    /// any request. Returns the file, open for reading at its start, so a
    /// caller reads the bytes it checked even if another process replaces
    /// or removes `dest` meanwhile.
    pub fn get_blob(
        &mut self,
        repo: &Repository,
        descriptor: &Descriptor,
        dest: &Path,
    ) -> Result<File, PullError> {
        self.check_blob_size(descriptor)?;
        let io_err = |what: &str, path: &Path, e: io::Error| {
            failed(format!("{what} {} failed: {e}", path.display()))
        };
        let dir = dest
            .parent()
            .ok_or_else(|| failed(format!("{} has no parent", dest.display())))?;
        let name = crate::layers::temporary_name().map_err(|e| failed(e.to_string()))?;
        let temp = dir.join(name);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| io_err("creating", &temp, e))?;
        let result = self
            .fetch_blob(repo, descriptor, &mut file)
            .and_then(|()| file.sync_all().map_err(|e| io_err("syncing", &temp, e)))
            .and_then(|()| fs::rename(&temp, dest).map_err(|e| io_err("renaming", dest, e)))
            .and_then(|()| {
                File::open(dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| io_err("syncing", dir, e))
            })
            .and_then(|()| {
                file.seek(SeekFrom::Start(0))
                    .map(|_| ())
                    .map_err(|e| io_err("rewinding", dest, e))
            });
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result.map(|()| file).map_err(|e| self.redact(e))
    }

    fn check_blob_size(&self, descriptor: &Descriptor) -> Result<(), PullError> {
        if descriptor.size > self.limits.max_blob_bytes {
            return Err(failed(format!(
                "blob {} has {} bytes, more than the limit of {}",
                descriptor.digest, descriptor.size, self.limits.max_blob_bytes
            )));
        }
        Ok(())
    }

    /// The config and layer descriptor sizes of `manifest`, summed, must be
    /// at most `max_pull_bytes`; a sum that does not fit in a `u64` is
    /// over it. Checked before the config or any layer is requested, so
    /// compressed-side padding that decodes to nothing (D7 charges only
    /// decoded bytes) cannot make a pull download more (D12).
    fn check_pull_size(&self, manifest: &Manifest) -> Result<(), PullError> {
        let max = self.limits.max_pull_bytes;
        let total = manifest
            .layers
            .iter()
            .try_fold(manifest.config.size, |sum, layer| {
                sum.checked_add(layer.descriptor.size)
            });
        match total {
            Some(total) if total <= max => Ok(()),
            Some(total) => Err(failed(format!(
                "the image's config and {} layers have {total} bytes, more than the limit of {max}",
                manifest.layers.len()
            ))),
            None => Err(failed(format!(
                "the image's config and {} layers have more bytes than a u64 holds, more than the limit of {max}",
                manifest.layers.len()
            ))),
        }
    }

    /// Fetches and parses a config, or takes it from `documents`; its size
    /// is held to the document limit before the request.
    fn get_config(
        &mut self,
        documents: &mut dyn Documents,
        repo: &Repository,
        descriptor: &Descriptor,
    ) -> Result<ImageConfig, PullError> {
        let max = self.limits.document.max_bytes() as u64;
        if descriptor.size > max {
            return Err(failed(format!(
                "config {} has {} bytes, more than the limit of {max}",
                descriptor.digest, descriptor.size
            )));
        }
        let bytes = match documents.get(&descriptor.digest)? {
            Some(kept) => kept.bytes,
            None => {
                let mut bytes = Vec::new();
                self.fetch_blob(repo, descriptor, &mut bytes)?;
                let fetched = Fetched {
                    bytes,
                    content_type: None,
                };
                documents.put(&descriptor.digest, &fetched)?;
                fetched.bytes
            }
        };
        manifest::parse_config(&bytes, &self.limits.document)
            .map_err(|e| failed(format!("config {}: {e}", descriptor.digest)))
    }

    /// Streams the blob into `sink` while it hashes it, following up to
    /// `MAX_REDIRECTS` redirects to allowed hosts. The body must be exactly
    /// the descriptor's size and hash to its digest.
    fn fetch_blob(
        &mut self,
        repo: &Repository,
        descriptor: &Descriptor,
        sink: &mut dyn Write,
    ) -> Result<(), PullError> {
        self.check_blob_size(descriptor)?;
        let digest = descriptor.digest;
        let deadline = self.timeouts.deadline(descriptor.size)?;
        let what = format!("blob {digest}");
        let mut url = self.registry.api_url(format!("/v2/{repo}/blobs/{digest}"));
        let mut redirects = 0;
        let mut fresh = false;
        loop {
            let to_api = self.registry.is_api(&url);
            // A redirect host gets nothing (ADR-039, D2), and its `401` is
            // a status like any other: only the API host's own challenge
            // makes the client authenticate.
            let authorization = self.api_authorization(&url);
            let step = self.send(&url, None, authorization, deadline, |head, body| {
                match head.status {
                    200 => {
                        copy_exact(body, sink, descriptor, &what)?;
                        Ok(Step::Done(()))
                    }
                    301 | 302 | 303 | 307 | 308 => {
                        let location = single(head, "location").ok_or_else(|| {
                            failed(format!("{what}: a redirect without one Location"))
                        })?;
                        // The Location is the server's text: never echoed.
                        let next = url
                            .join(location)
                            .map_err(|e| failed(format!("{what}: a redirect refused: {e}")))?;
                        Ok(Step::Redirect(next))
                    }
                    401 if to_api => Ok(Step::Unauthorized(challenge(head))),
                    status => Err(status_error(&url, status, &what)),
                }
            })?;
            match step {
                Step::Done(()) => {
                    if to_api {
                        self.authorized = true;
                    }
                    return Ok(());
                }
                Step::Redirect(next) => {
                    if to_api {
                        self.authorized = true;
                    }
                    redirects += 1;
                    if redirects > MAX_REDIRECTS {
                        return Err(failed(format!(
                            "{what}: more than {MAX_REDIRECTS} redirects"
                        )));
                    }
                    if !self.registry.redirect_allowed(&next) {
                        return Err(failed(format!(
                            "{what}: redirect to {}:{} is not on the allowlist",
                            next.host, next.port
                        )));
                    }
                    url = next;
                }
                Step::Unauthorized(c) => {
                    self.reauthenticate(c, repo, deadline, &mut fresh, Kind::Blob, &what)?;
                    url = self.registry.api_url(format!("/v2/{repo}/blobs/{digest}"));
                }
            }
        }
    }

    /// After a `401` from the API host: authenticates once per fetch
    /// (`fresh`). A `Bearer` challenge fetches a token, with the
    /// registry's credentials on the token request when it has any; a
    /// `Basic` one sets the credentials for the API host, and without
    /// credentials fails (ADR-039, D2). A second `401` after credentials
    /// went to the API host is `Failed`, the credentials refused; after a
    /// token it is `NotFound` for a manifest before anything was
    /// authorized (Docker Hub's answer for an unknown repository, D11),
    /// `Failed` otherwise.
    fn reauthenticate(
        &mut self,
        challenge: Result<Scheme, String>,
        repo: &Repository,
        deadline: Instant,
        fresh: &mut bool,
        kind: Kind,
        what: &str,
    ) -> Result<(), PullError> {
        let api = self.registry.api.0.clone();
        if *fresh {
            if self
                .authorization
                .as_deref()
                .is_some_and(|a| a.starts_with("Basic "))
            {
                return Err(failed(format!(
                    "{what}: {api} refused the configured credentials for {repo} (401)"
                )));
            }
            let detail = format!("{what}: {api} refused a fresh token for {repo} (401)");
            return Err(if kind == Kind::Manifest && !self.authorized {
                PullError::NotFound(detail)
            } else {
                failed(detail)
            });
        }
        *fresh = true;
        self.authorization = None;
        let scheme = challenge
            .map_err(|e| failed(format!("{what}: {api} sent an unusable challenge: {e}")))?;
        let challenge = match scheme {
            Scheme::Bearer(challenge) => challenge,
            Scheme::Basic => {
                let Some(credentials) = &self.registry.credentials else {
                    return Err(failed(format!(
                        "{what}: {api} asks for credentials (Basic) and none are configured \
                         for {}",
                        self.registry.name
                    )));
                };
                self.authorization = Some(credentials.header_value());
                return Ok(());
            }
        };
        // The realm must be an allowlisted token host before anything,
        // credentials above all, is sent to it (ADR-039, D2).
        let realm = &challenge.realm;
        if !self
            .registry
            .auth_hosts
            .iter()
            .any(|(h, p)| *h == realm.host && *p == realm.port)
        {
            return Err(failed(format!(
                "{what}: the token realm {}:{} is not on the allowlist",
                realm.host, realm.port
            )));
        }
        let url = auth::token_url(&challenge, &format!("repository:{repo}:pull"));
        let max = self.limits.max_token_bytes;
        let limits = self.limits.token()?;
        let basic = self
            .registry
            .credentials
            .as_ref()
            .map(BasicCredentials::header_value);
        let token = self.send(
            &url,
            None,
            basic.as_deref(),
            deadline,
            |head, body| match head.status {
                200 => {
                    let bytes = read_document(body, None, max as u64, "the token response")?;
                    auth::token(&bytes, &limits)
                        .map(Step::Done)
                        .map_err(|e| failed(format!("the token response of {}: {e}", url.host)))
                }
                status @ (401 | 403) if basic.is_some() => Err(failed(format!(
                    "{}:{} refused the configured credentials ({status})",
                    url.host, url.port
                ))),
                status => Err(status_error(&url, status, "the token")),
            },
        )?;
        match token {
            Step::Done(token) => {
                self.authorization = Some(format!("Bearer {token}"));
                self.tokens.push(token);
                Ok(())
            }
            _ => Err(failed("the token request ended without a token")),
        }
    }

    /// One request: `GET url`, with `Accept` if given and `authorization`
    /// as `Authorization` if given, on a new connection. The caller decides
    /// what goes where (ADR-039, D2); this is the only place the field is
    /// written. `read` sees the response head and its body.
    ///
    /// When `boneli-http` refuses the request before writing it, because
    /// the new connection showed input or its end or was reset
    /// ([`retry_allowed`]), the same request is made once more on another
    /// new connection, under the same deadline (ADR-061, ADR-066). Every
    /// other error ends the request. A second attempt that ends without a
    /// response has [`second_attempt_note`] of the first error at the end
    /// of its error; once it has a response, what `read` returns is
    /// returned as on a first attempt.
    fn send<T>(
        &self,
        url: &Url,
        accept: Option<&str>,
        authorization: Option<&str>,
        deadline: Instant,
        read: impl FnOnce(&ResponseHead, &mut dyn Read) -> Result<Step<T>, PullError>,
    ) -> Result<Step<T>, PullError> {
        let at = |e: &dyn std::fmt::Display| failed(format!("{}:{}: {e}", url.host, url.port));
        let method = Method::new("GET").map_err(|e| at(&e))?;
        let mut head = RequestHead::new(method, Target::Origin(url.target.clone()));
        if let Some(accept) = accept {
            head.headers.append("Accept", accept);
        }
        if let Some(authorization) = authorization {
            head.headers.append("Authorization", authorization);
        }
        let mut attempt = 1;
        // Without the note a second attempt that fails in another way (a
        // refused dial, the deadline) leaves no trace of the first.
        let mut note = "";
        loop {
            let mut conn = self.connect(url, deadline, note)?;
            match conn.request(&head, RequestBody::None) {
                Ok(mut response) => {
                    let head = response.head.clone();
                    return read(&head, &mut response);
                }
                Err(e)
                    if retry_allowed(
                        &head.method,
                        &RequestBody::None,
                        &e,
                        attempt,
                        Instant::now(),
                        deadline,
                    ) =>
                {
                    note = second_attempt_note(&e);
                    attempt += 1;
                }
                Err(e) => {
                    return Err(failed(format!("{}:{}: {e}{note}", url.host, url.port)));
                }
            }
        }
    }

    /// A new connection to `url`'s host and port under `deadline`. Its
    /// errors end with `note`: empty, or a [`second_attempt_note`].
    fn connect(
        &self,
        url: &Url,
        deadline: Instant,
        note: &str,
    ) -> Result<Connection<Timed>, PullError> {
        let at =
            |e: &dyn std::fmt::Display| failed(format!("{}:{}: {e}{note}", url.host, url.port));
        // Past the deadline nothing is dialed, not even a name resolved.
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err(at(&"the deadline passed"));
        }
        let stream = self
            .dial
            .dial(&url.host, url.port, deadline)
            .map_err(|e| at(&e))?;
        let timed = Timed::new(stream, deadline, self.timeouts.io);
        Connection::new(timed, &url.host_field(), self.limits.http()?).map_err(|e| at(&e))
    }
}

/// The most attempts `Client::send` makes for one request: the first and
/// one more (ADR-061).
const MAX_ATTEMPTS: usize = 2;

/// What the error of a second attempt ends with when that attempt ends
/// without a response (ADR-061, D1; ADR-066, D2), naming why the first
/// attempt was refused, so that a log shows it also when the second
/// attempt failed in another way. `first` is the error that allowed the
/// second attempt. An error that `read` returns for a response does not
/// have it.
fn second_attempt_note(first: &boneli_http::Error) -> &'static str {
    if first.is_reset_before_request() {
        " (second attempt; the first connection was reset before the request)"
    } else {
        " (second attempt; the first connection showed input or ended before the request)"
    }
}

/// Whether a request whose attempt number `attempt` (1 for the first)
/// failed with `err` is made once more on a new connection (ADR-061,
/// ADR-066): only a `GET` without a body, only when `boneli-http` refused
/// it before writing it (`Error::may_repeat_on_new_connection`: input or
/// the end of the stream, or a reset, before the request), only while
/// fewer than `MAX_ATTEMPTS` were made, and only while `now` is before the
/// request's `deadline`, which the next attempt keeps.
fn retry_allowed(
    method: &Method,
    body: &RequestBody<'_>,
    err: &boneli_http::Error,
    attempt: usize,
    now: Instant,
    deadline: Instant,
) -> bool {
    method.as_str() == "GET"
        && matches!(body, RequestBody::None)
        && err.may_repeat_on_new_connection()
        && attempt < MAX_ATTEMPTS
        && now < deadline
}

/// The challenge of a `401` from the API host: `Bearer` or `Basic`.
fn challenge(head: &ResponseHead) -> Result<Scheme, String> {
    auth::scheme(head.headers.get_all("www-authenticate"))
}

/// The value of a field that must appear exactly once, as visible ASCII.
fn single<'h>(head: &'h ResponseHead, name: &'h str) -> Option<&'h str> {
    let mut values = head.headers.get_all(name);
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    std::str::from_utf8(value).ok()
}

/// A status the fetch cannot continue from (D11).
fn status_error(url: &Url, status: u16, what: &str) -> PullError {
    failed(format!(
        "{}:{} answered {status} for {what}",
        url.host, url.port
    ))
}

/// Reads a JSON body of at most `max` bytes, or exactly `size` bytes when
/// a descriptor gave the size.
fn read_document(
    body: &mut dyn Read,
    size: Option<u64>,
    max: u64,
    what: &str,
) -> Result<Vec<u8>, PullError> {
    let cap = size.unwrap_or(max);
    let mut bytes = Vec::new();
    body.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            failed(format!(
                "reading {what} failed: {}",
                boneli_http::Error::from(e)
            ))
        })?;
    let len = bytes.len() as u64;
    if len > cap {
        return Err(failed(match size {
            Some(size) => format!("{what} is longer than its descriptor's {size} bytes"),
            None => format!("{what} is longer than the limit of {max} bytes"),
        }));
    }
    if size.is_some_and(|size| len != size) {
        return Err(failed(format!(
            "{what} has {len} bytes, not its descriptor's {}",
            size.unwrap_or_default()
        )));
    }
    Ok(bytes)
}

/// Copies exactly `descriptor.size` bytes into `sink` while it hashes
/// them, then checks that the body ends there and that the digest
/// matches.
fn copy_exact(
    body: &mut dyn Read,
    sink: &mut dyn Write,
    descriptor: &Descriptor,
    what: &str,
) -> Result<(), PullError> {
    let read_err = |e: io::Error| {
        failed(format!(
            "reading {what} failed: {}",
            boneli_http::Error::from(e)
        ))
    };
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut left = descriptor.size;
    while left > 0 {
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        let n = body.read(&mut buf[..want]).map_err(read_err)?;
        if n == 0 {
            return Err(failed(format!(
                "{what} ended {left} bytes before its descriptor's {} bytes",
                descriptor.size
            )));
        }
        hash.update(&buf[..n]);
        sink.write_all(&buf[..n])
            .map_err(|e| failed(format!("writing {what} failed: {e}")))?;
        left -= n as u64;
    }
    let mut extra = [0u8; 1];
    if body.read(&mut extra).map_err(read_err)? != 0 {
        return Err(failed(format!(
            "{what} is longer than its descriptor's {} bytes",
            descriptor.size
        )));
    }
    let actual = Digest::from_bytes(hash.finish());
    if actual != descriptor.digest {
        return Err(failed(format!(
            "{what} does not match its digest; got {actual}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::SignatureTag;
    use crate::reference::Digest;

    /// Each signature tag is built from a digest only: `sha256-<64 hex>`
    /// with cosign's `.sig` or `.att` suffix, or none for the referrers
    /// tag schema.
    #[test]
    fn att_tag_text() {
        let digest = Digest::from_bytes([0xAB; 32]);
        let hex = "ab".repeat(32);
        assert_eq!(
            SignatureTag::Att(digest).text(),
            format!("sha256-{hex}.att")
        );
        assert_eq!(
            SignatureTag::Sig(digest).text(),
            format!("sha256-{hex}.sig")
        );
        assert_eq!(
            SignatureTag::Referrers(digest).text(),
            format!("sha256-{hex}")
        );
        assert_eq!(SignatureTag::Att(digest).text().len(), 75);
    }

    /// The error `boneli-http` returns when the idle check before a
    /// request fails with `kind`: marked as coming before the request
    /// (ADR-066). The mark is private to `boneli-http`, so the test takes
    /// it from a real `Connection::request`.
    fn idle_failure(kind: std::io::ErrorKind) -> boneli_http::Error {
        use std::io;

        use boneli_http::{
            Connection, IdleCheck, Limits, Method, RequestBody, RequestHead, Target,
        };

        struct Failing(io::ErrorKind);
        impl io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl io::Write for Failing {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl IdleCheck for Failing {
            fn is_idle(&mut self) -> io::Result<Option<bool>> {
                Err(io::Error::new(self.0, "idle check"))
            }
        }

        let limits = Limits::new(1 << 16, 64, 1).expect("limits");
        let mut conn = Connection::new(Failing(kind), "example.test", limits).expect("connection");
        let head = RequestHead::new(
            Method::new("GET").expect("method"),
            Target::Origin("/".into()),
        );
        conn.request(&head, RequestBody::None)
            .err()
            .expect("the idle check fails")
    }

    /// ADR-061 and ADR-066: only a `GET` without a body, refused before it
    /// was written (early input or a reset there), on its first attempt and
    /// before its deadline, is made once more. Every other combination is
    /// not: a reset not marked as before the request, and a TLS failure
    /// that the idle check met, included.
    #[test]
    fn retry_rule() {
        use std::time::{Duration, Instant};

        use boneli_http::{EARLY_INPUT, Error, Method, RequestBody};

        use super::{MAX_ATTEMPTS, retry_allowed};

        let reset = idle_failure(std::io::ErrorKind::ConnectionReset);
        assert!(reset.is_reset_before_request(), "{reset:?}");
        let tls = idle_failure(std::io::ErrorKind::InvalidData);
        assert!(
            tls.to_string()
                .ends_with(", before the request was written")
        );

        assert_eq!(MAX_ATTEMPTS, 2);
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let errors = || {
            [
                ("early", Error::Malformed(EARLY_INPUT)),
                ("other Malformed", Error::Malformed("bad status line")),
                ("UnexpectedEof", Error::UnexpectedEof),
                ("Timeout", Error::Timeout),
                ("Io", Error::Io(std::io::Error::other(EARLY_INPUT))),
                ("Status", Error::Status(500)),
                ("InvalidInput", Error::InvalidInput(EARLY_INPUT)),
                ("reset", idle_failure(std::io::ErrorKind::ConnectionReset)),
                (
                    "plain reset",
                    Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
                ),
                ("idle TLS", idle_failure(std::io::ErrorKind::InvalidData)),
            ]
        };
        let mut allowed = Vec::new();
        for method in ["GET", "HEAD", "POST", "get"] {
            let method = Method::new(method).expect("method");
            for body in ["None", "Bytes", "Reader"] {
                let mut empty = std::io::empty();
                let body_value = match body {
                    "None" => RequestBody::None,
                    "Bytes" => RequestBody::Bytes(b""),
                    _ => RequestBody::Reader {
                        reader: &mut empty,
                        length: Some(0),
                    },
                };
                for (what, err) in errors() {
                    for attempt in [1, 2, 3] {
                        for (when, deadline) in [("before", later), ("at", now), ("after", now)] {
                            let at = if when == "after" {
                                now + Duration::from_millis(1)
                            } else {
                                now
                            };
                            if retry_allowed(&method, &body_value, &err, attempt, at, deadline) {
                                allowed.push(format!(
                                    "{} {body} {what} {attempt} {when}",
                                    method.as_str()
                                ));
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(
            allowed,
            ["GET None early 1 before", "GET None reset 1 before"]
        );
    }
}

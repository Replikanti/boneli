//! The store (ADR-009, D8): the `ImageStore` adapter over the registry
//! client and the layer cache.
//!
//! Layout under the root, every directory `0o700`:
//!
//! - `blobs/sha256/<hex>`: the indexes, manifests and configs a pull read,
//!   each with `<hex>.type`, the `Content-Type` it was served with (empty
//!   for none), and the compressed layer blobs of layers not yet
//!   committed. A document is re-hashed on every read; a mismatch removes
//!   it and it is fetched again. A layer blob is removed once its layer is
//!   committed.
//! - `layers/sha256/<hex>` and `<hex>.stats`: the layer cache.
//! - `locks/owners/<token>`: one owner lock file per process that wrote
//!   into the root, held shared while its store lives (ADR-025, D1).
//! - `locks/sha256/<hex>`: the lock file of the layer `<hex>`, held shared
//!   by every pull and lease that uses the layer (ADR-025, D2).
//! - `locks/trim`: held exclusively by the one trim running on the root
//!   (ADR-025, D6).
//! - `signatures/sha256/<hex>`: the pointer file of a subject (ADR-029,
//!   S6), one line that names the kept evidence a former pull verified for
//!   it under `blobs/sha256/` (`signatures.rs`). Written durably under an
//!   owned temporary name like every file here; one whose evidence is gone
//!   is removed by the trim.
//!
//! Temporary names in `blobs/`, `layers/` and `signatures/` carry their owner (boot id, PID
//! and time namespaces, pid, start time); `open` removes those whose owner
//! is gone, by its owner lock or, without one, by `/proc`, and leaves the
//! rest.
//!
//! A trim at `open`, at the end of every pull and in
//! [`OciImageStore::trim`] keeps the accounted bytes under the store's
//! budget by evicting what was used least recently and is not pinned
//! (ADR-025, D4 to D7).
//!
//! Documents are kept by digest, not by repository. An operator's
//! reference is served them warm with no request (D8); an agent's fetches
//! the document it names from its own repository on every pull (ADR-032,
//! S6), unless the operator pinned exactly its registry, repository and
//! digest in [`StoreConfig::signatures`] (ADR-072, D15): a pinned agent
//! reference is served as the operator's is. A policy that pulls only
//! pinned agent images refuses every other agent reference before any
//! request (ADR-112, D3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    ImageError, ImageExemption, ImageOrigin, ImageRef, ImageStore, Pulled, RootfsRef,
};
use boneli_https::{ConnectOptions, Dial, Roots, Sha256, TlsConfig, TlsDial};

use crate::error::{Error, PullError, failed, root_err};
use crate::evict::{self, DocumentRules, Doomed, TrimReport};
use crate::layers::{self, Judge, LayerCache, LayerPin};
use crate::lease::Lease;
use crate::limits::{Budget, Limits};
use crate::lock;
use crate::manifest::{self, Descriptor, Document, ImageConfig};
use crate::policy::{Decision, SignaturePolicy};
use crate::reference::{Digest, Reference};
use crate::registry::{Client, Documents, FetchLimits, Fetched, Registry, Timeouts, select};
use crate::signatures::{self, Check};

/// Uncompressed bytes of one layer: 4 GiB (D7).
pub const MAX_LAYER_BYTES: u64 = 4_294_967_296;
/// Uncompressed bytes of an image: 16 GiB (D7).
pub const MAX_IMAGE_BYTES: u64 = 17_179_869_184;
/// Tar entries of an image: 16 GiB / 16 KiB per inode (D7).
pub const MAX_IMAGE_ENTRIES: u64 = 1_048_576;
/// One PAX or GNU extension body: Go's `maxSpecialFileSize` (D7).
pub const MAX_SPECIAL_BYTES: u64 = 1_048_576;
/// Path components of an entry (D7).
pub const MAX_DEPTH: u64 = 128;
/// An index, manifest or config: the OCI distribution spec's 4 MB (D12).
pub const MAX_DOCUMENT_BYTES: usize = 4_194_304;
/// Nesting depth of a document (D12).
pub const MAX_DOCUMENT_DEPTH: usize = 16;
/// Values of a document (D12).
pub const MAX_DOCUMENT_VALUES: usize = 65_536;
/// A token response body (D12).
pub const MAX_TOKEN_BYTES: usize = 65_536;
/// A response head (D12).
pub const MAX_HEAD_BYTES: usize = 16_384;
/// Fields of a response head (D12).
pub const MAX_HEADERS: usize = 64;
/// Layers of a manifest: moby overlay2's `maxDepth` (D12).
pub const MAX_LAYERS: usize = 128;
/// A blob's descriptor size: the per-layer cap (D12).
pub const MAX_BLOB_BYTES: u64 = 4_294_967_296;
/// The descriptor sizes of a manifest's config and layers, summed: 16 GiB
/// plus 16 MiB (D12).
pub const MAX_PULL_BYTES: u64 = 17_196_646_400;
/// Each TCP connection attempt (D12).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The whole TLS handshake (D12).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Each read and write (D12).
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The fixed part of a fetch's deadline (D12).
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
/// The fixed part of a fetch's deadline through an HTTP proxy (ADR-039,
/// D9): [`SETUP_TIMEOUT`]'s 21 s of connect, handshake and a round trip
/// plus the wait for the proxy's answer to `CONNECT`, which its own
/// connect to the registry bounds at 10 s, and the same 9 s margin.
pub const PROXIED_SETUP_TIMEOUT: Duration = Duration::from_secs(40);
/// The slowest transfer a fetch's deadline admits, in bytes per second
/// (D12).
pub const MIN_RATE: u64 = 1_048_576;

/// The longest `Content-Type` a kept document's `.type` file may hold: a
/// response head's limit.
pub(crate) const MAX_TYPE_BYTES: u64 = MAX_HEAD_BYTES as u64;

/// The bytes a trim charges for each file and each tar entry on top of its
/// size (ADR-025, D4): the default block size of ext4, XFS and btrfs, so a
/// file of `s` bytes takes at most `s + 4,095` bytes of data blocks.
/// Measured on 12 Docker Hub layers, tar bytes alone fall short of `du`
/// by 2.2-6.6 % per image, and with this allowance the count is 7.6-10.0 %
/// above `du` on btrfs and 8.5-11.2 % above it on tmpfs.
pub const BLOCK_ALLOWANCE: u64 = 4_096;

/// The default cache budget (ADR-025, D8): the largest image D7 admits,
/// with an allowance for each of its entries and layers (sidecars), and its
/// index, manifest and config, each with its `.type`. The smallest budget
/// at which such an image stays cached once its lease ends; about 16
/// images the size of node:22.
pub const CACHE_BUDGET_BYTES: u64 = MAX_IMAGE_BYTES
    + BLOCK_ALLOWANCE * (MAX_IMAGE_ENTRIES + MAX_LAYERS as u64)
    + 3 * (MAX_DOCUMENT_BYTES as u64 + MAX_TYPE_BYTES + 2 * BLOCK_ALLOWANCE);

/// What `pull_pinned` hands to the lease: the handle, the image config,
/// the image's documents on disk and the agent exemption that admitted
/// the pull (ADR-032).
type PulledImage = (RootfsRef, ImageConfig, Vec<PathBuf>, Option<ImageExemption>);

/// What a store pulls from and how: the registries, the limits and where
/// connections go.
pub struct StoreConfig {
    /// The allowlisted registries; an image name's host must be one of
    /// them (D10).
    pub registries: Vec<Registry>,
    /// The registry of an image name without a host.
    pub default_registry: Registry,
    /// The unpacking limits (D7).
    pub limits: Limits,
    /// The registry client's limits (D12).
    pub fetch: FetchLimits,
    /// The registry client's deadlines (D12).
    pub timeouts: Timeouts,
    /// Where connections go: [`TlsDial`] in production, built from the
    /// TLS config and the connect timeouts.
    pub dial: Box<dyn Dial + Send + Sync>,
    /// The accounted bytes (ADR-025, D4) a trim keeps the store at or
    /// under, inclusive, apart from data in use (D5);
    /// [`CACHE_BUDGET_BYTES`] by default (D8). `open` refuses 0.
    pub cache_budget: u64,
    /// Which images must carry a trusted signature before any layer is
    /// fetched (ADR-029); [`SignaturePolicy::off`] by default, under which
    /// a pull sends exactly the requests of ADR-009 for a reference the
    /// operator chose, and refuses every reference an agent chose before
    /// any request (ADR-032). Its agent exemptions are the only way an
    /// agent's image passes unchecked, and only the operator sets them,
    /// here, before `open`: no port operation adds or widens one. Its
    /// agent pins (ADR-072, D15) let a warm pull of an agent's reference
    /// to a pinned registry, repository and digest be served from the
    /// kept documents with no request, as the operator's reference is;
    /// they admit nothing, and in the mode that pulls only pinned agent
    /// images (ADR-112, D3) an agent reference outside them is refused
    /// before any request. `open` refuses a rule, an exemption or a pin
    /// for a registry that is not among `registries` or
    /// `default_registry`.
    pub signatures: SignaturePolicy,
}

impl StoreConfig {
    /// Docker Hub as the one and default registry, the limits and
    /// deadlines of ADR-009 (D7, D12), and connections through `dial`.
    pub fn new(dial: Box<dyn Dial + Send + Sync>) -> Result<StoreConfig, Error> {
        let document =
            boneli_json::Limits::new(MAX_DOCUMENT_BYTES, MAX_DOCUMENT_DEPTH, MAX_DOCUMENT_VALUES)
                .map_err(|_| Error::InvalidLimits("document"))?;
        Ok(StoreConfig {
            registries: vec![Registry::docker_hub()],
            default_registry: Registry::docker_hub(),
            limits: Limits::new(
                MAX_LAYER_BYTES,
                MAX_IMAGE_BYTES,
                MAX_IMAGE_ENTRIES,
                MAX_SPECIAL_BYTES,
                MAX_DEPTH,
            )?,
            fetch: FetchLimits::new(
                document,
                MAX_TOKEN_BYTES,
                MAX_HEAD_BYTES,
                MAX_HEADERS,
                MAX_LAYERS,
                MAX_BLOB_BYTES,
                MAX_PULL_BYTES,
            )?,
            timeouts: Timeouts::new(IO_TIMEOUT, SETUP_TIMEOUT, MIN_RATE)?,
            dial,
            cache_budget: CACHE_BUDGET_BYTES,
            signatures: SignaturePolicy::off(),
        })
    }

    /// [`StoreConfig::new`] over a [`TlsDial`] with `tls` and the connect
    /// timeouts of D12. When `tls` routes through a proxy
    /// ([`TlsConfig::with_proxy`]), every registry connection and every
    /// revocation fetch goes through it, and a fetch's setup time is
    /// [`PROXIED_SETUP_TIMEOUT`] instead of [`SETUP_TIMEOUT`] (ADR-039, D9).
    pub fn production(tls: TlsConfig) -> Result<StoreConfig, Error> {
        let options = ConnectOptions::new(CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT)
            .map_err(|_| Error::InvalidLimits("connect options"))?;
        let setup = if tls.proxy().is_some() {
            PROXIED_SETUP_TIMEOUT
        } else {
            SETUP_TIMEOUT
        };
        let mut config = StoreConfig::new(Box::new(TlsDial::new(tls, options)))?;
        config.timeouts = Timeouts::new(IO_TIMEOUT, setup, MIN_RATE)?;
        Ok(config)
    }

    /// [`StoreConfig::production`] with the Mozilla roots of
    /// `webpki-roots` (ADR-005).
    pub fn mozilla() -> Result<StoreConfig, Error> {
        let tls = TlsConfig::new(Roots::mozilla())
            .map_err(|e| Error::InvalidRegistry(format!("TLS config: {e}")))?;
        StoreConfig::production(tls)
    }
}

impl std::fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreConfig")
            .field("registries", &self.registries)
            .field("default_registry", &self.default_registry)
            .field("limits", &self.limits)
            .field("fetch", &self.fetch)
            .field("timeouts", &self.timeouts)
            .field("cache_budget", &self.cache_budget)
            .field("signatures", &self.signatures)
            .finish_non_exhaustive()
    }
}

/// The OCI image store: images pulled by digest from allowlisted
/// registries, unpacked one directory per layer (ADR-009).
///
/// Pulls are serialized by one mutex per store. Several stores, in one
/// process or several, may share a root: every write commits by a rename,
/// and two stores committing the same layer keep one tree (D8).
pub struct OciImageStore {
    root: PathBuf,
    cache: LayerCache,
    config: StoreConfig,
    lock: Mutex<()>,
}

impl std::fmt::Debug for OciImageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OciImageStore")
            .field("root", &self.root)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// This store's rule on the text of its root, as given, as it would be
/// created and as resolved; `boneli-private-dir` applies the shared rules
/// around it (ADR-021). UTF-8, and none of `,`, `:` and `\`, which overlay
/// mount options use as separators and escapes (ADR-007, D7).
fn overlay_text_rule(path: &Path) -> Result<(), &'static str> {
    let Some(text) = path.to_str() else {
        return Err("must be UTF-8");
    };
    if text.contains([',', ':', '\\']) {
        return Err("must not contain ',', ':' or '\\'");
    }
    Ok(())
}

fn cache_err(path: &Path, source: io::Error) -> Error {
    Error::Cache {
        path: path.to_path_buf(),
        source,
    }
}

/// Checks that the filesystem under `dir` holds the overlay format of D1:
/// a 0:0 character device made by `make_whiteout`, and the opaque marker
/// read back through `user_xattr`. Both probes are removed again.
fn probe_overlay_format(dir: &Path) -> Result<(), Error> {
    let unsupported = |detail: String| Error::Unsupported {
        path: dir.to_path_buf(),
        detail,
    };
    let whiteout = dir.join(layers::owned_name(".probe-wh-")?);
    let made = boneli_sys::make_whiteout(&whiteout);
    let seen = fs::symlink_metadata(&whiteout);
    let _ = fs::remove_file(&whiteout);
    made.map_err(|e| unsupported(format!("a 0:0 whiteout cannot be made: {e}")))?;
    match seen {
        Ok(m) if m.file_type().is_char_device() && m.rdev() == 0 => {}
        Ok(_) => {
            return Err(unsupported(
                "a whiteout is not a 0:0 character device".into(),
            ));
        }
        Err(e) => return Err(unsupported(format!("a whiteout cannot be read back: {e}"))),
    }

    let opaque = dir.join(layers::owned_name(".probe-opq-")?);
    DirBuilder::new()
        .mode(0o700)
        .create(&opaque)
        .map_err(|e| cache_err(&opaque, e))?;
    let marked = boneli_sys::mark_opaque(&opaque)
        .and_then(|()| boneli_sys::user_xattr(&opaque, "user.overlay.opaque"));
    let _ = fs::remove_dir(&opaque);
    match marked {
        Ok(Some(value)) if value == b"y" => Ok(()),
        Ok(other) => Err(unsupported(format!(
            "the opaque marker reads back as {other:?}"
        ))),
        Err(e) => Err(unsupported(format!(
            "user.* extended attributes cannot be set: {e}"
        ))),
    }
}

impl OciImageStore {
    /// Opens the store at `root`:
    ///
    /// - `root` must be absolute, without a `.` or `..` component, UTF-8
    ///   and free of `,`, `:` and `\`; it is created with mode `0o700`
    ///   where it is missing, once its existing ancestors pass the check
    ///   below, at the path that check saw, which must pass these text
    ///   rules too; then it is resolved and checked again (ADR-021);
    /// - it must be a directory owned by the caller with no group or other
    ///   permission bits;
    /// - each of its ancestors must be owned by root or the caller and not
    ///   writable by its group or others unless it is sticky (sshd's
    ///   `StrictModes`), so no one else can swap the root after `open`;
    /// - this process's owner lock is taken (ADR-025, D1), then temporary
    ///   names whose owner is gone are removed, and so are the owner lock
    ///   files no name needs any more (D8; ADR-025, D1);
    /// - its filesystem must keep exact names (D8) and hold the overlay
    ///   format (0:0 whiteouts, `user.*` xattrs, D1), or `open` fails
    ///   here rather than in a pull;
    /// - then the store is trimmed to `config.cache_budget`, so a lowered
    ///   budget applies at once (ADR-025, D6). A budget of 0, and a
    ///   signature rule, an agent exemption or an agent pin for a registry
    ///   the store does not pull from (`Error::InvalidPolicy`, ADR-029,
    ///   ADR-032, ADR-072 D15), are refused first, before anything is
    ///   created.
    pub fn open(root: &Path, config: StoreConfig) -> Result<OciImageStore, Error> {
        if config.cache_budget == 0 {
            return Err(Error::InvalidLimits("cache budget"));
        }
        if let Some(unknown) = config.signatures.registries().find(|name| {
            *name != config.default_registry.name()
                && !config.registries.iter().any(|r| r.name() == *name)
        }) {
            return Err(Error::InvalidPolicy(format!(
                "a signature rule, agent exemption or agent pin names the registry {unknown:?}, \
                 which the store does not pull from"
            )));
        }
        let resolved =
            boneli_private_dir::prepare_root(root, &overlay_text_rule).map_err(root_err)?;

        let blobs = resolved.join("blobs").join("sha256");
        let layer_dir = resolved.join("layers").join("sha256");
        let owners = layers::owners_dir(&resolved);
        for dir in [
            &blobs,
            &layer_dir,
            &owners,
            &layers::layer_locks_dir(&resolved),
            &signatures::pointers_dir(&resolved),
        ] {
            boneli_private_dir::create(dir).map_err(root_err)?;
        }
        // The owner lock first, so this store's own names, the case probes
        // included, are never judged dead by another store's sweep
        // (ADR-025, D1).
        let cache = LayerCache::new(&resolved)?;
        let judge = Judge::current()?;
        evict::sweep(&resolved, &judge)?;
        probe_overlay_format(&layer_dir)?;
        let store = OciImageStore {
            root: resolved,
            cache,
            config,
            lock: Mutex::new(()),
        };
        store.trim_quietly()?;
        Ok(store)
    }

    /// Trims the store to its budget (ADR-025, D5 to D7): evicts the least
    /// recently used layers, documents and kept layer blobs nobody uses
    /// until the accounted bytes are at or under `cache_budget`, and
    /// removes corrupt layer entries, orphan sidecars, orphan `.type`
    /// files and lock files no layer needs. Layers in use are skipped, so
    /// the store stays over its budget while they alone exceed it.
    ///
    /// Trims of every store on the root are serialized; this one waits up
    /// to 120 s for another one to finish (`Error::LockBusy` after it). It
    /// fails only when a store directory cannot be listed or the trim
    /// lock cannot be taken. `open` and every pull trim too; the runner
    /// (#33) calls this after a lease ends.
    /// The trees the trim renamed out are removed before this returns,
    /// outside every lock.
    pub fn trim(&self) -> Result<TrimReport, Error> {
        let (doomed, result) = self.trim_deferred();
        doomed.remove();
        result
    }

    /// A trim whose renamed trees the caller removes (ADR-025, D6).
    fn trim_deferred(&self) -> (Doomed, Result<TrimReport, Error>) {
        evict::trim(
            &self.root,
            self.config.cache_budget,
            Instant::now() + lock::LOCK_WAIT,
            DocumentRules {
                limits: self.config.fetch.document_limits(),
                max_layers: self.config.fetch.max_layers(),
            },
        )
    }

    /// Removes the trees a pull's trim renamed out on a thread of their
    /// own, so the pull returns, and the pulls queued on the store's mutex
    /// go on, without waiting for a removal whose length depends on the
    /// disk and the trees (ADR-025, D6, review of #99). The thread holds a
    /// clone of the cache, so this process's owner lock, which keeps the
    /// trees from being judged dead, lives until they are gone. If no
    /// thread can be started, the trees stay as owned names of this
    /// process, and the first sweep after it is gone removes them.
    fn remove_later(&self, doomed: Doomed) {
        if doomed.is_empty() {
            return;
        }
        let owner = self.cache.clone();
        let _ = std::thread::Builder::new()
            .name("boneli-oci-evict".to_owned())
            .spawn(move || {
                doomed.remove();
                drop(owner);
            });
    }

    /// The trim of `open` and of a pull's end: a trim that waited out its
    /// deadline behind another store's is skipped (that store, or the next
    /// trim, does the work), rather than failing an `open` or a pull
    /// whose own work is done (ADR-025, D6).
    fn trim_quietly(&self) -> Result<(), Error> {
        quietly(self.trim())
    }

    /// The resolved root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.root.join("blobs").join("sha256").join(digest.hex())
    }

    /// Pins the layers of `rootfs` and returns them as a [`Lease`]: the
    /// layer directories bottom first, the order `boneli_sys::Root.layers`
    /// takes, with a `diff_id` that appears more than once only at its
    /// topmost position, which leaves the merged view unchanged, and the
    /// image config. Every layer is locked first and then checked to be
    /// committed (ADR-025, D2); a missing one is `Failed`, names the layer
    /// and keeps no lock. A lease does not take the store's pull mutex, so
    /// it never waits for a pull. The caller holds it from before the
    /// layers are mounted until the sandbox is gone.
    pub fn lease(&self, rootfs: &RootfsRef) -> Result<Lease, ImageError> {
        let (config, documents) = self.image_documents(rootfs)?;
        let pins = self
            .pin_all(&config.diff_ids)
            .map_err(|e| failed_image(format!("{}: {e}", rootfs.as_str())))?;
        for diff_id in pins.keys() {
            match self.cache.cached(diff_id.bytes()) {
                // A lease is a use (ADR-025, D5).
                Ok(Some(_)) => evict::stamp(&self.cache.sidecar_path(diff_id.bytes())),
                Ok(None) => {
                    return Err(failed_image(format!(
                        "{} needs layer {diff_id}, which is not in the store; pull the image again",
                        rootfs.as_str()
                    )));
                }
                Err(e) => return Err(failed_image(e.to_string())),
            }
        }
        // The documents were read before the pins were taken; a trim in
        // between may have evicted them. From here on the pins keep them
        // (ADR-025, D7), so a live lease can always be leased again.
        if let Some(gone) = documents.iter().find(|d| !d.is_file()) {
            return Err(failed_image(format!(
                "{}: document {} was evicted; pull the image again",
                rootfs.as_str(),
                gone.display()
            )));
        }
        Ok(self.leased(rootfs.clone(), config, pins, documents, None))
    }

    /// Pulls `image` like [`ImageStore::pull`] and hands the pins the pull
    /// took to a [`Lease`], so no other store can remove a layer between
    /// the pull and the sandbox (ADR-025, D2). The lease is built from the
    /// manifest and config the pull holds in memory, and carries the agent
    /// exemption that admitted the image, if any (ADR-032).
    pub fn pull_leased(&self, image: &ImageRef) -> Result<Lease, ImageError> {
        let (result, doomed) = {
            let _held = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            self.pull_locked(image)
        };
        self.remove_later(doomed);
        result.map_err(to_image)
    }

    /// One pin for each distinct layer of `diff_ids`, all taken within one
    /// `LOCK_WAIT` (ADR-025, D3): a removal that holds a layer longer fails
    /// the pull or lease with `LockBusy` instead of stalling it, and every
    /// pull queued behind it on the store's mutex, without end.
    fn pin_all(&self, diff_ids: &[Digest]) -> Result<BTreeMap<Digest, LayerPin>, Error> {
        let deadline = Instant::now() + lock::LOCK_WAIT;
        let mut pins = BTreeMap::new();
        for diff_id in diff_ids {
            if !pins.contains_key(diff_id) {
                pins.insert(*diff_id, self.cache.pin_until(diff_id.bytes(), deadline)?);
            }
        }
        Ok(pins)
    }

    /// The lease of `rootfs` with `config` over `pins`, which hold every
    /// layer of `config`; `documents` are the image's documents on disk,
    /// which the lease stamps when it is dropped; `exemption` is the one
    /// that admitted the pull, `None` for a lease that is not a pull.
    fn leased(
        &self,
        rootfs: RootfsRef,
        config: ImageConfig,
        pins: BTreeMap<Digest, LayerPin>,
        documents: Vec<PathBuf>,
        exemption: Option<ImageExemption>,
    ) -> Lease {
        let mut seen = BTreeSet::new();
        let mut layers: Vec<PathBuf> = config
            .diff_ids
            .iter()
            .rev()
            .filter(|diff_id| seen.insert(**diff_id))
            .map(|diff_id| self.cache.layer_path(diff_id.bytes()))
            .collect();
        layers.reverse();
        Lease::new(
            rootfs,
            layers,
            config,
            pins.into_values().collect(),
            documents,
            exemption,
        )
    }

    /// The image config of `rootfs`: platform, `diff_ids` and the runtime
    /// fields the sandbox starts the image with.
    pub fn config(&self, rootfs: &RootfsRef) -> Result<ImageConfig, ImageError> {
        let _held = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.image_documents(rootfs).map(|(config, _)| config)
    }

    /// The image config of `rootfs` and the paths of its manifest and
    /// config.
    fn image_documents(
        &self,
        rootfs: &RootfsRef,
    ) -> Result<(ImageConfig, Vec<PathBuf>), ImageError> {
        let unknown = || failed_image(format!("unknown rootfs {:?}", rootfs.as_str()));
        let digest = Digest::parse(rootfs.as_str()).map_err(|_| unknown())?;
        let mut kept = Kept { store: self };
        let fetched = kept.get(&digest).map_err(to_image)?.ok_or_else(unknown)?;
        let document = manifest::parse_document(
            &fetched.bytes,
            fetched.content_type.as_deref(),
            self.config.fetch.document_limits(),
            self.config.fetch.max_layers(),
        )
        .map_err(|e| failed_image(format!("manifest {digest}: {e}")))?;
        let Document::Manifest(m) = document else {
            return Err(unknown());
        };
        let config = kept
            .get(&m.config.digest)
            .map_err(to_image)?
            .ok_or_else(|| {
                failed_image(format!(
                    "{} has no config {} in the store",
                    rootfs.as_str(),
                    m.config.digest
                ))
            })?;
        let parsed = manifest::parse_config(&config.bytes, self.config.fetch.document_limits())
            .map_err(|e| failed_image(format!("config {}: {e}", m.config.digest)))?;
        Ok((
            parsed,
            vec![self.blob_path(&digest), self.blob_path(&m.config.digest)],
        ))
    }

    /// A pull, then a trim while the pull's pins are still held, on
    /// success and on failure alike: a trim never removes a layer this pull
    /// found or committed, and a failed pull's committed layers stay for
    /// the retry (ADR-025, D6). A pull's own error wins over the trim's.
    ///
    /// The trees the trim renamed out come back to the caller, which
    /// removes them once the pull mutex is released (D6).
    fn pull_locked(&self, image: &ImageRef) -> (Result<Lease, PullError>, Doomed) {
        let mut pins = BTreeMap::new();
        let pulled = self.pull_pinned(image, &mut pins);
        let (doomed, trimmed) = self.trim_deferred();
        let result = pulled.and_then(|(rootfs, config, documents, exemption)| {
            quietly(trimmed).map_err(pull_err)?;
            Ok(self.leased(rootfs, config, pins, documents, exemption))
        });
        (result, doomed)
    }

    /// The pull itself: the pins it takes go into `pins`, which outlives it.
    fn pull_pinned(
        &self,
        image: &ImageRef,
        pins: &mut BTreeMap<Digest, LayerPin>,
    ) -> Result<PulledImage, PullError> {
        let reference = Reference::parse(&image.name, &image.digest, &image.platform)?;
        let registry = select(
            &self.config.registries,
            &self.config.default_registry,
            &reference,
        )?;
        // A pin is read only for an agent's reference (ADR-072, D15).
        let pinned = image.origin == ImageOrigin::Agent
            && self.config.signatures.pinned(
                registry.name(),
                reference.repository(),
                reference.digest(),
            );
        // In the mode that pulls only pinned agent images, an agent's
        // reference outside the pins is refused first, before any request
        // and before any rule or exemption is read (ADR-112, D3).
        if image.origin == ImageOrigin::Agent
            && self.config.signatures.pinned_agent_images_only()
            && !pinned
        {
            return Err(failed(format!(
                "signature policy: {}/{} at this digest was chosen by the agent and is not one \
                 of the operator's agent pins, and only pinned agent images are pulled",
                registry.name(),
                reference.repository()
            )));
        }
        // Who chose the reference decides before any request (ADR-032): a
        // refused agent reference tells the registry nothing, and the
        // cache, which knows images by digest only, is never asked.
        let decision =
            self.config
                .signatures
                .decide(registry.name(), reference.repository(), image.origin);
        let exemption = match decision {
            Decision::Refused => {
                return Err(failed(format!(
                    "signature policy: {}/{} was chosen by the agent, and no Required rule or \
                     agent exemption covers it",
                    registry.name(),
                    reference.repository()
                )));
            }
            Decision::Exempted(e) => Some(ImageExemption {
                registry: e.registry.clone(),
                scope: e.scope.as_str().to_owned(),
            }),
            Decision::Unchecked | Decision::Required(_) => None,
        };
        // A pin admits nothing itself (ADR-072, D15): it only lets an
        // admitted reference be served from the kept documents below.
        let mut client = Client::new(
            registry,
            &*self.config.dial,
            &self.config.fetch,
            &self.config.timeouts,
        );
        // Every detail from here on is passed through the client's
        // redaction, signature lookups and checks included (ADR-039, D4).
        let pulled = self.pull_with(
            &mut client,
            &reference,
            image.origin,
            pinned,
            decision,
            pins,
        );
        let (rootfs, config, documents) = pulled.map_err(|e| client.redact(e))?;
        Ok((rootfs, config, documents, exemption))
    }

    /// The pull from the resolve on, over `client`. `pinned` tells an
    /// agent's reference the operator pinned (ADR-072, D15).
    fn pull_with(
        &self,
        client: &mut Client<'_>,
        reference: &Reference,
        origin: ImageOrigin,
        pinned: bool,
        decision: Decision<'_>,
        pins: &mut BTreeMap<Digest, LayerPin>,
    ) -> Result<(RootfsRef, ImageConfig, Vec<PathBuf>), PullError> {
        // An agent's reference is served only a digest its named
        // repository holds (ADR-032, S6): documents are kept by digest, not
        // by repository, so the one the reference names is fetched from
        // that repository on every agent pull, warm or cold. What it names
        // in turn (platform manifest, config) is bound by its digest and may
        // come from the store. A reference the operator pinned is the
        // operator's statement that its repository holds its digest, the
        // statement the operator's own reference is served warm on, so it
        // is served as the operator's is (ADR-072, D15).
        let resolved = match origin {
            ImageOrigin::Agent if !pinned => client.resolve_with(
                reference,
                &mut FromRepository {
                    kept: Kept { store: self },
                    named: *reference.digest(),
                },
            )?,
            ImageOrigin::Agent | ImageOrigin::Operator => {
                client.resolve_with(reference, &mut Kept { store: self })?
            }
        };
        // The signature check, under a `Required` rule only: after the
        // documents are resolved and before any layer is pinned or its blob
        // requested (ADR-029). The subjects are the digest the reference
        // names and, for an index, the selected platform manifest.
        if let Decision::Required(trust) = decision {
            let mut subjects = vec![*reference.digest()];
            if resolved.index.is_some() {
                subjects.push(resolved.manifest_digest);
            }
            Check {
                client: &mut *client,
                documents: &mut Kept { store: self },
                root: &self.root,
                repo: reference.repository(),
                trust,
                limits: self.config.fetch.document_limits(),
            }
            .run(&subjects)?;
        }
        // Every layer is pinned before the cache is checked and before any
        // layer blob is requested, so no other store removes a layer this
        // pull is about to use (ADR-025, D2).
        *pins = self.pin_all(&resolved.config.diff_ids).map_err(pull_err)?;
        // The documents were kept before the pins were taken, and a trim
        // in between may have evicted them; from here on the pins keep
        // them (ADR-025, D7). Resolved again, the missing ones are fetched
        // and kept once more, so the `RootfsRef` this pull returns can be
        // leased.
        let mut documents: Vec<PathBuf> = resolved
            .index
            .iter()
            .chain([&resolved.manifest_digest, &resolved.manifest.config.digest])
            .map(|d| self.blob_path(d))
            .collect();
        documents.dedup();
        if documents.iter().any(|d| !d.is_file()) {
            client.resolve_with(reference, &mut Kept { store: self })?;
        }
        let mut budget = Budget::new(self.config.limits.clone());
        let repo = reference.repository();
        for (layer, diff_id) in resolved
            .manifest
            .layers
            .iter()
            .zip(&resolved.config.diff_ids)
        {
            let pin = pins
                .get(diff_id)
                .ok_or_else(|| failed(format!("layer {diff_id} is not pinned")))?;
            self.layer(
                client,
                repo,
                &layer.descriptor,
                layer.compression,
                pin,
                &mut budget,
            )?;
        }
        let rootfs = RootfsRef::new(format!("sha256:{}", resolved.manifest_digest.hex()));
        Ok((rootfs, resolved.config, documents))
    }

    /// Makes sure the layer `pin` pins is committed and charges it to
    /// `budget`: from the cache, or unpacked from its blob, which is
    /// fetched unless a copy that hashes to its digest is on disk. The blob
    /// is read through the descriptor that checked it, so another store
    /// that commits the same layer and removes the blob meanwhile changes
    /// nothing here. The blob is removed once the layer is committed.
    fn layer(
        &self,
        client: &mut Client<'_>,
        repo: &crate::reference::Repository,
        descriptor: &Descriptor,
        compression: crate::unpack::Compression,
        pin: &LayerPin,
        budget: &mut Budget,
    ) -> Result<(), PullError> {
        let diff_id = Digest::from_bytes(*pin.diff_id());
        // A cache hit and a commit are uses (ADR-025, D5).
        let sidecar = self.cache.sidecar_path(pin.diff_id());
        if let Some(stats) = self.cache.cached(pin.diff_id()).map_err(pull_err)? {
            evict::stamp(&sidecar);
            return budget.charge(&stats).map_err(pull_err);
        }
        let blob = self.blob_path(&descriptor.digest);
        let file = match kept_blob(&blob, descriptor)? {
            Some(file) => file,
            None => client.get_blob(repo, descriptor, &blob)?,
        };
        self.cache
            .unpack(
                pin,
                compression,
                BufReader::with_capacity(1 << 16, file),
                budget,
            )
            .map_err(|e| failed(format!("layer {diff_id} (blob {}): {e}", descriptor.digest)))?;
        evict::stamp(&sidecar);
        match fs::remove_file(&blob) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(pull_err(cache_err(&blob, e))),
        }
    }
}

/// The blob on disk at `path`, open at its start, if it is exactly
/// `descriptor`: its size and digest. A copy that is not is removed.
fn kept_blob(path: &Path, descriptor: &Descriptor) -> Result<Option<File>, PullError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(pull_err(cache_err(path, e))),
    };
    let ok = hash_file(&mut file, descriptor.size)
        .map_err(|e| pull_err(cache_err(path, e)))?
        .is_some_and(|d| d == descriptor.digest);
    if !ok {
        let _ = fs::remove_file(path);
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| pull_err(cache_err(path, e)))?;
    Ok(Some(file))
}

/// The digest of `file` if it has exactly `size` bytes.
fn hash_file(file: &mut File, size: u64) -> io::Result<Option<Digest>> {
    let mut hash = Sha256::new();
    let mut reader = file.take(size.saturating_add(1));
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if let Some(chunk) = buf.get(..n) {
            hash.update(chunk);
        }
    }
    Ok((total == size).then(|| Digest::from_bytes(hash.finish())))
}

/// [`Kept`] that never serves `named`, the document the reference names,
/// so the registry must serve it from the reference's own repository; a
/// registry answers a digest only in a repository that holds it (ADR-032,
/// S6). The fetched copy is kept as usual.
struct FromRepository<'s> {
    kept: Kept<'s>,
    named: Digest,
}

impl Documents for FromRepository<'_> {
    fn get(&mut self, digest: &Digest) -> Result<Option<Fetched>, PullError> {
        if *digest == self.named {
            return Ok(None);
        }
        self.kept.get(digest)
    }

    fn put(&mut self, digest: &Digest, fetched: &Fetched) -> Result<(), PullError> {
        self.kept.put(digest, fetched)
    }
}

/// The documents a pull reads, kept under `blobs/sha256/` (D8).
struct Kept<'s> {
    store: &'s OciImageStore,
}

impl Documents for Kept<'_> {
    fn get(&mut self, digest: &Digest) -> Result<Option<Fetched>, PullError> {
        let path = self.store.blob_path(digest);
        let type_path = type_path(&path);
        let bytes = match read_capped(
            &path,
            self.store.config.fetch.document_limits().max_bytes() as u64,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            Err(e) => return Err(pull_err(cache_err(&path, e))),
        };
        let content_type = match read_capped(&type_path, MAX_TYPE_BYTES) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(None),
            Err(e) => return Err(pull_err(cache_err(&type_path, e))),
        };
        if Digest::of(&bytes) != *digest {
            // A corrupted copy: removed, and fetched again.
            let _ = fs::remove_file(&path);
            return Ok(None);
        }
        let content_type = match String::from_utf8(content_type) {
            Ok(t) if t.is_empty() => None,
            Ok(t) => Some(t),
            Err(_) => {
                let _ = fs::remove_file(&path);
                return Ok(None);
            }
        };
        // A read is a use (ADR-025, D5).
        evict::stamp(&path);
        Ok(Some(Fetched {
            bytes,
            content_type,
        }))
    }

    fn put(&mut self, digest: &Digest, fetched: &Fetched) -> Result<(), PullError> {
        let path = self.store.blob_path(digest);
        let dir = path
            .parent()
            .ok_or_else(|| failed(format!("{} has no parent", path.display())))?;
        let content_type = fetched.content_type.as_deref().unwrap_or_default();
        // The type first: a document on disk always has its type.
        write_durably(dir, &type_path(&path), content_type.as_bytes()).map_err(pull_err)?;
        write_durably(dir, &path, &fetched.bytes).map_err(pull_err)
    }
}

/// `<blob>.type`.
fn type_path(blob: &Path) -> PathBuf {
    let mut name = blob.as_os_str().to_owned();
    name.push(".type");
    PathBuf::from(name)
}

/// The bytes of `path`, `None` if it is missing or longer than `max`.
pub(crate) fn read_capped(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= max).then_some(bytes))
}

/// Writes `bytes` to a temporary name in `dir`, syncs it, renames it to
/// `dest` and syncs `dir`.
pub(crate) fn write_durably(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), Error> {
    let temp = dir.join(layers::temporary_name()?);
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&temp, dest))
        .and_then(|()| File::open(dir).and_then(|d| d.sync_all()));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| cache_err(dest, e))
}

/// A trim's result as `open` and a pull's end take it: a trim that waited
/// out its deadline behind another store's is skipped (ADR-025, D6).
fn quietly(result: Result<TrimReport, Error>) -> Result<(), Error> {
    match result {
        Ok(_) | Err(Error::LockBusy(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

fn pull_err(e: Error) -> PullError {
    failed(e.to_string())
}

fn failed_image(detail: String) -> ImageError {
    ImageError::Failed { detail }
}

fn to_image(e: PullError) -> ImageError {
    match e {
        PullError::NotFound(_) => ImageError::NotFound,
        PullError::Failed(detail) => ImageError::Failed { detail },
    }
}

impl ImageStore for OciImageStore {
    /// Pulls `image` (ADR-009): documents from the store when it has them,
    /// re-hashed, and from the registry otherwise; only missing layers are
    /// fetched and unpacked. The handle is `sha256:<hex>` of the
    /// platform's manifest, the same across processes and restarts.
    ///
    /// The pins the pull took are released when it returns; a caller that
    /// starts a sandbox from the image takes [`OciImageStore::pull_leased`]
    /// or [`OciImageStore::lease`] instead (ADR-025, D2).
    ///
    /// A reference an agent chose is checked under the `Required` rule
    /// that covers it, passes under an agent exemption, which the result
    /// names, or is `Failed` before any request (ADR-032).
    fn pull(&self, image: &ImageRef) -> Result<Pulled, ImageError> {
        self.pull_leased(image).map(|lease| Pulled {
            rootfs: lease.rootfs().clone(),
            exemption: lease.exemption().cloned(),
        })
    }
}

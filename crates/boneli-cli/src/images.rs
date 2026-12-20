//! The image store on the program's dial, and as the sandbox adapter's
//! source of root filesystems.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use boneli_app::RootfsRef;
use boneli_oci::{
    Dial, IO_TIMEOUT, MIN_RATE, OciImageStore, PROXIED_SETUP_TIMEOUT, SETUP_TIMEOUT,
    SignaturePolicy, StoreConfig, Timeouts,
};
use boneli_sandbox_linux::{LeasedRootfs, Rootfs, RootfsError};

use crate::config::Config;

/// Where the image store's connections go: the program's dial, or a test's
/// registry.
pub type ImageDial = Box<dyn Dial + Send + Sync>;

/// Opens the image store of `images.root`, the one every pull of a command
/// goes through, over the registries of the file and under `signatures`,
/// built from it ([`crate::config::ImagePolicy::build`]). Through a proxy a
/// connection takes more round trips before its first byte, so its setup
/// may take longer (ADR-039, D9).
pub fn open(
    config: &Config,
    signatures: SignaturePolicy,
    dial: ImageDial,
) -> Result<Arc<OciImageStore>, String> {
    let said = |e: boneli_oci::Error| format!("images: {e}");
    let mut store = StoreConfig::new(dial).map_err(said)?;
    store
        .registries
        .clone_from(&config.images.policy.registries);
    store
        .default_registry
        .clone_from(&config.images.policy.default_registry);
    store.signatures = signatures;
    let setup = if config.tls.proxy.is_some() {
        PROXIED_SETUP_TIMEOUT
    } else {
        SETUP_TIMEOUT
    };
    store.timeouts = Timeouts::new(IO_TIMEOUT, setup, MIN_RATE).map_err(said)?;
    store.cache_budget = config.images.cache_budget;
    OciImageStore::open(&config.images.root, store)
        .map(Arc::new)
        .map_err(said)
}

/// The image store as the Linux adapter's [`Rootfs`]: an adapter depends on
/// no other adapter, so this root wires them (ADR-042, D4).
pub struct OciRootfs(pub Arc<OciImageStore>);

struct OciLease(boneli_oci::Lease);

impl Rootfs for OciRootfs {
    fn lease(&self, rootfs: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        Ok(Box::new(OciLease(self.0.lease(rootfs)?)))
    }
}

impl LeasedRootfs for OciLease {
    fn layers(&self) -> &[PathBuf] {
        self.0.layers()
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        Ok(self.0.pin_descriptors()?)
    }
}

#[cfg(test)]
pub(crate) mod tests;

//! The Claude Code binary's pin: version, platform, size and SHA-256 from
//! the release's `manifest.json` (ADR-053, D5).
//!
//! The manifest is GPG-signed; the signature is checked by hand at the PR
//! that sets or bumps a pin, and ADR-053 records the manifest's SHA-256.
//! At run time only the size and the SHA-256 are checked
//! ([`Pin::check`]), and [`prepare_binary`](crate::prepare_binary) seals
//! exactly the bytes it checked. This part has the type only; part 3 adds
//! the pinned release.

use std::fmt;

use boneli_https::Sha256;

/// One platform's build of one Claude Code release.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// The release, such as `2.1.332`.
    pub version: &'static str,
    /// The manifest's platform name: `linux-x64`, `linux-arm64`,
    /// `linux-x64-musl` or `linux-arm64-musl`.
    pub platform: &'static str,
    /// The binary's size in bytes.
    pub size: u64,
    /// The binary's SHA-256.
    pub sha256: [u8; 32],
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pin")
            .field("version", &self.version)
            .field("platform", &self.platform)
            .field("size", &self.size)
            .field("sha256", &hex(&self.sha256))
            .finish()
    }
}

/// Why bytes are not the pinned binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinProblem {
    /// The size differs; nothing was hashed.
    Size {
        /// The pin's size.
        pinned: u64,
        /// The bytes' size.
        found: u64,
    },
    /// The SHA-256 differs.
    Digest {
        /// The bytes' SHA-256, in hex.
        found: String,
    },
}

impl fmt::Display for PinProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinProblem::Size { pinned, found } => {
                write!(f, "the binary is {found} bytes, the pin says {pinned}")
            }
            PinProblem::Digest { found } => {
                write!(f, "the binary's SHA-256 is {found}, not the pinned one")
            }
        }
    }
}

impl Pin {
    /// Whether `bytes` are the pinned binary: the size first, so a binary
    /// of another size is refused before a byte of it is hashed, then the
    /// SHA-256.
    pub fn check(&self, bytes: &[u8]) -> Result<(), PinProblem> {
        let found = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if found != self.size {
            return Err(PinProblem::Size {
                pinned: self.size,
                found,
            });
        }
        let digest = sha256(bytes);
        if digest != self.sha256 {
            return Err(PinProblem::Digest {
                found: hex(&digest),
            });
        }
        Ok(())
    }
}

/// The SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    tests::HASHED.with(|hashed| hashed.set(hashed.get() + 1));
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finish()
}

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Calls of `sha256` on this thread.
        pub(crate) static HASHED: Cell<usize> = const { Cell::new(0) };
    }

    /// A pin of `bytes` for tests: never a release's.
    pub(crate) fn test_pin(bytes: &[u8]) -> Pin {
        Pin {
            version: "0.0.0-test",
            platform: "linux-test",
            size: u64::try_from(bytes.len()).expect("size"),
            sha256: sha256(bytes),
        }
    }

    #[test]
    fn binary_must_match_the_pin() {
        let bytes = b"#!/bin/sh\necho fake claude\n".to_vec();
        let pin = test_pin(&bytes);
        assert_eq!(pin.check(&bytes), Ok(()));
        // One byte more: refused by size, before any hashing.
        let mut longer = bytes.clone();
        longer.push(b'\n');
        let before = HASHED.with(Cell::get);
        assert_eq!(
            pin.check(&longer),
            Err(PinProblem::Size {
                pinned: 27,
                found: 28
            })
        );
        assert_eq!(
            HASHED.with(Cell::get),
            before,
            "hashed before the size check"
        );
        // The last byte differs: refused by the digest.
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(matches!(
            pin.check(&changed),
            Err(PinProblem::Digest { .. })
        ));
        // A known answer: SHA-256 of "abc".
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let printed = format!("{pin:?}");
        assert!(printed.contains("0.0.0-test") && printed.contains(&hex(&pin.sha256)));
    }
}

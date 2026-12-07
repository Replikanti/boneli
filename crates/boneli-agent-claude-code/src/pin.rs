//! The Claude Code binary's pin: version, platform, size and SHA-256 from
//! the release's `manifest.json` (ADR-053, D5).
//!
//! The manifest is GPG-signed; the signature is checked by hand at the PR
//! that sets or bumps a pin, and ADR-053 records the manifest's SHA-256.
//! At run time only the size and the SHA-256 are checked
//! ([`Pin::check`]), and [`prepare_binary`](crate::prepare_binary) seals
//! exactly the bytes it checked. [`VERSION`] and the four platform pins
//! are the release ADR-053 D5 records, with the manifest's SHA-256 and how
//! its signature was checked.

use std::fmt;

use boneli_https::Sha256;

/// The pinned release: the stable channel's version on 2026-12-03
/// (`<DOWNLOAD_BASE>/stable` answered `2.1.332`).
pub const VERSION: &str = "2.1.332";

/// Where Claude Code's releases are published: the release's manifest is
/// `<base>/<version>/manifest.json`, its detached signature
/// `manifest.json.sig`, and a platform's binary `<base>/<version>/<platform>/claude`.
pub const DOWNLOAD_BASE: &str = "https://downloads.claude.ai/claude-code-releases";

/// The SHA-256 of the pinned release's `manifest.json`, whose signature by
/// the key `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE` was checked by hand
/// (ADR-053, D5). The four pins below are its `linux-*` entries.
pub const MANIFEST_SHA256: &str =
    "4b1e07e7935179dbfc6046e88739c9058897572a2e98e2679ddabe63ff37a570";

/// `linux-x64` of [`VERSION`]: glibc, x86_64.
pub const LINUX_X64: Pin = Pin {
    version: VERSION,
    platform: "linux-x64",
    size: 402_325_736,
    sha256: hex32("a2df1f41bb00250992926420d0063f89b127cb81abdd284dbefb80c50ff1d026"),
};

/// `linux-arm64` of [`VERSION`]: glibc, aarch64.
pub const LINUX_ARM64: Pin = Pin {
    version: VERSION,
    platform: "linux-arm64",
    size: 385_475_840,
    sha256: hex32("50c305fcb8912851ce774429131d94ed6f84edbe3d8d0ed7a59dade5d893acc0"),
};

/// `linux-x64-musl` of [`VERSION`]: musl, x86_64.
pub const LINUX_X64_MUSL: Pin = Pin {
    version: VERSION,
    platform: "linux-x64-musl",
    size: 386_855_640,
    sha256: hex32("81f466623d672aed9504ad29b8bb2f240b24f3cc05c255054649250720a1900f"),
};

/// `linux-arm64-musl` of [`VERSION`]: musl, aarch64.
pub const LINUX_ARM64_MUSL: Pin = Pin {
    version: VERSION,
    platform: "linux-arm64-musl",
    size: 373_170_864,
    sha256: hex32("122dd3751257a9e769d8c08b19d16e45f3e86c43a09e18d7182fc01c81143246"),
};

/// The four pins of [`VERSION`].
pub const PINS: [Pin; 4] = [LINUX_X64, LINUX_ARM64, LINUX_X64_MUSL, LINUX_ARM64_MUSL];

/// 64 lowercase hex digits as 32 bytes; anything else fails the build,
/// since the pins are constants.
const fn hex32(text: &str) -> [u8; 32] {
    const fn digit(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("not a lowercase hex digit"),
        }
    }
    let bytes = text.as_bytes();
    assert!(bytes.len() == 64, "not 64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(bytes[2 * i]) * 16 + digit(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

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
    /// Where this build is downloaded from: `<base>/<version>/<platform>/claude`.
    pub fn url(&self) -> String {
        format!("{DOWNLOAD_BASE}/{}/{}/claude", self.version, self.platform)
    }

    /// The pin of the platform the manifest names `platform`.
    pub fn for_platform(platform: &str) -> Option<Pin> {
        PINS.into_iter().find(|p| p.platform == platform)
    }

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

    /// The release's `manifest.json` as published, byte for byte, and its
    /// detached signature next to it
    /// (`tests/data/claude-code-2.1.332-manifest.json.sig`): the signature
    /// is checked by hand with `gpg` at the PR that sets a pin (ADR-053,
    /// D5), not here; this test ties the pins to the signed bytes.
    const MANIFEST: &[u8] = include_bytes!("../tests/data/claude-code-2.1.332-manifest.json");

    #[test]
    fn release_pins_are_the_manifest_entries() {
        // The checked-in manifest is the one whose SHA-256 is recorded.
        assert_eq!(hex(&sha256(MANIFEST)), MANIFEST_SHA256);
        let manifest = boneli_json::parse(
            MANIFEST,
            &boneli_json::Limits::new(4_096, 8, 1_024).expect("limits"),
        )
        .expect("the manifest is JSON");
        assert_eq!(
            manifest.get("version").and_then(|v| v.as_str()),
            Some(VERSION)
        );
        let platforms = manifest
            .get("platforms")
            .and_then(|p| p.as_object())
            .expect("platforms");
        // Every linux entry of the manifest is a pin, in the manifest's
        // terms: the binary's name, its size and its SHA-256.
        let linux: Vec<&str> = platforms
            .keys()
            .filter(|k| k.starts_with("linux-"))
            .collect();
        assert_eq!(linux.len(), PINS.len(), "{linux:?}");
        for pin in &PINS {
            assert_eq!(pin.version, VERSION);
            let entry = platforms.get(pin.platform).expect("the pin's platform");
            assert_eq!(entry.get("binary").and_then(|v| v.as_str()), Some("claude"));
            assert_eq!(
                entry
                    .get("size")
                    .and_then(|v| v.as_number())
                    .and_then(|n| n.as_u64()),
                Some(pin.size),
                "{}",
                pin.platform
            );
            assert_eq!(
                entry.get("checksum").and_then(|v| v.as_str()),
                Some(hex(&pin.sha256).as_str()),
                "{}",
                pin.platform
            );
            assert_eq!(Pin::for_platform(pin.platform), Some(*pin));
        }
        assert_eq!(Pin::for_platform("darwin-arm64"), None);
        assert_eq!(
            LINUX_X64.url(),
            "https://downloads.claude.ai/claude-code-releases/2.1.332/linux-x64/claude"
        );
    }
}

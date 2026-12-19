//! Run identifiers nothing in a pod can predict (ADR-091 D3 asks this of
//! the composition root; ADR-106, D5): the SHA-256 of a 32-byte secret
//! drawn once from `boneli_https::fill_random` and a counter. A pod sees
//! ids it is handed, never the secret, so it cannot tell the next one.

use std::cell::Cell;

use boneli_app::Ids;
use boneli_domain::RunId;
use boneli_https::{Sha256, fill_random};

/// The ids of one process.
pub struct RandomIds {
    secret: [u8; 32],
    next: Cell<u64>,
}

impl RandomIds {
    /// Draws the secret, or says why the system's random source failed.
    pub fn new() -> Result<RandomIds, String> {
        let mut secret = [0u8; 32];
        fill_random(&mut secret).map_err(|e| format!("the random source: {e}"))?;
        Ok(RandomIds {
            secret,
            next: Cell::new(0),
        })
    }
}

impl Drop for RandomIds {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

impl Ids for RandomIds {
    /// `run-` and 32 lowercase hexadecimal digits, 128 bits of the hash.
    fn run_id(&self) -> RunId {
        let n = self.next.get();
        self.next.set(n.wrapping_add(1));
        let mut hash = Sha256::new();
        hash.update(&self.secret);
        hash.update(&n.to_be_bytes());
        let digest = hash.finish();
        let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        RunId::new(format!("run-{hex}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_pass_the_contract() {
        let ids = RandomIds::new().expect("random");
        boneli_app::contract::ids::run(&ids).expect("the Ids contract");
    }

    /// Two processes never share a sequence, and an id has its form.
    #[test]
    fn ids_are_not_a_counter() {
        let (a, b) = (
            RandomIds::new().expect("random"),
            RandomIds::new().expect("random"),
        );
        let first = a.run_id();
        assert_ne!(first, b.run_id());
        let text = first.as_str();
        assert_eq!(text.len(), 4 + 32);
        assert!(text.starts_with("run-"));
        assert!(
            text[4..]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
    }
}

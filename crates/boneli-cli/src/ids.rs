//! Run identifiers nothing in a pod can predict (ADR-091 D3 asks this of
//! the composition root; ADR-106, D5): the SHA-256 of a 32-byte secret
//! drawn once from `boneli_https::fill_random` and a counter. A pod sees
//! ids it is handed, never the secret, so it cannot tell the next one.
//!
//! The counter is atomic, so one `Arc` of [`RandomIds`] serves the
//! verifier, which takes its ids as `Arc<I>` (ADR-091, D3), and the job
//! pods alike. [`FirstThen`] hands `DebugTicket` the id the CLI drew
//! before the run, so one id names the git root, the run log and the
//! summary (ADR-114, D10).

use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};

use boneli_app::Ids;
use boneli_domain::RunId;
use boneli_https::{Sha256, fill_random};

/// The ids of one process.
pub struct RandomIds {
    secret: [u8; 32],
    next: AtomicU64,
}

impl RandomIds {
    /// Draws the secret, or says why the system's random source failed.
    pub fn new() -> Result<RandomIds, String> {
        let mut secret = [0u8; 32];
        fill_random(&mut secret).map_err(|e| format!("the random source: {e}"))?;
        Ok(RandomIds {
            secret,
            next: AtomicU64::new(0),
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
    /// Each call takes its own counter value (`fetch_add`), so no two
    /// callers on any threads hash the same one.
    fn run_id(&self) -> RunId {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let mut hash = Sha256::new();
        hash.update(&self.secret);
        hash.update(&n.to_be_bytes());
        let digest = hash.finish();
        let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        RunId::new(format!("run-{hex}"))
    }
}

/// `Ids` that issue `first` once, then whatever `then` issues: the id the
/// CLI drew from `then` before the run, so the run `DebugTicket` creates
/// carries it (ADR-114, D10). Drawn from `then` itself, `first` is never
/// issued again.
pub struct FirstThen<I: ?Sized> {
    first: Mutex<Option<RunId>>,
    then: std::sync::Arc<I>,
}

impl<I: Ids + ?Sized> FirstThen<I> {
    /// Ids that start with `first`.
    pub fn new(first: RunId, then: std::sync::Arc<I>) -> FirstThen<I> {
        FirstThen {
            first: Mutex::new(Some(first)),
            then,
        }
    }
}

impl<I: Ids + ?Sized> Ids for FirstThen<I> {
    fn run_id(&self) -> RunId {
        let first = self
            .first
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        first.unwrap_or_else(|| self.then.run_id())
    }
}

/// `Ids` behind an `Arc`, for a holder that takes `Rc<dyn Ids>`: the job
/// pods of `boneli debug` draw from the same `RandomIds` as its verifier.
pub struct Shared<I: ?Sized>(pub std::sync::Arc<I>);

impl<I: Ids + ?Sized> Ids for Shared<I> {
    fn run_id(&self) -> RunId {
        self.0.run_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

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

    /// The plan's edge case: `FirstThen` and the atomic `RandomIds` pass
    /// the `Ids` contract, and the first id is the pre-drawn one.
    #[test]
    fn first_then_passes_the_ids_contract() {
        let random = Arc::new(RandomIds::new().expect("random"));
        let drawn = random.run_id();
        let ids = FirstThen::new(drawn.clone(), Arc::clone(&random));
        assert_eq!(ids.run_id(), drawn);
        let more = FirstThen::new(random.run_id(), Arc::clone(&random));
        boneli_app::contract::ids::run(&more).expect("the Ids contract");
        // Shared across threads: every id distinct.
        let all: Vec<RunId> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| s.spawn(|| (0..1_000).map(|_| random.run_id()).collect::<Vec<_>>()))
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("joined"))
                .collect()
        });
        let distinct: std::collections::BTreeSet<_> = all.iter().map(RunId::as_str).collect();
        assert_eq!(distinct.len(), all.len());
        assert!(!distinct.contains(drawn.as_str()));
    }
}

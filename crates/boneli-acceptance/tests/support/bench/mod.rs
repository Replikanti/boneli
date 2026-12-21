//! The onboarding benchmark's harness (#15, ADR-078 D3 to D9): what a row
//! of the benchmark runs on the env builder's rig (`super::env_builder`),
//! how it is classed, the private record it leaves and the public
//! aggregate pooled from those records. Shared by both pod targets: the
//! Claude Code target's `bench::row` runs a row with the real
//! `ClaudeCodeBuilder` by hand, and the sandbox target's
//! `agent::env_builder::bench_row_scripted` runs the fixture as a row with
//! a scripted agent in `oci-acceptance`, so the whole row path runs before
//! any paid row.
//!
//! - [`inputs`]: the run file, the list, the out directory and the row
//!   selection, all private inputs named by variables;
//! - [`record`]: the row ids, the classes and the record with its TSV
//!   codec;
//! - [`classify`]: the recording wrappers beside `Metered`, the class of a
//!   row, `clock_bound`, the coverage band and the verdicts of the two
//!   public rows;
//! - [`aggregate`]: the public aggregate and the identity guard;
//! - [`pod`]: the agent's pod of a row, sized for its commit;
//! - [`row`]: one row, from the fetch to the record;
//! - [`rule`]: the selection rule's pure functions, shared by the screen
//!   and preflight (ADR-078 D10).
//!
//! Nothing here holds a repository name of a drawn row: the list and the
//! run file come from the operator's private repository at run time.

pub mod aggregate;
pub mod classify;
pub mod inputs;
pub mod pod;
pub mod record;
pub mod row;
pub mod rule;

use std::fmt;
use std::path::Path;

use boneli_app::{ImageOrigin, ReplicaConfig};
use boneli_domain::{Budget, BuildBudget};
use boneli_replica_toml::{LoadPolicy, load};

use super::env_builder::{ATTEMPTS, BUILD_COST_MICRO_USD, acceptance_policy, bench_policy};
use super::{hex, sha256};
use inputs::github_repository;
use record::RowId;

/// The commitments to the draw salts (ADR-078 D3), one per round: round
/// `n`'s at index `n - 1`, each the SHA-256 of that round's salt, 64
/// lowercase hex characters (no line break), as 64 hex characters.
/// Candidates are screened in ascending SHA-256 of `<salt>/<owner>/<name>`,
/// lowercased ASCII; the salt itself is a private input (the list's
/// `salt`, under the list's `round`), drawn from 32 random bytes of the
/// operator's system before any candidate was looked at and published
/// with that round's aggregate. A commitment fixes its round's order
/// before the pool exists without letting anyone recompute the draw
/// before then. Each later round (a later playbook version, D9) draws
/// with a fresh salt whose commitment is appended here and merged before
/// its draw; an entry is never changed or removed, and no round reuses a
/// published salt, whose order anyone can then compute.
pub const DRAW_COMMITMENTS: &[&str] =
    &["f72f8fa070961228a7221bf2fc7dcfb6e8942fff61943ba1e287ddd3f14a4dd6"];

/// The draw salt: 64 lowercase hex characters whose SHA-256 is the
/// commitment it was checked against. Never printed: its `Debug` form
/// hides it, and the guards of `bench::row` and `bench::aggregate` hold it
/// as a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Salt(String);

impl fmt::Debug for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salt(..)")
    }
}

/// Why a salt is refused; no variant holds a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaltError {
    /// Not 64 lowercase hex characters.
    Form,
    /// Its SHA-256 is not the commitment.
    Commitment,
}

impl Salt {
    /// `text` as the salt, if it has the form and its SHA-256 (of the 64
    /// characters, as 64 lowercase hex) is `commitment`.
    pub fn parse(text: &str, commitment: &str) -> Result<Salt, SaltError> {
        let form = text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !form {
            return Err(SaltError::Form);
        }
        if commitment_of(text) != commitment {
            return Err(SaltError::Commitment);
        }
        Ok(Salt(text.to_owned()))
    }

    /// The salt's text, for a guard only.
    pub fn secret_text(&self) -> &str {
        &self.0
    }
}

/// The commitment to a salt's text: its SHA-256 as 64 lowercase hex.
pub fn commitment_of(text: &str) -> String {
    hex(&sha256(text.as_bytes()))
}

/// The drawn rows of a full list: 2 public rows + 18 = 20 (#15).
pub const DRAWN_ROWS: usize = 18;

/// The highest fallback step (ADR-078 D3): 0 is the base pool, 1 and 2
/// widen it.
pub const LAST_STEP: u8 = 2;

/// The salted hash a candidate is ordered by.
pub fn salted_hash(salt: &Salt, owner: &str, name: &str) -> [u8; 32] {
    sha256(
        format!("{}/{owner}/{name}", salt.0)
            .to_ascii_lowercase()
            .as_bytes(),
    )
}

/// Where a run's hosts may come from (ADR-078 D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostClass {
    /// The operator's own machine.
    Dev,
    /// A rented machine of runner class or better.
    Vm,
}

impl HostClass {
    pub fn name(self) -> &'static str {
        match self {
            HostClass::Dev => "dev",
            HostClass::Vm => "vm",
        }
    }

    pub fn parse(text: &str) -> Option<HostClass> {
        match text {
            "dev" => Some(HostClass::Dev),
            "vm" => Some(HostClass::Vm),
            _ => None,
        }
    }
}

/// The host settings of a row (ADR-078 D5): the run file's `[host]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSettings {
    pub class: HostClass,
    /// Every build's duration limit on this host.
    pub build_duration_ms: u64,
}

impl HostSettings {
    /// The SHA-256 of the settings' canonical text, as 64 hex characters.
    pub fn hash(&self) -> String {
        hex(&sha256(
            format!(
                "host.class={}\nhost.build_duration_ms={}\n",
                self.class.name(),
                self.build_duration_ms
            )
            .as_bytes(),
        ))
    }
}

/// The agent settings of a row (ADR-078 D5): equal for every row the
/// aggregate pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSettings {
    /// `sonnet` for the paid rows; `scripted` for the scripted row.
    pub model: String,
    pub max_turns: u32,
    pub job_cost_micro_usd: u64,
    pub job_wall_ms: u64,
    pub attempts: u32,
    pub build_cost_micro_usd: u64,
    /// The claude pin's version.
    pub pin: String,
    /// The catalogue as repository and digest pairs.
    pub catalogue: Vec<(String, String)>,
    /// The playbook's version (`sha256-<16 hex>`).
    pub playbook_version: String,
}

impl AgentSettings {
    /// One line per setting, in a fixed order.
    fn canonical(&self) -> String {
        let mut text = format!(
            "agent.model={}\nagent.max_turns={}\nagent.job_cost_micro_usd={}\n\
             agent.job_wall_ms={}\nagent.attempts={}\nagent.build_cost_micro_usd={}\n\
             agent.pin={}\nagent.playbook_version={}\n",
            self.model,
            self.max_turns,
            self.job_cost_micro_usd,
            self.job_wall_ms,
            self.attempts,
            self.build_cost_micro_usd,
            self.pin,
            self.playbook_version
        );
        for (image, digest) in &self.catalogue {
            text.push_str(&format!("agent.catalogue={image}@{digest}\n"));
        }
        text
    }

    /// The SHA-256 of the canonical text, as 64 hex characters.
    pub fn hash(&self) -> String {
        hex(&sha256(self.canonical().as_bytes()))
    }

    /// The lines the public aggregate shows of them: every setting but the
    /// catalogue's digests, which it counts.
    pub fn public_lines(&self) -> Vec<String> {
        vec![
            format!("settings.model: {}", self.model),
            format!("settings.max_turns: {}", self.max_turns),
            format!(
                "settings.job: {} micro-USD, {} ms",
                self.job_cost_micro_usd, self.job_wall_ms
            ),
            format!(
                "settings.build: {} attempts, {} micro-USD",
                self.attempts, self.build_cost_micro_usd
            ),
            format!("settings.catalogue: {} images", self.catalogue.len()),
            format!("pin.version: {}", self.pin),
            format!("playbook.version: {}", self.playbook_version),
        ]
    }
}

/// A public row (ADR-078 D6): its shipped hand configuration under
/// `replicas/` and the repository and commit that configuration pins.
pub struct PublicRow {
    pub id: RowId,
    pub url: String,
    pub owner: String,
    pub name: String,
    pub commit: String,
    pub hand: String,
}

/// The shipped configuration of a public row.
fn shipped_file(id: RowId) -> &'static str {
    match id {
        RowId::CalDiy => "cal-diy.toml",
        RowId::Documenso => "documenso.toml",
        RowId::Drawn(_) => panic!("a drawn row has no shipped configuration"),
    }
}

/// The public row `id` (`cal-diy` or `documenso`), read from the
/// workspace's `replicas/`: the repository is the configuration's own, so
/// it is named in one place only.
pub fn public_row(id: RowId) -> PublicRow {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../replicas")
        .join(shipped_file(id));
    let hand = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{id}: {e}"));
    let loaded = load(
        &ReplicaConfig {
            bytes: hand.clone().into_bytes(),
            origin: ImageOrigin::Operator,
        },
        &LoadPolicy::default(),
    )
    .unwrap_or_else(|e| panic!("{id}: the shipped configuration does not load: {e}"));
    let repository = loaded
        .repository
        .unwrap_or_else(|| panic!("{id}: the shipped configuration pins no repository"));
    let (owner, name) = github_repository(&repository.url)
        .unwrap_or_else(|| panic!("{id}: the pinned repository is not on GitHub"));
    PublicRow {
        id,
        owner: owner.to_owned(),
        name: name.to_owned(),
        url: repository.url.clone(),
        commit: repository.commit,
        hand,
    }
}

/// The owner and name of both public rows, which no drawn row may be.
pub fn public_repositories() -> Vec<(String, String)> {
    [RowId::CalDiy, RowId::Documenso]
        .into_iter()
        .map(|id| {
            let row = public_row(id);
            (row.owner, row.name)
        })
        .collect()
}

/// A row's budget (ADR-078 D6): the env builder's 16 attempts and 32 USD,
/// and the host's build duration from the run file.
pub fn row_budget(host: &HostSettings) -> BuildBudget {
    BuildBudget {
        attempts: ATTEMPTS,
        budget: Budget {
            cost_micro_usd: BUILD_COST_MICRO_USD,
            duration_ms: host.build_duration_ms,
        },
    }
}

/// A row's loader policy (ADR-078 D6): Cal.diy's is the acceptance
/// policy it was measured under; Documenso and the drawn rows take the
/// benchmark's, whose catalogue adds Documenso's images.
pub fn row_policy(id: RowId) -> LoadPolicy {
    match id {
        RowId::CalDiy => acceptance_policy(),
        RowId::Documenso | RowId::Drawn(_) => bench_policy(),
    }
}

//! Test-only composition root: live acceptance tests (ADR-014, D12).
//!
//! The library is empty; the tests under `tests/` wire real adapters
//! against real services and are `#[ignore]`d, because CI has neither the
//! services nor their credentials. Each test names what it needs in its
//! ignore reason and fails, naming the missing variable, when run without
//! it; it never skips.
//!
//! - `tests/github.rs`: `boneli-git-cli` and `boneli-forge-github` on the
//!   operator's private test repository (`docs/forge-github.md`).
//! - `tests/sandbox.rs` (target `boneli_acceptance_sandbox`): `node:22` and
//!   `postgres:17` pulled by `boneli-oci` and run as one pod of
//!   `boneli-sandbox-linux` (ADR-042); it needs the network and a prepared
//!   host (`docs/sandbox-linux.md`).
//! - `tests/claude_code.rs` (target `boneli_acceptance_claude_code`): the
//!   Claude Code adapter's live run, two jobs against the real API through
//!   the real egress with the operator's token (ADR-053,
//!   `docs/agent-claude-code.md`); it runs by hand, never in a workflow.
#![doc(test(attr(forbid(unsafe_code))))]

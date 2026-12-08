//! The shim's host tests (ADR-050): they start pods and sandboxes, so they
//! are `#[ignore = "host: ..."]` and run in a delegated scope with
//! `BONELI_SYS_TEST_CGROUP=self` (CLAUDE.md, "Host tests (boneli-shim)").
//! They run the shim binary named by `BONELI_SHIM_BINARY` (CI: the static
//! musl build), else cargo's build of this crate's binary, and report
//! which one and whether it is static.
//!
//! - `pod::` runs the shim in pods of the real adapter.
//! - `spawned::` runs it on `boneli_sys::spawn`, for what a pod cannot
//!   build: a host file as stdin, a writable bind.
//! - `binary::` checks that the named binary is static.
//! - `relayed::` runs it with `--relay-output` in pods (ADR-062).
//! - `probe::` is this binary re-executed inside a pod.

mod binary;
mod pod;
mod probe;
mod relayed;
mod spawned;
mod support;

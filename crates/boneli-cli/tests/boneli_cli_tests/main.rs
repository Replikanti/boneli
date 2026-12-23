//! The binary `boneli` itself: its exit codes, what it writes where, and,
//! on a prepared host (CLAUDE.md, "Host tests (boneli-cli)"), the Linux
//! adapter, the sweep of a killed process's pod, the real egress proxy and
//! `boneli run` end to end on a fake Messages API, and `boneli debug --dry-run`
//! end to end with one fake per job, `boneli case build` on a synthetic case
//! set and `boneli bench` over what it built (ADR-119).
//! `trust refresh` against the real TUF repositories runs by hand and in
//! `oci-acceptance`.

mod bench;
mod case_build;
mod cases_doc;
mod cli;
mod debug;
mod fake_api;
mod host;
mod onboard;
mod playbooks;
mod run;
mod support;
mod trust;

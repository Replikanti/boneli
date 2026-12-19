//! The binary `boneli` itself: its exit codes, what it writes where, and,
//! on a prepared host (CLAUDE.md, "Host tests (boneli-cli)"), the Linux
//! adapter, the sweep of a killed process's pod and the real egress proxy.
//! `trust refresh` against the real TUF repositories runs by hand and in
//! `oci-acceptance`.

mod cases_doc;
mod cli;
mod host;
mod playbooks;
mod support;
mod trust;

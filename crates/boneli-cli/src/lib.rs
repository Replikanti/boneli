//! Boneli composition root and CLI (ADR-093): the crate of the binary
//! `boneli`, which wires the adapters from one configuration file and runs
//! them by hand.
//!
//! - [`args`]: the command line; only `--flag value`.
//! - [`log`]: one JSON object per line on standard error.
//! - [`config`]: the configuration file, the rules on who may write it and
//!   every key.
//! - [`work`]: the directory of one process below `work`, and the sweep of
//!   the directories and pods a dead process left.
//! - [`sandbox`]: the sandbox adapters compiled in and the choice between
//!   them, which never falls back (ADR-054).
//! - [`tls`]: the dial every HTTPS client of the CLI shares, with the key
//!   exchange chosen per host (ADR-016, D7) and the customer's proxy.
//! - [`images`]: the image store on that dial, as the sandbox's source of
//!   root filesystems.
//! - [`egress`]: the allowlists of a run's phases and the log each leaves.
//! - [`startup`]: what every command that uses a sandbox starts with.
//! - [`check`]: `boneli check`.
//! - [`trust`]: `boneli trust refresh`, and the identity check of the
//!   trust directories (ADR-095).
//! - [`playbooks`]: the playbook format and the directory they are loaded
//!   from (ADR-099).
//! - [`run`]: the stages of `boneli run` over the ports (ADR-106), and
//!   [`wire`]: the adapters it runs on. [`pods`] gives the agent's jobs
//!   their replica pods, [`ticket`] reads the ticket file, [`ids`] makes
//!   ids nobody in a pod can predict. [`stages`] holds the stages `run`
//!   and `debug` share.
//! - [`debug`]: the stages of `boneli debug` (ADR-114), its agent jobs
//!   and its summary, and `debug::wire`: the adapters it runs on;
//!   [`forge`] opens the GitHub App and gives git its token for the
//!   forge's repository only, [`clock`] measures the jobs.
//! - [`onboard`]: the stages, the sweep and the record of `boneli onboard`
//!   over the ports (ADR-112, D4), and [`wire::onboard`]: the adapters it
//!   runs on.
//! - [`case_build`]: the loop of `boneli case build` over the ports
//!   (ADR-119), and `case_build::wire`: the adapters it runs on. [`rigs`]
//!   opens each case's replica, [`case_dirs`] says where a case set, its
//!   out directory and its repositories may lie, [`bench_lines`] holds the
//!   lines that may be published and [`private_report`] what may not.
//!
//! `docs/cli.md` is the operator's side of it.
#![doc(test(attr(forbid(unsafe_code))))]

pub mod args;
pub mod bench;
pub mod bench_lines;
pub mod case_build;
pub mod case_dirs;
pub mod cgroup;
pub mod check;
pub mod clock;
pub mod config;
pub mod debug;
pub mod egress;
#[cfg(test)]
mod faults;
pub mod forge;
pub mod ids;
pub mod images;
pub mod log;
pub mod onboard;
mod places;
pub mod playbooks;
pub mod pods;
pub mod private_report;
pub mod rigs;
pub mod run;
pub mod sandbox;
pub mod stages;
pub mod startup;
pub mod ticket;
pub mod tls;
pub mod trust;
pub mod wire;
pub mod work;

use std::ffi::OsString;
use std::io::Write;

use crate::args::Invocation;
use crate::log::{Level, Log};

/// The exit code of a command that did what it was asked.
pub const EXIT_OK: u8 = 0;
/// The exit code of a check or a run that did not hold: a TUF root that
/// did not refresh, a benchmark case that was not built, a benchmark round
/// that did not start or is no measurement.
pub const EXIT_FAILED: u8 = 1;
/// The exit code of a usage or configuration error, a host the selected
/// sandbox adapter refuses included: nothing was run.
pub const EXIT_CONFIG: u8 = 2;

/// Runs the command line `args`, without the program's name: results go to
/// `out`, everything else to `log`. Returns the exit code.
pub fn run(args: impl IntoIterator<Item = OsString>, out: &mut dyn Write, log: &Log) -> u8 {
    let invocation = match args::parse(args) {
        Ok(invocation) => invocation,
        Err(e) => {
            log.event(
                Level::Error,
                "usage.error",
                [("error", e.to_string().into())],
            );
            return EXIT_CONFIG;
        }
    };
    match invocation {
        Invocation::Help => {
            // A closed standard output is the reader's choice.
            let _ = out.write_all(args::HELP.as_bytes());
            EXIT_OK
        }
        Invocation::Check { config } => check::command(&config, out, log),
        Invocation::Run {
            config,
            replica,
            ticket,
        } => {
            let files = wire::Files {
                config: &config,
                replica: &replica,
                ticket: &ticket,
            };
            wire::command(&files, out, log)
        }
        Invocation::Debug {
            config,
            replica,
            ticket,
            base,
            previous,
            dry_run,
        } => {
            let files = wire::Files {
                config: &config,
                replica: &replica,
                ticket: &ticket,
            };
            let args = debug::wire::DebugArgs {
                base,
                previous,
                dry_run,
            };
            debug::wire::command(&files, &args, out, log)
        }
        Invocation::Onboard {
            config,
            repo,
            commit,
            replica,
        } => {
            let files = wire::onboard::Files {
                config: &config,
                repo: &repo,
                commit: &commit,
                replica: replica.as_deref(),
            };
            wire::onboard::command(&files, out, log)
        }
        Invocation::CaseBuild {
            config,
            cases,
            out: out_dir,
            case,
        } => {
            let args = case_build::wire::CaseBuildArgs {
                config: &config,
                cases: &cases,
                out: &out_dir,
                case: case.as_ref(),
            };
            case_build::wire::command(&args, out, log)
        }
        Invocation::Bench {
            config,
            cases,
            round,
            out: out_dir,
            dry_run,
        } => {
            let args = bench::wire::BenchArgs {
                config: &config,
                cases: &cases,
                round: &round,
                out: &out_dir,
                dry_run,
            };
            bench::wire::command(&args, out, log)
        }
        Invocation::TrustRefresh { config, root } => trust::command(&config, root, out, log),
    }
}

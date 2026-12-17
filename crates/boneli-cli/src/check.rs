//! `boneli check`: everything a run needs of the configuration and the
//! host, without a run (ADR-093, D6). The store of `store.root` is not
//! opened: it has one user at a time (ADR-012), and a check must not fail
//! because a run is under way.

use std::io::Write;
use std::path::Path;

use crate::log::{self, Level, Log};
use crate::sandbox::{ADAPTERS, Adapter};
use crate::{EXIT_CONFIG, EXIT_OK, config, startup};

/// Runs the command and gives its exit code.
pub fn command(path: &Path, out: &mut dyn Write, log: &Log) -> u8 {
    with(path, ADAPTERS, out, log)
}

fn with(path: &Path, adapters: &[Adapter], out: &mut dyn Write, log: &Log) -> u8 {
    let config = match config::load(path) {
        Ok(config) => config,
        Err(e) => {
            for problem in e.problems {
                let fields = [("file", log::path(path)), ("error", problem.into())];
                log.event(Level::Error, "config.error", fields);
            }
            return EXIT_CONFIG;
        }
    };
    let runtime = match startup::start(&config, adapters, log) {
        Ok(runtime) => runtime,
        Err(why) => {
            log.event(Level::Error, "start.failed", [("error", why.into())]);
            return EXIT_CONFIG;
        }
    };
    let adapter = runtime.adapter;
    drop(runtime);
    // A closed standard output is the reader's choice; the exit code says
    // the same.
    let _ = writeln!(
        out,
        "ok: the configuration and this host hold for the sandbox adapter {adapter}"
    );
    EXIT_OK
}

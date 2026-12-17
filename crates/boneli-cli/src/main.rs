//! The binary `boneli`.

use std::process::ExitCode;

use boneli_cli::log::Log;

fn main() -> ExitCode {
    let code = boneli_cli::run(
        std::env::args_os().skip(1),
        &mut std::io::stdout(),
        &Log::stderr(),
    );
    ExitCode::from(code)
}

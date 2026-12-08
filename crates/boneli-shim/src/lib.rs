//! `boneli-shim`: PID 1 of an exec in a sandbox (#9, ADR-050).
//!
//! `/run/boneli/shim [--relay-output] [--forward <broker>=<port>]... -- <program> [<arg>...]`
//!
//! The caller names the shim as an exec's or a service's program, so it is
//! PID 1 of that exec's own PID namespace (ADR-042, D3). [`run`] does, in
//! this order:
//!
//! 1. becomes the namespace's init (`boneli_sys::init::Init::take`), which
//!    refuses anything but PID 1 of one thread, so nothing is bound when
//!    the shim is not PID 1;
//! 2. reads its [`args`];
//! 3. checks that each forwarded broker's socket is a socket ([`brokers`]);
//! 4. checks the descriptor budget ([`limits`]), the relay's included;
//! 5. below Landlock ABI 3, where its domain cannot refuse `truncate`,
//!    checks that it holds no file a magic link could empty ([`fds`]);
//! 6. checks the mounts its domain's write rules name ([`mounts`]);
//! 7. binds listeners on `127.0.0.1:<port>` and `[::1]:<port>` per forward
//!    ([`relay`]);
//! 8. puts itself in its file-system Landlock domain ([`domain`]);
//! 9. makes itself not dumpable (`boneli_sys::init::set_not_dumpable`,
//!    ADR-062 D3), in every mode, so no process of the exec can reopen its
//!    descriptors through `/proc/1/fd`, read `/proc/1/environ` (the
//!    program's whole environment) or take a descriptor of it with
//!    `pidfd_getfd`; with `--relay-output`, makes the output's
//!    socketpairs ([`output`]);
//! 10. starts the program with a clean signal state, and with
//!     `--relay-output` the sockets as its 1 and 2;
//! 11. runs one single-threaded `poll` loop that reaps every process of the
//!     namespace, hands signals on to the program, relays the forwards and,
//!     with `--relay-output`, the program's output, and exits with the
//!     program's status ([`status`]) as soon as the program ends; the
//!     kernel then ends the rest of the namespace. With `--relay-output` it
//!     first counts the bytes queued on both sockets, then reaps the
//!     program, then relays exactly those bytes ([`output`]).
//!
//! Diagnostics, prefixed `boneli-shim: `, go to stderr only before the
//! program starts and on the shim's own fatal exit. Without
//! `--relay-output` the program's stdout and stderr are the shim's own 1
//! and 2, so while it runs they are the program's alone; with it, a write
//! on stdout that is not the program's ends the exec with 125 and one line
//! after the relayed error output (ADR-062, D2).
#![doc(test(attr(forbid(unsafe_code))))]

pub mod args;
pub mod brokers;
pub mod domain;
pub mod fds;
pub mod limits;
pub mod mounts;
pub mod output;
pub mod relay;
pub mod status;

use std::ffi::OsString;
use std::fmt::Display;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use boneli_sys::init::{FORWARDED, Init, NotInit, Program, set_not_dumpable};
use boneli_sys::{Abi, Error, ExitStatus};

use crate::args::{Args, USAGE};
use crate::output::{Foreign, Output};
use crate::relay::Relay;
use crate::status::SHIM_FAILED;

/// The prefix of every line the shim writes.
pub const PREFIX: &str = "boneli-shim: ";

/// The first Landlock ABI that handles `truncate`.
pub const TRUNCATE_ABI: u32 = 3;

/// The error a program gets when the pod's process limit stopped its fork.
const EAGAIN: i32 = 11;

/// Writes one diagnostic line to stderr.
fn say(message: impl Display) {
    // A failed write to stderr leaves nothing to report to.
    let _ = writeln!(std::io::stderr(), "{PREFIX}{message}");
}

/// The shim's own failure: a line on stderr and [`SHIM_FAILED`].
fn failed(message: impl Display) -> i32 {
    say(message);
    SHIM_FAILED
}

/// Runs the shim with `args` (after `argv[0]`) and returns its exit code.
/// `env` is the program's whole environment.
pub fn run(args: Vec<OsString>, env: Vec<(OsString, OsString)>) -> i32 {
    let init = match Init::take(&FORWARDED) {
        Ok(init) => init,
        Err(Error::NotInit(NotInit::NotPid1)) => {
            return failed("not PID 1 of its PID namespace: it must be the program of an exec");
        }
        Err(e) => return failed(format!("cannot become the init: {e}")),
    };
    let args = match Args::parse(args) {
        Ok(args) => args,
        Err(e) => return failed(format!("{e}\n{USAGE}")),
    };
    let mut forwards = Vec::new();
    for forward in &args.forwards {
        match brokers::check(&forward.broker) {
            Ok(socket) => forwards.push((forward.port, socket)),
            Err(e) => return failed(e),
        }
    }
    let soft = std::fs::read_to_string("/proc/self/limits")
        .map_err(|e| limits::BudgetError::Unreadable(e.to_string()))
        .and_then(|text| limits::soft_open_files(&text));
    if let Err(e) = soft.and_then(|soft| limits::check(forwards.len(), args.relay_output, soft)) {
        return failed(e);
    }
    let abi = match Abi::current() {
        Ok(abi) => abi,
        Err(e) => return failed(format!("the Landlock domain cannot be built: {e}")),
    };
    let truncate_handled = abi.version() >= TRUNCATE_ABI;
    if !truncate_handled {
        let held = fds::held(init.as_fd().as_raw_fd())
            .map_err(|e| format!("/proc/self/fd cannot be read: {e}"))
            .and_then(|held| fds::check(&held).map_err(|e| e.to_string()));
        if let Err(e) = held {
            return failed(e);
        }
    }
    let layout = match std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| mounts::MountError(format!("/proc/self/mountinfo cannot be read: {e}")))
        .and_then(|text| mounts::parse(&text))
        .and_then(|entries| {
            let dev = |path: &str| {
                std::fs::metadata(path)
                    .ok()
                    .map(|m| mounts::split_dev(m.dev()))
            };
            let proc_self = std::fs::read_link("/proc/self")
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            mounts::check(
                &entries,
                &mounts::Seen {
                    dev: &dev,
                    proc_self,
                    truncate_handled,
                },
            )
        }) {
        Ok(layout) => layout,
        Err(e) => return failed(format!("the mounts do not allow the shim's domain: {e}")),
    };
    let mut relay = match Relay::bind(&forwards) {
        Ok(relay) => relay,
        Err(e) => return failed(e),
    };
    if let Err(e) = domain::apply(abi, &domain::rules_in(abi, layout, Path::new("/"))) {
        return failed(format!("the Landlock domain cannot be applied: {e}"));
    }
    let program = match Program::new(&args.program, &args.args, &env) {
        Ok(program) => program,
        Err(e) => return failed(format!("{}: {e}", args.program.display())),
    };
    let (program, prepared) = if args.relay_output {
        match relay_ends() {
            Ok((prepared, stdout, stderr)) => (program.with_output(stdout, stderr), Some(prepared)),
            Err(e) => return failed(format!("the output relay cannot be set up: {e}")),
        }
    } else {
        (program, None)
    };
    if let Err(e) = set_not_dumpable() {
        return failed(format!("cannot make the shim not dumpable: {e}"));
    }
    let pid = match init.spawn(&program) {
        Ok(pid) => pid,
        Err(Error::Exec { errno }) => {
            say(format!(
                "{}: {}",
                args.program.display(),
                std::io::Error::from_raw_os_error(errno)
            ));
            return status::exec_failed(errno);
        }
        Err(Error::Sys { call, errno }) if errno == EAGAIN => {
            return failed(format!(
                "{call}: {}: the pod's process limit leaves no room for the program",
                std::io::Error::from_raw_os_error(errno)
            ));
        }
        Err(e) => return failed(format!("cannot start {}: {e}", args.program.display())),
    };
    if let Some(prepared) = prepared {
        relay.set_output(prepared.started(pid));
    }
    match serve(&init, &mut relay, pid) {
        Ok(code) => code,
        Err(e) => {
            // The program dies with the namespace when the shim exits.
            let _ = init.forward(pid, 9);
            failed(format!("the relay failed: {e}"))
        }
    }
}

/// The output relay's socketpairs, writing into copies of this process's
/// descriptors 1 and 2, and the program's two ends. Neither copy nor socket can
/// take the number 1 or 2: std's runtime opens `/dev/null` on a closed 0,
/// 1 or 2 before `main`, so all three are open here, and a closed one is
/// the null device.
fn relay_ends() -> std::io::Result<(output::Prepared, OwnedFd, OwnedFd)> {
    let stdout = std::io::stdout().as_fd().try_clone_to_owned()?;
    let stderr = std::io::stderr().as_fd().try_clone_to_owned()?;
    output::prepare(stdout, stderr)
}

/// The loop: relays until the program has ended, reaping every child and
/// handing every forwarded signal on to `program`. Returns the exit code.
fn serve(init: &Init, relay: &mut Relay, program: i32) -> Result<i32, Error> {
    loop {
        let stepped = relay.step(Some(init.as_fd()), None)?;
        if let Some(foreign) = stepped.foreign
            && let Some(output) = relay.output_mut()
        {
            return Ok(refuse(init, Some(program), output, foreign));
        }
        if !stepped.extra_ready {
            continue;
        }
        // Standard signals do not queue: one `SIGCHLD` may stand for many
        // children, so every turn with a signal reaps until none is left.
        let mut signals = Vec::new();
        while let Some(signal) = init.next_signal()? {
            signals.push(signal.signo);
        }
        if let Some(output) = relay.output_mut() {
            match reap_relayed(init, output, program)? {
                Some(Ok(how)) => return Ok(status::code(how)),
                Some(Err(foreign)) => return Ok(refuse(init, None, output, foreign)),
                None => {}
            }
        } else {
            let mut ended = None;
            while let Some((pid, how)) = init.reap()? {
                if pid == program {
                    ended = Some(how);
                }
            }
            if let Some(how) = ended {
                return Ok(status::code(how));
            }
        }
        for signo in signals.into_iter().filter(|s| FORWARDED.contains(s)) {
            // The program is not reaped yet, so it exists; a failure here
            // would only lose the signal, never reach another process.
            let _ = init.forward(program, signo);
        }
    }
}

/// Reaps every child that has ended, under `--relay-output` (ADR-062, D1).
/// When the program has ended, it counts the bytes queued on both sockets
/// while the program is still a zombie, so its pid names no other process
/// while those bytes are judged; then reaps it and relays exactly that
/// many. Returns how the program ended, or the foreign write the relay
/// stopped at; `None` while it runs.
fn reap_relayed(
    init: &Init,
    output: &mut Output,
    program: i32,
) -> Result<Option<Result<ExitStatus, Foreign>>, Error> {
    while let Some(pid) = init.peek()? {
        if pid != program {
            init.reap_pid(pid)?;
            continue;
        }
        let counted = output.queued()?;
        let how = init.reap_pid(pid)?;
        return Ok(Some(match output.drain(counted)? {
            Some(foreign) => Err(foreign),
            None => Ok(how),
        }));
    }
    Ok(None)
}

/// A foreign write on the program's stdout (ADR-062, D2): kills the
/// program unless it is reaped already (`program` is then `None`, because
/// its pid may name another process), writes out what was the program's
/// before it, then the diagnostic line, and fails with [`SHIM_FAILED`].
fn refuse(init: &Init, program: Option<i32>, output: &mut Output, foreign: Foreign) -> i32 {
    if let Some(pid) = program {
        // The shim's exit ends the namespace either way.
        let _ = init.forward(pid, 9);
    }
    // What cannot be written out now is lost with an exec that fails.
    let _ = output.settle();
    failed(foreign)
}

/// A short directory for the unit tests' Unix sockets (`sun_path` holds
/// 108 bytes), unique per process and call.
#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "bshim-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("a test directory");
    dir
}

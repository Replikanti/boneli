//! Failure details (ADR-048, D6). A detail reaches `DebugTicket`'s event
//! log, terminals and reports: it names the step and how the command ended,
//! escapes the workload's error output, lists the calls the sandbox
//! refused (ADR-042, D10) so a refusal can be told from a PostgreSQL error,
//! and is capped by `cap_detail` at 1 MiB (ADR-023, D2). It is never
//! blank. A `Command` is never formatted: it holds `PGPASSWORD`.

use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use boneli_app::{
    DataError, ExecResult, ExitStatus, FaultOrigin, Limits, SandboxError, cap_detail,
};

/// A failure with this detail, capped, and whose it is (ADR-087); no
/// clock ended it.
pub(crate) fn failed(detail: String, origin: FaultOrigin) -> DataError {
    DataError::Failed {
        detail: cap_detail(detail),
        origin,
        timed_out: false,
    }
}

/// A failure of the adapter's own, the runner's files or the host: the
/// host's (ADR-087).
pub(crate) fn host(detail: String) -> DataError {
    failed(detail, FaultOrigin::Host)
}

/// The sandbox did not run the step: whose that is the sandbox says.
pub(crate) fn from_sandbox(step: &str, error: &SandboxError) -> DataError {
    failed(format!("{step}: {error}"), error.origin())
}

/// The step that opens a registered dump on the host (ADR-056, D2).
pub(crate) fn open_step(name: &str) -> String {
    format!("open the registered dump \"{name}\"")
}

/// A registered dump refused because another local user could read it in
/// the exec arguments that carry it (ADR-056, D8).
pub(crate) fn argv_visible(name: &str, why: &str) -> String {
    format!(
        "check the host for the registered dump \"{name}\": {why}. The dump crosses the host \
         as exec arguments; mount /proc with hidepid=invisible (or noaccess or ptraceable), \
         or accept the risk with the override allow_dump_in_argv (ADR-056, D8)"
    )
}

/// A `registered:` name the configuration does not list.
pub(crate) fn not_registered(name: &str) -> String {
    format!(
        "the dump \"{name}\" is not registered: the operator lists the dumps registered:<name> \
         can load in the adapter's configuration (ADR-056, D1)"
    )
}

/// The transport passed its bound before the next exec (ADR-056, D3).
pub(crate) fn transfer_passed(name: &str, transfer_ms: u64, done: u64, total: u64) -> String {
    format!("transfer of \"{name}\" passed transfer_ms {transfer_ms} after chunk {done} of {total}")
}

/// The reader thread gave no answer to the open, its mount check and path
/// checks included, within the load's `transfer_ms` (ADR-059, D1).
pub(crate) fn open_no_answer(name: &str, transfer_ms: u64) -> String {
    format!(
        "{}: no answer from the host within transfer_ms {transfer_ms}: a lookup or a read on \
         the way to the dump hangs; the reader is left behind (ADR-059, D1)",
        open_step(name)
    )
}

/// The reader thread gave no answer to a chunk read, the last one's end
/// check included, within what was left of `transfer_ms`.
pub(crate) fn chunk_no_answer(step: &str, left_ms: u64, transfer_ms: u64) -> String {
    format!(
        "{step}: no answer from the host within the {left_ms} ms left of transfer_ms \
         {transfer_ms}: a read of the registered dump hangs; the reader is left behind \
         (ADR-059, D1)"
    )
}

/// The reader thread ended without answering `step`.
pub(crate) fn reader_vanished(step: &str) -> String {
    format!("{step}: the reader of the registered dump ended without an answer (ADR-059, D1)")
}

/// An earlier reader of the same path was abandoned and has not ended
/// (ADR-059, D2).
pub(crate) fn earlier_abandoned(name: &str, path: &Path) -> String {
    format!(
        "{}: an earlier read of {} got no answer within transfer_ms and has not returned; \
         loads of this file wait until it does (ADR-059, D2)",
        open_step(name),
        path.as_os_str().as_bytes().escape_ascii()
    )
}

/// An earlier reader of the same path, whose load ended normally, was
/// still closing the file at the deadline (ADR-059, D2).
pub(crate) fn earlier_running(name: &str, path: &Path, transfer_ms: u64) -> String {
    format!(
        "{}: an earlier reader of {} had not ended within transfer_ms {transfer_ms}; loads of \
         this file wait until it does (ADR-059, D2)",
        open_step(name),
        path.as_os_str().as_bytes().escape_ascii()
    )
}

/// The runner's mountinfo cannot be read or parsed, which no override
/// covers (ADR-059, D4).
pub(crate) fn mountinfo_unjudged(name: &str, problem: &str) -> String {
    format!(
        "check the host for the registered dump \"{name}\": the runner's mountinfo cannot be \
         judged: {problem}. The override allow_dump_in_argv does not cover this: without the \
         mountinfo the mount check cannot run (ADR-059, D4)"
    )
}

/// A transport step killed at a wall time its bound cut.
pub(crate) fn transfer_cut(name: &str, transfer_ms: u64) -> String {
    format!(
        "the wall time was cut to what was left of transfer_ms {transfer_ms} of the registered \
         dump \"{name}\""
    )
}

/// How a command ended, in words.
fn status(status: ExitStatus, limits: &Limits) -> String {
    match status {
        ExitStatus::Code(code) => format!("exit code {code}"),
        ExitStatus::Signal(signal) => format!("killed by signal {signal}"),
        ExitStatus::TimedOut => format!("timed out after {} ms", limits.wall_ms),
    }
}

/// The step ran and failed, or gave output the adapter refuses
/// (`problem`). `origin` is whose that is: the database server's answer
/// in the configuration's container is the workload's; a step killed at a
/// wall time the host's transport cut is the host's.
pub(crate) fn from_exec(
    step: &str,
    result: &ExecResult,
    limits: &Limits,
    problem: Option<&str>,
    origin: FaultOrigin,
) -> DataError {
    let mut detail = format!("{step}: {}", status(result.status, limits));
    if let Some(problem) = problem {
        let _ = write!(detail, "; {problem}");
    }
    if !result.stderr.is_empty() {
        let _ = write!(detail, "; stderr: {}", result.stderr.escape_ascii());
    }
    let refusals = &result.refusals;
    if !refusals.entries.is_empty() || !refusals.complete {
        let _ = write!(
            detail,
            "; refused calls ({}):",
            if refusals.complete {
                "complete"
            } else {
                "incomplete"
            }
        );
        for r in &refusals.entries {
            let _ = write!(detail, " {} {} x{};", r.row, r.syscall, r.count);
        }
    }
    // A step its wall limit ended carries the clock mark, whoever's it is
    // (ADR-087, D6): a restore at its full wall_ms as much as a cut one.
    DataError::Failed {
        detail: cap_detail(detail),
        origin,
        timed_out: result.status == ExitStatus::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_app::{MAX_DETAIL_BYTES, Refusal, Refusals};
    use boneli_domain::values::is_blank;

    fn limits() -> Limits {
        Limits {
            wall_ms: 4_321,
            output_bytes: 1 << 20,
        }
    }

    fn result(status: ExitStatus, stderr: &[u8]) -> ExecResult {
        ExecResult {
            status,
            stdout: vec![],
            stderr: stderr.to_vec(),
            refusals: Refusals::none(),
            throttled: false,
        }
    }

    fn text(error: DataError) -> String {
        match error {
            DataError::Failed { detail, .. } => detail,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn failure_detail_is_escaped() {
        let d = text(from_exec(
            "restore",
            &result(ExitStatus::Code(3), b"a\x1b[2J\rb\0c\xff"),
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(d.contains("a\\x1b[2J\\rb\\x00c\\xff"), "{d}");
        assert!(
            !d.contains('\x1b') && !d.contains('\r') && !d.contains('\0'),
            "{d}"
        );
    }

    #[test]
    fn failure_detail_never_blank() {
        let d = text(from_exec(
            "copy",
            &result(ExitStatus::Code(3), b""),
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(!is_blank(&d) && d.contains("exit code 3"), "{d}");
        let d = text(from_exec(
            "copy",
            &result(ExitStatus::TimedOut, b""),
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(d.contains("timed out after 4321 ms"), "{d}");
        let d = text(from_exec(
            "copy",
            &result(ExitStatus::Signal(9), b""),
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(d.contains("signal 9"), "{d}");
        let d = text(from_sandbox("copy_out", &SandboxError::NotFound));
        assert!(!is_blank(&d) && d.starts_with("copy_out: "), "{d}");
    }

    #[test]
    fn failure_detail_is_capped() {
        let d = text(from_exec(
            "restore",
            &result(ExitStatus::Code(1), &vec![b'e'; 2 << 20]),
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(d.len() <= MAX_DETAIL_BYTES, "{}", d.len());
        assert!(d.ends_with(" bytes in all]"), "{}", &d[d.len() - 40..]);
    }

    #[test]
    fn failure_detail_lists_refusals() {
        let mut r = result(ExitStatus::Code(1), b"boom");
        r.refusals = Refusals {
            entries: vec![Refusal {
                row: String::from("NewUserNamespace"),
                syscall: String::from("unshare"),
                arguments: String::from("flags=CLONE_NEWUSER"),
                errno: String::from("EPERM"),
                count: 2,
                pid: Some(7),
                comm: Some(String::from("psql")),
            }],
            complete: false,
        };
        let d = text(from_exec(
            "restore",
            &r,
            &limits(),
            None,
            FaultOrigin::Workload,
        ));
        assert!(
            d.contains("refused calls (incomplete): NewUserNamespace unshare x2;"),
            "{d}"
        );
    }
}

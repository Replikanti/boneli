//! Failure details (ADR-048, D6). A detail reaches `DebugTicket`'s event
//! log, terminals and reports: it names the step and how the command ended,
//! escapes the workload's error output, lists the calls the sandbox
//! refused (ADR-042, D10) so a refusal can be told from a PostgreSQL error,
//! and is capped by `cap_detail` at 1 MiB (ADR-023, D2). It is never
//! blank. A `Command` is never formatted: it holds `PGPASSWORD`.

use std::fmt::Write as _;

use boneli_app::{DataError, ExecResult, ExitStatus, Limits, SandboxError, cap_detail};

/// A failure with this detail, capped.
pub(crate) fn failed(detail: String) -> DataError {
    DataError::Failed {
        detail: cap_detail(detail),
    }
}

/// The sandbox did not run the step.
pub(crate) fn from_sandbox(step: &str, error: &SandboxError) -> DataError {
    failed(format!("{step}: {error}"))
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
/// (`problem`).
pub(crate) fn from_exec(
    step: &str,
    result: &ExecResult,
    limits: &Limits,
    problem: Option<&str>,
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
    failed(detail)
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
        }
    }

    fn text(error: DataError) -> String {
        match error {
            DataError::Failed { detail } => detail,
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
        ));
        assert!(!is_blank(&d) && d.contains("exit code 3"), "{d}");
        let d = text(from_exec(
            "copy",
            &result(ExitStatus::TimedOut, b""),
            &limits(),
            None,
        ));
        assert!(d.contains("timed out after 4321 ms"), "{d}");
        let d = text(from_exec(
            "copy",
            &result(ExitStatus::Signal(9), b""),
            &limits(),
            None,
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
        let d = text(from_exec("restore", &r, &limits(), None));
        assert!(
            d.contains("refused calls (incomplete): NewUserNamespace unshare x2;"),
            "{d}"
        );
    }
}

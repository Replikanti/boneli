//! The shim's exit status (ADR-050, D7): the program's code; 128 + n when
//! signal n ended it; 125 for the shim's own failure, 126 when the program
//! cannot be executed, 127 when it does not exist (the `env(1)`
//! convention). The kernel drops a signal a PID namespace's init sends
//! itself without a handler, so the shim cannot die of the program's
//! signal and reports it as 128 + n instead.

use boneli_sys::ExitStatus;

/// The shim itself failed: an argument, a broker socket, the descriptor
/// budget, the mounts, a listener, the domain or the loop.
pub const SHIM_FAILED: i32 = 125;

/// The program exists but could not be executed.
pub const CANNOT_EXECUTE: i32 = 126;

/// The program does not exist.
pub const NOT_FOUND: i32 = 127;

/// The exit code for how the program ended.
pub fn code(status: ExitStatus) -> i32 {
    match status {
        ExitStatus::Exited(code) => code & 0xff,
        ExitStatus::Signaled(signo) => 128 + signo,
    }
}

/// The exit code for an `execve` of the program that failed with `errno`.
pub fn exec_failed(errno: i32) -> i32 {
    if std::io::Error::from_raw_os_error(errno).kind() == std::io::ErrorKind::NotFound {
        NOT_FOUND
    } else {
        CANNOT_EXECUTE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        for c in [0, 1, 125, 126, 127, 255] {
            assert_eq!(code(ExitStatus::Exited(c)), c);
        }
        assert_eq!(code(ExitStatus::Signaled(15)), 143);
        assert_eq!(code(ExitStatus::Signaled(9)), 137);
        assert_eq!(code(ExitStatus::Signaled(11)), 139);
        // ENOENT is 127; EACCES, ENOEXEC and ENOTDIR are 126.
        assert_eq!(exec_failed(2), NOT_FOUND);
        for errno in [13, 8, 20, 26] {
            assert_eq!(exec_failed(errno), CANNOT_EXECUTE, "{errno}");
        }
    }
}

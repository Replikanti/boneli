//! A PID namespace's init (#9, ADR-050): what the shim needs beyond std to
//! be PID 1 of an exec's PID namespace, reap it, hand signals on to its
//! program and relay connections, so that the shim itself has no `unsafe`.
//!
//! [`Init`] is the init's state: the signals it takes over a `signalfd`
//! instead of handlers, and every child of the process, which
//! [`Init::reap`] takes with `waitid(P_ALL)`. That is the call the
//! runtime's own processes must never make, because the runner reaps its
//! anchors and programs through their pidfds (`anchor.rs`); so an `Init`
//! exists only in a process that is PID 1 of its PID namespace, checked by
//! [`Init::take`], which the runner never is. It also exists only in a
//! process of one thread: a signal blocked in one thread and not in
//! another goes to the other, and a `SIGCHLD` at its default disposition
//! is then dropped, so the `signalfd` would miss it.
//!
//! [`Init::spawn`] starts the program with `fork` and `execve`, not std's
//! `Command`: std keeps the parent's signal mask, so the program would start
//! with `SIGCHLD` and every forwarded signal blocked, and it starts the
//! child through `posix_spawn` where it can, which glibc runs on `clone3`, a
//! call the sandbox refuses and records (ADR-007 D2, ADR-043). glibc's
//! `fork` uses `clone`; musl's `_Fork` uses the `fork` system call where
//! the architecture has one (x86_64) and `clone` where it has none
//! (aarch64). Both are allowed (`Own` in the census); the host tests
//! measure glibc's, and boneli-shim's host tests measure the static musl
//! shim on its own artifact (`the_shim_adds_no_refusal`).
//!
//! For a shim that relays its program's output (ADR-062),
//! [`Program::with_output`] gives the program sockets as its 1 and 2,
//! [`pass_credentials`] and [`receive`] name the writer of every read on
//! them, [`queued`] counts what waits, [`Init::peek`] finds the program's
//! end before it is reaped, and [`set_not_dumpable`] closes the init's own
//! `/proc` entries to the processes it starts.

use std::cell::Cell;
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use crate::error::{Error, Result, errno};
use crate::ffi;
use crate::spawn::{Command, ExitStatus, prepare_command, set_signal_mask};

/// The signals the shim hands on to its program (ADR-050): the standard
/// signals 1 to 31 that are asynchronous and can be caught, without
/// `SIGCHLD`, which is the init's own, and `SIGPIPE`, which it ignores. The
/// signals the kernel raises for a fault of the receiving thread
/// (`SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV`,
/// `SIGSYS`) and `SIGKILL` and `SIGSTOP`, which cannot be blocked, are not
/// in it.
pub const FORWARDED: [c_int; 20] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGALRM,
    libc::SIGTERM,
    libc::SIGSTKFLT,
    libc::SIGCONT,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
    libc::SIGURG,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGVTALRM,
    libc::SIGPROF,
    libc::SIGWINCH,
    libc::SIGIO,
    libc::SIGPWR,
];

/// The bit of `signo` in a kernel signal set.
fn bit(signo: c_int) -> u64 {
    1 << (signo - 1)
}

/// The set an [`Init`] blocks and reads: `SIGCHLD` and `forwarded`, each of
/// which must be a signal that can be blocked and is not `SIGCHLD`.
pub(crate) fn signal_set(forwarded: &[c_int]) -> Result<u64> {
    let mut set = bit(libc::SIGCHLD);
    for &signo in forwarded {
        if !(1..=ffi::NSIG).contains(&signo)
            || signo == libc::SIGKILL
            || signo == libc::SIGSTOP
            || signo == libc::SIGCHLD
        {
            return Err(Error::InvalidSignal(signo));
        }
        set |= bit(signo);
    }
    Ok(set)
}

/// A program to start with [`Init::spawn`]: its path, `argv` and `envp`,
/// prepared before the fork so that the child allocates nothing
/// (ADR-007, D4), and the descriptors it gets as 1 and 2.
pub struct Program {
    command: Command,
    output: Cell<Output>,
}

/// What a [`Program`] gets as its standard output and error.
enum Output {
    /// This process's own 1 and 2.
    Inherited,
    /// These, by [`Program::with_output`] (ADR-062).
    Given { stdout: OwnedFd, stderr: OwnedFd },
    /// Given, and handed to an earlier [`Init::spawn`].
    Spent,
}

impl Program {
    /// The program at the absolute path `program` (there is no `PATH`
    /// search), with `args` after `argv[0]`, which is the path, and `env` as
    /// its whole environment. NUL bytes, an empty environment name or one
    /// with `=`, and a relative path are refused. It gets this process's
    /// standard output and error.
    pub fn new(program: &Path, args: &[OsString], env: &[(OsString, OsString)]) -> Result<Program> {
        Ok(Program {
            command: prepare_command(program, args, env)?,
            output: Cell::new(Output::Inherited),
        })
    }

    /// The program with `stdout` as its descriptor 1 and `stderr` as its
    /// descriptor 2 instead of this process's (ADR-062, D1). The first
    /// [`Init::spawn`] of it hands both to the child and closes them here,
    /// so the program holds the only copies; a second spawn is refused with
    /// [`Error::OutputSpent`].
    #[must_use]
    pub fn with_output(self, stdout: OwnedFd, stderr: OwnedFd) -> Program {
        self.output.set(Output::Given { stdout, stderr });
        self
    }

    /// The output to hand to a spawn: `None` for this process's own, the
    /// descriptors once, then [`Error::OutputSpent`].
    fn take_output(&self) -> Result<Option<(OwnedFd, OwnedFd)>> {
        match self.output.replace(Output::Spent) {
            Output::Inherited => {
                self.output.set(Output::Inherited);
                Ok(None)
            }
            Output::Given { stdout, stderr } => Ok(Some((stdout, stderr))),
            Output::Spent => Err(Error::OutputSpent),
        }
    }
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let output = self.output.replace(Output::Spent);
        let shown = match &output {
            Output::Inherited => "inherited",
            Output::Given { .. } => "given",
            Output::Spent => "spent",
        };
        self.output.set(output);
        f.debug_struct("Program")
            .field("program", &self.command.program)
            .field("argc", &(self.command.argv.len() - 1))
            .field("envc", &(self.command.envp.len() - 1))
            .field("output", &shown)
            .finish()
    }
}

/// A signal read from an [`Init`]'s `signalfd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    /// Its number.
    pub signo: c_int,
    /// The process that sent it, as the init's PID namespace numbers it; 0
    /// when the kernel sent it, or the sender is outside that namespace.
    pub sender: i32,
}

/// Why a process cannot hold an [`Init`] (ADR-050).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotInit {
    /// It is not PID 1 of its PID namespace.
    NotPid1,
    /// It has more than one thread.
    Threads,
}

impl fmt::Display for NotInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotInit::NotPid1 => write!(f, "not PID 1 of its PID namespace"),
            NotInit::Threads => write!(f, "the process has more than one thread"),
        }
    }
}

/// The init of a PID namespace: it holds `SIGCHLD` and the forwarded
/// signals blocked and reads them from a `signalfd`, ignores `SIGPIPE`,
/// and reaps every child of the process. See the module docs for why only
/// PID 1 of a process of one thread may hold one. Dropping it closes the
/// `signalfd` and leaves the signals blocked.
#[derive(Debug)]
pub struct Init {
    signals: OwnedFd,
}

impl Init {
    /// Becomes the init: refuses with [`Error::NotInit`] unless this process
    /// is PID 1 of its PID namespace and has one thread, and with
    /// [`Error::InvalidSignal`] for a signal of `forwarded` that cannot be
    /// blocked or is `SIGCHLD`; then blocks `SIGCHLD` and `forwarded`,
    /// opens a non-blocking, close-on-exec `signalfd` for them, sets
    /// `SIGCHLD` to its default disposition without `SA_NOCLDWAIT` (an
    /// inherited `SIG_IGN` or `SA_NOCLDWAIT` would let the kernel reap the
    /// children) and sets `SIGPIPE` to ignored, so a write to a closed connection is an
    /// `EPIPE` and not the init's death. A refusal changes nothing; a
    /// failed call afterwards restores the mask.
    pub fn take(forwarded: &[c_int]) -> Result<Init> {
        // SAFETY: getpid has no preconditions and cannot fail.
        if unsafe { libc::getpid() } != 1 {
            return Err(Error::NotInit(NotInit::NotPid1));
        }
        // CLONE_THREAD alone changes nothing; the kernel refuses it with
        // EINVAL exactly when the thread group has another thread
        // (`check_unshare_flags`, documented in unshare(2)).
        // SAFETY: unshare takes plain flags.
        if unsafe { libc::unshare(libc::CLONE_THREAD) } < 0 {
            return Err(match errno() {
                libc::EINVAL => Error::NotInit(NotInit::Threads),
                errno => Error::Sys {
                    call: "unshare(CLONE_THREAD)",
                    errno,
                },
            });
        }
        let set = signal_set(forwarded)?;
        let old = block(set)?;
        let taken = open_signalfd(set).and_then(|signals| {
            default_sigchld()?;
            ignore_sigpipe()?;
            Ok(Init { signals })
        });
        if taken.is_err() {
            let _ = set_signal_mask(old);
        }
        taken
    }

    /// Starts `program` as a child of this process with every signal at
    /// its default disposition and an empty signal mask, the standard
    /// descriptors of this process, or the output of
    /// [`Program::with_output`] as 1 and 2, and nothing else that is
    /// close-on-exec here. Returns its pid once it has executed. When
    /// `execve` fails, or putting the output on 1 and 2 does, the child
    /// exits, is reaped here, and the error is [`Error::Exec`] with the
    /// call's errno. The output's descriptors are closed here on every
    /// path, a refusal before the fork included.
    pub fn spawn(&self, program: &Program) -> Result<i32> {
        let output = program.take_output()?;
        let targets = output
            .as_ref()
            .map(|(stdout, stderr)| (stdout.as_raw_fd(), stderr.as_raw_fd()));
        let (read, write) = cloexec_pipe()?;
        // Every signal stays blocked from the fork until the child has
        // reset its dispositions, so no handler of this process runs in
        // the child, as in `spawn::launch`.
        let old = set_signal_mask(!0)?;
        // SAFETY: fork has no memory arguments. This process has one thread
        // (`take`), so the child's copy holds no lock of another thread.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: this is the child of the fork above; the command was
            // prepared before it, the descriptor is the pipe's write end and
            // the targets are open descriptors of this process.
            unsafe { exec_child(&program.command, write.as_raw_fd(), targets) }
        }
        let fork_errno = errno();
        let restored = set_signal_mask(old);
        drop(write);
        // The child holds its own copies; only the program keeps them.
        drop(output);
        if pid < 0 {
            return Err(Error::Sys {
                call: "fork",
                errno: fork_errno,
            });
        }
        if let Err(e) = restored {
            kill_and_reap(pid);
            return Err(e);
        }
        // The pipe ends at the child's execve (close-on-exec) or exit;
        // before an exit the child writes its errno.
        let mut report = [0u8; 4];
        let mut got = 0;
        let mut file = std::fs::File::from(read);
        while got < report.len() {
            match file.read(&mut report[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    kill_and_reap(pid);
                    return Err(Error::Sys {
                        call: "read",
                        errno: e.raw_os_error().unwrap_or(libc::EIO),
                    });
                }
            }
        }
        match got {
            0 => Ok(pid),
            4 => {
                reap_pid(pid)?;
                Err(Error::Exec {
                    errno: i32::from_ne_bytes(report),
                })
            }
            _ => {
                kill_and_reap(pid);
                Err(Error::Sys {
                    call: "read",
                    errno: libc::EIO,
                })
            }
        }
    }

    /// The next pending signal, or `None` when none is; never waits.
    /// Standard signals do not queue: several `SIGCHLD`s while one is
    /// pending are one, so a `SIGCHLD` means "reap until [`Init::reap`]
    /// says `None`".
    pub fn next_signal(&self) -> Result<Option<Signal>> {
        let mut info = [0u8; ffi::SIGNALFD_SIGINFO_SIZE];
        loop {
            // SAFETY: info is valid storage of the length passed.
            let n = unsafe {
                libc::read(
                    self.signals.as_raw_fd(),
                    info.as_mut_ptr().cast(),
                    info.len(),
                )
            };
            if n < 0 {
                match errno() {
                    libc::EINTR => continue,
                    libc::EAGAIN => return Ok(None),
                    errno => {
                        return Err(Error::Sys {
                            call: "read",
                            errno,
                        });
                    }
                }
            }
            if n as usize != info.len() {
                return Err(Error::Sys {
                    call: "read",
                    errno: libc::EIO,
                });
            }
            return Ok(Some(parse_siginfo(&info)));
        }
    }

    /// Reaps one child that has ended, any child of this process, and
    /// returns its pid and how it ended; `None` when no child has ended
    /// or there is none. Never waits.
    pub fn reap(&self) -> Result<Option<(i32, ExitStatus)>> {
        wait_any(libc::WEXITED | libc::WNOHANG)
    }

    /// The pid of a child that has ended, without reaping it: it stays a
    /// zombie, so its pid names no other process until it is reaped, and
    /// the next `peek` may name it again. `None` when no child has ended
    /// or there is none. Never waits (ADR-062).
    pub fn peek(&self) -> Result<Option<i32>> {
        Ok(wait_any(libc::WEXITED | libc::WNOHANG | libc::WNOWAIT)?.map(|(pid, _)| pid))
    }

    /// Reaps the child `pid` and returns how it ended; waits for it if it
    /// has not ended. For a pid [`Init::peek`] named, which has.
    pub fn reap_pid(&self, pid: i32) -> Result<ExitStatus> {
        reap_pid(pid)
    }

    /// Sends `signo` to the process `pid`. A `pid` of 0 or below would
    /// signal a process group or every process the init can reach, so it
    /// is refused with [`Error::ForwardTarget`] before any call, and a
    /// `signo` outside 1 to 64 with [`Error::InvalidSignal`].
    pub fn forward(&self, pid: i32, signo: c_int) -> Result<()> {
        forward_to(pid, signo)
    }
}

impl AsFd for Init {
    /// The `signalfd`, readable while a signal is pending.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.signals.as_fd()
    }
}

/// `waitid(P_ALL)` with `flags`, which hold `WNOHANG`: the child it
/// found, or `None` when none has ended or there is none.
fn wait_any(flags: c_int) -> Result<Option<(i32, ExitStatus)>> {
    loop {
        // SAFETY: an all-zero siginfo_t is valid storage for waitid to
        // fill, and reads as "no child" if it fills nothing (WNOHANG).
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: info is valid storage; P_ALL ignores the id.
        let rc = unsafe { libc::waitid(libc::P_ALL, 0, &mut info, flags) };
        if rc < 0 {
            match errno() {
                libc::EINTR => continue,
                libc::ECHILD => return Ok(None),
                errno => {
                    return Err(Error::Sys {
                        call: "waitid",
                        errno,
                    });
                }
            }
        }
        // SAFETY: waitid filled info for a child or left it zero; for
        // both the SIGCHLD member of the union is the one to read.
        let pid = unsafe { info.si_pid() };
        if pid == 0 {
            return Ok(None);
        }
        return Ok(Some((pid, exit_status(&info))));
    }
}

/// Makes this process not dumpable (`prctl(PR_SET_DUMPABLE, 0)`): another
/// process of its uid without `CAP_SYS_PTRACE` in its user namespace can
/// then no longer reopen its descriptors through `/proc/<pid>/fd`, read its
/// `environ`, `maps` or memory, or take its descriptors with
/// `pidfd_getfd` (ADR-062, D3). Its `cmdline` and `status` stay readable.
/// A child made by `fork` inherits the setting; `execve` resets it.
pub fn set_not_dumpable() -> Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes plain integers.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
    if rc < 0 {
        return Err(Error::last("prctl(PR_SET_DUMPABLE)"));
    }
    Ok(())
}

/// Sets `SO_PASSCRED` on the Unix socket `fd`: from then on every write
/// to its peer carries the writer's credentials, which [`receive`] on `fd`
/// returns, and a read never joins the bytes of two writers (ADR-062, M3).
/// A write made before the call carries none (`unix_maybe_add_creds`).
///
/// Calls [`inline_out_of_band`] first, so an out-of-band byte also comes
/// back with its writer's credential (ADR-062, D1).
pub fn pass_credentials(fd: BorrowedFd<'_>) -> Result<()> {
    inline_out_of_band(fd)?;
    set_flag(fd, libc::SO_PASSCRED, "setsockopt(SO_PASSCRED)")
}

/// Sets `SO_OOBINLINE` on the Unix socket `fd`: an out-of-band byte
/// (`MSG_OOB`) is then an ordinary byte of the stream, which [`receive`]
/// returns and [`queued`] stops counting once it is read. Without it the
/// byte is counted by [`queued`] but never returned by a plain read, also
/// at the end of the stream, so a drain that waits for every counted byte
/// waits forever. Alone it is for the stderr end, which has no writer rule
/// and so no credentials; [`pass_credentials`] sets it with them for the
/// stdout end (ADR-062, D1 and D2).
pub fn inline_out_of_band(fd: BorrowedFd<'_>) -> Result<()> {
    set_flag(fd, libc::SO_OOBINLINE, "setsockopt(SO_OOBINLINE)")
}

/// Turns the `SOL_SOCKET` option `option` on for `fd`.
fn set_flag(fd: BorrowedFd<'_>, option: c_int, call: &'static str) -> Result<()> {
    let on: c_int = 1;
    // SAFETY: on is a valid int for the call's duration, of the length
    // passed.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&on as *const c_int).cast(),
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(Error::last(call));
    }
    Ok(())
}

/// One read of [`receive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// The bytes read into the buffer; 0 is the end of the stream.
    pub len: usize,
    /// The pid of the process that wrote them, as this process's PID
    /// namespace numbers it (0 when it cannot, or the write carried no
    /// credentials); `None` when the read carried no credentials at all,
    /// which is so without [`pass_credentials`] on the socket.
    pub sender: Option<i32>,
}

/// One `recvmsg(MSG_DONTWAIT)` on the Unix stream socket `fd`: `None`
/// when nothing is there. With [`pass_credentials`] on `fd`, the bytes of
/// one read come from one writer, and `sender` names it. With
/// [`inline_out_of_band`] on `fd`, which [`pass_credentials`] sets too,
/// out-of-band bytes are read in line, like any other. Descriptors sent
/// along with the bytes are never kept: the room for ancillary data holds
/// one credential, so with `SO_PASSCRED` the kernel drops them, and any
/// it installs without are closed here. An empty `buf` is refused (`EINVAL`):
/// its read would look like the end of the stream.
///
/// The call does not wait for data, but it can wait on a passed
/// descriptor: dropping or closing one here can be its last close, which
/// runs in this process. A TCP socket with `SO_LINGER` set and unsent data
/// then holds the call for up to its linger time (4.03 s and 4.06 s
/// measured with a 4 s linger). That is a writer stalling the reader, the
/// case of ADR-062 D5 (c). Refusing descriptors at the socket
/// (`SO_PASSRIGHTS` 0) would close it, but it needs Linux 6.16, and the
/// floor is 6.1.
pub fn receive(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<Option<Received>> {
    if buf.is_empty() {
        return Err(Error::Sys {
            call: "recvmsg",
            errno: libc::EINVAL,
        });
    }
    loop {
        // SAFETY: an all-zero message of a header and its data is a valid
        // value for the kernel to fill.
        let mut control: ffi::CredMessage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: an all-zero msghdr is a valid value to fill in.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = (&mut control as *mut ffi::CredMessage).cast();
        msg.msg_controllen = std::mem::size_of::<ffi::CredMessage>() as _;
        // SAFETY: msg points at iov, which points at buf, and at control,
        // all valid for the call's duration and of the lengths given.
        let n = unsafe {
            libc::recvmsg(
                fd.as_raw_fd(),
                &mut msg,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if n < 0 {
            match errno() {
                libc::EINTR => continue,
                libc::EAGAIN => return Ok(None),
                errno => {
                    return Err(Error::Sys {
                        call: "recvmsg",
                        errno,
                    });
                }
            }
        }
        let written = msg.msg_controllen as usize;
        let mut sender = None;
        if written >= ffi::CMSG_LEN_0 && control.hdr.cmsg_level == libc::SOL_SOCKET {
            let data = (control.hdr.cmsg_len as usize)
                .min(written)
                .saturating_sub(ffi::CMSG_LEN_0);
            match control.hdr.cmsg_type {
                libc::SCM_CREDENTIALS if data >= ffi::UCRED_SIZE => {
                    // `struct ucred` starts with the pid.
                    sender = Some(control.data[0]);
                }
                libc::SCM_RIGHTS => {
                    for &passed in control.data.iter().take(data / 4) {
                        // SAFETY: the kernel installed this descriptor in
                        // this process for this message; nothing else
                        // knows of it.
                        drop(unsafe { OwnedFd::from_raw_fd(passed) });
                    }
                }
                _ => {}
            }
        }
        return Ok(Some(Received {
            len: n as usize,
            sender,
        }));
    }
}

/// The bytes waiting to be read on the socket or pipe `fd`
/// (`ioctl(FIONREAD)`); for a Unix stream socket every queued byte, of
/// every writer, out-of-band bytes included, which [`receive`] returns
/// only with [`pass_credentials`] on `fd` (`SO_OOBINLINE`).
pub fn queued(fd: BorrowedFd<'_>) -> Result<usize> {
    let mut n: c_int = 0;
    // SAFETY: FIONREAD writes one int through the pointer, which is valid
    // for the call's duration. libc gives the request the type each C
    // library's `ioctl` takes.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &mut n as *mut c_int) };
    if rc < 0 {
        return Err(Error::last("ioctl(FIONREAD)"));
    }
    Ok(usize::try_from(n).unwrap_or(0))
}

/// Sets `SO_PASSRIGHTS` to 0 on the Unix socket `fd` (Linux 6.16): a
/// write that passes descriptors (`SCM_RIGHTS`) to it then fails in the
/// writer with `EPERM`, so no descriptor of the writer's is ever queued
/// for this process and no last close of one runs here. On a listening
/// socket the setting is inherited by every connection made to it from
/// then on, a connection still waiting in the backlog included (both
/// measured on Linux 7.3.6). `Ok(false)` when the kernel lacks the option
/// (`ENOPROTOOPT`, before 6.16); any other failure is an error.
pub fn refuse_descriptors(fd: BorrowedFd<'_>) -> Result<bool> {
    let off: c_int = 0;
    // SAFETY: off is a valid int for the call's duration, of the length
    // passed.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            ffi::SO_PASSRIGHTS,
            (&off as *const c_int).cast(),
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return match errno() {
            libc::ENOPROTOOPT => Ok(false),
            errno => Err(Error::Sys {
                call: "setsockopt(SO_PASSRIGHTS)",
                errno,
            }),
        };
    }
    Ok(true)
}

/// One read of [`receive_no_control`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    /// The bytes read into the buffer; 0 is the end of the stream.
    pub len: usize,
    /// The read carried ancillary data (`MSG_CTRUNC`): a passed
    /// descriptor, which the kernel closed itself for want of room.
    pub control: bool,
}

/// One `recvmsg(MSG_DONTWAIT)` on the Unix stream socket `fd` with no
/// room for ancillary data: `None` when nothing is there. A read that
/// carried any (a descriptor; credentials only with `SO_PASSCRED` on
/// `fd`) says so in [`Delivery::control`], and the kernel closes what it
/// could not deliver itself, in this thread. That last close can wait (a
/// lingering TCP socket's, ADR-062 D5 (c)), so a reader of hostile
/// writers sets [`refuse_descriptors`] first, under which no descriptor
/// arrives at all (ADR-112, D1). An empty `buf` is refused (`EINVAL`).
pub fn receive_no_control(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<Option<Delivery>> {
    if buf.is_empty() {
        return Err(Error::Sys {
            call: "recvmsg",
            errno: libc::EINVAL,
        });
    }
    loop {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: an all-zero msghdr is a valid value to fill in: no name
        // and no room for ancillary data.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: msg points at iov, which points at buf, valid for the
        // call's duration and of the length given.
        let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            match errno() {
                libc::EINTR => continue,
                libc::EAGAIN => return Ok(None),
                errno => {
                    return Err(Error::Sys {
                        call: "recvmsg",
                        errno,
                    });
                }
            }
        }
        return Ok(Some(Delivery {
            len: n as usize,
            control: msg.msg_flags & libc::MSG_CTRUNC != 0,
        }));
    }
}

/// Sends `byte` on the Unix stream socket `fd` as out-of-band data
/// (`send(MSG_OOB)`), as a hostile writer may: the reader's tests show
/// that [`inline_out_of_band`] makes it an ordinary byte of the stream.
/// Built for this crate's tests and, through the `test-seam` feature,
/// which only `[dev-dependencies]` enable, for the tests of adapters that
/// read pod-written sockets (ADR-112, D1), since no crate but this one
/// may hold `unsafe`.
#[cfg(any(test, feature = "test-seam"))]
pub fn send_out_of_band(fd: BorrowedFd<'_>, byte: u8) -> Result<()> {
    let bytes = [byte];
    // SAFETY: the byte is valid for the call's duration, of the length
    // passed.
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            bytes.as_ptr().cast(),
            1,
            libc::MSG_OOB | libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(Error::last("send(MSG_OOB)"));
    }
    Ok(())
}

/// Sends `bytes` on the Unix stream socket `fd` with the descriptor
/// `passed` attached as `SCM_RIGHTS`, as a hostile writer may; returns
/// the bytes sent. [`receive`] never keeps such a descriptor, and
/// [`refuse_descriptors`] on the reader makes the send fail. Built for
/// this crate's tests and, through the `test-seam` feature, for the tests
/// of adapters that read pod-written sockets (ADR-112, D1). An empty
/// `bytes` is refused (`EINVAL`): a message with no data carries no
/// ancillary data on a stream socket.
#[cfg(any(test, feature = "test-seam"))]
pub fn send_with_descriptor(
    fd: BorrowedFd<'_>,
    bytes: &[u8],
    passed: BorrowedFd<'_>,
) -> Result<usize> {
    if bytes.is_empty() {
        return Err(Error::Sys {
            call: "sendmsg",
            errno: libc::EINVAL,
        });
    }
    let mut control = ffi::FdMessage {
        // SAFETY: an all-zero cmsghdr is a valid value to fill.
        hdr: unsafe { std::mem::zeroed() },
        fds: [passed.as_raw_fd(), -1],
    };
    control.hdr.cmsg_len = ffi::CMSG_LEN_1 as _;
    control.hdr.cmsg_level = libc::SOL_SOCKET;
    control.hdr.cmsg_type = libc::SCM_RIGHTS;
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: an all-zero msghdr is a valid value to fill.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&mut control as *mut ffi::FdMessage).cast();
    msg.msg_controllen = ffi::CMSG_SPACE_1 as _;
    // SAFETY: msg points at iov, which points at bytes, and at control,
    // all valid for the call's duration and of the lengths given; the
    // kernel only reads them.
    let sent = unsafe { libc::sendmsg(fd.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(Error::last("sendmsg"));
    }
    Ok(sent as usize)
}

/// [`Init::forward`] without the init, for the unit tests.
pub(crate) fn forward_to(pid: i32, signo: c_int) -> Result<()> {
    if pid <= 0 {
        return Err(Error::ForwardTarget(pid));
    }
    if !(1..=ffi::NSIG).contains(&signo) {
        return Err(Error::InvalidSignal(signo));
    }
    // SAFETY: kill takes plain integers; pid names one process (checked).
    if unsafe { libc::kill(pid, signo) } < 0 {
        return Err(Error::last("kill"));
    }
    Ok(())
}

/// Adds `set` to the calling thread's mask; returns the previous mask.
fn block(set: u64) -> Result<u64> {
    let mut old: u64 = 0;
    // SAFETY: both sets are valid kernel signal sets of the size passed.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_BLOCK,
            &set as *const u64,
            &mut old as *mut u64,
            ffi::SIGSET_SIZE,
        )
    };
    if rc < 0 {
        Err(Error::last("rt_sigprocmask"))
    } else {
        Ok(old)
    }
}

fn open_signalfd(set: u64) -> Result<OwnedFd> {
    // SAFETY: set is a valid kernel signal set of the size passed; -1 asks
    // for a new descriptor.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_signalfd4,
            -1,
            &set as *const u64,
            ffi::SIGSET_SIZE,
            libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(Error::last("signalfd4"));
    }
    // SAFETY: signalfd4 returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Sets the disposition of `signo` to `handler` with no flags, so also
/// without `SA_NOCLDWAIT`; `call` names it in an error.
fn set_disposition(signo: c_int, handler: usize, call: &'static str) -> Result<()> {
    let action = ffi::KernelSigaction {
        handler,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: action is a valid kernel sigaction for the call's duration;
    // no old action is requested.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signo,
            &action as *const ffi::KernelSigaction,
            0usize,
            ffi::SIGSET_SIZE,
        )
    };
    if rc < 0 {
        Err(Error::last(call))
    } else {
        Ok(())
    }
}

/// `SIGCHLD` at its default disposition without `SA_NOCLDWAIT`, whatever
/// the process inherited: at `SIG_IGN` the kernel reaps a child itself and
/// sends no `SIGCHLD`, and with `SA_NOCLDWAIT` it sends one but reaps the
/// child before `waitid` can, so either way an exit would be lost
/// (`do_notify_parent`). Blocked, the default disposition queues the
/// signal for the signalfd.
fn default_sigchld() -> Result<()> {
    set_disposition(libc::SIGCHLD, libc::SIG_DFL, "rt_sigaction(SIGCHLD)")
}

fn ignore_sigpipe() -> Result<()> {
    set_disposition(libc::SIGPIPE, libc::SIG_IGN, "rt_sigaction(SIGPIPE)")
}

fn cloexec_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds: [c_int; 2] = [-1; 2];
    // SAFETY: fds is a valid array of two ints for pipe2 to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(Error::last("pipe2"));
    }
    // SAFETY: pipe2 succeeded, so both descriptors are open and owned by
    // nobody else.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: as above, for the write end.
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read, write))
}

/// The child's side of [`Init::spawn`]: dispositions, mask, the output on
/// 1 and 2, `execve`; on a failure its errno into `report` and
/// `_exit(127)`. Allocates nothing and takes no lock.
///
/// # Safety
///
/// Only in the child of `fork`, with `command` prepared before it,
/// `report` the write end of the parent's pipe and `output`, if any, two
/// open descriptors other than `report`.
unsafe fn exec_child(command: &Command, report: RawFd, output: Option<(RawFd, RawFd)>) -> ! {
    let mut report = report;
    let fail = |report: RawFd, errno: i32| -> ! {
        let bytes = errno.to_ne_bytes();
        // SAFETY: bytes is valid for its length; report is open.
        let _ = unsafe { libc::write(report, bytes.as_ptr().cast(), bytes.len()) };
        // SAFETY: _exit ends the child at once and runs no user code.
        unsafe { libc::_exit(127) }
    };
    // Dispositions first, while every signal is still blocked, then the
    // empty mask, as `child::exec_tail` does: an ignored disposition (here
    // SIGPIPE) survives execve.
    let default = ffi::KernelSigaction {
        handler: libc::SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    for sig in 1..=ffi::NSIG {
        if sig == libc::SIGKILL || sig == libc::SIGSTOP {
            continue;
        }
        // SAFETY: default is a valid kernel sigaction for the call's
        // duration; no old action is requested.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigaction,
                sig,
                &default as *const ffi::KernelSigaction,
                0usize,
                ffi::SIGSET_SIZE,
            )
        };
        if rc < 0 {
            fail(report, errno());
        }
    }
    let empty: u64 = 0;
    // SAFETY: empty is a valid kernel signal set for the call's duration.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            &empty as *const u64,
            0usize,
            ffi::SIGSET_SIZE,
        )
    };
    if rc < 0 {
        fail(report, errno());
    }
    if let Some((stdout, stderr)) = output {
        // SAFETY: this is the child of a fork; both descriptors and report
        // are open and distinct, as this function requires.
        if let Err(errno) = unsafe { place_output(stdout, stderr, &mut report) } {
            fail(report, errno);
        }
    }
    // SAFETY: program, argv and envp are NUL-terminated strings and
    // NULL-terminated pointer arrays that live in the parent's prepared
    // command, which this copy of the address space still holds.
    unsafe {
        libc::execve(
            command.program.as_ptr(),
            command.argv.as_ptr(),
            command.envp.as_ptr(),
        )
    };
    fail(report, errno())
}

/// Puts `stdout` on 1 and `stderr` on 2 before `execve` (ADR-062), with
/// no other copy of either left open: a descriptor that is already on its
/// number has `FD_CLOEXEC` cleared, because `dup2(n, n)` leaves the flag
/// set (the `dup2` system call returns `n` untouched, and on aarch64,
/// which has no such call, musl's `dup2` only checks `n` with `F_GETFD`);
/// any other is copied there and closed. `report`, and a
/// `stderr` on 1, are first copied above 2, so placing one stream
/// overwrites neither. Returns the errno of a failed call; allocates
/// nothing.
///
/// # Safety
///
/// Only in the child of `fork`, with `stdout`, `stderr` and `report` open
/// and distinct: it closes descriptors this copy of the process holds.
unsafe fn place_output(
    stdout: RawFd,
    stderr: RawFd,
    report: &mut RawFd,
) -> std::result::Result<(), i32> {
    if *report == 1 || *report == 2 {
        *report = copy_above_stdio(*report)?;
    }
    let stderr = if stderr == 1 {
        copy_above_stdio(stderr)?
    } else {
        stderr
    };
    // SAFETY: this is the child of a fork (this function's contract).
    unsafe { place(stdout, 1) }?;
    // SAFETY: as above.
    unsafe { place(stderr, 2) }?;
    for left in [stdout, stderr] {
        // 1 and 2 hold the output now; any other number is a copy.
        if left != 1 && left != 2 {
            // SAFETY: left is a descriptor of this child that nothing
            // else uses after this point.
            unsafe { libc::close(left) };
        }
    }
    Ok(())
}

/// A close-on-exec copy of `fd` numbered 3 or above.
fn copy_above_stdio(fd: RawFd) -> std::result::Result<RawFd, i32> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a lowest number.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 { Err(errno()) } else { Ok(copy) }
}

/// `fd` as descriptor `target` across `execve`.
///
/// # Safety
///
/// Only in the child of `fork`: a `target` other than `fd` is closed
/// first, whatever this copy of the process held there.
unsafe fn place(fd: RawFd, target: RawFd) -> std::result::Result<(), i32> {
    if fd == target {
        // SAFETY: F_GETFD takes a descriptor and no argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(errno());
        }
        // SAFETY: F_SETFD takes a descriptor and the flags.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
            return Err(errno());
        }
        return Ok(());
    }
    // SAFETY: dup2 takes two descriptor numbers; they differ.
    if unsafe { libc::dup2(fd, target) } < 0 {
        return Err(errno());
    }
    Ok(())
}

/// How the child that `info` describes ended.
fn exit_status(info: &libc::siginfo_t) -> ExitStatus {
    // SAFETY: info was filled by waitid for an ended child, so the SIGCHLD
    // member of the union, which holds si_status, is the active one.
    let status = unsafe { info.si_status() };
    if info.si_code == libc::CLD_EXITED {
        ExitStatus::Exited(status)
    } else {
        ExitStatus::Signaled(status)
    }
}

/// Waits for the child `pid` and reaps it.
fn reap_pid(pid: i32) -> Result<ExitStatus> {
    loop {
        // SAFETY: an all-zero siginfo_t is valid storage for waitid to fill.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: info is valid storage; P_PID names one child.
        let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED) };
        if rc < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(Error::last("waitid"));
        }
        return Ok(exit_status(&info));
    }
}

fn kill_and_reap(pid: i32) {
    // SAFETY: kill takes plain integers; pid is this process's own child.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = reap_pid(pid);
}

/// The fields of a `struct signalfd_siginfo` this module reads
/// (`include/uapi/linux/signalfd.h`: `ssi_signo` at 0, `ssi_pid` at 12).
fn parse_siginfo(info: &[u8; ffi::SIGNALFD_SIGINFO_SIZE]) -> Signal {
    let word = |at: usize| u32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    Signal {
        signo: word(0) as c_int,
        sender: word(12) as i32,
    }
}

/// What [`poll`] waits for, and what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Events(i16);

impl Events {
    /// Nothing.
    pub const NONE: Events = Events(0);
    /// Data to read, a connection to accept, or the end of the stream
    /// (`POLLIN`).
    pub const READ: Events = Events(libc::POLLIN);
    /// Room to write (`POLLOUT`).
    pub const WRITE: Events = Events(libc::POLLOUT);
    /// Reported only: the peer hung up (`POLLHUP`).
    pub const HANGUP: Events = Events(libc::POLLHUP);
    /// Reported only: an error is pending on the descriptor (`POLLERR`).
    pub const ERROR: Events = Events(libc::POLLERR);

    /// Both sets.
    #[must_use]
    pub const fn union(self, other: Events) -> Events {
        Events(self.0 | other.0)
    }

    /// Whether every event of `other` is in this set.
    pub const fn contains(self, other: Events) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no event is in this set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// One descriptor for [`poll`]: what to wait for, and what was found.
#[repr(transparent)]
pub struct PollFd<'fd> {
    raw: libc::pollfd,
    _fd: std::marker::PhantomData<BorrowedFd<'fd>>,
}

impl<'fd> PollFd<'fd> {
    /// Waits for `events` on `fd`.
    pub fn new(fd: BorrowedFd<'fd>, events: Events) -> PollFd<'fd> {
        PollFd {
            raw: libc::pollfd {
                fd: fd.as_raw_fd(),
                events: events.0,
                revents: 0,
            },
            _fd: std::marker::PhantomData,
        }
    }

    /// What the last [`poll`] found; `HANGUP` and `ERROR` come without
    /// being asked for.
    pub fn found(&self) -> Events {
        Events(self.raw.revents)
    }
}

impl fmt::Debug for PollFd<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollFd")
            .field("fd", &self.raw.fd)
            .field("events", &Events(self.raw.events))
            .field("found", &self.found())
            .finish()
    }
}

/// Waits until one of `fds` is ready or `timeout` has passed (`None`: no
/// timeout) and returns how many are ready; a timeout rounds up to whole
/// milliseconds. A wait cut short by a signal handler returns 0, as a
/// timeout does.
pub fn poll(fds: &mut [PollFd<'_>], timeout: Option<Duration>) -> Result<usize> {
    let ms = match timeout {
        None => -1,
        Some(t) => {
            let ms = t.as_millis() + u128::from(t.subsec_nanos() % 1_000_000 != 0);
            ms.min(i32::MAX as u128) as c_int
        }
    };
    // SAFETY: PollFd is a transparent libc::pollfd, so fds is a valid
    // array of fds.len() pollfds for the call's duration, each naming a
    // descriptor its BorrowedFd keeps open.
    let n = unsafe { libc::poll(fds.as_mut_ptr().cast(), fds.len() as libc::nfds_t, ms) };
    if n < 0 {
        if errno() == libc::EINTR {
            return Ok(0);
        }
        return Err(Error::last("poll"));
    }
    Ok(n as usize)
}

/// Connects to the Unix stream socket at `path` without waiting: the
/// stream is non-blocking and close-on-exec. `None` when the listener's
/// backlog is full (`EAGAIN`); any other failure, a refused connection
/// included, is an error. A path that is empty, holds NUL or does not fit
/// `sun_path` with its NUL (107 bytes) is refused before any call.
pub fn connect_unix(path: &Path) -> Result<Option<UnixStream>> {
    let (addr, len) = unix_address(path)?;
    // SAFETY: socket takes plain integers.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::last("socket"));
    }
    // SAFETY: socket returned a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: addr is a valid sockaddr_un of at least len bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        )
    };
    if rc < 0 {
        return match errno() {
            libc::EAGAIN => Ok(None),
            errno => Err(Error::Sys {
                call: "connect",
                errno,
            }),
        };
    }
    Ok(Some(UnixStream::from(fd)))
}

/// The address of the Unix socket at `path` and its length. A path that
/// is empty, holds NUL or does not fit `sun_path` with its NUL (107
/// bytes) is refused.
fn unix_address(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.contains(&0) {
        return Err(Error::Nul("a socket path"));
    }
    // SAFETY: an all-zero sockaddr_un is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() {
        return Err(Error::SocketPath("is empty"));
    }
    if bytes.len() >= addr.sun_path.len() {
        return Err(Error::SocketPath("does not fit sun_path (107 bytes)"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, &from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = from as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

/// Binds a new Unix stream listener at `path` that refuses passed
/// descriptors from its first connection on: `SO_PASSRIGHTS` is set to 0
/// ([`refuse_descriptors`]) on the socket before `bind`, so no connection
/// can reach it without the setting, which every connection inherits (a
/// connection made to a listener before the option is set on it does not
/// inherit it; measured on Linux 7.3.6). `None` when the kernel lacks the
/// option (before 6.16), with nothing bound. The listener is non-blocking
/// and close-on-exec, with the backlog `std`'s `UnixListener::bind` takes
/// on Linux (`-1`, capped to `net.core.somaxconn`). `bind` refuses a path
/// where something exists (`EADDRINUSE`) and never replaces it. A path
/// that is empty, holds NUL or does not fit `sun_path` with its NUL (107
/// bytes) is refused before any call.
pub fn listen_refusing_descriptors(path: &Path) -> Result<Option<UnixListener>> {
    listen_refusing_then(path, |_| {})
}

/// [`listen_refusing_descriptors`], calling `listening` as soon as the
/// socket listens: the tests connect there, the earliest a connection can
/// be made.
fn listen_refusing_then(
    path: &Path,
    listening: impl FnOnce(&Path),
) -> Result<Option<UnixListener>> {
    let (addr, len) = unix_address(path)?;
    // SAFETY: socket takes plain integers.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::last("socket"));
    }
    // SAFETY: socket returned a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if !refuse_descriptors(fd.as_fd())? {
        return Ok(None);
    }
    // SAFETY: addr is a valid sockaddr_un of at least len bytes.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(Error::last("bind"));
    }
    // SAFETY: listen takes plain integers.
    if unsafe { libc::listen(fd.as_raw_fd(), -1) } < 0 {
        return Err(Error::last("listen"));
    }
    listening(path);
    Ok(Some(UnixListener::from(fd)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    /// The calling thread's signal mask, without changing it.
    fn mask() -> u64 {
        let mut old: u64 = 0;
        // SAFETY: a null new set only reads the mask into old.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_BLOCK,
                std::ptr::null::<u64>(),
                &mut old as *mut u64,
                ffi::SIGSET_SIZE,
            )
        };
        assert_eq!(rc, 0);
        old
    }

    /// A directory for sockets, short enough for `sun_path`.
    struct SocketDir(std::path::PathBuf);

    impl SocketDir {
        fn new(tag: &str) -> SocketDir {
            static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("bsi-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("mkdir");
            SocketDir(dir)
        }
    }

    impl Drop for SocketDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Runs `f` on a thread of its own whose descriptor table is private
    /// and holds only 0-2. Other tests of this binary start processes, and
    /// a child holds a copy of its parent's whole table from the fork
    /// until close-on-exec acts in its `execve`: a socket opened in the
    /// shared table can outlive its drop for that window (#199). No fork
    /// copies this table, and it goes with the thread.
    fn on_private_table<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: close_range takes plain integers; with
                // CLOSE_RANGE_UNSHARE it gives this thread a copy of the
                // table and closes 3 and up in that copy only.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_UNSHARE,
                    )
                };
                assert_eq!(rc, 0, "close_range: {}", std::io::Error::last_os_error());
                f()
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    /// A test process is no namespace's init: refused before any effect.
    #[test]
    fn init_requires_pid_1() {
        let before = mask();
        match Init::take(&FORWARDED) {
            Err(Error::NotInit(NotInit::NotPid1)) => {}
            other => panic!("not PID 1: {other:?}"),
        }
        assert_eq!(mask(), before, "the refusal blocked nothing");
        assert_eq!(
            Error::NotInit(NotInit::NotPid1).to_string(),
            "not a PID namespace's init: not PID 1 of its PID namespace"
        );
        assert_eq!(
            Error::NotInit(NotInit::Threads).to_string(),
            "not a PID namespace's init: the process has more than one thread"
        );
    }

    #[test]
    fn forwarded_signals_can_be_blocked() {
        for bad in [
            0,
            ffi::NSIG + 1,
            -1,
            libc::SIGKILL,
            libc::SIGSTOP,
            libc::SIGCHLD,
        ] {
            assert!(
                matches!(signal_set(&[bad]), Err(Error::InvalidSignal(s)) if s == bad),
                "{bad}"
            );
        }
        let set = signal_set(&FORWARDED).expect("the shim's set");
        assert_eq!(set.count_ones(), 21, "20 forwarded and SIGCHLD");
        for synchronous in [
            libc::SIGILL,
            libc::SIGTRAP,
            libc::SIGABRT,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGSEGV,
            libc::SIGSYS,
            libc::SIGPIPE,
        ] {
            assert_eq!(set & bit(synchronous), 0, "{synchronous}");
        }
        assert!(FORWARDED.iter().all(|&s| (1..=31).contains(&s)));
        assert_eq!(signal_set(&[]).expect("SIGCHLD alone"), bit(libc::SIGCHLD));
        assert_eq!(
            signal_set(&[ffi::NSIG]).expect("64"),
            bit(libc::SIGCHLD) | 1 << 63
        );
    }

    /// A pid of 0 or -1 would signal a group or every process: refused,
    /// and nothing is sent. `SIGWINCH` is ignored by default, so a missing
    /// check would not end this test's process group either; the refusal
    /// is what the test sees. A real child is signalled.
    #[test]
    fn forward_refuses_group_and_broadcast_pids() {
        let _kids = crate::test_guard::share_children();
        for pid in [0, -1, -2, i32::MIN] {
            match forward_to(pid, libc::SIGWINCH) {
                Err(Error::ForwardTarget(p)) => assert_eq!(p, pid),
                other => panic!("pid {pid}: {other:?}"),
            }
        }
        crate::test_guard::assert_children_shared();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id() as i32;
        for signo in [0, 65, -1] {
            assert!(matches!(forward_to(pid, signo), Err(Error::InvalidSignal(s)) if s == signo));
        }
        forward_to(pid, libc::SIGTERM).expect("signal the child");
        let status = child.wait().expect("wait");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGTERM)
        );
    }

    /// A full backlog is `None`, never a wait; a socket without a listener
    /// and a missing one are errors; paths that cannot be addressed are
    /// refused before any call.
    #[test]
    fn connect_unix_busy_is_none() {
        on_private_table(|| {
            let dir = SocketDir::new("busy");
            let path = dir.0.join("s");
            let listener = UnixListener::bind(&path).expect("bind");
            // The listener sits in this thread's table only: the table the
            // other threads share, and fork from, holds no copy of it. Link
            // targets, not numbers, since the shared table may hold another
            // file under the same number.
            let fd = listener.as_raw_fd();
            let own = std::fs::read_link(format!("/proc/thread-self/fd/{fd}")).expect("own link");
            let shared = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok();
            assert_ne!(shared, Some(own), "the listener is in the shared table");
            // A backlog of 0 queues one connection: the second finds it full
            // (`unix_recvq_full`).
            // SAFETY: listen takes plain integers on a socket this test owns.
            assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
            let first = connect_unix(&path).expect("connect").expect("queued");
            assert!(connect_unix(&path).expect("connect").is_none(), "full");
            let accepted = listener.accept().expect("accept").0;
            let second = connect_unix(&path).expect("connect").expect("room again");
            // Non-blocking and close-on-exec.
            let mut buf = [0u8; 1];
            let err = (&second).read(&mut buf).expect_err("nothing to read");
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            // SAFETY: F_GETFD on a descriptor this test owns.
            let flags = unsafe { libc::fcntl(second.as_raw_fd(), libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            (&first).write_all(b"x").expect("write");
            let mut accepted = accepted;
            accepted.read_exact(&mut buf).expect("read");
            assert_eq!(&buf, b"x");
            // No other process holds a copy of the listener, so the drop
            // ends the socket. The socket file stays, nothing listens.
            drop(listener);
            match connect_unix(&path) {
                Err(Error::Sys { call, errno }) => {
                    assert_eq!((call, errno), ("connect", libc::ECONNREFUSED));
                }
                other => panic!("refused: {other:?}"),
            }
            match connect_unix(&dir.0.join("missing")) {
                Err(Error::Sys { errno, .. }) => assert_eq!(errno, libc::ENOENT),
                other => panic!("missing: {other:?}"),
            }
            assert!(matches!(
                connect_unix(Path::new("")),
                Err(Error::SocketPath(_))
            ));
            assert!(matches!(
                connect_unix(Path::new(&format!("/{}", "a".repeat(106)))),
                Err(Error::Sys { .. })
            ));
            assert!(matches!(
                connect_unix(Path::new(&format!("/{}", "a".repeat(107)))),
                Err(Error::SocketPath(_))
            ));
            assert!(matches!(
                connect_unix(Path::new("/a\0b")),
                Err(Error::Nul(_))
            ));
        });
    }

    #[test]
    fn poll_reports_readiness() {
        // The hang-up needs the last write end gone: no fork may copy it (#199).
        on_private_table(|| {
            let (read, write) = cloexec_pipe().expect("pipe");
            let mut fds = [
                PollFd::new(read.as_fd(), Events::READ),
                PollFd::new(write.as_fd(), Events::WRITE),
            ];
            assert_eq!(poll(&mut fds[..1], Some(Duration::ZERO)).expect("poll"), 0);
            assert_eq!(fds[0].found(), Events::NONE);
            // A sub-millisecond timeout waits, rounded up, and finds nothing.
            let start = std::time::Instant::now();
            assert_eq!(
                poll(&mut fds[..1], Some(Duration::from_micros(10))).expect("poll"),
                0
            );
            assert!(start.elapsed() >= Duration::from_millis(1));
            assert_eq!(poll(&mut fds, None).expect("poll"), 1);
            assert!(fds[1].found().contains(Events::WRITE));
            let mut file = std::fs::File::from(write);
            file.write_all(b"x").expect("write");
            let mut one = [PollFd::new(read.as_fd(), Events::READ)];
            assert_eq!(poll(&mut one, None).expect("poll"), 1);
            assert!(one[0].found().contains(Events::READ));
            drop(file);
            assert_eq!(poll(&mut one, None).expect("poll"), 1);
            assert!(one[0].found().contains(Events::HANGUP));
            assert!(Events::READ.union(Events::WRITE).contains(Events::WRITE));
            assert!(!Events::READ.contains(Events::WRITE));
            assert!(Events::NONE.is_empty());
        });
    }

    #[test]
    fn programs_are_checked_before_any_fork() {
        assert!(matches!(
            Program::new(Path::new("true"), &[], &[]),
            Err(Error::RelativeProgram(_))
        ));
        assert!(matches!(
            Program::new(Path::new("/bin/true"), &[OsString::from("a\0b")], &[]),
            Err(Error::Nul(_))
        ));
        let p = Program::new(
            Path::new("/bin/true"),
            &[OsString::from("x")],
            &[(OsString::from("A"), OsString::from("1"))],
        )
        .expect("a program");
        let shown = format!("{p:?}");
        assert!(
            shown.contains("argc: 2") && shown.contains("envc: 1"),
            "{shown}"
        );
    }

    /// Every [`receive`] on `fd` until the end of the stream, with what
    /// each read held. Waits for data with [`poll`], bounded.
    fn receive_all(fd: BorrowedFd<'_>) -> Vec<(Vec<u8>, Option<i32>)> {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut reads = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match receive(fd, &mut buf).expect("receive") {
                Some(Received { len: 0, .. }) => return reads,
                Some(Received { len, sender }) => reads.push((buf[..len].to_vec(), sender)),
                None => {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    assert!(!left.is_zero(), "no end of stream; read so far: {reads:?}");
                    let mut fds = [PollFd::new(fd, Events::READ)];
                    poll(&mut fds, Some(left)).expect("poll");
                }
            }
        }
    }

    /// M3 of ADR-062: with `SO_PASSCRED` on the reading end, each read
    /// carries its writer's pid and never holds bytes of two writers. The
    /// test process writes, a child writes through a copy of the same
    /// end, the test process writes again, and so does a second thread
    /// of it, whose writes carry the process's pid.
    #[test]
    fn receive_names_each_writer() {
        let _kids = crate::test_guard::share_children();
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        pass_credentials(reader.as_fd()).expect("SO_PASSCRED");
        (&writer).write_all(b"program-1;").expect("write");
        crate::test_guard::assert_children_shared();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "printf 'FORGED-RESULT;'"])
            .stdout(std::process::Stdio::from(OwnedFd::from(
                writer.try_clone().expect("dup"),
            )))
            .spawn()
            .expect("spawn sh");
        let child_pid = child.id() as i32;
        assert!(child.wait().expect("wait").success());
        (&writer).write_all(b"program-2;").expect("write");
        let copy = writer.try_clone().expect("dup");
        std::thread::spawn(move || (&copy).write_all(b"thread;").expect("write"))
            .join()
            .expect("join");
        drop(writer);
        let own = std::process::id() as i32;
        let reads = receive_all(reader.as_fd());
        // The test process's two writes and its thread's are one writer,
        // so the kernel may glue them into one read: compare by writer.
        let mut by_writer: Vec<(Vec<u8>, Option<i32>)> = Vec::new();
        for (bytes, sender) in reads.iter().cloned() {
            match by_writer.last_mut() {
                Some((joined, last)) if *last == sender => joined.extend_from_slice(&bytes),
                _ => by_writer.push((bytes, sender)),
            }
        }
        assert_eq!(
            by_writer,
            vec![
                (b"program-1;".to_vec(), Some(own)),
                (b"FORGED-RESULT;".to_vec(), Some(child_pid)),
                (b"program-2;thread;".to_vec(), Some(own)),
            ],
            "reads: {reads:?}"
        );
    }

    /// Without `SO_PASSCRED` on the reading end a read has no credential:
    /// `sender` is `None`, which the shim counts as a foreign write. End of
    /// stream is `len == 0`, nothing yet is `None`, and an empty buffer,
    /// which would read as an end of stream, is refused.
    #[test]
    fn receive_without_credentials_is_foreign() {
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        let mut buf = [0u8; 64];
        assert_eq!(receive(reader.as_fd(), &mut buf).expect("receive"), None);
        (&writer).write_all(b"x").expect("write");
        assert_eq!(
            receive(reader.as_fd(), &mut buf).expect("receive"),
            Some(Received {
                len: 1,
                sender: None
            })
        );
        match receive(reader.as_fd(), &mut []) {
            Err(Error::Sys { call, errno }) => {
                assert_eq!((call, errno), ("recvmsg", libc::EINVAL));
            }
            other => panic!("empty buffer: {other:?}"),
        }
        drop(writer);
        // Another test's fork may hold a copy of the writer for a moment
        // before its exec closes it: wait for the end of the stream,
        // bounded.
        let mut fds = [PollFd::new(reader.as_fd(), Events::READ)];
        poll(&mut fds, Some(Duration::from_secs(10))).expect("poll");
        assert_eq!(
            receive(reader.as_fd(), &mut buf).expect("receive"),
            Some(Received {
                len: 0,
                sender: None
            })
        );
    }

    /// An out-of-band byte is an ordinary byte of the stream once
    /// [`pass_credentials`] has set `SO_OOBINLINE`: a forked child sends
    /// one with `MSG_OOB`, the test process then writes its result, and
    /// the byte comes back as a read of its own with the child's pid,
    /// after which nothing stays counted. Without the option `queued`
    /// keeps counting the byte and no read returns or names it.
    #[test]
    fn receive_returns_an_out_of_band_byte_with_its_writer() {
        let _kids = crate::test_guard::share_children();
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        pass_credentials(reader.as_fd()).expect("pass_credentials");
        crate::test_guard::assert_children_shared();
        // SAFETY: the child makes only async-signal-safe calls
        // (`close_range`, `send`, `_exit`) on memory both copies hold.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            // Close every copy but the writer at once: a sibling test
            // waits for the end of its own pipes, which this child's copy
            // of the descriptor table would otherwise hold until it exits.
            if crate::child::close_except(&[writer.as_raw_fd()]).is_err() {
                // SAFETY: _exit takes a plain int.
                unsafe { libc::_exit(2) };
            }
            // SAFETY: the byte is valid for the call's duration, of the
            // length passed.
            let sent =
                unsafe { libc::send(writer.as_raw_fd(), b"X".as_ptr().cast(), 1, libc::MSG_OOB) };
            // SAFETY: _exit takes a plain int.
            unsafe { libc::_exit(if sent == 1 { 0 } else { 1 }) };
        }
        let mut status: c_int = 0;
        // SAFETY: status is a valid int for the call's duration.
        let reaped = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(
            reaped,
            child,
            "waitpid: {}",
            std::io::Error::last_os_error()
        );
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child's MSG_OOB send failed: status {status:#x}"
        );
        (&writer).write_all(b"program-result\n").expect("write");
        assert_eq!(queued(reader.as_fd()).expect("queued"), 16);
        drop(writer);
        let own = std::process::id() as i32;
        assert_eq!(
            receive_all(reader.as_fd()),
            vec![
                (b"X".to_vec(), Some(child)),
                (b"program-result\n".to_vec(), Some(own)),
            ]
        );
        assert_eq!(queued(reader.as_fd()).expect("queued"), 0);
    }

    /// The stderr end gets [`inline_out_of_band`] alone (ADR-062, D2): an
    /// out-of-band byte sent on it comes back from [`receive`], without a
    /// credential, and nothing stays counted. Without the option the byte
    /// stays counted by `queued` and no read returns it, so the drain at
    /// the program's end would wait until the wall limit.
    #[test]
    fn inline_out_of_band_returns_the_byte_without_credentials() {
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        inline_out_of_band(reader.as_fd()).expect("inline_out_of_band");
        send_out_of_band(writer.as_fd(), b'X').expect("send(MSG_OOB)");
        (&writer).write_all(b"program-error\n").expect("write");
        assert_eq!(queued(reader.as_fd()).expect("queued"), 15);
        drop(writer);
        let reads = receive_all(reader.as_fd());
        assert!(
            reads.iter().all(|(_, sender)| sender.is_none()),
            "reads: {reads:?}"
        );
        let bytes: Vec<u8> = reads.iter().flat_map(|(b, _)| b.iter().copied()).collect();
        assert_eq!(bytes, b"Xprogram-error\n", "reads: {reads:?}");
        assert_eq!(queued(reader.as_fd()).expect("queued"), 0);
    }

    /// A descriptor sent along with the bytes is never kept: with
    /// `SO_PASSCRED` the credential fills the room and the kernel drops
    /// it, without it the kernel installs it and `receive` closes it.
    /// Seen through a pipe whose only write end travels: its read end
    /// reaches the end of the pipe once every copy is closed.
    #[test]
    fn receive_installs_no_passed_descriptor() {
        for credentials in [true, false] {
            let (reader, writer) = UnixStream::pair().expect("socketpair");
            if credentials {
                pass_credentials(reader.as_fd()).expect("SO_PASSCRED");
            }
            let (pipe_read, pipe_write) = cloexec_pipe().expect("pipe");
            let sent = send_with_descriptor(writer.as_fd(), b"with-fd", pipe_write.as_fd())
                .expect("sendmsg");
            assert_eq!(sent, 7);
            drop(pipe_write);
            let mut buf = [0u8; 64];
            let got = receive(reader.as_fd(), &mut buf)
                .expect("receive")
                .expect("queued");
            assert_eq!(&buf[..got.len], b"with-fd", "credentials {credentials}");
            assert_eq!(got.sender.is_some(), credentials);
            // Another test's fork may hold a copy for a moment before its
            // exec closes it: wait for the hang-up, bounded.
            let mut fds = [PollFd::new(pipe_read.as_fd(), Events::READ)];
            poll(&mut fds, Some(Duration::from_secs(10))).expect("poll");
            assert!(
                fds[0].found().contains(Events::HANGUP),
                "credentials {credentials}: the passed write end is still open"
            );
        }
    }

    /// `receive_no_control` reads plain bytes as they are and marks a
    /// read that carried a descriptor, which the kernel then closes, so
    /// the pipe hangs up.
    #[test]
    fn receive_no_control_marks_a_passed_descriptor() {
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        let (pipe_read, pipe_write) = cloexec_pipe().expect("pipe");
        (&writer).write_all(b"plain").expect("write");
        let mut buf = [0u8; 64];
        let got = receive_no_control(reader.as_fd(), &mut buf)
            .expect("receive")
            .expect("queued");
        assert_eq!(
            got,
            Delivery {
                len: 5,
                control: false
            }
        );
        send_with_descriptor(writer.as_fd(), b"fd", pipe_write.as_fd()).expect("sendmsg");
        drop(pipe_write);
        let got = receive_no_control(reader.as_fd(), &mut buf)
            .expect("receive")
            .expect("queued");
        assert_eq!(
            got,
            Delivery {
                len: 2,
                control: true
            }
        );
        // Another test's fork may hold a copy for a moment before its
        // exec closes it: wait for the hang-up, bounded.
        let mut fds = [PollFd::new(pipe_read.as_fd(), Events::READ)];
        poll(&mut fds, Some(Duration::from_secs(10))).expect("poll");
        assert!(
            fds[0].found().contains(Events::HANGUP),
            "the passed write end is still open"
        );
        assert!(
            receive_no_control(reader.as_fd(), &mut buf)
                .expect("receive")
                .is_none()
        );
        assert!(receive_no_control(reader.as_fd(), &mut []).is_err());
    }

    /// `refuse_descriptors` keeps a passed descriptor out where the kernel
    /// has `SO_PASSRIGHTS` (the writer's `sendmsg` fails with `EPERM`,
    /// and plain bytes still pass); where it lacks it, as on the 6.1
    /// floor, the call says so.
    #[test]
    fn refuse_descriptors_keeps_them_out() {
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        let (_pipe_read, pipe_write) = cloexec_pipe().expect("pipe");
        let refused = refuse_descriptors(reader.as_fd()).expect("SO_PASSRIGHTS");
        let sent = send_with_descriptor(writer.as_fd(), b"fd", pipe_write.as_fd());
        if refused {
            match sent {
                Err(Error::Sys { errno, .. }) => assert_eq!(errno, libc::EPERM),
                other => panic!("a descriptor passed a refusing socket: {other:?}"),
            }
        } else {
            eprintln!("refuse_descriptors: the kernel lacks SO_PASSRIGHTS");
            assert_eq!(sent.expect("sendmsg"), 2);
            let mut buf = [0u8; 2];
            receive_no_control(reader.as_fd(), &mut buf).expect("receive");
        }
        (&writer).write_all(b"plain").expect("write");
        let mut buf = [0u8; 16];
        let got = receive_no_control(reader.as_fd(), &mut buf)
            .expect("receive")
            .expect("queued");
        assert_eq!(&buf[..got.len], b"plain");
        assert!(!got.control);
    }

    /// A listener from `listen_refusing_descriptors` refuses a descriptor
    /// on a connection made the moment it listens, still in the backlog;
    /// a listener given the setting only after `bind` and `listen` lets
    /// such a connection pass one (the window review run 3 of #339 PR 1
    /// found), so the order is what this pins.
    #[test]
    fn listen_refusing_descriptors_covers_the_first_connection() {
        let dir = std::env::temp_dir().join(format!("bsys-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("a directory");
        let (_pipe_read, pipe_write) = cloexec_pipe().expect("pipe");
        let path = dir.join("early.sock");
        let early = std::cell::RefCell::new(None);
        let listening = |at: &Path| {
            *early.borrow_mut() = Some(UnixStream::connect(at).expect("connect"));
        };
        match listen_refusing_then(&path, listening).expect("listen") {
            None => eprintln!("listen_refusing_descriptors: the kernel lacks SO_PASSRIGHTS"),
            Some(listener) => {
                let early = early.take().expect("connected while listening");
                match send_with_descriptor(early.as_fd(), b"fd", pipe_write.as_fd()) {
                    Err(Error::Sys { errno, .. }) => assert_eq!(errno, libc::EPERM),
                    other => panic!("a descriptor passed the backlog: {other:?}"),
                }
                (&early).write_all(b"plain").expect("write");
                let (accepted, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 16];
                let got = receive_no_control(accepted.as_fd(), &mut buf)
                    .expect("receive")
                    .expect("queued");
                assert_eq!(&buf[..got.len], b"plain");
                assert!(!got.control);
                assert!(matches!(
                    listen_refusing_descriptors(&path),
                    Err(Error::Sys {
                        call: "bind",
                        errno: libc::EADDRINUSE
                    })
                ));
                // The other order: a connection made before the setting.
                let late_path = dir.join("late.sock");
                let late = UnixListener::bind(&late_path).expect("bind");
                let before = UnixStream::connect(&late_path).expect("connect");
                assert!(refuse_descriptors(late.as_fd()).expect("SO_PASSRIGHTS"));
                assert_eq!(
                    send_with_descriptor(before.as_fd(), b"fd", pipe_write.as_fd())
                        .expect("a connection made before the setting passes one"),
                    2
                );
            }
        }
        assert!(listen_refusing_descriptors(Path::new("")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `queued` counts every byte waiting, across writers, and what a
    /// partial read left.
    #[test]
    fn queued_counts_what_waits() {
        let _kids = crate::test_guard::share_children();
        let (reader, writer) = UnixStream::pair().expect("socketpair");
        pass_credentials(reader.as_fd()).expect("SO_PASSCRED");
        assert_eq!(queued(reader.as_fd()).expect("queued"), 0);
        (&writer).write_all(b"0123456789").expect("write");
        crate::test_guard::assert_children_shared();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "printf 'abcd'"])
            .stdout(std::process::Stdio::from(OwnedFd::from(
                writer.try_clone().expect("dup"),
            )))
            .spawn()
            .expect("spawn sh");
        assert!(child.wait().expect("wait").success());
        assert_eq!(queued(reader.as_fd()).expect("queued"), 14);
        let mut buf = [0u8; 4];
        let got = receive(reader.as_fd(), &mut buf)
            .expect("receive")
            .expect("queued");
        assert_eq!(got.len, 4);
        assert_eq!(queued(reader.as_fd()).expect("queued"), 10);
        drop(writer);
        assert_eq!(
            queued(reader.as_fd()).expect("queued"),
            10,
            "after the close"
        );
    }

    #[test]
    fn siginfo_fields() {
        let mut info = [0u8; ffi::SIGNALFD_SIGINFO_SIZE];
        info[..4].copy_from_slice(&15u32.to_ne_bytes());
        info[12..16].copy_from_slice(&42u32.to_ne_bytes());
        assert_eq!(
            parse_siginfo(&info),
            Signal {
                signo: 15,
                sender: 42
            }
        );
    }
}

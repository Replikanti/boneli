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

use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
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
/// (ADR-007, D4).
pub struct Program {
    command: Command,
}

impl Program {
    /// The program at the absolute path `program` (there is no `PATH`
    /// search), with `args` after `argv[0]`, which is the path, and `env` as
    /// its whole environment. NUL bytes, an empty environment name or one
    /// with `=`, and a relative path are refused.
    pub fn new(program: &Path, args: &[OsString], env: &[(OsString, OsString)]) -> Result<Program> {
        Ok(Program {
            command: prepare_command(program, args, env)?,
        })
    }
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program")
            .field("program", &self.command.program)
            .field("argc", &(self.command.argv.len() - 1))
            .field("envc", &(self.command.envp.len() - 1))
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
    /// descriptors of this process and nothing else that is close-on-exec
    /// here. Returns its pid once it has executed. When `execve` fails, the
    /// child exits, is reaped here, and the error is
    /// [`Error::Exec`] with the call's errno.
    pub fn spawn(&self, program: &Program) -> Result<i32> {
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
            // prepared before it and the descriptor is the pipe's write end.
            unsafe { exec_child(&program.command, write.as_raw_fd()) }
        }
        let fork_errno = errno();
        let restored = set_signal_mask(old);
        drop(write);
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
        loop {
            // SAFETY: an all-zero siginfo_t is valid storage for waitid to
            // fill, and reads as "no child" if it fills nothing (WNOHANG).
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: info is valid storage; P_ALL ignores the id.
            let rc =
                unsafe { libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOHANG) };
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

/// The child's side of [`Init::spawn`]: dispositions, mask, `execve`; on
/// a failure its errno into `report` and `_exit(127)`. Allocates nothing
/// and takes no lock.
///
/// # Safety
///
/// Only in the child of `fork`, with `command` prepared before it and
/// `report` the write end of the parent's pipe.
unsafe fn exec_child(command: &Command, report: RawFd) -> ! {
    let fail = |errno: i32| -> ! {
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
            fail(errno());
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
        fail(errno());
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
    fail(errno())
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
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    // SAFETY: addr is a valid sockaddr_un of at least len bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            len as libc::socklen_t,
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
        for pid in [0, -1, -2, i32::MIN] {
            match forward_to(pid, libc::SIGWINCH) {
                Err(Error::ForwardTarget(p)) => assert_eq!(p, pid),
                other => panic!("pid {pid}: {other:?}"),
            }
        }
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

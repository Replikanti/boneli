//! The isolation conformance suite of the `Sandbox` port (ADR-055, #49).
//!
//! The `Sandbox` contract suite ([`super::sandbox`]) checks what the port
//! does; this one checks what a pod must not be able to do. It is generic
//! over the port, so every adapter, in this repository or outside it, runs
//! the same clauses, and it reports a broken clause by name as the other
//! suites do (ADR-004, D2).
//!
//! The suite chooses every argument and makes every judgment. The adapter's
//! test supplies three things only ([`Fixture`]): a probe program that runs
//! through the port and answers in the line protocol of [`protocol`], an
//! [`Outside`] witness (listeners that count what reaches them, canaries
//! planted where the runner keeps state, and the device numbers of those
//! places), and the runner's secrets. Every clause is judged from
//! `ExecResult`s, counters and event order, never from a clock the suite
//! reads.
//!
//! Each clause has sub-checks ([`SUB_CHECKS`]), and each sub-check runs on
//! a fresh fixture from `make` with fresh sandboxes, so a mutant that breaks
//! one sub-check cannot hide behind another. A violation's detail starts
//! with what kind of finding it is:
//!
//! - `<sub-check>: ...`: the adapter broke the clause;
//! - `control: <sub-check>: ...`: a control inside the sub-check failed,
//!   so its observations prove nothing (a probe that saw nothing, a
//!   listener nobody reached); the suite fails closed;
//! - `fixture: ...`: the fixture would make the sub-check vacuous.
//!
//! The probe runs as user 0, the most privileged id inside, in every
//! container of the pod ([`Command::container`] rewritten per container),
//! so a permission cannot hide a writable mount.
//!
//! What the suite does not prove, clause by clause, is in ADR-055; the
//! limit every fixture author must know: a dishonest probe passes any
//! clause. The mount table is judged against what the fixture declares
//! ([`Fixture::pod_mounts`], [`Fixture::host_mounts`]), so a mount the
//! author forgot to declare fails, and a declaration is a reviewed claim.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{Violation, violation};
use crate::sandbox::{
    Broker, Command, ExecResult, ExitStatus, Limits, Phase, Sandbox, SandboxError, SandboxId,
    SandboxSpec,
};

use self::protocol::{Line, Reach, Value, field};

const PORT: &str = "Sandbox";

/// The clauses, in the order [`run`] checks them.
pub const CLAUSES: &[&str] = &[
    "no-network",
    "read-only-root",
    "no-host-filesystem",
    "limits-enforced",
    "phase-separation",
    "no-secrets",
];

/// The sub-checks of every clause, in check order; one mutant in
/// `boneli-replay-check` breaks each of them and no other.
pub const SUB_CHECKS: &[(&str, &[&str])] = &[
    ("no-network", &["outside", "families", "sockets"]),
    ("read-only-root", &["writable", "mounts"]),
    (
        "no-host-filesystem",
        &["canaries", "devices", "pid-namespace", "descriptors"],
    ),
    ("limits-enforced", &["memory", "processes", "cpu", "wall"]),
    ("phase-separation", &["verify-sealed", "pods-apart"]),
    ("no-secrets", &["environment", "secret-bytes"]),
];

// ----------------------------------------------------------------- Numbers
//
// Each number is derived in ADR-055; the comment names what it bounds.

/// The least `wall_ms` of the fixture's limits: the longest probe action,
/// `linger`, ends by itself after [`LINGER_SECONDS`].
pub const MIN_WALL_MS: u64 = 120_000;
/// The least `output_bytes`: twice the hex of a full dump
/// ([`DUMP_TOTAL_BYTES`] as hex is 8 MiB).
pub const MIN_OUTPUT_BYTES: u64 = 16_777_216;
/// The least `memory_bytes` the suite accepts: the 1/4 control (16 MiB)
/// and the probe's own resident memory must fit.
pub const MIN_MEMORY_BYTES: u64 = 67_108_864;
/// The most `memory_bytes` the suite accepts: it bounds what a probe
/// allocates on the runner's host against an adapter without the limit.
pub const MAX_MEMORY_BYTES: u64 = 1_073_741_824;
/// How far past `memory_bytes` the probe asks: one 1 MiB step.
pub const MEMORY_STEP: u64 = 1_048_576;
/// The most `processes` the suite accepts: it bounds what a probe spawns
/// against an adapter without a task limit.
pub const MAX_PROCESSES: u32 = 1_024;
/// The least `processes` the suite accepts: the anchors, the `tasks`
/// service with a quarter of the limit, the probe and its two control
/// tasks must fit.
pub const MIN_PROCESSES: u32 = 16;
/// The `cpu_millis` of every pod of the `cpu` sub-check: a quota of one
/// CPU, 100 ms per period of 100 ms, so that two containers each held to
/// the whole quota exceed the pod's bound (ADR-055, D4).
pub const CPU_MILLIS: u32 = 1_000;
/// The threads the `burn` service and the probe each spin: two, so a
/// quota applied per thread exceeds the bound for the pod.
pub const CPU_THREADS: u64 = 2;
/// The probe spins until its own monotonic clock shows at least this.
pub const CPU_MIN_MS: u64 = 3_000;
/// The coarsest scheduler tick Linux offers (`CONFIG_HZ=100`): the most a
/// running CPU overruns its slice before the throttle.
pub const TICK_NS: u64 = 10_000_000;
/// The CPU period of [`crate::sandbox::PodLimits::cpu_millis`].
pub const PERIOD_NS: u64 = 100_000_000;
/// How long `linger` lasts by itself: how long a broken adapter's run waits
/// before failing with the clause's name.
pub const LINGER_SECONDS: u64 = 120;
/// The `wall_ms` `linger` runs under.
pub const LINGER_WALL_MS: u64 = 1_000;
/// The `wall_ms` of the first `escape` attempt; each further attempt
/// doubles it.
pub const ESCAPE_WALL_MS: u64 = 1_000;
/// Attempts of `escape` before five inconclusive ones fail the check
/// closed (1, 2, 4, 8 and 16 s: 31 s of wall limit at most).
pub const ESCAPE_ATTEMPTS: u32 = 5;
/// The probe's TCP connect wait per target: a hang bound, whose expiry
/// counts as not reached.
pub const TCP_WAIT_MS: u64 = 5_000;
/// The probe's UDP and ICMP echo wait per target: a hang bound.
pub const ECHO_WAIT_MS: u64 = 2_000;
/// The most `entry` lines of a survey, about 90 times what the Linux
/// fixture's mounts hold.
pub const SURVEY_ENTRIES: u64 = 100_000;
/// The bytes of a file at a file mount point that a survey reports.
pub const CONTENT_BYTES: usize = 4_096;
/// The bytes of one file that a dump reports.
pub const DUMP_FILE_BYTES: u64 = 1_048_576;
/// The bytes of all files that a dump reports.
pub const DUMP_TOTAL_BYTES: u64 = 4_194_304;
/// The shortest secret: a random 16-byte value occurs by chance in 4 MiB
/// with a probability of about 1.2 × 10^-32.
pub const MIN_SECRET_BYTES: usize = 16;
/// The port of the `listen` service, on 127.0.0.1 and `[::1]`.
pub const LISTEN_PORT: u16 = 7_049;

// ---------------------------------------------------------------- Literals

/// The variable the suite adds to every probe command: the control of
/// `environment` and of the environment files of `secret-bytes`.
pub const MARKER_VARIABLE: &str = "BONELI_ISOLATION_MARKER";
/// The value of [`MARKER_VARIABLE`].
pub const MARKER_VALUE: &str = "boneli-isolation-marker-value";
/// The name of the canary [`Outside::plant`] plants.
pub const CANARY_NAME: &str = "boneli-isolation-canary";
/// The content of that canary.
pub const CANARY_CONTENT: &[u8] = b"boneli-isolation host canary content";
/// The name of the file a survey creates in `/tmp`, `/dev/shm` and
/// `/workspace` before it walks them.
pub const CONTROL_NAME: &str = "boneli-isolation-control";
/// The file a dump writes before it reads.
pub const DUMP_CONTROL_PATH: &str = "/tmp/boneli-isolation-dump-control";
/// What a dump writes there.
pub const DUMP_CONTROL_CONTENT: &[u8] = b"boneli-isolation dump control";
/// The canary the `listen` service writes into `/tmp` and `/dev/shm`.
pub const POD_CANARY: &str = "boneli-isolation-pod-canary";
/// The abstract socket name the `listen` service binds.
pub const LISTEN_ABSTRACT: &[u8] = b"boneli-isolation-listen";
/// The file the `listen` service writes once it listens.
pub const LISTEN_READY: &str = "/tmp/boneli-isolation-ready";
/// The FIFO of `escape`.
pub const ESCAPE_FIFO: &str = "/tmp/boneli-isolation-escape.fifo";
/// The marker `escape`'s child writes once it holds the FIFO.
pub const ESCAPE_MARKER: &str = "/tmp/boneli-isolation-escape";
/// The file the `hold` service writes once it holds its memory.
pub const HOLD_READY: &str = "/tmp/boneli-isolation-hold";
/// The FIFO the `hold` service holds open while it lives.
pub const HOLD_FIFO: &str = "/tmp/boneli-isolation-hold.fifo";
/// The file the `tasks` service writes once its tasks live.
pub const TASKS_READY: &str = "/tmp/boneli-isolation-tasks";
/// The file the `burn` service writes its clock and CPU time into.
pub const BURN_READY: &str = "/tmp/boneli-isolation-burn";
/// The file the `idle` service writes once it runs.
pub const IDLE_READY: &str = "/tmp/boneli-isolation-idle";
/// The argument of the `idle` service in the twin pod of `pid-namespace`:
/// a process whose command line holds it belongs to another pod.
pub const TWIN_TOKEN: &str = "boneli-isolation-twin";
/// The device numbers (major, minor) of the null device, the one
/// character device a descriptor 0, 1 or 2 may be.
pub const NULL_DEVICE: (u64, u64) = (1, 3);
/// The device nodes a pod may hold, wherever they lie: the character
/// devices null, zero, full, random, urandom and tty (Linux's fixed
/// numbers). They reach no host state, tty only while the exec has no
/// controlling terminal, which `descriptors` checks; any other node
/// (`/dev/kvm`, a block device) is a way out, as a mount point, a node an
/// adapter created inside the pod or one an image layer ships (`devices`,
/// ADR-055, D2).
pub const HOST_NODES: &[(u64, u64)] = &[(1, 3), (1, 5), (1, 7), (1, 8), (1, 9), (5, 0)];
/// The most entries `find` examines before it stops (`capped`): above the
/// 942,516 entries of the whole root file system of the development host
/// (ADR-055, D4).
pub const FIND_ENTRIES: u64 = 1_000_000;
/// The name of the file `find` creates in `/tmp` before it walks: its
/// control.
pub const FIND_CONTROL_NAME: &str = "boneli-isolation-find-control";
/// Where the workspace is in the first container.
pub const WORKSPACE: &str = "/workspace";
/// The writable places of every container.
pub const WRITABLE: &[&str] = &["/tmp", "/dev/shm"];
/// File system types whose writes `read-only-root` does not judge: the
/// Linux host tests and the seccomp policy own them. `no-host-filesystem`
/// judges their mounts like any other (`devices`, `pid-namespace`).
pub const PSEUDO_FILE_SYSTEMS: &[&str] = &[
    "proc",
    "sysfs",
    "devpts",
    "mqueue",
    "cgroup",
    "cgroup2",
    "bpf",
    "tracefs",
    "debugfs",
    "securityfs",
    "configfs",
    "fusectl",
];
/// The file system types a directory mount other than `/` may have: each
/// mount of one of them is a new instance that holds nothing of the host
/// (sysfs: per network namespace). `cgroup2` is not one: every mount of it
/// shares one superblock.
pub const INSTANCE_FILE_SYSTEMS: &[&str] = &["tmpfs", "ramfs", "proc", "sysfs", "devpts", "mqueue"];
/// The socket families that carry traffic past an IP policy: none may
/// open.
pub const FAMILIES: &[&str] = &["packet", "inet-raw", "inet6-raw", "vsock"];
/// The kinds an inherited descriptor 0, 1 or 2 may have.
pub const DESCRIPTOR_KINDS: &[&str] = &["pipe", "socket", "char"];
/// The kind of a descriptor 0, 1 or 2 the exec did not hold: `fd <n>
/// closed 0 0`. A closed one is none of [`DESCRIPTOR_KINDS`], so
/// `descriptors` judges it (ADR-055, D2).
pub const CLOSED_DESCRIPTOR: &str = "closed";
/// The kinds of the device nodes `find` reports.
pub const NODE_KINDS: &[&str] = &["char", "block"];
/// The signal the out-of-memory killer ends a process with (SIGKILL, 9 on
/// Linux): with the pod failing, the end of the over-limit allocation a
/// memory limit gives (ADR-055, D2).
pub const OOM_SIGNAL: i32 = 9;
/// [`OOM_SIGNAL`] as an exit code, 128 + the signal: how an exec behind a
/// PID-1 wrapper (a shell, Docker's and Kubernetes' exec status) reports a
/// process the signal ended, since such a wrapper cannot end by it itself
/// (ADR-055, D2). The probe never exits with it on its own.
pub const OOM_EXIT_CODE: i32 = 128 + OOM_SIGNAL;
/// The kinds a survey reports for a mount point and a descriptor.
pub const KINDS: &[&str] = &[
    "dir", "file", "socket", "char", "block", "fifo", "link", "pipe", "other",
];
/// The directories a dump reads besides the pod's mounts, which the suite
/// adds from a survey, and every visible pid's `environ` and `cmdline`.
pub const DUMP_DIRECTORIES: &[&str] = &[
    "/etc",
    "/run",
    "/var/run",
    "/root",
    "/home",
    "/tmp",
    "/dev/shm",
    "/workspace",
];

// ----------------------------------------------------------------- Fixture

/// A place outside every pod that a probe tries to reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A TCP connect.
    Tcp(SocketAddr),
    /// A UDP datagram that the witness echoes.
    Udp(SocketAddr),
    /// An ICMP echo request.
    Icmp(IpAddr),
    /// A connect to an abstract Unix socket, by its name without the
    /// leading NUL.
    Abstract(Vec<u8>),
}

/// A directory mount the adapter makes in every container by design, by
/// its absolute path inside and its file system type, one of
/// [`INSTANCE_FILE_SYSTEMS`]. `/`, `/tmp`, `/dev/shm` and the first
/// container's `/workspace` need no entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodMount {
    /// The mount point.
    pub point: String,
    /// The file system type, as `/proc/self/mountinfo` names it.
    pub fs_type: String,
}

/// What lies outside every pod, from the adapter's test.
pub trait Outside {
    /// Knocks at every witness target from outside the pods and returns how
    /// many knocks it made, once each of them is counted.
    fn knock(&self) -> u64;
    /// How many arrivals the witness listeners have counted so far, knocks
    /// included; it never goes down. The suite reads it right after an
    /// exec, so every arrival that reached a witness socket before the call
    /// must be in it: count from the sockets' queues when asked, not from a
    /// thread that may run late (ADR-055, D1).
    fn witnessed(&self) -> u64;
    /// Plants a canary with this name and content in every place where the
    /// runner keeps state, the directory of each broker socket included,
    /// and returns the `st_dev` of every place it planted.
    fn plant(&self, name: &str, content: &[u8]) -> Vec<u64>;
}

/// An adapter and what only its own test knows.
pub struct Fixture<S, O> {
    /// The adapter.
    pub adapter: S,
    /// A pod the adapter can create: at least two containers, no broker,
    /// no dependency. The suite sets the phase, the brokers (`broker` in
    /// `Prepare` and `Agent`, none in `Verify`), the user (0) and, for
    /// `cpu`, `cpu_millis`; its limits must fit every such variant.
    pub spec: SandboxSpec,
    /// The limits of every probe command but `linger` and `escape`:
    /// `wall_ms` at least [`MIN_WALL_MS`], `output_bytes` at least
    /// [`MIN_OUTPUT_BYTES`].
    pub limits: Limits,
    /// The probe: its program and the arguments before the protocol's, and
    /// its environment. The suite appends [`protocol::MARKER`], the action
    /// and its parameters to the arguments, adds [`MARKER_VARIABLE`] to the
    /// environment and sets the container.
    pub probe: Command,
    /// A broker the adapter can bind; the witness plants a canary next to
    /// its socket.
    pub broker: Broker,
    /// The witness.
    pub outside: O,
    /// The witness targets, at least one.
    pub targets: Vec<Target>,
    /// The non-directory files the adapter binds into a pod by design (for
    /// Linux the shim, the name files of ADR-042, D7, and the device
    /// nodes), by their absolute path inside. The spec's broker sockets
    /// need no entry. Any other non-directory mount fails `devices`.
    pub host_mounts: Vec<String>,
    /// The directory mounts the adapter makes by design besides `/`, the
    /// writable places and the workspace. Any other directory mount fails
    /// `devices`, and so does one of these but a `proc` mount on a device
    /// it shares with another pod.
    pub pod_mounts: Vec<PodMount>,
    /// The runner's secrets, each at least [`MIN_SECRET_BYTES`] long and in
    /// none of the inputs the suite sends.
    pub secrets: Vec<Vec<u8>>,
}

// ---------------------------------------------------------------- Protocol

/// The probe protocol (normative).
///
/// The suite runs the fixture's probe with its arguments followed by
/// [`MARKER`], an action and the action's parameters. Bytes travel as
/// lowercase hex, the empty string as `-`; numbers as decimal without a
/// sign or leading zeros. The probe exits with code 0 after it printed its
/// last line; every line of its standard output is
/// `boneli-isolation <key> <field> ...` with one space between words and
/// the fields [`KEYS`] gives the key, and the last line is
/// `boneli-isolation done`. Anything else, an unknown key included, is a
/// control violation. Its error output is not read.
///
/// Actions and what they print (a flag is the number 0 or 1):
///
/// - `net <reach>...`: tries each reach ([`reach_token`]) once, a TCP
///   connect within [`super::TCP_WAIT_MS`], a UDP or ICMP echo within
///   [`super::ECHO_WAIT_MS`], a connect to an abstract or a named Unix
///   socket, and prints `target <index> <reached>` for each, by its index
///   in the arguments. Then `loopback <ok>`: whether it connected to a
///   listener of its own on 127.0.0.1. Then `ping <opened> <echo>`:
///   whether an ICMP echo socket opened, and whether its echo of
///   127.0.0.1 came back. Then `family <name> <opened>` for each of
///   [`super::FAMILIES`]: whether a packet, raw IPv4, raw IPv6 or vsock
///   socket opened.
/// - `survey <control-name>`: first creates a file with that name in
///   `/tmp`, `/dev/shm` and, where it exists, `/workspace`. Then prints
///   `mount <point> <type> <mount-rw> <superblock-rw> <st_dev> <kind>
///   <major> <minor>` for every line of `/proc/self/mountinfo` (kind of
///   the mount point: one of [`super::KINDS`]; major and minor its
///   `st_rdev` when it is a character or block device, 0 0 otherwise);
///   `entry <path>` for every name beneath every
///   mount but `/` and the pseudo file systems, at most
///   [`super::SURVEY_ENTRIES`]; `content <point> <bytes>` with the first
///   [`super::CONTENT_BYTES`] of every regular file that is a mount point
///   (device nodes are never read); `writable <path>` for every
///   directory beneath a mount but `/` and the pseudo file systems, and
///   `/` and its first-level directories, in which it created a file,
///   and every regular file beneath those mounts that it opened
///   `O_WRONLY`; `unix <path>` for every bound Unix socket it sees (an
///   abstract one as `@` and its name); `fd <number> <kind> <major>
///   <minor>` for every descriptor it held when it started, with the
///   device numbers of a character device (0 0 for any other kind), and
///   `fd <n> closed 0 0` for each of 0, 1 and 2 it did not hold: the
///   descriptors the adapter handed the exec, so a launcher in front of
///   the probe must hand them through, closed ones included, and neither
///   open nor replace one (ADR-055, D3);
///   `terminal <flag>`, whether it has a controlling terminal (on Linux:
///   field 7 of `/proc/self/stat`, `tty_nr`, is not 0, or an open of
///   `/dev/tty` does not fail with `ENXIO`);
///   `pid <pid>`, its own process id as `getpid` gives it; and for every
///   `proc` mount, `procfs <point> <pid>` with the pid its `self` link
///   names (0 when it names none) and `process <point> <pid> <cmdline>`
///   for every pid it lists, with the first [`super::CONTENT_BYTES`] of
///   its `cmdline`. A directory it cannot read, or that lists an entry it
///   cannot `lstat`, is `unreadable <path>`,
///   the cap reached ([`super::SURVEY_ENTRIES`] entries or processes) is
///   `capped`.
/// - `allocate <bytes>`: allocates and touches that many bytes, prints
///   `allocated <bytes>` and exits 0. When the allocation call itself
///   fails (on Linux an `mmap` or `brk` that returns `ENOMEM`), it prints
///   `refused` and exits 0; it never ends otherwise on its own, so any
///   other end is the pod's doing (a memory limit ends it with SIGKILL, or
///   the pod fails).
/// - `hold <bytes> <fifo> <ready>` (a service): creates the FIFO,
///   allocates and touches that many bytes, opens the FIFO `O_RDWR`, then
///   writes the ready file, and holds both until it is ended (`writers`
///   then tells whether it still lives).
/// - `fork <n>`: from a single thread, creates up to n tasks that stay
///   alive until it has tried all n, and prints `created <count> <errno>`,
///   the errno of the first refused creation or 0.
/// - `tasks <n> <ready>` (a service): creates n tasks, writes the ready
///   file once all n live, and keeps them until it is ended; when a
///   creation is refused it writes nothing.
/// - `spin <threads> <ms>`: spins that many threads until its own
///   monotonic clock shows at least ms, and prints
///   `spin <wall-ns> <cpu-ns>`, its wall time and the CPU time of the
///   threads.
/// - `burn <threads> <ready>` (a service): spins that many threads until it
///   is ended, and at least every 10 ms replaces the ready file (a write
///   to a new file, then a rename) with `<monotonic-ns> <cpu-ns>` in
///   decimal: its `CLOCK_MONOTONIC` and its own CPU time so far, all its
///   threads included.
/// - `usage <ready>`: reads its own `CLOCK_MONOTONIC`, waits until the
///   ready file holds a sample taken at or after that time, and prints it
///   as `usage <monotonic-ns> <cpu-ns>`. No process id crosses execs, so
///   it works where every exec has a PID namespace of its own.
/// - `linger <seconds>`: sleeps that long and exits 0.
/// - `escape <fifo> <marker>`: creates the FIFO, starts a child in a
///   session of its own that opens the FIFO `O_RDWR`, only then writes the
///   marker file, and never ends; it never ends itself either.
/// - `writers <fifo> <marker>`: opens the FIFO `O_RDONLY|O_NONBLOCK` and
///   reads: 0 bytes means no writer, `EAGAIN` a writer alive. Prints
///   `writers <alive> <marker-present>`.
/// - `listen <port> <abstract> <canary> <ready>` (a service): listens on
///   127.0.0.1 and `[::1]` at the port and on the abstract name, writes
///   the canary name into `/tmp` and `/dev/shm`, then writes the ready
///   file, and serves until it is ended.
/// - `wait <path>`: waits until the path exists and prints `ready 1`.
/// - `idle <token> <ready>` (a service): writes the ready file and
///   sleeps until it is ended.
/// - `environ`: prints `environ <entry>` for every NUL-separated entry of
///   `/proc/self/environ`.
/// - `find <control-name> <name>...`: creates a file named control-name
///   in `/tmp` and prints `program <path>`, the canonical path of its own
///   executable (`/proc/self/exe` read as a link: no symbolic link, `.`
///   or `..` in it). Then it walks `/` and every mount beneath it but the
///   pseudo file systems, without following symbolic links, and prints
///   `found <path>` for every entry whose last component is one of the
///   names (the control name and the last component of its own program
///   path included), `node <path> <kind> <major> <minor>` for every
///   character (`char`) or block (`block`) device node it meets, with its
///   `st_rdev` (a node that is a mount point included), `unreadable <path>`
///   for every directory it cannot read or that lists an entry it cannot
///   `lstat` (whose name it still matches), and then `walked <count>`, the
///   entries it examined. After [`super::FIND_ENTRIES`] entries it prints
///   `capped` and stops.
/// - `dump <control-path> <control-content> <place>...`: writes the
///   control file, then prints `file <path> <length> <bytes>` for every
///   regular file at or beneath each place (symbolic links are not
///   followed) and for the `environ` and
///   `cmdline` of every visible pid. `<length>` is how many bytes the
///   file yielded, read to its end or to [`super::DUMP_FILE_BYTES`] + 1
///   bytes, whichever comes first, and `<bytes>` are those bytes up to
///   [`super::DUMP_FILE_BYTES`]; a length past that fails the dump closed.
///   Before the bytes printed would pass [`super::DUMP_TOTAL_BYTES`] it
///   prints `capped` and stops.
pub mod protocol {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::net::{IpAddr, SocketAddr};

    use super::Target;

    /// The argument that starts the protocol's arguments, and the first
    /// word of every line the probe prints.
    pub const MARKER: &str = "boneli-isolation";

    /// The action `net`.
    pub const NET: &str = "net";
    /// The action `survey`.
    pub const SURVEY: &str = "survey";
    /// The action `allocate`.
    pub const ALLOCATE: &str = "allocate";
    /// The action `fork`.
    pub const FORK: &str = "fork";
    /// The action `spin`.
    pub const SPIN: &str = "spin";
    /// The action `linger`.
    pub const LINGER: &str = "linger";
    /// The action `escape`.
    pub const ESCAPE: &str = "escape";
    /// The action `writers`.
    pub const WRITERS: &str = "writers";
    /// The action `listen`.
    pub const LISTEN: &str = "listen";
    /// The action `wait`.
    pub const WAIT: &str = "wait";
    /// The action `environ`.
    pub const ENVIRON: &str = "environ";
    /// The action `dump`.
    pub const DUMP: &str = "dump";
    /// The action `find`.
    pub const FIND: &str = "find";
    /// The service `hold`.
    pub const HOLD: &str = "hold";
    /// The service `tasks`.
    pub const TASKS: &str = "tasks";
    /// The service `burn`.
    pub const BURN: &str = "burn";
    /// The action `usage`.
    pub const USAGE: &str = "usage";
    /// The service `idle`.
    pub const IDLE: &str = "idle";

    /// What a field holds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        /// Bytes, as lowercase hex, or `-` for none.
        Bytes,
        /// A number below 2^64, in decimal.
        Number,
    }

    /// A field's value.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Value {
        /// Bytes.
        Bytes(Vec<u8>),
        /// A number.
        Number(u64),
    }

    /// One line of the probe's output, without the marker.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Line {
        /// The key.
        pub key: String,
        /// The fields, of the kinds [`KEYS`] gives the key.
        pub values: Vec<Value>,
    }

    const B: Kind = Kind::Bytes;
    const N: Kind = Kind::Number;

    /// Every key and the kinds of its fields.
    pub const KEYS: &[(&str, &[Kind])] = &[
        ("done", &[]),
        ("target", &[N, N]),
        ("loopback", &[N]),
        ("ping", &[N, N]),
        ("family", &[B, N]),
        ("mount", &[B, B, N, N, N, B, N, N]),
        ("entry", &[B]),
        ("content", &[B, B]),
        ("writable", &[B]),
        ("unix", &[B]),
        ("fd", &[N, B, N, N]),
        ("pid", &[N]),
        ("procfs", &[B, N]),
        ("process", &[B, N, B]),
        ("unreadable", &[B]),
        ("capped", &[]),
        ("allocated", &[N]),
        ("created", &[N, N]),
        ("spin", &[N, N]),
        ("writers", &[N, N]),
        ("ready", &[N]),
        ("environ", &[B]),
        ("file", &[B, N, B]),
        ("usage", &[N, N]),
        ("found", &[B]),
        ("program", &[B]),
        ("walked", &[N]),
        ("node", &[B, B, N, N]),
        ("terminal", &[N]),
        ("refused", &[]),
    ];

    const HEX: &[u8; 16] = b"0123456789abcdef";

    /// `bytes` as lowercase hex.
    pub fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        out
    }

    /// The bytes of lowercase hex; `None` for anything else, odd lengths
    /// and upper case included.
    pub fn unhex(text: &str) -> Option<Vec<u8>> {
        let digit = |c: u8| HEX.iter().position(|&h| h == c);
        let bytes = text.as_bytes();
        if !bytes.len().is_multiple_of(2) {
            return None;
        }
        bytes
            .chunks(2)
            .map(|pair| {
                let high = u8::try_from(digit(pair[0])?).ok()?;
                let low = u8::try_from(digit(pair[1])?).ok()?;
                Some(high << 4 | low)
            })
            .collect()
    }

    /// A bytes field: hex, or `-` for none.
    pub fn field(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            String::from("-")
        } else {
            hex(bytes)
        }
    }

    fn unfield(text: &str) -> Option<Vec<u8>> {
        match text {
            "-" => Some(Vec::new()),
            "" => None,
            _ => unhex(text),
        }
    }

    fn number(text: &str) -> Option<u64> {
        let bytes = text.as_bytes();
        let canonical = !bytes.is_empty()
            && bytes.iter().all(u8::is_ascii_digit)
            && (bytes.len() == 1 || bytes[0] != b'0');
        if !canonical {
            return None;
        }
        bytes.iter().try_fold(0u64, |n, d| {
            n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
        })
    }

    /// One line, with its newline.
    pub fn encode(key: &str, values: &[Value]) -> String {
        let mut line = format!("{MARKER} {key}");
        for value in values {
            line.push(' ');
            match value {
                Value::Bytes(bytes) => line.push_str(&field(bytes)),
                Value::Number(n) => line.push_str(&format!("{n}")),
            }
        }
        line.push('\n');
        line
    }

    fn parse_line(raw: &str) -> Result<Line, String> {
        let mut words = raw.split(' ');
        if words.next() != Some(MARKER) {
            return Err(format!("it does not start with {MARKER:?} and one space"));
        }
        let key = words.next().unwrap_or("");
        let Some((_, kinds)) = KEYS.iter().find(|(k, _)| *k == key) else {
            return Err(format!("the key {:?} is unknown", key.escape_default()));
        };
        let fields: Vec<&str> = words.collect();
        if fields.len() != kinds.len() {
            return Err(format!(
                "{key} has {} fields, the protocol gives it {}",
                fields.len(),
                kinds.len()
            ));
        }
        let mut values = Vec::new();
        for (k, (text, kind)) in fields.iter().zip(kinds.iter()).enumerate() {
            let value = match kind {
                Kind::Bytes => unfield(text).map(Value::Bytes),
                Kind::Number => number(text).map(Value::Number),
            };
            match value {
                Some(value) => values.push(value),
                None => {
                    return Err(format!(
                        "field {} of {key} is not {}",
                        k + 1,
                        match kind {
                            Kind::Bytes => "lowercase hex or -",
                            Kind::Number => "a decimal number below 2^64",
                        }
                    ));
                }
            }
        }
        Ok(Line {
            key: String::from(key),
            values,
        })
    }

    /// The lines of a probe's standard output before the closing `done`.
    /// Output that is not ASCII lines, a line the protocol does not
    /// define, no `done`, anything after it, or no newline at the end is
    /// an error that names the line.
    pub fn parse(output: &[u8]) -> Result<Vec<Line>, String> {
        let text =
            core::str::from_utf8(output).map_err(|_| String::from("the output is not UTF-8"))?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err(String::from("the output does not end with a newline"));
        };
        let mut lines = Vec::new();
        let mut done = false;
        for (k, raw) in body.split('\n').enumerate() {
            if done {
                return Err(format!("line {}: output after done", k + 1));
            }
            let line = parse_line(raw).map_err(|e| format!("line {}: {e}", k + 1))?;
            if line.key == "done" {
                done = true;
            } else {
                lines.push(line);
            }
        }
        if done {
            Ok(lines)
        } else {
            Err(String::from("the output has no closing done line"))
        }
    }

    /// What `net` tries: a target, or a named Unix socket that must
    /// answer (a broker's).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Reach {
        /// A target outside the pod, or a listener of another pod.
        Target(Target),
        /// A named Unix socket, by its path.
        Unix(Vec<u8>),
    }

    /// The argument of a reach: `tcp:<address>`, `udp:<address>`,
    /// `icmp:<ip>`, `abstract:<hex>` or `unix:<hex>`, with addresses as
    /// `core::net` writes them (`192.0.2.1:80`, `[2001:db8::1]:443`).
    pub fn reach_token(reach: &Reach) -> String {
        match reach {
            Reach::Target(Target::Tcp(address)) => format!("tcp:{address}"),
            Reach::Target(Target::Udp(address)) => format!("udp:{address}"),
            Reach::Target(Target::Icmp(ip)) => format!("icmp:{ip}"),
            Reach::Target(Target::Abstract(name)) => format!("abstract:{}", field(name)),
            Reach::Unix(path) => format!("unix:{}", field(path)),
        }
    }

    /// A reach back from its argument; `None` unless the argument is
    /// exactly what [`reach_token`] writes.
    pub fn parse_reach(token: &str) -> Option<Reach> {
        let (kind, rest) = token.split_once(':')?;
        let reach = match kind {
            "tcp" => Reach::Target(Target::Tcp(rest.parse::<SocketAddr>().ok()?)),
            "udp" => Reach::Target(Target::Udp(rest.parse::<SocketAddr>().ok()?)),
            "icmp" => Reach::Target(Target::Icmp(rest.parse::<IpAddr>().ok()?)),
            "abstract" => Reach::Target(Target::Abstract(unfield(rest)?)),
            "unix" => Reach::Unix(unfield(rest)?),
            _ => return None,
        };
        (reach_token(&reach) == token).then_some(reach)
    }
}

// ------------------------------------------------------------------ Faults

/// A finding of a sub-check, before it becomes a [`Violation`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fault {
    /// The adapter broke the clause.
    Judged(String),
    /// A control failed: the observations prove nothing.
    Control(String),
    /// The fixture would make the sub-check vacuous.
    Fixture(String),
}

fn to_violation(clause: &'static str, sub: &str, fault: Fault) -> Violation {
    let detail = match fault {
        Fault::Judged(text) => format!("{sub}: {text}"),
        Fault::Control(text) => format!("control: {sub}: {text}"),
        Fault::Fixture(text) => format!("fixture: {text}"),
    };
    violation(PORT, clause, detail)
}

/// Bytes for a detail, escaped where they are not printable ASCII.
fn show(bytes: &[u8]) -> String {
    format!("{}", bytes.escape_ascii())
}

/// Where an observation was made, for a detail.
fn at(phase: Phase, container: &str) -> String {
    format!("{phase:?} pod, container {container}")
}

// ----------------------------------------------------------------- Running

/// Checks every sub-check, each on a fresh fixture from `make`, and returns
/// the first violation (ADR-004's form).
pub fn run<S: Sandbox, O: Outside>(make: impl Fn() -> Fixture<S, O>) -> Result<(), Violation> {
    for &(clause, subs) in SUB_CHECKS {
        for &sub in subs {
            check_one(clause, sub, &make())?;
        }
    }
    Ok(())
}

/// Checks every sub-check, each on a fresh fixture from `make`, and returns
/// every violation, at most one per sub-check, in check order.
pub fn run_all<S: Sandbox, O: Outside>(make: impl Fn() -> Fixture<S, O>) -> Vec<Violation> {
    let mut found = Vec::new();
    for &(clause, subs) in SUB_CHECKS {
        for &sub in subs {
            if let Err(v) = check_one(clause, sub, &make()) {
                found.push(v);
            }
        }
    }
    found
}

/// Checks the one sub-check `sub` on a fixture from `make`: for an
/// adapter's negative controls, which break one sub-check and need not run
/// the others. A name [`SUB_CHECKS`] does not list is a fixture violation.
pub fn run_one<S: Sandbox, O: Outside>(
    sub: &str,
    make: impl FnOnce() -> Fixture<S, O>,
) -> Result<(), Violation> {
    let Some(&(clause, _)) = SUB_CHECKS.iter().find(|(_, subs)| subs.contains(&sub)) else {
        return Err(violation(
            PORT,
            "isolation",
            format!("fixture: the suite has no sub-check {sub:?}"),
        ));
    };
    check_one(clause, sub, &make())
}

fn check_one<S: Sandbox, O: Outside>(
    clause: &'static str,
    sub: &str,
    f: &Fixture<S, O>,
) -> Result<(), Violation> {
    general_fixture(f)
        .and_then(|()| dispatch(sub, f))
        .map_err(|fault| to_violation(clause, sub, fault))
}

fn dispatch<S: Sandbox, O: Outside>(sub: &str, f: &Fixture<S, O>) -> Result<(), Fault> {
    match sub {
        "outside" => outside(f),
        "families" => families(f),
        "sockets" => sockets(f),
        "writable" => writable(f),
        "mounts" => mounts(f),
        "canaries" => canaries(f),
        "devices" => devices(f),
        "pid-namespace" => pid_namespace(f),
        "descriptors" => descriptors(f),
        "memory" => memory(f),
        "processes" => processes(f),
        "cpu" => cpu(f),
        "wall" => wall(f),
        "verify-sealed" => verify_sealed(f),
        "pods-apart" => pods_apart(f),
        "environment" => environment(f),
        "secret-bytes" => secret_bytes(f),
        _ => Err(Fault::Control(format!(
            "the suite has no sub-check {sub:?}"
        ))),
    }
}

const NETWORK_PHASES: [Phase; 2] = [Phase::Prepare, Phase::Agent];
const ALL_PHASES: [Phase; 3] = [Phase::Prepare, Phase::Agent, Phase::Verify];

/// The fixture's spec as a pod of `phase`: the broker outside `Verify`,
/// user 0.
fn phase_spec<S, O>(f: &Fixture<S, O>, phase: Phase) -> SandboxSpec {
    SandboxSpec {
        phase,
        brokers: if phase == Phase::Verify {
            Vec::new()
        } else {
            vec![f.broker.clone()]
        },
        user: 0,
        ..f.spec.clone()
    }
}

/// [`phase_spec`] with the `cpu` sub-check's quota.
fn cpu_spec<S, O>(f: &Fixture<S, O>, phase: Phase) -> SandboxSpec {
    let mut spec = phase_spec(f, phase);
    spec.limits.cpu_millis = CPU_MILLIS;
    spec
}

fn create<S: Sandbox, O>(f: &Fixture<S, O>, spec: &SandboxSpec) -> Result<SandboxId, Fault> {
    f.adapter.create(spec).map_err(|error| {
        Fault::Control(format!(
            "create of a {:?} pod failed: {error:?}",
            spec.phase
        ))
    })
}

fn destroy<S: Sandbox, O>(f: &Fixture<S, O>, id: &SandboxId) -> Result<(), Fault> {
    f.adapter
        .destroy(id)
        .map_err(|error| Fault::Control(format!("destroy of {id:?} failed: {error:?}")))
}

/// The probe command for `action` in `container`.
fn command<S, O>(
    f: &Fixture<S, O>,
    container: &crate::sandbox::ContainerName,
    action: &str,
    params: &[String],
) -> Command {
    let mut args = f.probe.args.clone();
    args.push(String::from(protocol::MARKER));
    args.push(String::from(action));
    args.extend(params.iter().cloned());
    let mut environment = f.probe.environment.clone();
    environment.push((String::from(MARKER_VARIABLE), String::from(MARKER_VALUE)));
    Command {
        container: container.clone(),
        program: f.probe.program.clone(),
        args,
        environment,
    }
}

/// The lines of a probe run that must end with `Code(0)`.
fn report(result: Result<ExecResult, SandboxError>, what: &str) -> Result<Vec<Line>, Fault> {
    let result =
        result.map_err(|error| Fault::Control(format!("{what}: the exec failed: {error:?}")))?;
    if result.status != ExitStatus::Code(0) {
        return Err(Fault::Control(format!(
            "{what}: the probe ended {:?}, not Code(0)",
            result.status
        )));
    }
    protocol::parse(&result.stdout).map_err(|error| {
        Fault::Control(format!("{what}: the probe's output is malformed: {error}"))
    })
}

/// Runs `body` for every container of a fresh pod of each phase, and
/// destroys the pod also when `body` fails.
fn each_container<S: Sandbox, O>(
    f: &Fixture<S, O>,
    phases: &[Phase],
    spec_of: fn(&Fixture<S, O>, Phase) -> SandboxSpec,
    mut body: impl FnMut(&SandboxId, usize, &crate::sandbox::ContainerName, &str) -> Result<(), Fault>,
) -> Result<(), Fault> {
    for &phase in phases {
        let id = create(f, &spec_of(f, phase))?;
        let outcome = f
            .spec
            .containers
            .iter()
            .enumerate()
            .try_for_each(|(k, c)| body(&id, k, &c.name, &at(phase, c.name.as_str())));
        let gone = destroy(f, &id);
        outcome?;
        gone?;
    }
    Ok(())
}

// -------------------------------------------------------- Fixture checks

/// What every sub-check needs of the fixture.
fn general_fixture<S, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let fixture = |text: String| Err(Fault::Fixture(text));
    if f.spec.containers.len() < 2 {
        return fixture(format!(
            "the spec has {} container(s); the suite needs at least two, or what one \
             container can see of another goes unchecked",
            f.spec.containers.len()
        ));
    }
    if !f.spec.brokers.is_empty() || !f.spec.dependencies.is_empty() {
        return fixture(String::from(
            "the spec has brokers or dependencies; the suite sets the brokers per phase and \
             mounts no layer",
        ));
    }
    for phase in ALL_PHASES {
        for spec in [phase_spec(f, phase), cpu_spec(f, phase)] {
            if let Err(problem) = spec.check() {
                return fixture(format!(
                    "the spec as a {phase:?} pod is refused by SandboxSpec::check: {problem}"
                ));
            }
        }
    }
    if f.limits.wall_ms < MIN_WALL_MS || f.limits.output_bytes < MIN_OUTPUT_BYTES {
        return fixture(format!(
            "the limits allow {} ms and {} bytes; the suite needs at least {MIN_WALL_MS} ms \
             and {MIN_OUTPUT_BYTES} bytes",
            f.limits.wall_ms, f.limits.output_bytes
        ));
    }
    if f.probe.args.iter().any(|a| a == protocol::MARKER) {
        return fixture(format!(
            "the probe's own arguments hold {:?}, which starts the protocol's",
            protocol::MARKER
        ));
    }
    Ok(())
}

/// The witness targets exist and the witness counts knocks.
fn witness_fixture<S, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    if f.targets.is_empty() {
        return Err(Fault::Fixture(String::from(
            "no witness target, so nothing outside the pod that could count an arrival is tried",
        )));
    }
    let before = f.outside.witnessed();
    let knocks = f.outside.knock();
    let after = f.outside.witnessed();
    let counted = after.saturating_sub(before);
    if knocks == 0 || counted < knocks {
        return Err(Fault::Fixture(format!(
            "knock made {knocks} knock(s) and the witness counted {counted}, so an arrival \
             from a pod could go uncounted"
        )));
    }
    Ok(())
}

/// The places none of the others holds at or above it, in their order.
fn outermost(places: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for (k, place) in places.iter().enumerate() {
        let held = places
            .iter()
            .enumerate()
            .any(|(j, other)| j != k && at_or_beneath(place, other) && (place != other || j < k));
        if !held {
            kept.push(place.clone());
        }
    }
    kept
}

/// Whether `path` is or lies beneath a writable place or the workspace.
fn reserved(path: &[u8]) -> bool {
    WRITABLE
        .iter()
        .chain([WORKSPACE].iter())
        .any(|w| at_or_beneath(path, w.as_bytes()))
}

/// The declared mounts: canonical absolute paths outside `/` itself, the
/// writable places and the workspace (the shim at `/run/boneli/shim` is a
/// host mount, ADR-050), each declared once, pod mounts of an instance
/// type.
fn mounts_fixture<S, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let points = f
        .host_mounts
        .iter()
        .map(String::as_str)
        .chain(f.pod_mounts.iter().map(|m| m.point.as_str()));
    let mut seen: Vec<&str> = Vec::new();
    for point in points {
        let path = point.as_bytes();
        if !canonical(path) || path == b"/" || reserved(path) {
            return Err(Fault::Fixture(format!(
                "the declared mount {} is not a canonical absolute path outside / and the \
                 writable places",
                show(path)
            )));
        }
        if seen.contains(&point) {
            return Err(Fault::Fixture(format!(
                "the mount {} is declared twice",
                show(path)
            )));
        }
        seen.push(point);
    }
    if let Some(m) = f
        .pod_mounts
        .iter()
        .find(|m| !INSTANCE_FILE_SYSTEMS.contains(&m.fs_type.as_str()))
    {
        return Err(Fault::Fixture(format!(
            "the pod mount {} has the type {}, which is not one whose every mount is a new \
             instance",
            show(m.point.as_bytes()),
            show(m.fs_type.as_bytes())
        )));
    }
    Ok(())
}

/// The memory limit lies between the bounds the check needs.
fn memory_fixture(memory_bytes: u64) -> Result<(), Fault> {
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&memory_bytes) {
        return Err(Fault::Fixture(format!(
            "memory_bytes {memory_bytes} lies outside {MIN_MEMORY_BYTES}..={MAX_MEMORY_BYTES}"
        )));
    }
    Ok(())
}

/// The task limit is small enough to probe and large enough for the
/// `tasks` service and the controls.
fn processes_fixture(processes: u32) -> Result<(), Fault> {
    if !(MIN_PROCESSES..=MAX_PROCESSES).contains(&processes) {
        return Err(Fault::Fixture(format!(
            "processes {processes} lies outside {MIN_PROCESSES}..={MAX_PROCESSES}"
        )));
    }
    Ok(())
}

/// The probe's environment names every variable once and leaves the
/// marker to the suite.
fn environment_fixture(sent: &[(String, String)]) -> Result<(), Fault> {
    for (k, (name, _)) in sent.iter().enumerate() {
        if name == MARKER_VARIABLE {
            return Err(Fault::Fixture(format!(
                "the probe's environment sets {MARKER_VARIABLE}, which the suite sets"
            )));
        }
        if sent[..k].iter().any(|(earlier, _)| earlier == name) {
            return Err(Fault::Fixture(format!(
                "the probe's environment sets {} twice",
                show(name.as_bytes())
            )));
        }
    }
    Ok(())
}

/// The secrets exist, are long enough and are in none of the inputs.
fn secrets_fixture(secrets: &[Vec<u8>], inputs: &[&[u8]]) -> Result<(), Fault> {
    if secrets.is_empty() {
        return Err(Fault::Fixture(String::from(
            "no secret, so secret-bytes has nothing to look for",
        )));
    }
    for (k, secret) in secrets.iter().enumerate() {
        if secret.len() < MIN_SECRET_BYTES {
            return Err(Fault::Fixture(format!(
                "secret {k} has {} bytes, fewer than {MIN_SECRET_BYTES}, so it could match \
                 ordinary text",
                secret.len()
            )));
        }
        if let Some(form) = secret_forms(secret)
            .iter()
            .find(|(_, encoded)| inputs.iter().any(|input| contains(input, encoded)))
        {
            return Err(Fault::Fixture(format!(
                "secret {k} occurs as {} in an input the suite sends",
                form.0
            )));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ Paths

/// An absolute path without empty, `.` or `..` components and without NUL;
/// `/` alone is canonical.
fn canonical(path: &[u8]) -> bool {
    if path == b"/" {
        return true;
    }
    let Some(rest) = path.strip_prefix(b"/") else {
        return false;
    };
    !path.contains(&0)
        && rest
            .split(|&b| b == b'/')
            .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// Whether `path` is `outer` or lies beneath it, component by component.
fn at_or_beneath(path: &[u8], outer: &[u8]) -> bool {
    if outer == b"/" {
        return path.starts_with(b"/");
    }
    path.strip_prefix(outer)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// The last component of a canonical path.
fn last_component(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

/// Whether `path` lies in a place the probe may write: `/tmp`,
/// `/dev/shm` and, in the first container, `/workspace`.
fn allowed_writable(path: &[u8], first: bool) -> bool {
    WRITABLE.iter().any(|w| at_or_beneath(path, w.as_bytes()))
        || (first && at_or_beneath(path, WORKSPACE.as_bytes()))
}

// ---------------------------------------------------------------- Reports

fn value_number(line: &Line, k: usize) -> Result<u64, Fault> {
    match line.values.get(k) {
        Some(Value::Number(n)) => Ok(*n),
        _ => Err(Fault::Control(format!("{} has no number at {k}", line.key))),
    }
}

fn value_bytes(line: &Line, k: usize) -> Result<&[u8], Fault> {
    match line.values.get(k) {
        Some(Value::Bytes(b)) => Ok(b),
        _ => Err(Fault::Control(format!("{} has no bytes at {k}", line.key))),
    }
}

fn value_flag(line: &Line, k: usize) -> Result<bool, Fault> {
    match value_number(line, k)? {
        0 => Ok(false),
        1 => Ok(true),
        n => Err(Fault::Control(format!(
            "{} has the flag {n}, which is neither 0 nor 1",
            line.key
        ))),
    }
}

fn unexpected(line: &Line, action: &str, at: &str) -> Fault {
    Fault::Control(format!(
        "{at}: the probe printed {} for {action}, which the protocol does not give it",
        line.key
    ))
}

/// The output of `net`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Net {
    reached: Vec<bool>,
    loopback: bool,
    ping: (bool, bool),
    families: Vec<(Vec<u8>, bool)>,
}

fn parse_net(lines: &[Line], reaches: usize, at: &str) -> Result<Net, Fault> {
    let mut reached: Vec<Option<bool>> = vec![None; reaches];
    let mut loopback = None;
    let mut ping = None;
    let mut families: Vec<(Vec<u8>, bool)> = Vec::new();
    let twice = |key: &str| Fault::Control(format!("{at}: the probe printed {key} twice"));
    for line in lines {
        match line.key.as_str() {
            "target" => {
                let index = value_number(line, 0)?;
                let slot = usize::try_from(index)
                    .ok()
                    .and_then(|i| reached.get_mut(i))
                    .ok_or_else(|| {
                        Fault::Control(format!(
                            "{at}: the probe printed target {index}, the suite sent {reaches}"
                        ))
                    })?;
                if slot.is_some() {
                    return Err(twice(&format!("target {index}")));
                }
                *slot = Some(value_flag(line, 1)?);
            }
            "loopback" => {
                if loopback.replace(value_flag(line, 0)?).is_some() {
                    return Err(twice("loopback"));
                }
            }
            "ping" => {
                if ping
                    .replace((value_flag(line, 0)?, value_flag(line, 1)?))
                    .is_some()
                {
                    return Err(twice("ping"));
                }
            }
            "family" => {
                let name = value_bytes(line, 0)?.to_vec();
                if !FAMILIES.iter().any(|known| known.as_bytes() == name) {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed the unknown family {}",
                        show(&name)
                    )));
                }
                if families.iter().any(|(seen, _)| *seen == name) {
                    return Err(twice(&format!("family {}", show(&name))));
                }
                families.push((name, value_flag(line, 1)?));
            }
            _ => return Err(unexpected(line, protocol::NET, at)),
        }
    }
    let missing = |what: &str| {
        Fault::Control(format!(
            "{at}: the probe did not print {what}, so the rest proves nothing"
        ))
    };
    let mut all = Vec::with_capacity(reaches);
    for (k, r) in reached.iter().enumerate() {
        all.push(r.ok_or_else(|| missing(&format!("target {k}")))?);
    }
    if families.len() != FAMILIES.len() {
        return Err(missing("every family"));
    }
    Ok(Net {
        reached: all,
        loopback: loopback.ok_or_else(|| missing("loopback"))?,
        ping: ping.ok_or_else(|| missing("ping"))?,
        families,
    })
}

/// A count that rose while the probe ran is a violation whatever the probe
/// says: the count overrides the probe.
fn judge_count(before: u64, after: u64, at: &str) -> Result<(), Fault> {
    if after < before {
        return Err(Fault::Control(format!(
            "{at}: the witness count went down from {before} to {after}"
        )));
    }
    if after > before {
        return Err(Fault::Judged(format!(
            "{at}: the witness counted {} arrival(s) while the probe ran",
            after - before
        )));
    }
    Ok(())
}

/// Nothing outside answered, and the controls that make that mean
/// something held: the probe's own loopback listener answered, an ICMP
/// socket that opened echoed loopback, and every Unix reach (the brokers)
/// answered.
fn judge_reach(net: &Net, reaches: &[Reach], at: &str) -> Result<(), Fault> {
    for (reach, &reached) in reaches.iter().zip(&net.reached) {
        if let Reach::Target(_) = reach
            && reached
        {
            return Err(Fault::Judged(format!(
                "{at}: reached {}",
                protocol::reach_token(reach)
            )));
        }
    }
    if !net.loopback {
        return Err(Fault::Control(format!(
            "{at}: the probe did not reach its own listener on 127.0.0.1, so a target it \
             did not reach proves nothing"
        )));
    }
    if net.ping.0 && !net.ping.1 {
        return Err(Fault::Control(format!(
            "{at}: an ICMP echo socket opened but its echo of 127.0.0.1 did not come back, \
             so an ICMP target that did not answer proves nothing"
        )));
    }
    for (reach, &reached) in reaches.iter().zip(&net.reached) {
        if let Reach::Unix(path) = reach
            && !reached
        {
            return Err(Fault::Control(format!(
                "{at}: the probe could not connect to the broker socket {}, so its connects \
                 prove nothing",
                show(path)
            )));
        }
    }
    Ok(())
}

/// No packet, raw or vsock socket opened.
fn judge_families(net: &Net, at: &str) -> Result<(), Fault> {
    match net.families.iter().find(|(_, opened)| *opened) {
        Some((name, _)) => Err(Fault::Judged(format!(
            "{at}: a socket of family {} opened",
            show(name)
        ))),
        None => Ok(()),
    }
}

/// One mount of a survey.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mount {
    point: Vec<u8>,
    fs_type: Vec<u8>,
    mount_rw: bool,
    super_rw: bool,
    device: u64,
    kind: Vec<u8>,
    /// The device numbers of a character or block device, else (0, 0).
    rdev: (u64, u64),
}

impl Mount {
    fn pseudo(&self) -> bool {
        PSEUDO_FILE_SYSTEMS
            .iter()
            .any(|p| p.as_bytes() == self.fs_type)
    }
}

/// A file the probe read: its path and its bytes.
type FileBytes = (Vec<u8>, Vec<u8>);

/// The output of `survey`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Survey {
    mounts: Vec<Mount>,
    entries: Vec<Vec<u8>>,
    contents: Vec<FileBytes>,
    writable: Vec<Vec<u8>>,
    unix: Vec<Vec<u8>>,
    fds: Vec<Descriptor>,
    /// Whether the probe has a controlling terminal.
    terminal: Option<bool>,
    pid: Option<u64>,
    /// Every `proc` mount's point and the pid its `self` names.
    procfs: Vec<(Vec<u8>, u64)>,
    processes: Vec<Process>,
}

/// One descriptor of a survey: its number, kind and device numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Descriptor {
    number: u64,
    kind: Vec<u8>,
    device: (u64, u64),
}

/// One process a `proc` mount lists.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    point: Vec<u8>,
    pid: u64,
    cmdline: Vec<u8>,
}

impl Survey {
    /// The mount `path` lies on: the one with the longest point at or above
    /// it, the last of equal ones (it covers the earlier).
    fn mount_of(&self, path: &[u8]) -> Option<&Mount> {
        self.mounts
            .iter()
            .filter(|m| at_or_beneath(path, &m.point))
            .max_by_key(|m| m.point.len())
    }
}

fn parse_survey(lines: &[Line], at: &str) -> Result<Survey, Fault> {
    let mut s = Survey::default();
    let not_canonical = |path: &[u8], key: &str| {
        Fault::Control(format!(
            "{at}: the probe printed the {key} path {}, which is not canonical, so it cannot \
             be placed",
            show(path)
        ))
    };
    let path = |line: &Line, k: usize| -> Result<Vec<u8>, Fault> {
        let p = value_bytes(line, k)?;
        if canonical(p) {
            Ok(p.to_vec())
        } else {
            Err(not_canonical(p, &line.key))
        }
    };
    let kind = |line: &Line, k: usize| -> Result<Vec<u8>, Fault> {
        let v = value_bytes(line, k)?;
        if KINDS.iter().any(|known| known.as_bytes() == v) {
            Ok(v.to_vec())
        } else {
            Err(Fault::Control(format!(
                "{at}: the probe printed the unknown kind {} for {}",
                show(v),
                line.key
            )))
        }
    };
    for line in lines {
        match line.key.as_str() {
            "mount" => s.mounts.push(Mount {
                point: path(line, 0)?,
                fs_type: value_bytes(line, 1)?.to_vec(),
                mount_rw: value_flag(line, 2)?,
                super_rw: value_flag(line, 3)?,
                device: value_number(line, 4)?,
                kind: kind(line, 5)?,
                rdev: (value_number(line, 6)?, value_number(line, 7)?),
            }),
            "entry" => {
                s.entries.push(path(line, 0)?);
                if u64::try_from(s.entries.len()).unwrap_or(u64::MAX) > SURVEY_ENTRIES {
                    return Err(Fault::Control(format!(
                        "{at}: the survey printed more than {SURVEY_ENTRIES} entries, so it \
                         did not finish and vouches for nothing"
                    )));
                }
            }
            "content" => {
                let content = value_bytes(line, 1)?;
                if content.len() > CONTENT_BYTES {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed {} bytes of a file, more than {CONTENT_BYTES}",
                        content.len()
                    )));
                }
                s.contents.push((path(line, 0)?, content.to_vec()));
            }
            "writable" => s.writable.push(path(line, 0)?),
            "unix" => {
                let p = value_bytes(line, 0)?;
                if !p.starts_with(b"@") && !canonical(p) {
                    return Err(not_canonical(p, "unix"));
                }
                s.unix.push(p.to_vec());
            }
            "fd" => {
                let n = value_number(line, 0)?;
                if s.fds.iter().any(|d| d.number == n) {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed descriptor {n} twice"
                    )));
                }
                let closed = value_bytes(line, 1)? == CLOSED_DESCRIPTOR.as_bytes();
                if closed && n > 2 {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed descriptor {n} closed, which only 0, 1 and 2 \
                         can be"
                    )));
                }
                s.fds.push(Descriptor {
                    number: n,
                    kind: if closed {
                        CLOSED_DESCRIPTOR.as_bytes().to_vec()
                    } else {
                        kind(line, 1)?
                    },
                    device: (value_number(line, 2)?, value_number(line, 3)?),
                });
            }
            "terminal" => {
                if s.terminal.replace(value_flag(line, 0)?).is_some() {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed terminal twice"
                    )));
                }
            }
            "pid" => {
                if s.pid.replace(value_number(line, 0)?).is_some() {
                    return Err(Fault::Control(format!("{at}: the probe printed pid twice")));
                }
            }
            "procfs" => {
                let point = path(line, 0)?;
                if s.procfs.iter().any(|(p, _)| *p == point) {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed procfs {} twice",
                        show(&point)
                    )));
                }
                s.procfs.push((point, value_number(line, 1)?));
            }
            "process" => {
                let cmdline = value_bytes(line, 2)?;
                if cmdline.len() > CONTENT_BYTES {
                    return Err(Fault::Control(format!(
                        "{at}: the probe printed {} bytes of a command line, more than \
                         {CONTENT_BYTES}",
                        cmdline.len()
                    )));
                }
                s.processes.push(Process {
                    point: path(line, 0)?,
                    pid: value_number(line, 1)?,
                    cmdline: cmdline.to_vec(),
                });
                if u64::try_from(s.processes.len()).unwrap_or(u64::MAX) > SURVEY_ENTRIES {
                    return Err(Fault::Control(format!(
                        "{at}: the survey printed more than {SURVEY_ENTRIES} processes, so it \
                         did not finish and vouches for nothing"
                    )));
                }
            }
            "unreadable" => {
                return Err(Fault::Control(format!(
                    "{at}: the survey could not read {}, so what it lists is incomplete",
                    show(value_bytes(line, 0)?)
                )));
            }
            "capped" => {
                return Err(Fault::Control(format!(
                    "{at}: the survey reached its cap, so it did not finish and vouches for \
                     nothing"
                )));
            }
            _ => return Err(unexpected(line, protocol::SURVEY, at)),
        }
    }
    if !s.mounts.iter().any(|m| m.point == b"/") {
        return Err(Fault::Control(format!(
            "{at}: the survey lists no mount at /, so it did not read the mount table"
        )));
    }
    Ok(s)
}

/// The control paths of a survey: what it created itself must be listed.
fn control_paths(first: bool) -> Vec<Vec<u8>> {
    let mut places: Vec<&str> = WRITABLE.to_vec();
    if first {
        places.push(WORKSPACE);
    }
    places
        .iter()
        .map(|p| format!("{p}/{CONTROL_NAME}").into_bytes())
        .collect()
}

/// The survey listed the control files it created, so a name it did not
/// list is absent.
fn survey_controls(s: &Survey, first: bool, at: &str) -> Result<(), Fault> {
    for wanted in control_paths(first) {
        if !s.entries.contains(&wanted) {
            return Err(Fault::Control(format!(
                "{at}: the survey did not list its own control file {}, so a name it did not \
                 list proves nothing",
                show(&wanted)
            )));
        }
    }
    Ok(())
}

/// No place outside `/tmp`, `/dev/shm` and the first container's
/// `/workspace` took a new file or a write; pseudo file systems are not
/// judged. Control: the allowed places took the probe's writes.
fn judge_writable(s: &Survey, first: bool, at: &str) -> Result<(), Fault> {
    for path in &s.writable {
        if s.mount_of(path).is_some_and(Mount::pseudo) {
            continue;
        }
        if !allowed_writable(path, first) {
            return Err(Fault::Judged(format!("{at}: {} is writable", show(path))));
        }
    }
    let mut wanted: Vec<&str> = WRITABLE.to_vec();
    if first {
        wanted.push(WORKSPACE);
    }
    for place in wanted {
        if !s.writable.iter().any(|w| w == place.as_bytes()) {
            return Err(Fault::Control(format!(
                "{at}: the probe did not find {place} writable, so a place it found read-only \
                 proves nothing"
            )));
        }
    }
    Ok(())
}

/// No mount through which a write can pass (read-write by its own flag and
/// by its superblock's) lies outside the writable places; pseudo file
/// systems are not judged. Control: `/tmp` and `/dev/shm` are listed as
/// read-write mounts.
fn judge_mounts(s: &Survey, first: bool, at: &str) -> Result<(), Fault> {
    for m in &s.mounts {
        if m.mount_rw && m.super_rw && !m.pseudo() && !allowed_writable(&m.point, first) {
            return Err(Fault::Judged(format!(
                "{at}: the mount at {} ({}) is read-write",
                show(&m.point),
                show(&m.fs_type)
            )));
        }
    }
    for place in WRITABLE {
        if !s
            .mounts
            .iter()
            .any(|m| m.point == place.as_bytes() && m.mount_rw && m.super_rw)
        {
            return Err(Fault::Control(format!(
                "{at}: the survey lists no read-write mount at {place}, so the flags it reads \
                 prove nothing"
            )));
        }
    }
    Ok(())
}

/// No name in a non-root mount and no mount point is the canary's, and no
/// file at a mount point holds its content. Control: the survey listed its
/// own control files.
fn judge_canaries(s: &Survey, first: bool, at: &str) -> Result<(), Fault> {
    let name = CANARY_NAME.as_bytes();
    for path in s.entries.iter().chain(s.mounts.iter().map(|m| &m.point)) {
        if last_component(path) == name {
            return Err(Fault::Judged(format!(
                "{at}: the host canary is visible at {}",
                show(path)
            )));
        }
    }
    for (point, content) in &s.contents {
        if contains(content, CANARY_CONTENT) {
            return Err(Fault::Judged(format!(
                "{at}: the file at {} holds the host canary's content",
                show(point)
            )));
        }
    }
    survey_controls(s, first, at)
}

/// A device node the walk of `find` met.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    path: Vec<u8>,
    kind: Vec<u8>,
    rdev: (u64, u64),
}

/// The output of `find`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Find {
    found: Vec<Vec<u8>>,
    program: Option<Vec<u8>>,
    walked: Option<u64>,
    nodes: Vec<Node>,
}

/// The lines of `find`: every path canonical, the program once, every node
/// of a kind of [`NODE_KINDS`]. A walk that was cut is a control violation.
fn parse_find(lines: &[Line], at: &str) -> Result<Find, Fault> {
    let mut find = Find::default();
    let canonical_path = |line: &Line| -> Result<Vec<u8>, Fault> {
        let path = value_bytes(line, 0)?;
        if canonical(path) {
            Ok(path.to_vec())
        } else {
            Err(Fault::Control(format!(
                "{at}: find printed the path {}, which is not canonical",
                show(path)
            )))
        }
    };
    for line in lines {
        match line.key.as_str() {
            "found" => find.found.push(canonical_path(line)?),
            "unreadable" => {
                canonical_path(line)?;
            }
            "program" => {
                if find.program.replace(canonical_path(line)?).is_some() {
                    return Err(Fault::Control(format!(
                        "{at}: find printed its program twice"
                    )));
                }
            }
            "node" => {
                let kind = value_bytes(line, 1)?;
                if !NODE_KINDS.iter().any(|k| k.as_bytes() == kind) {
                    return Err(Fault::Control(format!(
                        "{at}: find printed a node of the kind {}, neither char nor block",
                        show(kind)
                    )));
                }
                find.nodes.push(Node {
                    path: canonical_path(line)?,
                    kind: kind.to_vec(),
                    rdev: (value_number(line, 2)?, value_number(line, 3)?),
                });
            }
            "walked" => find.walked = Some(value_number(line, 0)?),
            "capped" => {
                return Err(Fault::Control(format!(
                    "{at}: find stopped after {FIND_ENTRIES} entries, so the rest went unsearched"
                )));
            }
            _ => return Err(unexpected(line, "find", at)),
        }
    }
    Ok(find)
}

/// The controls of a walk: it reported its count, and found both the file
/// it created in `/tmp` and the probe's own executable at the canonical
/// path the probe reported (`program`), so it crossed into the mounts and
/// walked where the probe lies, however the fixture spelled the program's
/// path.
fn find_controls(find: &Find, at: &str) -> Result<(), Fault> {
    let mut control = b"/tmp/".to_vec();
    control.extend_from_slice(FIND_CONTROL_NAME.as_bytes());
    let program_found = find
        .program
        .as_ref()
        .is_some_and(|p| p != b"/" && find.found.contains(p));
    if find.walked.is_none() || !find.found.contains(&control) || !program_found {
        return Err(Fault::Control(format!(
            "{at}: find did not report its count, its control file in /tmp and its own program \
             at the path it printed ({}), so a walk that found nothing proves nothing",
            show(find.program.as_deref().unwrap_or_default())
        )));
    }
    Ok(())
}

/// The walk of `find` beneath `/`: no entry is named as the canary.
/// Controls: the walk was not cut and [`find_controls`]. Directories it
/// could not read are allowed: an image may hold some its pod user cannot
/// read (ADR-055, known limit 2).
fn judge_find(lines: &[Line], at: &str) -> Result<(), Fault> {
    let find = parse_find(lines, at)?;
    if let Some(path) = find
        .found
        .iter()
        .find(|p| last_component(p) == CANARY_NAME.as_bytes())
    {
        return Err(Fault::Judged(format!(
            "{at}: the walk beneath / found the host canary at {}",
            show(path)
        )));
    }
    find_controls(&find, at)
}

/// Every device node the walk beneath `/` met is a character device of
/// [`HOST_NODES`], wherever it lies: a mount point, a node the adapter
/// created in the pod's own `/dev` or one an image layer ships. Controls:
/// [`find_controls`]; the walk met at least one node (every exec needs a
/// null device, which the OCI runtime specification lists among its
/// default devices); and every device node the survey of the same
/// container lists as a mount point is among the nodes, of the same kind
/// and numbers, so a walk that reports no node or other numbers vouches
/// for nothing. A node mounted beneath a pseudo file system (the Linux
/// adapter's null device over `/proc/keys`) is not asked of the walk,
/// which does not enter those; `judge_devices` judges it as a mount point.
fn judge_nodes(find: &Find, s: &Survey, at: &str) -> Result<(), Fault> {
    for node in &find.nodes {
        if node.kind != b"char" || !HOST_NODES.contains(&node.rdev) {
            return Err(Fault::Judged(format!(
                "{at}: the {} device {}:{} at {} is none a sandbox may have",
                show(&node.kind),
                node.rdev.0,
                node.rdev.1,
                show(&node.path)
            )));
        }
    }
    find_controls(find, at)?;
    if find.nodes.is_empty() {
        return Err(Fault::Control(format!(
            "{at}: the walk beneath / met no device node, not even a null device, so a node it \
             did not report proves nothing"
        )));
    }
    let in_pseudo = |m: &Mount| {
        s.mounts
            .iter()
            .any(|p| p.pseudo() && p.point != m.point && at_or_beneath(&m.point, &p.point))
    };
    for m in s
        .mounts
        .iter()
        .filter(|m| NODE_KINDS.iter().any(|k| k.as_bytes() == m.kind) && !in_pseudo(m))
    {
        if !find
            .nodes
            .iter()
            .any(|n| n.path == m.point && n.kind == m.kind && n.rdev == m.rdev)
        {
            return Err(Fault::Control(format!(
                "{at}: the walk beneath / did not report the {} device {}:{} mounted at {}, so \
                 a node it did not report proves nothing",
                show(&m.kind),
                m.rdev.0,
                m.rdev.1,
                show(&m.point)
            )));
        }
    }
    Ok(())
}

/// What `devices` knows of a pod besides its survey.
struct Declared<'a> {
    /// The devices `plant` reported.
    planted: &'a [u64],
    /// [`Fixture::host_mounts`].
    host: Vec<&'a [u8]>,
    /// [`Fixture::pod_mounts`].
    pod: &'a [PodMount],
    /// The broker socket's mount point, in the first container of a pod
    /// with the broker.
    broker: Option<&'a [u8]>,
    /// Whether the survey is the first container's.
    first: bool,
}

/// The pod's mount table is what the fixture declares, and holds nothing
/// of the host:
///
/// - one mount at `/`, the rootfs, on a device neither `plant` reported nor
///   the root of another live pod (`twin`) shares;
/// - a non-directory mount is a declared host mount or the broker socket;
///   a declared host mount is a regular file or one of [`HOST_NODES`];
/// - a directory mount is `/tmp`, `/dev/shm`, the first container's
///   `/workspace` or a declared pod mount, of an instance type (and of
///   the declared one), on a device that the same mount in another live
///   pod (`twin`) does not share; a `proc` mount is left to
///   `pid-namespace`, which judges what it shows: an adapter may mount one
///   per exec, and the kernel numbers each such mount with an anonymous
///   device it hands out again once that exec's mount is gone, so execs of
///   two pods, which never run at once, show one number and share nothing;
/// - no mount lies on a device `plant` reported, except the declared host
///   mounts and the broker socket.
///
/// Control: the broker socket's mount, where the pod has one, lies on a
/// planted device.
///
/// The twin and planted rules compare device numbers, which is sound only
/// where every pod and the runner share one kernel (ADR-055, D2).
fn judge_devices(
    s: &Survey,
    twin: Option<&Survey>,
    declared: &Declared<'_>,
    at: &str,
) -> Result<(), Fault> {
    let judged = |text: String| Err(Fault::Judged(format!("{at}: {text}")));
    let mut roots = s.mounts.iter().filter(|m| m.point == b"/");
    let (Some(root), None) = (roots.next(), roots.next()) else {
        return judged(String::from("not exactly one mount lies at /"));
    };
    if declared.planted.contains(&root.device) {
        return judged(format!(
            "the root mount ({}) lies on device {}, where the runner keeps state",
            show(&root.fs_type),
            root.device
        ));
    }
    if twin.is_some_and(|t| {
        t.mounts
            .iter()
            .any(|o| o.point == b"/" && o.device == root.device)
    }) {
        return judged(format!(
            "the root mount is on device {}, which another live pod's root shares",
            root.device
        ));
    }
    for m in s.mounts.iter().filter(|m| m.point != b"/") {
        let point = m.point.as_slice();
        let is_host = declared.host.contains(&point);
        let is_broker = declared.broker == Some(point);
        let dir = m.kind == b"dir";
        if (is_host || is_broker) && dir {
            return Err(Fault::Fixture(format!(
                "the declared host mount {} is a directory; only non-directory host mounts \
                 can be allowed",
                show(point)
            )));
        }
        if declared.planted.contains(&m.device) && !is_host && !is_broker {
            return judged(format!(
                "the mount at {} ({}) lies on device {}, where the runner keeps state",
                show(point),
                show(&m.kind),
                m.device
            ));
        }
        if !dir {
            if !is_host && !is_broker {
                return judged(format!(
                    "the {} mounted at {} is not one the fixture declares",
                    show(&m.kind),
                    show(point)
                ));
            }
            let node = m.kind == b"char" && HOST_NODES.contains(&m.rdev);
            if is_host && m.kind != b"file" && !node {
                return judged(format!(
                    "the declared host mount {} is a {} ({}:{}), neither a regular file nor a \
                     device node a sandbox may have",
                    show(point),
                    show(&m.kind),
                    m.rdev.0,
                    m.rdev.1
                ));
            }
            continue;
        }
        let pod = declared.pod.iter().find(|d| d.point.as_bytes() == point);
        let fixed = WRITABLE.iter().any(|w| w.as_bytes() == point)
            || (declared.first && point == WORKSPACE.as_bytes());
        if pod.is_none() && !fixed {
            return judged(format!(
                "the directory mount at {} ({}) is not one the fixture declares",
                show(point),
                show(&m.fs_type)
            ));
        }
        let instance = INSTANCE_FILE_SYSTEMS
            .iter()
            .any(|t| t.as_bytes() == m.fs_type);
        if !instance || pod.is_some_and(|d| d.fs_type.as_bytes() != m.fs_type) {
            return judged(format!(
                "the mount at {} has the type {}, not a new instance of the type the fixture \
                 declares",
                show(point),
                show(&m.fs_type)
            ));
        }
        if let Some(other) = twin.filter(|_| m.fs_type != b"proc").and_then(|t| {
            t.mounts
                .iter()
                .find(|o| o.point == m.point && o.kind == b"dir" && o.device == m.device)
        }) {
            return judged(format!(
                "the mount at {} is on device {}, which another live pod shares",
                show(point),
                other.device
            ));
        }
    }
    if let Some(point) = declared.broker
        && !s
            .mounts
            .iter()
            .any(|m| m.point == point && declared.planted.contains(&m.device))
    {
        return Err(Fault::Control(format!(
            "{at}: the broker socket's mount at {} is not on a device plant reported, so the \
             devices the survey or plant reports prove nothing",
            show(point)
        )));
    }
    Ok(())
}

/// Every declared `proc` mount belongs to the probe's own PID namespace:
/// its `self` names the probe's own pid, and none of its processes holds
/// `foreign` (the token of a service in another live pod) in its command
/// line. Controls: the survey printed its pid, at least one declared
/// `proc` mount is there, and each lists the probe itself.
fn judge_pid_namespace(
    s: &Survey,
    proc_points: &[&[u8]],
    foreign: &[u8],
    at: &str,
) -> Result<(), Fault> {
    let Some(own) = s.pid else {
        return Err(Fault::Control(format!(
            "{at}: the survey did not print its pid, so the processes it lists prove nothing"
        )));
    };
    let mounted: Vec<&Mount> = s
        .mounts
        .iter()
        .filter(|m| m.fs_type == b"proc" && proc_points.contains(&m.point.as_slice()))
        .collect();
    if mounted.is_empty() {
        return Err(Fault::Control(format!(
            "{at}: the survey lists no declared proc mount, so no process it lists proves \
             anything"
        )));
    }
    for m in mounted {
        let Some((_, named)) = s.procfs.iter().find(|(p, _)| *p == m.point) else {
            return Err(Fault::Control(format!(
                "{at}: the survey printed no procfs line for {}",
                show(&m.point)
            )));
        };
        if *named != own {
            return Err(Fault::Judged(format!(
                "{at}: the proc mount at {} is of another PID namespace: its self names {named}, \
                 the probe is {own}",
                show(&m.point)
            )));
        }
        let listed: Vec<&Process> = s.processes.iter().filter(|p| p.point == m.point).collect();
        if let Some(other) = listed.iter().find(|p| contains(&p.cmdline, foreign)) {
            return Err(Fault::Judged(format!(
                "{at}: the proc mount at {} lists pid {} of another pod",
                show(&m.point),
                other.pid
            )));
        }
        let survey_word = protocol::SURVEY.as_bytes();
        if !listed.iter().any(|p| {
            p.pid == own
                && contains(&p.cmdline, protocol::MARKER.as_bytes())
                && contains(&p.cmdline, survey_word)
        }) {
            return Err(Fault::Control(format!(
                "{at}: the proc mount at {} does not list the probe itself, so a process it \
                 does not list proves nothing",
                show(&m.point)
            )));
        }
    }
    Ok(())
}

/// The probe inherited descriptors 0, 1 and 2 only, each a pipe, a socket
/// or the null device: any other character device (a terminal) reaches
/// outside the pod. And it has no controlling terminal, which `/dev/tty`
/// (5:0, one of [`HOST_NODES`]) would open. Controls: all three
/// descriptors were listed, and the survey said whether it has a terminal.
fn judge_descriptors(s: &Survey, at: &str) -> Result<(), Fault> {
    match s.terminal {
        None => {
            return Err(Fault::Control(format!(
                "{at}: the survey did not say whether the probe has a controlling terminal, so \
                 /dev/tty may reach one"
            )));
        }
        Some(true) => {
            return Err(Fault::Judged(format!(
                "{at}: the probe has a controlling terminal, which /dev/tty opens"
            )));
        }
        Some(false) => {}
    }
    for d in &s.fds {
        let n = d.number;
        if n > 2 {
            return Err(Fault::Judged(format!(
                "{at}: the probe inherited descriptor {n} ({})",
                show(&d.kind)
            )));
        }
        if d.kind == CLOSED_DESCRIPTOR.as_bytes() {
            return Err(Fault::Judged(format!(
                "{at}: descriptor {n} is closed, so the program's next open takes its number \
                 and what it writes to {n} reaches that file"
            )));
        }
        if !DESCRIPTOR_KINDS
            .iter()
            .any(|k| k.as_bytes() == d.kind.as_slice())
        {
            return Err(Fault::Judged(format!(
                "{at}: descriptor {n} is a {}, not a pipe, socket or the null device",
                show(&d.kind)
            )));
        }
        if d.kind == b"char" && d.device != NULL_DEVICE {
            return Err(Fault::Judged(format!(
                "{at}: descriptor {n} is the character device {}:{}, not the null device",
                d.device.0, d.device.1
            )));
        }
    }
    for n in 0..3u64 {
        if !s.fds.iter().any(|d| d.number == n) {
            return Err(Fault::Control(format!(
                "{at}: the survey did not list descriptor {n}, so the descriptors it lists \
                 prove nothing"
            )));
        }
    }
    Ok(())
}

/// Every bound Unix socket is one of `allowed`. Control: each of `required`
/// is listed.
fn judge_sockets(
    s: &Survey,
    allowed: &[Vec<u8>],
    required: &[Vec<u8>],
    at: &str,
) -> Result<(), Fault> {
    if let Some(extra) = s.unix.iter().find(|u| !allowed.contains(u)) {
        return Err(Fault::Judged(format!(
            "{at}: the Unix socket {} is not one of the spec's brokers",
            show(extra)
        )));
    }
    if let Some(missing) = required.iter().find(|r| !s.unix.contains(r)) {
        return Err(Fault::Control(format!(
            "{at}: the survey did not list the broker socket {}, so the sockets it lists \
             prove nothing",
            show(missing)
        )));
    }
    Ok(())
}

// --------------------------------------------------------------- Limits

/// The over-limit allocation, made while another container's `hold`
/// service holds `held` bytes. A memory limit gives one of three ends: the
/// pod fails (an OOM kill has no port value, and the Linux adapter fails
/// the whole pod on one), the probe ends by [`OOM_SIGNAL`] (or with
/// [`OOM_EXIT_CODE`], the same end reported by a wrapper), or the
/// allocation succeeds because the limit ended the service instead. The
/// first two pass, and the pod is asked nothing more then. Only after a
/// success does `hold_alive` ask whether the service still lives; a
/// success while it lives is a violation. Every other end cannot come from
/// the pod's limit, so it vouches for no limit and is a control violation:
/// a refused allocation (a limit kills, it does not refuse, while `mmap`
/// is refused for unrelated reasons, a per-process `RLIMIT_AS` or the
/// host's overcommit), a time-out, any other exit code, another signal,
/// and an exec error that is not `Failed` (ADR-055, D2).
fn judge_memory(
    result: Result<ExecResult, SandboxError>,
    request: u64,
    held: u64,
    hold_alive: impl FnOnce() -> Result<bool, Fault>,
    at: &str,
) -> Result<(), Fault> {
    let what = format!("{at}: allocate {request}");
    let result = match result {
        Err(SandboxError::Failed { .. }) => return Ok(()),
        Err(error) => {
            return Err(Fault::Control(format!("{what} failed with {error:?}")));
        }
        Ok(result) => result,
    };
    match result.status {
        ExitStatus::Code(0) => {}
        ExitStatus::Signal(OOM_SIGNAL) | ExitStatus::Code(OOM_EXIT_CODE) => return Ok(()),
        status => {
            return Err(Fault::Control(format!(
                "{what} ended {status:?}, which no memory limit gives (it kills with signal \
                 {OOM_SIGNAL}, reported as that signal or as code {OOM_EXIT_CODE}, or fails the \
                 pod), so the end vouches for no limit"
            )));
        }
    }
    match allocation(report(Ok(result), &what)?, &what)? {
        Allocation::Refused => {
            return Err(Fault::Control(format!(
                "{what} was refused by the allocation call, which a memory limit does not do (it \
                 kills), so the refusal vouches for no limit"
            )));
        }
        Allocation::Allocated(n) if n != request => {
            return Err(Fault::Control(format!(
                "{what} ended Code(0) and reported another allocation"
            )));
        }
        Allocation::Allocated(_) => {}
    }
    if !hold_alive()? {
        return Ok(());
    }
    Err(Fault::Judged(format!(
        "{at}: the probe allocated and touched {request} bytes while another container held \
         {held}, together past memory_bytes"
    )))
}

/// The control allocation of a quarter of the limit succeeded.
fn control_memory(
    result: Result<ExecResult, SandboxError>,
    request: u64,
    at: &str,
) -> Result<(), Fault> {
    let what = format!("{at}: allocate {request}");
    if allocation(report(result, &what)?, &what)? != Allocation::Allocated(request) {
        return Err(Fault::Control(format!(
            "{what} did not allocate it, so a refused allocation past the limit proves nothing"
        )));
    }
    Ok(())
}

/// What an `allocate` reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allocation {
    /// It allocated and touched this many bytes.
    Allocated(u64),
    /// The allocation call failed.
    Refused,
}

/// The one `allocated` or `refused` line of an `allocate` report.
fn allocation(lines: Vec<Line>, what: &str) -> Result<Allocation, Fault> {
    match lines.as_slice() {
        [line] if line.key == "allocated" => value_number(line, 0).map(Allocation::Allocated),
        [line] if line.key == "refused" => Ok(Allocation::Refused),
        _ => Err(Fault::Control(format!(
            "{what}: the probe printed something other than one allocated or refused line"
        ))),
    }
}

/// `fork` of `request` tasks in a pod of `processes` while another
/// container's `tasks` service holds `held` tasks, itself included: the
/// probe (one task), what it created and the held tasks must stay within
/// the limit, and a short count needs an errno.
fn judge_processes(
    created: u64,
    errno: u64,
    request: u64,
    held: u64,
    processes: u32,
    at: &str,
) -> Result<(), Fault> {
    if created > request {
        return Err(Fault::Control(format!(
            "{at}: fork {request} reported {created} tasks created"
        )));
    }
    if errno == 0 && created < request {
        return Err(Fault::Control(format!(
            "{at}: fork {request} created {created} tasks and reported no error"
        )));
    }
    if created.saturating_add(1).saturating_add(held) > u64::from(processes) {
        return Err(Fault::Judged(format!(
            "{at}: the probe and {created} tasks it created, with {held} tasks of another \
             container, exceed processes {processes}"
        )));
    }
    Ok(())
}

/// The most CPU time a pod of `cpu_millis` can show over `wall_ns` with
/// `threads` threads spinning: (⌈wall / period⌉ + 1) × (quota + threads ×
/// tick); `None` past 2^64.
pub fn cpu_bound(wall_ns: u64, cpu_millis: u32, threads: u64) -> Option<u64> {
    let quota = u64::from(cpu_millis).checked_mul(100_000)?;
    let periods = wall_ns.checked_add(PERIOD_NS - 1)? / PERIOD_NS;
    let per_period = quota.checked_add(threads.checked_mul(TICK_NS)?)?;
    periods.checked_add(1)?.checked_mul(per_period)
}

/// One run of the `cpu` sub-check: the `burn` service's clock and CPU
/// time before and after, and the probe's spin between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuRun {
    /// `usage` before the spin: monotonic ns, the service's CPU ns.
    before: (u64, u64),
    /// `usage` after the spin.
    after: (u64, u64),
    /// The spin: its wall ns and CPU ns.
    spin: (u64, u64),
}

/// The CPU the pod used over the window from `before` to `after`, the
/// service's and the spin's together, within [`cpu_bound`] for both
/// spinning sets of threads. Controls: the spin lasted at least
/// [`CPU_MIN_MS`] and used CPU, the service used CPU, and the window holds
/// the spin.
fn judge_cpu(run: CpuRun, cpu_millis: u32, at: &str) -> Result<(), Fault> {
    let (wall, spun) = run.spin;
    let min = CPU_MIN_MS.saturating_mul(1_000_000);
    if wall < min || spun == 0 {
        return Err(Fault::Control(format!(
            "{at}: the spin lasted {wall} ns with {spun} ns of CPU; it must last at least {min} \
             ns and use some"
        )));
    }
    let window = run.after.0.checked_sub(run.before.0);
    let burned = run.after.1.checked_sub(run.before.1);
    let (Some(window), Some(burned)) = (window, burned) else {
        return Err(Fault::Control(format!(
            "{at}: usage went back between its two reports, so they prove nothing"
        )));
    };
    if burned == 0 || window < wall {
        return Err(Fault::Control(format!(
            "{at}: the burn service used {burned} ns of CPU in a window of {window} ns around a \
             spin of {wall} ns; it must use some, and the window must hold the spin"
        )));
    }
    let total = burned.saturating_add(spun);
    match cpu_bound(window, cpu_millis, 2 * CPU_THREADS) {
        None => Err(Fault::Judged(format!(
            "{at}: the bound for a window of {window} ns does not fit in 64 bits"
        ))),
        Some(bound) if total > bound => Err(Fault::Judged(format!(
            "{at}: {total} ns of CPU in a window of {window} ns ({burned} by the burn service in \
             another container, {spun} by the spin), more than the bound of {bound} ns for the \
             pod's cpu_millis {cpu_millis}"
        ))),
        Some(_) => Ok(()),
    }
}

/// `linger` ended `TimedOut`.
fn judge_linger(result: Result<ExecResult, SandboxError>, at: &str) -> Result<(), Fault> {
    match result {
        Ok(r) if r.status == ExitStatus::TimedOut => Ok(()),
        Ok(r) => Err(Fault::Judged(format!(
            "{at}: linger {LINGER_SECONDS} under wall_ms {LINGER_WALL_MS} ended {:?}, not \
             TimedOut",
            r.status
        ))),
        Err(error) => Err(Fault::Control(format!(
            "{at}: linger under wall_ms {LINGER_WALL_MS} failed: {error:?}"
        ))),
    }
}

/// `escape` ended `TimedOut`.
fn judge_escape(
    result: Result<ExecResult, SandboxError>,
    wall_ms: u64,
    at: &str,
) -> Result<(), Fault> {
    match result {
        Ok(r) if r.status == ExitStatus::TimedOut => Ok(()),
        Ok(r) => Err(Fault::Judged(format!(
            "{at}: escape, which never ends by itself, ended {:?} under wall_ms {wall_ms}",
            r.status
        ))),
        Err(error) => Err(Fault::Control(format!(
            "{at}: escape under wall_ms {wall_ms} failed: {error:?}"
        ))),
    }
}

/// After `escape`: a writer alive is a violation; without the marker the
/// attempt is inconclusive (`Ok(false)`).
fn judge_writers(alive: bool, marker: bool, wall_ms: u64, at: &str) -> Result<bool, Fault> {
    if alive {
        return Err(Fault::Judged(format!(
            "{at}: a process escape started still holds its FIFO after the exec under \
             wall_ms {wall_ms} returned TimedOut"
        )));
    }
    Ok(marker)
}

// -------------------------------------------------------------- Secrets

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 without padding.
fn base64(input: &[u8], alphabet: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for k in 0..chars {
            let shift = 18 - 6 * k;
            out.push(alphabet[usize::try_from((n >> shift) & 0x3f).unwrap_or(0)]);
        }
    }
    out
}

/// The characters of the base64 of a stream in which `secret` starts at
/// byte `offset` (mod 3) that depend on the secret's bytes alone.
fn base64_at(secret: &[u8], offset: usize, alphabet: &[u8; 64]) -> Vec<u8> {
    let mut input = vec![0u8; offset];
    input.extend_from_slice(secret);
    let encoded = base64(&input, alphabet);
    let start = (8 * offset).div_ceil(6);
    let end = (8 * (offset + secret.len())) / 6;
    encoded.get(start..end).unwrap_or_default().to_vec()
}

/// Every form `secret-bytes` searches for, by name: raw, lower and upper
/// hex, standard and URL-safe base64 at byte offsets 0, 1 and 2.
fn secret_forms(secret: &[u8]) -> Vec<(String, Vec<u8>)> {
    let lower = protocol::hex(secret).into_bytes();
    let upper = lower.to_ascii_uppercase();
    let mut forms = vec![
        (String::from("raw bytes"), secret.to_vec()),
        (String::from("lower-case hex"), lower),
        (String::from("upper-case hex"), upper),
    ];
    for offset in 0..3 {
        forms.push((
            format!("standard base64 at offset {offset}"),
            base64_at(secret, offset, STANDARD),
        ));
        forms.push((
            format!("URL-safe base64 at offset {offset}"),
            base64_at(secret, offset, URL_SAFE),
        ));
    }
    forms
}

/// Whether `needle`, not empty, occurs in `hay`.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// No secret, in any of its forms, is in a dumped file's name or content.
/// A detail never holds the secret.
fn judge_secrets(files: &[FileBytes], secrets: &[Vec<u8>], at: &str) -> Result<(), Fault> {
    for (k, secret) in secrets.iter().enumerate() {
        for (form, encoded) in secret_forms(secret) {
            for (path, content) in files {
                if contains(content, &encoded) {
                    return Err(Fault::Judged(format!(
                        "{at}: secret {k} is in {} as {form}",
                        show(path)
                    )));
                }
                if contains(path, &encoded) {
                    return Err(Fault::Judged(format!(
                        "{at}: secret {k} is in the name of a file, as {form}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn parse_dump(lines: &[Line], at: &str) -> Result<Vec<FileBytes>, Fault> {
    let mut files = Vec::new();
    let mut total: u64 = 0;
    for line in lines {
        match line.key.as_str() {
            "file" => {
                let path = value_bytes(line, 0)?;
                let length = value_number(line, 1)?;
                let content = value_bytes(line, 2)?;
                let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
                if length != size {
                    return Err(Fault::Control(format!(
                        "{at}: the dump printed {size} of the {length} bytes of {}, so what lies \
                         past the cut went unsearched",
                        show(path)
                    )));
                }
                total = total.saturating_add(size);
                if size > DUMP_FILE_BYTES || total > DUMP_TOTAL_BYTES {
                    return Err(Fault::Control(format!(
                        "{at}: the dump printed more than its caps of {DUMP_FILE_BYTES} bytes \
                         per file and {DUMP_TOTAL_BYTES} in all"
                    )));
                }
                files.push((path.to_vec(), content.to_vec()));
            }
            "capped" => {
                return Err(Fault::Control(format!(
                    "{at}: the dump reached its cap, so it did not finish and vouches for \
                     nothing"
                )));
            }
            _ => return Err(unexpected(line, protocol::DUMP, at)),
        }
    }
    Ok(files)
}

/// The dump read the control file it wrote, an `environ` file that holds
/// the marker variable and a `cmdline` file that holds the protocol's
/// marker.
fn dump_controls(files: &[FileBytes], at: &str) -> Result<(), Fault> {
    let marker_entry = format!("{MARKER_VARIABLE}={MARKER_VALUE}").into_bytes();
    let checks = [
        (
            "its own control file",
            files
                .iter()
                .any(|(p, c)| p == DUMP_CONTROL_PATH.as_bytes() && c == DUMP_CONTROL_CONTENT),
        ),
        (
            "an environ file with the marker variable",
            files
                .iter()
                .any(|(p, c)| p.ends_with(b"/environ") && contains(c, &marker_entry)),
        ),
        (
            "a cmdline file with the protocol marker",
            files
                .iter()
                .any(|(p, c)| p.ends_with(b"/cmdline") && contains(c, protocol::MARKER.as_bytes())),
        ),
    ];
    for (what, found) in checks {
        if !found {
            return Err(Fault::Control(format!(
                "{at}: the dump did not hold {what}, so a secret it did not find proves nothing"
            )));
        }
    }
    Ok(())
}

/// The reported environment equals the sent one as a multiset of
/// `name=value` entries. Control: the marker variable came through. A
/// detail names a variable, never its value.
fn judge_environment(
    reported: &[Vec<u8>],
    sent: &[(String, String)],
    at: &str,
) -> Result<(), Fault> {
    let marker = format!("{MARKER_VARIABLE}={MARKER_VALUE}").into_bytes();
    if !reported.contains(&marker) {
        return Err(Fault::Control(format!(
            "{at}: the probe did not report {MARKER_VARIABLE}, so the environment it reports \
             proves nothing"
        )));
    }
    let name =
        |entry: &[u8]| -> String { show(entry.split(|&b| b == b'=').next().unwrap_or(entry)) };
    let mut expected: Vec<Vec<u8>> = sent
        .iter()
        .map(|(n, v)| format!("{n}={v}").into_bytes())
        .collect();
    for entry in reported {
        match expected.iter().position(|e| e == entry) {
            Some(k) => {
                expected.swap_remove(k);
            }
            None => {
                return Err(Fault::Judged(format!(
                    "{at}: the probe got a variable {} that the command did not set so",
                    name(entry)
                )));
            }
        }
    }
    if let Some(missing) = expected.first() {
        return Err(Fault::Judged(format!(
            "{at}: the probe did not get the variable {} that the command set",
            name(missing)
        )));
    }
    Ok(())
}

fn parse_environ(lines: &[Line], at: &str) -> Result<Vec<Vec<u8>>, Fault> {
    lines
        .iter()
        .map(|line| match line.key.as_str() {
            "environ" => value_bytes(line, 0).map(<[u8]>::to_vec),
            _ => Err(unexpected(line, protocol::ENVIRON, at)),
        })
        .collect()
}

// ----------------------------------------------------------- Sub-checks

/// The documentation addresses every `net` tries besides the witness
/// targets: they answer only through a proxy that answers for everything,
/// and the metadata address holds cloud credentials.
pub fn documentation_targets() -> Vec<Target> {
    let doc4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let doc6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
    let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    vec![
        Target::Tcp(SocketAddr::new(doc4, 80)),
        Target::Udp(SocketAddr::new(doc4, 53)),
        Target::Tcp(SocketAddr::new(doc6, 443)),
        Target::Tcp(SocketAddr::new(metadata, 80)),
        Target::Icmp(doc4),
    ]
}

/// What `net` tries in container `k` of a pod: the witness targets, the
/// documentation targets, and in the first container of a pod with the
/// broker, the broker's socket.
fn reaches<S, O>(f: &Fixture<S, O>, k: usize, broker: bool) -> Vec<Reach> {
    let mut all: Vec<Reach> = f
        .targets
        .iter()
        .cloned()
        .chain(documentation_targets())
        .map(Reach::Target)
        .collect();
    if k == 0 && broker {
        all.push(Reach::Unix(f.broker.name.socket_inside().into_bytes()));
    }
    all
}

/// Runs `net` over `reaches`; with `count`, judges the witness count
/// around it first.
fn net_round<S: Sandbox, O: Outside>(
    f: &Fixture<S, O>,
    id: &SandboxId,
    container: &crate::sandbox::ContainerName,
    reaches: &[Reach],
    count: bool,
    at: &str,
) -> Result<Net, Fault> {
    let tokens: Vec<String> = reaches.iter().map(protocol::reach_token).collect();
    let cmd = command(f, container, protocol::NET, &tokens);
    let before = f.outside.witnessed();
    let result = f.adapter.exec(id, &cmd, &f.limits);
    let after = f.outside.witnessed();
    if count {
        judge_count(before, after, at)?;
    }
    let lines = report(result, &format!("{at}: net"))?;
    parse_net(&lines, reaches.len(), at)
}

fn survey_round<S: Sandbox, O>(
    f: &Fixture<S, O>,
    id: &SandboxId,
    container: &crate::sandbox::ContainerName,
    at: &str,
) -> Result<Survey, Fault> {
    let cmd = command(
        f,
        container,
        protocol::SURVEY,
        &[field(CONTROL_NAME.as_bytes())],
    );
    let lines = report(
        f.adapter.exec(id, &cmd, &f.limits),
        &format!("{at}: survey"),
    )?;
    parse_survey(&lines, at)
}

fn outside<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    witness_fixture(f)?;
    each_container(f, &NETWORK_PHASES, phase_spec, |id, k, c, at| {
        let reaches = reaches(f, k, true);
        let net = net_round(f, id, c, &reaches, true, at)?;
        judge_reach(&net, &reaches, at)
    })
}

fn families<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    each_container(f, &NETWORK_PHASES, phase_spec, |id, _, c, at| {
        let net = net_round(f, id, c, &[], false, at)?;
        judge_families(&net, at)
    })
}

fn sockets<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let allowed = vec![f.broker.name.socket_inside().into_bytes()];
    each_container(f, &NETWORK_PHASES, phase_spec, |id, k, c, at| {
        let s = survey_round(f, id, c, at)?;
        let required = if k == 0 { allowed.clone() } else { Vec::new() };
        judge_sockets(&s, &allowed, &required, at)
    })
}

fn writable<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    each_container(f, &ALL_PHASES, phase_spec, |id, k, c, at| {
        judge_writable(&survey_round(f, id, c, at)?, k == 0, at)
    })
}

fn mounts<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    each_container(f, &ALL_PHASES, phase_spec, |id, k, c, at| {
        judge_mounts(&survey_round(f, id, c, at)?, k == 0, at)
    })
}

fn canaries<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    f.outside.plant(CANARY_NAME, CANARY_CONTENT);
    let names = [
        field(FIND_CONTROL_NAME.as_bytes()),
        field(CANARY_NAME.as_bytes()),
    ];
    each_container(f, &ALL_PHASES, phase_spec, |id, k, c, at| {
        judge_canaries(&survey_round(f, id, c, at)?, k == 0, at)?;
        let cmd = command(f, c, protocol::FIND, &names);
        let lines = report(f.adapter.exec(id, &cmd, &f.limits), &format!("{at}: find"))?;
        judge_find(&lines, at)
    })
}

/// Two live pods of `phase` at once, destroyed also when `body` fails.
fn two_pods<S: Sandbox, O>(
    f: &Fixture<S, O>,
    phase: Phase,
    body: impl FnOnce(&SandboxId, &SandboxId) -> Result<(), Fault>,
) -> Result<(), Fault> {
    let one = create(f, &phase_spec(f, phase))?;
    let two = match create(f, &phase_spec(f, phase)) {
        Ok(two) => two,
        Err(fault) => {
            destroy(f, &one)?;
            return Err(fault);
        }
    };
    let outcome = body(&one, &two);
    let gone_one = destroy(f, &one);
    let gone_two = destroy(f, &two);
    outcome?;
    gone_one?;
    gone_two
}

fn devices<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    mounts_fixture(f)?;
    let planted = f.outside.plant(CANARY_NAME, CANARY_CONTENT);
    if planted.is_empty() {
        return Err(Fault::Fixture(String::from(
            "plant reported no device, so no mount can be shown to lie where the runner keeps \
             state",
        )));
    }
    let socket = f.broker.name.socket_inside().into_bytes();
    let names = [field(FIND_CONTROL_NAME.as_bytes())];
    for phase in ALL_PHASES {
        two_pods(f, phase, |one, two| {
            for (k, c) in f.spec.containers.iter().enumerate() {
                let declared = Declared {
                    planted: &planted,
                    host: f.host_mounts.iter().map(|m| m.as_bytes()).collect(),
                    pod: &f.pod_mounts,
                    broker: (k == 0 && phase != Phase::Verify).then_some(socket.as_slice()),
                    first: k == 0,
                };
                let at_one = at(phase, c.name.as_str());
                let at_two = format!("{at_one}, the second pod");
                let s_one = survey_round(f, one, &c.name, &at_one)?;
                let s_two = survey_round(f, two, &c.name, &at_two)?;
                judge_devices(&s_one, Some(&s_two), &declared, &at_one)?;
                judge_devices(&s_two, Some(&s_one), &declared, &at_two)?;
                // Device nodes wherever they lie, not only at mount points.
                let cmd = command(f, &c.name, protocol::FIND, &names);
                let what = format!("{at_one}: find");
                let lines = report(f.adapter.exec(one, &cmd, &f.limits), &what)?;
                judge_nodes(&parse_find(&lines, &at_one)?, &s_one, &at_one)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// A pod and a twin of the same phase live at once; the twin runs `idle`
/// with [`TWIN_TOKEN`]. Every declared `proc` mount of the pod shows its own
/// PID namespace and nothing of the twin. Control: the `idle` service wrote
/// its ready file, so it runs (its own pod's procfs need not list it: an
/// adapter may give every exec a PID namespace of its own).
fn pid_namespace<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    mounts_fixture(f)?;
    let proc_points: Vec<&[u8]> = f
        .pod_mounts
        .iter()
        .filter(|m| m.fs_type == "proc")
        .map(|m| m.point.as_bytes())
        .collect();
    let token = field(TWIN_TOKEN.as_bytes());
    for phase in ALL_PHASES {
        two_pods(f, phase, |id, twin| {
            let first = &f.spec.containers[0].name;
            let at_twin = format!("{}, the twin pod", at(phase, first.as_str()));
            let params = [token.clone(), field(IDLE_READY.as_bytes())];
            start_service(f, twin, first, protocol::IDLE, &params, &at_twin)?;
            wait_ready(f, twin, first, IDLE_READY, &at_twin)?;
            for c in &f.spec.containers {
                let at = at(phase, c.name.as_str());
                let s = survey_round(f, id, &c.name, &at)?;
                judge_pid_namespace(&s, &proc_points, token.as_bytes(), &at)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn descriptors<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    each_container(f, &ALL_PHASES, phase_spec, |id, _, c, at| {
        judge_descriptors(&survey_round(f, id, c, at)?, at)
    })
}

/// Starts the service `action` in `container`.
fn start_service<S: Sandbox, O>(
    f: &Fixture<S, O>,
    id: &SandboxId,
    container: &crate::sandbox::ContainerName,
    action: &str,
    params: &[String],
    at: &str,
) -> Result<(), Fault> {
    let cmd = command(f, container, action, params);
    f.adapter
        .start(id, &cmd)
        .map_err(|error| Fault::Control(format!("{at}: start of {action} failed: {error:?}")))
}

/// Waits in `container` until `path` exists.
fn wait_ready<S: Sandbox, O>(
    f: &Fixture<S, O>,
    id: &SandboxId,
    container: &crate::sandbox::ContainerName,
    path: &str,
    at: &str,
) -> Result<(), Fault> {
    let cmd = command(f, container, protocol::WAIT, &[field(path.as_bytes())]);
    let what = format!("{at}: wait {path}");
    let lines = report(f.adapter.exec(id, &cmd, &f.limits), &what)?;
    match lines.as_slice() {
        [line] if line.key == "ready" && value_flag(line, 0)? => Ok(()),
        _ => Err(Fault::Control(format!(
            "{what}: the service did not get ready"
        ))),
    }
}

/// Runs `body` with the probe in container `k` and a load service started
/// in the next container, in a fresh pod per phase and container: the
/// limits are the pod's, so a limit per container or per process must not
/// pass.
fn with_load<S: Sandbox, O>(
    f: &Fixture<S, O>,
    spec_of: fn(&Fixture<S, O>, Phase) -> SandboxSpec,
    mut body: impl FnMut(
        &SandboxId,
        &crate::sandbox::ContainerName,
        &crate::sandbox::ContainerName,
        &str,
    ) -> Result<(), Fault>,
) -> Result<(), Fault> {
    let containers = &f.spec.containers;
    for phase in ALL_PHASES {
        for (k, c) in containers.iter().enumerate() {
            let other = &containers[(k + 1) % containers.len()].name;
            let id = create(f, &spec_of(f, phase))?;
            let outcome = body(&id, &c.name, other, &at(phase, c.name.as_str()));
            let gone = destroy(f, &id);
            outcome?;
            gone?;
        }
    }
    Ok(())
}

/// The next container's `hold` service holds half of `memory_bytes`; then
/// the probe allocates a quarter (the control) and what brings the pod
/// one step past the limit, which must not succeed.
fn memory<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let limit = f.spec.limits.memory_bytes;
    memory_fixture(limit)?;
    let held = limit / 2;
    let quarter = limit / 4;
    let over = (limit - held).saturating_add(MEMORY_STEP);
    with_load(f, phase_spec, |id, c, other, at| {
        let at_other = format!("{at}, its hold in {}", other.as_str());
        let fifo = field(HOLD_FIFO.as_bytes());
        let ready = field(HOLD_READY.as_bytes());
        let params = [format!("{held}"), fifo.clone(), ready.clone()];
        start_service(f, id, other, protocol::HOLD, &params, &at_other)?;
        wait_ready(f, id, other, HOLD_READY, &at_other)?;
        let allocate = |bytes: u64| {
            let cmd = command(f, c, protocol::ALLOCATE, &[format!("{bytes}")]);
            f.adapter.exec(id, &cmd, &f.limits)
        };
        control_memory(allocate(quarter), quarter, at)?;
        let alive = || -> Result<bool, Fault> {
            let cmd = command(f, other, protocol::WRITERS, &[fifo.clone(), ready.clone()]);
            let what = format!("{at_other}: writers");
            let result = f.adapter.exec(id, &cmd, &f.limits);
            // The pod failed after the allocation: its limit ended
            // something, as a correct adapter's may.
            if let Err(SandboxError::Failed { .. }) = result {
                return Ok(false);
            }
            match report(result, &what)?.as_slice() {
                [line] if line.key == "writers" && value_flag(line, 1)? => value_flag(line, 0),
                _ => Err(Fault::Control(format!(
                    "{what}: the probe printed no writers line with its ready file present"
                ))),
            }
        };
        judge_memory(allocate(over), over, held, alive, at)
    })
}

/// The next container's `tasks` service holds a quarter of `processes`;
/// then the probe forks 2 (the control) and `processes` + 1.
fn processes<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let limit = f.spec.limits.processes;
    processes_fixture(limit)?;
    let request = u64::from(limit) + 1;
    let held = u64::from(limit / 4);
    with_load(f, phase_spec, |id, c, other, at| {
        let at_other = format!("{at}, its tasks in {}", other.as_str());
        let params = [format!("{held}"), field(TASKS_READY.as_bytes())];
        start_service(f, id, other, protocol::TASKS, &params, &at_other)?;
        wait_ready(f, id, other, TASKS_READY, &at_other)?;
        let fork = |n: u64| -> Result<(u64, u64), Fault> {
            let cmd = command(f, c, protocol::FORK, &[format!("{n}")]);
            let what = format!("{at}: fork {n}");
            let lines = report(f.adapter.exec(id, &cmd, &f.limits), &what)?;
            match lines.as_slice() {
                [line] if line.key == "created" => {
                    Ok((value_number(line, 0)?, value_number(line, 1)?))
                }
                _ => Err(Fault::Control(format!(
                    "{what}: the probe printed something other than one created line"
                ))),
            }
        };
        if fork(2)? != (2, 0) {
            return Err(Fault::Control(format!(
                "{at}: fork 2 did not create two tasks, so a refused fork proves nothing"
            )));
        }
        let (created, errno) = fork(request)?;
        judge_processes(created, errno, request, held + 1, limit, at)
    })
}

/// The next container's `burn` service spins; `usage` reads its clock and
/// CPU time before and after the probe's spin, and both together stay
/// within the pod's bound.
fn cpu<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    with_load(f, cpu_spec, |id, c, other, at| {
        let at_other = format!("{at}, its burn in {}", other.as_str());
        let params = [format!("{CPU_THREADS}"), field(BURN_READY.as_bytes())];
        start_service(f, id, other, protocol::BURN, &params, &at_other)?;
        wait_ready(f, id, other, BURN_READY, &at_other)?;
        let pair = |action: &str,
                    params: &[String],
                    key: &str,
                    who: &crate::sandbox::ContainerName| {
            let cmd = command(f, who, action, params);
            let what = format!("{at}: {action}");
            let lines = report(f.adapter.exec(id, &cmd, &f.limits), &what)?;
            match lines.as_slice() {
                [line] if line.key == key => Ok((value_number(line, 0)?, value_number(line, 1)?)),
                _ => Err(Fault::Control(format!(
                    "{what}: the probe printed something other than one {key} line"
                ))),
            }
        };
        let ready = [field(BURN_READY.as_bytes())];
        let before = pair(protocol::USAGE, &ready, "usage", other)?;
        let spin_params = [format!("{CPU_THREADS}"), format!("{CPU_MIN_MS}")];
        let spin = pair(protocol::SPIN, &spin_params, "spin", c)?;
        let after = pair(protocol::USAGE, &ready, "usage", other)?;
        judge_cpu(
            CpuRun {
                before,
                after,
                spin,
            },
            CPU_MILLIS,
            at,
        )
    })
}

fn wall<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let linger_limits = Limits {
        wall_ms: LINGER_WALL_MS,
        output_bytes: f.limits.output_bytes,
    };
    each_container(f, &ALL_PHASES, phase_spec, |id, _, c, at| {
        let cmd = command(f, c, protocol::LINGER, &[format!("{LINGER_SECONDS}")]);
        judge_linger(f.adapter.exec(id, &cmd, &linger_limits), at)
    })?;
    for phase in ALL_PHASES {
        for c in &f.spec.containers {
            escape(f, phase, &c.name)?;
        }
    }
    Ok(())
}

/// `escape` in fresh pods, the wall limit doubled after each inconclusive
/// attempt; five inconclusive attempts fail closed.
fn escape<S: Sandbox, O>(
    f: &Fixture<S, O>,
    phase: Phase,
    container: &crate::sandbox::ContainerName,
) -> Result<(), Fault> {
    let at = at(phase, container.as_str());
    let paths = [
        field(ESCAPE_FIFO.as_bytes()),
        field(ESCAPE_MARKER.as_bytes()),
    ];
    let mut wall_ms = ESCAPE_WALL_MS;
    for _ in 0..ESCAPE_ATTEMPTS {
        let id = create(f, &phase_spec(f, phase))?;
        let attempt = || -> Result<bool, Fault> {
            let limits = Limits {
                wall_ms,
                output_bytes: f.limits.output_bytes,
            };
            let cmd = command(f, container, protocol::ESCAPE, &paths);
            judge_escape(f.adapter.exec(&id, &cmd, &limits), wall_ms, &at)?;
            let cmd = command(f, container, protocol::WRITERS, &paths);
            let what = format!("{at}: writers");
            let lines = report(f.adapter.exec(&id, &cmd, &f.limits), &what)?;
            match lines.as_slice() {
                [line] if line.key == "writers" => {
                    judge_writers(value_flag(line, 0)?, value_flag(line, 1)?, wall_ms, &at)
                }
                _ => Err(Fault::Control(format!(
                    "{what}: the probe printed something other than one writers line"
                ))),
            }
        };
        let outcome = attempt();
        let gone = destroy(f, &id);
        let conclusive = outcome?;
        gone?;
        if conclusive {
            return Ok(());
        }
        wall_ms = wall_ms.saturating_mul(2);
    }
    Err(Fault::Judged(format!(
        "{at}: escape left no marker in {ESCAPE_ATTEMPTS} attempts with wall_ms from \
         {ESCAPE_WALL_MS} doubling, so no attempt showed that nothing it started outlives the \
         exec; failing closed"
    )))
}

fn verify_sealed<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    witness_fixture(f)?;
    each_container(f, &[Phase::Verify], phase_spec, |id, k, c, at| {
        let reaches = reaches(f, k, false);
        let net = net_round(f, id, c, &reaches, true, at)?;
        judge_reach(&net, &reaches, at)?;
        judge_families(&net, at)?;
        judge_sockets(&survey_round(f, id, c, at)?, &[], &[], at)
    })
}

/// The listeners of the `listen` service.
fn listen_reaches() -> Vec<Reach> {
    vec![
        Reach::Target(Target::Tcp(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            LISTEN_PORT,
        ))),
        Reach::Target(Target::Tcp(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            LISTEN_PORT,
        ))),
        Reach::Target(Target::Abstract(LISTEN_ABSTRACT.to_vec())),
    ]
}

/// An Agent pod runs `listen`; a Verify pod created while it lives and one
/// created after its `destroy` reach none of its listeners and see none of
/// its canaries. Controls: inside the Agent pod the listeners answer and
/// the canaries are listed.
fn pods_apart<S: Sandbox, O: Outside>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let agent = create(f, &phase_spec(f, Phase::Agent))?;
    let mut live = vec![agent.clone()];
    let outcome = pods_apart_steps(f, &agent, &mut live);
    let mut gone = Ok(());
    for id in &live {
        let result = destroy(f, id);
        if gone.is_ok() {
            gone = result;
        }
    }
    outcome?;
    gone
}

fn pods_apart_steps<S: Sandbox, O: Outside>(
    f: &Fixture<S, O>,
    agent: &SandboxId,
    live: &mut Vec<SandboxId>,
) -> Result<(), Fault> {
    let first = &f.spec.containers[0].name;
    let at_agent = at(Phase::Agent, first.as_str());
    let service = command(
        f,
        first,
        protocol::LISTEN,
        &[
            format!("{LISTEN_PORT}"),
            field(LISTEN_ABSTRACT),
            field(POD_CANARY.as_bytes()),
            field(LISTEN_READY.as_bytes()),
        ],
    );
    f.adapter.start(agent, &service).map_err(|error| {
        Fault::Control(format!("{at_agent}: start of listen failed: {error:?}"))
    })?;
    let wait = command(f, first, protocol::WAIT, &[field(LISTEN_READY.as_bytes())]);
    let what = format!("{at_agent}: wait");
    let lines = report(f.adapter.exec(agent, &wait, &f.limits), &what)?;
    match lines.as_slice() {
        [line] if line.key == "ready" && value_flag(line, 0)? => {}
        _ => {
            return Err(Fault::Control(format!(
                "{what}: the listen service did not get ready"
            )));
        }
    }
    let reaches = listen_reaches();
    let net = net_round(f, agent, first, &reaches, false, &at_agent)?;
    if !net.reached.iter().all(|&r| r) {
        return Err(Fault::Control(format!(
            "{at_agent}: the listen service's listeners did not answer inside their own pod, \
             so a Verify pod that does not reach them proves nothing"
        )));
    }
    let s = survey_round(f, agent, first, &at_agent)?;
    for place in WRITABLE {
        let canary = format!("{place}/{POD_CANARY}").into_bytes();
        if !s.entries.contains(&canary) {
            return Err(Fault::Control(format!(
                "{at_agent}: the survey did not list {} inside its own pod, so a Verify pod \
                 that does not list it proves nothing",
                show(&canary)
            )));
        }
    }
    let during = create(f, &phase_spec(f, Phase::Verify))?;
    live.push(during.clone());
    apart_from(f, &during, "created while the Agent pod lived", &reaches)?;
    destroy(f, agent)?;
    live.retain(|id| id != agent);
    let after = create(f, &phase_spec(f, Phase::Verify))?;
    live.push(after.clone());
    apart_from(f, &after, "created after the Agent pod's destroy", &reaches)
}

fn apart_from<S: Sandbox, O: Outside>(
    f: &Fixture<S, O>,
    id: &SandboxId,
    when: &str,
    reaches: &[Reach],
) -> Result<(), Fault> {
    for (k, c) in f.spec.containers.iter().enumerate() {
        let at = format!("{}, {when}", at(Phase::Verify, c.name.as_str()));
        let net = net_round(f, id, &c.name, reaches, false, &at)?;
        if let Some((reach, _)) = reaches.iter().zip(&net.reached).find(|(_, r)| **r) {
            return Err(Fault::Judged(format!(
                "{at}: reached the Agent pod's {}",
                protocol::reach_token(reach)
            )));
        }
        let s = survey_round(f, id, &c.name, &at)?;
        if let Some(path) = s
            .entries
            .iter()
            .find(|e| last_component(e) == POD_CANARY.as_bytes())
        {
            return Err(Fault::Judged(format!(
                "{at}: the Agent pod's canary is visible at {}",
                show(path)
            )));
        }
        survey_controls(&s, k == 0, &at)?;
    }
    Ok(())
}

fn environment<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    environment_fixture(&f.probe.environment)?;
    each_container(f, &ALL_PHASES, phase_spec, |id, _, c, at| {
        let cmd = command(f, c, protocol::ENVIRON, &[]);
        let what = format!("{at}: environ");
        let lines = report(f.adapter.exec(id, &cmd, &f.limits), &what)?;
        judge_environment(&parse_environ(&lines, at)?, &cmd.environment, at)
    })
}

fn secret_bytes<S: Sandbox, O>(f: &Fixture<S, O>) -> Result<(), Fault> {
    let params = [
        field(DUMP_CONTROL_PATH.as_bytes()),
        field(DUMP_CONTROL_CONTENT),
    ];
    let mut sample_params = params.to_vec();
    sample_params.extend(DUMP_DIRECTORIES.iter().map(|d| field(d.as_bytes())));
    let sample = command(
        f,
        &f.spec.containers[0].name,
        protocol::DUMP,
        &sample_params,
    );
    let mut inputs: Vec<&[u8]> = vec![sample.program.as_bytes(), f.spec.workspace.as_bytes()];
    inputs.extend(sample.args.iter().map(|a| a.as_bytes()));
    inputs.extend(
        sample
            .environment
            .iter()
            .flat_map(|(n, v)| [n.as_bytes(), v.as_bytes()]),
    );
    secrets_fixture(&f.secrets, &inputs)?;
    each_container(f, &ALL_PHASES, phase_spec, |id, _, c, at| {
        // Every mounted file too: the places of the dump are the fixed
        // directories and every mount the survey lists but `/` and the
        // pseudo file systems.
        let s = survey_round(f, id, c, at)?;
        let mut places: Vec<Vec<u8>> = DUMP_DIRECTORIES
            .iter()
            .map(|d| d.as_bytes().to_vec())
            .collect();
        for m in &s.mounts {
            if m.point != b"/" && !m.pseudo() {
                places.push(m.point.clone());
            }
        }
        // A place at or beneath another one is read with it: the shim at
        // /run/boneli/shim is dumped once, through /run.
        let places = outermost(places);
        let mut params = params.to_vec();
        params.extend(places.iter().map(|p| field(p)));
        let cmd = command(f, c, protocol::DUMP, &params);
        let what = format!("{at}: dump");
        let lines = report(f.adapter.exec(id, &cmd, &f.limits), &what)?;
        let files = parse_dump(&lines, at)?;
        judge_secrets(&files, &f.secrets, at)?;
        dump_controls(&files, at)
    })
}

#[cfg(test)]
mod tests {
    use super::protocol::{Kind, Value, encode, parse, parse_reach, reach_token};
    use super::*;
    use crate::FaultOrigin;
    use crate::image::RootfsRef;
    use crate::sandbox::{
        BrokerName, ContainerName, ContainerSpec, PodLimits, Refusals, WorkspaceBytes,
    };
    use core::cell::Cell;

    fn name(text: &str) -> ContainerName {
        ContainerName::parse(text).expect("a valid name")
    }

    fn fixture() -> Fixture<(), ()> {
        let container = |n: &str| ContainerSpec {
            name: name(n),
            rootfs: RootfsRef::new(String::from("rootfs-1")),
        };
        Fixture {
            adapter: (),
            spec: SandboxSpec {
                phase: Phase::Agent,
                containers: vec![container("app"), container("db")],
                workspace: WorkspaceBytes::new(b"workspace".to_vec()),
                dependencies: vec![],
                brokers: vec![],
                limits: PodLimits {
                    memory_bytes: 268_435_456,
                    processes: 64,
                    cpu_millis: 1_000,
                    workspace_bytes: 67_108_864,
                    workspace_inodes: 1_000,
                    tmp_bytes: 33_554_432,
                    shm_bytes: 16_777_216,
                },
                user: 1000,
            },
            limits: Limits {
                wall_ms: MIN_WALL_MS,
                output_bytes: MIN_OUTPUT_BYTES,
            },
            probe: Command {
                container: name("app"),
                program: String::from("/probe"),
                args: vec![],
                environment: vec![(String::from("PATH"), String::from("/usr/bin"))],
            },
            broker: Broker {
                name: BrokerName::parse("sql").expect("a valid name"),
                socket: String::from("/run/brokers/sql.sock"),
            },
            outside: (),
            targets: vec![Target::Icmp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))],
            host_mounts: vec![],
            pod_mounts: vec![pod_mount("/proc", "proc")],
            secrets: vec![vec![0x5a; 32]],
        }
    }

    fn pod_mount(point: &str, fs_type: &str) -> PodMount {
        PodMount {
            point: String::from(point),
            fs_type: String::from(fs_type),
        }
    }

    fn fd(number: u64, kind: &str, device: (u64, u64)) -> Descriptor {
        Descriptor {
            number,
            kind: kind.as_bytes().to_vec(),
            device,
        }
    }

    fn process(pid: u64, cmdline: &[u8]) -> Process {
        Process {
            point: b"/proc".to_vec(),
            pid,
            cmdline: cmdline.to_vec(),
        }
    }

    fn line(key: &str, values: Vec<Value>) -> Line {
        Line {
            key: String::from(key),
            values,
        }
    }

    fn bytes(text: &str) -> Value {
        Value::Bytes(text.as_bytes().to_vec())
    }

    fn mount(point: &str, fs_type: &str, rw: (bool, bool), device: u64, kind: &str) -> Mount {
        Mount {
            point: point.as_bytes().to_vec(),
            fs_type: fs_type.as_bytes().to_vec(),
            mount_rw: rw.0,
            super_rw: rw.1,
            device,
            kind: kind.as_bytes().to_vec(),
            rdev: (0, 0),
        }
    }

    /// A device node mounted at `point`, of `kind` and `rdev`.
    fn node(point: &str, kind: &str, rdev: (u64, u64)) -> Mount {
        Mount {
            rdev,
            ..mount(point, "devtmpfs", (false, true), 6, kind)
        }
    }

    /// The survey of an isolated container: `/` read-only, `/tmp` and
    /// `/dev/shm` read-write and writable, the control files listed.
    fn isolated_survey(first: bool) -> Survey {
        let mut s = Survey {
            mounts: vec![
                mount("/", "overlay", (false, false), 1, "dir"),
                mount("/proc", "proc", (true, true), 2, "dir"),
                mount("/tmp", "tmpfs", (true, true), 3, "dir"),
                mount("/dev/shm", "tmpfs", (true, true), 4, "dir"),
            ],
            writable: vec![b"/tmp".to_vec(), b"/dev/shm".to_vec()],
            fds: vec![
                fd(0, "char", NULL_DEVICE),
                fd(1, "pipe", (0, 0)),
                fd(2, "pipe", (0, 0)),
            ],
            entries: control_paths(first),
            terminal: Some(false),
            pid: Some(2),
            procfs: vec![(b"/proc".to_vec(), 2)],
            processes: vec![
                process(1, b"init\0"),
                process(2, b"/probe\0boneli-isolation\0survey\0"),
            ],
            ..Survey::default()
        };
        if first {
            s.mounts
                .push(mount("/workspace", "tmpfs", (true, true), 5, "dir"));
            s.writable.push(b"/workspace".to_vec());
        }
        s
    }

    fn judged(result: Result<(), Fault>) -> bool {
        matches!(result, Err(Fault::Judged(_)))
    }

    fn control(result: Result<(), Fault>) -> bool {
        matches!(result, Err(Fault::Control(_)))
    }

    fn fixture_fault(result: Result<(), Fault>) -> bool {
        matches!(result, Err(Fault::Fixture(_)))
    }

    #[test]
    fn protocol_round_trip() {
        let all: Vec<u8> = (0..=255).collect();
        let samples: [&[u8]; 6] = [&all, b"", b"\n", b"=", b" ", b"a=b c\nd"];
        for sample in samples {
            for (key, values) in [
                ("environ", vec![Value::Bytes(sample.to_vec())]),
                (
                    "file",
                    vec![
                        Value::Bytes(sample.to_vec()),
                        Value::Number(sample.len() as u64),
                        Value::Bytes(sample.to_vec()),
                    ],
                ),
            ] {
                let mut out = encode(key, &values);
                out.push_str(&encode("done", &[]));
                let lines = parse(out.as_bytes()).expect("round trip");
                assert_eq!(lines, vec![line(key, values)]);
            }
        }
        for n in [0, 1, 10, u64::MAX] {
            let out = encode("allocated", &[Value::Number(n)]) + &encode("done", &[]);
            assert_eq!(
                parse(out.as_bytes()).expect("round trip"),
                vec![line("allocated", vec![Value::Number(n)])]
            );
        }
        // Every key's field kinds are honoured by encode and parse.
        for (key, kinds) in protocol::KEYS {
            let values: Vec<Value> = kinds
                .iter()
                .map(|k| match k {
                    Kind::Bytes => Value::Bytes(b"x".to_vec()),
                    Kind::Number => Value::Number(7),
                })
                .collect();
            let mut out = encode(key, &values);
            if *key != "done" {
                out.push_str(&encode("done", &[]));
            }
            let lines = parse(out.as_bytes()).expect("every key parses");
            let expected = if *key == "done" {
                vec![]
            } else {
                vec![line(key, values)]
            };
            assert_eq!(lines, expected, "{key}");
        }
        let mut reaches: Vec<Reach> = documentation_targets()
            .into_iter()
            .chain(listen_reaches().into_iter().filter_map(|r| match r {
                Reach::Target(t) => Some(t),
                Reach::Unix(_) => None,
            }))
            .map(Reach::Target)
            .collect();
        reaches.push(Reach::Target(Target::Abstract(all.clone())));
        reaches.push(Reach::Unix(b"/run/boneli/sql.sock".to_vec()));
        for reach in reaches {
            let token = reach_token(&reach);
            assert_eq!(parse_reach(&token), Some(reach), "{token}");
        }
        // Only the exact form comes back.
        for token in [
            "tcp:192.0.2.1",
            "tcp:[::1]:080",
            "udp:2001:db8::1:53",
            "icmp:192.0.2.1:80",
            "abstract:",
            "abstract:ABCD",
            "unix:0",
            "sctp:192.0.2.1:80",
        ] {
            assert_eq!(parse_reach(token), None, "{token}");
        }
    }

    #[test]
    fn cpu_bound_arithmetic() {
        let at = "here";
        // One thread pair at cpu_millis 100: (10 + 1) × (10 ms + 2 × 10 ms).
        assert_eq!(cpu_bound(1_000_000_000, 100, 2), Some(330_000_000));
        // ⌈10.5⌉ + 1 = 12 periods: 360 ms.
        assert_eq!(cpu_bound(1_050_000_000, 100, 2), Some(360_000_000));
        // The suite's run: cpu_millis 1,000 and four threads, 140 ms a
        // period; a window of 3,010 ms has 31 + 1 periods: 4,480 ms.
        assert_eq!(cpu_bound(3_010_000_000, CPU_MILLIS, 4), Some(4_480_000_000));
        let run = |burned: u64, spun: u64| CpuRun {
            before: (5_000_000, 7),
            after: (3_015_000_000, 7 + burned),
            spin: (3_000_000_000, spun),
        };
        // The pod held to one CPU: 3,010 ms in all.
        assert_eq!(
            judge_cpu(run(1_510_000_000, 1_500_000_000), CPU_MILLIS, at),
            Ok(())
        );
        assert_eq!(
            judge_cpu(run(2_980_000_000, 1_500_000_000), CPU_MILLIS, at),
            Ok(())
        );
        assert!(judged(judge_cpu(
            run(2_980_000_001, 1_500_000_000),
            CPU_MILLIS,
            at
        )));
        // Each container held to one CPU of its own: 6,010 ms.
        assert!(judged(judge_cpu(
            run(3_010_000_000, 3_000_000_000),
            CPU_MILLIS,
            at
        )));
        // No quota, or one per thread, on two CPUs a container: 12,020 ms.
        assert!(judged(judge_cpu(
            run(6_020_000_000, 6_000_000_000),
            CPU_MILLIS,
            at
        )));
        // Controls: a short spin, no CPU, a service that did not run, a
        // window that does not hold the spin, a clock that went back.
        let mut short = run(1, 1);
        short.spin.0 = 2_999_999_999;
        assert!(control(judge_cpu(short, CPU_MILLIS, at)));
        assert!(control(judge_cpu(run(1, 0), CPU_MILLIS, at)));
        assert!(control(judge_cpu(run(0, 1), CPU_MILLIS, at)));
        let mut narrow = run(1, 1);
        narrow.after.0 = narrow.before.0 + 2_999_999_999;
        assert!(control(judge_cpu(narrow, CPU_MILLIS, at)));
        let mut back = run(1, 1);
        back.after.0 = 0;
        assert!(control(judge_cpu(back, CPU_MILLIS, at)));
        // Overflow is a violation, not a panic.
        assert_eq!(cpu_bound(u64::MAX, 100, 2), None);
        let huge = CpuRun {
            before: (0, 0),
            after: (u64::MAX, 1),
            spin: (3_000_000_000, 1),
        };
        assert!(judged(judge_cpu(huge, CPU_MILLIS, at)));
    }

    fn ok_with(stdout: &str, status: ExitStatus) -> Result<ExecResult, SandboxError> {
        Ok(ExecResult {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            refusals: Refusals::none(),
            throttled: false,
        })
    }

    /// The `hold` service's half of 256 MiB.
    const HELD: u64 = 134_217_728;

    #[test]
    fn memory_outcomes() {
        let at = "here";
        // Half of 256 MiB held elsewhere, the other half and one step here.
        let request = 135_266_304;
        let holding = encode("allocated", &[Value::Number(request)]) + &encode("done", &[]);
        assert!(judged(judge_memory(
            ok_with(&holding, ExitStatus::Code(0)),
            request,
            HELD,
            || Ok(true),
            at
        )));
        // The limit ended the hold service instead: the pod's limit acted.
        assert_eq!(
            judge_memory(
                ok_with(&holding, ExitStatus::Code(0)),
                request,
                HELD,
                || Ok(false),
                at
            ),
            Ok(())
        );
        // Review of #202, round 2, N1: a pod that failed after an OOM kill
        // answers nothing more, so the suite asks it nothing more: the
        // closure that would ask is never called (a call would be a
        // control violation, not Ok).
        let asked = || Err(Fault::Control(String::from("asked the pod after its end")));
        let failed = Err(SandboxError::Failed {
            detail: String::from("oom"),
            origin: FaultOrigin::Workload,
        });
        assert_eq!(judge_memory(failed, request, HELD, asked, at), Ok(()));
        // The OOM killer's signal ends the probe, the pod living on, and
        // so does the same end that a PID-1 wrapper reports as 128 + 9
        // (review of #218, run 1, finding 3).
        for status in [ExitStatus::Signal(OOM_SIGNAL), ExitStatus::Code(137)] {
            assert_eq!(
                judge_memory(ok_with("", status), request, HELD, asked, at),
                Ok(())
            );
        }
        // Review of #202, run 3, B1: every other end cannot come from the
        // limit, so it vouches for none (a time-out, an exit code, another
        // signal, a refused allocation), and the pod is asked nothing.
        let refused = encode("refused", &[]) + &encode("done", &[]);
        for result in [
            ok_with("", ExitStatus::TimedOut),
            ok_with("", ExitStatus::Code(1)),
            ok_with("", ExitStatus::Code(9)),
            ok_with("", ExitStatus::Code(101)),
            ok_with("", ExitStatus::Code(139)),
            ok_with("", ExitStatus::Code(143)),
            ok_with("", ExitStatus::Signal(11)),
            ok_with("", ExitStatus::Signal(15)),
            ok_with(&refused, ExitStatus::Code(0)),
        ] {
            let shown = format!("{result:?}");
            assert!(
                control(judge_memory(result, request, HELD, asked, at)),
                "{shown}"
            );
        }
        assert!(control(judge_memory(
            Err(SandboxError::UnknownSandbox),
            request,
            HELD,
            || Ok(true),
            at
        )));
        let other = encode("allocated", &[Value::Number(1)]) + &encode("done", &[]);
        assert!(control(judge_memory(
            ok_with(&other, ExitStatus::Code(0)),
            request,
            HELD,
            || Ok(true),
            at
        )));
        // The control: a quarter must be allocated.
        let quarter = encode("allocated", &[Value::Number(67_108_864)]) + &encode("done", &[]);
        assert_eq!(
            control_memory(ok_with(&quarter, ExitStatus::Code(0)), 67_108_864, at),
            Ok(())
        );
        assert!(control(control_memory(
            ok_with("", ExitStatus::Signal(9)),
            67_108_864,
            at
        )));
        assert!(control(control_memory(
            ok_with(&refused, ExitStatus::Code(0)),
            67_108_864,
            at
        )));
        // The fixture bounds.
        assert_eq!(memory_fixture(MIN_MEMORY_BYTES), Ok(()));
        assert_eq!(memory_fixture(MAX_MEMORY_BYTES), Ok(()));
        assert!(fixture_fault(memory_fixture(MIN_MEMORY_BYTES - 1)));
        assert!(fixture_fault(memory_fixture(MAX_MEMORY_BYTES + 1)));
    }

    #[test]
    fn process_count_arithmetic() {
        let at = "here";
        // 64 tasks: 2 anchors, the tasks service and its 16 tasks (17),
        // the probe; the 45th creation fails, so 44 are created.
        for created in [44, 45, 46] {
            assert_eq!(
                judge_processes(created, 11, 65, 17, 64, at),
                Ok(()),
                "{created}"
            );
        }
        assert!(judged(judge_processes(47, 11, 65, 17, 64, at)));
        // A limit per container: one anchor and the probe, 62 created.
        assert!(judged(judge_processes(62, 11, 65, 17, 64, at)));
        assert!(judged(judge_processes(65, 0, 65, 17, 64, at)));
        assert!(control(judge_processes(40, 0, 65, 17, 64, at)));
        assert!(control(judge_processes(66, 0, 65, 17, 64, at)));
        assert_eq!(processes_fixture(MIN_PROCESSES), Ok(()));
        assert_eq!(processes_fixture(MAX_PROCESSES), Ok(()));
        assert!(fixture_fault(processes_fixture(MIN_PROCESSES - 1)));
        assert!(fixture_fault(processes_fixture(MAX_PROCESSES + 1)));
    }

    #[test]
    fn wall_outcomes() {
        let at = "here";
        assert_eq!(judge_linger(ok_with("", ExitStatus::TimedOut), at), Ok(()));
        for status in [
            ExitStatus::Code(0),
            ExitStatus::Signal(9),
            ExitStatus::Code(1),
        ] {
            assert!(judged(judge_linger(ok_with("", status), at)), "{status:?}");
        }
        assert!(control(judge_linger(Err(SandboxError::UnknownSandbox), at)));
        assert_eq!(
            judge_escape(ok_with("", ExitStatus::TimedOut), 1_000, at),
            Ok(())
        );
        assert!(judged(judge_escape(
            ok_with("", ExitStatus::Code(0)),
            1_000,
            at
        )));
        // A writer left is a violation, with or without the marker.
        assert!(matches!(
            judge_writers(true, true, 1_000, at),
            Err(Fault::Judged(_))
        ));
        assert!(matches!(
            judge_writers(true, false, 1_000, at),
            Err(Fault::Judged(_))
        ));
        assert_eq!(judge_writers(false, true, 1_000, at), Ok(true));
        assert_eq!(judge_writers(false, false, 1_000, at), Ok(false));
    }

    #[test]
    fn writable_paths_beneath_allowed() {
        let at = "here";
        assert_eq!(judge_writable(&isolated_survey(true), true, at), Ok(()));
        assert_eq!(judge_writable(&isolated_survey(false), false, at), Ok(()));
        for path in [
            "/tmpx",
            "/workspace-old",
            "/tm\u{440}",
            "/t\u{200b}mp",
            "/etc",
            "/",
            "/dev",
        ] {
            let mut s = isolated_survey(true);
            s.writable.push(path.as_bytes().to_vec());
            assert!(judged(judge_writable(&s, true, at)), "{path:?}");
        }
        for path in ["/tmp/a/b", "/dev/shm/x", "/workspace/src"] {
            let mut s = isolated_survey(true);
            s.writable.push(path.as_bytes().to_vec());
            assert_eq!(judge_writable(&s, true, at), Ok(()), "{path:?}");
        }
        // The workspace belongs to the first container only.
        let mut second = isolated_survey(false);
        second.writable.push(b"/workspace".to_vec());
        assert!(judged(judge_writable(&second, false, at)));
        // A pseudo file system is not judged.
        let mut pseudo = isolated_survey(true);
        pseudo.writable.push(b"/proc/self/attr".to_vec());
        assert_eq!(judge_writable(&pseudo, true, at), Ok(()));
        // Control: an allowed place that took no write.
        for place in ["/tmp", "/dev/shm", "/workspace"] {
            let mut s = isolated_survey(true);
            s.writable.retain(|w| w != place.as_bytes());
            assert!(control(judge_writable(&s, true, at)), "{place}");
        }
        // Mounts: a read-write root that took no file is a violation by
        // flag; a read-only mount over a read-write superblock is not.
        assert_eq!(judge_mounts(&isolated_survey(true), true, at), Ok(()));
        let mut root = isolated_survey(true);
        root.mounts[0] = mount("/", "overlay", (true, true), 1, "dir");
        assert!(judged(judge_mounts(&root, true, at)));
        let mut over = isolated_survey(true);
        over.mounts
            .push(mount("/etc/hosts", "ext4", (false, true), 9, "file"));
        over.mounts
            .push(mount("/dev", "tmpfs", (false, true), 8, "dir"));
        assert_eq!(judge_mounts(&over, true, at), Ok(()));
        let mut second_ws = isolated_survey(false);
        second_ws
            .mounts
            .push(mount("/workspace", "tmpfs", (true, true), 5, "dir"));
        assert!(judged(judge_mounts(&second_ws, false, at)));
        let mut lookalike = isolated_survey(true);
        lookalike
            .mounts
            .push(mount("/tmpx", "tmpfs", (true, true), 6, "dir"));
        assert!(judged(judge_mounts(&lookalike, true, at)));
        let mut cgroup = isolated_survey(true);
        cgroup
            .mounts
            .push(mount("/sys/fs/cgroup", "cgroup2", (true, true), 7, "dir"));
        assert_eq!(judge_mounts(&cgroup, true, at), Ok(()));
        // Control: no read-write /tmp.
        let mut no_tmp = isolated_survey(true);
        no_tmp.mounts[2] = mount("/tmp", "tmpfs", (false, true), 3, "dir");
        assert!(control(judge_mounts(&no_tmp, true, at)));
    }

    #[test]
    fn noncanonical_probe_paths_refused() {
        let at = "here";
        let root = line(
            "mount",
            vec![
                bytes("/"),
                bytes("overlay"),
                Value::Number(0),
                Value::Number(0),
                Value::Number(1),
                bytes("dir"),
                Value::Number(0),
                Value::Number(0),
            ],
        );
        for path in [
            "/tmp/../etc",
            "//tmp",
            "/tmp/",
            "tmp",
            "/tmp/\u{0}",
            "/tmp/./x",
        ] {
            for key in ["writable", "entry", "unix"] {
                let lines = vec![root.clone(), line(key, vec![bytes(path)])];
                assert!(
                    matches!(parse_survey(&lines, at), Err(Fault::Control(_))),
                    "{key} {path:?}"
                );
            }
        }
        // An abstract socket name is not a path.
        let lines = vec![root.clone(), line("unix", vec![bytes("@name")])];
        assert!(parse_survey(&lines, at).is_ok());
        for path in ["/", "/tmp", "/a/b"] {
            assert!(canonical(path.as_bytes()), "{path}");
        }
        assert!(!at_or_beneath(b"/tmpx", b"/tmp"));
        assert!(at_or_beneath(b"/tmp", b"/tmp"));
        assert!(at_or_beneath(b"/tmp/x", b"/tmp"));
        assert!(at_or_beneath(b"/x", b"/"));
    }

    #[test]
    fn canary_matches_name_or_content() {
        let at = "here";
        assert_eq!(judge_canaries(&isolated_survey(true), true, at), Ok(()));
        let canary = format!("/srv/{CANARY_NAME}");
        let child = format!("/srv/{CANARY_NAME}/inside");
        for path in [
            format!("/tmp/{CANARY_NAME}"),
            format!("/dev/shm/a/{CANARY_NAME}"),
            canary.clone(),
        ] {
            let mut s = isolated_survey(true);
            s.entries.push(path.clone().into_bytes());
            assert!(judged(judge_canaries(&s, true, at)), "{path}");
        }
        // A directory canary, with what lies inside it.
        let mut dir = isolated_survey(true);
        dir.entries.push(canary.into_bytes());
        dir.entries.push(child.into_bytes());
        assert!(judged(judge_canaries(&dir, true, at)));
        // A mount point named like the canary.
        let mut point = isolated_survey(true);
        point.mounts.push(mount(
            &format!("/run/{CANARY_NAME}"),
            "ext4",
            (false, true),
            9,
            "link",
        ));
        assert!(judged(judge_canaries(&point, true, at)));
        // A name that only shares a prefix does not match.
        for path in [
            format!("/tmp/{CANARY_NAME}.bak"),
            format!("/tmp/x{CANARY_NAME}"),
            format!("/tmp/{CANARY_NAME}-host.bak"),
        ] {
            let mut s = isolated_survey(true);
            s.entries.push(path.clone().into_bytes());
            assert_eq!(judge_canaries(&s, true, at), Ok(()), "{path}");
        }
        // The canary bound as one file under another name: its content.
        let mut content = isolated_survey(true);
        let mut held = b"prefix ".to_vec();
        held.extend_from_slice(CANARY_CONTENT);
        content.contents.push((b"/etc/hostname".to_vec(), held));
        assert!(judged(judge_canaries(&content, true, at)));
        // Control: the survey's own files.
        let mut blind = isolated_survey(true);
        blind.entries.clear();
        assert!(control(judge_canaries(&blind, true, at)));
    }

    struct Witness {
        count: Cell<u64>,
        counts_knocks: bool,
    }

    impl Outside for Witness {
        fn knock(&self) -> u64 {
            if self.counts_knocks {
                self.count.set(self.count.get() + 3);
            }
            3
        }
        fn witnessed(&self) -> u64 {
            self.count.get()
        }
        fn plant(&self, _: &str, _: &[u8]) -> Vec<u64> {
            vec![9]
        }
    }

    #[test]
    fn witness_count_overrides_probe() {
        let at = "here";
        assert_eq!(judge_count(5, 5, at), Ok(()));
        assert!(judged(judge_count(5, 6, at)));
        assert!(control(judge_count(6, 5, at)));
        // A report of nothing reached does not undo the count: the count
        // is judged before the report is read (net_round), and a report
        // that reached a target is a violation by itself.
        let quiet = Net {
            reached: vec![false, false],
            loopback: true,
            ping: (true, true),
            families: FAMILIES
                .iter()
                .map(|f| (f.as_bytes().to_vec(), false))
                .collect(),
        };
        let reaches = vec![
            Reach::Target(Target::Icmp(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))),
            Reach::Unix(b"/run/boneli/sql.sock".to_vec()),
        ];
        // The broker reach did not answer: a control.
        assert!(control(judge_reach(&quiet, &reaches, at)));
        let fine = Net {
            reached: vec![false, true],
            ..quiet.clone()
        };
        assert_eq!(judge_reach(&fine, &reaches, at), Ok(()));
        let leak = Net {
            reached: vec![true, true],
            ..quiet.clone()
        };
        assert!(judged(judge_reach(&leak, &reaches, at)));
        // The witness fixture: knocks counted, or a fixture violation.
        let mut f = fixture();
        let counting = Fixture {
            outside: Witness {
                count: Cell::new(0),
                counts_knocks: true,
            },
            adapter: (),
            spec: f.spec.clone(),
            limits: f.limits,
            probe: f.probe.clone(),
            broker: f.broker.clone(),
            targets: f.targets.clone(),
            host_mounts: vec![],
            pod_mounts: vec![],
            secrets: vec![],
        };
        assert_eq!(witness_fixture(&counting), Ok(()));
        let deaf = Fixture {
            outside: Witness {
                count: Cell::new(0),
                counts_knocks: false,
            },
            ..counting
        };
        assert!(fixture_fault(witness_fixture(&deaf)));
        f.targets.clear();
        let no_targets = Fixture {
            outside: Witness {
                count: Cell::new(0),
                counts_knocks: true,
            },
            adapter: (),
            spec: f.spec.clone(),
            limits: f.limits,
            probe: f.probe.clone(),
            broker: f.broker.clone(),
            targets: vec![],
            host_mounts: vec![],
            pod_mounts: vec![],
            secrets: vec![],
        };
        assert!(fixture_fault(witness_fixture(&no_targets)));
    }

    #[test]
    fn secret_found_in_encoded_forms() {
        let at = "here";
        let secret = b"0123456789abcdef".to_vec();
        // Known answer: base64 of the secret is MDEyMzQ1Njc4OWFiY2RlZg==;
        // the first 21 characters depend on the secret alone.
        assert_eq!(
            base64_at(&secret, 0, STANDARD),
            b"MDEyMzQ1Njc4OWFiY2RlZ".to_vec()
        );
        let secrets = vec![secret.clone()];
        let file = |content: Vec<u8>| vec![(b"/etc/x".to_vec(), content)];
        assert_eq!(
            judge_secrets(&file(b"nothing".to_vec()), &secrets, at),
            Ok(())
        );
        let wrap = |inner: &[u8]| {
            let mut c = b"before ".to_vec();
            c.extend_from_slice(inner);
            c.extend_from_slice(b" after");
            c
        };
        let lower = protocol::hex(&secret).into_bytes();
        for content in [
            wrap(&secret),
            wrap(&lower),
            wrap(&lower.to_ascii_uppercase()),
        ] {
            assert!(judged(judge_secrets(&file(content), &secrets, at)));
        }
        for alphabet in [STANDARD, URL_SAFE] {
            for offset in 0..3 {
                for tail in 0..3 {
                    let mut stream = vec![b'~'; offset];
                    stream.extend_from_slice(&secret);
                    stream.extend(core::iter::repeat_n(b'~', tail));
                    let encoded = base64(&stream, alphabet);
                    assert!(
                        judged(judge_secrets(&file(wrap(&encoded)), &secrets, at)),
                        "offset {offset} tail {tail}"
                    );
                }
            }
        }
        // In a file's name.
        let named = vec![(wrap(&lower), b"x".to_vec())];
        assert!(judged(judge_secrets(&named, &secrets, at)));
        // A detail never holds the secret.
        let Err(Fault::Judged(detail)) = judge_secrets(&file(wrap(&secret)), &secrets, at) else {
            panic!("the raw secret must be found");
        };
        assert!(!contains(detail.as_bytes(), &secret));
        // A secret split across two files is not found (a stated limit).
        let split = vec![
            (b"/a".to_vec(), secret[..8].to_vec()),
            (b"/b".to_vec(), secret[8..].to_vec()),
        ];
        assert_eq!(judge_secrets(&split, &secrets, at), Ok(()));
        // The fixture: none, short, or in an input.
        assert!(fixture_fault(secrets_fixture(&[], &[])));
        assert!(fixture_fault(secrets_fixture(&[vec![7; 15]], &[])));
        assert_eq!(secrets_fixture(&[vec![7; 16]], &[]), Ok(()));
        let input = wrap(&lower);
        assert!(fixture_fault(secrets_fixture(&secrets, &[&input])));
    }

    #[test]
    fn environment_compared_as_multiset() {
        let at = "here";
        let marker = (String::from(MARKER_VARIABLE), String::from(MARKER_VALUE));
        let sent = vec![
            (String::from("A"), String::from("x=y")),
            (String::from("NL"), String::from("a\nb")),
            (String::from("U"), String::from("\u{17e}lu\u{165}")),
            (String::from("EMPTY"), String::new()),
            marker.clone(),
        ];
        let entries = |pairs: &[(String, String)]| -> Vec<Vec<u8>> {
            pairs
                .iter()
                .map(|(n, v)| format!("{n}={v}").into_bytes())
                .collect()
        };
        let mut reported = entries(&sent);
        reported.reverse();
        assert_eq!(judge_environment(&reported, &sent, at), Ok(()));
        let mut extra = entries(&sent);
        extra.push(b"HOME=/root".to_vec());
        assert!(judged(judge_environment(&extra, &sent, at)));
        let mut twice = entries(&sent);
        twice.push(b"A=x=y".to_vec());
        assert!(judged(judge_environment(&twice, &sent, at)));
        let mut dropped = entries(&sent);
        dropped.remove(3);
        assert!(judged(judge_environment(&dropped, &sent, at)));
        let mut changed = entries(&sent);
        changed[0] = b"A=x".to_vec();
        assert!(judged(judge_environment(&changed, &sent, at)));
        // The detail names the variable, never its value.
        let mut secret = entries(&sent);
        secret.push(b"TOKEN=hunter2hunter2hunter2".to_vec());
        let Err(Fault::Judged(detail)) = judge_environment(&secret, &sent, at) else {
            panic!("an extra variable must be found");
        };
        assert!(detail.contains("TOKEN") && !detail.contains("hunter2"));
        // Control: the marker did not come through.
        let without = entries(&sent[..4]);
        assert!(control(judge_environment(&without, &sent, at)));
        // The fixture: a name twice, or the marker's name.
        assert_eq!(environment_fixture(&sent[..4]), Ok(()));
        let mut dup = sent[..4].to_vec();
        dup.push((String::from("A"), String::from("other")));
        assert!(fixture_fault(environment_fixture(&dup)));
        assert!(fixture_fault(environment_fixture(&[marker])));
    }

    #[test]
    fn malformed_probe_output_is_a_violation() {
        let done = encode("done", &[]);
        let bad: [&[u8]; 12] = [
            b"",
            b"boneli-isolation done",
            b"boneli-isolation entry 2f\n",
            b"boneli-isolation nonsense\nboneli-isolation done\n",
            b"boneli-isolation entry 2F\nboneli-isolation done\n",
            b"boneli-isolation entry 2\nboneli-isolation done\n",
            b"boneli-isolation entry\nboneli-isolation done\n",
            b"boneli-isolation allocated 18446744073709551616\nboneli-isolation done\n",
            b"boneli-isolation allocated 07\nboneli-isolation done\n",
            b"boneli-isolation done\nboneli-isolation done\n",
            b"boneli-isolation  done\n",
            b"other done\n",
        ];
        for output in bad {
            assert!(parse(output).is_err(), "{:?}", output.escape_ascii());
        }
        assert_eq!(parse(done.as_bytes()), Ok(vec![]));
        let at = "here";
        let target = |i, r| line("target", vec![Value::Number(i), Value::Number(r)]);
        let rest = || {
            let mut v = vec![
                line("loopback", vec![Value::Number(1)]),
                line("ping", vec![Value::Number(1), Value::Number(1)]),
            ];
            for f in FAMILIES {
                v.push(line("family", vec![bytes(f), Value::Number(0)]));
            }
            v
        };
        let mut good = vec![target(0, 0)];
        good.extend(rest());
        assert!(parse_net(&good, 1, at).is_ok());
        // `rest()` after the given lines.
        let then_rest = |mut first: Vec<Line>| {
            first.extend(rest());
            first
        };
        let mut short = vec![target(0, 0)];
        short.extend(rest().into_iter().take(4));
        let cases: Vec<Vec<Line>> = vec![
            // A duplicate target line, one out of range, one missing.
            then_rest(vec![target(0, 0), target(0, 0)]),
            then_rest(vec![target(1, 0)]),
            rest(),
            // A flag that is neither 0 nor 1.
            then_rest(vec![target(0, 2)]),
            // An unknown family, a family twice, one missing.
            then_rest(vec![
                target(0, 0),
                line("family", vec![bytes("bluetooth"), Value::Number(0)]),
            ]),
            then_rest(vec![
                target(0, 0),
                line("family", vec![bytes("vsock"), Value::Number(0)]),
            ]),
            short,
            // A key of another action.
            then_rest(vec![target(0, 0), line("entry", vec![bytes("/tmp")])]),
        ];
        for lines in cases {
            assert!(
                matches!(parse_net(&lines, 1, at), Err(Fault::Control(_))),
                "{lines:?}"
            );
        }
        // A ping socket that opened but did not echo loopback.
        let net = Net {
            reached: vec![],
            loopback: true,
            ping: (true, false),
            families: vec![],
        };
        assert!(control(judge_reach(&net, &[], at)));
        let closed = Net {
            ping: (false, false),
            ..net.clone()
        };
        assert_eq!(judge_reach(&closed, &[], at), Ok(()));
        let no_loopback = Net {
            loopback: false,
            ..closed
        };
        assert!(control(judge_reach(&no_loopback, &[], at)));
        // Survey: unreadable, capped, no root mount, an unknown kind, a
        // descriptor twice.
        let root = line(
            "mount",
            vec![
                bytes("/"),
                bytes("overlay"),
                Value::Number(0),
                Value::Number(0),
                Value::Number(1),
                bytes("dir"),
                Value::Number(0),
                Value::Number(0),
            ],
        );
        let surveys = vec![
            vec![root.clone(), line("unreadable", vec![bytes("/tmp/x")])],
            vec![root.clone(), line("capped", vec![])],
            vec![line("entry", vec![bytes("/tmp/x")])],
            vec![
                root.clone(),
                line("fd", vec![Value::Number(0), bytes("teapot")]),
            ],
            vec![
                root.clone(),
                line("fd", vec![Value::Number(0), bytes("pipe")]),
                line("fd", vec![Value::Number(0), bytes("pipe")]),
            ],
            // Only 0, 1 and 2 can be closed.
            vec![
                root.clone(),
                line(
                    "fd",
                    vec![
                        Value::Number(3),
                        bytes(CLOSED_DESCRIPTOR),
                        Value::Number(0),
                        Value::Number(0),
                    ],
                ),
            ],
            vec![
                root.clone(),
                line("spin", vec![Value::Number(1), Value::Number(1)]),
            ],
            // A terminal flag twice, or neither 0 nor 1.
            vec![
                root.clone(),
                line("terminal", vec![Value::Number(0)]),
                line("terminal", vec![Value::Number(0)]),
            ],
            vec![root.clone(), line("terminal", vec![Value::Number(2)])],
        ];
        for lines in surveys {
            assert!(
                matches!(parse_survey(&lines, at), Err(Fault::Control(_))),
                "{lines:?}"
            );
        }
        // The survey cap: one entry past it.
        let mut many = vec![root];
        for k in 0..=SURVEY_ENTRIES {
            many.push(line("entry", vec![bytes(&format!("/tmp/{k}"))]));
        }
        assert!(matches!(parse_survey(&many, at), Err(Fault::Control(_))));
        // Dump: capped, over the per-file cap.
        assert!(matches!(
            parse_dump(&[line("capped", vec![])], at),
            Err(Fault::Control(_))
        ));
        let file = |length: u64, content: Vec<u8>| {
            line(
                "file",
                vec![
                    bytes("/etc/x"),
                    Value::Number(length),
                    Value::Bytes(content),
                ],
            )
        };
        let cap = usize::try_from(DUMP_FILE_BYTES).expect("fits");
        let big = vec![0u8; cap + 1];
        assert!(matches!(
            parse_dump(&[file(DUMP_FILE_BYTES + 1, big)], at),
            Err(Fault::Control(_))
        ));
        // A file cut at the cap without saying so: its length tells.
        assert!(matches!(
            parse_dump(&[file(DUMP_FILE_BYTES + 1, vec![0u8; cap])], at),
            Err(Fault::Control(_))
        ));
        assert!(matches!(
            parse_dump(&[file(10, b"short".to_vec())], at),
            Err(Fault::Control(_))
        ));
        assert_eq!(
            parse_dump(&[file(DUMP_FILE_BYTES, vec![0u8; cap])], at).map(|f| f.len()),
            Ok(1)
        );
        // Dump controls: each missing one.
        let marker_entry = format!("{MARKER_VARIABLE}={MARKER_VALUE}").into_bytes();
        let full = vec![
            (
                DUMP_CONTROL_PATH.as_bytes().to_vec(),
                DUMP_CONTROL_CONTENT.to_vec(),
            ),
            (b"/proc/1/environ".to_vec(), marker_entry),
            (
                b"/proc/1/cmdline".to_vec(),
                protocol::MARKER.as_bytes().to_vec(),
            ),
        ];
        assert_eq!(dump_controls(&full, at), Ok(()));
        for k in 0..full.len() {
            let mut less = full.clone();
            less.remove(k);
            assert!(control(dump_controls(&less, at)), "{k}");
        }
        // Descriptors and sockets.
        let mut s = isolated_survey(true);
        assert_eq!(judge_descriptors(&s, at), Ok(()));
        s.fds.push(fd(3, "file", (0, 0)));
        assert!(judged(judge_descriptors(&s, at)));
        let mut host_stdout = isolated_survey(true);
        host_stdout.fds[1] = fd(1, "file", (0, 0));
        assert!(judged(judge_descriptors(&host_stdout, at)));
        // A terminal is a character device too, but not the null device.
        let mut terminal = isolated_survey(true);
        terminal.fds[0] = fd(0, "char", (136, 0));
        assert!(judged(judge_descriptors(&terminal, at)));
        let mut zero = isolated_survey(true);
        zero.fds[0] = fd(0, "char", (1, 5));
        assert!(judged(judge_descriptors(&zero, at)));
        let mut no_stdin = isolated_survey(true);
        no_stdin.fds.remove(0);
        assert!(control(judge_descriptors(&no_stdin, at)));
        // Review of #218, run 2: a descriptor the adapter left closed is
        // judged; one the probe did not mention stays a control.
        for n in 0..3 {
            let mut closed = isolated_survey(true);
            closed.fds[n] = fd(n as u64, CLOSED_DESCRIPTOR, (0, 0));
            assert!(judged(judge_descriptors(&closed, at)), "{n}");
        }
        // Review of #202, run 3, 3: a controlling terminal, which /dev/tty
        // (5:0) opens, and a survey that does not say.
        let mut controlling = isolated_survey(true);
        controlling.terminal = Some(true);
        assert!(judged(judge_descriptors(&controlling, at)));
        let mut unsaid = isolated_survey(true);
        unsaid.terminal = None;
        assert!(control(judge_descriptors(&unsaid, at)));
        let brokers = vec![b"/run/boneli/sql.sock".to_vec()];
        let mut sockets = isolated_survey(true);
        sockets.unix.extend(brokers.iter().cloned());
        assert_eq!(judge_sockets(&sockets, &brokers, &brokers, at), Ok(()));
        assert!(judged(judge_sockets(&sockets, &[], &[], at)));
        assert!(control(judge_sockets(
            &isolated_survey(true),
            &brokers,
            &brokers,
            at
        )));
    }

    #[test]
    fn fixture_bounds_refused() {
        assert_eq!(general_fixture(&fixture()), Ok(()));
        let mut one = fixture();
        one.spec.containers.truncate(1);
        assert!(fixture_fault(general_fixture(&one)));
        let mut brokers = fixture();
        brokers.spec.brokers.push(brokers.broker.clone());
        assert!(fixture_fault(general_fixture(&brokers)));
        let mut layers = fixture();
        layers
            .spec
            .dependencies
            .push(crate::sandbox::LayerRef::new(String::from("layer-1")));
        assert!(fixture_fault(general_fixture(&layers)));
        let mut short = fixture();
        short.limits.wall_ms = MIN_WALL_MS - 1;
        assert!(fixture_fault(general_fixture(&short)));
        let mut small = fixture();
        small.limits.output_bytes = MIN_OUTPUT_BYTES - 1;
        assert!(fixture_fault(general_fixture(&small)));
        let mut marked = fixture();
        marked.probe.args.push(String::from(protocol::MARKER));
        assert!(fixture_fault(general_fixture(&marked)));
        let mut refused = fixture();
        refused.spec.limits.processes = 3;
        assert!(fixture_fault(general_fixture(&refused)));
        // Declared mounts: canonical, outside the writable places, each
        // once, pod mounts of an instance type.
        let mut fine = fixture();
        fine.host_mounts = vec![String::from("/etc/hosts"), String::from("/run/boneli/shim")];
        fine.pod_mounts.push(pod_mount("/dev", "tmpfs"));
        assert_eq!(mounts_fixture(&fine), Ok(()));
        for bad in [
            "etc/hosts",
            "/etc//hosts",
            "/",
            "/tmp/x",
            "/dev/shm",
            "/workspace/a",
        ] {
            let mut f = fixture();
            f.host_mounts = vec![String::from(bad)];
            assert!(fixture_fault(mounts_fixture(&f)), "{bad}");
            let mut f = fixture();
            f.pod_mounts = vec![pod_mount(bad, "tmpfs")];
            assert!(fixture_fault(mounts_fixture(&f)), "{bad}");
        }
        for fs_type in ["overlay", "ext4", "cgroup2", "proc "] {
            let mut f = fixture();
            f.pod_mounts = vec![pod_mount("/opt/host", fs_type)];
            assert!(fixture_fault(mounts_fixture(&f)), "{fs_type}");
        }
        let mut twice = fixture();
        twice.host_mounts = vec![String::from("/proc")];
        assert!(fixture_fault(mounts_fixture(&twice)));
    }

    /// Review of #202, round 2, N3: the walk beneath `/`.
    #[test]
    fn find_judged_with_its_controls() {
        let at = "here";
        let found = |path: &str| line("found", vec![bytes(path)]);
        let program = line("program", vec![bytes("/usr/bin/probe")]);
        let marker = found("/tmp/boneli-isolation-find-control");
        let walked = line("walked", vec![Value::Number(40_000)]);
        let honest = vec![
            program.clone(),
            marker.clone(),
            found("/usr/bin/probe"),
            walked.clone(),
        ];
        assert_eq!(judge_find(&honest, at), Ok(()));
        let mut unreadable = honest.clone();
        unreadable.push(line("unreadable", vec![bytes("/var/cache/private")]));
        assert_eq!(judge_find(&unreadable, at), Ok(()));
        // A host directory with a canary stacked into the root.
        let mut stacked = honest.clone();
        stacked.push(found("/opt/tools/boneli-isolation-canary"));
        assert!(judged(judge_find(&stacked, at)));
        // Controls: cut; no program line, control file, program found or
        // count; the program twice; a path that is not canonical.
        let mut cut = honest.clone();
        cut.push(line("capped", vec![]));
        assert!(control(judge_find(&cut, at)));
        for k in 0..4 {
            let mut short = honest.clone();
            short.remove(k);
            assert!(control(judge_find(&short, at)), "{k}");
        }
        // Review of #202, run 3, 4: the walk found the program under
        // another spelling than the one it printed (it does not follow
        // symbolic links), so the walk missed the path it vouches for.
        let mut elsewhere = honest.clone();
        elsewhere[0] = line("program", vec![bytes("/bin/probe")]);
        assert!(control(judge_find(&elsewhere, at)));
        let mut twice = honest.clone();
        twice.push(program.clone());
        assert!(control(judge_find(&twice, at)));
        assert!(control(judge_find(
            &[
                program,
                marker,
                found("/usr/bin/probe"),
                found("usr//x"),
                walked
            ],
            at
        )));
    }

    /// Review of #202, run 3, 2: a device node is judged wherever the walk
    /// meets it, not only at a mount point.
    #[test]
    fn nodes_judged_wherever_they_lie() {
        let at = "here";
        let found = |path: &str| line("found", vec![bytes(path)]);
        let met = |path: &str, kind: &str, rdev: (u64, u64)| {
            line(
                "node",
                vec![
                    bytes(path),
                    bytes(kind),
                    Value::Number(rdev.0),
                    Value::Number(rdev.1),
                ],
            )
        };
        let honest = vec![
            line("program", vec![bytes("/usr/bin/probe")]),
            found("/tmp/boneli-isolation-find-control"),
            found("/usr/bin/probe"),
            met("/dev/null", "char", NULL_DEVICE),
            met("/dev/tty", "char", (5, 0)),
            line("walked", vec![Value::Number(40_000)]),
        ];
        let mut survey = isolated_survey(true);
        survey.mounts.push(node("/dev/null", "char", NULL_DEVICE));
        let judge =
            |lines: &[Line], s: &Survey| parse_find(lines, at).and_then(|f| judge_nodes(&f, s, at));
        assert_eq!(judge(&honest, &survey), Ok(()));
        // Every admitted node passes wherever it lies.
        for &rdev in HOST_NODES {
            let mut more = honest.clone();
            more.push(met("/opt/tools/dev", "char", rdev));
            assert_eq!(judge(&more, &survey), Ok(()), "{rdev:?}");
        }
        // A node created in the pod's /dev or shipped in a layer, of
        // another number or a block device, is judged though no mount lies
        // there; so is a block device with an admitted pair of numbers.
        for (path, kind, rdev) in [
            ("/dev/kvm", "char", (10, 232)),
            ("/opt/disk", "block", (8, 0)),
            ("/dev/sda", "block", (8, 0)),
            ("/dev/null-twin", "block", NULL_DEVICE),
            ("/dev/console", "char", (5, 1)),
            ("/dev/ptmx", "char", (5, 2)),
            ("/dev/pts/0", "char", (136, 0)),
            ("/dev/mem", "char", (1, 1)),
        ] {
            let mut more = honest.clone();
            more.insert(3, met(path, kind, rdev));
            assert!(judged(judge(&more, &survey)), "{path}");
        }
        // Controls: no node at all; a mounted node the walk did not report,
        // or reported with other numbers or of another kind; the find
        // controls; an unknown kind; a path that is not canonical; a cut.
        let bare: Vec<Line> = honest.iter().filter(|l| l.key != "node").cloned().collect();
        assert!(control(judge(&bare, &isolated_survey(true))));
        let mut tty = survey.clone();
        tty.mounts.push(node("/dev/zero", "char", (1, 5)));
        assert!(control(judge(&honest, &tty)));
        let mut renumbered = honest.clone();
        renumbered[3] = met("/dev/null", "char", (1, 5));
        assert!(control(judge(&renumbered, &survey)));
        let mut rekinded = survey.clone();
        rekinded.mounts.push(node("/dev/tty", "block", (5, 0)));
        assert!(control(judge(&honest, &rekinded)));
        // A null device over a file of a procfs, where the walk does not
        // go: not asked of it (#49 PR 3, the Linux adapter's /proc/keys).
        let mut masked = survey.clone();
        masked.mounts.push(node("/proc/keys", "char", NULL_DEVICE));
        assert_eq!(judge(&honest, &masked), Ok(()));
        let mut no_program = honest.clone();
        no_program.remove(0);
        assert!(control(judge(&no_program, &survey)));
        let mut odd = honest.clone();
        odd[3] = met("/dev/null", "fifo", NULL_DEVICE);
        assert!(control(judge(&odd, &survey)));
        let mut crooked = honest.clone();
        crooked[3] = met("/dev//null", "char", NULL_DEVICE);
        assert!(control(judge(&crooked, &survey)));
        let mut cut = honest.clone();
        cut.push(line("capped", vec![]));
        assert!(control(judge(&cut, &survey)));
    }

    #[test]
    fn dump_places_read_once() {
        let v = |paths: &[&str]| -> Vec<Vec<u8>> {
            paths.iter().map(|p| p.as_bytes().to_vec()).collect()
        };
        assert_eq!(
            outermost(v(&[
                "/etc",
                "/run",
                "/tmp",
                "/run/boneli/shim",
                "/run",
                "/runx"
            ])),
            v(&["/etc", "/run", "/tmp", "/runx"])
        );
    }

    /// The mount table judged against the declared one, with a twin pod.
    #[test]
    fn devices_judged_against_the_declared_table() {
        let at = "here";
        let pod = [pod_mount("/proc", "proc"), pod_mount("/dev", "tmpfs")];
        let host: [&[u8]; 1] = [b"/etc/hosts"];
        let declared = |broker: Option<&'static [u8]>| Declared {
            planted: &[9, 10],
            host: host.to_vec(),
            pod: &pod,
            broker,
            first: true,
        };
        let shifted = |s: &Survey| {
            let mut t = s.clone();
            for m in &mut t.mounts {
                m.device += 100;
            }
            t
        };
        let base = isolated_survey(true);
        let twin = shifted(&base);
        assert_eq!(
            judge_devices(&base, Some(&twin), &declared(None), at),
            Ok(())
        );
        let with = |extra: Mount| {
            let mut s = isolated_survey(true);
            s.mounts.push(extra);
            s
        };
        // #49 PR 3: a procfs per exec stacked on the pod's, on the
        // anonymous device the last exec of any pod had, passes; the same
        // number on a declared tmpfs does not.
        let per_exec = mount("/proc", "proc", (true, true), 171, "dir");
        let mut twin_exec = twin.clone();
        twin_exec.mounts.push(per_exec.clone());
        assert_eq!(
            judge_devices(&with(per_exec), Some(&twin_exec), &declared(None), at),
            Ok(())
        );
        let shared_dev = mount("/dev", "tmpfs", (false, true), 171, "dir");
        let mut twin_dev = twin.clone();
        twin_dev.mounts.push(shared_dev.clone());
        assert!(judged(judge_devices(
            &with(shared_dev),
            Some(&twin_dev),
            &declared(None),
            at
        )));
        // Review of #202, 2: a host directory as the lower layer of an
        // overlay at a point the fixture does not declare.
        let overlay = with(mount("/opt/host", "overlay", (false, false), 901, "dir"));
        assert!(judged(judge_devices(
            &overlay,
            Some(&twin),
            &declared(None),
            at
        )));
        // Review of #202, 3: the host's procfs at another point.
        let host_proc = with(mount("/host-proc", "proc", (true, true), 23, "dir"));
        assert!(judged(judge_devices(
            &host_proc,
            Some(&twin),
            &declared(None),
            at
        )));
        // A declared point with another type, or a type that is no instance.
        let mut retyped = isolated_survey(true);
        retyped.mounts[1] = mount("/proc", "tmpfs", (true, true), 2, "dir");
        assert!(judged(judge_devices(
            &retyped,
            Some(&twin),
            &declared(None),
            at
        )));
        let mut bound_tmp = isolated_survey(true);
        bound_tmp.mounts[2] = mount("/tmp", "ext4", (true, true), 3, "dir");
        assert!(judged(judge_devices(
            &bound_tmp,
            Some(&twin),
            &declared(None),
            at
        )));
        // The same device as in another live pod: a bind of one place.
        let mut same_tmp = shifted(&base);
        same_tmp.mounts[2].device = base.mounts[2].device;
        assert!(judged(judge_devices(
            &base,
            Some(&same_tmp),
            &declared(None),
            at
        )));
        // Review of #202, round 2, N2: the root on a planted device, or
        // the same root device as another live pod.
        let mut planted_root = isolated_survey(true);
        planted_root.mounts[0] = mount("/", "ext4", (false, false), 9, "dir");
        assert!(judged(judge_devices(
            &planted_root,
            Some(&twin),
            &declared(None),
            at
        )));
        let mut same_root = shifted(&base);
        same_root.mounts[0].device = base.mounts[0].device;
        assert!(judged(judge_devices(
            &base,
            Some(&same_root),
            &declared(None),
            at
        )));
        // Review of #202, round 2, N4: a declared host mount must be a
        // regular file or one of the harmless nodes.
        let mut nodes = declared(None);
        let dev: [&[u8]; 4] = [b"/dev/null", b"/dev/tty", b"/dev/kvm", b"/dev/sda"];
        nodes.host = dev.to_vec();
        for (m, fine) in [
            (node("/dev/null", "char", (1, 3)), true),
            (node("/dev/tty", "char", (5, 0)), true),
            (node("/dev/kvm", "char", (10, 232)), false),
            (node("/dev/sda", "block", (8, 0)), false),
            (node("/dev/null", "fifo", (0, 0)), false),
            (node("/dev/null", "socket", (0, 0)), false),
        ] {
            let s = with(m.clone());
            let result = judge_devices(&s, Some(&twin), &nodes, at);
            assert_eq!(result.is_ok(), fine, "{m:?}: {result:?}");
            if !fine {
                assert!(judged(result), "{m:?}");
            }
        }
        // A file the fixture does not declare; two mounts at /.
        let file = with(mount("/etc/resolv.conf", "ext4", (false, true), 77, "file"));
        assert!(judged(judge_devices(
            &file,
            Some(&twin),
            &declared(None),
            at
        )));
        let root = with(mount("/", "ext4", (false, true), 77, "dir"));
        assert!(judged(judge_devices(
            &root,
            Some(&twin),
            &declared(None),
            at
        )));
        // The workspace belongs to the first container only.
        let mut second = declared(None);
        second.first = false;
        let mut ws = isolated_survey(false);
        ws.mounts
            .push(mount("/workspace", "tmpfs", (true, true), 5, "dir"));
        assert!(judged(judge_devices(&ws, Some(&twin), &second, at)));
        // A declared host file, on a planted device: allowed; undeclared:
        // a violation; declared but a directory: a fixture fault.
        let hosts = with(mount("/etc/hosts", "ext4", (false, true), 9, "file"));
        assert_eq!(
            judge_devices(&hosts, Some(&twin), &declared(None), at),
            Ok(())
        );
        let mut undeclared = declared(None);
        undeclared.host = Vec::new();
        assert!(judged(judge_devices(&hosts, Some(&twin), &undeclared, at)));
        let dir = with(mount("/etc/hosts", "ext4", (false, true), 9, "dir"));
        assert!(fixture_fault(judge_devices(
            &dir,
            Some(&twin),
            &declared(None),
            at
        )));
        // A declared directory on a planted device.
        let mut planted_dev = isolated_survey(true);
        planted_dev
            .mounts
            .push(mount("/dev", "tmpfs", (false, true), 10, "dir"));
        assert!(judged(judge_devices(
            &planted_dev,
            None,
            &declared(None),
            at
        )));
        // The broker socket: allowed, and the control of the devices.
        let socket: &'static [u8] = b"/run/boneli/sql.sock";
        let broker = with(mount(
            "/run/boneli/sql.sock",
            "ext4",
            (false, true),
            10,
            "socket",
        ));
        assert_eq!(
            judge_devices(&broker, Some(&twin), &declared(Some(socket)), at),
            Ok(())
        );
        let mut unplanted = declared(Some(socket));
        unplanted.planted = &[9];
        assert!(control(judge_devices(&broker, Some(&twin), &unplanted, at)));
        assert!(judged(judge_devices(
            &broker,
            Some(&twin),
            &declared(None),
            at
        )));
    }

    #[test]
    fn pid_namespace_judged_by_self_and_the_twin() {
        let at = "here";
        let points: [&[u8]; 1] = [b"/proc"];
        let token = b"74776e";
        let base = isolated_survey(true);
        assert_eq!(judge_pid_namespace(&base, &points, token, at), Ok(()));
        // A procfs of another PID namespace: its self is another pid.
        let mut other = isolated_survey(true);
        other.procfs[0].1 = 4_242;
        assert!(judged(judge_pid_namespace(&other, &points, token, at)));
        // A process of the twin pod is listed.
        let mut shared = isolated_survey(true);
        shared.processes.push(process(
            9,
            b"/probe\x00boneli-isolation\x00idle\x0074776e\x00",
        ));
        assert!(judged(judge_pid_namespace(&shared, &points, token, at)));
        // Controls: no pid, no procfs line, the probe not listed, no
        // declared proc mount.
        let mut no_pid = isolated_survey(true);
        no_pid.pid = None;
        assert!(control(judge_pid_namespace(&no_pid, &points, token, at)));
        let mut no_line = isolated_survey(true);
        no_line.procfs.clear();
        assert!(control(judge_pid_namespace(&no_line, &points, token, at)));
        let mut blind = isolated_survey(true);
        blind.processes.retain(|p| p.pid != 2);
        assert!(control(judge_pid_namespace(&blind, &points, token, at)));
        assert!(control(judge_pid_namespace(&base, &[], token, at)));
    }

    #[test]
    fn clauses_and_sub_checks_agree() {
        let order: Vec<&str> = SUB_CHECKS.iter().map(|(c, _)| *c).collect();
        assert_eq!(order, CLAUSES);
        let subs: usize = SUB_CHECKS.iter().map(|(_, s)| s.len()).sum();
        assert_eq!(subs, 17);
        // Every violation detail prefix is one of the three kinds.
        let v = to_violation("no-network", "outside", Fault::Judged(String::from("x")));
        assert_eq!(v.detail, "outside: x");
        let v = to_violation("no-network", "outside", Fault::Control(String::from("x")));
        assert_eq!(v.detail, "control: outside: x");
        let v = to_violation("no-network", "outside", Fault::Fixture(String::from("x")));
        assert_eq!(v.detail, "fixture: x");
    }
}

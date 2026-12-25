//! [`ReplicaPods`]: the `Replica` port over the `ImageStore`, `Sandbox`
//! and `DataSnapshot` ports (#13, part 3; ADR-058, D9), the way
//! `boneli-data-postgres` is built over `Sandbox`.
//!
//! - **prepare** loads the configuration (every refusal before any pod),
//!   fetches the operator's artifacts of this platform on the runner
//!   through the composition root's `Dial`, each pinned by its length and
//!   SHA-256 (ADR-070, D3; any failure ends it before any pull or pod),
//!   pulls every image with the configuration's origin (every pull an
//!   operator exemption let in is in the report, whatever the result;
//!   ADR-072, D1), creates a `Prepare` pod of the first container with
//!   the egress broker, places each artifact into its `/tmp` and reads it
//!   back to check it again (ADR-070, D4), lists the
//!   `discover` directories the workspace carries, runs the steps through
//!   the shim
//!   (`<shim> --forward egress=<port> -- <program>`, with the proxy
//!   variables pointing at the shim's port; ADR-050), finds the `discover`
//!   directories the steps created, seals them with the explicit paths and
//!   destroys the pod. A configuration without egress takes no broker and
//!   runs its steps without the shim.
//! - **open** pulls every image again and requires the root filesystems
//!   and, per container, the exemptions of `prepare`, creates an `Agent`
//!   or `Verify` pod of every container with the sealed layer, starts the
//!   services and polls each health
//!   command (a declared server through the data adapter's shell with
//!   [`crate::server_start`], so its container needs `initdb`, `postgres`
//!   and `pg_isready` in `bin`, ADR-097), locks the database server (below) or, in any other pod,
//!   reads its data directory, runs the setup steps, builds the seed
//!   database with the data steps, loads it as the snapshot through
//!   `DataSnapshot`, drops the
//!   seed and applies ADR-048's sizing rule to the file system of the
//!   server's data directory before any copy. Any failure destroys the
//!   pod. A `Verify` pod, and an `Agent` pod with the tally's broker (the
//!   env builder's counted and P1 pods), is refused, before it exists,
//!   when a service runs in the first container, which holds the
//!   workspace (ADR-079, D1; ADR-086, D1). The first container of such a
//!   pod gets its scratch storage emptied
//!   twice (#299, ADR-086): right after the setup steps and again once the
//!   open is done, each one exec of [`RESET_SCRIPT`] under the tool limits,
//!   which empties `/tmp` and `/dev/shm`, refuses a System V IPC object
//!   and makes the configuration's scratch folders again; any other end
//!   fails the open as `Setup` and destroys the pod, with none of the
//!   script's output in the detail. Any other `Agent` pod keeps what its
//!   open wrote. Such a pod also has its database server locked (#324,
//!   ADR-092): it is refused, before it exists, when a service runs
//!   outside `[data] container` or without `[data]` (D5); right after the
//!   services are healthy, before any code of the tree runs, one exec of
//!   [`LOCK_SCRIPT`] as the data role renames the superuser out of the
//!   way, leaves the data role's name to a role with `LOGIN CREATEDB` and
//!   nothing else, turns autovacuum off for the server's life (ADR-094,
//!   D6), ends every other client session and prints the data
//!   directory (D1, D6); after the data steps one exec as the data role
//!   checks that it cannot run a program and ends every other client
//!   session again (D4). Right after the reset that follows setup, and
//!   at the end of that exec after the data steps, the data role ends
//!   every other client session and checks what it left on the server
//!   outside the template (#329, ADR-094): no setting of its own, no
//!   database but the seed (none after setup), nothing it owns in any
//!   other database, no prepared transaction and no database near
//!   wraparound, after waiting until no other process is attached to a
//!   database. Any other end of any
//!   of them fails the open as `Data` and destroys the pod.
//!   **open_checked** opens a `Verify` pod the same way and runs
//!   every declared check at its time (ADR-075, D3): one with
//!   `after_setup = false` right after the create, before any service
//!   starts and before any setup or data step, so no code of the
//!   workspace has run when it reads the tree; one with `after_setup =
//!   true` right after the setup steps and the first reset, before the
//!   data steps. **probe_checks** resets after setup only when a check
//!   after setup follows, and not again: its pod ends after that check.
//! - **open_agent** (ADR-098, D2) opens the `Agent` pod of one agent job:
//!   the composition root's extra layers mounted read-only after the
//!   sealed one (the Claude Code binary's), the job's own memory and
//!   processes added to `[limits.run]`, refused before it exists when a
//!   service runs in the first container, and its scratch storage emptied
//!   after setup and at the end of the open as a `Verify` pod's, so no
//!   process an exec of the open started is alive and nothing reaches the
//!   first container's `/tmp` when it returns. Its database server keeps
//!   the superuser (ADR-092, D3). **agent_environment** renders
//!   `[agent] environment` with a run's copy, made on its first use.
//! - **run_data** and **test** make the run's copy on its first use, at most
//!   `max_live_copies` of them. Before every suite command the report path
//!   is removed, and after it the report is read with `cat` under
//!   `[tests] report_bytes` (ADR-058, D7): a suite is never judged on a
//!   report an earlier suite or run left.
//!   A `Suite` selection runs that suite's baseline command alone, with
//!   this platform's exclusion arguments, and judges it as a baseline of
//!   that suite (ADR-072, D4).
//!   A check is one exec in the first container, with its own variables
//!   and limits; its exit is classified by its failure exit, and it takes
//!   no copy and touches no report (ADR-075, D2). **code_checks** and
//!   **runner_paths** read the prepared configuration; the runner paths
//!   include each check's paths (D1).
//! - **plant** writes each file with one exec in the first container,
//!   [`PLANT_SCRIPT`] under `/bin/sh` with the content in the variable
//!   `C` and the path as `$1`: a private temporary file linked to the
//!   path, so any entry already there fails the exec, and the files after
//!   a failure are not written (ADR-072, D4). Consecutive empty files (the
//!   counted runs' tokens, #303) take one exec of [`PLANT_EMPTY_SCRIPT`]
//!   per [`PLANT_BATCH_BYTES`] of path arguments and their pointers, the
//!   same rule applied to each path in order (ADR-082, D4).
//! - **export** is the sandbox's export of the pod's workspace, without
//!   the dependency layers; **suites** and **adopt** load the
//!   configuration under the adapter's rules, and adopt renders it in
//!   canonical form ([`crate::render`], ADR-072, D5).
//! - **close** removes the copies and always destroys the pod.
//!
//! Everything read back from a pod (reports, discovery, sizes, command
//! output in details) is hostile: bounded by the exec's output limit, read
//! by the strict readers of [`crate::junit`] and [`crate::readback`], and
//! escaped and cut in every detail.
//!
//! **What the first container must have**: `/bin/rm` and `/bin/cat` (the
//! report path), `/usr/bin/find` when the configuration discovers
//! (ADR-058, D9), `/bin/sh`, `/bin/mktemp` and `/bin/ln` to plant files
//! (ADR-072, D4), `/bin/sh`, `/bin/mkdir` and `base64` when it declares
//! artifacts (ADR-070, D4), and `/bin/sh`, `base64` and `head` when its
//! code checks are probed (ADR-080, D3); `base64` and `head` in `/usr/bin`
//! or `/bin`; and for every `Verify` pod `/bin/sh`, with `find`, `chmod`,
//! `mkdir` and `head` in `/usr/bin` or `/bin` (the scratch reset,
//! ADR-086), whose absence fails the open as `Setup`. A missing one fails
//! the first exec that needs it, named in the detail. The database container must have the shell the data adapter
//! is built with, and `psql` and `stat` on the data environment's `PATH`;
//! its server must accept the data role as a superuser when a locked pod
//! opens (ADR-092, D1), and in a locked pod setup and the data steps must
//! leave on it no setting of the data role's own, no database but the
//! seed and nothing the role owns in another database (ADR-094, D1).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    Adoption, AgentPolicy, Broker, CODE_CHECK_TAIL_BYTES, CheckCommand, CodeCheck,
    CodeCheckOutcome, CodeCheckRun, Command, ContainerName, ContainerSpec, DataSnapshot,
    DatabaseCopy, ExcludedFiles, ExecResult, ExitStatus, FaultOrigin, GateInputs, ImageError,
    ImageExemption, ImageOrigin, ImageRef, ImageStore, LayerRef, Limits, NamedFiles, Phase,
    PodLimits, PrepareReport, PreparedId, ProbeFile, ProbedChecks, PulledExemption, RelativePath,
    Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RunData, Sandbox, SandboxError, SandboxId,
    SandboxSpec, Selection, SnapshotId, SnapshotSource, SuiteInfo, TALLY_BROKER, TestReport,
    WorkspaceBytes, WorkspaceExport, cap_detail, output_names, overlapping_paths, plant_problem,
};
use boneli_domain::RunId;
use boneli_https::{Dial, Sha256};

use crate::artifact::{self, ArtifactTimeouts, Fetch};
use crate::config::{
    Arch, Argv, Artifact, CodeCheckSpec, Config, Container, Data, Environment,
    LOCKED_DATA_ENVIRONMENT, LoadPolicy, ServiceRun, Source, Step, Suite, load, steps_in,
};
use crate::junit::WORKSPACE_PREFIX;
use crate::placement::{self, NAME, PLACE_APPEND, PLACE_START};
use crate::readback;
use crate::render;
use crate::server_lock::{self, DATA_DIRECTORY, LOCK_SCRIPT};
use crate::server_start;
use crate::template::{Placeholder, Template, Values, escape_for_detail};
use crate::verdict::{self, SuiteOutput};

/// The broker the shim forwards the egress port to (ADR-050, D6): the
/// composition root's egress proxy, started with [`Replica::egress`].
pub const EGRESS_BROKER: &str = "egress";

/// Removes the report path before a suite command (ADR-058, D7).
pub const RM: &str = "/bin/rm";

/// Reads the report back: the pod adapter cannot use `copy_out`, which
/// reads only the workspace, and the report lies under `/tmp`.
pub const CAT: &str = "/bin/cat";

/// Finds the `discover` directories of a prepared workspace.
pub const FIND: &str = "/usr/bin/find";

/// The time between the starts of two health tries.
pub const HEALTH_INTERVAL_MS: u64 = 500;

/// The wall limit of one health try, or the time left of `health_ms` where
/// that is shorter: `pg_isready` answers in milliseconds, and a try that
/// hangs is a failed try, not the end of the wait (a hang bound, not a
/// target).
pub const HEALTH_TRY_WALL_MS: u64 = 10_000;

/// The output limit of a health try and of the adapter's own small
/// commands (`rm`, the size and free-space queries): each prints a line.
pub const SMALL_OUTPUT_BYTES: u64 = 65_536;

/// The wall limit of `rm` and `cat` on the report path: `cat` of the
/// largest report the format allows, 256 MiB, takes about a second (a hang
/// bound, not a target).
pub const TOOL_WALL_MS: u64 = 120_000;

/// The wall limit of the discovery: one `find` over the prepared
/// workspace, whose node count the seal caps bound (ADR-057).
pub const DISCOVER_WALL_MS: u64 = 600_000;

/// The output limit of the discovery: 1,025 entries of a whole argument's
/// 4,096 bytes plus `./` and the NUL, so that one entry past the bound of
/// 1,024 still reaches the reader and is refused there by count.
pub const DISCOVER_OUTPUT_BYTES: u64 = 1_025 * 4_099;

/// How much of a command's output an error detail carries, from its end.
pub const TAIL_BYTES: usize = 4_096;

/// The script of the adapter's own SQL in the database container: psql
/// with no start-up file, quiet, unaligned, stopping at the first error.
/// `$1` is the database to connect to, `$2` the SQL.
pub const PSQL_SCRIPT: &str = "exec psql -X -q -A -t -v ON_ERROR_STOP=1 -d \"$1\" -c \"$2\"";

/// The free space of the file system that holds `$1`, the server's data
/// directory: blocks free to an unprivileged user and the block size.
pub const STAT_SCRIPT: &str = "exec stat -f -c '%a %S' -- \"$1\"";

/// The shell of a planted file (ADR-072, D4): `$1` is its absolute path
/// under `/workspace`, `$C` its content. Anything at the path fails it
/// before a write: `-e` sees a file, a directory, a FIFO and a link to
/// anything that exists, `-L` a dangling link. The content then goes into
/// a private temporary file beside the path, written through the one open
/// that creates it, so no second open by name follows that a FIFO put
/// there could hold until the wall limit (review run 3 of #317, finding
/// 2): `mktemp -u` draws a name without creating it, anything at that
/// name fails the script, and the shell's `>` under `noclobber` (`set
/// -C`) creates the name with `O_EXCL` when it does not exist (dash and
/// bash, mode 0600 under the umask), so a regular file or a FIFO that
/// appeared in between fails the write. Both shells open a FIFO or a
/// device that is there at their own look without `O_EXCL`, so the
/// script's look comes first; the window from it to the create needs the
/// drawn name, which no process of the pod can read: it is in no argument
/// or environment, and in the directory only once it is created. The
/// temporary file of the script before (`mktemp` creating it, then a
/// second open by name) was in the directory before the write, where a
/// pod process could swap it for a FIFO. `ln` then links that file
/// to the path: `link(2)` fails on any entry, so one that appeared after
/// the check fails it too. A directory or a link to one that appeared in
/// between would take the link inside it, so the path must then be a
/// regular file that is the temporary one (`-ef`). A missing parent fails
/// the write. The temporary name is removed on every exit of the shell; a
/// kill by the exec's wall limit leaves it, a dot file no runner collects.
pub const PLANT_SCRIPT: &str = "umask 077; \
if [ -e \"$1\" ] || [ -L \"$1\" ]; then echo \"$0: something exists at $1\" >&2; exit 1; fi; \
t=$(/bin/mktemp -u \"${1%/*}/.boneli-plant.XXXXXXXXXX\") || exit 1; \
if [ -e \"$t\" ] || [ -L \"$t\" ]; then echo \"$0: something exists at $t\" >&2; exit 1; fi; \
trap '/bin/rm -f -- \"$t\"' EXIT; \
set -C; printf %s \"$C\" > \"$t\" || exit 1; \
/bin/ln -- \"$t\" \"$1\" || exit 1; \
if [ -f \"$1\" ] && [ ! -L \"$1\" ] && [ \"$1\" -ef \"$t\" ]; then exit 0; fi; \
echo \"$0: $1 is not the planted file\" >&2; exit 1";

/// [`PLANT_SCRIPT`] for empty files (#303, ADR-082 D4): each argument
/// from `$1` on is an absolute path under `/workspace`, and each in order
/// gets the same rule, with no content: nothing at the path, an empty
/// private temporary file from `mktemp` beside it, `ln` to the path, and
/// the path a regular file that is the temporary one; then the temporary
/// name goes. The first path that fails ends the exec, naming it, so the
/// paths before it stay planted and none after it is touched.
pub const PLANT_EMPTY_SCRIPT: &str = "umask 077; t=; \
trap '[ -z \"$t\" ] || /bin/rm -f -- \"$t\"' EXIT; \
for p do \
if [ -e \"$p\" ] || [ -L \"$p\" ]; then echo \"$0: something exists at $p\" >&2; exit 1; fi; \
t=$(/bin/mktemp \"${p%/*}/.boneli-plant.XXXXXXXXXX\") || { echo \"$0: cannot plant $p\" >&2; exit 1; }; \
/bin/ln -- \"$t\" \"$p\" || { echo \"$0: cannot plant $p\" >&2; exit 1; }; \
if [ -f \"$p\" ] && [ ! -L \"$p\" ] && [ \"$p\" -ef \"$t\" ]; then /bin/rm -f -- \"$t\"; t=; \
else echo \"$0: $p is not the planted file\" >&2; exit 1; fi; \
done";

/// The most bytes of path arguments one exec of [`PLANT_EMPTY_SCRIPT`]
/// takes (#303, ADR-082 D4), each `/workspace/<path>` charged with its
/// NUL and [`PLANT_POINTER_BYTES`] for its `argv` pointer: the
/// placement's [`placement::CHUNK_BYTES`], 98,301.
///
/// Linux takes an exec's argument and environment strings and their
/// pointers out of one budget: a quarter of the stack limit, never less
/// than 131,072 bytes (`ARG_MAX`, `bprm_stack_limits` in `fs/exec.c`), so
/// 131,072 under any stack limit up to 512 KiB. Beside the batch the exec
/// holds the program path twice (the file name the kernel copies and
/// `argv[0]`), `-c`, the script, [`PLANT_NAME`] and their four pointers,
/// 539 bytes, and no environment: the batch passes none, and neither the
/// sandbox nor this adapter adds a variable to an exec (no shim, no
/// inherited environment). 98,301 + 539 leaves 32,232 bytes under the
/// floor; `plant_batch_fits_the_kernel_floor` adds it up, and
/// `plant_batch_execs_under_a_small_stack` runs the largest batch of the
/// shortest paths on the host's kernel under a stack limit of 256 KiB. A
/// path counts at least 21 bytes (`/workspace/x`, its NUL and its
/// pointer), so a batch holds at most 4,681 paths. Cal.diy's 451 test
/// files at its pinned commit give 56,086 bytes of token paths this way
/// with ids of an assumed 26 characters (ADR-082, D4), one exec per
/// suite boundary. An exec the kernel refuses all the same (`E2BIG`)
/// fails the plant call, naming the batch; the env builder's counted run
/// then refuses the attempt at the step `Planted`.
pub const PLANT_BATCH_BYTES: usize = placement::CHUNK_BYTES;

/// What [`PLANT_BATCH_BYTES`] charges a path for its `argv` pointer: 8
/// bytes on the 64-bit targets the runner builds for.
pub const PLANT_POINTER_BYTES: usize = 8;

/// The start line of a probe file's write (ADR-080, D3): `$1`, its
/// absolute path under `/workspace`, must be a regular file and no link,
/// and is emptied in place; [`crate::placement::PLACE_APPEND`] then writes
/// its bytes. The file is one of the commit's, so it exists in the base;
/// after setup [`PROBE_LOOK`] comes first, and only a file setup left as
/// it was is written. Anything else at the path fails the line, and the
/// probe with it: never a write through a link or into a new file. The
/// file is opened once, read and write (`<>`, which never waits on a
/// FIFO), the open descriptor must be a regular file, and it is emptied
/// through `/proc/self/fd/3`, the same file, so a FIFO the pod's own
/// processes put at the path after the check fails the line at once
/// instead of holding it until its wall limit (review run 3 of #317,
/// finding 4).
pub const PROBE_START: &str = "if [ -f \"$1\" ] && [ ! -L \"$1\" ]; then exec 3<>\"$1\"; \
if [ -f /proc/self/fd/3 ]; then : > /proc/self/fd/3; exit; fi; fi; \
echo \"$0: $1 is no regular file\" >&2; exit 1";

/// One chunk of a probe file (ADR-080, D3): [`crate::placement::PLACE_APPEND`]
/// on the descriptor of a single read and write open that must be a
/// regular file, as [`PROBE_START`] (review run 3 of #317, finding 4).
/// `$1`: the file; `$2`: the chunk in base64.
pub const PROBE_APPEND: &str = "PATH=/usr/bin:/bin; \
if [ -f \"$1\" ] && [ ! -L \"$1\" ]; then exec 3<>\"$1\"; \
if [ -f /proc/self/fd/3 ]; then printf '%s' \"$2\" | base64 -d >> /proc/self/fd/3; exit; fi; fi; \
echo \"$0: $1 is no regular file\" >&2; exit 1";

/// Reads a file of the pod's whole to standard output, the suite's report
/// or a probe file read back: opened once, read and write (`<>`, which
/// never waits on a FIFO, so a file the pod's user cannot write is not
/// read), and read only when the open descriptor is a regular file; else
/// [`NOT_REGULAR`] at once. So a FIFO the pod's own processes put at the
/// path never holds the read until its wall limit, and the type is the
/// read's own, not asked again later (review run 3 of #317, finding 4).
/// Nothing at the path fails it with 1, as `cat` did; one that went
/// between the look and the open is created empty by `<>`, which the pod's
/// own processes could as well have written.
pub const READ_REGULAR: &str = "PATH=/usr/bin:/bin; \
[ -e \"$1\" ] || { echo \"$0: nothing at $1\" >&2; exit 1; }; exec 3<>\"$1\"; \
if [ -f /proc/self/fd/3 ]; then exec cat <&3 3<&-; fi; \
echo \"$0: $1 is no regular file\" >&2; exit 3";

/// [`READ_REGULAR`]'s exit for a path that is no regular file: no exit of
/// `cat` (0 or 1) nor of a shell that could not run it (2, 126, 127).
pub const NOT_REGULAR: i32 = 3;

/// Reads what setup left of a probe file (ADR-080, D3): the first `$2`
/// bytes of `$1`, its absolute path, when that is a regular file and no
/// link that the pod's user can read and write; else
/// [`PROBE_NOT_LEFT`], since setup removed it or put something else there.
/// With `$2` one more than the base bytes, a longer file differs from them
/// without passing the output limit, which would be a failed exec. `head`
/// is looked up as [`crate::placement::PLACE_APPEND`] looks up `base64`.
/// `head` reads the descriptor of one read and write open that must be a
/// regular file, as [`READ_REGULAR`] (review run 3 of #317, finding 4).
pub const PROBE_LOOK: &str = "PATH=/usr/bin:/bin; \
if [ -f \"$1\" ] && [ ! -L \"$1\" ] && [ -r \"$1\" ] && [ -w \"$1\" ]; \
then exec 3<>\"$1\"; if [ -f /proc/self/fd/3 ]; then exec head -c \"$2\" <&3 3<&-; fi; fi; \
echo \"$0: setup did not leave $1 a regular file\" >&2; exit 3";

/// [`PROBE_LOOK`]'s exit for a file setup did not leave in place: no exit
/// of `head` (0 or 1) nor of a shell that could not run it (2, 126, 127),
/// so a read that fails is never taken for a file setup changed.
pub const PROBE_NOT_LEFT: i32 = 3;

/// The name a probe file's shell runs under (`$0`).
pub const PROBE_NAME: &str = "boneli-probe";

/// The directory a probe file's path lies beneath in the first container,
/// [`WORKSPACE_PREFIX`] without its `/`: the `$2` of [`PROBE_CREATE`] and
/// [`PROBE_LOOK_ABSENT`].
pub const PROBE_ROOT: &str = "/workspace";

/// The start line of a write of a probe file the base lacks (#314,
/// ADR-091 D1): `$1`, its absolute path, must lie beneath `$2`, the
/// workspace. Each ancestor below `$2`, top down, must be a directory and
/// no link, or be missing; a missing one is made with `mkdir` and printed,
/// NUL-terminated, so the caller knows exactly which to remove. Then
/// nothing may be at `$1`, and the file is created empty under `set -C`,
/// which refuses one that appeared in between;
/// [`crate::placement::PLACE_APPEND`] then writes its bytes. A link or a
/// non-directory at an ancestor, or anything at `$1`, fails the line:
/// never a write through a link or over something that is there. `mkdir`
/// is looked up as [`PROBE_LOOK`] looks up `head`.
pub const PROBE_CREATE: &str = "PATH=/usr/bin:/bin; \
case $1 in \"$2\"/?*) ;; *) echo \"$0: $1 is not beneath $2\" >&2; exit 1;; esac; \
d=$2; r=${1#\"$2\"/}; \
while [ \"${r#*/}\" != \"$r\" ]; do d=$d/${r%%/*}; r=${r#*/}; \
if [ -L \"$d\" ]; then echo \"$0: $d is a link\" >&2; exit 1; \
elif [ -d \"$d\" ]; then :; \
elif [ -e \"$d\" ]; then echo \"$0: $d is no directory\" >&2; exit 1; \
else mkdir -- \"$d\" || exit 1; printf '%s\\0' \"$d\"; fi; done; \
if [ -e \"$1\" ] || [ -L \"$1\" ]; then echo \"$0: something is at $1\" >&2; exit 1; fi; \
set -C; : > \"$1\"";

/// The write-back of a probe file the base lacks (#314, ADR-091 D1): `$1`,
/// its absolute path, must be a regular file and no link, and is removed;
/// then each later argument, the directories [`PROBE_CREATE`] made for it
/// deepest first, is removed with `rmdir`, which fails on a directory that
/// is not empty (a check before setup wrote into it) or no directory; and
/// nothing may be at `$1` after. Any failure fails the line, so setup never
/// runs on a tree that is not the base.
pub const PROBE_REMOVE: &str = "PATH=/usr/bin:/bin; \
if [ -f \"$1\" ] && [ ! -L \"$1\" ]; then rm -f -- \"$1\" || exit 1; \
else echo \"$0: $1 is no regular file\" >&2; exit 1; fi; \
f=$1; shift; for d; do rmdir -- \"$d\" || exit 1; done; \
if [ -e \"$f\" ] || [ -L \"$f\" ]; then echo \"$0: $f is still there\" >&2; exit 1; fi";

/// Whether setup left the path of a probe file the base lacks as the base
/// has it (#314, ADR-091 D1): exit 0 when nothing is at `$1`, its absolute
/// path beneath `$2`, and every ancestor below `$2` that exists is a
/// directory and no link; else [`PROBE_NOT_LEFT`], since setup made
/// something there. A path not beneath `$2` exits 1.
pub const PROBE_LOOK_ABSENT: &str = "case $1 in \"$2\"/?*) ;; *) exit 1;; esac; \
if [ -e \"$1\" ] || [ -L \"$1\" ]; then echo \"$0: setup made $1\" >&2; exit 3; fi; \
d=$2; r=${1#\"$2\"/}; \
while [ \"${r#*/}\" != \"$r\" ]; do d=$d/${r%%/*}; r=${r#*/}; \
if [ -L \"$d\" ] || { [ -e \"$d\" ] && [ ! -d \"$d\" ]; }; \
then echo \"$0: setup made $d\" >&2; exit 3; fi; \
[ -d \"$d\" ] || exit 0; done; exit 0";

/// Which bytes of a probe file a write puts in the pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    /// The planted bytes, around the check runs.
    Planted,
    /// The base bytes, before setup.
    Base,
}

impl Written {
    fn name(self) -> &'static str {
        match self {
            Written::Planted => "planted",
            Written::Base => "base",
        }
    }
}

/// Empties the scratch storage of the first container of a `Verify` pod
/// or a pod with the tally's broker (#299, ADR-086 D1, D3): run as `/bin/sh -c RESET_SCRIPT boneli-reset
/// /tmp /dev/shm /proc/sysvipc <folder>...`. For each of the two roots it
/// gives every folder beneath it that lacks them its owner's rights, one
/// at a time as `find` reaches it (`\;`, so a folder opens before `find`
/// reads it), removes everything beneath it without following a link and
/// without leaving its file system, and requires it to be an empty folder
/// (exit 3). Then each System V IPC list (`$3/shm`, `msg`, `sem`) must
/// hold its header line alone, read by the shell itself (exit 4; a list
/// the kernel lacks passes). Last it makes each folder, its parents
/// included, mode 0755 (exit 5). Exit 6: a tool it needs is missing. It
/// prints nothing, on success or failure: the names beneath the roots
/// are the workload's text. `find`, `chmod`, `mkdir` and `head` are
/// looked up in `/usr/bin` and `/bin`, and only operators GNU and BusyBox
/// `find` share are used.
pub const RESET_SCRIPT: &str = "PATH=/usr/bin:/bin; umask 022; exec >/dev/null 2>&1; \
for t in find chmod mkdir head; do command -v \"$t\" || exit 6; done; \
for r in \"$1\" \"$2\"; do \
[ -d \"$r\" ] && [ ! -L \"$r\" ] || exit 3; \
find \"$r\" -xdev -mindepth 1 -type d ! -perm -700 -exec chmod u+rwx {} \\;; \
find \"$r\" -xdev -mindepth 1 -delete; \
[ -z \"$({ find \"$r\" -xdev -mindepth 1 || echo f; } | head -c 1)\" ] || exit 3; \
done; \
for f in shm msg sem; do [ -e \"$3/$f\" ] || continue; n=0; \
while IFS= read -r l || [ -n \"$l\" ]; do n=$((n + 1)); [ \"$n\" -le 1 ] || exit 4; \
done < \"$3/$f\" || exit 4; done; \
shift 3; for d in \"$@\"; do mkdir -p -- \"$d\" && [ -d \"$d\" ] || exit 5; done";

/// The name the scratch reset's shell runs under (`$0`).
pub const RESET_NAME: &str = "boneli-reset";

/// The shell [`RESET_SCRIPT`] runs under.
pub const RESET_SHELL: &str = "/bin/sh";

/// The variable [`PLANT_SCRIPT`] reads the content from.
pub const PLANT_VARIABLE: &str = "C";

/// The name a planted file's shell runs under (`$0`).
pub const PLANT_NAME: &str = "boneli-plant";

/// How the runner fetches operator artifacts (ADR-070, D3): the
/// composition root's `Dial` (`TlsDial`) and the time limits.
pub struct ArtifactFetch {
    /// The connections of every fetch.
    pub dial: Box<dyn Dial>,
    /// The time limits of a fetch and of a placement.
    pub timeouts: ArtifactTimeouts,
}

impl fmt::Debug for ArtifactFetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactFetch")
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

/// An artifact fetched for this platform, waiting to be placed.
struct Fetched {
    /// Its place in `prepare.artifact`.
    index: usize,
    bytes: Vec<u8>,
}

/// What the composition root builds the data adapter of one pod from.
#[derive(Clone, PartialEq, Eq)]
pub struct DataPlan {
    /// The container of the database server, `[data] container`.
    pub container: ContainerName,
    /// The image `open` pulled for that container, with the adapter's
    /// platform and the configuration's origin: what the root reads the
    /// image's own environment (`PATH`) from, so a server on another
    /// image than the root expects (postgres:15 next to 17, an agent's
    /// choice) gets its own (#15, ADR-078 D1).
    pub image: ImageRef,
    /// `[data] environment`, rendered with the seed database's URL. The
    /// root adds the image's own (`PATH`).
    pub environment: Vec<(String, String)>,
    /// `[data] maintenance_database`.
    pub maintenance_database: String,
    /// The prefix of every database the data adapter makes: the adapter's
    /// `data_prefix`; no seed database starts with it and `_`.
    pub prefix: String,
}

impl fmt::Debug for DataPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.environment.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("DataPlan")
            .field("container", &self.container)
            .field("image", &self.image)
            .field("environment", &names)
            .field("maintenance_database", &self.maintenance_database)
            .field("prefix", &self.prefix)
            .finish()
    }
}

/// The data adapter of one pod and how the replica runs its own commands
/// on the same database: the same shell, environment and limits, so the
/// two never disagree on how to reach the server.
pub struct DataAdapter<D> {
    /// The `DataSnapshot` adapter.
    pub snapshots: D,
    /// The absolute path of a POSIX shell in the database container.
    pub shell: String,
    /// The environment of every command in the database container.
    pub environment: Vec<(String, String)>,
    /// The limits of each of the replica's own database commands.
    pub limits: Limits,
}

/// Builds a pod's data adapter from its plan.
pub type DataFactory<D> = Box<dyn Fn(&DataPlan) -> Result<DataAdapter<D>, String>>;

/// Everything the adapter is built from. No defaults: the composition root
/// chooses them.
pub struct Parts<I: ?Sized, S: ?Sized, D> {
    /// The image store every image is pulled from.
    pub images: Arc<I>,
    /// The sandbox every pod runs in.
    pub sandbox: Arc<S>,
    /// Builds a pod's data adapter (the root builds `PostgresConfig` and
    /// `PostgresData` there).
    pub data: DataFactory<D>,
    /// The prefix of every database the data adapters make,
    /// `[a-z][a-z0-9_]{0,15}`.
    pub data_prefix: String,
    /// The shim inside the pod, `boneli_sandbox_linux::SHIM_PATH`: an
    /// adapter cannot depend on another adapter.
    pub shim_path: String,
    /// The image platform, `linux/amd64` or `linux/arm64`; it picks the
    /// exclusion arguments of a baseline (ADR-058, D5).
    pub platform: String,
    /// The user every process of every pod runs as: 0 or the image's user
    /// (ADR-007, D1), one for the whole pod. PostgreSQL's `initdb` refuses
    /// 0, so a replica with a database runs as the database image's user.
    pub user: u32,
    /// The loader's policy (ADR-058, D3).
    pub policy: LoadPolicy,
    /// How operator artifacts are fetched; `None` refuses every
    /// configuration that declares one (ADR-070, D3).
    pub artifacts: Option<ArtifactFetch>,
}

/// Why [`Parts`] were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartsProblem {
    /// The data prefix is outside `[a-z][a-z0-9_]{0,15}`.
    DataPrefix,
    /// The shim path is not absolute or holds a NUL.
    ShimPath,
    /// The platform is neither `linux/amd64` nor `linux/arm64`.
    Platform,
    /// The user is 4,294,967,295, the "no change" value of `setresuid`.
    User,
}

impl fmt::Display for PartsProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PartsProblem::DataPrefix => "the data prefix is outside [a-z][a-z0-9_]{0,15}",
            PartsProblem::ShimPath => "the shim path is not absolute or holds a NUL",
            PartsProblem::Platform => "the platform is neither linux/amd64 nor linux/arm64",
            PartsProblem::User => "the user is 4294967295, which setresuid reads as no change",
        })
    }
}

impl std::error::Error for PartsProblem {}

/// Time for the health wait, in milliseconds from an arbitrary start.
pub(crate) trait Timer {
    fn now_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
}

struct RealTimer(Instant);

impl Timer for RealTimer {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// The pulls of one configuration, in configuration order: each
/// container's root filesystem, the exemption its pull reported, and the
/// record of every pull an exemption let in (ADR-072, D1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Pulls {
    containers: Vec<ContainerSpec>,
    exemptions: Vec<Option<ImageExemption>>,
    records: Vec<PulledExemption>,
}

/// An exemption as one text, `registry/scope`, escaped: both parts come
/// from the image store.
fn exemption_text(exemption: &ImageExemption) -> String {
    escape_for_detail(&format!("{}/{}", exemption.registry, exemption.scope))
}

/// A prepared repository.
struct Prepared {
    config: Config,
    containers: Vec<ContainerSpec>,
    /// The exemption each container's pull reported at `prepare`, which
    /// every `open` must see again (ADR-072, D1).
    exemptions: Vec<Option<ImageExemption>>,
    layer: LayerRef,
    /// Open pods that mount the layer.
    open: u64,
}

/// A run's copy.
struct RunCopy {
    copy: DatabaseCopy,
    url: String,
}

/// An open pod's data.
struct PodData<D> {
    adapter: DataAdapter<D>,
    snapshot: SnapshotId,
    url: Template,
    max_live_copies: u64,
    copies: BTreeMap<RunId, RunCopy>,
}

/// An open pod.
struct Pod<D> {
    prepared: String,
    sandbox: SandboxId,
    config: Config,
    data: Option<PodData<D>>,
}

struct State<D> {
    next: u64,
    prepared: BTreeMap<String, Prepared>,
    pods: BTreeMap<String, Arc<Mutex<Pod<D>>>>,
}

/// The `Replica` port on pods of the `Sandbox` port.
pub struct ReplicaPods<I: ?Sized, S: ?Sized, D> {
    images: Arc<I>,
    sandbox: Arc<S>,
    data: DataFactory<D>,
    data_prefix: String,
    shim_path: String,
    platform: String,
    arch: Arch,
    user: u32,
    policy: LoadPolicy,
    artifacts: Option<ArtifactFetch>,
    timer: Box<dyn Timer>,
    state: Mutex<State<D>>,
}

impl<I: ?Sized, S: ?Sized, D> fmt::Debug for ReplicaPods<I, S, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplicaPods")
            .field("data_prefix", &self.data_prefix)
            .field("shim_path", &self.shim_path)
            .field("platform", &self.platform)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// `[a-z][a-z0-9_]{0,15}`, the data adapter's prefix grammar (ADR-048).
fn prefix_ok(prefix: &str) -> bool {
    (1..=16).contains(&prefix.len())
        && prefix
            .bytes()
            .enumerate()
            .all(|(k, b)| b.is_ascii_lowercase() || (k > 0 && (b.is_ascii_digit() || b == b'_')))
}

/// `[a-z_][a-z0-9_]{0,62}`: a database name that needs no quoting, as the
/// loader's rule for `seed_database`.
fn database_name_ok(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .enumerate()
            .all(|(k, b)| b.is_ascii_lowercase() || b == b'_' || (k > 0 && b.is_ascii_digit()))
}

/// Whether a pod starts its runs with empty scratch storage (#299,
/// ADR-086, D1): a `Verify` pod, and an `Agent` pod with the tally's
/// broker, the env builder's counted and P1 pods (ADR-072, D12), whose
/// runs decide whether a configuration is adopted for the gates' pods.
/// Every other `Agent` pod keeps what its open wrote.
fn empties_scratch(phase: Phase, brokers: &[Broker]) -> bool {
    phase == Phase::Verify || brokers.iter().any(|b| b.name.as_str() == TALLY_BROKER)
}

/// The base environment of an agent job's pod (ADR-098, D3): the first
/// container's image `Env` with `agent` laid over it. A name `agent` sets
/// replaces the image's value in the image's place, the rest of `agent`
/// follows in its own order, and every name stays once, as the agent's
/// adapter requires (it refuses a name given twice). Names compare
/// exactly, as the kernel's environment does.
pub fn overlay_environment(
    image: &[(String, String)],
    agent: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = image.to_vec();
    for (name, value) in agent {
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = value,
            None => out.push((name, value)),
        }
    }
    out
}

/// The limits of an agent job's pod: `[limits.run]` with `extra` added,
/// each by `checked_add`, under `PodLimits::check` for `containers`
/// (ADR-098, D3). An error is the composition root's: its extra does not
/// fit.
fn agent_limits(run: PodLimits, extra: AgentExtra, containers: usize) -> Result<PodLimits, String> {
    let memory_bytes = run
        .memory_bytes
        .checked_add(extra.memory_bytes)
        .ok_or_else(|| {
            format!(
                "the agent's {} bytes of memory overflow [limits.run] memory_bytes {}",
                extra.memory_bytes, run.memory_bytes
            )
        })?;
    let processes = run.processes.checked_add(extra.processes).ok_or_else(|| {
        format!(
            "the agent's {} processes overflow [limits.run] processes {}",
            extra.processes, run.processes
        )
    })?;
    let limits = PodLimits {
        memory_bytes,
        processes,
        ..run
    };
    limits
        .check(containers)
        .map_err(|e| format!("the agent job's pod limits: {e}"))?;
    Ok(limits)
}

/// Refuses a pod of [`empties_scratch`], and an agent job's pod (ADR-098,
/// D2), of a configuration with a service in the first container. The gates judge the workspace once, after the
/// open, and a service runs until the pod is destroyed: in that container
/// it could rewrite `/workspace` after the check and before a run, or
/// write into a FIFO the open left at a runner path (ADR-079, D1). The
/// reset would also take its files from under it (ADR-086, D1).
/// `probe_checks` opens its pod as `Verify` too, so it is refused the
/// same way.
fn service_beside_workspace(config: &Config) -> Result<(), ReplicaError> {
    let Some(first) = config.containers.first() else {
        return Ok(());
    };
    match config
        .services
        .iter()
        .position(|s| s.container == first.name)
    {
        Some(n) => Err(ReplicaError::Config {
            detail: format!(
                "service {n} runs in the container {:?}, which holds the workspace and the \
                 scratch storage the open empties, and outlives the check of what the open \
                 wrote, so no Verify pod, no pod with the tally's broker and no agent job's \
                 pod (ADR-098, D2) opens with it (ADR-079, D1; ADR-086, D1)",
                first.name.as_str()
            ),
        }),
        None => Ok(()),
    }
}

/// Refuses a pod of [`empties_scratch`] of a configuration with more than
/// one service, with a service outside `[data] container`, or with a
/// service and no `[data]` (#324, ADR-092, D5): the lock closes the one
/// database server of `[data]` only, and any other server, in that
/// container or another, would stay open to the tree's code for the
/// pod's life. The same configuration still opens as any other `Agent`
/// pod.
fn service_outside_data(config: &Config) -> Result<(), ReplicaError> {
    let refused = |n: usize, why: String| ReplicaError::Config {
        detail: format!(
            "service {n} {why}, and only the database server of [data] is locked before the \
             tree's code runs, so no Verify pod and no pod with the tally's broker opens with it \
             (ADR-092, D5)"
        ),
    };
    if config.services.len() > 1 {
        return Err(refused(
            1,
            String::from("is a second service, and a pod that is locked allows one"),
        ));
    }
    for (n, service) in config.services.iter().enumerate() {
        match &config.data {
            None => {
                return Err(refused(
                    n,
                    String::from("runs in a configuration without [data]"),
                ));
            }
            Some(data) if service.container != data.container => {
                return Err(refused(
                    n,
                    format!(
                        "runs in the container {:?}, not in [data] container {:?}",
                        service.container.as_str(),
                        data.container.as_str()
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Refuses a pod of [`empties_scratch`] of a configuration whose service
/// runs commands of its own (#330, ADR-097, D3): its start command and its
/// health tries run in the database's container as the data directory's
/// owner before the lock, so they could arm the server (a function that
/// runs with the superuser's privileges, a second trusting server) for
/// the tree's code after it. Only a declared server
/// (`postgresql = { ... }`), which the runner starts, opens such a pod.
fn server_not_declared(config: &Config) -> Result<(), ReplicaError> {
    match config
        .services
        .iter()
        .position(|s| matches!(s.run, ServiceRun::Command { .. }))
    {
        Some(n) => Err(ReplicaError::Config {
            detail: format!(
                "service {n} is started by a command of the configuration, which runs in the \
                 database's container before the lock and can arm the server for the tree's \
                 code, so no Verify pod and no pod with the tally's broker opens with it; \
                 declare it as postgresql = {{ bin, max_wal_size, auth }} (ADR-097, D3)"
            ),
        }),
        None => Ok(()),
    }
}

/// Refuses a pod of [`empties_scratch`] whose `[data] environment` sets a
/// key other than [`LOCKED_DATA_ENVIRONMENT`] (ADR-097, D3): the runner's
/// own commands in the database container (the lock, the data adapter's)
/// run with it, and `PGOPTIONS` or `LD_PRELOAD` would steer them.
fn data_environment_keys(config: &Config) -> Result<(), ReplicaError> {
    let Some(data) = &config.data else {
        return Ok(());
    };
    match data
        .environment
        .0
        .iter()
        .find(|(k, _)| !LOCKED_DATA_ENVIRONMENT.contains(&k.as_str()))
    {
        Some((key, _)) => Err(ReplicaError::Config {
            detail: format!(
                "[data] environment sets {}, and a pod that locks its database server allows \
                 only {} there, so no Verify pod and no pod with the tally's broker opens with \
                 it (ADR-097, D3)",
                escape_for_detail(key),
                LOCKED_DATA_ENVIRONMENT.join(", ")
            ),
        }),
        None => Ok(()),
    }
}

/// Refuses a pod of [`empties_scratch`] with a setup or data step in
/// `[data] container` (ADR-097, D3): such a step runs as the data
/// directory's owner, after the lock too, and could rewrite the server's
/// files under it. The database container never holds the workspace, so
/// such a step can only run the configuration's text.
fn steps_in_data_container(config: &Config) -> Result<(), ReplicaError> {
    let Some(data) = &config.data else {
        return Ok(());
    };
    match steps_in(config, &data.container) {
        Some(at) => Err(ReplicaError::Config {
            detail: format!(
                "{at} is a setup or data step in [data] container {:?}, which runs as the owner \
                 of the database server's files, so no Verify pod and no pod with the tally's \
                 broker opens with it (ADR-097, D3)",
                data.container.as_str()
            ),
        }),
        None => Ok(()),
    }
}

fn failed(detail: String, origin: FaultOrigin) -> ReplicaError {
    ReplicaError::Failed {
        detail: cap_detail(detail),
        origin,
        timed_out: false,
    }
}

/// A command of the adapter's own that did not exit 0 (`rm`, `find`, a
/// plant, a probe file's write or read, the report's read), `detail`
/// naming it and how it ended: any end but its wall limit is the tree the
/// configuration's commands left, the workload's, a FIFO at a file it
/// reads or writes included, which its script refuses at once. One its
/// wall limit ended carries the clock mark and is judged by
/// [`tool_clock_origin`] (ADR-087, D6).
fn tool_ended(detail: String, out: &ExecResult) -> ReplicaError {
    ReplicaError::Failed {
        detail: cap_detail(detail),
        origin: if clock_ended(out) {
            tool_clock_origin(out)
        } else {
            FaultOrigin::Workload
        },
        timed_out: clock_ended(out),
    }
}

/// Whose a command of the adapter's own is that its wall limit ended
/// (ADR-087, D6): it runs under the pod's `cpu_millis`, which the
/// configuration chose and its services share, so it is the workload's
/// when the pod's own CPU limit held the pod back while it ran
/// ([`ExecResult::throttled`]; review run 3 of #317, finding 1), and the
/// host's when it did not: the configuration's limit did not slow it, so
/// the fault is not shown to be the workload's (fail closed). A read or
/// write of a regular file, an `rm` and a `find` wait on nothing else the
/// pod holds.
fn tool_clock_origin(out: &ExecResult) -> FaultOrigin {
    if out.throttled {
        FaultOrigin::Workload
    } else {
        FaultOrigin::Host
    }
}

/// Whether a command's wall limit ended it (ADR-087, D6): the clock mark
/// of a `Prepare`, `Setup`, `Data` or `Failed` failure, so a caller can
/// tell a command a starved host may have slowed from one that failed on
/// its own.
fn clock_ended(out: &ExecResult) -> bool {
    out.status == ExitStatus::TimedOut
}

/// `error` with `more` appended to its detail, in the same variant with
/// the same origin and clock mark (ADR-087, D3). A variant without a
/// detail, an unknown handle, becomes the host's `Failed` with both texts,
/// as it was the host's before.
fn appended(error: ReplicaError, more: &str) -> ReplicaError {
    let join = |detail: String| cap_detail(format!("{detail}; {more}"));
    match error {
        ReplicaError::Config { detail } => ReplicaError::Config {
            detail: join(detail),
        },
        ReplicaError::Prepare {
            detail,
            origin,
            timed_out,
        } => ReplicaError::Prepare {
            detail: join(detail),
            origin,
            timed_out,
        },
        ReplicaError::Unhealthy { service, detail } => ReplicaError::Unhealthy {
            service,
            detail: join(detail),
        },
        ReplicaError::Setup {
            detail,
            origin,
            timed_out,
        } => ReplicaError::Setup {
            detail: join(detail),
            origin,
            timed_out,
        },
        ReplicaError::Data {
            detail,
            origin,
            timed_out,
        } => ReplicaError::Data {
            detail: join(detail),
            origin,
            timed_out,
        },
        ReplicaError::NoReport {
            detail,
            origin,
            output,
        } => ReplicaError::NoReport {
            detail: join(detail),
            origin,
            output,
        },
        ReplicaError::Selection { detail, failures } => ReplicaError::Selection {
            detail: join(detail),
            failures,
        },
        ReplicaError::Failed {
            detail,
            origin,
            timed_out,
        } => ReplicaError::Failed {
            detail: join(detail),
            origin,
            timed_out,
        },
        unknown @ (ReplicaError::UnknownPrepared | ReplicaError::UnknownPod) => {
            host(format!("{unknown}; {more}"))
        }
    }
}

/// A `Failed` of the adapter's own, its caller's or the host's (ADR-087).
fn host(detail: String) -> ReplicaError {
    failed(detail, FaultOrigin::Host)
}

/// A `Failed` of a sandbox call, `what` first: whose it is the sandbox
/// says (ADR-087).
fn sandbox_failed(what: &str, error: &SandboxError) -> ReplicaError {
    failed(format!("{what}: {error}"), error.origin())
}

/// A failure's detail and whose it is (ADR-087), for the helpers whose
/// caller names the step it was in.
#[derive(Debug)]
struct Why {
    detail: String,
    origin: FaultOrigin,
    /// A clock ended it (ADR-087, D6).
    timed_out: bool,
}

impl Why {
    fn host(detail: String) -> Why {
        Why {
            detail,
            origin: FaultOrigin::Host,
            timed_out: false,
        }
    }

    fn workload(detail: String) -> Why {
        Why {
            detail,
            origin: FaultOrigin::Workload,
            timed_out: false,
        }
    }

    /// A clock ended it, the origin's as given (ADR-087, D6).
    fn clock(detail: String, origin: FaultOrigin) -> Why {
        Why {
            detail,
            origin,
            timed_out: true,
        }
    }

    /// A sandbox call failed: `what`, then the error, with its origin.
    fn sandbox(what: &str, error: &SandboxError) -> Why {
        Why {
            detail: format!("{what}: {error}"),
            origin: error.origin(),
            timed_out: false,
        }
    }

    /// The same detail, `what` first.
    fn at(self, what: &str) -> Why {
        Why {
            detail: format!("{what}: {}", self.detail),
            origin: self.origin,
            timed_out: self.timed_out,
        }
    }

    /// `Prepare` with this detail, origin and mark.
    fn prepare(self) -> ReplicaError {
        ReplicaError::Prepare {
            detail: cap_detail(self.detail),
            origin: self.origin,
            timed_out: self.timed_out,
        }
    }
}

impl From<ReplicaError> for Why {
    fn from(error: ReplicaError) -> Why {
        Why {
            origin: error.origin(),
            timed_out: error.timed_out(),
            detail: error.to_string(),
        }
    }
}

/// Whose a failed pull is (ADR-087): an image the registry does not have
/// under the reference the configuration pinned is the workload's; a pull
/// or an unpacking that failed is the store's, the registry's or the
/// host's disk, the host's. The store's `Failed` cannot tell a refused
/// signature from a broken network: both are the host's, as the trust is
/// the operator's (ADR-029).
fn image_origin(error: &ImageError) -> FaultOrigin {
    match error {
        ImageError::NotFound => FaultOrigin::Workload,
        ImageError::Failed { .. } => FaultOrigin::Host,
    }
}

/// How a command ended, with the end of its error output (or of its
/// standard output, when it wrote no error) and what the sandbox refused
/// it, escaped and cut.
fn ended(result: &ExecResult) -> String {
    let mut detail = format!("{:?}", result.status);
    let (which, bytes) = if result.stderr.is_empty() {
        ("stdout", &result.stdout)
    } else {
        ("stderr", &result.stderr)
    };
    if !bytes.is_empty() {
        detail.push_str(&format!("; {which}: {}", readback::tail(bytes, TAIL_BYTES)));
    }
    let r = &result.refusals;
    if !r.entries.is_empty() || !r.complete {
        detail.push_str(&format!(
            "; refused calls ({}):",
            if r.complete { "complete" } else { "incomplete" }
        ));
        for e in r.entries.iter().take(16) {
            detail.push_str(&format!(" {} {} x{};", e.row, e.syscall, e.count));
        }
    }
    detail
}

fn render_all(templates: &[Template], values: &Values) -> Result<Vec<String>, ReplicaError> {
    templates
        .iter()
        .map(|t| t.render(values))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| failed(format!("rendering a command: {e}"), FaultOrigin::Workload))
}

fn render_environment(
    environment: &Environment,
    values: &Values,
) -> Result<Vec<(String, String)>, ReplicaError> {
    environment
        .0
        .iter()
        .map(|(k, v)| v.render(values).map(|v| (k.clone(), v)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            failed(
                format!("rendering an environment: {e}"),
                FaultOrigin::Workload,
            )
        })
}

/// The proxy variables of a prepare step (ADR-058, D4): every request to
/// the shim's forwarder, loopback direct. No configuration can set them.
fn proxy_environment(port: u16) -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{port}");
    let loopback = String::from("127.0.0.1,localhost,::1");
    vec![
        (String::from("HTTPS_PROXY"), proxy.clone()),
        (String::from("https_proxy"), proxy.clone()),
        (String::from("HTTP_PROXY"), proxy.clone()),
        (String::from("http_proxy"), proxy.clone()),
        (String::from("YARN_HTTPS_PROXY"), proxy.clone()),
        (String::from("YARN_HTTP_PROXY"), proxy),
        (String::from("NO_PROXY"), loopback.clone()),
        (String::from("no_proxy"), loopback),
    ]
}

impl<I, S, D> ReplicaPods<I, S, D>
where
    I: ImageStore + ?Sized,
    S: Sandbox + ?Sized,
    D: DataSnapshot,
{
    /// An adapter from its parts, or why they are refused.
    pub fn new(parts: Parts<I, S, D>) -> Result<ReplicaPods<I, S, D>, PartsProblem> {
        if !prefix_ok(&parts.data_prefix) {
            return Err(PartsProblem::DataPrefix);
        }
        if !parts.shim_path.starts_with('/') || parts.shim_path.contains('\0') {
            return Err(PartsProblem::ShimPath);
        }
        let arch = match parts.platform.as_str() {
            "linux/amd64" => Arch::Amd64,
            "linux/arm64" | "linux/arm64/v8" => Arch::Arm64,
            _ => return Err(PartsProblem::Platform),
        };
        if parts.user == u32::MAX {
            return Err(PartsProblem::User);
        }
        Ok(ReplicaPods {
            images: parts.images,
            sandbox: parts.sandbox,
            data: parts.data,
            data_prefix: parts.data_prefix,
            shim_path: parts.shim_path,
            platform: parts.platform,
            arch,
            user: parts.user,
            policy: parts.policy,
            artifacts: parts.artifacts,
            timer: Box::new(RealTimer(Instant::now())),
            state: Mutex::new(State {
                next: 1,
                prepared: BTreeMap::new(),
                pods: BTreeMap::new(),
            }),
        })
    }

    /// The sandbox port the pods run on (the composition root's checks).
    pub fn sandbox_port(&self) -> &Arc<S> {
        &self.sandbox
    }

    /// The image store (the composition root's checks).
    pub fn image_store(&self) -> &Arc<I> {
        &self.images
    }

    /// Opens the `Agent` pod of one agent job (ADR-098, D2 and D3): as
    /// `Replica::open` does an `Agent` pod, with `layers` mounted read-only
    /// after the sealed layer and `extra` added to `[limits.run]`; refused
    /// before it exists when a service runs in the first container, and
    /// its first container's scratch storage emptied after setup and at
    /// the end of the open, as a `Verify` pod's (ADR-086, D1). Its database
    /// server keeps the superuser (ADR-092, D3). `Replica::sandbox`,
    /// `agent_environment` and `Replica::close` serve the rest.
    ///
    /// When it returns, no process an exec of the open started is alive,
    /// no service runs in the first container, and that container's `/tmp`
    /// and `/dev/shm` hold the scratch folders the configuration names,
    /// empty, and nothing else: the agent's writers are the next to touch
    /// them.
    pub fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        layers: Vec<LayerRef>,
        extra: AgentExtra,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let agent = AgentOpen { layers, extra };
        match self.open_pod(
            prepared,
            Phase::Agent,
            workspace,
            brokers,
            Opening::Plain,
            Some(agent),
        )? {
            (Some(pod), _) => Ok(pod),
            (None, _) => Err(host(String::from("opening the pod gave no handle"))),
        }
    }

    /// `[agent] environment` of the pod's configuration (ADR-098, D4),
    /// rendered with `run`'s copy when a value names `{database_url}`: the
    /// copy is made on the run's first use, as `run_data` makes it, and no
    /// copy is made for an environment that names none. A provider lays it
    /// over the first container's image `Env` with [`overlay_environment`].
    pub fn agent_environment(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
    ) -> Result<Vec<(String, String)>, ReplicaError> {
        let pod = self.pod(pod)?;
        let mut pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        let environment = pod.config.agent.environment.clone();
        let uses_copy = environment
            .0
            .iter()
            .any(|(_, t)| t.slots().any(|p| p == Placeholder::DatabaseUrl));
        let database_url = if uses_copy {
            self.copy_for(&mut pod, run)?.database_url
        } else {
            None
        };
        render_environment(
            &environment,
            &Values {
                database_url,
                ..Values::default()
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn with_timer(mut self, timer: Box<dyn Timer>) -> Self {
        self.timer = timer;
        self
    }

    /// The configuration under every rule of the format and this adapter's
    /// own: no seed database starts with the data prefix and `_`, so the
    /// seed is never taken for a database the data adapter made, and a
    /// configuration with artifacts needs a runner that fetches them.
    fn load(&self, config: &ReplicaConfig) -> Result<Config, ReplicaError> {
        let loaded = load(config, &self.policy)?;
        // Only an operator's configuration declares artifacts (`load`
        // refuses them in an agent's), so a runner without a fetcher is the
        // runner's own composition: the host's (ADR-087, D1; review run 2 of
        // #317, finding 2).
        if !loaded.prepare.artifacts.is_empty() && self.artifacts.is_none() {
            return Err(ReplicaError::Failed {
                detail: String::from(
                    "prepare.artifact: this runner fetches no artifacts (ADR-070, D3)",
                ),
                origin: FaultOrigin::Host,
                timed_out: false,
            });
        }
        if let Some(data) = &loaded.data {
            let reserved = format!("{}_", self.data_prefix);
            if data.seed_database.starts_with(&reserved) {
                return Err(ReplicaError::Config {
                    detail: format!(
                        "data.seed_database: {:?} starts with {reserved:?}, the prefix of the \
                         databases the data adapter makes",
                        escape_for_detail(&data.seed_database)
                    ),
                });
            }
        }
        Ok(loaded)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State<D>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn issue(&self, kind: &str) -> String {
        let mut state = self.state();
        let n = state.next;
        state.next = state.next.saturating_add(1);
        format!("{kind}-{n}")
    }

    fn pod(&self, pod: &ReplicaPodId) -> Result<Arc<Mutex<Pod<D>>>, ReplicaError> {
        self.state()
            .pods
            .get(pod.as_str())
            .cloned()
            .ok_or(ReplicaError::UnknownPod)
    }

    fn exec(
        &self,
        id: &SandboxId,
        container: &ContainerName,
        program: &str,
        args: Vec<String>,
        environment: Vec<(String, String)>,
        limits: Limits,
    ) -> Result<ExecResult, SandboxError> {
        let command = Command {
            container: container.clone(),
            program: String::from(program),
            args,
            environment,
        };
        self.sandbox.exec(id, &command, &limits)
    }

    /// Destroys a pod an operation failed in, and returns that failure,
    /// with the destroy's own failure appended. The failure stays what and
    /// whose it was (ADR-087, D3): the destroy that failed after it is not
    /// why the operation failed, so its variant, origin and clock mark are
    /// kept (review run 1 of #317, finding 2).
    fn abandon(&self, id: &SandboxId, error: ReplicaError) -> ReplicaError {
        match self.sandbox.destroy(id) {
            Ok(()) => error,
            Err(e) => appended(error, &format!("destroying the pod failed too: {e}")),
        }
    }

    // ---------------------------------------------------------------- prepare

    /// The reference every pull of container `c` makes: its image and
    /// digest, this adapter's platform and the configuration's origin.
    fn image_ref(&self, config: &Config, c: &Container) -> ImageRef {
        ImageRef {
            name: c.image.clone(),
            digest: c.digest.clone(),
            platform: self.platform.clone(),
            origin: config.origin,
        }
    }

    /// Pulls every image of the configuration with its origin and this
    /// adapter's platform, unchanged (ADR-032), into `pulls`, in
    /// configuration order. A pull that reports an operator exemption is
    /// kept with it (ADR-072, D1); one reported for an operator's
    /// reference breaks the store's contract (ADR-032 S5) and ends the
    /// pulls, kept all the same so the caller records it. On an error
    /// `pulls` holds every pull before it. A warm pull of an operator's
    /// reference, or of an agent's that the store pins as the operator's
    /// catalogue (ADR-072, D15), makes no registry request.
    fn pull_all(&self, config: &Config, pulls: &mut Pulls) -> Result<(), Why> {
        for c in &config.containers {
            let image = self.image_ref(config, c);
            let pulled = self.images.pull(&image).map_err(|e| Why {
                detail: format!(
                    "pulling {}@{} for {}: {e}",
                    c.image, c.digest, self.platform
                ),
                origin: image_origin(&e),
                timed_out: false,
            })?;
            pulls.containers.push(ContainerSpec {
                name: c.name.clone(),
                rootfs: pulled.rootfs,
            });
            if let Some(exemption) = &pulled.exemption {
                pulls.records.push(PulledExemption {
                    container: c.name.clone(),
                    image: c.image.clone(),
                    digest: c.digest.clone(),
                    exemption: exemption.clone(),
                });
            }
            if config.origin == ImageOrigin::Operator
                && let Some(exemption) = &pulled.exemption
            {
                pulls.exemptions.push(pulled.exemption.clone());
                // The store broke its contract: the host's.
                return Err(Why::host(format!(
                    "{}@{} is the operator's reference, and the image store reported the \
                     exemption {:?} for it, which only an agent's reference can have \
                     (ADR-032 S5)",
                    c.image,
                    c.digest,
                    exemption_text(exemption)
                )));
            }
            pulls.exemptions.push(pulled.exemption);
        }
        Ok(())
    }

    /// The directories named `name` in the workspace, outermost only.
    fn discover(
        &self,
        id: &SandboxId,
        config: &Config,
        name: &str,
    ) -> Result<Vec<RelativePath>, Why> {
        let args = vec![
            String::from("."),
            String::from("-name"),
            readback::find_pattern(name),
            String::from("-prune"),
            String::from("-type"),
            String::from("d"),
            String::from("-print0"),
        ];
        let limits = Limits {
            wall_ms: DISCOVER_WALL_MS,
            output_bytes: DISCOVER_OUTPUT_BYTES,
        };
        let first = &config.containers[0].name;
        let out = self
            .exec(id, first, FIND, args, Vec::new(), limits)
            .map_err(|e| Why::sandbox(&format!("discovering {:?}", escape_for_detail(name)), &e))?;
        // `find` reads the tree the configuration's steps left: a failure
        // there, or names it cannot report, are the workload's.
        if out.status != ExitStatus::Code(0) {
            let detail = format!("discovering {:?}: {}", escape_for_detail(name), ended(&out));
            // `find` itself, the runner's, past its own wall limit, with
            // the clock mark, judged by the pod's CPU limit (ADR-087, D6).
            // It never opens a file, so nothing the tree holds can keep it
            // waiting.
            return Err(if clock_ended(&out) {
                Why::clock(detail, tool_clock_origin(&out))
            } else {
                Why::workload(detail)
            });
        }
        readback::discovered(&out.stdout, name).map_err(Why::workload)
    }

    /// One prepare step: under the shim with the proxy variables when the
    /// pod has the egress broker, else as it is.
    fn prepare_step(
        &self,
        id: &SandboxId,
        config: &Config,
        step: &Step,
        broker: bool,
    ) -> Result<ExecResult, Why> {
        let none = Values::default();
        let args = render_all(&step.run.args, &none)?;
        let mut environment = render_environment(&step.environment, &none)?;
        if !broker {
            return self
                .exec(
                    id,
                    &step.container,
                    &step.run.program,
                    args,
                    environment,
                    step.limits,
                )
                .map_err(|e| Why {
                    detail: e.to_string(),
                    origin: e.origin(),
                    timed_out: false,
                });
        }
        let port = config.prepare.egress_port;
        let mut shim = vec![
            String::from("--forward"),
            format!("{EGRESS_BROKER}={port}"),
            String::from("--"),
            step.run.program.clone(),
        ];
        shim.extend(args);
        environment.extend(proxy_environment(port));
        self.exec(
            id,
            &step.container,
            &self.shim_path,
            shim,
            environment,
            step.limits,
        )
        .map_err(|e| Why {
            detail: e.to_string(),
            origin: e.origin(),
            timed_out: false,
        })
    }

    /// Fetches every artifact that has a source on this platform, in file
    /// order (ADR-070, D3). The loader bounded every pin and each
    /// architecture's sum, so what this holds is bounded too.
    fn fetch_all(&self, config: &Config) -> Result<Vec<Fetched>, String> {
        let mut out = Vec::new();
        for (index, artifact) in config.prepare.artifacts.iter().enumerate() {
            let Some(source) = artifact.source_on(self.arch) else {
                continue;
            };
            let at = self.artifact_at(index, artifact);
            let Some(fetcher) = &self.artifacts else {
                return Err(format!("{at}: this runner fetches no artifacts"));
            };
            let request = Fetch {
                url: &source.url,
                redirect_hosts: &artifact.redirect_hosts,
                sha256: source.sha256,
                bytes: source.bytes,
                timeouts: fetcher.timeouts,
            };
            let bytes = artifact::fetch(fetcher.dial.as_ref(), &request)
                .map_err(|e| format!("{at}: {e}"))?;
            out.push(Fetched { index, bytes });
        }
        Ok(out)
    }

    /// `prepare.artifact[k] <name> (<arch>)`, the name of an artifact in a
    /// detail.
    fn artifact_at(&self, index: usize, artifact: &Artifact) -> String {
        format!(
            "prepare.artifact[{index}] {} ({})",
            artifact.name,
            self.arch.key()
        )
    }

    /// Places one fetched artifact into the first container's `/tmp` and
    /// checks it there again (ADR-070, D4): the start line, one append per
    /// chunk, then `cat` of the destination, whose output must be the
    /// pinned length with the pinned SHA-256 on the runner. Each of these
    /// execs has the time left of the placement deadline as its wall
    /// limit, and a deadline that has passed stops the placement before
    /// the next one.
    fn place(
        &self,
        id: &SandboxId,
        config: &Config,
        at: &str,
        artifact: &Artifact,
        source: &Source,
        bytes: &[u8],
    ) -> Result<(), Why> {
        let first = &config.containers[0].name;
        let destination = &artifact.destination;
        let timeouts = self
            .artifacts
            .as_ref()
            .map(|a| a.timeouts)
            .unwrap_or_default();
        let deadline = self
            .timer
            .now_ms()
            .saturating_add(timeouts.placement_ms(source.bytes));
        // An artifact is the operator's and its placement the runner's
        // (ADR-070, D2): every failure is the host's, and one a clock
        // ended, the deadline or an exec's wall limit, carries the mark
        // (ADR-087, D6).
        let ended_by = |detail: String, out: &ExecResult| {
            if clock_ended(out) {
                Why::clock(detail, FaultOrigin::Host)
            } else {
                Why::host(detail)
            }
        };
        let left = |what: &str| -> Result<u64, Why> {
            let now = self.timer.now_ms();
            if now >= deadline {
                Err(Why::clock(
                    format!(
                        "{at}: the placement deadline of {} ms passed before {what}",
                        timeouts.placement_ms(source.bytes)
                    ),
                    FaultOrigin::Host,
                ))
            } else {
                Ok(deadline - now)
            }
        };
        let run = |script: &str, extra: Vec<String>, wall_ms: u64, what: &str| {
            let mut args = vec![
                String::from("-c"),
                String::from(script),
                String::from(NAME),
                destination.clone(),
            ];
            args.extend(extra);
            let limits = Limits {
                wall_ms,
                output_bytes: SMALL_OUTPUT_BYTES,
            };
            let out = self
                .exec(id, first, placement::SHELL, args, Vec::new(), limits)
                .map_err(|e| Why::host(format!("{at}: {what}: {e}")))?;
            if out.status == ExitStatus::Code(0) {
                Ok(())
            } else {
                Err(ended_by(format!("{at}: {what}: {}", ended(&out)), &out))
            }
        };
        run(PLACE_START, Vec::new(), left("the start")?, "the start")?;
        for (k, chunk) in placement::chunks(bytes).enumerate() {
            let what = format!("chunk {k}");
            let wall_ms = left(&what)?;
            run(PLACE_APPEND, vec![placement::encode(chunk)], wall_ms, &what)?;
        }
        let limits = Limits {
            wall_ms: left("the read-back")?,
            output_bytes: source.bytes,
        };
        let args = vec![String::from("--"), destination.clone()];
        let out = self
            .exec(id, first, CAT, args, Vec::new(), limits)
            .map_err(|e| Why::host(format!("{at}: reading {destination} back: {e}")))?;
        if out.status != ExitStatus::Code(0) {
            return Err(ended_by(
                format!("{at}: reading {destination} back: {}", ended(&out)),
                &out,
            ));
        }
        let len = u64::try_from(out.stdout.len()).unwrap_or(u64::MAX);
        if len != source.bytes {
            return Err(Why::host(format!(
                "{at}: {destination} holds {len} bytes in the pod, not the pinned {}",
                source.bytes
            )));
        }
        if Sha256::digest(&out.stdout) != source.sha256 {
            return Err(Why::host(format!(
                "{at}: {destination} in the pod is not the pinned SHA-256"
            )));
        }
        Ok(())
    }

    /// Places the fetched artifacts, runs the steps, discovers and seals;
    /// the pod is the caller's to destroy.
    fn prepare_in(
        &self,
        id: &SandboxId,
        config: &Config,
        broker: bool,
        fetched: Vec<Fetched>,
    ) -> Result<LayerRef, ReplicaError> {
        let prepare = Why::prepare;
        // Before anything else runs in the pod: the destination is in a
        // fresh `/tmp`, so nothing can be at it yet (ADR-070, D4). Each
        // artifact's bytes are dropped once it is placed.
        for Fetched { index, bytes } in fetched {
            let artifact = &config.prepare.artifacts[index];
            let at = self.artifact_at(index, artifact);
            // An artifact is the operator's alone (ADR-070, D2): no agent's
            // configuration reaches its placement, whose failures are the
            // host's.
            let Some(source) = artifact.source_on(self.arch) else {
                return Err(prepare(Why::host(format!(
                    "{at}: no source on this platform"
                ))));
            };
            self.place(id, config, &at, artifact, source, &bytes)
                .map_err(prepare)?;
        }
        // What the workspace carries before the steps stays workspace
        // content: only directories the steps created are sealed (ADR-058,
        // D9).
        let carried = match &config.prepare.seal.discover {
            Some(name) => self.discover(id, config, name).map_err(prepare)?,
            None => Vec::new(),
        };
        for (k, step) in config.prepare.steps.iter().enumerate() {
            let at = format!("prepare.step[{k}]");
            let out = self
                .prepare_step(id, config, step, broker)
                .map_err(|why| prepare(why.at(&at)))?;
            // A step of the configuration's own that ended badly; one its
            // wall limit ended carries the clock mark (ADR-087, D6).
            if out.status != ExitStatus::Code(0) {
                let detail = format!("{at}: {}", ended(&out));
                return Err(prepare(if clock_ended(&out) {
                    Why::clock(detail, FaultOrigin::Workload)
                } else {
                    Why::workload(detail)
                }));
            }
        }
        let mut paths = config.prepare.seal.paths.clone();
        if let Some(name) = &config.prepare.seal.discover {
            let mut found = self.discover(id, config, name).map_err(prepare)?;
            found.retain(|p| carried.binary_search(p).is_err());
            paths.extend(found);
        }
        paths.sort();
        paths.dedup();
        // What to seal is the configuration's and what its steps left.
        if paths.is_empty() {
            return Err(prepare(Why::workload(String::from(
                "nothing to seal: no path is configured and the discovery found none",
            ))));
        }
        if paths.len() > crate::config::MAX_SEAL_PATHS {
            return Err(prepare(Why::workload(format!(
                "{} paths to seal, at most {}",
                paths.len(),
                crate::config::MAX_SEAL_PATHS
            ))));
        }
        if let Some((a, b)) = overlapping_paths(&paths) {
            return Err(prepare(Why::workload(format!(
                "the seal paths {:?} and {:?} are equal or one lies beneath the other",
                a.as_str(),
                b.as_str()
            ))));
        }
        self.sandbox
            .seal(id, &paths)
            .map_err(|e| prepare(Why::sandbox(&format!("sealing {} paths", paths.len()), &e)))
    }

    /// `Replica::prepare` with its pulls kept in `pulls`, so the caller
    /// reports their exemptions on every path after the first pull.
    fn prepare_with(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
        pulls: &mut Pulls,
    ) -> Result<PreparedId, ReplicaError> {
        let loaded = self.load(config)?;
        let wants = !loaded.prepare.egress.is_empty();
        // The runner chooses the broker and its name (the egress adapter's):
        // each refusal below only a runner bug causes, so it is the host's
        // (ADR-087, D1; review run 2 of #317, finding 2).
        let refused = |detail: String| {
            Err(ReplicaError::Failed {
                detail,
                origin: FaultOrigin::Host,
                timed_out: false,
            })
        };
        match (&egress, wants) {
            (Some(_), false) => {
                return refused(String::from(
                    "prepare.egress is empty, so the Prepare pod takes no broker",
                ));
            }
            (None, true) => {
                return refused(String::from(
                    "prepare.egress names hosts, so the Prepare pod needs the egress broker",
                ));
            }
            (Some(b), true) if b.name.as_str() != EGRESS_BROKER => {
                return refused(format!(
                    "the egress broker is named {:?}; the shim forwards to {EGRESS_BROKER:?}",
                    b.name.as_str()
                ));
            }
            _ => {}
        }
        // The runner fetches the operator's artifacts (ADR-070, D2): the
        // host's.
        let fetched = self
            .fetch_all(&loaded)
            .map_err(|detail| Why::host(detail).prepare())?;
        self.pull_all(&loaded, pulls).map_err(Why::prepare)?;
        let spec = SandboxSpec {
            phase: Phase::Prepare,
            containers: pulls.containers.iter().take(1).cloned().collect(),
            workspace: workspace.clone(),
            dependencies: Vec::new(),
            brokers: egress.into_iter().collect(),
            limits: loaded.prepare_limits,
            user: self.user,
        };
        let broker = !spec.brokers.is_empty();
        let id = self
            .sandbox
            .create(&spec)
            .map_err(|e| Why::sandbox("creating the Prepare pod", &e).prepare())?;
        let layer = match self.prepare_in(&id, &loaded, broker, fetched) {
            Ok(layer) => layer,
            Err(e) => return Err(self.abandon(&id, e)),
        };
        if let Err(e) = self.sandbox.destroy(&id) {
            let released = self.sandbox.release(&layer);
            // A destroy after a seal that went through: the host's.
            return Err(host(format!(
                "destroying the Prepare pod after the seal failed: {e}; releasing the layer: \
                 {released:?}"
            )));
        }
        let handle = self.issue("prepared");
        self.state().prepared.insert(
            handle.clone(),
            Prepared {
                config: loaded,
                containers: pulls.containers.clone(),
                exemptions: pulls.exemptions.clone(),
                layer,
                open: 0,
            },
        );
        Ok(PreparedId::new(handle))
    }

    // ------------------------------------------------------------------- open

    /// Starts the services and waits until each is healthy. A declared
    /// server is started through `shell`, the data adapter's (ADR-097,
    /// D2).
    fn services(
        &self,
        id: &SandboxId,
        config: &Config,
        shell: Option<&str>,
    ) -> Result<(), ReplicaError> {
        let none = Values::default();
        for service in &config.services {
            let command = match &service.run {
                ServiceRun::Command {
                    start, environment, ..
                } => Command {
                    container: service.container.clone(),
                    program: start.program.clone(),
                    args: render_all(&start.args, &none)?,
                    environment: render_environment(environment, &none)?,
                },
                ServiceRun::Postgresql(server) => {
                    // The loader requires `[data]` with a literal role (and
                    // password) for a declared server, and the data
                    // adapter's shell is built before the services.
                    let data = config
                        .data
                        .as_ref()
                        .ok_or_else(|| host(String::from("a declared server without [data]")))?;
                    let literal = |key: &str| {
                        data.environment
                            .0
                            .iter()
                            .find(|(k, _)| k == key)
                            .and_then(|(_, v)| v.literal())
                    };
                    let role = literal("PGUSER")
                        .ok_or_else(|| host(String::from("a declared server without PGUSER")))?;
                    let password = literal("PGPASSWORD").unwrap_or_default();
                    let shell = shell.ok_or_else(|| {
                        host(String::from("a declared server without the data adapter"))
                    })?;
                    server_start::server_start(server, &service.container, &role, &password, shell)
                }
            };
            self.sandbox.start(id, &command).map_err(|e| {
                sandbox_failed(
                    &format!(
                        "starting the service {:?}",
                        escape_for_detail(&service.name)
                    ),
                    &e,
                )
            })?;
        }
        for service in &config.services {
            self.health(id, service, &none)?;
        }
        Ok(())
    }

    /// Runs a service's health command every [`HEALTH_INTERVAL_MS`] from the
    /// start of the wait until one exits 0. A try is started while its
    /// start lies before `health_ms` from the first, bounded by the time
    /// left, so the wait ends by `health_ms` and an agent's `health_ms` at
    /// `max_command.wall_ms` keeps the operator's maximum (ADR-072, D2);
    /// one that times out or exits otherwise is a failed try. No try left
    /// is `Unhealthy` with the count and the last try's end.
    fn health(
        &self,
        id: &SandboxId,
        service: &crate::config::Service,
        none: &Values,
    ) -> Result<(), ReplicaError> {
        let (program, args, environment) = match &service.run {
            ServiceRun::Command {
                health,
                environment,
                ..
            } => (
                health.program.clone(),
                render_all(&health.args, none)?,
                render_environment(environment, none)?,
            ),
            ServiceRun::Postgresql(server) => {
                let c = server_start::health_command(server, &service.container);
                (c.program, c.args, c.environment)
            }
        };
        let start = self.timer.now_ms();
        let mut tries: u64 = 0;
        loop {
            let at = self.timer.now_ms();
            tries += 1;
            // The first try starts at 0 and every later one before the
            // deadline (checked below, after the sleep too), so at least
            // 1 ms is left.
            let left = service
                .health_ms
                .saturating_sub(at.saturating_sub(start))
                .max(1);
            let limits = Limits {
                wall_ms: left.min(HEALTH_TRY_WALL_MS),
                output_bytes: SMALL_OUTPUT_BYTES,
            };
            let out = self
                .exec(
                    id,
                    &service.container,
                    &program,
                    args.clone(),
                    environment.clone(),
                    limits,
                )
                .map_err(|e| {
                    sandbox_failed(
                        &format!(
                            "the health command of {:?}",
                            escape_for_detail(&service.name)
                        ),
                        &e,
                    )
                })?;
            if out.status == ExitStatus::Code(0) {
                return Ok(());
            }
            let unhealthy = || ReplicaError::Unhealthy {
                service: service.name.clone(),
                detail: cap_detail(format!(
                    "{tries} tries in {} ms, health_ms {}; the last: {}",
                    self.timer.now_ms().saturating_sub(start),
                    service.health_ms,
                    ended(&out)
                )),
            };
            // The next try starts an interval after this one started, or
            // now if this one took longer.
            let next = at
                .saturating_add(HEALTH_INTERVAL_MS)
                .max(self.timer.now_ms());
            if next.saturating_sub(start) >= service.health_ms {
                return Err(unhealthy());
            }
            let now = self.timer.now_ms();
            if next > now {
                self.timer.sleep_ms(next - now);
            }
            // A sleep that overran the deadline leaves no time to try.
            if self.timer.now_ms().saturating_sub(start) >= service.health_ms {
                return Err(unhealthy());
            }
        }
    }

    /// Runs the setup steps in order; the first that fails ends it.
    fn setup(&self, id: &SandboxId, config: &Config) -> Result<(), ReplicaError> {
        let none = Values::default();
        for (k, step) in config.setup.iter().enumerate() {
            let out = self
                .exec(
                    id,
                    &step.container,
                    &step.run.program,
                    render_all(&step.run.args, &none)?,
                    render_environment(&step.environment, &none)?,
                    step.limits,
                )
                .map_err(|e| ReplicaError::Setup {
                    detail: cap_detail(format!("setup.step[{k}]: {e}")),
                    origin: e.origin(),
                    timed_out: false,
                })?;
            if out.status != ExitStatus::Code(0) {
                return Err(ReplicaError::Setup {
                    detail: cap_detail(format!("setup.step[{k}]: {}", ended(&out))),
                    origin: FaultOrigin::Workload,
                    timed_out: clock_ended(&out),
                });
            }
        }
        Ok(())
    }

    /// Empties the scratch storage of the first container of a pod of
    /// [`empties_scratch`] (#299, ADR-086): one exec of [`RESET_SCRIPT`]
    /// there, under the tool limits, with no variable. `when` names the
    /// point of the open in the detail. Any end but exit 0 is a `Setup`
    /// error that names the reason by the script's exit and carries none
    /// of its output: the names beneath the roots are the workload's.
    /// Whose it is (ADR-087): every exit the script names, and any other
    /// end of its own, the workload's (an entry or an IPC object the open
    /// left, a folder something the open left behind keeps from being
    /// made, an image without the tools); its wall limit, with the clock
    /// mark, by the pod's own CPU limit as every command of the adapter's
    /// own (D6); a refused exec by the sandbox's origin.
    fn reset_scratch(
        &self,
        id: &SandboxId,
        config: &Config,
        when: &str,
    ) -> Result<(), ReplicaError> {
        let mut args = vec![
            String::from("-c"),
            String::from(RESET_SCRIPT),
            String::from(RESET_NAME),
            String::from("/tmp"),
            String::from("/dev/shm"),
            String::from("/proc/sysvipc"),
        ];
        args.extend(crate::config::scratch_folders(config));
        let limits = Limits {
            wall_ms: TOOL_WALL_MS,
            output_bytes: SMALL_OUTPUT_BYTES,
        };
        let first = &config.containers[0].name;
        let (reason, origin, timed_out) =
            match self.exec(id, first, RESET_SHELL, args, Vec::new(), limits) {
                Ok(out) => {
                    let reason = match out.status {
                        ExitStatus::Code(0) => return Ok(()),
                        ExitStatus::Code(3) => String::from(
                            "an entry stayed beneath /tmp or /dev/shm, or a root is no folder",
                        ),
                        ExitStatus::Code(4) => String::from("a System V IPC object stayed"),
                        ExitStatus::Code(5) => String::from("a folder could not be made"),
                        ExitStatus::Code(6) => {
                            String::from("a tool is missing (find, chmod, mkdir or head)")
                        }
                        ExitStatus::TimedOut => {
                            format!("the reset reached its wall limit of {TOOL_WALL_MS} ms")
                        }
                        status => format!("the reset failed ({status:?})"),
                    };
                    let origin = if clock_ended(&out) {
                        tool_clock_origin(&out)
                    } else {
                        FaultOrigin::Workload
                    };
                    (reason, origin, clock_ended(&out))
                }
                // The sandbox's own detail is left out: an output bound it
                // names may quote what the script printed.
                Err(e) => (
                    String::from(
                        "the reset failed: the sandbox refused the exec or its output passed the \
                         bound",
                    ),
                    e.origin(),
                    false,
                ),
            };
        Err(ReplicaError::Setup {
            detail: format!("scratch reset {when}: {reason} (ADR-086)"),
            origin,
            timed_out,
        })
    }

    /// One of the replica's own commands in the database container.
    fn data_command(
        &self,
        id: &SandboxId,
        data: &Data,
        adapter: &DataAdapter<D>,
        what: &str,
        args: Vec<String>,
    ) -> Result<Vec<u8>, ReplicaError> {
        let data_error = |detail: String, origin| ReplicaError::Data {
            detail: cap_detail(detail),
            origin,
            timed_out: false,
        };
        let limits = Limits {
            wall_ms: adapter.limits.wall_ms,
            output_bytes: adapter.limits.output_bytes.min(SMALL_OUTPUT_BYTES),
        };
        let out = self
            .exec(
                id,
                &data.container,
                &adapter.shell,
                args,
                adapter.environment.clone(),
                limits,
            )
            .map_err(|e| data_error(format!("{what}: {e}"), e.origin()))?;
        // The configuration's database server answered with an error.
        if out.status != ExitStatus::Code(0) {
            return Err(ReplicaError::Data {
                detail: cap_detail(format!("{what}: {}", ended(&out))),
                origin: FaultOrigin::Workload,
                timed_out: clock_ended(&out),
            });
        }
        Ok(out.stdout)
    }

    fn psql(
        &self,
        id: &SandboxId,
        data: &Data,
        adapter: &DataAdapter<D>,
        what: &str,
        sql: String,
    ) -> Result<Vec<u8>, ReplicaError> {
        let args = vec![
            String::from("-c"),
            String::from(PSQL_SCRIPT),
            String::from("sh"),
            data.maintenance_database.clone(),
            sql,
        ];
        self.data_command(id, data, adapter, what, args)
    }

    /// Builds the data adapter of `[data]` from its plan, with the seed
    /// database's URL in its environment.
    fn data_adapter(&self, config: &Config, data: &Data) -> Result<DataAdapter<D>, ReplicaError> {
        // The loader refuses a `[data] container` that names no container,
        // so this finds the one `open` pulled the server's image for.
        let image = config
            .containers
            .iter()
            .find(|c| c.name == data.container)
            .map(|c| self.image_ref(config, c))
            // The loader refused such a configuration: the adapter's.
            .ok_or_else(|| host(String::from("[data] container names no container")))?;
        let plan = DataPlan {
            container: data.container.clone(),
            image,
            environment: render_environment(&data.environment, &self.seed_values(data)?)?,
            maintenance_database: data.maintenance_database.clone(),
            prefix: self.data_prefix.clone(),
        };
        // The factory is the runner's wiring: the host's.
        (self.data)(&plan).map_err(|e| host(format!("building the data adapter: {e}")))
    }

    /// The values of the data steps and the data environment: the seed
    /// database's URL.
    fn seed_values(&self, data: &Data) -> Result<Values, ReplicaError> {
        let seed_url = data
            .url
            .render(&Values {
                database: Some(data.seed_database.clone()),
                ..Values::default()
            })
            .map_err(|e| failed(format!("rendering data.url: {e}"), FaultOrigin::Workload))?;
        Ok(Values {
            seed_url: Some(seed_url),
            ..Values::default()
        })
    }

    /// Locks the database superuser out (#324, ADR-092, D1): one exec of
    /// [`LOCK_SCRIPT`] as the data role, right after the services are
    /// healthy and before any code of the tree runs; it turns autovacuum
    /// off for the server's life (ADR-094, D6), ends every other client
    /// session as the lock's role and prints the data directory,
    /// which only a superuser may read (D6). Any other end fails the open
    /// as `Data`, with the output escaped and cut.
    fn lock_server(
        &self,
        id: &SandboxId,
        data: &Data,
        adapter: &DataAdapter<D>,
    ) -> Result<String, ReplicaError> {
        let wall_ms = adapter.limits.wall_ms;
        let out = self.data_command(
            id,
            data,
            adapter,
            "locking the database superuser out (ADR-092)",
            vec![
                String::from("-c"),
                String::from(LOCK_SCRIPT),
                String::from("sh"),
                data.maintenance_database.clone(),
                server_lock::lock_statement(wall_ms),
                String::from(server_lock::AUTOVACUUM_OFF),
                server_lock::autovacuum_stopped(wall_ms),
                server_lock::end_sessions(wall_ms),
                String::from(server_lock::AUTOVACUUM_READ_BACK),
                String::from(DATA_DIRECTORY),
            ],
        )?;
        // What the configuration's server printed: the workload's (ADR-087).
        readback::data_directory(&out).map_err(|detail| ReplicaError::Data {
            detail: cap_detail(format!("the server lock's output: {detail}")),
            origin: FaultOrigin::Workload,
            timed_out: false,
        })
    }

    /// Reads the data directory as the data role right after the services
    /// are healthy, in a pod that is not locked (ADR-092, D6).
    fn read_data_directory(
        &self,
        id: &SandboxId,
        data: &Data,
        adapter: &DataAdapter<D>,
    ) -> Result<String, ReplicaError> {
        let out = self.psql(
            id,
            data,
            adapter,
            "reading the data directory",
            String::from(DATA_DIRECTORY),
        )?;
        readback::data_directory(&out).map_err(|detail| ReplicaError::Data {
            detail: cap_detail(detail),
            origin: FaultOrigin::Workload,
            timed_out: false,
        })
    }

    /// Builds the seed database, loads it as the snapshot, drops it and
    /// applies the sizing rule to `directory`, the data directory read
    /// before any code of the tree ran. In a locked pod (`locked`) the
    /// data role then has no superuser, and after the data steps it
    /// checks that it still cannot run a program, ends every other
    /// client session (ADR-092, D4) and checks that it left nothing on
    /// the server but the seed (ADR-094, D1), before the snapshot is
    /// taken.
    fn data(
        &self,
        id: &SandboxId,
        data: &Data,
        adapter: DataAdapter<D>,
        directory: String,
        locked: bool,
    ) -> Result<PodData<D>, ReplicaError> {
        let data_error = |detail: String, origin| ReplicaError::Data {
            detail: cap_detail(detail),
            origin,
            timed_out: false,
        };
        // What the configuration's own server and container answer is the
        // workload's (ADR-087).
        let workload = |detail: String| data_error(detail, FaultOrigin::Workload);
        let seed = &data.seed_database;
        let seed_values = self.seed_values(data)?;
        // `seed` passed the loader's identifier rule, so the quotes are the
        // only ones in the statement.
        self.psql(
            id,
            data,
            &adapter,
            "creating the seed database",
            format!("CREATE DATABASE \"{seed}\""),
        )?;
        for (k, step) in data.steps.iter().enumerate() {
            let out = self
                .exec(
                    id,
                    &step.container,
                    &step.run.program,
                    render_all(&step.run.args, &seed_values)?,
                    render_environment(&step.environment, &seed_values)?,
                    step.limits,
                )
                .map_err(|e| data_error(format!("data.step[{k}]: {e}"), e.origin()))?;
            if out.status != ExitStatus::Code(0) {
                return Err(ReplicaError::Data {
                    detail: cap_detail(format!("data.step[{k}]: {}", ended(&out))),
                    origin: FaultOrigin::Workload,
                    timed_out: clock_ended(&out),
                });
            }
        }
        if locked {
            self.psql(
                id,
                data,
                &adapter,
                "ending the sessions and checking the server after the data steps (ADR-092, \
                 ADR-094)",
                server_lock::after_data_steps(adapter.limits.wall_ms),
            )?;
        }
        let snapshot = adapter
            .snapshots
            .load(id, &SnapshotSource::new(format!("database:{seed}")))
            .map_err(|e| ReplicaError::Data {
                detail: cap_detail(format!("loading the snapshot from {seed:?}: {e}")),
                origin: e.origin(),
                timed_out: e.timed_out(),
            })?;
        self.psql(
            id,
            data,
            &adapter,
            "dropping the seed database",
            format!("DROP DATABASE \"{seed}\" WITH (FORCE)"),
        )?;
        // The sizing rule of ADR-048, before any copy.
        let name = snapshot.as_str();
        // The data adapter named it: the host's.
        if !database_name_ok(name) {
            return Err(data_error(
                format!(
                    "the snapshot {:?} is not a database name the sizing rule can read",
                    escape_for_detail(name)
                ),
                FaultOrigin::Host,
            ));
        }
        let sizes = self.psql(
            id,
            data,
            &adapter,
            "reading the snapshot's size and max_wal_size",
            format!(
                "SELECT pg_database_size('{name}'), \
                 pg_size_bytes(current_setting('max_wal_size'))"
            ),
        )?;
        let (size, wal) = readback::database_size(&sizes).map_err(workload)?;
        // The copies and the WAL land in the data directory, which need
        // not be on `/tmp`: its own file system is measured.
        let at = escape_for_detail(&directory);
        let stat = self.data_command(
            id,
            data,
            &adapter,
            &format!("reading the free space of the data directory {at:?}"),
            vec![
                String::from("-c"),
                String::from(STAT_SCRIPT),
                String::from("sh"),
                directory.clone(),
            ],
        )?;
        let free = readback::free_bytes(&stat).map_err(workload)?;
        readback::sizing(free, size, data.max_live_copies, wal)
            .map_err(|e| workload(format!("data directory {at:?}: {e}")))?;
        Ok(PodData {
            adapter,
            snapshot,
            url: data.url.clone(),
            max_live_copies: data.max_live_copies,
            copies: BTreeMap::new(),
        })
    }

    /// `open`, `open_checked` and `probe_checks`: with
    /// [`Opening::Checked`] every declared check runs at its time in the
    /// new sandbox, and the runs come back with the pod, lint first
    /// (ADR-075, D3); with [`Opening::Probe`] the same checks run, the pod
    /// stops after the last one and is destroyed before this returns, so
    /// no handle comes back (ADR-080, D3).
    fn open_pod(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        opening: Opening<'_>,
        agent: Option<AgentOpen>,
    ) -> Result<(Option<ReplicaPodId>, ProbedChecks), ReplicaError> {
        // Calls no configuration causes: the runner's, the host's (ADR-087).
        match phase {
            Phase::Prepare => {
                return Err(host(String::from(
                    "a Prepare pod comes from prepare, the one phase with the egress broker",
                )));
            }
            Phase::Verify if !brokers.is_empty() => {
                return Err(host(format!(
                    "a Verify pod takes no broker, {} were given (ADR-042, D2)",
                    brokers.len()
                )));
            }
            _ => {}
        }
        // A pod that locks its server empties its scratch too, and so does
        // an agent job's pod, which keeps the superuser (ADR-092, D3;
        // ADR-098, D2).
        let locks = empties_scratch(phase, &brokers);
        let empties = locks || agent.is_some();
        // The layer is counted as in use before the pod exists, so a
        // release in between cannot take it.
        let (config, at_prepare, layer) = {
            let mut state = self.state();
            let p = state
                .prepared
                .get_mut(prepared.as_str())
                .ok_or(ReplicaError::UnknownPrepared)?;
            if empties {
                service_beside_workspace(&p.config)?;
            }
            if locks {
                service_outside_data(&p.config)?;
                server_not_declared(&p.config)?;
                data_environment_keys(&p.config)?;
                steps_in_data_container(&p.config)?;
            }
            p.open += 1;
            let at_prepare = Pulls {
                containers: p.containers.clone(),
                exemptions: p.exemptions.clone(),
                records: Vec::new(),
            };
            (p.config.clone(), at_prepare, p.layer.clone())
        };
        let unuse = || {
            if let Some(p) = self.state().prepared.get_mut(prepared.as_str()) {
                p.open = p.open.saturating_sub(1);
            }
        };
        // Nothing kept the images in the store since `prepare`, and the
        // port offers no lease: they are pulled again (warm, no request
        // for an operator's reference, nor for an agent's the store pins,
        // ADR-072 D15; one manifest request for any other agent's,
        // ADR-032 S6), and the store must give the same
        // root filesystems and, per container, the same exemption, none
        // included (ADR-058, D9; ADR-072, D1): the record `prepare` gave
        // stays the record of every pod.
        let mut pulled = Pulls::default();
        if let Err(why) = self.pull_all(&config, &mut pulled) {
            unuse();
            return Err(failed(
                format!("opening the pod: {}", why.detail),
                why.origin,
            ));
        }
        if pulled.containers != at_prepare.containers {
            unuse();
            let shown: Vec<&str> = pulled
                .containers
                .iter()
                .map(|c| c.rootfs.as_str())
                .collect();
            let was: Vec<&str> = at_prepare
                .containers
                .iter()
                .map(|c| c.rootfs.as_str())
                .collect();
            // The store broke its contract: the host's.
            return Err(host(format!(
                "the image store gave the root filesystems {:?}, not those of prepare {:?}",
                escape_for_detail(&shown.join(" ")),
                escape_for_detail(&was.join(" "))
            )));
        }
        if let Some((c, (now, was))) = config
            .containers
            .iter()
            .zip(pulled.exemptions.iter().zip(&at_prepare.exemptions))
            .find(|(_, (now, was))| now != was)
        {
            unuse();
            let text = |e: &Option<ImageExemption>| match e {
                Some(e) => exemption_text(e),
                None => String::from("none"),
            };
            return Err(host(format!(
                "the image store reported the exemption {:?} for {}@{} of container {:?}, \
                 where prepare saw {:?} (ADR-072, D1)",
                text(now),
                c.image,
                c.digest,
                c.name.as_str(),
                text(was)
            )));
        }
        let mut dependencies = vec![layer];
        let mut limits = config.run_limits;
        if let Some(agent) = agent {
            limits = match agent_limits(limits, agent.extra, pulled.containers.len()) {
                Ok(limits) => limits,
                Err(why) => {
                    unuse();
                    return Err(host(why));
                }
            };
            dependencies.extend(agent.layers);
        }
        let spec = SandboxSpec {
            phase,
            containers: pulled.containers,
            workspace: workspace.clone(),
            dependencies,
            brokers,
            limits,
            user: self.user,
        };
        let id = match self.sandbox.create(&spec) {
            Ok(id) => id,
            Err(e) => {
                unuse();
                return Err(sandbox_failed("creating the pod", &e));
            }
        };
        let (data, first) = match self.open_in(&id, &config, empties, locks, opening) {
            Ok(opened) => opened,
            Err(e) => {
                unuse();
                return Err(self.abandon(&id, e));
            }
        };
        if matches!(opening, Opening::Probe(_)) {
            // No data step ran, so no copy exists: the sandbox is all
            // there is to destroy, and the layer is free again either way,
            // as `close` frees it.
            let destroyed = self.sandbox.destroy(&id);
            unuse();
            return match destroyed {
                Ok(()) => Ok((None, first)),
                Err(e) => Err(host(format!(
                    "destroying the probe's pod after its checks: {e}"
                ))),
            };
        }
        let handle = self.issue("pod");
        self.state().pods.insert(
            handle.clone(),
            Arc::new(Mutex::new(Pod {
                prepared: String::from(prepared.as_str()),
                sandbox: id,
                config,
                data,
            })),
        );
        Ok((Some(ReplicaPodId::new(handle)), first))
    }

    fn open_in(
        &self,
        id: &SandboxId,
        config: &Config,
        empties: bool,
        locks: bool,
        opening: Opening<'_>,
    ) -> Result<(Option<PodData<D>>, ProbedChecks), ReplicaError> {
        // Each declared check at its time (ADR-075, D3): before any
        // service, setup or data step, when nothing of the workspace has
        // run yet, or right after setup and before the data steps.
        // A probe's runs come with the files their whole output names
        // (#314, ADR-091 D2), found before the output is cut to its tail.
        let given: &[ProbeFile] = match opening {
            Opening::Probe(files) => files,
            _ => &[],
        };
        let mut runs = Vec::new();
        let mut skipped = Vec::new();
        let at = |after_setup: bool, runs: &mut Vec<(CodeCheckRun, Vec<RelativePath>)>| {
            if opening != Opening::Plain {
                for (check, spec) in config.checks.declared() {
                    if spec.after_setup == after_setup {
                        runs.push(self.code_check_exec(id, config, check, spec, given)?);
                    }
                }
            }
            Ok::<_, ReplicaError>(())
        };
        // The directories made for each file the base lacks, by its
        // number, top down (#314, ADR-091 D1).
        let mut made = BTreeMap::new();
        // The probe's pod starts from the base, and the planted bytes are
        // there only while checks run (ADR-080, D3): written before the
        // checks before setup and the base written back when a check
        // after setup follows, so services and setup run on the base, then
        // written again after setup, where setup left the base bytes: what
        // it changed stays as it left it. It stops after its last check:
        // services and setup only when a check reads what setup writes,
        // never the data steps.
        let files: Option<Vec<(usize, &ProbeFile)>> = match opening {
            Opening::Probe(files) => Some(files.iter().enumerate().collect()),
            _ => None,
        };
        let before = config.checks.declared().any(|(_, spec)| !spec.after_setup);
        let after = config.checks.declared().any(|(_, spec)| spec.after_setup);
        if let Some(files) = &files
            && before
        {
            self.write_probe_files(id, config, files, Written::Planted, &mut made)?;
        }
        at(false, &mut runs)?;
        if let Some(files) = &files {
            if !after {
                return Ok((None, probed(runs, skipped)));
            }
            if before {
                self.write_probe_files(id, config, files, Written::Base, &mut made)?;
            }
        }
        // The data adapter comes first: a declared server is started through
        // its shell (#330, ADR-097, D2).
        let adapter = match &config.data {
            Some(data) => Some((data, self.data_adapter(config, data)?)),
            None => None,
        };
        self.services(id, config, adapter.as_ref().map(|(_, a)| a.shell.as_str()))?;
        // The database server is locked before any code of the tree runs:
        // setup, the checks after setup, the data steps and the runs see a
        // data role without superuser (#324, ADR-092, D1 and D3). Any other
        // pod reads the data directory now, as the locked one does in the
        // lock (D6).
        let server = match adapter {
            Some((data, adapter)) => {
                let directory = if locks {
                    self.lock_server(id, data, &adapter)?
                } else {
                    self.read_data_directory(id, data, &adapter)?
                };
                Some((data, adapter, directory))
            }
            None => None,
        };
        self.setup(id, config)?;
        // A pod of `empties_scratch` starts its later checks and the data
        // steps with empty scratch storage in its first container, and its
        // runs too (#299, ADR-086, D1): reset after setup, and again once
        // the open is done. So does an agent job's pod, whose writers then
        // find no process that could reach its `/tmp` (ADR-098, D2). Any
        // other pod keeps what its open wrote.
        if empties {
            self.reset_scratch(id, config, "after setup")?;
        }
        // What setup left on the database server outside the template
        // is refused before the checks after setup and the data steps
        // see it (#329, ADR-094, D1 and D2): one exec as the data role
        // ends every other client session, then checks that the role has
        // no setting of its own, owns no database and nothing in any, and
        // that no transaction is prepared. Only a locked pod checks: an
        // agent job's pod empties its scratch but keeps the superuser
        // (ADR-098, D2; ADR-092, D3), whose server state is the job's own.
        if locks && let Some((data, adapter, _)) = &server {
            self.psql(
                id,
                data,
                adapter,
                "ending the sessions and checking the server after setup (ADR-094)",
                server_lock::after_setup(adapter.limits.wall_ms),
            )?;
        }
        if let Some(files) = &files {
            let mut kept = Vec::with_capacity(files.len());
            for (n, file) in files {
                if self.left_by_setup(id, config, *n, file)? {
                    kept.push((*n, *file));
                } else {
                    skipped.push(file.path.clone());
                }
            }
            self.write_probe_files(id, config, &kept, Written::Planted, &mut made)?;
        }
        at(true, &mut runs)?;
        if files.is_some() {
            return Ok((None, probed(runs, skipped)));
        }
        let data = match server {
            Some((data, adapter, directory)) => {
                Some(self.data(id, data, adapter, directory, locks)?)
            }
            None => None,
        };
        if empties {
            // The snapshot lives in the pod and goes when it is destroyed.
            self.reset_scratch(id, config, "at the end of the open")?;
        }
        Ok((data, probed(runs, skipped)))
    }

    // ------------------------------------------------------------------ tests

    /// The run's copy, made on its first use.
    fn copy_for(&self, pod: &mut Pod<D>, run: &RunId) -> Result<RunData, ReplicaError> {
        let Some(data) = pod.data.as_mut() else {
            return Ok(RunData { database_url: None });
        };
        if let Some(c) = data.copies.get(run) {
            return Ok(RunData {
                database_url: Some(c.url.clone()),
            });
        }
        let live = u64::try_from(data.copies.len()).unwrap_or(u64::MAX);
        if live >= data.max_live_copies {
            // The configuration's own bound.
            return Err(ReplicaError::Data {
                detail: format!(
                    "the pod holds {live} live copies, max_live_copies {}: run {:?} gets none",
                    data.max_live_copies,
                    escape_for_detail(run.as_str())
                ),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        let copy = data
            .adapter
            .snapshots
            .copy(&data.snapshot, run)
            .map_err(|e| ReplicaError::Data {
                detail: cap_detail(format!("copying the snapshot: {e}")),
                origin: e.origin(),
                timed_out: e.timed_out(),
            })?;
        if !database_name_ok(copy.as_str()) {
            let detail = format!(
                "the copy {:?} is not a database name a URL can carry",
                escape_for_detail(copy.as_str())
            );
            let _ = data.adapter.snapshots.remove_copy(&copy);
            // The data adapter named it: the host's.
            return Err(ReplicaError::Data {
                detail,
                origin: FaultOrigin::Host,
                timed_out: false,
            });
        }
        let url = data
            .url
            .render(&Values {
                database: Some(String::from(copy.as_str())),
                ..Values::default()
            })
            .map_err(|e| failed(format!("rendering data.url: {e}"), FaultOrigin::Workload))?;
        data.copies.insert(
            run.clone(),
            RunCopy {
                copy,
                url: url.clone(),
            },
        );
        Ok(RunData {
            database_url: Some(url),
        })
    }

    /// Reads the report after a suite command: `Some` when `cat` read it
    /// whole, `None` when there is none. A report past `report_bytes` fails
    /// `cat`'s exec (ADR-042, D2), and under an exit status the verdict
    /// judges that is `NoReport`; it is never cut.
    fn read_report(
        &self,
        pod: &Pod<D>,
        suite: &str,
        status: ExitStatus,
    ) -> Result<Option<Vec<u8>>, ReplicaError> {
        let tests = &pod.config.tests;
        let limits = Limits {
            wall_ms: TOOL_WALL_MS,
            output_bytes: tests.report_bytes,
        };
        let first = &pod.config.containers[0].name;
        let judged =
            status == ExitStatus::Code(0) || status == ExitStatus::Code(tests.failure_exit);
        let args = vec![
            String::from("-c"),
            String::from(READ_REGULAR),
            String::from(NAME),
            tests.junit.clone(),
        ];
        match self.exec(
            &pod.sandbox,
            first,
            placement::SHELL,
            args,
            Vec::new(),
            limits,
        ) {
            Ok(out) if out.status == ExitStatus::Code(0) => {
                if u64::try_from(out.stdout.len()).unwrap_or(u64::MAX) > tests.report_bytes {
                    if judged {
                        return Err(ReplicaError::NoReport {
                            detail: format!(
                                "suite {:?}: the report passed report_bytes {}",
                                escape_for_detail(suite),
                                tests.report_bytes
                            ),
                            origin: FaultOrigin::Workload,
                            output: String::new(),
                        });
                    }
                    return Ok(None);
                }
                Ok(Some(out.stdout))
            }
            // The read at its wall limit: that is not the suite's leaving
            // no report (review run 2 of #317, finding 3). Under a status
            // the verdict does not judge the run stands on its status, as
            // with any report that cannot be read (review run 3, finding
            // 3); under one it judges, the read's own failure with the
            // clock mark, by the pod's CPU limit (ADR-087, D6).
            Ok(out) if clock_ended(&out) => {
                if !judged {
                    return Ok(None);
                }
                Err(tool_ended(
                    format!(
                        "reading the report of suite {:?} after it exited with {status:?}: {}",
                        escape_for_detail(suite),
                        ended(&out)
                    ),
                    &out,
                ))
            }
            // Nothing at the path, a FIFO or anything else that is no
            // regular file (NOT_REGULAR), or a file the read cannot open:
            // no report.
            Ok(_) => Ok(None),
            Err(e) if judged => Err(ReplicaError::NoReport {
                detail: cap_detail(format!(
                    "suite {:?} exited with {status:?}: its report could not be read within \
                     report_bytes {}: {e}",
                    escape_for_detail(suite),
                    tests.report_bytes
                )),
                origin: e.origin(),
                output: String::new(),
            }),
            Err(_) => Ok(None),
        }
    }

    /// Runs one suite command: removes the report path, runs the command,
    /// reads the report (ADR-058, D7).
    fn run_suite(
        &self,
        pod: &Pod<D>,
        suite: &Suite,
        argv: &Argv,
        values: &Values,
    ) -> Result<SuiteOutput, ReplicaError> {
        let tests = &pod.config.tests;
        let first = &pod.config.containers[0].name;
        let small = Limits {
            wall_ms: TOOL_WALL_MS,
            output_bytes: SMALL_OUTPUT_BYTES,
        };
        let rm = vec![String::from("-f"), String::from("--"), tests.junit.clone()];
        let removed = self
            .exec(&pod.sandbox, first, RM, rm, Vec::new(), small)
            .map_err(|e| {
                sandbox_failed(&format!("removing the report path {:?}", tests.junit), &e)
            })?;
        // The configuration's report path, in the tree its commands left;
        // `rm` opens no file there, so its wall limit is the host's clock
        // (ADR-087, D6).
        if removed.status != ExitStatus::Code(0) {
            return Err(tool_ended(
                format!(
                    "removing the report path {:?} before suite {:?}: {}",
                    tests.junit,
                    escape_for_detail(&suite.name),
                    ended(&removed)
                ),
                &removed,
            ));
        }
        let out = self
            .exec(
                &pod.sandbox,
                first,
                &argv.program,
                render_all(&argv.args, values)?,
                render_environment(&suite.environment, values)?,
                suite.limits,
            )
            .map_err(|e| {
                sandbox_failed(
                    &format!("running suite {:?}", escape_for_detail(&suite.name)),
                    &e,
                )
            })?;
        let report = self.read_report(pod, &suite.name, out.status)?;
        Ok(SuiteOutput {
            suite: suite.name.clone(),
            status: out.status,
            report,
            refusals: out.refusals,
            output: verdict::tail(&out.stderr, &out.stdout),
        })
    }

    fn test_in(
        &self,
        pod: &mut Pod<D>,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        // Checked before the run's copy is made: a selection that cannot
        // run takes no copy.
        match selection {
            Selection::Baseline => {}
            Selection::Single { file, name } => {
                verdict::single_test(&pod.config.tests, file, name)?;
            }
            Selection::File { file } => {
                verdict::file_test(&pod.config.tests, file)?;
            }
            Selection::Suite { suite } => {
                verdict::named_suite(&pod.config.tests, suite)?;
            }
        }
        let database_url = self.copy_for(pod, run)?.database_url;
        let tests = pod.config.tests.clone();
        match selection {
            Selection::Baseline => {
                let mut outputs = Vec::new();
                for suite in &tests.suites {
                    let values = Values {
                        junit: Some(tests.junit.clone()),
                        database_url: database_url.clone(),
                        ..Values::default()
                    };
                    let argv = suite.baseline_on(self.arch);
                    outputs.push(self.run_suite(pod, suite, &argv, &values)?);
                }
                verdict::baseline(&tests, outputs)
            }
            Selection::Single { file, name } => {
                let (suite, mut values) = verdict::single_test(&tests, file, name)?;
                values.database_url = database_url;
                let output = self.run_suite(pod, suite, &suite.single, &values)?;
                verdict::single(&tests, file, name, output)
            }
            Selection::File { file } => {
                let (suite, mut values) = verdict::file_test(&tests, file)?;
                values.database_url = database_url;
                let output = self.run_suite(pod, suite, &suite.single, &values)?;
                verdict::file(&tests, file, output)
            }
            Selection::Suite { suite: name } => {
                let suite = verdict::named_suite(&tests, name)?;
                let values = Values {
                    junit: Some(tests.junit.clone()),
                    database_url,
                    ..Values::default()
                };
                let argv = suite.baseline_on(self.arch);
                let output = self.run_suite(pod, suite, &argv, &values)?;
                verdict::suite(&tests, name, output)
            }
        }
    }

    /// Writes each file with [`PLANT_SCRIPT`] in the first container, in
    /// order, after [`plant_problem`] passed every one; the first write
    /// that fails ends it (ADR-072, D4). Consecutive empty files go in
    /// batches of at most [`PLANT_BATCH_BYTES`] of path arguments and their
    /// pointers, one exec of [`PLANT_EMPTY_SCRIPT`] each (#303, ADR-082
    /// D4).
    fn plant_in(
        &self,
        pod: &Pod<D>,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        // The caller's files: the host's.
        if let Some(problem) = plant_problem(files) {
            return Err(host(problem));
        }
        let argument = |path: &RelativePath| format!("{WORKSPACE_PREFIX}{}", path.as_str());
        let mut n = 0;
        while let Some((path, content)) = files.get(n) {
            if !content.is_empty() {
                self.plant_one(pod, n, path, content)?;
                n += 1;
                continue;
            }
            let mut batch = Vec::new();
            let mut bytes = 0;
            while let Some((path, content)) = files.get(n + batch.len()) {
                let arg = argument(path);
                // The path, its NUL and its pointer (PLANT_BATCH_BYTES).
                let charge = arg.len() + 1 + PLANT_POINTER_BYTES;
                if !content.is_empty() || (!batch.is_empty() && bytes + charge > PLANT_BATCH_BYTES)
                {
                    break;
                }
                bytes += charge;
                batch.push(arg);
            }
            let count = batch.len();
            self.plant_empty(pod, n, path, batch)?;
            n += count;
        }
        Ok(())
    }

    /// The limits of a plant exec.
    fn plant_limits() -> Limits {
        Limits {
            wall_ms: TOOL_WALL_MS,
            output_bytes: SMALL_OUTPUT_BYTES,
        }
    }

    /// File `n` with [`PLANT_SCRIPT`] under `/bin/sh`, the content in
    /// [`PLANT_VARIABLE`], the path as `$1`.
    fn plant_one(
        &self,
        pod: &Pod<D>,
        n: usize,
        path: &RelativePath,
        content: &[u8],
    ) -> Result<(), ReplicaError> {
        let at = format!(
            "planting file {n} at {:?}",
            escape_for_detail(path.as_str())
        );
        let content = String::from_utf8(content.to_vec())
            .map_err(|_| host(format!("{at}: its content is not UTF-8")))?;
        let args = vec![
            String::from("-c"),
            String::from(PLANT_SCRIPT),
            String::from(PLANT_NAME),
            format!("{WORKSPACE_PREFIX}{}", path.as_str()),
        ];
        let environment = vec![(String::from(PLANT_VARIABLE), content)];
        let first = &pod.config.containers[0].name;
        let out = self
            .exec(
                &pod.sandbox,
                first,
                placement::SHELL,
                args,
                environment,
                Self::plant_limits(),
            )
            .map_err(|e| sandbox_failed(&at, &e))?;
        // The tree the configuration left refused the write; the script
        // writes only the file its own exclusive create made, so its wall
        // limit is judged by the pod's CPU limit (ADR-087, D6).
        if out.status != ExitStatus::Code(0) {
            return Err(tool_ended(format!("{at}: {}", ended(&out)), &out));
        }
        Ok(())
    }

    /// The empty files `n` on, at the absolute `paths` (the first one is
    /// `first`), with one exec of [`PLANT_EMPTY_SCRIPT`] under `/bin/sh`;
    /// its error output names the path that failed.
    fn plant_empty(
        &self,
        pod: &Pod<D>,
        n: usize,
        first: &RelativePath,
        paths: Vec<String>,
    ) -> Result<(), ReplicaError> {
        let at = format!(
            "planting the {} empty files {n} on, from {:?}",
            paths.len(),
            escape_for_detail(first.as_str())
        );
        let mut args = vec![
            String::from("-c"),
            String::from(PLANT_EMPTY_SCRIPT),
            String::from(PLANT_NAME),
        ];
        args.extend(paths);
        let container = &pod.config.containers[0].name;
        let out = self
            .exec(
                &pod.sandbox,
                container,
                placement::SHELL,
                args,
                Vec::new(),
                Self::plant_limits(),
            )
            .map_err(|e| sandbox_failed(&at, &e))?;
        // The tree the configuration left refused the write; the script
        // writes only the file its own exclusive create made, so its wall
        // limit is judged by the pod's CPU limit (ADR-087, D6).
        if out.status != ExitStatus::Code(0) {
            return Err(tool_ended(format!("{at}: {}", ended(&out)), &out));
        }
        Ok(())
    }

    /// Whether setup left a probe file as the base has it: a regular file
    /// with exactly its base bytes ([`PROBE_LOOK`], ADR-080, D3), or, for a
    /// file the base lacks, nothing at its path and no link or
    /// non-directory above it ([`PROBE_LOOK_ABSENT`], #314, ADR-091 D1). An
    /// exec that fails, or that ends in any way but `head`'s 0 (the
    /// look's 0) and [`PROBE_NOT_LEFT`], is `Failed`.
    fn left_by_setup(
        &self,
        id: &SandboxId,
        config: &Config,
        n: usize,
        file: &ProbeFile,
    ) -> Result<bool, ReplicaError> {
        let at = format!(
            "reading what setup left of probe file {n} at {:?}",
            escape_for_detail(file.path.as_str())
        );
        let path = format!("{WORKSPACE_PREFIX}{}", file.path.as_str());
        let (args, limits) = match &file.base {
            Some(base) => {
                // One byte past the base tells a longer file from an equal
                // one.
                let first = base.len().saturating_add(1);
                let args = vec![
                    String::from("-c"),
                    String::from(PROBE_LOOK),
                    String::from(PROBE_NAME),
                    path,
                    first.to_string(),
                ];
                let limits = Limits {
                    wall_ms: TOOL_WALL_MS,
                    output_bytes: u64::try_from(first)
                        .unwrap_or(u64::MAX)
                        .max(SMALL_OUTPUT_BYTES),
                };
                (args, limits)
            }
            None => {
                let args = vec![
                    String::from("-c"),
                    String::from(PROBE_LOOK_ABSENT),
                    String::from(PROBE_NAME),
                    path,
                    String::from(PROBE_ROOT),
                ];
                let limits = Limits {
                    wall_ms: TOOL_WALL_MS,
                    output_bytes: SMALL_OUTPUT_BYTES,
                };
                (args, limits)
            }
        };
        let container = &config.containers[0].name;
        let out = self
            .exec(id, container, placement::SHELL, args, Vec::new(), limits)
            .map_err(|e| sandbox_failed(&at, &e))?;
        match (out.status, &file.base) {
            (ExitStatus::Code(0), Some(base)) => Ok(out.stdout == *base),
            (ExitStatus::Code(0), None) => Ok(true),
            (ExitStatus::Code(PROBE_NOT_LEFT), _) => Ok(false),
            // The tree setup left could not be read.
            _ => Err(tool_ended(format!("{at}: {}", ended(&out)), &out)),
        }
    }

    /// Writes each probe file's planted or base bytes at its path in the
    /// first container's workspace and reads it back (ADR-080, D3): the
    /// start line [`PROBE_START`] empties the file, which must be a
    /// regular file and no link, then one [`PLACE_APPEND`] per chunk of
    /// the bytes in base64 (ADR-070, D4's transport), then `cat` of the
    /// path, whose output must be the bytes. A file the base lacks (#314,
    /// ADR-091 D1) starts with [`PROBE_CREATE`] instead, whose made
    /// directories go into `made` under the file's number, and its base
    /// write is [`PROBE_REMOVE`] of the file and exactly those
    /// directories, deepest first. The base write goes through the files
    /// in reverse: a directory a file's create made can only hold later
    /// files of the call and the directories their creates made, so each
    /// is empty once those are gone, and no removal meets one another
    /// file still sits in. Every exec has [`TOOL_WALL_MS`]; the first that
    /// fails ends the probe as `Failed`.
    fn write_probe_files(
        &self,
        id: &SandboxId,
        config: &Config,
        files: &[(usize, &ProbeFile)],
        written: Written,
        made: &mut BTreeMap<usize, Vec<String>>,
    ) -> Result<(), ReplicaError> {
        let first = &config.containers[0].name;
        let small = Limits {
            wall_ms: TOOL_WALL_MS,
            output_bytes: SMALL_OUTPUT_BYTES,
        };
        let order: Vec<&(usize, &ProbeFile)> = match written {
            Written::Planted => files.iter().collect(),
            Written::Base => files.iter().rev().collect(),
        };
        for (n, file) in order {
            let destination = format!("{WORKSPACE_PREFIX}{}", file.path.as_str());
            let at = format!(
                "writing the {} bytes of probe file {n} at {:?}",
                written.name(),
                escape_for_detail(file.path.as_str())
            );
            let run = |script: &str, extra: Vec<String>, what: &str, limits: Limits| {
                let mut args = vec![
                    String::from("-c"),
                    String::from(script),
                    String::from(PROBE_NAME),
                    destination.clone(),
                ];
                args.extend(extra);
                let out = self
                    .exec(id, first, placement::SHELL, args, Vec::new(), limits)
                    .map_err(|e| sandbox_failed(&format!("{at}: {what}"), &e))?;
                if out.status == ExitStatus::Code(0) {
                    Ok(out.stdout)
                } else {
                    // The tree setup left refused the write.
                    Err(tool_ended(format!("{at}: {what}: {}", ended(&out)), &out))
                }
            };
            let bytes = match (written, &file.base) {
                (Written::Planted, _) => &file.planted,
                (Written::Base, Some(base)) => base,
                (Written::Base, None) => {
                    // Exactly what the create made goes, deepest first.
                    let mut extra = made.remove(n).unwrap_or_default();
                    extra.reverse();
                    run(PROBE_REMOVE, extra, "the removal", small)?;
                    continue;
                }
            };
            if file.base.is_some() {
                run(PROBE_START, Vec::new(), "the start", small)?;
            } else {
                // Each ancestor's path and its NUL, at most.
                let printed: usize = file
                    .path
                    .as_str()
                    .match_indices('/')
                    .map(|(k, _)| PROBE_ROOT.len() + 1 + k + 1)
                    .sum();
                let limits = Limits {
                    wall_ms: TOOL_WALL_MS,
                    output_bytes: u64::try_from(printed)
                        .unwrap_or(u64::MAX)
                        .max(SMALL_OUTPUT_BYTES),
                };
                let out = run(
                    PROBE_CREATE,
                    vec![String::from(PROBE_ROOT)],
                    "the create",
                    limits,
                )?;
                // Whose a list that is no tail is: `made_dirs`.
                let dirs = made_dirs(&out, &file.path).map_err(|(problem, origin)| {
                    failed(format!("{at}: the create: {problem}"), origin)
                })?;
                made.insert(*n, dirs);
            }
            for (k, chunk) in placement::chunks(bytes).enumerate() {
                run(
                    PROBE_APPEND,
                    vec![placement::encode(chunk)],
                    &format!("chunk {k}"),
                    small,
                )?;
            }
            let limits = Limits {
                wall_ms: TOOL_WALL_MS,
                output_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX).max(1),
            };
            let args = vec![
                String::from("-c"),
                String::from(READ_REGULAR),
                String::from(PROBE_NAME),
                destination.clone(),
            ];
            let out = self
                .exec(id, first, placement::SHELL, args, Vec::new(), limits)
                .map_err(|e| sandbox_failed(&format!("{at}: reading it back"), &e))?;
            // A file the pod's own processes changed or hid is the
            // workload's.
            if out.status != ExitStatus::Code(0) {
                return Err(tool_ended(
                    format!("{at}: reading it back: {}", ended(&out)),
                    &out,
                ));
            }
            if out.stdout != *bytes {
                return Err(failed(
                    format!(
                        "{at}: the file holds {} bytes in the pod that are not the {} written",
                        out.stdout.len(),
                        bytes.len()
                    ),
                    FaultOrigin::Workload,
                ));
            }
        }
        Ok(())
    }

    /// One exec of a declared check in the first container, as the
    /// configuration writes it: no report removed or read, no copy taken
    /// (ADR-075, D2). The exit is classified by the check's failure exit.
    /// Returned with the files of `given` whose path its whole standard
    /// error or whole standard output names
    /// ([`boneli_app::output_names`] with the root [`WORKSPACE_PREFIX`]),
    /// in the order given, found before the output is cut to its tail
    /// (#314, ADR-091 D2).
    fn code_check_exec(
        &self,
        sandbox: &SandboxId,
        config: &Config,
        check: CodeCheck,
        spec: &CodeCheckSpec,
        given: &[ProbeFile],
    ) -> Result<(CodeCheckRun, Vec<RelativePath>), ReplicaError> {
        let first = &config.containers[0].name;
        let values = Values::default();
        let out = self
            .exec(
                sandbox,
                first,
                &spec.run.program,
                render_all(&spec.run.args, &values)?,
                render_environment(&spec.environment, &values)?,
                spec.limits,
            )
            .map_err(|e| sandbox_failed(&format!("running the {check} check"), &e))?;
        let named = given
            .iter()
            .filter(|f| {
                output_names(&out.stderr, &f.path, &[WORKSPACE_PREFIX])
                    || output_names(&out.stdout, &f.path, &[WORKSPACE_PREFIX])
            })
            .map(|f| f.path.clone())
            .collect();
        let mut output = out.stderr;
        output.extend_from_slice(&out.stdout);
        let run = CodeCheckRun {
            check,
            status: out.status,
            outcome: CodeCheckOutcome::of(out.status, spec.failure_exit),
            tail: readback::tail(&output, CODE_CHECK_TAIL_BYTES),
            refusals: out.refusals,
        };
        Ok((run, named))
    }

    /// Removes the copies and destroys the pod. A failed destroy is the
    /// host's; a copy's removal is whose its error says; one of the host's
    /// makes the whole failure the host's (ADR-087).
    fn close_pod(&self, sandbox: &SandboxId, data: Option<PodData<D>>) -> Result<(), ReplicaError> {
        let mut problems = Vec::new();
        let mut origin = FaultOrigin::Workload;
        let mut whose = |o: FaultOrigin| {
            if o == FaultOrigin::Host {
                origin = FaultOrigin::Host;
            }
        };
        if let Some(data) = &data {
            for (run, c) in &data.copies {
                if let Err(e) = data.adapter.snapshots.remove_copy(&c.copy) {
                    whose(e.origin());
                    problems.push(format!(
                        "removing the copy of run {:?}: {e}",
                        escape_for_detail(run.as_str())
                    ));
                }
            }
        }
        if let Err(e) = self.sandbox.destroy(sandbox) {
            whose(FaultOrigin::Host);
            problems.push(format!("destroying the pod: {e}"));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(failed(problems.join("; "), origin))
        }
    }
}

/// The runs of an open, lint first, each with the files given that its
/// whole output named (#314, ADR-091 D2), and the files setup did not
/// leave.
fn probed(
    mut runs: Vec<(CodeCheckRun, Vec<RelativePath>)>,
    skipped: Vec<RelativePath>,
) -> ProbedChecks {
    runs.sort_by_key(|(r, _)| r.check);
    let named = runs
        .iter()
        .map(|(r, files)| NamedFiles {
            check: r.check,
            files: files.clone(),
        })
        .collect();
    ProbedChecks {
        runs: runs.into_iter().map(|(r, _)| r).collect(),
        skipped,
        named,
    }
}

/// The created directories [`PROBE_CREATE`] printed for `path`, or why
/// they are not what it can have made, with whose that is: the deepest
/// ancestors of `path` below [`PROBE_ROOT`], top down, each NUL-terminated
/// (#314, ADR-091 D1). Once one ancestor is missing every deeper one is, so
/// the list is a tail of the ancestors; anything else fails the probe.
///
/// A list of ancestors in order that is no tail leaves out a deeper
/// ancestor than one the line made: that one was missing when the line
/// looked, so the deeper one appeared while the line ran, between its
/// `mkdir` of a parent and its look at the child. Only a process of the
/// pod can make it (the runner runs nothing else there meanwhile), so
/// that failure is the workload's (ADR-087, D6; QA of #317). Any other
/// list is output the line cannot print: the host's, fail closed.
pub(crate) fn made_dirs(
    stdout: &[u8],
    path: &RelativePath,
) -> Result<Vec<String>, (String, FaultOrigin)> {
    let host = |why: String| Err((why, FaultOrigin::Host));
    let ancestors: Vec<String> = {
        let parts: Vec<&str> = path.as_str().split('/').collect();
        (1..parts.len())
            .map(|k| format!("{PROBE_ROOT}/{}", parts[..k].join("/")))
            .collect()
    };
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = stdout.strip_suffix(b"\0") else {
        return host(String::from("the made directories end without a NUL"));
    };
    let printed: Vec<&[u8]> = body.split(|b| *b == 0).collect();
    let Some(tail) = ancestors.len().checked_sub(printed.len()) else {
        return host(format!(
            "{} directories printed for a path with {} ancestors",
            printed.len(),
            ancestors.len()
        ));
    };
    if printed
        .iter()
        .zip(&ancestors[tail..])
        .all(|(p, a)| *p == a.as_bytes())
    {
        return Ok(ancestors[tail..].to_vec());
    }
    // Each printed name must be a later ancestor than the one before.
    let mut rest = ancestors.iter();
    let in_order = printed
        .iter()
        .all(|p| rest.by_ref().any(|a| a.as_bytes() == *p));
    if in_order {
        return Err((
            String::from(
                "a deeper directory of the path appeared while the create ran, \
                 after it made a parent of it",
            ),
            FaultOrigin::Workload,
        ));
    }
    host(String::from(
        "the made directories are not the deepest ancestors of the path, top down",
    ))
}

/// What an agent job adds to `[limits.run]` in its pod (ADR-098, D3):
/// the memory and the tasks of claude and its shim, which the replica's
/// configuration does not know of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentExtra {
    /// Added to `memory_bytes`.
    pub memory_bytes: u64,
    /// Added to `processes`.
    pub processes: u32,
}

/// The parts of an agent job's pod that `open_agent` adds to a plain
/// `Agent` pod's.
struct AgentOpen {
    layers: Vec<LayerRef>,
    extra: AgentExtra,
}

/// What [`ReplicaPods::open_pod`] runs in a new pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opening<'a> {
    /// `open`: services, setup and the data steps.
    Plain,
    /// `open_checked`: the same with every declared check at its time
    /// (ADR-075, D3).
    Checked,
    /// `probe_checks`: the declared checks up to the last one, with these
    /// files' planted bytes written around the check runs only, then the
    /// pod is destroyed (ADR-080, D3).
    Probe(&'a [ProbeFile]),
}

/// What the gates' pod-less rules read of a loaded configuration on the
/// platform `arch` (#403, ADR-116): `runner_paths`, `code_checks` and
/// `excluded_files` of a layer prepared from it give exactly these, and
/// `gate_inputs` gives them before any layer exists.
fn gate_inputs_of(config: &Config, arch: Arch) -> GateInputs {
    GateInputs {
        runner_paths: config.runner_paths(),
        code_checks: config.checks.declared().map(|(check, _)| check).collect(),
        excluded_files: config.tests.excluded_files(arch),
    }
}

impl<I, S, D> Replica for ReplicaPods<I, S, D>
where
    I: ImageStore + ?Sized,
    S: Sandbox + ?Sized,
    D: DataSnapshot,
{
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.load(config).map(|_| ())
    }

    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.load(config).map(|c| c.prepare.egress)
    }

    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        let mut pulls = Pulls::default();
        let result = self.prepare_with(config, workspace, egress, &mut pulls);
        PrepareReport {
            exemptions: pulls.records,
            result,
        }
    }

    fn agent_policy(&self) -> AgentPolicy {
        AgentPolicy {
            platform: self.platform.clone(),
            egress: self.policy.agent_egress().to_vec(),
            images: self.policy.images().to_vec(),
            max_pod: self.policy.max_pod(),
            max_command: self.policy.max_command(),
        }
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.state()
            .prepared
            .get(prepared.as_str())
            .map(|p| gate_inputs_of(&p.config, self.arch).runner_paths)
            .ok_or(ReplicaError::UnknownPrepared)
    }

    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.state()
            .prepared
            .get(prepared.as_str())
            .map(|p| gate_inputs_of(&p.config, self.arch).code_checks)
            .ok_or(ReplicaError::UnknownPrepared)
    }

    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        self.state()
            .prepared
            .get(prepared.as_str())
            .map(|p| {
                p.config
                    .checks
                    .declared()
                    .map(|(check, spec)| CheckCommand {
                        check,
                        after_setup: spec.after_setup,
                        // A check's arguments hold no placeholder (ADR-075,
                        // D1), so each is its literal text.
                        run: core::iter::once(spec.run.program.clone())
                            .chain(spec.run.args.iter().filter_map(|a| a.literal()))
                            .collect(),
                        config_paths: spec.config_paths.clone(),
                    })
                    .collect()
            })
            .ok_or(ReplicaError::UnknownPrepared)
    }

    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        // Every layer of this adapter was prepared for its own platform.
        self.state()
            .prepared
            .get(prepared.as_str())
            .map(|p| gate_inputs_of(&p.config, self.arch).excluded_files)
            .ok_or(ReplicaError::UnknownPrepared)
    }

    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        // The configuration `prepare` would load and keep, on this
        // adapter's own platform: the same function the prepared layer's
        // answers come from, so the two cannot drift (#403, ADR-116).
        self.load(config).map(|c| gate_inputs_of(&c, self.arch))
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        match self.open_pod(prepared, phase, workspace, brokers, Opening::Plain, None)? {
            (Some(pod), _) => Ok(pod),
            (None, _) => Err(host(String::from("opening the pod gave no handle"))),
        }
    }

    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        match self.open_pod(
            prepared,
            Phase::Verify,
            workspace,
            Vec::new(),
            Opening::Checked,
            None,
        )? {
            (Some(pod), probed) => Ok((pod, probed.runs)),
            (None, _) => Err(host(String::from("opening the pod gave no handle"))),
        }
    }

    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        let declared = {
            let state = self.state();
            let p = state
                .prepared
                .get(prepared.as_str())
                .ok_or(ReplicaError::UnknownPrepared)?;
            p.config.checks.declared().count()
        };
        if declared == 0 {
            return Ok(ProbedChecks::default());
        }
        self.open_pod(
            prepared,
            Phase::Verify,
            workspace,
            Vec::new(),
            Opening::Probe(files),
            None,
        )
        .map(|(_, probed)| probed)
    }

    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        let pod = self.pod(pod)?;
        let mut pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        self.copy_for(&mut pod, run)
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let pod = self.pod(pod)?;
        // One selection at a time per pod: every suite writes the same
        // report path.
        let mut pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        self.test_in(&mut pod, run, selection)
    }

    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.load(config).map(|c| render::suite_infos(&c))
    }

    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        let pod = self.pod(pod)?;
        // One command at a time per pod, as for `test`.
        let pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        self.plant_in(&pod, files)
    }

    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        let pod = self.pod(pod)?;
        let pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        self.sandbox
            .export(&pod.sandbox)
            .map_err(|e| sandbox_failed("exporting the workspace", &e))
    }

    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        let pod = self.pod(pod)?;
        let pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        self.sandbox
            .export_with_skipped(&pod.sandbox)
            .map_err(|e| sandbox_failed("exporting the workspace with its skipped nodes", &e))
    }

    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        // The adapter's own rules first; the two fields the adoption
        // replaces touch none of them.
        self.load(config)?;
        render::adopt(config, adoption, &self.policy)
    }

    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        let pod = self.pod(pod)?;
        let pod = pod.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(pod.sandbox.clone())
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        let entry = self
            .state()
            .pods
            .remove(pod.as_str())
            .ok_or(ReplicaError::UnknownPod)?;
        // A test still running on the pod ends before it is closed.
        let (prepared, sandbox, data) = {
            let mut guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            (
                std::mem::take(&mut guard.prepared),
                guard.sandbox.clone(),
                guard.data.take(),
            )
        };
        let result = self.close_pod(&sandbox, data);
        if let Some(p) = self.state().prepared.get_mut(&prepared) {
            p.open = p.open.saturating_sub(1);
        }
        result
    }

    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        // Taken out of the map while the sandbox releases it, so no `open`
        // can mount it in between; put back if the release fails.
        let entry = {
            let mut state = self.state();
            let p = state
                .prepared
                .get(prepared.as_str())
                .ok_or(ReplicaError::UnknownPrepared)?;
            if p.open > 0 {
                // The caller's: the host's.
                return Err(host(format!(
                    "the prepared layer is in use by {} open pods",
                    p.open
                )));
            }
            state
                .prepared
                .remove(prepared.as_str())
                .ok_or(ReplicaError::UnknownPrepared)?
        };
        match self.sandbox.release(&entry.layer) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.state()
                    .prepared
                    .insert(String::from(prepared.as_str()), entry);
                Err(host(format!("releasing the layer: {e}")))
            }
        }
    }
}

//! A scripted pod for the pod adapter's tests (#13, part 3): the `Sandbox`
//! port as a model that runs a handful of fake programs, an image store
//! that records its pulls, a data adapter that names its databases as
//! `boneli-data-postgres` does, and a clock the health wait sleeps on.
//!
//! The fake programs act by their arguments, so a configuration says what
//! each command does:
//!
//! - `/fake/runner`: a test runner. `--exit=<n>` is its exit code;
//!   `--pass=<n>`, `--fail=<n>`, `--skip=<n>` the cases of a baseline
//!   report in `--file=<f>` (default `a.test.js`); `--report=<path>`
//!   writes the report there (none without it); `--bytes=<n>` pads the
//!   report to exactly that size. `--single <file> <pattern>` writes one
//!   case of that file and the pattern's name, with `--outcome=` `pass`,
//!   `fail` or `skip`; the name `absent` writes no case. With the pattern
//!   [`MATCH_ALL`] (a `File` selection) it writes one case of that file per
//!   letter of `--cases=` (`p` passed, `f` failed, `e` errored, `s`
//!   skipped), named `case <k>`, or for `n` one passed case named after
//!   the file (Node's case for a file with no test), none without it, and
//!   one passed case of the file `--also=<f>`. A file planted in the
//!   workspace (`/workspace/<file>`) is read instead: one case per line
//!   `pass <name>`, `fail <name>` or `unhandled <name>` (a passed case and
//!   an unhandled error), all of them for [`MATCH_ALL`], else those of the
//!   pattern's name, and exit 1 when one failed or left an unhandled error. For the file
//!   `--named-for=<f>` it writes only a passed case named `../<f>`, as Node
//!   names the file from a subdirectory,
//!   and for the file `--near-for=<f>` one passed case of `<f>x` more.
//!   A baseline with `--fails-on=<a>,<b>,...` adds a failed case `reads
//!   <p>` and exits 1 for each of those paths that is a scratch file of
//!   the pod (beneath `/tmp/` or `/dev/shm/`), and with `--needs-dir=<d>`
//!   a failed case `needs <d>` when that folder is missing (#299).
//!   With `--all=<a>,<b>,...` a baseline runs files, as a runner that
//!   takes them as arguments does: of those listed, every one whose path
//!   holds an argument that is no option, or all of them without such an
//!   argument. Each gets one passed case `runs`, or a skipped one for the
//!   file `--skips=<f>` (ADR-125, D1).
//!   `--outcome=unhandled` writes the case passed and exits 1. With
//!   `--node` it writes its reports in Node 22's layout (no file on any
//!   case) and reports an unhandled error as Node does: a failed case
//!   named after the file, whatever the name filter, beside the passed
//!   one (ADR-072, D15).
//! - `/fake/step`: exits with `--exit=<n>` and says so on stderr, or ends
//!   at its wall limit with `--timeout`;
//!   `--check-exit=<n>` writes `<n>` to `/workspace/check-exit` first, as
//!   a setup program of the workspace could rewrite what a check reads;
//!   `--fail-when=<a>,<b>,...` exits 1 when the pod's workspace bytes or a
//!   file written under `/workspace/` hold one of the texts, as a setup
//!   that compiles or lints the tree fails on a plant (ADR-080);
//!   `--needs=<path>:<line>` exits 1 unless the file of the workspace at
//!   that path holds exactly `<line>` and a line end; and
//!   `--write=<path>:<line>`, `--remove=<path>` and `--link=<path>` write
//!   such a file, remove it, or put a link in its place, each once; each
//!   `--skip=<kind>:<path>` (`dir`, `fifo`, `socket` or `device`) leaves
//!   such a node there, which `export_with_skipped` lists (ADR-089).
//!   `--scratch=<a>,<b>,...` writes those scratch files, `--scratch-dir=<d>`
//!   makes that folder, and `--stuck-scratch` leaves an entry the reset
//!   cannot remove (#299).
//! - `/fake/check`: a code check (ADR-075). It exits with `--exit=<n>`,
//!   or ends with `--signal=<n>` or `--timeout`; it writes `--stdout=<n>`
//!   bytes counting up from `0` to `9` and again, and `check said <n>` on
//!   stderr unless `--quiet`; `--refused` reports one refused call. A file planted at
//!   `/workspace/check-exit` overrides the exit with the number it holds;
//!   with `--when=<text>:<n>` it exits `<n>` when the pod's workspace
//!   bytes or a file written under `/workspace/` hold `<text>`, as a check
//!   that reads its input (ADR-080). `--scratch=<a>,...` writes scratch
//!   files as the step does, and `--scratch-findings=<n>` exits `<n>`
//!   when any scratch file exists, as a check that reads its cache would
//!   (#299). `--write=<path>:<line>` writes such a file of the workspace as
//!   the step does, and `--names=<text>@<p1>,<p2>,...` prints
//!   `/workspace/<p>:1:1 found <text>` on stdout for each listed file that
//!   holds `<text>`, before the `--stdout` bytes, as a tool names the
//!   files it reports (#314, ADR-091 D2).
//! - `/fake/health`, and a declared server's `<bin>/pg_isready -h
//!   127.0.0.1 -p 5432` (ADR-097): fails until the pod's health tries
//!   pass [`FakeSandbox::health_ok_after`], exiting 1 or timing out.
//! - `/fake/postgres`: a service; it is only started.
//! - `/bin/rm`, `/bin/cat`, `/usr/bin/find`, the shim, and the shell with
//!   the adapter's own scripts ([`PSQL_SCRIPT`], [`STAT_SCRIPT`], the
//!   server lock's [`LOCK_SCRIPT`], the session end after the data
//!   steps and the session end and state check after setup, which answer
//!   only once a service was started in the pod and take their faults
//!   from [`Knobs`] (ADR-092, ADR-094),
//!   [`PLANT_SCRIPT`] over [`Knobs::workspace_files`], refusing any entry
//!   at the path, [`PLANT_EMPTY_SCRIPT`] the same way path by path, and
//!   the placement's [`PLACE_START`] and
//!   [`PLACE_APPEND`] on the pod's `/tmp` files, with their faults in [`Knobs`],
//!   and the probe's [`PROBE_LOOK`], [`PROBE_START`] and [`PROBE_APPEND`],
//!   which take a regular file of the pod only; a missing file or a link
//!   is refused as `probe_lines_on_a_real_shell` pins it, and a path in
//!   [`Knobs::fifos`] at once, as `opened_lines_decide_on_their_descriptor`
//!   pins it; [`READ_REGULAR`] reads the report and a probe file back the
//!   same way; the probe's [`PROBE_CREATE`], [`PROBE_REMOVE`] and
//!   [`PROBE_LOOK_ABSENT`] for a file the base lacks, over the files,
//!   links and the folders the create made, as
//!   `absent_probe_lines_on_a_real_shell` pins them (#314, ADR-091 D1);
//!   and the scratch reset's [`RESET_SCRIPT`], which removes the scratch
//!   files and folders and makes the folders it is given, exits 3 on a
//!   stuck entry and takes its faults from [`Knobs`], with the planted
//!   name [`RESET_PLANTED_NAME`] in its output and error).
//!   `find` prints [`Knobs::discovery_before`] until a `/fake/step` ran in the pod and
//!   [`Knobs::discovery`] after.
//!
//! With [`Knobs::exec_ms`] every exec moves the fake clock. As in a real
//! sandbox, an exec that would run past its wall limit is ended there:
//! the clock moves by the wall limit, the command does not run, and the
//! exec ends `TimedOut`.
//!
//! The image store keeps the root filesystems it handed out until a test
//! makes it forget them, and the sandbox, given the store, refuses to
//! create a pod on a root filesystem the store does not hold.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use boneli_app::{
    CaseOutcome, Command, DataError, DataSnapshot, DatabaseCopy, ExecResult, ExitStatus,
    FaultOrigin, ImageError, ImageExemption, ImageOrigin, ImageRef, ImageStore, LayerRef, Limits,
    Phase, Pulled, Refusals, RelativePath, RootfsRef, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, SkippedKind, SkippedNode, SnapshotId, SnapshotSource, TestCase,
    TreePath, WorkspaceExport,
};
use boneli_domain::RunId;

use crate::junit::{write_node_shape, write_vitest_shape};
use crate::placement::{PLACE_APPEND, PLACE_START, decode};
use crate::pod::{
    CAT, FIND, NOT_REGULAR, PLANT_EMPTY_SCRIPT, PLANT_SCRIPT, PLANT_VARIABLE, PROBE_APPEND,
    PROBE_CREATE, PROBE_LOOK, PROBE_LOOK_ABSENT, PROBE_NOT_LEFT, PROBE_REMOVE, PROBE_START,
    PSQL_SCRIPT, READ_REGULAR, RESET_SCRIPT, RM, STAT_SCRIPT, Timer,
};
use crate::server_lock::{DATA_DIRECTORY, LOCK_SCRIPT, PROBE_NO_PROGRAM, STATE_MESSAGE};
use crate::template::{MATCH_ALL, name_from_pattern};

/// The shim's path in the fake pods.
pub(crate) const SHIM: &str = "/run/boneli/shim";

/// The shell of the fake data adapter.
pub(crate) const SHELL: &str = "/bin/sh";

/// A clock that moves only when the adapter sleeps (or an exec costs
/// time, [`Knobs::exec_ms`]).
#[derive(Debug, Default)]
pub(crate) struct FakeTimer {
    now: Mutex<u64>,
    /// What every sleep adds to the time asked for, as a loaded host's
    /// sleep can.
    oversleep: Mutex<u64>,
}

impl FakeTimer {
    pub(crate) fn now(&self) -> u64 {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every later sleep of the adapter lasts `ms` longer than asked.
    pub(crate) fn oversleep(&self, ms: u64) {
        *self
            .oversleep
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = ms;
    }

    /// Moves the clock by `ms`: an exec's cost, never longer.
    fn advance(&self, ms: u64) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now = now.saturating_add(ms);
    }
}

impl Timer for Arc<FakeTimer> {
    fn now_ms(&self) -> u64 {
        FakeTimer::now(self)
    }

    fn sleep_ms(&self, ms: u64) {
        let extra = *self
            .oversleep
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.advance(ms.saturating_add(extra));
    }
}

/// One call the fake sandbox saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    Create(SandboxSpec),
    Exec {
        pod: String,
        command: Command,
        limits: Limits,
    },
    Start {
        pod: String,
        command: Command,
    },
    Seal {
        pod: String,
        paths: Vec<RelativePath>,
    },
    Release(String),
    Destroy(String),
}

#[derive(Debug)]
struct FakePod {
    spec: SandboxSpec,
    files: BTreeMap<String, Vec<u8>>,
    /// The paths that hold a link: entries, and no regular files.
    links: BTreeSet<String>,
    health_tries: u64,
    /// A `/fake/step` ran in the pod.
    stepped: bool,
    /// Placement appends run in the pod, failed or not.
    appends: usize,
    /// The folders made in the scratch storage (#299): no file holds
    /// them.
    dirs: BTreeSet<String>,
    /// A `/fake/step --stuck-scratch` ran: an entry stays in `/tmp` that
    /// no reset removes.
    stuck: bool,
    /// The nodes `/fake/step --skip=` left in the workspace, in tree
    /// order.
    skipped: Vec<SkippedNode>,
    /// The workspace directories the probe made for a file the base
    /// lacks (#314, ADR-091 D1); every other directory is implied by the
    /// files and links beneath it.
    made_dirs: BTreeSet<String>,
    /// A service was started in the pod: the database answers.
    serving: bool,
}

/// What the fake sandbox does, set by a test.
#[derive(Clone, Debug, Default)]
pub(crate) struct Knobs {
    /// What `find` prints after a `/fake/step` ran in the pod.
    pub(crate) discovery: Vec<u8>,
    /// What `find` prints before any `/fake/step` ran in the pod: what
    /// the workspace carries.
    pub(crate) discovery_before: Vec<u8>,
    /// Health tries that fail before one passes.
    pub(crate) health_ok_after: u64,
    /// A failed health try times out rather than exiting 1.
    pub(crate) health_times_out: bool,
    /// What the size query prints.
    pub(crate) sizes: Vec<u8>,
    /// What `stat -f` prints.
    pub(crate) stat: Vec<u8>,
    /// What `stat -f` prints for one path, in place of `stat`.
    pub(crate) stat_at: Vec<(String, Vec<u8>)>,
    /// `create` fails.
    pub(crate) create_fails: bool,
    /// `destroy` fails (and still removes the pod).
    pub(crate) destroy_fails: bool,
    /// `seal` fails with this detail and origin.
    pub(crate) seal_fails: Option<(String, FaultOrigin)>,
    /// `export` fails with this detail and origin.
    pub(crate) export_fails: Option<(String, FaultOrigin)>,
    /// `rm` exits 1.
    pub(crate) rm_fails: bool,
    /// `CREATE DATABASE` exits 1.
    pub(crate) create_database_fails: bool,
    /// The placement's start line exits 1.
    pub(crate) place_start_fails: bool,
    /// The placement append of this number (0 for the first in a pod)
    /// exits 1 and writes nothing.
    pub(crate) append_fails_at: Option<usize>,
    /// The placement append of this number exits 0 and writes nothing:
    /// a lost chunk.
    pub(crate) append_lost_at: Option<usize>,
    /// The byte at this offset of a placed file is flipped as it is
    /// written.
    pub(crate) place_corrupt_at: Option<usize>,
    /// The first placement append writes one byte more.
    pub(crate) place_extra_byte: bool,
    /// What every exec costs on the fake clock, in milliseconds; one that
    /// costs more than its wall limit times out at that limit.
    pub(crate) exec_ms: u64,
    /// The files a pod's workspace holds when it is created, by absolute
    /// path under `/workspace/`: what a planted file, and the probe, find
    /// there.
    pub(crate) workspace_files: Vec<(String, Vec<u8>)>,
    /// [`PROBE_LOOK`] ends with this exit instead.
    pub(crate) look_exit: Option<i32>,
    /// [`RESET_SCRIPT`] ends with this exit instead, naming a planted
    /// entry on both outputs.
    pub(crate) reset_exit: Option<i32>,
    /// [`RESET_SCRIPT`] reaches its wall limit.
    pub(crate) reset_times_out: bool,
    /// [`RESET_SCRIPT`]'s output passes its limit.
    pub(crate) reset_floods: bool,
    /// What `export_with_skipped` lists beside the workspace (ADR-089).
    pub(crate) skipped: Vec<SkippedNode>,
    /// Every exec whose program (under the shim, the one it runs), or whose
    /// `-c` script, is one of these ends
    /// at its wall limit (`ExitStatus::TimedOut`), the fake clock moved by
    /// that limit.
    pub(crate) times_out: Vec<String>,
    /// Every exec that ends at its wall limit reports the pod's CPU limit
    /// as holding it back ([`ExecResult::throttled`]).
    pub(crate) throttled: bool,
    /// Paths that are FIFOs in the pod: [`READ_REGULAR`], [`PROBE_START`],
    /// [`PROBE_APPEND`] and [`PROBE_LOOK`] refuse them at once, as their
    /// scripts do with a descriptor that is no regular file.
    pub(crate) fifos: Vec<String>,
    /// [`PROBE_CREATE`] fails at once, as `mkdir` on a folder it may not
    /// write, making and printing nothing.
    pub(crate) probe_create_fails: bool,
    /// [`PROBE_CREATE`] does its work but prints this list instead of the
    /// folders it made (QA of #317 at 2048f648).
    pub(crate) probe_create_prints: Option<Vec<u8>>,
    /// What the server lock and the read of the data directory print
    /// (ADR-092, D6).
    pub(crate) data_directory: Vec<u8>,
    /// The server lock ([`LOCK_SCRIPT`]) ends with this exit and this
    /// error instead, naming [`LOCK_PLANTED_NAME`] (ADR-092, D1).
    pub(crate) lock_fails: Option<(i32, String)>,
    /// The session end after the data steps ends with this exit instead
    /// (ADR-092, D4).
    pub(crate) session_end_exit: Option<i32>,
    /// The session end and state check after setup ends with this exit
    /// and this error instead, as the server's check refusing what setup
    /// left (#329, ADR-094 D1); `TIMED_OUT` ends it at its wall limit.
    pub(crate) after_setup_fails: Option<(i32, String)>,
    /// The state check after the data steps ends with this exit and this
    /// error instead (#329, ADR-094 D1); `TIMED_OUT` ends it at its wall
    /// limit.
    pub(crate) after_data_check_fails: Option<(i32, String)>,
}

/// An exit of [`Knobs::after_setup_fails`] and
/// [`Knobs::after_data_check_fails`] that ends the exec at its wall limit
/// instead of with a code.
pub(crate) const TIMED_OUT: i32 = -1;

/// A role name the workload chose, printed by a failing lock: the detail
/// carries it escaped and cut, as any output.
pub(crate) const LOCK_PLANTED_NAME: &str = "planted-role-9c1e";

/// What the fake reset prints when it fails: a name the workload chose,
/// which no detail may carry (#299, ADR-086 D3).
pub(crate) const RESET_PLANTED_NAME: &str = "planted-name-7f3a";

#[derive(Debug, Default)]
struct Inner {
    next: u64,
    creates: u64,
    pods: BTreeMap<String, FakePod>,
    layers: BTreeSet<String>,
    calls: Vec<Call>,
    /// The fake clock's time at each health try.
    health_times: Vec<u64>,
    knobs: Knobs,
}

/// The `Sandbox` port as a scripted model.
#[derive(Debug, Default)]
pub(crate) struct FakeSandbox {
    inner: Mutex<Inner>,
    clock: Option<Arc<FakeTimer>>,
    images: Option<Arc<FakeImages>>,
}

/// A stdout of 600 MB free, and a snapshot of 7.5 MB with a
/// `max_wal_size` of 128 MiB, and the data directory `/tmp/pgdata`.
pub(crate) const ROOMY_STAT: &[u8] = b"153600 4096\n";
pub(crate) const SMALL_SIZES: &[u8] = b"7532403|134217728\n";
pub(crate) const DATA_DIRECTORY_LINE: &[u8] = b"/tmp/pgdata\n";

fn result(code: i32, stdout: Vec<u8>, stderr: &str) -> ExecResult {
    ExecResult {
        status: ExitStatus::Code(code),
        stdout,
        stderr: stderr.as_bytes().to_vec(),
        refusals: Refusals::none(),
        throttled: false,
    }
}

/// An exec its wall limit ended, with no output.
fn timed_out() -> ExecResult {
    ExecResult {
        status: ExitStatus::TimedOut,
        stdout: Vec::new(),
        stderr: Vec::new(),
        refusals: Refusals::none(),
        throttled: false,
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(name))
}

fn number(args: &[String], name: &str) -> usize {
    flag(args, name).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
    TestCase {
        file: String::from(file),
        name: String::from(name),
        outcome,
        failures: crate::junit::failures_for(outcome),
    }
}

impl FakeSandbox {
    pub(crate) fn new(knobs: Knobs, clock: Option<Arc<FakeTimer>>) -> FakeSandbox {
        FakeSandbox {
            inner: Mutex::new(Inner {
                knobs,
                ..Inner::default()
            }),
            clock,
            images: None,
        }
    }

    /// A sandbox that creates pods only on root filesystems `images` holds.
    pub(crate) fn with_images(mut self, images: Arc<FakeImages>) -> FakeSandbox {
        self.images = Some(images);
        self
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn creates(&self) -> u64 {
        self.inner().creates
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.inner().calls.clone()
    }

    pub(crate) fn live_pods(&self) -> usize {
        self.inner().pods.len()
    }

    /// What pod `pod`'s scratch storage holds (#299, ADR-098 D2): every
    /// file and link beneath `/tmp` or `/dev/shm`, then the folders made
    /// there; `None` for a pod that is gone.
    pub(crate) fn scratch(&self, pod: &str) -> Option<(Vec<String>, Vec<String>)> {
        let inner = self.inner();
        let pod = inner.pods.get(pod)?;
        let entries = pod
            .files
            .keys()
            .chain(pod.links.iter())
            .filter(|p| Self::in_scratch(p))
            .cloned()
            .collect();
        Some((entries, pod.dirs.iter().cloned().collect()))
    }

    /// Makes `layer` known, as a layer sealed by another pod (the Claude
    /// Code binary's, ADR-098).
    pub(crate) fn add_layer(&self, layer: &str) {
        self.inner().layers.insert(String::from(layer));
    }

    pub(crate) fn live_layers(&self) -> usize {
        self.inner().layers.len()
    }

    pub(crate) fn health_times(&self) -> Vec<u64> {
        self.inner().health_times.clone()
    }

    pub(crate) fn set(&self, change: impl FnOnce(&mut Knobs)) {
        change(&mut self.inner().knobs);
    }

    /// Every exec, as program and arguments.
    pub(crate) fn execs(&self) -> Vec<Command> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Exec { command, .. } => Some(command),
                _ => None,
            })
            .collect()
    }

    /// [`PLANT_SCRIPT`]'s rule: `$1` must name no entry at all (the fake
    /// has files and the directories they imply; a FIFO, a link or a
    /// device is pinned on a real shell, `plant_script_on_a_real_shell`),
    /// and `mktemp` needs its parent to be `/workspace` or a directory
    /// some file of the pod lies beneath.
    /// Whether the pod's workspace bytes, or a file written under
    /// `/workspace/`, hold `text`.
    fn workspace_holds(pod: &FakePod, text: &str) -> bool {
        let holds = |bytes: &[u8]| {
            bytes
                .windows(text.len().max(1))
                .any(|w| w == text.as_bytes())
        };
        holds(pod.spec.workspace.as_bytes())
            || pod
                .files
                .iter()
                .any(|(path, bytes)| path.starts_with("/workspace/") && holds(bytes))
    }

    /// The node of a `--skip=<kind>:<path>` argument of `/fake/step`.
    fn skipped_node(skip: &str) -> Option<SkippedNode> {
        let (kind, path) = skip.split_once(':')?;
        let kind = match kind {
            "dir" => SkippedKind::EmptyDirectory,
            "fifo" => SkippedKind::Fifo,
            "socket" => SkippedKind::Socket,
            "device" => SkippedKind::Device,
            _ => return None,
        };
        let path = TreePath::parse(path.as_bytes()).ok()?;
        Some(SkippedNode { path, kind })
    }

    fn plant(pod: &mut FakePod, args: &[String], environment: &[(String, String)]) -> ExecResult {
        let Some(path) = args.get(3) else {
            return result(2, Vec::new(), "sh: no path");
        };
        let Some(content) = environment
            .iter()
            .find(|(k, _)| k == PLANT_VARIABLE)
            .map(|(_, v)| v.clone().into_bytes())
        else {
            return result(2, Vec::new(), "sh: C: parameter not set");
        };
        Self::plant_at(pod, path, content)
    }

    /// [`PLANT_EMPTY_SCRIPT`]: [`PLANT_SCRIPT`]'s rule on each path from
    /// `$1` on, with no content, up to the first that fails, which its
    /// error names.
    fn plant_empty(pod: &mut FakePod, args: &[String]) -> ExecResult {
        for path in args.iter().skip(3) {
            let out = Self::plant_at(pod, path, Vec::new());
            if out.status != ExitStatus::Code(0) {
                let mut stderr = out.stderr;
                stderr.extend_from_slice(format!("\nboneli-plant: cannot plant {path}").as_bytes());
                return ExecResult { stderr, ..out };
            }
        }
        result(0, Vec::new(), "")
    }

    /// Whether `dir` is a directory of the pod: the workspace, one the
    /// probe made, or one a file, a link or a made directory lies beneath.
    fn dir_at(pod: &FakePod, dir: &str) -> bool {
        let beneath = format!("{dir}/");
        dir == "/workspace"
            || pod.made_dirs.contains(dir)
            || pod.files.keys().any(|k| k.starts_with(&beneath))
            || pod.links.iter().any(|k| k.starts_with(&beneath))
            || pod.made_dirs.iter().any(|k| k.starts_with(&beneath))
    }

    /// Whether anything is at `path`: a file, a link or a directory.
    fn entry_at(pod: &FakePod, path: &str) -> bool {
        pod.files.contains_key(path) || pod.links.contains(path) || Self::dir_at(pod, path)
    }

    /// The ancestors of `$1` below `$2`, top down, or `None` when `$1` does
    /// not lie beneath `$2`.
    fn probe_ancestors(args: &[String]) -> Option<(String, Vec<String>)> {
        let path = args.get(3)?;
        let root = args.get(4)?;
        let rest = path.strip_prefix(&format!("{root}/"))?;
        if rest.is_empty() {
            return None;
        }
        let parts: Vec<&str> = rest.split('/').collect();
        let ancestors = (1..parts.len())
            .map(|k| format!("{root}/{}", parts[..k].join("/")))
            .collect();
        Some((path.clone(), ancestors))
    }

    /// [`PROBE_CREATE`] (#314, ADR-091 D1): each ancestor a directory or
    /// made, printed NUL-terminated; a link or a file there, or anything
    /// at the path, fails it.
    fn probe_create(pod: &mut FakePod, args: &[String]) -> ExecResult {
        let Some((path, ancestors)) = Self::probe_ancestors(args) else {
            return result(1, Vec::new(), "not beneath the root");
        };
        let mut printed = Vec::new();
        for dir in ancestors {
            if pod.links.contains(&dir) {
                return result(1, printed, "is a link");
            }
            if Self::dir_at(pod, &dir) {
                continue;
            }
            if pod.files.contains_key(&dir) {
                return result(1, printed, "is no directory");
            }
            pod.made_dirs.insert(dir.clone());
            printed.extend_from_slice(dir.as_bytes());
            printed.push(0);
        }
        if Self::entry_at(pod, &path) {
            return result(1, printed, "something is at the path");
        }
        pod.files.insert(path, Vec::new());
        result(0, printed, "")
    }

    /// [`PROBE_REMOVE`] (#314, ADR-091 D1): the file, then each given
    /// directory, which must be one the probe made with nothing beneath it.
    fn probe_remove(pod: &mut FakePod, args: &[String]) -> ExecResult {
        let Some(path) = args.get(3) else {
            return result(2, Vec::new(), "sh: no path");
        };
        if pod.files.remove(path).is_none() {
            return result(1, Vec::new(), "is no regular file");
        }
        for dir in args.iter().skip(4) {
            let beneath = format!("{dir}/");
            let full = pod.files.keys().any(|k| k.starts_with(&beneath))
                || pod.links.iter().any(|k| k.starts_with(&beneath))
                || pod.made_dirs.iter().any(|k| k.starts_with(&beneath));
            if full {
                return result(1, Vec::new(), "rmdir: Directory not empty");
            }
            if !pod.made_dirs.remove(dir) {
                return result(1, Vec::new(), "rmdir: No such file or directory");
            }
        }
        result(0, Vec::new(), "")
    }

    /// [`PROBE_LOOK_ABSENT`] (#314, ADR-091 D1): 0 when nothing is at the
    /// path and no ancestor is a link or a file, else [`PROBE_NOT_LEFT`].
    fn probe_look_absent(pod: &FakePod, args: &[String]) -> ExecResult {
        let Some((path, ancestors)) = Self::probe_ancestors(args) else {
            return result(1, Vec::new(), "");
        };
        let blocked = Self::entry_at(pod, &path)
            || ancestors
                .iter()
                .any(|d| pod.links.contains(d) || pod.files.contains_key(d));
        if blocked {
            result(PROBE_NOT_LEFT, Vec::new(), "setup made it")
        } else {
            result(0, Vec::new(), "")
        }
    }

    /// One path under [`PLANT_SCRIPT`]'s rule.
    fn plant_at(pod: &mut FakePod, path: &str, content: Vec<u8>) -> ExecResult {
        let beneath = |dir: &str| pod.files.keys().any(|k| k.starts_with(&format!("{dir}/")));
        if pod.files.contains_key(path) || pod.links.contains(path) || beneath(path) {
            return result(
                1,
                Vec::new(),
                &format!("boneli-plant: something exists at {path}"),
            );
        }
        let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
        if pod.files.contains_key(parent) {
            return result(
                1,
                Vec::new(),
                "mktemp: failed to create file: Not a directory",
            );
        }
        if parent != "/workspace" && !beneath(parent) {
            return result(
                1,
                Vec::new(),
                "mktemp: failed to create file: No such file or directory",
            );
        }
        pod.files.insert(String::from(path), content);
        result(0, Vec::new(), "")
    }

    /// The cases of a planted file's lines `pass <name>`, `fail <name>`
    /// and `unhandled <name>` that `keep` takes, the runner's exit code: 1
    /// when one failed or left an unhandled error, which passes its case,
    /// else 0; and whether one left an unhandled error.
    fn planted(
        file: &str,
        content: &[u8],
        keep: impl Fn(&str) -> bool,
    ) -> (Vec<TestCase>, i32, bool) {
        let text = String::from_utf8_lossy(content);
        let mut cases = Vec::new();
        let mut code = 0;
        let mut unhandled = false;
        for line in text.lines() {
            let Some((kind, name)) = line.split_once(' ') else {
                continue;
            };
            if !keep(name) {
                continue;
            }
            let outcome = match kind {
                "pass" => CaseOutcome::Passed,
                "fail" => {
                    code = 1;
                    CaseOutcome::Failed
                }
                "unhandled" => {
                    code = 1;
                    unhandled = true;
                    CaseOutcome::Passed
                }
                _ => continue,
            };
            cases.push(case(file, name, outcome));
        }
        (cases, code, unhandled)
    }

    /// Whether `path` lies in the scratch storage: beneath `/tmp` or
    /// `/dev/shm`.
    fn in_scratch(path: &str) -> bool {
        path.starts_with("/tmp/") || path.starts_with("/dev/shm/")
    }

    /// Writes a file at each path of the comma-separated `--scratch=`.
    fn write_scratch(pod: &mut FakePod, args: &[String]) {
        for path in flag(args, "--scratch=")
            .into_iter()
            .flat_map(|v| v.split(','))
        {
            pod.files
                .insert(String::from(path), b"left by the open\n".to_vec());
        }
    }

    /// The reset of the scratch storage (#299, ADR-086): every entry
    /// beneath `/tmp` and `/dev/shm` removed and the folders named after
    /// the roots and `/proc/sysvipc` made, or the knobs' failure, or exit
    /// 3 when an entry is stuck.
    fn reset(
        pod: &mut FakePod,
        args: &[String],
        knobs: &Knobs,
    ) -> Result<ExecResult, SandboxError> {
        let named = format!("{RESET_PLANTED_NAME}\n");
        if knobs.reset_floods {
            return Err(SandboxError::Failed {
                detail: format!("the output passed its limit after {named}"),
                origin: FaultOrigin::Workload,
            });
        }
        if knobs.reset_times_out {
            return Ok(ExecResult {
                status: ExitStatus::TimedOut,
                stdout: named.clone().into_bytes(),
                stderr: named.into_bytes(),
                refusals: Refusals::none(),
                throttled: knobs.throttled,
            });
        }
        let exit = knobs.reset_exit.or(pod.stuck.then_some(3));
        if let Some(exit) = exit {
            return Ok(ExecResult {
                status: ExitStatus::Code(exit),
                stdout: named.clone().into_bytes(),
                stderr: named.into_bytes(),
                refusals: Refusals::none(),
                throttled: false,
            });
        }
        if args
            .get(2..6)
            .is_none_or(|fixed| fixed != ["boneli-reset", "/tmp", "/dev/shm", "/proc/sysvipc"])
        {
            return Ok(result(2, Vec::new(), "the reset's fixed arguments differ"));
        }
        pod.files.retain(|path, _| !Self::in_scratch(path));
        pod.links.retain(|path| !Self::in_scratch(path));
        pod.dirs.clear();
        pod.dirs
            .extend(args.get(6..).unwrap_or_default().iter().cloned());
        Ok(result(0, Vec::new(), ""))
    }

    fn runner(pod: &mut FakePod, args: &[String]) -> ExecResult {
        let mut code = i32::try_from(number(args, "--exit=")).unwrap_or(0);
        let node = args.iter().any(|a| a == "--node");
        let write = |cases: &[TestCase]| {
            if node {
                write_node_shape(cases)
            } else {
                write_vitest_shape(cases)
            }
        };
        let file = flag(args, "--file=").unwrap_or("a.test.js");
        let mut cases = Vec::new();
        if let Some(at) = args.iter().position(|a| a == "--single") {
            let (Some(test_file), Some(pattern)) = (args.get(at + 1), args.get(at + 2)) else {
                return result(2, Vec::new(), "--single needs a file and a pattern");
            };
            let planted = pod.files.get(&format!("/workspace/{test_file}")).cloned();
            if let Some(content) = planted {
                let (mut planted, code, unhandled) = if pattern == MATCH_ALL {
                    Self::planted(test_file, &content, |_| true)
                } else {
                    let name = name_from_pattern(pattern).unwrap_or_default();
                    Self::planted(test_file, &content, |n| n == name)
                };
                if node && unhandled {
                    planted.push(case(test_file, test_file, CaseOutcome::Failed));
                }
                if let Some(path) = flag(args, "--report=") {
                    pod.files
                        .insert(String::from(path), write(&planted).into_bytes());
                }
                return result(code, Vec::new(), "");
            }
            if pattern == MATCH_ALL && flag(args, "--named-for=") == Some(test_file.as_str()) {
                // As Node names it from a subdirectory.
                cases.push(case(
                    test_file,
                    &format!("../{test_file}"),
                    CaseOutcome::Passed,
                ));
            } else if pattern == MATCH_ALL {
                if flag(args, "--near-for=") == Some(test_file.as_str()) {
                    cases.push(case(&format!("{test_file}x"), "near", CaseOutcome::Passed));
                }
                for (k, letter) in flag(args, "--cases=").unwrap_or("").chars().enumerate() {
                    if letter == 'n' {
                        cases.push(case(test_file, test_file, CaseOutcome::Passed));
                        continue;
                    }
                    let outcome = match letter {
                        'f' => CaseOutcome::Failed,
                        'e' => CaseOutcome::Errored,
                        's' => CaseOutcome::Skipped,
                        _ => CaseOutcome::Passed,
                    };
                    cases.push(case(test_file, &format!("case {k}"), outcome));
                }
                if let Some(other) = flag(args, "--also=") {
                    cases.push(case(other, "also", CaseOutcome::Passed));
                }
            } else {
                let name = name_from_pattern(pattern).unwrap_or_default();
                let outcome = match flag(args, "--outcome=") {
                    Some("fail") => CaseOutcome::Failed,
                    Some("skip") => CaseOutcome::Skipped,
                    _ => CaseOutcome::Passed,
                };
                if name != "absent" {
                    cases.push(case(test_file, &name, outcome));
                }
                if flag(args, "--outcome=") == Some("unhandled") {
                    code = 1;
                    if node {
                        cases.push(case(test_file, test_file, CaseOutcome::Failed));
                    }
                }
            }
        } else {
            let given: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            for ran in flag(args, "--all=")
                .into_iter()
                .flat_map(|v| v.split(','))
                .filter(|f| given.is_empty() || given.iter().any(|a| f.contains(a.as_str())))
            {
                let outcome = if flag(args, "--skips=") == Some(ran) {
                    CaseOutcome::Skipped
                } else {
                    CaseOutcome::Passed
                };
                cases.push(case(ran, "runs", outcome));
            }
            for k in 0..number(args, "--pass=") {
                cases.push(case(file, &format!("passes {k}"), CaseOutcome::Passed));
            }
            for k in 0..number(args, "--fail=") {
                cases.push(case(file, &format!("fails {k}"), CaseOutcome::Failed));
            }
            for k in 0..number(args, "--skip=") {
                cases.push(case(file, &format!("skips {k}"), CaseOutcome::Skipped));
            }
            // What the open left in the scratch storage (#299).
            for path in flag(args, "--fails-on=")
                .into_iter()
                .flat_map(|v| v.split(','))
            {
                if pod.files.contains_key(path) {
                    cases.push(case(file, &format!("reads {path}"), CaseOutcome::Failed));
                    code = 1;
                }
            }
            if let Some(dir) = flag(args, "--needs-dir=")
                && !pod.dirs.contains(dir)
            {
                cases.push(case(file, &format!("needs {dir}"), CaseOutcome::Failed));
                code = 1;
            }
        }
        if let Some(path) = flag(args, "--report=") {
            let mut report = write(&cases).into_bytes();
            let bytes = number(args, "--bytes=");
            if bytes > 0 {
                // Pad with whitespace after the root, which the reader
                // takes.
                report.resize(bytes, b' ');
            }
            pod.files.insert(String::from(path), report);
        }
        result(code, Vec::new(), "")
    }

    fn run(
        &self,
        inner: &mut Inner,
        id: &str,
        program: &str,
        args: &[String],
        environment: &[(String, String)],
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        if program == SHIM {
            let Some(at) = args.iter().position(|a| a == "--") else {
                return Ok(result(125, Vec::new(), "shim: no --"));
            };
            let Some(inner_program) = args.get(at + 1) else {
                return Ok(result(125, Vec::new(), "shim: no program"));
            };
            let rest = args.get(at + 2..).unwrap_or_default().to_vec();
            return self.run(
                inner,
                id,
                &inner_program.clone(),
                &rest,
                environment,
                limits,
            );
        }
        let knobs = inner.knobs.clone();
        let health_times = &mut inner.health_times;
        let Some(pod) = inner.pods.get_mut(id) else {
            return Err(SandboxError::UnknownSandbox);
        };
        let out = match program {
            RM => {
                if knobs.rm_fails {
                    return Ok(result(1, Vec::new(), "rm: cannot remove: Is a directory"));
                }
                if let Some(path) = args.last() {
                    pod.files.remove(path);
                }
                result(0, Vec::new(), "")
            }
            CAT => match args.last().and_then(|p| pod.files.get(p)) {
                Some(bytes) => {
                    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.output_bytes {
                        return Err(SandboxError::Failed {
                            detail: String::from("the output passed its limit"),
                            origin: FaultOrigin::Workload,
                        });
                    }
                    result(0, bytes.clone(), "")
                }
                None => result(1, Vec::new(), "cat: No such file or directory"),
            },
            FIND if pod.stepped => result(0, knobs.discovery.clone(), ""),
            FIND => result(0, knobs.discovery_before.clone(), ""),
            SHELL if args.first().map(String::as_str) == Some("-c") => {
                let script = args.get(1).map(String::as_str).unwrap_or_default();
                if script == PSQL_SCRIPT {
                    let sql = args.get(4).map(String::as_str).unwrap_or_default();
                    if sql.starts_with("CREATE DATABASE") {
                        if knobs.create_database_fails {
                            result(1, Vec::new(), "ERROR: permission denied to create database")
                        } else {
                            result(0, Vec::new(), "")
                        }
                    } else if sql.starts_with("DROP DATABASE") {
                        result(0, Vec::new(), "")
                    } else if sql.starts_with("SELECT pg_database_size") {
                        result(0, knobs.sizes.clone(), "")
                    } else if sql == DATA_DIRECTORY {
                        if pod.serving {
                            result(0, knobs.data_directory.clone(), "")
                        } else {
                            result(2, Vec::new(), "psql: error: connection refused")
                        }
                    } else if sql.starts_with("SET statement_timeout")
                        && sql.contains(PROBE_NO_PROGRAM)
                    {
                        match (knobs.session_end_exit, &knobs.after_data_check_fails) {
                            (Some(exit), _) => {
                                result(exit, Vec::new(), "ERROR: canceling statement")
                            }
                            (None, Some((TIMED_OUT, _))) => return Ok(timed_out()),
                            (None, Some((exit, error))) => result(
                                *exit,
                                LOCK_PLANTED_NAME.as_bytes().to_vec(),
                                &format!("{error} {LOCK_PLANTED_NAME}"),
                            ),
                            (None, None) => result(0, Vec::new(), ""),
                        }
                    } else if sql.starts_with("SET statement_timeout")
                        && sql.contains(STATE_MESSAGE)
                    {
                        // After setup (ADR-094): only once a service runs.
                        match (&knobs.after_setup_fails, pod.serving) {
                            (_, false) => result(2, Vec::new(), "psql: error: connection refused"),
                            (Some((TIMED_OUT, _)), true) => return Ok(timed_out()),
                            (Some((exit, error)), true) => result(
                                *exit,
                                LOCK_PLANTED_NAME.as_bytes().to_vec(),
                                &format!("{error} {LOCK_PLANTED_NAME}"),
                            ),
                            (None, true) => result(0, Vec::new(), ""),
                        }
                    } else {
                        result(3, Vec::new(), "unknown SQL")
                    }
                } else if script == LOCK_SCRIPT {
                    let wanted =
                        args.len() == 10 && args.last().map(String::as_str) == Some(DATA_DIRECTORY);
                    match (&knobs.lock_fails, pod.serving, wanted) {
                        (_, _, false) => result(3, Vec::new(), "unknown SQL"),
                        (_, false, _) => result(2, Vec::new(), "psql: error: connection refused"),
                        (Some((exit, error)), _, _) => result(
                            *exit,
                            LOCK_PLANTED_NAME.as_bytes().to_vec(),
                            &format!("{error} {LOCK_PLANTED_NAME}"),
                        ),
                        (None, true, true) => result(0, knobs.data_directory.clone(), ""),
                    }
                } else if script == PLACE_START {
                    let path = args.get(3).cloned().unwrap_or_default();
                    if knobs.place_start_fails || pod.files.contains_key(&path) {
                        result(1, Vec::new(), "sh: cannot create: File exists")
                    } else {
                        pod.files.insert(path, Vec::new());
                        result(0, Vec::new(), "")
                    }
                } else if script == READ_REGULAR {
                    let path = args.get(3).cloned().unwrap_or_default();
                    if knobs.fifos.contains(&path) {
                        return Ok(result(NOT_REGULAR, Vec::new(), "is no regular file"));
                    }
                    match pod.files.get(&path) {
                        Some(bytes) => {
                            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.output_bytes
                            {
                                return Err(SandboxError::Failed {
                                    detail: String::from("the output passed its limit"),
                                    origin: FaultOrigin::Workload,
                                });
                            }
                            result(0, bytes.clone(), "")
                        }
                        None => result(1, Vec::new(), "nothing at the path"),
                    }
                } else if script == PROBE_START {
                    let path = args.get(3).cloned().unwrap_or_default();
                    if knobs.fifos.contains(&path) {
                        return Ok(result(1, Vec::new(), "is no regular file"));
                    }
                    match pod.files.get_mut(&path) {
                        Some(file) => {
                            file.clear();
                            result(0, Vec::new(), "")
                        }
                        None => result(1, Vec::new(), "is no regular file"),
                    }
                } else if script == PROBE_LOOK {
                    let path = args.get(3).cloned().unwrap_or_default();
                    let first = args
                        .get(4)
                        .and_then(|n| n.parse::<usize>().ok())
                        .unwrap_or(0);
                    if knobs.fifos.contains(&path) {
                        return Ok(result(PROBE_NOT_LEFT, Vec::new(), "setup did not leave it"));
                    }
                    match (knobs.look_exit, pod.files.get(&path)) {
                        (Some(exit), _) => result(exit, Vec::new(), "head: not found"),
                        (None, Some(bytes)) => {
                            let end = first.min(bytes.len());
                            result(0, bytes[..end].to_vec(), "")
                        }
                        (None, None) => {
                            result(PROBE_NOT_LEFT, Vec::new(), "setup did not leave it")
                        }
                    }
                } else if script == PROBE_CREATE {
                    if knobs.probe_create_fails {
                        return Ok(result(1, Vec::new(), "mkdir: Permission denied"));
                    }
                    let mut out = Self::probe_create(pod, args);
                    if let Some(printed) = &knobs.probe_create_prints {
                        out.stdout.clone_from(printed);
                    }
                    out
                } else if script == PROBE_REMOVE {
                    Self::probe_remove(pod, args)
                } else if script == PROBE_LOOK_ABSENT {
                    Self::probe_look_absent(pod, args)
                } else if script == PLACE_APPEND || script == PROBE_APPEND {
                    let path = args.get(3).cloned().unwrap_or_default();
                    if script == PROBE_APPEND && knobs.fifos.contains(&path) {
                        return Ok(result(1, Vec::new(), "is no regular file"));
                    }
                    let n = pod.appends;
                    pod.appends += 1;
                    let Some(mut chunk) = args.get(4).and_then(|b| decode(b)) else {
                        return Ok(result(1, Vec::new(), "base64: invalid input"));
                    };
                    let Some(file) = pod.files.get_mut(&path) else {
                        return Ok(result(1, Vec::new(), "sh: cannot open: No such file"));
                    };
                    if knobs.append_fails_at == Some(n) {
                        return Ok(result(1, Vec::new(), "base64: write error"));
                    }
                    if knobs.append_lost_at == Some(n) {
                        return Ok(result(0, Vec::new(), ""));
                    }
                    if let Some(at) = knobs.place_corrupt_at
                        && let Some(k) = at.checked_sub(file.len())
                        && let Some(byte) = chunk.get_mut(k)
                    {
                        *byte ^= 0x01;
                    }
                    if knobs.place_extra_byte && n == 0 {
                        chunk.push(b'!');
                    }
                    file.extend_from_slice(&chunk);
                    result(0, Vec::new(), "")
                } else if script == RESET_SCRIPT {
                    return Self::reset(pod, args, &knobs);
                } else if script == PLANT_SCRIPT {
                    Self::plant(pod, args, environment)
                } else if script == PLANT_EMPTY_SCRIPT {
                    Self::plant_empty(pod, args)
                } else if script == STAT_SCRIPT {
                    let at = args.get(3).map(String::as_str);
                    let stat = knobs
                        .stat_at
                        .iter()
                        .find(|(path, _)| Some(path.as_str()) == at)
                        .map_or(&knobs.stat, |(_, stat)| stat);
                    result(0, stat.clone(), "")
                } else {
                    result(2, Vec::new(), "unknown script")
                }
            }
            "/fake/runner" => Self::runner(pod, args),
            "/fake/step" => {
                pod.stepped = true;
                if args.iter().any(|a| a == "--timeout") {
                    return Ok(ExecResult {
                        status: ExitStatus::TimedOut,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        refusals: Refusals::none(),
                        throttled: false,
                    });
                }
                if let Some(texts) = flag(args, "--fail-when=")
                    && texts
                        .split(',')
                        .any(|text| Self::workspace_holds(pod, text))
                {
                    return Ok(result(1, Vec::new(), "step saw a plant\n"));
                }
                let at = |path: &str| format!("/workspace/{path}");
                let file = |name: &str| {
                    flag(args, name)
                        .and_then(|v| v.split_once(':'))
                        .map(|(path, line)| (at(path), format!("{line}\n").into_bytes()))
                };
                if let Some((path, bytes)) = file("--needs=")
                    && pod.files.get(&path) != Some(&bytes)
                {
                    return Ok(result(1, Vec::new(), "step misses a file of the base\n"));
                }
                if let Some((path, bytes)) = file("--write=") {
                    pod.files.insert(path, bytes);
                }
                if let Some(path) = flag(args, "--remove=") {
                    pod.files.remove(&at(path));
                }
                if let Some(path) = flag(args, "--link=") {
                    pod.files.remove(&at(path));
                    pod.links.insert(at(path));
                }
                for skip in args.iter().filter_map(|a| a.strip_prefix("--skip=")) {
                    let Some(node) = Self::skipped_node(skip) else {
                        return Ok(result(2, Vec::new(), "step cannot leave that node\n"));
                    };
                    if !pod.skipped.contains(&node) {
                        pod.skipped.push(node);
                        pod.skipped.sort_by(SkippedNode::tree_cmp);
                    }
                }
                if let Some(exit) = flag(args, "--check-exit=") {
                    pod.files.insert(
                        String::from("/workspace/check-exit"),
                        exit.as_bytes().to_vec(),
                    );
                }
                Self::write_scratch(pod, args);
                for dir in flag(args, "--scratch-dir=")
                    .into_iter()
                    .flat_map(|v| v.split(','))
                {
                    pod.dirs.insert(String::from(dir));
                }
                if args.iter().any(|a| a == "--stuck-scratch") {
                    pod.stuck = true;
                    pod.files
                        .insert(String::from("/tmp/stuck"), b"stuck\n".to_vec());
                }
                let code = i32::try_from(number(args, "--exit=")).unwrap_or(0);
                result(code, Vec::new(), &format!("step said {code}\n"))
            }
            "/fake/check" => {
                let planted = pod
                    .files
                    .get("/workspace/check-exit")
                    .and_then(|b| std::str::from_utf8(b).ok()?.trim().parse().ok());
                let seen = flag(args, "--when=")
                    .and_then(|when| when.rsplit_once(':'))
                    .filter(|(text, _)| Self::workspace_holds(pod, text))
                    .and_then(|(_, code)| code.parse().ok());
                // A check that reads the scratch storage (#299): a finding
                // when the open left a file there.
                let scratch = flag(args, "--scratch-findings=")
                    .filter(|_| pod.files.keys().any(|p| Self::in_scratch(p)))
                    .and_then(|code| code.parse().ok());
                Self::write_scratch(pod, args);
                // A check that writes into the workspace, as a cache in a
                // folder it reads would (#314).
                if let Some((path, line)) = flag(args, "--write=").and_then(|v| v.split_once(':')) {
                    pod.files.insert(
                        format!("/workspace/{path}"),
                        format!("{line}\n").into_bytes(),
                    );
                }
                let code = planted
                    .or(seen)
                    .or(scratch)
                    .unwrap_or_else(|| i32::try_from(number(args, "--exit=")).unwrap_or(0));
                // The files it names, by their absolute paths, before the rest
                // of its output (#314, ADR-091 D2).
                let mut stdout: Vec<u8> = Vec::new();
                if let Some((text, paths)) = flag(args, "--names=").and_then(|v| v.split_once('@'))
                {
                    for p in paths.split(',') {
                        let at = format!("/workspace/{p}");
                        let holds = pod.files.get(&at).is_some_and(|b| {
                            b.windows(text.len().max(1)).any(|w| w == text.as_bytes())
                        });
                        if holds {
                            stdout.extend_from_slice(format!("{at}:1:1 found {text}\n").as_bytes());
                        }
                    }
                }
                stdout.extend((0..number(args, "--stdout=")).map(|k| b"0123456789"[k % 10]));
                let status = if args.iter().any(|a| a == "--timeout") {
                    ExitStatus::TimedOut
                } else if let Some(signal) = flag(args, "--signal=") {
                    ExitStatus::Signal(signal.parse().unwrap_or(9))
                } else {
                    ExitStatus::Code(code)
                };
                let refusals = if args.iter().any(|a| a == "--refused") {
                    Refusals {
                        entries: vec![boneli_app::Refusal {
                            row: String::from("NewUserNamespace"),
                            syscall: String::from("unshare"),
                            arguments: String::from("flags=CLONE_NEWUSER"),
                            errno: String::from("EPERM"),
                            count: 1,
                            pid: None,
                            comm: None,
                        }],
                        complete: true,
                    }
                } else {
                    Refusals::none()
                };
                ExecResult {
                    status,
                    stdout,
                    stderr: if args.iter().any(|a| a == "--quiet") {
                        Vec::new()
                    } else {
                        format!("check said {code}\n").into_bytes()
                    },
                    refusals,
                    throttled: false,
                }
            }
            // A declared server's health command (ADR-097, D2) answers as
            // `/fake/health` does.
            p if p == "/fake/health"
                || (p.ends_with("/pg_isready") && args == ["-h", "127.0.0.1", "-p", "5432"]) =>
            {
                if let Some(clock) = &self.clock {
                    health_times.push(clock.now());
                }
                pod.health_tries += 1;
                if pod.health_tries > knobs.health_ok_after {
                    result(0, b"accepting connections\n".to_vec(), "")
                } else if knobs.health_times_out {
                    ExecResult {
                        status: ExitStatus::TimedOut,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        refusals: Refusals::none(),
                        throttled: false,
                    }
                } else {
                    result(1, b"no response\n".to_vec(), "")
                }
            }
            _ => result(127, Vec::new(), "not found"),
        };
        Ok(out)
    }
}

impl Sandbox for FakeSandbox {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        let mut inner = self.inner();
        inner.calls.push(Call::Create(spec.clone()));
        inner.creates += 1;
        if let Err(problem) = spec.check() {
            return Err(SandboxError::Failed {
                detail: problem.to_string(),
                origin: FaultOrigin::Workload,
            });
        }
        if inner.knobs.create_fails {
            return Err(SandboxError::Failed {
                detail: String::from("the cgroup could not be created"),
                origin: FaultOrigin::Host,
            });
        }
        if let Some(images) = &self.images
            && let Some(gone) = spec.containers.iter().find(|c| !images.holds(&c.rootfs))
        {
            return Err(SandboxError::Failed {
                detail: format!("unknown root filesystem {}", gone.rootfs.as_str()),
                origin: FaultOrigin::Host,
            });
        }
        if let Some(missing) = spec
            .dependencies
            .iter()
            .find(|l| !inner.layers.contains(l.as_str()))
        {
            return Err(SandboxError::Failed {
                detail: format!("unknown layer {}", missing.as_str()),
                origin: FaultOrigin::Host,
            });
        }
        inner.next += 1;
        let id = format!("fake-{}", inner.next);
        let files = inner.knobs.workspace_files.iter().cloned().collect();
        inner.pods.insert(
            id.clone(),
            FakePod {
                spec: spec.clone(),
                files,
                links: BTreeSet::new(),
                health_tries: 0,
                stepped: false,
                appends: 0,
                dirs: BTreeSet::new(),
                stuck: false,
                skipped: Vec::new(),
                made_dirs: BTreeSet::new(),
                serving: false,
            },
        );
        Ok(SandboxId::new(id))
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        let mut inner = self.inner();
        inner.calls.push(Call::Exec {
            pod: String::from(id.as_str()),
            command: command.clone(),
            limits: *limits,
        });
        let script = (command.args.first().map(String::as_str) == Some("-c"))
            .then(|| command.args.get(1))
            .flatten();
        // Under the shim, the program after its `--`.
        let shimmed = (command.program == SHIM)
            .then(|| {
                let at = command.args.iter().position(|a| a == "--")?;
                command.args.get(at + 1)
            })
            .flatten();
        if inner
            .knobs
            .times_out
            .iter()
            .any(|t| *t == command.program || Some(t) == script || Some(t) == shimmed)
        {
            if let Some(clock) = &self.clock {
                clock.advance(limits.wall_ms);
            }
            return Ok(ExecResult {
                status: ExitStatus::TimedOut,
                stdout: Vec::new(),
                stderr: Vec::new(),
                refusals: Refusals::none(),
                throttled: inner.knobs.throttled,
            });
        }
        if let Some(clock) = &self.clock {
            let ms = inner.knobs.exec_ms;
            clock.advance(ms.min(limits.wall_ms));
            if ms > limits.wall_ms {
                return Ok(ExecResult {
                    status: ExitStatus::TimedOut,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    refusals: Refusals::none(),
                    throttled: inner.knobs.throttled,
                });
            }
        }
        if let Some(pod) = inner.pods.get(id.as_str())
            && !pod
                .spec
                .containers
                .iter()
                .any(|c| c.name == command.container)
        {
            return Err(SandboxError::Failed {
                detail: format!("no container {}", command.container.as_str()),
                origin: FaultOrigin::Host,
            });
        }
        let out = self.run(
            &mut inner,
            id.as_str(),
            &command.program,
            &command.args,
            &command.environment,
            limits,
        )?;
        for stream in [&out.stdout, &out.stderr] {
            if u64::try_from(stream.len()).unwrap_or(u64::MAX) > limits.output_bytes {
                return Err(SandboxError::Failed {
                    detail: String::from("the output passed its limit"),
                    origin: FaultOrigin::Workload,
                });
            }
        }
        Ok(out)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        let mut inner = self.inner();
        inner.calls.push(Call::Start {
            pod: String::from(id.as_str()),
            command: command.clone(),
        });
        if let Some(pod) = inner.pods.get_mut(id.as_str()) {
            pod.serving = true;
            Ok(())
        } else {
            Err(SandboxError::UnknownSandbox)
        }
    }

    fn service_refusals(&self, _id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        Ok(Vec::new())
    }

    fn copy_out(&self, _id: &SandboxId, _path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        Err(SandboxError::NotFound)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        if let Some((detail, origin)) = self.inner().knobs.export_fails.clone() {
            return Err(SandboxError::Failed { detail, origin });
        }
        // The workspace the pod was created from: nothing the fake runs
        // writes into it but planted files, which tests read elsewhere.
        self.inner()
            .pods
            .get(id.as_str())
            .map(|p| p.spec.workspace.as_bytes().to_vec())
            .ok_or(SandboxError::UnknownSandbox)
    }

    /// The workspace `export` gives and [`Knobs::skipped`] with the nodes
    /// `/fake/step --skip=` left in the pod, in tree order.
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        let workspace = self.export(id)?;
        let inner = self.inner();
        let pod = inner
            .pods
            .get(id.as_str())
            .ok_or(SandboxError::UnknownSandbox)?;
        let mut skipped = inner.knobs.skipped.clone();
        skipped.extend(pod.skipped.iter().cloned());
        skipped.sort_by(SkippedNode::tree_cmp);
        skipped.dedup();
        Ok(WorkspaceExport { workspace, skipped })
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        let mut inner = self.inner();
        inner.calls.push(Call::Seal {
            pod: String::from(id.as_str()),
            paths: paths.to_vec(),
        });
        if let Some((detail, origin)) = inner.knobs.seal_fails.clone() {
            return Err(SandboxError::Failed { detail, origin });
        }
        let Some(pod) = inner.pods.get(id.as_str()) else {
            return Err(SandboxError::UnknownSandbox);
        };
        if pod.spec.phase != Phase::Prepare || paths.is_empty() {
            return Err(SandboxError::Failed {
                detail: String::from("only a Prepare pod seals, and at least one path"),
                origin: FaultOrigin::Host,
            });
        }
        inner.next += 1;
        let layer = format!("layer-{}", inner.next);
        inner.layers.insert(layer.clone());
        Ok(LayerRef::new(layer))
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        let mut inner = self.inner();
        inner
            .calls
            .push(Call::Release(String::from(layer.as_str())));
        if inner
            .pods
            .values()
            .any(|p| p.spec.dependencies.contains(layer))
        {
            return Err(SandboxError::Failed {
                detail: String::from("a live sandbox mounts the layer"),
                origin: FaultOrigin::Host,
            });
        }
        if inner.layers.remove(layer.as_str()) {
            Ok(())
        } else {
            Err(SandboxError::Failed {
                detail: String::from("unknown layer"),
                origin: FaultOrigin::Host,
            })
        }
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let mut inner = self.inner();
        inner.calls.push(Call::Destroy(String::from(id.as_str())));
        if inner.pods.remove(id.as_str()).is_none() {
            return Err(SandboxError::UnknownSandbox);
        }
        if inner.knobs.destroy_fails {
            return Err(SandboxError::Failed {
                detail: String::from("the cgroup did not empty"),
                origin: FaultOrigin::Host,
            });
        }
        Ok(())
    }
}

/// An image store that records every pull and keeps the root
/// filesystems it handed out until a test makes it forget them.
#[derive(Debug, Default)]
pub(crate) struct FakeImages {
    inner: Mutex<ImagesInner>,
    fails: bool,
}

#[derive(Debug, Default)]
struct ImagesInner {
    pulls: Vec<ImageRef>,
    /// The root filesystems the store holds.
    held: BTreeSet<String>,
    /// Repositories an operator exemption lets in, with that exemption.
    exempt: BTreeMap<String, ImageExemption>,
    /// The store breaks its contract and reports exemptions for operator
    /// references too.
    exempts_operator: bool,
    /// Repositories whose pull fails with `NotFound`.
    missing: BTreeSet<String>,
    /// Repositories whose pull fails with `Failed`, as a broken network or
    /// a refused signature does.
    broken: BTreeSet<String>,
    /// Pulls hand out another root filesystem than before.
    moved: bool,
}

impl FakeImages {
    pub(crate) fn failing() -> FakeImages {
        FakeImages {
            inner: Mutex::new(ImagesInner::default()),
            fails: true,
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, ImagesInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn pulls(&self) -> Vec<ImageRef> {
        self.inner().pulls.clone()
    }

    /// Whether the store holds the root filesystem.
    pub(crate) fn holds(&self, rootfs: &RootfsRef) -> bool {
        self.inner().held.contains(rootfs.as_str())
    }

    /// Evicts every root filesystem, as a trim does.
    pub(crate) fn forget_all(&self) {
        self.inner().held.clear();
    }

    /// From now on a pull of the same reference hands out another root
    /// filesystem.
    pub(crate) fn move_images(&self) {
        self.inner().moved = true;
    }

    /// From now on the repository `name`, chosen by an agent, is let in
    /// by the exemption `docker.io` + `library/` (ADR-032's preset).
    pub(crate) fn exempt(&self, name: &str) {
        self.exempt_as(name, "docker.io", "library/");
    }

    /// From now on the repository `name`, chosen by an agent, is let in
    /// by the exemption `registry` + `scope`.
    pub(crate) fn exempt_as(&self, name: &str, registry: &str, scope: &str) {
        self.inner().exempt.insert(
            String::from(name),
            ImageExemption {
                registry: String::from(registry),
                scope: String::from(scope),
            },
        );
    }

    /// From now on a pull of the repository `name` fails with `NotFound`.
    pub(crate) fn fail_on(&self, name: &str) {
        self.inner().missing.insert(String::from(name));
    }

    /// From now on a pull of the repository `name` fails with `Failed`.
    pub(crate) fn break_on(&self, name: &str) {
        self.inner().broken.insert(String::from(name));
    }

    /// From now on no exemption lets the repository `name` in.
    pub(crate) fn unexempt(&self, name: &str) {
        self.inner().exempt.remove(name);
    }

    /// From now on the store reports exemptions for operator references
    /// too, which the `ImageStore` contract forbids.
    pub(crate) fn exempt_operator_too(&self) {
        self.inner().exempts_operator = true;
    }
}

impl ImageStore for FakeImages {
    fn pull(&self, image: &ImageRef) -> Result<Pulled, ImageError> {
        let mut inner = self.inner();
        inner.pulls.push(image.clone());
        if self.fails || inner.missing.contains(&image.name) {
            return Err(ImageError::NotFound);
        }
        if inner.broken.contains(&image.name) {
            return Err(ImageError::Failed {
                detail: String::from("the registry did not answer"),
            });
        }
        let rootfs = if inner.moved {
            format!("rootfs:{}:moved", image.name)
        } else {
            format!("rootfs:{}", image.name)
        };
        inner.held.insert(rootfs.clone());
        let exemption = if image.origin == ImageOrigin::Agent || inner.exempts_operator {
            inner.exempt.get(&image.name).cloned()
        } else {
            None
        };
        Ok(Pulled {
            rootfs: RootfsRef::new(rootfs),
            exemption,
        })
    }
}

/// What the fake data adapters of one test share.
#[derive(Debug, Default)]
pub(crate) struct DataLog {
    pub(crate) loads: Vec<(SandboxId, String)>,
    pub(crate) copies: Vec<(String, RunId)>,
    pub(crate) removed: Vec<String>,
    pub(crate) next: u64,
    pub(crate) load_fails: bool,
    pub(crate) remove_fails: bool,
    pub(crate) copy_name: Option<String>,
    pub(crate) snapshot_name: Option<String>,
}

/// A data adapter that names its snapshot `<prefix>_s<n>` and its copies
/// `<prefix>_c<n>`, as `boneli-data-postgres` does.
#[derive(Debug)]
pub(crate) struct FakeData {
    pub(crate) prefix: String,
    pub(crate) log: Arc<Mutex<DataLog>>,
}

impl FakeData {
    fn log(&self) -> std::sync::MutexGuard<'_, DataLog> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl DataSnapshot for FakeData {
    fn load(&self, sandbox: &SandboxId, source: &SnapshotSource) -> Result<SnapshotId, DataError> {
        let mut log = self.log();
        log.loads
            .push((sandbox.clone(), String::from(source.as_str())));
        if log.load_fails {
            // The server refused the seed: the workload's.
            return Err(DataError::Failed {
                detail: String::from("restore failed"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        log.next += 1;
        let name = log
            .snapshot_name
            .clone()
            .unwrap_or_else(|| format!("{}_s{}", self.prefix, log.next));
        Ok(SnapshotId::new(name))
    }

    fn copy(&self, snapshot: &SnapshotId, run: &RunId) -> Result<DatabaseCopy, DataError> {
        let mut log = self.log();
        log.next += 1;
        let name = log
            .copy_name
            .clone()
            .unwrap_or_else(|| format!("{}_c{}", self.prefix, log.next));
        log.copies
            .push((String::from(snapshot.as_str()), run.clone()));
        Ok(DatabaseCopy::new(name))
    }

    fn remove_copy(&self, copy: &DatabaseCopy) -> Result<(), DataError> {
        let mut log = self.log();
        log.removed.push(String::from(copy.as_str()));
        if log.remove_fails {
            return Err(DataError::Failed {
                detail: String::from("the copy is in use"),
                origin: FaultOrigin::Host,
                timed_out: false,
            });
        }
        Ok(())
    }
}

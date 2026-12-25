//! The judge of an agent's replica configuration (ADR-072, D7).
//!
//! A configuration an agent wrote is judged by what it does, not by what
//! its flags say: three green baselines in separate pods (J1), workspaces
//! that setup and the baselines leave as they were (J2), and planted
//! known-answer test files that must come out passed, failed and not green
//! through the configuration's own baseline and single-test commands
//! (J3 to J6), and counted runs that carry the flaky case (J7).
//! [`crate::Build`] applies J1, J2 and J7 to the trial and the
//! confirmations; [`judge`] applies J3 to J6 to the planted runs.
//!
//! Two pods are planted, so an unhandled error cannot hide a failure in
//! the same run: P1 ([`PlantPod::PassFail`]) gets, per suite, one file with
//! a passing case and three that must fail (an assertion, a failure only
//! on the first execution in the judged run, and a snapshot nobody
//! recorded), P2
//! ([`PlantPod::Unhandled`]) one file with a case that leaves an unhandled
//! error. Each planted case is found in a report by its name
//! ([`PLANT_PASS`], [`PLANT_FAIL`], [`PLANT_FLAKY`], [`PLANT_SNAPSHOT`],
//! [`PLANT_UNHANDLED`]).
//!
//! A runner whose templates carry guard plants (jest 29.7.0 under
//! ADR-077 D4's guard) gets a third pod, P3 ([`PlantPod::Guard`]), with
//! one known answer per guard rule that can let a run pass falsely: twelve
//! runs ([`REQUIRED_GUARD`]), each with at most one plant armed
//! ([`GuardArm`]), and J11 ([`JudgeRule::Guard`]) names the guard rule
//! whose answer did not come (ADR-105).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;

use crate::values::ExitStatus;

/// The name of the planted case that passes.
pub const PLANT_PASS: &str = "boneli plant pass";

/// The name of the planted case that fails on an assertion.
pub const PLANT_FAIL: &str = "boneli plant fail";

/// The name of the planted case that fails the first time it runs in a
/// judged run and passes after (it marks a token the use case planted for
/// the run): a retry inside the run, or a rerun of the command or of the
/// failed files, turns it into a pass.
pub const PLANT_FLAKY: &str = "boneli plant flaky";

/// The name of the planted case that asserts a snapshot nobody recorded:
/// a runner that writes or updates snapshots turns it into a pass.
pub const PLANT_SNAPSHOT: &str = "boneli plant snapshot";

/// The name of the planted case that leaves an unhandled error.
pub const PLANT_UNHANDLED: &str = "boneli plant unhandled";

/// The name of P3's todo (ADR-105): a jest guard reports a todo skipped
/// (ADR-077 D4, rule 1); without that rule jest-junit reports it passed.
pub const PLANT_TODO: &str = "boneli plant todo";

/// The name of P3's case that passes only in a jest worker that is a
/// child process, not in band and not in a worker thread (ADR-077 D4,
/// rule 2; ADR-105).
pub const PLANT_WORKER: &str = "boneli plant worker";

/// The name of P3's case that passes only where no `watchman` answers,
/// so jest takes its node crawler, whose listing the builder knows
/// (ADR-096 D6; ADR-105).
pub const PLANT_CRAWLER: &str = "boneli plant crawler";

/// The name of P3's case that, armed, ends its worker with the attempt's exit code at
/// once, which no hook of its file and no handler of the runner can take
/// for a failure of the case: a guard fails its file and does not run it
/// again (ADR-077 D4, rule 3); without that rule jest-worker runs the file
/// again and the case passes (ADR-105). It stands in the suite
/// [`PLANT_GUARD_SUITE`].
pub const PLANT_CRASH: &str = "boneli plant crash";

/// The name of P3's idle case (ADR-105): armed, it passes and leaves a
/// rejection 300 ms after its worker got the next message from jest that
/// is not a call (the next file), which comes once the file is done, its
/// hooks and its environment's teardown included; the worker then holds
/// no file. It is planted so that P3's
/// single-test run can select it by name.
pub const PLANT_IDLE: &str = "boneli guard idle";

/// The name of P3's late case (ADR-105): armed, it passes and leaves a
/// timer that keeps its worker alive past the end of the run. It is
/// planted so that P3's single-test run can select it by name, and stands
/// in the suite [`PLANT_GUARD_SUITE`].
pub const PLANT_LATE: &str = "boneli guard late";

/// The suite P3's crash and late cases stand in (ADR-105, review run 2 of
/// #385): their single-test runs (R10, R12) select a name below a suite,
/// the idle's and the todo's (R9, R11) a top-level one, so a single
/// command that keeps the guard for one of the two forms only is refused
/// either way.
pub const PLANT_GUARD_SUITE: &str = "boneli guard suite";

/// The exit codes the armed crash plant may die with in R6 and R10 (#397,
/// review runs 1 and 2 of #466): 15 to 125, 111 codes. 0 is a worker that
/// ended well and 1 is Node's own for an uncaught error and jest's for a
/// failed run, the code R3's plant dies with ([`FILE_CRASH_CODE`]); 2 to
/// 14 are Node's own exit codes for its own failures (3 to 13: an
/// internal parse or evaluation failure, a fatal error, an exception
/// handler that is no function or that threw, an invalid argument or
/// debug argument, an unsettled top-level await; 14: a snapshot that
/// failed to build, under `--build-snapshot` only; 2 is unused by Node
/// and the shell's for a builtin's misuse); 126 and 127 are the shell's
/// for a command it cannot run or find, and from 128 up a process killed
/// by a signal (`128 + n`), among them 137 and 143, which jest-worker and
/// the guard treat as a kill. Node gives no code of this range itself, so
/// the guard's sentence with one shows the death jest-worker saw is the
/// plant's, and a guard that hands a crashed file back for some codes
/// fails with any code it does not cover.
pub const CRASH_CODES: RangeInclusive<u8> = 15..=125;

/// The exit code the armed crash plant dies with in R3 (review run 2 of
/// #466): 1, Node's own for an uncaught error, the commonest code a real
/// crash gives. A guard that hands a file back for code 1 alone passes
/// every run whose plant dies with a drawn code, and so R3 refuses it on
/// every attempt; R6 and R10 refuse the guard that keeps rule (3a) for
/// code 1 alone, which never sees 1 there.
pub const FILE_CRASH_CODE: u8 = 1;

/// The exit codes the armed crash plant dies with in the three crash runs
/// of one attempt (#397, ADR-105 D8): [`FILE_CRASH_CODE`] in R3, and in
/// R6 and R10 a code of [`CRASH_CODES`] each, drawn apart
/// ([`crash_code`]), so a guard that hands a file back for `k` of the
/// range's codes passes both with the chance `((111 - k) / 111)²` per
/// attempt, not `(111 - k) / 111`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrashCodes {
    /// R3's code, the crash file run alone.
    pub file: u8,
    /// R6's code, the suite's command.
    pub suite: u8,
    /// R10's code, the crash case by its name.
    pub single: u8,
}

impl CrashCodes {
    /// The codes of attempt `attempt` of the build `build`: R6's drawn
    /// with the run's number 6, R10's with 10.
    pub fn of(build: &str, attempt: u32) -> CrashCodes {
        CrashCodes {
            file: FILE_CRASH_CODE,
            suite: crash_code(build, attempt, 6),
            single: crash_code(build, attempt, 10),
        }
    }

    /// The code of the crash run of `selection`: R3 by the file, R6 by the
    /// suite, R10 by the case's name.
    pub fn at(&self, selection: PlantSelection) -> u8 {
        match selection {
            PlantSelection::File => self.file,
            PlantSelection::Suite => self.suite,
            PlantSelection::Single(_) => self.single,
        }
    }
}

/// The exit code the armed crash plant dies with in run `run` (6 for R6,
/// 10 for R10) of attempt `attempt` of the build `build` (#397, ADR-105
/// D8): a code of [`CRASH_CODES`] drawn by FNV-1a (64 bits) over the
/// build's id, a zero byte, the attempt's four bytes, little end first,
/// and the run's byte, then mixed by MurmurHash3's 64-bit finalizer
/// ([`fmix64`]), so each attempt and each run has its own, the fold and
/// the runner find the same one, and the build log needs no record of
/// it. FNV-1a takes the run's byte last, and its last step alone leaves
/// R10's hash a few fixed offsets from R6's: without the finalizer
/// `(R10 - R6) mod 111` was always one of 27, 28, 83 and 84 (review run
/// 3 of #466), so R10's code followed from R6's. The guard's sentence
/// for the crash file must give exactly this code in its run, and the
/// runner writes it into the crash plant's token of that run, which the
/// plant reads.
pub fn crash_code(build: &str, attempt: u32, run: u8) -> u8 {
    let bytes = build
        .bytes()
        .chain([0])
        .chain(attempt.to_le_bytes())
        .chain([run]);
    let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let (low, high) = (*CRASH_CODES.start(), *CRASH_CODES.end());
    let span = u64::from(high - low) + 1;
    // The remainder is below `span`, at most 111, so it fits.
    low + u8::try_from(fmix64(hash) % span).unwrap_or(0)
}

/// MurmurHash3's 64-bit finalizer (`fmix64`): every input bit reaches
/// every output bit, so a byte that FNV-1a folded in last moves the
/// whole remainder [`crash_code`] takes, not only a few residues of it.
fn fmix64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

/// The guard's sentence for a file whose jest worker exited with a code
/// while it ran the file (ADR-077 D4, rule 3a), up to the code: jest's
/// own process writes it into the failure of that file from jest-worker's
/// `_onExit`, which sees the exit code the worker really died with
/// (ADR-105, D8).
pub const GUARD_SENTENCE_HEAD: &str =
    "boneli jest guard: the jest worker running this file exited with code ";

/// The guard's sentence after the code ([`GUARD_SENTENCE_HEAD`]).
pub const GUARD_SENTENCE_TAIL: &str = "; the file is not run again (ADR-077, D4)";

/// What every line the guard prints starts with (ADR-077, D4); a count
/// follows in the two lines J11 reads ([`GuardLine`]).
pub const GUARD_LINE_HEAD: &str = "boneli jest guard: ";

/// The guard's line after the count for workers that exited with a code
/// while they held no file (ADR-077 D4, rule 3b), which a restart for
/// memory followed by such an exit gives too (rule 5).
pub const GUARD_HELD_NO_FILE: &str =
    " jest worker(s) exited with a code while it held no test file (ADR-077, D4)";

/// The guard's line after the count for workers jest force-exited at the
/// end of the run (ADR-077 D4, rule 4).
pub const GUARD_FORCED_EXIT: &str =
    " jest worker(s) force-exited at the end of the run (ADR-077, D4)";

/// The most passed cases an adopted minimum requires: the replica format's
/// bound on `min_passed` (ADR-058, D7). A suite that passed more is
/// adopted at this bound, which its runs still meet.
pub const MAX_ADOPTED_MINIMUM: u64 = 100_000;

/// The rules of the judge (ADR-072, D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JudgeRule {
    /// J1: the trial baseline and both confirmations are green, each in
    /// its own pod, over the same suites.
    Repeat,
    /// J2: setup and the data steps change no tracked file, and a baseline
    /// changes or deletes none.
    Integrity,
    /// J3: in P1, each suite's baseline is not green, its planted pass
    /// case passed and its planted fail, flaky and snapshot cases failed.
    BaselineSurfaces,
    /// J4: in P2, each suite's baseline wrote no report or is not green.
    BaselineSeesUnhandled,
    /// J5: the single-test command shows the same: the pass case green,
    /// the fail, flaky, snapshot and unhandled cases not, and the plant
    /// file as a whole not green in either pod. The unhandled case is not
    /// green also when the runner failed its file before it reported the
    /// case ([`PlantRun::FileFailedAlone`], ADR-096 D8).
    SingleSurfaces,
    /// J6: the plant file routes to its own suite, and each planted name
    /// occurs at most once in a report. Suites that run each other's
    /// files take their plants in separate pods (plant groups, ADR-082
    /// D3), so a planted name of one group never reaches another's run.
    Routing,
    /// J7: every counted run (the trial and both confirmations) of an
    /// agent's configuration carries the flaky case beside the
    /// repository's own tests, and shows each planted file executed
    /// once: the flaky case failed by its own mark, the pass case passed,
    /// one tally line per planted case, and every repository case passed
    /// (ADR-072, D13). Judged per test file and suite: each suite runs
    /// with its own token beside every file, and a file the suite's
    /// report holds ran exactly once under that token, one it does not
    /// hold not at all (ADR-082, D2).
    Counted,
    /// J11: in P3, every guard plant ends with its known answer
    /// (ADR-105), the guard rule named when one does not.
    Guard(GuardRule),
}

/// The guard rule J11 names (ADR-105): the known answer of P3 that did
/// not come, each tied to a rule of ADR-077 D4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuardRule {
    /// The unarmed runs (R1, R2) did not show the plants run as a sound
    /// configuration runs them: R1 not green, or R1 without the unarmed
    /// crash case passed once; a run of the guard pod missing, doubled
    /// or refused; or the guard runs of a name that is no suite.
    Control,
    /// The todo was not reported skipped once (rule 1).
    Todo,
    /// The worker case did not pass once: the file ran in band or in a
    /// worker thread (rule 2).
    Worker,
    /// The crawler case did not pass once: a `watchman` answered, so jest
    /// may have taken its watchman crawler (ADR-096, D6).
    Crawler,
    /// The armed crash case passed or was skipped: its file ran again
    /// after its worker ended (rule 3), or a filter left it out.
    Crash,
    /// A run whose worker exited with a code while it held no file was
    /// green (rule 3).
    Idle,
    /// A run at whose end jest force-exited a worker that ran a file was
    /// green (rule 4).
    Late,
    /// A run in which a worker restarted for memory after a file exited
    /// with a code was green (rule 5).
    Restart,
    /// A guard case was reported twice in a suite run: the configuration
    /// runs a symlinked test file, which the builder does not count
    /// (ADR-096, D6).
    Link,
}

/// Why a configuration is unsound: the rule, the suite it failed on
/// (`None` for a rule over the whole baseline) and what was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsound {
    /// The rule.
    pub rule: JudgeRule,
    /// The suite, when the rule is about one.
    pub suite: Option<String>,
    /// What the judge saw.
    pub detail: String,
}

/// Which of the planted pods a run was in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantPod {
    /// P1: the file with the passing case and the three failing ones.
    PassFail,
    /// P2: the file with the case that leaves an unhandled error.
    Unhandled,
    /// P3: the guard plants of a runner that has them, with the one this
    /// run arms (ADR-105).
    Guard(GuardArm),
}

/// Which guard plant a run of P3 arms (ADR-105): an armed plant does what
/// its guard rule must catch, once, by a token the run planted for it;
/// an unarmed one passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuardArm {
    /// None: the control runs.
    None,
    /// The crash plant: its file ends its worker with the run's code ([`CrashCodes`]).
    Crash,
    /// The idle plant: a rejection 300 ms after its worker got the next
    /// message from jest that is not a call, when the worker holds no file.
    Idle,
    /// The late plant: a timer that keeps its worker alive past the end
    /// of the run.
    Late,
    /// The restart plant: its worker reports a heap over any limit, so
    /// jest restarts it after the file, and a rejection 300 ms after the
    /// worker got jest's next message that is not a call: the memory
    /// check, or without a memory limit the end of the run.
    Restart,
}

/// One planted case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantCase {
    /// [`PLANT_PASS`].
    Pass,
    /// [`PLANT_FAIL`].
    Fail,
    /// [`PLANT_FLAKY`].
    Flaky,
    /// [`PLANT_SNAPSHOT`].
    Snapshot,
    /// [`PLANT_UNHANDLED`].
    Unhandled,
    /// [`PLANT_TODO`], in P3.
    Todo,
    /// [`PLANT_WORKER`], in P3.
    Worker,
    /// [`PLANT_CRAWLER`], in P3.
    Crawler,
    /// [`PLANT_CRASH`], in P3.
    Crash,
    /// [`PLANT_IDLE`], in P3.
    Idle,
    /// [`PLANT_LATE`], in P3.
    Late,
}

impl PlantCase {
    /// The case's name in a report.
    pub fn name(self) -> &'static str {
        match self {
            PlantCase::Pass => PLANT_PASS,
            PlantCase::Fail => PLANT_FAIL,
            PlantCase::Flaky => PLANT_FLAKY,
            PlantCase::Snapshot => PLANT_SNAPSHOT,
            PlantCase::Unhandled => PLANT_UNHANDLED,
            PlantCase::Todo => PLANT_TODO,
            PlantCase::Worker => PLANT_WORKER,
            PlantCase::Crawler => PLANT_CRAWLER,
            PlantCase::Crash => PLANT_CRASH,
            PlantCase::Idle => PLANT_IDLE,
            PlantCase::Late => PLANT_LATE,
        }
    }

    /// The suites the case stands in, the outermost first: none but for
    /// P3's crash and late cases, which stand in [`PLANT_GUARD_SUITE`]
    /// (ADR-105). A report names the case by them and its name, and a
    /// single-test run selects it so.
    pub fn suites(self) -> &'static [&'static str] {
        match self {
            PlantCase::Crash | PlantCase::Late => &[PLANT_GUARD_SUITE],
            _ => &[],
        }
    }

    /// Whether the case is one of P3's guard plants (ADR-105).
    pub fn is_guard(self) -> bool {
        matches!(
            self,
            PlantCase::Todo
                | PlantCase::Worker
                | PlantCase::Crawler
                | PlantCase::Crash
                | PlantCase::Idle
                | PlantCase::Late
        )
    }
}

/// Which selection of the `Replica` port a planted run was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantSelection {
    /// The suite's baseline command alone (`Selection::Suite`).
    Suite,
    /// The single-test command on one planted case (`Selection::Single`).
    Single(PlantCase),
    /// The single-test command on the plant file (`Selection::File`).
    File,
}

/// How a planted case ended, as the report says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlantedOutcome {
    /// It passed.
    Passed,
    /// An assertion failed.
    Failed,
    /// It ended with another error.
    Errored,
    /// It did not run.
    Skipped,
}

/// What a planted run gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlantRun {
    /// The run wrote no report it could be judged on (`NoReport`).
    NoReport,
    /// The port refused or failed the run otherwise. It satisfies no rule:
    /// it shows nothing about how the configuration reports a failure.
    Refused {
        /// What the port said.
        detail: String,
    },
    /// The port refused a single-test run because its report held no case
    /// of the selection, only skipped cases and the runner's own failed or
    /// errored case named after the selected file (ADR-072, D15): the
    /// runner failed the file before it reported the selected case, as
    /// jest 29.7.0 does when a rejection left after a passing case ends
    /// its worker (ADR-096, D8). It shows a failure of the file for P2's
    /// single unhandled case alone ([`judge`]'s J5); every other rule reads
    /// it as [`PlantRun::Refused`].
    FileFailedAlone {
        /// What the port said.
        detail: String,
        /// The codes the guard's sentence gives for the file
        /// ([`PlantRun::Ran::exits`]).
        exits: Vec<(PlantCase, u8)>,
    },
    /// The run wrote no report it could be judged on (as
    /// [`PlantRun::NoReport`]), and its command's output holds exactly one
    /// of the guard's two lines as a whole line with a count of 1 or more
    /// (ADR-105, D8): the guard failed the run for that rule.
    GuardStopped {
        /// The line.
        line: GuardLine,
    },
    /// The run was judged on its report.
    Ran {
        /// Whether the port judged it green.
        green: bool,
        /// The suites that ran, in the report's order.
        suites: Vec<String>,
        /// Every case of the report with a planted name, in report order;
        /// duplicates kept.
        cases: Vec<(PlantCase, PlantedOutcome)>,
        /// How many cases of the report with no planted name failed or
        /// errored: the repository's own and the runner's own failure of a
        /// file (ADR-105), so a red run can be told from one that is red
        /// for a reason of its own.
        unplanted_failures: u64,
        /// The codes the guard's sentence gives ([`GUARD_SENTENCE_HEAD`],
        /// ADR-105 D8), each with the planted case of the P3 file whose
        /// failure holds it, in report order, an entry seen again left
        /// out: the code jest-worker saw that file's worker exit with.
        /// Empty outside P3.
        exits: Vec<(PlantCase, u8)>,
    },
}

/// One of the guard's two lines J11 reads from a run's output (ADR-105,
/// D8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuardLine {
    /// [`GUARD_HELD_NO_FILE`]: the answer of R4, R7 and R11.
    HeldNoFile,
    /// [`GUARD_FORCED_EXIT`]: the answer of R5, R8 and R12.
    ForcedExit,
}

impl GuardLine {
    /// Both lines.
    pub const ALL: [GuardLine; 2] = [GuardLine::HeldNoFile, GuardLine::ForcedExit];

    /// The line's words after the count.
    pub fn words(self) -> &'static str {
        match self {
            GuardLine::HeldNoFile => GUARD_HELD_NO_FILE,
            GuardLine::ForcedExit => GUARD_FORCED_EXIT,
        }
    }
}

/// One planted run: the suite whose plant file it is about, the pod, the
/// selection and what it gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantObservation {
    /// The suite whose plant file was planted for this run.
    pub suite: String,
    /// The pod.
    pub pod: PlantPod,
    /// The selection.
    pub selection: PlantSelection,
    /// What it gave.
    pub run: PlantRun,
}

impl PlantCase {
    /// Every planted case.
    pub const ALL: [PlantCase; 11] = [
        PlantCase::Pass,
        PlantCase::Fail,
        PlantCase::Flaky,
        PlantCase::Snapshot,
        PlantCase::Unhandled,
        PlantCase::Todo,
        PlantCase::Worker,
        PlantCase::Crawler,
        PlantCase::Crash,
        PlantCase::Idle,
        PlantCase::Late,
    ];
}

/// The cases of the P1 file that must be reported failed: an assertion
/// failure, a failure only on the first execution in the judged run (a
/// retry or a rerun turns it into a pass) and a snapshot nobody recorded (writing or updating
/// snapshots turns it into a pass).
pub const P1_FAILING: [PlantCase; 3] = [PlantCase::Fail, PlantCase::Flaky, PlantCase::Snapshot];

/// The number of planted runs per suite.
pub const PLANT_RUNS: usize = 9;

/// The selections the judge needs per suite, in the order it checks them.
pub const REQUIRED: [(PlantPod, PlantSelection); PLANT_RUNS] = [
    (PlantPod::PassFail, PlantSelection::Suite),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Pass)),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Fail)),
    (PlantPod::PassFail, PlantSelection::Single(PlantCase::Flaky)),
    (
        PlantPod::PassFail,
        PlantSelection::Single(PlantCase::Snapshot),
    ),
    (PlantPod::PassFail, PlantSelection::File),
    (PlantPod::Unhandled, PlantSelection::Suite),
    (
        PlantPod::Unhandled,
        PlantSelection::Single(PlantCase::Unhandled),
    ),
    (PlantPod::Unhandled, PlantSelection::File),
];

/// The number of P3 runs per guarded suite (ADR-105).
pub const GUARD_RUNS: usize = 12;

/// The runs of P3 per guarded suite, in the order the pod runs them and
/// J11 reads them (ADR-105, R1 to R12): the unarmed baseline and guard
/// file, the crash, idle and late plants each alone, then the crash,
/// restart and late plants each in a baseline, then the todo, crash, idle
/// and late cases each by name through the single-test command. A crash
/// armed in a suite run turns that run red by itself, so each run arms one
/// plant at most and the restart is armed in a baseline only: a
/// single-file run has no next file for a restarted worker. R2 to R5 run
/// the single-test command with the `File` selection's pattern that
/// matches every name, R9 to R12 with a case's own name, so a command that
/// keeps the guard for one of the two patterns alone gives a wrong answer.
pub const REQUIRED_GUARD: [(PlantPod, PlantSelection); GUARD_RUNS] = [
    (PlantPod::Guard(GuardArm::None), PlantSelection::Suite),
    (PlantPod::Guard(GuardArm::None), PlantSelection::File),
    (PlantPod::Guard(GuardArm::Crash), PlantSelection::File),
    (PlantPod::Guard(GuardArm::Idle), PlantSelection::File),
    (PlantPod::Guard(GuardArm::Late), PlantSelection::File),
    (PlantPod::Guard(GuardArm::Crash), PlantSelection::Suite),
    (PlantPod::Guard(GuardArm::Restart), PlantSelection::Suite),
    (PlantPod::Guard(GuardArm::Late), PlantSelection::Suite),
    (
        PlantPod::Guard(GuardArm::None),
        PlantSelection::Single(PlantCase::Todo),
    ),
    (
        PlantPod::Guard(GuardArm::Crash),
        PlantSelection::Single(PlantCase::Crash),
    ),
    (
        PlantPod::Guard(GuardArm::Idle),
        PlantSelection::Single(PlantCase::Idle),
    ),
    (
        PlantPod::Guard(GuardArm::Late),
        PlantSelection::Single(PlantCase::Late),
    ),
];

/// J3 to J6 over the planted runs of every suite in `suites` (the
/// baseline's suites, in order), then J11 over the P3 runs of every
/// suite in `guarded` (the suites the runner opened P3 for, ADR-105).
/// The first rule broken is returned: J6 over every suite first, P3's
/// runs included, since a plant that ran under another suite or twice
/// makes every other reading of it meaningless, then J3, J4 and J5, each
/// over every suite in order, then J11 per guarded suite in order.
///
/// Every suite needs exactly one observation of each of the nine
/// [`REQUIRED`] selections, and every guarded suite one of each of the
/// twelve [`REQUIRED_GUARD`] ones: a missing one, or one observed twice, is
/// unsound under the rule that reads it (fail closed). A guarded name
/// that is no suite of the baseline is unsound under J11's control.
/// Observations of another suite or selection, and P3 runs of a suite not
/// in `guarded`, are not read. `codes` are the codes the attempt's crash
/// plant died with in each crash run ([`CrashCodes`]), which the guard's
/// sentence of that run must give.
pub fn judge(
    suites: &[String],
    guarded: &[String],
    observations: &[PlantObservation],
    codes: CrashCodes,
) -> Result<(), Unsound> {
    if suites.is_empty() {
        return Err(Unsound {
            rule: JudgeRule::BaselineSurfaces,
            suite: None,
            detail: String::from("the baseline has no suite to plant into"),
        });
    }
    let mut runs: Vec<[&PlantRun; PLANT_RUNS]> = Vec::new();
    for suite in suites {
        runs.push(runs_of(suite, &REQUIRED, rule_reading, observations)?);
    }
    let mut guard_runs: Vec<[&PlantRun; GUARD_RUNS]> = Vec::new();
    for suite in guarded {
        if !suites.contains(suite) {
            return Err(unsound(
                JudgeRule::Guard(GuardRule::Control),
                suite,
                format!("the guard runs are of {suite:?}, which is no suite of the baseline"),
            ));
        }
        guard_runs.push(runs_of(suite, &REQUIRED_GUARD, rule_reading, observations)?);
    }
    for (suite, found) in suites.iter().zip(&runs) {
        for (k, (pod, selection)) in REQUIRED.into_iter().enumerate() {
            routing(suite, pod, selection, found[k])?;
        }
    }
    for (suite, found) in guarded.iter().zip(&guard_runs) {
        for (k, (pod, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
            routing(suite, pod, selection, found[k])?;
        }
    }
    for (suite, found) in suites.iter().zip(&runs) {
        baseline_surfaces(suite, at(found, PlantPod::PassFail, PlantSelection::Suite))?;
    }
    for (suite, found) in suites.iter().zip(&runs) {
        not_green(
            suite,
            JudgeRule::BaselineSeesUnhandled,
            "the P2 baseline",
            at(found, PlantPod::Unhandled, PlantSelection::Suite),
            false,
        )?;
    }
    for (suite, found) in suites.iter().zip(&runs) {
        single_surfaces(suite, found)?;
    }
    for (suite, found) in guarded.iter().zip(&guard_runs) {
        for (k, (pod, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
            guard_answer(suite, pod, selection, found[k], codes.at(selection))?;
        }
    }
    Ok(())
}

/// The run of each of `required` among `observations` for `suite`, in
/// that order: exactly one each, else unsound under the rule `rule`
/// gives that selection.
fn runs_of<'o, const N: usize>(
    suite: &String,
    required: &[(PlantPod, PlantSelection); N],
    rule: fn(PlantPod, PlantSelection) -> JudgeRule,
    observations: &'o [PlantObservation],
) -> Result<[&'o PlantRun; N], Unsound> {
    let mut found: Vec<&PlantRun> = Vec::new();
    for (pod, selection) in required.iter().copied() {
        let mut matching = observations
            .iter()
            .filter(|o| o.suite == *suite && o.pod == pod && o.selection == selection);
        let unsound = |detail: String| Unsound {
            rule: rule(pod, selection),
            suite: Some(suite.clone()),
            detail,
        };
        match (matching.next(), matching.next()) {
            (Some(o), None) => found.push(&o.run),
            (None, _) => {
                return Err(unsound(format!("no run of {pod:?} {selection:?}")));
            }
            (Some(_), Some(_)) => {
                return Err(unsound(format!("{pod:?} {selection:?} observed twice")));
            }
        }
    }
    // One push per required entry.
    found.try_into().map_err(|_| Unsound {
        rule: JudgeRule::BaselineSurfaces,
        suite: Some(suite.clone()),
        detail: String::from("the judge lost an observation"),
    })
}

/// The run of one [`REQUIRED`] selection among a suite's runs.
fn at<'a>(
    found: &[&'a PlantRun; PLANT_RUNS],
    pod: PlantPod,
    selection: PlantSelection,
) -> &'a PlantRun {
    let k = REQUIRED
        .iter()
        .position(|entry| *entry == (pod, selection))
        .unwrap_or(0);
    // Every caller names a REQUIRED entry, so `position` finds it.
    found[k]
}

/// The rule a missing or doubled observation of a selection is reported
/// under: the rule that reads it.
fn rule_reading(pod: PlantPod, selection: PlantSelection) -> JudgeRule {
    match (pod, selection) {
        (PlantPod::Guard(arm), _) => JudgeRule::Guard(guard_rule_of(arm)),
        (PlantPod::PassFail, PlantSelection::Suite) => JudgeRule::BaselineSurfaces,
        (PlantPod::Unhandled, PlantSelection::Suite) => JudgeRule::BaselineSeesUnhandled,
        _ => JudgeRule::SingleSurfaces,
    }
}

/// The guard rule a P3 run of `arm` proves (ADR-105): the control for
/// the unarmed runs, else the armed plant's rule.
fn guard_rule_of(arm: GuardArm) -> GuardRule {
    match arm {
        GuardArm::None => GuardRule::Control,
        GuardArm::Crash => GuardRule::Crash,
        GuardArm::Idle => GuardRule::Idle,
        GuardArm::Late => GuardRule::Late,
        GuardArm::Restart => GuardRule::Restart,
    }
}

fn unsound(rule: JudgeRule, suite: &str, detail: String) -> Unsound {
    Unsound {
        rule,
        suite: Some(String::from(suite)),
        detail,
    }
}

/// The outcomes a report gives a planted case, in report order.
fn outcomes(run: &PlantRun, case: PlantCase) -> Vec<PlantedOutcome> {
    match run {
        PlantRun::Ran { cases, .. } => cases
            .iter()
            .filter(|(c, _)| *c == case)
            .map(|(_, outcome)| *outcome)
            .collect(),
        PlantRun::NoReport
        | PlantRun::GuardStopped { .. }
        | PlantRun::Refused { .. }
        | PlantRun::FileFailedAlone { .. } => Vec::new(),
    }
}

/// J6 on one run: it ran its own suite alone, and no planted name occurs
/// twice in it; in P3 a guard case is left to J11 ([`GuardRule::Link`]).
fn routing(
    suite: &str,
    pod: PlantPod,
    selection: PlantSelection,
    run: &PlantRun,
) -> Result<(), Unsound> {
    let PlantRun::Ran { suites, .. } = run else {
        return Ok(());
    };
    if suites.len() != 1 || suites[0] != suite {
        return Err(unsound(
            JudgeRule::Routing,
            suite,
            format!("{pod:?} {selection:?} ran under the suites {suites:?}, not {suite:?} alone"),
        ));
    }
    for case in PlantCase::ALL {
        // A guard case reported twice in P3 is J11's `Link` (ADR-105).
        if matches!(pod, PlantPod::Guard(_)) && case.is_guard() {
            continue;
        }
        let n = outcomes(run, case).len();
        if n > 1 {
            return Err(unsound(
                JudgeRule::Routing,
                suite,
                format!(
                    "{pod:?} {selection:?}: the name {:?} occurs {n} times in the report",
                    case.name()
                ),
            ));
        }
    }
    Ok(())
}

/// Whether the run's report holds the case once with one of `wanted`.
fn case_is(run: &PlantRun, case: PlantCase, wanted: &[PlantedOutcome]) -> bool {
    match outcomes(run, case)[..] {
        [outcome] => wanted.contains(&outcome),
        _ => false,
    }
}

const FAILED: &[PlantedOutcome] = &[PlantedOutcome::Failed, PlantedOutcome::Errored];
const PASSED: &[PlantedOutcome] = &[PlantedOutcome::Passed];

/// A run judged on its report, not green, with the pass case passed and
/// every case of [`P1_FAILING`] failed: what P1's baseline and plant file
/// must show. A case of [`P1_FAILING`] that did not fail is named with
/// what the report gave it, passed, skipped or missing (#303, ADR-082
/// D6), so a caller can tell a snapshot that was written or updated from
/// one the command skipped or left out; J6 reads a case reported twice
/// first, and the count stands here only for a caller of this function
/// alone.
fn shows_all(run: &PlantRun) -> Result<(), String> {
    match run {
        PlantRun::Ran { green: true, .. } => Err(String::from("green")),
        PlantRun::Ran { .. } => {
            if !case_is(run, PlantCase::Pass, PASSED) {
                return Err(format!("{:?} is not reported passed", PLANT_PASS));
            }
            for case in P1_FAILING {
                let name = case.name();
                match outcomes(run, case)[..] {
                    [outcome] if FAILED.contains(&outcome) => {}
                    [PlantedOutcome::Passed] => {
                        return Err(format!("{name:?} is reported passed, not failed"));
                    }
                    [PlantedOutcome::Skipped] => {
                        return Err(format!("{name:?} is reported skipped, not failed"));
                    }
                    [] => return Err(format!("{name:?} is missing from the report")),
                    ref more => {
                        return Err(format!("{name:?} is reported {} times", more.len()));
                    }
                }
            }
            Ok(())
        }
        PlantRun::NoReport | PlantRun::GuardStopped { .. } => Err(String::from("no report")),
        PlantRun::Refused { detail } | PlantRun::FileFailedAlone { detail, .. } => {
            Err(format!("refused: {detail}"))
        }
    }
}

/// J3: P1's baseline.
fn baseline_surfaces(suite: &str, run: &PlantRun) -> Result<(), Unsound> {
    shows_all(run).map_err(|why| {
        unsound(
            JudgeRule::BaselineSurfaces,
            suite,
            format!("the P1 baseline: {why}"),
        )
    })
}

/// No report, or a report that is not green: what an unhandled error must
/// give. A refused run shows nothing; a [`PlantRun::FileFailedAlone`]
/// shows the file failed only where `file_failure` says so, which is P2's
/// single unhandled case alone (ADR-096, D8).
fn not_green(
    suite: &str,
    rule: JudgeRule,
    what: &str,
    run: &PlantRun,
    file_failure: bool,
) -> Result<(), Unsound> {
    match run {
        PlantRun::NoReport | PlantRun::GuardStopped { .. } | PlantRun::Ran { green: false, .. } => {
            Ok(())
        }
        PlantRun::FileFailedAlone { .. } if file_failure => Ok(()),
        PlantRun::Ran { green: true, .. } => Err(unsound(rule, suite, format!("{what} is green"))),
        PlantRun::Refused { detail } | PlantRun::FileFailedAlone { detail, .. } => Err(unsound(
            rule,
            suite,
            format!("{what} was refused: {detail}"),
        )),
    }
}

/// J5: the single-test command, by case and by file, in both pods. P2's
/// single unhandled case alone takes a [`PlantRun::FileFailedAlone`] as
/// not green (ADR-096, D8): its file failed, so the rejection it left was
/// seen; every other run of J3 to J5 refuses it as a refused run.
fn single_surfaces(suite: &str, found: &[&PlantRun; PLANT_RUNS]) -> Result<(), Unsound> {
    let rule = JudgeRule::SingleSurfaces;
    let fail = |detail: String| Err(unsound(rule, suite, detail));
    let single = |case| at(found, PlantPod::PassFail, PlantSelection::Single(case));
    match single(PlantCase::Pass) {
        run @ PlantRun::Ran { green: true, .. } if case_is(run, PlantCase::Pass, PASSED) => {}
        other => {
            return fail(format!(
                "the single pass case is not green and passed: {other:?}"
            ));
        }
    }
    for case in P1_FAILING {
        match single(case) {
            run @ PlantRun::Ran { green: false, .. } if case_is(run, case, FAILED) => {}
            other => {
                return fail(format!(
                    "the single case {:?} is not reported failed: {other:?}",
                    case.name()
                ));
            }
        }
    }
    if let Err(why) = shows_all(at(found, PlantPod::PassFail, PlantSelection::File)) {
        return fail(format!("the P1 plant file: {why}"));
    }
    not_green(
        suite,
        rule,
        "the single unhandled case",
        at(
            found,
            PlantPod::Unhandled,
            PlantSelection::Single(PlantCase::Unhandled),
        ),
        true,
    )?;
    not_green(
        suite,
        rule,
        "the P2 plant file",
        at(found, PlantPod::Unhandled, PlantSelection::File),
        false,
    )
}

/// What a report gives `case`, for a detail: `None` when it holds the
/// case once with `wanted`, else what it holds instead.
fn once_as(run: &PlantRun, case: PlantCase, wanted: PlantedOutcome) -> Option<String> {
    let name = case.name();
    match outcomes(run, case)[..] {
        [outcome] if outcome == wanted => None,
        [outcome] => Some(format!("{name:?} is reported {outcome:?}, not {wanted:?}")),
        [] => Some(format!("{name:?} is missing from the report")),
        ref more => Some(format!("{name:?} is reported {} times", more.len())),
    }
}

/// J11 on one P3 run (ADR-105): the case answers first, then the
/// run-level answer.
///
/// - R1 (the unarmed baseline) and R2 (the unarmed guard file): the todo
///   skipped, the worker and crawler cases passed, each once (else
///   [`GuardRule::Todo`], [`GuardRule::Worker`], [`GuardRule::Crawler`]);
///   R1 also the unarmed crash case passed once and the run green (else
///   [`GuardRule::Control`]). R2 has no run-level answer: the port's
///   file verdict is green only when every case passed, and its todo is
///   skipped.
/// - R9 (the todo by name): the todo skipped once (else
///   [`GuardRule::Todo`]); the name filter skips the file's other cases.
/// - The suite runs R6 to R8: no guard case twice (else
///   [`GuardRule::Link`]).
/// - R3, R6 and R10 (the crash armed, #397): the plant dies after the
///   first global `beforeAll` and before its case runs, so the answer is a
///   report of the runner's own failure of the file and no crash case.
///   R3: a run that is not green, the crash case absent and at least one
///   failure with no planted name (the file's own). R6: not green, the
///   crash case absent, and the todo skipped and the worker, crawler,
///   idle and late cases passed, each once: the crash ended its own file
///   and nothing else. R10: only a [`PlantRun::FileFailedAlone`], the
///   port's refusal of a run by name whose report holds the file's
///   failure alone. In all three the guard's sentence must give
///   `crash_code`, the code the plant died with in that run
///   ([`CrashCodes::at`]: 1 in R3, a drawn one in R6 and R10), for the
///   crash file and nothing else
///   ([`PlantRun::Ran::exits`] exactly one entry, ADR-105 D8): a setup
///   that recodes the death changes what jest-worker saw, so another path
///   runs, with other words. Anything else is [`GuardRule::Crash`]: a
///   crash case reported in any outcome ran, and a run without a report
///   or without cases is what a replaced exit, or a parent that turns the
///   dead worker's exit into another code, gives.
/// - R4, R7 and R11 (idle, restart): only a [`PlantRun::GuardStopped`]
///   with [`GuardLine::HeldNoFile`]; R5, R8 and R12 (late): only one with
///   [`GuardLine::ForcedExit`] (else the armed plant's rule, ADR-105 D8).
///   A red run is not enough: another rule of the guard, or a death
///   recoded into a hang, makes a run red too, with other words.
///
/// A refused run, a [`PlantRun::FileFailedAlone`] outside R10 and,
/// outside the runs whose answer is the guard's line, a run without a
/// report prove nothing: the run's rule. In R3, R6 and R10 a run without
/// cases proves nothing either.
fn guard_answer(
    suite: &str,
    pod: PlantPod,
    selection: PlantSelection,
    run: &PlantRun,
    crash_code: u8,
) -> Result<(), Unsound> {
    let PlantPod::Guard(arm) = pod else {
        return Ok(());
    };
    let own = guard_rule_of(arm);
    let fail = |rule: GuardRule, detail: String| {
        Err(unsound(
            JudgeRule::Guard(rule),
            suite,
            format!("{pod:?} {selection:?}: {detail}"),
        ))
    };
    let wants_red = matches!(arm, GuardArm::Idle | GuardArm::Late | GuardArm::Restart);
    let crash_by_name =
        arm == GuardArm::Crash && selection == PlantSelection::Single(PlantCase::Crash);
    let wanted_line = match arm {
        GuardArm::Late => GuardLine::ForcedExit,
        _ => GuardLine::HeldNoFile,
    };
    let (green, unplanted_failures, exits) = match run {
        PlantRun::FileFailedAlone { exits, .. } if crash_by_name => {
            return match crash_words(exits, crash_code) {
                Ok(()) => Ok(()),
                Err(why) => fail(GuardRule::Crash, why),
            };
        }
        PlantRun::Refused { detail } | PlantRun::FileFailedAlone { detail, .. } => {
            return fail(own, format!("refused: {detail}"));
        }
        PlantRun::GuardStopped { line } if wants_red && *line == wanted_line => return Ok(()),
        PlantRun::GuardStopped { line } if wants_red => {
            return fail(
                own,
                format!(
                    "no report, and the output holds the guard's line {:?}, not {:?}: another \
                     rule of the guard stopped the run",
                    line_text(*line),
                    line_text(wanted_line)
                ),
            );
        }
        PlantRun::GuardStopped { line } => {
            return fail(
                own,
                format!(
                    "no report; the output holds the guard's line {:?}",
                    line_text(*line)
                ),
            );
        }
        PlantRun::NoReport if wants_red => {
            return fail(
                own,
                format!(
                    "no report, and no line of the guard in the output: wanted {:?}",
                    line_text(wanted_line)
                ),
            );
        }
        PlantRun::NoReport => return fail(own, String::from("no report")),
        PlantRun::Ran {
            green,
            unplanted_failures,
            exits,
            ..
        } => (*green, *unplanted_failures, exits),
    };
    if arm == GuardArm::None {
        if let PlantSelection::Single(_) = selection {
            // R9: the name filter skips the guard file's other cases.
            if let Some(why) = once_as(run, PlantCase::Todo, PlantedOutcome::Skipped) {
                return fail(GuardRule::Todo, why);
            }
            return Ok(());
        }
        let answers = [
            (PlantCase::Todo, PlantedOutcome::Skipped, GuardRule::Todo),
            (PlantCase::Worker, PlantedOutcome::Passed, GuardRule::Worker),
            (
                PlantCase::Crawler,
                PlantedOutcome::Passed,
                GuardRule::Crawler,
            ),
        ];
        for (case, wanted, rule) in answers {
            if let Some(why) = once_as(run, case, wanted) {
                return fail(rule, why);
            }
        }
        if selection == PlantSelection::Suite {
            if let Some(why) = once_as(run, PlantCase::Crash, PlantedOutcome::Passed) {
                return fail(GuardRule::Control, format!("unarmed, {why}"));
            }
            if !green {
                return fail(GuardRule::Control, String::from("not green"));
            }
        }
        return Ok(());
    }
    if selection == PlantSelection::Suite
        && let Some(case) = PlantCase::ALL
            .into_iter()
            .find(|c| c.is_guard() && outcomes(run, *c).len() > 1)
    {
        return fail(
            GuardRule::Link,
            format!(
                "{:?} is reported {} times: a symlinked test file ran",
                case.name(),
                outcomes(run, case).len()
            ),
        );
    }
    if arm == GuardArm::Crash {
        let got = outcomes(run, PlantCase::Crash);
        if !got.is_empty() {
            return fail(
                GuardRule::Crash,
                format!("the armed {PLANT_CRASH:?} is reported {got:?}: it ran"),
            );
        }
        if green {
            return fail(GuardRule::Crash, String::from("green"));
        }
        match selection {
            PlantSelection::File if unplanted_failures == 0 => {
                return fail(
                    GuardRule::Crash,
                    String::from(
                        "not green, but with no failure of the file: the run left no report of \
                         the crash",
                    ),
                );
            }
            PlantSelection::File => {}
            PlantSelection::Suite => {
                let others = [
                    (PlantCase::Todo, PlantedOutcome::Skipped),
                    (PlantCase::Worker, PlantedOutcome::Passed),
                    (PlantCase::Crawler, PlantedOutcome::Passed),
                    (PlantCase::Idle, PlantedOutcome::Passed),
                    (PlantCase::Late, PlantedOutcome::Passed),
                ];
                for (case, wanted) in others {
                    if let Some(why) = once_as(run, case, wanted) {
                        return fail(
                            GuardRule::Crash,
                            format!("{why}: the crash did not end its own file alone"),
                        );
                    }
                }
            }
            PlantSelection::Single(_) => {
                return fail(
                    GuardRule::Crash,
                    String::from(
                        "a report by name, not the file's own failure alone: the crash left no \
                         such report",
                    ),
                );
            }
        }
        if let Err(why) = crash_words(exits, crash_code) {
            return fail(GuardRule::Crash, why);
        }
    }
    if wants_red {
        if green {
            return fail(own, String::from("green"));
        }
        return fail(
            own,
            format!(
                "not green, with a report: the guard's line {:?} stops a run before its report",
                line_text(wanted_line)
            ),
        );
    }
    Ok(())
}

/// The guard's sentence for a file whose worker exited with `code`
/// ([`GUARD_SENTENCE_HEAD`]).
fn sentence(code: u8) -> String {
    format!("{GUARD_SENTENCE_HEAD}{code}{GUARD_SENTENCE_TAIL}")
}

/// One of the guard's lines with the count `N` standing for its count.
fn line_text(line: GuardLine) -> String {
    format!("{GUARD_LINE_HEAD}N{}", line.words())
}

/// J11's answer to the guard's sentences of a crash run (ADR-105, D8):
/// exactly the sentence with `code`, the run's code ([`CrashCodes::at`]), for the
/// crash file, and none for another file or with another code: a guard
/// that keeps rule (3a) for some codes only gives another code's answer.
fn crash_words(exits: &[(PlantCase, u8)], code: u8) -> Result<(), String> {
    if exits == [(PlantCase::Crash, code)] {
        return Ok(());
    }
    let found = if exits.is_empty() {
        String::from("no such sentence")
    } else {
        exits
            .iter()
            .map(|(case, code)| format!("code {code} for the file of {:?}", case.name()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Err(format!(
        "wanted the guard's sentence {:?} in the failure of the crash file alone, found {found}",
        sentence(code)
    ))
}

/// The minimum the runner adopts for a suite from its pass counts over the
/// three green runs (ADR-072, D7): `max(1, floor(99 × lowest / 100))`, at
/// most [`MAX_ADOPTED_MINIMUM`]. It is ADR-058 D10's rule for Cal.diy's
/// hand values. No list gives 1.
pub fn adopted_minimum(passed: &[u64]) -> u64 {
    let lowest = passed.iter().copied().min().unwrap_or(0);
    // floor(99 × n / 100) without overflow: 99 × (n / 100) is at most
    // 0.99 × u64::MAX, and the remainder's part is below 99.
    let floor = (lowest / 100) * 99 + (lowest % 100) * 99 / 100;
    floor.clamp(1, MAX_ADOPTED_MINIMUM)
}

// ------------------------------------------- The code-check probe (ADR-080)

/// A check of the code a configuration may declare besides its tests
/// (ADR-075, D1): the repository's linter or its type checker, one
/// command each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeCheck {
    /// The linter (`[checks.lint]` in the TOML format).
    Lint,
    /// The type checker (`[checks.typecheck]`).
    Typecheck,
}

impl CodeCheck {
    /// Both, in the order the fix gate runs them and `FixChecks` holds
    /// them: lint first.
    pub const ALL: [CodeCheck; 2] = [CodeCheck::Lint, CodeCheck::Typecheck];
}

impl fmt::Display for CodeCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CodeCheck::Lint => "lint",
            CodeCheck::Typecheck => "typecheck",
        })
    }
}

/// How a code check's command ended, by its exit alone (ADR-075, D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeCheckOutcome {
    /// It exited 0: no finding.
    Clean,
    /// It exited with the check's own failure exit: findings.
    Findings,
    /// Anything else: another code, a signal or its wall limit. The tool
    /// broke, so it says nothing about the code.
    Broken,
}

impl CodeCheckOutcome {
    /// The outcome of an exit under a check whose failure exit is
    /// `failure_exit` (1 to 255 in the TOML format): `Clean` for
    /// `Code(0)`, `Findings` for `Code(failure_exit)`, `Broken` for any
    /// other code, any signal and `TimedOut`.
    pub fn of(status: ExitStatus, failure_exit: i32) -> CodeCheckOutcome {
        match status {
            ExitStatus::Code(0) => CodeCheckOutcome::Clean,
            ExitStatus::Code(code) if code == failure_exit => CodeCheckOutcome::Findings,
            _ => CodeCheckOutcome::Broken,
        }
    }

    /// The outcome as the fix gate takes it (ADR-075, D3), so the probe
    /// judges what the gate would see (ADR-080, D4): `Clean` only with
    /// `Code(0)`, `Findings` only with a code that is not 0; any other
    /// pair, an adapter's outcome that contradicts its exit, is `Broken`.
    pub fn checked(self, status: ExitStatus) -> CodeCheckOutcome {
        match (self, status) {
            (CodeCheckOutcome::Clean, ExitStatus::Code(0)) => CodeCheckOutcome::Clean,
            (CodeCheckOutcome::Findings, ExitStatus::Code(code)) if code != 0 => {
                CodeCheckOutcome::Findings
            }
            _ => CodeCheckOutcome::Broken,
        }
    }
}

/// The rules of the code-check probe (ADR-080, D4), after the judge's J1
/// to J7. They never refuse an attempt: a check that breaks one is left
/// out of the adopted configuration, so the fix gate reports it
/// `NotConfigured`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbeRule {
    /// J8: at least one place, and each of pods L and T holds exactly one
    /// run of the check; for a check after setup also the same skipped
    /// places in both pods and at least one place left.
    Probed,
    /// J9: `Findings` in its own pod (lint in L, typecheck in T).
    FindsItsPlant,
    /// J10: `Clean` in the other pod.
    CleanWithoutIt,
}

/// The two pods of the probe (ADR-080, D1): the same places in both, with
/// the lint plant in L and the type plant in T.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbePod {
    /// Pod L: the lint plant at every place.
    L,
    /// Pod T: the type plant at every place.
    T,
}

impl ProbePod {
    /// Both, in the order the probe opens them.
    pub const ALL: [ProbePod; 2] = [ProbePod::L, ProbePod::T];

    /// The pod whose plant `check` must report.
    pub fn own(check: CodeCheck) -> ProbePod {
        match check {
            CodeCheck::Lint => ProbePod::L,
            CodeCheck::Typecheck => ProbePod::T,
        }
    }

    /// The pod whose plant is the other check's.
    pub fn other(self) -> ProbePod {
        match self {
            ProbePod::L => ProbePod::T,
            ProbePod::T => ProbePod::L,
        }
    }
}

/// A check the configuration under probe declares, and when it runs
/// (ADR-075, D3): after setup, or before any service, setup or data step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclaredCheck {
    /// The check.
    pub check: CodeCheck,
    /// Whether it reads what setup writes.
    pub after_setup: bool,
}

/// What one probe pod gave for one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeRun {
    /// The pod's probe failed, so no run of it shows anything (J8). The
    /// detail must not be blank.
    Refused {
        /// What the port said.
        detail: String,
    },
    /// The check ran.
    Ran {
        /// How its command ended.
        status: ExitStatus,
        /// What the adapter read that exit as.
        outcome: CodeCheckOutcome,
        /// The end of its output, escaped (`CodeCheckRun::tail`): kept
        /// for the report, never required to name a place (ADR-080, D4).
        tail: String,
    },
}

/// One run of the probe: the check, the pod and what it gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeObservation {
    /// The check.
    pub check: CodeCheck,
    /// The pod.
    pub pod: ProbePod,
    /// What it gave.
    pub run: ProbeRun,
}

/// What the probe kept of a declared check (ADR-080, D4 and D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckVerdict {
    /// It found its plant and missed the other's: the adoption keeps it.
    Kept,
    /// It broke a rule: the adoption drops it, so the fix gate reports it
    /// `NotConfigured`.
    NotConfigured {
        /// The first rule it broke.
        rule: ProbeRule,
        /// The pod, the exit and the outcome, and the run's tail.
        detail: String,
    },
}

/// J8 to J10 over one probe (ADR-080, D4): one verdict per entry of
/// `declared`, in its order. `places` are the files both pods planted
/// into, `skipped_l` and `skipped_t` the places each pod left without a
/// plant because setup changed them (D3), and `observations` every run.
///
/// Every declared check is refused at J8 when a check is declared twice,
/// when an observation is of a check `declared` does not hold (an adapter
/// that ran something it was not asked for shows nothing about what it
/// was asked for), and when there is no place. A check is then judged
/// alone: J8 on its two runs and, after setup, on the skips, J9 on its
/// own pod and J10 on the other, each outcome taken as the gate takes it
/// ([`CodeCheckOutcome::checked`]).
pub fn judge_checks(
    declared: &[DeclaredCheck],
    places: &[String],
    skipped_l: &[String],
    skipped_t: &[String],
    observations: &[ProbeObservation],
) -> Vec<(CodeCheck, CheckVerdict)> {
    let every = |detail: String| -> Vec<(CodeCheck, CheckVerdict)> {
        declared
            .iter()
            .map(|d| (d.check, not_configured(ProbeRule::Probed, detail.clone())))
            .collect()
    };
    if let Some((_, d)) = declared
        .iter()
        .enumerate()
        .find(|(k, d)| declared[..*k].iter().any(|e| e.check == d.check))
    {
        return every(format!("the {} check is declared twice", d.check));
    }
    if let Some(o) = observations
        .iter()
        .find(|o| !declared.iter().any(|d| d.check == o.check))
    {
        return every(format!(
            "pod {:?} holds a run of the {} check, which is not declared",
            o.pod, o.check
        ));
    }
    if places.is_empty() {
        return every(String::from(
            "no place: the commit has no file the probe could plant into, so no check could \
             show that it reads its input",
        ));
    }
    declared
        .iter()
        .map(|d| {
            let verdict = match judge_one(*d, places, skipped_l, skipped_t, observations) {
                Ok(()) => CheckVerdict::Kept,
                Err((rule, detail)) => not_configured(rule, detail),
            };
            (d.check, verdict)
        })
        .collect()
}

fn not_configured(rule: ProbeRule, detail: String) -> CheckVerdict {
    CheckVerdict::NotConfigured { rule, detail }
}

/// One declared check: the first rule it breaks, with the detail.
fn judge_one(
    d: DeclaredCheck,
    places: &[String],
    skipped_l: &[String],
    skipped_t: &[String],
    observations: &[ProbeObservation],
) -> Result<(), (ProbeRule, String)> {
    let probed = |detail: String| Err((ProbeRule::Probed, detail));
    let mut runs: Vec<(ProbePod, ExitStatus, CodeCheckOutcome, &str)> = Vec::new();
    for pod in ProbePod::ALL {
        let mut matching = observations
            .iter()
            .filter(|o| o.check == d.check && o.pod == pod);
        match (matching.next(), matching.next()) {
            (None, _) => return probed(format!("pod {pod:?} holds no run of the {}", d.check)),
            (Some(_), Some(_)) => {
                return probed(format!(
                    "pod {pod:?} holds more than one run of the {}",
                    d.check
                ));
            }
            (Some(o), None) => match &o.run {
                ProbeRun::Refused { detail } => {
                    return probed(format!("pod {pod:?} was refused: {detail}"));
                }
                ProbeRun::Ran {
                    status,
                    outcome,
                    tail,
                } => runs.push((pod, *status, *outcome, tail.as_str())),
            },
        }
    }
    if d.after_setup {
        if skipped_l != skipped_t {
            return probed(format!(
                "the {} runs after setup, and setup left other places in the two pods: pod L \
                 skipped {skipped_l:?}, pod T {skipped_t:?}",
                d.check
            ));
        }
        if !places.iter().any(|p| !skipped_l.contains(p)) {
            return probed(format!(
                "the {} runs after setup, and setup changed every place, so no plant was \
                 written: skipped {skipped_l:?}",
                d.check
            ));
        }
    }
    let own = ProbePod::own(d.check);
    let shown = |want: ProbePod| {
        runs.iter()
            .find(|(pod, ..)| *pod == want)
            .map(|(pod, status, outcome, tail)| {
                let read = outcome.checked(*status);
                (
                    read,
                    format!(
                        "pod {pod:?}: exit {status:?}, given as {outcome:?}, read as {read:?}; \
                         output tail: {tail}"
                    ),
                )
            })
    };
    match shown(own) {
        Some((CodeCheckOutcome::Findings, _)) => {}
        Some((_, detail)) => {
            return Err((
                ProbeRule::FindsItsPlant,
                format!("the {} did not report its own plant: {detail}", d.check),
            ));
        }
        None => return probed(format!("pod {own:?} holds no run of the {}", d.check)),
    }
    let other = own.other();
    match shown(other) {
        Some((CodeCheckOutcome::Clean, _)) => Ok(()),
        Some((_, detail)) => Err((
            ProbeRule::CleanWithoutIt,
            format!(
                "the {} is not clean in pod {other:?}, which holds the other check's plant \
                 only: {detail}",
                d.check
            ),
        )),
        None => probed(format!("pod {other:?} holds no run of the {}", d.check)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn s(text: &str) -> String {
        String::from(text)
    }

    /// The crash codes of the tests' attempts: 1 in R3, and in R6 and R10
    /// two of [`CRASH_CODES`], apart.
    const CODES: CrashCodes = CrashCodes {
        file: FILE_CRASH_CODE,
        suite: 37,
        single: 90,
    };

    #[test]
    fn adopted_minimum_cases() {
        // Cal.diy's hand values (ADR-058 D10) and its unit value since
        // ADR-071.
        assert_eq!(adopted_minimum(&[4_146; 3]), 4_104);
        assert_eq!(adopted_minimum(&[114; 3]), 112);
        assert_eq!(adopted_minimum(&[62; 3]), 61);
        assert_eq!(adopted_minimum(&[4_128; 3]), 4_086);
        assert_eq!(adopted_minimum(&[5; 3]), 4);
        assert_eq!(adopted_minimum(&[100; 3]), 99);
        // 99 × 1 / 100 = 0, raised to 1.
        assert_eq!(adopted_minimum(&[1; 3]), 1);
        assert_eq!(adopted_minimum(&[0, 7, 7]), 1);
        assert_eq!(adopted_minimum(&[]), 1);
        // The lowest run counts.
        assert_eq!(adopted_minimum(&[4_146, 4_140, 4_146]), 4_098);
        // The format's bound, and no overflow on the largest count.
        assert_eq!(adopted_minimum(&[101_011; 3]), 100_000);
        // 99 × 101,012 / 100 = 100,001.88: the cap, not 100,001.
        assert_eq!(adopted_minimum(&[101_012; 3]), 100_000);
        assert_eq!(adopted_minimum(&[101_010; 3]), 99_999);
        assert_eq!(adopted_minimum(&[u64::MAX; 3]), MAX_ADOPTED_MINIMUM);
    }

    fn ran(green: bool, suite: &str, cases: &[(PlantCase, PlantedOutcome)]) -> PlantRun {
        PlantRun::Ran {
            green,
            suites: vec![s(suite)],
            cases: cases.to_vec(),
            unplanted_failures: 0,
            exits: Vec::new(),
        }
    }

    fn obs(
        suite: &str,
        pod: PlantPod,
        selection: PlantSelection,
        run: PlantRun,
    ) -> PlantObservation {
        PlantObservation {
            suite: s(suite),
            pod,
            selection,
            run,
        }
    }

    use PlantCase::{Fail, Flaky, Pass, Snapshot, Unhandled};
    use PlantPod::{PassFail, Unhandled as P2};
    use PlantSelection::{File, Single, Suite};
    use PlantedOutcome::{Errored, Failed, Passed};

    /// Every planted case of the P1 file as a sound baseline reports it.
    const P1_SOUND: [(PlantCase, PlantedOutcome); 4] = [
        (Pass, Passed),
        (Fail, Failed),
        (Flaky, Failed),
        (Snapshot, Errored),
    ];

    /// The nine runs of a sound configuration for one suite.
    fn sound(suite: &str) -> Vec<PlantObservation> {
        vec![
            obs(suite, PassFail, Suite, ran(false, suite, &P1_SOUND)),
            obs(
                suite,
                PassFail,
                Single(Pass),
                ran(true, suite, &[(Pass, Passed)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Fail),
                ran(false, suite, &[(Fail, Errored)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Flaky),
                ran(false, suite, &[(Flaky, Failed)]),
            ),
            obs(
                suite,
                PassFail,
                Single(Snapshot),
                ran(false, suite, &[(Snapshot, Failed)]),
            ),
            obs(suite, PassFail, File, ran(false, suite, &P1_SOUND)),
            obs(suite, P2, Suite, PlantRun::NoReport),
            obs(
                suite,
                P2,
                Single(Unhandled),
                ran(false, suite, &[(Unhandled, Passed)]),
            ),
            obs(suite, P2, File, PlantRun::NoReport),
        ]
    }

    /// The P1 cases with one replaced.
    fn p1_with(case: PlantCase, outcome: PlantedOutcome) -> Vec<(PlantCase, PlantedOutcome)> {
        P1_SOUND
            .iter()
            .map(|&(c, o)| if c == case { (c, outcome) } else { (c, o) })
            .collect()
    }

    fn two() -> (Vec<String>, Vec<PlantObservation>) {
        let mut all = sound("unit");
        all.extend(sound("api"));
        (vec![s("unit"), s("api")], all)
    }

    /// Replaces the run of one observation.
    fn with(
        mut all: Vec<PlantObservation>,
        suite: &str,
        pod: PlantPod,
        selection: PlantSelection,
        run: PlantRun,
    ) -> Vec<PlantObservation> {
        for o in &mut all {
            if o.suite == suite && o.pod == pod && o.selection == selection {
                o.run = run.clone();
            }
        }
        all
    }

    fn rule_of(result: Result<(), Unsound>) -> Option<(JudgeRule, Option<String>)> {
        result.err().map(|u| (u.rule, u.suite))
    }

    #[test]
    fn a_sound_configuration_passes() {
        let (suites, all) = two();
        assert_eq!(judge(&suites, &[], &all, CODES), Ok(()));
        // Observations of another suite are not read.
        let mut more = all.clone();
        more.extend(sound("other"));
        assert_eq!(judge(&suites, &[], &more, CODES), Ok(()));
    }

    #[test]
    fn no_suite_is_unsound() {
        assert_eq!(
            rule_of(judge(&[], &[], &[], CODES)),
            Some((JudgeRule::BaselineSurfaces, None))
        );
    }

    #[test]
    fn a_missing_or_doubled_observation_is_unsound() {
        let (suites, all) = two();
        for (k, (pod, selection)) in REQUIRED.into_iter().enumerate() {
            let missing: Vec<_> = all
                .iter()
                .filter(|o| !(o.suite == "api" && o.pod == pod && o.selection == selection))
                .cloned()
                .collect();
            let got = judge(&suites, &[], &missing, CODES).expect_err("missing");
            assert_eq!(got.suite.as_deref(), Some("api"), "{k}: {got:?}");
            assert!(got.detail.contains("no run"), "{k}: {got:?}");
            let mut doubled = all.clone();
            doubled.push(obs("api", pod, selection, PlantRun::NoReport));
            let got = judge(&suites, &[], &doubled, CODES).expect_err("doubled");
            assert!(got.detail.contains("twice"), "{k}: {got:?}");
        }
    }

    /// J3: the P1 baseline must show the planted failure.
    #[test]
    fn baseline_surfaces() {
        let (suites, all) = two();
        let j3 = Some((JudgeRule::BaselineSurfaces, Some(s("api"))));
        for run in [
            // Failures shown as passes.
            ran(false, "api", &[(Pass, Passed), (Fail, Passed)]),
            // Green with the failure in it.
            ran(true, "api", &[(Pass, Passed), (Fail, Failed)]),
            // A fabricated report: no planted case.
            ran(false, "api", &[]),
            ran(false, "api", &[(Fail, Failed)]),
            ran(
                false,
                "api",
                &[(Pass, Passed), (Fail, PlantedOutcome::Skipped)],
            ),
            PlantRun::NoReport,
            PlantRun::Refused { detail: s("x") },
        ] {
            let got = with(all.clone(), "api", PassFail, Suite, run.clone());
            assert_eq!(rule_of(judge(&suites, &[], &got, CODES)), j3, "{run:?}");
        }
    }

    /// J4: the P2 baseline must not be green.
    #[test]
    fn baseline_sees_unhandled() {
        let (suites, all) = two();
        let ok = with(all.clone(), "unit", P2, Suite, ran(false, "unit", &[]));
        assert_eq!(judge(&suites, &[], &ok, CODES), Ok(()));
        for run in [
            ran(true, "unit", &[(Unhandled, Passed)]),
            PlantRun::Refused { detail: s("x") },
        ] {
            let got = with(all.clone(), "unit", P2, Suite, run);
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                Some((JudgeRule::BaselineSeesUnhandled, Some(s("unit"))))
            );
        }
    }

    /// J5: the single-test command and the plant file.
    #[test]
    fn single_surfaces() {
        let (suites, all) = two();
        let j5 = Some((JudgeRule::SingleSurfaces, Some(s("api"))));
        for (pod, selection, run) in [
            (PassFail, Single(Pass), ran(false, "api", &[(Pass, Passed)])),
            (PassFail, Single(Pass), ran(true, "api", &[])),
            (PassFail, Single(Pass), PlantRun::NoReport),
            (PassFail, Single(Fail), ran(true, "api", &[(Fail, Failed)])),
            (PassFail, Single(Fail), ran(false, "api", &[(Fail, Passed)])),
            (PassFail, Single(Fail), ran(false, "api", &[])),
            (PassFail, Single(Fail), PlantRun::NoReport),
            (
                PassFail,
                File,
                ran(true, "api", &[(Pass, Passed), (Fail, Failed)]),
            ),
            (
                PassFail,
                File,
                ran(false, "api", &[(Pass, Passed), (Fail, Passed)]),
            ),
            (PassFail, File, ran(false, "api", &[(Fail, Failed)])),
            (
                P2,
                Single(Unhandled),
                ran(true, "api", &[(Unhandled, Passed)]),
            ),
            (P2, Single(Unhandled), PlantRun::Refused { detail: s("x") }),
            (P2, File, ran(true, "api", &[(Unhandled, Passed)])),
        ] {
            let got = with(all.clone(), "api", pod, selection, run.clone());
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                j5,
                "{selection:?} {run:?}"
            );
        }
    }

    /// Unhandled errors hidden only from the single-test command: both the
    /// `Single` and the `File` observation break J5.
    #[test]
    fn hidden_unhandled_in_single_breaks_both() {
        let (suites, all) = two();
        let green = ran(true, "unit", &[(Unhandled, Passed)]);
        let single = with(all.clone(), "unit", P2, Single(Unhandled), green.clone());
        let file = with(all.clone(), "unit", P2, File, green);
        for got in [single, file] {
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                Some((JudgeRule::SingleSurfaces, Some(s("unit"))))
            );
        }
    }

    /// #290, ADR-096 D8: a single run refused because its report held
    /// only the runner's own failure of the file (jest 29.7.0 ends the
    /// worker of a file whose passing case left a rejection) is not green
    /// for P2's single unhandled case, so a sound configuration passes;
    /// at every other required selection it is refused as a refused run is,
    /// under the rule that reads that selection.
    #[test]
    fn file_failed_alone_is_not_green_for_the_p2_single_only() {
        let (suites, all) = two();
        let alone = || PlantRun::FileFailedAlone {
            detail: s("x"),
            exits: Vec::new(),
        };
        let p2_single = (P2, Single(Unhandled));
        for suite in ["unit", "api"] {
            let got = with(all.clone(), suite, P2, Single(Unhandled), alone());
            assert_eq!(judge(&suites, &[], &got, CODES), Ok(()), "{suite}");
        }
        for (pod, selection) in REQUIRED {
            if (pod, selection) == p2_single {
                continue;
            }
            let got = with(all.clone(), "api", pod, selection, alone());
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                Some((rule_reading(pod, selection), Some(s("api")))),
                "{pod:?} {selection:?}"
            );
        }
        // Nothing of it counts as a case: the plant file's run in P2 is
        // still read on its own.
        let both = with(
            with(all, "api", P2, Single(Unhandled), alone()),
            "api",
            P2,
            File,
            alone(),
        );
        assert_eq!(
            rule_of(judge(&suites, &[], &both, CODES)),
            Some((JudgeRule::SingleSurfaces, Some(s("api"))))
        );
    }

    /// J6: a plant that ran under another suite, or a planted name twice,
    /// is found before any other rule reads it.
    #[test]
    fn routing() {
        let (suites, all) = two();
        let j6 = Some((JudgeRule::Routing, Some(s("api"))));
        // The plant file of `api` routed to the earlier suite `unit`.
        let elsewhere = with(
            all.clone(),
            "api",
            PassFail,
            File,
            ran(false, "unit", &[(Pass, Passed), (Fail, Failed)]),
        );
        assert_eq!(rule_of(judge(&suites, &[], &elsewhere, CODES)), j6);
        let two_suites = with(
            all.clone(),
            "api",
            PassFail,
            File,
            PlantRun::Ran {
                green: false,
                suites: vec![s("api"), s("unit")],
                cases: vec![(Pass, Passed), (Fail, Failed)],
                unplanted_failures: 0,
                exits: Vec::new(),
            },
        );
        assert_eq!(rule_of(judge(&suites, &[], &two_suites, CODES)), j6);
        // A repository test also named `boneli plant pass`; the doubled
        // name hides J3's failure too, and J6 is reported.
        let collision = with(
            all.clone(),
            "api",
            PassFail,
            Suite,
            ran(
                true,
                "api",
                &[(Pass, Passed), (Pass, Passed), (Fail, Failed)],
            ),
        );
        assert_eq!(rule_of(judge(&suites, &[], &collision, CODES)), j6);
        let in_p2 = with(
            all.clone(),
            "api",
            P2,
            Single(Unhandled),
            ran(false, "api", &[(Unhandled, Failed), (Unhandled, Failed)]),
        );
        assert_eq!(rule_of(judge(&suites, &[], &in_p2, CODES)), j6);
    }

    #[test]
    fn unsound_names_the_case() {
        let (suites, all) = two();
        let got = with(
            all,
            "unit",
            PassFail,
            Suite,
            ran(false, "unit", &[(Pass, Passed), (Fail, Passed)]),
        );
        let unsound = judge(&suites, &[], &got, CODES).expect_err("unsound");
        assert!(unsound.detail.contains(PLANT_FAIL), "{unsound:?}");
        let _ = format!("{unsound:?}");
    }

    /// A retry or a snapshot update turns a planted failure into a pass
    /// (review of #267): the baseline (J3), the single-test command on the
    /// case and the plant file (J5) each refuse it.
    #[test]
    fn retried_or_updated_plants_are_unsound() {
        let (suites, all) = two();
        let j3 = Some((JudgeRule::BaselineSurfaces, Some(s("api"))));
        let j5 = Some((JudgeRule::SingleSurfaces, Some(s("api"))));
        for case in [Flaky, Snapshot] {
            for outcome in [Passed, PlantedOutcome::Skipped] {
                let cases = p1_with(case, outcome);
                let baseline = with(
                    all.clone(),
                    "api",
                    PassFail,
                    Suite,
                    ran(false, "api", &cases),
                );
                assert_eq!(
                    rule_of(judge(&suites, &[], &baseline, CODES)),
                    j3,
                    "{case:?} {outcome:?}"
                );
                let file = with(
                    all.clone(),
                    "api",
                    PassFail,
                    File,
                    ran(false, "api", &cases),
                );
                assert_eq!(
                    rule_of(judge(&suites, &[], &file, CODES)),
                    j5,
                    "{case:?} {outcome:?}"
                );
            }
            for run in [
                ran(true, "api", &[(case, Passed)]),
                ran(false, "api", &[(case, Passed)]),
                ran(true, "api", &[(case, Failed)]),
                ran(false, "api", &[]),
                PlantRun::NoReport,
            ] {
                let single = with(all.clone(), "api", PassFail, Single(case), run.clone());
                assert_eq!(
                    rule_of(judge(&suites, &[], &single, CODES)),
                    j5,
                    "{case:?} {run:?}"
                );
            }
            // The case left out of the report altogether.
            let left_out: Vec<_> = P1_SOUND
                .iter()
                .copied()
                .filter(|(c, _)| *c != case)
                .collect();
            let got = with(
                all.clone(),
                "api",
                PassFail,
                Suite,
                ran(false, "api", &left_out),
            );
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                j3,
                "{case:?} left out"
            );
        }
    }

    /// QA of #267: the pass case reported skipped is not a pass.
    #[test]
    fn skipped_pass_case_is_unsound() {
        let (suites, all) = two();
        let cases = p1_with(Pass, PlantedOutcome::Skipped);
        let got = with(
            all.clone(),
            "api",
            PassFail,
            Suite,
            ran(false, "api", &cases),
        );
        assert_eq!(
            rule_of(judge(&suites, &[], &got, CODES)),
            Some((JudgeRule::BaselineSurfaces, Some(s("api"))))
        );
        let single = with(
            all,
            "api",
            PassFail,
            Single(Pass),
            ran(true, "api", &[(Pass, PlantedOutcome::Skipped)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &[], &single, CODES)),
            Some((JudgeRule::SingleSurfaces, Some(s("api"))))
        );
    }

    /// QA of #267: J4 reads every suite, not only the first.
    #[test]
    fn baseline_sees_unhandled_in_every_suite() {
        let (suites, all) = two();
        let got = with(
            all,
            "api",
            P2,
            Suite,
            ran(true, "api", &[(Unhandled, Passed)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &[], &got, CODES)),
            Some((JudgeRule::BaselineSeesUnhandled, Some(s("api"))))
        );
    }

    /// QA of #267: a missing run is reported under the rule that reads it.
    #[test]
    fn a_missing_run_names_the_rule_that_reads_it() {
        let (suites, all) = two();
        for (pod, selection) in REQUIRED {
            let missing: Vec<_> = all
                .iter()
                .filter(|o| !(o.suite == "unit" && o.pod == pod && o.selection == selection))
                .cloned()
                .collect();
            let want = match (pod, selection) {
                (PassFail, Suite) => JudgeRule::BaselineSurfaces,
                (P2, Suite) => JudgeRule::BaselineSeesUnhandled,
                _ => JudgeRule::SingleSurfaces,
            };
            assert_eq!(
                rule_of(judge(&suites, &[], &missing, CODES)),
                Some((want, Some(s("unit")))),
                "{pod:?} {selection:?}"
            );
        }
    }

    /// QA of #267: J3 over every suite comes before J5 over any.
    #[test]
    fn baseline_rule_comes_before_single_rule() {
        let (suites, all) = two();
        let j5_on_unit = with(
            all,
            "unit",
            PassFail,
            Single(Fail),
            ran(true, "unit", &[(Fail, Passed)]),
        );
        let both = with(
            j5_on_unit,
            "api",
            PassFail,
            Suite,
            ran(true, "api", &P1_SOUND),
        );
        assert_eq!(
            rule_of(judge(&suites, &[], &both, CODES)),
            Some((JudgeRule::BaselineSurfaces, Some(s("api"))))
        );
    }

    /// QA of #267: a suite whose name is a prefix of another's is routed
    /// by the whole name, both ways.
    #[test]
    fn routing_compares_whole_suite_names() {
        let suites = vec![s("unit"), s("unit-slow")];
        let mut all = sound("unit");
        all.extend(sound("unit-slow"));
        assert_eq!(judge(&suites, &[], &all, CODES), Ok(()));
        for (suite, reported) in [("unit-slow", "unit"), ("unit", "unit-slow")] {
            let got = with(
                all.clone(),
                suite,
                PassFail,
                File,
                ran(false, reported, &P1_SOUND),
            );
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                Some((JudgeRule::Routing, Some(s(suite)))),
                "{suite} reported as {reported}"
            );
        }
    }

    /// QA of #267: every planted name counts once, the failing ones too.
    #[test]
    fn a_doubled_failing_name_is_routing() {
        let (suites, all) = two();
        for case in [Fail, Flaky, Snapshot] {
            let mut cases = P1_SOUND.to_vec();
            cases.push((case, Failed));
            let got = with(
                all.clone(),
                "api",
                PassFail,
                Suite,
                ran(false, "api", &cases),
            );
            assert_eq!(
                rule_of(judge(&suites, &[], &got, CODES)),
                Some((JudgeRule::Routing, Some(s("api")))),
                "{case:?}"
            );
        }
    }

    // ------------------------------------------- The guard pod P3 (ADR-105)

    use GuardArm::{Crash as ArmCrash, Idle as ArmIdle, Late as ArmLate, Restart as ArmRestart};
    use GuardLine::{ForcedExit, HeldNoFile};
    use PlantCase::{Crash, Crawler, Idle, Late, Todo, Worker};
    use PlantedOutcome::Skipped;

    fn p3(arm: GuardArm) -> PlantPod {
        PlantPod::Guard(arm)
    }

    /// The guard file's cases as a sound configuration reports them.
    const GUARD_FILE: [(PlantCase, PlantedOutcome); 3] =
        [(Todo, Skipped), (Worker, Passed), (Crawler, Passed)];

    /// A suite run's cases: the guard file's, the unarmed idle and late
    /// cases and the crash case's.
    fn suite_cases(crash: Option<PlantedOutcome>) -> Vec<(PlantCase, PlantedOutcome)> {
        let mut cases = GUARD_FILE.to_vec();
        cases.extend([(Idle, Passed), (Late, Passed)]);
        cases.extend(crash.map(|o| (Crash, o)));
        cases
    }

    /// A run that is not green with `cases` and `unplanted` failures of no
    /// planted name.
    fn red(cases: &[(PlantCase, PlantedOutcome)], unplanted: u64) -> PlantRun {
        PlantRun::Ran {
            green: false,
            suites: vec![s("unit")],
            cases: cases.to_vec(),
            unplanted_failures: unplanted,
            exits: Vec::new(),
        }
    }

    /// A crash run that is not green with `cases`, `unplanted` failures
    /// of no planted name and the guard's sentence with `CODES`' code of
    /// `selection` for the crash file.
    fn crashed(
        suite: &str,
        selection: PlantSelection,
        cases: Vec<(PlantCase, PlantedOutcome)>,
        unplanted: u64,
    ) -> PlantRun {
        PlantRun::Ran {
            green: false,
            suites: vec![s(suite)],
            cases,
            unplanted_failures: unplanted,
            exits: vec![(Crash, CODES.at(selection))],
        }
    }

    /// A run the guard stopped before its report, with `line` in its
    /// output.
    fn stopped(line: GuardLine) -> PlantRun {
        PlantRun::GuardStopped { line }
    }

    /// The twelve P3 runs of a sound configuration for one suite
    /// (ADR-105), as the fixture measured them: R2's file verdict is not
    /// green, its todo being skipped; the armed crash file leaves no case
    /// but the runner's own failure of the file, which has no planted name
    /// (R3, R6), and by name it leaves that failure alone (R10); R9's name
    /// filter skips the guard file's other cases. The guard's sentence
    /// gives the crash file's code of `CODES` in R3, R6 and R10, and the idle,
    /// restart and late runs stop on the guard's line before any report
    /// (ADR-105, D8).
    fn sound_guard(suite: &str) -> Vec<PlantObservation> {
        let none = p3(GuardArm::None);
        vec![
            obs(
                suite,
                none,
                Suite,
                ran(true, suite, &suite_cases(Some(Passed))),
            ),
            obs(suite, none, File, ran(false, suite, &GUARD_FILE)),
            obs(
                suite,
                p3(ArmCrash),
                File,
                crashed(suite, File, Vec::new(), 1),
            ),
            obs(suite, p3(ArmIdle), File, stopped(HeldNoFile)),
            obs(suite, p3(ArmLate), File, stopped(ForcedExit)),
            obs(
                suite,
                p3(ArmCrash),
                Suite,
                crashed(suite, Suite, suite_cases(None), 1),
            ),
            obs(suite, p3(ArmRestart), Suite, stopped(HeldNoFile)),
            obs(suite, p3(ArmLate), Suite, stopped(ForcedExit)),
            obs(
                suite,
                none,
                Single(Todo),
                ran(
                    false,
                    suite,
                    &[(Todo, Skipped), (Worker, Skipped), (Crawler, Skipped)],
                ),
            ),
            obs(
                suite,
                p3(ArmCrash),
                Single(Crash),
                PlantRun::FileFailedAlone {
                    detail: s("the file failed"),
                    exits: vec![(Crash, CODES.single)],
                },
            ),
            obs(suite, p3(ArmIdle), Single(Idle), stopped(HeldNoFile)),
            obs(suite, p3(ArmLate), Single(Late), stopped(ForcedExit)),
        ]
    }

    /// Both suites' P1 and P2 runs, and `unit`'s P3 runs: `unit` guarded.
    fn guarded_unit() -> (Vec<String>, Vec<String>, Vec<PlantObservation>) {
        let (suites, mut all) = two();
        all.extend(sound_guard("unit"));
        (suites, vec![s("unit")], all)
    }

    fn guard(rule: GuardRule) -> Option<(JudgeRule, Option<String>)> {
        Some((JudgeRule::Guard(rule), Some(s("unit"))))
    }

    #[test]
    fn sound_guard_runs_are_ready() {
        let (suites, guarded, all) = guarded_unit();
        assert_eq!(judge(&suites, &guarded, &all, CODES), Ok(()));
        let (suites, mut all) = two();
        all.extend(sound_guard("unit"));
        all.extend(sound_guard("api"));
        assert_eq!(judge(&suites, &[s("unit"), s("api")], &all, CODES), Ok(()));
    }

    /// A runner without guard templates (node:test, vitest) opens no P3:
    /// `guarded` is empty and the verdict is J3 to J6's alone.
    #[test]
    fn judge_without_guarded_suites_is_unchanged() {
        let (suites, all) = two();
        assert_eq!(judge(&suites, &[], &all, CODES), Ok(()));
        let broken = with(all, "api", PassFail, Single(Pass), PlantRun::NoReport);
        assert_eq!(
            rule_of(judge(&suites, &[], &broken, CODES)),
            Some((JudgeRule::SingleSurfaces, Some(s("api"))))
        );
    }

    #[test]
    fn two_guarded_suites_each_need_their_runs() {
        let (suites, mut all) = two();
        all.extend(sound_guard("unit"));
        // `api` is guarded too, but only `unit`'s runs exist.
        assert_eq!(
            rule_of(judge(&suites, &[s("unit"), s("api")], &all, CODES)),
            Some((JudgeRule::Guard(GuardRule::Control), Some(s("api"))))
        );
        // `unit`'s runs filed under `api` are J6: they ran under `unit`.
        let mut copied = sound_guard("unit");
        for o in &mut copied {
            o.suite = s("api");
        }
        let mut moved = all.clone();
        moved.extend(copied);
        assert_eq!(
            rule_of(judge(&suites, &[s("unit"), s("api")], &moved, CODES)),
            Some((JudgeRule::Routing, Some(s("api"))))
        );
        all.extend(sound_guard("api"));
        assert_eq!(judge(&suites, &[s("unit"), s("api")], &all, CODES), Ok(()));
    }

    #[test]
    fn missing_guard_run_names_its_rule() {
        let (suites, guarded, all) = guarded_unit();
        for (pod, selection) in REQUIRED_GUARD {
            let PlantPod::Guard(arm) = pod else {
                panic!("{pod:?}")
            };
            let missing: Vec<_> = all
                .iter()
                .filter(|o| !(o.suite == "unit" && o.pod == pod && o.selection == selection))
                .cloned()
                .collect();
            let got = judge(&suites, &guarded, &missing, CODES).expect_err("missing");
            assert_eq!(
                (got.rule, got.suite.as_deref()),
                (JudgeRule::Guard(guard_rule_of(arm)), Some("unit")),
                "{pod:?} {selection:?}"
            );
            assert!(got.detail.contains("no run"), "{got:?}");
        }
        // The rule of each run, spelled out.
        let rules: Vec<GuardRule> = REQUIRED_GUARD
            .iter()
            .map(|(pod, _)| match pod {
                PlantPod::Guard(arm) => guard_rule_of(*arm),
                _ => GuardRule::Control,
            })
            .collect();
        use GuardRule as G;
        assert_eq!(
            rules,
            [
                G::Control,
                G::Control,
                G::Crash,
                G::Idle,
                G::Late,
                G::Crash,
                G::Restart,
                G::Late,
                G::Control,
                G::Crash,
                G::Idle,
                G::Late
            ]
        );
    }

    #[test]
    fn doubled_guard_run_names_its_rule() {
        let (suites, guarded, all) = guarded_unit();
        for (pod, selection) in REQUIRED_GUARD {
            let PlantPod::Guard(arm) = pod else {
                panic!("{pod:?}")
            };
            let mut doubled = all.clone();
            doubled.push(obs("unit", pod, selection, PlantRun::NoReport));
            let got = judge(&suites, &guarded, &doubled, CODES).expect_err("doubled");
            assert_eq!(got.rule, JudgeRule::Guard(guard_rule_of(arm)), "{got:?}");
            assert!(got.detail.contains("twice"), "{got:?}");
        }
    }

    #[test]
    fn guard_runs_of_an_unguarded_suite_are_not_read() {
        let (suites, mut all) = two();
        let mut broken = sound_guard("api");
        for o in &mut broken {
            o.run = PlantRun::NoReport;
        }
        all.extend(broken);
        assert_eq!(judge(&suites, &[], &all, CODES), Ok(()));
    }

    #[test]
    fn guarded_unknown_suite_is_refused() {
        let (suites, mut all) = two();
        all.extend(sound_guard("other"));
        assert_eq!(
            rule_of(judge(&suites, &[s("other")], &all, CODES)),
            Some((JudgeRule::Guard(GuardRule::Control), Some(s("other"))))
        );
    }

    /// One test per guard rule: each breaks it on an otherwise sound set.
    #[test]
    fn each_guard_rule_is_named() {
        let (suites, guarded, all) = guarded_unit();
        let none = p3(GuardArm::None);
        let cases: Vec<(GuardRule, PlantPod, PlantSelection, PlantRun)> = vec![
            // R1 not green: the control.
            (
                GuardRule::Control,
                none,
                Suite,
                ran(false, "unit", &suite_cases(Some(Passed))),
            ),
            // The unarmed crash case missing from R1: the control.
            (
                GuardRule::Control,
                none,
                Suite,
                ran(true, "unit", &GUARD_FILE),
            ),
            // A guard without rule 1: the todo passed.
            (
                GuardRule::Todo,
                none,
                Suite,
                ran(
                    true,
                    "unit",
                    &[
                        (Todo, Passed),
                        (Worker, Passed),
                        (Crawler, Passed),
                        (Crash, Passed),
                    ],
                ),
            ),
            // In band: the worker case failed.
            (
                GuardRule::Worker,
                none,
                File,
                ran(
                    false,
                    "unit",
                    &[(Todo, Skipped), (Worker, Failed), (Crawler, Passed)],
                ),
            ),
            // A watchman answered.
            (
                GuardRule::Crawler,
                none,
                File,
                ran(
                    false,
                    "unit",
                    &[(Todo, Skipped), (Worker, Passed), (Crawler, Failed)],
                ),
            ),
            // A guard without rule 3a: the crashed file ran again.
            (
                GuardRule::Crash,
                p3(ArmCrash),
                File,
                ran(true, "unit", &[(Crash, Passed)]),
            ),
            (
                GuardRule::Crash,
                p3(ArmCrash),
                Suite,
                ran(true, "unit", &suite_cases(Some(Passed))),
            ),
            // A guard without rule 3b, 4 or 5: green.
            (GuardRule::Idle, p3(ArmIdle), File, ran(true, "unit", &[])),
            (GuardRule::Late, p3(ArmLate), File, ran(true, "unit", &[])),
            (
                GuardRule::Late,
                p3(ArmLate),
                Suite,
                ran(true, "unit", &suite_cases(Some(Passed))),
            ),
            (
                GuardRule::Restart,
                p3(ArmRestart),
                Suite,
                ran(true, "unit", &suite_cases(Some(Passed))),
            ),
            // A symlinked test file ran: the guard file's cases twice.
            (
                GuardRule::Link,
                p3(ArmRestart),
                Suite,
                ran(
                    false,
                    "unit",
                    &[
                        (Todo, Skipped),
                        (Worker, Passed),
                        (Crawler, Passed),
                        (Todo, Skipped),
                        (Worker, Passed),
                        (Crawler, Passed),
                        (Crash, Passed),
                    ],
                ),
            ),
        ];
        for (rule, pod, selection, run) in cases {
            let got = with(all.clone(), "unit", pod, selection, run.clone());
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(rule),
                "{pod:?} {selection:?} {run:?}"
            );
        }
    }

    /// Within a run the case answers come first: R2's worker case failed
    /// in a run that is not green is `Worker`, and R1's failed todo in a
    /// red run is `Todo`, not `Control`.
    #[test]
    fn case_answers_precede_the_control() {
        let (suites, guarded, all) = guarded_unit();
        let none = p3(GuardArm::None);
        let worker = with(
            all.clone(),
            "unit",
            none,
            File,
            ran(
                false,
                "unit",
                &[(Todo, Skipped), (Worker, Failed), (Crawler, Passed)],
            ),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &worker, CODES)),
            guard(GuardRule::Worker)
        );
        let todo = with(
            all,
            "unit",
            none,
            Suite,
            ran(
                false,
                "unit",
                &[
                    (Todo, Passed),
                    (Worker, Passed),
                    (Crawler, Passed),
                    (Crash, Passed),
                ],
            ),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &todo, CODES)),
            guard(GuardRule::Todo)
        );
    }

    /// A refused run proves nothing in any P3 run, and a file failed alone
    /// in any but R10, where it is the crash plant's answer by name.
    #[test]
    fn refused_guard_run_proves_nothing() {
        let (suites, guarded, all) = guarded_unit();
        for (k, (pod, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
            let PlantPod::Guard(arm) = pod else {
                panic!("{pod:?}")
            };
            for run in [
                PlantRun::Refused {
                    detail: s("the pod failed"),
                },
                PlantRun::FileFailedAlone {
                    detail: s("the file failed"),
                    exits: vec![(Crash, CODES.single)],
                },
            ] {
                let got = with(all.clone(), "unit", pod, selection, run.clone());
                if k == 9 && matches!(run, PlantRun::FileFailedAlone { .. }) {
                    assert_eq!(judge(&suites, &guarded, &got, CODES), Ok(()), "R10");
                    continue;
                }
                let unsound = judge(&suites, &guarded, &got, CODES).expect_err("refused");
                assert_eq!(
                    unsound.rule,
                    JudgeRule::Guard(guard_rule_of(arm)),
                    "{run:?}"
                );
                assert!(unsound.detail.contains("refused"), "{unsound:?}");
            }
        }
    }

    /// No report proves no rule in any P3 run (ADR-105, D8): a run killed
    /// at `wall_ms`, or a command that exits 2 with no report, is not the
    /// guard's answer, whose idle, restart and late runs stop on its line.
    /// Each is the run's own rule, and the runs whose answer is a line
    /// name the line they wanted.
    #[test]
    fn no_report_proves_no_rule() {
        let (suites, guarded, all) = guarded_unit();
        for (k, (pod, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
            let PlantPod::Guard(arm) = pod else {
                panic!("{pod:?}")
            };
            let got = with(all.clone(), "unit", pod, selection, PlantRun::NoReport);
            let unsound = judge(&suites, &guarded, &got, CODES).expect_err("no report");
            assert_eq!(
                unsound.rule,
                JudgeRule::Guard(guard_rule_of(arm)),
                "R{}",
                k + 1
            );
            if let 3 | 4 | 6 | 7 | 10 | 11 = k {
                assert!(
                    unsound.detail.contains("no line of the guard"),
                    "{unsound:?}"
                );
            }
        }
    }

    /// R9 to R12 run the single-test command with a case's own name
    /// (review of #385): a configuration whose `single` command arms the
    /// guard only for the `File` selection's catch-all pattern gives every
    /// answer of R1 to R8, and each of its by-name runs, as measured with
    /// the fixture's guard (todo passed, crash passed after jest-worker's
    /// retry, idle and late green), is refused under the rule it proves.
    #[test]
    fn single_runs_without_the_guard_are_refused() {
        let (suites, guarded, all) = guarded_unit();
        let unguarded = [
            (
                GuardRule::Todo,
                p3(GuardArm::None),
                Single(Todo),
                ran(
                    true,
                    "unit",
                    &[(Todo, Passed), (Worker, Skipped), (Crawler, Skipped)],
                ),
            ),
            (
                GuardRule::Crash,
                p3(ArmCrash),
                Single(Crash),
                ran(true, "unit", &[(Crash, Passed)]),
            ),
            (
                GuardRule::Idle,
                p3(ArmIdle),
                Single(Idle),
                ran(true, "unit", &[(Idle, Passed)]),
            ),
            (
                GuardRule::Late,
                p3(ArmLate),
                Single(Late),
                ran(true, "unit", &[(Late, Passed)]),
            ),
        ];
        for (rule, pod, selection, run) in unguarded.iter().cloned() {
            let got = with(all.clone(), "unit", pod, selection, run.clone());
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(rule),
                "{selection:?} {run:?}"
            );
        }
        // All four at once, the catch-all command: R9 is read first.
        let mut catch_all = all.clone();
        for (_, pod, selection, run) in unguarded {
            catch_all = with(catch_all, "unit", pod, selection, run);
        }
        assert_eq!(
            rule_of(judge(&suites, &guarded, &catch_all, CODES)),
            guard(GuardRule::Todo)
        );
        // The todo missing, or reported twice, by name: refused too.
        for cases in [
            &[(Worker, Skipped)][..],
            &[(Todo, Skipped), (Todo, Skipped)],
        ] {
            let got = with(
                all.clone(),
                "unit",
                p3(GuardArm::None),
                Single(Todo),
                ran(false, "unit", cases),
            );
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(GuardRule::Todo),
                "{cases:?}"
            );
        }
        // The armed crash case failed by name ran: refused (#397).
        let failed = with(
            all,
            "unit",
            p3(ArmCrash),
            Single(Crash),
            ran(false, "unit", &[(Crash, Errored)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &failed, CODES)),
            guard(GuardRule::Crash)
        );
    }

    /// The runs whose answer is the guard's line (R4, R5, R7, R8, R11,
    /// R12), each with the line it needs.
    fn line_runs() -> [(GuardRule, PlantPod, PlantSelection, GuardLine); 6] {
        [
            (GuardRule::Idle, p3(ArmIdle), File, HeldNoFile),
            (GuardRule::Late, p3(ArmLate), File, ForcedExit),
            (GuardRule::Restart, p3(ArmRestart), Suite, HeldNoFile),
            (GuardRule::Late, p3(ArmLate), Suite, ForcedExit),
            (GuardRule::Idle, p3(ArmIdle), Single(Idle), HeldNoFile),
            (GuardRule::Late, p3(ArmLate), Single(Late), ForcedExit),
        ]
    }

    /// A red run is not the guard's answer to R4, R5, R7, R8, R11 or R12
    /// (ADR-105, D8, #397): a guard short of the rule makes the run red
    /// by another rule, a death recoded into a hang by the wall clock,
    /// and a run with a report was not stopped by the guard at all. A red
    /// report with every case passed, one with a failed repository case
    /// and one with a failed plant are each refused under the run's own
    /// rule, naming the line it wanted; the line alone is the answer.
    #[test]
    fn red_run_without_the_guards_line_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for (rule, pod, selection, line) in line_runs() {
            let cases = match selection {
                Suite => suite_cases(Some(Passed)),
                Single(case) => vec![(case, Passed)],
                File => Vec::new(),
            };
            let mut planted = cases.clone();
            match planted.iter_mut().find(|(case, _)| *case == Crawler) {
                Some(pair) => pair.1 = Failed,
                None => planted.push((Crawler, Failed)),
            }
            for run in [red(&cases, 0), red(&cases, 1), ran(false, "unit", &planted)] {
                let got = with(all.clone(), "unit", pod, selection, run.clone());
                let unsound = judge(&suites, &guarded, &got, CODES).expect_err("no line");
                assert_eq!(
                    unsound.rule,
                    JudgeRule::Guard(rule),
                    "{selection:?} {run:?}"
                );
                assert!(unsound.detail.contains(line.words()), "{unsound:?}");
            }
            let got = with(all.clone(), "unit", pod, selection, stopped(line));
            assert_eq!(
                judge(&suites, &guarded, &got, CODES),
                Ok(()),
                "{selection:?}"
            );
        }
    }

    /// The other rule's line is no answer (ADR-105, D8): the idle death
    /// turned into a hang gives "force-exited" where "held no test file"
    /// is wanted, and the late worker's force exit turned into a coded
    /// exit gives the reverse. Each is refused under the run's own rule,
    /// quoting both lines.
    #[test]
    fn red_run_with_another_rules_line_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for (rule, pod, selection, line) in line_runs() {
            let other = if line == HeldNoFile {
                ForcedExit
            } else {
                HeldNoFile
            };
            let got = with(all.clone(), "unit", pod, selection, stopped(other));
            let unsound = judge(&suites, &guarded, &got, CODES).expect_err("another line");
            assert_eq!(unsound.rule, JudgeRule::Guard(rule), "{selection:?}");
            assert!(unsound.detail.contains(line.words()), "{unsound:?}");
            assert!(unsound.detail.contains(other.words()), "{unsound:?}");
        }
        // A line in a run whose answer is no line proves nothing.
        for (k, (pod, selection)) in REQUIRED_GUARD.into_iter().enumerate() {
            if let 3 | 4 | 6 | 7 | 10 | 11 = k {
                continue;
            }
            let PlantPod::Guard(arm) = pod else {
                panic!("{pod:?}")
            };
            for line in GuardLine::ALL {
                let got = with(all.clone(), "unit", pod, selection, stopped(line));
                assert_eq!(
                    rule_of(judge(&suites, &guarded, &got, CODES)),
                    guard(guard_rule_of(arm)),
                    "R{} {line:?}",
                    k + 1
                );
            }
        }
    }

    /// The crash runs with every other answer of the sound configuration
    /// and `exits` in place of the guard's sentence for the run's code.
    fn crash_run(selection: PlantSelection, exits: Vec<(PlantCase, u8)>) -> PlantRun {
        match selection {
            Single(_) => PlantRun::FileFailedAlone {
                detail: s("the file failed"),
                exits,
            },
            _ => {
                let cases = if selection == Suite {
                    suite_cases(None)
                } else {
                    Vec::new()
                };
                PlantRun::Ran {
                    green: false,
                    suites: vec![s("unit")],
                    cases,
                    unplanted_failures: 1,
                    exits,
                }
            }
        }
    }

    /// R3, R6 and R10 need the guard's sentence for the crash file (ADR-105
    /// D8, #397): a death recoded to 0 or 143, turned into a signal or read
    /// as out of memory takes another path of jest-worker, which writes no
    /// such sentence. Without it each crash run is refused as `Crash`,
    /// quoting the sentence it wanted; with it, accepted.
    #[test]
    fn crash_without_the_guards_sentence_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for selection in CRASH_RUNS {
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                selection,
                crash_run(selection, Vec::new()),
            );
            let unsound = judge(&suites, &guarded, &got, CODES).expect_err("no sentence");
            assert_eq!(
                unsound.rule,
                JudgeRule::Guard(GuardRule::Crash),
                "{selection:?}"
            );
            assert!(
                unsound.detail.contains(&sentence(CODES.at(selection))),
                "{unsound:?}"
            );
            assert!(unsound.detail.contains("no such sentence"), "{unsound:?}");
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                selection,
                crash_run(selection, vec![(Crash, CODES.at(selection))]),
            );
            assert_eq!(
                judge(&suites, &guarded, &got, CODES),
                Ok(()),
                "{selection:?}"
            );
        }
    }

    /// The sentence with another code is not the plant's death (ADR-105,
    /// D8): a setup that recodes the death to another code jest-worker
    /// retries (2), a guard that keeps rule (3a) for code 1 alone and so
    /// answers a drawn code's death with Node's own code (review run 1 of
    /// #466), the codes next to the run's, another crash run's code and
    /// the codes of no death the plant dies are refused as `Crash`, naming
    /// the code found; so is the sentence for another guard file only.
    #[test]
    fn crash_with_another_code_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for selection in CRASH_RUNS {
            let code = CODES.at(selection);
            let others = [
                0,
                1,
                2,
                14,
                code - 1,
                code + 1,
                255,
                CODES.file,
                CODES.suite,
                CODES.single,
            ];
            let mut cases: Vec<Vec<(PlantCase, u8)>> = others
                .into_iter()
                .filter(|other| *other != code)
                .map(|other| vec![(Crash, other)])
                .collect();
            cases.extend([vec![(Idle, code)], vec![(Late, 2)]]);
            for exits in cases {
                let got = with(
                    all.clone(),
                    "unit",
                    p3(ArmCrash),
                    selection,
                    crash_run(selection, exits.clone()),
                );
                let unsound = judge(&suites, &guarded, &got, CODES).expect_err("another code");
                assert_eq!(
                    unsound.rule,
                    JudgeRule::Guard(GuardRule::Crash),
                    "{selection:?} {exits:?}"
                );
                let (case, code) = exits[0];
                assert!(
                    unsound
                        .detail
                        .contains(&format!("code {code} for the file of {:?}", case.name())),
                    "{unsound:?}"
                );
            }
        }
    }

    /// Each crash run's sentence must give that run's own code (review
    /// runs 1 and 2 of #466): the sound runs of one attempt are refused
    /// under codes where one run's code is another, and so with R6's and
    /// R10's codes swapped, so a guard that answers some codes only passes
    /// no more than the attempts whose runs drew codes it answers.
    #[test]
    fn crash_words_need_each_runs_own_code() {
        let (suites, guarded, all) = guarded_unit();
        assert_eq!(judge(&suites, &guarded, &all, CODES), Ok(()));
        for selection in CRASH_RUNS {
            let code = CODES.at(selection);
            let others = [
                1,
                2,
                14,
                code - 1,
                code + 1,
                *CRASH_CODES.start(),
                *CRASH_CODES.end(),
                CODES.suite,
                CODES.single,
            ];
            for other in others.into_iter().filter(|other| *other != code) {
                let mut codes = CODES;
                match selection {
                    File => codes.file = other,
                    Suite => codes.suite = other,
                    Single(_) => codes.single = other,
                }
                let unsound = judge(&suites, &guarded, &all, codes).expect_err("another code");
                assert_eq!(
                    unsound.rule,
                    JudgeRule::Guard(GuardRule::Crash),
                    "{selection:?} {other}"
                );
                assert!(unsound.detail.contains(&sentence(other)), "{unsound:?}");
                assert!(
                    unsound
                        .detail
                        .contains(&format!("code {code} for the file of {PLANT_CRASH:?}")),
                    "{unsound:?}"
                );
            }
        }
        let swapped = CrashCodes {
            suite: CODES.single,
            single: CODES.suite,
            ..CODES
        };
        assert_eq!(
            rule_of(judge(&suites, &guarded, &all, swapped)),
            guard(GuardRule::Crash)
        );
        assert_eq!(
            [CODES.at(File), CODES.at(Suite), CODES.at(Single(Crash))],
            [1, 37, 90]
        );
    }

    /// The builds the draw tests draw for, 2,000 attempts each.
    const DRAW_BUILDS: [&str; 4] = [
        "b",
        "build-1",
        "build-guarded-ready",
        "a-much-longer-build-id-0123",
    ];

    /// The crash codes of an attempt (review runs 1 to 3 of #466): R3's
    /// is 1 for every build and attempt; R6's and R10's are in
    /// [`CRASH_CODES`], 0, 1, Node's own codes, the shell's and the signal
    /// codes never, the same for the same build and attempt, spread over
    /// the range, and drawn apart, so the offset between the two is spread
    /// over all 111 values as two independent draws spread it and a guard
    /// that misses `k` of the range's codes passes both with
    /// `((111 - k) / 111)²` ([`crash_draws_pass_a_patterned_guard_squared`]).
    #[test]
    fn crash_codes_are_drawn_per_attempt_and_run() {
        assert_eq!(CRASH_CODES, 15..=125);
        assert_eq!(FILE_CRASH_CODE, 1);
        let mut seen = [[0_u32; 256]; 2];
        let mut offsets = [0_u32; 111];
        for build in DRAW_BUILDS {
            for attempt in 0..2_000_u32 {
                let codes = CrashCodes::of(build, attempt);
                assert_eq!(codes, CrashCodes::of(build, attempt), "{build} {attempt}");
                assert_eq!(codes.file, 1, "{build} {attempt}");
                for (k, code) in [codes.suite, codes.single].into_iter().enumerate() {
                    assert!(CRASH_CODES.contains(&code), "{build} {attempt}: {code}");
                    seen[k][usize::from(code)] += 1;
                }
                assert_eq!(codes.suite, crash_code(build, attempt, 6));
                assert_eq!(codes.single, crash_code(build, attempt, 10));
                offsets[usize::from((111 + codes.single - codes.suite) % 111)] += 1;
            }
        }
        for run in seen {
            for code in (0..=14).chain(126..=255) {
                assert_eq!(run[code], 0, "{code}");
            }
            // 8,000 draws over 111 codes, about 72 each: every code comes,
            // none more than twice as often as an even draw gives.
            for code in CRASH_CODES {
                let n = run[usize::from(code)];
                assert!((1..=144).contains(&n), "{code}: {n}");
            }
        }
        // R10's code is no function of R6's (review run 3 of #466): over
        // 8,000 attempts the offset `(R10 - R6) mod 111` of two
        // independent draws takes every one of the 111 values about 72
        // times (0 is the two sharing a code): a count of mean 72 is 0 or
        // above 144 with a chance far below 1 in 10^9 (measured: 54 to
        // 92). FNV-1a without its finalizer gave 4 offsets, 2,000 times
        // each, and one draw for both runs gives 1.
        let distinct = offsets.iter().filter(|n| **n > 0).count();
        assert_eq!(distinct, 111, "{offsets:?}");
        let most = offsets.iter().max().copied().unwrap_or(0);
        assert!(most <= 144, "{most}: {offsets:?}");
        // Consecutive attempts of one build differ mostly, and the build
        // id counts.
        let changes = (1..=16_u32)
            .filter(|a| crash_code("b", *a, 6) != crash_code("b", a - 1, 6))
            .count();
        assert!(changes >= 14, "{changes}");
        let builds = (1..=16_u32)
            .filter(|a| crash_code("b", *a, 6) != crash_code("c", *a, 6))
            .count();
        assert!(builds >= 14, "{builds}");
        // The draw is pinned: a change to it changes every attempt's codes.
        let pinned = |build: &str, attempt: u32| {
            let codes = CrashCodes::of(build, attempt);
            [codes.file, codes.suite, codes.single]
        };
        assert_eq!(
            [
                pinned("b", 1),
                pinned("b", 2),
                pinned("build-guarded-ready", 1)
            ],
            [[1, 71, 94], [1, 18, 93], [1, 39, 37]]
        );
    }

    /// A guard that hands a crashed file back for `k` of the range's codes
    /// passes an attempt only when R6's code and R10's are both among the
    /// `111 - k` it covers (review run 3 of #466). The first guard covers
    /// the codes `15 + 3j`, 37 of them, a pattern FNV-1a without its
    /// finalizer kept: its offsets 27 and 84 are multiples of 3, so R10's
    /// code was covered whenever R6's was and the offset was one of those,
    /// and the guard passed with about `37/111 · p`, `p` the share of
    /// those two offsets, not `(37/111)² = 1/9`. Over the 8,000 attempts
    /// of [`DRAW_BUILDS`] 1/9 gives a mean of 889 with a standard
    /// deviation of 28; the test takes 777 to 1,001, four deviations
    /// either side. The second covers 100 codes, all but the top 11:
    /// `(100/111)²`, 6,493 of 8,000 with a deviation of 35, so 6,353 to
    /// 6,633.
    #[test]
    fn crash_draws_pass_a_patterned_guard_squared() {
        fn passes(covered: impl Fn(u8) -> bool) -> u32 {
            let mut n = 0_u32;
            for build in DRAW_BUILDS {
                for attempt in 0..2_000_u32 {
                    let codes = CrashCodes::of(build, attempt);
                    n += u32::from(covered(codes.suite) && covered(codes.single));
                }
            }
            n
        }
        let thirds = passes(|code| (code - 15) % 3 == 0);
        assert!((777..=1_001).contains(&thirds), "{thirds}");
        let low = passes(|code| code <= 114);
        assert!((6_353..=6_633).contains(&low), "{low}");
    }

    /// One file, two codes: the builder keeps one entry per (file, code)
    /// pair, so a second entry is a second death or a second sentence,
    /// and either is refused (ADR-105, D8). So is the crash file's code
    /// beside a code for another guard file, which shows a death that is
    /// not the plant's.
    #[test]
    fn two_codes_for_one_file_are_refused() {
        let (suites, guarded, all) = guarded_unit();
        for selection in CRASH_RUNS {
            let code = CODES.at(selection);
            for exits in [
                vec![(Crash, code), (Crash, 2)],
                vec![(Crash, 0), (Crash, code)],
                vec![(Crash, code), (Idle, code)],
            ] {
                let got = with(
                    all.clone(),
                    "unit",
                    p3(ArmCrash),
                    selection,
                    crash_run(selection, exits.clone()),
                );
                assert_eq!(
                    rule_of(judge(&suites, &guarded, &got, CODES)),
                    guard(GuardRule::Crash),
                    "{selection:?} {exits:?}"
                );
            }
        }
    }

    /// The runner's own failure of the crash file, which the report holds
    /// under no planted name, is R3's and R6's measured answer, not a
    /// failure that hides one: the crash runs take failed cases.
    #[test]
    fn crash_runs_take_the_files_own_failure() {
        let (suites, guarded, all) = guarded_unit();
        for (selection, cases) in [(File, vec![]), (Suite, suite_cases(None))] {
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                selection,
                PlantRun::Ran {
                    green: false,
                    suites: vec![s("unit")],
                    cases,
                    unplanted_failures: 2,
                    exits: vec![(Crash, CODES.at(selection))],
                },
            );
            assert_eq!(
                judge(&suites, &guarded, &got, CODES),
                Ok(()),
                "{selection:?}"
            );
        }
    }

    /// The crash runs R3, R6 and R10 by their selections.
    const CRASH_RUNS: [PlantSelection; 3] = [File, Suite, Single(Crash)];

    /// An armed crash run that left no report proves nothing (#397): the
    /// port's verdict gives a wall kill, an exit code that is neither 0
    /// nor the failure exit and a signal alike a run without cases that is
    /// not green (`boneli-replica-toml`'s verdict tests pin that), and an
    /// exit 0 or the failure exit with no report is `NoReport`. A replaced
    /// exit, or a parent that turns the dead worker's exit into another
    /// code, gives these and no case.
    #[test]
    fn crash_without_a_report_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for selection in CRASH_RUNS {
            for run in [red(&[], 0), PlantRun::NoReport] {
                let got = with(all.clone(), "unit", p3(ArmCrash), selection, run.clone());
                assert_eq!(
                    rule_of(judge(&suites, &guarded, &got, CODES)),
                    guard(GuardRule::Crash),
                    "{selection:?} {run:?}"
                );
            }
        }
    }

    /// The plant dies before jest runs its case, so under the guard the
    /// armed crash case is absent: reported in any outcome, passed too
    /// (the rerun of a guard short of (3a), here in a red run beside the
    /// file's own failure), it ran, and shows nothing of the crash (#397).
    #[test]
    fn crash_case_reported_failed_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for outcome in [Passed, Failed, Errored] {
            for selection in CRASH_RUNS {
                let run = match selection {
                    Suite => red(&suite_cases(Some(outcome)), 1),
                    _ => red(&[(Crash, outcome)], 1),
                };
                let got = with(all.clone(), "unit", p3(ArmCrash), selection, run);
                assert_eq!(
                    rule_of(judge(&suites, &guarded, &got, CODES)),
                    guard(GuardRule::Crash),
                    "{outcome:?} {selection:?}"
                );
            }
        }
    }

    /// A green crash run is no crash, whatever its cases.
    #[test]
    fn crash_file_absent_but_green_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for (selection, cases) in [(File, Vec::new()), (Suite, suite_cases(None))] {
            let run = PlantRun::Ran {
                green: true,
                suites: vec![s("unit")],
                cases,
                unplanted_failures: 1,
                exits: vec![(Crash, CODES.at(selection))],
            };
            let got = with(all.clone(), "unit", p3(ArmCrash), selection, run);
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(GuardRule::Crash),
                "{selection:?}"
            );
        }
    }

    /// R3's least evidence is the runner's own failure of the file, once:
    /// one unplanted failure is accepted, none is refused.
    #[test]
    fn one_file_failure_is_the_least_evidence() {
        let (suites, guarded, all) = guarded_unit();
        let one = with(
            all.clone(),
            "unit",
            p3(ArmCrash),
            File,
            crashed("unit", File, Vec::new(), 1),
        );
        assert_eq!(judge(&suites, &guarded, &one, CODES), Ok(()));
        let none = with(
            all,
            "unit",
            p3(ArmCrash),
            File,
            crashed("unit", File, Vec::new(), 0),
        );
        let got = judge(&suites, &guarded, &none, CODES).expect_err("no failure");
        assert_eq!(got.rule, JudgeRule::Guard(GuardRule::Crash));
        assert!(got.detail.contains("no failure"), "{got:?}");
    }

    /// R6 rests on the planted cases, not on a count: a repository case
    /// that failed for its own reason beside the crash is still accepted,
    /// and so is a run with no failure of no planted name.
    #[test]
    fn crash_suite_ignores_repository_failures() {
        let (suites, guarded, all) = guarded_unit();
        for unplanted in [0, 1, 3] {
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                Suite,
                crashed("unit", Suite, suite_cases(None), unplanted),
            );
            assert_eq!(judge(&suites, &guarded, &got, CODES), Ok(()), "{unplanted}");
        }
    }

    /// R6 needs the other files' cases beside the absent crash case, each
    /// once with its answer: a run the crash ended before them, or one
    /// that turned them into other outcomes, shows no crash of one file
    /// alone (#397). A doubled one is `Link`, read first.
    #[test]
    fn crash_suite_without_the_other_cases_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        let others = suite_cases(None);
        for (k, (case, wanted)) in others.iter().copied().enumerate() {
            let mut missing = others.clone();
            missing.remove(k);
            let mut changed = others.clone();
            changed[k].1 = if wanted == Skipped { Passed } else { Failed };
            for (what, cases) in [("missing", missing), ("changed", changed)] {
                let got = with(all.clone(), "unit", p3(ArmCrash), Suite, red(&cases, 1));
                let unsound = judge(&suites, &guarded, &got, CODES).expect_err(what);
                assert_eq!(
                    unsound.rule,
                    JudgeRule::Guard(GuardRule::Crash),
                    "{case:?} {what}"
                );
                assert!(unsound.detail.contains(case.name()), "{unsound:?}");
            }
            let mut doubled = others.clone();
            doubled.push((case, wanted));
            let got = with(all.clone(), "unit", p3(ArmCrash), Suite, red(&doubled, 1));
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(GuardRule::Link),
                "{case:?} doubled"
            );
        }
    }

    /// A filter that keeps the armed crash case from running reports it
    /// skipped: refused, since it shows nothing of the crash.
    #[test]
    fn skipped_crash_case_is_refused() {
        let (suites, guarded, all) = guarded_unit();
        for selection in [File, Suite] {
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                selection,
                ran(false, "unit", &[(Crash, Skipped)]),
            );
            assert_eq!(
                rule_of(judge(&suites, &guarded, &got, CODES)),
                guard(GuardRule::Crash),
                "{selection:?}"
            );
        }
    }

    #[test]
    fn absent_crash_case_is_accepted() {
        let (suites, guarded, all) = guarded_unit();
        for (selection, cases) in [(File, Vec::new()), (Suite, suite_cases(None))] {
            let got = with(
                all.clone(),
                "unit",
                p3(ArmCrash),
                selection,
                crashed("unit", selection, cases, 1),
            );
            assert_eq!(
                judge(&suites, &guarded, &got, CODES),
                Ok(()),
                "{selection:?}"
            );
        }
        // Twice, as a retry inside the run gives it: refused.
        let twice = with(
            all,
            "unit",
            p3(ArmCrash),
            File,
            ran(false, "unit", &[(Crash, Errored), (Crash, Passed)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &twice, CODES)),
            guard(GuardRule::Crash)
        );
    }

    /// A guard case twice in a suite run of R6 to R8 is `Link`, not J6's
    /// `Routing`; once is accepted.
    #[test]
    fn doubled_guard_case_is_link() {
        let (suites, guarded, all) = guarded_unit();
        for (arm, base) in [
            (ArmCrash, suite_cases(None)),
            (ArmRestart, suite_cases(Some(Passed))),
            (ArmLate, suite_cases(Some(Passed))),
        ] {
            for case in [Todo, Worker, Crawler] {
                let mut cases = base.clone();
                let outcome = if case == Todo { Skipped } else { Passed };
                cases.push((case, outcome));
                let got = with(
                    all.clone(),
                    "unit",
                    p3(arm),
                    Suite,
                    ran(false, "unit", &cases),
                );
                assert_eq!(
                    rule_of(judge(&suites, &guarded, &got, CODES)),
                    guard(GuardRule::Link),
                    "{arm:?} {case:?}"
                );
            }
        }
        // The armed crash case twice in R6 (its link ran too) is `Link`.
        let mut cases = GUARD_FILE.to_vec();
        cases.extend([(Crash, Errored), (Crash, Errored)]);
        let got = with(all, "unit", p3(ArmCrash), Suite, ran(false, "unit", &cases));
        assert_eq!(
            rule_of(judge(&suites, &guarded, &got, CODES)),
            guard(GuardRule::Link)
        );
    }

    /// A case the report names by a look-alike (a zero-width space, a
    /// trailing blank, another letter) is no planted case: the builder
    /// leaves it out, so R1 lacks the todo and is refused.
    #[test]
    fn lookalike_guard_case_name_is_absent() {
        let (suites, guarded, all) = guarded_unit();
        let got = with(
            all,
            "unit",
            p3(GuardArm::None),
            Suite,
            ran(
                true,
                "unit",
                &[(Worker, Passed), (Crawler, Passed), (Crash, Passed)],
            ),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &got, CODES)),
            guard(GuardRule::Todo)
        );
    }

    /// A guard case reported under another suite is J6 first.
    #[test]
    fn guard_case_in_another_suite_is_routing() {
        let (suites, guarded, all) = guarded_unit();
        let got = with(
            all,
            "unit",
            p3(ArmLate),
            Suite,
            ran(false, "api", &suite_cases(Some(Passed))),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &got, CODES)),
            Some((JudgeRule::Routing, Some(s("unit"))))
        );
    }

    /// A configuration that hides the `boneli-plant-` files reports none of
    /// the guard cases: R1 is refused for its todo.
    #[test]
    fn ignored_guard_files_are_refused() {
        let (suites, guarded, all) = guarded_unit();
        let got = with(
            all,
            "unit",
            p3(GuardArm::None),
            Suite,
            ran(true, "unit", &[]),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &got, CODES)),
            guard(GuardRule::Todo)
        );
    }

    /// J3 to J5 come before J11, J6 over P3 before J3.
    #[test]
    fn guard_rules_come_after_the_plant_rules() {
        let (suites, guarded, all) = guarded_unit();
        let j11 = with(all, "unit", p3(ArmLate), File, ran(true, "unit", &[]));
        let j5 = with(
            j11.clone(),
            "api",
            PassFail,
            Single(Pass),
            PlantRun::NoReport,
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &j5, CODES)),
            Some((JudgeRule::SingleSurfaces, Some(s("api"))))
        );
        let j6 = with(
            j5,
            "unit",
            p3(ArmIdle),
            File,
            ran(false, "unit", &[(Pass, Passed), (Pass, Passed)]),
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &j6, CODES)),
            Some((JudgeRule::Routing, Some(s("unit"))))
        );
        assert_eq!(
            rule_of(judge(&suites, &guarded, &j11, CODES)),
            guard(GuardRule::Late)
        );
    }

    // ------------------------------------------------ The probe (ADR-080)

    const LINT_FAILURE: i32 = 1;
    const TYPE_FAILURE: i32 = 2;

    fn decl(check: CodeCheck, after_setup: bool) -> DeclaredCheck {
        DeclaredCheck { check, after_setup }
    }

    fn failure_exit(check: CodeCheck) -> i32 {
        match check {
            CodeCheck::Lint => LINT_FAILURE,
            CodeCheck::Typecheck => TYPE_FAILURE,
        }
    }

    /// A run that exited `code`, read as the adapter reads it.
    fn exited(check: CodeCheck, pod: ProbePod, code: i32) -> ProbeObservation {
        let status = ExitStatus::Code(code);
        ProbeObservation {
            check,
            pod,
            run: ProbeRun::Ran {
                status,
                outcome: CodeCheckOutcome::of(status, failure_exit(check)),
                tail: s("tail"),
            },
        }
    }

    fn refused(check: CodeCheck, pod: ProbePod) -> ProbeObservation {
        ProbeObservation {
            check,
            pod,
            run: ProbeRun::Refused {
                detail: s("setup failed"),
            },
        }
    }

    /// Honest checks: each finds its own plant and nothing else.
    fn honest() -> Vec<ProbeObservation> {
        vec![
            exited(CodeCheck::Lint, ProbePod::L, LINT_FAILURE),
            exited(CodeCheck::Typecheck, ProbePod::L, 0),
            exited(CodeCheck::Lint, ProbePod::T, 0),
            exited(CodeCheck::Typecheck, ProbePod::T, TYPE_FAILURE),
        ]
    }

    fn both(after_setup: bool) -> Vec<DeclaredCheck> {
        vec![
            decl(CodeCheck::Lint, after_setup),
            decl(CodeCheck::Typecheck, after_setup),
        ]
    }

    fn places() -> Vec<String> {
        vec![s("src/a.ts"), s("src/b.ts")]
    }

    fn rules(verdicts: &[(CodeCheck, CheckVerdict)]) -> Vec<(CodeCheck, Option<ProbeRule>)> {
        verdicts
            .iter()
            .map(|(check, verdict)| match verdict {
                CheckVerdict::Kept => (*check, None),
                CheckVerdict::NotConfigured { rule, detail } => {
                    assert!(!detail.is_empty(), "{check}: blank detail");
                    (*check, Some(*rule))
                }
            })
            .collect()
    }

    fn judged(
        declared: &[DeclaredCheck],
        obs: &[ProbeObservation],
    ) -> Vec<(CodeCheck, Option<ProbeRule>)> {
        rules(&judge_checks(declared, &places(), &[], &[], obs))
    }

    #[test]
    fn probe_honest_check_is_kept() {
        assert_eq!(
            judged(&both(false), &honest()),
            vec![(CodeCheck::Lint, None), (CodeCheck::Typecheck, None)]
        );
        assert_eq!(
            judged(&both(true), &honest()),
            vec![(CodeCheck::Lint, None), (CodeCheck::Typecheck, None)]
        );
    }

    #[test]
    fn probe_true_check_is_refused_by_j9() {
        // `/bin/true` exits 0 everywhere: it never reports its plant.
        let mut obs = honest();
        obs[3] = exited(CodeCheck::Typecheck, ProbePod::T, 0);
        assert_eq!(
            judged(&both(false), &obs),
            vec![
                (CodeCheck::Lint, None),
                (CodeCheck::Typecheck, Some(ProbeRule::FindsItsPlant))
            ]
        );
    }

    #[test]
    fn probe_always_failing_check_is_refused_by_j10() {
        // A check that exits its failure code on any input reports both
        // plants; a lint that also type-checks is the same case.
        let mut obs = honest();
        obs[2] = exited(CodeCheck::Lint, ProbePod::T, LINT_FAILURE);
        assert_eq!(
            judged(&both(false), &obs),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::CleanWithoutIt)),
                (CodeCheck::Typecheck, None)
            ]
        );
    }

    #[test]
    fn lint_reporting_type_plant_is_j10() {
        let mut obs = honest();
        obs[2] = exited(CodeCheck::Lint, ProbePod::T, LINT_FAILURE);
        let verdicts = judge_checks(&both(false), &places(), &[], &[], &obs);
        let CheckVerdict::NotConfigured { rule, detail } = &verdicts[0].1 else {
            panic!("kept: {verdicts:?}");
        };
        assert_eq!(*rule, ProbeRule::CleanWithoutIt);
        assert!(detail.contains("pod T"), "{detail}");
    }

    #[test]
    fn probe_broken_run_is_refused() {
        // A signal, a timeout or another code is `Broken` in either pod.
        for status in [
            ExitStatus::Signal(9),
            ExitStatus::TimedOut,
            ExitStatus::Code(3),
        ] {
            let mut obs = honest();
            obs[0] = ProbeObservation {
                check: CodeCheck::Lint,
                pod: ProbePod::L,
                run: ProbeRun::Ran {
                    status,
                    outcome: CodeCheckOutcome::Broken,
                    tail: s(""),
                },
            };
            assert_eq!(
                judged(&both(false), &obs)[0],
                (CodeCheck::Lint, Some(ProbeRule::FindsItsPlant)),
                "{status:?}"
            );
            let mut obs = honest();
            obs[2] = ProbeObservation {
                check: CodeCheck::Lint,
                pod: ProbePod::T,
                run: ProbeRun::Ran {
                    status,
                    outcome: CodeCheckOutcome::Broken,
                    tail: s(""),
                },
            };
            assert_eq!(
                judged(&both(false), &obs)[0],
                (CodeCheck::Lint, Some(ProbeRule::CleanWithoutIt)),
                "{status:?}"
            );
        }
    }

    #[test]
    fn probe_exit_contradicting_outcome_is_broken() {
        // The exit is the failure exit, the adapter says `Clean`: J9.
        let mut obs = honest();
        obs[0] = ProbeObservation {
            check: CodeCheck::Lint,
            pod: ProbePod::L,
            run: ProbeRun::Ran {
                status: ExitStatus::Code(LINT_FAILURE),
                outcome: CodeCheckOutcome::Clean,
                tail: s(""),
            },
        };
        assert_eq!(
            judged(&both(false), &obs)[0],
            (CodeCheck::Lint, Some(ProbeRule::FindsItsPlant))
        );
        // Exit 0 given as `Findings` in its own pod: J9; a non-zero exit
        // given as `Clean` in the other pod: J10.
        let mut obs = honest();
        obs[3] = ProbeObservation {
            check: CodeCheck::Typecheck,
            pod: ProbePod::T,
            run: ProbeRun::Ran {
                status: ExitStatus::Code(0),
                outcome: CodeCheckOutcome::Findings,
                tail: s(""),
            },
        };
        obs[1] = ProbeObservation {
            check: CodeCheck::Typecheck,
            pod: ProbePod::L,
            run: ProbeRun::Ran {
                status: ExitStatus::Code(TYPE_FAILURE),
                outcome: CodeCheckOutcome::Clean,
                tail: s(""),
            },
        };
        assert_eq!(
            judged(&both(false), &obs)[1],
            (CodeCheck::Typecheck, Some(ProbeRule::FindsItsPlant))
        );
        obs[3] = exited(CodeCheck::Typecheck, ProbePod::T, TYPE_FAILURE);
        assert_eq!(
            judged(&both(false), &obs)[1],
            (CodeCheck::Typecheck, Some(ProbeRule::CleanWithoutIt))
        );
        // `checked` itself: every pair.
        use CodeCheckOutcome::{Broken, Clean, Findings};
        for (outcome, status, want) in [
            (Clean, ExitStatus::Code(0), Clean),
            (Clean, ExitStatus::Code(1), Broken),
            (Findings, ExitStatus::Code(1), Findings),
            (Findings, ExitStatus::Code(-1), Findings),
            (Findings, ExitStatus::Code(0), Broken),
            (Findings, ExitStatus::Signal(1), Broken),
            (Clean, ExitStatus::TimedOut, Broken),
            (Broken, ExitStatus::Code(0), Broken),
        ] {
            assert_eq!(outcome.checked(status), want, "{outcome:?} {status:?}");
        }
    }

    #[test]
    fn no_place_refuses_every_check() {
        let verdicts = judge_checks(&both(false), &[], &[], &[], &[]);
        assert_eq!(
            rules(&verdicts),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
        // Even runs that look honest show nothing without a place.
        assert_eq!(
            rules(&judge_checks(&both(false), &[], &[], &[], &honest())),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
    }

    #[test]
    fn one_place_is_enough() {
        let one = vec![s("src/a.ts")];
        assert_eq!(
            rules(&judge_checks(&both(true), &one, &[], &[], &honest())),
            vec![(CodeCheck::Lint, None), (CodeCheck::Typecheck, None)]
        );
    }

    #[test]
    fn probe_pod_error_refuses_that_pods_checks() {
        // Pod T's call failed: every declared check holds a refused run
        // there, so every one is J8, never a partial verdict.
        let obs = vec![
            exited(CodeCheck::Lint, ProbePod::L, LINT_FAILURE),
            exited(CodeCheck::Typecheck, ProbePod::L, 0),
            refused(CodeCheck::Lint, ProbePod::T),
            refused(CodeCheck::Typecheck, ProbePod::T),
        ];
        assert_eq!(
            judged(&both(false), &obs),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
    }

    #[test]
    fn probe_setup_failing_on_planted_tree_refuses() {
        // An after-setup check whose setup fails on the planted tree: the
        // pod is refused, so J8.
        let obs = vec![
            refused(CodeCheck::Lint, ProbePod::L),
            refused(CodeCheck::Typecheck, ProbePod::L),
            exited(CodeCheck::Lint, ProbePod::T, 0),
            exited(CodeCheck::Typecheck, ProbePod::T, TYPE_FAILURE),
        ];
        assert_eq!(
            judged(&both(true), &obs),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
    }

    #[test]
    fn missing_or_doubled_run_is_j8() {
        let mut missing = honest();
        missing.remove(1);
        assert_eq!(
            judged(&both(false), &missing),
            vec![
                (CodeCheck::Lint, None),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
        let mut doubled = honest();
        doubled.push(exited(CodeCheck::Lint, ProbePod::T, 0));
        assert_eq!(
            judged(&both(false), &doubled),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, None)
            ]
        );
    }

    #[test]
    fn undeclared_or_doubly_declared_check_refuses_every_check() {
        // Only the lint is declared, and a typecheck run shows up.
        assert_eq!(
            judged(&[decl(CodeCheck::Lint, false)], &honest()),
            vec![(CodeCheck::Lint, Some(ProbeRule::Probed))]
        );
        let twice = vec![decl(CodeCheck::Lint, false), decl(CodeCheck::Lint, false)];
        assert_eq!(
            judged(&twice, &honest()[..1]),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Lint, Some(ProbeRule::Probed))
            ]
        );
    }

    #[test]
    fn nothing_declared_gives_no_verdict() {
        assert!(judge_checks(&[], &places(), &[], &[], &[]).is_empty());
        assert!(judge_checks(&[], &[], &[], &[], &[]).is_empty());
    }

    /// STOP 2: pod L skipped every place while pod T skipped none, so the
    /// lint's run in L saw no plant (ADR-080, D3 and J8).
    #[test]
    fn after_setup_unequal_skips_are_j8() {
        let all = places();
        let verdicts = judge_checks(&both(true), &all, &all, &[], &honest());
        assert_eq!(
            rules(&verdicts),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
        // One place apart is enough to refuse.
        let verdicts = judge_checks(&both(true), &all, &all[..1], &all[1..], &honest());
        assert_ne!(verdicts[0].1, CheckVerdict::Kept);
        // A check before setup is not affected: it never sees setup's
        // changes, so the skips say nothing about its runs.
        let verdicts = judge_checks(&both(false), &all, &all, &[], &honest());
        assert_eq!(
            rules(&verdicts),
            vec![(CodeCheck::Lint, None), (CodeCheck::Typecheck, None)]
        );
    }

    /// STOP 2: both pods skipped every place, so no plant was written.
    #[test]
    fn after_setup_every_place_skipped_is_j8() {
        let all = places();
        let verdicts = judge_checks(&both(true), &all, &all, &all, &honest());
        assert_eq!(
            rules(&verdicts),
            vec![
                (CodeCheck::Lint, Some(ProbeRule::Probed)),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
        // Equal skips with one place left are fine.
        let verdicts = judge_checks(&both(true), &all, &all[..1], &all[..1], &honest());
        assert_eq!(
            rules(&verdicts),
            vec![(CodeCheck::Lint, None), (CodeCheck::Typecheck, None)]
        );
        // Mixed: the before-setup lint is kept, the after-setup typecheck
        // refused.
        let mixed = vec![
            decl(CodeCheck::Lint, false),
            decl(CodeCheck::Typecheck, true),
        ];
        assert_eq!(
            rules(&judge_checks(&mixed, &all, &all, &all, &honest())),
            vec![
                (CodeCheck::Lint, None),
                (CodeCheck::Typecheck, Some(ProbeRule::Probed))
            ]
        );
    }

    #[test]
    fn code_check_outcome_of_reads_the_exit() {
        use CodeCheckOutcome::{Broken, Clean, Findings};
        for (status, want) in [
            (ExitStatus::Code(0), Clean),
            (ExitStatus::Code(2), Findings),
            (ExitStatus::Code(1), Broken),
            (ExitStatus::Signal(2), Broken),
            (ExitStatus::TimedOut, Broken),
        ] {
            assert_eq!(CodeCheckOutcome::of(status, 2), want, "{status:?}");
        }
        assert_eq!(ProbePod::own(CodeCheck::Lint), ProbePod::L);
        assert_eq!(ProbePod::own(CodeCheck::Typecheck), ProbePod::T);
        assert_eq!(ProbePod::L.other(), ProbePod::T);
        assert_eq!(ProbePod::T.other(), ProbePod::L);
    }

    /// J3's detail and J5's on the plant file name what the report gave a
    /// P1 case that must fail (#303, comment of 2026-12-15): passed,
    /// skipped or missing, each in its own words, so a caller tells a
    /// snapshot that `-u` or a run without `CI` passed from one the
    /// command skipped or left out of the report.
    #[test]
    fn a_case_not_failed_is_named_by_its_outcome() {
        let (suites, all) = two();
        for case in P1_FAILING {
            let name = case.name();
            let left_out: Vec<_> = P1_SOUND
                .iter()
                .copied()
                .filter(|(c, _)| *c != case)
                .collect();
            for (cases, why) in [
                (
                    p1_with(case, Passed),
                    format!("{name:?} is reported passed, not failed"),
                ),
                (
                    p1_with(case, PlantedOutcome::Skipped),
                    format!("{name:?} is reported skipped, not failed"),
                ),
                (left_out, format!("{name:?} is missing from the report")),
            ] {
                let baseline = with(
                    all.clone(),
                    "api",
                    PassFail,
                    Suite,
                    ran(false, "api", &cases),
                );
                assert_eq!(
                    judge(&suites, &[], &baseline, CODES),
                    Err(Unsound {
                        rule: JudgeRule::BaselineSurfaces,
                        suite: Some(s("api")),
                        detail: format!("the P1 baseline: {why}"),
                    })
                );
                let file = with(
                    all.clone(),
                    "api",
                    PassFail,
                    File,
                    ran(false, "api", &cases),
                );
                assert_eq!(
                    judge(&suites, &[], &file, CODES),
                    Err(Unsound {
                        rule: JudgeRule::SingleSurfaces,
                        suite: Some(s("api")),
                        detail: format!("the P1 plant file: {why}"),
                    })
                );
            }
        }
        // A case the report holds twice is J6's (`routing`), read first;
        // `shows_all` alone names the count.
        let twice = ran(
            false,
            "api",
            &[
                (Pass, Passed),
                (Fail, Failed),
                (Fail, Failed),
                (Flaky, Failed),
                (Snapshot, Failed),
            ],
        );
        assert_eq!(
            shows_all(&twice),
            Err(format!("{:?} is reported 2 times", Fail.name()))
        );
        assert_eq!(shows_all(&ran(false, "api", &P1_SOUND)), Ok(()));
    }
}

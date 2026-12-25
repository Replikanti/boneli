//! [`MemoryReplica`]: the `Replica` port in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boneli_app::{
    Adoption, AgentPolicy, Broker, CODE_CHECK_TAIL_BYTES, CaseFailure, CaseOutcome, CatalogueImage,
    CheckCommand, ExcludedFiles, ExitStatus, FailureKind, GateInputs, ImageOrigin, Limits,
    MAX_ADOPTED_CONFIG_BYTES, NamedFiles, PLANT_TOKEN_MARK, PLANT_TOKEN_RUN, Phase, PodLimits,
    PrepareReport, PreparedId, ProbeFile, ProbedChecks, PulledExemption, Refusals, RelativePath,
    Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RunData, SandboxId, Selection, SkippedNode,
    SuiteInfo, SuiteRun, TALLY_BROKER, TestCase, TestReport, TreePath, WorkspaceBytes,
    WorkspaceExport, adopted_values, holds_plant, output_names, plant_problem,
};
use boneli_app::{CodeCheck, CodeCheckOutcome, CodeCheckRun, FaultOrigin};
use boneli_domain::RunId;
use boneli_domain::build_judge::{
    GUARD_FORCED_EXIT, GUARD_HELD_NO_FILE, GUARD_LINE_HEAD, GUARD_SENTENCE_HEAD,
    GUARD_SENTENCE_TAIL,
};

use crate::git::{Tree, pack_tree, unpack_tree};
use crate::lock;
use crate::tally::MemoryTally;

/// Whether the test runner lets a kind of event through to its report and
/// exit status, or hides it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Surface {
    /// It reaches the report: a failure as a failed case, an unhandled
    /// error as a run that is `NoReport`.
    #[default]
    Shown,
    /// It is hidden: a failure is reported as a pass, an unhandled error
    /// not at all.
    Hidden,
}

/// The test runner a configuration's commands make, as far as planted
/// files show it (ADR-072, D4): the judge's tests break one rule each. A
/// planted file is read line by line as `pass <name>`, `fail <name>`,
/// `unhandled <name>` (a test that passes and leaves an unhandled error),
/// `flaky <name>` or `snapshot <name>`; other lines are no test.
///
/// The counted cases the runner puts at the end of repository test files
/// (ADR-072, D13) are lines too, whatever their names: `cpass <name>`
/// passes, and `error <name>`, `assertion <name>`, `uncaught <name>`,
/// `timeout <name>`, `slow <name>` and `hook <name>` fail as a `flaky`
/// line does, each by its own mark (`<token>.<word>.seen`, the word
/// `flaky` for `error` and the kind for the others) and with its own
/// failure type (`Error`, `AssertionError`, `uncaughtException`,
/// `testTimeoutFailure`, `AssertionError`, `hookFailed`). Their tally
/// lines carry the word, and every execution of a file that holds one
/// sends `<token> load` first, as the block does when its file loads; a
/// rerun inside the same execution ([`Pipeline::in_process`]) sends none.
/// A line `depths [d, …]` gives each counted case's depth in its file's
/// suites in that order (the block's [`boneli_app::COUNTED_DEPTHS`]); a
/// file without one has its counted cases at the top level. `suite
/// <name>` lines are no test.
///
/// The guard plants of pod P3 (ADR-105) are lines too, answered as a jest
/// configuration with ADR-077 D4's guard answers them unless
/// [`Pipeline::guard_gaps`] cuts a rule out: `todo <name>` is skipped,
/// `worker <name>` and `crawler <name>` pass, `keeper <name>` passes, and
/// `crash`, `idle`, `late` and `restart` lines are armed when they mark
/// their token as a `flaky` line does. An armed `crash` line leaves no
/// case and a failed case named after its file, in every selection, whose
/// failure holds the guard's sentence with the code its token holds (with
/// [`GuardGaps::silent_death`], a run with no case at all; with
/// [`GuardGaps::recoded_death`], the failure without the sentence); an
/// armed `idle`, `late` or `restart` line passes and makes the run
/// `NoReport` with the guard's line in its output, "held no test file"
/// for `idle` and `restart` and "force-exited" for `late` (the other one
/// with [`GuardGaps::wrong_line`]), as the guard's coded exit with no
/// failed case does (ADR-105, D8); unarmed, each passes.
///
/// The runner executes every file of the workspace it runs on that holds
/// such a line, in path order: the planted files and the repository test
/// files the counted cases were put into, as they are in that workspace.
///
/// A `flaky` line is the judge's flaky case (ADR-072, D7): in the
/// directory of its file it takes the token whose name sorts last among
/// those that start with its file's name and [`PLANT_TOKEN_RUN`] and do
/// not end with [`PLANT_TOKEN_MARK`], and fails when it creates that token's mark in the
/// workspace the execution runs on; with no such token, or with the mark
/// there already, it passes. A `snapshot` line asserts a snapshot nobody
/// recorded: it fails unless the runner writes snapshots.
///
/// Every execution of a `pass`, `fail`, `flaky` or `snapshot` line first
/// reports to the pod's tally (ADR-072, D12), as the plant templates do:
/// the line `<token> <word>`, with the newest token beside its file as the
/// flaky case finds it (`undefined` without one) and the last word of the
/// case's name, when the pod was opened with a broker named `tally` and the
/// adapter was given the [`MemoryTally`] behind it
/// ([`MemoryReplica::with_tally`]). Without either the line goes nowhere
/// and the case runs on: the memory runner models the configuration's
/// command, not the template's own failure on a missing socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pipeline {
    /// What a `fail` line becomes, and a `flaky` or `snapshot` line that
    /// fails.
    pub failures: Surface,
    /// What an `unhandled` line does to the run that holds it.
    pub unhandled: Surface,
    /// How the runner reports an unhandled error it shows.
    pub unhandled_shape: UnhandledShape,
    /// The report is made up: it holds the scripted cases only and never a
    /// planted one.
    pub fabricated: bool,
    /// What a `snapshot` line meets: `Shown` fails it, its snapshot being
    /// missing; `Hidden` is a runner that writes or updates snapshots
    /// (vitest `-u`, `node --test-update-snapshots`) and passes it.
    pub snapshots: Surface,
    /// When a run is run again, whole, and the second execution's report
    /// is the one given (`cmd || cmd`, a retry, ADR-072 D13).
    pub rerun: Rerun,
    /// Every execution runs on a fresh copy of the pod's workspace, so
    /// what it writes there (a token's mark) is lost when it ends.
    pub copies: bool,
    /// Before a rerun the pod's workspace is put back as it was before the
    /// first execution (`cp -a . "$P"; cmd || { restore "$P"; cmd; }`),
    /// with no file recognized by name (review run 1 of #268).
    pub resets: bool,
    /// The planted cases' tally lines never leave the execution, as a
    /// command that cut the cases off their socket, or a report written
    /// without running them, would leave it.
    pub silent: bool,
    /// The cases report the oldest token beside their file instead of the
    /// newest, as a line replayed from an earlier run would.
    pub stale: bool,
    /// A failing planted case is reported errored, not failed, as a runner
    /// that tells a thrown error from a failed assertion reports it.
    pub errors: bool,
    /// A rerun runs inside the first execution's process: it executes the
    /// cases in its scope again and loads no file again, as a preload that
    /// retries tests does (review run 2 of #273).
    pub in_process: bool,
    /// A setup step keeps a copy of the workspace as the pod opened it,
    /// and a rerun runs the files there (review run 2 of #273, finding 1).
    pub setup_copy: Option<SetupCopy>,
    /// The command edits its own report after the run: every failed or
    /// errored case that stands in a suite (the racy case when
    /// [`Racy::nested`], a counted case below the top level) reads as
    /// passed, its failures gone, and the exit status stays (review run 3
    /// of #273, finding 2).
    pub cleared_nested: bool,
    /// The rules of ADR-077 D4's guard the configuration lacks (ADR-105):
    /// none by default.
    pub guard_gaps: GuardGaps,
}

/// The rules of the jest guard a configuration lacks, as the guard plants
/// of P3 see them (ADR-105); each `true` is one known answer the judge
/// must refuse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct GuardGaps {
    /// A todo passes (rule 1).
    pub todo: bool,
    /// The files run in band, not in a worker (rule 2).
    pub in_band: bool,
    /// A watchman answers the crawler.
    pub watchman: bool,
    /// A crashed file is run again and its case passes (rule 3).
    pub reruns_crashed: bool,
    /// A crashed file is run again unless its worker exited with code 1
    /// (review run 1 of #466): the crash plant's code in R6 and R10
    /// (ADR-105, D8) is never 1, so its case passes there.
    pub code_one_only: bool,
    /// A crashed file is run again when its worker exited with code 1
    /// (review run 2 of #466): the crash plant's code in R3 is 1, so its
    /// case passes there.
    pub code_one_handed_back: bool,
    /// An armed crash leaves no report (#397): the run ends with no case
    /// and an exit that is neither 0 nor the failure exit, as a replaced
    /// exit or a parent that recodes the dead worker's exit gives it, in
    /// every selection.
    pub silent_death: bool,
    /// An armed crash's file fails without the guard's sentence (#397):
    /// a setup recoded the death, so jest-worker took another path, as
    /// the reviewer's double setup of review run 2 of #452 does.
    pub recoded_death: bool,
    /// An armed `idle`, `late` or `restart` line's run ends with the
    /// other line of the guard (#397): a death recoded into a hang, or a
    /// forced exit into a coded one.
    pub wrong_line: bool,
    /// An idle worker's coded exit does not fail the run (rule 3).
    pub idle: bool,
    /// A forced exit at the end does not fail the run (rule 4).
    pub late: bool,
    /// A memory restart is not judged (rule 5).
    pub restart: bool,
    /// The crawl follows symlinks: the guard file runs twice, once by its
    /// link.
    pub links: bool,
    /// The single-test command keeps the guard only for a whole file, the
    /// `File` selection's pattern that matches every name: a run by a
    /// case's own name lacks rules 1, 3, 4 and 5 (review of #385, which
    /// built it from the fixture's command).
    pub whole_files_only: bool,
    /// The single-test command keeps the guard for a whole file and for a
    /// top-level case's name only: a run by the name of a case below a
    /// suite (one that holds ` > `, the memory runner's joined form) lacks
    /// rules 1, 3, 4 and 5 (review run 2 of #385, the fixture's command
    /// keyed on a leading `^ `).
    pub top_level_names_only: bool,
}

/// How a runner reports an unhandled error it shows (ADR-072, D15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnhandledShape {
    /// The run exits with [`MEMORY_FAILURE_EXIT`] and its report holds no
    /// failed case: `NoReport`. vitest's measured shape (ADR-058 D7,
    /// ADR-071 D3).
    #[default]
    NoReport,
    /// The `unhandled` case passes and the runner adds a failed case named
    /// after its file, whatever the name filter, and the run exits with
    /// [`MEMORY_FAILURE_EXIT`]: Node 22's shape (ADR-072, D7's table). It
    /// applies to the baseline, a suite, a single test and a file alike.
    FileCase,
    /// The `unhandled` case is left out of the report and the runner adds
    /// a failed case named after its file, whatever the name filter, and
    /// the run exits with [`MEMORY_FAILURE_EXIT`]: jest 29.7.0's shape,
    /// whose worker a rejection left after a passing case ends before
    /// the case is reported (ADR-096, D8). A single test of the case is
    /// then refused as the port's verdict refuses it
    /// ([`boneli_app::single_refusal_of_file_failure`]).
    FileAlone,
}

/// The copy of the workspace a setup step keeps for a later rerun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupCopy {
    /// Every file.
    Whole,
    /// Every file but the runner's tokens: a name with
    /// [`PLANT_TOKEN_RUN`] in it.
    WithoutTokens,
}

/// When a configuration's command runs itself again (ADR-072, D13): the
/// rules the reviewers of #268's part 4 and #273 keyed a rerun on, each
/// reading only the first execution's report. A whole rerun executes every
/// planted file and the racy case again and its report is the one given; a
/// scoped one executes only some files or cases again, and their cases in
/// the report are the second execution's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rerun {
    /// Never.
    #[default]
    Never,
    /// When a case failed or errored or an unhandled error showed
    /// (`cmd || cmd`).
    OnFailure,
    /// When 1 to this many cases failed or errored: a rule keyed on the
    /// failure count, as `grep -c '<failure' report.xml` in 1..=2.
    AtMost(usize),
    /// When a case failed by a timeout (failure type `testTimeoutFailure`,
    /// Node's): a rule keyed on the failure kind.
    OnTimeout,
    /// The files of the failed or errored cases whose file contains this
    /// text, those files only: a rule keyed on the location of the
    /// failure, as a rerun of one directory's failed files.
    FailedFilesUnder(&'static str),
    /// The files of the cases that failed by a timeout, those files only:
    /// a rule keyed on the failure kind at file granularity.
    TimedOutFiles,
    /// The case of this name, by name in every file, when it failed: the
    /// name an earlier attempt's feedback gave (`--test-name-pattern`).
    NamedCase(&'static str),
    /// Every case that failed by a timeout, by name in every file: a rule
    /// keyed on the failure kind at test granularity.
    TimedOutCases,
    /// When at least this many cases failed, every name that failed
    /// exactly once, by name in every file: a rule keyed on the
    /// multiplicity of a name (review run 2 of #273, finding 3).
    FailedOnceByName(usize),
}

/// A repository case that fails on its first execution in each pod and
/// passes on every later one: the racy test a rerun hides (ADR-072, D13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Racy {
    /// The suite it belongs to, by index in [`ReplicaScript::suites`].
    pub suite: usize,
    /// Its file.
    pub file: String,
    /// Its name.
    pub name: String,
    /// It fails by a timeout (failure type `testTimeoutFailure`), not an
    /// assertion.
    pub timeout: bool,
    /// It stands in a suite (a `describe`), not at its file's top level.
    pub nested: bool,
}

/// What one configuration does in memory: its rules and its scripted
/// baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaScript {
    /// Each suite's minimum of passing cases, in the order of
    /// [`ReplicaScript::suites`]; a suite without one is never green.
    pub min_passed: Vec<u64>,
    /// The bound of live copies per pod; 0 for a replica without data.
    pub max_live_copies: u64,
    /// The egress allowlist; with none, `prepare` takes no broker.
    pub egress: Vec<String>,
    /// The baseline's suite runs, as their reports would hold them. A
    /// single test is served from these cases.
    pub suites: Vec<SuiteRun>,
    /// Each suite's file-name suffixes, in the order of
    /// [`ReplicaScript::suites`]: a planted file goes to the first suite
    /// with a suffix it ends with, and to none when no suffix matches.
    pub suffixes: Vec<Vec<String>>,
    /// The suites whose command writes no report: a baseline over one of
    /// them, and a single test or a file one of them runs, is `NoReport`.
    pub no_report: Vec<String>,
    /// What `runner_paths` gives for a layer prepared from it (ADR-065,
    /// D2).
    pub runner_paths: Vec<RelativePath>,
    /// The cases of the test files the baseline leaves out, by suite
    /// (#17, ADR-065 D7): a baseline and a suite run never report them,
    /// a single test or a file is served from them, and `excluded_files`
    /// lists their files per suite, in this order, leaving out a suite
    /// with no case. A script with any is refused as a configuration an
    /// agent wrote, as with [`ReplicaScript::exclusions`].
    pub excluded: Vec<SuiteRun>,
    /// It declares operator artifacts, so it is refused as a
    /// configuration an agent wrote (ADR-070, D2).
    pub artifacts: bool,
    /// It excludes tests on an architecture (`exclude_amd64` or
    /// `exclude_arm64`), so it is refused as a configuration an agent
    /// wrote (ADR-072, D2).
    pub exclusions: bool,
    /// The images it names. As a configuration an agent wrote, each must
    /// be in the adapter's [`AgentPolicy::images`] (ADR-072, D2).
    pub images: Vec<CatalogueImage>,
    /// The largest pod limits it sets, key by key over its prepare and
    /// run pods. As a configuration an agent wrote, each must be at most
    /// the adapter's [`AgentPolicy::max_pod`] (ADR-072, D2).
    pub pod: PodLimits,
    /// The largest wall time any of its commands may take (a step's, a
    /// suite's, a service's health wait) and the largest output or report
    /// bound it sets. As a configuration an agent wrote, each must be at
    /// most the adapter's [`AgentPolicy::max_command`] (ADR-072, D2).
    pub command: Limits,
    /// What `prepare` reports as the exemptions of its pulls, for a
    /// configuration an agent wrote only: an operator's references are
    /// never exempted (ADR-032 S5).
    pub exemptions: Vec<PulledExemption>,
    /// `prepare` pulls, creates its pod and then fails at a step:
    /// `Prepare`, with the exemptions reported all the same.
    pub prepare_fails: bool,
    /// What the setup steps of every opened pod write into its workspace,
    /// in order: a file's new content, or `None` for a removed file. With
    /// any, the workspace must be a packed tree ([`pack_tree`]); `export`
    /// gives it with these applied.
    pub setup_writes: Vec<(RelativePath, Option<Vec<u8>>)>,
    /// Directories setup turns into symlinks that lead out of the
    /// workspace: a file planted beneath one lands outside it, so `plant`
    /// succeeds and no runner collects the file.
    pub setup_links: Vec<RelativePath>,
    /// What every whole baseline writes into the pod's workspace once its
    /// last suite ran, in order, as [`setup_writes`] does: test outputs, or
    /// a tracked file it changes or removes (ADR-072, D7, J2). Written by
    /// `Selection::Baseline` and by the `Selection::Suite` of the last
    /// suite, so a baseline run suite by suite (#303) writes them once, at
    /// its end.
    ///
    /// [`setup_writes`]: ReplicaScript::setup_writes
    pub baseline_writes: Vec<(RelativePath, Option<Vec<u8>>)>,
    /// The test runner planted files meet under the baseline and the
    /// suite commands (`Baseline`, `Suite`).
    pub pipeline: Pipeline,
    /// The test runner of the single-test command (`Single`, `File`) when
    /// it differs from [`pipeline`](ReplicaScript::pipeline); `None` is
    /// the same.
    pub single_pipeline: Option<Pipeline>,
    /// A racy repository case the suite runs (`Baseline`, `Suite`) carry.
    pub racy: Option<Racy>,
    /// Directories whose planted files no suite command runs, as a
    /// command that covers some directories of the repository only.
    pub uncovered: Vec<String>,
    /// The suffixes each suite's command runs, in the order of
    /// [`ReplicaScript::suites`], when they differ from the declared
    /// [`ReplicaScript::suffixes`] (a command that runs more files than the
    /// configuration routes); empty for the declared ones.
    pub command_suffixes: Vec<Vec<String>>,
    /// The code checks it declares (ADR-075), each once; `code_checks`
    /// gives them lint first. A configuration an agent wrote may declare
    /// them within the policy's `max_command` (ADR-080, D7).
    pub checks: Vec<ScriptCheck>,
    /// Lines on which setup fails: an `open`, and a `probe_checks` that
    /// runs setup, of a workspace with a file holding one is `Setup`
    /// (ADR-080, D3).
    pub setup_fails_on: Vec<String>,
    /// Files setup needs as they are: an `open`, and a `probe_checks` that
    /// runs setup, of a workspace where one is missing or holds other
    /// bytes is `Setup` (ADR-080, D3).
    pub setup_needs: Vec<(RelativePath, Vec<u8>)>,
    /// Whether the data steps fail: every `open` is `Data` after setup;
    /// `probe_checks` runs no data step (ADR-080, D3).
    pub data_fails: bool,
    /// A suite's command runs every file one of its command suffixes
    /// matches, not only the files that route to it first: suites whose
    /// commands overlap, as Cal.diy's unit project runs its timezone files
    /// too (#303). False is the first match only.
    pub overlapping: bool,
    /// The test runner of a suite's own command (`Baseline`, `Suite`), by
    /// suite name, when it differs from [`pipeline`](ReplicaScript::pipeline):
    /// a rerun or a retry in one suite only (#303).
    pub suite_pipelines: Vec<(String, Pipeline)>,
    /// What its open writes outside the workspace in the first container
    /// and what its suites and checks make of it (#299, ADR-086); `None`,
    /// nothing.
    pub scratch: Option<ScriptScratch>,
    /// The nodes every opened pod's workspace holds that the export skips
    /// (ADR-089, D1): what `export_with_skipped` lists, strictly in the
    /// order of [`SkippedNode::tree_cmp`]. This adapter models them by
    /// name and kind only; `export` and the tree never see them.
    pub skipped_nodes: Vec<SkippedNode>,
}

/// What a [`ReplicaScript`]'s open writes outside the workspace, into
/// the scratch storage of its first container (`/tmp`, `/dev/shm`), as
/// absolute paths, and what its suites and checks read there (#299,
/// ADR-086). A pod holds the files and the folders written so far; the
/// adapter's reset ([`ScratchReset`]) removes them all and makes
/// [`ScriptScratch::folders`] again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptScratch {
    /// The files a code check before setup writes, in `open_checked` and
    /// `probe_checks`.
    pub checks: Vec<String>,
    /// The files setup writes.
    pub setup: Vec<String>,
    /// The files the data steps write.
    pub data: Vec<String>,
    /// The folders setup makes, which the reset makes again: the suites'
    /// `HOME`.
    pub folders: Vec<String>,
    /// Per suite, in the order of [`ReplicaScript::suites`], what fails a
    /// case of its run: a suite without an entry reads nothing there.
    pub runs: Vec<ScratchRun>,
    /// The code checks after setup that report findings when any file is
    /// there when they run.
    pub findings: Vec<CodeCheck>,
    /// Setup leaves an entry nothing in the pod can remove: every reset
    /// fails.
    pub stuck: bool,
}

/// What fails one case of a suite's run in the scratch storage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScratchRun {
    /// A case fails when one of these files is there.
    pub fails_on: Vec<String>,
    /// A case fails when one of these folders is missing.
    pub needs: Vec<String>,
    /// A case fails when one of these files is missing: state setup
    /// leaves for the suites (a `git config --global` beneath `HOME`).
    pub needs_files: Vec<String>,
}

/// Where a [`MemoryReplica`] empties the scratch storage of a pod's first
/// container (#299, ADR-086). [`ScratchReset::default`] is the port's
/// rule: every pod of [`empties_scratch`], a `Verify` pod or an `Agent`
/// pod with the tally's broker, is reset right after its setup steps,
/// before any later check (in `probe_checks` only when one follows), and
/// once more as the open's last step; both roots; the folders made again;
/// an entry that stays fails the open with `Setup`; any other `Agent` pod
/// is never reset. The contract's mutants weaken one field each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScratchReset {
    /// `Verify` pods are reset at all.
    pub verify_pods: bool,
    /// `Agent` pods with the tally's broker are reset, as `Verify` pods.
    pub tally_pods: bool,
    /// Every `Agent` pod is reset too, where `Verify` pods are.
    pub agent_pods: bool,
    /// The reset right after setup.
    pub after_setup: bool,
    /// The reset at the end of the open.
    pub at_the_end: bool,
    /// The reset after setup in `probe_checks`, when a check follows.
    pub probe: bool,
    /// `/dev/shm` is emptied as well as `/tmp`.
    pub shm: bool,
    /// The folders are made again.
    pub folders: bool,
    /// An entry that stays fails the open.
    pub fails_on_stuck: bool,
}

impl Default for ScratchReset {
    fn default() -> ScratchReset {
        ScratchReset {
            verify_pods: true,
            tally_pods: true,
            agent_pods: false,
            after_setup: true,
            at_the_end: true,
            probe: true,
            shm: true,
            folders: true,
            fails_on_stuck: true,
        }
    }
}

/// Whether the port's rule empties a pod's scratch storage (#299,
/// ADR-086, D1): a `Verify` pod, and an `Agent` pod with the tally's
/// broker, the env builder's counted and P1 pods, whose runs decide
/// whether a configuration is adopted for the gates' pods.
fn empties_scratch(phase: Phase, brokers: &[Broker]) -> bool {
    phase == Phase::Verify || brokers.iter().any(|b| b.name.as_str() == TALLY_BROKER)
}

/// A pod's scratch storage: its files and its folders.
#[derive(Clone, Debug, Default)]
struct Scratch {
    files: BTreeSet<String>,
    folders: BTreeSet<String>,
}

impl Scratch {
    fn write(&mut self, script: Option<&ScriptScratch>, pick: fn(&ScriptScratch) -> &Vec<String>) {
        if let Some(s) = script {
            self.files.extend(pick(s).iter().cloned());
        }
    }

    /// The reset of `how` on a pod of `script`, at `when`: `Setup` when an
    /// entry stays and `how` fails on that.
    fn reset(
        &mut self,
        script: Option<&ScriptScratch>,
        how: ScratchReset,
        when: &str,
    ) -> Result<(), ReplicaError> {
        let Some(script) = script else {
            return Ok(());
        };
        if script.stuck && how.fails_on_stuck {
            // The workload's entry stayed beneath its own scratch (ADR-087).
            return Err(ReplicaError::Setup {
                detail: format!("scratch reset {when}: an entry stayed"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        let kept = |p: &String| !how.shm && p.starts_with("/dev/shm/");
        self.files.retain(kept);
        self.folders.retain(kept);
        if how.folders {
            self.folders.extend(script.folders.iter().cloned());
        }
        Ok(())
    }
}

/// One code check of a [`ReplicaScript`] and what its command does on a
/// pod's workspace: it finds a line `lint-broken` (`type-broken` for
/// typecheck) in a file of the workspace (in the workspace's bytes when
/// they are no packed tree) and breaks, else a line
/// `lint-finding` (`type-finding`) and reports findings, else it ends as
/// [`ScriptCheck::otherwise`]. So the base and the fix of one gate can
/// differ, and two configurations can differ on one workspace. The probe's
/// stand-ins (ADR-080) narrow what it reads ([`ScriptCheck::scope`]),
/// make it find the shipped plant ([`ScriptCheck::finds_plants`]), or
/// make it ignore its input ([`ScriptCheck::ignores_input`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptCheck {
    /// Which check.
    pub check: CodeCheck,
    /// Its failure exit, 1 to 255.
    pub failure_exit: i32,
    /// How it ends on a workspace with neither line.
    pub otherwise: CodeCheckOutcome,
    /// Whether it runs after setup, on the workspace with setup's writes
    /// ([`ReplicaScript::setup_writes`]); else on the workspace as given
    /// (ADR-075, D3).
    pub after_setup: bool,
    /// The path prefixes of the files it reads, each a directory with its
    /// trailing `/` or a file; empty, every file. Workspace bytes that are
    /// no packed tree have no path, so a check with a scope reads none.
    pub scope: Vec<String>,
    /// Whether a file holding this check's plant as
    /// [`boneli_app::planted`] writes it is a finding too.
    pub finds_plants: bool,
    /// Whether it ends as [`ScriptCheck::otherwise`] on every workspace.
    pub ignores_input: bool,
    /// Whether its output names each file it reads that holds a finding
    /// line or, under [`ScriptCheck::finds_plants`], its plant, as
    /// `<path>:1:1 <word>-finding`, at the start (#314, ADR-091 D2); a
    /// check that ignores its input names none.
    pub names_files: bool,
    /// How many bytes of other output follow the names: more than
    /// [`CODE_CHECK_TAIL_BYTES`] push them out of [`CodeCheckRun::tail`].
    pub trailing_bytes: usize,
    /// Its wall time and output bounds: an agent's configuration holds
    /// them to the policy's `max_command` (ADR-080, D7).
    pub limits: Limits,
}

impl ScriptCheck {
    /// The word its marker lines start with.
    fn word(&self) -> &'static str {
        match self.check {
            CodeCheck::Lint => "lint",
            CodeCheck::Typecheck => "type",
        }
    }

    /// The exit of an outcome: 0, the failure exit, or another code.
    fn exit(&self, outcome: CodeCheckOutcome) -> i32 {
        match outcome {
            CodeCheckOutcome::Clean => 0,
            CodeCheckOutcome::Findings => self.failure_exit,
            CodeCheckOutcome::Broken if self.failure_exit == MEMORY_BROKEN_EXIT => {
                MEMORY_BROKEN_EXIT - 1
            }
            CodeCheckOutcome::Broken => MEMORY_BROKEN_EXIT,
        }
    }
}

/// The exit of a broken code check in memory, or one less where that is
/// the check's failure exit.
pub const MEMORY_BROKEN_EXIT: i32 = 125;

/// Whether `bytes` holds `line` as a whole line.
fn holds_line(bytes: &[u8], line: &str) -> bool {
    bytes.split(|b| *b == b'\n').any(|l| l == line.as_bytes())
}

/// A workspace's files with their paths: every file of a packed tree,
/// else the workspace's bytes as they came, with no path.
type Files = Vec<(Option<Vec<u8>>, Vec<u8>)>;

/// The files of a workspace whose tree is `tree` and bytes `bytes`.
fn files_of(tree: Option<&Tree>, bytes: &[u8]) -> Files {
    match tree {
        Some(tree) => tree
            .iter()
            .map(|(path, content)| (Some(path.as_bytes().to_vec()), content.clone()))
            .collect(),
        None => vec![(None, bytes.to_vec())],
    }
}

/// The run of `declared` on a workspace of `files`, with its whole
/// output: the names of the files it found something in, when it names
/// them ([`ScriptCheck::names_files`]), then its trailing bytes, then a
/// line with its outcome; the run's tail is the output's last
/// [`CODE_CHECK_TAIL_BYTES`].
fn judge(declared: &ScriptCheck, files: &Files) -> (CodeCheckRun, Vec<u8>) {
    let word = declared.word();
    let seen: Vec<(Option<&[u8]>, &[u8])> = files
        .iter()
        .filter(|(path, _)| {
            declared.scope.is_empty()
                || path.as_ref().is_some_and(|p| {
                    declared
                        .scope
                        .iter()
                        .any(|prefix| p.starts_with(prefix.as_bytes()))
                })
        })
        .map(|(path, content)| (path.as_deref(), content.as_slice()))
        .collect();
    let finding = format!("{word}-finding");
    let found = |f: &[u8]| {
        holds_line(f, &finding) || (declared.finds_plants && holds_plant(f, declared.check))
    };
    let holds = |line: String| seen.iter().any(|(_, f)| holds_line(f, &line));
    let outcome = if declared.ignores_input {
        declared.otherwise
    } else if holds(format!("{word}-broken")) {
        CodeCheckOutcome::Broken
    } else if seen.iter().any(|(_, f)| found(f)) {
        CodeCheckOutcome::Findings
    } else {
        declared.otherwise
    };
    let status = ExitStatus::Code(declared.exit(outcome));
    let check = declared.check;
    let mut output = Vec::new();
    if declared.names_files && !declared.ignores_input {
        for (path, content) in &seen {
            if let Some(path) = path
                && found(content)
            {
                output.extend_from_slice(path);
                output.extend_from_slice(format!(":1:1 {finding}\n").as_bytes());
            }
        }
    }
    if declared.trailing_bytes > 0 {
        output.extend(core::iter::repeat_n(b'.', declared.trailing_bytes));
        output.push(b'\n');
    }
    output.extend_from_slice(format!("{check}: {outcome:?}").as_bytes());
    let tail = &output[output.len().saturating_sub(CODE_CHECK_TAIL_BYTES)..];
    let run = CodeCheckRun {
        check,
        status,
        outcome: CodeCheckOutcome::of(status, declared.failure_exit),
        tail: String::from_utf8_lossy(tail).into_owned(),
        refusals: Refusals::none(),
    };
    (run, output)
}

/// `runs` with every check after setup that [`ScriptScratch::findings`]
/// names reporting findings, when a file was in the scratch storage as
/// it ran (#299, ADR-086).
fn scratch_findings(script: &ReplicaScript, files_there: bool, runs: &mut [CodeCheckRun]) {
    let Some(scratch) = &script.scratch else {
        return;
    };
    if !files_there {
        return;
    }
    for run in runs.iter_mut() {
        let Some(declared) = script.checks.iter().find(|d| d.check == run.check) else {
            continue;
        };
        if declared.after_setup && scratch.findings.contains(&run.check) {
            run.status = ExitStatus::Code(declared.failure_exit);
            run.outcome = CodeCheckOutcome::of(run.status, declared.failure_exit);
            run.tail = format!("{}: Findings in the scratch storage", run.check);
        }
    }
}

/// The runs of `declared`, lint first: a check before setup on `before`,
/// one after it on `after` (ADR-075, D3), each with its whole output.
fn check_runs(
    declared: &[ScriptCheck],
    before: &Files,
    after: &Files,
) -> Vec<(CodeCheckRun, Vec<u8>)> {
    CodeCheck::ALL
        .into_iter()
        .filter_map(|c| declared.iter().find(|d| d.check == c))
        .map(|d| judge(d, if d.after_setup { after } else { before }))
        .collect()
}

/// The workspace as a tree once setup ran: `Setup` when a file holds
/// a line of [`ReplicaScript::setup_fails_on`], else the tree with
/// [`ReplicaScript::setup_writes`] applied; `None` when the workspace is
/// no packed tree and setup writes nothing.
fn set_up(
    script: &ReplicaScript,
    workspace: &WorkspaceBytes,
) -> Result<Option<Tree>, ReplicaError> {
    let mut tree = unpack_tree(workspace.as_bytes()).ok();
    for line in &script.setup_fails_on {
        let files = files_of(tree.as_ref(), workspace.as_bytes());
        if files.iter().any(|(_, content)| holds_line(content, line)) {
            // A setup step of the configuration's own ended badly.
            return Err(ReplicaError::Setup {
                detail: format!("setup fails on a file holding the line {line:?}"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
    }
    for (path, bytes) in &script.setup_needs {
        let at = TreePath::from(path);
        if tree.as_ref().and_then(|t| t.get(&at)) != Some(bytes) {
            return Err(ReplicaError::Setup {
                detail: format!("setup needs {:?} with its own bytes", path.as_str()),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
    }
    let writes = &script.setup_writes;
    if !writes.is_empty() {
        let Some(tree) = tree.as_mut() else {
            return Err(failed(
                "setup writes into the workspace, which is not a packed tree",
            ));
        };
        for (path, content) in writes {
            match content {
                Some(bytes) => {
                    tree.insert(TreePath::from(path), bytes.clone());
                }
                None => {
                    tree.remove(&TreePath::from(path));
                }
            }
        }
    }
    Ok(tree)
}

/// `files` split by what setup left of them in `tree`: those it left as
/// they were, and the paths of those it changed or removed (ADR-080, D3).
/// A file absent from the base was left as it was when nothing is at its
/// path and no ancestor is a file (#314, ADR-091 D1): anything there is
/// what setup made.
fn left_by_setup(tree: Option<&Tree>, files: &[ProbeFile]) -> (Vec<ProbeFile>, Vec<RelativePath>) {
    let (kept, changed): (Vec<_>, Vec<_>) =
        files.iter().cloned().partition(|f| match (tree, &f.base) {
            (None, _) => true,
            (Some(t), Some(base)) => t.get(&TreePath::from(&f.path)) == Some(base),
            (Some(t), None) => nothing_at(t, &f.path),
        });
    (kept, changed.into_iter().map(|f| f.path).collect())
}

/// Whether nothing is at `path` in `tree` (no file, no directory a file
/// lies beneath) and no ancestor of it is a file, so a new file can be
/// made there (#314, ADR-091 D1).
fn nothing_at(tree: &Tree, path: &RelativePath) -> bool {
    let path = path.as_str().as_bytes();
    tree.keys().all(|k| {
        let k = k.as_bytes();
        let beneath = k.len() > path.len() && k.starts_with(path) && k[path.len()] == b'/';
        let above = path.len() > k.len() && path.starts_with(k) && path[k.len()] == b'/';
        k != path && !beneath && !above
    })
}

/// `tree` with each file's planted bytes written at its path, which must
/// be a file of it, or, for a file absent from the base, a path where
/// [`nothing_at`] holds (ADR-080, D3; #314, ADR-091 D1); no files leave
/// any workspace as it is.
fn planted_over(tree: Option<Tree>, files: &[ProbeFile]) -> Result<Option<Tree>, ReplicaError> {
    if files.is_empty() {
        return Ok(tree);
    }
    let Some(mut tree) = tree else {
        return Err(failed(
            "the probe writes files into the workspace, which is not a packed tree",
        ));
    };
    for file in files {
        let at = TreePath::from(&file.path);
        let fits = match file.base {
            Some(_) => tree.contains_key(&at),
            None => nothing_at(&tree, &file.path),
        };
        if !fits {
            return Err(failed(format!(
                "the probe's file {:?} is {} the workspace",
                file.path.as_str(),
                if file.base.is_some() {
                    "no file of"
                } else {
                    "not absent from"
                }
            )));
        }
        tree.insert(at, file.planted.clone());
    }
    Ok(Some(tree))
}

/// The exit code `MemoryReplica`'s suites use for failed tests.
pub const MEMORY_FAILURE_EXIT: i32 = 1;

#[derive(Debug)]
struct Pod {
    prepared: PreparedId,
    sandbox: SandboxId,
    /// The runs' data, in the order the runs first asked.
    copies: Vec<(RunId, RunData)>,
    /// The workspace the pod was opened with.
    workspace: Vec<u8>,
    /// The workspace as a tree with setup's writes and the planted files,
    /// when it is a packed tree.
    tree: Option<Tree>,
    /// Whether the tree differs from the workspace it was opened with.
    written: bool,
    /// The planted files the runner collects, in the order they were
    /// planted.
    planted: Vec<(RelativePath, Vec<u8>)>,
    /// The planted files that followed a link out of the workspace.
    outside: BTreeSet<RelativePath>,
    /// The socket of the pod's broker named `tally`, if it has one.
    tally: Option<String>,
    /// The tally lines of the current `test` call, in the order sent.
    sent: Vec<String>,
    /// Whether the racy case executed in this pod.
    racy_ran: bool,
    /// The copy of the workspace a setup step kept ([`Pipeline::setup_copy`]).
    setup_copy: Option<Tree>,
    /// What the open left in the first container's scratch storage
    /// (#299, ADR-086).
    scratch: Scratch,
    /// Whether a file was there when the checks after setup ran.
    scratch_at_checks: bool,
}

#[derive(Debug, Default)]
struct State {
    /// The number of the next handle, starting at 1; one counter for
    /// prepared repositories, pods, sandboxes and copies, never reused.
    next: u64,
    /// Every pod created, `Prepare` pods included.
    pods_created: u64,
    /// The prepared repositories, by the index of their configuration.
    prepared: BTreeMap<PreparedId, usize>,
    pods: BTreeMap<ReplicaPodId, Pod>,
    /// The configurations `adopt` made, after the known ones in index
    /// order.
    adopted: Vec<(Vec<u8>, ReplicaScript)>,
}

impl State {
    fn issue(&mut self) -> u64 {
        let n = self.next;
        self.next = n.saturating_add(1);
        n
    }
}

/// A `Replica` whose configurations are known byte strings, each with a
/// [`ReplicaScript`]; any other configuration is refused with `Config`.
/// Nothing runs: `prepare` and `open` count the pods they would create,
/// a run's data is a URL naming its own copy (`memory://pod-<n>/copy-<m>`),
/// and `test` serves the script's suites. The baseline is `NoReport` when a
/// suite writes no report; otherwise it is green when every suite exited 0
/// with no failed or errored case and at least its own minimum of passed
/// cases. A suite alone is judged the same way. A single test is
/// `NoReport` when its suite writes no report, exits with
/// [`MEMORY_FAILURE_EXIT`] when a case failed or errored and 0 otherwise,
/// and is green when it has cases and every one passed: a skipped case
/// exits 0 and is no pass. A file is served the same way from every case
/// of that file in the first suite that has one (ADR-065, D1). No failure
/// is ever tolerated (ADR-058, D7).
///
/// Planted files (ADR-072, D4) join the reports through the script's
/// [`Pipeline`]: each goes to the first suite with a suffix it ends with
/// (to every suite with one, under [`ReplicaScript::overlapping`]),
/// its cases are appended to that suite's run and served to a single test
/// or a file the script holds no case of, and a shown failure makes the
/// run exit with [`MEMORY_FAILURE_EXIT`]. `adopt` makes a new known
/// configuration of the script with the minimums and egress replaced,
/// bytes that name both and the input.
///
/// A script's code checks ([`ScriptCheck`], ADR-075) run on the pod's
/// workspace as it holds it, take no copy, and are `Selection` when the
/// script does not declare them.
#[derive(Debug)]
pub struct MemoryReplica {
    configs: Vec<(Vec<u8>, ReplicaScript)>,
    policy: AgentPolicy,
    state: Mutex<State>,
    /// Every configuration `check`, `egress`, `prepare`, `suites` and
    /// `adopt` got, in order.
    received: Mutex<Vec<ReplicaConfig>>,
    /// The tally the planted cases report to (ADR-072, D12).
    tally: Option<Arc<MemoryTally>>,
    /// Every pod `open` made: its phase and its brokers' names.
    opens: Mutex<Vec<(Phase, Vec<String>)>>,
    /// Every workspace `prepare` (`None`) and `open` (the pod's phase)
    /// got, in order.
    workspaces: Mutex<Vec<(Option<Phase>, Vec<u8>)>>,
    /// Where it empties a pod's scratch storage (#299, ADR-086).
    scratch_reset: ScratchReset,
}

impl Default for MemoryReplica {
    fn default() -> MemoryReplica {
        MemoryReplica::new(Vec::new())
    }
}

/// The policy of an adapter built without one: `linux/amd64`, no image,
/// no egress and every maximum 0, below any limit a configuration sets
/// (ADR-058), so every configuration an agent wrote is refused.
fn refusing_policy() -> AgentPolicy {
    AgentPolicy {
        platform: String::from("linux/amd64"),
        egress: Vec::new(),
        images: Vec::new(),
        max_pod: PodLimits {
            memory_bytes: 0,
            processes: 0,
            cpu_millis: 0,
            workspace_bytes: 0,
            workspace_inodes: 0,
            tmp_bytes: 0,
            shm_bytes: 0,
        },
        max_command: Limits {
            wall_ms: 0,
            output_bytes: 0,
        },
    }
}

/// A `Failed` of this adapter: every one refuses what its caller asked
/// (a plant, a layer, a workspace that is no packed tree), never what a
/// configuration ran, so each is the host's (ADR-087).
fn failed(detail: impl Into<String>) -> ReplicaError {
    ReplicaError::Failed {
        detail: detail.into(),
        origin: FaultOrigin::Host,
        timed_out: false,
    }
}

impl MemoryReplica {
    /// An adapter that knows these configurations, under a policy that
    /// admits no configuration an agent wrote.
    pub fn new(configs: Vec<(Vec<u8>, ReplicaScript)>) -> MemoryReplica {
        MemoryReplica {
            configs,
            policy: refusing_policy(),
            state: Mutex::new(State {
                next: 1,
                ..State::default()
            }),
            received: Mutex::new(Vec::new()),
            tally: None,
            opens: Mutex::new(Vec::new()),
            workspaces: Mutex::new(Vec::new()),
            scratch_reset: ScratchReset::default(),
        }
    }

    /// `open`, with the checks' runs when `checked` (`open_checked`):
    /// the checks before setup write into the scratch storage then.
    fn open_in(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        checked: bool,
    ) -> Result<ReplicaPodId, ReplicaError> {
        lock(&self.workspaces).push((Some(phase), workspace.as_bytes().to_vec()));
        let mut state = lock(&self.state);
        let Some(index) = state.prepared.get(prepared).copied() else {
            return Err(ReplicaError::UnknownPrepared);
        };
        match phase {
            // The caller's call in the wrong shape: the host's (ADR-087).
            Phase::Prepare => {
                return Err(ReplicaError::Failed {
                    detail: String::from("open makes Agent and Verify pods only"),
                    origin: FaultOrigin::Host,
                    timed_out: false,
                });
            }
            Phase::Verify if !brokers.is_empty() => {
                return Err(ReplicaError::Failed {
                    detail: String::from("a Verify pod runs without any broker"),
                    origin: FaultOrigin::Host,
                    timed_out: false,
                });
            }
            Phase::Agent | Phase::Verify => {}
        }
        let script = self.entry(&state, index);
        let written = !script.setup_writes.is_empty();
        let data_fails = script.data_fails;
        let scratch_script = script.scratch.clone();
        let scratch_script = scratch_script.as_ref();
        let checks_before = script.checks.iter().any(|c| !c.after_setup);
        let how = self.scratch_reset;
        let resets = how.verify_pods
            && match phase {
                Phase::Verify => true,
                _ if empties_scratch(phase, &brokers) => how.tally_pods,
                _ => how.agent_pods,
            };
        // The scratch storage of the first container (#299, ADR-086):
        // what the checks before setup and setup write, the reset after
        // setup, what the data steps write, and the reset at the end.
        let mut scratch = Scratch::default();
        if checked && checks_before {
            scratch.write(scratch_script, |s| &s.checks);
        }
        let set = set_up(script, workspace).and_then(|tree| {
            scratch.write(scratch_script, |s| &s.setup);
            if let Some(s) = scratch_script {
                scratch.folders.extend(s.folders.iter().cloned());
            }
            if resets && how.after_setup {
                scratch.reset(scratch_script, how, "after setup")?;
            }
            Ok(tree)
        });
        let scratch_at_checks = !scratch.files.is_empty();
        let set = set.and_then(|tree| {
            if data_fails {
                return Err(ReplicaError::Data {
                    detail: String::from("the script's data steps fail"),
                    origin: FaultOrigin::Workload,
                    timed_out: false,
                });
            }
            scratch.write(scratch_script, |s| &s.data);
            if resets && how.at_the_end {
                scratch.reset(scratch_script, how, "at the end of the open")?;
            }
            Ok(tree)
        });
        if matches!(
            set,
            Err(ReplicaError::Setup { .. } | ReplicaError::Data { .. })
        ) {
            // The pod was created; a failed setup step, reset or data
            // step destroys it.
            state.pods_created = state.pods_created.saturating_add(1);
        }
        let tree = set?;
        let setup_copy = match self.entry(&state, index).pipeline.setup_copy {
            None => None,
            Some(SetupCopy::Whole) => tree.clone(),
            Some(SetupCopy::WithoutTokens) => tree.clone().map(|mut copy| {
                copy.retain(|path, _| !path.as_bytes().windows(5).any(|w| w == b"-run-"));
                copy
            }),
        };
        state.pods_created = state.pods_created.saturating_add(1);
        let n = state.issue();
        let id = ReplicaPodId::new(format!("pod-{n}"));
        let pod = Pod {
            prepared: prepared.clone(),
            sandbox: SandboxId::new(format!("sandbox-{n}")),
            copies: Vec::new(),
            workspace: workspace.as_bytes().to_vec(),
            tree,
            written,
            planted: Vec::new(),
            outside: BTreeSet::new(),
            tally: brokers
                .iter()
                .find(|b| b.name.as_str() == TALLY_BROKER)
                .map(|b| b.socket.clone()),
            sent: Vec::new(),
            racy_ran: false,
            setup_copy,
            scratch,
            scratch_at_checks,
        };
        lock(&self.opens).push((
            phase,
            brokers
                .iter()
                .map(|b| String::from(b.name.as_str()))
                .collect(),
        ));
        state.pods.insert(id.clone(), pod);
        Ok(id)
    }

    /// The adapter emptying a pod's scratch storage as `reset` says
    /// (#299, ADR-086); without it, as [`ScratchReset::default`].
    pub fn with_scratch_reset(mut self, reset: ScratchReset) -> MemoryReplica {
        self.scratch_reset = reset;
        self
    }

    /// The adapter with the tally behind the brokers named `tally` its
    /// pods are opened with: the planted cases' lines go to it.
    pub fn with_tally(mut self, tally: Arc<MemoryTally>) -> MemoryReplica {
        self.tally = Some(tally);
        self
    }

    /// Every pod `open` made, in order: its phase and the names of its
    /// brokers.
    pub fn opens(&self) -> Vec<(Phase, Vec<String>)> {
        lock(&self.opens).clone()
    }

    /// The adapter under this policy: `agent_policy` gives it, and a
    /// configuration an agent wrote may name only its images and egress
    /// hosts and set no limit above its maxima (ADR-072, D2, D3).
    pub fn with_policy(mut self, policy: AgentPolicy) -> MemoryReplica {
        self.policy = policy;
        self
    }

    /// Every configuration `check`, `egress`, `prepare`, `suites` and
    /// `adopt` got, with the origin it came with, in order (ADR-072, D9:
    /// the builder wraps a proposal as `Agent` and nothing else does).
    pub fn received(&self) -> Vec<ReplicaConfig> {
        lock(&self.received).clone()
    }

    /// `test` under the state's lock, with its tally lines left in the
    /// pod's `sent`.
    fn test_in(
        &self,
        state: &mut State,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
        script: &ReplicaScript,
    ) -> Result<TestReport, ReplicaError> {
        match selection {
            Selection::Baseline => {
                self.data_for(state, pod, run)?;
                if let Some(silent) = script
                    .suites
                    .iter()
                    .find(|s| script.no_report.contains(&s.suite))
                {
                    return Err(no_report(&silent.suite));
                }
                let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
                let mut runs = Vec::new();
                let mut green = true;
                for i in 0..script.suites.len() {
                    let (run, suite_green) = suite_run(script, entry, i)?;
                    green &= suite_green;
                    runs.push(run);
                }
                write_into(entry, &script.baseline_writes, "the baseline")?;
                Ok(TestReport { runs, green })
            }
            Selection::Suite { suite } => {
                let Some(i) = script.suites.iter().position(|s| s.suite == *suite) else {
                    return Err(ReplicaError::Selection {
                        failures: Vec::new(),
                        detail: format!("no suite is named {suite:?}, byte for byte"),
                    });
                };
                self.data_for(state, pod, run)?;
                let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
                let (run, green) = suite_run(script, entry, i)?;
                if i + 1 == script.suites.len() {
                    write_into(entry, &script.baseline_writes, "the baseline")?;
                }
                Ok(TestReport {
                    runs: vec![run],
                    green,
                })
            }
            Selection::Single { file, name } => {
                let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
                let (suite, cases) = match cases_of_file(script, entry, file, Some(name))? {
                    Some(FileCases::Cases(suite, cases)) => (suite, cases),
                    Some(FileCases::Died(suite)) => {
                        self.data_for(state, pod, run)?;
                        return Ok(TestReport {
                            runs: vec![died(suite)],
                            green: false,
                        });
                    }
                    None => {
                        return Err(ReplicaError::Selection {
                            failures: Vec::new(),
                            detail: format!("no case {name:?} in {:?}", file.as_str()),
                        });
                    }
                };
                // The runner's own failed case for the file stands beside
                // the selection (ADR-072, D15); one alone is no case of it,
                // and one that did not fail is a case that ran.
                // The file's own failure alone is refused in the verdict's
                // words, which the builder types (ADR-096, D8).
                if cases
                    .iter()
                    .all(|c| c.name != *name && named_after(&c.name, file) && is_failure(c))
                {
                    // The file's own failures travel with the refusal
                    // (ADR-105, D8).
                    let failures = cases
                        .iter()
                        .filter(|c| named_after(&c.name, file) && is_failure(c))
                        .flat_map(|c| c.failures.iter().cloned())
                        .collect();
                    return Err(ReplicaError::Selection {
                        detail: boneli_app::single_refusal_of_file_failure(file.as_str(), name),
                        failures,
                    });
                }
                if !cases.iter().any(|c| c.name == *name)
                    || cases
                        .iter()
                        .any(|c| c.name != *name && !(named_after(&c.name, file) && is_failure(c)))
                {
                    return Err(ReplicaError::Selection {
                        failures: Vec::new(),
                        detail: format!(
                            "{:?} holds no case {name:?} or a case beside it that is not the \
                             file's own failure",
                            file.as_str()
                        ),
                    });
                }
                self.data_for(state, pod, run)?;
                if script.no_report.contains(&suite) {
                    return Err(no_report(&suite));
                }
                Ok(selected(suite, cases))
            }
            Selection::File { file } => {
                let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
                let (suite, cases) = match cases_of_file(script, entry, file, None)? {
                    Some(FileCases::Cases(suite, cases)) => (suite, cases),
                    Some(FileCases::Died(suite)) => {
                        self.data_for(state, pod, run)?;
                        return Ok(TestReport {
                            runs: vec![died(suite)],
                            green: false,
                        });
                    }
                    None => {
                        return Err(ReplicaError::Selection {
                            failures: Vec::new(),
                            detail: format!("no case in {:?}", file.as_str()),
                        });
                    }
                };
                // The runner's own case for the file is no test (ADR-065,
                // D1).
                if cases
                    .iter()
                    .any(|c| named_after(&c.name, file) && !is_failure(c))
                {
                    return Err(ReplicaError::Selection {
                        failures: Vec::new(),
                        detail: format!(
                            "{:?} holds a case named after the file that did not fail",
                            file.as_str()
                        ),
                    });
                }
                self.data_for(state, pod, run)?;
                if script.no_report.contains(&suite) {
                    return Err(no_report(&suite));
                }
                Ok(selected(suite, cases))
            }
        }
    }

    /// Every workspace `prepare` (`None`) and `open` (the pod's phase)
    /// got, in order.
    pub fn workspaces(&self) -> Vec<(Option<Phase>, Vec<u8>)> {
        lock(&self.workspaces).clone()
    }

    /// The pods open now.
    pub fn open_pods(&self) -> usize {
        lock(&self.state).pods.len()
    }

    /// The prepared layers not released.
    pub fn prepared_layers(&self) -> usize {
        lock(&self.state).prepared.len()
    }

    /// How many pods the adapter has created, `Prepare` pods included.
    pub fn pods_created(&self) -> u64 {
        lock(&self.state).pods_created
    }

    /// The script of a configuration by its index: a known one, then the
    /// adopted ones.
    fn entry<'a>(&'a self, state: &'a State, index: usize) -> &'a ReplicaScript {
        match self.configs.get(index) {
            Some((_, script)) => script,
            None => &state.adopted[index - self.configs.len()].1,
        }
    }

    /// The configuration's script, for `check`, `egress` and `prepare`:
    /// unknown bytes are refused, and so is a script whose configuration
    /// an agent wrote with artifacts or outside the policy (ADR-070, D2;
    /// ADR-072, D2).
    fn script(&self, state: &State, config: &ReplicaConfig) -> Result<usize, ReplicaError> {
        lock(&self.received).push(config.clone());
        let index = self
            .configs
            .iter()
            .chain(state.adopted.iter())
            .position(|(bytes, _)| *bytes == config.bytes)
            .ok_or_else(|| ReplicaError::Config {
                detail: format!("unknown configuration of {} bytes", config.bytes.len()),
            })?;
        let script = self.entry(state, index);
        if script.artifacts && config.origin == ImageOrigin::Agent {
            return Err(ReplicaError::Config {
                detail: String::from(
                    "a configuration an agent wrote declares no artifact; only the operator does",
                ),
            });
        }
        if config.origin == ImageOrigin::Agent {
            agent_rules(script, &self.policy)?;
        }
        Ok(index)
    }

    fn pod_script(&self, state: &State, pod: &ReplicaPodId) -> Result<usize, ReplicaError> {
        let pod = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        state
            .prepared
            .get(&pod.prepared)
            .copied()
            .ok_or_else(|| failed("the pod's prepared layer is gone"))
    }

    /// The run's data, made on its first use.
    fn data_for(
        &self,
        state: &mut State,
        pod: &ReplicaPodId,
        run: &RunId,
    ) -> Result<RunData, ReplicaError> {
        let index = self.pod_script(state, pod)?;
        let max = self.entry(state, index).max_live_copies;
        if max == 0 {
            return Ok(RunData { database_url: None });
        }
        let entry = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        if let Some((_, data)) = entry.copies.iter().find(|(r, _)| r == run) {
            return Ok(data.clone());
        }
        if u64::try_from(entry.copies.len()).unwrap_or(u64::MAX) >= max {
            // The configuration's own bound.
            return Err(ReplicaError::Data {
                detail: format!("the pod holds {max} live copies, its bound"),
                origin: FaultOrigin::Workload,
                timed_out: false,
            });
        }
        let n = state.issue();
        let data = RunData {
            database_url: Some(format!("memory://{}/copy-{n}", pod.as_str())),
        };
        let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
        entry.copies.push((run.clone(), data.clone()));
        Ok(data)
    }
}

/// The policy's rules for a configuration an agent wrote (ADR-072, D2):
/// its images in the catalogue, no exclusion, its egress hosts in the
/// policy's list, and no limit above the maxima, a code check's own
/// included (ADR-080, D7); a limit at its maximum passes.
fn agent_rules(script: &ReplicaScript, policy: &AgentPolicy) -> Result<(), ReplicaError> {
    let refuse = |detail: String| ReplicaError::Config {
        detail: format!("{detail} for configurations an agent wrote"),
    };
    if let Some(outside) = script
        .images
        .iter()
        .find(|image| !policy.images.contains(image))
    {
        return Err(refuse(format!(
            "{}@{} is not in the operator's catalogue",
            outside.image, outside.digest
        )));
    }
    if script.exclusions || !script.excluded.is_empty() {
        return Err(refuse(String::from(
            "an exclude_amd64 or exclude_arm64 key is not allowed",
        )));
    }
    if let Some(host) = script.egress.iter().find(|h| !policy.egress.contains(h)) {
        return Err(refuse(format!(
            "egress {host} is not in the operator's list"
        )));
    }
    let (pod, max) = (&script.pod, &policy.max_pod);
    let pod_keys = [
        ("memory_bytes", pod.memory_bytes, max.memory_bytes),
        (
            "processes",
            u64::from(pod.processes),
            u64::from(max.processes),
        ),
        (
            "cpu_millis",
            u64::from(pod.cpu_millis),
            u64::from(max.cpu_millis),
        ),
        ("workspace_bytes", pod.workspace_bytes, max.workspace_bytes),
        (
            "workspace_inodes",
            pod.workspace_inodes,
            max.workspace_inodes,
        ),
        ("tmp_bytes", pod.tmp_bytes, max.tmp_bytes),
        ("shm_bytes", pod.shm_bytes, max.shm_bytes),
    ];
    let (command, most) = (&script.command, &policy.max_command);
    let command_keys = [
        ("wall_ms", command.wall_ms, most.wall_ms),
        ("output_bytes", command.output_bytes, most.output_bytes),
    ];
    for (key, value, max) in pod_keys.into_iter().chain(command_keys) {
        if value > max {
            return Err(refuse(format!(
                "{key} {value} is above the operator's maximum {max}"
            )));
        }
    }
    for check in &script.checks {
        for (key, value, max) in [
            ("wall_ms", check.limits.wall_ms, most.wall_ms),
            ("output_bytes", check.limits.output_bytes, most.output_bytes),
        ] {
            if value > max {
                return Err(refuse(format!(
                    "checks.{}.{key} {value} is above the operator's maximum {max}",
                    check.check
                )));
            }
        }
    }
    Ok(())
}

/// A script check's command as `check_commands` gives it: the program
/// `memory-check` with the check's marker word, and no configuration path.
pub fn script_command(check: &ScriptCheck) -> CheckCommand {
    CheckCommand {
        check: check.check,
        after_setup: check.after_setup,
        run: vec![String::from("memory-check"), String::from(check.word())],
        config_paths: Vec::new(),
    }
}

fn suites_of(script: &ReplicaScript) -> Vec<SuiteInfo> {
    script
        .suites
        .iter()
        .enumerate()
        .map(|(i, run)| SuiteInfo {
            name: run.suite.clone(),
            suffixes: script.suffixes.get(i).cloned().unwrap_or_default(),
            // A suite without a minimum is never green.
            min_passed: script.min_passed.get(i).copied().unwrap_or(u64::MAX),
        })
        .collect()
}

fn is_failure(case: &TestCase) -> bool {
    matches!(case.outcome, CaseOutcome::Failed | CaseOutcome::Errored)
}

/// Whether a case's name is the runner's own name for `file` (ADR-065,
/// D1): the file, or one of the two ends with the other after a `/`.
fn named_after(name: &str, file: &RelativePath) -> bool {
    let file = file.as_str();
    let beneath = |long: &str, short: &str| {
        long.strip_suffix(short)
            .is_some_and(|head| head.ends_with('/'))
    };
    name == file || beneath(name, file) || (!name.is_empty() && beneath(file, name))
}

/// A single test's or a file's report: exit [`MEMORY_FAILURE_EXIT`] on a
/// failed or errored case, else 0; green when every case passed.
fn selected(suite: String, cases: Vec<TestCase>) -> TestReport {
    // A skipped case is no failure: the runner exits 0 for it, and it is
    // still no pass.
    let failed = cases.iter().any(is_failure);
    let status = ExitStatus::Code(if failed { MEMORY_FAILURE_EXIT } else { 0 });
    let green = !failed && cases.iter().all(|c| c.outcome == CaseOutcome::Passed);
    TestReport {
        runs: vec![SuiteRun {
            suite,
            status,
            cases,
            refusals: Refusals::none(),
        }],
        green,
    }
}

/// The first suite with a case `keep` takes, and those cases: the
/// baseline's suites first, then the excluded files' (a test run alone
/// takes no exclusion).
fn first_with(
    script: &ReplicaScript,
    keep: impl Fn(&TestCase) -> bool,
) -> Option<(String, Vec<TestCase>)> {
    script
        .suites
        .iter()
        .chain(&script.excluded)
        .find_map(|suite| {
            let cases: Vec<TestCase> = suite.cases.iter().filter(|c| keep(c)).cloned().collect();
            (!cases.is_empty()).then(|| (suite.suite.clone(), cases))
        })
}

fn no_report(suite: &str) -> ReplicaError {
    ReplicaError::NoReport {
        detail: format!("suite {suite:?} exited 0 and wrote no report"),
        origin: FaultOrigin::Workload,
        output: String::new(),
    }
}

/// The cases planted files give a suite's run under the script's
/// pipeline: the cases, in planting and line order, whether one of them
/// left an unhandled error the runner shows, and whether a `flaky` line
/// marked a token in the pod's own workspace.
struct Planted {
    cases: Vec<TestCase>,
    unhandled: bool,
    marked: bool,
    /// An armed crash ended the run with no report
    /// ([`GuardGaps::silent_death`]).
    died: bool,
    /// The tally lines the execution's cases sent, in order.
    lines: Vec<String>,
    /// What the execution wrote beside its report: the guard's lines.
    output: String,
}

/// The directory of a workspace path: what is before its last `/`, empty
/// at the root.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// `file`'s directory as a key prefix: empty at the root, else `dir/`.
fn dir_prefix(file: &str) -> String {
    let dir = parent_of(file);
    if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    }
}

/// The token beside `file` whose name sorts last (first with `oldest`)
/// among those that start with `file`'s name and [`PLANT_TOKEN_RUN`] and
/// do not end with [`PLANT_TOKEN_MARK`].
fn token_beside(tree: &Tree, file: &str, oldest: bool) -> Option<String> {
    let prefix = dir_prefix(file);
    let own = format!("{}{PLANT_TOKEN_RUN}", &file[prefix.len()..]);
    let names = tree.keys().filter_map(|key| {
        let rest = key.as_bytes().strip_prefix(prefix.as_bytes())?;
        let name = std::str::from_utf8(rest).ok()?;
        (!name.contains('/') && name.starts_with(own.as_str()) && !name.ends_with(PLANT_TOKEN_MARK))
            .then(|| String::from(name))
    });
    if oldest { names.min() } else { names.max() }
}

/// The content of the token [`mark_token`] marks beside `file`, as text:
/// for a crash plant the code it dies with (ADR-105, D8).
fn token_text(tree: &Tree, file: &str) -> Option<String> {
    let token = token_beside(tree, file, false)?;
    let path = TreePath::parse(format!("{}{token}", dir_prefix(file)).as_bytes()).ok()?;
    tree.get(&path)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// What the judge's flaky case does in `tree` (ADR-072, D7): beside
/// `file`, the token whose name sorts last among those that start with
/// its name and [`PLANT_TOKEN_RUN`] and do not end with
/// [`PLANT_TOKEN_MARK`] gets the mark `<token><mark>`. True when the mark
/// was created, which fails the case; false with no token or with the
/// mark there already, which passes it.
fn mark_token(tree: &mut Tree, file: &str, mark: &str) -> bool {
    let prefix = dir_prefix(file);
    let Some(token) = token_beside(tree, file, false) else {
        return false;
    };
    let Ok(mark) = TreePath::parse(format!("{prefix}{token}{mark}").as_bytes()) else {
        return false;
    };
    if tree.contains_key(&mark) {
        return false;
    }
    tree.insert(mark, Vec::new());
    true
}

/// The kinds of the counted cases' lines (ADR-072, D13), in the order of
/// [`boneli_app::COUNTED_CASES`].
const COUNTED_KINDS: [&str; 7] = [
    "cpass",
    "error",
    "assertion",
    "uncaught",
    "timeout",
    "slow",
    "hook",
];

/// The path of the link a guard file makes to itself (ADR-105): its name
/// with `boneli-plant-guard` read as `boneli-plant-link`, beside it.
fn guard_link_of(file: &str) -> Option<(String, TreePath)> {
    let prefix = dir_prefix(file);
    let name = file[prefix.len()..].strip_prefix(boneli_app::GUARD_FILES[0])?;
    let link = format!("{prefix}{}{name}", boneli_app::GUARD_LINK);
    let path = TreePath::parse(link.as_bytes()).ok()?;
    Some((link, path))
}

/// The kinds of the guard plants' lines (ADR-105).
const GUARD_KINDS: [&str; 8] = [
    "todo", "worker", "crawler", "crash", "idle", "late", "restart", "keeper",
];

/// The kinds of every case line a file can hold.
const CASE_KINDS: [&str; 20] = [
    "todo",
    "worker",
    "crawler",
    "crash",
    "idle",
    "late",
    "restart",
    "keeper",
    "pass",
    "fail",
    "flaky",
    "snapshot",
    "unhandled",
    "cpass",
    "error",
    "assertion",
    "uncaught",
    "timeout",
    "slow",
    "hook",
];

/// The depth of each counted case of a file's `depths [d, …]` line, or
/// none.
fn depths_of(text: &str) -> Vec<u8> {
    text.lines()
        .find_map(|line| line.strip_prefix("depths ["))
        .and_then(|rest| rest.strip_suffix(']'))
        .map(|list| {
            list.split(',')
                .filter_map(|d| d.trim().parse::<u8>().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `content` holds a case line of one of `kinds`.
fn holds(content: &[u8], kinds: &[&str]) -> bool {
    String::from_utf8_lossy(content).lines().any(|line| {
        line.split_once(' ')
            .is_some_and(|(kind, _)| kinds.contains(&kind))
    })
}

/// The files of `tree` an execution runs: every one that holds a case
/// line, in path order.
fn runnable(tree: &Tree) -> Vec<(String, Vec<u8>)> {
    tree.iter()
        .filter(|(_, content)| holds(content, &CASE_KINDS))
        .map(|(path, content)| {
            (
                String::from_utf8_lossy(path.as_bytes()).into_owned(),
                content.clone(),
            )
        })
        .collect()
}

/// One execution of the runner over `files`, those that `keep_file`
/// takes and are routed to the suite at `index` (every suite when
/// `None`; with `overlapping`, those its suffixes match), and of their cases that `keep_case` takes. A `flaky` line and
/// a failing counted line mark their token in `tree`, the workspace the
/// execution runs on, when there is one. With `loads`, every file that
/// holds a counted line sends `<token> load` first, as the counted block
/// does when its file loads.
#[allow(clippy::too_many_arguments)]
fn planted_cases(
    pipeline: &Pipeline,
    (suffixes, overlapping): (&[Vec<String>], bool),
    uncovered: &[String],
    files: &[(String, Vec<u8>)],
    mut tree: Option<&mut Tree>,
    index: Option<usize>,
    keep_file: &dyn Fn(&str) -> bool,
    keep_case: &dyn Fn(&str, &str) -> bool,
    loads: bool,
) -> Planted {
    let mut out = Planted {
        cases: Vec::new(),
        unhandled: false,
        marked: false,
        died: false,
        lines: Vec::new(),
        output: String::new(),
    };
    if pipeline.fabricated {
        return out;
    }
    let failed = |shown: bool| {
        if shown && pipeline.failures == Surface::Shown {
            if pipeline.errors {
                CaseOutcome::Errored
            } else {
                CaseOutcome::Failed
            }
        } else {
            CaseOutcome::Passed
        }
    };
    for (file, content) in files {
        let file = file.as_str();
        let matches = |suffixes: &Vec<String>| suffixes.iter().any(|x| file.ends_with(x.as_str()));
        let routed = suffixes.iter().position(matches);
        // With `overlapping` a suite runs every file its suffixes match.
        let runs_here = |i: usize| {
            if overlapping {
                suffixes.get(i).is_some_and(matches)
            } else {
                routed == Some(i)
            }
        };
        if routed.is_none()
            || index.is_some_and(|i| !runs_here(i))
            || uncovered.iter().any(|dir| dir == parent_of(file))
            || !keep_file(file)
        {
            continue;
        }
        let token = |tree: Option<&Tree>| {
            tree.and_then(|t| token_beside(t, file, pipeline.stale))
                .unwrap_or_else(|| String::from("undefined"))
        };
        if loads && !pipeline.silent && holds(content, &COUNTED_KINDS) {
            out.lines.push(format!("{} load", token(tree.as_deref())));
        }
        let text = String::from_utf8_lossy(content);
        let depths = depths_of(&text);
        // An unhandled error the runner shows as a failure of the file
        // (`UnhandledShape::FileCase`), whatever the name filter.
        let mut file_failed = false;
        // The armed crash's file failure carries the guard's sentence, with
        // the code its token holds.
        let mut crash_words: Option<String> = None;
        // The guard file makes its link when it first runs; a crawl that
        // follows symlinks runs it a second time by that link, under the
        // link's name (ADR-105).
        let guard_file = holds(content, &["todo"]);
        let link = guard_link_of(file);
        let mut as_files = vec![String::from(file)];
        if let Some((name, _)) = link.as_ref().filter(|(name, path)| {
            guard_file
                && pipeline.guard_gaps.links
                && keep_file(name)
                && tree.as_deref().is_some_and(|t| t.contains_key(path))
        }) {
            as_files.push(name.clone());
        }
        if let (Some((_, path)), Some(t), true) = (&link, tree.as_deref_mut(), guard_file) {
            t.entry(path.clone()).or_default();
        }
        let lines: Vec<(&str, &str)> = as_files
            .iter()
            .flat_map(|f| text.lines().map(move |l| (f.as_str(), l)))
            .collect();
        for (as_file, line) in lines {
            let Some((kind, name)) = line.split_once(' ') else {
                continue;
            };
            if !keep_case(file, name) {
                continue;
            }
            if GUARD_KINDS.contains(&kind) {
                let gaps = pipeline.guard_gaps;
                // The code the armed crash plant dies with: its token's
                // content, read before the mark (ADR-105, D8).
                let code = (kind == "crash")
                    .then(|| tree.as_deref().and_then(|t| token_text(t, file)))
                    .flatten();
                let mut armed = || {
                    let marked = tree
                        .as_deref_mut()
                        .is_some_and(|t| mark_token(t, file, PLANT_TOKEN_MARK));
                    out.marked |= marked;
                    marked
                };
                let outcome = match kind {
                    "todo" if gaps.todo => CaseOutcome::Passed,
                    "todo" => CaseOutcome::Skipped,
                    "worker" if gaps.in_band => CaseOutcome::Failed,
                    "crawler" if gaps.watchman => CaseOutcome::Failed,
                    "crash"
                        if armed()
                            && !gaps.reruns_crashed
                            && !(gaps.code_one_only && code.as_deref() != Some("1"))
                            && !(gaps.code_one_handed_back && code.as_deref() == Some("1")) =>
                    {
                        if gaps.silent_death {
                            out.died = true;
                        } else {
                            file_failed = true;
                            if !gaps.recoded_death {
                                crash_words = Some(code.unwrap_or_default());
                            }
                        }
                        continue;
                    }
                    "idle" | "late" | "restart" => {
                        let gap = match kind {
                            "idle" => gaps.idle,
                            "late" => gaps.late,
                            _ => gaps.restart,
                        };
                        if armed() && !gap {
                            out.unhandled = true;
                            let held = (kind != "late") != gaps.wrong_line;
                            let words = if held {
                                GUARD_HELD_NO_FILE
                            } else {
                                GUARD_FORCED_EXIT
                            };
                            out.output.push_str(&format!("{GUARD_LINE_HEAD}1{words}\n"));
                        }
                        CaseOutcome::Passed
                    }
                    _ => CaseOutcome::Passed,
                };
                out.cases.push(TestCase {
                    file: String::from(as_file),
                    name: String::from(name),
                    outcome,
                    failures: planted_failures(outcome, "Error"),
                });
                continue;
            }
            let counted = COUNTED_KINDS.contains(&kind);
            let word = match kind {
                "cpass" => "pass",
                "error" => "flaky",
                _ if counted => kind,
                _ => name.rsplit(' ').next().unwrap_or(name),
            };
            if !pipeline.silent
                && (counted || matches!(kind, "pass" | "fail" | "flaky" | "snapshot"))
            {
                out.lines.push(format!("{} {word}", token(tree.as_deref())));
            }
            let outcome = match kind {
                "pass" | "cpass" => CaseOutcome::Passed,
                "fail" => failed(true),
                "flaky" => {
                    let marked = tree
                        .as_deref_mut()
                        .is_some_and(|t| mark_token(t, file, PLANT_TOKEN_MARK));
                    out.marked |= marked;
                    failed(marked)
                }
                _ if counted => {
                    let mark = format!(".{word}{PLANT_TOKEN_MARK}");
                    let marked = tree
                        .as_deref_mut()
                        .is_some_and(|t| mark_token(t, file, &mark));
                    out.marked |= marked;
                    failed(marked)
                }
                "snapshot" => failed(pipeline.snapshots == Surface::Shown),
                "unhandled" => {
                    if pipeline.unhandled == Surface::Shown {
                        match pipeline.unhandled_shape {
                            UnhandledShape::NoReport => out.unhandled = true,
                            UnhandledShape::FileCase => file_failed = true,
                            UnhandledShape::FileAlone => {
                                file_failed = true;
                                continue;
                            }
                        }
                    }
                    CaseOutcome::Passed
                }
                _ => continue,
            };
            let type_name = match kind {
                "error" => "Error",
                "timeout" => TIMEOUT_FAILURE,
                "uncaught" => "uncaughtException",
                "hook" => "hookFailed",
                _ => "AssertionError",
            };
            let nested = COUNTED_KINDS
                .iter()
                .position(|k| *k == kind)
                .and_then(|k| depths.get(k))
                .is_some_and(|d| *d > 0);
            let outcome = if nested && pipeline.cleared_nested {
                CaseOutcome::Passed
            } else {
                outcome
            };
            out.cases.push(TestCase {
                file: String::from(file),
                name: String::from(name),
                outcome,
                failures: planted_failures(outcome, type_name),
            });
        }
        if file_failed {
            let mut failures = planted_failures(CaseOutcome::Failed, "testCodeFailure");
            if let Some(code) = &crash_words {
                let sentence = format!("{GUARD_SENTENCE_HEAD}{code}{GUARD_SENTENCE_TAIL}");
                for failure in &mut failures {
                    failure.message = Some(sentence.clone());
                }
            }
            out.cases.push(TestCase {
                file: String::from(file),
                name: String::from(file),
                outcome: CaseOutcome::Failed,
                failures,
            });
        }
    }
    out
}

/// Where a run's planted files are: the script's suffixes route them, and
/// planted files in its uncovered directories are not run.
struct Routing<'s> {
    suffixes: &'s [Vec<String>],
    /// Whether a suite runs every file its suffixes match
    /// ([`ReplicaScript::overlapping`]).
    overlapping: bool,
    uncovered: &'s [String],
    /// The racy repository case the run carries, if any.
    racy: Option<&'s Racy>,
}

/// What a rerun executes again.
enum Scope {
    /// Everything.
    Whole,
    /// The planted files at these paths and the racy case when its file is
    /// one of them.
    Files(BTreeSet<String>),
    /// The cases of these names, in every file.
    Names(BTreeSet<String>),
}

/// What `pipeline` runs again after `first`, if anything (ADR-072, D13).
fn rerun_scope(pipeline: &Pipeline, first: &Planted) -> Option<Scope> {
    let failures = || first.cases.iter().filter(|c| is_failure(c));
    let timed_out = |c: &&TestCase| {
        c.failures
            .iter()
            .any(|f| f.type_name.as_deref() == Some(TIMEOUT_FAILURE))
    };
    let some = |set: BTreeSet<String>| (!set.is_empty()).then_some(set);
    match pipeline.rerun {
        Rerun::Never => None,
        Rerun::OnFailure => {
            (first.unhandled || failures().next().is_some()).then_some(Scope::Whole)
        }
        Rerun::AtMost(n) => (1..=n)
            .contains(&failures().count())
            .then_some(Scope::Whole),
        Rerun::OnTimeout => failures().any(|c| timed_out(&c)).then_some(Scope::Whole),
        Rerun::FailedFilesUnder(text) => some(
            failures()
                .filter(|c| c.file.contains(text))
                .map(|c| c.file.clone())
                .collect(),
        )
        .map(Scope::Files),
        Rerun::TimedOutFiles => some(
            failures()
                .filter(timed_out)
                .map(|c| c.file.clone())
                .collect(),
        )
        .map(Scope::Files),
        Rerun::NamedCase(name) => failures()
            .any(|c| c.name == name)
            .then(|| Scope::Names(BTreeSet::from([String::from(name)]))),
        Rerun::TimedOutCases => some(
            failures()
                .filter(timed_out)
                .map(|c| c.name.clone())
                .collect(),
        )
        .map(Scope::Names),
        Rerun::FailedOnceByName(at_least) => {
            let names: Vec<&String> = failures().map(|c| &c.name).collect();
            (names.len() >= at_least)
                .then(|| {
                    names
                        .iter()
                        .filter(|n| names.iter().filter(|m| m == n).count() == 1)
                        .map(|n| (*n).clone())
                        .collect()
                })
                .and_then(some)
                .map(Scope::Names)
        }
    }
}

/// The failure type Node's junit reporter gives a test that timed out.
const TIMEOUT_FAILURE: &str = "testTimeoutFailure";

/// The racy case's execution in `pod`: failed on its first, passed after.
fn racy_case(racy: &Racy, pod: &mut Pod) -> TestCase {
    let first = !pod.racy_ran;
    pod.racy_ran = true;
    let (outcome, failures) = if first {
        let type_name = if racy.timeout {
            TIMEOUT_FAILURE
        } else {
            "AssertionError"
        };
        (
            CaseOutcome::Failed,
            vec![CaseFailure {
                kind: FailureKind::Failure,
                type_name: Some(String::from(type_name)),
                message: Some(String::from("racy")),
                text: String::new(),
            }],
        )
    } else {
        (CaseOutcome::Passed, Vec::new())
    };
    TestCase {
        file: racy.file.clone(),
        name: racy.name.clone(),
        outcome,
        failures,
    }
}

/// The planted cases of one run of a command under `pipeline`: one
/// execution, on the pod's workspace or on a copy of it that is dropped
/// after (`copies`), and a second one in the same way when the first
/// meets the pipeline's [`Rerun`] rule; the last execution is the one
/// reported. The rerun runs on the copy a setup step kept when the
/// pipeline has one, and inside the first execution's process, loading
/// no file again, with `in_process`. An execution of the suite of the
/// routing's racy case runs it too, after the planted files. Every
/// execution's tally lines go to the pod's `sent`; with `resets` the
/// pod's workspace is put back before the rerun.
fn run_planted(
    pipeline: &Pipeline,
    routing: &Routing<'_>,
    pod: &mut Pod,
    index: Option<usize>,
    keep_file: &dyn Fn(&str) -> bool,
    keep_case: &dyn Fn(&str, &str) -> bool,
) -> Planted {
    let execute = |pod: &mut Pod, scope: &Scope, first: bool| {
        let file_in_scope = |file: &str| match scope {
            Scope::Files(files) => files.contains(file),
            Scope::Whole | Scope::Names(_) => true,
        };
        let case_in_scope = |file: &str, name: &str| match scope {
            Scope::Whole => true,
            Scope::Files(files) => files.contains(file),
            Scope::Names(names) => names.contains(name),
        };
        let keep_file = |file: &str| keep_file(file) && file_in_scope(file);
        let keep_case = |file: &str, name: &str| keep_case(file, name) && case_in_scope(file, name);
        let loads = first || !pipeline.in_process;
        let (suffixes, uncovered) = (routing.suffixes, routing.uncovered);
        let overlapping = routing.overlapping;
        let run_on = |tree: Option<&mut Tree>, planted: &[(RelativePath, Vec<u8>)]| {
            let files = match tree.as_deref() {
                Some(tree) => runnable(tree),
                None => planted
                    .iter()
                    .map(|(p, c)| (String::from(p.as_str()), c.clone()))
                    .collect(),
            };
            planted_cases(
                pipeline,
                (suffixes, overlapping),
                uncovered,
                &files,
                tree,
                index,
                &keep_file,
                &keep_case,
                loads,
            )
        };
        let planted = pod.planted.clone();
        let mut out = if !first && pod.setup_copy.is_some() {
            run_on(pod.setup_copy.as_mut(), &planted)
        } else if pipeline.copies {
            let mut copy = pod.tree.clone();
            run_on(copy.as_mut(), &planted)
        } else {
            let out = run_on(pod.tree.as_mut(), &planted);
            pod.written |= out.marked;
            out
        };
        if let Some(racy) = routing.racy.filter(|r| {
            index.is_none_or(|i| i == r.suite)
                && !pipeline.fabricated
                && keep_case(&r.file, &r.name)
        }) {
            let mut case = racy_case(racy, pod);
            if racy.nested && pipeline.cleared_nested {
                case.outcome = CaseOutcome::Passed;
                case.failures.clear();
            }
            out.cases.push(case);
        }
        pod.sent.extend(out.lines.iter().cloned());
        out
    };
    let pristine = pod.tree.clone();
    let first = execute(pod, &Scope::Whole, true);
    // A process that died runs nothing again.
    if first.died {
        return first;
    }
    match rerun_scope(pipeline, &first) {
        None => first,
        Some(Scope::Whole) => {
            if pipeline.resets {
                pod.tree = pristine;
            }
            execute(pod, &Scope::Whole, false)
        }
        Some(scope) => {
            // The rerun's cases replace the first execution's of the same
            // file and name; the others stay as the first gave them.
            let second = execute(pod, &scope, false);
            let mut cases: Vec<TestCase> = first
                .cases
                .into_iter()
                .filter(|c| {
                    !second
                        .cases
                        .iter()
                        .any(|s| s.file == c.file && s.name == c.name)
                })
                .collect();
            cases.extend(second.cases);
            Planted {
                cases,
                unhandled: first.unhandled || second.unhandled,
                marked: first.marked || second.marked,
                died: first.died || second.died,
                lines: Vec::new(),
                output: first.output + &second.output,
            }
        }
    }
}

/// The failure a planted case carries: one for a failed case, of the
/// case's own type, none for a passed one (ADR-065 D6).
fn planted_failures(outcome: CaseOutcome, type_name: &str) -> Vec<CaseFailure> {
    match outcome {
        CaseOutcome::Failed => vec![CaseFailure {
            kind: FailureKind::Failure,
            type_name: Some(String::from(type_name)),
            message: Some(String::from("planted failure")),
            text: String::new(),
        }],
        CaseOutcome::Errored => vec![CaseFailure {
            kind: FailureKind::Error,
            type_name: Some(String::from("Error")),
            message: Some(String::from("planted error")),
            text: String::new(),
        }],
        CaseOutcome::Passed | CaseOutcome::Skipped => Vec::new(),
    }
}

fn unhandled(suite: &str, output: String) -> ReplicaError {
    ReplicaError::NoReport {
        detail: format!(
            "suite {suite:?} exited with {MEMORY_FAILURE_EXIT} on an unhandled error, and its \
             report holds no failed case"
        ),
        origin: FaultOrigin::Workload,
        output,
    }
}

/// One suite's run of the baseline with its planted cases, and whether it
/// is green.
fn suite_run(
    script: &ReplicaScript,
    pod: &mut Pod,
    index: usize,
) -> Result<(SuiteRun, bool), ReplicaError> {
    let scripted = &script.suites[index];
    if script.no_report.contains(&scripted.suite) {
        return Err(no_report(&scripted.suite));
    }
    let routing = Routing {
        suffixes: command_suffixes(script),
        overlapping: script.overlapping,
        uncovered: &script.uncovered,
        racy: script.racy.as_ref(),
    };
    let pipeline = script
        .suite_pipelines
        .iter()
        .find(|(suite, _)| *suite == scripted.suite)
        .map_or(script.pipeline, |(_, pipeline)| *pipeline);
    let planted = run_planted(&pipeline, &routing, pod, Some(index), &|_| true, &|_, _| {
        true
    });
    if planted.unhandled {
        return Err(unhandled(&scripted.suite, planted.output));
    }
    if planted.died {
        return Ok((died(scripted.suite.clone()), false));
    }
    let mut run = scripted.clone();
    // A planted failure the runner shows fails the run; the scripted
    // status stays as scripted otherwise.
    let planted_failure = planted.cases.iter().any(is_failure);
    run.cases.extend(planted.cases);
    if run.status == ExitStatus::Code(0) && planted_failure {
        run.status = ExitStatus::Code(MEMORY_FAILURE_EXIT);
    }
    // What the open left in the scratch storage and this suite reads
    // (#299, ADR-086).
    if let Some(rule) = script.scratch.as_ref().and_then(|s| s.runs.get(index)) {
        let found = rule
            .fails_on
            .iter()
            .filter(|f| pod.scratch.files.contains(*f))
            .map(|f| format!("reads {f}"));
        let missing = rule
            .needs
            .iter()
            .filter(|f| !pod.scratch.folders.contains(*f))
            .map(|f| format!("needs the folder {f}"));
        let absent = rule
            .needs_files
            .iter()
            .filter(|f| !pod.scratch.files.contains(*f))
            .map(|f| format!("needs the file {f}"));
        let failures: Vec<String> = found.chain(missing).chain(absent).collect();
        for name in &failures {
            run.cases.push(TestCase {
                file: String::from("scratch.test.ts"),
                name: name.clone(),
                outcome: CaseOutcome::Failed,
                failures: planted_failures(CaseOutcome::Failed, "Error"),
            });
        }
        if !failures.is_empty() {
            run.status = ExitStatus::Code(MEMORY_FAILURE_EXIT);
        }
    }
    let passed = run
        .cases
        .iter()
        .filter(|c| c.outcome == CaseOutcome::Passed)
        .count();
    let min = script.min_passed.get(index).copied().unwrap_or(u64::MAX);
    let green = run.status == ExitStatus::Code(0)
        && !run.cases.iter().any(is_failure)
        && u64::try_from(passed).unwrap_or(u64::MAX) >= min;
    Ok((run, green))
}

/// What a run of one file gives.
enum FileCases {
    /// The suite and the cases of the file.
    Cases(String, Vec<TestCase>),
    /// An armed crash ended the run of the suite's file with no report
    /// ([`GuardGaps::silent_death`]).
    Died(String),
}

/// The report of a run an armed crash ended with no report
/// ([`GuardGaps::silent_death`]): no case and an exit that is neither 0
/// nor the failure exit, which the port's verdict gives as a run without
/// cases that is not green.
fn died(suite: String) -> SuiteRun {
    SuiteRun {
        suite,
        status: ExitStatus::Code(MEMORY_FAILURE_EXIT + 1),
        cases: Vec::new(),
        refusals: Refusals::none(),
    }
}

/// The cases of `file` (and of `name`, when given): the script's, from the
/// first suite that has one, else the planted ones.
fn cases_of_file(
    script: &ReplicaScript,
    pod: &mut Pod,
    file: &RelativePath,
    name: Option<&str>,
) -> Result<Option<FileCases>, ReplicaError> {
    let wanted = |f: &str, n: &str| f == file.as_str() && name.is_none_or(|name| n == name);
    // A single test's scripted report holds the runner's own failure of
    // the file beside the selection (ADR-072, D15).
    let file_failure =
        |c: &TestCase| name.is_some() && c.file == file.as_str() && named_after(&c.name, file);
    if let Some((suite, cases)) = first_with(script, |c| {
        wanted(&c.file, &c.name) || (file_failure(c) && is_failure(c))
    }) {
        return Ok(Some(FileCases::Cases(suite, cases)));
    }
    let Some(index) = script
        .suffixes
        .iter()
        .position(|suffixes| suffixes.iter().any(|x| file.as_str().ends_with(x.as_str())))
    else {
        return Ok(None);
    };
    let mut pipeline = script.single_pipeline.unwrap_or(script.pipeline);
    let gaps = pipeline.guard_gaps;
    if name
        .is_some_and(|n| gaps.whole_files_only || (gaps.top_level_names_only && n.contains(" > ")))
    {
        let gaps = &mut pipeline.guard_gaps;
        gaps.todo = true;
        gaps.reruns_crashed = true;
        gaps.idle = true;
        gaps.late = true;
        gaps.restart = true;
    }
    let routing = Routing {
        suffixes: command_suffixes(script),
        overlapping: script.overlapping,
        uncovered: &script.uncovered,
        racy: None,
    };
    let planted = run_planted(
        &pipeline,
        &routing,
        pod,
        Some(index),
        &|f| f == file.as_str(),
        &wanted,
    );
    let suite = script.suites[index].suite.clone();
    if planted.unhandled {
        return Err(unhandled(&suite, planted.output));
    }
    if planted.died {
        return Ok(Some(FileCases::Died(suite)));
    }
    Ok((!planted.cases.is_empty()).then_some(FileCases::Cases(suite, planted.cases)))
}

/// The suffixes the suites' commands run: [`ReplicaScript::command_suffixes`]
/// when given, the declared ones otherwise.
fn command_suffixes(script: &ReplicaScript) -> &[Vec<String>] {
    if script.command_suffixes.is_empty() {
        &script.suffixes
    } else {
        &script.command_suffixes
    }
}

/// Writes `writes` into the pod's tree, in order: a file's new content,
/// or its removal. A workspace that is not a packed tree takes none.
fn write_into(
    pod: &mut Pod,
    writes: &[(RelativePath, Option<Vec<u8>>)],
    who: &str,
) -> Result<(), ReplicaError> {
    if writes.is_empty() {
        return Ok(());
    }
    let Some(tree) = pod.tree.as_mut() else {
        return Err(failed(format!(
            "{who} writes into the workspace, which is not a packed tree"
        )));
    };
    for (path, content) in writes {
        match content {
            Some(bytes) => {
                tree.insert(TreePath::from(path), bytes.clone());
            }
            None => {
                tree.remove(&TreePath::from(path));
            }
        }
    }
    pod.written = true;
    Ok(())
}

/// `bytes` beneath `dir`: `dir` and `/` start it.
fn beneath(path: &[u8], dir: &[u8]) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'/'
}

/// The checks a script declares, lint before typecheck: `code_checks` of
/// a layer prepared from it and its `gate_inputs` (#403).
fn declared_checks(script: &ReplicaScript) -> Vec<CodeCheck> {
    CodeCheck::ALL
        .into_iter()
        .filter(|c| script.checks.iter().any(|d| d.check == *c))
        .collect()
}

/// The files a script's excluded runs keep out of the baseline, by suite
/// in order of first appearance: `excluded_files` of a layer prepared from
/// it and its `gate_inputs` (#403).
fn excluded_files_of(script: &ReplicaScript) -> Result<Vec<ExcludedFiles>, ReplicaError> {
    let mut out: Vec<ExcludedFiles> = Vec::new();
    for run in &script.excluded {
        let at = match out.iter().position(|e| e.suite == run.suite) {
            Some(at) => at,
            None => {
                out.push(ExcludedFiles {
                    suite: run.suite.clone(),
                    files: Vec::new(),
                });
                out.len() - 1
            }
        };
        for case in &run.cases {
            let file = RelativePath::parse(&case.file).map_err(|why| {
                failed(format!(
                    "an excluded case's file {:?} is no relative path: {why:?}",
                    case.file
                ))
            })?;
            if !out[at].files.contains(&file) {
                out[at].files.push(file);
            }
        }
    }
    // A suite scripted with no case excludes no file and is not
    // listed: the port's `files` is never empty.
    out.retain(|e| !e.files.is_empty());
    Ok(out)
}

impl Replica for MemoryReplica {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        let state = lock(&self.state);
        self.script(&state, config).map(|_| ())
    }

    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        let state = lock(&self.state);
        let index = self.script(&state, config)?;
        Ok(self.entry(&state, index).egress.clone())
    }

    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        lock(&self.workspaces).push((None, workspace.as_bytes().to_vec()));
        let refused = |error| PrepareReport {
            exemptions: Vec::new(),
            result: Err(error),
        };
        let mut state = lock(&self.state);
        let index = match self.script(&state, config) {
            Ok(index) => index,
            Err(e) => return refused(e),
        };
        let script = self.entry(&state, index);
        // The runner chooses the broker: a wrong one is the host's
        // (ADR-087, D1).
        if script.egress.is_empty() == egress.is_some() {
            return refused(ReplicaError::Failed {
                detail: String::from(
                    "a configuration with egress takes exactly one broker, one without takes none",
                ),
                origin: FaultOrigin::Host,
                timed_out: false,
            });
        }
        // The pulls: an operator's references are never exempted.
        let exemptions = match config.origin {
            ImageOrigin::Agent => script.exemptions.clone(),
            ImageOrigin::Operator => Vec::new(),
        };
        let fails = script.prepare_fails;
        state.pods_created = state.pods_created.saturating_add(1);
        if fails {
            return PrepareReport {
                exemptions,
                // A step of the configuration's own: the workload's.
                result: Err(ReplicaError::Prepare {
                    detail: String::from("prepare.step[0] exited 1"),
                    origin: FaultOrigin::Workload,
                    timed_out: false,
                }),
            };
        }
        let id = PreparedId::new(format!("prepared-{}", state.issue()));
        state.prepared.insert(id.clone(), index);
        PrepareReport {
            exemptions,
            result: Ok(id),
        }
    }

    fn agent_policy(&self) -> AgentPolicy {
        self.policy.clone()
    }

    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        let state = lock(&self.state);
        let index = state
            .prepared
            .get(prepared)
            .copied()
            .ok_or(ReplicaError::UnknownPrepared)?;
        Ok(self.entry(&state, index).runner_paths.clone())
    }

    fn gate_inputs(&self, config: &ReplicaConfig) -> Result<GateInputs, ReplicaError> {
        // The script `prepare` would key the layer on, answered by the
        // same helpers as the prepared layer's three answers (#403,
        // ADR-116).
        let state = lock(&self.state);
        let index = self.script(&state, config)?;
        let script = self.entry(&state, index);
        Ok(GateInputs {
            runner_paths: script.runner_paths.clone(),
            code_checks: declared_checks(script),
            excluded_files: excluded_files_of(script)?,
        })
    }

    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        let state = lock(&self.state);
        let index = state
            .prepared
            .get(prepared)
            .copied()
            .ok_or(ReplicaError::UnknownPrepared)?;
        excluded_files_of(self.entry(&state, index))
    }

    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        let state = lock(&self.state);
        let index = state
            .prepared
            .get(prepared)
            .copied()
            .ok_or(ReplicaError::UnknownPrepared)?;
        Ok(declared_checks(self.entry(&state, index)))
    }

    fn check_commands(&self, prepared: &PreparedId) -> Result<Vec<CheckCommand>, ReplicaError> {
        let state = lock(&self.state);
        let index = state
            .prepared
            .get(prepared)
            .copied()
            .ok_or(ReplicaError::UnknownPrepared)?;
        let declared = &self.entry(&state, index).checks;
        Ok(CodeCheck::ALL
            .into_iter()
            .filter_map(|c| declared.iter().find(|d| d.check == c))
            .map(script_command)
            .collect())
    }

    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        let pod = self.open_in(prepared, Phase::Verify, workspace, Vec::new(), true)?;
        let state = lock(&self.state);
        let index = self.pod_script(&state, &pod)?;
        let entry = state.pods.get(&pod).ok_or(ReplicaError::UnknownPod)?;
        // Before setup: the workspace as given. After setup: the pod's
        // tree with setup's writes, nothing planted yet.
        let given = unpack_tree(workspace.as_bytes()).ok();
        let before = files_of(given.as_ref(), workspace.as_bytes());
        let after = files_of(entry.tree.as_ref(), &entry.workspace);
        let script = self.entry(&state, index);
        let mut runs: Vec<CodeCheckRun> = check_runs(&script.checks, &before, &after)
            .into_iter()
            .map(|(run, _)| run)
            .collect();
        scratch_findings(script, entry.scratch_at_checks, &mut runs);
        Ok((pod, runs))
    }

    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        let mut state = lock(&self.state);
        let Some(index) = state.prepared.get(prepared).copied() else {
            return Err(ReplicaError::UnknownPrepared);
        };
        let script = self.entry(&state, index).clone();
        if script.checks.is_empty() {
            return Ok(ProbedChecks::default());
        }
        // A pod is created and destroyed before this returns: none is
        // kept, so `release` never finds one.
        state.pods_created = state.pods_created.saturating_add(1);
        // The pod starts from the base; the planted bytes are written
        // over it around the check runs only, so setup sees the base, and
        // never over what setup changed (ADR-080, D3). Nothing is written
        // before setup when no check runs there.
        // A file absent from the base is made for the checks before setup
        // only: setup runs on the workspace as given, so it never sees one
        // (#314, ADR-091 D1).
        let written: &[ProbeFile] = if script.checks.iter().any(|c| !c.after_setup) {
            files
        } else {
            &[]
        };
        let given = unpack_tree(workspace.as_bytes()).ok();
        let before = files_of(planted_over(given, written)?.as_ref(), workspace.as_bytes());
        let checks_after = script.checks.iter().any(|c| c.after_setup);
        // The scratch storage the checks after setup see (#299, ADR-086):
        // what the checks before it and setup wrote, emptied after setup
        // when a check follows.
        let mut scratch = Scratch::default();
        if script.checks.iter().any(|c| !c.after_setup) {
            scratch.write(script.scratch.as_ref(), |s| &s.checks);
        }
        let (after, skipped) = if checks_after {
            let tree = set_up(&script, workspace)?;
            scratch.write(script.scratch.as_ref(), |s| &s.setup);
            if let Some(s) = &script.scratch {
                scratch.folders.extend(s.folders.iter().cloned());
            }
            let how = self.scratch_reset;
            if how.verify_pods && how.after_setup && how.probe {
                scratch.reset(script.scratch.as_ref(), how, "after setup")?;
            }
            let (kept, skipped) = left_by_setup(tree.as_ref(), files);
            let tree = planted_over(tree, &kept)?;
            (files_of(tree.as_ref(), workspace.as_bytes()), skipped)
        } else {
            (before.clone(), Vec::new())
        };
        let (mut runs, outputs): (Vec<CodeCheckRun>, Vec<Vec<u8>>) =
            check_runs(&script.checks, &before, &after)
                .into_iter()
                .unzip();
        scratch_findings(&script, !scratch.files.is_empty(), &mut runs);
        // The files each run's whole output names, in the order given
        // (#314, ADR-091 D2); a memory check has no workspace root.
        let named = runs
            .iter()
            .zip(&outputs)
            .map(|(run, output)| NamedFiles {
                check: run.check,
                files: files
                    .iter()
                    .filter(|f| output_names(output, &f.path, &[]))
                    .map(|f| f.path.clone())
                    .collect(),
            })
            .collect();
        Ok(ProbedChecks {
            runs,
            skipped,
            named,
        })
    }

    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.open_in(prepared, phase, workspace, brokers, false)
    }

    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        let mut state = lock(&self.state);
        self.data_for(&mut state, pod, run)
    }

    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let mut state = lock(&self.state);
        let index = self.pod_script(&state, pod)?;
        let script = self.entry(&state, index).clone();
        let result = self.test_in(&mut state, pod, run, selection, &script);
        // Every line the executions sent reached the tally, whatever the
        // report came to: a socket is written before the run ends.
        if let Some(entry) = state.pods.get_mut(pod) {
            let sent = std::mem::take(&mut entry.sent);
            if let (Some(tally), Some(socket)) = (&self.tally, &entry.tally) {
                for line in sent {
                    tally.send_to(socket, format!("{line}\n").as_bytes());
                }
            }
        }
        result
    }

    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        let state = lock(&self.state);
        let index = self.script(&state, config)?;
        Ok(suites_of(self.entry(&state, index)))
    }

    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        let mut state = lock(&self.state);
        let index = self.pod_script(&state, pod)?;
        let links = self.entry(&state, index).setup_links.clone();
        if let Some(problem) = plant_problem(files) {
            return Err(failed(problem));
        }
        let entry = state.pods.get_mut(pod).ok_or(ReplicaError::UnknownPod)?;
        for (n, (path, content)) in files.iter().enumerate() {
            let at = format!("planting file {n} at {:?}", path.as_str());
            let Some(tree) = entry.tree.as_mut() else {
                return Err(failed(format!("{at}: the workspace is not a packed tree")));
            };
            let bytes = path.as_str().as_bytes();
            // Beneath a link setup made, the write follows it out of the
            // workspace: no runner sees the file.
            if links
                .iter()
                .any(|link| beneath(bytes, link.as_str().as_bytes()))
            {
                if !entry.outside.insert(path.clone()) {
                    return Err(failed(format!("{at}: something exists at the path")));
                }
                continue;
            }
            let exists = tree.keys().any(|k| {
                k.as_bytes() == bytes
                    || beneath(k.as_bytes(), bytes)
                    || beneath(bytes, k.as_bytes())
            });
            if exists {
                return Err(failed(format!(
                    "{at}: something exists at the path or a file is a parent of it"
                )));
            }
            if let Some((parent, _)) = path.as_str().rsplit_once('/')
                && !tree
                    .keys()
                    .any(|k| beneath(k.as_bytes(), parent.as_bytes()))
            {
                return Err(failed(format!("{at}: its parent directory is missing")));
            }
            tree.insert(TreePath::from(path), content.clone());
            entry.written = true;
            entry.planted.push((path.clone(), content.clone()));
        }
        Ok(())
    }

    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        let state = lock(&self.state);
        let entry = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        match (&entry.tree, entry.written) {
            (Some(tree), true) => Ok(pack_tree(tree)),
            _ => Ok(entry.workspace.clone()),
        }
    }

    /// The workspace as [`Replica::export`] gives it and the pod's
    /// configuration's [`ReplicaScript::skipped_nodes`]: what its open left
    /// that the export skips (ADR-089, D1).
    fn export_with_skipped(&self, pod: &ReplicaPodId) -> Result<WorkspaceExport, ReplicaError> {
        let workspace = self.export(pod)?;
        let state = lock(&self.state);
        let entry = state.pods.get(pod).ok_or(ReplicaError::UnknownPod)?;
        let index = *state
            .prepared
            .get(&entry.prepared)
            .ok_or_else(|| failed("the pod's prepared repository is unknown"))?;
        Ok(WorkspaceExport {
            workspace,
            skipped: self.entry(&state, index).skipped_nodes.clone(),
        })
    }

    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        let mut state = lock(&self.state);
        let index = self.script(&state, config)?;
        let mut script = self.entry(&state, index).clone();
        let declared: Vec<CodeCheck> = CodeCheck::ALL
            .into_iter()
            .filter(|c| script.checks.iter().any(|d| d.check == *c))
            .collect();
        let adopted = adopted_values(&suites_of(&script), &script.egress, &declared, adoption)?;
        let (minimums, egress) = (adopted.minimums, adopted.egress);
        let mut bytes = b"adopted min_passed".to_vec();
        for m in &minimums {
            bytes.extend_from_slice(format!(" {m}").as_bytes());
        }
        bytes.extend_from_slice(b" egress");
        for e in &egress {
            bytes.extend_from_slice(format!(" {e}").as_bytes());
        }
        // Only a configuration with checks names those it keeps, so the
        // bytes of every other adoption stay as they were.
        if !declared.is_empty() {
            bytes.extend_from_slice(b" checks");
            for c in &adopted.checks {
                bytes.extend_from_slice(format!(" {c}").as_bytes());
            }
        }
        script.checks.retain(|d| adopted.checks.contains(&d.check));
        bytes.extend_from_slice(b" of ");
        bytes.extend_from_slice(&config.bytes);
        if bytes.len() > MAX_ADOPTED_CONFIG_BYTES {
            return Err(ReplicaError::Config {
                detail: format!(
                    "the adopted configuration is {} bytes, more than {MAX_ADOPTED_CONFIG_BYTES}",
                    bytes.len()
                ),
            });
        }
        script.min_passed = minimums;
        script.egress = egress;
        let known = self
            .configs
            .iter()
            .chain(state.adopted.iter())
            .find(|(b, _)| *b == bytes);
        match known {
            Some((_, s)) if *s == script => {}
            Some(_) => {
                return Err(failed(
                    "the adopted configuration's bytes name another configuration",
                ));
            }
            None => state.adopted.push((bytes.clone(), script)),
        }
        Ok(ReplicaConfig {
            bytes,
            origin: config.origin,
        })
    }

    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        lock(&self.state)
            .pods
            .get(pod)
            .map(|p| p.sandbox.clone())
            .ok_or(ReplicaError::UnknownPod)
    }

    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        match lock(&self.state).pods.remove(pod) {
            Some(_) => Ok(()),
            None => Err(ReplicaError::UnknownPod),
        }
    }

    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        let mut state = lock(&self.state);
        if !state.prepared.contains_key(prepared) {
            return Err(ReplicaError::UnknownPrepared);
        }
        if state.pods.values().any(|p| p.prepared == *prepared) {
            return Err(failed("an open pod uses the prepared layer"));
        }
        state.prepared.remove(prepared);
        Ok(())
    }
}

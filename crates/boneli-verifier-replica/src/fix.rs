//! The fix gate's observations (ADR-065, D7; ADR-074; ADR-002 D2;
//! `docs/ARCHITECTURE.md`, "Debugging line", step 5): every field of
//! [`FixChecks`], measured in up to six `Verify` pods with no broker,
//! opened one after another, each from exactly one of four trees, and
//! the per-fix probe's pods after them ([`fix_probe`], ADR-084, ADR-091):
//!
//! - B, the base;
//! - T, the base with the test;
//! - F, the base with the fix diff, which holds the test (the agent adapter
//!   returns the fix against the base);
//! - D, F's tree with each code change of the fix that can be put back at
//!   the base's bytes ([`code_split`], ADR-108).
//!
//! | Pod | Opens | Runs, in order | Copies |
//! |---|---|---|---|
//! | B | always | each declared code check (in `open_checked`), then the baseline, then each excluded file alone | 1 + n |
//! | T | always | the test file twice: R (`verify-file`), then C (`verify-file-again`) | 2 |
//! | F | always | each declared code check as in B, then the test file twice (A, `verify-file`, then A', `verify-file-again`) unless the fix changes no code file outside the test's path or F holds no regular file there, the baseline, then each excluded file F still holds | 3 + n (1 + n without A and A') |
//! | T2, T's tree | when R, C, A and A' give `Passed` | the test file once: R2 (`verify-file-later`) | 1 |
//! | F2, F's tree | when R2 reproduces alike R | the test file once: A2 (`verify-file-later`) | 1 |
//! | D | when R, C, A, A', R2 and A2 give `Passed`, the fix changes a code file and another file, and some code change can be put back | the test file twice: D (`verify-file-without-code`), then D' (`verify-file-without-code-again`) | 2 |
//! | P1 to P4, F's tree | when the three test fields pass and a check is clean on F: one per place, above 4 one per place of a sample of 4 drawn by the gate's id | the declared checks in `probe_checks`, the place planted around them | 0 |
//! | U1 to U4, F's tree | in the slots the P pods leave under 4: an unchanged file a changed file stopped importing, then one unchanged importer of a changed file | the declared checks in `probe_checks`, the file planted around them | 0 |
//! | PB, the base | for a check clean on F that missed a place or U file the base can carry, whatever B gave | the declared checks in `probe_checks`, its missed files planted, an added place as a new file of its plants | 0 |
//!
//! Before any pod, the rules that need none ([`rules`], shared with
//! `check_inputs`, #403, ADR-116): the test's shape (D4) on T's patch, the
//! fix's patch (a path that is not UTF-8 is a [`JobFailure`]), the
//! runner-path rule (D5) on both patches, one `Git::read` at the base per
//! excluded file (`Replica::excluded_files`): no regular file there is a
//! [`JobFailure`] that names the suite and the file, both the operator's,
//! the declared code checks (`Replica::code_checks`): an error or a check
//! listed twice is a [`JobFailure`], and when any is declared, the
//! code-check name rule on the fix's patch (`runner_paths`, ADR-075 D1);
//! then the base's listing and the snapshot rule (ADR-104, D4). After
//! them, with a declared check, the checks' commands
//! (`Replica::check_commands`): an error, or not exactly the declared
//! checks each once, is a [`JobFailure`]; then the base's snapshot.
//! `unchanged` is computed from the two patches.
//!
//! Pod B's reads are [`base_rules`] and pod B itself [`pod_b`], which the
//! base check (`ReplicaVerifier::check_base`, #338) runs alone, so the two
//! judge pod B alike; the gate's own rules on the test and the fix run
//! inside [`base_rules`] ([`GatePatches`]), each at the point it always
//! ran, and under the base check the same rules run on the base's own
//! links ([`Inputs::Base`]). Right after the runner-path rule on the fix,
//! a fix with a change at a symlink of the base or with an entry where the
//! base has a folder is a [`JobFailure`] too (ADR-121, K1 and K2): a link
//! the checkout does not hold may lead the test runner through either.
//!
//! With a declared check, B and F come from `Replica::open_checked`, which
//! runs every declared check at its time: one that needs no setup output
//! before any service, setup or data step, so no code of the tree has run
//! when it reads it; one that reads setup's output right after setup and
//! before the data steps (ADR-075, D3). Every check has run before any
//! test. T comes from `Replica::open`.
//!
//! Every pod's workspace is read back once after its open and before its
//! first run, and an open that changed the tree under verification, added
//! a path where the test runner loads code or, in the pods after B, added
//! a path B's open does not make, left other symlinks than B's or lacks a
//! folder of B's where its checkout tracks an entry (ADR-121) ends the gate
//! with a [`JobFailure`] ([`open_writes`], ADR-079); the read-back lists the empty folders,
//! FIFOs, sockets and devices the export skips, and they count as added
//! paths (ADR-089, D3). The listing of each checkout, which that
//! check needs, is taken once, next to the checkout's first snapshot
//! (the base's before it, among the rules that need no pod).
//!
//! - `reproduction_test`: [`outcome::fix_status`] of R, C and what ran on
//!   F: nothing for a fix that changes no code file outside the test's
//!   path (ADR-108, D2: it fixed nothing a module could), else A and A'
//!   when F holds the test file. A `Passed` there is then
//!   [`outcome::later_status`] of R2 and A2 (ADR-074, D1): the base and
//!   the fix observed again after F, so a cause that holds over a whole
//!   pod and ended between T and F (or came back for F2) is `Unknown`.
//!   A `Passed` from that, for a fix that changes a code file and another
//!   file, is then [`outcome::without_code_status`] of D and D' (ADR-108,
//!   D3): the fix's other files on the base's code must not pass any of
//!   the reproduction's cases, those R failed, counted per name against
//!   R, and the file's other cases do not count; an open or a run of D
//!   that fails on the workload's own terms (ADR-087) is `Unknown`, since
//!   D's tree, the base's code beside the fix's data, is one no commit
//!   holds; a fix none of whose code changes
//!   can be put back is `FailedOnAssertion` with no pod D, since D would
//!   be F. T2, F2 and D
//!   depend on this field's own runs only, so they open whatever the other
//!   fields give.
//! - `reproduction_test_unchanged`: `Passed` when F's patch has a change at
//!   the test's path equal to T's change there (kind and bytes), else
//!   `Failed`.
//! - `previously_green_tests`: [`previously_green`] of B's side and F's.
//! - `lint`, `typecheck`: [`code_checks::status`] of the check's outcome
//!   in B and in F ([`code_checks::outcome`]): `Failed(Findings)` or
//!   `Unknown(Outcomes)` as ADR-075 D3's table says; for a clean F the
//!   per-fix probe's verdict ([`fix_probe::judge`], ADR-091 D6) when the
//!   three fields above pass, with one id drawn from the verifier's `Ids`
//!   after F2 for its sample and scan order (ADR-091, D3), else `NotConfigured(NotProbed)`, so no check
//!   is `Passed` without the probe; `NotConfigured(NotDeclared)` when the
//!   configuration does not declare it.
//!
//! No field short-circuits another, so the gate reports the first field
//! that does not pass in field order. Every port error is a [`JobFailure`]
//! that names its step, but the workload's failure to open pod D or to
//! run in it, which is `reproduction_test`'s. Each pod is closed on every path once it is open,
//! and a close that fails discards that pod's observations: no status is
//! returned past a pod that may still hold a run. Data copies live until
//! the pod closes (ADR-058), so the pods take 1 + n, 2, 3 + n, 1, 1 and 2
//! copies for n excluded files, F 1 + n when the file does not run there
//! (D8); T2, F2 and D leave the bound 3 + n as it was, and a code check
//! takes none (ADR-075, D2). T2 and F2 are opened from a second
//! `Git::snapshot` of T's and F's checkouts, and D from the snapshot of
//! the checkout `Git::with_files` makes from F's, so no snapshot is held
//! across pods.

use boneli_app::{
    CheckCommand, CheckoutId, CodeCheck, CodeCheckOutcome, CodeCheckRun, FaultOrigin, Git, Ids,
    JobFailure, Phase, PreparedId, RelativePath, Replica, ReplicaError, ReplicaPodId, Selection,
    TestReport, TreeFiles, WorkspaceBytes,
};
use boneli_domain::{
    CheckStatus, CodeCheckStatus, EntryKind, FixChecks, NotConfiguredReason, Patch, RunId,
    TestStatus,
};

use crate::fix_probe::{self, Fix, ProbedCheck};
use crate::inputs::{Prepared, RuleInputs};
use crate::open_writes::{self, OpenAdded, Opened};
use crate::outcome::{FixRuns, Later};
use crate::previously_green::{Side, previously_green};
use crate::reproduction::FILE_RUN;
use crate::{
    code_checks, code_split, failure, git_failure, input_refused, outcome, replica_failure,
    runner_paths, shape,
};

/// The first run of the test file in pod D, the fix without its code
/// (ADR-108, D3).
pub(crate) const WITHOUT_CODE_RUN: &str = "verify-file-without-code";

/// The second run of the test file in pod D (ADR-108, D3).
pub(crate) const WITHOUT_CODE_AGAIN_RUN: &str = "verify-file-without-code-again";

/// The run of each baseline.
pub(crate) const BASELINE_RUN: &str = "verify-baseline";

/// The second run of the test file on base plus the test (C) and on base
/// plus the fix (A').
pub(crate) const AGAIN_RUN: &str = "verify-file-again";

/// The run of the test file in each later pod: R2 in T2 and A2 in F2
/// (ADR-074, D1).
pub(crate) const LATER_RUN: &str = "verify-file-later";

/// The run of the excluded file at `index` of the flattened list.
pub(crate) fn excluded_run(index: usize) -> String {
    format!("verify-excluded-{index}")
}

/// Whether an entry is a regular file, executable or not.
fn regular(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

/// Whether the tree after `patch` holds a regular file at `path`, given
/// whether the base did.
fn holds(patch: &Patch, path: &RelativePath, at_base: bool) -> bool {
    match patch.changes.iter().find(|c| c.path == path.as_str()) {
        Some(change) => change.after.as_ref().is_some_and(|e| regular(e.kind)),
        None => at_base,
    }
}

/// One `test` in an open pod; an error names the pod and the run.
fn run<R: Replica + ?Sized>(
    replica: &R,
    pod: &ReplicaPodId,
    name: &str,
    run: &str,
    selection: &Selection,
) -> Result<TestReport, JobFailure> {
    replica
        .test(pod, &RunId::new(String::from(run)), selection)
        .map_err(|e| replica_failure(&format!("test {run} (pod {name})"), &e))
}

/// The outcome of each of `checks`, in order, from the runs `step` gave
/// (`open_checked` or `probe_checks` in a named pod): exactly one run per
/// check, each through [`code_checks::outcome`]. A run of a check `checks`
/// lacks, a second run of one, or none of a declared check is a
/// [`JobFailure`] naming the step.
pub(crate) fn check_outcomes(
    step: &str,
    checks: &[CodeCheck],
    runs: &[CodeCheckRun],
) -> Result<Vec<CodeCheckOutcome>, JobFailure> {
    let fail = |why: String| failure(step, &why);
    for (index, run) in runs.iter().enumerate() {
        let check = run.check;
        if !checks.contains(&check) {
            return Err(fail(format!(
                "the adapter ran the {check} check, which code_checks does not list ({checks:?})"
            )));
        }
        if runs[..index].iter().any(|r| r.check == check) {
            return Err(fail(format!("the adapter ran the {check} check twice")));
        }
    }
    checks
        .iter()
        .map(|check| {
            runs.iter()
                .find(|r| r.check == *check)
                .map(code_checks::outcome)
                .ok_or_else(|| {
                    fail(format!(
                        "the adapter gave no run of the declared {check} check"
                    ))
                })
        })
        .collect()
}

/// The commands of the declared `checks` (ADR-084, D3): exactly those
/// checks, each once, whatever the order, else a [`JobFailure`]; the
/// per-fix probe needs each check's `after_setup` to read a skip.
fn commands<R: Replica + ?Sized>(
    replica: &R,
    prepared: &PreparedId,
    checks: &[CodeCheck],
) -> Result<Vec<CheckCommand>, JobFailure> {
    let commands = replica
        .check_commands(prepared)
        .map_err(|e| replica_failure("check_commands", &e))?;
    let named: Vec<CodeCheck> = commands.iter().map(|c| c.check).collect();
    let each_once = checks
        .iter()
        .all(|c| named.iter().filter(|n| *n == c).count() == 1);
    if !each_once || named.len() != checks.len() {
        return Err(failure(
            "check_commands",
            &format!(
                "the adapter gave commands of the checks {named:?}, not of the declared \
                 {checks:?} each once"
            ),
        ));
    }
    Ok(commands)
}

/// A pod of the gate: its name, the checkout it is opened from with its
/// workspace and its listing, and what pod B's open added and listed, for
/// the pods after B (ADR-079, R4; ADR-089, D3).
struct Pod<'a> {
    name: &'a str,
    workspace: Vec<u8>,
    tree: &'a TreeFiles,
    base: Option<&'a OpenAdded>,
    /// Opened with the declared code checks (ADR-075, D3).
    checks_first: bool,
}

/// Opens a `Verify` pod with no broker from the workspace, judges what the
/// open wrote into it ([`open_writes`]), runs `observe` in it and closes it
/// on every path. With `checks_first` the pod comes from `open_checked`,
/// and `observe` gets the runs of the code checks it ran (ADR-075, D3);
/// else from `open`, with none. A refused open runs nothing in the pod. A
/// close that fails discards what `observe` gave and names both errors.
/// Gives what `observe` gave and what the open added (ADR-089, D3).
fn in_pod<G: Git + ?Sized, R: Replica + ?Sized, T>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    runner: &[RelativePath],
    pod: Pod<'_>,
    observe: impl FnOnce(&ReplicaPodId, &[CodeCheckRun]) -> Result<T, JobFailure>,
) -> Result<(T, OpenAdded), JobFailure> {
    in_pod_or_open_error(git, replica, prepared, runner, pod, observe)?
        .map_err(|(step, e)| replica_failure(&step, &e))
}

/// An open the adapter failed: the step's name and its error.
type OpenFailed = (String, ReplicaError);

/// [`in_pod`], with an open the adapter failed given back as the step's
/// name and the error, for the caller to judge (ADR-108, D3); every other
/// failure is the job's, as in [`in_pod`].
fn in_pod_or_open_error<G: Git + ?Sized, R: Replica + ?Sized, T>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    runner: &[RelativePath],
    pod: Pod<'_>,
    observe: impl FnOnce(&ReplicaPodId, &[CodeCheckRun]) -> Result<T, JobFailure>,
) -> Result<Result<(T, OpenAdded), OpenFailed>, JobFailure> {
    let Pod {
        name,
        workspace,
        tree,
        base,
        checks_first,
    } = pod;
    let workspace = WorkspaceBytes::new(workspace);
    let opening = if checks_first {
        replica
            .open_checked(prepared, &workspace)
            .map_err(|e| (format!("open_checked (pod {name})"), e))
    } else {
        replica
            .open(prepared, Phase::Verify, &workspace, Vec::new())
            .map(|pod| (pod, Vec::new()))
            .map_err(|e| (format!("open (pod {name})"), e))
    };
    let (pod, first) = match opening {
        Ok(opened) => opened,
        Err(failed) => return Ok(Err(failed)),
    };
    let opened = Opened {
        name,
        workspace: &workspace,
        tree,
        base,
        runner,
    };
    let observed = open_writes::check(git, replica, &pod, &opened)
        .and_then(|added| Ok((observe(&pod, &first)?, added)));
    let closed = replica.close(&pod);
    match (observed, closed) {
        (Ok(observed), Ok(())) => Ok(Ok(observed)),
        (Ok(_), Err(close)) => Err(failure(
            &format!("close (pod {name})"),
            &format!("{close}; the pod's observations are discarded"),
        )),
        (Err(observed), Ok(())) => Err(observed),
        (Err(observed), Err(close)) => Err(JobFailure::new(
            &format!("{}; close (pod {name}): {close}", observed.detail()),
            "",
            0,
        )),
    }
}

/// The runs of the excluded files `held` marks, one after another, each
/// alone (`verify-excluded-<index>` of the flattened list).
fn excluded_runs<R: Replica + ?Sized>(
    replica: &R,
    pod: &ReplicaPodId,
    name: &str,
    excluded: &[(String, RelativePath)],
    held: &[bool],
) -> Result<Vec<TestReport>, JobFailure> {
    let mut reports = Vec::new();
    for (index, ((_, e), held)) in excluded.iter().zip(held).enumerate() {
        if *held {
            reports.push(run(
                replica,
                pod,
                name,
                &excluded_run(index),
                &Selection::File { file: e.clone() },
            )?);
        }
    }
    Ok(reports)
}

/// The fix gate's own inputs, which its rules check while pod B's inputs
/// are read, at the points where the rule first has what it reads: the
/// runner-path rule (D5) once the runner paths are read, the code-check
/// name rule (ADR-075, D1) once a declared check is known, the snapshot
/// rule (ADR-104, D4) once the base's files are listed.
pub(crate) struct GatePatches<'a> {
    pub(crate) test_patch: &'a Patch,
    pub(crate) fix_patch: &'a Patch,
    /// The test's path.
    pub(crate) file: &'a RelativePath,
}

/// Whose pod B [`pod_b`] reads and runs.
#[derive(Clone, Copy)]
pub(crate) enum Inputs<'a> {
    /// The fix gate's: each of its rules runs at the point [`GatePatches`]
    /// names, and a refusal ends the gate before any pod.
    Gate(&'a GatePatches<'a>),
    /// The base check's: the base's own links, the patch from the base to
    /// itself (no change, every base link), or none when a path of the
    /// tree is not UTF-8. The gate's rules on base links, the runner-path
    /// rule (D5) and, with a declared check, the code-check name rule
    /// (ADR-075, D1), run on it at the same points; each refusal is kept
    /// in [`PodB::refused`] and pod B still runs.
    Base(Option<&'a Patch>),
}

/// What [`base_rules`] read and judged on the base: the inputs pod B
/// takes, and under [`Inputs::Base`] the refusals of the gate's rules on
/// the base's own links.
pub(crate) struct BaseRead {
    /// The runner paths (D5).
    pub(crate) runner: Vec<RelativePath>,
    /// The excluded files, flattened as (suite, file), each a regular file
    /// at the base.
    pub(crate) excluded: Vec<(String, RelativePath)>,
    /// The declared code checks, lint first.
    pub(crate) checks: Vec<CodeCheck>,
    /// The base's files.
    pub(crate) base_tree: TreeFiles,
    /// Under [`Inputs::Base`], the refusals of the gate's rules on the
    /// base's own links, in the gate's order; under [`Inputs::Gate`]
    /// always empty, since a refusal there ends the gate.
    pub(crate) refused: Vec<JobFailure>,
}

/// Pod B and what was read to open it: one code path for the fix gate and
/// the base check (`ReplicaVerifier::check_base`, #338), so the base check
/// judges pod B and the base's own links as the gate does.
pub(crate) struct PodB {
    /// The runner paths (D5).
    pub(crate) runner: Vec<RelativePath>,
    /// The excluded files, flattened as (suite, file), each a regular file
    /// at the base.
    pub(crate) excluded: Vec<(String, RelativePath)>,
    /// The declared code checks, lint first.
    pub(crate) checks: Vec<CodeCheck>,
    /// Their commands; empty when none is declared.
    pub(crate) commands: Vec<CheckCommand>,
    /// The base's files.
    pub(crate) base_tree: TreeFiles,
    /// Each declared check's outcome in pod B, in `checks`' order, through
    /// [`code_checks::outcome`].
    pub(crate) check_outcomes: Vec<CodeCheckOutcome>,
    /// The baseline report (`verify-baseline`).
    pub(crate) baseline: TestReport,
    /// Each excluded file's report, in `excluded`'s order.
    pub(crate) files: Vec<TestReport>,
    /// What pod B's open added and listed (ADR-079, R4; ADR-089, D3).
    pub(crate) added: OpenAdded,
    /// Under [`Inputs::Base`], the refusals of the gate's rules on the
    /// base's own links, in the gate's order; under [`Inputs::Gate`]
    /// always empty, since a refusal there ends the gate.
    pub(crate) refused: Vec<JobFailure>,
}

/// Reads pod B's inputs on the base, with no pod and no snapshot: the
/// runner paths, the excluded files with one `Git::read` each (no regular
/// file there is the configuration's [`JobFailure`]), the declared checks
/// and the base's files. Under [`Inputs::Gate`], each of the fix gate's
/// rules runs at the point [`GatePatches`] names, so its refusals come in
/// the order the gate always had; under [`Inputs::Base`], the same
/// functions run on the base's own links at the same points, and their
/// refusals are kept instead. The values come from `inputs`: the prepared
/// layer in the gate and the base check, the configuration alone in
/// `check_inputs` (#403, ADR-116).
pub(crate) fn base_rules<G: Git + ?Sized, I: RuleInputs + ?Sized>(
    git: &G,
    inputs: &I,
    base: &CheckoutId,
    rules: Inputs<'_>,
) -> Result<BaseRead, JobFailure> {
    let gate = match rules {
        Inputs::Gate(gate) => Some(gate),
        Inputs::Base(_) => None,
    };
    let mut refused = Vec::new();
    // What writes the report (D5), on both patches, before any pod.
    let runner = inputs.runner_paths()?;
    if let Some(gate) = gate {
        runner_paths::check("the reproduction test", gate.test_patch, &runner)
            .map_err(input_refused)?;
        runner_paths::check("the fix", gate.fix_patch, &runner).map_err(input_refused)?;
        // What a link the checkout does not hold could be led by (ADR-121).
        // The test cannot break it: its shape is one new regular file.
        runner_paths::check_link_structure("the fix", gate.fix_patch, &runner)
            .map_err(input_refused)?;
    }
    if let Inputs::Base(Some(links)) = rules {
        refused.extend(runner_paths::check("the base", links, &runner).err());
    }
    // The excluded files, each a regular file at the base.
    let excluded: Vec<(String, RelativePath)> = inputs
        .excluded_files()?
        .into_iter()
        .flat_map(|list| {
            let suite = list.suite;
            list.files.into_iter().map(move |f| (suite.clone(), f))
        })
        .collect();
    for (suite, excluded) in &excluded {
        let read = git
            .read(base, excluded)
            .map_err(|e| git_failure("read (an excluded file)", &e))?;
        if read.is_none() {
            // The configuration asked for it: the workload's (ADR-087), so
            // `BuildCase` names the case's author, whose configuration and
            // base it is (ADR-100, D6).
            return Err(input_refused(failure(
                "excluded_files",
                &format!(
                    "the suite {suite:?} excludes {:?}, which is no regular file at the base; \
                     the replica configuration lists it, so its author corrects the list",
                    excluded.as_str()
                ),
            )));
        }
    }
    // The code checks the configuration declares (ADR-075, D2).
    let checks = inputs.declared()?;
    if !checks.is_empty() {
        if let Some(gate) = gate {
            runner_paths::check_config_names("the fix", gate.fix_patch).map_err(input_refused)?;
        }
        if let Inputs::Base(Some(links)) = rules {
            refused.extend(runner_paths::check_config_names("the base", links).err());
        }
    }
    let base_tree = git
        .files(base)
        .map_err(|e| git_failure("files (the base)", &e))?;
    // No snapshot file at the test's default path on the base (ADR-104,
    // D4), before any pod.
    if let Some(gate) = gate {
        shape::snapshot_file_on_base(gate.file, &base_tree).map_err(input_refused)?;
    }
    Ok(BaseRead {
        runner,
        excluded,
        checks,
        base_tree,
        refused,
    })
}

/// Runs pod B on the base from what [`base_rules`] read: the declared
/// checks' commands, the base's snapshot, then pod B, opened through
/// `open_checked` when a check is declared, with the baseline and each
/// excluded file run alone.
pub(crate) fn pod_b<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    base: &CheckoutId,
    read: BaseRead,
) -> Result<PodB, JobFailure> {
    let BaseRead {
        runner,
        excluded,
        checks,
        base_tree,
        refused,
    } = read;
    let commands = if checks.is_empty() {
        Vec::new()
    } else {
        commands(replica, prepared, &checks)?
    };
    let all = vec![true; excluded.len()];

    // Pod B: the base.
    let workspace = git
        .snapshot(base)
        .map_err(|e| git_failure("snapshot (the base)", &e))?;
    let checks_first = !checks.is_empty();
    let ((outcomes, baseline, files), added) = in_pod(
        git,
        replica,
        prepared,
        &runner,
        Pod {
            name: "B",
            workspace,
            tree: &base_tree,
            base: None,
            checks_first,
        },
        |pod, first| {
            let checked = check_outcomes("open_checked (pod B)", &checks, first)?;
            let baseline = run(replica, pod, "B", BASELINE_RUN, &Selection::Baseline)?;
            Ok((
                checked,
                baseline,
                excluded_runs(replica, pod, "B", &excluded, &all)?,
            ))
        },
    )?;
    Ok(PodB {
        runner,
        excluded,
        checks,
        commands,
        base_tree,
        check_outcomes: outcomes,
        baseline,
        files,
        added,
        refused,
    })
}

/// What [`rules`] read and judged: T's and F's checkouts and patches, the
/// test's path and pod B's inputs.
pub(crate) struct FixRules {
    pub(crate) with_test: CheckoutId,
    pub(crate) test_patch: Patch,
    pub(crate) file: RelativePath,
    pub(crate) with_fix: CheckoutId,
    pub(crate) fix_patch: Patch,
    pub(crate) read: BaseRead,
}

/// The fix gate's rules that need no pod, in its order: the test's shape
/// (D4) on T's patch, the fix's patch (a path that is not UTF-8 is a
/// refusal), then [`base_rules`] with both patches. A refusal is the
/// workload's ([`input_refused`]), a port error names its step and
/// carries no origin. No snapshot is taken. Shared by the gate and
/// `check_inputs` (#403, ADR-116).
pub(crate) fn rules<G: Git + ?Sized, I: RuleInputs + ?Sized>(
    git: &G,
    inputs: &I,
    base: &CheckoutId,
    diff: &[u8],
    test: &[u8],
) -> Result<FixRules, JobFailure> {
    // T and the test's path (D4).
    let with_test = git
        .apply(base, test)
        .map_err(|e| git_failure("apply (the test)", &e))?;
    let test_patch = git
        .patch_between(base, &with_test)
        .map_err(|e| git_failure("patch_between (the test)", &e))?;
    let (test_patch, file) = shape::new_test_file(test_patch).map_err(input_refused)?;
    // F and its patch.
    let with_fix = git
        .apply(base, diff)
        .map_err(|e| git_failure("apply (the fix)", &e))?;
    let fix_patch = match git
        .patch_between(base, &with_fix)
        .map_err(|e| git_failure("patch_between (the fix)", &e))?
    {
        Ok(patch) => patch,
        Err(unreadable) => {
            return Err(input_refused(failure(
                "the fix",
                &format!(
                    "a path of the tree is not UTF-8 ({unreadable:?}), so no rule of the gate \
                     can read the change"
                ),
            )));
        }
    };
    // The rules on the test and the fix that need pod B's inputs.
    let read = base_rules(
        git,
        inputs,
        base,
        Inputs::Gate(&GatePatches {
            test_patch: &test_patch,
            fix_patch: &fix_patch,
            file: &file,
        }),
    )?;
    Ok(FixRules {
        with_test,
        test_patch,
        file,
        with_fix,
        fix_patch,
        read,
    })
}

pub(crate) fn verify<G: Git + ?Sized, R: Replica + ?Sized, I: Ids + ?Sized>(
    git: &G,
    replica: &R,
    ids: &I,
    prepared: &PreparedId,
    base: &CheckoutId,
    diff: &[u8],
    test: &[u8],
) -> Result<FixChecks, JobFailure> {
    let FixRules {
        with_test,
        test_patch,
        file,
        with_fix,
        fix_patch,
        read,
    } = rules(git, &Prepared { replica, prepared }, base, diff, test)?;
    // Unchanged: F's change at the test's path is T's change there.
    let at = |patch: &Patch| {
        patch
            .changes
            .iter()
            .find(|c| c.path == file.as_str())
            .cloned()
    };
    let test_change = at(&test_patch);
    let fix_change = at(&fix_patch);
    let unchanged = if test_change.is_some() && fix_change == test_change {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    };
    // Pod B.
    let PodB {
        runner,
        excluded,
        checks,
        commands,
        base_tree,
        check_outcomes: b_checks,
        baseline: b_baseline,
        files: b_files,
        added: base_added,
        refused: _,
    } = pod_b(git, replica, prepared, base, read)?;
    let checks_first = !checks.is_empty();
    // A fix that changes no code file outside the test's path cannot
    // have fixed anything a module could: the file is not run on F
    // (ADR-065, D7; ADR-108, D2).
    let split = code_split::split(&fix_patch, &file);
    let no_code_change = !split.code;
    let fix_runs_test = !no_code_change && holds(&fix_patch, &file, false);
    let fix_holds: Vec<bool> = excluded
        .iter()
        .map(|(_, e)| holds(&fix_patch, e, true))
        .collect();
    // Pod T: the base with the test, the file twice.
    let workspace = git
        .snapshot(&with_test)
        .map_err(|e| git_failure("snapshot (the test)", &e))?;
    let test_tree = git
        .files(&with_test)
        .map_err(|e| git_failure("files (the test)", &e))?;
    let selection = Selection::File { file: file.clone() };
    let after_b = |name, workspace, tree, checks_first| Pod {
        name,
        workspace,
        tree,
        base: Some(&base_added),
        checks_first,
    };
    let ((r, c), _) = in_pod(
        git,
        replica,
        prepared,
        &runner,
        after_b("T", workspace, &test_tree, false),
        |pod, _| {
            let r = run(replica, pod, "T", FILE_RUN, &selection)?;
            let c = run(replica, pod, "T", AGAIN_RUN, &selection)?;
            Ok((r, c))
        },
    )?;
    // Pod F: the base with the fix.
    let workspace = git
        .snapshot(&with_fix)
        .map_err(|e| git_failure("snapshot (the fix)", &e))?;
    let fix_tree = git
        .files(&with_fix)
        .map_err(|e| git_failure("files (the fix)", &e))?;
    let ((f_checks, a, a_baseline, a_files), _) = in_pod(
        git,
        replica,
        prepared,
        &runner,
        after_b("F", workspace, &fix_tree, checks_first),
        |pod, first| {
            let checked = check_outcomes("open_checked (pod F)", &checks, first)?;
            let a = if fix_runs_test {
                let a = run(replica, pod, "F", FILE_RUN, &selection)?;
                let again = run(replica, pod, "F", AGAIN_RUN, &selection)?;
                Some((a, again))
            } else {
                None
            };
            let baseline = run(replica, pod, "F", BASELINE_RUN, &Selection::Baseline)?;
            Ok((
                checked,
                a,
                baseline,
                excluded_runs(replica, pod, "F", &excluded, &fix_holds)?,
            ))
        },
    )?;
    // Each declared check's cell of ADR-075 D3's table, from B and F
    // alone: the probe below can only settle a clean F, never promote
    // another cell (ADR-084, D5).
    let cells: Vec<(CodeCheck, CodeCheckOutcome, code_checks::Cell)> = checks
        .iter()
        .zip(b_checks.iter().zip(&f_checks))
        .map(|(check, (b, f))| (*check, *b, code_checks::status(*b, *f)))
        .collect();

    let fix_runs = match &a {
        _ if no_code_change => FixRuns::NoCodeChange,
        Some((a, again)) => FixRuns::Ran(a, again),
        None => FixRuns::NotHeld,
    };
    // Pods T2 and F2 (ADR-074, D1): only after a pass on F, and F2 only
    // after R2 reproduced alike R. Each its own snapshot again.
    let reproduction_test = match (outcome::fix_status(&r, &c, fix_runs, &file), &a) {
        (TestStatus::Passed, Some((a, _))) => {
            let workspace = git
                .snapshot(&with_test)
                .map_err(|e| git_failure("snapshot (the test, again)", &e))?;
            let (r2, _) = in_pod(
                git,
                replica,
                prepared,
                &runner,
                after_b("T2", workspace, &test_tree, false),
                |pod, _| run(replica, pod, "T2", LATER_RUN, &selection),
            )?;
            let later = if outcome::reproduces_alike(&r, &r2, &file) {
                let workspace = git
                    .snapshot(&with_fix)
                    .map_err(|e| git_failure("snapshot (the fix, again)", &e))?;
                let (a2, _) = in_pod(
                    git,
                    replica,
                    prepared,
                    &runner,
                    after_b("F2", workspace, &fix_tree, false),
                    |pod, _| run(replica, pod, "F2", LATER_RUN, &selection),
                )?;
                Some(a2)
            } else {
                None
            };
            let later = match &later {
                Some(a2) => Later::Both(&r2, a2),
                None => Later::Base(&r2),
            };
            outcome::later_status(&r, &c, a, later, &file)
        }
        (first, _) => first,
    };
    // Pod D (ADR-108, D3): only after a pass on F2, for a fix that keeps
    // a change outside the code. F's tree with the fix's code put back
    // must not pass the test.
    let reproduction_test = match reproduction_test {
        TestStatus::Passed if split.code && split.data => {
            if split.reverts.is_empty() {
                TestStatus::FailedOnAssertion
            } else {
                let without_code = git
                    .with_files(&with_fix, &split.reverts)
                    .map_err(|e| git_failure("with_files (the fix without its code)", &e))?;
                let workspace = git
                    .snapshot(&without_code)
                    .map_err(|e| git_failure("snapshot (the fix without its code)", &e))?;
                let tree = git
                    .files(&without_code)
                    .map_err(|e| git_failure("files (the fix without its code)", &e))?;
                let observed = in_pod_or_open_error(
                    git,
                    replica,
                    prepared,
                    &runner,
                    after_b("D", workspace, &tree, false),
                    |pod, _| {
                        // A run that fails on the workload's own terms in
                        // D's tree is `None`, as its open is below.
                        let test = |run: &str| match replica.test(
                            pod,
                            &RunId::new(String::from(run)),
                            &selection,
                        ) {
                            Ok(report) => Ok(Some(report)),
                            Err(e) if e.origin() == FaultOrigin::Workload => Ok(None),
                            Err(e) => Err(replica_failure(&format!("test {run} (pod D)"), &e)),
                        };
                        let Some(d) = test(WITHOUT_CODE_RUN)? else {
                            return Ok(None);
                        };
                        Ok(test(WITHOUT_CODE_AGAIN_RUN)?.map(|again| (d, again)))
                    },
                )?;
                match observed {
                    Ok((Some((d, again)), _)) => outcome::without_code_status(&r, &d, &again),
                    // D's tree is one no commit holds, the base's code
                    // beside the fix's data: an open or a run that fails
                    // on the workload's own terms there refuses the fix
                    // (ADR-108, D3; ADR-087).
                    Ok((None, _)) => TestStatus::Unknown,
                    Err((_, e)) if e.origin() == FaultOrigin::Workload => TestStatus::Unknown,
                    Err((step, e)) => return Err(replica_failure(&step, &e)),
                }
            }
        }
        status => status,
    };
    let previously_green_tests = previously_green(
        &Side {
            baseline: &b_baseline,
            files: b_files.iter().collect(),
        },
        &Side {
            baseline: &a_baseline,
            files: a_files.iter().collect(),
        },
    );
    // The per-fix probe (ADR-084, D3): after every test pod, only when
    // the three earlier fields pass and some check is clean on F.
    let probed: Vec<ProbedCheck> = cells
        .iter()
        .filter(|(_, _, cell)| *cell == code_checks::Cell::WouldPass)
        .map(|(check, b, _)| ProbedCheck {
            check: *check,
            base_clean: *b == CodeCheckOutcome::Clean,
        })
        .collect();
    let earlier_passed = reproduction_test == TestStatus::Passed
        && unchanged == CheckStatus::Passed
        && previously_green_tests == CheckStatus::Passed;
    let probe_statuses = if earlier_passed && !probed.is_empty() {
        // One fresh id per probed gate, drawn after F2, when the fix
        // exists: it draws the sample and the scan order (ADR-091, D3).
        let id = ids.run_id();
        let fix = Fix {
            base,
            with_fix: &with_fix,
            patch: &fix_patch,
            tree: &fix_tree,
            base_tree: &base_tree,
            test_file: &file,
            id: id.as_str(),
        };
        fix_probe::probe(git, replica, prepared, &fix, &runner, &commands, &probed)?
    } else {
        Vec::new()
    };
    let check_status = |wanted: CodeCheck| {
        let Some((_, _, cell)) = cells.iter().find(|(check, _, _)| *check == wanted) else {
            return CodeCheckStatus::NotConfigured(NotConfiguredReason::NotDeclared);
        };
        match cell {
            code_checks::Cell::Decided(status) => *status,
            code_checks::Cell::WouldPass => probe_statuses
                .iter()
                .find(|(check, _)| *check == wanted)
                .map_or(
                    CodeCheckStatus::NotConfigured(NotConfiguredReason::NotProbed),
                    |(_, status)| *status,
                ),
        }
    };
    Ok(FixChecks {
        reproduction_test,
        reproduction_test_unchanged: unchanged,
        previously_green_tests,
        lint: check_status(CodeCheck::Lint),
        typecheck: check_status(CodeCheck::Typecheck),
    })
}

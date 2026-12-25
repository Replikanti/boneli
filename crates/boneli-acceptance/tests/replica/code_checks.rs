//! The code checks of a shipped replica in real pods (#233, ADR-075): what
//! `driver.rs` runs when the configuration declares a check. Each check
//! runs through the port's `open_checked`, and its run is printed with the
//! exec's wall time and the pod's `memory.peak`, the numbers the
//! configuration's limits come from.
//!
//! - **Pod K** and the driver's main pod both open through `open_checked`
//!   on the base: every run must be `Clean` with `Code(0)`, with equal
//!   statuses in both (the determinism evidence). What each open wrote into
//!   the workspace is judged in both (`open_check.rs`, ADR-079).
//! - In the main pod, before any test: the workspace's bytes and inodes
//!   against `[limits.run]`, and the tracked files written since setup
//!   began, each of which must be a runner path.
//! - At the end of the main pod: setup's `prisma generate` again with
//!   every CommonJS module load of every Node process logged (not ESM
//!   `import()`, and never a file looked up by name that the base lacks)
//!   and Prisma's env and configuration debug lines, and the Prettier
//!   `prisma-kysely` resolves (printed),
//!   whose every workspace path outside the sealed dependencies must be a
//!   runner path, beneath one, a name the gate refuses at any depth or the
//!   base link the guard step keeps; the exposure probe (printed); and
//!   the exit codes of the tools on scratch projects (printed).
//! - **Pod P**: the base plus planted findings, which each check must
//!   report as `Findings` with the planted file in its tail.
//! - **Pod G**: the base with the guarded link replaced by a file, whose
//!   open must fail at the guard step and leave no pod.
//! - **Pods L and T** of the code-check probe (#281, ADR-080): each from
//!   the base, with the lint plant (L) or the type plant (T) written into
//!   the 8 places a fixed id draws around the check runs only, through the
//!   port's `probe_checks`; the lint must report L and stay clean on T,
//!   the typecheck the other way round. Then the same two pods with one
//!   place moved into `packages/platform/types`, which setup compiles
//!   with `tsc --build --force`: setup must still pass. The writes' execs
//!   and seconds are printed per pod. Before them: the candidates and the
//!   share the content skip drops (printed), and at the end of the main
//!   pod the Biome and tsc versions and Biome on the places with the lint
//!   plant, per rule (printed).
//!
//! - **The per-fix probe** (#296, ADR-084 D7): a fix that appends a line
//!   comment to the first place-rule TypeScript file under
//!   `apps/api/v2/` (no lint path, no typecheck project) and under
//!   `packages/app-store/` (both), probed by `boneli-verifier-replica`'s
//!   `fix_probe::probe` as the fix gate probes it: place pods P1 and P2,
//!   the U pods of the free slots and the base pods, each timed (the cost
//!   ADR-084's Record takes); both checks must read the second place
//!   only, so each is `NotRead { places: 2, missed: 1 }`. Then the cases
//!   of ADR-091 D7 (#314): an added file no check reads (M1), a dropped
//!   side-effect import (M2) and a red base (M3) with the names its
//!   output gives, and the importer scan's reads, each timed.
//!
//! Pods K, P, G, L, T and the per-fix probe's open only while no other
//! pod of the test is open. The parts of this sequence that only Cal.diy
//! has (pod G, the trace, Biome's own measurements, the place setup
//! compiles and the cases of ADR-091 D7) run where [`CodeCheckProbes`]
//! names them.
//!
//! Everything here prints and fails through [`Out`] (#291): on a redacted
//! replica (ADR-077, D7) a check run prints its figures and counts of the
//! marked and the planted files its tail names, and no command output of a
//! pod (R1); in plain mode every line is as it was.

use std::collections::BTreeSet;
use std::fs;

use boneli_app::{
    CheckoutId, CodeCheck, CodeCheckOutcome, CodeCheckRun, Command, ExitStatus, Git, Limits, Place,
    PreparedId, ProbeFile, ProbedChecks, RelativePath, Replica, ReplicaError, ReplicaPodId,
    Sandbox, SuiteInfo, TreePath, WorkspaceBytes, candidates, places, planted,
};
use boneli_git_cli::GitCli;
use boneli_replica_toml::Config;
use boneli_workspace::DEFAULT_MAX_NODES;

use super::Held;
use super::driver::{Pods, Recorder, Seen};
use super::redact::Out;
use crate::{Kind, TreeRule, Workspace, parent};

/// What a replica with code checks plants and replaces (#233), and which
/// of the parts only some replicas have it runs (#291).
pub(crate) struct CodeCheckProbes {
    /// The files pod P adds to the base, each with one finding of its
    /// check: the check, the path and the text.
    pub plants: &'static [(CodeCheck, &'static str, &'static str)],
    /// The base link a guard step keeps, which pod G replaces; `None`
    /// without one.
    pub guard: Option<Guard>,
    /// An argument of the setup step the trace of `prisma generate` runs
    /// again, with the exposure probe after it when there is a guard;
    /// `None` runs neither.
    pub trace: Option<&'static str>,
    /// A path, from the workspace root, setup's first step makes: the
    /// tracked files newer than it are the ones setup wrote.
    pub setup_marker: &'static str,
    /// The passed cases per suite measured before the checks, printed
    /// next to the baseline's.
    pub passed_before: &'static [(&'static str, u64)],
    /// The directories of the typecheck's projects, by which a place is
    /// printed as inside one or not (a lower bound: `tsc` also follows
    /// imports).
    pub typecheck_projects: &'static [&'static str],
    /// The paths, from the workspace root, the lint command lints; each
    /// must appear in the command.
    pub lint_scope: &'static [&'static str],
    /// The lint's tool: Biome's own measurements run only for Biome.
    pub lint_tool: LintTool,
    /// A directory setup compiles (a prefix from the workspace root, with
    /// its `/`): pods L and T run a second time with one place there.
    /// `None` runs them once.
    pub setup_compiled: Option<&'static str>,
    /// The per-fix probe's cases (#296, #314); `None` runs none.
    pub fix_probe: Option<FixProbeCases>,
    /// Files pod P replaces besides the plants, which no check may name
    /// and after which every check must still give `Findings` (#291:
    /// Twenty's plugin source, whose bundle the prepare sealed).
    pub replaced: &'static [(&'static str, &'static str)],
    /// The replica's own evidence of its checks, last in the main pod,
    /// with the probe's drawn places (#291); `None` runs none.
    pub evidence: Option<Evidence>,
}

/// A replica's own evidence of its checks in the main pod (#291).
pub(crate) type Evidence = fn(&super::driver::PodCheck<'_>, &ProbePlaces);

/// The base link a guard step keeps (ADR-075, known limit 4).
pub(crate) struct Guard {
    /// The link, from the workspace root.
    pub link: &'static str,
    /// Its target.
    pub target: &'static str,
    /// The guard's index in `setup`, which pod G's error must name.
    pub step: usize,
}

/// The tool behind a replica's lint check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LintTool {
    /// Biome (Cal.diy).
    Biome,
    /// oxlint with oxfmt (Twenty).
    Oxlint,
}

/// The per-fix probe of the fix gate on a replica (ADR-084, D7).
pub(crate) struct FixProbeCases {
    /// M0's places, in byte order of the files they give: a prefix, from
    /// the workspace root, whose first TypeScript file the place rules take
    /// the fix changes, and the checks that read a file there. A check is
    /// `Passed` when it reads every place and `NotRead` with the places it
    /// misses otherwise.
    pub places: &'static [(&'static str, &'static [CodeCheck])],
    /// The reproduction test the fix gate is given.
    pub test_file: &'static str,
    /// M1 to M3 and the importer scan's reads (#314, ADR-091 D7); `None`
    /// runs none of them.
    pub gaps: Option<GapCases>,
}

/// The cases of ADR-091 D7 (#314), on two of M0's prefixes.
pub(crate) struct GapCases {
    /// M0's prefix no check reads.
    pub unread: &'static str,
    /// M0's prefix both checks read.
    pub read: &'static str,
    /// The file M1 adds under `unread`, which no check reads (ADR-091,
    /// D1).
    pub added_unread: &'static str,
    /// The lint errors in M3's file that has more than the lint's default
    /// print limit (ADR-091, A2).
    pub many_lint_errors: usize,
}

/// What a check's exec cost, from the recorder.
pub(crate) struct Exec {
    pub millis: u64,
    pub stdout: usize,
    pub stderr: usize,
    /// The pod's `memory.peak` after it.
    pub pod_peak: u64,
}

impl From<&Seen> for Exec {
    fn from(seen: &Seen) -> Exec {
        Exec {
            millis: seen.millis,
            stdout: seen.stdout,
            stderr: seen.stderr,
            pod_peak: seen.pod_peak,
        }
    }
}

/// A command's output as it may be printed: whole in plain mode; on a
/// redacted replica its size only (ADR-077 D7, R1).
fn shown(out: &Out, text: &str) -> String {
    if out.is_redacted() {
        format!("<command output withheld, {} B>", text.len())
    } else {
        text.to_owned()
    }
}

/// `n` and a noun, `s` added unless `n` is 1.
fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// One check run, printed: its status, outcome, tail size, refusals, the
/// exec's wall time, output sizes and the pod's `memory.peak`. In plain
/// mode the tail follows a run that is not `Clean`; on a redacted replica
/// no byte of the tail is printed, only how many marked files and how many
/// of `planted` it names (ADR-077 D7, R1).
pub(super) fn check_run(out: &Out, which: &str, run: &CodeCheckRun, exec: &Exec, planted: &[&str]) {
    let counts = if out.is_redacted() {
        let marked = out.marked(|m| m.count_named(&run.tail)).unwrap_or(0);
        let named = planted.iter().filter(|p| run.tail.contains(**p)).count();
        format!(
            ", {} named, {} named",
            count(marked, "marked file"),
            count(named, "planted file")
        )
    } else {
        String::new()
    };
    out.say(format!(
        "check {} ({which}): {:?}, {:?}, tail {} B, refusals {}{}, \
         {:.1} s, stdout {} B, stderr {} B, pod memory.peak {} B{counts}",
        run.check,
        run.status,
        run.outcome,
        run.tail.len(),
        run.refusals.entries.len(),
        if run.refusals.complete {
            ""
        } else {
            " (incomplete)"
        },
        exec.millis as f64 / 1_000.0,
        exec.stdout,
        exec.stderr,
        exec.pod_peak
    ));
    if run.outcome != CodeCheckOutcome::Clean && !out.is_redacted() {
        out.say(format!(
            "--- tail of check {} ({which})\n{}",
            run.check, run.tail
        ));
    }
}

/// The name rule of ADR-075 D1 (and ADR-102 D4): whether a path is one
/// the fix gate refuses at any depth on a replica with checks, by
/// `boneli-verifier-replica`'s own function, so the two cannot drift
/// (#291).
fn check_config_name(path: &str) -> bool {
    boneli_verifier_replica::runner_paths::check_config_name(path).is_some()
}

/// Whether a path runs through a `node_modules` folder.
fn node_modules(path: &str) -> bool {
    path.split('/').any(|c| c == "node_modules")
}

/// Whether `path` is `runner` or beneath it.
fn beneath(path: &str, runner: &str) -> bool {
    path == runner
        || path
            .strip_prefix(runner)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` is `runner`, beneath it or above it (ADR-065, D5).
fn related(path: &str, runner: &str) -> bool {
    beneath(path, runner) || beneath(runner, path)
}

/// Every entry of a workspace: its path, kind and data.
fn entries(out: &Out, workspace: &WorkspaceBytes) -> Vec<(String, Kind, Vec<u8>)> {
    out.must(
        Workspace::<TreeRule>::decode(workspace.as_bytes(), DEFAULT_MAX_NODES),
        "the workspace",
    )
    .iter()
    .map(|(path, kind, data)| {
        (
            String::from_utf8_lossy(path.as_bytes()).into_owned(),
            kind,
            data.to_vec(),
        )
    })
    .collect()
}

/// `base` with the entry at `path` replaced by a regular file of `data`.
fn replacing(out: &Out, base: &WorkspaceBytes, path: &str, data: &[u8]) -> WorkspaceBytes {
    let base = out.must(
        Workspace::<TreeRule>::decode(base.as_bytes(), DEFAULT_MAX_NODES),
        "the base workspace",
    );
    let mut found = 0;
    let mut entries: Vec<(TreePath, Kind, Vec<u8>)> = Vec::new();
    for (p, kind, bytes) in base.iter() {
        if p.as_bytes() == path.as_bytes() {
            found += 1;
            entries.push((p.clone(), Kind::File, data.to_vec()));
        } else {
            entries.push((p.clone(), kind, bytes.to_vec()));
        }
    }
    out.check(found == 1, || format!("{path} in the base: {found} times"));
    WorkspaceBytes::new(
        out.must(
            Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES),
            "the entries",
        )
        .encode(),
    )
}

/// The pods' cgroups beside the test's own.
fn pod_cgroups() -> usize {
    fs::read_dir(parent().path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("boneli-"))
        .count()
}

/// No symlink of the base is at, above or beneath a runner path, at a
/// check's configuration name or in a `node_modules` folder: each would
/// refuse every gate on the replica (ADR-065, D5; ADR-075, D1). The links
/// are printed with their targets.
pub(super) fn base_links(out: &Out, workspace: &WorkspaceBytes, runner_paths: &[String]) {
    let links: Vec<(String, String)> = entries(out, workspace)
        .into_iter()
        .filter(|(_, kind, _)| *kind == Kind::Symlink)
        .map(|(p, _, target)| (p, String::from_utf8_lossy(&target).into_owned()))
        .collect();
    out.say(format!("{} base link(s): {links:?}", links.len()));
    for (link, _) in &links {
        if let Some(r) = runner_paths.iter().find(|r| related(link, r)) {
            out.fail(format!(
                "the base link {link} is at, above or beneath the runner path {r}"
            ));
        }
        out.check(!check_config_name(link), || {
            format!("the base link {link} is at a name the code checks read")
        });
    }
}

/// `open_checked` on `workspace`, timed; each run printed by [`check_run`]
/// with the exec's wall time and the pod's `memory.peak` after it, from
/// the recorder, and `planted` counted in its tail on a redacted replica.
/// The pod is held until the caller closes it.
#[allow(clippy::too_many_arguments)]
pub(super) fn open_checked(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    which: &str,
    planted: &[&str],
) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
    let mark = recorder.seen().len();
    let started = std::time::Instant::now();
    let got = pods.open_checked(prepared, workspace);
    let millis = started.elapsed().as_millis();
    let seen = recorder.seen();
    let execs: Vec<Exec> = seen[mark..]
        .iter()
        .filter(|s| s.what.starts_with("check "))
        .map(Exec::from)
        .collect();
    let in_checks: u64 = execs.iter().map(|s| s.millis).sum();
    out.say(format!(
        "open_checked ({which}): {:.1} s, of which the checks {:.1} s",
        millis as f64 / 1_000.0,
        in_checks as f64 / 1_000.0
    ));
    let (pod, runs) = got?;
    held.open.push(pod.clone());
    for (run, exec) in runs.iter().zip(&execs) {
        check_run(out, which, run, exec, planted);
    }
    out.check(runs.len() == execs.len(), || {
        format!(
            "one exec per check run ({which}): {} runs, {} execs",
            runs.len(),
            execs.len()
        )
    });
    Ok((pod, runs))
}

/// Every run `Clean` with `Code(0)`, one per declared check in order.
pub(super) fn assert_clean(out: &Out, runs: &[CodeCheckRun], declared: &[CodeCheck], which: &str) {
    let checks: Vec<CodeCheck> = runs.iter().map(|r| r.check).collect();
    out.check(checks == declared, || {
        format!("the runs of {which}: {checks:?}, declared {declared:?}")
    });
    for r in runs {
        out.check(
            (r.outcome, r.status) == (CodeCheckOutcome::Clean, ExitStatus::Code(0)),
            || {
                format!(
                    "check {} ({which}): {:?}, {:?}: {}",
                    r.check,
                    r.outcome,
                    r.status,
                    shown(out, &r.tail)
                )
            },
        );
    }
}

/// Pod K: a checked pod on the base before the main pod, closed again
/// after `opened` looked at it. Its runs, for the main pod's to equal.
#[allow(clippy::too_many_arguments)]
pub(super) fn pod_k(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    declared: &[CodeCheck],
    opened: impl FnOnce(&ReplicaPodId),
) -> Vec<CodeCheckRun> {
    out.check(held.open.is_empty(), || "pod K opens alone".to_owned());
    let (pod, runs) = out.must_replica(
        open_checked(out, pods, recorder, held, prepared, workspace, "pod K", &[]),
        "open_checked (pod K)",
    );
    assert_clean(out, &runs, declared, "pod K");
    opened(&pod);
    out.must_replica(
        out.timed("close (pod K)", || pods.close(&pod)),
        "close pod K",
    );
    held.open.clear();
    runs
}

/// One command in the pod's first container.
fn run_in(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    command: Command,
    limits: Limits,
) -> (ExitStatus, String) {
    let id = out.must_replica(pods.sandbox(pod), "the pod's sandbox");
    let got = out.must(
        pods.sandbox_port().exec(&id, &command, &limits),
        &format!("exec {}", command.program),
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&got.stdout),
        String::from_utf8_lossy(&got.stderr)
    );
    (got.status, text)
}

/// A `/bin/sh -c` script in the app container with a plain `PATH`.
fn sh(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    script: &str,
    args: &[&str],
) -> (ExitStatus, String) {
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    run_in(
        out,
        pods,
        pod,
        Command {
            container: crate::name("app"),
            program: "/bin/sh".to_owned(),
            args: argv,
            environment: vec![("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
        },
        Limits {
            wall_ms: 600_000,
            output_bytes: 8 << 20,
        },
    )
}

/// The workspace's bytes and inodes against `[limits.run]`, and the
/// tracked files written since setup began (newer than the probes'
/// `setup_marker`, which setup's first step makes), each of which must be
/// a runner path: a fix that changes a file setup overwrites would carry
/// bytes no check read. Right after the open, before any test. On a
/// redacted replica the written files are counted, not named (ADR-077 D7,
/// R1).
pub(super) fn after_open(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    workspace: &WorkspaceBytes,
    runner_paths: &[String],
    probes: &CodeCheckProbes,
) {
    let (status, text) = sh(
        out,
        pods,
        pod,
        "exec stat -f -c '%b %f %S %c %d' /workspace",
        &[],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("stat -f: {status:?}: {}", shown(out, &text))
    });
    let f: Vec<u64> = text
        .split_whitespace()
        .map(|v| out.must(v.parse::<u64>(), "a number from stat -f"))
        .collect();
    out.check(f.len() == 5, || format!("stat -f: {} numbers", f.len()));
    let (bytes, inodes) = ((f[0] - f[1]) * f[2], f[3] - f[4]);
    let limits = &loaded.run_limits;
    out.say(format!(
        "the workspace after the checks: {bytes} B of workspace_bytes {} \
         ({:.1} %), {inodes} inodes of workspace_inodes {} ({:.1} %)",
        limits.workspace_bytes,
        100.0 * bytes as f64 / limits.workspace_bytes as f64,
        limits.workspace_inodes,
        100.0 * inodes as f64 / limits.workspace_inodes as f64
    ));
    out.check(
        bytes <= limits.workspace_bytes && inodes <= limits.workspace_inodes,
        || "the workspace is over [limits.run]".to_owned(),
    );
    let (status, text) = sh(
        out,
        pods,
        pod,
        "cd /workspace && exec find . -name node_modules -prune -o \\( -type f -o -type l \\) \
         -newer \"$1\" -print",
        &[probes.setup_marker],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("find: {status:?}: {}", shown(out, &text))
    });
    let written: BTreeSet<&str> = text.lines().filter_map(|l| l.strip_prefix("./")).collect();
    let tracked: BTreeSet<String> = entries(out, workspace)
        .into_iter()
        .map(|(p, _, _)| p)
        .collect();
    let overwritten: Vec<&str> = written
        .iter()
        .copied()
        .filter(|p| tracked.contains(*p))
        .collect();
    let unlisted: Vec<&str> = overwritten
        .iter()
        .copied()
        .filter(|p| !runner_paths.iter().any(|r| beneath(p, r)))
        .collect();
    if out.is_redacted() {
        out.say(format!(
            "{} file(s) written since setup began, {} of them tracked, {} of those no runner path",
            written.len(),
            overwritten.len(),
            unlisted.len()
        ));
        out.check(unlisted.is_empty(), || {
            format!(
                "setup wrote {} tracked file(s) that are no runner path",
                unlisted.len()
            )
        });
        return;
    }
    out.say(format!(
        "{} file(s) written since setup began, {} of them tracked: {overwritten:?}",
        written.len(),
        overwritten.len()
    ));
    if let Some(path) = unlisted.first() {
        out.fail(format!(
            "setup wrote the tracked {path}, which is no runner path"
        ));
    }
}

/// The setup step that holds `argument`, its command with `more`
/// variables added.
fn setup_step(
    out: &Out,
    loaded: &Config,
    argument: &str,
    more: &[(&str, &str)],
) -> (Command, Limits) {
    let step = out.some(
        loaded.setup.iter().find(|s| {
            s.run
                .args
                .iter()
                .any(|a| a.literal().as_deref() == Some(argument))
        }),
        &format!("a setup step with {argument:?}"),
    );
    let args: Vec<String> = step.run.args.iter().filter_map(|a| a.literal()).collect();
    out.check(args.len() == step.run.args.len(), || {
        format!("a literal step with {argument:?}")
    });
    let mut environment: Vec<(String, String)> = step
        .environment
        .0
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), v.literal()?)))
        .collect();
    out.check(environment.len() == step.environment.0.len(), || {
        format!("literal variables in the step with {argument:?}")
    });
    environment.extend(more.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
    (
        Command {
            container: step.container.clone(),
            program: step.run.program.clone(),
            args,
            environment,
        },
        Limits {
            wall_ms: step.limits.wall_ms,
            output_bytes: 64 << 20,
        },
    )
}

/// The trace's hook (`--require` through `NODE_OPTIONS`, which Prisma
/// passes on to every generator with the rest of its environment): every
/// CommonJS module a process loads, by the resolved file name, appended to
/// [`TRACE_LOG`] with the process id. A file, not the output: a
/// generator's standard error is Prisma's JSON-RPC channel, which swallows
/// `NODE_DEBUG=module`'s lines and could be broken by them.
const TRACE_HOOK: &str = "const fs = require('fs');\n\
     const Module = require('module');\n\
     const load = Module.prototype.load;\n\
     Module.prototype.load = function (filename) {\n\
       fs.appendFileSync('/tmp/boneli-trace.log', 'load ' + process.pid + ' ' + filename + '\\n');\n\
       return load.apply(this, arguments);\n\
     };\n";

/// Where [`TRACE_HOOK`] writes.
const TRACE_LOG: &str = "/tmp/boneli-trace.log";

/// The workspace paths in the trace log (`load <pid> <file>`) and in the
/// lines of Prisma's env and configuration debug namespaces, from the
/// workspace root; and the processes the log saw.
fn traced_paths(log: &str, output: &str) -> (BTreeSet<String>, BTreeSet<String>, Vec<String>) {
    let mut paths = BTreeSet::new();
    let mut pids = BTreeSet::new();
    for line in log.lines() {
        if let Some(rest) = line.strip_prefix("load ")
            && let Some((pid, file)) = rest.split_once(' ')
        {
            pids.insert(pid.to_owned());
            if let Some(rel) = file.strip_prefix("/workspace/") {
                paths.insert(rel.to_owned());
            }
        }
    }
    let mut debug = Vec::new();
    for line in output.lines() {
        if ["prisma:tryLoadEnv", "prisma:loadEnv", "prisma:config"]
            .iter()
            .any(|n| line.contains(n))
        {
            debug.push(line.chars().take(300).collect());
            for word in line.split(|c: char| c.is_whitespace() || "\"'`,()[]{}".contains(c)) {
                if let Some(rel) = word.strip_prefix("/workspace/") {
                    let rel = rel.trim_end_matches(['.', ':', ';']);
                    if !rel.is_empty() {
                        paths.insert(rel.to_owned());
                    }
                }
            }
        }
    }
    (paths, pids, debug)
}

/// Last in the main pod, each where the probes name it: setup's traced
/// step again with every CommonJS module load logged and Prisma's env and
/// configuration debug output (`trace`), then the exposure probe (`trace`
/// and a guard), then the tools' exit codes (Biome's lint).
pub(super) fn trace_and_probe(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    runner_paths: &[String],
    probes: &CodeCheckProbes,
) {
    if let Some(step) = probes.trace {
        trace(out, pods, pod, loaded, runner_paths, probes, step);
        if let Some(guard) = &probes.guard {
            exposure_probe(out, pods, pod, loaded, step, guard);
        }
    }
    if probes.lint_tool == LintTool::Biome {
        exit_codes(out, pods, pod);
    }
}

/// The trace of setup's `step`: every workspace path it loads outside the
/// sealed dependencies must be a runner path, beneath one, a name the gate
/// refuses at any depth or the base link the guard step keeps; and the
/// Prettier the kysely generator resolves.
fn trace(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    runner_paths: &[String],
    probes: &CodeCheckProbes,
    step: &str,
) {
    let (status, text) = sh(
        out,
        pods,
        pod,
        "rm -f /tmp/boneli-trace.log && printf '%s' \"$1\" > /tmp/boneli-trace.cjs",
        &[TRACE_HOOK],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("the trace hook: {status:?}: {}", shown(out, &text))
    });
    let (command, limits) = setup_step(
        out,
        loaded,
        step,
        &[
            ("NODE_OPTIONS", "--require=/tmp/boneli-trace.cjs"),
            ("DEBUG", "prisma:tryLoadEnv,prisma:loadEnv,prisma:config:*"),
        ],
    );
    let (status, output) = out.timed("setup's traced step", || {
        run_in(out, pods, pod, command, limits)
    });
    out.check(status == ExitStatus::Code(0), || {
        format!("the traced step: {status:?}")
    });
    let (_, log) = sh(out, pods, pod, "exec cat -- \"$1\"", &[TRACE_LOG]);
    let (all, pids, debug) = traced_paths(&log, &output);
    out.say(format!(
        "Prisma's env and configuration debug lines ({}):\n{}",
        debug.len(),
        shown(out, &debug.join("\n"))
    ));
    let mut kept: Vec<(String, &str)> = Vec::new();
    let mut unlisted: Vec<String> = Vec::new();
    for path in all.iter().filter(|p| !node_modules(p)) {
        let last = path.rsplit('/').next().unwrap_or(path);
        let why = if runner_paths.iter().any(|r| beneath(path, r)) {
            "runner path"
        } else if last == "package.json" || check_config_name(path) {
            "a name the gate refuses at any depth"
        } else if probes.guard.as_ref().is_some_and(|g| path == g.link) {
            "the base link the guard keeps"
        } else {
            unlisted.push(path.clone());
            continue;
        };
        kept.push((path.clone(), why));
    }
    let kept_shown = if out.is_redacted() {
        format!("{} kept", kept.len())
    } else {
        format!("{kept:?}")
    };
    out.say(format!(
        "the traced step: {} process(es), {} workspace path(s), {} outside \
         node_modules: {kept_shown}",
        pids.len(),
        all.len(),
        kept.len() + unlisted.len()
    ));
    out.check(unlisted.is_empty(), || {
        if out.is_redacted() {
            format!(
                "setup loads {} workspace file(s) no check path covers",
                unlisted.len()
            )
        } else {
            format!("setup loads workspace files no check path covers: {unlisted:?}")
        }
    });
    // Not vacuous: the generator the package's `bin` names ran under the
    // trace, so a generator's loads are seen.
    let generator = out.some(
        runner_paths
            .iter()
            .find(|p| p.ends_with("run-enum-generator.js")),
        "the enum generator as a runner path",
    );
    out.check(all.contains(generator), || {
        format!("the trace does not show {generator} loaded")
    });
    // The Prettier the kysely generator formats with (it resolves its
    // configuration from the working folder, ADR-075 known limit 4), and
    // the Prettier files the trace saw loaded.
    let (status, text) = sh(
        out,
        pods,
        pod,
        "exec /usr/local/bin/node -e \"$1\"",
        &["const path = require('path'); \
           const k = require.resolve('prisma-kysely/package.json', { paths: ['/workspace/packages/prisma'] }); \
           const p = require.resolve('prettier/package.json', { paths: [path.dirname(k)] }); \
           console.log(path.dirname(k) + ' resolves ' + path.dirname(p) + ' ' + require(p).version);"],
    );
    let prettier: BTreeSet<&str> = all
        .iter()
        .filter_map(|p| p.split_once("node_modules/prettier/").map(|(head, _)| head))
        .collect();
    out.say(format!(
        "Prettier: {status:?}, {}; the trace loaded node_modules/prettier \
         under {prettier:?}",
        shown(out, text.trim())
    ));
}

/// The exposure probe (printed): the guarded link replaced by a file that
/// sets NODE_OPTIONS, setup's `step` again, and whether a generator's node
/// loaded the probe.
fn exposure_probe(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    step: &str,
    guard: &Guard,
) {
    let link = guard.link;
    let (status, text) = sh(
        out,
        pods,
        pod,
        "cd /workspace && rm -f -- \"$1\" /tmp/boneli-env-probe.marker && \
         printf 'NODE_OPTIONS=--require=/tmp/boneli-env-probe.cjs\\n' > \"$1\" && \
         printf '%s' \"$2\" > /tmp/boneli-env-probe.cjs",
        &[
            link,
            "require('fs').appendFileSync('/tmp/boneli-env-probe.marker', \
             process.argv.slice(1).join(' ') + '\\n');\n",
        ],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("the probe's files: {status:?}: {}", shown(out, &text))
    });
    let (command, limits) = setup_step(out, loaded, step, &[]);
    let (status, _) = run_in(out, pods, pod, command, limits);
    let (_, marker) = sh(
        out,
        pods,
        pod,
        "cat /tmp/boneli-env-probe.marker 2>/dev/null || echo '(no marker)'",
        &[],
    );
    out.say(format!(
        "exposure probe: {link} as a file that sets NODE_OPTIONS, the step \
         again: {status:?}; processes that loaded the probe:\n{}",
        shown(out, &marker)
    ));
}

/// The tools' exit codes on scratch projects (printed): where a findings
/// code equals a failure code, a broken tool counts as findings, which
/// fails closed.
fn exit_codes(out: &Out, pods: &Pods, pod: &ReplicaPodId) {
    let (status, text) = sh(
        out,
        pods,
        pod,
        "rm -rf /tmp/boneli-codes && mkdir -p /tmp/boneli-codes && cd /tmp/boneli-codes && \
         printf 'export const x: number = \"s\";\\n' > bad.ts && \
         printf '{\"linter\":{\"rules\":{\"suspicious\":{\"noDebugger\":\"error\"}}}}' > biome.json && \
         printf 'debugger;\\n' > a.js && \
         t=/workspace/node_modules/typescript/bin/tsc b=/workspace/node_modules/@biomejs/biome/bin/biome; \
         node $t --noEmit --pretty false bad.ts >/dev/null 2>&1; echo \"tsc --noEmit, a type error: $?\"; \
         node $t --pretty false --declaration --emitDeclarationOnly --outDir out bad.ts >/dev/null 2>&1; \
         echo \"tsc emitting, a type error: $?\"; \
         node $t --noEmit --pretty false --project missing/tsconfig.json >/dev/null 2>&1; \
         echo \"tsc, a missing project: $?\"; \
         node $b lint --colors=off a.js >/dev/null 2>&1; echo \"biome lint, an error-level finding: $?\"; \
         node $b lint --colors=off missing >/dev/null 2>&1; echo \"biome lint, a missing path: $?\"",
        &[],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("the exit codes: {status:?}: {}", shown(out, &text))
    });
    for line in text.lines() {
        out.say(format!("exit code of {}", shown(out, line)));
    }
}

/// Pod P: the base plus the planted findings; each check must give
/// `Findings` with its failure exit and every file planted for it in its
/// tail.
#[allow(clippy::too_many_arguments)]
pub(super) fn pod_p(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    probes: &CodeCheckProbes,
) {
    out.check(held.open.is_empty(), || "pod P opens alone".to_owned());
    // The replaced files are base files: each is rewritten in place,
    // then the plants, files of ours, are added.
    let mut replaced: Option<WorkspaceBytes> = None;
    for (path, text) in probes.replaced {
        let next = replacing(
            out,
            replaced.as_ref().unwrap_or(workspace),
            path,
            text.as_bytes(),
        );
        replaced = Some(next);
    }
    let planted = crate::workspace_plus(
        replaced.as_ref().unwrap_or(workspace),
        probes
            .plants
            .iter()
            .map(|(_, path, text)| (*path, text.as_bytes().to_vec()))
            .collect(),
    );
    let paths: Vec<&str> = probes.plants.iter().map(|(_, path, _)| *path).collect();
    let (pod, runs) = out.must_replica(
        open_checked(
            out, pods, recorder, held, prepared, &planted, "pod P", &paths,
        ),
        "open_checked (pod P)",
    );
    for run in &runs {
        let spec = out.some(loaded.checks.get(run.check), "a declared check");
        out.check(
            (run.outcome, run.status)
                == (
                    CodeCheckOutcome::Findings,
                    ExitStatus::Code(spec.failure_exit),
                ),
            || {
                format!(
                    "check {} (pod P): {:?}, {:?}: {}",
                    run.check,
                    run.outcome,
                    run.status,
                    shown(out, &run.tail)
                )
            },
        );
        for (path, _) in probes.replaced {
            out.check(!run.tail.contains(path), || {
                format!("check {} (pod P) names the replaced {path}", run.check)
            });
        }
        for (_, path, _) in probes.plants.iter().filter(|(c, _, _)| *c == run.check) {
            out.check(run.tail.contains(path), || {
                format!(
                    "check {} (pod P): {path} not in the tail:\n{}",
                    run.check,
                    shown(out, &run.tail)
                )
            });
        }
    }
    out.must_replica(
        out.timed("close (pod P)", || pods.close(&pod)),
        "close pod P",
    );
    held.open.clear();
}

/// Pod G: the guarded base link replaced by a regular file; the open must
/// fail at the guard step and leave no pod behind.
pub(super) fn pod_g(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    guard: &Guard,
) {
    out.check(held.open.is_empty(), || "pod G opens alone".to_owned());
    let (link, target) = (guard.link, guard.target);
    let base = entries(out, workspace);
    out.check(
        base.iter()
            .any(|(p, k, t)| p == link && *k == Kind::Symlink && t == target.as_bytes()),
        || format!("{link} -> {target} in the base"),
    );
    let replaced = replacing(
        out,
        workspace,
        link,
        b"NODE_OPTIONS=--require=/tmp/boneli-env-probe.cjs\n",
    );
    let before = pod_cgroups();
    match open_checked(out, pods, recorder, held, prepared, &replaced, "pod G", &[]) {
        Err(error) => {
            let ReplicaError::Setup { detail, .. } = &error else {
                out.fail(format!("pod G: {}", out.error(&error)))
            };
            if out.is_redacted() {
                out.say(format!("pod G: {}", out.error(&error)));
            } else {
                out.say(format!("pod G: Setup: {detail}"));
            }
            let step = format!("setup.step[{}]:", guard.step);
            out.check(detail.starts_with(&step), || {
                format!("{step}: {}", shown(out, detail))
            });
            out.check(detail.contains(link), || {
                format!("{link} in: {}", shown(out, detail))
            });
        }
        Ok((pod, runs)) => out.fail(format!(
            "pod G opened: {pod:?}, {:?}",
            runs.iter()
                .map(|r| (r.check, r.status, r.outcome))
                .collect::<Vec<_>>()
        )),
    }
    out.check(pod_cgroups() == before, || {
        "pod G left a pod behind".to_owned()
    });
}

/// The fresh id the probe's places are drawn with here: fixed, so every
/// run of the acceptance plants the same files (ADR-080, D1).
const PROBE_ID: &str = "replica-acceptance-probe";

/// The probe's places: the 8 a fixed id draws, then, on a replica with a
/// directory setup compiles, the same with the last one replaced by a
/// place there (ADR-080, D3).
pub(super) struct ProbePlaces {
    pub(super) drawn: Vec<Place>,
    pub(super) setup_compiled: Option<Vec<Place>>,
    /// Every candidate the content skip keeps that has no line ending in
    /// `;`: the files the plants' style rule judges by their other lines
    /// (ADR-102 D9; review run 1 of PR #379).
    pub(super) no_semicolon_line: Vec<Place>,
}

/// The places of the probe on the checkout, drawn as the build draws them
/// (ADR-080, D1), with the candidates they came from. Prints the
/// candidates, the share of them the content skip drops, by reason, and
/// each place with whether a lint path or a typecheck project holds it.
/// The second set moves the last place into the first acceptable
/// candidate of the probes' `setup_compiled`.
pub(super) fn probe_places(
    out: &Out,
    git: &GitCli,
    checkout: &CheckoutId,
    loaded: &Config,
    runner_paths: &[String],
    probes: &CodeCheckProbes,
) -> ProbePlaces {
    let declared: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
    let suites: Vec<SuiteInfo> = loaded
        .tests
        .suites
        .iter()
        .map(|s| SuiteInfo {
            name: s.name.clone(),
            suffixes: s.suffixes.clone(),
            min_passed: s.min_passed,
            baseline_files: s.baseline_files.clone(),
        })
        .collect();
    let runner: Vec<RelativePath> = runner_paths
        .iter()
        .map(|p| out.some(RelativePath::parse(p).ok(), "a runner path"))
        .collect();
    let tree = out.must(git.files(checkout), "the checkout's files");
    let found = candidates(&tree, &declared, &suites, &runner);
    // The content skip over every candidate, by reason (ADR-080, D1).
    let (mut large, mut binary, mut suppressed) = (0usize, 0usize, 0usize);
    let mut no_semicolon_line = Vec::new();
    for path in &found.files {
        let content = out.some(out.must(git.read(checkout, path), "read"), "a tracked file");
        if content.len() > boneli_app::check_probe::MAX_PLACE_BYTES {
            large += 1;
        } else if std::str::from_utf8(&content).is_err() {
            binary += 1;
        } else if let Some(text) = boneli_app::check_probe::accepted(&content) {
            if !text.split('\n').any(|l| l.trim_end().ends_with(';')) {
                no_semicolon_line.push(Place {
                    path: path.clone(),
                    content: text.to_owned(),
                });
            }
        } else {
            suppressed += 1;
        }
    }
    let total = found.files.len();
    let skipped = large + binary + suppressed;
    out.say(format!(
        "probe candidates: {total} of {} tracked files ({:?}); the content \
         skip drops {skipped} ({:.2} %): {large} over {} B, {binary} not UTF-8, {suppressed} \
         holding a suppression",
        tree.files.len(),
        found.family,
        100.0 * skipped as f64 / total.max(1) as f64,
        boneli_app::check_probe::MAX_PLACE_BYTES
    ));
    out.say(format!(
        "probe candidates with no line ending in `;`: {} of {}",
        no_semicolon_line.len(),
        total - skipped
    ));
    let picked = out.must(
        places(&found.files, PROBE_ID, |p| git.read(checkout, p)),
        "the places",
    );
    out.check(picked.len() == boneli_app::PROBE_PLACES, || {
        format!("{} places, not {}", boneli_app::PROBE_PLACES, picked.len())
    });
    let lint_command = lint_scope(out, loaded, probes);
    let (mut in_lint, mut in_project) = (0, 0);
    for place in &picked {
        let path = place.path.as_str();
        let lint = lint_command.iter().any(|r| beneath(path, r));
        let project = probes.typecheck_projects.iter().any(|r| beneath(path, r));
        in_lint += usize::from(lint);
        in_project += usize::from(project);
        out.say(format!(
            "probe place {path}: {} B, under a lint path: {lint}, in a \
             typecheck project: {project}",
            place.content.len()
        ));
    }
    out.say(format!(
        "probe places under a lint path: {in_lint} of {}, in a typecheck \
         project: {in_project} of {}",
        picked.len(),
        picked.len()
    ));
    let setup_compiled = probes.setup_compiled.map(|compiled_dir| {
        let compiled = out.some(
            found
                .files
                .iter()
                .filter(|p| p.as_str().starts_with(compiled_dir))
                .filter(|p| !picked.iter().any(|q| q.path == **p))
                .find_map(|p| {
                    let content = out.must(git.read(checkout, p), "read")?;
                    let text = boneli_app::check_probe::accepted(&content)?.to_owned();
                    Some(Place {
                        path: p.clone(),
                        content: text,
                    })
                }),
            "a candidate setup compiles",
        );
        out.say(format!(
            "probe place setup compiles: {} ({} B), in place of {}",
            compiled.path.as_str(),
            compiled.content.len(),
            picked.last().map_or("", |p| p.path.as_str())
        ));
        let mut set = picked.clone();
        set.pop();
        set.push(compiled);
        set
    });
    ProbePlaces {
        drawn: picked,
        setup_compiled,
        no_semicolon_line,
    }
}

/// The paths the lint lints, as the probes name them: each must appear in
/// an argument of the lint command, so the two cannot drift apart.
fn lint_scope(out: &Out, loaded: &Config, probes: &CodeCheckProbes) -> Vec<String> {
    let spec = out.some(loaded.checks.get(CodeCheck::Lint), "a lint check");
    let args: Vec<String> = spec.run.args.iter().filter_map(|a| a.literal()).collect();
    for path in probes.lint_scope {
        out.check(args.iter().any(|a| a.contains(path)), || {
            format!("the lint scope's {path} is in no argument of the lint command")
        });
    }
    probes.lint_scope.iter().map(|p| (*p).to_owned()).collect()
}

/// The rules of the lint plant, as Biome names them in a diagnostic's
/// header (ADR-080, D2).
const LINT_PLANT_RULES: [&str; 3] = [
    "lint/suspicious/noDebugger",
    "lint/suspicious/noDuplicateCase",
    "lint/correctness/noEmptyPattern",
];

/// Biome at `--diagnostic-level=error` on the places under a lint path,
/// each holding the lint plant as pod L holds it, in the main pod (last,
/// after the trace): the diagnostics per rule of the plant, printed. A
/// rule whose count is below the number of places is one Biome does not
/// report at error level there (ADR-080, D2). Only for a Biome lint.
pub(super) fn biome_per_rule(
    out: &Out,
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    probes: &CodeCheckProbes,
    picked: &[Place],
) {
    // The tools' own versions, as the pod runs them: the measurements are
    // about these.
    for tool in [
        "/workspace/node_modules/@biomejs/biome/bin/biome",
        "/workspace/node_modules/typescript/bin/tsc",
    ] {
        let (status, text) = sh(
            out,
            pods,
            pod,
            "cd /workspace && exec /usr/local/bin/node \"$@\"",
            &[tool, "--version"],
        );
        out.say(format!(
            "{tool} --version: {status:?}, {:?}",
            shown(out, text.trim())
        ));
    }
    let lint_paths = lint_scope(out, loaded, probes);
    let linted: Vec<&Place> = picked
        .iter()
        .filter(|p| lint_paths.iter().any(|r| beneath(p.path.as_str(), r)))
        .collect();
    out.check(!linted.is_empty(), || {
        "no place under a lint path".to_owned()
    });
    for place in &linted {
        // The file cut to its content without trailing whitespace, then
        // the rest of what `planted` writes: byte for byte pod L's file.
        let kept = place.content.trim_end().len();
        let full = planted(&place.content, CodeCheck::Lint);
        let (status, text) = sh(
            out,
            pods,
            pod,
            "cd /workspace && truncate -s \"$2\" -- \"$1\" && printf '%s' \"$3\" >> \"$1\"",
            &[place.path.as_str(), &kept.to_string(), &full[kept..]],
        );
        out.check(status == ExitStatus::Code(0), || {
            format!(
                "planting {}: {status:?}: {}",
                place.path.as_str(),
                shown(out, &text)
            )
        });
    }
    let mut args = vec![
        "/workspace/node_modules/@biomejs/biome/bin/biome",
        "lint",
        "--colors=off",
        "--diagnostic-level=error",
        "--max-diagnostics=200",
    ];
    args.extend(linted.iter().map(|p| p.path.as_str()));
    let (status, text) = sh(
        out,
        pods,
        pod,
        "cd /workspace && exec /usr/local/bin/node \"$@\"",
        &args,
    );
    let counts: Vec<(&str, usize)> = LINT_PLANT_RULES
        .iter()
        .map(|rule| (*rule, text.lines().filter(|l| l.contains(rule)).count()))
        .collect();
    out.say(format!(
        "biome on {} place(s) with the lint plant: {status:?}; \
         diagnostics per rule at --diagnostic-level=error: {counts:?}",
        linted.len()
    ));
    let other: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(" lint/") && !LINT_PLANT_RULES.iter().any(|r| l.contains(r)))
        .collect();
    let other_shown = if out.is_redacted() {
        shown(out, &other.join("\n"))
    } else {
        format!("{other:?}")
    };
    out.say(format!(
        "biome diagnostics of other rules ({}): {other_shown}",
        other.len()
    ));
    biome_print_limit(out, pods, pod, &lint_paths);
}

/// `debugger;` lines in [`biome_print_limit`]'s file, more than every
/// limit it tries but `none`.
const PRINT_LIMIT_ERRORS: usize = 2_000;

/// The print limit `replicas/cal-diy.toml` sets on the lint (ADR-091 D5,
/// decision A2).
const PRINT_LIMIT: usize = 1_889;

/// Biome's print limit (ADR-091, A2), in the main pod after
/// [`biome_per_rule`]: a new file under the first lint path with
/// [`PRINT_LIMIT_ERRORS`] `debugger;` lines, linted as the lint runs at
/// `--max-diagnostics` 20 (the default), 30, [`PRINT_LIMIT`] and `none`.
/// Prints each run's exit, the `noDebugger` diagnostics it printed and
/// its bytes, and the largest bytes of one diagnostic: the `b` of D5,
/// from which the limit is derived. Each run must exit 1 and print the
/// limit's count, all of them under `none`.
fn biome_print_limit(out: &Out, pods: &Pods, pod: &ReplicaPodId, lint_paths: &[String]) {
    let root = out.some(lint_paths.first(), "a lint path");
    let file = format!("{root}/boneli-print-limit.ts");
    let body = "debugger;\n".repeat(PRINT_LIMIT_ERRORS);
    let (status, text) = sh(
        out,
        pods,
        pod,
        "cd /workspace && printf '%s' \"$2\" > \"$1\"",
        &[&file, &body],
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("writing {file}: {status:?}: {}", shown(out, &text))
    });
    let set = PRINT_LIMIT.to_string();
    for (limit, expected) in [
        ("", 20),
        ("30", 30),
        (set.as_str(), PRINT_LIMIT),
        ("none", PRINT_LIMIT_ERRORS),
    ] {
        let flag = format!("--max-diagnostics={limit}");
        let mut args = vec![
            "/workspace/node_modules/@biomejs/biome/bin/biome",
            "lint",
            "--colors=off",
            "--diagnostic-level=error",
        ];
        if !limit.is_empty() {
            args.push(&flag);
        }
        args.push(&file);
        let (status, text) = sh(
            out,
            pods,
            pod,
            "cd /workspace && exec /usr/local/bin/node \"$@\"",
            &args,
        );
        let shown_diagnostics = text
            .lines()
            .filter(|l| l.contains("lint/suspicious/noDebugger"))
            .count();
        // One diagnostic: from its header line to the next one's.
        let starts: Vec<usize> = text
            .match_indices(&format!("{file}:"))
            .map(|(at, _)| at)
            .collect();
        let largest = starts.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
        let name = if limit.is_empty() { "default" } else { limit };
        out.say(format!(
            "biome print limit {name}: {status:?}, {shown_diagnostics} of \
             {PRINT_LIMIT_ERRORS} noDebugger diagnostics, {} B, largest diagnostic {largest} B",
            text.len()
        ));
        out.check(status == ExitStatus::Code(1), || {
            format!("biome at {flag}: {status:?}")
        });
        out.check(shown_diagnostics == expected, || {
            format!("biome at {flag}: {shown_diagnostics} diagnostics, not {expected}")
        });
        if limit.is_empty() || limit == "30" {
            let last: Vec<&str> = text.lines().rev().take(4).collect();
            let last_shown = if out.is_redacted() {
                shown(out, &last.join("\n"))
            } else {
                format!("{last:?}")
            };
            out.say(format!("biome print limit {name}: last lines {last_shown}"));
        }
    }
    let (status, text) = sh(out, pods, pod, "rm -- \"/workspace/$1\"", &[&file]);
    out.check(status == ExitStatus::Code(0), || {
        format!("removing {file}: {status:?}: {}", shown(out, &text))
    });
}

/// The TypeScript error codes in a tail (`error TS<n>:`), with counts.
fn ts_codes(tail: &str) -> Vec<(String, usize)> {
    let mut codes: Vec<(String, usize)> = Vec::new();
    for at in tail
        .match_indices("error TS")
        .map(|(i, _)| i + "error TS".len())
    {
        let code: String = tail[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        match codes.iter_mut().find(|(c, _)| *c == code) {
            Some((_, n)) => *n += 1,
            None => codes.push((code, 1)),
        }
    }
    codes
}

/// Pods L and T (ADR-080, D3): from the base `workspace`, with the lint
/// plant, then the type plant, written at the places around the check
/// runs, each through `probe_checks`, timed, for the drawn places and, on
/// a replica with a directory setup compiles, for those with one place
/// there. The lint must give `Findings` in L and `Clean` in T, the
/// typecheck `Clean` in L and `Findings` in T, each with its exit; no
/// setup error and no place setup changed. The TypeScript codes of T's
/// tail and the writes' execs and seconds per pod are printed. None leaves
/// a pod.
#[allow(clippy::too_many_arguments)]
pub(super) fn probe_pods(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    held: &Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    places: &ProbePlaces,
) {
    out.check(held.open.is_empty(), || {
        "pods L and T open alone".to_owned()
    });
    let mut sets = vec![("", &places.drawn)];
    if let Some(compiled) = &places.setup_compiled {
        sets.push((", a place setup compiles", compiled));
    }
    for (set, picked) in sets {
        for (letter, plant) in [("L", CodeCheck::Lint), ("T", CodeCheck::Typecheck)] {
            probe_pod(
                out,
                pods,
                recorder,
                prepared,
                workspace,
                loaded,
                picked,
                &format!("pod {letter}{set}"),
                plant,
            );
        }
    }
}

/// One probe pod of [`probe_pods`].
#[allow(clippy::too_many_arguments)]
fn probe_pod(
    out: &Out,
    pods: &Pods,
    recorder: &Recorder,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    picked: &[Place],
    pod: &str,
    plant: CodeCheck,
) {
    let files: Vec<ProbeFile> = picked
        .iter()
        .map(|p| ProbeFile {
            path: p.path.clone(),
            base: Some(p.content.as_bytes().to_vec()),
            planted: planted(&p.content, plant).into_bytes(),
        })
        .collect();
    let before = pod_cgroups();
    let mark = recorder.seen().len();
    let started = std::time::Instant::now();
    let ProbedChecks { runs, skipped, .. } = out.must_replica(
        pods.probe_checks(prepared, workspace, &files),
        &format!("probe_checks ({pod})"),
    );
    out.say(format!(
        "probe_checks ({pod}): {:.1} s",
        started.elapsed().as_secs_f64()
    ));
    let writes: Vec<Seen> = recorder.seen()[mark..]
        .iter()
        .filter(|s| s.what.starts_with("probe "))
        .cloned()
        .collect();
    out.say(format!(
        "probe writes ({pod}): {} execs in {:.2} s ({} look, {} start, \
         {} append, {} read-back)",
        writes.len(),
        writes.iter().map(|s| s.millis).sum::<u64>() as f64 / 1_000.0,
        writes.iter().filter(|s| s.what == "probe look").count(),
        writes.iter().filter(|s| s.what == "probe start").count(),
        writes.iter().filter(|s| s.what == "probe append").count(),
        writes
            .iter()
            .filter(|s| s.what == "probe read-back")
            .count()
    ));
    out.check(pod_cgroups() == before, || {
        format!("{pod} left a pod behind")
    });
    out.check(skipped.is_empty(), || {
        format!("{pod}: setup changes no place: {skipped:?}")
    });
    for run in &runs {
        out.say(format!(
            "probe check {} ({pod}): {:?}, {:?}, tail {} B",
            run.check,
            run.status,
            run.outcome,
            run.tail.len()
        ));
        if run.check == CodeCheck::Typecheck {
            out.say(format!(
                "TypeScript codes in the typecheck's tail ({pod}): {:?}",
                ts_codes(&run.tail)
            ));
        }
        if run.outcome != CodeCheckOutcome::Clean && !out.is_redacted() {
            out.say(format!(
                "--- tail of probe check {} ({pod})\n{}",
                run.check, run.tail
            ));
        }
    }
    let declared: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
    let ran: Vec<CodeCheck> = runs.iter().map(|r| r.check).collect();
    out.check(ran == declared, || {
        format!("{pod}: the runs {ran:?}, declared {declared:?}")
    });
    for run in &runs {
        let spec = out.some(loaded.checks.get(run.check), "a declared check");
        let want = if run.check == plant {
            (
                CodeCheckOutcome::Findings,
                ExitStatus::Code(spec.failure_exit),
            )
        } else {
            (CodeCheckOutcome::Clean, ExitStatus::Code(0))
        };
        out.check((run.outcome, run.status) == want, || {
            format!(
                "check {} ({pod}): {:?}, {:?}, not {want:?}: {}",
                run.check,
                run.outcome,
                run.status,
                shown(out, &run.tail)
            )
        });
    }
}

/// The replica as the per-fix probe sees it (ADR-084, D7): every call
/// passed on, each `probe_checks` timed and kept with the paths it
/// planted and its runs.
struct ProbeTimes<'a> {
    out: &'a Out,
    inner: &'a Pods,
    pods: std::sync::Mutex<Vec<ProbePod>>,
}

/// One pod of the per-fix probe: the paths it planted, its seconds, what
/// `probe_checks` gave and the length of the workspace it started from.
type ProbePod = (Vec<String>, f64, Result<ProbedChecks, ReplicaError>, usize);

impl Replica for ProbeTimes<'_> {
    fn check(&self, config: &boneli_app::ReplicaConfig) -> Result<(), ReplicaError> {
        self.inner.check(config)
    }
    fn egress(&self, config: &boneli_app::ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.inner.egress(config)
    }
    fn prepare(
        &self,
        config: &boneli_app::ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<boneli_app::Broker>,
    ) -> boneli_app::PrepareReport {
        self.inner.prepare(config, workspace, egress)
    }
    fn agent_policy(&self) -> boneli_app::AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.inner.runner_paths(prepared)
    }
    fn code_checks(&self, prepared: &PreparedId) -> Result<Vec<CodeCheck>, ReplicaError> {
        self.inner.code_checks(prepared)
    }
    fn check_commands(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::CheckCommand>, ReplicaError> {
        self.inner.check_commands(prepared)
    }
    fn excluded_files(
        &self,
        prepared: &PreparedId,
    ) -> Result<Vec<boneli_app::ExcludedFiles>, ReplicaError> {
        self.inner.excluded_files(prepared)
    }
    fn gate_inputs(
        &self,
        config: &boneli_app::ReplicaConfig,
    ) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
    }
    fn open(
        &self,
        prepared: &PreparedId,
        phase: boneli_app::Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<boneli_app::Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        self.inner.open(prepared, phase, workspace, brokers)
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        self.inner.open_checked(prepared, workspace)
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<ProbedChecks, ReplicaError> {
        let paths: Vec<String> = files.iter().map(|f| f.path.as_str().to_owned()).collect();
        let before = pod_cgroups();
        let started = std::time::Instant::now();
        let out = self.inner.probe_checks(prepared, workspace, files);
        let seconds = started.elapsed().as_secs_f64();
        self.out.check(pod_cgroups() == before, || {
            "a per-fix probe pod was left behind".to_owned()
        });
        self.out.say(format!(
            "per-fix probe pod planting {paths:?}: {seconds:.1} s"
        ));
        lock(&self.pods).push((paths, seconds, out.clone(), workspace.as_bytes().len()));
        out
    }
    fn run_data(
        &self,
        pod: &ReplicaPodId,
        run: &boneli_domain::RunId,
    ) -> Result<boneli_app::RunData, ReplicaError> {
        self.inner.run_data(pod, run)
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &boneli_domain::RunId,
        selection: &boneli_app::Selection,
    ) -> Result<boneli_app::TestReport, ReplicaError> {
        self.inner.test(pod, run, selection)
    }
    fn suites(&self, config: &boneli_app::ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
        self.inner.suites(config)
    }
    fn plant(
        &self,
        pod: &ReplicaPodId,
        files: &[(RelativePath, Vec<u8>)],
    ) -> Result<(), ReplicaError> {
        self.inner.plant(pod, files)
    }
    fn export(&self, pod: &ReplicaPodId) -> Result<Vec<u8>, ReplicaError> {
        self.inner.export(pod)
    }
    fn export_with_skipped(
        &self,
        pod: &ReplicaPodId,
    ) -> Result<boneli_app::WorkspaceExport, ReplicaError> {
        self.inner.export_with_skipped(pod)
    }
    fn adopt(
        &self,
        config: &boneli_app::ReplicaConfig,
        adoption: &boneli_app::Adoption,
    ) -> Result<boneli_app::ReplicaConfig, ReplicaError> {
        self.inner.adopt(config, adoption)
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<boneli_app::SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.inner.close(pod)
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        self.inner.release(prepared)
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl LintTool {
    /// The tool's name, as the per-fix probe's labels give it.
    fn name(self) -> &'static str {
        match self {
            LintTool::Biome => "Biome",
            LintTool::Oxlint => "oxlint",
        }
    }
}

/// What the per-fix probe runs on: the ports and the gate's inputs that
/// every case shares.
struct ProbeRig<'a> {
    out: &'a Out,
    pods: &'a Pods,
    git: &'a GitCli,
    prepared: &'a PreparedId,
    declared: Vec<CodeCheck>,
    runner: Vec<RelativePath>,
    commands: Vec<boneli_app::CheckCommand>,
    test_file: RelativePath,
    /// Every probe pod's seconds over all cases, for `t_max`.
    seconds: Vec<f64>,
}

/// One case's pods, as [`ProbeRig::case`] gives them.
struct CaseRun {
    statuses: Vec<(CodeCheck, boneli_domain::CodeCheckStatus)>,
    pods: Vec<ProbePod>,
}

impl CaseRun {
    /// The outcomes of the n-th pod's runs, declared order.
    fn outcomes(&self, out: &Out, n: usize) -> Vec<CodeCheckOutcome> {
        let pod = out.some(self.pods.get(n), &format!("probe pod {}", n + 1));
        match &pod.2 {
            Ok(probed) => probed.runs.iter().map(|r| r.outcome).collect(),
            Err(e) => out.fail(format!("pod {}: {}", n + 1, out.error(e))),
        }
    }

    /// The paths the n-th pod planted.
    fn planted<'a>(&'a self, out: &Out, n: usize) -> &'a [String] {
        &out.some(self.pods.get(n), &format!("probe pod {}", n + 1))
            .0
    }
}

impl ProbeRig<'_> {
    /// `fix_probe::probe` on the fix `changes` makes to `base`, with the
    /// checks' base outcome `base_clean` and the gate's id `id`; prints
    /// every pod (F's or the base's, its files, created ones marked, its
    /// seconds, runs, skips and names) and the statuses.
    fn case(
        &mut self,
        label: &str,
        base: &CheckoutId,
        changes: &[(String, Option<String>)],
        base_clean: bool,
        id: &str,
    ) -> CaseRun {
        use boneli_verifier_replica::fix_probe::{Fix, ProbedCheck, probe};
        let out = self.out;
        let diff = crate::verifier::diff_of(
            self.git,
            base,
            &changes
                .iter()
                .map(|(p, t)| (p.as_str(), t.as_deref()))
                .collect::<Vec<_>>(),
        );
        let with_fix = out.must(self.git.apply(base, &diff), "apply the fix");
        let patch = out.some(
            out.must(self.git.patch_between(base, &with_fix), "the fix's patch")
                .ok(),
            "UTF-8 paths",
        );
        let fix_tree = out.must(self.git.files(&with_fix), "the fix's files");
        let base_tree = out.must(self.git.files(base), "the base's files");
        let base_len = out.must(self.git.snapshot(base), "snapshot").len();
        let fix_len = out.must(self.git.snapshot(&with_fix), "snapshot").len();
        let probed: Vec<ProbedCheck> = self
            .declared
            .iter()
            .map(|check| ProbedCheck {
                check: *check,
                base_clean,
            })
            .collect();
        let timed = ProbeTimes {
            out,
            inner: self.pods,
            pods: std::sync::Mutex::new(Vec::new()),
        };
        let fix = Fix {
            base,
            with_fix: &with_fix,
            patch: &patch,
            tree: &fix_tree,
            base_tree: &base_tree,
            test_file: &self.test_file,
            id,
        };
        let started = std::time::Instant::now();
        let statuses = probe(
            self.git,
            &timed,
            self.prepared,
            &fix,
            &self.runner,
            &self.commands,
            &probed,
        );
        let seconds = started.elapsed().as_secs_f64();
        let seen = lock(&timed.pods).clone();
        for (n, (files, pod_seconds, got, len)) in seen.iter().enumerate() {
            let from = match (*len == fix_len, *len == base_len) {
                (true, false) => "F",
                (false, true) => "the base",
                _ => "F or the base",
            };
            out.say(format!(
                "per-fix probe {label} pod {}: from {from}, {pod_seconds:.1} s, {files:?}",
                n + 1
            ));
            match got {
                Ok(ProbedChecks {
                    runs,
                    skipped,
                    named,
                }) => {
                    for run in runs {
                        out.say(format!(
                            "per-fix probe {label} pod {}: {} {:?}, {:?}, tail {} B",
                            n + 1,
                            run.check,
                            run.status,
                            run.outcome,
                            run.tail.len()
                        ));
                    }
                    out.say(format!(
                        "per-fix probe {label} pod {}: skipped {skipped:?}, named {named:?}",
                        n + 1
                    ));
                }
                Err(e) => out.say(format!(
                    "per-fix probe {label} pod {}: {}",
                    n + 1,
                    out.error(e)
                )),
            }
            self.seconds.push(*pod_seconds);
        }
        out.say(format!(
            "per-fix probe {label}: id {id}, {} pods in {seconds:.1} s",
            seen.len()
        ));
        let statuses = match statuses {
            Ok(statuses) => statuses,
            Err(e) => out.fail(format!("the per-fix probe {label}: {}", e.detail())),
        };
        out.say(format!("per-fix probe {label} statuses: {statuses:?}"));
        CaseRun {
            statuses,
            pods: seen,
        }
    }

    /// One `probe_checks` on `base` with `file` planted for every declared
    /// check: what each check's whole output names (ADR-091, D2).
    fn named_on(
        &mut self,
        label: &str,
        base: &CheckoutId,
        file: &RelativePath,
    ) -> Vec<boneli_app::NamedFiles> {
        let out = self.out;
        let bytes = out.some(out.must(self.git.read(base, file), "read"), "a file");
        let text = out.must(std::str::from_utf8(&bytes), "UTF-8");
        let workspace = WorkspaceBytes::new(out.must(self.git.snapshot(base), "snapshot"));
        let started = std::time::Instant::now();
        let probed = out.must_replica(
            self.pods.probe_checks(
                self.prepared,
                &workspace,
                &[ProbeFile {
                    path: file.clone(),
                    base: Some(bytes.clone()),
                    planted: boneli_app::check_probe::planted_with(text, &self.declared)
                        .into_bytes(),
                }],
            ),
            &format!("probe_checks ({label})"),
        );
        let seconds = started.elapsed().as_secs_f64();
        self.seconds.push(seconds);
        for run in &probed.runs {
            out.say(format!(
                "{label}: {} {:?}, {:?}, tail {} B, {seconds:.1} s",
                run.check,
                run.status,
                run.outcome,
                run.tail.len()
            ));
        }
        out.say(format!(
            "{label}: skipped {:?}, named {:?}",
            probed.skipped, probed.named
        ));
        probed.named
    }
}

/// The per-fix probe of the fix gate (#296, ADR-084 D7; #314, ADR-091 D7),
/// each case through `boneli-verifier-replica`'s `fix_probe::probe` as the
/// gate probes it after pod F2, every pod timed (the `t_max` ADR-091 D5
/// takes), every pod's files, runs, skips and names printed:
///
/// - **M0** (ADR-084): a fix that appends a line comment to the first
///   place-rule TypeScript file under each prefix of the cases' `places`:
///   pod P*n* (the n-th place) `Findings` for each check that reads it and
///   `Clean` for the others, then the U pods of the free slots and the base
///   pods; each check `Passed` when it reads every place, else `NotRead`
///   with the places it misses (Cal.diy: `apps/api/v2` read by neither,
///   `packages/app-store` by both, so each `NotRead { 2, 1 }`).
///
/// With the cases' `gaps`, on the prefix no check reads (U) and the one
/// both read (R):
///
/// - **M1** (gap 1): a fix that adds the gaps' `added_unread` and appends
///   a comment to R's file: the base pods create the added file as a file
///   of its plants alone; each check `NotRead { 2, 1 }`.
/// - **M2** (gap 3): a base' with a side-effect import of a sibling added
///   to R's file, and a fix that removes it: the sibling is a dropped
///   target, the first U pod, read by both checks; each check
///   `Passed { 1 }`.
/// - **M3** (gap 4): a red base'' (one lint error and one TS2322 in a
///   second file R' under R's prefix) and a fix that repairs R' and
///   appends a comment to U's file: the base pods on base'' name nothing
///   planted, so each check `NotRead { 2, 1 }`; then one `probe_checks` on
///   base'' with R's file planted, which both checks' output must name,
///   and one on a base''' with the gaps' `many_lint_errors` lint errors in
///   R', whose names are printed, not asserted (the lint's print limit,
///   ADR-091 A2).
/// - **The importer scan's reads**: every unchanged candidate read once
///   in the scan order, up to `MAX_IMPORTER_READS`, each `Git::read` timed
///   (the `r_max` of ADR-091 D5), with the share of the candidates read.
#[allow(clippy::too_many_arguments)]
pub(super) fn fix_probe_pods(
    out: &Out,
    pods: &Pods,
    held: &Held<'_, Pods>,
    git: &GitCli,
    checkout: &CheckoutId,
    prepared: &PreparedId,
    loaded: &Config,
    runner_paths: &[String],
    lint_tool: LintTool,
    cases: &FixProbeCases,
) {
    use boneli_app::check_probe::{
        MAX_IMPORTER_READS, import_specifiers, resolve_specifier, scan_order, unchanged_candidates,
    };
    use boneli_domain::{CodeCheckStatus, Misses, NotConfiguredReason};
    use std::num::NonZeroU32;

    out.check(held.open.is_empty(), || {
        "the per-fix probe's pods open alone".to_owned()
    });
    let declared: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
    let runner: Vec<RelativePath> = runner_paths
        .iter()
        .map(|p| out.some(RelativePath::parse(p).ok(), "a runner path"))
        .collect();
    let tree = out.must(git.files(checkout), "the checkout's files");
    let found = candidates(&tree, &declared, &[], &runner);
    let accepted_text = |p: &RelativePath| -> Option<String> {
        let content = out.must(git.read(checkout, p), "read")?;
        boneli_app::check_probe::accepted(&content).map(str::to_owned)
    };
    // The first place-rule file under each prefix.
    let mut picked: Vec<(&str, RelativePath, String)> = Vec::new();
    for (prefix, _) in cases.places {
        let (path, text) = out.some(
            found
                .files
                .iter()
                .filter(|p| p.as_str().starts_with(prefix))
                .find_map(|p| Some((p.clone(), accepted_text(p)?))),
            &format!("a place under {prefix}"),
        );
        out.say(format!(
            "per-fix probe place {}: {} B",
            path.as_str(),
            text.len()
        ));
        picked.push((prefix, path, text));
    }
    // M3's R', a second file under R's prefix, found before any pod.
    let red = cases.gaps.as_ref().map(|gaps| {
        let store = place_of(out, &picked, gaps.read);
        let (red_file, red_text) = out.some(
            found
                .files
                .iter()
                .filter(|p| p.as_str().starts_with(gaps.read) && **p != store.0)
                .filter(|p| p.as_str().ends_with(".ts"))
                .find_map(|p| Some((p.clone(), accepted_text(p)?))),
            &format!("a second place under {}", gaps.read),
        );
        out.say(format!("per-fix probe M3's R: {}", red_file.as_str()));
        (red_file, red_text)
    });
    let commented = |text: &str| format!("{text}// A line the fix adds.\n");
    let mut rig = ProbeRig {
        out,
        pods,
        git,
        prepared,
        commands: out.must_replica(pods.check_commands(prepared), "the check commands"),
        declared: declared.clone(),
        runner: runner.clone(),
        test_file: out.some(RelativePath::parse(cases.test_file).ok(), "the test file"),
        seconds: Vec::new(),
    };
    let n = |v: usize| {
        out.some(
            u32::try_from(v).ok().and_then(NonZeroU32::new),
            "a count that is not 0",
        )
    };
    let not_read = |places: usize, missed: usize| {
        CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
            out.some(Misses::new(n(places), n(missed)), "missed at most places"),
        ))
    };
    let each = |status: CodeCheckStatus| -> Vec<(CodeCheck, CodeCheckStatus)> {
        declared.iter().map(|c| (*c, status)).collect()
    };
    let clean = vec![CodeCheckOutcome::Clean; declared.len()];
    let findings = vec![CodeCheckOutcome::Findings; declared.len()];

    // M0: every place modified, each read by the checks the cases name.
    let m0 = rig.case(
        "M0",
        checkout,
        &picked
            .iter()
            .map(|(_, path, text)| (path.as_str().to_owned(), Some(commented(text))))
            .collect::<Vec<_>>(),
        true,
        "m0",
    );
    for (at, ((_, reads), (_, path, _))) in cases.places.iter().zip(&picked).enumerate() {
        let planted = m0.planted(out, at);
        out.check(planted == [path.as_str()], || {
            format!("P{}: {planted:?}, not {}", at + 1, path.as_str())
        });
        let want: Vec<CodeCheckOutcome> = declared
            .iter()
            .map(|c| {
                if reads.contains(c) {
                    CodeCheckOutcome::Findings
                } else {
                    CodeCheckOutcome::Clean
                }
            })
            .collect();
        let got = m0.outcomes(out, at);
        out.check(got == want, || {
            format!("P{} ({}): {got:?}, not {want:?}", at + 1, path.as_str())
        });
    }
    let places = cases.places.len();
    let want: Vec<(CodeCheck, CodeCheckStatus)> = declared
        .iter()
        .map(|c| {
            let missed = cases
                .places
                .iter()
                .filter(|(_, reads)| !reads.contains(c))
                .count();
            let status = if missed == 0 {
                CodeCheckStatus::Passed { places: n(places) }
            } else {
                not_read(places, missed)
            };
            (*c, status)
        })
        .collect();
    out.check(m0.statuses == want, || {
        format!("M0: {:?}, not {want:?}", m0.statuses)
    });

    let (Some(gaps), Some((red_file, red_text))) = (&cases.gaps, red) else {
        probe_seconds(out, &rig);
        return;
    };
    let (api, api_text) = place_of(out, &picked, gaps.unread);
    let (store, store_text) = place_of(out, &picked, gaps.read);
    let tool = lint_tool.name();

    // M1: a file added where no check reads it.
    let m1 = rig.case(
        "M1",
        checkout,
        &[
            (
                gaps.added_unread.to_owned(),
                Some("export const boneliAdded = 1;\n".to_owned()),
            ),
            (store.as_str().to_owned(), Some(commented(&store_text))),
        ],
        true,
        "m1",
    );
    let added = gaps.added_unread;
    out.check(m1.planted(out, 0) == [added], || {
        format!("P1: {:?}, not {added}", m1.planted(out, 0))
    });
    out.check(m1.outcomes(out, 0) == clean, || format!("P1 ({added})"));
    out.check(
        m1.pods
            .iter()
            .skip(2)
            .any(|(files, ..)| files.iter().any(|f| f == added)),
        || format!("a base pod creates {added}"),
    );
    out.check(m1.statuses == each(not_read(2, 1)), || {
        format!("M1: {:?}", m1.statuses)
    });

    // M2: base' imports a sibling of R's file for its side effects; the
    // fix drops the import. The sibling must be one the file does not
    // import already, or dropping the line drops no target.
    let imported: Vec<&RelativePath> = import_specifiers(&store_text)
        .iter()
        .flat_map(|s| resolve_specifier(store.as_str(), s, &tree.files))
        .collect();
    let dir = store
        .as_str()
        .rsplit_once('/')
        .map_or("", |(d, _)| d)
        .to_owned();
    let (sibling, stem) = out.some(
        found
            .files
            .iter()
            .filter(|p| *p != &store && !imported.contains(p))
            .filter_map(|p| {
                let rest = p.as_str().strip_prefix(&format!("{dir}/"))?;
                let stem = rest
                    .strip_suffix(".ts")
                    .or_else(|| rest.strip_suffix(".tsx"))?;
                (!stem.contains('/') && !stem.contains('.')).then(|| (p.clone(), stem.to_owned()))
            })
            .find(|(p, stem)| {
                accepted_text(p).is_some()
                    && resolve_specifier(store.as_str(), &format!("./{stem}"), &tree.files)
                        == vec![p]
            }),
        &format!("a sibling of {}", store.as_str()),
    );
    out.say(format!(
        "per-fix probe M2: {} imports ./{stem} ({}) on base'",
        store.as_str(),
        sibling.as_str()
    ));
    let base_import = crate::verifier::diff_of(
        git,
        checkout,
        &[(
            store.as_str(),
            Some(&format!("{store_text}import \"./{stem}\";\n")),
        )],
    );
    let base_prime = out.must(git.apply(checkout, &base_import), "base'");
    let m2 = rig.case(
        "M2",
        &base_prime,
        &[(store.as_str().to_owned(), Some(store_text.clone()))],
        true,
        "m2",
    );
    out.check(m2.planted(out, 0) == [store.as_str()], || {
        format!("P1: {:?}", m2.planted(out, 0))
    });
    out.check(m2.planted(out, 1) == [sibling.as_str()], || {
        format!(
            "U1, the dropped target {}: {:?}",
            sibling.as_str(),
            m2.planted(out, 1)
        )
    });
    out.check(m2.outcomes(out, 1) == findings, || {
        format!("U1 ({})", sibling.as_str())
    });
    let passed = CodeCheckStatus::Passed { places: n(1) };
    out.check(m2.statuses == each(passed), || {
        format!("M2: {:?}", m2.statuses)
    });

    // M3: a red base'' (one lint error, one TS2322 in R'), a fix that
    // repairs R' and misses U's file.
    let red_lines = |errors: usize| {
        format!(
            "{red_text}{}export const boneliRed: number = \"red\";\n",
            "debugger;\n".repeat(errors)
        )
    };
    let red_base = |errors: usize| {
        let diff = crate::verifier::diff_of(
            git,
            checkout,
            &[(red_file.as_str(), Some(&red_lines(errors)))],
        );
        out.must(git.apply(checkout, &diff), "a red base")
    };
    let red = red_base(1);
    let m3 = rig.case(
        "M3",
        &red,
        &[
            (api.as_str().to_owned(), Some(commented(&api_text))),
            (red_file.as_str().to_owned(), Some(red_text.clone())),
        ],
        false,
        "m3",
    );
    out.check(m3.outcomes(out, 0) == clean, || {
        format!("P1 ({})", api.as_str())
    });
    out.check(m3.statuses == each(not_read(2, 1)), || {
        format!("M3: {:?}", m3.statuses)
    });
    // The red base names a planted file in scope, in both checks' output.
    let named = rig.named_on(&format!("M3 red base, one {tool} error"), &red, &store);
    for check in &declared {
        let files = named
            .iter()
            .find(|n| n.check == *check)
            .map(|n| n.files.clone())
            .unwrap_or_default();
        out.check(files == std::slice::from_ref(&store), || {
            format!("{check} names the planted file: {files:?}")
        });
    }
    // Over the lint's default print limit: recorded, not asserted (A2).
    let many = red_base(gaps.many_lint_errors);
    rig.named_on(
        &format!("M3 red base, {} {tool} errors", gaps.many_lint_errors),
        &many,
        &store,
    );

    // The importer scan's reads: every unchanged candidate in the scan
    // order, up to the bound, each read timed.
    let pool = unchanged_candidates(&tree, &[], &declared, &rig.test_file, &runner);
    let order = scan_order("scan", &pool);
    let mut times: Vec<f64> = Vec::new();
    let mut importers = 0usize;
    let started = std::time::Instant::now();
    for at in order.iter().take(MAX_IMPORTER_READS) {
        let read = std::time::Instant::now();
        let content = out.must(git.read(checkout, &pool[*at]), "read");
        times.push(read.elapsed().as_secs_f64());
        if content.is_some_and(|c| {
            std::str::from_utf8(&c).is_ok_and(|t| !import_specifiers(t).is_empty())
        }) {
            importers += 1;
        }
    }
    let total = started.elapsed().as_secs_f64();
    times.sort_by(f64::total_cmp);
    out.say(format!(
        "importer scan: {} of {} candidates read ({:.1} %, bound {}), \
         {importers} with an import, {total:.1} s, per read p50 {:.1} ms, max {:.1} ms",
        times.len(),
        pool.len(),
        100.0 * times.len() as f64 / pool.len().max(1) as f64,
        MAX_IMPORTER_READS,
        1000.0 * times.get(times.len() / 2).copied().unwrap_or(0.0),
        1000.0 * times.last().copied().unwrap_or(0.0),
    ));
    probe_seconds(out, &rig);
}

/// The file M0 changes under `prefix`, with its text.
fn place_of(
    out: &Out,
    picked: &[(&str, RelativePath, String)],
    prefix: &str,
) -> (RelativePath, String) {
    let (_, path, text) = out.some(
        picked.iter().find(|(p, _, _)| *p == prefix),
        &format!("a place of M0 under {prefix}"),
    );
    (path.clone(), text.clone())
}

/// The per-fix probe's pod count and slowest pod, last.
fn probe_seconds(out: &Out, rig: &ProbeRig<'_>) {
    let slowest = rig.seconds.iter().copied().fold(0.0, f64::max);
    out.say(format!(
        "per-fix probe: {} pods, slowest {slowest:.1} s",
        rig.seconds.len()
    ));
}

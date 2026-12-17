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
//! pod of the test is open.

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
use super::driver::{Pods, Recorder};
use crate::{Kind, TreeRule, Workspace, parent};

/// What a replica with code checks plants and replaces (#233).
pub(crate) struct CodeCheckProbes {
    /// The files pod P adds to the base, each with one finding of its
    /// check: the check, the path and the text.
    pub plants: &'static [(CodeCheck, &'static str, &'static str)],
    /// The base link the guard step keeps (ADR-075, known limit 4), and
    /// its target.
    pub guarded_link: (&'static str, &'static str),
    /// The guard's index in `setup`, which pod G's error must name.
    pub guard_step: usize,
    /// An argument of the setup step the trace runs again.
    pub traced_step: &'static str,
    /// The passed cases per suite measured before the checks, printed
    /// next to the baseline's.
    pub passed_before: &'static [(&'static str, u64)],
    /// The directories of the typecheck's projects, by which a place is
    /// printed as inside one or not (a lower bound: `tsc` also follows
    /// imports).
    pub typecheck_projects: &'static [&'static str],
}

/// The name rule of ADR-075 D1 as `boneli-verifier-replica` applies it
/// (`runner_paths.rs`, `CHECK_CONFIG_NAMES` and `check_config_name`):
/// whether a path is one the fix gate refuses at any depth on a replica
/// with checks.
fn check_config_name(path: &str) -> bool {
    const NAMES: [&str; 22] = [
        "biome.json",
        "biome.jsonc",
        ".biome.json",
        ".biome.jsonc",
        ".gitignore",
        ".ignore",
        "tsconfig.json",
        "jsconfig.json",
        "eslint.config.js",
        "eslint.config.mjs",
        "eslint.config.cjs",
        "eslint.config.ts",
        "eslint.config.mts",
        "eslint.config.cts",
        ".eslintrc",
        ".eslintrc.js",
        ".eslintrc.cjs",
        ".eslintrc.yaml",
        ".eslintrc.yml",
        ".eslintrc.json",
        ".eslintignore",
        ".eslintcache",
    ];
    let last = path.rsplit('/').next().unwrap_or(path);
    let tsconfig = last
        .strip_prefix("tsconfig.")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|middle| !middle.is_empty());
    NAMES.contains(&last) || tsconfig || last.ends_with(".tsbuildinfo") || node_modules(path)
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
fn entries(workspace: &WorkspaceBytes) -> Vec<(String, Kind, Vec<u8>)> {
    Workspace::<TreeRule>::decode(workspace.as_bytes(), DEFAULT_MAX_NODES)
        .expect("the workspace")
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
fn replacing(base: &WorkspaceBytes, path: &str, data: &[u8]) -> WorkspaceBytes {
    let base = Workspace::<TreeRule>::decode(base.as_bytes(), DEFAULT_MAX_NODES)
        .expect("the base workspace");
    let mut found = 0;
    let mut out: Vec<(TreePath, Kind, Vec<u8>)> = Vec::new();
    for (p, kind, bytes) in base.iter() {
        if p.as_bytes() == path.as_bytes() {
            found += 1;
            out.push((p.clone(), Kind::File, data.to_vec()));
        } else {
            out.push((p.clone(), kind, bytes.to_vec()));
        }
    }
    assert_eq!(found, 1, "{path} in the base");
    WorkspaceBytes::new(
        Workspace::<TreeRule>::from_sorted(out, DEFAULT_MAX_NODES)
            .expect("the entries")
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
pub(super) fn base_links(workspace: &WorkspaceBytes, runner_paths: &[String]) {
    let links: Vec<(String, String)> = entries(workspace)
        .into_iter()
        .filter(|(_, kind, _)| *kind == Kind::Symlink)
        .map(|(p, _, target)| (p, String::from_utf8_lossy(&target).into_owned()))
        .collect();
    println!(
        "replica acceptance: {} base link(s): {links:?}",
        links.len()
    );
    for (link, _) in &links {
        if let Some(r) = runner_paths.iter().find(|r| related(link, r)) {
            panic!("the base link {link} is at, above or beneath the runner path {r}");
        }
        assert!(
            !check_config_name(link),
            "the base link {link} is at a name the code checks read"
        );
    }
}

/// `open_checked` on `workspace`, timed; each run printed with the
/// exec's wall time and the pod's `memory.peak` after it, from the
/// recorder. The pod is held until the caller closes it.
pub(super) fn open_checked(
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    which: &str,
) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
    let mark = recorder.seen().len();
    let started = std::time::Instant::now();
    let got = pods.open_checked(prepared, workspace);
    let millis = started.elapsed().as_millis();
    let seen = recorder.seen();
    let execs: Vec<_> = seen[mark..]
        .iter()
        .filter(|s| s.what.starts_with("check "))
        .collect();
    let in_checks: u64 = execs.iter().map(|s| s.millis).sum();
    println!(
        "replica acceptance: open_checked ({which}): {:.1} s, of which the checks {:.1} s",
        millis as f64 / 1_000.0,
        in_checks as f64 / 1_000.0
    );
    let (pod, runs) = got?;
    held.open.push(pod.clone());
    for (run, exec) in runs.iter().zip(&execs) {
        println!(
            "replica acceptance: check {} ({which}): {:?}, {:?}, tail {} B, refusals {}{}, \
             {:.1} s, stdout {} B, stderr {} B, pod memory.peak {} B",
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
        );
        if run.outcome != CodeCheckOutcome::Clean {
            println!(
                "replica acceptance: --- tail of check {} ({which})\n{}",
                run.check, run.tail
            );
        }
    }
    assert_eq!(runs.len(), execs.len(), "one exec per check run ({which})");
    Ok((pod, runs))
}

/// Every run `Clean` with `Code(0)`, one per declared check in order.
pub(super) fn assert_clean(runs: &[CodeCheckRun], declared: &[CodeCheck], which: &str) {
    let checks: Vec<CodeCheck> = runs.iter().map(|r| r.check).collect();
    assert_eq!(checks, declared, "the runs of {which}");
    for r in runs {
        assert_eq!(
            (r.outcome, r.status),
            (CodeCheckOutcome::Clean, ExitStatus::Code(0)),
            "check {} ({which}): {}",
            r.check,
            r.tail
        );
    }
}

/// Pod K: a checked pod on the base before the main pod, closed again
/// after `opened` looked at it. Its runs, for the main pod's to equal.
pub(super) fn pod_k(
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    declared: &[CodeCheck],
    opened: impl FnOnce(&ReplicaPodId),
) -> Vec<CodeCheckRun> {
    assert!(held.open.is_empty(), "pod K opens alone");
    let (pod, runs) = open_checked(pods, recorder, held, prepared, workspace, "pod K")
        .unwrap_or_else(|e| panic!("open_checked (pod K): {e}"));
    assert_clean(&runs, declared, "pod K");
    opened(&pod);
    super::timed("close (pod K)", || pods.close(&pod)).expect("close pod K");
    held.open.clear();
    runs
}

/// One command in the pod's first container.
fn run_in(
    pods: &Pods,
    pod: &ReplicaPodId,
    command: Command,
    limits: Limits,
) -> (ExitStatus, String) {
    let id = pods.sandbox(pod).expect("the pod's sandbox");
    let out = pods
        .sandbox_port()
        .exec(&id, &command, &limits)
        .unwrap_or_else(|e| panic!("exec {}: {e}", command.program));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status, text)
}

/// A `/bin/sh -c` script in the app container with a plain `PATH`.
fn sh(pods: &Pods, pod: &ReplicaPodId, script: &str, args: &[&str]) -> (ExitStatus, String) {
    let mut argv = vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    run_in(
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
/// tracked files written since setup began (newer than `/workspace/.vite-temp`,
/// which setup's first step makes), each of which must be a runner path:
/// a fix that changes a file setup overwrites would carry bytes no check
/// read. Right after the open, before any test.
pub(super) fn after_open(
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    workspace: &WorkspaceBytes,
    runner_paths: &[String],
) {
    let (status, text) = sh(
        pods,
        pod,
        "exec stat -f -c '%b %f %S %c %d' /workspace",
        &[],
    );
    assert_eq!(status, ExitStatus::Code(0), "stat -f: {text}");
    let f: Vec<u64> = text
        .split_whitespace()
        .map(|v| v.parse().expect("a number"))
        .collect();
    let (bytes, inodes) = ((f[0] - f[1]) * f[2], f[3] - f[4]);
    let limits = &loaded.run_limits;
    println!(
        "replica acceptance: the workspace after the checks: {bytes} B of workspace_bytes {} \
         ({:.1} %), {inodes} inodes of workspace_inodes {} ({:.1} %)",
        limits.workspace_bytes,
        100.0 * bytes as f64 / limits.workspace_bytes as f64,
        limits.workspace_inodes,
        100.0 * inodes as f64 / limits.workspace_inodes as f64
    );
    assert!(bytes <= limits.workspace_bytes && inodes <= limits.workspace_inodes);
    let (status, text) = sh(
        pods,
        pod,
        "cd /workspace && exec find . -name node_modules -prune -o \\( -type f -o -type l \\) \
         -newer .vite-temp -print",
        &[],
    );
    assert_eq!(status, ExitStatus::Code(0), "find: {text}");
    let written: BTreeSet<&str> = text.lines().filter_map(|l| l.strip_prefix("./")).collect();
    let tracked: BTreeSet<String> = entries(workspace).into_iter().map(|(p, _, _)| p).collect();
    let overwritten: Vec<&str> = written
        .iter()
        .copied()
        .filter(|p| tracked.contains(*p))
        .collect();
    println!(
        "replica acceptance: {} file(s) written since setup began, {} of them tracked: \
         {overwritten:?}",
        written.len(),
        overwritten.len()
    );
    for path in overwritten {
        assert!(
            runner_paths.iter().any(|r| beneath(path, r)),
            "setup wrote the tracked {path}, which is no runner path"
        );
    }
}

/// The setup step that holds `argument`, its command with `more`
/// variables added.
fn setup_step(loaded: &Config, argument: &str, more: &[(&str, &str)]) -> (Command, Limits) {
    let step = loaded
        .setup
        .iter()
        .find(|s| {
            s.run
                .args
                .iter()
                .any(|a| a.literal().as_deref() == Some(argument))
        })
        .unwrap_or_else(|| panic!("a setup step with {argument:?}"));
    let args: Vec<String> = step.run.args.iter().filter_map(|a| a.literal()).collect();
    assert_eq!(args.len(), step.run.args.len(), "a literal step");
    let mut environment: Vec<(String, String)> = step
        .environment
        .0
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), v.literal()?)))
        .collect();
    assert_eq!(
        environment.len(),
        step.environment.0.len(),
        "literal variables"
    );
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

/// Setup's traced step again with every CommonJS module load logged and Prisma's
/// env and configuration debug output, then the exposure probe and the
/// tools' exit codes; last in the main pod.
pub(super) fn trace_and_probe(
    pods: &Pods,
    pod: &ReplicaPodId,
    loaded: &Config,
    runner_paths: &[String],
    probes: &CodeCheckProbes,
) {
    // The trace.
    let (status, text) = sh(
        pods,
        pod,
        "rm -f /tmp/boneli-trace.log && printf '%s' \"$1\" > /tmp/boneli-trace.cjs",
        &[TRACE_HOOK],
    );
    assert_eq!(status, ExitStatus::Code(0), "the trace hook: {text}");
    let (command, limits) = setup_step(
        loaded,
        probes.traced_step,
        &[
            ("NODE_OPTIONS", "--require=/tmp/boneli-trace.cjs"),
            ("DEBUG", "prisma:tryLoadEnv,prisma:loadEnv,prisma:config:*"),
        ],
    );
    let (status, output) =
        super::timed("setup's traced step", || run_in(pods, pod, command, limits));
    assert_eq!(status, ExitStatus::Code(0), "the traced step: {status:?}");
    let (_, log) = sh(pods, pod, "exec cat -- \"$1\"", &[TRACE_LOG]);
    let (all, pids, debug) = traced_paths(&log, &output);
    println!(
        "replica acceptance: Prisma's env and configuration debug lines ({}):\n{}",
        debug.len(),
        debug.join("\n")
    );
    let mut kept: Vec<(String, &str)> = Vec::new();
    let mut unlisted: Vec<String> = Vec::new();
    for path in all.iter().filter(|p| !node_modules(p)) {
        let last = path.rsplit('/').next().unwrap_or(path);
        let why = if runner_paths.iter().any(|r| beneath(path, r)) {
            "runner path"
        } else if last == "package.json" || check_config_name(path) {
            "a name the gate refuses at any depth"
        } else if path == probes.guarded_link.0 {
            "the base link the guard keeps"
        } else {
            unlisted.push(path.clone());
            continue;
        };
        kept.push((path.clone(), why));
    }
    println!(
        "replica acceptance: the traced step: {} process(es), {} workspace path(s), {} outside \
         node_modules: {kept:?}",
        pids.len(),
        all.len(),
        kept.len() + unlisted.len()
    );
    assert!(
        unlisted.is_empty(),
        "setup loads workspace files no check path covers: {unlisted:?}"
    );
    // Not vacuous: the generator the package's `bin` names ran under the
    // trace, so a generator's loads are seen.
    let generator = runner_paths
        .iter()
        .find(|p| p.ends_with("run-enum-generator.js"))
        .expect("the enum generator is a runner path");
    assert!(
        all.contains(generator),
        "the trace does not show {generator} loaded"
    );
    // The Prettier the kysely generator formats with (it resolves its
    // configuration from the working folder, ADR-075 known limit 4), and
    // the Prettier files the trace saw loaded.
    let (status, text) = sh(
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
    println!(
        "replica acceptance: Prettier: {status:?}, {}; the trace loaded node_modules/prettier \
         under {prettier:?}",
        text.trim()
    );

    // The exposure probe (printed): the guarded link replaced by a file
    // that sets NODE_OPTIONS, the step again, and whether a generator's
    // node loaded the probe.
    let (link, _) = probes.guarded_link;
    let (status, text) = sh(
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
    assert_eq!(status, ExitStatus::Code(0), "the probe's files: {text}");
    let (command, limits) = setup_step(loaded, probes.traced_step, &[]);
    let (status, _) = run_in(pods, pod, command, limits);
    let (_, marker) = sh(
        pods,
        pod,
        "cat /tmp/boneli-env-probe.marker 2>/dev/null || echo '(no marker)'",
        &[],
    );
    println!(
        "replica acceptance: exposure probe: {link} as a file that sets NODE_OPTIONS, the step \
         again: {status:?}; processes that loaded the probe:\n{marker}"
    );

    // The tools' exit codes on scratch projects (printed): where a
    // findings code equals a failure code, a broken tool counts as
    // findings, which fails closed.
    let (status, text) = sh(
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
    assert_eq!(status, ExitStatus::Code(0), "the exit codes: {text}");
    for line in text.lines() {
        println!("replica acceptance: exit code of {line}");
    }
}

/// Pod P: the base plus the planted findings; each check must give
/// `Findings` with its failure exit and every file planted for it in its
/// tail.
pub(super) fn pod_p(
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    probes: &CodeCheckProbes,
) {
    assert!(held.open.is_empty(), "pod P opens alone");
    let planted = crate::workspace_plus(
        workspace,
        probes
            .plants
            .iter()
            .map(|(_, path, text)| (*path, text.as_bytes().to_vec()))
            .collect(),
    );
    let (pod, runs) = open_checked(pods, recorder, held, prepared, &planted, "pod P")
        .unwrap_or_else(|e| panic!("open_checked (pod P): {e}"));
    for run in &runs {
        let spec = loaded.checks.get(run.check).expect("a declared check");
        assert_eq!(
            (run.outcome, run.status),
            (
                CodeCheckOutcome::Findings,
                ExitStatus::Code(spec.failure_exit)
            ),
            "check {} (pod P): {}",
            run.check,
            run.tail
        );
        for (_, path, _) in probes.plants.iter().filter(|(c, _, _)| *c == run.check) {
            assert!(
                run.tail.contains(path),
                "check {} (pod P): {path} not in the tail:\n{}",
                run.check,
                run.tail
            );
        }
    }
    super::timed("close (pod P)", || pods.close(&pod)).expect("close pod P");
    held.open.clear();
}

/// Pod G: the guarded base link replaced by a regular file; the open must
/// fail at the guard step and leave no pod behind.
pub(super) fn pod_g(
    pods: &Pods,
    recorder: &Recorder,
    held: &mut Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    probes: &CodeCheckProbes,
) {
    assert!(held.open.is_empty(), "pod G opens alone");
    let (link, target) = probes.guarded_link;
    let base = entries(workspace);
    assert!(
        base.iter()
            .any(|(p, k, t)| p == link && *k == Kind::Symlink && t == target.as_bytes()),
        "{link} -> {target} in the base"
    );
    let replaced = replacing(
        workspace,
        link,
        b"NODE_OPTIONS=--require=/tmp/boneli-env-probe.cjs\n",
    );
    let before = pod_cgroups();
    match open_checked(pods, recorder, held, prepared, &replaced, "pod G") {
        Err(ReplicaError::Setup { detail, .. }) => {
            println!("replica acceptance: pod G: Setup: {detail}");
            let step = format!("setup.step[{}]:", probes.guard_step);
            assert!(detail.starts_with(&step), "{step}: {detail}");
            assert!(detail.contains(link), "{detail}");
        }
        Err(other) => panic!("pod G: {other}"),
        Ok((pod, runs)) => panic!("pod G opened: {pod:?}, {runs:?}"),
    }
    assert_eq!(pod_cgroups(), before, "pod G left a pod behind");
}

/// The fresh id the probe's places are drawn with here: fixed, so every
/// run of the acceptance plants the same files (ADR-080, D1).
const PROBE_ID: &str = "replica-acceptance-probe";

/// A package setup compiles (`tsc --build --force`, `replicas/cal-diy.toml`
/// setup steps): a place there is one setup's own tsc would read.
const SETUP_COMPILED: &str = "packages/platform/types/";

/// The probe's places: the 8 a fixed id draws, then the same with the last
/// one replaced by a place in [`SETUP_COMPILED`] (ADR-080, D3).
pub(super) struct ProbePlaces {
    pub(super) drawn: Vec<Place>,
    pub(super) setup_compiled: Vec<Place>,
}

/// The places of the probe on the checkout, drawn as the build draws them
/// (ADR-080, D1), with the candidates they came from. Prints the
/// candidates, the share of them the content skip drops, by reason, and
/// each place with whether a lint path or a typecheck project holds it.
/// The second set moves the last place into the first acceptable
/// candidate of [`SETUP_COMPILED`].
pub(super) fn probe_places(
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
        })
        .collect();
    let runner: Vec<RelativePath> = runner_paths
        .iter()
        .map(|p| RelativePath::parse(p).expect("a runner path"))
        .collect();
    let tree = git.files(checkout).expect("the checkout's files");
    let found = candidates(&tree, &declared, &suites, &runner);
    // The content skip over every candidate, by reason (ADR-080, D1).
    let (mut large, mut binary, mut suppressed) = (0usize, 0usize, 0usize);
    for path in &found.files {
        let content = git
            .read(checkout, path)
            .expect("read")
            .expect("a tracked file");
        if content.len() > boneli_app::check_probe::MAX_PLACE_BYTES {
            large += 1;
        } else if std::str::from_utf8(&content).is_err() {
            binary += 1;
        } else if boneli_app::check_probe::accepted(&content).is_none() {
            suppressed += 1;
        }
    }
    let total = found.files.len();
    let skipped = large + binary + suppressed;
    println!(
        "replica acceptance: probe candidates: {total} of {} tracked files ({:?}); the content \
         skip drops {skipped} ({:.2} %): {large} over {} B, {binary} not UTF-8, {suppressed} \
         holding a suppression",
        tree.files.len(),
        found.family,
        100.0 * skipped as f64 / total.max(1) as f64,
        boneli_app::check_probe::MAX_PLACE_BYTES
    );
    let picked = places(&found.files, PROBE_ID, |p| git.read(checkout, p)).expect("the places");
    assert_eq!(
        picked.len(),
        boneli_app::PROBE_PLACES,
        "8 places on Cal.diy"
    );
    let lint_paths = lint_paths(loaded);
    let (mut in_lint, mut in_project) = (0, 0);
    for place in &picked {
        let path = place.path.as_str();
        let lint = lint_paths.iter().any(|r| beneath(path, r));
        let project = probes.typecheck_projects.iter().any(|r| beneath(path, r));
        in_lint += usize::from(lint);
        in_project += usize::from(project);
        println!(
            "replica acceptance: probe place {path}: {} B, under a lint path: {lint}, in a \
             typecheck project: {project}",
            place.content.len()
        );
    }
    println!(
        "replica acceptance: probe places under a lint path: {in_lint} of {}, in a typecheck \
         project: {in_project} of {}",
        picked.len(),
        picked.len()
    );
    let compiled = found
        .files
        .iter()
        .filter(|p| p.as_str().starts_with(SETUP_COMPILED))
        .filter(|p| !picked.iter().any(|q| q.path == **p))
        .find_map(|p| {
            let content = git.read(checkout, p).expect("read")?;
            let text = boneli_app::check_probe::accepted(&content)?.to_owned();
            Some(Place {
                path: p.clone(),
                content: text,
            })
        })
        .expect("a candidate setup compiles");
    println!(
        "replica acceptance: probe place setup compiles: {} ({} B), in place of {}",
        compiled.path.as_str(),
        compiled.content.len(),
        picked.last().map_or("", |p| p.path.as_str())
    );
    let mut setup_compiled = picked.clone();
    setup_compiled.pop();
    setup_compiled.push(compiled);
    ProbePlaces {
        drawn: picked,
        setup_compiled,
    }
}

/// The paths the lint command names: its arguments after `lint` that are
/// no flag.
fn lint_paths(loaded: &Config) -> Vec<String> {
    let spec = loaded.checks.get(CodeCheck::Lint).expect("a lint check");
    let args: Vec<String> = spec.run.args.iter().filter_map(|a| a.literal()).collect();
    let at = args.iter().position(|a| a == "lint").expect("biome lint");
    args[at + 1..]
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect()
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
/// report at error level there (ADR-080, D2).
pub(super) fn biome_per_rule(pods: &Pods, pod: &ReplicaPodId, loaded: &Config, picked: &[Place]) {
    // The tools' own versions, as the pod runs them: the measurements are
    // about these.
    for tool in [
        "/workspace/node_modules/@biomejs/biome/bin/biome",
        "/workspace/node_modules/typescript/bin/tsc",
    ] {
        let (status, text) = sh(
            pods,
            pod,
            "cd /workspace && exec /usr/local/bin/node \"$@\"",
            &[tool, "--version"],
        );
        println!(
            "replica acceptance: {tool} --version: {status:?}, {:?}",
            text.trim()
        );
    }
    let lint_paths = lint_paths(loaded);
    let linted: Vec<&Place> = picked
        .iter()
        .filter(|p| lint_paths.iter().any(|r| beneath(p.path.as_str(), r)))
        .collect();
    assert!(!linted.is_empty(), "no place under a lint path");
    for place in &linted {
        // The file cut to its content without trailing whitespace, then
        // the rest of what `planted` writes: byte for byte pod L's file.
        let kept = place.content.trim_end().len();
        let full = planted(&place.content, CodeCheck::Lint);
        let (status, text) = sh(
            pods,
            pod,
            "cd /workspace && truncate -s \"$2\" -- \"$1\" && printf '%s' \"$3\" >> \"$1\"",
            &[place.path.as_str(), &kept.to_string(), &full[kept..]],
        );
        assert_eq!(
            status,
            ExitStatus::Code(0),
            "planting {}: {text}",
            place.path.as_str()
        );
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
        pods,
        pod,
        "cd /workspace && exec /usr/local/bin/node \"$@\"",
        &args,
    );
    let counts: Vec<(&str, usize)> = LINT_PLANT_RULES
        .iter()
        .map(|rule| (*rule, text.lines().filter(|l| l.contains(rule)).count()))
        .collect();
    println!(
        "replica acceptance: biome on {} place(s) with the lint plant: {status:?}; \
         diagnostics per rule at --diagnostic-level=error: {counts:?}",
        linted.len()
    );
    let other: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(" lint/") && !LINT_PLANT_RULES.iter().any(|r| l.contains(r)))
        .collect();
    println!(
        "replica acceptance: biome diagnostics of other rules ({}): {other:?}",
        other.len()
    );
    biome_print_limit(pods, pod, &lint_paths);
}

/// `debugger;` lines in [`biome_print_limit`]'s file, more than every
/// limit it tries but `none`.
const PRINT_LIMIT_ERRORS: usize = 2_000;

/// The print limit `replicas/cal-diy.toml` sets on the lint (ADR-091 D5,
/// decision A2).
const PRINT_LIMIT: usize = 1_989;

/// Biome's print limit (ADR-091, A2), in the main pod after
/// [`biome_per_rule`]: a new file under the first lint path with
/// [`PRINT_LIMIT_ERRORS`] `debugger;` lines, linted as the lint runs at
/// `--max-diagnostics` 20 (the default), 30, [`PRINT_LIMIT`] and `none`.
/// Prints each run's exit, the `noDebugger` diagnostics it printed and
/// its bytes, and the largest bytes of one diagnostic: the `b` of D5,
/// from which the limit is derived. Each run must exit 1 and print the
/// limit's count, all of them under `none`.
fn biome_print_limit(pods: &Pods, pod: &ReplicaPodId, lint_paths: &[String]) {
    let root = lint_paths.first().expect("a lint path");
    let file = format!("{root}/boneli-print-limit.ts");
    let body = "debugger;\n".repeat(PRINT_LIMIT_ERRORS);
    let (status, text) = sh(
        pods,
        pod,
        "cd /workspace && printf '%s' \"$2\" > \"$1\"",
        &[&file, &body],
    );
    assert_eq!(status, ExitStatus::Code(0), "writing {file}: {text}");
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
            pods,
            pod,
            "cd /workspace && exec /usr/local/bin/node \"$@\"",
            &args,
        );
        let shown = text
            .lines()
            .filter(|l| l.contains("lint/suspicious/noDebugger"))
            .count();
        // One diagnostic: from its header line to the next one's.
        let starts: Vec<usize> = text
            .match_indices(&format!("{file}:"))
            .map(|(at, _)| at)
            .collect();
        let largest = starts.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
        println!(
            "replica acceptance: biome print limit {}: {status:?}, {shown} of \
             {PRINT_LIMIT_ERRORS} noDebugger diagnostics, {} B, largest diagnostic {largest} B",
            if limit.is_empty() { "default" } else { limit },
            text.len()
        );
        assert_eq!(status, ExitStatus::Code(1), "biome at {flag}");
        assert_eq!(shown, expected, "biome at {flag}");
        if limit.is_empty() || limit == "30" {
            println!(
                "replica acceptance: biome print limit {}: last lines {:?}",
                if limit.is_empty() { "default" } else { limit },
                text.lines().rev().take(4).collect::<Vec<_>>()
            );
        }
    }
    let (status, text) = sh(pods, pod, "rm -- \"/workspace/$1\"", &[&file]);
    assert_eq!(status, ExitStatus::Code(0), "removing {file}: {text}");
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
/// runs, each through `probe_checks`, timed, for the drawn places and for
/// those with one place setup compiles. The lint must give `Findings` in
/// L and `Clean` in T, the typecheck `Clean` in L and `Findings` in T,
/// each with its exit; no setup error and no place setup changed. The TypeScript codes of T's tail
/// and the writes' execs and seconds per pod are printed. None leaves a
/// pod.
pub(super) fn probe_pods(
    pods: &Pods,
    recorder: &Recorder,
    held: &Held<'_, Pods>,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    places: &ProbePlaces,
) {
    assert!(held.open.is_empty(), "pods L and T open alone");
    let sets = [
        ("", &places.drawn),
        (", a place setup compiles", &places.setup_compiled),
    ];
    for (set, picked) in sets {
        for (letter, plant) in [("L", CodeCheck::Lint), ("T", CodeCheck::Typecheck)] {
            probe_pod(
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
    pods: &Pods,
    recorder: &Recorder,
    prepared: &PreparedId,
    workspace: &WorkspaceBytes,
    loaded: &Config,
    picked: &[Place],
    pod: &str,
    plant: CodeCheck,
) {
    {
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
        let ProbedChecks { runs, skipped, .. } = pods
            .probe_checks(prepared, workspace, &files)
            .unwrap_or_else(|e| panic!("probe_checks ({pod}): {e}"));
        println!(
            "replica acceptance: probe_checks ({pod}): {:.1} s",
            started.elapsed().as_secs_f64()
        );
        let writes: Vec<_> = recorder.seen()[mark..]
            .iter()
            .filter(|s| s.what.starts_with("probe "))
            .cloned()
            .collect();
        println!(
            "replica acceptance: probe writes ({pod}): {} execs in {:.2} s ({} look, {} start, \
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
        );
        assert_eq!(pod_cgroups(), before, "{pod} left a pod behind");
        assert_eq!(skipped, [], "{pod}: setup changes no place");
        for run in &runs {
            println!(
                "replica acceptance: probe check {} ({pod}): {:?}, {:?}, tail {} B",
                run.check,
                run.status,
                run.outcome,
                run.tail.len()
            );
            if run.check == CodeCheck::Typecheck {
                println!(
                    "replica acceptance: TypeScript codes in the typecheck's tail ({pod}): {:?}",
                    ts_codes(&run.tail)
                );
            }
            if run.outcome != CodeCheckOutcome::Clean {
                println!(
                    "replica acceptance: --- tail of probe check {} ({pod})\n{}",
                    run.check, run.tail
                );
            }
        }
        let declared: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
        assert_eq!(
            runs.iter().map(|r| r.check).collect::<Vec<_>>(),
            declared,
            "{pod}"
        );
        for run in &runs {
            let spec = loaded.checks.get(run.check).expect("a declared check");
            let want = if run.check == plant {
                (
                    CodeCheckOutcome::Findings,
                    ExitStatus::Code(spec.failure_exit),
                )
            } else {
                (CodeCheckOutcome::Clean, ExitStatus::Code(0))
            };
            assert_eq!(
                (run.outcome, run.status),
                want,
                "check {} ({pod}): {}",
                run.check,
                run.tail
            );
        }
    }
}

/// The replica as the per-fix probe sees it (ADR-084, D7): every call
/// passed on, each `probe_checks` timed and kept with the paths it
/// planted and its runs.
struct ProbeTimes<'a> {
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
        assert_eq!(pod_cgroups(), before, "a per-fix probe pod was left behind");
        println!("replica acceptance: per-fix probe pod planting {paths:?}: {seconds:.1} s");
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

/// The two places of the per-fix probe on Cal.diy (ADR-084, D7): the
/// first TypeScript file in byte order under each prefix that the place
/// rules take, `apps/api/v2/` (under no lint path and in no typecheck
/// project) and `packages/app-store/` (under both).
const FIX_PROBE_PREFIXES: [&str; 2] = ["apps/api/v2/", "packages/app-store/"];

/// The file M1 adds under `apps/api/v2/`, which no check reads (ADR-091,
/// D1).
const ADDED_UNREAD: &str = "apps/api/v2/boneli-added.ts";

/// Biome errors in M3's file with more than 20 of them, Biome's default
/// print limit (ADR-091, A2).
const MANY_BIOME_ERRORS: usize = 25;

/// What the per-fix probe runs on in Cal.diy: the ports and the gate's
/// inputs that every case shares.
struct ProbeRig<'a> {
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
    fn outcomes(&self, n: usize) -> Vec<CodeCheckOutcome> {
        match &self.pods[n].2 {
            Ok(probed) => probed.runs.iter().map(|r| r.outcome).collect(),
            Err(e) => panic!("pod {n}: {e}"),
        }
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
        let diff = crate::verifier::diff_of(
            self.git,
            base,
            &changes
                .iter()
                .map(|(p, t)| (p.as_str(), t.as_deref()))
                .collect::<Vec<_>>(),
        );
        let with_fix = self.git.apply(base, &diff).expect("apply the fix");
        let patch = self
            .git
            .patch_between(base, &with_fix)
            .expect("the fix's patch")
            .expect("UTF-8 paths");
        let fix_tree = self.git.files(&with_fix).expect("the fix's files");
        let base_tree = self.git.files(base).expect("the base's files");
        let base_len = self.git.snapshot(base).expect("snapshot").len();
        let fix_len = self.git.snapshot(&with_fix).expect("snapshot").len();
        let probed: Vec<ProbedCheck> = self
            .declared
            .iter()
            .map(|check| ProbedCheck {
                check: *check,
                base_clean,
            })
            .collect();
        let timed = ProbeTimes {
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
        for (n, (files, pod_seconds, out, len)) in seen.iter().enumerate() {
            let from = match (*len == fix_len, *len == base_len) {
                (true, false) => "F",
                (false, true) => "the base",
                _ => "F or the base",
            };
            println!(
                "replica acceptance: per-fix probe {label} pod {}: from {from}, {pod_seconds:.1} s, \
                 {files:?}",
                n + 1
            );
            match out {
                Ok(ProbedChecks {
                    runs,
                    skipped,
                    named,
                }) => {
                    for run in runs {
                        println!(
                            "replica acceptance: per-fix probe {label} pod {}: {} {:?}, {:?}, \
                             tail {} B",
                            n + 1,
                            run.check,
                            run.status,
                            run.outcome,
                            run.tail.len()
                        );
                    }
                    println!(
                        "replica acceptance: per-fix probe {label} pod {}: skipped {skipped:?}, \
                         named {named:?}",
                        n + 1
                    );
                }
                Err(e) => println!(
                    "replica acceptance: per-fix probe {label} pod {}: {e}",
                    n + 1
                ),
            }
            self.seconds.push(*pod_seconds);
        }
        println!(
            "replica acceptance: per-fix probe {label}: id {id}, {} pods in {seconds:.1} s",
            seen.len()
        );
        let statuses =
            statuses.unwrap_or_else(|e| panic!("the per-fix probe {label}: {}", e.detail()));
        println!("replica acceptance: per-fix probe {label} statuses: {statuses:?}");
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
        let bytes = self.git.read(base, file).expect("read").expect("a file");
        let text = std::str::from_utf8(&bytes).expect("UTF-8");
        let workspace = WorkspaceBytes::new(self.git.snapshot(base).expect("snapshot"));
        let started = std::time::Instant::now();
        let probed = self
            .pods
            .probe_checks(
                self.prepared,
                &workspace,
                &[ProbeFile {
                    path: file.clone(),
                    base: Some(bytes.clone()),
                    planted: boneli_app::check_probe::planted_with(text, &self.declared)
                        .into_bytes(),
                }],
            )
            .unwrap_or_else(|e| panic!("probe_checks ({label}): {e}"));
        let seconds = started.elapsed().as_secs_f64();
        self.seconds.push(seconds);
        for run in &probed.runs {
            println!(
                "replica acceptance: {label}: {} {:?}, {:?}, tail {} B, {seconds:.1} s",
                run.check,
                run.status,
                run.outcome,
                run.tail.len()
            );
        }
        println!(
            "replica acceptance: {label}: skipped {:?}, named {:?}",
            probed.skipped, probed.named
        );
        probed.named
    }
}

/// The per-fix probe of the fix gate on Cal.diy (#296, ADR-084 D7;
/// #314, ADR-091 D7), each case through `boneli-verifier-replica`'s
/// `fix_probe::probe` as the gate probes it after pod F2, every pod timed
/// (the `t_max` ADR-091 D5 takes), every pod's files, runs, skips and
/// names printed:
///
/// - **M0** (ADR-084): a fix that appends a line comment to the two files
///   of [`FIX_PROBE_PREFIXES`]: P1 (`apps/api/v2`) `Clean`, P2
///   (`packages/app-store`) `Findings` for both checks, then the U pods of
///   the free slots and the base pods; each check `NotRead { 2, 1 }`.
/// - **M1** (gap 1): a fix that adds [`ADDED_UNREAD`] and appends a
///   comment to the app-store file: the base pods create the added file
///   as a file of its plants alone; each check `NotRead { 2, 1 }`.
/// - **M2** (gap 3): a base' with a side-effect import of a sibling added
///   to the app-store file, and a fix that removes it: the sibling is a
///   dropped target, the first U pod, read by both checks; each check
///   `Passed { 1 }`.
/// - **M3** (gap 4): a red base'' (one Biome error and one TS2322 in a
///   second app-store file R) and a fix that repairs R and appends a
///   comment to the `apps/api/v2` file: the base pods on base'' name
///   nothing planted, so each check `NotRead { 2, 1 }`; then one
///   `probe_checks` on base'' with the app-store file planted, which both
///   checks' output must name, and one on a base''' with
///   [`MANY_BIOME_ERRORS`] Biome errors in R, whose names are printed,
///   not asserted (Biome's print limit, ADR-091 A2).
/// - **The importer scan's reads**: every unchanged candidate read once
///   in the scan order, up to `MAX_IMPORTER_READS`, each `Git::read` timed
///   (the `r_max` of ADR-091 D5), with the share of the candidates read.
#[allow(clippy::too_many_arguments)]
pub(super) fn fix_probe_pods(
    pods: &Pods,
    held: &Held<'_, Pods>,
    git: &GitCli,
    checkout: &CheckoutId,
    prepared: &PreparedId,
    loaded: &Config,
    runner_paths: &[String],
) {
    use boneli_app::check_probe::{
        MAX_IMPORTER_READS, import_specifiers, resolve_specifier, scan_order, unchanged_candidates,
    };
    use boneli_domain::{CodeCheckStatus, Misses, NotConfiguredReason};
    use std::num::NonZeroU32;

    assert!(held.open.is_empty(), "the per-fix probe's pods open alone");
    let declared: Vec<CodeCheck> = loaded.checks.declared().map(|(c, _)| c).collect();
    let runner: Vec<RelativePath> = runner_paths
        .iter()
        .map(|p| RelativePath::parse(p).expect("a runner path"))
        .collect();
    let tree = git.files(checkout).expect("the checkout's files");
    let found = candidates(&tree, &declared, &[], &runner);
    let accepted_text = |p: &RelativePath| -> Option<String> {
        let content = git.read(checkout, p).expect("read")?;
        boneli_app::check_probe::accepted(&content).map(str::to_owned)
    };
    // The first place-rule file under each prefix, and a second one under
    // `packages/app-store/` (M3's R).
    let mut picked: Vec<(RelativePath, String)> = Vec::new();
    for prefix in FIX_PROBE_PREFIXES {
        let (path, text) = found
            .files
            .iter()
            .filter(|p| p.as_str().starts_with(prefix))
            .find_map(|p| Some((p.clone(), accepted_text(p)?)))
            .unwrap_or_else(|| panic!("a place under {prefix}"));
        println!(
            "replica acceptance: per-fix probe place {}: {} B",
            path.as_str(),
            text.len()
        );
        picked.push((path, text));
    }
    let (api, api_text) = picked[0].clone();
    let (store, store_text) = picked[1].clone();
    let (red_file, red_text) = found
        .files
        .iter()
        .filter(|p| p.as_str().starts_with(FIX_PROBE_PREFIXES[1]) && **p != store)
        .filter(|p| p.as_str().ends_with(".ts"))
        .find_map(|p| Some((p.clone(), accepted_text(p)?)))
        .expect("a second app-store place");
    println!(
        "replica acceptance: per-fix probe M3's R: {}",
        red_file.as_str()
    );
    let commented = |text: &str| format!("{text}// A line the fix adds.\n");
    let mut rig = ProbeRig {
        pods,
        git,
        prepared,
        commands: pods.check_commands(prepared).expect("the check commands"),
        declared: declared.clone(),
        runner: runner.clone(),
        test_file: RelativePath::parse("packages/boneli-probe/repro.test.ts").expect("a path"),
        seconds: Vec::new(),
    };
    let n = |v: u32| NonZeroU32::new(v).expect("not 0");
    let not_read = CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
        Misses::new(n(2), n(1)).expect("missed at most places"),
    ));
    let each = |status: CodeCheckStatus| -> Vec<(CodeCheck, CodeCheckStatus)> {
        declared.iter().map(|c| (*c, status)).collect()
    };
    let clean = vec![CodeCheckOutcome::Clean; declared.len()];
    let findings = vec![CodeCheckOutcome::Findings; declared.len()];

    // M0: two modified files, the first read by neither check.
    let m0 = rig.case(
        "M0",
        checkout,
        &[
            (api.as_str().to_owned(), Some(commented(&api_text))),
            (store.as_str().to_owned(), Some(commented(&store_text))),
        ],
        true,
        "m0",
    );
    assert_eq!(m0.pods[0].0, [api.as_str()], "P1");
    assert_eq!(m0.pods[1].0, [store.as_str()], "P2");
    assert_eq!(m0.outcomes(0), clean, "P1 ({})", api.as_str());
    assert_eq!(m0.outcomes(1), findings, "P2 ({})", store.as_str());
    assert_eq!(m0.statuses, each(not_read), "M0");

    // M1: a file added where no check reads it.
    let m1 = rig.case(
        "M1",
        checkout,
        &[
            (
                ADDED_UNREAD.to_owned(),
                Some("export const boneliAdded = 1;\n".to_owned()),
            ),
            (store.as_str().to_owned(), Some(commented(&store_text))),
        ],
        true,
        "m1",
    );
    assert_eq!(m1.pods[0].0, [ADDED_UNREAD], "P1");
    assert_eq!(m1.outcomes(0), clean, "P1 ({ADDED_UNREAD})");
    assert!(
        m1.pods
            .iter()
            .skip(2)
            .any(|(files, ..)| files.iter().any(|f| f == ADDED_UNREAD)),
        "a base pod creates {ADDED_UNREAD}"
    );
    assert_eq!(m1.statuses, each(not_read), "M1");

    // M2: base' imports a sibling of the app-store file for its side
    // effects; the fix drops the import. The sibling must be one the file
    // does not import already, or dropping the line drops no target.
    let imported: Vec<&RelativePath> = import_specifiers(&store_text)
        .iter()
        .flat_map(|s| resolve_specifier(store.as_str(), s, &tree.files))
        .collect();
    let dir = store
        .as_str()
        .rsplit_once('/')
        .map_or("", |(d, _)| d)
        .to_owned();
    let (sibling, stem) = found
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
                && resolve_specifier(store.as_str(), &format!("./{stem}"), &tree.files) == vec![p]
        })
        .expect("a sibling of the app-store file");
    println!(
        "replica acceptance: per-fix probe M2: {} imports ./{stem} ({}) on base'",
        store.as_str(),
        sibling.as_str()
    );
    let base_import = crate::verifier::diff_of(
        git,
        checkout,
        &[(
            store.as_str(),
            Some(&format!("{store_text}import \"./{stem}\";\n")),
        )],
    );
    let base_prime = git.apply(checkout, &base_import).expect("base'");
    let m2 = rig.case(
        "M2",
        &base_prime,
        &[(store.as_str().to_owned(), Some(store_text.clone()))],
        true,
        "m2",
    );
    assert_eq!(m2.pods[0].0, [store.as_str()], "P1");
    assert_eq!(m2.pods[1].0, [sibling.as_str()], "U1, the dropped target");
    assert_eq!(m2.outcomes(1), findings, "U1 ({})", sibling.as_str());
    let passed = CodeCheckStatus::Passed { places: n(1) };
    assert_eq!(m2.statuses, each(passed), "M2");

    // M3: a red base'' (one Biome error, one TS2322 in R), a fix that
    // repairs R and misses the apps/api/v2 file.
    let red_lines = |biome: usize| {
        format!(
            "{red_text}{}export const boneliRed: number = \"red\";\n",
            "debugger;\n".repeat(biome)
        )
    };
    let red_base = |biome: usize| {
        let diff = crate::verifier::diff_of(
            git,
            checkout,
            &[(red_file.as_str(), Some(&red_lines(biome)))],
        );
        git.apply(checkout, &diff).expect("a red base")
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
    assert_eq!(m3.outcomes(0), clean, "P1 ({})", api.as_str());
    assert_eq!(m3.statuses, each(not_read), "M3");
    // The red base names a planted file in scope, in both checks' output.
    let named = rig.named_on("M3 red base, one Biome error", &red, &store);
    for check in &declared {
        let files = named
            .iter()
            .find(|n| n.check == *check)
            .map(|n| n.files.clone())
            .unwrap_or_default();
        assert_eq!(
            files,
            std::slice::from_ref(&store),
            "{check} names the planted file"
        );
    }
    // Over Biome's default print limit: recorded, not asserted (A2).
    let many = red_base(MANY_BIOME_ERRORS);
    rig.named_on(
        &format!("M3 red base, {MANY_BIOME_ERRORS} Biome errors"),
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
        let content = git.read(checkout, &pool[*at]).expect("read");
        times.push(read.elapsed().as_secs_f64());
        if content.is_some_and(|c| {
            std::str::from_utf8(&c)
                .is_ok_and(|t| !boneli_app::check_probe::import_specifiers(t).is_empty())
        }) {
            importers += 1;
        }
    }
    let total = started.elapsed().as_secs_f64();
    times.sort_by(f64::total_cmp);
    println!(
        "replica acceptance: importer scan: {} of {} candidates read ({:.1} %, bound {}), \
         {importers} with an import, {total:.1} s, per read p50 {:.1} ms, max {:.1} ms",
        times.len(),
        pool.len(),
        100.0 * times.len() as f64 / pool.len().max(1) as f64,
        MAX_IMPORTER_READS,
        1000.0 * times.get(times.len() / 2).copied().unwrap_or(0.0),
        1000.0 * times.last().copied().unwrap_or(0.0),
    );
    let slowest = rig.seconds.iter().copied().fold(0.0, f64::max);
    println!(
        "replica acceptance: per-fix probe: {} pods, slowest {slowest:.1} s",
        rig.seconds.len()
    );
}

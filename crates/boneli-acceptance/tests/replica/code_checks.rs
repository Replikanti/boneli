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
//!
//! Pods K, P and G open only while no other pod of the test is open.

use std::collections::BTreeSet;
use std::fs;

use boneli_app::{
    CodeCheck, CodeCheckOutcome, CodeCheckRun, Command, ExitStatus, Limits, PreparedId, Replica,
    ReplicaError, ReplicaPodId, Sandbox, TreePath, WorkspaceBytes,
};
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
        Err(ReplicaError::Setup { detail }) => {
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

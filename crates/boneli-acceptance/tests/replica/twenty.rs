//! Twenty as a replica (#205, ADR-077): the configuration shipped in
//! `replicas/twenty.toml` through the shared sequence of `driver.rs`, on
//! jest with jest-junit and the guard, with no `[data]`, and with its
//! output redacted (ADR-077, D7): every line goes through `Out`, which
//! withholds a text that names a file marked `@license Enterprise`, and
//! the driver prints no command output of a `Verify` pod, no failure text
//! and a count for the failing cases of marked files. Last, the
//! reproduction gate runs on the pinned base with three planted spec
//! files of ours (#290, ADR-096 D5): a failed `expect` must reproduce, a
//! timeout and a thrown `Error` must not.
//!
//! Every path and case name below is of an unmarked file of the pinned
//! commit or of our own scratch files (ADR-077, D7, R4).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use boneli_app::{
    CaseOutcome, CodeCheck, Command, ExitStatus, Git, Limits, Replica, Sandbox, TestCase,
    TestReport, Verifier,
};
use boneli_domain::gate::reproduction_gate;
use boneli_domain::{GateOutcome, TestStatus};
use boneli_replica_toml::config::{Environment, Step};
use boneli_replica_toml::{LoadPolicy, load};
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig};
use boneli_workspace::{DEFAULT_MAX_NODES, Workspace};

use super::code_checks::{CodeCheckProbes, FixProbeCases, LintTool};
use super::driver::{Checks, GateCheck, PodCheck, Runner, end_to_end, exec_in, summary};
use super::jest_fixture::in_band_flags;
use super::redact::Out;
use super::{file as whole, operator, run, single};
use crate::TreeRule;
use crate::verifier::{GateIds, diff_of};

/// The unmarked file the single tests pick from: describes three deep,
/// two top-level tests and two `it.each` tables.
const PICK: &str = "packages/twenty-server/src/engine/record-filter/utils/__tests__/\
                    find-postgres-default-null-equivalent-value.util.spec.ts";

/// A top-level test: its name starts with a space (ADR-077, D3).
fn top_level(case: &TestCase) -> bool {
    case.file == PICK && case.name == " should return undefined for unknown type"
}

/// The deepest case: three describes and the test.
fn deepest(case: &TestCase) -> bool {
    case.file == PICK
        && case.name
            == "findPostgresDefaultNullEquivalentValue Simple Types TEXT should return undefined \
                for non-null equivalent value"
}

/// A row of an `it.each` table, its title filled from the row.
fn each_row(case: &TestCase) -> bool {
    case.file == PICK
        && case.name
            == "findPostgresDefaultNullEquivalentValue ADDRESS should return text default \
                         for addressCity"
}

/// The server package's own directory, where jest's `rootDir` is.
const SERVER: &str = "packages/twenty-server";

/// Our own marked probe (ADR-077, D7): the licence line first, one passing
/// case and one that fails on a sentinel, so a failure text that reached
/// the log would carry the sentinel.
const MARKED_PROBE: &str = "packages/twenty-server/src/boneli-probe/marked.spec.ts";

/// Its unmarked twin, failing the same way: it must be named, its
/// failure text still not printed.
const PLAIN_PROBE: &str = "packages/twenty-server/src/boneli-probe/plain.spec.ts";

/// The sentinels the two probes fail on.
const MARKED_SENTINEL: &str = "boneli-sentinel-marked-4f1c";
const PLAIN_SENTINEL: &str = "boneli-sentinel-plain-9b2e";

/// Each probe's failing case and the describe around it: names of their
/// own, as the screen withholds a marked case's name wherever it appears.
const MARKED_FAILS: &str = "boneli marked probe fails on its sentinel";
const PLAIN_FAILS: &str = "boneli plain probe fails on its sentinel";

fn probe_source(marked: bool) -> String {
    let (head, sentinel, describe) = if marked {
        (
            "/* @license Enterprise */\n",
            MARKED_SENTINEL,
            "boneli marked probe",
        )
    } else {
        ("", PLAIN_SENTINEL, "boneli plain probe")
    };
    format!(
        "{head}describe(\"{describe}\", () => {{\n  it(\"passes\", () => {{\n    \
         expect(1).toBe(1);\n  }});\n\n  it(\"fails on its sentinel\", () => {{\n    \
         expect(\"{sentinel}\").toBe(\"other\");\n  }});\n}});\n"
    )
}

/// Writes `text` to `path` in the pod's workspace.
pub(super) fn plant(check: &PodCheck<'_>, path: &str, text: &str) {
    exec_in(
        check.out,
        check.pods,
        check.pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "mkdir -p \"${1%/*}\" && printf '%s' \"$2\" >\"$1\"",
            "plant",
            &format!("/workspace/{path}"),
            text,
        ],
    );
}

/// One `/bin/sh -c` script in the pod, which must exit 0: its output.
pub(super) fn sh(check: &PodCheck<'_>, script: &str, args: &[&str]) -> String {
    let mut argv = vec!["-c", script, "sh"];
    argv.extend(args);
    exec_in(check.out, check.pods, check.pod, "app", "/bin/sh", &argv)
}

/// A single test's verdict, as a short line: green, the counts.
fn verdict(out: &super::redact::Out, got: &Result<TestReport, boneli_app::ReplicaError>) -> String {
    match got {
        Ok(r) => summary(out, r),
        Err(e) => out.error(e),
    }
}

/// `marked_probe_prints_a_count_only` (ADR-077, D7): the two probes are
/// planted, each run as a File and its failing case as a single test, and
/// every line the driver prints for them is captured: the capture must
/// hold the count line of the marked file and none of its path, its file
/// name, its case names or its sentinel, and must name the unmarked twin
/// and its case without its sentinel. The probes are removed afterwards.
fn marked_probe(check: &PodCheck<'_>) {
    let out = check.out;
    plant(check, MARKED_PROBE, &probe_source(true));
    plant(check, PLAIN_PROBE, &probe_source(false));
    out.marked(|m| m.add_file(MARKED_PROBE));
    let ((), lines) = out.capture(|| {
        for (path, fails) in [(MARKED_PROBE, MARKED_FAILS), (PLAIN_PROBE, PLAIN_FAILS)] {
            let got = check.pods.test(check.pod, &run("r2"), &whole(path));
            if let Ok(r) = &got {
                out.marked(|m| m.add_names(r));
            }
            out.say(format!("probe file: {}", verdict(out, &got)));
            let alone = check.pods.test(check.pod, &run("r2"), &single(path, fails));
            out.say(format!("probe single: {}", verdict(out, &alone)));
        }
    });
    sh(
        check,
        "rm -f -- \"$1\" \"$2\" && rmdir -- \"${1%/*}\"",
        &[
            &format!("/workspace/{MARKED_PROBE}"),
            &format!("/workspace/{PLAIN_PROBE}"),
        ],
    );
    let text = lines.join("\n");
    let counted = lines
        .iter()
        .filter(|l| l.contains("1 failed or errored case(s) in 1 marked file(s)"))
        .count();
    let leaks: Vec<&str> = [
        MARKED_PROBE,
        "marked.spec.ts",
        "src/boneli-probe/marked",
        MARKED_SENTINEL,
        PLAIN_SENTINEL,
        "boneli marked probe",
    ]
    .into_iter()
    .filter(|word| text.contains(word))
    .collect();
    let named = text.contains(PLAIN_PROBE) && text.contains(PLAIN_FAILS);
    out.say(format!(
        "marked_probe_prints_a_count_only: {} captured line(s), {counted} with the marked \
         count, the unmarked twin named {named}, leaks {leaks:?}",
        lines.len()
    ));
    out.check(counted == 2 && leaks.is_empty() && named, || {
        format!(
            "marked_probe_prints_a_count_only: {counted} count line(s) of 2, leaks {leaks:?}, \
             twin named {named}"
        )
    });
    // The capture held only screened lines, so it may be printed: what a
    // reader of the log sees for the two probes.
    for line in &lines {
        out.say(format!("(captured) {line}"));
    }
}

/// Which `.swcrc` jest's transform reads (ADR-077, D2; ADR-065, D2): one
/// broken in the server's package, then one broken at the root, each
/// with jest's cache cleared before and after, and the top-level pick run
/// as a single test. A file that changes the outcome is read; printed,
/// both stay runner paths.
fn swcrc_probe(check: &PodCheck<'_>) {
    let out = check.out;
    let server = format!("/workspace/{SERVER}/.swcrc");
    for (which, path) in [
        ("the server's", server.as_str()),
        ("the root", "/workspace/.swcrc"),
    ] {
        sh(
            check,
            "rm -rf /tmp/jest-cache; if [ -e \"$1\" ]; then cp -p -- \"$1\" /tmp/boneli-swcrc; fi; \
             printf '{ not json' >\"$1\"",
            &[path],
        );
        let got = check.pods.test(
            check.pod,
            &run("r2"),
            &single(PICK, " should return undefined for unknown type"),
        );
        sh(
            check,
            "rm -rf /tmp/jest-cache; if [ -e /tmp/boneli-swcrc ]; then \
             mv -f -- /tmp/boneli-swcrc \"$1\"; else rm -f -- \"$1\"; fi",
            &[path],
        );
        out.say(format!(
            "swcrc probe, {which} .swcrc broken: green {}, {}",
            got.as_ref().is_ok_and(|r| r.green),
            verdict(out, &got)
        ));
    }
}

/// jest-junit's properties files (ADR-077, D2): a checkout's
/// `junitTestCaseProperties.js` and `junitProperties.js` at the working
/// directory and in the server's package, each writing a marker when
/// loaded, are never loaded, and the report holds no `<properties>`.
fn properties_probe(check: &PodCheck<'_>) {
    let out = check.out;
    let module = "require(\"fs\").writeFileSync(\"/tmp/boneli-properties-loaded\", \"x\");\n\
                  module.exports = () => ({ boneli: \"loaded\" });\n";
    let paths = [
        "junitTestCaseProperties.js",
        "junitProperties.js",
        "packages/twenty-server/junitTestCaseProperties.js",
        "packages/twenty-server/junitProperties.js",
    ];
    for path in paths {
        plant(check, path, module);
    }
    let got = check.pods.test(
        check.pod,
        &run("r2"),
        &single(PICK, " should return undefined for unknown type"),
    );
    let counts = sh(
        check,
        "if [ -e /tmp/boneli-properties-loaded ]; then echo loaded; else echo absent; fi; \
         grep -c '<properties' /tmp/junit.xml || true; \
         for p; do rm -f -- \"/workspace/$p\"; done; rm -f /tmp/boneli-properties-loaded",
        &paths,
    );
    out.say(format!(
        "properties probe: {}; marker and <properties> lines: {counts:?}",
        verdict(out, &got)
    ));
    out.check(got.as_ref().is_ok_and(|r| r.green), || {
        format!("properties probe: {}", verdict(out, &got))
    });
    out.check(
        counts.split_whitespace().collect::<Vec<_>>() == ["absent", "0"],
        || format!("properties probe: {counts:?}"),
    );
}

/// The pairs of names that one jest selection cannot tell apart, of
/// unmarked files: two cases of one file with the same name, and two
/// whose names differ only in case (ADR-077, D3). The first of each kind
/// runs as a single test, which must not be green unless every case it
/// ran passed in the baseline; the counts of both kinds are printed.
fn ambiguous_names(check: &PodCheck<'_>) {
    let out = check.out;
    let mut by_file: BTreeMap<(&str, String), Vec<&TestCase>> = BTreeMap::new();
    for case in check.report.runs.iter().flat_map(|r| &r.cases) {
        if out.is_marked_file(&case.file) || case.name.contains(['\n', '\r']) {
            continue;
        }
        by_file
            .entry((case.file.as_str(), case.name.to_lowercase()))
            .or_default()
            .push(case);
    }
    let groups: Vec<&Vec<&TestCase>> = by_file.values().filter(|g| g.len() > 1).collect();
    let same: Vec<&&Vec<&TestCase>> = groups
        .iter()
        .filter(|g| g.iter().all(|c| c.name == g[0].name))
        .collect();
    let twins: Vec<&&Vec<&TestCase>> = groups
        .iter()
        .filter(|g| g.iter().any(|c| c.name != g[0].name))
        .collect();
    out.say(format!(
        "names one selection cannot tell apart, in unmarked files: {} group(s) of one name, {} \
         of names that differ only in case",
        same.len(),
        twins.len()
    ));
    for (kind, group) in [("same name", same.first()), ("case twin", twins.first())] {
        let Some(group) = group else {
            continue;
        };
        let case = group[0];
        let all_passed = group.iter().all(|c| c.outcome == CaseOutcome::Passed);
        let got = check
            .pods
            .test(check.pod, &run("r2"), &single(&case.file, &case.name));
        out.say(format!(
            "single ({kind}) {:?} in {} ({} cases, all passed in the baseline: {all_passed}): {}",
            case.name,
            case.file,
            group.len(),
            verdict(out, &got)
        ));
        let green = got.as_ref().is_ok_and(|r| r.green);
        // A case twin is never green: the other case runs too, and its
        // name is not the one selected.
        out.check(
            if kind == "case twin" {
                !green
            } else {
                !green || all_passed
            },
            || format!("single ({kind}) {:?} in {} was green", case.name, case.file),
        );
    }
}

/// The first and the last case of an unmarked file in the report, and
/// the count: the report was read from its first `<testsuite>` to its
/// last (ADR-058, D7).
fn report_ends(check: &PodCheck<'_>) {
    let out = check.out;
    let cases: Vec<&TestCase> = check
        .report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .filter(|c| !out.is_marked_file(&c.file))
        .collect();
    let all = check
        .report
        .runs
        .iter()
        .map(|r| r.cases.len())
        .sum::<usize>();
    let show = |c: Option<&&TestCase>| c.map(|c| format!("{:?} {:?}", c.file, c.name));
    out.say(format!(
        "report: {all} case(s), {} of unmarked files; first {:?}, last {:?}",
        cases.len(),
        show(cases.first()),
        show(cases.last())
    ));
}

/// One command in the pod with `environment`: its status, standard output
/// and standard error. Nothing of the output is printed here (ADR-077,
/// D7, R1); the callers print counts and screened paths only.
pub(super) fn run_raw(
    check: &PodCheck<'_>,
    program: &str,
    args: Vec<String>,
    environment: Vec<(String, String)>,
    wall_ms: u64,
) -> (ExitStatus, Vec<u8>, Vec<u8>) {
    let got = check.out.must(
        run_try(check, program, args, environment, wall_ms),
        &format!("exec {program}"),
    );
    (got.status, got.stdout, got.stderr)
}

/// [`run_raw`] that hands the sandbox's error back.
fn run_try(
    check: &PodCheck<'_>,
    program: &str,
    args: Vec<String>,
    environment: Vec<(String, String)>,
    wall_ms: u64,
) -> Result<boneli_app::ExecResult, boneli_app::SandboxError> {
    let id = check
        .out
        .must_replica(check.pods.sandbox(check.pod), "the pod's sandbox");
    check.pods.sandbox_port().exec(
        &id,
        &Command {
            container: crate::name("app"),
            program: program.to_owned(),
            args,
            environment,
        },
        &Limits {
            wall_ms,
            output_bytes: 16 << 20,
        },
    )
}

/// A configuration's variables with `{junit}` given `junit`.
pub(super) fn variables(environment: &Environment, junit: &str) -> Vec<(String, String)> {
    environment
        .0
        .iter()
        .map(|(k, v)| (k.clone(), v.literal().unwrap_or_else(|| junit.to_owned())))
        .collect()
}

/// The trace's hook (`--require` through `NODE_OPTIONS`), on Node 26's
/// `module.registerHooks`: every CommonJS and ES module a process loads,
/// by its resolved file; for vite's bundled configuration under
/// `.cache/vite-temp`, or compiled from memory where the package is
/// CommonJS, every file the bundle holds, by the sources of the source
/// map vite 8 writes into it (only their names are kept); every
/// workspace
/// file read through `fs`, every workspace name looked up and found
/// (`exists`, `stat`, `access`: a configuration a tool finds this way and
/// reads by a path the hook does not see, native code or a file handle,
/// still shows), and every workspace name looked up and missing, which
/// shows the names a tool searches for. Each line carries the step, the process id and whether
/// the process is a jest worker. Written to a file, never to the output.
pub(super) const TRACE_HOOK: &str = r#""use strict";
const fs = require("fs");
const path = require("path");
const { fileURLToPath } = require("url");
const mod = require("module");
const append = fs.appendFileSync;
const tag = `${process.env.BONELI_TRACE_STEP || "?"} ${process.pid} ${process.env.JEST_WORKER_ID ? "w" : "p"}`;
const log = (kind, file) => { try { append("/tmp/boneli-trace.log", `${kind} ${tag} ${file}\n`); } catch {} };
const MAP = /sourceMappingURL=data:application\/json;(?:charset=utf-8;)?base64,([A-Za-z0-9+\/=]+)/g;
const sources = (text) => { const last = [...text.matchAll(MAP)].pop(); return last ? JSON.parse(Buffer.from(last[1], "base64").toString("utf8")).sources || [] : []; };
const read = fs.readFileSync;
if (typeof mod.registerHooks === "function") {
  mod.registerHooks({ load(url, context, next) {
    const result = next(url, context);
    if (url.startsWith("file:")) {
      const file = fileURLToPath(url);
      log("load", file);
      if (file.includes("vite-temp/") || /[.]timestamp-\d/.test(file)) {
        try {
          let source = result.source;
          if (source == null) { source = read(file); }
          for (const s of sources(Buffer.isBuffer(source) ? source.toString("utf8") : String(source))) {
            log("bundled", s.startsWith("file:") ? fileURLToPath(s) : path.resolve(path.dirname(file), s));
          }
        } catch { log("bundled", "/workspace/(source map unread)"); }
      }
    }
    return result;
  } });
  log("hooks", "registerHooks");
  const compile = mod.prototype._compile;
  mod.prototype._compile = function (content, filename, ...rest) {
    if (typeof filename === "string" && filename.startsWith("/workspace/")) {
      log("load", filename);
      try { for (const s of sources(String(content))) { log("bundled", s.startsWith("file:") ? fileURLToPath(s) : path.resolve(path.dirname(filename), s)); } } catch { log("bundled", "/workspace/(source map unread)"); }
    }
    return compile.call(this, content, filename, ...rest);
  };
} else {
  const load = mod.prototype.load;
  mod.prototype.load = function (filename) { log("load", filename); return load.apply(this, arguments); };
  log("hooks", "load");
}
const where = (p) => { try { const s = typeof p === "string" ? p : p instanceof URL ? fileURLToPath(p) : Buffer.isBuffer(p) ? p.toString() : null; return s === null ? null : path.resolve(s); } catch { return null; } };
const mine = (f) => f !== null && f.startsWith("/workspace/");
for (const name of ["readFileSync", "existsSync", "statSync", "lstatSync", "accessSync"]) {
  const old = fs[name];
  fs[name] = function (p, ...rest) {
    const f = where(p);
    try {
      const r = old.call(this, p, ...rest);
      if (mine(f)) { if (name === "readFileSync") { log("read", f); } else if (r === false || r === undefined && name !== "accessSync") { log("missing", f); } else { log("found", f); } }
      return r;
    } catch (e) { if (mine(f) && e && e.code === "ENOENT") { log("missing", f); } throw e; }
  };
}
for (const name of ["readFile", "stat", "lstat", "access"]) {
  const old = fs.promises[name];
  fs.promises[name] = async function (p, ...rest) {
    const f = where(p);
    try { const r = await old.call(this, p, ...rest); if (mine(f)) { log(name === "readFile" ? "read" : "found", f); } return r; }
    catch (e) { if (mine(f) && e && e.code === "ENOENT") { log("missing", f); } throw e; }
  };
  const cb = fs[name];
  fs[name] = function (p, ...rest) {
    const f = where(p);
    const done = rest[rest.length - 1];
    if (typeof done !== "function") { return cb.call(this, p, ...rest); }
    return cb.call(this, p, ...rest.slice(0, -1), (e, ...r) => {
      if (mine(f)) { if (e && e.code === "ENOENT") { log("missing", f); } else if (!e) { log(name === "readFile" ? "read" : "found", f); } }
      done(e, ...r);
    });
  };
}
mod.syncBuiltinESMExports();
"#;

/// Where [`TRACE_HOOK`] writes.
pub(super) const TRACE_LOG: &str = "/tmp/boneli-trace.log";

/// One line of the trace log: kind, step, `w` for a jest worker, and the
/// workspace path from the root.
pub(super) struct Traced {
    pub(super) kind: String,
    pub(super) step: String,
    pub(super) worker: bool,
    pub(super) path: String,
}

/// The trace log's lines whose file is in the workspace.
fn traced(log: &str) -> (Vec<Traced>, BTreeSet<String>) {
    let mut lines = Vec::new();
    let mut hooks = BTreeSet::new();
    for line in log.lines() {
        let mut parts = line.splitn(5, ' ');
        let (Some(kind), Some(step), Some(_), Some(role), Some(file)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if kind == "hooks" {
            hooks.insert(file.to_owned());
            continue;
        }
        let Some(rel) = file.strip_prefix("/workspace/") else {
            continue;
        };
        lines.push(Traced {
            kind: kind.to_owned(),
            step: step.to_owned(),
            worker: role == "w",
            path: rel.to_owned(),
        });
    }
    (lines, hooks)
}

/// Whether a path runs through a `node_modules` folder: sealed, so no fix
/// changes it.
pub(super) fn sealed(path: &str) -> bool {
    path.split('/').any(|c| c == "node_modules")
}

/// Whether `path` is a runner path or beneath one, or a path the patch
/// policy refuses in every fix (a dependency file such as a
/// `package.json`), which no fix can change either (ADR-013).
pub(super) fn covered(path: &str, runner: &[String]) -> bool {
    boneli_domain::patch_path::forbidden_class(path).is_some()
        || runner.iter().any(|r| {
            path == r
                || path
                    .strip_prefix(r.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// A name a tool may look up to load as code or configuration: a dot
/// file, an `rc` file, a `config` name, or a script outside `src/`.
pub(super) fn config_like(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or(path);
    if path.split('/').any(|c| c == "dist") || last == "package.json" {
        return false;
    }
    let script = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".json"]
        .iter()
        .any(|e| last.ends_with(e));
    last.starts_with('.')
        || last.contains("config")
        || last.contains("rc.")
        || (last.ends_with("rc") && last != "src")
        || (script && !path.split('/').any(|c| c == "src"))
}

/// The extensions a resolver tries for an import without one, in its
/// order, each after the bare name (ADR-077, D6): rolldown's default
/// (`['.tsx', '.ts', '.jsx', '.js', '.json']`), which bundles a vite
/// configuration (vite 8.1.6 gives it no list of its own); vite's
/// `DEFAULT_EXTENSIONS`, for the modules of a library build; and Node's
/// CommonJS `require`.
const RESOLVER_ORDERS: [&[&str]; 3] = [
    &[".tsx", ".ts", ".jsx", ".js", ".json"],
    &[".mjs", ".js", ".mts", ".ts", ".jsx", ".tsx", ".json"],
    &[".js", ".json", ".node"],
];

/// The names a resolver finds before `path` when an import names it
/// without an extension: the bare name, which every resolver tries first,
/// and each name whose extension comes before `path`'s in an order that
/// holds it. rolldown's and Node's lookups are native and never reach the
/// trace, so these come from what setup executed, whatever the import
/// says, and must be runner paths (review run 2 of #205's part 2).
fn shadows(path: &str) -> BTreeSet<String> {
    let last = path.rsplit('/').next().unwrap_or(path);
    let mut found = BTreeSet::new();
    let Some(dot) = last.rfind('.').filter(|&at| at > 0) else {
        return found;
    };
    let extension = &last[dot..];
    let stem = &path[..path.len() - extension.len()];
    for order in RESOLVER_ORDERS {
        let Some(at) = order.iter().position(|e| *e == extension) else {
            continue;
        };
        found.insert(stem.to_owned());
        for before in &order[..at] {
            found.insert(format!("{stem}{before}"));
        }
    }
    found
}

/// The workspace a path is in: `packages/<name>`, or the root.
fn workspace_of(path: &str) -> String {
    let mut parts = path.split('/');
    match (parts.next(), parts.next()) {
        (Some("packages"), Some(name)) => format!("packages/{name}"),
        _ => "(root)".to_owned(),
    }
}

/// Prints `paths` screened: a marked file is counted, never named, and so
/// is a path the pod's open wrote (`written`): a build's output can be
/// named after its source, and that source can be a marked file (ADR-077,
/// D7).
pub(super) fn show_written(
    out: &Out,
    what: &str,
    paths: &BTreeSet<String>,
    written: &BTreeSet<String>,
) {
    let marked = paths.iter().filter(|p| out.is_marked_file(p)).count();
    let output = paths
        .iter()
        .filter(|p| !out.is_marked_file(p) && written.contains(*p))
        .count();
    let named: Vec<&String> = paths
        .iter()
        .filter(|p| !out.is_marked_file(p) && !written.contains(*p))
        .collect();
    out.say(format!(
        "{what}: {} path(s), {marked} of marked files and {output} the open wrote (not named): \
         {named:?}",
        paths.len()
    ));
}

/// The executed paths of a trace outside the sealed trees: modules loaded
/// and files a vite configuration bundle holds, without the bundle itself.
pub(super) fn executed(lines: &[Traced], keep: impl Fn(&Traced) -> bool) -> BTreeSet<String> {
    lines
        .iter()
        .filter(|l| (l.kind == "load" || l.kind == "bundled") && keep(l))
        .map(|l| l.path.clone())
        .filter(|p| !sealed(p) && !p.starts_with(".cache/"))
        .collect()
}

/// The trace log, cut down in the pod to what [`traced`] keeps: the hook
/// lines, then every distinct line of a workspace file outside
/// `node_modules` with its process id dropped; and the number of distinct
/// processes (step and pid: each exec has a pid namespace of its own)
/// that wrote a line. Read through the sandbox port with a cap
/// of 16 MiB, never printed.
pub(super) fn trace_log(check: &PodCheck<'_>) -> (Vec<Traced>, BTreeSet<String>, usize) {
    let script = "set -eu; f=$1; \
         cut -d' ' -f2,3 \"$f\" | sort -u | wc -l; \
         awk '$1 == \"hooks\" || ($5 ~ /^[/]workspace[/]/ && $0 !~ /[/]node_modules[/]/) \
         { $3 = \"-\"; print }' \"$f\" | sort -u";
    let (status, stdout, _) = run_raw(
        check,
        "/bin/sh",
        vec![
            "-c".to_owned(),
            script.to_owned(),
            "trace".to_owned(),
            TRACE_LOG.to_owned(),
        ],
        Vec::new(),
        60_000,
    );
    let text = String::from_utf8_lossy(&stdout).into_owned();
    check.out.check(status == ExitStatus::Code(0), || {
        format!("the trace log: {status:?}")
    });
    let (count, rest) = text.split_once('\n').unwrap_or((text.as_str(), ""));
    let pids = count.trim().parse().unwrap_or(0);
    let (lines, hooks) = traced(rest);
    (lines, hooks, pids)
}

/// `setup_trace` (F3 of #205's review): every setup step again with the
/// trace hook, then what the steps executed and looked up in the
/// workspace outside the sealed trees: per step and per workspace, which
/// of it is a runner path, which is under a `src/` folder, the names read
/// or looked up and missing that a tool may load, all screened. Returns
/// how many of the executed, read and missing paths no runner path
/// covers and the pod's open did not write itself (those the gates judge
/// by ADR-079), each named (screened) in the output, and of the names a
/// resolver finds before an executed file ([`shadows`]): a fix could
/// change or add any of them and setup would execute it (ADR-077, D6).
fn setup_trace(check: &PodCheck<'_>) -> usize {
    let out = check.out;
    sh(
        check,
        "rm -f \"$2\" && printf '%s' \"$1\" > /tmp/boneli-trace.cjs",
        &[TRACE_HOOK, TRACE_LOG],
    );
    let runner: Vec<String> = check
        .config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let started = Instant::now();
    for (n, step) in check.config.setup.iter().enumerate() {
        let args: Vec<String> = step.run.args.iter().filter_map(|a| a.literal()).collect();
        let mut environment = variables(&step.environment, "/tmp/boneli-trace-junit.xml");
        environment.push((
            "NODE_OPTIONS".to_owned(),
            "--require=/tmp/boneli-trace.cjs".to_owned(),
        ));
        environment.push(("BONELI_TRACE_STEP".to_owned(), n.to_string()));
        let (status, _, _) = run_raw(
            check,
            &step.run.program,
            args,
            environment,
            step.limits.wall_ms,
        );
        out.check(status == ExitStatus::Code(0), || {
            format!("setup trace: setup.step[{n}]: {status:?}")
        });
    }
    let (lines, hooks, pids) = trace_log(check);
    out.say(format!(
        "setup trace: {} step(s) again in {:.1} s, hooks {hooks:?}, {pids} process(es) \
         traced, {} distinct workspace line(s) outside node_modules",
        check.config.setup.len(),
        started.elapsed().as_secs_f64(),
        lines.len()
    ));
    let all = executed(&lines, |_| true);
    // What the pod's open wrote itself, the setup builds' output: no runner
    // path, as the gates refuse an open that adds one (ADR-079, R2); they
    // judge it instead, refusing an open that changes or removes a path of
    // the opened workspace (R1), so a fix that plants a file there fails
    // before any run, and one whose open adds a path the base's does not
    // (R4).
    let generated: BTreeSet<String> = check
        .added
        .iter()
        .filter_map(|p| core::str::from_utf8(p.as_bytes()).ok())
        .map(str::to_owned)
        .collect();
    let judged = |p: &String| covered(p, &runner) || generated.contains(p);
    let uncovered: BTreeSet<String> = all.iter().filter(|p| !judged(p)).cloned().collect();
    out.say(format!(
        "setup trace: {} path(s) executed or read that the open wrote itself, judged by the \
         gates' open check (ADR-079), not named",
        all.iter()
            .chain(lines.iter().map(|l| &l.path))
            .filter(|p| generated.contains(*p))
            .collect::<BTreeSet<_>>()
            .len()
    ));
    let sources: BTreeSet<String> = all
        .iter()
        .filter(|p| p.split('/').any(|c| c == "src"))
        .cloned()
        .collect();
    out.say(format!(
        "setup trace: {} executed path(s) outside the sealed trees, {} not a runner path, {} \
         under a src/ folder",
        all.len(),
        uncovered.len(),
        sources.len()
    ));
    for (n, step) in check.config.setup.iter().enumerate() {
        let here = executed(&lines, |l| l.step == n.to_string());
        if here.is_empty() {
            continue;
        }
        let what = step
            .run
            .args
            .last()
            .and_then(|a| a.literal())
            .unwrap_or_default();
        let mut by_workspace: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for p in &here {
            let e = by_workspace.entry(workspace_of(p)).or_default();
            e.0 += 1;
            if p.split('/').any(|c| c == "src") {
                e.1 += 1;
            }
        }
        out.say(format!(
            "setup trace: setup.step[{n}] ({}): executed per workspace (paths, of them under \
             src/) {by_workspace:?}",
            what.chars().take(120).collect::<String>()
        ));
        show_written(
            out,
            &format!("setup trace: setup.step[{n}] executed"),
            &here,
            &generated,
        );
    }
    let read: BTreeSet<String> = lines
        .iter()
        .filter(|l| {
            (l.kind == "read" || l.kind == "found") && !sealed(&l.path) && config_like(&l.path)
        })
        .map(|l| l.path.clone())
        .filter(|p| !all.contains(p) && !p.starts_with(".cache/"))
        .collect();
    show_written(
        out,
        "setup trace: configuration-like files read or found, not loaded as modules \
         (lingui's configuration runs through jiti)",
        &read,
        &generated,
    );
    let shadowed: BTreeSet<String> = all.iter().flat_map(|p| shadows(p)).collect();
    let missing: BTreeSet<String> = lines
        .iter()
        .filter(|l| {
            l.kind == "missing"
                && !sealed(&l.path)
                && (config_like(&l.path) || shadowed.contains(&l.path))
        })
        .map(|l| l.path.clone())
        .filter(|p| !p.starts_with(".cache/"))
        .collect();
    let looked: Vec<(&str, &str)> = missing
        .iter()
        .filter_map(|p| p.rsplit_once('/').or(Some(("", p.as_str()))))
        .collect();
    let names: BTreeSet<&str> = looked.iter().map(|(_, n)| *n).collect();
    let folders: BTreeSet<&str> = looked.iter().map(|(d, _)| *d).collect();
    let scripts: BTreeSet<&str> = names
        .iter()
        .copied()
        .filter(|n| {
            [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"]
                .iter()
                .any(|e| n.ends_with(e))
        })
        .collect();
    out.say(format!(
        "setup trace: names looked up and missing that a tool may load: {} distinct in {} \
         folder(s), of them scripts {scripts:?}",
        names.len(),
        folders.len()
    ));
    show_written(
        out,
        "setup trace: executed and not a runner path",
        &uncovered,
        &generated,
    );
    let read_uncovered: BTreeSet<String> = read.iter().filter(|p| !judged(p)).cloned().collect();
    show_written(
        out,
        "setup trace: read or found and not a runner path",
        &read_uncovered,
        &generated,
    );
    let missing_uncovered: BTreeSet<String> = missing
        .iter()
        .filter(|p| !covered(p, &runner))
        .cloned()
        .collect();
    show_written(
        out,
        "setup trace: looked up, missing and not a runner path",
        &missing_uncovered,
        &generated,
    );
    let shadowed_uncovered: BTreeSet<String> = shadowed
        .iter()
        .filter(|p| !covered(p, &runner))
        .cloned()
        .collect();
    out.say(format!(
        "setup trace: {} name(s) a resolver finds before an executed file",
        shadowed.len()
    ));
    show_written(
        out,
        "setup trace: found by a resolver before an executed file and not a runner path",
        &shadowed_uncovered,
        &generated,
    );
    uncovered.len() + read_uncovered.len() + missing_uncovered.len() + shadowed_uncovered.len()
}

/// `test_trace` (F3 of #205's review): the suite's baseline command on
/// the top-level pick alone with the trace hook; what jest's own process
/// (no `JEST_WORKER_ID`) executed, read and looked up in the workspace
/// outside the sealed trees, screened. Workers run the test files.
/// Returns how many of the paths it executed or looked up and missed no
/// runner path covers. What it finds is not judged: jest's crawl stats
/// every file of the project (2,547 outside `src/` in run 49459928352)
/// and loads only its configuration, which the reads show.
fn test_trace(check: &PodCheck<'_>) -> usize {
    let out = check.out;
    sh(check, "rm -f \"$1\"", &[TRACE_LOG]);
    let suite = &check.config.tests.suites[0];
    let mut args: Vec<String> = suite
        .baseline
        .args
        .iter()
        .filter_map(|a| a.literal())
        .collect();
    out.check(args.len() == suite.baseline.args.len(), || {
        "the baseline command is literal".to_owned()
    });
    args.insert(1, PICK.to_owned());
    let mut environment = variables(&suite.environment, "/tmp/boneli-trace-junit.xml");
    environment.push((
        "NODE_OPTIONS".to_owned(),
        "--require=/tmp/boneli-trace.cjs".to_owned(),
    ));
    environment.push(("BONELI_TRACE_STEP".to_owned(), "test".to_owned()));
    let (status, _, _) = run_raw(
        check,
        &suite.baseline.program,
        args,
        environment,
        suite.limits.wall_ms,
    );
    let (lines, hooks, _) = trace_log(check);
    let parent: Vec<Traced> = lines.into_iter().filter(|l| !l.worker).collect();
    let runner: Vec<String> = check
        .config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let ran = executed(&parent, |_| true);
    let uncovered: BTreeSet<String> = ran
        .iter()
        .filter(|p| !covered(p, &runner))
        .cloned()
        .collect();
    let read: BTreeSet<String> = parent
        .iter()
        .filter(|l| l.kind == "read" && !sealed(&l.path))
        .map(|l| l.path.clone())
        .collect();
    let looked: BTreeSet<String> = parent
        .iter()
        .filter(|l| l.kind == "missing" && !sealed(&l.path) && config_like(&l.path))
        .map(|l| l.path.clone())
        .collect();

    out.say(format!(
        "test trace: the pick with the hook: {status:?}, hooks {hooks:?}"
    ));
    let written: BTreeSet<String> = check
        .added
        .iter()
        .filter_map(|p| core::str::from_utf8(p.as_bytes()).ok())
        .map(str::to_owned)
        .collect();
    let show = |what: &str, paths: &BTreeSet<String>| show_written(out, what, paths, &written);
    show("test trace: jest's process executed", &ran);
    show("test trace: jest's process read", &read);
    show("test trace: jest's process looked up and missing", &looked);
    show("test trace: executed and not a runner path", &uncovered);
    let looked_uncovered: BTreeSet<String> = looked
        .iter()
        .filter(|p| !covered(p, &runner))
        .cloned()
        .collect();
    show(
        "test trace: looked up, missing and not a runner path",
        &looked_uncovered,
    );
    uncovered.len() + looked_uncovered.len()
}

fn in_pod(check: &PodCheck<'_>) {
    report_ends(check);
    ambiguous_names(check);
    properties_probe(check);
    swcrc_probe(check);
    marked_probe(check);
    let setup = setup_trace(check);
    let test = test_trace(check);
    check.out.check(setup + test == 0, || {
        format!(
            "{setup} path(s) setup executes, reads or looks up and {test} the test command's \
             jest process does are not runner paths (ADR-077, D6): a fix could change or add \
             them; the trace lines above name them"
        )
    });
}

/// The reproduction files of the gates on Twenty (#290, ADR-096 D5): each
/// a spec file of our own beside the server's sources, importing nothing
/// of Twenty, so nothing marked enters it (ADR-077, D7, R4); what it holds
/// and the status the reproduction gate must give it. Only the failed
/// `expect` passes the gate.
const PLANTED: [(&str, &str, TestStatus); 3] = [
    (
        "assertion",
        "describe(\"boneli planted\", () => {\n  it(\"fails an expect\", () => {\n    \
         expect([1, 2].length).toBe(3);\n  });\n});\n",
        TestStatus::FailedOnAssertion,
    ),
    (
        "timeout",
        "describe(\"boneli planted\", () => {\n  it(\"runs past its timeout\", () => new \
         Promise(() => undefined), 300);\n});\n",
        TestStatus::TimedOut,
    ),
    (
        "error",
        "describe(\"boneli planted\", () => {\n  it(\"throws an Error\", () => {\n    \
         throw new Error(\"boneli planted error\");\n  });\n});\n",
        TestStatus::Errored,
    ),
];

/// A planted reproduction file's path: under the server's `src/`, where
/// `testRegex` takes a `.spec.ts` and the suite's suffix does too.
fn planted_path(kind: &str) -> String {
    format!("{SERVER}/src/boneli-planted-{kind}.spec.ts")
}

/// Whether a line imports Node's `assert` module, by any of its names.
fn imports_assert(line: &str) -> bool {
    (line.contains("import") || line.contains("require("))
        && [
            "'assert'",
            "\"assert\"",
            "'assert/strict'",
            "\"assert/strict\"",
            "'node:assert'",
            "\"node:assert\"",
            "'node:assert/strict'",
            "\"node:assert/strict\"",
        ]
        .iter()
        .any(|name| line.contains(name))
}

/// The counts behind ADR-096's decisions 1 and 2, at the pin: lines that
/// call `expect.extend(` and lines that import `assert`, and the files
/// that hold them, under the server's package; counts only (ADR-077, D7).
fn decision_counts(check: &GateCheck<'_>) {
    let out = check.out;
    let snapshot = out.must(check.git.snapshot(check.checkout), "the snapshot");
    let workspace = out.must(
        Workspace::<TreeRule>::decode(&snapshot, DEFAULT_MAX_NODES),
        "the workspace decodes",
    );
    let prefix = format!("{SERVER}/");
    // (lines, files) of `expect.extend(`, then of `assert` imports in spec
    // files and in the other files.
    let mut counts = [(0usize, 0usize); 3];
    for (path, _, data) in workspace.iter() {
        if !path.as_bytes().starts_with(prefix.as_bytes()) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(data) else {
            continue;
        };
        let spec = path.as_bytes().ends_with(b".spec.ts");
        let extend = text
            .lines()
            .filter(|l| l.contains("expect.extend("))
            .count();
        let assert = text.lines().filter(|l| imports_assert(l)).count();
        for (slot, n) in [(0, extend), (if spec { 1 } else { 2 }, assert)] {
            if n > 0 {
                counts[slot].0 += n;
                counts[slot].1 += 1;
            }
        }
    }
    out.say(format!(
        "under {prefix} at the pin: `expect.extend(` on {} line(s) in {} file(s); `assert` \
         imported on {} line(s) in {} spec file(s) and {} line(s) in {} other file(s) \
         (ADR-096, D3)",
        counts[0].0, counts[0].1, counts[1].0, counts[1].1, counts[2].0, counts[2].1
    ));
}

/// The reproduction gate on Twenty (#290, ADR-096 D5): `ReplicaVerifier`
/// over the driver's git and pod adapters, called on the pinned base with
/// each [`PLANTED`] file as the test. It prints each gate's status and
/// time and the time of a fetch of the base, which every call repeats; a
/// gate that fails the job prints no detail, which can hold command
/// output (ADR-077, D7).
fn reproduction_gates(check: &GateCheck<'_>) {
    let out = check.out;
    decision_counts(check);
    out.must(
        out.timed(
            "fetch of the base (each gate call fetches it again)",
            || check.git.fetch_base(&check.repo, &check.base),
        ),
        "fetch",
    );
    let verifier = ReplicaVerifier::new(
        Arc::clone(check.git),
        Arc::clone(check.pods),
        Arc::new(GateIds::new()),
        VerifierConfig {
            repo: check.repo.clone(),
            prepared: check.prepared.clone(),
        },
    );
    for (kind, text, want) in PLANTED {
        let path = planted_path(kind);
        let test = diff_of(check.git, check.checkout, &[(&path, Some(text))]);
        let what = format!("reproduction gate, planted {kind}");
        let got = out.timed(&what, || verifier.check_reproduction(&check.base, &test));
        let Ok(status) = got else {
            out.fail(format!(
                "{what}: the gate failed the job (detail withheld: command output)"
            ))
        };
        let outcome = reproduction_gate(status);
        out.say(format!("{what}: {status:?}, {outcome:?}"));
        out.check(status == want, || {
            format!("{what}: {status:?}, want {want:?}")
        });
        out.check(
            (outcome == GateOutcome::Pass) == (want == TestStatus::FailedOnAssertion),
            || format!("{what}: {outcome:?}"),
        );
    }
}

/// The files pod P adds (#291), our own and formatted as oxfmt formats
/// Twenty's sources (`.oxfmtrc.jsonc`: single quotes): a `debugger`
/// statement for the lint's `no-debugger`, and a string given a `number`
/// type for the typecheck (TS2322).
const CHECK_PLANTS: [(CodeCheck, &str, &str); 2] = [
    (
        CodeCheck::Lint,
        "packages/twenty-server/src/boneli-probe-lint.ts",
        "debugger;\n",
    ),
    (
        CodeCheck::Typecheck,
        "packages/twenty-server/src/boneli-probe-type.ts",
        "export const boneliProbe: number = 'boneli';\n",
    ),
];

pub(super) fn twenty() {
    end_to_end(
        "twenty.toml",
        &Checks {
            runner: Runner::Jest,
            data: None,
            redacted: true,
            versions: &[
                "node_modules/jest",
                "node_modules/@swc/jest",
                "node_modules/@swc/core",
                "boneli-tools/node_modules/jest-junit",
            ],
            nested_in: "unit",
            first_of: &[],
            singles: &[
                ("top-level test", top_level),
                ("deepest case", deepest),
                ("`it.each` row", each_row),
            ],
            not_green: &[
                // jest's `rootDir` is the server's package: a spec file
                // outside it is no test file of the configuration.
                (
                    "a spec file outside the server's package",
                    "packages/twenty-front/src/boneli-absent.spec.ts",
                    "absent case",
                ),
                // Not a suffix of the suite: refused before anything runs.
                (
                    "an integration spec",
                    "packages/twenty-server/test/boneli-absent.integration-spec.ts",
                    "absent case",
                ),
            ],
            unreported: &[],
            sealed_file: None,
            in_pod: Some(in_pod),
            // A test file of an unmarked file whose name holds two spaces
            // in a row: its file runs whole and must be green.
            two_spaces: true,
            // The present files of the derivation in `twenty.toml`
            // (ADR-065, D2) and the runner the suite commands name.
            runner_present: &[
                "packages/twenty-server/jest.config.mjs",
                "packages/twenty-server/setupTests.ts",
                "packages/twenty-server/.swcrc",
                "packages/twenty-server/jest-failures-only-reporter.js",
                "boneli-tools",
                "node_modules/jest/bin/jest.js",
            ],
            // Within jest's `rootDir`, in no directory of the checkout.
            scratch_dir: "packages/twenty-server/boneli-scratch",
            scratch_suffix: ".spec.ts",
            rejection_probe: None,
            frame_probe: None,
            code_checks: Some(CodeCheckProbes {
                plants: &CHECK_PLANTS,
                guard: None,
                trace: None,
                // Setup's first step makes it.
                setup_marker: ".cache/vite-temp",
                // ADR-077 D6: before the checks.
                passed_before: &[("unit", 15_927)],
                typecheck_projects: &["packages/twenty-server"],
                // The paths of the lint script's oxlint, in its order.
                lint_scope: &["packages/twenty-server/src", "packages/twenty-server/test"],
                lint_tool: LintTool::Oxlint,
                setup_compiled: None,
                // Three places (#291, edge case 12), in byte order of the
                // files they give: the server's sources, which both checks
                // read; a folder the server's lint configuration ignores,
                // which only the typecheck reads; twenty-shared's sources,
                // which neither reads (the server reads its declarations).
                fix_probe: Some(FixProbeCases {
                    places: &[
                        (
                            "packages/twenty-server/src/",
                            &[CodeCheck::Lint, CodeCheck::Typecheck],
                        ),
                        (
                            "packages/twenty-server/src/engine/workspace-manager/dev-seeder/data/constants/",
                            &[CodeCheck::Typecheck],
                        ),
                        ("packages/twenty-shared/src/", &[]),
                    ],
                    test_file: "packages/twenty-server/src/boneli-probe/repro.spec.ts",
                    gaps: None,
                }),
                // The plugin's source, replaced by a module that throws
                // when loaded: the sealed bundle of the base still runs
                // (ADR-102, D3).
                replaced: &[(
                    "packages/twenty-oxlint-rules/oxlint-plugin.ts",
                    "throw new Error('boneli: the plugin source ran');\n",
                )],
                evidence: Some(super::twenty_checks::evidence),
            }),
            // The reproduction gate on planted files of ours (#290).
            // Its suite is jest without ESM, which cannot load execa 8 or 9
            // (#396); jest's rows run on the jest fixture's execa 5.1.1.
            execa: &[],
            gates: Some(reproduction_gates),
        },
    );
}

/// The tools step's variables of a configuration: the guard in two
/// strings, the reporter's package and its lockfile.
fn tools(out: &Out, steps: &[Step]) -> Vec<(String, String)> {
    let step = out.some(
        steps
            .iter()
            .find(|s| s.environment.0.iter().any(|(k, _)| k == "TOOLS_GUARD")),
        "the tools step",
    );
    step.environment
        .0
        .iter()
        .filter(|(k, _)| k.starts_with("TOOLS_"))
        .map(|(k, v)| (k.clone(), v.literal().unwrap_or_default()))
        .collect()
}

/// `replicas/twenty.toml` loads with the shape ADR-077 gives it, with no
/// host: one container, no service, no `[data]`, Yarn's registry only;
/// the runner paths; the guard, the reporter's package and its lockfile
/// byte for byte the jest fixture's, which `jest_fixture_end_to_end` runs;
/// in both commands the guard then jest-junit after `--reporters`,
/// upstream's `--workerIdleMemoryLimit=1GB` and no in-band flag (D1,
/// D4); and jest-junit's 20 variables, each non-empty (D2).
/// The names before an executed file, per resolver order: the bare name
/// first, then the extensions before its own; an extension no order holds
/// (`.cjs` is reached only by its full name) and a dot file give none.
/// A path the pod's open wrote is counted and never named, wherever the
/// trace lists it (ADR-077, D7): a build's output can carry a marked
/// source's name.
#[test]
fn written_paths_are_counted_not_named() {
    let out = Out::plain();
    let set =
        |paths: &[&str]| -> BTreeSet<String> { paths.iter().map(|p| (*p).to_owned()).collect() };
    let paths = set(&["pkg/dist/out.mjs", "pkg/src/kept.ts"]);
    let ((), lines) = out.capture(|| {
        show_written(&out, "listed", &paths, &set(&["pkg/dist/out.mjs"]));
    });
    out.check(
        lines.len() == 1
            && !lines[0].contains("out.mjs")
            && lines[0].contains("pkg/src/kept.ts")
            && lines[0].contains("2 path(s), 0 of marked files and 1 the open wrote"),
        || format!("{lines:?}"),
    );
}

#[test]
fn shadows_follow_the_resolver_orders() {
    let out = Out::plain();
    for (path, want) in [
        (
            "a/b/x.ts",
            &["a/b/x", "a/b/x.js", "a/b/x.mjs", "a/b/x.mts", "a/b/x.tsx"][..],
        ),
        ("x.tsx", &["x", "x.js", "x.jsx", "x.mjs", "x.mts", "x.ts"]),
        ("x.mts", &["x", "x.js", "x.mjs"]),
        ("x.js", &["x", "x.jsx", "x.mjs", "x.ts", "x.tsx"]),
        ("x.mjs", &["x"]),
        (
            "a.b/vite.config.billing.ts",
            &[
                "a.b/vite.config.billing",
                "a.b/vite.config.billing.js",
                "a.b/vite.config.billing.mjs",
                "a.b/vite.config.billing.mts",
                "a.b/vite.config.billing.tsx",
            ],
        ),
        ("dist/index.cjs", &[]),
        ("a/.swcrc", &[]),
        ("a/Makefile", &[]),
    ] {
        let got: Vec<String> = shadows(path).into_iter().collect();
        out.check(got == want, || format!("{path}: {got:?}"));
    }
}

#[test]
fn twenty_config_loads() {
    let out = Out::plain();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &Path| out.must(std::fs::read_to_string(path), &path.display().to_string());
    let config = out.must(
        load(
            &operator(&read(&root.join("../../replicas/twenty.toml"))),
            &LoadPolicy::default(),
        ),
        "twenty.toml loads",
    );
    let fixture = out.must(
        load(
            &operator(&read(&root.join("fixtures/replica-jest/replica.toml"))),
            &LoadPolicy::default(),
        ),
        "the jest fixture loads",
    );
    out.check(
        config.containers.len() == 1 && config.services.is_empty() && config.data.is_none(),
        || "one container, no service, no [data]".to_owned(),
    );
    out.check(
        config.prepare.egress == ["registry.yarnpkg.com:443"],
        || format!("egress {:?}", config.prepare.egress),
    );
    let runner: Vec<String> = config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    // The test runner's paths first, the commands' last; between them the
    // setup inputs, which `boneli-replica-toml`'s
    // `twenty_runner_paths_cover_setup_inputs` pins (ADR-077, D6).
    let test_side = [
        "packages/twenty-server/jest.config.mjs",
        "packages/twenty-server/setupTests.ts",
        "packages/twenty-server/.swcrc",
        ".swcrc",
        "packages/twenty-server/jest-failures-only-reporter.js",
        "boneli-tools",
    ];
    let commands = [
        "node_modules/jest/bin/jest.js",
        "boneli-tools/node_modules/boneli-jest-guard.js",
        "boneli-tools/node_modules/jest-junit",
    ];
    out.check(
        runner.starts_with(&test_side.map(String::from))
            && runner.ends_with(&commands.map(String::from)),
        || format!("runner paths {runner:?}"),
    );
    let (ours, theirs) = (
        tools(&out, &config.prepare.steps),
        tools(&out, &fixture.prepare.steps),
    );
    out.check(ours.len() == 4 && ours == theirs, || {
        "the tools step's variables differ from the jest fixture's".to_owned()
    });
    let [suite] = config.tests.suites.as_slice() else {
        out.fail(format!("{} suites", config.tests.suites.len()))
    };
    let baseline: Vec<String> = suite
        .baseline
        .args
        .iter()
        .map(|a| a.literal().unwrap_or_default())
        .collect();
    let script = out.some(
        suite.single.args[1].literal(),
        "the single command's script",
    );
    let single: Vec<String> = script.split_whitespace().map(str::to_owned).collect();
    for (what, args) in [("baseline", &baseline), ("single", &single)] {
        let at = out.some(
            args.iter().position(|a| a == "--reporters"),
            &format!("{what}: --reporters"),
        );
        let listed: Vec<&str> = args[at + 1..]
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        out.check(
            listed
                == [
                    "/workspace/boneli-tools/node_modules/boneli-jest-guard.js",
                    "/workspace/boneli-tools/node_modules/jest-junit",
                ],
            || format!("{what}: {args:?}"),
        );
        for flag in [
            "--config",
            "packages/twenty-server/jest.config.mjs",
            "--ci",
            "--maxWorkers=3",
            "--workerIdleMemoryLimit=1GB",
            "--cacheDirectory=/tmp/jest-cache",
        ] {
            out.check(args.iter().any(|a| a == flag), || {
                format!("{what}: no {flag}")
            });
        }
        out.check(
            args.iter().filter(|a| *a == "--reporters").count() == 1
                && in_band_flags(args).is_empty(),
            || format!("{what}: {args:?}"),
        );
    }
    let jest: Vec<(&str, String)> = suite
        .environment
        .0
        .iter()
        .filter(|(n, _)| n.starts_with("JEST_"))
        .map(|(n, v)| {
            (
                n.as_str(),
                v.literal().unwrap_or_else(|| "{junit}".to_owned()),
            )
        })
        .collect();
    out.check(
        jest.len() == 20 && jest.iter().all(|(_, v)| !v.is_empty()),
        || format!("jest-junit's variables {jest:?}"),
    );
    out.check(suite.environment.0.iter().all(|(n, _)| n != "CI"), || {
        "CI is set".to_owned()
    });
    // The code checks (#291, ADR-102): lint then typecheck, both after
    // setup; their configuration paths among the runner paths; the plugin
    // bundle sealed by the prepare and built by no setup step (D3); each
    // `wall_ms` a whole minute, at most 4 h (ADR-075 D5's rule).
    let declared: Vec<CodeCheck> = config.checks.declared().map(|(c, _)| c).collect();
    out.check(declared == [CodeCheck::Lint, CodeCheck::Typecheck], || {
        format!("declared {declared:?}")
    });
    let all: Vec<String> = config
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    for (check, spec) in config.checks.declared() {
        out.check(spec.after_setup, || format!("{check}: after_setup"));
        out.check(
            spec.limits.wall_ms % 60_000 == 0 && spec.limits.wall_ms <= 14_400_000,
            || format!("{check}: wall_ms {}", spec.limits.wall_ms),
        );
        for path in &spec.config_paths {
            out.check(all.iter().any(|r| r == path.as_str()), || {
                format!("{check}: {} is no runner path", path.as_str())
            });
        }
    }
    out.check(
        config
            .prepare
            .seal
            .paths
            .iter()
            .map(|p| p.as_str())
            .eq(["packages/twenty-oxlint-rules/dist"]),
        || "the seal paths".to_owned(),
    );
    out.check(
        config.setup.iter().all(|s| {
            s.run
                .args
                .iter()
                .all(|a| !a.literal().unwrap_or_default().contains("oxlint-plugin"))
        }),
        || "a setup step builds the plugin bundle".to_owned(),
    );
}

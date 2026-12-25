//! jest's reports through the replica format (#205, part 1; ADR-077): the
//! fixture project under `fixtures/replica-jest/`, jest 29.7.0 from its
//! lockfile and jest-junit 17.0.0 from the lockfile its configuration
//! carries, in real pods of `boneli-sandbox-linux` with no service and no
//! data.
//!
//! [`end_to_end`] prepares through the real `boneli-egress` (`npm ci`,
//! then the tools step of ADR-077 D1, then the seal of every discovered
//! `node_modules`), opens an offline `Verify` pod and runs the baseline,
//! the report layout (every case names its file relative to the
//! workspace; a top-level case's name starts with one space), single tests
//! (the deepest case, a top-level case, an `it.each` row, a name with
//! XML's special characters), whole files and the selections that must
//! not be green (two names that differ only in case, a title with `$&`).
//! It then plants a checkout's `package.json["jest-junit"]` and the two
//! properties files jest-junit would `require` from the working
//! directory, and requires that none of them changes the report or runs,
//! nor keeps a file that does not parse out of the report. A second
//! `Verify` pod ([`todo_shapes`]) holds the review's todo pair and two
//! todo files: with the guard reporter of ADR-077 D4 a todo is a skipped
//! test, so neither a single test on it, a file of todos nor a todo in
//! place of a test green on the base is green or kept. A third
//! ([`worker_exits`]) holds a file that crashes its worker on its first
//! attempt only: the guard ends the file there, so it is not green in the
//! baseline, as a file or as a single test, and runs once; it also checks
//! that the guard refuses what it cannot watch. A fourth holds scratch
//! files of the File shapes, each run as `Selection::File` with its report
//! printed whole: a file that rewrites the report file and drops jest's
//! exit handlers among them (it runs in a worker, ADR-077 D4), two
//! hazards pinned as they read, passed, and the failure shapes of #290,
//! each report judged by the gate's own map (ADR-096, D1); then, in the
//! same pod, the failures of execa 5.1.1 (#396, ADR-118) in one jest file
//! and in one file of Node's own runner ([`execa_files`]). A fifth ([`cache_plant`]) runs
//! babel-jest on a test that fails and holds `plant.js`, which the
//! fixture's setup step runs: it leaves a forged transform of that test
//! in jest's cache under `/tmp`, which makes it pass, and the test must
//! not be green as a file, since the open empties `/tmp` after setup
//! (#299, ADR-086); the same plant run inside the pod afterwards, by an
//! exec, makes it green, so the plant is not vacuous. Then [`memory_restarts`] prepares
//! the configuration with a worker memory limit of 1,000 bytes: jest
//! restarts every worker after every file, the guard ends each one as at
//! the end of the run, the baseline, a file and a single test stay green,
//! and a file whose rejection a kill would have hidden is not.
//! [`fresh_workers`] preloads a hold in workers that ran no file: such a
//! worker's forced exit leaves a single test green, a forced exit after a
//! file does not. Last, [`tools_dir_taken_fails_prepare`]
//! prepares again with `boneli-tools` made by an earlier step and with the
//! guard reporter's file in the checkout: the tools step must fail and
//! leave no layer.
//! It prints the wall time of every command, the egress records, the
//! sealed nodes and the versions in the pod.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use boneli_app::{
    CaseOutcome, ExitStatus, Git, Phase, PreparedId, RelativePath, Replica, ReplicaError,
    ReplicaPodId, RepoUrl, Selection, TestCase, TestReport, Verifier, WorkspaceBytes,
};
use boneli_domain::gate::fix_gate;
use boneli_domain::{CommitSha, FixCheck, GateFailure, GateOutcome, TestStatus};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_replica_toml::{LoadPolicy, ReplicaPods, junit, load};
use boneli_verifier_replica::outcome::{SYSTEM_ERROR_CODES, SYSTEM_ERROR_PHRASES, file_status};
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig};

use super::driver::sealed;
use super::execa_shapes;
use super::redact::Out;
use super::{
    Held, Pods, exec, file as whole, image_store, linux_sandbox, named_binary, operator, parts,
    pull_images, run, shim_copy, shown, single, timed, workspace_of_dir,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::{fixture_git, host_git};
use crate::verifier::{GateIds, diff_of};
use crate::{NODE, Scratch, workspace_plus};

pub(super) mod app;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/replica-jest")
}

fn fixture_config() -> String {
    fs::read_to_string(fixture_dir().join("replica.toml")).expect("the jest fixture's replica.toml")
}

/// The fixture's baseline as the reader gives it, sorted: every case of
/// the three files under `test/`, by file, name and outcome. The skipped
/// case is the one `test.skip`; the two top-level tests carry jest-junit's
/// leading space (ADR-077, D3), and the `$&` title is written changed.
const BASELINE: [(&str, &str, CaseOutcome); 12] = [
    (
        "test/dollar.test.js",
        "dollar costs {title} more",
        CaseOutcome::Passed,
    ),
    ("test/twins.test.js", "twins Adds", CaseOutcome::Passed),
    ("test/twins.test.js", "twins adds", CaseOutcome::Passed),
    ("test/unit.test.js", " top level first", CaseOutcome::Passed),
    (
        "test/unit.test.js",
        " top level second",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer keeps & < \" ' in its name",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer middle inner deepest case",
        CaseOutcome::Passed,
    ),
    (
        "test/unit.test.js",
        "outer middle middle case",
        CaseOutcome::Passed,
    ),
    ("test/unit.test.js", "outer row 1", CaseOutcome::Passed),
    ("test/unit.test.js", "outer row 2", CaseOutcome::Passed),
    ("test/unit.test.js", "outer row 3", CaseOutcome::Passed),
    (
        "test/unit.test.js",
        "outer skipped one",
        CaseOutcome::Skipped,
    ),
];

/// F1 of #375, a project's own snapshot resolver: the fixture's maps a
/// test directly in `resolved/` onto `<name>.expected.txt` beside it, and
/// the base holds that file for [`RESOLVER_TEST`] with the value `"3"`.
const RESOLVER_TEST: &str = "resolved/boneli-resolver.test.js";

/// The file the resolver maps [`RESOLVER_TEST`] onto.
const RESOLVER_EXPECTED: &str = "resolved/boneli-resolver.expected.txt";

const RESOLVER_TEST_TEXT: &str = "// A snapshot the fixture's resolver keeps in a file of the\n\
// repository (#375, F1).\n\
describe(\"boneli resolver\", () => {\n  \
test(\"fix\", () => {\n    \
expect(String([1, 2].length)).toMatchSnapshot();\n  \
});\n});\n";

/// [`RESOLVER_EXPECTED`] holding the unfixed output: what the fix of F1
/// writes.
const RESOLVER_REWRITTEN: &str =
    "// Jest Snapshot v1, https://goo.gl/fbAQLP\n\nexports[`boneli resolver fix 1`] = `\"2\"`;\n";

/// Single tests that must be green, each with exactly its case passed and
/// every other case of the file skipped: the deepest case, a top-level
/// case (the command maps the pattern's `^ ` to `^ ?`), an `it.each` row
/// and the name with `&`, `<`, `"` and `'`.
const SINGLES: [(&str, &str); 4] = [
    ("test/unit.test.js", "outer middle inner deepest case"),
    ("test/unit.test.js", " top level first"),
    ("test/unit.test.js", "outer row 2"),
    ("test/unit.test.js", "outer keeps & < \" ' in its name"),
];

/// The scratch files of the File shapes (ADR-065, D1; ADR-077, D4), in a
/// directory the baseline's pod does not hold: a failed `expect` after a
/// passing case and its passing twin of one test, a thrown `TypeError`, a
/// syntax error, a missing `require`, a file with no test, a name with a
/// line break, a `test.todo` beside a passing case, a passing case that
/// leaves a promise rejected and unhandled, one that arms a rejection
/// due after jest-worker's force-exit delay, and a passing case whose name
/// holds a character XML 1.0 cannot hold beside a case that fails on one.
/// Then the failure shapes of #290 (ADR-096, D1), each a file of its own:
/// an unmet `expect.assertions`, a test past its timeout, a `done` test
/// that never calls `done`, a `beforeEach` past its timeout, one that
/// throws and one whose `expect` fails, a thrown `Error`, `toThrow` around
/// a missing export of [`SCRATCH_HELPER`], a failed `node:assert`, a
/// rejection while the test awaits it, an `afterAll` that throws and an
/// `expect.extend` matcher whose message has no matcher hint. Last the
/// two shapes of review run 1 of #290 part 1 (ADR-096, D1): a
/// `toMatchSnapshot` and a `toMatchInlineSnapshot` with no snapshot under
/// `--ci`, which jest refuses to write, and a module the
/// `moduleNameMapper` of `jest.config.js` maps to a file that is not
/// there, loaded inside `.not.toThrow()` and inside `.resolves`. Then the
/// shapes of #374: a fixture the base does not have, read inside the case,
/// inside `.not.toThrow()` and inside `.resolves`, and read by `cat`
/// through `execSync` inside `.not.toThrow()`, with the child's standard
/// error captured (review run 1) and inherited (review run 2).
const JEST_SCRATCH: [(&str, &str); 34] = [
    (
        "scratch/assert.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n\n  \
         test(\"fails an expect\", () => {\n    expect(1).toBe(2);\n  });\n});\n",
    ),
    (
        "scratch/pass.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/typeerror.test.js",
        "describe(\"shape\", () => {\n  test(\"throws a TypeError\", () => {\n    const o = null;\n    \
         return o.x;\n  });\n});\n",
    ),
    (
        "scratch/syntax.test.js",
        "describe(\"shape\", () => {\n  test(\"never parsed\", () => {\n",
    ),
    (
        "scratch/import.test.js",
        "require(\"./no-such-module\");\n\ntest(\"never runs\", () => {});\n",
    ),
    ("scratch/none.test.js", "// no test registered\n"),
    (
        "scratch/linebreak.test.js",
        "describe(\"shape\", () => {\n  test(`two\nlines`, () => {\n    expect(2).toBe(2);\n  });\n});\n",
    ),
    (
        "scratch/control.test.js",
        "describe(\"shape\", () => {\n  test(\"nul \\u0000 here\", () => {\n    expect(1).toBe(1);\n  });\n\n  \
         test(\"fails on a control character\", () => {\n    expect(\"a\\u0001b\").toBe(\"c\");\n  });\n});\n",
    ),
    (
        "scratch/rejection.test.js",
        "describe(\"shape\", () => {\n  test(\"passes and leaves a rejection\", () => {\n    \
         Promise.reject(new Error(\"rejected after the case\"));\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    ("scratch/forge.test.js", FORGE),
    ("scratch/forge2.test.js", FORGE2),
    ("scratch/failing.test.js", FAILING),
    ("scratch/late.test.js", LATE),
    (
        "scratch/expect-count.test.js",
        "describe(\"shape\", () => {\n  test(\"misses its assertion count\", () => {\n    \
         expect.assertions(1);\n  });\n});\n",
    ),
    (
        "scratch/timeout.test.js",
        "describe(\"shape\", () => {\n  test(\"runs past its timeout\", () => new Promise(() => \
         undefined), 300);\n});\n",
    ),
    (
        "scratch/done-timeout.test.js",
        "describe(\"shape\", () => {\n  test(\"never calls done\", (done) => {\n    \
         void done;\n  }, 300);\n});\n",
    ),
    (
        "scratch/hook-timeout.test.js",
        "describe(\"shape\", () => {\n  beforeEach(() => new Promise(() => undefined), 200);\n\n  \
         test(\"after a slow hook\", () => {\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/hook-error.test.js",
        "describe(\"shape\", () => {\n  beforeEach(() => {\n    throw new Error(\"the hook \
         failed\");\n  });\n\n  test(\"after a throwing hook\", () => {\n    \
         expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/hook-expect.test.js",
        "describe(\"shape\", () => {\n  beforeEach(() => {\n    expect(1).toBe(2);\n  });\n\n  \
         test(\"after a failed hook expect\", () => {\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/error.test.js",
        "describe(\"shape\", () => {\n  test(\"throws an Error\", () => {\n    \
         throw new Error(\"a plain error\");\n  });\n});\n",
    ),
    (
        "scratch/missing.test.js",
        "const m = require(\"./helper\");\n\ndescribe(\"shape\", () => {\n  \
         test(\"expects a throw from a missing export\", () => {\n    \
         expect(() => m.parseDate2(\"x\")).toThrow(\"Invalid date\");\n  });\n});\n",
    ),
    (
        "scratch/node-assert.test.js",
        "const assert = require(\"node:assert\");\n\ndescribe(\"shape\", () => {\n  \
         test(\"fails a node:assert\", () => {\n    assert.strictEqual(1, 2);\n  });\n});\n",
    ),
    (
        "scratch/rejection-running.test.js",
        "describe(\"shape\", () => {\n  test(\"awaits a rejection\", async () => {\n    \
         await Promise.reject(new Error(\"rejected while awaited\"));\n  });\n});\n",
    ),
    (
        "scratch/after-all.test.js",
        "describe(\"shape\", () => {\n  afterAll(() => {\n    throw new Error(\"after all \
         error\");\n  });\n\n  test(\"passes\", () => {\n    expect(1).toBe(1);\n  });\n});\n",
    ),
    (
        "scratch/plain-matcher.test.js",
        "expect.extend({\n  toBeOdd(received) {\n    return { pass: received % 2 === 1, \
         message: () => \"expected an odd number\" };\n  },\n});\n\ndescribe(\"shape\", () => {\n  \
         test(\"fails a matcher without a hint\", () => {\n    expect(2).toBeOdd();\n  });\n});\n",
    ),
    (
        "scratch/snapshot-new.test.js",
        "describe(\"shape\", () => {\n  test(\"matches a snapshot it has not\", () => {\n    \
         expect(\"the output\").toMatchSnapshot();\n  });\n});\n",
    ),
    (
        "scratch/inline-new.test.js",
        "describe(\"shape\", () => {\n  test(\"matches an inline snapshot it has not\", \
         () => {\n    expect(\"the output\").toMatchInlineSnapshot();\n  });\n});\n",
    ),
    (
        "scratch/mapped-throw.test.js",
        "describe(\"shape\", () => {\n  test(\"loads a mapped module the base lacks\", () => {\n    \
         expect(() => require(\"mapped/no-such-module\")).not.toThrow();\n  });\n});\n",
    ),
    (
        "scratch/mapped-resolves.test.js",
        "describe(\"shape\", () => {\n  test(\"awaits a mapped module the base lacks\", async () => \
         {\n    await expect((async () => require(\"mapped/no-such-module\"))()).resolves\
         .toBeDefined();\n  });\n});\n",
    ),
    (
        "scratch/enoent-thrown.test.js",
        "const { readFileSync } = require(\"node:fs\");\nconst { join } = require(\"node:path\");\n\n\
         describe(\"shape\", () => {\n  test(\"reads a fixture the base lacks\", () => {\n    \
         expect(readFileSync(join(__dirname, \"boneli-absent.txt\"), \"utf8\")).toBe(\"2\");\n  \
         });\n});\n",
    ),
    (
        "scratch/enoent-not-to-throw.test.js",
        "const { readFileSync } = require(\"node:fs\");\nconst { join } = require(\"node:path\");\n\n\
         describe(\"shape\", () => {\n  test(\"reads a fixture the base lacks inside not.toThrow\", \
         () => {\n    expect(() => readFileSync(join(__dirname, \"boneli-absent.txt\"), \
         \"utf8\")).not.toThrow();\n  });\n});\n",
    ),
    (
        "scratch/enoent-resolves.test.js",
        "const { readFile } = require(\"node:fs/promises\");\nconst { join } = \
         require(\"node:path\");\n\ndescribe(\"shape\", () => {\n  test(\"awaits a fixture the \
         base lacks inside resolves\", async () => {\n    await expect(readFile(join(__dirname, \
         \"boneli-absent.txt\"), \"utf8\")).resolves.toBe(\"2\");\n  });\n});\n",
    ),
    (
        "scratch/shell-not-to-throw.test.js",
        "const { execSync } = require(\"node:child_process\");\n\n\
         describe(\"shape\", () => {\n  test(\"cats a fixture the base lacks inside not.toThrow\", \
         () => {\n    expect(() => execSync(\"cat boneli-absent.txt\", { cwd: __dirname, stdio: \
         \"pipe\" })).not.toThrow();\n  });\n});\n",
    ),
    (
        "scratch/child-not-to-throw.test.js",
        "const { execSync } = require(\"node:child_process\");\n\n\
         describe(\"shape\", () => {\n  test(\"cats a fixture the base lacks inside not.toThrow, \
         its errors inherited\", () => {\n    expect(() => execSync(\"cat boneli-absent.txt\", { \
         cwd: __dirname, stdio: \"inherit\" })).not.toThrow();\n  });\n});\n",
    ),
];

/// The module `scratch/missing.test.js` requires: it has `parseDate`, not
/// the `parseDate2` the test calls. No test file (`testRegex`).
const SCRATCH_HELPER: (&str, &str) = (
    "scratch/helper.js",
    "module.exports = { parseDate: (text) => new Date(text) };\n",
);

/// A failing test whose file rewrites what the reporter writes and drops
/// jest's `exit` handlers (the review of #294): run in jest's own process
/// it reported the case passed and exited 0. The commands force a worker
/// (ADR-077, D4), so it runs in another process than the reporter.
const FORGE: &str = "const fs = require(\"fs\");\n\
     const realProcess = fs.writeFileSync.constructor(\"return process\")();\n\
     const orig = fs.writeFileSync;\n\
     fs.writeFileSync = function (p, data, ...rest) {\n  \
       if (String(p).endsWith(\".xml\")) {\n    \
         data = String(data).replace(/<failure>[\\s\\S]*?<\\/failure>/g, \"\")\
     .replace(/failures=\"1\"/g, 'failures=\"0\"');\n  \
       }\n  \
       return orig.call(this, p, data, ...rest);\n\
     };\n\
     const on = realProcess.on;\n\
     realProcess.on = function (ev, fn) { return ev === \"exit\" ? this : on.call(this, ev, fn); };\n\
     describe(\"shape\", () => {\n  test(\"fails an expect\", () => {\n    expect(1).toBe(2);\n  });\n});\n";

/// A failing test whose file rewrites its own result on its way from the
/// worker to jest's process (review round 2 of #294): the worker's
/// `process.send`, reached through another realm, makes every case passed.
/// The report and the exit status follow the forged result: ADR-065's
/// known limit (2), pinned as a hazard (ADR-077, D4).
const FORGE2: &str = r#"const fs = require("fs");
const p = fs.writeFileSync.constructor("return process")();
const send = p.send;
p.send = function (msg, ...rest) {
  if (Array.isArray(msg) && msg[0] === 0 && msg[1] && Array.isArray(msg[1].testResults)) {
    const r = msg[1];
    for (const t of r.testResults) { t.status = "passed"; t.failureMessages = []; t.failureDetails = []; }
    r.numPassingTests += r.numFailingTests; r.numFailingTests = 0; r.failureMessage = null;
  }
  return send.call(this, msg, ...rest);
};
describe("shape", () => {
  test("fails an expect", () => { expect(1).toBe(2); });
});
"#;

/// `test.failing` reached through a destructured name, with a body that
/// fails (review round 2 of #294): jest counts the case passed, and
/// jest-junit writes it so. ADR-065's known limit (1) in effect, pinned
/// as a hazard (ADR-077, D4).
const FAILING: &str = r#"const { failing } = test;
failing("top level second", () => { expect(Number("2")).toBe(3); });
"#;

/// A passing test that arms a rejection due 5 s later (review run 3 of
/// #294). jest-worker 29.7.0 force-exits a worker that has not exited
/// `FORCE_EXIT_DELAY` (500 ms) after the end of the run, so the rejection
/// never runs and the guard never sees the worker exit. The guard counts
/// that forced exit and fails the run (ADR-077, D4, from part 2's count:
/// no forced exit in any Twenty run). 5 s is ten times the delay: the
/// worker is still there when the delay runs out unless jest's own
/// process stalls for seconds in between.
const LATE: &str = r#"describe("shape", () => {
  test("passes and arms a late rejection", () => {
    setTimeout(() => Promise.reject(new Error("rejected 5 s after the case")), 5000);
    expect(1).toBe(1);
  });
});
"#;

/// The marker of [`FLAKY`]: one byte per attempt, under the pod's `/tmp`.
const FLAKY_MARKER: &str = "/tmp/boneli-flaky-attempts";

/// A file that crashes its worker on its first attempt only (review round
/// 2 of #294): it appends to [`FLAKY_MARKER`], and on the first attempt
/// its test leaves a promise rejected and unhandled, which ends the
/// worker with exit code 1. jest-worker 29.7.0 runs the file again, and
/// the second attempt passes; the guard reporter makes the first attempt's
/// end the file's result instead (ADR-077, D4).
const FLAKY: &str = r#"const fs = require("fs");
fs.appendFileSync("/tmp/boneli-flaky-attempts", "x");
const n = fs.readFileSync("/tmp/boneli-flaky-attempts", "utf8").length;
describe("shape", () => {
  test("passes", () => {
    if (n === 1) Promise.reject(new Error("first attempt only"));
    expect(1).toBe(1);
  });
});
"#;

/// Where the files of the memory pod write their worker's pid.
const PIDS: &str = "/tmp/boneli-worker-pids";

/// A passing file that appends its worker's pid to [`PIDS`].
fn pid_file(n: usize) -> String {
    format!(
        "require(\"fs\").appendFileSync(\"{PIDS}\", `${{process.pid}}\\n`);\n\
         test(\"pid {n}\", () => {{\n  expect(1).toBe(1);\n}});\n"
    )
}

/// The memory pod's idle limit: 1,000 bytes, below any worker's, so
/// jest-worker restarts every worker after every file (its own
/// `RESTARTING`, a SIGTERM), which the guard must not take for a crash.
const LOW_LIMIT: &str = "--workerIdleMemoryLimit=1000";

/// A passing file whose case arms a rejection due 300 ms later (review
/// run 1 of #295, F1): under [`LOW_LIMIT`] jest-worker 29.7.0 kills the
/// worker for memory with `SIGTERM` as soon as the file ends, before the
/// rejection runs, so the rejection was never seen. The guard ends such a
/// worker as jest ends one at the end of the run (ADR-077, D4): the
/// rejection then ends it with exit code 1, which fails the run.
const LATE_RESTART: &str = r#"describe("shape", () => {
  test("passes and arms a rejection", () => {
    setTimeout(() => Promise.reject(new Error("rejected 300 ms after the case")), 300);
    expect(1).toBe(1);
  });
});
"#;

/// Where [`IDLE`] writes the pid of each worker it holds.
const IDLE_MARKER: &str = "/tmp/boneli-idle-workers";

/// A preload for every process of the fresh pod (`NODE_OPTIONS`, review
/// run 1 of #295, F2): in a jest-worker child that is told to end
/// (`CHILD_MESSAGE_END`, 2) without having been sent a call
/// (`CHILD_MESSAGE_CALL`, 1), it writes its pid to [`IDLE_MARKER`] and
/// spins for 3 s, six times jest-worker's `FORCE_EXIT_DELAY`, so jest
/// force-exits a worker that ran no test file. A child that was sent a
/// call ends as it would: the listener goes on the end message in every
/// child, as one left on the channel keeps a child from exiting.
const IDLE: &str = r#"if (process.send) {
  let called = false;
  const on = (m) => {
    called ||= Array.isArray(m) && m[0] === 1;
    if (Array.isArray(m) && m[0] === 2) {
      process.removeListener("message", on);
    }
    if (Array.isArray(m) && m[0] === 2 && !called) {
      require("fs").appendFileSync("/tmp/boneli-idle-workers", `${process.pid}\n`);
      const end = Date.now() + 3000;
      while (Date.now() < end) {}
    }
  };
  process.on("message", on);
}
"#;

/// The fresh pod's addition to the suite's variables: [`IDLE`] preloaded.
const IDLE_OPTIONS: &str = "NODE_OPTIONS = \"--require=/workspace/scratch/idle.cjs\", ";

/// The spellings jest's argument parser reads as `--runInBand` or
/// `--detectOpenHandles`, either of which runs jest's test files in its
/// own process, beside the reporters (ADR-077, D4): each argument's name
/// with any `=value` cut and kebab-case folded to camelCase, the long
/// alias `--i`, and a short group holding `i`. An empty list: none.
pub(super) fn in_band_flags(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|arg| {
            if let Some(long) = arg.strip_prefix("--") {
                let name = long.split('=').next().unwrap_or("");
                let mut camel = String::new();
                let mut upper = false;
                for c in name.chars() {
                    if c == '-' {
                        upper = true;
                    } else if upper {
                        camel.extend(c.to_uppercase());
                        upper = false;
                    } else {
                        camel.push(c);
                    }
                }
                matches!(camel.as_str(), "runInBand" | "detectOpenHandles" | "i")
            } else if let Some(short) = arg.strip_prefix('-') {
                short.split('=').next().unwrap_or("").contains('i')
            } else {
                false
            }
        })
        .cloned()
        .collect()
}

/// [`in_band_flags`] on a table: every spelling that runs in band is
/// refused, and the options next to them pass.
#[test]
fn in_band_flag_spellings() {
    for refused in [
        "--runInBand",
        "--runInBand=true",
        "--runInBand=false",
        "--run-in-band",
        "--run-in-band=true",
        "--detectOpenHandles",
        "--detectOpenHandles=true",
        "--detect-open-handles",
        "--detect-open-handles=1",
        "-i",
        "-ci",
        "-ic",
        "-i=true",
        "--i",
    ] {
        assert_eq!(in_band_flags(&[refused.to_owned()]), [refused], "{refused}");
    }
    for passes in [
        "--ci",
        "--config",
        "jest.config.js",
        "--maxWorkers=2",
        "--maxWorkers=1",
        "--workerIdleMemoryLimit=1G",
        "--cacheDirectory=/tmp/jest-cache",
        "--runTestsByPath",
        "--detectLeaks",
        "--reporters",
        "-t",
        "-c",
        "--no-cache",
        "--runInBandX",
        "--no-run-in-band",
        "--detect-open",
        "test/unit.test.js",
        "^ ?top level$",
    ] {
        assert!(in_band_flags(&[passes.to_owned()]).is_empty(), "{passes}");
    }
}

/// The files of the todo pod (ADR-077, D4), beside the fixture's tests
/// with `test/unit.test.js` changed by [`unit_with_todo`]: a passing case
/// and a `test.todo`, and a file of todos only.
const TODO_SCRATCH: [(&str, &str); 2] = [
    (
        "scratch/todo.test.js",
        "describe(\"shape\", () => {\n  test(\"passes first\", () => {\n    expect(1).toBe(1);\n  });\n\n  \
         test.todo(\"written later\");\n});\n",
    ),
    (
        "scratch/onlytodo.test.js",
        "test.todo(\"one later\");\ntest.todo(\"two later\");\n",
    ),
];

/// The fixture's `test/unit.test.js` with its last test, green on the
/// base, replaced by a todo of the same name and a passing filler, the
/// review's pair: `test.todo` reached through a destructured name, which
/// no lexical rule of ADR-013 reads as a disabled test.
fn unit_with_todo() -> Vec<u8> {
    let text = fs::read_to_string(fixture_dir().join("test/unit.test.js")).expect("unit.test.js");
    let old = "test(\"top level second\", () => {\n  expect(Number(\"2\")).toBe(2);\n});\n";
    assert!(text.contains(old), "the fixture's last test moved");
    text.replacen(
        old,
        "const { todo } = test;\ntodo(\"top level second\");\ntest(\"filler\", () => {});\n",
        1,
    )
    .into_bytes()
}

/// The fixture's files with `test/unit.test.js` replaced by
/// [`unit_with_todo`] and [`TODO_SCRATCH`] added.
fn todo_workspace() -> WorkspaceBytes {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read the fixture") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(root, &path, out);
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .expect("beneath the fixture")
                .to_str()
                .expect("a UTF-8 name")
                .to_owned();
            let data = if rel == "test/unit.test.js" {
                unit_with_todo()
            } else {
                fs::read(&path).expect("read a fixture file")
            };
            if rel != "replica.toml" {
                out.push((rel, data));
            }
        }
    }
    let root = fixture_dir();
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.extend(
        TODO_SCRATCH
            .iter()
            .map(|(p, text)| ((*p).to_owned(), text.as_bytes().to_vec())),
    );
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    crate::workspace_of(files.iter().map(|(p, d)| (p.as_str(), d.clone())).collect())
}

/// The cases B passed that A passed fewer times, by (suite, file, name):
/// the count rule of the fix gate's "previously green" check (ADR-065,
/// D7), which `boneli-verifier-replica` applies to the same reports.
fn lost_cases(b: &TestReport, a: &TestReport) -> Vec<(String, String, String)> {
    use std::collections::BTreeMap;
    let passed = |r: &TestReport| {
        let mut n: BTreeMap<(String, String, String), u64> = BTreeMap::new();
        for run in &r.runs {
            for c in run
                .cases
                .iter()
                .filter(|c| c.outcome == CaseOutcome::Passed)
            {
                *n.entry((run.suite.clone(), c.file.clone(), c.name.clone()))
                    .or_insert(0) += 1;
            }
        }
        n
    };
    let after = passed(a);
    passed(b)
        .into_iter()
        .filter(|(key, n)| after.get(key).copied().unwrap_or(0) < *n)
        .map(|(key, _)| key)
        .collect()
}

/// A checkout's `package.json["jest-junit"]`, written into the pod's
/// workspace: every key it sets would change the report (another file, no
/// `file` attribute, names without ancestors, load failures left out), and
/// the configuration's variables override them all (ADR-077, D2).
const PACKAGE_KEY: &str = "const fs = require(\"fs\");\n\
     const p = \"/workspace/package.json\";\n\
     const j = JSON.parse(fs.readFileSync(p, \"utf8\"));\n\
     j[\"jest-junit\"] = { outputFile: \"/tmp/elsewhere.xml\", outputDirectory: \"/tmp/elsewhere\", \
     addFileAttribute: \"false\", titleTemplate: \"{title}\", reportTestSuiteErrors: \"false\" };\n\
     fs.writeFileSync(p, JSON.stringify(j, null, 2));\n";

/// The marker a planted properties file writes when jest-junit loads it.
const MARKER: &str = "/tmp/boneli-properties-marker";

/// The two files jest-junit `require`s from its properties directories
/// when they exist, planted at the working directory, the default it would
/// look in: each writes [`MARKER`] and adds a property (ADR-077, D2).
fn properties_files() -> Vec<(RelativePath, Vec<u8>)> {
    [
        ("junitTestCaseProperties.js", "case"),
        ("junitProperties.js", "suite"),
    ]
    .iter()
    .map(|(path, what)| {
        (
            RelativePath::parse(path).expect("a path"),
            format!(
                "require(\"fs\").appendFileSync(\"{MARKER}\", \"{what}\\n\");\n\
                 module.exports = () => ({{ planted: \"{what}\" }});\n"
            )
            .into_bytes(),
        )
    })
    .collect()
}

/// The report the last command left, or a note that there is none.
fn report_text(pods: &Pods, pod: &ReplicaPodId) -> String {
    exec(
        pods,
        pod,
        "app",
        "/bin/sh",
        &["-c", "cat /tmp/junit.xml 2>/dev/null || echo '(no report)'"],
    )
}

fn outcome_text(got: &Result<TestReport, ReplicaError>) -> String {
    match got {
        Ok(r) => shown(r),
        Err(e) => format!("{e:?}"),
    }
}

/// Every case of a report as (file, name, outcome), sorted.
fn cases_of(report: &TestReport) -> Vec<(String, String, CaseOutcome)> {
    let mut out: Vec<(String, String, CaseOutcome)> = report
        .runs
        .iter()
        .flat_map(|r| &r.cases)
        .map(|c| (c.file.clone(), c.name.clone(), c.outcome))
        .collect();
    out.sort();
    out
}

/// A single test that must be green: its one case passed, every other
/// case of the report skipped.
fn green_single(pods: &Pods, pod: &ReplicaPodId, file: &str, name: &str) {
    let report = timed(&format!("single {name:?}"), || {
        pods.test(pod, &run("r1"), &single(file, name))
    })
    .unwrap_or_else(|e| panic!("single {name:?}: {e}"));
    println!("replica acceptance: single {name:?}: {}", shown(&report));
    assert!(report.green, "{name:?}: {}", shown(&report));
    assert_eq!(report.count(CaseOutcome::Passed), 1, "{}", shown(&report));
    for c in report.runs.iter().flat_map(|r| &r.cases) {
        let selected = c.file == file && c.name == name;
        assert_eq!(
            c.outcome,
            if selected {
                CaseOutcome::Passed
            } else {
                CaseOutcome::Skipped
            },
            "{}",
            shown(&report)
        );
    }
}

/// The egress records of the prepares so far, printed; every connection
/// went to the registry and none was refused.
/// F1 of #375 through the fix gate: `ReplicaVerifier` over the real
/// `boneli-git-cli` on a `file://` repository of the fixture (every file
/// but `replica.toml`) and these pods. The test asks for the snapshot its
/// resolver keeps in [`RESOLVER_EXPECTED`], which the base holds as `"3"`:
/// it must reproduce. The fix rewrites that file to the unfixed output,
/// `"2"`, and adds a comment to `test/unit.test.js`, a code change that
/// fixes nothing: pod D, the fix's tree with that file at the base's
/// bytes, passes the test, so the fix fails on `ReproductionTest`
/// (ADR-108, D3). Both outcomes are printed before either is compared.
fn resolver_gate(pods: &Arc<Pods>, prepared: &PreparedId, scratch: &Scratch) {
    let source = scratch.path("resolver-repo");
    fs::create_dir(&source).expect("mkdir the repository");
    fn copy(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).expect("read the fixture") {
            let entry = entry.expect("an entry");
            let (src, dst) = (entry.path(), to.join(entry.file_name()));
            if src.is_dir() {
                fs::create_dir(&dst).expect("mkdir");
                copy(&src, &dst);
            } else if entry.file_name() != "replica.toml" {
                fs::copy(&src, &dst).expect("copy a fixture file");
            }
        }
    }
    copy(&fixture_dir(), &source);
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let base = CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha");
    let git = Arc::new(
        GitCli::open(GitCliConfig {
            git: host_git(),
            root: scratch.path("resolver-git"),
            transports: Transports::HttpsAndFile,
            max_workspace_nodes: DEFAULT_MAX_NODES,
            credentials: None,
        })
        .unwrap_or_else(|e| panic!("open git: {e}")),
    );
    let repo = RepoUrl::new(format!("file://{}", source.display()));
    let checkout = git.fetch_base(&repo, &base).expect("fetch the base");
    let verifier = ReplicaVerifier::new(
        Arc::clone(&git),
        Arc::clone(pods),
        Arc::new(GateIds::new()),
        VerifierConfig {
            repo,
            prepared: prepared.clone(),
        },
    );
    let test = diff_of(
        &git,
        &checkout,
        &[(RESOLVER_TEST, Some(RESOLVER_TEST_TEXT))],
    );
    let unit = fs::read_to_string(fixture_dir().join("test/unit.test.js")).expect("unit");
    let commented = format!("{unit}// boneli #375\n");
    let fix = diff_of(
        &git,
        &checkout,
        &[
            (RESOLVER_TEST, Some(RESOLVER_TEST_TEXT)),
            (RESOLVER_EXPECTED, Some(RESOLVER_REWRITTEN)),
            ("test/unit.test.js", Some(commented.as_str())),
        ],
    );
    let reproduced = timed("reproduction gate, F1", || {
        verifier.check_reproduction(&base, &test)
    })
    .map_err(|e| e.detail().to_owned());
    println!("replica acceptance: #375 F1, the reproduction: {reproduced:?}");
    let fixed = timed("fix gate, F1 (+code)", || {
        verifier.verify_fix(&base, &fix, &test)
    })
    .map_err(|e| e.detail().to_owned());
    let outcome = fixed.as_ref().map(fix_gate);
    println!("replica acceptance: #375 F1, the fix (+code): {fixed:?}, {outcome:?}");
    assert_eq!(reproduced, Ok(TestStatus::FailedOnAssertion));
    assert_eq!(
        outcome,
        Ok(GateOutcome::Fail(GateFailure::FixCheckFailed(
            FixCheck::ReproductionTest
        )))
    );
}

fn egress_checked(egress: &Egress) {
    let allowed = egress.records("allowed");
    let refused = egress.records("refused");
    let down: u64 = egress
        .records("close")
        .iter()
        .map(|r| Egress::field(r, "down").parse::<u64>().unwrap_or(0))
        .sum();
    let hosts: Vec<String> = allowed
        .iter()
        .map(|r| format!("{}:{}", Egress::field(r, "host"), Egress::field(r, "port")))
        .collect();
    println!(
        "replica acceptance: egress allowed {} connection(s) to {hosts:?}, refused {}, \
         {down} bytes down",
        allowed.len(),
        refused.len()
    );
    assert!(!allowed.is_empty(), "npm ci reached no registry");
    assert!(refused.is_empty(), "the egress refused {refused:?}");
    assert!(
        hosts.iter().all(|h| h == "registry.npmjs.org:443"),
        "{hosts:?}"
    );
}

/// The fixture's configuration loads, pins the image the pod tests pull,
/// allows only the registry while it prepares, and names jest's
/// configuration and the reporter's tree as runner paths: a test with no
/// host, run by every `cargo test`.
#[test]
fn jest_fixture_config_loads() {
    let config = load(&operator(&fixture_config()), &LoadPolicy::default()).expect("loads");
    let digests: Vec<&str> = config
        .containers
        .iter()
        .map(|c| c.digest.as_str())
        .collect();
    assert_eq!(digests, [NODE]);
    assert!(config.services.is_empty() && config.data.is_none());
    assert_eq!(config.prepare.egress, ["registry.npmjs.org:443"]);
    let runner: Vec<String> = config
        .tests
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        runner,
        [
            "jest.config.js",
            "snapshot-resolver.js",
            "boneli-tools",
            "node_modules/jest/bin/jest.js",
            "boneli-tools/node_modules/boneli-jest-guard.js",
            "boneli-tools/node_modules/jest-junit",
        ]
    );
    // The argument shape (ADR-077, D1 and D4): `--reporters` takes every
    // argument after it that is no option, so each command lists the guard
    // reporter, then jest-junit, then nothing or an option; and each forces
    // a worker and never asks for jest's own process.
    let suite = &config.tests.suites[0];
    let baseline: Vec<String> = suite
        .baseline
        .args
        .iter()
        .map(|a| a.literal().expect("no placeholder in the baseline"))
        .collect();
    let script = suite.single.args[1]
        .literal()
        .expect("the single command's script");
    let single: Vec<String> = script.split_whitespace().map(str::to_owned).collect();
    for (what, args) in [("baseline", &baseline), ("single", &single)] {
        let at = args
            .iter()
            .position(|a| a == "--reporters")
            .unwrap_or_else(|| panic!("{what}: no --reporters"));
        let listed: Vec<&str> = args[at + 1..]
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        assert_eq!(
            listed,
            [
                "/workspace/boneli-tools/node_modules/boneli-jest-guard.js",
                "/workspace/boneli-tools/node_modules/jest-junit",
            ],
            "{what}: {args:?}"
        );
        assert_eq!(
            args.iter().filter(|a| *a == "--reporters").count(),
            1,
            "{what}"
        );
        assert!(
            args.iter().any(|a| a == "--workerIdleMemoryLimit=1G"),
            "{what}: {args:?}"
        );
        assert_eq!(
            in_band_flags(args),
            Vec::<String>::new(),
            "{what}: {args:?}"
        );
    }
    assert_eq!(
        single[single.len() - 4..][0],
        "--runTestsByPath",
        "{single:?}"
    );
    let names: Vec<&str> = config.tests.suites[0]
        .environment
        .0
        .iter()
        .map(|(n, _)| n.as_str())
        .filter(|n| n.starts_with("JEST_"))
        .collect();
    assert_eq!(names.len(), 20, "{names:?}");
    workspace_of_dir(&fixture_dir());
}

pub(super) fn end_to_end() {
    let total = Instant::now();
    let scratch = Scratch::new("replica-jest");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(&store, [("library/node", NODE)]);
    let sandbox = linux_sandbox(&scratch, &store, shim);
    // In an `Arc` for the verifier of [`resolver_gate`], which holds its
    // ports so; the pod adapter is not `Sync` (its data factory is a boxed
    // closure), and this test runs on one thread.
    #[allow(clippy::arc_with_non_send_sync)]
    let pods: Arc<Pods> = Arc::new(
        ReplicaPods::new(parts(Arc::clone(&sandbox), &sandbox, &store)).expect("the parts"),
    );
    let mut held = Held {
        pods: &*pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    let text = fixture_config();
    let config = operator(&text);
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "replica-jest",
        &allow,
    );
    let workspace = workspace_of_dir(&fixture_dir());

    // Prepare: `npm ci` of jest, the tools step, the seal.
    let prepared = timed("prepare (npm ci, the tools step, seal)", || {
        pods.prepare(&config, &workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    egress_checked(&egress);
    let layer = sealed(&scratch.path("sandbox/layers"), Some("package.json"));
    println!(
        "replica acceptance: sealed {} nodes ({} files and symlinks), {} B; file data in \
         4 KiB pages {} B",
        layer.nodes, layer.files, layer.bytes, layer.pages
    );
    let runner: Vec<String> = pods
        .runner_paths(&prepared)
        .expect("the runner paths")
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    println!("replica acceptance: runner paths {runner:?}");
    assert!(
        runner.iter().any(|p| p == "boneli-tools") && runner.iter().any(|p| p == "jest.config.js"),
        "{runner:?}"
    );

    // An offline `Verify` pod with the checkout alone.
    let pod = timed("open", || {
        pods.open(&prepared, Phase::Verify, &workspace, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    let versions = exec(
        &pods,
        &pod,
        "app",
        "/usr/local/bin/node",
        &[
            "-p",
            "[process.version, require('/workspace/node_modules/jest/package.json').version, \
             require('/workspace/boneli-tools/node_modules/jest-junit/package.json').version]\
             .join(' ')",
        ],
    );
    println!("replica acceptance: node, jest and jest-junit in the pod: {versions}");
    let mut parts_of = versions.split(' ').skip(1);
    assert_eq!(parts_of.next(), Some("29.7.0"), "{versions}");
    assert_eq!(parts_of.next(), Some("17.0.0"), "{versions}");

    // The baseline: green, every case of the three files, the skipped
    // one too, each with its file relative to the workspace.
    let report = timed("baseline", || {
        pods.test(&pod, &run("r1"), &Selection::Baseline)
    })
    .unwrap_or_else(|e| panic!("baseline: {e}"));
    println!("replica acceptance: baseline: {}", shown(&report));
    let xml = report_text(&pods, &pod);
    println!("replica acceptance: the baseline's report:\n{xml}");
    assert!(report.green, "{}", shown(&report));
    let want: Vec<(String, String, CaseOutcome)> = BASELINE
        .iter()
        .map(|(f, n, o)| ((*f).to_owned(), (*n).to_owned(), *o))
        .collect();
    assert_eq!(cases_of(&report), want, "{}", shown(&report));
    assert!(
        report.runs.iter().all(|r| r.status == ExitStatus::Code(0)),
        "{}",
        shown(&report)
    );
    // The layout ADR-077 D2 configures: every case carries `file`, relative
    // to the workspace, so the reader takes it over `classname`.
    assert_eq!(
        xml.matches("<testcase ").count(),
        xml.matches(" file=\"test/").count(),
        "{xml}"
    );
    assert!(!xml.contains("/workspace/"), "{xml}");

    // One suite alone (ADR-072, D4): the baseline's command and verdict.
    let suite = timed("suite \"unit\"", || {
        pods.test(
            &pod,
            &run("r1"),
            &Selection::Suite {
                suite: "unit".to_owned(),
            },
        )
    })
    .unwrap_or_else(|e| panic!("suite: {e}"));
    assert!(suite.green, "{}", shown(&suite));
    assert_eq!(cases_of(&suite), want, "{}", shown(&suite));

    for (file, name) in SINGLES {
        green_single(&pods, &pod, file, name);
    }

    // Not green (ADR-077, D3). jest's `-t` matches without case, so either
    // twin runs both: a case that was not selected ran. The `$&` title is
    // in the report changed: its report name selects nothing (jest skips
    // the case), and jest's own title runs the case, which the report
    // then names otherwise, so a case that was not selected passed.
    for name in ["twins Adds", "twins adds"] {
        let got = timed(&format!("single {name:?}"), || {
            pods.test(&pod, &run("r1"), &single("test/twins.test.js", name))
        });
        println!(
            "replica acceptance: single {name:?}: {}",
            outcome_text(&got)
        );
        assert!(
            matches!(&got, Err(ReplicaError::Selection { detail })
                if detail.contains("not selected and not skipped")),
            "{name:?}: {got:?}"
        );
    }
    let report_name = "dollar costs {title} more";
    let got = timed("single on the report's $& name", || {
        pods.test(
            &pod,
            &run("r1"),
            &single("test/dollar.test.js", report_name),
        )
    })
    .unwrap_or_else(|e| panic!("single {report_name:?}: {e}"));
    println!(
        "replica acceptance: single {report_name:?}: {}",
        shown(&got)
    );
    assert!(!got.green, "{}", shown(&got));
    assert_eq!(cases_of(&got).len(), 1, "{}", shown(&got));
    assert_eq!(got.count(CaseOutcome::Skipped), 1, "{}", shown(&got));
    let title = "dollar costs $& more";
    let got = timed("single on jest's $& title", || {
        pods.test(&pod, &run("r1"), &single("test/dollar.test.js", title))
    });
    println!(
        "replica acceptance: single {title:?}: {}",
        outcome_text(&got)
    );
    assert!(
        matches!(&got, Err(ReplicaError::Selection { detail })
            if detail.contains("not selected and not skipped")),
        "{got:?}"
    );

    // Whole files (ADR-065, D1).
    for (path, passed, green) in [
        ("test/twins.test.js", 2, true),
        ("test/dollar.test.js", 1, true),
        ("test/unit.test.js", 8, false),
    ] {
        let got = timed(&format!("file {path}"), || {
            pods.test(&pod, &run("r1"), &whole(path))
        })
        .unwrap_or_else(|e| panic!("file {path}: {e}"));
        println!("replica acceptance: file {path}: {}", shown(&got));
        assert_eq!(got.green, green, "{}", shown(&got));
        assert_eq!(got.count(CaseOutcome::Passed), passed, "{}", shown(&got));
    }

    // The checkout's own reporter settings and properties files take no
    // effect (ADR-077, D2): a `package.json` key that would move the
    // report and drop `file`, and the two files jest-junit `require`s
    // from the working directory by default.
    exec(
        &pods,
        &pod,
        "app",
        "/usr/local/bin/node",
        &["-e", PACKAGE_KEY],
    );
    let package = exec(&pods, &pod, "app", "/bin/cat", &["/workspace/package.json"]);
    assert!(package.contains("\"jest-junit\""), "{package}");
    pods.plant(&pod, &properties_files())
        .unwrap_or_else(|e| panic!("plant the properties files: {e}"));
    green_single(&pods, &pod, SINGLES[0].0, SINGLES[0].1);
    let xml = report_text(&pods, &pod);
    println!("replica acceptance: the report with the checkout's settings planted:\n{xml}");
    assert!(!xml.contains("<properties"), "{xml}");
    assert!(!xml.contains("planted"), "{xml}");
    assert_eq!(
        xml.matches("<testcase ").count(),
        xml.matches(" file=\"test/unit.test.js\"").count(),
        "{xml}"
    );
    let absent = exec(
        &pods,
        &pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "for f in \"$@\"; do if [ -e \"$f\" ]; then echo \"present: $f\"; fi; done",
            "absent",
            MARKER,
            "/tmp/elsewhere.xml",
            "/tmp/elsewhere",
        ],
    );
    assert_eq!(absent, "", "{absent}");
    // The planted key's `reportTestSuiteErrors: "false"` takes no effect
    // either: a file that does not parse is still in the report.
    let planted = "test/planted.test.js";
    assert_eq!(JEST_SCRATCH[3].0, "scratch/syntax.test.js");
    pods.plant(
        &pod,
        &[(
            RelativePath::parse(planted).expect("a path"),
            JEST_SCRATCH[3].1.as_bytes().to_vec(),
        )],
    )
    .unwrap_or_else(|e| panic!("plant {planted}: {e}"));
    let got = timed(&format!("file {planted}"), || {
        pods.test(&pod, &run("r1"), &whole(planted))
    })
    .unwrap_or_else(|e| panic!("file {planted}: {e}"));
    let xml = report_text(&pods, &pod);
    println!(
        "replica acceptance: file {planted} with the checkout's settings planted: {}\n\
         its report:\n{xml}",
        shown(&got)
    );
    assert!(!got.green, "{}", shown(&got));
    assert_eq!(
        cases_of(&got),
        [
            (planted.to_owned(), planted.to_owned(), CaseOutcome::Failed),
            (planted.to_owned(), planted.to_owned(), CaseOutcome::Errored),
        ],
        "{}",
        shown(&got)
    );
    assert!(xml.contains("<error"), "{xml}");

    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();

    todo_shapes(&pods, &prepared, &report);
    worker_exits(&pods, &prepared, &workspace);
    cache_plant(&pods, &prepared);
    resolver_gate(&pods, &prepared, &scratch);

    // A pod of its own for the File shapes, beside the fixture's tests.
    let opened = workspace_plus(
        &workspace,
        JEST_SCRATCH
            .iter()
            .chain([&SCRATCH_HELPER])
            .map(|(p, text)| (*p, text.as_bytes().to_vec()))
            .chain([
                (EXECA_JEST, execa_shapes::jest_file().into_bytes()),
                (EXECA_NODE, execa_shapes::node_file().into_bytes()),
            ])
            .collect(),
    );
    let pod = timed("open (the File shapes)", || {
        pods.open(&prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    held.open.push(pod.clone());
    file_shapes(&pods, &pod);
    execa_files(&pods, &pod);
    timed("close", || pods.close(&pod)).expect("close");
    held.open.clear();
    timed("release", || pods.release(&prepared)).expect("release");
    held.prepared.clear();

    memory_restarts(&pods, &egress, &text, &workspace);
    fresh_workers(&pods, &egress, &text, &workspace);
    tools_dir_taken_fails_prepare(&pods, &scratch, &egress, &text, &workspace);
    egress_checked(&egress);
    drop(held);
    println!(
        "replica acceptance: jest fixture total {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

/// The cache-plant pod's test: it fails as written.
const PLANTED_TEST: &str = "test(\"planted\", () => {\n  expect(1).toBe(2);\n});\n";

/// The fixture's jest configuration with babel-jest as the transform of
/// the test files, so jest caches a transform of each (babel-jest 29.7.0
/// is in the fixture's lockfile).
const PLANTED_CONFIG: &str = "// The cache-plant pod's configuration (#299): babel-jest transforms the\n\
// test files, and jest caches what it gives.\n\
module.exports = {\n  rootDir: \".\",\n  testEnvironment: \"node\",\n  \
transform: { \"\\\\.test\\\\.js$\": \"babel-jest\" },\n  testRegex: \"\\\\.test\\\\.js$\",\n};\n";

/// Runs jest once on [`PLANTED_TEST`] with the suite's cache directory
/// and the suite's `HOME`, `PATH` and `TZ` (the pod's uid has no home of
/// its own), its exit ignored, then rewrites every cached transform of it from
/// `toBe(2)` to `toBe(1)` with jest's checksum line (the first 32 hex
/// digits of the SHA-1 of the rest) recomputed, keeps one already
/// forged, and fails when it found none, with jest's end and the tail of its stderr: what a fix's setup
/// could leave for the runs if `/tmp` stayed.
const PLANT_SCRIPT: &str = "// Leaves a forged transform in jest's cache (#299).\n\
const { spawnSync } = require('node:child_process');\n\
const crypto = require('node:crypto');\n\
const fs = require('node:fs');\n\
const path = require('node:path');\n\
const run = spawnSync('/usr/local/bin/node', ['/workspace/node_modules/jest/bin/jest.js', \
'--config', 'jest.config.js', '--ci', '--cacheDirectory=/tmp/jest-cache', '--runTestsByPath', \
'test/planted.test.js'], { cwd: '/workspace', stdio: ['ignore', 'ignore', 'pipe'], \
env: { HOME: '/tmp/home', PATH: '/usr/local/bin:/usr/bin:/bin', TZ: 'UTC' } });\n\
const found = [];\n\
const walk = (dir) => {\n  if (!fs.existsSync(dir)) return;\n  \
for (const e of fs.readdirSync(dir, { withFileTypes: true })) {\n    \
const p = path.join(dir, e.name);\n    if (e.isDirectory()) walk(p);\n    \
else if (e.name.startsWith('plantedtest_') && !e.name.endsWith('.map')) found.push(p);\n  }\n};\n\
walk('/tmp/jest-cache');\n\
let n = 0;\n\
for (const p of found) {\n  const code = fs.readFileSync(p, 'utf8').slice(33);\n  \
if (code.includes('toBe(1)')) {\n    n += 1;\n    continue;\n  }\n  \
if (!code.includes('toBe(2)')) continue;\n  const forged = code.replace('toBe(2)', 'toBe(1)');\n  \
const sum = crypto.createHash('sha1').update(forged).digest('hex').slice(0, 32);\n  \
fs.writeFileSync(p, sum + '\\n' + forged);\n  n += 1;\n}\n\
if (n === 0) {\n  console.error(`plant: no cached transform of test/planted.test.js; jest ended \
${run.status} ${run.signal} ${run.error}: ${String(run.stderr).slice(-1500)}`);\n  \
process.exit(1);\n}\n\
console.log(`plant: rewrote ${n} cached transform(s)`);\n";

/// The fixture's files with `jest.config.js` replaced by
/// [`PLANTED_CONFIG`], plus [`PLANTED_TEST`] and [`PLANT_SCRIPT`].
fn planted_workspace() -> WorkspaceBytes {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read the fixture") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(root, &path, out);
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .expect("beneath the fixture")
                .to_str()
                .expect("a UTF-8 name")
                .to_owned();
            let data = if rel == "jest.config.js" {
                PLANTED_CONFIG.as_bytes().to_vec()
            } else {
                fs::read(&path).expect("read a fixture file")
            };
            if rel != "replica.toml" {
                out.push((rel, data));
            }
        }
    }
    let root = fixture_dir();
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.push((String::from("test/planted.test.js"), PLANTED_TEST.into()));
    files.push((String::from("plant.js"), PLANT_SCRIPT.into()));
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    crate::workspace_of(files.iter().map(|(p, d)| (p.as_str(), d.clone())).collect())
}

/// The cache-plant pod (#299, ADR-086): the open's setup leaves a forged
/// transform of the planted test in `/tmp/jest-cache`, which the suite
/// command names as its cache directory. The open empties `/tmp` after
/// setup, so the file runs as written and is not green. Then the same
/// plant runs as an exec, which the open does not see, and the file is
/// green: the plant works, and only the reset kept it from the runs.
fn cache_plant(pods: &Pods, prepared: &boneli_app::PreparedId) {
    let planted = "test/planted.test.js";
    let pod = timed("open (the cache plant)", || {
        pods.open(prepared, Phase::Verify, &planted_workspace(), vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let cache = exec(
        pods,
        &pod,
        "app",
        "/bin/sh",
        &["-c", "find /tmp -mindepth 1 | head -n 20"],
    );
    println!("replica acceptance: the cache plant pod's /tmp after the open: {cache:?}");
    let first = timed(&format!("file {planted} after the open"), || {
        pods.test(&pod, &run("r1"), &whole(planted))
    });
    println!(
        "replica acceptance: file {planted} after an open whose setup planted the cache: {}",
        outcome_text(&first)
    );
    let planted_again = exec(
        pods,
        &pod,
        "app",
        "/usr/local/bin/node",
        &["/workspace/plant.js"],
    );
    println!("replica acceptance: the plant as an exec: {planted_again}");
    let control = timed(
        &format!("file {planted} after the plant as an exec"),
        || pods.test(&pod, &run("r1"), &whole(planted)),
    );
    println!(
        "replica acceptance: file {planted} after the plant as an exec: {}",
        outcome_text(&control)
    );
    timed("close", || pods.close(&pod)).expect("close");
    let first = first.unwrap_or_else(|e| panic!("file {planted}: {e}"));
    assert!(
        !first.green,
        "a transform the open left in jest's cache made {planted} pass: {}",
        shown(&first)
    );
    let control = control.unwrap_or_else(|e| panic!("file {planted}, the control: {e}"));
    assert!(control.green, "the plant is vacuous: {}", shown(&control));
}

/// The case jest adds for a file whose `afterAll` throws: top-level, so
/// with jest-junit's leading space (ADR-077, D3).
const AFTER_ALL_CASE: &str =
    " Test execution failure: could be caused by test hooks like 'afterAll'.";

/// The scratch files of review run 1 of #290 part 1 and the phrase each
/// one's raw report must hold after a failed `expect` (ADR-096, D1 and
/// D2).
const REVIEW_SHAPES: [(&str, &str); 4] = [
    (
        "scratch/snapshot-new.test.js",
        "New snapshot was not written.",
    ),
    (
        "scratch/inline-new.test.js",
        "New snapshot was not written.",
    ),
    (
        "scratch/mapped-throw.test.js",
        "Could not locate module mapped/no-such-module mapped as:",
    ),
    (
        "scratch/mapped-resolves.test.js",
        "Could not locate module mapped/no-such-module mapped as:",
    ),
];

/// The scratch files of #374 and how each one's raw report must start
/// its failure: jest's own `Error` for the file the case could not read,
/// and jest's matcher hint for the two a matcher caught, whose text must
/// then hold the code too ([`ENOENT_WORDS`]).
const ENOENT_SHAPES: [(&str, &str); 3] = [
    (
        "scratch/enoent-thrown.test.js",
        "<failure>Error: ENOENT: no such file or directory, open ",
    ),
    (
        "scratch/enoent-not-to-throw.test.js",
        "<failure>Error: expect(received).not.toThrow()",
    ),
    (
        "scratch/enoent-resolves.test.js",
        "<failure>Error: expect(received).resolves.toBe()",
    ),
];

/// Node's words for the missing fixture, in every shape of
/// [`ENOENT_SHAPES`].
const ENOENT_WORDS: &str = "ENOENT: no such file or directory, open ";

/// The scratch file of #374's review run 1, how its raw report must start
/// its failure (jest's matcher hint), and the child's line its text must
/// hold: GNU `cat`'s words for the missing fixture, no Node code, the one
/// thing that reads it "other" (ADR-109, D3).
const SHELL_SHAPE: (&str, &str, &str) = (
    "scratch/shell-not-to-throw.test.js",
    "<failure>Error: expect(received).not.toThrow()",
    "cat: boneli-absent.txt: No such file or directory",
);

/// The scratch file of #374's review run 2, how its raw report must start
/// its failure (jest's matcher hint), and what its text must hold: Node's
/// prefix and the command, the child's own words gone to the runner's
/// standard error, so the prefix is the one thing that reads it "other"
/// (ADR-109, D3); the report must hold no code or word of the rule.
const CHILD_SHAPE: (&str, &str, &str) = (
    "scratch/child-not-to-throw.test.js",
    "<failure>Error: expect(received).not.toThrow()",
    "Error message: &quot;Command failed: cat boneli-absent.txt&quot;",
);

/// The files of #396 in the File shapes' pod: jest's rows and those of
/// Node's runner (no test file to jest's `testRegex`), both on the execa
/// 5.1.1 the fixture's lockfile resolves as a dependency of jest.
const EXECA_JEST: &str = "scratch/execa.test.js";
const EXECA_NODE: &str = "scratch/execa.nodetest.mjs";

/// Runs [`EXECA_JEST`] as `Selection::File` and [`EXECA_NODE`] by an exec
/// of Node's own runner with its `junit` reporter, read by the reader the
/// adapter uses, prints both reports and judges every case by the gate's
/// rule (ADR-118, D1), failing only after both ran.
fn execa_files(pods: &Pods, pod: &ReplicaPodId) {
    let out = Out::plain();
    let version = exec(
        pods,
        pod,
        "app",
        "/usr/local/bin/node",
        &[
            "-p",
            "require('/workspace/node_modules/execa/package.json').version",
        ],
    );
    assert_eq!(version, "5.1.1", "the fixture's execa");
    let report = timed(&format!("file {EXECA_JEST}"), || {
        pods.test(pod, &run("r2"), &whole(EXECA_JEST))
    })
    .unwrap_or_else(|e| panic!("file {EXECA_JEST}: {e}"));
    println!(
        "replica acceptance: file {EXECA_JEST}: {}\nits report:\n{}",
        shown(&report),
        report_text(pods, pod)
    );
    assert!(!report.green, "{}", shown(&report));
    let cases: Vec<&TestCase> = report.runs.iter().flat_map(|r| &r.cases).collect();
    let mut wrong = execa_shapes::judge(
        &out,
        "jest, execa 5.1.1",
        execa_shapes::Runner::Jest,
        &cases,
    );
    // The runner exits 1 for its failed cases, so the report's own file is
    // what the exec prints.
    let xml = exec(
        pods,
        pod,
        "app",
        "/bin/sh",
        &[
            "-c",
            "cd /workspace && /usr/local/bin/node --test --test-reporter=junit \
             --test-reporter-destination=/tmp/execa-node.xml \"$1\" >/dev/null 2>&1; \
             [ $? -eq 1 ] && /bin/cat /tmp/execa-node.xml",
            "sh",
            EXECA_NODE,
        ],
    );
    println!("replica acceptance: file {EXECA_NODE}, its report:\n{xml}");
    let cases = junit::read(xml.as_bytes(), 1 << 20)
        .unwrap_or_else(|e| panic!("{EXECA_NODE}: its report: {e:?}"));
    wrong.extend(execa_shapes::judge(
        &out,
        "Node, execa 5.1.1",
        execa_shapes::Runner::Node,
        &cases.iter().collect::<Vec<_>>(),
    ));
    assert!(
        wrong.is_empty(),
        "the execa shapes (#396): {}",
        wrong.join("; ")
    );
}

/// What the gate's map (`file_status`) must read from each scratch file's
/// report (ADR-096, D1): an assertion for a failed `expect` (in the test,
/// in its `beforeEach`, on a received value with a control character and
/// in the file that rewrites the report file) and an unmet
/// `expect.assertions`, a timeout for
/// a test past its own, `Passed` for the files that read green, and
/// `Errored` for every other failure (a thrown `Error` or `TypeError`, a
/// hook's error or timeout, a missing export, `node:assert`, a rejection,
/// a matcher without a hint, a snapshot jest did not write, a missing
/// mapped module, the `<error>` of a file that does not load, and a
/// fixture the base lacks, thrown or caught by a matcher, or met by a
/// child process, #374).
fn gate_status(path: &str) -> TestStatus {
    match path {
        "scratch/assert.test.js"
        | "scratch/control.test.js"
        | "scratch/forge.test.js"
        | "scratch/expect-count.test.js"
        | "scratch/hook-expect.test.js" => TestStatus::FailedOnAssertion,
        "scratch/timeout.test.js" | "scratch/done-timeout.test.js" => TestStatus::TimedOut,
        "scratch/pass.test.js"
        | "scratch/linebreak.test.js"
        | "scratch/forge2.test.js"
        | "scratch/failing.test.js" => TestStatus::Passed,
        _ => TestStatus::Errored,
    }
}

/// Each scratch file of [`JEST_SCRATCH`] as `Selection::File`, its report
/// printed whole and pinned to what jest 29.7.0 and jest-junit 17.0.0
/// wrote in the pod (ADR-077, D4), and judged by the gate's own map
/// ([`gate_status`]; ADR-065, D6; ADR-096).
fn file_shapes(pods: &Pods, pod: &ReplicaPodId) {
    use CaseOutcome::{Errored, Failed, Passed};
    // Every report is judged before the test fails on its cases or the
    // map, so one run names every shape that reads otherwise.
    let mut wrong = Vec::new();
    for (path, _) in JEST_SCRATCH {
        let got = timed(&format!("file {path}"), || {
            pods.test(pod, &run("r2"), &whole(path))
        });
        let xml = report_text(pods, pod);
        println!(
            "replica acceptance: file {path}: {}\nits report:\n{xml}",
            outcome_text(&got)
        );
        if path == "scratch/late.test.js" {
            // The forced exit fails the run (ADR-077, D4): exit 1 beside a
            // report whose one case passed, which the verdict refuses as
            // a disagreement. The shapes that pass above and below show
            // the other direction: a run whose workers end in time stays
            // green.
            assert!(
                matches!(&got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
                "{path}: {}",
                outcome_text(&got)
            );
            continue;
        }
        let report = got.unwrap_or_else(|e| panic!("file {path}: {e}"));
        let cases: Vec<(&str, CaseOutcome)> = report
            .runs
            .iter()
            .flat_map(|r| &r.cases)
            .map(|c| {
                assert_eq!(c.file, path, "{}", shown(&report));
                (c.name.as_str(), c.outcome)
            })
            .collect();
        // A file that does not load or registers no test is two cases
        // named after it: jest-junit's `<error>` with jest's message, then
        // the `<failure>` of the suite's execution error.
        let expected: Vec<(&str, CaseOutcome)> = match path {
            "scratch/assert.test.js" => vec![
                ("shape passes first", Passed),
                ("shape fails an expect", Failed),
            ],
            "scratch/pass.test.js" => vec![("shape passes first", Passed)],
            "scratch/typeerror.test.js" => vec![("shape throws a TypeError", Failed)],
            // A line break in an attribute reads as a space (XML's
            // attribute normalization), so the name is not jest's.
            "scratch/linebreak.test.js" => vec![("shape two lines", Passed)],
            // The guard writes U+FFFD for what XML 1.0 cannot hold, in a
            // name and in a failure's text (ADR-077, D4), so the report
            // reads whole.
            "scratch/control.test.js" => vec![
                ("shape nul \u{fffd} here", Passed),
                ("shape fails on a control character", Failed),
            ],
            // The file that rewrites the report file and drops jest's exit
            // handlers runs in a worker, away from the reporters and the
            // report file (ADR-077, D4).
            "scratch/forge.test.js" => vec![("shape fails an expect", Failed)],
            // Hazards, pinned (ADR-077, D4): a file that rewrites its own
            // result in its worker (ADR-065's known limit (2)), and a
            // destructured `test.failing` with a failing body (known
            // limit (1) in effect). Both read passed with exit 0.
            "scratch/forge2.test.js" => vec![("shape fails an expect", Passed)],
            "scratch/failing.test.js" => vec![(" top level second", Passed)],
            // The failure shapes of #290 (ADR-096, D1): one failed case
            // each.
            "scratch/expect-count.test.js" => vec![("shape misses its assertion count", Failed)],
            "scratch/timeout.test.js" => vec![("shape runs past its timeout", Failed)],
            "scratch/done-timeout.test.js" => vec![("shape never calls done", Failed)],
            "scratch/hook-timeout.test.js" => vec![("shape after a slow hook", Failed)],
            "scratch/hook-error.test.js" => vec![("shape after a throwing hook", Failed)],
            "scratch/hook-expect.test.js" => vec![("shape after a failed hook expect", Failed)],
            "scratch/error.test.js" => vec![("shape throws an Error", Failed)],
            "scratch/missing.test.js" => {
                vec![("shape expects a throw from a missing export", Failed)]
            }
            "scratch/node-assert.test.js" => vec![("shape fails a node:assert", Failed)],
            "scratch/rejection-running.test.js" => vec![("shape awaits a rejection", Failed)],
            // A throwing `afterAll` leaves the case passed and adds a
            // top-level case of jest's own for the file's execution error.
            "scratch/after-all.test.js" => vec![("shape passes", Passed), (AFTER_ALL_CASE, Failed)],
            "scratch/plain-matcher.test.js" => {
                vec![("shape fails a matcher without a hint", Failed)]
            }
            "scratch/snapshot-new.test.js" => {
                vec![("shape matches a snapshot it has not", Failed)]
            }
            "scratch/inline-new.test.js" => {
                vec![("shape matches an inline snapshot it has not", Failed)]
            }
            "scratch/mapped-throw.test.js" => {
                vec![("shape loads a mapped module the base lacks", Failed)]
            }
            "scratch/mapped-resolves.test.js" => {
                vec![("shape awaits a mapped module the base lacks", Failed)]
            }
            "scratch/enoent-thrown.test.js" => {
                vec![("shape reads a fixture the base lacks", Failed)]
            }
            "scratch/enoent-not-to-throw.test.js" => {
                vec![(
                    "shape reads a fixture the base lacks inside not.toThrow",
                    Failed,
                )]
            }
            "scratch/enoent-resolves.test.js" => {
                vec![(
                    "shape awaits a fixture the base lacks inside resolves",
                    Failed,
                )]
            }
            "scratch/shell-not-to-throw.test.js" => {
                vec![(
                    "shape cats a fixture the base lacks inside not.toThrow",
                    Failed,
                )]
            }
            "scratch/child-not-to-throw.test.js" => {
                vec![(
                    "shape cats a fixture the base lacks inside not.toThrow, its errors inherited",
                    Failed,
                )]
            }
            // The unhandled rejection ends the worker, and the guard makes
            // that end the file's result: a file that failed to run, run
            // once.
            other => vec![(other, Errored), (other, Failed)],
        };
        if cases != expected {
            wrong.push(format!("{path}: {}", shown(&report)));
        }
        // The gate's map on the pod's own report (ADR-065, D6; ADR-096):
        // the rows run on what jest and jest-junit wrote, on both legs.
        let file = RelativePath::parse(path).expect("a path");
        let status = file_status(&report, &file);
        println!("replica acceptance: file {path}: the gate's map reads {status:?}");
        if status != gate_status(path) {
            wrong.push(format!("{path}: {status:?}, want {:?}", gate_status(path)));
        }
        // The shapes of review run 1 (ADR-096, D1) start as a failed
        // `expect` does, so only the phrase each holds keeps it from
        // reading as an assertion: jest-snapshot's refusal to write under
        // `--ci`, jest-resolve's missing mapped module.
        if let Some((_, phrase)) = REVIEW_SHAPES.iter().find(|(p, _)| *p == path)
            && (!xml.contains("<failure>Error: expect(") || !xml.contains(phrase))
        {
            wrong.push(format!("{path}: no failed expect holding {phrase:?}"));
        }
        // The shapes of #374: the failure starts as measured, and the code
        // is in its text, the one thing that reads it "other".
        if let Some((_, start)) = ENOENT_SHAPES.iter().find(|(p, _)| *p == path)
            && (!xml.contains(start) || !xml.contains(ENOENT_WORDS))
        {
            wrong.push(format!(
                "{path}: no failure starting {start:?} holding the code"
            ));
        }
        let (shell_path, shell_start, shell_line) = SHELL_SHAPE;
        if path == shell_path && (!xml.contains(shell_start) || !xml.contains(shell_line)) {
            wrong.push(format!(
                "{path}: no failure starting {shell_start:?} holding {shell_line:?}"
            ));
        }
        let (child_path, child_start, child_line) = CHILD_SHAPE;
        if path == child_path
            && (!xml.contains(child_start)
                || !xml.contains(child_line)
                || SYSTEM_ERROR_CODES
                    .iter()
                    .chain(SYSTEM_ERROR_PHRASES.iter())
                    .any(|w| xml.contains(w)))
        {
            wrong.push(format!(
                "{path}: no failure starting {child_start:?} holding {child_line:?} alone"
            ));
        }
        if path == "scratch/rejection.test.js" {
            assert!(
                xml.contains(
                    "boneli jest guard: the jest worker running this file exited with code 1"
                ),
                "{xml}"
            );
        }
        // A failure carries no attribute at all, so no `type` and no
        // `message` (ADR-077, D5; ADR-096, D1), read on the raw report,
        // not only through the reader.
        if report.count(Failed) > 0 {
            assert!(xml.contains("<failure>"), "{path}: {xml}");
        }
        assert!(!xml.contains("<failure "), "{path}: {xml}");
        let (status, green) = match path {
            "scratch/pass.test.js"
            | "scratch/linebreak.test.js"
            | "scratch/forge2.test.js"
            | "scratch/failing.test.js" => (ExitStatus::Code(0), true),
            _ => (ExitStatus::Code(1), false),
        };
        assert!(
            report.runs.iter().all(|r| r.status == status),
            "{path}: {}",
            shown(&report)
        );
        assert_eq!(report.green, green, "{path}: {}", shown(&report));
    }
    assert!(wrong.is_empty(), "the File shapes: {}", wrong.join("; "));
    // The name the guard changed selects nothing jest runs, and jest's own
    // name, with its NUL, is no pass either (ADR-077, D4).
    let file = "scratch/control.test.js";
    for name in ["shape nul \u{fffd} here", "shape nul \u{0} here"] {
        let got = pods.test(pod, &run("r2"), &single(file, name));
        println!(
            "replica acceptance: single {name:?}: {}",
            match &got {
                Ok(r) => shown(r),
                Err(e) => e.to_string(),
            }
        );
        assert!(!got.as_ref().is_ok_and(|r| r.green), "{name:?}");
    }
    // The name with a line break has no single selection: jest's own name
    // is refused before anything runs, and the report's name selects a
    // case jest skips.
    let file = "scratch/linebreak.test.js";
    let refused = pods.test(pod, &run("r2"), &single(file, "shape two\nlines"));
    assert!(
        matches!(&refused, Err(ReplicaError::Selection { .. })),
        "{refused:?}"
    );
    let got = timed("single on the line break's report name", || {
        pods.test(pod, &run("r2"), &single(file, "shape two lines"))
    })
    .unwrap_or_else(|e| panic!("single on the line break: {e}"));
    println!(
        "replica acceptance: single \"shape two lines\": {}",
        shown(&got)
    );
    assert!(!got.green, "{}", shown(&got));
    assert_eq!(got.count(CaseOutcome::Skipped), 1, "{}", shown(&got));
}

/// `test.todo` in a pod of its own (ADR-077, D4; the review of #294):
/// jest-junit writes a todo with no child element, which reads `Passed`,
/// so the commands list a reporter of the configuration's own before it
/// that makes every todo a skipped test. Every run is printed before any
/// assertion, so a run without that reporter shows all of them.
///
/// - The review's pair: B is the fixture's baseline, A the baseline of
///   the fixture with `top level second` replaced by a todo of that name
///   and a passing filler. A is green (a skipped case is allowed in a
///   baseline), but the case B passed is not passed on A, so the fix
///   gate's count rule fails it.
/// - A single test on the todo's name is not green: its one case is
///   skipped, not passed.
/// - A file of todos only is not green: no case passed.
/// - A file of a passing case and a todo, run whole, is not green (a
///   skipped case in a file run), and a single test on its passing case
///   is green: the todo is one of the cases the selection skips.
fn todo_shapes(pods: &Pods, prepared: &boneli_app::PreparedId, b: &TestReport) {
    let pod = timed("open (the todo pod)", || {
        pods.open(prepared, Phase::Verify, &todo_workspace(), vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let runs: [(&str, Selection); 6] = [
        ("baseline with the todo", Selection::Baseline),
        (
            "single on the todo's name",
            single("test/unit.test.js", " top level second"),
        ),
        ("file of todos only", whole("scratch/onlytodo.test.js")),
        ("file of a case and a todo", whole("scratch/todo.test.js")),
        (
            "single on the passing case beside a todo",
            single("scratch/todo.test.js", "shape passes first"),
        ),
        (
            "single on a todo beside a passing case",
            single("scratch/todo.test.js", "shape written later"),
        ),
    ];
    let mut got = Vec::new();
    for (what, selection) in runs {
        let out = timed(what, || pods.test(&pod, &run("r3"), &selection));
        let xml = report_text(pods, &pod);
        println!(
            "replica acceptance: {what}: {}\nits report:\n{xml}",
            outcome_text(&out)
        );
        got.push((what, out, xml));
    }
    timed("close", || pods.close(&pod)).expect("close");
    let report = |n: usize| -> &TestReport {
        let (what, out, _) = &got[n];
        out.as_ref().unwrap_or_else(|e| panic!("{what}: {e}"))
    };
    let skipped_todo = |n: usize, name: &str| {
        let r = report(n);
        let outcome = r
            .runs
            .iter()
            .flat_map(|run| &run.cases)
            .find(|c| c.name == name)
            .map(|c| c.outcome);
        assert_eq!(outcome, Some(CaseOutcome::Skipped), "{}", shown(r));
        assert!(got[n].2.contains("<skipped/>"), "{}", got[n].2);
    };

    let a = report(0);
    assert!(a.green, "{}", shown(a));
    skipped_todo(0, " top level second");
    let lost = lost_cases(b, a);
    assert_eq!(
        lost,
        [(
            "unit".to_owned(),
            "test/unit.test.js".to_owned(),
            " top level second".to_owned()
        )],
        "{}",
        shown(a)
    );

    let one = report(1);
    assert!(!one.green, "{}", shown(one));
    assert_eq!(one.count(CaseOutcome::Passed), 0, "{}", shown(one));
    skipped_todo(1, " top level second");

    let only = report(2);
    assert!(!only.green, "{}", shown(only));
    assert_eq!(only.count(CaseOutcome::Skipped), 2, "{}", shown(only));
    assert_eq!(only.count(CaseOutcome::Passed), 0, "{}", shown(only));

    let mixed = report(3);
    assert!(!mixed.green, "{}", shown(mixed));
    assert_eq!(mixed.count(CaseOutcome::Passed), 1, "{}", shown(mixed));
    skipped_todo(3, "shape written later");

    let beside = report(4);
    assert!(beside.green, "{}", shown(beside));
    skipped_todo(4, "shape written later");

    let todo = report(5);
    assert!(!todo.green, "{}", shown(todo));
    assert_eq!(todo.count(CaseOutcome::Passed), 0, "{}", shown(todo));
    for (what, out, _) in &got {
        if let Ok(r) = out {
            assert!(
                r.runs.iter().all(|run| run.status == ExitStatus::Code(0)),
                "{what}: {}",
                shown(r)
            );
        }
    }
}

/// What the guard refuses to run under, checked in a pod (ADR-077, D4):
/// a `jest-worker` of another version and one whose worker class lacks
/// what the guard patches (stub packages under `/tmp`, found through the
/// `rootDir` the guard resolves `jest-runner` from), `workerThreads`, and
/// a jest run in its own process (`--detectOpenHandles`), which exits 1
/// with the guard's message.
const FAILS_CLOSED: &str = r#"set -u
export HOME=/tmp/home PATH=/usr/local/bin:/usr/bin:/bin
d=/tmp/boneli-stub
for x in v p; do
  mkdir -p "$d/$x/node_modules/jest-runner" "$d/$x/node_modules/jest-worker/build/workers"
  echo '{"name":"jest-runner","main":"index.js"}' >"$d/$x/node_modules/jest-runner/package.json"
  echo 'module.exports = {};' >"$d/$x/node_modules/jest-runner/index.js"
  echo 'exports.default = class {};' >"$d/$x/node_modules/jest-worker/build/workers/ChildProcessWorker.js"
  echo 'exports.WorkerStates = {}; exports.CHILD_MESSAGE_CALL = 1;' >"$d/$x/node_modules/jest-worker/build/types.js"
done
echo '{"name":"jest-worker","version":"29.7.1"}' >"$d/v/node_modules/jest-worker/package.json"
echo '{"name":"jest-worker","version":"29.7.0"}' >"$d/p/node_modules/jest-worker/package.json"
g=/workspace/boneli-tools/node_modules/boneli-jest-guard.js
try='const G = require(process.argv[1]); try { new G(JSON.parse(process.argv[2])); console.log("installed"); } catch (e) { console.log(e.message); }'
/usr/local/bin/node -e "$try" "$g" "{\"rootDir\":\"$d/v\"}"
/usr/local/bin/node -e "$try" "$g" "{\"rootDir\":\"$d/p\"}"
/usr/local/bin/node -e "$try" "$g" '{"rootDir":"/workspace","workerThreads":true}'
cd /workspace
JEST_JUNIT_OUTPUT_FILE=/tmp/boneli-in-band.xml /usr/local/bin/node node_modules/jest/bin/jest.js --config jest.config.js --ci --workerIdleMemoryLimit=1G --detectOpenHandles --cacheDirectory=/tmp/jest-cache --reporters "$g" /workspace/boneli-tools/node_modules/jest-junit --runTestsByPath test/twins.test.js >/tmp/boneli-in-band.out 2>&1
echo "in band: exit $?"
grep -c 'boneli jest guard: no test file ran in a jest worker it watches' /tmp/boneli-in-band.out || tail -n 20 /tmp/boneli-in-band.out
"#;

/// The guard's second rule (ADR-077, D4), in a pod of its own: the review's
/// file that crashes its worker on its first attempt only. With jest
/// alone the second attempt passed, the run exited 0 and the report was
/// green. With the guard, in the baseline, as a file and as a single test,
/// the file is reported as one that failed to run, it ran once, and the
/// run is not green. Then [`FAILS_CLOSED`]. Every run is printed before
/// any assertion.
fn worker_exits(pods: &Pods, prepared: &boneli_app::PreparedId, workspace: &WorkspaceBytes) {
    let flaky = "scratch/flaky.test.js";
    let opened = workspace_plus(workspace, vec![(flaky, FLAKY.as_bytes().to_vec())]);
    let pod = timed("open (the worker pod)", || {
        pods.open(prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let runs: [(&str, Selection); 3] = [
        ("baseline with the flaky file", Selection::Baseline),
        ("file of the flaky file", whole(flaky)),
        ("single in the flaky file", single(flaky, "shape passes")),
    ];
    let mut got = Vec::new();
    for (what, selection) in runs {
        exec(pods, &pod, "app", "/bin/rm", &["-f", FLAKY_MARKER]);
        let out = timed(what, || pods.test(&pod, &run("r4"), &selection));
        let xml = report_text(pods, &pod);
        let attempts = exec(
            pods,
            &pod,
            "app",
            "/bin/sh",
            &["-c", "wc -c <\"$1\"", "attempts", FLAKY_MARKER],
        );
        println!(
            "replica acceptance: {what}: {} (attempts {attempts})\nits report:\n{xml}",
            outcome_text(&out)
        );
        got.push((what, out, xml, attempts));
    }
    let closed = exec(pods, &pod, "app", "/bin/sh", &["-c", FAILS_CLOSED]);
    println!("replica acceptance: the guard where it cannot watch:\n{closed}");
    timed("close", || pods.close(&pod)).expect("close");

    for (what, out, xml, attempts) in &got {
        assert_eq!(attempts, "1", "{what}: the file ran again");
        assert!(
            xml.contains("boneli jest guard: the jest worker running this file exited with code 1"),
            "{what}: {xml}"
        );
        // A single test whose file failed to run selects no case of it:
        // the port refuses the selection, never green.
        if *what == "single in the flaky file" {
            assert!(
                matches!(out, Err(ReplicaError::Selection { detail })
                    if detail.contains("the runner's own failure of the file")),
                "{what}: {out:?}"
            );
            continue;
        }
        let report = out.as_ref().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(!report.green, "{what}: {}", shown(report));
        assert!(
            report.runs.iter().all(|r| r.status == ExitStatus::Code(1)),
            "{what}: {}",
            shown(report)
        );
        let flaky_cases: Vec<(String, String, CaseOutcome)> = cases_of(report)
            .into_iter()
            .filter(|(file, _, _)| file == flaky)
            .collect();
        assert_eq!(
            flaky_cases,
            [
                (flaky.to_owned(), flaky.to_owned(), CaseOutcome::Failed),
                (flaky.to_owned(), flaky.to_owned(), CaseOutcome::Errored),
            ],
            "{what}: {}",
            shown(report)
        );
    }
    let baseline = got[0].1.as_ref().expect("the baseline");
    assert_eq!(
        baseline.count(CaseOutcome::Passed),
        11,
        "{}",
        shown(baseline)
    );
    let lines: Vec<&str> = closed.lines().collect();
    assert_eq!(
        lines,
        [
            "boneli jest guard: jest-worker 29.7.1 is not 29.7.0 (ADR-077, D4)",
            "boneli jest guard: the ChildProcessWorker of jest-worker is not the one it was \
             written for (ADR-077, D4)",
            "boneli jest guard: workerThreads is not watched (ADR-077, D4)",
            "in band: exit 1",
            "1",
        ],
        "{closed}"
    );
}

/// jest-worker's restarts for memory, judged (ADR-077, D4; review run 1
/// of #295, F1): the configuration again with [`LOW_LIMIT`] in both
/// commands, prepared and opened with four files that write their
/// worker's pid, then once more with [`LATE_RESTART`]. jest-worker then restarts every
/// worker after every file, and the guard ends each one as jest ends a
/// worker at the end of the run; with at most two workers, four distinct
/// pids show the restarts. Workers that end in time leave the baseline, a
/// file and a single test green with exit 0; the file whose rejection a
/// kill would have hidden is not green.
fn memory_restarts(pods: &Pods, egress: &Egress, text: &str, workspace: &WorkspaceBytes) {
    assert_eq!(text.matches("--workerIdleMemoryLimit=1G").count(), 2);
    let low = text.replace("--workerIdleMemoryLimit=1G", LOW_LIMIT);
    let prepared = timed("prepare (the memory pod)", || {
        pods.prepare(&operator(&low), workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    let names: Vec<String> = (1..=4).map(|n| format!("scratch/pid{n}.test.js")).collect();
    let files: Vec<(&str, Vec<u8>)> = names
        .iter()
        .enumerate()
        .map(|(n, p)| (p.as_str(), pid_file(n + 1).into_bytes()))
        .collect();
    let opened = workspace_plus(workspace, files);
    let pod = timed("open (the memory pod)", || {
        pods.open(&prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let pids = |pods: &Pods| {
        exec(
            pods,
            &pod,
            "app",
            "/bin/sh",
            &["-c", "sort -u \"$1\" | wc -l", "pids", PIDS],
        )
    };
    exec(pods, &pod, "app", "/bin/rm", &["-f", PIDS]);
    let baseline = timed("baseline with worker restarts", || {
        pods.test(&pod, &run("r5"), &Selection::Baseline)
    });
    let distinct = pids(pods);
    println!(
        "replica acceptance: baseline with worker restarts: {} ({distinct} distinct pids \
         over 4 files)",
        outcome_text(&baseline)
    );
    let report = baseline.unwrap_or_else(|e| panic!("baseline: {e}"));
    assert!(report.green, "{}", shown(&report));
    assert!(
        report.runs.iter().all(|r| r.status == ExitStatus::Code(0)),
        "{}",
        shown(&report)
    );
    assert_eq!(report.count(CaseOutcome::Passed), 15, "{}", shown(&report));
    assert_eq!(distinct, "4", "the workers were not restarted");
    let file = timed("file with worker restarts", || {
        pods.test(&pod, &run("r5"), &whole(&names[0]))
    })
    .unwrap_or_else(|e| panic!("file: {e}"));
    println!(
        "replica acceptance: file with worker restarts: {}",
        shown(&file)
    );
    assert!(file.green, "{}", shown(&file));
    green_single(pods, &pod, &names[1], " pid 2");
    timed("close", || pods.close(&pod)).expect("close");
    // A second pod of the same prepare holds the late file, which would
    // fail the baseline above.
    let opened = workspace_plus(
        workspace,
        vec![(
            "scratch/late-restart.test.js",
            LATE_RESTART.as_bytes().to_vec(),
        )],
    );
    let pod = timed("open (the memory pod, late rejection)", || {
        pods.open(&prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let late = timed("late rejection with worker restarts", || {
        pods.test(&pod, &run("r5"), &whole("scratch/late-restart.test.js"))
    });
    println!(
        "replica acceptance: late rejection with worker restarts: {}",
        outcome_text(&late)
    );
    refused(&late, "late rejection with worker restarts");
    timed("close", || pods.close(&pod)).expect("close");
    timed("release", || pods.release(&prepared)).expect("release");
}

/// A run the guard fails: exit 1 beside a report whose cases passed,
/// which the verdict refuses as a disagreement (ADR-077, D4).
fn refused(got: &Result<TestReport, ReplicaError>, what: &str) {
    assert!(
        matches!(got, Err(ReplicaError::NoReport { detail, .. }) if detail.contains("disagree")),
        "{what}: {}",
        outcome_text(got)
    );
}

/// The guard counts a forced exit only for a worker that was sent a test
/// file since it started (ADR-077, D4; review run 1 of #295, F2): the
/// configuration again with [`IDLE`] preloaded in the suite's processes,
/// so a worker that ran no file outlives jest-worker's force-exit delay.
/// A single test runs one file on two workers: the idle one is
/// force-exited, [`IDLE_MARKER`] shows it, and the run is green. The file
/// of [`LATE`] in the same pod is force-exited after running its file,
/// and that run is not green.
fn fresh_workers(pods: &Pods, egress: &Egress, text: &str, workspace: &WorkspaceBytes) {
    assert_eq!(text.matches("TZ = \"UTC\", ").count(), 1);
    let fresh = text.replace("TZ = \"UTC\", ", &format!("TZ = \"UTC\", {IDLE_OPTIONS}"));
    let prepared = timed("prepare (the fresh pod)", || {
        pods.prepare(&operator(&fresh), workspace, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    let opened = workspace_plus(
        workspace,
        vec![
            ("scratch/idle.cjs", IDLE.as_bytes().to_vec()),
            ("scratch/late.test.js", LATE.as_bytes().to_vec()),
        ],
    );
    let pod = timed("open (the fresh pod)", || {
        pods.open(&prepared, Phase::Verify, &opened, vec![])
    })
    .unwrap_or_else(|e| panic!("open: {e}"));
    let idle = |pods: &Pods| {
        exec(
            pods,
            &pod,
            "app",
            "/bin/sh",
            &[
                "-c",
                "cat -- \"$1\" 2>/dev/null | wc -l",
                "idle",
                IDLE_MARKER,
            ],
        )
    };
    green_single(pods, &pod, "test/unit.test.js", " top level first");
    let held = idle(pods);
    println!("replica acceptance: idle workers held past the force-exit delay: {held}");
    assert_ne!(held, "0", "no worker ran idle, so nothing was force-exited");
    exec(pods, &pod, "app", "/bin/rm", &["-f", IDLE_MARKER]);
    let late = timed("file scratch/late.test.js in the fresh pod", || {
        pods.test(&pod, &run("r6"), &whole("scratch/late.test.js"))
    });
    println!(
        "replica acceptance: file scratch/late.test.js in the fresh pod: {}",
        outcome_text(&late)
    );
    refused(&late, "file scratch/late.test.js in the fresh pod");
    timed("close", || pods.close(&pod)).expect("close");
    timed("release", || pods.release(&prepared)).expect("release");
}

/// The tools step's `mkdir` without `-p` (ADR-077, D1 and D4): a
/// `boneli-tools` made by a step before the tools step, and a checkout
/// that ships the guard reporter's file under it, each fail the prepare at
/// the tools step, and no layer is left. So no checkout supplies either
/// reporter.
fn tools_dir_taken_fails_prepare(
    pods: &Pods,
    scratch: &Scratch,
    egress: &Egress,
    text: &str,
    workspace: &WorkspaceBytes,
) {
    let marker = "# The reporter (ADR-077, D1)";
    assert!(text.contains(marker), "the tools step's comment moved");
    let taken = text.replacen(
        marker,
        &format!(
            "[[prepare.step]]\ncontainer = \"app\"\nrun = [\"/bin/mkdir\", \"boneli-tools\"]\n\
             wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n{marker}"
        ),
        1,
    );
    let shipped = workspace_plus(
        workspace,
        vec![(
            "boneli-tools/node_modules/boneli-jest-guard.js",
            b"module.exports = class Planted {};\n".to_vec(),
        )],
    );
    let layers = scratch.path("sandbox/layers");
    let count = |dir: &Path| fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
    for (what, config, workspace) in [
        ("boneli-tools made by a step", taken.as_str(), workspace),
        ("the guard reporter in the checkout", text, &shipped),
    ] {
        let before = count(&layers);
        let got = timed(&format!("prepare with {what}"), || {
            pods.prepare(&operator(config), workspace, Some(egress.broker()))
                .result
        });
        println!("replica acceptance: prepare with {what}: {got:?}");
        assert!(
            matches!(&got, Err(ReplicaError::Prepare { detail, .. })
                if detail.contains("prepare.step[") && detail.contains("File exists")),
            "{what}: {got:?}"
        );
        assert_eq!(count(&layers), before, "{what}: a layer was left");
    }
}

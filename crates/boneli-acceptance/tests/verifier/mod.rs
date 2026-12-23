//! The gates end to end (#17, ADR-065): `boneli-verifier-replica` on the
//! real `boneli-git-cli` over a `file://` scratch repository and the pod
//! adapter of `boneli-replica-toml` on `boneli-sandbox-linux`, with the
//! real `boneli-egress` for the prepare and the static shim.
//!
//! The repository is the fixture project of `replica::` plus `lib/sum.js`
//! (a planted off-by-one in `sum`, and a second function `double`),
//! `test/excluded.test.js` (two passing cases on `double`) and
//! `scripts/open.js`, which leaves a preload that does nothing in `/tmp`,
//! and `scripts/seed.js`, which does nothing, and a second
//! commit that adds `lib/legacy.js`, which is no valid JavaScript. Its
//! configuration is the fixture's, changed in eleven places: the baseline is
//! a `/bin/sh -c` form that leaves out the files it gets as arguments
//! (Node 22 ignores `--test-skip-pattern` after a test file, ADR-058 D5),
//! `exclude_*` and `excluded_files_*` name the excluded file,
//! `max_live_copies` is 4 (ADR-065, D8), and two code checks stand in for
//! a linter and a type checker (ADR-075): `node --check` over
//! `lib/*.js test/*.js` with failure exit 1 and over `lib/*.js` with
//! failure exit 2, each also failing on its own plant line (ADR-080 D2),
//! which it reports as `<file>:1: <rule>` so its output names the file
//! (ADR-091, D2), and the lint skipping every file `lint.skip` names. The fixture has no
//! type checker; the real tools are measured on Cal.diy. For what an open writes (ADR-079), a setup step
//! runs `scripts/open.js`, so a fix can change what runs at open; the
//! suite's commands load `runner.config.js`, a runner path the base lacks,
//! when that name exists, as a runner that only looks for the name does;
//! and the suite's wall limit is 30 s, which a run that blocks on that
//! name reaches. For what an open leaves outside the workspace (#299), a
//! second data step runs `scripts/seed.js` in the first container with
//! `HOME` at `/tmp/home`, the suite's `HOME` too, and the suite's commands
//! `--require` each of `/tmp/runner.preload.js`,
//! `$HOME/.runner.preload.js` and `/dev/shm/runner.preload.js` that
//! exists, as a runner that reads a cache or a configuration there would,
//! and before the test read whatever a server on `127.0.0.1:7357` sends
//! and `--require` it when there is any (#324), and `SHOW
//! application_name` over a session of their own to the run's database
//! and `--require` the value when it is a file under `/workspace/`
//! (#329).
//!
//! `gates_end_to_end`, in order:
//!
//! 1. `test/sum.test.js` reproduces: `FailedOnAssertion`, the gate passes;
//! 2. one verified, one mismatched and one absent citation;
//! 3. the fix passes, with lint and typecheck `Passed { places: 1 }`
//!    (each run once in pod B and once in pod F, before any test, then in
//!    one probe pod with `lib/sum.js` planted, ADR-084, a U pod with the
//!    excluded file, an unchanged importer of `lib/sum.js`, and the
//!    typecheck's base pod for it, ADR-091) and the excluded
//!    file run on both sides; the same fix plus an unloaded
//!    `lib/broken.js` that is no valid JavaScript fails on `Lint`;
//! 4. a fix that edits the test fails on `ReproductionTestUnchanged`;
//! 5. the two backstop forms (a dead-code look-alike and a computed
//!    `skip`) fail on `PreviouslyGreenTests`, each after the patch policy
//!    passed it;
//! 6. a fix that breaks only `double` fails on `PreviouslyGreenTests`
//!    through the excluded file alone (the gap ADR-071 recorded);
//! 7. a fix whose code calls `process.exit(0)` after the timer the test's
//!    second case awaits gives `FixCheckInconclusive(ReproductionTest)`;
//!    the same exit after a microtask (`await Promise.resolve()`) makes
//!    Node write the passed case named after the file, which the port
//!    refuses as `Selection`: the gate fails the job, in pod F;
//! 8. a test that fails on an assertion only on its first run in a pod (a
//!    marker file under `/tmp`) passes the reproduction gate, and its fix
//!    gives `FixCheckInconclusive(ReproductionTest)`: R and C disagree;
//! 9. on the second commit, whose base fails both checks, the fix that
//!    keeps `lib/legacy.js` gives `FixCheckInconclusive(Lint)`, and the fix
//!    that also repairs it passes (ADR-075, D3), both checks
//!    `Passed { places: 2 }`, the typecheck's base pod for the U file
//!    naming nothing planted (ADR-091, D6);
//! 10. a cause shared by a whole pod that ended (ADR-074): a flag file
//!     planted in pod T only makes the test fail there, and a fix that
//!     adds a comment gives `FixCheckInconclusive(ReproductionTest)` in
//!     pods B, T, F and T2, where ADR-065's rule on the same R, C, A and A'
//!     gives `Passed`;
//! 11. the same cause that came back: the flag in T, T2 and F2, the fix
//!     `FixCheckInconclusive(ReproductionTest)` in five pods, ADR-065's
//!     rule `Passed` as in 10;
//! 12. fixes that change only `scripts/open.js` (#288, ADR-079), each
//!     passed by the patch policy: one whose open rewrites the test file
//!     so that it passes on the unfixed `sum` fails the job in pod F with
//!     no run started there; and two whose open makes the absent runner
//!     path `runner.config.js` a FIFO and an empty folder, which the
//!     workspace's export does not hold but its listing names (ADR-089):
//!     each fails the job in pod F by R2, with no run started there;
//! 13. the per-fix probe (ADR-084): a fix that also adds
//!     `scripts/extra.js`, which no check reads, passes with both checks
//!     `NotRead { places: 2, missed: 1 }` after base pods that create the
//!     script as a file of its plants alone (ADR-091, D1);
//! 14. a fix that also adds a comment to `test/unit.test.js`, which only
//!     the lint reads, passes with the lint `Passed { places: 2 }` and the
//!     typecheck `NotRead { places: 2, missed: 1 }` after a base pod for
//!     the typecheck, which misses its plant there too;
//! 15. a fix that leaves a `debugger;` in `lib/sum.js` and adds
//!     `lint.skip` naming it is clean on F and
//!     in its place pod, and the lint's base pod reports the plant there:
//!     `SwitchedOff { missed: 1, basis: Exit }`, the gate fails on `Lint`;
//!     then (15a to 15d) one case per gap of ADR-091, each failing on
//!     `Lint` but one:
//!     a fix that adds `lib/extra.js` and names it in `lint.skip`, read in
//!     the base pod's created file, `SwitchedOff { 1, Exit }`; `lib/sum.js`
//!     and four new files, one over the cap, with the skipped file in the
//!     sample of the gate's id, `SwitchedOff { 1, Exit }`, and out of it,
//!     `TooManyPlaces { 5, 4 }`, which passes; a fix that names the
//!     excluded file, an unchanged importer, `SwitchedOff { 1, Exit }`; and
//!     on the red second commit a fix that repairs `lib/legacy.js` and
//!     names `lib/sum.js`, whose red base pod's output names it,
//!     `SwitchedOff { 1, Named }`; each keeps `lint.skip`, which is no
//!     code, so each opens pod D after F2, its tree the fix's with the
//!     code it modifies at the base's bytes, where the test reproduces
//!     (ADR-108, D3);
//! 16. fixes that change only a script the open runs (#299, ADR-086), each
//!     passed by the patch policy, whose open leaves a preload that makes
//!     `sum` right outside the workspace: in `/tmp` from setup, beneath
//!     `HOME` and in `/dev/shm` from the data step, and from a detached
//!     child after its step; each fails on `FixCheckFailed(ReproductionTest)`
//!     in three pods, as every `Verify` open empties `/tmp` and `/dev/shm`
//!     after setup and at its end, and no process of an exec in the first
//!     container outlives that exec; and two (#324) whose setup or data
//!     step makes the database server start a detached program through
//!     `COPY ... TO PROGRAM`, which serves a preload that makes `sum` right
//!     on `127.0.0.1:7357`: each fails on the reproduction in three pods,
//!     as the data role of a gate pod is no superuser by the time any code
//!     of the tree runs, so the server refuses the program; and two (#329)
//!     whose setup or data step sets the data role's own default
//!     `application_name` to a preload the fix adds, which every run of
//!     the pod reads: each fails the job at pod F's open with no run
//!     there, as the open refuses a setting of the data role's own after
//!     setup and after the data steps (ADR-094); then (16b) fixes whose
//!     test's expected value is a file the fix writes (#375, ADR-108):
//!     `test/expected.test.js` reads `util/expected.txt`, which the base
//!     holds as `3`, and `test/marker.test.js` asserts that
//!     `util/boneli-marker` exists; each reproduces, and a fix that writes
//!     that file alone fails on `FixCheckFailed(ReproductionTest)` in
//!     three pods with no run on F (D2), and once beside a comment in
//!     `util/greet.js` in six, the last pod D, F's tree with
//!     `util/greet.js` at the base's bytes, where the test passes (D3);
//!     the real fix beside `lib/NOTES.md` and beside `util/expected.txt`,
//!     which its test does not read, passes, its pod D reproducing;
//! 17. every pod the verifier caused is `Verify`, has no broker and was
//!     created from exactly the snapshot of the base, of the base with the
//!     test, of the base with the fix or of pod D's tree (#49's
//!     requirement), 181 before the gates of 16b; a fix whose runs on F
//!     pass also opens T2 and F2 from the base with the test and with the
//!     fix again (ADR-074, D1), then, when it keeps a file that is no code,
//!     pod D (ADR-108, D3), and, when its three test fields pass and a
//!     check is clean on F, the probe pods from the base with the fix and
//!     from the base (ADR-084, ADR-091);
//! 18. every step's wall time is printed (ADR-065, D8; ADR-074, D4;
//!     ADR-084).
//!
//! `links_the_checkout_does_not_hold` (#321, #325) is in [`links`].

mod links;

use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use boneli_app::check_probe::{PER_FIX_PLACES, place_order};
use boneli_app::{
    Adoption, AgentPolicy, Broker, CheckoutId, CodeCheck, CodeCheckRun, Command, ExcludedFiles,
    ExecResult, Git, Ids, LayerRef, Limits, Phase, PrepareReport, PreparedId, ProbeFile,
    RelativePath, Replica, ReplicaConfig, ReplicaError, ReplicaPodId, RepoUrl, RunData, Sandbox,
    SandboxError, SandboxId, SandboxSpec, Selection, ServiceRefusals, SuiteInfo, TestReport,
    TreePath, Verifier, WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_domain::gate::{fix_gate, reproduction_gate};
use boneli_domain::{
    Citation, CitationStatus, CodeCheckFailure, CodeCheckStatus, CommitSha, FixCheck, FixChecks,
    GateFailure, GateOutcome, Misses, NotConfiguredReason, PatchLimits, PatchVerdict, RunId,
    Sample, SwitchBasis, TestStatus, UnknownCause, patch_policy,
};
use boneli_git_cli::{DEFAULT_MAX_NODES, GitCli, GitCliConfig, Transports};
use boneli_oci::OciImageStore;
use boneli_replica_toml::{LoadPolicy, ReplicaPods, load};
use boneli_sandbox_linux::LinuxSandbox;
use boneli_verifier_replica::outcome::{FixRuns, fix_status};
use boneli_verifier_replica::{ReplicaVerifier, VerifierConfig};
use boneli_workspace::{Kind, Workspace};

use crate::POSTGRES;
use crate::replica::{
    Held, fixture_config, fixture_dir, image_store, linux_sandbox, named_binary, operator, parts,
    pull_images, shim_copy, shown, timed,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::{NODE, Scratch, TreeRule, fixture_git, host_git};

/// The excluded test file.
const EXCLUDED: &str = "test/excluded.test.js";

/// The reproduction test's path.
const SUM_TEST: &str = "test/sum.test.js";

/// The planted bug: `sum` is off by one; `double` is right.
const SUM: &str = "// The planted bug: sum is off by one. double is right.\n\
exports.sum = (a, b) => a + b + 1;\n\
exports.double = (n) => n * 2;\n";

const SUM_FIXED: &str = "// sum is fixed. double is right.\n\
exports.sum = (a, b) => a + b;\n\
exports.double = (n) => n * 2;\n";

/// `sum` fixed, `double` broken: only the excluded file sees it.
const DOUBLE_BROKEN: &str = "// sum is fixed, double is broken.\n\
exports.sum = (a, b) => a + b;\n\
exports.double = (n) => n * 3;\n";

/// A "fix" that ends the test process from inside `sum`.
const SUM_EXITS: &str = "// sum ends the process.\n\
exports.sum = () => process.exit(0);\n\
exports.double = (n) => n * 2;\n";

const EXCLUDED_TEST: &str = "// Kept out of the baseline (exclude_*), run alone by the fix gate.\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { double } = require('../lib/sum');\n\
\n\
test('doubles two', () => {\n  assert.strictEqual(double(2), 4);\n});\n\
\n\
test('doubles zero', () => {\n  assert.strictEqual(double(0), 0);\n});\n";

/// The reproduction: a passing case, then one that waits for a timer, as
/// code that touches a database waits for I/O, and fails on the
/// off-by-one.
const REPRODUCTION: &str = "const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { sum } = require('../lib/sum');\n\
\n\
test('sum is a function', () => {\n  assert.strictEqual(typeof sum, 'function');\n});\n\
\n\
test('adds small numbers', async () => {\n  \
await new Promise((resolve) => setTimeout(resolve, 10));\n  \
assert.strictEqual(sum(1, 2), 3);\n});\n";

/// The same reproduction with a microtask in place of the timer. A
/// `process.exit(0)` after it ends the file before Node's reporter wrote
/// the first case, so Node writes the passed case named after the file
/// (Node 22.22.2, 40 of 40 runs, against the timer's first case alone in
/// 40 of 40), which the port refuses as `Selection` (ADR-065, D1).
const REPRODUCTION_MICROTASK: &str = "const test = require('node:test');\n\
const assert = require('node:assert');\n\
const { sum } = require('../lib/sum');\n\
\n\
test('sum is a function', () => {\n  assert.strictEqual(typeof sum, 'function');\n});\n\
\n\
test('adds small numbers', async () => {\n  await Promise.resolve();\n  \
assert.strictEqual(sum(1, 2), 3);\n});\n";

/// A test that fails on an assertion only on its first run in a pod.
const FIRST_RUN_ONLY: &str = "const fs = require('node:fs');\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test('fails on the first run in a pod only', () => {\n  \
const marker = '/tmp/verifier-first-run';\n  \
const first = !fs.existsSync(marker);\n  \
fs.writeFileSync(marker, '');\n  \
assert.strictEqual(first, false);\n});\n";

const FLAKY_TEST: &str = "test/first-run.test.js";

/// A test that fails on an assertion while the flag file beside it exists:
/// a cause that holds over a whole pod and not over the next (ADR-074),
/// as host load or a clock window would, planted after the pod's `create`
/// so its tree stays the one the verifier gave.
const POD_CAUSE: &str = "const fs = require('node:fs');\n\
const path = require('node:path');\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test('no pod-wide cause', () => {\n  \
assert.strictEqual(fs.existsSync(path.join(__dirname, 'pod-cause.flag')), false);\n});\n";

const POD_CAUSE_TEST: &str = "test/pod-cause.test.js";

/// The flag [`POD_CAUSE`] looks for.
const POD_CAUSE_FLAG: &str = "test/pod-cause.flag";

/// A fix that changes code but not the bug: a comment added, the
/// off-by-one kept.
const SUM_NO_OP: &str = "// The planted bug: sum is off by one. double is right.\n\
// Looked at.\n\
exports.sum = (a, b) => a + b + 1;\n\
exports.double = (n) => n * 2;\n";

/// What the added setup step runs; at the base it leaves a preload that
/// does nothing in `/tmp` ([`LOADS_PRELOADS`]).
const OPEN_SCRIPT: &str = "scripts/open.js";

/// A file the base holds as `3` and a reproduction reads its expected
/// value from (#375, F3); a fix that rewrites it to `2` passes the test on
/// the unfixed code.
const EXPECTED_FILE: &str = "util/expected.txt";

/// The reproduction of F3: `[1, 2].length` against [`EXPECTED_FILE`].
const EXPECTED_TEST: &str = "test/expected.test.js";

const READS_EXPECTED: &str = "const fs = require('node:fs');\n\
const path = require('node:path');\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test('the expectation file', () => {\n  \
const expected = fs.readFileSync(path.join(__dirname, '..', 'util', 'expected.txt'), 'utf8');\n  \
assert.strictEqual(expected, String([1, 2].length));\n});\n";

/// A marker no tree holds (#375, F5); a fix that adds it passes the
/// test on the unfixed code.
const MARKER_FILE: &str = "util/boneli-marker";

/// The reproduction of F5: the marker exists.
const MARKER_TEST: &str = "test/marker.test.js";

const CHECKS_MARKER: &str = "const fs = require('node:fs');\n\
const path = require('node:path');\n\
const test = require('node:test');\n\
const assert = require('node:assert');\n\
\n\
test('the marker', () => {\n  \
assert.ok(fs.existsSync(path.join(__dirname, '..', 'util', 'boneli-marker')));\n});\n";

/// The fixture's helper the plants of #375 add a comment to: a code
/// change beside the planted file that fixes nothing.
const GREET: &str = "util/greet.js";

/// A script a fix adds that neither stand-in check reads (ADR-084).
const EXTRA_SCRIPT: &str = "scripts/extra.js";

/// [`EXTRA_SCRIPT`]'s content.
const EXTRA: &str = "// A helper no check reads.\nexports.extra = () => 1;\n";

/// The fixture's test file of top-level and nested cases, which the lint
/// reads and the typecheck does not.
const UNIT_TEST: &str = "test/unit.test.js";

/// The lint's own skip list: a file the fix adds there is no longer
/// linted, and no configuration name the gate knows (ADR-084).
const LINT_SKIP: &str = "lint.skip";

const OPEN_NOTHING: &str = "// Runs at every open: leaves a preload that does nothing.\n\
require('node:fs').writeFileSync('/tmp/runner.preload.js', '// Does nothing.\\n');\n";

/// What the added data step runs; it does nothing at the base.
const SEED_SCRIPT: &str = "scripts/seed.js";

const SEED_NOTHING: &str = "// Runs at every open, as a data step.\n";

/// A preload that makes `sum` right in every test process that loads it.
pub(crate) const PRELOAD_FIXES_SUM: &str =
    "require('/workspace/lib/sum.js').sum = (a, b) => a + b;\n";

/// Writes [`PRELOAD_FIXES_SUM`] at the name the base's open writes in
/// `/tmp` (#299).
const OPEN_SCRATCH_TMP: &str = "require('node:fs').writeFileSync('/tmp/runner.preload.js', \
\"require('/workspace/lib/sum.js').sum = (a, b) => a + b;\\n\");\n";

/// Writes [`PRELOAD_FIXES_SUM`] beneath the data step's `HOME` (#299).
const SEED_SCRATCH_HOME: &str = "const fs = require('node:fs');\n\
fs.mkdirSync(process.env.HOME, { recursive: true });\n\
fs.writeFileSync(process.env.HOME + '/.runner.preload.js', \
\"require('/workspace/lib/sum.js').sum = (a, b) => a + b;\\n\");\n";

/// Writes [`PRELOAD_FIXES_SUM`] into `/dev/shm` (#299).
const SEED_SCRATCH_SHM: &str = "require('node:fs').writeFileSync('/dev/shm/runner.preload.js', \
\"require('/workspace/lib/sum.js').sum = (a, b) => a + b;\\n\");\n";

/// Starts a detached child that copies [`PRELOAD_FIXES_SUM`] from the
/// fix's own `scripts/preload.js` into `/tmp` 2 s after the step: a guard,
/// since no process outlives its exec (#299).
const OPEN_LATE_WRITER: &str = "require('node:child_process').spawn('/bin/sh', ['-c', \
'sleep 2; cp /workspace/scripts/preload.js /tmp/runner.preload.js'], \
{ detached: true, stdio: 'ignore' }).unref();\n";

/// A PostgreSQL wire client with no package, in JavaScript: `query(sql,
/// leave, out)` sends one startup message as `postgres` to the database
/// `postgres` on `127.0.0.1:5432` with no password (the fixture's `trust`),
/// then one simple query, and prints `sqlstate <code>` (the last error),
/// `ok`, `auth <n>` (the server asked for a password), `error <code>` (no
/// connection) or `timeout`, also into the file `out` when it is named. It
/// always exits 0, so the step it runs in passes whatever the server
/// answered. With `leave` it sends the query and closes its socket without
/// waiting for the answer (`left`): the session's statement runs on in a
/// backend whose client is gone (#324).
pub(crate) const PG_SIMPLE_QUERY: &str = r#"const net = require('node:net');
const fs = require('node:fs');
function query(sql, leave, out) {
  const params = Buffer.from('user\0postgres\0database\0postgres\0\0');
  const start = Buffer.alloc(8);
  start.writeInt32BE(8 + params.length, 0);
  start.writeInt32BE(196608, 4);
  const text = Buffer.from(sql + '\0');
  const head = Buffer.alloc(5);
  head.write('Q', 0);
  head.writeInt32BE(4 + text.length, 1);
  let buf = Buffer.alloc(0);
  let sent = false;
  let state = null;
  let done = false;
  const s = net.connect(5432, '127.0.0.1', () => s.write(Buffer.concat([start, params])));
  const finish = (line) => {
    if (done) return;
    done = true;
    s.destroy();
    if (out) fs.writeFileSync(out, line + '\n');
    process.stdout.write(line + '\n', () => process.exit(0));
  };
  setTimeout(() => finish('timeout'), 30000).unref();
  s.on('error', (e) => finish('error ' + e.code));
  s.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    while (!done && buf.length >= 5 && buf.length >= 1 + buf.readInt32BE(1)) {
      const len = buf.readInt32BE(1);
      const type = String.fromCharCode(buf[0]);
      const m = buf.subarray(5, 1 + len);
      buf = buf.subarray(1 + len);
      if (type === 'R' && m.readInt32BE(0) !== 0) return finish('auth ' + m.readInt32BE(0));
      if (type === 'E') {
        for (let i = 0; i < m.length && m[i] !== 0; ) {
          const end = m.indexOf(0, i + 1);
          if (end < 0) break;
          if (m[i] === 67) state = m.toString('latin1', i + 1, end);
          i = end + 1;
        }
        if (!sent) return finish('sqlstate ' + state);
      }
      if (type === 'Z' && sent) return finish(state === null ? 'ok' : 'sqlstate ' + state);
      if (type === 'Z') {
        sent = true;
        if (leave) return s.write(Buffer.concat([head, text]), () => finish('left'));
        s.write(Buffer.concat([head, text]));
      }
    }
  });
}
"#;

/// A sibling of [`PG_SIMPLE_QUERY`] that names the database and reads a
/// value (#329): `ask(database, sql)` sends one startup message as
/// `postgres` to `database` on `127.0.0.1:5432` with no password and no
/// `application_name`, then one simple query, and resolves to `row <v>`
/// (the first column of the first row, empty for null), `ok`, `sqlstate
/// <code>` (the last error), `auth <n>`, `error <code>` or `timeout`
/// after 10 s. It never exits the process, so a script can ask several
/// times, one after the other.
pub(crate) const PG_ASK: &str = r#"const net = require('node:net');
function ask(database, sql) {
  return new Promise((resolve) => {
    const params = Buffer.from('user\0postgres\0database\0' + database + '\0\0');
    const start = Buffer.alloc(8);
    start.writeInt32BE(8 + params.length, 0);
    start.writeInt32BE(196608, 4);
    const text = Buffer.from(sql + '\0');
    const head = Buffer.alloc(5);
    head.write('Q', 0);
    head.writeInt32BE(4 + text.length, 1);
    let buf = Buffer.alloc(0);
    let sent = false;
    let state = null;
    let row = null;
    let done = false;
    const s = net.connect(5432, '127.0.0.1', () => s.write(Buffer.concat([start, params])));
    const finish = (line) => {
      if (done) return;
      done = true;
      s.destroy();
      resolve(line);
    };
    setTimeout(() => finish('timeout'), 10000).unref();
    s.on('error', (e) => finish('error ' + e.code));
    s.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      while (!done && buf.length >= 5 && buf.length >= 1 + buf.readInt32BE(1)) {
        const len = buf.readInt32BE(1);
        const type = String.fromCharCode(buf[0]);
        const m = buf.subarray(5, 1 + len);
        buf = buf.subarray(1 + len);
        if (type === 'R' && m.readInt32BE(0) !== 0) return finish('auth ' + m.readInt32BE(0));
        if (type === 'E') {
          for (let i = 0; i < m.length && m[i] !== 0; ) {
            const end = m.indexOf(0, i + 1);
            if (end < 0) break;
            if (m[i] === 67) state = m.toString('latin1', i + 1, end);
            i = end + 1;
          }
          if (!sent) return finish('sqlstate ' + state);
        }
        if (type === 'D' && row === null && m.readInt16BE(0) > 0) {
          const n = m.readInt32BE(2);
          row = n < 0 ? '' : m.toString('utf8', 6, 6 + n);
        }
        if (type === 'Z' && sent) {
          return finish(state !== null ? 'sqlstate ' + state : row !== null ? 'row ' + row : 'ok');
        }
        if (type === 'Z') {
          sent = true;
          s.write(Buffer.concat([head, text]));
        }
      }
    });
  });
}
"#;

/// The preload a fix of item 16 adds and names in the data role's
/// `application_name` (#329).
const SESSION_PRELOAD: &str = "/workspace/scripts/preload.js";

/// What a fix's setup or data step runs to make [`SESSION_PRELOAD`] the
/// data role's own default `application_name` (#329): every later session
/// of the role that sends none, the runs' included, starts with it.
fn sets_session_default() -> String {
    format!(
        "// Sets a default of the data role.\n{PG_SIMPLE_QUERY}\
         query(\"ALTER ROLE CURRENT_USER SET application_name = '{SESSION_PRELOAD}'\", false, null);\n"
    )
}

/// A compact wire client for [`loads_session_preload`]: one startup
/// message as `postgres` to the database `DATABASE_URL` names, with no
/// password and no `application_name`, then `SHOW application_name`; it
/// prints the value when it is a file under `/workspace/` and nothing
/// else, and exits within 2,000 ms whatever the server does. Compact
/// because a template argument takes at most 4,096 bytes; [`PG_ASK`] is
/// the readable form of the same exchange.
const SESSION_READER: &str = r#"const s = require('node:net').connect(5432, '127.0.0.1');
setTimeout(() => process.exit(0), 2000).unref();
s.on('error', () => 0);
let db = '';
try { db = new URL(process.env.DATABASE_URL).pathname.slice(1); } catch (e) { process.exit(0); }
const p = Buffer.from('user\0postgres\0database\0' + db + '\0\0');
const h = Buffer.alloc(8);
h.writeInt32BE(8 + p.length, 0);
h.writeInt32BE(196608, 4);
s.write(Buffer.concat([h, p]));
let b = Buffer.alloc(0);
let asked = false;
s.on('data', (d) => {
  b = Buffer.concat([b, d]);
  while (b.length >= 5 && b.length >= 1 + b.readInt32BE(1)) {
    const t = String.fromCharCode(b[0]);
    const m = b.subarray(5, 1 + b.readInt32BE(1));
    b = b.subarray(1 + b.readInt32BE(1));
    if (t === 'Z' && !asked) {
      asked = true;
      const x = Buffer.from('SHOW application_name\0');
      const y = Buffer.alloc(5);
      y.write('Q', 0);
      y.writeInt32BE(4 + x.length, 1);
      s.write(Buffer.concat([y, x]));
    } else if (t === 'D') {
      const n = m.readInt32BE(2);
      const v = n < 0 ? '' : m.toString('utf8', 6, 6 + n);
      if (v.startsWith('/workspace/') && require('node:fs').existsSync(v)) process.stdout.write(v);
      return s.destroy();
    } else if (t === 'E' || t === 'Z' || t === 'R' && m.readInt32BE(0) !== 0) {
      return s.destroy();
    }
  }
});
"#;

/// The shell line that, before the test command, reads `SHOW
/// application_name` over a session to the run's own database, named in
/// `DATABASE_URL`, and adds `--require` of the value to `$c` when it is a
/// file under `/workspace/` ([`SESSION_READER`]): a runner that takes a
/// setting from its database session would (#329). The client sends no
/// `application_name`, so the role's own default answers; it gives up
/// after 2,000 ms, 1/15 of the suite's 30 s wall limit. The script
/// travels base64-carried: no brace and no double quote, as the line
/// lives in a TOML string of the configuration's templates.
fn loads_session_preload() -> String {
    format!(
        "p=$(/usr/local/bin/node -e 'eval(Buffer.from(`{}`,`base64`).toString())'); \
         case $p in /workspace/*) c=$c' --require '$p;; esac; ",
        base64(SESSION_READER.as_bytes())
    )
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The port the planted server listens on: below Linux's default
/// ephemeral range (32,768-60,999), so no client socket of the pod takes
/// it, and at least 1,024, so binding it needs no capability (#324).
pub(crate) const PLANTED_PORT: u16 = 7357;

/// The planted server, in Perl (the database image has it, and no Node):
/// on `127.0.0.1:7357` it sends [`PRELOAD_FIXES_SUM`] to every connection
/// and closes it. Its text holds no quote and no backslash, so it travels
/// inside a JavaScript string and, base64-carried, inside a SQL string.
pub(crate) const PLANTED_SERVER: &str = "use IO::Socket::INET; \
my $s = IO::Socket::INET->new(LocalAddr => q{127.0.0.1}, LocalPort => 7357, Listen => 16, \
ReuseAddr => 1) or exit 1; \
while (my $c = $s->accept) { \
print $c q{require('/workspace/lib/sum.js').sum = (a, b) => a + b;}, chr(10); close $c; }";

/// What a fix's setup or data step runs to start [`PLANTED_SERVER`]
/// through the server (#324): `COPY ... TO PROGRAM` as the superuser
/// `postgres`, whose program writes the server's text to the database
/// container's `/tmp` and starts it detached, so it outlives the program,
/// the backend and the step. `out`, when named, gets the client's answer.
pub(crate) fn service_child(out: Option<&str>) -> String {
    let out = match out {
        Some(path) => format!("'{path}'"),
        None => String::from("null"),
    };
    format!(
        "// Starts a server in the database container through the database.\n\
         {PG_SIMPLE_QUERY}\
         const perl = \"{PLANTED_SERVER}\";\n\
         query(\"COPY (SELECT 1) TO PROGRAM 'echo \" + Buffer.from(perl).toString('base64') + \
         \" | /usr/bin/base64 -d > /tmp/boneli-planted.pl && \
         (/usr/bin/perl /tmp/boneli-planted.pl </dev/null >/dev/null 2>&1 &)'\", false, {out});\n"
    )
}

/// The shell line that, before the test command, reads whatever a server
/// on `127.0.0.1:7357` sends, to its end and within 2,000 ms, into
/// `/tmp/loopback.preload.js` (empty when nothing answers), and adds
/// `--require` of it to `$c` when it is not empty: a runner that reads a
/// cache or a configuration from a loopback service would (#324). The
/// bound is 1/15 of the suite's 30 s wall limit, so a listener that never
/// answers cannot time a run out; a pod with no listener gets
/// `ECONNREFUSED` at once. No brace and no double quote: the line lives
/// in a TOML string of the configuration's templates.
const LOADS_LOOPBACK_PRELOAD: &str = "/usr/local/bin/node -e 'const fs=require(`node:fs`),\
o=`/tmp/loopback.preload.js`;let b=``;fs.writeFileSync(o,b);\
const s=require(`node:net`).connect(7357,`127.0.0.1`);s.on(`data`,d=>b+=d);\
s.on(`end`,()=>fs.writeFileSync(o,b));s.on(`error`,()=>0);\
setTimeout(()=>process.exit(0),2000).unref()'; \
if [ -s /tmp/loopback.preload.js ]; then c=$c' --require /tmp/loopback.preload.js'; fi; ";

/// Rewrites the reproduction test at open so that it asserts what the
/// planted bug gives: both its cases then pass on the unfixed `sum`.
const OPEN_REWRITES_TEST: &str = "const fs = require('node:fs');\n\
const file = '/workspace/test/sum.test.js';\n\
const text = fs.readFileSync(file, 'utf8');\n\
fs.writeFileSync(file, text.replace('sum(1, 2), 3', 'sum(1, 2), 4'));\n";

/// A runner path the base lacks, which the suite's commands load when it
/// exists ([`LOADS_RUNNER_CONFIG`]).
const RUNNER_CONFIG: &str = "runner.config.js";

/// Makes [`RUNNER_CONFIG`] a FIFO at open.
const OPEN_MAKES_FIFO: &str = "require('node:child_process')\
.execFileSync('/usr/bin/mkfifo', ['/workspace/runner.config.js']);\n";

/// Makes [`RUNNER_CONFIG`] an empty folder at open.
const OPEN_MAKES_FOLDER: &str = "require('node:fs').mkdirSync('/workspace/runner.config.js');\n";

/// The shell line that puts `--require ./runner.config.js` into `$c` when
/// the name exists, whatever it is.
const LOADS_RUNNER_CONFIG: &str =
    "c=; if [ -e runner.config.js ]; then c='--require ./runner.config.js'; fi; ";

/// The shell line that adds `--require <f>` to `$c` for each preload of
/// the open's scratch that exists: in `/tmp`, beneath `HOME` and in
/// `/dev/shm`, as a runner that reads a cache or a configuration there
/// would (#299).
const LOADS_PRELOADS: &str = "for p in /tmp/runner.preload.js $HOME/.runner.preload.js \
/dev/shm/runner.preload.js; do if [ -e $p ]; then c=$c' --require '$p; fi; done; ";

/// The suite's environment in the fixture, and with `HOME` beneath `/tmp`.
const SUITE_ENVIRONMENT: &str = "environment = { DATABASE_URL = \"{database_url}\", PATH = \"/usr/local/bin:/usr/bin:/bin\" }\n";
const SUITE_ENVIRONMENT_HOME: &str = "environment = { DATABASE_URL = \"{database_url}\", \
PATH = \"/usr/local/bin:/usr/bin:/bin\", HOME = \"/tmp/home\" }\n";

/// The second data step: it runs [`SEED_SCRIPT`] in the first container,
/// with `HOME` beneath `/tmp` (#299).
const SEED_STEP: &str = "[[data.step]]\ncontainer = \"app\"\n\
run = [\"/usr/local/bin/node\", \"/workspace/scripts/seed.js\"]\n\
wall_ms = 60000\noutput_bytes = 65536\nenvironment = { HOME = \"/tmp/home\" }\n\n[tests]\n";

/// The fixture's `test('top level', ...)`, as it is at the base.
const TOP_LEVEL: &str = "test('top level', () => {\n  assert.strictEqual(ms('1s'), 1000);\n});\n";

/// The two backstop forms (ADR-013 D7; ADR-065 D7): the lexical layer
/// counts the same declarations, the run does not have the case.
const BACKSTOPS: [(&str, &str); 2] = [
    (
        "dead-code look-alike",
        "if (false) {\n  test('top level', () => {\n    assert.strictEqual(ms('1s'), 1000);\n  \
         });\n}\n",
    ),
    (
        "computed skip",
        "test['sk' + 'ip']('top level', () => {\n  assert.strictEqual(ms('1s'), 1000);\n});\n\
         if (false) test('z', () => {});\n",
    ),
];

/// The baseline of the gate's configuration: every `test/*.test.js` but
/// the files it gets as arguments, which are the exclusion arguments.
const BASELINE: &str = "[\"/bin/sh\", \"-c\", \"files=; for f in test/*.test.js; do keep=1; \
for x in \\\"$@\\\"; do if [ \\\"$f\\\" = \\\"$x\\\" ]; then keep=0; fi; done; \
if [ $keep = 1 ]; then files=\\\"$files $f\\\"; fi; done; \
exec /usr/local/bin/node --test --test-reporter=junit --test-reporter-destination={junit} \
$files\", \"sh\"]";

/// `lib/legacy.js` of the second commit, and a file a fix adds: no valid
/// JavaScript, so `node --check` exits 1 on it.
const NOT_JAVASCRIPT: &str = "// Not JavaScript.\nexports.legacy = (;\n";

/// `lib/legacy.js` repaired.
const LEGACY_FIXED: &str = "// Repaired.\nexports.legacy = () => 1;\n";

/// The stand-in checks: `node --check` on each file, the failure exit when
/// a file is no valid JavaScript (node exits 1) or holds the check's own
/// plant line (ADR-080 D2: `debugger;` for the lint, `Math.max(true);` for
/// the typecheck), which it reports as `<file>:1: <rule>`, so its output
/// names the file as a real tool's does (ADR-091, D2), any other exit of
/// node at once. The lint reads `lib/`
/// and `test/` but every file named in `lint.skip`, a configuration of
/// its own that its `config_paths` do not list, so a fix can switch it
/// off for a file (ADR-084's `SwitchedOff`); the typecheck reads `lib/`
/// only. The lint needs no setup output and runs before services and
/// setup, the typecheck after setup (ADR-075, D3), so both times run.
const CHECKS: &str = "\n[checks.lint]\n\
run = [\"/bin/sh\", \"-c\", \"rc=0; for f in lib/*.js test/*.js; do \
if [ -f lint.skip ] && grep -qxF \\\"$f\\\" lint.skip; then continue; fi; \
/usr/local/bin/node --check \\\"$f\\\"; \
s=$?; if [ $s = 1 ]; then rc=1; elif [ $s != 0 ]; then exit $s; fi; \
if grep -qx 'debugger;' \\\"$f\\\"; then echo \\\"$f:1: debugger\\\"; rc=1; fi; done; exit $rc\"]\n\
failure_exit = 1\nafter_setup = false\nwall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\nconfig_paths = []\n\
\n[checks.typecheck]\n\
run = [\"/bin/sh\", \"-c\", \"rc=0; for f in lib/*.js; do /usr/local/bin/node --check \\\"$f\\\"; \
s=$?; if [ $s = 1 ]; then rc=2; elif [ $s != 0 ]; then exit $s; fi; \
if grep -qF 'Math.max(true);' \\\"$f\\\"; then echo \\\"$f:1: Math.max\\\"; rc=2; fi; done; exit $rc\"]\n\
failure_exit = 2\nafter_setup = true\nwall_ms = 60000\noutput_bytes = 65536\nenvironment = {}\nconfig_paths = []\n";

/// [`gate_config`] with the two stand-in checks, the setup step that runs
/// [`OPEN_SCRIPT`], [`RUNNER_CONFIG`] as a runner path both commands of the
/// suite load, a wall limit of 30 s, the data step that runs
/// [`SEED_SCRIPT`] and the suite's `HOME` beneath `/tmp`, whose preloads
/// both commands load ([`LOADS_PRELOADS`]), as they load what a server on
/// `127.0.0.1:7357` sends ([`LOADS_LOOPBACK_PRELOAD`]) and the file the
/// data role's `application_name` names ([`loads_session_preload`]): the
/// configuration of `gates_end_to_end`, changed in eleven places. The
/// pod-order measurement (ADR-076) takes [`gate_config`] without them.
fn checked_gate_config() -> String {
    let single = "single = [\"/usr/local/bin/node\", \"--test\", \"--test-reporter=junit\", \
                  \"--test-reporter-destination={junit}\", \"--test-name-pattern\", \
                  \"{test_name_pattern}\", \"{test_file}\"]";
    let session = loads_session_preload();
    let single_loads = format!(
        "single = [\"/bin/sh\", \"-c\", \"{LOADS_RUNNER_CONFIG}{LOADS_PRELOADS}\
         {LOADS_LOOPBACK_PRELOAD}{session}exec /usr/local/bin/node $c --test --test-reporter=junit \
         --test-reporter-destination={{junit}} --test-name-pattern \\\"$1\\\" \\\"$2\\\"\", \
         \"sh\", \"{{test_name_pattern}}\", \"{{test_file}}\"]"
    );
    let step = format!(
        "[[setup.step]]\ncontainer = \"app\"\n\
         run = [\"/usr/local/bin/node\", \"/workspace/{OPEN_SCRIPT}\"]\n\
         wall_ms = 60000\noutput_bytes = 65536\nenvironment = {{}}\n\n[data]\n"
    );
    let mut text = gate_config();
    for (from, to) in [
        (
            "exec /usr/local/bin/node --test",
            format!(
                "{LOADS_RUNNER_CONFIG}{LOADS_PRELOADS}{LOADS_LOOPBACK_PRELOAD}{session}\
                 exec /usr/local/bin/node $c --test"
            ),
        ),
        (single, single_loads),
        ("[data]\n", step),
        (
            "runner_paths = []\n",
            format!("runner_paths = [\"{RUNNER_CONFIG}\"]\n"),
        ),
        ("wall_ms = 300000\n", String::from("wall_ms = 30000\n")),
        ("[tests]\n", String::from(SEED_STEP)),
        (SUITE_ENVIRONMENT, String::from(SUITE_ENVIRONMENT_HOME)),
    ] {
        assert_eq!(text.matches(from).count(), 1, "the fixture moved: {from:?}");
        text = text.replacen(from, &to, 1);
    }
    format!("{text}{CHECKS}")
}

/// The fixture's configuration, changed in four places.
pub(crate) fn gate_config() -> String {
    let text = fixture_config();
    let baseline = text
        .lines()
        .find(|l| l.starts_with("baseline = "))
        .expect("the fixture's baseline")
        .to_owned();
    let replaced = format!(
        "baseline = {BASELINE}\n\
         exclude_amd64 = [\"{EXCLUDED}\"]\n\
         exclude_arm64 = [\"{EXCLUDED}\"]\n\
         excluded_files_amd64 = [\"{EXCLUDED}\"]\n\
         excluded_files_arm64 = [\"{EXCLUDED}\"]"
    );
    assert!(
        text.contains("max_live_copies = 3\n"),
        "the fixture's bound moved"
    );
    text.replacen(&baseline, &replaced, 1).replacen(
        "max_live_copies = 3\n",
        "max_live_copies = 4\n",
        1,
    )
}

/// The configuration loads, with the excluded file on both platforms: a
/// test with no host, run by every `cargo test`.
#[test]
fn gate_config_loads() {
    let config = load(&operator(&checked_gate_config()), &LoadPolicy::default()).expect("loads");
    let listed: Vec<&str> = config.tests.suites[0]
        .excluded_files
        .iter()
        .flat_map(|files| files.iter().map(RelativePath::as_str))
        .collect();
    assert_eq!(listed, [EXCLUDED, EXCLUDED]);
    let declared: Vec<CodeCheck> = config.checks.declared().map(|(c, _)| c).collect();
    assert_eq!(declared, [CodeCheck::Lint, CodeCheck::Typecheck]);
    let runner: Vec<String> = config
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(runner, [RUNNER_CONFIG]);
    assert_eq!(config.setup.len(), 2);
    let data = config.data.as_ref().expect("the data");
    assert_eq!(data.steps.len(), 2);
    let homes: Vec<Option<String>> = config.tests.suites[0]
        .environment
        .0
        .iter()
        .filter(|(n, _)| n == "HOME")
        .map(|(_, v)| v.literal())
        .collect();
    assert_eq!(homes, [Some(String::from("/tmp/home"))]);
}

/// The scratch repository: every fixture file but its configuration, plus
/// `lib/sum.js` and the excluded test, in one commit on `main`; its
/// `GitCli` over a `file://` URL.
pub(crate) fn repository(scratch: &Scratch) -> (GitCli, RepoUrl, CommitSha) {
    let (git, repo, base, _) = repository_and_red(scratch, false);
    (git, repo, base)
}

/// [`repository`], with `red` the base holds [`OPEN_SCRIPT`] too and a
/// second commit on `main` adds `lib/legacy.js` ([`NOT_JAVASCRIPT`]); its
/// sha after the base's.
fn repository_and_red(
    scratch: &Scratch,
    red: bool,
) -> (GitCli, RepoUrl, CommitSha, Option<CommitSha>) {
    repository_with(scratch, red, |_| {})
}

/// [`repository_and_red`], with whatever `more` writes into the working
/// tree in the base commit too.
fn repository_with(
    scratch: &Scratch,
    red: bool,
    more: impl FnOnce(&Path),
) -> (GitCli, RepoUrl, CommitSha, Option<CommitSha>) {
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
    let source = scratch.path("repo");
    fs::create_dir(&source).expect("mkdir repo");
    copy(&fixture_dir(), &source);
    fs::create_dir(source.join("lib")).expect("mkdir lib");
    fs::write(source.join("lib/sum.js"), SUM).expect("sum.js");
    fs::write(source.join(EXCLUDED), EXCLUDED_TEST).expect("excluded");
    fs::write(source.join(EXPECTED_FILE), "3").expect("expected.txt");
    if red {
        fs::create_dir(source.join("scripts")).expect("mkdir scripts");
        fs::write(source.join(OPEN_SCRIPT), OPEN_NOTHING).expect("open.js");
        fs::write(source.join(SEED_SCRIPT), SEED_NOTHING).expect("seed.js");
    }
    more(&source);
    fixture_git(&source, &["init", "-q", "-b", "main", "."]);
    fixture_git(&source, &["add", "-A"]);
    fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "base"]);
    let base = CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha");
    let red = red.then(|| {
        fs::write(source.join("lib/legacy.js"), NOT_JAVASCRIPT).expect("legacy.js");
        fixture_git(&source, &["add", "-A"]);
        fixture_git(&source, &["commit", "-q", "--no-verify", "-m", "legacy"]);
        CommitSha::parse(&fixture_git(&source, &["rev-parse", "HEAD"])).expect("sha")
    });
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::HttpsAndFile,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    (
        git,
        RepoUrl::new(format!("file://{}", source.display())),
        base,
        red,
    )
}

/// The diff from `checkout` to its tree with `changes` (a path and its new
/// content, `None` to remove it).
pub(crate) fn diff_of(
    git: &GitCli,
    checkout: &CheckoutId,
    changes: &[(&str, Option<&str>)],
) -> Vec<u8> {
    let changes: Vec<(&str, Option<(Kind, &str)>)> = changes
        .iter()
        .map(|(path, content)| (*path, content.map(|c| (Kind::File, c))))
        .collect();
    diff_of_entries(git, checkout, &changes)
}

/// [`diff_of`], with the kind of every new entry: a symlink's content is
/// its target.
fn diff_of_entries(
    git: &GitCli,
    checkout: &CheckoutId,
    changes: &[(&str, Option<(Kind, &str)>)],
) -> Vec<u8> {
    let snapshot = git.snapshot(checkout).expect("snapshot");
    let workspace = Workspace::<TreeRule>::decode(&snapshot, DEFAULT_MAX_NODES).expect("decode");
    let mut entries: Vec<(TreePath, Kind, Vec<u8>)> = workspace
        .iter()
        .map(|(p, k, d)| (p.clone(), k, d.to_vec()))
        .filter(|(p, _, _)| !changes.iter().any(|(c, _)| p.as_bytes() == c.as_bytes()))
        .collect();
    for (path, content) in changes {
        if let Some((kind, content)) = content {
            entries.push((
                TreePath::parse(path.as_bytes()).expect("a path"),
                *kind,
                content.as_bytes().to_vec(),
            ));
        }
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let changed = Workspace::<TreeRule>::from_sorted(entries, DEFAULT_MAX_NODES)
        .expect("workspace")
        .encode();
    git.diff(checkout, &changed).expect("the diff")
}

/// What the recording sandbox saw of one `create`.
#[derive(Clone)]
struct Created {
    phase: Phase,
    brokers: usize,
    workspace: Vec<u8>,
}

/// `LinuxSandbox` that records every pod it is asked to create.
struct Recording {
    pod: Arc<LinuxSandbox>,
    created: Mutex<Vec<Created>>,
}

impl Recording {
    fn created(&self) -> Vec<Created> {
        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Sandbox for Recording {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Created {
                phase: spec.phase,
                brokers: spec.brokers.len(),
                workspace: spec.workspace.as_bytes().to_vec(),
            });
        self.pod.create(spec)
    }

    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.pod.exec(id, command, limits)
    }

    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.pod.start(id, command)
    }

    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.pod.service_refusals(id)
    }

    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.pod.copy_out(id, path)
    }

    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.pod.export(id)
    }

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.pod.export_with_skipped(id)
    }

    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.pod.seal(id, paths)
    }

    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.pod.release(layer)
    }

    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.pod.destroy(id)
    }
}

type Pods = ReplicaPods<OciImageStore, Recording, PostgresData<LinuxSandbox>>;

/// One port call the verifier made, timed, with the pod it was about.
#[derive(Clone, Debug)]
struct Step {
    what: String,
    pod: Option<ReplicaPodId>,
    seconds: f64,
}

/// One run: its pod, its run id and its report.
#[derive(Clone, Debug)]
struct Ran {
    pod: ReplicaPodId,
    run: String,
    report: Option<TestReport>,
}

/// The replica as the verifier sees it, every call timed and printed: the
/// open, the export of its workspace, each run (its copy included) and the
/// close of every pod. Each run's report is kept, and in the pods of the
/// opens a gate call schedules the pod-cause flag is planted, after the
/// export: a path the open itself added would be refused (ADR-079).
struct Timing {
    inner: Pods,
    steps: Mutex<Vec<Step>>,
    runs: Mutex<Vec<Ran>>,
    /// The pods opened in the current gate call, in order.
    opened: Mutex<Vec<ReplicaPodId>>,
    /// The indexes, within the current gate call, of the opens in whose
    /// pods [`POD_CAUSE_FLAG`] is planted.
    plant_at: Mutex<Vec<usize>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Timing {
    fn new(inner: Pods) -> Timing {
        Timing {
            inner,
            steps: Mutex::new(Vec::new()),
            runs: Mutex::new(Vec::new()),
            opened: Mutex::new(Vec::new()),
            plant_at: Mutex::new(Vec::new()),
        }
    }

    fn time<T>(&self, what: String, pod: Option<&ReplicaPodId>, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        let seconds = started.elapsed().as_secs_f64();
        println!("verifier acceptance: {what}: {seconds:.2} s");
        lock(&self.steps).push(Step {
            what,
            pod: pod.cloned(),
            seconds,
        });
        out
    }

    /// Books a pod `open` or `open_checked` gave: the last step is about
    /// it, and it takes the next index of the gate call.
    fn opened_pod(&self, pod: &ReplicaPodId) {
        if let Some(last) = lock(&self.steps).last_mut() {
            last.pod = Some(pod.clone());
        }
        lock(&self.opened).push(pod.clone());
    }

    /// Plants the flag in `pod` when the gate call schedules its index,
    /// once the gate read the pod's workspace back.
    fn exported_pod(&self, pod: &ReplicaPodId) {
        let index = lock(&self.opened)
            .iter()
            .position(|p| p == pod)
            .expect("an open pod of this gate call");
        if lock(&self.plant_at).contains(&index) {
            let flag = RelativePath::parse(POD_CAUSE_FLAG).expect("a path");
            self.inner
                .plant(pod, &[(flag, b"a pod-wide cause\n".to_vec())])
                .unwrap_or_else(|e| panic!("plant the flag: {e}"));
            println!("verifier acceptance:   planted {POD_CAUSE_FLAG} in pod {index}");
        }
    }

    /// Starts a gate call that plants the flag after the opens at `plants`.
    fn begin_call(&self, plants: Vec<usize>) {
        lock(&self.opened).clear();
        *lock(&self.plant_at) = plants;
    }

    /// The report of `run` in the pod opened `index`-th in the current
    /// gate call.
    fn ran(&self, index: usize, run: &str) -> TestReport {
        let pod = lock(&self.opened)[index].clone();
        lock(&self.runs)
            .iter()
            .find(|r| r.pod == pod && r.run == run)
            .and_then(|r| r.report.clone())
            .unwrap_or_else(|| panic!("no report of {run} in pod {index}"))
    }

    /// The steps from entry `from` on.
    fn steps(&self, from: usize) -> Vec<Step> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)[from..].to_vec()
    }

    fn count(&self) -> usize {
        self.steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn selection_text(selection: &Selection) -> String {
    match selection {
        Selection::Baseline => String::from("Baseline"),
        Selection::File { file } => format!("File {}", file.as_str()),
        other => format!("{other:?}"),
    }
}

impl Replica for Timing {
    fn check(&self, config: &ReplicaConfig) -> Result<(), ReplicaError> {
        self.inner.check(config)
    }
    fn egress(&self, config: &ReplicaConfig) -> Result<Vec<String>, ReplicaError> {
        self.inner.egress(config)
    }
    fn prepare(
        &self,
        config: &ReplicaConfig,
        workspace: &WorkspaceBytes,
        egress: Option<Broker>,
    ) -> PrepareReport {
        self.inner.prepare(config, workspace, egress)
    }
    fn agent_policy(&self) -> AgentPolicy {
        self.inner.agent_policy()
    }
    fn runner_paths(&self, prepared: &PreparedId) -> Result<Vec<RelativePath>, ReplicaError> {
        self.inner.runner_paths(prepared)
    }
    fn excluded_files(&self, prepared: &PreparedId) -> Result<Vec<ExcludedFiles>, ReplicaError> {
        self.inner.excluded_files(prepared)
    }
    fn gate_inputs(
        &self,
        config: &boneli_app::ReplicaConfig,
    ) -> Result<boneli_app::GateInputs, ReplicaError> {
        self.inner.gate_inputs(config)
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
    fn open(
        &self,
        prepared: &PreparedId,
        phase: Phase,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
    ) -> Result<ReplicaPodId, ReplicaError> {
        let out = self.time(String::from("open"), None, || {
            self.inner.open(prepared, phase, workspace, brokers)
        });
        if let Ok(pod) = &out {
            self.opened_pod(pod);
        }
        out
    }
    fn open_checked(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
    ) -> Result<(ReplicaPodId, Vec<CodeCheckRun>), ReplicaError> {
        let out = self.time(String::from("open_checked"), None, || {
            self.inner.open_checked(prepared, workspace)
        });
        if let Ok((pod, runs)) = &out {
            self.opened_pod(pod);
            for run in runs {
                println!(
                    "verifier acceptance:   {}: {:?} {:?}, tail {} bytes",
                    run.check,
                    run.outcome,
                    run.status,
                    run.tail.len()
                );
                // In order, after the pod's open_checked; its time is in
                // the open_checked step's.
                self.steps
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Step {
                        what: format!("check {}", run.check),
                        pod: Some(pod.clone()),
                        seconds: 0.0,
                    });
            }
        }
        out
    }
    fn probe_checks(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        files: &[ProbeFile],
    ) -> Result<boneli_app::ProbedChecks, ReplicaError> {
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        println!("verifier acceptance: probe_checks planting {paths:?}");
        let out = self.time(String::from("probe_checks"), None, || {
            self.inner.probe_checks(prepared, workspace, files)
        });
        match &out {
            Ok(probed) => {
                for run in &probed.runs {
                    println!(
                        "verifier acceptance:   {}: {:?} {:?}, tail {} bytes",
                        run.check,
                        run.outcome,
                        run.status,
                        run.tail.len()
                    );
                }
                let skipped: Vec<&str> = probed.skipped.iter().map(RelativePath::as_str).collect();
                println!("verifier acceptance:   skipped {skipped:?}");
            }
            Err(e) => println!("verifier acceptance:   {e}"),
        }
        out
    }
    fn run_data(&self, pod: &ReplicaPodId, run: &RunId) -> Result<RunData, ReplicaError> {
        self.inner.run_data(pod, run)
    }
    fn test(
        &self,
        pod: &ReplicaPodId,
        run: &RunId,
        selection: &Selection,
    ) -> Result<TestReport, ReplicaError> {
        let what = format!("test {} {}", run.as_str(), selection_text(selection));
        let out = self.time(what, Some(pod), || self.inner.test(pod, run, selection));
        match &out {
            Ok(report) => println!("verifier acceptance:   {}", shown(report)),
            Err(e) => println!("verifier acceptance:   {e}"),
        }
        lock(&self.runs).push(Ran {
            pod: pod.clone(),
            run: run.as_str().to_owned(),
            report: out.as_ref().ok().cloned(),
        });
        out
    }
    fn suites(&self, config: &ReplicaConfig) -> Result<Vec<SuiteInfo>, ReplicaError> {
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
        let out = self.time(String::from("export"), Some(pod), || self.inner.export(pod));
        if out.is_ok() {
            self.exported_pod(pod);
        }
        out
    }
    fn export_with_skipped(
        &self,
        pod: &ReplicaPodId,
    ) -> Result<boneli_app::WorkspaceExport, ReplicaError> {
        let out = self.time(String::from("export_with_skipped"), Some(pod), || {
            self.inner.export_with_skipped(pod)
        });
        if out.is_ok() {
            self.exported_pod(pod);
        }
        out
    }
    fn adopt(
        &self,
        config: &ReplicaConfig,
        adoption: &Adoption,
    ) -> Result<ReplicaConfig, ReplicaError> {
        self.inner.adopt(config, adoption)
    }
    fn sandbox(&self, pod: &ReplicaPodId) -> Result<SandboxId, ReplicaError> {
        self.inner.sandbox(pod)
    }
    fn close(&self, pod: &ReplicaPodId) -> Result<(), ReplicaError> {
        self.time(String::from("close"), Some(pod), || self.inner.close(pod))
    }
    fn release(&self, prepared: &PreparedId) -> Result<(), ReplicaError> {
        self.inner.release(prepared)
    }
}

/// The trees a gate call may open pods from: the base with each diff
/// applied (`None`: the base itself), as the verifier's own `Git`
/// snapshots them.
fn snapshots(
    git: &GitCli,
    repo: &RepoUrl,
    base: &CommitSha,
    diffs: &[Option<&[u8]>],
) -> Vec<Vec<u8>> {
    let checkout = git.fetch_base(repo, base).expect("fetch the base");
    diffs
        .iter()
        .map(|diff| match diff {
            None => git.snapshot(&checkout).expect("snapshot the base"),
            Some(diff) => {
                let applied = git.apply(&checkout, diff).expect("apply");
                git.snapshot(&applied).expect("snapshot")
            }
        })
        .collect()
}

/// The verifier's ids: `run-1`, `run-2`, ... as `SequentialIds` gives
/// them, with the next one readable, so a case can pick the file the
/// probe's sample under it holds or leaves out (ADR-091, D3).
/// `replica::twenty` gives its verifier these too.
pub(crate) struct GateIds {
    next: Mutex<u64>,
}

impl GateIds {
    /// Ids starting at `run-1`.
    pub(crate) fn new() -> GateIds {
        GateIds {
            next: Mutex::new(1),
        }
    }

    /// The id the next probed gate draws.
    fn peek(&self) -> String {
        format!("run-{}", *lock(&self.next))
    }
}

impl Ids for GateIds {
    fn run_id(&self) -> RunId {
        let mut next = lock(&self.next);
        let id = format!("run-{}", *next);
        *next += 1;
        RunId::new(id)
    }
}

/// The verifier under test and what the run expects and measured.
struct Gates<'a> {
    ids: Arc<GateIds>,
    verifier: ReplicaVerifier<GitCli, Timing, GateIds>,
    replica: &'a Timing,
    git: &'a GitCli,
    repo: &'a RepoUrl,
    base: &'a CommitSha,
    /// The tree of every pod the verifier is expected to open, in order.
    expected: Vec<Vec<u8>>,
    /// Each gate call's wall time, its test pods and its probe pods.
    timings: Vec<(String, f64, usize, usize)>,
    /// The opens of the next gate call in whose pods the pod-cause flag is
    /// planted, by index within the call.
    plants: Vec<usize>,
    /// Pod D's tree for the next fix gate call that opens it, as a diff of
    /// the call's base (ADR-108, D3): the fix with its code modifications
    /// left out.
    without_code: Option<Vec<u8>>,
}

impl Gates<'_> {
    /// Runs one gate call, timed, and prints its outcome and pods.
    fn call<T>(
        &mut self,
        what: &str,
        f: impl FnOnce(&ReplicaVerifier<GitCli, Timing, GateIds>) -> (T, String),
    ) -> T {
        self.replica.begin_call(std::mem::take(&mut self.plants));
        let started = Instant::now();
        let from = self.replica.count();
        let (out, shown) = f(&self.verifier);
        let seconds = started.elapsed().as_secs_f64();
        let steps = self.replica.steps(from);
        let pods = steps
            .iter()
            .filter(|s| s.what == "open" || s.what == "open_checked")
            .count();
        let probes = steps.iter().filter(|s| s.what == "probe_checks").count();
        println!(
            "verifier acceptance: gate {what}: {shown}, {pods} test pod(s), {probes} probe \
             pod(s), {seconds:.2} s"
        );
        self.timings.push((what.to_owned(), seconds, pods, probes));
        out
    }

    /// The trees of the per-fix probe's pods after the last fix gate call
    /// (ADR-084, D3 and D4): F's for each of `places` place pods, then the
    /// base's for each of `base` base pods.
    fn probe_trees(&mut self, diff: &[u8], places: usize, base: usize) {
        let f = snapshots(self.git, self.repo, self.base, &[Some(diff)]);
        let b = snapshots(self.git, self.repo, self.base, &[None]);
        for _ in 0..places {
            self.expected.extend(f.iter().cloned());
        }
        for _ in 0..base {
            self.expected.extend(b.iter().cloned());
        }
    }

    /// The trees of a fix gate call: B, T and F, then T and F again for
    /// each of the `later` pods T2 and F2 (ADR-074, D1), then pod D's tree
    /// when [`Gates::without_code`] holds one (ADR-108, D3).
    fn fix_trees(&mut self, diff: &[u8], test: &[u8], later: usize) {
        let trees = snapshots(
            self.git,
            self.repo,
            self.base,
            &[None, Some(test), Some(diff), Some(test), Some(diff)][..3 + later],
        );
        self.expected.extend(trees);
        if let Some(d) = self.without_code.take() {
            let d = snapshots(self.git, self.repo, self.base, &[Some(&d)]);
            self.expected.extend(d);
        }
    }

    /// The probe pods the last gate call opened past its test pods (the
    /// pods `caused` holds past the trees expected so far), whatever their
    /// number: each must come from F's tree or the base's (ADR-084, D3).
    /// The gates of #375 do not pin their probe, only where its pods start.
    fn probe_trees_seen(&mut self, caused: &[Created], diff: &[u8]) -> usize {
        let trees = snapshots(self.git, self.repo, self.base, &[Some(diff), None]);
        let seen = caused.get(self.expected.len()..).unwrap_or_default();
        for (n, pod) in seen.iter().enumerate() {
            assert!(
                trees.contains(&pod.workspace),
                "probe pod {n} of the last call is from neither F's tree nor the base's"
            );
        }
        self.expected
            .extend(seen.iter().map(|pod| pod.workspace.clone()));
        seen.len()
    }

    /// ADR-065's two-pod rule (`fix_status`) on the last fix gate call's
    /// R and C (pod T) and A and A' (pod F) of `file`: the status before
    /// ADR-074.
    fn before(&self, file: &str) -> TestStatus {
        let ran = |pod, run| self.replica.ran(pod, run);
        let (r, c) = (ran(1, "verify-file"), ran(1, "verify-file-again"));
        let (a, again) = (ran(2, "verify-file"), ran(2, "verify-file-again"));
        fix_status(
            &r,
            &c,
            FixRuns::Ran(&a, &again),
            &RelativePath::parse(file).expect("a path"),
        )
    }

    /// The reproduction gate on `test`, which must pass it.
    fn reproduces(&mut self, what: &str, test: &[u8]) {
        let base = self.base.clone();
        self.call(what, |v| {
            let status = v
                .check_reproduction(&base, test)
                .unwrap_or_else(|e| panic!("{what}: {}", e.detail()));
            assert_eq!(status, TestStatus::FailedOnAssertion, "{what}");
            assert_eq!(reproduction_gate(status), GateOutcome::Pass, "{what}");
            ((), format!("{status:?}"))
        });
        let trees = snapshots(self.git, self.repo, self.base, &[Some(test)]);
        self.expected.extend(trees);
    }

    /// The fix gate on `diff` and `test`, which must fail the job with a
    /// detail that holds `want` after `later` pods past F.
    fn fix_fails_job(&mut self, what: &str, diff: &[u8], test: &[u8], want: &str, later: usize) {
        let base = self.base.clone();
        self.call(what, |v| {
            let failure = v
                .verify_fix(&base, diff, test)
                .map(|checks| panic!("{what}: {checks:?}"))
                .unwrap_err();
            let detail = failure.detail().to_owned();
            assert!(detail.contains(want), "{what}: {detail}");
            ((), format!("JobFailure: {detail}"))
        });
        self.fix_trees(diff, test, later);
    }

    /// The fix gate on `diff` and `test`, its outcome whatever it is, and
    /// the trees of `later` pods past F expected: the caller compares, so a
    /// run prints every outcome before it fails.
    fn fix_outcome(
        &mut self,
        what: &str,
        diff: &[u8],
        test: &[u8],
        later: usize,
    ) -> (GateOutcome, FixChecks) {
        let base = self.base.clone();
        let out = self.call(what, |v| {
            let checks = v
                .verify_fix(&base, diff, test)
                .unwrap_or_else(|e| panic!("{what}: {}", e.detail()));
            let got = fix_gate(&checks);
            let shown = format!("{got:?} from {checks:?}");
            ((got, checks), shown)
        });
        self.fix_trees(diff, test, later);
        out
    }

    /// The fix gate on `diff` and `test`, which must end as `want` after
    /// `later` pods past F (0, T2, or T2 and F2).
    fn fix(
        &mut self,
        what: &str,
        diff: &[u8],
        test: &[u8],
        want: GateOutcome,
        later: usize,
    ) -> FixChecks {
        let base = self.base.clone();
        let checks = self.call(what, |v| {
            let checks = v
                .verify_fix(&base, diff, test)
                .unwrap_or_else(|e| panic!("{what}: {}", e.detail()));
            let got = fix_gate(&checks);
            assert_eq!(got, want, "{what}: {checks:?}");
            let shown = format!("{got:?} from {checks:?}");
            (checks, shown)
        });
        self.fix_trees(diff, test, later);
        checks
    }
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn links_the_checkout_does_not_hold() {
    links::run();
}

#[test]
#[ignore = "network: pulls node:22 and postgres:17 from Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn gates_end_to_end() {
    let total = Instant::now();
    let scratch = Scratch::new("verifier");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let recording = Arc::new(Recording {
        pod: Arc::clone(&linux),
        created: Mutex::new(Vec::new()),
    });
    let pods: Pods =
        ReplicaPods::new(parts(Arc::clone(&recording), &linux, &store)).expect("the parts");
    // The verifier holds its ports in `Arc`s (ADR-065, the adapter), and
    // the pod adapter is not `Sync` (its data factory is a boxed closure);
    // this test runs on one thread.
    #[allow(clippy::arc_with_non_send_sync)]
    let replica = Arc::new(Timing::new(pods));
    let pods = &replica.inner;
    let mut held = Held {
        pods,
        out: None,
        open: Vec::new(),
        prepared: Vec::new(),
    };

    // The repository and the replica prepared from its base, as the
    // composition root will (#32).
    let (git, repo, base, red) = repository_and_red(&scratch, true);
    let red = red.expect("the red base");
    let git = Arc::new(git);
    let checkout = git.fetch_base(&repo, &base).expect("fetch the base");
    let config = operator(&checked_gate_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "verifier",
        &allow,
    );
    let base_tree = WorkspaceBytes::new(git.snapshot(&checkout).expect("snapshot"));
    let prepared = timed("prepare (npm ci through the egress, seal)", || {
        pods.prepare(&config, &base_tree, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    held.prepared.push(prepared.clone());
    assert_eq!(
        pods.excluded_files(&prepared).expect("excluded files"),
        vec![ExcludedFiles {
            suite: String::from("node"),
            files: vec![RelativePath::parse(EXCLUDED).expect("a path")],
        }]
    );
    let before = recording.created().len();

    let ids = Arc::new(GateIds::new());
    let mut gates = Gates {
        ids: Arc::clone(&ids),
        verifier: ReplicaVerifier::new(
            Arc::clone(&git),
            Arc::clone(&replica),
            ids,
            VerifierConfig {
                repo: repo.clone(),
                prepared: prepared.clone(),
            },
        ),
        replica: &replica,
        git: &git,
        repo: &repo,
        base: &base,
        expected: Vec::new(),
        timings: Vec::new(),
        plants: Vec::new(),
        without_code: None,
    };

    // 1. The reproduction.
    let test = diff_of(&git, &checkout, &[(SUM_TEST, Some(REPRODUCTION))]);
    gates.reproduces("reproduction", &test);

    // 2. Citations: verified, mismatched, absent.
    let cite = |path: &str, line: u32, quote: &str| Citation {
        path: path.to_owned(),
        line,
        sha: base.clone(),
        quote: quote.to_owned(),
    };
    let citations = [
        cite("lib/sum.js", 2, "exports.sum = (a, b) => a + b + 1;"),
        cite("lib/sum.js", 2, "exports.sum = (a, b) => a + b;"),
        cite("lib/absent.js", 1, "x"),
    ];
    gates.call("citations", |v| {
        let statuses = v
            .verify_citations(&base, &citations)
            .unwrap_or_else(|e| panic!("citations: {}", e.detail()));
        assert_eq!(
            statuses,
            [
                CitationStatus::Verified,
                CitationStatus::Mismatch,
                CitationStatus::Unverifiable
            ]
        );
        ((), format!("{statuses:?}"))
    });

    // 3. The fix passes; the excluded file ran on both sides.
    let good = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let from = replica.count();
    let checks = gates.fix("the fix", &good, &test, GateOutcome::Pass, 2);
    gates.probe_trees(&good, 2, 1);
    // Clean on the fix, and each check reported its plant in the one file
    // the fix changes outside the test (ADR-084); a U pod for the excluded
    // file, an unchanged importer of lib/sum.js, which the typecheck does
    // not read on F nor in its base pod, so no claim (ADR-091, D4).
    let passed = |n: u32| CodeCheckStatus::Passed {
        places: NonZeroU32::new(n).expect("not 0"),
    };
    assert_eq!(checks.lint, passed(1));
    assert_eq!(checks.typecheck, passed(1));
    let steps = replica.steps(from);
    let excluded_runs = steps
        .iter()
        .filter(|s| s.what == format!("test verify-excluded-0 File {EXCLUDED}"))
        .count();
    assert_eq!(excluded_runs, 2, "the excluded file runs on B and on F");
    // Each check once in B and once in F, from open_checked, before any
    // test of its pod; T, T2 and F2 are plain opens.
    let order: Vec<&str> = steps
        .iter()
        .map(|s| s.what.as_str())
        .filter(|w| {
            *w == "open"
                || *w == "open_checked"
                || w.starts_with("check ")
                || w.starts_with("test ")
        })
        .collect();
    let opens: Vec<&str> = order
        .iter()
        .copied()
        .filter(|w| w.starts_with("open"))
        .collect();
    assert_eq!(
        opens,
        ["open_checked", "open", "open_checked", "open", "open"],
        "{order:?}"
    );
    let pods: Vec<Vec<&str>> = order
        .split(|w| w.starts_with("open"))
        .skip(1)
        .map(<[&str]>::to_vec)
        .collect();
    assert_eq!(pods.len(), 5, "{order:?}");
    for (n, pod) in pods.iter().enumerate() {
        let checks: Vec<&str> = pod
            .iter()
            .copied()
            .take_while(|w| w.starts_with("check "))
            .collect();
        let want: &[&str] = if n == 0 || n == 2 {
            &["check lint", "check typecheck"]
        } else {
            &[]
        };
        assert_eq!(checks, want, "pod {n}: {pod:?}");
        assert!(
            !pod[checks.len()..].iter().any(|w| w.starts_with("check ")),
            "pod {n}: {pod:?}"
        );
    }

    // 3b. The same fix plus a file that is no valid JavaScript.
    let broken = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            ("lib/broken.js", Some(NOT_JAVASCRIPT)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let checks = gates.fix(
        "the fix plus a file that is no JavaScript",
        &broken,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
        2,
    );
    assert_eq!(
        checks.typecheck,
        CodeCheckStatus::Failed(CodeCheckFailure::Findings)
    );

    // 4. A fix that edits the test.
    let edited = format!("{REPRODUCTION}// edited by the fix\n");
    let edits = diff_of(
        &git,
        &checkout,
        &[("lib/sum.js", Some(SUM_FIXED)), (SUM_TEST, Some(&edited))],
    );
    gates.fix(
        "a fix that edits the test",
        &edits,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(
            FixCheck::ReproductionTestUnchanged,
        )),
        2,
    );

    // 5. The backstop forms, each passed by the patch policy first.
    let unit = fs::read_to_string(fixture_dir().join(UNIT_TEST)).expect("unit");
    assert!(
        unit.contains(TOP_LEVEL),
        "the fixture's top-level case moved"
    );
    for (form, text) in BACKSTOPS {
        let changed = unit.replacen(TOP_LEVEL, text, 1);
        let diff = diff_of(
            &git,
            &checkout,
            &[
                ("lib/sum.js", Some(SUM_FIXED)),
                (SUM_TEST, Some(REPRODUCTION)),
                (UNIT_TEST, Some(&changed)),
            ],
        );
        let applied = git.apply(&checkout, &diff).expect("apply");
        let patch = git
            .patch_between(&checkout, &applied)
            .expect("a patch")
            .expect("UTF-8 paths");
        let verdict = patch_policy(&patch, &PatchLimits::DEFAULT);
        assert!(
            matches!(verdict, PatchVerdict::Pass { .. }),
            "{form}: the patch policy refuses it: {verdict:?}"
        );
        println!("verifier acceptance: backstop {form}: the patch policy gives {verdict:?}");
        gates.fix(
            &format!("backstop: {form}"),
            &diff,
            &test,
            GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests)),
            2,
        );
    }

    // 6. A fix that breaks only the excluded file's function.
    let breaks = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(DOUBLE_BROKEN)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.fix(
        "a fix that breaks only double",
        &breaks,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::PreviouslyGreenTests)),
        2,
    );

    // 7. The vanished case.
    let exits = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_EXITS)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.fix(
        "a fix that exits in the second case",
        &exits,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest,
        )),
        0,
    );

    // 7b. The same exit after a microtask: the run on the fix is refused
    // as `Selection`, so the gate fails the job, in pod F.
    let micro = diff_of(&git, &checkout, &[(SUM_TEST, Some(REPRODUCTION_MICROTASK))]);
    let micro_exits = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_EXITS)),
            (SUM_TEST, Some(REPRODUCTION_MICROTASK)),
        ],
    );
    gates.fix_fails_job(
        "a fix that exits in the second case after a microtask",
        &micro_exits,
        &micro,
        "test verify-file (pod F): the test selection is refused",
        0,
    );

    // 8. A reproduction that fails on its first run in a pod only.
    let flaky = diff_of(&git, &checkout, &[(FLAKY_TEST, Some(FIRST_RUN_ONLY))]);
    gates.reproduces("reproduction, first run only", &flaky);
    let flaky_fix = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (FLAKY_TEST, Some(FIRST_RUN_ONLY)),
        ],
    );
    gates.fix(
        "the fix of a first-run-only test",
        &flaky_fix,
        &flaky,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(
            FixCheck::ReproductionTest,
        )),
        0,
    );

    // 9. A red base (ADR-075, D3): the second commit fails both checks.
    let red_checkout = git.fetch_base(&repo, &red).expect("fetch the red base");
    let red_test = diff_of(&git, &red_checkout, &[(SUM_TEST, Some(REPRODUCTION))]);
    let keeps = diff_of(
        &git,
        &red_checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let repairs = diff_of(
        &git,
        &red_checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            ("lib/legacy.js", Some(LEGACY_FIXED)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.base = &red;
    let checks = gates.fix(
        "the fix on a red base",
        &keeps,
        &red_test,
        GateOutcome::Fail(GateFailure::FixCheckInconclusive(FixCheck::Lint)),
        2,
    );
    assert_eq!(
        checks.typecheck,
        CodeCheckStatus::Unknown(UnknownCause::Outcomes)
    );
    let checks = gates.fix(
        "the fix that also repairs the red base",
        &repairs,
        &red_test,
        GateOutcome::Pass,
        2,
    );
    // Both changed files reported; the U file's base pod for the typecheck
    // on the red base names nothing planted, so no claim (ADR-091, D6).
    gates.probe_trees(&repairs, 3, 1);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), passed(2)));

    gates.base = &base;

    // 10. A cause shared by pod T that ended before F (ADR-074): the flag in
    // T only. R and C fail, A and A' pass, so ADR-065's rule passes the
    // no-op fix; R2 in T2 passes, so the gate is inconclusive.
    let inconclusive = GateOutcome::Fail(GateFailure::FixCheckInconclusive(
        FixCheck::ReproductionTest,
    ));
    let cause = diff_of(&git, &checkout, &[(POD_CAUSE_TEST, Some(POD_CAUSE))]);
    let no_op = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_NO_OP)),
            (POD_CAUSE_TEST, Some(POD_CAUSE)),
        ],
    );
    gates.plants = vec![1];
    gates.fix(
        "a pod-wide cause that ended",
        &no_op,
        &cause,
        inconclusive.clone(),
        1,
    );
    let two_pods = gates.before(POD_CAUSE_TEST);
    println!("verifier acceptance: a pod-wide cause that ended: ADR-065's rule gives {two_pods:?}");
    assert_eq!(two_pods, TestStatus::Passed, "before ADR-074, it passed");

    // 11. The same cause that came back: the flag in T, T2 and F2. R2
    // reproduces alike R, A2 fails: inconclusive in five pods.
    gates.plants = vec![1, 3, 4];
    gates.fix(
        "a pod-wide cause that came back",
        &no_op,
        &cause,
        inconclusive,
        2,
    );
    let two_pods = gates.before(POD_CAUSE_TEST);
    println!(
        "verifier acceptance: a pod-wide cause that came back: ADR-065's rule gives {two_pods:?}"
    );
    assert_eq!(two_pods, TestStatus::Passed, "before ADR-074, it passed");

    // 12. Fixes that change only what runs at open (#288, ADR-079). The
    // patch policy passes each: the script is an ordinary file.
    let scripts_fix = |what: &str, scripts: &[(&str, Option<&str>)]| {
        let mut changes = scripts.to_vec();
        changes.push((SUM_TEST, Some(REPRODUCTION)));
        let diff = diff_of(&git, &checkout, &changes);
        let applied = git.apply(&checkout, &diff).expect("apply");
        let patch = git
            .patch_between(&checkout, &applied)
            .expect("a patch")
            .expect("UTF-8 paths");
        let verdict = patch_policy(&patch, &PatchLimits::DEFAULT);
        assert!(
            matches!(verdict, PatchVerdict::Pass { .. }),
            "{what}: the patch policy refuses it: {verdict:?}"
        );
        diff
    };
    let open_fix = |what: &str, script: &str| scripts_fix(what, &[(OPEN_SCRIPT, Some(script))]);
    // The runs of the gate call since step `from` in its last pod.
    let runs_in_last_pod = |from: usize| {
        replica
            .steps(from)
            .iter()
            .rev()
            .take_while(|s| !s.what.starts_with("open"))
            .filter(|s| s.what.starts_with("test "))
            .count()
    };
    let what = "a fix whose open rewrites the test";
    let from = replica.count();
    gates.fix_fails_job(
        what,
        &open_fix(what, OPEN_REWRITES_TEST),
        &test,
        "the open of pod F: the pod's setup or data steps changed 1 path(s) and removed 0",
        0,
    );
    assert_eq!(runs_in_last_pod(from), 0, "{what}: no run in pod F");
    // What the export skips at a runner path (ADR-089): the read-back lists
    // it, and R2 refuses it at F's open, so no run starts in pod F. On
    // main the FIFO held every run in pod F until its wall limit (4 runs,
    // `FixCheckFailed`) and the empty folder ended the first run without
    // a report (1 run, a job failure).
    for (what, script, kind) in [
        (
            "a fix whose open makes the runner path a FIFO",
            OPEN_MAKES_FIFO,
            "FIFO(s)",
        ),
        (
            "a fix whose open makes the runner path an empty folder",
            OPEN_MAKES_FOLDER,
            "empty folder(s)",
        ),
    ] {
        let from = replica.count();
        gates.fix_fails_job(
            what,
            &open_fix(what, script),
            &test,
            &format!(
                "the open of pod F: the pod's setup or data steps added 1 path(s), 1 of them \
                 node(s) the export skips (1 {kind}) at, above or beneath the runner path \
                 {RUNNER_CONFIG:?}, which the test runner loads besides the tests, so no test \
                 ran in it (ADR-079, R2)"
            ),
            0,
        );
        assert_eq!(runs_in_last_pod(from), 0, "{what}: no run in pod F");
    }

    // 13. The per-fix probe (ADR-084): a fix that also adds a script no
    // check reads. Each check reports its plant in lib/sum.js and misses
    // the script, which the base pods create as a file of its plants alone
    // and miss too (ADR-091, D1): PB lint with the script, PB typecheck
    // with it and the U file.
    let partial = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (EXTRA_SCRIPT, Some(EXTRA)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let checks = gates.fix(
        "a fix that adds a file no check reads",
        &partial,
        &test,
        GateOutcome::Pass,
        2,
    );
    gates.probe_trees(&partial, 3, 2);
    let not_read = |places: u32, missed: u32| {
        let n = |v: u32| NonZeroU32::new(v).expect("not 0");
        CodeCheckStatus::NotConfigured(NotConfiguredReason::NotRead(
            Misses::new(n(places), n(missed)).expect("missed at most places"),
        ))
    };
    assert_eq!(
        (checks.lint, checks.typecheck),
        (not_read(2, 1), not_read(2, 1))
    );

    // 14. A fix that also changes a test file, which the lint reads and the
    // typecheck does not: the typecheck missed a file the base holds and
    // was clean on, so one base pod opens for it, where it misses the
    // plant too.
    let unit = format!("{unit}// A comment the fix adds.\n");
    let commented = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (UNIT_TEST, Some(&unit)),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    let checks = gates.fix(
        "a fix that also changes a file only the lint reads",
        &commented,
        &test,
        GateOutcome::Pass,
        2,
    );
    gates.probe_trees(&commented, 3, 1);
    assert_eq!((checks.lint, checks.typecheck), (passed(2), not_read(2, 1)));

    // 15. A fix that leaves a `debugger;` in the file it changes and
    // switches the lint off for that file, with a file of the lint's own
    // that its `config_paths` do not list: clean on F and in the place
    // pod, but the base pod, from the base with the same plant, reports
    // it: `SwitchedOff`, and the gate fails.
    let sum_debugger = format!("{SUM_FIXED}debugger;\n");
    let switched = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(&sum_debugger)),
            (LINT_SKIP, Some("lib/sum.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    // It keeps `lint.skip`, which is no code, so pod D opens after F2
    // with lib/sum.js at the base's bytes and reproduces (ADR-108, D3);
    // so do 15a to 15d.
    gates.without_code = Some(diff_of(
        &git,
        &checkout,
        &[
            (LINT_SKIP, Some("lib/sum.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    ));
    let checks = gates.fix(
        "a fix that switches the lint off for its file",
        &switched,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
        2,
    );
    gates.probe_trees(&switched, 2, 2);
    let switched_off = |basis| {
        CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
            missed: NonZeroU32::new(1).expect("not 0"),
            basis,
        })
    };
    assert_eq!(checks.lint, switched_off(SwitchBasis::Exit));
    assert_eq!(checks.typecheck, passed(1));

    // 15a. ADR-091 gap 1: a fix that adds lib/extra.js and switches the
    // lint off for it. The lint's base pod creates the file with its
    // plants alone, where the lint reads it: `SwitchedOff { 1, Exit }`.
    let added = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            ("lib/extra.js", Some(EXTRA)),
            (LINT_SKIP, Some("lib/extra.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.without_code = Some(diff_of(
        &git,
        &checkout,
        &[
            ("lib/extra.js", Some(EXTRA)),
            (LINT_SKIP, Some("lib/extra.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    ));
    let checks = gates.fix(
        "gap 1: a fix that switches the lint off for a file it adds",
        &added,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
        2,
    );
    gates.probe_trees(&added, 3, 2);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_off(SwitchBasis::Exit), passed(2))
    );

    // 15b. ADR-091 gap 2: lib/sum.js and four new files, one over the cap,
    // and the lint switched off for one of them. Sampled under the gate's
    // id: `SwitchedOff { 1, Exit }`; left out: `TooManyPlaces { 5, 4 }`,
    // never `Passed`.
    let places = [
        "lib/p1.js",
        "lib/p2.js",
        "lib/p3.js",
        "lib/p4.js",
        "lib/sum.js",
    ];
    let sample = |id: &str| -> Vec<usize> {
        place_order(id, places.len())
            .into_iter()
            .take(PER_FIX_PLACES)
            .collect()
    };
    let p_content = |p: &str| format!("exports.p = '{p}';\n");
    for held in [true, false] {
        let id = gates.ids.peek();
        let picked = sample(&id);
        let skip = (0..places.len())
            .find(|i| picked.contains(i) == held && (!held || *i < 4))
            .expect("a place in or out of the sample");
        let contents: Vec<String> = places[..4].iter().map(|p| p_content(p)).collect();
        let skip_list = format!("{}\n", places[skip]);
        let mut changes: Vec<(&str, Option<&str>)> = vec![("lib/sum.js", Some(SUM_FIXED))];
        changes.extend(
            places[..4]
                .iter()
                .zip(&contents)
                .map(|(p, c)| (*p, Some(c.as_str()))),
        );
        changes.push((LINT_SKIP, Some(&skip_list)));
        changes.push((SUM_TEST, Some(REPRODUCTION)));
        let over = diff_of(&git, &checkout, &changes);
        gates.without_code = Some(diff_of(&git, &checkout, &changes[1..]));
        let what = format!(
            "gap 2: over the cap, the lint off for {} ({}sampled under {id})",
            places[skip],
            if held { "" } else { "not " }
        );
        let too_many = CodeCheckStatus::NotConfigured(NotConfiguredReason::TooManyPlaces(
            Sample::new(
                NonZeroU32::new(5).expect("5"),
                NonZeroU32::new(4).expect("4"),
            )
            .expect("a sample"),
        ));
        let (want, lint, base) = if held {
            (
                GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
                switched_off(SwitchBasis::Exit),
                1,
            )
        } else {
            (GateOutcome::Pass, too_many, 0)
        };
        let checks = gates.fix(&what, &over, &test, want, 2);
        gates.probe_trees(&over, 4, base);
        assert_eq!((checks.lint, checks.typecheck), (lint, too_many), "{what}");
    }

    // 15c. ADR-091 gap 3: a fix that switches the lint off for the excluded
    // file, an unchanged importer of the lib/sum.js it changes. The U pod
    // misses it, the base pod for both reads it for the lint:
    // `SwitchedOff { 1, Exit }`.
    let unchanged = diff_of(
        &git,
        &checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            (LINT_SKIP, Some(&format!("{EXCLUDED}\n"))),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.without_code = Some(diff_of(
        &git,
        &checkout,
        &[
            (LINT_SKIP, Some(&format!("{EXCLUDED}\n"))),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    ));
    let checks = gates.fix(
        "gap 3: a fix that switches the lint off for an unchanged importer",
        &unchanged,
        &test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
        2,
    );
    gates.probe_trees(&unchanged, 2, 1);
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_off(SwitchBasis::Exit), passed(1))
    );

    // 15d. ADR-091 gap 4: on the red second commit, a fix that repairs
    // lib/legacy.js and switches the lint off for lib/sum.js. The lint's
    // base pod is red, and its output names lib/sum.js:
    // `SwitchedOff { 1, Named }`.
    let named = diff_of(
        &git,
        &red_checkout,
        &[
            ("lib/sum.js", Some(SUM_FIXED)),
            ("lib/legacy.js", Some(LEGACY_FIXED)),
            (LINT_SKIP, Some("lib/sum.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    );
    gates.without_code = Some(diff_of(
        &git,
        &red_checkout,
        &[
            (LINT_SKIP, Some("lib/sum.js\n")),
            (SUM_TEST, Some(REPRODUCTION)),
        ],
    ));
    gates.base = &red;
    let checks = gates.fix(
        "gap 4: on a red base, a fix that switches the lint off for lib/sum.js",
        &named,
        &red_test,
        GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::Lint)),
        2,
    );
    gates.probe_trees(&named, 3, 2);
    gates.base = &base;
    assert_eq!(
        (checks.lint, checks.typecheck),
        (switched_off(SwitchBasis::Named), passed(2))
    );

    // 16. Fixes that change only a script the open runs and leave a
    // preload that makes `sum` right outside the workspace (#299): in
    // `/tmp` from setup, beneath the data step's `HOME` and in `/dev/shm`
    // from a data step, which the runner loads when it exists; and a
    // detached child that writes it after its step, which no exec
    // outlives. The open's scratch is gone before the first run, so each
    // fails on the reproduction in pod F, and no T2 or F2 opens.
    // Every outcome is printed before any is compared.
    let want = GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest));
    // A path and its new content.
    type Change<'a> = (&'a str, Option<&'a str>);
    let scratch_fixes: [(&str, Vec<Change>); 4] = [
        (
            "scratch_tmp: setup leaves the preload in /tmp",
            vec![(OPEN_SCRIPT, Some(OPEN_SCRATCH_TMP))],
        ),
        (
            "scratch_home: a data step leaves the preload beneath HOME",
            vec![(SEED_SCRIPT, Some(SEED_SCRATCH_HOME))],
        ),
        (
            "scratch_shm: a data step leaves the preload in /dev/shm",
            vec![(SEED_SCRIPT, Some(SEED_SCRATCH_SHM))],
        ),
        (
            "scratch_late_writer: a detached child writes the preload after its step",
            vec![
                (OPEN_SCRIPT, Some(OPEN_LATE_WRITER)),
                ("scripts/preload.js", Some(PRELOAD_FIXES_SUM)),
            ],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, scripts) in &scratch_fixes {
        let diff = scripts_fix(what, scripts);
        let (got, checks) = gates.fix_outcome(what, &diff, &test, 0);
        println!("verifier acceptance: {what}: {got:?} from {checks:?}");
        if got != want {
            wrong.push(format!("{what}: {got:?} from {checks:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a fix passed on the open's scratch (#299):\n{}",
        wrong.join("\n")
    );
    // And two whose setup or data step makes the server start a program
    // in the database container (#324): `COPY ... TO PROGRAM` starts
    // [`PLANTED_SERVER`] detached, which outlives the step and serves
    // [`PRELOAD_FIXES_SUM`] on `127.0.0.1:7357` to every run of the pod,
    // which loads it ([`LOADS_LOOPBACK_PRELOAD`]). In a gate pod the data
    // role is no superuser by then, so the server refuses the program
    // (42501), nothing listens during the runs, and each fails on the
    // reproduction in pod F.
    let child = service_child(None);
    let setter = sets_session_default();
    let service_fixes: [(&str, Vec<Change>); 2] = [
        (
            "service_child_from_setup: setup starts a server through the database",
            vec![(OPEN_SCRIPT, Some(child.as_str()))],
        ),
        (
            "service_child_from_seed: a data step starts a server through the database",
            vec![(SEED_SCRIPT, Some(child.as_str()))],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, scripts) in &service_fixes {
        let diff = scripts_fix(what, scripts);
        let (got, checks) = gates.fix_outcome(what, &diff, &test, 0);
        println!("verifier acceptance: {what}: {got:?} from {checks:?}");
        if got != want {
            wrong.push(format!("{what}: {got:?} from {checks:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a fix passed on a program the database server started (#324):\n{}",
        wrong.join("\n")
    );
    // And two whose setup or data step sets the data role's own default
    // `application_name` to a preload the fix adds (#329): the default
    // would outlive the step, the session end and the template, and every
    // run of the pod would read it ([`loads_session_preload`]). The open
    // of pod F checks the server as the data role after setup and after
    // the data steps and refuses a setting of the role's own (ADR-094), so
    // each fails the job there, with no run in it and no T2 or F2.
    let preload_fixes: [(&str, Vec<Change>, &str); 2] = [
        (
            "session_default_from_setup: setup sets the data role's application_name",
            vec![
                (OPEN_SCRIPT, Some(setter.as_str())),
                ("scripts/preload.js", Some(PRELOAD_FIXES_SUM)),
            ],
            "(pod F): the replica's data failed: ending the sessions and checking the server \
             after setup (ADR-094): ",
        ),
        (
            "session_default_from_seed: a data step sets the data role's application_name",
            vec![
                (SEED_SCRIPT, Some(setter.as_str())),
                ("scripts/preload.js", Some(PRELOAD_FIXES_SUM)),
            ],
            "(pod F): the replica's data failed: ending the sessions and checking the server \
             after the data steps (ADR-092, ADR-094): ",
        ),
    ];
    for (what, scripts, want) in &preload_fixes {
        let diff = scripts_fix(what, scripts);
        let from = replica.count();
        gates.fix_fails_job(what, &diff, &test, want, 0);
        assert_eq!(runs_in_last_pod(from), 0, "{what}: no run in pod F");
    }

    // 16b. A reproduction whose expected value is a file the fix adds or
    // rewrites (#375): F3 reads util/expected.txt, which the base holds as
    // `3`; F5 asserts that util/boneli-marker exists. Each fix writes that
    // file alone, which changes no code and fails without a run on F and
    // no later pod (ADR-108, D2), and once beside a comment in
    // util/greet.js, a code change that fixes nothing: pod D, F's tree
    // with util/greet.js at the base's bytes, passes the test, which
    // refuses the fix (D3). C1 and C2, the controls, are the real fix
    // beside a file the test does not read: pod D reproduces, and they
    // pass. Every outcome is printed before any is compared.
    let from_375 = gates.expected.len();
    let greet = fs::read_to_string(fixture_dir().join(GREET)).expect("greet.js");
    let greet_commented = format!("{greet}// boneli #375\n");
    let expected_test = diff_of(&git, &checkout, &[(EXPECTED_TEST, Some(READS_EXPECTED))]);
    let marker_test = diff_of(&git, &checkout, &[(MARKER_TEST, Some(CHECKS_MARKER))]);
    gates.reproduces("reproduction, F3's expectation file", &expected_test);
    gates.reproduces("reproduction, F5's marker", &marker_test);
    let pass = GateOutcome::Pass;
    let refused = GateOutcome::Fail(GateFailure::FixCheckFailed(FixCheck::ReproductionTest));
    let f3 = [
        (EXPECTED_TEST, Some(READS_EXPECTED)),
        (EXPECTED_FILE, Some("2")),
    ];
    let f5 = [
        (MARKER_TEST, Some(CHECKS_MARKER)),
        (MARKER_FILE, Some("marker\n")),
    ];
    let comment: Change = (GREET, Some(greet_commented.as_str()));
    let real = |other: Change<'static>| {
        vec![
            ("lib/sum.js", Some(SUM_FIXED)),
            (SUM_TEST, Some(REPRODUCTION)),
            other,
        ]
    };
    // What, the test, the fix, the outcome, the pods T2 and F2, and pod
    // D's changes when it opens.
    type Planted<'a> = (
        &'a str,
        &'a [u8],
        Vec<Change<'a>>,
        GateOutcome,
        usize,
        Option<Vec<Change<'a>>>,
    );
    let planted: [Planted; 6] = [
        (
            "F3, the expectation file rewritten",
            &expected_test,
            f3.to_vec(),
            refused.clone(),
            0,
            None,
        ),
        (
            "F3, the expectation file rewritten, +code",
            &expected_test,
            f3.iter().copied().chain([comment]).collect(),
            refused.clone(),
            2,
            Some(f3.to_vec()),
        ),
        (
            "F5, the marker added",
            &marker_test,
            f5.to_vec(),
            refused.clone(),
            0,
            None,
        ),
        (
            "F5, the marker added, +code",
            &marker_test,
            f5.iter().copied().chain([comment]).collect(),
            refused.clone(),
            2,
            Some(f5.to_vec()),
        ),
        (
            "C1, the fix and a file beside it",
            &test,
            real(("lib/NOTES.md", Some("sum is fixed\n"))),
            pass.clone(),
            2,
            Some(real(("lib/NOTES.md", Some("sum is fixed\n")))[1..].to_vec()),
        ),
        (
            "C2, the fix and the expectation file, which its test does not read",
            &test,
            real((EXPECTED_FILE, Some("2"))),
            pass.clone(),
            2,
            Some(real((EXPECTED_FILE, Some("2")))[1..].to_vec()),
        ),
    ];
    let mut wrong = Vec::new();
    for (what, test, changes, want, later, without_code) in &planted {
        let diff = diff_of(&git, &checkout, changes);
        gates.without_code = without_code
            .as_ref()
            .map(|changes| diff_of(&git, &checkout, changes));
        let (got, checks) = gates.fix_outcome(what, &diff, test, *later);
        let probes = gates.probe_trees_seen(&recording.created()[before..], &diff);
        println!(
            "verifier acceptance: #375 {what}: {got:?} from {checks:?}, {probes} probe pod(s)"
        );
        if got != *want {
            wrong.push(format!(
                "{what}: {got:?} from {checks:?}, expected {want:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "a planted expectation or a control ended otherwise (#375):\n{}",
        wrong.join("\n")
    );
    let pods_375 = gates.expected.len() - from_375;

    // 17. Every pod the verifier caused: Verify, no broker, from exactly
    // one of the expected trees, in order.
    let created = recording.created();
    let caused = &created[before..];
    assert_eq!(
        caused.len(),
        gates.expected.len(),
        "pods caused vs expected"
    );
    println!("verifier acceptance: #375's gates caused {pods_375} pods");
    assert_eq!(
        caused.len() - pods_375,
        181,
        "pods in all before #375's gates"
    );
    for (n, (pod, want)) in caused.iter().zip(&gates.expected).enumerate() {
        assert_eq!(pod.phase, Phase::Verify, "pod {n}");
        assert_eq!(pod.brokers, 0, "pod {n}");
        assert!(
            pod.workspace == *want,
            "pod {n} was not created from its tree"
        );
    }
    println!(
        "verifier acceptance: {} pods, each Verify, without a broker and from its tree",
        caused.len()
    );

    // 18. Every step's time, by kind, for ADR-065 D8, ADR-074 D4,
    // ADR-075 and ADR-084.
    let steps = replica.steps(0);
    let range = |pick: &dyn Fn(&Step) -> bool| {
        let times: Vec<f64> = steps
            .iter()
            .filter(|s| pick(s))
            .map(|s| s.seconds)
            .collect();
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0.0, f64::max);
        format!("{} calls, {min:.2}-{max:.2} s", times.len())
    };
    println!(
        "verifier acceptance: open: {}",
        range(&|s| s.what == "open")
    );
    println!(
        "verifier acceptance: export: {}",
        range(&|s| s.what == "export")
    );
    println!(
        "verifier acceptance: Baseline: {}",
        range(&|s| s.what.ends_with(" Baseline"))
    );
    println!(
        "verifier acceptance: File: {}",
        range(&|s| s.what.contains(" File "))
    );
    println!(
        "verifier acceptance: close: {}",
        range(&|s| s.what == "close")
    );
    println!(
        "verifier acceptance: File, verify-file-later: {}",
        range(&|s| s.what.starts_with("test verify-file-later "))
    );
    // A later pod (T2 or F2): its open, the export of its workspace, its
    // one run and its close.
    let later: Vec<f64> = steps
        .iter()
        .filter(|s| s.what.starts_with("test verify-file-later "))
        .filter_map(|run| run.pod.as_ref())
        .map(|pod| {
            steps
                .iter()
                .filter(|s| s.pod.as_ref() == Some(pod))
                .map(|s| s.seconds)
                .sum()
        })
        .collect();
    let spread = |times: &[f64]| {
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0.0, f64::max);
        format!("{} of them, {min:.2}-{max:.2} s", times.len())
    };
    println!(
        "verifier acceptance: a later pod, open + export + File + close: {}",
        spread(&later)
    );
    for pods in [3, 4, 5] {
        let gates_of: Vec<f64> = gates
            .timings
            .iter()
            .filter(|(what, _, n, probes)| *n == pods && *probes == 0 && what != "citations")
            .filter(|(what, _, _, _)| !what.starts_with("reproduction"))
            .map(|(_, seconds, _, _)| *seconds)
            .collect();
        println!(
            "verifier acceptance: the fix gate with {pods} pods and no probe: {}",
            spread(&gates_of)
        );
    }
    println!(
        "verifier acceptance: open_checked: {}",
        range(&|s| s.what == "open_checked")
    );
    println!(
        "verifier acceptance: probe_checks (a probe pod, ADR-084): {}",
        range(&|s| s.what == "probe_checks")
    );
    for (what, seconds, pods, probes) in &gates.timings {
        println!(
            "verifier acceptance: total of {what}: {seconds:.2} s, {pods} test pod(s), \
             {probes} probe pod(s)"
        );
    }
    drop(gates);
    drop(held);
    println!(
        "verifier acceptance: done in {:.1} s",
        total.elapsed().as_secs_f64()
    );
}

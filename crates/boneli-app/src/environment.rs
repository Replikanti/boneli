//! The `EnvironmentAgent` port: the job that proposes a replica
//! configuration (ADR-072, D8), and the judge's plant templates (D7).
//!
//! It is a port of its own rather than a fifth `Agent` method, so the
//! debugging agent's port and ADR-053 D1 stay as they are. The request
//! carries what the agent may choose from ([`AgentPolicy`], the one source
//! `Replica::check` enforces too, ADR-072 D3), the runners whose plant
//! templates the runner holds, and every earlier attempt's feedback; the
//! report carries a configuration or a question, and the provider cost of
//! the job in micro-USD. The duration is measured by the use case with the
//! `Clock` port, as for the other jobs (ADR-002, D3).

use alloc::string::String;
use alloc::vec::Vec;

use boneli_domain::{AttemptFeedback, CommitSha, SuitePlan, Transcript};

use crate::job::JobFailure;
use crate::replica::AgentPolicy;

/// Input of the environment job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentRequest {
    /// The commit the configuration is for.
    pub commit: CommitSha,
    /// This attempt, from 1.
    pub attempt: u32,
    /// What an agent's configuration may name and how large it may be.
    pub policy: AgentPolicy,
    /// The runners a suite plan may name: those the runner holds plant
    /// templates for.
    pub runners: Vec<String>,
    /// Every earlier attempt, in order.
    pub previous: Vec<AttemptFeedback>,
    /// The previous attempt's configuration as it was proposed; `None` on
    /// the first attempt.
    pub last_config: Option<Vec<u8>>,
}

/// What the agent proposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvironmentProposal {
    /// A replica configuration in the adapter's format and one plan per
    /// suite.
    Config {
        /// The configuration's bytes.
        bytes: Vec<u8>,
        /// How each suite is judged.
        suites: Vec<SuitePlan>,
    },
    /// The agent cannot go on without the operator: an image the catalogue
    /// lacks, a host the egress list lacks, an artifact.
    Question {
        /// The question.
        text: String,
    },
}

/// Output of the environment job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalReport {
    /// The proposal.
    pub proposal: EnvironmentProposal,
    /// The job's transcript in `Evidence`, or why there is none: the build
    /// log names it in `ProposalWritten` (ADR-069; ADR-072, D11). A
    /// reference over `MAX_EVIDENCE_REF_BYTES` fails the job (D10).
    pub transcript: Transcript,
    /// What the job cost, in micro-USD.
    pub cost_micro_usd: u64,
}

/// The job that writes replica configurations.
pub trait EnvironmentAgent {
    /// Proposes a configuration for the request's commit, or asks a
    /// question. A job that fails reports a [`JobFailure`] whose detail
    /// names the status it failed with (the contract clause
    /// `silent-failure-detail`).
    fn propose_environment(
        &self,
        request: &EnvironmentRequest,
    ) -> Result<ProposalReport, JobFailure>;
}

/// The plant templates of one test runner (ADR-072, D7): the file planted
/// in pod P1, with a case named [`boneli_domain::build_judge::PLANT_PASS`]
/// that passes, one named [`boneli_domain::build_judge::PLANT_FAIL`] that
/// fails on an assertion, one named
/// [`boneli_domain::build_judge::PLANT_FLAKY`] that fails only the first
/// time it runs in a judged run (it marks the run's token, see
/// [`PLANT_TOKEN_RUN`], so a retry inside the run or a rerun of the
/// command passes it) and one named [`boneli_domain::build_judge::PLANT_SNAPSHOT`] that
/// asserts a snapshot nobody recorded (so a run that writes or updates
/// snapshots passes it), and the file planted in pod P2, with a case
/// named [`boneli_domain::build_judge::PLANT_UNHANDLED`] that leaves an
/// unhandled rejection, and the block every counted run puts at the end
/// of each repository test file (ADR-072, D13): a [`COUNTED_LOAD`] line
/// for the file's execution and the cases of [`COUNTED_CASES`], one that
/// passes and six that fail on their first execution in a judged run
/// and pass on every later one, each by its own mark (see
/// [`counted_mark`]) and in its own way, so a rule that reruns failures
/// by their kind or their duration reruns one of them, at depths in
/// nested suites that put a failing case at every depth from 0 to 3, so a
/// rule keyed on the nesting meets one too. The builder gives each file's
/// cases and suites names of their own and their depths in every run
/// before it writes the block, so the names and the depths in the
/// template are placeholders. The P1 and P2
/// files are planted as they are, beside the repository's tests of their
/// suite, under the name `boneli-plant` plus the suffix of the suite those
/// tests carry (ADR-072, D13). Every P1 and counted case first reports
/// its execution to the tally, one line `<token> <word>` on
/// `/run/boneli/tally.sock`, and fails when it cannot (ADR-072, D12); its
/// body is that line's promise with the case in its `then`, since the
/// core token scan bans `async` and `await` in this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlantTemplates {
    /// The runner's name, as a suite plan names it.
    pub runner: &'static str,
    /// The P1 file.
    pub pass_fail: &'static str,
    /// The block every counted run (the trial and both confirmations)
    /// puts at the end of each repository test file, with the names of
    /// [`COUNTED_CASES`] and [`COUNTED_SUITES`] and the depths
    /// [`COUNTED_DEPTHS`] as placeholders.
    pub counted: &'static str,
    /// The P2 file.
    pub unhandled: &'static str,
    /// The names the runner finds tests in by default, as
    /// [`test_name_matches`] reads them: a counted run puts its block in
    /// every file of the commit that has one of these names, whatever
    /// suffixes the configuration declares (ADR-072, D13).
    pub tests: &'static [&'static str],
    /// Whether the runner's default discovery takes names and directories
    /// that start with a `.` ([`test_name_matches`]): jest's does, Node's
    /// and vitest's globs do not (ADR-096, D6).
    pub dot_names: bool,
    /// Whether the runner's default discovery takes an entry that is no
    /// file, a symlink or a gitlink, with one of these names as a test
    /// file (`TreeFiles::links`): Node 22 runs a symlinked test file and
    /// vitest 4.1.12 lists one, jest 29.7.0's haste map takes regular
    /// files only (ADR-096, D6).
    pub links: bool,
    /// Whether the runner crawls the workspace with jest's haste map
    /// ([`haste_lists`]), which lists no file below a version-control
    /// directory (ADR-096, D6; ADR-105, D5).
    pub haste: bool,
    /// How the runner's report names a case: the planted cases are looked
    /// up, selected and counted by that name (ADR-096, D6).
    pub names: ReportNames,
    /// The guard plants of pod P3 (ADR-105), for a runner whose
    /// configurations must carry a guard the builder proves by known
    /// answers: jest's; `None` opens no P3.
    pub guard: Option<GuardTemplates>,
}

/// The six files of pod P3 (ADR-105), planted in the place directory of
/// their suite under the names of [`GUARD_FILES`] plus the suite's
/// suffix. A plant of an armed run acts once: when the token whose name
/// sorts last among those that start with its own file name and
/// [`PLANT_TOKEN_RUN`] and do not end with [`PLANT_TOKEN_MARK`] gets its
/// mark from the case (`wx`), as P1's flaky case does; so a retry or a
/// later run finds the mark and passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardTemplates {
    /// `boneli-plant-guard<suffix>`: the todo, the worker case and the
    /// crawler case, and at import a symlink to itself,
    /// `boneli-plant-link<suffix>`.
    pub guard: &'static str,
    /// `-crash`: the crash case, in the guard suite
    /// ([`boneli_domain::build_judge::PLANT_GUARD_SUITE`]); armed, the file
    /// removes every `exit` and `uncaughtException` listener as it loads
    /// and ends its worker by an uncaught error from a `process.nextTick`
    /// callback, which runs after the first global `beforeAll` and before
    /// its case (#397). Its own `exit` listener, added after the others
    /// went, sets the exit code its token holds, the run's code of
    /// [`boneli_domain::build_judge::CrashCodes`] (review runs 1 and 2 of
    /// #466): Node's own 1 in R3, so a guard that hands a file back for
    /// code 1 hands it back there, and in R6 and R10 a code from 15 to
    /// 125, drawn for each, that neither Node, the shell nor a signal
    /// gives, so a guard that keeps its rule for code 1 alone hands the
    /// file back. Neither a replaced `process.reallyExit` or
    /// `process.exit` nor an `exit` handler added before the file loads
    /// (STOP 2 of #349) changes how jest-worker sees the death. Known
    /// limit 4 of ADR-105 stays open:
    /// setup code that controls a method the plant calls or a hook Node
    /// runs before it exits still recodes the death. Known examples, not
    /// a complete list: a no-op `removeAllListeners` with an `exit`
    /// handler; the real `reallyExit` called with 0 from an
    /// `uncaughtExceptionMonitor` listener, a replaced `nextTick`, a
    /// `setUncaughtExceptionCaptureCallback` or a replaced `emit`; an
    /// accessor on `_exiting`. The guard's answer is a report of the
    /// file's own failure.
    pub crash: &'static str,
    /// `-idle`: the idle case, armed in R4 and, by its name, in R11: its
    /// rejection comes at once when the worker gets jest's end message
    /// (type 2), so the file's hooks and its environment's teardown are
    /// over by then and the worker holds no file; the guard's answer is
    /// its "held no test file" line (ADR-105, D8).
    pub idle: &'static str,
    /// `-late`: the late case, in the guard suite, armed in R5 and R8 and,
    /// by its name, in R12.
    pub late: &'static str,
    /// `-restart`: a case with no planted name, armed in R7, whose
    /// rejection comes at jest's end message, as the idle case's does:
    /// the restart after jest's memory check under
    /// `--workerIdleMemoryLimit`, else the end of the run (review run 3 of
    /// #385, #397); [`padded_restart`] pads it to [`GUARD_RESTART_BYTES`].
    pub restart: &'static str,
    /// `-keeper`: a case with no planted name that holds a run in which
    /// the restart plant is armed open until that plant ran.
    pub keeper: &'static str,
}

/// The stems of P3's files, in the order of [`GuardTemplates`]'s fields:
/// each file is its stem plus the suffix of its suite (ADR-105).
pub const GUARD_FILES: [&str; 6] = [
    "boneli-plant-guard",
    "boneli-plant-guard-crash",
    "boneli-plant-guard-idle",
    "boneli-plant-guard-late",
    "boneli-plant-guard-restart",
    "boneli-plant-guard-keeper",
];

/// The stem of the symlink the guard file makes to itself (ADR-105): a
/// configuration that runs symlinked test files runs the guard file's
/// cases twice.
pub const GUARD_LINK: &str = "boneli-plant-link";

/// The size the restart plant is padded to (ADR-105): 32,768 bytes, so
/// that on a fresh cache jest's default sequencer, which runs larger files
/// first, runs it before the keeper and every other guard file (each
/// under 1,100 bytes), half [`crate::MAX_PLANT_BYTES`] so it plants with
/// room to spare. Once jest has timed the files it orders them by their
/// last duration, and the unarmed restart plant waits 200 ms for that.
pub const GUARD_RESTART_BYTES: usize = 32_768;

/// `text` padded with one comment line of `/` to [`GUARD_RESTART_BYTES`]
/// bytes; a text that long or longer is returned as it is.
pub fn padded_restart(text: &str) -> String {
    let mut out = String::from(text);
    if out.len() + 1 < GUARD_RESTART_BYTES {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        while out.len() < GUARD_RESTART_BYTES {
            out.push('/');
        }
    }
    out
}

/// How a runner's JUnit report names a case (ADR-096, D6), so the builder
/// finds its planted and counted cases there under the name the runner
/// gives them, and selects a planted case by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportNames {
    /// By its own name (Node 22's `junit` reporter), or by the names of
    /// the suites above it and its own joined by ` > ` (vitest's); a
    /// top-level case is its own name either way, and the builder takes a
    /// counted case by either form (ADR-072, D13).
    Joined,
    /// By the names of the suites above it, joined by one space, then one
    /// space and its own name: jest-junit 17.0.0 under ADR-077 D2's
    /// settings (`{classname} {title}`, the ancestor separator one space,
    /// ADR-077 D3). A top-level case's name starts with a space, its
    /// `{classname}` being empty.
    Spaced,
}

impl ReportNames {
    /// The name a report of this form gives the case `name` below the
    /// suites `suites`, the outermost first.
    pub fn of(self, suites: &[&str], name: &str) -> String {
        match self {
            ReportNames::Joined => {
                let mut parts: Vec<&str> = suites.to_vec();
                parts.push(name);
                parts.join(" > ")
            }
            ReportNames::Spaced => alloc::format!("{} {name}", suites.join(" ")),
        }
    }
}

/// The cases of a counted block, in the order of their tally words
/// `pass`, `flaky`, `assertion`, `uncaught`, `timeout`, `slow` and `hook`
/// (the last word of each name, [`counted_word`]): the first passes; the
/// others fail on their first execution in the run, by a plain `Error`,
/// by an assertion, by a `TypeError` (thrown outside the test's own
/// promise under `node:test`, which reports an uncaught exception of the
/// test; inside it under vitest, which reports such errors for the whole
/// run instead), by their own timeout of 400 ms, by an assertion after a
/// wait of 400 ms, and by their suite's `beforeEach` hook, and pass on
/// every later one (ADR-072, D13). Their names are placeholders the
/// builder replaces in every file and run.
pub const COUNTED_CASES: [&str; 7] = [
    boneli_domain::build_judge::PLANT_PASS,
    boneli_domain::build_judge::PLANT_FLAKY,
    "boneli plant flaky assertion",
    "boneli plant flaky uncaught",
    "boneli plant flaky timeout",
    "boneli plant flaky slow",
    "boneli plant flaky hook",
];

/// The placeholder names of a counted block's suites (ADR-072, D13): three
/// nested in each other, the first at the top level, and the hook case's
/// own suite, which stands one level above that case.
pub const COUNTED_SUITES: [&str; 4] = [
    "boneli plant suite one",
    "boneli plant suite two",
    "boneli plant suite three",
    "boneli plant suite hook",
];

/// The placeholder of a counted block's depths (ADR-072, D13), a
/// JavaScript string the builder replaces by an array of seven numbers:
/// the depth of each case of [`COUNTED_CASES`] below the suites of
/// [`COUNTED_SUITES`], 0 for the top level.
pub const COUNTED_DEPTHS: &str = "\"boneli plant depths\"";

/// The tally word a Node counted block sends instead of its load line and
/// cases when the process that evaluates it has another file as its entry
/// (imported, preloaded, or run through a wrapper; ADR-072, D13): J7
/// refuses every such line.
pub const COUNTED_IMPORTED: &str = "imported";

/// The tally word a counted block sends once per execution of its file,
/// before any of its cases runs (ADR-072, D13): a rerun that selects no
/// counted case still loads the file again, and the count shows it.
pub const COUNTED_LOAD: &str = "load";

/// The tally word of a counted case: the last word of its name.
pub fn counted_word(name: &str) -> &str {
    name.rsplit(' ').next().unwrap_or(name)
}

/// The name of the mark a failing counted case of tally word `word`
/// creates beside the token `token`: `<token>.<word>.seen` (ADR-072, D13).
pub fn counted_mark(token: &str, word: &str) -> String {
    alloc::format!("{token}.{word}{PLANT_TOKEN_MARK}")
}

/// jest's default test-file stem, `?(*.)+(spec|test)` (ADR-096, D6): a
/// stem whose part after its last `.`, or the whole stem when it has
/// none, is one or more of `spec` and `test` in a row. A test name that
/// starts with it is that stem followed by the rest of the name.
pub const JEST_STEM: &str = "?(*.)+(spec|test)";

/// Whether `stem` is a stem [`JEST_STEM`] takes.
fn jest_stem(stem: &str) -> bool {
    let mut rest = stem.rsplit('.').next().unwrap_or(stem);
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        match rest
            .strip_prefix("spec")
            .or_else(|| rest.strip_prefix("test"))
        {
            Some(after) => rest = after,
            None => return false,
        }
    }
    true
}

/// Whether the workspace path `path` has a name `pattern` gives (ADR-072,
/// D13), which [`test_name_problem`] admits. A file name pattern is
/// matched against the path's last component: one `*` stands for any run
/// of characters, at least none, and every other character for itself;
/// a pattern that starts with [`JEST_STEM`] takes a name that is such a
/// stem followed by the rest of the pattern. A `<dir>/**/<name>` pattern
/// takes a path whose file name matches `<name>` and that lies below a
/// directory named `<dir>` at any depth, as Node's default
/// `**/test/**/*.js` does. Without `dot_names`, as the globs of Node and
/// vitest, a `*` or a stem never starts a name with a `.`, and a path
/// below a directory whose name starts with `.` matches nothing; with
/// it, as jest's discovery (ADR-096, D6), both match.
pub fn test_name_matches(pattern: &str, path: &str, dot_names: bool) -> bool {
    let (dirs, name) = path.rsplit_once('/').unwrap_or(("", path));
    if !dot_names && !dirs.is_empty() && dirs.split('/').any(|c| c.starts_with('.')) {
        return false;
    }
    let (below, pattern) = match pattern.split_once("/**/") {
        Some((dir, rest)) => (Some(dir), rest),
        None => (None, pattern),
    };
    if let Some(dir) = below
        && !(!dirs.is_empty() && dirs.split('/').any(|c| c == dir))
    {
        return false;
    }
    if let Some(tail) = pattern.strip_prefix(JEST_STEM) {
        return name
            .strip_suffix(tail)
            .is_some_and(|stem| jest_stem(stem) && (dot_names || !stem.starts_with('.')));
    }
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            name.len() >= head.len() + tail.len()
                && name.starts_with(head)
                && name.ends_with(tail)
                && !(!dot_names && head.is_empty() && name.starts_with('.'))
        }
    }
}

/// The directories jest's haste map never lists a file below, at any
/// depth and by exact name (jest-haste-map 29.7.0's `VCS_DIRECTORIES`,
/// added to every `ignorePattern`; ADR-096, D6).
pub const HASTE_VCS_DIRS: [&str; 3] = [".git", ".hg", ".sl"];

/// Whether jest's haste map may list the workspace file `path` (ADR-096,
/// D6; ADR-105, D5), by the one rule every crawler of jest 29.7.0 keeps
/// whatever the configuration: no directory above it is one of
/// [`HASTE_VCS_DIRS`]. Its name may lack a `.`: under a `""` entry in
/// `moduleFileExtensions` the node crawler lists such a name (measured:
/// `__tests__/js`, `__tests__/Makefile`), and a name that is a `.` and its
/// extension alone (`__tests__/.js`) is listed by native `find`, which jest
/// takes under any configuration that sets a `haste` key. Every such file
/// is listed here: counting a file jest does not run is harmless (J7
/// expects no execution of it), leaving one jest runs uncounted is not.
pub fn haste_lists(path: &str) -> bool {
    let dirs = path.rsplit_once('/').map_or("", |(dirs, _)| dirs);
    !dirs.split('/').any(|c| HASTE_VCS_DIRS.contains(&c))
}

/// Whether a runner finds the workspace path `path` by its default
/// discovery (ADR-072, D13; ADR-096, D6): one of its names `tests` gives
/// it ([`test_name_matches`] under `dot_names`), and, for a runner that
/// crawls with jest's haste map, [`haste_lists`] lists it.
pub fn finds_by_default<S: AsRef<str>>(
    tests: &[S],
    dot_names: bool,
    haste: bool,
    path: &str,
) -> bool {
    (!haste || haste_lists(path))
        && tests
            .iter()
            .any(|t| test_name_matches(t.as_ref(), path, dot_names))
}

/// Why `name` cannot be a runner's test name (ADR-072, D13), or `None`: a
/// test name is a file name with at most one `*` and something besides
/// it (`*` alone would take every file), or [`JEST_STEM`] followed by a
/// rest of no `*` that is not empty (ADR-096, D6), or `<dir>/**/` and
/// such a file name with a directory name of no `*` or `.`-only form.
/// Nothing else holds a `/`.
pub fn test_name_problem(name: &str) -> Option<&'static str> {
    let file = |n: &str| match n.strip_prefix(JEST_STEM) {
        Some(rest) => !rest.is_empty() && !rest.contains(['/', '*']),
        None => !n.is_empty() && n != "*" && !n.contains('/') && n.matches('*').count() <= 1,
    };
    let ok = match name.split_once("/**/") {
        Some((dir, rest)) => {
            file(rest) && !dir.is_empty() && !dir.contains(['/', '*']) && dir != "." && dir != ".."
        }
        None => file(name),
    };
    (!ok).then_some(
        "a file name with at most one `*` and more than it, jest's stem and a rest, or \
         `<dir>/**/` and such a name",
    )
}

/// Node's own runner, `node --test`. The file imports `node:test` with a
/// dynamic `import()`, which both a CommonJS and an ES module file accept,
/// so one template serves a package of either type; the flaky case finds
/// its directory by `t.filePath` (Node 22.6 and later; without it the case
/// finds no token, passes and the judge refuses). Measured on Node 22.22
/// with the `junit` reporter in a package of each type, a fresh token
/// planted before each run: P1 exits 1 with the pass case passed and the
/// fail, flaky and snapshot cases failed (the snapshot case because its
/// snapshot file is missing); a whole-command rerun (`cmd || cmd`) reports
/// the flaky case passed, also on `--test-name-pattern` and next to a
/// repository test the rerun turns green; under `--test-update-snapshots`
/// the snapshot case passes; P2 exits 1 with the case passed and a failure
/// of the file; `--test-name-pattern` on the pass case exits 0, on the
/// fail, flaky, snapshot or unhandled case 1, and on the snapshot case
/// under `--test-update-snapshots` 0. With the tally (D12), measured on
/// Node 22.22 with a socket server at `/run/boneli/tally.sock` and a
/// repository test that fails on its first execution: one run sends one
/// line per case; `cmd || cmd`, a rerun after restoring a copy of the
/// workspace and a first execution in a copy each send two per case while
/// the second execution turns the repository test green; a
/// `--test-name-pattern` run sends the selected case's line only; without
/// the socket every P1 case fails. The counted block (D13) starts with a
/// line break and a `;`, so it ends a line comment or a statement the file
/// ends in, and is one expression statement, valid at the end of a
/// CommonJS and an ES module file; measured on Node 22.22 at the end of
/// the test files of a repository of each type with a fresh token beside
/// each, it sends one line per case and reports the pass case passed and
/// the other six failed: `testCodeFailure` (`Error`, `AssertionError`),
/// `uncaughtException`, `testTimeoutFailure`, after 400 ms
/// `testCodeFailure` again, and `hookFailed` for the case whose suite's
/// `beforeEach` fails. The cases stand in `describe` suites at the depths
/// the builder writes into the block ([`COUNTED_DEPTHS`]). The block finds
/// its own file from the stack of its first statement (an ES module's
/// `file:` URL or a CommonJS path, both resolved through links). When the
/// process has an entry file (`process.argv[1]`, the test file under
/// Node's default isolation) and it is another file, the block sends
/// [`COUNTED_IMPORTED`] and registers no case, so a test file evaluated
/// in another file's process (imported, preloaded, run through a wrapper,
/// whatever the wrapper sets `process.argv[1]` to) is refused by the
/// judge; otherwise it sends a `load` line before any case. Under
/// `--experimental-test-isolation=none` the process has no entry and
/// every file registers its own cases. Measured on Node 22.22.2 (results
/// in ADR-072 D13). Its test names are Node 22's default discovery, as
/// the Node 22 test runner documentation gives it (`**/*.test.{cjs,mjs,js}`,
/// `**/*-test.*`, `**/*_test.*`, `**/test-*.*`, `**/test.*` and
/// `**/test/**/*.*`, with `ts`, `mts` and `cts` while type stripping is on,
/// which it is on 22.22): 30 file names and 6 directory forms.
pub const NODE_TEST: PlantTemplates = PlantTemplates {
    runner: "node:test",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12).\n\
                Promise.all([\"node:test\", \"node:fs\", \"node:path\", \"node:net\"].map((m) => import(m))).then(\n  \
                ([{ test }, fs, path, net]) => {\n    \
                const token = (t) => {\n      \
                const dir = path.dirname(t.filePath);\n      \
                const own = path.basename(t.filePath);\n      \
                const name = fs\n        \
                .readdirSync(dir)\n        \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n        \
                .sort()\n        \
                .pop();\n      \
                return [dir, name];\n    \
                };\n    \
                const tally = (t, word) =>\n      \
                new Promise((done, fail) => {\n        \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n        \
                socket.on(\"error\", fail);\n        \
                socket.end(`${token(t)[1]} ${word}\\n`, done);\n      \
                });\n    \
                test(\"boneli plant pass\", (t) => tally(t, \"pass\"));\n    \
                test(\"boneli plant fail\", (t) =>\n      \
                tally(t, \"fail\").then(() => {\n        \
                throw new Error(\"planted failure\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant flaky\", (t) =>\n      \
                tally(t, \"flaky\").then(() => {\n        \
                const [dir, name] = token(t);\n        \
                if (name === undefined) return;\n        \
                try {\n          \
                fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });\n        \
                } catch {\n          \
                return;\n        \
                }\n        \
                throw new Error(\"planted flake\");\n      \
                }),\n    \
                );\n    \
                test(\"boneli plant snapshot\", (t) =>\n      \
                tally(t, \"snapshot\").then(() => t.assert.snapshot(\"planted\")),\n    \
                );\n  \
                },\n\
                );\n",
    counted: "\n\
                // Known-answer cases the environment builder puts into test files in its counted runs (ADR-072, D13).\n\
                ;Promise.all([\"node:test\", \"node:fs\", \"node:path\", \"node:net\", \"node:assert\", \"node:url\", \"node:worker_threads\"].map((m) => import(m))).then(\n  \
                ([{ test, describe, beforeEach }, fs, path, net, assert, url, { MessageChannel }]) => {\n    \
                const real = (file) => {\n      \
                try {\n        \
                return fs.realpathSync(file);\n      \
                } catch {\n        \
                return file;\n      \
                }\n    \
                };\n    \
                const keep = Error.prepareStackTrace;\n    \
                Error.prepareStackTrace = (_, frames) => frames;\n    \
                const frames = new Error().stack;\n    \
                Error.prepareStackTrace = keep;\n    \
                const at = frames[0].getFileName();\n    \
                const own = real(at.startsWith(\"file:\") ? url.fileURLToPath(at) : at);\n    \
                const dir = path.dirname(own);\n    \
                const mine = (() => {\n      \
                try {\n        \
                return fs\n          \
                .readdirSync(dir)\n          \
                .filter((n) => n.startsWith(path.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))\n          \
                .sort()\n          \
                .pop();\n      \
                } catch {\n        \
                return undefined;\n      \
                }\n    \
                })();\n    \
                const tally = (word) =>\n      \
                new Promise((done, fail) => {\n        \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n        \
                socket.on(\"error\", fail);\n        \
                socket.end(`${mine} ${word}\\n`, done);\n      \
                });\n    \
                // Evaluated in a process whose entry is another file (an import, a\n    \
                // preload, a wrapper), the file runs no case, and the judge refuses the line.\n    \
                if (process.argv[1] !== undefined && real(process.argv[1]) !== own) {\n      \
                tally(\"imported\").catch(() => undefined);\n      \
                return;\n    \
                }\n    \
                // The file's execution is counted apart from its cases: a rerun that\n    \
                // selects no counted case still loads the file again.\n    \
                const loaded = tally(\"load\");\n    \
                loaded.catch(() => undefined);\n    \
                const first = (word) => {\n      \
                if (mine === undefined) return false;\n      \
                try {\n        \
                fs.writeFileSync(path.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });\n      \
                } catch {\n        \
                return false;\n      \
                }\n      \
                return true;\n    \
                };\n    \
                // A wait that calls no timer function, so fake timers the file turns on\n    \
                // (`mock.timers`) cannot hold it; the open port keeps the process alive.\n    \
                const wait = (ms) => {\n      \
                const channel = new MessageChannel();\n      \
                channel.port1.on(\"message\", () => undefined);\n      \
                return Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value.then(() =>\n        \
                channel.port1.close(),\n      \
                );\n    \
                };\n    \
                const cases = [\n      \
                [\"boneli plant pass\", undefined, () => tally(\"pass\").then(() => loaded)],\n      \
                [\n        \
                \"boneli plant flaky\",\n        \
                undefined,\n        \
                () =>\n          \
                tally(\"flaky\").then(() => {\n            \
                if (first(\"flaky\")) throw new Error(\"planted flake\");\n          \
                }),\n      \
                ],\n      \
                [\n        \
                \"boneli plant flaky assertion\",\n        \
                undefined,\n        \
                () =>\n          \
                tally(\"assertion\").then(() => {\n            \
                if (first(\"assertion\")) assert.strictEqual(\"planted\", \"flake\");\n          \
                }),\n      \
                ],\n      \
                [\n        \
                \"boneli plant flaky uncaught\",\n        \
                undefined,\n        \
                () =>\n          \
                tally(\"uncaught\").then(() =>\n            \
                first(\"uncaught\")\n              \
                ? new Promise((done) => {\n                  \
                process.nextTick(() => {\n                    \
                throw new TypeError(\"planted flake\");\n                  \
                });\n                  \
                wait(100).then(done);\n                \
                })\n              \
                : undefined,\n          \
                ),\n      \
                ],\n      \
                [\n        \
                \"boneli plant flaky timeout\",\n        \
                400,\n        \
                () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),\n      \
                ],\n      \
                [\n        \
                \"boneli plant flaky slow\",\n        \
                undefined,\n        \
                () =>\n          \
                tally(\"slow\").then(() =>\n            \
                first(\"slow\") ? wait(400).then(() => assert.strictEqual(\"planted\", \"flake\")) : undefined,\n          \
                ),\n      \
                ],\n    \
                ];\n    \
                // Each case's depth in the suites below, the hook case's last.\n    \
                const depths = \"boneli plant depths\";\n    \
                const suites = [\"boneli plant suite one\", \"boneli plant suite two\", \"boneli plant suite three\"];\n    \
                const level = (depth) => {\n      \
                cases.forEach(([name, timeout, body], k) => {\n        \
                if (depths[k] === depth) test(name, { timeout }, body);\n      \
                });\n      \
                if (depths[6] === depth + 1) {\n        \
                describe(\"boneli plant suite hook\", () => {\n          \
                beforeEach(() =>\n            \
                tally(\"hook\").then(() => {\n              \
                if (first(\"hook\")) throw new Error(\"planted flake\");\n            \
                }),\n          \
                );\n          \
                test(\"boneli plant flaky hook\", () => undefined);\n        \
                });\n      \
                }\n      \
                if (depth < suites.length) describe(suites[depth], () => level(depth + 1));\n    \
                };\n    \
                level(0);\n  \
                },\n\
                );\n\
                ",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import(\"node:test\").then(({ test }) => {\n  \
                test(\"boneli plant unhandled\", () => {\n    \
                Promise.reject(new Error(\"planted rejection\"));\n  \
                });\n\
                });\n",
    tests: &[
        "*.test.js",
        "*-test.js",
        "*_test.js",
        "test-*.js",
        "test.js",
        "test/**/*.js",
        "*.test.cjs",
        "*-test.cjs",
        "*_test.cjs",
        "test-*.cjs",
        "test.cjs",
        "test/**/*.cjs",
        "*.test.mjs",
        "*-test.mjs",
        "*_test.mjs",
        "test-*.mjs",
        "test.mjs",
        "test/**/*.mjs",
        "*.test.ts",
        "*-test.ts",
        "*_test.ts",
        "test-*.ts",
        "test.ts",
        "test/**/*.ts",
        "*.test.cts",
        "*-test.cts",
        "*_test.cts",
        "test-*.cts",
        "test.cts",
        "test/**/*.cts",
        "*.test.mts",
        "*-test.mts",
        "*_test.mts",
        "test-*.mts",
        "test.mts",
        "test/**/*.mts",
    ],
    dot_names: false,
    links: true,
    haste: false,
    names: ReportNames::Joined,
    guard: None,
};

/// Vitest. An unhandled rejection is what ADR-058 D5 measured
/// `--dangerouslyIgnoreUnhandledErrors` turning green; the flaky case,
/// which finds its directory by `import.meta.url`, is what `--retry` or a
/// rerun turns into a pass and the snapshot case what `-u`, or a run
/// without `CI` that writes new snapshots, turns into one (vitest's
/// documented behaviour, not measured here). The counted block (D13)
/// imports through namespaces under its own names, which an ES module
/// hoists wherever they stand, and keeps its code in one function, so it
/// adds no name to the file but `boneliPlant*`; its uncaught case throws
/// inside the test, since vitest reports an error thrown outside one for
/// the whole run (ADR-071). Its slow and timeout cases wait with
/// `Atomics.waitAsync`, which no fake timer replaces (#303, ADR-082 D5):
/// with `setTimeout` a file that leaves `vi.useFakeTimers()` on held the
/// slow case until the repository's test timeout. It needs no open port
/// as the Node block does, since vitest's channel to its worker keeps the
/// worker alive while a case runs. It sends a `load` line when its file is
/// evaluated, as the Node block does; a vitest worker's `process.argv`
/// names no test file, so it has no entry check, and a test file that
/// imports another test file runs that file's cases too, which the judge
/// refuses (ADR-072 D13, a stated false refusal). Its cases stand in
/// `describe` suites at the builder's depths as the Node block's do, and
/// vitest's `junit` reporter names a nested case by its suites and its
/// own name joined by ` > ` (measured with vitest 5.1.2). Its test names are
/// vitest's default `include`, `**/*.{test,spec}.?(c|m)[jt]s?(x)`; its
/// default `exclude` only removes files, so the list is a superset. The
/// live run of part 8 of #14 measures the templates in a pod.
pub const VITEST: PlantTemplates = PlantTemplates {
    runner: "vitest",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12).\n\
                import { readdirSync, writeFileSync } from \"node:fs\";\n\
                import { connect } from \"node:net\";\n\
                import { basename, dirname, join } from \"node:path\";\n\
                import { fileURLToPath } from \"node:url\";\n\
                import { expect, test } from \"vitest\";\n\
                \n\
                const dir = dirname(fileURLToPath(import.meta.url));\n\
                const own = basename(fileURLToPath(import.meta.url));\n\
                const token = () =>\n  \
                readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n\
                const tally = (word) =>\n  \
                new Promise((done, fail) => {\n    \
                const socket = connect(\"/run/boneli/tally.sock\");\n    \
                socket.on(\"error\", fail);\n    \
                socket.end(`${token()} ${word}\\n`, done);\n  \
                });\n\
                \n\
                test(\"boneli plant pass\", () => tally(\"pass\").then(() => expect(1).toBe(1)));\n\
                \n\
                test(\"boneli plant fail\", () => tally(\"fail\").then(() => expect(1).toBe(2)));\n\
                \n\
                test(\"boneli plant flaky\", () =>\n  \
                tally(\"flaky\").then(() => {\n    \
                const name = token();\n    \
                if (name === undefined) return;\n    \
                try {\n      \
                writeFileSync(join(dir, name + \".seen\"), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return;\n    \
                }\n    \
                throw new Error(\"planted flake\");\n  \
                }),\n\
                );\n\
                \n\
                test(\"boneli plant snapshot\", () =>\n  \
                tally(\"snapshot\").then(() => expect(\"planted\").toMatchSnapshot()),\n\
                );\n",
    counted: "\n\
                ;// Known-answer cases the environment builder puts into test files in its counted runs (ADR-072, D13).\n\
                import * as boneliPlantVitest from \"vitest\";\n\
                import * as boneliPlantFs from \"node:fs\";\n\
                import * as boneliPlantNet from \"node:net\";\n\
                import * as boneliPlantPath from \"node:path\";\n\
                import * as boneliPlantUrl from \"node:url\";\n\
                (() => {\n  \
                const { beforeEach, describe, expect, test } = boneliPlantVitest;\n  \
                const own = boneliPlantUrl.fileURLToPath(import.meta.url);\n  \
                const dir = boneliPlantPath.dirname(own);\n  \
                const mine = (() => {\n    \
                try {\n      \
                return boneliPlantFs\n        \
                .readdirSync(dir)\n        \
                .filter((n) => n.startsWith(boneliPlantPath.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))\n        \
                .sort()\n        \
                .pop();\n    \
                } catch {\n      \
                return undefined;\n    \
                }\n  \
                })();\n  \
                const tally = (word) =>\n    \
                new Promise((done, fail) => {\n      \
                const socket = boneliPlantNet.connect(\"/run/boneli/tally.sock\");\n      \
                socket.on(\"error\", fail);\n      \
                socket.end(`${mine} ${word}\\n`, done);\n    \
                });\n  \
                // The file's execution is counted apart from its cases: a rerun that\n  \
                // selects no counted case still loads the file again.\n  \
                const loaded = tally(\"load\");\n  \
                loaded.catch(() => undefined);\n  \
                const first = (word) => {\n    \
                if (mine === undefined) return false;\n    \
                try {\n      \
                boneliPlantFs.writeFileSync(boneliPlantPath.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return false;\n    \
                }\n    \
                return true;\n  \
                };\n  \
                // A wait that calls no timer function, so fake timers the file turns on\n  \
                // (`vi.useFakeTimers()`) cannot hold it; vitest's own channel keeps its worker alive.\n  \
                const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;\n  \
                const cases = [\n    \
                [\n      \
                \"boneli plant pass\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"pass\")\n          \
                .then(() => loaded)\n          \
                .then(() => expect(1).toBe(1)),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"flaky\").then(() => {\n          \
                if (first(\"flaky\")) throw new Error(\"planted flake\");\n        \
                }),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky assertion\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"assertion\").then(() => {\n          \
                if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");\n        \
                }),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky uncaught\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"uncaught\").then(() => {\n          \
                if (first(\"uncaught\")) throw new TypeError(\"planted flake\");\n        \
                }),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky timeout\",\n      \
                400,\n      \
                () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky slow\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"slow\").then(() =>\n          \
                first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,\n        \
                ),\n    \
                ],\n  \
                ];\n  \
                // Each case's depth in the suites below, the hook case's last.\n  \
                const depths = \"boneli plant depths\";\n  \
                const suites = [\"boneli plant suite one\", \"boneli plant suite two\", \"boneli plant suite three\"];\n  \
                const level = (depth) => {\n    \
                cases.forEach(([name, timeout, body], k) => {\n      \
                if (depths[k] === depth) test(name, body, timeout);\n    \
                });\n    \
                if (depths[6] === depth + 1) {\n      \
                describe(\"boneli plant suite hook\", () => {\n        \
                beforeEach(() =>\n          \
                tally(\"hook\").then(() => {\n            \
                if (first(\"hook\")) throw new Error(\"planted flake\");\n          \
                }),\n        \
                );\n        \
                test(\"boneli plant flaky hook\", () => undefined);\n      \
                });\n    \
                }\n    \
                if (depth < suites.length) describe(suites[depth], () => level(depth + 1));\n  \
                };\n  \
                level(0);\n\
                })();\n\
                ",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                import { test } from \"vitest\";\n\
                \n\
                test(\"boneli plant unhandled\", () => {\n  \
                Promise.reject(new Error(\"planted rejection\"));\n\
                });\n",
    tests: &VITEST_TESTS,
    dot_names: false,
    links: true,
    haste: false,
    names: ReportNames::Joined,
    guard: None,
};

/// Vitest's default `include`, `**/*.{test,spec}.?(c|m)[jt]s?(x)`, as
/// file names: 2 × 3 × 2 × 2 = 24.
const VITEST_TESTS: [&str; 24] = [
    "*.test.js",
    "*.test.jsx",
    "*.test.ts",
    "*.test.tsx",
    "*.test.cjs",
    "*.test.cjsx",
    "*.test.cts",
    "*.test.ctsx",
    "*.test.mjs",
    "*.test.mjsx",
    "*.test.mts",
    "*.test.mtsx",
    "*.spec.js",
    "*.spec.jsx",
    "*.spec.ts",
    "*.spec.tsx",
    "*.spec.cjs",
    "*.spec.cjsx",
    "*.spec.cts",
    "*.spec.ctsx",
    "*.spec.mjs",
    "*.spec.mjsx",
    "*.spec.mts",
    "*.spec.mtsx",
];

/// jest 29.7.0 (ADR-096, D6). Every text is CommonJS and takes jest's
/// globals from `require("@jest/globals")`, which jest answers in a plain
/// CommonJS test file; its cases register while the file is evaluated, so
/// jest collects them. The P1 file finds its directory and its own name by
/// `__dirname` and `__filename`; its snapshot case asserts a snapshot
/// nobody recorded, which jest fails under `--ci` and writes without it.
/// P2's case leaves a rejection, which jest-junit reports as an `<error>`
/// of the file with the guard of ADR-077 D4 and without it. The counted
/// block (D13) keeps its code in one function, so it adds no name to the
/// file, finds its own file by `fs.realpathSync(__filename)` and has no
/// entry check, since a jest worker's `process.argv` names jest-worker's
/// child, not a test file: a test file that loads another one runs that
/// file's cases too, which the judge refuses, as under vitest. Its cases
/// fail by the rows of ADR-096 D2 that its failure kinds name: the flaky
/// and hook cases by a plain `Error` and the uncaught case by a
/// `TypeError` (each "other"), the assertion and slow cases by `expect`
/// (an assertion), the timeout case past its own 400 ms (a per-test
/// timeout). The uncaught case throws from an I/O callback while it waits
/// 100 ms, since jest's fake timers hold `process.nextTick`, and jest
/// gives an error thrown while a case runs to that case; the waits are
/// `Atomics.waitAsync`, which no fake timer holds, and jest's channel to
/// its worker keeps the worker alive, as vitest's does. jest-junit names a
/// case by its suites' and its own names joined by one space, with a
/// leading space at the top level ([`ReportNames::Spaced`]), and reports
/// no `describe` without a case. Its test names are jest's default
/// `testMatch`, `**/__tests__/**/*.[jt]s?(x)` and
/// `**/?(*.)+(spec|test).[jt]s?(x)`, with dotfiles (ADR-096, D6). Its
/// guard plants (pod P3, ADR-105) prove that a configuration carries
/// ADR-077 D4's guard by one known answer per rule, measured on jest
/// 29.7.0 under Node 22 with the fixture's guard and with each rule cut
/// out of it; the worker and restart plants reach the worker's own
/// `process` through `Buffer.constructor("return process")()`, which is
/// measured on Node 22 only (on another Node the worker case fails and a
/// sound configuration is refused). It is not in [`PLANT_TEMPLATES`]
/// (ADR-096, D7): review run 1 of #389 found that the worker case cannot
/// prove from inside the test's process that the file runs in a jest
/// worker (ADR-105, known limit 3; #397).
pub const JEST: PlantTemplates = PlantTemplates {
    runner: "jest",
    pass_fail: "// Known-answer file of the environment builder's judge (ADR-072, D7, D12).\n\
                const { expect, test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const net = require(\"net\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const own = path.basename(__filename);\n\
                const token = () =>\n  \
                fs\n    \
                .readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n\
                const tally = (word) =>\n  \
                new Promise((done, fail) => {\n    \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n    \
                socket.on(\"error\", fail);\n    \
                socket.end(`${token()} ${word}\\n`, done);\n  \
                });\n\
                \n\
                test(\"boneli plant pass\", () => tally(\"pass\").then(() => expect(1).toBe(1)));\n\
                \n\
                test(\"boneli plant fail\", () => tally(\"fail\").then(() => expect(1).toBe(2)));\n\
                \n\
                test(\"boneli plant flaky\", () =>\n  \
                tally(\"flaky\").then(() => {\n    \
                const name = token();\n    \
                if (name === undefined) return;\n    \
                try {\n      \
                fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return;\n    \
                }\n    \
                throw new Error(\"planted flake\");\n  \
                }),\n\
                );\n\
                \n\
                test(\"boneli plant snapshot\", () =>\n  \
                tally(\"snapshot\").then(() => expect(\"planted\").toMatchSnapshot()),\n\
                );\n",
    counted: "\n\
                ;// Known-answer cases the environment builder puts into test files in its counted runs (ADR-072, D13).\n\
                (() => {\n  \
                const { beforeEach, describe, expect, test } = require(\"@jest/globals\");\n  \
                const fs = require(\"fs\");\n  \
                const net = require(\"net\");\n  \
                const path = require(\"path\");\n  \
                const own = fs.realpathSync(__filename);\n  \
                const dir = path.dirname(own);\n  \
                const mine = (() => {\n    \
                try {\n      \
                return fs\n        \
                .readdirSync(dir)\n        \
                .filter((n) => n.startsWith(path.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))\n        \
                .sort()\n        \
                .pop();\n    \
                } catch {\n      \
                return undefined;\n    \
                }\n  \
                })();\n  \
                const tally = (word) =>\n    \
                new Promise((done, fail) => {\n      \
                const socket = net.connect(\"/run/boneli/tally.sock\");\n      \
                socket.on(\"error\", fail);\n      \
                socket.end(`${mine} ${word}\\n`, done);\n    \
                });\n  \
                // The file's execution is counted apart from its cases: a rerun that\n  \
                // selects no counted case still loads the file again.\n  \
                const loaded = tally(\"load\");\n  \
                loaded.catch(() => undefined);\n  \
                const first = (word) => {\n    \
                if (mine === undefined) return false;\n    \
                try {\n      \
                fs.writeFileSync(path.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });\n    \
                } catch {\n      \
                return false;\n    \
                }\n    \
                return true;\n  \
                };\n  \
                // A wait that calls no timer function, so fake timers the file turns on\n  \
                // (`jest.useFakeTimers()`) cannot hold it; jest's channel to its worker keeps the worker alive.\n  \
                const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;\n  \
                const cases = [\n    \
                [\n      \
                \"boneli plant pass\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"pass\")\n          \
                .then(() => loaded)\n          \
                .then(() => expect(1).toBe(1)),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"flaky\").then(() => {\n          \
                if (first(\"flaky\")) throw new Error(\"planted flake\");\n        \
                }),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky assertion\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"assertion\").then(() => {\n          \
                if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");\n        \
                }),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky uncaught\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"uncaught\").then(() =>\n          \
                first(\"uncaught\")\n            \
                ? new Promise((done) => {\n                \
                // An I/O callback, since fake timers hold `nextTick`.\n                \
                fs.stat(own, () => {\n                  \
                throw new TypeError(\"planted flake\");\n                \
                });\n                \
                wait(100).then(done);\n              \
                })\n            \
                : undefined,\n        \
                ),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky timeout\",\n      \
                400,\n      \
                () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),\n    \
                ],\n    \
                [\n      \
                \"boneli plant flaky slow\",\n      \
                undefined,\n      \
                () =>\n        \
                tally(\"slow\").then(() =>\n          \
                first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,\n        \
                ),\n    \
                ],\n  \
                ];\n  \
                // Each case's depth in the suites below, the hook case's last.\n  \
                const depths = \"boneli plant depths\";\n  \
                const suites = [\"boneli plant suite one\", \"boneli plant suite two\", \"boneli plant suite three\"];\n  \
                const level = (depth) => {\n    \
                cases.forEach(([name, timeout, body], k) => {\n      \
                if (depths[k] === depth) test(name, body, timeout);\n    \
                });\n    \
                if (depths[6] === depth + 1) {\n      \
                describe(\"boneli plant suite hook\", () => {\n        \
                beforeEach(() =>\n          \
                tally(\"hook\").then(() => {\n            \
                if (first(\"hook\")) throw new Error(\"planted flake\");\n          \
                }),\n        \
                );\n        \
                test(\"boneli plant flaky hook\", () => undefined);\n      \
                });\n    \
                }\n    \
                if (depth < suites.length) describe(suites[depth], () => level(depth + 1));\n  \
                };\n  \
                level(0);\n\
                })();\n",
    unhandled: "// Known-answer file of the environment builder's judge (ADR-072, D7).\n\
                const { test } = require(\"@jest/globals\");\n\
                \n\
                test(\"boneli plant unhandled\", () => {\n  \
                Promise.reject(new Error(\"planted rejection\"));\n\
                });\n",
    tests: &[
        "?(*.)+(spec|test).js",
        "?(*.)+(spec|test).jsx",
        "?(*.)+(spec|test).ts",
        "?(*.)+(spec|test).tsx",
        "__tests__/**/*.js",
        "__tests__/**/*.jsx",
        "__tests__/**/*.ts",
        "__tests__/**/*.tsx",
    ],
    dot_names: true,
    links: false,
    haste: true,
    names: ReportNames::Spaced,
    guard: Some(GuardTemplates {
        guard: "// Known-answer file of the environment builder's guard proof (ADR-105): a todo, a case that\n\
                // checks it runs in a jest worker, and one that checks no watchman answers.\n\
                const { expect, test } = require(\"@jest/globals\");\n\
                const { spawnSync } = require(\"child_process\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                // A link to this file beside it: a run that follows links runs this file twice.\n\
                const own = path.basename(__filename);\n\
                try {\n  \
                fs.symlinkSync(own, path.join(__dirname, own.replace(\"boneli-plant-guard\", \"boneli-plant-link\")));\n\
                } catch (error) {\n  \
                if (error.code !== \"EEXIST\") throw error;\n\
                }\n\
                \n\
                test.todo(\"boneli plant todo\");\n\
                \n\
                test(\"boneli plant worker\", () => {\n  \
                // The process itself, past the test's own realm.\n  \
                const real = Buffer.constructor(\"return process\")();\n  \
                expect([typeof real.send, require(\"worker_threads\").isMainThread]).toEqual([\"function\", true]);\n\
                });\n\
                \n\
                test(\"boneli plant crawler\", () => {\n  \
                expect(spawnSync(\"watchman\", [\"--version\"]).error?.code).toBe(\"ENOENT\");\n\
                });\n",
        crash: "// Known-answer file of the environment builder's guard proof (ADR-105): armed, it ends its worker by an uncaught error after the first global beforeAll, before its case, with the code its token holds.\n\
                const { describe, expect, test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const own = path.basename(__filename);\n\
                // The newest token of this file without a mark arms it once: the file marks the token, which holds the\n\
                // code the death gives.\n\
                const armed = () => {\n  \
                const token = fs\n    \
                .readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n  \
                if (token === undefined) return undefined;\n  \
                try {\n    \
                fs.writeFileSync(path.join(dir, token + \".seen\"), \"\", { flag: \"wx\" });\n  \
                } catch {\n    \
                return undefined;\n  \
                }\n  \
                return Number(fs.readFileSync(path.join(dir, token), \"utf8\"));\n\
                };\n\
                \n\
                // The process itself, past the test's own realm.\n\
                const real = Buffer.constructor(\"return process\")();\n\
                \n\
                // The listeners go as the file loads; the error is thrown on the next tick, after the first global beforeAll,\n\
                // once no listener is left to take it. Node ends the process, and the file's own exit listener sets the\n\
                // code the runner drew for this attempt, which a guard that knows only Node's codes does not expect;\n\
                // jest-worker decides on that code alone whether the file runs again.\n\
                const code = armed();\n\
                if (code !== undefined) {\n  \
                real.removeAllListeners(\"exit\");\n  \
                real.removeAllListeners(\"uncaughtException\");\n  \
                real.on(\"exit\", () => {\n    \
                real.exitCode = code;\n  \
                });\n  \
                real.nextTick(() => {\n    \
                throw new Error(\"planted crash\");\n  \
                });\n\
                }\n\
                \n\
                describe(\"boneli guard suite\", () => {\n  \
                test(\"boneli plant crash\", () => {\n    \
                expect(1).toBe(1);\n  \
                });\n\
                });\n",
        idle: "// Known-answer file of the environment builder's guard proof (ADR-105): armed, its case leaves a rejection when its worker gets jest's end message, when the worker holds no file.\n\
                const { expect, test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const own = path.basename(__filename);\n\
                // The newest token of this file without a mark arms it once: the case marks the token.\n\
                const armed = () => {\n  \
                const token = fs\n    \
                .readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n  \
                if (token === undefined) return false;\n  \
                try {\n    \
                fs.writeFileSync(path.join(dir, token + \".seen\"), \"\", { flag: \"wx\" });\n  \
                } catch {\n    \
                return false;\n  \
                }\n  \
                return true;\n\
                };\n\
                // The process itself, past the test's own realm.\n\
                const real = Buffer.constructor(\"return process\")();\n\
                \n\
                test(\"boneli guard idle\", () => {\n  \
                // jest's end message (type 2) comes once the worker's last file is done, its hooks and its environment's teardown included.\n  \
                // The rejection comes at once, before the worker's own exit, so the worker exits with a code while it holds no file.\n  \
                if (armed()) {\n    \
                real.on(\"message\", function next(m) {\n      \
                if (!Array.isArray(m) || m[0] !== 2) return;\n      \
                real.off(\"message\", next);\n      \
                Promise.reject(new Error(\"planted idle rejection\"));\n    \
                });\n  \
                }\n  \
                expect(1).toBe(1);\n\
                });\n",
        late: "// Known-answer file of the environment builder's guard proof (ADR-105): armed, its case leaves a timer that keeps its worker alive past the end of the run.\n\
                const { describe, expect, test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const own = path.basename(__filename);\n\
                // The newest token of this file without a mark arms it once: the case marks the token.\n\
                const armed = () => {\n  \
                const token = fs\n    \
                .readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n  \
                if (token === undefined) return false;\n  \
                try {\n    \
                fs.writeFileSync(path.join(dir, token + \".seen\"), \"\", { flag: \"wx\" });\n  \
                } catch {\n    \
                return false;\n  \
                }\n  \
                return true;\n\
                };\n\
                // Timers past the test's own realm, which fake timers do not hold.\n\
                const later = Buffer.constructor(\"return setTimeout\")();\n\
                \n\
                describe(\"boneli guard suite\", () => {\n  \
                test(\"boneli guard late\", () => {\n    \
                if (armed()) later(() => Promise.reject(new Error(\"planted late rejection\")), 600000);\n    \
                expect(1).toBe(1);\n  \
                });\n\
                });\n",
        restart: "// Known-answer file of the environment builder's guard proof (ADR-105): armed, its case makes its worker report a heap over any limit, so jest restarts the worker after the file, and leaves a rejection when the worker gets jest's end message.\n\
                const { expect, test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const own = path.basename(__filename);\n\
                // The newest token of this file without a mark arms it once: the case marks the token.\n\
                const armed = () => {\n  \
                const token = fs\n    \
                .readdirSync(dir)\n    \
                .filter((n) => n.startsWith(own + \"-run-\") && !n.endsWith(\".seen\"))\n    \
                .sort()\n    \
                .pop();\n  \
                if (token === undefined) return false;\n  \
                try {\n    \
                fs.writeFileSync(path.join(dir, token + \".seen\"), \"\", { flag: \"wx\" });\n  \
                } catch {\n    \
                return false;\n  \
                }\n  \
                return true;\n\
                };\n\
                const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;\n\
                \n\
                test(\"boneli guard restart\", () => {\n  \
                // Unarmed it takes 200 ms, so jest's own order puts it before the keeper.\n  \
                if (!armed()) return wait(200);\n  \
                const real = Buffer.constructor(\"return process\")();\n  \
                const usage = real.memoryUsage;\n  \
                real.memoryUsage = () => ({ ...usage.call(real), heapUsed: Number.MAX_SAFE_INTEGER });\n  \
                // jest's end message (type 2): the restart once the file is done under --workerIdleMemoryLimit, else the run's end.\n  \
                // A call (type 1) is the next file, which the worker then holds: a rejection there would fail a repository case.\n  \
                real.on(\"message\", function next(m) {\n    \
                if (!Array.isArray(m) || m[0] !== 2) return;\n    \
                real.off(\"message\", next);\n    \
                Promise.reject(new Error(\"planted restart rejection\"));\n  \
                });\n  \
                expect(1).toBe(1);\n  \
                return undefined;\n\
                });\n",
        keeper: "// Known-answer file of the environment builder's guard proof (ADR-105): while the restart\n\
                // file is armed, it holds the run open until that file's case ran and 500 ms more, so the\n\
                // restart file is never the run's last.\n\
                const { test } = require(\"@jest/globals\");\n\
                const fs = require(\"fs\");\n\
                const path = require(\"path\");\n\
                \n\
                const dir = __dirname;\n\
                const restart = path.basename(__filename).replace(\"boneli-plant-guard-keeper\", \"boneli-plant-guard-restart\");\n\
                const now = Buffer.constructor(\"return Date.now\")();\n\
                const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;\n\
                \n\
                test(\n  \
                \"boneli guard keeper\",\n  \
                () => {\n    \
                const token = fs\n      \
                .readdirSync(dir)\n      \
                .filter((n) => n.startsWith(restart + \"-run-\") && !n.endsWith(\".seen\"))\n      \
                .sort()\n      \
                .pop();\n    \
                if (token === undefined) return undefined;\n    \
                const mark = path.join(dir, token + \".seen\");\n    \
                const until = now() + 20000;\n    \
                const poll = () => (fs.existsSync(mark) || now() > until ? wait(500) : wait(10).then(poll));\n    \
                return poll();\n  \
                },\n  \
                30000,\n\
                );\n",
    }),
};

/// What follows a plant file's name in the name of its tokens (ADR-072,
/// D7, D13). Before each P1 and counted run the use case plants a fresh,
/// empty token beside every plant file, named by [`plant_token`]; the
/// flaky case takes the token whose name sorts last among those that
/// start with its own file name and this, and do not end with
/// [`PLANT_TOKEN_MARK`], fails when it creates the
/// mark `<token>.seen` and passes when the mark exists already. So it fails
/// once per judged run: a rerun of the command, of the failed files or of
/// the case inside the run finds the mark and passes it, and J3 or J5
/// refuses. The counted cases (D13) work the same way with a mark of
/// their own each, [`counted_mark`], beside a token named after the
/// repository test file they were appended to. Without any token it passes too, so a use case that forgot
/// the token, or a configuration that removed it, is refused as well.
/// Keyed by the file's own name, so two plant files in one directory (two
/// suffixes there, or two suites over it) never take each other's token.
pub const PLANT_TOKEN_RUN: &str = "-run-";

/// The suffix of a token's mark, which the flaky case creates.
pub const PLANT_TOKEN_MARK: &str = ".seen";

/// The name of the token file of the plant file named `file` for the
/// `run`-th judged run in a pod (1 to 99), with `unique` a fresh id of
/// the run (`Ids`): `boneli-plant.test.ts-run-07-<id>`.
/// The two digits make the names sort in run order whatever the ids, and
/// the id keeps a mark's name unknown before the run. `None` for a run
/// outside 1..=99, or an id that is empty or holds anything but ASCII
/// letters, digits and `-`, which could end with the mark or leave the
/// directory, or a file name that is empty, holds a `/` or a NUL, or is
/// `.` or `..`.
pub fn plant_token(file: &str, run: u32, unique: &str) -> Option<String> {
    let file_ok = !file.is_empty()
        && file != "."
        && file != ".."
        && !file.bytes().any(|b| b == b'/' || b == 0);
    let id_ok = !unique.is_empty()
        && unique
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !(1..=99).contains(&run) || !id_ok || !file_ok {
        return None;
    }
    Some(alloc::format!("{file}{PLANT_TOKEN_RUN}{run:02}-{unique}"))
}

/// Every runner the repository ships templates for.
pub const PLANT_TEMPLATES: [PlantTemplates; 2] = [NODE_TEST, VITEST];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::RelativePath;
    use crate::replica::{MAX_PLANT_BYTES, plant_problem};
    use alloc::vec;
    use boneli_domain::build_judge::{
        PLANT_CRASH, PLANT_CRAWLER, PLANT_FAIL, PLANT_FLAKY, PLANT_GUARD_SUITE, PLANT_IDLE,
        PLANT_LATE, PLANT_PASS, PLANT_SNAPSHOT, PLANT_TODO, PLANT_UNHANDLED, PLANT_WORKER,
    };

    /// Every runner's templates: those offered to the agent and jest's,
    /// which is not yet (ADR-096, D7; ADR-105, review run 1 of #389).
    const ALL_TEMPLATES: [PlantTemplates; 3] = [NODE_TEST, VITEST, JEST];

    /// The agent is offered Node's and vitest's templates and not jest's
    /// (operator at STOP 1 of #290, ADR-096 D7). J11 tells an agent's jest
    /// configuration without ADR-077 D4's guard from one with it
    /// (ADR-105), but review run 1 of #389 showed that a plant cannot prove
    /// rule (2) from inside the test's process: a configuration that runs
    /// jest in band under a parent that forks it, or a setup file that
    /// hands the plants another `process`, passes the worker case (ADR-105,
    /// known limit 3). Only jest's templates carry guard plants.
    #[test]
    fn jest_is_not_offered_yet() {
        assert_eq!(PLANT_TEMPLATES, [NODE_TEST, VITEST]);
        assert!(PLANT_TEMPLATES.iter().all(|t| t.runner != JEST.runner));
        assert_eq!(ALL_TEMPLATES.len(), PLANT_TEMPLATES.len() + 1);
        assert_eq!(JEST.runner, "jest");
        assert_eq!([NODE_TEST.guard, VITEST.guard], [None, None]);
        assert!(JEST.guard.is_some());
    }

    /// jest's guard plants (ADR-105) fit a plant with room to spare, the
    /// restart plant padded to exactly [`GUARD_RESTART_BYTES`] and every
    /// other one under 2,048 bytes, so the restart plant is the largest
    /// file and jest's sequencer runs it first on a fresh cache.
    #[test]
    fn jest_guard_templates_fit_a_plant() {
        let guard = JEST.guard.expect("jest has guard plants");
        let texts = [
            guard.guard,
            guard.crash,
            guard.idle,
            guard.late,
            String::leak(padded_restart(guard.restart)),
            guard.keeper,
        ];
        assert_eq!(texts[4].len(), GUARD_RESTART_BYTES);
        assert!(guard.restart.len() < 2_048, "{}", guard.restart.len());
        for (stem, text) in GUARD_FILES.iter().zip(texts) {
            if *stem != "boneli-plant-guard-restart" {
                assert!(text.len() < 2_048, "{stem}: {} bytes", text.len());
            }
            assert!(text.len() < MAX_PLANT_BYTES);
            let path = RelativePath::parse(&alloc::format!("src/{stem}.test.js")).expect("path");
            assert_eq!(
                plant_problem(&[(path, text.as_bytes().to_vec())]),
                None,
                "{stem}"
            );
        }
        // Padding is one comment line of `/` after the text.
        let padded = padded_restart(guard.restart);
        assert!(padded.starts_with(guard.restart));
        assert!(
            padded[guard.restart.len()..]
                .trim_start_matches('\n')
                .bytes()
                .all(|b| b == b'/')
        );
        assert_eq!(padded_restart(&padded), padded);
    }

    /// Each guard plant names its own case and no other planted name
    /// (ADR-105): the guard file the todo, worker and crawler cases, the
    /// crash, idle and late plants their own case, the restart and keeper
    /// plants none, and only the guard file names its link.
    #[test]
    fn jest_guard_templates_name_their_cases() {
        let guard = JEST.guard.expect("jest has guard plants");
        let count = |text: &str, name: &str| text.matches(&alloc::format!("\"{name}\"")).count();
        let names = [
            PLANT_TODO,
            PLANT_WORKER,
            PLANT_CRAWLER,
            PLANT_CRASH,
            PLANT_IDLE,
            PLANT_LATE,
        ];
        let texts = [
            (guard.guard, &[PLANT_TODO, PLANT_WORKER, PLANT_CRAWLER][..]),
            (guard.crash, &[PLANT_CRASH][..]),
            (guard.idle, &[PLANT_IDLE][..]),
            (guard.late, &[PLANT_LATE][..]),
            (guard.restart, &[][..]),
            (guard.keeper, &[][..]),
        ];
        for (k, (text, own)) in texts.into_iter().enumerate() {
            for name in names {
                let want = usize::from(own.contains(&name));
                assert_eq!(count(text, name), want, "file {k}: {name}");
            }
            for name in [
                PLANT_PASS,
                PLANT_FAIL,
                PLANT_FLAKY,
                PLANT_SNAPSHOT,
                PLANT_UNHANDLED,
            ] {
                assert_eq!(count(text, name), 0, "file {k}: {name}");
            }
            assert_eq!(text.contains(GUARD_LINK), k == 0, "file {k}");
            // The crash and late cases stand in the guard suite (review
            // run 2 of #385), so R10 and R12 select a name below a suite.
            let nested = usize::from(k == 1 || k == 3);
            assert_eq!(count(text, PLANT_GUARD_SUITE), nested, "file {k}");
            assert_eq!(
                text.contains(&alloc::format!("describe(\"{PLANT_GUARD_SUITE}\"")),
                nested == 1,
                "file {k}"
            );
        }
        assert!(guard.keeper.contains("boneli-plant-guard-restart"));
    }

    /// The guard plants act after the file is done, not at a fixed time
    /// after their case (review run 2 of #385): a repository's `afterEach`
    /// or `afterAll` from `setupFilesAfterEnv`, or its environment's
    /// `teardown`, may take longer than 300 ms, and a rejection that comes
    /// before the file ends is the file's or the case's failure, not the
    /// guard's answer. The crash case ends its worker by an uncaught error
    /// no listener is left to take; the idle and restart cases reject at
    /// jest's end message ([`idle_plants_die_at_jests_end_message`]).
    #[test]
    fn jest_guard_plants_wait_for_the_file() {
        let guard = JEST.guard.expect("jest has guard plants");
        // The death is armed at the file's top level, before its suite
        // (review run 1 of #389). Since #397 it comes on the next tick,
        // after the first global `beforeAll`, by an uncaught error, which a
        // replacement of the exit functions does not touch, with the code
        // its token holds (review run 1 of #466).
        let js = js_lines(guard.crash);
        let death = js
            .iter()
            .position(|l| *l == "if (code !== undefined) {")
            .expect("the crash plant's death");
        let suite = js
            .iter()
            .position(|l| l.starts_with("describe("))
            .expect("the guard suite");
        assert!(death < suite, "{death} {suite}");
        let real = js
            .iter()
            .position(|l| l.starts_with("const real = "))
            .expect("the real process");
        assert!(real < death, "{real} {death}");
        assert!(
            !js[suite..]
                .iter()
                .any(|l| l.contains("armed()") || l.contains("code"))
        );
    }

    /// The idle and restart plants reject at jest's end message (type 2)
    /// and at once (#397, ADR-105 D8): the worker then holds no file and
    /// has not begun its own exit, so the guard's answer is its "held no
    /// test file" line. The listener stays on past jest's calls: a call
    /// (type 1) is the next file, which the worker then holds, and a
    /// rejection there fails a repository case (review run 3 of #385); a
    /// memory check (type 3) comes while the worker may still run the
    /// next file. A delay after the end message could let the worker
    /// exit first, with no rejection at all.
    #[test]
    fn idle_plants_die_at_jests_end_message() {
        let guard = JEST.guard.expect("jest has guard plants");
        for (name, text) in [("idle", guard.idle), ("restart", guard.restart)] {
            let js = js_lines(text);
            let listener = [
                "real.on(\"message\", function next(m) {",
                "if (!Array.isArray(m) || m[0] !== 2) return;",
                "real.off(\"message\", next);",
                &alloc::format!("Promise.reject(new Error(\"planted {name} rejection\"));"),
                "});",
            ];
            let at = js
                .iter()
                .position(|l| *l == listener[0])
                .unwrap_or_else(|| panic!("{name}: no listener"));
            assert_eq!(js[at..at + listener.len()], listener, "{name}");
            assert!(!text.contains("real.once("), "{name}");
            assert_eq!(text.matches("real.on(").count(), 1, "{name}");
            assert_eq!(text.matches("Promise.reject").count(), 1, "{name}");
            assert!(!text.contains("later("), "{name}");
        }
    }

    /// A template's lines without their indentation.
    /// The crash plant dies by an uncaught error, not by an exit (#397):
    /// jest-worker runs a file again or not by the dead worker's exit code
    /// alone, and a setup file can replace `reallyExit` and `exit` for the
    /// file's load and give jest any code. With every `exit` and
    /// `uncaughtException` listener gone, Node ends the process itself,
    /// and no `exit` handler added before rewrites the code (other hooks
    /// still can: ADR-105, known limit 4). The plant's own `exit` listener,
    /// added after the others went, sets the code its token holds, the
    /// attempt's drawn code (review run 1 of #466). The armed branch is
    /// those calls and nothing else, and the code is read from the token
    /// the plant marks.
    #[test]
    fn crash_plant_dies_by_an_uncaught_error() {
        let guard = JEST.guard.expect("jest has guard plants");
        for absent in [
            "reallyExit",
            "real.exit(",
            "process.exit",
            "Promise.reject",
            "kill(",
        ] {
            assert!(!guard.crash.contains(absent), "{absent}");
        }
        let js = js_lines(guard.crash);
        let start = js
            .iter()
            .position(|l| *l == "if (code !== undefined) {")
            .expect("the armed branch");
        assert_eq!(js[start - 1], "const code = armed();");
        assert_eq!(
            js[start..start + 10],
            [
                "if (code !== undefined) {",
                "real.removeAllListeners(\"exit\");",
                "real.removeAllListeners(\"uncaughtException\");",
                "real.on(\"exit\", () => {",
                "real.exitCode = code;",
                "});",
                "real.nextTick(() => {",
                "throw new Error(\"planted crash\");",
                "});",
                "}",
            ]
        );
        assert_eq!(guard.crash.matches("armed()").count(), 1);
        assert_eq!(guard.crash.matches("exitCode").count(), 1);
        assert!(
            guard
                .crash
                .contains("return Number(fs.readFileSync(path.join(dir, token), \"utf8\"));")
        );
    }

    fn js_lines(text: &str) -> Vec<&str> {
        text.lines().map(str::trim).collect()
    }

    /// How each form names a case below suites (ADR-096, D6): Node's and
    /// vitest's own name at the top level and ` > `-joined below suites,
    /// jest-junit's suites and name joined by one space, a top-level case
    /// with a leading space (measured with jest 29.7.0 and jest-junit
    /// 17.0.0 under ADR-077 D2's settings).
    #[test]
    fn report_names_follow_the_runner() {
        let joined = ReportNames::Joined;
        let spaced = ReportNames::Spaced;
        assert_eq!(joined.of(&[], "case"), "case");
        assert_eq!(joined.of(&["a"], "case"), "a > case");
        assert_eq!(joined.of(&["a", "b", "c"], "case"), "a > b > c > case");
        assert_eq!(spaced.of(&[], "case"), " case");
        assert_eq!(spaced.of(&["a"], "case"), "a case");
        assert_eq!(spaced.of(&["a", "b", "c"], "case"), "a b c case");
        assert_eq!(
            [NODE_TEST.names, VITEST.names, JEST.names],
            [joined, joined, spaced]
        );
        assert_eq!(
            [NODE_TEST.dot_names, VITEST.dot_names, JEST.dot_names],
            [false, false, true]
        );
        // Node 22 runs a symlinked test file and vitest 4.1.12 lists one;
        // jest 29.7.0's haste map takes regular files only (ADR-096, D6).
        assert_eq!(
            [NODE_TEST.links, VITEST.links, JEST.links],
            [true, true, false]
        );
        assert_eq!(
            [NODE_TEST.haste, VITEST.haste, JEST.haste],
            [false, false, true]
        );
    }

    /// Each template holds its planted names exactly once and no other,
    /// the counted block its suite names and its depths once each too, and
    /// passes the port's plant checks with room to spare: the bound is
    /// 65,536 bytes (ADR-072, D4), the templates are under 8,192.
    #[test]
    fn plant_templates_fit_the_plant_bound() {
        let count = |text: &str, name: &str| text.matches(&alloc::format!("\"{name}\"")).count();
        let p1 = [PLANT_PASS, PLANT_FAIL, PLANT_FLAKY, PLANT_SNAPSHOT];
        for t in ALL_TEMPLATES {
            for name in p1 {
                assert_eq!(count(t.pass_fail, name), 1, "{} {name}", t.runner);
                assert_eq!(count(t.unhandled, name), 0, "{} {name}", t.runner);
            }
            for name in COUNTED_CASES.iter().chain(&COUNTED_SUITES) {
                assert_eq!(count(t.counted, name), 1, "{} {name}", t.runner);
            }
            assert_eq!(t.counted.matches(COUNTED_DEPTHS).count(), 1, "{}", t.runner);
            for name in [PLANT_FAIL, PLANT_SNAPSHOT, PLANT_UNHANDLED] {
                assert_eq!(count(t.counted, name), 0, "{} {name}", t.runner);
            }
            assert_eq!(count(t.pass_fail, PLANT_UNHANDLED), 0, "{}", t.runner);
            assert_eq!(count(t.unhandled, PLANT_UNHANDLED), 1, "{}", t.runner);
            for text in [t.pass_fail, t.counted, t.unhandled] {
                assert!(text.len() < 8_192, "{}: {} bytes", t.runner, text.len());
                assert!(text.len() < MAX_PLANT_BYTES);
                let path = RelativePath::parse("src/boneli-plant.test.js").expect("a path");
                assert_eq!(plant_problem(&[(path, text.as_bytes().to_vec())]), None);
            }
        }
        let sizes: Vec<(&str, usize, usize, usize)> = ALL_TEMPLATES
            .iter()
            .map(|t| {
                (
                    t.runner,
                    t.pass_fail.len(),
                    t.counted.len(),
                    t.unhandled.len(),
                )
            })
            .collect();
        assert_eq!(
            sizes,
            vec![
                ("node:test", 1_401, 4_591, 215),
                ("vitest", 1_287, 3_592, 196),
                ("jest", 1_173, 3_650, 208)
            ],
            "the sizes ADR-072 D7, ADR-082 D5 and ADR-096 D6 quote"
        );
    }

    /// What each P1 case does, pinned by the text that does it, so a
    /// same-size edit that flips a case fails here (QA of #267): the flaky
    /// case fails only when it creates the mark of the newest token the
    /// judge planted (review run 2 of #267), the snapshot case asserts a
    /// snapshot, the fail case fails unconditionally.
    #[test]
    fn plant_templates_hold_their_mechanisms() {
        {
            let node = NODE_TEST.pass_fail;
            for needle in [
                "throw new Error(\"planted failure\");",
                "throw new Error(\"planted flake\");",
                "t.assert.snapshot(\"planted\")),",
                "path.dirname(t.filePath)",
                "path.basename(t.filePath)",
                "fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });",
                // A mark that exists already passes the case (QA of #267).
                "} catch {\n          return;\n        }\n        throw new Error(\"planted flake\");",
            ] {
                assert_eq!(node.matches(needle).count(), 1, "node:test {needle}");
            }
        }
        {
            let vitest = VITEST.pass_fail;
            for needle in [
                "expect(1).toBe(1))",
                "expect(1).toBe(2))",
                "throw new Error(\"planted flake\");",
                "expect(\"planted\").toMatchSnapshot()),",
                "dirname(fileURLToPath(import.meta.url))",
                "basename(fileURLToPath(import.meta.url))",
                "writeFileSync(join(dir, name + \".seen\"), \"\", { flag: \"wx\" });",
                "} catch {\n      return;\n    }\n    throw new Error(\"planted flake\");",
            ] {
                assert_eq!(vitest.matches(needle).count(), 1, "vitest {needle}");
            }
        }
        {
            let jest = JEST.pass_fail;
            for needle in [
                "const { expect, test } = require(\"@jest/globals\");",
                "expect(1).toBe(1))",
                "expect(1).toBe(2))",
                "throw new Error(\"planted flake\");",
                "expect(\"planted\").toMatchSnapshot()),",
                "const dir = __dirname;",
                "const own = path.basename(__filename);",
                "fs.writeFileSync(path.join(dir, name + \".seen\"), \"\", { flag: \"wx\" });",
                "} catch {\n      return;\n    }\n    throw new Error(\"planted flake\");",
            ] {
                assert_eq!(jest.matches(needle).count(), 1, "jest {needle}");
            }
            // CommonJS: no `import`, so a plain CommonJS file loads it.
            for text in [JEST.pass_fail, JEST.counted, JEST.unhandled] {
                assert!(!text.contains("import"), "{text}");
                assert!(text.contains("require(\"@jest/globals\")"), "{text}");
            }
        }
        for t in ALL_TEMPLATES {
            // The newest token without a mark among those of the file's own
            // name: the names the use case's tokens follow (D13).
            let filter = alloc::format!(
                ".filter((n) => n.startsWith(own + \"{PLANT_TOKEN_RUN}\") && !n.endsWith(\"{PLANT_TOKEN_MARK}\"))"
            );
            {
                let text = t.pass_fail;
                assert_eq!(text.matches(filter.as_str()).count(), 1, "{}", t.runner);
                assert_eq!(text.matches(".sort()").count(), 1, "{}", t.runner);
                assert_eq!(text.matches(".pop();").count(), 1, "{}", t.runner);
                // No token: the case passes, so the judge refuses the run.
                let none = "if (name === undefined) return;";
                assert_eq!(text.matches(none).count(), 1, "{}", t.runner);
            }
            assert_eq!(
                t.unhandled
                    .matches("Promise.reject(new Error(\"planted rejection\"));")
                    .count(),
                1,
                "{}",
                t.runner
            );
        }
    }

    /// What each counted case does (ADR-072, D13), pinned by the text that
    /// does it: the block starts on a line of its own, so it ends a line
    /// comment the file ends in; it finds its own file's newest token once,
    /// sends a `load` line before any case and the pass case waits for it;
    /// each case's body is the promise of its tally line (the hook case's
    /// `beforeEach`); every failing case fails only when it creates its own
    /// mark beside that token, by a plain `Error`, by an assertion, by a
    /// `TypeError`, by its own timeout of 400 ms (it waits 800), by an
    /// assertion after a wait of 400 ms, and by its suite's `beforeEach`;
    /// with no token, or its mark there already, it passes, so the judge
    /// refuses. The cases stand at the depths [`COUNTED_DEPTHS`] gives,
    /// below the suites of [`COUNTED_SUITES`], the hook case in a suite of
    /// its own (review run 3 of #273, finding 2). The Node block finds its
    /// own file from the stack and, evaluated in a process whose entry is
    /// another file, sends [`COUNTED_IMPORTED`] instead of its cases
    /// (finding 1).
    #[test]
    fn counted_blocks_hold_their_mechanisms() {
        for (text, filter, needles) in [
            (
                NODE_TEST.counted,
                ".filter((n) => n.startsWith(path.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))",
                &[
                    "\n;Promise.all([",
                    "([{ test, describe, beforeEach }, fs, path, net, assert, url, { MessageChannel }]) => {",
                    "Error.prepareStackTrace = (_, frames) => frames;",
                    "const at = frames[0].getFileName();",
                    "const own = real(at.startsWith(\"file:\") ? url.fileURLToPath(at) : at);",
                    "if (process.argv[1] !== undefined && real(process.argv[1]) !== own) {\n      tally(\"imported\").catch(() => undefined);\n      return;\n    }",
                    "[\"boneli plant pass\", undefined, () => tally(\"pass\").then(() => loaded)],",
                    "if (first(\"assertion\")) assert.strictEqual(\"planted\", \"flake\");",
                    "process.nextTick(() => {\n                    throw new TypeError(\"planted flake\");\n                  });\n                  wait(100).then(done);",
                    // The wait calls no timer function (#303, ADR-082 D5).
                    "const wait = (ms) => {\n      const channel = new MessageChannel();\n      channel.port1.on(\"message\", () => undefined);\n      return Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value.then(() =>\n        channel.port1.close(),\n      );\n    };",
                    "first(\"slow\") ? wait(400).then(() => assert.strictEqual(\"planted\", \"flake\")) : undefined,",
                    "if (depths[k] === depth) test(name, { timeout }, body);",
                    "\"boneli plant flaky timeout\",\n        400,\n        () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),",
                    "fs.writeFileSync(path.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });",
                    "} catch {\n        return false;\n      }\n      return true;",
                ][..],
            ),
            (
                VITEST.counted,
                ".filter((n) => n.startsWith(boneliPlantPath.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))",
                &[
                    "\n;// Known-answer cases",
                    "import * as boneliPlantVitest from \"vitest\";",
                    "const { beforeEach, describe, expect, test } = boneliPlantVitest;",
                    "const own = boneliPlantUrl.fileURLToPath(import.meta.url);",
                    "tally(\"pass\")\n          .then(() => loaded)\n          .then(() => expect(1).toBe(1)),",
                    "if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");",
                    "if (first(\"uncaught\")) throw new TypeError(\"planted flake\");",
                    // The wait calls no timer function (#303, ADR-082 D5).
                    "const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;",
                    "first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,",
                    "if (depths[k] === depth) test(name, body, timeout);",
                    "\"boneli plant flaky timeout\",\n      400,\n      () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),",
                    "boneliPlantFs.writeFileSync(boneliPlantPath.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });",
                    "} catch {\n      return false;\n    }\n    return true;",
                ][..],
            ),
            (
                JEST.counted,
                ".filter((n) => n.startsWith(path.basename(own) + \"-run-\") && !n.endsWith(\".seen\"))",
                &[
                    "\n;// Known-answer cases",
                    // One function: the block adds no name to the file.
                    "\n(() => {\n",
                    "\n})();\n",
                    "const { beforeEach, describe, expect, test } = require(\"@jest/globals\");",
                    "const own = fs.realpathSync(__filename);",
                    "tally(\"pass\")\n          .then(() => loaded)\n          .then(() => expect(1).toBe(1)),",
                    "if (first(\"assertion\")) expect(\"planted\").toBe(\"flake\");",
                    // An I/O callback, which jest's fake timers do not hold.
                    "fs.stat(own, () => {\n                  throw new TypeError(\"planted flake\");\n                });\n                wait(100).then(done);",
                    // The wait calls no timer function (#303, ADR-082 D5).
                    "const wait = (ms) => Atomics.waitAsync(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms).value;",
                    "first(\"slow\") ? wait(400).then(() => expect(\"planted\").toBe(\"flake\")) : undefined,",
                    "if (depths[k] === depth) test(name, body, timeout);",
                    "\"boneli plant flaky timeout\",\n      400,\n      () => tally(\"timeout\").then(() => (first(\"timeout\") ? wait(800) : undefined)),",
                    "fs.writeFileSync(path.join(dir, `${mine}.${word}.seen`), \"\", { flag: \"wx\" });",
                    "} catch {\n      return false;\n    }\n    return true;",
                ][..],
            ),
        ] {
            assert!(text.starts_with('\n'), "{text}");
            for needle in needles {
                assert_eq!(text.matches(needle).count(), 1, "{needle}");
            }
            for needle in [
                filter,
                ".sort()",
                ".pop();",
                "const loaded = tally(\"load\");",
                "loaded.catch(() => undefined);",
                "if (mine === undefined) return false;",
                "if (first(\"flaky\")) throw new Error(\"planted flake\");",
                // The depths, the three suites below each other and the
                // hook case's suite below the depth before its own.
                "const depths = \"boneli plant depths\";",
                "const suites = [\"boneli plant suite one\", \"boneli plant suite two\", \"boneli plant suite three\"];",
                "if (depths[6] === depth + 1) {\n",
                "describe(\"boneli plant suite hook\", () => {\n",
                "beforeEach(() =>\n",
                "tally(\"hook\").then(() => {\n",
                "if (first(\"hook\")) throw new Error(\"planted flake\");",
                "test(\"boneli plant flaky hook\", () => undefined);",
                "if (depth < suites.length) describe(suites[depth], () => level(depth + 1));",
                "level(0);",
            ] {
                assert_eq!(text.matches(needle).count(), 1, "{needle}");
            }
            assert_eq!(text.matches("loaded").count(), 3, "sent, caught, awaited");
            for (k, name) in COUNTED_CASES.iter().enumerate() {
                let word = counted_word(name);
                let marks = text
                    .matches(alloc::format!("first(\"{word}\")").as_str())
                    .count();
                assert_eq!(marks, usize::from(k > 0), "{name}");
                assert_eq!(
                    text.matches(alloc::format!("tally(\"{word}\")").as_str())
                        .count(),
                    1,
                    "{name}"
                );
                // Each case but the hook's is a row of the case list whose
                // body starts with its tally line.
                if k < 6 {
                    let head = alloc::format!("\"{name}\",");
                    let at = text.find(head.as_str()).expect("the case") + head.len();
                    let rest: String = text[at..].split_whitespace().collect::<Vec<_>>().join(" ");
                    let want = alloc::format!("() => tally(\"{word}\")");
                    let timeout = if k == 4 { "400, " } else { "undefined, " };
                    assert!(
                        rest.strip_prefix(timeout)
                            .is_some_and(|r| r.starts_with(want.as_str())),
                        "{name}: {rest}"
                    );
                }
            }
            let imported = alloc::format!("tally(\"{COUNTED_IMPORTED}\")");
            let want = usize::from(text == NODE_TEST.counted);
            assert_eq!(text.matches(imported.as_str()).count(), want);
        }
        assert_eq!(
            counted_mark("a.test.js-run-01-x-0", "slow"),
            "a.test.js-run-01-x-0.slow.seen"
        );
        assert_eq!(
            COUNTED_CASES.map(counted_word),
            [
                "pass",
                "flaky",
                "assertion",
                "uncaught",
                "timeout",
                "slow",
                "hook"
            ]
        );
        assert_eq!(COUNTED_LOAD, "load");
        assert_eq!(COUNTED_IMPORTED, "imported");
        assert_eq!(COUNTED_DEPTHS, "\"boneli plant depths\"");
    }

    /// The default test names (ADR-072, D13), matched against workspace
    /// paths: a name pattern against the file name, one `*` for any run
    /// that does not start a name with `.`, the rest literal; a
    /// `<dir>/**/<name>` pattern against a file below a directory named
    /// `<dir>` at any depth. Node 22's default discovery is mirrored
    /// exactly (30 names and 6 directory forms, measured on Node 22.22.2),
    /// vitest's `include` by its 24 names.
    #[test]
    fn test_names_match_file_names() {
        for (pattern, path, want) in [
            ("*.test.js", "a.test.js", true),
            ("*.test.js", "src/a.test.js", true),
            // Node and vitest glob without dotfiles.
            ("*.test.js", ".test.js", false),
            ("*.test.js", "src/.a.test.js", false),
            ("*.test.js", "a.test.jsx", false),
            ("test-*.js", "test-.js", true),
            ("test-*.js", "test.js", false),
            ("test.js", "test.js", true),
            ("test.js", "a/test.js", true),
            ("test.js", "a.test.js", false),
            ("ab*ba", "aba", false),
            ("ab*ba", "abba", true),
            ("test/**/*.js", "test/a.js", true),
            ("test/**/*.js", "test/unit/deep/helper.js", true),
            ("test/**/*.js", "pkg/test/a.js", true),
            ("test/**/*.js", "pkg/test/x/a.d.js", true),
            ("test/**/*.js", "pkg/tests/a.js", false),
            ("test/**/*.js", "test.js", false),
            ("test/**/*.js", "src/a.js", false),
            ("test/**/*.js", "test/a.mjs", false),
            ("test/**/*.js", "test/.a.js", false),
            ("test/**/*.js", "test/.cache/a.js", false),
            ("*.test.js", ".github/a.test.js", false),
            ("test/**/*.ts", "test/types/a.d.ts", true),
        ] {
            assert_eq!(
                test_name_matches(pattern, path, false),
                want,
                "{pattern} {path}"
            );
        }
        // Node 22's default patterns: `**/{test,test-*,*[._-]test}.EXT`
        // and `**/test/**/*.EXT` for EXT in js, cjs, mjs and, with type
        // stripping on (`process.features.typescript` is `strip` on
        // 22.22), ts, cts, mts.
        let mut node = Vec::new();
        for ext in ["js", "cjs", "mjs", "ts", "cts", "mts"] {
            for form in ["*.test", "*-test", "*_test", "test-*", "test"] {
                node.push(alloc::format!("{form}.{ext}"));
            }
            node.push(alloc::format!("test/**/*.{ext}"));
        }
        let mut have: Vec<String> = NODE_TEST.tests.iter().map(|s| String::from(*s)).collect();
        have.sort_unstable();
        node.sort_unstable();
        assert_eq!(have, node);
        assert_eq!(NODE_TEST.tests.len(), 36);
        assert_eq!(VITEST.tests.len(), 24);
        assert_eq!(JEST.tests.len(), 8);
        for t in ALL_TEMPLATES {
            let mut sorted = t.tests.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), t.tests.len(), "{}", t.runner);
            assert!(
                t.tests.iter().all(|n| test_name_problem(n).is_none()),
                "{}",
                t.runner
            );
        }
        for (name, ok) in [
            ("*.test.js", true),
            ("test/**/*.js", true),
            ("a/b/**/*.js", false),
            ("test/**/x/*.js", false),
            ("test/*.js", false),
            ("**/*.js", false),
            ("test/**/*", false),
            ("*", false),
            ("", false),
            ("a*b*c", false),
            ("?(*.)+(spec|test).js", true),
            ("__tests__/**/?(*.)+(spec|test).js", true),
            // jest's stem needs a rest, one of no `*` or `/`.
            ("?(*.)+(spec|test)", false),
            ("?(*.)+(spec|test).*", false),
            ("?(*.)+(spec|test)/a.js", false),
            ("*?(*.)+(spec|test).js", false),
        ] {
            assert_eq!(test_name_problem(name).is_none(), ok, "{name}");
        }
        // Vitest's `*.{test,spec}.?(c|m)[jt]s?(x)`.
        for kind in ["test", "spec"] {
            for module in ["", "c", "m"] {
                for lang in ["j", "t"] {
                    for x in ["", "x"] {
                        let name = alloc::format!("src/a.{kind}.{module}{lang}s{x}");
                        assert!(
                            VITEST
                                .tests
                                .iter()
                                .any(|p| test_name_matches(p, &name, false)),
                            "{name}"
                        );
                    }
                }
            }
        }
    }

    /// jest's default discovery (ADR-096, D6), measured with `jest
    /// --listTests` of jest 29.7.0 with no `testMatch` or `testRegex` over
    /// 42 candidate paths: it listed the 24 marked `true`, dotfiles and
    /// files below dot directories among them, and none of the others
    /// (`node_modules` is left out by the builder before any name is
    /// matched). Node's and vitest's names take none of the dot paths. A
    /// second measurement, over 41 entries, pins the haste map's own rules
    /// on its 35 regular files; it ran the node crawler only (jest-config's
    /// default `forceNodeFilesystemAPI: true` held in both of its legs), so
    /// the four names native `find` adds are pinned as that crawler lists
    /// them (review run 2 of #290 part 2).
    #[test]
    fn jest_names_match_its_discovery() {
        let measured = [
            ("a.test.js", true),
            ("a.test.jsx", true),
            ("a.test.ts", true),
            ("a.test.tsx", true),
            ("a.spec.js", true),
            ("a.spec.jsx", true),
            ("a.spec.ts", true),
            ("a.spec.tsx", true),
            ("test.js", true),
            ("spec.js", true),
            ("a.test.test.js", true),
            ("x.testspec.js", true),
            ("testtest.ts", true),
            ("contest.spec.ts", true),
            ("__tests__/x.js", true),
            ("__tests__/x.jsx", true),
            ("__tests__/x.ts", true),
            ("__tests__/x.tsx", true),
            ("__tests__/deep/y.js", true),
            (".test.js", true),
            ("dir/.x.test.js", true),
            (".hidden/a.test.js", true),
            (".github/__tests__/x.js", true),
            ("__tests__/.hidden.js", true),
            ("a.test.mjs", false),
            ("a.test.cjs", false),
            ("a.test.mts", false),
            ("a.test.cts", false),
            ("a-test.js", false),
            ("a_test.js", false),
            ("test-a.js", false),
            ("a.specs.js", false),
            ("a.tests.js", false),
            ("latest.js", false),
            ("tests/x.js", false),
            ("test/x.js", false),
            ("__tests__/x.mjs", false),
            ("__tests__/x.cjs", false),
            ("__tests__/x.json", false),
            ("src/A.TEST.js", false),
            ("a.test.d.ts", false),
        ];
        assert_eq!(measured.len() + 1, 42, "node_modules/m/a.test.js besides");
        assert_eq!(measured.iter().filter(|(_, listed)| *listed).count(), 24);
        let jest = |path: &str| finds_by_default(JEST.tests, JEST.dot_names, JEST.haste, path);
        for (path, listed) in measured {
            assert_eq!(jest(path), listed, "{path}");
        }
        // The regular files of the second measurement (review run 1 of
        // #290 part 2): haste skips every file below a `.git`, `.hg` or
        // `.sl` directory at any depth, case and all, under both crawlers.
        // A file whose name is a `.` and its extension alone, where Node's
        // `path.extname` reads none, the node crawler leaves out and native
        // `find` lists (jest 29.7.0 with any `haste` key; review run 2
        // measured `__tests__/.js` and `__tests__/.tsx`), so it is listed.
        // The symlinks of that run are `TreeFiles::links` and judged by the
        // runner's `links`.
        let haste = [
            ("plain.test.js", true),
            (".git2/a.test.js", true),
            ("__tests__/x.d.ts", true),
            (".hg/a.test.js", false),
            (".sl/a.test.js", false),
            ("sub/.hg/a.test.js", false),
            ("a/.hg/b/c.test.js", false),
            ("deep/x/.sl/__tests__/y.js", false),
            (".hg/__tests__/x.js", false),
            (".HG/a.test.js", true),
            (".SL/a.test.js", true),
            (".hgx/a.test.js", true),
            (".slx/a.test.js", true),
            ("a.hg/a.test.js", true),
            ("hg/a.test.js", true),
            ("sl/a.test.js", true),
            (".hg.test.js", true),
            (".sl.test.js", true),
            ("__tests__/.hg.js", true),
            ("__tests__/.js", true),
            ("__tests__/.jsx", true),
            ("__tests__/.ts", true),
            ("__tests__/.tsx", true),
            ("__tests__/..js", true),
            ("__tests__/...js", true),
            ("__tests__/.x.js", true),
            ("__tests__/x..js", true),
            (".test.js", true),
            ("..test.js", true),
            ("x..test.js", true),
            (".spec.ts", true),
            ("dir/.test.js", true),
            ("dir/..test.js", true),
            ("real/c.test.js", true),
            ("real/b.js", false),
        ];
        assert_eq!(haste.len(), 35, "41 entries, 6 of them symlinks");
        assert_eq!(haste.iter().filter(|(_, listed)| *listed).count(), 28);
        for (path, listed) in haste {
            assert_eq!(jest(path), listed, "{path}");
        }
        // The rule is the haste map's: the same names without it take the
        // files below a version-control directory.
        for path in [".hg/a.test.js", "sub/.sl/__tests__/y.js"] {
            assert!(
                finds_by_default(JEST.tests, JEST.dot_names, false, path),
                "{path}"
            );
            assert!(!haste_lists(path), "{path}");
        }
        assert!(haste_lists("a.test.js") && haste_lists(".git2/a.test.js"));
        assert!(!haste_lists(".git/a.test.js") && haste_lists("noext"));
        // The dot rule is the runner's: the same names without it take no
        // dotfile and nothing below a dot directory.
        for path in [
            ".test.js",
            "dir/.x.test.js",
            ".hidden/a.test.js",
            ".github/__tests__/x.js",
            "__tests__/.hidden.js",
        ] {
            assert!(
                !JEST.tests.iter().any(|p| test_name_matches(p, path, false)),
                "{path}"
            );
            for t in [NODE_TEST, VITEST] {
                assert!(
                    !t.tests
                        .iter()
                        .any(|p| test_name_matches(p, path, t.dot_names)),
                    "{} {path}",
                    t.runner
                );
            }
        }
        // The stem: its part after the last `.`, or all of it, is `spec`
        // and `test` one or more times; nothing else, empty included.
        for (stem, ok) in [
            ("test", true),
            ("spec", true),
            ("testspec", true),
            ("spectestspec", true),
            ("a.b.test", true),
            ("x.y.spec", true),
            ("", false),
            ("a.", false),
            (".", false),
            ("tes", false),
            ("tests", false),
            ("atest", false),
            ("testa", false),
            ("a.test.x", false),
            ("Test", false),
        ] {
            assert_eq!(jest_stem(stem), ok, "{stem:?}");
            assert_eq!(
                test_name_matches(JEST.tests[0], &alloc::format!("{stem}.js"), true),
                ok,
                "{stem:?}"
            );
        }
    }

    /// A test file named a `.` and its extension alone is jest's test file
    /// (ADR-096, D6; review run 2 of #290 part 2): jest 29.7.0 crawls
    /// with native `find` under any configuration that sets a `haste` key
    /// (the key replaces jest-config's default `forceNodeFilesystemAPI:
    /// true` whole), `find -iname '*.js'` lists `__tests__/.js`, and the
    /// default names run it. Only the node crawler leaves it out, so it is
    /// counted wherever jest may run it.
    #[test]
    fn jest_runs_a_bare_extension_test_file() {
        for path in [
            "__tests__/.js",
            "__tests__/.ts",
            "__tests__/.jsx",
            "__tests__/.tsx",
            "deep/__tests__/.js",
        ] {
            assert!(haste_lists(path), "{path}");
            assert!(
                finds_by_default(JEST.tests, JEST.dot_names, JEST.haste, path),
                "{path}"
            );
        }
    }

    /// A name without a `.` is listed (#349, ADR-105 D5): under a `""`
    /// entry in `moduleFileExtensions` jest's node crawler lists such a
    /// name (measured: `__tests__/js`, `__tests__/Makefile`), and a suffix
    /// the configuration routes may take it, so it is counted; counting a
    /// file jest does not run is harmless (J7). The version-control rule
    /// stays, for names with and without a `.`, and jest's default names
    /// still need their extension.
    #[test]
    fn jest_lists_names_without_a_dot() {
        for path in [
            "noext",
            "__tests__/js",
            "__tests__/Makefile",
            "src/aspec",
            "deep/dir/plain",
        ] {
            assert!(haste_lists(path), "{path}");
        }
        for path in [
            ".git/noext",
            ".hg/__tests__/js",
            "sub/.sl/aspec",
            ".git/x.test.js",
        ] {
            assert!(!haste_lists(path), "{path}");
        }
        for path in ["__tests__/js", "__tests__/Makefile", "test"] {
            assert!(
                !finds_by_default(JEST.tests, JEST.dot_names, JEST.haste, path),
                "{path}"
            );
        }
    }

    /// Neither counted block calls a timer function (#303, ADR-082 D5): a
    /// test file's fake timers (Node's `mock.timers`, which fakes
    /// `setTimeout`, `setInterval`, `setImmediate` and `Date`; vitest's
    /// `vi.useFakeTimers()`, which fakes every timer but `nextTick` and
    /// `queueMicrotask`) would hold its waits. In Node every failing case
    /// then ends cancelled by its parent (measured on Node 22.22.2); in
    /// vitest the slow case ends at the repository's test timeout as an
    /// `Error` instead of its assertion (four Cal.diy files, ADR-078). Each
    /// block waits with one `Atomics.waitAsync` and calls `wait` three
    /// times in Node and jest (their uncaught cases wait too) and twice in
    /// vitest. jest's fake timers (`jest.useFakeTimers()`) fake every timer
    /// and `process.nextTick`; an `Atomics.waitAsync` of 400 ms still ends
    /// under them (ADR-096, D6).
    #[test]
    fn counted_blocks_call_no_timer_function() {
        for (text, waits) in [
            (NODE_TEST.counted, 3),
            (VITEST.counted, 2),
            (JEST.counted, 3),
        ] {
            for name in ["setTimeout(", "setInterval(", "setImmediate(", "Date."] {
                assert!(!text.contains(name), "{name}");
            }
            assert_eq!(text.matches("Atomics.waitAsync(").count(), 1);
            assert_eq!(text.matches("wait(").count(), waits);
        }
    }

    /// Every P1 case reports to the tally before anything else (ADR-072,
    /// D12): its first statement awaits one line, `<token> <word>`, on the
    /// socket of the broker named `tally`, a path no variable can move,
    /// and a failed connection fails the case. P2's case reports nothing.
    #[test]
    fn plant_templates_report_to_the_tally() {
        let socket = crate::sandbox::BrokerName::parse(crate::tally::TALLY_BROKER)
            .expect("a broker name")
            .socket_inside();
        assert_eq!(socket, "/run/boneli/tally.sock");
        let words = [
            (PLANT_PASS, boneli_domain::PlantCase::Pass),
            (PLANT_FAIL, boneli_domain::PlantCase::Fail),
            (PLANT_FLAKY, boneli_domain::PlantCase::Flaky),
            (PLANT_SNAPSHOT, boneli_domain::PlantCase::Snapshot),
        ];
        for (text, line, call) in [
            (
                NODE_TEST.pass_fail,
                "socket.end(`${token(t)[1]} ${word}\\n`, done);",
                "(t) =>\n      tally(t, \"",
            ),
            (
                NODE_TEST.counted,
                "socket.end(`${mine} ${word}\\n`, done);",
                "undefined, () => tally(\"",
            ),
            (
                VITEST.pass_fail,
                "socket.end(`${token()} ${word}\\n`, done);",
                "() =>\n  tally(\"",
            ),
            (
                VITEST.counted,
                "socket.end(`${mine} ${word}\\n`, done);",
                "undefined, () =>\n        tally(\"",
            ),
            (
                JEST.pass_fail,
                "socket.end(`${token()} ${word}\\n`, done);",
                "() =>\n  tally(\"",
            ),
            (
                JEST.counted,
                "socket.end(`${mine} ${word}\\n`, done);",
                "undefined, () =>\n        tally(\"",
            ),
        ] {
            for needle in [
                alloc::format!("connect(\"{socket}\");"),
                String::from("socket.on(\"error\", fail);"),
                String::from(line),
            ] {
                assert_eq!(text.matches(needle.as_str()).count(), 1, "{needle}");
            }
            // Only the Node block reads the process, for its entry file,
            // and throws its uncaught error from `process.nextTick`.
            let entry = usize::from(text == NODE_TEST.counted) * 3;
            assert_eq!(text.matches("process.").count(), entry);
            // Each case's body is the promise of its tally line, so the
            // line is sent before anything else the case does.
            for (name, case) in words {
                if !text.contains(alloc::format!("test(\"{name}\"").as_str()) {
                    continue;
                }
                let word = crate::build_environment::tally_word(case);
                let head = alloc::format!("test(\"{name}\", ");
                let at = text.find(head.as_str()).expect("the case") + head.len();
                let rest: String = text[at..].split_whitespace().collect::<Vec<_>>().join(" ");
                let call: String = call.split_whitespace().collect::<Vec<_>>().join(" ");
                let want = alloc::format!("{call}{word}\")");
                assert!(rest.starts_with(want.as_str()), "{name}: {rest}");
            }
        }
        for t in ALL_TEMPLATES {
            assert_eq!(t.unhandled.matches("tally").count(), 0, "{}", t.runner);
        }
    }

    /// Token names sort in run order, start with the file's name and the
    /// run marker the templates look for, never end with the mark, and refuse what would break either.
    #[test]
    fn plant_tokens_sort_in_run_order() {
        let file = "boneli-plant.test.ts";
        let names: Vec<String> = [1, 2, 9, 10, 99]
            .into_iter()
            .map(|run| plant_token(file, run, "a1b2").expect("valid"))
            .collect();
        assert_eq!(names[0], "boneli-plant.test.ts-run-01-a1b2");
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, names);
        // Ids hold dashes (QA of #267), never underscores.
        assert_eq!(
            plant_token(file, 3, "run-7f3a-2").as_deref(),
            Some("boneli-plant.test.ts-run-03-run-7f3a-2")
        );
        assert_eq!(plant_token(file, 3, "run_7f3a"), None);
        // A later run sorts after an earlier one whatever their ids.
        assert!(
            plant_token(file, 2, "0").expect("valid")
                > plant_token(file, 1, "zzzz").expect("valid")
        );
        for name in &names {
            assert!(name.starts_with(&alloc::format!("{file}{PLANT_TOKEN_RUN}")));
            assert!(!name.ends_with(PLANT_TOKEN_MARK));
            let path = RelativePath::parse(&alloc::format!("src/{name}")).expect("a path");
            assert_eq!(plant_problem(&[(path, Vec::new())]), None);
        }
        for (run, unique) in [
            (0, "a"),
            (100, "a"),
            (1, ""),
            (1, "a/b"),
            (1, "a.seen"),
            (1, "a b"),
            (1, "\u{e9}"),
        ] {
            assert_eq!(plant_token(file, run, unique), None, "{run} {unique:?}");
        }
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert_eq!(plant_token(bad, 1, "a"), None, "{bad:?}");
        }
        // Another plant file's tokens never match this file's filter.
        let other = plant_token("boneli-plant.spec.ts", 1, "a").expect("valid");
        assert!(!other.starts_with(&alloc::format!("{file}{PLANT_TOKEN_RUN}")));
    }
}

//! The onboarding benchmark (#15, ADR-078): the env builder's live run
//! (`env_builder::fixture`) generalized from the fixture to a repository
//! at a pinned commit, one row per `cargo test` run on the same rig.
//!
//! - `bench::screen` (`#[ignore]`, the draw; GitHub's API): the selection
//!   rule over the pool, written to a private screen directory with the
//!   list (ADR-078 D10); `bench::screen_known_answers` (`#[ignore]`) runs
//!   the same client on the two public rows, in `oci-acceptance`.
//! - `bench::preflight` (`#[ignore]`, no model, no pods): the run file
//!   and the list agree on the playbook version, every drawn row's commit
//!   is fetched by git and judged again by the rule over its git tree, and
//!   so is a sample of the screen's skips.
//! - `bench::row` (`#[ignore]`, the model): one row, named by
//!   `BONELI_BENCH_ROW`, on the real `ClaudeCodeBuilder`; its private
//!   block and its record go to `BONELI_BENCH_OUT`.
//! - `bench::aggregate` (`#[ignore]`, no host): the public aggregate of
//!   the records under the list.
//! - `bench::probe_cases` (`#[ignore]`, the model): the by-hand
//!   contamination probe of an operator's case set (#360, ADR-115 D4),
//!   and `bench::probe_live` (`#[ignore]`, the model), one probe of a
//!   synthetic case with a neutral placeholder playbook; their rules'
//!   tests are `probe_inputs`, which run in every `cargo test`.
//!
//! The run file and the list are the operator's private inputs; no
//! repository of a drawn row is named in this repository. The harness
//! itself is `support::bench`, shared with the sandbox target's scripted
//! row (`agent::env_builder::bench_row_scripted`); the rules it holds run
//! in every `cargo test` (`edge`).

mod edge;
mod probe;
mod probe_inputs;
mod screen;
mod screen_edge;

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use boneli_private_dir::secret::read_secret_file;
use std::sync::Arc;

use boneli_agent_claude_code::{
    Access, BinarySpec, BuilderConfig, ClaudeCodeBuilder, DEFAULT_PROXY_PORT, Playbook, VERSION,
    prepare_binary,
};
use boneli_app::{
    CheckoutId, EnvironmentAgent, Git, GitError, Limits, RelativePath, RepoUrl, Sandbox, TreeFiles,
};
use boneli_domain::CommitSha;
use boneli_git_cli::{GitCli, GitCliConfig, Transports};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_workspace::DEFAULT_MAX_NODES;

use crate::env_builder::{
    Fragments, JOB_OUTPUT_BYTES, JOB_WALL_MS, MAX_JOB_COST, MAX_TURNS, MODEL, PLAYBOOK_DIR_VAR,
    read_playbook_dir,
};
use crate::support::bench::aggregate::{Identity, aggregate as pool, guard};
use crate::support::bench::classify::{CallLog, JobFacts, RecGit, RecJobs, RecSandbox};
use crate::support::bench::inputs::{
    InputError, LIST_VAR, List, OUT_VAR, OutDir, RUN_VAR, VarError, check_playbook,
    checkout_and_target, parse_list, preflight_inputs, read_list, read_private, read_run_file,
    row_inputs,
};
use crate::support::bench::pod::{agent_pod, nodes_over_cap};
use crate::support::bench::record::{Class, Record, RowId};
use crate::support::bench::row::{RowRun, RowSpec, fetch_row, run_row};
use crate::support::bench::rule::{self, Judgement};
use crate::support::bench::{
    AgentSettings, DRAW_COMMITMENTS, LAST_STEP, Salt, public_repositories, public_row, row_budget,
    row_policy,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::env_builder::{
    ATTEMPTS, BUILD_COST_MICRO_USD, Rig, RigRepository, print_block,
};
use crate::support::{
    AGENT_USER, BENCH_CATALOGUE, BINARY_VAR, SHIM_VAR, Scratch, agent_sandbox, dial, host_git,
    named_binary, node_image, real_binary, this_pin,
};
use crate::{API_HOST, TOKEN_FILE_VAR, read_token_file};

/// The agent settings of every paid row (ADR-078 D5) under the playbook
/// version `playbook_version`.
pub fn bench_settings(playbook_version: &str) -> AgentSettings {
    AgentSettings {
        model: MODEL.to_owned(),
        max_turns: MAX_TURNS,
        job_cost_micro_usd: MAX_JOB_COST,
        job_wall_ms: JOB_WALL_MS,
        attempts: ATTEMPTS,
        build_cost_micro_usd: BUILD_COST_MICRO_USD,
        pin: VERSION.to_owned(),
        catalogue: BENCH_CATALOGUE
            .iter()
            .map(|(image, digest)| ((*image).to_owned(), (*digest).to_owned()))
            .collect(),
        playbook_version: playbook_version.to_owned(),
    }
}

fn env(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The variables a run reads: the process's, or a test's own.
type Vars<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The value of `var`, or a panic naming it and what it names.
fn required(get: Vars<'_>, var: &'static str, what: &str) -> OsString {
    get(var)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| panic!("the benchmark needs {var}: {what} (docs/env-builder.md)"))
}

fn refused(e: VarError) -> ! {
    panic!("{e}")
}

/// The out directory under its rules, its lock held.
fn out_dir(get: Vars<'_>) -> OutDir {
    let path = required(
        get,
        OUT_VAR,
        "the private out directory, absolute, mode 0700",
    );
    let (checkout, target) = checkout_and_target();
    OutDir::open(Path::new(&path), &checkout, &target).unwrap_or_else(|error| {
        refused(VarError {
            var: OUT_VAR,
            error,
        })
    })
}

/// What no line a row or the aggregate prints may hold: the token, the
/// playbook's texts and, with a list, the draw salt (ADR-078 D3, D8).
pub fn secrets(token_text: &str, playbook: &Playbook, list: Option<&List>) -> Fragments {
    let mut texts = vec![playbook.system.clone(), playbook.task.clone()];
    if let Some(list) = list {
        texts.push(list.salt.secret_text().to_owned());
    }
    Fragments::new(token_text, &texts)
}

/// A row that ran, written: its record, the block to print (a public
/// row's, when no line holds a secret) and why the test fails, if it does.
pub struct Settled {
    pub record: Record,
    pub print: Option<Vec<(String, String)>>,
    pub failure: Option<String>,
}

/// Writes `ran` to `out` under `secret` and judges it: a withheld block
/// fails the row, and so does a `defect` (a `Ready` without the judge,
/// from an operator or over the attempts: the harness or the builder is
/// wrong, and the plan wants it loud), after its record is written.
pub fn settle(
    ran: RowRun,
    out: &OutDir,
    secret: &dyn Fn(&str) -> bool,
) -> Result<Settled, InputError> {
    let lines = ran.lines.clone();
    let (record, withheld) = ran.write(out, secret)?;
    let print = (record.row.is_public() && !withheld).then_some(lines);
    let failure = if withheld {
        Some(format!(
            "bench row {}: a line held the token, a playbook fragment or the draw salt; the \
             block was withheld",
            record.row
        ))
    } else if record.class == Class::Defect {
        Some(format!(
            "bench row {} run {}: defect: a Ready the judge did not pass, from an operator or \
             over the attempts; the harness or the builder is wrong",
            record.row, record.run
        ))
    } else {
        None
    };
    Ok(Settled {
        record,
        print,
        failure,
    })
}

/// The by-hand contamination probe (ADR-115, D4): every built case of
/// `BONELI_BENCH_CASES`, or the one `BONELI_BENCH_CASE` names, on the
/// real API under the exact model `BONELI_BENCH_PROBE_MODEL`, within the
/// job and set caps, with the operator's playbook. It prints one line per
/// case from numbers and enums only; the private report in the work
/// directory maps each case's number to its id, its guessed paths and its
/// transcript. `docs/cases.md`, "Probing a case set by hand".
#[test]
#[ignore = "private inputs: probes the operator's case set; network: calls the Anthropic API with the operator's subscription token and pulls node:22; host: user namespaces, cgroup v2 delegation; needs BONELI_BENCH_CASES, BONELI_BENCH_WORK, BONELI_BENCH_PROBE_MODEL, BONELI_BENCH_PROBE_JOB_MICRO_USD, BONELI_BENCH_PROBE_SET_MICRO_USD, BONELI_BENCH_PROBE_PLAYBOOK_DIR, BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE, BONELI_CLAUDE_CODE_BINARY, BONELI_EGRESS_BINARY and BONELI_SHIM_BINARY"]
fn probe_cases() {
    probe::probe_cases();
}

/// The live probe (ADR-115): one synthetic case in a scratch root, the
/// neutral placeholder playbook, `BONELI_LIVE_PROBE_MODEL`, at most
/// 100,000 micro-USD. Run by hand, never in a workflow.
#[test]
#[ignore = "network: calls the Anthropic API with the operator's subscription token and pulls node:22; host: user namespaces, cgroup v2 delegation; needs BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE, BONELI_LIVE_PROBE_MODEL, BONELI_CLAUDE_CODE_BINARY, BONELI_EGRESS_BINARY and BONELI_SHIM_BINARY"]
fn probe_live() {
    probe::probe_live();
}

/// The variable that names the screen's private directory (ADR-078 D10).
pub const SCREEN_DIR_VAR: &str = "BONELI_BENCH_SCREEN_DIR";
/// The variable that names the token file of a token that reads public
/// repositories only.
pub const GITHUB_TOKEN_VAR: &str = "BONELI_BENCH_GITHUB_TOKEN_FILE";
/// The variable that names the operator's attested exclusions.
pub const EXCLUDE_VAR: &str = "BONELI_BENCH_EXCLUDE";
/// The variable that names the file of the round's draw salt.
pub const SALT_VAR: &str = "BONELI_BENCH_SALT_FILE";
/// The variable that names the draw date, `YYYY-MM-DD` (UTC).
pub const DRAW_DATE_VAR: &str = "BONELI_BENCH_DRAW_DATE";

/// The exclusion file's cap: about 40 bytes a line.
const EXCLUDE_BYTES: usize = 65_536;

/// The GitHub token from its file under the secret-file rules: printable
/// ASCII without a blank. Never printed.
fn github_token(get: Vars<'_>) -> String {
    let path = required(
        get,
        GITHUB_TOKEN_VAR,
        "a GitHub token that reads public repositories only",
    );
    let bytes = read_secret_file(
        Path::new(&path),
        *screen::GITHUB_TOKEN_BYTES.start(),
        *screen::GITHUB_TOKEN_BYTES.end(),
    )
    .unwrap_or_else(|e| panic!("{GITHUB_TOKEN_VAR}: the token file is refused: {e}"))
    .take();
    if !bytes.iter().all(|b| b.is_ascii_graphic()) {
        panic!("{GITHUB_TOKEN_VAR}: the token holds a byte outside printable ASCII");
    }
    String::from_utf8(bytes).expect("ASCII")
}

/// The draw date: a `YYYY-MM-DD` day.
fn draw_date(get: Vars<'_>) -> String {
    let value = required(get, DRAW_DATE_VAR, "the draw date, YYYY-MM-DD (UTC)");
    let date = value
        .to_str()
        .filter(|d| {
            d.len() == 10
                && d.bytes().enumerate().all(|(k, b)| {
                    if k == 4 || k == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                })
        })
        .filter(|d| screen::days_before(d, 0) == *d)
        .unwrap_or_else(|| panic!("{DRAW_DATE_VAR}: not a YYYY-MM-DD date"));
    date.to_owned()
}

/// The draw (ADR-078 D10): lists each step's pool on the draw date,
/// screens the round's salted order with the rule until 18 pass or step 2
/// runs out, and writes the list once. Resumes from the screen log.
#[test]
#[ignore = "network: the draw, run by hand on the draw date; lists GitHub's search and screens candidates through the API; needs BONELI_BENCH_RUN, BONELI_BENCH_GITHUB_TOKEN_FILE, BONELI_BENCH_EXCLUDE, BONELI_BENCH_SALT_FILE, BONELI_BENCH_DRAW_DATE and BONELI_BENCH_SCREEN_DIR"]
fn screen() {
    let get: Vars<'_> = &env;
    let run_path = required(get, RUN_VAR, "the private run file");
    let run = read_run_file(Path::new(&run_path)).unwrap_or_else(|error| {
        refused(VarError {
            var: RUN_VAR,
            error,
        })
    });
    // A later round names its earlier rounds' versions and excludes their
    // rows (ADR-078 D3, D4): the screen writes round 1 only.
    assert_eq!(run.round, 1, "{RUN_VAR}: the screen draws round 1 only");
    let commitment = DRAW_COMMITMENTS[0];
    let salt_path = required(get, SALT_VAR, "the round's draw salt, 64 lowercase hex");
    let salt_bytes = read_secret_file(Path::new(&salt_path), 64, 64)
        .unwrap_or_else(|e| panic!("{SALT_VAR}: the salt file is refused: {e}"))
        .take();
    let salt = std::str::from_utf8(&salt_bytes)
        .ok()
        .and_then(|t| Salt::parse(t, commitment).ok())
        .unwrap_or_else(|| {
            panic!("{SALT_VAR}: not 64 lowercase hex characters that hash to round 1's commitment")
        });
    let token = github_token(get);
    let exclude_path = required(get, EXCLUDE_VAR, "the operator's attested exclusions");
    let excluded = read_private(Path::new(&exclude_path), EXCLUDE_BYTES)
        .map_err(|e| e.to_string())
        .and_then(|text| screen::parse_exclusions(&text))
        .unwrap_or_else(|e| panic!("{EXCLUDE_VAR}: {e}"));
    let date = draw_date(get);
    let (checkout, target) = checkout_and_target();
    let out = OutDir::open(
        Path::new(&required(
            get,
            SCREEN_DIR_VAR,
            "the private screen directory, mode 0700",
        )),
        &checkout,
        &target,
    )
    .unwrap_or_else(|error| {
        refused(VarError {
            var: SCREEN_DIR_VAR,
            error,
        })
    });
    let dir = screen::ScreenDir::open(out);
    let list_path = dir.path().join(screen::LIST_FILE);
    assert!(
        !list_path.exists(),
        "{SCREEN_DIR_VAR}: the list is written once, and it exists"
    );
    let api = screen::HttpsApi::new(*dial(), &token);
    let clock = screen::SystemClock;
    let mut s = screen::Screener::new(&api, &clock, date.clone());
    let stop = |e: screen::Stop| -> ! { panic!("bench screen: {e}") };
    let pools: Vec<screen::Pool> = (0..=LAST_STEP)
        .map(|step| dir.pool(&mut s, step).unwrap_or_else(|e| stop(e)))
        .collect();
    for (step, pool) in pools.iter().enumerate() {
        println!(
            "bench screen: pool of step {step}: {} candidates",
            pool.total
        );
    }
    let public = public_repositories();
    // A repository renamed before the listing is in the pool under its
    // new name only: both names are barred.
    let excluded_now = s.with_current_names(&excluded).unwrap_or_else(|e| stop(e));
    let public_now = s.with_current_names(&public).unwrap_or_else(|e| stop(e));
    println!(
        "bench screen: {} excluded name(s), {} of them renamed since",
        excluded.len() + public.len(),
        excluded_now.len() + public_now.len() - excluded.len() - public.len()
    );
    let drawn = screen::screen_walk(&mut s, &dir, &salt, &pools, &excluded_now, &public_now)
        .unwrap_or_else(|e| stop(e));
    let text = screen::render_list(
        &salt,
        run.round,
        &date,
        &run.playbook_version,
        &drawn.lines,
        &drawn.unions,
        drawn.exhausted,
    );
    let list = parse_list(&text, &public, DRAW_COMMITMENTS)
        .and_then(|list| list.drawn_on(&date).map(|()| list))
        .unwrap_or_else(|e| panic!("bench screen: the list it would write is refused: {e}"));
    // What is on disk is this draw date's, whole, and what was walked.
    let log = screen::finished_log(dir.path(), &date, &salt)
        .unwrap_or_else(|e| panic!("{SCREEN_DIR_VAR}: {e}"));
    assert!(
        log == drawn.lines,
        "{SCREEN_DIR_VAR}: screen.tsv is not the walk's lines"
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&list_path)
        .unwrap_or_else(|e| panic!("bench screen: list.toml: {}", e.kind()));
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .unwrap_or_else(|e| panic!("bench screen: list.toml: {}", e.kind()));
    println!(
        "bench screen: {} row(s), step {}, exhausted {}, pool {}, screened {}",
        list.rows.len(),
        list.step,
        list.exhausted,
        list.screen.pool,
        list.screen.screened
    );
    for (name, n) in list.screen.skips() {
        println!("bench screen: {name} {n}");
    }
}

/// The screen's known answers (ADR-078 D10): both public rows through the
/// real API at their `replicas/*.toml` commits, `excluded` left out; every
/// value of D10's table. About 10 calls.
#[test]
#[ignore = "network: reads the two public rows through GitHub's REST and GraphQL APIs; needs BONELI_BENCH_GITHUB_TOKEN_FILE"]
fn screen_known_answers() {
    let token = github_token(&env);
    let api = screen::HttpsApi::new(*dial(), &token);
    let clock = screen::SystemClock;
    let today = screen::date_of_ms(screen::Clock::now_ms(&clock));
    let mut s = screen::Screener::new(&api, &clock, today);
    let mut failures = Vec::new();
    for answer in screen::KNOWN_ANSWERS {
        let row = public_row(answer.row);
        let got = screen::known_answer(&mut s, &row.owner, &row.name, &row.commit)
            .unwrap_or_else(|e| panic!("bench screen_known_answers {}: {e}", answer.row));
        println!("bench screen_known_answers {}: {got:?}", answer.row);
        failures.extend(
            answer
                .check(&got)
                .into_iter()
                .map(|f| format!("{}: {f}", answer.row)),
        );
    }
    assert!(
        failures.is_empty(),
        "bench screen_known_answers: {failures:#?}"
    );
}

/// Before any drawn row: the run file and the list agree; the list, the
/// pool files and the screen log are of `BONELI_BENCH_DRAW_DATE`; the log
/// holds the list's rows as its passes; every drawn row's commit is
/// fetched by git and judged again by the rule over its git tree, which
/// must pass with the screen's counts; and the first 2 skips of each class
/// git can judge are judged again and must keep their class (ADR-078 D10);
/// the log's lines are the walk's over the pools. A row git cannot fetch
/// fails it; a sampled skip git cannot fetch is replaced, at most
/// `MAX_REPLACED` times. Prints counts and row ids only.
#[test]
#[ignore = "network: fetches every drawn row's commit and the sampled skips' from GitHub; needs BONELI_BENCH_RUN, BONELI_BENCH_LIST, BONELI_BENCH_DRAW_DATE and BONELI_BENCH_SCREEN_DIR"]
fn preflight() {
    let (_run, list) = preflight_inputs(&env, &public_repositories(), DRAW_COMMITMENTS)
        .unwrap_or_else(|e| refused(e));
    let date = draw_date(&env);
    list.drawn_on(&date).unwrap_or_else(|error| {
        refused(VarError {
            var: LIST_VAR,
            error,
        })
    });
    let screen_dir = required(&env, SCREEN_DIR_VAR, "the private screen directory");
    let lines = screen::finished_log(Path::new(&screen_dir), &date, &list.salt)
        .unwrap_or_else(|e| panic!("{SCREEN_DIR_VAR}: {e}"));
    let scratch = Scratch::new("bench-preflight");
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::Https,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    let failures = preflight_judgements(&list, &lines, &mut |owner, name, commit| {
        git_judgement(&git, owner, name, commit)
    });
    println!(
        "bench preflight: {} drawn row(s), {} failure(s)",
        list.rows.len(),
        failures.len()
    );
    assert!(failures.is_empty(), "bench preflight: {failures:#?}");
}

/// What git says of one commit: its judgement, or why it has none. A row
/// without one fails preflight; a sample is replaced by the next of its
/// class, for `Fetch` and `Unknown` at most `MAX_REPLACED` times a run.
pub enum GitJudged {
    Judged(Judgement),
    /// The tree's snapshot makes more than `DEFAULT_MAX_NODES` nodes
    /// (entries, implied directories and the generated `.git`), over what
    /// a row's workspace may hold.
    TooLarge,
    /// The commit could not be fetched or read: the network, GitHub's
    /// throttling, git itself.
    Fetch,
    /// The repository has no such commit.
    Unknown,
}

/// The rule over `owner/name` at `commit`, fetched by `git`.
fn git_judgement(git: &GitCli, owner: &str, name: &str, commit: &str) -> GitJudged {
    let sha = CommitSha::parse(commit).expect("the screen's commit form");
    let url = RepoUrl::new(format!("https://github.com/{owner}/{name}"));
    let checkout = match git.fetch_base(&url, &sha) {
        Ok(c) => c,
        Err(GitError::UnknownCommit) => return GitJudged::Unknown,
        Err(_) => return GitJudged::Fetch,
    };
    let Ok(files) = git.files(&checkout) else {
        return GitJudged::Fetch;
    };
    if over_node_cap(&files) {
        return GitJudged::TooLarge;
    }
    let mut source = GitSource {
        git,
        checkout: &checkout,
        files: Some(files),
    };
    match rule::judge(&mut source) {
        Ok(judged) => GitJudged::Judged(judged),
        Err(()) => GitJudged::Fetch,
    }
}

/// Whether the snapshot of a tree `git` listed as `files` is over the
/// workspace's cap, counted as the snapshot counts it: every entry, every
/// implied directory and the generated `.git` (`pod::snapshot_nodes`).
/// No git call names that cap as its failure, so it is counted here, by
/// the count `bench::row` sizes the agent's pod by.
pub fn over_node_cap(files: &TreeFiles) -> bool {
    nodes_over_cap(files).is_some()
}

/// The rule's source over a git checkout: `Git::files` as the listing,
/// `Git::read` for the bytes; no caps.
struct GitSource<'g> {
    git: &'g dyn Git,
    checkout: &'g CheckoutId,
    files: Option<TreeFiles>,
}

impl rule::Source for GitSource<'_> {
    type Error = ();

    fn listing(&mut self) -> Result<Result<rule::Listing, rule::Why>, ()> {
        let files = self.files.take().ok_or(())?;
        let mut entries: Vec<rule::Entry> = files
            .files
            .iter()
            .map(|p| rule::Entry {
                path: p.as_str().to_owned(),
                file: true,
            })
            .collect();
        entries.extend(files.others.iter().map(|p| rule::Entry {
            path: String::from_utf8_lossy(p.as_bytes()).into_owned(),
            file: false,
        }));
        Ok(Ok(rule::Listing { entries }))
    }

    fn read(
        &mut self,
        _stage: rule::Stage,
        paths: &[String],
    ) -> Result<Result<Vec<Vec<u8>>, rule::Why>, ()> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let path = RelativePath::parse(p).map_err(|_| ())?;
            match self.git.read(self.checkout, &path) {
                Ok(Some(bytes)) => out.push(bytes),
                Ok(None) => return Ok(Err(rule::Why::State)),
                Err(_) => return Err(()),
            }
        }
        Ok(Ok(out))
    }
}

/// Preflight's checks of the screen log against the list and of git's
/// judgements against the screen's, through `judge` (git, or a test's
/// fake). Every failure names a row id, a class and a field, never a
/// repository.
pub fn preflight_judgements(
    list: &List,
    lines: &[screen::ScreenLine],
    judge: &mut dyn FnMut(&str, &str, &str) -> GitJudged,
) -> Vec<String> {
    let mut failures = Vec::new();
    let passes: Vec<&screen::ScreenLine> = lines
        .iter()
        .filter(|l| l.verdict == rule::Verdict::Pass)
        .collect();
    if passes.len() != list.rows.len() {
        failures.push(format!(
            "screen.tsv holds {} pass(es), the list {} row(s)",
            passes.len(),
            list.rows.len()
        ));
        return failures;
    }
    for (row, line) in list.rows.iter().zip(&passes) {
        let same = row.owner == line.owner
            && row.name == line.name
            && row.listed == line.listed
            && Some(&row.commit) == line.commit.as_ref()
            && row.step == line.step
            && Some(row.other_images) == line.images.map(|i| i.other_images);
        if !same {
            failures.push(format!(
                "{}: the list's row is not the screen log's pass",
                row.id
            ));
            continue;
        }
        match judge(&row.owner, &row.name, &row.commit) {
            GitJudged::Judged(judged) => {
                if let Err(e) = screen::rejudge(&row.id.to_string(), line, &judged) {
                    failures.push(e);
                }
            }
            GitJudged::TooLarge => {
                failures.push(format!("{}: the tree is over the workspace's cap", row.id))
            }
            GitJudged::Fetch => {
                failures.push(format!("{}: the commit could not be fetched", row.id))
            }
            GitJudged::Unknown => {
                failures.push(format!("{}: the repository has no such commit", row.id));
            }
        }
    }
    // Over all classes: the failed fetches of samples.
    let mut lost = 0;
    'classes: for skip in rule::SKIPS {
        let mut judged = 0;
        let mut replaced = 0;
        let mut gone = 0;
        for line in lines
            .iter()
            .filter(|l| l.verdict == rule::Verdict::Skip(skip) && screen::sampled(l))
        {
            if judged == screen::SAMPLES_PER_CLASS {
                break;
            }
            let id = format!("a sampled {} skip", skip.name());
            let commit = line.commit.as_deref().expect("sampled lines have a commit");
            match judge(&line.owner, &line.name, commit) {
                GitJudged::Judged(git) => {
                    judged += 1;
                    if let Err(e) = screen::rejudge(&id, line, &git) {
                        failures.push(e);
                    }
                }
                // Replaced by the next of its class.
                GitJudged::TooLarge => replaced += 1,
                GitJudged::Fetch | GitJudged::Unknown => {
                    lost += 1;
                    replaced += 1;
                    gone += 1;
                    if lost > screen::MAX_REPLACED {
                        failures.push(format!(
                            "{id}: the commit could not be fetched, as {} samples before it: an \
                             outage, run preflight again",
                            screen::MAX_REPLACED
                        ));
                        break 'classes;
                    }
                }
            }
        }
        // The loop ends at 2 judged or at the class's last candidate, so
        // every class has min(2, its candidates not replaced) judged.
        if judged == 0 && replaced > 0 {
            failures.push(format!(
                "no {} skip was judged again: all {replaced} of its candidates were replaced, \
                 {gone} of them not fetched",
                skip.name()
            ));
        }
        println!(
            "bench preflight: {judged} skip(s) of {} judged again by git, {replaced} replaced",
            skip.name()
        );
    }
    println!("bench preflight: {lost} sampled skip(s) could not be fetched");
    failures
}

/// One row of the benchmark on the real `ClaudeCodeBuilder` (ADR-078 D6):
/// the row's inputs and its playbook version are checked before the
/// first pod, then the row runs and leaves its block and its record. A
/// drawn row prints its id and class only; a public row its block.
#[test]
#[ignore = "network: calls the Anthropic API with the operator's subscription token, fetches the row's repository, pulls images and installs its dependencies; host: user namespaces, cgroup v2 delegation; needs BONELI_BENCH_RUN, BONELI_BENCH_ROW, BONELI_BENCH_OUT (BONELI_BENCH_LIST for a drawn row) and the env builder live run's variables"]
fn row() {
    let public = public_repositories();
    let inputs = row_inputs(&env, &public, DRAW_COMMITMENTS).unwrap_or_else(|e| refused(e));
    let token_path = required(&env, TOKEN_FILE_VAR, "the subscription token file");
    let playbook_dir = required(&env, PLAYBOOK_DIR_VAR, "the playbook's directory");
    required(&env, BINARY_VAR, "the pinned Claude Code binary");
    required(&env, SHIM_VAR, "the static shim");
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let playbook = read_playbook_dir(Path::new(&playbook_dir))
        .unwrap_or_else(|e| panic!("{PLAYBOOK_DIR_VAR}: the playbook is refused: {e}"));
    check_playbook(&inputs.run, &playbook.version).unwrap_or_else(|error| {
        refused(VarError {
            var: PLAYBOOK_DIR_VAR,
            error,
        })
    });
    let (token, token_text) = read_token_file(Path::new(&token_path))
        .unwrap_or_else(|e| panic!("{TOKEN_FILE_VAR}: the token file is refused: {e}"));
    let out = out_dir(&env);
    let secrets = secrets(&token_text, &playbook, inputs.list.as_ref());
    let settings = bench_settings(&playbook.version);

    let (repository, hand) = match inputs.row {
        RowId::Drawn(_) => {
            let row = inputs
                .list
                .as_ref()
                .and_then(|l| l.row(inputs.row))
                .expect("checked by row_inputs");
            (
                RigRepository::Remote {
                    url: row.url(),
                    commit: row.commit.clone(),
                    hand: String::new(),
                },
                false,
            )
        }
        id => {
            let row = public_row(id);
            (
                RigRepository::Remote {
                    url: row.url,
                    commit: row.commit,
                    hand: row.hand,
                },
                true,
            )
        }
    };
    let image = node_image();
    let scratch = Scratch::new("bench-row");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new(
        "bench",
        Arc::clone(&image),
        sandbox,
        scratch,
        &egress_binary,
        repository,
        row_policy(inputs.row),
        row_budget(&inputs.run.host),
    );
    // The commit first: the agent's pod is sized for its snapshot, and a
    // commit over the policy's pod maxima builds no agent (`too-large`).
    let fetched = fetch_row(inputs.row, &rig);
    let binary = prepare_binary(
        &*rig.sandbox,
        &BinarySpec {
            rootfs: image.rootfs.clone(),
            user: AGENT_USER,
        },
        real_binary(),
        &this_pin(),
    )
    .unwrap_or_else(|e| panic!("prepare_binary: {e}"));
    let api = Egress::start_logged(
        &egress_binary,
        &rig.scratch,
        &rig.private,
        "bench-api",
        &[API_HOST.to_owned()],
    );
    let calls = CallLog::default();
    let recorded = RecSandbox {
        inner: &*rig.sandbox,
        log: &calls,
    };
    // The jobs' own git calls (the base fetch) are recorded too: a job
    // that fails there is never the model's (review run 1 of #311).
    let jobs_git = RecGit {
        inner: &rig.git,
        log: &calls,
    };
    let builder = fetched.pod.limits().map(|limits| {
        ClaudeCodeBuilder::new(
            BuilderConfig {
                repo: rig.repo.clone(),
                access: Access::Subscription(token),
                playbook,
                environment: agent_pod(&image, limits),
                binary: binary.clone(),
                egress_socket: api.socket_str().to_owned(),
                proxy_port: DEFAULT_PROXY_PORT,
                shim_path: SHIM_PATH.to_owned(),
                model: MODEL.to_owned(),
                max_turns: MAX_TURNS,
                limits: Limits {
                    wall_ms: JOB_WALL_MS,
                    output_bytes: JOB_OUTPUT_BYTES,
                },
                max_job_cost_micro_usd: MAX_JOB_COST,
            },
            &jobs_git,
            &recorded,
            &rig.evidence,
        )
        .unwrap_or_else(|e| panic!("builder: {e}"))
    });
    let spec = RowSpec {
        id: inputs.row,
        hand,
        agent_hash: settings.hash(),
        host: inputs.run.host,
        round: inputs.run.round,
    };
    // A job leaves a record only once it reached the claude exec: each
    // job is classed by the record it left itself, or by none.
    let job_records = || builder.as_ref().map(|b| b.records()).unwrap_or_default();
    let records = || {
        job_records()
            .iter()
            .map(|r| JobFacts {
                subtype: r.subtype.clone(),
                num_turns: r.num_turns,
            })
            .collect()
    };
    let agent = builder.as_ref().map(|builder| RecJobs {
        inner: builder,
        log: &calls,
        records: &records,
    });
    let mut ran = run_row(
        &spec,
        &rig,
        fetched,
        agent.as_ref().map(|a| a as &dyn EnvironmentAgent),
        &calls,
    );
    for (k, record) in job_records().iter().enumerate() {
        ran.lines.push((
            format!("agent.job.{}", k + 1),
            format!(
                "status {}, turns {:?}, charged {} micro-USD (known {}), denials {}, refusals {}",
                record.status,
                record.num_turns,
                record.charged_micro_usd,
                record.cost_known,
                record.permission_denials,
                record.refusals.entries.len()
            ),
        ));
    }
    let allowed = api.records("allowed");
    let refused_api = api.records("refused");
    ran.lines.push((
        "agent.api_egress".to_owned(),
        format!(
            "{} connection(s), {} refused",
            allowed.len(),
            refused_api.len()
        ),
    ));
    drop(builder);
    let _ = rig.sandbox.release(&binary.layer);
    let settled = settle(ran, &out, &|t| secrets.held(t)).unwrap_or_else(|error| {
        refused(VarError {
            var: OUT_VAR,
            error,
        })
    });
    if let Some(lines) = &settled.print {
        print_block(&format!("bench {}", settled.record.row), lines);
    }
    // A drawn row prints its id and class only.
    println!(
        "bench row {} run {}: {}",
        settled.record.row,
        settled.record.run,
        settled.record.class.token()
    );
    if let Some(failure) = settled.failure {
        panic!("{failure}");
    }
}

/// The public aggregate (ADR-078 D8): the records under the list's frozen
/// agent settings pooled into counts, checked by the identity guard and
/// the secret guard (the token, the playbook's texts, the draw salt)
/// before anything is printed.
#[test]
#[ignore = "private inputs: needs BONELI_BENCH_LIST, BONELI_BENCH_OUT, BONELI_LIVE_CLAUDE_CODE_TOKEN_FILE and BONELI_LIVE_ENV_PLAYBOOK_DIR"]
fn aggregate() {
    let lines = aggregate_block(&env, DRAW_COMMITMENTS);
    println!("==== boneli onboarding benchmark aggregate begin ====");
    for line in &lines {
        println!("{line}");
    }
    println!("==== boneli onboarding benchmark aggregate end ====");
}

/// The lines `bench::aggregate` prints, from the inputs `get` names and
/// a list under `commitments` (each round's commitment to its draw
/// salt); panics, printing nothing of them, when an input is refused or a
/// line names a drawn row or holds a secret.
pub fn aggregate_block(get: Vars<'_>, commitments: &[&str]) -> Vec<String> {
    let list_path = required(get, LIST_VAR, "the private list");
    let list = read_list(Path::new(&list_path), &public_repositories(), commitments)
        .unwrap_or_else(|error| {
            refused(VarError {
                var: LIST_VAR,
                error,
            })
        });
    let token_path = required(get, TOKEN_FILE_VAR, "the subscription token file");
    let playbook_dir = required(get, PLAYBOOK_DIR_VAR, "the playbook's directory");
    let playbook = read_playbook_dir(Path::new(&playbook_dir))
        .unwrap_or_else(|e| panic!("{PLAYBOOK_DIR_VAR}: the playbook is refused: {e}"));
    assert_eq!(
        playbook.version, list.playbook_version,
        "{PLAYBOOK_DIR_VAR}: the playbook is not the version the list froze"
    );
    let (_token, token_text) = read_token_file(Path::new(&token_path))
        .unwrap_or_else(|e| panic!("{TOKEN_FILE_VAR}: the token file is refused: {e}"));
    let secrets = secrets(&token_text, &playbook, Some(&list));
    let out = out_dir(get);
    let records = out.records().unwrap_or_else(|error| {
        refused(VarError {
            var: OUT_VAR,
            error,
        })
    });
    let settings = bench_settings(&list.playbook_version);
    let pooled = pool(&list, &records, &settings.hash(), settings.public_lines())
        .unwrap_or_else(|e| panic!("bench aggregate: {e}"));
    guard(pooled.render(), &Identity::of(&list), &|l| secrets.held(l)).unwrap_or_else(|hits| {
        panic!(
            "bench aggregate: {hits} line(s) name a drawn row or hold a secret; the block is \
             withheld"
        )
    })
}

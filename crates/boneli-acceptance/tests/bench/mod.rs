//! The onboarding benchmark (#15, ADR-078): the env builder's live run
//! (`env_builder::fixture`) generalized from the fixture to a repository
//! at a pinned commit, one row per `cargo test` run on the same rig.
//!
//! - `bench::preflight` (`#[ignore]`, no model, no pods): the run file
//!   and the list agree on the playbook version, and every drawn row's
//!   commit is fetched by git.
//! - `bench::row` (`#[ignore]`, the model): one row, named by
//!   `BONELI_BENCH_ROW`, on the real `ClaudeCodeBuilder`; its private
//!   block and its record go to `BONELI_BENCH_OUT`.
//! - `bench::aggregate` (`#[ignore]`, no host): the public aggregate of
//!   the records under the list.
//!
//! The run file and the list are the operator's private inputs; no
//! repository of a drawn row is named in this repository. The harness
//! itself is `support::bench`, shared with the sandbox target's scripted
//! row (`agent::env_builder::bench_row_scripted`); the rules it holds run
//! in every `cargo test` (`edge`).

mod edge;

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;

use boneli_agent_claude_code::{
    Access, BinarySpec, BuilderConfig, ClaudeCodeBuilder, DEFAULT_PROXY_PORT, Playbook, VERSION,
    prepare_binary,
};
use boneli_app::{Git, GitError, Limits, RepoUrl, Sandbox};
use boneli_domain::CommitSha;
use boneli_git_cli::{GitCli, GitCliConfig, Transports};
use boneli_sandbox_linux::SHIM_PATH;
use boneli_workspace::DEFAULT_MAX_NODES;

use crate::env_builder::{
    Fragments, JOB_OUTPUT_BYTES, JOB_WALL_MS, MAX_JOB_COST, MAX_TURNS, MODEL, PLAYBOOK_DIR_VAR,
    builder_pod, read_playbook_dir,
};
use crate::support::bench::aggregate::{Identity, aggregate as pool, guard};
use crate::support::bench::classify::{CallLog, JobFacts, RecGit, RecJobs, RecSandbox};
use crate::support::bench::inputs::{
    InputError, LIST_VAR, List, OUT_VAR, OutDir, VarError, check_playbook, checkout_and_target,
    preflight_inputs, read_list, row_inputs,
};
use crate::support::bench::record::{Class, Record, RowId};
use crate::support::bench::row::{RowRun, RowSpec, run_row};
use crate::support::bench::{
    AgentSettings, DRAW_COMMITMENTS, public_repositories, public_row, row_budget, row_policy,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::env_builder::{
    ATTEMPTS, BUILD_COST_MICRO_USD, Rig, RigRepository, print_block,
};
use crate::support::{
    AGENT_USER, BENCH_CATALOGUE, BINARY_VAR, SHIM_VAR, Scratch, agent_sandbox, host_git,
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

/// Before any drawn row: the run file and the list agree, and every drawn
/// row's commit can be fetched by git (an `UnknownCommit` means the list
/// is wrong). Prints counts and row ids only.
#[test]
#[ignore = "network: fetches every drawn row's commit from GitHub; needs BONELI_BENCH_RUN and BONELI_BENCH_LIST"]
fn preflight() {
    let (_run, list) = preflight_inputs(&env, &public_repositories(), DRAW_COMMITMENTS)
        .unwrap_or_else(|e| refused(e));
    let scratch = Scratch::new("bench-preflight");
    let git = GitCli::open(GitCliConfig {
        git: host_git(),
        root: scratch.path("git"),
        transports: Transports::Https,
        max_workspace_nodes: DEFAULT_MAX_NODES,
        credentials: None,
    })
    .unwrap_or_else(|e| panic!("open git: {e}"));
    let mut failures = Vec::new();
    for row in &list.rows {
        let commit = CommitSha::parse(&row.commit).expect("the list's commit form");
        // The error's text may hold the URL: only the row id is printed.
        match git.fetch_base(&RepoUrl::new(row.url()), &commit) {
            Ok(_) => {}
            Err(GitError::UnknownCommit) => {
                failures.push(format!("{}: the repository has no such commit", row.id));
            }
            Err(_) => failures.push(format!("{}: the commit could not be fetched", row.id)),
        }
    }
    println!(
        "bench preflight: {} drawn row(s), {} fetched",
        list.rows.len(),
        list.rows.len() - failures.len()
    );
    assert!(failures.is_empty(), "bench preflight: {failures:#?}");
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
    let builder = ClaudeCodeBuilder::new(
        BuilderConfig {
            repo: rig.repo.clone(),
            access: Access::Subscription(token),
            playbook,
            environment: builder_pod(&image),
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
    .unwrap_or_else(|e| panic!("builder: {e}"));
    let spec = RowSpec {
        id: inputs.row,
        hand,
        agent_hash: settings.hash(),
        host: inputs.run.host,
        round: inputs.run.round,
    };
    // A job leaves a record only once it reached the claude exec: each
    // job is classed by the record it left itself, or by none.
    let records = || {
        builder
            .records()
            .iter()
            .map(|r| JobFacts {
                subtype: r.subtype.clone(),
                num_turns: r.num_turns,
            })
            .collect()
    };
    let agent = RecJobs {
        inner: &builder,
        log: &calls,
        records: &records,
    };
    let mut ran = run_row(&spec, &rig, &agent, &calls);
    for (k, record) in builder.records().iter().enumerate() {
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

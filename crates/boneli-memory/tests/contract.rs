//! Every in-memory adapter passes its port's contract suite (ADR-004, D2).

use std::sync::atomic::{AtomicU64, Ordering};

use boneli_app::Evidence;
use boneli_app::contract::agent::{JobEnd, Produces, Transcribed};
use boneli_app::contract::{self, SilentFailure};
use boneli_app::{
    BranchName, Broker, BrokerName, Case, Command, ContainerName, ContainerSpec, DatabaseCopy,
    ExecResult, ExitStatus, ImageExemption, ImageOrigin, ImageRef, Limits, Phase, PodLimits,
    Refusal, Refusals, RelativePath, RepoUrl, RootCauseReport, RootfsRef, SandboxId, SandboxSpec,
    ServiceRefusals, SkippedKind, SkippedNode, SnapshotSource, TreePath, TriageReport,
    WorkspaceBytes, Written,
};
use boneli_domain::{CitationStatus, CommitSha, FixChecks, Transcript, TriageVerdict};
use boneli_memory::{
    AgentScript, ForgeScript, GitCommit, MemoryAgent, MemoryBuildStore, MemoryCase, MemoryCases,
    MemoryContaminationAgent, MemoryDataSnapshot, MemoryEgress, MemoryEnvironmentAgent,
    MemoryEventStore, MemoryEvidence, MemoryForge, MemoryGit, MemoryImageStore, MemorySandbox,
    MemoryTally, MemoryVerifier, Program, Response, ScriptedFailure, SequentialIds, StepClock,
    Tree, VerifierScript, WORKSPACE, Write, pack_tree, unpack_tree,
};

/// The status the silent-failure fixtures report.
pub const STATUS: &str = "exit status 3";

/// Every operation fails silently.
pub fn fails<T>() -> Vec<Response<T>> {
    vec![Response::Fail(silent())]
}

/// A failure with no error output and the status [`STATUS`].
pub fn silent() -> ScriptedFailure {
    ScriptedFailure {
        error_output: String::new(),
        status: String::from(STATUS),
        cost_micro_usd: 10,
        transcript: Transcript::NotRun,
    }
}

/// An agent whose every operation fails silently.
pub fn silent_agent() -> SilentFailure<MemoryAgent> {
    SilentFailure {
        adapter: MemoryAgent::new(AgentScript {
            triage: fails(),
            write_reproduction: fails(),
            analyze_root_cause: fails(),
            write_fix: fails(),
        }),
        status: String::from(STATUS),
    }
}

/// A verifier whose every operation fails silently.
pub fn silent_verifier() -> SilentFailure<MemoryVerifier> {
    SilentFailure {
        adapter: MemoryVerifier::new(VerifierScript {
            check_reproduction: vec![Response::Fail(silent())],
            verify_citations: vec![Response::Fail(silent())],
            verify_fix: vec![Response::Fail(silent())],
        }),
        status: String::from(STATUS),
    }
}

/// A verifier that answers the suite's sample citations.
pub fn answering_verifier() -> contract::verifier::Answering<MemoryVerifier> {
    let base = CommitSha::parse("0123456789abcdef0123456789abcdef01234567").expect("valid SHA");
    let citations = contract::verifier::sample(&base);
    let statuses = vec![CitationStatus::Verified; citations.len()];
    contract::verifier::Answering {
        adapter: MemoryVerifier::new(VerifierScript {
            verify_citations: vec![Response::Answer(statuses)],
            ..VerifierScript::default()
        }),
        base,
        citations,
    }
}

/// A forge whose target branch lacks the suite's commit off it.
pub fn outside_forge() -> MemoryForge {
    MemoryForge::scripted(ForgeScript {
        outside: vec![contract::forge::sample_bases().outside],
        ..ForgeScript::default()
    })
}

/// A forge whose every operation fails silently.
pub fn silent_forge() -> SilentFailure<MemoryForge> {
    SilentFailure {
        adapter: MemoryForge::scripted(ForgeScript {
            post_questions: vec![Response::Fail(silent())],
            open_pull_request: vec![Response::Fail(silent())],
            contains_base: vec![Response::Fail(silent())],
            outside: Vec::new(),
        }),
        status: String::from(STATUS),
    }
}

#[test]
fn in_memory_event_store_passes_contract() {
    assert_eq!(contract::event_store::run(MemoryEventStore::new), Ok(()));
}

// The Evidence suite runs in the unit tests of `src/evidence.rs`: its
// `tampered-content-rejected` clause writes behind the store, which only
// test code inside the crate may do (ADR-004, D9).

/// The contract's `Author` for `MemoryCases`: writes through `put` and
/// `update`, breaks and edits through the suite's own helpers.
struct CasesAuthor;

impl contract::cases::Author<MemoryCases> for CasesAuthor {
    fn fresh(&self) -> MemoryCases {
        MemoryCases::new()
    }

    fn write(&self, adapter: &MemoryCases, name: &str, case: &Case) -> Result<(), String> {
        adapter.put(name, MemoryCase::of(case));
        Ok(())
    }

    fn write_broken(
        &self,
        adapter: &MemoryCases,
        case: &Case,
        broken: contract::cases::Broken,
    ) -> Result<String, String> {
        let mut stored = MemoryCase::of(case);
        let key = contract::cases::break_text(&mut stored.text, broken);
        adapter.put(case.visible.id().as_str(), stored);
        Ok(key)
    }

    fn edit(
        &self,
        adapter: &MemoryCases,
        name: &str,
        part: contract::cases::SourcePart,
    ) -> Result<(), String> {
        let edited = adapter.update(name, |stored| {
            let sources = contract::cases::SourcesMut {
                text: &mut stored.text,
                fix: &mut stored.fix,
                injection: &mut stored.injection,
                oracle: &mut stored.oracle,
                replica: &mut stored.replica,
            };
            contract::cases::edit_sources(sources, part);
        });
        if edited {
            Ok(())
        } else {
            Err(format!("no case stored under {name:?}"))
        }
    }

    fn write_probe_raw(
        &self,
        adapter: &MemoryCases,
        name: &str,
        probe: &boneli_domain::Probe,
    ) -> Result<(), String> {
        adapter.put_probe(name, probe.clone());
        Ok(())
    }
}

#[test]
fn in_memory_cases_passes_contract() {
    assert_eq!(contract::cases::run(&CasesAuthor), Ok(()));
}

/// Each clause passes on its own, on a fresh set.
#[test]
fn in_memory_cases_pass_each_clause_alone() {
    for &clause in contract::cases::CLAUSES {
        assert_eq!(
            contract::cases::check(clause, &CasesAuthor),
            Ok(()),
            "{clause}"
        );
    }
}

#[test]
fn in_memory_build_store_passes_contract() {
    assert_eq!(contract::build_store::run(MemoryBuildStore::new), Ok(()));
}

#[test]
fn in_memory_egress_passes_contract() {
    assert_eq!(
        contract::egress::run(MemoryEgress::new, |egress, session, host| {
            egress.connect(session, host)
        }),
        Ok(())
    );
}

#[test]
fn in_memory_tally_passes_contract() {
    assert_eq!(
        contract::tally::run(
            MemoryTally::new,
            |tally, session, bytes| tally.send(session, bytes),
            |tally, session| tally.hold(session),
        ),
        Ok(())
    );
}

#[test]
fn in_memory_contamination_agent_passes_contract() {
    assert_eq!(
        contract::contamination_agent::run(|| SilentFailure {
            adapter: MemoryContaminationAgent::new("model-x", fails()),
            status: String::from(STATUS),
        }),
        Ok(())
    );
}

#[test]
fn in_memory_environment_agent_passes_contract() {
    assert_eq!(
        contract::environment_agent::run(|| SilentFailure {
            adapter: MemoryEnvironmentAgent::new(fails()),
            status: String::from(STATUS),
        }),
        Ok(())
    );
}

/// The agent answers in order, records every request, and fails by name
/// once its script is used up.
#[test]
fn environment_agent_answers_in_order() {
    use boneli_app::{EnvironmentAgent, EnvironmentProposal, ProposalReport};
    let base = CommitSha::parse("0123456789abcdef0123456789abcdef01234567").expect("sha");
    let question = ProposalReport {
        proposal: EnvironmentProposal::Question {
            text: String::from("which image?"),
        },
        transcript: boneli_domain::Transcript::NotProduced,
        cost_micro_usd: 7,
    };
    let agent = MemoryEnvironmentAgent::new(vec![Response::Answer(question.clone())]);
    let mut request = contract::environment_agent::sample(&base);
    assert_eq!(agent.propose_environment(&request), Ok(question));
    request.attempt = 2;
    let failed = agent.propose_environment(&request).expect_err("used up");
    assert!(
        failed.detail().contains("propose_environment"),
        "{failed:?}"
    );
    let attempts: Vec<u32> = agent.requests().iter().map(|r| r.attempt).collect();
    assert_eq!(attempts, vec![1, 2]);
}

/// A closed session's broker counts nothing more, and two sessions get
/// distinct sockets.
#[test]
fn egress_counts_only_open_sessions() {
    use boneli_app::Egress;
    let egress = MemoryEgress::new();
    let hosts = vec![String::from("a.example:443")];
    let first = egress.open(&hosts).expect("open");
    let second = egress.open(&hosts).expect("open");
    assert_ne!(first.broker.socket, second.broker.socket);
    egress.connect(&first, "a.example:443");
    let record = egress.close(&first).expect("close");
    assert_eq!(record.log, b"allow a.example:443\n".to_vec());
    egress.connect(&first, "a.example:443");
    assert_eq!(egress.open_sessions(), vec![second.id.clone()]);
    let record = egress.close(&second).expect("close");
    assert_eq!(record.connections, vec![(String::from("a.example:443"), 0)]);
}

#[test]
fn in_memory_clock_passes_contract() {
    assert_eq!(contract::clock::run(&StepClock::new(0, 1_000)), Ok(()));
    assert_eq!(contract::clock::run(&StepClock::new(7, 0)), Ok(()));
    // Saturates instead of wrapping.
    assert_eq!(
        contract::clock::run(&StepClock::new(u64::MAX - 1, 1)),
        Ok(())
    );
}

#[test]
fn in_memory_ids_passes_contract() {
    assert_eq!(contract::ids::run(&SequentialIds::new()), Ok(()));
}

/// An agent scripted to end every operation as `end` asks, naming
/// `transcript` where its model ran and `NotRun` where it failed before it.
pub fn ending_agent(end: JobEnd, transcript: &Transcript) -> MemoryAgent {
    fn fail<T>(transcript: Transcript) -> Vec<Response<T>> {
        vec![Response::Fail(ScriptedFailure {
            error_output: String::from("the model stopped"),
            status: String::from(STATUS),
            cost_micro_usd: 10,
            transcript,
        })]
    }
    match end {
        JobEnd::Succeeds => MemoryAgent::new(AgentScript {
            triage: vec![Response::Answer(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: 1,
                transcript: transcript.clone(),
            })],
            write_reproduction: vec![Response::Answer(Written {
                content: b"test".to_vec(),
                cost_micro_usd: 2,
                transcript: transcript.clone(),
            })],
            analyze_root_cause: vec![Response::Answer(RootCauseReport {
                analysis: b"analysis".to_vec(),
                citations: vec![],
                cost_micro_usd: 3,
                transcript: transcript.clone(),
            })],
            write_fix: vec![Response::Answer(Written {
                content: b"diff".to_vec(),
                cost_micro_usd: 4,
                transcript: transcript.clone(),
            })],
        }),
        JobEnd::FailsAfterModel => MemoryAgent::new(AgentScript {
            triage: fail(transcript.clone()),
            write_reproduction: fail(transcript.clone()),
            analyze_root_cause: fail(transcript.clone()),
            write_fix: fail(transcript.clone()),
        }),
        JobEnd::FailsBeforeModel => MemoryAgent::new(AgentScript {
            triage: fail(Transcript::NotRun),
            write_reproduction: fail(Transcript::NotRun),
            analyze_root_cause: fail(Transcript::NotRun),
            write_fix: fail(Transcript::NotRun),
        }),
    }
}

/// The Agent suite under both answers to "does it keep transcripts": with
/// references put into a `MemoryEvidence` first, and with `NotProduced`.
#[test]
fn in_memory_agent_passes_contract() {
    let evidence = MemoryEvidence::new();
    let stored = Transcript::Stored(evidence.put(b"transcript").expect("put"));
    let transcribed = |end| Transcribed {
        adapter: ending_agent(end, &stored),
        evidence: &evidence,
    };
    assert_eq!(
        contract::agent::run(silent_agent, Produces::Transcripts, transcribed),
        Ok(())
    );
    let none = Transcript::NotProduced;
    let untranscribed = |end| Transcribed {
        adapter: ending_agent(end, &none),
        evidence: &evidence,
    };
    assert_eq!(
        contract::agent::run(silent_agent, Produces::NoTranscripts, untranscribed),
        Ok(())
    );
    // Each answer fails the other's suite at its first sub-check that runs
    // a model, so the two are not both vacuous.
    let crossed = contract::agent::run(silent_agent, Produces::NoTranscripts, transcribed)
        .expect_err("stored transcripts under NoTranscripts");
    assert_eq!(crossed.clause, "transcript-stored");
    assert!(
        crossed.detail.starts_with("triage/succeeds:"),
        "{crossed:?}"
    );
}

#[test]
fn in_memory_verifier_passes_contract() {
    assert_eq!(
        contract::verifier::run(answering_verifier, silent_verifier),
        Ok(())
    );
}

#[test]
fn in_memory_forge_passes_contract() {
    assert_eq!(
        contract::forge::run(
            outside_forge,
            silent_forge,
            &contract::sample_ticket(),
            &contract::forge::sample_bases()
        ),
        Ok(())
    );
}

/// An exhausted script names no transcript: no model ran (ADR-069).
#[test]
fn exhausted_script_names_no_transcript() {
    use boneli_app::{Agent, FixRequest};
    let evidence = MemoryEvidence::new();
    let stored = Transcript::Stored(evidence.put(b"transcript").expect("put"));
    let agent = MemoryAgent::new(AgentScript {
        write_fix: vec![Response::Fail(ScriptedFailure {
            transcript: stored.clone(),
            ..silent()
        })],
        ..AgentScript::default()
    });
    let request = FixRequest {
        ticket: contract::sample_ticket(),
        base: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").expect("valid SHA"),
        test: vec![],
        analysis: vec![],
    };
    let scripted = agent.write_fix(&request).expect_err("scripted failure");
    assert_eq!(scripted.transcript(), &stored);
    let exhausted = agent.write_fix(&request).expect_err("script used up");
    assert_eq!(exhausted.transcript(), &Transcript::NotRun);
}

/// The scripts answer in order and an exhausted queue fails with the
/// operation's name instead of panicking.
#[test]
fn scripts_answer_in_order_then_fail_by_name() {
    use boneli_app::{Agent, TriageRequest, Verifier};
    let agent = MemoryAgent::new(AgentScript {
        triage: vec![
            Response::Answer(TriageReport {
                verdict: TriageVerdict::Ready,
                cost_micro_usd: 1,
                transcript: Transcript::NotProduced,
            }),
            Response::Fail(silent()),
        ],
        write_reproduction: vec![Response::Answer(Written {
            content: b"t".to_vec(),
            cost_micro_usd: 2,
            transcript: Transcript::NotProduced,
        })],
        analyze_root_cause: vec![Response::Answer(RootCauseReport {
            analysis: b"a".to_vec(),
            citations: vec![],
            cost_micro_usd: 3,
            transcript: Transcript::NotProduced,
        })],
        write_fix: vec![],
    });
    let base = CommitSha::parse("0123456789abcdef0123456789abcdef01234567").expect("valid SHA");
    let request = TriageRequest {
        ticket: boneli_domain::Ticket {
            source: boneli_domain::TicketSource::Jira,
            key: String::from("K-1"),
            title: String::from("t"),
            body: String::new(),
        },
        base: base.clone(),
        previous: None,
    };
    assert_eq!(agent.triage(&request).map(|r| r.cost_micro_usd), Ok(1));
    let failed = agent.triage(&request).expect_err("scripted failure");
    assert_eq!(failed.detail(), "exit status 3, no error output");
    assert_eq!(failed.cost_micro_usd(), 10);
    let exhausted = agent.triage(&request).expect_err("script used up");
    assert_eq!(exhausted.detail(), "no scripted response for triage");
    assert_eq!(exhausted.cost_micro_usd(), 0);
    assert_eq!(agent.requests().len(), 3);

    let verifier = MemoryVerifier::new(VerifierScript::default());
    let checks = verifier.verify_fix(&base, b"d", b"t");
    assert_eq!(
        checks.map_err(|f| f.detail().to_owned()),
        Err::<FixChecks, _>(String::from("no scripted response for verify_fix"))
    );
}

fn path(text: &str) -> RelativePath {
    RelativePath::parse(text).expect("a valid path")
}

/// A tree path, of any bytes.
fn tpath(bytes: &[u8]) -> TreePath {
    TreePath::parse(bytes).expect("a valid tree path")
}

/// The base's files whose paths the citation rule refuses, one of each
/// class: a backslash, a blank name, a name that is not UTF-8 (ADR-018).
pub fn uncitable() -> Vec<(TreePath, Vec<u8>)> {
    vec![
        (tpath(b"dir\\file"), b"backslash\n".to_vec()),
        (tpath(b" "), b"blank\n".to_vec()),
        (tpath(b"x\xff"), b"not UTF-8\n".to_vec()),
    ]
}

/// The base commit's files: two content files and [`uncitable`].
pub fn base_files() -> Tree {
    let mut files: Tree = [
        (tpath(b"src/lib.rs"), b"fn total() {}\n".to_vec()),
        (tpath(b"README"), b"app".to_vec()),
    ]
    .into_iter()
    .collect();
    files.extend(uncitable());
    files
}

/// The first container of the sandbox fixture.
fn app() -> ContainerName {
    ContainerName::parse("app").expect("a valid name")
}

fn command(program: &str) -> Command {
    Command {
        container: app(),
        program: String::from(program),
        args: vec![],
        environment: vec![],
    }
}

/// Pod limits that fit every spec the sandbox suite builds.
pub fn pod_limits() -> PodLimits {
    PodLimits {
        memory_bytes: 1 << 30,
        processes: 16,
        cpu_millis: 1_000,
        workspace_bytes: 1 << 20,
        workspace_inodes: 1_000,
        tmp_bytes: 1 << 20,
        shm_bytes: 1 << 20,
    }
}

/// A scripted program that ends with `code`.
fn program(name: &str, code: i32) -> Program {
    Program {
        name: String::from(name),
        args: vec![],
        result: ExecResult {
            status: ExitStatus::Code(code),
            stdout: vec![],
            stderr: vec![],
            refusals: Refusals::none(),
            throttled: false,
        },
        runs_ms: 0,
        writes: vec![],
        outside: vec![],
        copies: vec![],
        provokes: vec![],
        ends: vec![],
    }
}

/// `program`, called with the one argument `arg`.
fn with_arg(program: Program, arg: &str) -> Program {
    Program {
        args: vec![String::from(arg)],
        ..program
    }
}

/// A scripted program that exits 0 and was refused these calls.
fn refused_program(name: &str, entries: Vec<Refusal>) -> Program {
    let mut program = program(name, 0);
    program.result.refusals.entries = entries;
    program
}

/// `program`, ending with `status`.
fn ending_with(status: ExitStatus, mut program: Program) -> Program {
    program.result.status = status;
    program
}

/// The fixture's command with the one argument `arg`.
fn command_with(program: &str, arg: &str) -> Command {
    Command {
        args: vec![String::from(arg)],
        ..command(program)
    }
}

/// How the suite makes the service recorders of a sandbox stop.
fn lose(adapter: &MemorySandbox, id: &SandboxId) {
    adapter.lose_recorders(id);
}

/// What the program `refused` is refused: a new user namespace.
fn refusal() -> Refusal {
    Refusal {
        row: String::from("NewUserNamespace"),
        syscall: String::from("unshare"),
        arguments: String::from("flags=CLONE_NEWUSER"),
        errno: String::from("EPERM"),
        count: 1,
        pid: Some(1),
        comm: Some(String::from("refused")),
    }
}

/// What the service `serve-refused a` is refused.
fn service_refusal() -> Refusal {
    Refusal {
        pid: Some(2),
        comm: Some(String::from("serve-a")),
        ..other_service_refusal()
    }
}

/// What the service `serve-refused b` is refused, and the kind of others.
fn other_service_refusal() -> Refusal {
    Refusal {
        row: String::from("SocketFamily"),
        syscall: String::from("socket"),
        arguments: String::from("domain=AF_VSOCK, type=SOCK_STREAM, protocol=0"),
        errno: String::from("EAFNOSUPPORT"),
        count: 1,
        pid: Some(1),
        comm: Some(String::from("serve-b")),
    }
}

/// What `refused-kinds` is refused: one kind, then another three times.
fn kinds() -> Vec<Refusal> {
    vec![
        Refusal {
            comm: Some(String::from("refused-kinds")),
            ..other_service_refusal()
        },
        Refusal {
            count: 3,
            comm: Some(String::from("refused-kinds")),
            ..refusal()
        },
    ]
}

/// What `refused-zero` is refused.
fn zero_refusal() -> Refusal {
    Refusal {
        comm: Some(String::from("refused-zero")),
        ..refusal()
    }
}

/// What the service `serve-ending` is refused.
fn ending_refusal() -> Refusal {
    Refusal {
        comm: Some(String::from("serve-ending")),
        ..refusal()
    }
}

/// What `refused-hang` is refused before it hangs.
fn hang_refusal() -> Refusal {
    Refusal {
        comm: Some(String::from("refused-hang")),
        ..refusal()
    }
}

/// The record of `serve-refused a` after `again`: the first call's kind
/// twice more, and another.
fn after_again() -> Vec<Refusal> {
    vec![
        Refusal {
            count: 3,
            ..service_refusal()
        },
        Refusal {
            comm: Some(String::from("serve-a")),
            ..refusal()
        },
    ]
}

/// The complete record of one refusal.
fn refusals(refusal: Refusal) -> Refusals {
    Refusals {
        entries: vec![refusal],
        complete: true,
    }
}

/// What the fixture's `skip` writes (ADR-089, D4): a file and an empty
/// directory in `skips/a`, an empty directory `skips/e` and a FIFO
/// `skips/e.p`, which sort the other way round in tree order, a socket and
/// a device.
fn skip_writes() -> Vec<(RelativePath, Write)> {
    vec![
        (path("skips/a/x"), Write::File(b"x".to_vec())),
        (
            path("skips/a/y"),
            Write::Skipped(SkippedKind::EmptyDirectory),
        ),
        (path("skips/e"), Write::Skipped(SkippedKind::EmptyDirectory)),
        (path("skips/e.p"), Write::Skipped(SkippedKind::Fifo)),
        (path("skips/sock"), Write::Skipped(SkippedKind::Socket)),
        (path("skips/w"), Write::Skipped(SkippedKind::Device)),
    ]
}

/// The listing `skip` leaves, in tree order.
fn skip_listing() -> Vec<SkippedNode> {
    [
        ("skips/a/y", SkippedKind::EmptyDirectory),
        ("skips/e.p", SkippedKind::Fifo),
        ("skips/e", SkippedKind::EmptyDirectory),
        ("skips/sock", SkippedKind::Socket),
        ("skips/w", SkippedKind::Device),
    ]
    .into_iter()
    .map(|(at, kind)| SkippedNode {
        path: TreePath::from(path(at)),
        kind,
    })
    .collect()
}

/// The programs of the sandbox fixture: `write` writes `out/sub/result.txt`,
/// `exit-3` exits 3, `plant` writes `/tmp/planted/sub/result.txt` outside the
/// workspace, `link` makes `out/sub/result.txt` a symlink to it, `through`
/// makes `out` a symlink to its directory, `read` copies `out/sub/result.txt`
/// to `copied.txt`, `overwrite` writes `out/sub/result.txt` again, `relative`
/// links it to `../../sentinel.txt`, which it writes, `print` prints
/// `printed`, `print-err` prints it on the error output, `serve` writes
/// like `write` as a service, `settle` does nothing, because a scripted
/// service has written when `start` returns, `hang` runs for 200 ms,
/// `refused` was refused [`refusal`] and exits 1, `refused-zero`
/// [`zero_refusal`] and exits 0, `refused-kinds` [`kinds`] and ends by a
/// signal,
/// `refused-hang` [`hang_refusal`] before it runs for 200 ms,
/// `serve-refused` with the argument `a` [`service_refusal`] and with `b`
/// [`other_service_refusal`] as services, `settled` does nothing, as
/// `settle`, `again` makes `serve-refused a` be refused [`after_again`],
/// and `end` ends the service `serve-ending`, refused [`ending_refusal`].
pub fn sandbox_programs() -> Vec<Program> {
    vec![
        Program {
            writes: skip_writes(),
            ..program("skip", 0)
        },
        Program {
            writes: vec![(path("out/sub/result.txt"), Write::File(b"written".to_vec()))],
            ..program("write", 0)
        },
        program("exit-3", 3),
        Program {
            outside: vec![(
                String::from("/tmp/planted/sub/result.txt"),
                b"outside".to_vec(),
            )],
            ..program("plant", 0)
        },
        Program {
            writes: vec![(
                path("out/sub/result.txt"),
                Write::Symlink(b"/tmp/planted/sub/result.txt".to_vec()),
            )],
            ..program("link", 0)
        },
        Program {
            writes: vec![(path("out"), Write::Symlink(b"/tmp/planted".to_vec()))],
            ..program("through", 0)
        },
        Program {
            copies: vec![(
                format!("{WORKSPACE}/out/sub/result.txt"),
                path("copied.txt"),
            )],
            ..program("read", 0)
        },
        Program {
            writes: vec![(
                path("out/sub/result.txt"),
                Write::File(b"overwritten".to_vec()),
            )],
            ..program("overwrite", 0)
        },
        Program {
            writes: vec![
                (path("sentinel.txt"), Write::File(b"outside".to_vec())),
                (
                    path("out/sub/result.txt"),
                    Write::Symlink(b"../../sentinel.txt".to_vec()),
                ),
            ],
            ..program("relative", 0)
        },
        Program {
            result: ExecResult {
                status: ExitStatus::Code(0),
                stdout: b"printed".to_vec(),
                stderr: vec![],
                refusals: Refusals::none(),
                throttled: false,
            },
            ..program("print", 0)
        },
        Program {
            result: ExecResult {
                status: ExitStatus::Code(0),
                stdout: vec![],
                stderr: b"printed".to_vec(),
                refusals: Refusals::none(),
                throttled: false,
            },
            ..program("print-err", 0)
        },
        Program {
            writes: vec![(path("out/sub/result.txt"), Write::File(b"written".to_vec()))],
            ..program("serve", 0)
        },
        program("settle", 0),
        Program {
            runs_ms: 200,
            ..program("hang", 0)
        },
        ending_with(
            ExitStatus::Code(1),
            refused_program("refused", vec![refusal()]),
        ),
        refused_program("refused-zero", vec![zero_refusal()]),
        ending_with(
            ExitStatus::Signal(6),
            refused_program("refused-kinds", kinds()),
        ),
        refused_program("serve-ending", vec![ending_refusal()]),
        Program {
            ends: vec![(String::from("serve-ending"), vec![])],
            ..program("end", 0)
        },
        Program {
            runs_ms: 200,
            ..refused_program("refused-hang", vec![hang_refusal()])
        },
        with_arg(
            refused_program("serve-refused", vec![service_refusal()]),
            "a",
        ),
        with_arg(
            refused_program("serve-refused", vec![other_service_refusal()]),
            "b",
        ),
        program("settled", 0),
        Program {
            provokes: vec![(
                String::from("serve-refused"),
                vec![String::from("a")],
                after_again(),
            )],
            ..program("again", 0)
        },
    ]
}

/// A sandbox with the programs of [`sandbox_programs`].
pub fn workspace() -> contract::sandbox::Workspace<MemorySandbox> {
    contract::sandbox::Workspace {
        adapter: MemorySandbox::new(sandbox_programs()),
        spec: SandboxSpec {
            phase: Phase::Verify,
            containers: vec![ContainerSpec {
                name: app(),
                rootfs: RootfsRef::new(String::from("rootfs-1")),
            }],
            workspace: WorkspaceBytes::new(vec![]),
            dependencies: vec![],
            brokers: vec![],
            limits: pod_limits(),
            user: 1000,
        },
        limits: Limits {
            wall_ms: 1_000,
            output_bytes: 1 << 20,
        },
        write: command("write"),
        path: path("out/sub/result.txt"),
        content: b"written".to_vec(),
        exit: command("exit-3"),
        status: ExitStatus::Code(3),
        container: ContainerSpec {
            name: ContainerName::parse("db").expect("a valid name"),
            rootfs: RootfsRef::new(String::from("rootfs-2")),
        },
        plant: command("plant"),
        outside: b"outside".to_vec(),
        link: command("link"),
        through: command("through"),
        broker: Broker {
            name: BrokerName::parse("sql").expect("a valid name"),
            socket: String::from("/run/brokers/sql.sock"),
        },
        dependency: path("out"),
        nested: path("out/sub"),
        read: command("read"),
        copied: path("copied.txt"),
        overwrite: command("overwrite"),
        overwritten: b"overwritten".to_vec(),
        relative: command("relative"),
        print: command("print"),
        printed: b"printed".to_vec(),
        print_err: command("print-err"),
        service: command("serve"),
        settle: command("settle"),
        hang: command("hang"),
        hang_limits: Limits {
            wall_ms: 10,
            output_bytes: 1 << 20,
        },
        refused: command("refused"),
        refusal: refusal(),
        refused_zero: command("refused-zero"),
        zero_refusal: zero_refusal(),
        refused_kinds: command("refused-kinds"),
        kinds: kinds(),
        refused_hang: command("refused-hang"),
        hang_refusal: hang_refusal(),
        refused_services: [
            contract::sandbox::RefusedService {
                command: command_with("serve-refused", "a"),
                refusal: service_refusal(),
                settled: command("settled"),
            },
            contract::sandbox::RefusedService {
                command: command_with("serve-refused", "b"),
                refusal: other_service_refusal(),
                settled: command("settled"),
            },
        ],
        again: command("again"),
        after_again: after_again(),
        ending_service: contract::sandbox::RefusedService {
            command: command("serve-ending"),
            refusal: ending_refusal(),
            settled: command("settled"),
        },
        end: command("end"),
        unstartable: command("no-such-program"),
        skip: command("skip"),
        skipped: skip_listing(),
    }
}

#[test]
fn in_memory_sandbox_passes_contract() {
    assert_eq!(contract::sandbox::run(workspace, edit, lose), Ok(()));
}

const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER: &str = "89abcdef0123456789abcdef0123456789abcdef";
const LATER: &str = "fedcba9876543210fedcba9876543210fedcba98";
/// The content of the file only the later commit holds (ADR-100, D1).
const LATER_ONLY: &[u8] = b"later-only canary: the fix that came after the base\n";
/// The name of that file.
const LATER_PATH: &[u8] = b"later-only-path-canary-the-fix-adds";
/// The text the later commit adds to a file of the base.
const LATER_EDIT: &[u8] = b"later-only edit canary: the fix changed a base file\n";

/// The texts only the later commit holds: content, name, edit.
pub fn later_only() -> Vec<Vec<u8>> {
    vec![
        LATER_ONLY.to_vec(),
        LATER_PATH.to_vec(),
        LATER_EDIT.to_vec(),
    ]
}

/// The base's files plus the later commit's fix: a new file and an edit
/// of `README`.
pub fn later_files() -> Tree {
    let mut files = base_files();
    files.insert(tpath(LATER_PATH), LATER_ONLY.to_vec());
    let readme = files
        .get_mut(&tpath(b"README"))
        .expect("README at the base");
    readme.extend_from_slice(b"\n");
    readme.extend_from_slice(LATER_EDIT);
    files
}

/// A repository with a base commit holding two files and one uncitable
/// file of each class, and a later commit that adds the fix.
pub fn repository() -> contract::git::Repository<MemoryGit> {
    let repo = RepoUrl::new(String::from("https://example.invalid/app.git"));
    let base = CommitSha::parse(BASE).expect("valid SHA");
    let later = CommitSha::parse(LATER).expect("valid SHA");
    let base_only = RepoUrl::new(String::from("https://example.invalid/app-base-only.git"));
    let files = base_files();
    contract::git::Repository {
        adapter: MemoryGit::new(vec![
            GitCommit {
                repo: repo.clone(),
                sha: base.clone(),
                files: files.clone(),
            },
            GitCommit {
                repo: repo.clone(),
                sha: later.clone(),
                files: later_files(),
            },
            GitCommit {
                repo: base_only.clone(),
                sha: base.clone(),
                files,
            },
        ]),
        repo,
        base,
        path: path("src/lib.rs"),
        content: b"fn total() {}\n".to_vec(),
        missing: path("src/missing.rs"),
        unknown: CommitSha::parse(OTHER).expect("valid SHA"),
        edited: b"fn total() { 1 }\n".to_vec(),
        metadata: metadata(),
        uncitable: uncitable(),
        later,
        later_only: later_only(),
        base_only,
        // The tree alone; pinned by `memory_git_snapshots_hold_no_metadata`.
        snapshots_hold_metadata: false,
        // No metadata, so no object store either.
        object_stores: Vec::new(),
    }
}

/// Repository metadata an agent could leave in a workspace: a config that
/// names a command for `core.fsmonitor` and a hooks directory, a hook git
/// runs when it writes an index, and the config of a nested repository.
/// The sentinel is an absolute path outside anything an adapter creates or
/// removes, unique to each fixture, as `Tripwire` requires; `MemoryGit`
/// runs nothing, so here it is only an example and is never created.
pub fn metadata() -> Vec<(RelativePath, Vec<u8>)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let sentinel = std::env::temp_dir()
        .join(format!("boneli-tripwire-{}-{n}", std::process::id()))
        .join("tripped");
    let touch = format!("touch {}", sentinel.display());
    vec![
        (
            path(".git/config"),
            format!("[core]\n\tfsmonitor = {touch}\n\thooksPath = .git/hooks\n").into_bytes(),
        ),
        (
            path(".git/hooks/post-index-change"),
            format!("#!/bin/sh\n{touch}\n").into_bytes(),
        ),
        (
            path("sub/.git/config"),
            format!("[core]\n\tfsmonitor = {touch}\n").into_bytes(),
        ),
    ]
}

/// `MemoryGit` runs nothing, so nothing it does can trip.
pub struct NothingRuns;

impl contract::git::Tripwire<MemoryGit> for NothingRuns {
    fn tripped(&self, _adapter: &MemoryGit) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
}

/// A snapshot of `MemoryGit` is the tree alone, with no repository
/// metadata, so it holds no object and names no commit; its bytes are
/// the files, which the clause reads itself. A snapshot that did hold
/// metadata is an error: this hook could not read it.
pub struct NoMetadata;

impl contract::git::History<MemoryGit> for NoMetadata {
    fn held(&self, _adapter: &MemoryGit, snapshot: &[u8]) -> Result<contract::git::Held, String> {
        let tree = unpack_tree(snapshot).map_err(|e| format!("not a snapshot: {e}"))?;
        match tree.keys().filter(|p| p.is_repository_metadata()).count() {
            0 => Ok(contract::git::Held::default()),
            n => Err(format!("the snapshot holds {n} metadata entries")),
        }
    }
}

/// The remote of `MemoryGit` is its own state.
pub struct MemoryRemote;

impl contract::git::Remote<MemoryGit> for MemoryRemote {
    fn branch(
        &self,
        adapter: &MemoryGit,
        repo: &RepoUrl,
        branch: &BranchName,
    ) -> Result<Option<(CommitSha, Vec<CommitSha>)>, String> {
        Ok(adapter.branch(repo, branch))
    }
}

/// One field of `MemoryGit`'s formats; `None` when it runs past the end.
fn take_field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length: [u8; 8] = rest.get(..8)?.try_into().ok()?;
    let n = usize::try_from(u64::from_be_bytes(length)).ok()?;
    let bytes = rest.get(8..8usize.checked_add(n)?)?;
    *rest = &rest[8 + n..];
    Some(bytes)
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Moves every change of `from` in a diff of `MemoryGit`'s format to `to`;
/// a malformed diff comes back as it was.
pub fn retarget(diff: &[u8], from: &RelativePath, to: &RelativePath) -> Vec<u8> {
    let mut rest = diff;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let Some(path) = take_field(&mut rest) else {
            return diff.to_vec();
        };
        let path = if path == from.as_str().as_bytes() {
            to.as_str().as_bytes()
        } else {
            path
        };
        put_field(&mut out, path);
        let Some((&tag, tail)) = rest.split_first() else {
            return diff.to_vec();
        };
        rest = tail;
        out.push(tag);
        if tag == 1 {
            let Some(content) = take_field(&mut rest) else {
                return diff.to_vec();
            };
            put_field(&mut out, content);
        }
    }
    out
}

/// Sets or removes a file in a workspace of `MemoryGit`'s snapshot format.
pub fn edit(workspace: &[u8], file: &TreePath, content: Option<&[u8]>) -> Vec<u8> {
    let mut tree = unpack_tree(workspace).expect("the adapter's own snapshot");
    match content {
        Some(content) => tree.insert(file.clone(), content.to_vec()),
        None => tree.remove(file),
    };
    pack_tree(&tree)
}

#[test]
fn in_memory_git_passes_contract() {
    assert_eq!(
        contract::git::run(
            repository,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata
        ),
        Ok(())
    );
}

fn git_clause(result: Result<(), contract::Violation>) -> (&'static str, String) {
    match result {
        Ok(()) => ("", String::new()),
        Err(v) => (v.clause, v.detail),
    }
}

/// A metadata fixture that holds a content path would let an adapter that
/// treats metadata as content pass `same-diff` on that entry alone.
#[test]
fn metadata_fixture_must_be_metadata() {
    let content = || {
        let mut r = repository();
        r.metadata.push((path("src/x.rs"), b"fn x() {}\n".to_vec()));
        r
    };
    let (clause, detail) = git_clause(contract::git::run(
        content,
        edit,
        retarget,
        &NothingRuns,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
    assert!(detail.contains("src/x.rs"), "{detail}");
}

/// An `edit` that never writes metadata into the workspace makes the
/// clause vacuous: the adapter never sees any (review of #61).
#[test]
fn metadata_fixture_must_reach_the_workspace() {
    let skipping = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if p.is_repository_metadata() {
            w.to_vec()
        } else {
            edit(w, p, c)
        }
    };
    let (clause, detail) = git_clause(contract::git::run(
        repository,
        skipping,
        retarget,
        &NothingRuns,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
}

/// `apply-refuses` is only as good as the diff it applies: a `retarget`
/// that makes garbage, or ignores its target, is a violation, and so is a
/// base that already has the twin path.
#[test]
fn retarget_must_make_a_diff_that_applies() {
    let garbage = |_: &[u8], _: &RelativePath, _: &RelativePath| b"garbage".to_vec();
    let ignores = |d: &[u8], _: &RelativePath, _: &RelativePath| d.to_vec();
    for result in [
        contract::git::run(
            repository,
            edit,
            garbage,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        ),
        contract::git::run(
            repository,
            edit,
            ignores,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        ),
    ] {
        let (clause, detail) = git_clause(result);
        assert_eq!(clause, "workspace-metadata-inert", "{detail}");
        assert!(detail.starts_with("fixture:"), "{detail}");
        assert!(detail.contains("retarget"), "{detail}");
    }
    let twin_exists = || {
        let r = repository();
        let mut files = base_files();
        files.insert(tpath(b"src/missing.rs.twin"), b"here".to_vec());
        contract::git::Repository {
            adapter: MemoryGit::new(vec![GitCommit {
                repo: r.repo.clone(),
                sha: r.base.clone(),
                files,
            }]),
            ..r
        }
    };
    let (clause, detail) = git_clause(contract::git::run(
        twin_exists,
        edit,
        retarget,
        &NothingRuns,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
    assert!(detail.contains("twin"), "{detail}");
}

/// Every metadata entry must reach the workspace on its own and in the
/// full set: an `edit` that skips the nested entry, or drops it once the
/// top-level `.git` is there, would let an adapter that drops only the
/// top-level `.git` pass (review round 2 of #61).
#[test]
fn metadata_fixture_entries_each_reach_the_workspace() {
    let skip_nested = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if p.is_repository_metadata() && !p.as_bytes().starts_with(b".git/") {
            w.to_vec()
        } else {
            edit(w, p, c)
        }
    };
    let drop_nested_later = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        let top = unpack_tree(w)
            .expect("a workspace")
            .keys()
            .any(|k| k.as_bytes().starts_with(b".git/"));
        if top && p.is_repository_metadata() && !p.as_bytes().starts_with(b".git/") {
            w.to_vec()
        } else {
            edit(w, p, c)
        }
    };
    for result in [
        contract::git::run(
            repository,
            skip_nested,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        ),
        contract::git::run(
            repository,
            drop_nested_later,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        ),
    ] {
        let (clause, detail) = git_clause(result);
        assert_eq!(clause, "workspace-metadata-inert", "{detail}");
        assert!(detail.starts_with("fixture:"), "{detail}");
        assert!(detail.contains("sub/.git/config"), "{detail}");
    }
}

/// The refusal must come from the metadata rule, not from a diff that
/// `retarget` broke for metadata targets: a diff retargeted to each
/// metadata path and back must apply (review round 2 of #61).
#[test]
fn retarget_must_round_trip_through_metadata_paths() {
    let garbles_metadata = |d: &[u8], from: &RelativePath, to: &RelativePath| {
        if to.is_repository_metadata() {
            b"garbage".to_vec()
        } else {
            retarget(d, from, to)
        }
    };
    let (clause, detail) = git_clause(contract::git::run(
        repository,
        edit,
        garbles_metadata,
        &NothingRuns,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
    assert!(detail.contains(".git/config"), "{detail}");
}

/// Each fixture gets its own sentinel, so tests that run in parallel cannot
/// clear each other's (review round 2 of #61).
#[test]
fn fixture_sentinels_are_unique() {
    assert_ne!(repository().metadata, repository().metadata);
}

/// No metadata: every adapter would pass, so it is a violation.
#[test]
fn metadata_fixture_must_not_be_empty() {
    let empty = || contract::git::Repository {
        metadata: vec![],
        ..repository()
    };
    let (clause, detail) = git_clause(contract::git::run(
        empty,
        edit,
        retarget,
        &NothingRuns,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
}

/// Fixtures that would make `uncitable-paths-carried` vacuous are
/// violations, not passes (ADR-018, D6): an empty list, a list without a
/// class, a citable or metadata path in it, an `edit` that skips
/// uncitable paths, and a base that has a twin.
#[test]
fn uncitable_fixture_guards() {
    let with = |list: Vec<(TreePath, Vec<u8>)>| {
        move || contract::git::Repository {
            uncitable: list.clone(),
            ..repository()
        }
    };
    let without = |k: usize| {
        let mut list = uncitable();
        list.remove(k);
        list
    };
    let plus = |p: &[u8]| {
        let mut list = uncitable();
        list.push((tpath(p), b"x".to_vec()));
        list
    };
    let skipping = |w: &[u8], p: &TreePath, c: Option<&[u8]>| {
        if p.citable().is_err() {
            w.to_vec()
        } else {
            edit(w, p, c)
        }
    };
    let twin_at_base = || {
        let r = repository();
        let mut files = base_files();
        files.insert(tpath(" \u{200B}".as_bytes()), b"twin".to_vec());
        contract::git::Repository {
            adapter: MemoryGit::new(vec![GitCommit {
                repo: r.repo.clone(),
                sha: r.base.clone(),
                files,
            }]),
            ..r
        }
    };
    let run = |make: &dyn Fn() -> contract::git::Repository<MemoryGit>| {
        contract::git::run(
            make,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        )
    };
    let cases: Vec<(&str, Result<(), contract::Violation>, &str)> = vec![
        ("empty", run(&with(vec![])), "no uncitable paths"),
        ("no backslash", run(&with(without(0))), "a backslash"),
        ("no blank", run(&with(without(1))), "blank"),
        ("no non-UTF-8", run(&with(without(2))), "not UTF-8"),
        (
            "citable",
            run(&with(plus(b"src/lib.rs"))),
            "path 3 is citable",
        ),
        (
            "metadata",
            run(&with(plus(b".git/x\\y"))),
            "path 3 is repository metadata",
        ),
        (
            "skipping edit",
            contract::git::run(
                repository,
                skipping,
                retarget,
                &NothingRuns,
                &MemoryRemote,
                &NoMetadata,
            ),
            "does not write path 0",
        ),
        ("twin at the base", run(&twin_at_base), "twin of path 1"),
    ];
    for (name, result, words) in cases {
        let (clause, detail) = git_clause(result);
        assert_eq!(clause, "uncitable-paths-carried", "{name}: {detail}");
        assert!(detail.starts_with("fixture:"), "{name}: {detail}");
        assert!(detail.contains(words), "{name}: {detail}");
    }
}

/// One container, `.git/objects/claimed`, holding `contents`; none for no
/// contents.
fn claimed(contents: &[Vec<u8>]) -> Vec<contract::git::Container> {
    if contents.is_empty() {
        return Vec::new();
    }
    vec![contract::git::Container {
        entries: vec![tpath(b".git/objects/claimed")],
        objects: contents.to_vec(),
    }]
}

/// A hook that reports one metadata entry more than the snapshot holds,
/// so planted metadata changes its answer, with the given commits and
/// object contents in one container: what a hook that reads metadata, but
/// not well, says.
struct Claims {
    commits: Vec<CommitSha>,
    contents: Vec<Vec<u8>>,
}

impl contract::git::History<MemoryGit> for Claims {
    fn held(&self, _: &MemoryGit, snapshot: &[u8]) -> Result<contract::git::Held, String> {
        let tree = unpack_tree(snapshot).map_err(|e| format!("not a snapshot: {e}"))?;
        Ok(contract::git::Held {
            metadata: 1 + tree.keys().filter(|p| p.is_repository_metadata()).count(),
            commits: self.commits.clone(),
            containers: claimed(&self.contents),
        })
    }
}

/// `Claims` with the later commit and its texts for the later snapshot,
/// and for the base snapshots the base, `containers` and `metadata`
/// entries: a hook whose base answers the container guards judge.
struct BaseContainers {
    metadata: usize,
    containers: Vec<contract::git::Container>,
}

impl contract::git::History<MemoryGit> for BaseContainers {
    fn held(&self, g: &MemoryGit, snapshot: &[u8]) -> Result<contract::git::Held, String> {
        if snapshot.windows(LATER_ONLY.len()).any(|w| w == LATER_ONLY) {
            let later = CommitSha::parse(LATER).expect("valid SHA");
            return Claims {
                commits: vec![later],
                contents: later_only(),
            }
            .held(g, snapshot);
        }
        Ok(contract::git::Held {
            metadata: self.metadata,
            commits: vec![CommitSha::parse(BASE).expect("valid SHA")],
            containers: self.containers.clone(),
        })
    }
}

/// `NoMetadata` for a snapshot that holds a later text, and one metadata
/// entry for any other: the later snapshot answered as the fixture says,
/// the base ones against it.
struct BaseClaims;

impl contract::git::History<MemoryGit> for BaseClaims {
    fn held(&self, g: &MemoryGit, snapshot: &[u8]) -> Result<contract::git::Held, String> {
        if snapshot.windows(LATER_ONLY.len()).any(|w| w == LATER_ONLY) {
            NoMetadata.held(g, snapshot)
        } else {
            Ok(contract::git::Held {
                metadata: 1,
                ..contract::git::Held::default()
            })
        }
    }
}

/// A hook that gives the same answer for every snapshot.
struct Constant(contract::git::Held);

impl contract::git::History<MemoryGit> for Constant {
    fn held(&self, _: &MemoryGit, _: &[u8]) -> Result<contract::git::Held, String> {
        Ok(self.0.clone())
    }
}

/// Fixtures and hooks that would make `snapshot-holds-only-the-base`
/// vacuous are violations, not passes (ADR-100, D1): a later commit that
/// is the base, a base-only repository that is the repository or holds the
/// later commit, no text, a text shorter than `MIN_LATER_ONLY`, a text the
/// later commit's snapshot does not hold, a hook that reads no metadata
/// (a blind one, a constant one, one that contradicts itself), a hook
/// that reads metadata but finds no text in its objects or never names the
/// later commit, and a hook that cannot read.
#[test]
fn history_fixture_guards() {
    struct Failing;
    impl contract::git::History<MemoryGit> for Failing {
        fn held(&self, _: &MemoryGit, _: &[u8]) -> Result<contract::git::Held, String> {
            Err(String::from("cannot read the packs"))
        }
    }
    let base = || CommitSha::parse(BASE).expect("valid SHA");
    let later = || CommitSha::parse(LATER).expect("valid SHA");
    let later_is_base = || {
        let r = repository();
        contract::git::Repository {
            later: r.base.clone(),
            ..r
        }
    };
    let same_repository = || {
        let r = repository();
        contract::git::Repository {
            base_only: r.repo.clone(),
            ..r
        }
    };
    // A base-only repository that holds the later commit too.
    let later_in_base_only = || {
        let r = repository();
        let base_only = RepoUrl::new(String::from("https://example.invalid/app-both.git"));
        let adapter = MemoryGit::new(vec![
            GitCommit {
                repo: r.repo.clone(),
                sha: r.base.clone(),
                files: base_files(),
            },
            GitCommit {
                repo: r.repo.clone(),
                sha: r.later.clone(),
                files: later_files(),
            },
            GitCommit {
                repo: base_only.clone(),
                sha: r.base.clone(),
                files: base_files(),
            },
            GitCommit {
                repo: base_only.clone(),
                sha: r.later.clone(),
                files: later_files(),
            },
        ]);
        contract::git::Repository {
            adapter,
            base_only,
            ..r
        }
    };
    let no_text = || contract::git::Repository {
        later_only: Vec::new(),
        ..repository()
    };
    let with_text = |k: usize, text: Vec<u8>| {
        let mut r = repository();
        r.later_only[k] = text;
        r
    };
    let short = || with_text(1, LATER_PATH[..contract::git::MIN_LATER_ONLY - 1].to_vec());
    let at_least = || {
        let mut r = repository();
        for text in &mut r.later_only {
            text.truncate(contract::git::MIN_LATER_ONLY);
        }
        r
    };
    let elsewhere = || {
        with_text(
            2,
            b"a text no commit of the repository holds at all".to_vec(),
        )
    };
    let run = |make: &dyn Fn() -> contract::git::Repository<MemoryGit>| {
        contract::git::run(
            make,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata,
        )
    };
    // The suite with `history`, on a fixture that says whether the
    // snapshots hold metadata as `declared` does.
    let hooked_as = |declared: bool, history: &dyn contract::git::History<MemoryGit>| {
        struct By<'a>(&'a dyn contract::git::History<MemoryGit>);
        impl contract::git::History<MemoryGit> for By<'_> {
            fn held(&self, g: &MemoryGit, s: &[u8]) -> Result<contract::git::Held, String> {
                self.0.held(g, s)
            }
        }
        let make = || contract::git::Repository {
            snapshots_hold_metadata: declared,
            ..repository()
        };
        contract::git::run(
            make,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &By(history),
        )
    };
    let hooked = |history: &dyn contract::git::History<MemoryGit>| hooked_as(false, history);
    let cases: Vec<(&str, Result<(), contract::Violation>, &str)> = vec![
        (
            "later is the base",
            run(&later_is_base),
            "fixture: the later commit is the base",
        ),
        (
            "base-only is the repository",
            run(&same_repository),
            "fixture: the base-only repository is the repository",
        ),
        (
            "no text",
            run(&no_text),
            "fixture: the later commit has no text",
        ),
        (
            "short text",
            run(&short),
            "fixture: the later commit's text 1 has 31 bytes",
        ),
        (
            "base-only holds the later commit",
            run(&later_in_base_only),
            "fixture: the base-only repository holds the later commit",
        ),
        (
            "text elsewhere",
            run(&elsewhere),
            "fixture: the later commit's snapshot (",
        ),
        (
            "blind hook",
            hooked(&Constant(contract::git::Held::default())),
            "fixture: the history hook reports no metadata in the later snapshot with 3 \
             metadata entries planted",
        ),
        (
            "constant hook",
            hooked(&Constant(contract::git::Held {
                metadata: 1,
                commits: vec![later()],
                containers: claimed(&later_only()),
            })),
            "fixture: the history hook answers the same for the later snapshot",
        ),
        (
            "hook that contradicts itself",
            hooked(&Constant(contract::git::Held {
                metadata: 0,
                commits: vec![later()],
                containers: Vec::new(),
            })),
            "fixture: the history hook reports no metadata in the later snapshot and still \
             lists 1 commits and containers",
        ),
        (
            "hook without the texts",
            hooked_as(
                true,
                &Claims {
                    commits: vec![later()],
                    contents: vec![later_only()[0].clone(), later_only()[1].clone()],
                },
            ),
            "fixture: the history hook reads 1 metadata entries and 2 objects in the later \
             commit's snapshot, none of them holding its text 2",
        ),
        (
            "hook names the base only",
            hooked_as(
                true,
                &Claims {
                    commits: vec![base()],
                    contents: later_only(),
                },
            ),
            "fixture: the history hook names 1 commits in the later commit's snapshot",
        ),
        (
            "commit-less hook",
            hooked_as(
                true,
                &Claims {
                    commits: Vec::new(),
                    contents: later_only(),
                },
            ),
            "fixture: the history hook names 0 commits in the later commit's snapshot",
        ),
        (
            "hook that reads none where the snapshots hold metadata",
            hooked_as(true, &NoMetadata),
            "fixture: the fixture says the adapter's snapshots hold repository metadata, and \
             the history hook reports none in the later snapshot",
        ),
        (
            "hook that reads some where the snapshots hold none",
            hooked(&Claims {
                commits: vec![later()],
                contents: later_only(),
            }),
            "fixture: the fixture says the adapter's snapshots hold no repository metadata, \
             and the history hook reports 1 entries in the later snapshot",
        ),
        (
            "base answered against the declaration",
            hooked(&BaseClaims),
            "fixture: the fixture says the adapter's snapshots hold no repository metadata, \
             and the history hook reports 1 entries in the base snapshot",
        ),
        (
            "failing hook",
            hooked(&Failing),
            "the history hook cannot read the later snapshot: cannot read the packs",
        ),
    ];
    for (name, result, words) in cases {
        let (clause, detail) = git_clause(result);
        assert_eq!(clause, "snapshot-holds-only-the-base", "{name}: {detail}");
        assert!(detail.starts_with(words), "{name}: {detail}");
    }
    // Texts of exactly `MIN_LATER_ONLY` bytes are enough.
    assert_eq!(run(&at_least), Ok(()));
}

/// The container guards of `snapshot-holds-only-the-base` refuse a base
/// answer whose containers cannot hold what they claim (ADR-100, D1; #368):
/// a container with no entry or no object, an entry that is not
/// repository metadata (look-alikes included), an entry the snapshot does
/// not hold, the same object content twice in one container or in two,
/// more container entries than the count, and an entry outside the
/// fixture's object stores (G6: the index, nested metadata, the store
/// itself, a name that only starts like it), and a declared store that
/// could hold anything.
#[test]
fn history_container_guards() {
    let container = |entries: &[&[u8]], objects: &[&[u8]]| contract::git::Container {
        entries: entries.iter().map(|e| tpath(e)).collect(),
        objects: objects.iter().map(|o| o.to_vec()).collect(),
    };
    let stored = |stores: &[&[u8]], metadata: usize, containers: Vec<contract::git::Container>| {
        let make = || contract::git::Repository {
            snapshots_hold_metadata: true,
            object_stores: stores.iter().map(|s| tpath(s)).collect(),
            ..repository()
        };
        contract::git::run(
            make,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &BaseContainers {
                metadata,
                containers: containers.clone(),
            },
        )
    };
    let hooked = |metadata: usize, containers: Vec<contract::git::Container>| {
        stored(&[b".git/objects"], metadata, containers)
    };
    let outside = "fixture: entry 0 of container 0 of the base snapshot lies outside the \
                   fixture's object stores";
    let wide = "fixture: object store 0 is not a directory inside repository metadata";
    let not_metadata = "fixture: entry 0 of container 0 of the base snapshot is not repository \
                        metadata";
    let unchanged = "fixture: removing entry 0 of container 0 leaves the base snapshot unchanged";
    let cases: Vec<(&str, Result<(), contract::Violation>, &str)> = vec![
        (
            "no entry",
            hooked(1, vec![container(&[], &[b"an object"])]),
            "fixture: container 0 of the base snapshot names no entry",
        ),
        (
            "no object",
            hooked(1, vec![container(&[b".git/objects/x"], &[])]),
            "fixture: container 0 of the base snapshot holds no object",
        ),
        (
            "content path",
            hooked(1, vec![container(&[b"src/lib.rs"], &[b"an object"])]),
            not_metadata,
        ),
        (
            "case look-alike",
            hooked(1, vec![container(&[b".GIT/objects/x"], &[b"an object"])]),
            not_metadata,
        ),
        (
            "zero-width look-alike",
            hooked(
                1,
                vec![container(
                    &[".git\u{200B}/objects/x".as_bytes()],
                    &[b"an object"],
                )],
            ),
            not_metadata,
        ),
        (
            "trailing blank",
            hooked(1, vec![container(&[b".git /objects/x"], &[b"an object"])]),
            not_metadata,
        ),
        (
            "ideographic blank",
            hooked(
                1,
                vec![container(
                    &[".git\u{3000}/objects/x".as_bytes()],
                    &[b"an object"],
                )],
            ),
            not_metadata,
        ),
        (
            "nested entry",
            hooked(
                1,
                vec![container(&[b"sub/.git/objects/x"], &[b"an object"])],
            ),
            outside,
        ),
        (
            "the index",
            hooked(1, vec![container(&[b".git/index"], &[b"an object"])]),
            outside,
        ),
        (
            "the store itself",
            hooked(1, vec![container(&[b".git/objects"], &[b"an object"])]),
            outside,
        ),
        (
            "a name that starts like the store",
            hooked(1, vec![container(&[b".git/objectsx/y"], &[b"an object"])]),
            outside,
        ),
        (
            "no store declared",
            stored(
                &[],
                1,
                vec![container(&[b".git/objects/x"], &[b"an object"])],
            ),
            outside,
        ),
        (
            "store is the repository",
            stored(&[b".git"], 1, Vec::new()),
            wide,
        ),
        (
            "store is a nested repository",
            stored(&[b"sub/.git"], 1, Vec::new()),
            wide,
        ),
        ("store is content", stored(&[b"src"], 1, Vec::new()), wide),
        (
            "absent entry",
            hooked(1, vec![container(&[b".git/objects/x"], &[b"an object"])]),
            unchanged,
        ),
        (
            "twice in one",
            hooked(
                2,
                vec![container(
                    &[b".git/objects/x"],
                    &[b"an object", b"an object"],
                )],
            ),
            "fixture: the history hook lists the same object content twice in the base \
             snapshot, as held objects 0 and 1",
        ),
        (
            "in two",
            hooked(
                2,
                vec![
                    container(&[b".git/objects/x"], &[b"an object"]),
                    container(&[b".git/objects/y"], &[b"an object"]),
                ],
            ),
            "fixture: the history hook lists the same object content twice in the base \
             snapshot, as held objects 0 and 1",
        ),
        (
            "more entries than metadata",
            hooked(
                1,
                vec![container(
                    &[b".git/objects/x", b".git/objects/y"],
                    &[b"an object"],
                )],
            ),
            "fixture: the history hook's containers name 2 entries in the base snapshot, and \
             it counts 1 metadata entries",
        ),
    ];
    for (name, result, words) in cases {
        let (clause, detail) = git_clause(result);
        assert_eq!(clause, "snapshot-holds-only-the-base", "{name}: {detail}");
        assert!(detail.starts_with(words), "{name}: {detail}");
    }
}

/// The fixture's `snapshots_hold_metadata: false` is what `MemoryGit` does:
/// the snapshots of the base and of the later commit hold no repository
/// metadata entry (ADR-100, D1).
#[test]
fn memory_git_snapshots_hold_no_metadata() {
    let r = repository();
    assert!(!r.snapshots_hold_metadata);
    for commit in [&r.base, &r.later] {
        let checkout = boneli_app::Git::fetch_base(&r.adapter, &r.repo, commit).expect("fetch");
        let snapshot = boneli_app::Git::snapshot(&r.adapter, &checkout).expect("snapshot");
        let tree = unpack_tree(&snapshot).expect("MemoryGit's own format");
        assert!(!tree.is_empty());
        assert_eq!(
            tree.keys().filter(|p| p.is_repository_metadata()).count(),
            0
        );
    }
}

/// `MemoryGit` carries uncitable paths through its formats: unpacking
/// takes the tree path rule, so a backslash, a blank name and a name that
/// is not UTF-8 round-trip, and `..` is still refused.
#[test]
fn memory_formats_carry_uncitable_paths() {
    let tree = base_files();
    assert_eq!(unpack_tree(&pack_tree(&tree)), Ok(tree));
    let mut packed = Vec::new();
    for field in [&b"a/../b"[..], b"x"] {
        packed.extend_from_slice(&(field.len() as u64).to_be_bytes());
        packed.extend_from_slice(field);
    }
    assert!(unpack_tree(&packed).is_err());
}

/// A tripwire that is already tripped cannot tell what the clause caused.
#[test]
fn tripped_before_the_clause_is_a_violation() {
    struct AlwaysTripped;
    impl contract::git::Tripwire<MemoryGit> for AlwaysTripped {
        fn tripped(&self, _adapter: &MemoryGit) -> Result<Vec<String>, String> {
            Ok(vec![String::from("left over from an earlier run")])
        }
    }
    let (clause, detail) = git_clause(contract::git::run(
        repository,
        edit,
        retarget,
        &AlwaysTripped,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.starts_with("fixture:"), "{detail}");
    // A tripwire that cannot look is a violation too, not a pass.
    struct Blind;
    impl contract::git::Tripwire<MemoryGit> for Blind {
        fn tripped(&self, _adapter: &MemoryGit) -> Result<Vec<String>, String> {
            Err(String::from("cannot read the sentinel directory"))
        }
    }
    let (clause, detail) = git_clause(contract::git::run(
        repository,
        edit,
        retarget,
        &Blind,
        &MemoryRemote,
        &NoMetadata,
    ));
    assert_eq!(clause, "workspace-metadata-inert", "{detail}");
    assert!(detail.contains("cannot read"), "{detail}");
}

/// Repository metadata in a workspace is not content: the diff is the one
/// of the same workspace without it.
#[test]
fn memory_diff_drops_repository_metadata() {
    use boneli_app::Git;
    let r = repository();
    let base = r.adapter.fetch_base(&r.repo, &r.base).expect("fetched");
    let snapshot = r.adapter.snapshot(&base).expect("snapshot");
    let plain = edit(&snapshot, &TreePath::from(&r.path), Some(&r.edited));
    let mut hostile = plain.clone();
    for (file, content) in [
        (
            ".git/config",
            &b"[core]\n\tfsmonitor = touch /tmp/boneli-tripwire/tripped\n"[..],
        ),
        ("sub/.git/HEAD", b"ref: refs/heads/main\n"),
    ] {
        hostile = edit(&hostile, &tpath(file.as_bytes()), Some(content));
    }
    let expected = r.adapter.diff(&base, &plain).expect("diff");
    assert!(!expected.is_empty());
    assert_eq!(r.adapter.diff(&base, &hostile), Ok(expected));
    // Metadata alone is an unchanged workspace.
    let only = edit(&snapshot, &tpath(b".git/config"), Some(b"[core]\n"));
    assert_eq!(r.adapter.diff(&base, &only), Ok(vec![]));
}

/// A diff that writes or removes a metadata path does not apply, as
/// `git apply` refuses it with "invalid path".
#[test]
fn memory_apply_refuses_metadata_paths() {
    use boneli_app::Git;
    let r = repository();
    let base = r.adapter.fetch_base(&r.repo, &r.base).expect("fetched");
    let field = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    // Sets `.git/config`, packed by hand in `MemoryGit`'s diff format.
    let mut sets = Vec::new();
    field(&mut sets, b".git/config");
    sets.push(1);
    field(&mut sets, b"[core]\n");
    // Removes `sub/.git`.
    let mut removes = Vec::new();
    field(&mut removes, b"sub/.git");
    removes.push(0);
    for diff in [sets, removes] {
        assert!(matches!(
            r.adapter.apply(&base, &diff),
            Err(boneli_app::GitError::Failed { .. })
        ));
    }
    // Nothing was created: the next checkout is the second one.
    let next = r.adapter.fetch_base(&r.repo, &r.base).expect("fetched");
    assert_eq!(next.as_str(), "checkout-2");
}

fn image(name: &str, digest: &str, platform: &str) -> ImageRef {
    ImageRef {
        name: String::from(name),
        digest: String::from(digest),
        platform: String::from(platform),
        origin: ImageOrigin::Operator,
    }
}

fn agent(image: ImageRef) -> ImageRef {
    ImageRef {
        origin: ImageOrigin::Agent,
        ..image
    }
}

/// A store with one image, refs that differ from it in one field, and
/// two images for the agent, one of them exempted by name.
pub fn images() -> contract::image::Images<MemoryImageStore> {
    let present = image("library/postgres", "sha256:aa", "linux/amd64");
    let agent_refused = agent(image("acme/app", "sha256:dd", "linux/amd64"));
    let agent_exempted = agent(image("library/mailhog", "sha256:ee", "linux/amd64"));
    let exemption = ImageExemption {
        registry: String::from("docker.io"),
        scope: String::from("library/"),
    };
    contract::image::Images {
        adapter: MemoryImageStore::new(vec![
            present.clone(),
            agent_refused.clone(),
            agent_exempted.clone(),
        ])
        .with_tampered(vec![image("library/redis", "sha256:cc", "linux/amd64")])
        .with_agent_exemptions(vec![(agent_exempted.name.clone(), exemption)]),
        present,
        missing: image("library/node", "sha256:aa", "linux/amd64"),
        other_digest: image("library/postgres", "sha256:bb", "linux/amd64"),
        other_platform: image("library/postgres", "sha256:aa", "linux/arm64"),
        tampered: image("library/redis", "sha256:cc", "linux/amd64"),
        agent_refused,
        agent_exempted,
    }
}

#[test]
fn in_memory_image_store_passes_contract() {
    assert_eq!(contract::image::run(images), Ok(()));
}

/// An adapter that can load one source with one row.
pub fn database() -> contract::data::Database<MemoryDataSnapshot> {
    let source = SnapshotSource::new(String::from("seed.sql"));
    contract::data::Database {
        adapter: MemoryDataSnapshot::new(vec![(source.clone(), vec![String::from("seed")])]),
        sandbox: SandboxId::new(String::from("sandbox-1")),
        source,
    }
}

/// Changes a copy by inserting a row and looks for that row.
pub struct RowProbe;

impl contract::data::Probe<MemoryDataSnapshot> for RowProbe {
    fn change(&self, adapter: &MemoryDataSnapshot, copy: &DatabaseCopy) -> Result<(), String> {
        adapter.insert(copy, "changed").map_err(|e| e.to_string())
    }

    fn changed(&self, adapter: &MemoryDataSnapshot, copy: &DatabaseCopy) -> Result<bool, String> {
        let rows = adapter.rows(copy).map_err(|e| e.to_string())?;
        Ok(rows.iter().any(|row| row == "changed"))
    }

    fn exists(&self, adapter: &MemoryDataSnapshot, copy: &DatabaseCopy) -> Result<bool, String> {
        Ok(adapter.rows(copy).is_ok())
    }

    /// The in-memory adapter has no sandbox and writes no workspace.
    fn workspace(&self, _: &MemoryDataSnapshot, _: &SandboxId) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
}

#[test]
fn in_memory_data_snapshot_passes_contract() {
    assert_eq!(contract::data::run(database, &RowProbe), Ok(()));
}

/// A probe that never sees a copy would let an adapter that keeps every
/// removed copy pass `removed-copy-dropped`; it is a fixture violation.
#[test]
fn data_probe_must_see_a_live_copy() {
    struct Blind;
    impl contract::data::Probe<MemoryDataSnapshot> for Blind {
        fn change(&self, adapter: &MemoryDataSnapshot, copy: &DatabaseCopy) -> Result<(), String> {
            RowProbe.change(adapter, copy)
        }
        fn changed(
            &self,
            adapter: &MemoryDataSnapshot,
            copy: &DatabaseCopy,
        ) -> Result<bool, String> {
            RowProbe.changed(adapter, copy)
        }
        fn exists(&self, _: &MemoryDataSnapshot, _: &DatabaseCopy) -> Result<bool, String> {
            Ok(false)
        }
        fn workspace(
            &self,
            adapter: &MemoryDataSnapshot,
            id: &SandboxId,
        ) -> Result<Vec<u8>, String> {
            RowProbe.workspace(adapter, id)
        }
    }
    assert_fixture(
        contract::data::run(database, &Blind),
        "removed-copy-dropped",
        0,
    );
}

/// The suite rejected the fixture itself, at `clause`.
fn assert_fixture(result: Result<(), contract::Violation>, clause: &str, case: usize) {
    let violation = result.expect_err("a vacuous fixture must not pass");
    assert_eq!(violation.clause, clause, "case {case}: {violation:?}");
    assert!(
        violation.detail.starts_with("fixture:"),
        "case {case}: {violation:?}"
    );
}

/// A fixture cannot make a clause vacuous: content that an empty file would
/// match, a success status, unchanged content or a base that is its own
/// unknown commit is a violation, not a pass.
#[test]
fn vacuous_fixtures_are_violations() {
    let clause =
        |result: Result<(), contract::Violation>| result.map(|()| "").unwrap_or_else(|v| v.clause);
    let empty = || contract::sandbox::Workspace {
        content: vec![],
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(empty, edit, lose)),
        "copy-out-after-write"
    );
    let success = || contract::sandbox::Workspace {
        status: ExitStatus::Code(0),
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(success, edit, lose)),
        "exit-status"
    );
    let unplanted = || contract::sandbox::Workspace {
        outside: vec![],
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(unplanted, edit, lose)),
        "copy-out-no-symlink"
    );
    let elsewhere = || contract::sandbox::Workspace {
        dependency: path("vendor"),
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(elsewhere, edit, lose)),
        "seal-prepare-only"
    );
    let into_dependency = || contract::sandbox::Workspace {
        copied: path("out/copy.txt"),
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(into_dependency, edit, lose)),
        "seal-prepare-only"
    );
    let no_edit = |w: &[u8], _: &TreePath, _: Option<&[u8]>| w.to_vec();
    assert_eq!(
        clause(contract::sandbox::run(workspace, no_edit, lose)),
        "export-round-trip"
    );
    let same_overwrite = || contract::sandbox::Workspace {
        overwritten: b"written".to_vec(),
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(same_overwrite, edit, lose)),
        "seal-prepare-only"
    );
    let silent = || contract::sandbox::Workspace {
        printed: vec![],
        ..workspace()
    };
    assert_eq!(
        clause(contract::sandbox::run(silent, edit, lose)),
        "output-cap"
    );
    // Review run 1 of #147: a workspace that already holds the copy
    // target would let an adapter pass without mounting the layer.
    let preseeded = || {
        let mut w = workspace();
        let bytes = edit(
            w.spec.workspace.as_bytes(),
            &TreePath::from(&w.copied),
            Some(&w.content),
        );
        w.spec.workspace = WorkspaceBytes::new(bytes);
        w
    };
    assert_eq!(
        clause(contract::sandbox::run(preseeded, edit, lose)),
        "sealed-layer-mounted"
    );
    let taken = || {
        let w = workspace();
        contract::sandbox::Workspace {
            container: w.spec.containers[0].clone(),
            ..w
        }
    };
    assert_eq!(
        clause(contract::sandbox::run(taken, edit, lose)),
        "unknown-container"
    );
    // A hang that the other commands' limits would cut off too, or whose
    // run time overflows.
    for (wall_ms, limit) in [(50, 1_000), (10, 200), (u64::MAX / 10, u64::MAX)] {
        let no_slack = || {
            let mut w = workspace();
            w.hang_limits.wall_ms = wall_ms;
            w.limits.wall_ms = limit;
            w
        };
        assert_eq!(
            clause(contract::sandbox::run(no_slack, edit, lose)),
            "wall-limit",
            "{wall_ms} of {limit}"
        );
    }
    let bad: [fn(&mut Refusal); 9] = [
        |r| r.count = 0,
        |r| r.count = 2,
        |r| r.pid = None,
        |r| r.comm = None,
        |r| r.comm = Some(String::from(" ")),
        |r| r.row = String::new(),
        |r| r.syscall = String::from("\u{200b}"),
        |r| r.arguments = String::new(),
        |r| r.errno = String::from("EPERM\n"),
    ];
    for (k, change) in bad.into_iter().enumerate() {
        let command = || {
            let mut w = workspace();
            change(&mut w.refusal);
            w
        };
        assert_fixture(
            contract::sandbox::run(command, edit, lose),
            "refusals-reported",
            k,
        );
        let service = || {
            let mut w = workspace();
            change(&mut w.refused_services[k % 2].refusal);
            w
        };
        assert_fixture(
            contract::sandbox::run(service, edit, lose),
            "service-refusals-reported",
            k,
        );
    }
    type Change = fn(&mut contract::sandbox::Workspace<MemorySandbox>);
    let commands: [Change; 13] = [
        |w| w.hang_refusal.count = 2,
        |w| w.hang_refusal.pid = None,
        |w| w.kinds.truncate(1),
        |w| w.kinds[1].count = 2,
        |w| w.kinds.reverse(),
        |w| w.zero_refusal.count = 2,
        |w| w.zero_refusal.comm = None,
        |w| w.refused = command("refused-zero"),
        |w| w.refused_zero = command("refused"),
        |w| w.refused_kinds = command("refused-zero"),
        |w| w.refused_kinds = command("exit-3"),
        |w| w.kinds[1] = w.kinds[0].clone(),
        |w| w.kinds[1].count = 0,
    ];
    for (k, change) in commands.into_iter().enumerate() {
        let changed = || {
            let mut w = workspace();
            change(&mut w);
            w
        };
        assert_fixture(
            contract::sandbox::run(changed, edit, lose),
            "refusals-reported",
            k,
        );
    }
    let services: [Change; 16] = [
        |w| w.refused_services[0].refusal = w.refusal.clone(),
        |w| w.refused_services[1].refusal = w.refusal.clone(),
        |w| w.refused_services[1].refusal = w.refused_services[0].refusal.clone(),
        |w| w.refused_services[1].command = w.refused_services[0].command.clone(),
        |w| w.refused_services[1].command.program = String::from("serve"),
        |w| w.refused_services[1].command.container = w.container.name.clone(),
        |w| w.after_again = vec![w.refused_services[0].refusal.clone()],
        |w| w.after_again.clear(),
        |w| w.after_again[0].count = 2,
        |w| w.after_again.reverse(),
        |w| w.ending_service.refusal.count = 2,
        |w| w.ending_service.refusal.pid = None,
        // Review run 3 of #160: an `end` that is no program, and one that
        // fails, ended no service; an unstartable command of a container
        // the pod does not have fails at the container.
        |w| w.end = command("no-such-program"),
        |w| w.end = command("exit-3"),
        |w| w.end = command("refused"),
        |w| w.unstartable.container = ContainerName::parse("gone").expect("a valid name"),
    ];
    for (k, change) in services.into_iter().enumerate() {
        let changed = || {
            let mut w = workspace();
            change(&mut w);
            w
        };
        assert_fixture(
            contract::sandbox::run(changed, edit, lose),
            "service-refusals-reported",
            k,
        );
    }
    // `nested` must lie strictly between the dependency and the path.
    for (k, text) in ["out", "out/sub/result.txt", "out/other", "outer/sub"]
        .into_iter()
        .enumerate()
    {
        let misplaced = || contract::sandbox::Workspace {
            nested: path(text),
            ..workspace()
        };
        assert_fixture(
            contract::sandbox::run(misplaced, edit, lose),
            "dependency-overlap-refused",
            k,
        );
    }
    let unchanged = || {
        let r = repository();
        contract::git::Repository {
            edited: r.content.clone(),
            ..r
        }
    };
    assert_eq!(
        clause(contract::git::run(
            unchanged,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata
        )),
        "apply-then-read"
    );
    let own_base = || {
        let r = repository();
        contract::git::Repository {
            unknown: r.base.clone(),
            ..r
        }
    };
    assert_eq!(
        clause(contract::git::run(
            own_base,
            edit,
            retarget,
            &NothingRuns,
            &MemoryRemote,
            &NoMetadata
        )),
        "unknown-commit"
    );
    let same_digest = || contract::image::Images {
        other_digest: images().present,
        ..images()
    };
    assert_eq!(clause(contract::image::run(same_digest)), "digest-pinned");
    let other_name = || {
        let i = images();
        contract::image::Images {
            other_platform: ImageRef {
                name: String::from("library/node"),
                ..i.other_platform.clone()
            },
            ..i
        }
    };
    assert_eq!(clause(contract::image::run(other_name)), "platform-pinned");
    // The agent clauses check their fixture too: an agent image that says
    // `Operator`, and one the operator cannot pull either, are fixture
    // violations, not passes (ADR-032).
    let fixture = |result: Result<(), contract::Violation>, name: &str| {
        let violation = result.expect_err("a vacuous fixture must not pass");
        assert_eq!(violation.clause, name);
        assert!(violation.detail.starts_with("fixture:"), "{violation:?}");
    };
    let operator_refused = || {
        let i = images();
        contract::image::Images {
            agent_refused: ImageRef {
                origin: ImageOrigin::Operator,
                ..i.agent_refused.clone()
            },
            ..i
        }
    };
    fixture(
        contract::image::run(operator_refused),
        "agent-origin-refused",
    );
    let unknown_refused = || {
        let i = images();
        contract::image::Images {
            agent_refused: agent(image("acme/none", "sha256:dd", "linux/amd64")),
            ..i
        }
    };
    fixture(
        contract::image::run(unknown_refused),
        "agent-origin-refused",
    );
    let operator_exempted = || {
        let i = images();
        contract::image::Images {
            agent_exempted: ImageRef {
                origin: ImageOrigin::Operator,
                ..i.agent_exempted.clone()
            },
            ..i
        }
    };
    fixture(
        contract::image::run(operator_exempted),
        "exemption-reported",
    );
}

/// The origin never changes the root filesystem: an agent's exempted pull
/// and the operator's pull of the same image get the same handle, and
/// only the agent's reports the exemption (ADR-032).
#[test]
fn memory_image_origin_keeps_the_rootfs() {
    use boneli_app::ImageStore;
    let i = images();
    let by_agent = i.adapter.pull(&i.agent_exempted).expect("agent pull");
    let by_operator = i
        .adapter
        .pull(&ImageRef {
            origin: ImageOrigin::Operator,
            ..i.agent_exempted.clone()
        })
        .expect("operator pull");
    assert_eq!(by_agent.rootfs, by_operator.rootfs);
    assert!(by_agent.exemption.is_some());
    assert_eq!(by_operator.exemption, None);
    // Refused first: an agent's image outside the set is Failed, not
    // NotFound.
    match i
        .adapter
        .pull(&agent(image("acme/none", "sha256:dd", "linux/amd64")))
    {
        Err(boneli_app::ImageError::Failed { detail }) => {
            assert!(detail.contains("not exempted"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
}

/// The four infra ports stay object-safe: roots hold them as `&dyn`
/// (ADR-004, D1), and a generic method would break that only when a
/// consumer lands.
#[test]
fn infra_ports_are_object_safe() {
    use boneli_app::{DataSnapshot, Git, ImageStore, Sandbox};
    let sandbox = workspace().adapter;
    let git = repository().adapter;
    let images = images().adapter;
    let data = database().adapter;
    let ports: (&dyn Sandbox, &dyn Git, &dyn ImageStore, &dyn DataSnapshot) =
        (&sandbox, &git, &images, &data);
    let spec = workspace().spec;
    assert!(ports.0.create(&spec).is_ok());
    assert_eq!(
        ports
            .1
            .fetch_base(&repository().repo, &repository().unknown),
        Err(boneli_app::GitError::UnknownCommit)
    );
    assert_eq!(
        ports
            .2
            .pull(&image("library/node", "sha256:aa", "linux/amd64")),
        Err(boneli_app::ImageError::NotFound)
    );
    assert_eq!(
        ports
            .3
            .remove_copy(&DatabaseCopy::new(String::from("copy-9"))),
        Err(boneli_app::DataError::UnknownCopy)
    );
}

/// The in-memory sandbox answers an unknown program as a shell does, and a
/// workspace from the sandbox cannot name a path outside the tree.
#[test]
fn unknown_program_and_hostile_workspace() {
    use boneli_app::{Git, Sandbox};
    let w = workspace();
    let id = w.adapter.create(&w.spec).expect("created");
    let ran = w.adapter.exec(&id, &command("make"), &w.limits);
    assert_eq!(
        ran,
        Ok(ExecResult {
            status: ExitStatus::Code(127),
            stdout: vec![],
            stderr: b"program not found".to_vec(),
            refusals: Refusals::none(),
            throttled: false,
        })
    );
    assert_eq!(w.adapter.commands().len(), 1);

    let r = repository();
    let base = r.adapter.fetch_base(&r.repo, &r.base).expect("fetched");
    // A workspace that names `../x`, packed by hand.
    let mut hostile = Vec::new();
    for field in [&b"../x"[..], b"payload"] {
        hostile.extend_from_slice(&(field.len() as u64).to_be_bytes());
        hostile.extend_from_slice(field);
    }
    assert!(matches!(
        r.adapter.diff(&base, &hostile),
        Err(boneli_app::GitError::Failed { .. })
    ));
    // A path given twice is an error, not a silent overwrite.
    let mut twice = Vec::new();
    for field in [&b"src/lib.rs"[..], b"one", b"src/lib.rs", b"two"] {
        twice.extend_from_slice(&(field.len() as u64).to_be_bytes());
        twice.extend_from_slice(field);
    }
    assert!(unpack_tree(&twice).is_err());
    assert!(matches!(
        r.adapter.diff(&base, &twice),
        Err(boneli_app::GitError::Failed { .. })
    ));
    // A length past the end is an error, not a panic.
    let truncated = u64::MAX.to_be_bytes();
    assert!(matches!(
        r.adapter.diff(&base, &truncated),
        Err(boneli_app::GitError::Failed { .. })
    ));
    // A removed file round-trips through diff and apply.
    let mut tree = unpack_tree(&r.adapter.snapshot(&base).expect("snapshot")).expect("unpacked");
    tree.remove(&tpath(b"README"));
    let diff = r.adapter.diff(&base, &pack_tree(&tree)).expect("diff");
    let after = r.adapter.apply(&base, &diff).expect("applied");
    assert_eq!(r.adapter.read(&after, &path("README")), Ok(None));
    assert_eq!(
        r.adapter.read(&base, &path("README")),
        Ok(Some(b"app".to_vec()))
    );
}

/// Pushed commit ids come from a counter, as long as the base's id, so a
/// replayed run gets the same ids; an id that a fixed commit of the
/// repository already has is refused rather than shadowed.
#[test]
fn memory_git_push_ids() {
    use boneli_app::{BranchName, CommitInfo, Git, GitError};
    let taken = format!("{:040x}", 2);
    let mut r = repository();
    let tree = unpack_tree(
        &r.adapter
            .snapshot(&r.adapter.fetch_base(&r.repo, &r.base).expect("fetch"))
            .expect("snapshot"),
    )
    .expect("tree");
    r.adapter = MemoryGit::new(vec![
        GitCommit {
            repo: r.repo.clone(),
            sha: r.base.clone(),
            files: tree.clone(),
        },
        GitCommit {
            repo: r.repo.clone(),
            sha: CommitSha::parse(&taken).expect("valid SHA"),
            files: tree,
        },
    ]);
    let info = CommitInfo::new("t", "t@example.invalid", "m").expect("valid");
    let branch = |n: &str| BranchName::parse(n).expect("valid");
    let c = r.adapter.fetch_base(&r.repo, &r.base).expect("fetch");
    let first = r
        .adapter
        .push(&c, &branch("boneli/a"), &info)
        .expect("push");
    assert_eq!(first.as_str(), format!("{:040x}", 1));
    let got = r.adapter.push(&c, &branch("boneli/b"), &info);
    assert!(
        matches!(&got, Err(GitError::Failed { detail }) if detail.contains("taken")),
        "{got:?}"
    );
    assert_eq!(r.adapter.branch(&r.repo, &branch("boneli/b")), None);
    assert_eq!(
        r.adapter.branch(&r.repo, &branch("boneli/a")),
        Some((first, vec![r.base.clone()]))
    );
}

// ------------------------------------------------- MemorySandbox edge cases

/// A sandbox fixture spec with this workspace, phase and dependencies.
fn pod(tree: &Tree, phase: Phase, dependencies: Vec<boneli_app::LayerRef>) -> SandboxSpec {
    SandboxSpec {
        phase,
        workspace: WorkspaceBytes::new(pack_tree(tree)),
        dependencies,
        ..workspace().spec
    }
}

/// A layer sealed at `out` with `out/sub/result.txt` in it.
fn out_layer(adapter: &MemorySandbox) -> boneli_app::LayerRef {
    use boneli_app::Sandbox;
    let p = adapter
        .create(&pod(&Tree::new(), Phase::Prepare, vec![]))
        .expect("created");
    adapter
        .exec(&p, &command("write"), &workspace().limits)
        .expect("ran");
    adapter.seal(&p, &[path("out")]).expect("sealed")
}

fn is_failed<T>(result: &Result<T, boneli_app::SandboxError>) -> bool {
    matches!(result, Err(boneli_app::SandboxError::Failed { .. }))
}

#[test]
fn empty_workspace_round_trips() {
    use boneli_app::Sandbox;
    let w = workspace();
    let id = w.adapter.create(&w.spec).expect("created");
    assert_eq!(w.adapter.export(&id), Ok(vec![]));
}

#[test]
fn seal_needs_paths() {
    use boneli_app::Sandbox;
    let w = workspace();
    let p = w
        .adapter
        .create(&pod(&Tree::new(), Phase::Prepare, vec![]))
        .expect("created");
    w.adapter.exec(&p, &w.write, &w.limits).expect("ran");
    assert!(is_failed(&w.adapter.seal(&p, &[])));
    // A path with nothing beneath it, and a file, are no directory.
    assert!(is_failed(&w.adapter.seal(&p, &[path("vendor")])));
    assert!(is_failed(
        &w.adapter.seal(&p, &[path("out/sub/result.txt")])
    ));
    assert!(w.adapter.seal(&p, &[path("out")]).is_ok());
}

#[test]
fn copy_out_empty_file() {
    use boneli_app::Sandbox;
    let adapter = MemorySandbox::new(vec![Program {
        writes: vec![(path("empty"), Write::File(vec![]))],
        ..program("touch", 0)
    }]);
    let id = adapter.create(&workspace().spec).expect("created");
    adapter
        .exec(&id, &command("touch"), &workspace().limits)
        .expect("ran");
    assert_eq!(adapter.copy_out(&id, &path("empty")), Ok(vec![]));
}

#[test]
fn workspace_inodes_cover_snapshot() {
    use boneli_app::Sandbox;
    let w = workspace();
    let fill = Program {
        writes: vec![(path("node_modules/x"), Write::File(b"x".to_vec()))],
        ..program("install", 0)
    };
    let adapter = MemorySandbox::new(vec![fill]);
    let p = adapter
        .create(&pod(&Tree::new(), Phase::Prepare, vec![]))
        .expect("created");
    adapter
        .exec(&p, &command("install"), &w.limits)
        .expect("ran");
    let layer = adapter.seal(&p, &[path("node_modules")]).expect("sealed");
    // 10 nodes: the directory `src` and 9 files in it.
    let tree: Tree = (0..9)
        .map(|k| (tpath(format!("src/a{k}").as_bytes()), b"a".to_vec()))
        .collect();
    let with = |inodes| {
        let mut spec = pod(&tree, Phase::Agent, vec![layer.clone()]);
        spec.limits.workspace_inodes = inodes;
        spec
    };
    // 10 nodes + the root + the mount point.
    assert!(adapter.create(&with(12)).is_ok());
    let got = adapter.create(&with(11));
    assert!(
        matches!(&got, Err(boneli_app::SandboxError::Failed { detail, .. }) if detail.contains("12 inodes")),
        "{got:?}"
    );
}

#[test]
fn output_cap_inclusive() {
    use boneli_app::Sandbox;
    let noisy = |name: &str, stdout: &[u8], stderr: &[u8]| Program {
        result: ExecResult {
            status: ExitStatus::Code(0),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            refusals: Refusals::none(),
            throttled: false,
        },
        ..program(name, 0)
    };
    let adapter = MemorySandbox::new(vec![
        noisy("out", b"12345678", b""),
        noisy("err", b"", b"12345678"),
    ]);
    let id = adapter.create(&workspace().spec).expect("created");
    for name in ["out", "err"] {
        let at = |output_bytes| Limits {
            wall_ms: 1_000,
            output_bytes,
        };
        assert!(adapter.exec(&id, &command(name), &at(8)).is_ok(), "{name}");
        assert!(
            is_failed(&adapter.exec(&id, &command(name), &at(7))),
            "{name}"
        );
    }
}

/// The wall limit is inclusive, and a command that passes it keeps the
/// rest of its result; a limit of 0 cuts off only what takes any time.
#[test]
fn wall_limit_inclusive() {
    use boneli_app::Sandbox;
    let slow = |name: &str, runs_ms| Program {
        result: ExecResult {
            status: ExitStatus::Code(0),
            stdout: b"so far".to_vec(),
            stderr: vec![],
            refusals: refusals(refusal()),
            throttled: false,
        },
        runs_ms,
        ..program(name, 0)
    };
    let adapter = MemorySandbox::new(vec![
        slow("slow", 8),
        slow("forever", u64::MAX),
        program("instant", 0),
    ]);
    let id = adapter.create(&workspace().spec).expect("created");
    let at = |wall_ms| Limits {
        wall_ms,
        output_bytes: 8,
    };
    let status = |name: &str, wall_ms| {
        adapter
            .exec(&id, &command(name), &at(wall_ms))
            .map(|r| r.status)
    };
    assert_eq!(status("slow", 8), Ok(ExitStatus::Code(0)));
    assert_eq!(status("slow", 7), Ok(ExitStatus::TimedOut));
    assert_eq!(status("slow", 0), Ok(ExitStatus::TimedOut));
    assert_eq!(status("instant", 0), Ok(ExitStatus::Code(0)));
    assert_eq!(status("forever", u64::MAX), Ok(ExitStatus::Code(0)));
    assert_eq!(status("forever", u64::MAX - 1), Ok(ExitStatus::TimedOut));
    assert_eq!(
        adapter.exec(&id, &command("slow"), &at(7)),
        Ok(ExecResult {
            status: ExitStatus::TimedOut,
            stdout: b"so far".to_vec(),
            stderr: vec![],
            refusals: refusals(refusal()),
            throttled: false,
        })
    );
}

/// The service records: empty without services, one per start that
/// succeeded, in order and by container, none after the destroy.
#[test]
fn service_refusals_of_a_pod() {
    use boneli_app::{Sandbox, SandboxError};
    let w = workspace();
    let mut spec = w.spec.clone();
    spec.containers.push(w.container.clone());
    let id = w.adapter.create(&spec).expect("created");
    assert_eq!(w.adapter.service_refusals(&id), Ok(vec![]));
    assert!(is_failed(&w.adapter.start(&id, &command("make"))));
    assert_eq!(
        w.adapter.service_refusals(&id),
        Ok(vec![]),
        "a service that did not start has no record"
    );
    let in_db = Command {
        container: w.container.name.clone(),
        ..command_with("serve-refused", "a")
    };
    let in_app = command_with("serve-refused", "a");
    for service in [&w.service, &in_db, &in_app] {
        assert_eq!(w.adapter.start(&id, service), Ok(()));
    }
    let record = |command: &Command, refusals| ServiceRefusals {
        container: command.container.clone(),
        program: command.program.clone(),
        refusals,
    };
    assert_eq!(
        w.adapter.service_refusals(&id),
        Ok(vec![
            record(&w.service, Refusals::none()),
            record(&in_db, refusals(service_refusal())),
            record(&in_app, refusals(service_refusal())),
        ])
    );
    // Arguments are part of the program's name.
    assert!(is_failed(
        &w.adapter.start(&id, &command_with("serve-refused", "c"))
    ));
    // A provoked refusal reaches the services of the command's container
    // with the program and arguments it names.
    let other = command_with("serve-refused", "b");
    assert_eq!(w.adapter.start(&id, &other), Ok(()));
    w.adapter.exec(&id, &w.again, &w.limits).expect("ran");
    let all = |complete| {
        vec![
            record(
                &w.service,
                Refusals {
                    entries: vec![],
                    complete,
                },
            ),
            record(
                &in_db,
                Refusals {
                    entries: vec![service_refusal()],
                    complete,
                },
            ),
            record(
                &in_app,
                Refusals {
                    entries: after_again(),
                    complete,
                },
            ),
            record(
                &other,
                Refusals {
                    entries: vec![other_service_refusal()],
                    complete,
                },
            ),
        ]
    };
    assert_eq!(w.adapter.service_refusals(&id), Ok(all(true)));
    // Lost recorders fail the pod for everything but its records and its
    // destroy, and stay lost.
    w.adapter.lose_recorders(&id);
    assert!(is_failed(&w.adapter.exec(&id, &w.exit, &w.limits)));
    assert!(is_failed(&w.adapter.start(&id, &w.service)));
    assert!(is_failed(&w.adapter.copy_out(&id, &w.path)));
    assert!(is_failed(&w.adapter.export(&id)));
    assert!(is_failed(&w.adapter.seal(&id, &[path("out")])));
    assert_eq!(w.adapter.service_refusals(&id), Ok(all(false)));
    // A sandbox without services has no recorder of one to lose.
    let quiet = w.adapter.create(&w.spec).expect("created");
    w.adapter.lose_recorders(&quiet);
    assert!(w.adapter.exec(&quiet, &w.exit, &w.limits).is_ok());
    let never = SandboxId::new(String::from("sandbox-99"));
    assert_eq!(
        w.adapter.service_refusals(&never),
        Err(SandboxError::UnknownSandbox)
    );
    w.adapter.destroy(&id).expect("destroyed");
    assert_eq!(
        w.adapter.service_refusals(&id),
        Err(SandboxError::UnknownSandbox)
    );
}

/// A service that a command ends fails the pod and keeps its record; a
/// command that names other arguments or runs in another container ends
/// nothing.
#[test]
fn ended_service_keeps_its_record() {
    use boneli_app::Sandbox;
    let w = workspace();
    let adapter = MemorySandbox::new(vec![
        with_arg(refused_program("serve", vec![refusal()]), "a"),
        Program {
            ends: vec![(String::from("serve"), vec![String::from("a")])],
            ..program("end", 0)
        },
        Program {
            ends: vec![(String::from("serve"), vec![])],
            ..program("end-other", 0)
        },
        Program {
            ends: vec![(String::from("absent"), vec![String::from("a")])],
            ..program("end-absent", 0)
        },
        with_arg(program("idle", 0), "a"),
    ]);
    let mut spec = w.spec.clone();
    spec.containers.push(w.container.clone());
    let id = adapter.create(&spec).expect("created");
    // Two services of one container with the same arguments: only the
    // program tells them apart.
    for service in ["idle", "serve"] {
        adapter
            .start(&id, &command_with(service, "a"))
            .expect("started");
    }
    let in_db = Command {
        container: w.container.name.clone(),
        ..command("end")
    };
    for misses in [&command("end-other"), &command("end-absent"), &in_db] {
        adapter.exec(&id, misses, &w.limits).expect("ran");
    }
    assert!(adapter.exec(&id, &command("end"), &w.limits).is_ok());
    assert!(is_failed(&adapter.exec(
        &id,
        &command("end-other"),
        &w.limits
    )));
    assert_eq!(
        adapter.service_refusals(&id),
        Ok(vec![
            ServiceRefusals {
                container: app(),
                program: String::from("idle"),
                refusals: Refusals::none(),
            },
            ServiceRefusals {
                container: app(),
                program: String::from("serve"),
                refusals: refusals(refusal()),
            },
        ])
    );
    assert_eq!(adapter.destroy(&id), Ok(()));
}

#[test]
fn dependency_over_tracked_files_refused() {
    use boneli_app::Sandbox;
    let w = workspace();
    let layer = out_layer(&w.adapter);
    for tracked in [&b"out/old.txt"[..], b"out", b"out/a/b"] {
        let tree: Tree = [(tpath(tracked), b"x".to_vec())].into_iter().collect();
        let got = w
            .adapter
            .create(&pod(&tree, Phase::Agent, vec![layer.clone()]));
        assert!(is_failed(&got), "{tracked:?}: {got:?}");
    }
    // A sibling with a shared prefix is not beneath the mount.
    let tree: Tree = [(tpath(b"outer.txt"), b"x".to_vec())].into_iter().collect();
    assert!(
        w.adapter
            .create(&pod(&tree, Phase::Agent, vec![layer]))
            .is_ok()
    );
}

#[test]
fn dependency_paths_overlap_refused() {
    use boneli_app::Sandbox;
    let w = workspace();
    let both = Program {
        writes: vec![
            (path("out/result.txt"), Write::File(b"r".to_vec())),
            (path("out/x/y"), Write::File(b"y".to_vec())),
        ],
        ..program("both", 0)
    };
    let adapter = MemorySandbox::new(vec![both]);
    let p = adapter
        .create(&pod(&Tree::new(), Phase::Prepare, vec![]))
        .expect("created");
    adapter.exec(&p, &command("both"), &w.limits).expect("ran");
    // Nested in either order, and equal: refused as an overlap, not by
    // another check.
    for paths in [
        [path("out"), path("out/x")],
        [path("out/x"), path("out")],
        [path("out"), path("out")],
    ] {
        let got = adapter.seal(&p, &paths);
        assert!(
            matches!(&got, Err(boneli_app::SandboxError::Failed { detail, .. }) if detail.contains("overlap")),
            "{paths:?}: {got:?}"
        );
    }
    // Two layers whose paths overlap cannot be mounted together.
    let outer = adapter.seal(&p, &[path("out")]).expect("sealed");
    let inner = adapter.seal(&p, &[path("out/x")]).expect("sealed");
    let got = adapter.create(&pod(&Tree::new(), Phase::Agent, vec![outer, inner]));
    assert!(is_failed(&got), "{got:?}");
}

#[test]
fn create_refuses_malformed_workspace() {
    use boneli_app::Sandbox;
    let w = workspace();
    let field = |bytes: &[u8]| {
        let mut out = (bytes.len() as u64).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    };
    let good = [field(b"a"), field(b"x")].concat();
    let mut partial = good.clone();
    partial.extend_from_slice(&field(b"b"));
    partial.extend_from_slice(&3u64.to_be_bytes());
    partial.push(b'y');
    let malformed = [
        u64::MAX.to_be_bytes().to_vec(),
        good[..good.len() - 1].to_vec(),
        [field(b"../x"), field(b"x")].concat(),
        [field(b"/abs"), field(b"x")].concat(),
        [good.clone(), good.clone()].concat(),
        partial,
    ];
    for bytes in malformed {
        let spec = SandboxSpec {
            workspace: WorkspaceBytes::new(bytes),
            ..w.spec.clone()
        };
        assert!(is_failed(&w.adapter.create(&spec)), "{spec:?}");
    }
    // Nothing was created: the first handle is still the first.
    let id = w.adapter.create(&w.spec).expect("created");
    assert_eq!(id.as_str(), "sandbox-1");
}

#[test]
fn hostile_names_round_trip() {
    use boneli_app::Sandbox;
    let w = workspace();
    let tree: Tree = uncitable().into_iter().collect();
    let id = w
        .adapter
        .create(&pod(&tree, Phase::Agent, vec![]))
        .expect("created");
    assert_eq!(w.adapter.export(&id), Ok(pack_tree(&tree)));
}

#[test]
fn workspace_metadata_carried() {
    use boneli_app::Sandbox;
    let w = workspace();
    let tree: Tree = [
        (tpath(b".git/HEAD"), b"ref: refs/heads/main\n".to_vec()),
        (tpath(b"README"), b"app".to_vec()),
    ]
    .into_iter()
    .collect();
    let id = w
        .adapter
        .create(&pod(&tree, Phase::Agent, vec![]))
        .expect("created");
    assert_eq!(w.adapter.export(&id), Ok(pack_tree(&tree)));
    assert_eq!(
        w.adapter.copy_out(&id, &path(".git/HEAD")),
        Ok(b"ref: refs/heads/main\n".to_vec())
    );
}

#[test]
fn export_skips_dependency_mounts() {
    use boneli_app::Sandbox;
    let w = workspace();
    let layer = out_layer(&w.adapter);
    let id = w
        .adapter
        .create(&pod(&Tree::new(), Phase::Agent, vec![layer]))
        .expect("created");
    w.adapter.exec(&id, &w.read, &w.limits).expect("ran");
    assert_eq!(w.adapter.copy_out(&id, &w.copied), Ok(b"written".to_vec()));
    // The mount is read-only: a write beneath it is dropped.
    w.adapter.exec(&id, &w.write, &w.limits).expect("ran");
    let only_copy: Tree = [(tpath(b"copied.txt"), b"written".to_vec())]
        .into_iter()
        .collect();
    assert_eq!(w.adapter.export(&id), Ok(pack_tree(&only_copy)));
    assert!(is_failed(&w.adapter.copy_out(&id, &w.path)));
}

#[test]
fn second_container_has_its_own_root() {
    use boneli_app::Sandbox;
    let w = workspace();
    let mut spec = w.spec.clone();
    spec.containers.push(w.container.clone());
    let id = w.adapter.create(&spec).expect("created");
    let in_db = |program: &str| Command {
        container: w.container.name.clone(),
        ..command(program)
    };
    w.adapter
        .exec(&id, &in_db("write"), &w.limits)
        .expect("ran");
    w.adapter
        .exec(&id, &in_db("plant"), &w.limits)
        .expect("ran");
    assert_eq!(
        w.adapter.copy_out(&id, &w.path),
        Err(boneli_app::SandboxError::NotFound)
    );
    // The planted file is the second container's, not the first's.
    assert_eq!(w.adapter.entry(&id, "/tmp/planted/sub/result.txt"), None);
    assert_eq!(w.adapter.start(&id, &in_db("plant")), Ok(()));
    assert!(is_failed(&w.adapter.start(&id, &command("make"))));
}

#[test]
fn export_refuses_symlinks() {
    use boneli_app::Sandbox;
    let w = workspace();
    let id = w.adapter.create(&w.spec).expect("created");
    w.adapter.exec(&id, &w.link, &w.limits).expect("ran");
    assert!(is_failed(&w.adapter.export(&id)));
    assert_eq!(
        w.adapter.entry(&id, "/workspace/out/sub/result.txt"),
        Some(Write::Symlink(b"/tmp/planted/sub/result.txt".to_vec()))
    );
}

/// Every failure detail of the in-memory sandbox is not blank (ADR-004,
/// D4).
#[test]
fn sandbox_failure_details_are_never_blank() {
    use boneli_app::{LayerRef, Sandbox, SandboxError};
    let w = workspace();
    let layer = out_layer(&w.adapter);
    let id = w.adapter.create(&w.spec).expect("created");
    let tight = Limits {
        wall_ms: 1,
        output_bytes: 0,
    };
    let noisy = MemorySandbox::new(vec![Program {
        result: ExecResult {
            status: ExitStatus::Code(0),
            stdout: b"x".to_vec(),
            stderr: vec![],
            refusals: Refusals::none(),
            throttled: false,
        },
        ..program("noisy", 0)
    }]);
    let noisy_id = noisy.create(&w.spec).expect("created");
    let elsewhere = Command {
        container: ContainerName::parse("nowhere").expect("valid"),
        ..command("exit-3")
    };
    w.adapter.exec(&id, &w.link, &w.limits).expect("ran");
    let mut errors: Vec<SandboxError> = vec![
        w.adapter
            .create(&SandboxSpec {
                containers: vec![],
                ..w.spec.clone()
            })
            .expect_err("refused"),
        w.adapter
            .create(&SandboxSpec {
                workspace: WorkspaceBytes::new(vec![1]),
                ..w.spec.clone()
            })
            .expect_err("refused"),
        w.adapter
            .create(&SandboxSpec {
                dependencies: vec![LayerRef::new(String::from("layer-99"))],
                ..w.spec.clone()
            })
            .expect_err("refused"),
        w.adapter
            .exec(&id, &elsewhere, &w.limits)
            .expect_err("refused"),
        w.adapter.start(&id, &command("make")).expect_err("refused"),
        noisy
            .exec(&noisy_id, &command("noisy"), &tight)
            .expect_err("refused"),
        w.adapter.copy_out(&id, &w.path).expect_err("refused"),
        w.adapter.export(&id).expect_err("refused"),
        w.adapter.seal(&id, &[path("out")]).expect_err("refused"),
        w.adapter
            .release(&LayerRef::new(String::from("layer-99")))
            .expect_err("refused"),
    ];
    let user = w
        .adapter
        .create(&pod(&Tree::new(), Phase::Agent, vec![layer.clone()]))
        .expect("created");
    errors.push(w.adapter.release(&layer).expect_err("refused"));
    errors.push(w.adapter.copy_out(&user, &w.path).expect_err("refused"));
    for error in errors {
        match error {
            SandboxError::Failed { detail, .. } => {
                assert!(!boneli_domain::values::is_blank(&detail), "{detail:?}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }
}

/// A build log holds the accepted events only, and replaying it gives the
/// build the corpus folded to (ADR-072, D8): every build scenario through a
/// `MemoryBuildStore`.
#[test]
fn build_logs_replay_to_the_folded_build() {
    use boneli_app::{BuildStart, BuildStore, replay_build};
    use boneli_domain::BuildId;
    use boneli_domain::scenarios::{builds, fold_build};
    let store = MemoryBuildStore::new();
    for scenario in builds() {
        let trace = fold_build(&scenario).expect("valid limits");
        let id = BuildId::new(scenario.name.to_owned()).expect("not blank");
        let start = BuildStart {
            limits: scenario.limits,
        };
        store.create(&id, &start).expect("create");
        let mut emitted = Vec::new();
        for (event, entry) in scenario.events.iter().zip(&trace.entries) {
            if let Ok(commands) = &entry.result {
                store.append(&id, event).expect("append");
                emitted.extend(commands.iter().cloned());
            }
        }
        let log = store.load(&id).expect("load");
        let (build, commands) = replay_build(&id, &log).expect("an accepted log replays");
        assert_eq!(build, trace.build, "{}", scenario.name);
        assert_eq!(commands, emitted, "{}", scenario.name);
    }
}

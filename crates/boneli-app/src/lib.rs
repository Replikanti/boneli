//! Boneli application layer.
//!
//! Use cases (`BuildEnvironment`, `OnboardRepo`, `DebugTicket`, `BuildCase`,
//! `RunBench`, `ProbeCases`) and the ports they drive, as synchronous traits. Depends only
//! on `boneli-domain`; adapters implement the ports in their own crates.
//! The crate is `#![no_std]` with `alloc` (ADR-001).
//!
//! Design: `docs/ARCHITECTURE.md`, section "Code architecture"; the ports,
//! the contract suites and `DebugTicket` are fixed in ADR-004
//! (`docs/adr/004-ports-in-memory-adapters-and-debug-ticket.md`).
//!
//! The ports are object-safe traits with `&self` methods, one module each:
//! [`Agent`], [`Verifier`], [`Forge`], [`Git`], [`EventStore`],
//! [`Evidence`], [`Clock`] and [`Ids`], which [`DebugTicket`] drives
//! through one run (`Git` for the patch check, ADR-023), and [`Sandbox`],
//! [`ImageStore`] and [`DataSnapshot`], which the verifier, the
//! environments and the agent's workspace build on, and [`Replica`],
//! which prepares and opens a repository's replica on them (#13, ADR-058).
//! The environment builder (#14, ADR-072) adds [`EnvironmentAgent`], the
//! job that proposes a replica configuration, [`Egress`], the proxy
//! session of a prepare, and [`BuildStore`], the log of a build. The
//! benchmark (#16, ADR-100) adds [`Cases`], a set of benchmark cases and
//! the record of each case's build, and the contamination probe (ADR-115)
//! adds [`ContaminationAgent`], the job that guesses the paths a ticket's
//! fix changes. Paths
//! that ports take are [`RelativePath`]s, the citation path rule of the
//! domain; the paths a tree holds are [`TreePath`]s, which also carry
//! names an agent cannot cite (ADR-018). An [`ImageRef`] carries who
//! chose it ([`ImageOrigin`], ADR-032). [`contract`] holds the suites every adapter of a port must pass;
//! the in-memory adapters live in the `boneli-memory` crate.
#![no_std]
#![doc(test(attr(forbid(unsafe_code))))]

extern crate alloc;

pub mod agent;
pub mod build_bounds;
pub mod build_case;
pub mod build_environment;
pub mod build_store;
pub mod case_rig;
pub mod cases;
pub mod check_probe;
pub mod clock;
pub mod contamination;
pub mod contract;
pub mod data;
pub mod debug_ticket;
pub mod egress;
pub mod environment;
pub mod evidence;
pub mod forge;
pub mod git;
pub mod ids;
pub mod image;
pub mod job;
pub mod onboard_repo;
pub mod path;
pub mod probe_cases;
pub mod replica;
pub mod run_bench;
pub mod sandbox;
pub mod store;
pub mod tally;
pub mod verifier;

pub use agent::{
    Agent, FixRequest, PreviousTriage, ReproductionRequest, RootCauseReport, RootCauseRequest,
    TriageReport, TriageRequest, Written,
};
pub use build_bounds::{
    MAX_BUILD_NAME_BYTES, MAX_BUILD_SUITES, MAX_CUT_NAME_BYTES, MAX_EGRESS_HOSTS,
    MAX_EVIDENCE_REF_BYTES, MAX_EXEMPTION_FIELD_BYTES, MAX_EXEMPTIONS, MAX_HOST_BYTES,
    MAX_PLANT_DETAIL_BYTES, MAX_PLANT_SUITES, MAX_PLANTED_PAIRS, MAX_PROBE_TEXT_BYTES,
    MAX_REFUSED_HOSTS,
};
pub use build_case::{
    BuildCase, BuildCaseError, BuildOutcome, CaseRefusal, GitCall, OracleShape, Part, RigCall,
    Side, TruthProblem, VerifierCall, Withheld, branch_names,
};
pub use build_environment::{
    AgentCheck, BuildEnvironment, BuildEnvironmentError, BuildReport, BuildRequest, GuardPlants,
    RunnerPlants, Source, single_refusal_of_file_failure,
};
pub use build_store::{BuildLog, BuildStart, BuildStore, replay_build};
pub use case_rig::{CaseRig, CaseRigs, CaseView, ControlAnswers, RigFailure};
pub use cases::{
    AllowText, Assembled, Built, CLASS_NAMES, Case, CaseSource, CaseText, Cases, CasesError,
    KeyProblem, MAX_PROBE_MODEL_BYTES, MAX_TRUTH_PATHS, MAX_TRUTH_SPANS, MAX_UPSTREAM_PART,
    ProbeText, SourceStamp, TruthText, Validation, change_problem, check_probe_record, class_name,
    probe_model_problem, upstream_form,
};
pub use check_probe::{
    Candidates, Family, FixPlace, FixPlaces, PER_FIX_PLACES, PROBE_PLACES, PROBE_READS, Place,
    candidates, fix_places, holds_plant, output_names, place_order, places, planted,
    planted_padded, planted_with,
};
pub use clock::Clock;
pub use contamination::{ContaminationAgent, GuessReport, GuessRequest};
pub use data::{DataError, DataSnapshot, DatabaseCopy, SnapshotId, SnapshotSource};
pub use debug_ticket::{
    DebugReport, DebugRequest, DebugTicket, DebugTicketError, PreviousRunError, base_scope,
    previous_run,
};
pub use egress::{Egress, EgressError, EgressRecord, EgressSession, EgressSessionId};
pub use environment::{
    COUNTED_CASES, COUNTED_DEPTHS, COUNTED_IMPORTED, COUNTED_LOAD, COUNTED_SUITES,
    EnvironmentAgent, EnvironmentProposal, EnvironmentRequest, GUARD_FILES, GUARD_LINK,
    GUARD_RESTART_BYTES, GuardTemplates, HASTE_VCS_DIRS, JEST, JEST_STEM, NODE_TEST,
    PLANT_TEMPLATES, PLANT_TOKEN_MARK, PLANT_TOKEN_RUN, PlantTemplates, ProposalReport,
    ReportNames, VITEST, counted_mark, counted_word, finds_by_default, haste_lists, padded_restart,
    plant_token, test_name_matches, test_name_problem,
};
pub use evidence::{Evidence, EvidenceError};
pub use forge::{Attached, Forge, ForgeRef, PullRequest};
pub use git::{
    AddedLink, BranchName, CheckoutId, CommitInfo, Git, GitError, RepoUrl, TreeFiles,
    WorkspaceChanges,
};
pub use ids::Ids;
pub use image::{ImageError, ImageExemption, ImageOrigin, ImageRef, ImageStore, Pulled, RootfsRef};
pub use job::{JobFailure, MAX_DETAIL_BYTES, cap_detail, cap_text};
pub use onboard_repo::{
    OnboardRepo, OnboardRequest, Onboarded, ReadyError, outcome_kind, ready_config,
};
pub use path::{RelativePath, TreePath, TreePathProblem, Uncitable};
pub use probe_cases::{
    ProbeCases, ProbeCasesError, ProbeEntry, ProbeFailure, ProbeOutcome, ProbeReport, ProbeRun,
    ProbeSkip, guess_request,
};
pub use replica::{
    Adopted, Adoption, AgentPolicy, BaselineScope, CODE_CHECK_TAIL_BYTES, CaseFailure, CaseOutcome,
    CatalogueImage, CheckCommand, CodeCheck, CodeCheckOutcome, CodeCheckRun, ExcludedFiles,
    FailureKind, GateInputs, MAX_ADOPTED_CONFIG_BYTES, MAX_ADOPTED_MIN_PASSED, MAX_PLANT_BYTES,
    NamedFiles, PrepareReport, PreparedId, ProbeFile, ProbedChecks, PulledExemption, Replica,
    ReplicaConfig, ReplicaError, ReplicaPodId, RunData, Selection, SuiteInfo, SuiteRun, TestCase,
    TestReport, adopted_values, baseline_scope, plant_problem,
};
pub use run_bench::{
    BenchGitCall, Calibration, CaseResult, Round, RoundAgent, RoundReport, RunBench, RunBenchError,
    debug_request, decoy_answers, neutral_key, oracle_answers, questions_answers,
};
pub use sandbox::{
    BROKER_DIR, Broker, BrokerName, Command, ContainerName, ContainerSpec, ExecResult, ExitStatus,
    FaultOrigin, LayerRef, LimitProblem, Limits, NameProblem, Phase, PodLimits, Refusal, Refusals,
    Sandbox, SandboxError, SandboxId, SandboxSpec, ServiceRefusals, SkippedKind, SkippedNode,
    SpecProblem, WorkspaceBytes, WorkspaceExport, overlapping_paths,
};
pub use store::{EventStore, RunLog, RunStart, StoreError, replay};
pub use tally::{
    MAX_TALLY_CONNECTIONS, MAX_TALLY_LINE_BYTES, MAX_TALLY_LINES, TALLY_BROKER,
    TALLY_CLOSE_WAIT_MS, Tally, TallyError, TallyRecord, TallySession, TallySessionId,
};
pub use verifier::Verifier;

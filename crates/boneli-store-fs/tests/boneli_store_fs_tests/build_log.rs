//! The build log (ADR-072, D10): `builds/<hex>.log` under the rules of the
//! run log (ADR-012, D2 to D5), with its own header.

use std::path::{Path, PathBuf};

use boneli_app::{BuildLog, BuildStart, BuildStore, EventStore, RunLog, StoreError};
use boneli_domain::{
    Budget, BuildBudget, BuildEvent, BuildId, PlantCase, PlantObservation, PlantPod, PlantRun,
    PlantSelection, PlantedOutcome, RunEvent, RunId, Usage,
};
use boneli_store_fs::{FsStore, MAX_LINE_BYTES, MAX_VALUES};

use crate::support::{
    Fresh, TempDir, append_raw, log_path, names_in, sha256_hex, start, unavailable_detail,
    unwritable_detail,
};

/// Where ADR-072 D10 puts a build's log, derived here independently of the
/// crate: the run log's rule (ADR-012, D2) under `builds/`.
fn build_path(root: &Path, id: &BuildId) -> PathBuf {
    root.join("builds")
        .join(format!("{}.log", sha256_hex(id.as_str().as_bytes())))
}

fn build_id(text: &str) -> BuildId {
    BuildId::new(text.to_owned()).expect("not blank")
}

fn build_start() -> BuildStart {
    BuildStart {
        limits: BuildBudget {
            attempts: 16,
            budget: Budget {
                cost_micro_usd: 1_000_000,
                duration_ms: 600_000,
            },
        },
    }
}

fn job_failed(n: usize) -> BuildEvent {
    BuildEvent::JobFailed {
        detail: format!("event-{n}"),
        usage: Usage::default(),
    }
}

/// The line `append` writes for [`job_failed`], without its `\n`.
fn job_failed_line(n: usize) -> String {
    format!(
        "{{\"event\":\"JobFailed\",\"detail\":\"event-{n}\",\"usage\":{{\"cost_micro_usd\":0,\"duration_ms\":0}}}}"
    )
}

/// The header line `create` writes for [`build_start`], without its `\n`.
fn header_line(build: &str) -> String {
    format!(
        "{{\"format\":\"boneli-build-log\",\"version\":5,\"build\":\"{build}\",\"limits\":{{\"attempts\":16,\"budget\":{{\"cost_micro_usd\":1000000,\"duration_ms\":600000}}}}}}"
    )
}

fn log_of(events: Vec<BuildEvent>) -> BuildLog {
    BuildLog {
        start: build_start(),
        events,
    }
}

/// A store with one build `build-1` holding `job_failed(1)`, and its log's
/// path.
fn one_build(tag: &str) -> (Fresh, BuildId, PathBuf) {
    let fresh = Fresh::new(tag);
    let build = build_id("build-1");
    BuildStore::create(&fresh, &build, &build_start()).expect("create");
    BuildStore::append(&fresh, &build, &job_failed(1)).expect("append");
    let path = build_path(fresh.store.root(), &build);
    (fresh, build, path)
}

/// `load` and `append` both refuse the log with `Unavailable`, the
/// details name the line when given, and the file is byte for byte as
/// before.
fn assert_fails_closed(fresh: &Fresh, build: &BuildId, path: &Path, line: Option<u64>, why: &str) {
    let before = std::fs::read(path).expect("read");
    let loaded = unavailable_detail(BuildStore::load(fresh, build));
    let appended = unavailable_detail(BuildStore::append(fresh, build, &job_failed(9)));
    if let Some(n) = line {
        let at = format!("line {n}");
        assert!(loaded.contains(&at), "{why}: load said {loaded:?}");
        assert!(appended.contains(&at), "{why}: append said {appended:?}");
    }
    assert!(loaded.starts_with("builds/"), "{why}: {loaded:?}");
    assert_eq!(
        std::fs::read(path).expect("read"),
        before,
        "{why}: the file changed"
    );
}

/// A build's log is `builds/<SHA-256 of the id>.log`, its first line the
/// build header, then one line per event; nothing else is written.
#[test]
fn build_log_layout_is_hashed_names() {
    let (fresh, build, path) = one_build("build-layout");
    let root = fresh.store.root();
    assert_eq!(
        names_in(&root.join("builds")),
        vec![format!("{}.log", sha256_hex(b"build-1"))]
    );
    assert!(names_in(&root.join("runs")).is_empty());
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!("{}\n{}\n", header_line("build-1"), job_failed_line(1))
    );
    assert_eq!(
        BuildStore::load(&fresh, &build),
        Ok(log_of(vec![job_failed(1)]))
    );
}

/// The `Ids` port gives runs and builds their ids from one sequence
/// (ADR-072, D9), so one text can name both: each is its own log under its
/// own directory, with the same file name, and neither reads as the other.
#[test]
fn runs_and_builds_with_one_id_do_not_collide() {
    let fresh = Fresh::new("one-id");
    let text = "run-1";
    let (run, build) = (RunId::new(text.to_owned()), build_id(text));
    EventStore::create(&fresh, &run, &start()).expect("create the run");
    BuildStore::create(&fresh, &build, &build_start()).expect("create the build");
    let posted = RunEvent::QuestionsPosted {
        reference: String::from("comment/1"),
    };
    EventStore::append(&fresh, &run, &posted).expect("append to the run");
    BuildStore::append(&fresh, &build, &job_failed(2)).expect("append to the build");
    assert_eq!(
        EventStore::load(&fresh, &run),
        Ok(RunLog {
            start: start(),
            events: vec![posted.clone()],
        })
    );
    assert_eq!(
        BuildStore::load(&fresh, &build),
        Ok(log_of(vec![job_failed(2)]))
    );

    let root = fresh.store.root().to_path_buf();
    let (run_path, build_path) = (log_path(&root, &run), build_path(&root, &build));
    assert_eq!(run_path.file_name(), build_path.file_name());
    assert_ne!(run_path, build_path);

    // A creation of one kind leaves the other's name free and its log as
    // it was.
    let other = (RunId::new(String::from("run-2")), build_id("run-2"));
    BuildStore::create(&fresh, &other.1, &build_start()).expect("a build first");
    assert_eq!(
        EventStore::load(&fresh, &other.0),
        Err(StoreError::UnknownRun)
    );
    EventStore::create(&fresh, &other.0, &start()).expect("then the run");

    // A run log put where the build's log is, and the other way round,
    // is not the other kind's log: both fail closed on the header.
    let run_bytes = std::fs::read(&run_path).expect("read");
    let build_bytes = std::fs::read(&build_path).expect("read");
    std::fs::write(&build_path, &run_bytes).expect("swap");
    std::fs::write(&run_path, &build_bytes).expect("swap");
    assert_fails_closed(&fresh, &build, &build_path, Some(1), "a run log as a build");
    let loaded = unavailable_detail(EventStore::load(&fresh, &run));
    assert!(
        loaded.contains("runs/") && loaded.contains("line 1"),
        "{loaded}"
    );
    assert_eq!(std::fs::read(&run_path).expect("read"), build_bytes);
}

/// A build log copied onto another build's name names the other build in
/// its header: that build fails closed and the original stays intact.
#[test]
fn build_header_mismatch_fails_closed() {
    let (fresh, a, pa) = one_build("build-mismatch");
    let b = build_id("build-2");
    BuildStore::create(&fresh, &b, &build_start()).expect("create");
    let pb = build_path(fresh.store.root(), &b);
    std::fs::copy(&pa, &pb).expect("copy");
    assert_fails_closed(&fresh, &b, &pb, Some(1), "copied log");
    assert_eq!(
        BuildStore::load(&fresh, &a),
        Ok(log_of(vec![job_failed(1)]))
    );
}

/// Version 2 or 0, `1.0`, `"1"`, another format, the run log's format, an
/// extra key or a missing one fails closed, as does a file without a
/// complete header.
#[test]
fn build_unknown_format_or_version_fails_closed() {
    let (fresh, build, path) = one_build("build-format");
    let good = header_line("build-1");
    for header in [
        // Version 1, from before the code-check probe (ADR-080, D8),
        // version 2, from before `FileFailedAlone` (ADR-096, D8), version
        // 3, from before the guard pod (ADR-105), version 4, from before
        // the guard's words (ADR-105, D8).
        good.replace("\"version\":5", "\"version\":1"),
        good.replace("\"version\":5", "\"version\":2"),
        good.replace("\"version\":5", "\"version\":3"),
        good.replace("\"version\":5", "\"version\":4"),
        good.replace("\"version\":5", "\"version\":6"),
        good.replace("\"version\":5", "\"version\":0"),
        good.replace("\"version\":5", "\"version\":5.0"),
        good.replace("\"version\":5", "\"version\":\"5\""),
        good.replace("boneli-build-log", "boneli-run-log"),
        good.replace("boneli-build-log", "boneli-build-log2"),
        good.replace("\"build\":", "\"run\":"),
        good.replace("}}}", "}},\"extra\":0}"),
        good.replace("\"attempts\":16,", ""),
    ] {
        std::fs::write(&path, format!("{header}\n")).expect("write");
        assert_fails_closed(&fresh, &build, &path, Some(1), &header);
    }
    for content in [String::new(), good, String::from("{")] {
        std::fs::write(&path, content.as_bytes()).expect("write");
        assert_fails_closed(&fresh, &build, &path, None, "no complete header");
    }
}

/// The torn tail of a build log follows the run log's rule (ADR-012, D5):
/// an unterminated tail (1 byte, half a line, a whole line without its
/// `\n` that decodes) is ignored by `load` and truncated, under the log
/// lock, by the next `append`, which leaves exactly the header and the
/// acknowledged lines.
#[test]
fn build_log_torn_tail() {
    let full = job_failed_line(2);
    for tail in ["{", &full[..20], full.as_str()] {
        let (fresh, build, path) = one_build("build-tail");
        append_raw(&path, tail.as_bytes());
        assert_eq!(
            BuildStore::load(&fresh, &build),
            Ok(log_of(vec![job_failed(1)])),
            "{tail:?}"
        );
        BuildStore::append(&fresh, &build, &job_failed(3)).expect("append");
        assert_eq!(
            BuildStore::load(&fresh, &build),
            Ok(log_of(vec![job_failed(1), job_failed(3)]))
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            format!(
                "{}\n{}\n{}\n",
                header_line("build-1"),
                job_failed_line(1),
                job_failed_line(3)
            ),
            "{tail:?}"
        );
    }
}

/// A tail of exactly `MAX_LINE_BYTES` is an unacknowledged append and is
/// ignored; one byte more cannot be one, and fails closed.
#[test]
fn build_log_torn_tail_limit_boundary() {
    let (fresh, build, path) = one_build("build-tail-limit");
    append_raw(&path, &vec![b'x'; MAX_LINE_BYTES]);
    assert_eq!(
        BuildStore::load(&fresh, &build),
        Ok(log_of(vec![job_failed(1)]))
    );
    append_raw(&path, b"x");
    assert_fails_closed(&fresh, &build, &path, Some(3), "tail over the limit");
}

/// A complete line that does not decode, or is not the store's own
/// encoding, fails closed with its line number.
#[test]
fn build_corrupt_complete_line_fails_closed() {
    let good = job_failed_line(2);
    for line in [
        String::from("{"),
        good.replace("JobFailed", "JobFailedX"),
        good.replace("\"detail\"", "\"details\""),
        good.replace(":0,", ": 0,"),
        good.replace("event-2", "event-\\u0032"),
        format!("{good}\r"),
        // The run log's `JobFailed` carries a transcript; the build's
        // does not.
        good.replace("}}", "},\"transcript\":{\"kind\":\"NotRun\"}}"),
    ] {
        let (fresh, build, path) = one_build("build-corrupt");
        append_raw(&path, format!("{line}\n").as_bytes());
        assert_fails_closed(&fresh, &build, &path, Some(3), &line);
    }
}

/// The empty log: `create` publishes the header and nothing more, and a
/// second `create` is `AlreadyExists` with the file unchanged.
#[test]
fn build_create_publishes_complete_file_only() {
    let fresh = Fresh::new("build-create");
    let build = build_id("build-1");
    BuildStore::create(&fresh, &build, &build_start()).expect("create");
    let path = build_path(fresh.store.root(), &build);
    let builds = fresh.store.root().join("builds");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!("{}\n", header_line("build-1"))
    );
    BuildStore::append(&fresh, &build, &job_failed(1)).expect("append");
    let before = std::fs::read(&path).expect("read");
    let mut other = build_start();
    other.limits.attempts = 1;
    assert_eq!(
        BuildStore::create(&fresh, &build, &other),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(std::fs::read(&path).expect("read"), before);
    assert_eq!(names_in(&builds).len(), 1, "{:?}", names_in(&builds));
    assert_eq!(
        BuildStore::append(&fresh, &build_id("build-2"), &job_failed(1)),
        Err(StoreError::UnknownRun)
    );
    assert_eq!(names_in(&builds).len(), 1, "{:?}", names_in(&builds));
}

/// A planted run of `suites` suites whose report repeated a planted name
/// `cases` times, in one `PlantsFinished` event.
fn repeated_cases(suites: usize, cases: usize) -> BuildEvent {
    BuildEvent::PlantsFinished {
        observations: vec![PlantObservation {
            suite: String::from("unit"),
            pod: PlantPod::PassFail,
            selection: PlantSelection::Suite,
            run: PlantRun::Ran {
                green: false,
                suites: vec![String::from("unit"); suites],
                cases: vec![(PlantCase::Pass, PlantedOutcome::Passed); cases],
                unplanted_failures: 0,
                exits: vec![],
            },
        }],
        guarded: vec![],
        usage: Usage::default(),
    }
}

/// An event over the value limit cannot be appended: the append is
/// `Unavailable` naming the limit, the file is byte for byte as before,
/// and the log loads as it was. Such an event costs 20 values around its
/// suites and cases (version 4: the pod an object, the `guarded` array,
/// a run's `unplanted_failures`, ADR-105; version 5: a run's empty
/// `exits` array, ADR-105 D8), 1 per suite and 3 per case (D10): 5
/// suites and 21,837 cases are exactly `MAX_VALUES`, one suite more is
/// over.
#[test]
fn build_value_limit_boundary() {
    assert_eq!(20 + 5 + 3 * 21_837, MAX_VALUES);
    let (fresh, build, path) = one_build("build-values");
    let fits = repeated_cases(5, 21_837);
    BuildStore::append(&fresh, &build, &fits).expect("exactly the limit fits");
    let before = std::fs::read(&path).expect("read");
    let over = repeated_cases(6, 21_837);
    let refused = unwritable_detail(BuildStore::append(&fresh, &build, &over));
    assert!(refused.contains("TooManyValues"), "{refused}");
    assert_eq!(std::fs::read(&path).expect("read"), before);
    assert_eq!(
        BuildStore::load(&fresh, &build),
        Ok(log_of(vec![job_failed(1), fits]))
    );
}

/// Build logs written before the store is dropped load the same after a
/// reopen, which also sweeps a temporary file in `builds/`; the reopened
/// store appends to them.
#[test]
fn build_logs_survive_reopen() {
    let tmp = TempDir::new("build-reopen");
    let root = tmp.path().join("store");
    let build = build_id("build-1");
    {
        let store = FsStore::open(&root).expect("open");
        BuildStore::create(&store, &build, &build_start()).expect("create");
        BuildStore::append(&store, &build, &job_failed(1)).expect("append");
    }
    std::fs::write(root.join("builds").join(".tmp-3"), b"partial").expect("plant");
    let store = FsStore::open(&root).expect("reopen");
    assert_eq!(
        names_in(&root.join("builds")),
        vec![format!("{}.log", sha256_hex(b"build-1"))]
    );
    assert_eq!(
        BuildStore::load(&store, &build),
        Ok(log_of(vec![job_failed(1)]))
    );
    BuildStore::append(&store, &build, &job_failed(2)).expect("append");
    assert_eq!(
        BuildStore::load(&store, &build),
        Ok(log_of(vec![job_failed(1), job_failed(2)]))
    );
    assert_eq!(
        BuildStore::load(&store, &build_id("build-2")),
        Err(StoreError::UnknownRun)
    );
}

/// `builds/` follows the store directories' rule (ADR-012, D1): a symlink
/// there is refused by `open`, which writes nothing where it points; a
/// root made before `builds/` existed gets it, `0o700`, at its next
/// `open`.
#[test]
fn builds_dir_rules() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("builds-dir");
    let root = tmp.path().join("store");
    drop(FsStore::open(&root).expect("open"));
    let builds = root.join("builds");
    std::fs::remove_dir(&builds).expect("remove builds");
    let reopened = FsStore::open(&root).expect("a root without builds/");
    let mode = std::fs::metadata(&builds)
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
    drop(reopened);
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("dir");
    std::fs::remove_dir(&builds).expect("remove builds");
    std::os::unix::fs::symlink(&elsewhere, &builds).expect("symlink");
    match FsStore::open(&root) {
        Err(boneli_store_fs::OpenError::Root { path, .. }) => assert_eq!(path, builds),
        other => panic!("a symlinked builds/ gave {other:?}"),
    }
    assert!(names_in(&elsewhere).is_empty());
}

/// A text of `n` bytes that JSON escapes to `6 * n`.
fn escaped(n: usize) -> String {
    "\u{1}".repeat(n)
}

/// An evidence reference at `MAX_EVIDENCE_REF_BYTES`, escaped all through
/// but its first byte, which keeps it from being blank.
fn longest_ref() -> boneli_domain::EvidenceRef {
    let text = format!("a{}", escaped(boneli_app::MAX_EVIDENCE_REF_BYTES - 1));
    boneli_domain::EvidenceRef::parse(&text).expect("not blank")
}

fn most_usage() -> Usage {
    Usage {
        cost_micro_usd: u64::MAX,
        duration_ms: u64::MAX,
    }
}

/// Review run 1 of #274, finding 2: the largest event of each kind that
/// the builder's bounds allow (ADR-072, D10), every list at its bound,
/// every text at its bound and every byte escaped to 6, is appended and
/// read back. A list or a text the builder leaves unbounded has no bound
/// to put here; one whose bound grows past the log's limits fails here,
/// not in a build.
#[test]
fn largest_bounded_events_fit() {
    use boneli_app::check_probe::{MAX_PLACE_PATH_BYTES, PROBE_PLACES};
    use boneli_app::{
        MAX_BUILD_NAME_BYTES, MAX_BUILD_SUITES, MAX_CUT_NAME_BYTES, MAX_DETAIL_BYTES,
        MAX_EGRESS_HOSTS, MAX_EXEMPTION_FIELD_BYTES, MAX_EXEMPTIONS, MAX_HOST_BYTES,
        MAX_PLANT_DETAIL_BYTES, MAX_PLANT_EXITS, MAX_PLANT_SUITES, MAX_PLANTED_PAIRS,
        MAX_PROBE_TEXT_BYTES, MAX_REFUSED_HOSTS,
    };
    use boneli_domain::GuardArm;
    use boneli_domain::build_judge::{GUARD_RUNS, PLANT_RUNS};
    use boneli_domain::{
        BuildSource, CodeCheck, CodeCheckOutcome, CommitSha, DeclaredCheck, EgressSummary,
        ExemptionRecord, ExitStatus, ProbeObservation, ProbePod, ProbeRun, Proposal, SuitePlan,
        Transcript, TrialResult, TrialStep,
    };
    let refused = |detail: usize| TrialResult::Refused {
        step: TrialStep::Planted,
        detail: escaped(detail),
    };
    let field = || escaped(MAX_EXEMPTION_FIELD_BYTES);
    let exemptions = vec![
        ExemptionRecord {
            container: field(),
            image: field(),
            digest: field(),
            registry: field(),
            scope: field(),
        };
        MAX_EXEMPTIONS
    ];
    let egress = EgressSummary {
        log: longest_ref(),
        connections: vec![(escaped(MAX_HOST_BYTES), u64::MAX); MAX_EGRESS_HOSTS],
        refused: vec![escaped(MAX_HOST_BYTES); MAX_REFUSED_HOSTS],
        refused_left_out: u64::MAX,
    };
    let observations = |run: PlantRun| {
        vec![
            PlantObservation {
                suite: escaped(MAX_BUILD_NAME_BYTES),
                pod: PlantPod::Guard(GuardArm::Restart),
                selection: PlantSelection::Single(PlantCase::Snapshot),
                run,
            };
            MAX_BUILD_SUITES * (PLANT_RUNS + GUARD_RUNS)
        ]
    };
    let probe_observations = |run: fn(usize) -> ProbeRun| {
        let mut all = Vec::new();
        for check in CodeCheck::ALL {
            for pod in ProbePod::ALL {
                all.push(ProbeObservation {
                    check,
                    pod,
                    run: run(all.len()),
                });
            }
        }
        all
    };
    let events = vec![
        BuildEvent::Requested {
            commit: CommitSha::parse(&"f".repeat(64)).expect("a sha"),
            source: BuildSource::Operator {
                config: longest_ref(),
            },
        },
        BuildEvent::ProposalWritten {
            proposal: Proposal::Config {
                config: longest_ref(),
                suites: vec![
                    SuitePlan {
                        suite: escaped(MAX_CUT_NAME_BYTES),
                        runner: escaped(MAX_CUT_NAME_BYTES),
                    };
                    MAX_BUILD_SUITES + 1
                ],
            },
            transcript: Transcript::Stored(longest_ref()),
            usage: most_usage(),
        },
        BuildEvent::ProposalWritten {
            proposal: Proposal::Question {
                text: escaped(MAX_DETAIL_BYTES),
            },
            transcript: Transcript::Stored(longest_ref()),
            usage: most_usage(),
        },
        BuildEvent::TrialFinished {
            exemptions: exemptions.clone(),
            egress: Some(egress.clone()),
            result: refused(MAX_DETAIL_BYTES),
            usage: most_usage(),
        },
        BuildEvent::TrialFinished {
            exemptions,
            egress: Some(egress),
            result: TrialResult::Green {
                passed: vec![(escaped(MAX_BUILD_NAME_BYTES), u64::MAX); MAX_BUILD_SUITES],
            },
            usage: most_usage(),
        },
        BuildEvent::ConfirmationFinished {
            run: u32::MAX,
            result: refused(MAX_DETAIL_BYTES),
            usage: most_usage(),
        },
        // Both checks, every place and every skip at its bound, every run
        // refused with the longest detail (ADR-080, D8).
        BuildEvent::ChecksProbed {
            declared: CodeCheck::ALL
                .map(|check| DeclaredCheck {
                    check,
                    after_setup: true,
                })
                .to_vec(),
            places: vec![escaped(MAX_PLACE_PATH_BYTES); PROBE_PLACES],
            skipped_l: vec![escaped(MAX_PLACE_PATH_BYTES); PROBE_PLACES],
            skipped_t: vec![escaped(MAX_PLACE_PATH_BYTES); PROBE_PLACES],
            observations: probe_observations(|_| ProbeRun::Refused {
                detail: escaped(MAX_PROBE_TEXT_BYTES),
            }),
            usage: most_usage(),
        },
        BuildEvent::ChecksProbed {
            declared: vec![],
            places: vec![],
            skipped_l: vec![],
            skipped_t: vec![],
            observations: probe_observations(|k| ProbeRun::Ran {
                status: [ExitStatus::Code(i32::MIN), ExitStatus::Signal(i32::MAX)][k % 2],
                outcome: CodeCheckOutcome::Broken,
                tail: escaped(MAX_PROBE_TEXT_BYTES),
            }),
            usage: most_usage(),
        },
        BuildEvent::PlantsFinished {
            observations: observations(PlantRun::Refused {
                detail: escaped(MAX_PLANT_DETAIL_BYTES),
            }),
            guarded: vec![escaped(MAX_BUILD_NAME_BYTES); MAX_BUILD_SUITES],
            usage: most_usage(),
        },
        BuildEvent::PlantsFinished {
            observations: observations(PlantRun::Ran {
                green: false,
                suites: vec![escaped(MAX_CUT_NAME_BYTES); MAX_PLANT_SUITES],
                cases: vec![(PlantCase::Unhandled, PlantedOutcome::Skipped); MAX_PLANTED_PAIRS],
                unplanted_failures: u64::MAX,
                exits: vec![(PlantCase::Crash, u8::MAX); MAX_PLANT_EXITS],
            }),
            guarded: vec![escaped(MAX_BUILD_NAME_BYTES); MAX_BUILD_SUITES],
            usage: most_usage(),
        },
        BuildEvent::PlantsFinished {
            observations: observations(PlantRun::FileFailedAlone {
                detail: escaped(MAX_PLANT_DETAIL_BYTES),
                exits: vec![(PlantCase::Crash, u8::MAX); MAX_PLANT_EXITS],
            }),
            guarded: vec![escaped(MAX_BUILD_NAME_BYTES); MAX_BUILD_SUITES],
            usage: most_usage(),
        },
        BuildEvent::Adopted {
            config: longest_ref(),
            usage: most_usage(),
        },
        BuildEvent::JobFailed {
            detail: escaped(MAX_DETAIL_BYTES),
            usage: most_usage(),
        },
    ];
    let kinds: std::collections::BTreeSet<_> = events.iter().map(BuildEvent::kind).collect();
    assert_eq!(
        kinds.len(),
        boneli_domain::BuildEventKind::ALL.len(),
        "every kind"
    );
    let (fresh, build, path) = one_build("largest");
    for event in &events {
        BuildStore::append(&fresh, &build, event).expect("within the log's limits");
    }
    let longest = std::fs::read(&path)
        .expect("read")
        .split(|b| *b == b'\n')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    eprintln!("the longest bounded event's line: {longest} bytes of {MAX_LINE_BYTES}");
    // The probe's line within ADR-080 D8's bound of 278,528 bytes.
    let probed = std::fs::read(&path)
        .expect("read")
        .split(|b| *b == b'\n')
        .filter(|l| l.starts_with(b"{\"event\":\"ChecksProbed\""))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    eprintln!("the longest ChecksProbed line: {probed} bytes");
    assert!((1..=278_528).contains(&probed), "{probed}");
    let mut all = vec![job_failed(1)];
    all.extend(events);
    assert_eq!(BuildStore::load(&fresh, &build), Ok(log_of(all)));
}

/// A build log at ADR-080 D8's bound of 194 events (the request, 6 per
/// attempt over 32 attempts, the adoption) appends and loads, each
/// `append` re-reading the log before it writes (ADR-012, D5).
#[test]
fn most_events_of_a_build_load() {
    use boneli_domain::{BuildSource, CommitSha, Proposal, TrialResult};
    let attempt = || {
        let green = || TrialResult::Green {
            passed: vec![(String::from("unit"), 1)],
        };
        vec![
            BuildEvent::ProposalWritten {
                proposal: Proposal::Question {
                    text: String::from("q"),
                },
                transcript: boneli_domain::Transcript::NotProduced,
                usage: Usage::default(),
            },
            BuildEvent::TrialFinished {
                exemptions: vec![],
                egress: None,
                result: green(),
                usage: Usage::default(),
            },
            BuildEvent::ConfirmationFinished {
                run: 2,
                result: green(),
                usage: Usage::default(),
            },
            BuildEvent::ConfirmationFinished {
                run: 3,
                result: green(),
                usage: Usage::default(),
            },
            BuildEvent::ChecksProbed {
                declared: vec![],
                places: vec![],
                skipped_l: vec![],
                skipped_t: vec![],
                observations: vec![],
                usage: Usage::default(),
            },
            BuildEvent::PlantsFinished {
                observations: vec![],
                guarded: vec![],
                usage: Usage::default(),
            },
        ]
    };
    let mut events = vec![BuildEvent::Requested {
        commit: CommitSha::parse(&"a".repeat(40)).expect("a sha"),
        source: BuildSource::Agent,
    }];
    for _ in 0..32 {
        events.extend(attempt());
    }
    events.push(BuildEvent::Adopted {
        config: boneli_domain::EvidenceRef::parse("sha256:a").expect("ref"),
        usage: Usage::default(),
    });
    assert_eq!(events.len(), 194);
    let (fresh, build, _) = one_build("most-events");
    for event in &events {
        BuildStore::append(&fresh, &build, event).expect("appended");
    }
    let mut all = vec![job_failed(1)];
    all.extend(events);
    assert_eq!(BuildStore::load(&fresh, &build), Ok(log_of(all)));
}

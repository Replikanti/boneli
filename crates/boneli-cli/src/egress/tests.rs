//! The allowlists and the phase around a session; the real proxy is the
//! host tests'.

use super::*;

use std::cell::RefCell;

use boneli_app::{BrokerName, EgressSessionId, EvidenceError, ImageOrigin, Limits, PodLimits};
use boneli_memory::{MemoryEvidence, MemoryReplica, Pipeline, ReplicaScript};

use crate::log::tests::{Lines, text};

const CONFIG: &[u8] = b"c";

fn config() -> ReplicaConfig {
    ReplicaConfig {
        bytes: CONFIG.to_vec(),
        origin: ImageOrigin::Operator,
    }
}

fn allowlist(egress: &[&str]) -> Result<Vec<String>, AllowlistError> {
    let script = script(egress.iter().map(|h| String::from(*h)).collect());
    let replica = MemoryReplica::new(vec![(CONFIG.to_vec(), script)]);
    prepare_allowlist(&replica, &config())
}

/// A configuration that is nothing but its egress.
fn script(egress: Vec<String>) -> ReplicaScript {
    ReplicaScript {
        egress,
        min_passed: Vec::new(),
        max_live_copies: 0,
        suites: Vec::new(),
        no_report: Vec::new(),
        runner_paths: Vec::new(),
        excluded: Vec::new(),
        artifacts: false,
        exclusions: false,
        baseline_files: Vec::new(),
        images: Vec::new(),
        pod: PodLimits {
            memory_bytes: 1,
            processes: 1,
            cpu_millis: 1,
            workspace_bytes: 1,
            workspace_inodes: 1,
            tmp_bytes: 1,
            shm_bytes: 1,
        },
        command: Limits {
            wall_ms: 1,
            output_bytes: 1,
        },
        exemptions: Vec::new(),
        prepare_fails: false,
        suffixes: Vec::new(),
        setup_writes: Vec::new(),
        setup_links: Vec::new(),
        baseline_writes: Vec::new(),
        pipeline: Pipeline::default(),
        single_pipeline: None,
        racy: None,
        uncovered: Vec::new(),
        command_suffixes: Vec::new(),
        checks: Vec::new(),
        setup_fails_on: Vec::new(),
        setup_needs: Vec::new(),
        data_fails: false,
        overlapping: false,
        suite_pipelines: Vec::new(),
        scratch: None,
        skipped_nodes: Vec::new(),
    }
}

fn why(egress: &[&str]) -> &'static str {
    match allowlist(egress) {
        Err(AllowlistError::Entry { entry, why }) => {
            assert!(egress.contains(&entry.as_str()), "{entry}");
            why
        }
        other => panic!("{egress:?} gave {other:?}"),
    }
}

#[test]
fn prepare_allowlist_never_holds_github() {
    for entry in [
        "github.com:443",
        "api.github.com:443",
        "objects.githubusercontent.com:443",
        "x.github.io:443",
        "github.githubassets.com:443",
        "ghcr.io:443",
        "github.com:80",
        "GitHub.com:443",
    ] {
        assert!(why(&["a.example:443", entry]).contains("GitHub"), "{entry}");
    }
}

#[test]
fn github_rule_is_label_bounded() {
    let pass = [
        "notgithub.com:443",
        "github.com.example:443",
        "xghcr.io:443",
    ];
    assert_eq!(allowlist(&pass).expect("not GitHub"), pass);
}

#[test]
fn replica_github_domains_are_covered() {
    for domain in boneli_replica_toml::config::GITHUB_DOMAINS {
        assert!(GITHUB.contains(&domain), "{domain}");
    }
}

/// The broker the proxy's session has is the one the replica adapter
/// forwards to.
#[test]
fn broker_names_agree() {
    assert_eq!(
        boneli_egress_process::EGRESS_BROKER,
        boneli_replica_toml::EGRESS_BROKER
    );
}

#[test]
fn duplicate_entries_are_refused() {
    for twice in [
        ["a.example:443", "a.example:443"],
        ["a.example:443", "A.Example:443"],
    ] {
        assert!(why(&twice).contains("twice"), "{twice:?}");
    }
    allowlist(&["a.example:443", "a.example:80"]).expect("two ports");
}

#[test]
fn entries_are_names_with_a_port() {
    for entry in ["a.example", "", "https://a.example:443", "a.example.:443"] {
        assert!(why(&[entry]).contains("no host:port"), "{entry:?}");
    }
    for entry in ["192.0.2.1:443", "[2001:db8::1]:443"] {
        assert!(why(&[entry]).contains("an address"), "{entry}");
    }
    assert_eq!(
        allowlist(&["B.example:443"]).expect("canonical"),
        ["b.example:443"]
    );
}

/// What the replica refuses is an error, and nothing is opened for it.
#[test]
fn egress_error_is_not_an_empty_list() {
    let replica = MemoryReplica::new(Vec::new());
    let got = prepare_allowlist(&replica, &config());
    assert!(
        matches!(
            got,
            Err(AllowlistError::Replica(ReplicaError::Config { .. }))
        ),
        "{got:?}"
    );
}

#[test]
fn agent_allowlist_is_anthropic_only() {
    assert_eq!(agent_allowlist(), ["api.anthropic.com:443"]);
}

/// Sessions that note what happens to them.
struct Noted<'a> {
    events: &'a RefCell<Vec<&'static str>>,
    end: Result<Finished, EgressError>,
}

impl Sessions for Noted<'_> {
    fn open(&self, hosts: &[String]) -> Result<EgressSession, EgressError> {
        assert_eq!(hosts, ["a.example:443"]);
        self.events.borrow_mut().push("open");
        Ok(EgressSession {
            id: EgressSessionId::new(String::from("egress-1")),
            broker: Broker {
                name: BrokerName::parse("egress").expect("a name"),
                socket: String::from("/s"),
            },
        })
    }

    fn finish(&self, _: &EgressSession) -> Result<Finished, EgressError> {
        self.events.borrow_mut().push("finish");
        self.end.clone()
    }
}

/// What [`finished`] gives: no UTF-8, and cut within a line.
const LOG: &[u8] = b"start\xff\ncut";

fn finished(end: SessionEnd) -> Result<Finished, EgressError> {
    Ok(Finished {
        log: LOG.to_vec(),
        end,
    })
}

#[test]
fn empty_prepare_list_starts_no_egress() {
    let events = RefCell::default();
    let sessions = Noted {
        events: &events,
        end: finished(SessionEnd::Whole),
    };
    let (log, lines) = Lines::log();
    let evidence = MemoryEvidence::new();
    let got = phase(&sessions, &evidence, &log, "prepare", &[], |broker| {
        assert!(broker.is_none());
        7
    })
    .expect("a phase");
    assert_eq!((got.value, got.log, got.problem), (7, None, None));
    assert!(events.borrow().is_empty());
    assert!(lines.events().is_empty());
}

/// The phase's pods are gone before the session ends, whatever the phase
/// gave.
#[test]
fn egress_stops_after_the_pods() {
    for result in [Ok(()), Err("the prepare failed")] {
        let events = RefCell::default();
        let sessions = Noted {
            events: &events,
            end: finished(SessionEnd::Whole),
        };
        let (log, lines) = Lines::log();
        let evidence = MemoryEvidence::new();
        let hosts = [String::from("a.example:443")];
        let got = phase(&sessions, &evidence, &log, "prepare", &hosts, |broker| {
            assert_eq!(broker.expect("a broker").socket, "/s");
            events.borrow_mut().extend(["create", "destroy"]);
            result
        })
        .expect("a phase");
        assert_eq!(*events.borrow(), ["open", "create", "destroy", "finish"]);
        assert_eq!(got.value, result);
        assert_eq!(got.problem, None);
        let kept = evidence.get(&got.log.expect("a log")).expect("stored");
        assert_eq!(kept, LOG);
        assert_eq!(lines.events(), ["egress.opened", "egress.closed"]);
        assert_eq!(text(&lines.objects()[1], "level"), "info");
    }
}

/// Every byte is kept, also the last line's end, and none is added.
#[test]
fn a_log_is_stored_as_written() {
    for written in [LOG, b"start\n", b"\n", b"start\r\n\n", b"", b" start \n "] {
        let events = RefCell::default();
        let sessions = Noted {
            events: &events,
            end: Ok(Finished {
                log: written.to_vec(),
                end: SessionEnd::Whole,
            }),
        };
        let evidence = MemoryEvidence::new();
        let hosts = [String::from("a.example:443")];
        let got = phase(
            &sessions,
            &evidence,
            &Lines::log().0,
            "agent",
            &hosts,
            |_| (),
        )
        .expect("a phase");
        let kept = evidence.get(&got.log.expect("a log")).expect("stored");
        assert_eq!(kept, written);
    }
}

/// A session that did not end whole still leaves its log, and says so.
#[test]
fn a_failed_session_keeps_its_log() {
    let exited = SessionEnd::Exited {
        status: String::from("exit status: 3"),
        stderr: String::new(),
    };
    for (end, kept, want) in [
        (finished(SessionEnd::Truncated), true, "cut"),
        (finished(exited), true, "exit status: 3"),
        (Err(EgressError::UnknownSession), false, "unknown"),
    ] {
        let events = RefCell::default();
        let sessions = Noted {
            events: &events,
            end,
        };
        let (log, lines) = Lines::log();
        let evidence = MemoryEvidence::new();
        let hosts = [String::from("a.example:443")];
        let got = phase(&sessions, &evidence, &log, "agent", &hosts, |_| 7).expect("a phase");
        assert_eq!(got.value, 7);
        let problem = got.problem.expect("a problem");
        assert!(problem.contains(want), "{problem}");
        assert_eq!(got.log.is_some(), kept);
        let closed = &lines.objects()[1];
        assert_eq!(text(closed, "level"), "error");
        assert_eq!(text(closed, "error"), problem);
    }
}

/// A store that takes nothing.
struct Full;

impl Evidence for Full {
    fn put(&self, _: &[u8]) -> Result<EvidenceRef, EvidenceError> {
        Err(EvidenceError::Unavailable {
            detail: String::from("full"),
        })
    }
    fn get(&self, _: &EvidenceRef) -> Result<Vec<u8>, EvidenceError> {
        Err(EvidenceError::NotFound)
    }
}

#[test]
fn a_log_that_is_not_stored_is_a_problem() {
    let events = RefCell::default();
    let sessions = Noted {
        events: &events,
        end: finished(SessionEnd::Truncated),
    };
    let hosts = [String::from("a.example:443")];
    let got = phase(&sessions, &Full, &Lines::log().0, "agent", &hosts, |_| ()).expect("a phase");
    let problem = got.problem.expect("a problem");
    assert!(
        problem.contains("cut") && problem.contains("full"),
        "{problem}"
    );
    assert_eq!(got.log, None);
}

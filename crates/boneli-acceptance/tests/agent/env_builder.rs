//! The env builder's rig without the model (ADR-072, part 9): what the
//! live acceptance `env_builder::fixture` of the Claude Code target runs,
//! with a scripted agent in place of `ClaudeCodeBuilder`, so the pods,
//! the tally sockets inside them, the plant templates, the judge and the
//! adoption run in `oci-acceptance` before a paid run.
//!
//! The scripted agent proposes the fixture's hand configuration as its
//! own, with `node:test` for its one suite: a configuration known to
//! report every failure, so the agent build must end `Ready` on its first
//! attempt. The test ports' own contract suites run here too:
//! `SocketTally`'s in every `cargo test`, `EgressProcess`'s with the egress
//! binary.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use boneli_app::contract;
use boneli_app::{EgressSession, Replica, TallySession};
use boneli_domain::SuitePlan;

use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, EgressProcess};
use crate::support::env_builder::{
    Rig, ScriptedAgent, accept, build_lines, check_lines, counted_cost_line, hand_config,
    print_block, tree_bytes, tree_problems,
};
use crate::support::tally::SocketTally;
use crate::support::{Scratch, agent_sandbox, named_binary, node_image};

/// The `Tally` contract suite (ADR-072, D12) on real Unix sockets: a test
/// with no host, run by every `cargo test`.
#[test]
fn socket_tally_passes_contract() {
    let scratch = Scratch::new("tally-contract");
    let next = std::cell::Cell::new(0u32);
    let make = || {
        next.set(next.get() + 1);
        SocketTally::new(scratch.path(&format!("t{}", next.get())), "tally-contract")
    };
    // Each connection waits until the session has accepted it, so the
    // session sees the connections in the order the clause makes them.
    let connect = |tally: &SocketTally, session: &TallySession| {
        let before = tally.accepted(session).expect("an open session");
        let stream = UnixStream::connect(&session.broker.socket).expect("connect");
        let started = std::time::Instant::now();
        while tally.accepted(session) == Some(before) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the session did not accept within 10 s"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        stream
    };
    let send = |tally: &SocketTally, session: &TallySession, bytes: &[u8]| {
        let mut stream = connect(tally, session);
        // A connection refused over the cap is closed at once: what it
        // writes then fails, and the clause expects it lost.
        let _ = stream.write_all(bytes);
    };
    let hold = |tally: &SocketTally, session: &TallySession| connect(tally, session);
    contract::tally::run(make, send, hold).unwrap_or_else(|v| panic!("{v:?}"));
}

/// The `Egress` contract suite (ADR-072, D8) on the real proxy: a CONNECT
/// through the session's socket, its answer read to the end of the head.
/// The allowed names are reserved (`.example`) and do not resolve; the
/// proxy logs `allowed` before it resolves, which is what a connection is
/// to this adapter.
#[test]
#[ignore = "host: runs the boneli-egress binary BONELI_EGRESS_BINARY names"]
fn egress_process_passes_contract() {
    let binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let scratch = Scratch::new("egress-contract");
    let next = std::cell::Cell::new(0u32);
    let make = || {
        next.set(next.get() + 1);
        EgressProcess::new(&binary, &scratch, &scratch, &format!("ec{}", next.get()))
    };
    let connect = |_: &EgressProcess, session: &EgressSession, host: &str| {
        let mut stream = UnixStream::connect(&session.broker.socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("a read timeout");
        write!(stream, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("write");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
        assert!(
            head.starts_with(b"HTTP/1.1 4") || head.starts_with(b"HTTP/1.1 5"),
            "the proxy answered {:?}",
            String::from_utf8_lossy(&head)
        );
    };
    contract::egress::run(make, connect).unwrap_or_else(|v| panic!("{v:?}"));
}

/// The rig with the scripted agent: the operator's build and the agent's
/// on the fixture repository, each `Ready`, and both configurations'
/// check runs green over the same test files.
#[test]
#[ignore = "network: pulls node:22 and postgres:17 and runs npm ci through boneli-egress; host: user namespaces, cgroup v2 delegation; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn scripted_fixture() {
    let egress_binary = named_binary(EGRESS_VAR, EGRESS_BUILD);
    let image = node_image();
    let scratch = Scratch::new("env-builder-scripted");
    let sandbox = agent_sandbox(&scratch, &image);
    let rig = Rig::new("envs", Arc::clone(&image), sandbox, scratch, &egress_binary);
    let problems = tree_problems(&rig.tree());
    assert!(problems.is_empty(), "{problems:?}");
    let agent = ScriptedAgent::new(
        hand_config().into_bytes(),
        vec![SuitePlan {
            suite: "node".to_owned(),
            runner: "node:test".to_owned(),
        }],
    );
    let operator = rig.onboard("operator", &agent, Some(rig.hand()));
    let built = rig.onboard("agent", &agent, None);
    let hand_check = rig.check_run(&rig.hand());
    let agent_check = built
        .onboarded
        .as_ref()
        .ok()
        .and_then(|o| o.config.as_ref())
        .map(|config| rig.check_run(config));
    let hand_minimums: u64 = rig
        .pods
        .suites(&rig.hand())
        .expect("the hand configuration's suites")
        .iter()
        .map(|s| s.min_passed)
        .sum();
    let mut lines = vec![
        ("fixture.commit".to_owned(), rig.commit.as_str().to_owned()),
        (
            "fixture.hand_minimums".to_owned(),
            hand_minimums.to_string(),
        ),
        ("agent.proposals".to_owned(), agent.calls().to_string()),
    ];
    lines.extend(build_lines(&operator));
    lines.extend(build_lines(&built));
    lines.extend(check_lines("operator", &hand_check));
    if let Some(check) = &agent_check {
        lines.extend(check_lines("agent", check));
        lines.push(counted_cost_line(&built, check));
    }
    lines.push((
        "build_logs.bytes".to_owned(),
        tree_bytes(&rig.private.path("builds")).to_string(),
    ));
    print_block("scripted", &lines);
    let mut failures = accept(
        &operator,
        &built,
        &hand_check,
        agent_check.as_ref(),
        hand_minimums,
    );
    // Each image was pulled before the agent build (the node image at
    // setup, postgres by the operator build), and the store pins both
    // (ADR-072, D15): the agent build makes no registry request.
    if !built.registry.is_empty() {
        failures.push(format!(
            "agent: {} registry connection(s) on a warm store: {:?}",
            built.registry.len(),
            built.registry
        ));
    }
    // The agent proposed the hand configuration, so every counted run
    // passes what the plain check run passes: a counted block's cases and
    // suites add no repository pass (review run 1 of #276, finding 1: an
    // empty innermost suite passed as a case, 5 to 6 per run).
    let plain: u64 = hand_check.files.values().sum();
    if let Ok(o) = &built.onboarded {
        for (suite, low, high) in &o.passed {
            if (*low, *high) != (plain, plain) {
                failures.push(format!(
                    "agent: suite {suite} passed {low} to {high} in its counted runs, the \
                     plain check run {plain}"
                ));
            }
        }
    }
    if agent.calls() != 1 {
        failures.push(format!(
            "the scripted agent proposed {} times, the sound configuration needs one",
            agent.calls()
        ));
    }
    assert!(failures.is_empty(), "the scripted build: {failures:#?}");
}

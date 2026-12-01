//! The fail-closed outcomes (ADR-042, D8), each through its real cause or
//! its seam, each sticky with `destroy` still Ok, and the record of refused
//! calls (D10).

use super::*;
use crate::faults::Fault;

/// A service that runs on.
fn service() -> Command {
    command("/usr/bin/sleep", &["1000"])
}

/// The pod of `id` has failed for `why`: every operation says so, except
/// the two that still answer.
fn assert_failed(host: &Host, id: &SandboxId, why: &str) {
    let adapter = &host.adapter;
    let said = [
        ("exec", detail(adapter.exec(id, &sh(":"), &limits()))),
        ("start", detail(adapter.start(id, &service()))),
        ("copy_out", detail(adapter.copy_out(id, &path("x")))),
        ("export", detail(adapter.export(id))),
        ("seal", detail(adapter.seal(id, &[path("x")]))),
    ];
    for (operation, said) in said {
        // An agent sandbox refuses a seal for its phase first.
        if operation != "seal" {
            assert!(
                said.contains("failed before") && said.contains(why),
                "{operation}: {said}"
            );
        }
    }
    adapter
        .service_refusals(id)
        .expect("the records answer on a failed pod");
    let cgroup = host.cgroup(id);
    assert_eq!(adapter.destroy(id), Ok(()));
    assert!(!cgroup.exists(), "the cgroup is gone");
    assert_eq!(
        adapter.service_refusals(id),
        Err(SandboxError::UnknownSandbox)
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn keeper_failure_fails_the_exec() {
    let _runs = shared();
    let host = Host::new("keeper");
    let id = host.pod(&spec());
    host.adapter.pod(&id).expect("a live pod").fail_keeper(5);
    let why = detail(host.adapter.exec(&id, &sh(":"), &limits()));
    assert!(why.contains("statistics keeper"), "{why}");
    assert_failed(&host, &id, "statistics keeper");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn supervisor_failure_fails_the_exec() {
    let _runs = shared();
    let host = Host::new("supervisor");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::LoseExecSupervisor);
    let why = detail(host.adapter.exec(&id, &sh(":"), &limits()));
    assert!(why.contains("supervisor of the command"), "{why}");
    host.adapter.faults.clear();
    assert_failed(&host, &id, "supervisor of the command");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn supervisor_failure_of_a_service_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("service-supervisor");
    let id = host.pod(&two());
    host.adapter.start(&id, &service()).expect("start");
    let mut other = service();
    other.container = name("db");
    host.adapter.start(&id, &other).expect("start");
    let complete = |host: &Host| -> Vec<bool> {
        host.adapter
            .service_refusals(&id)
            .expect("records")
            .iter()
            .map(|s| s.refusals.complete)
            .collect()
    };
    assert_eq!(complete(&host), [true, true]);
    host.adapter
        .pod(&id)
        .expect("a live pod")
        .lose_service_supervisors();
    assert_eq!(complete(&host), [false, false]);
    // A read of the workspace finds it as well as an exec.
    let why = detail(host.adapter.export(&id));
    assert!(
        why.contains("supervisor of the service \"/usr/bin/sleep\" of container \"app\"")
            && why.contains("of container \"db\""),
        "every check that hit is named: {why}"
    );
    assert_eq!(complete(&host), [false, false]);
    assert_failed(&host, &id, "supervisor of the service");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn oom_kill_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("oom");
    let mut spec = two();
    spec.limits.memory_bytes = 96 << 20;
    let id = host.pod(&spec);
    let mut other = service();
    other.container = name("db");
    host.adapter.start(&id, &other).expect("start");
    // Another check hits for certain: which of the processes the group kill
    // takes have ended by the time they are looked at is not.
    host.adapter.pod(&id).expect("a live pod").fail_keeper(5);
    let grow = perl("my $m = 'x' x (1<<20); my @x; push @x, $m . $_ for 1..256;");
    let why = detail(host.adapter.exec(&id, &grow, &limits()));
    assert!(why.starts_with("an OOM kill"), "{why}");
    assert!(why.contains("statistics keeper"), "{why}");
    assert_failed(&host, &id, "an OOM kill");
}

/// A kill that the exec itself survives to report: the OOM killer takes a
/// child, with the group kill switched off as a workload with a cgroup2
/// mount of its own could (ADR-042, D8), and the command ends with 0.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn oom_kill_of_one_process_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("oom-one");
    let mut spec = spec();
    spec.limits.memory_bytes = 96 << 20;
    let id = host.pod(&spec);
    fs::write(host.cgroup(&id).join("memory.oom.group"), "0").expect("switch it off");
    let script = "perl -e 'my $m = \"x\" x (1<<20); my @x; push @x, $m . $_ for 1..256;' 2>/dev/null; \
                  exit 0";
    let why = detail(host.adapter.exec(&id, &sh(script), &limits()));
    assert!(why.starts_with("an OOM kill"), "{why}");
    assert!(why.contains("(0 group kills)"), "{why}");
    assert!(!why.contains("the anchor"), "{why}");
    assert_failed(&host, &id, "an OOM kill");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn service_death_fails_closed() {
    let _runs = shared();
    let host = Host::new("service-death");
    // Whatever it died with: it was to run until `destroy`.
    for end in ["exit 0", "exit 1"] {
        let id = host.pod(&spec());
        let script = format!("unshare -U /bin/true 2>/dev/null; {end}");
        host.adapter
            .start(&id, &sh(&script))
            .expect("a start that got to its program");
        until("the service's death shows", || {
            match host.adapter.copy_out(&id, &path("none")) {
                Err(SandboxError::Failed { detail }) => {
                    assert!(
                        detail.contains("the service \"/bin/sh\" of container \"app\" ended"),
                        "{detail}"
                    );
                    true
                }
                other => {
                    assert_eq!(other, Err(SandboxError::NotFound));
                    false
                }
            }
        });
        // Its record says what it was refused.
        let records = host.adapter.service_refusals(&id).expect("records");
        assert_eq!(records.len(), 1);
        assert!(records[0].refusals.complete);
        assert_eq!(records[0].refusals.entries.len(), 1);
        assert_eq!(records[0].refusals.entries[0].syscall, "unshare");
        assert_failed(&host, &id, "the service");
    }
}

/// A service that is refused a call and ends before its own start returned:
/// the start got to its program, so it has a record, and the next operation
/// finds the service dead.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn records_of_a_service_that_died_at_once() {
    let _runs = shared();
    let host = Host::new("died-at-once");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::ServiceEndsAtOnce);
    let refused = command("/usr/bin/unshare", &["-U", "/bin/true"]);
    assert_eq!(host.adapter.start(&id, &refused), Ok(()));
    let records = host.adapter.service_refusals(&id).expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].refusals.entries.len(), 1);
    let why = detail(host.adapter.copy_out(&id, &path("x")));
    assert!(why.contains("the service"), "{why}");
    // A later start on the failed pod adds none.
    detail(host.adapter.start(&id, &refused));
    assert_eq!(
        host.adapter.service_refusals(&id).expect("records").len(),
        1
    );
    host.adapter.faults.clear();
    assert_failed(&host, &id, "the service");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn killed_anchor_fails_closed() {
    let _runs = shared();
    let host = Host::new("anchor");
    for k in [0, 1] {
        let id = host.pod(&two());
        let pid = host.anchors(&id)[k].to_string();
        let killed = std::process::Command::new("kill")
            .args(["-9", &pid])
            .status()
            .expect("run kill");
        assert!(killed.success());
        // A read, which needs no process of the pod.
        let container = ["app", "db"][k];
        until("the anchor's death shows", || {
            match host.adapter.copy_out(&id, &path("none")) {
                Err(SandboxError::Failed { detail }) => {
                    assert!(
                        detail.contains(&format!("the anchor of container {container:?} ended")),
                        "{detail}"
                    );
                    true
                }
                other => {
                    assert_eq!(other, Err(SandboxError::NotFound));
                    false
                }
            }
        });
        assert_failed(&host, &id, "the anchor");
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn wall_limit_times_out_and_ends_children() {
    let _runs = shared();
    let host = Host::new("wall");
    let id = host.pod(&spec());
    let cut = Limits {
        wall_ms: 1_000,
        ..limits()
    };
    // A child of its own session, which ignores what it can ignore. It ends
    // by itself after 30 s, so a limit that does not work fails the test.
    let script = "trap '' TERM HUP INT; setsid sleep 30 & sleep 30 & echo running; wait";
    let out = host.adapter.exec(&id, &sh(script), &cut).expect("exec");
    assert_eq!(out.status, ExitStatus::TimedOut);
    assert_eq!(out.stdout, b"running\n", "what it wrote is kept");
    assert_eq!(host.tasks(&id), 1, "only the anchor is left");
    host.sh(&id, ":");
    // A wall limit of 0 is a command that gets no time.
    let none = Limits {
        wall_ms: 0,
        ..limits()
    };
    let out = host
        .adapter
        .exec(&id, &command("/usr/bin/sleep", &["1000"]), &none)
        .expect("exec");
    assert_eq!(out.status, ExitStatus::TimedOut);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn output_cap_kills_the_exec() {
    let _runs = shared();
    let host = Host::new("output");
    let id = host.pod(&spec());
    let cap = Limits {
        output_bytes: 100_000,
        ..limits()
    };
    for (stream, to) in [("standard output", ""), ("error output", " >&2")] {
        let endless = sh(&format!("while :; do echo 0123456789; done{to}"));
        let why = detail(host.adapter.exec(&id, &endless, &cap));
        assert!(
            why.contains(stream) && why.contains("output_bytes 100000"),
            "{why}"
        );
        assert_eq!(host.tasks(&id), 1, "the command is gone");
        // One byte more than the limit fails, exactly the limit is whole.
        let more = format!("head -c 100001 /dev/zero{to}");
        detail(host.adapter.exec(&id, &sh(&more), &cap));
        let script = format!("head -c 100000 /dev/zero{to}");
        let out = host.adapter.exec(&id, &sh(&script), &cap).expect("exec");
        assert_eq!(out.stdout.len() + out.stderr.len(), 100_000);
    }
    // It is the command that failed, not the sandbox.
    host.sh(&id, ":");
}

/// A command that does not end within the kill bound stays in the pod, which
/// has failed: waiting for it would block the runner.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn kill_timeout_fails_the_pod() {
    let _runs = shared();
    let host = Host::new("kill");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::KillTimesOut);
    let none = Limits {
        wall_ms: 0,
        ..limits()
    };
    let hung = command("/usr/bin/sleep", &["1000"]);
    let why = detail(host.adapter.exec(&id, &hung, &none));
    assert!(why.contains("/usr/bin/sleep"), "{why}");
    host.adapter.faults.clear();
    assert_failed(&host, &id, "/usr/bin/sleep");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_failed_exec_is_not_a_failed_pod() {
    let _runs = shared();
    let host = Host::new("exec-fails");
    let id = host.pod(&spec());
    let nul = "a\0b";
    for (what, bad) in [
        ("a missing program", command("/usr/bin/none", &[])),
        ("a relative program", command("sh", &["-c", ":"])),
        ("a program with NUL", command("/bin/s\0h", &[])),
        ("an argument with NUL", sh(nul)),
        ("a directory", command("/usr/bin", &[])),
        ("another container", sh_in("db", ":")),
        ("a variable with NUL", {
            let mut c = sh(":");
            c.environment = vec![(String::from("A"), nul.to_string())];
            c
        }),
        ("a variable with =", {
            let mut c = sh(":");
            c.environment = vec![(String::from("A=B"), String::new())];
            c
        }),
    ] {
        let exec = detail(host.adapter.exec(&id, &bad, &limits()));
        let start = detail(host.adapter.start(&id, &bad));
        for said in [exec, start] {
            assert!(!said.trim().is_empty(), "{what}");
            assert!(
                said.contains("exec of") || said.contains("start of"),
                "{said}"
            );
        }
    }
    assert_eq!(host.adapter.service_refusals(&id), Ok(vec![]));
    host.sh(&id, ":");
    // The environment is the command's alone.
    let mut own = command("/usr/bin/env", &[]);
    own.environment = vec![(String::from("ONLY"), String::from("this"))];
    assert_eq!(host.run(&id, &own).stdout, b"ONLY=this\n");
    // And its stdin is empty.
    assert_eq!(host.sh(&id, "wc -c").trim(), "0");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn refusals_aggregate_by_kind() {
    let _runs = shared();
    let host = Host::new("refusals");
    let id = host.pod(&spec());
    let out = host.run(
        &id,
        &sh("unshare -U /bin/true; unshare -U /bin/true; exit 0"),
    );
    assert!(out.refusals.complete);
    assert_eq!(out.refusals.entries.len(), 1, "{:?}", out.refusals);
    assert_eq!(out.refusals.entries[0].count, 2);
    assert_eq!(
        host.run(&id, &sh(":")).refusals,
        boneli_app::Refusals::none()
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn hostile_comm_is_escaped() {
    let _runs = shared();
    let host = Host::new("comm");
    let id = host.pod(&spec());
    // A newline, an escape sequence, and a right-to-left override.
    let script = "n=$(printf 'a\\nb\\033[31m\\342\\200\\256'); cp /usr/bin/unshare \"/tmp/$n\" && \
                  \"/tmp/$n\" -U /bin/true; exit 0";
    let out = host.run(&id, &sh(script));
    assert_eq!(out.refusals.entries.len(), 1, "{:?}", out.refusals);
    let comm = out.refusals.entries[0].comm.clone().expect("a comm");
    assert_eq!(comm, "a\\x0ab\\x1b[31m\\xe2\\x80\\xae");
}

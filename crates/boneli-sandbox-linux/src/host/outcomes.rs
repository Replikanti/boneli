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

/// The host's binary behind this process, which the pod's programs are
/// clones of until their `execve`: its mode, its times of change and the
/// names of its extended attributes (`listxattr` through perl, whose call
/// number is the architecture's). Not its ctime: the other tests link the
/// same file into their images.
fn host_binary() -> (u32, i64, i64, String) {
    use std::os::unix::fs::MetadataExt;
    let exe = std::env::current_exe().expect("current_exe");
    let m = fs::metadata(&exe).expect("stat");
    let script = "my $nr = { x86_64 => 194, aarch64 => 11 }->{(POSIX::uname())[4]} // die; \
        my $b = \"\\0\" x 65536; my $n = syscall($nr, $ARGV[0], $b, 65536); \
        die \"listxattr: $!\" if $n < 0; print substr($b, 0, $n);";
    let out = std::process::Command::new("/usr/bin/perl")
        .args(["-MPOSIX", "-e", script])
        .arg(&exe)
        .output()
        .expect("run perl");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let names = String::from_utf8_lossy(&out.stdout).replace('\0', " ");
    (m.mode(), m.mtime(), m.mtime_nsec(), names)
}

/// A program, a symlink or a `#!` line that names `/proc/self/exe` would run
/// the runner's own binary, through the host's mount (review run 1 of part
/// 6, the class of CVE-2019-5736). Every program runs in a Landlock domain
/// that allows execution beneath its root only (ADR-047): an exec of any of
/// them is `Failed` and a start starts nothing, in each container, as root
/// and as a user, and the host binary is as it was.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn the_runners_binary_never_runs() {
    let _runs = shared();
    let host = Host::new("own-binary");
    let before = host_binary();
    for user in [0, 1000] {
        let id = host.pod(&SandboxSpec { user, ..two() });
        for (container, dir) in [("app", "/workspace"), ("db", "/tmp")] {
            host.sh_in(
                &id,
                container,
                &format!(
                    "ln -s /proc/self/exe {dir}/run && printf '#!/proc/self/exe\\n' > {dir}/s.sh && \
                     chmod 755 {dir}/s.sh && ln -s /proc/1/exe {dir}/one"
                ),
            );
            for program in [
                String::from("/proc/self/exe"),
                format!("{dir}/run"),
                format!("{dir}/s.sh"),
                format!("{dir}/one"),
            ] {
                // The reviewer's repro preloads a library into what runs.
                let mut command = command(&program, &[]);
                command.container = name(container);
                command
                    .environment
                    .push((String::from("LD_PRELOAD"), format!("{dir}/e.so")));
                let why = detail(host.adapter.exec(&id, &command, &limits()));
                assert!(why.contains("Permission denied"), "{program}: {why}");
                let why = detail(host.adapter.start(&id, &command));
                assert!(why.contains("Permission denied"), "{program}: {why}");
            }
        }
        // Neither failed the sandbox, and no service was started.
        assert_eq!(host.adapter.service_refusals(&id), Ok(vec![]));
        host.sh(&id, ":");
        host.adapter.destroy(&id).expect("destroy");
    }
    assert_eq!(host_binary(), before, "the host binary is unchanged");
}

/// A debugger inside one program works as without the domain: a child of it
/// is traced, its memory read (ADR-047; ADR-042 D3).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_debugger_works_inside_one_exec() {
    let _runs = shared();
    let host = Host::new("debugger");
    let id = host.pod(&spec());
    // PTRACE_ATTACH, then PTRACE_PEEKDATA through /proc/<pid>/mem, then
    // PTRACE_DETACH; the call numbers are the architecture's.
    let script = "my $nr = { x86_64 => 101, aarch64 => 117 }->{(POSIX::uname())[4]} // die; \
        my $pid = fork() // die; if (!$pid) { sleep 30; exit 0; } \
        syscall($nr, 16, $pid, 0, 0) == 0 or die \"attach: $!\"; waitpid($pid, 0); \
        open(my $m, '<', \"/proc/$pid/mem\") or die \"mem: $!\"; \
        syscall($nr, 17, $pid, 0, 0) == 0 or die \"detach: $!\"; kill 9, $pid; print 'traced';";
    let out = host.run(&id, &command("/usr/bin/perl", &["-MPOSIX", "-e", script]));
    assert_eq!(
        (out.status, out.stdout.as_slice()),
        (ExitStatus::Code(0), &b"traced"[..]),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The probe of ADR-060: the exec's program forks an "ancestor" (not PID 1
/// of the exec, as claude under the shim is not), which holds a buffer of
/// 16 `A`, both ends of a pipe, and both ends of a second pipe it has
/// written `OUT-BY-ANCESTOR` into and that nobody reads (its output, as a
/// plain exec's standard output is to the runner; claude's is a socket of
/// the shim's relay, ADR-062), and reads its standard input
/// to the end; it forks a "descendant", which tries every access on it;
/// then the ancestor prints its buffer, what came through its first pipe
/// and what one more read of its standard input returns. Errors print as
/// `err:<errno>`.
const YAMA_PROBE: &str = r#"
$| = 1;
my $arch = (POSIX::uname())[4];
my %nr = (
  x86_64  => { ptrace => 101, vm_readv => 310, vm_writev => 311, kcmp => 312, pidfd_open => 434, pidfd_getfd => 438 },
  aarch64 => { ptrace => 117, vm_readv => 270, vm_writev => 271, kcmp => 272, pidfd_open => 434, pidfd_getfd => 438 },
);
my $n = $nr{$arch} or die "arch $arch";
my $top = fork() // die "fork: $!";
if ($top) { waitpid($top, 0); exit($? >> 8); }
my $buf = "A" x 16;
my $addr = unpack("J", pack("p", $buf));
pipe(my $r, my $w) or die "pipe: $!";
my $wfd = fileno($w);
pipe(my $or, my $ow) or die "pipe: $!";
syswrite($ow, "OUT-BY-ANCESTOR") == 15 or die "write: $!";
my $owfd = fileno($ow);
my $t = $$;
my $first = sysread(STDIN, my $s_first, 64);
my $first_said = defined $first ? $first : "err:" . ($!+0);
my $pid = fork() // die "fork: $!";
if ($pid == 0) {
  close($r); close($w); close($or); close($ow);
  my @res;
  my $e = sub { "err:" . ($! + 0) };
  my $env;
  if (open(my $f, '<', "/proc/$t/environ")) { local $/; $env = <$f> // ""; }
  push @res, "environ=" . (defined $env ? ($env =~ /PROBE_SECRET=s3cret/ ? "read" : "no-secret") : $e->());
  my $m;
  push @res, "maps=" . ((open($m, '<', "/proc/$t/maps") && defined(scalar <$m>)) ? "read" : $e->());
  push @res, "cwd=" . (defined(readlink("/proc/$t/cwd")) ? "read" : $e->());
  if (open(my $f, '>', "/proc/$t/fd/$wfd")) { my $c = syswrite($f, "INJECTED"); push @res, "fd-reopen=" . ($c ? "written" : $e->()); close $f; } else { push @res, "fd-reopen=" . $e->(); }
  if (open(my $f, '<', "/proc/$t/fd/$owfd")) { my $c = sysread($f, my $out, 64); push @res, "out-reopen-read=" . ($c ? $out : (defined $c ? "empty" : $e->())); close $f; } else { push @res, "out-reopen-read=" . $e->(); }
  if (sysopen(my $si, "/proc/$t/fd/0", POSIX::O_WRONLY())) { my $c = syswrite($si, "STDIN-INJECTED"); push @res, "stdin-reopen=" . ($c ? "written" : $e->()); close $si; } else { push @res, "stdin-reopen=" . $e->(); }
  my $k = syscall($n->{kcmp}, $$, $t, 1, 0, 0);
  push @res, "kcmp=" . ($k >= 0 ? "ok" : $e->());
  my $lbuf = "\0" x 4; my $laddr = unpack("J", pack("p", $lbuf));
  my $rv = syscall($n->{vm_readv}, $t, pack("JJ", $laddr, 4), 1, pack("JJ", $addr, 4), 1, 0);
  push @res, "vm_readv=" . ($rv == 4 ? "read:$lbuf" : $e->());
  my $wbuf = "BBBB"; my $waddr = unpack("J", pack("p", $wbuf));
  my $wv = syscall($n->{vm_writev}, $t, pack("JJ", $waddr, 4), 1, pack("JJ", $addr, 4), 1, 0);
  push @res, "vm_writev=" . ($wv == 4 ? "written" : $e->());
  if (open(my $mem, '+<', "/proc/$t/mem")) {
    sysseek($mem, $addr + 4, 0); my $c = syswrite($mem, "C");
    push @res, "mem-write=" . ((defined $c && $c == 1) ? "written" : $e->());
  } else { push @res, "mem-write=" . $e->(); }
  push @res, "mem-read-open=" . (open(my $mr, '<', "/proc/$t/mem") ? "ok" : $e->());
  my $pidfd = syscall($n->{pidfd_open}, $t, 0);
  if ($pidfd < 0) { push @res, "pidfd_open=" . $e->(); }
  else { push @res, "pidfd_open=ok"; my $g = syscall($n->{pidfd_getfd}, $pidfd, $wfd, 0); push @res, "pidfd_getfd=" . ($g >= 0 ? "taken" : $e->()); }
  push @res, "kill0=" . (kill(0, $t) ? "ok" : $e->());
  my $at = syscall($n->{ptrace}, 16, $t, 0, 0);
  if ($at == 0) { waitpid($t, 0); syscall($n->{ptrace}, 17, $t, 0, 0); push @res, "ptrace_attach=attached"; }
  else { push @res, "ptrace_attach=" . $e->(); }
  my $g = fork() // die "fork: $!"; if (!$g) { sleep 30; POSIX::_exit(0); }
  my $d = syscall($n->{ptrace}, 16, $g, 0, 0);
  push @res, "ptrace_own_child=" . ($d == 0 ? "attached" : $e->());
  kill 9, $g; waitpid($g, 0);
  print "descendant: ", join(" ", @res), "\n";
  POSIX::_exit(0);
}
while (waitpid($pid, 0) == -1 && $! + 0 == 4) {}
close($w);
my $got = do { local $/; <$r> } // "";
my $after = sysread(STDIN, my $s_after, 64);
my @st = stat(STDIN);
printf "ancestor: buf=%s pipe=%s stdin-kind=%o stdin-first=%s stdin-after=%s\n", $buf, ($got eq "" ? "empty" : $got), $st[2] & 0170000, $first_said, (defined $after ? ($after ? $s_after : "eof") : "err:" . ($!+0));
"#;

/// A descendant's access to its ancestor in a pod, by the host's Yama
/// scope (ADR-060): at 0 or without Yama it attaches, reads and writes the
/// ancestor's memory and takes its descriptors, since no seccomp row and no
/// Landlock domain of the pod stands in the way; from 1 each of those
/// fails. The every-scope assertions pin the ADR's known limits (D7) and
/// change with the PR that closes one of them: the environment, a pipe of
/// the ancestor written through a `/proc/<pid>/fd/<n>` reopen, and the
/// ancestor's output pipe read through the same reopen, which takes bytes
/// the ancestor wrote before its reader sees them: the forgery of the
/// agent's result, ADR-060 D7 item 2. ADR-062 closes that for the agent's
/// exec, whose output the shim relays through sockets (pinned by the
/// shim's `relayed::` pod tests at scopes 0 and 1); this row stays and
/// pins the pipes of a plain exec, which ADR-062 D5 (a) leaves open. And
/// its fixed one: the ancestor's standard input is the null device, so a
/// write through the same reopen vanishes (D5).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn ancestor_memory_by_yama_scope() {
    let _runs = shared();
    let host = Host::new("yama");
    let id = host.pod(&spec());
    let scope = match fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(text) => text.trim_end().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::from("none"),
        Err(e) => panic!("read Yama's scope: {e}"),
    };
    let mut probe = command("/usr/bin/perl", &["-MPOSIX", "-e", YAMA_PROBE]);
    probe
        .environment
        .push((String::from("PROBE_SECRET"), String::from("s3cret")));
    let out = host.run(&id, &probe);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    report(&format!(
        "ancestor_memory_by_yama_scope: scope {scope}: {}",
        said.trim_end().replace('\n', " | ")
    ));
    assert_eq!(
        out.status,
        ExitStatus::Code(0),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.refusals, boneli_app::Refusals::none(), "{said}");
    let words: BTreeMap<&str, &str> = said
        .split_ascii_whitespace()
        .filter_map(|w| w.split_once('='))
        .collect();
    let expect = |key: &str, want: &str| {
        assert_eq!(
            words.get(key).copied(),
            Some(want),
            "{key} at scope {scope}: {said}"
        );
    };
    // At every scope: the known limits, the null device's input, and the
    // reads that Yama leaves alone.
    for (key, want) in [
        ("environ", "read"),
        ("fd-reopen", "written"),
        ("out-reopen-read", "OUT-BY-ANCESTOR"),
        ("pipe", "INJECTED"),
        ("stdin-reopen", "written"),
        ("stdin-kind", "20000"),
        ("stdin-first", "0"),
        ("stdin-after", "eof"),
        ("kill0", "ok"),
        ("pidfd_open", "ok"),
    ] {
        expect(key, want);
    }
    let attach: [(&str, &str); 7] = match scope.as_str() {
        "0" | "none" => [
            ("ptrace_attach", "attached"),
            ("vm_readv", "read:AAAA"),
            ("vm_writev", "written"),
            ("mem-write", "written"),
            ("mem-read-open", "ok"),
            ("pidfd_getfd", "taken"),
            ("buf", "BBBBCAAAAAAAAAAA"),
        ],
        "1" | "2" | "3" => [
            ("ptrace_attach", "err:1"),
            ("vm_readv", "err:1"),
            ("vm_writev", "err:1"),
            ("mem-write", "err:13"),
            ("mem-read-open", "err:13"),
            ("pidfd_getfd", "err:1"),
            ("buf", "AAAAAAAAAAAAAAAA"),
        ],
        other => panic!("Yama's scope reads {other:?}"),
    };
    for (key, want) in attach {
        expect(key, want);
    }
    // A debugger's attach to its own child: refused from scope 2.
    let own = if matches!(scope.as_str(), "2" | "3") {
        "err:1"
    } else {
        "attached"
    };
    expect("ptrace_own_child", own);
}

/// Renames and hard links across directories work as without the domain,
/// which handles them so as not to refuse them (ADR-047); between two file
/// systems the kernel refuses them as always, and `mv` copies instead.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn renames_and_links_across_directories() {
    let _runs = shared();
    let host = Host::new("renames");
    let id = host.pod(&spec());
    host.sh(
        &id,
        "mkdir -p a b /tmp/a /tmp/b && echo x > a/f && mv a/f b/f && ln b/f a/g && \
         mkdir a/d && mv a/d b/d && echo y > /tmp/a/f && mv /tmp/a/f /tmp/b/f && \
         ln /tmp/b/f /tmp/a/g && ! ln /tmp/b/f a/h 2>/dev/null && mv /tmp/b/f a/h && \
         [ \"$(cat a/g a/h)\" = \"$(printf 'x\\ny')\" ] && [ -d b/d ]",
    );
}

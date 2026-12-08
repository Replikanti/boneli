//! The shim in pods of the real adapter (ADR-050): PID 1 and its reaping,
//! signals, exit statuses, the relay through loopback, and its domain
//! next to the same probes without the shim.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;

use boneli_app::{ExitStatus, Sandbox};

use crate::probe::findings;
use crate::support::*;

/// A broker on the host that answers `n` connections: it reads each to its
/// end and writes back `pong:` and what it read. Returns what it read.
fn echo(listener: UnixListener, n: usize) -> JoinHandle<Vec<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut got = Vec::new();
        for _ in 0..n {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            let mut reply = b"pong:".to_vec();
            reply.extend_from_slice(&buf);
            let _ = s.write_all(&reply);
            got.push(buf);
        }
        got
    })
}

/// Whether `listener` has a connection waiting, without waiting.
fn has_connection(listener: &UnixListener) -> bool {
    listener.set_nonblocking(true).expect("nonblocking");
    listener.accept().is_ok()
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn exit_statuses() {
    let _runs = shared();
    let host = Host::new("status");
    // No forward: the shim still reaps, hands on signals and applies its
    // domain (a verify sandbox has no broker).
    let id = host.pod(&spec(vec![]));
    let cases: &[(&str, ExitStatus)] = &[
        ("exit 0", ExitStatus::Code(0)),
        ("exit 1", ExitStatus::Code(1)),
        ("exit 125", ExitStatus::Code(125)),
        ("exit 255", ExitStatus::Code(255)),
        ("kill -TERM $$", ExitStatus::Code(143)),
        ("kill -KILL $$", ExitStatus::Code(137)),
        ("kill -SEGV $$", ExitStatus::Code(139)),
    ];
    for (script, want) in cases {
        let out = host.run(&id, &shimmed(&[], &sh(script)));
        assert_eq!(out.status, *want, "{script}: {}", shown(&out));
        assert!(out.stderr.is_empty(), "{script}: {}", shown(&out));
    }
    let out = host.run(&id, &shimmed(&[], &command("/no/such/program", &[])));
    assert_eq!(out.status, ExitStatus::Code(127), "{}", shown(&out));
    assert!(text(&out.stderr).starts_with("boneli-shim: /no/such/program: "));
    let out = host.run(
        &id,
        &sh("cp /bin/true /tmp/noexec && chmod a-x /tmp/noexec"),
    );
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    let out = host.run(&id, &shimmed(&[], &command("/tmp/noexec", &[])));
    assert_eq!(out.status, ExitStatus::Code(126), "{}", shown(&out));
    // Arguments reach the program verbatim, `--` and `--forward` included.
    let out = host.run(
        &id,
        &shimmed(
            &[],
            &command(
                "/bin/sh",
                &[
                    "-c",
                    "printf '%s|' \"$@\"",
                    "sh",
                    "--",
                    "--forward",
                    "x=1",
                    "",
                ],
            ),
        ),
    );
    assert_eq!(text(&out.stdout), "--|--forward|x=1||", "{}", shown(&out));
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn not_pid_1_is_refused() {
    let _runs = shared();
    let host = Host::new("not-pid-1");
    let id = host.pod(&spec(vec![]));
    // A shim started by a shim is not PID 1: it refuses before anything
    // else, and the outer one passes its code on.
    let inner = shimmed(&[], &sh("touch /tmp/started"));
    let out = host.run(&id, &shimmed(&[], &inner));
    assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
    assert!(
        text(&out.stderr).starts_with("boneli-shim: not PID 1"),
        "{}",
        shown(&out)
    );
    let out = host.run(&id, &sh("test ! -e /tmp/started"));
    assert_eq!(out.status, ExitStatus::Code(0), "the program started");
    // An argument error is the shim's own failure.
    let out = host.run(&id, &command("/run/boneli/shim", &["--", "true"]));
    assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
    assert!(
        text(&out.stderr).contains("not an absolute path"),
        "{}",
        shown(&out)
    );
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn brokers_through_loopback_and_nothing_else() {
    let _runs = shared();
    let host = Host::new("loopback");
    let sockets = SocketDir::new();
    let (egress, egress_path) = sockets.listen("egress");
    let (other, other_path) = sockets.listen("other");
    let (dead, dead_path) = sockets.listen("dead");
    drop(dead);
    let id = host.pod(&spec(vec![
        broker("egress", egress_path),
        broker("other", other_path),
        broker("dead", dead_path),
    ]));
    // A forwarded broker that is not in the pod: 125, nothing started.
    let out = host.run(&id, &shimmed(&["missing=3130"], &sh("touch /tmp/started")));
    assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
    assert!(
        text(&out.stderr).contains("/run/boneli/missing.sock"),
        "{}",
        shown(&out)
    );
    let out = host.run(&id, &sh("test ! -e /tmp/started"));
    assert_eq!(out.status, ExitStatus::Code(0), "the program started");

    // The egress broker: the probe's round trip, then a client that
    // closes on a greeting it never reads (a reset), then the round trip
    // over ::1 where the pod's loopback has it, until the exec is over.
    let over = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ended = std::sync::Arc::clone(&over);
    let served = std::thread::spawn(move || {
        let echo = |mut s: std::os::unix::net::UnixStream| {
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).expect("read");
            s.write_all(b"pong:").expect("reply");
            s.write_all(&buf).expect("reply");
            buf
        };
        let (s, _) = egress.accept().expect("accept");
        let mut requests = vec![echo(s)];
        let (mut s, _) = egress.accept().expect("accept the reset client");
        let _ = s.write_all(b"greeting");
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest);
        egress.set_nonblocking(true).expect("nonblocking");
        while !ended.load(std::sync::atomic::Ordering::Relaxed) {
            match egress.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).expect("blocking");
                    requests.push(echo(s));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
        requests
    });
    let mut unreachable = vec![
        String::from("192.0.2.1:80"),
        String::from("[2001:db8::1]:443"),
    ];
    for address in host_ipv4() {
        unreachable.push(format!("{address}:80"));
    }
    let out = host.run(
        &id,
        &shimmed(
            &["egress=3128", "dead=3129"],
            &probe(
                "loopback",
                &[
                    ("PORT", "3128"),
                    ("DEAD", "3129"),
                    ("UNREACHABLE", &unreachable.join(",")),
                ],
            ),
        ),
    );
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    let got = findings(&out);
    assert_eq!(
        got.get("reply").map(String::as_str),
        Some("pong:ping"),
        "{got:?}"
    );
    // 1999 is not forwarded.
    assert_eq!(
        got.get("unforwarded").map(String::as_str),
        Some("111"),
        "{got:?}"
    );
    // The dead broker refuses: its client sees the end at once.
    assert_eq!(got.get("dead").map(String::as_str), Some(""), "{got:?}");
    // Where the pod's loopback has ::1 the shim listens there too, so
    // `localhost:3128` reaches the broker by either address, and a service
    // on [::1]:3128 could not take its clients.
    let lo6 = got.get("lo6").map(String::as_str) == Some("yes");
    if lo6 {
        assert_eq!(
            got.get("v6").map(String::as_str),
            Some("pong:ping6"),
            "{got:?}"
        );
    } else {
        assert_ne!(got.get("v6").map(String::as_str), Some("ok"), "{got:?}");
    }
    assert_eq!(
        got.get("listening").map(String::as_str),
        Some(if lo6 {
            "3128,3128,3129,3129"
        } else {
            "3128,3129"
        }),
        "{got:?}"
    );
    for target in &unreachable {
        let errno = got.get(&format!("to {target}")).map(String::as_str);
        // ENETUNREACH, or EAFNOSUPPORT for IPv6 where the pod has none.
        assert!(
            errno == Some("101") || (target.starts_with('[') && errno == Some("97")),
            "{target}: {errno:?}"
        );
    }
    over.store(true, std::sync::atomic::Ordering::Relaxed);
    let want: Vec<Vec<u8>> = if lo6 {
        vec![b"ping".to_vec(), b"ping6".to_vec()]
    } else {
        vec![b"ping".to_vec()]
    };
    assert_eq!(served.join().expect("the broker"), want);
    // The other broker is in the container and saw nothing.
    assert!(
        !has_connection(&other),
        "the unforwarded broker was reached"
    );
    // Refused and reset connections leave stderr to the program.
    assert_eq!(text(&out.stderr), "probe: own stderr\n", "{}", shown(&out));
    host.adapter.destroy(&id).expect("destroy");
}

/// The host's IPv4 addresses outside 127/8, from `/proc/net/fib_trie`.
fn host_ipv4() -> Vec<std::net::Ipv4Addr> {
    let text = std::fs::read_to_string("/proc/net/fib_trie").expect("read fib_trie");
    let mut out: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut last = None;
    for line in text.lines() {
        if let Some(address) = line.trim_start().strip_prefix("|-- ") {
            last = address.parse::<std::net::Ipv4Addr>().ok();
        } else if line.contains("/32 host LOCAL")
            && let Some(address) = last
            && !address.is_loopback()
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_forward_is_the_pods() {
    let _runs = shared();
    let host = Host::new("pods-forward");
    let sockets = SocketDir::new();
    let (egress, egress_path) = sockets.listen("egress");
    let id = host.pod(&two(vec![broker("egress", egress_path)]));
    let served = echo(egress, 1);
    // The shim as a service of the first container.
    host.adapter
        .start(
            &id,
            &shimmed(&["egress=3128"], &command("/bin/sleep", &["3600"])),
        )
        .expect("start the shim as a service");
    // The second container has no broker bind and reaches it on loopback.
    let mut db = probe("relay", &[("PORT", "3128")]);
    db.container = container_name("db");
    let out = host.run(&id, &db);
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(
        findings(&out).get("reply").map(String::as_str),
        Some("pong:ping"),
        "{}",
        shown(&out)
    );
    assert_eq!(served.join().expect("the broker"), vec![b"ping".to_vec()]);
    // A second shim with the same forward: the port is taken, 125, and
    // its program never starts.
    let out = host.run(&id, &shimmed(&["egress=3128"], &sh("touch /tmp/started")));
    assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
    assert!(
        text(&out.stderr).contains("127.0.0.1:3128"),
        "{}",
        shown(&out)
    );
    let out = host.run(&id, &sh("test ! -e /tmp/started"));
    assert_eq!(out.status, ExitStatus::Code(0), "the program started");
    let refusals = host
        .adapter
        .service_refusals(&id)
        .expect("the service's record");
    assert!(
        refusals.iter().all(|s| s.refusals.entries.is_empty()),
        "{refusals:?}"
    );
    host.adapter.destroy(&id).expect("destroy");
}

/// A perl program that forks 8 children which each fork a grandchild and
/// exit; it waits for the 8 by pid only, then for every other process of
/// the namespace but PID 1 and itself to end, gives an init 10 s to reap
/// the zombies, and prints how many are left and its own pid.
const ORPHANS: &str = r#"
my @kids;
for (1..8) {
  my $p = fork();
  die "fork: $!" unless defined $p;
  if ($p == 0) { my $g = fork(); if (defined $g && $g == 0) { select(undef, undef, undef, 0.3); exit 0 } exit 0 }
  push @kids, $p;
}
waitpid($_, 0) for @kids;
sub others { my ($want) = @_; my $n = 0;
  opendir(my $d, "/proc") or die;
  for my $p (grep { /^\d+$/ } readdir $d) {
    next if $p == 1 || $p == $$;
    open(my $f, "<", "/proc/$p/stat") or next; my $s = <$f>;
    my $z = ($s =~ /\) Z /) ? 1 : 0;
    $n++ if $z == $want;
  }
  return $n;
}
my $t = 0; while (others(0) > 0 && $t < 600) { select(undef, undef, undef, 0.1); $t++ }
$t = 0; while (others(1) > 0 && $t < 100) { select(undef, undef, undef, 0.1); $t++ }
print "zombies=", others(1), " pid=$$\n";
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_shim_is_pid_1_and_reaps_orphans() {
    let _runs = shared();
    let host = Host::new("orphans");
    let id = host.pod(&spec(vec![]));
    let out = host.run(&id, &shimmed(&[], &perl(ORPHANS)));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(text(&out.stdout), "zombies=0 pid=2\n", "{}", shown(&out));
    // The positive control: the program as PID 1 keeps the 8 orphans as
    // zombies, because it never waits for them.
    let out = host.run(&id, &perl(ORPHANS));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(text(&out.stdout), "zombies=8 pid=1\n", "{}", shown(&out));
    // PID 1 is the shim.
    let out = host.run(&id, &shimmed(&[], &sh("tr '\\0' ' ' < /proc/1/cmdline")));
    assert_eq!(
        text(&out.stdout),
        "/run/boneli/shim -- /bin/sh -c tr '\\0' ' ' < /proc/1/cmdline ",
        "{}",
        shown(&out)
    );
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn signals_reach_the_program_as_on_a_host() {
    let _runs = shared();
    let host = Host::new("signals");
    let sockets = SocketDir::new();
    let (egress, egress_path) = sockets.listen("egress");
    let id = host.pod(&spec(vec![broker("egress", egress_path)]));
    // A program that sends itself SIGTERM ends by it under the shim, and
    // survives it as PID 1 (ADR-042 D2's fixture note).
    let selfterm = sh("kill -TERM $$; echo survived");
    let out = host.run(&id, &selfterm);
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(text(&out.stdout), "survived\n");
    // The rest through the shim, with and without `--relay-output`
    // (ADR-062).
    for relay in [false, true] {
        signals_through_the_shim(&host, &id, &egress, relay);
    }
    host.adapter.destroy(&id).expect("destroy");
}

/// What [`signals_reach_the_program_as_on_a_host`] checks through the
/// shim, with `--relay-output` when `relay`. The scripts print with
/// builtins only: under the flag a child that writes the program's stdout
/// is a foreign writer.
fn signals_through_the_shim(
    host: &Host,
    id: &boneli_app::SandboxId,
    egress: &UnixListener,
    relay_output: bool,
) {
    let selfterm = sh("kill -TERM $$; echo survived");
    let out = host.run(id, &shimmed_with(relay_output, &[], &selfterm));
    assert_eq!(
        out.status,
        ExitStatus::Code(143),
        "relay {relay_output}: {}",
        shown(&out)
    );
    assert_eq!(text(&out.stdout), "");
    // `kill -TERM 1` reaches the program through the shim.
    let out = host.run(
        id,
        &shimmed_with(
            relay_output,
            &[],
            &sh("trap 'echo got-term; exit 7' TERM; kill -TERM 1; sleep 30 & wait"),
        ),
    );
    assert_eq!(
        out.status,
        ExitStatus::Code(7),
        "relay {relay_output}: {}",
        shown(&out)
    );
    assert_eq!(text(&out.stdout), "got-term\n");
    // SIGKILL and SIGSTOP to the namespace's init are dropped by the
    // kernel: the shim runs on and relays.
    //
    // The program can run before the shim has reached the `poll` of its
    // loop, and a sample of PID 1 taken then reads `R (running)` with no
    // signal involved (#199: 12 of 400 samples under CPU load, each one
    // `S` again 50 ms later with one more voluntary switch). So the script
    // first waits until PID 1 sleeps, and only then sends the signals and
    // takes the one sample: what it reads follows from the order of
    // events, not from timing. The wait cannot hide a stop: a stopped PID 1
    // reads `T`, never `S`. The control shows that this reader does report
    // a stopped process as `T`. Both waits try every 5 ms until one
    // deadline 60 s after the script starts, a clock and not a try count:
    // under CPU load one try cost up to 243 ms (#199), so 2,000 tries would
    // outlast the exec's 120 s wall limit and a shim that never sleeps
    // would fail as a wall-limit kill instead of `idle-timeout`. 60 s leaves
    // the other half of `WALL_MS` for the rest of the script.
    let served = echo(egress.try_clone().expect("a copy of the listener"), 1);
    let mut relay = probe("relay", &[("PORT", "3128")]);
    relay.program = String::from("/bin/sh");
    relay.args = vec![
        String::from("-c"),
        String::from(
            "d=$(($(date +%s) + 60)); \
             until grep -q '^State:.S' /proc/1/status; do \
               [ \"$(date +%s)\" -lt \"$d\" ] || { echo idle-timeout; exit 3; }; sleep 0.005; \
             done; \
             kill -KILL 1; kill -STOP 1; \
             while IFS= read -r l; do case $l in State:*) printf '%s\\n' \"$l\";; esac; done < /proc/1/status; \
             sleep 30 & c=$!; kill -STOP $c; \
             until grep -q '^State:.T' /proc/$c/status; do \
               [ \"$(date +%s)\" -lt \"$d\" ] || break; sleep 0.005; \
             done; \
             while IFS= read -r l; do case $l in State:*) printf 'control:%s\\n' \"${l#State:}\";; esac; done < /proc/$c/status; \
             kill -KILL $c; wait $c; \
             exec /probe --exact probe::probe_mode --nocapture --quiet",
        ),
    ];
    let out = host.run(id, &shimmed_with(relay_output, &["egress=3128"], &relay));
    assert_eq!(
        out.status,
        ExitStatus::Code(0),
        "relay {relay_output}: {}",
        shown(&out)
    );
    let stdout = text(&out.stdout);
    assert!(stdout.contains("State:\tS (sleeping)"), "{}", shown(&out));
    assert!(stdout.contains("control:\tT (stopped)"), "{}", shown(&out));
    assert_eq!(
        findings(&out).get("reply").map(String::as_str),
        Some("pong:ping"),
        "{}",
        shown(&out)
    );
    assert_eq!(served.join().expect("the broker"), vec![b"ping".to_vec()]);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_program_starts_with_a_clean_signal_state() {
    let _runs = shared();
    let host = Host::new("sigstate");
    let id = host.pod(&spec(vec![]));
    let grep = command(
        "/usr/bin/grep",
        &["-E", "^Sig(Blk|Ign):", "/proc/self/status"],
    );
    let want = "SigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\n";
    let out = host.run(&id, &shimmed(&[], &grep));
    assert_eq!(text(&out.stdout), want, "{}", shown(&out));
    let out = host.run(&id, &grep);
    assert_eq!(text(&out.stdout), want, "without the shim: {}", shown(&out));
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_program_holds_only_stdio() {
    let _runs = shared();
    let host = Host::new("stdio");
    let sockets = SocketDir::new();
    let (_egress, egress_path) = sockets.listen("egress");
    let id = host.pod(&spec(vec![broker("egress", egress_path)]));
    // The listing's own directory descriptor is the one past stdio.
    let list = perl(
        r#"opendir(my $d, "/proc/self/fd") or die; print join(",", sort { $a <=> $b } grep { /^\d+$/ } readdir $d), "\n";"#,
    );
    let without = host.run(&id, &list);
    assert_eq!(text(&without.stdout), "0,1,2,3\n", "{}", shown(&without));
    let with = host.run(&id, &shimmed(&["egress=3128"], &list));
    assert_eq!(
        text(&with.stdout),
        text(&without.stdout),
        "{}",
        shown(&with)
    );
    host.adapter.destroy(&id).expect("destroy");
}

/// A round trip to 127.0.0.1:3128 with perl's built-in socket calls, no
/// module and no thread, printed as the probe prints it.
const RELAY: &str = r#"
socket(my $s, 2, 1, 0) or die "socket: $!";
connect($s, pack("S n C4 x8", 2, 3128, 127, 0, 0, 1)) or die "connect: $!";
syswrite($s, "ping") == 4 or die "write: $!";
shutdown($s, 1) or die "shutdown: $!";
my $all = "";
while (sysread($s, my $b, 4096)) { $all .= $b }
print "BSHIM reply=$all\n";
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_shim_adds_no_refusal() {
    let _runs = shared();
    let host = Host::new("refusals");
    let sockets = SocketDir::new();
    let (egress, egress_path) = sockets.listen("egress");
    let (_gw, gw_path) = sockets.listen("gw");
    let id = host.pod(&spec(vec![
        broker("egress", egress_path),
        broker("gw", gw_path),
    ]));
    let served = echo(egress, 2);
    // Two forwards, the fork of the program (musl's `_Fork` for the
    // static build: the `fork` system call on x86_64, `clone` on aarch64;
    // glibc's `fork` uses `clone`), the domain and a relayed connection:
    // the record of refused calls stays empty (ADR-050, D2 and D8). The
    // program is perl without a thread, because a program that starts one
    // with glibc tries `clone3` first, a refusal of its own (ADR-047).
    // With `--relay-output` too: the socketpairs, `SO_PASSCRED`,
    // `SO_OOBINLINE`, `recvmsg`, `FIONREAD`, `PR_SET_DUMPABLE` and
    // `waitid(WNOWAIT)` add none (ADR-062).
    for relay in [false, true] {
        let out = host.run(
            &id,
            &shimmed_with(relay, &["egress=3128", "gw=8080"], &perl(RELAY)),
        );
        assert_eq!(
            out.status,
            ExitStatus::Code(0),
            "relay {relay}: {}",
            shown(&out)
        );
        assert_eq!(
            findings(&out).get("reply").map(String::as_str),
            Some("pong:ping")
        );
        assert!(out.refusals.complete, "{:?}", out.refusals);
        assert!(
            out.refusals.entries.is_empty(),
            "relay {relay}: {:?}",
            out.refusals
        );
    }
    served.join().expect("the broker");
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn wall_limit_ends_the_tree() {
    let _runs = exclusive();
    let host = Host::new("wall");
    let id = host.pod(&spec(vec![]));
    // At rest the pod holds its anchor alone.
    until("the pod at rest", || sandbox_tasks() == 1);
    // With and without `--relay-output` (ADR-062).
    for relay in [false, true] {
        let out = host.run_for(
            &id,
            &shimmed_with(relay, &[], &sh("sleep 60 & sleep 60 & wait")),
            500,
        );
        assert_eq!(
            out.status,
            ExitStatus::TimedOut,
            "relay {relay}: {}",
            shown(&out)
        );
        until("nothing of the tree is left", || sandbox_tasks() == 1);
        let out = host.run(&id, &shimmed_with(relay, &[], &sh("exit 0")));
        assert_eq!(
            out.status,
            ExitStatus::Code(0),
            "relay {relay}: the next exec: {}",
            shown(&out)
        );
    }
    host.adapter.destroy(&id).expect("destroy");
}

/// One line per thing a pod allows, with its exit code.
const ALLOWED: &str = r#"
rm -rf /tmp/a /tmp/b /tmp/t /workspace/f
echo x > /workspace/f; echo workspace=$?
echo x > /tmp/f; echo tmp=$?
echo x > /dev/shm/f; echo shm=$?
echo x > /dev/null; echo null=$?
mkdir /tmp/a /tmp/b && touch /tmp/a/f && mv /tmp/a/f /tmp/b/f; echo rename=$?
ln /tmp/b/f /tmp/a/g; echo link=$?
mkfifo /tmp/a/p && rm /tmp/a/p; echo fifo=$?
chmod 600 /tmp/b/f; echo chmod=$?
perl -e 'open(my $f, "+<", "/dev/ptmx") or exit 1; my $n = pack("L", 0); ioctl($f, 0x80045430, $n) or exit 2; exit 0'; echo openpt=$?
perl -e 'open(my $f, "+<", "/proc/self/mem") or exit 1; exit 0'; echo mem=$?
cp /bin/true /tmp/t && /tmp/t; echo tmpexec=$?
cat /etc/passwd > /dev/null; echo passwd=$?
ls / > /dev/null; echo list=$?
cat /proc/self/status > /dev/null; echo proc=$?
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_domain_refuses_nothing_a_pod_allows() {
    let _runs = shared();
    let host = Host::new("allows");
    let id = host.pod(&spec(vec![]));
    let without = host.run(&id, &sh(ALLOWED));
    let with = host.run(&id, &shimmed(&[], &sh(ALLOWED)));
    assert_eq!(without.status, ExitStatus::Code(0), "{}", shown(&without));
    assert_eq!(with.status, ExitStatus::Code(0), "{}", shown(&with));
    let lines = text(&without.stdout);
    assert_eq!(lines.lines().count(), 14, "{lines}");
    for line in lines.lines() {
        assert!(
            line.ends_with("=0"),
            "a pod allows {line}: {}",
            shown(&without)
        );
    }
    assert_eq!(text(&with.stdout), lines, "{}", shown(&with));
    host.adapter.destroy(&id).expect("destroy");
}

/// Stacks Landlock domains that handle execution until the kernel refuses
/// one, and prints how many it added and the errno that stopped it.
const STACK: &str = r#"
my $attr = pack("Q", 1);
my $n = 0;
while ($n < 20) {
  my $fd = syscall(444, $attr, 8, 0);
  if ($fd < 0) { print "added=$n create=", $!+0, "\n"; exit 0 }
  if (syscall(446, $fd, 0) < 0) { print "added=$n restrict=", $!+0, "\n"; exit 0 }
  $n++;
}
print "added=$n\n";
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_workload_has_14_domains_left() {
    let _runs = shared();
    let host = Host::new("stack");
    let id = host.pod(&spec(vec![]));
    // 16 per process: ADR-047's and the shim's leave 14; without the shim
    // 15 (the positive control). E2BIG is 7.
    let out = host.run(&id, &shimmed(&[], &perl(STACK)));
    assert_eq!(
        text(&out.stdout),
        "added=14 restrict=7\n",
        "{}",
        shown(&out)
    );
    let out = host.run(&id, &perl(STACK));
    assert_eq!(
        text(&out.stdout),
        "added=15 restrict=7\n",
        "{}",
        shown(&out)
    );
    host.adapter.destroy(&id).expect("destroy");
}

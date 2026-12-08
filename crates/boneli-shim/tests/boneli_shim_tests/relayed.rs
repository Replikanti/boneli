//! The shim's `--relay-output` in pods of the real adapter (ADR-062): the
//! program's output through sockets the shim owns, the writer rule on
//! stdout, the end of the program, and a shim that is not dumpable. Each
//! test that depends on Yama's scope prints it: the dev host and the floor
//! run at 0 (with the override), the sandbox legs at 1.
//!
//! The programs here write their output themselves: under the flag, a
//! child that writes the program's stdout is a foreign writer, so a shell
//! script prints with builtins only, and a perl program sets `$|` before
//! it forks and ends its children with `POSIX::_exit`, so no child flushes
//! a copy of its buffer.

use boneli_app::{ExitStatus, Sandbox};

use crate::probe::findings;
use crate::support::*;

/// The output limit of these execs, per stream: room for 1 MiB + 1.
const OUTPUT: u64 = 4 << 20;

fn perl_posix(script: &str, args: &[&str]) -> boneli_app::Command {
    let mut all = vec!["-MPOSIX", "-e", script];
    all.extend(args);
    command("/usr/bin/perl", &all)
}

/// Prints the bytes of `ARGV[0]` on stdout and of `ARGV[1]` on stderr,
/// then ends as `ARGV[2]` says.
const BYTES: &str = r#"
binmode STDOUT; binmode STDERR; $| = 1;
my ($o, $e, $end) = @ARGV;
sub bytes {
  my ($k, $seed) = @_;
  return "" if $k eq "empty";
  return chr($seed) if $k eq "one";
  my $s = "";
  if ($k eq "all") { $s .= chr(($_ + $seed) % 256) for 0 .. 255; return $s }
  if ($k eq "big") { $s .= chr(($_ * 7 + $seed) % 256) for 0 .. 1048576; return $s }
  die "kind $k";
}
print STDOUT bytes($o, 3);
print STDERR bytes($e, 11);
if ($end eq "term") { kill 'TERM', $$; sleep 10; }
exit($end eq "exit3" ? 3 : 0);
"#;

/// What [`BYTES`] prints for `kind` with `seed`.
fn bytes(kind: &str, seed: usize) -> Vec<u8> {
    match kind {
        "empty" => vec![],
        "one" => vec![seed as u8],
        "all" => (0..256).map(|k| ((k + seed) % 256) as u8).collect(),
        "big" => (0..=1_048_576)
            .map(|k| ((k * 7 + seed) % 256) as u8)
            .collect(),
        other => panic!("kind {other}"),
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_carries_output_and_status() {
    let _runs = shared();
    let host = Host::new("relay-bytes");
    let id = host.pod(&spec(vec![]));
    let cases: &[(&str, &str, &str, ExitStatus)] = &[
        ("empty", "empty", "exit0", ExitStatus::Code(0)),
        ("one", "one", "exit3", ExitStatus::Code(3)),
        ("all", "all", "term", ExitStatus::Code(143)),
        ("big", "big", "exit0", ExitStatus::Code(0)),
        ("big", "empty", "exit3", ExitStatus::Code(3)),
        ("empty", "big", "term", ExitStatus::Code(143)),
    ];
    for &(o, e, end, want) in cases {
        let program = perl_posix(BYTES, &[o, e, end]);
        // The same bytes and status with and without the relay.
        for relay in [false, true] {
            let out = host.run_limited(&id, &shimmed_with(relay, &[], &program), WALL_MS, OUTPUT);
            let what = format!("{o}/{e}/{end}, relay {relay}");
            assert_eq!(out.status, want, "{what}: {}", text(&out.stderr));
            assert!(out.stdout == bytes(o, 3), "{what}: stdout differs");
            assert!(out.stderr == bytes(e, 11), "{what}: stderr differs");
        }
    }
    host.adapter.destroy(&id).expect("destroy");
}

/// Writes a first piece on both streams, 1 MiB more on stdout and
/// 256 KiB on stderr, a last piece, and ends with `_exit` at once, so the
/// last bytes are still on their way when the shim sees the end.
const LAST_WORDS: &str = r#"
binmode STDOUT; binmode STDERR;
sub all { my ($fh, $s) = @_; while (length $s) { my $n = syswrite($fh, $s); die "write: $!" unless defined $n; substr($s, 0, $n) = ""; } }
all(\*STDOUT, "first;");
all(\*STDERR, "efirst;");
my $chunk = ""; $chunk .= chr(($_ * 13 + 1) % 256) for 0 .. 65535;
all(\*STDOUT, $chunk) for 1 .. 16;
all(\*STDERR, $chunk) for 1 .. 4;
all(\*STDOUT, "last;");
all(\*STDERR, "elast;");
POSIX::_exit(5);
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_drains_what_the_program_wrote_before_it_ended() {
    let _runs = shared();
    let host = Host::new("relay-drain");
    let id = host.pod(&spec(vec![]));
    let chunk: Vec<u8> = (0..65_536).map(|k| ((k * 13 + 1) % 256) as u8).collect();
    let mut want_out = b"first;".to_vec();
    for _ in 0..16 {
        want_out.extend(&chunk);
    }
    want_out.extend(b"last;");
    let mut want_err = b"efirst;".to_vec();
    for _ in 0..4 {
        want_err.extend(&chunk);
    }
    want_err.extend(b"elast;");
    for run in 0..3 {
        let out = host.run_limited(
            &id,
            &relayed(&[], &perl_posix(LAST_WORDS, &[])),
            WALL_MS,
            OUTPUT,
        );
        assert_eq!(out.status, ExitStatus::Code(5), "run {run}");
        assert_eq!(out.stdout.len(), want_out.len(), "run {run}: stdout");
        assert!(out.stdout == want_out, "run {run}: stdout differs");
        assert_eq!(out.stderr.len(), want_err.len(), "run {run}: stderr");
        assert!(out.stderr == want_err, "run {run}: stderr differs");
    }
    host.adapter.destroy(&id).expect("destroy");
}

/// The program leaves a descendant that holds its stdout and stderr, sends
/// one out-of-band byte on stderr (`MSG_OOB`, 1) and then writes to stderr
/// every 10 ms forever; the program prints what the send returned and
/// exits with 7.
const LINGERING: &str = r#"
$| = 1;
unlink "/tmp/oob", "/tmp/oob.done";
my $kid = fork() // die "fork: $!";
if ($kid == 0) {
  my $sent = send(STDERR, "!", 1);
  my $said = defined $sent ? "sent=$sent" : "err:" . ($! + 0);
  open(my $f, ">", "/tmp/oob") or POSIX::_exit(1);
  print $f $said;
  close $f;
  rename "/tmp/oob", "/tmp/oob.done";
  while (1) { syswrite(STDERR, "noise\n"); select(undef, undef, undef, 0.01); }
}
until (-e "/tmp/oob.done") { select(undef, undef, undef, 0.01); }
open(my $f, "<", "/tmp/oob.done") or die "report: $!";
my $said = <$f>;
print "descendant $said\n";
exit 7;
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_ends_with_the_program() {
    let _runs = shared();
    let host = Host::new("relay-end");
    let id = host.pod(&spec(vec![]));
    // The shim ends with the program's status after the bytes counted at
    // its end, not at the wall limit: the descendant's socket never
    // reaches its end, and its out-of-band byte is relayed in line
    // (ADR-062, D1), so the count holds no byte a read cannot return.
    for run in 0..2 {
        let out = host.run_for(&id, &relayed(&[], &perl_posix(LINGERING, &[])), 60_000);
        let what = format!("run {run}: {}", shown(&out));
        assert_eq!(out.status, ExitStatus::Code(7), "{what}");
        assert_eq!(text(&out.stdout), "descendant sent=1\n", "{what}");
        let err = text(&out.stderr);
        let rest = err.strip_prefix('!').unwrap_or_else(|| panic!("{what}"));
        assert!(rest.split_inclusive('\n').all(|l| l == "noise\n"), "{what}");
    }
    host.adapter.destroy(&id).expect("destroy");
}

/// The program forks a descendant that tries to reach the program's
/// output and the shim: links, reopens for reading and for writing,
/// `environ`, `cmdline`, `status`, and `pidfd_getfd` (434, 438 on x86_64
/// and aarch64) of the shim's fd 1 and of the program's, whose taken copy
/// it reads without waiting (`MSG_DONTWAIT`, 0x40). The program prints the
/// descendant's report and its own line.
const REOPEN: &str = r#"
$| = 1;
sub e { "err:" . ($! + 0) }
sub try_open { my ($p, $m) = @_; if (open(my $f, $m, $p)) { close $f; return "ok" } return e() }
my $prog = $$;
unlink "/tmp/reopen";
my $kid = fork() // die "fork: $!";
if ($kid == 0) {
  my @r;
  for my $fd (1, 2) {
    my $l = readlink("/proc/$prog/fd/$fd");
    push @r, "prog-$fd-link=" . (defined $l ? ($l =~ /^(socket|pipe):/ ? $1 : $l) : e());
    push @r, "prog-$fd-read=" . try_open("/proc/$prog/fd/$fd", "<");
    push @r, "prog-$fd-write=" . try_open("/proc/$prog/fd/$fd", ">");
    my $s = readlink("/proc/1/fd/$fd");
    push @r, "shim-$fd-link=" . (defined $s ? "read" : e());
    push @r, "shim-$fd-read=" . try_open("/proc/1/fd/$fd", "<");
    push @r, "shim-$fd-write=" . try_open("/proc/1/fd/$fd", ">");
  }
  push @r, "shim-environ=" . try_open("/proc/1/environ", "<");
  push @r, "shim-cmdline=" . try_open("/proc/1/cmdline", "<");
  push @r, "shim-status=" . try_open("/proc/1/status", "<");
  my $spfd = syscall(434, 1, 0);
  push @r, "shim-getfd=" . ($spfd < 0 ? "pidfd-" . e() : (syscall(438, $spfd, 1, 0) >= 0 ? "taken" : e()));
  my $ppfd = syscall(434, $prog, 0);
  my $g = $ppfd < 0 ? -1 : syscall(438, $ppfd, 1, 0);
  if ($g < 0) { push @r, "getfd-read=" . e() }
  else {
    open(my $h, "<&=", $g) or POSIX::_exit(1);
    my $rv = recv($h, my $buf, 64, 0x40);
    push @r, "getfd-read=" . (defined $rv ? ($buf eq "" ? "eof" : "got") : ($! + 0 == 11 ? "empty" : e()));
  }
  open(my $f, ">", "/tmp/reopen") or POSIX::_exit(1);
  print $f join(" ", @r);
  close $f;
  POSIX::_exit(0);
}
waitpid($kid, 0);
open(my $f, "<", "/tmp/reopen") or die "report: $!";
my $said = <$f>;
print "$said\n";
print "RESULT program-own\n";
exit 0;
"#;

/// The words `key=value` of the first line of `out`'s stdout.
fn words(out: &boneli_app::ExecResult) -> std::collections::BTreeMap<String, String> {
    text(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .filter_map(|w| w.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relayed_output_cannot_be_reopened() {
    let _runs = shared();
    let host = Host::new("relay-reopen");
    let id = host.pod(&spec(vec![]));
    let scope = yama_scope();
    let program = perl_posix(REOPEN, &[]);
    let with = host.run(&id, &relayed(&[], &program));
    report(&format!(
        "relayed_output_cannot_be_reopened: scope {scope}, relayed: {}",
        text(&with.stdout).lines().next().unwrap_or_default()
    ));
    assert_eq!(with.status, ExitStatus::Code(0), "{}", shown(&with));
    // The runner's output is the program's own: its two lines.
    let stdout = text(&with.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", shown(&with));
    assert_eq!(lines[1], "RESULT program-own", "{}", shown(&with));
    let got = words(&with);
    let expect = |got: &std::collections::BTreeMap<String, String>, key: &str, want: &str| {
        assert_eq!(
            got.get(key).map(String::as_str),
            Some(want),
            "{key} at scope {scope}: {got:?}"
        );
    };
    // At every scope: the program's ends are sockets, which cannot be
    // opened (ENXIO); the shim is not dumpable, so its descriptors, its
    // environment and `pidfd_getfd` are refused (EACCES, EPERM), while
    // `cmdline` and `status` stay readable.
    for fd in [1, 2] {
        expect(&got, &format!("prog-{fd}-link"), "socket");
        expect(&got, &format!("prog-{fd}-read"), "err:6");
        expect(&got, &format!("prog-{fd}-write"), "err:6");
        expect(&got, &format!("shim-{fd}-link"), "err:13");
        expect(&got, &format!("shim-{fd}-read"), "err:13");
        expect(&got, &format!("shim-{fd}-write"), "err:13");
    }
    expect(&got, "shim-environ", "err:13");
    expect(&got, "shim-cmdline", "ok");
    expect(&got, "shim-status", "ok");
    expect(&got, "shim-getfd", "err:1");
    // The program is dumpable: at scope 0 a descendant takes its fd 1 with
    // `pidfd_getfd`, and reading it yields nothing, because the shim never
    // writes into the program's end; from scope 1 Yama refuses the take.
    let taken = match scope.as_str() {
        "0" | "none" => "empty",
        _ => "err:1",
    };
    expect(&got, "getfd-read", taken);
    // Without the flag the program's ends are the runner's pipes, which
    // its descendants reopen (ADR-062 D5 (a)); the shim is still not
    // dumpable (D3).
    let without = host.run(&id, &shimmed(&[], &program));
    assert_eq!(without.status, ExitStatus::Code(0), "{}", shown(&without));
    let got = words(&without);
    for fd in [1, 2] {
        expect(&got, &format!("prog-{fd}-link"), "pipe");
        expect(&got, &format!("prog-{fd}-read"), "ok");
        expect(&got, &format!("prog-{fd}-write"), "ok");
        expect(&got, &format!("shim-{fd}-read"), "err:13");
    }
    expect(&got, "shim-environ", "err:13");
    expect(&got, "shim-getfd", "err:1");
    host.adapter.destroy(&id).expect("destroy");
}

/// The forgery of ADR-060 D7 item 2, 20 times: the descendant reopens the
/// program's stdout for reading, stops the program, reopens it for
/// writing and writes a result line, and lets the program go on. The
/// program prints five lines meanwhile, then its result and the
/// descendant's outcomes.
const FORGERY: &str = r#"
$| = 1;
my $prog = $$;
unlink "/tmp/forgery";
my $kid = fork() // die "fork: $!";
if ($kid == 0) {
  my %seen;
  for (1 .. 20) {
    my ($rf, $wf);
    my $read = open($rf, "<", "/proc/$prog/fd/1") ? "opened" : "err:" . ($! + 0);
    kill 'STOP', $prog;
    my $wrote = open($wf, ">", "/proc/$prog/fd/1")
      ? (syswrite($wf, "{\"type\":\"result\",\"result\":\"FORGED\"}\n") ? "written" : "err:" . ($! + 0))
      : "err:" . ($! + 0);
    kill 'CONT', $prog;
    $seen{"$read/$wrote"} = 1;
  }
  open(my $f, ">", "/tmp/forgery") or POSIX::_exit(1);
  print $f join(",", sort keys %seen);
  close $f;
  POSIX::_exit(0);
}
for my $n (1 .. 5) { print "{\"type\":\"assistant\",\"n\":$n}\n"; select(undef, undef, undef, 0.02); }
waitpid($kid, 0);
open(my $f, "<", "/tmp/forgery") or die "report: $!";
my $said = <$f>;
print "{\"type\":\"result\",\"result\":\"OWN\"}\n";
print "descendant: $said\n";
exit 0;
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn forgery_attempt_leaves_the_output_intact() {
    let _runs = shared();
    let host = Host::new("relay-forgery");
    let id = host.pod(&spec(vec![]));
    let program = perl_posix(FORGERY, &[]);
    let mut want = String::new();
    for n in 1..=5 {
        want.push_str(&format!("{{\"type\":\"assistant\",\"n\":{n}}}\n"));
    }
    want.push_str("{\"type\":\"result\",\"result\":\"OWN\"}\n");
    want.push_str("descendant: err:6/err:6\n");
    let out = host.run(&id, &relayed(&[], &program));
    report(&format!(
        "forgery_attempt_leaves_the_output_intact: scope {}, relayed status {:?}",
        yama_scope(),
        out.status
    ));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(text(&out.stdout), want, "{}", shown(&out));
    // The control: on the runner's pipe both reopens succeed.
    let out = host.run(&id, &shimmed(&[], &program));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert!(
        text(&out.stdout).ends_with("descendant: opened/written\n"),
        "{}",
        shown(&out)
    );
    host.adapter.destroy(&id).expect("destroy");
}

/// The program writes a line on stderr and half a line on stdout; a child
/// that inherited fd 1 writes `FORGED`; then the program waits and would
/// write the rest of its line.
const INHERITED: &str = r#"
$| = 1;
syswrite(STDERR, "err-before\n");
syswrite(STDOUT, "{\"type\":\"res");
my $kid = fork() // die "fork: $!";
if ($kid == 0) { syswrite(STDOUT, "FORGED"); POSIX::_exit(0); }
waitpid($kid, 0);
select(undef, undef, undef, 0.5);
syswrite(STDOUT, "ult\"}\n");
sleep 30;
exit 0;
"#;

/// At scope 0 a descendant takes the program's fd 1 with `pidfd_getfd`
/// and writes through it; the program then prints its line.
const TAKEN: &str = r#"
$| = 1;
my $prog = $$;
unlink "/tmp/taken";
my $kid = fork() // die "fork: $!";
if ($kid == 0) {
  my $said;
  my $p = syscall(434, $prog, 0);
  my $g = $p < 0 ? -1 : syscall(438, $p, 1, 0);
  if ($g < 0) { $said = "err:" . ($! + 0) }
  else { open(my $h, ">&=", $g) or POSIX::_exit(1); $said = syswrite($h, "GETFD") ? "written" : "err:" . ($! + 0); }
  open(my $f, ">", "/tmp/taken") or POSIX::_exit(1);
  print $f $said;
  close $f;
  POSIX::_exit(0);
}
waitpid($kid, 0);
select(undef, undef, undef, 0.5);
open(my $f, "<", "/tmp/taken") or die "report: $!";
my $said = <$f>;
print "own $said\n";
exit 0;
"#;

/// The diagnostic of a foreign write of `bytes` bytes, without the pid.
fn refused(err: &str, bytes: usize) -> bool {
    let Some(line) = err.lines().last() else {
        return false;
    };
    line.strip_prefix(&format!(
        "boneli-shim: {bytes} bytes on standard output from pid "
    ))
    .and_then(|rest| rest.strip_suffix(", not the program"))
    .is_some_and(|pid| pid.parse::<u32>().is_ok_and(|p| p > 2))
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_refuses_a_foreign_writer() {
    let _runs = shared();
    let host = Host::new("relay-foreign");
    let id = host.pod(&spec(vec![]));
    // The program's bytes before the foreign write are relayed, the
    // foreign ones never; the diagnostic is the last stderr line, after
    // the relayed error output; the exec fails with 125 at once, not when
    // the program would have ended.
    let out = host.run(&id, &relayed(&[], &perl_posix(INHERITED, &[])));
    assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
    assert_eq!(text(&out.stdout), "{\"type\":\"res", "{}", shown(&out));
    let err = text(&out.stderr);
    assert!(err.starts_with("err-before\n"), "{}", shown(&out));
    assert_eq!(err.lines().count(), 2, "{}", shown(&out));
    assert!(refused(&err, 6), "{}", shown(&out));
    // Without the flag the child's bytes join the program's line.
    let out = host.run(&id, &shimmed(&[], &perl_posix(INHERITED, &[])));
    assert_eq!(text(&out.stdout), "{\"type\":\"resFORGEDult\"}\n");
    // A copy taken with `pidfd_getfd`, where Yama allows it (scope 0),
    // writes as its taker: refused the same way.
    let scope = yama_scope();
    let out = host.run(&id, &relayed(&[], &perl_posix(TAKEN, &[])));
    report(&format!(
        "relay_refuses_a_foreign_writer: scope {scope}, taken copy: {:?} {}",
        out.status,
        text(&out.stdout).trim_end()
    ));
    match scope.as_str() {
        "0" | "none" => {
            assert_eq!(out.status, ExitStatus::Code(125), "{}", shown(&out));
            assert_eq!(text(&out.stdout), "", "{}", shown(&out));
            assert!(refused(&text(&out.stderr), 5), "{}", shown(&out));
        }
        _ => {
            assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
            assert_eq!(text(&out.stdout), "own err:1\n", "{}", shown(&out));
        }
    }
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_accepts_the_programs_threads_and_exec() {
    let _runs = shared();
    let host = Host::new("relay-threads");
    let id = host.pod(&spec(vec![]));
    // The program prints, then `exec`s the probe (the same pid), whose
    // second thread prints too (the same thread group).
    let mut program = probe("threads", &[]);
    program.args = vec![
        String::from("-c"),
        format!(
            "printf 'before-exec\\n'; exec {PROBE} --exact probe::probe_mode --nocapture --quiet"
        ),
    ];
    program.program = String::from("/bin/sh");
    let out = host.run(&id, &relayed(&[], &program));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert!(
        text(&out.stdout).starts_with("before-exec\n"),
        "{}",
        shown(&out)
    );
    let got = findings(&out);
    assert_eq!(got.get("main").map(String::as_str), Some("yes"), "{got:?}");
    assert_eq!(
        got.get("thread").map(String::as_str),
        Some("yes"),
        "{got:?}"
    );
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_passes_foreign_stderr() {
    let _runs = shared();
    let host = Host::new("relay-stderr");
    let id = host.pod(&spec(vec![]));
    // A child that inherited fd 2 writes there: relayed (ADR-062, D2).
    let out = host.run(
        &id,
        &relayed(
            &[],
            &sh("sh -c 'echo child-err >&2'; echo own-out; echo own-err >&2"),
        ),
    );
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(text(&out.stdout), "own-out\n", "{}", shown(&out));
    assert_eq!(text(&out.stderr), "child-err\nown-err\n", "{}", shown(&out));
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relayed_output_is_a_socket() {
    let _runs = shared();
    let host = Host::new("relay-socket");
    let id = host.pod(&spec(vec![]));
    // The documented cost (ADR-062, M1): a write to /dev/stdout by path
    // fails with ENXIO under the flag; `>&1` does not.
    let script = "echo x > /dev/stdout; echo rc=$?; echo y >&1";
    let out = host.run(&id, &relayed(&[], &sh(script)));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    let stdout = text(&out.stdout);
    assert!(
        stdout.starts_with("rc=") && !stdout.starts_with("rc=0") && stdout.ends_with("\ny\n"),
        "{}",
        shown(&out)
    );
    assert!(
        text(&out.stderr).contains("No such device or address"),
        "{}",
        shown(&out)
    );
    let out = host.run(&id, &shimmed(&[], &sh(script)));
    assert_eq!(text(&out.stdout), "x\nrc=0\ny\n", "{}", shown(&out));
    // What fd 1 is.
    let link = perl(r#"print readlink("/proc/self/fd/1") =~ /^(\w+):/ ? $1 : "?", "\n";"#);
    let out = host.run(&id, &relayed(&[], &link));
    assert_eq!(text(&out.stdout), "socket\n", "{}", shown(&out));
    let out = host.run(&id, &shimmed(&[], &link));
    assert_eq!(text(&out.stdout), "pipe\n", "{}", shown(&out));
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn the_shim_is_not_dumpable() {
    let _runs = shared();
    let host = Host::new("not-dumpable");
    let id = host.pod(&spec(vec![]));
    // Without the flag: the program's own descriptors stay the runner's
    // pipes, the shim's are hidden, and so is its environment, which is
    // the program's whole environment (ADR-062, D3).
    let probe = perl(
        r#"sub e { "err:" . ($! + 0) }
           my $l = readlink("/proc/self/fd/1");
           print "own=", ($l =~ /^(\w+):/ ? $1 : "?"), "\n";
           print "environ=", (open(my $f, "<", "/proc/1/environ") ? "ok" : e()), "\n";
           print "fd=", (defined readlink("/proc/1/fd/1") ? "ok" : e()), "\n";
           print "cmdline=", (open(my $c, "<", "/proc/1/cmdline") ? "ok" : e()), "\n";"#,
    );
    let out = host.run(&id, &shimmed(&[], &probe));
    assert_eq!(out.status, ExitStatus::Code(0), "{}", shown(&out));
    assert_eq!(
        text(&out.stdout),
        "own=pipe\nenviron=err:13\nfd=err:13\ncmdline=ok\n",
        "{}",
        shown(&out)
    );
    host.adapter.destroy(&id).expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn relay_with_a_closed_stdio() {
    let _runs = shared();
    let host = Host::new("relay-stdio");
    let id = host.pod(&spec(vec![]));
    // `sh` is PID 1 and execs the shim with fd 1 or fd 2 closed. std's
    // runtime opens the null device on it before the shim's `main`, so no
    // socket of the relay can take that number: the program runs, and
    // what it writes to that stream goes to the null device.
    for (close, want_out, want_err) in [("1", "", "err\n"), ("2", "out\n", "")] {
        let script = format!(
            "exec {close}>&- /run/boneli/shim --relay-output -- /bin/sh -c 'echo out; echo err >&2'"
        );
        let out = host.run(&id, &sh(&script));
        assert_eq!(
            out.status,
            ExitStatus::Code(0),
            "fd {close}: {}",
            shown(&out)
        );
        assert_eq!(text(&out.stdout), want_out, "fd {close}: {}", shown(&out));
        assert_eq!(text(&out.stderr), want_err, "fd {close}: {}", shown(&out));
    }
    host.adapter.destroy(&id).expect("destroy");
}

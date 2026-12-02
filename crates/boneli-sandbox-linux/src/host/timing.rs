//! What D8's hang bounds are derived from (ADR-042).

use super::*;
use std::time::{Duration, Instant};

/// Set to `full` for every condition at 50 runs; else idle at 50 and the CPU
/// floor once, which shows on every CI run what changed without the minutes
/// the rest takes.
const FULL_VAR: &str = "BONELI_SANDBOX_LINUX_TIMING";

const RUNS: usize = 50;
const SHORT: usize = 1;

/// Dirty heap of the runner in the floor condition: an exec tears down its
/// copy of the runner's address space inside the pod's quota.
const HEAP: usize = 1 << 30;

fn summary(condition: &str, kind: &str, mut times: Vec<Duration>) {
    times.sort_unstable();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let n = times.len();
    report(&format!(
        "adapter_timing_report: {condition}: {kind} over {n} runs: min {:.1} ms, median {:.1} ms, \
         p95 {:.1} ms, max {:.1} ms",
        ms(times[0]),
        ms(times[n / 2]),
        ms(times[(n * 95 / 100).min(n - 1)]),
        ms(times[n - 1]),
    ));
}

fn timed<T>(times: &mut Vec<Duration>, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let got = f();
    times.push(start.elapsed());
    got
}

/// Times `runs` of each kind in one condition. Each time is of the whole
/// operation, so it is at least the setup, the kill or the freeze that the
/// bound is for.
fn measure(condition: &str, runs: usize, cpu_millis: u32) {
    let host = Host::new("timing");
    let mut spec = two();
    spec.limits.cpu_millis = cpu_millis;
    let (mut creates, mut execs, mut kills, mut freezes) = (vec![], vec![], vec![], vec![]);
    let cut = Limits {
        wall_ms: 0,
        ..limits()
    };
    for _ in 0..runs {
        let id = timed(&mut creates, || host.pod(&spec));
        host.adapter.destroy(&id).expect("destroy");
    }
    let id = host.pod(&spec);
    for _ in 0..runs {
        let out = timed(&mut execs, || host.run(&id, &command("/usr/bin/true", &[])));
        assert_eq!(out.status, ExitStatus::Code(0));
    }
    for _ in 0..runs {
        let hung = command("/usr/bin/sleep", &["1000"]);
        let out = timed(&mut kills, || host.adapter.exec(&id, &hung, &cut));
        assert_eq!(out.expect("exec").status, ExitStatus::TimedOut);
    }
    // A pod with something to freeze.
    host.adapter
        .start(&id, &sh("while :; do :; done"))
        .expect("start");
    for _ in 0..runs {
        let got = timed(&mut freezes, || host.adapter.copy_out(&id, &path("none")));
        assert_eq!(got, Err(SandboxError::NotFound));
    }
    summary(condition, "create of two containers", creates);
    summary(condition, "exec of true", execs);
    summary(condition, "exec killed at once", kills);
    summary(condition, "freeze, read and thaw", freezes);
}

/// Busy loops, as processes of this one, killed when dropped.
struct Spinners(Vec<std::process::Child>);

impl Spinners {
    fn new(n: usize) -> Spinners {
        Spinners(
            (0..n)
                .map(|_| {
                    std::process::Command::new("/bin/sh")
                        .args(["-c", "while :; do :; done"])
                        .spawn()
                        .expect("spawn a spinner")
                })
                .collect(),
        )
    }
}

impl Drop for Spinners {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn adapter_timing_report() {
    let _runs = exclusive();
    if !isolated("host::timing::adapter_timing_report") {
        return;
    }
    let full = std::env::var(FULL_VAR).is_ok_and(|v| v == "full");
    measure("idle", RUNS, 1_000);
    let mut heap = vec![0u8; HEAP];
    for page in heap.chunks_mut(4096) {
        page[0] = 1;
    }
    let runs = if full { RUNS } else { SHORT };
    measure("10 cpu_millis, 1 GiB dirty", runs, 10);
    drop(std::hint::black_box(heap));
    if full {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        let spinners = Spinners::new(8 * cpus);
        measure(&format!("{} spinners", 8 * cpus), RUNS, 1_000);
        drop(spinners);
    }
}

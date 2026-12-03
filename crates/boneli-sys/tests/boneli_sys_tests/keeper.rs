//! The memory statistics keeper of a sandbox cgroup (ADR-007, D8, #54):
//! one thread per sandbox, from the end of `Cgroup::create` until the
//! sandbox is killed, reading the sandbox's own `memory.stat`; none for a
//! parent.
//!
//! Every test takes `support::exclusive()` and follows its own cgroups'
//! keepers through the descriptor each holds on its sandbox's
//! `memory.stat` for exactly its thread's life: other tests create
//! cgroups, and with them keepers, at any time, so threads are counted
//! only in the unit tests, which run alone. What a keeper reads is
//! followed through inotify `IN_ACCESS` events on the files themselves,
//! which every successful read raises, whoever holds the descriptor.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use boneli_sys::{
    Cgroup, ExitStatus, KeeperReport, Mount, Parent, Root, STATS_KEEPER_PERIOD, Spec, Stdio, spawn,
};

use crate::support::cgroup::{self, highest_wbytes, highest_wbytes_of};
use crate::support::rootfs::{Fixture, inside};
use crate::support::run_delay::{
    KEEPER_THREAD, KeeperThread, keeper_thread, own_time, thread_comm, thread_ids, thread_run_delay,
};
use crate::support::{self, dev_null, ids, report, wait_bounded};

/// How long a test waits for something the keeper does every period or
/// once at its stop: 1 s, 200 periods of 5 ms.
const KEEPER_WAIT: Duration = Duration::from_secs(1);

/// Waits up to [`KEEPER_WAIT`] for `done`.
fn within(mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + KEEPER_WAIT;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The descriptors of this process that point at `path`, also once the
/// file is gone (`<path> (deleted)`).
fn descriptors_of(path: &Path) -> usize {
    let deleted = PathBuf::from(format!("{} (deleted)", path.display()));
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter(|target| *target == path || *target == deleted)
        .count()
}

/// An inotify instance that watches files for reads (`IN_ACCESS`), read
/// without blocking.
struct ReadWatch {
    fd: OwnedFd,
    /// The watch descriptor of each file, in the order given.
    watches: Vec<i32>,
}

impl ReadWatch {
    fn new(files: &[&Path]) -> ReadWatch {
        // SAFETY: inotify_init1 takes flags only.
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(
            raw >= 0,
            "inotify_init1: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: raw is a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let watches = files
            .iter()
            .map(|f| {
                let c = CString::new(f.as_os_str().as_bytes()).expect("a path without NUL");
                // SAFETY: fd is an inotify descriptor, c a NUL-terminated path.
                let wd =
                    unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c.as_ptr(), libc::IN_ACCESS) };
                assert!(
                    wd >= 0,
                    "inotify_add_watch {}: {}",
                    f.display(),
                    std::io::Error::last_os_error()
                );
                wd
            })
            .collect();
        ReadWatch { fd, watches }
    }

    /// Drains the queue: for each file, whether it was read since the
    /// last drain. inotify merges an event with an identical one still
    /// queued, so this tells whether, not how often.
    fn drain(&self) -> Vec<bool> {
        let mut seen = vec![false; self.watches.len()];
        // inotify_event is a 16-byte header plus a name, empty for a file
        // watch; u64 elements keep the buffer aligned for it.
        let mut buf = [0u64; 512];
        loop {
            // SAFETY: buf is valid writable memory of the length passed.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf),
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                assert_eq!(e.raw_os_error(), Some(libc::EAGAIN), "read inotify: {e}");
                return seen;
            }
            let n = usize::try_from(n).expect("a byte count");
            let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).take(n).collect();
            let mut at = 0;
            while at + 16 <= n {
                let field = |i: usize| {
                    u32::from_ne_bytes(bytes[at + i..at + i + 4].try_into().expect("4 bytes"))
                };
                let wd = field(0) as i32;
                if let Some(i) = self.watches.iter().position(|w| *w == wd) {
                    seen[i] = true;
                }
                at += 16 + field(12) as usize;
            }
        }
    }
}

/// How many slots of 10 keeper periods a read pin watches: 1 s at 5 ms.
const READ_SLOTS: usize = 20;

/// Watches `files` for [`READ_SLOTS`] slots of 10 keeper periods each and
/// returns, per file, in how many slots it was read. Calls `look` at the
/// start and after every slot.
fn read_slots(files: &[&Path], mut look: impl FnMut()) -> Vec<usize> {
    let w = ReadWatch::new(files);
    let mut slots = vec![0; files.len()];
    look();
    for _ in 0..READ_SLOTS {
        std::thread::sleep(10 * STATS_KEEPER_PERIOD);
        for (n, read) in slots.iter_mut().zip(w.drain()) {
            *n += usize::from(read);
        }
        look();
    }
    slots
}

/// How many windows `keeper_reads_its_own_sandbox` tries, each with fresh
/// keepers, before it fails: a host that starves the keeper thread for a
/// moment fails one window, a keeper that reads the wrong file, stopped
/// or hangs fails every one (ADR-007 D8).
const CADENCE_ATTEMPTS: usize = 3;

/// The longest pause a window allows between two reads: 600 periods. A
/// hang bound only: a keeper that stopped for good also fails the
/// progress and descriptor checks. The largest honest pause measured was
/// 1.0 s, with 28 CPU spinners in the test's `CPUQuota=300%` scope, where
/// CFS froze the scope for whole periods in a row; 3 s is three times
/// that (#142).
///
/// Since #178 it is judged on the largest gap less the keeper thread's run
/// delay over that gap ([`gap_delay`]), at most the gap: the increment
/// from the delay read before the report of the last look that shows at
/// most `r - 2` reads (`r` the reads of the look before the gap shows, so
/// read before the gap began) to the delay read after the report of the
/// look that first shows the gap, where the kernel has booked the wait
/// that ended it. A stall in which the keeper is not runnable (a sleep, a
/// blocked read, a hang) books no delay in the gap, so only the waits
/// booked between that first sample and the gap's start or between the
/// gap's end and the last sample can be subtracted from it. The first gap
/// counts from the keeper thread's start, without the creating thread's
/// share; where a sample is missing the plain gap is judged. The 3 s stay
/// three times the largest honest wall pause; the pauses of up to 22.4 s
/// at 100 %/16×2 (#165) were the host's.
const CADENCE_STALL: Duration = Duration::from_secs(3);

/// What one window of `keeper_reads_its_own_sandbox` saw of one keeper:
/// wiring and liveness, not cadence. How often and how regularly the
/// keeper reads is pinned by the unit tests of its loop on a fake clock
/// (`src/keeper.rs`), because a loaded host stretches any wall-clock
/// bound: under `CPUQuota=300%` honest keepers read 60 to 75 % of the
/// periods, up to 8.39 % of them late, and paused 25 to 70 ms (#142).
fn liveness_failure(
    name: &str,
    slots: usize,
    before: KeeperReport,
    after: KeeperReport,
    delay: Option<Duration>,
) -> Option<String> {
    let reads = after.reads.saturating_sub(before.reads);
    if let Some(errno) = after.failed {
        Some(format!(
            "the keeper of sandbox {name} failed (errno {errno})"
        ))
    } else if slots < READ_SLOTS / 4 {
        // Its own file in at least a quarter of the slots, the share the
        // parent's may have: an honest keeper filled 19 or 20 of 20 in
        // every window measured on the loaded dev host, one that reads
        // only the parent's fills none (#142).
        Some(format!(
            "the keeper of sandbox {name} read its memory.stat in {slots} of {READ_SLOTS} slots \
             of 10 periods, under {}",
            READ_SLOTS / 4
        ))
    } else if after.reads <= before.reads {
        Some(format!(
            "the keeper of sandbox {name} read {reads} times in the window: it is not running"
        ))
    } else if own_time(after.max_gap, delay) > CADENCE_STALL {
        Some(format!(
            "the keeper of sandbox {name} paused {:?} between two reads, with a run delay of {} \
             inside that gap: {:?} of its own time, over {CADENCE_STALL:?}",
            after.max_gap,
            delay_text(delay),
            own_time(after.max_gap, delay)
        ))
    } else {
        None
    }
}

#[test]
fn liveness_rule() {
    let ms = Duration::from_millis;
    let keeper = |reads: u64, late: u64, max_gap: Duration| KeeperReport {
        reads,
        late,
        max_gap,
        ..KeeperReport::default()
    };
    let before = keeper(10, 0, ms(5));
    let rule =
        |slots: usize, after: KeeperReport| liveness_failure("a", slots, before, after, None);
    // An honest keeper on an idle host.
    assert_eq!(rule(READ_SLOTS, keeper(210, 0, ms(5))), None);
    // An honest keeper on a loaded host (#142): 60 % of the periods read,
    // 14 late, a 56 ms pause.
    assert_eq!(rule(READ_SLOTS, keeper(130, 14, ms(56))), None);
    // Own slots, inclusive at a quarter: 5 of 20 passes, 4 fails.
    assert_eq!(rule(5, keeper(210, 0, ms(5))), None);
    let m = rule(4, keeper(210, 0, ms(5))).expect("under a quarter of the slots");
    assert!(m.contains("in 4 of 20 slots"), "{m}");
    let m = rule(0, keeper(210, 0, ms(5))).expect("never its own file");
    assert!(m.contains("in 0 of 20 slots"), "{m}");
    // Alive: one read in the window passes, none fails.
    assert_eq!(rule(READ_SLOTS, keeper(11, 0, ms(5))), None);
    let m = rule(READ_SLOTS, keeper(10, 0, ms(5))).expect("no read in the window");
    assert!(m.contains("read 0 times"), "{m}");
    // A report that went backwards does not panic and fails on reads.
    let m = rule(READ_SLOTS, keeper(3, 0, ms(5))).expect("an empty window");
    assert!(m.contains("read 0 times"), "{m}");
    // A failed keeper fails, also with reads in the window.
    let mut failed = keeper(210, 0, ms(5));
    failed.failed = Some(libc::EIO);
    let m = rule(READ_SLOTS, failed).expect("a failed keeper");
    assert!(m.contains("failed (errno 5)"), "{m}");
    // The stall bound, inclusive.
    assert_eq!(rule(READ_SLOTS, keeper(210, 1, CADENCE_STALL)), None);
    let m = rule(READ_SLOTS, keeper(210, 1, CADENCE_STALL + ms(1))).expect("a stall");
    assert!(m.contains("paused 3.001s"), "{m}");
}

#[test]
fn liveness_stall_in_own_time() {
    let ms = Duration::from_millis;
    let keeper = |reads: u64, max_gap: Duration| KeeperReport {
        reads,
        max_gap,
        ..KeeperReport::default()
    };
    let before = keeper(10, ms(5));
    let rule = |slots: usize, after: KeeperReport, delay: Option<Duration>| {
        liveness_failure("a", slots, before, after, delay)
    };
    // The pause of 22.4 s measured at 100 %/16x2 (#165): its own time
    // decides, inclusive at the bound.
    let gap = ms(22_400);
    assert_eq!(rule(READ_SLOTS, keeper(210, gap), Some(ms(19_400))), None);
    let m = rule(READ_SLOTS, keeper(210, gap), Some(ms(19_399))).expect("a stall");
    assert!(m.contains("22.4s"), "{m}");
    assert!(m.contains("3.001s"), "{m}");
    assert!(m.contains("19.399s"), "{m}");
    // Without a delay the wall time decides, as before.
    assert!(rule(READ_SLOTS, keeper(210, gap), None).is_some());
    // A delay longer than the gap leaves nothing.
    assert_eq!(rule(READ_SLOTS, keeper(210, gap), Some(ms(30_000))), None);
    // A delay never excuses the slots, the reads or a failure.
    let long = Some(ms(30_000));
    let m = rule(4, keeper(210, ms(5)), long).expect("under a quarter of the slots");
    assert!(m.contains("in 4 of 20 slots"), "{m}");
    let m = rule(READ_SLOTS, keeper(10, ms(5)), long).expect("no read");
    assert!(m.contains("read 0 times"), "{m}");
    let mut failed = keeper(210, ms(5));
    failed.failed = Some(libc::EIO);
    let m = rule(READ_SLOTS, failed, long).expect("a failed keeper");
    assert!(m.contains("failed (errno 5)"), "{m}");
}

/// A look at a keeper `_at_ms` into the window (for the reader: the rule
/// goes by read counts, not times): its thread's run delay `delay_ms` read
/// before and after its report, which shows `reads` reads and
/// `max_gap_ms`.
fn look(_at_ms: u64, reads: u64, max_gap_ms: u64, delay_ms: Option<u64>) -> Look {
    let ms = Duration::from_millis;
    Look {
        pre: delay_ms.map(ms),
        report: KeeperReport {
            reads,
            max_gap: ms(max_gap_ms),
            ..KeeperReport::default()
        },
        delay: delay_ms.map(ms),
    }
}

/// Looks every 50 ms from `from_ms` to `to_ms` (inclusive) at a keeper
/// that reads every 5 ms, with gaps up to 10 ms: 10 reads a look, 10 + t/5
/// in all at `t` ms; its run delay from `delay`.
fn steady(from_ms: u64, to_ms: u64, delay: impl Fn(u64) -> u64) -> Vec<Look> {
    (from_ms / 50..=to_ms / 50)
        .map(|i| look(i * 50, 10 + i * 10, 10, Some(delay(i * 50))))
        .collect()
}

/// Looks every 50 ms from `from_ms` to `to_ms` (inclusive) inside a gap:
/// the keeper read `reads` times and does not read; its run delay `delay`.
fn in_gap(from_ms: u64, to_ms: u64, reads: u64, delay: u64) -> Vec<Look> {
    (from_ms / 50..=to_ms / 50)
        .map(|i| look(i * 50, reads, 10, Some(delay)))
        .collect()
}

#[test]
fn stall_delay_is_booked_at_the_gaps_end() {
    let ms = Duration::from_millis;
    let before = KeeperReport::default();
    // #184 review, run 2: the keeper's read 411 at 2,010 ms, then a wait of
    // 22.4 s for a CPU. The kernel books it when the thread runs again, so
    // the run delay stays flat through every look inside the gap and jumps
    // at the read that ends it; the look that first shows the gap read the
    // delay after that read. The gap's delay is 22.39 s, its own time 10 ms.
    let mut looks = steady(0, 2_000, |_| 100);
    looks.extend(in_gap(2_050, 24_400, 411, 100));
    looks.push(look(24_450, 421, 22_400, Some(100 + 22_390)));
    let gap = looks.last().expect("a look").report;
    assert_eq!(gap_delay(&looks), Some(ms(22_390)));
    assert_eq!(
        liveness_failure("a", READ_SLOTS, before, gap, gap_delay(&looks)),
        None
    );
    // A real stall: the keeper sleeps 5.5 s after read 411, which adds no
    // run delay. The 2.56 s of delay it had before (#184 review, run 1) is
    // not the gap's.
    let mut looks = steady(0, 1_000, |t| t * 256 / 100);
    looks.extend(steady(1_050, 2_000, |_| 2_560));
    looks.extend(in_gap(2_050, 7_500, 411, 2_560));
    looks.push(look(7_550, 421, 5_500, Some(2_560)));
    let gap = looks.last().expect("a look").report;
    assert_eq!(gap_delay(&looks), Some(Duration::ZERO));
    let m = liveness_failure("a", READ_SLOTS, before, gap, gap_delay(&looks)).expect("a stall");
    assert!(m.contains("paused 5.5s"), "{m}");
}

#[test]
fn stall_delay_takes_no_delay_from_before_a_read_stall() {
    let ms = Duration::from_millis;
    let before = KeeperReport::default();
    // #184 review, run 3, repro 1: a keeper starved to half its wall time
    // (4 s of run delay by 8 s), then read 1,611 at 8,000 ms blocks for
    // 5.5 s, a sleep or a spin that books no run delay, and the next read
    // starts 5 ms after it returns: a gap of 5,505 ms, `max_read` 5.5 s. A
    // start bound moved back by `max_read` took 2.78 s of the delay before
    // the gap and passed it at 2.72 s; it must fail.
    let mut looks = steady(0, 7_950, |t| t / 2);
    looks.extend(in_gap(8_000, 13_450, 1_610, 4_000));
    looks.push(look(13_502, 1_611, 10, Some(4_000)));
    looks.push(look(13_552, 1_621, 5_505, Some(4_001)));
    for l in looks.iter_mut().filter(|l| l.report.reads >= 1_611) {
        l.report.max_read = ms(5_500);
    }
    let gap = looks.last().expect("a look").report;
    let m = liveness_failure("a", READ_SLOTS, before, gap, gap_delay(&looks))
        .expect("a 5.5 s read stall");
    assert!(m.contains("paused 5.505s"), "{m}");
}

#[test]
fn stall_delay_takes_no_delay_from_before_a_sleep_stall() {
    let ms = Duration::from_millis;
    let before = KeeperReport::default();
    // #184 review, run 3, repro 2: an honest read at 1,000 ms that a preemption held for 2 s
    // (`max_read` 2 s from then on), then a sleep stall of 4 s after read
    // 1,611 at 8,000 ms. Moved back by 2 s, the start took 1.03 s of the
    // delay before the gap; it must fail.
    let mut looks = steady(0, 7_950, |t| t / 2);
    looks.extend(in_gap(8_000, 11_950, 1_611, 4_000));
    looks.push(look(12_050, 1_621, 4_000, Some(4_001)));
    for l in looks.iter_mut().filter(|l| l.report.reads >= 610) {
        l.report.max_read = ms(2_000);
    }
    let gap = looks.last().expect("a look").report;
    let m = liveness_failure("a", READ_SLOTS, before, gap, gap_delay(&looks))
        .expect("a 4 s sleep stall");
    assert!(m.contains("paused 4s"), "{m}");
}

#[test]
fn stall_delay_starts_before_the_gaps_first_read() {
    // The gap starts where read r or a later one starts, r being the reads
    // the look before it shows (411 here), and read r starts after read
    // r - 1 (410) returned. The look at 2,000 ms saw 410 reads, so read 411
    // may have started before it; the look at 1,950 ms saw 400, so read
    // 410 had not returned yet: its delay read before its report is the
    // start. 3,000 - 1,950 = 1,050 ms; the look at 2,000 ms would give
    // 1,000.
    let mut looks = steady(0, 2_000, |t| t);
    looks.extend(in_gap(2_050, 5_500, 411, 2_000));
    looks.push(look(5_550, 421, 3_500, Some(3_000)));
    assert_eq!(gap_delay(&looks), Some(Duration::from_millis(1_050)));
}

#[test]
fn stall_delay_is_at_most_the_gap() {
    // Waits booked after the gap's end, up to the look that shows it, are
    // in the increment too: it is clamped to the gap.
    let mut looks = steady(0, 2_000, |_| 0);
    looks.extend(in_gap(2_050, 5_950, 411, 0));
    looks.push(look(6_000, 421, 3_900, Some(9_000)));
    assert_eq!(gap_delay(&looks), Some(Duration::from_millis(3_900)));
}

#[test]
fn first_gap_counts_from_the_keepers_start() {
    let ms = Duration::from_millis;
    // The first gap starts at `create`'s synchronous read, before the
    // keeper's thread exists, and ends at its first read. A new thread's
    // run delay starts at 0, so all of it up to the look that shows the
    // gap is from inside it or after it (clamped). The creating thread's
    // share between the read and the spawn is not subtracted.
    let looks = [
        look(0, 2, 4_000, Some(3_990)),
        look(50, 12, 4_000, Some(3_991)),
    ];
    assert_eq!(gap_delay(&looks), Some(ms(3_990)));
    let looks = [
        look(0, 1, 0, Some(0)),
        look(50, 1, 0, Some(0)),
        look(4_000, 2, 3_990, Some(3_960)),
    ];
    assert_eq!(gap_delay(&looks), Some(ms(3_960)));
    // A first look that shows more than one gap: which one is the largest
    // is unknown, so the plain gap.
    let looks = [
        look(0, 3, 4_000, Some(3_990)),
        look(50, 13, 4_000, Some(3_991)),
    ];
    assert_eq!(gap_delay(&looks), None);
    // A gap that grew from one read to three between two looks: the
    // second gap may be the largest, so no start at the thread's.
    let looks = [look(0, 1, 0, Some(0)), look(4_000, 3, 3_900, Some(3_990))];
    assert_eq!(gap_delay(&looks), None);
}

#[test]
fn stall_delay_falls_back_to_the_plain_gap() {
    let gapped = || {
        let mut looks = steady(0, 2_000, |_| 0);
        looks.extend(in_gap(2_050, 5_950, 411, 0));
        looks.push(look(6_000, 421, 3_900, Some(3_000)));
        looks
    };
    assert_eq!(gap_delay(&gapped()), Some(Duration::from_millis(3_000)));
    // The keeper's thread unknown at the end, or at the start.
    let mut looks = gapped();
    looks.last_mut().expect("a look").delay = None;
    assert_eq!(gap_delay(&looks), None);
    let mut looks = gapped();
    looks[39].pre = None;
    assert_eq!(gap_delay(&looks), None);
    // No look before read r - 1 returned: the first look already shows
    // r - 1 reads.
    let looks = [
        look(0, 410, 10, Some(0)),
        look(50, 411, 10, Some(0)),
        look(4_000, 421, 3_900, Some(3_000)),
    ];
    assert_eq!(gap_delay(&looks), None);
    // No look at all.
    assert_eq!(gap_delay(&[]), None);
}

#[test]
fn a_keeper_that_read_has_its_thread() {
    let keeper = |reads: u64, failed: Option<i32>| KeeperReport {
        reads,
        failed,
        ..KeeperReport::default()
    };
    let (before, grew) = (keeper(10, None), keeper(11, None));
    // Reads in the window and no thread of the name: the name changed.
    let m = missing_keeper("a", KeeperThread::NotFound, before, grew).expect("no keeper thread");
    assert_eq!(
        m,
        "no new thread named memcg-keeper after creating sandbox a"
    );
    // Found or ambiguous is no failure; neither is a keeper that did not
    // read, or one that failed and so ended its thread: the liveness rule
    // reports those.
    assert_eq!(
        missing_keeper("a", KeeperThread::Found(7), before, grew),
        None
    );
    assert_eq!(
        missing_keeper("a", KeeperThread::Ambiguous(2), before, grew),
        None
    );
    assert_eq!(
        missing_keeper("a", KeeperThread::NotFound, before, before),
        None
    );
    let failed = keeper(11, Some(libc::EIO));
    assert_eq!(
        missing_keeper("a", KeeperThread::NotFound, before, failed),
        None
    );
}

/// One look at a keeper during a window of `keeper_reads_its_own_sandbox`:
/// its thread's run delay, its report, then its thread's run delay again.
#[derive(Debug, Clone, Copy)]
struct Look {
    /// The keeper thread's run delay read before the report; `None` where
    /// it is unknown.
    pre: Option<Duration>,
    report: KeeperReport,
    /// The keeper thread's run delay read after the report; `None` where it
    /// is unknown.
    delay: Option<Duration>,
}

/// The run delay of the keeper's thread over its largest gap, as far as
/// `looks` measured it, at most the gap, for [`liveness_failure`]; `None`
/// where they did not (the plain gap is judged then).
///
/// The kernel adds a wait for a CPU to a thread's run delay only when the
/// thread runs again, so the wait that makes a gap shows at the read that
/// ends it, not inside it (#184 review, run 2). The gap first shows in
/// look `i`, whose delay was read after its report, so after the read that
/// ended the gap and the wait booked there: that is the end sample.
///
/// The start sample comes from the read counts alone, with no read's
/// duration (#184 review, run 3: a bound moved back by the longest read
/// ever took delay from before the gap). Look `i - 1` showed `r` reads and
/// not the gap, so the read that ended the gap is read `r + 1` or later and
/// the gap began with read `r` or later. Read `r` started after read
/// `r - 1` returned. The last look `m` whose report shows at most `r - 2`
/// reads took its report before read `r - 1` returned, so the delay it read
/// before that report was read before the gap began: the start sample.
///
/// The increment holds every wait booked in the gap, plus what was booked
/// between look `m` and the gap's start (the keeper's waits up to read
/// `r - 1` and `r`) and between the gap's end and look `i`; it is clamped
/// to the gap. A keeper that was not runnable in the gap (a real stall: a
/// sleep, a blocked read, a hang) books nothing in it, so only those two
/// neighbouring spans can be subtracted from a stall. Each holds the waits
/// that ended within it, each no longer than the largest gap; together with
/// the clamp, at most the gap.
///
/// The keeper's first gap starts at `create`'s synchronous read, before
/// its thread exists, and ends at the thread's first read. A new thread's
/// run delay starts at 0, so when the gap first shows in a report with two
/// reads (and the look before showed one, or there is none), the start
/// sample is 0 at the thread's start; the creating thread's share between
/// the read and the spawn is not subtracted. A gap with no look `m`, or a
/// delay unknown at either sample, is not measured.
fn gap_delay(looks: &[Look]) -> Option<Duration> {
    let gap = looks.last()?.report.max_gap;
    let i = looks.iter().position(|l| l.report.max_gap == gap)?;
    let end = looks[i].delay?;
    let first_gap = looks[i].report.reads == 2 && (i == 0 || looks[i - 1].report.reads <= 1);
    let start = if first_gap {
        Duration::ZERO
    } else {
        let before = looks[i.checked_sub(1)?].report.reads.checked_sub(2)?;
        let m = looks[..i].iter().rposition(|l| l.report.reads <= before)?;
        looks[m].pre?
    };
    Some(end.saturating_sub(start).min(gap))
}

/// A run delay for a message; `none` when unknown (the plain clock).
fn delay_text(delay: Option<Duration>) -> String {
    delay.map_or("none".to_string(), |d| format!("{d:?}"))
}

/// A failure when no new thread named [`KEEPER_THREAD`] was found although
/// that keeper read in the window and did not fail (a failed keeper ends
/// its thread): a keeper that read has taken its name, so its name in
/// `src/keeper.rs` changed.
fn missing_keeper(
    name: &str,
    thread: KeeperThread,
    before: KeeperReport,
    after: KeeperReport,
) -> Option<String> {
    (thread == KeeperThread::NotFound && after.reads > before.reads && after.failed.is_none())
        .then(|| format!("no new thread named {KEEPER_THREAD} after creating sandbox {name}"))
}

/// The run delays of threads by tid.
type Delays = BTreeMap<i32, Duration>;

/// One keeper followed through a window: the threads of this process
/// before and after its `cgroup::sandbox`, its thread once found by name,
/// and the looks at it, with the run delay of every new thread.
struct Follow {
    before: BTreeSet<i32>,
    after: BTreeSet<i32>,
    thread: KeeperThread,
    /// Per look: the new threads' run delays, the report, the delays again.
    looks: Vec<(Delays, KeeperReport, Delays)>,
}

/// A sandbox cgroup, and its keeper to follow.
fn created() -> (Cgroup, Follow) {
    let before = thread_ids("self");
    let cg = cgroup::sandbox("keeper-own");
    let follow = Follow {
        before,
        after: thread_ids("self"),
        thread: KeeperThread::NotFound,
        looks: Vec::new(),
    };
    (cg, follow)
}

impl Follow {
    /// Reads the run delay of every thread new since `create`, `cg`'s
    /// report, then those run delays again. A new thread names itself only
    /// when it first runs, which a starved host can hold back, so the
    /// keeper's is picked by name at the judgement ([`Follow::judged`]),
    /// and its delays from the first look on are kept.
    fn look(&mut self, cg: &Cgroup) {
        let delays = || -> Delays {
            self.after
                .difference(&self.before)
                .filter_map(|&tid| Some((tid, thread_run_delay("self", tid)?)))
                .collect()
        };
        let pre = delays();
        let report = cg.stats_keeper();
        let post = delays();
        self.looks.push((pre, report, post));
    }

    /// The last look's report, the run delay over the keeper's largest gap
    /// ([`gap_delay`]) and what the report line says about the thread. No
    /// keeper thread although it read fails the test ([`missing_keeper`]);
    /// two or more give the plain clock.
    fn judged(
        &mut self,
        name: &str,
        before: KeeperReport,
    ) -> (KeeperReport, Option<Duration>, String) {
        self.thread = keeper_thread(&self.before, &self.after, |tid| thread_comm("self", tid));
        let (_, after, _) = *self.looks.last().expect("a look at the keeper");
        if let Some(m) = missing_keeper(name, self.thread, before, after) {
            panic!("{m}");
        }
        let tid = match self.thread {
            KeeperThread::Found(tid) => Some(tid),
            _ => None,
        };
        let looks: Vec<Look> = self
            .looks
            .iter()
            .map(|(pre, report, post)| Look {
                pre: tid.and_then(|t| pre.get(&t).copied()),
                report: *report,
                delay: tid.and_then(|t| post.get(&t).copied()),
            })
            .collect();
        let delay = gap_delay(&looks);
        let text = match self.thread {
            KeeperThread::Found(tid) => format!("keeper thread {tid}, {} looks", looks.len()),
            KeeperThread::Ambiguous(n) => {
                format!("{n} new {KEEPER_THREAD} threads, so the plain clock")
            }
            KeeperThread::NotFound => "no keeper thread".to_string(),
        };
        (after, delay, text)
    }
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn keeper_reads_its_own_sandbox() {
    // H4 (ADR-007 D8): a read of the parent's memory.stat stops flushing
    // once a sandbox below it is flushable, so each keeper must read its
    // own sandbox's file, every period, and never the parent's. The
    // descriptors show what a keeper holds; the inotify reads show which
    // file it reads: a keeper that holds its own file but opens, reads and
    // closes the parent's every period passed the descriptor checks alone
    // (#78 review, run 1). How often and how regularly it reads (a slot is
    // 10 periods long, so a keeper reading every 10 periods filled every
    // slot: #78 review, run 2) is pinned by the unit tests of its loop on
    // a fake clock in src/keeper.rs, not here: a loaded host stretches any
    // wall-clock bound (#142). This test pins that each keeper reads its
    // own file, never the parent's, and is alive ([`liveness_failure`]).
    let _alone = support::exclusive();
    let parent_stat = cgroup::parent().path().join("memory.stat");
    let parent_before = descriptors_of(&parent_stat);
    let mut failures = Vec::new();
    for attempt in 1..=CADENCE_ATTEMPTS {
        let (a, mut a_keeper) = created();
        let (b, mut b_keeper) = created();
        let a_stat = a.path().join("memory.stat");
        let b_stat = b.path().join("memory.stat");
        assert_eq!(descriptors_of(&a_stat), 1, "{}", a_stat.display());
        assert_eq!(descriptors_of(&b_stat), 1, "{}", b_stat.display());
        assert_eq!(
            descriptors_of(&parent_stat),
            parent_before,
            "a keeper holds the parent's memory.stat"
        );
        // Each keeper reads its own file in at least a quarter of the slots
        // of 10 periods (a keeper that reads every period fills every slot), and
        // the parent's file is read in at most a quarter of them (nothing
        // in this test reads it; a host's monitor may, about once a
        // second; a keeper that reads it every period fills every slot).
        let (a0, b0) = (a.stats_keeper(), b.stats_keeper());
        // The keepers' thread delays and reports are looked at after every
        // slot, so the delay over each largest gap can be told apart from
        // the rest ([`gap_delay`]).
        let start = Instant::now();
        let slots = read_slots(&[&a_stat, &b_stat, &parent_stat], || {
            a_keeper.look(&a);
            b_keeper.look(&b);
        });
        let window = start.elapsed();
        let (a1, a_delay, a_thread) = a_keeper.judged("a", a0);
        let (b1, b_delay, b_thread) = b_keeper.judged("b", b0);
        report(&format!(
            "keeper_reads_its_own_sandbox: attempt {attempt}, slots of {:?} with a read, of \
             {READ_SLOTS}: sandbox a {}, sandbox b {}, parent {}; window {window:?}, reads a {} \
             b {}, late a {} b {}; run delay in the largest gap a {} ({a_thread}), b {} \
             ({b_thread}); {a1:?} {b1:?}",
            10 * STATS_KEEPER_PERIOD,
            slots[0],
            slots[1],
            slots[2],
            a1.reads.saturating_sub(a0.reads),
            b1.reads.saturating_sub(b0.reads),
            a1.late.saturating_sub(a0.late),
            b1.late.saturating_sub(b0.late),
            delay_text(a_delay),
            delay_text(b_delay),
        ));
        assert!(
            slots[2] * 4 <= READ_SLOTS,
            "the parent's memory.stat was read in {} of {READ_SLOTS} slots of 10 periods: {:?}",
            slots[2],
            slots
        );
        let failed: Vec<String> = [
            liveness_failure("a", slots[0], a0, a1, a_delay),
            liveness_failure("b", slots[1], b0, b1, b_delay),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !failed.is_empty() {
            failures.push(format!("attempt {attempt}: {}", failed.join("; ")));
            continue;
        }
        a.destroy().expect("destroy");
        assert_eq!(descriptors_of(&a_stat), 0, "left after destroy");
        assert_eq!(descriptors_of(&b_stat), 1);
        drop(b);
        assert_eq!(descriptors_of(&b_stat), 0, "left after a drop");
        return;
    }
    panic!(
        "no window of {CADENCE_ATTEMPTS} showed both keepers alive on their own files: {}",
        failures.join(" | ")
    );
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids)"]
fn keeper_runs_while_cgroup_lives() {
    // Other tests create cgroups (and with them keepers) at any time, so
    // threads are not counted here (the unit tests count them, alone).
    // A keeper holds its sandbox's memory.stat from its start to the end
    // of its thread, and its reads grow only while it runs, so those are
    // followed per cgroup.
    let _alone = support::exclusive();
    let parent_stat = cgroup::parent().path().join("memory.stat");
    let parent_before = descriptors_of(&parent_stat);
    let parent = Parent::open(cgroup::parent().path()).expect("open the harness's parent");
    assert_eq!(
        descriptors_of(&parent_stat),
        parent_before,
        "Parent::open started a keeper"
    );
    let a = cgroup::sandbox("keeper-life");
    let b = Cgroup::create(
        &parent,
        &cgroup::unique_name("keeper-life"),
        &cgroup::default_limits(),
    )
    .expect("create");
    let a_stat = a.path().join("memory.stat");
    let b_stat = b.path().join("memory.stat");
    assert_eq!(descriptors_of(&a_stat), 1, "create starts one keeper");
    assert_eq!(descriptors_of(&b_stat), 1, "one keeper per cgroup");
    let first = a.stats_keeper();
    assert!(first.reads >= 1, "the first read is synchronous: {first:?}");
    let b_first = b.stats_keeper();
    assert!(
        within(|| a.stats_keeper().reads >= first.reads + 2
            && b.stats_keeper().reads >= b_first.reads + 2),
        "a keeper did not read twice within {KEEPER_WAIT:?}: {:?} {:?}",
        a.stats_keeper(),
        b.stats_keeper()
    );
    let r = a.stats_keeper();
    assert_eq!(r.failed, None, "{r:?}");
    report(&format!(
        "keeper_runs_while_cgroup_lives: period {STATS_KEEPER_PERIOD:?}, {r:?}"
    ));
    a.destroy().expect("destroy");
    // Joined in destroy: its descriptor is closed when destroy returns.
    assert_eq!(descriptors_of(&a_stat), 0, "the keeper outlived destroy");
    assert_eq!(descriptors_of(&b_stat), 1, "destroy stopped another keeper");
    drop(b);
    assert_eq!(descriptors_of(&b_stat), 0, "the keeper outlived a drop");
    drop(parent);
}

fn root_with_cgroup(fixture: &Fixture) -> Root {
    let mut mounts = fixture.mounts();
    mounts.push(Mount::Cgroup2 {
        target: inside("/sys/fs/cgroup"),
    });
    fixture.root_with(vec![fixture.layer.clone()], mounts)
}

/// What each buffered writer of the cost report writes: 16 MiB.
const COST_WRITE: u64 = 16 << 20;

/// Where the writers write: the fixture's tmpfs `/tmp`, where the final
/// `fdatasync` has nothing to wait for. On btrfs, where it was measured, a
/// synced file on the host file system waits for any commit some cgroup's
/// `io.max` holds, for as long as that limit takes (#157, ADR-046).
const COST_FILE: &str = "/tmp/cost";

// The file fits the tmpfs it is written to.
const _: () = assert!(COST_WRITE <= crate::support::rootfs::TMP_SIZE);

/// How long the cost report watches the keepers per count.
const COST_WINDOW: Duration = Duration::from_secs(3);

/// Whether a writer whose cgroup wrote `wbytes` to a disk left its file
/// off it: a file on one disk is incompressible and synced, so it costs
/// at least [`COST_WRITE`] on that disk's line. A file system that stripes
/// its data over several disks itself (btrfs raid0) splits the bytes over
/// their lines, and there a file on it can pass as off it.
fn stayed_off_disk(wbytes: u64) -> bool {
    wbytes < COST_WRITE
}

#[test]
fn highest_wbytes_without_devices_is_zero() {
    for stat in [
        "",
        "\n",
        "251:0 \n",
        "251:0 \n259:0 \n",
        "251:0 rbytes=4096 rios=1\n259:0\n",
    ] {
        assert_eq!(highest_wbytes(stat), 0, "{stat:?}");
    }
}

#[test]
fn highest_wbytes_takes_the_highest_line() {
    let line = |dev: &str, wbytes: u64| {
        format!("{dev} rbytes=0 wbytes={wbytes} rios=0 wios=1 dbytes=0 dios=0")
    };
    let (high, low) = (line("251:0", 8192), line("259:0", 4096));
    let cases = [
        format!("{high}\n{low}\n"),
        format!("{high}\n{low}"),
        format!("{low}\n{high}\n"),
        format!("{low}\n{high}"),
        format!("252:0 \n{high}\n{high}\n253:0 \n"),
    ];
    for stat in cases {
        assert_eq!(highest_wbytes(&stat), 8192, "{stat:?}");
    }
    let max = line("259:0", u64::MAX);
    assert_eq!(highest_wbytes(&format!("{high}\n{max}\n")), u64::MAX);
}

#[test]
fn highest_wbytes_reads_only_wbytes() {
    let stat =
        "259:0 rbytes=999999 wbytes=4096 rios=999999 wios=999999 dbytes=999999 dios=999999\n";
    assert_eq!(highest_wbytes(stat), 4096);
    // Any field order, and no field that only ends in the name.
    let stat = "259:0 dbytes=999999 xwbytes=999999 wios=999999 wbytes=4096 rbytes=999999\n";
    assert_eq!(highest_wbytes(stat), 4096);
}

#[test]
fn highest_wbytes_rejects_a_malformed_count() {
    for count in ["", "x", "-1", "+1", "1x", "18446744073709551616"] {
        let line = format!("259:0 rbytes=0 wbytes={count} rios=0");
        let stat = format!("251:0 rbytes=0 wbytes=7 rios=0\n{line}\n");
        let panic = std::panic::catch_unwind(|| highest_wbytes(&stat))
            .expect_err(&format!("{stat:?} was read"));
        let message = panic.downcast_ref::<String>().expect("a panic message");
        assert!(message.contains(&format!("{line:?}")), "{message}");
    }
}

#[test]
fn stayed_off_disk_boundary() {
    assert!(stayed_off_disk(0));
    assert!(stayed_off_disk(16_777_215));
    assert!(!stayed_off_disk(16_777_216));
}

/// Runs `n` buffered writers, each in its own cgroup, watches the keepers
/// for [`COST_WINDOW`] and returns each keeper's report at its end, how
/// many writers exited 0 and the [`highest_wbytes_of`] each of their
/// cgroups. A writer writes [`COST_WRITE`] to [`COST_FILE`] and exits, so
/// the writers run only at the start of the window.
fn cost_window(n: usize) -> (Vec<KeeperReport>, usize, Vec<u64>) {
    let fixtures: Vec<Fixture> = (0..n).map(|_| Fixture::new("keeper-cost")).collect();
    let cgs: Vec<Cgroup> = (0..n).map(|_| cgroup::sandbox("keeper-cost")).collect();
    let size = COST_WRITE.to_string();
    let start = Instant::now();
    let mut children = Vec::new();
    for (f, cg) in fixtures.iter().zip(&cgs) {
        let s = Spec {
            program: crate::support::rootfs::PROBE.into(),
            args: ["--exact", "probe", "--nocapture", "--quiet"]
                .iter()
                .map(OsString::from)
                .collect(),
            env: [
                (support::probe::ACTION_VAR, "io-write"),
                ("BONELI_PROBE_FILE", COST_FILE),
                ("BONELI_PROBE_SIZE", &size),
            ]
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
            stdio: Stdio {
                stdin: dev_null(),
                stdout: dev_null(),
                stderr: dev_null(),
            },
            ids: ids(0, 0),
            setup_timeout: support::SETUP_TIMEOUT,
            // The probe reads its own cgroup after its loop, through a
            // cgroup2 mount of its own.
            root: root_with_cgroup(f),
            cgroup: cg,
        };
        children.push(spawn(&s).expect("spawn a writer"));
    }
    let ok = children
        .iter_mut()
        .map(|c| wait_bounded(c, support::PROBE_HANG_BOUND))
        .filter(|s| *s == ExitStatus::Exited(0))
        .count();
    std::thread::sleep(COST_WINDOW.saturating_sub(start.elapsed()));
    let reports = cgs.iter().map(Cgroup::stats_keeper).collect();
    let wbytes = cgs.iter().map(highest_wbytes_of).collect();
    for cg in cgs {
        cg.destroy().expect("destroy");
    }
    drop(fixtures);
    (reports, ok, wbytes)
}

#[test]
#[ignore = "host: cgroup v2 delegation (cpu, io, memory, pids); cost report"]
fn keeper_cost_report() {
    // Each keeper's CPU per read with 1 and 8 sandboxes, whose writers run
    // only at the start of the window (`cost_window`). The CPU
    // is the keeper thread's whole CPU time, so its wake-ups count; CPU
    // time, not wall time, because a busy runner stretches wall time by
    // preemption, not the CPU a read takes. The bound is a tenth of the
    // period (R-S5's ratio, ADR-007 D8). The rest is reported, for #8.
    let _alone = support::exclusive();
    let bound = STATS_KEEPER_PERIOD / 10;
    for n in [1, 8] {
        let (reports, ok, wbytes) = cost_window(n);
        assert_eq!(ok, n, "a writer failed");
        assert_eq!(wbytes.len(), n, "a writer's io.stat was not read");
        for wbytes in wbytes {
            assert!(
                stayed_off_disk(wbytes),
                "a writer's cgroup wrote {wbytes} bytes to a disk, its {COST_WRITE} bytes to \
                 {COST_FILE} belong on a tmpfs"
            );
        }
        let mut per_read_max = Duration::ZERO;
        let mut cpu_total = Duration::ZERO;
        let mut late = 0;
        let mut max_gap = Duration::ZERO;
        let mut max_read = Duration::ZERO;
        for r in &reports {
            assert_eq!(r.failed, None, "{r:?}");
            assert!(r.reads >= 2, "a keeper did not read: {r:?}");
            let per_read = r.cpu / u32::try_from(r.reads).unwrap_or(u32::MAX);
            per_read_max = per_read_max.max(per_read);
            cpu_total += r.cpu;
            late += r.late;
            max_gap = max_gap.max(r.max_gap);
            max_read = max_read.max(r.max_read);
        }
        let reads: u64 = reports.iter().map(|r| r.reads).sum();
        report(&format!(
            "keeper_cost_report: {n} sandboxes, {reads} reads in {COST_WINDOW:?}, cpu {cpu_total:?} \
             ({:.2} ms per second per sandbox, {:.2} in total), up to {per_read_max:?} per read \
             (bound {bound:?}), max_read {max_read:?}, max_gap {max_gap:?}, late {late}",
            cpu_total.as_secs_f64() * 1000.0 / COST_WINDOW.as_secs_f64() / n as f64,
            cpu_total.as_secs_f64() * 1000.0 / COST_WINDOW.as_secs_f64(),
        ));
        assert!(
            per_read_max <= bound,
            "a keeper's CPU per read {per_read_max:?} is over {bound:?} with {n} sandboxes"
        );
    }
}

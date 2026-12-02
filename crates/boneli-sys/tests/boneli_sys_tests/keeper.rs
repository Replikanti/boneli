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

use std::collections::BTreeSet;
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
    KEEPER_THREAD, KeeperThread, keeper_thread, own_run_delay, own_time, thread_comm, thread_ids,
    thread_run_delay,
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
/// returns, per file, in how many slots it was read.
fn read_slots(files: &[&Path]) -> Vec<usize> {
    let w = ReadWatch::new(files);
    let mut slots = vec![0; files.len()];
    for _ in 0..READ_SLOTS {
        std::thread::sleep(10 * STATS_KEEPER_PERIOD);
        for (n, read) in slots.iter_mut().zip(w.drain()) {
            *n += usize::from(read);
        }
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
/// delay and the creating thread's during `create`, where the first gap
/// starts ([`keeper_delay`]). Own time can only shorten a pause, so the 3 s
/// stay three times the largest honest wall pause; the pauses of up to
/// 22.4 s at 100 %/16×2 (#165) were the host's.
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
            "the keeper of sandbox {name} paused {:?} between two reads, with a run delay of {}: \
             {:?} of its own time, over {CADENCE_STALL:?}",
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

#[test]
fn keeper_delay_adds_the_creators() {
    let s = Duration::from_secs;
    assert_eq!(keeper_delay(Some(s(1)), Some(s(2))), Some(s(3)));
    assert_eq!(keeper_delay(Some(s(1)), None), Some(s(1)));
    assert_eq!(keeper_delay(None, Some(s(2))), None);
    assert_eq!(keeper_delay(None, None), None);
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

/// The run delay subtracted from a keeper's largest gap: its own thread's
/// plus the creating thread's during `create`, where the first gap starts
/// (the synchronous first read). With the creator unknown, the keeper's
/// alone; with the keeper unknown, none (the plain clock).
fn keeper_delay(keeper: Option<Duration>, creator: Option<Duration>) -> Option<Duration> {
    keeper.map(|k| k + creator.unwrap_or_default())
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

/// The threads and the creating thread's run delay around one
/// `cgroup::sandbox`: what [`Created::delay`] needs to find its keeper.
struct Created {
    before: BTreeSet<i32>,
    after: BTreeSet<i32>,
    /// The creating thread's run delay during `create`.
    creator: Option<Duration>,
}

/// A sandbox cgroup, and what [`Created`] saw around its creation.
fn created() -> (Cgroup, Created) {
    let (before, creator_before) = (thread_ids("self"), own_run_delay());
    let cg = cgroup::sandbox("keeper-own");
    let (after, creator_after) = (thread_ids("self"), own_run_delay());
    let creator = creator_before
        .zip(creator_after)
        .map(|(b, a)| a.saturating_sub(b));
    (
        cg,
        Created {
            before,
            after,
            creator,
        },
    )
}

impl Created {
    /// The run delay [`liveness_failure`] subtracts from this keeper's
    /// largest gap, and what the report line says about its thread. No
    /// keeper thread although it read fails the test ([`missing_keeper`]);
    /// two or more give the plain clock.
    fn delay(
        &self,
        name: &str,
        before: KeeperReport,
        after: KeeperReport,
    ) -> (Option<Duration>, String) {
        let thread = keeper_thread(&self.before, &self.after, |tid| thread_comm("self", tid));
        if let Some(m) = missing_keeper(name, thread, before, after) {
            panic!("{m}");
        }
        match thread {
            KeeperThread::Found(tid) => (
                keeper_delay(thread_run_delay("self", tid), self.creator),
                format!("keeper thread {tid}, creator {}", delay_text(self.creator)),
            ),
            KeeperThread::Ambiguous(n) => (
                None,
                format!("{n} new {KEEPER_THREAD} threads, so the plain clock"),
            ),
            KeeperThread::NotFound => (None, "no keeper thread".to_string()),
        }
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
        let (a, a_new) = created();
        let (b, b_new) = created();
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
        let start = Instant::now();
        let slots = read_slots(&[&a_stat, &b_stat, &parent_stat]);
        let window = start.elapsed();
        let (a1, b1) = (a.stats_keeper(), b.stats_keeper());
        // After the reports, so every gap a report holds ended before its
        // delay was read.
        let (a_delay, a_thread) = a_new.delay("a", a0, a1);
        let (b_delay, b_thread) = b_new.delay("b", b0, b1);
        report(&format!(
            "keeper_reads_its_own_sandbox: attempt {attempt}, slots of {:?} with a read, of \
             {READ_SLOTS}: sandbox a {}, sandbox b {}, parent {}; window {window:?}, reads a {} \
             b {}, late a {} b {}; run delay a {} ({a_thread}), b {} ({b_thread}); {a1:?} {b1:?}",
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

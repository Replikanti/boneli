//! The threads of a process, all of them, at one moment (#342).
//!
//! A listing of `/proc/<pid>/task` can miss a live thread. The kernel walks
//! the threads oldest first and stops a call at a thread that has ended
//! (`next_tid`, `fs/proc/base.c`); the next call goes on from the number of
//! threads already passed (`first_tid`), so for every passed thread that has
//! ended meanwhile it skips a live one. Only a thread older than the missed
//! one can do that: a listing never misses a thread whose older threads all
//! live through it.
//!
//! This file is in the crate twice, as `src/test_threads.rs` for the unit
//! tests and `tests/boneli_sys_tests/support/threads.rs` for the integration
//! tests: the two test binaries share no code but the product's, and
//! `#[path]` is refused (ADR-001). [`both_copies_are_the_same`] keeps them
//! equal.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// How long [`thread_ids`] lists again before it gives up: a hang bound.
const LISTING_BOUND: Duration = Duration::from_secs(30);

/// The thread ids of `/proc/<proc>` (`self` or a pid), exactly those alive
/// at one moment of the call; empty when the process is gone.
pub fn thread_ids(proc: &str) -> BTreeSet<i32> {
    settled_for(proc, || listed(proc))
}

/// [`settled`] on the kernel's count and threads of `proc`, with the
/// listings `list` gives.
fn settled_for(proc: &str, list: impl FnMut() -> Option<BTreeSet<i32>>) -> BTreeSet<i32> {
    settled(
        LISTING_BOUND,
        list,
        || counted(proc),
        |tid| is_thread(proc, tid),
    )
}

/// The first listing that is complete: as many threads as `count` gives
/// after it, and each of them still there after that. Each listed thread
/// was alive at the count then, and as many as were alive at the count
/// leave no room for one that is not listed. The count alone is not
/// enough: a listed thread that ended and one that started since give the
/// same number (the count before the listing changes nothing about that).
/// `None` from `list` or `count`: the process is gone.
fn settled(
    bound: Duration,
    mut list: impl FnMut() -> Option<BTreeSet<i32>>,
    mut count: impl FnMut() -> Option<usize>,
    mut alive: impl FnMut(i32) -> bool,
) -> BTreeSet<i32> {
    let start = Instant::now();
    let mut tries = 0u64;
    loop {
        let Some(tids) = list() else {
            return BTreeSet::new();
        };
        let Some(count) = count() else {
            return BTreeSet::new();
        };
        if tids.len() == count && tids.iter().all(|&tid| alive(tid)) {
            return tids;
        }
        tries += 1;
        assert!(
            start.elapsed() < bound,
            "no complete thread listing in {tries} tries over {bound:?}: the last has {} threads \
             of {count}",
            tids.len()
        );
        std::thread::yield_now();
    }
}

/// Whether a failed call says that the process or thread is gone: ENOENT,
/// or ESRCH from a read after the open. EMFILE and the like say nothing
/// about it.
fn is_gone(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// `result`, or `None` for what [`is_gone`]; any other error fails the test.
fn unless_gone<T>(result: std::io::Result<T>, what: &str) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(e) if is_gone(&e) => None,
        Err(e) => panic!("{what}: {e}"),
    }
}

/// One listing of `/proc/<proc>/task`, which may miss live threads.
fn listed(proc: &str) -> Option<BTreeSet<i32>> {
    let dir = format!("/proc/{proc}/task");
    unless_gone(std::fs::read_dir(&dir), &dir)?
        .map(|entry| {
            let name = unless_gone(entry, &dir)?.file_name();
            Some(
                name.to_str()
                    .and_then(|n| n.parse().ok())
                    .expect("a thread id"),
            )
        })
        .collect()
}

/// The `Threads:` line of `/proc/<proc>/status`: the threads the listing
/// walks, counted under the lock that adds and removes them.
fn counted(proc: &str) -> Option<usize> {
    let file = format!("/proc/{proc}/status");
    let text = unless_gone(std::fs::read_to_string(&file), &file)?;
    let count = text.lines().find_map(|l| l.strip_prefix("Threads:"));
    Some(
        count
            .and_then(|n| n.trim().parse().ok())
            .expect("a Threads line"),
    )
}

/// Whether `tid` is a thread of `/proc/<proc>` now.
fn is_thread(proc: &str, tid: i32) -> bool {
    let dir = format!("/proc/{proc}/task/{tid}");
    unless_gone(std::fs::symlink_metadata(&dir), &dir).is_some()
}

/// A thread that waits until it is told to end.
struct Waiting {
    tid: i32,
    hold: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Waiting {
    fn start() -> Waiting {
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let (tell, told) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let me = std::fs::read_link("/proc/thread-self").expect("thread-self");
            let tid = me.file_name().and_then(|n| n.to_str()?.parse().ok());
            tell.send(tid.expect("a thread id")).expect("tell");
            let _ = held.recv();
        });
        let tid = told.recv().expect("its thread id");
        Waiting { tid, hold, thread }
    }

    /// Ends the thread and waits until the kernel lists it no more, a
    /// moment after the join.
    fn end(self) {
        drop(self.hold);
        self.thread.join().expect("join");
        let start = Instant::now();
        while is_thread("self", self.tid) {
            assert!(start.elapsed() < LISTING_BOUND, "{} still there", self.tid);
            std::thread::yield_now();
        }
    }
}

/// A listing of this process's threads that stops once it has returned
/// `until`, calls `then`, and goes on: one entry per getdents64 call, since
/// 32 bytes hold one entry of up to 12 digits and no second one.
fn listed_with_a_stop(until: i32, then: impl FnOnce()) -> BTreeSet<i32> {
    use std::os::fd::AsRawFd;
    let dir = std::fs::File::open("/proc/self/task").expect("open the listing");
    let mut tids = BTreeSet::new();
    let mut then = Some(then);
    loop {
        let mut entry = [0u8; 32];
        // SAFETY: the descriptor is open and the buffer is writable for the
        // length given, for the whole call.
        let read = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                entry.as_mut_ptr(),
                entry.len(),
            )
        };
        assert!(read >= 0, "getdents64: {}", std::io::Error::last_os_error());
        if read == 0 {
            return tids;
        }
        // struct linux_dirent64: the name starts at byte 19, ends in a 0.
        let name = entry[19..].split(|&b| b == 0).next().expect("a name");
        let name = std::str::from_utf8(name).expect("ASCII");
        if let Ok(tid) = name.parse() {
            tids.insert(tid);
            if tid == until {
                (then.take().expect("listed once"))();
            }
        }
    }
}

/// Two threads end while a listing stands between them, so the kernel
/// skips the live thread after them; in the second half of the rounds two
/// others start meanwhile, so the listing is as long as the count says. The
/// old listing (that one) misses a live thread in every round, the new one
/// in none. The old count is printed, not asserted: a kernel that fixed
/// the listing would fail nothing here.
#[test]
fn thread_ids_survives_threads_ending_during_the_listing() {
    const ROUNDS: usize = 20;
    let mut old_missed = 0;
    for round in 0..ROUNDS {
        let (first, second) = (Waiting::start(), Waiting::start());
        let live = [Waiting::start(), Waiting::start()];
        let mut started = Vec::new();
        let mut ending = Some((first, second));
        let mut old = BTreeSet::new();
        let got = settled_for("self", || {
            let Some((first, second)) = ending.take() else {
                return listed("self");
            };
            old = listed_with_a_stop(first.tid, || {
                first.end();
                second.end();
                if round >= ROUNDS / 2 {
                    started.extend([Waiting::start(), Waiting::start()]);
                }
            });
            Some(old.clone())
        });
        old_missed += usize::from(live.iter().any(|t| !old.contains(&t.tid)));
        for t in live.iter().chain(&started) {
            assert!(got.contains(&t.tid), "round {round}: {} in {got:?}", t.tid);
        }
        live.into_iter().chain(started).for_each(Waiting::end);
    }
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr(),
        format_args!(
            "boneli-sys test: thread listings that missed a live thread in {ROUNDS} rounds: \
             old {old_missed}, new 0\n"
        ),
    );
}

/// A listing that missed a thread is taken again, whether the count gives
/// it away, or only a listed thread that has ended does; the threads are
/// looked up after the count, not before it.
#[test]
fn settled_takes_only_a_complete_listing() {
    use std::cell::RefCell;
    let set = |tids: &[i32]| tids.iter().copied().collect::<BTreeSet<i32>>();
    // Per case: the listings one after the other, and the threads alive
    // when each is judged.
    let run = |lists: &[&[i32]], live: &[&[i32]]| {
        let tries = std::cell::Cell::new(0);
        let got = settled(
            LISTING_BOUND,
            || {
                tries.set(tries.get() + 1);
                Some(set(lists[tries.get() - 1]))
            },
            || Some(live[tries.get() - 1].len()),
            |tid| live[tries.get() - 1].contains(&tid),
        );
        (got, tries.get())
    };
    // Complete at once; the only thread; 3 is missing and every listed
    // thread is alive: 3 was skipped, because a thread that was passed
    // ended before its id was read, or it has started since.
    assert_eq!(run(&[&[1, 2, 3]], &[&[1, 2, 3]]), (set(&[1, 2, 3]), 1));
    assert_eq!(run(&[&[1]], &[&[1]]), (set(&[1]), 1));
    assert_eq!(
        run(&[&[1, 2], &[1, 2, 3]], &[&[1, 2, 3], &[1, 2, 3]]),
        (set(&[1, 2, 3]), 2)
    );
    // 2 ended, 4 started, 3 was skipped: as many as there are.
    assert_eq!(
        run(&[&[1, 2, 4], &[1, 3, 4]], &[&[1, 3, 4], &[1, 3, 4]]),
        (set(&[1, 3, 4]), 2)
    );
    // Too long: 2 has ended and nothing was skipped.
    assert_eq!(run(&[&[1, 2], &[1]], &[&[1], &[1]]), (set(&[1]), 2));
    // 2 ends at the count: looked up before it, it would still be there.
    let live = RefCell::new(set(&[1, 2, 3]));
    let got = settled(
        LISTING_BOUND,
        || {
            let all = live.borrow();
            Some(
                all.iter()
                    .copied()
                    .filter(|&t| t != 3 || all.len() == 2)
                    .collect(),
            )
        },
        || {
            live.borrow_mut().remove(&2);
            Some(live.borrow().len())
        },
        |tid| live.borrow().contains(&tid),
    );
    assert_eq!(got, set(&[1, 3]));
}

/// A process that is gone has no threads, also one that goes between the
/// listing and the count.
#[test]
fn settled_is_empty_for_a_process_that_is_gone() {
    let one = || Some(BTreeSet::from([1]));
    let none = BTreeSet::new();
    assert_eq!(settled(LISTING_BOUND, || None, || Some(1), |_| true), none);
    assert_eq!(settled(LISTING_BOUND, one, || None, |_| true), none);
    // No process has this pid: above the largest pid_max, 2^22.
    assert_eq!(thread_ids("4194305"), none);
}

/// Threads that never settle fail the test at the bound, with the numbers;
/// no incomplete listing is returned.
#[test]
#[should_panic(expected = "the last has 1 threads of 2")]
fn settled_fails_at_its_bound() {
    settled(
        Duration::ZERO,
        || Some(BTreeSet::from([1])),
        || Some(2),
        |_| true,
    );
}

/// Only an error about the process makes an empty listing.
#[test]
fn only_errors_about_the_process_empty_the_listing() {
    for (errno, want) in [
        (libc::ENOENT, true),
        (libc::ESRCH, true),
        (libc::EMFILE, false),
        (libc::EACCES, false),
        (libc::ENOMEM, false),
    ] {
        let e = std::io::Error::from_raw_os_error(errno);
        assert_eq!(is_gone(&e), want, "{e}");
    }
}

/// The two copies of this file are the same.
#[test]
fn both_copies_are_the_same() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| std::fs::read_to_string(root.join(p)).expect("a copy");
    assert!(
        read("src/test_threads.rs") == read("tests/boneli_sys_tests/support/threads.rs"),
        "src/test_threads.rs and tests/boneli_sys_tests/support/threads.rs differ"
    );
}

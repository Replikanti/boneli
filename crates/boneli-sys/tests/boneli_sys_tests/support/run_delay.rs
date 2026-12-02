//! Own time (#178): a wait or a gap judged less the time the thread it
//! waits on spent runnable but not running, its run delay. On a starved
//! host that delay can be minutes and says nothing about the code under
//! test; a wait in the kernel is a sleep, which the run delay never counts,
//! so a wait that lasts too long stays in the own time. The same technique
//! as the resolver tests of boneli-https (#166); the two test crates share
//! no support crate, and a new one would need an ADR (ADR-001), so the
//! parser is copied with its cases.
//!
//! The weak spot, as there: a run delay outside the judged span is
//! subtracted too, so on a starved host it can hide a real stall. A host
//! with CPU to spare has next to no run delay to hide it with, so there
//! the bounds are the plain clock.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The second field of a `schedstat` line, in nanoseconds. A kernel that
/// does not count run delays prints 0 there.
pub fn parse_run_delay(text: &str) -> Option<Duration> {
    let ns = text.split_ascii_whitespace().nth(1)?.parse().ok()?;
    Some(Duration::from_nanos(ns))
}

/// `elapsed` less `delay`, never below zero; all of it when the delay is
/// unknown.
pub fn own_time(elapsed: Duration, delay: Option<Duration>) -> Duration {
    delay.map_or(elapsed, |d| elapsed.saturating_sub(d))
}

/// The thread ids of `/proc/<proc>` (`self` or a pid); empty when the
/// directory cannot be read.
pub fn thread_ids(proc: &str) -> BTreeSet<i32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{proc}/task")) else {
        return BTreeSet::new();
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|t| t.file_name().to_str()?.parse().ok())
        .collect()
}

/// The run delay of thread `tid` of `/proc/<proc>` so far; `None` where
/// the kernel does not say or the thread is gone.
pub fn thread_run_delay(proc: &str, tid: i32) -> Option<Duration> {
    parse_run_delay(&std::fs::read_to_string(format!("/proc/{proc}/task/{tid}/schedstat")).ok()?)
}

/// The `comm` of thread `tid` of `/proc/<proc>`, as read; `None` when it
/// cannot be read.
pub fn thread_comm(proc: &str, tid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{proc}/task/{tid}/comm")).ok()
}

/// The calling thread's run delay so far.
pub fn own_run_delay() -> Option<Duration> {
    parse_run_delay(&std::fs::read_to_string("/proc/thread-self/schedstat").ok()?)
}

/// The run delay a thread added since `base`, its reading at the start:
/// `now` when there is no base or `now` is below it, because then the tid
/// was reused, and a new thread starts at 0.
pub fn delay_since(base: Option<Duration>, now: Duration) -> Duration {
    match base {
        Some(base) if now >= base => now - base,
        _ => now,
    }
}

/// The run delay of a child's most delayed thread since a start, sampled
/// while the child runs. Kept after that thread exits, so a sample that no
/// longer finds it does not lower it.
#[derive(Debug, Clone)]
pub struct ProcessDelay {
    pid: i32,
    base: BTreeMap<i32, Duration>,
    most: Option<Duration>,
}

impl ProcessDelay {
    /// Reads the baseline of every thread of `pid` now, so the delay of
    /// what ran before (the child's setup) is not counted.
    pub fn start(pid: i32) -> ProcessDelay {
        ProcessDelay::from_base(pid, read_process(pid).into_iter().collect())
    }

    /// A delay with the given baseline.
    pub fn from_base(pid: i32, base: BTreeMap<i32, Duration>) -> ProcessDelay {
        ProcessDelay {
            pid,
            base,
            most: None,
        }
    }

    /// Takes one sample of `(tid, run delay)` readings: the most any of
    /// them added since its base, if more than before. An empty sample
    /// changes nothing.
    pub fn note(&mut self, sample: &[(i32, Duration)]) {
        let added = sample
            .iter()
            .map(|&(tid, delay)| delay_since(self.base.get(&tid).copied(), delay))
            .max();
        if let Some(added) = added {
            self.most = Some(self.most.map_or(added, |most| most.max(added)));
        }
    }

    /// Reads `/proc/<pid>/task/*/schedstat` and notes what it read.
    pub fn sample(&mut self) {
        let sample = read_process(self.pid);
        self.note(&sample);
    }

    /// The run delay of the most delayed thread since the start; `None`
    /// until a sample read something.
    pub fn most(&self) -> Option<Duration> {
        self.most
    }
}

/// The name `src/keeper.rs` gives the statistics keeper's thread.
pub const KEEPER_THREAD: &str = "memcg-keeper";

/// Which of the threads that appeared is the keeper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeeperThread {
    /// Exactly one, with this tid.
    Found(i32),
    /// None.
    NotFound,
    /// This many.
    Ambiguous(usize),
}

/// The keeper among the threads in `after` but not in `before`: a tid
/// whose `comm`, less exactly one trailing newline, is [`KEEPER_THREAD`]
/// byte for byte. A tid whose `comm` cannot be read is ignored.
pub fn keeper_thread(
    before: &BTreeSet<i32>,
    after: &BTreeSet<i32>,
    comm: impl Fn(i32) -> Option<String>,
) -> KeeperThread {
    let keepers: Vec<i32> = after
        .difference(before)
        .copied()
        .filter(|&tid| {
            comm(tid).is_some_and(|c| c.strip_suffix('\n').unwrap_or(&c) == KEEPER_THREAD)
        })
        .collect();
    match keepers.as_slice() {
        [] => KeeperThread::NotFound,
        [tid] => KeeperThread::Found(*tid),
        many => KeeperThread::Ambiguous(many.len()),
    }
}

/// The run delay of every thread of `pid` that can be read now.
fn read_process(pid: i32) -> Vec<(i32, Duration)> {
    let proc = pid.to_string();
    thread_ids(&proc)
        .into_iter()
        .filter_map(|tid| Some((tid, thread_run_delay(&proc, tid)?)))
        .collect()
}

#[test]
fn parse_run_delay_reads_the_second_field() {
    let ms = Duration::from_millis;
    assert_eq!(parse_run_delay("5 2000000 7\n"), Some(ms(2)));
    // A kernel that counts no run delay: the plain clock.
    assert_eq!(parse_run_delay("0 0 0\n"), Some(ms(0)));
    for bad in ["", "\n", "5", "5 x 7", "5 -1 7", "5 18446744073709551616 7"] {
        assert_eq!(parse_run_delay(bad), None, "{bad:?}");
    }
}

#[test]
fn own_time_is_the_wall_time_without_a_delay() {
    let ms = Duration::from_millis;
    assert_eq!(own_time(ms(300), None), ms(300));
    assert_eq!(own_time(ms(300), Some(ms(0))), ms(300));
    assert_eq!(own_time(ms(300), Some(ms(100))), ms(200));
    // A delay outside the span leaves nothing, not less.
    assert_eq!(own_time(ms(300), Some(ms(301))), ms(0));
}

#[test]
fn delay_since_restarts_on_a_reused_thread_id() {
    let ms = Duration::from_millis;
    assert_eq!(delay_since(Some(ms(50)), ms(20)), ms(20));
    assert_eq!(delay_since(None, ms(20)), ms(20));
    assert_eq!(delay_since(Some(ms(50)), ms(80)), ms(30));
}

#[test]
fn process_delay_counts_from_its_start() {
    let ms = Duration::from_millis;
    // The setup's 100 ms are not the wait's.
    let mut d = ProcessDelay::from_base(1, BTreeMap::from([(1, ms(100))]));
    d.note(&[(1, ms(150))]);
    assert_eq!(d.most(), Some(ms(50)));
    // A thread born after the start counts all of its delay.
    d.note(&[(1, ms(150)), (2, ms(70))]);
    assert_eq!(d.most(), Some(ms(70)));
}

#[test]
fn process_delay_keeps_an_exited_thread() {
    let ms = Duration::from_millis;
    let mut d = ProcessDelay::from_base(1, BTreeMap::new());
    // A first sample that reads nothing.
    d.note(&[]);
    assert_eq!(d.most(), None);
    d.note(&[(1, ms(0)), (2, ms(40))]);
    assert_eq!(d.most(), Some(ms(40)));
    // The most delayed thread exits; then every thread.
    d.note(&[(1, ms(5))]);
    assert_eq!(d.most(), Some(ms(40)));
    d.note(&[]);
    assert_eq!(d.most(), Some(ms(40)));
    // Equal delays: the most, not the sum.
    let mut d = ProcessDelay::from_base(1, BTreeMap::new());
    d.note(&[(1, ms(40)), (2, ms(40))]);
    assert_eq!(d.most(), Some(ms(40)));
}

#[test]
fn keeper_thread_needs_exactly_one_new_keeper() {
    let comms = |names: &'static [(i32, Option<&'static str>)]| {
        move |tid: i32| {
            names
                .iter()
                .find(|(t, _)| *t == tid)
                .and_then(|(_, n)| n.map(str::to_string))
        }
    };
    let before = BTreeSet::from([1, 2]);
    let after = |new: &[i32]| -> BTreeSet<i32> { before.iter().chain(new).copied().collect() };
    // One new keeper, also beside a new thread of another name; an old
    // keeper does not count.
    let one = comms(&[
        (1, Some("memcg-keeper\n")),
        (3, Some("memcg-keeper\n")),
        (4, Some("keeper-witness\n")),
    ]);
    assert_eq!(
        keeper_thread(&before, &after(&[3]), one),
        KeeperThread::Found(3)
    );
    assert_eq!(
        keeper_thread(&before, &after(&[3, 4]), one),
        KeeperThread::Found(3)
    );
    assert_eq!(
        keeper_thread(&before, &after(&[4]), one),
        KeeperThread::NotFound
    );
    assert_eq!(
        keeper_thread(&before, &after(&[]), one),
        KeeperThread::NotFound
    );
    // Two new ones.
    let two = comms(&[(3, Some("memcg-keeper\n")), (5, Some("memcg-keeper\n"))]);
    assert_eq!(
        keeper_thread(&before, &after(&[3, 5]), two),
        KeeperThread::Ambiguous(2)
    );
    // An unreadable comm is ignored.
    let gone = comms(&[(3, None), (5, Some("memcg-keeper\n"))]);
    assert_eq!(
        keeper_thread(&before, &after(&[3, 5]), gone),
        KeeperThread::Found(5)
    );
    // Without the newline.
    let bare = comms(&[(3, Some("memcg-keeper"))]);
    assert_eq!(
        keeper_thread(&before, &after(&[3]), bare),
        KeeperThread::Found(3)
    );
    // Look-alikes are not keepers.
    for name in [
        "memcg-keeper \n",
        "memcg-keeper\n\n",
        "memcg-keepe\n",
        "Memcg-keeper\n",
        "memcg\u{2010}keeper\n",
        "memcg-\u{200b}keeper\n",
    ] {
        let one = move |tid: i32| (tid == 3).then(|| name.to_string());
        assert_eq!(
            keeper_thread(&before, &after(&[3]), one),
            KeeperThread::NotFound,
            "{name:?}"
        );
    }
}

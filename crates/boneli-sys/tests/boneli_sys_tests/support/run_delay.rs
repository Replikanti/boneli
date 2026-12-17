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
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use super::threads::thread_ids;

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

/// The run delays of a changing set of tasks, added up: each task's delay
/// since its first reading, or since its baseline for a task that was there
/// at the start. A task that exits keeps what was read of it; what it added
/// after the last sample is lost. A task read below its last reading is a
/// new task on a reused id and counts from 0, as in [`delay_since`].
#[derive(Debug, Clone, Default)]
pub struct TaskSum {
    last: BTreeMap<i32, Duration>,
    total: Option<Duration>,
}

impl TaskSum {
    /// A sum whose tasks in `base` count from those readings.
    pub fn start(base: &[(i32, Duration)]) -> TaskSum {
        TaskSum {
            last: base.iter().copied().collect(),
            total: None,
        }
    }

    /// Takes one sample of `(tid, run delay)` readings and adds what each
    /// task added since its last reading. An empty sample changes nothing.
    pub fn note(&mut self, sample: &[(i32, Duration)]) {
        for &(tid, delay) in sample {
            let added = delay_since(self.last.get(&tid).copied(), delay);
            self.total = Some(self.total.unwrap_or_default() + added);
            self.last.insert(tid, delay);
        }
    }

    /// The sum so far; `None` until a sample read something.
    pub fn total(&self) -> Option<Duration> {
        self.total
    }
}

/// The `some` total of a `cpu.pressure` text (PSI): the time in which at
/// least one task of the cgroup waited for a CPU, from microseconds.
pub fn parse_pressure_some(text: &str) -> Option<Duration> {
    let line = text.lines().find(|l| l.starts_with("some "))?;
    let total = line
        .split_ascii_whitespace()
        .find_map(|f| f.strip_prefix("total="))?;
    Some(Duration::from_micros(total.parse().ok()?))
}

/// The `cpu.pressure` `some` total of the cgroup at `path`; `None` where
/// the kernel keeps no pressure (built or booted without PSI, or turned
/// off in `cgroup.pressure`).
pub fn cgroup_cpu_pressure(path: &Path) -> Option<Duration> {
    parse_pressure_some(&std::fs::read_to_string(path.join("cpu.pressure")).ok()?)
}

/// Where the tasks of a probe run are.
#[derive(Debug, Clone)]
pub enum Tree {
    /// Every task of the cgroup at this path, for a sandbox run: the probe
    /// and everything it started, exited tasks included.
    Cgroup(PathBuf),
    /// The process with this pid and its descendants, by
    /// `/proc/<pid>/task/*/children`, for a run on the host.
    Descendants(i32),
}

/// The run delay of a probe run's whole path (#241 review): the probe's
/// tasks and the threads of this process its progress waits on (its
/// seccomp supervisor, the readers of its pipes). [`ProcessDelay`] took the
/// most delayed thread of the probe process alone, so a run whose work sat
/// in another task, or in several one after the other, was judged on
/// nearly its wall time.
///
/// The probe's tasks count as the time in which at least one of them
/// waited for a CPU: for a [`Tree::Cgroup`] the cgroup's `cpu.pressure`
/// (PSI), which the kernel keeps for every task of it, exited ones too;
/// without PSI, and for a [`Tree::Descendants`], the tasks' delays as
/// sampled and added up ([`TaskSum`]). Each helper thread counts its own
/// delay. The delay is the largest of these parts, not their sum: they
/// wait in the same starved periods, and the sum outran the wall time in
/// every loaded run measured, where the largest part stays a time that one
/// task on the path did spend waiting. So it can subtract less than the
/// path waited, never more than one of its tasks did, but for the sampled
/// sum, which counts tasks that wait at the same time twice: the host
/// probes run one task at a time (libtest's test thread, a forked child
/// while the parent waits), and a hang that sleeps adds no delay however
/// it is counted. A hang that spins on a starved host ends at the wall
/// ceiling ([`super::own_wait_ceiling`]), as before.
#[derive(Debug, Clone)]
pub struct PathDelay {
    tree: Tree,
    pressure: Option<(Duration, Duration)>,
    tasks: TaskSum,
    helpers: Vec<(i32, TaskSum)>,
}

impl PathDelay {
    /// Reads the baselines now: the tree's pressure or its tasks, and the
    /// threads `helpers` of this process.
    pub fn start(tree: Tree, helpers: &[i32]) -> PathDelay {
        let pressure = match &tree {
            Tree::Cgroup(path) => cgroup_cpu_pressure(path).map(|p| (p, p)),
            Tree::Descendants(_) => None,
        };
        let tasks = TaskSum::start(&read_tasks(&tasks_of(&tree)));
        let helpers = helpers
            .iter()
            .map(|&tid| (tid, TaskSum::start(&read_helper(tid))))
            .collect();
        PathDelay {
            tree,
            pressure,
            tasks,
            helpers,
        }
    }

    /// Reads every part once more.
    pub fn sample(&mut self) {
        match (&self.tree, &mut self.pressure) {
            (Tree::Cgroup(path), Some((_, now))) => {
                if let Some(p) = cgroup_cpu_pressure(path) {
                    *now = (*now).max(p);
                }
            }
            (tree, _) => {
                let sample = read_tasks(&tasks_of(tree));
                self.tasks.note(&sample);
            }
        }
        for (tid, sum) in &mut self.helpers {
            sum.note(&read_helper(*tid));
        }
    }

    /// The delay of the path since the start ([`path_delay`]).
    pub fn delay(&self) -> Option<Duration> {
        let tree = match self.pressure {
            Some((base, now)) => Some(now.saturating_sub(base)),
            None => self.tasks.total(),
        };
        let helpers: Vec<_> = self.helpers.iter().map(|(_, s)| s.total()).collect();
        path_delay(tree, &helpers)
    }
}

/// The largest of the parts that could be read; `None` when none could.
pub fn path_delay(tree: Option<Duration>, helpers: &[Option<Duration>]) -> Option<Duration> {
    helpers
        .iter()
        .copied()
        .fold(tree, |most, part| match (most, part) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        })
}

/// The thread ids in `tree` now.
fn tasks_of(tree: &Tree) -> Vec<i32> {
    match tree {
        Tree::Cgroup(path) => std::fs::read_to_string(path.join("cgroup.threads"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect(),
        Tree::Descendants(pid) => descendant_tids(*pid),
    }
}

/// The threads of `pid` and of its descendants, by the `children` file of
/// each thread. A descendant whose parent exited is reparented away and
/// not found.
///
/// The walk is not one moment (#342): a child whose parent thread ends
/// between two reads moves to another thread of its parent and can be
/// missed. That changes no verdict: run delays are cumulative, so
/// [`TaskSum`] counts in the next sample what this one missed, and only
/// what a child that ends before then waited is lost, as for every task. A
/// smaller delay makes a bound in own time stricter. The other way, a
/// child the baseline missed counts from its fork, so by at most the time
/// from the spawn to the baseline.
fn descendant_tids(pid: i32) -> Vec<i32> {
    let mut procs = vec![pid];
    let mut seen = BTreeSet::new();
    let mut tids = Vec::new();
    while let Some(p) = procs.pop() {
        if !seen.insert(p) {
            continue;
        }
        let proc = p.to_string();
        for tid in thread_ids(&proc) {
            tids.push(tid);
            if let Ok(text) = std::fs::read_to_string(format!("/proc/{p}/task/{tid}/children")) {
                procs.extend(
                    text.split_ascii_whitespace()
                        .filter_map(|c| c.parse::<i32>().ok()),
                );
            }
        }
    }
    tids
}

/// The run delay of each of `tids` that can be read now.
fn read_tasks(tids: &[i32]) -> Vec<(i32, Duration)> {
    tids.iter()
        .filter_map(|&tid| {
            let text = std::fs::read_to_string(format!("/proc/{tid}/schedstat")).ok()?;
            Some((tid, parse_run_delay(&text)?))
        })
        .collect()
}

/// The run delay of thread `tid` of this process, if it can be read.
fn read_helper(tid: i32) -> Vec<(i32, Duration)> {
    thread_run_delay("self", tid)
        .map(|d| (tid, d))
        .into_iter()
        .collect()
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
fn task_sum_adds_serial_delays() {
    let ms = Duration::from_millis;
    // The thread there at the start counts from its baseline.
    let mut s = TaskSum::start(&[(1, ms(100))]);
    assert_eq!(s.total(), None);
    s.note(&[]);
    assert_eq!(s.total(), None);
    s.note(&[(1, ms(130))]);
    assert_eq!(s.total(), Some(ms(30)));
    // A forked child waits after the parent: both count, all of the new
    // one's delay.
    s.note(&[(1, ms(130)), (2, ms(40))]);
    assert_eq!(s.total(), Some(ms(70)));
    // It exits: what was read of it stays.
    s.note(&[(1, ms(150))]);
    assert_eq!(s.total(), Some(ms(90)));
    // A reused id reads below its last reading: a new task from 0.
    s.note(&[(2, ms(5))]);
    assert_eq!(s.total(), Some(ms(95)));
}

#[test]
fn parse_pressure_some_reads_the_total() {
    let text = "some avg10=1.00 avg60=0.50 avg300=0.10 total=2500000\n\
                full avg10=0.00 avg60=0.00 avg300=0.00 total=7\n";
    assert_eq!(parse_pressure_some(text), Some(Duration::from_millis(2500)));
    for bad in [
        "",
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=7\n",
        "some avg10=1.00 avg60=0.50 avg300=0.10\n",
        "some avg10=1.00 total=x\n",
        "some avg10=1.00 total=-1\n",
        "something total=5\n",
    ] {
        assert_eq!(parse_pressure_some(bad), None, "{bad:?}");
    }
}

#[test]
fn path_delay_takes_the_largest_part() {
    let ms = Duration::from_millis;
    assert_eq!(path_delay(None, &[]), None);
    assert_eq!(path_delay(None, &[None, None]), None);
    assert_eq!(path_delay(Some(ms(5)), &[]), Some(ms(5)));
    // The supervisor waited longer than any task of the probe.
    assert_eq!(path_delay(Some(ms(5)), &[Some(ms(40)), None]), Some(ms(40)));
    assert_eq!(path_delay(None, &[Some(ms(7)), Some(ms(3))]), Some(ms(7)));
    // Not the sum: parts that waited in the same periods count once.
    assert_eq!(
        path_delay(Some(ms(30)), &[Some(ms(30)), Some(ms(20))]),
        Some(ms(30))
    );
}

#[test]
fn path_delay_reads_this_process_tree() {
    // This process as the tree: its threads read, so the delay is known.
    let mut d = PathDelay::start(Tree::Descendants(std::process::id() as i32), &[]);
    d.sample();
    assert!(d.delay().is_some());
    // A cgroup path with no files: no pressure, no tasks, nothing known.
    let mut d = PathDelay::start(Tree::Cgroup(PathBuf::from("/nonexistent-cgroup")), &[]);
    d.sample();
    assert_eq!(d.delay(), None);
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

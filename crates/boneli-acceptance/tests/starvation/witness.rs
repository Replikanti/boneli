//! The host side of the starvation judgement: the witness thread that
//! repeats one unit of the load's work and records it, and the load's
//! reader thread, found by its `comm`.

use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Factor, Unit, WITNESS_CALIBRATION, factor, reader_thread, reference, rest};

/// The longest a rest sleeps before it looks at the stop flag again.
const REST_SLICE: Duration = Duration::from_millis(100);

/// The thread ids of this process now.
///
/// A listing of `/proc/self/task` can miss a thread only if an older one
/// ends during it (#342). The thread looked for is a load's reader, after
/// that load expired: older than it are the main, the test and the witness
/// thread and those of the running pods, which live until the test ends,
/// and those of a witness exec that ran when the load began, which ended
/// long before the load's limit. The one test that loads runs alone in its
/// job (#271), so none is missed there. Run by hand beside other tests,
/// whose threads may end meanwhile, a reader that hangs could be missed,
/// and [`Reader::wait_gone`] would take it for ended.
pub fn thread_ids() -> BTreeSet<i32> {
    let Ok(tasks) = fs::read_dir("/proc/self/task") else {
        return BTreeSet::new();
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|t| t.file_name().to_str()?.parse().ok())
        .collect()
}

/// The `comm` of thread `tid` of this process, as read.
pub fn thread_comm(tid: i32) -> Option<String> {
    fs::read_to_string(format!("/proc/self/task/{tid}/comm")).ok()
}

/// The threads of this process before a load, so its reader thread
/// (`boneli-dumpread`) is the one new thread of that name.
pub struct Reader {
    before: BTreeSet<i32>,
}

impl Reader {
    /// The threads now; the reader of a load started after this is new.
    pub fn arm() -> Reader {
        Reader {
            before: thread_ids(),
        }
    }

    /// Waits until the load's reader, if one is still running, has
    /// ended, polling every 100 ms up to `bound`; false if it has not.
    pub fn wait_gone(&self, bound: Duration) -> bool {
        let Some(tid) = reader_thread(&self.before, &thread_ids(), thread_comm) else {
            return true;
        };
        let started = Instant::now();
        loop {
            let gone = thread_comm(tid)
                .is_none_or(|c| c.strip_suffix('\n').unwrap_or(&c) != "boneli-dumpread");
            if gone {
                return true;
            }
            if started.elapsed() > bound {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

struct Shared {
    stop: AtomicBool,
    /// Every unit so far; the lock is held only to push one or to judge.
    units: Mutex<Vec<Unit>>,
    /// The first unit that failed, with the count of units before it.
    failed: OnceLock<String>,
    /// w0, once calibrated: `None` is an uncalibrated witness.
    reference: OnceLock<Option<Duration>>,
}

/// A thread named `starvation-witness` that runs a unit, records its
/// start and end, then rests [`rest`] of it, until it is dropped or a
/// unit fails.
pub struct Witness {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Witness {
    pub fn start(mut unit: impl FnMut() -> Result<(), String> + Send + 'static) -> Witness {
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            units: Mutex::new(Vec::new()),
            failed: OnceLock::new(),
            reference: OnceLock::new(),
        });
        let thread = std::thread::Builder::new()
            .name(String::from("starvation-witness"))
            .spawn({
                let shared = Arc::clone(&shared);
                move || {
                    while !shared.stop.load(Ordering::SeqCst) {
                        let start = Instant::now();
                        let result = unit();
                        let end = Instant::now();
                        let mut units = shared.units.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Err(detail) = result {
                            let _ = shared.failed.set(format!(
                                "the witness failed after {} units: {detail}",
                                units.len()
                            ));
                            return;
                        }
                        units.push(Unit { start, end });
                        drop(units);
                        let mut left = rest(end - start);
                        while !left.is_zero() && !shared.stop.load(Ordering::SeqCst) {
                            let slice = left.min(REST_SLICE);
                            std::thread::sleep(slice);
                            left -= slice;
                        }
                    }
                }
            })
            .expect("spawn the witness");
        Witness {
            shared,
            thread: Some(thread),
        }
    }

    /// Sleeps [`WITNESS_CALIBRATION`] on the calling thread and takes w0
    /// from the units wholly inside it.
    pub fn calibrate(&self) {
        self.calibrate_for(WITNESS_CALIBRATION);
    }

    /// [`Self::calibrate`] over `window`; once only, later calls change
    /// nothing.
    pub fn calibrate_for(&self, window: Duration) {
        self.calibrate_while(|| std::thread::sleep(window));
    }

    /// Takes w0 from the units wholly inside the time `wait` takes.
    fn calibrate_while(&self, wait: impl FnOnce()) {
        let from = Instant::now();
        wait();
        let to = Instant::now();
        let units = self.units_now();
        let w0 = reference(&units, from, to);
        let n = units
            .iter()
            .filter(|u| u.start >= from && u.end <= to)
            .count();
        if self.shared.reference.set(w0).is_err() {
            return;
        }
        match w0 {
            Some(w0) => println!(
                "data acceptance: at size: the witness's reference: {:.3} ms over {n} units",
                w0.as_secs_f64() * 1e3
            ),
            None => println!(
                "data acceptance: at size: the witness is uncalibrated: {n} units in {:.0} s",
                (to - from).as_secs_f64()
            ),
        }
    }

    fn units_now(&self) -> Vec<Unit> {
        self.shared
            .units
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// W of `[a, b]`; `Err` once a unit has failed, whatever the span.
    pub fn factor(&self, a: Instant, b: Instant) -> Result<Option<Factor>, String> {
        if let Some(failed) = self.shared.failed.get() {
            return Err(failed.clone());
        }
        let w0 = self.shared.reference.get().copied().flatten();
        let units = self
            .shared
            .units
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(factor(&units, w0, a, b))
    }

    /// The units recorded so far.
    pub fn units(&self) -> usize {
        self.shared
            .units
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// w0, when calibrated.
    pub fn reference(&self) -> Option<Duration> {
        self.shared.reference.get().copied().flatten()
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            println!("starvation: the witness panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{WITNESS_MIN_UNITS, WITNESS_REST, WITNESS_REST_MAX};
    use super::*;

    /// How long [`until`] waits before it takes the witness for broken:
    /// 75 s. A unit of up to 1.25 s rests at most [`WITNESS_REST_MAX`], so
    /// a live witness records the 12 units a test here needs at most
    /// within it. It only decides how soon a broken witness fails: no
    /// passing run waits for it.
    fn hang_guard() -> Duration {
        (WITNESS_REST_MAX + WITNESS_REST_MAX / WITNESS_REST) * 12
    }

    /// Waits up to [`hang_guard`] for `done`.
    fn until(done: impl Fn() -> bool) -> bool {
        let started = Instant::now();
        while !done() {
            if started.elapsed() > hang_guard() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    #[test]
    fn witness_records_units_and_stops_on_drop() {
        // The thread's closure holds the second reference while it runs.
        let alive = Arc::new(());
        let witness = Witness::start({
            let alive = Arc::clone(&alive);
            move || {
                let _alive = &alive;
                std::thread::sleep(Duration::from_millis(2));
                Ok(())
            }
        });
        // The calibration ends with the units it needs, not after a time:
        // a starved host only makes it longer (#326). One unit more than
        // the minimum, for the first may have started before the window.
        let need = usize::try_from(WITNESS_MIN_UNITS).expect("a small count") + 1;
        let from = Instant::now();
        witness.calibrate_while(|| {
            let first = witness.units();
            assert!(
                until(|| witness.units() >= first + need),
                "{} of {need} units in {:?}",
                witness.units() - first,
                hang_guard()
            );
        });
        let to = Instant::now();
        let units = witness.units_now();
        let w0 = witness.reference().expect("calibrated");
        assert!(w0 >= Duration::from_millis(2), "{w0:?}");
        // Each rest is at least 4 units.
        for pair in units.windows(2) {
            let unit = pair[0].end - pair[0].start;
            assert!(
                pair[1].start - pair[0].end >= rest(unit),
                "rest {:?} after a unit of {unit:?}",
                pair[1].start - pair[0].end
            );
        }
        // A span with units has a factor, read against w0.
        let f = witness.factor(from, to).expect("alive").expect("a factor");
        assert_eq!(f.reference(), w0);
        // A second calibration changes nothing.
        witness.calibrate_for(Duration::ZERO);
        assert_eq!(witness.reference(), Some(w0));
        // The drop joins the thread, so its closure is gone.
        assert_eq!(Arc::strong_count(&alive), 2);
        drop(witness);
        assert_eq!(Arc::strong_count(&alive), 1, "the thread outlived the drop");
    }

    #[test]
    fn calibrate_for_measures_during_its_window() {
        // A window that is slept but not measured never holds a unit. The
        // window doubles, each on a fresh witness, so a starved host only
        // takes more rounds.
        let started = Instant::now();
        let mut window = Duration::from_millis(200);
        loop {
            let witness = Witness::start(|| {
                std::thread::sleep(Duration::from_millis(2));
                Ok(())
            });
            witness.calibrate_for(window);
            if witness.reference().is_some() {
                break;
            }
            assert!(
                started.elapsed() < hang_guard(),
                "no reference from a window of {window:?}"
            );
            window *= 2;
        }
    }

    #[test]
    fn a_rest_ends_at_the_stop_flag() {
        // A unit of 600 ms rests 2.4 s; dropped during it, the witness
        // looks at the stop flag every 100 ms, so the drop returns before
        // the rest would have ended. One that slept it out cannot.
        let witness = Witness::start(|| {
            std::thread::sleep(Duration::from_millis(600));
            Ok(())
        });
        assert!(until(|| witness.units() >= 1));
        let last = *witness.units_now().last().expect("a unit");
        let rest_over = last.end + rest(last.end - last.start);
        drop(witness);
        let now = Instant::now();
        assert!(
            now < rest_over,
            "the drop returned {:?} after the rest's end",
            now - rest_over
        );
    }

    #[test]
    fn a_failed_unit_stops_the_witness() {
        // The fourth unit fails, every later one would pass.
        let mut n = 0;
        let witness = Witness::start(move || {
            n += 1;
            if n == 4 {
                Err(String::from("exit code 2; stderr: boom"))
            } else {
                Ok(())
            }
        });
        let now = Instant::now();
        assert!(until(|| witness.factor(now, now).is_err()));
        assert_eq!(
            witness.factor(now, now),
            Err(String::from(
                "the witness failed after 3 units: exit code 2; stderr: boom"
            ))
        );
        // It stopped: no unit after the failure (units of 0 ms rest 0 ms,
        // so a running witness would record many in 50 ms).
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(witness.units(), 3);
        drop(witness);
    }

    #[test]
    fn an_uncalibrated_witness_gives_no_factor() {
        // One unit of 300 ms in a window of 200 ms: none whole.
        let witness = Witness::start(|| {
            std::thread::sleep(Duration::from_millis(300));
            Ok(())
        });
        let started = Instant::now();
        witness.calibrate_for(Duration::from_millis(200));
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert_eq!(witness.reference(), None);
        assert!(until(|| witness.units() >= 1));
        let now = Instant::now();
        let far = now - Duration::from_millis(400);
        assert_eq!(witness.factor(far, now), Ok(None));
        drop(witness);
    }
}

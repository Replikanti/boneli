//! Which files of Twenty's integration suite its baseline runs (#292,
//! ADR-125 D1): chosen from the lines the `shard` measurement printed on
//! both architectures, so the same logs always give the same part.
//!
//! A file is eligible when it ran on both legs, was green in all six runs
//! (in the worker with a cold and a warm cache and in band, on each leg)
//! and had the same cases in each. The shortest file of every area comes
//! first, then the second shortest of every area, and so on, until the
//! next one would pass the budget. A file's time is the larger one of the
//! two legs with a cold cache, which is what a gate's pod has.

use std::collections::{BTreeMap, BTreeSet};

/// What the files of one baseline may take together, in milliseconds: the
/// smallest round budget that held a file of every area by upstream's own
/// times (ADR-125, D1).
pub(super) const BUDGET_MS: u64 = 300_000;

/// The runs of one file on one leg, in the order the measurement prints
/// them: milliseconds, passed, failed (`None`: the file itself) and
/// skipped cases; `None` for a run that did not report the file.
type Ways = [Option<(u64, u64, Option<u64>, u64)>; 3];

/// The chosen part and what it was chosen from.
pub(super) struct Part {
    /// The chosen files, by their paths' bytes.
    pub(super) files: Vec<String>,
    pub(super) ms: u64,
    pub(super) areas: usize,
    pub(super) all_areas: usize,
    pub(super) eligible: usize,
}

/// The area of a file: its folder below `test/integration`, and for
/// `graphql` and `metadata` the folder below their `suites`. The files that
/// lie loose there are one area together, which is how ADR-125 D1 counts.
pub(super) fn area(file: &str) -> Option<String> {
    let (_, below) = file.split_once("/test/integration/")?;
    let mut parts = below.split('/');
    let first = parts.next()?;
    match (first, parts.next(), parts.next()) {
        ("graphql" | "metadata", Some("suites"), Some(third)) if parts.next().is_some() => {
            Some(format!("{first}/{third}"))
        }
        _ => Some(first.to_owned()),
    }
}

/// The `file` lines of one leg's logs. Every other line is passed over; a
/// file line of another shape, or a file named twice, is an error by its
/// line's number.
pub(super) fn leg(log: &str) -> Result<BTreeMap<String, Ways>, String> {
    let mut files = BTreeMap::new();
    for (n, line) in log.lines().enumerate() {
        let Some((path, runs)) = line
            .strip_prefix("replica acceptance: file ")
            .and_then(|l| l.split_once(".ts: "))
        else {
            continue;
        };
        let wrong = || format!("line {} is not a file's three runs", n + 1);
        let runs: Vec<_> = runs
            .split(' ')
            .take(3)
            .map(way)
            .collect::<Option<_>>()
            .ok_or_else(wrong)?;
        let runs: Ways = runs.try_into().map_err(|_| wrong())?;
        if files.insert(format!("{path}.ts"), runs).is_some() {
            return Err(format!("line {} names a file a second time", n + 1));
        }
    }
    Ok(files)
}

/// One run as `ms/passed/failed/skipped`, or `-`.
#[allow(clippy::type_complexity)]
fn way(text: &str) -> Option<Option<(u64, u64, Option<u64>, u64)>> {
    if text == "-" {
        return Some(None);
    }
    let [ms, passed, failed, skipped] = text.split('/').collect::<Vec<_>>().try_into().ok()?;
    let failed = match failed {
        "error" => None,
        n => Some(n.parse().ok()?),
    };
    Some(Some((
        ms.parse().ok()?,
        passed.parse().ok()?,
        failed,
        skipped.parse().ok()?,
    )))
}

/// The time of a file that is eligible on both legs.
fn eligible(x86_64: &Ways, arm64: &Ways) -> Option<u64> {
    let runs: Vec<_> = x86_64.iter().chain(arm64).copied().collect::<Option<_>>()?;
    let cases: BTreeSet<_> = runs.iter().map(|(_, p, f, s)| (*p, *f, *s)).collect();
    let green = runs.iter().all(|(_, p, f, _)| *p > 0 && *f == Some(0));
    let cold = x86_64[0].into_iter().chain(arm64[0]).map(|(ms, ..)| ms);
    (green && cases.len() == 1).then(|| cold.max()).flatten()
}

/// The part within `budget` milliseconds.
pub(super) fn choose(
    x86_64: &BTreeMap<String, Ways>,
    arm64: &BTreeMap<String, Ways>,
    budget: u64,
) -> Part {
    let names: BTreeSet<&String> = x86_64.keys().chain(arm64.keys()).collect();
    let all_areas: BTreeSet<_> = names.iter().filter_map(|f| area(f)).collect();
    let mut by_area: BTreeMap<String, Vec<(u64, &String)>> = BTreeMap::new();
    let mut count = 0;
    for (file, x) in x86_64 {
        let ms = arm64.get(file).and_then(|a| eligible(x, a));
        if let Some((ms, area)) = ms.zip(area(file)) {
            by_area.entry(area).or_default().push((ms, file));
            count += 1;
        }
    }
    let mut order: Vec<(usize, u64, &String)> = Vec::new();
    for files in by_area.values_mut() {
        files.sort();
        order.extend(files.iter().enumerate().map(|(k, (ms, f))| (k, *ms, *f)));
    }
    order.sort();
    let mut total = 0;
    let mut files = Vec::new();
    for (_, ms, file) in order {
        if total + ms > budget {
            break;
        }
        total += ms;
        files.push(file.clone());
    }
    files.sort();
    Part {
        areas: files
            .iter()
            .filter_map(|f| area(f))
            .collect::<BTreeSet<_>>()
            .len(),
        all_areas: all_areas.len(),
        eligible: count,
        ms: total,
        files,
    }
}

#[cfg(test)]
mod tests {
    use super::{area, choose, leg};

    fn file(name: &str) -> String {
        format!("packages/twenty-server/test/integration/{name}.integration-spec.ts")
    }

    /// Lines of files that ran the same way three times.
    fn log(files: &[(&str, &str)]) -> String {
        let line = |(name, run): &(&str, &str)| {
            format!(
                "replica acceptance: file {}: {run} {run} {run}\n",
                file(name)
            )
        };
        files.iter().map(line).collect()
    }

    #[test]
    fn areas_are_folders() {
        for (name, want) in [
            ("upgrade/suites/a", "upgrade"),
            ("graphql/suites/auth/b/c", "graphql/auth"),
            ("graphql/suites/auth/b", "graphql/auth"),
            ("metadata/suites/d", "metadata"),
            ("graphql/other/e", "graphql"),
        ] {
            assert_eq!(area(&file(name)).as_deref(), Some(want));
        }
        assert_eq!(area("packages/twenty-server/src/a.ts"), None);
    }

    /// Every area's shortest file first, then the second ones by their
    /// time, up to the budget and not past it; a file's time is the slower
    /// leg's.
    #[test]
    fn the_shortest_of_every_area_come_first() {
        let x = log(&[
            ("a/1", "10/1/0/0"),
            ("a/2", "20/1/0/0"),
            ("a/3", "21/1/0/0"),
            ("b/1", "50/1/0/0"),
            ("b/2", "60/1/0/0"),
        ]);
        let slower = log(&[
            ("a/1", "30/1/0/0"),
            ("a/2", "20/1/0/0"),
            ("a/3", "21/1/0/0"),
            ("b/1", "50/1/0/0"),
            ("b/2", "60/1/0/0"),
        ]);
        let (x, a) = (
            leg(&x).expect("the lines"),
            leg(&slower).expect("the lines"),
        );
        let names = |budget| choose(&x, &a, budget).files;
        assert_eq!(names(19), Vec::<String>::new());
        assert_eq!(names(69), [file("a/2")]);
        assert_eq!(names(70), [file("a/2"), file("b/1")]);
        assert_eq!(names(91), [file("a/2"), file("a/3"), file("b/1")]);
        let all = choose(&x, &a, 181);
        assert_eq!((all.files.len(), all.ms), (5, 181));
        assert_eq!((all.areas, all.all_areas, all.eligible), (2, 2, 5));
    }

    /// A file red, absent, empty or different in one of the six runs stays
    /// out, and its area still counts among all.
    #[test]
    fn one_bad_run_keeps_a_file_out() {
        let good = "1/2/0/1 1/2/0/1 1/2/0/1";
        for bad in [
            "1/2/0/1 1/1/1/1 1/2/0/1",
            "1/2/error/1 1/2/0/1 1/2/0/1",
            "1/2/0/1 1/2/0/1 -",
            "1/2/0/1 1/2/0/1 1/3/0/1",
            "1/0/0/3 1/0/0/3 1/0/0/3",
        ] {
            let line = |runs: &str| {
                leg(&format!(
                    "replica acceptance: file {}: {runs}\n",
                    file("a/1")
                ))
                .expect("the lines")
            };
            assert_eq!(choose(&line(good), &line(good), 9).files.len(), 1);
            for part in [
                choose(&line(good), &line(bad), 9),
                choose(&line(bad), &line(good), 9),
                choose(&line(good), &leg("").expect("the lines"), 9),
            ] {
                assert_eq!((part.files.len(), part.eligible), (0, 0), "{bad}");
                assert_eq!((part.areas, part.all_areas), (0, 1));
            }
        }
    }

    #[test]
    fn a_log_is_read_or_refused() {
        let good = format!(
            "other\nreplica acceptance: file {}: 1/2/0/0 2/2/0/0 - w0=1 | w2=3\n",
            file("a/1")
        );
        let got = leg(&good).expect("the lines");
        assert_eq!(
            got[&file("a/1")],
            [Some((1, 2, Some(0), 0)), Some((2, 2, Some(0), 0)), None]
        );
        for wrong in [
            "1/2/0/0 1/2/0/0",
            "1/2/0/0 1/2/0/0 1/2/x/0",
            "1/2/0 1/2/0 1/2/0",
        ] {
            let e = leg(&format!(
                "replica acceptance: file {}: {wrong}\n",
                file("a/1")
            ))
            .expect_err("a refusal");
            assert_eq!(e, "line 1 is not a file's three runs");
        }
        assert_eq!(
            leg(&format!("{good}{good}")).expect_err("a refusal"),
            "line 4 names a file a second time"
        );
    }
}
